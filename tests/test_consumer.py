"""The queue consumer, against fakes that behave like SQS and Security Hub."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hubtriage import cases, cli, clients, consumer, hub, llm
from hubtriage.clients import Cassette
from hubtriage.triage import NoModelAnswered

CASE = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic" / "port-probe-ssh-open"


def raw_finding() -> dict:
    return json.loads((CASE / "finding.json").read_text(encoding="utf-8"))


def event(*findings: dict) -> str:
    return json.dumps({
        "source": "aws.securityhub",
        "detail-type": "Security Hub Findings - Imported",
        "detail": {"findings": list(findings)},
    })


class FakeSqs:
    """Receiving hides a message; only deleting removes it. Redeliver with `redeliver()`."""

    def __init__(self, *bodies: str):
        self.visible = [{"Body": b, "ReceiptHandle": f"r{i}"} for i, b in enumerate(bodies)]
        self.hidden: list[dict] = []
        self.deleted: list[str] = []
        self.receive_args: list[dict] = []

    def receive_message(self, **kw):
        self.receive_args.append(kw)
        if not self.visible:
            return {}
        message = self.visible.pop(0)
        self.hidden.append(message)
        return {"Messages": [message]}

    def delete_message(self, QueueUrl, ReceiptHandle):
        self.deleted.append(ReceiptHandle)
        self.hidden = [m for m in self.hidden if m["ReceiptHandle"] != ReceiptHandle]

    def redeliver(self):
        self.visible, self.hidden = self.hidden, []


class FakeHub:
    """Holds one finding. A write-back moves it out of NEW, as the real one would."""

    def __init__(self, *findings: dict):
        self.findings = {f["Id"]: f for f in findings}
        self.updates: list[dict] = []
        self.unprocessed: list[dict] = []

    def get_findings(self, Filters, MaxResults):
        found = self.findings.get(Filters["Id"][0]["Value"])
        return {"Findings": [found] if found else []}

    def batch_update_findings(self, **update):
        self.updates.append(update)
        if self.unprocessed:
            return {"UnprocessedFindings": self.unprocessed}
        for identifier in update["FindingIdentifiers"]:
            self.findings[identifier["Id"]]["Workflow"] = update["Workflow"]
        return {"ProcessedFindings": update["FindingIdentifiers"], "UnprocessedFindings": []}


def replay(out: Path):
    def run(current: dict):
        return cases.record(
            current, out, Cassette(CASE / "cassette"), llm.recorded(CASE / "model_output.json")
        )

    return run


def consume(sqs: FakeSqs, securityhub: FakeHub, out: Path, **kw) -> consumer.Tally:
    return consumer.drain(
        sqs,
        "https://sqs.example/q",
        lambda raw: consumer.triage_new(securityhub, raw, replay(out), log=lambda _: None, **kw),
        log=lambda _: None,
    )


# ------------------------------------------------------------------ messages


def test_findings_come_out_of_the_eventbridge_envelope():
    assert consumer.findings_in(event({"Id": "a"}, {"Id": "b"})) == [{"Id": "a"}, {"Id": "b"}]


@pytest.mark.parametrize("body", ["not json", "[]", '{"detail": {}}', event()])
def test_a_body_that_is_not_a_findings_event_is_refused(body):
    with pytest.raises(consumer.BadMessage):
        consumer.findings_in(body)


# ------------------------------------------------------------------ the queue


def test_a_handled_message_is_deleted_and_an_empty_queue_ends_the_run():
    sqs = FakeSqs(event({"Id": "a"}))
    seen = []
    tally = consumer.drain(sqs, "q", seen.append)
    assert seen == [{"Id": "a"}] and sqs.deleted == ["r0"]
    assert (tally.messages, tally.failed) == (1, 0)
    assert sqs.receive_args[0]["VisibilityTimeout"] == consumer.VISIBILITY_SECONDS


def test_a_failed_message_stays_on_the_queue_and_the_next_one_still_runs():
    sqs = FakeSqs(event({"Id": "bad"}), event({"Id": "good"}))
    logged = []

    def handle(raw):
        if raw["Id"] == "bad":
            raise RuntimeError("boom")

    tally = consumer.drain(sqs, "q", handle, log=logged.append)
    assert sqs.deleted == ["r1"]
    assert [m["ReceiptHandle"] for m in sqs.hidden] == ["r0"]
    assert tally.failed == 1 and "RuntimeError: boom" in logged[0]


def test_a_malformed_message_is_left_for_the_dead_letter_queue():
    sqs = FakeSqs("not json")
    tally = consumer.drain(sqs, "q", lambda raw: None, log=lambda _: None)
    assert sqs.deleted == [] and tally.failed == 1


def test_a_run_that_does_not_write_back_deletes_nothing():
    sqs = FakeSqs(event({"Id": "a"}))
    consumer.drain(sqs, "q", lambda raw: None, delete=False)
    assert sqs.deleted == []


def test_expired_credentials_stop_the_run_instead_of_burning_receives():
    class Expired:
        def receive_message(self, **kw):
            raise PermissionError("ExpiredToken")

    with pytest.raises(PermissionError):
        consumer.drain(Expired(), "q", lambda raw: None)


def test_a_network_failure_while_handling_stops_the_run_and_keeps_every_message():
    exceptions = pytest.importorskip("botocore.exceptions")
    sqs = FakeSqs(event({"Id": "a"}), event({"Id": "b"}))

    def handle(raw):
        raise exceptions.EndpointConnectionError(endpoint_url="https://sts.example")

    with pytest.raises(exceptions.EndpointConnectionError):
        consumer.drain(sqs, "q", handle)
    assert sqs.deleted == [] and len(sqs.visible) == 1  # the second was never received


# ------------------------------------------------------------------ the hub


def test_still_new_reads_the_finding_as_it_is_now():
    doc = raw_finding()
    securityhub = FakeHub(doc)
    assert hub.still_new(securityhub, doc["Id"], doc["ProductArn"]) == doc
    doc["Workflow"] = {"Status": "RESOLVED"}
    assert hub.still_new(securityhub, doc["Id"], doc["ProductArn"]) is None
    doc["Workflow"] = {"Status": "NEW"}
    doc["RecordState"] = "ARCHIVED"
    assert hub.still_new(securityhub, doc["Id"], doc["ProductArn"]) is None


def test_a_finding_the_hub_does_not_have_is_an_error():
    waits = []
    with pytest.raises(hub.NotInHub):
        hub.still_new(
            FakeHub(), "missing", "arn:aws:securityhub:::product/aws/guardduty", sleep=waits.append
        )
    assert len(waits) == hub.READ_ATTEMPTS - 1


def test_a_finding_the_hub_cannot_return_yet_is_read_again():
    doc = raw_finding()
    securityhub = FakeHub(doc)
    empty_reads = [{"Findings": []}, {"Findings": []}]
    real_read = securityhub.get_findings

    def lagging(Filters, MaxResults):
        return empty_reads.pop() if empty_reads else real_read(Filters, MaxResults)

    securityhub.get_findings = lagging
    waits = []
    assert hub.still_new(securityhub, doc["Id"], doc["ProductArn"], sleep=waits.append) == doc
    assert waits == [hub.READ_WAIT_SECONDS] * 2


# ------------------------------------------------------------------ end to end


def test_an_event_becomes_a_verdict_and_a_recorded_case(tmp_path):
    doc = raw_finding()
    sqs, securityhub = FakeSqs(event(doc)), FakeHub(doc)
    tally = consume(sqs, securityhub, tmp_path)
    assert (tally.messages, tally.failed) == (1, 0) and sqs.deleted == ["r0"]
    (update,) = securityhub.updates
    assert update["Workflow"] == {"Status": "NOTIFIED"}
    assert update["VerificationState"] == "TRUE_POSITIVE"
    (case_dir,) = tmp_path.iterdir()
    assert (case_dir / "finding.json").exists() and (case_dir / "model_output.json").exists()
    assert json.loads((case_dir / "cassette" / "index.json").read_text())


def no_model(prompt):
    raise llm.NoJudgeAnswered("every backend is down")


def test_a_model_outage_stops_the_run_and_leaves_every_finding_open(tmp_path):
    doc = raw_finding()
    other = {**doc, "Id": doc["Id"] + "-other"}
    sqs, securityhub = FakeSqs(event(doc), event(other)), FakeHub(doc, other)

    def run(current):
        return cases.record(current, tmp_path, Cassette(CASE / "cassette"), no_model)

    with pytest.raises(NoModelAnswered, match="every backend is down"):
        consumer.drain(
            sqs,
            "q",
            lambda raw: consumer.triage_new(securityhub, raw, run, log=lambda _: None),
            log=lambda _: None,
        )
    assert securityhub.updates == [] and sqs.deleted == []
    assert doc["Workflow"]["Status"] == "NEW"
    assert len(sqs.visible) == 1  # the second message did not spend a receive


def test_new_findings_can_be_limited_to_one_resource():
    def about(name, resource):
        return {"Id": name, "Resources": [{"Id": resource}]}

    class Paginated:
        def get_paginator(self, name):
            return self

        def paginate(self, Filters):
            return [{"Findings": [
                about("a", "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0"),
                about("b", "arn:aws:ec2:us-east-1:111122223333:instance/i-0fedcba9876543210"),
                about("c", "i-0123456789abcdef0"),
                {"Id": "d"},
            ]}]

    ids = lambda found: [f["Id"] for f in found]  # noqa: E731
    assert ids(hub.new_findings(Paginated(), "GuardDuty", "i-0123456789abcdef0")) == ["a", "c"]
    assert ids(hub.new_findings(Paginated())) == ["a", "b", "c", "d"]


def test_pull_passes_the_resource_id_and_asks_no_model_when_recording(monkeypatch, tmp_path, capsys):
    boto3 = pytest.importorskip("boto3")
    doc = raw_finding()
    seen = {}
    monkeypatch.setattr(boto3.Session, "client", lambda self, *a, **kw: FakeHub(doc))
    monkeypatch.setattr(hub, "new_findings", lambda client, product, resource_id=None: seen.update(r=resource_id) or [doc])
    monkeypatch.setattr(llm, "from_env", lambda: pytest.fail("a model was asked"))
    monkeypatch.setattr(cases, "record_evidence", lambda raw, out, live: (Path(out) / "x", []))
    assert cli.main(["pull", "--record-only", "--resource-id", "i-0123456789abcdef0", "--out", str(tmp_path)]) == 0
    assert seen == {"r": "i-0123456789abcdef0"}


def test_pull_skips_an_account_without_an_enrich_role_and_records_the_rest(monkeypatch, tmp_path, capsys):
    boto3 = pytest.importorskip("boto3")
    doc = raw_finding()
    no_role = "444455556666"
    first, second = ({**doc, "Id": f"finding/{name}", "AwsAccountId": no_role} for name in ("aaaa", "bbbb"))
    fine = {**doc, "Id": "finding/cccc"}

    class OneAccountRefused:
        def __init__(self, **kwargs):
            pass

        def call(self, service, operation, params, *, account_id, region):
            if account_id == no_role:
                raise clients.EnrichRoleUnavailable(f"could not assume hubtriage-enrich in {account_id}")
            return {"Events": []} if service == "cloudtrail" else {"Reservations": []}

    found = [first, second, fine]
    monkeypatch.setattr(boto3.Session, "client", lambda self, *a, **kw: FakeHub(doc))
    monkeypatch.setattr(hub, "new_findings", lambda client, product, resource_id=None: found)
    monkeypatch.setattr(clients, "AwsClient", OneAccountRefused)
    earlier = tmp_path / "bbbb" / "cassette" / "index.json"
    earlier.parent.mkdir(parents=True)
    earlier.write_text("[]")
    pull = ["pull", "--record-only", "--out", str(tmp_path)]

    assert cli.main(pull) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["bbbb", "cccc"]  # no half-written case
    assert [p.name for p in (tmp_path / "bbbb").rglob("*")] == ["cassette", "index.json"]
    assert (tmp_path / "cccc" / "cassette" / "index.json").exists()
    err = capsys.readouterr().err
    assert err.count(f"could not assume hubtriage-enrich in {no_role}") == 2 and "2 of 3" in err

    found.remove(fine)  # the wrong profile: no account lets us in
    assert cli.main(pull) == 1
    assert "nothing pulled" in capsys.readouterr().err


def test_consume_leaves_a_refused_finding_on_the_queue_and_stops_for_a_wrong_caller(monkeypatch, tmp_path, capsys):
    boto3 = pytest.importorskip("boto3")
    doc = raw_finding()
    no_role = {**doc, "Id": "finding/aaaa", "AwsAccountId": "444455556666"}
    fine = {**doc, "Id": "finding/cccc"}
    securityhub = FakeHub(no_role, fine)
    queue = {}
    real_record = cases.record

    def record(current, out, live, judge):
        account = current["AwsAccountId"]
        if account != doc["AwsAccountId"] or queue.get("wrong_caller"):
            cases.case_dir(current, out).mkdir(parents=True, exist_ok=True)  # half written
            raise clients.EnrichRoleUnavailable(f"could not assume in {account}", account_id=account)
        return real_record(current, out, Cassette(CASE / "cassette"), llm.recorded(CASE / "model_output.json"))

    monkeypatch.setattr(boto3.Session, "client",
                        lambda self, name, **kw: queue["sqs"] if name == "sqs" else securityhub)
    monkeypatch.setattr(clients, "AwsClient", lambda **kw: None)
    monkeypatch.setattr(llm, "from_env", lambda: None)
    monkeypatch.setattr(cases, "record", record)
    consume_all = ["consume", "--queue-url", "q", "--out", str(tmp_path), "--write-back"]

    queue["sqs"] = sqs = FakeSqs(event(no_role), event(fine))
    assert cli.main(consume_all) == 1
    assert sqs.deleted == ["r1"] and len(securityhub.updates) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["cccc"]
    assert capsys.readouterr().out.count("left on the queue: could not assume") == 1

    securityhub.findings["finding/cccc"]["Workflow"] = {"Status": "NEW"}
    queue.update(wrong_caller=True, sqs=FakeSqs(event(no_role), event(fine), event(fine)))
    assert cli.main(consume_all) == 1
    assert queue["sqs"].deleted == [] and len(queue["sqs"].visible) == 1  # stopped at two accounts
    assert "stopped, nothing deleted" in capsys.readouterr().err


def test_pull_writes_nothing_back_when_no_model_answered(monkeypatch, tmp_path):
    boto3 = pytest.importorskip("boto3")
    doc = raw_finding()
    securityhub = FakeHub(doc)
    monkeypatch.setattr(boto3.Session, "client", lambda self, *a, **kw: securityhub)
    monkeypatch.setattr(hub, "new_findings", lambda client, product, resource_id=None: [doc])
    monkeypatch.setattr(llm, "from_env", lambda: no_model)
    monkeypatch.setattr(
        cases,
        "record",
        lambda raw, out, live, judge: cases.run(
            cases.Case(CASE.name, CASE, {}), judge
        ).result,
    )
    with pytest.raises(NoModelAnswered):
        cli.main(["pull", "--out", str(tmp_path), "--write-back"])
    assert securityhub.updates == []


def test_a_second_delivery_is_caught_even_while_the_hub_still_says_new(tmp_path):
    class StaleHub(FakeHub):
        def batch_update_findings(self, **update):
            self.updates.append(update)
            return {"ProcessedFindings": update["FindingIdentifiers"], "UnprocessedFindings": []}

    doc = raw_finding()
    body = event(doc)
    sqs, securityhub = FakeSqs(body, body), StaleHub(doc)
    tally = consume(sqs, securityhub, tmp_path, answered=set())
    assert (tally.messages, tally.failed) == (2, 0) and sqs.deleted == ["r0", "r1"]
    assert len(securityhub.updates) == 1


def test_a_second_delivery_of_an_answered_finding_writes_nothing(tmp_path):
    doc = raw_finding()
    body = event(doc)
    sqs, securityhub = FakeSqs(body, body), FakeHub(doc)
    tally = consume(sqs, securityhub, tmp_path)
    assert len(securityhub.updates) == 1
    assert tally.messages == 2 and sqs.deleted == ["r0", "r1"]


def test_a_finding_a_person_closed_while_queued_is_left_alone(tmp_path):
    doc = raw_finding()
    closed = {**doc, "Workflow": {"Status": "RESOLVED"}}
    sqs, securityhub = FakeSqs(event(doc)), FakeHub(closed)
    consume(sqs, securityhub, tmp_path)
    assert securityhub.updates == [] and sqs.deleted == ["r0"]


def test_another_products_finding_in_the_event_is_skipped(tmp_path):
    doc = raw_finding()
    other = {**doc, "Id": "other", "ProductName": "Inspector"}
    sqs, securityhub = FakeSqs(event(other, doc)), FakeHub(doc)
    tally = consume(sqs, securityhub, tmp_path)
    assert tally.failed == 0 and len(securityhub.updates) == 1


def test_a_rejected_write_back_keeps_the_message_and_the_retry_starts_clean(tmp_path):
    doc = raw_finding()
    sqs, securityhub = FakeSqs(event(doc)), FakeHub(doc)
    securityhub.unprocessed = [{"ErrorCode": "x"}]
    assert consume(sqs, securityhub, tmp_path).failed == 1
    assert sqs.deleted == []
    (case_dir,) = tmp_path.iterdir()
    first_index = json.loads((case_dir / "cassette" / "index.json").read_text())

    securityhub.unprocessed = []
    sqs.redeliver()
    assert consume(sqs, securityhub, tmp_path).failed == 0
    assert sqs.deleted == ["r0"]
    assert json.loads((case_dir / "cassette" / "index.json").read_text()) == first_index


def test_no_write_back_leaves_the_finding_and_the_message_alone(tmp_path):
    doc = raw_finding()
    sqs, securityhub = FakeSqs(event(doc)), FakeHub(doc)
    consumer.drain(
        sqs,
        "q",
        lambda raw: consumer.triage_new(securityhub, raw, replay(tmp_path), write_back=False),
        delete=False,
    )
    assert securityhub.updates == [] and sqs.deleted == []


def test_consume_needs_a_queue(monkeypatch):
    monkeypatch.delenv("HUBTRIAGE_QUEUE_URL", raising=False)
    with pytest.raises(SystemExit, match="no queue"):
        cli.main(["consume"])
