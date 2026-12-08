"""The hosted agent: which messages Lambda may delete, and which failures keep every finding open."""

from __future__ import annotations

import pytest
from test_archive import FakeS3
from test_consumer import CASE, FakeHub, event, no_model, raw_finding

from hubtriage import archive, clients, hub, lambda_handler, llm
from hubtriage.clients import Cassette
from hubtriage.triage import NoModelAnswered

ENV = {
    "HUBTRIAGE_LLM": "bedrock",
    "HUBTRIAGE_AGENT_ROLE_ARN": "arn:aws:iam::111122223333:role/hubtriage-agent",
    "HUBTRIAGE_BEDROCK_MODEL": "example.model-1:0",
    "HUBTRIAGE_EVIDENCE_BUCKET": "hubtriage-evidence-111122223333",
    "AWS_REGION": "us-east-1",
}


def records(*bodies: str) -> list[dict]:
    return [{"messageId": f"m{i}", "body": b} for i, b in enumerate(bodies)]


def failures(response: dict) -> list[str]:
    return [f["itemIdentifier"] for f in response["batchItemFailures"]]


def run(batch, handle, remaining_ms=lambda: 300_000):
    logged = []
    response = lambda_handler.process(batch, handle, remaining_ms=remaining_ms, log=logged.append)
    return failures(response), logged


class Session:
    """The agent's session: Security Hub is the fake, and the test says what Bedrock gets."""

    def __init__(self, securityhub):
        self.securityhub = securityhub

    def client(self, name, region_name=None):
        assert name == "securityhub"
        return self.securityhub


@pytest.fixture
def replayed(monkeypatch):
    """Enrichment from the case's cassette and the judge from its recorded answer, built the
    way the function builds them; `seen` holds the session the judge was given."""
    seen = {}

    def from_env(env, session=None):
        seen["session"] = session
        return seen.get("judge") or llm.recorded(CASE / "model_output.json")

    monkeypatch.setattr(llm, "from_env", from_env)
    monkeypatch.setattr(clients, "AwsClient", lambda **kw: Cassette(CASE / "cassette"))
    return seen


def hosted(securityhub, tmp_path, logged, s3=None):
    config = lambda_handler.settings(ENV)
    keep = lambda_handler.keeper(s3 if s3 is not None else FakeS3(), config["evidence_bucket"], config["model"])
    return lambda_handler.triage_handle(Session(securityhub), ENV, config, str(tmp_path), logged.append, keep)


# ------------------------------------------------------------------ batches


def test_only_the_failed_message_is_reported_and_the_rest_are_deleted():
    def handle(raw):
        if raw["Id"] == "bad":
            raise RuntimeError("boom")

    failed, logged = run(records(event({"Id": "a"}), event({"Id": "bad"}), "not json"), handle)
    assert failed == ["m1", "m2"]
    assert [entry["event"] for entry in logged] == ["left_on_queue", "left_on_queue"]


def test_a_failure_that_is_not_about_the_message_fails_the_invocation():
    def handle(raw):
        raise NoModelAnswered("every backend is down")

    with pytest.raises(NoModelAnswered):
        run(records(event({"Id": "a"}), event({"Id": "b"})), handle)


def test_after_an_answered_message_a_stop_keeps_that_answer_and_returns_the_rest():
    def handle(raw):
        if raw["Id"] != "a":
            raise NoModelAnswered("every backend is down")

    failed, logged = run(records(event({"Id": "a"}), event({"Id": "b"}), event({"Id": "c"})), handle)
    assert failed == ["m1", "m2"]
    assert logged[-1]["event"] == "stopped" and logged[-1]["left_on_queue"] == 2


def test_no_message_is_started_without_time_to_finish_it():
    handled = []
    left = iter([300_000, lambda_handler.STOP_MARGIN_MS - 1])
    failed, logged = run(records(event({"Id": "a"}), event({"Id": "b"})), handled.append, lambda: next(left))
    assert handled == [{"Id": "a"}] and failed == ["m1"]
    assert logged[-1] == {"event": "out_of_time", "left_on_queue": 1}


def test_an_account_without_an_enrich_role_leaves_its_message_for_the_dead_letter_queue():
    def handle(raw):
        raise clients.EnrichRoleUnavailable("could not assume", account_id="444455556666")

    failed, logged = run(records(event({"Id": "a"})), handle)
    assert failed == ["m0"] and "could not assume" in logged[0]["detail"]


# ------------------------------------------------------------------ settings


@pytest.mark.parametrize("change", [
    {"HUBTRIAGE_LLM": "claude"},
    {"HUBTRIAGE_LLM": "local,bedrock"},
    {"HUBTRIAGE_AGENT_ROLE_ARN": ""},
    {"HUBTRIAGE_BEDROCK_MODEL": ""},
    {"HUBTRIAGE_EVIDENCE_BUCKET": ""},
])
def test_the_function_runs_only_against_bedrock_and_only_as_the_agent(change):
    with pytest.raises(lambda_handler.Misconfigured):
        lambda_handler.settings({**ENV, **change})


def test_the_agent_session_is_built_from_the_assumed_role():
    class Sts:
        def assume_role(self, **kw):
            self.kw = kw
            return {"Credentials": {"AccessKeyId": "ASIA-EXAMPLE-AGENT", "SecretAccessKey": "s",
                                    "SessionToken": "t"}}

    sts = Sts()
    made = lambda_handler.agent_session(sts, ENV["HUBTRIAGE_AGENT_ROLE_ARN"], "lambda-" + "x" * 80, dict)
    assert made["aws_access_key_id"] == "ASIA-EXAMPLE-AGENT"
    assert sts.kw["RoleArn"] == ENV["HUBTRIAGE_AGENT_ROLE_ARN"] and len(sts.kw["RoleSessionName"]) == 64


# ------------------------------------------------------------------ end to end


def test_an_event_becomes_a_verdict_kept_written_back_and_logged(replayed, tmp_path):
    doc = raw_finding()
    securityhub, logged, s3 = FakeHub(doc), [], FakeS3()
    session_handle = hosted(securityhub, tmp_path / "work", logged, s3)
    failed, _ = run(records(event(doc)), session_handle)
    assert failed == []
    (update,) = securityhub.updates
    assert update["VerificationState"] == "TRUE_POSITIVE"
    assert replayed["session"].securityhub is securityhub  # Bedrock is called as the agent too
    (verdict,) = [entry for entry in logged if entry["event"] == "verdict"]
    assert verdict["verdict"] == "true_positive" and verdict["admitted"]
    assert verdict["ledger"] == update["UserDefinedFields"]["hubtriage_ledger"]
    assert verdict["note"] == update["Note"]["Text"]
    # The kept case proves the hash the note was written with.
    (prefix,) = archive.runs(s3, ENV["HUBTRIAGE_EVIDENCE_BUCKET"], doc["Id"])
    assert verdict["evidence"] == f"s3://{ENV['HUBTRIAGE_EVIDENCE_BUCKET']}/{prefix}"
    back = archive.fetch(s3, ENV["HUBTRIAGE_EVIDENCE_BUCKET"], prefix, tmp_path / "back")
    assert archive.check(back).ok and archive.check(back).head == update["UserDefinedFields"]["hubtriage_ledger"]


def test_evidence_that_cannot_be_kept_writes_nothing_back_and_fails_the_invocation(replayed, tmp_path):
    doc = raw_finding()
    securityhub, s3 = FakeHub(doc), FakeS3()
    s3.refuse = "AccessDenied"
    with pytest.raises(archive.EvidenceNotSaved):
        run(records(event(doc)), hosted(securityhub, tmp_path, [], s3))
    assert securityhub.updates == [] and doc["Workflow"]["Status"] == "NEW"


def test_a_retry_after_a_failed_save_keeps_its_own_case_and_writes_back_once(replayed, tmp_path):
    doc = raw_finding()
    securityhub, s3 = FakeHub(doc), FakeS3()
    s3.refuse = "SlowDown"
    with pytest.raises(archive.EvidenceNotSaved):
        run(records(event(doc)), hosted(securityhub, tmp_path / "first", [], s3))
    s3.refuse = None
    failed, _ = run(records(event(doc)), hosted(securityhub, tmp_path / "second", [], s3))
    assert failed == [] and len(securityhub.updates) == 1
    assert len(archive.runs(s3, ENV["HUBTRIAGE_EVIDENCE_BUCKET"], doc["Id"])) == 1


def test_a_model_outage_writes_nothing_and_fails_the_invocation(replayed, tmp_path):
    doc = raw_finding()
    securityhub = FakeHub(doc)
    replayed["judge"] = no_model
    with pytest.raises(NoModelAnswered):
        run(records(event(doc)), hosted(securityhub, tmp_path, []))
    assert securityhub.updates == [] and doc["Workflow"]["Status"] == "NEW"


def test_a_reopened_finding_is_not_dropped_while_the_hub_still_reads_it_as_handled(
    replayed, tmp_path, monkeypatch
):
    monkeypatch.setattr(hub, "READ_WAIT_SECONDS", 0)
    reopened = {**raw_finding(), "Workflow": {"Status": "NEW"}, "ProcessedAt": "2026-03-02T10:00:00.000Z"}
    stale = {**reopened, "Workflow": {"Status": "NOTIFIED"}, "ProcessedAt": "2026-03-01T09:00:00.000Z"}
    securityhub = FakeHub(stale)
    handle = hosted(securityhub, tmp_path, [])

    failed, _ = run(records(event(reopened)), handle)
    assert failed == ["m0"] and securityhub.updates == []  # kept for a later receive

    securityhub.findings[reopened["Id"]] = dict(reopened)  # the read has caught up
    failed, _ = run(records(event(reopened)), handle)
    assert failed == [] and len(securityhub.updates) == 1

    # A duplicate delivery: the hub's handled copy is newer than the event, so it is deleted.
    securityhub.findings[reopened["Id"]]["ProcessedAt"] = "2026-03-02T10:00:07.000Z"
    failed, _ = run(records(event(reopened)), hosted(securityhub, tmp_path / "again", []))
    assert failed == [] and len(securityhub.updates) == 1


def test_a_second_delivery_in_one_batch_writes_once(replayed, tmp_path):
    class LaggingHub(FakeHub):
        def batch_update_findings(self, **update):
            response = super().batch_update_findings(**update)
            doc["Workflow"] = {"Status": "NEW"}  # the hub still says NEW for a while
            return response

    doc = raw_finding()
    securityhub = LaggingHub(doc)
    failed, _ = run(records(event(doc), event(doc)), hosted(securityhub, tmp_path, []))
    assert failed == [] and len(securityhub.updates) == 1
