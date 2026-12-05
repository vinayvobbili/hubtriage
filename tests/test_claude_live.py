"""HUBTRIAGE_CLAUDE_LIVE: a live finding goes to the Claude API scrubbed, or not at all."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from test_consumer import FakeHub

from hubtriage import cases, cli, consumer, llm, prompt
from hubtriage.clients import Cassette

CASE = cli.FIXTURES / "synthetic" / "ci-user-deploys"  # benign: the CI user did what its tag says
# Stand-ins for a real account's values, built here so no tracked file holds one of these shapes.
REAL_ACCOUNT = "0987" + "65432109"
REAL_KEY = "AKIA" + "Q7" * 8
REAL_IP = "8.8.4.4"
PERSON = "dana.lee"
REAL = (REAL_ACCOUNT, REAL_KEY, REAL_IP, PERSON)
LIVE = {"HUBTRIAGE_LLM": "claude", llm.CLAUDE_LIVE: "1"}


def as_if_live(tmp_path: Path) -> Path:
    """The made-up case with real-looking values in it, like a finding just pulled from an account."""
    copy = tmp_path / "recordings" / CASE.name
    shutil.copytree(CASE, copy)
    swaps = [("AKIA-EXAMPLE-CIDEPLOY", REAL_KEY), ("111122223333", REAL_ACCOUNT), ("203.0.113.120", REAL_IP),
             ("ci-deployer", PERSON)]
    for path in copy.rglob("*.json"):
        text = path.read_text(encoding="utf-8")
        for made_up, real in swaps:
            text = text.replace(made_up, real)
        path.write_text(text, encoding="utf-8")
    return copy


def prompt_for(case: Path) -> str:
    seen = []
    cases.run(cases.Case(case.name, case, {}), lambda text: seen.append(text) or "{}")
    return seen[0]


class Copier:
    """A model that copies what it is shown: the case's recorded answer, each binding's record and value
    read from the prompt it got, and each claim naming the user as the prompt does."""

    __name__ = "claude_api(fake)"

    def __init__(self):
        self.ids = list(prompt.records(prompt_for(CASE)))
        self.answer = json.loads((CASE / "model_output.json").read_text(encoding="utf-8"))
        self.seen: list[str] = []

    def __call__(self, text: str) -> str:
        self.seen.append(text)
        shown = prompt.records(text)
        ids = list(shown)
        user = next(fields["UserName"] for fields in shown.values() if "UserName" in fields)
        doc = json.loads(json.dumps(self.answer))
        for claim in doc["claims"]:
            for b in claim["bindings"]:
                b["record_id"] = ids[self.ids.index(b["record_id"])]
                b["value"] = shown[b["record_id"]][b["field"]]
            claim["text"] = f"{user}: " + ", ".join(f"{b['field']} is {b['value']}" for b in claim["bindings"])
        return json.dumps(doc)


@pytest.fixture
def claude(monkeypatch):
    """HUBTRIAGE_LLM=claude with no network: the Copier stands in for the API."""
    model = Copier()
    monkeypatch.setattr(llm, "claude_api", lambda model_id, keychain="": model)
    return model


# ------------------------------------------------------------------ the setting


@pytest.mark.parametrize("value", ["", "0", "no"])
def test_off_by_default_a_live_finding_is_still_refused(value):
    with pytest.raises(llm.PublicBackendRefused, match=llm.CLAUDE_LIVE):
        llm.from_env({"HUBTRIAGE_LLM": "claude", llm.CLAUDE_LIVE: value})


def test_the_setting_lets_only_claude_in_and_only_scrubbed():
    with pytest.raises(llm.PublicBackendRefused):
        llm.from_env({**LIVE, "HUBTRIAGE_LLM": "claude,agy"})
    assert llm.from_env(LIVE).__name__ == f"failover(scrubbed(claude_api({llm.CLAUDE_MODEL})))"
    # Made-up cases go as they always did.
    assert llm.from_env(LIVE, allow_public=True).__name__ == f"failover(claude_api({llm.CLAUDE_MODEL}))"


def test_a_prompt_that_cannot_be_scrubbed_falls_through_to_the_next_judge_or_to_a_person():
    def withheld(text):
        raise llm.Withheld("left")

    assert llm.failover(withheld, lambda text: "local answered")("p") == "local answered"
    with pytest.raises(llm.Withheld):
        llm.failover(lambda text: (_ for _ in ()).throw(ConnectionError("down")), withheld)("p")


# ------------------------------------------------------------------ the pipeline


def test_claude_sees_placeholders_and_the_gate_reads_the_real_records(claude, tmp_path):
    case = as_if_live(tmp_path)
    result = cases.run(cases.Case(case.name, case, {}), llm.from_env(LIVE)).result
    (sent,) = claude.seen
    assert not [real for real in REAL if real in sent]
    assert result.decision.verdict == "benign" and not result.decision.refused
    # Written back to the real finding, with the real names in the note.
    assert REAL_ACCOUNT in result.update["FindingIdentifiers"][0]["Id"]
    assert f"{PERSON}: " in result.update["Note"]["Text"] and "person1" not in result.update["Note"]["Text"]


def test_the_dismissal_policy_still_decides_whether_claude_may_dismiss(claude, tmp_path):
    case = as_if_live(tmp_path)
    judge = llm.from_env({**LIVE, "HUBTRIAGE_MAY_DISMISS": "local,bedrock"})
    decision = cases.run(cases.Case(case.name, case, {}), judge).result.decision
    assert (decision.verdict, decision.model_verdict) == ("needs_human", "benign")


def test_a_claim_is_checked_against_the_value_the_model_was_shown(monkeypatch, tmp_path):
    def model(text):
        user, finding = (next(rid for rid, f in prompt.records(text).items() if key in f)
                         for key in ("UserName", "AwsAccountId"))
        shown = prompt.records(text)
        bind = lambda value: {"record_id": user, "field": "UserName", "value": value}  # noqa: E731
        return json.dumps({"verdict": "true_positive", "summary": "", "claims": [
            {"text": "as shown", "bindings": [bind(shown[user]["UserName"])]},
            {"text": "another placeholder", "bindings": [bind(shown[finding]["AwsAccountId"])]},
        ]})

    monkeypatch.setattr(llm, "claude_api", lambda model_id, keychain="": model)
    case = as_if_live(tmp_path)
    decision = cases.run(cases.Case(case.name, case, {}), llm.from_env(LIVE)).result.decision
    assert [o.admitted for o in decision.outcomes] == [True, False]
    assert decision.outcomes[0].claim.bindings[0].value == PERSON


def test_a_prompt_that_cannot_be_scrubbed_is_never_sent_and_goes_to_a_person(claude, tmp_path):
    # "records" is in the instructions too, so it can't be scrubbed everywhere: refused, not half-sent.
    judge = llm.from_env({**LIVE, llm.SCRUB_NAMES: "records"})
    case = as_if_live(tmp_path)
    raw = json.loads((case / "finding.json").read_text(encoding="utf-8"))
    securityhub = FakeHub(raw)
    result = consumer.triage_new(
        securityhub, raw, lambda current: cases.record(current, tmp_path / "out", Cassette(case / "cassette"), judge),
        log=lambda line: None,
    )
    assert claude.seen == []
    assert result.withheld and result.decision.verdict == "needs_human" and "not sent" in result.decision.reason
    assert [u["VerificationState"] for u in securityhub.updates] == ["UNKNOWN"]
    assert securityhub.updates[0]["FindingIdentifiers"][0]["Id"] == raw["Id"]


# ------------------------------------------------------------------ the graph engine


def test_the_graph_engine_scrubs_the_same_way_and_still_pauses_before_a_dismissal(claude, tmp_path):
    graph = pytest.importorskip("hubtriage.graph", reason="needs hubtriage[graph]")
    case = as_if_live(tmp_path)
    finding = cases.Case(case.name, case, {}).finding
    hub = FakeHub(finding.raw)

    def run(judge, thread):
        with graph.checkpointer(tmp_path / "graph.db") as saver:
            g = graph.build_graph(Cassette(case / "cassette"), judge, lambda: hub, checkpointer=saver)
            return graph.run(g, finding, thread, tmp_path / thread / "case.db", send=True, mode="live")

    with pytest.raises(graph.Paused) as paused:
        run(llm.from_env(LIVE), "t1")
    assert not [real for real in REAL if real in claude.seen[0]]
    assert paused.value.request["finding_id"] == finding.id
    assert all(c.startswith(f"{PERSON}: ") for c in paused.value.request["claims"])

    result = run(llm.from_env({**LIVE, llm.SCRUB_NAMES: "records"}), "t2")
    assert len(claude.seen) == 1 and result.withheld and result.route == graph.HUMAN
    assert [u["VerificationState"] for u in hub.updates] == ["UNKNOWN"]


# ------------------------------------------------------------------ seeing it first


def test_every_case_in_the_fixtures_could_be_sent():
    # Failing closed is for what is left over, not for the ordinary shape of a finding.
    for case in cases.discover(cli.FIXTURES):
        if case.label["verdict"] != "sample":
            llm.outgoing(prompt_for(case.directory), {})


def test_outgoing_shows_what_would_be_sent_and_asks_no_model(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(llm, "claude_api", lambda *a, **kw: pytest.fail("outgoing must not build a judge"))
    case = as_if_live(tmp_path)
    assert cli.main(["outgoing", str(case), "--map"]) == 0
    out, err = capsys.readouterr()
    assert not [real for real in REAL if real in out] and 'UserName = "person1"' in out
    assert f"person1  <-  {PERSON}" in err
    assert cli.main(["outgoing", str(case), "--name", "records"]) == 1
    assert "nothing would be sent" in capsys.readouterr().err
