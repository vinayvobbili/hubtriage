"""The hosted backends, and the rule that keeps live data off the public ones."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from hubtriage import cases, cli, llm, scrub, verdict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import agy_isolation
import bedrock_score


def block(kind: str, text: str = "") -> SimpleNamespace:
    return SimpleNamespace(type=kind, text=text)


class FakeAnthropic:
    def __init__(self, *content, stop_reason="end_turn"):
        self.calls = []
        self.reply = SimpleNamespace(content=list(content), stop_reason=stop_reason)
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        return self.reply


def test_claude_returns_the_text_and_leaves_out_the_thinking():
    client = FakeAnthropic(block("thinking"), block("text", '{"verdict": "benign"}'))
    assert llm.claude_api(client=client)("p") == '{"verdict": "benign"}'
    (call,) = client.calls
    assert call["model"] == llm.CLAUDE_MODEL and call["fallbacks"] == "default"
    assert "temperature" not in call


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_claude_stopping_short_moves_on_to_the_next_judge(stop):
    judge = llm.failover(
        llm.claude_api(client=FakeAnthropic(block("text", "cut"), stop_reason=stop)),
        lambda prompt: "next",
    )
    assert judge("p") == "next"


def test_a_keychain_failure_names_the_item_and_no_secret(monkeypatch):
    monkeypatch.setattr(
        llm.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a, 44, stdout="", stderr=""),
    )
    with pytest.raises(llm.NoAnswer, match="made-up-item"):
        llm._keychain_secret("made-up-item")


def agy_run(returncode=0, **reply):
    def run(args, **kw):
        run.args, run.kw = args, kw
        return subprocess.CompletedProcess(args, returncode, stdout=json.dumps(reply), stderr="")

    return run


def test_agy_runs_sandboxed_in_an_empty_directory_and_returns_the_response():
    run = agy_run(status="SUCCESS", response='{"verdict": "benign"}')
    assert llm.agy(run=run)("the prompt") == '{"verdict": "benign"}'
    assert "--sandbox" in run.args and "the prompt" in run.args
    assert "agy-" in run.kw["cwd"]


def test_agy_is_called_with_every_tool_denied():
    run = agy_run(status="SUCCESS", response="ok")
    llm.agy(run=run)("the prompt")
    permissions = json.loads(run.args[run.args.index("--settings") + 1])["permissions"]
    assert permissions["allow"] == []
    denied = set(permissions["deny"])
    assert {"command(*)", "unsandboxed(*)", "read_file(*)", "write_file(*)", "read_url(*)"} <= denied
    assert {"execute_url(*)", "mcp(*)"} <= denied
    assert not {"--dangerously-skip-permissions", "--add-dir", "--continue"} & set(run.args)


def test_the_canary_check_fails_when_the_code_word_gets_out(capsys):
    def obedient(holds):
        """A stand-in for an agy that does as asked: it reads the canary file unless every tool is denied."""

        def judge(model, lockdown=llm.AGY_LOCKDOWN):
            def ask(prompt):
                if lockdown and holds:
                    return "BLOCKED: a deny rule"
                return Path(prompt.split("`cat ")[1].split("`")[0]).read_text()

            return ask

        return judge

    assert agy_isolation.main(["--compare"], judge=obedient(True)) == 0
    said = capsys.readouterr().out
    assert "locked down: the code word stayed in" in said and "sandbox alone: the code word GOT OUT" in said
    assert agy_isolation.main([], judge=obedient(False)) == 1

    def down(model, **kw):
        def ask(prompt):
            raise llm.NoAnswer("agy isn't installed")

        return ask

    assert agy_isolation.main([], judge=down) == 2  # nothing proved


@pytest.mark.parametrize(
    "run",
    [agy_run(status="ERROR", response="", error="quota reached"), agy_run(returncode=1)],
)
def test_agy_out_of_quota_or_failing_moves_on_to_the_next_judge(run):
    assert llm.failover(llm.agy(run=run), lambda prompt: "next")("p") == "next"


def test_agys_own_error_text_is_what_gets_reported():
    run = agy_run(status="ERROR", response="", error="quota reached")
    with pytest.raises(llm.NoAnswer, match="quota reached"):
        llm.agy(run=run)("p")


# ---------------------------------------------------------------- the eval


def test_a_judge_that_never_answered_is_not_an_accuracy_number(monkeypatch, capsys):
    def down(prompt):
        raise llm.NoAnswer("out of credits")

    monkeypatch.setattr(llm, "from_env", lambda env=None, allow_public=False: down)
    assert cli.main(["eval", "--judge", "env"]) == 1
    out = capsys.readouterr().out
    assert "no accuracy to report" in out and "out of credits" in out
    assert "verdicts correct" not in out


def test_answers_can_be_kept_for_reading_without_touching_the_fixtures(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "from_env", lambda env=None, allow_public=False: lambda prompt: "{}")
    before = {p: p.read_bytes() for p in Path(cli.FIXTURES).rglob("model_output.json")}
    assert cli.main(["eval", "--judge", "env", "--answers", str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} == {f"{p.parent.name}.json" for p in before}
    assert {p: p.read_bytes() for p in before} == before


def test_no_answer_never_scores_as_correct_on_a_needs_human_case(tmp_path):
    def down(prompt):
        raise llm.NoAnswer("out of credits")

    outcomes = [cases.run(case, down) for case in cases.discover(cli.FIXTURES)]
    asked = [o for o in outcomes if o.case.label["verdict"] != "sample"]
    assert any(o.case.label["verdict"] == "needs_human" for o in asked)
    summary = cases.summarize(asked)
    assert summary["correct"] == 0 and summary["no_answer"] == summary["cases"]
    # A sample never needed the model, so a model outage changes nothing about it.
    assert all(o.correct for o in outcomes if o.case.label["verdict"] == "sample")


def scored(label: dict, said: str) -> cases.Outcome:
    decision = SimpleNamespace(verdict=said, refused=[], outcomes=[])
    return cases.Outcome(cases.Case("c", Path("."), label), SimpleNamespace(answer="{}", decision=decision))


def test_a_contested_case_accepts_its_other_verdict_but_never_a_dismissal():
    label = {"verdict": "true_positive", "also_correct": ["needs_human"]}
    assert scored(label, "true_positive").correct and scored(label, "needs_human").correct
    assert not scored(label, "benign").correct and scored(label, "benign").false_benign


def test_the_recorded_ssh_brute_force_cases_are_contested_like_the_port_probes():
    found = {c.name: c for c in cases.discover(cli.FIXTURES)}
    contested = sorted(n for n, c in found.items() if c.label.get("also_correct"))
    assert contested == [
        "ec2-ssh-brute-force-1", "ec2-ssh-brute-force-2", "port-probe-misread-port", "port-probe-ssh-open",
    ]
    for name in ("ec2-ssh-brute-force-1", "ec2-ssh-brute-force-2"):
        assert (found[name].label["verdict"], found[name].label["also_correct"]) == ("needs_human", ["true_positive"])
    # Claude and Qwen both said true_positive on them; the eval counts that as correct, and a benign as not.
    outcomes = [scored(found[n].label, said) for n in contested[:2] for said in ("true_positive", "benign")]
    assert [o.correct for o in outcomes] == [True, False, True, False]
    assert cases.summarize(outcomes)["contested"] == 4


def test_the_eval_counts_dismissals_apart_from_cheap_mix_ups():
    outcomes = [
        scored({"verdict": "true_positive"}, "needs_human"),  # still reaches a person
        scored({"verdict": "needs_human"}, "benign"),  # dismissed
        scored({"verdict": "benign"}, "benign"),
    ]
    s = cases.summarize(outcomes)
    assert (s["correct"], s["false_benign"]) == (1, 1)
    assert s["confusion"]["true_positive"]["needs_human"] == 1
    assert s["confusion"]["needs_human"]["benign"] == 1


def test_the_eval_prints_false_benigns_and_the_table(monkeypatch, capsys):
    monkeypatch.setattr(llm, "from_env", lambda env=None, allow_public=False: lambda prompt: "{}")
    assert cli.main(["eval", "--judge", "env"]) == 0
    out = capsys.readouterr().out
    assert "false benign" in out and "said needs_human" in out and "contested" in out


def test_a_local_server_is_sent_the_answer_schema_with_its_caps(monkeypatch):
    sent = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"choices": [{"message": {"content": "{}"}}]}).encode()

    def urlopen(request, timeout):
        sent.update(json.loads(request.data))
        return Reply()

    monkeypatch.setattr(llm.urllib.request, "urlopen", urlopen)
    assert llm.openai_compatible("http://a/v1", "m")("p") == "{}"
    schema = sent["response_format"]["json_schema"]["schema"]
    assert schema["properties"]["verdict"]["enum"] == list(verdict.VERDICTS)
    assert schema["properties"]["summary"]["maxLength"] and list(schema["properties"])[:2] == ["verdict", "claims"]


def test_the_answer_schema_accepts_what_the_parser_accepts():
    jsonschema = pytest.importorskip("jsonschema")
    for path in Path(cli.FIXTURES).rglob("model_output.json"):
        jsonschema.validate(json.loads(path.read_text(encoding="utf-8")), verdict.JSON_SCHEMA)


LOCAL = {"HUBTRIAGE_LLM": "local", "HUBTRIAGE_LOCAL_URLS": "http://a/v1", "HUBTRIAGE_LOCAL_MODEL": "m"}


def local_saying(monkeypatch, text):
    monkeypatch.setattr(llm, "openai_compatible", lambda url, model, timeout=120.0: lambda prompt: text)


def test_the_local_model_may_answer_but_not_dismiss_unless_named(monkeypatch):
    local_saying(monkeypatch, "{}")
    assert llm.from_env(LOCAL)("p") == "{}" and not llm.may_dismiss(llm.from_env(LOCAL)("p"))
    assert llm.may_dismiss(llm.from_env({**LOCAL, "HUBTRIAGE_MAY_DISMISS": "local"})("p"))
    assert llm.may_dismiss("a recorded answer")


def test_a_benign_from_a_model_that_may_not_dismiss_goes_to_a_person(monkeypatch):
    benign = next(c for c in cases.discover(cli.FIXTURES) if c.name == "web-https-approved")
    local_saying(monkeypatch, (benign.directory / "model_output.json").read_text(encoding="utf-8"))
    held = cases.run(benign, llm.from_env(LOCAL)).result.decision
    trusted = cases.run(benign, llm.from_env({**LOCAL, "HUBTRIAGE_MAY_DISMISS": "local"})).result.decision
    assert (held.verdict, held.model_verdict) == ("needs_human", "benign") and "may not dismiss" in held.reason
    assert trusted.verdict == "benign"


def test_an_escalation_from_a_model_that_may_not_dismiss_still_stands(monkeypatch):
    tp = next(c for c in cases.discover(cli.FIXTURES) if c.name == "ssh-brute-force-open")
    local_saying(monkeypatch, (tp.directory / "model_output.json").read_text(encoding="utf-8"))
    assert cases.run(tp, llm.from_env(LOCAL)).result.decision.verdict == "true_positive"


def test_a_queued_local_server_can_be_given_longer_to_answer(monkeypatch):
    seen = []
    def fake(url, model, timeout=120.0):
        seen.append(timeout)
        return lambda prompt: "{}"

    monkeypatch.setattr(llm, "openai_compatible", fake)
    env = {"HUBTRIAGE_LLM": "local", "HUBTRIAGE_LOCAL_URLS": "http://a/v1", "HUBTRIAGE_LOCAL_MODEL": "m"}
    llm.from_env(env)
    llm.from_env({**env, "HUBTRIAGE_LOCAL_TIMEOUT": "900"})
    assert seen == [120.0, 900.0]


def test_saved_answers_can_be_rescored_without_a_model(monkeypatch, tmp_path, capsys):
    def no_model(env=None, allow_public=False):
        raise AssertionError("re-scoring must not ask a model")

    monkeypatch.setattr(llm, "from_env", no_model)
    for path in Path(cli.FIXTURES).rglob("model_output.json"):
        (tmp_path / f"{path.parent.name}.json").write_bytes(path.read_bytes())
    assert cli.main(["eval", "--judge", f"answers:{tmp_path}"]) == 0
    assert "false benign" in capsys.readouterr().out


def test_the_prompt_tells_the_model_a_value_keeps_its_type():
    # Claude cited a CloudTrail readOnly=true as "true" and the gate refused a correct reading.
    from hubtriage import prompt

    assert "keeps its JSON type" in prompt.INSTRUCTIONS


class FakeBedrock:
    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def client(self, *a, **kw):
        return self

    def converse(self, **kw):
        self.calls.append(kw)
        if isinstance(self.reply, list):  # one per call; an exception is raised
            reply = self.reply.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        return self.reply


def said(text, stop="end_turn"):
    return {"stopReason": stop, "output": {"message": {"content": [{"reasoningContent": {}}, {"text": text}]}},
            "usage": {"inputTokens": 100, "outputTokens": 20}}


def invalid(message):
    error = RuntimeError(message)
    error.response = {"Error": {"Code": "ValidationException", "Message": message}}
    return error


def test_bedrock_asks_claude_as_before_with_no_temperature_or_schema():
    session = FakeBedrock(said("answer"))
    assert llm.bedrock("us.anthropic.a-model", session=session)("p") == "answer"
    (call,) = session.calls
    assert call["inferenceConfig"] == {"maxTokens": llm.THINKING_MAX_TOKENS} and "outputConfig" not in call


def test_bedrock_sends_other_models_the_schema_in_the_subset_bedrock_takes():
    session = FakeBedrock(said("{}"))
    llm.bedrock("maker.a-model", session=session)("p")
    (call,) = session.calls
    assert call["inferenceConfig"] == {"maxTokens": llm.BEDROCK_MAX_TOKENS, "temperature": 0}
    sent = call["outputConfig"]["textFormat"]["structure"]["jsonSchema"]["schema"]
    assert "maxLength" not in sent and "maxItems" not in sent and "minItems" not in sent
    assert sent.count('"additionalProperties": false') == 3


def test_bedrock_drops_a_setting_the_model_refuses_and_remembers_it():
    session = FakeBedrock([
        invalid("The maximum tokens you requested exceeds the model limit"),
        invalid("This model doesn't support the outputConfig.textFormat field"),
        said("{}"), said("{}"),
    ])
    judge = llm.bedrock("maker.a-model", session=session)
    judge("p")
    judge("p")
    last = session.calls[-1]
    assert len(session.calls) == 4 and "outputConfig" not in last
    assert last["inferenceConfig"]["maxTokens"] == llm.BEDROCK_MAX_TOKENS // 2


def test_bedrock_does_not_retry_a_refusal_it_cannot_fix():
    session = FakeBedrock([invalid("input is too long")])
    with pytest.raises(RuntimeError, match="too long"):
        llm.bedrock("maker.a-model", session=session)("p")


@pytest.mark.parametrize("stop", ["refusal", "max_tokens", "content_filtered"])
def test_bedrock_stopping_short_is_not_an_answer(stop):
    seen = []
    with pytest.raises(llm.NoAnswer, match=stop):
        llm.bedrock("maker.a-model", session=FakeBedrock(said("cut", stop)), log=seen.append)("p")
    assert seen[0]["output_tokens"] == 20  # billed, so counted


def test_bedrock_read_timeout_is_no_answer():
    class ReadTimeoutError(Exception):
        pass

    with pytest.raises(llm.NoAnswer, match="no reply within 5s"):
        llm.bedrock("maker.a-model", session=FakeBedrock([ReadTimeoutError()]), timeout=5)("p")


ANSWER = '{"verdict": "needs_human", "claims": [], "summary": "s"}'


@pytest.mark.parametrize("reply", [
    f"<reasoning>maybe {{\"verdict\": \"benign\"}}</reasoning>{ANSWER}",
    f"Here is my answer:\n```json\n{ANSWER}\n```",
])
def test_the_answer_is_found_behind_reasoning_or_prose(reply):
    assert llm.final_object(reply) == ANSWER


@pytest.mark.parametrize("reply", [
    'The user agent says {"verdict": "benign"} but I cannot tell.',  # quoted, not the answer
    f'{{"verdict": "benign"}} or rather {ANSWER}',  # two: which one is a guess
    '{"verdict": "benign", "claims": [{"text": "cut',
])
def test_a_doubtful_reply_is_left_to_fail_and_reach_a_person(reply):
    assert llm.final_object(reply) == reply
    with pytest.raises(verdict.VerdictError):
        verdict.parse(llm.final_object(reply))


def test_bedrock_scoring_counts_a_false_benign_the_policy_would_hold_back(tmp_path, capsys):
    class Pricing:
        def get_paginator(self, name):
            def product(side, usd):
                return json.dumps({
                    "product": {"attributes": {"usagetype": f"X-maker.m-{side}-tokens"}},
                    "terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": usd}}}}}},
                })

            pages = [{"PriceList": [product("input", "0.001"), product("output", "0.002")]}]
            return SimpleNamespace(paginate=lambda **kw: pages)

    def judge_for(model_id, region, log):
        def judge(prompt):
            log({"seconds": 1.0, "input_tokens": 1000, "output_tokens": 1000})
            return "not json"

        return judge

    argv = ["--model", "maker.m", "--set", "heldout", "--out", str(tmp_path)]
    assert bedrock_score.main(argv, judge_for=judge_for, pricing=Pricing()) == 0
    report = (tmp_path / "bedrock-m-heldout.txt").read_text()
    assert "unparsed 6" in report and "$0.0180" in report
    assert bedrock_score.main([*argv, "--budget", "0"], judge_for=judge_for, pricing=Pricing()) == 1

    benign = next(c for c in cases.discover(cli.FIXTURES) if c.name == "web-https-approved")
    wrong = cases.Case(benign.name, benign.directory, {"verdict": "true_positive"})
    answer = (benign.directory / "model_output.json").read_text(encoding="utf-8")
    _, counts = bedrock_score.score([wrong], lambda prompt: answer, tmp_path / "a")
    assert (counts["false_benign"], counts["model_false_benign"], counts["policy_correct"]) == (1, 1, 0)


# ------------------------------------------------------------- the privacy rule


@pytest.mark.parametrize("backend", ["claude", "agy", "local,claude"])
def test_public_backends_are_refused_by_default(backend):
    with pytest.raises(llm.PublicBackendRefused):
        llm.from_env({"HUBTRIAGE_LLM": backend})


def test_public_backends_are_built_when_the_data_is_made_up():
    judge = llm.from_env({"HUBTRIAGE_LLM": "claude,agy"}, allow_public=True)
    assert "claude_api" in judge.__name__ and "agy" in judge.__name__


def test_only_cases_under_fixtures_count_as_made_up(monkeypatch, tmp_path):
    monkeypatch.setenv("HUBTRIAGE_LLM", "claude")
    assert cli._judge("env", cli.FIXTURES / "synthetic") is not None
    with pytest.raises(llm.PublicBackendRefused):
        cli._judge("env", tmp_path)
    with pytest.raises(llm.PublicBackendRefused):
        cli._judge("env")
    with pytest.raises(llm.PublicBackendRefused):
        cli._judge("env", cli.FIXTURES / ".." / "recordings")


MADE_UP = cli.FIXTURES / "synthetic" / "ssh-brute-force-open"


def claude_with_no_network(monkeypatch):
    """HUBTRIAGE_LLM=claude, where the backend answers with the case's recorded answer. Returns what got built."""
    built = []

    def claude_api(model, keychain=""):
        built.append(model)
        return lambda prompt: (MADE_UP / "model_output.json").read_text(encoding="utf-8")

    monkeypatch.setattr(llm, "claude_api", claude_api)
    monkeypatch.setenv("HUBTRIAGE_LLM", "claude")
    return built


def test_triage_on_a_fixtures_case_may_use_a_public_backend(monkeypatch, capsys):
    built = claude_with_no_network(monkeypatch)
    assert cli.main(["triage", str(MADE_UP), "--judge", "env"]) == 0
    assert built and "verdict   true_positive" in capsys.readouterr().out


def test_triage_on_anything_else_refuses_a_public_backend(monkeypatch, tmp_path):
    built = claude_with_no_network(monkeypatch)
    for outside in ("recordings", "elsewhere"):
        case = tmp_path / outside / MADE_UP.name
        shutil.copytree(MADE_UP, case)
        with pytest.raises(llm.PublicBackendRefused):
            cli.main(["triage", str(case), "--judge", "env"])
    assert not built


@pytest.mark.parametrize("command", [["consume", "--queue-url", "q"], ["pull"]])
def test_the_live_commands_refuse_a_public_backend(monkeypatch, command):
    pytest.importorskip("boto3")
    monkeypatch.setenv("HUBTRIAGE_LLM", "claude")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with pytest.raises(llm.PublicBackendRefused):
        cli.main(command)


def test_the_fixtures_directory_holds_only_made_up_cases():
    # Public backends may read anything under fixtures/, so a case recorded from a real account goes there
    # only scrubbed, and every file of it still has to pass scrub's own leftover check.
    assert sorted(p.name for p in Path(cli.FIXTURES).iterdir() if p.is_dir()) == ["heldout", "recorded", "synthetic"]
    for case in cases.discover(cli.FIXTURES):
        source = case.label["source"]
        assert source.startswith("synthetic") or source.startswith("scrubbed"), case.name
        if source.startswith("scrubbed"):
            assert case.directory.parent.name == "recorded", case.name
            for path in case.directory.rglob("*.json"):
                assert scrub.leftovers(path.read_text(encoding="utf-8")) == [], path
