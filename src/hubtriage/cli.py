"""hubtriage command line.

    hubtriage demo                      the labeled set, offline, each case checked
    hubtriage eval [--judge env]        accuracy and refusals over the labeled set
    hubtriage plan FINDING.json         the AWS questions a finding raises
    hubtriage records CASE_DIR          the records a case's model sees, with ids
    hubtriage triage CASE_DIR           one case, verdict and write-back request
    hubtriage outgoing CASE_DIR         what HUBTRIAGE_CLAUDE_LIVE would send for it, scrubbed; no model
    hubtriage pull --out DIR            live: new findings, recorded as cases
    hubtriage paused                    graph engine: triages waiting for a person to approve a dismissal
    hubtriage resume THREAD approve|reject   graph engine: finish one
    hubtriage consume --queue-url URL   live: findings from the SQS queue, recorded as cases
    hubtriage check-iam --finding-id ID live: prove the agent's IAM limits on a sample finding
    hubtriage fetch FINDING_ID          live: a hosted triage's case, from the evidence bucket
    hubtriage status                    live: read-only health of the security account
    hubtriage lab --instance ID         live: the stage-21 lab instance, and GuardDuty's view of it
    hubtriage sample [--wait SECONDS]   live: generate GuardDuty samples, wait for the queue
    hubtriage test-alert                live: send one test email through the alarm
    hubtriage answers DIR               what each saved model answer said (eval --answers)
    hubtriage models [--match TEXT]     live: which Bedrock models this account can call
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime
from pathlib import Path

from witness.store import Store

from . import archive, cases, consumer, evidence, guardrails, hub, lab, live, llm, models, prompt, verdict
from .clients import Cassette, EnrichRoleUnavailable, Recorder, needs_login
from .findings import Finding
from .triage import require_answer

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def _judge(spec: str, fixtures: str | Path | None = None) -> llm.Judge | None:
    """None means each case's own recorded answer. Public backends need made-up cases."""
    if spec == "recorded":
        return None
    if spec == "env":
        made_up = fixtures is not None and Path(fixtures).resolve().is_relative_to(FIXTURES)
        return llm.from_env(allow_public=made_up)
    raise SystemExit(f"unknown judge {spec!r}; use recorded or env")


def _print_decision(result) -> None:
    d = result.decision
    print(f"  verdict   {d.verdict}  (model said {d.model_verdict or 'nothing parseable'})")
    if d.reason:
        print(f"  why       {d.reason}")
    for o in d.outcomes:
        mark = "ADMIT " if o.admitted else "REFUSE"
        print(f"  {mark}    {o.claim.text}")
        if not o.admitted:
            # The gate lists every field a record has, which can run to pages.
            print(f"            {o.reason.split('; available:')[0]}")


def cmd_demo(args) -> int:
    found = cases.discover(args.fixtures)
    failures = 0
    for case in found:
        outcome = cases.run(case)
        ok = outcome.answered and outcome.replayed_as_labeled
        failures += not ok
        expected = case.label.get("replay_verdict", case.label["verdict"])
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}  expected {expected}")
        _print_decision(outcome.result)
        if args.verbose:
            print(json.dumps(outcome.result.update, indent=2))
        print()
    print(f"{len(found) - failures}/{len(found)} cases came out as labeled")
    return 1 if failures or not found else 0


def cmd_eval(args) -> int:
    found = cases.discover(args.fixtures)
    # answers:<dir> re-scores answers kept with --answers, without asking a model:
    # the way to see what a change to the gate or the policy does to a past run.
    saved = Path(args.judge.removeprefix("answers:")) if args.judge.startswith("answers:") else None
    judge = None if saved else _judge(args.judge, args.fixtures)
    outcomes = []
    for case in found:
        outcome = cases.run(case, llm.recorded(saved / f"{case.name}.json") if saved else judge)
        outcomes.append(outcome)
        if outcome.result.decision.verdict == cases.SAMPLE:
            pass  # decided before any model: there is no answer to keep
        elif args.save_answers and judge is not None:
            (case.directory / "model_output.json").write_text(
                outcome.result.answer, encoding="utf-8"
            )
        elif args.answers:
            Path(args.answers).mkdir(parents=True, exist_ok=True)
            (Path(args.answers) / f"{case.name}.json").write_text(
                outcome.result.answer, encoding="utf-8"
            )
        print(
            f"{case.name:40} {outcome.result.decision.verdict:14}"
            f" expected {case.label['verdict']:14}"
            f" refused {len(outcome.result.decision.refused)}/{len(outcome.result.decision.outcomes)}"
        )
        if outcome.result.decision.reason:  # no answer, or the policy overruled the model
            print(f"  {outcome.result.decision.reason[:300]}")
    s = cases.summarize(outcomes)
    if args.json:
        Path(args.json).write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    if s["no_answer"]:
        print(f"\nno accuracy to report: {s['no_answer']} of {s['cases']} cases got no answer")
        return 1
    print(f"\nfalse benign (dismissed a finding that should reach a person): {s['false_benign']}")
    print(f"\n{'label':14} " + " ".join(f"{'said ' + v:>18}" for v in cases.OUTCOMES))
    for label, said in s["confusion"].items():
        print(f"{label:14} " + " ".join(f"{said[v]:>18}" for v in cases.OUTCOMES))
    contested = f" ({s['contested']} contested, where another verdict also counts)" if s["contested"] else ""
    print(
        f"\n{s['correct']}/{s['cases']} verdicts correct{contested};"
        f" the gate refused {s['refused']} of {s['claims']} claims"
    )
    return 0


def cmd_plan(args) -> int:
    finding = Finding.load(args.finding)
    for lookup in evidence.plan(finding):
        print(json.dumps({"service": lookup.service, "operation": lookup.operation,
                          "params": lookup.params}))
    return 0


def cmd_records(args) -> int:
    case = cases.Case(Path(args.case).name, Path(args.case), {})
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "case.db")
        found = evidence.collect(store, Cassette(case.directory / "cassette"), case.finding)
        for c in found.collected:
            if c.error:
                print(f"# {c.lookup.label}: {c.error}")
        for record in store.query_records(kind=args.kind):
            print(f"[{record['record_id']}] kind={record['kind']}")
            for name, value in record["fields"].items():
                print(f"  {name} = {json.dumps(value)}")
        store.close()
    return 0


def cmd_outgoing(args) -> int:
    """The prompt HUBTRIAGE_CLAUDE_LIVE would send for a case, scrubbed, without asking any model.

    A live finding becomes a case with `pull --record-only`, which asks no model and writes nothing back.
    """
    from .scrub import ScrubLeft

    case = cases.Case(Path(args.case).name, Path(args.case), {})
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "case.db")
        try:
            found = evidence.collect(store, Cassette(case.directory / "cassette"), case.finding)
            text = prompt.build(store, case.finding, found)
        finally:
            store.close()
    env = dict(os.environ)
    if args.name:
        env[llm.SCRUB_NAMES] = ",".join([env.get(llm.SCRUB_NAMES, ""), *args.name])
    try:
        redacted = llm.outgoing(text, env)
    except ScrubLeft as e:
        print(f"refused, nothing would be sent: {e}", file=sys.stderr)
        return 1
    print(redacted.text, end="")
    if args.map:
        # To stderr, so stdout stays exactly what would be sent.
        for kind, mapping in sorted(redacted.scrubber.seen.items()):
            for real, fake in mapping.items():
                print(f"{kind:12} {fake}  <-  {real}", file=sys.stderr)
    return 0


def _graph():
    """The LangGraph engine, imported only when asked for: it needs the `graph` extra."""
    try:
        from . import graph
    except ImportError as e:
        raise SystemExit(f"the graph engine needs LangGraph: pip install 'hubtriage[graph]' ({e})") from e
    return graph


def _securityhub_factory(region: str):
    def factory():
        import boto3

        return boto3.Session().client("securityhub", region_name=region)

    return factory


def _graph_triage(
    args, finding: Finding, client, judge, *, store_path: Path, mode: str, send: bool = False,
    region: str = "us-east-1",
):
    """One finding through the graph. Returns the result, or None when it paused for a person."""
    graph = _graph()
    thread_id = f"{finding.id.rsplit('/', 1)[-1][:16]}-{uuid.uuid4().hex[:6]}"
    with graph.checkpointer(args.graph_db) as saver:
        g = graph.build_graph(client, judge, _securityhub_factory(region), checkpointer=saver)
        try:
            return graph.run(g, finding, thread_id, store_path, send=send, mode=mode)
        except graph.Paused as p:
            _print_paused(p.request, p.thread_id)
            return None


def _print_paused(request: dict, thread_id: str) -> None:
    print(f"  paused    benign verdict on {request['title']!r} ({request['severity']}), waiting for a person")
    for claim in request["claims"]:
        print(f"            - {claim}")
    print(f"  thread    {thread_id}")
    print(f"            hubtriage resume {thread_id} approve|reject")


def cmd_triage(args) -> int:
    case = cases.Case(Path(args.case).name, Path(args.case), {})
    if args.engine == "graph":
        judge = _judge(args.judge, case.directory) or llm.recorded(case.directory / "model_output.json")
        store_path = Path(args.graph_dir) / f"{case.name}-{uuid.uuid4().hex[:6]}" / "case.db"
        result = _graph_triage(args, case.finding, Cassette(case.directory / "cassette"), judge,
                               store_path=store_path, mode="replay")
        if result is not None:
            _print_decision(result)
            print(json.dumps(result.update, indent=2))
        return 0
    outcome = cases.run(case, _judge(args.judge, case.directory))
    _print_decision(outcome.result)
    print(json.dumps(outcome.result.update, indent=2))
    return 0


def cmd_pull(args) -> int:
    import boto3

    from .clients import AwsClient

    session = boto3.Session()
    securityhub = session.client("securityhub", region_name=args.region)
    judge = None if args.record_only else llm.from_env()
    live = AwsClient(enrich_role=args.enrich_role, session=session)
    seen = skipped = 0
    for count, raw in enumerate(hub.new_findings(securityhub, args.product, args.resource_id), start=1):
        if count > args.limit:
            break
        seen += 1
        try:
            with cases.untouched_if_unenriched(cases.case_dir(raw, args.out)):
                _pull_one(args, raw, securityhub, live, judge)
        except EnrichRoleUnavailable as e:
            # An expired login can first show up here; main says how to sign in again.
            if e.__cause__ is not None and needs_login(e.__cause__):
                raise e.__cause__
            # One account may have no enrich role (the organization's management account has
            # none), so the others still run. The exit status says something was left out.
            skipped += 1
            print(f"skipped, not recorded: {Finding.from_asff(raw).title}: {e}", file=sys.stderr)
    if not skipped:
        return 0
    if skipped == seen:
        print(f"nothing pulled: the enrich role could not be assumed for any of {seen} finding(s)."
              " Check AWS_PROFILE: only the agent's role may assume it.", file=sys.stderr)
    else:
        print(f"{skipped} of {seen} finding(s) skipped: enrich role unavailable", file=sys.stderr)
    return 1


def _pull_one(args, raw: dict, securityhub, live_client, judge) -> None:
    if args.record_only:
        directory, collected = cases.record_evidence(raw, args.out, live_client)
        print(f"{directory}  {Finding.from_asff(raw).title}")
        for c in collected:
            print(f"  {c.lookup.service}:{c.lookup.operation}  {c.error or f'{len(c.record_ids)} {c.kind}'}")
        return
    if args.engine == "graph":
        finding = Finding.from_asff(raw)
        directory = _graph_case_dir(raw, args.out)
        print(finding.title)
        result = _graph_triage(args, finding, Recorder(live_client, directory / "cassette"), judge,
                               store_path=directory / "case.db", mode="live",
                               send=args.write_back, region=args.region)
        if result is not None:
            _print_decision(result)
            if result.sent:
                print("  written back to Security Hub")
        print()
        return
    result = require_answer(cases.record(raw, args.out, live_client, judge))
    print(result.finding.title)
    _print_decision(result)
    if args.write_back:
        hub.write_back(securityhub, result.update)
        print("  written back to Security Hub")
    print()


def _graph_case_dir(raw: dict, out: str | Path) -> Path:
    """A fresh case directory, as cases.record leaves one; the graph writes the rest."""
    directory = cases.case_dir(raw, out)
    directory.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(directory / "cassette", ignore_errors=True)
    for leftover in directory.glob("case.db*"):
        leftover.unlink()
    (directory / "finding.json").write_text(json.dumps(raw, indent=2, default=str) + "\n")
    return directory


def cmd_paused(args) -> int:
    graph = _graph()
    with graph.checkpointer(args.graph_db) as saver:
        waiting = graph.paused(graph.build_graph(None, None, checkpointer=saver))
    for item in waiting:
        print(f"{item['thread_id']}  {item['severity']:8} {item['title']}  (account {item['account_id']})")
        for claim in item["claims"]:
            print(f"    - {claim}")
    print(f"{len(waiting)} waiting")
    return 0


def cmd_resume(args) -> int:
    graph = _graph()
    with graph.checkpointer(args.graph_db) as saver:
        g = graph.build_graph(None, None, _securityhub_factory(args.region), checkpointer=saver)
        try:
            result = graph.resume(g, args.thread, args.decision)
        except LookupError as e:
            raise SystemExit(str(e)) from e
    print(result.finding.title)
    _print_decision(result)
    print("  written back to Security Hub" if result.sent else "  not written back (the triage was not started with --write-back)")
    return 0


def cmd_scrub(args) -> int:
    from .scrub import ScrubLeft, scrub_case

    try:
        counts = scrub_case(args.case, args.out, args.name)
    except ScrubLeft as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    # It must still replay: the plan for the scrubbed finding has to find every answer it needs.
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "check.db")
        try:
            evidence.collect(store, Cassette(Path(args.out) / "cassette"), Finding.load(Path(args.out) / "finding.json"))
        finally:
            store.close()
    print(f"{args.out}: replaced " + ", ".join(f"{n} {kind}" for kind, n in sorted(counts.items())))
    print("Names are not found by pattern: run the privacy audit on it and read it before it goes anywhere.")
    return 0


def cmd_consume(args) -> int:
    if not args.queue_url:
        raise SystemExit("no queue: pass --queue-url or set HUBTRIAGE_QUEUE_URL"
                         " (terraform output findings_queue_url in terraform/10-security)")
    import boto3

    from .clients import AwsClient

    session = boto3.Session()
    securityhub = session.client("securityhub", region_name=args.region)
    judge = llm.from_env()
    live = AwsClient(enrich_role=args.enrich_role, session=session)
    answered: dict[str, datetime] = {}

    def record(current: dict):
        with cases.untouched_if_unenriched(cases.case_dir(current, args.out)):
            return cases.record(current, args.out, live, judge)

    def handle(raw: dict) -> None:
        result = consumer.triage_new(
            securityhub,
            raw,
            record,
            write_back=args.write_back,
            product=args.product,
            answered=answered,
        )
        if result is not None:
            print(result.finding.title)
            _print_decision(result)
            print()

    sqs = session.client("sqs", region_name=args.region)
    try:
        tally = consumer.drain(sqs, args.queue_url, handle, delete=args.write_back, follow=args.follow)
    except EnrichRoleUnavailable as e:
        print(f"stopped, nothing deleted for this finding: {e}", file=sys.stderr)
        return 1
    print(f"{tally.messages} message(s), {tally.failed} left on the queue")
    if tally.refused and tally.failed == tally.messages:
        print("nothing triaged: if these accounts should have the enrich role, check AWS_PROFILE:"
              " only the agent's role may assume it.", file=sys.stderr)
    return 1 if tally.failed else 0


def _evidence_bucket(session, given: str | None, region: str) -> str:
    if given:
        return given
    return live.evidence_bucket(session.client("sts", region_name=region).get_caller_identity()["Account"])


def cmd_fetch(args) -> int:
    import boto3

    session = boto3.Session()
    s3 = session.client("s3", region_name=args.region)
    bucket = _evidence_bucket(session, args.bucket, args.region)
    found = archive.runs(s3, bucket, args.finding)
    if not found:
        print(f"no case kept for {archive.short_id(args.finding)} in {bucket}", file=sys.stderr)
        return 1
    if args.list:
        for prefix in found:
            print(archive.run_name(prefix))
        return 0
    chosen = [p for p in found if args.run in (None, archive.run_name(p), p)]
    if not chosen:
        print(f"no run {args.run!r}; `hubtriage fetch {args.finding} --list` names them", file=sys.stderr)
        return 1
    directory = archive.fetch(s3, bucket, chosen[-1], Path(args.out) / archive.run_name(chosen[-1]))
    print(directory)
    result = archive.check(directory)
    if result.ok:
        print(f"  ledger intact, head {result.head[:16]} is the one the finding's note names")
    for problem in result.problems:
        print(f"  {problem}")
    print(f"  replay:  hubtriage triage {directory}")
    print(f"  fixture: hubtriage scrub {directory} fixtures/recorded/<name>")
    return 0 if result.ok else 1


def cmd_check_iam(args) -> int:
    import boto3

    session = boto3.Session()
    securityhub = session.client("securityhub", region_name=args.region)
    raw = hub.read(securityhub, args.finding_id)
    probes = guardrails.check(securityhub, raw)
    probes += guardrails.evidence_probes(
        session.client("s3", region_name=args.region), _evidence_bucket(session, args.evidence_bucket, args.region)
    )
    for probe in probes:
        print(f"{'ok  ' if probe.ok else 'FAIL'} {probe.name:28} expected {probe.expected}, got {probe.got}")
    failed = sum(not probe.ok for probe in probes)
    print(f"{len(probes) - failed}/{len(probes)} as expected")
    return 1 if failed else 0


def cmd_status(args) -> int:
    import boto3

    lines = live.status(boto3.Session(), args.region)
    for line in lines:
        print(f"{'ok  ' if line.ok else 'FAIL'} {line.name:22} {line.value}")
    return 0 if all(line.ok for line in lines) else 1


def cmd_lab(args) -> int:
    import boto3

    # The caller's AWS_PROFILE is the security account; the instance is in workload.
    security = boto3.Session()
    workload = boto3.Session(profile_name=args.workload_profile)
    lines = lab.lab(
        security.client("guardduty", region_name=args.region),
        workload.client("ec2", region_name=args.region),
        args.instance,
    )
    for line in lines:
        print(f"{line.name:28} {line.value}")
    return 0


def cmd_sample(args) -> int:
    import boto3

    session = boto3.Session()
    live.generate_samples(session.client("guardduty", region_name=args.region), args.type)
    print("sample findings generated")
    if not args.wait:
        return 0
    arrived = live.wait_for_queue(session.client("sqs", region_name=args.region), args.wait)
    print(f"{arrived} message(s) on the queue" if arrived else "nothing arrived in time")
    return 0 if arrived else 1


def cmd_test_alert(args) -> int:
    import boto3

    live.test_alert(boto3.Session().client("cloudwatch", region_name=args.region))
    print("alarm forced; one email should arrive shortly")
    return 0


def cmd_models(args) -> int:
    import boto3
    from botocore.exceptions import ClientError

    session = boto3.Session()
    try:
        ids = models.callable_candidates(session.client("bedrock", region_name=args.region), args.match)
    except ClientError as e:
        print(f"could not list models in {args.region}: {e}", file=sys.stderr)
        return 1
    if not ids:
        print(f"no active on-demand text model in {args.region} matches", file=sys.stderr)
        return 1
    runtime = session.client("bedrock-runtime", region_name=args.region)
    width = max(map(len, ids))
    answered = 0
    for model_id in ids:
        found = models.probe(runtime, model_id)
        answered += found.result == models.OK
        # Flushed: a slow or throttled model should not hide the ones already asked.
        print(f"{model_id:{width}}  {found.result}", flush=True)
    print(f"{answered} of {len(ids)} callable in {args.region}")
    return 0 if answered else 1


def cmd_answers(args) -> int:
    for path in sorted(Path(args.directory).glob("*.json")):
        print(path.stem)
        try:
            model = verdict.parse(path.read_text(encoding="utf-8"))
        except verdict.VerdictError as e:
            print(f"  {e}\n")
            continue
        print(f"  {model.verdict}, {len(model.claims)} claim(s)\n  {model.summary}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hubtriage", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("demo", help="run the labeled set offline and check each case")
    p.add_argument("--fixtures", default=FIXTURES)
    p.add_argument("-v", "--verbose", action="store_true", help="print each write-back request")
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("eval", help="verdict accuracy and gate refusals over the labeled set")
    p.add_argument("--fixtures", default=FIXTURES)
    p.add_argument("--judge", default="recorded",
                   help="recorded (default), env, or answers:<dir> to re-score answers kept with --answers")
    p.add_argument("--save-answers", action="store_true", help="keep live answers as recordings")
    p.add_argument("--answers", help="also write each model answer to this directory, to read")
    p.add_argument("--json", help="also write the summary here")
    p.set_defaults(fn=cmd_eval)

    p = sub.add_parser("plan", help="the lookups a finding raises")
    p.add_argument("finding")
    p.set_defaults(fn=cmd_plan)

    p = sub.add_parser("records", help="the records a case's model sees")
    p.add_argument("case")
    p.add_argument("--kind")
    p.set_defaults(fn=cmd_records)

    graph_db = os.environ.get("HUBTRIAGE_GRAPH_DB", "runs/graph.db")

    def add_engine(p) -> None:
        p.add_argument("--engine", choices=["pipeline", "graph"], default="pipeline",
                       help="graph: the LangGraph engine (pip install 'hubtriage[graph]'), which"
                       " pauses before a dismissal; pipeline is the default")
        p.add_argument("--graph-db", default=graph_db, help="the graph engine's checkpoints (default runs/graph.db)")

    p = sub.add_parser("triage", help="triage one case directory")
    p.add_argument("case")
    p.add_argument("--judge", default="recorded")
    p.add_argument("--graph-dir", default="runs/graph", help="where the graph engine keeps a case's records")
    add_engine(p)
    p.set_defaults(fn=cmd_triage)

    p = sub.add_parser("paused", help="graph engine: triages waiting at a dismissal")
    p.add_argument("--graph-db", default=graph_db)
    p.set_defaults(fn=cmd_paused)

    p = sub.add_parser("resume", help="graph engine: approve or reject a paused dismissal")
    p.add_argument("thread", help="the thread id `hubtriage paused` lists")
    p.add_argument("decision", choices=["approve", "reject"])
    p.add_argument("--graph-db", default=graph_db)
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.set_defaults(fn=cmd_resume)

    p = sub.add_parser("pull", help="live: triage new findings and record each as a case")
    p.add_argument("--out", default="recordings")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.add_argument("--product", default="GuardDuty")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--resource-id", help="only findings about this resource, like an instance id i-...")
    p.add_argument("--enrich-role", default="hubtriage-enrich")
    p.add_argument("--write-back", action="store_true", help="send each verdict to Security Hub")
    p.add_argument("--record-only", action="store_true",
                   help="keep the finding and AWS's answers, ask no model, write nothing back")
    add_engine(p)
    p.set_defaults(fn=cmd_pull)

    p = sub.add_parser("scrub", help="copy a recorded case with every real identifier replaced")
    p.add_argument("case")
    p.add_argument("out")
    p.add_argument("--name", action="append", default=[],
                   help="a name to replace wherever it appears (a sign-in name, a person); repeatable")
    p.set_defaults(fn=cmd_scrub)

    p = sub.add_parser("outgoing", help="the scrubbed prompt HUBTRIAGE_CLAUDE_LIVE would send for a case;"
                       " asks no model")
    p.add_argument("case", help="a case directory, e.g. one `pull --record-only` wrote")
    p.add_argument("--name", action="append", default=[],
                   help="one more word to scrub, as in HUBTRIAGE_SCRUB_NAMES; repeatable")
    p.add_argument("--map", action="store_true", help="also list each placeholder and its real value, on stderr")
    p.set_defaults(fn=cmd_outgoing)

    p = sub.add_parser("consume", help="live: triage findings from the SQS queue")
    p.add_argument("--queue-url", default=os.environ.get("HUBTRIAGE_QUEUE_URL"))
    p.add_argument("--out", default="recordings")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.add_argument("--product", default="GuardDuty")
    p.add_argument("--enrich-role", default="hubtriage-enrich")
    p.add_argument("--follow", action="store_true", help="keep waiting when the queue is empty")
    p.add_argument(
        "--write-back",
        action="store_true",
        help="send each verdict and delete its message; without it, messages stay on the queue"
        " and each run counts toward the dead-letter limit of three receives",
    )
    p.set_defaults(fn=cmd_consume)

    p = sub.add_parser("check-iam", help="live: try every write the agent must be refused")
    p.add_argument("--finding-id", required=True, help="a GuardDuty sample; anything else is refused")
    p.add_argument("--evidence-bucket", default=os.environ.get("HUBTRIAGE_EVIDENCE_BUCKET"),
                   help="default hubtriage-evidence-<this account>")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.set_defaults(fn=cmd_check_iam)

    p = sub.add_parser("fetch", help="live: bring a hosted triage's case back from the evidence bucket")
    p.add_argument("finding", help="the finding's id, or its last part as case directories are named")
    p.add_argument("--run", help="one triage of it, as --list names them; default the latest")
    p.add_argument("--list", action="store_true", help="list the finding's kept triages, oldest first")
    p.add_argument("--out", default="recordings")
    p.add_argument("--bucket", default=os.environ.get("HUBTRIAGE_EVIDENCE_BUCKET"),
                   help="default hubtriage-evidence-<this account>")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.set_defaults(fn=cmd_fetch)

    region = os.environ.get("AWS_REGION", "us-east-1")
    p = sub.add_parser("status", help="live: read-only health of the security account")
    p.add_argument("--region", default=region)
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("lab", help="live: is the stage-21 lab up, and is GuardDuty seeing it")
    p.add_argument("--instance", required=True, help="the lab instance id, i-...")
    p.add_argument("--workload-profile", default=os.environ.get("HUBTRIAGE_WORKLOAD_PROFILE", "hubtriage-workload"),
                   help="AWS profile for the workload account; AWS_PROFILE is the security account")
    p.add_argument("--region", default=region)
    p.set_defaults(fn=cmd_lab)

    p = sub.add_parser("sample", help="live: generate GuardDuty sample findings")
    p.add_argument("--type", action="append", help="a finding type; repeatable")
    p.add_argument("--wait", type=float, default=0, help="seconds to wait for them on the queue")
    p.add_argument("--region", default=region)
    p.set_defaults(fn=cmd_sample)

    p = sub.add_parser("test-alert", help="live: send one test email through the alarm")
    p.add_argument("--region", default=region)
    p.set_defaults(fn=cmd_test_alert)

    p = sub.add_parser("models", help="live: which Bedrock models this account can call (each gets a"
                       " tiny fixed prompt)")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--match", action="append", default=[],
                   help="only ids containing this, e.g. nova; repeatable")
    p.set_defaults(fn=cmd_models)

    p = sub.add_parser("answers", help="what each saved model answer said")
    p.add_argument("directory")
    p.set_defaults(fn=cmd_answers)

    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except Exception as e:
        if not needs_login(e):
            raise
        profile = os.environ.get("AWS_PROFILE", "<profile>")
        print(f"AWS login needed ({e}). Sign in and run again:\n  aws sso login --profile {profile}",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
