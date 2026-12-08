"""The agent as an AWS Lambda function, fed by the findings queue.

`hubtriage consume` on a laptop, without the laptop. Lambda's event source mapping
receives messages from the queue and hands them over; the function answers with
the ones that failed (ReportBatchItemFailures), and Lambda deletes the rest. So the
consumer's one rule holds unchanged: a message is deleted only once every finding
in it has been answered (`consumer.handle_body` decides, for both).

Two kinds of failure, told apart the same way `drain` tells them apart:

- About one message: not a findings event, a finding the hub would not take, an
  account with no enrich role (the management account). It is reported as a batch
  item failure; SQS retries it and, after its receives, parks it in the dead-letter
  queue, whose alarm emails.
- Not about the message (`consumer.stops_the_run`: no model answered, AWS
  unreachable or throttling, the agent's role refused): the invocation raises, so
  the whole batch goes back on the queue and the function's error alarm emails.
  A message already answered in the same batch is kept: the rest are reported as
  failures instead, and the next invocation meets the same failure first.

Credentials: the execution role can take messages off the queue, write this
function's logs and assume hubtriage-agent, nothing else. Everything a triage does
(read and write findings, assume hubtriage-enrich, call Bedrock) is done as
hubtriage-agent, so the function can do no more than the agent can, denies
included, and `hubtriage check-iam` proves its limits too.

Records: a function's disk does not outlive the invocation. The case directory a
local run keeps (cassette, ledger, prompt) is written to a temporary directory and
copied to the evidence bucket (archive.py) before the verdict is written back;
each verdict is also logged as one JSON line (see `verdict_record`), with where
its case went. That order means no note in Security Hub names a ledger that was
not kept. If the copy fails, nothing is written back and the invocation raises
(`archive.EvidenceNotSaved` stops the run): the finding stays NEW and its message
goes back on the queue, to be triaged afresh, under its own keys, on a later
receive or from the dead-letter queue. The copy is made with the function's own
role, not the agent's: the agent can neither write nor read the bucket.

Configured by terraform/10-security:

    HUBTRIAGE_AGENT_ROLE_ARN  the role every triage runs as
    HUBTRIAGE_EVIDENCE_BUCKET where each triage's case directory is kept
    HUBTRIAGE_LLM             must be "bedrock": no public model API is called from here
    HUBTRIAGE_BEDROCK_MODEL   the model id; HUBTRIAGE_BEDROCK_TIMEOUT, seconds per reply
    HUBTRIAGE_ENRICH_ROLE     default hubtriage-enrich
    HUBTRIAGE_PRODUCT         default GuardDuty
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from . import archive, cases, consumer, llm
from .triage import Result, require_answer

# A message is not started with less than this left: a timeout would cost the whole
# batch's report, and the answered messages in it would be triaged again.
STOP_MARGIN_MS = 60_000
SESSION_SECONDS = 900


class Misconfigured(RuntimeError):
    pass


def settings(env: Mapping[str, str]) -> dict:
    """The function's configuration, refused unless it can only reach Bedrock."""
    if env.get("HUBTRIAGE_LLM", "").strip() != "bedrock":
        raise Misconfigured("the function only calls Bedrock: set HUBTRIAGE_LLM=bedrock")
    required = ("HUBTRIAGE_AGENT_ROLE_ARN", "HUBTRIAGE_BEDROCK_MODEL", "HUBTRIAGE_EVIDENCE_BUCKET")
    missing = [k for k in required if not env.get(k)]
    if missing:
        raise Misconfigured(f"not set: {', '.join(missing)}")
    return {
        "role_arn": env["HUBTRIAGE_AGENT_ROLE_ARN"],
        "model": env["HUBTRIAGE_BEDROCK_MODEL"],
        "evidence_bucket": env["HUBTRIAGE_EVIDENCE_BUCKET"],
        "enrich_role": env.get("HUBTRIAGE_ENRICH_ROLE") or "hubtriage-enrich",
        "product": env.get("HUBTRIAGE_PRODUCT") or "GuardDuty",
        "region": env.get("AWS_REGION") or "us-east-1",
    }


def agent_session(sts: Any, role_arn: str, name: str, make_session: Callable[..., Any] | None = None) -> Any:
    """A boto3 session as the agent's role. A refusal here is raised: nothing can be triaged."""
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=name[:64], DurationSeconds=SESSION_SECONDS)[
        "Credentials"
    ]
    if make_session is None:
        import boto3

        make_session = boto3.Session
    return make_session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def verdict_record(result: Result, model: str) -> dict:
    """What stays of a triage once the function's disk is gone, as one log line.

    The admitted and refused claims, the model's own answer and the note as written
    back. The evidence (the AWS answers the claims were checked against, and the
    ledger the note's hash points at) is in the evidence bucket, where `keeper` puts
    it, with this record as verdict.json.
    """
    d, f = result.decision, result.finding
    return {
        "event": "verdict",
        "finding_id": f.id,
        "account_id": f.account_id,
        "title": f.title,
        "severity": f.severity,
        "verdict": d.verdict,
        "model_verdict": d.model_verdict,
        "model": model,
        "reason": d.reason,
        "admitted": [o.claim.text for o in d.admitted],
        "refused": [{"claim": o.claim.text, "why": o.reason.split("; available:")[0]} for o in d.refused],
        "note": result.update.get("Note", {}).get("Text", ""),
        "ledger": result.update.get("UserDefinedFields", {}).get("hubtriage_ledger", ""),
        "answer": result.answer,
    }


def process(
    records: list[dict],
    handle: Callable[[dict], None],
    *,
    remaining_ms: Callable[[], int],
    log: Callable[[dict], None],
) -> dict:
    """One batch from the event source mapping, as a partial batch response."""
    failed: list[str] = []
    answered = 0
    tally = consumer.Tally()

    def note(text: str) -> None:
        log({"event": "left_on_queue", "detail": text})

    for i, record in enumerate(records):
        rest = [r["messageId"] for r in records[i:]]
        if remaining_ms() < STOP_MARGIN_MS:
            log({"event": "out_of_time", "left_on_queue": len(rest)})
            failed += rest
            break
        tally.messages += 1
        try:
            ok = consumer.handle_body(record["body"], handle, tally, note)
        except Exception as e:
            if not answered:
                raise  # the batch goes back whole, and the error alarm sees it
            log({"event": "stopped", "error": f"{type(e).__name__}: {e}", "left_on_queue": len(rest)})
            failed += rest
            break
        if ok:
            answered += 1
        else:
            failed.append(record["messageId"])
    return {"batchItemFailures": [{"itemIdentifier": m} for m in failed]}


def emit(record: dict) -> None:
    """One JSON object per line: CloudWatch Logs Insights reads its fields as they are."""
    print(json.dumps(record, default=str), flush=True)


Keep = Callable[[Path, Result], str]


def keeper(s3: Any, bucket: str, model: str) -> Keep:
    """Copy a finished case directory to the evidence bucket; returns where it went.

    `s3` is the function's own client, not the agent's: only the function's role may
    write there, and only new objects.
    """

    def keep(directory: Path, result: Result) -> str:
        prefix = archive.run_prefix(result.finding.id)
        archive.complete(directory, result.prompt, verdict_record(result, model))
        archive.save(s3, bucket, directory, prefix)
        return f"s3://{bucket}/{prefix}"

    return keep


def triage_handle(
    session: Any, env: Mapping[str, str], config: dict, out: str, log: Callable[[dict], None], keep: Keep
) -> Callable[[dict], None]:
    """The per-finding step of `hubtriage consume --write-back`, as the agent's session.

    The case is kept before `consumer.triage_new` writes the verdict back, and only
    once a model has answered: a run that will be retried keeps nothing.
    """
    from .clients import AwsClient

    securityhub = session.client("securityhub", region_name=config["region"])
    judge = llm.from_env(env, session=session)
    live = AwsClient(enrich_role=config["enrich_role"], session=session)
    answered: dict[str, datetime] = {}
    kept: dict[str, str] = {}

    def record(current: dict) -> Result:
        directory = cases.case_dir(current, out)
        with cases.untouched_if_unenriched(directory):
            result = require_answer(cases.record(current, out, live, judge))
        kept[result.finding.id] = keep(directory, result)
        return result

    def handle(raw: dict) -> None:
        result = consumer.triage_new(
            securityhub, raw, record, write_back=True, product=config["product"], answered=answered,
            log=lambda text: log({"event": "skipped", "detail": text}),
        )
        if result is not None:
            log({**verdict_record(result, config["model"]), "evidence": kept.pop(result.finding.id, "")})

    return handle


def handler(event: dict, context: Any) -> dict:
    import boto3

    config = settings(os.environ)
    session = agent_session(
        boto3.client("sts", region_name=config["region"]), config["role_arn"],
        f"lambda-{context.aws_request_id}",
    )
    # The function's own credentials, not the agent's: see keeper.
    keep = keeper(boto3.client("s3", region_name=config["region"]), config["evidence_bucket"], config["model"])
    with tempfile.TemporaryDirectory(prefix="hubtriage-") as out:
        handle = triage_handle(session, os.environ, config, out, emit, keep)
        return process(event["Records"], handle, remaining_ms=context.get_remaining_time_in_millis, log=emit)
