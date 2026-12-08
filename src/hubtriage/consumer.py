"""Taking findings off the queue, one message at a time.

EventBridge puts each "Security Hub Findings - Imported" event on an SQS queue,
which has a dead-letter queue behind it. SQS has no "failed" call: a message that
is received and not deleted comes back when its visibility timeout ends, and
after three receives SQS moves it to the dead-letter queue. So the whole error
policy here is one rule, which is to delete a message only once its findings have
been answered. Anything that goes wrong leaves it on the queue.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from . import hub
from .archive import EvidenceNotSaved
from .clients import EnrichRoleUnavailable, is_unavailable, needs_login
from .findings import Finding
from .triage import NoModelAnswered, Result, require_answer

# Long enough for a slow local model and a failover to the next host. The queue's
# own default is shorter, and a message that came back mid-triage would be triaged
# twice at once.
VISIBILITY_SECONDS = 900
WAIT_SECONDS = 20
# With the enrich role never yet assumed, this many refused findings, or refusals from two
# accounts, mean the caller is wrong, and going on would spend every message's receives.
REFUSALS_BEFORE_STOP = 5


class BadMessage(ValueError):
    pass


def findings_in(body: str) -> list[dict]:
    try:
        event = json.loads(body)
        findings = event["detail"]["findings"]
    except (ValueError, KeyError, TypeError) as e:
        raise BadMessage(f"not a Security Hub event: {e}") from e
    if not isinstance(findings, list) or not findings:
        raise BadMessage("event carries no findings")
    return findings


@dataclass
class Tally:
    messages: int = 0
    failed: int = 0
    refused: int = 0  # findings whose account would not give the enrich role
    refusing: set[str] = field(default_factory=set)  # those accounts


def _refused(tally: Tally, e: EnrichRoleUnavailable, log: Callable[[str], None]) -> None:
    """Count a finding that could not be enriched, or raise if the whole run should stop."""
    cause = e.__cause__
    if cause is not None and needs_login(cause):
        raise cause
    if cause is not None and is_unavailable(cause):  # no network, throttled: AWS refused nothing
        raise e
    tally.refused += 1
    tally.refusing.add(e.account_id)
    if not e.after_success and (len(tally.refusing) > 1 or tally.refused >= REFUSALS_BEFORE_STOP):
        raise e
    log(f"left on the queue: {e}")


def stops_the_run(error: Exception) -> bool:
    """A failure that is not about the message: going on would spend every message's receives.

    The hosted agent's evidence bucket refusing a write is one: every finding would
    meet it, so the run stops before any of them is written back without its case.
    """
    return (
        is_unavailable(error) or needs_login(error) or isinstance(error, (NoModelAnswered, EvidenceNotSaved))
    )


def handle_body(
    body: str, handle: Callable[[dict], None], tally: Tally, log: Callable[[str], None] = print
) -> bool:
    """Run every finding in one message. True means all were answered and it may be deleted.

    A failure in this message counts in `tally` and returns False, so it stays on the
    queue. A failure that `stops_the_run` is raised. Shared by `drain` and the Lambda
    function, so the hosted agent and the local one delete under the same rule.
    """
    refused_before = tally.refused
    try:
        for raw in findings_in(body):
            try:
                handle(raw)
            except EnrichRoleUnavailable as e:
                _refused(tally, e, log)  # the event's other findings still run
    except Exception as e:  # noqa: BLE001 - whatever it was, SQS retries, then parks it
        if stops_the_run(e):
            raise
        tally.failed += 1
        log(f"left on the queue: {type(e).__name__}: {e}")
        return False
    if tally.refused > refused_before:
        tally.failed += 1
        return False
    return True


def drain(
    sqs: Any,
    queue_url: str,
    handle: Callable[[dict], None],
    *,
    delete: bool = True,
    follow: bool = False,
    log: Callable[[str], None] = print,
) -> Tally:
    """Handle messages until the queue is empty, or for as long as it runs with `follow`.

    A failure in one message is logged and the next one still runs. A failure that
    is not about the message (see `is_unavailable`, or no model answering) stops the
    run: no network or an expired login should not use up every message's three
    receives.

    An account that will not give the enrich role (the organization's management
    account has none) fails only its own finding: the message stays on the queue for
    SQS to retry and then dead-letter. If the role has not been assumed anywhere and
    the refusals point at the caller instead (see `REFUSALS_BEFORE_STOP`), the run stops.
    """
    tally = Tally()
    while True:
        messages = sqs.receive_message(
            QueueUrl=queue_url,
            MaxNumberOfMessages=1,
            WaitTimeSeconds=WAIT_SECONDS,
            VisibilityTimeout=VISIBILITY_SECONDS,
        ).get("Messages", [])
        if not messages:
            if follow:
                continue
            return tally
        message = messages[0]
        tally.messages += 1
        if handle_body(message["Body"], handle, tally, log) and delete:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])


def triage_new(
    securityhub: Any,
    raw: dict,
    run: Callable[[dict], Result],
    *,
    write_back: bool = True,
    product: str | None = "GuardDuty",
    answered: dict[str, datetime] | None = None,
    log: Callable[[str], None] = print,
) -> Result | None:
    """Triage one finding from an event if it still needs it. None means nothing to do.

    `answered` holds when this run wrote each finding back. The hub can go on
    returning a finding as NEW for a minute or more after that write, so its own
    answer is not enough to catch a second delivery. An event from after the
    write is not one: someone has set the finding back to NEW.
    """
    finding = Finding.from_asff(raw)
    # The event rule matches if any finding in the event does, so each is checked.
    if product and raw.get("ProductName") != product:
        log(f"skipped, not {product}: {finding.title}")
        return None
    if answered is not None and finding.id in answered:
        sent = hub.processed_at(raw)
        if sent is None or sent <= answered[finding.id]:
            log(f"skipped, answered in this run: {finding.title}")
            return None
    current = hub.still_new(securityhub, finding.id, finding.product_arn, event=raw)
    if current is None:
        log(f"skipped, already handled: {finding.title}")
        return None
    result = require_answer(run(current))
    if write_back:
        hub.write_back(securityhub, result.update)
        if answered is not None:
            answered[finding.id] = datetime.now(timezone.utc)
    return result
