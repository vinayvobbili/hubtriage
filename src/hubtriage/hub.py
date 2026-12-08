"""Reading new findings from Security Hub and writing verdicts back.

These run from the security account, which is the delegated administrator: it
sees every member account's findings, and BatchUpdateFindings from the
administrator can update any of them. A member account can only update its own.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Callable, Iterator

NEW_ACTIVE = {
    "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
}


def new_findings(
    securityhub: Any, product_name: str | None = "GuardDuty", resource_id: str | None = None
) -> Iterator[dict]:
    """New active findings; `resource_id` keeps those about one resource, like an instance id.

    The hub's ResourceId filter takes no substring, and a resource's Id is its ARN (which carries
    the account), so the match is made here: the id is the ARN's last part, or the whole Id.
    """
    filters = dict(NEW_ACTIVE)
    if product_name:
        filters["ProductName"] = [{"Value": product_name, "Comparison": "EQUALS"}]
    for page in securityhub.get_paginator("get_findings").paginate(Filters=filters):
        for found in page["Findings"]:
            if not resource_id or any(
                r.get("Id", "").rsplit("/", 1)[-1] == resource_id for r in found.get("Resources", [])
            ):
                yield found


class NotInHub(LookupError):
    pass


# The import event can arrive before GetFindings can return the finding: on the
# first real run a finding was still missing 54 seconds after its event. Waiting
# here beats leaving the message for the queue to redeliver, which costs one of its
# three receives and a full visibility timeout.
READ_ATTEMPTS = 12
READ_WAIT_SECONDS = 15


class HubBehind(RuntimeError):
    pass


def processed_at(doc: dict) -> datetime | None:
    """When Security Hub last took a write to this finding.

    BatchUpdateFindings moves ProcessedAt and leaves UpdatedAt, which is the
    product's, so this is the field that orders two copies of a finding.
    """
    stamp = doc.get("ProcessedAt")
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")) if stamp else None


def _waiting(doc: dict) -> bool:
    return doc.get("Workflow", {}).get("Status") == "NEW" and doc.get("RecordState") == "ACTIVE"


def read(
    securityhub: Any,
    finding_id: str,
    product_arn: str | None = None,
    *,
    behind: Callable[[dict], bool] = lambda doc: False,
    attempts: int = READ_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """One finding as the hub has it now, allowing for the delay after a write.

    A new import can be missing for a while, and a changed finding can still read
    as it was; `behind` says that a copy is too old to use.
    """
    filters = {"Id": [{"Value": finding_id, "Comparison": "EQUALS"}]}
    if product_arn:
        filters["ProductArn"] = [{"Value": product_arn, "Comparison": "EQUALS"}]
    for attempt in range(attempts):
        found = securityhub.get_findings(Filters=filters, MaxResults=1)["Findings"]
        if found and not behind(found[0]):
            return found[0]
        if attempt + 1 < attempts:
            sleep(READ_WAIT_SECONDS)
    if found:
        raise HubBehind(f"the hub still has an older copy than the event: {finding_id}")
    raise NotInHub(finding_id)


def still_new(
    securityhub: Any,
    finding_id: str,
    product_arn: str,
    *,
    event: dict | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict | None:
    """The finding as the hub has it now, or None once it is no longer waiting for triage.

    A queued event is a copy from when it was sent. By the time it is read, the
    agent may already have answered (SQS can deliver a message twice) or a person
    may have closed the finding, and neither should be overwritten.

    The hub's reads also lag its writes. A finding set back to NEW can still read
    as NOTIFIED when its `event` arrives, so a "handled" copy older than a NEW
    event is read again, and raises `HubBehind` if it never catches up. A
    duplicate delivery finds a copy newer than its event and is not held.
    """
    sent = processed_at(event) if event and _waiting(event) else None

    def behind(doc: dict) -> bool:
        seen = processed_at(doc)
        return not _waiting(doc) and sent is not None and seen is not None and seen < sent

    doc = read(securityhub, finding_id, product_arn, behind=behind, sleep=sleep)
    return doc if _waiting(doc) else None


class WriteBackFailed(RuntimeError):
    pass


def write_back(securityhub: Any, update: dict) -> dict:
    """Send one update. A finding the hub would not take is an error, not a warning.

    BatchUpdateFindings returns 200 even when it changed nothing - per-finding
    failures come back in UnprocessedFindings - so success has to be read, not
    assumed from the absence of an exception.
    """
    response = securityhub.batch_update_findings(**update)
    if response.get("UnprocessedFindings"):
        raise WriteBackFailed(str(response["UnprocessedFindings"]))
    return response
