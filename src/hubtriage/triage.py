"""One finding, end to end: evidence, prompt, verdict, gate, write-back request."""

from __future__ import annotations

from dataclasses import dataclass

from witness.store import Store

from . import evidence as ev
from . import prompt, verdict
from .clients import Client
from .findings import Finding
from .llm import Judge, Withheld, may_dismiss
from .writeback import build_update


@dataclass
class Result:
    finding: Finding
    evidence: ev.Evidence
    prompt: str
    answer: str
    decision: verdict.Decision
    update: dict
    # Not sent to the model because it could not be scrubbed (llm.Withheld): needs_human, and
    # written back as such, since asking again would end the same way.
    withheld: bool = False


class NoModelAnswered(RuntimeError):
    """No judge answered. Nothing was concluded, so a live finding has to stay open."""


def withheld_decision(e: Withheld) -> verdict.Decision:
    return verdict.Decision(verdict.NEEDS_HUMAN, None, "", reason=str(e))


def require_answer(result: Result) -> Result:
    """For live findings. Writing back would take the finding out of NEW, and the agent
    only picks up NEW, so a model outage would quietly end its triage for good."""
    if not result.answer and not result.withheld and result.decision.verdict != verdict.SAMPLE:
        raise NoModelAnswered(result.decision.reason or "the model's answer was empty")
    return result


def triage(
    store: Store, client: Client, judge: Judge, finding: Finding, *, mode: str = "replay"
) -> Result:
    if finding.is_sample:
        # Decided by GuardDuty's own mark: no lookup, no model, no one emailed.
        evidence = ev.Evidence(finding_record_id=ev.ingest_finding(store, finding))
        decision = verdict.Decision(verdict.SAMPLE, None, "", reason="a GuardDuty sample finding; nothing to triage")
        return Result(finding, evidence, "", "", decision, build_update(finding, decision, store.head()))
    evidence = ev.collect(store, client, finding, mode=mode)
    text = prompt.build(store, finding, evidence)
    try:
        answer = judge(text)
    except Withheld as e:
        decision = withheld_decision(e)
        return Result(finding, evidence, text, "", decision, build_update(finding, decision, store.head()),
                      withheld=True)
    except Exception as e:  # noqa: BLE001 - no answer is a verdict too: a human looks
        answer = ""
        decision = verdict.Decision(verdict.NEEDS_HUMAN, None, "", reason=f"no model answered: {e}")
    else:
        decision = verdict.decide(store, answer, host=finding.account_id, shown=evidence.kinds(),
                                  may_dismiss=may_dismiss(answer))
    return Result(finding, evidence, text, answer, decision, build_update(finding, decision, store.head()))
