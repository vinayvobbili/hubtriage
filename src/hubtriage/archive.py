"""The hosted agent's case directories, kept in S3 so a hosted verdict can be checked and replayed.

A run on a laptop leaves its case directory under recordings/. The function's disk
does not outlive the invocation, so after each triage it copies the same directory
to the evidence bucket (terraform/10-security/evidence.tf), before the verdict is
written back:

    cases/<finding>/<UTC time>-<nonce>/finding.json
                                       cassette/...       AWS's answers
                                       case.db            the records and the hash-chained ledger
                                       prompt.txt         what the model was shown
                                       model_output.json  what it answered
                                       verdict.json       the verdict, the note and the ledger head

`<finding>` is the last part of the finding's id, as case directories are named,
and each triage gets its own time and nonce, so a finding triaged again (the queue
redelivers what failed) never lands on an earlier run's keys. Every object is
written with If-None-Match, and the bucket policy refuses a write without it: the
writer can add evidence, never replace it.

`hubtriage fetch` brings a run back as a case directory: `hubtriage triage` replays
it, `hubtriage scrub` turns it into a fixture, and `check` proves the ledger is
intact and is the one the finding's note names.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from witness.store import Store

PREFIX = "cases/"
VERDICT = "verdict.json"
PROMPT = "prompt.txt"
LEDGER = "case.db"


class EvidenceNotSaved(RuntimeError):
    """The case could not be kept. Not about one finding: nothing is written back, and the run stops."""


def short_id(finding_id: str) -> str:
    """A finding's directory name: the last part of its id, as `cases.case_dir` names it."""
    return finding_id.rstrip("/").rsplit("/", 1)[-1][:32]


def run_prefix(finding_id: str, when: datetime | None = None, nonce: str | None = None) -> str:
    """Where one triage of a finding goes. Times sort, so the last listed is the latest."""
    when = (when or datetime.now(timezone.utc)).astimezone(timezone.utc)
    nonce = (nonce or uuid.uuid4().hex)[:12]
    return f"{PREFIX}{short_id(finding_id)}/{when:%Y%m%dT%H%M%SZ}-{nonce}/"


def complete(directory: Path, prompt: str, verdict: dict) -> None:
    """Add what a local case leaves in memory: the prompt the model saw, and the verdict as logged."""
    (directory / PROMPT).write_text(prompt, encoding="utf-8")
    (directory / VERDICT).write_text(json.dumps(verdict, indent=2, default=str) + "\n", encoding="utf-8")


def save(s3: Any, bucket: str, directory: Path, prefix: str) -> list[str]:
    """Copy every file in `directory` under `prefix`, refusing to replace anything already there.

    Any failure is raised as EvidenceNotSaved. Objects already written stay: the
    run's nonce is not reused, so the retry writes a whole run of its own.
    """
    keys = []
    try:
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            key = prefix + path.relative_to(directory).as_posix()
            s3.put_object(Bucket=bucket, Key=key, Body=path.read_bytes(), IfNoneMatch="*")
            keys.append(key)
    except Exception as e:  # noqa: BLE001 - whatever it was, the verdict must not go out without it
        raise EvidenceNotSaved(f"evidence not saved to s3://{bucket}/{prefix}: {type(e).__name__}: {e}") from e
    return keys


def runs(s3: Any, bucket: str, finding_id: str) -> list[str]:
    """Every kept triage of a finding, oldest first, as run prefixes."""
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=f"{PREFIX}{short_id(finding_id)}/", Delimiter="/"
    ):
        found += [p["Prefix"] for p in page.get("CommonPrefixes", [])]
    return sorted(found)


def _relative(key: str, prefix: str) -> PurePosixPath:
    """A key's path inside the run. Refuses one that would land outside the case directory."""
    rel = PurePosixPath(key[len(prefix):])
    if not key.startswith(prefix) or rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise ValueError(f"not a file of this run: {key!r}")
    return rel


def fetch(s3: Any, bucket: str, prefix: str, out: Path) -> Path:
    """Download one run into `out`, a fresh case directory. Returns it."""
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    count = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            target = out / _relative(obj["Key"], prefix)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
            count += 1
    if not count:
        raise LookupError(f"nothing under s3://{bucket}/{prefix}")
    return out


def run_name(prefix: str) -> str:
    """`cases/abc/20261208T101500Z-1f2e/` -> `abc-20261208T101500Z-1f2e`, a case directory's name."""
    parts = prefix.strip("/").split("/")
    return f"{parts[-2]}-{parts[-1]}"


@dataclass
class Check:
    intact: bool
    head: str
    noted: str
    problems: list[str]

    @property
    def ok(self) -> bool:
        return self.intact and bool(self.noted) and self.head == self.noted


def check(directory: Path) -> Check:
    """Is the case's ledger intact, and is its head the hash the finding's note was written with?"""
    if not (directory / LEDGER).is_file():
        return Check(False, "", "", [f"no {LEDGER}"])
    noted = ""
    if (directory / VERDICT).is_file():
        noted = json.loads((directory / VERDICT).read_text(encoding="utf-8")).get("ledger", "")
    store = Store(directory / LEDGER)
    try:
        intact, problems = store.verify_chain()
        head = store.head()
    finally:
        store.close()
    if not noted:
        problems = [*problems, f"no ledger head in {VERDICT}"]
    elif head != noted:
        problems = [*problems, f"ledger head {head[:16]} is not the noted {noted[:16]}"]
    return Check(intact, head, noted, problems)
