"""The evidence bucket: a hosted case is never overwritten, comes back whole, and proves its note's hash."""

from __future__ import annotations

import io
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from hubtriage import archive, cases, guardrails, live
from hubtriage.clients import Cassette
from hubtriage.llm import recorded

CASE = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic" / "port-probe-ssh-open"
FINDING_ID = "arn:aws:guardduty:us-east-1:111122223333:detector/d0/finding/0123456789abcdef0123456789abcdef99"


def error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, "op")


class FakeS3:
    """A bucket that, like the real one under evidence.tf's policy, refuses to replace an object."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.refuse: str | None = None  # an error code every call gets

    def _check(self):
        if self.refuse:
            raise error(self.refuse)

    def put_object(self, Bucket, Key, Body, IfNoneMatch=None):
        self._check()
        if IfNoneMatch != "*":
            raise error("AccessDenied")  # the bucket policy's NewObjectsOnly
        if Key in self.objects:
            raise error("PreconditionFailed")
        self.objects[Key] = Body

    def get_object(self, Bucket, Key):
        self._check()
        return {"Body": io.BytesIO(self.objects[Key])}

    def delete_object(self, Bucket, Key):
        self._check()
        self.objects.pop(Key, None)

    def list_objects_v2(self, Bucket, Prefix="", Delimiter=None, MaxKeys=1000):
        self._check()
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        if Delimiter:
            common = sorted({Prefix + k[len(Prefix):].split(Delimiter)[0] + Delimiter
                             for k in keys if Delimiter in k[len(Prefix):]})
            return {"CommonPrefixes": [{"Prefix": p} for p in common]}
        return {"Contents": [{"Key": k} for k in keys[:MaxKeys]], "KeyCount": min(len(keys), MaxKeys)}

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        fake = self

        class Paginator:
            def paginate(self, **kw):
                yield fake.list_objects_v2(**kw)

        return Paginator()


def recorded_case(tmp_path: Path) -> tuple[Path, object]:
    """A case directory as the function leaves it, from the synthetic fixture."""
    raw = json.loads((CASE / "finding.json").read_text(encoding="utf-8"))
    result = cases.record(raw, tmp_path / "out", Cassette(CASE / "cassette"), recorded(CASE / "model_output.json"))
    directory = cases.case_dir(raw, tmp_path / "out")
    ledger = result.update["UserDefinedFields"]["hubtriage_ledger"]
    archive.complete(directory, result.prompt, {"verdict": result.decision.verdict, "ledger": ledger})
    return directory, result


def test_each_triage_of_a_finding_gets_its_own_keys():
    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    first, second = archive.run_prefix(FINDING_ID, when), archive.run_prefix(FINDING_ID, when)
    assert first != second
    assert first.startswith("cases/0123456789abcdef0123456789abcdef/20260102T030405Z-")


def test_a_kept_case_comes_back_whole_and_replays_to_the_same_verdict(tmp_path):
    directory, result = recorded_case(tmp_path)
    s3 = FakeS3()
    prefix = archive.run_prefix(result.finding.id)
    keys = archive.save(s3, "bucket", directory, prefix)
    assert {k[len(prefix):] for k in keys} >= {"finding.json", "case.db", "prompt.txt", "model_output.json",
                                                 "verdict.json"}
    assert any("/cassette/" in k for k in keys)

    (run,) = archive.runs(s3, "bucket", result.finding.id)
    back = archive.fetch(s3, "bucket", run, tmp_path / "fetched" / archive.run_name(run))
    assert archive.check(back).ok
    assert (back / "prompt.txt").read_text(encoding="utf-8") == result.prompt
    replayed = cases.run(cases.Case(back.name, back, {}))
    assert replayed.result.decision.verdict == result.decision.verdict


def test_a_ledger_that_is_not_the_one_the_note_names_fails_the_check(tmp_path):
    directory, _ = recorded_case(tmp_path)
    verdict = json.loads((directory / "verdict.json").read_text(encoding="utf-8"))
    (directory / "verdict.json").write_text(json.dumps({**verdict, "ledger": "0" * 64}), encoding="utf-8")
    found = archive.check(directory)
    assert found.intact and not found.ok and "not the noted" in found.problems[-1]


def test_saving_never_replaces_earlier_evidence(tmp_path):
    directory, result = recorded_case(tmp_path)
    s3 = FakeS3()
    prefix = archive.run_prefix(result.finding.id)
    archive.save(s3, "bucket", directory, prefix)
    before = dict(s3.objects)
    with pytest.raises(archive.EvidenceNotSaved, match="PreconditionFailed"):
        archive.save(s3, "bucket", directory, prefix)
    assert s3.objects == before


def test_a_refused_write_is_raised_as_evidence_not_saved(tmp_path):
    directory, result = recorded_case(tmp_path)
    s3 = FakeS3()
    s3.refuse = "AccessDenied"
    with pytest.raises(archive.EvidenceNotSaved):
        archive.save(s3, "bucket", directory, archive.run_prefix(result.finding.id))


@pytest.mark.parametrize("name", ["../outside", "/etc/passwd", "a/../../outside"])
def test_a_key_cannot_write_outside_the_case_directory(tmp_path, name):
    s3 = FakeS3()
    s3.objects["cases/f/run/" + name] = b"x"
    with pytest.raises(ValueError):
        archive.fetch(s3, "bucket", "cases/f/run/", tmp_path / "case")
    assert not (tmp_path / "outside").exists()


def test_a_scrubbed_fixture_leaves_the_real_verdict_behind(tmp_path):
    from hubtriage.scrub import scrub_case

    directory, _ = recorded_case(tmp_path)
    scrub_case(directory, tmp_path / "fixture")
    assert not (tmp_path / "fixture" / "verdict.json").exists()


def test_check_iam_fails_if_the_agent_can_touch_the_evidence():
    s3 = FakeS3()
    assert not any(p.ok for p in guardrails.evidence_probes(s3, "bucket"))
    s3.refuse = "AccessDenied"
    assert all(p.ok for p in guardrails.evidence_probes(s3, "bucket"))


def test_status_shows_a_missing_bucket_as_not_deployed():
    s3 = FakeS3()
    s3.refuse = "NoSuchBucket"
    assert "not deployed" in live.evidence_line(s3, "bucket").value
    s3.refuse = None
    assert live.evidence_line(s3, "bucket").value == "nothing kept yet"


def test_fetch_refuses_to_mix_into_a_directory_in_use(tmp_path):
    (tmp_path / "case").mkdir()
    shutil.copy(CASE / "finding.json", tmp_path / "case" / "finding.json")
    with pytest.raises(FileExistsError):
        archive.fetch(FakeS3(), "bucket", "cases/f/run/", tmp_path / "case")
