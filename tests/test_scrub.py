"""Scrubbing a recorded case: nothing real survives, and the case still replays the same."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from witness.store import Store

from hubtriage import cases, cli, evidence, prompt
from hubtriage.clients import Cassette
from hubtriage.findings import Finding
from hubtriage.scrub import ScrubLeft, Scrubber, harvest, leftovers, redact, scrub_case

FIXTURES = Path(cli.FIXTURES)
# Stand-ins for real values, built here so no tracked file holds one of these shapes.
REAL_ACCOUNT = "0987" + "65432109"
REAL_KEY = "AKIA" + "Q7" * 8
REAL_DETECTOR = "f1e2" * 8
REAL_SSO = "AWSReservedSSO_AdministratorAccess_" + "9f8e7d6c5b4a3f2e"


def test_each_identifier_is_replaced_the_same_way_everywhere():
    s = Scrubber()
    one = s.text(f"arn:aws:iam::{REAL_ACCOUNT}:root from 8.8.8.8 key {REAL_KEY} detector/{REAL_DETECTOR}")
    two = s.text(f"{REAL_ACCOUNT} {REAL_KEY} 8.8.8.8")
    assert one == ("arn:aws:iam::111122223333:root from 203.0.113.1 key AKIA-EXAMPLE-1 "
                   "detector/example0000000000000000000000000")
    assert two == "111122223333 AKIA-EXAMPLE-1 203.0.113.1"


def test_what_is_not_identifying_is_kept():
    kept = "0.0.0.0/0 10.0.0.0/16 198.51.100.7 111122223333 aws-cli/2.17.0 2026-10-20T08:01:00Z"
    assert Scrubber().text(kept) == kept


def test_people_and_their_sessions_become_placeholders():
    out = Scrubber().text(f"{REAL_SSO}/dana.lee@initech.com via 2600:1f18:aa:bb::5 in o-a1b2c3d4e5")
    assert out == ("AWSReservedSSO_AdministratorAccess_0000000000000000/person1@example.com"
                   " via 2001:db8::1 in o-exampleorg01")
    assert not leftovers(out)


def test_names_given_are_replaced_in_any_case_and_checked_for():
    s = Scrubber(names=["dana.lee", "Dana"])
    out = s.text("sessionName DANA.LEE, userName dana, role dana-admin")
    assert out == "sessionName person1, userName person2, role person2-admin"
    assert leftovers("signed in as Dana", names=["dana"]) == ["Dana"]


def test_ec2_resource_ids_become_placeholders_the_same_way_everywhere():
    real = "i-0a1b2c3d4e5f60718 sg-0f1e2d3c4b5a69788 vpc-0a9b8c7d6e5f40312 subnet-0123456789abcdef0"
    s = Scrubber()
    out = s.text(real)
    assert out == "i-00000000000000001 sg-00000000000000002 vpc-00000000000000003 subnet-00000000000000004"
    assert not leftovers(out)
    assert s.text("arn:aws:ec2:::instance/i-0a1b2c3d4e5f60718") == "arn:aws:ec2:::instance/i-00000000000000001"
    assert leftovers(real) == real.split()


def test_a_public_dns_name_follows_its_address_and_a_mac_and_attachment_are_replaced():
    s = Scrubber()
    out = s.text("8.8.8.8 ec2-8-8-8-8.compute-1.amazonaws.com ip-172-31-25-176 0A:FF:E8:B7:07:EB"
                 " eni-attach-0a1b2c3d4e5f60718 r-0a1b2c3d4e5f60718")
    assert out == ("203.0.113.1 ec2-203-0-113-1.compute-1.amazonaws.com ip-172-31-25-176 02:00:00:00:00:01"
                   " eni-attach-00000000000000001 r-00000000000000002")
    assert not leftovers(out)
    assert len(leftovers("ec2-8-8-4-4.compute-1.amazonaws.com 0a:ff:e8:b7:07:eb")) == 2


def test_leftovers_name_what_still_looks_real():
    found = leftovers(f"{REAL_ACCOUNT} 8.8.4.4 {REAL_SSO} sam@globex.com")
    assert set(found) == {REAL_ACCOUNT, "8.8.4.4", REAL_SSO, "sam@globex.com"}


# ------------------------------------------------- what a live prompt needs on top (redact)


def test_a_placeholder_never_stands_for_two_values():
    # The first account placeholder is already in the text, and more addresses than one range holds.
    text = f"111122223333 {REAL_ACCOUNT} " + " ".join(f"8.8.{n // 250}.{n % 250 + 1}" for n in range(300))
    s = Scrubber(avoid=text, exact=True)
    out = s.text(text)
    words = out.split()
    assert words[0] == "111122223333" and words[1] not in ("111122223333", REAL_ACCOUNT)
    assert len(set(words[2:])) == 300 and not leftovers(out)
    assert s.restore(out) == text


def test_names_the_records_mark_are_found_and_roles_kept():
    text = ("arn:aws:iam::111122223333:user/eng/dana.lee"
            " arn:aws:sts::111122223333:assumed-role/backup-role/rob.vance arn:aws:s3:::globex-payroll")
    records = [{
        "Resources.0.Details.AwsIamAccessKey.PrincipalName": "ci-bot",
        "Resources.0.Details.AwsIamAccessKey.PrincipalType": "IAMUser",
        "Resources.1.Details.AwsIamAccessKey.PrincipalName": "deploy-role",
        "Resources.1.Details.AwsIamAccessKey.PrincipalType": "AssumedRole",
        "CloudTrailEvent.userIdentity.principalId": "AROAEXAMPLEID:sam.ortiz",
        "CloudTrailEvent.userIdentity.sessionContext.sessionIssuer.userName": "backup-role",
        "CloudTrailEvent.requestParameters.bucketName": "initech-logs",
        "CloudTrailEvent.requestParameters.password": "hunter2-made-up",
        "Tags.0.Key": "CreatedBy", "Tags.0.Value": "kim.park",
        "Tags.1.Key": "Purpose", "Tags.1.Value": "nightly backup",
        "Username": "root",
        "CloudTrailEvent.userIdentity.arn": "arn:aws:sts::111122223333:assumed-role/web/i-0a1b2c3d4e5f60718",
    }]
    assert harvest(text, records) == {
        "dana.lee": "person", "rob.vance": "person", "ci-bot": "person", "sam.ortiz": "person",
        "kim.park": "person", "globex-payroll": "bucket", "initech-logs": "bucket", "hunter2-made-up": "secret",
    }


def test_secrets_and_the_names_aws_hosts_for_you_are_replaced():
    secret_key = "wJalr" + "XUtnFEMI/K7MDENG/bPxRfiCY" + "1234567890"  # 40 characters, built here
    jwt = "eyJhbGciOiJI" + ".eyJzdWIiOiIx" + ".SflKxwRJSMeK"
    text = (f"key {secret_key} jwt {jwt} -----BEGIN RSA PRIVATE KEY-----\\nMIIEow\\n-----END RSA PRIVATE KEY-----"
            " initech-alb-1234.us-east-1.elb.amazonaws.com initech.awsapps.com d111111abcdef8.cloudfront.net"
            " iam.amazonaws.com sha1 3f786850e387550fdab836ed7e6dc881de23001b")
    assert len(leftovers(text)) == 6
    out = Scrubber().text(text)
    assert out == ("key secret3 jwt secret2 secret1 host1.us-east-1.elb.amazonaws.com host2.awsapps.com"
                   " host3.cloudfront.net iam.amazonaws.com sha1 3f786850e387550fdab836ed7e6dc881de23001b")
    assert not leftovers(out)


PREAMBLE = "Instructions that are the same for every finding.\n"
LIVE = PREAMBLE + (
    f'Finding in account {REAL_ACCOUNT}\n\n[a1#0000] kind=finding\n  UserName = "dana.lee"\n'
    f'  Arn = "arn:aws:iam::{REAL_ACCOUNT}:user/dana.lee"\n  Ip = "8.8.4.4"\n'
    '  Host = "ec2-8-8-4-4.compute-1.amazonaws.com"\n  Mac = "0A:FF:E8:B7:07:EB"\n'
)


def live(names=(), text=LIVE):
    return redact(text, names, keep=PREAMBLE, records=prompt.records(text).values())


def test_a_live_prompt_goes_out_scrubbed_and_its_answer_comes_back_real():
    sent = live(["Initech"])
    for real in (REAL_ACCOUNT, "dana.lee", "8.8.4.4", "8-8-4-4", "0A:FF"):
        assert real not in sent.text
    assert sent.text.startswith(PREAMBLE) and 'UserName = "person1"' in sent.text
    answer = json.dumps({"claims": [{"value": "person1", "text": "person1 from 203.0.113.1 in 111122223333"}]})
    assert json.loads(sent.restore(answer))["claims"][0] == {
        "value": "dana.lee", "text": f"dana.lee from 8.8.4.4 in {REAL_ACCOUNT}"}
    assert sent.scrubber.restore(sent.text) == LIVE


def test_a_live_prompt_with_anything_left_is_not_sent(monkeypatch):
    # A word to scrub that is also in the instructions stays there: refused, not half-scrubbed.
    with pytest.raises(ScrubLeft, match="1 replaced value"):
        live(["Instructions"])
    monkeypatch.setattr(Scrubber, "text", lambda self, text: text)  # a scrub that misses everything
    with pytest.raises(ScrubLeft, match="identifier-shaped"):
        live()
    with pytest.raises(ScrubLeft, match="1 replaced value"):
        live(["Dana Lee"], PREAMBLE + "signed in as Dana Lee\n")


def as_if_real(case: Path, tmp_path: Path) -> Path:
    """A made-up case with its placeholders swapped for real-looking values, like a fresh recording."""
    copy = tmp_path / "recorded" / case.name
    shutil.copytree(case, copy)
    for path in copy.rglob("*.json"):
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("111122223333", REAL_ACCOUNT).replace("198.51.100.7", "8.8.4.4"),
                        encoding="utf-8")
    return copy


def records(case: Path) -> list[tuple[str, dict]]:
    store = Store(case.parent / f"{case.name}.db")
    try:
        evidence.collect(store, Cassette(case / "cassette"), Finding.load(case / "finding.json"))
        return [(r["kind"], r["fields"]) for r in store.query_records()]
    finally:
        store.close()


def test_a_scrubbed_case_replays_to_the_same_records(tmp_path):
    original = FIXTURES / "synthetic" / "root-login-misread"
    recorded = as_if_real(original, tmp_path)
    assert REAL_ACCOUNT in (recorded / "finding.json").read_text(encoding="utf-8")

    counts = scrub_case(recorded, tmp_path / "scrubbed")
    assert counts["account"] == 1 and counts["ipv4"] == 1
    scrubbed = tmp_path / "scrubbed"
    assert not (scrubbed / "model_output.json").exists()
    assert not any(leftovers(p.read_text(encoding="utf-8")) for p in scrubbed.rglob("*.json"))
    # The real address became the first placeholder, so compare on kinds and field names.
    assert [(k, sorted(f)) for k, f in records(scrubbed)] == [(k, sorted(f)) for k, f in records(original)]


def test_a_case_that_cannot_be_cleaned_is_refused_and_nothing_is_written(tmp_path, monkeypatch):
    recorded = as_if_real(FIXTURES / "synthetic" / "root-login-misread", tmp_path)
    monkeypatch.setattr(Scrubber, "text", lambda self, text: text)  # a scrub that misses everything
    with pytest.raises(ScrubLeft, match=REAL_ACCOUNT):
        scrub_case(recorded, tmp_path / "scrubbed")
    assert not (tmp_path / "scrubbed").exists()


def test_recording_asks_no_model_and_keeps_every_answer(tmp_path):
    case = FIXTURES / "synthetic" / "ci-user-creates-admin"
    raw = json.loads((case / "finding.json").read_text(encoding="utf-8"))
    directory, collected = cases.record_evidence(raw, tmp_path, Cassette(case / "cassette"))
    assert not (directory / "model_output.json").exists()
    assert [c.kind for c in collected] == ["iam_user", "iam_attached_policy", "cloudtrail_event"]
    assert records(directory) == records(case)
