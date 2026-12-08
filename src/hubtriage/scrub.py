"""Turn a case recorded from a real account into one that is safe to publish and to send anywhere.

A GuardDuty sample finding is made up, but it lands in a real account, and the questions hubtriage
asks about it are answered by that account: its id is in every ARN, and the root sample reads the
real root user's CloudTrail history, with the address and browser it signed in from. So a recorded
case is a fake finding with real answers.

Scrubbing replaces every identifier that points back at the organization with a placeholder, the
same one in every file of the case, so the cassette's index still matches the calls the plan makes
and every claim still binds: account and organization ids, GuardDuty detector and finding ids,
access key and principal ids, IAM Identity Center role suffixes, IP addresses outside the
documentation ranges, and email addresses. What is left is AWS's real answer structure.

`check` then refuses the output if anything of those shapes is still there. Names are the one
thing no shape gives away (a user name, a session name). `harvest` finds the ones a record says
are names - an IAM user's name, a session name, an owner tag, a bucket - and they are replaced
like any identifier, but a name nothing marks is still missed: run the repository's privacy
audit on the output as well, and read it, before it goes anywhere.

`redact` is the same scrub for a prompt about a live finding, on its way to the Claude API
(HUBTRIAGE_CLAUDE_LIVE). It is stricter, because nobody reads it first: no placeholder may
already be in the text, so each stands for one value; the scrubbed text must map back to the
original exactly; and nothing of an identifier's shape, and no value it replaced, may be left.
Any of those failing raises ScrubLeft and nothing is sent.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# The accounts AWS's own documentation uses; anything else with twelve digits is real.
ACCOUNTS = ["111122223333", "444455556666", "777788889999", "123456789012", "210987654321"]

ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
ORG = re.compile(r"\bo-[a-z0-9]{10,32}\b")
HEX32 = re.compile(r"(?<![0-9a-zA-Z])[0-9a-f]{32}(?![0-9a-zA-Z])")
KEY = re.compile(r"\b(AKIA|ASIA|AIDA|AROA|AGPA|ANPA|AIPA|ANVA|ABIA|ACCA)[A-Z0-9]{12,20}\b")
SSO = re.compile(r"\b(AWSReservedSSO_[A-Za-z0-9+=,.@-]+?)_[0-9a-f]{16}\b")
# EC2 and VPC resource ids, the 17-digit kind and the older 8-digit one: an instance, group, VPC,
# subnet, network interface, volume, snapshot, gateway, route table and the like. Not an image
# (ami-): an instance's is mostly a public one, the same in every account that runs it.
# Placeholders count up from zero (eight leading zeros), which a real random id never has.
RESOURCE = re.compile(
    r"\b(eni-attach|eipalloc|eipassoc|subnet|vpce|snap|vpc|eni|vol|igw|rtb|acl|nat|tgw|pcx|sg|lt|i|r)"
    r"-([0-9a-f]{17}|[0-9a-f]{8})\b"
)
# A public DNS name carries its address, ec2-203-0-113-9.compute-1.amazonaws.com; a MAC names a device.
PUBLIC_DNS = re.compile(r"\bec2-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\b")
# A name AWS hosts for you starts with one you chose: a load balancer, a database, a bucket, an API,
# a CloudFront distribution, the organization's sign-in portal. That first part is replaced.
AWS_HOST = re.compile(
    r"(?<![\w.-])((?:[a-z0-9-]+\.)+?)((?:[a-z0-9-]+\.)*?(?:elb|rds|execute-api|lambda-url|s3|s3-website"
    r"|s3-accesspoint)\.(?:[a-z0-9-]+\.)?amazonaws\.com|cloudfront\.net|awsapps\.com)(?![\w-])",
    re.IGNORECASE,
)
MAC = re.compile(r"(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])", re.IGNORECASE)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
V4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
V6 = re.compile(r"(?<![\w:])[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){3,7}(?![\w:])")
# Secret-shaped: a private key, a JWT, an AWS secret access key (40 characters of base64 with
# upper and lower case and a digit, which a hex hash never has), and any long unbroken token.
SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+=]*[a-z])(?=[A-Za-z0-9/+=]*[A-Z])(?=[A-Za-z0-9/+=]*\d)"
               r"[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
    re.compile(r"(?<![A-Za-z0-9/+=_-])(?=[A-Za-z0-9/+=_-]*[a-z])(?=[A-Za-z0-9/+=_-]*[A-Z])"
               r"(?=[A-Za-z0-9/+=_-]*\d)[A-Za-z0-9/+=_-]{100,}(?![A-Za-z0-9/+=_-])"),
]
# GuardDuty's sample findings name an instance that no account has.
SAMPLE_INSTANCE = "i-99999999"
SHAPES = [ACCOUNT, ORG, HEX32, KEY, SSO, RESOURCE, MAC, EMAIL, V4, V6, *SECRETS]

# Where a record names a person (or a bucket, or a secret) that no shape gives away.
ARN_PERSON = re.compile(
    r"arn:aws[\w-]*:(?:iam|sts)::[^:\s\"\\]*:(?:user/(?:[\w+=,.@-]+/)*|federated-user/|assumed-role/[\w+=,.@-]+/)"
    r"([\w+=,.@-]+)"
)
ARN_BUCKET = re.compile(r"arn:aws[\w-]*:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])")
PERSON_FIELDS = {"username", "rolesessionname", "sessionname", "keyname", "displayname", "hostname"}
PERSON_TAGS = {"owner", "createdby", "creator", "contact", "requester", "requestedby", "user", "username",
               "email", "author"}
SECRET_FIELD = re.compile(r"(password|passwd|secret|secretaccesskey|token|privatekey|apikey)$")
# A record's own words for "no person": root is the account's, not someone's name.
NOT_NAMES = {"root", "anonymous_principal", "awsservice"}
PLACEHOLDER = {"name": "person", "person": "person", "bucket": "bucket", "secret": "secret"}


class ScrubLeft(ValueError):
    """Something that looks like a real identifier survived the scrub."""


def _bounded(value: str) -> re.Pattern:
    """A value as a whole word: a name "al" is not found in "evaluate"."""
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", re.IGNORECASE)


def _v4_placeholder(n: int) -> str:
    """The three documentation ranges, one after another, so no two addresses share one."""
    for i, net in enumerate(("203.0.113", "198.51.100", "192.0.2")):
        if n < 254 * (i + 1):
            return f"{net}.{n - 254 * i + 1}"
    raise ScrubLeft("more addresses than the documentation ranges have placeholders for")


def flatten(doc: Any, prefix: str = "") -> dict[str, Any]:
    """Dotted field paths, as the records show them. A JSON document inside a string - CloudTrail's
    event, as AWS sends it - is read as one."""
    if isinstance(doc, str) and doc.lstrip().startswith(("{", "[")):
        try:
            doc = json.loads(doc)
        except ValueError:
            pass
    if isinstance(doc, dict):
        items: Iterable = doc.items()
    elif isinstance(doc, list):
        items = enumerate(doc)
    else:
        return {prefix: doc}
    out: dict[str, Any] = {}
    for key, value in items:
        out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
    return out


def _a_name(value: str) -> bool:
    if len(value) < 2 or value.lower() in NOT_NAMES or "amazonaws.com" in value:
        return False
    # An id, an address or an email already has its own kind of placeholder.
    return not any(shape.fullmatch(value) for shape in SHAPES)


def harvest(text: str, records: Iterable[dict[str, Any]] = ()) -> dict[str, str]:
    """Values the records mark as a person's, a bucket's or a secret's, each with its kind.

    `records` are flattened field maps. A role's name is kept - it says what the role is for, which
    is what a verdict turns on - but a session in it is a person's: an IAM user's name, a session
    name, PrincipalName unless it is a role's, the session half of a principal id, an owner tag.
    """
    found: dict[str, str] = {}
    for m in ARN_PERSON.finditer(text):
        found[m.group(1)] = "person"
    for m in ARN_BUCKET.finditer(text):
        found[m.group(1)] = "bucket"
    for fields in records:
        for path, value in fields.items():
            if not isinstance(value, str):
                continue
            parent, _, last = path.rpartition(".")
            sibling = (lambda name: fields.get(f"{parent}.{name}" if parent else name))  # noqa: E731
            last = last.lower()
            if SECRET_FIELD.search(last):
                found[value] = "secret"
            elif last in PERSON_FIELDS and "sessionissuer" not in path.lower():
                found[value] = "person"  # sessionIssuer.userName is the role's name
            elif last == "principalname" and sibling("PrincipalType") not in ("AssumedRole", "Role"):
                found[value] = "person"
            elif last == "principalid" and ":" in value:
                found[value.split(":", 1)[1]] = "person"
            elif last == "value" and str(sibling("Key") or sibling("key") or "").lower() in PERSON_TAGS:
                found[value] = "person"
            elif last == "bucketname":
                found[value] = "bucket"
    return {value: kind for value, kind in found.items() if _a_name(value)}


def _routable(text: str) -> bool:
    """An address someone could be found at. Private VPC ranges, 0.0.0.0 and the documentation
    ranges are not, and replacing a security group's 10.0.0.0/16 would change what the group means."""
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False  # 300.1.2.3, a version string


@dataclass
class Scrubber:
    """One mapping per kind of identifier, shared by every file of a case.

    `names` are the ones no pattern can find - a sign-in name, a person's name in a session -
    given by whoever runs the scrub, never stored. Each is replaced wherever it appears, in
    any case, longest first so a full name goes before a part of it.
    """

    names: list[str] = field(default_factory=list)
    seen: dict[str, dict[str, str]] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)  # from `harvest`: value -> kind
    # For a live prompt: the text being scrubbed, which no placeholder may already be in, and exact
    # keys, so "Dana" and "dana" get placeholders of their own and each maps back as it was written.
    avoid: str = ""
    exact: bool = False

    def _swap(self, kind: str, real: str, make) -> str:
        mapping = self.seen.setdefault(kind, {})
        if real not in mapping:
            taken = {fake for m in self.seen.values() for fake in m.values()}
            avoid = self.avoid.lower()
            n = len(mapping)
            while (fake := make(n)) in taken or (avoid and fake.lower() in avoid):
                n += 1
            mapping[real] = fake
        return mapping[real]

    def _key(self, real: str) -> str:
        return real if self.exact else real.lower()

    def restore(self, text: str) -> str:
        """Every placeholder back to the value it stands for, in one pass."""
        back = {fake: real for m in self.seen.values() for real, fake in m.items()}
        if not back:
            return text
        pattern = re.compile("|".join(re.escape(f) for f in sorted(back, key=len, reverse=True)))
        return pattern.sub(lambda m: back[m.group()], text)

    def text(self, text: str) -> str:
        def account(m):
            if m.group() in ACCOUNTS:
                return m.group()
            return self._swap("account", m.group(),
                              lambda n: ACCOUNTS[n] if n < len(ACCOUNTS) else f"99998888{n:04d}")

        def fake_v4(real: str) -> str:
            return self._swap("ipv4", real, _v4_placeholder)

        def v4(m):
            return fake_v4(m.group()) if _routable(m.group()) else m.group()

        def public_dns(m):
            real = m.group(1).replace("-", ".")
            if not _routable(real):
                return m.group()
            dashed = fake_v4(real).replace(".", "-")
            self.seen.setdefault("ipv4-dashed", {})[m.group(1)] = dashed  # so it maps back too
            return f"ec2-{dashed}"

        def mac(m):
            return self._swap("mac", self._key(m.group()), lambda n: f"02:00:00:00:00:{n + 1:02x}")

        def v6(m):
            if not _routable(m.group()):
                return m.group()
            return self._swap("ipv6", m.group(), lambda n: f"2001:db8::{n + 1:x}")

        def email(m):
            if m.group().split("@")[1].split(".")[0] == "example":
                return m.group()
            return self._swap("email", m.group(), lambda n: f"person{n + 1}@example.com")

        for secret in SECRETS:
            text = secret.sub(lambda m: self._swap("secret", m.group(), lambda n: f"secret{n + 1}"), text)
        # Emails before names: a name that is an email's local part would leave half an email behind.
        text = EMAIL.sub(email, text)
        wanted = {**{n: "name" for n in self.names if n}, **{v: k for v, k in self.labels.items() if v}}
        for name in sorted(wanted, key=len, reverse=True):
            kind = wanted[name]
            text = _bounded(name).sub(lambda m, name=name, kind=kind: self._swap(
                kind, m.group() if self.exact else name.lower(),
                lambda n: f"{PLACEHOLDER[kind]}{n + 1}"), text)
        text = AWS_HOST.sub(lambda m: self._swap(
            "host", m.group(1), lambda n: f"host{n + 1}.") + m.group(2), text)
        text = RESOURCE.sub(lambda m: self._swap(
            "resource", m.group(), lambda n: f"{m.group(1)}-{n + 1:017x}"), text)
        text = SSO.sub(lambda m: self._swap("sso", m.group(), lambda n: f"{m.group(1)}_{n:016x}"), text)
        text = KEY.sub(lambda m: self._swap("key", m.group(), lambda n: f"{m.group(1)}-EXAMPLE-{n + 1}"), text)
        text = ORG.sub(lambda m: self._swap("org", m.group(), lambda n: f"o-exampleorg{n + 1:02d}"), text)
        text = HEX32.sub(lambda m: self._swap("hex32", m.group(), lambda n: f"example{n:025d}"), text)
        text = MAC.sub(mac, text)
        text = V6.sub(v6, text)
        text = PUBLIC_DNS.sub(public_dns, text)
        text = V4.sub(v4, text)
        return ACCOUNT.sub(account, text)


def leftovers(text: str, names: list[str] | None = None) -> list[str]:
    """What still looks real. Empty for a clean case."""
    found = [m.group() for n in names or [] if n for m in _bounded(n).finditer(text)]
    found += [m.group() for m in ACCOUNT.finditer(text) if m.group() not in ACCOUNTS]
    found += [m.group() for m in KEY.finditer(text)]
    found += [m.group() for m in RESOURCE.finditer(text)
              if not m.group(2).startswith("0" * 8) and m.group() != SAMPLE_INSTANCE]
    found += [m.group() for m in ORG.finditer(text) if not m.group().startswith("o-exampleorg")]
    found += [m.group() for m in HEX32.finditer(text)]
    # Placeholders count up from zero; a real suffix is random and never starts with ten zeros.
    found += [m.group() for m in SSO.finditer(text) if not m.group()[-16:].startswith("0" * 10)]
    found += [m.group() for m in EMAIL.finditer(text) if m.group().split("@")[1].split(".")[0] != "example"]
    found += [m.group() for m in V4.finditer(text) if _routable(m.group())]
    found += [m.group() for m in V6.finditer(text) if _routable(m.group())]
    found += [m.group() for m in PUBLIC_DNS.finditer(text) if _routable(m.group(1).replace("-", "."))]
    found += [m.group() for m in MAC.finditer(text) if not m.group().startswith("02:00:00:00:00")]
    found += [m.group() for m in AWS_HOST.finditer(text) if not re.fullmatch(r"host\d+\.", m.group(1))]
    found += [m.group() for secret in SECRETS for m in secret.finditer(text)]
    return found


@dataclass
class Redacted:
    """A prompt as it may leave the machine, and the way back from what came of it."""

    text: str
    scrubber: Scrubber

    def restore(self, answer: str) -> str:
        """The model's answer with every placeholder it copied turned back into the real value, so
        the gate checks its claims against the real records, and the note names the real resources."""
        return self.scrubber.restore(answer)


def redact(
    text: str, names: Iterable[str] = (), *, keep: str = "", records: Iterable[dict[str, Any]] = ()
) -> Redacted:
    """Scrub a live prompt for a model outside the account, or raise ScrubLeft and send nothing.

    `keep` is a leading part that is the same for every finding (the instructions), left as it is.
    `records` are the prompt's records as field maps, for `harvest`. `names` are more words to
    replace wherever they appear: a company's name, its domains, people's names.
    """
    names = [n for n in names if n]
    head, body = (keep, text[len(keep):]) if keep and text.startswith(keep) else ("", text)
    scrubber = Scrubber(names=names, labels=harvest(body, records), avoid=text, exact=True)
    sent = head + scrubber.text(body)
    if scrubber.restore(sent[len(head):]) != body:
        raise ScrubLeft("the scrubbed text does not map back to the original exactly")
    placeholders = {fake for m in scrubber.seen.values() for fake in m.values()}
    shaped = [hit for hit in leftovers(sent) if hit not in placeholders]
    originals = {real.strip(".") for m in scrubber.seen.values() for real in m}
    originals |= set(names) | set(scrubber.labels)
    known = [real for real in originals if real and _bounded(real).search(sent)]
    if shaped or known:
        # Counted, not quoted: the reason is printed and written to the finding's note.
        raise ScrubLeft(f"{len(shaped)} identifier-shaped value(s) and {len(known)} replaced value(s)"
                        " still in the text")
    return Redacted(sent, scrubber)


def scrub_case(source: str | Path, out: str | Path, names: list[str] | None = None) -> dict[str, int]:
    """Copy a recorded case to `out` with every identifier replaced. Returns how many of each kind.

    Raises ScrubLeft, and leaves nothing at `out`, if the result still has anything of those shapes.
    """
    source, out = Path(source), Path(out)
    files = sorted(p for p in source.rglob("*.json") if p.is_file())
    texts = {p.relative_to(source): p.read_text(encoding="utf-8") for p in files}
    # Names from every file first: a user named in the finding is also in the cassette's calls.
    labels: dict[str, str] = {}
    for text in texts.values():
        try:
            records = [flatten(json.loads(text))]
        except ValueError:
            records = []
        labels.update(harvest(text, records))
    scrubber = Scrubber(names=list(names or []), labels=labels)
    scrubbed = {relative: scrubber.text(text) for relative, text in texts.items()}
    left = sorted({hit for text in scrubbed.values() for hit in leftovers(text, [*(names or []), *labels])})
    if left:
        raise ScrubLeft(f"still in the scrubbed case: {', '.join(left[:10])}")
    shutil.rmtree(out, ignore_errors=True)
    for relative, text in scrubbed.items():
        if relative.name in ("model_output.json", "verdict.json"):
            continue  # an answer (and, from the hosted agent, its verdict) about the real records
        (out / relative).parent.mkdir(parents=True, exist_ok=True)
        (out / relative).write_text(text, encoding="utf-8")
    return {kind: len(mapping) for kind, mapping in scrubber.seen.items()}
