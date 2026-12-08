"""Where the verdict comes from. A judge is any `prompt -> text` callable.

Four live backends and one recorded one:

- `openai_compatible` - any server speaking /v1/chat/completions (vLLM, mlx,
  Ollama's shim). This is how the local hosts are reached.
- `bedrock` - Amazon Bedrock's Converse API, through boto3. Credentials come
  from the same chain as every other AWS call, so the agent's role needs
  bedrock:InvokeModel on the one model it uses and nothing broader.
- `claude_api` - Anthropic's API, billed per use. Public: made-up cases only, or
  live ones scrubbed when HUBTRIAGE_CLAUDE_LIVE is set (below).
- `agy` - the Antigravity CLI on a subscription login. Public: made-up cases only.
- `recorded` - a saved answer, which is what the demo and CI run on.

`failover` tries judges in order and returns the first answer, so "local hosts,
then Bedrock" is `failover(host_a, host_b, bedrock)`. It does not retry a judge
that answered badly - a malformed answer is the gate's problem, not a transport
failure - only one that did not answer.

A live finding carries real account ids, and its lookups can carry a person's
name and address from CloudTrail, so it never goes to a public backend. `from_env`
refuses those unless the caller says the data is made up.

One exception, off unless HUBTRIAGE_CLAUDE_LIVE=1: the Claude API may triage a live
finding, through `scrubbed`. The prompt goes through scrub.redact first - account,
key and principal ids, addresses, resource ids, DNS names, emails, the names records
mark as a person's, anything secret-shaped, each replaced by a placeholder of its own
- and if anything identifying is left, nothing is sent: the judge raises Withheld and
the finding goes to a person. The answer's placeholders are turned back into the real
values before the gate reads it. agy stays refused for live findings either way.

Answering is not the same as being trusted to dismiss. Each answer from `from_env`
says whether its backend may close the loop on a finding: a benign verdict from one
that may not goes to a person. Only backends named in HUBTRIAGE_MAY_DISMISS may,
and the local and Bedrock ones are off until a model they serve passes a held-out
set it was not tuned on with no false benign. Qwen 9B, the local model when this
was written, dismissed a bucket-policy rewrite as a backup job in every run.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import prompt as prompts
from . import scrub
from .verdict import JSON_SCHEMA

Judge = Callable[[str], str]

MAX_TOKENS = 2048
# The hosted models think before they answer, and that counts against the limit.
THINKING_MAX_TOKENS = 16000
# For the other Bedrock models, several of which reject 16000. Room for reasoning and the answer.
BEDROCK_MAX_TOKENS = 8192
BEDROCK_TIMEOUT = 300.0

CLAUDE_MODEL = "claude-opus-5-5"
AGY_MODEL = "claude-sonnet-5-5-medium"  # `agy models` lists the ids
# What agy may do while it judges: nothing. A finding and its lookups carry text an attacker can write (a resource
# name, a user agent) that may try to instruct it. --sandbox and an empty folder alone don't stop that: whatever your
# own agy settings allow (`cat`, say) would still run and could read any file. A deny rule beats every allow rule,
# and --settings holds for this call only (nothing is saved). scripts/agy_isolation.py checks it on your machine.
AGY_DENIED = ("command", "unsandboxed", "read_file", "write_file", "read_url", "execute_url", "mcp")
AGY_LOCKDOWN = {"permissions": {"allow": [], "deny": [f"{action}(*)" for action in AGY_DENIED]},
                "enableTerminalSandbox": True}
# A security finding can trip a safety classifier. This re-runs a declined request
# on Anthropic's recommended fallback model instead of losing the answer.
FALLBACK_BETA = "server-side-fallback-2026-07-01"

PUBLIC_BACKENDS = {"claude", "agy"}
# The opt-in that lets the Claude API, and only it, see live findings, scrubbed.
CLAUDE_LIVE = "HUBTRIAGE_CLAUDE_LIVE"
SCRUB_NAMES = "HUBTRIAGE_SCRUB_NAMES"
# Who may dismiss when HUBTRIAGE_MAY_DISMISS is unset. The public backends only ever see
# made-up cases, where measuring their dismissals is the point.
MAY_DISMISS = "claude,agy"


class Answer(str):
    """A judge's text, and whether the backend that wrote it may dismiss a finding."""

    may_dismiss: bool = True


def may_dismiss(answer: str) -> bool:
    """A plain string - a recorded answer, a test's - comes from no backend, so it is not restricted."""
    return getattr(answer, "may_dismiss", True)


def _trusted(judge: Judge, allowed: bool) -> Judge:
    def wrapped(prompt: str) -> str:
        answer = Answer(judge(prompt))
        answer.may_dismiss = allowed
        return answer

    wrapped.__name__ = judge.__name__
    return wrapped


class NoJudgeAnswered(RuntimeError):
    pass


class NoAnswer(RuntimeError):
    """The model stopped without a usable answer, so the next judge should be asked."""


class PublicBackendRefused(ValueError):
    pass


class Withheld(RuntimeError):
    """The prompt was not sent: scrubbing left something identifying in it. Not an outage, so the
    finding is not retried: it goes to a person."""


def scrubbed(judge: Judge, names: list[str] | tuple[str, ...] = ()) -> Judge:
    """`judge` asked only with the prompt scrub.redact makes of it; its answer mapped back."""

    def wrapped(text: str) -> str:
        try:
            redacted = scrub.redact(text, names, keep=prompts.PREAMBLE, records=prompts.records(text).values())
        except scrub.ScrubLeft as e:
            raise Withheld(f"not sent to {judge.__name__}: {e}; a person decides") from None
        return redacted.restore(judge(redacted.text))

    wrapped.__name__ = f"scrubbed({judge.__name__})"
    return wrapped


def outgoing(text: str, env: dict | None = None) -> scrub.Redacted:
    """What `scrubbed` would send for this prompt under these settings, without sending it."""
    env = os.environ if env is None else env
    return scrub.redact(text, _scrub_names(env), keep=prompts.PREAMBLE, records=prompts.records(text).values())


def _scrub_names(env) -> list[str]:
    return [n.strip() for n in env.get(SCRUB_NAMES, "").split(",") if n.strip()]


def claude_live(env) -> bool:
    return env.get(CLAUDE_LIVE, "").strip().lower() in ("1", "true", "yes", "on")


def openai_compatible(base_url: str, model: str, *, timeout: float = 120.0, api_key: str = "") -> Judge:
    url = base_url.rstrip("/") + "/chat/completions"

    def judge(prompt: str) -> str:
        body = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
                "max_tokens": MAX_TOKENS,
                # Enforced while decoding by servers that support it (vLLM, vllm-mlx, llama.cpp);
                # others treat it as a JSON request.
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "triage_answer", "schema": JSON_SCHEMA, "strict": True},
                },
            }
        ).encode()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            doc = json.load(response)
        return doc["choices"][0]["message"]["content"]

    judge.__name__ = f"openai_compatible({base_url})"
    return judge


def _strict(schema: Any) -> Any:
    """JSON_SCHEMA in the subset Bedrock structured output accepts: no length or count caps (the
    token limit bounds a runaway answer instead), and every object closed."""
    if isinstance(schema, list):
        return [_strict(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    out = {k: _strict(v) for k, v in schema.items() if k not in ("maxLength", "maxItems", "minItems")}
    if out.get("type") == "object":
        out["additionalProperties"] = False
    return out


_REASONING = re.compile(r"<(think|thinking|reasoning)>.*?</\1>", re.S)


def final_object(text: str) -> str:
    """The answer object out of a reply that has reasoning or prose ahead of it.

    Only when there is no doubt which it is: the reply ends with it (a closing fence aside) and no
    other object in the reply has a "verdict". A finding's text is attacker-writable, so an object
    the model merely quoted must never become its answer. Anything else comes back unchanged, fails
    to parse and goes to a person.
    """
    rest = _REASONING.sub("", text).strip().removesuffix("```").rstrip()
    decoder = json.JSONDecoder()
    found, start = [], rest.find("{")
    while start != -1:
        try:
            doc, end = decoder.raw_decode(rest, start)
        except ValueError:
            start = rest.find("{", start + 1)
            continue
        if "verdict" in doc:
            found.append((start, end))
        start = rest.find("{", end)
    if len(found) == 1 and found[0][1] == len(rest):
        return rest[found[0][0]:]
    return text


def _refused_setting(error: Exception) -> str:
    """Which request setting a Bedrock ValidationException is about, if it is one that can change."""
    detail = getattr(error, "response", {}).get("Error", {})
    if detail.get("Code") != "ValidationException":
        return ""
    message = detail.get("Message", "").lower()
    if any(w in message for w in ("outputconfig", "textformat", "structured output", "output format", "json_schema")):
        return "schema"
    if "temperature" in message:
        return "temperature"
    if any(w in message for w in ("maximum tokens", "max_tokens", "maxtokens", "max tokens")):
        return "max_tokens"
    return ""


def _bedrock_client(session: Any, region: str | None, timeout: float) -> Any:
    if session is None:
        import boto3

        session = boto3
    try:
        from botocore.config import Config
    except ImportError:  # only a test's stand-in session gets here without botocore
        return session.client("bedrock-runtime", region_name=region)
    # Adaptive retries back off when Bedrock throttles; a slow model gets `timeout` to answer.
    config = Config(read_timeout=timeout, retries={"mode": "adaptive", "max_attempts": 6})
    return session.client("bedrock-runtime", region_name=region, config=config)


def bedrock(
    model_id: str, *, region: str | None = None, session: Any = None, max_tokens: int = 0,
    timeout: float = BEDROCK_TIMEOUT, log: Callable[[dict], None] | None = None,
) -> Judge:
    """Converse. Claude gets the request as it always has. Other models also get temperature 0 and
    the answer schema, and their reply is read with `final_object`. A model that refuses one of
    those settings is asked again without it. `max_tokens` 0 picks a limit for the model; `log`
    is told each reply's tokens, time and stop reason."""
    claude = "anthropic" in model_id
    state = {
        "max_tokens": max_tokens or (THINKING_MAX_TOKENS if claude else BEDROCK_MAX_TOKENS),
        # No temperature for Claude: current models refuse any sampling setting.
        "temperature": not claude,
        "schema": not claude,
    }
    clients: list = []

    def request(prompt: str) -> dict:
        kw: dict = {
            "modelId": model_id,
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": {"maxTokens": state["max_tokens"]},
        }
        if state["temperature"]:
            kw["inferenceConfig"]["temperature"] = 0
        if state["schema"]:
            wanted = {"name": "triage_answer", "schema": json.dumps(_strict(JSON_SCHEMA))}
            kw["outputConfig"] = {"textFormat": {"type": "json_schema", "structure": {"jsonSchema": wanted}}}
        return kw

    def judge(prompt: str) -> str:
        if not clients:
            clients.append(_bedrock_client(session, region, timeout))
        while True:
            started = time.monotonic()
            try:
                response = clients[0].converse(**request(prompt))
                break
            except Exception as e:
                if type(e).__name__ == "ReadTimeoutError":
                    raise NoAnswer(f"no reply within {timeout:.0f}s") from e
                setting = _refused_setting(e)
                if setting == "max_tokens" and state["max_tokens"] > 1024:
                    state["max_tokens"] //= 2
                elif setting in ("schema", "temperature") and state[setting]:
                    state[setting] = False
                else:
                    raise
        stop = response.get("stopReason")
        if log:
            usage = response.get("usage", {})
            log({
                "model": model_id, "stop": stop, "seconds": round(time.monotonic() - started, 2),
                "input_tokens": usage.get("inputTokens", 0), "output_tokens": usage.get("outputTokens", 0),
                "max_tokens": state["max_tokens"], "schema": state["schema"],
            })
        if stop in ("max_tokens", "refusal", "guardrail_intervened", "content_filtered"):
            raise NoAnswer(f"stopped with {stop}")
        # Reasoning comes back as its own block ahead of the text.
        blocks = response["output"]["message"]["content"]
        text = "".join(block["text"] for block in blocks if "text" in block)
        return text if claude else final_object(text)

    judge.__name__ = f"bedrock({model_id})"
    return judge


def _keychain_secret(item: str) -> str:
    """One secret from the macOS Keychain. The value never reaches an error message."""
    found = subprocess.run(
        ["security", "find-generic-password", "-s", item, "-w"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if found.returncode != 0:
        raise NoAnswer(f"no keychain item {item!r}")
    return found.stdout.strip()


def claude_api(model: str = CLAUDE_MODEL, *, keychain: str = "", client: Any = None) -> Judge:
    """Without a keychain item, the SDK finds its credentials the usual way."""

    def judge(prompt: str) -> str:
        api = client
        if api is None:
            import anthropic

            api = anthropic.Anthropic(api_key=_keychain_secret(keychain) if keychain else None)
        response = api.beta.messages.create(
            model=model,
            max_tokens=THINKING_MAX_TOKENS,
            messages=[{"role": "user", "content": prompt}],
            thinking={"type": "adaptive"},
            output_config={"effort": "high"},
            betas=[FALLBACK_BETA],
            fallbacks="default",
        )
        if response.stop_reason in ("max_tokens", "refusal"):
            raise NoAnswer(f"stopped with {response.stop_reason}")
        return "".join(block.text for block in response.content if block.type == "text")

    judge.__name__ = f"claude_api({model})"
    return judge


def agy(
    model: str = AGY_MODEL, *, timeout: float = 180.0, run: Callable = subprocess.run,
    lockdown: dict | None = AGY_LOCKDOWN,
) -> Judge:
    """In an empty directory, sandboxed, and with every tool denied for the call (AGY_LOCKDOWN; None only for the
    isolation check's comparison run)."""

    def judge(prompt: str) -> str:
        executable = shutil.which("agy") or "agy"
        args = [
            executable, "-p", prompt, "--output-format", "json", "--model", model, "--sandbox",
            "--disable-slash-commands", "--print-timeout", f"{max(int(timeout) - 10, 10)}s",
        ]
        if lockdown:
            args += ["--settings", json.dumps(lockdown)]
        with tempfile.TemporaryDirectory(prefix="agy-") as empty:
            done = run(
                args, cwd=empty, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=timeout,
            )
        if done.returncode != 0:
            raise NoAnswer(f"agy exited {done.returncode}: {(done.stderr or done.stdout)[:300]}")
        reply = json.loads(done.stdout)
        if reply.get("status") != "SUCCESS":
            raise NoAnswer(f"agy status {reply.get('status')}: {str(reply.get('error'))[:300]}")
        return str(reply["response"])

    judge.__name__ = f"agy({model})"
    return judge


def recorded(path: str | Path) -> Judge:
    # Read when asked: a case decided before any model (a sample) has no answer file.
    def judge(prompt: str) -> str:
        return Path(path).read_text(encoding="utf-8")

    judge.__name__ = f"recorded({Path(path).name})"
    return judge


def failover(*judges: Judge) -> Judge:
    if not judges:
        raise ValueError("failover needs at least one judge")

    def judge(prompt: str) -> str:
        errors = []
        withheld = False
        for candidate in judges:
            try:
                return candidate(prompt)
            # Connection refused, timeouts, HTTP errors, botocore errors: any of
            # them means this judge did not answer, so the next one is asked.
            except Exception as e:  # noqa: BLE001
                withheld = withheld or isinstance(e, Withheld)
                errors.append(f"{candidate.__name__}: {type(e).__name__}: {e}")
        # A prompt that could not be scrubbed won't scrub on a retry either: a person looks.
        raise (Withheld if withheld else NoJudgeAnswered)("; ".join(errors))

    judge.__name__ = "failover(" + ", ".join(j.__name__ for j in judges) + ")"
    return judge


def from_env(env: dict | None = None, *, allow_public: bool = False, session: Any = None) -> Judge:
    """Build the judge chain from HUBTRIAGE_* variables. `session` is the boto3 session Bedrock
    is called with (the default chain when None).

    HUBTRIAGE_LLM        order of backends, e.g. "local,bedrock" (the default) or "bedrock"
    HUBTRIAGE_LOCAL_URLS comma-separated OpenAI-compatible base URLs, tried in order
    HUBTRIAGE_LOCAL_MODEL model name the local servers serve
    HUBTRIAGE_LOCAL_TIMEOUT seconds to wait for one answer (default 120); raise it for a server
                          that queues requests from other programs, where waiting counts too
    HUBTRIAGE_BEDROCK_MODEL Bedrock model or inference-profile id
    HUBTRIAGE_BEDROCK_MAX_TOKENS answer limit (default 16000 for Claude, 8192 for other models)
    HUBTRIAGE_BEDROCK_TIMEOUT seconds to wait for one reply (default 300)
    HUBTRIAGE_CLAUDE_MODEL  for the claude backend; made-up cases only, unless HUBTRIAGE_CLAUDE_LIVE
    HUBTRIAGE_CLAUDE_KEYCHAIN macOS Keychain item holding its API key
    HUBTRIAGE_CLAUDE_LIVE   1 lets the claude backend triage live findings, scrubbed (off by default)
    HUBTRIAGE_SCRUB_NAMES   more words to scrub from them: your company's name, domains, people
    HUBTRIAGE_AGY_MODEL     for the agy backend; made-up cases only
    HUBTRIAGE_MAY_DISMISS   backends whose benign verdicts stand (default "claude,agy"); a benign
                          from any other goes to a person
    """
    env = os.environ if env is None else env
    dismissers = {b.strip() for b in env.get("HUBTRIAGE_MAY_DISMISS", MAY_DISMISS).split(",") if b.strip()}
    chain: list[Judge] = []
    for backend in [b.strip() for b in env.get("HUBTRIAGE_LLM", "local,bedrock").split(",") if b.strip()]:
        before = len(chain)
        live_claude = backend == "claude" and claude_live(env)
        if backend in PUBLIC_BACKENDS and not allow_public and not live_claude:
            raise PublicBackendRefused(
                f"{backend} is a public API, so it only runs on the made-up cases in fixtures/;"
                " use local or bedrock here"
                + (f", or set {CLAUDE_LIVE}=1 to send live findings to it scrubbed" if backend == "claude" else "")
            )
        if backend == "claude":
            judge = claude_api(
                env.get("HUBTRIAGE_CLAUDE_MODEL", CLAUDE_MODEL),
                keychain=env.get("HUBTRIAGE_CLAUDE_KEYCHAIN", ""),
            )
            # Made-up cases go as they are; anything else only scrubbed.
            chain.append(judge if allow_public else scrubbed(judge, _scrub_names(env)))
        elif backend == "agy":
            chain.append(agy(env.get("HUBTRIAGE_AGY_MODEL", AGY_MODEL)))
        elif backend == "local":
            model = env.get("HUBTRIAGE_LOCAL_MODEL", "")
            timeout = float(env.get("HUBTRIAGE_LOCAL_TIMEOUT") or 120)
            for url in [u.strip() for u in env.get("HUBTRIAGE_LOCAL_URLS", "").split(",") if u.strip()]:
                chain.append(openai_compatible(url, model, timeout=timeout))
        elif backend == "bedrock":
            if env.get("HUBTRIAGE_BEDROCK_MODEL"):
                chain.append(bedrock(
                    env["HUBTRIAGE_BEDROCK_MODEL"], region=env.get("AWS_REGION"), session=session,
                    max_tokens=int(env.get("HUBTRIAGE_BEDROCK_MAX_TOKENS") or 0),
                    timeout=float(env.get("HUBTRIAGE_BEDROCK_TIMEOUT") or BEDROCK_TIMEOUT),
                ))
        else:
            raise ValueError(f"unknown backend {backend!r}; known: local, bedrock, claude, agy")
        chain[before:] = [_trusted(j, backend in dismissers) for j in chain[before:]]
    if not chain:
        raise ValueError(
            "no judge configured: set HUBTRIAGE_LOCAL_URLS and HUBTRIAGE_LOCAL_MODEL,"
            " or HUBTRIAGE_BEDROCK_MODEL"
        )
    return failover(*chain)
