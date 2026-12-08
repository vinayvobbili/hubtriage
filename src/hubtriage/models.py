"""Which Bedrock models can this account call, in this region?

Being listed is not being callable: a new account can be refused the latest models, and an
organization SCP that allows one region denies the cross-region inference profiles some models
need. The only reliable answer is to ask each one, so each gets the same fixed, made-up prompt
and a very small answer limit. Nothing else is ever sent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PROMPT = "Reply with the word ok."
MAX_TOKENS = 16

OK = "OK"
DENIED = "access denied"
UNAVAILABLE = "not available"
PROFILE = "needs an inference profile"

_EXPIRED = {"ExpiredToken", "ExpiredTokenException"}


@dataclass
class Probe:
    model_id: str
    result: str


def callable_candidates(bedrock: Any, match: list[str] | tuple[str, ...] = ()) -> list[str]:
    """Ids of ACTIVE text-output models offered ON_DEMAND; `match` keeps ids containing any of it."""
    wanted = [m.lower() for m in match]
    listed = bedrock.list_foundation_models(byOutputModality="TEXT")["modelSummaries"]
    return sorted(
        m["modelId"]
        for m in listed
        if m.get("modelLifecycle", {}).get("status") == "ACTIVE"
        and "TEXT" in m.get("outputModalities", [])
        and "ON_DEMAND" in m.get("inferenceTypesSupported", [])
        and (not wanted or any(w in m["modelId"].lower() for w in wanted))
    )


def reason(code: str, message: str) -> str:
    """AWS's refusal in a few words. The message decides first: one code covers several causes."""
    low = message.lower()
    if "inference profile" in low:
        return PROFILE
    if "service control policy" in low:
        return f"{DENIED} (service control policy)"
    if "not available" in low or code == "ResourceNotFoundException":
        # Anthropic's first-use form also answers this way, and it is something you can fix.
        return f"{UNAVAILABLE} (use case form not submitted)" if "use case" in low else UNAVAILABLE
    if code == "AccessDeniedException":
        return DENIED
    return f"other ({code}: {' '.join(message.split())[:120]})"


def probe(runtime: Any, model_id: str) -> Probe:
    from botocore import exceptions

    try:
        runtime.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": PROMPT}]}],
            inferenceConfig={"maxTokens": MAX_TOKENS},
        )
    except exceptions.ClientError as e:
        error = e.response.get("Error", {})
        code = error.get("Code", "")
        if code in _EXPIRED:
            # Every other model would fail the same way: stop and ask for a sign-in.
            raise exceptions.TokenRetrievalError(provider="aws", error_msg=code) from e
        return Probe(model_id, reason(code, error.get("Message", "")))
    except (exceptions.ConnectionError, exceptions.HTTPClientError) as e:
        return Probe(model_id, f"other ({type(e).__name__})")
    return Probe(model_id, OK)
