"""`hubtriage models` against a fake Bedrock: nothing here reaches AWS."""

import pytest

from hubtriage import cli, models

exceptions = pytest.importorskip("botocore.exceptions")


def _model(model_id, status="ACTIVE", inference=("ON_DEMAND",), output=("TEXT",)):
    return {"modelId": model_id, "modelLifecycle": {"status": status},
            "inferenceTypesSupported": list(inference), "outputModalities": list(output)}


def _refusal(code, message):
    return exceptions.ClientError({"Error": {"Code": code, "Message": message}}, "Converse")


class Fake:
    """Both Bedrock clients: `answers` maps a model id to the error its call raises."""

    def __init__(self, listed, answers=None):
        self.listed, self.answers, self.sent = listed, answers or {}, []

    def client(self, name, region_name):
        self.region = region_name
        return self

    def list_foundation_models(self, **kwargs):
        return {"modelSummaries": self.listed}

    def converse(self, **request):
        self.sent.append(request)
        if error := self.answers.get(request["modelId"]):
            raise error
        return {}


def _run(monkeypatch, fake, *args):
    monkeypatch.setattr(pytest.importorskip("boto3"), "Session", lambda: fake)
    return cli.main(["models", *args])


def test_only_active_on_demand_text_models_are_asked_and_only_the_fixed_prompt(monkeypatch, capsys):
    fake = Fake([
        _model("acme.text-v1"),
        _model("acme.old-v1", status="LEGACY"),
        _model("acme.profile-only-v1", inference=["INFERENCE_PROFILE"]),
        _model("acme.image-v1", output=["IMAGE"]),
        _model("globex.text-v1"),
    ])
    assert _run(monkeypatch, fake, "--match", "ACME") == 0
    assert fake.region == "us-east-1"
    assert fake.sent == [{
        "modelId": "acme.text-v1",
        "messages": [{"role": "user", "content": [{"text": models.PROMPT}]}],
        "inferenceConfig": {"maxTokens": models.MAX_TOKENS},
    }]
    assert "1 of 1 callable" in capsys.readouterr().out


@pytest.mark.parametrize(
    "code, message, expected",
    [
        ("ValidationException", "Retry your request with the ID of an inference profile.",
         models.PROFILE),
        ("AccessDeniedException", "This model is not available for this account.",
         models.UNAVAILABLE),
        ("AccessDeniedException", "explicit deny in a service control policy",
         "access denied (service control policy)"),
        ("AccessDeniedException", "You don't have access to the model.", models.DENIED),
        ("ResourceNotFoundException", "Model use case details have not been submitted.",
         "not available (use case form not submitted)"),
        ("ThrottlingException", "Too many requests", "other (ThrottlingException: Too many requests)"),
    ],
)
def test_each_refusal_gets_a_short_reason(code, message, expected):
    fake = Fake([], {"m": _refusal(code, message)})
    assert models.probe(fake, "m").result == expected


@pytest.mark.parametrize(
    "error",
    [
        exceptions.TokenRetrievalError(provider="sso", error_msg="Token has expired"),
        _refusal("ExpiredTokenException", "The security token is expired"),
    ],
)
def test_an_expired_login_stops_the_run_and_says_to_sign_in(monkeypatch, capsys, error):
    fake = Fake([_model("acme.a"), _model("acme.b")], {"acme.a": error})
    monkeypatch.setenv("AWS_PROFILE", "demo-profile")
    assert _run(monkeypatch, fake) == 2
    assert len(fake.sent) == 1
    assert "aws sso login --profile demo-profile" in capsys.readouterr().err
