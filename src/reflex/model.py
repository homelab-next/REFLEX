"""The one file that calls the model (design section 13). Amazon Bedrock's Converse call, through
boto3, so it works for any maker's model. Nothing else lives here: no tools are offered, no AWS
call other than the model call is made, nothing is carried between calls. What comes back is text
that the caller must parse as data and check; a refusal is reported as 'unavailable'.

This file must not import the file that calls the firewall (a test reads the source to be sure)."""
from dataclasses import dataclass

import boto3
from botocore.exceptions import BotoCoreError, ClientError

REFUSAL_STOPS = {"refusal", "guardrail_intervened", "content_filtered"}


class ModelUnavailable(Exception):
    """The model is down, slow, throttled, not enabled, or gave nothing usable. `reason` is a
    short fixed word (never text the model or an attacker wrote)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class ModelRefused(ModelUnavailable):
    """The model declined the request. Treated exactly like being unavailable."""


@dataclass
class ModelResult:
    text: str
    input_tokens: int
    output_tokens: int


def make_client(region=None):
    return boto3.client("bedrock-runtime", region_name=region)


def bedrock_invoke(model_id, system, user, max_tokens, client=None, region=None, timeout_s=60):
    """One request, one answer. Raises ModelUnavailable (or its subclass ModelRefused)."""
    c = client or make_client(region)
    try:
        r = c.converse(modelId=model_id, system=[{"text": system}],
                       messages=[{"role": "user", "content": [{"text": user}]}],
                       inferenceConfig={"maxTokens": int(max_tokens), "temperature": 0})
    except ClientError as e:
        raise ModelUnavailable("error:" + str(e.response.get("Error", {}).get("Code", "unknown"))[:40]) from e
    except BotoCoreError as e:
        raise ModelUnavailable("error:" + type(e).__name__[:40]) from e
    stop = str(r.get("stopReason", ""))
    if stop in REFUSAL_STOPS:
        raise ModelRefused("refusal")
    parts = (r.get("output", {}).get("message", {}).get("content") or [])
    text = "".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str))
    if not text.strip():
        raise ModelUnavailable("empty")
    u = r.get("usage", {})
    return ModelResult(text=text, input_tokens=int(u.get("inputTokens", 0)), output_tokens=int(u.get("outputTokens", 0)))
