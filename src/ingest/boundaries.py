"""AWS + HTTP boundaries for the banga ingest registry (lazy; stubbed in tests).

banga stays a CLEAN queue: ingest verifies + normalizes + ENQUEUES. There is NO
DynamoDB dedup here — the standard SQS transport just carries the envelope, and a
downstream consumer owns dedup/coalescing via the envelope's dedup_key/idempotency_key.

Clients and secrets are resolved lazily and cached in module (cold-start) scope so warm
invocations skip the network. No client is constructed at import time.
"""

import base64
import json
import os

import attest
import boto3
from botocore.exceptions import ClientError

_ATTEST_KEY_ENV = "LANE_ATTEST_KEY_PARAM"

_sqs_client = None
_ssm_secret_cache: dict[str, str] = {}


class UnwiredSource(Exception):
    """The source's secret-param env var is unset on this instance — the route is not enabled
    here. Handlers map this to a fail-closed 404 (the route exists nowhere on this stack), so a
    probe to an unwired ``/webhook/<source>`` on the public Function URL (AuthType NONE) never
    raises an unhandled 500."""


class SecretNotProvisioned(Exception):
    """The secret-param NAME is wired (env var set) but the SSM parameter does not exist yet.
    Handlers map this to a fail-closed 401 (misconfigured — store the secret before cutover),
    mirroring the predecessor service's ParameterNotFound→401 behaviour. Fail closed, never 500."""


def _sqs():
    global _sqs_client
    if _sqs_client is None:
        _sqs_client = boto3.client("sqs")
    return _sqs_client


def get_ssm_secret(param_name):
    """Fetch + cache an SSM SecureString by parameter NAME (decrypted).

    Cached per parameter name across warm invocations. The value is never logged.
    """
    if param_name not in _ssm_secret_cache:
        ssm = boto3.client("ssm")
        _ssm_secret_cache[param_name] = ssm.get_parameter(
            Name=param_name, WithDecryption=True
        )["Parameter"]["Value"]
    return _ssm_secret_cache[param_name]


def resolve_secret(env_var):
    """Resolve a source's signing secret / token from its env var -> SSM SecureString value.

    Fail-closed guards so an unwired or half-configured source can never raise an unhandled
    exception on the public Function URL:
      * env var unset/empty   -> raise UnwiredSource        (route not enabled on this instance)
      * SSM ParameterNotFound -> raise SecretNotProvisioned (name wired, secret not stored yet)
    Any other ClientError propagates unchanged — a genuine, unexpected AWS fault should surface
    (a real 500) rather than be swallowed as an auth failure.
    """
    param_name = os.environ.get(env_var)
    if not param_name:
        raise UnwiredSource(env_var)
    try:
        return get_ssm_secret(param_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ParameterNotFound":
            raise SecretNotProvisioned(param_name) from exc
        raise


def resolve_attest_key():
    """Resolve the ATTEST v1 lane-attest HMAC key (SSM SecureString value), or None to SKIP.

    Fail-OPEN by design: attest is best-effort at ingest and fail-CLOSED at the consumer, so a
    missing key must NEVER fail ingest (provisioning order is operator-paced). The param NAME comes
    from ``LANE_ATTEST_KEY_PARAM``; an unset env var, a not-yet-provisioned param, or any other SSM
    fault all resolve to None (skip stamping) rather than raising. Unlike ``resolve_secret`` (which
    surfaces unexpected AWS faults as a 500 auth boundary), the optional attest stamp swallows them
    — a transient SSM error must not take down the public ingest front door.

    But the swallow is made VISIBLE: an SSM fault (e.g. AccessDenied, throttling, or a
    ParameterNotFound before the secret is pushed) logs one structured line carrying the error CODE
    (param NAME + code — never the value), so in CloudWatch an AccessDenied/throttle is
    distinguishable from a deliberately-unwired stack (which returns None above and logs no code).
    """
    param_name = os.environ.get(_ATTEST_KEY_ENV)
    if not param_name:
        return None
    try:
        return get_ssm_secret(param_name)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        print(json.dumps({"level": "warn", "msg": "attest-key-unresolved",
                          "param": param_name, "error_code": code}))
        return None


def enqueue(envelope):
    """Stamp ATTEST v1 (best-effort) then send one normalized envelope to the SQS transport queue.

    Stamping is the single choke point for EVERY source (all handlers enqueue here), so one place
    binds the attest MAC. If the attest key is unresolvable the envelope is enqueued UNSTAMPED and
    ingest proceeds (never fail ingest on a missing attest key). A structured line records whether
    the event was stamped — never the key or the payload.
    """
    key = resolve_attest_key()
    if key:
        envelope = attest.stamp(envelope, key)
    print(json.dumps({"level": "info", "msg": "attest",
                      "source": envelope.get("source"), "stamped": bool(key)}))
    _sqs().send_message(QueueUrl=os.environ["QUEUE_URL"], MessageBody=json.dumps(envelope))


def decode_text_body(event):
    """Return the request body as a decoded string (base64-decoded when flagged)."""
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")
    return body


def decode_raw_body(event):
    """Return the exact request body bytes (HMAC is computed over these)."""
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        return base64.b64decode(body)
    return body.encode("utf-8")


def headers_lower(event):
    """Case-insensitive header map (Function URL v2.0 lowercases, but be robust)."""
    return {k.lower(): v for k, v in (event.get("headers") or {}).items()}


def resp(status, body="", content_type="application/json"):
    """Build the Lambda proxy response object."""
    return {"statusCode": status, "headers": {"content-type": content_type}, "body": body}
