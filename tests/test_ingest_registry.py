"""Registry + routing integration tests for the multi-source banga ingest.

Proves the P0 refactor: each source is routed to its adapter, the signature/authenticity
gate returns 401 on bad auth, a valid request normalizes + enqueues, and unknown sources
404. Boundaries (SSM secret + SQS enqueue) are stubbed — no AWS, no network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time

import boundaries
import ingest_app
import pytest
import registry
from botocore.exceptions import ClientError


# --------------------------------------------------------------------------- #
# resolve_source + get_handler (pure routing)                                 #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw_path,expected",
    [
        ("/webhook/slack", "slack"),
        ("/webhook/github", "github"),
        ("/webhook/telegram", "telegram"),
        ("/webhook/telegram-ops", "telegram-ops"),
        ("/webhook/dooray", "dooray"),
        ("/webhook/dooray-tasks", "dooray-tasks"),
        ("/webhook/unknown", "unknown"),
        ("/", "slack"),        # Function-URL root → default source (root-path back-compat)
        ("", "slack"),
        (None, "slack"),
    ],
)
def test_resolve_source(raw_path, expected) -> None:
    assert registry.resolve_source(raw_path) == expected


def test_resolve_source_honors_default_source_env(monkeypatch) -> None:
    monkeypatch.setenv("DEFAULT_SOURCE", "telegram")
    assert registry.resolve_source("/") == "telegram"
    assert registry.resolve_source("/webhook/github") == "github"  # explicit path still wins


def test_get_handler_known_sources() -> None:
    for src in ("slack", "github", "linear", "telegram", "telegram-ops", "dooray", "dooray-tasks"):
        assert registry.get_handler(src) is not None


def test_telegram_ops_is_a_distinct_handler_from_telegram() -> None:
    # R1: separate source -> separate handler (its own secret param + its own envelope source)
    assert registry.get_handler("telegram-ops") is not registry.get_handler("telegram")


def test_get_handler_unknown_source_is_none() -> None:
    assert registry.get_handler("notion") is None


def test_dooray_alias_maps_to_same_handler() -> None:
    assert registry.get_handler("dooray") is registry.get_handler("dooray-tasks")


# --------------------------------------------------------------------------- #
# lambda_handler dispatch                                                      #
# --------------------------------------------------------------------------- #
def test_unknown_source_returns_404() -> None:
    resp = ingest_app.lambda_handler({"rawPath": "/webhook/linear", "headers": {}})
    assert resp["statusCode"] == 404


def test_handler_dispatches_by_source(monkeypatch) -> None:
    monkeypatch.setitem(registry.ROUTES, "github", lambda event: boundaries.resp(200, "stub"))
    resp = ingest_app.lambda_handler({"rawPath": "/webhook/github", "headers": {}})
    assert resp["body"] == "stub"


def test_handler_reads_request_context_path_fallback(monkeypatch) -> None:
    monkeypatch.setitem(registry.ROUTES, "telegram", lambda event: boundaries.resp(200, "tg"))
    event = {"requestContext": {"http": {"path": "/webhook/telegram"}}, "headers": {}}
    resp = ingest_app.lambda_handler(event)
    assert resp["body"] == "tg"


# --------------------------------------------------------------------------- #
# shared fixtures for auth-gate + happy-path                                   #
# --------------------------------------------------------------------------- #
@pytest.fixture
def enqueued(monkeypatch):
    """Capture enqueued envelopes and route all secret reads to a per-name fake."""
    captured: list[dict] = []
    monkeypatch.setattr(boundaries, "enqueue", lambda env: captured.append(env))
    return captured


def _slack_sig(secret, ts, body):
    base = f"v0:{ts}:{body}".encode("utf-8")
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


def _gh_sig(secret, raw):
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# auth gate: every source returns 401 on bad auth                             #
# --------------------------------------------------------------------------- #
def test_slack_bad_signature_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("SLACK_SIGNING_SECRET_PARAM", "/banga/slack")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "slack-secret")
    event = {
        "rawPath": "/webhook/slack",
        "headers": {"x-slack-request-timestamp": str(int(time.time())), "x-slack-signature": "v0=bad"},
        "body": '{"type":"event_callback"}',
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_github_bad_signature_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET_PARAM", "/banga/gh")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "gh-secret")
    event = {
        "rawPath": "/webhook/github",
        "headers": {"x-hub-signature-256": "sha256=deadbeef", "x-github-event": "push",
                    "x-github-delivery": "d1"},
        "body": "{}",
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_telegram_bad_secret_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET_PARAM", "/banga/tg")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "tg-secret")
    event = {
        "rawPath": "/webhook/telegram",
        "headers": {"x-telegram-bot-api-secret-token": "wrong"},
        "body": '{"update_id": 1}',
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_telegram_ops_bad_secret_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("TELEGRAM_OPS_WEBHOOK_SECRET_PARAM", "/banga/tg-ops")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "tg-ops-secret")
    event = {
        "rawPath": "/webhook/telegram-ops",
        "headers": {"x-telegram-bot-api-secret-token": "wrong"},
        "body": '{"update_id": 1}',
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_telegram_ops_uses_its_own_secret_not_the_primary_telegram_one(monkeypatch, enqueued) -> None:
    # The ops route must verify against TELEGRAM_OPS_WEBHOOK_SECRET_PARAM only. If the primary
    # telegram secret is wired but the ops one is not, the ops route fails closed (404), never
    # borrowing the primary secret.
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET_PARAM", "/banga/tg")
    monkeypatch.delenv("TELEGRAM_OPS_WEBHOOK_SECRET_PARAM", raising=False)
    monkeypatch.setattr(
        boundaries, "get_ssm_secret", lambda _n: pytest.fail("SSM read on an unwired ops route")
    )
    event = {
        "rawPath": "/webhook/telegram-ops",
        "headers": {"x-telegram-bot-api-secret-token": "anything"},
        "body": '{"update_id": 1}',
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 404
    assert enqueued == []


def test_dooray_bad_token_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("DOORAY_TASK_HOOK_TOKEN_PARAM", "/banga/dooray")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "dooray-token")
    event = {
        "rawPath": "/webhook/dooray",
        "queryStringParameters": {"token": "wrong"},
        "body": '{"hookEventType": "postCreated"}',
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


# --------------------------------------------------------------------------- #
# happy path: every source verifies, normalizes, enqueues, returns 200        #
# --------------------------------------------------------------------------- #
def test_slack_happy_path_enqueues(monkeypatch, enqueued) -> None:
    secret = "slack-secret"
    monkeypatch.setenv("SLACK_SIGNING_SECRET_PARAM", "/banga/slack")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    inner = {"type": "app_mention", "user": "U9", "channel": "C1", "ts": "1.2", "text": "hi"}
    body = json.dumps({"type": "event_callback", "event": inner, "team_id": "T1"})
    ts = str(int(time.time()))
    event = {
        "rawPath": "/webhook/slack",
        "headers": {"x-slack-request-timestamp": ts, "x-slack-signature": _slack_sig(secret, ts, body)},
        "body": body,
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert len(enqueued) == 1
    assert enqueued[0]["source"] == "slack"
    assert enqueued[0]["event_id"] == "slack#C1#1.2"


def test_slack_url_verification_challenge(monkeypatch, enqueued) -> None:
    secret = "slack-secret"
    monkeypatch.setenv("SLACK_SIGNING_SECRET_PARAM", "/banga/slack")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    body = json.dumps({"type": "url_verification", "challenge": "abc123"})
    ts = str(int(time.time()))
    event = {
        "rawPath": "/webhook/slack",
        "headers": {"x-slack-request-timestamp": ts, "x-slack-signature": _slack_sig(secret, ts, body)},
        "body": body,
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "abc123"
    assert enqueued == []  # a challenge is never enqueued


def test_github_happy_path_enqueues(monkeypatch, enqueued) -> None:
    secret = "gh-secret"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET_PARAM", "/banga/gh")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    raw = b'{"ref":"refs/heads/main","repository":{"full_name":"example/repo"}}'
    event = {
        "rawPath": "/webhook/github",
        "headers": {"x-hub-signature-256": _gh_sig(secret, raw), "x-github-event": "push",
                    "x-github-delivery": "delivery-1"},
        "body": raw.decode("utf-8"),
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert enqueued[0]["source"] == "github"
    assert enqueued[0]["type"] == "github.push"
    assert enqueued[0]["idempotency_key"] == "delivery-1"


def test_github_missing_delivery_id_returns_400(monkeypatch, enqueued) -> None:
    secret = "gh-secret"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET_PARAM", "/banga/gh")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    raw = b"{}"
    event = {
        "rawPath": "/webhook/github",
        "headers": {"x-hub-signature-256": _gh_sig(secret, raw), "x-github-event": "push"},
        "body": raw.decode("utf-8"),
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 400
    assert enqueued == []


def test_telegram_happy_path_enqueues(monkeypatch, enqueued) -> None:
    secret = "tg-secret"
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET_PARAM", "/banga/tg")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    event = {
        "rawPath": "/webhook/telegram",
        "headers": {"x-telegram-bot-api-secret-token": secret},
        "body": json.dumps({"update_id": 42, "message": {"date": 1749548000, "text": "hi"}}),
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert enqueued[0]["source"] == "telegram"
    assert enqueued[0]["idempotency_key"] == "42"


def test_telegram_ops_happy_path_enqueues_with_ops_source(monkeypatch, enqueued) -> None:
    # Same verify+normalize as primary telegram, but the envelope source is "telegram-ops" and
    # the derived journal key namespaces on it (telegram-ops#<update_id>) — never colliding.
    secret = "tg-ops-secret"
    monkeypatch.setenv("TELEGRAM_OPS_WEBHOOK_SECRET_PARAM", "/banga/tg-ops")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    event = {
        "rawPath": "/webhook/telegram-ops",
        "headers": {"x-telegram-bot-api-secret-token": secret},
        "body": json.dumps({"update_id": 99, "message": {"date": 1749548000, "text": "yo"}}),
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert len(enqueued) == 1
    assert enqueued[0]["source"] == "telegram-ops"
    assert enqueued[0]["type"] == "telegram.message"  # adapter type derivation unchanged
    assert enqueued[0]["idempotency_key"] == "99"
    # wire shape preserved (key set/order unchanged — only the source VALUE differs)
    assert tuple(enqueued[0].keys()) == (
        "type", "source", "dedup_key", "idempotency_key", "payload", "produced_at",
    )


def test_dooray_happy_path_enqueues(monkeypatch, enqueued) -> None:
    token = "dooray-token"
    monkeypatch.setenv("DOORAY_TASK_HOOK_TOKEN_PARAM", "/banga/dooray")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: token)
    body = json.dumps({
        "hookEventType": "postCreated",
        "post": {"id": "p-1", "updatedAt": "2026-06-11T09:00:00+09:00"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    })
    event = {
        "rawPath": "/webhook/dooray",
        "queryStringParameters": {"token": token},
        "body": body,
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert enqueued[0]["source"] == "dooray"
    assert enqueued[0]["type"] == "dooray.post_created"


def test_dooray_alias_path_enqueues(monkeypatch, enqueued) -> None:
    token = "dooray-token"
    monkeypatch.setenv("DOORAY_TASK_HOOK_TOKEN_PARAM", "/banga/dooray")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: token)
    body = json.dumps({
        "hookEventType": "postCreated",
        "post": {"id": "p-2"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    })
    event = {"rawPath": "/webhook/dooray-tasks", "queryStringParameters": {"token": token}, "body": body}
    assert ingest_app.lambda_handler(event)["statusCode"] == 200
    assert enqueued[0]["source"] == "dooray"


def test_dooray_project_allow_list_blocks_unlisted(monkeypatch, enqueued) -> None:
    token = "dooray-token"
    monkeypatch.setenv("DOORAY_TASK_HOOK_TOKEN_PARAM", "/banga/dooray")
    monkeypatch.setenv("DOORAY_TASK_PROJECT_IDS", "allowed-1,allowed-2")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: token)
    body = json.dumps({"hookEventType": "postCreated", "post": {"id": "p"}, "project": {"id": "other"}})
    event = {"rawPath": "/webhook/dooray", "queryStringParameters": {"token": token}, "body": body}
    assert ingest_app.lambda_handler(event)["statusCode"] == 403
    assert enqueued == []


def test_dooray_unknown_event_type_is_acked_not_enqueued(monkeypatch, enqueued) -> None:
    token = "dooray-token"
    monkeypatch.setenv("DOORAY_TASK_HOOK_TOKEN_PARAM", "/banga/dooray")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: token)
    body = json.dumps({"hookEventType": "someUnknownEvent", "post": {"id": "p"}, "project": {"id": "x"}})
    event = {"rawPath": "/webhook/dooray", "queryStringParameters": {"token": token}, "body": body}
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "ignored"
    assert enqueued == []


# --------------------------------------------------------------------------- #
# unwired-route fail-closed: env var unset -> 404, never an unhandled 500      #
# (eval strike: a probe to /webhook/github on the default stack — where github #
#  is UNWIRED — used to KeyError -> 500 on a public Function URL)              #
# --------------------------------------------------------------------------- #
_UNWIRED_CASES = [
    ("/webhook/slack", "SLACK_SIGNING_SECRET_PARAM", {"headers": {}, "body": "{}"}),
    ("/webhook/github", "GITHUB_WEBHOOK_SECRET_PARAM", {"headers": {}, "body": "{}"}),
    ("/webhook/telegram", "TELEGRAM_WEBHOOK_SECRET_PARAM", {"headers": {}, "body": "{}"}),
    ("/webhook/telegram-ops", "TELEGRAM_OPS_WEBHOOK_SECRET_PARAM", {"headers": {}, "body": "{}"}),
    (
        "/webhook/dooray",
        "DOORAY_TASK_HOOK_TOKEN_PARAM",
        {"queryStringParameters": {"token": "x"}, "body": "{}"},
    ),
]


@pytest.mark.parametrize("raw_path,env_var,extra", _UNWIRED_CASES)
def test_unwired_source_returns_404_not_500(
    monkeypatch, enqueued, raw_path, env_var, extra
) -> None:
    monkeypatch.delenv(env_var, raising=False)  # source not wired on this instance
    # get_ssm_secret must never even be reached — poison it to prove the guard fires first.
    monkeypatch.setattr(
        boundaries, "get_ssm_secret", lambda _n: pytest.fail("SSM read on an unwired route")
    )
    resp = ingest_app.lambda_handler({"rawPath": raw_path, **extra})
    assert resp["statusCode"] == 404
    assert enqueued == []


@pytest.mark.parametrize("raw_path,env_var,extra", _UNWIRED_CASES)
def test_secret_not_provisioned_returns_401_fail_closed(
    monkeypatch, enqueued, raw_path, env_var, extra
) -> None:
    # Name wired (env set) but the SSM param does not exist yet -> ParameterNotFound -> 401,
    # ported from the predecessor service (never a 500, never accepted).
    monkeypatch.setenv(env_var, "/banga-wire-events/not-stored-yet")

    def _absent(_name):
        raise ClientError({"Error": {"Code": "ParameterNotFound"}}, "GetParameter")

    monkeypatch.setattr(boundaries, "get_ssm_secret", _absent)
    resp = ingest_app.lambda_handler({"rawPath": raw_path, **extra})
    assert resp["statusCode"] == 401
    assert enqueued == []


def test_empty_string_env_var_is_unwired_404(monkeypatch, enqueued) -> None:
    # F-6: an env var set to "" (vs deleted) must be treated as UNWIRED — never passed to SSM as
    # a parameter name — so it fails closed with 404 exactly like an absent var.
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET_PARAM", "")
    monkeypatch.setattr(
        boundaries, "get_ssm_secret", lambda _n: pytest.fail("SSM read on an empty-string param")
    )
    resp = ingest_app.lambda_handler({"rawPath": "/webhook/github", "headers": {}, "body": "{}"})
    assert resp["statusCode"] == 404
    assert enqueued == []


# --------------------------------------------------------------------------- #
# root "/" e2e — a root-path Function-URL integration posts to the URL        #
# root; it must route to slack via DEFAULT_SOURCE and run the full flow        #
# --------------------------------------------------------------------------- #
def test_slack_root_path_full_flow_enqueues(monkeypatch, enqueued) -> None:
    secret = "slack-secret"
    monkeypatch.setenv("SLACK_SIGNING_SECRET_PARAM", "/banga-events/slack-signing-secret")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    inner = {"type": "app_mention", "user": "U9", "channel": "C1", "ts": "1.2", "text": "hi"}
    body = json.dumps({"type": "event_callback", "event": inner, "team_id": "T1"})
    ts = str(int(time.time()))
    event = {
        "rawPath": "/",  # Function-URL root, no /webhook/{source} segment
        "headers": {
            "x-slack-request-timestamp": ts,
            "x-slack-signature": _slack_sig(secret, ts, body),
        },
        "body": body,
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert len(enqueued) == 1
    assert enqueued[0]["source"] == "slack"
    assert enqueued[0]["event_id"] == "slack#C1#1.2"


# --------------------------------------------------------------------------- #
# linear (T-B, 2026-08-07)                                                    #
# --------------------------------------------------------------------------- #
def _linear_sig(secret: str, raw: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def _linear_raw(ts_ms: int) -> bytes:
    return json.dumps({"action": "create", "type": "Comment",
                       "data": {"id": "c-1"}, "webhookTimestamp": ts_ms}).encode()


def test_linear_bad_signature_returns_401(monkeypatch, enqueued) -> None:
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET_PARAM", "/banga/linear")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: "linear-secret")
    event = {
        "rawPath": "/webhook/linear",
        "headers": {"linear-signature": "deadbeef", "linear-delivery": "d1"},
        "body": _linear_raw(int(time.time() * 1000)).decode("utf-8"),
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_linear_missing_delivery_returns_400(monkeypatch, enqueued) -> None:
    secret = "linear-secret"
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET_PARAM", "/banga/linear")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    raw = _linear_raw(int(time.time() * 1000))
    event = {
        "rawPath": "/webhook/linear",
        "headers": {"linear-signature": _linear_sig(secret, raw)},
        "body": raw.decode("utf-8"),
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 400
    assert enqueued == []


def test_linear_stale_timestamp_returns_401(monkeypatch, enqueued) -> None:
    secret = "linear-secret"
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET_PARAM", "/banga/linear")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    raw = _linear_raw(int((time.time() - 3600) * 1000))  # signed, but an hour old (replay)
    event = {
        "rawPath": "/webhook/linear",
        "headers": {"linear-signature": _linear_sig(secret, raw), "linear-delivery": "d1"},
        "body": raw.decode("utf-8"),
    }
    assert ingest_app.lambda_handler(event)["statusCode"] == 401
    assert enqueued == []


def test_linear_happy_path_enqueues(monkeypatch, enqueued) -> None:
    secret = "linear-secret"
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET_PARAM", "/banga/linear")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: secret)
    raw = _linear_raw(int(time.time() * 1000))
    event = {
        "rawPath": "/webhook/linear",
        "headers": {"linear-signature": _linear_sig(secret, raw), "linear-delivery": "delivery-9",
                    "linear-event": "Comment"},
        "body": raw.decode("utf-8"),
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 200 and resp["body"] == "queued"
    assert enqueued[0]["source"] == "linear"
    assert enqueued[0]["type"] == "linear.comment.create"
    assert enqueued[0]["idempotency_key"] == "delivery-9"
    assert enqueued[0]["dedup_key"] == "linear.comment.create:c-1"


def test_linear_unwired_returns_404(monkeypatch, enqueued) -> None:
    monkeypatch.delenv("LINEAR_WEBHOOK_SECRET_PARAM", raising=False)
    event = {"rawPath": "/webhook/linear", "headers": {}, "body": "{}"}
    assert ingest_app.lambda_handler(event)["statusCode"] == 404
    assert enqueued == []
