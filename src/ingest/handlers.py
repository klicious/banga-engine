"""Per-source ingest orchestration for the banga registry.

Each handler runs the same clean-queue pipeline: verify signature/authenticity ->
normalize to the banga envelope -> enqueue -> respond. No dedup, no playbook, no
supersession here. Source semantics for github/telegram/dooray are ported from
the predecessor service; slack is the pre-existing single-source path re-homed as one
adapter among peers (its behavior is byte-identical to the 2026-07-30 deploy).

Secret param NAMES come from per-source env vars (values live in SSM, resolved lazily
by ``boundaries.resolve_secret`` — never a value in code or template). Fail-closed by
construction: a source whose env var is unset on this instance raises ``UnwiredSource``
(the dispatcher answers 404 — the route is enabled nowhere on this stack), and a wired
name whose SSM secret is not yet stored raises ``SecretNotProvisioned`` (401). Neither
is ever an unhandled 500 on the public Function URL (AuthType NONE).
"""

import json
import os
import time
from datetime import UTC, datetime

import boundaries
import dooray_task_adapter as dt
import github_adapter as gh
import linear_adapter as ln
import slack_adapter
import telegram_adapter as tg
from _wireclock import to_iso

_INVALID_SIG = "invalid signature"
_BAD_PAYLOAD = "bad payload"
_QUEUED = "queued"


def handle_slack(event):
    """Slack Function-URL path: v0 signature gate + url_verification + drop filter."""
    raw_body = boundaries.decode_text_body(event)
    hdrs = boundaries.headers_lower(event)
    secret = boundaries.resolve_secret("SLACK_SIGNING_SECRET_PARAM")
    if not slack_adapter.verify_signature(
        secret, hdrs.get("x-slack-request-timestamp", ""), raw_body,
        hdrs.get("x-slack-signature", ""), int(time.time()),
    ):
        return boundaries.resp(401, _INVALID_SIG)
    try:
        payload = json.loads(raw_body)
    except (ValueError, TypeError):
        return boundaries.resp(400, _BAD_PAYLOAD)
    kind = payload.get("type")
    if kind == "url_verification":
        return boundaries.resp(200, payload.get("challenge", ""), "text/plain")
    if kind != "event_callback":
        return boundaries.resp(200, "ignored")
    inner = payload.get("event") or {}
    if slack_adapter.should_drop(inner, os.environ.get("BOT_USER_ID", "")):
        return boundaries.resp(200, "dropped")
    boundaries.enqueue(slack_adapter.normalize(inner, payload, hdrs.get("x-slack-retry-num", "")))
    return boundaries.resp(200, _QUEUED)


def handle_github(event):
    """GitHub webhook path: X-Hub-Signature-256 HMAC gate over the raw body."""
    raw_body = boundaries.decode_raw_body(event)
    hdrs = boundaries.headers_lower(event)
    secret = boundaries.resolve_secret("GITHUB_WEBHOOK_SECRET_PARAM")
    if not gh.verify(raw_body, secret, hdrs.get("x-hub-signature-256")):
        return boundaries.resp(401, _INVALID_SIG)
    delivery_id = hdrs.get("x-github-delivery", "")
    if not delivery_id:
        return boundaries.resp(400, "missing x-github-delivery")
    received_iso = to_iso(datetime.now(UTC))
    try:
        envelope = gh.normalize(raw_body, hdrs.get("x-github-event", "unknown"), delivery_id, received_iso)
    except json.JSONDecodeError:
        return boundaries.resp(400, "body is not JSON")
    boundaries.enqueue(envelope)
    return boundaries.resp(200, _QUEUED)


def handle_linear(event):
    """Linear webhook path: Linear-Signature HMAC gate over the raw body + replay window.

    Wired for a Linear workspace capture (T-B, 2026-08-07): Issue / Comment /
    Project events posted by Linear to ``/webhook/linear``. Signature is a bare hex
    HMAC-SHA256 of the raw body; ``Linear-Delivery`` is the per-delivery idempotency key;
    the body's signed ``webhookTimestamp`` gives the fail-closed replay window.
    """
    raw_body = boundaries.decode_raw_body(event)
    hdrs = boundaries.headers_lower(event)
    secret = boundaries.resolve_secret("LINEAR_WEBHOOK_SECRET_PARAM")
    if not ln.verify(raw_body, secret, hdrs.get("linear-signature")):
        return boundaries.resp(401, _INVALID_SIG)
    delivery_id = hdrs.get("linear-delivery", "")
    if not delivery_id:
        return boundaries.resp(400, "missing linear-delivery")
    try:
        payload = ln.parse_body(raw_body)
    except ValueError:
        return boundaries.resp(400, _BAD_PAYLOAD)
    if not ln.fresh(payload, time.time()):
        return boundaries.resp(401, "stale webhook timestamp")
    received_iso = to_iso(datetime.now(UTC))
    boundaries.enqueue(ln.normalize(payload, hdrs.get("linear-event", ""), delivery_id, received_iso))
    return boundaries.resp(200, _QUEUED)


def handle_telegram(event):
    """Telegram setWebhook path: X-Telegram-Bot-Api-Secret-Token constant-time gate."""
    raw_body = boundaries.decode_raw_body(event)
    hdrs = boundaries.headers_lower(event)
    secret = boundaries.resolve_secret("TELEGRAM_WEBHOOK_SECRET_PARAM")
    if not tg.verify(hdrs.get("x-telegram-bot-api-secret-token"), secret):
        return boundaries.resp(401, _INVALID_SIG)
    try:
        update = tg.parse_body(raw_body)
    except ValueError:
        return boundaries.resp(400, _BAD_PAYLOAD)
    update_id = str(update.get("update_id", ""))
    if not update_id:
        return boundaries.resp(400, "missing update_id")
    boundaries.enqueue(tg.normalize(update, to_iso(datetime.now(UTC))))
    return boundaries.resp(200, _QUEUED)


_TELEGRAM_OPS_SOURCE = "telegram-ops"


def handle_telegram_ops(event):
    """Telegram setWebhook path for a second bot ("ops") — operator ruling R1 (2026-08-01).

    Byte-identical gate + normalize to ``handle_telegram`` (same constant-time
    ``X-Telegram-Bot-Api-Secret-Token`` verify via ``telegram_adapter``), but with its OWN
    secret param (``TELEGRAM_OPS_WEBHOOK_SECRET_PARAM``) and a distinct ``telegram-ops`` source
    stamped on the envelope AFTER normalize. The telegram adapter is reused verbatim (unaltered);
    only the envelope's ``source`` value is overridden here, so the wire key set/order is
    unchanged and the primary telegram source keeps failing/normalizing exactly as before. Fail
    closed on an unwired/unprovisioned param exactly like every other source (resolve_secret ->
    UnwiredSource 404 / SecretNotProvisioned 401).
    """
    raw_body = boundaries.decode_raw_body(event)
    hdrs = boundaries.headers_lower(event)
    secret = boundaries.resolve_secret("TELEGRAM_OPS_WEBHOOK_SECRET_PARAM")
    if not tg.verify(hdrs.get("x-telegram-bot-api-secret-token"), secret):
        return boundaries.resp(401, _INVALID_SIG)
    try:
        update = tg.parse_body(raw_body)
    except ValueError:
        return boundaries.resp(400, _BAD_PAYLOAD)
    update_id = str(update.get("update_id", ""))
    if not update_id:
        return boundaries.resp(400, "missing update_id")
    envelope = tg.normalize(update, to_iso(datetime.now(UTC)))
    envelope["source"] = _TELEGRAM_OPS_SOURCE  # R1: distinct source (key present, order kept)
    boundaries.enqueue(envelope)
    return boundaries.resp(200, _QUEUED)


def handle_dooray(event):
    """Dooray task-webhook path: capability-URL ?token= gate + optional project allow-list."""
    raw_body = boundaries.decode_raw_body(event)
    path_token = str((event.get("queryStringParameters") or {}).get("token", ""))
    expected = boundaries.resolve_secret("DOORAY_TASK_HOOK_TOKEN_PARAM")
    if not dt.verify_token(path_token, expected):
        return boundaries.resp(401, _INVALID_SIG)
    try:
        body = dt.parse_body(raw_body)
    except ValueError:
        return boundaries.resp(400, _BAD_PAYLOAD)
    if not _dooray_project_allowed(body):
        return boundaries.resp(403, "project not in allow-list")
    if str(body.get("hookEventType", "")) not in dt.TASK_EVENT_TYPES:
        return boundaries.resp(200, "ignored")  # unknown event type: ack, don't retry-storm
    boundaries.enqueue(dt.normalize(body, raw_body, to_iso(datetime.now(UTC))))
    return boundaries.resp(200, _QUEUED)


def _dooray_project_allowed(body):
    """Defense-in-depth allow-list on project.id (empty env var = allow all)."""
    allowed = {p.strip() for p in os.environ.get("DOORAY_TASK_PROJECT_IDS", "").split(",") if p.strip()}
    if not allowed:
        return True
    return str((body.get("project") or {}).get("id", "")) in allowed
