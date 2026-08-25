"""Telegram webhook (setWebhook) source adapter — pure verify + normalize.

Ported verbatim (logic) from the predecessor service's ``sam/src/telegram_adapter.py`` as part of
the 2026-07-30 source-adapter migration (P0). Telegram's setWebhook push mode delivers
POST requests to a registered URL. Auth uses a ``secret_token`` registered at setWebhook
time and echoed back in the ``X-Telegram-Bot-Api-Secret-Token`` request header. The
comparison is constant-time (``hmac.compare_digest``) — the secret never appears in the body.

Telegram Update shape (relevant fields):
  {"update_id": 12345, "message": {...} | None, "callback_query": {...} | None, ...}

``update_id`` is the idempotency key (unique per bot across all updates; Telegram
guarantees no reuse). ``type`` is derived from the highest-priority present key
(``message`` -> ``telegram.message``, etc.; fallback -> ``telegram.update``).

Live wiring (secret param name, setWebhook URL) is operator-tapped at migration P2.
Self-contained: stdlib + the shared ``_wireclock``.
"""

from __future__ import annotations

import hmac
import json
from datetime import UTC, datetime
from typing import Any

from _wireclock import to_iso

SOURCE = "telegram"

# Priority-ordered mapping from Update field name to event type.
_UPDATE_TYPE_MAP: list[tuple[str, str]] = [
    ("message", "telegram.message"),
    ("edited_message", "telegram.edited_message"),
    ("channel_post", "telegram.channel_post"),
    ("callback_query", "telegram.callback_query"),
    ("inline_query", "telegram.inline_query"),
]


def verify(secret_token_header: str | None, expected_secret: str) -> bool:
    """Return True iff the ``X-Telegram-Bot-Api-Secret-Token`` header matches.

    Comparison is constant-time (``hmac.compare_digest``). Missing or empty
    header returns False; never raises.
    """
    if not secret_token_header:
        return False
    try:
        return hmac.compare_digest(str(secret_token_header), str(expected_secret))
    except TypeError:
        return False


def _event_type(update: dict[str, Any]) -> str:
    """Derive the event type from the first matching Update field."""
    for field, etype in _UPDATE_TYPE_MAP:
        if field in update:
            return etype
    return "telegram.update"


def _produced_at(update: dict[str, Any], fallback: str) -> str:
    """Extract UTC timestamp from the Update's date field (epoch seconds).

    Looks in ``message.date``, ``callback_query.message.date``, etc.
    Falls back to the ingest clock when no date is found.
    """
    for field, _ in _UPDATE_TYPE_MAP:
        sub = update.get(field)
        if isinstance(sub, dict):
            date_val = sub.get("date")
            if date_val is not None:
                try:
                    dt = datetime.fromtimestamp(int(date_val), tz=UTC)
                    return to_iso(dt)
                except (ValueError, TypeError, OSError, OverflowError):
                    pass
    return fallback


def normalize(update: dict[str, Any], received_iso: str) -> dict[str, Any]:
    """Build the flat common wire envelope from a Telegram Update.

    ``idempotency_key == dedup_key == str(update_id)`` (each Update is independent;
    no coarsening).
    """
    update_id = str(update.get("update_id", "unknown"))
    return {
        "type": _event_type(update),
        "source": SOURCE,
        "dedup_key": update_id,
        "idempotency_key": update_id,
        "payload": update,
        "produced_at": _produced_at(update, received_iso),
    }


def parse_body(raw_body: bytes) -> dict[str, Any]:
    """Parse a Telegram Update POST body from raw bytes.

    Returns the parsed dict, or raises ``ValueError`` if the body is not valid JSON
    or not a JSON object.
    """
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Telegram update body is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Telegram update body must be a JSON object")
    return parsed
