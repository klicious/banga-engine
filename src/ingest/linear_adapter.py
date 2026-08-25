"""Linear webhook source adapter — pure verify + normalize (T-B, 2026-08-07).

Built on the ``github_adapter`` pattern (P0 migration shape): pure verify + normalize
logic with ZERO AWS imports, unit-testable offline; the ingest handler injects the
secret. The emitted envelope is the flat common wire body (``envelope.WIRE_KEYS``).

Linear webhook contract (developers.linear.app/docs/graphql/webhooks):
  * ``Linear-Signature`` header = HMAC-SHA256 **hex** digest of the RAW request body
    under the webhook signing secret — NO ``sha256=`` prefix (unlike GitHub).
  * ``Linear-Delivery`` header = a UUID unique per delivery (the idempotency key).
  * ``Linear-Event`` header = the entity type (Issue / Comment / Project / ...).
  * body ``webhookTimestamp`` (ms epoch) is signed inside the body — checking it
    against a skew window gives replay protection (Linear's own recommendation).

HMAC rule: verify against the RAW request body bytes (never re-serialized JSON) with a
constant-time ``hmac.compare_digest``; bytes-compare with ``surrogateescape`` so a
crafted non-ASCII header fails 401, never 500 (the github_adapter lesson, kept).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

from _wireclock import to_iso

SOURCE = "linear"
MAX_SKEW_SECONDS = 300


def verify(raw_body: bytes, secret: str, signature_header: str | None) -> bool:
    """Return True iff ``signature_header`` is a valid HMAC-SHA256 hex of ``raw_body``.

    Header form is a bare hex digest (Linear ``Linear-Signature``). Missing or malformed
    headers return False (the caller maps that to 401). Constant-time; never raises.
    """
    if not signature_header or not secret:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    try:
        return hmac.compare_digest(
            expected.encode("ascii"),
            signature_header.encode("utf-8", "surrogateescape"),
        )
    except (TypeError, ValueError):
        return False


def parse_body(raw_body: bytes) -> dict[str, Any]:
    """Parse the raw body to the Linear payload dict; raise ValueError on anything else."""
    try:
        body = json.loads(raw_body)
    except (ValueError, TypeError) as exc:
        raise ValueError("body is not JSON") from exc
    if not isinstance(body, dict):
        raise ValueError("body is not a JSON object")
    return body


def fresh(payload: dict[str, Any], now_seconds: float) -> bool:
    """Replay window: ``webhookTimestamp`` (ms epoch, signed inside the body) within skew.

    Fail-closed like the Slack skew check: an absent or malformed timestamp returns False
    (Linear stamps it on every delivery — its absence means a non-Linear or replayed body).
    """
    ts_ms = payload.get("webhookTimestamp")
    try:
        return abs(now_seconds - float(ts_ms) / 1000.0) <= MAX_SKEW_SECONDS
    except (TypeError, ValueError):
        return False


def produced_at(payload: dict[str, Any], received_iso: str) -> str:
    """Source-clock timestamp: ``webhookTimestamp`` (ms epoch) as fixed-width UTC ISO,
    else the ingest clock."""
    ts_ms = payload.get("webhookTimestamp")
    try:
        return to_iso(datetime.fromtimestamp(float(ts_ms) / 1000.0, UTC))
    except (TypeError, ValueError, OSError, OverflowError):
        return received_iso


def normalize(
    payload: dict[str, Any], event_header: str, delivery_id: str, received_iso: str
) -> dict[str, Any]:
    """Build the flat common wire envelope (``WIRE_KEYS``) from a Linear delivery.

    ``idempotency_key == delivery_id`` always (``Linear-Delivery`` UUID, unique per delivery).
    ``dedup_key``: coarse per entity+action (``linear.{entity}.{action}:{data.id}``) so a burst
    of updates to one issue collapses to its latest downstream (the payload carries the full
    entity snapshot, so last-wins is lossless for triggering); falls back to ``delivery_id``
    when the payload carries no ``data.id`` (safe no-op, supersession OFF).
    ``type == linear.{entity}.{action}`` (e.g. ``linear.issue.update``).
    """
    entity = str(payload.get("type") or event_header or "unknown").lower()
    action = str(payload.get("action") or "event")
    data_id = str((payload.get("data") or {}).get("id") or "")
    kind = f"linear.{entity}.{action}"
    return {
        "type": kind,
        "source": SOURCE,
        "dedup_key": f"{kind}:{data_id}" if data_id else delivery_id,
        "idempotency_key": delivery_id,
        "payload": payload,
        "produced_at": produced_at(payload, received_iso),
    }
