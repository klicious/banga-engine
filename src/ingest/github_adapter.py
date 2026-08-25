"""GitHub webhook source adapter — pure verify + normalize.

Ported verbatim (logic) from the predecessor service's ``sam/src/github_adapter.py`` as part of the
2026-07-30 source-adapter migration (P0). Pure verify + normalize logic, with ZERO AWS
imports, so the whole HMAC/normalize surface is unit-testable offline (the ingest handler
injects the secret + boto3 clients).

The emitted envelope is the flat common wire body (``envelope.WIRE_KEYS``).

HMAC rule: verify against the RAW request body bytes (never re-serialized JSON) with a
constant-time ``hmac.compare_digest`` over ``X-Hub-Signature-256``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime
from typing import Any

from _wireclock import to_iso

SOURCE = "github"


def verify(raw_body: bytes, secret: str, signature_header: str | None) -> bool:
    """Return True iff ``signature_header`` is a valid HMAC-SHA256 of ``raw_body``.

    Header form is ``sha256=<hex>`` (GitHub ``X-Hub-Signature-256``). Missing or
    malformed headers return False (the caller maps that to 401). Comparison is
    constant-time; never raises on a bad signature.

    ``hmac.compare_digest`` raises ``TypeError`` when either operand is a non-ASCII
    string (CPython enforces ASCII-only for str arguments). A crafted
    ``X-Hub-Signature-256`` with non-ASCII bytes would produce an unhandled 500
    instead of 401. Fix: compare bytes; encode the header with ``'surrogateescape'``
    so any byte sequence is round-trippable without raising.
    """
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    try:
        return hmac.compare_digest(
            expected.encode("ascii"),
            signature_header.encode("utf-8", "surrogateescape"),
        )
    except (TypeError, ValueError):
        return False


def produced_at(payload: dict[str, Any], received_iso: str) -> str:
    """Source-clock timestamp: ``head_commit.timestamp`` (RFC3339, may carry an
    offset like ``+09:00``) normalized to UTC fixed-width; else the ingest clock.
    """
    head = payload.get("head_commit") or {}
    ts = head.get("timestamp")
    if not ts:
        return received_iso
    try:
        return to_iso(datetime.fromisoformat(ts))
    except (ValueError, TypeError):
        return received_iso


def _push_dedup_key(payload: dict[str, Any], delivery_id: str) -> str:
    """Coarse dedup_key for github.push events.

    Key: ``github.push:{repo}:{ref}`` where ``repo`` is ``repository.full_name`` and
    ``ref`` is the ``ref`` field. Both must be non-empty strings; if either is absent
    the function falls back to ``delivery_id`` (safe no-op).

    Effect: two push deliveries to the same repo+ref share the same dedup_key, so a
    downstream last-wins consumer keeps only the latest. The idempotency_key remains
    delivery_id, so nothing drops the second delivery in transport.
    """
    repo: Any = (payload.get("repository") or {}).get("full_name")
    ref: Any = payload.get("ref")
    if repo and ref and isinstance(repo, str) and isinstance(ref, str):
        return f"github.push:{repo}:{ref}"
    return delivery_id


def normalize(
    raw_body: bytes, github_event: str, delivery_id: str, received_iso: str
) -> dict[str, Any]:
    """Build the flat common wire envelope (``WIRE_KEYS``) from a GitHub delivery.

    ``idempotency_key == delivery_id`` always (unique per delivery).
    ``dedup_key``: coarse for ``github.push`` (``github.push:{repo}:{ref}``);
    ``delivery_id`` for all other event types (supersession OFF).
    ``type == github.<event>``.
    """
    payload = json.loads(raw_body)
    if github_event == "push":
        dedup_key = _push_dedup_key(payload, delivery_id)
    else:
        dedup_key = delivery_id
    return {
        "type": f"github.{github_event}",
        "source": SOURCE,
        "dedup_key": dedup_key,
        "idempotency_key": delivery_id,
        "payload": payload,
        "produced_at": produced_at(payload, received_iso),
    }
