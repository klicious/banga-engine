"""ATTEST v1 — the cross-repo lane-attestation MAC stamped on every envelope at ingest.

banga stays a CLEAN queue, but a downstream lane consumer needs to prove a lane line was minted
by THIS ingest and not hand-forged into the lane file (the banga lane is an unauthenticated
append-only JSONL — a hand-written line looks like a real ACKed row). ATTEST v1 binds the
envelope's identity fields + a canonical hash of the payload under an HMAC-SHA256 keyed by an
SSM SecureString (``/banga-events/lane-attest-key``). Ingest is the ONLY minter (fail-open); the
consumer is the fail-closed verifier. This module is the single source of truth for the wire
format — the parallel consumer implementation is written against THIS exact text.

Contract (v1 — frozen; a change is v2, never a silent edit):
  * ``canonical_json(x)`` = ``json.dumps(x, sort_keys=True, separators=(",",":"),
    ensure_ascii=False)``
  * ``normalize(payload)`` deep-maps dicts/lists; a ``Decimal`` d -> ``int(d)`` when
    ``d == d.to_integral_value()`` else ``float(d)``; everything else is unchanged. At ingest the
    payload is native JSON (no Decimal) so this is a no-op — it is implemented anyway because the
    CONSUMER reads DynamoDB (every Number comes back Decimal) and must reproduce the identical
    hash. NEVER ``% 1`` on a Decimal: it raises InvalidOperation above 28 significant digits.
  * ``payload_sha256`` = ``sha256(canonical_json(normalize(payload)).encode("utf-8")).hexdigest()``
  * MAC message (7 lines, 6 ``\n`` separators, NO trailing newline):
        banga-attest-v1\n{source}\n{type}\n{dedup_key}\n{idempotency_key}\n{produced_at}\n{payload_sha256}
    each field ``str``-coerced (a missing wire field -> ""), UTF-8 encoded.
  * ``attest`` = ``hmac.new(key.encode("utf-8"), msg.encode("utf-8"), sha256).hexdigest()``

The stamp adds three OPTIONAL envelope fields — ``attest``, ``attest_ver`` ("v1"),
``payload_sha256`` — leaving the wire key set/order otherwise intact. stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from decimal import Decimal
from typing import Any

ATTEST_VER = "v1"
_MSG_PREFIX = "banga-attest-v1"

# The three OPTIONAL fields ATTEST v1 adds to an envelope. Consumers (journal/drain/store) must
# tolerate their presence and preserve them verbatim; they are never part of ``WIRE_KEYS``.
ATTEST_FIELDS = ("attest", "attest_ver", "payload_sha256")


def canonical_json(x: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8 literals (never ``\\uXXXX``)."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize(payload: Any) -> Any:
    """Deep-map a payload to a canonical numeric form (Decimal -> int/float), else unchanged.

    ``int(d) if d == d.to_integral_value() else float(d)`` — the ``to_integral_value`` comparison
    is Decimal-context-safe for arbitrarily long integers (``d % 1`` is NOT: it raises
    InvalidOperation past 28 significant digits, e.g. a 30-digit telegram id read back from DDB).
    """
    if isinstance(payload, Decimal):
        return int(payload) if payload == payload.to_integral_value() else float(payload)
    if isinstance(payload, dict):
        return {k: normalize(v) for k, v in payload.items()}
    if isinstance(payload, list):
        return [normalize(v) for v in payload]
    return payload


def payload_sha256(payload: Any) -> str:
    """SHA-256 hex of the canonical JSON of the normalized payload."""
    return hashlib.sha256(canonical_json(normalize(payload)).encode("utf-8")).hexdigest()


def _mac_message(envelope: dict[str, Any], payload_hash: str) -> str:
    """Build the 7-line ATTEST v1 MAC message (missing wire fields coerce to "")."""
    return "\n".join(
        [
            _MSG_PREFIX,
            str(envelope.get("source", "")),
            str(envelope.get("type", "")),
            str(envelope.get("dedup_key", "")),
            str(envelope.get("idempotency_key", "")),
            str(envelope.get("produced_at", "")),
            payload_hash,
        ]
    )


def compute(envelope: dict[str, Any], key: str) -> tuple[str, str]:
    """Return ``(attest_hex, payload_sha256_hex)`` for an envelope under ``key``.

    ``key`` is the SSM SecureString value (UTF-8); it is never logged or returned.
    """
    payload_hash = payload_sha256(envelope.get("payload"))
    mac = hmac.new(
        key.encode("utf-8"), _mac_message(envelope, payload_hash).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return mac, payload_hash


def stamp(envelope: dict[str, Any], key: str) -> dict[str, Any]:
    """Return a COPY of ``envelope`` with the three ATTEST v1 fields added (input not mutated)."""
    mac, payload_hash = compute(envelope, key)
    stamped = dict(envelope)
    stamped["attest"] = mac
    stamped["attest_ver"] = ATTEST_VER
    stamped["payload_sha256"] = payload_hash
    return stamped
