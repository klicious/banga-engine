"""Unit tests for src/ingest/telegram_adapter.py (ported source adapter).

Ported from the predecessor service's tests/test_lambda_telegram_adapter.py (the Lambda-side adapter
tests) for the 2026-07-30 source migration. Covers verify, normalize, parse_body, and the
shared wire clock in isolation — no AWS calls. src/ingest is on sys.path via conftest.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import _wireclock as wireclock  # shared Lambda wire clock
import pytest
import telegram_adapter as tg

_WEBHOOK_SECRET = "test-webhook-secret-32chars-ok"


# =============================================================================
# verify()
# =============================================================================


def test_lambda_tg_verify_matching_secret_returns_true() -> None:
    assert tg.verify(_WEBHOOK_SECRET, _WEBHOOK_SECRET) is True


def test_lambda_tg_verify_wrong_secret_returns_false() -> None:
    assert tg.verify("wrong", _WEBHOOK_SECRET) is False


def test_lambda_tg_verify_none_header_returns_false() -> None:
    assert tg.verify(None, _WEBHOOK_SECRET) is False


def test_lambda_tg_verify_empty_string_header_returns_false() -> None:
    assert tg.verify("", _WEBHOOK_SECRET) is False


# =============================================================================
# parse_body()
# =============================================================================


def test_lambda_tg_parse_body_valid_json_object() -> None:
    raw = json.dumps({"update_id": 1}).encode()
    assert tg.parse_body(raw) == {"update_id": 1}


def test_lambda_tg_parse_body_invalid_json_raises_value_error() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        tg.parse_body(b"not json")


def test_lambda_tg_parse_body_json_array_raises_value_error() -> None:
    with pytest.raises(ValueError, match="must be a JSON object"):
        tg.parse_body(b"[1, 2, 3]")


# =============================================================================
# normalize() — event type derivation
# =============================================================================


def test_lambda_tg_normalize_message_update_type() -> None:
    update = {"update_id": 100, "message": {"date": 1749548000, "text": "hi"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["type"] == "telegram.message"


def test_lambda_tg_normalize_edited_message_type() -> None:
    update = {"update_id": 101, "edited_message": {"date": 1749548000, "text": "edited"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["type"] == "telegram.edited_message"


def test_lambda_tg_normalize_callback_query_type() -> None:
    update = {"update_id": 102, "callback_query": {"id": "q1", "data": "btn1"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["type"] == "telegram.callback_query"


def test_lambda_tg_normalize_inline_query_type() -> None:
    update = {"update_id": 103, "inline_query": {"id": "iq1", "query": "search"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["type"] == "telegram.inline_query"


def test_lambda_tg_normalize_unknown_type_falls_back_to_telegram_update() -> None:
    update = {"update_id": 104, "some_future_field": {}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["type"] == "telegram.update"


# =============================================================================
# normalize() — wire envelope fields
# =============================================================================


def test_lambda_tg_normalize_wire_keys_are_complete() -> None:
    """All WIRE_KEYS present in the normalized envelope."""
    update = {"update_id": 200, "message": {"date": 1749548000, "text": "hi"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert set(env.keys()) == {
        "type",
        "source",
        "dedup_key",
        "idempotency_key",
        "payload",
        "produced_at",
    }


def test_lambda_tg_normalize_source_is_telegram() -> None:
    update = {"update_id": 201, "message": {"date": 1749548000}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["source"] == "telegram"


def test_lambda_tg_normalize_dedup_key_equals_idempotency_key_equals_update_id() -> None:
    update = {"update_id": 202, "message": {"date": 1749548000}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["dedup_key"] == "202"
    assert env["idempotency_key"] == "202"


def test_lambda_tg_normalize_payload_is_full_update() -> None:
    update = {"update_id": 203, "message": {"date": 1749548000, "text": "payload test"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["payload"] == update


def test_lambda_tg_normalize_produced_at_from_message_date() -> None:
    """produced_at is derived from message.date when present (epoch seconds → ISO)."""
    update = {
        "update_id": 204,
        "message": {"date": 1749548000, "text": "ts test"},
    }
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    ts = env["produced_at"]
    assert ts.endswith("Z")
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    assert dt.tzinfo is not None
    assert dt.year == 2025  # epoch 1749548000 is in 2025


def test_lambda_tg_normalize_produced_at_fallback_when_no_date() -> None:
    """produced_at falls back to received_iso when the Update has no date field."""
    fallback = "2026-06-10T12:00:00.000Z"
    update = {"update_id": 205, "some_future_field": {}}
    env = tg.normalize(update, fallback)
    assert env["produced_at"] == fallback


def test_lambda_tg_normalize_missing_update_id_yields_unknown_key() -> None:
    """When update_id is absent, dedup/idempotency keys fall back to 'unknown'."""
    update = {"message": {"date": 1749548000, "text": "no id"}}
    env = tg.normalize(update, "2026-06-10T00:00:00.000Z")
    assert env["dedup_key"] == "unknown"
    assert env["idempotency_key"] == "unknown"


# =============================================================================
# _wireclock.to_iso() — UTC formatting
# =============================================================================


def test_lambda_tg_iso_naive_datetime_treated_as_utc() -> None:
    dt = datetime(2026, 6, 10, 12, 30, 45, 123000)  # naive
    assert wireclock.to_iso(dt) == "2026-06-10T12:30:45.123Z"


def test_lambda_tg_iso_utc_datetime() -> None:
    dt = datetime(2026, 6, 10, 0, 0, 0, 0, tzinfo=UTC)
    assert wireclock.to_iso(dt) == "2026-06-10T00:00:00.000Z"


def test_lambda_tg_iso_milliseconds_zero_padded() -> None:
    dt = datetime(2026, 6, 10, 0, 0, 0, 5000, tzinfo=UTC)  # 5ms
    assert wireclock.to_iso(dt) == "2026-06-10T00:00:00.005Z"
