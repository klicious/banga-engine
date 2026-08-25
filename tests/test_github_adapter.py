"""Unit tests for the GitHub source adapter (src/ingest/github_adapter.py).

Ported from the predecessor service (tests/test_github_adapter.py) for the 2026-07-30 source
migration. Pure, offline. Pins the HMAC algorithm against a known payload + secret and
the normalize/produced_at contract.

banga adaptations:
  * WIRE_KEYS comes from banga's ``envelope`` module (was the predecessor's sqs module).
  * The dual-copy ISO fidelity tests (which cross-asserted the Lambda clock against a
    second in-package copy) become single-formatter format invariants — banga ships ONE
    wire clock, so there is no second copy to diverge from.
  * The non-ASCII-header 401 test drives banga's registry handler (ingest_app) rather than
    the predecessor service's monolithic handler module.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from typing import Any

import github_adapter as gh  # src/ingest on sys.path via conftest
from _wireclock import to_iso as wire_to_iso
from envelope import WIRE_KEYS
from hypothesis import given, settings
from hypothesis import strategies as st

_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

SECRET = "s3cr3t-webhook-key"
RAW = b'{"ref":"refs/heads/main","repository":{"full_name":"example/repo"}}'


def _sign(secret: str, raw: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


# --- verify ----------------------------------------------------------------
def test_verify_accepts_known_signature() -> None:
    assert gh.verify(RAW, SECRET, _sign(SECRET, RAW)) is True


def test_verify_rejects_tampered_body() -> None:
    assert gh.verify(RAW + b" ", SECRET, _sign(SECRET, RAW)) is False


def test_verify_rejects_tampered_signature() -> None:
    good = _sign(SECRET, RAW)
    flipped = good[:-1] + ("0" if good[-1] != "0" else "1")
    assert gh.verify(RAW, SECRET, flipped) is False


def test_verify_rejects_wrong_secret() -> None:
    assert gh.verify(RAW, SECRET, _sign("other-secret", RAW)) is False


def test_verify_rejects_missing_or_malformed_header() -> None:
    assert gh.verify(RAW, SECRET, None) is False
    assert gh.verify(RAW, SECRET, "") is False
    assert gh.verify(RAW, SECRET, "deadbeef") is False  # no sha256= prefix


# non-ASCII signature header must return False (never raise TypeError → 500)
def test_verify_non_ascii_header_returns_false_not_exception() -> None:
    """A crafted X-Hub-Signature-256 with non-ASCII chars must return False, not raise.

    Before the byte-compare fix: hmac.compare_digest(str, str) raises TypeError on
    non-ASCII strings. After: bytes comparison handles any byte sequence without raising.
    """
    non_ascii_sig = "sha256=ü" + "a" * 62  # non-ASCII prefix after sha256=
    assert gh.verify(RAW, SECRET, non_ascii_sig) is False


def test_verify_non_ascii_header_handler_returns_401(monkeypatch: Any) -> None:
    """The ingest registry must return 401 (not 500) for a non-ASCII signature header."""
    import boundaries
    import ingest_app

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET_PARAM", "/banga/github-webhook-secret")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _name: SECRET)

    event = {
        "rawPath": "/webhook/github",
        "headers": {
            "x-hub-signature-256": "sha256=ü" + "a" * 62,
            "x-github-event": "push",
            "x-github-delivery": "test-delivery-id",
        },
        "body": RAW.decode("utf-8"),
        "isBase64Encoded": False,
    }
    resp = ingest_app.lambda_handler(event)
    assert resp["statusCode"] == 401


# --- normalize -------------------------------------------------------------
def test_normalize_type_is_github_event() -> None:
    env = gh.normalize(RAW, "push", "delivery-1", "2026-05-30T00:00:00.000Z")
    assert env["type"] == "github.push"
    assert env["source"] == "github"


def test_normalize_idempotency_key_is_delivery_id() -> None:
    """idempotency_key == delivery_id always."""
    env = gh.normalize(RAW, "push", "GUID-abc", "2026-05-30T00:00:00.000Z")
    assert env["idempotency_key"] == "GUID-abc"


def test_normalize_non_push_dedup_key_is_delivery_id() -> None:
    """Non-push events keep dedup_key == delivery_id (supersession default OFF)."""
    env = gh.normalize(RAW, "pull_request", "GUID-pr", "2026-05-30T00:00:00.000Z")
    assert env["dedup_key"] == "GUID-pr"


def test_push_dedup_key_is_coarse() -> None:
    """github.push gets dedup_key = 'github.push:{repo}:{ref}'."""
    raw = json.dumps(
        {"ref": "refs/heads/main", "repository": {"full_name": "example/repo"}}
    ).encode()
    env = gh.normalize(raw, "push", "delivery-1", "2026-05-30T00:00:00.000Z")
    assert env["dedup_key"] == "github.push:example/repo:refs/heads/main"
    assert env["idempotency_key"] == "delivery-1"  # unique per delivery; != dedup_key


def test_stacked_pushes_share_dedup_key_differ_idempotency() -> None:
    """Two push deliveries to same repo+ref share dedup_key but differ on idempotency_key.

    This is the apply_last_wins semantic: two stacked pushes to refs/heads/main both
    enqueue (different idempotency_key), and a downstream last-wins consumer picks the
    later produced_at winner.
    """
    raw1 = json.dumps(
        {
            "ref": "refs/heads/main",
            "repository": {"full_name": "example/repo"},
            "head_commit": {"timestamp": "2026-06-10T09:00:00+09:00"},
        }
    ).encode()
    raw2 = json.dumps(
        {
            "ref": "refs/heads/main",
            "repository": {"full_name": "example/repo"},
            "head_commit": {"timestamp": "2026-06-10T10:00:00+09:00"},
        }
    ).encode()
    env1 = gh.normalize(raw1, "push", "delivery-A", "2026-06-10T00:00:00.000Z")
    env2 = gh.normalize(raw2, "push", "delivery-B", "2026-06-10T01:00:00.000Z")

    assert env1["dedup_key"] == env2["dedup_key"]  # same group → apply_last_wins candidate
    assert env1["idempotency_key"] != env2["idempotency_key"]  # different deliveries
    assert env1["produced_at"] != env2["produced_at"]  # later wins


def test_push_dedup_key_fallback_to_delivery_id_if_missing_fields() -> None:
    """Falls back to delivery_id if repo or ref is absent (safe no-op)."""
    raw_no_ref = json.dumps({"repository": {"full_name": "example/repo"}}).encode()
    raw_no_repo = json.dumps({"ref": "refs/heads/main"}).encode()
    raw_empty = b"{}"
    for raw in (raw_no_ref, raw_no_repo, raw_empty):
        env = gh.normalize(raw, "push", "fallback-id", "2026-05-30T00:00:00.000Z")
        assert env["dedup_key"] == "fallback-id"


def test_normalize_output_is_exact_wire_shape() -> None:
    env = gh.normalize(RAW, "pull_request", "d", "2026-05-30T00:00:00.000Z")
    assert tuple(env.keys()) == WIRE_KEYS
    assert env["payload"] == json.loads(RAW)


# --- produced_at -----------------------------------------------------------
def test_produced_at_uses_head_commit_timestamp_in_utc() -> None:
    raw = json.dumps({"head_commit": {"timestamp": "2026-05-30T12:00:00+09:00"}}).encode()
    env = gh.normalize(raw, "push", "d", "2026-05-30T00:00:00.000Z")
    assert env["produced_at"] == "2026-05-30T03:00:00.000Z"  # +09:00 → UTC
    assert _ISO_RE.match(env["produced_at"])


def test_produced_at_falls_back_to_received_when_no_head_commit() -> None:
    received = "2026-05-30T08:09:10.123Z"
    env = gh.normalize(RAW, "push", "d", received)  # RAW has no head_commit
    assert env["produced_at"] == received


def test_produced_at_falls_back_on_unparseable_timestamp() -> None:
    raw = json.dumps({"head_commit": {"timestamp": "not-a-date"}}).encode()
    received = "2026-05-30T08:09:10.123Z"
    assert gh.normalize(raw, "push", "d", received)["produced_at"] == received


# --- wire clock: fixed-width UTC ISO-8601 (banga ships a single formatter) --------
def test_iso_formatter_is_fixed_width_utc() -> None:
    """The shared wire clock produces fixed-width UTC ISO-8601 (matches _ISO_RE)."""
    cases = {
        datetime(2026, 5, 30, 12, 0, 0, 123456, tzinfo=UTC): "2026-05-30T12:00:00.123Z",
        datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC): "2026-01-01T00:00:00.000Z",
        datetime(2026, 5, 30, 12, 0, 0): "2026-05-30T12:00:00.000Z",  # naive → assumed UTC
    }
    for dt, expected in cases.items():
        result = wire_to_iso(dt)
        assert result == expected
        assert _ISO_RE.match(result)


@settings(max_examples=200)
@given(
    st.datetimes(
        min_value=datetime(2020, 1, 1),
        max_value=datetime(2030, 12, 31),
        timezones=st.just(UTC),
    )
)
def test_iso_formatter_fixed_width_property(dt: datetime) -> None:
    """The wire clock always emits fixed-width sortable UTC ISO-8601 (100+ examples).

    The consumer's ISO validator accepts a produced_at only in this exact fixed-width form,
    so the formatter's output width is the invariant that must hold for every datetime.
    """
    result = wire_to_iso(dt)
    assert _ISO_RE.match(result), f"Format mismatch: {result!r}"
