"""linear_adapter unit tests — pure verify + normalize (T-B, 2026-08-07; no AWS, no network)."""

from __future__ import annotations

import hashlib
import hmac
import json

import linear_adapter as ln
from envelope import WIRE_KEYS

SECRET = "linear-secret"
NOW = 1_786_000_000.0  # seconds
NOW_MS = int(NOW * 1000)


def _sig(secret: str, raw: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def _body(**overrides) -> dict:
    body = {
        "action": "update",
        "type": "Issue",
        "data": {"id": "issue-uuid-1", "identifier": "PE-170", "title": "t"},
        "webhookTimestamp": NOW_MS,
        "organizationId": "org-1",
    }
    body.update(overrides)
    return body


# --------------------------------------------------------------------------- #
# verify (bare hex HMAC — no sha256= prefix)                                  #
# --------------------------------------------------------------------------- #
def test_verify_good_signature():
    raw = json.dumps(_body()).encode()
    assert ln.verify(raw, SECRET, _sig(SECRET, raw)) is True


def test_verify_bad_signature():
    raw = json.dumps(_body()).encode()
    assert ln.verify(raw, SECRET, _sig("wrong-secret", raw)) is False


def test_verify_missing_header_or_secret():
    raw = b"{}"
    assert ln.verify(raw, SECRET, None) is False
    assert ln.verify(raw, SECRET, "") is False
    assert ln.verify(raw, "", _sig(SECRET, raw)) is False


def test_verify_non_ascii_header_fails_not_raises():
    # the github_adapter lesson: a crafted non-ASCII header must 401, never 500
    assert ln.verify(b"{}", SECRET, "café☃") is False


# --------------------------------------------------------------------------- #
# parse_body + fresh (fail-closed replay window)                              #
# --------------------------------------------------------------------------- #
def test_parse_body_rejects_non_json_and_non_object():
    for bad in (b"not json", b"[1,2]", b'"str"'):
        try:
            ln.parse_body(bad)
            raise AssertionError("expected ValueError")
        except ValueError:
            pass


def test_fresh_within_window():
    assert ln.fresh(_body(), NOW) is True
    assert ln.fresh(_body(webhookTimestamp=NOW_MS - 299_000), NOW) is True


def test_fresh_stale_or_malformed_fails_closed():
    assert ln.fresh(_body(webhookTimestamp=NOW_MS - 301_000), NOW) is False
    assert ln.fresh(_body(webhookTimestamp="soon"), NOW) is False
    assert ln.fresh({"action": "update"}, NOW) is False  # absent timestamp -> not Linear-shaped


# --------------------------------------------------------------------------- #
# normalize (WIRE_KEYS contract)                                              #
# --------------------------------------------------------------------------- #
def test_normalize_emits_exact_wire_keys():
    env = ln.normalize(_body(), "Issue", "delivery-1", "2026-08-07T03:00:00Z")
    assert tuple(env.keys()) == WIRE_KEYS


def test_normalize_fields():
    env = ln.normalize(_body(), "Issue", "delivery-1", "2026-08-07T03:00:00Z")
    assert env["source"] == "linear"
    assert env["type"] == "linear.issue.update"
    assert env["dedup_key"] == "linear.issue.update:issue-uuid-1"
    assert env["idempotency_key"] == "delivery-1"
    assert env["payload"]["data"]["identifier"] == "PE-170"


def test_normalize_same_entity_updates_share_dedup_key_distinct_idempotency():
    a = ln.normalize(_body(), "Issue", "d1", "2026-08-07T03:00:00Z")
    b = ln.normalize(_body(), "Issue", "d2", "2026-08-07T03:01:00Z")
    assert a["dedup_key"] == b["dedup_key"]
    assert a["idempotency_key"] != b["idempotency_key"]


def test_normalize_no_data_id_falls_back_to_delivery_id():
    env = ln.normalize(_body(data={}), "Issue", "d3", "2026-08-07T03:00:00Z")
    assert env["dedup_key"] == "d3"


def test_normalize_entity_from_header_when_body_type_absent():
    env = ln.normalize(_body(type=None), "Comment", "d4", "2026-08-07T03:00:00Z")
    assert env["type"] == "linear.comment.update"


def test_produced_at_from_webhook_timestamp_else_received():
    env = ln.normalize(_body(webhookTimestamp=1_786_000_000_000), "Issue", "d5", "RECEIVED")
    assert env["produced_at"] == "2026-08-06T07:06:40.000Z"
    env2 = ln.normalize(_body(webhookTimestamp=None), "Issue", "d6", "RECEIVED")
    assert env2["produced_at"] == "RECEIVED"
