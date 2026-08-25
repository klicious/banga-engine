"""ATTEST v1 tests — the cross-repo lane-attestation MAC (src/ingest/attest.py) + enqueue stamping.

Two layers:
  * the pure format contract (canonical_json / normalize / payload_sha256 / MAC message + HMAC),
    pinned against an INDEPENDENT re-implementation of the spec text so a silent drift from the
    parallel consumer's expectation fails here;
  * enqueue-time stamping through the real ``boundaries.enqueue`` (fake SQS + fake SSM), incl. the
    fail-open skip paths.

No AWS, no network: SQS/SSM boundaries are faked. Keys are obviously-fake strings — never a secret.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from decimal import Decimal

import attest
import boundaries
import pytest
from botocore.exceptions import ClientError

_FAKE_KEY = "test-attest-key-not-a-real-secret-0123456789"


def _wire(source="telegram-ops", ikey="99", payload=None):
    return {
        "type": "telegram.message",
        "source": source,
        "dedup_key": ikey,
        "idempotency_key": ikey,
        "payload": {"update_id": 99, "message": {"text": "hi"}} if payload is None else payload,
        "produced_at": "2026-08-01T00:00:00.000Z",
    }


def _spec_mac(envelope, key, payload_hash):
    """Independent re-implementation of the ATTEST v1 MAC message, verbatim from the spec text."""
    msg = (
        "banga-attest-v1\n"
        + str(envelope.get("source", "")) + "\n"
        + str(envelope.get("type", "")) + "\n"
        + str(envelope.get("dedup_key", "")) + "\n"
        + str(envelope.get("idempotency_key", "")) + "\n"
        + str(envelope.get("produced_at", "")) + "\n"
        + payload_hash
    )
    return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# canonical_json                                                              #
# --------------------------------------------------------------------------- #
def test_canonical_json_sorts_keys_and_strips_whitespace():
    assert attest.canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_canonical_json_keeps_utf8_literals():
    # ensure_ascii=False: Korean/emoji ride as UTF-8, never \uXXXX (consumer matches byte-for-byte)
    assert attest.canonical_json({"t": "방아"}) == '{"t":"방아"}'


# --------------------------------------------------------------------------- #
# normalize (Decimal -> int/float, no % 1)                                     #
# --------------------------------------------------------------------------- #
def test_normalize_integral_decimal_to_int():
    assert attest.normalize(Decimal("37")) == 37
    assert isinstance(attest.normalize(Decimal("37")), int)


def test_normalize_fractional_decimal_to_float():
    assert attest.normalize(Decimal("37.5")) == 37.5
    assert isinstance(attest.normalize(Decimal("37.5")), float)


def test_normalize_30_digit_integral_decimal_does_not_raise():
    # the % 1 trap: modulo raises InvalidOperation past 28 significant digits. to_integral_value
    # is safe — a 30-digit integral Decimal must normalize to the exact int, never raise.
    big = Decimal("1" + "0" * 29)  # 30 digits
    got = attest.normalize(big)
    assert got == int("1" + "0" * 29)
    assert isinstance(got, int)


def test_normalize_is_deep_over_dicts_and_lists():
    got = attest.normalize({"a": Decimal("1"), "b": [Decimal("2.5"), {"c": Decimal("3")}]})
    assert got == {"a": 1, "b": [2.5, {"c": 3}]}


def test_normalize_leaves_native_types_untouched():
    assert attest.normalize({"a": 1, "b": "x", "c": 2.5, "d": None}) == {
        "a": 1, "b": "x", "c": 2.5, "d": None
    }


def test_normalize_of_decimal_matches_native_equivalent_hash():
    # a payload with Decimals (as the CONSUMER reads from DDB) hashes identically to the native
    # payload ingest saw — the whole point of shared normalize semantics.
    native = {"lat": 37.5, "id": 42}
    from_ddb = {"lat": Decimal("37.5"), "id": Decimal("42")}
    assert attest.payload_sha256(native) == attest.payload_sha256(from_ddb)


# --------------------------------------------------------------------------- #
# payload_sha256                                                              #
# --------------------------------------------------------------------------- #
def test_payload_sha256_is_sha256_of_canonical_json():
    payload = {"b": 1, "a": 2}
    expected = hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
    assert attest.payload_sha256(payload) == expected


def test_payload_sha256_changes_when_payload_changes():
    assert attest.payload_sha256({"a": 1}) != attest.payload_sha256({"a": 2})


def test_payload_sha256_of_none_is_null_hash():
    # a Slack envelope has no payload -> sha256("null"); deterministic, never a crash
    assert attest.payload_sha256(None) == hashlib.sha256(b"null").hexdigest()


# --------------------------------------------------------------------------- #
# compute / stamp — MAC pinned to the independent spec re-impl                  #
# --------------------------------------------------------------------------- #
def test_compute_mac_matches_spec_formula():
    env = _wire()
    mac, psha = attest.compute(env, _FAKE_KEY)
    assert psha == attest.payload_sha256(env["payload"])
    assert mac == _spec_mac(env, _FAKE_KEY, psha)  # exact wire-format pin for the parallel consumer


def test_compute_mac_binds_source_so_ops_and_primary_differ():
    # the SAME update on telegram vs telegram-ops yields DIFFERENT attest (source is in the MAC)
    base_payload = {"update_id": 99}
    primary = _wire(source="telegram", payload=base_payload)
    ops = _wire(source="telegram-ops", payload=base_payload)
    assert attest.compute(primary, _FAKE_KEY)[0] != attest.compute(ops, _FAKE_KEY)[0]


def test_compute_mac_differs_by_key():
    env = _wire()
    assert attest.compute(env, _FAKE_KEY)[0] != attest.compute(env, _FAKE_KEY + "x")[0]


def test_stamp_adds_three_optional_fields_without_mutating_input():
    env = _wire()
    before = dict(env)
    stamped = attest.stamp(env, _FAKE_KEY)
    assert env == before  # input untouched
    assert stamped["attest_ver"] == "v1"
    assert stamped["payload_sha256"] == attest.payload_sha256(env["payload"])
    assert stamped["attest"] == _spec_mac(env, _FAKE_KEY, stamped["payload_sha256"])
    # the six wire keys survive verbatim, order preserved, then the 3 optional fields append
    assert tuple(stamped.keys()) == (
        "type", "source", "dedup_key", "idempotency_key", "payload", "produced_at",
        "attest", "attest_ver", "payload_sha256",
    )


# --------------------------------------------------------------------------- #
# adversarial payloads                                                         #
# --------------------------------------------------------------------------- #
def test_stamp_adversarial_float_geo_and_30_digit_decimal():
    # a telegram location (float lat/lon) alongside a 30-digit integral Decimal id, exactly as the
    # consumer would read from DDB — stamping must not raise and must be deterministic.
    payload = {
        "message": {"location": {"latitude": 37.5665, "longitude": 126.978}},
        "big_id": Decimal("1" + "0" * 29),
    }
    env = _wire(payload=payload)
    stamped = attest.stamp(env, _FAKE_KEY)
    # deterministic: re-stamp yields the same MAC
    assert attest.stamp(env, _FAKE_KEY)["attest"] == stamped["attest"]
    # the Decimal-bearing payload hashes the same as its native-normalized twin
    native_twin = {
        "message": {"location": {"latitude": 37.5665, "longitude": 126.978}},
        "big_id": int("1" + "0" * 29),
    }
    assert stamped["payload_sha256"] == attest.payload_sha256(native_twin)


# --------------------------------------------------------------------------- #
# enqueue-time stamping (real boundaries.enqueue; fake SQS + SSM)              #
# --------------------------------------------------------------------------- #
class _FakeSqs:
    def __init__(self):
        self.sent = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)


@pytest.fixture
def fake_sqs(monkeypatch):
    sqs = _FakeSqs()
    monkeypatch.setattr(boundaries, "_sqs", lambda: sqs)
    monkeypatch.setenv("QUEUE_URL", "https://sqs/fake")
    return sqs


def _body(sqs):
    return json.loads(sqs.sent[0]["MessageBody"])


def test_enqueue_stamps_when_key_resolvable(monkeypatch, fake_sqs):
    monkeypatch.setenv("LANE_ATTEST_KEY_PARAM", "/banga-events/lane-attest-key")
    monkeypatch.setattr(boundaries, "get_ssm_secret", lambda _n: _FAKE_KEY)
    env = _wire()
    boundaries.enqueue(env)
    body = _body(fake_sqs)
    assert body["attest_ver"] == "v1"
    assert body["payload_sha256"] == attest.payload_sha256(env["payload"])
    assert body["attest"] == _spec_mac(env, _FAKE_KEY, body["payload_sha256"])
    # wire fields preserved verbatim through the send
    for k in ("type", "source", "dedup_key", "idempotency_key", "payload", "produced_at"):
        assert body[k] == env[k]


def test_enqueue_skips_stamping_when_param_unset(monkeypatch, fake_sqs):
    monkeypatch.delenv("LANE_ATTEST_KEY_PARAM", raising=False)
    monkeypatch.setattr(
        boundaries, "get_ssm_secret", lambda _n: pytest.fail("SSM read when attest param unset")
    )
    boundaries.enqueue(_wire())
    body = _body(fake_sqs)
    assert "attest" not in body and "attest_ver" not in body and "payload_sha256" not in body
    assert len(fake_sqs.sent) == 1  # still enqueued (ingest never fails on a missing attest key)


def test_enqueue_skips_stamping_when_param_not_provisioned(monkeypatch, fake_sqs):
    monkeypatch.setenv("LANE_ATTEST_KEY_PARAM", "/banga-events/lane-attest-key")

    def _absent(_name):
        raise ClientError({"Error": {"Code": "ParameterNotFound"}}, "GetParameter")

    monkeypatch.setattr(boundaries, "get_ssm_secret", _absent)
    boundaries.enqueue(_wire())
    body = _body(fake_sqs)
    assert "attest" not in body
    assert len(fake_sqs.sent) == 1  # fail-open: enqueued unstamped


def test_enqueue_skips_stamping_on_any_ssm_fault(monkeypatch, fake_sqs):
    # fail-OPEN even on a transient SSM fault — the optional attest stamp must never take down the
    # public ingest front door (the consumer is the fail-closed gate).
    monkeypatch.setenv("LANE_ATTEST_KEY_PARAM", "/banga-events/lane-attest-key")

    def _throttled(_name):
        raise ClientError({"Error": {"Code": "ThrottlingException"}}, "GetParameter")

    monkeypatch.setattr(boundaries, "get_ssm_secret", _throttled)
    boundaries.enqueue(_wire())
    assert "attest" not in _body(fake_sqs)
    assert len(fake_sqs.sent) == 1


def test_resolve_attest_key_returns_none_when_unset(monkeypatch):
    monkeypatch.delenv("LANE_ATTEST_KEY_PARAM", raising=False)
    assert boundaries.resolve_attest_key() is None


def test_resolve_attest_key_logs_error_code_on_ssm_fault(monkeypatch, capsys):
    # an AccessDenied must be distinguishable from a deliberately-unwired stack: the fail-open
    # swallow logs a structured line carrying the error CODE (+ param name, never a secret value).
    monkeypatch.setenv("LANE_ATTEST_KEY_PARAM", "/banga-events/lane-attest-key")

    def _denied(_name):
        raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "GetParameter")

    monkeypatch.setattr(boundaries, "get_ssm_secret", _denied)
    assert boundaries.resolve_attest_key() is None
    logged = [json.loads(ln) for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    warn = [ln for ln in logged if ln.get("msg") == "attest-key-unresolved"]
    assert len(warn) == 1
    assert warn[0]["error_code"] == "AccessDeniedException"
    assert warn[0]["param"] == "/banga-events/lane-attest-key"


def test_resolve_attest_key_logs_no_code_when_unwired(monkeypatch, capsys):
    # the unset (deliberately-unwired) path returns None WITHOUT an error_code line — that absence
    # is exactly what makes an SSM fault distinguishable from an unwired stack.
    monkeypatch.delenv("LANE_ATTEST_KEY_PARAM", raising=False)
    assert boundaries.resolve_attest_key() is None
    logged = [json.loads(ln) for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert not [ln for ln in logged if ln.get("msg") == "attest-key-unresolved"]
