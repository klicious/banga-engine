"""Ingest pure-function tests — no network, no AWS (boundaries are lazy)."""
import hashlib
import hmac
import time

import ingest_app


def _sign(secret, ts, body):
    base = f"v0:{ts}:{body}".encode("utf-8")
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# signature verification                                                      #
# --------------------------------------------------------------------------- #
def test_signature_valid():
    secret, body = "s3cr3t", '{"a":1}'
    ts = str(int(time.time()))
    assert ingest_app.verify_signature(secret, ts, body, _sign(secret, ts, body), int(ts)) is True


def test_signature_expired_timestamp():
    secret, body = "s3cr3t", '{"a":1}'
    now = int(time.time())
    old = str(now - 1000)  # > 5 min skew
    sig = _sign(secret, old, body)
    assert ingest_app.verify_signature(secret, old, body, sig, now) is False


def test_signature_bad_digest():
    secret, body = "s3cr3t", '{"a":1}'
    ts = str(int(time.time()))
    assert ingest_app.verify_signature(secret, ts, body, "v0=deadbeef", int(ts)) is False


def test_signature_missing_inputs():
    ts = str(int(time.time()))
    assert ingest_app.verify_signature("", ts, "b", "v0=x", int(ts)) is False
    assert ingest_app.verify_signature("s", "", "b", "v0=x", int(ts)) is False


def test_signature_non_ascii_header_returns_false_not_error():
    # a non-ASCII X-Slack-Signature would make str compare_digest raise TypeError (-> 500);
    # the byte-compare fix must just fail to match (-> 401), never raise.
    secret, body = "s3cr3t", '{"a":1}'
    ts = str(int(time.time()))
    assert ingest_app.verify_signature(secret, ts, body, "v0=café" + "x" * 60, int(ts)) is False


# --------------------------------------------------------------------------- #
# event_id idempotency key                                                    #
# --------------------------------------------------------------------------- #
def test_event_id_deterministic():
    a = ingest_app.build_event_id("slack", "C1", "123.45")
    b = ingest_app.build_event_id("slack", "C1", "123.45")
    assert a == b == "slack#C1#123.45"


def test_event_id_distinct_per_ts():
    assert ingest_app.build_event_id("slack", "C1", "1") != ingest_app.build_event_id("slack", "C1", "2")


# --------------------------------------------------------------------------- #
# cheap ingest-level filter (E-3 pre-filter)                                  #
# --------------------------------------------------------------------------- #
def test_drop_bot_message():
    inner = {"type": "message", "bot_id": "B1", "channel": "C", "user": "U", "ts": "1"}
    assert ingest_app.should_drop(inner, "UBOT0001") is True


def test_drop_channel_join_subtype():
    inner = {"type": "message", "subtype": "channel_join", "channel": "C", "user": "U", "ts": "1"}
    assert ingest_app.should_drop(inner, "UBOT0001") is True


def test_edit_is_kept_not_dropped():
    inner = {"type": "message", "subtype": "message_changed", "channel": "C",
             "message": {"user": "U", "ts": "1", "text": "edited"}}
    assert ingest_app.should_drop(inner, "UBOT0001") is False


def test_drop_bots_own_post():
    inner = {"type": "message", "channel": "C", "user": "UBOT0001", "ts": "1"}
    assert ingest_app.should_drop(inner, "UBOT0001") is True


def test_keep_human_message():
    inner = {"type": "message", "channel": "C", "user": "U9", "ts": "1"}
    assert ingest_app.should_drop(inner, "UBOT0001") is False


def test_keep_app_mention():
    inner = {"type": "app_mention", "channel": "C", "user": "U9", "ts": "1"}
    assert ingest_app.should_drop(inner, "UBOT0001") is False


def test_drop_bot_self_edit_by_message_user():
    # message_changed wrapper: the edited author (the bot) is on message.user, not top-level
    inner = {"type": "message", "subtype": "message_changed", "channel": "C",
             "message": {"user": "UBOT0001", "ts": "1", "text": "edited"}}
    assert ingest_app.should_drop(inner, "UBOT0001") is True


def test_drop_bot_self_edit_by_message_bot_id():
    # even with BotUserId unset, message.bot_id catches the bot's own edit
    inner = {"type": "message", "subtype": "message_changed", "channel": "C",
             "message": {"bot_id": "B1", "user": "X", "ts": "1"}}
    assert ingest_app.should_drop(inner, "") is True


def test_keep_teammate_edit():
    inner = {"type": "message", "subtype": "message_changed", "channel": "C",
             "message": {"user": "U9", "ts": "1", "text": "edited"}}
    assert ingest_app.should_drop(inner, "UBOT0001") is False


# --------------------------------------------------------------------------- #
# envelope normalization                                                      #
# --------------------------------------------------------------------------- #
def test_normalize_app_mention():
    inner = {"type": "app_mention", "user": "U1", "text": "<@F> hi", "ts": "123.45", "channel": "C1"}
    wrapper = {"team_id": "T1", "event_time": 1700000000}
    env = ingest_app.normalize(inner, wrapper, "0")
    assert env["event_id"] == "slack#C1#123.45"
    assert env["type"] == "app_mention"
    assert env["author_id"] == "U1"
    assert env["channel_id"] == "C1"
    assert env["team_id"] == "T1"
    assert env["retry_num"] == "0"


def test_normalize_unwraps_message_changed():
    inner = {"type": "message", "subtype": "message_changed", "channel": "C2",
             "message": {"user": "U2", "ts": "200.1", "text": "edited", "thread_ts": "199.0"}}
    env = ingest_app.normalize(inner, {}, "1")
    assert env["event_id"] == "slack#C2#200.1"
    assert env["author_id"] == "U2"
    assert env["thread_ts"] == "199.0"
    assert env["text"] == "edited"
    assert env["subtype"] == "message_changed"
