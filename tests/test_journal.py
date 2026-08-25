"""Journal tests — E-3 scope decisions, item build, WIRE_KEYS shape-routing, batch failures.

No network, no AWS: the pure functions need neither; the through-the-handler tests inject a
fake table (and, for the Slack shape, stub the Slack boundaries) so nothing hits boto3.
"""
import json
from decimal import Decimal

import journal_app
import pytest
from botocore.exceptions import ClientError

BOT = "UBOT0001"


def _wire_env(source, ikey, **extra):
    """A WIRE_KEYS envelope (github/telegram/dooray shape): no event_id, has idempotency_key."""
    env = {
        "type": f"{source}.event",
        "source": source,
        "dedup_key": ikey,
        "idempotency_key": ikey,
        "payload": {"x": 1},
        "produced_at": "2026-07-30T00:00:00.000Z",
    }
    env.update(extra)
    return env


class _FakeTable:
    """Records put/update calls; optionally raises the conditional-check failure on put."""

    def __init__(self, raise_conditional=False):
        self.raise_conditional = raise_conditional
        self.puts = []
        self.updates = []

    def put_item(self, **kwargs):
        self.puts.append(kwargs)
        if self.raise_conditional:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")

    def update_item(self, **kwargs):
        self.updates.append(kwargs)


def _assert_no_float(obj):
    """Reject Python floats anywhere in the item — exactly like the boto3 DynamoDB resource."""
    if isinstance(obj, float):
        raise TypeError("Float types are not supported. Use Decimal types instead.")
    if isinstance(obj, dict):
        for value in obj.values():
            _assert_no_float(value)
    elif isinstance(obj, list):
        for value in obj:
            _assert_no_float(value)


class _FloatRejectingTable(_FakeTable):
    """Fake table that mimics the boto3 DynamoDB *resource*: a float in the item raises TypeError
    on put (which, in the real Lambda, redrives the record -> DLQ)."""

    def put_item(self, **kwargs):
        _assert_no_float(kwargs["Item"])
        super().put_item(**kwargs)


# --------------------------------------------------------------------------- #
# needs_parent_lookup                                                         #
# --------------------------------------------------------------------------- #
def test_reply_in_channel_needs_lookup():
    env = {"type": "message", "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.needs_parent_lookup(env) is True


def test_dm_never_needs_lookup():
    env = {"type": "message", "channel_type": "im", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.needs_parent_lookup(env) is False


def test_top_level_no_thread_no_lookup():
    env = {"type": "message", "channel_type": "channel", "ts": "1"}
    assert journal_app.needs_parent_lookup(env) is False


def test_thread_parent_itself_no_lookup():
    env = {"type": "message", "channel_type": "channel", "thread_ts": "1", "ts": "1"}
    assert journal_app.needs_parent_lookup(env) is False


# --------------------------------------------------------------------------- #
# classify_scope (E-3)                                                        #
# --------------------------------------------------------------------------- #
def test_mention_qualifies():
    env = {"type": "app_mention", "ts": "1", "channel_id": "C"}
    assert journal_app.classify_scope(env, None, BOT) == "mention"


def test_dm_qualifies():
    env = {"type": "message", "channel_type": "im", "ts": "1"}
    assert journal_app.classify_scope(env, None, BOT) == "dm"


def test_bot_thread_reply_qualifies():
    env = {"type": "message", "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.classify_scope(env, BOT, BOT) == "bot_thread_reply"


def test_reply_in_foreign_thread_is_thread_reply():
    # 2026-08-07 E-3 amend (decision ①): all member-channel threads are captured.
    env = {"type": "message", "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.classify_scope(env, "USOMEONE", BOT) == "thread_reply"


def test_plain_top_level_is_channel_message():
    # 2026-08-07 E-3 amend (decision ①): member-channel top-level messages are captured.
    env = {"type": "message", "channel_type": "channel", "ts": "1", "channel_id": "CTEAM"}
    assert journal_app.classify_scope(env, None, BOT) == "channel_message"


def test_top_level_in_private_group_is_channel_message():
    env = {"type": "message", "channel_type": "group", "ts": "1", "channel_id": "CSOP"}
    assert journal_app.classify_scope(env, None, BOT) == "channel_message"


def test_thread_parent_post_is_channel_message():
    # A thread parent (thread_ts == ts) IS a top-level message under the amended scope.
    env = {"type": "message", "channel_type": "channel", "thread_ts": "1", "ts": "1", "channel_id": "CTEAM"}
    assert journal_app.classify_scope(env, BOT, BOT) == "channel_message"


def test_top_level_unknown_channel_type_still_drops():
    # mpim/unsubscribed shapes stay out of scope (conservative fall-through).
    env = {"type": "message", "channel_type": "mpim", "ts": "1", "channel_id": "G1"}
    assert journal_app.classify_scope(env, None, BOT) is None


DENIED_CH = "C0DENYLISTED"
DENY = frozenset({DENIED_CH})


def test_denylist_suppresses_top_level_expansion():
    # Decision ②: a denylisted channel is EXCLUDED from the expansion (direct read stays primary).
    env = {"type": "message", "channel_type": "channel", "ts": "1", "channel_id": DENIED_CH}
    assert journal_app.classify_scope(env, None, BOT, DENY) is None


def test_denylist_suppresses_foreign_thread_expansion():
    env = {"type": "message", "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0",
           "channel_id": DENIED_CH}
    assert journal_app.classify_scope(env, "USOMEONE", BOT, DENY) is None


def test_denylist_keeps_legacy_bot_scope_capture():
    # The legacy bot-scope kinds must survive the denylist unchanged (watched-thread capture).
    mention = {"type": "app_mention", "ts": "1", "channel_id": DENIED_CH}
    assert journal_app.classify_scope(mention, None, BOT, DENY) == "mention"
    reply = {"type": "message", "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0",
             "channel_id": DENIED_CH}
    assert journal_app.classify_scope(reply, BOT, BOT, DENY) == "bot_thread_reply"


def test_scope_denylist_env_parsing(monkeypatch):
    monkeypatch.setattr(journal_app, "_scope_denylist_cache", None)
    monkeypatch.setenv("SLACK_SCOPE_DENYLIST", " C0DENYLISTED ,CX ,, ")
    assert journal_app._scope_denylist() == frozenset({"C0DENYLISTED", "CX"})
    monkeypatch.setattr(journal_app, "_scope_denylist_cache", None)
    monkeypatch.delenv("SLACK_SCOPE_DENYLIST")
    assert journal_app._scope_denylist() == frozenset()


def test_classify_drops_bot_self_edit():
    # The bot's own edited thread-reply must never qualify (unconditional author_id backstop)
    env = {"type": "message", "subtype": "message_changed", "author_id": BOT,
           "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.classify_scope(env, BOT, BOT) is None


def test_classify_teammate_edit_in_bot_thread_qualifies():
    env = {"type": "message", "subtype": "message_changed", "author_id": "U9",
           "channel_type": "channel", "thread_ts": "100.0", "ts": "105.0"}
    assert journal_app.classify_scope(env, BOT, BOT) == "bot_thread_reply"


# --------------------------------------------------------------------------- #
# _store: new put vs edit-after-journal vs plain duplicate                     #
# --------------------------------------------------------------------------- #
def test_store_new_item_puts_no_update():
    tbl = _FakeTable(raise_conditional=False)
    env = {"event_id": "slack#C#1", "channel_id": "C", "author_id": "U", "ts": "1", "text": "hi"}
    journal_app._store(journal_app.build_item(env, "mention", None), env, table=tbl)
    assert len(tbl.puts) == 1 and tbl.updates == []


def test_store_edit_after_journal_refreshes_text_only():
    tbl = _FakeTable(raise_conditional=True)  # already journaled -> conditional put fails
    env = {"event_id": "slack#C#1", "channel_id": "C", "author_id": "U9", "ts": "1",
           "text": "edited body", "subtype": "message_changed"}
    journal_app._store(journal_app.build_item(env, "bot_thread_reply", None), env, table=tbl)
    assert len(tbl.updates) == 1
    upd = tbl.updates[0]
    assert upd["Key"] == {"event_id": "slack#C#1"}
    assert upd["UpdateExpression"] == "SET #t = :text, edited_at = :e"
    assert upd["ExpressionAttributeValues"][":text"] == "edited body"
    assert upd["ExpressionAttributeValues"][":e"].endswith("Z")


def test_store_plain_duplicate_skips_no_update():
    tbl = _FakeTable(raise_conditional=True)
    env = {"event_id": "slack#C#2", "channel_id": "C", "author_id": "U", "ts": "2", "text": "dup"}
    journal_app._store(journal_app.build_item(env, "mention", None), env, table=tbl)
    assert tbl.updates == []  # not an edit -> no stale-text overwrite


# --------------------------------------------------------------------------- #
# item build                                                                  #
# --------------------------------------------------------------------------- #
def test_build_item_minimal():
    env = {"event_id": "slack#C#1", "source": "slack", "channel_id": "C",
           "author_id": "U", "ts": "1", "text": "hi"}
    item = journal_app.build_item(env, "mention", None)
    assert item["status"] == "pending"
    assert item["kind"] == "mention"
    assert item["event_id"] == "slack#C#1"
    assert item["received_at"].endswith("Z")
    assert "thread_ts" not in item
    assert "permalink" not in item


def test_build_item_full():
    env = {"event_id": "slack#C#2", "source": "slack", "channel_id": "C", "author_id": "U",
           "ts": "2", "text": "reply", "thread_ts": "0.5", "channel_type": "channel"}
    item = journal_app.build_item(env, "bot_thread_reply", "https://slack/x")
    assert item["thread_ts"] == "0.5"
    assert item["channel_type"] == "channel"
    assert item["permalink"] == "https://slack/x"


# --------------------------------------------------------------------------- #
# batch-failure wiring (no AWS — malformed body returns before any boundary)  #
# --------------------------------------------------------------------------- #
def test_handler_empty_batch():
    assert journal_app.lambda_handler({"Records": []}) == {"batchItemFailures": []}


def test_handler_malformed_record_redrives():
    out = journal_app.lambda_handler({"Records": [{"messageId": "m1", "body": "not-json"}]})
    assert out == {"batchItemFailures": [{"itemIdentifier": "m1"}]}


# --------------------------------------------------------------------------- #
# WIRE_KEYS shape detection + pure item build (github/telegram/dooray)         #
# --------------------------------------------------------------------------- #
def test_is_wire_envelope_by_shape():
    assert journal_app.is_wire_envelope(_wire_env("telegram", "42")) is True
    # a Slack envelope carries event_id -> NOT wire
    assert journal_app.is_wire_envelope({"source": "slack", "event_id": "slack#C#1"}) is False
    # neither key -> not wire (defensive)
    assert journal_app.is_wire_envelope({"source": "slack"}) is False


def test_derive_wire_event_id_is_source_namespaced():
    assert journal_app.derive_wire_event_id(_wire_env("github", "d1")) == "github#d1"
    assert journal_app.derive_wire_event_id(_wire_env("telegram", "42")) == "telegram#42"
    dooray_id = journal_app.derive_wire_event_id(_wire_env("dooray", "created:p-1"))
    assert dooray_id == "dooray#created:p-1"


def test_build_wire_item_is_verbatim_pending_no_scope():
    item = journal_app.build_wire_item(_wire_env("dooray", "created:p-1"))
    assert item["event_id"] == "dooray#created:p-1"
    assert item["status"] == "pending"
    assert item["source"] == "dooray"
    assert item["idempotency_key"] == "created:p-1"
    assert item["dedup_key"] == "created:p-1"
    assert item["payload"] == {"x": 1}
    assert item["produced_at"] == "2026-07-30T00:00:00.000Z"
    assert item["received_at"].endswith("Z")
    assert "kind" not in item  # wire events are stored verbatim, never scope-classified
    # un-stamped envelope -> no attest fields leak into the item
    assert "attest" not in item and "attest_ver" not in item and "payload_sha256" not in item


# --------------------------------------------------------------------------- #
# ATTEST v1 optional-field passthrough (consumer census — journal is consumer #1) #
# --------------------------------------------------------------------------- #
def test_build_wire_item_carries_attest_fields_verbatim():
    env = _wire_env(
        "telegram-ops", "99",
        attest="a" * 64, attest_ver="v1", payload_sha256="b" * 64,
    )
    item = journal_app.build_wire_item(env)
    assert item["attest"] == "a" * 64
    assert item["attest_ver"] == "v1"
    assert item["payload_sha256"] == "b" * 64


def test_build_item_carries_attest_fields_verbatim():
    # the Slack (E-3) path is also in the blast radius — a stamped slack envelope preserves attest
    env = {"event_id": "slack#C#1", "source": "slack", "channel_id": "C", "author_id": "U",
           "ts": "1", "text": "hi",
           "attest": "c" * 64, "attest_ver": "v1", "payload_sha256": "d" * 64}
    item = journal_app.build_item(env, "mention", None)
    assert item["attest"] == "c" * 64
    assert item["attest_ver"] == "v1"
    assert item["payload_sha256"] == "d" * 64


def test_wire_stamped_envelope_survives_the_handler_put(monkeypatch):
    tbl = _FakeTable()
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    env = _wire_env("telegram-ops", "42", attest="e" * 64, attest_ver="v1", payload_sha256="f" * 64)
    out = journal_app.lambda_handler({"Records": [_record("m1", env)]})
    assert out == {"batchItemFailures": []}
    stored = tbl.puts[0]["Item"]
    assert stored["attest"] == "e" * 64 and stored["attest_ver"] == "v1"
    assert stored["payload_sha256"] == "f" * 64


# --------------------------------------------------------------------------- #
# BOTH shapes through lambda_handler (fake table; Slack boundaries stubbed)    #
# --------------------------------------------------------------------------- #
def _record(mid, envelope):
    return {"messageId": mid, "body": json.dumps(envelope)}


@pytest.mark.parametrize(
    "source,ikey,expected_id",
    [("telegram", "42", "telegram#42"), ("github", "d1", "github#d1"),
     ("dooray", "created:p-1", "dooray#created:p-1")],
)
def test_wire_envelope_through_handler_stores_no_redrive(monkeypatch, source, ikey, expected_id):
    # THE DLQ-poison regression: a WIRE_KEYS envelope has no event_id; the Slack path would
    # KeyError and redrive every ported-source event to the DLQ. Shape-routing stores it instead.
    tbl = _FakeTable()
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    out = journal_app.lambda_handler({"Records": [_record("m1", _wire_env(source, ikey))]})
    assert out == {"batchItemFailures": []}  # NOT redriven
    assert len(tbl.puts) == 1
    assert tbl.puts[0]["Item"]["event_id"] == expected_id
    assert tbl.puts[0]["Item"]["status"] == "pending"


def test_slack_envelope_through_handler_stores(monkeypatch):
    tbl = _FakeTable()
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    monkeypatch.setattr(journal_app, "_bot_token", lambda: "xoxb")
    monkeypatch.setattr(journal_app, "_bot_uid", lambda _token: BOT)
    monkeypatch.setattr(journal_app, "_permalink", lambda *a: None)
    env = {"event_id": "slack#C#1", "source": "slack", "type": "app_mention",
           "channel_id": "C", "author_id": "U9", "ts": "1", "text": "hi"}
    out = journal_app.lambda_handler({"Records": [_record("m1", env)]})
    assert out == {"batchItemFailures": []}
    assert tbl.puts[0]["Item"]["event_id"] == "slack#C#1"
    assert tbl.puts[0]["Item"]["kind"] == "mention"


def test_wire_duplicate_is_skipped_not_redriven(monkeypatch):
    # A re-delivered wire event (conditional put fails) is a no-op, never a DLQ redrive, and —
    # unlike a Slack message_changed — never triggers an edit update.
    tbl = _FakeTable(raise_conditional=True)
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    out = journal_app.lambda_handler({"Records": [_record("m1", _wire_env("telegram", "42"))]})
    assert out == {"batchItemFailures": []}
    assert tbl.updates == []


def test_batch_mixed_wire_good_and_malformed(monkeypatch):
    tbl = _FakeTable()
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    records = [_record("ok", _wire_env("github", "d1")), {"messageId": "bad", "body": "not-json"}]
    out = journal_app.lambda_handler({"Records": records})
    assert out == {"batchItemFailures": [{"itemIdentifier": "bad"}]}
    assert len(tbl.puts) == 1  # only the good wire record was stored


def test_pure_decimalize_converts_floats_only():
    got = journal_app._decimalize({"a": 1, "b": 2.5, "c": {"d": [3.0, "x"]}})
    assert got == {"a": 1, "b": Decimal("2.5"), "c": {"d": [Decimal("3.0"), "x"]}}
    assert isinstance(got["a"], int)  # ints are left untouched (boto3 accepts int)
    assert isinstance(got["b"], Decimal)


def test_wire_float_payload_is_decimalized_not_dlq_poison(monkeypatch):
    # F-3: a telegram location message carries float latitude/longitude; the boto3 resource put
    # rejects floats (TypeError -> redrive -> DLQ). The journal must Decimal-convert the payload.
    tbl = _FloatRejectingTable()  # rejects float exactly like the real resource
    monkeypatch.setattr(journal_app, "_table", lambda: tbl)
    env = _wire_env(
        "telegram", "77",
        payload={"message": {"location": {"latitude": 37.5, "longitude": 127.0}}},
    )
    out = journal_app.lambda_handler({"Records": [_record("m1", env)]})
    assert out == {"batchItemFailures": []}  # NOT redriven — no float reached put_item
    loc = tbl.puts[0]["Item"]["payload"]["message"]["location"]
    assert loc["latitude"] == Decimal("37.5") and isinstance(loc["latitude"], Decimal)
    assert loc["longitude"] == Decimal("127.0") and isinstance(loc["longitude"], Decimal)
