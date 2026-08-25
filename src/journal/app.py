"""banga journal Lambda — SQS consumer, shape-aware, idempotent put.

Shape-aware by envelope (P1 DLQ-poison fix):
  * **Slack** envelope (has ``event_id``): E-3 scope qualification via Slack lookups, then a
    conditional put — the original deploy's behaviour, unchanged.
  * **WIRE_KEYS** envelope (github/telegram/dooray — no ``event_id``, has ``idempotency_key``):
    a durable verbatim put keyed on ``{source}#{idempotency_key}``, NO Slack calls, no scope
    filter. Without this routing the Slack path's ``envelope["event_id"]`` would KeyError on
    every ported-source event and redrive it to the DLQ on a wire-source stack.

Responsibilities (design of record 2026-07-30, E-2/E-3; scope AMENDED 2026-08-07 —
operator decisions ①/② of EVENT-QUEUE-FIRST T-A: member-channel top-level + all threads
are captured; the expansion is suppressed per-channel via SLACK_SCOPE_DENYLIST):
  * Consume the SQS envelope produced by ingest (batch 10, partial-batch responses).
  * Qualify scope per E-3 (amended):
      app_mention                         -> kind=mention
      channel_type == im                  -> kind=dm
      message with a thread_ts whose thread PARENT author is the app's bot user
                                          -> kind=bot_thread_reply
      other thread reply (channel/group)  -> kind=thread_reply       [expansion]
      plain top-level in a channel/group  -> kind=channel_message    [expansion]
      everything else                     -> DROP
    The two [expansion] kinds are NOT granted for channels listed in the
    SLACK_SCOPE_DENYLIST env var (comma-separated channel ids — a designated channel per
    operator decision ②); the three legacy bot-scope kinds keep qualifying there
    unchanged (the existing watched-thread capture is deliberately preserved).
    The app's own bot user id is resolved once via auth.test and cached across invocations;
    the thread parent is resolved with conversations.replies(limit=1) using the bot token
    (fetched once from SSM, cached).
    NOTE an @bot mention in a channel arrives TWICE (app_mention + message.channels,
    same channel#ts -> same event_id): the first delivery wins the stored ``kind``
    (mention or channel_message, arrival-order dependent); the second is the normal
    conditional-put duplicate-skip. Consumers must treat both kinds as inbound.
  * Fetch a permalink (chat.getPermalink) best-effort — never blocks storage.
  * Idempotent conditional put (attribute_not_exists(event_id)) with status=pending.
  * Slack/AWS failures: TRANSIENT (network, 5xx, 429, throttling) -> raise so the message
    redrives via SQS -> DLQ; PERMANENT (thread/channel gone) -> drop-with-log.

stdlib + boto3 only (boto3 is a Lambda runtime built-in).
"""
import json
import os
from datetime import datetime, timezone
from decimal import Decimal
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import boto3
from botocore.exceptions import ClientError

SLACK_API = "https://slack.com/api"
# ATTEST v1 optional envelope fields (src/ingest/attest.py ATTEST_FIELDS). The journal is the
# first consumer in the blast radius of these new fields: it must preserve them VERBATIM into the
# DynamoDB item (they are plain strings — no Decimal coercion) so the local drain carries them to
# the lane, where the fail-closed consumer verifies the attest. Journal is copied here (not
# imported) because journal/ ships as a standalone Lambda CodeUri without src/ingest on its path.
_ATTEST_FIELDS = ("attest", "attest_ver", "payload_sha256")
# "the thing is genuinely gone" -> drop the event; anything else is treated as transient.
PERMANENT_SLACK_ERRORS = frozenset({"channel_not_found", "thread_not_found", "message_not_found"})

_bot_token_cache = None
_bot_uid_cache = None
_table_cache = None
_scope_denylist_cache = None


class TransientError(Exception):
    """Recoverable — the message should redrive (SQS -> DLQ)."""


class PermanentError(Exception):
    """Unrecoverable for this event — drop-with-log (the referenced thing is gone)."""


# --------------------------------------------------------------------------- #
# pure decision (unit-tested — no network, no AWS)                           #
# --------------------------------------------------------------------------- #
def needs_parent_lookup(envelope):
    """A reply (thread_ts present and != own ts) on a non-DM message needs a parent lookup."""
    thread_ts = envelope.get("thread_ts")
    return bool(
        envelope.get("type") == "message"
        and envelope.get("channel_type") != "im"
        and thread_ts
        and thread_ts != envelope.get("ts")
    )


def classify_scope(envelope, parent_author, bot_uid, expansion_denylist=frozenset()):
    """E-3 scope decision (amended 2026-08-07). Returns kind or None (drop).

    parent_author resolved by caller. ``expansion_denylist`` is the set of channel ids
    where the 2026-08-07 EXPANSION kinds (thread_reply / channel_message) do not apply;
    the legacy bot-scope kinds (mention / dm / bot_thread_reply) are deliberately
    unaffected by it, so pre-amendment capture behaviour is preserved everywhere.
    """
    # Unconditional backstop: the bot's own posts/edits never qualify, even if the ingest
    # pre-filter missed them (e.g. BotUserId unset + a message_changed with no top bot_id).
    if bot_uid and envelope.get("author_id") == bot_uid:
        return None
    if envelope.get("type") == "app_mention":
        return "mention"
    if envelope.get("channel_type") == "im":
        return "dm"
    if needs_parent_lookup(envelope):
        if parent_author and bot_uid and parent_author == bot_uid:
            return "bot_thread_reply"
        if envelope.get("channel_id") in expansion_denylist:
            return None
        return "thread_reply"
    if (
        envelope.get("type") == "message"
        and envelope.get("channel_type") in ("channel", "group")
        and envelope.get("channel_id") not in expansion_denylist
    ):
        return "channel_message"
    return None


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_item(envelope, kind, permalink):
    """Assemble the DynamoDB item (status=pending). Optional fields omitted when empty."""
    item = {
        "event_id": envelope["event_id"],
        "source": envelope.get("source", "slack"),
        "kind": kind,
        "channel_id": envelope.get("channel_id", ""),
        "author_id": envelope.get("author_id", ""),
        "ts": envelope.get("ts", ""),
        "text": envelope.get("text", ""),
        "received_at": _now_iso(),
        "status": "pending",
    }
    for key in ("thread_ts", "channel_type"):
        if envelope.get(key):
            item[key] = envelope[key]
    if permalink:
        item["permalink"] = permalink
    _carry_attest(item, envelope)
    return item


def _carry_attest(item, envelope):
    """Copy the OPTIONAL ATTEST v1 fields (attest/attest_ver/payload_sha256) verbatim, if present.

    Preserves the fields end-to-end (ingest -> DynamoDB -> drain -> lane) without the journal
    understanding them. They are strings, so no Decimal coercion is needed. Absent fields are left
    off (the item stays minimal, exactly as before ATTEST for un-stamped events)."""
    for key in _ATTEST_FIELDS:
        if key in envelope:
            item[key] = envelope[key]


# --------------------------------------------------------------------------- #
# WIRE_KEYS envelopes (github / telegram / dooray) — shape-aware, no Slack     #
# --------------------------------------------------------------------------- #
def is_wire_envelope(envelope):
    """True for the WIRE_KEYS envelope (github/telegram/dooray): an idempotency_key and NO
    event_id. The Slack envelope always carries event_id. Detection is by SHAPE, not source
    name, so a future wire source journals correctly with no edit here.

    This is the DLQ-poison guard: the ported sources emit WIRE_KEYS (no event_id), so routing
    them down the Slack path (which reads envelope["event_id"]) would KeyError every record ->
    redrive -> DLQ. Shape-routing sends them to the wire path instead.
    """
    return "event_id" not in envelope and "idempotency_key" in envelope


def _decimalize(obj):
    """Recursively convert Python floats to Decimal for the DynamoDB *resource* put.

    boto3's resource serializer REJECTS ``float`` (TypeError -> the record redrives -> DLQ). A
    telegram location message (float latitude/longitude) would poison deterministically. Convert
    via ``Decimal(str(x))`` (avoids binary-float noise); ints/strings/None pass through. The
    Decimal-safe lane serializer (store._json_default) converts these back to int/float on read,
    so the value round-trips.
    """
    if isinstance(obj, float):
        return Decimal(str(obj))
    if isinstance(obj, dict):
        return {k: _decimalize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_decimalize(v) for v in obj]
    return obj


def derive_wire_event_id(envelope):
    """Stable DynamoDB primary key for a WIRE_KEYS envelope: ``{source}#{idempotency_key}``.

    Each adapter's idempotency_key is unique within its own source (telegram update_id, github
    delivery id, dooray composite key); namespacing by source makes it globally unique and
    collision-free, mirroring the Slack ``source#channel#ts`` key shape.
    """
    return f"{envelope.get('source', 'unknown')}#{envelope.get('idempotency_key', '')}"


def build_wire_item(envelope):
    """Assemble the DynamoDB item for a WIRE_KEYS envelope (status=pending).

    banga is a CLEAN queue: for wire sources the journal is the durable hand-off to the local
    tier (server ``consumed`` == "handed durably to local"), so it stores the envelope verbatim
    (type/source/dedup_key/idempotency_key/payload/produced_at) plus a derived stable event_id,
    received_at and status. No Slack lookups, no scope classification.
    """
    item = {
        "event_id": derive_wire_event_id(envelope),
        "source": envelope.get("source", ""),
        "type": envelope.get("type", ""),
        "dedup_key": envelope.get("dedup_key", ""),
        "idempotency_key": envelope.get("idempotency_key", ""),
        "payload": _decimalize(envelope.get("payload", {})),  # float -> Decimal (F-3, DLQ-poison)
        "produced_at": envelope.get("produced_at", ""),
        "received_at": _now_iso(),
        "status": "pending",
    }
    _carry_attest(item, envelope)  # ATTEST v1 optional fields, verbatim through DynamoDB
    return item


# --------------------------------------------------------------------------- #
# boundaries (Slack / SSM / DynamoDB)                                         #
# --------------------------------------------------------------------------- #
def _slack_get(method, params, token):
    """GET a Slack Web API method. Raises Transient/Permanent per the error taxonomy."""
    url = f"{SLACK_API}/{method}"
    if params:
        url = f"{url}?{urlencode(params)}"
    req = Request(url, headers={"Authorization": "Bearer " + token})
    try:
        with urlopen(req, timeout=10) as resp:
            data = json.load(resp)
    except HTTPError as exc:
        if exc.code == 429 or exc.code >= 500:
            raise TransientError(f"{method} http {exc.code}") from exc
        raise PermanentError(f"{method} http {exc.code}") from exc
    except URLError as exc:
        raise TransientError(f"{method} url error: {exc}") from exc
    if not data.get("ok"):
        err = data.get("error", "unknown")
        if err in PERMANENT_SLACK_ERRORS:
            raise PermanentError(f"{method}: {err}")
        raise TransientError(f"{method}: {err}")
    return data


def _bot_token():
    global _bot_token_cache
    if _bot_token_cache is None:
        param = os.environ["SLACK_BOT_TOKEN_PARAM"]
        ssm = boto3.client("ssm")
        _bot_token_cache = ssm.get_parameter(Name=param, WithDecryption=True)["Parameter"]["Value"]
    return _bot_token_cache


def _bot_uid(token):
    global _bot_uid_cache
    if _bot_uid_cache is None:
        _bot_uid_cache = _slack_get("auth.test", {}, token).get("user_id", "")
    return _bot_uid_cache


def _table():
    global _table_cache
    if _table_cache is None:
        _table_cache = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    return _table_cache


def _scope_denylist():
    """Channels where the 2026-08-07 expansion kinds are suppressed (cold-start cached)."""
    global _scope_denylist_cache
    if _scope_denylist_cache is None:
        raw = os.environ.get("SLACK_SCOPE_DENYLIST", "")
        _scope_denylist_cache = frozenset(c.strip() for c in raw.split(",") if c.strip())
    return _scope_denylist_cache


def _resolve_parent_author(channel, thread_ts, token):
    data = _slack_get("conversations.replies", {"channel": channel, "ts": thread_ts, "limit": 1}, token)
    msgs = data.get("messages") or []
    return msgs[0].get("user") if msgs else None


def _permalink(channel, ts, token):
    try:
        return _slack_get("chat.getPermalink", {"channel": channel, "message_ts": ts}, token).get("permalink")
    except (TransientError, PermanentError):
        return None  # best-effort — never blocks storage


def _apply_edit(table, envelope):
    """A duplicate that is an EDIT (message_changed): refresh ONLY text + edited_at in place,
    so a re-journaled edit never leaves stale text (condition-guarded, idempotent)."""
    table.update_item(
        Key={"event_id": envelope["event_id"]},
        UpdateExpression="SET #t = :text, edited_at = :e",
        ConditionExpression="attribute_exists(event_id)",
        ExpressionAttributeNames={"#t": "text"},
        ExpressionAttributeValues={":text": envelope.get("text", ""), ":e": _now_iso()},
    )


def _store(item, envelope, table=None):
    tbl = table or _table()
    try:
        tbl.put_item(Item=item, ConditionExpression="attribute_not_exists(event_id)")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise TransientError(f"dynamodb put failed: {exc}") from exc
        if envelope.get("subtype") == "message_changed":
            _apply_edit(tbl, envelope)
            print(json.dumps({"level": "info", "msg": "edit-applied", "event_id": item["event_id"]}))
            return
        print(json.dumps({"level": "info", "msg": "duplicate-skipped", "event_id": item["event_id"]}))


# --------------------------------------------------------------------------- #
# orchestration                                                               #
# --------------------------------------------------------------------------- #
def _handle_slack(envelope):
    """Slack path: E-3 scope qualification via Slack lookups, then conditional put."""
    token = _bot_token()
    bot_uid = _bot_uid(token)
    parent_author = None
    if needs_parent_lookup(envelope):
        parent_author = _resolve_parent_author(envelope.get("channel_id", ""), envelope["thread_ts"], token)
    kind = classify_scope(envelope, parent_author, bot_uid, _scope_denylist())
    if kind is None:
        return
    link = _permalink(envelope.get("channel_id", ""), envelope.get("ts", ""), token)
    _store(build_item(envelope, kind, link), envelope)


def _handle_wire(envelope):
    """WIRE_KEYS (github/telegram/dooray) path: durable idempotent put — no Slack, no scope."""
    _store(build_wire_item(envelope), envelope)


def _handle(envelope):
    """Route by envelope SHAPE: WIRE_KEYS -> durable put; Slack (event_id) -> E-3 qualification.

    Shape-routing is the DLQ-poison fix: a WIRE_KEYS envelope has no event_id, so the Slack
    path's ``envelope["event_id"]`` would KeyError and redrive every ported-source event to the
    DLQ on the personal stack.
    """
    if is_wire_envelope(envelope):
        _handle_wire(envelope)
    else:
        _handle_slack(envelope)


def process_record(record):
    """Handle one SQS record. Swallows PermanentError (drop-with-log); re-raises transient."""
    try:
        _handle(json.loads(record["body"]))
    except PermanentError as exc:
        print(json.dumps({"level": "warn", "msg": "dropped-permanent", "err": str(exc)}))


def lambda_handler(event, context=None):
    failures = []
    for record in event.get("Records", []):
        try:
            process_record(record)
        except Exception as exc:  # transient / unexpected -> redrive this message only
            print(json.dumps({"level": "error", "msg": "record-failed",
                              "id": record.get("messageId"), "err": str(exc)}))
            failures.append({"itemIdentifier": record.get("messageId")})
    return {"batchItemFailures": failures}
