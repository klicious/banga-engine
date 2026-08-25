"""Slack source adapter — pure verify + normalize.

Extracted 2026-07-30 (P0 migration) from the original single-source ingest handler so
that Slack becomes one adapter among peers in the source-adapter registry. The logic is
byte-identical to the pre-refactor ``src/ingest/app.py`` helpers — the original
deploy's fast-ACK + signature-gate behavior is unchanged.

Responsibilities (design of record 2026-07-30, E-1):
  1. verify X-Slack-Signature (v0 HMAC-SHA256, 5-min window, constant-time compare)
  2. answer Slack url_verification challenge (handled by the slack ingest handler)
  3. cheap in-payload drop filter (bots, the app's own posts, system subtypes)
  4. normalize the effective message to the flat Slack envelope

stdlib only — no network, no AWS (boundaries live in ``boundaries.py``).
"""

import hashlib
import hmac

SIG_VERSION = "v0"
MAX_SKEW_SECONDS = 300
SOURCE = "slack"

# Message subtypes that are pure system/bot noise — dropped at ingest.
# NOTE: message_changed is deliberately NOT here (design: "handled as updates").
DROP_SUBTYPES = frozenset({
    "bot_message", "channel_join", "channel_leave", "group_join", "group_leave",
    "channel_topic", "channel_purpose", "channel_name", "channel_archive",
    "channel_unarchive", "message_deleted",
})


def verify_signature(signing_secret, timestamp, body, provided_sig, now):
    """Verify Slack's v0 request signature with a constant-time compare.

    Returns False for stale timestamps (>5 min skew), malformed inputs, or mismatches.
    """
    if not signing_secret or not timestamp or not provided_sig:
        return False
    try:
        if abs(now - int(timestamp)) > MAX_SKEW_SECONDS:
            return False
    except (TypeError, ValueError):
        return False
    basestring = f"{SIG_VERSION}:{timestamp}:{body}".encode("utf-8")
    digest = hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    expected = f"{SIG_VERSION}={digest}"
    # Compare on bytes: a non-ASCII X-Slack-Signature header would make str compare_digest
    # raise TypeError (-> 500). Bytes never raise — a bogus header simply fails to match (401).
    return hmac.compare_digest(expected.encode("utf-8"), provided_sig.encode("utf-8"))


def header(headers, name):
    """Case-insensitive header lookup (Function URL v2.0 lowercases, but be robust)."""
    if not headers:
        return ""
    lowered = {k.lower(): v for k, v in headers.items()}
    return lowered.get(name.lower(), "")


def build_event_id(source, channel, ts):
    """Deterministic idempotency key: source#channel#ts (E-3)."""
    return f"{source}#{channel}#{ts}"


def extract_message(inner):
    """Pull the effective message fields from an event, unwrapping message_changed edits."""
    if inner.get("subtype") == "message_changed" and isinstance(inner.get("message"), dict):
        msg = inner["message"]
        channel = inner.get("channel", "")
        return channel, msg.get("user", ""), msg.get("ts", ""), msg.get("thread_ts"), msg.get("text", "")
    return (inner.get("channel", ""), inner.get("user", ""), inner.get("ts", ""),
            inner.get("thread_ts"), inner.get("text", ""))


def _effective_bot_id(inner):
    """The bot_id that matters — for message_changed the marker lives on the wrapped message,
    not the top-level event (so a bot-authored EDIT is caught even with no top-level bot_id).
    """
    if inner.get("subtype") == "message_changed" and isinstance(inner.get("message"), dict):
        return inner["message"].get("bot_id") or inner.get("bot_id")
    return inner.get("bot_id")


def should_drop(inner, bot_user_id):
    """Cheap in-payload filter: drop bots, the app's own posts, and system subtypes.

    Conservative on purpose — anything that MIGHT qualify is enqueued and the consumer
    applies full E-3 scope qualification (thread-parent lookup + unconditional bot-self drop).
    """
    if _effective_bot_id(inner):
        return True
    subtype = inner.get("subtype")
    if subtype in DROP_SUBTYPES:
        return True
    _, user, _, _, _ = extract_message(inner)  # unwraps message_changed -> the edited author
    if bot_user_id and user == bot_user_id:
        return True
    return False


def normalize(inner, wrapper, retry_num):
    """Build the compact Slack envelope the journal consumes."""
    channel, user, ts, thread_ts, text = extract_message(inner)
    return {
        "event_id": build_event_id(SOURCE, channel, ts),
        "source": SOURCE,
        "type": inner.get("type", ""),
        "subtype": inner.get("subtype"),
        "channel_id": channel,
        "channel_type": inner.get("channel_type"),
        "author_id": user,
        "ts": ts,
        "thread_ts": thread_ts,
        "text": text,
        "team_id": wrapper.get("team_id", ""),
        "event_time": wrapper.get("event_time"),
        "retry_num": retry_num,
    }
