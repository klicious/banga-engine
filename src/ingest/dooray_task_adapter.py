"""Dooray project task-webhook source adapter — pure verify + normalize.

Ported verbatim (logic) from the predecessor service's ``sam/src/dooray_task_adapter.py`` as part of
the 2026-07-30 source-adapter migration (P0). Dooray outgoing project-task webhooks carry
NO auth token in the delivery (the official API doc has no signature field). Auth strategy:
capability-URL query token — the registered URL includes a random high-entropy token as a
query parameter:

    POST /webhook/dooray?token={secret-token}

Comparison is constant-time (``hmac.compare_digest``). Defense-in-depth: the ingest
handler also validates ``project.id`` against an optional allow-list.

Payload shape (hookVersion 2, per official Service API doc):
  {"hookEventType": "postCreated", "hookVersion": 2, "post": {...}, "project": {...},
   "tenant": {...}, "source": {...}, ...}

Idempotency/dedup key design (no delivery id exists):
  - ``postCreated``        -> ``created:{post.id}``
  - ``postCommentCreated`` -> ``comment:{comment.id}``
  - field-change events    -> ``{hookEventType}:{post.id}:{sha256(body-bytes)[:16]}``

``dedup_key == idempotency_key`` for all event types (supersession OFF).
``type = "dooray.<snake_cased hookEventType>"``, e.g. ``dooray.post_created``.
``produced_at``: ``post.updatedAt`` / ``comment.createdAt`` (ISO with ``+09:00`` offset
normalised to UTC ``...mmmZ``); else the ingest-clock fallback.

Live wiring (token param name, allow-list, hook URL) is operator-tapped at migration P2.
Self-contained: stdlib + the shared ``_wireclock``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime
from typing import Any

from _wireclock import to_iso

SOURCE = "dooray"

# ── event-type snake-casing ────────────────────────────────────────────────────
#: All documented task-hook event names (type=task, from official Service API doc).
TASK_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "postCreated",
        "postTagChanged",
        "postWorkflowChanged",
        "postDueDateChanged",
        "postCommentCreated",
        "postSubjectChanged",
        "postBodyChanged",
        "postUserChanged",
        "postMilestoneChanged",
        "postParentChanged",
        "postMoved",
    }
)

# All sendEvents values sent to Dooray at registration time (operator decision: ALL task events).
ALL_TASK_SEND_EVENTS: list[str] = sorted(TASK_EVENT_TYPES)

# Regex: split CamelCase into words for snake_case conversion.
_CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")


def snake_case(name: str) -> str:
    """Convert camelCase to snake_case.  ``postCreated`` → ``post_created``."""
    return _CAMEL_RE.sub("_", name).lower()


def event_type(hook_event_type: str) -> str:
    """Envelope type string: ``"dooray." + snake_case(hookEventType)``."""
    return f"dooray.{snake_case(hook_event_type)}"


# ── auth ───────────────────────────────────────────────────────────────────────


def verify_token(path_token: str, expected_token: str) -> bool:
    """Constant-time compare the capability-URL token against the SSM secret.

    Returns False on empty/missing values so a misconfigured endpoint is fail-closed.
    """
    if not path_token or not expected_token:
        return False
    try:
        return hmac.compare_digest(str(path_token), str(expected_token))
    except TypeError:
        return False


# ── ISO helpers ────────────────────────────────────────────────────────────────


def _produced_at(body: dict[str, Any], fallback: str) -> str:
    """Extract UTC timestamp from hook payload; fallback to ingest clock.

    Priority: ``post.updatedAt`` → ``comment.createdAt`` → ``post.createdAt`` → fallback.
    Dooray timestamps carry ``+09:00`` or ``Z``; ``datetime.fromisoformat`` handles both.
    """
    candidates: list[Any] = [
        (body.get("post") or {}).get("updatedAt"),
        (body.get("comment") or {}).get("createdAt"),
        (body.get("post") or {}).get("createdAt"),
    ]
    for ts in candidates:
        if ts:
            try:
                return to_iso(datetime.fromisoformat(str(ts)))
            except (ValueError, TypeError):
                pass
    return fallback


# ── idempotency key ────────────────────────────────────────────────────────────


def _content_hash(raw_body: bytes) -> str:
    """First 16 hex chars of SHA-256 of the raw body bytes."""
    return hashlib.sha256(raw_body).hexdigest()[:16]


def idempotency_key(body: dict[str, Any], raw_body: bytes) -> str:
    """Stable composite idempotency key (no delivery id available).

    - ``postCreated``        → ``created:{post.id}``
    - ``postCommentCreated`` → ``comment:{comment.id}``
    - field-change events    → ``{hookEventType}:{post.id}:{content_hash[:16]}``
      (exact-replay dedup; real successive changes produce distinct hashes)
    """
    hook_event = str(body.get("hookEventType", ""))
    post_id = str((body.get("post") or {}).get("id", ""))
    if hook_event == "postCreated":
        return f"created:{post_id}"
    if hook_event == "postCommentCreated":
        comment_id = str((body.get("comment") or {}).get("id", ""))
        return f"comment:{comment_id}"
    # field-change events: content-hash suffix deduplicates exact replays
    return f"{hook_event}:{post_id}:{_content_hash(raw_body)}"


# ── payload extraction ─────────────────────────────────────────────────────────


def _metadata_payload(body: dict[str, Any]) -> dict[str, Any]:
    """Extract the metadata subset (no body text even if option.body.include was true).

    Keeps: post id/number/subject/status, project, tenant (ids only), event type,
    source member identity, and event-specific structured fields (workflow, tags,
    dueDate, user, milestone, comment metadata — but NOT comment.body text).
    """
    post = body.get("post") or {}
    project = body.get("project") or {}
    tenant = body.get("tenant") or {}
    source = body.get("source") or {}
    comment = body.get("comment") or {}

    payload: dict[str, Any] = {
        "hookEventType": body.get("hookEventType"),
        "hookVersion": body.get("hookVersion"),
        "post": {
            "id": post.get("id"),
            "number": post.get("number"),
            "subject": post.get("subject"),
            "status": post.get("status"),
            "createdAt": post.get("createdAt"),
            "updatedAt": post.get("updatedAt"),
            "dueDate": post.get("dueDate"),
            "dueDateFlag": post.get("dueDateFlag"),
            "milestoneId": post.get("milestoneId"),
        },
        "project": {
            "id": project.get("id"),
            "code": project.get("code"),
        },
        "tenant": {
            "id": tenant.get("id"),
            "domain": tenant.get("domain"),
        },
        "source": {
            "type": source.get("type"),
            "member": {
                "id": (source.get("member") or {}).get("id"),
                "name": (source.get("member") or {}).get("name"),
                "userCode": (source.get("member") or {}).get("userCode"),
                "emailAddress": (source.get("member") or {}).get("emailAddress"),
            },
        },
    }

    # Event-specific structured fields (metadata, no text bodies)
    hook_event = str(body.get("hookEventType", ""))

    if hook_event == "postWorkflowChanged":
        payload["workflow"] = body.get("workflow")

    elif hook_event == "postTagChanged":
        payload["addedTags"] = body.get("addedTags")
        payload["removedTags"] = body.get("removedTags")

    elif hook_event == "postDueDateChanged":
        # dueDateFlag / dueDate already captured in post dict above
        pass

    elif hook_event == "postUserChanged":
        payload["addedUsers"] = body.get("addedUsers")
        payload["removedUsers"] = body.get("removedUsers")

    elif hook_event == "postMilestoneChanged":
        payload["milestone"] = body.get("milestone")

    elif hook_event == "postCommentCreated":
        # Comment metadata only — explicitly exclude comment.body text
        payload["comment"] = {
            "id": comment.get("id"),
            "subtype": comment.get("subtype"),
            "createdAt": comment.get("createdAt"),
        }

    elif hook_event in ("postParentChanged", "postMoved"):
        payload["parentPost"] = body.get("parentPost")
        payload["toProject"] = body.get("toProject")

    return payload


# ── normalize ──────────────────────────────────────────────────────────────────


def normalize(body: dict[str, Any], raw_body: bytes, received_iso: str) -> dict[str, Any]:
    """Build the flat common wire envelope from a Dooray task-webhook body.

    ``type = "dooray.<snake_cased hookEventType>"``, ``source = "dooray"``.
    ``dedup_key == idempotency_key`` (supersession OFF).
    ``produced_at``: post.updatedAt → comment.createdAt → post.createdAt → ingest clock.
    ``payload``: metadata subset (no body text).
    """
    ikey = idempotency_key(body, raw_body)
    etype = event_type(str(body.get("hookEventType", "unknown")))
    produced = _produced_at(body, received_iso)
    meta = _metadata_payload(body)

    return {
        "type": etype,
        "source": SOURCE,
        "dedup_key": ikey,
        "idempotency_key": ikey,
        "payload": meta,
        "produced_at": produced,
    }


# ── parse ──────────────────────────────────────────────────────────────────────


def parse_body(raw_body: bytes) -> dict[str, Any]:
    """Parse a Dooray task-webhook POST body from raw bytes.

    Returns the parsed dict, or raises ``ValueError`` if the body is not valid JSON
    or not a JSON object.
    """
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Dooray task-webhook body is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Dooray task-webhook body must be a JSON object")
    return parsed
