"""Unit tests for the Dooray task-webhook adapter (src/ingest/dooray_task_adapter.py).

Ported from the predecessor service (tests/test_dooray_task_adapter.py) for the 2026-07-30
source migration. Tests the adapter logic (verify_token, normalize, parse_body,
idempotency_key, snake_case, event_type) offline — no network access required. The only banga
adaptation is sourcing WIRE_KEYS from banga's ``envelope`` module (was its own sqs module).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import dooray_task_adapter as dt  # src/ingest on sys.path via conftest
import pytest
from envelope import WIRE_KEYS

_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

CAPABILITY_TOKEN = "test-capability-token-abc123"

# ---------------------------------------------------------------------------
# Minimal synthetic hook payloads (per official Service API doc + forge-skills guide)
# ---------------------------------------------------------------------------

_POST_CREATED: dict[str, Any] = {
    "hookEventType": "postCreated",
    "hookVersion": 2,
    "post": {
        "id": "3300000000000000315",
        "number": "test-project/42",
        "subject": "banga source-migration live test",
        "status": {"name": "등록"},
        "createdAt": "2026-06-11T09:00:00+09:00",
        "updatedAt": "2026-06-11T09:00:00+09:00",
        "dueDateFlag": False,
    },
    "project": {"id": "3296000000000000456", "code": "test-project"},
    "tenant": {"id": "1234567890123456789", "domain": "example.dooray.com"},
    "source": {
        "type": "member",
        "member": {
            "id": "2000000000000000001",
            "name": "Jane Doe",
            "userCode": "jane.doe",
            "emailAddress": "jane@example.com",
        },
    },
}

_POST_WORKFLOW_CHANGED: dict[str, Any] = {
    "hookEventType": "postWorkflowChanged",
    "hookVersion": 2,
    "post": {
        "id": "3300000000000000315",
        "number": "test-project/42",
        "subject": "Some task",
        "updatedAt": "2026-06-11T10:00:00+09:00",
    },
    "workflow": {"class": "working", "name": "진행 중"},
    "project": {"id": "3296000000000000456", "code": "test-project"},
    "tenant": {"id": "1234567890123456789", "domain": "example.dooray.com"},
    "source": {"type": "member", "member": {"id": "u-1", "name": "Alice"}},
}

_POST_COMMENT_CREATED: dict[str, Any] = {
    "hookEventType": "postCommentCreated",
    "hookVersion": 2,
    "post": {"id": "3300000000000000315", "subject": "Some task"},
    "comment": {
        "id": "4400123000000000001",
        "subtype": "comment",
        "createdAt": "2026-06-11T11:00:00+09:00",
        "body": {"mimeType": "text/x-markdown", "content": "secret comment text"},
    },
    "project": {"id": "3296000000000000456", "code": "test-project"},
    "tenant": {"id": "1234567890123456789", "domain": "example.dooray.com"},
    "source": {"type": "member", "member": {"id": "u-2", "name": "Bob"}},
}

_POST_TAG_CHANGED: dict[str, Any] = {
    "hookEventType": "postTagChanged",
    "hookVersion": 2,
    "post": {"id": "3300000000000000315", "updatedAt": "2026-06-11T12:00:00+09:00"},
    "addedTags": [{"id": "t-1", "name": "urgent"}],
    "removedTags": [],
    "project": {"id": "3296000000000000456", "code": "test-project"},
    "tenant": {"id": "1234567890123456789", "domain": "example.dooray.com"},
    "source": {"type": "member", "member": {}},
}

_RAW_CREATED = json.dumps(_POST_CREATED).encode("utf-8")
_RAW_WORKFLOW = json.dumps(_POST_WORKFLOW_CHANGED).encode("utf-8")
_RAW_COMMENT = json.dumps(_POST_COMMENT_CREATED).encode("utf-8")
_RAW_TAG = json.dumps(_POST_TAG_CHANGED).encode("utf-8")


# ---------------------------------------------------------------------------
# verify_token
# ---------------------------------------------------------------------------


def test_verify_token_matching_returns_true() -> None:
    assert dt.verify_token(CAPABILITY_TOKEN, CAPABILITY_TOKEN) is True


def test_verify_token_wrong_returns_false() -> None:
    assert dt.verify_token("wrong-token", CAPABILITY_TOKEN) is False


def test_verify_token_empty_path_token_returns_false() -> None:
    assert dt.verify_token("", CAPABILITY_TOKEN) is False


def test_verify_token_empty_expected_returns_false() -> None:
    assert dt.verify_token(CAPABILITY_TOKEN, "") is False


def test_verify_token_both_empty_returns_false() -> None:
    assert dt.verify_token("", "") is False


# ---------------------------------------------------------------------------
# snake_case + event_type
# ---------------------------------------------------------------------------


def test_snake_case_post_created() -> None:
    assert dt.snake_case("postCreated") == "post_created"


def test_snake_case_post_comment_created() -> None:
    assert dt.snake_case("postCommentCreated") == "post_comment_created"


def test_snake_case_post_workflow_changed() -> None:
    assert dt.snake_case("postWorkflowChanged") == "post_workflow_changed"


def test_snake_case_post_due_date_changed() -> None:
    assert dt.snake_case("postDueDateChanged") == "post_due_date_changed"


def test_snake_case_post_milestone_changed() -> None:
    assert dt.snake_case("postMilestoneChanged") == "post_milestone_changed"


def test_event_type_produces_dooray_prefix() -> None:
    assert dt.event_type("postCreated") == "dooray.post_created"
    assert dt.event_type("postWorkflowChanged") == "dooray.post_workflow_changed"


def test_event_type_matches_envelope_type_regex() -> None:
    """All generated types must pass the envelope _TYPE_RE = ^[a-z][a-z0-9_]*\\.[a-z0-9_.]+$"""
    _TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z0-9_.]+$")
    for name in dt.TASK_EVENT_TYPES:
        etype = dt.event_type(name)
        assert _TYPE_RE.match(etype), f"{etype!r} does not match TYPE_RE"


# ---------------------------------------------------------------------------
# idempotency_key stability
# ---------------------------------------------------------------------------


def test_idempotency_key_post_created_uses_created_prefix() -> None:
    key = dt.idempotency_key(_POST_CREATED, _RAW_CREATED)
    assert key == f"created:{_POST_CREATED['post']['id']}"


def test_idempotency_key_post_comment_created_uses_comment_prefix() -> None:
    key = dt.idempotency_key(_POST_COMMENT_CREATED, _RAW_COMMENT)
    comment_id = _POST_COMMENT_CREATED["comment"]["id"]
    assert key == f"comment:{comment_id}"


def test_idempotency_key_field_change_uses_event_post_hash() -> None:
    key = dt.idempotency_key(_POST_WORKFLOW_CHANGED, _RAW_WORKFLOW)
    post_id = _POST_WORKFLOW_CHANGED["post"]["id"]
    expected_hash = hashlib.sha256(_RAW_WORKFLOW).hexdigest()[:16]
    assert key == f"postWorkflowChanged:{post_id}:{expected_hash}"


def test_idempotency_key_is_stable_on_identical_body() -> None:
    """Same body bytes → same key (deterministic)."""
    key1 = dt.idempotency_key(_POST_WORKFLOW_CHANGED, _RAW_WORKFLOW)
    key2 = dt.idempotency_key(_POST_WORKFLOW_CHANGED, _RAW_WORKFLOW)
    assert key1 == key2


def test_idempotency_key_differs_on_different_body() -> None:
    """Different body content (e.g. different workflow value) → different hash suffix."""
    raw_a = json.dumps(_POST_WORKFLOW_CHANGED).encode("utf-8")
    different = {**_POST_WORKFLOW_CHANGED, "workflow": {"class": "closed", "name": "완료"}}
    raw_b = json.dumps(different).encode("utf-8")
    key_a = dt.idempotency_key(_POST_WORKFLOW_CHANGED, raw_a)
    key_b = dt.idempotency_key(different, raw_b)
    assert key_a != key_b


def test_idempotency_key_tag_event_uses_content_hash() -> None:
    key = dt.idempotency_key(_POST_TAG_CHANGED, _RAW_TAG)
    post_id = _POST_TAG_CHANGED["post"]["id"]
    expected_hash = hashlib.sha256(_RAW_TAG).hexdigest()[:16]
    assert key == f"postTagChanged:{post_id}:{expected_hash}"


# ---------------------------------------------------------------------------
# normalize — envelope shape
# ---------------------------------------------------------------------------


def test_normalize_post_created_sets_type_and_source() -> None:
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_created"
    assert env["source"] == "dooray"


def test_normalize_dedup_and_idempotency_key_equal() -> None:
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    assert env["dedup_key"] == env["idempotency_key"]
    assert env["idempotency_key"] == f"created:{_POST_CREATED['post']['id']}"


def test_normalize_wire_keys_conformance() -> None:
    """The Dooray envelope's keys match ``WIRE_KEYS`` exactly (order + set), mirroring the
    github/telegram producers — so any envelope-shape drift fails CI rather than surfacing
    at runtime as a poison event."""
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    assert tuple(env.keys()) == WIRE_KEYS


def test_normalize_produced_at_from_post_updated_at() -> None:
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    assert _ISO_RE.match(env["produced_at"]), f"Not ISO: {env['produced_at']!r}"
    # updatedAt 2026-06-11T09:00:00+09:00 → 2026-06-11T00:00:00.000Z
    assert env["produced_at"] == "2026-06-11T00:00:00.000Z"


def test_normalize_produced_at_falls_back_on_missing_timestamp() -> None:
    fallback = "2026-06-11T00:00:00.000Z"
    body: dict[str, Any] = {
        "hookEventType": "postCreated",
        "post": {"id": "p-1"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, fallback)
    assert env["produced_at"] == fallback


def test_normalize_produced_at_from_comment_created_at() -> None:
    env = dt.normalize(_POST_COMMENT_CREATED, _RAW_COMMENT, "2026-06-11T00:00:00.000Z")
    # comment.createdAt 2026-06-11T11:00:00+09:00 → 2026-06-11T02:00:00.000Z
    assert _ISO_RE.match(env["produced_at"])
    assert env["produced_at"] == "2026-06-11T02:00:00.000Z"


def test_normalize_payload_excludes_comment_body_text() -> None:
    """Comment body text must NOT appear in the payload (metadata-only)."""
    env = dt.normalize(_POST_COMMENT_CREATED, _RAW_COMMENT, "2026-06-11T00:00:00.000Z")
    payload = env["payload"]
    payload_str = json.dumps(payload)
    assert "secret comment text" not in payload_str
    assert payload.get("comment", {}).get("id") == "4400123000000000001"
    assert payload.get("comment", {}).get("subtype") == "comment"


def test_normalize_payload_includes_workflow_for_workflow_changed() -> None:
    env = dt.normalize(_POST_WORKFLOW_CHANGED, _RAW_WORKFLOW, "2026-06-11T00:00:00.000Z")
    assert env["payload"]["workflow"] == _POST_WORKFLOW_CHANGED["workflow"]


def test_normalize_payload_includes_tags_for_tag_changed() -> None:
    env = dt.normalize(_POST_TAG_CHANGED, _RAW_TAG, "2026-06-11T00:00:00.000Z")
    assert env["payload"]["addedTags"] == _POST_TAG_CHANGED["addedTags"]
    assert env["payload"]["removedTags"] == _POST_TAG_CHANGED["removedTags"]


def test_normalize_payload_includes_project_and_tenant_ids() -> None:
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    assert env["payload"]["project"]["id"] == "3296000000000000456"
    assert env["payload"]["tenant"]["id"] == "1234567890123456789"


def test_normalize_payload_includes_source_member() -> None:
    env = dt.normalize(_POST_CREATED, _RAW_CREATED, "2026-06-11T00:00:00.000Z")
    member = env["payload"]["source"]["member"]
    assert member["name"] == "Jane Doe"
    assert member["emailAddress"] == "jane@example.com"


# ---------------------------------------------------------------------------
# parse_body
# ---------------------------------------------------------------------------


def test_parse_body_valid_json_returns_dict() -> None:
    parsed = dt.parse_body(_RAW_CREATED)
    assert parsed["hookEventType"] == "postCreated"


def test_parse_body_invalid_json_raises_value_error() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        dt.parse_body(b"not json {{{")


def test_parse_body_json_array_raises_value_error() -> None:
    with pytest.raises(ValueError, match="JSON object"):
        dt.parse_body(b'["a", "b"]')


# ---------------------------------------------------------------------------
# event-specific payload coverage
# ---------------------------------------------------------------------------


def test_normalize_payload_due_date_changed_has_no_extra_fields() -> None:
    """postDueDateChanged: no extra event-specific fields beyond the base post dict."""
    body: dict[str, Any] = {
        "hookEventType": "postDueDateChanged",
        "hookVersion": 2,
        "post": {"id": "p-1", "dueDateFlag": True, "dueDate": "2026-07-01T00:00:00+09:00"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_due_date_changed"
    assert env["payload"]["post"]["dueDateFlag"] is True


def test_normalize_payload_user_changed_includes_users() -> None:
    body: dict[str, Any] = {
        "hookEventType": "postUserChanged",
        "hookVersion": 2,
        "post": {"id": "p-1", "updatedAt": "2026-06-11T10:00:00+09:00"},
        "addedUsers": [{"id": "u-3", "name": "Charlie"}],
        "removedUsers": [],
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_user_changed"
    assert env["payload"]["addedUsers"] == [{"id": "u-3", "name": "Charlie"}]
    assert env["payload"]["removedUsers"] == []


def test_normalize_payload_milestone_changed_includes_milestone() -> None:
    body: dict[str, Any] = {
        "hookEventType": "postMilestoneChanged",
        "hookVersion": 2,
        "post": {"id": "p-1", "updatedAt": "2026-06-11T10:00:00+09:00"},
        "milestone": {"id": "m-1", "name": "v1.0"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_milestone_changed"
    assert env["payload"]["milestone"] == {"id": "m-1", "name": "v1.0"}


def test_normalize_payload_post_moved_includes_to_project() -> None:
    body: dict[str, Any] = {
        "hookEventType": "postMoved",
        "hookVersion": 2,
        "post": {"id": "p-1", "updatedAt": "2026-06-11T10:00:00+09:00"},
        "parentPost": None,
        "toProject": {"id": "proj-2", "code": "platform-engineering"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_moved"
    assert env["payload"]["toProject"] == {"id": "proj-2", "code": "platform-engineering"}


def test_normalize_payload_parent_changed_includes_parent_post() -> None:
    body: dict[str, Any] = {
        "hookEventType": "postParentChanged",
        "hookVersion": 2,
        "post": {"id": "p-1"},
        "parentPost": {"id": "p-0"},
        "toProject": None,
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    env = dt.normalize(body, raw, "2026-06-11T00:00:00.000Z")
    assert env["type"] == "dooray.post_parent_changed"
    assert env["payload"]["parentPost"] == {"id": "p-0"}


def test_produced_at_falls_back_on_invalid_timestamp_format() -> None:
    """_produced_at skips timestamps that fromisoformat cannot parse."""
    body: dict[str, Any] = {
        "hookEventType": "postCreated",
        "post": {"id": "p-1", "updatedAt": "not-a-date", "createdAt": "also-bad"},
        "project": {"id": "proj-1"},
        "tenant": {"id": "t-1"},
        "source": {},
    }
    raw = json.dumps(body).encode("utf-8")
    fallback = "2026-06-11T00:00:00.000Z"
    env = dt.normalize(body, raw, fallback)
    assert env["produced_at"] == fallback


def test_all_task_send_events_covers_documented_types() -> None:
    """Every documented task event type must appear in ALL_TASK_SEND_EVENTS."""
    documented = {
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
    assert documented <= set(dt.ALL_TASK_SEND_EVENTS)
