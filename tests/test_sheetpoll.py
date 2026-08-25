"""sheetpoll unit tests — pure logic + orchestration with injected boundaries (T-G, 2026-08-07).

No AWS, no network, no google-auth import (the deferred-import design keeps _sa_token out of
these paths). The fingerprint-recipe parity test pins the sha byte-identical to
the instance repo's gsheet.py cmd_fingerprint, which the local reconcile diffs against.
"""

from __future__ import annotations

import hashlib
import json

import boundaries
import pytest
import sheetpoll
from envelope import WIRE_KEYS


# --------------------------------------------------------------------------- #
# fingerprint recipe parity (gsheet.py cmd_fingerprint)                       #
# --------------------------------------------------------------------------- #
def test_fingerprint_recipe_matches_gsheet_cli():
    values = [["헤더", "b"], ["1", "2.0", ""], []]
    expected = hashlib.sha256(
        json.dumps(values, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()
    assert sheetpoll.fingerprint_values(values) == expected


def test_fingerprint_empty_tab_is_stable():
    assert sheetpoll.fingerprint_values([]) == sheetpoll.fingerprint_values([])


# --------------------------------------------------------------------------- #
# range_tab                                                                    #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "rng,tab",
    [
        ("Sheet1!A1:C9", "Sheet1"),
        ("'Tab Name'!A1:Z100", "Tab Name"),
        ("'O''Brien'!A1:B2", "O'Brien"),
        ("무제!A1:B2", "무제"),
    ],
)
def test_range_tab(rng, tab):
    assert sheetpoll.range_tab(rng) == tab


# --------------------------------------------------------------------------- #
# diff_tabs                                                                    #
# --------------------------------------------------------------------------- #
def test_diff_changed_new_and_removed():
    prev = {"A": "sha-a", "B": "sha-b", "GONE": "sha-g"}
    now = {"A": {"sha256": "sha-a2", "rows": 3},   # changed
           "B": {"sha256": "sha-b", "rows": 5},    # unchanged
           "NEW": {"sha256": "sha-n", "rows": 1}}  # appeared
    changed, removed = sheetpoll.diff_tabs(prev, now)
    assert changed == ["A", "NEW"]
    assert removed == ["GONE"]


def test_diff_no_change():
    prev = {"A": "sha-a"}
    now = {"A": {"sha256": "sha-a", "rows": 2}}
    assert sheetpoll.diff_tabs(prev, now) == ([], [])


# --------------------------------------------------------------------------- #
# build_envelope (WIRE_KEYS contract)                                          #
# --------------------------------------------------------------------------- #
def test_envelope_exact_wire_keys():
    env = sheetpoll.build_envelope("SID", "Tab", "sha-new", "sha-old", 7, "2026-08-07T04:00:00Z")
    assert tuple(env.keys()) == WIRE_KEYS
    assert env["source"] == "sheet"
    assert env["type"] == "sheet.change"
    assert env["dedup_key"] == "sheet.change:Tab"
    assert env["idempotency_key"] == "Tab#sha-new"
    assert env["payload"] == {"sheet_id": "SID", "tab": "Tab", "sha256": "sha-new",
                              "prev_sha256": "sha-old", "rows": 7}


def test_envelope_removed_tab_idempotency_key():
    env = sheetpoll.build_envelope("SID", "Tab", "", "sha-old", 0, "2026-08-07T04:00:00Z")
    assert env["idempotency_key"] == "Tab#removed-sha-old"
    assert env["payload"]["sha256"] == ""


# --------------------------------------------------------------------------- #
# lambda_handler orchestration (boundaries injected)                          #
# --------------------------------------------------------------------------- #
class _FakeTable:
    def __init__(self, item=None):
        self.item = item
        self.puts = []

    def get_item(self, Key):
        return {"Item": self.item} if self.item is not None else {}

    def put_item(self, Item):
        self.puts.append(Item)
        self.item = Item


@pytest.fixture
def rig(monkeypatch):
    """Wire the handler's boundaries to fakes; return (captured_envelopes, table)."""
    captured: list[dict] = []
    table = _FakeTable()
    monkeypatch.setenv("SHEET_ID", "SID")
    monkeypatch.setenv("SHEET_SA_JSON_PARAM", "/x/sa")
    monkeypatch.delenv("WATCH_TABS", raising=False)
    monkeypatch.setattr(sheetpoll, "_sa_token", lambda: "tok")
    monkeypatch.setattr(sheetpoll, "_list_tabs", lambda sid, tok: ["A", "B"])
    monkeypatch.setattr(sheetpoll, "_table", lambda: table)
    monkeypatch.setattr(boundaries, "enqueue", lambda env: captured.append(env))
    return captured, table


def _fps(**tabs):
    return {t: {"sha256": s, "rows": 1} for t, s in tabs.items()}


def test_first_run_baselines_and_emits_nothing(monkeypatch, rig):
    # cold-start-seeding lesson: an empty instrument reads "nothing changed"
    captured, table = rig
    monkeypatch.setattr(sheetpoll, "_fingerprint_tabs", lambda sid, tabs, tok: _fps(A="s1", B="s2"))
    out = sheetpoll.lambda_handler({})
    assert out == {"baseline": True, "tabs": 2, "changed": []}
    assert captured == []
    assert table.item["fingerprints"] == {"A": "s1", "B": "s2"}
    assert "status" not in table.item  # sparse-GSI invariant: never in the pending index


def test_changed_tab_emits_and_state_advances(monkeypatch, rig):
    captured, table = rig
    table.item = {"event_id": "sheetpoll#state", "fingerprints": {"A": "s1", "B": "s2"}}
    monkeypatch.setattr(sheetpoll, "_fingerprint_tabs", lambda sid, tabs, tok: _fps(A="s1x", B="s2"))
    out = sheetpoll.lambda_handler({})
    assert out["changed"] == ["A"] and out["removed"] == []
    assert len(captured) == 1
    assert captured[0]["idempotency_key"] == "A#s1x"
    assert captured[0]["payload"]["prev_sha256"] == "s1"
    assert table.item["fingerprints"]["A"] == "s1x"


def test_removed_tab_emits(monkeypatch, rig):
    captured, table = rig
    table.item = {"event_id": "sheetpoll#state", "fingerprints": {"A": "s1", "B": "s2"}}
    monkeypatch.setattr(sheetpoll, "_list_tabs", lambda sid, tok: ["A"])
    monkeypatch.setattr(sheetpoll, "_fingerprint_tabs", lambda sid, tabs, tok: _fps(A="s1"))
    out = sheetpoll.lambda_handler({})
    assert out["removed"] == ["B"]
    assert captured[0]["idempotency_key"] == "B#removed-s2"
    assert "B" not in table.item["fingerprints"]


def test_no_change_emits_nothing(monkeypatch, rig):
    captured, table = rig
    table.item = {"event_id": "sheetpoll#state", "fingerprints": {"A": "s1", "B": "s2"}}
    monkeypatch.setattr(sheetpoll, "_fingerprint_tabs", lambda sid, tabs, tok: _fps(A="s1", B="s2"))
    out = sheetpoll.lambda_handler({})
    assert out["changed"] == [] and out["removed"] == [] and captured == []


def test_watch_tabs_env_overrides_tab_listing(monkeypatch, rig):
    captured, table = rig
    monkeypatch.setenv("WATCH_TABS", "A , C")
    seen = {}

    def fake_fp(sid, tabs, tok):
        seen["tabs"] = tabs
        return _fps(A="s1", C="s3")

    monkeypatch.setattr(sheetpoll, "_fingerprint_tabs", fake_fp)
    monkeypatch.setattr(sheetpoll, "_list_tabs",
                        lambda sid, tok: (_ for _ in ()).throw(AssertionError("must not list")))
    sheetpoll.lambda_handler({})
    assert seen["tabs"] == ["A", "C"]
