"""Local drain tests — one bounded journal->lane pass, boundaries injected (NO AWS).

Every test either injects ``fetch_pending`` / ``mark_consumed`` fakes or poisons ``boto3`` so a
real client construction fails loudly — proving the orchestration never touches AWS.
"""

import json
import os
import stat
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import drain


def _item(eid, source="telegram", **extra):
    """A journal item as the drain would read it (already the WIRE_KEYS-derived shape)."""
    it = {
        "event_id": eid,
        "source": source,
        "type": f"{source}.event",
        "idempotency_key": eid.split("#")[-1],
        "payload": {},
        "produced_at": "2026-07-30T00:00:00.000Z",
        "received_at": "2026-07-30T00:00:01.000Z",
        "status": "pending",
    }
    it.update(extra)
    return it


def test_drain_once_appends_then_marks_consumed(tmp_path):
    consumed = []
    items = [_item("telegram#1"), _item("telegram#2")]
    config = {"journal_table_name": "banga-personal-events", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config,
        fetch_pending=lambda _c: items,
        mark_consumed=lambda _c, eid: consumed.append(eid),
    )
    assert summary["fetched"] == 2
    assert summary["drained"] == 2
    assert summary["reconciled"] == 0
    assert set(consumed) == {"telegram#1", "telegram#2"}
    lines = [
        json.loads(ln)
        for ln in (tmp_path / "local-queue.jsonl").read_text().splitlines()
        if ln.strip()
    ]
    assert {e["event_id"] for e in lines} == {"telegram#1", "telegram#2"}


def test_crash_wedged_row_is_reconciled_not_livelocked(tmp_path):
    # F-2: a crash between the durable append and mark leaves the server row pending. The next
    # pass re-appends NOTHING (local dedup) but MUST still mark, or the row is refetched forever.
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    items = [_item("telegram#1")]
    queue_path = tmp_path / "local-queue.jsonl"
    marked = []

    def _mark_asserting_durable(_c, eid):
        # Call-order pin (order, not just counts): the lane line MUST already be durable when
        # mark fires — append_local runs before mark_consumed in every pass, including reconcile.
        assert queue_path.exists(), "mark_consumed called before any lane write"
        assert eid in queue_path.read_text(), f"{eid} not durably in the lane when mark invoked"
        marked.append(eid)

    s1 = drain.drain_once(
        config, fetch_pending=lambda _c: items, mark_consumed=_mark_asserting_durable
    )
    assert s1["drained"] == 1 and s1["reconciled"] == 0
    assert marked == ["telegram#1"]

    # simulate the crash: the server row is still pending (fake never advanced it) -> refetched.
    marked.clear()
    s2 = drain.drain_once(
        config, fetch_pending=lambda _c: items, mark_consumed=_mark_asserting_durable
    )
    assert s2["drained"] == 0  # already durably local -> not re-appended
    assert s2["reconciled"] == 1  # BUT re-marked (idempotent) -> wedge cleared, not live-locked
    assert marked == ["telegram#1"]  # reconciliation — the old defect asserted [] here


def test_drain_handles_decimal_number_items(tmp_path):
    # F-1: the boto3 DynamoDB *resource* deserializes every Number to decimal.Decimal — the real
    # fetch shape. Plain-int fake items would hide the json.dumps(Decimal) TypeError. This item
    # carries Decimals (int id + fractional geo), exactly as the real boundary returns them.
    consumed = []
    item = _item(
        "telegram#7",
        payload={"message_id": Decimal("12345"), "location": {"latitude": Decimal("37.5")}},
    )
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: [item], mark_consumed=lambda _c, eid: consumed.append(eid)
    )
    assert summary["drained"] == 1  # did NOT raise TypeError writing Decimal to the lane
    assert consumed == ["telegram#7"]
    line = json.loads((tmp_path / "local-queue.jsonl").read_text().strip())
    assert line["payload"]["message_id"] == 12345  # integral Decimal -> int
    assert isinstance(line["payload"]["message_id"], int)
    assert line["payload"]["location"]["latitude"] == 37.5  # fractional Decimal -> float
    assert isinstance(line["payload"]["location"]["latitude"], float)


def test_drain_carries_attest_and_adversarial_decimals_verbatim_to_lane(tmp_path):
    # CONSUMER CENSUS integration: a journal item as boto3's DDB *resource* returns it — every
    # Number is Decimal, incl. a 30-digit integral id (the % 1 trap) and float geo read back as
    # Decimal — PLUS the three ATTEST v1 string fields. The drain must write the lane line with
    # attest verbatim, the 30-digit id as an int, and the geo as floats, never raising.
    consumed = []
    item = _item(
        "telegram-ops#99",
        source="telegram-ops",
        payload={
            "message": {
                "location": {"latitude": Decimal("37.5665"), "longitude": Decimal("126.978")}
            },
            "big_id": Decimal("1" + "0" * 29),  # 30-digit integral — % 1 would InvalidOperation
        },
        attest="a" * 64,
        attest_ver="v1",
        payload_sha256="b" * 64,
    )
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: [item], mark_consumed=lambda _c, eid: consumed.append(eid)
    )
    assert summary["drained"] == 1  # no InvalidOperation, no TypeError
    assert consumed == ["telegram-ops#99"]
    line = json.loads((tmp_path / "local-queue.jsonl").read_text().strip())
    # attest fields preserved verbatim through DDB-shape -> drain -> lane
    assert line["attest"] == "a" * 64
    assert line["attest_ver"] == "v1"
    assert line["payload_sha256"] == "b" * 64
    # 30-digit integral Decimal -> int (exact), float geo -> float
    assert line["payload"]["big_id"] == int("1" + "0" * 29)
    assert isinstance(line["payload"]["big_id"], int)
    loc = line["payload"]["message"]["location"]
    assert loc["latitude"] == 37.5665 and isinstance(loc["latitude"], float)
    assert loc["longitude"] == 126.978 and isinstance(loc["longitude"], float)


def test_drain_touches_no_aws_when_boundaries_injected(tmp_path, monkeypatch):
    def _boom(*_a, **_k):
        raise AssertionError("boto3 client constructed in a test")

    monkeypatch.setattr(drain.boto3, "resource", _boom)
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: [_item("telegram#9")], mark_consumed=lambda _c, _e: None
    )
    assert summary["drained"] == 1


def test_coalesced_view_with_passthrough_policy(tmp_path):
    policy_yaml = "policies:\n  _default:\n    passthrough: true\n"
    (tmp_path / "coalesce-policy.yaml").write_text(policy_yaml)
    config = {
        "journal_table_name": "t",
        "lane_dir": str(tmp_path),
        "coalesce_policy_path": str(tmp_path / "coalesce-policy.yaml"),
    }
    items = [_item("telegram#1"), _item("telegram#2")]
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: items, mark_consumed=lambda _c, _e: None
    )
    assert summary["coalesced"]["pending"] == 2
    assert summary["coalesced"]["singles"] == 2  # passthrough -> singles
    assert summary["coalesced"]["groups"] == 0


def test_coalesced_view_collapses_wire_items_by_dedup_key(tmp_path):
    # Proves wire items (kind absent) flow correctly through a per-source collapse rule: two
    # github pushes sharing a dedup_key collapse to the newest; a third (different ref) survives.
    (tmp_path / "coalesce-policy.yaml").write_text(
        "policies:\n  github:\n    _default:\n      collapse_latest_by: [dedup_key]\n"
    )
    config = {
        "journal_table_name": "t",
        "lane_dir": str(tmp_path),
        "coalesce_policy_path": str(tmp_path / "coalesce-policy.yaml"),
    }
    items = [
        _item(
            "github#d1",
            source="github",
            dedup_key="github.push:r:main",
            received_at="2026-07-30T00:00:01.000Z",
        ),
        _item(
            "github#d2",
            source="github",
            dedup_key="github.push:r:main",
            received_at="2026-07-30T00:00:02.000Z",
        ),
        _item(
            "github#d3",
            source="github",
            dedup_key="github.push:r:dev",
            received_at="2026-07-30T00:00:03.000Z",
        ),
    ]
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: items, mark_consumed=lambda _c, _e: None
    )
    assert summary["coalesced"]["collapsed"] == 2  # newest of the main-pair + the dev push


def test_coalesced_view_without_policy_is_pending_only(tmp_path):
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: [_item("telegram#1")], mark_consumed=lambda _c, _e: None
    )
    assert summary["coalesced"] == {"pending": 1, "policy": None}


def test_load_instance_config_resolves_relative_paths(tmp_path):
    (tmp_path / "instance-config.yaml").write_text(
        "stack_name: banga-personal-events\n"
        "journal_table_name: banga-personal-events\n"
        "region: ap-northeast-2\n"
        "lane_dir: .\n"
        "coalesce_policy_path: coalesce-policy.yaml\n"
    )
    cfg = drain.load_instance_config(str(tmp_path / "instance-config.yaml"))
    assert cfg["lane_dir"] == str(tmp_path)
    assert cfg["coalesce_policy_path"] == str(tmp_path / "coalesce-policy.yaml")
    assert cfg["journal_table_name"] == "banga-personal-events"
    assert cfg["region"] == "ap-northeast-2"


def test_main_without_config_arg_returns_usage_code():
    assert drain.main([]) == 2


# --------------------------------------------------------------------------- #
# L-6: a drain pass runs bounded compaction over the lane (R3)                 #
# --------------------------------------------------------------------------- #
def test_drain_pass_compacts_old_consumed_line_and_reports_it(tmp_path):
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q = tmp_path / "local-queue.jsonl"
    idx = tmp_path / "local-queue-index.json"
    # pre-seed the lane with one OLD consumed line (prunable) alongside the index
    q.write_text(
        json.dumps({"event_id": "telegram-ops#old", "source": "telegram-ops",
                    "produced_at": old, "received_at": old}) + "\n"
    )
    idx.write_text(json.dumps({"telegram-ops#old": {"status": "consumed", "consumed_at": old}}))

    # the drain fetches one NEW pending row; compaction runs after the append
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config,
        fetch_pending=lambda _c: [_item("telegram-ops#new", source="telegram-ops")],
        mark_consumed=lambda _c, _e: None,
        now=now,
    )
    assert summary["drained"] == 1
    assert summary["compacted"]["pruned"] == 1  # the old consumed line was pruned this pass
    remaining = {json.loads(ln)["event_id"] for ln in q.read_text().splitlines() if ln.strip()}
    assert remaining == {"telegram-ops#new"}  # fresh pending row survived
    assert stat.S_IMODE(os.stat(q).st_mode) == 0o600  # lane stays private


def test_drain_pass_does_not_prune_when_nothing_is_old(tmp_path):
    config = {"journal_table_name": "t", "lane_dir": str(tmp_path)}
    summary = drain.drain_once(
        config, fetch_pending=lambda _c: [_item("telegram#1")], mark_consumed=lambda _c, _e: None
    )
    assert summary["compacted"]["pruned"] == 0  # freshly-appended pending row is not eligible


# --------------------------------------------------------------------------- #
# M2 additivity (D-F): the screener layer perturbs the drain by exactly ZERO   #
# --------------------------------------------------------------------------- #
def _drain_into(lane_dir, extra_config, now):
    """One drain pass with fixed items/fakes into `lane_dir`; returns (summary, journal, index)."""
    config = {"journal_table_name": "t", "lane_dir": str(lane_dir), **extra_config}
    summary = drain.drain_once(
        config,
        fetch_pending=lambda _c: [_item("telegram#1"), _item("github#1", source="github")],
        mark_consumed=lambda _c, _e: None,
        now=now,
    )
    return (summary,
            (lane_dir / "local-queue.jsonl").read_bytes(),
            (lane_dir / "local-queue-index.json").read_bytes())


def test_drain_once_summary_is_identical_with_and_without_the_new_config_keys(tmp_path):
    # THE D-F MECHANICAL PROOF: the M2 keys are additive CONFIG, read only by the screener. If
    # anyone ever wires the screener into drain_once — or the new keys perturb a code path — the
    # summaries or the lane bytes diverge here. `now` is pinned so compaction is deterministic.
    now = datetime(2026, 8, 1, tzinfo=UTC)
    plain = _drain_into(tmp_path / "plain", {}, now)
    with_keys = _drain_into(
        tmp_path / "with-keys",
        {"routing_path": "routing.yaml", "exemplars_dir": "exemplars"},
        now,
    )
    assert plain[0] == with_keys[0]  # identical summary
    assert plain[1] == with_keys[1]  # byte-identical journal
    assert plain[2] == with_keys[2]  # byte-identical index
    assert not (tmp_path / "with-keys" / "exemplars").exists()  # and no exemplar dir materialised


def test_load_instance_config_passes_the_new_keys_through_unresolved(tmp_path):
    # resolution of the screener's keys is SCREENER-side (screener.load_screener_config), so
    # drain.py stays at a zero diff. This fails if drain was taught to resolve them.
    (tmp_path / "instance-config.yaml").write_text(
        "journal_table_name: banga-personal-events\n"
        "lane_dir: .\n"
        "routing_path: routing.yaml\n"
        "exemplars_dir: exemplars\n"
    )
    cfg = drain.load_instance_config(str(tmp_path / "instance-config.yaml"))
    assert cfg["lane_dir"] == str(tmp_path)  # resolved (drain.py:64)
    assert cfg["routing_path"] == "routing.yaml"  # raw
    assert cfg["exemplars_dir"] == "exemplars"  # raw
