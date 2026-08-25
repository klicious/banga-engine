"""E-8 local-tier coalescing — pure functions, no I/O, no AWS."""
import coalesce

V0 = {
    "slack": {
        "mention": {"group_by": ["channel_id", "thread_ts"]},
        "dm": {"group_by": ["channel_id", "thread_ts"]},
        "bot_thread_reply": {"group_by": ["channel_id", "thread_ts"]},
        "_default": {"passthrough": True},
    },
    "_default": {"passthrough": True},
}


def _ev(eid, source="slack", kind="mention", channel_id="C1", thread_ts="100.0", **extra):
    base = {"event_id": eid, "source": source, "kind": kind,
            "channel_id": channel_id, "thread_ts": thread_ts}
    base.update(extra)
    return base


# --------------------------------------------------------------------------- #
# dedup                                                                       #
# --------------------------------------------------------------------------- #
def test_dedup_keeps_first_occurrence():
    events = [_ev("a", text="first"), _ev("b"), _ev("a", text="dup")]
    out = coalesce.dedup(events)
    assert [e["event_id"] for e in out] == ["a", "b"]
    assert out[0]["text"] == "first"  # first wins


def test_dedup_noop_when_unique():
    events = [_ev("a"), _ev("b"), _ev("c")]
    assert len(coalesce.dedup(events)) == 3


# --------------------------------------------------------------------------- #
# group_by                                                                    #
# --------------------------------------------------------------------------- #
def test_group_by_buckets_shared_keys():
    events = [
        _ev("a", channel_id="C1", thread_ts="100"),
        _ev("b", channel_id="C1", thread_ts="100"),
        _ev("c", channel_id="C1", thread_ts="200"),
        _ev("d", channel_id="C2", thread_ts="100"),
    ]
    groups = coalesce.group_by(events, ["channel_id", "thread_ts"])
    sizes = sorted(len(g) for g in groups)
    assert sizes == [1, 1, 2]
    first = next(g for g in groups if len(g) == 2)
    assert {e["event_id"] for e in first} == {"a", "b"}


def test_group_by_preserves_first_seen_order():
    events = [_ev("a", thread_ts="200"), _ev("b", thread_ts="100"), _ev("c", thread_ts="200")]
    groups = coalesce.group_by(events, ["thread_ts"])
    assert groups[0][0]["event_id"] == "a"  # 200 seen before 100


def test_group_by_top_level_no_thread_uses_ts_fallback():
    # DELIBERATE behavior change (finding 5): two unrelated top-level mentions (thread_ts=None)
    # in the same channel must NOT lump into one (channel, None) group — they key on their own ts.
    events = [
        _ev("a", channel_id="C1", thread_ts=None, ts="100.1"),
        _ev("b", channel_id="C1", thread_ts=None, ts="200.2"),
    ]
    groups = coalesce.group_by(events, ["channel_id", "thread_ts"])
    assert len(groups) == 2
    assert all(len(g) == 1 for g in groups)


def test_group_by_shared_thread_still_groups_when_present():
    # fallback only kicks in when thread_ts is missing — real thread replies still group
    events = [
        _ev("a", channel_id="C1", thread_ts="100.0", ts="101.0"),
        _ev("b", channel_id="C1", thread_ts="100.0", ts="102.0"),
    ]
    groups = coalesce.group_by(events, ["channel_id", "thread_ts"])
    assert len(groups) == 1 and len(groups[0]) == 2


# --------------------------------------------------------------------------- #
# collapse_latest_by                                                          #
# --------------------------------------------------------------------------- #
def test_collapse_latest_keeps_newest_per_key():
    events = [
        _ev("t1", kind="last_price", instrument="AAPL", received_at="2026-07-30T00:00:01Z"),
        _ev("t2", kind="last_price", instrument="AAPL", received_at="2026-07-30T00:00:09Z"),
        _ev("t3", kind="last_price", instrument="MSFT", received_at="2026-07-30T00:00:05Z"),
    ]
    out = coalesce.collapse_latest_by(events, ["instrument"])
    by_instr = {e["instrument"]: e["event_id"] for e in out}
    assert by_instr == {"AAPL": "t2", "MSFT": "t3"}


def test_collapse_single_key_single_survivor():
    events = [
        _ev("t1", instrument="AAPL", received_at="2026-07-30T00:00:01Z"),
        _ev("t2", instrument="AAPL", received_at="2026-07-30T00:00:02Z"),
    ]
    out = coalesce.collapse_latest_by(events, ["instrument"])
    assert len(out) == 1 and out[0]["event_id"] == "t2"


# --------------------------------------------------------------------------- #
# policy_for + coalesce composition                                           #
# --------------------------------------------------------------------------- #
def test_policy_for_falls_back_to_defaults():
    assert coalesce.policy_for(V0, "slack", "mention") == {"group_by": ["channel_id", "thread_ts"]}
    assert coalesce.policy_for(V0, "slack", "unknown") == {"passthrough": True}
    assert coalesce.policy_for(V0, "nosource", "x") == {"passthrough": True}


def test_coalesce_groups_and_singles():
    events = [
        _ev("a", kind="mention", channel_id="C1", thread_ts="100"),
        _ev("b", kind="mention", channel_id="C1", thread_ts="100"),
        _ev("c", kind="dm", channel_id="D1", thread_ts="900"),
    ]
    out = coalesce.coalesce(events, V0)
    assert len(out["groups"]) == 1
    assert {e["event_id"] for e in out["groups"][0]} == {"a", "b"}
    assert [e["event_id"] for e in out["singles"]] == ["c"]  # lone dm -> single
    assert out["collapsed"] == []


def test_coalesce_collapses_price_kind():
    policy = {"market_data": {"last_price": {"collapse_latest_by": ["instrument"]}}}
    events = [
        _ev("t1", source="market_data", kind="last_price", instrument="AAPL", received_at="1"),
        _ev("t2", source="market_data", kind="last_price", instrument="AAPL", received_at="2"),
    ]
    out = coalesce.coalesce(events, policy)
    assert [e["event_id"] for e in out["collapsed"]] == ["t2"]
    assert out["groups"] == [] and out["singles"] == []
