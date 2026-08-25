"""E-8 local durable queue — append/dedup/status/load + L-6 retention. Tmp files only (no AWS)."""
import inspect
import json
import os
import stat
from datetime import UTC, datetime, timedelta

import store


def _paths(tmp_path):
    return str(tmp_path / "local-queue.jsonl"), str(tmp_path / "local-queue-index.json")


def _ev(eid, **extra):
    base = {"event_id": eid, "source": "slack", "kind": "mention", "received_at": "2026-07-30T00:00:00Z"}
    base.update(extra)
    return base


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_append_persists_and_indexes(tmp_path):
    q, idx = _paths(tmp_path)
    assert store.append_local(_ev("a", text="hi"), q, idx) is True
    lines = [json.loads(x) for x in open(q, encoding="utf-8").read().splitlines() if x]
    assert lines[0]["event_id"] == "a"
    assert store.load_index(idx)["a"]["status"] == "pending"


def test_append_dedups_by_event_id(tmp_path):
    q, idx = _paths(tmp_path)
    assert store.append_local(_ev("a"), q, idx) is True
    assert store.append_local(_ev("a"), q, idx) is False  # re-seen -> not re-appended
    lines = [x for x in open(q, encoding="utf-8").read().splitlines() if x]
    assert len(lines) == 1


def test_status_advances_and_filters_pending(tmp_path):
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    store.append_local(_ev("b"), q, idx)
    assert store.set_local_status(idx, "a", "consumed", note="routed->todo") is True
    pending = store.load_pending(q, idx)
    assert [e["event_id"] for e in pending] == ["b"]  # a consumed, filtered out
    assert store.load_index(idx)["a"]["note"] == "routed->todo"


def test_set_status_missing_id_returns_false(tmp_path):
    q, idx = _paths(tmp_path)
    assert store.set_local_status(idx, "ghost", "consumed") is False


def test_load_pending_empty_when_no_files(tmp_path):
    q, idx = _paths(tmp_path)
    assert store.load_pending(q, idx) == []


def test_crash_safety_ordering_line_durable_before_index(tmp_path):
    """Journal line exists and is loadable even if we only trust it (index rebuilt from pending)."""
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    # the durable line is the source of truth; index marks it pending -> load_pending returns it
    assert [e["event_id"] for e in store.load_pending(q, idx)] == ["a"]


# --------------------------------------------------------------------------- #
# L-6 (a): lane files are mode 0o600 at rest                                   #
# --------------------------------------------------------------------------- #
def test_lane_files_are_mode_0600_after_append(tmp_path):
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    assert _mode(q) == 0o600
    assert _mode(idx) == 0o600


def test_lane_files_stay_0600_after_status_change_and_second_append(tmp_path):
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    store.set_local_status(idx, "a", "consumed")
    store.append_local(_ev("b"), q, idx)
    assert _mode(q) == 0o600 and _mode(idx) == 0o600


def test_append_tightens_a_preexisting_world_readable_lane(tmp_path):
    q, idx = _paths(tmp_path)
    with open(q, "w", encoding="utf-8") as fh:
        fh.write("")
    os.chmod(q, 0o644)  # simulate a file left loose by the pre-R3 code
    store.append_local(_ev("a"), q, idx)
    assert _mode(q) == 0o600  # fchmod tightened it


# --------------------------------------------------------------------------- #
# L-6: set_local_status stamps consumed_at (the retention clock)               #
# --------------------------------------------------------------------------- #
def test_set_status_stamps_consumed_at_on_terminal(tmp_path):
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    store.set_local_status(idx, "a", "consumed", at="2026-08-01T00:00:00Z")
    assert store.load_index(idx)["a"]["consumed_at"] == "2026-08-01T00:00:00Z"


def test_set_status_first_terminal_wins_consumed_at(tmp_path):
    q, idx = _paths(tmp_path)
    store.append_local(_ev("a"), q, idx)
    store.set_local_status(idx, "a", "consumed", at="2026-08-01T00:00:00Z")
    store.set_local_status(idx, "a", "handled", at="2026-08-02T00:00:00Z")
    assert store.load_index(idx)["a"]["consumed_at"] == "2026-08-01T00:00:00Z"  # first wins


# --------------------------------------------------------------------------- #
# L-6 (b): compaction — prune old terminal lines, never touch unconsumed       #
# --------------------------------------------------------------------------- #
def _seed(tmp_path, rows):
    """Seed a lane from (eid, status, produced_iso, consumed_iso|None) rows."""
    q, idx = _paths(tmp_path)
    index = {}
    with open(q, "w", encoding="utf-8") as fh:
        for eid, status, produced, consumed in rows:
            fh.write(json.dumps(_ev(eid, produced_at=produced, received_at=produced)) + "\n")
            meta = {"status": status, "received_at": produced}
            if consumed is not None:
                meta["consumed_at"] = consumed
            index[eid] = meta
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump(index, fh)
    return q, idx


def test_compaction_prunes_old_consumed_keeps_pending_and_recent(tmp_path):
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=20))     # past the 14-day window
    recent = _iso(now - timedelta(days=3))   # inside the window
    q, idx = _seed(tmp_path, [
        ("old-consumed", "consumed", old, old),
        ("recent-consumed", "consumed", recent, recent),
        ("old-pending", "pending", old, None),   # OLD but UNCONSUMED -> must survive
        ("old-handled", "handled", old, old),
    ])
    summary = store.compact_lane(q, idx, now=now)
    assert summary["pruned"] == 2  # old-consumed + old-handled
    remaining = {json.loads(ln)["event_id"] for ln in open(q).read().splitlines() if ln.strip()}
    assert remaining == {"recent-consumed", "old-pending"}
    # index GC'd for pruned ids only
    index = store.load_index(idx)
    assert set(index) == {"recent-consumed", "old-pending"}


def test_compaction_never_drops_an_unconsumed_row(tmp_path):
    # the critical invariant: even a VERY old pending line is retained
    now = datetime(2026, 8, 1, tzinfo=UTC)
    ancient = _iso(now - timedelta(days=3650))
    q, idx = _seed(tmp_path, [("ancient-pending", "pending", ancient, None)])
    summary = store.compact_lane(q, idx, now=now)
    assert summary["pruned"] == 0
    assert [e["event_id"] for e in store.load_pending(q, idx)] == ["ancient-pending"]


def test_compaction_is_bounded_by_max_prune(tmp_path):
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    rows = [(f"c{i}", "consumed", old, old) for i in range(5)]
    q, idx = _seed(tmp_path, rows)
    summary = store.compact_lane(q, idx, now=now, max_prune=2)
    assert summary["pruned"] == 2  # bounded — the other 3 defer to the next pass (progress/pass)
    assert summary["retained"] == 3
    # a second bounded pass makes further progress
    s2 = store.compact_lane(q, idx, now=now, max_prune=2)
    assert s2["pruned"] == 2


def test_compaction_keeps_files_0600(tmp_path):
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = _seed(tmp_path, [("c1", "consumed", old, old), ("p1", "pending", old, None)])
    os.chmod(q, 0o644)
    os.chmod(idx, 0o644)
    store.compact_lane(q, idx, now=now)
    assert _mode(q) == 0o600 and _mode(idx) == 0o600


def test_compaction_leftover_tmp_is_harmless(tmp_path):
    # a crash mid-write can leave a stray .tmp; the next compaction O_TRUNCs it and rename is atomic
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = _seed(tmp_path, [("c1", "consumed", old, old), ("p1", "pending", old, None)])
    with open(q + ".tmp", "w", encoding="utf-8") as fh:
        fh.write("garbage-half-written-line{{{")
    with open(idx + ".tmp", "w", encoding="utf-8") as fh:
        fh.write("{ broken")
    summary = store.compact_lane(q, idx, now=now)
    assert summary["pruned"] == 1
    remaining = {json.loads(ln)["event_id"] for ln in open(q).read().splitlines() if ln.strip()}
    assert remaining == {"p1"}  # pending survived; the stray tmp did not corrupt the result
    assert json.load(open(idx))  # index is valid JSON, not the broken tmp


def test_compaction_preserves_retained_lines_verbatim(tmp_path):
    # retained lines keep their exact on-disk bytes (attest / payload untouched by compaction)
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = _paths(tmp_path)
    keep_line = json.dumps(
        {"event_id": "keep", "source": "telegram-ops", "payload": {"lat": 37.5665},
         "attest": "a" * 64, "attest_ver": "v1", "payload_sha256": "b" * 64,
         "produced_at": old, "received_at": old}
    )
    with open(q, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(_ev("drop", produced_at=old, received_at=old)) + "\n")
        fh.write(keep_line + "\n")
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump({"drop": {"status": "consumed", "consumed_at": old},
                   "keep": {"status": "pending", "received_at": old}}, fh)
    store.compact_lane(q, idx, now=now)
    lines = [ln for ln in open(q).read().splitlines() if ln.strip()]
    assert lines == [keep_line]  # byte-for-byte identical


def test_compaction_no_file_is_a_noop(tmp_path):
    q, idx = _paths(tmp_path)
    assert store.compact_lane(q, idx) == {"scanned": 0, "pruned": 0, "retained": 0}


def test_compaction_gcs_crash_orphaned_terminal_index_entry(tmp_path):
    # a prior crash between the journal and index replaces leaves a terminal index entry with NO
    # journal line. The next pruning pass must reclaim it in the same atomic rewrite.
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = _paths(tmp_path)
    # journal has only a prunable line; the index also carries an ORPHAN terminal entry (no line)
    with open(q, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(_ev("to-prune", produced_at=old, received_at=old)) + "\n")
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump({
            "to-prune": {"status": "consumed", "consumed_at": old},
            "ghost-orphan": {"status": "consumed", "consumed_at": old},  # no journal line
        }, fh)
    summary = store.compact_lane(q, idx, now=now)
    assert summary["pruned"] == 1  # the real line
    index = store.load_index(idx)
    assert set(index) == set()  # both the pruned eid AND the crash-orphan are gone


def test_compaction_never_gcs_a_pending_entry_missing_its_line(tmp_path):
    # defensive: even an index entry whose journal line is absent is PROTECTED when non-terminal —
    # the GC rule only reclaims TERMINAL orphans, never a pending row.
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = _paths(tmp_path)
    with open(q, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(_ev("to-prune", produced_at=old, received_at=old)) + "\n")
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump({
            "to-prune": {"status": "consumed", "consumed_at": old},
            "pending-no-line": {"status": "pending", "received_at": old},  # protected
        }, fh)
    store.compact_lane(q, idx, now=now)
    assert set(store.load_index(idx)) == {"pending-no-line"}  # pending entry survived


# --------------------------------------------------------------------------- #
# M2: additive full-journal read path + the public write seams                 #
# --------------------------------------------------------------------------- #
def _journal(tmp_path, lines):
    """Write raw journal lines VERBATIM (so an unparsable one can be seeded)."""
    q, idx = _paths(tmp_path)
    with open(q, "w", encoding="utf-8") as fh:
        fh.write("".join(f"{ln}\n" for ln in lines))
    return q, idx


def test_iter_journal_yields_every_line_including_consumed(tmp_path):
    # THE live-lane condition (3344 consumed / 0 pending): a reader that filtered by status would
    # make the whole census vacuous. iter_journal filters NOTHING.
    q, idx = _seed(tmp_path, [
        ("a", "consumed", "2026-08-01T00:00:00Z", "2026-08-01T00:00:00Z"),
        ("b", "consumed", "2026-08-01T00:00:01Z", "2026-08-01T00:00:01Z"),
        ("c", "pending", "2026-08-01T00:00:02Z", None),
    ])
    got = list(store.iter_journal(q))
    assert [n for n, _e in got] == [1, 2, 3]  # journal order, 1-based
    assert [ev["event_id"] for _n, ev in got] == ["a", "b", "c"]
    # side by side with the filtering reader, so the difference is the pin, not a claim
    assert [e["event_id"] for e in store.load_pending(q, idx)] == ["c"]


def test_iter_journal_yields_none_for_an_unparsable_line(tmp_path):
    q, _idx = _journal(tmp_path, [json.dumps(_ev("a")), "{not json", json.dumps(_ev("b"))])
    got = list(store.iter_journal(q))
    assert len(got) == 3  # nothing silently skipped — the bad line is COUNTED, as (n, None)
    assert got[1] == (2, None)
    assert [ev["event_id"] for _n, ev in (got[0], got[2])] == ["a", "b"]  # neighbours intact


def test_iter_journal_yields_none_for_a_non_object_json_line(tmp_path):
    # valid JSON that is not an object would reach resolve_kind as a list/str and blow up there
    q, _idx = _journal(tmp_path, ["[1, 2]", '"x"', json.dumps(_ev("a"))])
    got = list(store.iter_journal(q))
    assert [ev for _n, ev in got[:2]] == [None, None]
    assert got[2][1]["event_id"] == "a"  # POSITIVE CONTROL: valid rows in the same file still parse


def test_iter_journal_counts_an_invalid_utf8_byte_instead_of_aborting(tmp_path):
    """FAILURE POLARITY: RED (UnicodeDecodeError, 0 lines counted) if iter_journal decodes a
    read-ahead BUFFER instead of a line — i.e. if it reverts to text mode. This is M2-F1: the
    census's tolerate-and-count contract was voided ENTIRELY by one bad byte, not degraded.
    """
    q, _idx = _paths(tmp_path)
    with open(q, "wb") as fh:  # bytes, not str — the defect is below the text layer
        fh.write(json.dumps(_ev("a")).encode() + b"\n")
        fh.write(b'{"event_id":"b","text":"caf\xe9"}\n')  # 0xe9 = latin-1 e-acute, invalid UTF-8
        fh.write(json.dumps(_ev("c")).encode() + b"\n")

    got = list(store.iter_journal(q))  # must not raise

    assert len(got) == 3  # the bad byte is COUNTED, exactly like bad JSON
    assert got[1] == (2, None)
    # POSITIVE CONTROL: the line BEFORE the bad byte survives too. The text-mode defect lost it
    # as well (the error fired on the first next()), so asserting only on "c" would under-pin.
    assert [ev["event_id"] for _n, ev in (got[0], got[2])] == ["a", "c"]


def test_iter_journal_frames_lines_on_lf_only_matching_wc_l(tmp_path):
    """FAILURE POLARITY: RED under text mode's universal newlines, which split a bare CR into an
    extra line — inventing a census row no JSONL appender ever wrote. wc -l counts LF; so do we.

    Framing is the ONLY claim here. A RAW CR is an unescaped control character, which RFC 8259
    forbids inside a JSON string, so this line is legitimately unparsable (None) no matter how it
    is framed — the parse verdict carries no framing information and is not asserted as if it did.
    The escaped-CR sibling below covers value survival, where the byte is legal JSON.
    """
    q, _idx = _paths(tmp_path)
    with open(q, "wb") as fh:
        fh.write(b'{"event_id":"a","note":"one\rtwo"}\n')  # raw CR *inside* one line
    got = list(store.iter_journal(q))
    assert len(got) == 1  # THE PIN: one LF, one row — text mode would yield 2
    assert got[0] == (1, None)  # invalid control char -> counted, not raised (M2-F1 contract)


def test_iter_journal_keeps_an_escaped_cr_inside_a_value(tmp_path):
    """FAILURE POLARITY: RED if a CR were ever treated as a delimiter on a line that IS valid JSON.

    The sibling above pins framing on an unparsable line; this pins that a legal CR reaches the
    consumer intact, so the pair distinguishes "did not split" from "split and then failed to
    parse" — a single test on the raw-CR line cannot tell those apart.
    """
    q, _idx = _journal(tmp_path, [json.dumps({"event_id": "a", "note": "one\rtwo"})])
    got = list(store.iter_journal(q))
    assert len(got) == 1
    assert got[0][1]["note"] == "one\rtwo"


def test_iter_journal_on_an_absent_file_yields_nothing(tmp_path):
    q, _idx = _paths(tmp_path)
    assert list(store.iter_journal(q)) == []  # absence is not an error (no FileNotFoundError)


def test_iter_journal_is_a_generator_not_a_list(tmp_path):
    # the live journal is 59 MB / 3344 lines: materialising it is a 59 MB allocation
    q, _idx = _journal(tmp_path, [json.dumps(_ev("a"))])
    assert inspect.isgenerator(store.iter_journal(q))


def test_iter_journal_writes_nothing(tmp_path):
    q, idx = _seed(tmp_path, [("a", "consumed", "2026-08-01T00:00:00Z", "2026-08-01T00:00:00Z")])
    before = [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)]
    assert len(list(store.iter_journal(q))) == 1  # a FULL iteration, not a lazy no-op
    assert [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)] == before


def test_public_write_seams_are_aliases_not_copies():
    # the M2 ruling is "three NAMES, zero new behaviour" — identity, not equality, is the contract:
    # a re-implemented copy would pass an == check and then silently diverge from the private.
    assert store.open_secure is store._open_secure
    assert store.json_default is store._json_default
    assert store.LANE_FILE_MODE == store._LANE_FILE_MODE == 0o600
