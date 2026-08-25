"""M2 exemplar store — 0600 first-arrival-wins samples, one per class. Tmp files only (no AWS)."""
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import exemplars
import pytest
import store


def _wire(eid="w1", source="github", type_="github.push", **extra):
    """A lane line as the DRAIN wrote it: carries `type`, NO `kind` (envelope.py:39)."""
    base = {"event_id": eid, "source": source, "type": type_, "dedup_key": type_,
            "payload": {}, "payload_sha256": "b" * 64, "attest": "a" * 64,
            "produced_at": "2026-08-01T00:00:00Z", "received_at": "2026-08-01T00:00:01Z"}
    base.update(extra)
    return base


def _dir(tmp_path):
    return str(tmp_path / "exemplars")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# modes + atomic first-arrival-wins (os.link, never os.replace)                #
# --------------------------------------------------------------------------- #
def test_exemplar_is_mode_0600_in_a_0700_dir(tmp_path):
    # R3 posture: the payload sample is the same class of at-rest residual as the lane itself.
    d = _dir(tmp_path)
    path = exemplars.capture(d, _wire(), kind="github.push", kind_field="type")
    assert _mode(path) == 0o600
    assert _mode(d) == 0o700


def test_exemplar_first_arrival_wins(tmp_path):
    # os.replace (store.py:86, 215) is LAST-wins and would silently overwrite the first sample.
    d = _dir(tmp_path)
    first = exemplars.capture(d, _wire("g1"), kind="github.push", kind_field="type")
    second = exemplars.capture(d, _wire("g2", received_at="2026-08-02T00:00:00Z"),
                               kind="github.push", kind_field="type")
    assert second is None  # already captured -> no overwrite, and the caller can SEE that
    assert json.load(open(first, encoding="utf-8"))["event"]["event_id"] == "g1"


def test_exemplar_leaves_no_tmp_behind(tmp_path):
    # the `finally: unlink` must also run on the FileExistsError path, or a second census leaves
    # a stray .tmp beside every already-captured class.
    d = _dir(tmp_path)
    exemplars.capture(d, _wire("g1"), kind="github.push", kind_field="type")
    exemplars.capture(d, _wire("g2"), kind="github.push", kind_field="type")
    assert len(os.listdir(d)) == 1  # exactly one file per class, steady state


def test_the_capture_tmp_name_is_private_to_its_writer(tmp_path):
    """Two writers of ONE class must never name the same tmp (eval M2-F5).

    FAILURE POLARITY: make `_tmp_name` return the old shared `f"{final}.tmp"` — or drop the
    random suffix, leaving pid alone for two writers in one process — and the two names collapse
    into one, so the set has size 1 and this goes RED.
    """
    final = os.path.join(_dir(tmp_path), exemplars.slug_for("github", "github.push"))
    names = {exemplars._tmp_name(final) for _ in range(2)}
    assert len(names) == 2
    assert all(n.startswith(final + ".") and n.endswith(".tmp") for n in names)
    assert final + ".tmp" not in names


def test_the_exemplar_is_fsynced_BEFORE_it_is_linked(tmp_path, monkeypatch):
    """The durability claim is an ORDER claim, so ORDER is what is pinned (eval M2-N4).

    FAILURE POLARITY, both directions: drop the `os.fsync` in `_write_record` and the trace loses
    its "fsync" entry -> RED; move the fsync after the link (or link from an unsynced tmp) and the
    trace order inverts -> RED. A call COUNT alone would miss the second mutation entirely.
    """
    trace, real_fsync, real_link = [], os.fsync, os.link

    def traced_fsync(fd):
        trace.append("fsync")
        return real_fsync(fd)

    def traced_link(src, dst):
        trace.append("link")
        return real_link(src, dst)

    monkeypatch.setattr(exemplars.os, "fsync", traced_fsync)
    monkeypatch.setattr(exemplars.os, "link", traced_link)
    exemplars.capture(_dir(tmp_path), _wire("g1"), kind="github.push", kind_field="type")
    assert trace == ["fsync", "link"]


def test_a_second_capturer_cannot_truncate_the_first_writers_tmp(tmp_path, monkeypatch):
    """Interleave A-writes / B-writes / A-links: the record A publishes must be A's own.

    FAILURE POLARITY (eval M2-F5, PROVEN by the evaluator on the shared name): with a shared
    `<final>.tmp`, writer B's `O_TRUNC` write lands in the very file A fsynced, so A's `os.link`
    publishes B's bytes under A's capture — `event_id` reads "B" and the assertion goes RED.
    `os.link` still keeps first-arrival-wins on the FINAL name; what races is WHICH sample lands.
    """
    d = _dir(tmp_path)
    b_record = exemplars.record_for(_wire("B"), kind="github.push", kind_field="type")
    real_link, b_tmp = exemplars._link_first_wins, []

    def link_after_a_second_writer(tmp, dest):
        if not b_tmp:                                  # only on writer A's link
            b_tmp.append(exemplars._tmp_name(dest))
            exemplars._write_record(b_tmp[0], b_record)
        return real_link(tmp, dest)

    monkeypatch.setattr(exemplars, "_link_first_wins", link_after_a_second_writer)
    landed = exemplars.capture(d, _wire("A"), kind="github.push", kind_field="type")
    assert json.load(open(landed, encoding="utf-8"))["event"]["event_id"] == "A"
    assert b_tmp and os.path.exists(b_tmp[0])           # B's tmp is a DIFFERENT file, still there
    os.unlink(b_tmp[0])                                 # B never linked; drop its private tmp


# --------------------------------------------------------------------------- #
# filename encoding — injective on the exact pair, contained by construction   #
# --------------------------------------------------------------------------- #
def test_exemplar_filename_is_injective_for_slug_colliding_kinds(tmp_path):
    # the human-readable label is lossy by design (dots collapse to `_`); the digest is not.
    d = _dir(tmp_path)
    a = exemplars.capture(d, _wire("a", source="s", type_="x.y"), kind="x.y", kind_field="type")
    b = exemplars.capture(d, _wire("b", source="s", type_="x_y"), kind="x_y", kind_field="type")
    assert a != b
    assert len(os.listdir(d)) == 2


def test_exemplar_none_kind_does_not_alias_the_literal_string_none(tmp_path):
    # R2 Q2's trap: an unconditional f"{source}\x1f{kind}" hashes None as the STRING "None", so a
    # class with no identity would silently share a file with a class literally named "None".
    # The DIGEST is the disambiguator, so the digest is what is asserted (eval M2-N3: comparing the
    # whole slug is satisfied by the human-readable LABEL alone — `s__` vs `s__None` — and stayed
    # GREEN with `None` hashed as the string "None"). FAILURE POLARITY: make `raw` unconditional
    # (`f"{source}{_UNIT_SEP}{kind}"`) and the two digests become equal -> RED here.
    assert exemplars.slug_for("s", None) != exemplars.slug_for("s", "None")
    assert (exemplars.slug_for("s", None).rsplit("-", 1)[1]
            != exemplars.slug_for("s", "None").rsplit("-", 1)[1])
    d = _dir(tmp_path)
    exemplars.capture(d, _wire("n1", source="s", type_=None), kind=None, kind_field=None)
    exemplars.capture(d, _wire("n2", source="s", type_="None"), kind="None", kind_field="type")
    assert len(os.listdir(d)) == 2


def test_exemplar_path_is_contained_for_a_traversal_shaped_kind(tmp_path):
    # D-35 O-2: containment is CHECKED before a byte moves, not argued from the slug's shape.
    d = _dir(tmp_path)
    path = exemplars.capture(d, _wire("t1", source="s", type_="../../etc/x"),
                             kind="../../etc/x", kind_field="type")
    assert os.path.dirname(os.path.realpath(path)) == os.path.realpath(d)
    assert os.listdir(d) == [os.path.basename(path)]


def test_containment_guard_itself_raises_when_the_slug_stops_protecting(tmp_path, monkeypatch):
    """The D-35 O-2 guard is driven DIRECTLY, not through the slug that makes it redundant.

    FAILURE POLARITY (eval M2-F6): the test above passes with `_assert_contained`'s body deleted,
    because `slug_for`'s character collapse already makes a separator impossible — so no test
    could miss the guard's absence. Here `slug_for` is monkeypatched to the escaping name the
    guard exists for; delete the guard (or soften the raise) and `capture` writes
    `<parent>/escape.json` and returns instead of raising -> pytest.raises fails RED.
    """
    d = _dir(tmp_path)
    monkeypatch.setattr(exemplars, "slug_for", lambda source, kind: "../escape.json")
    with pytest.raises(ValueError, match="escapes its directory"):
        exemplars.capture(d, _wire("e1"), kind="github.push", kind_field="type")
    assert not os.path.exists(d)                              # refused BEFORE a byte moved
    assert not os.path.exists(str(tmp_path / "escape.json"))   # and nothing landed outside


# --------------------------------------------------------------------------- #
# record content — the audit fields travel WITH the payload                    #
# --------------------------------------------------------------------------- #
def test_exemplar_record_carries_the_identity_audit_fields(tmp_path):
    # POSITIVE+NEGATIVE PAIR: `kind` is minted post-attest (journal/app.py:331-335) so it is NOT
    # covered by the ATTEST MAC — a constant-True flag would prove nothing, so both arms are here.
    d = _dir(tmp_path)
    kinded = exemplars.capture(d, {"event_id": "s1", "source": "slack", "kind": "mention",
                                   "received_at": "2026-08-01T00:00:00Z", "attest": "a" * 64},
                               kind="mention", kind_field="kind", journal_line_no=7)
    wired = exemplars.capture(d, _wire("g1"), kind="github.push", kind_field="type")
    k_rec = json.load(open(kinded, encoding="utf-8"))
    w_rec = json.load(open(wired, encoding="utf-8"))
    assert (k_rec["kind_field"], k_rec["unattested_class_identity"]) == ("kind", True)
    assert (w_rec["kind_field"], w_rec["unattested_class_identity"]) == ("type", False)
    assert k_rec["journal_line_no"] == 7 and k_rec["captured_from"] == "lane-journal"
    assert w_rec["payload_sha256"] == "b" * 64 and w_rec["attest_present"] is True


def test_exemplar_survives_a_compaction_that_actually_prunes(tmp_path):
    # ANTI-VACUITY: a compaction that pruned NOTHING would pass this test while proving nothing,
    # so `pruned > 0` is asserted first. The load-bearing proof is still the code reading —
    # compact_lane's write set is the 4 paths derived from its 2 args (store.py:208, 215, 80, 86)
    # and store.py enumerates no directory — this is corroboration.
    now = datetime(2026, 8, 1, tzinfo=UTC)
    old = _iso(now - timedelta(days=30))
    q, idx = str(tmp_path / "local-queue.jsonl"), str(tmp_path / "local-queue-index.json")
    event = _wire("g1", produced_at=old, received_at=old)
    with open(q, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump({"g1": {"status": "consumed", "consumed_at": old}}, fh)
    d = _dir(tmp_path)
    path = exemplars.capture(d, event, kind="github.push", kind_field="type")
    summary = store.compact_lane(q, idx, now=now)
    assert summary["pruned"] > 0  # the compaction REALLY ran; the pin is not vacuous
    assert os.path.exists(path) and _mode(path) == 0o600


def test_exemplar_serializes_a_decimal_via_the_shared_hook(tmp_path):
    # proves the §1.4 reuse is real, not decorative: a writer that re-implemented json.dumps
    # without store.json_default raises TypeError here. 30 digits also trips the `% 1` trap
    # store._json_default exists to avoid (store.py:43-46).
    d = _dir(tmp_path)
    event = _wire("g1", payload={"big_id": Decimal("1" + "0" * 29), "lat": Decimal("37.5")})
    path = exemplars.capture(d, event, kind="github.push", kind_field="type")
    payload = json.load(open(path, encoding="utf-8"))["event"]["payload"]
    assert payload["big_id"] == int("1" + "0" * 29) and isinstance(payload["big_id"], int)
    assert payload["lat"] == 37.5 and isinstance(payload["lat"], float)
