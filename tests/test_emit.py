"""M4 producer emitter — envelope purity, the closed vocabulary, the write path, the CLI.

Every test names its FAILURE POLARITY: a test that cannot go RED is not a test. Tmp files only —
no AWS, no network, and NO test may name the real lane (that grep over ``tests/`` is pinned EMPTY,
so the one test that needs the literal spells it from parts).
"""
import ast
import hashlib
import json
import os
import stat

import emit
import pytest
import routing
import store

REAL_KIND = "loop2.registered"
TEST_KIND = "test.loop2-registered"
_NOW = "2026-08-20T00:00:00Z"
_EID = "estate-process#loop2.registered#p-alpha-typed-inbox-rtc/m4"

_ARGS = {"dedup_key": "p-alpha-typed-inbox-rtc/m4", "subject": "p-alpha-typed-inbox",
         "process": "alpha", "text": "M4 emitter proof line"}


def _paths(tmp_path):
    return str(tmp_path / "local-queue.jsonl"), str(tmp_path / "local-queue-index.json")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _source():
    return open(emit.__file__, encoding="utf-8").read()


def _build(kind=REAL_KIND, **over):
    """``build_event`` with the fixed args and a PINNED stamp (no clock read)."""
    kwargs = dict(_ARGS, now=_NOW)
    kwargs.update(over)
    return emit.build_event(kind, **kwargs)


def _cli(lane_dir, kind=REAL_KIND, extra=()):
    argv = ["--lane-dir", str(lane_dir), "--kind", kind,
            "--dedup-key", _ARGS["dedup_key"], "--subject", _ARGS["subject"],
            "--process", _ARGS["process"], "--text", _ARGS["text"]]
    return emit.main(argv + list(extra))


def _lines(queue_path):
    if not os.path.exists(queue_path):
        return []
    return [x for x in open(queue_path, encoding="utf-8").read().splitlines() if x]


# --------------------------------------------------------------------------- #
# envelope purity — pure build_event, no I/O                                   #
# --------------------------------------------------------------------------- #
def test_build_event_carries_the_closed_key_set():
    """FAILURE POLARITY: RED when a key is added or dropped, and RED when any value stops being a
    scalar string — a nested value is the only shape in which a payload could ride along in an
    envelope that has no extras seam.
    """
    ev = _build()
    assert set(ev) == {"event_id", "source", "kind", "dedup_key", "subject", "process", "text",
                       "emitter", "produced_at", "received_at", "payload_sha256"}
    assert all(isinstance(v, str) for v in ev.values())
    assert (ev["source"], ev["emitter"]) == ("estate-process", "banga.local.emit/v1")
    # The SYNTHETIC arm is pinned to the same shape + exactly one label. Without this, a debug key
    # added under `if synthetic:` survives every other test — and that is precisely the envelope
    # written to the operator's LIVE lane during a proof, the one this module's "safe to quote
    # verbatim in a committed artifact" claim rests on (post-eval finding M4-F8).
    syn = _build("test.probe", synthetic=True)
    assert set(syn) == set(ev) | {"synthetic"}
    assert syn["synthetic"] is True
    assert all(isinstance(v, str) for k, v in syn.items() if k != "synthetic")


def test_build_event_never_produces_attest_fields():
    """RED if anyone fabricates the server drain's MAC seam locally (src/ingest/attest.py:78).
    All six real kinds AND the synthetic arm, because a gate is exactly where one would slip in.
    """
    for kind in sorted(emit.KINDS):
        ev = _build(kind)
        assert "attest" not in ev and "attest_ver" not in ev
    syn = _build(TEST_KIND, synthetic=True)
    assert "attest" not in syn and "attest_ver" not in syn


def test_build_event_omits_an_envelope_status_field():
    """RED if someone copies plan_events.py:215's frozen ``status: "pending"``. The INDEX is the
    single authority for status; a status frozen into an append-only line is permanently stale.
    """
    assert "status" not in _build()
    assert "status" not in _build(TEST_KIND, synthetic=True)


def test_event_id_is_source_kind_dedupkey_and_deterministic():
    """RED if the id absorbs a timestamp or a payload hash — which would defeat ``append_local``'s
    dedup (store.py:96-99) and grow the lane one line per re-emit of the SAME transition.
    """
    a = _build(now="2026-08-20T00:00:00Z")
    b = _build(now="2027-01-01T23:59:59Z")
    assert a["event_id"] == b["event_id"] == _EID
    assert emit.event_id_for(REAL_KIND, "k") == "estate-process#loop2.registered#k"


def test_payload_sha256_matches_an_independently_computed_digest():
    """RED on recipe drift — ``sort_keys`` off, ``ensure_ascii`` on, or the digest key included in
    its own input. The expression below is plan_events.py:218-219's, re-derived here rather than
    imported, so a drift inside banga is caught by an independent computation.
    """
    ev = _build()
    body = {k: v for k, v in ev.items() if k != "payload_sha256"}
    expected = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    assert ev["payload_sha256"] == expected
    assert len(ev["payload_sha256"]) == 64


def test_produced_at_equals_received_at_from_one_clock_read(monkeypatch):
    """RED if the module reads the clock TWICE: the stub yields a different stamp per call, so a
    two-read implementation fails deterministically instead of once a second. A locally produced
    event's production and arrival are the same instant; a skew invents transport latency.
    """
    ticks = iter(["2026-08-20T00:00:00Z", "2026-08-20T00:00:01Z", "2026-08-20T00:00:02Z"])
    monkeypatch.setattr(emit, "_now_iso", lambda: next(ticks))
    ev = emit.build_event(REAL_KIND, **_ARGS)
    assert ev["produced_at"] == ev["received_at"] == "2026-08-20T00:00:00Z"
    assert len(ev["produced_at"]) == 20 and ev["produced_at"].endswith("Z")


def test_routing_resolve_identity_reads_the_kind_verbatim():
    """RED if a ``type`` key appears beside ``kind`` (routing.py:46-50's one ambiguity) or if the
    dotted prefix is ever stripped — the table, the dedup keys and the ATTEST MAC all bind the
    FULL string (routing.py:12-15), so a stripped prefix unbinds this class from every consumer.
    """
    for kind in sorted(emit.KINDS) + [TEST_KIND]:
        ev = _build(kind, synthetic=kind == TEST_KIND)
        assert routing.resolve_identity(ev) == (kind, "kind")
        assert "type" not in ev


# --------------------------------------------------------------------------- #
# the closed vocabulary + the two-sided synthetic gate                         #
# --------------------------------------------------------------------------- #
def test_unknown_kind_is_refused():
    """RED if the whitelist is dropped or downgraded to a warning. ``LOOP1.FROZEN`` pins that there
    is no case folding, ``milestone_passed`` that there is no separator tolerance, and
    ``loop1.frozen.x`` that there is no prefix match.
    """
    for bad in ("loop.frozen", "milestone_passed", "", None, "LOOP1.FROZEN", "loop1.frozen.x"):
        with pytest.raises(ValueError):
            _build(bad)
    assert _build("seal.landed")["kind"] == "seal.landed"   # POSITIVE: a real kind still passes


def test_the_six_kinds_are_exactly_the_design_time_set():
    """RED the moment the vocabulary grows or shrinks. The literal set is RETYPED here rather than
    derived from the module, so a drifted ``KINDS`` cannot make its own pin agree with itself.
    """
    assert emit.KINDS == frozenset({"loop1.frozen", "loop2.registered", "milestone.passed",
                                    "seal.landed", "extend.applied", "wave.completed"})
    assert isinstance(emit.KINDS, frozenset)   # immutable: no caller can ``.add()`` a 7th kind


def test_a_test_kind_is_refused_without_the_synthetic_gate():
    """RED when the escape hatch becomes casual — a ``test.`` kind must never reach the lane
    without the explicit flag that also stamps the durable ``synthetic`` label.
    """
    for kind in (TEST_KIND, "test.anything"):
        with pytest.raises(ValueError):
            _build(kind)


def test_the_synthetic_gate_cannot_emit_a_real_kind():
    """RED if the gate degrades into a whitelist bypass. Both halves are pinned: a real kind is
    refused WITH the flag, and a malformed ``test.`` kind is not laundered BY the flag.
    """
    for kind in sorted(emit.KINDS):
        with pytest.raises(ValueError):
            _build(kind, synthetic=True)
    # "test.x\n" pins the \Z ANCHOR itself: a `$`-anchored mutant of _TEST_KIND_RE accepts it and
    # mints an event_id carrying an invisible newline. _KEY_RE's \Z is pinned by "k\n" below; this
    # sibling regex was not (post-eval finding M4-F7 — mutate EVERY guard regex, not one of them).
    for bad in ("prod.thing", "TEST.x", "test.", "test.-x", "testx", "test.x\n", "test.x\n\n"):
        with pytest.raises(ValueError):
            _build(bad, synthetic=True)


def test_a_synthetic_event_self_labels_and_a_real_one_has_no_such_key():
    """RED if the durable ``synthetic: true`` label is dropped (a census could then never filter
    the proof event out), and RED if a real event starts carrying ``synthetic: false`` — an absent
    key stays ABSENT (screener.py:64-73), it never becomes a falsy present one.
    """
    syn = _build(TEST_KIND, synthetic=True)
    assert syn["synthetic"] is True
    assert "synthetic" not in _build()


def test_malformed_dedup_key_is_refused():
    """RED if ``#`` is allowed: ``("a#b", "k")`` and ``("a", "b#k")`` both compose
    ``estate-process#...#a#b#k`` — two distinct transitions silently sharing ONE identity. The
    trailing-newline case pins ``\\Z`` over ``$``, which also matches BEFORE a trailing newline.
    """
    for bad in ("a#b", "a b", "", "x" * 201, "k\n", "k\x00", "/lead", ".lead", None):
        with pytest.raises(ValueError):
            _build(dedup_key=bad)
    assert _build(dedup_key="x" * 200)["dedup_key"] == "x" * 200   # POSITIVE: the bound is 200


def test_malformed_text_is_refused():
    """RED if a multi-line or oversized text can reach a board that renders ONE 240-char line
    (gateway.py:130,136). The bell character pins that control bytes are refused as a CLASS.
    """
    for bad in ("", "   ", "line1\nline2", "x" * 2001, "bell\x07", None, 7):
        with pytest.raises(ValueError):
            _build(text=bad)
    assert len(_build(text="x" * 2000)["text"]) == 2000            # POSITIVE: the bound is 2000


def test_process_and_subject_are_charset_validated():
    """RED if the analysis-grouping fields become free-form. ``process`` is what the ADR's
    ruling-3 analysis pass groups by (``kind`` alone is lossy — several producers per kind), and
    ``subject`` is what a card must name; neither survives being a sentence.
    """
    for field in ("subject", "process"):
        for bad in ("", "a b", "a#b", "x" * 201, None, "-lead"):
            with pytest.raises(ValueError):
                _build(**{field: bad})
    assert _build(subject="p-alpha-typed-inbox", process="ops")["process"] == "ops"


# --------------------------------------------------------------------------- #
# the write path — every byte through store.append_local                       #
# --------------------------------------------------------------------------- #
def test_emit_appends_through_store_append_local(tmp_path, monkeypatch):
    """THE "never write the lane files directly" PIN. RED with 0 recorded calls the moment emit.py
    opens the journal itself: the recorder replaces the ONLY sanctioned writer, so a direct write
    would still leave a journal on disk while this recorder stayed empty.
    """
    calls = []

    def _recorder(event, queue_path, index_path):
        calls.append((event, queue_path, index_path))
        return True

    monkeypatch.setattr(store, "append_local", _recorder)
    appended, ev = emit.emit(str(tmp_path), REAL_KIND, **dict(_ARGS, now=_NOW))
    q, idx = _paths(tmp_path)
    assert appended is True and len(calls) == 1
    assert calls[0] == (ev, q, idx)
    assert not os.path.exists(q)   # the recorder wrote nothing => emit opened no file of its own


def test_emit_writes_a_durable_line_and_index_entry_at_0600(tmp_path):
    """RED if the write ever bypasses ``store``'s secure-open path: a plain ``open`` yields 0644
    under the usual umask, and the lane is a ruled at-rest residual (store.py:9-13, R3).
    """
    appended, ev = emit.emit(str(tmp_path), REAL_KIND, **dict(_ARGS, now=_NOW))
    q, idx = _paths(tmp_path)
    lines = _lines(q)
    assert appended is True and len(lines) == 1
    assert json.loads(lines[0]) == ev
    assert store.load_index(idx)[ev["event_id"]]["status"] == "pending"
    assert (_mode(q), _mode(idx)) == (0o600, 0o600)


def test_re_emitting_the_same_transition_appends_nothing(tmp_path):
    """THE D-35 anti-divergence pin, MEASURED not argued. RED if ``event_id`` becomes
    non-deterministic: the lane would then grow one line per re-run of a procedure whose
    transition had already emitted, and every seam is invoked behind an idempotent re-run.

    The two calls are stamped a DAY APART on purpose. Measured (M4 polarity run): with both calls
    on the live clock, a mutant that appended the stamp to the event_id still deduped, because
    both stamps landed in the same second — the pin passed while the defect was present. A real
    re-run is separated in time, so the fixture must be too.
    """
    first, ev1 = emit.emit(str(tmp_path), REAL_KIND, **dict(_ARGS, now="2026-08-20T00:00:00Z"))
    second, ev2 = emit.emit(str(tmp_path), REAL_KIND, **dict(_ARGS, now="2026-08-21T12:00:00Z"))
    q, _idx = _paths(tmp_path)
    assert (first, second) == (True, False)
    assert ev2["event_id"] == ev1["event_id"]
    assert len(_lines(q)) == 1


def test_emit_never_calls_a_status_or_compaction_writer(tmp_path, monkeypatch):
    """RED if the emitter ever consumes, marks, or compacts. ``_write_index`` is DELIBERATELY not
    poisoned: it is ``append_local``'s own internal, so poisoning it would test ``store``, not
    ``emit`` (the test_screener.py:174-184 poisoned-writer idiom, scoped to this module's job).
    """
    def _boom(*_a, **_k):
        raise AssertionError("a non-append lane writer was called by the emitter")

    for name in ("set_local_status", "compact_lane"):
        monkeypatch.setattr(store, name, _boom)
    appended, _ev = emit.emit(str(tmp_path), REAL_KIND, **_ARGS)
    assert appended is True


def test_emit_refuses_an_absent_lane_dir_instead_of_creating_one(tmp_path):
    """RED if it falls through to ``append_local``'s ``os.makedirs`` (store.py:100) and mints a
    phantom lane at a typo'd path — which breaks the ONE-lane invariant and is unrecoverable in
    an append-only journal, while a refusal costs exactly one retry.
    """
    ghost = tmp_path / "not-a-lane"
    with pytest.raises(NotADirectoryError):
        emit.emit(str(ghost), REAL_KIND, **_ARGS)
    assert not ghost.exists()


def test_no_env_var_can_redirect_the_lane(tmp_path, monkeypatch):
    """RED if a plan_events.py:45-style ``BANGA_LANE_DIR`` fallback is ever added: an env-resolved
    write target is ambient state invisible in the command line that performs the write. Both arms
    are pinned — the decoy is never written to, and the env var is not a default either.
    """
    decoy = tmp_path / "decoy-lane"
    monkeypatch.setenv("BANGA_LANE_DIR", str(decoy))
    real = tmp_path / "real-lane"
    real.mkdir()
    emit.emit(str(real), REAL_KIND, **_ARGS)
    assert not decoy.exists()
    assert len(_lines(str(real / "local-queue.jsonl"))) == 1
    with pytest.raises(NotADirectoryError):
        emit.emit(str(tmp_path / "absent"), REAL_KIND, **_ARGS)


# --------------------------------------------------------------------------- #
# the CLI — the seams' only observable                                         #
# --------------------------------------------------------------------------- #
def test_cli_emits_and_prints_one_json_line(tmp_path, capsys):
    """RED if the JSON contract breaks. That single line is the seams' ONLY observable: both
    SKILL.md blocks end in ``|| true``, which swallows the exit code entirely.
    """
    code = _cli(tmp_path)
    out = capsys.readouterr().out
    assert code == 0 and len(out.strip().splitlines()) == 1
    row = json.loads(out)
    assert row["appended"] is True and row["dry_run"] is False
    assert row["event_id"] == _EID
    assert (row["msg"], row["kind"]) == ("estate-event", REAL_KIND)
    assert row["subject"] == "p-alpha-typed-inbox"
    assert _cli(tmp_path) == 0                                    # a dedup is exit 0, not a failure
    assert json.loads(capsys.readouterr().out)["appended"] is False


def test_cli_dry_run_writes_nothing(tmp_path, capsys):
    """RED if ``--dry-run`` writes. It is how a seam author sees exactly what WOULD be appended
    before anything is appended, so it must leave the lane directory byte-for-byte untouched.
    """
    code = _cli(tmp_path, extra=["--dry-run"])
    row = json.loads(capsys.readouterr().out)
    assert code == 0 and row["dry_run"] is True and row["appended"] is False
    assert row["event"]["event_id"] == row["event_id"]            # the FULL envelope is previewed
    assert os.listdir(tmp_path) == []


def test_cli_refusals_exit_2_and_write_nothing(tmp_path, capsys):
    """THE WORST FAILURE MODE is a refusal that exits 0 — both seams end in ``|| true``, so the
    exit code is the only thing that can distinguish a refusal from a durable append there.
    RED if any of the three refusal classes returns 0 or leaves a journal behind.
    """
    for kind, extra in (("loop.frozen", []), (TEST_KIND, []), (REAL_KIND, ["--test-kind"])):
        assert _cli(tmp_path, kind=kind, extra=extra) == 2
        capsys.readouterr()
        assert os.listdir(tmp_path) == []


def test_cli_absent_lane_dir_exits_3(tmp_path, capsys):
    """RED if the substrate refusal is downgraded to 0 (indistinguishable from a durable append)
    or conflated with 2 (a caller error the operator would look for in the wrong place).
    """
    ghost = tmp_path / "absent"
    assert _cli(ghost) == 3
    assert "not an existing directory" in capsys.readouterr().err
    assert not ghost.exists()


def test_cli_stdout_keys_are_a_scalar_whitelist(tmp_path, capsys):
    """RED if a future field leaks structure into a transcript or a log. ``--dry-run``'s ``event``
    is the ONE sanctioned exception (asserted separately) and can hold no foreign bytes because
    there is no ``--json`` extras seam.
    """
    _cli(tmp_path)
    row = json.loads(capsys.readouterr().out)
    assert set(row) == {"level", "msg", "event_id", "kind", "subject", "appended", "lane_dir",
                        "dry_run"}
    assert all(isinstance(v, (str, bool)) for v in row.values())


# --------------------------------------------------------------------------- #
# hygiene — what the module may import and may never name                      #
# --------------------------------------------------------------------------- #
def test_emit_module_imports_are_stdlib_plus_store_only():
    """RED the moment boto3 / yaml / requests / subprocess appears at module scope: a producer
    that reaches the network or shells out is no longer a bounded local append.
    """
    tree = ast.parse(_source())
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").split(".")[0])
    assert names == {"argparse", "hashlib", "json", "os", "re", "sys", "datetime", "store"}


def test_emit_module_never_names_the_real_lane_or_reads_the_environment():
    """RED if someone hardcodes a live-lane default, and RED if any code path reads the
    environment. The needle is spelled from PARTS so this test file itself does not carry the
    literal — the grep over ``tests/`` for it is pinned EMPTY, and a pin that violates its own rule
    is not a pin. The env arm is AST-based ON PURPOSE: the module docstring NAMES
    ``BANGA_LANE_DIR`` precisely to record that it is deliberately NOT honoured, so a substring
    check would score that honest prose as the violation it warns about. What is a violation is an
    ``os.environ`` / ``os.getenv`` read — the ambient-target design T21 refuses at runtime, here
    refused at the source level too.
    """
    source = _source()
    needle = "/".join(("artifacts", "banga", "lane"))
    assert needle not in source
    reads = [node for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
             and node.value.id == "os" and node.attr in ("environ", "getenv")]
    assert reads == []


def test_cli_a_failed_lane_write_exits_4_and_is_not_conflated_with_a_refusal(monkeypatch, tmp_path):
    """RED if the documented write-failure code is unreachable or collapses into another code.

    ``_EXIT_WRITE`` was the one documented exit with no polarity proof (post-eval finding M4-F9): a
    reordering that put ``except OSError`` before ``except NotADirectoryError`` would silently
    reclassify a MISSING LANE as a write failure, and nothing would notice. The distinction is
    operational, not cosmetic — under the seams' ``|| true`` the exit code is the only signal a
    procedure leaves behind, so 3 (you pointed at nothing) and 4 (the disk refused) must not merge.

    RED when: OSError stops mapping to 4 · the handler order flips (this test's sibling
    ``..._absent_lane_dir_exits_3`` then also goes RED, which is how the pair pins the ORDER, not
    just the codes) · a bare ``except Exception`` swallows the failure into a 0.
    """
    queue_path, _index_path = _paths(tmp_path)

    def _explode(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store, "append_local", _explode)
    assert _cli(tmp_path) == 4
    assert _lines(queue_path) == []            # a failed write leaves no partial lane behind
