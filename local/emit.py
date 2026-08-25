"""Process EMITTER — the PRODUCER seam for local process-transition events.

WHY THIS EXISTS: the lane's source set is not closed at external systems. Every long-running process
(a review loop, a planner, a milestone gate, a seal) registers ITSELF by appending ONE event to the local tier at
each meaningful transition (a ratified design ruling), so the next decision arrives as a card
instead of dying in prose. The instance's routing table seeds all six kinds DEFINED-ACTIVE
with ``observed_n: 0`` — that zero means "no producer yet". This module is that producer.

ONE WRITE PATH: every byte reaches the lane through ``store.append_local`` (store.py:89-108) —
journal fsync FIRST, then the index, both 0o600, dedup by ``event_id``. This module opens no lane
file itself, so the crash-safety and at-rest contracts are inherited rather than re-implemented.
It is a WRITER and nothing else: no ``set_local_status``, no ``compact_lane``, no consume, no
routing lookup, no exemplar capture, no lane creation.

NO ROUTING LOOKUP, DELIBERATELY. A producer that consulted ``routing.rule_for`` could refuse an
UNDEFINED kind — backwards: UNDEFINED is precisely what mints the screener card (routing.py:73-75).
The table is the CONSUMER's concern; a producer that gated on it would make that state unreachable.

THE VOCABULARY IS A LITERAL WHITELIST (``KINDS``, six members) — no regex, no prefix match, no
case folding, mirroring ``routing.rule_for``'s literal lookup (routing.py:68-83). A 7th real kind
is a deliberate, reviewed edit here that trips its pinning test. The ONLY escape hatch is the
TWO-SIDED synthetic gate: ``kind`` must match ``_TEST_KIND_RE`` AND must NOT be in ``KINDS``, so
the gate can neither be used casually (a ``test.`` kind without it is refused) nor as a whitelist
bypass (a real kind with it is refused). A gated event carries a durable ``"synthetic": true``
label so any later census can filter it forever; a real event carries NO ``synthetic`` key at all
— an absent key stays ABSENT (the screener.py:64-73 idiom), never a ``false``.

KEYS DELIBERATELY ABSENT, each an active decision:
  ``attest`` / ``attest_ver`` — REFUSED, permanently. ``attest`` is the server drain's MAC seam
      (src/ingest/attest.py:78); a locally minted MAC is FABRICATED provenance. Instance-side emitter scripts make the same refusal. The consequence is carried honestly rather than hidden: the class comes
      from ``kind``, so ``exemplars.record_for`` stamps ``unattested_class_identity: true``
      (exemplars.py:74) and no consumer may claim ATTESTED class identity for one of these.
  ``status`` — OMITTED, deliberately diverging from earlier instance emitters. The INDEX is the single authority for
      status (``store.set_local_status`` writes only the index, store.py:111-126). A ``status``
      frozen into an append-only journal line is a permanently stale copy of mutable state, and
      nothing reads it: instance gateways project the other keys and ``screener._status_of`` joins
      the index (screener.py:118-123).
  ``type`` — never written. ``resolve_identity`` reads ``kind`` first (routing.py:54-56); a
      ``type`` alongside a real ``kind`` is the one ambiguity that docstring calls out, and with no
      extras seam it is unreachable here.
  ``detected_at`` — for a transition emitter, "detected" IS "produced". A key with no distinct
      meaning is noise.
  ``payload`` / ``body`` / ``raw`` / arbitrary extras — there is NO ``--json`` seam (a deliberate contrast
      to instance-side scripts that accept arbitrary JSON), so third-party bytes cannot enter this envelope BY CONSTRUCTION.
      That is what makes a journal line minted here safe to quote verbatim in a committed artifact.

ONE CLOCK READ feeds both ``produced_at`` and ``received_at``: a locally produced event's
production and arrival are the SAME instant, and two ``_now_iso()`` calls could differ by a second
and invent transport latency the event never had. Both fields are needed downstream
(``screener._event_ts`` and instance gateways read ``received_at``;
``store._prune_reference_ts`` reads ``produced_at``), so they must agree.

``--lane-dir`` IS REQUIRED — no default, no ``BANGA_LANE_DIR`` fallback (a repo-scoped convenience some instance
scripts allow). ``screener._parse_args`` already refuses to
guess a lane (screener.py:306-307) and ``load_screener_config`` materialises no phantom paths
(screener.py:64-73); a WRITE path must be at least as strict as a read path. The failure asymmetry
decides it: a flag that silently resolved to the operator's production lane is unrecoverable (the
journal is append-only), while a refusal costs one retry — and ``append_local`` would otherwise
``os.makedirs`` a phantom lane at a typo'd path (store.py:100), breaking the ONE-lane invariant.
A ``--config`` seam (symmetry with ``screener``) was considered and rejected: the config seam
belongs to READ paths, and a write target should be named at the call site.

SIBLING COPY, ACKNOWLEDGED: the instance repo's own emitter script composes the same
``event_id`` recipe and the same ``payload_sha256`` recipe and calls the same ``append_local``.
The duplication is DELIBERATELY byte-identical so both local producers mint comparable ids and
digests; it is not shared by import because that script is live in the instance's runtime and
imports banga from its checkout. Cross-repo drift of the recipe is NOT mechanically detected (a
banga test may not import an instance-repo script) — stated, not hidden. ``_LANE_QUEUE`` /
``_LANE_INDEX`` are a THIRD copy of the filenames (drain.py:41-42, screener.py:38-39) and
``_now_iso`` a THIRD copy of the stamp recipe (store.py:51-52, exemplars.py:42-44) — the repo's
established pattern; importing ``screener`` would drag ``routing`` + ``exemplars`` into a writer.

Exit codes: 0 the event is DURABLE (newly appended OR already present) or a successful
``--dry-run`` · 2 usage / refusal · 3 missing substrate (``--lane-dir`` is not an existing
directory; never created) · 4 write failure (an OSError from the append path, reported not raised).
"Deduped" is 0, not a failure: a re-run of a procedure whose transition already emitted has NOT
failed, and a non-zero there would make every idempotent re-run look broken behind a seam's
``|| true``. A ``--dry-run`` previews the ENVELOPE, not the substrate — it deliberately does not
probe ``--lane-dir``, because it writes nothing there is nothing at risk to probe for.

stdlib + the flat ``store`` sibling only — no yaml, no boto3, no network, no subprocess.
Invocation: ``python3 local/emit.py --lane-dir DIR --kind KIND --dedup-key KEY --subject SUBJ
--process PROC --text TEXT [--test-kind] [--dry-run]`` — running the script directly puts
``local/`` on sys.path so the flat sibling resolves, matching this repo's Lambda-flat module
convention (drain.py:19-21).
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime

import store

SOURCE = "estate-process"      # constant; NEVER caller-settable (the routing table keys on it)
EMITTER = "banga.local.emit/v1"

# The CLOSED design-time vocabulary (a ratified design ruling). The instance's routing table seeds
# exactly these six as DEFINED-ACTIVE; a census can therefore separate process-events from
# drain-minted lines on ``emitter`` alone, without pattern-matching kinds.
KINDS = frozenset({"loop1.frozen", "loop2.registered", "milestone.passed",
                   "seal.landed", "extend.applied", "wave.completed"})

_LANE_QUEUE = "local-queue.jsonl"
_LANE_INDEX = "local-queue-index.json"

# ``\Z``, never ``$``: ``$`` also matches BEFORE a trailing newline, so a ``$``-anchored guard
# would accept ``"p/k\n"`` and put a raw newline INSIDE the identity. Stated precisely, because the
# obvious catastrophe is NOT the one that happens (MEASURED, post-eval finding M4-F6): the record
# stays ONE physical journal line — ``json.dumps`` escapes the newline to ``\\n``. The real damage
# is an INVISIBLE character in a key: the event_id stops being greppable by the string a human
# reads, two eyeball-identical classes become distinct, and the index grows a key nobody can type.
# The guard is right; the reason is this one.
_TEST_KIND_RE = re.compile(r"\Atest\.[a-z0-9][a-z0-9.\-]*\Z")

# dedup_key / subject / process. ``#`` is EXCLUDED because it is the event_id separator:
# ``("a#b", "k")`` and ``("a", "b#k")`` compose the SAME event_id, i.e. a silent identity collision
# between two different transitions. 200 chars is a bound, not a taste — these are keys, not
# payload; the analysis pass groups on them (``process``) and a card must name them (``subject``).
_KEY_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z")

_TEXT_MAX = 2000         # the board renders ``str(text)[:240]`` on ONE line (the instance board's render rule)

_EXIT_USAGE = 2
_EXIT_SUBSTRATE = 3
_EXIT_WRITE = 4


def _now_iso():
    """Same stamp format the lane uses for its own timestamps (store.py:51-52)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def lane_paths(lane_dir):
    """``(queue_path, index_path)`` under ``lane_dir``. Pure composition — creates nothing."""
    return os.path.join(lane_dir, _LANE_QUEUE), os.path.join(lane_dir, _LANE_INDEX)


def event_id_for(kind, dedup_key):
    """``<source>#<kind>#<dedup_key>`` — the instance emitter's recipe verbatim.

    DETERMINISTIC and timestamp-free, which IS the idempotence guarantee: re-emitting the same
    transition re-derives the same id and ``append_local`` returns False (store.py:96-99). The one
    defeat condition, named: a caller who puts a per-run value (a timestamp) in ``dedup_key`` grows
    the lane one line per run. Both SKILL.md seams pass literal identifiers and say so in prose.
    """
    return f"{SOURCE}#{kind}#{dedup_key}"


def _validate_kind(kind, synthetic):
    """Closed vocabulary, or the TWO-SIDED synthetic gate. Raises ValueError on refusal."""
    if not synthetic:
        if kind not in KINDS:
            raise ValueError(f"unknown kind {kind!r}: the closed vocabulary is {sorted(KINDS)} "
                             "(a synthetic test kind requires --test-kind)")
        return
    if kind in KINDS:
        raise ValueError(f"--test-kind refuses the real kind {kind!r}: the synthetic gate is not a "
                         "whitelist bypass")
    if not isinstance(kind, str) or not _TEST_KIND_RE.match(kind):
        raise ValueError(f"synthetic kind {kind!r} must match {_TEST_KIND_RE.pattern}")


def _validate_key(name, value):
    """``dedup_key`` / ``subject`` / ``process`` charset + length guard. Raises ValueError."""
    if not isinstance(value, str) or not _KEY_RE.match(value):
        raise ValueError(f"{name}={value!r} must match {_KEY_RE.pattern} — '#' is the event_id "
                         "separator and would collide two distinct transitions")


def _validate_text(text):
    """Non-empty, bounded, single-line. Raises ValueError.

    Control characters are refused as a CLASS (not just ``\\n``): a lane line is one line and a
    board row is one line, and an ESC or a NUL in a text field corrupts every transcript that
    later quotes it.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text must be a non-empty string")
    if len(text) > _TEXT_MAX:
        raise ValueError(f"text is {len(text)} chars; the bound is {_TEXT_MAX}")
    bad = sorted({c for c in text if ord(c) < 0x20 or ord(c) == 0x7F})
    if bad:
        raise ValueError(f"text carries control character(s) {[hex(ord(c)) for c in bad]}; a lane "
                         "line and a board row are ONE line each")


def build_event(kind, *, dedup_key, subject, process, text, synthetic=False, now=None):
    """The full envelope, validated. PURE — no I/O; no clock read at all when ``now`` is given.

    ``now`` is injectable exactly as ``store.compact_lane(..., now=None)`` (store.py:219), so a
    test pins the stamp without freezing the clock globally. Raises ValueError on any refusal.
    """
    _validate_kind(kind, synthetic)
    _validate_key("dedup_key", dedup_key)
    _validate_key("subject", subject)
    _validate_key("process", process)
    _validate_text(text)
    stamp = now or _now_iso()
    event = {
        "event_id": event_id_for(kind, dedup_key),
        "source": SOURCE,
        "kind": kind,
        "dedup_key": dedup_key,
        "subject": subject,
        "process": process,
        "text": text,
        "emitter": EMITTER,
        "produced_at": stamp,
        "received_at": stamp,
    }
    if synthetic:
        event["synthetic"] = True
    # The instance emitter's recipe, byte-identical: the digest is taken over the envelope
    # WITHOUT this key (it cannot contain itself) and ``sort_keys=True`` makes it insertion-order
    # independent. ``exemplars.record_for`` COPIES it verbatim (exemplars.py:79), so a second
    # recipe would make "local-origin integrity digest" ambiguous across the two local producers.
    event["payload_sha256"] = hashlib.sha256(
        json.dumps(event, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    return event


def emit(lane_dir, kind, *, dedup_key, subject, process, text, synthetic=False, now=None):
    """Append ONE process-event. Returns ``(appended, event)``; False == already durable.

    Argument refusals are diagnosed BEFORE the substrate probe: a typo'd kind is the caller's own
    error and must report as such (exit 2) whether or not the lane path is also wrong. Raises
    NotADirectoryError for an absent lane dir and NEVER creates one — ``append_local``'s
    ``os.makedirs`` (store.py:100) would otherwise mint a phantom lane at a typo'd path.
    """
    event = build_event(kind, dedup_key=dedup_key, subject=subject, process=process, text=text,
                        synthetic=synthetic, now=now)
    if not os.path.isdir(lane_dir):
        raise NotADirectoryError(f"--lane-dir is not an existing directory: {lane_dir!r} "
                                 "(a lane is never created by an emit)")
    queue_path, index_path = lane_paths(lane_dir)
    return store.append_local(event, queue_path, index_path), event


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="emit.py",
        description="Append ONE estate-process transition event to a banga local lane. One verb, "
                    "one job: it never consumes, compacts, routes, or creates a lane.")
    parser.add_argument("--lane-dir", required=True,
                        help="lane directory; REQUIRED, never defaulted, no env fallback")
    parser.add_argument("--kind", required=True, help=f"one of {sorted(KINDS)}")
    parser.add_argument("--dedup-key", required=True,
                        help="the transition's identity; NEVER a timestamp (it defeats the dedup)")
    parser.add_argument("--subject", required=True, help="the object of the transition")
    parser.add_argument("--process", required=True, help="the emitting procedure (alpha, ops, ...)")
    parser.add_argument("--text", required=True, help="one line, <= 2000 chars")
    parser.add_argument("--test-kind", action="store_true",
                        help="synthetic gate: a `test.` kind that is NOT in the vocabulary")
    parser.add_argument("--dry-run", action="store_true",
                        help="build + print the FULL envelope, write NOTHING")
    return parser.parse_args(argv)


def _refuse(code, exc):
    """Report a refusal on stderr and RETURN its code (house style shared with the instance scripts)."""
    print(f"ERROR: {exc}", file=sys.stderr)
    return code


def _stdout_line(args, event, appended):
    """The ONE JSON line a seam observes (``screener.main``'s print idiom, screener.py:341-343).

    A SCALAR whitelist, so nothing structured can leak into a transcript or a log. The single
    exception is ``--dry-run``, which prints the whole envelope under ``event`` — safe precisely
    because there is no extras seam, so every byte of it is this module's own composition.
    """
    line = {"level": "info", "msg": "estate-event", "event_id": event["event_id"],
            "kind": event["kind"], "subject": event["subject"], "appended": appended,
            "lane_dir": args.lane_dir, "dry_run": bool(args.dry_run)}
    if args.dry_run:
        line["event"] = event
    return line


def main(argv=None):
    """CLI entry: ONE build (+ ONE append unless --dry-run); print one JSON line; return a code."""
    args = _parse_args(argv)
    kwargs = {"dedup_key": args.dedup_key, "subject": args.subject, "process": args.process,
              "text": args.text, "synthetic": args.test_kind}
    try:
        if args.dry_run:
            appended, event = False, build_event(args.kind, **kwargs)
        else:
            appended, event = emit(args.lane_dir, args.kind, **kwargs)
    except ValueError as exc:
        return _refuse(_EXIT_USAGE, exc)
    except NotADirectoryError as exc:      # BEFORE OSError — it is a subclass of it
        return _refuse(_EXIT_SUBSTRATE, exc)
    except OSError as exc:
        return _refuse(_EXIT_WRITE, exc)
    print(json.dumps(_stdout_line(args, event, appended)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
