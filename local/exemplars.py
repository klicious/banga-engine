"""Exemplar store — ONE first-arrival sample lane event per (source, kind), mode 0600 (M2).

WHY: a routing table is only auditable if you can see what an event of each class actually looks
like. The screener captures one sample per CLASS (never per event) so the census can prove a class
exists without quoting a byte of it into a committed artifact.

WHERE: a sibling directory of the lane (``<lane_dir>/exemplars/``), mode 0700, files 0600 via the
lane's own write primitives (``store.open_secure`` / ``store.LANE_FILE_MODE``) — one copy of that
idiom, referenced by name. Structurally OUTSIDE the retention domain: ``compact_lane``'s entire
write set is the four paths derived from its two arguments (store.py:208, 215 and :80, 86 via
:216), and ``store.py`` contains no directory enumeration at all, so compaction cannot reach here.

FIRST-ARRIVAL-WINS IS ATOMIC — ``os.link``, never ``os.replace``. The record is written to a
same-directory tmp and fsync'd FIRST, then linked into place: ``FileExistsError`` means the class
was already captured, and a crash can never expose a truncated file under the final name because
the final name only ever appears as a link to a fully-fsynced tmp. That tmp is PRIVATE to its
writer (``_tmp_name``: pid + random), so the guarantee survives CONCURRENCY as well as a crash —
a shared ``<final>.tmp`` under ``O_TRUNC`` let one capturer publish another's bytes. ``os.replace``
(store.py:86, 215) is LAST-wins and would silently overwrite the first arrival.

stdlib only.
"""
import hashlib
import json
import os
import string
from datetime import UTC, datetime

import store

# Everything outside this set collapses to `_` in the human-readable label. Dots included: the
# label is lossy BY DESIGN (injectivity is the digest's job), and the collapse is also what makes
# the name traversal-proof — a slug can never contain a path separator.
_SAFE_LABEL_CHARS = frozenset(string.ascii_letters + string.digits + "_-")
_LABEL_MAX = 64
_DIGEST_LEN = 12
_UNIT_SEP = "\x1f"          # ASCII unit separator: cannot occur inside a source/kind literal
_DIR_MODE = 0o700
_TMP_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_TRUNC


def _now_iso():
    """Same stamp format the lane uses for its own timestamps (store.py:51-52)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug_for(source, kind):
    """``<safe-label>-<sha256(source \\x1f kind)[:12]>.json`` — injective on the exact pair.

    ``kind is None`` hashes an EMPTY suffix after the unit separator, never the string ``"None"``:
    ``(s, None)`` hashes ``"s\\x1f"`` and ``(s, "None")`` hashes ``"s\\x1fNone"``, so the
    class-with-no-identity can never alias a real class literally named ``None``.
    """
    raw = f"{source}{_UNIT_SEP}{kind}" if kind is not None else f"{source}{_UNIT_SEP}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:_DIGEST_LEN]
    readable = f"{source}__{kind}" if kind is not None else f"{source}__"
    label = "".join(c if c in _SAFE_LABEL_CHARS else "_" for c in readable)[:_LABEL_MAX]
    return f"{label}-{digest}.json"


def record_for(event, *, kind, kind_field, journal_line_no=None, captured_at=None):
    """The exemplar JSON object. PURE — no I/O.

    ``payload_sha256`` is COPIED from the event, never recomputed: recomputing would mint a
    different value under an existing name. ``unattested_class_identity`` is True exactly when the
    class came from ``kind``, which is minted POST-attest (journal/app.py:331-335) and so is NOT
    covered by the ATTEST MAC (attest.py:78) — the caveat travels WITH the data instead of living
    only in a report that can be read separately from it.
    """
    return {
        "source": event.get("source"),
        "kind": kind,
        "kind_field": kind_field,
        "unattested_class_identity": kind_field == "kind",
        "event_id": event.get("event_id"),
        "received_at": event.get("received_at"),
        "produced_at": event.get("produced_at"),
        "dedup_key": event.get("dedup_key"),
        "payload_sha256": event.get("payload_sha256"),
        "attest_present": bool(event.get("attest")),
        "captured_at": captured_at or _now_iso(),
        "captured_from": "lane-journal",
        "journal_line_no": journal_line_no,
        "event": event,
    }


def capture(exemplars_dir, event, *, kind, kind_field=None, journal_line_no=None):
    """Persist ONE exemplar for this class, first-arrival-wins.

    Returns the final path on capture, ``None`` when the class is already captured. ``kind`` is a
    REQUIRED keyword (possibly None): a caller that forgets it gets a TypeError rather than a
    silent ``(source, None)`` alias written over a real class.

    Raises ValueError on a containment violation and lets OSError PROPAGATE — the caller decides
    how to report it (``screener.census`` records ``error:<Type>`` on the item and carries on).
    ``os.link`` deliberately has NO fallback branch: if it is unsupported on some filesystem, that
    must be MEASURED as an OSError, not routed around by a weaker write with different crash
    semantics.
    """
    final = os.path.join(exemplars_dir, slug_for(event.get("source"), kind))
    _assert_contained(exemplars_dir, final)
    _ensure_dir(exemplars_dir)
    record = record_for(event, kind=kind, kind_field=kind_field, journal_line_no=journal_line_no)
    return _write_first_wins(final, record)


def _assert_contained(exemplars_dir, final):
    """Prove the target sits INSIDE its directory BEFORE a byte moves (D-35 O-2: check containment,
    not size). Asserted rather than argued: the slug substitution already makes a separator
    impossible, and this is the check that keeps that true if the slug ever changes."""
    if os.path.dirname(os.path.realpath(final)) != os.path.realpath(exemplars_dir):
        raise ValueError(f"exemplar path escapes its directory: {final}")


def _ensure_dir(exemplars_dir):
    """Create the store 0700. ``mode=`` is umask-subject on creation and ignored entirely when the
    directory already exists, so chmod follows — best-effort, mirroring ``_open_secure``'s
    ``os.fchmod`` posture (store.py:63-66): an exotic filesystem that rejects chmod must not break
    the durable write."""
    os.makedirs(exemplars_dir, mode=_DIR_MODE, exist_ok=True)
    try:
        os.chmod(exemplars_dir, _DIR_MODE)
    except OSError:
        pass


def _write_record(tmp, record):
    """Write the record to ``tmp`` at 0600 and fsync it — the durability point before the link."""
    with os.fdopen(store.open_secure(tmp, _TMP_FLAGS), "w", encoding="utf-8") as fh:
        json.dump(record, fh, ensure_ascii=False, indent=2, default=store.json_default)
        fh.flush()
        os.fsync(fh.fileno())


def _link_first_wins(tmp, final):
    """``os.link`` the fsync'd tmp into place. ``FileExistsError`` is not a failure — it IS the
    first-arrival-wins signal, so the existing exemplar is never overwritten. Every other OSError
    propagates (D15)."""
    try:
        os.link(tmp, final)
    except FileExistsError:
        return None
    return final


def _tmp_name(final):
    """``<final>.<pid>.<8 hex>.tmp`` — a tmp name PRIVATE to this writer.

    A single shared ``<final>.tmp`` was not merely cosmetic: ``_TMP_FLAGS`` carries ``O_TRUNC``,
    so two writers capturing the SAME class truncate each other's tmp, and the first to reach
    ``os.link`` publishes the OTHER writer's bytes under its own capture. The blast radius is
    bounded (``os.link`` still keeps first-arrival-wins on the FINAL name, and both records are
    valid records of the same class) but WHICH sample lands becomes a race, which is exactly the
    property the module docstring claims is atomic. Unreachable at M2 — the screener is a manual
    single-process CLI — and reachable at M4, when drain-time capture can race a hand-run census:
    the name is made private BEFORE the concurrency arrives, not after.

    pid alone is insufficient (a recycled pid, two threads in one process, or a container sharing
    the store), hence the random suffix. ``finally: unlink`` in ``_write_first_wins`` still removes
    it, and ``exemplars/*`` in .gitignore covers any tmp shape.
    """
    return f"{final}.{os.getpid()}.{os.urandom(4).hex()}.tmp"


def _write_first_wins(final, record):
    """tmp (0600, fsync'd) -> link -> unlink the tmp. The ``finally`` keeps the steady state at
    exactly one file per class; a leftover tmp from a crash is harmless anyway (nothing else can
    name it), and the existence guard means a cleanup failure can never MASK the real error."""
    tmp = _tmp_name(final)
    try:
        _write_record(tmp, record)
        return _link_first_wins(tmp, final)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
