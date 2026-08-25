"""Durable local queue for the banga local tier (E-8).

An append-only JSONL journal (`local-queue.jsonl`) + a status index (`local-queue-index.json`,
event_id -> {status, received_at, consumed_at?, note?}). Survives session death; dedups by event_id.

CRASH-SAFETY CONTRACT: the skill appends an event locally (fsync'd) and confirms it is durable
BEFORE it marks the server journal `consumed`. So an event is never lost in the gap — at worst
it is re-synced (append_local dedups by event_id and returns False for a re-seen id).

L-6 RETENTION (operator ruling R3, 2026-08-01): the lane journal is a ruled at-rest residual, so
(a) every lane file (journal, index, their .tmp siblings) is created/kept mode 0o600, and
(b) ``compact_lane`` prunes lines whose index status is terminal (consumed/handled) AND older than
the retention window — atomic tmp+rename+fsync, index GC'd, bounded per pass, and PENDING
(unconsumed) lines are NEVER touched.

stdlib only. YAML policy loading is an optional, lazily-imported helper.
"""
import json
import os
from datetime import UTC, datetime, timedelta
from decimal import Decimal

PENDING = "pending"

# Terminal local statuses (downstream is done). compact_lane prunes only these; everything else —
# above all PENDING — is protected. Statuses advance pending -> consumed -> handled.
_TERMINAL_STATUSES = frozenset({"consumed", "handled"})

_LANE_FILE_MODE = 0o600      # R3: lane files are private at rest (owner rw only)
RETENTION_DAYS = 14          # R3: compaction window for terminal lines
_DEFAULT_MAX_PRUNE = 1000    # bounded work per pass (D-35: measurable progress, no unbounded loop)


def _json_default(obj):
    """JSON encoder hook for boto3 DynamoDB-*resource* types.

    The resource API deserializes every Number to ``decimal.Decimal``, which ``json.dumps``
    cannot serialize (TypeError). Convert Decimal to ``int`` when integral (event ids /
    timestamps survive as ints) else ``float`` (true fractionals — e.g. geo lat/long). Any other
    unexpected type still raises, so a real bug is never silently swallowed.
    """
    if isinstance(obj, Decimal):
        # to_integral_value comparison, NOT ``obj % 1``: modulo raises decimal.InvalidOperation on
        # integers past 28 significant digits (e.g. a 30-digit telegram id read back from DDB as
        # Decimal). This is the ATTEST/consumer-census blast radius: the drain now carries such
        # payloads verbatim to the lane, so the lane serializer must survive them.
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _now_iso():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _open_secure(path, mode_flags):
    """Open ``path`` with the given os.O_* flags, forcing mode 0o600 (create + enforce existing).

    Creation mode 0o600 already excludes group/other bits (umask cannot loosen it); os.fchmod then
    tightens a pre-existing file too. chmod is best-effort — an exotic filesystem that rejects it
    must not break the durable write.
    """
    fd = os.open(path, mode_flags, _LANE_FILE_MODE)
    try:
        os.fchmod(fd, _LANE_FILE_MODE)
    except OSError:
        pass
    return fd


def load_index(index_path):
    """Return the event_id -> meta index, or {} if absent."""
    if not os.path.exists(index_path):
        return {}
    with open(index_path, encoding="utf-8") as fh:
        return json.load(fh)


def _write_index(index_path, index):
    """Atomically replace the index file (write temp 0o600 + fsync + os.replace)."""
    tmp = f"{index_path}.tmp"
    with os.fdopen(_open_secure(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w",
                   encoding="utf-8") as fh:
        json.dump(index, fh, ensure_ascii=False, indent=2, default=_json_default)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, index_path)  # target inherits the tmp's 0o600 mode


def append_local(event, queue_path, index_path):
    """Durably append one event, dedup by event_id. Returns True if newly persisted.

    Journal line is written and fsync'd FIRST (the durability point), then the index. A crash
    between the two only means the id is re-seen on next sync and re-appended-idempotently. Both
    lane files are mode 0o600 (R3).
    """
    eid = event.get("event_id")
    index = load_index(index_path)
    if eid in index:
        return False  # already local — dedup
    os.makedirs(os.path.dirname(queue_path) or ".", exist_ok=True)
    with os.fdopen(_open_secure(queue_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "a",
                   encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False, default=_json_default) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    index[eid] = {"status": PENDING, "received_at": event.get("received_at")}
    _write_index(index_path, index)
    return True


def set_local_status(index_path, event_id, status, note=None, at=None):
    """Advance an event's local status (pending -> consumed -> handled). Returns True on hit.

    Reaching a terminal status stamps ``consumed_at`` (the retention clock compaction reads), unless
    one is already recorded — the first terminal transition wins.
    """
    index = load_index(index_path)
    if event_id not in index:
        return False
    index[event_id]["status"] = status
    if status in _TERMINAL_STATUSES and "consumed_at" not in index[event_id]:
        index[event_id]["consumed_at"] = at or _now_iso()
    if note is not None:
        index[event_id]["note"] = note
    _write_index(index_path, index)
    return True


def load_pending(queue_path, index_path):
    """Return the deduped list of events whose local status is still pending, journal order."""
    index = load_index(index_path)
    pending_ids = {eid for eid, meta in index.items() if meta.get("status") == PENDING}
    if not pending_ids or not os.path.exists(queue_path):
        return []
    out = []
    seen = set()
    with open(queue_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            eid = event.get("event_id")
            if eid in pending_ids and eid not in seen:
                seen.add(eid)
                out.append(event)
    return out


def _parse_iso(ts):
    """Parse an ISO-8601 timestamp (``...Z``/offset) to an aware datetime, or None if unparsable."""
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _prune_reference_ts(event, meta):
    """The retention clock for a line: consumed_at, else the event's produced_at / received_at.

    Returns the first parseable timestamp (an aware datetime) or None. None means 'undateable' —
    compaction then KEEPS the line (never prune something we cannot age).
    """
    for candidate in (
        meta.get("consumed_at"),
        event.get("produced_at"),
        event.get("received_at"),
        meta.get("received_at"),
    ):
        parsed = _parse_iso(candidate)
        if parsed is not None:
            return parsed
    return None


def _classify_line(line, index, cutoff):
    """Return (event_id, prunable). Prunable iff the index entry is terminal AND its reference
    timestamp predates ``cutoff``. A PENDING/unknown status, an undateable line, or an unparseable
    line is NEVER prunable — the unconsumed-loss guard lives here."""
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None, False  # keep any line we cannot parse
    eid = event.get("event_id")
    meta = index.get(eid)
    if not meta or meta.get("status") not in _TERMINAL_STATUSES:
        return eid, False  # PENDING / unknown -> protected
    ref = _prune_reference_ts(event, meta)
    if ref is None:
        return eid, False
    return eid, ref < cutoff


def _atomic_rewrite_lane(queue_path, index_path, retained_lines, index):
    """Atomically replace the compacted journal, then the GC'd index (each: tmp 0o600+fsync+rename).

    Cross-file single-step atomicity is impossible on POSIX; the ORDER makes a crash safe. The
    journal is replaced first: a crash before the index replace leaves a few stale terminal entries
    in the index (inert — ``load_pending`` only returns PENDING). Those orphans are reclaimed on the
    next pass that prunes: ``compact_lane`` drops any terminal index entry with no surviving journal
    line in the SAME rewrite (see its GC rule). Crucially, only TERMINAL lines/entries are ever
    dropped, so no crash ordering can lose a PENDING (unconsumed) row. A leftover ``.tmp`` from a
    mid-write crash is harmless — the next write O_TRUNCs it and ``os.replace`` is atomic, so a
    reader only ever sees the old or new file.
    """
    q_tmp = f"{queue_path}.tmp"
    with os.fdopen(_open_secure(q_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w",
                   encoding="utf-8") as fh:
        if retained_lines:
            fh.write("\n".join(retained_lines) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(q_tmp, queue_path)
    _write_index(index_path, index)  # atomic tmp+fsync+rename, 0o600


def compact_lane(queue_path, index_path, *, now=None, retention_days=RETENTION_DAYS,
                 max_prune=_DEFAULT_MAX_PRUNE):
    """Prune terminal, past-retention lines from the lane journal + GC their index entries (R3).

    Bounded (D-35): at most ``max_prune`` lines are pruned per pass, so a huge backlog compacts
    incrementally and each pass makes measurable progress (``pruned`` > 0 until drained). PENDING
    lines are never touched (``_classify_line`` guard); retained lines are written back VERBATIM
    (original bytes, no re-serialization). Atomic + crash-safe (see ``_atomic_rewrite_lane``).

    Index GC rule (same atomic step): the rewritten index keeps an entry iff its journal line
    SURVIVED this pass OR its status is non-terminal. So it drops both the freshly-pruned eids AND
    any crash-orphaned terminal entry (an entry whose line a previous crashed pass already removed),
    while a PENDING entry is protected unconditionally. Returns ``{"scanned","pruned","retained"}``.
    """
    if not os.path.exists(queue_path):
        return {"scanned": 0, "pruned": 0, "retained": 0}
    index = load_index(index_path)
    cutoff = (now or datetime.now(UTC)) - timedelta(days=retention_days)
    retained_lines = []
    retained_eids = set()
    pruned_ids = []
    scanned = 0
    with open(queue_path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            scanned += 1
            eid, prunable = _classify_line(line, index, cutoff)
            if prunable and len(pruned_ids) < max_prune:
                pruned_ids.append(eid)
            else:
                retained_lines.append(line)  # verbatim
                if eid is not None:
                    retained_eids.add(eid)
    if not pruned_ids:
        return {"scanned": scanned, "pruned": 0, "retained": len(retained_lines)}
    # GC: keep entries whose line survived, else keep only non-terminal (PENDING) — dropping the
    # pruned eids and any crash-orphaned terminal entry in the one atomic rewrite.
    new_index = {
        eid: meta for eid, meta in index.items()
        if eid in retained_eids or meta.get("status") not in _TERMINAL_STATUSES
    }
    _atomic_rewrite_lane(queue_path, index_path, retained_lines, new_index)
    return {"scanned": scanned, "pruned": len(pruned_ids), "retained": len(retained_lines)}


def load_policy(policy_path):
    """Load the coalesce-policy.yaml -> the `policies` dict. PyYAML is an optional local dep."""
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - dev machines ship PyYAML
        raise RuntimeError("PyYAML required to load coalesce-policy.yaml on this machine") from exc
    with open(policy_path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data.get("policies", data)


# --------------------------------------------------------------------------- #
# M2 (typed-inbox screener): a full-journal READ path + public write seams.    #
# Strictly ADDITIVE — every statement above is untouched, so existing          #
# behaviour is byte-identical BY CONSTRUCTION (deletions == 0 in the diff).    #
# --------------------------------------------------------------------------- #

# Public names for the lane's write primitives. The screener/exemplar layer reuses these ONE
# copies instead of carrying its own; `_LANE_FILE_MODE`, `_open_secure`, `_json_default` and all
# three internal call sites (:81, :101, :209) are untouched. These are ALIASES, not new behaviour
# — pinned by identity (`is`), so a later rebinding of a private cannot leave a stale copy behind.
LANE_FILE_MODE = _LANE_FILE_MODE
open_secure = _open_secure
json_default = _json_default


def _parse_journal_line(line):
    """Parse one journal line (``bytes`` or ``str``) to a dict, or None for anything else.

    THREE causes, ONE return, so a caller's None count is the total of everything the journal
    could not yield as an object:
      1. bytes that are not valid UTF-8 (a torn write, a latin-1 producer);
      2. unparsable JSON (a truncated line);
      3. valid non-object JSON (``[1,2]``, ``"x"``, ``3``).
    The lane is an unauthenticated append surface, so all three are reachable, and none may reach
    a consumer that expects ``.get()``. Cause 1 is decoded EXPLICITLY and STRICTLY here rather
    than delegated to ``json.loads(bytes)``: that path sniffs the encoding (utf-16 off a leading
    NUL) instead of pinning utf-8, and a census must not contain a guessing step.
    """
    if isinstance(line, bytes):
        try:
            line = line.decode("utf-8")
        except UnicodeDecodeError:
            return None  # a bad BYTE is counted exactly like bad JSON — never raised
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    return event if isinstance(event, dict) else None


def iter_journal(queue_path):
    """Yield ``(line_no, event_or_None)`` for every non-blank journal line, in journal order.

    Read-only: opens the journal for reading and NOTHING else — no index read, no write, no
    makedirs. A GENERATOR (not a list) because the live journal is 59 MB / 3344 lines; a list of
    full events would be a 59 MB allocation for a projection the caller throws away.

    ``None`` means the line did not yield a JSON object. A whole-journal scan must survive one
    corrupt byte the way ``_classify_line`` does (:182-185) rather than raise like ``load_pending``
    (:142) — deliberate divergence: ``load_pending`` feeds a CONSUMER (a bad line is a real
    defect), this feeds a CENSUS (one bad byte must not void 3,343 good readings). Callers count
    the Nones; nothing is silently skipped. An absent file yields nothing.

    Opened in BINARY, decoded per line (M2-F1). A text-mode handle decodes a whole read-ahead
    BUFFER, so one invalid byte anywhere raised UnicodeDecodeError on the FIRST ``next()`` and
    voided the entire census — 0 lines counted, `unparsable` never incremented, flatly against
    the tolerate-and-count contract above. Binary framing also makes the line count agree with
    ``wc -l`` exactly: text mode's universal-newline translation would additionally split on a
    bare CR, inventing lines a JSONL appender never wrote.
    """
    if not os.path.exists(queue_path):
        return
    with open(queue_path, "rb") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            yield line_no, _parse_journal_line(line)
