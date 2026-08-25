"""Typed-inbox screener — a PEEK-ONLY census of the WHOLE lane journal (M2).

Partitions every journal line into ``(source, class)`` items, joins the status index, routes each
class through routing.yaml, and captures ONE first-arrival exemplar per class. It answers the
question "which classes have no routing rule yet?": every UNDEFINED class is one screener card.

WHY NOT ``store.load_pending``: it short-circuits to ``[]`` when no index entry is PENDING
(store.py:132-134), and the live lane measured ``{consumed: 3344}`` / ZERO pending on 2026-08-20.
A census built on that path reports NOTHING while looking like it ran. Reading the full journal is
the entire point, so this module uses ``store.iter_journal`` and joins ONE ``store.load_index``.

READ-ONLY, MECHANICALLY: exactly two ``store`` functions are called — ``iter_journal`` and
``load_index`` — and never a writer (``append_local`` / ``set_local_status`` / ``_write_index`` /
``compact_lane``); the pin poisons all four and the pass still completes. ``drain`` is NOT
imported: it constructs the AWS SDK at import scope (drain.py:35), which has no business in a
read-only census, so the config seam below is a deliberate 6-line re-statement of drain.py:60-67
rather than an import.

COMMIT SAFETY (P0): a census item embeds a raw payload sample, and the census markdown is
committed to the instance repo and auto-pushed. Anything rendered into an artifact therefore goes
through ``census_row`` — a whitelist projection of scalars — so payload bytes cannot reach a
committed file BY CONSTRUCTION rather than by a grep afterwards.

stdlib only; PyYAML lazily imported in the config seam. Invocation:
``python local/screener.py --lane-dir <dir> [--routing <routing.yaml>] [--exemplars-dir <dir>]``
— running the script directly puts ``local/`` on sys.path so the flat sibling modules resolve,
matching this repo's Lambda-flat module convention (drain.py:19-21).
"""
import argparse
import hashlib
import json
import os

import exemplars
import routing
import store

_LANE_QUEUE = "local-queue.jsonl"
_LANE_INDEX = "local-queue-index.json"

# A journal line whose event_id has no index entry. A legitimate mismatch, not an error: store.py
# documents both directions (:188-189 line-without-entry, :255-261 entry-without-line).
_UNINDEXED = "unindexed"

_CAPTURED = "captured"
_ALREADY_CAPTURED = "already-captured"
_SKIPPED_NO_DIR = "skipped-no-dir"

# THE COMMIT-SAFETY WHITELIST (the commit-safety rule). `sample`, `payload`, `text` and `event` are absent by
# construction; `statuses_summary`, `exemplar_file`, `exemplar_sha256` and `exemplar_bytes` are
# computed below. Every value is a scalar.
_ROW_KEYS = ("source", "kind", "kind_field", "lifecycle", "count", "first_seen", "last_seen",
             "card_type", "band", "notify", "provenance", "exemplar_status")

# Copied onto a DEFINED item from its routing rule.
_RULE_FIELDS = ("card_type", "band", "notify", "runbook", "provenance")


def _resolve(base_dir, path):
    """Resolve a config path against the config file's dir (absolute paths pass through)."""
    return path if os.path.isabs(path) else os.path.normpath(os.path.join(base_dir, path))


def load_screener_config(config_path):
    """Load the SAME instance-config.yaml the drain reads, resolving only the screener's keys.

    Same lazy-PyYAML idiom (store.py:266-271), same ``_resolve`` semantics (drain.py:60-67), same
    absence tolerance (drain.py:106-111): an absent key stays ABSENT — no default path is
    materialised out of thin air, so a missing ``exemplars_dir`` means capture is SKIPPED rather
    than an implicit makedirs into an unnamed location. ``drain.load_instance_config`` is
    deliberately not reused (it would drag boto3 into a read-only census) and is left at a ZERO
    diff, which is the strongest form of this milestone's additivity constraint.
    """
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - dev machines ship PyYAML
        raise RuntimeError("PyYAML required to load the banga instance-config") from exc
    with open(config_path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    base = os.path.dirname(os.path.abspath(config_path))
    cfg = dict(raw)
    cfg["lane_dir"] = _resolve(base, raw.get("lane_dir", "."))
    for key in ("routing_path", "exemplars_dir"):
        if raw.get(key):
            cfg[key] = _resolve(base, raw[key])
    return cfg


def lane_paths(lane_dir):
    """The two lane file paths under a lane dir (same names the drain uses, drain.py:41-42)."""
    return os.path.join(lane_dir, _LANE_QUEUE), os.path.join(lane_dir, _LANE_INDEX)


def _hashable(value):
    """Coerce an unhashable class-identity value to a stable string.

    The lane is an unauthenticated append surface (attest.py:3-6), so a ``source``/``kind`` that is
    a JSON list or object is reachable in principle (never observed: all 3,344 live lines carry a
    string source). One such line must not abort a whole-journal scan on an unhashable dict key —
    it becomes its own VISIBLE UNDEFINED class instead.
    """
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


def _event_ts(event):
    """The class clock: ``received_at``, else ``produced_at``, else None (the candidate order
    ``_prune_reference_ts`` uses, store.py:166-171, minus its index-side fields)."""
    for candidate in (event.get("received_at"), event.get("produced_at")):
        if candidate:
            return candidate
    return None


def _status_of(index, event):
    """The joined local status for a journal line, or ``unindexed`` when the index has no entry."""
    meta = index.get(event.get("event_id"))
    if not isinstance(meta, dict):
        return _UNINDEXED
    return meta.get("status") or _UNINDEXED


def _new_item(source, kind, kind_field, event, line_no):
    """A fresh class item, seeded from its FIRST arrival (journal order == arrival order on an
    append-only lane). ``sample`` is the whole first-arrival event VERBATIM (by contract: an embedded
    sample payload copy); ``_finalize_item`` drops it again from a DEFINED row."""
    first_ts = _event_ts(event)
    return {"source": source, "kind": kind, "kind_field": kind_field,
            "lifecycle": routing.UNDEFINED, "count": 0,
            "first_seen": first_ts, "last_seen": first_ts,
            "first_event_id": event.get("event_id"), "first_journal_line_no": line_no,
            "statuses": {}, "sample": event}


def _accumulate(classes, event, line_no, index):
    """Fold ONE parsed journal line into its ``(source, class)`` item; return its ``kind_field``.

    Coalescing is per CLASS, never per event (by contract) — and the key is ``resolve_kind``, NOT the raw
    ``event["kind"]`` that ``coalesce._partition`` uses (coalesce.py:77-87). That key is right for
    policy resolution and wrong here: it would collapse 2,311 github events into ``(github, None)``.
    """
    kind, kind_field = routing.resolve_identity(event)
    key = (_hashable(event.get("source")), _hashable(kind))
    item = classes.get(key)
    if item is None:
        item = _new_item(key[0], key[1], kind_field, event, line_no)
        classes[key] = item
    item["count"] += 1
    last_ts = _event_ts(event)
    if last_ts is not None:
        item["last_seen"] = last_ts
    status = _status_of(index, event)
    item["statuses"][status] = item["statuses"].get(status, 0) + 1
    return kind_field


def _apply_rule_fields(item, rule):
    """Copy the routing decision onto a DEFINED item. A non-mapping rule contributes nothing but
    still counts as DEFINED — judging a row's SHAPE is the table validator's job, not this one's."""
    if not isinstance(rule, dict):
        return
    for key in _RULE_FIELDS:
        item[key] = rule.get(key)
    item["rule_ref"] = f"{item['source']}.{item['kind']}"


def _capture_exemplar(item, exemplars_dir):
    """Capture this class's exemplar and record the outcome ON the item; return an error record or
    None.

    Errors are CARRIED, never swallowed and never fatal: one bad payload must not void a
    3,344-line census, and an error that is counted and rendered is fail-VISIBLE where a bare
    ``except: pass`` is not. Only the two failure modes ``capture`` documents are caught — OSError
    (write / link / fsync, incl. an ``os.link`` this filesystem cannot do) and ValueError
    (containment). A TypeError from a caller-contract violation stays loud.
    """
    if not exemplars_dir:
        item["exemplar_status"] = _SKIPPED_NO_DIR
        return None
    try:
        path = exemplars.capture(exemplars_dir, item["sample"], kind=item["kind"],
                                 kind_field=item["kind_field"],
                                 journal_line_no=item["first_journal_line_no"])
    except (OSError, ValueError) as exc:
        item["exemplar_status"] = f"error:{type(exc).__name__}"
        return {"source": item["source"], "kind": item["kind"], "stage": "exemplar",
                "error": f"{type(exc).__name__}: {exc}"}
    item["exemplar_status"] = _CAPTURED if path else _ALREADY_CAPTURED
    item["exemplar_path"] = path or os.path.join(
        exemplars_dir, exemplars.slug_for(item["source"], item["kind"]))
    return None


def _finalize_item(item, routes, exemplars_dir):
    """Route one class, capture its exemplar, and strip the payload from a DEFINED row.

    An unrecognised ``lifecycle`` literal PROPAGATES its ValueError (routing.lifecycle_state): a
    malformed routing table is a fail-loud config defect, unlike a per-item exemplar error.
    """
    rule = routing.rule_for(routes, item["source"], item["kind"])
    item["lifecycle"] = routing.lifecycle_state(rule)
    _apply_rule_fields(item, rule)
    error = _capture_exemplar(item, exemplars_dir)
    if item["lifecycle"] != routing.UNDEFINED:
        item.pop("sample", None)  # payload minimisation: the exemplar store already holds one
    return error


def _empty_result(index_entries):
    return {"lines": 0, "unparsable": 0, "index_entries": index_entries,
            "by_field": {"kind": 0, "type": 0, "none": 0},
            "classes": {}, "errors": [], "defined": 0, "undefined": 0}


def census(queue_path, index_path, *, routes=None, exemplars_dir=None):
    """ONE read-only pass over the whole journal -> the class census.

    ``result["classes"]`` maps ``(source, class)`` -> item in first-arrival order;
    ``by_field`` counts EVENTS by which field supplied their identity, so a reader can check the
    reconciliation identity ``kind + type + none + unparsable == lines`` by hand.
    """
    routes = routes or {}
    index = store.load_index(index_path)
    result = _empty_result(len(index))
    classes = result["classes"]
    for line_no, event in store.iter_journal(queue_path):
        result["lines"] += 1
        if event is None:
            result["unparsable"] += 1
            continue
        result["by_field"][_accumulate(classes, event, line_no, index) or "none"] += 1
    for item in classes.values():
        error = _finalize_item(item, routes, exemplars_dir)
        if error is not None:
            result["errors"].append(error)
    result["undefined"] = sum(1 for i in classes.values() if i["lifecycle"] == routing.UNDEFINED)
    result["defined"] = len(classes) - result["undefined"]
    return result


def _statuses_summary(statuses):
    """The per-class status join as ONE scalar, e.g. ``consumed=3,unindexed=1``."""
    if not statuses:
        return ""
    return ",".join(f"{name}={statuses[name]}" for name in sorted(statuses))


def _file_digest(path):
    """``(sha256, bytes)`` of a written exemplar, or ``(None, None)`` when there is no file.

    This is what lets the census PROVE an exemplar exists without quoting a byte of it.
    """
    if not path or not os.path.exists(path):
        return None, None
    with open(path, "rb") as fh:
        data = fh.read()
    return hashlib.sha256(data).hexdigest(), len(data)


def census_row(item):
    """Project ONE class item onto the committed-artifact whitelist (the commit-safety rule).

    THE COMMIT-SAFETY SEAM. An item embeds a raw payload; a census markdown is committed and
    auto-pushed. Renderers take rows from HERE, so ``sample`` / ``payload`` / ``text`` / ``event``
    cannot reach a committed file by construction. Every value is a scalar.
    """
    path = item.get("exemplar_path")
    row = {key: item.get(key) for key in _ROW_KEYS}
    row["statuses_summary"] = _statuses_summary(item.get("statuses"))
    row["exemplar_file"] = os.path.basename(path) if path else None
    row["exemplar_sha256"], row["exemplar_bytes"] = _file_digest(path)
    return row


def rows(result):
    """Every class as a payload-free ``census_row``, in first-arrival order."""
    return [census_row(item) for item in result["classes"].values()]


def summarize(result):
    """The scalar-only summary (no payload bytes) a CLI prints and a report may quote."""
    captured = sum(1 for i in result["classes"].values()
                   if i.get("exemplar_status") == _CAPTURED)
    return {"lines": result["lines"], "unparsable": result["unparsable"],
            "index_entries": result["index_entries"], "by_field": dict(result["by_field"]),
            "classes": len(result["classes"]), "defined": result["defined"],
            "undefined": result["undefined"], "exemplars_captured": captured,
            "errors": len(result["errors"])}


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="screener.py",
        description="Read-only census of a banga lane journal: classes, routing lifecycle, "
                    "and one first-arrival exemplar per class. Writes NOTHING to the lane.")
    parser.add_argument("--config",
                        help="instance-config.yaml (lane_dir/routing_path/exemplars_dir)")
    parser.add_argument("--lane-dir", help="lane directory (overrides the config's lane_dir)")
    parser.add_argument("--routing", help="routing.yaml; absent => every class reads UNDEFINED")
    parser.add_argument("--exemplars-dir", help="exemplar store; absent => capture is skipped")
    parser.add_argument("--json", help="write the payload-free census rows + summary to this path")
    args = parser.parse_args(argv)
    if not args.config and not args.lane_dir:
        parser.error("one of --config or --lane-dir is required")
    return args


def _cli_config(args):
    """Config from an optional instance-config, with the explicit flags winning."""
    cfg = load_screener_config(args.config) if args.config else {}
    for key, value in (("lane_dir", args.lane_dir), ("routing_path", args.routing),
                       ("exemplars_dir", args.exemplars_dir)):
        if value:
            cfg[key] = value
    return cfg


def _write_json(path, result, summary):
    """Write the census artifact: summary + payload-free rows + errors. NEVER the items."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "rows": rows(result), "errors": result["errors"]},
                  fh, ensure_ascii=False, indent=2, default=store.json_default)


def main(argv=None):
    """CLI entry: ONE read-only census pass; print a JSON summary; exit. Writes no lane file."""
    args = _parse_args(argv)
    cfg = _cli_config(args)
    queue_path, index_path = lane_paths(cfg["lane_dir"])
    result = census(queue_path, index_path,
                    routes=routing.load_routing(cfg.get("routing_path")),
                    exemplars_dir=cfg.get("exemplars_dir"))
    summary = summarize(result)
    if args.json:
        _write_json(args.json, result, summary)
    print(json.dumps({"level": "info", "msg": "screener-census",
                      "lane_dir": cfg["lane_dir"], "routing": cfg.get("routing_path"),
                      "exemplars_dir": cfg.get("exemplars_dir"), **summary}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
