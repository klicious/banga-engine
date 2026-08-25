"""Local drain — one bounded pass of the DynamoDB journal into a local lane (INERT).

Reads status=``pending`` items from a banga journal table (the server tier), durably appends
each into a local lane via ``store.append_local`` (fsync-first), and only THEN advances the
journal row to ``consumed`` — the E-8 crash-safety contract (server ``consumed`` == "handed
durably to the local tier"; an event is at worst re-synced, never lost). After draining it runs
the pure ``coalesce`` pass over the now-pending local events and returns a summary view.

Config-driven: everything (table name, lane dir, coalesce policy) comes from an instance-config
file whose path is passed in; ``lane_dir`` / ``coalesce_policy_path`` resolve relative to that
file. An instance's config lives in that instance's own repo
(e.g. ``artifacts/banga/<instance>/instance-config.yaml``); banga carries only the engine.

INERT by design (P1): there is NO launchd plist, NO scheduler and
NO auto-run here. ``main`` executes exactly ONE bounded pass (a single journal page, capped by
``max_items``) and exits — it never loops until empty (D-35: a bounded step, not an unbounded
drain). Arming a cadence is a later operator gesture, out of scope for this module.

Invocation (when armed, operator): ``python local/drain.py <instance-config.yaml>`` — running the
script directly puts ``local/`` on sys.path so the flat sibling modules (``store`` / ``coalesce``)
resolve, matching this repo's Lambda-flat module convention.

D-19: the journal row is RETAINED — the drain only UPDATEs ``status`` (soft advance with a key
condition); it never DELETE/DROP/TRUNCATEs. D8: writes only into the configured instance
``lane_dir``; one instance's lane is never pooled with another instance's lane.

AWS is touched ONLY by the two default boundary callables; both are injectable so the whole
orchestration is unit-tested with fakes and never constructs a boto3 client in tests.
"""

import json
import os
import sys

import boto3
import coalesce
import store
from boto3.dynamodb.conditions import Key

_DEFAULT_MAX_ITEMS = 500
_LANE_QUEUE = "local-queue.jsonl"
_LANE_INDEX = "local-queue-index.json"
_CONSUMED = "consumed"


def _resolve(base_dir, path):
    """Resolve a config path against the config file's dir (absolute paths pass through)."""
    return path if os.path.isabs(path) else os.path.normpath(os.path.join(base_dir, path))


def load_instance_config(config_path):
    """Load the instance-config YAML; resolve lane_dir / coalesce_policy_path against its dir.

    PyYAML is the same optional local dep ``store.load_policy`` uses (present on dev machines).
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
    if raw.get("coalesce_policy_path"):
        cfg["coalesce_policy_path"] = _resolve(base, raw["coalesce_policy_path"])
    return cfg


def _lane_paths(config):
    lane_dir = config["lane_dir"]
    return os.path.join(lane_dir, _LANE_QUEUE), os.path.join(lane_dir, _LANE_INDEX)


def _table(config):
    """boto3 DynamoDB Table handle for the configured journal (region optional)."""
    kwargs = {"region_name": config["region"]} if config.get("region") else {}
    return boto3.resource("dynamodb", **kwargs).Table(config["journal_table_name"])


def _default_fetch_pending(config):
    """Query one bounded page of status=pending journal items via the gsi1 status index."""
    resp = _table(config).query(
        IndexName="gsi1",
        KeyConditionExpression=Key("status").eq(store.PENDING),
        Limit=int(config.get("max_items", _DEFAULT_MAX_ITEMS)),
    )
    return resp.get("Items", [])


def _default_mark_consumed(config, event_id):
    """Soft-advance one journal row to status=consumed (D-19: UPDATE with a key condition).

    Called ONLY after ``store.append_local`` confirmed the local append is durable — the row is
    never deleted (it stays the audit trail); the condition guards against a vanished row.
    """
    _table(config).update_item(
        Key={"event_id": event_id},
        UpdateExpression="SET #s = :consumed",
        ConditionExpression="attribute_exists(event_id)",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":consumed": _CONSUMED},
    )


def _coalesced_view(config, queue_path, index_path):
    """Pure coalescing summary over the now-pending local events (policy optional)."""
    pending = store.load_pending(queue_path, index_path)
    policy_path = config.get("coalesce_policy_path")
    if not policy_path or not os.path.exists(policy_path):
        return {"pending": len(pending), "policy": None}
    view = coalesce.coalesce(pending, store.load_policy(policy_path))
    return {
        "pending": len(pending),
        "groups": len(view["groups"]),
        "collapsed": len(view["collapsed"]),
        "singles": len(view["singles"]),
    }


def drain_once(config, *, fetch_pending=None, mark_consumed=None, now=None):
    """Run ONE bounded drain pass: journal pending -> local lane -> soft-consume; return a summary.

    ``fetch_pending(config) -> list[item]`` and ``mark_consumed(config, event_id) -> None`` default
    to the boto3-backed boundaries; tests inject fakes so no AWS client is constructed. After the
    drain the pass runs one bounded L-6 compaction over the lane (R3): terminal lines older than
    ``config.retention_days`` (default 14) are pruned, PENDING lines never touched. ``now`` is
    injectable for retention tests.
    """
    fetch = fetch_pending or _default_fetch_pending
    mark = mark_consumed or _default_mark_consumed
    queue_path, index_path = _lane_paths(config)
    items = fetch(config)
    drained = 0
    reconciled = 0
    for item in items:
        newly = store.append_local(item, queue_path, index_path)
        # Mark consumed on EVERY fetched (still-pending) row — AFTER the durable append above.
        # append_local returning False means the row is ALREADY durably local: a prior pass
        # appended it but crashed before marking, so the server row is wedged pending and would be
        # refetched forever (F-2). mark_consumed is idempotent + condition-guarded, so re-marking
        # reconciles the wedge instead of live-locking. The row is durably local in BOTH branches.
        mark(config, item["event_id"])
        if newly:
            drained += 1
        else:
            reconciled += 1
    compacted = store.compact_lane(
        queue_path, index_path, now=now,
        retention_days=int(config.get("retention_days", store.RETENTION_DAYS)),
    )
    return {
        "fetched": len(items),
        "drained": drained,
        "reconciled": reconciled,
        "coalesced": _coalesced_view(config, queue_path, index_path),
        "compacted": compacted,
    }


def main(argv=None):
    """CLI entry: one bounded pass over the config's journal; print a JSON summary; exit."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python local/drain.py <instance-config.yaml>", file=sys.stderr)
        return 2
    summary = drain_once(load_instance_config(argv[0]))
    print(json.dumps({"level": "info", "msg": "drain-once", **summary}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
