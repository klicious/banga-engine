"""Pure coalescing for the banga local tier (E-8).

Per (source, kind) policy, applied to a list of event dicts, producing a prioritized view:
  { "groups": [[event, ...], ...],   # group_by rules where >1 event shares the key
    "collapsed": [event, ...],        # collapse_latest_by rules: newest per key
    "singles": [event, ...] }         # passthrough + lone group_by hits

No I/O, no AWS, no external deps — the policy dict is passed in already parsed. Deterministic
and order-preserving so tests and the board are stable.
"""


def policy_for(policies, source, kind):
    """Resolve the rule for a (source, kind). Falls back source._default then top _default."""
    src = policies.get(source, {}) if isinstance(policies, dict) else {}
    rule = src.get(kind) or src.get("_default")
    if rule is None:
        rule = policies.get("_default") if isinstance(policies, dict) else None
    return rule or {"passthrough": True}


def dedup(events):
    """Drop duplicate event_ids, keeping the FIRST occurrence (append-only journal order)."""
    seen = set()
    out = []
    for event in events:
        eid = event.get("event_id")
        if eid in seen:
            continue
        seen.add(eid)
        out.append(event)
    return out


# A key whose value is missing falls back to another field, so unrelated top-level events
# (no thread_ts) key on their own ts and are NOT lumped into one (channel, None) group.
_KEY_FALLBACK = {"thread_ts": "ts"}


def _key(event, keys):
    parts = []
    for k in keys:
        value = event.get(k)
        if value is None and k in _KEY_FALLBACK:
            value = event.get(_KEY_FALLBACK[k])
        parts.append(value)
    return tuple(parts)


def group_by(events, keys):
    """Bucket events by the tuple of key values; returns groups in first-seen order."""
    groups = {}
    order = []
    for event in events:
        k = _key(event, keys)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(event)
    return [groups[k] for k in order]


def collapse_latest_by(events, keys, ordering="received_at"):
    """Keep only the newest event per key (lexicographic on `ordering`, first-seen tiebreak)."""
    latest = {}
    order = []
    for event in events:
        k = _key(event, keys)
        if k not in latest:
            order.append(k)
            latest[k] = event
        elif str(event.get(ordering, "")) >= str(latest[k].get(ordering, "")):
            latest[k] = event
    return [latest[k] for k in order]


def _partition(events):
    """Split events into buckets keyed by (source, kind), preserving order."""
    buckets = {}
    order = []
    for event in events:
        k = (event.get("source"), event.get("kind"))
        if k not in buckets:
            buckets[k] = []
            order.append(k)
        buckets[k].append(event)
    return [(k, buckets[k]) for k in order]


def _apply_rule(result, rule, events):
    if "group_by" in rule:
        for group in group_by(events, rule["group_by"]):
            target = "groups" if len(group) > 1 else "singles"
            result[target].append(group if len(group) > 1 else group[0])
    elif "collapse_latest_by" in rule:
        result["collapsed"].extend(collapse_latest_by(events, rule["collapse_latest_by"]))
    else:
        result["singles"].extend(events)


def coalesce(events, policies):
    """Apply the coalescing policy to (already deduped) events -> groups/collapsed/singles."""
    result = {"groups": [], "collapsed": [], "singles": []}
    for (source, kind), bucket in _partition(events):
        _apply_rule(result, policy_for(policies, source, kind), bucket)
    return result
