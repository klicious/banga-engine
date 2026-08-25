"""Typed-inbox routing — class identity, rule lookup and lifecycle state (M2).

PURE: no I/O anywhere except the one ``load_routing`` seam, which lazily imports PyYAML exactly as
``store.load_policy`` (store.py:266-274) and ``drain.load_instance_config`` (drain.py:56-59) do.
Nothing here writes; nothing here reaches AWS.

CLASS IDENTITY IS SPLIT ACROSS TWO FIELDS, BY DESIGN. Journal-classified events carry ``kind``
(journal/app.py:127-137); wire events carry a dotted ``type`` and deliberately no ``kind``
(envelope.py:39 has no `kind` slot; journal/app.py:206-208, pinned by tests/test_journal.py:279).
So the class of a lane event is ``kind`` first, else ``type``, else ``None`` -> UNDEFINED. Keyed on
``kind`` alone the live lane collapses 2,311 github events into one ``(github, None)`` class.

THE DOTTED PREFIX IS KEPT VERBATIM (``linear.issue.update``, never ``issue.update``): dedup_keys,
``coalesce-policy.yaml`` rows and the ATTEST MAC (attest.py:78) all bind the full string, so
stripping it would unbind this table from every other consumer of the same identity.

LOOKUP IS LITERAL — no globs, no regex, no prefix matching. A never-before-seen (source, kind)
resolves to ``None`` == UNDEFINED, which is exactly what mints a screener card; a catch-all would
make that state unreachable. The ``_default`` ladder mirrors ``coalesce.policy_for``
(coalesce.py:13-19) and is supported here, but the seeded table carries no ``_default`` row at
either level, and an ``aliases:`` list is DOCUMENTARY — resolver-inert by construction.

stdlib only. PyYAML is an optional, lazily-imported dep.
"""
import os

UNDEFINED = "UNDEFINED"
DEFINED_ACTIVE = "DEFINED-ACTIVE"
DEFINED_IGNORED = "DEFINED-IGNORED"

# The only two lifecycle literals a rule row may carry. `defined-ignored` is an OPERATOR decision
# with a data-destruction consequence (auto-consume to `ignored` + prune on the 14-day window), so
# it is never a default and never inferred: an unrecognised literal RAISES rather than falling in.
_LIFECYCLE_STATES = {"defined-active": DEFINED_ACTIVE, "defined-ignored": DEFINED_IGNORED}
_DEFAULT_LIFECYCLE = "defined-active"
_DEFAULT_KEY = "_default"


def resolve_identity(event):
    """Return ``(class, field)`` for a lane event: the class and WHICH field supplied it.

    ``("mention", "kind")`` / ``("github.push", "type")`` / ``(None, None)``. TOTAL — never raises,
    on any input including a non-dict, because a journal line may be valid JSON that is not an
    object and the lane is an unauthenticated append surface (attest.py:3-6).

    ``kind`` wins when both are present. That is reachable at exactly one path:
    ``plan_events.py:213`` merges ``{**extra, ...}`` before the fixed keys, so a caller's ``--json``
    can inject a ``type`` alongside a real classified ``kind``; the classified label must win.
    An EMPTY STRING falls through rather than minting a class named ``""`` — ``journal/app.py:212``
    writes ``envelope.get("type", "")``, so ``type: ""`` is reachable.
    """
    if not isinstance(event, dict):
        return None, None
    kind = event.get("kind")
    if kind:
        return kind, "kind"
    wire_type = event.get("type")
    if wire_type:
        return wire_type, "type"
    return None, None


def resolve_kind(event):
    """The class identity alone: ``kind``, else ``type``, else None. Thin resolve_identity wrap."""
    return resolve_identity(event)[0]


def rule_for(routes, source, kind):
    """The routing rule for a LITERAL (source, kind), else the source's ``_default``, else the top
    ``_default``, else ``None``.

    ``None`` IS the UNDEFINED signal. Deliberately no catch-all default VALUE — contrast
    ``coalesce.policy_for``'s ``{passthrough: True}`` tail (coalesce.py:19), which is right for
    policy resolution and wrong here: a class that always resolves to something can never mint the
    screener card that is this milestone's entire point.
    """
    src = routes.get(source) if isinstance(routes, dict) else None
    if not isinstance(src, dict):
        src = {}
    rule = src.get(kind) or src.get(_DEFAULT_KEY)
    if rule is None and isinstance(routes, dict):
        rule = routes.get(_DEFAULT_KEY)
    return rule or None


def lifecycle_state(rule):
    """UNDEFINED for a ``None`` rule; DEFINED-IGNORED only for an explicit ``defined-ignored``;
    DEFINED-ACTIVE otherwise.

    Raises ValueError on an unrecognised ``lifecycle`` literal. A typo (``defined-ignroed``) must
    never silently select — nor silently miss — the state whose consequence is destroying events.
    A rule with NO ``lifecycle`` key is DEFINED-ACTIVE: the destructive state is opt-in only.
    """
    if rule is None:
        return UNDEFINED
    raw = rule.get("lifecycle", _DEFAULT_LIFECYCLE) if isinstance(rule, dict) else None
    if raw is None:
        raw = _DEFAULT_LIFECYCLE
    if raw not in _LIFECYCLE_STATES:
        raise ValueError(
            f"unrecognised lifecycle {raw!r} (expected one of {sorted(_LIFECYCLE_STATES)})")
    return _LIFECYCLE_STATES[raw]


def load_routing(path):
    """Parse a routing.yaml -> its ``routes`` mapping; ``{}`` when the path is falsy, absent, or
    carries no routes.

    Absence-tolerant by the drain's own idiom for an optional config path (drain.py:106-111, pinned
    by test_drain.py:210-215): a missing table is not an error, it means EVERY class resolves
    UNDEFINED — fail-VISIBLE, never a silent pass. Never raises on absence.
    """
    if not path or not os.path.exists(path):
        return {}
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - dev machines ship PyYAML
        raise RuntimeError("PyYAML required to load routing.yaml on this machine") from exc
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    routes = data.get("routes") if isinstance(data, dict) else None
    return routes if isinstance(routes, dict) else {}
