"""M2 typed-inbox routing — kind/type identity, literal lookup, lifecycle. Pure (no I/O, no AWS)."""
import pytest
import routing

# One rule row per literal (source, kind), shaped like the seeded routing.yaml (§3.3).
ROUTES = {
    "github": {
        "github.push": {"card_type": "notice", "band": "rest", "notify": "ignore",
                        "lifecycle": "defined-active", "runbook": None},
    },
    "rtc.gate": {
        "merge-manual": {"card_type": "resolution", "band": "decisions",
                         "notify": "demand-action", "lifecycle": "defined-active",
                         "aliases": ["merge-escalate"]},
    },
}


def _wire(eid="w1", source="github", type_="github.push", **extra):
    """A lane line as the DRAIN wrote it: WIRE_KEYS-derived — carries `type`, NO `kind`
    (envelope.py:39; journal/app.py:206-208, pinned by tests/test_journal.py:279)."""
    base = {"event_id": eid, "source": source, "type": type_, "dedup_key": type_,
            "idempotency_key": eid, "payload": {}, "produced_at": "2026-08-01T00:00:00Z",
            "received_at": "2026-08-01T00:00:01Z", "status": "pending"}
    base.update(extra)
    return base


def _slackish(eid="s1", kind="mention", **extra):
    """A lane line as the JOURNAL wrote it for slack: carries `kind`, NO `type`
    (journal/app.py:127-137)."""
    base = {"event_id": eid, "source": "slack", "kind": kind, "channel_id": "C1",
            "received_at": "2026-08-01T00:00:00Z"}
    base.update(extra)
    return base


# --------------------------------------------------------------------------- #
# class identity — the kind/type split is DESIGNED, so the resolver reads BOTH #
# --------------------------------------------------------------------------- #
def test_resolve_kind_reads_type_for_wire_events():
    # keyed on `kind` alone this event is (github, None) and the lane's 2311 github events
    # collapse into ONE class (F2) — the defect this test exists to prevent.
    assert routing.resolve_kind(_wire()) == "github.push"


def test_resolve_kind_reads_kind_for_journal_classified_events():
    assert routing.resolve_kind(_slackish()) == "mention"


def test_resolve_kind_prefers_kind_when_both_present():
    # reachable at exactly one path: plan_events.py:213 merges {**extra, ...} before the fixed
    # keys, so a caller's --json can inject a `type`; the classified label must win.
    assert routing.resolve_kind(_slackish(type="noise")) == "mention"


def test_resolve_kind_keeps_the_source_prefix_verbatim():
    # THE mechanical carrier of the binding ruling (D-A amended): NOT stripped to "issue.update".
    # dedup_keys, coalesce-policy.yaml rows and the ATTEST MAC (attest.py:78) bind the full string.
    event = _wire("l1", source="linear", type_="linear.issue.update")
    assert routing.resolve_kind(event) == "linear.issue.update"


def test_resolve_kind_is_none_when_both_absent_and_never_raises():
    # unreachable from any live producer, but the lane is an unauthenticated append surface
    # (attest.py:3-6) -> resolve to None and fall through as UNDEFINED, never a drop.
    assert routing.resolve_kind({"event_id": "x", "source": "mystery"}) is None


def test_resolve_kind_treats_an_empty_string_type_as_absent():
    # journal/app.py:212 writes envelope.get("type", "") so `type: ""` is reachable; the
    # truthiness test must fall through rather than mint a class named "".
    assert routing.resolve_kind({"event_id": "x", "source": "sheet", "type": ""}) is None


def test_resolve_kind_is_total_on_a_non_dict():
    # a journal line may be valid JSON that is not an object ([1,2], "x", 3) — no AttributeError
    # may escape into a 3344-line census pass.
    assert [routing.resolve_kind(v) for v in ([1, 2], None, "x", 3)] == [None, None, None, None]


def test_resolve_identity_reports_which_field_supplied_the_class():
    # the audit affordance: the census reconciles by_field against the line count, so the field
    # must be REPORTED, never assumed or constant.
    assert routing.resolve_identity(_slackish()) == ("mention", "kind")
    assert routing.resolve_identity(_wire()) == ("github.push", "type")
    assert routing.resolve_identity({"source": "x"}) == (None, None)


# --------------------------------------------------------------------------- #
# rule lookup — LITERAL keys; None IS the UNDEFINED signal (no catch-all)      #
# --------------------------------------------------------------------------- #
def test_rule_for_matches_the_literal_source_kind_pair():
    assert routing.rule_for(ROUTES, "github", "github.push")["card_type"] == "notice"


def test_rule_for_returns_none_for_an_unknown_pair():
    # UNDEFINED must stay REACHABLE — it is what mints a screener card (R15).
    assert routing.rule_for(ROUTES, "linear", "linear.issue.create") is None
    assert routing.rule_for(ROUTES, "github", None) is None
    assert routing.rule_for({}, "github", "github.push") is None


def test_rule_for_falls_back_to_source_default_then_top_default():
    # the documented ladder, same shape as coalesce.policy_for (coalesce.py:13-19). The SEEDED
    # table carries no _default at either level (§3.5) — the seam exists, unused.
    routes = {"github": {"_default": {"card_type": "notice"}},
              "_default": {"card_type": "triage"}}
    assert routing.rule_for(routes, "github", "github.ping")["card_type"] == "notice"
    assert routing.rule_for(routes, "slack", "mention")["card_type"] == "triage"


def test_rule_for_never_glob_matches():
    # NEGATIVE CONTROL: an implementer "helpfully" adding fnmatch would silently route every
    # never-before-seen linear kind and disable the screener law for that whole family.
    routes = {"linear": {"linear.issue.*": {"card_type": "notice"}}}
    assert routing.rule_for(routes, "linear", "linear.issue.create") is None


def test_rule_for_ignores_the_documentary_aliases_field():
    # `aliases:` is DOCUMENTARY and resolver-INERT at M2: making an alias resolvable is implicit
    # re-routing (R15 bars it) and belongs to the M3 define-skill as an operator decision.
    assert routing.rule_for(ROUTES, "rtc.gate", "merge-manual")["card_type"] == "resolution"
    assert routing.rule_for(ROUTES, "rtc.gate", "merge-escalate") is None


# --------------------------------------------------------------------------- #
# lifecycle — defined-ignored is OPERATOR-only and destroys events; fail loud  #
# --------------------------------------------------------------------------- #
def test_lifecycle_state_maps_the_three_states():
    assert routing.lifecycle_state(None) == routing.UNDEFINED
    assert routing.lifecycle_state({"lifecycle": "defined-active"}) == routing.DEFINED_ACTIVE
    assert routing.lifecycle_state({"lifecycle": "defined-ignored"}) == routing.DEFINED_IGNORED


def test_lifecycle_state_of_a_rule_with_no_lifecycle_key_is_defined_active():
    # a MISSING key can never produce IGNORED: that state auto-consumes to `ignored` and prunes on
    # the 14-day window, so defaulting into it would be silent data destruction.
    assert routing.lifecycle_state({"card_type": "notice"}) == routing.DEFINED_ACTIVE
    assert routing.lifecycle_state({"lifecycle": None}) == routing.DEFINED_ACTIVE


def test_lifecycle_state_rejects_an_unknown_lifecycle_value():
    # a typo must never land in the state whose consequence is destruction — nor silently miss it.
    with pytest.raises(ValueError, match="defined-ignroed"):
        routing.lifecycle_state({"lifecycle": "defined-ignroed"})


# --------------------------------------------------------------------------- #
# load_routing — absence-tolerant (drain.py:106-111 idiom), lazy PyYAML        #
# --------------------------------------------------------------------------- #
def test_load_routing_returns_empty_for_an_absent_file(tmp_path):
    # absence is not an error: it means EVERY class resolves UNDEFINED — fail-visible.
    assert routing.load_routing(str(tmp_path / "nope.yaml")) == {}
    assert routing.load_routing(None) == {}
    assert routing.load_routing("") == {}


def test_load_routing_reads_the_routes_block(tmp_path):
    (tmp_path / "routing.yaml").write_text(
        "routes:\n"
        "  github:\n"
        "    github.push:\n"
        "      card_type: notice\n"
        "      band: rest\n"
        "      notify: ignore\n"
    )
    routes = routing.load_routing(str(tmp_path / "routing.yaml"))
    assert routes["github"]["github.push"]["band"] == "rest"
    assert routing.rule_for(routes, "github", "github.push")["notify"] == "ignore"


def test_load_routing_with_no_routes_key_returns_empty(tmp_path):
    # a malformed file must define NOTHING (an empty table = everything UNDEFINED), never
    # everything: `data` itself is not silently used as the table.
    (tmp_path / "routing.yaml").write_text("policies:\n  github:\n    _default: {}\n")
    assert routing.load_routing(str(tmp_path / "routing.yaml")) == {}
    (tmp_path / "empty.yaml").write_text("")
    assert routing.load_routing(str(tmp_path / "empty.yaml")) == {}
