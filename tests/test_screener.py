"""M2 screener — peek-only journal census, class partition, exemplars. Tmp files only (no AWS)."""
import json
import os

import exemplars
import routing
import screener
import store

# github routed, slack deliberately NOT — so every "is it DEFINED?" assertion has both arms.
ROUTES = {"github": {"github.push": {"card_type": "notice", "band": "rest", "notify": "ignore",
                                     "lifecycle": "defined-active", "runbook": None,
                                     "provenance": "MEASURED-OCCURRED"}}}


def _paths(tmp_path):
    return str(tmp_path / "local-queue.jsonl"), str(tmp_path / "local-queue-index.json")


def _wire(eid="w1", source="github", type_="github.push", **extra):
    """A lane line as the DRAIN wrote it: carries `type`, NO `kind` (envelope.py:39)."""
    base = {"event_id": eid, "source": source, "type": type_, "dedup_key": type_,
            "payload": {"body": "raw wire payload"}, "payload_sha256": "b" * 64,
            "produced_at": "2026-08-01T00:00:00Z", "received_at": "2026-08-01T00:00:01Z"}
    base.update(extra)
    return base


def _slackish(eid="s1", kind="mention", **extra):
    """A lane line as the JOURNAL wrote it for slack: carries `kind`, NO `type`
    (journal/app.py:127-137)."""
    base = {"event_id": eid, "source": "slack", "kind": kind, "channel_id": "C1",
            "text": "a raw slack message body", "received_at": "2026-08-01T00:00:00Z"}
    base.update(extra)
    return base


def _seed(tmp_path, rows):
    """Seed a lane journal + index from (event, status) rows — writes ONLY under tmp_path."""
    q, idx = _paths(tmp_path)
    index = {}
    with open(q, "w", encoding="utf-8") as fh:
        for event, status in rows:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            if status is not None:
                index[event["event_id"]] = {"status": status,
                                            "received_at": event.get("received_at")}
    with open(idx, "w", encoding="utf-8") as fh:
        json.dump(index, fh)
    return q, idx


def _is_scalar(value):
    return value is None or type(value) in (str, int, float, bool)


# --------------------------------------------------------------------------- #
# the census reads the WHOLE journal — load_pending would report NOTHING       #
# --------------------------------------------------------------------------- #
def test_census_sees_consumed_events_that_load_pending_cannot(tmp_path):
    # THE live-lane condition (F1: 3344 consumed, 0 pending). load_pending short-circuits to []
    # when no entry is PENDING (store.py:132-134), so a census built on it is VACUOUSLY EMPTY
    # while looking like it ran. Both readings are asserted side by side.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_wire("g2"), "consumed")])
    assert store.load_pending(q, idx) == []  # the trap, pinned in place
    result = screener.census(q, idx)
    assert result["classes"][("github", "github.push")]["count"] == 2


def test_census_coalesces_per_kind_never_per_event(tmp_path):
    # Contract: "coalesced per KIND, never per event". The accumulator key is resolve_kind, NOT the raw
    # event["kind"] coalesce._partition uses (coalesce.py:77-87) — that key would make github ONE
    # class named (github, None) and lose the 2311/2 split entirely.
    q, idx = _seed(tmp_path, [(_wire(f"g{i}"), "consumed") for i in range(3)]
                   + [(_slackish(f"s{i}"), "consumed") for i in range(2)])
    result = screener.census(q, idx)
    assert len(result["classes"]) == 2
    assert result["classes"][("github", "github.push")]["count"] == 3
    assert result["classes"][("slack", "mention")]["count"] == 2


def test_census_item_carries_count_first_last_seen_and_a_sample(tmp_path):
    # first-arrival is JOURNAL order (append-only => the first line of the class), so the embedded
    # sample must be the FIRST event, never the last one seen.
    q, idx = _seed(tmp_path, [
        (_wire("g1", received_at="2026-08-01T00:00:00Z"), "consumed"),
        (_wire("g2", received_at="2026-08-14T00:00:00Z"), "consumed"),
    ])
    item = screener.census(q, idx)["classes"][("github", "github.push")]
    assert item["count"] == 2
    assert item["first_seen"] == "2026-08-01T00:00:00Z"
    assert item["last_seen"] == "2026-08-14T00:00:00Z"
    assert item["sample"]["event_id"] == "g1" and item["first_journal_line_no"] == 1


def test_census_marks_known_classes_defined_and_unknown_undefined(tmp_path):
    # POSITIVE CONTROL PC-1: the instrument can DISTINGUISH, which is what makes a live reading of
    # "undefined: 0" mean something rather than look like a broken screener.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_slackish("s1"), "consumed")])
    result = screener.census(q, idx, routes=ROUTES)
    github = result["classes"][("github", "github.push")]
    slack = result["classes"][("slack", "mention")]
    assert github["lifecycle"] == routing.DEFINED_ACTIVE
    assert (github["card_type"], github["band"], github["notify"]) == ("notice", "rest", "ignore")
    assert slack["lifecycle"] == routing.UNDEFINED and slack["sample"]["event_id"] == "s1"
    assert (result["defined"], result["undefined"]) == (1, 1)


def test_census_carries_no_sample_on_a_defined_row(tmp_path):
    # payload minimisation rule: a DEFINED class needs no payload copy in the census — the
    # exemplar store already holds one.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed")])
    item = screener.census(q, idx, routes=ROUTES)["classes"][("github", "github.push")]
    assert "sample" not in item


def test_census_row_projection_contains_no_payload(tmp_path):
    # THE COMMIT-SAFETY PIN: the census markdown is committed to the instance repo and
    # auto-pushed by the armed commit-push loop, and an UNDEFINED item embeds a raw payload.
    q, idx = _seed(tmp_path, [(_slackish("s1"), "consumed")])
    item = screener.census(q, idx)["classes"][("slack", "mention")]
    assert item["sample"]["text"] == "a raw slack message body"  # the item DOES carry it...
    row = screener.census_row(item)
    assert not {"sample", "payload", "text", "event"} & set(row)  # ...the projection cannot
    assert all(_is_scalar(v) for v in row.values())  # no nested structure to leak through
    assert row["source"] == "slack" and row["count"] == 1 and row["lifecycle"] == "UNDEFINED"


# --------------------------------------------------------------------------- #
# resolver audit + tolerance: the reconciliation identity must BALANCE         #
# --------------------------------------------------------------------------- #
def test_census_reports_the_resolver_audit_totals(tmp_path):
    # by_field.kind + by_field.type + by_field.none + unparsable == lines. On the live lane that
    # reads 38 + 3306 + 0 + 0 == 3344; any other reading is a finding, not a rounding.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_wire("g2"), "consumed"),
                              (_slackish("s1"), "consumed"),
                              ({"event_id": "x1", "source": "mystery"}, "consumed")])
    result = screener.census(q, idx)
    assert result["by_field"] == {"kind": 1, "type": 2, "none": 1}
    assert sum(result["by_field"].values()) + result["unparsable"] == result["lines"] == 4


def test_census_survives_one_unparsable_line(tmp_path):
    # one bad byte must not void 3343 good readings — it is COUNTED, not skipped silently.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed")])
    with open(q, "a", encoding="utf-8") as fh:
        fh.write("{not json\n")
    result = screener.census(q, idx)
    assert result["unparsable"] == 1
    assert result["classes"][("github", "github.push")]["count"] == 1
    assert sum(result["by_field"].values()) + result["unparsable"] == result["lines"] == 2


def test_census_joins_the_index_and_reports_statuses(tmp_path):
    # BOTH mismatch directions are legitimate and documented in store.py itself (:188-189 a line
    # with no entry; :255-261 an entry with no line) — neither may raise KeyError.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_wire("g2"), "handled"),
                              (_wire("g3"), None)])  # g3: journal line, NO index entry
    item = screener.census(q, idx)["classes"][("github", "github.push")]
    assert item["statuses"] == {"consumed": 1, "handled": 1, "unindexed": 1}
    assert screener.census_row(item)["statuses_summary"] == "consumed=1,handled=1,unindexed=1"


# --------------------------------------------------------------------------- #
# peek-only: the census may never write, and never call a lane writer          #
# --------------------------------------------------------------------------- #
def test_census_writes_nothing_to_the_lane(tmp_path):
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_slackish("s1"), "consumed")])
    before = [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)]
    screener.census(q, idx, routes=ROUTES, exemplars_dir=str(tmp_path / "exemplars"))
    assert [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)] == before


def test_census_never_calls_a_store_writer(tmp_path, monkeypatch):
    # the peek-only contract, MECHANICALLY — poisoned writers, not a promise (the idiom
    # test_drain.py:144-153 uses for AWS). A full pass INCLUDING exemplar capture must complete.
    def _boom(*_a, **_k):
        raise AssertionError("lane writer called in a peek-only census")

    for name in ("append_local", "set_local_status", "_write_index", "compact_lane"):
        monkeypatch.setattr(store, name, _boom)
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_slackish("s1"), "consumed")])
    result = screener.census(q, idx, routes=ROUTES, exemplars_dir=str(tmp_path / "exemplars"))
    assert result["lines"] == 2 and len(result["classes"]) == 2


# --------------------------------------------------------------------------- #
# exemplar capture — one per class, absence-tolerant, errors CARRIED           #
# --------------------------------------------------------------------------- #
def test_census_captures_one_exemplar_per_class_and_reports_the_path(tmp_path):
    d = str(tmp_path / "exemplars")
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_wire("g2"), "consumed"),
                              (_slackish("s1"), "consumed")])
    result = screener.census(q, idx, exemplars_dir=d)
    assert len(os.listdir(d)) == 2  # 3 events, 2 classes -> capture is per CLASS
    assert {i["exemplar_status"] for i in result["classes"].values()} == {"captured"}
    row = screener.census_row(result["classes"][("slack", "mention")])
    assert row["exemplar_file"].endswith(".json") and row["exemplar_bytes"] > 0
    assert len(row["exemplar_sha256"]) == 64  # the census PROVES the file without quoting it


def test_census_without_an_exemplars_dir_skips_capture_and_says_so(tmp_path):
    # never an implicit makedirs into an unnamed location — absence is reported, not defaulted.
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed")])
    result = screener.census(q, idx)
    item = result["classes"][("github", "github.push")]
    assert item["exemplar_status"] == "skipped-no-dir"
    assert not os.path.exists(str(tmp_path / "exemplars"))
    assert screener.summarize(result)["exemplars_captured"] == 0


def test_census_records_an_exemplar_error_without_aborting_the_pass(tmp_path, monkeypatch):
    # Carried-error rule: one bad payload must not void a 3344-line census, and an error that is COUNTED and
    # rendered is fail-visible where a bare `except: pass` is not. os.link has no fallback branch
    # (D15), so an unsupported-link OSError lands here and is MEASURED.
    real_capture = exemplars.capture  # bound BEFORE the patch, or _boom recurses into itself

    def _boom(exemplars_dir, event, **kwargs):
        if event.get("source") == "github":
            raise OSError("link(2) unsupported on this filesystem")
        return real_capture(exemplars_dir, event, **kwargs)

    monkeypatch.setattr(exemplars, "capture", _boom)
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_slackish("s1"), "consumed")])
    result = screener.census(q, idx, exemplars_dir=str(tmp_path / "exemplars"))
    assert result["classes"][("github", "github.push")]["exemplar_status"] == "error:OSError"
    assert result["classes"][("slack", "mention")]["exemplar_status"] == "captured"
    assert len(result["errors"]) == 1
    assert result["errors"][0]["stage"] == "exemplar"
    assert result["errors"][0]["error"].startswith("OSError: ")
    assert result["lines"] == 2  # the pass COMPLETED


# --------------------------------------------------------------------------- #
# config seam + CLI                                                            #
# --------------------------------------------------------------------------- #
def test_load_screener_config_resolves_paths_and_tolerates_absence(tmp_path):
    # same _resolve semantics as drain.load_instance_config (drain.py:60-67); an absent optional
    # key stays ABSENT so the consumer can degrade (drain.py:106-111), never a phantom default.
    bare = tmp_path / "bare.yaml"
    bare.write_text("journal_table_name: t\nlane_dir: .\n")
    cfg = screener.load_screener_config(str(bare))
    assert cfg["lane_dir"] == str(tmp_path)
    assert "routing_path" not in cfg and "exemplars_dir" not in cfg

    full = tmp_path / "instance-config.yaml"
    full.write_text("lane_dir: .\nrouting_path: routing.yaml\nexemplars_dir: exemplars\n")
    cfg = screener.load_screener_config(str(full))
    assert cfg["routing_path"] == str(tmp_path / "routing.yaml")
    assert cfg["exemplars_dir"] == str(tmp_path / "exemplars")


def test_screener_main_prints_a_json_summary_and_writes_no_lane_files(tmp_path, capsys):
    q, idx = _seed(tmp_path, [(_wire("g1"), "consumed"), (_slackish("s1"), "consumed")])
    (tmp_path / "routing.yaml").write_text(
        "routes:\n  github:\n    github.push:\n      card_type: notice\n"
        "      band: rest\n      notify: ignore\n      lifecycle: defined-active\n"
    )
    before = [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)]
    code = screener.main(["--lane-dir", str(tmp_path),
                          "--routing", str(tmp_path / "routing.yaml"),
                          "--exemplars-dir", str(tmp_path / "exemplars"),
                          "--json", str(tmp_path / "out" / "census.json")])
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert (summary["lines"], summary["classes"]) == (2, 2)
    assert (summary["defined"], summary["undefined"]) == (1, 1)
    assert summary["exemplars_captured"] == 2 and summary["errors"] == 0
    artifact = json.load(open(tmp_path / "out" / "census.json", encoding="utf-8"))
    assert all("sample" not in row for row in artifact["rows"])  # payload-free by construction
    assert [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in (q, idx)] == before
