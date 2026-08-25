"""sheetpoll — scheduled server-tier Google Sheet change poller (T-G, 2026-08-07).

Promotes a watched planning sheet to the server capture tier per operator
decision (scheduled Lambda poll):
EventBridge fires this handler on a cadence; it fingerprints every watched tab with the
recipe BYTE-IDENTICAL to the instance repo's ``gsheet.py cmd_fingerprint``
(``sha256(json.dumps(values, ensure_ascii=False, sort_keys=True))`` over
``values:batchGet`` with FORMATTED_VALUE), diffs against the last-poll state, and emits
one ``sheet.change`` wire envelope per changed tab through ``boundaries.enqueue`` — the
same ATTEST-stamping choke point every ingest source uses — so events ride the normal
SQS -> journal -> DynamoDB -> drain -> lane path.

This module ships INSIDE the ingest CodeUri (a second SAM function, its own handler) so
it reuses ``boundaries``/``attest``/``_wireclock`` verbatim instead of duplicating them.
The ingest front door never imports this module (google-auth stays out of its cold path).

State: ONE DynamoDB item in the journal table, ``event_id = sheetpoll#state``, carrying
the per-tab fingerprints. It deliberately has NO ``status`` attribute, so it can never
appear in the gsi1 pending index (the sparse-GSI trick) — the journal stays a journal.
State is written AFTER the emits: a crash in between re-emits the same
``idempotency_key`` (``{tab}#{sha256}``) next run and the journal's conditional put
dedups it (at-least-once, never lost).

Cold start (empty state) BASELINES and emits nothing — an empty instrument reads
"nothing changed", not "everything changed" (the cold-start-seeding lesson). A tab
REMOVED since the last poll IS a change and emits (prev sha, no new sha).

IAM (named in the template — the new-SDK-call ⇒ IAM-diff rule): ssm:GetParameter on the
SA-JSON param (+ the lane-attest key via the shared enqueue), sqs:SendMessage on the
transport queue, dynamodb:GetItem+PutItem on the journal table (the state item).

D-35: one bounded poll per fire; the progress fingerprint IS the state diff. D-19: the
state write is a PutItem on its own reserved key — no journal row is ever deleted.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

import boto3
import boundaries
from _wireclock import to_iso

SOURCE = "sheet"
STATE_EVENT_ID = "sheetpoll#state"
SHEETS_API = "https://sheets.googleapis.com/v4/spreadsheets"
_SCOPE = "https://www.googleapis.com/auth/spreadsheets.readonly"

_table_cache = None


# --------------------------------------------------------------------------- #
# pure logic (unit-tested — no network, no AWS)                               #
# --------------------------------------------------------------------------- #
def fingerprint_values(values: list) -> str:
    """The gsheet.py fingerprint recipe, byte-identical: sha256 over the values JSON."""
    blob = json.dumps(values, ensure_ascii=False, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def range_tab(a1_range: str) -> str:
    """Tab title from a batchGet range (``'Tab Name'!A1:C9`` / ``Tab!A1:C9`` -> the title)."""
    tab = a1_range.split("!")[0]
    if tab.startswith("'") and tab.endswith("'"):
        tab = tab[1:-1].replace("''", "'")
    return tab


def diff_tabs(prev: dict[str, str], now: dict[str, dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Return (changed_tabs, removed_tabs) vs the previous per-tab sha map.

    A tab absent from ``prev`` (newly appeared) counts as changed; a tab present in
    ``prev`` but absent from ``now`` is removed. Caller handles the empty-prev baseline.
    """
    changed = [t for t, fp in now.items() if prev.get(t) != fp["sha256"]]
    removed = [t for t in prev if t not in now]
    return changed, removed


def build_envelope(
    sheet_id: str, tab: str, sha256: str, prev_sha256: str, rows: int, produced_iso: str
) -> dict[str, Any]:
    """One ``sheet.change`` wire envelope (``envelope.WIRE_KEYS`` set + order).

    ``dedup_key`` collapses per tab (last state wins — the local reconcile diffs against
    its own baseline anyway); ``idempotency_key`` binds tab+sha so the same observed
    state is never journaled twice, even across a crash-lost state write. A removed tab
    emits ``sha256 == ""``.
    """
    return {
        "type": "sheet.change",
        "source": SOURCE,
        "dedup_key": f"sheet.change:{tab}",
        "idempotency_key": f"{tab}#{sha256 or 'removed-' + prev_sha256}",
        "payload": {
            "sheet_id": sheet_id,
            "tab": tab,
            "sha256": sha256,
            "prev_sha256": prev_sha256,
            "rows": rows,
        },
        "produced_at": produced_iso,
    }


# --------------------------------------------------------------------------- #
# boundaries (Google Sheets / DynamoDB)                                       #
# --------------------------------------------------------------------------- #
def _sa_token() -> str:
    """Mint a Sheets read-only access token from the SA JSON in SSM (SecureString).

    google-auth's pure-python signer path (rsa/pyasn1 — no native wheels, Lambda-safe);
    the urllib3 transport avoids the requests dependency. Deferred imports keep the
    ingest front door's cold path free of these modules.
    """
    from google.auth.transport.urllib3 import Request as UrlLib3Request  # noqa: PLC0415
    from google.oauth2 import service_account  # noqa: PLC0415
    import urllib3  # noqa: PLC0415

    info = json.loads(boundaries.get_ssm_secret(os.environ["SHEET_SA_JSON_PARAM"]))
    creds = service_account.Credentials.from_service_account_info(info, scopes=[_SCOPE])
    creds.refresh(UrlLib3Request(urllib3.PoolManager()))
    return creds.token


def _sheets_get(path_and_query: str, token: str) -> dict:
    req = urllib.request.Request(
        f"{SHEETS_API}/{path_and_query}", headers={"Authorization": "Bearer " + token}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def _list_tabs(sheet_id: str, token: str) -> list[str]:
    meta = _sheets_get(f"{sheet_id}?fields=sheets.properties.title", token)
    return [s["properties"]["title"] for s in meta.get("sheets", [])]


def _fingerprint_tabs(sheet_id: str, tabs: list[str], token: str) -> dict[str, dict[str, Any]]:
    """FORMATTED_VALUE batchGet over whole tabs -> {tab: {sha256, rows}} (gsheet.py recipe)."""
    ranges = "&".join("ranges=" + urllib.parse.quote(t, safe="") for t in tabs)
    data = _sheets_get(f"{sheet_id}/values:batchGet?{ranges}&valueRenderOption=FORMATTED_VALUE", token)
    out: dict[str, dict[str, Any]] = {}
    for vr in data.get("valueRanges", []):
        values = vr.get("values", [])
        out[range_tab(vr["range"])] = {"sha256": fingerprint_values(values), "rows": len(values)}
    return out


def _table():
    global _table_cache
    if _table_cache is None:
        _table_cache = boto3.resource("dynamodb").Table(os.environ["STATE_TABLE"])
    return _table_cache


def _load_state(table) -> dict | None:
    return table.get_item(Key={"event_id": STATE_EVENT_ID}).get("Item")


def _save_state(table, now_fps: dict[str, dict[str, Any]]) -> None:
    # Deliberately NO "status" attribute — the sparse gsi1 never indexes this item.
    table.put_item(
        Item={
            "event_id": STATE_EVENT_ID,
            "fingerprints": {t: fp["sha256"] for t, fp in now_fps.items()},
            "updated_at": to_iso(datetime.now(UTC)),
        }
    )


# --------------------------------------------------------------------------- #
# orchestration                                                               #
# --------------------------------------------------------------------------- #
def lambda_handler(event, context=None):
    sheet_id = os.environ["SHEET_ID"]
    token = _sa_token()
    watch = [t.strip() for t in os.environ.get("WATCH_TABS", "").split(",") if t.strip()]
    tabs = watch or _list_tabs(sheet_id, token)
    now_fps = _fingerprint_tabs(sheet_id, tabs, token)
    table = _table()
    state = _load_state(table)
    if state is None:
        _save_state(table, now_fps)
        print(json.dumps({"level": "info", "msg": "sheetpoll-baseline", "tabs": len(now_fps)}))
        return {"baseline": True, "tabs": len(now_fps), "changed": []}
    prev = {t: str(s) for t, s in (state.get("fingerprints") or {}).items()}
    changed, removed = diff_tabs(prev, now_fps)
    produced_iso = to_iso(datetime.now(UTC))
    for tab in changed:
        boundaries.enqueue(
            build_envelope(sheet_id, tab, now_fps[tab]["sha256"], prev.get(tab, ""),
                           now_fps[tab]["rows"], produced_iso)
        )
    for tab in removed:
        boundaries.enqueue(build_envelope(sheet_id, tab, "", prev[tab], 0, produced_iso))
    _save_state(table, now_fps)  # AFTER emits — a crash re-emits the same idempotency_key; journal dedups
    summary = {"baseline": False, "tabs": len(now_fps), "changed": changed, "removed": removed}
    print(json.dumps({"level": "info", "msg": "sheetpoll", **summary}))
    return summary
