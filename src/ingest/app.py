"""banga ingest — multi-source source-adapter registry front door.

Refactored 2026-07-30 (P0 migration) from the single Slack
Function-URL handler into a source-adapter REGISTRY. Each inbound webhook is routed by
source (``/webhook/{source}``, default ``slack``) to an adapter that (1) verifies the
request's signature/authenticity and (2) normalizes it to the banga envelope; the event
is then enqueued. Slack is now one adapter among peers — telegram / github / dooray were
ported from the predecessor service as part of its migration into banga.

banga stays a CLEAN queue: adapters verify + normalize + enqueue, NOTHING more (no dedup,
playbook, or supersession here). The fast-ACK + signature-gate properties of the original
single-source ingest are preserved — the Slack path is byte-identical, moved into
``slack_adapter`` + ``handlers.handle_slack``.

stdlib + boto3 only (boto3 is a Lambda runtime built-in). No network beyond SQS + SSM.
"""

import json

import boundaries
import registry

# Backward-compat re-exports: the pre-refactor pure Slack helpers were module attributes of
# this handler. Keep them importable from here so existing callers / tests that reference
# the ingest module's verify_signature / build_event_id / should_drop / normalize resolve.
from slack_adapter import build_event_id, normalize, should_drop, verify_signature  # noqa: F401


def _raw_path(event):
    """Function URL / HTTP API v2.0 request path (rawPath), with a requestContext fallback."""
    return event.get("rawPath") or (
        event.get("requestContext", {}).get("http", {}).get("path", "")
    )


def _log(source, raw_path, result):
    """One structured line per request — never the body or a secret value."""
    print(json.dumps({
        "level": "info", "msg": "ingest",
        "source": source, "path": raw_path,
        "status": result.get("statusCode"),
    }))


def _dispatch(handler, event):
    """Run a source handler with fail-closed guards for an unwired / half-configured source.

    The Function URL is public (AuthType NONE), so a probe to a route whose secret-param env
    var is unset on this instance, or whose SSM secret has not been stored yet, must fail
    closed with a 4xx — never an unhandled exception (500). Only these two specific,
    expected conditions are caught; any other error propagates so a genuine fault still surfaces.
    """
    try:
        return handler(event)
    except boundaries.UnwiredSource:
        return boundaries.resp(404, "route not enabled on this instance")
    except boundaries.SecretNotProvisioned:
        return boundaries.resp(401, "unauthorized")  # name wired, secret absent — fail closed


def lambda_handler(event, context=None):
    raw_path = _raw_path(event)
    source = registry.resolve_source(raw_path)
    handler = registry.get_handler(source)
    result = boundaries.resp(404, "no route") if handler is None else _dispatch(handler, event)
    _log(source, raw_path, result)
    return result
