"""The banga source-adapter envelope contract.

banga is a CLEAN event queue: a source adapter's only jobs are (1) verify the request's
signature/authenticity and (2) normalize the source payload into a compact envelope the
queue transports. It adds NO dedup, playbook, supersession, or processing semantics.

Two envelope shapes ride the queue, one per adapter family. banga transports each
verbatim and never rewrites it; the ``source`` field lets a consumer pick the right
reader:

* **slack**: the flat Slack envelope produced by
  ``slack_adapter.normalize`` (``event_id`` / ``channel_id`` / ``thread_ts`` / ... —
  unchanged from the 2026-07-30 deploy).
* **github / telegram / dooray** (ported from the predecessor service 2026-07-30): the common
  ``WIRE_KEYS`` envelope below. ``dedup_key`` / ``idempotency_key`` let a downstream
  consumer dedup and coalesce without the queue itself holding any state.

``WIRE_KEYS`` is the exact key tuple every wire-envelope adapter must emit (order + set);
the adapter tests assert ``tuple(env.keys()) == WIRE_KEYS`` so any drift fails in CI
rather than as a poison event at runtime.

Identity keys (how a consumer derives a stable id per shape):
  * **slack**: the envelope's own ``event_id`` (``source#channel#ts``).
  * **WIRE_KEYS**: no ``event_id`` — a consumer derives one as ``{source}#{idempotency_key}``
    (each adapter's ``idempotency_key`` is unique within its source; namespacing by source makes
    it globally unique). This is what the journal stores as the DynamoDB primary key; it is the
    reason a WIRE_KEYS envelope must NOT be read as a slack envelope (``envelope["event_id"]``
    would KeyError). See ``journal/app.py:derive_wire_event_id`` / ``is_wire_envelope``.

Number policy on the wire put (float -> Decimal):
  The ``payload`` is a JSON map carried verbatim from the source (SQS/JSON preserves Python
  floats), but the DynamoDB *resource* API REJECTS ``float`` (TypeError -> redrive -> DLQ; e.g. a
  telegram location's float lat/long). So the journal Decimal-converts the payload before
  ``put_item`` (``journal/app.py:_decimalize`` — ``Decimal(str(x))``, ints/strings untouched),
  and the local tier's Decimal-safe serializer (``local/store.py:_json_default``) converts Decimal
  back to int (integral) / float (fractional) on read, so values round-trip losslessly.
"""

WIRE_KEYS = ("type", "source", "dedup_key", "idempotency_key", "payload", "produced_at")

# ATTEST v1 (src/ingest/attest.py) adds three OPTIONAL fields at ENQUEUE time (after the adapter's
# normalize, so ``WIRE_KEYS`` — the adapter output contract — is unchanged and its equality tests
# still hold). They are present only when the lane-attest key is resolvable at ingest. Every
# envelope CONSUMER (journal put, drain, local store/lane) must TOLERATE their presence and carry
# them verbatim; they are strings (no Decimal). They are deliberately NOT in ``WIRE_KEYS``.
OPTIONAL_ATTEST_KEYS = ("attest", "attest_ver", "payload_sha256")
