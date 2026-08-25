# banga (방아) — a two-tier event-queue engine

**TL;DR**: banga is a two-tier event queue named after the Korean watermill (방아) — events
flow in like water and the mill does its work whether or not anyone is standing at it. The
**server tier** (Lambda + SQS + DynamoDB) is persistence only: it captures webhook events
while your machine is away and never processes them. The **local tier** is the universal
processing seam: a crash-safe append-only JSONL journal + status index (fsync-first),
per-`(source, kind)` coalescing (GROUP together vs BATCH-collapse-to-latest), and a
peek/consume contract on top. The engine is generic; every deployment ("instance") wires
its own lanes, sources, and policies.

`386 tests passing · offline by construction (no network, no AWS calls in any test)`

## Architecture

| Tier | Substrate | Job | Modules |
|---|---|---|---|
| **Server (capture)** | Lambda Function URL → SQS (+DLQ) → Lambda → DynamoDB | Verify + normalize + journal inbound events durably while the local machine is away. Persistence ONLY — no processing. | `src/ingest/` (registry + per-source adapters), `src/journal/` (shape-aware idempotent put), `template.yaml` (one SAM template, per-stack parameters) |
| **Local (processing seam)** | Append-only JSONL lane + JSON status index, mode 0600 | Drain the journal into a durable local lane, then coalesce / route / census / emit against it. | `local/` — `store` (lane primitives), `drain` (one bounded pass), `coalesce` (pure policy), `routing` (typed-inbox lifecycle), `screener` (peek-only census), `exemplars` (one sample per class), `emit` (local producer seam) |

Event path, end to end:

```
webhook ──> ingest (verify + normalize + ATTEST stamp) ──> SQS ──> journal ──> DynamoDB
                                                                       │
              local lane (JSONL + index, fsync-first) <── drain ───────┘
                │
                ├── coalesce   per-(source, kind): group_by | collapse_latest_by | passthrough
                ├── screener   read-only whole-journal census + routing lifecycle
                └── consumer   peek(pending) -> act -> set status consumed/handled
```

Source adapters shipped: **slack** (v0 signature + scope-qualifying journal path),
**github** (X-Hub-Signature-256), **linear** (Linear-Signature + replay window),
**telegram** (setWebhook secret token; a second `telegram-ops` bot route shows the
one-line-per-source pattern), **dooray** (capability-URL token + project allow-list), and a
scheduled **sheetpoll** (Google Sheet change fingerprinting through the same enqueue choke
point). Adding a source is one registry line + one pure adapter module.

## Engine vs instance

This repo is the **engine** — generic, instance-free. An **instance** is a deployment that
wires its own concerns and keeps them in its own repo:

* which stack name / SSM parameter names the SAM template deploys with (all parameters,
  never values — secrets are created out-of-band and referenced by NAME only);
* where its local lane directory lives (`instance-config.yaml`: `lane_dir`,
  `journal_table_name`, `coalesce_policy_path`, `routing_path`, `exemplars_dir`);
* its coalescing policy and typed-inbox routing table;
* its drain cadence (the engine's drain is deliberately INERT: one bounded pass per
  invocation, no scheduler included).

Lanes stay federated: one instance's lane is never pooled with another's.

## Design rationale

* **Crash-safety over cleverness.** The lane append is fsync'd BEFORE the server row is
  marked consumed, so an event is at worst re-synced, never lost; every rewrite is
  tmp + fsync + atomic rename; exemplar capture is `os.link` first-arrival-wins.
* **Clean queue.** Adapters verify + normalize + enqueue, nothing more. Dedup and
  coalescing belong to the consumer, driven by the envelope's `dedup_key` /
  `idempotency_key` — the queue holds no processing state.
* **Fail-closed at the front door, fail-open for extras.** An unwired source 404s, an
  unprovisioned secret 401s — never an unhandled 500 on a public Function URL. The
  optional ATTEST provenance stamp is best-effort at ingest and fail-closed at the
  consumer.
* **Bounded work everywhere.** Drain pages, compaction prunes, and censuses all do one
  measured pass and stop; nothing loops until empty.
* **No-network tests.** Every boundary (SQS, SSM, DynamoDB, Slack, Sheets) is injectable;
  the whole suite runs offline: `pytest -q` with `pytest`, `hypothesis`, `boto3`, `pyyaml`
  installed (e.g. `uv run --no-project --with pytest --with hypothesis --with boto3
  --with pyyaml python -m pytest -q`).

## Provenance

Public extraction of a private production repo. The engine code and its tests are carried
over; instance wiring, deployment configs, and operational runbooks are not included, and
example identifiers (tenant ids, domains, bot names, lane names) are synthetic.
