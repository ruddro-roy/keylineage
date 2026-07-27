# Rehearsal architecture

Status: working additive compatibility-view slice, July 27, 2026

```mermaid
flowchart LR
    CHANGE["Rename request"] --> READ["Agent Context reads"]
    READ --> GATE["Completeness and target gate"]
    GATE --> POLICY["Deterministic risk"]
    POLICY --> PACKET["Seven-file compatibility packet"]
    PACKET --> PAUSE["Frozen packet: PLANNED"]
    PAUSE --> APPROVAL["Claimed DataHub owner"]
    APPROVAL --> REFRESH["Fresh context and packet digests"]
    REFRESH --> VERIFY["Query, live-view, and rollback rehearsal"]
    VERIFY --> WRITE["Optional DataHub Decision write"]
    WRITE --> REREAD["Fresh reads, then verified tag"]
```

No step emits or executes a destructive table change. The contract artifact is
a blocked prerequisite checklist.

## Module boundaries

| Module | Owns |
|---|---|
| `rehearsal.domain` | Strict requests, catalog evidence, decisions, approvals, verification, and results |
| `rehearsal.context` | Live Agent Context reads and explicit packaged-fixture loading |
| `rehearsal.policy` | Completeness, blocking, and risk rules without model confidence |
| `rehearsal.compiler` | DataHub relation binding, compatibility view, seven review artifacts, and packet digest |
| `rehearsal.verifier` | SQL shape validation, full-schema sandbox, query replay, write visibility, hashes, and view rollback |
| `rehearsal.service` | Read, plan, pause, owner check, refresh, verify, and proof sequence |
| `rehearsal.writeback` | Decision-first write, fresh confirmation, verified tag, and final confirmation |
| `rehearsal.api` | Loopback run manager, real event ledger, approval transition, and allowlisted artifact reads |
| `rehearsal.cli` | Packaged fixture, live compile, and local client entry points |
| `ui` | Real-time local client with a captured-evidence static fallback |

Policy, compiler, and verifier do not import DataHub. Live DataHub integrations
implement typed boundaries, so fixture tests remain isolated and deterministic
apart from recorded run time.

## Relation and code boundary

The compiler derives the governed relation from the canonical DataHub dataset
URN. The request's `repository_model` must equal that relation's leaf name.
Postgres schema, table, field, and impacted-column identifiers are validated and
quoted before code generation.

For the included request, Rehearsal creates a uniquely named view in the same
schema as `analytics.customer_orders`. The view selects every source field and
adds `customer_id AS account_id`. It does not add a physical column, backfill
data, install a dual-write trigger, or mutate constraints and indexes.

The packet contains exactly seven review artifacts:

| Artifact | Purpose |
|---|---|
| `01-expand.sql` | Create or replace the additive compatibility view |
| `02-consumer-migration.md` | Lineage-aware consumer checklist |
| `03-contract-gate.md` | Non-executable prerequisites for a separately reviewed destructive change |
| `model.sql` | Read-only dbt-compatible view query |
| `schema.yml` | Compatibility model documentation and tests |
| `pull-request.md` | Context-bound review narrative and proof requirements |
| `rollback.sql` | Drop only the compatibility view |

`proof.json` is evidence about the packet, not an eighth review artifact.

## Frozen evidence and approval

The context digest is canonical JSON over decision-relevant DataHub metadata and
excludes collection time. The packet digest binds:

- the full request, including DataHub asset and repository target;
- the context digest;
- the deterministic policy result; and
- the sorted paths, sizes, and SHA-256 hashes of all seven artifacts.

Planning writes the packet and a `PLANNED` proof before approval. The local
approval transition accepts a claimed URN only when it is present in the frozen
DataHub owner set. Execution then recollects context and recompiles the packet;
either digest changing blocks the run.

This is not identity authentication. The bundled client binds to loopback and
keeps runs in memory. A remote service requires SSO subject-to-owner mapping,
durable state, authorization policy, and restart reconciliation.

## Executable semantic rehearsal

The verifier:

1. requires exactly the seven expected files;
2. parses the view, model, and rollback SQL and rejects unexpected relations or
   mutating query shapes;
3. creates all DataHub-returned columns in a bounded SQLite semantic model;
4. executes the compatibility view and confirms its ordered columns;
5. confirms `model.sql` returns the same rows as the view;
6. replays each usable DataHub query against the governed source and a bounded
   source-to-alias rewrite;
7. when no query example exists, records and runs a structural probe instead;
8. inserts a second source row and proves the live view exposes both names;
9. executes rollback; and
10. proves only the view disappeared while the source schema and both rows
    remained.

SQLite is intentionally a bounded semantic environment. It does not prove
Postgres deployment permissions, optimizer behavior, indexes, production
workload performance, constraint equivalence, or writer migration.

## Evidence modes

### Packaged fixture

The fixture request and context live under `rehearsal.resources` and ship in the
wheel. Fixture mode produces real compiler and verifier events but performs no
DataHub network read or write. Its proof must keep write operations empty and
fresh catalog read false.

### Live DataHub

Live mode uses Agent Context Kit for schema, ownership, governance, lineage,
assertions, and query evidence. It never falls back to the packaged fixture.
After approval and verification, write-back saves the exact Decision proof,
confirms its durable content with a fresh client, applies the verified tag, and
uses another fresh client to confirm the asset and Decision.

Fresh clients provide independent read-back sessions. They are not presented as
a separate mutation-disabled credential boundary.

### Captured replay

The static build reads the proof and artifacts under `ui/public`. GitHub Pages
can therefore inspect captured evidence without an API. Static controls cannot
start a run, record approval, or mutate DataHub.

## Local API state

The FastAPI client creates a unique run directory, executes work through
background tasks, exposes timestamped service-boundary events, and allows reads
only for artifact paths listed in the frozen proof. Runs and approval state are
in memory and are lost when the process restarts. The server accepts only
`127.0.0.1` or `localhost` binds.

## Current limitations

- Only Postgres-style `RENAME_COLUMN` requests are supported. `DROP_COLUMN` and
  `CHANGE_TYPE` block.
- Dataset names must resolve to `table` or `schema.table` identifiers.
- Query replay is limited to supported read-only SQL over the governed source;
  no query examples produces an explicitly labeled structural probe.
- The compiler creates only an additive compatibility view. It does not perform
  a physical rename or destructive contract phase.
- Claimed owner membership is checked, but human identity is not authenticated.
- The bundled API is loopback-only, in-memory, and unsuitable as a remote
  multi-user service without SSO and durable state.
