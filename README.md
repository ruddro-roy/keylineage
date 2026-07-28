# Rehearsal

### Ship the compatibility layer only after its rollback has actually run.

Rehearsal is a DataHub-native compiler for proposed column renames. It turns
catalog evidence into an owner-gated, additive compatibility view and a
reviewable proof packet. It does not alter, rename, or drop the governed source
table.

The project targets the DataHub hackathon's **Agents That Do Real Work**
category: it reads governed context from DataHub, executes a reversible schema
change rehearsal, and writes verified decision evidence back to DataHub.

## What the working slice does

The included request proposes `customer_id` to `account_id` for
`analytics.customer_orders`. Rehearsal:

1. reads schema, ownership, governance, column-scoped lineage, assertions, and
   query examples through DataHub Agent Context Kit;
2. blocks incomplete or unsafe context and calculates deterministic risk;
3. compiles a uniquely named compatibility view that retains every source
   column and adds `customer_id AS account_id`;
4. freezes the request, context, policy result, and seven artifact hashes into
   a packet digest;
5. pauses before verification when owner approval is required;
6. refreshes the context, replays available DataHub queries in an isolated
   semantic rehearsal, inserts a new source row, and proves the live view sees
   it;
7. executes rollback by removing only the compatibility view and confirms the
   source relation and rows remain; and
8. in live mode, writes the exact Decision proof to DataHub, confirms it in a
   fresh session, applies the verified tag, and confirms both objects again.

The output contains seven review artifacts plus `proof.json`:

```text
01-expand.sql
02-consumer-migration.md
03-contract-gate.md
model.sql
pull-request.md
rollback.sql
schema.yml
proof.json
```

`03-contract-gate.md` is deliberately non-executable. It lists the writer,
constraint, index, consumer, workload, and data-preserving rollback evidence a
separate destructive change would need. Rehearsal never emits destructive
contract SQL.

## Three evidence modes

| Mode | Evidence source | Catalog writes | Intended use |
|---|---|---|---|
| Packaged fixture | Versioned synthetic JSON inside the Python package | None | Reproducible evaluation and tests |
| Live | The configured DataHub instance through Agent Context Kit | After approval only | Actual catalog integration |
| Captured replay | A previously generated proof and artifacts in `ui/public` | None | Static GitHub Pages review |

The fixture is synthetic and must not be presented as a live DataHub read. The
bundled DataHub loader also creates synthetic entities, but the subsequent live
run really reads and writes the running DataHub instance. Live mode never falls
back to fixture evidence.

If live DataHub supplies no query examples, the proof says so and records a
structural compatibility probe instead. It does not claim that real consumer
queries were replayed.

## Requirements

- Python 3.11 or 3.12
- [`uv`](https://docs.astral.sh/uv/) 0.11 or newer
- Node.js `^20.19.0` or `>=22.12.0`, plus npm, for the interface
- Docker only for the local live DataHub path

CI uses Python 3.11 and 3.12, Node.js 24, and the committed lockfiles.

## Quick evaluation

```bash
git clone https://github.com/ruddro-roy/rehearsal-datahub.git
cd rehearsal-datahub
make install
make release-check
```

`make release-check` runs formatting and lint checks, strict mypy, the test and
coverage gate, Python distribution builds, a packaged-fixture smoke run, and
the production React build. It does not start Docker.

To regenerate the repository fixture packet:

```bash
make demo
```

Open `examples/customer-id-rename/proof.json`. Fixture completion proves the
packaged deterministic logic ran against the declared synthetic context. Its
`datahub_writeback.operations` remains empty and
`fresh_read_verified` remains false.

## Run the real local client

For a local client run backed by the packaged deterministic fixture:

```bash
make client-fixture
```

Open <http://127.0.0.1:8787>, click **Run rehearsal**, inspect the frozen packet,
then click **Approve frozen packet**. The activity ledger is populated by actual
service boundaries. The fixture client does not contact or mutate DataHub.

For frontend development, use two terminals:

```bash
# terminal 1
make api-fixture

# terminal 2
make ui-dev
```

Open <http://127.0.0.1:5173>. Vite proxies `/api` to the loopback API on port
8787.

## Run against live DataHub

Start and populate the pinned local DataHub OSS environment:

```bash
make datahub-up
make datahub-demo
make client-live
```

Open <http://127.0.0.1:8787>. The first click reads live catalog context and
stops at `PLANNED` for this high-risk fixture graph. Approval unlocks context
refresh, executable semantic verification, Decision write-back, and the
verified tag.

For an existing DataHub deployment, set `DATAHUB_SERVER` and, when required,
`DATAHUB_TOKEN` in an untracked environment before `make client-live`. Remote
DataHub connections require HTTPS. Rehearsal binds the exact proof to a
deterministic Decision URN. The pinned Agent Context tool treats that URN as an
update, so the live Make targets default `SAVE_DOCUMENT_RESTRICT_UPDATES=false`.
Use a DataHub identity whose server-side permissions are limited to the proof
documents and verified tag; set the variable explicitly to override the local
default.

The CLI path remains available:

```bash
uv run rehearsal compile demo/rehearsal/change-request.yaml \
  --output rehearsal-output \
  --no-write-back
```

Without `--approve`, a high-risk run exits at `PLANNED` and performs no
verification or write-back. `make live-demo` is a maintainer smoke command for
the synthetic local graph: it supplies that graph's declared owner URN and
enables write-back.

Stop the local DataHub environment with:

```bash
make datahub-down
```

## Static judge interface

Public review: <https://ruddro-roy.github.io/rehearsal-datahub/>

```bash
make ui-preview
```

Open <http://127.0.0.1:4173>. This serves captured evidence only. The GitHub
Pages workflow publishes the same static mode, so its controls inspect captured
proof and cannot execute a new run or mutate DataHub.

## Approval and authentication boundary

The local client accepts an owner URN from the frozen proof and verifies that it
belongs to the DataHub owner set. This is an authorization consistency check,
not human authentication. The bundled server intentionally binds only to
loopback.

A remote deployment must sit behind organizational SSO, map the authenticated
subject to a DataHub owner URN, and add durable run storage and deployment-grade
authorization. Do not expose the bundled local API directly to a network.

## Safety boundaries

Rehearsal blocks when:

- the request is not a Postgres column rename;
- the DataHub dataset URN and repository relation do not match;
- a catalog-derived identifier is unsafe;
- the source field is absent or the target already exists;
- ownership, schema, or lineage evidence is incomplete;
- a baseline assertion is failing;
- the claimed approver is not in the frozen DataHub owner set;
- context or packet digest changes after planning;
- generated SQL references an unexpected relation or is destructive;
- available DataHub query replay, structural fallback, live-view write check,
  artifact hashes, or view rollback fails.

SQLite provides a bounded semantic rehearsal, not proof about a production
warehouse. Rehearsal intentionally stops before a destructive contract change.
It does not prove writer migration, warehouse constraints, index behavior,
production workload performance, or data-preserving rollback after target-only
writes.

## Product direction

Impact tools usually stop at a blast-radius report, while generic generators
emit code without catalog-bound proof. Rehearsal's product wedge is the
reviewable unit between them: an additive compatibility packet, frozen owner
gate, executable evidence, and DataHub write-back. A future commercial surface
can sell this as a required GitHub check for every governed schema change,
with policy packs and audit retention for platform teams. That hosted
integration is not included in this open-source release.

See [JUDGES.md](JUDGES.md), [ARCHITECTURE.md](ARCHITECTURE.md),
[SECURITY.md](SECURITY.md), and [DISCLOSURE.md](DISCLOSURE.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
