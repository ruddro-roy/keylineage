# Rehearsal judge guide

Category: **Metadata-Aware Code Generation & Development**

Rehearsal turns a proposed column rename into a DataHub-bound additive
compatibility view, pauses for an accountable owner claim, and proves query
compatibility, ongoing source visibility, and view rollback. It never changes
or drops the governed source table.

## The gap it closes

| Common approach | Where it stops | What Rehearsal adds |
|---|---|---|
| Lineage or blast-radius agent | Explains what might break | Compiles the additive compatibility layer for the exact governed relation |
| Generic SQL or dbt generator | Produces plausible code | Binds code to frozen DataHub evidence, owner approval, and artifact hashes |
| Migration checklist | Describes tests and rollback | Executes catalog-query replay, a post-view source write, and view rollback |
| Autonomous repair loop | Optimizes for completing a change | Keeps destructive contract work blocked until separate production evidence exists |

The reviewable object is not a chat answer or dashboard. It is a seven-file
packet plus machine-readable proof that can become a repository check for data
platform teams.

## Quick fixture evaluation

Requirements: Python 3.11 or 3.12, `uv`, and Node.js `^20.19.0` or
`>=22.12.0`.

```bash
make install
make release-check
make client-fixture
```

Open <http://127.0.0.1:8787> and:

1. click **Run rehearsal**;
2. watch the real activity ledger stop at `PLANNED`;
3. inspect the risk reasons, lineage evidence, packet digest, and seven files;
4. click **Approve frozen packet**; and
5. confirm verification completes and the source-preserving rollback passes.

The fixture is versioned synthetic evidence packaged with Rehearsal. It does
not contact DataHub and its proof correctly records no catalog write-back.

Open `examples/customer-id-rename/proof.json` and confirm:

- the fixture risk is `HIGH` because its declared context contains PII,
  key-field, Tier-0, query, and three-consumer signals;
- approval is by a URN in the frozen owner set and binds both context and packet
  digests;
- exactly seven review artifacts have SHA-256 hashes;
- `03-contract-gate.md` is non-executable and `contract_executed` is false;
- the fixture's DataHub query example was replayed against source and
  compatibility view;
- a second source write became visible through the live view; and
- rollback removed only the view and preserved the source table and rows.

## Live DataHub evaluation

```bash
make datahub-up
make datahub-demo
make client-live
```

The loader creates a synthetic graph in a real local DataHub OSS instance. The
client then uses live Agent Context Kit and DataHub SDK operations:

1. `get_entities`
2. `list_schema_fields`
3. column-scoped `get_lineage`
4. `get_dataset_assertions`
5. `get_dataset_queries`
6. `save_document`
7. fresh-session `get_entities` for the Decision
8. `add_tags`
9. a second fresh-session `get_entities` for the asset and Decision

Disconnect DataHub and the live path blocks. Remove the owner, make schema or
lineage incomplete, introduce a failing assertion, change the frozen context or
packet, or submit a non-owner URN and it blocks. No DataHub mutation occurs
before owner approval and successful verification.

Live proof records only the metadata DataHub actually returned. When DataHub
returns zero query examples or asset-level lineage, the proof and interface say
that explicitly instead of borrowing richer fixture claims.

Stop the environment after evaluation:

```bash
make datahub-down
```

## Static review

Public review: <https://ruddro-roy.github.io/rehearsal-datahub/>

```bash
make ui-preview
```

The preview and GitHub Pages deployment replay captured proof and artifacts.
They have no API and cannot run the agent or write to DataHub. Use
`make client-fixture` or `make client-live` for real-time execution.

## Three-minute video path

1. In DataHub, show the governed source and downstream graph.
2. In the live client, click **Run rehearsal** and show each runtime event as it
   happens.
3. Pause at approval and inspect the exact packet digest plus the seven
   artifacts, especially the additive view and blocked contract gate.
4. Approve using the owner present in the frozen DataHub evidence.
5. Show actual query replay count, new source-write visibility, source-preserving
   view rollback, and `contract_executed: false`.
6. Refresh DataHub and show the Decision proof and verified tag.
7. Close with the concrete distinction: impact analysis explains risk;
   Rehearsal also emits the compatibility packet and evidence needed to review
   it.

## Security and product boundary

The local approval checks that a claimed URN belongs to the frozen DataHub
owner set. It does not authenticate the human. The server binds to loopback
only. Any remote use requires SSO that maps the authenticated subject to the
DataHub owner, durable run state, and deployment-grade authorization.

The SQLite run is semantic evidence, not a production warehouse test.
Rehearsal does not execute destructive migration SQL. All bundled data and
identities are synthetic. The repository is Apache-2.0 licensed.
