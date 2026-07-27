# Project-origin and dependency disclosure

This submission originated as a KeyLineage exploration and pivoted on July 27,
2026 to Rehearsal; only Rehearsal code, artifacts, and documentation ship in
this repository.

## New Rehearsal work

- strict schema-change, context, policy, approval, artifact, and proof contracts;
- Agent Context reads for schema, column lineage, governance, assertions, and
  known queries;
- deterministic context completeness and risk gates;
- additive compatibility-view compiler for column renames;
- full-schema query replay, live-view write checks, and executed view rollback;
- request, context, decision, and artifact-bound owner approval;
- stable DataHub Decision writeback, verified tag, and fresh-session read;
- replay-safe synthetic DataHub graph, CLI, tests, examples, and judge guide.

## Dependencies

| Dependency | Pin | License | Use |
|---|---|---|---|
| DataHub OSS | `1.6.0` | Apache-2.0 | Local metadata graph and judge UI |
| DataHub Agent Context Kit | `1.6.0.15` | Apache-2.0 | Read and write tool surface |
| `acryl-datahub[datahub-rest]` | `1.6.0.6` | Apache-2.0 | SDK and replay-safe graph loader |
| SQLGlot | `28.10.1` | MIT | Dialect-aware SQL parsing |
| SQLite | Python runtime | Public domain | Disposable executable rehearsal |
| Pydantic, Typer, PyYAML | See `uv.lock` | Upstream licenses | Contracts, CLI, and YAML output |

All included data, owners, queries, and lineage are synthetic. Rehearsal does
not claim that generated code is authorized for production merely because it
passed a local sandbox. The product emits a non-executable contract gate rather
than destructive contract SQL.
