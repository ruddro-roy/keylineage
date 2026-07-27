# Project-origin and dependency disclosure

KeyLineage was created on July 26, 2026 during the Build with DataHub
submission period. It is a new repository and application, not a renamed
continuation of Sindook or another pre-existing product.

## New KeyLineage work

The following work was created in this repository during the submission
period:

- typed remediation events, DataHub context, decisions, and evidence
- deterministic fast, deep, and block policy
- Agent Context Kit entity and lineage adapter
- DataHub-to-policy normalization bridge
- explicit approval and application orchestration service
- cryptographic backend protocol and Sindook adapter
- result verification and display timeline
- Agent Context Kit tags, properties, description, and Document writeback
- post-write DataHub re-read
- reproducible synthetic DataHub overlay and encrypted fixture
- CLI, tests, documentation, judge guide, and sample output

The end-to-end offboarding path was live-tested against DataHub OSS 1.6.0 and
a clean build of the pinned Sindook commit. The captured result is
[`demo/sample-output.json`](demo/sample-output.json).

## Pre-existing dependencies

| Dependency | Pin | License | Source | KeyLineage use |
|---|---|---|---|---|
| DataHub OSS | `1.6.0` | Apache-2.0 | <https://github.com/datahub-project/datahub> | Local metadata graph and UI |
| DataHub Agent Context Kit | `1.6.0.15` | Apache-2.0 | <https://github.com/datahub-project/datahub> | Entity, lineage, mutation, and Document tools |
| `acryl-datahub[datahub-rest]` | `1.6.0.6` | Apache-2.0 | <https://github.com/datahub-project/datahub> | SDK version resolved for the pinned Agent Context Kit |
| DataHub quickstart CLI | `1.6.0.15` | Apache-2.0 | <https://github.com/datahub-project/datahub> | Starts the pinned OSS 1.6.0 stack |
| Sindook | `4eea7d5e86bf54afe3390d91bf74d23622fc7371` (`0.4.0`) | Apache-2.0 | <https://github.com/ruddro-roy/sindook> | Executes the real recipient update and verification commands |

Sindook is a separately licensed dependency. KeyLineage does not present its
cryptographic format or commands as new competition work. KeyLineage adds the
DataHub context, policy, approval, orchestration, verification contract,
writeback, CLI, and judge experience around that dependency.

The generated Sindook source checkout, binary, identities, encrypted target,
and runtime state live under ignored `.tools/` and `.keylineage/` directories.
They are built locally by `make demo-setup` and are not committed or
distributed as KeyLineage source.

## Submission boundary

The working competition path is routine employee offboarding for one synthetic
controlled asset. Additional incident types, a durable multi-worker journal,
and a hosted judge interface remain future work. The project does not claim
that updating the current controlled copy removes historic copies or previously
exported plaintext.

Machine-readable versions and the live-demo result are recorded in
[`tools.lock.json`](tools.lock.json). KeyLineage itself is Apache-2.0 licensed;
external dependencies retain their own licenses.
