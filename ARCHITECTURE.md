# KeyLineage architecture

Status: working hackathon vertical slice, July 27, 2026

KeyLineage is a Python modular monolith. DataHub supplies operational context
and receives the verified result; deterministic application code owns the
decision and workflow; a backend adapter owns the cryptographic change.

```mermaid
flowchart LR
    EVENT["Offboarding event"] --> CONTEXT["Agent Context Kit read"]
    CONTEXT --> DATAHUB["DataHub OSS"]
    CONTEXT --> POLICY["Deterministic policy"]
    POLICY --> PLAN["Frozen backend plan"]
    PLAN --> APPROVAL["Explicit approval"]
    APPROVAL --> ACTION["Sindook recipient update"]
    ACTION --> VERIFY["Four verification assertions"]
    VERIFY --> WRITEBACK["Agent Context Kit writeback"]
    WRITEBACK --> DATAHUB
    DATAHUB --> REREAD["Fresh state read"]
```

## Implemented boundaries

| Module | Responsibility |
|---|---|
| `keylineage.domain` | Typed events, DataHub-derived context, decisions, and evidence |
| `keylineage.policy` | Chooses `FAST_REWRAP`, `DEEP_ROTATE`, or `BLOCK` deterministically |
| `keylineage.datahub` | Reads bounded entity and lineage context and writes verified state |
| `keylineage.backends` | Plans, executes, and verifies a backend-specific change |
| `keylineage.application` | Enforces the approval and read-plan-act-verify-write sequence |
| `keylineage.demo_runtime` | Loads the generated local Sindook manifest |
| `keylineage.cli` | Presents planning and the complete judge-facing offboarding run |

Dependencies point inward: domain and policy code do not import DataHub or a
concrete backend. The application service depends on typed protocols, so a
future metadata system or cryptographic backend can be added without changing
the policy model.

## DataHub path

The live demo uses these Agent Context Kit operations:

- `get_entities` for the controlled asset, owners, domain, and tags
- `get_lineage` in both directions for the blast radius
- `add_tags` for the verified and remediated states
- `add_structured_properties` for run, mode, generation, and plan state
- `update_description` for the current asset summary
- `save_document` for the linked remediation Decision

The final step performs another entity and lineage read. Completion is shown
only when the newly written verified tag is visible in that fresh snapshot.

## Working state sequence

```text
DATAHUB_CONTEXT
  -> DECISION
  -> BACKEND_PLAN
  -> APPROVAL
  -> EXECUTION
  -> VERIFICATION
  -> DATAHUB_WRITEBACK
```

Without approval, the run stops at `AWAITING_APPROVAL`. If policy context is
insufficient, it returns `BLOCKED`. If verification fails, it returns
`VERIFICATION_FAILED` and skips DataHub writeback. A successful local run
returns `COMPLETED` with display-ready evidence for every stage.

## Demonstration scope

The competition build intentionally proves one complete routine-offboarding
path before adding breadth. The current local CLI run is a single-process
workflow; a durable multi-worker journal, hosted interface, and additional
metadata-platform adapters are later product milestones.

See [`JUDGES.md`](JUDGES.md) for the executable evaluation path and
[`DISCLOSURE.md`](DISCLOSURE.md) for the new-work boundary.
