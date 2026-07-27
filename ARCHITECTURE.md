# KeyLineage architecture

Status: Day 0 baseline
Decision date: July 26, 2026

KeyLineage's target product is a DataHub-native agent that plans, executes, and
verifies lineage-aware cryptographic key remediation. The intended deployment
shape is a Python modular monolith. The complete control loop described below
is a target design, not the current repository state.

The initial build deliberately excludes an LLM and a KeyLineage React
application. Those surfaces do not improve the safety-critical control loop.
Deterministic offline and live-context planners plus typed adapters reduce
integration risk while preserving a clean path to a judge UI and
natural-language event intake later.
DataHub's own frontend remains an external dependency of the local OSS stack.

## Current implementation status

Implemented and tested now:

- typed event, context, decision, and deterministic policy models
- an offline fixture planner exposed as `keylineage plan EVENT CONTEXT`
- a live read-only DataHub planning path exposed as
  `keylineage datahub plan EVENT CONTEXT`
- a read-only `DataHubContextAdapter`, including a direct live collection test
- a defensive Sindook Path B adapter library with typed plans, execution
  controls, candidate checks, committed-copy verification, and focused tests
- dependency audits, safety documentation, and test fixtures
- a passing Python 3.11 gate: 184 tests, 87.77% branch coverage, Ruff format and
  check, and strict mypy

Not implemented or wired into a product control loop yet:

- application service and orchestration state machine
- approval records or approval enforcement
- SQLite run journal, restart reconciliation, and application idempotency
- trusted runtime backend-evidence wiring for the planning commands
- execution orchestration that connects planning to the Sindook adapter
- SOPS adapter
- receipts or receipt chaining
- DataHub remediation writeback
- a complete end-to-end remediation run

## Target runtime view

The diagram is the intended modular-monolith control plane. Only the domain and
policy core, offline planner, live read-only DataHub planning path, DataHub
adapter, and Sindook adapter library are implemented today.

```mermaid
flowchart LR
    EVENT["Typed remediation event"] --> CLI["keylineage CLI"]
    CLI --> APP["Application service and state machine"]
    APP --> CONTEXT["DataHub context adapter"]
    CONTEXT <--> DH["DataHub OSS 1.6.0"]
    APP --> POLICY["Deterministic policy and impact engine"]
    POLICY --> PLAN["Immutable plan and digest"]
    PLAN --> GATE["Approval gate"]
    GATE --> BACKEND["RotationBackend port"]
    BACKEND --> SINDOOK["Sindook Path B adapter"]
    BACKEND --> SOPS["SOPS fallback adapter"]
    SINDOOK --> VERIFY["Independent verifier"]
    SOPS --> VERIFY
    VERIFY --> RECEIPT["Redacted receipt"]
    RECEIPT --> WRITEBACK["DataHub writeback adapter"]
    WRITEBACK --> DH
    APP <--> DB["SQLite run journal"]
```

The repository, Python package, CLI command, and Docker Compose project are all
named `keylineage`.

## Target module boundaries

The dependency direction is inward. Domain code has no dependency on DataHub,
subprocesses, SQLite, HTTP, or a model provider.

| Layer | Target responsibility | Current status |
|---|---|---|
| `domain` | Typed events, normalized context, decisions, policy, plans, approvals, assertions, receipts, states | Event, context, decision, and policy foundation implemented; full plan, approval, receipt, and run-state domain remains incomplete |
| `application` | Use cases, state transitions, idempotency, transaction boundaries | Not implemented |
| `ports` | Protocols for metadata, backend execution, verification, persistence, clock, and hashing | Backend protocol implemented; other ports remain partial or absent |
| `adapters` | DataHub, Sindook, SOPS, SQLite, subprocess, and later HTTP implementations | Read-only DataHub and defensive Sindook adapters implemented; SOPS, SQLite, writeback, and HTTP adapters absent |
| `interfaces` | CLI first; FastAPI and web UI later | Offline and live DataHub planning commands implemented; execution CLI absent |

The target is a modular monolith, not a distributed system. Planning, approval,
execution, verification, and writeback should remain one deployable unit until
scale or failure isolation provides evidence for a split. This deployment has
not yet been assembled.

## Target control loop

The proposed run states are:

```text
RECEIVED
  -> CONTEXT_COLLECTED
  -> PLANNED
  -> AWAITING_APPROVAL
  -> APPROVED
  -> EXECUTING
  -> EXECUTED
  -> VERIFYING
  -> VERIFIED
  -> WRITING_BACK
  -> COMPLETED
```

`BLOCKED`, `FAILED_RETRYABLE`, `FAILED_FINAL`, and `VERIFICATION_FAILED` are
proposed explicit outcomes. The future orchestrator must never convert a
backend exit code of zero directly into `VERIFIED`.

The target design appends every transition to SQLite in the same transaction as
the current state. It derives an idempotency key from the event ID, target
identity, plan digest, and operation category, then reconciles the journal and
backend state after restart. None of this application persistence or restart
logic is implemented yet.

## Current policy and target approval integrity

The implemented deterministic policy chooses `FAST_REWRAP`, `DEEP_ROTATE`, or
`BLOCK` from typed event, context, and optional trusted backend evidence.

`keylineage plan EVENT CONTEXT` is explicitly an offline-fixture command. It
overrides caller-supplied catalog provenance, clears the catalog collection
time, and forces `lineage_is_complete=false`. The decision therefore blocks;
an offline file cannot authorize remediation.

`keylineage datahub plan EVENT CONTEXT` collects one live, bounded DataHub
snapshot for the context asset. The bridge replaces catalog-controlled name,
owner, domain, tag, glossary, upstream, downstream, provenance, collection
time, and lineage-completeness fields while retaining non-catalog
cryptographic and legal context. The resulting upstream and downstream counts,
context source, and completeness are carried into `DecisionEvidence`; the
normalized context and CLI output record live provenance and collection time.
Incomplete lineage blocks with `INCOMPLETE_LINEAGE`.

Backend trust evidence is not accepted from context YAML. Valid runtime
`BackendTrustEvidence` must match the configured backend, the DataHub
`asset_urn`, and the backend `target_id`. Neither planning command currently
obtains that evidence from the Sindook adapter or another runtime source. Every
CLI plan therefore blocks with `BACKEND_VERIFICATION_UNAVAILABLE`, including a
complete live DataHub plan. This is intentional fail-closed behavior, not an
end-to-end execution path.

The application-level target plan digest is SHA-256 over canonical JSON
containing at least:

```text
event_id
context_snapshot_hash
policy_version
asset_urns
remediation_mode
backend
target_generation
approvals_required
residual_risks
```

The future approval service must bind actor, timestamp, scope, and policy
version to that exact digest and invalidate approval after a plan change.
Approval storage and enforcement are not implemented. The Sindook adapter does
already bind and verify its own canonical backend plan and executable evidence;
that is not a substitute for application approval.

## DataHub boundary

In the target product, successful verification is written back to DataHub as
durable metadata. Currently DataHub is in the planning decision path through
the live CLI command, and the `DataHubContextAdapter` has passed live collection
tests. The adapter remains read-only and remediation writeback is not
implemented.

The pinned version relationship is intentionally explicit:

- DataHub OSS server: `1.6.0`
- Standalone `datahub` quickstart CLI: `acryl-datahub==1.6.0.15`
- Agent Context Kit: `datahub-agent-context==1.6.0.15`
- SDK resolved by that Agent Context Kit release:
  `acryl-datahub[datahub-rest]==1.6.0.6`

The standalone CLI and application SDK are different dependency roles and must
not be collapsed into one version pin.

The Agent Context Kit boundary has a live connection test against the pinned
local server. The complete `showcase-ecommerce` datapack loaded successfully on
a bounded retry. Search returned five showcase datasets; `get_entities`
returned `CUSTOMERS`; and `get_lineage` returned `upstream_total=1` with
`max_hops=2`. A reversible tag round trip on a synthetic showcase dataset also
passed: add, readback, remove, and absence-after-remove were all confirmed.

The KeyLineage `DataHubContextAdapter` also passed a direct live read after the
loader became idle. With `max_hops=2`, `max_results=25`, and a 60-second local
client timeout, `collect_asset` on the known Snowflake `CUSTOMERS` URN returned
the same URN and name, two upstream source results, thirteen downstream results,
and `is_truncated=false` in both directions. An earlier 20-second attempt timed
out while ingestion was active; that is retained as a local concurrency
finding, not treated as a missing API capability.

| Purpose | Exact surface |
|---|---|
| Bind a client for tool calls | `datahub_agent_context.context.DataHubContext` |
| Discover candidate assets | `datahub_agent_context.mcp_tools.search` |
| Read entities and schema | `get_entities`, `list_schema_fields` |
| Read blast radius | `get_lineage`, `get_lineage_paths_between` |
| Read operational evidence | `get_dataset_assertions`, `get_dataset_queries`, `search_documents` |
| Audited dependency mutation surfaces, not wired to KeyLineage writeback | `add_structured_properties`, `add_tags`, `remove_tags`, `update_description` |
| Target redacted report surface, not wired | `save_document` |

The live evidence proves connection, search, entity lookup, lineage lookup,
bounded KeyLineage adapter collection, and reversible tag mutation. It does not
yet prove structured-property, incident, description, or document writeback.
Incident operations or any capability not exposed by those functions will use
the pinned official DataHub GraphQL or REST client only after the local schema
is exercised. No untested write capability is claimed merely because a
function imports.

The resolved SDK currently labels its `datahub.sdk` surface experimental, so
all such imports remain isolated inside the DataHub adapter and contract-tested
before a version change.

Loopback development endpoints may use HTTP. `DataHubConnectionSettings`
requires HTTPS for every non-loopback URL and rejects URL userinfo. Event and
context YAML is preflighted as a stable regular non-symlink file, bounded to one
MiB before allocation and parsing, then checked again after the bounded read.

## Implemented Sindook port and target backend abstraction

The implemented Sindook adapter conforms to this contract. Future adapters are
expected to conform to it as well:

```python
class RotationBackend(Protocol):
    name: str

    async def capabilities(self) -> BackendCapabilities: ...
    async def inspect(self, target: BackendTarget) -> Inspection: ...
    async def plan(
        self,
        target: BackendTarget,
        requested: BackendChange,
        *,
        plan_digest: str | None = None,
    ) -> BackendPlan: ...
    async def execute(
        self, plan: BackendPlan, confirmation_token: str
    ) -> BackendResult: ...
    async def verify(
        self,
        before: Inspection,
        approved_plan: BackendPlan,
        result: BackendResult,
        assertions: list[VerificationAssertion],
    ) -> VerificationResult: ...
```

`BackendResult` is untrusted evidence, not an authentication boundary.
Verification requires the exact canonical `BackendPlan` approved by the
application. The adapter binds the before-inspection and result to that plan's
backend provenance, target, mode, generations, source digest, recipient
transition, key pins, and source payload evidence before it evaluates any
assertion. Result-only fields are recomputed from the committed target.

The initial preferred implementation is the Sindook Path B adapter pinned to
commit `4eea7d5e86bf54afe3390d91bf74d23622fc7371`. Sindook performs both fast
recipient rewrapping and deep data-key rotation, but mutation commands do not
emit structured JSON. KeyLineage therefore owns a small, defensive subprocess
adapter and never modifies Sindook's cryptographic construction.

SOPS `3.13.3` with age `1.3.1` passed a standalone capability audit for
encrypted structured files. No KeyLineage SOPS adapter exists yet. The audit
therefore establishes fallback feasibility, not a selectable runtime backend.

## Implemented Sindook process-execution boundary

The Sindook subprocess adapter library enforces these rules:

- every command executes a private exact-byte binary snapshot whose SHA-256,
  version, and commit match the configured pin
- argv execution with no shell interpolation
- canonical target resolution beneath an allowed root
- no secret material in argv, logs, receipts, or DataHub
- a minimal environment assembled from an allowlist
- closed stdin, bounded stdout and stderr, timeout, and process-group cleanup
- strict exit-code mapping and JSON schema validation where JSON exists
- a private same-directory output followed by candidate verification, sync, and
  durable atomic replacement
- a required change to the full ciphertext digest for every committed rotation
- a POSIX advisory lock on the target inode throughout execution
- source identity and digest revalidation immediately before replacement
- redaction before persistence or display

The implemented mutation argv is fixed:

```text
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -deep -o OUTPUT -f TARGET
```

The second form is used only for deep rotation. The executable path in that
invocation is the private attested snapshot, not the mutable configured binary.
Holding the inode lock plus source revalidation prevents two cooperating
KeyLineage executions from committing the same generation twice. POSIX
advisory locking does not block a non-cooperating writer; immediate
revalidation rejects detected changes but does not turn the lock into a
mandatory system-wide lock.

Every configured desired identity, including retained and recovery identities,
and every removed identity is required. The adapter privately snapshots each
identity, runs `pubkey` against that snapshot, and compares the derived key to
the public-key digest pinned in the plan. Before commit, every desired identity
must decrypt the candidate and every removed identity must fail.

The recorded Sindook checksum is for a local Darwin arm64 build from the pinned
commit. It is not a checksum for a published release artifact. Distribution
must either pin and verify a release artifact or build in a controlled pipeline
and record the resulting digest before execution is enabled.

## Implemented Sindook verification and target orchestration rule

The target verification contract has explicit assertions:

- the retained or new identity decrypts the current controlled copy
- the removed identity cannot decrypt the current controlled copy
- the recovery identity still decrypts
- fast rewrap preserves plaintext identity and does not rewrite payload data
  where the format supports that assertion
- deep rotation preserves plaintext identity while changing the encrypted
  payload or generation evidence
- the configured recipient transition matches the approved plan; complete
  active-set equality requires a backend that exposes recipient identities

The implemented Sindook adapter library uses `open -o -` only through a
bounded hash-only stdout consumer. It validates the exact expected byte count,
then converts the ephemeral raw digest into a domain-separated keyed
HMAC-SHA-256 under a protected 32-byte verifier key. Only the HMAC is serialized
in the plan and result; plaintext bytes and the raw plaintext digest are not
persisted. Its capability report is:

- authorized decrypt and backend validation: supported through `verify`
- removed-recipient failure: supported through an expected nonzero `verify`
- fast payload-region ciphertext preservation: bound into the plan and required
  before replacement
- deep payload-region ciphertext change: required before replacement
- full-object ciphertext change: required by result validation, candidate
  preflight, and committed-result verification
- deep plaintext identity preservation: pre-operation and candidate keyed HMAC
  evidence must match
- committed-copy re-verification: `verify(PAYLOAD_IDENTITY_PRESERVED)`
  independently recomputes the relevant FAST payload-region or DEEP plaintext
  HMAC evidence after replacement
- approved-plan binding: verification rejects noncanonical plans and any result
  that changes the plan digest, target, mode, generations, source, recipient
  transition, key pins, or planned payload evidence
- target-agnostic `capabilities().verify_payload_identity`: `false`, because
  armored, unsized, and over-bound targets fail closed
- per-target payload identity: proven for an accepted bounded plan and result
- exact active recipient set: unsupported because `inspect` exposes slot types
  and counts but not recipient identities

Payload-region evidence and keyed plaintext-HMAC evidence remain distinct.
Armored, unsized, or over-bound targets fail closed for assertions that need
byte boundaries. Sindook binds the pinned input recipient bundle and tests all
configured desired and removed identities, but it cannot prove that no
additional active recipient exists. `RECIPIENT_SET_MATCHES_PLAN` therefore
fails rather than overclaiming. The future application must translate an
unsupported requirement into a blocked run and must never inherit a tool-audit
PASS as an adapter capability without its own integration test. The focused
Sindook adapter suite passes 57 tests.

A fresh clean build of the pinned commit passed real adapter FAST_REWRAP and
DEEP_ROTATE execute-plus-verify smokes, including `pubkey`, `rewrap -R`, desired
decrypt, removed failure, mode-specific identity proof, and durable replacement.
Its environment-specific rebuild digest is not used as the historical audit
digest.

Historical copies, snapshots, cached keys, copied plaintext, and retained object
versions remain residual risks unless separately controlled. A successful
current-copy test must never be described as retroactive revocation.

## Target durable records and redaction

The target SQLite journal will store typed events, normalized context snapshots,
immutable plans, approvals, execution attempts, verification assertions, state
transitions, and receipt metadata. SQLite persistence, application idempotency,
and receipts are not implemented.

The target public receipt should contain hashes and identifiers needed to
reproduce the decision without exposing secret paths:

- event and asset identifiers
- context snapshot and policy digests
- backend name, version, and executable digest
- approved mode and plan digest
- assertion names and PASS or FAIL results
- before and after generation metadata
- mode-specific encrypted-payload evidence or keyed plaintext-HMAC evidence,
  never a raw plaintext digest
- residual-risk codes
- previous receipt hash and current receipt hash

## Docker resource lifecycle

The Docker project name is `keylineage`. The local DataHub OSS quickstart is a
development dependency, not part of the lightweight KeyLineage process.

The first live quickstart attempt reported `2.91GB` and refused to start because
DataHub requires at least `4.3GB`. Docker was temporarily increased for the
integration audit and has now been restored. The confirmed final state is:

- DataHub stack: stopped
- Docker Desktop `MemoryMiB`: `1024`
- Docker engine `MemTotal`: `1014538240`
- Resource Saver: enabled
- Kubernetes: disabled

At this allocation, the local DataHub stack must remain stopped. Lightweight
KeyLineage tests can run locally; further DataHub integration requires another
explicit temporary increase or a remote endpoint.

The default 15-thread showcase loader timed out after partial ingest under the
temporary `4.63GB` allocation. That remains an operational finding, not a final
datapack failure. The bounded retry set
`DATAHUB_REST_SINK_DEFAULT_MAX_THREADS=1` and
`DATAHUB_REST_EMITTER_BATCH_MAX_PAYLOAD_LENGTH=20`; it completed with exit zero,
no sink warnings or failures, and GMS `v1.6.0`.

The completed resource procedure was:

1. Record the existing Docker allocation.
2. Increase it only for DataHub integration work.
3. Stop the DataHub stack when integration work ends.
4. Restore Docker Desktop to `1GB` whenever integration work stops and after
   project completion.
5. Verify the final allocation rather than assuming the setting persisted.

## Next implementation sequence

The next implementation steps are:

1. Add trusted runtime backend-evidence collection without accepting it from
   event or context files.
2. Implement the application service, approvals, SQLite journal, idempotency,
   and execution orchestration.
3. Wire the Sindook adapter into an approved run and implement receipts plus
   DataHub remediation writeback.
4. Implement the SOPS adapter only if the fallback is selected.
5. Add FastAPI and a judge UI only after every displayed field comes from the
   API or generated evidence.
6. Add optional LLM event extraction and explanation behind typed validation.
7. Add metadata adapters for OpenMetadata, Collibra, or AWS Glue without
   changing the domain policy or backend contract.

An LLM will never gain authority to reduce severity, choose a weaker mode,
bypass approval, invoke a backend, or suppress residual risk.
