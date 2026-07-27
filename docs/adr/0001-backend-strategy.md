# ADR 0001: Use Sindook Path B with an audited SOPS fallback candidate

Status: Accepted
Date: July 26, 2026

## Context

KeyLineage needs one backend that can demonstrate two materially different
cryptographic remediations:

- `FAST_REWRAP`: change recipients or wrapping keys while retaining the data
  key and encrypted payload where the format permits it
- `DEEP_ROTATE`: create a fresh data key and re-encrypt the payload

The backend must also support authorized-decrypt verification,
removed-recipient failure verification, recovery access, and plaintext identity
checks. The application cannot infer those capabilities from a roadmap.

Sindook is a pre-existing Apache-2.0 project. It is not the hackathon
submission. SOPS is a mature MPL-2.0 tool for encrypted structured files, with
age under BSD-3-Clause providing the tested recipient mechanism.

## Decision

Use Sindook as the preferred backend through a narrow Path B subprocess
adapter, pinned to source commit
`4eea7d5e86bf54afe3390d91bf74d23622fc7371`.

Path B means the required cryptographic actions are real and tested, but
mutation commands do not provide a complete machine-readable result. The
adapter therefore uses only fixed argv templates, validates the available
inspection JSON, maps exit statuses, bounds and redacts output, and performs
independent post-operation verification.

The allowed Sindook surface is:

```text
sindook inspect -json TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -deep -o OUTPUT -f TARGET
sindook pubkey IDENTITY_SNAPSHOT
sindook verify -i IDENTITY_SNAPSHOT TARGET
sindook open -i IDENTITY_SNAPSHOT -o - TARGET
```

The earlier standalone dependency audit used the direct in-place
`rewrap -i CURRENT_IDENTITY -r NEW_RECIPIENT [-deep] TARGET` form. That command
is retained as audit evidence, not as the implemented adapter mutation argv.

`open` is restricted to a bounded hash-only stdout consumer. The adapter checks
the exact expected byte count and serializes only a domain-separated keyed
HMAC-SHA-256 under a protected 32-byte verifier key. Plaintext bytes and the raw
plaintext digest are never persisted.

SOPS `3.13.3` with age `1.3.1` remains a standalone-audited fallback candidate
for SOPS-supported structured documents:

```text
sops updatekeys --yes TARGET.json
sops rotate --in-place --input-type json --output-type json TARGET.json
SOPS_AGE_KEY_FILE=IDENTITY_FILE sops decrypt --input-type json --output-type json TARGET.json
sops filestatus --input-type json TARGET.json
```

The Sindook adapter library implements the KeyLineage `RotationBackend`
protocol. SOPS does not: the audit proves dependency feasibility, but no
KeyLineage SOPS adapter exists. In the target design, policy, approvals, state,
verification semantics, receipts, and DataHub writeback remain
backend-independent KeyLineage responsibilities.

## Implementation status

Implemented and tested now:

- typed domain and deterministic policy foundations
- offline fixture planning through `keylineage plan EVENT CONTEXT`
- bounded live DataHub planning through
  `keylineage datahub plan EVENT CONTEXT`
- a read-only DataHub adapter
- the defensive Sindook Path B adapter library and focused tests

The live planning command collects one bounded snapshot, replaces
catalog-controlled context, records DataHub provenance and collection time,
and carries upstream and downstream counts into decision evidence. Incomplete
lineage blocks. The offline command forces incomplete `OFFLINE_FIXTURE`
provenance and also blocks.

Backend trust evidence is not accepted from context YAML. Valid runtime
evidence requires an exact backend, DataHub `asset_urn`, and backend `target_id`
match. Neither current CLI supplies it, so every CLI plan blocks with
`BACKEND_VERIFICATION_UNAVAILABLE`, including a complete live DataHub plan. The
application service, orchestration state machine, approvals, SQLite journal,
restart reconciliation, idempotency, execution orchestration, SOPS adapter,
receipts, DataHub remediation writeback, and a complete end-to-end remediation
run are not implemented. The final Python 3.11 repository gate passes 184 tests
at 87.77% branch coverage, Ruff format and check, and strict mypy. The focused
Sindook adapter suite passes 57 tests.

## Integrity decision

The audited Sindook executable has local Darwin arm64 build SHA-256
`5bb4e0f451a09522d3dd2750d1214287a9a4100d244d6b16f1039227feed10f6`.
This digest identifies the binary used in the audit. It is not a published
release-artifact checksum and cannot serve as a general download pin.

The adapter copies exact executable bytes into a private snapshot, verifies its
SHA-256, version, and commit, and runs that same snapshot for the command. The
application must refuse backend execution unless the configured binary matches
an artifact digest with the same scope recorded in `tools.lock.json`. For a
release, one of these conditions must be true:

1. a published artifact is downloaded and verified against its pinned digest;
2. the pinned source commit is built in the controlled release pipeline and the
   produced platform-specific digest is recorded; or
3. the judge path switches to the already pinned SOPS release binary.

## Adapter safety rules

- Use `asyncio.create_subprocess_exec`; never invoke a shell.
- Resolve executable and target paths before execution.
- Constrain targets to configured roots and reject symlink escapes.
- Pass secret material through protected files or approved environment fields,
  not command strings, logs, or receipts.
- Close stdin and construct a minimal environment allowlist.
- Apply a timeout, terminate the process group, and bound captured output.
- Treat stderr as untrusted and redact before persistence.
- Parse `inspect -json` against a versioned schema.
- Treat mutation stdout as diagnostics, never as proof.
- Preserve the original until a complete output is available for atomic
  replacement.
- Hold a POSIX advisory lock on the target inode during execute, validate the
  locked pathname, and revalidate source identity and digest immediately before
  durable replacement.
- Require every configured desired identity, including retained and recovery
  identities, and every removed identity; privately snapshot each identity and
  bind it through `pubkey` to its pinned public key.
- Require every desired identity to decrypt and every removed identity to fail
  against the candidate before commit.
- A future application orchestrator must journal an execution attempt before
  launch and reconcile backend state before retrying after a crash.

## Verification rules

An exit code of zero means only that the backend action returned successfully.
The implemented Sindook library evaluates its supported assertions. A future
application orchestrator may mark a run `VERIFIED` only when every approved
assertion passes.

Verification receives the original inspection, the exact canonical approved
backend plan, and the backend result. The result is not trusted on its own. The
adapter rejects a result unless its backend provenance, target, mode,
generations, plan and source digests, recipient transition, public-key pins,
and planned payload evidence match the approved plan. It then recomputes
result-only evidence from the committed target. Every mode must also change the
full ciphertext digest.

The target contract for `FAST_REWRAP` is:

- new or retained identity decrypts;
- removed identity fails;
- recovery identity decrypts;
- plaintext bytes are identical;
- payload ciphertext is unchanged when the format exposes that invariant; and
- the pinned input recipient bundle and configured identity behavior match the
  approved plan.

The target contract for `DEEP_ROTATE` is:

- new or retained identity decrypts;
- removed identity fails;
- recovery identity decrypts;
- plaintext bytes are identical;
- encrypted payload or generation evidence changes; and
- the pinned input recipient bundle and configured identity behavior match the
  approved plan.

Target-agnostic `capabilities().verify_payload_identity` is `false` because
armored, unsized, and over-bound targets fail closed. Accepted bounded
per-target plans and results prove FAST encrypted-payload identity or DEEP
plaintext identity. The DEEP proof compares keyed HMAC-SHA-256 evidence, not a
persisted raw plaintext digest.

Sindook does not advertise exact active-recipient inspection because `inspect`
does not reveal recipient identities. The adapter binds the pinned input bundle
and tests every configured desired and removed identity. It cannot prove that
no additional active recipient exists, so `RECIPIENT_SET_MATCHES_PLAN` fails. A
plan that requires complete enumeration blocks or selects a backend that can
prove it.

It also rechecks the committed current copy when
`PAYLOAD_IDENTITY_PRESERVED` is requested. FAST recomputes the current encrypted
payload-region digest against approved source and result evidence. DEEP
recomputes keyed plaintext-HMAC evidence while requiring changed encrypted
payload evidence.

A fresh clean build of the pinned commit passed real adapter FAST_REWRAP and
DEEP_ROTATE execute-plus-verify smokes with `pubkey`, `rewrap -R`, every desired
decrypt, removed failure, payload or plaintext identity, and durable
replacement. Its environment-specific rebuild digest does not replace the
historical audit digest recorded in `tools.lock.json`.

In the target control loop, verification failure must produce
`VERIFICATION_FAILED`, retain the evidence, block successful DataHub writeback,
and never trigger a blind second rotation. That application state transition
and writeback gate do not exist yet.

## Fallback trigger

Select and implement the SOPS path for the P0 judge flow if any of these
conditions holds at the integration gate:

- no distributable Sindook artifact or controlled-build digest is available;
- the hardened adapter cannot pass its golden and end-to-end tests;
- removed-recipient or recovery verification is unreliable;
- cross-platform packaging fails on the judge path; or
- backend work begins to consume the DataHub integration window.

SOPS is not selectable until its KeyLineage adapter and integration tests
exist. If selected, product claims are narrowed to structured-file remediation.
KeyLineage will not claim arbitrary binary or terabyte-scale bounded-transfer
rotation from that demo.

## Consequences

### Positive

- KeyLineage can use the stronger binary-file backend without presenting
  pre-existing code as new work.
- The target policy and verification model need not depend on one cryptographic
  implementation.
- The SOPS audit provides evidence for a schedule escape path without claiming
  that the adapter already exists.
- A failed or missing backend capability blocks safely instead of being hidden
  behind an LLM explanation.

### Costs

- Path B requires a strict parser, golden tests, platform-specific binary pins,
  and careful subprocess handling.
- KeyLineage will need to own restart reconciliation because neither CLI
  supplies the application state machine.
- A future second adapter adds maintenance and license-notice work.
- The current target lock uses POSIX advisory locking. It coordinates
  cooperating KeyLineage executions but is neither a mandatory system-wide lock
  nor a Windows implementation.
- SOPS fallback limits the strongest large-object product claim.

### Rejected alternatives

- **Assume future Sindook commands exist:** rejected because the audit must
  reflect the pinned code, not its roadmap.
- **Copy Sindook cryptographic code into KeyLineage:** rejected because it
  blurs project origin, expands the security surface, and creates no DataHub
  value.
- **Use SOPS only from the start:** rejected because Sindook passed the required
  binary-file operations and preserves a stronger product path, while SOPS is
  retained as an audited fallback candidate.
- **Let an LLM choose or invoke the backend:** rejected because the target
  remediation mode, approval, execution, and verification paths are
  deterministic safety boundaries.
- **Build a new cryptographic format during the hackathon:** rejected because it
  adds unnecessary cryptographic and schedule risk.

## Review trigger

Revisit this ADR when a backend pin changes, the command contract changes, the
judge platform changes, a remote KMS or Vault adapter becomes P0, or audit
evidence invalidates any PASS row in the capability report.
