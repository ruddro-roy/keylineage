# KeyLineage

### Know the blast radius. Rotate the right layer. Prove the result.

DataHub-native agent that plans, executes, and verifies lineage-aware cryptographic key remediation.

## The problem

Data catalogs know what data exists, who owns it, how it moves, and what
depends on it. Cryptographic tools know how to rotate or rewrap one object.
Security teams still have to join those two views by hand before responding to
offboarding, key compromise, or policy-change events.

KeyLineage is designed to close that operational gap. DataHub supplies the
ownership and dependency graph. A deterministic policy selects the required
cryptographic layer. The target control loop then uses a pinned backend,
independent checks, and DataHub writeback as its proof trail.

The commercial wedge is incident response for data-platform and security teams:
reduce the time spent reconstructing blast radius, prevent a cheap rewrap from
being mistaken for a deep rotation, and preserve evidence for review.

## Implemented now

This repository contains a tested Day 0 product foundation, not a completed
end-to-end remediation product.

| Capability | Status |
|---|---|
| Strict event, context, evidence, and decision models | Implemented |
| Deterministic `FAST_REWRAP`, `DEEP_ROTATE`, and `BLOCK` policy | Implemented |
| Bounded read-only DataHub context adapter | Implemented and live-tested |
| Live DataHub-to-policy bridge and `keylineage datahub plan` | Implemented and tested |
| Fail-closed offline fixture planner | Implemented |
| Defensive Sindook Path B adapter library | Implemented and tested |
| Approval service, durable journal, orchestration, and receipts | Not implemented |
| DataHub remediation writeback | Not implemented |
| Complete plan-to-execution control loop | Not implemented |

The live planning command puts DataHub in the decision path. It replaces
caller-supplied catalog fields with live ownership, domain, taxonomy, and
lineage; records collection provenance; carries upstream and downstream counts
into decision evidence; and blocks if the bounded graph is incomplete.

Backend verification capability is not accepted from YAML. Runtime
`BackendTrustEvidence` must match the backend, DataHub `asset_urn`, and backend
`target_id`. Neither current planning CLI supplies that evidence, so every CLI
plan returns `BLOCK` at the backend gate, including complete live DataHub
context. Execution and application wiring remain P0 work.

## Quick start

Requirements: Python 3.11 or 3.12 and
[uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked --all-extras --group dev
uv run keylineage doctor
```

Evaluate an offline fixture:

```bash
uv run keylineage plan \
  demo/events/offboarding.yaml \
  demo/context/customer-orders.yaml
```

Offline fixtures are forcibly marked `OFFLINE_FIXTURE` with incomplete lineage.
They cannot authorize remediation.

Plan with live DataHub context:

```bash
uv run keylineage datahub plan \
  demo/events/offboarding.yaml \
  demo/context/customer-orders.yaml \
  --server http://localhost:8080
```

If the server requires authentication, provide `DATAHUB_TOKEN` through a
protected environment. Never put it in an argument, file committed to Git, or
chat transcript. Loopback development may use HTTP; every non-loopback DataHub
URL must use HTTPS.

## Decision semantics

| Mode | Required meaning |
|---|---|
| `FAST_REWRAP` | The data key remains trusted; update the recipient or wrapping layer |
| `DEEP_ROTATE` | Generate a fresh data key and ciphertext because the current data key or content representation is not trusted |
| `BLOCK` | Evidence, ownership, recovery, lineage, legal-hold state, crypto state, or backend verification is incomplete or unsafe |

`BLOCK` is a valid product result. A deep-rotation condition can never become a
fast rewrap. A process exit code can never become verification by itself.

## Verified integration evidence

The pinned local integration used:

- DataHub OSS `1.6.0`
- standalone `acryl-datahub==1.6.0.15`
- `datahub-agent-context==1.6.0.15`
- application SDK `acryl-datahub[datahub-rest]==1.6.0.6`

The full showcase datapack loaded successfully with a one-thread bounded
emitter. Agent Context search, entity, lineage, and a reversible tag round trip
passed. The KeyLineage adapter then collected the known `CUSTOMERS` dataset
directly with two upstream and thirteen downstream results and no reported
truncation.

The DataHub stack is not required for unit development. See
[ARCHITECTURE.md](ARCHITECTURE.md) for the exact evidence and resource
lifecycle.

## Cryptographic boundary

Sindook is a separately disclosed external backend. It was audited to verify
real fast rewrap and deep rotation behavior, then integrated through a new
KeyLineage subprocess adapter. Sindook source code was not copied or rebranded.

The adapter runs fixed argv with no shell. Its mutation shape is:

```text
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET
```

`-deep` is added for deep rotation. Every binary command runs a private,
exact-byte executable snapshot whose SHA-256, version, and commit are verified
before that snapshot performs the operation.

Execution takes a POSIX advisory lock on the target inode, checks the source
again immediately before durable replacement, and rejects a concurrent second
rotation. Every desired identity, including retained or recovery identities,
and every removed identity must be configured. Each identity is privately
snapshotted and must derive through `pubkey` to its pinned public key. Before
commit, every desired identity must decrypt the candidate and every removed
identity must fail.

Backend-wide `capabilities().verify_payload_identity` is deliberately `false`:
armored, unsized, or over-bound targets cannot support that claim. An accepted
bounded per-target plan and backend result can prove FAST encrypted-payload
identity or DEEP plaintext identity. Serialized DEEP evidence is keyed
HMAC-SHA-256 under a protected 32-byte verifier key; plaintext bytes and the raw
plaintext digest are not persisted.

Sindook cannot enumerate the complete active recipient set. KeyLineage can
prove the pinned input bundle and test every configured desired and removed
identity, but `RECIPIENT_SET_MATCHES_PLAN` remains unsupported. The adapter is
not yet connected to an approval or execution orchestrator.

A fresh clean build of the pinned commit passed real adapter FAST_REWRAP and
DEEP_ROTATE execute-plus-verify smokes. The environment-specific rebuild digest
does not replace the historical audit digest in `tools.lock.json`.

SOPS plus age passed a standalone fallback audit. No KeyLineage SOPS adapter
exists yet.

## Safety and quality

```bash
make check
uv build
```

CI runs formatting, lint, strict type checking, the pinned DataHub import
contract, branch coverage with an 85 percent floor, tests on Python 3.11 and
3.12, and distribution builds.

The final Python 3.11 repository gate passes 184 tests at 87.77 percent branch
coverage, Ruff format and check, and strict mypy. The focused Sindook adapter
suite contains 57 passing tests.

Security properties include:

- untrusted or offline catalog provenance blocks
- incomplete or ambiguous lineage blocks
- `UNKNOWN` or `BLOCKED` crypto state blocks
- missing owners or recovery route blocks
- caller-authored backend capability is ignored
- backend verification requires the approved canonical plan; a backend result
  is evidence to check, not an authorization or trust boundary
- plan/result verification binds backend provenance, target, mode, generation,
  source, recipient transition, key pins, and payload evidence
- every committed rotation must change the full ciphertext digest
- backend evidence must bind backend, DataHub asset, and backend target
- non-loopback DataHub URLs require HTTPS
- YAML reads are size-bounded before allocation; aliases, duplicate keys,
  oversized files, unstable inputs, and excessive depth are rejected
- validation errors do not echo rejected secret values
- historical copies, cached keys, copied plaintext, and retained versions
  remain explicit residual risks

See [THREAT_MODEL.md](THREAT_MODEL.md),
[SECURITY.md](SECURITY.md), and
[docs/residual-risk.md](docs/residual-risk.md).

## Target control loop

The next product slice will:

1. derive mode-specific capability evidence from the pinned backend;
2. freeze an immutable multi-asset plan and approval digest;
3. persist state and idempotency before execution;
4. execute and independently verify the approved change;
5. write cryptographic state, incident state, receipt, and residual risk to
   DataHub.

No LLM will be allowed to downgrade severity, approve a plan, invoke a backend,
or suppress residual risk.

## Project and disclosure

KeyLineage is being built for the Build with DataHub Agent Hackathon in the
**Agents That Do Real Work** category. The repository was created on July 26,
2026.

See [DISCLOSURE.md](DISCLOSURE.md) for project-origin and dependency
disclosure and [docs/backend-capability-audit.md](docs/backend-capability-audit.md)
for the evidence boundary.

## License

Apache License 2.0. See [LICENSE](LICENSE).
