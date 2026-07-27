# Project-origin and dependency disclosure

KeyLineage was created on July 26, 2026 during the Build with DataHub
submission period. The repository is a new project, not a renamed continuation
of Sindook or another pre-existing application.

## KeyLineage implementation boundary

The following new KeyLineage work is implemented and tested in this repository
now:

- typed cryptographic event, context, decision, and policy models
- deterministic offline fixture planning through
  `keylineage plan EVENT CONTEXT`
- bounded live DataHub planning through
  `keylineage datahub plan EVENT CONTEXT`
- a read-only DataHub context adapter
- a defensive Sindook Path B adapter library
- dependency audits, fixtures, tests, and safety documentation
- a passing Python 3.11 gate: 184 tests, 87.77% branch coverage, Ruff format and
  check, and strict mypy; the focused Sindook adapter suite passes 57 tests

The live command collects one DataHub snapshot, replaces catalog-controlled
context fields, records DataHub provenance and collection time, carries
upstream and downstream counts into decision evidence, and blocks when lineage
is incomplete. The offline command forcibly marks its context as an incomplete
`OFFLINE_FIXTURE`, so it cannot authorize remediation.

Neither command accepts backend trust evidence from context YAML. Runtime
evidence must bind backend, DataHub `asset_urn`, and backend `target_id`.
Trusted runtime backend evidence is not wired into either current CLI, so every
CLI plan blocks with `BACKEND_VERIFICATION_UNAVAILABLE`, including a complete
live DataHub plan.

Non-loopback DataHub URLs require HTTPS. YAML inputs are preflighted as stable
regular non-symlink files and bounded to one MiB before allocation and parsing.

The following are target KeyLineage work and are not implemented or wired into
a product control loop yet:

- application service and orchestration state machine
- approval records and enforcement
- SQLite run journal, restart reconciliation, and application idempotency
- trusted runtime backend-evidence wiring for the planning commands
- execution orchestration that connects planning to the Sindook adapter
- SOPS adapter
- redacted, hash-linked receipts
- DataHub remediation writeback
- complete end-to-end remediation and a judge interface

This list defines project provenance as well as implementation status. No
pre-existing application code is presented as newly created KeyLineage work.

## Why Sindook appears in this repository

Sindook was audited only as a narrow external cryptographic backend. It is not
the KeyLineage product, repository, package, CLI, or Docker project. The audit
exists to verify real commands before KeyLineage depends on them.

KeyLineage does not copy or modify Sindook's cryptographic construction. The
implemented adapter library invokes the pinned executable behind a narrow
backend protocol, but it is not wired to application orchestration. If and
when implemented, approvals, orchestration, receipts, and remediation writeback
remain new KeyLineage work rather than Sindook functionality. The implemented
live DataHub planning bridge is also new KeyLineage work.

## Pre-existing dependencies

| Dependency | Exact pin | License | Source | Exact KeyLineage boundary | Current status |
|---|---|---|---|---|---|
| DataHub OSS | `1.6.0` | Apache-2.0 | <https://github.com/datahub-project/datahub> | Metadata server selected by the pinned quickstart command | GMS and frontend reached HTTP 200; the default 15-thread datapack load timed out under resource pressure, then a one-thread bounded retry loaded `showcase-ecommerce` completely with exit zero and no sink warnings or failures; the stack is now stopped |
| `acryl-datahub` standalone CLI | `1.6.0.15` | Apache-2.0 | <https://github.com/datahub-project/datahub> | `datahub docker quickstart --version v1.6.0 --dump-logs-on-failure` | Pinned stack reached healthy GMS and frontend after the temporary memory increase; the stack is now stopped |
| DataHub Agent Context Kit | `datahub-agent-context==1.6.0.15` | Apache-2.0 | <https://github.com/datahub-project/datahub> | `DataHubContext`, search, entity, and lineage support the implemented read-only adapter and live planning command; direct tag functions were exercised only as dependency evidence | Connection, reads, a direct add/read/remove tag audit, bounded `DataHubContextAdapter.collect_asset`, and the fail-closed live planning bridge passed; product writeback is absent |
| DataHub SDK used by the app | `acryl-datahub[datahub-rest]==1.6.0.6` | Apache-2.0 | <https://github.com/datahub-project/datahub> | SDK version required by Agent Context Kit `1.6.0.15`; exact application dependency rather than the standalone CLI version | Live reads, live planning, and a direct dependency tag round trip passed; the KeyLineage adapter is read-only |
| Sindook | commit `4eea7d5e86bf54afe3390d91bf74d23622fc7371` | Apache-2.0 | <https://github.com/ruddro-roy/sindook> | `inspect -json`; fixed-output `rewrap` with `-R`, `-o`, and `-f`; `pubkey`; `verify`; bounded `open` converted to keyed HMAC evidence | Defensive Path B adapter library implemented and tested; not wired to orchestration |
| SOPS | `3.13.3` | MPL-2.0 | <https://github.com/getsops/sops> | Standalone audit of `updatekeys --yes`, `rotate --in-place`, `decrypt`, and `filestatus` | Standalone structured-file audit passed; no KeyLineage SOPS adapter exists |
| age | `1.3.1` | BSD-3-Clause | <https://github.com/FiloSottile/age> | Generated audit recipients and identities for the standalone SOPS exercise | Standalone fallback audit passed; not wired to KeyLineage |

The standalone DataHub CLI and the SDK resolved inside the application have
different roles and versions. Both are disclosed so the build record does not
imply that `acryl-datahub==1.6.0.15` is the application's resolved SDK.

## Exact backend command boundaries

Placeholders below name roles, not real files, identities, or secret values.

The implemented KeyLineage adapter uses these fixed shapes. `-deep` is present
only for deep rotation:

```text
sindook inspect -json TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -deep -o OUTPUT -f TARGET
sindook pubkey IDENTITY_SNAPSHOT
sindook verify -i IDENTITY_SNAPSHOT TARGET
sindook open -i IDENTITY_SNAPSHOT -o - TARGET
```

The earlier standalone Sindook dependency audit directly exercised these
in-place tool commands. They are audit evidence, not the implemented adapter
mutation argv:

```text
sindook rewrap -i CURRENT_IDENTITY -r NEW_RECIPIENT TARGET
sindook rewrap -i CURRENT_IDENTITY -r NEW_RECIPIENT -deep TARGET
```

The standalone SOPS audit used:

```text
sops updatekeys --yes TARGET.json
sops rotate --in-place --input-type json --output-type json TARGET.json
SOPS_AGE_KEY_FILE=IDENTITY_FILE sops decrypt --input-type json --output-type json TARGET.json
sops filestatus --input-type json TARGET.json
```

The Sindook adapter is required because its mutation commands do not emit a
complete structured result. KeyLineage adds argv-only process isolation,
timeouts, output bounds, redaction, private candidate staging, a POSIX advisory
target-inode lock, immediate source revalidation, durable atomic replacement,
and committed-copy verification in the implemented adapter library. Every
binary command executes a private exact-byte snapshot after its SHA-256,
version, and commit are verified. Those controls are KeyLineage behavior, not
attributed to Sindook. Application idempotency and execution orchestration are
not implemented.

`sindook open` established plaintext identity in the isolated Day 0 audit. The
implemented Path B adapter library uses that command only through a hash-only
stdout consumer with an exact expected byte count. Serialized plan and result
evidence is a domain-separated keyed HMAC-SHA-256 under a protected 32-byte
verifier key. Plaintext bytes and the raw plaintext digest are not persisted.
Armored, unsized, or over-bound targets fail closed when that assertion is
required, so target-agnostic `capabilities().verify_payload_identity` is false.
Accepted bounded per-target plans and results can still prove FAST encrypted
payload identity and DEEP plaintext identity.

Every configured desired identity, including retained and recovery identities,
and every removed identity must exist. Each is privately snapshotted and must
derive through `pubkey` to its pinned public key. Before commit, every desired
identity must decrypt and every removed identity must fail. Sindook does not
expose a complete active recipient set: KeyLineage proves the pinned input
bundle and tests configured identities, but does not claim complete output-set
enumeration.

A fresh clean build of the pinned Sindook commit passed real adapter
FAST_REWRAP and DEEP_ROTATE execute-plus-verify smokes with `pubkey`,
`rewrap -R`, desired decrypt, removed failure, payload or plaintext identity,
and durable replacement. Its environment-specific rebuild digest is not
substituted for the historical audit digest below.

## Artifact integrity

- The audited Sindook Darwin arm64 binary has SHA-256
  `5bb4e0f451a09522d3dd2750d1214287a9a4100d244d6b16f1039227feed10f6`.
  This is a local build digest from the pinned commit, not a checksum for a
  published Sindook release.
- The audited SOPS `3.13.3` Darwin arm64 binary has SHA-256
  `b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286`.
- The audited age `1.3.1` Darwin arm64 archive has SHA-256
  `01120ea2cbf0463d4c6bd767f99f3271bbed1cdc8a9aa718a76ba1fe4f01998b`.
- DataHub image and Python artifact digests remain explicitly unpinned until
  the exact resolved digests are captured and recorded. Version strings are
  not represented as checksum proof.

Machine-readable pins and their scope are recorded in `tools.lock.json`.

## Local runtime reset

DataHub was stopped after the integration audit. Docker Desktop was restored
and verified at `MemoryMiB=1024`; the Docker engine reported
`MemTotal=1014538240`. Resource Saver is enabled and Kubernetes is disabled.
Further local DataHub work requires another explicit temporary memory increase.

## Distribution and license handling

KeyLineage is licensed under Apache License 2.0. External tools retain their own
licenses. Invoking a tool does not relicense it as KeyLineage.

At the current repository stage, the external binaries and DataHub images are
not vendored into the KeyLineage source tree. If a release later bundles an
external artifact, its license text, notices, source-offer obligations where
applicable, platform-specific checksum, and modification status must be added to
the release before distribution.

## Claims not made

KeyLineage does not claim that:

- recipient rewrap retroactively revokes an old ciphertext copy;
- rotating the current controlled copy erases snapshots, cached keys, retained
  object versions, copied plaintext, or uncontrolled exports;
- SOPS proves arbitrary binary or terabyte-scale rotation;
- Sindook's target-agnostic capability advertises plaintext or payload identity
  for armored, unsized, or over-bound targets;
- Sindook inspection proves the complete active recipient set;
- a raw plaintext digest is safe to persist as public evidence;
- an imported SDK function has been integrated before a live test passes;
- a successful backend exit is independent verification;
- either current planning command can authorize or execute remediation without
  trusted runtime backend evidence;
- the application service, approvals, durable journal, orchestration, SOPS
  adapter, receipts, DataHub remediation writeback, or a complete end-to-end
  product exists today; or
- pre-existing dependency functionality was created during the submission
  period.

## Disclosure maintenance

Before any dependency, binary, container image, or copied asset enters the
judge path, this file and `tools.lock.json` must be updated in the same change.
Version, source, license, exact usage surface, artifact digest, modification
status, and the boundary between dependency behavior and KeyLineage behavior
must remain reviewable.
