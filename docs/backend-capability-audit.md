# Backend and dependency capability audit

Audit date: July 26, 2026
Status: read-only live planning implemented; execution wiring incomplete; DataHub stopped
Decision: Sindook Path B preferred; SOPS plus age retained as an audited
fallback candidate that still needs a KeyLineage adapter

## Why Sindook was audited

Sindook is not being submitted as KeyLineage and KeyLineage is not a Sindook
audit project. Sindook was examined for one bounded reason: determine whether a
pre-existing Apache-2.0 cryptographic tool can safely perform the backend work
behind a new KeyLineage adapter.

The audit prevents the new project from relying on roadmap claims or invented
commands. No Sindook application code was copied into KeyLineage. The
implemented DataHub planning integration, plus any future approval,
orchestration, receipts, or remediation writeback, is new KeyLineage work rather
than Sindook functionality.

## Audit method

- Pin an exact version or source commit before testing.
- Use generated, disposable identities and synthetic payloads.
- Exercise the real native binary with noninteractive commands.
- Compare decrypted bytes before and after each operation.
- Require a removed identity to fail, not merely a retained identity to pass.
- Inspect encrypted payload changes to distinguish fast rewrap from deep
  rotation.
- Record checksums without recording identities, credentials, personal paths,
  or plaintext.
- Treat source inspection as supporting evidence, not a substitute for the live
  operation.

## Repository implementation boundary

Implemented and tested now:

- typed event, context, decision, and deterministic policy models
- an offline fixture planner through `keylineage plan EVENT CONTEXT`
- a live read-only planning bridge through
  `keylineage datahub plan EVENT CONTEXT`
- a read-only DataHub adapter
- a defensive Sindook Path B adapter library
- fixtures, tests, audits, and documentation

The live command collects one bounded DataHub snapshot, replaces
catalog-controlled fields, records live provenance and collection time, and
carries upstream and downstream counts into `DecisionEvidence`. Incomplete
lineage blocks. The offline command forces `OFFLINE_FIXTURE` provenance and
incomplete lineage, so it blocks.

Backend trust evidence is not accepted from context YAML. Valid runtime
evidence must bind backend, DataHub `asset_urn`, and backend `target_id`. Neither
current CLI supplies it, so every CLI plan blocks with
`BACKEND_VERIFICATION_UNAVAILABLE`, including a complete live plan.

The final Python 3.11 repository gate passes 184 tests at 87.77% branch
coverage, Ruff format and check, and strict mypy.

Not implemented or wired into a product control loop:

- application service and orchestration state machine
- approval records or enforcement
- SQLite journal, restart reconciliation, or application idempotency
- trusted runtime backend-evidence wiring for the planning commands
- execution orchestration that connects planning to the Sindook adapter
- SOPS adapter
- receipts
- DataHub remediation writeback
- a complete end-to-end remediation run

## Audited components

| Component | Pin | License | Integrity evidence | Intended role |
|---|---|---|---|---|
| Sindook | commit `4eea7d5e86bf54afe3390d91bf74d23622fc7371` | Apache-2.0 | local Darwin arm64 build SHA-256 `5bb4e0f451a09522d3dd2750d1214287a9a4100d244d6b16f1039227feed10f6` | preferred binary-file backend |
| SOPS | `3.13.3` | MPL-2.0 | Darwin arm64 release binary SHA-256 `b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286` | audited structured-file fallback candidate; adapter absent |
| age | `1.3.1` | BSD-3-Clause | Darwin arm64 release archive SHA-256 `01120ea2cbf0463d4c6bd767f99f3271bbed1cdc8a9aa718a76ba1fe4f01998b` | SOPS audit key provider |
| DataHub OSS | `1.6.0` | Apache-2.0 | version pin; resolved container image digests not captured | metadata server |
| `acryl-datahub` CLI | `1.6.0.15` | Apache-2.0 | package version resolved; artifact checksum pending | standalone quickstart command |
| Agent Context Kit | `datahub-agent-context==1.6.0.15` | Apache-2.0 | package version and imports resolved; artifact checksum pending | implemented read-only adapter dependency; direct mutation audit is not product writeback |
| DataHub SDK for the app | `acryl-datahub[datahub-rest]==1.6.0.6` | Apache-2.0 | dependency resolution imposed by Agent Context Kit `1.6.0.15`; artifact checksum pending | application client dependency |

The Sindook digest is a digest of the locally built audit binary, not a
published release artifact. It proves which local executable was tested. It
must not be reused as a release-download checksum.

## Sindook live capability matrix

The tested CLI surface was built from the pinned commit. This matrix describes
the underlying tool evidence. The implemented KeyLineage adapter advertises a
smaller set based on its own integration tests; an assertion it does not
implement must block rather than inherit a PASS from this table.

| Capability | Result | Evidence and boundary |
|---|---|---|
| Exact source revision selected | PASS | Full 40-character commit pin used for the audit |
| License identified | PASS | Repository contains Apache License 2.0 |
| Native noninteractive build | PASS | Darwin arm64 binary built and hashed |
| Public metadata inspection | PASS | `inspect -json` returned parseable JSON |
| Fast recipient rewrap | PASS | `rewrap` replaced the recipient layer without `-deep` |
| Deep data-key rotation | PASS | The same command with `-deep` re-encrypted under a fresh file key |
| Retained identity verification | PASS | `verify -i` authenticated and fully decrypted without writing plaintext |
| Removed identity rejection | PASS | `verify -i` returned nonzero for the removed identity after rewrap |
| Plaintext identity check | PASS | Bounded `open -o -` output matched the pre-operation payload |
| Atomic in-place replacement | PASS | Live in-place operations completed; pinned source writes a sibling temporary file and renames only after a successful complete write |
| Structured mutation result | FAIL | `rewrap` has no JSON result contract; exit status and post-operation inspection are required |
| Native checkpoint and resume | FAIL | No operation checkpoint contract is exposed; a future application layer must journal and reconcile |
| Published release checksum pin | FAIL | Only a local build digest was audited; release-artifact integrity remains a packaging gate |

### Exact standalone Sindook audit contract

The original dependency audit exercised these direct in-place commands. They
prove the pinned tool behavior, but they are not the implemented adapter's
mutation argv:

```text
sindook inspect -json TARGET
sindook rewrap -i CURRENT_IDENTITY -r NEW_RECIPIENT TARGET
sindook rewrap -i CURRENT_IDENTITY -r NEW_RECIPIENT -deep TARGET
sindook verify -i RETAINED_IDENTITY TARGET
sindook verify -i REMOVED_IDENTITY TARGET
sindook open -i RETAINED_IDENTITY -o - TARGET
```

The removed-identity verification is expected to return nonzero. The audit
evaluated that expected failure as evidence rather than an execution crash.

### Sindook conclusion

Sindook meets the cryptographic requirements but fails the all-operations JSON
requirement. That is exactly Path B: use a thin, hardened argv-based adapter
with a timeout, strict exit-code mapping, schema validation for `inspect -json`,
redacted bounded output, post-operation inspection, and golden tests. Do not
parse progress prose as cryptographic proof.

### Current KeyLineage Sindook adapter matrix

The tool audit above and the adapter contract are deliberately separate. The
implemented adapter uses this fixed mutation shape, adding `-deep` only for a
deep rotation:

```text
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET
sindook rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -deep -o OUTPUT -f TARGET
```

It also uses `pubkey IDENTITY_SNAPSHOT`, `verify -i IDENTITY_SNAPSHOT TARGET`,
and bounded `open -i IDENTITY_SNAPSHOT -o - TARGET`. A fresh clean build of the
pinned commit passed real adapter FAST_REWRAP and DEEP_ROTATE execute-plus-verify
smokes, including `pubkey`, `rewrap -R`, desired decrypt, removed failure,
payload or plaintext identity, and durable replacement. This fresh smoke does
not replace the recorded historical audit digest with an environment-specific
rebuild digest.

Every command executes a private exact-byte binary snapshot after its SHA-256,
version, and commit are verified. The adapter serializes only keyed
HMAC-SHA-256 plaintext evidence under a protected 32-byte verifier key;
plaintext bytes and the ephemeral raw plaintext digest are not persisted. This
library is not wired to application orchestration. Its focused suite passes 57
tests.

| Adapter capability | Result | Evidence and boundary |
|---|---|---|
| Typed inspection | PASS | Strict schema over the single `inspect -json` report |
| Fast rewrap execution | PASS | Fixed `rewrap -i IDENTITY_SNAPSHOT -R RECIPIENT_BUNDLE -o OUTPUT -f TARGET` argv over server-owned manifest IDs |
| Deep rotation execution | PASS | Same fixed output argv with `-deep` |
| Desired, retained, and recovery decrypt validation | PASS | Every configured desired identity is required, privately snapshotted, bound through `pubkey` to its pinned public key, and must decrypt before commit |
| Removed-recipient rejection | PASS | Every configured removed identity is required, privately snapshotted, key-bound, and must fail before commit |
| Atomic replacement | PASS | Output is written separately, checked, synced, and durably renamed over the unchanged source |
| Concurrent double-rotation prevention | PASS | Execution holds a POSIX advisory lock on the target inode and revalidates the source immediately before replace; a competing execution fails after the first commit |
| Executable digest and provenance | PASS | Every command runs a private exact-byte snapshot after SHA-256, semantic version, configured full commit, reported commit prefix, and clean provenance checks |
| Fast payload-region preservation | PASS | The planned payload-region hash must match the candidate before replacement |
| Deep payload-region change | PASS | A deep candidate is rejected if its payload-region hash did not change |
| Full ciphertext change | PASS | Equal source and result full-object digests are rejected before replacement and during result verification |
| Approved-plan result binding | PASS | Verification requires the canonical approved plan and binds backend provenance, target, mode, generations, source, recipients, key pins, and planned payload evidence |
| Conservative target-agnostic payload-identity advertisement | PASS | `capabilities().verify_payload_identity=false` because armored, unsized, and over-bound targets fail closed |
| Bounded per-target payload identity | PASS | Accepted plans and results prove FAST encrypted-payload identity or DEEP plaintext identity |
| Deep plaintext identity preservation | PASS | Original and candidate `open` streams must match in exact length and keyed HMAC-SHA-256 evidence; raw plaintext digest is not persisted |
| Committed-copy payload re-verification | PASS | FAST recomputes the current payload-region digest; DEEP recomputes keyed plaintext-HMAC evidence and also requires encrypted payload change |
| Exact active recipient set | FAIL | Sindook inspection exposes slot types and counts, not recipient identities; only the pinned input bundle and configured identity tests are proven |
| Backend-native checkpoint resume | FAIL | A future application journal and reconciliation layer is still required |

The remaining FAIL capabilities are fail-closed. They cannot be requested and
then silently treated as satisfied. Public recipient-key file hashes are bound
into the canonical plan and every configured desired and removed identity is
tested, but those controls are not complete output enumeration of active
recipient identities. POSIX advisory locking coordinates cooperating
KeyLineage executions; source revalidation rejects detected changes, but the
lock cannot prevent every race with a non-cooperating writer.

## SOPS and age live capability matrix

The fallback used SOPS `3.13.3`, age `1.3.1`, generated audit identities, and a
synthetic JSON document. A recovery recipient remained present throughout.

| Capability | Result | Evidence and boundary |
|---|---|---|
| Pinned SOPS binary integrity | PASS | Binary hash matched the audited `3.13.3` checksum |
| Pinned age archive integrity | PASS | Downloaded `1.3.1` archive was hashed before use |
| Initial old and recovery decrypt | PASS | Both intended identities produced the original bytes |
| Unauthorized new identity before change | PASS | The future identity failed before it was added |
| Fast recipient update | PASS | `updatekeys --yes` removed the old recipient and added the new recipient |
| Fast mode preserves encrypted payload value | PASS | The encrypted document leaf was byte-for-byte unchanged across `updatekeys` |
| New identity after fast update | PASS | New identity decrypted the current document |
| Removed identity after fast update | PASS | Old identity failed to decrypt the current document |
| Recovery identity after fast update | PASS | Recovery identity still decrypted the current document |
| Deep data-key rotation | PASS | `rotate --in-place` changed the encrypted payload value |
| Plaintext identity after deep rotation | PASS | Decrypted bytes matched the original payload |
| New and recovery identities after deep rotation | PASS | Both retained identities decrypted the rotated document |
| Removed identity after deep rotation | PASS | Old identity still failed |
| Idempotent recipient sync | PASS | Repeating `updatekeys --yes` reported the file already up to date |
| Machine-readable file status | PASS | `filestatus` returned `{"encrypted":true}` |
| Structured mutation result | FAIL | Recipient update and rotate commands do not provide a complete JSON operation receipt |
| Atomic in-place replacement established by this audit | FAIL | The live test proved successful mutation, not crash-safe replacement semantics |
| Arbitrary large binary object support | FAIL | This fallback is scoped to SOPS-supported structured documents |
| Native checkpoint and resume | FAIL | A future KeyLineage application layer must own retry reconciliation and writeback recovery |

### Exact SOPS command contract

```text
sops updatekeys --yes TARGET.json
sops rotate --in-place --input-type json --output-type json TARGET.json
SOPS_AGE_KEY_FILE=IDENTITY_FILE sops decrypt --input-type json --output-type json TARGET.json
sops filestatus --input-type json TARGET.json
```

Any future SOPS adapter must supply environment variables from an allowlist and
must never log their values. Its `.sops.yaml` recipient policy must be treated
as reviewed plan input. There is no KeyLineage SOPS adapter, immutable
application plan, or approval enforcement today.

### SOPS conclusion

The standalone audit proves SOPS can support a fast-versus-deep demonstration
for encrypted structured files. It becomes a selectable KeyLineage fallback
only after an adapter and its integration tests exist. If selected, product
copy must not claim arbitrary binary or terabyte-scale bounded-transfer
rotation.

## DataHub live gate

The exact first quickstart command was:

```text
uvx --python 3.11 --from 'acryl-datahub==1.6.0.15' datahub docker quickstart --version v1.6.0 --dump-logs-on-failure
```

The CLI observed `2.91GB` of configured Docker memory and refused to start
because the minimum is `4.3GB`. Docker was then temporarily increased to about
`4.63GB`; the CLI accepted that capacity and began the pinned stack startup.
After the audit, the DataHub stack was stopped and Docker was restored to the
user's normal `1GB` multitasking profile.

| DataHub check | Result | Evidence and next gate |
|---|---|---|
| Exact OSS version selected | PASS | Quickstart command pins `v1.6.0` |
| Exact standalone CLI selected | PASS | `uvx --from acryl-datahub==1.6.0.15` |
| Agent Context Kit dependency resolution | PASS | `1.6.0.15` resolves its application SDK to `acryl-datahub[datahub-rest]==1.6.0.6` |
| Agent Context Kit package imports | PASS | Context and tool modules import in the resolved Python 3.11 environment |
| DataHub transport policy | PASS | Loopback HTTP is allowed for local development; every non-loopback server URL requires HTTPS and URL userinfo is rejected |
| YAML allocation bound | PASS | CLI inputs must be stable regular non-symlink files; the one-MiB bound is checked before allocation and parsing, then file state is rechecked after the bounded read |
| Docker capacity at first attempt | FAIL | Reported `2.91GB`, below the `4.3GB` minimum |
| Docker capacity after temporary increase | PASS | About `4.63GB` was visible to Docker and the quickstart passed its capacity check |
| DataHub service health during integration | PASS | GMS and frontend reached HTTP 200; the system-update container exited zero and the actions container started; the stack is now stopped |
| Partial showcase data visible after default attempt | PASS | `search` returned five showcase datasets and `get_entities` returned `CUSTOMERS` |
| Default 15-thread datapack loader under resource pressure | FAIL | The first loader timed out after partial ingest; this remains a documented local-resource finding |
| Bounded full showcase-ecommerce load | PASS | With sink threads set to `1` and emitter batch payload length set to `20`, the command exited zero and reported `Data pack 'showcase-ecommerce' loaded successfully.` |
| Bounded loader sink reports | PASS | Across the run, `warnings=[]`, `failures=[]`, `max_threads=1`, and GMS reported `v1.6.0` |
| Agent Context Kit connection | PASS | `datahub-agent-context==1.6.0.15` connected live with application SDK `1.6.0.6` |
| Agent Context Kit reads against local DataHub | PASS | Search returned five datasets; entity lookup returned `CUSTOMERS`; lineage returned `upstream_total=1` at `max_hops=2` |
| Direct dependency reversible tag write | PASS | Synthetic dataset results were `add_success=true`, `tag_visible_after_add=true`, `remove_success=true`, and `tag_absent_after_remove=true`; this was not KeyLineage product writeback |
| Direct KeyLineage context-adapter read | PASS | With `max_hops=2`, `max_results=25`, and a 60-second timeout, `collect_asset` returned `urn_matches=true`, name `CUSTOMERS`, upstream `source_result_count=2`, downstream `source_result_count=13`, and no truncation in either direction |
| Live DataHub planning bridge | PASS | `keylineage datahub plan EVENT CONTEXT` collects one bounded snapshot, replaces catalog-controlled fields, records `DATAHUB` provenance and collection time, and carries both lineage-direction counts into decision evidence |
| Incomplete-lineage safety gate | PASS | Truncated or otherwise incomplete lineage produces `INCOMPLETE_LINEAGE` and a `BLOCK` decision |
| Offline-fixture safety gate | PASS | `keylineage plan EVENT CONTEXT` forces `OFFLINE_FIXTURE`, clears catalog collection time, marks lineage incomplete, and returns `BLOCK` |
| Caller-supplied backend trust rejection | PASS | Backend trust evidence is not part of context YAML; valid runtime evidence must match backend, DataHub `asset_urn`, and backend `target_id` |
| Current planning CLI backend gate | PASS | Neither current CLI supplies runtime backend evidence, so every CLI plan returns `BLOCK` with `BACKEND_VERIFICATION_UNAVAILABLE`, including complete live context |
| Concurrent-ingestion adapter attempt | FAIL | An earlier 20-second request timed out while ingestion was active; the idle-server PASS above identifies this as a local concurrency and timeout finding rather than a missing capability |
| Full KeyLineage remediation writeback | FAIL | No remediation writeback adapter or orchestration exists; the direct tag audit does not satisfy this product gate |
| Final DataHub stack state | PASS | DataHub was stopped after integration work |
| Final Docker Desktop memory | PASS | `MemoryMiB=1024` |
| Final Docker engine memory | PASS | `MemTotal=1014538240` |
| Final Resource Saver state | PASS | Enabled |
| Final Kubernetes state | PASS | Disabled |

The dependency-level failures do not prove that APIs are absent. Product-level
FAIL rows remain FAIL until KeyLineage implements and tests the corresponding
application path.

## Backend decision

1. Use the implemented Sindook Path B adapter library as the preferred backend
   foundation, then wire it only through an approved application run.
2. Keep SOPS plus age as an audited fallback candidate. It is not a runtime
   backend until the KeyLineage adapter and integration tests exist.
3. Block execution if the configured executable digest does not match
   `tools.lock.json`.
4. Preserve the implemented Sindook committed-copy verification and require
   equivalent KeyLineage-owned verification from any future backend adapter.
5. Select and implement the SOPS path if Sindook packaging, cross-platform
   release integrity, or integration misses the implementation gate.
6. Do not spend DataHub implementation time modifying cryptographic
   construction in either dependency.

## Remaining implementation gates

- Add trusted runtime backend-evidence collection without accepting it from
  event or context files.
- Implement the application service, approvals, SQLite journal, restart
  reconciliation, idempotency, and execution orchestration.
- Wire the Sindook adapter through that control loop, then implement receipts
  and DataHub remediation writeback.
- Implement and test a SOPS adapter before presenting SOPS as a selectable
  runtime backend.
- Prove each required DataHub writeback surface through the product adapter.
- Replace pending package and image checksums with verified artifact digests
  before the final judge release.
- Produce a distributable Sindook integrity pin or formally select SOPS for the
  judge path.
