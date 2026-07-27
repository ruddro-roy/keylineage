# KeyLineage threat model

## Scope

The implemented scope is the deterministic policy core, bounded read-only
DataHub collection and planning bridge, offline fixture interface, and Sindook
backend adapter library.

The application service, approvals, durable run state, orchestration, receipts,
and DataHub remediation writeback are target boundaries. Their controls below
are release gates, not claims that those components exist today.

It does not claim to secure plaintext or historical ciphertext already copied
outside the controlled system.

## Protected assets

- private keys and data keys
- plaintext
- encrypted-object integrity
- DataHub credentials and metadata integrity
- event, context, plan, approval, and receipt integrity
- backend executable integrity
- idempotency and recovery state

## Trust boundaries

1. Event producer to KeyLineage API or CLI
2. DataHub metadata to the typed context boundary
3. Optional model output to deterministic policy
4. Human identity and approval to plan digest
5. KeyLineage process to pinned cryptographic backend
6. Backend result to independent verifier
7. Verified run to DataHub writeback

## Primary threats and controls

| Threat | Control |
|---|---|
| Malicious catalog text instructs the agent to bypass policy | Treat catalog prose as untrusted evidence; never place it in an authoritative prompt |
| Event producer understates compromise | Types prevent ambiguity, not lies. Authenticate the producer, retain provenance, corroborate evidence with catalog and runtime signals, and block contradictions or unknown trust. Producer authentication and corroboration remain P0 application work |
| Model downgrades deep rotation | Revalidate every field; model output has no execution or approval authority |
| Approval is replayed against a changed plan | Target gate: bind actor, scope, context snapshot, policy version, and plan digest before orchestration ships |
| Catalog or caller claims an unsupported backend capability | Context YAML cannot supply capability evidence. Runtime evidence must match backend, DataHub `asset_urn`, and backend `target_id`. Both current CLIs supply none and therefore block. Deriving mode-specific evidence from the pinned adapter and revalidating it at execution remains P0 orchestration work |
| Client injects a path or command | Resolve opaque target IDs server-side; expose no arbitrary argv or path API |
| Oversized or changing YAML exhausts memory or changes after validation | Reject non-regular and symlink inputs, preflight the one-MiB bound, read at most the bound plus one byte, and recheck the opened file state before parsing |
| DataHub credentials cross an insecure network | Permit HTTP only for loopback hosts; require HTTPS for every non-loopback server URL; reject URL userinfo |
| Backend binary is replaced after attestation | Copy exact bytes into a private executable snapshot, verify its SHA-256, version, and commit, then run that same snapshot |
| Process hangs or floods output | Timeout, process-group termination, bounded capture |
| Concurrent execution rotates the same generation twice | Hold a POSIX advisory lock on the target inode, validate the locked pathname, and revalidate the source immediately before durable replacement. A competing KeyLineage execution fails after the first commit |
| Non-cooperating writer changes the target | Compare inode metadata and source digest during execution and immediately before durable replacement; fail without replacing on any mismatch |
| Partial write corrupts an object | Same-directory private output, complete candidate verification, sync, and durable atomic replacement |
| Identity file is swapped or mislabeled | Snapshot every desired and removed identity and use `pubkey` to bind it to the public-key digest pinned in the plan |
| Candidate omits retained or recovery access | Require identities for every configured desired recipient, including retained and recovery identities, and require each to decrypt before commit |
| Removed recipient remains authorized | Require every configured removed identity to fail against the candidate before commit and again during requested post-commit verification |
| Caller forges a backend result or suppresses removed recipients | Treat the result as untrusted; verify it against the exact canonical approved plan and recompute result-only evidence from the committed target |
| Backend reports a no-op rotation | Reject equal source and result ciphertext digests in the result model, candidate preflight, and committed-result verification |
| Raw plaintext evidence becomes an offline oracle | Serialize only domain-separated keyed HMAC-SHA-256 under a protected 32-byte verifier key; never persist plaintext bytes or the raw plaintext digest |
| Backend-wide capability overstates target support | Advertise `verify_payload_identity=false`; prove it only for accepted bounded per-target plans and results. Armored, unsized, and over-bound targets fail closed |
| Recipient input is mistaken for complete output enumeration | Treat the pinned recipient bundle plus desired/removed identity tests as input and behavioral evidence. Sindook cannot prove the complete active recipient set |
| Exit code is mistaken for proof | Fresh desired and removed-identity checks plus mode-specific payload or plaintext assertions |
| Crash retry rotates twice | Target gate: durable idempotency claim and state-machine recovery before orchestration ships; POSIX locking alone does not provide a durable retry journal |
| DataHub writeback fails after crypto commit | Target gate: preserve a verified result as retryable and never report complete prematurely |
| Secret leaks through logs or future receipts | Structured allowlists, hashing, redaction, and negative leak tests |

## Residual risk

Fast rewrap changes future access to the current controlled copy. It cannot
erase copied plaintext, cached file keys, retained ciphertext, backups,
snapshots, or old object versions.

Deep rotation protects the new current copy with a new data key and new
ciphertext. It does not make earlier exposure disappear.

POSIX advisory locking coordinates cooperating KeyLineage executions. It does
not prevent a process that ignores advisory locks from writing the target;
source revalidation rejects detected changes but cannot eliminate every race
with a non-cooperating writer or turn the lock into a mandatory system-wide
lock.

Sindook inspection does not expose recipient identities. KeyLineage can bind a
pinned input bundle and test configured desired and removed identities, but it
cannot prove that no additional active recipient exists.

A future local receipt hash chain can detect many accidental or partial
modifications. It cannot prove integrity against an attacker who can replace
the entire chain and its anchor.

These limits must be present in every relevant plan and receipt.
