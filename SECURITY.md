# Security policy

KeyLineage coordinates cryptographic remediation. Treat every event, DataHub
field, backend target, model output, and approval request as untrusted input.

## Supported versions

Security fixes currently target the latest commit on `main`. A versioned
support policy will be published with the first release.

## Reporting a vulnerability

Do not open a public issue for a vulnerability, credential, private key,
plaintext sample, or exploit against a real environment.

Use the repository's private GitHub security-advisory reporting flow. Include:

- the affected commit
- the smallest synthetic reproduction
- expected and observed behavior
- security impact
- any temporary mitigation

Never include real secrets or customer data. The project will acknowledge a
complete report, reproduce it against synthetic data, and coordinate a fix
before public disclosure.

## Security invariants

The current repository enforces:

- offline or untrusted catalog provenance blocks;
- incomplete lineage blocks;
- a deep-rotation condition can never become a fast rewrap;
- blocked or unknown crypto state blocks;
- backend verification capability is not accepted from context YAML;
- runtime backend evidence must bind backend, DataHub `asset_urn`, and backend
  `target_id`;
- neither current CLI supplies runtime backend evidence, so all CLI plans block
  at `BACKEND_VERIFICATION_UNAVAILABLE`;
- backend targets resolve from a server-controlled manifest;
- non-loopback DataHub URLs require HTTPS;
- YAML files are regular, non-symlink inputs read through a one-MiB bound before
  allocation and parsing;
- Sindook processes use fixed argv arrays, private exact-byte executable
  snapshots, bounded output, timeouts, and a restricted environment;
- each executable snapshot must match the pinned SHA-256, version, and commit;
- Sindook execution takes a POSIX advisory lock on the target inode, revalidates
  the source immediately before durable replacement, and rejects concurrent
  double rotation;
- verification requires the exact canonical approved backend plan and treats
  the backend result as untrusted evidence;
- the before-inspection and result must match the approved backend, target,
  mode, generations, source, recipient transition, key pins, and payload
  evidence;
- every committed rotation must change the full ciphertext digest;
- every configured desired identity, including retained and recovery
  identities, and every removed identity is snapshotted and bound through
  `pubkey` to its pinned public key before use;
- every desired identity decrypts and every removed identity fails against the
  candidate before commit;
- backend-wide payload-identity capability remains false because some target
  shapes fail closed; accepted bounded per-target plans and results carry the
  narrower proof;
- serialized DEEP plaintext evidence is HMAC-SHA-256 under a protected 32-byte
  verifier key; plaintext and its raw digest are not persisted;
- Sindook does not prove the complete active recipient set, only the pinned
  input bundle and tested configured identities;
- a successful process exit is not verification; and
- plaintext, private keys, data keys, tokens, raw environments, and
  secret-bearing commands must not enter logs or policy output.

Before execution orchestration can ship, the application layer must also
enforce:

- approval bound to the exact plan digest and context snapshot;
- durable idempotency and restart reconciliation;
- verification failure can never write a compliant state to DataHub;
- receipt and writeback redaction; and
- no model can authorize or execute remediation.

Those application controls are not implemented yet. The current CLI therefore
cannot execute a remediation.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the current system boundary.
