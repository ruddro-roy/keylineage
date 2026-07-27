# Residual-risk contract

KeyLineage reports what a verified operation changed and what it cannot
change.

## Fast rewrap

Fast rewrap replaces the current controlled copy's recipient or wrapping
layer while preserving the data key and encrypted payload where supported.

For an accepted, bounded per-target plan and backend result, it can prove:

- every configured desired identity, including retained or recovery identities,
  opens the candidate
- every configured removed identity fails against the candidate
- each tested identity derives through `pubkey` to the public key pinned in the
  plan
- the encrypted payload region is byte-identical before and after rewrap

Backend-wide `capabilities().verify_payload_identity` remains `false` because
armored, unsized, and over-bound targets fail closed before such a plan is
accepted.

Sindook cannot enumerate the complete active recipient set. The evidence binds
the pinned input bundle and tests every configured desired and removed identity;
it cannot prove that an additional unconfigured recipient is absent.

It cannot prove that a former recipient deleted:

- plaintext copied earlier
- a cached data key
- an earlier ciphertext
- a backup, snapshot, or retained object version

Every fast-rewrap plan therefore carries `HISTORIC_COPY_RISK`. Unknown retained
versions add `RETAINED_VERSION_STATUS_UNKNOWN`.

## Deep rotation

Deep rotation creates a new data key and new ciphertext for the current copy.

For an accepted, bounded per-target plan and backend result, it can prove:

- decryption by every configured desired identity
- failure by every configured removed identity
- a generation change
- encrypted-payload change
- logical plaintext identity through matching keyed HMAC-SHA-256 evidence

The serialized plan and backend result contain only the keyed HMAC, computed
under a protected 32-byte verifier key. Plaintext bytes and the raw plaintext
SHA-256 digest are not persisted. A future application receipt may carry this
bounded HMAC evidence, but application receipts are not implemented yet.

It cannot revoke historical copies or repair data already exposed. Every
receipt must say so directly.

## Safe failure

Unknown recovery configuration, missing ownership, conflicting context, an
unverifiable backend result, an unsupported target shape, or a changed source
after planning produces `BLOCK` or a non-compliant failure state. Silence is
never interpreted as success.

Execution uses a POSIX advisory lock on the target inode and rejects a
concurrent second KeyLineage rotation after the first commit. Advisory locks do
not stop a non-cooperating writer; immediate source revalidation rejects a
detected change but cannot eliminate every race with that writer.
