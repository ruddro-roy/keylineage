# KeyLineage

### Know the blast radius. Rotate the right layer. Prove the result.

KeyLineage is a DataHub-native agent that plans, executes, and verifies
lineage-aware cryptographic key remediation.

## The problem

Data catalogs know what data exists, who owns it, how it moves, and what
depends on it. Cryptographic tools know how to rotate or rewrap one object.
Security teams still have to join those two views by hand before responding to
offboarding, key compromise, or policy-change events.

KeyLineage closes that gap. It uses DataHub ownership, sensitivity, incidents,
and lineage to determine remediation scope, select the safe cryptographic
layer, require the right approval, verify the operation independently, and
record the result for the next human or agent.

## Category

KeyLineage is being built for the Build with DataHub Agent Hackathon in the
**Agents That Do Real Work** category.

## Intended control loop

1. Receive a typed cryptographic event.
2. Read bounded, typed context from DataHub.
3. Calculate the lineage blast radius.
4. Select `FAST_REWRAP`, `DEEP_ROTATE`, or `BLOCK` with deterministic policy.
5. Freeze a reviewable plan and bind approval to its digest.
6. Execute through a pinned cryptographic backend.
7. Verify the result independently.
8. Write the incident state, cryptographic state, receipt, and residual risk
   back to DataHub.

`BLOCK` is a valid safety result. KeyLineage will not silently downgrade a deep
rotation requirement or treat a successful process exit as proof.

## Non-goals

KeyLineage is not:

- a generic data-catalog chatbot
- a text-to-SQL assistant
- a new cryptographic algorithm
- a general key-management service
- an autonomous destructive executor
- a claim that rotation can erase copied plaintext, cached keys, snapshots, or
  uncontrolled historical ciphertext

## Build status

The repository was created on July 26, 2026. The first milestone establishes
project origin, licensing, safety boundaries, and the public build record.
Implementation evidence will be added only after the corresponding DataHub and
cryptographic capabilities have been exercised and verified.

See [DISCLOSURE.md](DISCLOSURE.md) for project-origin and dependency
disclosure.

## License

Apache License 2.0. See [LICENSE](LICENSE).
