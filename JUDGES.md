# KeyLineage judge guide

KeyLineage is entered in **Agents That Do Real Work**. It reads live DataHub
context, performs an approved cryptographic recipient change, independently
verifies the resulting controlled copy, and writes durable evidence back to
DataHub.

## The shortest evaluation path

Requirements: Docker, Python 3.11 or 3.12, `uv`, and Go 1.26 or newer.

```bash
git clone https://github.com/ruddro-roy/keylineage.git
cd keylineage
uv sync --locked --all-extras --group dev
make datahub-up
make datahub-demo
make demo-plan
make demo-run
```

`make demo-plan` stops at `AWAITING_APPROVAL`. No cryptographic change or
DataHub write occurs. `make demo-run` supplies the explicit approval and runs
the frozen plan.

The final JSON must show:

- `FAST_REWRAP` selected from live DataHub context
- two upstream assets, two downstream assets, and two owners
- generation 7 advanced to generation 8
- four independent verification assertions passing
- four DataHub write operations
- `re_read_verified_tag: true` after a fresh DataHub read

The captured output from a real local run is in
[`demo/sample-output.json`](demo/sample-output.json).

## What DataHub contributes

| DataHub capability | Effect on the run |
|---|---|
| Agent Context Kit entity read | Resolves the controlled asset, owner, domain, and tags |
| Agent Context Kit lineage read | Produces the upstream and downstream blast radius |
| Ownership and governance context | Satisfies the action gate and identifies the approver |
| Agent Context Kit mutations | Writes verified tags, typed state, description, and a Document |
| Post-write entity read | Proves the new verified state is visible to future agents |

Without DataHub, the policy blocks rather than silently falling back to the
fixture.

## Three-minute demonstration

1. Show the `customer_orders` DataHub lineage graph and its two owners.
2. Run `make demo-plan`: explain the blast radius and approval pause.
3. Run `make demo-run`: show the real recipient update and four checks.
4. Refresh the DataHub asset: show the verified and remediated tags.
5. Open the linked KeyLineage Decision Document.
6. Close with the counterexample in `demo/events/data-key-compromise.yaml`:
   the same trusted-key shortcut is not selected when the data key is reported
   compromised.

## Reset and cleanup

`make demo-plan` recreates the local encrypted fixture. To repeat only the
approved action, run `make demo-setup` before `make demo-run`.

```bash
make datahub-down
```

The demonstration uses only synthetic records. The repository is Apache-2.0
licensed and all KeyLineage application work was created during the submission
period; dependency provenance is in [`DISCLOSURE.md`](DISCLOSURE.md).
