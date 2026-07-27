# KeyLineage

### Know the blast radius. Rotate the right layer. Prove the result.

DataHub-native agent that plans, executes, and verifies lineage-aware cryptographic key remediation.

## The product

KeyLineage turns events such as employee offboarding, recipient changes, and
key compromise into a complete remediation loop. It uses DataHub to discover
the affected asset, measure its dependency blast radius, identify accountable
owners, choose the correct cryptographic layer, and preserve the result for the
next human or agent.

The commercial wedge is incident response for data-platform and security
teams: reduce time spent reconstructing impact, avoid unnecessary full data
rotation, and make every completed change visible in the organization’s data
context graph.

## Build with DataHub: Agents That Do Real Work

KeyLineage is being built for the
[Build with DataHub Agent Hackathon](https://datahub.devpost.com/) in the
**Agents That Do Real Work** category.

The submission path is deliberately narrow:

1. Read a real asset, ownership, tags, domain, and lineage through DataHub’s
   Agent Context Kit.
2. Calculate the affected upstream and downstream graph.
3. Select `FAST_REWRAP`, `DEEP_ROTATE`, or `BLOCK` with deterministic policy.
4. Freeze a reviewable plan and request explicit approval.
5. Execute one real cryptographic change through a backend adapter.
6. Verify the new controlled copy.
7. Write the state, result, and remediation document back to DataHub.

DataHub is not a decorative lookup. Removing it removes asset discovery,
lineage scope, ownership, governance context, and the durable result future
agents inherit.

## Three-minute judge story

The primary demonstration starts with a routine employee offboarding event for
a sensitive customer export.

- DataHub reveals the asset owner and its upstream and downstream consumers.
- KeyLineage chooses a fast recipient rewrap because the data key remains
  trusted.
- The approved action runs and is verified.
- DataHub visibly changes to show the new cryptographic state and remediation
  evidence.

The counterexample uses the same asset but reports suspected data-key
compromise. KeyLineage refuses the cheap path and requires a deep rotation.
That contrast is the product’s core idea: lineage determines scope, while the
incident evidence determines which cryptographic layer must change.

## Current build

| Capability | Status |
|---|---|
| Typed events, asset context, decisions, and evidence | Complete |
| Deterministic fast, deep, and block policy | Complete |
| Agent Context Kit entity and lineage reads | Complete and live-tested |
| DataHub-to-policy bridge and live planning CLI | Complete |
| Sindook fast and deep backend adapter | Complete and integration-tested |
| Application read-action-verify-writeback service | Complete and live-tested |
| Reproducible DataHub demo overlay | Complete and replay-safe |
| Judge CLI, timeline, sample output, and evaluation guide | Complete |
| Hosted judge interface | Planned after the working submission core |
| Public video and Devpost submission | Required before August 10, 2026 at 5:00 PM EDT |

The complete local run reads two upstream assets, two downstream assets, and
two owners; pauses for approval; advances key generation 7 to 8; passes four
verification assertions; performs four Agent Context mutations; and confirms
the verified tag through a fresh DataHub read. See the captured
[`demo/sample-output.json`](demo/sample-output.json).

## Quick start

Requirements: Docker, Python 3.11 or 3.12,
[uv](https://docs.astral.sh/uv/), and Go 1.26 or newer.

```bash
git clone https://github.com/ruddro-roy/keylineage.git
cd keylineage
uv sync --locked --all-extras --group dev
uv run keylineage doctor
```

Start DataHub OSS, load the synthetic graph, and create the local encrypted
fixture:

```bash
make datahub-up
make datahub-demo
make demo-plan
```

`make demo-plan` returns `AWAITING_APPROVAL` without changing the backend or
DataHub. Execute the same frozen plan explicitly:

```bash
make demo-run
```

The result must end with `COMPLETED`, four passing verification assertions,
four DataHub write operations, and `re_read_verified_tag: true`. See
[`JUDGES.md`](JUDGES.md) for the shortest evaluation and video path.

The fixture-only policy command remains useful for inspecting block behavior:

```bash
uv run keylineage plan \
  demo/events/offboarding.yaml \
  demo/context/customer-orders.yaml
```

## What DataHub changes

| DataHub context | KeyLineage use |
|---|---|
| Asset identity and name | Select the controlled object and explain its role |
| Upstream and downstream lineage | Calculate remediation scope and blast radius |
| Owners and domain | Route approval and accountability |
| Tags and glossary terms | Apply sensitivity and governance context |
| Tags, structured properties, descriptions, and Documents | Return durable remediation knowledge to the graph |

The pinned integration uses DataHub OSS `1.6.0`,
`datahub-agent-context==1.6.0.15`, and
`acryl-datahub[datahub-rest]==1.6.0.6`.

## Decision semantics

| Mode | Meaning |
|---|---|
| `FAST_REWRAP` | Keep the trusted data key and update the recipient layer |
| `DEEP_ROTATE` | Generate a fresh data key and ciphertext |
| `BLOCK` | Stop because the available context or capability cannot support the requested action |

The policy is deterministic. An LLM may help normalize an incident or explain
a result, but it cannot choose a weaker mode, approve a plan, or execute a
change.

## Repository quality

```bash
make check
uv build
```

The Python 3.11 gate passes 212 tests at 86.27 percent branch coverage, Ruff,
and strict mypy. The full suite also passes on Python 3.12. GitHub Actions runs
both versions and builds the source and wheel distributions.

For implementation boundaries, see [ARCHITECTURE.md](ARCHITECTURE.md). For
project-origin and dependency disclosure, see [DISCLOSURE.md](DISCLOSURE.md).

## Project origin

KeyLineage is a new repository created during the competition period. DataHub,
Agent Context Kit, Sindook, SOPS, and other dependencies remain separately
licensed upstream projects. No pre-existing application is presented as new
KeyLineage work.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
