# Security policy

Rehearsal compiles untrusted catalog metadata into reviewable code. Treat every
request, DataHub field, query, lineage edge, owner, and approval claim as
untrusted input.

## Reporting

Use GitHub's private security-advisory flow. Include the affected commit, the
smallest synthetic reproduction, impact, and any temporary mitigation. Never
include real credentials or customer data in a report.

## Enforced boundaries

- Remote DataHub connections require HTTPS. HTTP is accepted only for the
  exact loopback hosts `localhost`, `127.0.0.1`, and `::1`; URL userinfo and
  fragments are rejected.
- Live mode never falls back to fixture evidence.
- Incomplete schema or lineage, missing ownership, a failing baseline
  assertion, and changed post-approval context block execution.
- Request identifiers and every catalog-derived SQL identifier are validated,
  quoted, and checked against the dataset relation encoded by the DataHub URN.
- Query evidence is parsed as read-only SQL and may reference only the governed
  relation before its bounded source-to-compatibility rewrite.
- The compiler creates an additive compatibility view. It never emits or
  executes destructive contract SQL.
- Approval must name an owner in the frozen DataHub context and binds the
  request, context, decision, and seven artifact hashes through a packet digest.
- The sandbox creates the full catalog schema, replays DataHub query examples,
  checks a new source write through the live view, and executes view rollback.
- DataHub proof content is saved and freshly read before the verified tag is
  applied; a second fresh read must confirm both objects.
- The local server binds to loopback only. Artifact reads are allowlisted by the
  frozen proof and confined to the run directory.

## Honest limitations

The bundled approval control validates a claimed owner URN against DataHub; it
does not authenticate a human identity. A remote deployment must put the local
service behind organizational SSO and map the authenticated subject to a
DataHub owner.

SQLite is an isolated semantic rehearsal, not a production warehouse. The
packet intentionally stops at an additive compatibility view. Constraint,
index, writer, workload, and data-preserving rollback evidence are explicit
prerequisites for a separately reviewed destructive contract change.
