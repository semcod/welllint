# Ticket 002: Provide a pinned read-only Welllint gate for adopter repositories

- **ID**: ticket-002
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-17

## Goal and scope

Expose a reusable static check and update the [operator guide](../../docs/information/welllint.md). SESSION_EXECUTION_AUTHORIZATION covers the existing Welllint objective, local qualification and public submission for independent validation. No adopter change, token, release or authority grant.

## Acceptance criteria

- [x] AC-01: Run a reusable check from independently pinned inputs against the bound Git base and revision, with read-only permissions.
- [x] AC-02: Reject invalid selectors, wrong base, source drift and malformed contracts without running adopter code or exporting raw observations.
- [x] AC-03: Document native required-check binding and local Planfile handoff. Verify positive, negative and recovered outcomes.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 58 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
