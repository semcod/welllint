# Ticket 003: Verify the installed Wellman check and reject incompatible language adapters

- **ID**: ticket-003
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Give every local harness a common way to require a real Wellman run, distinguish missing tools from invalid standards and submit bounded evidence to the existing Planfile and URI Bus outputs. SESSION_EXECUTION_AUTHORIZATION covers the requested pilot, local checks and a public PR for independent review. No host sync, deployment, release, CI authority or remote actions by the check.

## Acceptance criteria

- [x] AC-01: Require a version match and an actual bounded Wellman result for the opted-in project check. Keep revision scans static.
- [x] AC-02: Report native errors through stable findings and sensor outputs. Retain unresolved findings through incomplete runs and restarts without sharing raw messages.
- [x] AC-03: Make Python, Node and Rust agree on valid and failing checks. Both adapters must reject a missing or incompatible engine with exit 2. Verify packed distributions and document the workflow.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 68/100 |
| Complexity | L |
| Estimated effort | 93 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
