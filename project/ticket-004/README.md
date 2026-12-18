# Ticket 004: Report missing GitHub branch protections independently of local CI declarations

- **ID**: ticket-004
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Detect when a GitHub branch lacks the review or required checks expected by the caller, even if a repository contains valid workflow files. Provide the same facts, findings and change signals to every supported harness. SESSION_EXECUTION_AUTHORIZATION covers the requested pilot, local checks and a public PR for independent review. No settings change, deployment, release, write API, merge authorization or approval of any revision.

## Acceptance criteria

- [x] AC-01: Distinguish a missing guard from inaccessible evidence and from a matching configuration. Check classic and ruleset policies, exact names and requested current reviews without making a write request.
- [x] AC-02: Reserve the measured policy fact. Keep default and pinned revision scans offline. Deliver redacted stable changes to URI Bus and Planfile, with no automatic closure on failure to observe.
- [x] AC-03: Test the installed adapters, compare known pilot controls, validate the guide and preserve the existing static gate.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 76 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
