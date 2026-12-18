# Ticket 006: Preserve policy violations while their evidence is missing

- **ID**: ticket-006
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Require a fresh evaluation of the same policy rule before reporting a previously detected violation as absent. Keep independent evaluated rules observable during partial evidence loss. SESSION_EXECUTION_AUTHORIZATION covers the requested pilot, local checks and a public PR for independent review. No release, deployment, privileged API calls or shared ticket writes.

## Acceptance criteria

- [x] AC-01: Keep a violation open across a lost measurement and a restart without duplicating alerts. Emit one absence only after an evaluated recovery.
- [x] AC-02: Check two independent standards across passing, failing and unknown facts. Preserve conservative handling of unusable scans and unmeasured rules.
- [x] AC-03: Document partial observations, verify version alignment and run repository checks and the test suite.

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
| Estimated effort | 73 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
