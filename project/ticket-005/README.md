# Ticket 005: Reject tracked runtime state in the reusable CI gate without exposing file names

- **ID**: ticket-005
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Block tracked operational state in the trusted reusable workflow using the immutable Git tree and redacted diagnostics. Protect every static profile before candidate input is scanned. SESSION_EXECUTION_AUTHORIZATION covers the requested pilot, local checks and a public PR for independent review. No automatic deletion, history rewrite, settings change, publication of a package or deployment.

## Acceptance criteria

- [x] AC-01: Reject all seven reserved namespaces in the target commit. Avoid disclosure of descendant names, contents or object identifiers. Preserve the tracked manifest and permit ignored local state.
- [x] AC-02: Test the actual workflow for each mode and preserve immutable head and base checks. Demonstrate redacted output, path boundaries and corrected revisions.
- [x] AC-03: Run the integration controls, full suite, native checks and reusable workflow scenarios. Recheck a real affected revision without opening its runtime files.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
