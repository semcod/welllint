---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "welllint",
  "kind": "information",
  "version": 5,
  "title": "Checking a standard and its adopters with Welllint",
  "status": "draft",
  "owner": "semcod/welllint",
  "scope": "repository",
  "created": "2026-12-17",
  "updated": "2026-12-18",
  "review_after": "2027-03-18",
  "source_revision": "b7d4767d31b807519715f7fb65682d0dd89d79be",
  "affected_repositories": ["semcod/welllint"],
  "evidence": [
    "repo://semcod/welllint/tests/test_welllint.py",
    "repo://semcod/welllint/src/welllint/__main__.py",
    "repo://semcod/welllint/src/welllint/__init__.py",
    "repo://semcod/welllint/src/welllint/native.py",
    "repo://semcod/welllint/src/welllint/protection.py",
    "https://docs.github.com/en/rest/branches/branches",
    "https://docs.github.com/en/rest/repos/rules",
    "https://docs.github.com/en/rest/branches/branch-protection",
    "repo://semcod/welllint/src/welllint/_adapter.py",
    "repo://semcod/welllint/.github/workflows/welllint.yml",
    "repo://semcod/welllint/.governance/generate_required_checks.py",
    "https://github.com/wellmanifest/wellman/tree/d540629311dbe67508b023f90d3289dc8e81edb1",
    "https://github.com/semcod/wellpulse/blob/ea91433db8e5560b422d928df1de505cf6f3d8a9/docs/information/wellpulse.md",
    "https://github.com/wellmanifest/policy-dsl/blob/b0420981931d3260125bf1433136e21364b43997/tests/policy_dsl_check.py",
    "https://github.com/wellmanifest/dsl/blob/98e2be012194840a458ecaa46c2bd6e9b5f9e006/schemas/dsl-manifest.schema.json",
    "https://github.com/wellmanifest/registry/blob/4bc02d85ac16d402dbf9b43f87bd5cf9e7628ea0/src/wellmanifest_registry/parser.py",
    "https://github.com/semcod/planfile/blob/1699fea6f771d46e8fef1b453c45a846c862a80d/planfile/contracts.py"
  ]
}
---

# Checking a standard and its adopters with Welllint

<!-- docs:section purpose -->
## Purpose

Run the same checks from a terminal, an editor, a coding agent and CI. A failing
check reports a stable finding ID, the affected path, the rule or artifact when
available, and a short repair instruction. Welllint reads project inputs as data.
It never executes a test or action named in a policy.

<!-- docs:section scope -->
## Scope

| Command | Question |
|---|---|
| `welllint check` | Is there a well-formed, testable Welllint standard? |
| `welllint check --mode contracts` | Do the discovered Policy DSL, registry and manifest inputs pass the supported structural checks? |
| `welllint check --mode project --repo org/name` | Does this checkout have internally consistent governance, release and contract inputs? |
| `welllint check --mode project --repo org/name --wellman-version X.Y.Z` | Does the approved local Wellman also accept this working tree? |
| `welllint check --mode project --repo org/name --github-branch main --require-check gate` | Does the GitHub branch require the named check? |
| `welllint check --mode all --repo org/name` | Do the standards in this checkout also accept the observed project facts? |

The standard profile below uses the Policy DSL v1 grammar. Welllint also checks
v1.1 syntax, the corresponding IR schemas, Registry compilation and DSL manifest
artifact digests. A contract-only check does not imply adoption of this profile.

<!-- docs:section evidence -->
## Evidence

[Regression and integration tests](../../tests/test_welllint.py) exercise the
[CI entry point](../../.github/workflows/welllint.yml) and the project
[adoption lock](../../.governance/manifest.lock.json). The preparation step
verifies the SHA-256 of every parser and schema before use. Their revisions are
listed in the metadata and the hashes in [the loader](../../src/welllint/contracts.py).
The Docs binding is the published policy understood by both supported Wellman
versions in the pilot. Use the same release of Wellman in both environments
when comparing findings.

<!-- docs:section content -->
## Content

### Install and verify

Use Python 3.11 or newer in a checkout-local environment. Run from an approved
checkout of this project. The following example includes local Planfile intake.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[test,planfile]'
export WELLLINT_RUNTIME="$PWD/.subactor/cache/welllint"
welllint prepare --download
welllint check --mode all --repo semcod/welllint --json
python -m pytest -q
```

An offline installation can replace the download with
`welllint prepare --sources /path/to/wellmanifest`. It reads pinned Git
objects in `policy-dsl`, `registry` and `dsl` without checking them out.
No download happens during a check. Set `WELLLINT_RUNTIME` to the verified
directory, or pass `--runtime`. Use an independently managed read-only copy
in a protected job.

### Normative example

A standard is one complete `.policy` file or an embedded `dsl` block in
Markdown. This document checks itself. A rule must accept and reject at
least one applicable combination of inputs. An unsatisfiable set of rules
fails the whole document.

```dsl
DOCUMENT WELLLINT_ADOPTION
VERSION 5
MODE STRICT
PURPOSE "Verify repository adoption and synchronized release metadata"
POLICY "semcod.welllint/standard/v1"
OWNER = "semcod/welllint"
INPUTS IN ["GOVERNED", "VERSIONS_MATCH", "REQUIREMENTS_MET", "CI_DECLARED", "WELLMAN_DEPENDENCY"]

RULE WL-GOV-001 TYPE REQUIRED
WHEN TRUE
ASSERT GOVERNED
DO VALIDATE "tests/test_welllint.py"

RULE WL-VERSION-001 TYPE REQUIRED
WHEN TRUE
ASSERT VERSIONS_MATCH
DO VALIDATE "tests/test_welllint.py"

RULE WL-ARTIFACT-001 TYPE REQUIRED
WHEN TRUE
ASSERT REQUIREMENTS_MET
DO VALIDATE "tests/test_welllint.py"

RULE WL-CI-001 TYPE REQUIRED
WHEN TRUE
ASSERT CI_DECLARED
DO VALIDATE "tests/test_welllint.py"

RULE WL-DEPENDENCY-001 TYPE REQUIRED
WHEN TRUE
ASSERT WELLMAN_DEPENDENCY
DO VALIDATE "tests/test_welllint.py"
```

Declare a nonempty purpose, a repository owner and 1–10 distinct uppercase
boolean input names. Use 1–64 unique REQUIRED rules with WHEN, ASSERT and
one unconditional DO VALIDATE naming a nonempty file under `tests/` or `test/`.
Use TRUE, FALSE, NOT, AND, OR, = and !=. The engine enumerates at most 1,024
assignments using bit sets. It rejects missing tests, unused inputs, duplicate
rejection sets, unreachable rules and contradictions within a document. Each
document has its own scope. Increment VERSION when changing the document.
No environment lookup, shell expansion or transition is part of this profile.

Project checks derive the five inputs above and `DSL_VALID`. Supply custom
observations as a JSON object of booleans with `--facts facts.json`. Missing
observations fail evaluation. Derived facts cannot be overridden. A consumer
can load the owner's reviewed profile separately.

```sh
welllint check --mode project --root ./consumer --repo org/consumer \
  --standard-root ./trusted-standards --json
```

Use `--ref` with a full commit SHA to inspect a Git tree without changing the
checkout. Use `--base` for removed contracts, standard version checks and
lock changes. A reviewed lock migration needs an independently supplied
`--trusted-lock` SHA-256. Do not compute that value from the candidate in CI.

### Require an installed Wellman check locally

On a trusted working tree, put the reviewed Wellman version in the harness
configuration. Use one command for Codex, Claude Code, agy or a terminal.
Choose the same installed interpreter for the Python, Node and Rust clients.

```sh
export WELLLINT_PYTHON="$PWD/.venv/bin/python"
export WELLLINT_RUNTIME="$PWD/.subactor/cache/welllint"
: "${APPROVED_WELLMAN_VERSION:?Set the exact version reviewed for this checkout}"
"$WELLLINT_PYTHON" -IB -m welllint check --mode project --repo org/name \
  --wellman-version "$APPROVED_WELLMAN_VERSION" --json
```

Set the pin independently of the candidate. Verify its wheel or source digest
during installation. A version match alone cannot identify a build. The
[local check](../../src/welllint/native.py) accepts a three-part numeric version
with an explicit repository in `project` or `all` mode. It checks the installed
distribution and isolated interpreter, disables host synchronization and calls
`wellman check --root … --json` with a 60-second timeout. The root, check scope,
exit status, errors, warnings and finding severities must agree. Keep the
[static workflow](../../.github/workflows/welllint.yml) for untrusted PRs.
The local option rejects `--ref`. The two scans observe a mutable working
directory, so preserve the exact revision in protected CI separately.

| Exit | Result | Response |
|---|---|---|
| 0 | All requested checks passed | Inspect warnings separately. |
| 1 | A check found violations | Resolve the named rules. Each distinct native error code creates one `GOV-WELLMAN` finding. |
| 2 | A required tool, input or delivery step failed | Inspect `WELLMAN-VERSION` or `WELLMAN-UNAVAILABLE` when present. Restore the environment and rerun. |

Read `coverage.wellman_check` for the expected version and result. A completed
check adds counts and a digest over the sorted severity and code pairs.
Native paths and messages stay out of the report. The reserved boolean
`WELLMAN_VALID` is available to policies on this run. An accepted aggregate
with zero errors sets it to true. A skipped or failed run cannot satisfy it.
`--facts` cannot supply it. Without the option, this fact is absent.
Runtime enforcement and independent approval each require separate evidence.

Use the same option on `watch`. A version mismatch or unusable receipt keeps
earlier findings active in the event stream until a completed check supersedes
them. A broken installation can prevent the CLI from starting. Also monitor
its exit status outside the process. Do not treat silence as success.

### Observe branch protection from a trusted harness

A workflow can run and fail while the target branch still permits a merge.
Keep the expected repository, branch, names and review policy outside the
candidate. First verify which job actually reports for that repository.
Supply each exact name separately. Run the installed checker on a trusted
working tree in `project` or `all` mode.

```sh
welllint check --mode project --repo org/name --github-branch main \
  --require-check 'onedev/local-verify' --require-current-review \
  --events .subactor/recovery/diagnostics/events.jsonl --json
```

The example requires one particular status and an approving review with
stale approvals dismissed on new commits. Adapt the status name to your
protected route. Omit `--require-current-review` for a check-name audit.
Use `watch` with the same options for a foreground sensor. An observation
can be reused for five minutes in that process. Local file checks continue
at the requested interval. Honor GitHub's retry and quota reset times across
process restarts. A delayed request cannot extend an earlier pass.

The [reader](../../src/welllint/protection.py) uses the
[branch projection](https://docs.github.com/en/rest/branches/branches#get-a-branch)
and the [active rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch).
It consults [classic protection](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection)
when a requested review cannot be confirmed by an active rule. It issues
only GET requests to `api.github.com`, refuses redirects and caps each
response at 1 MiB. Without this explicit option there is no branch lookup.
Revision scans with `--ref` reject it.

The default request is anonymous. For private repositories, supply a
read-only credential from a trusted pipe using `--github-token-stdin`.
The reader consumes one token line. It ignores ambient GitHub tokens.
Do not place credentials in arguments, the target checkout, events or
tickets. Never give a token to code from an untrusted pull request.

| Observation | Result | What to verify |
|---|---|---|
| Branch is unprotected | `CI-BRANCH-UNPROTECTED` | Confirm the target and apply the reviewed protection policy. |
| A check is missing | `CI-CHECK-REQUIRED` | Match the indicated position in the caller's check list, including case and spaces. |
| Current review is missing | `CI-REVIEW-REQUIRED` | Inspect the approval count and stale review setting. |
| Evidence is unavailable | `PROTECTION-UNAVAILABLE` | Check access, incomplete replies, API quotas and target identity. Exit 2 keeps previous alerts unresolved. |

Read `coverage.branch_protection` separately from the other project checks.
It records the observed branch head, policy digest, classic check scope and
counts. `BRANCH_GUARDS_PRESENT` is reserved for this measurement. A trusted
policy can add it to INPUTS and require it in an ASSERT. It is absent from
offline scans and cannot be supplied through `--facts`. `CI_DECLARED`
continues to describe files in the checkout.

A matching configuration leaves bypass permissions, status issuers, actual
check execution and reviewer identity unverified. Confirm these independently
on the exact change. GitHub responses are separate reads and settings may
change between them. The observer never modifies policy or grants authority.

### Hand a check from one harness to another

Use one private, append-only JSONL file for successive launches with
`--events`. Each writer reads the stream under an advisory lock on POSIX.
It reconstructs outstanding IDs from records for the same repository,
checkout, mode, comparison, policy paths and requested Wellman pin.
An explicit branch policy adds the target and expectations to that scope.
Changing the order of the same expected checks preserves its identity.
The scope digest excludes the currently installed version and the process ID.
A second harness seeing the same problem emits no duplicate. After a successful
repair check, the next harness appends one `absent` event per resolved ID.
Planfile intake deduplicates tickets separately.

Run one writer at a time. Retry after a lock conflict. Preserve a damaged or
partial line for recovery before resuming the stream. Each handoff reads the
file sequentially, so keep streams dedicated to the sensor and archive
deliberately. A fresh file, a changed scope or a pre-0.2 stream with no scope
digest starts a new observation history. Reconcile any older open cases
separately. A missing event cannot resolve an incident.

### When a policy loses an input

Suppose two standards fail. The next check has enough facts to confirm that
the second now passes, but the first has lost a measurement. You should see
one `absent` for the second violation and a new `STD-EVIDENCE` for the first
standard. Its original `STD-VIOLATION` stays open in the journal. A report is
a snapshot of this scan and can omit that violation while evidence is missing.

Restore the input and rerun the same check. If the rule fails again, only the
evidence gap clears. If it passes, the violation clears too. Restarting the
watch or switching harnesses preserves this behavior when both use the same
scope and journal. Neither event closes a Planfile ticket.

A violation needs a valid evaluation at the same path with the same document
name and rule ID. Removing or renaming the rule cannot confirm a repair.
Review any retired identities and pre-upgrade absences against their evidence
before recording a verdict. Existing journals are never rewritten.

### Add the read-only check to CI

The [reusable workflow](../../.github/workflows/welllint.yml) inspects the
calling repository on pull requests, merge queue entries and pushes.
It builds the verifier in runner storage from two pinned source archives,
ten hashed wheels and five verified reference files. Only direct events in
the Welllint repository run its own package, adapter and test steps.

Review a published workflow commit. Substitute its full 40-character SHA
in the following caller, following [GitHub's reusable workflow syntax](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows).
Choose the mode with the owner of the required check. The default `project`
covers governance and package drift. Use `standard` for the normative
profile, `contracts` for supported structural checks or `all` for a project
whose policy can be evaluated from built-in facts. Keep checks that need
custom observations in the producer's trusted job.

```yaml
name: Standards
on:
  pull_request:
  merge_group:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  policy:
    name: Policy
    uses: semcod/welllint/.github/workflows/welllint.yml@<reviewed-commit-sha>
    with:
      mode: project
```

For native `new-project` adopters, check in the exact reviewed workflow bytes
as `.github/reusable-workflows/welllint.yml`. Add an entry to the existing
`.github/reusable-workflows.lock.json`, preserving other entries.
Calculate `sourceSha256` over the copied file including the final newline.

```json
{
  "schema": "new-project.reusable-workflows/v1",
  "workflows": [{
    "uses": "semcod/welllint/.github/workflows/welllint.yml@<reviewed-commit-sha>",
    "sourceFile": ".github/reusable-workflows/welllint.yml",
    "sourceSha256": "<64-lowercase-hex-digits>"
  }]
}
```

The [native resolver](../../.governance/generate_required_checks.py) must
derive `Policy / Contracts and adapters`. Keep the existing required jobs.
Confirm the new name and the exact tested Git object on a real pull request
before the owner registers the check. Protect the caller, mode and lock with
independent review. Maintain the native governance and full Wellman checks.

The immutable check rejects a missing, zero, equal or unrelated base.
A first push without a previous commit needs a governed seed baseline.
It accepts no commands, tokens, custom facts or lock digests as inputs.
Its outputs are `checked_revision`, `errors` and `report_sha256`.
It prints up to 20 finding codes and stable identifiers. To locate one,
rerun the same mode and revision locally with `--base`, `--ref`, `--repo`
and `--json`. The digest covers the canonical JSON before its final newline.
A reproducer needs the same pinned runtime. Check the code, path and subject
if a different tool version changes the report.

### Local sensor and tickets

Run the sensor in the foreground. The example uses an ignored, private store
and an append-only URI Bus stream, with no external synchronization.

```sh
welllint watch --mode all --repo semcod/welllint --interval 2 \
  --events .subactor/recovery/welllint/events.jsonl \
  --proposals .subactor/recovery/welllint/current.json \
  --planfile .subactor/recovery/welllint/inbox
```

Use `--cycles 1` for a single observation. Without `--planfile` the sensor
does not create tickets. The array on disk contains the latest
`planfile.ticket-proposal.v1` objects. An empty array indicates no current
findings. Intake uses Planfile's `admit` with `ready=False`. It returns
a receipt for each new or reused ticket, tagged `needs-human`. The key binds
repository, code, relative path and subject. Repeated evidence can change
without generating a new ticket. If intake fails, preserve the array,
restore the store and rerun. Use a local store with external integrations
disabled. Do not pass an untrusted repository's own store.

For a review history, let [Wellpulse](https://github.com/semcod/wellpulse/blob/ea91433db8e5560b422d928df1de505cf6f3d8a9/docs/information/wellpulse.md)
own the private Planfile intake. Run the following in two foreground terminals
from the governed checkout with a private, ignored incident directory. Use
one intake owner per stream to avoid duplicate tickets.

```sh
umask 077
mkdir -p .subactor/recovery/diagnostics
touch .subactor/recovery/diagnostics/events.jsonl
welllint watch --mode project --repo org/name \
  --events .subactor/recovery/diagnostics/events.jsonl
```

```sh
wellpulse --store .subactor/recovery/diagnostics/cases watch \
  --source .subactor/recovery/diagnostics/events.jsonl --tickets
```

Run `wellpulse --store .subactor/recovery/diagnostics/cases verify --links`
after a ticket changes. Import the reviewed correction with separate proof.
An absent finding alone never justifies closing or relabeling a case.

The same command works from Codex, Claude Code and agy. Configure a post-edit
command in the host or call `welllint check --mode all --repo org/name --json`
before returning a task. Treat exit 0 as a successful requested check, 1 as
a reported violation and 2 as an input, runtime or delivery failure. Watch
prints JSON Lines on changes. Events carry a finding ID, code and report
digest. An `absent` event is an observation to verify before closing work.

Node and Rust use `welllint-node` and `welllint-rs` respectively. From
the source checkout run `node bin/welllint.cjs --version` or install the
Rust adapter with `cargo install --path .`. Set `WELLLINT_PYTHON` to the
absolute path of the Python interpreter where Welllint is installed. Both
adapters pass arguments directly without a shell and preserve standard streams.
The [shared launcher](../../src/welllint/_adapter.py) checks for Python 3.11+
and the matching Welllint package version before passing control to the CLI.
Install all three packages from the same reviewed revision. A missing engine,
version mismatch or incomplete installation returns 2.

<!-- docs:section limitations -->
## Limitations

The project profile assumes native new-project governance and a shared
release version for root package manifests. Unverified requirements block this
strict profile. A pin proves byte identity against a declared digest. A test
reference proves file presence. A required workflow declaration proves static
configuration. Protected CI must independently provide the trusted base,
runtime and actual execution results, including the native governance gate
and `wellman check`. The checker cannot grant approval or prove a test ran.

Discovery excludes dependency and operational directories, fixtures, known
invalid examples, ticket carriers and managed documentation. Registry examples
are compiled without requiring projections. Sidecar hashes do not independently
reproduce the domain generator. A large input over 8 MiB or a tree over
100,000 files cannot be fully evaluated. Use a separate trusted checkout on a
stable filesystem for CI. No background service, credentials, external
publishing or automatic ticket closure is configured by the examples.

<!-- docs:section next_actions -->
## Next actions

Before making a control mandatory, inject a known failure on an isolated
branch, verify that the protected job detects it, then confirm that a repair
on a new head clears the same finding. Protect the verifier outside the
candidate's control and record independent approval separately.
