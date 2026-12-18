"""Positive, negative and recovery controls with no network or private project inputs."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from welllint import Invalid, Tree, decode, digest, encode, valid_path
from welllint.__main__ import admit, main, proposals
from welllint.contracts import PINS, Runtime, Unavailable
from welllint.project import check

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path(os.environ.get("WELLLINT_RUNTIME", ROOT / ".subactor/cache/welllint"))
TEST = "tests/test_contract.py"
REPO = "example/tool"
GOOD = f'''DOCUMENT EXAMPLE
VERSION 1
MODE STRICT
PURPOSE "Require the test gate"
POLICY "semcod.welllint/standard/v1"
OWNER = "example/contract"
INPUTS IN ["READY"]
RULE TEST-001 TYPE REQUIRED
WHEN TRUE
ASSERT READY
DO VALIDATE "{TEST}"
'''
POLICY = "src/reg/quality.policy"


@pytest.fixture(scope="session")
def runtime():
    return Runtime(CACHE)


def write(root, path, text):
    name = root / path
    name.parent.mkdir(parents=True, exist_ok=True)
    name.write_text(text, encoding="utf-8")
    return name


@pytest.fixture
def sample(tmp_path):
    write(tmp_path, TEST, "def test_fixture(): assert True\n")
    write(tmp_path, POLICY, GOOD)
    return tmp_path


def codes(output):
    return {f["code"] for f in output["findings"]}


def cli(root, *args):
    return [
        "check",
        "--runtime",
        str(CACHE),
        "--root",
        str(root),
        "--repo",
        REPO,
        "--json",
        *map(str, args),
    ]


def test_reproducible_standard(sample, runtime):
    static = check(sample, runtime, "standard")
    assert static["valid"] and static["authority"] == "none"
    assert static["documents"]["EXAMPLE"]["satisfying"] == 1
    assert not static["documents"]["EXAMPLE"]["evaluated"]
    assert static == check(sample, runtime, "standard")
    assert check(sample, runtime, "standard", facts={"READY": True})["valid"]
    failed = check(sample, runtime, "standard", facts={"READY": False})
    assert codes(failed) == {"STD-VIOLATION"}
    assert "STD-EVIDENCE" in codes(check(sample, runtime, "standard", facts={}))


@pytest.mark.parametrize(
    "old,new,code",
    [
        ("WHEN TRUE", "WHEN FALSE", "STD-UNREACHABLE"),
        ("WHEN TRUE", "WHEN READY", "STD-WITNESS"),
        ("ASSERT READY", "ASSERT TRUE", "STD-WITNESS"),
        ("ASSERT READY", "ASSERT READY AND NOT READY", "STD-CONFLICT"),
        ("ASSERT READY", "ASSERT UNKNOWN", "STD-EXPRESSION"),
        ("ASSERT READY", "ASSERT READY OR NOT READY", "STD-WITNESS"),
        ("VALIDATE", "EXECUTE", "STD-RULE"),
        ("MODE STRICT", "MODE NORMATIVE", "POLICY-SYNTAX-001"),
        ("VERSION 1", "VERSION 0", "POLICY-SYNTAX-001"),
        ("INPUTS IN", "INPUTS =", "DSL-INVALID"),
        ('["READY"]', '["READY", "READY"]', "DSL-INVALID"),
        ('["READY"]', '["READY", "X"]', "STD-UNUSED"),
        ("example/contract", "../etc", "DSL-INVALID"),
        (TEST, "tests/../../etc/passwd", "STD-TEST"),
        (TEST, "tests/absent.py", "STD-TEST"),
        (TEST, "/etc/passwd", "STD-TEST"),
        ("welllint/standard/v1", "welllint/standard/v9", "STD-PROFILE"),
    ],
)
def test_bad_policy(sample, runtime, old, new, code):
    write(sample, POLICY, GOOD.replace(old, new))
    report = check(sample, runtime, "standard")
    assert code in codes(report)
    assert not report["valid"]


def test_combined_contradiction_and_duplicate(sample, runtime):
    other = GOOD[GOOD.index("RULE ") :]
    for altered, expected in [
        (other, "POLICY-SEMANTIC-001"),
        (other.replace("001", "002"), "STD-REDUNDANT"),
        (other.replace("001", "002").replace("ASSERT READY", "ASSERT NOT READY"), "STD-CONFLICT"),
    ]:
        write(sample, POLICY, GOOD + altered)
        assert expected in codes(check(sample, runtime, "standard"))


def test_markdown_and_closed_nested_fences(sample, runtime):
    (sample / POLICY).unlink()
    md = "```dsl\n" + GOOD + "```\n"
    write(sample, "README.md", "````text\n" + md + "````\n")
    assert "STD-NONE" in codes(check(sample, runtime, "standard"))
    write(sample, "docs/information/profile.md", md)
    assert check(sample, runtime, "standard")["valid"]
    write(sample, "docs/information/profile.md", md[:-4])
    assert "DSL-INVALID" in codes(check(sample, runtime, "standard"))


def test_duplicate_document(sample, runtime):
    write(sample, "errors/shadow.policy", GOOD)
    assert "STD-DUPLICATE" in codes(check(sample, runtime, "standard"))


@pytest.mark.parametrize(
    "path", ["", "../file", "a/../b", "/etc/shadow", "x:y", "b\\c", ".git/config", "x//y"]
)
def test_paths(path):
    assert not valid_path(path)


def test_non_regular_test_reference(sample, runtime):
    path = sample / TEST
    path.unlink()
    path.symlink_to(sample / POLICY)
    assert "STD-TEST" in codes(check(sample, runtime, "standard"))
    with Tree(sample) as tree, pytest.raises(Invalid):
        tree.read(TEST)


def test_no_candidate_imports(sample, runtime):
    write(sample, "tests/policy_dsl_check.py", "raise RuntimeError('untrusted')\n")
    write(sample, TEST, "raise RuntimeError('never execute a declared test')\n")
    assert check(sample, runtime, "standard")["valid"]


def test_bad_runtime(sample, tmp_path, capsys):
    cache = tmp_path / "offline"
    shutil.copytree(CACHE, cache)
    marker = tmp_path / "marker"
    (cache / PINS["parser"][-1]).write_text(f"open({str(marker)!r},'w')\n")
    with pytest.raises(Unavailable):
        Runtime(cache)
    assert not marker.exists()
    assert main(["check", "--runtime", str(cache), "--root", str(sample)]) == 2
    assert json.loads(capsys.readouterr().err)["valid"] is False


@pytest.mark.parametrize("payload", [b'{"x":0,"x":1}', b"[NaN]", b"1e50000", b"\xff"])
def test_reject_ambiguous_data(payload):
    with pytest.raises(ValueError):
        decode(payload)


def test_empty_and_malformed_dsl(tmp_path, runtime):
    assert codes(check(tmp_path, runtime, "contracts")) == {"DSL-NONE"}
    write(tmp_path, ".governance/dsl-manifest.json", '{"schema":"wellmanifest.dsl/manifest/v1"}')
    assert "DSL-SCHEMA" in codes(check(tmp_path, runtime, "contracts"))
    write(tmp_path, ".governance/dsl-manifest.json", '{"schema":null,"schema":1}')
    assert "DSL-INVALID" in codes(check(tmp_path, runtime, "contracts"))


def test_project_drift(tmp_path, runtime):
    write(tmp_path, "VERSION", "1.1.0\n")
    write(tmp_path, "pyproject.toml", '[project]\nname="test"\nversion="1.1.0"\n')
    write(tmp_path, "uv.lock", '[[package]]\nname="test"\nversion="1"\nsource={editable="."}')
    write(tmp_path, "package.json", '{"version":"1.0.0"}')
    write(tmp_path, "Cargo.toml", '[package]\nname="x"\nversion="1.0.1"')
    write(tmp_path, ".governance/manifest.json", '{"schema":"wellmanifest.manifest/v1"}')
    write(
        tmp_path,
        ".governance/standard-requirements.json",
        json.dumps(
            {
                "schema": "wellman.standard-requirements/v1",
                "requirements": [{"id": "wellmanifest/logs"}, {"id": "wellmanifest/unknown"}],
            }
        ),
    )
    result = check(tmp_path, runtime, "project", repository=REPO)
    assert {
        "PKG-VERSION",
        "PKG-UV",
        "PKG-WELLMAN",
        "GOV-ARTIFACT",
        "GOV-UNVERIFIED",
        "CI-MISSING",
        "GOV-LOCK-MISSING",
    } <= codes(result)
    assert result["facts"]["GOVERNED"] is False
    assert result["coverage"]["protected_approval"] == "not_checked"


def test_reject_fact_override(sample, runtime):
    with pytest.raises(Invalid):
        check(sample, runtime, "all", facts={"GOVERNED": True})


def test_external_profile_and_bad_pin(sample, runtime):
    result = check(ROOT, runtime, "project", standard_root=sample, facts={"READY": False})
    assert "STD-VIOLATION" in codes(result)
    assert "GOV-LOCK-PIN" in codes(check(ROOT, runtime, "project", trusted_lock="0" * 64))


def test_self_check(runtime):
    result = check(ROOT, runtime, "all", repository="semcod/welllint")
    assert result["valid"], result["findings"]
    assert result["coverage"]["rules"] >= 4
    assert result["coverage"]["managed"] > 100
    assert result["coverage"]["versions"] == 4


def test_cli_runs_installed_in_empty_cwd(tmp_path):
    cmd = [sys.executable, "-I", "-m", "welllint", *cli(tmp_path)]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, cwd=tmp_path, check=False)
    assert proc.returncode == 1
    assert codes(json.loads(proc.stdout)) == {"STD-NONE"}


def test_integrity_of_dsl_source_and_repair(sample, runtime):
    manifest = {
        "schema": "wellmanifest.dsl/manifest/v1",
        "id": "example.quality",
        "name": "Quality",
        "version": "1.0.0",
        "status": "experimental",
        "purpose": "Pilot",
        "domain": "software-governance",
        "owners": [
            {
                "kind": "repository",
                "id": "github:example/tool",
                "responsibilities": ["semantics", "validation", "security"],
            }
        ],
        "source": {
            "repository": "https://github.com/example/tool",
            "path": POLICY,
            "canonical": "markdown-embedded",
            "mediaType": "text/plain",
            "selectors": [],
        },
        "ownedPaths": [POLICY],
        "artifacts": [
            {
                "path": POLICY,
                "role": "normative-source",
                "digest": "sha256:" + digest(GOOD.encode()),
            }
        ],
        "namespaces": [],
        "projections": [],
        "mappings": [],
        "lifecycle": {
            "compatibility": "semver",
            "stability": "experimental",
            "breaking": "major",
            "additive": "minor",
            "fix": "patch",
        },
        "semantics": {
            "effectModel": "declarative-policy",
            "unknownPolicy": "reject",
            "authoritySchema": None,
        },
        "llm": {
            "mode": "none",
            "requestSchemas": [],
            "responseSchemas": [],
            "naturalLanguage": "forbidden",
            "sourceSchema": None,
            "decisionProtocol": "none",
            "modelAuthority": "none",
            "strict": True,
        },
        "documentation": {
            "vocabularyKind": "documents",
            "commandRoot": "docs",
            "errorRoot": "docs/ERROR",
            "criticalRoot": "docs/CRITICAL",
            "commands": [],
            "errorCodes": [],
            "criticalCodes": [],
        },
        "findingPolicy": {
            "schema": "wellmanifest.dsl/findings/v1",
            "requiredProducers": ["example.quality"],
            "securityProducers": ["example.quality"],
            "blockingSeverities": ["critical"],
            "requireEvaluable": True,
            "blockUnresolvedSecurity": True,
        },
        "publicationPolicy": {
            "declaredTier": "review",
            "deterministic": True,
            "independentReview": True,
            "externalAuthority": False,
            "runtimeIsolation": False,
        },
        "conformance": {
            "levels": ["manifest"],
            "commands": ["python -m pytest"],
            "validExamples": [],
            "invalidExamples": [],
        },
    }
    write(sample, "dsl-manifest.json", json.dumps(manifest))
    result = check(sample, runtime, "contracts")
    assert result["valid"], result["findings"]
    write(sample, POLICY, GOOD + "\n")
    assert codes(check(sample, runtime, "contracts")) == {"DSL-DIGEST"}
    write(sample, POLICY, GOOD)
    assert check(sample, runtime, "contracts")["valid"]


def test_nested_v11_and_projection_integrity(tmp_path, runtime):
    policy = """DOCUMENT SAMPLE
VERSION 1
MODE STRICT
PURPOSE "Map an inventory"
POLICY "wellmanifest.registry/policy/v1"
SOURCE INVENTORY
  KIND = "poa-process"
  ADAPTER = "json-entries@v1"
  ROOTS = ["inventory.json"]
  SYMLINKS = "forbid"
END
PROJECTION OUTPUT_SET
  SCHEMA = "example.manifest/v1"
  FORMAT = "repo-json@1"
  OUTPUT = "out.json"
END
RULE SAMPLE-001 TYPE REQUIRED
WHEN ENTRY.ID != ""
DO INCLUDE TARGET = OUTPUT_SET
"""
    path = "errors/fixture.registry.policy"
    write(tmp_path, path, policy)
    write(tmp_path, "inventory.json", "[]")
    write(tmp_path, "out.json", "[]")
    write(
        tmp_path,
        "out.json.meta.json",
        json.dumps(
            {
                "schema": "wellmanifest.registry/sidecar/v1",
                "source": path,
                "target": "out.json",
                "projectionId": "OUTPUT_SET",
                "targetFormat": "repo-json@1",
                "targetSchema": "example.manifest/v1",
                "specSha256": "sha256:" + digest(policy.encode()),
                "artifactSha256": "sha256:" + digest(b"[]"),
            }
        ),
    )
    result = check(tmp_path, runtime, "contracts")
    assert result["valid"], result["findings"]
    assert result["coverage"]["policy_1.1"] == 1
    write(tmp_path, "out.json", "[1]")
    assert codes(check(tmp_path, runtime, "contracts")) == {"REG-STALE"}


def test_planfile_review_and_idempotency(tmp_path, runtime):
    from planfile import Planfile
    from planfile.proposals import validate_bundle

    bad = check(tmp_path, runtime, "standard", repository=REPO)
    bundle = proposals(bad)
    assert validate_bundle(bundle)
    assert "executor" not in bundle[0]
    db = tmp_path / "inbox"
    first = admit(db, bundle)
    second = admit(db, proposals({**bad, "revision": "1" * 40}))
    assert first[0]["created"] and not second[0]["created"]
    assert first[0]["ticket_id"] == second[0]["ticket_id"]
    assert "needs-human" in Planfile(str(db)).get_ticket(first[0]["ticket_id"]).labels


def test_watch_changes_recovery_and_deduplication(sample, capsys, monkeypatch):
    from welllint import __main__ as app

    stream = sample / "events.jsonl"
    inbox = sample / "proposals.json"
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    writes = iter([None, GOOD])

    def step(_):
        replacement = next(writes)
        if replacement:
            write(sample, POLICY, replacement)

    monkeypatch.setattr(app.time, "sleep", step)
    args = cli(sample, "--events", stream, "--proposals", inbox, "--cycles", 3)
    assert main(["watch", *args[1:]]) == 0
    reports = [json.loads(row) for row in capsys.readouterr().out.splitlines()]
    assert [r["valid"] for r in reports] == [False, True]
    events = [json.loads(row) for row in stream.read_text().splitlines()]
    assert {e["metadata"]["state"] for e in events} == {"detected", "absent"}
    assert len(events) == 2 * len(proposals(reports[0]))
    assert json.loads(inbox.read_text()) == []


def test_delivery_failure_keeps_bundle(tmp_path, capsys, monkeypatch):
    from welllint import __main__ as app

    def offline(*_):
        raise Unavailable("offline")

    monkeypatch.setattr(app, "admit", offline)
    dest = tmp_path / "bundle.json"
    assert main(cli(tmp_path, "--planfile", tmp_path, "--proposals", dest)) == 2
    assert not json.loads(capsys.readouterr().out)["intake"]["ok"]
    assert decode(dest.read_bytes())[0]["source"]["tool"] == "welllint"


def test_identical_issue_identity_for_repeat_scans(tmp_path, runtime):
    first = check(tmp_path, runtime, "standard", repository=REPO)
    assert encode(first) == encode(check(tmp_path, runtime, "standard", repository=REPO))
    assert (
        proposals(first)[0]["dedupe_key"]
        != proposals(check(tmp_path, runtime, "standard", repository="another/repo"))[0][
            "dedupe_key"
        ]
    )


@pytest.mark.parametrize(
    "change,expected",
    [
        ("remove", {"STD-REMOVED", "DSL-REMOVED"}),
        ("replace", {"STD-VERSION"}),
        ("increment", set()),
    ],
)
def test_trusted_baseline_detects_hidden_markdown_and_removed_manifests(
    tmp_path, runtime, change, expected
):
    from welllint import Report
    from welllint.contracts import compare

    left = tmp_path / "before"
    right = tmp_path / "after"
    content = chr(96) * 3 + "dsl\n" + GOOD + chr(96) * 3 + "\n"
    for folder in (left, right):
        write(folder, TEST, "# test\n")
    write(left, "docs/operator.md", content)
    if change == "remove":
        write(left, "dsl-manifest.json", "{}")
        content = "# No longer applicable\n"
    elif change == "replace":
        content = content.replace("Require", "Check")
    else:
        content = content.replace("VERSION 1", "VERSION 2")
    write(right, "docs/operator.md", content)
    result = check(right, runtime, "standard")
    report = Report(REPO, "standard", None, coverage=result["coverage"])
    with Tree(left) as base, Tree(right) as candidate:
        from welllint.contracts import scan_contracts

        scan_contracts(candidate, runtime, report)
        compare(candidate, base, runtime, report)
    assert codes(report.data()) == expected


def test_markdown_line_locations(tmp_path, runtime):
    block = "\n\n# Contract\n\n" + chr(96) * 3 + "dsl\n"
    content = block + GOOD.replace("MODE STRICT", "MODE BAD") + chr(96) * 3 + "\n"
    write(tmp_path, "README.md", content)
    result = check(tmp_path, runtime, "contracts")
    failed = next(f for f in result["findings"] if f["code"] == "POLICY-SYNTAX-001")
    assert content.splitlines()[failed["line"] - 1] == "MODE BAD"


def test_invalid_scan_does_not_clear_unobserved_findings(sample, runtime):
    from welllint.__main__ import emit

    stream = sample / "events.jsonl"
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    prior = emit(stream, check(sample, runtime, "standard"), {}, "pilot")
    write(sample, POLICY, "DOCUMENT INCOMPLETE")
    active = emit(stream, check(sample, runtime, "standard"), prior, "pilot")
    assert active.keys() > prior.keys()
    assert all(
        json.loads(line)["metadata"]["state"] == "detected"
        for line in stream.read_text().splitlines()
    )
    write(sample, POLICY, GOOD)
    assert emit(stream, check(sample, runtime, "standard"), active, "pilot") == {}


def test_dependency_groups_and_incomplete_toml(tmp_path, runtime):
    path = "pyproject.toml"
    write(tmp_path, path, '[dependency-groups]\nquality=["wellman>=0.23.7"]')
    good = check(tmp_path, runtime, "project")
    assert good["facts"]["WELLMAN_DEPENDENCY"] is True
    write(tmp_path, path, "[project")
    broken = check(tmp_path, runtime, "project")
    assert "GOV-INVALID" in codes(broken)
    assert broken["facts"]["WELLMAN_DEPENDENCY"] is False


def test_schema_diagnostics_identify_the_missing_property(tmp_path, runtime):
    write(tmp_path, "dsl-manifest.json", "{}")
    result = check(tmp_path, runtime, "contracts")
    findings = [f for f in result["findings"] if f["code"] == "DSL-SCHEMA"]
    assert len({f["id"] for f in findings}) == len(findings) > 5
    assert any(f["subject"] == "$/required/artifacts" for f in findings)


def _workflow():
    import yaml

    text = (ROOT / ".github/workflows/welllint.yml").read_text()
    return yaml.load(text, Loader=yaml.BaseLoader), text


def test_reusable_gate_binds_the_native_literal_check(tmp_path):
    import runpy

    workflow, text = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    call = workflow["on"]["workflow_call"]
    assert call["inputs"]["mode"]["default"] == "project" and "secrets" not in call
    assert set(call["outputs"]) == {"checked_revision", "errors", "report_sha256"}
    job = workflow["jobs"]["verify"]
    assert "if" not in job and "strategy" not in job
    steps = job["steps"]
    checkout = steps[0]["with"]
    assert checkout["fetch-depth"] == "0" and checkout["persist-credentials"] == "false"
    for step in steps:
        if "uses" in step:
            pin = step["uses"].rsplit("@", 1)[1]
            assert len(pin) == 40 and int(pin, 16) > 0
    scanner = next(i for i, step in enumerate(steps) if step.get("id") == "scan")
    assert scanner > 0 and len(steps) > scanner + 1
    assert all(
        step.get("if") == "github.repository == 'semcod/welllint' && !inputs.mode"
        for step in steps[scanner + 1 :]
    )
    assert all("if" not in s for s in steps[: scanner + 1])
    trusted = "\n".join(s.get("run", "") for s in steps[: scanner + 1])
    assert "--require-hashes" in trusted and "--no-build-isolation" in trusted
    assert (
        "pip install '." not in trusted and "secrets." not in text and "upload-artifact" not in text
    )

    reference = "semcod/welllint/.github/workflows/welllint.yml@" + "a" * 40
    source = ".github/reusable-workflows/welllint.yml"
    write(tmp_path, source, text)
    write(
        tmp_path,
        ".github/reusable-workflows.lock.json",
        json.dumps(
            {
                "schema": "new-project.reusable-workflows/v1",
                "workflows": [
                    {"uses": reference, "sourceFile": source, "sourceSha256": digest(text.encode())}
                ],
            }
        ),
    )
    resolver = runpy.run_path(str(ROOT / ".governance/generate_required_checks.py"))
    caller = (
        "on:\n  pull_request:\njobs:\n  policy:\n    name: Policy\n    uses: " + reference + "\n"
    )
    sources = resolver["reusable_sources"](tmp_path)
    assert resolver["resolved_checks_text"](caller, sources, []) == [
        "Policy / Contracts and adapters"
    ]
    write(tmp_path, source, text + "\n")
    with pytest.raises(SystemExit):
        resolver["reusable_sources"](tmp_path)


def _scan(tmp_path, **override):
    workflow, _ = _workflow()
    scanner = next(s for s in workflow["jobs"]["verify"]["steps"] if s.get("id") == "scan")
    bind = tmp_path / "welllint-verify"
    bind.symlink_to(sys.prefix, target_is_directory=True)
    out = tmp_path / "outputs"

    def revision(ref):
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", ref], text=True
        ).strip()

    env = dict(
        os.environ,
        GITHUB_EVENT_NAME="pull_request",
        GITHUB_WORKSPACE=str(ROOT),
        GITHUB_SHA=revision("HEAD"),
        GITHUB_REPOSITORY="semcod/welllint",
        WELLMANIFEST_BASE_SHA=revision("HEAD^1"),
        WELLLINT_MODE="all",
        WELLLINT_RUNTIME=str(CACHE.resolve()),
        RUNNER_TEMP=str(tmp_path),
        GITHUB_OUTPUT=str(out),
    )
    env.update(override)
    proc = subprocess.run(
        ["bash", "-ec", scanner["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        timeout=90,
        check=False,
    )
    return proc, dict(
        line.split("=", 1) for line in out.read_text().splitlines()
    ) if out.exists() else {}


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "push"])
def test_reusable_gate_uses_immutable_objects_and_safe_outputs(tmp_path, runtime, event):
    proc, data = _scan(tmp_path, GITHUB_EVENT_NAME=event)
    assert proc.returncode == 0, (proc.stderr, proc.stdout)
    assert data["errors"] == "0" and len(data["report_sha256"]) == 64
    assert (
        data["checked_revision"]
        == subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    )
    assert set(data) == {"checked_revision", "errors", "report_sha256"}


@pytest.mark.parametrize(
    "options",
    [
        {"GITHUB_EVENT_NAME": "pull_request_target"},
        {"WELLMANIFEST_BASE_SHA": "HEAD"},
        {"WELLMANIFEST_BASE_SHA": "0" * 40},
        {"GITHUB_SHA": "f" * 40},
        {"WELLLINT_MODE": "--repo other/repo"},
        {"GITHUB_REPOSITORY": "untrusted\n::warning::example"},
    ],
)
def test_bad_event_or_binding_cannot_pass(tmp_path, options):
    proc, data = _scan(tmp_path, **options)
    assert proc.returncode == 2 and not data
    assert b"::warning::" not in proc.stdout + proc.stderr


def test_gate_propagates_static_findings_and_no_raw_report(tmp_path, runtime):
    proc, data = _scan(tmp_path, GITHUB_REPOSITORY="example/other")
    assert proc.returncode == 1 and int(data["errors"]) > 0
    assert b"CI-OWNER" in proc.stdout and b'"findings"' not in proc.stdout


def _receipt(root, *levels):
    return {
        "root": str(root),
        "valid": "ERROR" not in levels,
        "error_count": levels.count("ERROR"),
        "warning_count": levels.count("WARNING"),
        "findings": [
            {
                "code": "GOV-EXAMPLE-001",
                "severity": level,
                "path": "/private/sample-worktree",
                "message": "untrusted diagnostic from a private file",
                "remediation": "private instructions",
            }
            for level in levels
        ],
        "validation_scope": "implemented-checks",
        "runtime_enforcement": "not_checked",
    }


def _local_cli(*args):
    return [
        "check",
        "--runtime",
        str(CACHE),
        "--root",
        str(ROOT),
        "--mode",
        "project",
        "--repo",
        "semcod/welllint",
        "--json",
        *map(str, args),
    ]


def _pin():
    from importlib.metadata import version

    return version("wellman")


def test_native_guard_uses_installed_wellman(runtime, monkeypatch):
    from welllint import native

    calls = []
    real = native._run

    def observe(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(native, "_run", observe)
    previous = check(ROOT, runtime, "project", repository="semcod/welllint")
    assert not calls and "wellman_check" not in previous["coverage"]
    report = check(ROOT, runtime, "project", repository="semcod/welllint", wellman_version=_pin())
    assert len(calls) == 1
    assert report["valid"] and report["facts"]["WELLMAN_VALID"] is True, report["findings"]
    control = report["coverage"]["wellman_check"]
    assert control["status"] == "passed" and control["errors"] == 0
    assert control["expected"] == _pin() and len(control["observation_sha256"]) == 64
    assert report["coverage"]["runtime_execution"] == "not_checked"
    assert report["coverage"]["protected_approval"] == "not_checked"


def test_native_guard_requires_a_local_project_and_cannot_be_forged(sample, runtime):
    for mode, keywords in (
        ("standard", {"wellman_version": _pin()}),
        ("contracts", {"wellman_version": _pin()}),
        ("project", {"wellman_version": _pin(), "ref": "a" * 40}),
        ("project", {"wellman_version": ">=0.23"}),
        ("project", {"wellman_version": ""}),
        ("project", {"wellman_version": True}),
        ("all", {"facts": {"WELLMAN_VALID": True}}),
    ):
        with pytest.raises(Invalid):
            check(sample, runtime, mode, repository=REPO, **keywords)
    with pytest.raises(Invalid):
        check(sample, runtime, "project", wellman_version=_pin())


def test_native_guard_errors_are_sanitized_and_reach_the_policy(sample, runtime, monkeypatch):
    from welllint import native

    write(sample, POLICY, GOOD.replace("READY", "WELLMAN_VALID"))
    opts = {"repository": "semcod/welllint", "wellman_version": _pin(), "standard_root": sample}
    monkeypatch.setattr(native, "_run", lambda *_: (1, encode(_receipt(ROOT, "ERROR", "ERROR"))))
    bad = check(ROOT, runtime, "project", **opts)
    assert not bad["valid"] and {"GOV-WELLMAN", "STD-VIOLATION"} <= codes(bad)
    assert bad["coverage"]["wellman_check"]["errors"] == 2
    assert bad["facts"]["WELLMAN_VALID"] is False
    assert len([f for f in bad["findings"] if f["code"] == "GOV-WELLMAN"]) == 1
    assert "private" not in json.dumps([bad, proposals(bad)])
    monkeypatch.setattr(native, "_run", lambda *_: (0, encode(_receipt(ROOT, "WARNING"))))
    good = check(ROOT, runtime, "project", **opts)
    assert good["valid"] and good["coverage"]["wellman_check"]["warnings"] == 1
    assert good["facts"]["WELLMAN_VALID"] is True


@pytest.mark.parametrize(
    ("code", "overrides"),
    [
        (2, {}),
        (-1, {}),
        (1, {}),
        (0, {"valid": False}),
        (0, {"valid": 1}),
        (0, {"root": "/other"}),
        (0, {"error_count": False}),
        (0, {"warning_count": 1}),
        (0, {"validation_scope": "docs"}),
        (0, {"runtime_enforcement": "verified"}),
        (0, {"findings": ["bad"]}),
        (0, {"findings": [{"severity": "PASS"}]}),
        (0, {"findings": [{"severity": "ERROR", "code": "GOV-X"}]}),
    ],
)
def test_native_guard_fail_closed(code, overrides, monkeypatch, capsys):
    from welllint import native

    raw = encode({**_receipt(ROOT), **overrides})
    monkeypatch.setattr(native, "_run", lambda *_: (code, raw))
    assert main(_local_cli("--wellman-version", _pin())) == 2
    result = json.loads(capsys.readouterr().out)
    assert not result["valid"] and "WELLMAN-UNAVAILABLE" in codes(result)
    assert not result["facts"]["WELLMAN_VALID"]


def test_native_guard_watch_keeps_findings_on_skipped_and_broken_checks(
    tmp_path, monkeypatch, capsys
):
    from welllint import native

    events = tmp_path / "events.jsonl"
    bundle = tmp_path / "proposals.json"
    outcomes = iter(
        [
            (1, encode(_receipt(ROOT, "ERROR"))),
            (0, b"private text"),
            (0, b'{"a":1,"a":2}'),
            (0, encode(_receipt(ROOT))),
        ]
    )
    monkeypatch.setattr(native, "_run", lambda *_: next(outcomes))
    args = _local_cli("--wellman-version", _pin(), "--events", events, "--proposals", bundle)
    assert main(["watch", *args[1:], "--cycles", "4", "--interval", "0.1"]) == 0
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    assert [(r["summary"], r["metadata"]["state"]) for r in rows[:2]] == [
        ("GOV-WELLMAN", "detected"),
        ("WELLMAN-UNAVAILABLE", "detected"),
    ]
    assert len(rows) == 4 and all(r["metadata"]["state"] == "absent" for r in rows[2:])
    assert json.loads(bundle.read_text()) == []
    assert "private" not in capsys.readouterr().out + events.read_text()
    assert main(_local_cli("--wellman-version", "999.0.0", "--proposals", bundle)) == 2
    mismatch = json.loads(capsys.readouterr().out)
    assert mismatch["coverage"]["wellman_check"]["status"] == "version_mismatch"
    assert "WELLMAN-VERSION" in codes(mismatch)
    assert json.loads(bundle.read_text())[0]["source"]["tool"] == "welllint"


def test_native_guard_runtime_unavailable(monkeypatch, capsys):
    from welllint import native

    def timeout(*_):
        raise subprocess.TimeoutExpired("private invocation", 1)

    monkeypatch.setattr(native, "_run", timeout)
    assert main(_local_cli("--wellman-version", _pin())) == 2
    result = capsys.readouterr()
    assert "private" not in result.out + result.err
    assert "WELLMAN-UNAVAILABLE" in codes(json.loads(result.out))


def test_adapter_bootstrap_is_shared_and_rejects_mismatches(tmp_path):
    import tomllib

    from welllint import VERSION

    config = json.loads((ROOT / "package.json").read_bytes())
    adapter = "src/welllint/_adapter.py"
    assert adapter in config["files"]
    files = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["include"]
    assert adapter in files and "VERSION" in files
    runner = (ROOT / adapter).read_text(encoding="utf-8")
    for flags, pin, expected in (([], VERSION, 0), ([], "999.1.1", 2), (["-S"], VERSION, 2)):
        result = subprocess.run(
            [sys.executable, "-IB", *flags, "-c", runner, pin, "--version"],
            cwd=tmp_path,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == expected
        if expected == 2:
            assert "WELLLINT_PYTHON" in result.stderr and not result.stdout
        else:
            assert result.stdout.strip() == VERSION


@pytest.mark.parametrize("dependency", ["wellman", "jsonschema"])
def test_adapter_bootstrap_with_incomplete_engine(tmp_path, dependency):
    # The package entry point itself must distinguish a broken install from a finding.
    probe = (
        "import sys; sys.modules[sys.argv[1]] = None; "
        "from welllint.__main__ import main; raise SystemExit(main(['check']))"
    )
    result = subprocess.run(
        [sys.executable, "-IB", "-c", probe, dependency],
        capture_output=True,
        check=False,
        cwd=tmp_path,
        text=True,
        timeout=30,
    )
    assert result.returncode == 2 and not result.stdout
    assert json.loads(result.stderr)["valid"] is False
    assert "WELLLINT_PYTHON" in result.stderr


def test_native_guard_drift_survives_repetition(tmp_path, capsys):
    store = tmp_path / "intake"
    events = tmp_path / "signals.jsonl"
    args = _local_cli(
        "--wellman-version",
        "999.0.0",
        "--planfile",
        store,
        "--events",
        events,
    )
    receipts = []
    for _ in range(2):
        assert main(args) == 2
        report = json.loads(capsys.readouterr().out)
        assert not report["valid"] and report["intake"]["ok"]
        assert len(report["intake"]["receipts"]) == 1
        receipts.append(report["intake"]["receipts"][0])
    assert [r["created"] for r in receipts] == [True, False]
    assert receipts[0]["ticket_id"] == receipts[1]["ticket_id"]
    data = [json.loads(line) for line in events.read_text().splitlines()]
    assert len(data) == 1
    assert data[0]["metadata"]["state"] == "detected"
    assert all(x["metadata"]["failure_class"] == "env_drift" for x in data)


def test_event_journal_recovers_after_restart_and_is_scoped(sample, tmp_path, capsys):
    events = tmp_path / "events.jsonl"
    first = cli(sample, "--events", events)
    second = first.copy()
    second[second.index(REPO)] = "example/second"
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    assert main(first) == main(second) == 1
    original = events.read_bytes()
    assert original
    assert main(["watch", *first[1:], "--cycles", "1"]) == 1
    assert events.read_bytes() == original
    write(sample, POLICY, GOOD)
    assert main(first) == 0
    restored = events.read_bytes()
    assert main(first) == 0 and events.read_bytes() == restored
    assert main(second) == 0 and events.read_bytes() != restored
    lines = [json.loads(x) for x in events.read_bytes().splitlines()]
    owners = {r["repository"] for r in lines}
    assert owners == {REPO, "example/second"}
    for owner in owners:
        subset = [r["metadata"] for r in lines if r["repository"] == owner]
        old = {r["finding_id"] for r in subset if r["state"] == "detected"}
        new = {r["finding_id"] for r in subset if r["state"] == "absent"}
        assert old == new and len(subset) == 2 * len(old) > 0
    recovered = [json.loads(x) for x in restored[len(original) :].splitlines()]
    assert recovered and all(r["repository"] == REPO for r in recovered)
    assert str(tmp_path) not in events.read_text()


def test_partial_evidence_never_clears_an_unmeasured_rule(sample, capsys):
    # Identical rule numbers in different documents must resolve independently.
    other = GOOD.replace("EXAMPLE", "SECOND").replace("READY", "CHECKED")
    write(sample, "other.policy", other)
    events = sample / "events.jsonl"
    facts = sample / "facts.json"
    args = cli(sample, "--mode", "standard", "--events", events, "--facts", facts)

    def launch(expected, **values):
        before = events.stat().st_size if events.exists() else 0
        facts.write_bytes(encode(values))
        assert main(["watch", *args[1:], "--cycles", "1"]) == expected
        report = json.loads(capsys.readouterr().out)
        ids = {f["subject"]: f["id"] for f in report["findings"]}
        updates = [json.loads(x)["metadata"] for x in events.read_bytes()[before:].splitlines()]
        return ids, sorted((v["state"], v["finding_id"]) for v in updates)

    failed, changes = launch(1, READY=False, CHECKED=False)
    first, second = failed["EXAMPLE/TEST-001"], failed["SECOND/TEST-001"]
    assert changes == sorted([("detected", first), ("detected", second)])
    missing, changes = launch(1, CHECKED=True)
    assert changes == [("absent", second), ("detected", missing["READY"])]
    assert launch(1, CHECKED=True)[1] == []
    assert launch(1, CHECKED=True, READY=False)[1] == [("absent", missing["READY"])]
    assert launch(1, CHECKED=True)[1] == [("detected", missing["READY"])]
    assert launch(0, CHECKED=True, READY=True)[1] == sorted(
        [("absent", first), ("absent", missing["READY"])]
    )
    assert launch(0, CHECKED=True, READY=True)[1] == []


@pytest.mark.parametrize("change", ["removed", "unreadable_rule", "missing_action"])
def test_unevaluated_rule_identity_survives_policy_edits(sample, runtime, change):
    from welllint.__main__ import emit

    write(sample, "other.policy", GOOD.replace("EXAMPLE", "SECOND"))
    events = sample / "events.jsonl"
    failed = check(sample, runtime, "standard", facts={"READY": False})
    first = next(f["id"] for f in failed["findings"] if f["path"] == POLICY)
    emit(events, failed, {}, "before", observer="reviewer")
    if change == "removed":
        (sample / POLICY).unlink()
    elif change == "unreadable_rule":
        write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT UNDECLARED"))
    else:
        write(sample, POLICY, GOOD.replace("DO VALIDATE", "DO LOG"))
    partial = check(sample, runtime, "standard", facts={"READY": True})
    assert first in emit(events, partial, {}, "partial", observer="reviewer")
    write(sample, POLICY, GOOD)
    fixed = check(sample, runtime, "standard", facts={"READY": True})
    assert emit(events, fixed, {}, "fixed", observer="reviewer") == {}
    rows = [json.loads(line) for line in events.read_bytes().splitlines()]
    assert [r["run_id"] for r in rows if r["metadata"]["finding_id"] == first] == [
        "before",
        "fixed",
    ]


def test_event_journal_separates_check_profiles_and_incomplete_restarts(sample, tmp_path):
    events = tmp_path / "events.jsonl"
    args = cli(sample, "--events", events)
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    assert main(args) == 1
    write(sample, POLICY, "DOCUMENT INCOMPLETE")
    assert main(args) == 1
    write(sample, POLICY, GOOD)
    assert main([*args, "--mode", "contracts"]) == 0
    before = events.read_bytes()
    assert all(json.loads(x)["metadata"]["state"] == "detected" for x in before.splitlines())
    assert main(args) == 0
    assert len(events.read_bytes().splitlines()) == 2 * len(before.splitlines())


@pytest.mark.parametrize("broken", [b'{"unfinished":', b'{"a":1,"a":2}\n', b"bad\n"])
def test_event_journal_preserves_broken_stream(sample, tmp_path, capsys, broken):
    events = tmp_path / "events.jsonl"
    events.write_bytes(broken)
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    assert main(cli(sample, "--events", events)) == 2
    assert events.read_bytes() == broken
    assert "unfinished" not in capsys.readouterr().err


def test_event_journal_refuses_malformed_matching_metadata(sample, capsys):
    events = sample / "events.jsonl"
    args = cli(sample, "--events", events)
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    assert main(args) == 1
    capsys.readouterr()
    first = json.loads(events.read_bytes().splitlines()[0])
    first["metadata"]["code"] = first["summary"] = "private\nmessage"
    poisoned = encode(first) + b"\n"
    events.write_bytes(poisoned)
    write(sample, POLICY, GOOD)
    assert main(args) == 2 and events.read_bytes() == poisoned
    assert "private" not in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX stream lock")
def test_event_journal_rejects_simultaneous_writer(sample, capsys):
    import fcntl

    events = sample / "events.jsonl"
    args = cli(sample, "--events", events)
    write(sample, POLICY, GOOD.replace("ASSERT READY", "ASSERT FALSE"))
    with events.open("wb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert main(args) == 2 and events.read_bytes() == b""
    assert main(args) == 1 and events.read_bytes()


# No GitHub credentials or live access in these tests. Only fixed API fields
# participate in an observation. Commit bodies and check names can be private.
def _branch(*contexts, protected=True, name="main"):
    return {
        "name": name,
        "protected": protected,
        "commit": {"sha": "7" * 40, "message": "never-echo-private-text"},
        "protection": {
            "required_status_checks": {
                "enforcement_level": "non_admins" if contexts else "off",
                "contexts": list(contexts),
            }
        },
    }


def _checks(*checks):
    return {
        "type": "required_status_checks",
        "parameters": {"required_status_checks": [{"context": c} for c in checks]},
    }


def _approval(count=1, stale=True):
    return {
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": count,
            "dismiss_stale_reviews_on_push": stale,
        },
    }


def _github(monkeypatch, *replies):
    import http.client

    calls = []
    queue = list(replies)

    class Connection:
        def __init__(self, host, timeout):
            assert host == "api.github.com" and 0 < timeout <= 10

        def request(self, method, path, *, headers):
            assert method == "GET" and path.startswith("/repos/semcod/welllint/")
            calls.append((path, headers.copy()))

        def getresponse(self):
            spec = queue.pop(0)
            if isinstance(spec, OSError):
                raise spec
            self.status, body, self.headers = spec if isinstance(spec, tuple) else (200, spec, {})
            self.body = body if isinstance(body, bytes) else encode(body)
            return self

        def getheader(self, name, default=None):
            return self.headers.get(name.lower(), default)

        def read(self, size):
            assert 0 < size <= 1_048_577
            return self.body[:size]

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    return calls


def _guard_cli(*args):
    return _local_cli("--github-branch", "main", "--require-check", "quality", *args)


def test_branch_guard_classic_and_active_rules_feed_dsl(sample, monkeypatch, capsys):
    write(sample, POLICY, GOOD.replace("READY", "BRANCH_GUARDS_PRESENT"))
    monkeypatch.setenv("GITHUB_TOKEN", "never-echo-default")
    calls = _github(
        monkeypatch, _branch("quality"), [_checks("other check", "private-context"), _approval()]
    )
    args = _guard_cli(
        "--require-check", "other check", "--require-current-review", "--standard-root", sample
    )
    assert main(args) == 0
    data = capsys.readouterr().out
    report = json.loads(data)
    assert report["valid"] and report["facts"]["BRANCH_GUARDS_PRESENT"]
    coverage = report["coverage"]
    assert coverage["protected_approval"] == coverage["runtime_execution"] == "not_checked"
    observation = coverage["branch_protection"]
    assert observation["status"] == "passed" and observation["matched_checks"] == 2
    assert observation["head"] == "7" * 40 and observation["current_review"] is True
    assert len(calls) == 2 and all("Authorization" not in headers for _, headers in calls)
    assert all(text not in data for text in ("never-echo", "other check", "private-context"))
    assert report["authority"] == "none"


@pytest.mark.parametrize(
    "branch,rules,expected",
    [
        (_branch(protected=False), [], "CI-BRANCH-UNPROTECTED"),
        (_branch("Quality"), [], "CI-CHECK-REQUIRED"),
        (_branch(), [_checks("quality extra")], "CI-CHECK-REQUIRED"),
        (_branch(), [_checks("quality")], None),
        (_branch("quality"), [], None),
    ],
)
def test_branch_guard_compares_exact_names(monkeypatch, capsys, branch, rules, expected):
    calls = _github(monkeypatch, branch, rules)
    assert main(_guard_cli()) == (1 if expected else 0)
    out = json.loads(capsys.readouterr().out)
    assert codes(out) == ({expected} if expected else set())
    assert out["facts"]["CI_DECLARED"] and out["facts"]["BRANCH_GUARDS_PRESENT"] == (not expected)
    assert len(calls) == 2


@pytest.mark.parametrize("count,stale", [(1, True), (0, True), (2, False)])
def test_branch_guard_current_review_checks_classic_when_needed(monkeypatch, capsys, count, stale):
    reviews = {"required_approving_review_count": count, "dismiss_stale_reviews": stale}
    calls = _github(
        monkeypatch, _branch("quality"), [_approval(0)], {"required_pull_request_reviews": reviews}
    )
    assert main(_guard_cli("--require-current-review")) == (0 if count and stale else 1)
    report = json.loads(capsys.readouterr().out)
    assert codes(report) == (set() if count and stale else {"CI-REVIEW-REQUIRED"})
    assert calls[-1][0].endswith("/branches/main/protection")


@pytest.mark.parametrize(
    "reply",
    [
        (_branch(), (403, {"message": "never-echo"}, {})),
        (_branch(), (404, {}, {})),
        (_branch(), (200, [], {"link": '<https://private.invalid>; rel="next"'})),
        (_branch(), (301, {}, {"location": "https://private.invalid"})),
        (_branch(), OSError("never-echo")),
        (_branch(), b'{"a":1,"a":2}'),
        (_branch(), b"x" * 1_048_577),
        (_branch(), [_checks(None)]),
        (_branch(), [_approval(True)]),
        (_branch(), [{"type": "required_status_checks", "parameters": {}}]),
        (_branch(), {"type": "required_status_checks"}),
        (_branch(protected=False), [_checks("quality")]),
        (_branch(name="wrong"), []),
        ({**_branch(), "commit": {"sha": "123"}}, []),
        (_branch(protected="true"), []),
    ],
)
def test_branch_guard_rejects_incomplete_or_conflicting_observations(monkeypatch, capsys, reply):
    calls = _github(monkeypatch, *reply)
    assert main(_guard_cli()) == 2
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert codes(report) == {"PROTECTION-UNAVAILABLE"}
    assert report["coverage"]["branch_protection"]["status"] == "unavailable"
    assert not report["facts"]["BRANCH_GUARDS_PRESENT"]
    assert 1 <= len(calls) <= 2 and "never-echo" not in raw and "private.invalid" not in raw


def test_branch_guard_offline_default_and_no_forged_fact(monkeypatch, capsys, runtime):
    calls = _github(monkeypatch)
    assert main(_local_cli()) == 0
    assert "branch_protection" not in json.loads(capsys.readouterr().out)["coverage"]
    for args in (
        _local_cli("--github-branch", "main"),
        _local_cli("--require-check", "test"),
        _local_cli("--require-current-review"),
        _guard_cli("--require-check", "quality"),
        _guard_cli("--ref", "a" * 40),
        _guard_cli("--mode", "standard"),
        _guard_cli("--mode", "contracts"),
        _guard_cli("--repo", "bad/repo/path"),
    ):
        assert main(args) == 2
    with pytest.raises(Invalid):
        check(ROOT, runtime, "project", repository=REPO, facts={"BRANCH_GUARDS_PRESENT": True})
    assert not calls


@pytest.mark.parametrize(
    "name",
    [
        "../private",
        "/main",
        "main//prod",
        "bad?token",
        "main#test",
        "test.lock",
        "x/.git",
        "main\n",
        "-main",
        "main/",
    ],
)
def test_branch_guard_rejects_ambiguous_names(monkeypatch, name):
    calls = _github(monkeypatch)
    assert main(_local_cli(f"--github-branch={name}", "--require-check", "gate")) == 2
    assert not calls


def test_branch_guard_opt_in_auth_is_bound_to_the_api(monkeypatch, capsys):
    import io

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"private-sentinel\n")))
    calls = _github(monkeypatch, _branch("gate", name="release/dev"), [])
    args = _local_cli(
        "--github-branch", "release/dev", "--require-check", "gate", "--github-token-stdin"
    )
    assert main(args) == 0
    assert [path for path, _ in calls] == [
        "/repos/semcod/welllint/branches/release%2Fdev",
        "/repos/semcod/welllint/rules/branches/release%2Fdev",
    ]
    assert all(headers["Authorization"] == "Bearer private-sentinel" for _, headers in calls)
    for invalid in [b"", b"\n", b"a b", b"x\r\n", b"a" * 513]:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(invalid)))
        assert main(args) == 2
    output = capsys.readouterr()
    assert len(calls) == 2 and "private-sentinel" not in output.out + output.err


def test_branch_guard_observes_only_its_own_repository(monkeypatch, runtime):
    from welllint.protection import BranchProbe

    calls = _github(monkeypatch)
    probe = BranchProbe(REPO, "main", ["quality"])
    with pytest.raises(Invalid):
        check(ROOT, runtime, "project", repository="semcod/welllint", branch_probe=probe)
    with pytest.raises(Invalid):
        check(ROOT, runtime, "project", repository=REPO, branch_probe=probe, ref="a" * 40)
    assert not calls


def test_branch_guard_unavailable_keeps_unresolved_ticket_on_restart(tmp_path, capsys, monkeypatch):
    events = tmp_path / "events.jsonl"
    bundle = tmp_path / "current.json"
    args = _guard_cli("--events", events, "--proposals", bundle)
    _github(monkeypatch, _branch(protected=False), [])
    assert main(args) == 1
    original = json.loads(events.read_bytes())["metadata"]
    assert original["state"] == "detected" and original["code"] == "CI-BRANCH-UNPROTECTED"
    (proposal,) = json.loads(bundle.read_bytes())
    assert proposal["source"]["finding_id"] == original["finding_id"]
    assert "needs-human" in proposal["labels"]
    pytest.importorskip("planfile")
    db = tmp_path / "private"
    admitted = admit(db, [proposal])[0]
    assert admitted["created"] and admit(db, [proposal])[0]["ticket_id"] == admitted["ticket_id"]
    _github(monkeypatch, (403, {"message": "never-echo"}, {}))
    assert main(["watch", *args[1:], "--cycles", "1"]) == 2
    first, outage = [json.loads(r)["metadata"] for r in events.read_bytes().splitlines()]
    assert first == original and outage["state"] == "detected"
    assert outage["failure_class"] == "transient_infra"
    assert outage["code"] == "PROTECTION-UNAVAILABLE"
    _github(monkeypatch, _branch("quality"), [])
    assert main(args) == 0
    assert json.loads(bundle.read_bytes()) == []
    meta = [json.loads(r)["metadata"] for r in events.read_bytes().splitlines()]
    assert len(meta) == 4 and [m["state"] for m in meta] == ["detected"] * 2 + ["absent"] * 2
    assert {m["finding_id"] for m in meta[2:]} == {first["finding_id"], outage["finding_id"]}
    assert "never-echo" not in capsys.readouterr().out + events.read_text()


def test_branch_guard_does_not_conflate_local_and_distinct_remote_profiles(tmp_path, monkeypatch):
    stream = tmp_path / "status.jsonl"
    _github(monkeypatch, _branch(protected=False), [], _branch("other"), [])
    assert main(_guard_cli("--events", stream)) == 1
    before = stream.read_bytes()
    assert main(_local_cli("--events", stream)) == 0
    assert (
        main(_local_cli("--events", stream, "--github-branch", "main", "--require-check", "other"))
        == 0
    )
    assert before == stream.read_bytes()


def test_branch_guard_refreshes_and_honors_rate_reset_without_stale_pass(monkeypatch):
    from types import SimpleNamespace

    from welllint import Report, protection

    now = [1000.0]
    clock = SimpleNamespace(monotonic=lambda: now[0], time=lambda: 4000 + now[0])
    monkeypatch.setattr(protection, "time", clock)
    quota = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "5800"}
    calls = _github(monkeypatch, _branch("quality"), (200, [], quota), _branch(protected=False), [])
    probe = protection.BranchProbe("semcod/welllint", "main", ["quality"])

    def result(t):
        now[0] = t
        report = Report("semcod/welllint", "project", None)
        probe.observe(report)
        return report.coverage["branch_protection"]["status"]

    assert result(1000) == result(1299) == "passed" and len(calls) == 2
    assert result(1301) == result(1799) == "unavailable" and len(calls) == 2
    assert result(1802) == "missing" and len(calls) == 4


def test_branch_guard_last_api_request_does_not_spend_quota_twice(monkeypatch, capsys):
    quota = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "2100000000"}
    calls = _github(monkeypatch, (200, _branch("quality"), quota), [])
    assert main(_guard_cli()) == 2
    assert len(calls) == 1
    assert codes(json.loads(capsys.readouterr().out)) == {"PROTECTION-UNAVAILABLE"}


@pytest.mark.parametrize(
    "reply,expected",
    [
        ((404, {"message": "Branch not protected"}, {}), "CI-REVIEW-REQUIRED"),
        ((404, {"message": "Not Found"}, {}), "PROTECTION-UNAVAILABLE"),
        ((403, {"message": "denied"}, {}), "PROTECTION-UNAVAILABLE"),
        ({}, "PROTECTION-UNAVAILABLE"),
        ({"required_pull_request_reviews": []}, "PROTECTION-UNAVAILABLE"),
    ],
)
def test_branch_guard_classic_absence_requires_disambiguation(monkeypatch, capsys, reply, expected):
    _github(monkeypatch, _branch("quality"), [], reply)
    assert main(_guard_cli("--require-current-review")) == (1 if expected.startswith("CI-") else 2)
    assert codes(json.loads(capsys.readouterr().out)) == {expected}


def test_branch_guard_checks_agree_with_the_classic_branch_projection(monkeypatch, capsys):
    data = _branch("quality")
    settings = data["protection"]["required_status_checks"]
    settings["checks"] = [{"context": "private-unrelated", "app_id": 7}]
    _github(monkeypatch, data, [])
    assert main(_guard_cli()) == 2
    assert codes(json.loads(capsys.readouterr().out)) == {"PROTECTION-UNAVAILABLE"}
    settings["checks"] = [{"context": "quality", "app_id": 7}]
    _github(monkeypatch, data, [])
    assert main(_guard_cli()) == 0
    snapshot = json.loads(capsys.readouterr().out)["coverage"]["branch_protection"]
    assert snapshot["classic_status_enforcement"] == "non_admins"
    assert snapshot["bypass_policy"] == snapshot["check_source"] == "not_checked"


def test_branch_guard_explicit_names_cannot_come_from_checkout(monkeypatch, capsys):
    calls = _github(monkeypatch)
    args = _guard_cli()
    i = args.index("--repo")
    assert main(args[:i] + args[i + 2 :]) == 2
    assert not calls and not capsys.readouterr().out


def test_branch_guard_inconclusive_permission_does_not_close_review(monkeypatch, tmp_path, capsys):
    path = tmp_path / "findings.jsonl"
    args = _guard_cli("--events", path, "--require-current-review")
    _github(monkeypatch, _branch("quality"), [], {"required_pull_request_reviews": None})
    assert main(args) == 1
    _github(monkeypatch, _branch("quality"), [], (403, {}, {}))
    assert main(args) == 2
    assert all(
        json.loads(r)["metadata"]["state"] == "detected" for r in path.read_bytes().splitlines()
    )
    _github(monkeypatch, _branch("quality"), [_approval()])
    assert main(args) == 0
    records = [json.loads(line)["metadata"] for line in path.read_bytes().splitlines()]
    assert len(records) == 4
    assert {r["code"] for r in records if r["state"] == "absent"} == {
        "PROTECTION-UNAVAILABLE",
        "CI-REVIEW-REQUIRED",
    }


def test_branch_guard_validates_target_before_reading_credentials(monkeypatch, capsys):
    import io

    source = io.BytesIO(b"private-sentinel\n")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(source))
    calls = _github(monkeypatch)
    args = _local_cli(
        "--github-branch", "../main", "--require-check", "gate", "--github-token-stdin"
    )
    assert main(args) == 2
    assert source.tell() == 0 and not calls
    output = capsys.readouterr()
    assert "private-sentinel" not in output.out + output.err


def test_branch_guard_reads_a_single_bounded_line_without_retaining_the_pipe(monkeypatch):
    import io
    import weakref

    from welllint.protection import BranchProbe

    source = io.BytesIO(b"private-sentinel\nsecond-line\n")
    handle = weakref.ref(source)
    calls = _github(monkeypatch)
    probe = BranchProbe(REPO, "main", ["quality"], credential_stream=source)
    assert source.readline() == b"second-line\n"
    del source
    assert handle() is None
    assert "private-sentinel" not in repr(probe) and not calls


def test_branch_guard_rejects_text_stream(monkeypatch):
    import io

    from welllint.protection import BranchProbe

    calls = _github(monkeypatch)
    with pytest.raises(Invalid):
        BranchProbe(REPO, "main", ["quality"], credential_stream=io.StringIO("invalid\n"))
    assert not calls
