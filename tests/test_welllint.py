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
