"""Exercise the published workflow step against real, isolated Git objects."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path(os.environ.get("WELLLINT_RUNTIME", ROOT / ".subactor/cache/welllint")).resolve()
RESERVED = [".worktrees"] + [
    ".subactor/" + part
    for part in ("leases", "sessions", "recovery", "receipts", "cache", "snapshots")
]
MARKER = b"opaque-operational-fixture"
POLICY = b"""DOCUMENT TEST
VERSION 1
MODE STRICT
PURPOSE "Check the fixture"
POLICY "semcod.welllint/standard/v1"
OWNER = "example/check"
INPUTS IN ["READY"]
RULE TEST-001 TYPE REQUIRED
WHEN TRUE
ASSERT READY
DO VALIDATE "tests/check.py"
"""


class Candidate:
    """The checkout remains empty. Only immutable trees describe the target."""

    def __init__(self, path):
        self.root = path / "candidate"
        self.root.mkdir()
        self.runner = path / "trusted"
        self.runner.mkdir()
        (self.runner / "welllint-verify").symlink_to(sys.prefix, target_is_directory=True)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--quiet")
        self.add("src/reg/test.policy", POLICY)
        self.add("tests/check.py", b"pass\n")
        self.base = self.commit()
        job = yaml.safe_load((ROOT / ".github/workflows/welllint.yml").read_text())["jobs"][
            "verify"
        ]
        self.script = next(step["run"] for step in job["steps"] if step.get("id") == "scan")

    def git(self, *args, data=b""):
        return (
            subprocess.check_output(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                cwd=self.root,
                env=self.env,
                input=data,
                timeout=15,
            )
            .decode()
            .strip()
        )

    def add(self, name, data=MARKER, mode="100644"):
        oid = self.git("hash-object", "-w", "--stdin", data=data)
        self.git("update-index", "--add", "--cacheinfo", mode, oid, name)
        return oid

    def commit(self):
        tree = self.git("write-tree")
        parents = ["-p", self.head] if hasattr(self, "head") else []
        self.head = self.git("commit-tree", tree, *parents, "-m", "static input")
        self.git("update-ref", "HEAD", self.head)
        return self.head

    def run(self, *, mode="contracts", event="pull_request", **overrides):
        output = self.runner / "receipt"
        output.unlink(missing_ok=True)
        env = dict(
            self.env,
            GITHUB_EVENT_NAME=event,
            GITHUB_WORKSPACE=str(self.root),
            GITHUB_SHA=self.head,
            GITHUB_REPOSITORY="example/check",
            WELLMANIFEST_BASE_SHA=self.base,
            WELLLINT_MODE=mode,
            WELLLINT_RUNTIME=str(CACHE),
            RUNNER_TEMP=str(self.runner),
            GITHUB_OUTPUT=str(output),
        )
        env.update(overrides)
        proc = subprocess.run(
            ["bash", "-ec", self.script],
            cwd=self.runner,
            check=False,
            capture_output=True,
            env=env,
            timeout=45,
        )
        data = (
            dict(line.split("=", 1) for line in output.read_text().splitlines())
            if output.exists()
            else {}
        )
        log = proc.stdout + proc.stderr
        assert MARKER not in log and b"::warning::" not in log
        if data:
            assert set(data) == {"checked_revision", "errors", "report_sha256"}
            assert data["checked_revision"] == self.head and len(data["report_sha256"]) == 64
        return proc.returncode, log, data


@pytest.fixture
def candidate(tmp_path):
    return Candidate(tmp_path)


@pytest.mark.parametrize("namespace", RESERVED)
def test_reserved_namespace_gets_one_stable_finding(candidate, namespace):
    oid = candidate.add(namespace + "/concealed-sentinel\n::warning::fixture")
    candidate.add(namespace + "/archive/second")
    candidate.commit()
    status, log, data = candidate.run()
    assert status == 1 and data["errors"] == "1"
    assert log.count(b"GOV-TRACKED-STATE") == 1
    assert b"concealed-sentinel" not in log and oid.encode() not in log
    key = ["example/check", "GOV-TRACKED-STATE", ".", namespace]
    expected = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()
    assert expected.encode() in log


@pytest.mark.parametrize("mode", ["standard", "contracts", "project", "all"])
def test_storage_precedes_scanning_and_never_uses_candidate_scripts(candidate, mode):
    for path in RESERVED:
        candidate.add(path + "/entry")
    candidate.add("welllint.py", b"raise RuntimeError('untrusted')\n")
    candidate.commit()
    status, log, data = candidate.run(mode=mode, WELLLINT_RUNTIME=str(candidate.root / "absent"))
    assert status == 1 and data["errors"] == str(len(RESERVED))
    assert log.count(b"GOV-TRACKED-STATE") == len(RESERVED) and b"untrusted" not in log


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "push"])
def test_only_versioned_root_namespaces_are_reserved(candidate, event):
    candidate.add(".subactor/manifest.json", b"{}")
    candidate.add(".subactor/cache-notes/readme.md")
    candidate.add("examples/.subactor/cache/file")
    candidate.add("docs/.worktrees/notes")
    candidate.add(".worktrees-sample/data")
    candidate.commit()
    local = candidate.root / ".subactor/recovery"
    local.mkdir(parents=True)
    (local / "debug").write_bytes(MARKER)
    status, log, data = candidate.run(event=event)
    assert status == 0 and data["errors"] == "0" and b"GOV-TRACKED-STATE" not in log


def test_tracked_symlink_and_gitlink_are_detected_without_dereferencing(candidate):
    candidate.add(".subactor/cache", b"../unreachable", mode="120000")
    candidate.git("update-index", "--add", "--cacheinfo", "160000", candidate.base, ".worktrees")
    candidate.commit()
    status, log, data = candidate.run()
    assert status == 1 and data["errors"] == "2" and log.count(b"GOV-TRACKED-STATE") == 2


def test_untracking_the_runtime_state_restores_the_original_check(candidate):
    candidate.add(".subactor/recovery/file")
    candidate.add(".gitignore", b"/.subactor/recovery/\n")
    candidate.commit()
    assert candidate.run()[0] == 1
    candidate.base = candidate.head
    candidate.git("update-index", "--force-remove", ".subactor/recovery/file")
    candidate.commit()
    status, log, data = candidate.run()
    assert status == 0 and data["errors"] == "0" and b"GOV-TRACKED-STATE" not in log


def test_binding_checks_take_precedence(candidate):
    candidate.add(".subactor/sessions/item")
    candidate.commit()
    status, log, data = candidate.run(GITHUB_SHA="f" * 40)
    assert status == 2 and not data and b"GOV-TRACKED-STATE" not in log


def test_symlink_cannot_substitute_for_the_state_root(candidate):
    candidate.add(".subactor", b"../unreachable", mode="120000")
    candidate.commit()
    status, log, data = candidate.run()
    assert status == 2 and b"Invalid operational state root" in log and not data


def test_unreadable_state_tree_is_incomplete(candidate):
    missing = "f" * 40
    record = f"040000 tree {missing}\t.subactor\n"
    tree = candidate.git("mktree", "--missing", data=record.encode())
    candidate.head = candidate.git("commit-tree", tree, "-p", candidate.base, "-m", "incomplete")
    candidate.git("update-ref", "HEAD", candidate.head)
    status, log, data = candidate.run()
    assert status == 2 and b"Cannot verify tracked runtime state" in log
    assert missing.encode() not in log and not data
