"""Opt-in aggregate Wellman checks for a trusted local working tree."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

from . import Invalid, Report, decode, digest, encode

# -I ignores PYTHONPATH and the checkout. Verify the child's own installation
# before entering the same dispatcher as python -m wellman.
_ENTRY = """
import runpy, sys
from importlib.metadata import version
expected = sys.argv.pop(1)
if version("wellman") != expected:
    raise SystemExit(78)
import wellman
if wellman.__version__ != expected:
    raise SystemExit(78)
runpy.run_module("wellman", run_name="__main__", alter_sys=True)
"""
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
_CODE = re.compile(r"[A-Z][A-Z0-9_-]{1,93}")
_SKIPPED = {"version_mismatch", "unavailable"}


def validate(expected, mode, repository, ref):
    if (
        not isinstance(expected, str)
        or not _VERSION.fullmatch(expected)
        or not repository
        or ref is not None
        or mode not in {"project", "all"}
    ):
        raise Invalid("require a local project, explicit repository and exact Wellman version")


def _run(root: Path, expected: str) -> tuple[int, bytes]:
    env = dict(os.environ, WELLMAN_NO_AUTO_HOST_SYNC="1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"):
        env.pop(name, None)
    result = subprocess.run(
        [sys.executable, "-IB", "-c", _ENTRY, expected, "check", "--root", str(root), "--json"],
        cwd=root,
        check=False,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=60,
    )
    return result.returncode, result.stdout


def _observe(root, rc, raw):
    data = decode(raw)
    if (
        rc not in (0, 1)
        or not isinstance(data, dict)
        or data.get("root") != str(root)
        or data.get("validation_scope") != "implemented-checks"
        or data.get("runtime_enforcement") != "not_checked"
        or not isinstance(data.get("findings"), list)
        or data.get("valid") is not (rc == 0)
    ):
        raise Invalid("unbound aggregate result")
    codes = []
    for finding in data["findings"]:
        if (
            not isinstance(finding, dict)
            or finding.get("severity") not in ("ERROR", "WARNING", "INFO")
            or not isinstance(finding.get("code"), str)
            or not _CODE.fullmatch(finding["code"])
        ):
            raise Invalid("malformed finding")
        codes.append((finding["severity"], finding["code"]))
    errors = [code for severity, code in codes if severity == "ERROR"]
    warnings = sum(severity == "WARNING" for severity, _ in codes)
    if (
        type(data.get("error_count")) is not int
        or type(data.get("warning_count")) is not int
        or data["error_count"] != len(errors)
        or data["warning_count"] != warnings
        or bool(errors) != bool(rc)
    ):
        raise Invalid("inconsistent aggregate result")
    return errors, warnings, digest(encode(sorted(codes)))


def incomplete(result):
    return result["coverage"].get("wellman_check", {}).get("status") in _SKIPPED


def observe(report: Report, root: Path, expected: str, installed: str) -> None:
    report.facts["WELLMAN_VALID"] = False
    coverage = {"expected": expected, "status": "unavailable"}
    report.coverage["wellman_check"] = coverage
    if expected != installed:
        coverage["status"] = "version_mismatch"
        report.issue("WELLMAN-VERSION", ".", "Install the reviewed Wellman version.", expected)
        return
    try:
        root = root.resolve(strict=True)
        rc, raw = _run(root, expected)
        errors, warnings, checksum = _observe(root, rc, raw)
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        report.issue(
            "WELLMAN-UNAVAILABLE",
            ".",
            "Check the interpreter and rerun the local Wellman command.",
            expected,
        )
        return
    report.facts["WELLMAN_VALID"] = not errors
    coverage.update(
        status="failed" if errors else "passed",
        errors=len(errors),
        warnings=warnings,
        observation_sha256=checksum,
    )
    for code in sorted(set(errors)):
        report.issue(
            "GOV-WELLMAN", ".", f"Run wellman check --json locally and resolve {code}.", code
        )
