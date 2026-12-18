"""Static adoption controls. Presence and consistency never confer merge authority."""

from __future__ import annotations

import re
import shlex
import tomllib
from contextlib import ExitStack
from importlib.metadata import version
from itertools import pairwise
from pathlib import Path

from wellman.docs_adoption import SUPPORTED_DOCS_POLICIES

from . import REVISION, SLUG, Invalid, Report, Tree, digest, encode, valid_path
from . import native as wellman_check
from .contracts import RUNTIME_ID, Runtime, compare, scan_contracts
from .protection import BranchProbe

MANIFEST = ".governance/manifest.json"
LOCK = ".governance/manifest.lock.json"
BINDING = ".governance/docs.json"
REQUIRED = ".governance/standard-requirements.json"
CHECKS = ".governance/required-checks.json"
GATE = "project/governance-check.sh"
GATES = {GATE, ".githooks/pre-commit", "project/new-ticket.sh"}
FACTS = {
    "GOVERNED",
    "VERSIONS_MATCH",
    "REQUIREMENTS_MET",
    "DSL_VALID",
    "CI_DECLARED",
    "WELLMAN_DEPENDENCY",
    "WELLMAN_VALID",
    "BRANCH_GUARDS_PRESENT",
}
BROKEN = (Invalid, ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError)


def native(tree, report, trusted_lock):
    if MANIFEST not in tree.files:
        report.issue("GOV-MANIFEST", MANIFEST, "Initialize native governance.")
    if LOCK not in tree.files:
        report.issue("GOV-LOCK-MISSING", LOCK, "Adopt a published native governance lock.")
        return {}
    lock = tree.json(LOCK)
    if trusted_lock and tree.hashes[LOCK] != trusted_lock:
        report.issue("GOV-LOCK-PIN", LOCK, "Compare the lock with the independently approved pin.")
    pin = lock["standard"]
    declaration = tree.json(MANIFEST)
    if (
        declaration["schema"] != "new-project.governance/v2"
        or pin.get("publicationStatus") != "published"
        or pin.get("sourceRepository") != "wellmanifest/new-project"
        or pin.get("id") != "wellmanifest/new-project"
        or not REVISION.fullmatch(pin["sourceRevision"])
        or not re.fullmatch(r"\d+\.\d+\.\d+", pin["version"])
        or any(declaration["standard"].get(k) != pin[k] for k in ("id", "version"))
    ):
        report.issue("GOV-PIN", MANIFEST, "Align the declared standard with its published pin.")
    managed = lock["managedFiles"]
    if (
        not isinstance(managed, dict)
        or not (GATES | {".governance/package-manifest.json"}) <= managed.keys()
    ):
        report.issue(
            "GOV-COVERAGE", LOCK, "Include the allocator, commit hook, package map and gate."
        )
    for path in sorted(managed):
        if (
            not valid_path(path)
            or not tree.exists(path)
            or digest(tree.read(path)) != managed[path]
        ):
            report.issue(
                "GOV-MANAGED", LOCK, "Restore the managed file from the published source.", path
            )
        report.coverage["managed"] += 1
    for path in sorted(GATES):
        if not tree.exists(path) or not (tree.files[path][0] & 0o111):
            report.issue("GOV-GATE", path, "Restore an executable governance entry point.")
    for path in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".github/copilot-instructions.md"):
        if tree.exists(path) and b"Reviewer Block Mitigation" in tree.read(path):
            report.issue("GOV-REVIEW", path, "Review obsolete reviewer fallback instructions.")
    return pin


def checks(tree, report):
    if CHECKS not in tree.files:
        report.issue("CI-MISSING", CHECKS, "Bind required checks to the target repository.")
        return
    config = tree.json(CHECKS)
    if config["repository"].lower() != report.repository.lower():
        report.issue("CI-OWNER", CHECKS, "Bind required checks to the correct repository.")
    required = config["requiredChecks"]
    if not isinstance(required, list) or not required:
        raise Invalid("empty checks")
    for item in required:
        wf = item["workflowFile"]
        if (
            not tree.exists(wf)
            or not wf.startswith(".github/workflows/")
            or not item["name"].strip()
            or not tree.read(wf).strip()
        ):
            report.issue(
                "CI-WORKFLOW", CHECKS, "Supply the declared workflow or review its migration."
            )
        report.coverage["declared_checks"] += 1


def requirements(tree, report):
    required = set()
    if REQUIRED in tree.files:
        data = tree.json(REQUIRED)
        specs = data["requirements"]
        if data.get("schema") != "wellman.standard-requirements/v1" or not isinstance(specs, list):
            raise Invalid("requirements")
        for spec in specs:
            name = spec["id"]
            if not SLUG.fullmatch(name) or name in required:
                raise Invalid("duplicate or invalid requirement")
            required.add(name)
    artifacts = {
        "wellmanifest/docs": BINDING,
        "wellmanifest/logs": "errors/README.md",
        "wellmanifest/poa": ".governance/poa.json",
    }
    for name in sorted(required):
        if name not in artifacts:
            report.issue(
                "GOV-UNVERIFIED", REQUIRED, "Require a domain checker for this standard.", name
            )
        elif not tree.exists(artifacts[name]) or not tree.read(artifacts[name]).strip():
            report.issue(
                "GOV-ARTIFACT", artifacts[name], "Supply the required adoption artifact.", name
            )
    report.coverage["requirements"] = len(required)
    if BINDING in tree.files:
        binding = tree.json(BINDING)
        if (
            binding.get("schema") != "wellmanifest.docs/adoption/v1"
            or binding.get("standard") != "wellmanifest/docs"
            or binding["repository"].lower() != report.repository.lower()
            or binding["source_revision"] not in SUPPORTED_DOCS_POLICIES
            or SUPPORTED_DOCS_POLICIES[binding["source_revision"]] != binding["policy_sha256"]
        ):
            report.issue(
                "GOV-DOCS-DRIFT",
                BINDING,
                "Check repository identity, policy digest and installed Wellman support.",
            )
        if not tree.exists("docs/README.md"):
            report.issue("GOV-DOCS-INDEX", "docs/README.md", "Index the repository documentation.")


def _toml(tree, path):
    return tomllib.loads(tree.read(path).decode())


def packaging(tree, report, pin):
    versions = {}
    if "VERSION" in tree.files:
        versions["VERSION"] = tree.read("VERSION").decode().strip()
    if "pyproject.toml" in tree.files:
        name = "pyproject.toml"
        spec = _toml(tree, name)
        py = spec.get("project", {})
        if "version" in py:
            versions[name] = py["version"]
        tool = spec.get("tool", {})
        link = tool.get("wellmanifest", {})
        opts = tool.get("pytest", {}).get("ini_options", {}).get("addopts", [])
        opts = shlex.split(opts) if isinstance(opts, str) else opts
        if pin and (
            link.get("revision") != pin["sourceRevision"]
            or link.get("standard") != pin["version"]
            or link.get("gate") != GATE
            or not any(a == "-p" and b == "wellmanifest_governance" for a, b in pairwise(opts))
        ):
            report.issue(
                "PKG-BINDING", name, "Align the pytest plugin, gate and exact standard pin."
            )
        deps = py.get("dependencies", []) + [
            dep for group in py.get("optional-dependencies", {}).values() for dep in group
        ]
        for group in spec.get("dependency-groups", {}).values():
            deps.extend(dep for dep in group if isinstance(dep, str))
        if not any(re.match(r"(?i)^wellman(?:[\s<>=!~@;\[]|$)", d.strip()) for d in deps):
            report.issue(
                "PKG-WELLMAN", name, "Declare the full Wellman runtime for Python projects."
            )
        if "uv.lock" in tree.files and py.get("name") and py.get("version"):
            canonical = lambda s: re.sub(r"[-_.]+", "-", s).lower()
            for item in _toml(tree, "uv.lock")["package"]:
                if (
                    canonical(item["name"]) == canonical(py["name"])
                    and any(
                        item.get("source", {}).get(k) == "."
                        for k in ("editable", "virtual", "directory")
                    )
                    and item.get("version") != py["version"]
                ):
                    report.issue(
                        "PKG-UV", "uv.lock", "Refresh the local package entry with pyproject.toml."
                    )
    if "package.json" in tree.files:
        node = tree.json("package.json")
        if "version" in node:
            versions["package.json"] = node["version"]
        if "package-lock.json" in tree.files and node.get("version"):
            locked = tree.json("package-lock.json")
            for obj in (locked, locked.get("packages", {}).get("", {})):
                if "version" in obj and obj["version"] != node["version"]:
                    report.issue("PKG-NPM", "package-lock.json", "Refresh the root package lock.")
    if "Cargo.toml" in tree.files:
        rust = _toml(tree, "Cargo.toml").get("package", {})
        if isinstance(rust.get("version"), str):
            versions["Cargo.toml"] = rust["version"]
    if "Cargo.lock" in tree.files and "Cargo.toml" in versions:
        for item in _toml(tree, "Cargo.lock").get("package", []):
            if (
                "source" not in item
                and item.get("name") == rust["name"]
                and item.get("version") != versions["Cargo.toml"]
            ):
                report.issue("PKG-CARGO", "Cargo.lock", "Refresh the local crate version.")
    expected = next(iter(versions.values()), None)
    for path, actual in versions.items():
        if not isinstance(actual, str) or not actual or actual != expected:
            report.issue("PKG-VERSION", path, "Keep root release versions in the same change.")
    report.coverage["versions"] = len(versions)


def _project(tree, report, trusted_lock):
    try:
        pin = native(tree, report, trusted_lock)
    except BROKEN:
        report.issue("GOV-INVALID", LOCK, "Malformed or inaccessible project input.", "GOVERNED")
        pin = {}
    report.facts["GOVERNED"] = not report.findings
    for key, path, run in [
        ("CI_DECLARED", CHECKS, lambda: checks(tree, report)),
        ("REQUIREMENTS_MET", REQUIRED, lambda: requirements(tree, report)),
        ("VERSIONS_MATCH", "pyproject.toml", lambda: packaging(tree, report, pin)),
    ]:
        start = len(report.findings)
        try:
            run()
        except BROKEN:
            report.issue("GOV-INVALID", path, "Malformed or inaccessible project input.", key)
        report.facts[key] = len(report.findings) == start
    report.facts["WELLMAN_DEPENDENCY"] = (
        not any(f["code"] == "PKG-WELLMAN" for f in report.findings)
        and "versions" in report.coverage
        and "pyproject.toml" in tree.files
    )
    report.facts["VERSIONS_MATCH"] = bool(report.coverage.get("versions")) and not any(
        f["code"] in {"PKG-VERSION", "PKG-UV", "PKG-NPM", "PKG-CARGO"} for f in report.findings
    )


def check(
    root: Path,
    runtime: Runtime,
    mode: str,
    *,
    repository=None,
    ref=None,
    base=None,
    standard_root=None,
    facts=None,
    trusted_lock=None,
    wellman_version=None,
    branch_probe: BranchProbe | None = None,
):
    if branch_probe is not None and (
        not isinstance(branch_probe, BranchProbe)
        or branch_probe.repository != repository
        or ref is not None
        or mode not in ("project", "all")
    ):
        raise Invalid("branch observation requires an explicit local project and matching owner")
    if wellman_version is not None:
        wellman_check.validate(wellman_version, mode, repository, ref)
    if mode not in ("standard", "contracts", "project", "all"):
        raise Invalid("unknown check mode")
    if facts is not None and (
        not isinstance(facts, dict)
        or set(facts) & FACTS
        or not all(type(v) is bool for v in facts.values())
    ):
        raise Invalid("supply boolean values for custom inputs only")
    if mode in ("contracts", "standard") and (standard_root or trusted_lock):
        raise Invalid("project controls require project mode")
    with ExitStack() as stack:
        tree = stack.enter_context(Tree(root, ref))
        if not repository and CHECKS in tree.files:
            try:
                repository = tree.json(CHECKS).get("repository")
            except BROKEN:
                pass
        repo = repository or "local/checkout"
        if not isinstance(repo, str) or not SLUG.fullmatch(repo):
            raise Invalid("expected owner/repository")
        report = Report(repo, mode, ref)
        report.coverage = dict.fromkeys(
            (
                "artifacts",
                "manifests",
                "standards",
                "rules",
                "policy_1",
                "policy_1.1",
                "examples_compile_only",
                "projections",
                "managed",
                "declared_checks",
            ),
            0,
        )
        if mode in ("project", "all"):
            _project(tree, report, trusted_lock)
        start = len(report.findings)
        # Observe the contracts before evaluating any project policy.
        scan_contracts(tree, runtime, report)
        if base:
            previous = stack.enter_context(Tree(root, base))
            compare(tree, previous, runtime, report)
        report.facts["DSL_VALID"] = len(report.findings) == start
        if (
            base
            and mode in ("all", "project")
            and LOCK in previous.files
            and LOCK in tree.files
            and not trusted_lock
            and previous.exists(LOCK)
            and tree.exists(LOCK)
            and digest(previous.read(LOCK)) != digest(tree.read(LOCK))
        ):
            report.issue("GOV-LOCK-CHANGE", LOCK, "Supply the reviewed new lock digest.")
            report.facts["GOVERNED"] = False
        if mode == "contracts" and not any(
            report.coverage[k] for k in ("manifests", "policy_1", "policy_1.1")
        ):
            report.issue("DSL-NONE", ".", "No supported contracts were validated.")
        installed = version("wellman")
        if wellman_version is not None:
            wellman_check.observe(report, root, wellman_version, installed)
        if branch_probe is not None:
            branch_probe.observe(report)
        if standard_root:
            standard = stack.enter_context(Tree(standard_root))
            origin = Report(repo, "standard", None)
            origin.coverage = dict.fromkeys(report.coverage, 0)
            scan_contracts(
                standard, runtime, origin, {**(facts or {}), **report.facts}, evaluate=True
            )
            report.coverage["external"] = origin.coverage
            report.documents = origin.documents
            report.findings += origin.findings
            report.coverage["policy_inputs"] = digest(encode(standard.hashes))
        elif mode == "all" or facts is not None:
            execution = Report(repo, "standard", ref)
            execution.coverage = dict.fromkeys(report.coverage, 0)
            scan_contracts(
                tree, runtime, execution, {**(facts or {}), **report.facts}, evaluate=True
            )
            report.documents = execution.documents
            report.findings.extend(f for f in execution.findings if f not in report.findings)
        if (
            mode in ("standard", "all") or standard_root or facts is not None
        ) and not report.documents:
            report.issue("STD-NONE", ".", "Provide a semcod.welllint/standard/v1 policy.")
        report.coverage.update(
            runtime=RUNTIME_ID,
            wellman=installed,
            inputs=digest(encode(tree.hashes)),
            base=base,
            trusted_lock=trusted_lock,
            runtime_execution="not_checked",
            protected_approval="not_checked",
        )
        return report.data()
