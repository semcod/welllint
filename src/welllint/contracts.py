"""Pinned upstream compilers, closed schema checks and executable boolean policies."""

from __future__ import annotations

import itertools
import os
import re
import subprocess
import sys
import tempfile
import types
import urllib.request
from pathlib import Path

from jsonschema import Draft202012Validator

from . import SLUG, Invalid, Report, Tree, decode, digest, encode, read_bounded, valid_path

POLICY_REV = "b0420981931d3260125bf1433136e21364b43997"
REGISTRY_REV = "4bc02d85ac16d402dbf9b43f87bd5cf9e7628ea0"
DSL_REV = "98e2be012194840a458ecaa46c2bd6e9b5f9e006"
PROFILE = "semcod.welllint/standard/v1"
REGISTRY = "wellmanifest.registry/policy/v1"
PINS = {
    "parser": (
        "policy-dsl",
        POLICY_REV,
        "tests/policy_dsl_check.py",
        "ca534e39f646eb19901efb04a38c9e0b2bb5898b47cdc7aaafe292e9b9f1c47f",
    ),
    "1": (
        "policy-dsl",
        POLICY_REV,
        "schemas/policy-ir.schema.json",
        "5aa8d5432833c5a027d23948a4fe6217b7e99350503d73dc3ba428c4390750ed",
    ),
    "1.1": (
        "policy-dsl",
        POLICY_REV,
        "schemas/policy-ir.v1_1.schema.json",
        "b931abae2d1a12cc3c78d9c78fe21584fba9a1b79871610318e2b4d573ce9b1f",
    ),
    "registry": (
        "registry",
        REGISTRY_REV,
        "src/wellmanifest_registry/parser.py",
        "700efe237ff61e9080529e2bbb5bfae9ab636e6f92ef4d6a6a1a6e026c7abdd1",
    ),
    "manifest": (
        "dsl",
        DSL_REV,
        "schemas/dsl-manifest.schema.json",
        "d128a2cab0459fab91788a062875242dc5cfd62fd9f37cab49c8adb42b28901d",
    ),
}
RUNTIME_ID = digest(encode(PINS))


class Unavailable(RuntimeError):
    """No fallback to an incompatible parser."""


def prepare(folder: Path, sources: Path | None):
    """Explicit installation only. No package is selected by the scanned repository."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, (repository, revision, path, expected) in PINS.items():
        if sources:
            raw = subprocess.check_output(
                [
                    "git",
                    "--no-replace-objects",
                    "-C",
                    str(sources / repository),
                    "cat-file",
                    "blob",
                    f"{revision}:{path}",
                ],
                timeout=30,
                stderr=subprocess.DEVNULL,
            )
        else:
            url = f"https://raw.githubusercontent.com/wellmanifest/{repository}/{revision}/{path}"
            with urllib.request.urlopen(url, timeout=30) as response:
                raw = response.read(1_048_577)
        if digest(raw) != expected:
            raise Unavailable(f"reference digest mismatch ({name})")
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as stage:
            stage.write(raw)
        os.replace(stage.name, folder / expected)
    return Runtime(folder)


def _module(name: str, raw: bytes):
    # Only callers holding the exact in-memory bytes verified against PINS may load code.
    if name not in ("parser", "registry") or digest(raw) != PINS[name][-1]:
        raise Unavailable("unverified reference")
    key = "_welllint_reference_" + digest(raw)
    module = types.ModuleType(key)
    module.__file__ = f"<wellmanifest/{PINS[name][0]}/{PINS[name][2]}>"
    sys.modules[key] = module  # dataclass resolution in the published parser
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)  # noqa: S102 - verified bytes above
    return module


class Runtime:
    def __init__(self, folder):
        content = {}
        for key, (_, _, _, expected) in PINS.items():
            try:
                raw = read_bounded(folder.resolve(), expected)
            except (OSError, Invalid) as e:
                raise Unavailable("run welllint prepare to install the pinned runtime") from e
            if digest(raw) != expected:
                raise Unavailable(f"reference digest mismatch ({key})")
            content[key] = raw
        self.policy = _module("parser", content["parser"])
        self.registry = _module("registry", content["registry"])
        self.validators = {
            k: Draft202012Validator(
                decode(content[k]), format_checker=Draft202012Validator.FORMAT_CHECKER
            )
            for k in ("1", "1.1", "manifest")
        }


def descriptors(tree: Tree):
    for path in sorted(tree.files):
        parts = path.split("/")
        if {"invalid", "fixtures", "project"}.intersection(parts[:-1]):
            continue
        if path.startswith(".governance/docs/"):
            continue
        if parts[-1] == "dsl-manifest.json":
            yield path, "manifest"
        elif path.endswith((".policy", ".rules.dsl")):
            yield path, "policy"
        elif path.endswith(".md") and (len(parts) == 1 or parts[0] in ("docs", "spec", "standard")):
            yield path, "markdown"


def manifest(tree: Tree, path: str, runtime: Runtime, report: Report):
    doc = tree.json(path)
    errors = list(itertools.islice(runtime.validators["manifest"].iter_errors(doc), 50))
    if errors:
        for error in errors:
            location = "/".join(str(k) for k in error.absolute_path) or "$"
            field = ""
            if error.validator == "required":
                # These names come from a verified schema, never an arbitrary message.
                field = next(
                    (
                        "/" + name
                        for name in error.validator_value
                        if error.message.startswith(repr(name) + " is a required property")
                    ),
                    "",
                )
            report.issue(
                "DSL-SCHEMA",
                path,
                "Repair the DSL manifest against the pinned schema.",
                f"{location}/{error.validator}{field}",
            )
        return
    seen = set()
    for artifact in doc["artifacts"]:
        ref = artifact["path"]
        if ref in seen:
            report.issue("DSL-DUPLICATE", path, "Declare each artifact once.", ref)
        seen.add(ref)
        if not tree.exists(ref):
            report.issue("DSL-PATH", path, "Use a regular file inside the repository.", ref)
        elif artifact["digest"] != "sha256:" + digest(tree.read(ref)):
            report.issue(
                "DSL-DIGEST", path, "Review the artifact and update its digest together.", ref
            )
        report.coverage["artifacts"] += 1
    report.coverage["manifests"] += 1


def registry(tree, path, runtime, report, text):
    spec = runtime.registry.compile_registry_spec(text)
    if not spec["sources"] or not spec["projections"] or not spec["rules"]:
        report.issue("REG-EMPTY", path, "Supply at least one source, projection and rule.")
    outputs = set()
    for projection in spec["projections"]:
        target = projection["output"]
        ident = projection["id"]
        if not valid_path(target) or target in outputs:
            report.issue(
                "REG-TARGET", path, "Use distinct repository-local projection paths.", ident
            )
            continue
        outputs.add(target)
        if path.startswith("examples/"):
            report.coverage["examples_compile_only"] += 1
            continue
        meta = target + ".meta.json"
        if not tree.exists(meta) or not tree.exists(target):
            report.issue("REG-MISSING", path, "Generate the projection and sidecar.", target)
            continue
        data = tree.json(meta)
        expected = {
            "schema": "wellmanifest.registry/sidecar/v1",
            "source": path,
            "projectionId": ident,
            "target": target,
            "targetSchema": projection["schema"],
            "targetFormat": projection["format"],
            "specSha256": spec["spec_sha256"],
            "artifactSha256": "sha256:" + digest(tree.read(target)),
        }
        for field, value in expected.items():
            if data.get(field) != value:
                report.issue("REG-STALE", meta, "Regenerate and verify the projection.", field)
        for extra in data.get("extraArtifacts", []):
            ref = extra["path"]
            if not tree.exists(ref) or extra["artifactSha256"] != "sha256:" + digest(
                tree.read(ref)
            ):
                report.issue("REG-EXTRA", meta, "Verify the additional projection.", ref)
        report.coverage["projections"] += 1


def _boolean(term, masks, universe, used):
    kind = term["node"]
    if kind == "literal" and type(term["value"]) is bool:
        return universe if term["value"] else 0
    if kind == "symbol" and term["name"] in masks:
        used.add(term["name"])
        return masks[term["name"]]
    if kind == "unary" and term["operator"] == "NOT":
        return universe ^ _boolean(term["operand"], masks, universe, used)
    if kind == "binary":
        l = _boolean(term["left"], masks, universe, used)
        r = _boolean(term["right"], masks, universe, used)
        op = term["operator"]
        if op in ("=", "!=", "AND", "OR"):
            return {"=": universe ^ l ^ r, "!=": l ^ r, "AND": l & r, "OR": l | r}[op]
    raise Invalid("unsupported expression or unknown input")


def _header(ir):
    doc = ir["document"]
    if (
        doc["mode"] != "STRICT"
        or not (doc["purpose"] or "").strip()
        or any(ir.get(k) for k in ("states", "transitions", "blocks", "assertions", "environment"))
        or not 1 <= len(ir["rules"]) <= 64
    ):
        raise Invalid("profile header")
    bindings = {b["name"]: b for b in ir["bindings"]}
    if set(bindings) != {"OWNER", "INPUTS"}:
        raise Invalid("bindings")
    owner, inputs = bindings["OWNER"], bindings["INPUTS"]
    if (
        owner["operator"] != "="
        or owner["value"]["node"] != "literal"
        or not SLUG.fullmatch(owner["value"]["value"])
        or inputs["operator"] != "IN"
        or inputs["value"]["node"] != "list"
    ):
        raise Invalid("owner and inputs")
    items = inputs["value"]["items"]
    names = [item["value"] for item in items if item["node"] == "literal"]
    if (
        not 1 <= len(names) <= 10
        or len(names) != len(items)
        or len(set(names)) != len(names)
        or not all(re.fullmatch(r"[A-Z][A-Z_0-9]{0,62}", k) for k in names)
    ):
        raise Invalid("invalid inputs")
    return owner["value"]["value"], names


def profile(tree, path, report, ir, facts, *, evaluate):
    """Exhaustively check at most 1024 assignments, one bit per valuation."""
    owner, names = _header(ir)
    document = ir["document"]["name"]
    if document in report.documents:
        report.issue("STD-DUPLICATE", path, "Use a unique standard identifier.", document)
        return
    used, signatures, ids = set(), set(), []
    rows = 1 << len(names)
    universe = (1 << rows) - 1
    masks = {k: sum(1 << i for i in range(rows) if i & (1 << n)) for n, k in enumerate(names)}
    missing = set(names) - set(facts)
    if evaluate and missing:
        report.issue(
            "STD-EVIDENCE",
            path,
            "Supply every declared input for evaluation.",
            ",".join(sorted(missing)),
        )
    observed = sum(1 << n for n, k in enumerate(names) if facts.get(k) is True)
    admitted = universe
    for rule in ir["rules"]:
        rid = rule["id"]
        ids.append(rid)
        actions = rule["actions"]
        if (
            rule["type"] != "REQUIRED"
            or rule["forbidden"]
            or rule["next"]
            or not rule["assertions"]
            or len(actions) != 1
            or actions[0]["opcode"] != "VALIDATE"
            or actions[0]["guard"] is not None
            or (actions[0]["payload"] or {}).get("node") != "literal"
        ):
            report.issue("STD-RULE", path, "Require ASSERT and one unconditional DO VALIDATE.", rid)
            continue
        test = actions[0]["payload"]["value"]
        if (
            not valid_path(test)
            or not test.startswith(("tests/", "test/"))
            or not tree.exists(test)
            or not tree.read(test).strip()
        ):
            report.issue("STD-TEST", path, "Bind a non-empty local test file to the rule.", rid)
        try:
            when = _boolean(rule["condition"], masks, universe, used)
            assertions = universe
            for term in rule["assertions"]:
                assertions &= _boolean(term, masks, universe, used)
        except Invalid:
            report.issue("STD-EXPRESSION", path, "Use declared boolean inputs and operators.", rid)
            continue
        passes = when & assertions
        fails = when & (universe ^ assertions)
        if not when:
            report.issue("STD-UNREACHABLE", path, "The rule can never apply.", rid)
        elif not passes or not fails:
            report.issue("STD-WITNESS", path, "Provide both a passing and a failing case.", rid)
        elif fails in signatures:
            report.issue("STD-REDUNDANT", path, "Two rules reject the same assignments.", rid)
        else:
            signatures.add(fails)
        admitted &= universe ^ fails
        if evaluate and not missing and fails & (1 << observed):
            report.issue(
                "STD-VIOLATION",
                path,
                "The observed facts violate the standard.",
                document + "/" + rid,
            )
        report.coverage["rules"] += 1
    if set(names) - used:
        report.issue("STD-UNUSED", path, "Remove unused inputs.", document)
    if not admitted:
        report.issue("STD-CONFLICT", path, "No assignment satisfies all rules.", document)
    report.documents[document] = {
        "path": path,
        "owner": owner,
        "version": ir["document"]["version"],
        "rules": ids,
        "assignments": rows,
        "satisfying": admitted.bit_count(),
        "evaluated": evaluate and not missing,
    }
    report.coverage["standards"] += 1


def extract_policy(text, runtime, line_map):
    """Ignore non-policy Markdown, including literals nested in outer fences."""
    blocks, fence, buf = [], "", []
    offsets = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not fence:
            m = re.fullmatch(r"\s*(" + chr(96) + r"{3,}|~{3,})(.*)", line)
            if m:
                fence, label = m[1], m[2].strip()
                buf = []
        elif line.strip().startswith(fence) and not line.strip().strip(fence[0]):
            if label == "dsl":
                blocks.append("\n".join(buf))
                offsets.extend(zip(range(number - len(buf), number), buf, strict=True))
            fence = ""
        else:
            buf.append(line)
    if fence and label == "dsl" and any(v.strip().startswith("DOCUMENT ") for v in buf):
        raise Invalid("unterminated normative fence")
    headers = [b for b in blocks if re.search(r"(?m)^\s*DOCUMENT\s+[a-zA-Z_]", b)]
    if not headers:
        if any(PROFILE in b for b in blocks):
            raise Invalid("missing normative header")
        return None
    if len(headers) != 1:
        raise Invalid("ambiguous headers")
    ticks = chr(96) * 3
    extracted = runtime.policy.extract_markdown(
        "".join(f"{ticks}dsl\n{b}\n{ticks}\n" for b in blocks)
    )
    source = iter(offsets)
    for position, line in enumerate(extracted.splitlines(), start=1):
        for number, raw in source:
            if raw == line:
                line_map[position] = number
                break
    return extracted


def scan_contracts(tree: Tree, runtime: Runtime, report: Report, facts=None, *, evaluate=False):
    for path, kind in descriptors(tree):
        line_map = {}
        try:
            if kind == "manifest":
                manifest(tree, path, runtime, report)
                continue
            text = tree.read(path).decode()
            if kind == "markdown":
                text = extract_policy(text, runtime, line_map)
                if text is None:
                    continue
            report.policies.add(path)
            ir = runtime.policy.parse(text)
            runtime.policy.validate_ir(ir)
            dialect = ir["language_version"]
            if not runtime.validators[dialect].is_valid(ir):
                report.issue("DSL-IR", path, "Policy IR does not match the declared dialect.")
                continue
            report.coverage["policy_" + dialect] += 1
            policy = ir["document"]["policy"]
            if policy == PROFILE:
                profile(tree, path, report, ir, facts or {}, evaluate=evaluate)
            elif policy == REGISTRY:
                registry(tree, path, runtime, report, text)
            elif path.endswith(".registry.policy"):
                report.issue("REG-PROFILE", path, "Declare the Registry policy profile.")
            elif (policy or "").startswith("semcod.welllint/"):
                report.issue("STD-PROFILE", path, "Unsupported Welllint profile.")
            elif (
                kind != "markdown"
                and not ir["rules"]
                and not ir["assertions"]
                and not ir["transitions"]
            ):
                report.issue("DSL-EMPTY", path, "Define at least one check or transition.")
        except (runtime.policy.PolicyError, runtime.registry.RegistryError) as exc:
            report.issue(
                exc.code,
                path,
                "Correct the policy at the reported location.",
                line=line_map.get(exc.line, exc.line),
            )
        except (
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            RecursionError,
            OSError,
            OverflowError,
        ):
            report.issue("DSL-INVALID", path, "Malformed input, profile, reference or path.")


def compare(tree, base, runtime, report):
    previous = Report(report.repository, "standard", base.ref)
    previous.coverage = dict.fromkeys(report.coverage, 0)
    scan_contracts(base, runtime, previous)
    kinds = {"manifest", "policy"}
    old_paths = {path for path, kind in descriptors(base) if kind in kinds}
    removed = (old_paths - tree.files.keys()) | (previous.policies - report.policies)
    for path in sorted(removed):
        report.issue("DSL-REMOVED", path, "A previously checked contract is missing.")
    for name, old in previous.documents.items():
        new = report.documents.get(name)
        if not new:
            report.issue(
                "STD-REMOVED", old["path"], "A previously checked standard is missing.", name
            )
        elif new["version"] < old["version"] or (
            new["version"] == old["version"]
            and tree.hashes[new["path"]] != base.hashes[old["path"]]
        ):
            report.issue(
                "STD-VERSION", new["path"], "Increment VERSION for a changed standard.", name
            )
