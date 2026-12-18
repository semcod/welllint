"""Common evidence and bounded file readers. Scans never run project code."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path, PurePosixPath

VERSION = version("welllint")
MAX_BYTES = 8 * 1024 * 1024
MAX_PATHS = 100_000
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
REVISION = re.compile(r"[0-9a-f]{40}")
EXCLUDED = frozenset(
    {
        ".git",
        ".worktrees",
        ".venv",
        "__pycache__",
        "node_modules",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".mypy_cache",
        "dist",
        "build",
        "target",
    }
)


class Invalid(ValueError):
    """Malformed project input. Never echo untrusted input in a diagnostic."""


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode()


def decode(raw: bytes):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise Invalid("duplicate key")
            obj[key] = value
        return obj

    def nonfinite(_):
        raise Invalid("nonfinite number")

    if len(raw) > MAX_BYTES:
        raise Invalid("input exceeds limit")
    parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)
    encode(parsed)  # Reject floating-point overflow as well as NaN literals.
    return parsed


def valid_path(name) -> bool:
    if not isinstance(name, str) or not name or len(name) > 1024:
        return False
    if "\\" in name or ":" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        return False
    return all(part not in ("", ".", "..", ".git") for part in name.split("/"))


def read_bounded(root: Path, name: str) -> bytes:
    """Open ordinary files only. Reject symlinks in every relative component."""
    if not valid_path(name):
        raise Invalid("unsafe path")
    path = root
    for part in PurePosixPath(name).parts:
        path /= part
        if path.is_symlink():
            raise Invalid("symlink")
    if not stat.S_ISREG(path.stat().st_mode) or not path.resolve().is_relative_to(root):
        raise Invalid("not a local file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise Invalid("file exceeds limit")
    return raw


class Tree:
    """Read either the working directory or a commit, with identical path semantics."""

    def __init__(self, root: Path, ref: str | None = None):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise Invalid("missing root")
        self.ref = ref
        self.files: dict[str, tuple[int, str | None]] = {}
        self.hashes: dict[str, str] = {}
        self.process = None
        if ref:
            if not REVISION.fullmatch(ref) or self.git("cat-file", "-t", ref).strip() != b"commit":
                raise Invalid("expected a full commit SHA")
            self._index_commit()
        else:
            self._index_files()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(self.root), *args],
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

    def _add(self, path, mode, oid=None):
        if len(self.files) >= MAX_PATHS or len(path) > 1024:
            raise Invalid("tree exceeds limit")
        self.files[path] = mode, oid

    def _index_commit(self):
        for line in self.git("ls-tree", "-r", "-z", self.ref).split(b"\0"):
            if not line:
                continue
            meta, path = line.split(b"\t", 1)
            name = path.decode()
            if EXCLUDED.intersection(name.split("/")[:-1]) or ".subactor" in name.split("/")[:-2]:
                continue
            mode, _, oid = meta.split()
            self._add(name, int(mode, 8), oid.decode())

    def _index_files(self):
        def stop(error):
            raise error

        for folder, dirs, names in os.walk(self.root, onerror=stop, followlinks=False):
            here = Path(folder)
            dirs[:] = [] if here.name == ".subactor" else [d for d in dirs if d not in EXCLUDED]
            for name in names + [d for d in dirs if (here / d).is_symlink()]:
                f = here / name
                self._add(f.relative_to(self.root).as_posix(), f.lstat().st_mode)

    def exists(self, name):
        return valid_path(name) and name in self.files and stat.S_ISREG(self.files[name][0])

    def read(self, name: str) -> bytes:
        if not self.exists(name):
            raise Invalid("missing or unsafe file")
        _, oid = self.files[name]
        if oid is None:
            result = read_bounded(self.root, name)
        else:
            if self.process is None:
                self.process = subprocess.Popen(
                    ["git", "--no-replace-objects", "-C", str(self.root), "cat-file", "--batch"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            p = self.process
            p.stdin.write(oid.encode("ascii") + b"\n")
            p.stdin.flush()
            header = p.stdout.readline(128).split()
            if len(header) != 3 or header[1] != b"blob" or int(header[2]) > MAX_BYTES:
                self.close()
                raise Invalid("unreadable blob")
            result = p.stdout.read(int(header[2]))
            if len(result) != int(header[2]) or p.stdout.read(1) != b"\n":
                self.close()
                raise Invalid("incomplete blob")
        self.hashes[name] = digest(result)
        return result

    def json(self, name):
        obj = decode(self.read(name))
        if not isinstance(obj, dict):
            raise Invalid("expected an object")
        return obj

    def close(self):
        if self.process is not None:
            process, self.process = self.process, None
            process.stdin.close()
            process.stdout.close()
            process.wait(timeout=10)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def finding_identity(repository, code, path, subject):
    """Use the same bounded identity in reports and across event journal restarts."""
    if path != "." and not valid_path(path):
        path = "untrusted-" + digest(encode(path))
    if not isinstance(subject, str) or not re.fullmatch(r"[a-zA-Z0-9_./,$+-]{0,256}", subject):
        subject = "untrusted-" + digest(encode(subject))
    return {
        "id": digest(encode([repository, code, path, subject])),
        "code": code,
        "path": path,
        "subject": subject,
    }


@dataclass
class Report:
    repository: str
    mode: str
    revision: str | None
    findings: list[dict] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    facts: dict[str, bool] = field(default_factory=dict)
    documents: dict = field(default_factory=dict)

    policies: set[str] = field(default_factory=set)

    def issue(self, code, path, message, subject="", *, line=None, level="error"):
        finding = {
            **finding_identity(self.repository, code, path, subject),
            "level": level,
            "message": message,
            "line": line,
        }
        if finding not in self.findings:
            self.findings.append(finding)

    def data(self):
        findings = sorted(self.findings, key=lambda x: (x["path"], x["code"], x["subject"]))
        errors = sum(f["level"] == "error" for f in findings)
        return {
            "schema": "semcod.welllint/report/v1",
            "version": VERSION,
            "repository": self.repository,
            "revision": self.revision,
            "mode": self.mode,
            "valid": errors == 0,
            "errors": errors,
            "findings": findings,
            "facts": self.facts,
            "coverage": self.coverage,
            "documents": self.documents,
            "authority": "none",
        }
