"""CLI, local sensor, URI Bus records and review-only Planfile intake."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from . import MAX_BYTES, VERSION, Invalid, decode, digest, encode, finding_identity, valid_path
from .native import incomplete as native_incomplete
from .protection import BranchProbe

try:
    from .contracts import RUNTIME_ID, Runtime, Unavailable, prepare
    from .project import check
except ImportError:
    _READY = False
else:
    _READY = True


def proposals(report):
    """Fingerprint is stable across changes to line numbers, timestamps and evidence."""
    items = {}
    evidence = digest(encode(report))
    for f in report["findings"]:
        if f["level"] != "error":
            continue
        key = "welllint:" + f["id"]
        items[key] = {
            "schema": "planfile.ticket-proposal.v1",
            "proposal_id": key,
            "dedupe_key": key,
            "name": f"[{f['code']}] {report['repository']} · {f['id'][:12]}",
            "description": f["message"],
            "priority": "high",
            "source": {
                "tool": "welllint",
                "tool_version": VERSION,
                "finding_id": f["id"],
                "artifact_digest": "sha256:" + evidence,
            },
            "labels": ["welllint", "needs-human"],
            "files": [f["path"]] if valid_path(f["path"]) else [],
            "acceptance_criteria": ["Reproduce the finding and verify the fix on a new revision."],
            "evidence_refs": ["artifact:sha256:" + evidence, "welllint:finding/" + f["id"]],
        }
    return list(items.values())


def admit(store, bundle):
    if not bundle:
        return []
    try:
        from planfile import Planfile
        from planfile.proposals import admit as accept

        db = Planfile(str(store))
        receipts = []
        for i in range(0, len(bundle), 500):
            batch = bundle[i : i + 500]
            result = accept(db, batch, limit=len(batch), ready=False)
            if not result["review_required"] or len(result["receipts"]) != len(batch):
                raise Unavailable("incomplete intake")
            receipts.extend(result["receipts"])
        return receipts
    except Exception as e:
        raise Unavailable(
            "Planfile intake failed. Keep the bundle and retry with welllint[planfile]."
        ) from e


def write_json(path: Path, payload):
    if path.is_symlink() or path.exists() and not path.is_file():
        raise Invalid("unsafe output")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        stage.write(encode(payload) + b"\n")
    os.replace(stage.name, path)


def incomplete(report):
    branch = report["coverage"].get("branch_protection", {})
    return native_incomplete(report) or branch.get("status") == "unavailable"


def _failure_class(code):
    cause = {
        "WELLMAN-VERSION": "env_drift",
        "WELLMAN-UNAVAILABLE": "transient_infra",
        "PROTECTION-UNAVAILABLE": "transient_infra",
    }.get(code)
    return {"failure_class": cause} if cause else {}


def _observer(args, probe=None):
    """Distinguish two checkouts or profiles without writing local paths."""
    return digest(
        encode(
            [
                "semcod.welllint/observer/v1",
                args.repo,
                args.mode,
                str(args.root.resolve()),
                getattr(args, "ref", None),
                args.base,
                args.trusted_lock,
                args.wellman_version,
                str(args.standard_root.resolve()) if args.standard_root else None,
                str(args.facts.resolve()) if args.facts else None,
                *([probe.identity] if probe else []),
            ]
        )
    )


def _history(stream, repository, observer):
    """Reconstruct only finding IDs and codes from complete, matching records."""
    stream.seek(0)
    previous = {}
    while raw := stream.readline(MAX_BYTES + 1):
        if not raw.endswith(b"\n"):
            raise Invalid("truncated event")
        row = decode(raw)
        if not isinstance(row, dict):
            raise Invalid("invalid stream record")
        meta = row.get("metadata")
        if (
            row.get("schema") != "uritime.uribus.record/v1"
            or row.get("source") != "welllint"
            or row.get("repository") != repository
            or not isinstance(meta, dict)
            or meta.get("observer_sha256") != observer
        ):
            continue
        key = meta.get("finding_id")
        code = meta.get("code")
        state = meta.get("state")
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"[a-f0-9]{64}", key)
            or not isinstance(code, str)
            or not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,93}", code)
            or row.get("summary") != code
            or state not in ("detected", "absent")
            or row.get("uri") != {"raw": "proc://welllint/" + state}
            or row.get("status") != ("failed" if state == "detected" else "succeeded")
            or (key in previous and previous[key]["code"] != code)
        ):
            raise Invalid("inconsistent event history")
        if state == "detected":
            previous[key] = {"code": code}
        else:
            previous.pop(key, None)
    return previous


def emit(path, report, previous, run, *, observer=None):
    """Serialize a handoff between local launchers on the same event stream."""
    if not path:
        return _changes(None, report, previous, run, observer)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.exists() and not path.is_file():
        raise Invalid("unsafe event stream")
    flags = os.O_APPEND | os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "a+b") as stream:
        if os.name == "posix":
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if observer:
            previous = _history(stream, report["repository"], observer)
        return _changes(stream, report, previous, run, observer)


def _unmeasured(report, previous, active):
    """A missing finding can clear only if its rule was actually checked."""
    pending = {
        key for key, old in previous.items() if old["code"] == "STD-VIOLATION" and key not in active
    }
    if not pending:
        return pending
    # The journal intentionally contains no paths or document names. Rebuild
    # identities from the scan, excluding invalid and ambiguous standards.
    invalid = {
        f["path"]
        for f in active.values()
        if f["code"].startswith("STD-") and f["code"] != "STD-VIOLATION"
    }
    duplicates = {f["subject"] for f in active.values() if f["code"] == "STD-DUPLICATE"}
    for name, doc in report["documents"].items():
        if not doc["evaluated"] or doc["path"] in invalid or name in duplicates:
            continue
        for rule in doc["rules"]:
            identity = finding_identity(
                report["repository"], "STD-VIOLATION", doc["path"], name + "/" + rule
            )
            pending.discard(identity["id"])
    return pending


def _changes(stream, report, previous, run, observer):
    """Append URI Bus records only for changes. A broken scan is never a resolution."""
    now = dt.datetime.now(dt.UTC)
    active = {f["id"]: f for f in report["findings"] if f["level"] == "error"}
    if incomplete(report) or any(
        f["code"].startswith(
            (
                "DSL-INVALID",
                "DSL-SCHEMA",
                "DSL-IR",
                "DSL-NONE",
                "POLICY-",
                "REG-INVALID",
                "GOV-INVALID",
                "STD-NONE",
            )
        )
        for f in active.values()
    ):
        active = {**previous, **active}
    else:
        for key in _unmeasured(report, previous, active):
            active[key] = previous[key]
    if stream is not None:
        artifact = "sha256:" + digest(encode(report))
        records = []
        for key in sorted(active.keys() ^ previous.keys()):
            finding = active.get(key) or previous[key]
            event = "detected" if key in active else "absent"
            records.append(
                encode(
                    {
                        "schema": "uritime.uribus.record/v1",
                        "event_id": "evt-" + uuid.uuid4().hex,
                        "kind": "log",
                        "stage": "completed",
                        "source": "welllint",
                        "status": "failed" if key in active else "succeeded",
                        "run_id": run,
                        "urt": {
                            "at": now.isoformat().replace("+00:00", "Z"),
                            "at_us": int(now.timestamp() * 1_000_000),
                        },
                        "repository": report["repository"],
                        "uri": {"raw": "proc://welllint/" + event},
                        "summary": finding["code"],
                        "metadata": {
                            "finding_id": key,
                            "code": finding["code"],
                            **_failure_class(finding["code"]),
                            "state": event,
                            "artifact_digest": artifact,
                            **({"observer_sha256": observer} if observer else {}),
                        },
                    }
                )
            )
        if records:
            stream.seek(0, os.SEEK_END)
            stream.write(b"\n".join(records) + b"\n")
    return active


def parser():
    cli = argparse.ArgumentParser(prog="welllint")
    cli.add_argument("--version", action="version", version=VERSION)
    actions = cli.add_subparsers(dest="action", required=True)
    runtime = Path(os.environ.get("WELLLINT_RUNTIME", ".subactor/cache/welllint"))
    install = actions.add_parser("prepare", help="Install and verify the immutable checkers.")
    install.add_argument("--runtime", type=Path, default=runtime)
    src = install.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--sources", type=Path, help="Local Wellmanifest directory of Git repositories"
    )
    src.add_argument("--download", action="store_true", help="Fetch hash-pinned upstream files")
    for action in ("check", "watch"):
        cmd = actions.add_parser(action, allow_abbrev=False)
        cmd.add_argument(
            "--wellman-version",
            metavar="X.Y.Z",
            help="Run this exact installed Wellman check on a trusted local project",
        )
        cmd.add_argument("--runtime", type=Path, default=runtime)
        cmd.add_argument("--root", type=Path, default=Path("."))
        cmd.add_argument("--github-branch", help="Opt in to a live, read-only GitHub branch check")
        cmd.add_argument("--require-check", action="append", help="Exact check name, repeatable")
        cmd.add_argument(
            "--require-current-review",
            action="store_true",
            help="Require a review and dismissal of stale approvals",
        )
        cmd.add_argument(
            "--github-token-stdin",
            action="store_true",
            help="Read one token line from a trusted pipe for this observation",
        )
        cmd.add_argument("--repo", help="Expected owner/repository. Required for sensor outputs.")
        cmd.add_argument(
            "--mode", choices=["standard", "contracts", "project", "all"], default="standard"
        )
        cmd.add_argument("--base", help="Full base commit, including checks for deleted contracts")
        cmd.add_argument(
            "--standard-root", type=Path, help="Apply a separate trusted standard to a project"
        )
        cmd.add_argument("--trusted-lock", help="Approved SHA-256 of the entire governance lock")
        cmd.add_argument("--facts", type=Path, help="JSON object of custom boolean inputs")
        cmd.add_argument("--proposals", type=Path, help="Atomic latest Planfile proposal array")
        cmd.add_argument("--planfile", type=Path, help="Opt in to a local Planfile store")
        cmd.add_argument("--events", type=Path, help="Append URI Bus change records to JSONL")
        cmd.add_argument("--json", action="store_true", help="Emit machine-readable diagnostics")
        if action == "watch":
            cmd.add_argument("--interval", type=float, default=2)
            cmd.add_argument("--cycles", type=int, help="Stop after this many observations")
        else:
            cmd.add_argument(
                "--ref", help="Read an immutable commit instead of the working directory"
            )
    return cli


def display(out, as_json):
    if as_json:
        print(encode(out).decode(), flush=True)
        return
    for issue in out["findings"]:
        location = json.dumps(issue["path"], ensure_ascii=True)
        print(f"{issue['code']} {location}:{issue['line'] or 1} {issue['message']}")
    print(f"{out['errors']} error(s), {out['coverage']['rules']} rule(s).", flush=True)


def execute(args):
    if args.action == "prepare":
        prepare(args.runtime, args.sources)
        print("Verified Welllint runtime " + RUNTIME_ID)
        return 0
    if (args.planfile or args.proposals or args.events) and not args.repo:
        raise Unavailable("use --repo owner/name for stable ticket and event identities")
    if args.trusted_lock and not re.fullmatch(r"[a-f0-9]{64}", args.trusted_lock):
        raise Invalid("invalid trusted lock")
    if args.events and args.proposals and args.proposals.resolve() == args.events.resolve():
        raise Invalid("distinct outputs required")
    if args.action == "watch" and (
        not math.isfinite(args.interval)
        or args.interval < 0.1
        or args.cycles is not None
        and args.cycles < 1
    ):
        raise Unavailable("use a positive cycle count and an interval >= 0.1 seconds")
    runtime = Runtime(args.runtime)
    probe = None
    if (
        args.github_branch is not None
        or args.require_check
        or args.require_current_review
        or args.github_token_stdin
    ):
        if (
            args.mode not in ("project", "all")
            or getattr(args, "ref", None)
            or not args.repo
            or not args.github_branch
            or not args.require_check
        ):
            raise Invalid("branch checks require explicit local project and check names")
        credential_stream = None
        if args.github_token_stdin:
            if sys.stdin is None or sys.stdin.isatty() or not hasattr(sys.stdin, "buffer"):
                raise Invalid("supply the token through a trusted pipe")
            credential_stream = sys.stdin.buffer
            if credential_stream is None:
                raise Invalid("unavailable credential pipe")
        probe = BranchProbe(
            args.repo,
            args.github_branch,
            args.require_check,
            args.require_current_review,
            credential_stream=credential_stream,
        )
    previous, signature, cycles = {}, None, 0
    run = "run-" + uuid.uuid4().hex
    while True:
        cycles += 1
        facts = None
        if args.facts:
            with args.facts.open("rb") as stream:
                facts = decode(stream.read(MAX_BYTES + 1))
            if not isinstance(facts, dict):
                raise Invalid("invalid facts")
        report = check(
            args.root,
            runtime,
            args.mode,
            repository=args.repo,
            ref=getattr(args, "ref", None),
            base=args.base,
            standard_root=args.standard_root,
            facts=facts,
            trusted_lock=args.trusted_lock,
            wellman_version=args.wellman_version,
            branch_probe=probe,
        )
        current = digest(encode(report))
        rc = 2 if incomplete(report) else (0 if report["valid"] else 1)
        if current != signature:
            bundle = proposals(report)
            if len(bundle) > 500 and args.proposals:
                raise Unavailable("too many findings for one Planfile bundle")
            if args.proposals:
                write_json(args.proposals, bundle)
            previous = emit(
                args.events,
                report,
                previous,
                run,
                observer=_observer(args, probe) if args.events else None,
            )
            if args.planfile:
                try:
                    report["intake"] = {"ok": True, "receipts": admit(args.planfile, bundle)}
                except Unavailable as e:
                    report["intake"] = {"ok": False, "error": str(e)}
                    rc = 2
            display(report, args.json or args.action == "watch")
            signature = current if report.get("intake", {}).get("ok", True) else None
        if args.action == "check" or cycles == args.cycles:
            return rc
        time.sleep(args.interval)


def _dependency_error():
    message = "Install Welllint and its dependencies in the selected WELLLINT_PYTHON environment."
    print(
        json.dumps({"schema": "semcod.welllint/error/v1", "valid": False, "error": message}),
        file=sys.stderr,
    )
    return 2


def main(argv=None):
    if not _READY:
        return _dependency_error()
    args = parser().parse_args(argv)
    try:
        return execute(args)
    except KeyboardInterrupt:
        return 130
    except ImportError:
        return _dependency_error()
    except (
        OSError,
        ValueError,
        UnicodeError,
        Unavailable,
        RecursionError,
        subprocess.SubprocessError,
    ) as e:
        msg = (
            str(e)
            if isinstance(e, Unavailable)
            else "Cannot read or verify inputs. Check paths, pins and schemas."
        )
        print(
            json.dumps({"schema": "semcod.welllint/error/v1", "valid": False, "error": msg}),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
