"""Read the configured GitHub branch checks. This is not a PR attestation."""

from __future__ import annotations

import http.client
import re
import time
from dataclasses import dataclass
from urllib.parse import quote

from . import REVISION, SLUG, Invalid, Report, decode, digest, encode

_LIMIT = 1024 * 1024
_REFRESH = 300
_BRANCH = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./-]{0,254}")


def _require(condition):
    if not condition:
        raise Invalid("unavailable branch observation")


def _name(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value.isprintable()
        and value.strip() == value
    )


def _current(params, key):
    count = params["required_approving_review_count"]
    stale = params[key]
    _require(type(count) is int and count >= 0 and type(stale) is bool)
    return count > 0 and stale


@dataclass(frozen=True)
class _Observation:
    head: str
    protected: bool
    checks: frozenset[str]
    current: bool | None
    classic: str


class BranchProbe:
    """One explicit target per invocation. A watch shares its bounded observation."""

    def __init__(self, repository, branch, checks, current_review=False, *, credential_stream=None):
        if (
            not isinstance(repository, str)
            or not SLUG.fullmatch(repository)
            or not isinstance(branch, str)
            or not _BRANCH.fullmatch(branch)
            or ".." in branch
            or any(
                not p or p.startswith(".") or p.endswith((".", ".lock")) for p in branch.split("/")
            )
            or not isinstance(checks, (list, tuple))
            or not 1 <= len(checks) <= 64
            or not all(_name(c) for c in checks)
            or len(set(checks)) != len(checks)
            or type(current_review) is not bool
        ):
            raise Invalid("specify a repository, branch and distinct expected checks")
        self.repository = repository
        self.branch = branch
        self.checks = tuple(checks)
        self.current_review = current_review
        self.identity = digest(encode([repository, branch, sorted(checks), current_review]))
        self._headers = {"Accept": "application/vnd.github+json", "User-Agent": "welllint"}
        if credential_stream is not None:
            # Validate the target before consuming the single-use input. Neither
            # the invocation nor the cached observation retains the pipe.
            line = credential_stream.readline(514)
            if not isinstance(line, bytes) or not re.fullmatch(rb"[!-~]{1,512}\n?", line):
                raise Invalid("invalid token input")
            self._headers["Authorization"] = "Bearer " + line.removesuffix(b"\n").decode("ascii")
        self._refresh_at = 0.0
        self._retry_at = 0.0
        self._observation = None

    def _get(self, suffix, *, classic=False):
        # A fixed origin, direct HTTPS and no redirects keep credentials out of
        # candidate-controlled clients, URLs and subprocess arguments.
        _require(time.monotonic() >= self._retry_at)
        client = http.client.HTTPSConnection("api.github.com", timeout=8)
        try:
            client.request("GET", f"/repos/{self.repository}/{suffix}", headers=self._headers)
            response = client.getresponse()
            delay = response.getheader("Retry-After", "")
            if delay.isdecimal():
                self._retry_at = max(self._retry_at, time.monotonic() + int(delay))
            if response.getheader("X-RateLimit-Remaining") == "0":
                reset = int(response.getheader("X-RateLimit-Reset", "0"))
                wait = max(1, reset - time.time() + 1) if reset else _REFRESH
                self._retry_at = max(self._retry_at, time.monotonic() + wait)
            _require(not response.getheader("Link"))
            _require(response.status == 200 or classic and response.status == 404)
            raw = response.read(_LIMIT + 1)
            _require(len(raw) <= _LIMIT)
            data = decode(raw)
            if response.status == 404:
                # A generic Not Found may mean the token cannot see the policy.
                _require(data.get("message") == "Branch not protected")
                return {}
            if classic:
                _require(
                    isinstance(data, dict)
                    and ("url" in data or "required_pull_request_reviews" in data)
                )
            return data
        finally:
            client.close()

    def _read(self):
        target = "branches/" + quote(self.branch, safe="")
        branch = self._get(target)
        head = branch["commit"]["sha"]
        protected = branch["protected"]
        _require(branch["name"] == self.branch and REVISION.fullmatch(head))
        _require(type(protected) is bool)
        projection = branch["protection"]["required_status_checks"]
        level = projection["enforcement_level"]
        contexts = projection["contexts"]
        _require(level in ("off", "non_admins", "everyone"))
        _require(isinstance(contexts, list) and all(_name(c) for c in contexts))
        if "checks" in projection:
            checks = projection["checks"]
            _require(isinstance(checks, list))
            _require({check["context"] for check in checks} == set(contexts))
        required = set(contexts) if level != "off" else set()
        rules = self._get("rules/" + target)
        _require(isinstance(rules, list))
        _require(protected or (level == "off" and not contexts and not rules))
        current = False
        for rule in rules:
            kind = rule["type"]
            _require(_name(kind))
            if kind == "required_status_checks":
                checks = rule["parameters"]["required_status_checks"]
                _require(isinstance(checks, list))
                for check in checks:
                    _require(_name(check["context"]))
                    required.add(check["context"])
            elif kind == "pull_request":
                current |= _current(rule["parameters"], "dismiss_stale_reviews_on_push")
        if protected and self.current_review and not current:
            classic = self._get(target + "/protection", classic=True)
            reviews = classic.get("required_pull_request_reviews")
            if reviews is not None:
                current = _current(reviews, "dismiss_stale_reviews")
        return _Observation(
            head, protected, frozenset(required), current if self.current_review else None, level
        )

    def observe(self, report: Report):
        if report.repository != self.repository:
            raise Invalid("branch probe targets another repository")
        now = time.monotonic()
        if now >= self._refresh_at:
            # Backoff may postpone a request. It cannot extend the life of a pass.
            self._observation = None
            self._refresh_at = self._retry_at
            if now >= self._retry_at:
                self._refresh_at = now + _REFRESH
                try:
                    self._observation = self._read()
                except (
                    OSError,
                    http.client.HTTPException,
                    RecursionError,
                    ValueError,
                    TypeError,
                    KeyError,
                    AttributeError,
                    OverflowError,
                ):
                    # Never copy response bodies or transport errors into reports or tickets.
                    self._refresh_at = max(self._refresh_at, self._retry_at)
        result = self._observation
        report.facts["BRANCH_GUARDS_PRESENT"] = False
        info = {
            "status": "unavailable",
            "policy_sha256": self.identity,
            "expected_checks": len(self.checks),
            "require_current_review": self.current_review,
            "bypass_policy": "not_checked",
            "check_source": "not_checked",
        }
        report.coverage["branch_protection"] = info
        if result is None:
            report.issue(
                "PROTECTION-UNAVAILABLE",
                ".",
                "Verify GitHub access, rate limits and branch policy data before retrying.",
                self.identity,
            )
            return
        missing = [c for c in self.checks if c not in result.checks]
        present = result.protected and not missing and result.current is not False
        report.facts["BRANCH_GUARDS_PRESENT"] = present
        info.update(
            status="passed" if present else "missing",
            head=result.head,
            classic_status_enforcement=result.classic,
            protected=result.protected,
            matched_checks=len(self.checks) - len(missing),
            current_review=result.current,
        )
        if not result.protected:
            report.issue(
                "CI-BRANCH-UNPROTECTED", ".", "Protect the selected branch.", self.identity
            )
            return
        for check in missing:
            report.issue(
                "CI-CHECK-REQUIRED",
                ".",
                f"Require check {self.checks.index(check) + 1} from the supplied list on this branch.",
                digest(encode([self.identity, check])),
            )
        if result.current is False:
            report.issue(
                "CI-REVIEW-REQUIRED",
                ".",
                "Require a review and dismiss stale approvals after new commits.",
                self.identity,
            )
