"""Bug-bounty pack: mechanical scope, rate caps, dedup, evidence.

A bounty program's rules are inputs to tooling, not prose a model
re-reads before every run. This module makes them deterministic:

- A scope artifact (versioned JSON) names the program, its include
  and exclude patterns, and per-tool rate caps. Exclusions always
  win. A target matching no include pattern is out of scope.
- Scope is checked BEFORE any active tool runs: recon plans are
  rendered only for in-scope targets, with the scope's rate caps
  wired into each tool's own rate flag, so restraint is recorded in
  the invocation itself.
- A finding's fingerprint (normalized target + class + parameter,
  hashed) is checked against a submissions store before a report is
  generated: an exact fingerprint match is a duplicate, a same-host
  same-class finding at a different coordinate or a near-identical
  title is flagged near-duplicate for a human/model judgment — the
  module flags, it never suppresses a finding on similarity alone.
- An evidence bundle is a manifest over the artifacts a submission
  carries (HAR, screenshot, transcript, PoC): every artifact is
  hashed at bundle time, and a missing artifact is an error, never
  a silently thinner bundle.

Layer: CONTRACT (pure validation, matching, hashing over artifacts;
which programs to hunt and what to submit stays in the skills).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = "1"

#: Recon tools the pack renders invocations for, in run order.
RECON_TOOLS = ("subfinder", "dnsx", "naabu", "httpx", "katana", "nuclei", "ffuf")

#: Each tool's rate-limit flag; the scope cap is requests per second.
RATE_FLAGS = {
    "nuclei": "-rl",
    "httpx": "-rl",
    "katana": "-rl",
    "ffuf": "-rate",
    "naabu": "-rate",
}

EVIDENCE_KINDS = ("har", "screenshot", "transcript", "poc", "report")

_HOST = re.compile(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


@dataclass
class Scope:
    """One validated bounty scope artifact."""

    program: str
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    rate_caps: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "program": self.program,
            "include": list(self.include),
            "exclude": list(self.exclude),
            "rate_caps": dict(self.rate_caps),
        }


def _check_pattern(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("scope patterns must be non-empty strings")
    pattern = raw.strip().lower()
    host, _, port = pattern.partition(":")
    if "/" in host:  # CIDR notation
        try:
            ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise ValueError(f"scope pattern {raw!r} is not a valid CIDR range") from exc
        if port:
            raise ValueError(f"scope pattern {raw!r}: a CIDR pattern takes no port")
        return pattern
    if not _HOST.match(host):
        raise ValueError(
            f"scope pattern {raw!r} is not a host, *.wildcard host, host:port, or CIDR range"
        )
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise ValueError(f"scope pattern {raw!r} has a port outside 1..65535")
    return pattern


def _check_patterns(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"scope {field_name} must be a list of patterns")
    out: list[str] = []
    for item in raw:
        pattern = _check_pattern(item)
        if pattern not in out:
            out.append(pattern)
    return out


def validate_scope(body: Any) -> Scope:
    """Validate a decoded scope body; raise ValueError naming the fault."""
    if not isinstance(body, dict):
        raise ValueError("bounty scope must be a JSON object")
    version = body.get("schema_version", SCHEMA_VERSION)
    if str(version) != SCHEMA_VERSION:
        raise ValueError(f"unsupported bounty scope schema_version {version!r}")
    program = body.get("program")
    if not isinstance(program, str) or not program.strip():
        raise ValueError("bounty scope needs a program name")
    include = _check_patterns(body.get("include"), "include")
    if not include:
        raise ValueError("bounty scope needs at least one include pattern")
    exclude = _check_patterns(body.get("exclude"), "exclude")
    caps_raw = body.get("rate_caps") or {}
    if not isinstance(caps_raw, dict):
        raise ValueError("scope rate_caps must map tool names to requests per second")
    rate_caps: dict[str, int] = {}
    for tool, cap in caps_raw.items():
        if not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0:
            raise ValueError(f"rate cap for {tool!r} must be a positive integer (requests per second)")
        rate_caps[str(tool).strip().lower()] = cap
    return Scope(program=program.strip(), include=include, exclude=exclude, rate_caps=rate_caps)


def load_scope(path: Path) -> Scope:
    """Load and validate a bounty scope artifact from disk."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read bounty scope {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"bounty scope {path} is not valid JSON: {exc}") from exc
    return validate_scope(body)


@dataclass
class TargetVerdict:
    """Whether one target is in scope, and which pattern decided it."""

    target: str
    host: str
    in_scope: bool
    matched_include: str | None = None
    matched_exclude: str | None = None

    @property
    def reason(self) -> str:
        if self.matched_exclude:
            return f"excluded by {self.matched_exclude}"
        if self.in_scope:
            return f"included by {self.matched_include}"
        return "matches no include pattern"

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "host": self.host,
            "in_scope": self.in_scope,
            "matched_include": self.matched_include,
            "matched_exclude": self.matched_exclude,
            "reason": self.reason,
        }


def _split_target(target: str) -> tuple[str, int | None]:
    text = target.strip()
    if "://" in text:
        parsed = urlparse(text)
        return (parsed.hostname or "").lower(), parsed.port
    host, _, port = text.partition(":")
    return host.lower(), (int(port) if port.isdigit() else None)


def _matches(pattern: str, host: str, port: int | None) -> bool:
    p_host, _, p_port = pattern.partition(":")
    if "/" in p_host:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return address in ipaddress.ip_network(p_host, strict=False)
    if p_port and port is not None and int(p_port) != port:
        return False
    if p_host.startswith("*."):
        return host.endswith(p_host[1:]) and host != p_host[2:]
    return host == p_host


def check_target(scope: Scope, target: str) -> TargetVerdict:
    """Decide one target against the scope; exclusions always win."""
    host, port = _split_target(target)
    if not host:
        raise ValueError(f"target {target!r} has no host")
    excluded = next((p for p in scope.exclude if _matches(p, host, port)), None)
    if excluded:
        return TargetVerdict(target=target, host=host, in_scope=False, matched_exclude=excluded)
    included = next((p for p in scope.include if _matches(p, host, port)), None)
    return TargetVerdict(
        target=target, host=host, in_scope=included is not None, matched_include=included
    )


def rate_args(scope: Scope, tool: str) -> list[str]:
    """The argv fragment wiring the scope's cap for ``tool`` (empty if none)."""
    tool = tool.strip().lower()
    cap = scope.rate_caps.get(tool)
    if cap is None:
        return []
    flag = RATE_FLAGS.get(tool)
    if flag is None:
        raise ValueError(f"no rate flag is known for tool {tool!r}; its cap cannot be wired")
    return [flag, str(cap)]


def recon_plan(scope: Scope, targets: list[str]) -> dict[str, Any]:
    """Filter targets by scope and render rate-capped recon invocations.

    Only in-scope targets appear in any invocation; rejected targets
    are reported with their reasons, never silently dropped.
    """
    verdicts = [check_target(scope, t) for t in targets]
    in_scope = [v.target for v in verdicts if v.in_scope]
    invocations: list[dict[str, Any]] = []
    for tool in RECON_TOOLS:
        if not in_scope:
            break
        argv = [tool, *rate_args(scope, tool), *in_scope]
        invocations.append({"tool": tool, "argv": argv, "rate_capped": bool(rate_args(scope, tool))})
    return {
        "program": scope.program,
        "targets": [v.as_dict() for v in verdicts],
        "invocations": invocations,
    }


def _normalize_target(target: str) -> str:
    text = target.strip()
    if "://" in text:
        parsed = urlparse(text)
        path = parsed.path or "/"
        return f"{(parsed.hostname or '').lower()}{path}"
    return text.lower()


def _normalize_class(value: Any) -> str:
    # Canonical spellings converge through the validators' alias table
    # (sqli / sql-injection / CWE-89 are one class), as in voting.
    from vulnhunter_common import validators

    canonical = validators.normalize_class(value)
    if canonical is not None:
        return canonical
    return re.sub(r"[\s_]+", "-", str(value or "").strip().lower())


def fingerprint(finding: dict[str, Any]) -> str:
    """SHA-256 over the finding's normalized target + class + parameter."""
    target = _normalize_target(str(finding.get("target") or finding.get("url") or ""))
    if not target:
        raise ValueError("a finding needs a target (or url) to fingerprint")
    identity = "|".join([
        target,
        _normalize_class(finding.get("vuln_class") or finding.get("class") or ""),
        str(finding.get("parameter") or "").strip().lower(),
    ])
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _title_tokens(title: Any) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", str(title or "").lower()))


def check_submissions(
    findings: list[dict[str, Any]], submissions: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Check findings against the submissions store, one verdict each.

    ``duplicate`` = an exact fingerprint match already submitted.
    ``near_duplicate`` = same host and class at a different coordinate,
    or a title whose token overlap with a submitted title on the same
    host is at least 0.8. Anything else is ``new``.
    """
    stored: list[tuple[str, str, str, set[str]]] = []
    for entry in submissions:
        fp = entry.get("fingerprint") or fingerprint(entry)
        host = _normalize_target(str(entry.get("target") or entry.get("url") or "")).split("/")[0]
        stored.append((fp, host, _normalize_class(entry.get("vuln_class") or entry.get("class") or ""), _title_tokens(entry.get("title"))))
    results: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        fp = fingerprint(finding)
        host = _normalize_target(str(finding.get("target") or finding.get("url") or "")).split("/")[0]
        cls = _normalize_class(finding.get("vuln_class") or finding.get("class") or "")
        tokens = _title_tokens(finding.get("title"))
        status, reason = "new", "no matching submission"
        for s_fp, s_host, s_cls, s_tokens in stored:
            if fp == s_fp:
                status, reason = "duplicate", f"fingerprint already submitted ({s_fp[:12]}...)"
                break
            if s_host == host and s_cls == cls and cls:
                status, reason = "near_duplicate", "same host and class as a submission, different coordinate"
            elif s_host == host and tokens and s_tokens:
                overlap = len(tokens & s_tokens) / max(len(tokens | s_tokens), 1)
                if overlap >= 0.8:
                    status, reason = "near_duplicate", f"title overlap {overlap:.2f} with a submission on the same host"
        results.append({"number": index, "fingerprint": fp, "status": status, "reason": reason})
    return results


def load_json_list(path: Path, what: str) -> list[dict[str, Any]]:
    """Load a JSON list of finding/submission records from disk."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read {what} {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what} {path} is not valid JSON: {exc}") from exc
    if isinstance(body, dict):
        body = body.get("findings") or body.get("submissions") or []
    if not isinstance(body, list) or not all(isinstance(item, dict) for item in body):
        raise ValueError(f"{what} {path} must be a JSON list of objects")
    return body


def build_evidence_bundle(finding: str, artifacts: dict[str, Any]) -> dict[str, Any]:
    """Hash a finding's evidence artifacts into a submission bundle.

    ``artifacts`` maps a kind (har, screenshot, transcript, poc,
    report) to a file path. Every named artifact must exist; the
    bundle records its SHA-256 and size so a reviewer can re-verify
    exactly what was submitted.
    """
    if not finding.strip():
        raise ValueError("an evidence bundle needs a finding reference")
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError("an evidence bundle needs at least one artifact")
    entries: list[dict[str, Any]] = []
    for kind in sorted(artifacts):
        if kind not in EVIDENCE_KINDS:
            raise ValueError(f"unknown evidence kind {kind!r}; expected one of {', '.join(EVIDENCE_KINDS)}")
        path = Path(str(artifacts[kind]))
        if not path.is_file():
            raise ValueError(f"evidence artifact {kind} not found: {path}")
        data = path.read_bytes()
        entries.append({
            "kind": kind,
            "path": str(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        })
    return {"schema_version": SCHEMA_VERSION, "finding": finding, "artifacts": entries}
