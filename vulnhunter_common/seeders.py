"""Deterministic seeders: scanner runs recorded as ``tool_runs``.

The first slice of the deterministic seed-and-gate layer. Lightweight
scanners that ship in the toolbox's base layer run *before* any model
stage and produce a floor of candidate sites (secrets, vulnerable
dependencies, static-analysis hits, IaC misconfigurations) the hunt
must account for. Every invocation is recorded
in the scan manifest's ``tool_run`` shape — tool, pinned version, exact
argv, exit code, and SHA-256 hashes of the artifacts it produced — so a
seed's evidence chain is replayable from its record alone.

Two properties are load-bearing:

- A tool that is not installed is *skipped and reported*, never faked:
  no ``tool_run`` is fabricated for a run that did not happen.
- Parsing is pure: a scanner's JSON report becomes seed records by code
  alone, with no model calls, so the same report always yields the same
  seeds.
- Gating is deterministic and opt-in: ``gate_seeds`` drops exact
  duplicates and seeds whose coordinates fail the same checks the
  Phase 2 coordinate gate applies, before any model stage spends on
  them. A gated-out seed is reported with its reason, never silently
  discarded.

Layer: CONTRACT (pure subprocess recording + report parsing; judgment
stays in the skills).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .coordinates import _inventory, _is_excluded_path, _line_count

#: Pinned versions from toolbox/toolbox.yaml (vh-base layer). A recorded
#: run names the pin it was invoked under; bumping a pin is a manifest
#: change, not a code change.
TOOL_PINS: dict[str, str] = {
    "gitleaks": "8.21.2",
    "osv-scanner": "2.0.1",
    "semgrep": "1.100.0",
    "trivy": "0.77.0",
}

#: Default per-tool timeout, seconds. A timed-out run is recorded with a
#: null exit code (the schema's "killed or never returned one" case).
DEFAULT_TIMEOUT = 300


@dataclass
class Seed:
    """One candidate site produced by a deterministic seeder."""

    tool: str
    kind: str  # "secret" | "dependency" | "sast" | "misconfig"
    path: str
    line: int | None
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "detail": self.detail,
        }


@dataclass
class SeedReport:
    """Outcome of a seeding pass over one target checkout."""

    tool_runs: list[dict[str, Any]] = field(default_factory=list)
    seeds: list[Seed] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool_runs": self.tool_runs,
            "seeds": [s.as_dict() for s in self.seeds],
            "skipped": self.skipped,
            "rejected": self.rejected,
            "duplicates": self.duplicates,
        }


@dataclass
class SeedGateReport:
    """Outcome of gating one seed list against one target checkout."""

    kept: list[Seed] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)


def _gate_reason(seed: Seed, target_root: Path, inventory: set[str] | None) -> str | None:
    if not seed.path:
        return "seed carries no path"
    absolute = target_root / seed.path
    if inventory is not None:
        if seed.path not in inventory:
            return f"file not in the target inventory: {seed.path}"
    elif not absolute.is_file():
        return f"file not in the target inventory: {seed.path}"
    if seed.line is not None:
        count = _line_count(absolute)
        if count is not None and not (1 <= seed.line <= count):
            return f"line {seed.line} out of range for {seed.path} ({count} lines)"
    if _is_excluded_path(seed.path) and seed.kind != "secret":
        return f"test/mock/example path excluded for non-secret classes: {seed.path}"
    return None


def gate_seeds(seeds: list[Seed], target_root: Path) -> SeedGateReport:
    """Dedupe and coordinate-gate ``seeds`` against ``target_root``.

    An exact duplicate (same kind, path, line, and detail — the usual
    case is two scanners reporting the same dependency vulnerability)
    is dropped after its first occurrence, which keeps the earliest
    tool in the caller's seeder order as the seed's provenance. A seed
    whose file is outside the target inventory, whose line is out of
    range, or that sits on a test/mock/example path (secret-kind seeds
    exempt, mirroring the Phase 2 coordinate gate) is rejected. Kept
    seeds retain their input order, so the same seed list and target
    always gate to the same result.
    """
    target_root = target_root.resolve()
    inventory = _inventory(target_root)
    report = SeedGateReport()
    seen: dict[tuple[str, str, int | None, str], str] = {}
    for seed in seeds:
        key = (seed.kind, seed.path, seed.line, seed.detail)
        if key in seen:
            report.duplicates.append({**seed.as_dict(), "duplicate_of": seen[key]})
            continue
        seen[key] = seed.tool
        reason = _gate_reason(seed, target_root, inventory)
        if reason is not None:
            report.rejected.append({**seed.as_dict(), "reason": reason})
            continue
        report.kept.append(seed)
    return report


def _hash_artifacts(paths: list[Path], root: Path) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    for path in paths:
        try:
            digest: str | None = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            digest = None
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        artifacts.append({"path": rel, "sha256": digest})
    return artifacts


def run_tool(
    tool: str,
    argv: list[str],
    *,
    artifact_paths: list[Path],
    root: Path,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Run one tool and return its manifest ``tool_run`` record.

    The record is produced whether the tool exits cleanly, exits with
    findings (most scanners exit non-zero when they find something), or
    is killed by the timeout (exit code recorded as null).
    """
    exit_code: int | None
    try:
        proc = subprocess.run(
            argv, cwd=str(root), capture_output=True, timeout=timeout
        )
        exit_code = proc.returncode
    except (subprocess.TimeoutExpired, OSError):
        # Timed out and killed, or the binary could not be exec'd at
        # all: either way the run never returned an exit code.
        exit_code = None
    return {
        "tool": tool,
        "version": TOOL_PINS.get(tool, ""),
        "argv": list(argv),
        "exit_code": exit_code,
        "artifacts": _hash_artifacts(artifact_paths, root),
    }


def parse_gitleaks(report: bytes) -> list[Seed]:
    """Parse a gitleaks JSON report (``--report-format json``) into seeds.

    A clean scan writes no report file / an empty body; both parse to no
    seeds. Malformed JSON raises ValueError — a report that cannot be
    parsed must surface, not silently seed nothing.
    """
    if not report.strip():
        return []
    rows = json.loads(report)
    seeds: list[Seed] = []
    for row in rows:
        seeds.append(
            Seed(
                tool="gitleaks",
                kind="secret",
                path=str(row.get("File", "")),
                line=row.get("StartLine"),
                detail=str(row.get("RuleID", "")),
            )
        )
    return seeds


def parse_osv_scanner(report: bytes) -> list[Seed]:
    """Parse an osv-scanner JSON report (``--format json``) into seeds.

    One seed per (package, vulnerability) pair, located at the lockfile
    or manifest the package was read from.
    """
    if not report.strip():
        return []
    body = json.loads(report)
    seeds: list[Seed] = []
    for result in body.get("results", []):
        source = result.get("source", {})
        path = str(source.get("path", ""))
        for package in result.get("packages", []):
            pkg = package.get("package", {})
            name = str(pkg.get("name", ""))
            version = str(pkg.get("version", ""))
            for vuln in package.get("vulnerabilities", []):
                vuln_id = str(vuln.get("id", ""))
                seeds.append(
                    Seed(
                        tool="osv-scanner",
                        kind="dependency",
                        path=path,
                        line=None,
                        detail=f"{name}@{version} {vuln_id}".strip(),
                    )
                )
    return seeds


def parse_semgrep(report: bytes) -> list[Seed]:
    """Parse a semgrep JSON report (``--json``) into seeds.

    One seed per result, located at the result's path and start line;
    the detail carries the rule id and severity so the hunt can rank
    the floor without re-reading the report. Scan errors are not
    results and never become seeds.
    """
    if not report.strip():
        return []
    body = json.loads(report)
    seeds: list[Seed] = []
    for result in body.get("results", []):
        extra = result.get("extra", {})
        severity = str(extra.get("severity", "")).strip()
        check_id = str(result.get("check_id", ""))
        detail = f"{check_id} {severity}".strip()
        start = result.get("start", {})
        seeds.append(
            Seed(
                tool="semgrep",
                kind="sast",
                path=str(result.get("path", "")),
                line=start.get("line"),
                detail=detail,
            )
        )
    return seeds


def parse_trivy(report: bytes) -> list[Seed]:
    """Parse a trivy JSON report (``--format json``) into seeds.

    One seed per vulnerability (kind "dependency") and one per failed
    misconfiguration check (kind "misconfig"), each located at the
    scanned target file the result was read from. A passed check is
    not a candidate site and never seeds. A clean scan omits the
    results list entirely; that parses to no seeds. Malformed JSON
    raises ValueError, like the other parsers.
    """
    if not report.strip():
        return []
    body = json.loads(report)
    seeds: list[Seed] = []
    for result in body.get("Results") or []:
        target_file = str(result.get("Target", ""))
        for vuln in result.get("Vulnerabilities") or []:
            name = str(vuln.get("PkgName", ""))
            version = str(vuln.get("InstalledVersion", ""))
            vuln_id = str(vuln.get("VulnerabilityID", ""))
            seeds.append(
                Seed(
                    tool="trivy",
                    kind="dependency",
                    path=target_file,
                    line=None,
                    detail=f"{name}@{version} {vuln_id}".strip(),
                )
            )
        for misconfig in result.get("Misconfigurations") or []:
            if str(misconfig.get("Status", "")) != "FAIL":
                continue
            check_id = str(misconfig.get("ID", ""))
            severity = str(misconfig.get("Severity", "")).strip()
            cause = misconfig.get("CauseMetadata") or {}
            seeds.append(
                Seed(
                    tool="trivy",
                    kind="misconfig",
                    path=target_file,
                    line=cause.get("StartLine"),
                    detail=f"{check_id} {severity}".strip(),
                )
            )
    return seeds


#: Seeder table: tool name -> (argv builder, report parser). The report
#: file lives under the output directory so it is hashed as an artifact.
def _gitleaks_argv(target: Path, report_path: Path) -> list[str]:
    return [
        "gitleaks",
        "detect",
        "--source",
        str(target),
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--no-git",
    ]


def _osv_argv(target: Path, report_path: Path) -> list[str]:
    return [
        "osv-scanner",
        "--format",
        "json",
        "--output",
        str(report_path),
        "-r",
        str(target),
    ]


def _semgrep_argv(target: Path, report_path: Path) -> list[str]:
    # --metrics=off keeps the run self-contained: no usage telemetry
    # leaves the host for a scan whose record must stand on its own.
    return [
        "semgrep",
        "scan",
        "--config",
        "auto",
        "--json",
        "--output",
        str(report_path),
        "--metrics=off",
        str(target),
    ]


def _trivy_argv(target: Path, report_path: Path) -> list[str]:
    # vuln,config only: secrets are gitleaks' floor, and the fs scan
    # stays offline-capable apart from trivy's own DB refresh.
    return [
        "trivy",
        "fs",
        "--scanners",
        "vuln,config",
        "--format",
        "json",
        "--output",
        str(report_path),
        str(target),
    ]


_SEEDERS = {
    "gitleaks": (_gitleaks_argv, parse_gitleaks),
    "osv-scanner": (_osv_argv, parse_osv_scanner),
    "semgrep": (_semgrep_argv, parse_semgrep),
    "trivy": (_trivy_argv, parse_trivy),
}


def seed_target(
    target: Path,
    out_dir: Path,
    *,
    tools: tuple[str, ...] = ("gitleaks", "osv-scanner", "semgrep", "trivy"),
    timeout: int = DEFAULT_TIMEOUT,
    gate: bool = False,
) -> SeedReport:
    """Run the named seeders against ``target``, recording every run.

    Reports land in ``out_dir`` (created if needed), one JSON file per
    tool, and each report file is hashed into its ``tool_run`` record.
    Tools missing from PATH are listed in ``skipped`` with the reason.
    With ``gate``, the collected seeds are passed through
    ``gate_seeds``: duplicates and coordinate-invalid seeds move to the
    report's ``duplicates`` / ``rejected`` lists instead of ``seeds``.
    """
    target = target.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    report = SeedReport()
    for tool in tools:
        argv_builder, parser = _SEEDERS[tool]
        if shutil.which(tool) is None:
            report.skipped.append({"tool": tool, "reason": "not installed"})
            continue
        report_path = out_dir / f"{tool}-report.json"
        argv = argv_builder(target, report_path)
        tool_run = run_tool(
            tool, argv, artifact_paths=[report_path], root=target, timeout=timeout
        )
        report.tool_runs.append(tool_run)
        if report_path.is_file():
            report.seeds.extend(parser(report_path.read_bytes()))
    if gate:
        gated = gate_seeds(report.seeds, target)
        report.seeds = gated.kept
        report.rejected = gated.rejected
        report.duplicates = gated.duplicates
    return report
