"""Coordinate gate for Phase 2 candidates (deterministic, pre-verification).

Candidate dispositions in the Phase 2 result files carry coordinates —
``CANDIDATE (input #N, <path>:<line>, <class>)``. Before any verification
budget is spent on a candidate, this gate checks the coordinates against
the target checkout:

- the file is in the target inventory (a tracked file when the target is
  a git checkout; an existing file otherwise),
- the line is within the file's line count,
- the path is not a test/mock/example path — unless the candidate is a
  secret-class finding (hardcoded credentials and their kin legitimately
  live in fixtures and examples, so those paths stay in scope for them).

A rejected candidate gets no verifier; the rejection is its disposition.
Candidates the parser cannot read are not rejected — the gate only acts
on coordinates it can check. No model calls.

Layer: CONTRACT (pure checks over files; judgment stays in the skills).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import gitops

#: Dispositions whose lines carry checkable coordinates.
_COORDINATE_LINE = re.compile(
    r"^(CANDIDATE|HOLD-UNVERIFIED|CROSS-CLASS) \(input #(\d+), ([^,]+):(\d+), ?(.*)\)"
)

#: Path segments that mark test/mock/example code.
_EXCLUDED_SEGMENTS = {
    "test",
    "tests",
    "testing",
    "testdata",
    "mock",
    "mocks",
    "example",
    "examples",
    "fixture",
    "fixtures",
    "spec",
    "specs",
    "sample",
    "samples",
    "__tests__",
}

#: Filename markers that mark test code regardless of directory.
_EXCLUDED_NAME_MARKERS = ("_test.", ".test.", ".spec.", "_spec.")

#: Signals that a candidate is a secret-class finding (exempt from the
#: test-path exclusion). Matched against the whole candidate line.
_SECRET_SIGNALS = (
    "secret",
    "credential",
    "hardcoded",
    "hard-coded",
    "api key",
    "apikey",
    "password",
    "private key",
    "cwe-798",
    "cwe-259",
    "cwe-321",
    "cwe-312",
)


@dataclass
class Candidate:
    """One coordinate-bearing candidate line from a Phase 2 result file."""

    disposition: str
    input_number: int
    path: str
    line: int
    detail: str
    source_file: str
    raw: str

    @property
    def is_secret_class(self) -> bool:
        lowered = self.raw.lower()
        return any(signal in lowered for signal in _SECRET_SIGNALS)


@dataclass
class Rejection:
    """A candidate the gate rejected, with the reason."""

    candidate: Candidate
    reason: str

    def line(self) -> str:
        c = self.candidate
        return (
            f"{c.disposition} (input #{c.input_number}, {c.path}:{c.line}) "
            f"in {c.source_file}: REJECTED — {self.reason}"
        )


@dataclass
class GateReport:
    checked: int = 0
    rejections: list[Rejection] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.rejections


def parse_candidates(text: str, source_file: str) -> list[Candidate]:
    """Extract coordinate-bearing candidates from one result file's text."""
    found: list[Candidate] = []
    for raw_line in text.splitlines():
        match = _COORDINATE_LINE.match(raw_line.strip())
        if not match:
            continue
        disposition, number, path, line, detail = match.groups()
        found.append(
            Candidate(
                disposition=disposition,
                input_number=int(number),
                path=path.strip(),
                line=int(line),
                detail=detail,
                source_file=source_file,
                raw=raw_line.strip(),
            )
        )
    return found


def _inventory(target_root: Path) -> set[str] | None:
    """Tracked files of the target checkout (POSIX relative paths).

    None when the target is not a git checkout — callers then fall back
    to plain existence checks.
    """
    try:
        proc = gitops.run_git(
            ["ls-files"], stage="ls-files", cwd=str(target_root), check=True
        )
    except gitops.GitError:
        return None
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _is_excluded_path(rel_path: str) -> bool:
    parts = [part.lower() for part in Path(rel_path).parts]
    if any(part in _EXCLUDED_SEGMENTS for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or any(m in name for m in _EXCLUDED_NAME_MARKERS)


def _line_count(path: Path) -> int | None:
    try:
        return len(path.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return None


def check_candidates(results_dir: Path, target_root: Path) -> GateReport:
    """Run the coordinate gate over every Phase 2 result file.

    ``results_dir`` is the scan results directory (its ``results/``
    subdirectory holds the per-agent files); ``target_root`` is the
    checkout the scan ran against.
    """
    report = GateReport()
    inventory = _inventory(target_root)
    results_subdir = results_dir / "results"
    files = (
        sorted(p for p in results_subdir.glob("*_results.md") if p.is_file())
        if results_subdir.is_dir()
        else []
    )
    for result_file in files:
        text = result_file.read_text(encoding="utf-8", errors="replace")
        for candidate in parse_candidates(text, result_file.name):
            report.checked += 1
            _check_one(report, candidate, target_root, inventory)
    return report


def _check_one(
    report: GateReport,
    candidate: Candidate,
    target_root: Path,
    inventory: set[str] | None,
) -> None:
    rel = candidate.path
    absolute = target_root / rel
    if inventory is not None:
        if rel not in inventory:
            report.rejections.append(
                Rejection(candidate, f"file not in the target inventory: {rel}")
            )
            return
    elif not absolute.is_file():
        report.rejections.append(
            Rejection(candidate, f"file not in the target inventory: {rel}")
        )
        return
    count = _line_count(absolute)
    if count is not None and not (1 <= candidate.line <= count):
        report.rejections.append(
            Rejection(
                candidate,
                f"line {candidate.line} out of range for {rel} ({count} lines)",
            )
        )
        return
    if _is_excluded_path(rel) and not candidate.is_secret_class:
        report.rejections.append(
            Rejection(
                candidate,
                f"test/mock/example path excluded for non-secret classes: {rel}",
            )
        )
