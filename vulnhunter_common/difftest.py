"""Differential-testing gate for patches.

A patch is supposed to change exactly one behavior: the defect it
fixes. Everything else it does is a regression risk, and "everything
else" is exactly what an ordinary test suite samples sparsely. This
module runs the same operator-chosen probe cases against two
revisions of a checkout — the base the patch started from and the
head carrying the patch — and compares what each case observably
does: its exit code, its stdout, and its stderr, compared by code
alone.

Each case declares whether the patch is expected to change its
behavior (``expect_change``, default false):

- unchanged + not expected: ``unchanged`` — the patch left this
  behavior alone, as intended.
- changed + expected: ``changed-expected`` — the intended change,
  visible where the operator said it would be.
- changed + not expected: ``changed-unexpected`` — an observable
  behavior moved that the patch was not supposed to touch; the gate
  fails.
- unchanged + expected: ``unchanged-unexpected`` — the patch was
  supposed to change this behavior and observably did not; the gate
  fails, because a fix that changes nothing at its target is not a
  fix.

The gate's verdict is ``pass`` only when no case is unexpected.
Every case runs on both sides even after a failure, so one run
returns the complete divergence list. Both revisions are checked
out as detached git worktrees in a temporary directory and removed
afterwards; the operator's own working tree is never switched, and
this module never judges which cases matter — the case list is the
operator's probe set, recorded in the config artifact.

Layer: CONTRACT + RUNTIME (worktree mechanics, subprocess capture,
and output comparison; which behaviors to probe and which changes
are intended stays with the operator and the skills).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import gitops

SCHEMA_VERSION = "1"

#: How much of a case's differing output the report carries per side.
_OUTPUT_TAIL = 2000

#: One case run: (exit code, stdout, stderr). Exit code None means
#: the command could not be run at all.
CaseRunner = Callable[[list[str], Path], "tuple[int | None, str, str]"]


def _default_runner(argv: list[str], cwd: Path) -> tuple[int | None, str, str]:
    try:
        proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    except OSError as exc:
        return None, "", str(exc)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


@dataclass
class Case:
    """One differential probe case from the gate configuration."""

    name: str
    command: list[str]
    expect_change: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "command": list(self.command),
            "expect_change": self.expect_change,
        }


@dataclass
class SideRun:
    """What one case observably did on one revision."""

    exit_code: int | None
    stdout: str
    stderr: str

    @property
    def stdout_sha256(self) -> str:
        return hashlib.sha256(self.stdout.encode("utf-8")).hexdigest()

    @property
    def stderr_sha256(self) -> str:
        return hashlib.sha256(self.stderr.encode("utf-8")).hexdigest()

    def as_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "stdout_sha256": self.stdout_sha256,
            "stderr_sha256": self.stderr_sha256,
            "stdout_tail": self.stdout[-_OUTPUT_TAIL:],
            "stderr_tail": self.stderr[-_OUTPUT_TAIL:],
        }


@dataclass
class CaseResult:
    """One case's comparison across the two revisions."""

    case: Case
    base_run: SideRun
    head_run: SideRun
    differing: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.differing)

    @property
    def outcome(self) -> str:
        if self.changed:
            return "changed-expected" if self.case.expect_change else "changed-unexpected"
        return "unchanged-unexpected" if self.case.expect_change else "unchanged"

    @property
    def ok(self) -> bool:
        return self.outcome in ("unchanged", "changed-expected")

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.case.name,
            "command": list(self.case.command),
            "expect_change": self.case.expect_change,
            "outcome": self.outcome,
            "differing": list(self.differing),
            "base": self.base_run.as_dict(),
            "head": self.head_run.as_dict(),
        }


@dataclass
class DiffTestReport:
    """The whole gate's outcome for one patch."""

    base: str
    head: str
    cases: list[CaseResult] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "pass" if all(c.ok for c in self.cases) else "fail"

    @property
    def unexpected(self) -> list[dict[str, Any]]:
        """The cases that failed the gate, with what differed."""
        return [
            {"name": c.case.name, "outcome": c.outcome, "differing": list(c.differing)}
            for c in self.cases
            if not c.ok
        ]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "base": self.base,
            "head": self.head,
            "verdict": self.verdict,
            "cases": [c.as_dict() for c in self.cases],
            "unexpected": self.unexpected,
        }


def validate_config(body: Any) -> list[str]:
    """Structural validation of a differential-gate configuration."""
    if not isinstance(body, dict):
        return ["difftest config must be an object"]
    errors: list[str] = []
    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'schema_version must be "{SCHEMA_VERSION}"')
    base = body.get("base")
    if not isinstance(base, str) or not base.strip():
        errors.append("base must be a non-empty string (the revision the patch is measured against)")
    head = body.get("head", "HEAD")
    if not isinstance(head, str) or not head.strip():
        errors.append("head must be a non-empty string when given")
    cases = body.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("cases must be a non-empty list of probe cases")
        return errors
    seen: set[str] = set()
    for index, raw in enumerate(cases, start=1):
        if not isinstance(raw, dict):
            errors.append(f"case #{index} must be an object")
            continue
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"case #{index} needs a non-empty name")
        elif name in seen:
            errors.append(f"case name is duplicated: {name}")
        else:
            seen.add(name)
        command = raw.get("command")
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(a, str) and a for a in command)
        ):
            errors.append(f"case {name or index}: command must be a non-empty list of strings")
        if "expect_change" in raw and not isinstance(raw["expect_change"], bool):
            errors.append(f"case {name or index}: expect_change must be a boolean")
    return errors


def parse_config(body: Any) -> tuple[str, str, list[Case]]:
    """Validate and decode a config body into (base, head, cases)."""
    errors = validate_config(body)
    if errors:
        raise ValueError("invalid difftest config: " + "; ".join(errors))
    cases = [
        Case(
            name=raw["name"],
            command=list(raw["command"]),
            expect_change=raw.get("expect_change") is True,
        )
        for raw in body["cases"]
    ]
    return body["base"], body.get("head", "HEAD"), cases


def load_config(path: Path) -> tuple[str, str, list[Case]]:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read difftest config {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"difftest config {path} is not valid JSON: {exc}") from exc
    try:
        return parse_config(body)
    except ValueError as exc:
        raise ValueError(f"invalid difftest config {path}: {exc}") from exc


def _run_case(runner: CaseRunner, case: Case, cwd: Path) -> SideRun:
    exit_code, stdout, stderr = runner(list(case.command), cwd)
    return SideRun(exit_code=exit_code, stdout=stdout, stderr=stderr)


def _compare(case: Case, base_run: SideRun, head_run: SideRun) -> CaseResult:
    differing: list[str] = []
    if base_run.exit_code != head_run.exit_code:
        differing.append(
            f"exit code {base_run.exit_code} -> {head_run.exit_code}"
        )
    if base_run.stdout != head_run.stdout:
        differing.append("stdout differs")
    if base_run.stderr != head_run.stderr:
        differing.append("stderr differs")
    return CaseResult(case=case, base_run=base_run, head_run=head_run, differing=differing)


def run_difftest(
    target: Path,
    base_rev: str,
    head_rev: str,
    cases: list[Case],
    runner: CaseRunner | None = None,
) -> DiffTestReport:
    """Run every case against both revisions and compare the results.

    Both revisions are materialized as detached worktrees of
    ``target`` under one temporary directory; the worktrees are
    removed when the run finishes, pass or fail. ``base_rev`` and
    ``head_rev`` must resolve to different commits — a gate measured
    against itself can only report no change, which would hide an
    expected change as a pass.
    """
    if not cases:
        raise ValueError("difftest needs at least one probe case")
    run = runner or _default_runner
    base = gitops.rev_parse(str(target), base_rev)
    head = gitops.rev_parse(str(target), head_rev)
    if base == head:
        raise ValueError(
            f"base and head resolve to the same commit ({base[:12]}); "
            "a differential gate needs two different revisions"
        )
    report = DiffTestReport(base=base, head=head)
    with tempfile.TemporaryDirectory(prefix="vh-difftest-") as tmp:
        base_dir = Path(tmp) / "base"
        head_dir = Path(tmp) / "head"
        try:
            gitops.run_git(
                ["worktree", "add", "--detach", str(base_dir), base],
                stage="worktree-add", cwd=str(target),
            )
            gitops.run_git(
                ["worktree", "add", "--detach", str(head_dir), head],
                stage="worktree-add", cwd=str(target),
            )
            for case in cases:
                base_run = _run_case(run, case, base_dir)
                head_run = _run_case(run, case, head_dir)
                report.cases.append(_compare(case, base_run, head_run))
        finally:
            for worktree in (base_dir, head_dir):
                if worktree.exists():
                    gitops.run_git(
                        ["worktree", "remove", "--force", str(worktree)],
                        stage="worktree-remove", cwd=str(target), check=False,
                    )
            gitops.run_git(
                ["worktree", "prune"], stage="worktree-prune",
                cwd=str(target), check=False,
            )
    return report
