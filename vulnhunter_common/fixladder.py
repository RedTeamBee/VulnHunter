"""Fix validation ladder: one iterate-to-green loop for a proposed fix.

A fix is not done when it is written; it is done when it survives a
fixed sequence of checks, cheapest and most mechanical first:

    policy -> syntax -> build -> rescan -> test -> panel -> regression

- ``policy`` is a post-gate over the fix's own diff, computed by code
  alone: the diff is taken against the base revision the ladder was
  configured with, a changed path matching a forbidden path pattern
  fails the level, and an added line matching a forbidden added-line
  pattern fails the level. A fix that edits what it must not edit, or
  adds a construct the operator banned, never reaches the spend levels.
- ``syntax``, ``build``, ``rescan``, ``test`` and ``regression`` are
  command levels: the operator's configured argv for that level runs
  in the target checkout and the level passes exactly when the command
  exits zero. A level with no configured command is skipped and
  reported as skipped, never as passed.
- ``panel`` is the adversarial defeat-the-fix review, scored by the
  host, never by a model: reviewers vote ``pass`` or ``fail`` per gate
  topic, a topic passes when at least two of its (at most three) votes
  are ``pass``, and the level passes when every topic passes. The
  votes are an input artifact; this module only counts them.

Every level runs even when an earlier level failed, so one ladder run
returns the complete structured feedback a fixer needs to iterate
without restarting: per level, its status, its exit code when it ran a
command, and its failure reasons. The ladder's verdict is ``pass``
only when no level failed; skipped levels do not block the verdict,
but they are named in the report so a green ladder never hides the
levels it did not actually run.

Layer: CONTRACT + RUNTIME (diff arithmetic, subprocess mechanics and
vote counting; judgment — what the commands are, which paths and
constructs are forbidden, how reviewers vote — stays with the
operator and the skills).
"""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import gitops

SCHEMA_VERSION = "1"

#: The ladder's levels, in run order. ``policy`` and ``panel`` are
#: computed levels; the rest are command levels.
LEVELS = ["policy", "syntax", "build", "rescan", "test", "panel", "regression"]
COMMAND_LEVELS = ["syntax", "build", "rescan", "test", "regression"]

#: How much of a failed command's output the feedback carries.
_OUTPUT_TAIL = 2000

CommandRunner = Callable[[list[str], Path], "tuple[int | None, str]"]


def _default_runner(argv: list[str], cwd: Path) -> tuple[int | None, str]:
    try:
        proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    except OSError as exc:
        return None, str(exc)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


@dataclass
class LevelResult:
    """One ladder level's outcome."""

    level: str
    status: str  # "pass" | "fail" | "skipped"
    exit_code: int | None = None
    reasons: list[str] = field(default_factory=list)
    output_tail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "status": self.status,
            "exit_code": self.exit_code,
            "reasons": list(self.reasons),
            "output_tail": self.output_tail,
        }


@dataclass
class LadderReport:
    """The whole ladder's outcome for one fix."""

    base: str
    head: str
    levels: list[LevelResult] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "fail" if any(l.status == "fail" for l in self.levels) else "pass"

    @property
    def feedback(self) -> list[dict[str, Any]]:
        """Structured failure feedback: one entry per failed level."""
        return [
            {"level": l.level, "reasons": list(l.reasons), "output_tail": l.output_tail}
            for l in self.levels
            if l.status == "fail"
        ]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "base": self.base,
            "head": self.head,
            "verdict": self.verdict,
            "levels": [l.as_dict() for l in self.levels],
            "feedback": self.feedback,
        }


def validate_config(body: Any) -> list[str]:
    """Structural validation of a ladder configuration (no model calls)."""
    if not isinstance(body, dict):
        return ["ladder config must be an object"]
    errors: list[str] = []
    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'schema_version must be "{SCHEMA_VERSION}"')
    base = body.get("base")
    if not isinstance(base, str) or not base.strip():
        errors.append("base must be a non-empty string (the revision the fix is measured against)")
    for key in ("forbidden_paths", "forbidden_added_patterns"):
        value = body.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            errors.append(f"{key} must be a list of strings")
    for pattern in body.get("forbidden_added_patterns", []) or []:
        if isinstance(pattern, str):
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"forbidden_added_patterns entry is not a valid regex: {pattern!r} ({exc})")
    commands = body.get("commands", {})
    if not isinstance(commands, dict):
        errors.append("commands must be an object keyed by level name")
    else:
        for name, argv in commands.items():
            if name not in COMMAND_LEVELS:
                errors.append(f"commands names an unknown command level: {name}")
            elif not isinstance(argv, list) or not argv or not all(
                isinstance(a, str) and a for a in argv
            ):
                errors.append(f"commands.{name} must be a non-empty list of strings")
    return errors


def load_config(path: Path) -> dict[str, Any]:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read ladder config {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"ladder config {path} is not valid JSON: {exc}") from exc
    errors = validate_config(body)
    if errors:
        raise ValueError(f"invalid ladder config {path}: " + "; ".join(errors))
    return body


def load_panel(path: Path) -> list[dict[str, Any]]:
    """Load panel votes: a JSON list of {reviewer, gate, vote} objects."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read panel votes {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"panel votes {path} are not valid JSON: {exc}") from exc
    if not isinstance(body, list) or not all(isinstance(v, dict) for v in body):
        raise ValueError(f"panel votes {path} must be a JSON list of vote objects")
    return body


def _changed_paths(target: Path, base: str, head: str) -> list[str]:
    proc = gitops.run_git(
        ["diff", "--name-only", "-z", f"{base}..{head}", gitops.SEP],
        stage="diff", cwd=str(target),
    )
    return [p for p in proc.stdout.split("\0") if p]


def _added_lines(target: Path, base: str, head: str) -> list[tuple[str, str]]:
    """(path, line) for every line the fix adds, from the unified diff."""
    proc = gitops.run_git(
        ["diff", "--unified=0", f"{base}..{head}", gitops.SEP],
        stage="diff", cwd=str(target),
    )
    added: list[tuple[str, str]] = []
    current = ""
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current = raw[6:]
        elif raw.startswith("+") and not raw.startswith("+++"):
            added.append((current, raw[1:]))
    return added


def _policy_level(target: Path, config: dict[str, Any], base: str, head: str) -> LevelResult:
    result = LevelResult(level="policy", status="pass")
    forbidden_paths = config.get("forbidden_paths", []) or []
    patterns = [re.compile(p) for p in config.get("forbidden_added_patterns", []) or []]
    if not forbidden_paths and not patterns:
        result.status = "skipped"
        result.reasons.append("no forbidden paths or added-line patterns configured")
        return result
    try:
        changed = _changed_paths(target, base, head)
        added = _added_lines(target, base, head) if patterns else []
    except gitops.GitError as exc:
        result.status = "fail"
        result.reasons.append(str(exc))
        return result
    for path in changed:
        for pattern in forbidden_paths:
            if fnmatch.fnmatch(path, pattern):
                result.reasons.append(f"forbidden path changed: {path} (pattern {pattern})")
    for path, line in added:
        for pattern in patterns:
            if pattern.search(line):
                result.reasons.append(
                    f"forbidden construct added in {path}: {line.strip()[:120]} "
                    f"(pattern {pattern.pattern})"
                )
    if result.reasons:
        result.status = "fail"
    return result


def _panel_level(votes: list[dict[str, Any]] | None) -> LevelResult:
    result = LevelResult(level="panel", status="pass")
    if votes is None:
        result.status = "skipped"
        result.reasons.append("no panel votes supplied")
        return result
    by_gate: dict[str, list[str]] = {}
    for index, vote in enumerate(votes, start=1):
        gate = vote.get("gate")
        ballot = vote.get("vote")
        if not isinstance(gate, str) or not gate or ballot not in ("pass", "fail"):
            result.status = "fail"
            result.reasons.append(
                f"vote #{index} is malformed (want a gate name and a vote of pass or fail)"
            )
            continue
        by_gate.setdefault(gate, []).append(ballot)
    for gate, ballots in sorted(by_gate.items()):
        if len(ballots) > 3:
            result.status = "fail"
            result.reasons.append(f"gate {gate}: {len(ballots)} votes (at most 3 are counted)")
            continue
        passes = ballots.count("pass")
        if passes < 2:
            result.status = "fail"
            result.reasons.append(
                f"gate {gate}: {passes} of {len(ballots)} votes pass (needs at least 2)"
            )
    if not by_gate and result.status != "fail":
        result.status = "fail"
        result.reasons.append("panel votes name no gate topics")
    return result


def run_ladder(
    target: Path,
    config: dict[str, Any],
    votes: list[dict[str, Any]] | None = None,
    runner: CommandRunner | None = None,
) -> LadderReport:
    """Run every ladder level against the fix in ``target``.

    The fix is the diff from the config's ``base`` revision to the
    checkout's current HEAD. All levels run even after a failure, so
    the report's feedback is complete in one pass.
    """
    errors = validate_config(config)
    if errors:
        raise ValueError("invalid ladder config: " + "; ".join(errors))
    run = runner or _default_runner
    base = gitops.rev_parse(str(target), config["base"])
    head = gitops.rev_parse(str(target), "HEAD")
    report = LadderReport(base=base, head=head)
    commands = config.get("commands", {}) or {}
    for level in LEVELS:
        if level == "policy":
            report.levels.append(_policy_level(target, config, base, head))
        elif level == "panel":
            report.levels.append(_panel_level(votes))
        else:
            argv = commands.get(level)
            if not argv:
                report.levels.append(
                    LevelResult(
                        level=level, status="skipped",
                        reasons=[f"no command configured for the {level} level"],
                    )
                )
                continue
            exit_code, output = run(list(argv), target)
            result = LevelResult(level=level, status="pass", exit_code=exit_code)
            if exit_code != 0:
                result.status = "fail"
                result.reasons.append(
                    f"command exited {exit_code}: {' '.join(argv)}"
                    if exit_code is not None
                    else f"command could not be run: {' '.join(argv)}"
                )
                result.output_tail = output[-_OUTPUT_TAIL:]
            report.levels.append(result)
    return report
