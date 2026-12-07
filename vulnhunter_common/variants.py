"""Historical variant-analysis seeding: mine past fixes as targeting input.

Headline vulnerability finds are often variants: the same defect
pattern a project already fixed once, still present somewhere the fix
did not reach. This module mines a checkout's own git history for
security-fix commits, extracts the code lines those fixes *removed*,
and searches the current tree for lines that still match a removed
line's normalized shape — each match is a variant candidate carrying
its provenance (the fix commit that removed the pattern).

Everything is deterministic:

- A commit counts as a security fix when its subject or body names a
  CVE or CWE identifier, or carries a strong security keyword
  (``vulnerab*``, ``xss``, ``sql injection``, ...). The matched
  signals and identifiers are recorded on the commit record, so the
  classification is auditable, never a model's summary.
- A removed line becomes a search pattern only when it is code-like
  (it calls or assigns) and still distinctive after normalization:
  string literals fold to ``S``, numbers to ``N``, and whitespace
  collapses, so a sibling call site with different literal arguments
  matches the line the fix removed.
- Candidates are exact normalized-shape matches in tracked files.
  Near-matches are not guessed at; a pattern that matches nothing is
  reported as matched-nothing, not dropped silently.

The candidates are targeting input for the hunt stages, not findings:
a match means "the shape a fix once removed survives here", and the
model stages decide whether it is reachable and exploitable. No model
calls.

Layer: CONTRACT (pure git queries and text matching over a checkout;
judgment stays in the skills).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import gitops
from .coordinates import _inventory

SCHEMA_VERSION = "1"

#: How many commits a mining pass scans by default.
DEFAULT_SCAN_LIMIT = 500

#: Strong security keywords in a commit subject/body. Weak words like
#: "security" alone do not qualify a commit; an identifier always does.
_SECURITY_KEYWORDS = (
    "vulnerab",
    "xss",
    "cross-site scripting",
    "sql injection",
    "sqli",
    "command injection",
    "path traversal",
    "directory traversal",
    "hardcoded secret",
    "hard-coded secret",
    "ssrf",
    "server-side request forgery",
    "csrf",
    "cross-site request forgery",
    "remote code execution",
    "privilege escalation",
    "auth bypass",
    "authentication bypass",
    "insecure deserialization",
    "xxe",
    "open redirect",
    "buffer overflow",
    "use-after-free",
    "prototype pollution",
    "timing attack",
    "secret leak",
    "credential leak",
)

_IDENTIFIERS = re.compile(r"\b(CVE-\d{4}-\d{4,}|CWE-\d+)\b", re.IGNORECASE)

#: A removed line is a pattern only when it looks like code that acts:
#: a call or an assignment. Declarations, comments and imports do not
#: carry a defect shape worth hunting siblings of.
_CODE_LIKE = re.compile(r"\(|=")

_STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
_WHITESPACE = re.compile(r"\s+")

#: Normalized patterns shorter than this are too generic to hunt with.
_MIN_PATTERN_LENGTH = 16


def classify_commit(subject: str, body: str) -> tuple[list[str], list[str]]:
    """(signals, identifiers) marking a commit as a security fix.

    Empty signals means the commit is not classified as one.
    """
    text = f"{subject}\n{body}".lower()
    identifiers = sorted({m.group(1).upper() for m in _IDENTIFIERS.finditer(f"{subject}\n{body}")})
    signals = [kw for kw in _SECURITY_KEYWORDS if kw in text]
    if identifiers:
        signals = ["identifier", *signals]
    return signals, identifiers


def normalize_line(raw: str) -> str | None:
    """The search shape of one code line, or None when not pattern-worthy.

    String literals fold to ``S`` and numbers to ``N`` so sibling call
    sites with different literal arguments share the removed line's
    shape; comments, imports and trivial lines return None.
    """
    line = raw.strip()
    if not line or line.startswith(("#", "//", "*", "/*", "import ", "from ", "require(", "use ")):
        return None
    if not _CODE_LIKE.search(line):
        return None
    folded = _STRING_LITERAL.sub("S", line)
    folded = _NUMBER.sub("N", folded)
    folded = _WHITESPACE.sub(" ", folded).strip().rstrip(",;")
    if len(folded) < _MIN_PATTERN_LENGTH:
        return None
    return folded


@dataclass
class FixCommit:
    """One commit classified as a security fix, with its removed patterns."""

    commit: str
    subject: str
    signals: list[str] = field(default_factory=list)
    identifiers: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "commit": self.commit,
            "subject": self.subject,
            "signals": list(self.signals),
            "identifiers": list(self.identifiers),
            "files": list(self.files),
            "patterns": list(self.patterns),
        }


@dataclass
class VariantCandidate:
    """One current-tree line matching a pattern a fix once removed."""

    number: int
    path: str
    line: int
    pattern: str
    source_commit: str
    source_subject: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "path": self.path,
            "line": self.line,
            "pattern": self.pattern,
            "source_commit": self.source_commit,
            "source_subject": self.source_subject,
        }

    def candidate_line(self) -> str:
        detail = f"variant of pattern removed by {self.source_commit[:12]} ({self.source_subject})"
        return f"CANDIDATE (input #{self.number}, {self.path}:{self.line}, {detail})"


@dataclass
class VariantReport:
    scanned_commits: int = 0
    fix_commits: list[FixCommit] = field(default_factory=list)
    candidates: list[VariantCandidate] = field(default_factory=list)
    unmatched_patterns: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "scanned_commits": self.scanned_commits,
            "fix_commits": [c.as_dict() for c in self.fix_commits],
            "candidates": [c.as_dict() for c in self.candidates],
            "unmatched_patterns": list(self.unmatched_patterns),
        }

    def candidate_lines(self) -> list[str]:
        return [c.candidate_line() for c in self.candidates]


_LOG_FORMAT = "%H%x1f%s%x1f%b%x1e"


def _log_commits(target: Path, scan_limit: int) -> list[tuple[str, str, str]]:
    proc = gitops.run_git(
        ["log", "--no-merges", f"--max-count={scan_limit}", f"--format={_LOG_FORMAT}"],
        stage="log", cwd=str(target),
    )
    commits: list[tuple[str, str, str]] = []
    for record in proc.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record.strip():
            continue
        parts = record.split("\x1f")
        if len(parts) != 3:
            continue
        commits.append((parts[0].strip(), parts[1].strip(), parts[2].strip()))
    return commits


def _removed_lines(target: Path, commit: str) -> list[tuple[str, str]]:
    """(file, removed line) pairs from one commit's diff."""
    proc = gitops.run_git(
        ["show", "--format=", "--unified=0", "--no-color", commit],
        stage="show", cwd=str(target),
    )
    out: list[tuple[str, str]] = []
    current_file = ""
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[len("+++ b/"):]
        elif raw.startswith("-") and not raw.startswith("---"):
            out.append((current_file, raw[1:]))
    return out


def mine_history(target: Path, scan_limit: int = DEFAULT_SCAN_LIMIT) -> VariantReport:
    """Mine a checkout's history for fix patterns and surviving variants."""
    report = VariantReport()
    commits = _log_commits(target, scan_limit)
    report.scanned_commits = len(commits)
    pattern_owner: dict[str, FixCommit] = {}
    for commit_hash, subject, body in commits:
        signals, identifiers = classify_commit(subject, body)
        if not signals:
            continue
        fix = FixCommit(
            commit=commit_hash, subject=subject,
            signals=signals, identifiers=identifiers,
        )
        seen_patterns: set[str] = set()
        for file_path, removed in _removed_lines(target, commit_hash):
            if file_path and file_path not in fix.files:
                fix.files.append(file_path)
            pattern = normalize_line(removed)
            if pattern is None or pattern in seen_patterns:
                continue
            seen_patterns.add(pattern)
            fix.patterns.append(pattern)
            pattern_owner.setdefault(pattern, fix)
        report.fix_commits.append(fix)

    if not pattern_owner:
        return report

    inventory = _inventory(target)
    paths = sorted(inventory) if inventory is not None else []
    if inventory is None:
        paths = sorted(
            str(p.relative_to(target)) for p in target.rglob("*") if p.is_file()
        )
    matched: set[str] = set()
    seen_candidates: set[tuple[str, int, str]] = set()
    for rel in paths:
        try:
            lines = (target / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line_number, raw in enumerate(lines, start=1):
            shape = normalize_line(raw)
            if shape is None or shape not in pattern_owner:
                continue
            key = (rel, line_number, shape)
            if key in seen_candidates:
                continue
            seen_candidates.add(key)
            matched.add(shape)
            owner = pattern_owner[shape]
            report.candidates.append(VariantCandidate(
                number=len(report.candidates) + 1,
                path=rel, line=line_number, pattern=shape,
                source_commit=owner.commit, source_subject=owner.subject,
            ))
    for pattern, owner in pattern_owner.items():
        if pattern not in matched:
            report.unmatched_patterns.append({
                "pattern": pattern,
                "source_commit": owner.commit,
                "source_subject": owner.subject,
            })
    return report
