"""Per-class deterministic validators: non-LLM confirmation checks.

A model-stage finding claims a vulnerability class at a coordinate.
Before confirmation budget is spent, a validator for that class runs
deterministic checks over the flagged line and a small context window
around it, built to *disprove* the claim:

- ``supported`` — the window shows the class's sink pattern with
  unsanitized data flow and no refuting control;
- ``refuted`` — the window shows a control that defeats the claim as
  stated (bound parameters at a SQL sink, escaping at an HTML sink, an
  argv list with no shell at a command sink, path containment at a
  file sink, a placeholder or environment lookup instead of a literal
  secret);
- ``inconclusive`` — neither pattern is present; the claim needs the
  model/execution stages exactly as before.

The checks are window-based pattern arithmetic, not taint tracking: a
control counts only when it appears in the window on the sink's own
statement or the lines feeding it, and the reasons name what matched
so a human or a later stage can audit the verdict. Classes with no
validator are reported inconclusive with that reason — never silently
passed. No model calls.

Layer: CONTRACT (pure checks over file text; which findings get
validated and what a verdict means for the hunt stays in the skills).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "1"

#: Lines of context on each side of the flagged line a validator sees.
WINDOW = 12

#: Class aliases -> canonical validator name. Keys are matched after
#: lower-casing and folding spaces/underscores to hyphens.
_CLASS_ALIASES = {
    "sqli": "sqli",
    "sql-injection": "sqli",
    "cwe-89": "sqli",
    "xss": "xss",
    "cross-site-scripting": "xss",
    "cwe-79": "xss",
    "command-injection": "command-injection",
    "os-command-injection": "command-injection",
    "cwe-78": "command-injection",
    "path-traversal": "path-traversal",
    "directory-traversal": "path-traversal",
    "cwe-22": "path-traversal",
    "hardcoded-secret": "hardcoded-secret",
    "hardcoded-credentials": "hardcoded-secret",
    "hard-coded-credentials": "hardcoded-secret",
    "secret": "hardcoded-secret",
    "cwe-798": "hardcoded-secret",
    "cwe-259": "hardcoded-secret",
    "cwe-321": "hardcoded-secret",
}


def normalize_class(raw: Any) -> str | None:
    """Canonical validator name for a finding's class label, or None."""
    if not isinstance(raw, str):
        return None
    key = raw.strip().lower().replace("_", "-").replace(" ", "-")
    if key in _CLASS_ALIASES:
        return _CLASS_ALIASES[key]
    for alias, canonical in _CLASS_ALIASES.items():
        if alias in key:
            return canonical
    return None


@dataclass
class Finding:
    """One finding to validate: a class claim at a coordinate."""

    number: int
    path: str
    line: int
    vuln_class: str  # as supplied
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "path": self.path,
            "line": self.line,
            "class": self.vuln_class,
            "detail": self.detail,
        }


@dataclass
class Validation:
    """One validator's verdict on one finding."""

    finding: Finding
    validator: str | None
    verdict: str  # "supported" | "refuted" | "inconclusive"
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.finding.as_dict(),
            "validator": self.validator,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
        }


@dataclass
class ValidationReport:
    validations: list[Validation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {"supported": 0, "refuted": 0, "inconclusive": 0}
        for v in self.validations:
            out[v.verdict] += 1
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "counts": self.counts(),
            "validations": [v.as_dict() for v in self.validations],
            "errors": list(self.errors),
        }


def load_findings(path: Path) -> list[Finding]:
    """Load findings from a JSON list of {path, line, class, detail?}.

    ``class`` may also be spelled ``vuln_class``, ``kind`` or ``rule``.
    Malformed entries raise ValueError naming the entry.
    """
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read findings {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"findings {path} is not valid JSON: {exc}") from exc
    if isinstance(body, dict):
        body = body.get("findings")
    if not isinstance(body, list):
        raise ValueError(f"findings {path} must be a JSON list of finding objects")
    findings: list[Finding] = []
    for index, entry in enumerate(body, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"finding #{index} is not an object")
        fpath = entry.get("path") or entry.get("file")
        line = entry.get("line")
        vuln_class = (
            entry.get("class") or entry.get("vuln_class")
            or entry.get("kind") or entry.get("rule")
        )
        if not isinstance(fpath, str) or not fpath:
            raise ValueError(f"finding #{index} has no path")
        if not isinstance(line, int) or line < 1:
            raise ValueError(f"finding #{index} has no valid line")
        if not isinstance(vuln_class, str) or not vuln_class:
            raise ValueError(f"finding #{index} has no class")
        detail = entry.get("detail") or entry.get("title") or ""
        findings.append(Finding(
            number=index, path=fpath, line=line,
            vuln_class=vuln_class, detail=str(detail),
        ))
    return findings


# --- window helpers -------------------------------------------------------

def _window(lines: list[str], line_number: int) -> list[str]:
    start = max(0, line_number - 1 - WINDOW)
    end = min(len(lines), line_number + WINDOW)
    return lines[start:end]


def _statement(lines: list[str], line_number: int) -> str:
    """The flagged statement: the line plus continuations while it
    opens more brackets than it closes (a sink call split across
    lines still reads as one statement)."""
    out: list[str] = []
    depth = 0
    for raw in lines[line_number - 1: line_number - 1 + 6]:
        out.append(raw)
        depth += raw.count("(") + raw.count("[") - raw.count(")") - raw.count("]")
        if depth <= 0 and len(out) > 1:
            break
        if depth <= 0 and raw.rstrip().endswith((";", ")")):
            break
    return "\n".join(out)


_INTERPOLATION = re.compile(
    r"f\"|f'|[\"']\s*%\s*[\(\w]|\.format\(|\"\s*\+|'\s*\+|\+\s*[a-zA-Z_]|`[^`]*\$\{|\$\{"
)


def _interpolated(text: str) -> bool:
    return bool(_INTERPOLATION.search(text))


# --- validators -----------------------------------------------------------
# Each returns (verdict, reasons). They are ordered refutation-first:
# a control that defeats the claim wins over sink-pattern support.

def _validate_sqli(stmt: str, window: str) -> tuple[str, list[str]]:
    sink = re.search(r"(execute|executemany|query|raw)\s*\(", stmt)
    if not sink:
        return "inconclusive", ["no SQL sink call on the flagged statement"]
    if re.search(r"[\"']\s*[^\"']*(\?|%s|:\w+|\$\d+)[^\"']*[\"']\s*,\s*[\(\[]", stmt) \
            and not _interpolated(stmt):
        return "refuted", ["sink call binds parameters separately from the SQL text"]
    if _interpolated(stmt):
        return "supported", ["SQL text at the sink is built by interpolation or concatenation"]
    if re.search(r"(SELECT|INSERT|UPDATE|DELETE)\b", stmt, re.IGNORECASE):
        return "inconclusive", ["SQL text present at the sink but its construction is not visible in the window"]
    return "inconclusive", ["sink call present but no SQL text visible in the window"]


_XSS_SINK = re.compile(r"innerHTML|outerHTML|document\.write|insertAdjacentHTML|\.html\s*\(|response\.write|res\.write|echo\s")
_XSS_ESCAPE = re.compile(r"escape|encode|sanitize|DOMPurify|textContent|createTextNode", re.IGNORECASE)


def _validate_xss(stmt: str, window: str) -> tuple[str, list[str]]:
    if not _XSS_SINK.search(stmt):
        return "inconclusive", ["no HTML output sink on the flagged statement"]
    if _XSS_ESCAPE.search(stmt):
        return "refuted", ["an escaping/sanitizing call is applied at the sink"]
    if re.search(r"textContent", stmt):
        return "refuted", ["sink assigns textContent, which does not parse HTML"]
    if _interpolated(stmt) or re.search(r"\+\s*[a-zA-Z_]|append\s*\(", stmt):
        return "supported", ["data reaches the HTML sink without an escaping call in the window"]
    return "inconclusive", ["HTML sink present but the data reaching it is not visible in the window"]


_CMD_SINK = re.compile(r"os\.system|popen|exec[lvp]*\s*\(|subprocess\.(run|call|Popen)|\.exec\s*\(|child_process|shell_exec|passthru")
_SHELL_TRUE = re.compile(r"shell\s*=\s*True|shell\s*:\s*true")


def _validate_command_injection(stmt: str, window: str) -> tuple[str, list[str]]:
    if not _CMD_SINK.search(stmt):
        return "inconclusive", ["no command execution sink on the flagged statement"]
    if re.search(r"shlex\.quote|shellescape|escapeshellarg", window):
        return "refuted", ["shell quoting is applied to the command input in the window"]
    if re.search(r"subprocess\.(run|call|Popen)\s*\(\s*\[", stmt) and not _SHELL_TRUE.search(stmt):
        return "refuted", ["command runs as an argv list with no shell"]
    if _SHELL_TRUE.search(stmt) or re.search(r"os\.system|popen|shell_exec|passthru", stmt):
        if _interpolated(stmt):
            return "supported", ["command text is interpolated and reaches a shell"]
        return "inconclusive", ["a shell executes the command but its construction is not visible in the window"]
    if _interpolated(stmt):
        return "supported", ["command text is built by interpolation or concatenation"]
    return "inconclusive", ["command sink present but its argument construction is not visible in the window"]


_PATH_SINK = re.compile(r"open\s*\(|send_file|sendFile|createReadStream|Path\s*\(|os\.path\.join|path\.join|readFile")
_PATH_CONTROL = re.compile(r"basename|secure_filename|normpath|realpath|\.resolve\s*\(|is_relative_to|startswith\s*\(|path\.resolve", )


def _validate_path_traversal(stmt: str, window: str) -> tuple[str, list[str]]:
    if not _PATH_SINK.search(stmt):
        return "inconclusive", ["no file path sink on the flagged statement"]
    if _PATH_CONTROL.search(window):
        return "refuted", ["a path normalization/containment control appears in the window"]
    if re.search(r"join\s*\([^)]*[a-zA-Z_]|\+ *[a-zA-Z_]|f\"|f'|\$\{", stmt):
        return "supported", ["a variable value flows into the path with no normalization control in the window"]
    return "inconclusive", ["path sink present but the path's construction is not visible in the window"]


_PLACEHOLDER = re.compile(
    r"example|changeme|change-me|placeholder|dummy|xxxx|test|sample|your[-_]|<[^>]*>|\.\.\.|todo|fixme|none|null|default",
    re.IGNORECASE,
)
_ENV_LOOKUP = re.compile(r"os\.environ|getenv|process\.env|ENV\[|config\(|settings\.")
_LITERAL = re.compile(r"""["']([^"']{4,})["']""")
_KNOWN_PREFIX = re.compile(r"^(ghp_|gho_|github_pat_|AKIA[0-9A-Z]{12}|sk-[A-Za-z0-9]|xox[baprs]-|-----BEGIN)")


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _validate_hardcoded_secret(stmt: str, window: str) -> tuple[str, list[str]]:
    if _ENV_LOOKUP.search(stmt):
        return "refuted", ["the value comes from an environment/config lookup, not a literal"]
    match = _LITERAL.search(stmt)
    if not match:
        return "inconclusive", ["no string literal on the flagged statement"]
    literal = match.group(1)
    if _PLACEHOLDER.search(literal):
        return "refuted", ["the literal is a placeholder/example value"]
    if _KNOWN_PREFIX.search(literal):
        return "supported", ["the literal matches a known credential format"]
    if len(literal) >= 12 and _entropy(literal) >= 3.5:
        return "supported", [
            f"the literal is long ({len(literal)} chars) with high character entropy ({_entropy(literal):.1f})"
        ]
    return "inconclusive", ["the literal is short or low-entropy; cannot confirm it is a live secret"]


VALIDATORS: dict[str, Callable[[str, str], tuple[str, list[str]]]] = {
    "sqli": _validate_sqli,
    "xss": _validate_xss,
    "command-injection": _validate_command_injection,
    "path-traversal": _validate_path_traversal,
    "hardcoded-secret": _validate_hardcoded_secret,
}


def validate_findings(target: Path, findings: list[Finding]) -> ValidationReport:
    """Run each finding's class validator over its coordinate window."""
    report = ValidationReport()
    cache: dict[str, list[str] | None] = {}
    for finding in findings:
        canonical = normalize_class(finding.vuln_class)
        validator = VALIDATORS.get(canonical) if canonical else None
        if validator is None:
            report.validations.append(Validation(
                finding=finding, validator=None, verdict="inconclusive",
                reasons=[f"no deterministic validator for class {finding.vuln_class!r}"],
            ))
            continue
        if finding.path not in cache:
            fpath = target / finding.path
            try:
                cache[finding.path] = fpath.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
            except OSError:
                cache[finding.path] = None
        lines = cache[finding.path]
        if lines is None:
            report.validations.append(Validation(
                finding=finding, validator=canonical, verdict="inconclusive",
                reasons=[f"file not readable in the target: {finding.path}"],
            ))
            continue
        if not (1 <= finding.line <= len(lines)):
            report.validations.append(Validation(
                finding=finding, validator=canonical, verdict="inconclusive",
                reasons=[f"line {finding.line} out of range for {finding.path} ({len(lines)} lines)"],
            ))
            continue
        stmt = _statement(lines, finding.line)
        window = "\n".join(_window(lines, finding.line))
        verdict, reasons = validator(stmt, window)
        report.validations.append(Validation(
            finding=finding, validator=canonical, verdict=verdict, reasons=reasons,
        ))
    return report
