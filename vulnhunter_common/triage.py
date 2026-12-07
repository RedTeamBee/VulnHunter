"""Triage ingest: external finding lists normalized into candidates.

A scan does not always start from a hunt. Findings also arrive as
exports from other tools and reviewers — SARIF logs, JSON or CSV
finding lists, Markdown tables and candidate lists — and those
backlogs deserve the same debate, verification, and reporting stages
as findings the hunt produced itself. This module is the deterministic
front door for that mode: it parses each supported format by code
alone, normalizes every entry into one candidate record, drops exact
duplicates while keeping their provenance, and can run the kept
candidates through the same coordinate checks the Phase 2 gate applies
before any verification budget is spent on them.

Two properties are load-bearing:

- Parsing is pure: the same input files always yield the same
  candidate list, numbered in first-seen order, so a later stage can
  cite ``input #N`` and mean exactly one record.
- Nothing is silently discarded: an entry a parser cannot read becomes
  a recorded error with its reason, and a dropped duplicate names the
  candidate it duplicated and every source that carried it.

Layer: CONTRACT (pure parsing and checks; judgment stays in the
skills).
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .coordinates import _SECRET_SIGNALS, _inventory, _is_excluded_path, _line_count
from .coordinates import parse_candidates as _parse_candidate_lines

#: Location suffix in a free-form location string: ``path:line`` or
#: ``path:line:column`` (the column is not a triage coordinate).
_LOCATION_SUFFIX = re.compile(r":(\d+)(?::\d+)?$")

#: Field-name aliases for the tabular formats (JSON objects and CSV
#: rows). Keys are matched case-insensitively with spaces, dashes and
#: underscores removed.
_FIELD_ALIASES = {
    "path": "path",
    "file": "path",
    "filepath": "path",
    "filename": "path",
    "location": "path",
    "line": "line",
    "linenumber": "line",
    "startline": "line",
    "rule": "rule",
    "ruleid": "rule",
    "id": "rule",
    "checkid": "rule",
    "cwe": "rule",
    "severity": "severity",
    "level": "severity",
    "title": "detail",
    "message": "detail",
    "detail": "detail",
    "description": "detail",
    "summary": "detail",
}


@dataclass
class TriageItem:
    """One normalized candidate from an external finding list."""

    number: int
    path: str
    line: int | None
    rule: str
    severity: str
    detail: str
    sources: list[str] = field(default_factory=list)

    @property
    def is_secret_class(self) -> bool:
        lowered = f"{self.rule} {self.detail}".lower()
        return any(signal in lowered for signal in _SECRET_SIGNALS)

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "detail": self.detail,
            "sources": list(self.sources),
        }

    def candidate_line(self) -> str | None:
        """The Phase 2 disposition line for this item, when checkable.

        Only an item with both a path and a line can carry coordinates
        the gate can check; coordinate-less items enter the debate as
        records, not as candidate lines.
        """
        if not self.path or self.line is None:
            return None
        detail = self.detail or self.rule
        return f"CANDIDATE (input #{self.number}, {self.path}:{self.line}, {detail})"


@dataclass
class TriageReport:
    """Outcome of ingesting one or more finding-list files."""

    items: list[TriageItem] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "items": [i.as_dict() for i in self.items],
            "duplicates": self.duplicates,
            "rejected": self.rejected,
            "errors": self.errors,
        }

    def candidate_lines(self) -> list[str]:
        return [line for i in self.items if (line := i.candidate_line()) is not None]


def _split_location(raw: str) -> tuple[str, int | None]:
    match = _LOCATION_SUFFIX.search(raw or "")
    if not match:
        return (raw or ""), None
    return raw[: match.start()], int(match.group(1))


def _as_line(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        line = int(value)
    except (TypeError, ValueError):
        return None
    return line if line >= 1 else None


def _normalize_row(row: dict[str, Any]) -> dict[str, str] | None:
    """Map one tabular record onto the canonical fields.

    Returns None when the record carries no path at all — without a
    location there is nothing a later stage can act on.
    """
    mapped: dict[str, str] = {}
    for key, value in row.items():
        alias = _FIELD_ALIASES.get(re.sub(r"[\s\-_]+", "", str(key).lower()))
        if alias is None or value is None:
            continue
        text = str(value).strip()
        if text and alias not in mapped:
            mapped[alias] = text
    if "path" not in mapped:
        return None
    path, line = _split_location(mapped["path"])
    if "line" not in mapped and line is not None:
        mapped["line"] = str(line)
    mapped["path"] = path
    return mapped


def _rows_to_records(
    rows: list[dict[str, Any]], source: str, errors: list[dict[str, str]]
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, row in enumerate(rows, start=1):
        mapped = _normalize_row(row)
        if mapped is None:
            errors.append(
                {"source": source, "reason": f"entry {index} carries no path"}
            )
            continue
        records.append(
            {
                "path": mapped["path"],
                "line": _as_line(mapped.get("line")),
                "rule": mapped.get("rule", ""),
                "severity": mapped.get("severity", ""),
                "detail": mapped.get("detail", ""),
                "source": source,
            }
        )
    return records


def parse_sarif(text: str, source: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Parse a SARIF 2.1.0 log into raw candidate records."""
    errors: list[dict[str, str]] = []
    try:
        body = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [{"source": source, "reason": f"invalid JSON: {exc}"}]
    records: list[dict[str, Any]] = []
    for run in body.get("runs") or []:
        for result in run.get("results") or []:
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations else {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            path = str(artifact.get("uri") or "")
            if not path:
                errors.append({"source": source, "reason": "SARIF result carries no location"})
                continue
            message = result.get("message") or {}
            records.append(
                {
                    "path": path,
                    "line": _as_line(region.get("startLine")),
                    "rule": str(result.get("ruleId") or ""),
                    "severity": str(result.get("level") or ""),
                    "detail": str(message.get("text") or ""),
                    "source": source,
                }
            )
    return records, errors


def parse_json_list(
    text: str, source: str
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Parse a JSON finding list (a bare list, or one wrapped in an object)."""
    errors: list[dict[str, str]] = []
    try:
        body = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [{"source": source, "reason": f"invalid JSON: {exc}"}]
    rows: Any = body
    if isinstance(body, dict):
        for key in ("findings", "results", "items", "vulnerabilities"):
            if isinstance(body.get(key), list):
                rows = body[key]
                break
        else:
            rows = [body]
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return [], [{"source": source, "reason": "JSON input is not a list of objects"}]
    return _rows_to_records(rows, source, errors), errors


def parse_csv(text: str, source: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Parse a CSV finding list with a header row."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return [], [{"source": source, "reason": "CSV input has no header row"}]
    errors: list[dict[str, str]] = []
    rows = [row for row in reader if any((v or "").strip() for v in row.values())]
    return _rows_to_records(rows, source, errors), errors


def parse_markdown(
    text: str, source: str
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Parse a Markdown backlog: tables and Phase 2 candidate lines.

    A table contributes a record per data row when its header names a
    path column; lines in the Phase 2 disposition format contribute
    their coordinates and class text. Anything else is prose and is
    not a finding record.
    """
    errors: list[dict[str, str]] = []
    records: list[dict[str, Any]] = []
    for candidate in _parse_candidate_lines(text, source):
        records.append(
            {
                "path": candidate.path,
                "line": candidate.line,
                "rule": "",
                "severity": "",
                "detail": candidate.detail,
                "source": source,
            }
        )
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped.startswith("|") and index + 1 < len(lines):
            header = [c.strip() for c in stripped.strip("|").split("|")]
            separator = lines[index + 1].strip()
            if re.fullmatch(r"[|\s:\-]+", separator) and "-" in separator:
                rows: list[dict[str, Any]] = []
                index += 2
                while index < len(lines) and lines[index].strip().startswith("|"):
                    cells = [c.strip() for c in lines[index].strip().strip("|").split("|")]
                    rows.append(dict(zip(header, cells)))
                    index += 1
                records.extend(_rows_to_records(rows, source, errors))
                continue
        index += 1
    return records, errors


_PARSERS = {
    ".sarif": parse_sarif,
    ".json": parse_json_list,
    ".csv": parse_csv,
    ".md": parse_markdown,
    ".markdown": parse_markdown,
}


def detect_format(path: Path, text: str) -> str | None:
    """The parser key for one input, by extension, else by content."""
    suffix = path.suffix.lower()
    if suffix in _PARSERS:
        return suffix
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            body = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        return ".sarif" if isinstance(body, dict) and "runs" in body else ".json"
    if stripped.startswith("["):
        return ".json"
    return None


def _dedup_key(record: dict[str, Any]) -> tuple[str, int | None, str, str]:
    return (
        record["path"],
        record["line"],
        record["rule"].lower(),
        " ".join(record["detail"].lower().split()),
    )


def ingest_files(paths: list[Path]) -> TriageReport:
    """Ingest finding-list files into one deduplicated candidate list.

    Exact duplicates (same path, line, rule and detail) merge into the
    first-seen candidate, which keeps every source that carried it;
    the merge is reported, never silent.
    """
    report = TriageReport()
    seen: dict[tuple[str, int | None, str, str], TriageItem] = {}
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        fmt = detect_format(path, text)
        if fmt is None:
            report.errors.append(
                {"source": path.name, "reason": "unrecognized format (want SARIF, JSON, CSV or Markdown)"}
            )
            continue
        records, errors = _PARSERS[fmt](text, path.name)
        report.errors.extend(errors)
        for record in records:
            key = _dedup_key(record)
            existing = seen.get(key)
            if existing is not None:
                if record["source"] not in existing.sources:
                    existing.sources.append(record["source"])
                report.duplicates.append(
                    {
                        "path": record["path"],
                        "line": record["line"],
                        "duplicate_of": existing.number,
                        "source": record["source"],
                    }
                )
                continue
            item = TriageItem(
                number=len(report.items) + 1,
                path=record["path"],
                line=record["line"],
                rule=record["rule"],
                severity=record["severity"],
                detail=record["detail"],
                sources=[record["source"]],
            )
            seen[key] = item
            report.items.append(item)
    return report


def _gate_reason(item: TriageItem, target_root: Path, inventory: set[str] | None) -> str | None:
    """The Phase 2 coordinate checks, applied to one triage item."""
    if not item.path:
        return "item carries no path"
    absolute = target_root / item.path
    if inventory is not None:
        if item.path not in inventory:
            return f"file not in the target inventory: {item.path}"
    elif not absolute.is_file():
        return f"file not in the target inventory: {item.path}"
    if item.line is not None:
        count = _line_count(absolute)
        if count is not None and not (1 <= item.line <= count):
            return f"line {item.line} out of range for {item.path} ({count} lines)"
    if item.line is not None and _is_excluded_path(item.path) and not item.is_secret_class:
        return f"test/mock/example path excluded for non-secret classes: {item.path}"
    return None


def gate_items(report: TriageReport, target_root: Path) -> TriageReport:
    """Drop items whose coordinates fail the deterministic checks.

    Reuses the coordinate gate's own helpers, so this gate and the
    Phase 2 gate cannot drift. Items without a line cannot be
    coordinate-checked and are kept, as records for the debate stage.
    Gated-out items move to ``rejected`` with their reasons.
    """
    inventory = _inventory(target_root)
    kept: list[TriageItem] = []
    for item in report.items:
        reason = _gate_reason(item, target_root, inventory) if item.line is not None else None
        if reason is None:
            kept.append(item)
        else:
            report.rejected.append(
                {"number": item.number, "path": item.path, "line": item.line, "reason": reason}
            )
    # Kept items keep their ingest numbers: a duplicate recorded
    # against a number must keep meaning that candidate after gating.
    report.items = kept
    return report
