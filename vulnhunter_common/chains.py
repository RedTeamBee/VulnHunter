"""Exploit-chain synthesis: compose confirmed findings into attack paths.

A single confirmed finding is one hop. Real impact often comes from
composition: a weakness in one component hands an attacker the position
the next weakness needs. This module composes confirmed findings into
multi-hop paths by code alone, and re-ranks the paths by chained
impact. It never decides that a composition is exploitable — that
judgment, and any re-verification of a composed path, stays with the
operator workflow; this module only applies the link rules below,
exhaustively and reproducibly.

Link rules (the only ways two distinct findings compose):

- ``same-component``: both findings name the same component (a
  topology reference, ``repo`` or ``repo/component``).
- ``topology-edge``: a topology artifact supplied with the findings
  carries a directed edge whose source matches the first finding's
  component and whose target matches the second finding's component.
  References match when they are equal, or when one is the repository
  part of the other (a repository-level edge connects every component
  of that repository).

A finding with no component cannot link and is reported unchained
with that reason; a finding whose component links to nothing is
reported unchained as isolated. Nothing is silently dropped.

Paths are simple (no finding repeats), at most ``max_hops`` findings
long, and only maximal paths are reported — a path that is a proper
sub-path of another reported path adds no reach. A path's chained
score is the sum of its findings' severities, capped at 10.0: a named
severity maps critical 9, high 7, medium 5, low 3, info 1; a numeric
severity is taken as-is when inside 0..10; a missing or unrecognized
severity scores 0 and is named in the report. Paths are ranked by
score, then by hop count, then by first coordinate, so the ranking
is fully deterministic.

Layer: CONTRACT (pure graph arithmetic over findings and an optional
topology artifact; whether a composed path is a real attack stays in
the skills).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .validators import normalize_class

SCHEMA_VERSION = "1"
DEFAULT_MAX_HOPS = 4
_NAMED_SEVERITY = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0, "informational": 1.0, "none": 0.0}


def severity_score(value: Any) -> float | None:
    """Numeric score for a severity value, or None when unrecognized."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) if 0.0 <= float(value) <= 10.0 else None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _NAMED_SEVERITY:
            return _NAMED_SEVERITY[text]
        try:
            number = float(text)
        except ValueError:
            return None
        return number if 0.0 <= number <= 10.0 else None
    return None


@dataclass
class ChainFinding:
    """One confirmed finding handed to the synthesis pass."""

    number: int
    path: str
    line: int
    vuln_class: str
    detail: str = ""
    component: str = ""
    severity: float = 0.0
    severity_known: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "path": self.path,
            "line": self.line,
            "class": self.vuln_class,
            "detail": self.detail,
            "component": self.component,
            "severity": self.severity,
        }


@dataclass
class AttackPath:
    """One maximal composed path through two or more findings."""

    findings: list[ChainFinding]
    links: list[str]
    score: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.as_dict() for f in self.findings],
            "links": list(self.links),
            "hops": len(self.findings),
            "score": self.score,
        }


@dataclass
class ChainReport:
    """The synthesis outcome: ranked paths plus every unchained finding."""

    paths: list[AttackPath] = field(default_factory=list)
    unchained: list[dict[str, Any]] = field(default_factory=list)
    unknown_severity: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "paths": [p.as_dict() for p in self.paths],
            "unchained": list(self.unchained),
            "unknown_severity": list(self.unknown_severity),
        }


def load_findings(path: Path) -> list[ChainFinding]:
    """Load confirmed findings from a JSON list.

    Each entry: {path, line, class, detail?, component?, severity?};
    ``class`` may also be spelled ``vuln_class``, ``kind`` or ``rule``,
    and the body may be wrapped as ``{"findings": [...]}``. Malformed
    entries raise ValueError naming the entry.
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
    findings: list[ChainFinding] = []
    for index, entry in enumerate(body, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"finding #{index} is not an object")
        fpath = entry.get("path") or entry.get("file")
        line = entry.get("line")
        vuln_class = entry.get("class") or entry.get("vuln_class") or entry.get("kind") or entry.get("rule")
        if not isinstance(fpath, str) or not fpath:
            raise ValueError(f"finding #{index} has no path")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            raise ValueError(f"finding #{index} has no valid line")
        if not isinstance(vuln_class, str) or not vuln_class:
            raise ValueError(f"finding #{index} has no class")
        component = entry.get("component") or ""
        if not isinstance(component, str):
            raise ValueError(f"finding #{index} component must be a string")
        raw_severity = entry.get("severity")
        score = severity_score(raw_severity) if raw_severity is not None else 0.0
        known = raw_severity is None or score is not None
        canonical = normalize_class(vuln_class) or vuln_class.strip().lower()
        findings.append(ChainFinding(
            number=index, path=fpath, line=line, vuln_class=canonical,
            detail=str(entry.get("detail") or entry.get("title") or ""),
            component=component.strip(), severity=score or 0.0, severity_known=known,
        ))
    return findings


def _refs_match(edge_ref: str, component: str) -> bool:
    if edge_ref == component:
        return True
    return edge_ref == component.partition("/")[0] or component == edge_ref.partition("/")[0]


def _link_kind(a: ChainFinding, b: ChainFinding, edges: list[tuple[str, str]]) -> str | None:
    if not a.component or not b.component:
        return None
    if a.component == b.component:
        return "same-component"
    for source, target in edges:
        if _refs_match(source, a.component) and _refs_match(target, b.component):
            return "topology-edge"
    return None


def synthesize(
    findings: list[ChainFinding],
    topology_body: dict[str, Any] | None = None,
    max_hops: int = DEFAULT_MAX_HOPS,
) -> ChainReport:
    """Compose findings into maximal attack paths under the link rules."""
    if max_hops < 2:
        raise ValueError("max_hops must be at least 2")
    edges: list[tuple[str, str]] = []
    if topology_body:
        for edge in topology_body.get("edges", []) or []:
            if isinstance(edge, dict) and edge.get("source") and edge.get("target"):
                edges.append((str(edge["source"]), str(edge["target"])))
    adjacency: dict[int, list[tuple[int, str]]] = {f.number: [] for f in findings}
    by_number = {f.number: f for f in findings}
    for a in findings:
        for b in findings:
            if a.number == b.number:
                continue
            kind = _link_kind(a, b, edges)
            if kind:
                adjacency[a.number].append((b.number, kind))
    for neighbours in adjacency.values():
        neighbours.sort(key=lambda item: (by_number[item[0]].path, by_number[item[0]].line, item[0]))

    raw_paths: list[tuple[tuple[int, ...], tuple[str, ...]]] = []

    def walk(path: list[int], links: list[str]) -> None:
        if len(path) >= 2:
            raw_paths.append((tuple(path), tuple(links)))
        if len(path) >= max_hops:
            return
        for nxt, kind in adjacency[path[-1]]:
            if nxt in path:
                continue
            walk(path + [nxt], links + [kind])

    for f in sorted(findings, key=lambda item: item.number):
        walk([f.number], [])

    def is_subpath(short: tuple[int, ...], long: tuple[int, ...]) -> bool:
        if len(short) >= len(long):
            return False
        return any(long[i:i + len(short)] == short for i in range(len(long) - len(short) + 1))

    maximal = [
        (numbers, links) for numbers, links in raw_paths
        if not any(is_subpath(numbers, other) for other, _ in raw_paths)
    ]
    paths: list[AttackPath] = []
    chained_numbers: set[int] = set()
    for numbers, links in maximal:
        members = [by_number[n] for n in numbers]
        chained_numbers.update(numbers)
        score = min(10.0, round(sum(f.severity for f in members), 2))
        paths.append(AttackPath(findings=members, links=list(links), score=score))
    paths.sort(key=lambda p: (-p.score, -len(p.findings), p.findings[0].path, p.findings[0].line))

    unchained: list[dict[str, Any]] = []
    for f in findings:
        if f.number in chained_numbers:
            continue
        reason = "no component recorded; a finding without a component cannot link" if not f.component else "component links to no other finding"
        unchained.append({**f.as_dict(), "reason": reason})
    return ChainReport(
        paths=paths,
        unchained=unchained,
        unknown_severity=[f.number for f in findings if not f.severity_known],
    )
