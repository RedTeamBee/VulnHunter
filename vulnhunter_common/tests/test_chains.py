"""Tests for exploit-chain synthesis (vulnhunter_common.chains)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnhunter_common import chains


def _f(number: int, path: str, component: str = "", severity=None, cls: str = "xss") -> chains.ChainFinding:
    score = chains.severity_score(severity)
    return chains.ChainFinding(
        number=number, path=path, line=number, vuln_class=cls,
        component=component, severity=score or 0.0, severity_known=severity is None or score is not None,
    )


_TOPOLOGY = {"edges": [{"source": "api/web", "target": "db/store", "kind": "sql"}]}


def test_severity_score_named_numeric_and_unknown() -> None:
    assert chains.severity_score("critical") == 9.0
    assert chains.severity_score("High") == 7.0
    assert chains.severity_score(4.5) == 4.5
    assert chains.severity_score("8") == 8.0
    assert chains.severity_score("severe") is None
    assert chains.severity_score(11) is None


def test_topology_edge_composes_cross_component_path() -> None:
    findings = [_f(1, "a.py", "api/web", "high"), _f(2, "b.py", "db/store", "medium", "sqli")]
    report = chains.synthesize(findings, _TOPOLOGY)
    assert len(report.paths) == 1
    path = report.paths[0]
    assert [f.number for f in path.findings] == [1, 2]
    assert path.links == ["topology-edge"]
    assert path.score == 10.0  # 7 + 5 capped at 10
    assert report.unchained == []


def test_path_direction_follows_the_edge_not_input_order() -> None:
    findings = [_f(1, "a.py", "db/store", "high"), _f(2, "b.py", "api/web", "medium")]
    report = chains.synthesize(findings, _TOPOLOGY)
    assert len(report.paths) == 1
    assert [f.number for f in report.paths[0].findings] == [2, 1]
    assert report.unchained == []


def test_same_component_links_and_maximal_only() -> None:
    findings = [_f(1, "a.py", "api/web", "low"), _f(2, "b.py", "api/web", "low"), _f(3, "c.py", "api/web", "low")]
    report = chains.synthesize(findings)
    # Only maximal (3-hop) paths are reported, never their 2-hop sub-paths.
    assert report.paths
    assert all(len(p.findings) == 3 for p in report.paths)


def test_componentless_and_isolated_findings_reported_unchained() -> None:
    findings = [_f(1, "a.py", "", "high"), _f(2, "b.py", "solo/x", "low")]
    report = chains.synthesize(findings, _TOPOLOGY)
    assert report.paths == []
    reasons = {u["number"]: u["reason"] for u in report.unchained}
    assert "no component" in reasons[1]
    assert "links to no other" in reasons[2]


def test_max_hops_validated_and_unknown_severity_named(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        chains.synthesize([], max_hops=1)
    body = [{"path": "a.py", "line": 1, "class": "xss", "severity": "severe"}]
    file = tmp_path / "findings.json"
    file.write_text(json.dumps(body), encoding="utf-8")
    loaded = chains.load_findings(file)
    report = chains.synthesize(loaded)
    assert report.unknown_severity == [1]
    with pytest.raises(ValueError):
        chains.load_findings(_bad(tmp_path))


def _bad(tmp_path: Path) -> Path:
    file = tmp_path / "bad.json"
    file.write_text(json.dumps([{"path": "a.py"}]), encoding="utf-8")
    return file
