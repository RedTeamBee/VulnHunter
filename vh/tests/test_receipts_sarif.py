"""Tests for vh receipts / re-review / sarif (deterministic, no model calls)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from vh import cli

_FINDING = {
    "id": "VULN-001",
    "title": "SQL injection in search",
    "cwe": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "High",
    "location": "src/app.py:10",
    "root_cause": "User input concatenated into a SQL string.",
    "data_flow": "request.q -> build_query -> db.execute",
    "entry_point": "GET /search",
    "exploit_description": "Attacker injects SQL through the q parameter.",
    "exploit_impact": "Full table read.",
    "fix_strategy": "Use bound parameters.",
    "severity_rationale": "Unauthenticated, full data exposure.",
    "vulnfix_key": "0123456789abcdef",
    "poc_path": "poc/VULN-001_sql_injection.md",
    "exploit_test_path": "exploit_tests/test_vuln_001.py",
    "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "cvss_score": 8.7,
    "verdict": "confirmed",
    "reproduction": {"attempts": 3, "successes": 3, "required": 3},
}


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )
    return proc.stdout.strip()


@pytest.fixture()
def scan(tmp_path: Path) -> tuple[Path, Path]:
    """A target git checkout with one source file, plus a results dir in it."""
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.py").write_text("q = request.q\nquery = 'SELECT ' + q\n")
    _git(target, "init", "-q")
    _git(target, "config", "user.email", "t@example.com")
    _git(target, "config", "user.name", "t")
    _git(target, "add", "-A")
    _git(target, "commit", "-qm", "init")
    results = target / "target_VULNHUNT_RESULTS_test"
    results.mkdir()
    body = {
        "schema_version": "2",
        "scan_id": results.name,
        "agent_exit_code": 0,
        "cost_usd": 0,
        "findings": [dict(_FINDING)],
        "posted": [],
        "skipped": [],
        "failed": [],
    }
    (results / "scan_manifest.json").write_text(json.dumps(body, indent=2))
    return target, results


def _manifest(results: Path) -> dict:
    return json.loads((results / "scan_manifest.json").read_text())


def test_receipts_attach_binds_commit_and_file_hash(scan: tuple[Path, Path]) -> None:
    target, results = scan
    assert cli.main(["receipts", str(results)]) == 0
    receipt = _manifest(results)["findings"][0]["receipt"]
    assert receipt["target_commit"] == _git(target, "rev-parse", "HEAD")
    assert receipt["harness_version"]
    assert receipt["files"] == [
        {
            "path": "src/app.py",
            "sha256": hashlib.sha256((target / "src" / "app.py").read_bytes()).hexdigest(),
        }
    ]
    # The extended manifest still validates against schema v2.
    assert cli.main(["validate-manifest", str(results)]) == 0


def test_re_review_current_then_stale(scan: tuple[Path, Path], capsys) -> None:
    target, results = scan
    assert cli.main(["receipts", str(results)]) == 0
    assert cli.main(["re-review", str(results)]) == 0
    out = capsys.readouterr().out
    assert "VULN-001: current" in out
    (target / "src" / "app.py").write_text("q = request.q\nquery = 'SELECT ' + q + 'x'\n")
    assert cli.main(["re-review", str(results)]) == 1
    out = capsys.readouterr().out
    assert "VULN-001: stale" in out
    assert "src/app.py" in out


def test_re_review_without_receipt_needs_revalidation(scan: tuple[Path, Path]) -> None:
    _target, results = scan
    assert cli.main(["re-review", str(results)]) == 1


def test_sarif_shape_and_fields(scan: tuple[Path, Path], tmp_path: Path) -> None:
    _target, results = scan
    out = tmp_path / "out.sarif"
    assert cli.main(["sarif", str(results), "-o", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "VulnHunter"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["CWE-89"]
    (result,) = run["results"]
    assert result["ruleId"] == "CWE-89"
    assert result["level"] == "error"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/app.py"
    assert location["region"]["startLine"] == 10
    props = result["properties"]
    assert props["severity"] == "High"
    assert props["cvss_vector"].startswith("CVSS:4.0/")
    assert props["cvss_score"] == 8.7
    assert props["verdict"] == "confirmed"
