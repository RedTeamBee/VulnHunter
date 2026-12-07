"""Tests for triage ingest (vulnhunter_common.triage)."""

from __future__ import annotations

import json
from pathlib import Path

from vulnhunter_common import coordinates, triage

_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "scanner"}},
            "results": [
                {
                    "ruleId": "sql-injection",
                    "level": "error",
                    "message": {"text": "unsanitized query"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/db.py"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                },
                {
                    "ruleId": "hardcoded-password",
                    "level": "warning",
                    "message": {"text": "password in source"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "tests/fixture.py"},
                                "region": {"startLine": 3},
                            }
                        }
                    ],
                },
            ],
        }
    ],
}


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_parse_sarif_extracts_coordinates() -> None:
    records, errors = triage.parse_sarif(json.dumps(_SARIF), "scan.sarif")
    assert errors == []
    assert [(r["path"], r["line"], r["rule"]) for r in records] == [
        ("src/db.py", 42, "sql-injection"),
        ("tests/fixture.py", 3, "hardcoded-password"),
    ]


def test_ingest_dedupes_across_formats_with_provenance(tmp_path: Path) -> None:
    sarif = _write(tmp_path, "scan.sarif", json.dumps(_SARIF))
    csv_file = _write(
        tmp_path,
        "backlog.csv",
        "file,line,rule,severity,message\n"
        "src/db.py,42,sql-injection,high,unsanitized query\n"
        "src/web.py,7,xss,medium,reflected output\n",
    )
    report = triage.ingest_files([sarif, csv_file])
    assert report.errors == []
    assert [i.path for i in report.items] == ["src/db.py", "tests/fixture.py", "src/web.py"]
    first = report.items[0]
    assert first.sources == ["scan.sarif", "backlog.csv"]
    assert report.duplicates == [
        {
            "path": "src/db.py",
            "line": 42,
            "duplicate_of": 1,
            "source": "backlog.csv",
        }
    ]


def test_parse_json_wrapped_and_location_suffix(tmp_path: Path) -> None:
    body = {
        "findings": [
            {"file": "app/main.py:99", "cwe": "CWE-79", "title": "xss sink"},
            {"path": "app/util.py", "line": "5", "severity": "low", "message": "weak hash"},
        ]
    }
    path = _write(tmp_path, "findings.json", json.dumps(body))
    report = triage.ingest_files([path])
    assert report.errors == []
    assert [(i.path, i.line, i.rule) for i in report.items] == [
        ("app/main.py", 99, "CWE-79"),
        ("app/util.py", 5, ""),
    ]


def test_parse_markdown_table_and_candidate_lines(tmp_path: Path) -> None:
    text = (
        "# Backlog\n\n"
        "| File | Line | Issue |\n"
        "| --- | --- | --- |\n"
        "| src/auth.py | 12 | session fixation |\n\n"
        "CANDIDATE (input #4, src/api.py:30, INJ)\n"
    )
    path = _write(tmp_path, "backlog.md", text)
    report = triage.ingest_files([path])
    assert report.errors == []
    assert {(i.path, i.line) for i in report.items} == {
        ("src/auth.py", 12),
        ("src/api.py", 30),
    }


def test_unreadable_entries_are_errors_not_silence(tmp_path: Path) -> None:
    path = _write(tmp_path, "broken.json", "{not json")
    report = triage.ingest_files([path])
    assert report.items == []
    assert len(report.errors) == 1
    assert "invalid JSON" in report.errors[0]["reason"]


def test_candidate_lines_round_trip_through_coordinate_parser() -> None:
    report = triage.TriageReport(
        items=[
            triage.TriageItem(
                number=1, path="src/db.py", line=42, rule="sqli",
                severity="error", detail="unsanitized query",
            ),
            triage.TriageItem(
                number=2, path="src/noline.py", line=None, rule="",
                severity="", detail="no coordinates",
            ),
        ]
    )
    lines = report.candidate_lines()
    assert lines == ["CANDIDATE (input #1, src/db.py:42, unsanitized query)"]
    parsed = coordinates.parse_candidates("\n".join(lines), "triage.md")
    assert [(c.input_number, c.path, c.line) for c in parsed] == [(1, "src/db.py", 42)]


def test_gate_items_rejects_bad_coordinates_keeps_secret_fixture(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "tests").mkdir()
    (target / "src" / "db.py").write_text("a\nb\nc\n", encoding="utf-8")
    (target / "tests" / "fixture.py").write_text("pw = 'x'\n", encoding="utf-8")
    report = triage.TriageReport(
        items=[
            triage.TriageItem(1, "src/db.py", 99, "sqli", "", "line too far"),
            triage.TriageItem(2, "src/db.py", 2, "sqli", "", "in range"),
            triage.TriageItem(3, "tests/fixture.py", 1, "hardcoded-password", "", "secret"),
            triage.TriageItem(4, "src/db.py", 1, "xss", "", "test path n/a here"),
            triage.TriageItem(5, "gone.py", 1, "sqli", "", "not in inventory"),
        ]
    )
    gated = triage.gate_items(report, target)
    assert [i.number for i in gated.items] == [2, 3, 4]
    reasons = {r["number"]: r["reason"] for r in gated.rejected}
    assert "out of range" in reasons[1]
    assert "not in the target inventory" in reasons[5]
