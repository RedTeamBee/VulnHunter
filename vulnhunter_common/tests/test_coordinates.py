"""Unit tests for vulnhunter_common.coordinates (the S5-style coordinate gate)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from vulnhunter_common import coordinates


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("a\nb\nc\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text("x\n")
    for args in (
        ["init", "-q"],
        ["config", "user.email", "t@example.com"],
        ["config", "user.name", "t"],
        ["add", "-A"],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return repo


def _results(tmp_path: Path, lines: list[str]) -> Path:
    results = tmp_path / "scan"
    (results / "results").mkdir(parents=True)
    (results / "results" / "sg-1_inj_results.md").write_text("\n".join(lines) + "\n")
    return results


def test_parse_candidates() -> None:
    text = (
        "CANDIDATE (input #1, app/a.go:10, injection)\n"
        "SAFE (input #2, structural defense)\n"
        "HOLD-UNVERIFIED (input #3, src/b.py:7, xss, claim, probe)\n"
    )
    found = coordinates.parse_candidates(text, "f.md")
    assert [(c.disposition, c.path, c.line) for c in found] == [
        ("CANDIDATE", "app/a.go", 10),
        ("HOLD-UNVERIFIED", "src/b.py", 7),
    ]


def test_gate_accepts_valid_and_secret_in_test_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    results = _results(
        tmp_path,
        [
            "CANDIDATE (input #1, src/app.py:2, injection)",
            "CANDIDATE (input #2, tests/test_app.py:1, hardcoded credential)",
        ],
    )
    report = coordinates.check_candidates(results, repo)
    assert report.checked == 2
    assert report.ok, [r.line() for r in report.rejections]


def test_gate_rejects_missing_out_of_range_and_test_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    results = _results(
        tmp_path,
        [
            "CANDIDATE (input #1, src/missing.py:1, injection)",
            "CANDIDATE (input #2, src/app.py:99, injection)",
            "CANDIDATE (input #3, tests/test_app.py:1, injection)",
        ],
    )
    report = coordinates.check_candidates(results, repo)
    assert report.checked == 3
    reasons = [r.reason for r in report.rejections]
    assert any("not in the target inventory" in r for r in reasons)
    assert any("out of range" in r for r in reasons)
    assert any("test/mock/example path" in r for r in reasons)
