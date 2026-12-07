"""CLI tests for vh gate-coordinates."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vh import cli


@pytest.fixture()
def scan(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.py").write_text("a\nb\nc\n")
    for args in (
        ["init", "-q"],
        ["config", "user.email", "t@example.com"],
        ["config", "user.name", "t"],
        ["add", "-A"],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(target), *args], check=True, capture_output=True)
    results = target / "target_VULNHUNT_RESULTS_test"
    (results / "results").mkdir(parents=True)
    return results


def _write_candidates(results: Path, *lines: str) -> None:
    (results / "results" / "sg-1_inj_results.md").write_text("\n".join(lines) + "\n")


def test_gate_coordinates_pass_and_fail(scan: Path, capsys) -> None:
    _write_candidates(scan, "CANDIDATE (input #1, src/app.py:2, injection)")
    assert cli.main(["gate-coordinates", str(scan)]) == 0
    _write_candidates(scan, "CANDIDATE (input #1, src/app.py:42, injection)")
    assert cli.main(["gate-coordinates", str(scan)]) == 1
    out = capsys.readouterr().out
    assert "REJECTED" in out and "out of range" in out
