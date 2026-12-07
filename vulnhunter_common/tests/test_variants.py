"""Tests for historical variant-analysis seeding (vulnhunter_common.variants)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from vulnhunter_common import coordinates, variants


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)


def _repo(tmp_path: Path) -> Path:
    """A repo whose history fixes one SQL injection and leaves a sibling."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text(
        'cursor.execute(f"SELECT * FROM u WHERE id = {uid}")\n'
    )
    (repo / "other.py").write_text(
        'cursor.execute(f"SELECT * FROM u WHERE name = {name}")\n'
        "x = compute_value(41)\n"
    )
    _commit(repo, "add the app")
    (repo / "app.py").write_text(
        'cursor.execute("SELECT * FROM u WHERE id = %s", (uid,))\n'
    )
    _commit(repo, "fix SQL injection in the user lookup (CVE-2024-12345)")
    (repo / "notes.py").write_text("value = compute_total(100)\n")
    _commit(repo, "routine cleanup")
    return repo


def test_classify_commit_signals() -> None:
    signals, identifiers = variants.classify_commit(
        "fix SQL injection in lookup", "see CVE-2024-12345 and CWE-89"
    )
    assert identifiers == ["CVE-2024-12345", "CWE-89"]
    assert "identifier" in signals and "sql injection" in signals
    signals, identifiers = variants.classify_commit("routine cleanup", "")
    assert signals == [] and identifiers == []


def test_normalize_line_folds_literals() -> None:
    shape = variants.normalize_line('cursor.execute(f"SELECT * FROM u WHERE id = {uid}")')
    assert shape is not None and "S" in shape
    assert variants.normalize_line('cursor.execute("SELECT * FROM u WHERE id = %s", (uid,))') != shape
    assert variants.normalize_line("# a comment about a call foo(bar)") is None
    assert variants.normalize_line("x = 1") is None
    assert variants.normalize_line("import os") is None


def test_mine_history_finds_surviving_variant(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    report = variants.mine_history(repo)
    assert report.scanned_commits == 3
    assert len(report.fix_commits) == 1
    fix = report.fix_commits[0]
    assert fix.identifiers == ["CVE-2024-12345"]
    assert fix.files == ["app.py"]
    assert len(fix.patterns) == 1
    # The sibling in other.py still matches the removed line's shape,
    # with different literal text folded away by normalization.
    assert len(report.candidates) == 1
    cand = report.candidates[0]
    assert (cand.path, cand.line) == ("other.py", 1)
    assert cand.source_commit == fix.commit
    assert report.unmatched_patterns == []


def test_mine_history_reports_unmatched_pattern(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "other.py").write_text("x = compute_value(41)\n")
    _commit(repo, "remove the sibling too")
    report = variants.mine_history(repo)
    assert report.candidates == []
    assert len(report.unmatched_patterns) == 1
    assert report.unmatched_patterns[0]["source_subject"].startswith("fix SQL injection")


def test_candidate_lines_parse_back_through_the_gate(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    report = variants.mine_history(repo)
    lines = report.candidate_lines()
    assert len(lines) == 1
    parsed = coordinates.parse_candidates("\n".join(lines), "variants.txt")
    assert len(parsed) == 1
    assert (parsed[0].path, parsed[0].line) == ("other.py", 1)


def test_scan_limit_bounds_history(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    report = variants.mine_history(repo, scan_limit=1)
    assert report.scanned_commits == 1
    assert report.fix_commits == []
