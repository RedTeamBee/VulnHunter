"""Tests for the differential-testing gate (vulnhunter_common.difftest)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from vulnhunter_common import difftest


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text(
        "import sys\nprint('value=1')\nprint('noise', file=sys.stderr)\n"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def _patch(repo: Path, body: str) -> None:
    (repo / "app.py").write_text(body)
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "patch")


def _case(name: str, expect_change: bool = False) -> difftest.Case:
    return difftest.Case(
        name=name,
        command=[sys.executable, "app.py"],
        expect_change=expect_change,
    )


def test_validate_config_accepts_and_rejects() -> None:
    good = {
        "schema_version": "1",
        "base": "HEAD~1",
        "cases": [{"name": "probe", "command": ["python", "app.py"]}],
    }
    assert difftest.validate_config(good) == []
    assert difftest.validate_config([]) == ["difftest config must be an object"]
    errors = difftest.validate_config({
        "schema_version": "9",
        "base": "",
        "cases": [
            {"name": "dup", "command": []},
            {"name": "dup", "command": ["x"], "expect_change": "yes"},
        ],
    })
    assert any("schema_version" in e for e in errors)
    assert any("base must be" in e for e in errors)
    assert any("command must be" in e for e in errors)
    assert any("duplicated" in e for e in errors)
    assert any("expect_change must be" in e for e in errors)
    assert any("non-empty list" in e for e in difftest.validate_config(
        {"schema_version": "1", "base": "HEAD~1", "cases": []}
    ))


def test_unchanged_behavior_passes(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _patch(repo, "import sys\nprint('value=1')\nprint('noise', file=sys.stderr)\n# comment\n")
    report = difftest.run_difftest(repo, "HEAD~1", "HEAD", [_case("probe")])
    assert report.verdict == "pass"
    result = report.cases[0]
    assert result.outcome == "unchanged"
    assert result.differing == []
    assert result.base_run.stdout_sha256 == result.head_run.stdout_sha256


def test_unexpected_change_fails_the_gate(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _patch(repo, "import sys\nprint('value=2')\nprint('noise', file=sys.stderr)\n")
    report = difftest.run_difftest(repo, "HEAD~1", "HEAD", [_case("probe")])
    assert report.verdict == "fail"
    result = report.cases[0]
    assert result.outcome == "changed-unexpected"
    assert result.differing == ["stdout differs"]
    assert report.unexpected[0]["name"] == "probe"


def test_expected_change_passes_and_missing_change_fails(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _patch(repo, "import sys\nprint('value=2')\nprint('noise', file=sys.stderr)\n")
    report = difftest.run_difftest(repo, "HEAD~1", "HEAD", [_case("fix", expect_change=True)])
    assert report.cases[0].outcome == "changed-expected"
    assert report.verdict == "pass"

    repo2 = _repo(tmp_path / "second")
    _patch(repo2, "import sys\nprint('value=1')\nprint('noise', file=sys.stderr)\n# comment\n")
    report2 = difftest.run_difftest(repo2, "HEAD~1", "HEAD", [_case("fix", expect_change=True)])
    assert report2.cases[0].outcome == "unchanged-unexpected"
    assert report2.verdict == "fail"


def test_exit_code_and_stderr_differences_are_named(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _patch(
        repo,
        "import sys\nprint('value=1')\nprint('other', file=sys.stderr)\nsys.exit(3)\n",
    )
    report = difftest.run_difftest(repo, "HEAD~1", "HEAD", [_case("probe")])
    differing = report.cases[0].differing
    assert "exit code 0 -> 3" in differing
    assert "stderr differs" in differing
    assert "stdout differs" not in differing


def test_same_revision_is_an_error(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with pytest.raises(ValueError, match="same commit"):
        difftest.run_difftest(repo, "HEAD", "HEAD", [_case("probe")])


def test_worktrees_are_cleaned_up(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _patch(repo, "import sys\nprint('value=2')\nprint('noise', file=sys.stderr)\n")
    difftest.run_difftest(repo, "HEAD~1", "HEAD", [_case("probe")])
    proc = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        check=True, capture_output=True, text=True,
    )
    assert proc.stdout.count("worktree ") == 1  # only the repo itself


def test_load_config_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "difftest.json"
    path.write_text(json.dumps({
        "schema_version": "1",
        "base": "HEAD~1",
        "cases": [{"name": "probe", "command": ["python", "app.py"], "expect_change": True}],
    }), encoding="utf-8")
    base, head, cases = difftest.load_config(path)
    assert base == "HEAD~1"
    assert head == "HEAD"
    assert cases[0].expect_change is True
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        difftest.load_config(path)
