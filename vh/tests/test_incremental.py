"""CLI tests for vh incremental."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from vh import cli


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text("x = 1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    (repo / "app.py").write_text("x = 2\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "change")
    return repo


def test_incremental_missing_target(tmp_path: Path) -> None:
    assert cli.main(["incremental", str(tmp_path / "nope"), "--base", "HEAD"]) == 2


def test_incremental_json(tmp_path: Path, capsys) -> None:
    repo = _repo(tmp_path)
    assert cli.main(["incremental", str(repo), "--base", "HEAD~1", "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["files"] == [{"path": "app.py", "status": "modified"}]
    assert body["scannable"] == ["app.py"]
    assert body["base"] != body["head"]


def test_incremental_unknown_ref(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    assert cli.main(["incremental", str(repo), "--base", "no-such-ref-xyz"]) == 2
