"""Tests for commit-scoped incremental scope (vulnhunter_common.incremental)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vulnhunter_common import gitops, incremental


def test_parse_name_status_z_plain_and_rename() -> None:
    text = "A\x00new.py\x00M\x00app.py\x00D\x00gone.py\x00R100\x00old.py\x00renamed.py\x00"
    files = incremental.parse_name_status_z(text)
    assert [(f.path, f.status, f.old_path) for f in files] == [
        ("new.py", "added", None),
        ("app.py", "modified", None),
        ("gone.py", "deleted", None),
        ("renamed.py", "renamed", "old.py"),
    ]
    assert incremental.parse_name_status_z("") == []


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
    (repo / "gone.py").write_text("y = 2\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def test_changed_files_reports_add_modify_delete(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    (repo / "app.py").write_text("x = 2\n")
    (repo / "new.py").write_text("z = 3\n")
    (repo / "gone.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")

    report = incremental.changed_files(repo, "HEAD~1")

    assert report.base == base
    assert report.head != base
    by_path = {f.path: f.status for f in report.files}
    assert by_path == {"app.py": "modified", "gone.py": "deleted", "new.py": "added"}
    # A deleted file is named in the scope but is not scannable.
    assert sorted(report.scannable_paths) == ["app.py", "new.py"]
    body = report.as_dict()
    assert body["base_ref"] == "HEAD~1"
    assert body["scannable"] == report.scannable_paths


def test_changed_files_empty_range(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    report = incremental.changed_files(repo, "HEAD", "HEAD")
    assert report.files == []
    assert report.scannable_paths == []
    assert report.base == report.head


def test_changed_files_unknown_ref_raises(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with pytest.raises(gitops.GitError):
        incremental.changed_files(repo, "no-such-ref-xyz")
