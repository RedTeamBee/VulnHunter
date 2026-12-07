"""Tests for the persistent threat model (vulnhunter_common.threat_model)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from vulnhunter_common import incremental, threat_model


def _body(commit: str = "abc123") -> dict:
    return {
        "schema_version": "1",
        "target_commit": commit,
        "surfaces": [
            {"path": "api/auth.py", "kind": "entry-point"},
            {"path": "web", "kind": "frontend", "notes": "browser surface"},
        ],
        "assets": ["session tokens"],
        "trust_boundaries": ["browser to api"],
    }


def test_validate_accepts_well_formed_body() -> None:
    assert threat_model.validate_threat_model(_body()) == []


def test_validate_rejects_bad_bodies() -> None:
    assert threat_model.validate_threat_model([]) == ["threat model must be an object"]
    errors = threat_model.validate_threat_model(
        {"schema_version": "9", "target_commit": "", "surfaces": "nope", "assets": [1]}
    )
    assert any("schema_version" in e for e in errors)
    assert any("target_commit" in e for e in errors)
    assert any("surfaces must be a list" in e for e in errors)
    assert any("assets" in e for e in errors)


def test_validate_rejects_duplicate_and_incomplete_surfaces() -> None:
    body = _body()
    body["surfaces"] = [
        {"path": "a.py", "kind": "entry-point"},
        {"path": "a.py", "kind": "library"},
        {"path": "", "kind": ""},
    ]
    errors = threat_model.validate_threat_model(body)
    assert any("duplicate surface path: a.py" in e for e in errors)
    assert any("surfaces[2].path" in e for e in errors)
    assert any("surfaces[2].kind" in e for e in errors)


def test_write_and_load_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "threat-model.json"
    threat_model.write_threat_model(path, _body())
    assert threat_model.load_threat_model(path) == _body()
    with pytest.raises(ValueError):
        threat_model.write_threat_model(path, {"schema_version": "1"})
    with pytest.raises(ValueError):
        threat_model.load_threat_model(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        threat_model.load_threat_model(bad)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "api").mkdir()
    (repo / "api" / "auth.py").write_text("x = 1\n")
    (repo / "api" / "old.py").write_text("y = 2\n")
    (repo / "web").mkdir()
    (repo / "web" / "app.js").write_text("z = 3\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def test_skeleton_binds_head_commit(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    body = threat_model.skeleton(repo)
    assert body["schema_version"] == "1"
    assert len(body["target_commit"]) == 40
    assert body["surfaces"] == []
    assert threat_model.validate_threat_model(body) == []


def test_diff_touched_deleted_uncovered(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    body = _body(commit=base)
    body["surfaces"].append({"path": "api/old.py", "kind": "library"})
    (repo / "api" / "auth.py").write_text("x = 2\n")
    (repo / "web" / "app.js").write_text("z = 4\n")
    (repo / "api" / "old.py").unlink()
    (repo / "newmod.py").write_text("n = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")

    report = incremental.changed_files(repo, "HEAD~1")
    diff = threat_model.diff_against_scope(body, report)

    assert diff.commit_matches_base is True
    touched = {t["path"]: t["changed_files"] for t in diff.touched_surfaces}
    assert touched == {"api/auth.py": ["api/auth.py"], "web": ["web/app.js"]}
    assert diff.deleted_surfaces == ["api/old.py"]
    assert diff.uncovered_scannable == ["newmod.py"]
    assert diff.as_dict()["commit_matches_base"] is True


def test_diff_flags_commit_mismatch(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    report = incremental.changed_files(repo, "HEAD", "HEAD")
    diff = threat_model.diff_against_scope(_body(commit="deadbeef"), report)
    assert diff.commit_matches_base is False
    assert diff.touched_surfaces == []
    assert diff.uncovered_scannable == []
    # The JSON form round-trips through json.dumps without custom types.
    assert json.loads(json.dumps(diff.as_dict()))["model_commit"] == "deadbeef"
