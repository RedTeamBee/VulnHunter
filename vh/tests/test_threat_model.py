"""CLI tests for vh threat-model / threat-diff."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from vh import cli


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text("x = 1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def test_threat_model_missing_target(tmp_path: Path) -> None:
    assert cli.main(["threat-model", str(tmp_path / "nope")]) == 2


def test_threat_model_writes_skeleton(tmp_path: Path, capsys) -> None:
    repo = _repo(tmp_path)
    out = tmp_path / "model.json"
    assert cli.main(["threat-model", str(repo), "--out", str(out)]) == 0
    body = json.loads(out.read_text(encoding="utf-8"))
    assert body["schema_version"] == "1"
    assert len(body["target_commit"]) == 40
    assert capsys.readouterr().out.strip() == str(out)


def test_threat_diff_json(tmp_path: Path, capsys) -> None:
    repo = _repo(tmp_path)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    model = tmp_path / "model.json"
    model.write_text(
        json.dumps(
            {
                "schema_version": "1",
                "target_commit": base,
                "surfaces": [{"path": "app.py", "kind": "entry-point"}],
                "assets": [],
                "trust_boundaries": [],
            }
        ),
        encoding="utf-8",
    )
    (repo / "app.py").write_text("x = 2\n")
    (repo / "other.py").write_text("y = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")

    assert cli.main(["threat-diff", str(model), str(repo), "--base", "HEAD~1", "--json"]) == 0
    diff = json.loads(capsys.readouterr().out)
    assert diff["commit_matches_base"] is True
    assert diff["touched_surfaces"][0]["changed_files"] == ["app.py"]
    assert diff["uncovered_scannable"] == ["other.py"]


def test_threat_diff_invalid_model(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    model = tmp_path / "model.json"
    model.write_text("{}", encoding="utf-8")
    assert cli.main(["threat-diff", str(model), str(repo), "--base", "HEAD"]) == 2
