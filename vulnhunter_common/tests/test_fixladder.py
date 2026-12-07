"""Tests for the fix validation ladder (vulnhunter_common.fixladder)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from vulnhunter_common import fixladder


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
    (repo / "app.py").write_text("x = 1\n")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "key.txt").write_text("base\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def _fix(repo: Path, *, app: str = "x = 2\n", extra: str | None = None) -> None:
    (repo / "app.py").write_text(app)
    if extra is not None:
        (repo / "secrets" / "key.txt").write_text(extra)
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "fix")


def _config(**overrides) -> dict:
    body = {"schema_version": "1", "base": "HEAD~1"}
    body.update(overrides)
    return body


def _ok_runner(argv: list[str], cwd: Path) -> tuple[int | None, str]:
    return 0, "ok"


def test_validate_config_accepts_and_rejects() -> None:
    assert fixladder.validate_config(_config()) == []
    assert fixladder.validate_config([]) == ["ladder config must be an object"]
    errors = fixladder.validate_config(
        {"schema_version": "9", "base": "", "commands": {"nope": ["x"], "test": []}}
    )
    assert any("schema_version" in e for e in errors)
    assert any("base must be" in e for e in errors)
    assert any("unknown command level: nope" in e for e in errors)
    assert any("commands.test must be" in e for e in errors)
    errors = fixladder.validate_config(_config(forbidden_added_patterns=["(["]))
    assert any("not a valid regex" in e for e in errors)


def test_ladder_passes_clean_fix(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    config = _config(
        forbidden_paths=["secrets/*"],
        forbidden_added_patterns=[r"eval\("],
        commands={"syntax": ["check", "syntax"], "test": ["check", "test"]},
    )
    votes = [
        {"reviewer": "a", "gate": "defeat-the-fix", "vote": "pass"},
        {"reviewer": "b", "gate": "defeat-the-fix", "vote": "pass"},
        {"reviewer": "c", "gate": "defeat-the-fix", "vote": "fail"},
    ]
    report = fixladder.run_ladder(repo, config, votes, runner=_ok_runner)
    assert report.verdict == "pass"
    statuses = {l.level: l.status for l in report.levels}
    assert statuses == {
        "policy": "pass", "syntax": "pass", "build": "skipped",
        "rescan": "skipped", "test": "pass", "panel": "pass",
        "regression": "skipped",
    }
    assert report.feedback == []
    assert [l.level for l in report.levels] == fixladder.LEVELS


def test_policy_gate_rejects_forbidden_path_and_construct(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo, app="x = eval('1')\n", extra="rotated\n")
    config = _config(
        forbidden_paths=["secrets/*"],
        forbidden_added_patterns=[r"eval\("],
    )
    report = fixladder.run_ladder(repo, config, runner=_ok_runner)
    policy = report.levels[0]
    assert policy.status == "fail"
    assert any("forbidden path changed: secrets/key.txt" in r for r in policy.reasons)
    assert any("forbidden construct added in app.py" in r for r in policy.reasons)
    assert report.verdict == "fail"
    assert report.feedback[0]["level"] == "policy"


def test_policy_skipped_when_nothing_forbidden(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    report = fixladder.run_ladder(repo, _config(), runner=_ok_runner)
    assert report.levels[0].status == "skipped"
    assert report.verdict == "pass"


def test_command_failure_is_structured_feedback(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)

    def failing(argv: list[str], cwd: Path) -> tuple[int | None, str]:
        return 3, "boom output"

    config = _config(commands={"build": ["make"], "test": ["pytest"]})
    report = fixladder.run_ladder(repo, config, runner=failing)
    assert report.verdict == "fail"
    failed = {f["level"] for f in report.feedback}
    assert failed == {"build", "test"}
    build = next(l for l in report.levels if l.level == "build")
    assert build.exit_code == 3
    assert build.output_tail == "boom output"
    # Later levels still ran after the failure.
    assert next(l for l in report.levels if l.level == "test").status == "fail"


def test_unrunnable_command_fails_with_reason(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    config = _config(commands={"syntax": ["no-such-binary-vh-test"]})
    report = fixladder.run_ladder(repo, config)
    syntax = next(l for l in report.levels if l.level == "syntax")
    assert syntax.status == "fail"
    assert syntax.exit_code is None


def test_panel_scoring_is_host_computed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    votes = [
        {"reviewer": "a", "gate": "g1", "vote": "pass"},
        {"reviewer": "b", "gate": "g1", "vote": "fail"},
        {"reviewer": "c", "gate": "g1", "vote": "fail"},
        {"reviewer": "a", "gate": "g2", "vote": "pass"},
        {"reviewer": "b", "gate": "g2", "vote": "pass"},
    ]
    report = fixladder.run_ladder(repo, _config(), votes, runner=_ok_runner)
    panel = next(l for l in report.levels if l.level == "panel")
    assert panel.status == "fail"
    assert any("gate g1: 1 of 3 votes pass" in r for r in panel.reasons)
    assert not any("gate g2" in r for r in panel.reasons)


def test_panel_rejects_malformed_and_excess_votes(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    votes = [
        {"reviewer": "a", "gate": "g", "vote": "maybe"},
        {"reviewer": "a", "gate": "h", "vote": "pass"},
        {"reviewer": "b", "gate": "h", "vote": "pass"},
        {"reviewer": "c", "gate": "h", "vote": "pass"},
        {"reviewer": "d", "gate": "h", "vote": "pass"},
    ]
    report = fixladder.run_ladder(repo, _config(), votes, runner=_ok_runner)
    panel = next(l for l in report.levels if l.level == "panel")
    assert panel.status == "fail"
    assert any("vote #1 is malformed" in r for r in panel.reasons)
    assert any("gate h: 4 votes" in r for r in panel.reasons)


def test_panel_skipped_without_votes(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    report = fixladder.run_ladder(repo, _config(), runner=_ok_runner)
    panel = next(l for l in report.levels if l.level == "panel")
    assert panel.status == "skipped"


def test_load_config_and_panel_roundtrip(tmp_path: Path) -> None:
    config_path = tmp_path / "ladder.json"
    config_path.write_text(json.dumps(_config()), encoding="utf-8")
    assert fixladder.load_config(config_path)["base"] == "HEAD~1"
    config_path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError):
        fixladder.load_config(config_path)
    panel_path = tmp_path / "votes.json"
    panel_path.write_text(json.dumps([{"gate": "g", "vote": "pass"}]), encoding="utf-8")
    assert fixladder.load_panel(panel_path)[0]["gate"] == "g"
    panel_path.write_text(json.dumps({"gate": "g"}), encoding="utf-8")
    with pytest.raises(ValueError):
        fixladder.load_panel(panel_path)


def test_real_command_level_runs_in_target(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _fix(repo)
    config = _config(
        commands={"syntax": [sys.executable, "-m", "py_compile", "app.py"]}
    )
    report = fixladder.run_ladder(repo, config)
    syntax = next(l for l in report.levels if l.level == "syntax")
    assert syntax.status == "pass"
    assert syntax.exit_code == 0
