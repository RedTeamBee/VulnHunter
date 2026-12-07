"""CLI tests for vh seed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vh import cli


def test_seed_missing_target(tmp_path: Path) -> None:
    assert cli.main(["seed", str(tmp_path / "nope")]) == 2


def test_seed_no_tools_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    empty_bin = tmp_path / "bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))

    assert cli.main(["seed", str(target), "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["tool_runs"] == []
    assert body["seeds"] == []
    assert {s["tool"] for s in body["skipped"]} == {
        "gitleaks",
        "osv-scanner",
        "semgrep",
        "trivy",
    }
