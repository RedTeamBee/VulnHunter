"""CLI tests for vh seed."""

from __future__ import annotations

import json
import stat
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


def test_seed_gate_flag_rejects_out_of_range_seed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "gitleaks"
    script.write_text(
        "#!/bin/sh\n"
        'out=""\n'
        'prev=""\n'
        'for a in "$@"; do if [ "$prev" = "--report-path" ]; then out="$a"; fi; prev="$a"; done\n'
        'printf \'[{"File":"app.py","StartLine":9,"RuleID":"generic-api-key"}]\' > "$out"\n'
        "exit 1\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(bin_dir))

    assert cli.main(["seed", str(target), "--gate", "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["seeds"] == []
    assert len(body["rejected"]) == 1
    assert body["rejected"][0]["tool"] == "gitleaks"
    assert "out of range" in body["rejected"][0]["reason"]
