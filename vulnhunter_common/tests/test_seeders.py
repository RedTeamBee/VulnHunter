"""Tests for the deterministic seeder runner (vulnhunter_common.seeders)."""

from __future__ import annotations

import hashlib
import json
import stat
import sys
from pathlib import Path

import pytest

from vulnhunter_common import seeders


def test_parse_gitleaks_empty_and_rows() -> None:
    assert seeders.parse_gitleaks(b"") == []
    assert seeders.parse_gitleaks(b"  \n") == []
    rows = [
        {
            "File": "src/config.py",
            "StartLine": 12,
            "RuleID": "generic-api-key",
        }
    ]
    seeds = seeders.parse_gitleaks(json.dumps(rows).encode())
    assert len(seeds) == 1
    assert seeds[0].kind == "secret"
    assert seeds[0].path == "src/config.py"
    assert seeds[0].line == 12
    assert seeds[0].detail == "generic-api-key"


def test_parse_gitleaks_malformed_raises() -> None:
    with pytest.raises(ValueError):
        seeders.parse_gitleaks(b"{not json")


def test_parse_osv_scanner_rows() -> None:
    assert seeders.parse_osv_scanner(b"") == []
    body = {
        "results": [
            {
                "source": {"path": "requirements.txt", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.19.0"},
                        "vulnerabilities": [{"id": "GHSA-xxxx"}],
                    },
                    {
                        "package": {"name": "clean", "version": "1.0"},
                        "vulnerabilities": [],
                    },
                ],
            }
        ]
    }
    seeds = seeders.parse_osv_scanner(json.dumps(body).encode())
    assert len(seeds) == 1
    assert seeds[0].kind == "dependency"
    assert seeds[0].path == "requirements.txt"
    assert seeds[0].detail == "requests@2.19.0 GHSA-xxxx"


def test_parse_semgrep_rows_and_errors() -> None:
    assert seeders.parse_semgrep(b"") == []
    body = {
        "results": [
            {
                "check_id": "python.lang.security.audit.exec-used",
                "path": "src/run.py",
                "start": {"line": 42, "col": 5},
                "extra": {"severity": "ERROR", "message": "exec used"},
            },
            {
                "check_id": "generic.secrets.gitleaks",
                "path": "src/cfg.py",
                "start": {"line": 7},
                "extra": {},
            },
        ],
        "errors": [{"code": 7, "message": "scan error, not a result"}],
    }
    seeds = seeders.parse_semgrep(json.dumps(body).encode())
    assert len(seeds) == 2
    assert seeds[0].kind == "sast"
    assert seeds[0].path == "src/run.py"
    assert seeds[0].line == 42
    assert seeds[0].detail == "python.lang.security.audit.exec-used ERROR"
    assert seeds[1].detail == "generic.secrets.gitleaks"
    with pytest.raises(ValueError):
        seeders.parse_semgrep(b"{not json")


def test_parse_trivy_rows() -> None:
    assert seeders.parse_trivy(b"") == []
    assert seeders.parse_trivy(b"{}") == []
    body = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2018-20060",
                        "PkgName": "urllib3",
                        "InstalledVersion": "1.22",
                    }
                ],
            },
            {
                "Target": "main.tf",
                "Class": "config",
                "Misconfigurations": [
                    {
                        "ID": "AVD-AWS-0089",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "CauseMetadata": {"StartLine": 14},
                    },
                    {
                        "ID": "AVD-AWS-0001",
                        "Severity": "LOW",
                        "Status": "SUCCESS",
                        "CauseMetadata": {"StartLine": 3},
                    },
                ],
            },
            {"Target": "clean.py", "Class": "source"},
        ]
    }
    seeds = seeders.parse_trivy(json.dumps(body).encode())
    assert len(seeds) == 2
    assert seeds[0].kind == "dependency"
    assert seeds[0].path == "requirements.txt"
    assert seeds[0].line is None
    assert seeds[0].detail == "urllib3@1.22 CVE-2018-20060"
    assert seeds[1].kind == "misconfig"
    assert seeds[1].path == "main.tf"
    assert seeds[1].line == 14
    assert seeds[1].detail == "AVD-AWS-0089 HIGH"
    with pytest.raises(ValueError):
        seeders.parse_trivy(b"{not json")


def _fake_trivy(bin_dir: Path) -> None:
    """Install a stand-in trivy that writes one result and exits 0."""
    script = bin_dir / "trivy"
    script.write_text(
        "#!/bin/sh\n"
        'out=""\n'
        'prev=""\n'
        'for a in "$@"; do if [ "$prev" = "--output" ]; then out="$a"; fi; prev="$a"; done\n'
        'printf \'{"Results":[{"Target":"main.tf","Misconfigurations":[{"ID":"AVD-1","Severity":"MEDIUM","Status":"FAIL","CauseMetadata":{"StartLine":5}}]}]}\' > "$out"\n'
        "exit 0\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_seed_target_trivy_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.tf").write_text('resource "x" "y" {}\n')
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _fake_trivy(bin_dir)
    monkeypatch.setenv("PATH", str(bin_dir))

    report = seeders.seed_target(target, tmp_path / "seeds", tools=("trivy",))

    assert report.skipped == []
    assert len(report.tool_runs) == 1
    run = report.tool_runs[0]
    assert run["tool"] == "trivy"
    assert run["version"] == seeders.TOOL_PINS["trivy"]
    assert run["exit_code"] == 0
    assert run["argv"][0] == "trivy"
    assert "--scanners" in run["argv"]
    assert run["artifacts"][0]["sha256"] is not None
    assert len(report.seeds) == 1
    assert report.seeds[0].kind == "misconfig"
    assert report.seeds[0].line == 5


def _fake_semgrep(bin_dir: Path) -> None:
    """Install a stand-in semgrep that writes one result and exits 0."""
    script = bin_dir / "semgrep"
    script.write_text(
        "#!/bin/sh\n"
        'out=""\n'
        'prev=""\n'
        'for a in "$@"; do if [ "$prev" = "--output" ]; then out="$a"; fi; prev="$a"; done\n'
        'printf \'{"results":[{"check_id":"r1","path":"app.py","start":{"line":9},"extra":{"severity":"WARNING"}}],"errors":[]}\' > "$out"\n'
        "exit 0\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_seed_target_semgrep_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _fake_semgrep(bin_dir)
    monkeypatch.setenv("PATH", str(bin_dir))

    report = seeders.seed_target(target, tmp_path / "seeds", tools=("semgrep",))

    assert report.skipped == []
    assert len(report.tool_runs) == 1
    run = report.tool_runs[0]
    assert run["tool"] == "semgrep"
    assert run["version"] == seeders.TOOL_PINS["semgrep"]
    assert run["exit_code"] == 0
    assert run["argv"][0] == "semgrep"
    assert "--metrics=off" in run["argv"]
    assert run["artifacts"][0]["sha256"] is not None
    assert len(report.seeds) == 1
    assert report.seeds[0].kind == "sast"
    assert report.seeds[0].line == 9


def _seed(tool: str, kind: str, path: str, line: int | None, detail: str) -> seeders.Seed:
    return seeders.Seed(tool=tool, kind=kind, path=path, line=line, detail=detail)


def test_gate_seeds_dedupes_and_rejects_bad_coordinates(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "tests").mkdir(parents=True)
    (target / "app.py").write_text("a = 1\nb = 2\nc = 3\n")
    (target / "requirements.txt").write_text("urllib3==1.22\n")
    (target / "tests" / "test_app.py").write_text("x = 1\n")
    seeds = [
        _seed("osv-scanner", "dependency", "requirements.txt", None, "urllib3@1.22 CVE-1"),
        _seed("trivy", "dependency", "requirements.txt", None, "urllib3@1.22 CVE-1"),
        _seed("semgrep", "sast", "app.py", 2, "rule-1 WARNING"),
        _seed("semgrep", "sast", "app.py", 99, "rule-2 ERROR"),
        _seed("semgrep", "sast", "missing.py", 1, "rule-3 ERROR"),
        _seed("semgrep", "sast", "tests/test_app.py", 1, "rule-4 WARNING"),
        _seed("gitleaks", "secret", "tests/test_app.py", 1, "generic-api-key"),
    ]

    report = seeders.gate_seeds(seeds, target)

    assert [(s.tool, s.detail) for s in report.kept] == [
        ("osv-scanner", "urllib3@1.22 CVE-1"),
        ("semgrep", "rule-1 WARNING"),
        ("gitleaks", "generic-api-key"),
    ]
    assert len(report.duplicates) == 1
    assert report.duplicates[0]["tool"] == "trivy"
    assert report.duplicates[0]["duplicate_of"] == "osv-scanner"
    assert len(report.rejected) == 3
    reasons = {r["detail"]: r["reason"] for r in report.rejected}
    assert "out of range" in reasons["rule-2 ERROR"]
    assert "not in the target inventory" in reasons["rule-3 ERROR"]
    assert "test/mock/example path excluded" in reasons["rule-4 WARNING"]


def test_gate_seeds_is_deterministic(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    seeds = [_seed("semgrep", "sast", "app.py", 1, "rule-1 WARNING")]
    first = seeders.gate_seeds(seeds, target)
    second = seeders.gate_seeds(list(seeds), target)
    assert [s.as_dict() for s in first.kept] == [s.as_dict() for s in second.kept]
    assert first.rejected == second.rejected == []
    assert first.duplicates == second.duplicates == []


def test_seed_target_gate_is_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _fake_semgrep(bin_dir)
    monkeypatch.setenv("PATH", str(bin_dir))

    ungated = seeders.seed_target(target, tmp_path / "seeds1", tools=("semgrep",))
    assert len(ungated.seeds) == 1
    assert ungated.rejected == []

    gated = seeders.seed_target(target, tmp_path / "seeds2", tools=("semgrep",), gate=True)
    assert gated.seeds == []
    assert len(gated.rejected) == 1
    assert "out of range" in gated.rejected[0]["reason"]
    body = gated.as_dict()
    assert body["rejected"][0]["tool"] == "semgrep"
    assert body["duplicates"] == []


def test_run_tool_records_exit_code_and_artifact_hash(tmp_path: Path) -> None:
    artifact = tmp_path / "out.json"
    artifact.write_text("{}")
    record = seeders.run_tool(
        "gitleaks",
        [sys.executable, "-c", "raise SystemExit(3)"],
        artifact_paths=[artifact],
        root=tmp_path,
    )
    assert record["tool"] == "gitleaks"
    assert record["version"] == seeders.TOOL_PINS["gitleaks"]
    assert record["exit_code"] == 3
    assert record["artifacts"] == [
        {"path": "out.json", "sha256": hashlib.sha256(b"{}").hexdigest()}
    ]


def test_run_tool_missing_binary_records_null_exit_code(tmp_path: Path) -> None:
    record = seeders.run_tool(
        "gitleaks",
        ["vh-no-such-binary-xyz", "detect"],
        artifact_paths=[],
        root=tmp_path,
    )
    assert record["exit_code"] is None


def test_run_tool_timeout_records_null_exit_code(tmp_path: Path) -> None:
    record = seeders.run_tool(
        "osv-scanner",
        [sys.executable, "-c", "import time; time.sleep(30)"],
        artifact_paths=[],
        root=tmp_path,
        timeout=1,
    )
    assert record["exit_code"] is None


def _fake_gitleaks(bin_dir: Path) -> None:
    """Install a stand-in gitleaks that writes one finding and exits 1."""
    script = bin_dir / "gitleaks"
    script.write_text(
        "#!/bin/sh\n"
        'out=""\n'
        'prev=""\n'
        'for a in "$@"; do if [ "$prev" = "--report-path" ]; then out="$a"; fi; prev="$a"; done\n'
        'printf \'[{"File":"app.py","StartLine":3,"RuleID":"aws-access-key"}]\' > "$out"\n'
        "exit 1\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_seed_target_skips_missing_and_records_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _fake_gitleaks(bin_dir)
    monkeypatch.setenv("PATH", str(bin_dir))
    out_dir = tmp_path / "seeds"

    report = seeders.seed_target(target, out_dir)

    # osv-scanner, semgrep and trivy are absent from the fake PATH:
    # skipped, never faked.
    assert report.skipped == [
        {"tool": "osv-scanner", "reason": "not installed"},
        {"tool": "semgrep", "reason": "not installed"},
        {"tool": "trivy", "reason": "not installed"},
    ]
    # gitleaks ran: exactly one tool_run, exit 1 (findings), hashed artifact.
    assert len(report.tool_runs) == 1
    run = report.tool_runs[0]
    assert run["tool"] == "gitleaks"
    assert run["exit_code"] == 1
    assert run["artifacts"][0]["sha256"] is not None
    # Its report parsed into one secret seed.
    assert len(report.seeds) == 1
    assert report.seeds[0].detail == "aws-access-key"
    assert report.seeds[0].line == 3
    # The whole report serializes in the documented shape.
    body = report.as_dict()
    assert body["tool_runs"][0]["tool"] == "gitleaks"
    assert body["seeds"][0]["kind"] == "secret"
