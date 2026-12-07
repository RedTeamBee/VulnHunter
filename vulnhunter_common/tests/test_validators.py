"""Tests for the per-class deterministic validators (vulnhunter_common.validators)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnhunter_common import validators


def _target(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _finding(path: str, line: int, vuln_class: str) -> validators.Finding:
    return validators.Finding(number=1, path=path, line=line, vuln_class=vuln_class)


def _verdict(target: Path, finding: validators.Finding) -> validators.Validation:
    report = validators.validate_findings(target, [finding])
    assert len(report.validations) == 1
    return report.validations[0]


def test_normalize_class_aliases() -> None:
    assert validators.normalize_class("CWE-89") == "sqli"
    assert validators.normalize_class("SQL Injection") == "sqli"
    assert validators.normalize_class("cross-site-scripting") == "xss"
    assert validators.normalize_class("cwe-798") == "hardcoded-secret"
    assert validators.normalize_class("path_traversal") == "path-traversal"
    assert validators.normalize_class("mystery-class") is None


def test_sqli_supported_and_refuted(tmp_path: Path) -> None:
    target = _target(tmp_path, {"app.py": (
        "cursor.execute(f\"SELECT * FROM u WHERE id = {uid}\")\n"
        "cursor.execute(\"SELECT * FROM u WHERE id = %s\", (uid,))\n"
        "x = 1\n"
    )})
    bad = _verdict(target, _finding("app.py", 1, "sqli"))
    assert bad.verdict == "supported"
    good = _verdict(target, _finding("app.py", 2, "sqli"))
    assert good.verdict == "refuted"
    none = _verdict(target, _finding("app.py", 3, "sqli"))
    assert none.verdict == "inconclusive"


def test_xss_supported_and_refuted(tmp_path: Path) -> None:
    target = _target(tmp_path, {"web.js": (
        "el.innerHTML = '<b>' + name + '</b>';\n"
        "el.innerHTML = escapeHtml(name);\n"
    )})
    assert _verdict(target, _finding("web.js", 1, "xss")).verdict == "supported"
    assert _verdict(target, _finding("web.js", 2, "xss")).verdict == "refuted"


def test_command_injection_supported_and_refuted(tmp_path: Path) -> None:
    target = _target(tmp_path, {"run.py": (
        "os.system(f\"ping {host}\")\n"
        "subprocess.run([\"ping\", host], check=True)\n"
    )})
    assert _verdict(target, _finding("run.py", 1, "command-injection")).verdict == "supported"
    assert _verdict(target, _finding("run.py", 2, "command-injection")).verdict == "refuted"


def test_path_traversal_supported_and_refuted(tmp_path: Path) -> None:
    target = _target(tmp_path, {
        "bad.py": "data = open(os.path.join(BASE, name)).read()\n",
        "good.py": (
            "safe = os.path.basename(name)\n"
            "data = open(os.path.join(BASE, safe)).read()\n"
        ),
    })
    assert _verdict(target, _finding("bad.py", 1, "path-traversal")).verdict == "supported"
    assert _verdict(target, _finding("good.py", 2, "path-traversal")).verdict == "refuted"


def test_hardcoded_secret_verdicts(tmp_path: Path) -> None:
    target = _target(tmp_path, {"cfg.py": (
        'API_KEY = "example-key-for-tests"\n'
        'TOKEN = os.environ["TOKEN"]\n'
        'API_KEY = "g9Kd2mQ7xR4vN8pL3sT6wZ1b"\n'
    )})
    assert _verdict(target, _finding("cfg.py", 1, "hardcoded-secret")).verdict == "refuted"
    assert _verdict(target, _finding("cfg.py", 2, "hardcoded-secret")).verdict == "refuted"
    assert _verdict(target, _finding("cfg.py", 3, "hardcoded-secret")).verdict == "supported"


def test_unknown_class_and_missing_file_are_inconclusive(tmp_path: Path) -> None:
    target = _target(tmp_path, {"a.py": "x = 1\n"})
    unknown = _verdict(target, _finding("a.py", 1, "buffer-overflow"))
    assert unknown.verdict == "inconclusive"
    assert "no deterministic validator" in unknown.reasons[0]
    missing = _verdict(target, _finding("nope.py", 1, "sqli"))
    assert missing.verdict == "inconclusive"
    out = _verdict(target, _finding("a.py", 99, "sqli"))
    assert out.verdict == "inconclusive"


def test_load_findings_shapes_and_errors(tmp_path: Path) -> None:
    good = tmp_path / "f.json"
    good.write_text(json.dumps([
        {"path": "a.py", "line": 3, "class": "sqli"},
        {"file": "b.py", "line": 1, "kind": "xss", "detail": "d"},
    ]), encoding="utf-8")
    findings = validators.load_findings(good)
    assert [f.number for f in findings] == [1, 2]
    assert findings[1].path == "b.py" and findings[1].detail == "d"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps([{"path": "a.py"}]), encoding="utf-8")
    with pytest.raises(ValueError):
        validators.load_findings(bad)


def test_report_counts(tmp_path: Path) -> None:
    target = _target(tmp_path, {"app.py": (
        "cursor.execute(f\"SELECT {x}\")\n"
        "y = 2\n"
    )})
    report = validators.validate_findings(target, [
        _finding("app.py", 1, "sqli"),
        _finding("app.py", 2, "sqli"),
        _finding("app.py", 1, "unknown-thing"),
    ])
    assert report.counts() == {"supported": 1, "refuted": 0, "inconclusive": 2}
    body = report.as_dict()
    assert body["schema_version"] == "1"
    assert len(body["validations"]) == 3
