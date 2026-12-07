"""Unit tests for vulnhunter_common.receipts and env.role_model."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from vulnhunter_common import env, receipts


def test_role_model_fallback_chain() -> None:
    assert env.role_model("HUNT", {}) == ""
    assert env.role_model("HUNT", {"VULNHUNT_MODEL": "base"}) == "base"
    assert (
        env.role_model("VERIFY", {"VULNHUNT_MODEL": "base", "VULNHUNT_MODEL_VERIFY": "v"})
        == "v"
    )
    assert env.role_model("sweep", {"VULNHUNT_MODEL_SWEEP": "s"}) == "s"


def test_referenced_files_strips_line_suffix() -> None:
    assert receipts.referenced_files({"location": "src/app.py:42"}) == ["src/app.py"]
    assert receipts.referenced_files({"location": "src/app.py:42:7"}) == ["src/app.py"]
    assert receipts.referenced_files({"location": "src/app.py"}) == ["src/app.py"]
    assert receipts.referenced_files({"location": ""}) == []
    assert receipts.referenced_files({}) == []


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("x = 1\n")
    for args in (
        ["init", "-q"],
        ["config", "user.email", "t@example.com"],
        ["config", "user.name", "t"],
        ["add", "-A"],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return repo


def test_receipt_roundtrip_and_diff(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    finding = {"id": "VULN-001", "location": "src/a.py:1"}
    receipt = receipts.compute_receipt(repo, finding)
    assert receipt["target_commit"]
    assert receipt["files"][0]["sha256"] == hashlib.sha256(b"x = 1\n").hexdigest()
    finding["receipt"] = receipt
    status, changes = receipts.diff_receipt(repo, finding)
    assert status == "current" and changes == []
    (repo / "src" / "a.py").write_text("x = 2\n")
    status, changes = receipts.diff_receipt(repo, finding)
    assert status == "stale"
    assert any("src/a.py" in c for c in changes)


def test_diff_without_receipt(tmp_path: Path) -> None:
    status, _changes = receipts.diff_receipt(tmp_path, {"id": "VULN-009"})
    assert status == "no-receipt"
