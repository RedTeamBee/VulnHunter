"""Tests for the bug-bounty pack (vulnhunter_common.bounty)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnhunter_common import bounty

SCOPE = {
    "program": "example-program",
    "include": ["*.example.com", "example.com", "10.0.0.0/24"],
    "exclude": ["admin.example.com", "10.0.0.9"],
    "rate_caps": {"nuclei": 25, "ffuf": 10},
}


def _scope() -> bounty.Scope:
    return bounty.validate_scope(SCOPE)


def test_scope_validation_rules() -> None:
    scope = _scope()
    assert scope.program == "example-program"
    assert scope.rate_caps == {"nuclei": 25, "ffuf": 10}
    with pytest.raises(ValueError, match="program"):
        bounty.validate_scope({"include": ["a.example.com"]})
    with pytest.raises(ValueError, match="at least one include"):
        bounty.validate_scope({"program": "p"})
    with pytest.raises(ValueError, match="CIDR"):
        bounty.validate_scope({"program": "p", "include": ["10.0.0.0/33"]})
    with pytest.raises(ValueError, match="positive integer"):
        bounty.validate_scope({"program": "p", "include": ["a.example.com"], "rate_caps": {"nuclei": 0}})
    with pytest.raises(ValueError, match="schema_version"):
        bounty.validate_scope({"program": "p", "include": ["a.example.com"], "schema_version": "2"})


def test_check_target_wildcard_exact_and_cidr() -> None:
    scope = _scope()
    assert bounty.check_target(scope, "https://api.example.com/login").in_scope
    assert bounty.check_target(scope, "example.com").in_scope
    assert not bounty.check_target(scope, "https://example.com.evil.test/").in_scope
    assert bounty.check_target(scope, "10.0.0.5").in_scope
    assert not bounty.check_target(scope, "10.0.1.5").in_scope
    # A wildcard does not cover the apex itself.
    only_wild = bounty.validate_scope({"program": "p", "include": ["*.example.com"]})
    assert not bounty.check_target(only_wild, "example.com").in_scope


def test_exclusions_always_win() -> None:
    scope = _scope()
    verdict = bounty.check_target(scope, "https://admin.example.com/")
    assert not verdict.in_scope
    assert verdict.matched_exclude == "admin.example.com"
    verdict = bounty.check_target(scope, "10.0.0.9")
    assert not verdict.in_scope  # exact-host exclusion beats the CIDR include


def test_recon_plan_filters_and_wires_rate_caps() -> None:
    scope = _scope()
    plan = bounty.recon_plan(scope, ["api.example.com", "other.test", "admin.example.com"])
    states = {t["target"]: t["in_scope"] for t in plan["targets"]}
    assert states == {"api.example.com": True, "other.test": False, "admin.example.com": False}
    by_tool = {i["tool"]: i["argv"] for i in plan["invocations"]}
    assert by_tool["nuclei"][:3] == ["nuclei", "-rl", "25"]
    assert by_tool["ffuf"][:3] == ["ffuf", "-rate", "10"]
    assert all(argv[-1] == "api.example.com" for argv in by_tool.values())
    empty = bounty.recon_plan(scope, ["other.test"])
    assert empty["invocations"] == []


def test_rate_args_unknown_tool_with_cap_is_an_error() -> None:
    scope = bounty.validate_scope({"program": "p", "include": ["a.example.com"], "rate_caps": {"mystery": 5}})
    with pytest.raises(ValueError, match="no rate flag"):
        bounty.rate_args(scope, "mystery")
    assert bounty.rate_args(scope, "nuclei") == []  # no cap recorded, no fragment


def test_fingerprint_is_stable_across_spelling() -> None:
    a = {"target": "https://API.example.com/Login", "class": "SQL Injection", "parameter": "ID"}
    b = {"url": "https://api.example.com/Login", "vuln_class": "sql-injection", "parameter": "id"}
    assert bounty.fingerprint(a) == bounty.fingerprint(b)
    c = dict(b, parameter="q")
    assert bounty.fingerprint(c) != bounty.fingerprint(b)
    with pytest.raises(ValueError, match="target"):
        bounty.fingerprint({"class": "xss"})


def test_submission_dedup_duplicate_near_and_new() -> None:
    submitted = [
        {"target": "https://api.example.com/login", "class": "sqli", "parameter": "id", "title": "SQL injection in login"},
        {"target": "https://api.example.com/search", "class": "xss", "title": "Reflected XSS in search parameter"},
    ]
    findings = [
        {"target": "https://api.example.com/login", "class": "SQL Injection", "parameter": "id"},  # duplicate
        {"target": "https://api.example.com/profile", "class": "xss", "title": "Stored cross site scripting"},  # near: same host+class
        {"target": "https://api.example.com/upload", "class": "rce", "title": "Remote code execution via upload"},  # new
    ]
    results = bounty.check_submissions(findings, submitted)
    assert [r["status"] for r in results] == ["duplicate", "near_duplicate", "new"]


def test_evidence_bundle_hashes_and_requires_files(tmp_path: Path) -> None:
    har = tmp_path / "flow.har"
    har.write_bytes(b'{"log":{}}')
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"\x89PNG")
    bundle = bounty.build_evidence_bundle("finding-1", {"har": str(har), "screenshot": str(shot)})
    by_kind = {a["kind"]: a for a in bundle["artifacts"]}
    assert by_kind["har"]["sha256"] == hashlib.sha256(b'{"log":{}}').hexdigest()
    assert by_kind["screenshot"]["size"] == 4
    with pytest.raises(ValueError, match="not found"):
        bounty.build_evidence_bundle("f", {"poc": str(tmp_path / "missing.py")})
    with pytest.raises(ValueError, match="unknown evidence kind"):
        bounty.build_evidence_bundle("f", {"video": str(har)})


def test_load_scope_round_trip(tmp_path: Path) -> None:
    file = tmp_path / "scope.json"
    file.write_text(json.dumps(_scope().as_dict()), encoding="utf-8")
    loaded = bounty.load_scope(file)
    assert loaded.include == _scope().include
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        bounty.load_scope(bad)
