"""Tests for the sandbox profile (vulnhunter_common.sandbox)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnhunter_common import sandbox


def test_default_profile_denies_egress() -> None:
    profile = sandbox.default_profile()
    plan = sandbox.execution_plan(profile, ["python", "poc.py"])
    assert profile.egress == "deny"
    assert plan.network_mode == "none"
    assert plan.egress_enforcement == "network-none"
    assert plan.argv[:4] == ["docker", "run", "--rm", "--network"]
    assert plan.argv[-3:] == [profile.image, "python", "poc.py"]
    assert "--read-only" in plan.argv


def test_allowlist_requires_record_interception_and_enforces_by_proxy() -> None:
    profile = sandbox.validate_profile({
        "egress": "allowlist",
        "allowlist": ["api.example.com:443", "*.cdn.example.com"],
        "interception": "record",
    })
    plan = sandbox.execution_plan(profile, ["./poc"])
    assert plan.egress_enforcement == "interception-proxy"
    assert plan.network_mode == "none"  # no direct network; proxy is the only way out
    with pytest.raises(ValueError, match="interception"):
        sandbox.validate_profile({"egress": "allowlist", "allowlist": ["a.example.com"]})


def test_allowlist_shape_rules() -> None:
    with pytest.raises(ValueError, match="at least one"):
        sandbox.validate_profile({"egress": "allowlist", "interception": "record"})
    with pytest.raises(ValueError, match="only meaningful"):
        sandbox.validate_profile({"allowlist": ["a.example.com"]})
    with pytest.raises(ValueError, match="host or host:port"):
        sandbox.validate_profile({
            "egress": "allowlist", "interception": "record",
            "allowlist": ["https://a.example.com/path"],
        })
    with pytest.raises(ValueError, match="port"):
        sandbox.validate_profile({
            "egress": "allowlist", "interception": "record",
            "allowlist": ["a.example.com:99999"],
        })


def test_open_egress_must_be_acknowledged() -> None:
    with pytest.raises(ValueError, match="acknowledge_open"):
        sandbox.validate_profile({"egress": "open"})
    profile = sandbox.validate_profile({"egress": "open", "acknowledge_open": True})
    plan = sandbox.execution_plan(profile, ["./poc"])
    assert plan.network_mode == "bridge"
    assert plan.egress_enforcement == "bridge-acknowledged"
    assert "--network" not in plan.argv


def test_deny_rejects_interception_and_bad_modes() -> None:
    with pytest.raises(ValueError, match="interception off"):
        sandbox.validate_profile({"interception": "record"})
    with pytest.raises(ValueError, match="egress"):
        sandbox.validate_profile({"egress": "sometimes"})
    with pytest.raises(ValueError, match="schema_version"):
        sandbox.validate_profile({"schema_version": "2"})


def test_image_digest_shape() -> None:
    good = "vh-base@sha256:" + "a" * 64
    assert sandbox.validate_profile({"image": good}).image == good
    with pytest.raises(ValueError, match="digest"):
        sandbox.validate_profile({"image": "vh-base@sha256:abc"})


def test_load_profile_round_trip(tmp_path: Path) -> None:
    body = sandbox.default_profile().as_dict()
    body["name"] = "poc-default"
    file = tmp_path / "profile.json"
    file.write_text(json.dumps(body), encoding="utf-8")
    loaded = sandbox.load_profile(file)
    assert loaded.name == "poc-default"
    assert loaded.egress == "deny"
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        sandbox.load_profile(bad)
