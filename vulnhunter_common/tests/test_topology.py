"""Tests for the cross-repo topology artifact (vulnhunter_common.topology)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vulnhunter_common import topology


def _body() -> dict:
    return {
        "schema_version": "1",
        "repositories": [
            {"name": "api", "commit": "aaa111"},
            {"name": "billing", "commit": "bbb222"},
        ],
        "components": [
            {"repo": "api", "name": "gateway", "kind": "http-service"},
            {"repo": "billing", "name": "ledger", "kind": "database"},
        ],
        "edges": [
            {"source": "api/gateway", "target": "billing", "kind": "calls"},
        ],
        "invariants": [
            {
                "id": "INV-1",
                "principal": "account owner",
                "action": "issue refund",
                "object": "order",
                "statement": "a refund is issued at most once per order",
                "repositories": ["api", "billing"],
            }
        ],
    }


def test_validate_accepts_well_formed_body() -> None:
    assert topology.validate_topology(_body()) == []


def test_validate_accepts_minimal_body() -> None:
    body = {"schema_version": "1", "repositories": [{"name": "solo", "commit": ""}]}
    assert topology.validate_topology(body) == []


def test_validate_rejects_bad_bodies() -> None:
    assert topology.validate_topology([]) == ["topology must be an object"]
    errors = topology.validate_topology(
        {"schema_version": "9", "repositories": "nope"}
    )
    assert any("schema_version" in e for e in errors)
    assert any("repositories must be a list" in e for e in errors)


def test_validate_rejects_duplicate_repository_and_bad_commit() -> None:
    body = _body()
    body["repositories"] = [
        {"name": "api", "commit": "aaa111"},
        {"name": "api", "commit": "ccc333"},
        {"name": "bad/name", "commit": 7},
    ]
    errors = topology.validate_topology(body)
    assert any("duplicate repository name: api" in e for e in errors)
    assert any("must not contain a slash" in e for e in errors)
    assert any("repositories[2].commit must be a string" in e for e in errors)


def test_validate_rejects_undeclared_references() -> None:
    body = _body()
    body["components"] = [{"repo": "ghost", "name": "x", "kind": "service"}]
    body["edges"] = [
        {"source": "api/gateway", "target": "billing/ledger", "kind": "calls"},
        {"source": "api/missing", "target": "nowhere", "kind": "calls"},
    ]
    body["invariants"] = [
        {
            "id": "INV-1",
            "principal": "user",
            "action": "read",
            "object": "document",
            "statement": "only the owner reads a document",
            "repositories": ["api", "ghost"],
        }
    ]
    errors = topology.validate_topology(body)
    assert any("components[0].repo names an undeclared repository: ghost" in e for e in errors)
    assert any("edges[1].source names an undeclared component: api/missing" in e for e in errors)
    assert any("edges[1].target names an undeclared repository: nowhere" in e for e in errors)
    assert any("invariants[0].repositories names an undeclared repository: ghost" in e for e in errors)


def test_validate_rejects_duplicate_component_and_invariant() -> None:
    body = _body()
    body["components"].append({"repo": "api", "name": "gateway", "kind": "worker"})
    body["invariants"].append(
        {
            "id": "INV-1",
            "principal": "user",
            "action": "write",
            "object": "order",
            "statement": "",
        }
    )
    errors = topology.validate_topology(body)
    assert any("duplicate component: api/gateway" in e for e in errors)
    assert any("duplicate invariant id: INV-1" in e for e in errors)
    assert any("invariants[1].statement" in e for e in errors)


def test_write_and_load_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "topology.json"
    topology.write_topology(path, _body())
    assert topology.load_topology(path) == _body()
    with pytest.raises(ValueError):
        topology.write_topology(path, {"schema_version": "1"})


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )


def _repo(root: Path, name: str) -> Path:
    repo = root / name
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text("x = 1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    return repo


def _head(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def test_skeleton_binds_each_checkout_head(tmp_path: Path) -> None:
    api = _repo(tmp_path, "api")
    billing = _repo(tmp_path, "billing")
    body = topology.skeleton([api, billing])
    assert topology.validate_topology(body) == []
    commits = {r["name"]: r["commit"] for r in body["repositories"]}
    assert commits == {"api": _head(api), "billing": _head(billing)}


def test_skeleton_rejects_duplicate_checkout_names(tmp_path: Path) -> None:
    first = _repo(tmp_path / "one", "api")
    second = _repo(tmp_path / "two", "api")
    with pytest.raises(ValueError):
        topology.skeleton([first, second])


def test_check_topology_current_drifted_missing(tmp_path: Path) -> None:
    api = _repo(tmp_path, "api")
    billing = _repo(tmp_path, "billing")
    body = topology.skeleton([api, billing])
    body["repositories"].append({"name": "ghost", "commit": "ddd444"})
    check = topology.check_topology(body, tmp_path)
    statuses = {r.name: r.status for r in check.repositories}
    assert statuses == {"api": "current", "billing": "current", "ghost": "missing"}
    assert not check.ok

    (billing / "app.py").write_text("x = 2\n")
    _git(billing, "add", ".")
    _git(billing, "commit", "-qm", "change")
    check = topology.check_topology(body, tmp_path)
    statuses = {r.name: r.status for r in check.repositories}
    assert statuses["billing"] == "drifted"
    assert statuses["api"] == "current"


def test_check_topology_not_a_repo(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    body = {
        "schema_version": "1",
        "repositories": [{"name": "plain", "commit": "eee555"}],
    }
    check = topology.check_topology(body, tmp_path)
    assert check.repositories[0].status == "not-a-repo"
