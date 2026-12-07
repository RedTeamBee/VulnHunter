"""Cross-repository topology + business-logic invariants: one artifact.

A single-repository scan sees one checkout. Real systems span several:
a request enters one repository, crosses into a second over an API or a
queue, and settles in a third — and the business-logic invariants that
matter ("a refund is issued at most once per order", "only the owning
account may read a document") are statements about that whole estate,
not about any one tree. This module owns the artifact that records the
estate, so the record outlives any one run and can be checked for
staleness by code alone:

- :func:`validate_topology` — structural validation of an artifact body
  (no model calls). Cross-references are checked here: a component,
  edge endpoint, or invariant that names a repository the artifact does
  not declare is an error, so the artifact can never describe an estate
  with dangling parts.
- :func:`skeleton` — an artifact naming one repository per checkout
  handed in, each bound to that checkout's current commit; an operator
  or a skill fills in the components, edges, and invariants.
- :func:`check_topology` — given the artifact and the checkouts on
  disk, name the repositories that are missing and the ones whose
  current commit has moved past the commit the artifact recorded. A
  drifted artifact is reported as such, never silently treated as
  current.

An invariant is a principal–action–object statement: the principal who
acts, the action, the object acted on, and a free-text statement of the
rule. Which repositories an invariant spans is recorded when known.

Layer: CONTRACT (pure validation and set arithmetic over files;
judgment — what the components are, which invariants hold — stays in
the skills).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import manifest, receipts

SCHEMA_VERSION = "1"


def _split_ref(ref: str) -> tuple[str, str | None]:
    """Split an endpoint reference into (repository, component | None).

    References are ``repo`` or ``repo/component``; repository and
    component names never contain a slash.
    """
    repo, sep, component = ref.partition("/")
    return repo, (component if sep else None)


@dataclass
class RepoCheck:
    """One declared repository against the checkout found on disk."""

    name: str
    recorded_commit: str
    status: str  # "current" | "drifted" | "missing" | "not-a-repo"
    current_commit: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "recorded_commit": self.recorded_commit,
            "status": self.status,
            "current_commit": self.current_commit,
        }


@dataclass
class TopologyCheck:
    """How a topology artifact stands against the checkouts on disk."""

    repositories: list[RepoCheck] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(r.status == "current" for r in self.repositories)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "repositories": [r.as_dict() for r in self.repositories]}


def validate_topology(body: Any) -> list[str]:
    """Structural errors in a topology artifact body ([] = valid)."""
    errors: list[str] = []
    if not isinstance(body, dict):
        return ["topology must be an object"]
    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'schema_version must be "{SCHEMA_VERSION}"')

    repositories = body.get("repositories")
    if not isinstance(repositories, list):
        errors.append("repositories must be a list")
        repositories = []
    repo_names: set[str] = set()
    for index, repo in enumerate(repositories):
        if not isinstance(repo, dict):
            errors.append(f"repositories[{index}] must be an object")
            continue
        name = repo.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"repositories[{index}].name must be a non-empty string")
        elif "/" in name:
            errors.append(f"repositories[{index}].name must not contain a slash: {name}")
        elif name in repo_names:
            errors.append(f"duplicate repository name: {name}")
        else:
            repo_names.add(name)
        commit = repo.get("commit")
        if not isinstance(commit, str):
            errors.append(f"repositories[{index}].commit must be a string")

    components = body.get("components", [])
    if not isinstance(components, list):
        errors.append("components must be a list")
        components = []
    component_keys: set[tuple[str, str]] = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            errors.append(f"components[{index}] must be an object")
            continue
        repo = component.get("repo")
        if not isinstance(repo, str) or not repo:
            errors.append(f"components[{index}].repo must be a non-empty string")
        elif repo not in repo_names:
            errors.append(f"components[{index}].repo names an undeclared repository: {repo}")
        name = component.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"components[{index}].name must be a non-empty string")
        elif "/" in name:
            errors.append(f"components[{index}].name must not contain a slash: {name}")
        elif isinstance(repo, str) and (repo, name) in component_keys:
            errors.append(f"duplicate component: {repo}/{name}")
        elif isinstance(repo, str):
            component_keys.add((repo, name))
        kind = component.get("kind")
        if not isinstance(kind, str) or not kind:
            errors.append(f"components[{index}].kind must be a non-empty string")
        notes = component.get("notes", "")
        if not isinstance(notes, str):
            errors.append(f"components[{index}].notes must be a string")

    edges = body.get("edges", [])
    if not isinstance(edges, list):
        errors.append("edges must be a list")
        edges = []
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict):
            errors.append(f"edges[{index}] must be an object")
            continue
        for key in ("source", "target"):
            ref = edge.get(key)
            if not isinstance(ref, str) or not ref:
                errors.append(f"edges[{index}].{key} must be a non-empty string")
                continue
            repo, component = _split_ref(ref)
            if repo not in repo_names:
                errors.append(f"edges[{index}].{key} names an undeclared repository: {repo}")
            elif component is not None and (repo, component) not in component_keys:
                errors.append(
                    f"edges[{index}].{key} names an undeclared component: {ref}"
                )
        kind = edge.get("kind")
        if not isinstance(kind, str) or not kind:
            errors.append(f"edges[{index}].kind must be a non-empty string")
        notes = edge.get("notes", "")
        if not isinstance(notes, str):
            errors.append(f"edges[{index}].notes must be a string")

    invariants = body.get("invariants", [])
    if not isinstance(invariants, list):
        errors.append("invariants must be a list")
        invariants = []
    invariant_ids: set[str] = set()
    for index, invariant in enumerate(invariants):
        if not isinstance(invariant, dict):
            errors.append(f"invariants[{index}] must be an object")
            continue
        inv_id = invariant.get("id")
        if not isinstance(inv_id, str) or not inv_id:
            errors.append(f"invariants[{index}].id must be a non-empty string")
        elif inv_id in invariant_ids:
            errors.append(f"duplicate invariant id: {inv_id}")
        else:
            invariant_ids.add(inv_id)
        for key in ("principal", "action", "object", "statement"):
            value = invariant.get(key)
            if not isinstance(value, str) or not value:
                errors.append(f"invariants[{index}].{key} must be a non-empty string")
        spans = invariant.get("repositories", [])
        if not isinstance(spans, list) or any(
            not isinstance(v, str) or not v for v in spans
        ):
            errors.append(f"invariants[{index}].repositories must be a list of non-empty strings")
        else:
            for repo in spans:
                if repo not in repo_names:
                    errors.append(
                        f"invariants[{index}].repositories names an undeclared repository: {repo}"
                    )
    return errors


def skeleton(targets: list[Path]) -> dict[str, Any]:
    """An artifact naming one repository per checkout, bound to HEADs.

    The repository name is the checkout directory's name; two checkouts
    with the same name are an error, never a silent merge.
    """
    repositories: list[dict[str, Any]] = []
    seen: set[str] = set()
    for target in targets:
        resolved = target.resolve()
        name = resolved.name
        if name in seen:
            raise ValueError(f"duplicate repository name from checkouts: {name}")
        seen.add(name)
        repositories.append(
            {"name": name, "commit": receipts.target_commit(resolved)}
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "repositories": repositories,
        "components": [],
        "edges": [],
        "invariants": [],
    }


def load_topology(path: Path) -> dict[str, Any]:
    """Read and validate a topology artifact; ValueError when invalid."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read topology: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"topology is not valid JSON: {exc}") from exc
    errors = validate_topology(body)
    if errors:
        raise ValueError("invalid topology: " + "; ".join(errors))
    return body


def write_topology(path: Path, body: dict[str, Any]) -> Path:
    """Validate, then write a topology artifact atomically."""
    errors = validate_topology(body)
    if errors:
        raise ValueError("invalid topology: " + "; ".join(errors))
    path.parent.mkdir(parents=True, exist_ok=True)
    return manifest.write_manifest_atomic(path, body)


def check_topology(body: dict[str, Any], root: Path) -> TopologyCheck:
    """Check an artifact's repositories against checkouts under a root.

    Each repository is expected at ``<root>/<name>``. A repository whose
    directory is absent is *missing*; one whose directory is not a git
    checkout is *not-a-repo*; one whose HEAD differs from the recorded
    commit is *drifted*; anything else is *current*.
    """
    checks: list[RepoCheck] = []
    for repo in body.get("repositories", []):
        if not isinstance(repo, dict):
            continue
        name = str(repo.get("name") or "")
        recorded = str(repo.get("commit") or "")
        checkout = root / name
        if not checkout.is_dir():
            checks.append(RepoCheck(name=name, recorded_commit=recorded, status="missing"))
            continue
        current = receipts.target_commit(checkout.resolve())
        if not current:
            status = "not-a-repo"
        elif current == recorded:
            status = "current"
        else:
            status = "drifted"
        checks.append(
            RepoCheck(
                name=name,
                recorded_commit=recorded,
                status=status,
                current_commit=current,
            )
        )
    return TopologyCheck(repositories=checks)
