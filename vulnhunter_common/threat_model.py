"""Persistent threat model: a versioned artifact, diffed against scope.

The second slice of the persistent / incremental layer. A scan's threat
model — the surfaces it watches, the assets those surfaces guard, and
the trust boundaries between them — should outlive any one run: it is
written once, bound to the commit it was written against, and then
carried forward. On a repeat scan the question is not "rewrite the
model" but "what in the incremental scope touches the model, and what
changed that the model does not cover at all".

This module owns the artifact's shape and that diff, by code alone:

- :func:`validate_threat_model` — structural validation of an artifact
  body (no model calls, no interpretation of the entries).
- :func:`skeleton` — an empty artifact bound to a checkout's current
  commit, the starting point an operator or a skill fills in.
- :func:`diff_against_scope` — given an artifact and an
  :class:`~vulnhunter_common.incremental.IncrementalReport`, name the
  surfaces the scope touches, the surfaces it deletes, and the
  scannable changed files no surface covers. A model whose recorded
  commit is not the scope's base is reported as such, never silently
  treated as current.

Layer: CONTRACT (pure validation and set arithmetic over files;
judgment — what a surface is, what an asset is worth — stays in the
skills).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import incremental, manifest, receipts

SCHEMA_VERSION = "1"


@dataclass
class Surface:
    """One watched surface: a file or directory, and what kind it is."""

    path: str
    kind: str
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"path": self.path, "kind": self.kind}
        if self.notes:
            body["notes"] = self.notes
        return body

    def covers(self, changed_path: str) -> bool:
        """Whether a changed file falls under this surface.

        A surface covers its exact path, and every file under it when
        the surface names a directory.
        """
        return changed_path == self.path or changed_path.startswith(self.path.rstrip("/") + "/")


@dataclass
class ThreatDiff:
    """How an incremental scope interacts with a threat model."""

    model_commit: str
    scope_base: str
    scope_head: str
    touched_surfaces: list[dict[str, Any]] = field(default_factory=list)
    deleted_surfaces: list[str] = field(default_factory=list)
    uncovered_scannable: list[str] = field(default_factory=list)

    @property
    def commit_matches_base(self) -> bool:
        return self.model_commit == self.scope_base

    def as_dict(self) -> dict[str, Any]:
        return {
            "model_commit": self.model_commit,
            "scope_base": self.scope_base,
            "scope_head": self.scope_head,
            "commit_matches_base": self.commit_matches_base,
            "touched_surfaces": self.touched_surfaces,
            "deleted_surfaces": self.deleted_surfaces,
            "uncovered_scannable": self.uncovered_scannable,
        }


def validate_threat_model(body: Any) -> list[str]:
    """Structural errors in a threat-model artifact body ([] = valid)."""
    errors: list[str] = []
    if not isinstance(body, dict):
        return ["threat model must be an object"]
    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'schema_version must be "{SCHEMA_VERSION}"')
    commit = body.get("target_commit")
    if not isinstance(commit, str) or not commit:
        errors.append("target_commit must be a non-empty string")
    surfaces = body.get("surfaces")
    if not isinstance(surfaces, list):
        errors.append("surfaces must be a list")
        surfaces = []
    seen: set[str] = set()
    for index, surface in enumerate(surfaces):
        if not isinstance(surface, dict):
            errors.append(f"surfaces[{index}] must be an object")
            continue
        path = surface.get("path")
        if not isinstance(path, str) or not path:
            errors.append(f"surfaces[{index}].path must be a non-empty string")
        elif path in seen:
            errors.append(f"duplicate surface path: {path}")
        else:
            seen.add(path)
        kind = surface.get("kind")
        if not isinstance(kind, str) or not kind:
            errors.append(f"surfaces[{index}].kind must be a non-empty string")
        notes = surface.get("notes", "")
        if not isinstance(notes, str):
            errors.append(f"surfaces[{index}].notes must be a string")
    for key in ("assets", "trust_boundaries"):
        values = body.get(key, [])
        if not isinstance(values, list) or any(not isinstance(v, str) or not v for v in values):
            errors.append(f"{key} must be a list of non-empty strings")
    return errors


def skeleton(target: Path) -> dict[str, Any]:
    """An empty threat-model artifact bound to the target's HEAD commit."""
    return {
        "schema_version": SCHEMA_VERSION,
        "target_commit": receipts.target_commit(target.resolve()),
        "surfaces": [],
        "assets": [],
        "trust_boundaries": [],
    }


def load_threat_model(path: Path) -> dict[str, Any]:
    """Read and validate a threat-model artifact; ValueError when invalid."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read threat model: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"threat model is not valid JSON: {exc}") from exc
    errors = validate_threat_model(body)
    if errors:
        raise ValueError("invalid threat model: " + "; ".join(errors))
    return body


def write_threat_model(path: Path, body: dict[str, Any]) -> Path:
    """Validate, then write a threat-model artifact atomically."""
    errors = validate_threat_model(body)
    if errors:
        raise ValueError("invalid threat model: " + "; ".join(errors))
    path.parent.mkdir(parents=True, exist_ok=True)
    return manifest.write_manifest_atomic(path, body)


def _surfaces(body: dict[str, Any]) -> list[Surface]:
    return [
        Surface(
            path=str(s.get("path") or ""),
            kind=str(s.get("kind") or ""),
            notes=str(s.get("notes") or ""),
        )
        for s in body.get("surfaces", [])
        if isinstance(s, dict)
    ]


def diff_against_scope(body: dict[str, Any], report: incremental.IncrementalReport) -> ThreatDiff:
    """Diff a threat model against an incremental scope.

    - A surface is *touched* when a scannable changed file falls under
      it; the changed files are named per surface.
    - A surface is *deleted* when its exact path is a deleted file.
    - A scannable changed file under no surface is *uncovered*: the
      scope grew somewhere the model does not watch.
    """
    surfaces = _surfaces(body)
    deleted_paths = {f.path for f in report.files if f.status == "deleted"}
    touched: list[dict[str, Any]] = []
    covered: set[str] = set()
    for surface in surfaces:
        hits = [p for p in report.scannable_paths if surface.covers(p)]
        if hits:
            entry = surface.as_dict()
            entry["changed_files"] = hits
            touched.append(entry)
            covered.update(hits)
    return ThreatDiff(
        model_commit=str(body.get("target_commit") or ""),
        scope_base=report.base,
        scope_head=report.head,
        touched_surfaces=touched,
        deleted_surfaces=[s.path for s in surfaces if s.path in deleted_paths],
        uncovered_scannable=[p for p in report.scannable_paths if p not in covered],
    )
