"""Reproducibility receipts for scan-manifest findings.

A receipt binds a finding to the exact code it was found in: the target
repository's commit at scan time, the VulnHunter version that produced
the scan, and the SHA-256 of every source file the finding references
(its structured ``location``). Receipts are computed deterministically —
no model calls — so a later diff is a pure staleness test:

- :func:`compute_receipt` — build the receipt for one finding against a
  target checkout.
- :func:`attach_receipts` — (re)compute receipts for every finding in a
  manifest body, in place.
- :func:`re_review` — diff each finding's stored receipt against the
  current target checkout and report which findings need revalidation
  (target moved, a referenced file changed, appeared, or vanished).

Layer: CONTRACT. This module computes hashes and diffs; it does not
interpret findings. Revalidation itself stays with the skills/runtime.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from . import gitops

REPO_ROOT = Path(__file__).resolve().parents[1]

_LINE_SUFFIX = re.compile(r":\d+(:\d+)?$")


def sha256_file(path: Path) -> str | None:
    """SHA-256 of a file's bytes, or None when the file is absent."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def target_commit(target_root: Path) -> str:
    """HEAD commit of the target checkout; '' when it is not a git repo."""
    try:
        return gitops.rev_parse(str(target_root), "HEAD")
    except gitops.GitError:
        return ""


def harness_version() -> str:
    """The VulnHunter source commit this code runs from ('unknown' if not a checkout)."""
    try:
        return gitops.rev_parse(str(REPO_ROOT), "HEAD")
    except gitops.GitError:
        return "unknown"


def referenced_files(finding: dict[str, Any]) -> list[str]:
    """Source files a finding references, from its structured fields.

    Today that is the primary ``location`` (``path:line`` with the line
    suffix stripped). The list is the receipt's binding set: when the
    finding record grows more structured file references, they join the
    receipt by extending this function only.
    """
    location = str(finding.get("location") or "").strip()
    if not location:
        return []
    path = _LINE_SUFFIX.sub("", location)
    if not path or " " in path:
        return []
    return [path]


def compute_receipt(
    target_root: Path, finding: dict[str, Any], harness_ver: str | None = None
) -> dict[str, Any]:
    """Build the receipt for one finding against the target checkout."""
    files = [
        {"path": rel, "sha256": sha256_file(target_root / rel)}
        for rel in referenced_files(finding)
    ]
    return {
        "target_commit": target_commit(target_root),
        "harness_version": harness_version() if harness_ver is None else harness_ver,
        "files": files,
    }


def attach_receipts(body: dict[str, Any], target_root: Path) -> int:
    """(Re)compute the receipt of every finding in a manifest body, in place.

    Returns the number of findings updated. Findings are otherwise
    untouched; a manifest with no findings is a no-op.
    """
    harness_ver = harness_version()
    commit = target_commit(target_root)
    count = 0
    for finding in body.get("findings", []):
        receipt = compute_receipt(target_root, finding, harness_ver)
        receipt["target_commit"] = commit
        finding["receipt"] = receipt
        count += 1
    return count


def diff_receipt(target_root: Path, finding: dict[str, Any]) -> tuple[str, list[str]]:
    """Diff one finding's stored receipt against the current target state.

    Returns (status, changes): status is 'current' (receipt still binds),
    'stale' (something it binds changed), or 'no-receipt' (the finding
    carries no receipt and cannot be cleared by diffing).
    """
    receipt = finding.get("receipt")
    if not isinstance(receipt, dict):
        return "no-receipt", ["finding has no receipt; run `vh receipts` to attach one"]
    changes: list[str] = []
    recorded_commit = str(receipt.get("target_commit") or "")
    current_commit = target_commit(target_root)
    if recorded_commit != current_commit:
        changes.append(
            f"target moved: {recorded_commit[:12] or '(none)'} -> {current_commit[:12] or '(none)'}"
        )
    recorded_files = {
        str(entry.get("path")): entry.get("sha256")
        for entry in receipt.get("files", [])
        if isinstance(entry, dict)
    }
    current_files = set(referenced_files(finding))
    for rel in sorted(set(recorded_files) | current_files):
        if rel not in recorded_files:
            changes.append(f"referenced file not in receipt: {rel}")
            continue
        if rel not in current_files:
            changes.append(f"receipt binds a file the finding no longer references: {rel}")
            continue
        now = sha256_file(target_root / rel)
        if now != recorded_files[rel]:
            if now is None:
                changes.append(f"referenced file vanished: {rel}")
            elif recorded_files[rel] is None:
                changes.append(f"referenced file appeared: {rel}")
            else:
                changes.append(f"referenced file changed: {rel}")
    return ("stale", changes) if changes else ("current", [])


def re_review(body: dict[str, Any], target_root: Path) -> list[dict[str, Any]]:
    """Receipt-diff every finding in a manifest body against the target.

    Returns one record per finding: {id, status, changes}. A finding
    needs revalidation when its status is not 'current'.
    """
    report = []
    for finding in body.get("findings", []):
        status, changes = diff_receipt(target_root, finding)
        report.append(
            {"id": finding.get("id", ""), "status": status, "changes": changes}
        )
    return report
