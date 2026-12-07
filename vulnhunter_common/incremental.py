"""Commit-scoped incremental scope: what changed between two revisions.

The first slice of the persistent / incremental layer. A repeat scan
does not need to re-hunt a whole checkout: given a base and a head
revision, this module computes the exact set of files that changed
between them, by code alone, so a follow-up scan can scope its hunt,
its seeders, and its coordinate checks to that set and to nothing else.

Two properties are load-bearing:

- The scope comes from ``git diff`` itself, never from a model's
  summary of what changed, so the same pair of revisions always yields
  the same scope.
- A deleted file is reported as deleted, not silently dropped: the
  caller decides whether a deletion matters (a removed file cannot be
  hunted, but its removal can close — or open — a finding), and that
  decision must be made on a record that still names the file.

Layer: CONTRACT (pure git queries over a checkout; judgment stays in
the skills).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import gitops

#: Single-letter status for each ``git diff --name-status`` code.
#: Rename and copy carry a similarity score (``R100``); only the
#: letter is kept, the score is not a scope decision.
_STATUS_NAMES = {
    "A": "added",
    "M": "modified",
    "D": "deleted",
    "R": "renamed",
    "C": "copied",
    "T": "typechange",
    "U": "unmerged",
    "X": "unknown",
    "B": "broken",
}


@dataclass
class ChangedFile:
    """One file changed between the base and head revisions."""

    path: str
    status: str  # "added" | "modified" | "deleted" | "renamed" | ...
    old_path: str | None = None

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"path": self.path, "status": self.status}
        if self.old_path is not None:
            body["old_path"] = self.old_path
        return body

    @property
    def scannable(self) -> bool:
        """Whether the file exists at head and can be hunted."""
        return self.status != "deleted"


@dataclass
class IncrementalReport:
    """The changed-file scope between two resolved revisions."""

    base: str
    head: str
    base_ref: str
    head_ref: str
    files: list[ChangedFile] = field(default_factory=list)

    @property
    def scannable_paths(self) -> list[str]:
        return [f.path for f in self.files if f.scannable]

    def as_dict(self) -> dict[str, Any]:
        return {
            "base": self.base,
            "head": self.head,
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "files": [f.as_dict() for f in self.files],
            "scannable": self.scannable_paths,
        }


def parse_name_status_z(text: str) -> list[ChangedFile]:
    """Parse ``git diff --name-status -z`` output into changed files.

    Entries are NUL-separated: a status token, then one path — two
    paths for a rename or copy (old, then new). An unrecognized status
    letter is reported as ``unknown`` rather than guessed at.
    """
    tokens = [t for t in text.split("\x00") if t]
    files: list[ChangedFile] = []
    index = 0
    while index < len(tokens):
        raw_status = tokens[index]
        index += 1
        letter = raw_status[:1].upper()
        status = _STATUS_NAMES.get(letter, "unknown")
        if letter in ("R", "C"):
            if index + 1 >= len(tokens):
                break
            old_path, new_path = tokens[index], tokens[index + 1]
            index += 2
            files.append(ChangedFile(path=new_path, status=status, old_path=old_path))
        else:
            if index >= len(tokens):
                break
            files.append(ChangedFile(path=tokens[index], status=status))
            index += 1
    return files


def changed_files(
    target: Path, base_ref: str, head_ref: str = "HEAD"
) -> IncrementalReport:
    """Compute the files changed in ``target`` from ``base_ref`` to ``head_ref``.

    Both refs are resolved to commit hashes first, so the report names
    the exact revisions it scoped — a moving ref (a branch name) cannot
    later be mistaken for the revisions that were actually compared.
    Raises :class:`gitops.GitError` when either ref is unknown or the
    target is not a git checkout.
    """
    target = target.resolve()
    base = gitops.rev_parse(str(target), base_ref)
    head = gitops.rev_parse(str(target), head_ref)
    proc = gitops.run_git(
        ["diff", "--name-status", "-z", f"{base}..{head}", gitops.SEP],
        stage="diff",
        cwd=str(target),
    )
    return IncrementalReport(
        base=base,
        head=head,
        base_ref=base_ref,
        head_ref=head_ref,
        files=parse_name_status_z(proc.stdout),
    )
