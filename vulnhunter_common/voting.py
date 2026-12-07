"""Multi-chain majority voting: convergence gate over independent hunts.

One hunt chain can hallucinate a finding at a plausible coordinate.
When several independent chains hunt the same target, a finding that
only one chain reports is weak evidence; a finding that a majority of
chains report independently is the convergence signal worth spending
verification budget on.

Everything here is deterministic tallying:

- A finding's identity is its coordinate plus its class: path, line,
  and the canonical class name when a per-class validator knows the
  label (so ``CWE-89`` and ``sqli`` from different chains converge),
  otherwise the lower-cased label as supplied. Detail text is NOT part
  of the identity — independent chains phrase the same defect
  differently, and requiring identical prose would defeat the vote.
- A chain votes at most once per identity, however many times it
  repeats the finding; duplicate reports inside one chain are recorded
  as duplicates, never as extra votes.
- A finding advances only when its distinct-chain vote count reaches
  the required threshold. The default threshold is a strict majority
  of the chains supplied (floor(n/2) + 1); an operator-supplied
  threshold must lie between 2 and the chain count — a threshold of 1
  is not a vote.
- Voting is off by default: ``VULNHUNT_VOTE_CHAINS`` unset or ``0``
  means no chains are run and this gate is not applied. A positive
  value names how many independent chains the hunt stage runs; this
  module only tallies the chains it is handed, it never runs a hunt.

No model calls.

Layer: CONTRACT (pure tallying over chain outputs; how many chains to
run and what advancing means for the hunt stays in the skills).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .validators import normalize_class

SCHEMA_VERSION = "1"


def required_votes(chain_count: int, threshold: int | None = None) -> int:
    """Votes a finding needs to advance, validating the configuration."""
    if chain_count < 2:
        raise ValueError("multi-chain voting needs at least 2 chains")
    if threshold is None:
        return chain_count // 2 + 1
    if not 2 <= threshold <= chain_count:
        raise ValueError(
            f"vote threshold must be between 2 and the chain count ({chain_count})"
        )
    return threshold


def voting_enabled(env: Mapping[str, str] | None = None) -> tuple[bool, int]:
    """(enabled, chains) from VULNHUNT_VOTE_CHAINS; off by default."""
    source = os.environ if env is None else env
    raw = (source.get("VULNHUNT_VOTE_CHAINS") or "").strip()
    if not raw:
        return False, 0
    try:
        chains = int(raw)
    except ValueError as exc:
        raise ValueError(f"VULNHUNT_VOTE_CHAINS is not an integer: {raw!r}") from exc
    if chains < 0:
        raise ValueError("VULNHUNT_VOTE_CHAINS must not be negative")
    if chains == 1:
        raise ValueError("VULNHUNT_VOTE_CHAINS=1 is not a vote; use 0 (off) or >= 2")
    return chains > 0, chains


def _identity(path: Any, line: Any, vuln_class: Any) -> tuple[str, int, str] | None:
    if not isinstance(path, str) or not path.strip():
        return None
    try:
        line_no = int(line)
    except (TypeError, ValueError):
        return None
    if line_no < 1:
        return None
    label = vuln_class if isinstance(vuln_class, str) else ""
    canonical = normalize_class(label) if label else None
    return path.strip(), line_no, canonical or label.strip().lower()


@dataclass
class ChainFinding:
    """One finding as reported by one chain."""

    chain: int
    path: str
    line: int
    vuln_class: str
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "path": self.path,
            "line": self.line,
            "class": self.vuln_class,
            "detail": self.detail,
        }


@dataclass
class Tally:
    """The vote outcome for one finding identity."""

    path: str
    line: int
    vuln_class: str
    chains: list[int] = field(default_factory=list)
    details: list[str] = field(default_factory=list)

    @property
    def votes(self) -> int:
        return len(self.chains)

    def as_dict(self, required: int) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "class": self.vuln_class,
            "votes": self.votes,
            "required": required,
            "chains": list(self.chains),
            "advanced": self.votes >= required,
            "details": list(self.details),
        }


@dataclass
class VoteReport:
    """The full tally over every chain supplied."""

    chain_count: int
    required: int
    tallies: list[Tally] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def advanced(self) -> list[Tally]:
        return [t for t in self.tallies if t.votes >= self.required]

    @property
    def rejected(self) -> list[Tally]:
        return [t for t in self.tallies if t.votes < self.required]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "chain_count": self.chain_count,
            "required": self.required,
            "advanced": [t.as_dict(self.required) for t in self.advanced],
            "rejected": [t.as_dict(self.required) for t in self.rejected],
            "duplicates": list(self.duplicates),
            "errors": list(self.errors),
        }


def load_chains(path: Path) -> list[list[ChainFinding]]:
    """Load chain outputs from one JSON file.

    Accepted shapes: a list of chains (each a list of finding objects),
    or an object with a ``chains`` list. A finding object needs ``path``,
    ``line`` and ``class`` (``rule``/``cwe`` accepted as the class key,
    matching the triage field aliases); ``detail`` is optional.
    Malformed findings are a hard error: a vote over silently dropped
    input would misstate the convergence evidence.
    """
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read chains file {path}: {exc}") from exc
    if isinstance(body, dict):
        body = body.get("chains")
    if not isinstance(body, list) or not body:
        raise ValueError("chains file must contain a non-empty list of chains")
    chains: list[list[ChainFinding]] = []
    for chain_no, chain in enumerate(body, start=1):
        if not isinstance(chain, list):
            raise ValueError(f"chain {chain_no} is not a list of findings")
        findings: list[ChainFinding] = []
        for item in chain:
            if not isinstance(item, dict):
                raise ValueError(f"chain {chain_no} has a non-object finding: {item!r}")
            label = item.get("class") or item.get("rule") or item.get("cwe") or ""
            identity = _identity(item.get("path"), item.get("line"), label)
            if identity is None:
                raise ValueError(f"chain {chain_no} has a finding with no usable path/line: {item!r}")
            findings.append(
                ChainFinding(
                    chain=chain_no,
                    path=identity[0],
                    line=identity[1],
                    vuln_class=identity[2],
                    detail=str(item.get("detail") or item.get("title") or ""),
                )
            )
        chains.append(findings)
    return chains


def tally_chains(
    chains: list[list[ChainFinding]], threshold: int | None = None
) -> VoteReport:
    """Tally distinct-chain votes per finding identity."""
    required = required_votes(len(chains), threshold)
    report = VoteReport(chain_count=len(chains), required=required)
    by_identity: dict[tuple[str, int, str], Tally] = {}
    for findings in chains:
        seen_in_chain: set[tuple[str, int, str]] = set()
        for finding in findings:
            canonical = normalize_class(finding.vuln_class) or finding.vuln_class.strip().lower()
            key = (finding.path, finding.line, canonical)
            if key in seen_in_chain:
                report.duplicates.append(
                    {"chain": finding.chain, **{k: v for k, v in finding.as_dict().items() if k != "chain"}}
                )
                continue
            seen_in_chain.add(key)
            tally = by_identity.setdefault(
                key, Tally(path=finding.path, line=finding.line, vuln_class=canonical)
            )
            tally.chains.append(finding.chain)
            if finding.detail and finding.detail not in tally.details:
                tally.details.append(finding.detail)
    report.tallies = sorted(
        by_identity.values(), key=lambda t: (-t.votes, t.path, t.line, t.vuln_class)
    )
    return report
