"""Tests for multi-chain majority voting (vulnhunter_common.voting)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnhunter_common import voting


def _f(path: str, line: int, cls: str, detail: str = "", chain: int = 1) -> voting.ChainFinding:
    return voting.ChainFinding(chain=chain, path=path, line=line, vuln_class=cls, detail=detail)


def test_required_votes_majority_and_validation() -> None:
    assert voting.required_votes(2) == 2
    assert voting.required_votes(3) == 2
    assert voting.required_votes(4) == 3
    assert voting.required_votes(5, threshold=3) == 3
    with pytest.raises(ValueError):
        voting.required_votes(1)
    with pytest.raises(ValueError):
        voting.required_votes(3, threshold=1)
    with pytest.raises(ValueError):
        voting.required_votes(3, threshold=4)


def test_voting_off_by_default() -> None:
    assert voting.voting_enabled({}) == (False, 0)
    assert voting.voting_enabled({"VULNHUNT_VOTE_CHAINS": "0"}) == (False, 0)
    assert voting.voting_enabled({"VULNHUNT_VOTE_CHAINS": "3"}) == (True, 3)
    with pytest.raises(ValueError):
        voting.voting_enabled({"VULNHUNT_VOTE_CHAINS": "1"})
    with pytest.raises(ValueError):
        voting.voting_enabled({"VULNHUNT_VOTE_CHAINS": "many"})


def test_majority_advances_and_singleton_rejected() -> None:
    chains = [
        [_f("a.py", 10, "sqli", chain=1), _f("b.py", 3, "xss", chain=1)],
        [_f("a.py", 10, "CWE-89", "different phrasing", chain=2)],
        [_f("a.py", 10, "sql-injection", chain=3), _f("c.py", 7, "xss", chain=3)],
    ]
    report = voting.tally_chains(chains)
    assert report.required == 2
    advanced = {(t.path, t.line) for t in report.advanced}
    assert advanced == {("a.py", 10)}
    tally = report.advanced[0]
    # CWE-89 / sqli / sql-injection canonicalize to one identity.
    assert tally.vuln_class == "sqli" and tally.chains == [1, 2, 3]
    assert {(t.path, t.line) for t in report.rejected} == {("b.py", 3), ("c.py", 7)}


def test_duplicate_within_one_chain_counts_once() -> None:
    chains = [
        [_f("a.py", 10, "sqli", chain=1), _f("a.py", 10, "sqli", chain=1)],
        [_f("b.py", 1, "xss", chain=2)],
    ]
    report = voting.tally_chains(chains)
    assert report.tallies[0].votes == 1 or all(t.votes == 1 for t in report.tallies)
    assert len(report.duplicates) == 1
    assert report.advanced == []


def test_explicit_threshold() -> None:
    chains = [
        [_f("a.py", 10, "sqli", chain=1)],
        [_f("a.py", 10, "sqli", chain=2)],
        [_f("b.py", 1, "xss", chain=3)],
    ]
    report = voting.tally_chains(chains, threshold=3)
    assert report.advanced == []
    report = voting.tally_chains(chains, threshold=2)
    assert [(t.path, t.votes) for t in report.advanced] == [("a.py", 2)]


def test_load_chains_shapes_and_errors(tmp_path: Path) -> None:
    good = tmp_path / "chains.json"
    good.write_text(json.dumps({"chains": [[{"path": "a.py", "line": 4, "cwe": "CWE-79"}], []]}))
    chains = voting.load_chains(good)
    assert chains[0][0].vuln_class == "xss"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps([[{"path": "a.py"}]]))
    with pytest.raises(ValueError):
        voting.load_chains(bad)
    with pytest.raises(ValueError):
        voting.load_chains(tmp_path / "missing.json")
