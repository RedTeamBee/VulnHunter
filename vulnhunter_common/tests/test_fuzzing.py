"""Tests for the seeded fuzz campaign (vulnhunter_common.fuzzing)."""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

import pytest

from vulnhunter_common import fuzzing


def _bug_runner(argv: list[str], data: bytes) -> tuple[int | None, str, str]:
    if b"BUG" in data:
        return 3, "", "ValueError: bad input"
    return 0, "ok", ""


def _config(**overrides: object) -> fuzzing.CampaignConfig:
    body: dict[str, object] = {
        "schema_version": "1",
        "command": ["target", "{input}"],
        "seed": 7,
        "iterations": 10,
    }
    body.update(overrides)
    return fuzzing.parse_config(body)


def test_config_defaults_and_validation() -> None:
    config = _config()
    assert config.timeout_seconds == 5.0
    assert config.max_crashes == 5
    assert config.expected_exit_codes == [0]
    with pytest.raises(ValueError, match="at most one"):
        _config(command=["t", "{input}", "{input}"])
    with pytest.raises(ValueError, match="max_crashes"):
        _config(max_crashes=0)
    with pytest.raises(ValueError, match="iterations"):
        _config(iterations=-1)
    with pytest.raises(ValueError, match="schema_version"):
        fuzzing.parse_config({"command": ["t"]})


def test_load_config_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        fuzzing.load_config(bad)
    with pytest.raises(ValueError, match="cannot read"):
        fuzzing.load_config(tmp_path / "missing.json")


def test_load_corpus_sorted_and_checked(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "b.bin").write_bytes(b"second")
    (corpus / "a.bin").write_bytes(b"first")
    (corpus / "sub").mkdir()
    seeds = fuzzing.load_corpus(corpus)
    assert [s.name for s in seeds] == ["a.bin", "b.bin"]
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="empty"):
        fuzzing.load_corpus(empty)
    with pytest.raises(ValueError, match="not found"):
        fuzzing.load_corpus(tmp_path / "nope")


def test_mutate_is_deterministic() -> None:
    seeds = [b"hello world", b"BUG nearby"]
    first = [fuzzing.mutate(random.Random(42), seeds[0], seeds) for _ in range(1)]
    rng_a, rng_b = random.Random(42), random.Random(42)
    seq_a = [fuzzing.mutate(rng_a, seeds[0], seeds) for _ in range(5)]
    seq_b = [fuzzing.mutate(rng_b, seeds[0], seeds) for _ in range(5)]
    assert seq_a == seq_b
    assert first[0] == seq_a[0]


def test_minimize_input_reduces_to_the_trigger() -> None:
    minimized, complete = fuzzing.minimize_input(
        lambda data: b"BUG" in data, b"aaaaBUGbbbbcccc"
    )
    assert minimized == b"BUG"
    assert complete is True


def test_minimize_input_reports_budget_exhaustion() -> None:
    calls = 0

    def always(data: bytes) -> bool:
        nonlocal calls
        calls += 1
        return True

    minimized, complete = fuzzing.minimize_input(always, b"x" * 64, budget=3)
    assert complete is False
    assert len(minimized) < 64


def test_campaign_finds_seed_crash_minimized_and_deduped(tmp_path: Path) -> None:
    config = _config(iterations=0)
    seeds = [
        fuzzing.SeedInput("clean", b"hello"),
        fuzzing.SeedInput("crash1", b"xxBUGyy"),
        fuzzing.SeedInput("crash2", b"BUG"),
    ]
    report = fuzzing.run_campaign(config, seeds, runner=_bug_runner, out_dir=tmp_path)
    assert report.verdict == "crashes-found"
    assert report.runs == 3
    # Both crashing seeds share one signature: one distinct crash.
    assert len(report.crashes) == 1
    crash = report.crashes[0]
    assert crash.source == "seed:crash1"
    assert crash.minimized == b"BUG"
    assert crash.minimize_complete is True
    assert crash.artifact == "crash-001.bin"
    assert (tmp_path / "crash-001.bin").read_bytes() == b"BUG"
    body = report.as_dict()
    assert body["crashes"][0]["minimized_sha256"] == hashlib.sha256(b"BUG").hexdigest()
    json.dumps(body)  # report is JSON-serializable


def test_campaign_clean_when_nothing_crashes() -> None:
    config = _config(iterations=5)
    seeds = [fuzzing.SeedInput("a", b"hello")]
    report = fuzzing.run_campaign(
        config, seeds, runner=lambda argv, data: (0, "ok", "")
    )
    assert report.verdict == "clean"
    assert report.runs == 6
    assert report.crashes == []


def test_campaign_respects_max_crashes() -> None:
    def two_bugs(argv: list[str], data: bytes) -> tuple[int | None, str, str]:
        if b"AAA" in data:
            return 3, "", "ErrorA: one"
        if b"BBB" in data:
            return 4, "", "ErrorB: two"
        return 0, "", ""

    config = _config(iterations=0, max_crashes=1)
    seeds = [
        fuzzing.SeedInput("a", b"AAA"),
        fuzzing.SeedInput("b", b"BBB"),
    ]
    report = fuzzing.run_campaign(config, seeds, runner=two_bugs)
    assert len(report.crashes) == 1
    assert report.runs == 1


def test_campaign_with_real_subprocess(tmp_path: Path) -> None:
    script = tmp_path / "target.py"
    script.write_text(
        "import sys\n"
        "data = open(sys.argv[1], 'rb').read()\n"
        "if b'BUG' in data:\n"
        "    print('ValueError: bad input', file=sys.stderr)\n"
        "    sys.exit(3)\n",
        encoding="utf-8",
    )
    config = fuzzing.parse_config(
        {
            "schema_version": "1",
            "command": [sys.executable, str(script), "{input}"],
            "iterations": 0,
            "timeout_seconds": 10,
        }
    )
    seeds = [fuzzing.SeedInput("s", b"padding-BUG-padding")]
    report = fuzzing.run_campaign(config, seeds)
    assert len(report.crashes) == 1
    assert report.crashes[0].minimized == b"BUG"
    assert report.crashes[0].exit_code == 3


def test_campaign_timeout_is_a_crash() -> None:
    def slow(argv: list[str], data: bytes) -> tuple[int | None, str, str]:
        return None, "", "timeout after 5.0s"

    config = _config(iterations=0)
    report = fuzzing.run_campaign(config, [fuzzing.SeedInput("s", b"x")], runner=slow)
    assert len(report.crashes) == 1
    assert report.crashes[0].exit_code is None
