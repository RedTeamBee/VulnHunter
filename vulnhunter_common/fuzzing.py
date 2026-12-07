"""Seeded fuzz campaign with minimized reproducers as PoC artifacts.

External fuzzers are good at exploring; what a review workflow needs
from them deterministically is the other half: a campaign that can be
re-run and get the same answer, crashes deduplicated by signature
instead of piling up as near-identical files, and every distinct
crash reduced to the smallest input that still reproduces it, so the
reproducer can be attached to a finding as its PoC artifact.

This module is that deterministic half. A campaign is a versioned
JSON configuration: the target command (with a ``{input}`` element
naming where the input file path goes, or stdin when no element
carries it), a PRNG seed, an iteration budget, a per-run timeout, and
the exit codes that count as success. The campaign first runs the
seed corpus exactly as given — a crashing seed is a finding, not a
warm-up — then applies seeded mutations (byte flips, insertions,
deletions, splices, byte arithmetic) for the remaining budget. The
PRNG is ``random.Random(seed)`` and every choice derives from it, so
the same configuration, corpus, and target produce the same runs in
the same order.

A run crashes when its exit code is outside the expected set, or it
times out, or it cannot be started. Crashes are deduplicated by
signature — exit code plus the last non-empty stderr line, which is
where runtimes name the failure — and each distinct crash is
minimized by greedy chunk deletion: remove the largest chunks that
keep the same exit code, halving down to single bytes. Minimization
is budgeted, and the budget running out is reported, never hidden.
Minimized reproducers are written as artifact files when an output
directory is given, each recorded with its SHA-256 and the size it
was reduced from.

Layer: CONTRACT + RUNTIME (campaign mechanics, subprocess capture,
mutation and minimization arithmetic; which targets to fuzz and what
a crash means for a finding stays with the operator and the skills).
"""

from __future__ import annotations

import hashlib
import json
import random
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "1"

#: Default per-crash minimization evaluation budget.
_MINIMIZE_BUDGET = 400

#: One target run: (command argv, input bytes) -> (exit code, stdout,
#: stderr). Exit code None means the run timed out or never started.
TargetRunner = Callable[[list[str], bytes], "tuple[int | None, str, str]"]


@dataclass
class CampaignConfig:
    """One fuzz campaign from the configuration artifact."""

    command: list[str]
    seed: int = 0
    iterations: int = 100
    timeout_seconds: float = 5.0
    max_crashes: int = 5
    expected_exit_codes: list[int] = field(default_factory=lambda: [0])

    def as_dict(self) -> dict[str, Any]:
        return {
            "command": list(self.command),
            "seed": self.seed,
            "iterations": self.iterations,
            "timeout_seconds": self.timeout_seconds,
            "max_crashes": self.max_crashes,
            "expected_exit_codes": list(self.expected_exit_codes),
        }


@dataclass
class SeedInput:
    """One corpus entry: a name and its bytes."""

    name: str
    data: bytes


@dataclass
class RunOutcome:
    """What one target run observably did."""

    exit_code: int | None
    stdout: str
    stderr: str

    @property
    def stderr_line(self) -> str:
        lines = [ln.strip() for ln in self.stderr.splitlines() if ln.strip()]
        return lines[-1] if lines else ""

    @property
    def signature(self) -> str:
        return f"exit={self.exit_code} stderr={self.stderr_line}"


@dataclass
class Crash:
    """One distinct crash, with its minimized reproducer."""

    signature: str
    exit_code: int | None
    source: str
    original: bytes
    minimized: bytes
    minimize_complete: bool
    artifact: str | None = None

    @property
    def original_sha256(self) -> str:
        return hashlib.sha256(self.original).hexdigest()

    @property
    def minimized_sha256(self) -> str:
        return hashlib.sha256(self.minimized).hexdigest()

    def as_dict(self) -> dict[str, Any]:
        return {
            "signature": self.signature,
            "exit_code": self.exit_code,
            "source": self.source,
            "original_size": len(self.original),
            "original_sha256": self.original_sha256,
            "minimized_size": len(self.minimized),
            "minimized_sha256": self.minimized_sha256,
            "minimize_complete": self.minimize_complete,
            "artifact": self.artifact,
        }


@dataclass
class CampaignReport:
    """The whole campaign's outcome."""

    config: CampaignConfig
    runs: int = 0
    minimize_evaluations: int = 0
    crashes: list[Crash] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "crashes-found" if self.crashes else "clean"

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "config": self.config.as_dict(),
            "runs": self.runs,
            "minimize_evaluations": self.minimize_evaluations,
            "verdict": self.verdict,
            "crashes": [c.as_dict() for c in self.crashes],
        }


def validate_config(body: Any) -> list[str]:
    """Structural validation of a fuzz campaign configuration."""
    if not isinstance(body, dict):
        return ["fuzz config must be an object"]
    errors: list[str] = []
    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'schema_version must be "{SCHEMA_VERSION}"')
    command = body.get("command")
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(a, str) and a for a in command)
    ):
        errors.append("command must be a non-empty list of strings")
    elif sum(a.count("{input}") for a in command) > 1:
        errors.append("command may carry at most one {input} placeholder")
    for key in ("seed", "iterations", "max_crashes"):
        if key in body and (not isinstance(body[key], int) or isinstance(body[key], bool)):
            errors.append(f"{key} must be an integer")
    if isinstance(body.get("iterations"), int) and body["iterations"] < 0:
        errors.append("iterations must be >= 0")
    if isinstance(body.get("max_crashes"), int) and body["max_crashes"] < 1:
        errors.append("max_crashes must be >= 1")
    if "timeout_seconds" in body:
        timeout = body["timeout_seconds"]
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            errors.append("timeout_seconds must be a positive number")
    if "expected_exit_codes" in body:
        codes = body["expected_exit_codes"]
        if (
            not isinstance(codes, list)
            or not codes
            or not all(isinstance(c, int) and not isinstance(c, bool) for c in codes)
        ):
            errors.append("expected_exit_codes must be a non-empty list of integers")
    return errors


def parse_config(body: Any) -> CampaignConfig:
    """Validate and decode a config body into a CampaignConfig."""
    errors = validate_config(body)
    if errors:
        raise ValueError("invalid fuzz config: " + "; ".join(errors))
    return CampaignConfig(
        command=list(body["command"]),
        seed=body.get("seed", 0),
        iterations=body.get("iterations", 100),
        timeout_seconds=float(body.get("timeout_seconds", 5.0)),
        max_crashes=body.get("max_crashes", 5),
        expected_exit_codes=list(body.get("expected_exit_codes", [0])),
    )


def load_config(path: Path) -> CampaignConfig:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read fuzz config {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"fuzz config {path} is not valid JSON: {exc}") from exc
    try:
        return parse_config(body)
    except ValueError as exc:
        raise ValueError(f"invalid fuzz config {path}: {exc}") from exc


def load_corpus(corpus_dir: Path) -> list[SeedInput]:
    """Read a corpus directory: every regular file, sorted by name."""
    if not corpus_dir.is_dir():
        raise ValueError(f"corpus directory not found: {corpus_dir}")
    seeds = [
        SeedInput(name=p.name, data=p.read_bytes())
        for p in sorted(corpus_dir.iterdir(), key=lambda p: p.name)
        if p.is_file()
    ]
    if not seeds:
        raise ValueError(f"corpus directory is empty: {corpus_dir}")
    return seeds


def _default_runner_factory(timeout: float) -> TargetRunner:
    def run(argv_template: list[str], data: bytes) -> tuple[int | None, str, str]:
        with tempfile.TemporaryDirectory(prefix="vh-fuzz-") as tmp:
            input_path = Path(tmp) / "input.bin"
            input_path.write_bytes(data)
            argv = [a.replace("{input}", str(input_path)) for a in argv_template]
            via_stdin = not any("{input}" in a for a in argv_template)
            try:
                proc = subprocess.run(
                    argv,
                    input=None if not via_stdin else data,
                    capture_output=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return None, "", f"timeout after {timeout}s"
            except OSError as exc:
                return None, "", str(exc)
            return (
                proc.returncode,
                proc.stdout.decode("utf-8", errors="replace"),
                proc.stderr.decode("utf-8", errors="replace"),
            )

    return run


def mutate(rng: random.Random, data: bytes, seeds: list[bytes]) -> bytes:
    """Apply 1-4 seeded mutations to ``data``; fully deterministic."""
    buf = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        if not buf:
            buf.extend(rng.randbytes(rng.randint(1, 8)))
            continue
        op = rng.randrange(5)
        pos = rng.randrange(len(buf))
        if op == 0:  # flip bits in one byte
            buf[pos] ^= 1 << rng.randrange(8)
        elif op == 1:  # insert a byte
            buf.insert(pos, rng.randrange(256))
        elif op == 2:  # delete a byte
            del buf[pos]
        elif op == 3:  # byte arithmetic
            buf[pos] = (buf[pos] + rng.randint(-32, 32)) % 256
        else:  # splice a chunk from another seed
            other = rng.choice(seeds)
            if other:
                start = rng.randrange(len(other))
                chunk = other[start : start + rng.randint(1, 16)]
                buf[pos:pos] = chunk
    return bytes(buf)


def minimize_input(
    is_crash: Callable[[bytes], bool],
    data: bytes,
    budget: int = _MINIMIZE_BUDGET,
) -> tuple[bytes, bool]:
    """Greedily delete chunks while ``is_crash`` still holds.

    Returns (minimized, complete): complete is False when the
    evaluation budget ran out before single-byte deletion finished,
    so a partially minimized reproducer is never reported as fully
    reduced.
    """
    current = data
    spent = 0
    chunk = max(1, len(current) // 2)
    while chunk >= 1:
        i = 0
        while i < len(current):
            if spent >= budget:
                return current, False
            candidate = current[:i] + current[i + chunk :]
            if candidate and candidate != current:
                spent += 1
                if is_crash(candidate):
                    current = candidate
                    continue  # retry at the same offset with the shorter input
            i += chunk
        chunk //= 2
    return current, True


def run_campaign(
    config: CampaignConfig,
    seeds: list[SeedInput],
    runner: TargetRunner | None = None,
    out_dir: Path | None = None,
    minimize_budget: int = _MINIMIZE_BUDGET,
) -> CampaignReport:
    """Run the seed corpus, then the seeded mutation budget.

    Stops early once ``max_crashes`` distinct crash signatures are
    recorded. Each distinct crash is minimized against the predicate
    "same exit code as the original crash" before it is recorded.
    """
    if not seeds:
        raise ValueError("fuzz campaign needs at least one corpus seed")
    run = runner or _default_runner_factory(config.timeout_seconds)
    report = CampaignReport(config=config)
    seen_signatures: set[str] = set()
    seed_bytes = [s.data for s in seeds]

    def evaluate(data: bytes) -> RunOutcome:
        exit_code, stdout, stderr = run(list(config.command), data)
        return RunOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr)

    def crashed(outcome: RunOutcome) -> bool:
        return outcome.exit_code not in config.expected_exit_codes

    def record(data: bytes, outcome: RunOutcome, source: str) -> None:
        target_exit = outcome.exit_code

        def same_crash(candidate: bytes) -> bool:
            report.minimize_evaluations += 1
            return evaluate(candidate).exit_code == target_exit and (
                target_exit not in config.expected_exit_codes
            )

        minimized, complete = minimize_input(same_crash, data, budget=minimize_budget)
        crash = Crash(
            signature=outcome.signature,
            exit_code=outcome.exit_code,
            source=source,
            original=data,
            minimized=minimized,
            minimize_complete=complete,
        )
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            name = f"crash-{len(report.crashes) + 1:03d}.bin"
            (out_dir / name).write_bytes(minimized)
            crash.artifact = name
        report.crashes.append(crash)
        seen_signatures.add(outcome.signature)

    for seed_input in seeds:
        if len(report.crashes) >= config.max_crashes:
            break
        outcome = evaluate(seed_input.data)
        report.runs += 1
        if crashed(outcome) and outcome.signature not in seen_signatures:
            record(seed_input.data, outcome, f"seed:{seed_input.name}")

    rng = random.Random(config.seed)
    for iteration in range(1, config.iterations + 1):
        if len(report.crashes) >= config.max_crashes:
            break
        base = rng.choice(seed_bytes)
        data = mutate(rng, base, seed_bytes)
        outcome = evaluate(data)
        report.runs += 1
        if crashed(outcome) and outcome.signature not in seen_signatures:
            record(data, outcome, f"mutation:{iteration}")

    return report
