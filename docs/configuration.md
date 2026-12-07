# Configuration

VulnHunter is configured through environment variables. The registry of
record is `vulnhunter_common/env.py`: every variable the skills and the
Python runtimes read is declared there with its purpose and owner, and the
test suite fails if code or skill prose uses a variable the registry does
not declare.

Set variables in the environment of the process that launches the hunt
(the harness session, the `vh` invocation, or the batch runner). Per-harness
bindings under `harnesses/` ship an `env.sh` that sets the installation
variables for that harness; the knobs below are set on top of them.

## Installation contract

| Variable | Meaning |
|---|---|
| `VULNHUNT_SKILLS_DIR` | Root directory the installed skills live under (per harness). |
| `VULNHUNT_AGENTS_DIR` | Directory the harness scans for agent definitions. |
| `VULNHUNT_BIN_DIR` | Directory `install.sh` writes the `vh` launcher into (default `~/.local/bin`). |
| `VULNHUNT_HOST_CMD` | The harness's headless one-shot. The value is split into an argv prefix and the prompt file path is appended as the last argument; the program writes its transcript to stdout. |
| `VULNHUNT_MODEL` | Model id the harness runs the hunt with; recorded into benchmark state for reproducibility. |

## Parallelism knobs

Parallelism is operator configuration, not a constant of the methodology.
Every default below preserves the behavior of the original hardcoded
values; raise a knob when the harness's models have the headroom (locally
served models usually do), lower it under tight API rate limits.

| Variable | Default | Governs |
|---|---|---|
| `VULNHUNT_MAX_SUBAGENTS` | `6` | Default ceiling on concurrently running subagents for any skill phase that fans work out to subagents. Phases with their own variable fall back to this value. |
| `VULNHUNT_TRACE_WAVE_SIZE` | `VULNHUNT_MAX_SUBAGENTS`, then `6` | Phase 2 trace-agent wave size: how many trace agents the orchestrator dispatches in a single wave before waiting for their results files. The default exists because higher concurrency saturated API rate limits in production; it is a starting point, not a ceiling. |
| `VULNHUNT_SCAN_WORKERS` | `5` | Parallel repository scans in the local harness batch and benchmark runners. The runners' `--max-workers` flag overrides it per invocation. |
| `VULNHUNT_ANALYZE_WORKERS` | `3` | Parallel workers for benchmark miss analysis (`local_harness.benchmark.analyze_misses`). |
| `VULNHUNT_FIX_MAX_PARALLEL_SLOTS` | `8` | Cap on the fix pipeline preflight's parallel-slot estimate. The estimate is also bounded by CPU count and by one slot per 4 GB of RAM, so on smaller machines the resource bound wins. |

How the Phase 2 fan-out scales: the number of trace agents is
(partitions × class groups) + 1 sink-driven agent. The wave knobs control
how many of those agents run *at once*, not how many exist — a large
codebase with many partitions produces many agents either way, and the
wave size decides whether they run six at a time or sixty.

## Model seats

One model does not have to run the whole hunt. Each role seat reads its
own variable and falls back to `VULNHUNT_MODEL`:

| Variable | Seat |
|---|---|
| `VULNHUNT_MODEL_HUNT` | Hunt — Phase 1 recon and Phase 2 trace agents. |
| `VULNHUNT_MODEL_VERIFY` | Verify — Phase 2b adversarial verification. |
| `VULNHUNT_MODEL_POC` | PoC — Phase 3a PoC construction and Phase 3b impact measurement. |
| `VULNHUNT_MODEL_FIX` | Fix — Phase 3c fix drafting and the fix pipeline. |
| `VULNHUNT_MODEL_SWEEP` | Sweep — Phase 3d sibling sweep. |

Seats compose with the parallelism knobs: a sweep seat on a locally
served model can run wide waves that a rate-limited hosted seat cannot.

## Verification and reproduction

| Variable | Default | Governs |
|---|---|---|
| `VULNHUNT_VERIFY_MODE` | `blind` | Phase 2b pass shape. `blind`: each candidate is verified by a fresh verifier that receives only an evidence packet (code excerpt, claim, current round statement) — no finder reasoning, tier, or peer findings; a packet that leaks forbidden context returns `BLIND_VIOLATION` and is respawned clean. `full`: the original procedure, one pass over all of Phase 2's output including consensus-skip. |
| `VULNHUNT_REPRO_REQUIRED_RUNS` | `3` | The N in the N-of-N reproduction rule: a PoC confirms its finding only when it reproduces on all N re-runs in the recorded runtime. A PoC that reproduces fewer times is recorded as a lead with its count (`Reproduction: k/N`). |

## Receipts, re-review, and SARIF

Findings in the scan manifest can carry a **reproducibility receipt**:
the target commit at scan time, the VulnHunter version, and the SHA-256
of every source file the finding references. Three deterministic `vh`
commands work with receipts and reports (no model calls):

```bash
vh receipts <results-dir>            # attach/refresh receipts on the manifest's findings
vh re-review <results-dir>           # diff receipts vs the current checkout; name findings needing revalidation
vh sarif <results-dir> -o out.sarif  # emit SARIF 2.1.0 (CVSS v4 vector and tier ride in result properties)
vh gate-coordinates <results-dir>    # reject Phase 2 candidates with impossible coordinates before verification spend
```

`vh gate-coordinates` checks every coordinate-bearing candidate from
Phase 2 (sink file in the target inventory, line within the file, and
not a test/mock/example path — secret-class candidates are exempt from
the path exclusion) and exits 1 when it rejects any. A receipt also
records the finding's container runtime as an `image@digest` reference,
and a finding's manifest entry can carry `tool_runs` — deterministic
tool invocations (tool, pinned version, argv, exit code, artifact
hashes) recorded as part of its evidence chain. Container runtimes are
drawn from the toolbox layers defined in `toolbox/toolbox.yaml`.

`vh re-review` exits 0 when every receipt still binds, 1 when one or more
findings need revalidation. A re-checked finding records a revalidation
verdict in the manifest: `still reproducible`, `fixed`, or
`cannot confirm`.

## Scan-time variables

| Variable | Meaning |
|---|---|
| `VULNHUNT_DIR` | Absolute results directory of the current scan. Set by the harness prompt for the skills. |
| `VULNHUNT_RESULTS` | The results directory; its `_VULNHUNT_RESULTS_` marker is also how prior scan directories are found. |
| `VULNHUNT_SCAN_ALLOWED_TOOLS` | Restricts the toolset a scan run may use (agent-side tool gating). |
| `VULNHUNT_BRANCH` | Branch naming input for the fix skill: `<branch> [<short-sha>]`. |

The `vulnhunter-agent` runtime additionally reads its own `VULNHUNT_*`
variables for model access, GitHub credentials, and publishing; they are
declared in the same registry (`vulnhunter_common/env.py`) with the agent
as owner.
