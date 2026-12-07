# VulnHunter

**From pattern-matching to provability.**

VulnHunter is an open-source, agentic AI security tool that applies
proactive, attacker-first analysis directly to source code. Unlike
passive SAST scanners that flag suspicious patterns, VulnHunter reasons
like an adversary: it traces attacker-controlled inputs forward from
entry points to dangerous sinks, tries to *disprove* each candidate it
finds, and confirms only what survives — with an executable
proof-of-concept, a measured impact, and a proposed fix.

The core is **harness-neutral**: the methodology lives in portable skill
files and a small deterministic CLI, and per-harness bindings under
[`harnesses/`](harnesses/) adapt it to a specific agent harness through
one environment contract. The reference binding is **ZCode** (see
[Quickstart](#quickstart-zcode)).

> **Dual-use caution.** VulnHunter performs dual-use cybersecurity work
> (vulnerability discovery and exploitation). Audit only code you own or
> are otherwise authorized to audit. Expect the models you run it with to
> apply their own dual-use safeguards.

## The closed loop

VulnHunter runs a complete remediation loop, not just a scan:

| Stage | What happens |
| :--- | :--- |
| **Hunt** | Recon inventories every attacker-controlled input; parallel trace agents follow each input to its sinks and return dispositions. A deterministic **coordinate gate** then rejects candidates whose sink file is not in the target inventory, whose line is out of range, or whose path is test/mock/example code (secret-class findings exempt) — before any verification budget is spent. |
| **Verify** | Adversarial verification tries to kill each surviving candidate. By default the pass is **blind**: the verifier receives only an evidence packet (code excerpt, claim, current round statement) — no finder reasoning, tier, or peer findings — and must kill the claim on reachability, mitigation, or bounded impact. A packet that leaks finder context returns `BLIND_VIOLATION` and is respawned clean. (The original full-context pass remains available: `VULNHUNT_VERIFY_MODE=full`.) |
| **Prove** | Each confirmed finding gets an executable PoC in a recorded runtime (chosen by the runtime-provisioner: cheapest sufficient probe first, container when the claim needs it). **Confirmation requires deterministic reproduction**: the PoC must reproduce on all N re-runs (`VULNHUNT_REPRO_REQUIRED_RUNS`, default 3). A PoC that reproduces less often is recorded as a lead, not a finding. |
| **Measure** | Impact is measured in the class's unit — rows exposed, requests amplified, key-hours stranded — with its denominator, never narrated. |
| **Fix** | The fix pipeline drafts a targeted fix per finding, gated by an exploit demo (RED), the fix (GREEN), and regression checks. |
| **Fix-verify** | A separate, read-only verifier independently validates that each fix actually remediated the finding. |

Every finding is recorded in a **scan manifest** (schema-validated JSON)
with its severity tier **and** a CVSS v4 vector, its reproduction record,
and a **reproducibility receipt**: the target commit, the VulnHunter
version, and the SHA-256 of every source file the finding references.
Receipts make re-review mechanical — `vh re-review` diffs them against
the current checkout and names the findings that need revalidation
(recorded as *still reproducible* / *fixed* / *cannot confirm*). Reports
also emit as **SARIF 2.1.0** for code-scanning tooling.

## Harnesses

A harness supplies five things, declared in the environment contract
(`vulnhunter_common/env.py`): where skills live (`VULNHUNT_SKILLS_DIR`),
where agent definitions live (`VULNHUNT_AGENTS_DIR`), where the `vh`
launcher goes (`VULNHUNT_BIN_DIR`), its headless one-shot command
(`VULNHUNT_HOST_CMD` — prompt file appended as the last argument,
transcript on stdout), and the model seat (`VULNHUNT_MODEL`, with
per-role overrides `VULNHUNT_MODEL_HUNT`, `VULNHUNT_MODEL_VERIFY`,
`VULNHUNT_MODEL_POC`, `VULNHUNT_MODEL_FIX`, `VULNHUNT_MODEL_SWEEP`).

| Binding | Status |
| :--- | :--- |
| [ZCode](docs/harnesses/zcode.md) | **Supported — reference binding.** |
| [Codex](docs/harnesses/codex.md) | Supported. |
| [Pi](docs/harnesses/pi.md) | Supported. |
| [Oh My Pi](docs/harnesses/oh-my-pi.md) | Supported. |
| [DeepSeek Harness](docs/harnesses/deepseek.md) | Supported. |
| [Prime Agent](docs/harnesses/prime-agent.md) | Supported. |
| Any other harness with a skills directory + subagents | Works via the core installer with the contract variables set; see [`harnesses/README.md`](harnesses/README.md) for what a binding contains. |

## Quickstart (ZCode)

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/zcode/install.sh
```

This installs the skills into `~/.zcode/skills`, the operator agent and
the role subagents (`vulnhunt-hunter`, `vulnhunt-verifier`,
`vulnhunt-builder`, `vulnhunt-sweeper`) into `~/.zcode/agents`, and the
`vh` CLI into `~/.local/bin`. Then open a target repository in ZCode and
invoke the `vulnhunter` agent, or run the operator flow headlessly:

```bash
source harnesses/zcode/env.sh
vh host <prompt-file>
```

Full details — model seats, Automations for recurring review, read-only
review runs, Full-access cautions — are in
[docs/harnesses/zcode.md](docs/harnesses/zcode.md).

### Generic install (any harness)

```bash
VULNHUNT_SKILLS_DIR="<your harness's skills directory>" \
VULNHUNT_AGENTS_DIR="<your harness's agents directory>" \
./install.sh
```

The installer never guesses a directory: unset variables are an error,
not a default. On Windows, use `install.cmd`.

## Usage

- **Scanner** — install the skills, open a session on your harness's
  most capable reasoning model, and invoke `/vulnhunt` on a checkout.
- **Fixer** — `/vulnhunter-fix` (requires `git` and the GitHub CLI `gh`;
  see [`vulnhunter-fix/README.md`](vulnhunter-fix/README.md)).
- **Fix verifier** — `/vulnhunt-fix-verify repo=<abs_path> report=<abs_path> fixed=VULN-001,... out=<abs_path>`, strictly read-only.
- **Unattended operator** — the `vulnhunter-run` skill clones a target,
  runs the hunt, and writes and validates the scan manifest with
  explicit stop rules.

### Operator CLI (`vh`)

`vh` is deterministic and model-free; it sequences the mechanical steps
around a hunt:

```bash
vh clone <url> --dest <dir>              # shallow-clone the target
vh find-results <checkout>               # print *_VULNHUNT_RESULTS_* directories
vh write-manifest <results-dir>          # write the scan manifest stub
vh validate-manifest <results-dir>       # validate a manifest against the schema
vh gate-coordinates <results-dir>        # reject candidates with impossible coordinates
vh receipts <results-dir>                # attach reproducibility receipts to findings
vh re-review <results-dir>               # diff receipts; name findings needing revalidation
vh sarif <results-dir> -o out.sarif      # emit SARIF 2.1.0
vh check-skills --root <dir> --source <checkout>   # installed skills vs source drift check
VULNHUNT_HOST_CMD="<one-shot>" vh host <prompt-file>   # run the harness's headless one-shot
```

## Configuration

Everything is environment configuration; the registry of record is
`vulnhunter_common/env.py`, and [docs/configuration.md](docs/configuration.md)
documents every knob. The headline ones:

| Variable | Default | Governs |
|---|---|---|
| `VULNHUNT_MAX_SUBAGENTS` | `6` | Default ceiling on concurrently running subagents in fan-out phases. |
| `VULNHUNT_TRACE_WAVE_SIZE` | falls back to `VULNHUNT_MAX_SUBAGENTS`, then `6` | Phase 2 trace-agent wave size. Raise it when the models have headroom (locally served models usually do). |
| `VULNHUNT_VERIFY_MODE` | `blind` | Phase 2b pass shape: `blind` (evidence packets) or `full` (original full-context pass). |
| `VULNHUNT_REPRO_REQUIRED_RUNS` | `3` | Reproductions required for a CONFIRMED verdict (N-of-N). |
| `VULNHUNT_MODEL_<ROLE>` | falls back to `VULNHUNT_MODEL` | Per-role model seats: HUNT, VERIFY, POC, FIX, SWEEP. |

Container runtimes for PoCs are drawn from the toolbox layers defined
in [`toolbox/toolbox.yaml`](toolbox/toolbox.yaml) (reference layer:
`vh-base`); a finding's receipt records its runtime as an
`image@digest` reference together with any deterministic `tool_runs`.

## Repository layout

| Path | Description |
| :--- | :--- |
| `vulnhunt/` | The core `/vulnhunt` scanner skill (prompt-only: `SKILL.md` + `phases/`). |
| `vulnhunter-run/` | The unattended operator skill. |
| `vulnhunter-fix/` | The `/vulnhunter-fix` remediation skill and its Python helpers. |
| `vulnhunt-fix-verify/` | The standalone read-only fix-verification skill. |
| `skills/` | Shared skills (runtime-provisioner). |
| `agents/` | The harness-neutral operator agent definition. |
| `harnesses/` | Per-harness bindings (`env.sh`, `host.sh`, `install.sh`, agent definitions). |
| `vh/` | The deterministic operator CLI. |
| `vulnhunter_common/` | The shared contract package: environment registry, scan-manifest schema, host-command contract, receipts, coordinate gate. |
| `vulnhunter-agent/` | Config-driven headless runtime wrapper that runs scans and files GitHub issues. |
| `harness/` | Batch scanning and benchmarking tooling. |
| `toolbox/` | Toolbox layer manifest (tools, version pins, licenses) for PoC runtimes. |
| `docs/` | Configuration reference and per-harness guides. |

## Requirements

- An agent harness with a skills directory and subagent support, and a
  capable reasoning model. **You supply your own model access.**
- Python 3.12+ for `vh`, the headless runtime, and the benchmark
  harness.
- `git`; the fix pipeline additionally uses the GitHub CLI (`gh`).
- Docker (or an equivalent container runtime) for containerized PoC
  runtimes.

## Credits

VulnHunter was created by **Capital One** and open-sourced under
Apache-2.0 ([upstream](https://github.com/capitalone/VulnHunter)). The
harness-portability layer — the environment contract, the `vh` CLI, the
operator skill, the executable-PoC and measured-impact phases, and the
fix pipeline — comes from **Neal Bridges'**
[fork](https://github.com/nealbridges/VulnHunter). This repository
carries both forward: the multi-harness bindings, blind verification,
the coordinate gate, deterministic reproduction, reproducibility
receipts, and SARIF/CVSS reporting. See [NOTICE](NOTICE).

## License

Distributed under the terms of the Apache License, Version 2.0. See
[LICENSE](LICENSE) for details. Security reports: see
[SECURITY.md](SECURITY.md). Contributing: see
[CONTRIBUTING.md](CONTRIBUTING.md).
