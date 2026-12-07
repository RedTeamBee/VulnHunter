# Running VulnHunter under Prime Agent

The Prime Agent binding runs VulnHunter under Prime Intellect's Prime
Agent, an open-source coding and research agent CLI.

## Install

Prerequisites: Prime Agent installed
(`curl -fsSL https://app.primeintellect.ai/prime-agent/install.sh | sh`),
`git`, and Python 3.12+.

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/prime-agent/install.sh
```

| Destination | Contents |
|---|---|
| `~/.prime/agent/skills/` | The skills (`vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills). Prime Agent discovers Agent Skills under its agent directory's `skills/` root. |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

Prime Agent keeps subagents as runtime state rather than on-disk
definition files, so the binding installs skills only
(`VULNHUNT_AGENTS_DIR` stays unset). If you relocated the agent
directory with `PRIME_AGENT_CODING_AGENT_DIR`, the binding's `env.sh`
follows it. Verify with:

```bash
vh check-skills --root ~/.prime/agent/skills --source <path-to-this-checkout>
```

## Running a hunt

Interactively: open the target repository with Prime Agent and invoke
the `vulnhunter-run` operator skill (or the `vulnhunt` skill
directly).

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/prime-agent/host.sh`. The contract appends the prompt
**file** path; Prime Agent's print mode takes the prompt as a **text**
argument, so the wrapper reads the file:

```bash
source harnesses/prime-agent/env.sh
vh host <prompt-file>
```

The wrapper runs `prime-agent -p "<prompt text>"`. Prime Agent also
offers an autonomous mode (`--autonomous`, with
`--autonomous-gate "<check>"` as the completion gate and
`--autonomous-max-turns` as the budget) for long-running work driven
directly, outside the `vh host` contract.

## Model seats

Prime Agent's model configuration lives in its agent directory:
`settings.json` holds `defaultProvider`, `defaultModel`, and
`subagentDefaultModel`; `models.json` declares custom providers
(`baseUrl`, an `api` type such as `openai-completions`,
`openai-responses`, `anthropic-messages`, or
`google-generative-ai`, an `apiKey`, and a `models` list). The
binding's host command passes no model flag — the configured defaults
run the hunt — so the seat mapping is a settings choice:

| Seat | Setting |
|---|---|
| Hunt / PoC / Fix | `defaultModel` — a capable coding model |
| Verify | The strongest reasoning model available, selected for the operator session or a re-verification round |
| Sweep | `subagentDefaultModel` — a fast model, since subagent fan-out is breadth work |

A GLM seat mapping mirroring the reference binding (GLM-5.3 for the
main seats, GLM-5.3-Flash for subagents, GLM-5.4 for adjudication) is
a `models.json` custom provider pointing at an OpenAI-compatible GLM
endpoint, with the three settings naming those models.

## Caution

Prime Agent is **not a sandbox** — it executes with the invoking
user's authority. Run unattended hunts against a clone or a fully
committed checkout, and review the results directory (report, PoCs,
scan manifest with its receipts) before applying any fix.
