# Harness bindings

VulnHunter's core is harness-neutral: the skills are portable prompt
files, the Python packages import no model SDK, and everything a harness
must supply is declared in one environment contract
(`vulnhunter_common/env.py`):

| Variable | What the harness supplies |
|---|---|
| `VULNHUNT_SKILLS_DIR` | The directory the harness scans for skills. |
| `VULNHUNT_AGENTS_DIR` | The directory the harness scans for agent definitions. |
| `VULNHUNT_BIN_DIR` | Where the installer writes the `vh` launcher (default `~/.local/bin`). |
| `VULNHUNT_HOST_CMD` | The harness's headless one-shot: the value is split into an argv prefix, the prompt file path is appended as the last argument, and the program writes its transcript to stdout. |
| `VULNHUNT_MODEL` | The default model seat (per-role seats: `VULNHUNT_MODEL_HUNT`, `_VERIFY`, `_POC`, `_FIX`, `_SWEEP`). |

A **binding** adapts that contract to one harness. Each binding lives in
its own directory here and contains:

- `env.sh` — the binding's defaults for the contract variables.
- `host.sh` — the headless host command implementing the
  `VULNHUNT_HOST_CMD` contract for that harness's CLI.
- `install.sh` — runs the core installer with the binding's environment,
  then installs any binding-specific agent definitions.
- `agents/` — subagent definitions in the harness's native format, when
  the harness has one.

## Bindings

| Directory | Harness | Status |
|---|---|---|
| [`zcode/`](zcode/) | ZCode | **Reference binding.** Docs: [docs/harnesses/zcode.md](../docs/harnesses/zcode.md). |
| [`codex/`](codex/) | Codex CLI | Supported. Docs: [docs/harnesses/codex.md](../docs/harnesses/codex.md). |
| [`pi/`](pi/) | Pi | Supported. Docs: [docs/harnesses/pi.md](../docs/harnesses/pi.md). |
| [`oh-my-pi/`](oh-my-pi/) | Oh My Pi | Supported. Docs: [docs/harnesses/oh-my-pi.md](../docs/harnesses/oh-my-pi.md). |
| [`deepseek/`](deepseek/) | DeepSeek Harness (`dsh`) | Supported. Docs: [docs/harnesses/deepseek.md](../docs/harnesses/deepseek.md). |
| [`prime-agent/`](prime-agent/) | Prime Agent | Supported. Docs: [docs/harnesses/prime-agent.md](../docs/harnesses/prime-agent.md). |

Bindings differ where the harnesses differ: a harness with no
agent-definition files (Pi, DeepSeek Harness, Prime Agent) leaves
`VULNHUNT_AGENTS_DIR` unset and installs skills only; a harness with
its own model-role system (Oh My Pi) expresses the seats through it.
New bindings are added as sibling directories with the same shape; the
core never names a harness.
