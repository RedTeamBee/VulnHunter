# Running VulnHunter under Codex

The Codex binding runs VulnHunter under OpenAI's Codex CLI, using its
non-interactive `codex exec` mode for headless work.

## Install

Prerequisites: the Codex CLI installed and signed in (or configured
with a custom provider), `git`, and Python 3.12+.

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/codex/install.sh
```

| Destination | Contents |
|---|---|
| `~/.codex/skills/` | The skills (`vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills). |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

Codex takes no agent-definition files from this installer: the binding
installs skills only, and the hunt's orchestration runs in the Codex
session itself. Verify with:

```bash
vh check-skills --root ~/.codex/skills --source <path-to-this-checkout>
```

## Running a hunt

Interactively: open the target repository in Codex and invoke the
`vulnhunter-run` operator skill (or run `/vulnhunt` directly). Codex
loads `AGENTS.md` files in the target as project instructions; the
skills carry the methodology.

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/codex/host.sh`. The contract appends the prompt **file**
path; `codex exec` takes the prompt as a **text** argument, so the
wrapper reads the file:

```bash
source harnesses/codex/env.sh
vh host <prompt-file>
```

The wrapper runs
`codex exec --sandbox "$VULNHUNT_CODEX_SANDBOX" --skip-git-repo-check [-m "$VULNHUNT_MODEL"] "<prompt text>"`.

## Sandbox policy

`VULNHUNT_CODEX_SANDBOX` selects the exec sandbox:

| Value | Use |
|---|---|
| `workspace-write` (default) | Normal hunts: the run can write the results directory, PoCs, and exploit tests into the target checkout. |
| `read-only` | Review runs: the hunt reports but cannot modify the target. PoC execution that needs to write or run code is limited accordingly — treat read-only runs as analysis, not proof. |
| `danger-full-access` | Only on machines dedicated to the purpose; the run executes without a sandbox. |

## Model seats

`codex exec -m` takes the model per invocation, so the seats map
directly: set `VULNHUNT_MODEL` for the default seat and
`VULNHUNT_MODEL_HUNT` / `_VERIFY` / `_POC` / `_FIX` / `_SWEEP` for the
role seats; a phase launched through `vh host` uses the seat variable
its launcher exports.

Seats can be Codex's native models or any model your Codex
configuration provides. A custom OpenAI-compatible provider is declared
in `~/.codex/config.toml`; for example, a GLM seat through the Z.AI
coding-plan endpoint:

```toml
model_provider = "ZAI"
model = "glm-5.3"

[model_providers.ZAI]
name = "ZAI"
base_url = "https://api.z.ai/api/v1"
env_key = "ZAI_CODING_PLAN_API_KEY"
wire_api = "responses"
```

With that configuration, `glm-5.3` serves the hunt/verify/PoC/fix
seats and `glm-5.4` is the natural deep seat — the same seat mapping
the ZCode reference binding uses.
