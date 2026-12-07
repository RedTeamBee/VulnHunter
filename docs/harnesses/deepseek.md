# Running VulnHunter under DeepSeek Harness

The DeepSeek binding runs VulnHunter under DeepSeek Harness (`dsh`),
DeepSeek's first-party agent harness. DeepSeek Harness is in developer
preview and iterates rapidly, with compatibility-breaking changes
expected between versions; this binding targets the current profile
and skills conventions.

## Install

Prerequisites: DeepSeek Harness installed (`dsh` on PATH; Node.js),
`git`, and Python 3.12+.

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/deepseek/install.sh
```

| Destination | Contents |
|---|---|
| `~/.dsh/skills/` | The skills (`vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills). DeepSeek Harness discovers `<name>/SKILL.md` bundles under its user skills root (`$DSH_HOME/skills` when `DSH_HOME` is set). |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

DeepSeek Harness has no agent-definition files — its native unit is
the **agent preset**, declared in Cordis patch layers — so the binding
installs skills only (`VULNHUNT_AGENTS_DIR` stays unset), and role
behavior is configured through presets and per-call options instead.
Verify with:

```bash
vh check-skills --root ~/.dsh/skills --source <path-to-this-checkout>
```

## Running a hunt

Interactively: start `dsh` (the `web` profile) in the target
repository and invoke the `vulnhunter-run` operator skill. Workspace
instruction files (`AGENTS.md` / `CLAUDE.md`) load as usual.

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/deepseek/host.sh`. The contract appends the prompt **file**
path; the `headless` profile takes the task as a **text** argument,
prints only the final text on stdout, and exits 0 on completion (1
otherwise), so the wrapper reads the file:

```bash
source harnesses/deepseek/env.sh
vh host <prompt-file>
```

The wrapper runs `dsh --profile headless "<task text>"`. Two
properties of the headless profile matter for automation:

- **Workspace**: the invoking directory is the workspace root (there
  is no `--cwd` flag), which is the directory `vh host` is run from —
  run it from the target checkout.
- **Permissions**: new sessions default to the `workspace-write`
  preset (mutations confined to the workspace and temp roots; reads
  and network are not confined). For review-only runs, select a
  read-only preset through `dsh`'s own `DSH_PERMISSION_MODE` variable
  or the `--permission-mode` flag on a direct invocation.

Credentials for headless runs resolve from the environment,
`$DSH_HOME/.credentials.yaml`, the invoking directory's `.env`, then
`$DSH_HOME/.env`; the DeepSeek API route reads `DEEPSEEK_API_KEY` by
default.

## Model seats

`dsh` has no `--model` flag. The default model for new sessions is the
profile's agent-default-model configuration — `{provider, model,
reasoningEffort}` in the profile's `cordis.patch.yml` (the Web UI's
Settings → Models writes the same layer) — and a subagent activation
can override provider, model, and reasoning effort per call. The
operator therefore maps VulnHunter's seats in the profile
configuration and in the activation options the orchestrator passes:

| Seat | Suggested route |
|---|---|
| Hunt | The profile default (e.g. `deepseek-flash` for breadth) |
| Verify | A stronger reasoning configuration (e.g. `deepseek-v4-pro`, reasoning effort `high`/`max`) |
| PoC + Fix | The profile default or the verify route, per finding value |
| Sweep | The fastest route available |

DeepSeek Harness is multi-provider: alongside DeepSeek's own models
it ships provider routes including `zai` (GLM). A GLM seat mapping
mirroring the reference binding — GLM-5.3 for hunt/verify/PoC/fix,
GLM-5.3-Flash for sweep, GLM-5.4 as the deep seat — is a provider
configuration choice in the same layer; the exact model ids are the
ones the `zai` route publishes.
