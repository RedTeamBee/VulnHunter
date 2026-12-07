# Running VulnHunter under Oh My Pi

The Oh My Pi binding runs VulnHunter under Oh My Pi (`omp`), the
batteries-included fork of Pi. Unlike Pi, Oh My Pi has first-class
subagents and a model-role system, and the binding uses both: role
agent definitions for the hunt seats, and Oh My Pi's `modelRoles` for
the seat-to-model mapping.

## Install

Prerequisites: Oh My Pi installed (`omp` on PATH), `git`, and
Python 3.12+.

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/oh-my-pi/install.sh
```

| Destination | Contents |
|---|---|
| `~/.omp/agent/skills/` | The skills (`vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills). |
| `~/.omp/agent/agents/` | Agent definitions: the `vulnhunter` operator agent (core installer) plus the binding's role agents — `vulnhunt-hunter`, `vulnhunt-verifier`, `vulnhunt-builder`, `vulnhunt-sweeper`. |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

With an Oh My Pi profile, the roots move to
`~/.omp/profiles/<name>/agent/`; set `VULNHUNT_SKILLS_DIR` and
`VULNHUNT_AGENTS_DIR` accordingly before installing. Verify with:

```bash
vh check-skills --root ~/.omp/agent/skills --source <path-to-this-checkout>
```

## Running a hunt

Interactively: open the target repository in Oh My Pi and invoke the
`vulnhunter-run` operator skill. The role agents are dispatched
through Oh My Pi's `task` tool; worktree isolation for subagents is
available upstream (`task.isolation.enabled`) and is off unless you
enable it.

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/oh-my-pi/host.sh`. The contract appends the prompt **file**
path; Oh My Pi's print mode takes the prompt as a **text** argument,
so the wrapper reads the file:

```bash
source harnesses/oh-my-pi/env.sh
vh host <prompt-file>
```

The wrapper runs `omp -p [--model "$VULNHUNT_MODEL"] "<prompt text>"`.
Unattended runs rely on Oh My Pi's approval configuration:
`tools.approvalMode` defaults to `yolo`; set it to a stricter mode in
`~/.omp/agent/config.yml` for review-only deployments. Print mode also
accepts `--max-time` and `--max-cost` caps when you drive `omp`
directly.

## Model seats: roles, not pins

Oh My Pi routes named **roles** to models in `config.yml`
(`modelRoles`), and agent definitions reference roles with `@role`.
The binding's agents use three roles:

| VulnHunter seat | Agent | Oh My Pi role |
|---|---|---|
| Hunt | `vulnhunt-hunter` | `@task` |
| Verify | `vulnhunt-verifier` | `@slow` |
| PoC + Fix | `vulnhunt-builder` | `@task` |
| Sweep | `vulnhunt-sweeper` | `@smol` |

Merge a role mapping into `~/.omp/agent/config.yml`. To run the
reference seat mapping (GLM seats through a custom provider), first
declare the provider in `~/.omp/agent/models.yml`:

```yaml
providers:
  zai:
    baseUrl: https://api.z.ai/api/v1
    api: openai-responses
    apiKey: ZAI_CODING_PLAN_API_KEY
    models:
      - id: glm-5.3
      - id: glm-5.3-flash
      - id: glm-5.4
```

then map the roles in `config.yml`:

```yaml
modelRoles:
  task: zai/glm-5.3
  slow: zai/glm-5.4
  smol: zai/glm-5.3-flash
```

Here the verifier gets the deep seat (GLM-5.4) and the sweeper the
fast one — the same mapping the ZCode reference binding expresses in
subagent frontmatter, in Oh My Pi's native form. Role values also
accept fallback lists and `@role` aliases, so a seat can fall back to
the session default (`task: "@default"`) when a provider is
unavailable.

The sweeper's definition restricts it to read tools (`read`, `grep`):
sweeping is breadth work and never edits.
