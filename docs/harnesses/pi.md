# Running VulnHunter under Pi

The Pi binding runs VulnHunter under Pi (the `pi` coding agent). Pi is
a minimal, extensible harness: it has skills and a print mode, and
deliberately no built-in subagents — the hunt's orchestration runs in
the Pi session itself, and role seats are per-invocation model choices.

## Install

Prerequisites: Pi installed (`pi` on PATH; Node.js 22.19+), `git`, and
Python 3.12+.

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/pi/install.sh
```

| Destination | Contents |
|---|---|
| `~/.pi/agent/skills/` | The skills (`vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills). Pi discovers `SKILL.md` directories under its agent directory's `skills/` root. |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

Pi has no agent-definition file format, so the binding installs skills
only (`VULNHUNT_AGENTS_DIR` stays unset). If you relocated Pi's agent
directory with `PI_CODING_AGENT_DIR` or `--agent-dir`, set
`VULNHUNT_SKILLS_DIR` to `<agent-dir>/skills` before installing.
Verify with:

```bash
vh check-skills --root ~/.pi/agent/skills --source <path-to-this-checkout>
```

## Running a hunt

Interactively: open the target repository in Pi and invoke the
`vulnhunter-run` operator skill (or `/skill:vulnhunt`). Pi loads
`AGENTS.md` context files from the working directory and its parents.

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/pi/host.sh`. The contract appends the prompt **file** path;
Pi's print mode takes the prompt as a **text** argument and writes the
final assistant text to stdout, so the wrapper reads the file:

```bash
source harnesses/pi/env.sh
vh host <prompt-file>
```

The wrapper runs `pi --print --no-session [--model "$VULNHUNT_MODEL"] "<prompt text>"`.
`--no-session` keeps batch runs from persisting session state. For
structured output instead of final text, drive Pi with `--mode json`
directly (JSONL events on stdout) — the wrapper intentionally stays
with the transcript-shaped print mode the contract expects.

Project trust: Pi loads project-local configuration (`.pi/`) only for
trusted projects. A hunt against an untrusted checkout runs without
that checkout's Pi configuration; pass `--approve` yourself for a
one-off run only when you intend to trust it.

## Model seats

Pi selects a model per invocation (`--model <provider/id>` or a fuzzy
id/name, with an optional `:thinking` suffix), so the seats map
directly: set `VULNHUNT_MODEL` for the default seat and
`VULNHUNT_MODEL_HUNT` / `_VERIFY` / `_POC` / `_FIX` / `_SWEEP` for the
role seats; each phase's launcher exports its seat variable as
`VULNHUNT_MODEL` for the wrapper. Unset, Pi's configured default
(`defaultProvider` / `defaultModel` in `~/.pi/agent/settings.json`)
runs.

Custom providers and models — including locally served models and
OpenAI-compatible endpoints such as a GLM seat — are declared in
`~/.pi/agent/models.json`:

```json
{
  "providers": {
    "lab": {
      "baseUrl": "http://localhost:8080/v1",
      "api": "openai-completions",
      "apiKey": "$LAB_API_KEY",
      "models": [{ "id": "glm-5.3" }, { "id": "glm-5.3-flash" }]
    }
  }
}
```

With a provider like that, the seat mapping mirrors the reference
binding: `lab/glm-5.3` for hunt/verify/PoC/fix, `lab/glm-5.3-flash`
for the sweep seat, and the strongest available model for final
adjudication.
