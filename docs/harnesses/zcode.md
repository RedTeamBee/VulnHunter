# Running VulnHunter under ZCode

ZCode is VulnHunter's reference harness binding: the binding the
methodology is developed and regression-tested against. This page covers
installing the binding, what it installs, running hunts interactively and
headlessly, the model seats, and using ZCode Automations for recurring
review.

## Install

Prerequisites: ZCode installed and signed in, `git`, and Python 3.12+
(for the `vh` CLI's bundled environment and the fix pipeline).

```bash
git clone https://github.com/RedTeamBee/VulnHunter.git
cd VulnHunter
harnesses/zcode/install.sh
```

The binding's installer sources `harnesses/zcode/env.sh` (ZCode's
defaults for the environment contract), runs the core installer, and
then installs the role subagents. What lands where:

| Destination | Contents |
|---|---|
| `~/.zcode/skills/` | The skills: `vulnhunt`, `vulnhunter-run`, `vulnhunter-fix`, `vulnhunt-fix-verify`, `runtime-provisioner`, and the sweep skills. ZCode discovers skills under `~/.zcode/skills` (its first user-level root). |
| `~/.zcode/agents/` | Agent definitions: the `vulnhunter` operator agent (from the core installer) plus the binding's role subagents — `vulnhunt-hunter`, `vulnhunt-verifier`, `vulnhunt-builder`, `vulnhunt-sweeper`. Manually added files appear in Settings → Subagents as the **Installed** group. |
| `~/.local/bin/vh` | The `vh` operator CLI (override with `VULNHUNT_BIN_DIR`). |

Override any destination by setting the contract variables before
running the installer (`VULNHUNT_SKILLS_DIR`, `VULNHUNT_AGENTS_DIR`,
`VULNHUNT_BIN_DIR`).

### Verify the install

```bash
zcode skills list   # the vulnhunt* skills appear
vh check-skills --root ~/.zcode/skills --source <path-to-this-checkout>
```

`vh check-skills` compares the installed bytes against the source
checkout and the recorded install commit; the operator skill runs it as
Step 0 of every unattended run and stops on drift. In the app,
Settings → Subagents lists the four role subagents as Installed.

## Running a hunt

Interactively: open the target repository in ZCode and invoke the
`vulnhunter` agent (or the `vulnhunter-run` skill for the unattended
operator flow). The operator clones the target, runs the `vulnhunt`
skill with ZCode's own subagents for the phase fan-out, and writes and
validates the scan manifest.

Headlessly: the binding sets `VULNHUNT_HOST_CMD` to
`harnesses/zcode/host.sh`. The contract appends the prompt **file** path
as the last argument; ZCode's headless mode (`zcode -p`) takes the
prompt as **text**, so the wrapper reads the file and passes its
contents:

```bash
source harnesses/zcode/env.sh
vh host <prompt-file>
```

The wrapper runs `zcode -p "<prompt text>" --mode "$VULNHUNT_ZCODE_MODE"`.
Modes are ZCode's permission modes — `build`, `edit`, `plan`, `yolo`,
`guarded`. The headless default is `yolo`; set
`VULNHUNT_ZCODE_MODE=plan` for read-only review runs (plan mode does not
edit), which is the right setting when the hunt only reports.

## Model seats

Each phase runs on a role seat. The seat variables fall back to
`VULNHUNT_MODEL`; the binding pins the seats in the role subagents'
frontmatter, which is where ZCode reads a subagent's model from:

| Seat | Variable | Binding default | Used by |
|---|---|---|---|
| Hunt | `VULNHUNT_MODEL_HUNT` | GLM-5.3 | `vulnhunt-hunter` — Phase 1/2 trace agents |
| Verify | `VULNHUNT_MODEL_VERIFY` | GLM-5.3 | `vulnhunt-verifier` — Phase 2b blind verification |
| PoC | `VULNHUNT_MODEL_POC` | GLM-5.3 | `vulnhunt-builder` — Phase 3a/3b |
| Fix | `VULNHUNT_MODEL_FIX` | GLM-5.3 | `vulnhunt-builder` — Phase 3c and the fix pipeline |
| Sweep | `VULNHUNT_MODEL_SWEEP` | GLM-5.3-Flash | `vulnhunt-sweeper` — Phase 3d sibling sweep |

ZCode's CLI takes no `--model` flag at this version: the main session's
model is the one selected in ZCode, and subagents follow their pinned
frontmatter model (or inherit the session model when unpinned). A
stronger model — GLM-5.4, for example — makes a good deep seat for final
adjudication of contested verdicts: pin it on the verifier for a
re-verification round, or select it for the operator session.

The sweeper is deliberately read-only (its definition allows only Read,
Grep, and Glob) and runs on the Flash seat: sweeping is breadth work.
ZCode subagents cannot dispatch subagents of their own, so the operator
session remains the orchestrator — the role subagents are leaf workers.

## Automations: recurring review

ZCode Automations (the **Automations** page in the sidebar) run
instructions on a schedule or when spare capacity exists. Two patterns
fit VulnHunter:

**Scheduled rotation.** Create one scheduled task per repository in the
rotation, with instructions to run the `vulnhunter-run` operator flow
against that project and report the results directory and manifest
status. Each task carries its own project (fixed at creation),
permission mode, model, and reasoning level — use `plan`-equivalent
read-only settings for report-only rotations, and a fix-capable mode
only where the task is expected to open fix work. Notes from the
platform: at most 20 scheduled task definitions exist across local
projects; tasks run locally, so the machine must be awake with ZCode
running; a trigger missed by five minutes or more is marked **Skipped**
and recurring tasks proceed to the next occurrence.

**Idle-time tasks.** For scans that should happen when capacity is
free rather than on a clock, idle-time tasks run in ZCode's off-peak
queue at no Coding Plan quota cost. Their constraints shape how to use
them: they require a signed-in Z.AI/BigModel Coding Plan in the desktop
app; they are one-off, with no guaranteed start time; each run has a
time limit, and a timed-out run fails rather than requeueing; and they
support foreground subagents only — background subagents are not
available, so a hunt's fan-out runs in the foreground. A full-repo hunt
fits when it can finish inside the run limit; larger targets belong on
the scheduled rotation.

## Full-access cautions

Unattended runs execute real code: PoCs run in their recorded runtime,
and fix work edits the target. Under Full access (or the `yolo` headless
mode), ZCode executes without asking for confirmation. Keep the blast
radius small:

- Run unattended hunts against a clone or a fully committed checkout, so
  anything a run changes is visible in `git status` and reversible.
- Treat the results directory as the audit record: the report, the PoCs,
  the reproduction counts, and the scan manifest (with its receipts) are
  what a run produced — review them before applying any fix.
- Prefer `plan` mode / read-only task settings for review-only work, and
  reserve edit-capable modes for runs whose fixes you intend to review
  as diffs.
