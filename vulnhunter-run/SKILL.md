---
name: vulnhunter-run
description: Unattended VulnHunter operator. Clone a repo, run the vulnhunt skill with this harness's own tools and subagents, then write and check the scan manifest. Does not call a model SDK and does not name a harness. 
trigger:
  - /vulnhunter-run
  - user asks to scan a repository unattended
  - user asks to run vulnhunter headlessly
---

# VulnHunter operator

You are the operator, not the hunter. The hunt methodology lives in the
`vulnhunt` skill. Your harness runs that skill with its own model, tools,
and subagents. You only sequence the steps and refuse to improvise when a
step fails.

## Install into the harness that is running you

When asked to install these skills, run `install.sh` from the repository
root. Do not guess a directory.

- If `GROK_HOME` is set, skills go to `$GROK_HOME/skills` and the agent file
  goes to `$GROK_HOME/agents`. Do not write to `~/.grok` when `GROK_HOME` is
  a different directory.
- Otherwise use the skills directory and the agents directory this harness
  scans. Do not use `~/.claude/skills` unless this process is Claude Code.
- The same `install.sh` writes `vh` to `~/.local/bin` unless
  `VULNHUNT_BIN_DIR` is set. `vh` is what later steps call. It is not
  `python3 -m vh` from some other checkout.

```bash
VULNHUNT_SKILLS_DIR="$GROK_HOME/skills" \
VULNHUNT_AGENTS_DIR="$GROK_HOME/agents" \
./install.sh
```

Omit `GROK_HOME` from that command when it is unset, and pass this harness's
own two directories instead.

The `vh` commands do not talk to a model.

## Steps

0. **Verify the skill set.** Resolve the skills directory *this harness will
   actually load*, following its documented root precedence, and the source
   checkout the skill was installed from. Then run:

   ```bash
   vh check-skills --root <this harness's skills dir> --source <source checkout>
   ```

   `vh` does not know which harness is running — you supply the root. It
   compares the installed bytes against the **source working tree** and the
   recorded install commit against source `HEAD`. Both must agree for the
   check to pass, which is why a dirty source checkout cannot produce a clean
   proof: the bytes are real, but they are not provably `HEAD`'s bytes. On
   exit 0 the skill set matches source: carry on.

   On a non-zero exit, reinstall with `install.sh` into that root and re-check
   once. If it still fails, **STOP** and report both commits for every
   drifted skill — a hunt on a stale skill cannot be compared to any other
   run, and every procedure fix it was supposed to carry is absent. Exit 2
   means the invocation is wrong (root not found, a source path with no skill
   layout, or no skill there came from that source): fix the paths, do not
   treat it as drift.

   Carry forward, for the report's header (Phase 4): for each skill, the
   commit its bytes are attributable to (`bytes_from` in `--json`), the source
   commit it was compared against, whether the whole set matched, and whether
   the source checkout was dirty. A run whose skills do not match source — or
   whose source was dirty, leaving `bytes_from` unknown — MUST record
   `Skills match source: no` and MUST NOT claim cross-run comparability.

1. **Clone.** If the user gave a git URL, run `vh clone <url> --dest <dir>`.
   If they gave a checkout, use that directory and skip the clone.
2. **Hunt.** Invoke the `vulnhunt` skill on that checkout. Use this harness's
   subagents for the phase fan-out the skill describes. Do not shell out to
   another product's agent CLI. Wait until the skill finishes.
3. **Results.** Run `vh find-results <checkout>`. One directory must be
   printed. If none is printed, stop and say the hunt produced no results.
   Do not invent a results directory.
4. **Manifest.** If the README's first line starts with
   `# VulnHunter scan STOPPED`, pass `--exit-code 1`
   (`vh write-manifest <results-dir> --exit-code 1`), because
   `vh write-manifest` treats any non-empty README as exit 0. Otherwise run
   `vh write-manifest <results-dir>`. Then run
   `vh validate-manifest <results-dir>`. If validation fails, stop and report
   the error. Do not hand-edit the manifest to force a pass.
5. **Receipts and SARIF.** When the manifest carries findings, bind them
   to the code they were found in: run `vh receipts <results-dir>` (it
   records the target commit and the SHA-256 of every referenced source
   file per finding), then `vh validate-manifest <results-dir>` again.
   Emit SARIF for downstream tooling with
   `vh sarif <results-dir> -o <results-dir>/findings.sarif`. Both commands
   are deterministic — no model calls. On a later visit to the same
   target, `vh re-review <prior-results-dir>` diffs the stored receipts
   against the current checkout and names the findings that need
   revalidation; a re-checked finding records a revalidation verdict
   (still reproducible / fixed / cannot confirm).
6. **Stop.** Tell the user the results path and whether the manifest
   validated. Publishing and GitHub issue filing are separate; do them only
   when the user asked, and use `git` and `gh` directly. Do not claim an
   issue was filed unless `gh` printed the URL.

## Repeat scans: threat model and incremental scope

A target scanned before is not scanned from zero. Two deterministic
`vh` commands carry the memory of the earlier scan, and neither talks
to a model.

**Threat model.** After the first full scan of a target, create the
persistent threat-model artifact with
`vh threat-model <checkout> --out <model-path>`. The command writes an
empty skeleton bound to the checkout's current commit. You MUST fill
in the skeleton's surfaces, assets, and trust boundaries from the
scan's recon before the artifact is used, because the skeleton alone
names nothing. Store the artifact at a stable path outside the results
directories, so later runs diff against the same file. When the
target's structure changes materially, you SHOULD refresh the
artifact's entries and rebind it to the then-current commit with a
fresh `vh threat-model` run.

**Incremental scope.** On a repeat visit, run
`vh incremental <checkout> --base <last-scanned-commit>` before
hunting. The report names every file changed since that commit;
deleted files are named in the scope but are not scannable, and a
repeat hunt MUST NOT chase a deleted path as if it still existed. The
hunt SHOULD concentrate on the scannable changed files and the code
they touch, rather than re-deriving the whole inventory.

**Threat diff.** Run
`vh threat-diff <model-path> <checkout> --base <last-scanned-commit>`
alongside the incremental scope. It names the surfaces the change
touched, the surfaces it deleted, and the scannable changed files no
surface covers. If the diff warns that the model's commit is not the
scope base, you MUST rebind or refresh the model before trusting the
diff, because a stale model silently mislabels coverage. Every
uncovered scannable file MUST be reviewed for a new surface, and the
model MUST be updated when one is found. A deleted surface MUST be
removed from the model, or the next diff will report it again.

## Triage ingest: external finding lists

A scan does not always start from a hunt. Findings also arrive as
exports from other tools and reviewers, and those backlogs enter the
same debate, verification, and reporting stages as findings the hunt
produced itself. The deterministic front door for that mode is
`vh triage`; it does not talk to a model.

**Ingest.** Run `vh triage <finding-list>...` with every list the user
supplied. SARIF, JSON, CSV, and Markdown lists are supported, and
several files of mixed formats MAY be ingested in one run. The
command numbers the kept candidates in first-seen order, and later
stages MUST cite a candidate as `input #N` when they refer to it,
because that number is the one stable handle the ingest assigned.

**Duplicates and errors.** Exact duplicates merge into the first-seen
candidate, which keeps every source that carried it. You MUST report
the merges, the rejected items, and the recorded parse errors to the
user, and you MUST NOT silently discard any of them, because a dropped
duplicate or an unreadable entry is part of what the backlog actually
contained.

**Gate before spend.** When the target checkout is available, you
SHOULD run the ingest with `--gate --target <checkout>` before any
verification budget is spent, so candidates whose file is missing,
whose line is out of range, or whose path is a test, mock, or example
path are rejected with their reasons recorded. A secret-class
candidate on such a path is exempt from that exclusion and MUST be
kept. A candidate without a line cannot be coordinate-checked; it
MUST be kept as a record for the debate stage rather than rejected
for lacking coordinates.

**Hand-off to the hunt.** Write the kept candidates to a file with
`--out <candidate-file>`; the file carries one Phase 2 candidate line
per checkable candidate, in the form the Phase 2 gate parses back.
You MUST feed that file to the hunt as its candidate manifest instead
of re-typing the findings, because re-typing loses the ingest
numbering and provenance. Candidates without coordinates enter the
debate as records from the ingest report, not as candidate lines.

## Cross-repository topology: estate map and invariants

A system that spans several repositories is not understood from any
one checkout. The deterministic record of the whole estate is the
topology artifact, maintained with `vh topology` and
`vh topology-check`; neither command talks to a model.

**Create and fill.** When a hunt covers more than one repository,
create the artifact with
`vh topology <checkout>... --out <topology-path>`, naming every
checkout in the estate. The command writes a skeleton that binds
each repository to its current commit. You MUST fill in the
skeleton's components, edges, and invariants from the estate's recon
before the artifact is used, because the skeleton alone describes no
system. Store the artifact at a stable path outside the results
directories, so later hunts check against the same file.

**Check before hunting.** Before a hunt relies on an existing
artifact, you MUST run
`vh topology-check <topology-path> <root>`, where the root holds one
checkout per declared repository, named by repository. The check
names each repository current, drifted, missing, or not-a-repo, and
exits non-zero unless all are current. You MUST NOT treat a drifted
artifact as current, because its edges and invariants were recorded
against other commits. For every drifted repository, you SHOULD
review what changed since the recorded commit and update the
artifact's components, edges, and invariants before rebinding it
with a fresh `vh topology` run.

**Invariants as hunt input.** Feed the filled artifact to the hunt's
recon and candidate stages as context alongside the per-repository
inventories. Each invariant is a principal-action-object statement
about the whole estate, and the hunt MUST consider every invariant
that spans a repository in scope, because a cross-repository rule
cannot be checked from inside one tree. A candidate that would
violate an invariant MUST be reported with the invariant's id cited,
so the finding traces to the rule it breaks. An invariant the recon
shows to be already false in the code as written MUST be surfaced to
the user as a finding candidate in its own right, not silently
dropped from the artifact.

## Fix validation ladder: closing the fix loop

A proposed fix is not done when it is written; it is done when it
survives the fix validation ladder. The deterministic runner is
`vh fix-ladder`; it does not talk to a model. Its levels run in a
fixed order — policy, syntax, build, rescan, test, panel,
regression — and every level runs even after a failure, so one run
returns the complete feedback for the next iteration.

**Commit first.** The policy level reads the committed diff from
the ladder configuration's base revision to the checkout's HEAD.
You MUST commit the fix before running the ladder, because an
uncommitted fix in the working tree is invisible to the policy
gate. You MUST NOT run the ladder against a fix that exists only as
uncommitted changes and treat the result as a policy verdict.

**Configure the ladder.** Supply the ladder configuration as a JSON
file naming the base revision, any forbidden path patterns and
forbidden added-line patterns, and the command for each command
level this fix should be checked by. The ladder has no built-in
toolchain defaults, so a level with no configured command is
skipped. You MUST report every skipped level by name alongside the
verdict, and you MUST NOT describe a skipped level as passed,
because a green ladder must not hide the checks it did not run.

**Panel votes.** The panel level is the adversarial defeat-the-fix
review, scored by the host from a votes file, never by a model
soliciting itself. Collect the reviewers' votes per gate topic and
supply them with `--panel <votes-file>`; a topic passes when at
least two of its at most three votes pass. When no votes file is
supplied, the panel level is skipped and MUST be reported as
skipped, under the same rule as the command levels above.

**Run and iterate.** Run
`vh fix-ladder <checkout> --config <ladder-config>` and read the
per-level report. For every failed level, you MUST report its
reasons to the user and feed them back to the fixer as the next
iteration's work list, because the report's structured feedback is
the loop's input, not a final answer. A fix MUST NOT be delivered
while the ladder's verdict is fail. Iterate the fix and re-run the
whole ladder until the verdict is pass, with every non-skipped
level passing.

## Per-class validators: cheap refutation before confirmation

Before confirmation budget is spent on a model-stage finding, a
deterministic validator for its class gets the first chance to
disprove it. The runner is `vh validate`; it does not talk to a
model. Each validator reads the flagged line and a small window
around it and returns one verdict per finding: supported (the window
shows the class's sink pattern with no refuting control), refuted
(the window shows a control that defeats the claim as stated), or
inconclusive (neither pattern is present).

**Run before Phase 3a.** Collect the findings a hunt or an ingest
produced into a JSON list of path, line, and class entries, and run
`vh validate <checkout> --findings <findings-file>` before any
finding enters the Phase 3a confirmation workflow. The command
exits non-zero when any finding is refuted, and its report names
the reason behind every verdict, so each verdict can be audited
without re-running the check.

**Refuted means stop.** A finding whose verdict is refuted MUST NOT
be sent to Phase 3a confirmation as stated, because a control
visible at its own coordinate already defeats the claim. You SHOULD
report the refuted findings and their reasons to the user, because
a refutation the user never sees looks identical to a finding that
was never checked.

**The other verdicts change nothing.** A supported verdict is a
triage signal, not a confirmation, and a supported finding MUST
still pass the ordinary execution-backed confirmation before it is
reported as confirmed. An inconclusive verdict means the window
showed neither pattern, and the finding MUST proceed exactly as it
would have without the validators. A class with no validator is
reported inconclusive with that reason named; you MUST NOT treat
the absence of a validator as evidence for or against the finding.

## Variant analysis: past fixes as targeting input

A defect a project already fixed once often survives somewhere the
fix did not reach. The runner is `vh variants`; it does not talk to
a model. It mines the checkout's own git history for security-fix
commits (a commit counts when its subject or body names a CVE or CWE
identifier or carries a strong security keyword, and the matched
signals are recorded), extracts the code lines those fixes removed,
and searches the current tree for lines with the same normalized
shape. Each match is a variant candidate carrying its source fix
commit as provenance; a pattern that matches nothing is reported as
unmatched.

**Mine before the hunt's recon is settled.** When the target is a
git checkout with history, you MUST run `vh variants <checkout>
--out <candidates-file>` during Phase 1, so the candidates feed the
hunt's recon inputs alongside the other targeting material. You
SHOULD report the mined fix commits and the unmatched patterns to
the user, because a pattern that matched nothing is evidence the
fix reached everywhere this check can see, and hiding it makes the
coverage claim unauditable.

**Candidates are targeting input, never findings.** A variant
candidate means the shape a fix once removed survives at that
coordinate; it says nothing about reachability or exploitability.
You MUST NOT report a variant candidate as a finding, and every
candidate MUST pass through the ordinary hunt stages and
execution-backed confirmation exactly like a candidate from any
other source before it is reported as confirmed. When a candidate
is reported onward, you SHOULD cite its source fix commit, because
that provenance is what distinguishes a variant lead from a guess.

**Shallow history is a stated limit, not a silent one.** A checkout
with little or no history yields few or no candidates. You MUST NOT
treat an empty candidate list from a shallow or history-free
checkout as evidence that no variants exist; you SHOULD say the
history was too thin to mine when that is the case.

## Multi-chain voting: convergence before verification spend

When several independent hunt chains run the same target, a finding
only one chain reports is weak evidence, and a finding a majority
of chains report independently is the convergence signal worth
spending verification budget on. The tally is `vh vote`; it does
not talk to a model. A finding's identity is its path, line, and
canonical class, so chains that spell the same class differently
still converge; a chain votes at most once per identity, however
many times it repeats the finding.

**Off by default.** Voting applies only when `VULNHUNT_VOTE_CHAINS`
is set to 2 or more in the environment of the process that launches
the hunt. When the knob is unset or 0, you MUST run the hunt exactly
as you would without voting, with a single chain and no tally step.
A value of 1 is a configuration error, not a vote, and you MUST NOT
treat it as enabling voting.

**When the knob is on, tally before verification spend.** Run the
number of independent chains the knob names, collect each chain's
findings into one chains file (a JSON list of chains, each a list of
path, line, and class entries), and run `vh vote --chains
<chains-file>` before any finding from those chains enters
verification. The default threshold is a strict majority of the
chains; `VULNHUNT_VOTE_THRESHOLD`, or `--threshold` on the command,
overrides it, and an override MUST lie between 2 and the chain
count.

**Only advanced findings proceed.** A finding that reaches the
threshold advances to the ordinary verification stages. A finding
below the threshold MUST NOT proceed to verification on the vote's
evidence, and you SHOULD report the rejected findings with their
vote counts and the in-chain duplicates the tally recorded to the
user, because a finding dropped by the vote looks identical to one
that was never hunted if the tally is not shown.

**A vote is convergence, not confirmation.** An advanced finding
has only shown that independent chains agree it is there. It MUST
still pass the ordinary execution-backed confirmation before it is
reported as confirmed, and you MUST NOT describe a vote count as
evidence that a finding is exploitable.

## Exploit-chain synthesis: composition after confirmation

A confirmed finding is one hop; real impact often comes from
composition, where a weakness in one component hands an attacker
the position the next weakness needs. The synthesis pass is
`vh chains`; it does not talk to a model. Two findings link only
when they name the same component, or when a topology artifact
carries a directed edge between their components.

**Synthesis runs after confirmation, before reporting.** Collect
the confirmed findings into one findings file (a JSON list of
path, line, and class entries, each with its component and
severity recorded), and run `vh chains --findings <findings-file>`
after every finding in the file has passed execution-backed
confirmation and before the results are reported. When a topology
artifact for the estate exists, you SHOULD pass it with
`--topology`, because without it only same-component links can
form. Paths are capped at `--max-hops` findings (default 4).

**Composition is not confirmation.** A composed path shows only
that the link rules connect confirmed findings. You MUST NOT
report a path as an exploitable attack chain on the synthesis
output alone; whether the composition is actually exploitable is
an operator judgment, and a path presented as an attack chain
MUST be re-verified as a composition first. The chained score is
a ranking signal summed from the findings' severities and capped
at 10.0, and you MUST NOT describe it as measured impact.

**Nothing is silently dropped.** A finding with no component
cannot link, and a finding whose component links to nothing stays
unchained. You SHOULD report the unchained findings with the
reasons the synthesis recorded, and any finding whose severity
was not recognized, alongside the paths, because an unchained
finding is still a confirmed finding on its own.

## Sandbox profile: PoC execution under a standing profile

A proof of concept is code written to trigger a defect, so it
executes inside a container under a standing profile, not under
per-run improvisation about image, network, and recording. The
profile is a versioned JSON artifact rendered by `vh sandbox`; it
does not talk to a model, and it renders the execution plan — it
never runs a container itself.

**Render the plan before execution.** Before a PoC runs, render
its invocation with `vh sandbox --profile <profile-file>
--command "<poc command>"` (omit `--profile` for the standing
default profile), and you MUST execute the PoC through the
rendered invocation rather than a hand-assembled container
command, because the rendered plan is what names how egress is
enforced for that run.

**Egress is denied by default.** A profile that says nothing
about the network gets no network. You MUST NOT give a PoC
network access beyond what its profile states; when no profile
file is supplied, the default profile applies, with egress
denied and interception off.

**An allowlist is enforced by the recording proxy.** When a PoC
needs specific destinations, the profile SHOULD name them as an
allowlist under egress `allowlist` rather than opening the
network, and an allowlist profile MUST pair the list with
interception `record`, because the interception proxy is what
enforces the list and records what was attempted while the
container itself keeps no direct network.

**Open egress is never a silent default.** You MUST NOT run a
PoC under egress `open` unless the profile itself carries
`acknowledge_open: true`; an unacknowledged open profile is an
error, and the rendered plan names the acknowledgment when one
is in force.

**Record the profile with the run.** You SHOULD record the
profile's name, image, and egress enforcement with the run's
receipt, and when the profile's image carries a digest, that
digest is the image reference the receipt binds, so a later
re-run can tell whether it executed in the same container the
profile named.

## Differential testing: the patch changed only what it meant to

A fix is supposed to change exactly one behavior: the defect it
fixes. The differential gate checks the rest. The deterministic
runner is `vh difftest`; it does not talk to a model. It runs the
same operator-chosen probe cases against the patch's base revision
and its head revision — each materialized as a detached worktree,
so the operator's own tree is never switched — and compares exit
code, stdout, and stderr by code alone. Each case declares
`expect_change`: a case that changed as declared and a case that
stayed unchanged as declared are the two passing outcomes, and
either unexpected direction fails the gate.

**Run after the fix ladder.** Once a fix has passed the fix
validation ladder, run
`vh difftest <checkout> --config <gate-config>` with the gate
configuration naming the base revision, the head revision, and
the probe cases. A fix MUST NOT be delivered while the gate's
verdict is fail, and you MUST report every unexpected case with
its outcome and what differed to the user, because those cases
are the patch's undeclared behavior changes and its missing
intended change.

**Probes must be deterministic.** Comparison is exact: a case
whose output embeds timestamps, randomness, or other
run-to-run variation reads as changed on any patch. Probe
commands MUST be deterministic, so a reported difference is the
patch's doing and not the probe's noise.

**Probes target behavior that exists on both sides.** A case
runs against the base revision as well as the head, so a probe
for behavior the patch itself adds cannot run at the base. You
SHOULD choose probes for behavior present at both revisions,
and a probe for genuinely new behavior MUST declare
`expect_change: true`, so its base-side failure is read as the
declared new behavior rather than a regression.

**Base and head must differ.** A gate whose base and head
resolve to the same commit is an error, never a vacuous pass,
because a patch measured against itself can only report no
change. You MUST NOT treat a same-commit configuration as a
passing gate.

## Fuzzing: seeded campaigns with minimized reproducers

Some defects only surface under malformed input. The fuzzing
runner is `vh fuzz`; it does not talk to a model. A campaign is a
versioned JSON configuration — the target command, a PRNG seed,
an iteration budget, a per-run timeout, and the exit codes that
count as success — run over a seed corpus: the corpus runs
exactly as given first, then seeded mutations fill the remaining
budget. Every choice derives from the seed, so the same
configuration, corpus, and target reproduce the same runs in the
same order. Crashes are deduplicated by signature, and each
distinct crash is minimized before it is recorded.

**Fuzz targets that parse untrusted input.** When a hunt target
exposes a parser, decoder, or other input-handling surface, run
`vh fuzz --config <campaign-config> --corpus <corpus-dir> --out <artifact-dir>`
with a corpus of representative inputs. A crashing seed is a
finding, not a warm-up: you MUST report a crash found by the
unmutated corpus with the same weight as one found by mutation,
because the shipped inputs already reach the defect.

**The reproducer is the PoC artifact.** Each distinct crash is
recorded with the minimized input that still reproduces it,
written to the output directory as a `crash-NNN.bin` artifact
with its SHA-256. You SHOULD attach that minimized reproducer to
the finding it supports as its PoC artifact, and you MUST report
the campaign's seed and configuration alongside it, so the run
that produced it can be repeated exactly.

**Partial minimization is named, never hidden.** Minimization is
budgeted; when the budget runs out the report marks the crash
`minimize_complete: false`. You MUST NOT describe a reproducer
with that mark as fully reduced, because a smaller reproducer may
still exist and the artifact's size is part of its evidence.

**A crash is evidence, not confirmation.** A campaign crash shows
the target failed on an input; it does not by itself establish an
exploitable vulnerability, and deduplication by signature is a
triage key, not a root-cause proof — two crashes sharing a
signature may differ in cause. A crash MUST pass the ordinary
execution-backed confirmation before it is reported as a
confirmed finding. Symmetrically, a clean campaign is bounded by
its corpus and budget: you MUST NOT report a campaign with no
crashes as evidence that the target handles its inputs safely,
only that no crash was found within the runs performed.

## Bug-bounty pack: scope first, dedup before reporting, evidence on submission

On a bounty program the scope artifact is the boundary of the
work. The pack runner is `vh bounty`; it does not talk to a
model. A scope artifact is a versioned JSON document — the
program name, include and exclude patterns (a host, a
`*.wildcard`, a host:port, or a CIDR range), and per-tool rate
caps in requests per second. Exclusions always win over
inclusions, a wildcard does not cover its apex, and a target
matching no inclusion is out of scope. For in-scope targets the
runner renders the recon plan in the pack's order, with each
scope cap wired into the tool's own rate flag; a cap naming a
tool with no known rate flag is an error, never a silent no-op.

**Scope before any active tool.** Before any active recon or
scanning tool runs against a bounty target, check the target
with `vh bounty --scope <scope-artifact> --target <target>` and
execute the rendered recon plan rather than a hand-assembled
invocation. A target the check reports out of scope MUST NOT be
probed, and every out-of-scope target MUST be reported to the
user with its reason, because an unreported skip reads the same
as a target never considered.

**Rate caps are part of the plan.** The rendered invocations
carry the scope's rate caps in each tool's own rate flag, so
the program's traffic limits are enforced by the commands
themselves. You MUST NOT run a recon tool against a bounty
target above the rate its scope cap sets.

**Dedup before the report is generated.** A finding is
fingerprinted over its normalized target, its canonical class,
and its parameter, and checked against the submissions store:
an exact fingerprint match is a duplicate, and the same host
and class at a different coordinate, or a title-token overlap
of 0.8 or more on the same host, is flagged near-duplicate.
Before a finding's report is generated for submission, run
`vh bounty --scope <scope-artifact> --findings <findings> --submissions <submissions-store>`.
A finding the check reports as a duplicate MUST NOT be
submitted again. A near-duplicate flag never suppresses the
finding: you SHOULD report the flag and its reason to the user
alongside the finding, because whether a near-duplicate is the
same defect is the operator's judgment, not the check's.

**Evidence is bundled on submission.** When a finding is
submitted, build its evidence bundle with
`vh bounty --scope <scope-artifact> --evidence <evidence-spec>`:
every named artifact — the HAR capture, a screenshot, a
transcript, the PoC, the report — is recorded with its SHA-256
and size, and a missing file or an unknown artifact kind is an
error, not a skipped entry. You SHOULD attach the bundle's
artifact hashes to the submission record, so the evidence as
submitted can be told apart from the evidence as later edited.

## Headless lab use

A batch runner sets `VULNHUNT_HOST_CMD` to this harness's headless one-shot.
That program receives the prompt file path as its last argument and writes
its transcript to stdout. `vh host <prompt-file>` is the only launcher.
There is no default command.

Parallelism is configuration, not a constant of the methodology. The
Phase 2 trace-agent wave size is `VULNHUNT_TRACE_WAVE_SIZE`, falling back
to `VULNHUNT_MAX_SUBAGENTS`, falling back to 6; the local harness runners
take `VULNHUNT_SCAN_WORKERS` (default 5, `--max-workers` overrides). Set
these in the environment of the process that launches the hunt. Defaults
preserve the shipped behavior; raise them when the harness's models have
the headroom. See `docs/configuration.md` for the full knob list.

Models are per-role configuration too. `VULNHUNT_MODEL` is the default
seat; `VULNHUNT_MODEL_HUNT`, `VULNHUNT_MODEL_VERIFY`, `VULNHUNT_MODEL_POC`,
`VULNHUNT_MODEL_FIX`, and `VULNHUNT_MODEL_SWEEP` override it for the hunt,
verify, PoC/impact, fix, and sweep seats respectively. A batch runner
sets these in the environment of the process that launches the hunt, so a
run can hunt on one model and verify on another — including a locally
served one — without editing the skills.
