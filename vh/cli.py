"""Deterministic operator commands for a VulnHunter run.

The host harness runs the hunt. This module clones, writes and checks the
scan manifest, attaches and diffs reproducibility receipts, emits SARIF,
and launches whatever headless command that harness already uses. It does
not import a model SDK and it does not name a harness.

The manifest this module writes is a stub: it records the agent exit code
and schema shape, but never findings. Findings are populated by the
agent-side writer (vulnhunter-agent), which extracts them from the scan
README against the same schema.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from vulnhunter_common import (
    bounty,
    chains,
    coordinates,
    difftest,
    fixladder,
    fuzzing,
    gitops,
    hostcmd,
    incremental,
    manifest,
    receipts,
    sandbox,
    seeders,
    threat_model,
    topology,
    triage,
    validators,
    variants,
    voting,
)

from . import check_phase, sarif, scaffold, skill_check

_SCAN_ID = re.compile(r"^.+_VULNHUNT_RESULTS_.+$")
_EXIT_OK = {0, 1, 2, 3, 4}


def cmd_clone(args: argparse.Namespace) -> int:
    url = args.url
    if url.startswith("-"):
        print("refusing a URL that looks like an option", file=sys.stderr)
        return 2
    dest = Path(args.dest).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        if not args.reclone:
            print(f"clone already exists: {dest}", file=sys.stderr)
            return 2
        shutil.rmtree(dest)
    try:
        # gitops owns the argv contract (the -- separator before the URL)
        # and the error taxonomy; depth is part of the shallow-clone pattern.
        gitops.clone_shallow(url, str(dest), depth=args.depth)
    except gitops.GitError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


def _results_dirs(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    found = [p for p in root.iterdir() if p.is_dir() and _SCAN_ID.match(p.name)]
    return sorted(found)


def cmd_find_results(args: argparse.Namespace) -> int:
    found = _results_dirs(Path(args.root))
    if not found:
        print(f"no *_VULNHUNT_RESULTS_* directory under {args.root}", file=sys.stderr)
        return 1
    for path in found:
        print(path)
    return 0


def _manifest_body(results: Path, exit_code: int | None) -> dict:
    # An explicit --exit-code wins. When omitted, derive one from the scan
    # README: a non-empty report means the hunt ran, anything else is a miss.
    if exit_code is None:
        readme = results / "README.md"
        exit_code = 0 if readme.is_file() and readme.stat().st_size > 0 else 1
    if exit_code not in _EXIT_OK:
        exit_code = 1
    return {
        "schema_version": "2",
        "scan_id": results.name,
        "agent_exit_code": exit_code,
        "cost_usd": 0,
        "findings": [],
        "posted": [],
        "skipped": [],
        "failed": [],
    }


def _validate(body: dict) -> list[str]:
    """Validate a manifest body: schema + corpus conventions.

    Delegates the schema contract to vulnhunter_common.manifest — real
    JSON-Schema validation when jsonschema is importable, the announced
    structural fallback otherwise. On top of the schema floor, the
    corpus convention (plan §3.0: the corpus is the acceptance set) adds
    the stricter scan_id naming rule the results layout depends on.
    """
    errors, used_jsonschema = manifest.validate_manifest(body)
    errors = [e for e in errors if not e.startswith("__fallback__")]
    if not used_jsonschema:
        # Fallback mode: mirror the checks the schema would enforce.
        for key in ("schema_version", "scan_id", "agent_exit_code", "cost_usd"):
            if key not in body:
                errors.append(f"missing {key}")
        if body.get("schema_version") != "2":
            errors.append('schema_version must be "2"')
        if body.get("agent_exit_code") not in _EXIT_OK:
            errors.append("agent_exit_code must be 0, 1, 2, 3, or 4")
        cost = body.get("cost_usd")
        if not isinstance(cost, (int, float)) or isinstance(cost, bool) or cost < 0:
            errors.append("cost_usd must be a number >= 0")
        for key in ("findings", "posted", "skipped", "failed"):
            if not isinstance(body.get(key), list):
                errors.append(f"{key} must be an array")
    scan_id = body.get("scan_id") if isinstance(body, dict) else None
    if not isinstance(scan_id, str) or not _SCAN_ID.match(scan_id):
        errors.append("scan_id must match .+_VULNHUNT_RESULTS_.+")
    return errors


def cmd_write_manifest(args: argparse.Namespace) -> int:
    results = Path(args.results).resolve()
    if not results.is_dir() or not _SCAN_ID.match(results.name):
        print("results dir must be named <repo>_VULNHUNT_RESULTS_<label>", file=sys.stderr)
        return 2
    body = _manifest_body(results, args.exit_code)
    errors = _validate(body)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2
    target = results / "scan_manifest.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(body, indent=2) + "\n")
    os.replace(tmp, target)
    print(target)
    return 0


def cmd_validate_manifest(args: argparse.Namespace) -> int:
    path = Path(args.manifest)
    if path.is_dir():
        path = path / "scan_manifest.json"
    try:
        body = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    errors = _validate(body)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"ok {path}")
    return 0


def _load_manifest(results: Path) -> tuple[Path, dict] | None:
    """Resolve a results dir (or manifest path) to (manifest path, body)."""
    path = results if results.is_file() else results / "scan_manifest.json"
    try:
        return path, json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return None


def _target_root(args: argparse.Namespace, results: Path) -> Path:
    if args.target:
        return Path(args.target).resolve()
    # Results directories live at the target checkout's root.
    return (results if results.is_dir() else results.parent).parent.resolve()


def cmd_receipts(args: argparse.Namespace) -> int:
    results = Path(args.results)
    loaded = _load_manifest(results)
    if loaded is None:
        return 2
    path, body = loaded
    target = _target_root(args, results)
    count = receipts.attach_receipts(body, target)
    errors = _validate(body)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2
    manifest.write_manifest_atomic(path, body)
    print(f"attached receipts to {count} finding(s) in {path} (target: {target})")
    return 0


def cmd_re_review(args: argparse.Namespace) -> int:
    results = Path(args.results)
    loaded = _load_manifest(results)
    if loaded is None:
        return 2
    _path, body = loaded
    target = _target_root(args, results)
    report = receipts.re_review(body, target)
    stale = [r for r in report if r["status"] != "current"]
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for record in report:
            line = f"{record['id'] or '(no id)'}: {record['status']}"
            if record["changes"]:
                line += " — " + "; ".join(record["changes"])
            print(line)
        if stale:
            print(
                f"{len(stale)} finding(s) need revalidation", file=sys.stderr
            )
    return 1 if stale else 0


def cmd_sarif(args: argparse.Namespace) -> int:
    loaded = _load_manifest(Path(args.path))
    if loaded is None:
        return 2
    _path, body = loaded
    text = json.dumps(sarif.build_sarif(body), indent=2, sort_keys=True) + "\n"
    if args.out:
        out = Path(args.out)
        out.write_text(text, encoding="utf-8")
        print(out)
    else:
        print(text, end="")
    return 0


def cmd_gate_coordinates(args: argparse.Namespace) -> int:
    results = Path(args.results)
    if not results.is_dir():
        print(f"results dir not found: {results}", file=sys.stderr)
        return 2
    target = _target_root(args, results)
    report = coordinates.check_candidates(results, target)
    if args.json:
        print(
            json.dumps(
                {
                    "checked": report.checked,
                    "rejections": [
                        {
                            "disposition": r.candidate.disposition,
                            "input": r.candidate.input_number,
                            "path": r.candidate.path,
                            "line": r.candidate.line,
                            "source_file": r.candidate.source_file,
                            "reason": r.reason,
                        }
                        for r in report.rejections
                    ],
                },
                indent=2,
            )
        )
    else:
        for rejection in report.rejections:
            print(rejection.line())
        print(f"checked {report.checked} candidate(s); {len(report.rejections)} rejected")
    return 0 if report.ok else 1


def cmd_seed(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {target}", file=sys.stderr)
        return 2
    out_dir = Path(args.out) if args.out else target / "seed_reports"
    report = seeders.seed_target(target, out_dir, gate=args.gate)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for run in report.tool_runs:
            print(f"{run['tool']} {run['version']}: exit {run['exit_code']}")
        for skipped in report.skipped:
            print(f"{skipped['tool']}: skipped ({skipped['reason']})")
        for rejected in report.rejected:
            print(
                f"{rejected['tool']}: rejected {rejected['path']}:{rejected['line']} "
                f"({rejected['reason']})"
            )
        for duplicate in report.duplicates:
            print(
                f"{duplicate['tool']}: duplicate of {duplicate['duplicate_of']} "
                f"at {duplicate['path']}:{duplicate['line']}"
            )
        print(f"{len(report.seeds)} seed(s) from {len(report.tool_runs)} tool run(s)")
    return 0


def cmd_incremental(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {target}", file=sys.stderr)
        return 2
    try:
        report = incremental.changed_files(target, args.base, args.head)
    except gitops.GitError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for changed in report.files:
            origin = f" (from {changed.old_path})" if changed.old_path else ""
            print(f"{changed.status}: {changed.path}{origin}")
        print(
            f"{len(report.files)} changed file(s) from {report.base[:12]} "
            f"to {report.head[:12]}; {len(report.scannable_paths)} scannable"
        )
    return 0


def cmd_threat_model(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {target}", file=sys.stderr)
        return 2
    body = threat_model.skeleton(target)
    if args.out:
        try:
            threat_model.write_threat_model(Path(args.out), body)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(args.out)
    else:
        print(json.dumps(body, indent=2))
    return 0


def cmd_threat_diff(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {target}", file=sys.stderr)
        return 2
    try:
        body = threat_model.load_threat_model(Path(args.model))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        report = incremental.changed_files(target, args.base, args.head)
    except gitops.GitError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    diff = threat_model.diff_against_scope(body, report)
    if args.json:
        print(json.dumps(diff.as_dict(), indent=2))
    else:
        if not diff.commit_matches_base:
            print(
                f"warning: model commit {diff.model_commit[:12]} is not the "
                f"scope base {diff.scope_base[:12]}"
            )
        for touched in diff.touched_surfaces:
            print(
                f"touched: {touched['path']} "
                f"({', '.join(touched['changed_files'])})"
            )
        for deleted in diff.deleted_surfaces:
            print(f"deleted surface: {deleted}")
        for uncovered in diff.uncovered_scannable:
            print(f"uncovered: {uncovered}")
        print(
            f"{len(diff.touched_surfaces)} touched surface(s), "
            f"{len(diff.deleted_surfaces)} deleted, "
            f"{len(diff.uncovered_scannable)} uncovered file(s)"
        )
    return 0


def cmd_topology(args: argparse.Namespace) -> int:
    targets: list[Path] = []
    for raw in args.targets:
        target = Path(raw)
        if not target.is_dir():
            print(f"target dir not found: {raw}", file=sys.stderr)
            return 2
        targets.append(target)
    try:
        body = topology.skeleton(targets)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.out:
        try:
            topology.write_topology(Path(args.out), body)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(args.out)
    else:
        print(json.dumps(body, indent=2))
    return 0


def cmd_topology_check(args: argparse.Namespace) -> int:
    try:
        body = topology.load_topology(Path(args.artifact))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    root = Path(args.root)
    if not root.is_dir():
        print(f"root dir not found: {args.root}", file=sys.stderr)
        return 2
    check = topology.check_topology(body, root)
    if args.json:
        print(json.dumps(check.as_dict(), indent=2))
    else:
        for repo in check.repositories:
            line = f"{repo.name}: {repo.status}"
            if repo.status == "drifted":
                line += (
                    f" (recorded {repo.recorded_commit[:12]}, "
                    f"current {repo.current_commit[:12]})"
                )
            print(line)
        current = sum(1 for r in check.repositories if r.status == "current")
        print(f"{current} of {len(check.repositories)} repositories current")
    return 0 if check.ok else 1


def cmd_triage(args: argparse.Namespace) -> int:
    inputs: list[Path] = []
    for raw in args.inputs:
        path = Path(raw)
        if not path.is_file():
            print(f"input file not found: {raw}", file=sys.stderr)
            return 2
        inputs.append(path)
    report = triage.ingest_files(inputs)
    if args.gate:
        if not args.target:
            print("--gate requires --target", file=sys.stderr)
            return 2
        target = Path(args.target)
        if not target.is_dir():
            print(f"target dir not found: {args.target}", file=sys.stderr)
            return 2
        report = triage.gate_items(report, target)
    if args.out:
        lines = report.candidate_lines()
        Path(args.out).write_text(
            "".join(f"{line}\n" for line in lines), encoding="utf-8"
        )
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for item in report.items:
            where = f"{item.path}:{item.line}" if item.line is not None else item.path
            label = item.detail or item.rule or "(no detail)"
            print(f"#{item.number} {where} — {label}")
        for duplicate in report.duplicates:
            print(
                f"duplicate: {duplicate['path']}:{duplicate['line']} "
                f"(of #{duplicate['duplicate_of']}, via {duplicate['source']})"
            )
        for rejected in report.rejected:
            print(
                f"rejected: #{rejected['number']} {rejected['path']}:{rejected['line']} "
                f"({rejected['reason']})"
            )
        for error in report.errors:
            print(f"error: {error['source']}: {error['reason']}")
        print(
            f"{len(report.items)} candidate(s), {len(report.duplicates)} duplicate(s), "
            f"{len(report.rejected)} rejected, {len(report.errors)} error(s)"
        )
    return 1 if report.errors else 0


def cmd_variants(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {args.target}", file=sys.stderr)
        return 2
    try:
        report = variants.mine_history(target, scan_limit=args.scan_limit)
    except gitops.GitError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.out:
        lines = report.candidate_lines()
        Path(args.out).write_text(
            "".join(f"{line}\n" for line in lines), encoding="utf-8"
        )
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for fix in report.fix_commits:
            ids = f" [{', '.join(fix.identifiers)}]" if fix.identifiers else ""
            print(
                f"fix {fix.commit[:12]}{ids} — {fix.subject} "
                f"({len(fix.patterns)} pattern(s) from {len(fix.files)} file(s))"
            )
        for cand in report.candidates:
            print(
                f"#{cand.number} {cand.path}:{cand.line} — variant of pattern "
                f"removed by {cand.source_commit[:12]} ({cand.source_subject})"
            )
        for unmatched in report.unmatched_patterns:
            print(
                f"unmatched pattern from {unmatched['source_commit'][:12]}: "
                f"{unmatched['pattern']}"
            )
        print(
            f"{report.scanned_commits} commit(s) scanned, "
            f"{len(report.fix_commits)} security fix(es), "
            f"{len(report.candidates)} variant candidate(s), "
            f"{len(report.unmatched_patterns)} unmatched pattern(s)"
        )
    return 0


def cmd_fix_ladder(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {args.target}", file=sys.stderr)
        return 2
    try:
        config = fixladder.load_config(Path(args.config))
        votes = fixladder.load_panel(Path(args.panel)) if args.panel else None
        report = fixladder.run_ladder(target, config, votes)
    except (ValueError, gitops.GitError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for level in report.levels:
            line = f"{level.level}: {level.status}"
            if level.exit_code is not None:
                line += f" (exit {level.exit_code})"
            print(line)
            for reason in level.reasons:
                if level.status != "pass":
                    print(f"  {reason}")
        print(f"verdict: {report.verdict}")
    return 0 if report.verdict == "pass" else 1


def cmd_difftest(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {args.target}", file=sys.stderr)
        return 2
    try:
        base_rev, head_rev, cases = difftest.load_config(Path(args.config))
        report = difftest.run_difftest(target, base_rev, head_rev, cases)
    except (ValueError, gitops.GitError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for result in report.cases:
            line = f"{result.case.name}: {result.outcome}"
            if result.differing:
                line += f" ({'; '.join(result.differing)})"
            print(line)
        print(f"verdict: {report.verdict}")
    return 0 if report.verdict == "pass" else 1


def cmd_fuzz(args: argparse.Namespace) -> int:
    try:
        config = fuzzing.load_config(Path(args.config))
        seeds = fuzzing.load_corpus(Path(args.corpus))
        report = fuzzing.run_campaign(
            config, seeds, out_dir=Path(args.out) if args.out else None
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for crash in report.crashes:
            line = (
                f"crash ({crash.signature}) from {crash.source}: "
                f"{len(crash.original)} -> {len(crash.minimized)} byte(s)"
            )
            if not crash.minimize_complete:
                line += " (minimization budget exhausted)"
            if crash.artifact:
                line += f" [{crash.artifact}]"
            print(line)
        print(f"{report.runs} run(s), {len(report.crashes)} distinct crash(es): {report.verdict}")
    return 1 if report.crashes else 0


def cmd_validate(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {args.target}", file=sys.stderr)
        return 2
    try:
        findings = validators.load_findings(Path(args.findings))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    report = validators.validate_findings(target, findings)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for v in report.validations:
            f = v.finding
            print(f"#{f.number} {f.path}:{f.line} [{f.vuln_class}] {v.verdict}")
            for reason in v.reasons:
                print(f"  {reason}")
        counts = report.counts()
        print(
            f"{counts['supported']} supported, {counts['refuted']} refuted, "
            f"{counts['inconclusive']} inconclusive"
        )
    return 1 if report.counts()["refuted"] else 0


def cmd_vote(args: argparse.Namespace) -> int:
    try:
        chains = voting.load_chains(Path(args.chains))
        report = voting.tally_chains(chains, threshold=args.threshold)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for tally in report.tallies:
            state = "advanced" if tally.votes >= report.required else "rejected"
            print(
                f"{tally.path}:{tally.line} [{tally.vuln_class}] "
                f"{tally.votes}/{report.chain_count} vote(s) — {state}"
            )
        for dup in report.duplicates:
            print(f"duplicate in chain {dup['chain']}: {dup['path']}:{dup['line']} [{dup['class']}]")
        print(
            f"{len(report.advanced)} advanced, {len(report.rejected)} rejected, "
            f"{len(report.duplicates)} duplicate(s); required {report.required} of "
            f"{report.chain_count} chain(s)"
        )
    return 1 if report.rejected else 0


def cmd_chains(args: argparse.Namespace) -> int:
    try:
        findings = chains.load_findings(Path(args.findings))
        topology_body = topology.load_topology(Path(args.topology)) if args.topology else None
        report = chains.synthesize(findings, topology_body, max_hops=args.max_hops)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for path in report.paths:
            steps = " -> ".join(f"{f.path}:{f.line} [{f.vuln_class}]" for f in path.findings)
            print(f"score {path.score}: {steps} ({', '.join(path.links)})")
        for item in report.unchained:
            print(f"unchained #{item['number']} {item['path']}:{item['line']} [{item['class']}] — {item['reason']}")
        if report.unknown_severity:
            print(f"unknown severity on finding(s): {', '.join(str(n) for n in report.unknown_severity)}")
        print(f"{len(report.paths)} path(s), {len(report.unchained)} unchained finding(s)")
    return 0


def cmd_sandbox(args: argparse.Namespace) -> int:
    try:
        profile = sandbox.load_profile(Path(args.profile)) if args.profile else sandbox.default_profile()
        command = shlex.split(args.command) if args.command else []
        plan = sandbox.execution_plan(profile, command)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(plan.as_dict(), indent=2))
    else:
        print(
            f"profile {profile.name}: image {profile.image}, egress {profile.egress}, "
            f"interception {profile.interception}"
        )
        if profile.allowlist:
            print(f"allowlist: {', '.join(profile.allowlist)}")
        print(f"network: {plan.network_mode} (enforced by {plan.egress_enforcement})")
        print(f"invocation: {' '.join(plan.argv)}")
    return 0


def cmd_bounty(args: argparse.Namespace) -> int:
    try:
        scope = bounty.load_scope(Path(args.scope))
        report: dict = {"program": scope.program, "scope": scope.as_dict()}
        if args.target:
            report["recon"] = bounty.recon_plan(scope, args.target)
        if args.findings:
            findings = bounty.load_json_list(Path(args.findings), "findings")
            submissions = (
                bounty.load_json_list(Path(args.submissions), "submissions")
                if args.submissions else []
            )
            report["dedup"] = bounty.check_submissions(findings, submissions)
        if args.evidence:
            body = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
            report["evidence"] = bounty.build_evidence_bundle(
                str(body.get("finding") or ""), body.get("artifacts") or {}
            )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"program: {scope.program}")
        for verdict in report.get("recon", {}).get("targets", []):
            state = "in scope" if verdict["in_scope"] else "OUT"
            print(f"{verdict['target']}: {state} ({verdict['reason']})")
        for invocation in report.get("recon", {}).get("invocations", []):
            print(f"recon: {' '.join(invocation['argv'])}")
        for item in report.get("dedup", []):
            print(f"finding #{item['number']}: {item['status']} ({item['reason']})")
        if "evidence" in report:
            for artifact in report["evidence"]["artifacts"]:
                print(f"evidence {artifact['kind']}: {artifact['path']} sha256 {artifact['sha256'][:12]}... ({artifact['size']} bytes)")
    duplicates = [d for d in report.get("dedup", []) if d["status"] == "duplicate"]
    return 1 if duplicates else 0


def cmd_check_skills(args: argparse.Namespace) -> int:
    """Verify installed skills against the source checkout they claim.

    This is the mechanical half of the drift check: it is handed a root and
    compares bytes plus the recorded install commit. It deliberately does not
    know which harness is running -- resolving that root is operational prose
    in vulnhunter-run/SKILL.md Step 0 (BUILD_A1 plan §2).

    Enforcement split, stated here because reviewers keep asking who stops the
    run: this command only *reports*. Nothing in vh invokes it, and nothing in
    vh can know whether Step 0 ran. The policy that a non-zero exit stops a
    run lives in the operator skill's prose, because only the skill knows what
    a run is. A caller who ignores the exit code has skipped the gate -- that
    is the caller's contract, not a bug in the tool. Tests in
    vulnhunter-agent/tests/test_skill_structure.py pin that the prose exists,
    is Step 0, and says STOP.
    """
    try:
        report = skill_check.check_root(args.root, args.source)
    except skill_check.SkillCheckError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        for skill in report.skills:
            print(skill.line())
        if report.skipped:
            print(
                f"({report.skipped} other skill(s) under the root did not come "
                "from this source; not checked)"
            )

    # Warn whenever the source is dirty, pass or fail. The recorded commit
    # equals HEAD, but the bytes hashed are the working tree, so a match does
    # NOT prove the install is that commit's content -- only that it matches
    # whatever uncommitted state the checkout is in. Gating this on "already
    # failing" hid the case that matters most: a reinstall from a dirty
    # checkout stamps HEAD onto content that HEAD does not contain.
    if any(s.source_dirty for s in report.skills):
        print(
            "warning: source checkout has uncommitted changes; "
            "the recorded commit is HEAD and cannot prove the installed bytes",
            file=sys.stderr,
        )
    if args.warn_only and not report.match:
        print("warning: drift found, exiting 0 because --warn-only was given", file=sys.stderr)
    return 0 if (report.match or args.warn_only) else 1


def cmd_host(args: argparse.Namespace) -> int:
    # hostcmd owns the VULNHUNT_HOST_CMD contract: shlex-split, prompt file
    # appended LAST, transcript on the child's stdout. vh keeps its
    # prompt-exists pre-check and the historical no-timeout behavior (the
    # harness-side launcher owns timeouts); a --timeout flag is a follow-up,
    # not a silent change.
    try:
        host = hostcmd.resolve()
    except hostcmd.HostCommandError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    prompt = Path(args.prompt)
    if not prompt.is_file():
        print(f"prompt file not found: {prompt}", file=sys.stderr)
        return 2
    proc = subprocess.run(hostcmd.argv_for(host, str(prompt.resolve())))
    return proc.returncode


def cmd_scaffold_inputs(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    if not repo.is_dir():
        print(f"repo not found: {repo}", file=sys.stderr)
        return 2
    out = Path(args.out)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(scaffold.render(scaffold.scan_repo(repo, scaffold.PACKS)), encoding="utf-8")
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(out)
    return 0


def cmd_check_phase(args: argparse.Namespace) -> int:
    scaffold_path = Path(args.scaffold) if args.scaffold else None
    return check_phase.run(args.phase, Path(args.results), scaffold_path, args.json)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vh")
    sub = parser.add_subparsers(dest="cmd", required=True)

    clone = sub.add_parser("clone", help="shallow-clone a repo")
    clone.add_argument("url")
    clone.add_argument("--dest", required=True)
    clone.add_argument("--depth", type=int, default=1)
    clone.add_argument("--reclone", action="store_true")
    clone.set_defaults(func=cmd_clone)

    find = sub.add_parser("find-results", help="print *_VULNHUNT_RESULTS_* directories")
    find.add_argument("root")
    find.set_defaults(func=cmd_find_results)

    write = sub.add_parser("write-manifest", help="write a schema-shaped scan_manifest.json")
    write.add_argument("results")
    write.add_argument(
        "--exit-code",
        type=int,
        default=None,
        help="agent exit code to record (0-4). When omitted, it is "
        "derived from the scan README: non-empty means 0, otherwise 1.",
    )
    write.set_defaults(func=cmd_write_manifest)

    check = sub.add_parser("validate-manifest", help="check a scan_manifest.json")
    check.add_argument("manifest")
    check.set_defaults(func=cmd_validate_manifest)

    attach = sub.add_parser(
        "receipts",
        help="attach reproducibility receipts (target commit + referenced-file hashes) to a manifest's findings",
    )
    attach.add_argument("results", help="results directory (or its scan_manifest.json)")
    attach.add_argument(
        "--target",
        default=None,
        help="target checkout the scan ran against (default: the results directory's parent)",
    )
    attach.set_defaults(func=cmd_receipts)

    review = sub.add_parser(
        "re-review",
        help="diff manifest receipts against the current target and name findings that need revalidation",
    )
    review.add_argument("results", help="results directory (or its scan_manifest.json)")
    review.add_argument(
        "--target",
        default=None,
        help="target checkout to diff against (default: the results directory's parent)",
    )
    review.add_argument("--json", action="store_true", help="machine-readable report")
    review.set_defaults(func=cmd_re_review)

    sarif_cmd = sub.add_parser(
        "sarif", help="emit SARIF 2.1.0 for a scan manifest (deterministic; no model calls)"
    )
    sarif_cmd.add_argument("path", help="results directory (or its scan_manifest.json)")
    sarif_cmd.add_argument("-o", "--out", default=None, help="write to this file instead of stdout")
    sarif_cmd.set_defaults(func=cmd_sarif)

    gate_coords = sub.add_parser(
        "gate-coordinates",
        help="reject Phase 2 candidates whose coordinates fail deterministic checks, before verification spend",
    )
    gate_coords.add_argument("results", help="scan results directory")
    gate_coords.add_argument(
        "--target",
        default=None,
        help="target checkout the scan ran against (default: the results directory's parent)",
    )
    gate_coords.add_argument("--json", action="store_true", help="machine-readable report")
    gate_coords.set_defaults(func=cmd_gate_coordinates)

    seed_cmd = sub.add_parser(
        "seed",
        help="run the deterministic seeders (secrets, dependency inventory, static analysis, IaC configuration) over a target and record their tool runs",
    )
    seed_cmd.add_argument("target", help="target checkout to seed")
    seed_cmd.add_argument(
        "--out",
        default=None,
        help="directory for the seeders' reports (default: <target>/seed_reports)",
    )
    seed_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    seed_cmd.add_argument(
        "--gate",
        action="store_true",
        help="drop duplicate seeds and seeds whose coordinates fail deterministic checks",
    )
    seed_cmd.set_defaults(func=cmd_seed)

    incremental_cmd = sub.add_parser(
        "incremental",
        help="list the files changed between two revisions of a target checkout, as the scope for a repeat scan",
    )
    incremental_cmd.add_argument("target", help="target checkout (a git working tree)")
    incremental_cmd.add_argument("--base", required=True, help="base revision to diff from")
    incremental_cmd.add_argument(
        "--head", default="HEAD", help="head revision to diff to (default: HEAD)"
    )
    incremental_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    incremental_cmd.set_defaults(func=cmd_incremental)

    threat_cmd = sub.add_parser(
        "threat-model",
        help="write a persistent threat-model skeleton bound to a target checkout's current commit",
    )
    threat_cmd.add_argument("target", help="target checkout (a git working tree)")
    threat_cmd.add_argument(
        "--out",
        default=None,
        help="write the artifact to this file instead of stdout",
    )
    threat_cmd.set_defaults(func=cmd_threat_model)

    threat_diff_cmd = sub.add_parser(
        "threat-diff",
        help="diff a persistent threat model against the files changed between two revisions",
    )
    threat_diff_cmd.add_argument("model", help="threat-model artifact (JSON)")
    threat_diff_cmd.add_argument("target", help="target checkout (a git working tree)")
    threat_diff_cmd.add_argument("--base", required=True, help="base revision to diff from")
    threat_diff_cmd.add_argument(
        "--head", default="HEAD", help="head revision to diff to (default: HEAD)"
    )
    threat_diff_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    threat_diff_cmd.set_defaults(func=cmd_threat_diff)

    topology_cmd = sub.add_parser(
        "topology",
        help="write a cross-repository topology skeleton naming one repository per checkout, each bound to its current commit",
    )
    topology_cmd.add_argument("targets", nargs="+", help="checkouts (git working trees) in the estate")
    topology_cmd.add_argument(
        "--out",
        default=None,
        help="write the artifact to this file instead of stdout",
    )
    topology_cmd.set_defaults(func=cmd_topology)

    topology_check_cmd = sub.add_parser(
        "topology-check",
        help="check a topology artifact against the checkouts under a root: missing, drifted, and current repositories",
    )
    topology_check_cmd.add_argument("artifact", help="topology artifact (JSON)")
    topology_check_cmd.add_argument(
        "root", help="directory holding one checkout per declared repository, named by repository"
    )
    topology_check_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    topology_check_cmd.set_defaults(func=cmd_topology_check)

    triage_cmd = sub.add_parser(
        "triage",
        help="ingest external finding lists (SARIF, JSON, CSV, Markdown) into numbered candidates for the debate stage",
    )
    triage_cmd.add_argument("inputs", nargs="+", help="finding-list files to ingest")
    triage_cmd.add_argument(
        "--target",
        default=None,
        help="target checkout the findings describe (required with --gate)",
    )
    triage_cmd.add_argument(
        "--gate",
        action="store_true",
        help="drop candidates whose coordinates fail the deterministic coordinate checks",
    )
    triage_cmd.add_argument(
        "--out",
        default=None,
        help="write the kept candidates as Phase 2 candidate lines to this file",
    )
    triage_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    triage_cmd.set_defaults(func=cmd_triage)

    fix_ladder_cmd = sub.add_parser(
        "fix-ladder",
        help="run the fix validation ladder (policy post-gate, syntax, build, rescan, test, host-scored panel, regression) over a fix in a checkout",
    )
    fix_ladder_cmd.add_argument("target", help="target checkout holding the fix (a git working tree)")
    fix_ladder_cmd.add_argument("--config", required=True, help="ladder configuration (JSON)")
    fix_ladder_cmd.add_argument(
        "--panel",
        default=None,
        help="panel votes (JSON list of reviewer/gate/vote objects) for the adversarial level",
    )
    fix_ladder_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    fix_ladder_cmd.set_defaults(func=cmd_fix_ladder)

    difftest_cmd = sub.add_parser(
        "difftest",
        help="run the differential-testing gate: the same probe cases against a patch's base and head revisions, compared by code alone",
    )
    difftest_cmd.add_argument("target", help="target checkout holding the patch (a git working tree)")
    difftest_cmd.add_argument("--config", required=True, help="differential-gate configuration (JSON: base, optional head, cases with command and expect_change)")
    difftest_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    difftest_cmd.set_defaults(func=cmd_difftest)

    validate_cmd = sub.add_parser(
        "validate",
        help="run per-class deterministic validators over findings (supported / refuted / inconclusive, no model calls)",
    )
    validate_cmd.add_argument("target", help="target checkout the findings describe")
    validate_cmd.add_argument("--findings", required=True, help="findings file (JSON list of path/line/class objects)")
    validate_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    validate_cmd.set_defaults(func=cmd_validate)

    variants_cmd = sub.add_parser(
        "variants",
        help="mine a checkout's history for security-fix patterns and list current-tree lines that still match them",
    )
    variants_cmd.add_argument("target", help="target checkout (a git working tree) to mine")
    variants_cmd.add_argument(
        "--scan-limit",
        type=int,
        default=variants.DEFAULT_SCAN_LIMIT,
        help="how many commits of history to scan (default: %(default)s)",
    )
    variants_cmd.add_argument(
        "--out",
        default=None,
        help="write the variant candidates as Phase 2 candidate lines to this file",
    )
    variants_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    variants_cmd.set_defaults(func=cmd_variants)

    vote_cmd = sub.add_parser(
        "vote",
        help="tally independent hunt chains: a finding advances only on majority convergence (off by default; see VULNHUNT_VOTE_CHAINS)",
    )
    vote_cmd.add_argument("--chains", required=True, help="chains file (JSON list of chains, each a list of path/line/class findings)")
    vote_cmd.add_argument("--threshold", type=int, default=None, help="votes required to advance (default: strict majority of the chains)")
    vote_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    vote_cmd.set_defaults(func=cmd_vote)

    chains_cmd = sub.add_parser(
        "chains",
        help="compose confirmed findings into multi-hop attack paths (same-component and topology-edge links only)",
    )
    chains_cmd.add_argument("--findings", required=True, help="findings file (JSON list of path/line/class objects, with component and severity)")
    chains_cmd.add_argument("--topology", default=None, help="topology artifact (JSON) supplying directed edges between components")
    chains_cmd.add_argument("--max-hops", type=int, default=chains.DEFAULT_MAX_HOPS, help="maximum findings per path (default: 4)")
    chains_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    chains_cmd.set_defaults(func=cmd_chains)

    sandbox_cmd = sub.add_parser(
        "sandbox",
        help="validate a PoC sandbox profile (egress deny-by-default) and render its container invocation",
    )
    sandbox_cmd.add_argument("--profile", default=None, help="sandbox profile (JSON); omitted means the standing default profile")
    sandbox_cmd.add_argument("--command", default=None, help="PoC command to render into the invocation, quoted as one string")
    sandbox_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    sandbox_cmd.set_defaults(func=cmd_sandbox)

    fuzz_cmd = sub.add_parser(
        "fuzz",
        help="run a seeded fuzz campaign over a corpus and write minimized crash reproducers as PoC artifacts",
    )
    fuzz_cmd.add_argument("--config", required=True, help="campaign configuration (JSON: command with {input}, seed, iterations, timeout, expected exit codes)")
    fuzz_cmd.add_argument("--corpus", required=True, help="seed corpus directory (every regular file is a seed, sorted by name)")
    fuzz_cmd.add_argument("--out", default=None, help="write minimized reproducers (crash-NNN.bin) to this directory")
    fuzz_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    fuzz_cmd.set_defaults(func=cmd_fuzz)

    bounty_cmd = sub.add_parser(
        "bounty",
        help="check targets against a bounty scope, render rate-capped recon, dedup findings against submissions, bundle evidence",
    )
    bounty_cmd.add_argument("--scope", required=True, help="bounty scope artifact (JSON: program, include, exclude, rate_caps)")
    bounty_cmd.add_argument("--target", action="append", default=None, help="target to scope-check and plan recon for (repeatable)")
    bounty_cmd.add_argument("--findings", default=None, help="findings list (JSON) to dedup against the submissions store")
    bounty_cmd.add_argument("--submissions", default=None, help="submissions store (JSON) for dedup")
    bounty_cmd.add_argument("--evidence", default=None, help="evidence spec (JSON: finding + artifacts by kind) to hash into a bundle")
    bounty_cmd.add_argument("--json", action="store_true", help="machine-readable report")
    bounty_cmd.set_defaults(func=cmd_bounty)

    scaffold_inputs = sub.add_parser(
        "scaffold-inputs",
        help="write a tool-generated floor of input sites for recon",
    )
    scaffold_inputs.add_argument("repo")
    scaffold_inputs.add_argument("--out", required=True)
    scaffold_inputs.set_defaults(func=cmd_scaffold_inputs)

    gate = sub.add_parser("check-phase", help="check a phase output against its gate")
    gate.add_argument("phase")
    gate.add_argument("results")
    gate.add_argument(
        "--scaffold",
        default=None,
        help="scaffold file (default: <results>/inputs_scaffold.md)",
    )
    gate.add_argument("--json", action="store_true", help="machine-readable summary")
    gate.set_defaults(func=cmd_check_phase)

    host = sub.add_parser("host", help="run $VULNHUNT_HOST_CMD with a prompt file")
    host.add_argument("prompt")
    host.set_defaults(func=cmd_host)

    skills = sub.add_parser(
        "check-skills",
        help="compare installed skills against the source checkout they came from",
    )
    skills.add_argument(
        "--root",
        required=True,
        help="directory holding installed skills (or one skill directory). "
        "The caller resolves which harness root this is; vh does not guess.",
    )
    skills.add_argument(
        "--source",
        required=True,
        help="source checkout the skills were installed from",
    )
    skills.add_argument(
        "--warn-only",
        action="store_true",
        help="print drift but exit 0 instead of 1",
    )
    skills.add_argument("--json", action="store_true", help="machine-readable summary")
    skills.set_defaults(func=cmd_check_skills)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = args.func
    # argparse stores the handler as Any (set_defaults(**kwargs)); the
    # annotation documents the contract every cmd_* honors: return int.
    return int(func(args))
