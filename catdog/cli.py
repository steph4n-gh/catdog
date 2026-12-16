"""CatDog CLI: scan, diff, audit, mutate, falsify, report, init-adapter."""

from __future__ import annotations

import argparse
import importlib
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from catdog import __version__
from catdog.audit import run_audit
from catdog.binaries import find_cartographer_bin
from catdog.bus import DifferentialBus, load_manifest
from catdog.ci_gate import run_ci_gate
from catdog.compose import BUILTIN_CORPORA, PipelineNode, load_pipeline_spec, run_compose_spec
from catdog.critical_hunt import AUDIT_ARCHETYPES, load_cohorts_file, triage_ledgers
from catdog.falsifier import EvidenceLedger, run_reproducer, triage_seams
from catdog.fuzz import DifferentialFuzzer, FuzzConfig, write_fuzz_artifacts
from catdog.harness_synth import synthesize_harnesses
from catdog.http_driver import HTTP_LIVE_LAWS, run_http_live_check, run_http_suite_verify
from catdog.init_stack import init_project_stack
from catdog.live_oracle import ALL_LIVE_LAWS, run_live_metamorphic_suite
from catdog.manifest_stack import analyze_manifest_stack
from catdog.mcp_auditor import audit_live_mcp_server
from catdog.metamorphic import call_rust_mutator
from catdog.packet import build_disclosure_packet, verify_lean_proof, verify_patch_red_to_green
from catdog.preflight import build_vendor_bundles, render_preflight_markdown, run_preflight
from catdog.tracker import (
    compute_action_list,
    load_tracker,
    render_action_list_markdown,
    render_opsec_ledger,
    seed_tracker_from_manifest,
    update_tracker_entry,
)
from catdog.promote import evaluate_and_promote_rule
from catdog.replay import generate_replay_artifacts
from catdog.report import render_html_dashboard, render_markdown_report
from catdog.route_diff import (
    parse_app_routes,
    parse_ingress_config,
    solve_policy_diff,
    solve_route_diff,
    verify_route_diff_live,
    write_route_diff_artifacts,
)
from catdog.schema import ProbeSpec, SeamReport, VerifiedFinding
from catdog.stack import run_stack
from catdog.stateful import check_symlink_toctou_race, write_stateful_artifacts
from catdog.suites import list_suites, load_suite, verify_suite
from catdog.z3_seams import enrich_seam_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_cartographer() -> Path:
    return find_cartographer_bin(REPO_ROOT)


def cmd_scan(args: argparse.Namespace) -> int:
    binary = _find_cartographer()
    target = Path(args.target_dir).resolve()
    cmd = [str(binary), "scan", str(target), "--min-severity", args.min_severity]
    if args.lang:
        cmd.extend(["--lang", args.lang])
    if args.include_tests:
        cmd.append("--include-tests")
    if getattr(args, "parity_only", False):
        cmd.append("--parity-only")
    if getattr(args, "only_rules", None):
        cmd.extend(["--only-rules", args.only_rules])
    if getattr(args, "exclude_rules", None):
        cmd.extend(["--exclude-rules", args.exclude_rules])
    rules_dir = Path(args.rules_dir) if getattr(args, "rules_dir", None) else (REPO_ROOT / "rules" / "active")
    if not getattr(args, "parity_only", False) and rules_dir.exists() and any(rules_dir.glob("*.json")):
        cmd.extend(["--rules-dir", str(rules_dir)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return proc.returncode

    report = SeamReport.from_dict(json.loads(proc.stdout))
    if not args.no_z3:
        enrich_seam_report(report, prune_unsat=True)

    out_dict = report.to_dict()
    z3_note = f" (z3_pruned={report.z3_pruned_count})" if not args.no_z3 else ""
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out_dict, indent=2) + "\n")
        print(
            f"[catdog scan] {report.scanned_files} files ({', '.join(report.languages)}) "
            f"in {report.elapsed_ms} ms -> {len(report.candidates)} candidate(s){z3_note} written to {out_path}"
        )
    elif args.json:
        print(json.dumps(out_dict, indent=2))
    else:
        print(
            f"[catdog scan] {target.name}: {report.scanned_files} files in {report.elapsed_ms} ms -> "
            f"{len(report.candidates)} candidate(s){z3_note}"
        )
        for c in report.candidates[: args.limit]:
            z3_tag = ""
            if c.z3_obligations:
                z3_tag = " [Z3:" + ",".join(ob.z3_status or "?" for ob in c.z3_obligations) + "]"
            print(f"  [{c.severity:8s}] {c.generator:22s} {c.file}:{c.line} ({c.symbol}){z3_tag}")
            print(f"             {c.title}")
    return 0


def _find_domains_root() -> Path:
    return REPO_ROOT / "domains"


def _load_domain_probes(domain: str) -> list[ProbeSpec]:
    import re

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", domain):
        raise ValueError(f"invalid domain pack name: {domain!r}")
    domains_root = _find_domains_root()
    parent = str(domains_root.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)
    try:
        mod = importlib.import_module(f"domains.{domain}.probes")
    except ModuleNotFoundError as exc:
        raise FileNotFoundError(
            f"domain pack `{domain}` not found under {domains_root} "
            "(run from a CatDog source checkout or pass an explicit --manifest)"
        ) from exc
    raw_probes = mod.build_probes()
    return [p if isinstance(p, ProbeSpec) else ProbeSpec.from_dict(p) for p in raw_probes]


def cmd_diff(args: argparse.Namespace) -> int:
    import re

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.domain):
        print(f"error: invalid domain pack name: {args.domain!r}", file=sys.stderr)
        return 2
    domains_root = _find_domains_root().resolve()
    manifest = Path(args.manifest) if args.manifest else (domains_root / args.domain / "adapters" / "manifest.json")
    if not manifest.exists():
        print(f"error: adapter manifest not found: {manifest}", file=sys.stderr)
        return 2
    specs = load_manifest(manifest)
    if args.adapters:
        wanted = {x.strip() for x in args.adapters.split(",")}
        specs = [s for s in specs if s.adapter_id in wanted]

    try:
        probes = _load_domain_probes(args.domain)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "critical_only", False):
        probes = [p for p in probes if p.severity == "critical"]
    if args.filter:
        flt = args.filter.lower()
        probes = [p for p in probes if flt in p.probe_id.lower() or flt in p.probe_class.lower()]

    bus = DifferentialBus(specs, root_dir=REPO_ROOT, timeout=args.timeout)
    report = bus.run_suite(args.domain, probes)
    data = report.to_dict()

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, indent=2) + "\n")

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        ready = [a["adapter_id"] for a in report.adapters if a["ready"]]
        print(f"[catdog diff] domain={args.domain} adapters={ready} probes={report.total_probes} elapsed={report.elapsed_ms}ms")
        print("  summary:", report.summary)
        splits = [r for r in report.rows if r.verdict in ("SPLIT_DIVERGENCE", "SPEC_VIOLATION", "CRASH_OR_PANIC")]
        for r in splits[:30]:
            print(
                f"  [{r.verdict:16s}] {r.probe_id:24s} expect={r.expect:6s} "
                f"accept={r.accepting} reject={r.rejecting} crash={r.crashed}"
            )
    return 1 if (args.fail_on_split and any(r.verdict in ("SPLIT_DIVERGENCE", "SPEC_VIOLATION", "CRASH_OR_PANIC") for r in report.rows)) else 0


def cmd_mutate(args: argparse.Namespace) -> int:
    raw = bytes.fromhex(args.hex)
    mutated, note = call_rust_mutator(args.format, args.op, raw, repo_root=REPO_ROOT)
    print(json.dumps({"ok": True, "format": args.format, "op": args.op, "hex": mutated.hex(), "note": note}))
    return 0


def cmd_falsify(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("error: missing reproducer command (use: catdog falsify -- <cmd> ...)", file=sys.stderr)
        return 2
    res = run_reproducer(cmd, cwd=Path(args.cwd).resolve(), timeout=args.timeout)
    print(json.dumps(res, indent=2))
    return 0 if res["red"] else 1


def cmd_triage(args: argparse.Namespace) -> int:
    seams_data = json.loads(Path(args.seams_json).read_text())
    res = triage_seams(seams_data, Path(args.repo).resolve(), top_n=args.top)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res, indent=2) + "\n")
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[catdog triage] input={res['total_input']} active={res['active_count']} "
            f"demoted={res['demoted_count']} shortlist={res['shortlist_count']}"
        )
        for item in res["shortlist"]:
            print(
                f"  [{item['triage_score']:6.1f}] [{item['severity']:8s}] {item['generator']:36s} "
                f"{item['file']}:{item['line']} ({item['symbol']})"
            )
            print(f"           {item['diff_summary']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    diff_data = json.loads(Path(args.diff_json).read_text()) if args.diff_json else None
    seam_reports = [json.loads(Path(p).read_text()) for p in (args.seams or [])]
    verified = None
    falsified = None
    if args.ledger_dir:
        ledger = EvidenceLedger(Path(args.ledger_dir))
        verified = [f.__dict__ for f in ledger.load_verified()]
        falsified = [c.__dict__ for c in ledger.load_falsified()]

    md = render_markdown_report(args.title, diff_data, seam_reports, verified, falsified)
    if args.out_md:
        Path(args.out_md).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_md).write_text(md)
        print(f"[catdog report] wrote Markdown -> {args.out_md}")
    if args.out_html:
        html_doc = render_html_dashboard(args.title, diff_data, seam_reports, verified, falsified)
        Path(args.out_html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_html).write_text(html_doc)
        print(f"[catdog report] wrote HTML -> {args.out_html}")
    if not args.out_md and not args.out_html:
        print(md)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    summary = run_audit(
        Path(args.target_dir),
        Path(args.out_dir),
        domain=args.domain or None,
        min_severity=args.min_severity,
        critical_only=getattr(args, "critical_only", False),
        include_tests=args.include_tests,
        timeout=args.timeout,
        title=args.title,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        tsum = summary.get("triage_summary") or {}
        print(
            f"[catdog audit] target={Path(summary['target']).name} files={summary['scanned_files']} "
            f"seams={summary['seam_candidates']} (critical={summary['critical_seams']}, "
            f"shortlist={tsum.get('shortlist_count', 0)}, demoted={tsum.get('demoted_count', 0)}) "
            f"stage4_queue={summary['stage4_queue_count']} elapsed={summary['elapsed_ms']}ms"
        )
        if summary.get("stack_components"):
            print("  stack:", ", ".join(summary["stack_components"]))
        if summary["diff_summary"]:
            print("  diff:", summary["diff_summary"])
        print("  triage:", summary["artifacts"]["triage_json"])
        print("  sarif:", summary["artifacts"]["sarif_json"])
        print("  report:", summary["artifacts"]["audit_report_md"])
        print("  dashboard:", summary["artifacts"]["dashboard_html"])
    if args.fail_on_critical and (
        summary["critical_seams"] > 0
        or (summary["diff_summary"] and (summary["diff_summary"].get("SPEC_VIOLATION", 0) > 0 or summary["diff_summary"].get("CRASH_OR_PANIC", 0) > 0))
    ):
        return 1
    return 0


def cmd_init_adapter(args: argparse.Namespace) -> int:
    dest = Path(args.out).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if args.lang == "python":
        template = '''#!/usr/bin/env python3
"""Minimal CatDog persistent NDJSON adapter scaffold."""
import json, sys

def handle(req: dict) -> dict:
    op = req.get("op")
    if op == "info":
        return {"ok": True, "adapter_id": "custom-py", "language": "python", "version": "0.1.0", "capabilities": []}
    return {"ok": True, "unsupported": True, "err": f"unknown op: {op}"}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        resp = handle(json.loads(line))
    except Exception as exc:
        resp = {"ok": True, "accepted": False, "err": str(exc)}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
'''
    else:
        template = '''// Minimal CatDog persistent NDJSON adapter scaffold (Go)
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		var req map[string]any
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			fmt.Println(`{"ok":true,"accepted":false,"err":"bad json"}`)
			continue
		}
		if req["op"] == "info" {
			fmt.Println(`{"ok":true,"adapter_id":"custom-go","language":"go","version":"0.1.0","capabilities":[]}`)
			continue
		}
		fmt.Println(`{"ok":true,"unsupported":true,"err":"unsupported op"}`)
	}
}
'''
    dest.write_text(template)
    print(f"[catdog init-adapter] wrote {args.lang} NDJSON adapter scaffold -> {dest}")
    return 0


def cmd_promote(args: argparse.Namespace) -> int:
    cand_paths: list[Path] = []
    for target in args.rules:
        p = Path(target)
        if p.is_dir():
            cand_paths.extend(sorted(p.glob("*.json")))
        else:
            cand_paths.append(p)
    if not cand_paths:
        print("[catdog promote] no candidate rule JSON files found", file=sys.stderr)
        return 1
    active_dir = Path(args.active_dir)
    results = []
    all_passed = True
    for rp in cand_paths:
        res = evaluate_and_promote_rule(
            rp,
            repo_root=REPO_ROOT,
            active_dir=active_dir,
            max_hits_per_1k=args.max_hits_per_1k,
            dry_run=args.dry_run,
        )
        results.append(res.to_dict())
        status = "PROMOTED" if (res.passed and not args.dry_run) else ("PASS (dry-run)" if res.passed else "REJECTED")
        print(
            f"[catdog promote] {res.rule_id:14s} {status:14s} "
            f"recall={res.recall_hits} neg_fp={res.clean_negative_hits} "
            f"noise={res.hits_per_1k:.2f}/1k ({res.corpus_hits}/{res.corpus_files} files)"
        )
        for reason in res.reasons:
            print(f"    -> {reason}")
        if not res.passed:
            all_passed = False
    if args.json:
        print(json.dumps(results, indent=2))
    return 0 if all_passed else 1


def cmd_stack(args: argparse.Namespace) -> int:
    stack_path = Path(args.stack_yaml)
    out_dir = Path(args.out_dir) if args.out_dir else None
    result = run_stack(stack_path, repo_root=REPO_ROOT, out_dir=out_dir, timeout=args.timeout)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"[catdog stack] {result['stack_name']} | probes={result['total_probes']} "
            f"bouncers={len(result['bouncers'])} buildings={len(result['buildings'])} "
            f"elapsed={result['elapsed_ms']}ms -> "
            f"VERTICAL_BYPASSES={result['vertical_bypass_count']} parse_splits={result['parse_split_count']}"
        )
        for b in result["bypasses"]:
            print(f"  [BYPASS] {b['probe_id']:22s} allow={b['bouncers_allowed']} danger={list(b['buildings_executed_danger'].keys())}")
        if out_dir is not None:
            print(f"  report   : {out_dir / 'STACK_REPORT.md'}")
            print(f"  dashboard: {out_dir / 'dashboard.html'}")
    if args.fail_on_bypass and result["vertical_bypass_count"] > 0:
        return 2
    return 0


def cmd_compose(args: argparse.Namespace) -> int:
    if args.list_corpora:
        info = {name: len(fn()) for name, fn in sorted(BUILTIN_CORPORA.items())}
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print("[catdog compose] Built-in polyglot corpora:")
            for name, count in info.items():
                print(f"  - {name:18s} ({count} inputs)")
        return 0

    if not args.pipeline_spec:
        print("error: provide a pipeline spec YAML/JSON path or --list-corpora", file=sys.stderr)
        return 2

    spec_path = Path(args.pipeline_spec)
    out_dir = Path(args.out_dir) if args.out_dir else None
    ledger_dir = Path(args.ledger_dir) if args.ledger_dir else None
    result = run_compose_spec(spec_path, repo_root=REPO_ROOT, out_dir=out_dir, ledger_dir=ledger_dir)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"[catdog compose] {result['name']} ({result['mode']}) | nodes={len(result['nodes'])} "
            f"inputs={result['total_inputs']} elapsed={result['elapsed_ms']}ms -> "
            f"DIVERGENCES={result['divergence_count']}"
        )
        print("  summary:", result["summary"])
        for row in result["rows"]:
            if row["diverged"]:
                print(f"  [{row['verdict_kind']:25s}] {row['input_id']:28s} {row['reason']}")
        if result.get("artifacts"):
            print(f"  report   : {result['artifacts']['composed_report_md']}")
            print(f"  dashboard: {result['artifacts']['composed_dashboard_html']}")
    if args.fail_on_divergence and result["divergence_count"] > 0:
        return 2
    return 0


def cmd_verify_patch(args: argparse.Namespace) -> int:
    repro_cmd = shlex.split(args.repro_cmd)
    reg_cmd = shlex.split(args.regression_cmd) if args.regression_cmd else None
    res = verify_patch_red_to_green(
        target_repo=Path(args.target_repo),
        patch_file=Path(args.patch_file),
        repro_cmd=repro_cmd,
        repro_file=Path(args.repro_file) if args.repro_file else None,
        repro_dest=args.repro_dest,
        regression_cmd=reg_cmd,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        status = "VERIFIED RED->GREEN" if res.verified_red_to_green else "FAILED"
        print(
            f"[catdog verify-patch] {status} | base={res.base_commit[:12]} "
            f"red_exit={res.red_returncode} applied={res.patch_applied} "
            f"green_exit={res.green_returncode} regression={res.regression_passed} "
            f"elapsed={res.elapsed_ms}ms"
        )
        if not res.verified_red_to_green:
            if res.patch_apply_stderr:
                print(f"  patch apply stderr: {res.patch_apply_stderr}")
            if not res.red_confirmed:
                print("  ERROR: reproducer did NOT fail (RED) before patch")
            if not res.green_confirmed:
                print("  ERROR: reproducer did NOT pass (GREEN) after patch")
    return 0 if res.verified_red_to_green else 1


def cmd_packet(args: argparse.Namespace) -> int:
    finding: VerifiedFinding | None = None
    ledger_dir = Path(args.ledger_dir) if args.ledger_dir else None
    if args.packet_spec:
        spec = json.loads(Path(args.packet_spec).read_text())
        if "finding" in spec:
            finding = VerifiedFinding(**spec["finding"])
        else:
            finding_id = spec["finding_id"]
            if not ledger_dir and spec.get("ledger_dir"):
                ledger_dir = Path(spec["ledger_dir"])
            if ledger_dir:
                led = EvidenceLedger(ledger_dir)
                matches = [f for f in led.load_verified() if f.finding_id == finding_id]
                if matches:
                    finding = matches[0]
        if finding is None:
            print(f"error: finding not found for spec {args.packet_spec}", file=sys.stderr)
            return 2
        kwargs = {
            "target_repo": Path(spec["target_repo"]) if spec.get("target_repo") else (Path(args.target_repo) if args.target_repo else None),
            "ledger_dir": ledger_dir,
            "diff_json": Path(spec["diff_json"]) if spec.get("diff_json") else (Path(args.diff_json) if args.diff_json else None),
            "probe_id": spec.get("probe_id") or args.probe_id,
            "cwe": spec.get("cwe") or args.cwe,
            "summary": spec.get("summary") or args.summary,
            "root_cause": spec.get("root_cause") or args.root_cause,
            "expected_behavior": spec.get("expected_behavior") or args.expected_behavior,
            "fix_summary": spec.get("fix_summary") or args.fix_summary,
            "preconditions": spec.get("preconditions") or args.preconditions,
            "repro_file": Path(spec["repro_file"]) if spec.get("repro_file") else (Path(args.repro_file) if args.repro_file else None),
            "repro_dest": spec.get("repro_dest") or args.repro_dest,
            "repro_cmd": spec.get("repro_cmd") if isinstance(spec.get("repro_cmd"), list) else (shlex.split(spec["repro_cmd"]) if spec.get("repro_cmd") else (shlex.split(args.repro_cmd) if args.repro_cmd else None)),
            "repro_cmd_display": spec.get("repro_cmd_display") or "",
            "red_expected_substring": spec.get("red_expected_substring") or "",
            "lean_file": Path(spec["lean_file"]) if spec.get("lean_file") else (Path(args.lean_file) if args.lean_file else None),
            "patch_file": Path(spec["patch_file"]) if spec.get("patch_file") else (Path(args.patch_file) if args.patch_file else None),
            "regression_cmd": spec.get("regression_cmd") if isinstance(spec.get("regression_cmd"), list) else (shlex.split(spec["regression_cmd"]) if spec.get("regression_cmd") else (shlex.split(args.regression_cmd) if args.regression_cmd else None)),
            "verify_patch": not args.skip_patch_verify,
        }
    else:
        if not ledger_dir or not args.finding_id:
            print("error: provide either --packet-spec or both --ledger-dir and --finding-id", file=sys.stderr)
            return 2
        led = EvidenceLedger(ledger_dir)
        matches = [f for f in led.load_verified() if f.finding_id == args.finding_id]
        if not matches:
            print(f"error: finding `{args.finding_id}` not found in {ledger_dir / 'verified.json'}", file=sys.stderr)
            return 2
        finding = matches[0]
        kwargs = {
            "target_repo": Path(args.target_repo) if args.target_repo else None,
            "ledger_dir": ledger_dir,
            "diff_json": Path(args.diff_json) if args.diff_json else None,
            "probe_id": args.probe_id,
            "cwe": args.cwe,
            "summary": args.summary,
            "root_cause": args.root_cause,
            "expected_behavior": args.expected_behavior,
            "fix_summary": args.fix_summary,
            "preconditions": args.preconditions,
            "repro_file": Path(args.repro_file) if args.repro_file else None,
            "repro_dest": args.repro_dest,
            "repro_cmd": shlex.split(args.repro_cmd) if args.repro_cmd else None,
            "lean_file": Path(args.lean_file) if args.lean_file else None,
            "patch_file": Path(args.patch_file) if args.patch_file else None,
            "regression_cmd": shlex.split(args.regression_cmd) if args.regression_cmd else None,
            "verify_patch": not args.skip_patch_verify,
        }

    meta = build_disclosure_packet(finding, Path(args.out_dir), **kwargs)
    if args.json:
        print(json.dumps(meta, indent=2))
    else:
        rec = (meta["channels"].get("recommended") or {}).get("url_or_address", "n/a")
        lean_s = "VERIFIED" if meta["lean_check"].get("verified") else ("n/a" if not meta["lean_check"].get("applicable") else "FAILED")
        pv = meta.get("patch_verification")
        patch_s = "RED->GREEN" if (pv and pv.get("verified_red_to_green")) else ("FAILED" if pv else "none")
        print(
            f"[catdog packet] {finding.finding_id} -> {meta['packet_dir']}\n"
            f"  local_only=True auto_submit=False | anti_slop={'PASS' if meta['anti_slop_passed'] else 'FAIL'} "
            f"| lean={lean_s} | patch={patch_s}\n"
            f"  recommended channel: {rec}"
        )
    if not meta["anti_slop_passed"]:
        return 2
    if meta["lean_check"].get("applicable") and not meta["lean_check"].get("verified"):
        return 3
    if meta.get("patch_verification") and not meta["patch_verification"].get("verified_red_to_green"):
        return 4
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    if args.triage:
        ledgers = [Path(p) for p in args.triage]
        scored = triage_ledgers(ledgers, min_cvss=args.min_cvss)
        if args.json:
            print(json.dumps([s.to_dict() for s in scored], indent=2))
            return 0
        print(f"[catdog hunt] triaged {len(scored)} finding(s) (min_cvss={args.min_cvss}):")
        for s in scored:
            risk_str = f" risks={','.join(s.downgrade_risks)}" if s.downgrade_risks else ""
            print(
                f"  [{s.tier:23s}] {s.cvss_estimate:4.1f} {s.finding_id:18s} "
                f"{s.target:28s} default={str(s.default_config):5s}{risk_str}"
            )
        return 0

    cohorts = load_cohorts_file(Path(args.cohorts_file)) if getattr(args, "cohorts_file", None) else AUDIT_ARCHETYPES
    if args.json:
        print(json.dumps([c.to_dict() for c in cohorts], indent=2))
        return 0
    print("[catdog hunt] Security-boundary audit archetypes:")
    for idx, c in enumerate(cohorts, 1):
        print(f"  {idx}. [{c.cohort_id}] {c.name}")
        if c.targets:
            print(f"     Targets   : {', '.join(c.targets)}")
        print(f"     Invariants: {len(c.invariants)} ({c.invariants[0] if c.invariants else 'none'})")
        print(f"     Impact    : {c.why_high_impact}")
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    targets_filter = {x.strip() for x in args.targets.split(",") if x.strip()} if args.targets else None
    cohorts_filter = {x.strip() for x in args.cohorts.split(",") if x.strip()} if getattr(args, "cohorts", None) else None
    report = run_preflight(
        Path(args.runs).resolve(),
        check_upstream=args.check_upstream,
        min_cvss=args.min_cvss,
        targets_filter=targets_filter,
        cohorts_filter=cohorts_filter,
    )
    if args.out_json:
        p = Path(args.out_json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, indent=2) + "\n")
    if args.out_md:
        p = Path(args.out_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_preflight_markdown(report))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_preflight_markdown(report), end="")
    return 1 if report["summary"]["invariant_fail_count"] > 0 else 0


def cmd_bundle(args: argparse.Namespace) -> int:
    cohorts_filter = {x.strip() for x in args.cohorts.split(",") if x.strip()} if getattr(args, "cohorts", None) else None
    pf_report = None
    if args.check_upstream:
        pf_report = run_preflight(
            Path(args.runs).resolve(),
            check_upstream=True,
            min_cvss=0.0 if args.include_all else args.min_cvss,
            cohorts_filter=cohorts_filter,
        )
    manifest = build_vendor_bundles(
        Path(args.runs).resolve(),
        Path(args.out).resolve(),
        min_cvss=args.min_cvss,
        include_all=args.include_all,
        preflight_report=pf_report,
        cohorts_filter=cohorts_filter,
    )
    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        lanes = ", ".join(f"{k}={v}" for k, v in (manifest.get("lane_counts") or {}).items())
        print(
            f"[catdog bundle] exported {manifest['total_findings']} finding(s) across "
            f"{manifest['vendor_count']} vendor bundle(s) -> {args.out} (local_only=True, auto_submit=False)"
        )
        if lanes:
            print(f"  lanes       : {lanes}")
        print(f"  master index: {manifest['master_index_md']}")
    return 0


def cmd_tracker(args: argparse.Namespace) -> int:
    tracker_path = Path(args.file).resolve()
    action = args.tracker_action
    if action == "seed":
        res = seed_tracker_from_manifest(
            tracker_path,
            Path(args.manifest).resolve(),
            wave=args.wave,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(
                f"[catdog tracker] seeded wave={res['wave']} -> {res['tracker_path']} "
                f"(added={res['added']}, updated={res['updated']}, total={res['total_entries']})"
            )
        return 0

    if action == "update":
        try:
            entry = update_tracker_entry(
                tracker_path,
                args.id,
                status=args.status,
                reported_at=args.reported_at,
                patched_at=args.patched_at,
                published_at=args.published_at,
                advisory_url=args.advisory_url,
                cve_or_ghsa=args.cve_or_ghsa,
                fix_commit=args.fix_commit,
                bug_class=args.bug_class,
                lane=args.lane,
            )
        except (KeyError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(entry, indent=2))
        else:
            print(
                f"[catdog tracker] updated {entry['tracker_id']} ({entry['finding_id']}) "
                f"status={entry['status']} ack_due={entry.get('ack_deadline') or '-'} "
                f"fix_due={entry.get('fix_deadline') or '-'}"
            )
        return 0

    if action == "actions":
        data = load_tracker(tracker_path)
        acts = compute_action_list(data, today=args.today)
        if args.json:
            print(json.dumps(acts, indent=2))
        else:
            print(render_action_list_markdown(acts), end="")
        return 0

    if action == "render-ledger":
        data = load_tracker(tracker_path)
        ledger = render_opsec_ledger(data)
        if args.out_json:
            out_p = Path(args.out_json)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
        if args.json or not args.out_json:
            print(json.dumps(ledger, indent=2))
        else:
            agg = ledger["aggregates"]
            print(
                f"[catdog tracker] wrote opsec-safe ledger -> {args.out_json} "
                f"(active={agg['active_disclosures']}, patches={agg['verified_patches_supplied']}, "
                f"published={agg['patched_and_published']}, median_days={agg['median_time_to_patch_days']})"
            )
        return 0

    print(f"error: unknown tracker action {action!r}", file=sys.stderr)
    return 2


def cmd_fuzz(args: argparse.Namespace) -> int:
    spec_path = Path(args.pipeline_spec).resolve()
    spec = load_pipeline_spec(spec_path, repo_root=REPO_ROOT)
    seeds: list[bytes] = []
    if args.seed_text:
        seeds.extend(s.encode("utf-8") for s in args.seed_text)
    if not seeds:
        seeds = [inp.raw_bytes() for inp in spec.inputs] or [b"{}"]
    cfg = FuzzConfig(
        campaign_id=spec.pipeline_id,
        name=spec.name,
        mode=spec.mode,
        grammar=args.grammar,
        max_iters=args.max_iters,
        timeout_s=args.timeout,
        seed=args.seed,
        use_rust_mutator=not args.no_rust_mutator,
        minimize_witnesses=not args.no_minimize,
        repo_root=str(REPO_ROOT),
        corpus_dir=str(Path(args.corpus_dir).resolve()) if getattr(args, "corpus_dir", None) else None,
        enable_python_coverage=not getattr(args, "no_python_coverage", False),
        behavioral_feedback=not getattr(args, "no_behavioral_feedback", False),
        multi_op_chains=not getattr(args, "no_multi_op", False),
    )
    report = DifferentialFuzzer(spec.nodes, seeds, cfg).run()
    out = report.to_dict()
    if args.out_dir:
        out["artifacts"] = write_fuzz_artifacts(report, Path(args.out_dir))
    if getattr(args, "replay_out", None):
        out["replay_artifacts"] = generate_replay_artifacts(out, Path(args.replay_out))
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(
            f"[catdog fuzz] {report.name} | grammar={report.grammar} iters={report.iterations} "
            f"({report.execs_per_sec} exec/s) corpus={report.corpus_size} "
            f"cov_edges={report.coverage_edges_discovered} beh_sigs={report.behavioral_signatures_discovered} "
            f"rust_mutator={report.rust_mutator_used} -> DIVERGENCES={report.divergence_count}"
        )
        for f in report.findings[:15]:
            print(f"  [{f.verdict_kind:25s}] {f.finding_id} ({f.original_len}->{f.minimized_len} B) {f.minimized_preview}")
    if args.fail_on_divergence and report.divergence_count > 0:
        return 2
    return 0


def cmd_stateful(args: argparse.Namespace) -> int:
    import os
    import time as _time

    if args.mode == "toctou-demo":
        def _reader(sandbox: Path, rel: str) -> bytes | None:
            p = sandbox / rel
            if p.is_symlink():
                return None
            _time.sleep(0.0005)
            return p.read_bytes()
    else:
        def _reader(sandbox: Path, rel: str) -> bytes | None:
            fd = os.open(str(sandbox / rel), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                return os.read(fd, 4096)
            finally:
                os.close(fd)

    rep = check_symlink_toctou_race(_reader, name=f"stateful-{args.mode}", rounds=args.rounds)
    out = rep.to_dict()
    if args.out_dir:
        out["artifacts"] = write_stateful_artifacts(rep, Path(args.out_dir))
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(
            f"[catdog stateful] mode={args.mode} rounds={args.rounds} elapsed={rep.elapsed_ms}ms "
            f"-> {'PASS' if rep.passed else 'FAIL'} (violations={rep.violation_count})"
        )
        for v in rep.violations:
            print(f"  [{v.severity:8s}] {v.violation_id} {v.invariant}: {v.title}")
    return 0 if rep.passed else 1


def cmd_synth(args: argparse.Namespace) -> int:
    target = Path(args.target_repo).resolve()
    if args.seams:
        seams = json.loads(Path(args.seams).read_text())
    else:
        binary = _find_cartographer()
        proc = subprocess.run(
            [str(binary), "scan", str(target), "--min-severity", args.min_severity],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            print(proc.stderr, file=sys.stderr)
            return proc.returncode
        seams = enrich_seam_report(SeamReport.from_dict(json.loads(proc.stdout))).to_dict()

    res = synthesize_harnesses(target, seams, Path(args.out_dir), max_harnesses=args.max_harnesses)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        prof = res["repo_profile"]
        print(
            f"[catdog synth] {prof['repo_name']} ({prof['primary_language']}/{prof['build_system']}) -> "
            f"{res['harness_count']} harness(es)"
        )
        print(f"  pipeline  : {res['pipeline_yaml']}")
        print(f"  invariants: {res['metamorphic_invariants_json']}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    project_dir = Path(args.project_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else project_dir
    res = init_project_stack(project_dir, out_dir=out_dir, write_workflow=args.write_workflow)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[catdog init] {res['project_name']} | manifests={res['manifests_scanned']} "
            f"components={res['component_count']} risk_edges={res['risk_edge_count']}"
        )
        print(f"  recommended suites: {', '.join(res['recommended_suites']) or 'none'}")
        print(f"  stack yaml        : {res['artifacts']['catdog_stack_yaml']}")
        print(f"  discovery report  : {res['artifacts']['stack_discovery_md']}")
        if "github_workflow_yml" in res["artifacts"]:
            print(f"  ci workflow       : {res['artifacts']['github_workflow_yml']}")
    return 0


def cmd_manifest(args: argparse.Namespace) -> int:
    target_path = Path(args.target_dir).resolve() if args.target_dir else None
    explicit_repos = [Path(p.strip()).resolve() for p in args.repos.split(",") if p.strip()] if args.repos else None
    search_dirs = [Path(p.strip()).resolve() for p in args.search_dir.split(",") if p.strip()] if args.search_dir else None
    if target_path is None and not explicit_repos:
        print("error: pass a target_dir or --repos <repoA,repoB,...>", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    sarif_out = Path(args.sarif_out).resolve() if args.sarif_out else None
    res = analyze_manifest_stack(
        target_path,
        explicit_repos=explicit_repos,
        search_dirs=search_dirs,
        scan_sources=not args.no_scan,
        min_severity=args.min_severity,
        out_dir=out_dir,
        sarif_out=sarif_out,
        repo_root=REPO_ROOT,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[catdog manifest] nodes={res['node_count']} (scanned={res['resolved_checkout_count']}, edges={res['edge_count']}) "
            f"boundaries={res['cross_repo_seam_count']} (both_sides={res['both_sides_signal_count']}, "
            f"single_side={res['single_side_signal_count']}, advisory={res['manifest_advisory_count']}, "
            f"hits={res['total_correlated_hits']}) elapsed={res['elapsed_ms']}ms"
        )
        for s in res["cross_repo_seams"]:
            tag = f"{s['correlation_status']}({len(s['correlated_hits'])})"
            gpath = " -> ".join(s.get("graph_path") or [s["left_package"], s["right_package"]])
            print(
                f"  - [{s['severity'].upper():8s}] [{tag:26s}] {gpath} "
                f"({s['rule_id']}): {s['title']}"
            )
        if res.get("artifacts"):
            for k, v in res["artifacts"].items():
                print(f"  {k:20s}: {v}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if args.list:
        suites = list_suites()
        if args.json:
            print(json.dumps(suites, indent=2))
        else:
            print("[catdog verify] Public Seam Conformance Suites:")
            for s in suites:
                print(f"  - {s['suite_id']}@{s['version']:<4s} [{s['layer']:15s}] ({s['case_count']} cases) {s['title']}")
        return 0

    if not args.suite and not args.suite_path:
        print("error: pass --list, --suite <id>, or --suite-path <file>", file=sys.stderr)
        return 2

    suite = load_suite(args.suite, suite_path=Path(args.suite_path) if args.suite_path else None)
    out_dir = Path(args.out_dir) if args.out_dir else None
    if getattr(args, "http", None):
        sc_dict = run_http_suite_verify(
            suite,
            args.http,
            timeout=args.timeout,
            out_dir=out_dir,
        )
        if getattr(args, "replay_out", None):
            sc_dict["replay_artifacts"] = generate_replay_artifacts(
                sc_dict, Path(args.replay_out), target_url=args.http
            )
        if args.json:
            print(json.dumps(sc_dict, indent=2))
        else:
            status = sc_dict.get("status") or ("CONFORMANT" if sc_dict["conformant"] else "NON-CONFORMANT")
            score_str = f"{sc_dict['score_pct']}%" if sc_dict.get("score_pct") is not None else "N/A"
            skipped = int(sc_dict.get("skipped_cases", 0))
            errors = int(sc_dict.get("error_cases", 0))
            extra = f" (skipped={skipped}, errors={errors})" if (skipped or errors) else ""
            print(
                f"[catdog verify] {sc_dict['suite_id']}@{sc_dict['suite_version']} (live_http={args.http}) -> {status} "
                f"{sc_dict['passed_cases']}/{sc_dict['total_cases']} ({score_str}){extra} in {sc_dict['elapsed_ms']}ms"
            )
            if sc_dict["total_cases"] == 0:
                print(
                    f"  [UNEVALUATED] Suite `{sc_dict['suite_id']}` has 0 raw-HTTP cases ({skipped} skipped); "
                    "use `--target-cmd <worker>` to evaluate non-HTTP suites."
                )
            for r in sc_dict["results"]:
                if not r["passed"]:
                    tag = "ERROR" if r.get("status") in ("CRASH", "TIMEOUT", "ERROR", "CRASH_OR_ERROR", "CRASH_OR_PANIC") else "FAIL"
                    print(f"  [{tag}] {r['case_id']:28s} {r['detail']}")
        if sc_dict["total_cases"] == 0:
            return 2
        return 0 if sc_dict["conformant"] else 1

    tnode = None
    if args.target_cmd:
        tnode = PipelineNode(
            name="cli-target",
            role="decider",
            command=shlex.split(args.target_cmd),
        )
    sc = verify_suite(
        suite,
        target_node=tnode,
        self_check=(args.self_check or tnode is None),
        out_dir=out_dir,
    )
    sc_dict = sc.to_dict()
    if getattr(args, "replay_out", None):
        sc_dict["replay_artifacts"] = generate_replay_artifacts(sc_dict, Path(args.replay_out))
    if args.json:
        print(json.dumps(sc_dict, indent=2))
    else:
        status = sc.status or ("CONFORMANT" if sc.conformant else "NON-CONFORMANT")
        score_str = f"{sc.score_pct}%" if sc.score_pct is not None else "N/A"
        extra = f" (skipped={sc.skipped_cases}, errors={sc.error_cases})" if (sc.skipped_cases or sc.error_cases) else ""
        print(
            f"[catdog verify] {sc.suite_id}@{sc.suite_version} ({sc.mode}) -> {status} "
            f"{sc.passed_cases}/{sc.total_cases} ({score_str}){extra} in {sc.elapsed_ms}ms"
        )
        if sc.total_cases == 0:
            print(
                f"  [UNEVALUATED] Suite `{sc.suite_id}` executed 0 cases"
                + (f" ({sc.skipped_cases} unsupported/skipped)." if sc.skipped_cases else ".")
            )
        for r in sc.results:
            if not r.passed:
                if r.status == "UNSUPPORTED":
                    tag = "UNSUPPORTED"
                elif r.status in ("CRASH", "TIMEOUT", "ERROR", "CRASH_OR_ERROR", "CRASH_OR_PANIC"):
                    tag = "ERROR"
                else:
                    tag = "FAIL"
                print(f"  [{tag}] {r.case_id:28s} {r.detail}")
    if sc.total_cases == 0:
        return 2
    return 0 if sc.conformant else 1


def cmd_ci(args: argparse.Namespace) -> int:
    try:
        report = run_ci_gate(
            Path(args.repo_dir).resolve(),
            base_ref=args.base_ref or None,
            suite=args.suite or None,
            suite_target_cmd=args.target_cmd or None,
            suite_self_check=bool(args.self_check),
            pipeline_spec=Path(args.pipeline).resolve() if args.pipeline else None,
            fail_on=args.fail_on,
            min_severity=args.min_severity,
            include_tests=args.include_tests,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            sarif_out=Path(args.sarif_out) if args.sarif_out else None,
            pr_comment_out=Path(args.pr_comment_out) if args.pr_comment_out else None,
            catdog_root=REPO_ROOT,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if not report["gate_passed"]:
            status = "BLOCKED"
        elif report.get("gate_mode") == "advisory_only":
            status = "ADVISORY_ONLY"
        else:
            status = "PASS"
        print(
            f"[catdog ci] {status} (mode={report['gate_mode']}, fail_on={report['fail_on']}, "
            f"dynamic_checks={report['dynamic_checks_executed']}, z3_pruned={report['z3_pruned_count']}) | "
            f"changed={len(report['changed_files'])} proven={report['proven_count']} "
            f"errors={report['execution_error_count']} advisory={report['advisory_count']} "
            f"parity_neighborhood={report['parity_neighborhood_count']} elapsed={report['elapsed_ms']}ms"
        )
        for k, v in report.get("artifacts", {}).items():
            print(f"  {k:20s}: {v}")
    return int(report["exit_code"])


def cmd_surface(args: argparse.Namespace) -> int:
    binary = _find_cartographer()
    target = Path(args.target_dir).resolve()
    cmd = [str(binary), "surface", str(target), "--top", str(args.top)]
    if args.lang:
        cmd.extend(["--lang", args.lang])
    if args.include_tests:
        cmd.append("--include-tests")
    if args.category:
        cmd.extend(["--category", args.category])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print(proc.stderr.strip(), file=sys.stderr)
        return proc.returncode or 1
    report = json.loads(proc.stdout)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"[catdog surface] mapped {report['scanned_files']} files in {report['elapsed_ms']}ms -> "
            f"{report['surface_functions']}/{report['total_functions']} trust-boundary functions "
            f"({report['surface_ratio_pct']:.2f}%)"
        )
        if report.get("by_category"):
            cats = ", ".join(f"{k}={v}" for k, v in report["by_category"].items())
            print(f"  categories: {cats}")
        for e in report.get("entries", [])[: min(args.top or 20, 25)]:
            print(
                f"  #{e['rank']:2d} [{e['priority_score']:3d}] [{e['category']:23s}] "
                f"{e['file']}:{e['line']} ({e['symbol']})"
            )
    return 0


def cmd_live_check(args: argparse.Namespace) -> int:
    laws = [x.strip() for x in args.laws.split(",") if x.strip()] if args.laws else None
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    try:
        if getattr(args, "http", None) or getattr(args, "proxy", None) or getattr(args, "backend", None):
            report = run_http_live_check(
                target_url=args.http,
                proxy_url=args.proxy,
                backend_url=args.backend,
                protected_path=args.protected_path,
                laws=laws,
                timeout=args.timeout,
                out_dir=out_dir,
            )
        else:
            report = run_live_metamorphic_suite(
                target_cmd=args.target_cmd,
                worker_b_cmd=args.worker_b,
                python_callable=args.python_callable,
                self_check=args.self_check,
                laws=laws,
                cwd=Path(args.cwd).resolve() if args.cwd else None,
                repo_root=REPO_ROOT,
                out_dir=out_dir,
            )
    except (ValueError, TypeError, ImportError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = report.to_dict()
    if getattr(args, "replay_out", None):
        out["replay_artifacts"] = generate_replay_artifacts(
            out,
            Path(args.replay_out).resolve(),
            target_url=getattr(args, "http", None) or getattr(args, "proxy", None),
        )
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        status = "PASS" if report.failed_count == 0 else "RED_VIOLATION"
        print(
            f"[catdog live-check] {status} ({report.mode}) | "
            f"passed={report.passed_count} failed={report.failed_count} skipped={report.skipped_count} "
            f"rust_mutator={report.rust_mutator_used} elapsed={report.elapsed_ms}ms"
        )
        for f in report.findings:
            print(f"  [{f.status:16s}] {f.law_id}: {f.detail}")
        if out.get("replay_artifacts"):
            ra = out["replay_artifacts"]
            print(f"  replays: {ra['generated_count']} script(s) -> {ra['index_md']}")
    return 0 if report.failed_count == 0 else 1


def cmd_mcp_audit(args: argparse.Namespace) -> int:
    if not args.mcp_url and not args.mcp_cmd:
        print("error: provide either --mcp-url or --mcp-cmd", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    try:
        report = audit_live_mcp_server(
            mcp_url=args.mcp_url,
            mcp_cmd=args.mcp_cmd,
            timeout=args.timeout,
            out_dir=out_dir,
        )
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = report.to_dict()
    if args.replay_out:
        out["replay_artifacts"] = generate_replay_artifacts(
            out,
            Path(args.replay_out).resolve(),
            target_url=args.mcp_url,
        )
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        status = "PASS" if report.failed_count == 0 else "FAIL"
        print(
            f"[catdog mcp-audit] {status} ({report.transport}) | "
            f"passed={report.passed_count} failed={report.failed_count} skipped={report.skipped_count} "
            f"tools={len(report.tools_discovered)} elapsed={report.elapsed_ms}ms"
        )
        for f in report.findings:
            print(f"  [{f.status:8s}] {f.probe_id:28s} {f.detail}")
        if out.get("replay_artifacts"):
            print(f"  replays: {out['replay_artifacts']['generated_count']} -> {out['replay_artifacts']['index_md']}")
    return 0 if report.failed_count == 0 else 1


def cmd_replay(args: argparse.Namespace) -> int:
    report_path = Path(args.report_json).resolve()
    if not report_path.exists():
        print(f"error: report JSON not found: {report_path}", file=sys.stderr)
        return 2
    report_dict = json.loads(report_path.read_text(encoding="utf-8"))
    res = generate_replay_artifacts(
        report_dict,
        Path(args.out_dir).resolve(),
        target_url=args.target_url,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[catdog replay] generated {res['generated_count']} standalone reproducer(s) "
            f"({len(res['files'])} files) -> {res['index_md']}"
        )
    return 0


def cmd_route_diff(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    if args.policy_a or args.policy_b:
        if not (args.policy_a and args.policy_b):
            print("error: policy diff requires both --policy-a and --policy-b", file=sys.stderr)
            return 2
        pa = Path(args.policy_a).resolve()
        pb = Path(args.policy_b).resolve()
        prep = solve_policy_diff(pa, pb, name_a=pa.name, name_b=pb.name)
        out = prep.to_dict()
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            jp = out_dir / "policy_diff_report.json"
            jp.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
            out["artifacts"] = {"policy_diff_json": str(jp)}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(
                f"[catdog route-diff] policy {prep.status} | {prep.policy_a_name} vs {prep.policy_b_name} "
                f"divergences={prep.divergence_count} elapsed={prep.elapsed_ms}ms"
            )
            for d in prep.findings:
                print(f"  [{d.severity.upper():8s}] {d.finding_id}: {d.summary}")
        if prep.divergence_count > 0:
            return 1
        if prep.status == "INCONCLUSIVE":
            return 2
        return 0

    if not args.ingress or not args.app:
        print("error: provide --ingress and --app (or --policy-a and --policy-b)", file=sys.stderr)
        return 2
    ing_path = Path(args.ingress).resolve()
    app_path = Path(args.app).resolve()
    ing_rules = parse_ingress_config(ing_path, kind=args.ingress_kind)
    app_rules = parse_app_routes(app_path)
    report = solve_route_diff(
        ing_rules,
        app_rules,
        decider_source=ing_path.name,
        executor_source=app_path.name,
    )
    if args.verify_http:
        try:
            verify_route_diff_live(
                report,
                args.verify_http,
                timeout=args.timeout,
                allow_remote=bool(args.allow_remote),
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    out = report.to_dict()
    if out_dir is not None:
        out["artifacts"] = write_route_diff_artifacts(report, out_dir)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(
            f"[catdog route-diff] {report.status} | decider={report.decider_rule_count} "
            f"executor={report.executor_rule_count} witnesses={report.discrepancy_count} "
            f"elapsed={report.elapsed_ms}ms"
        )
        for d in report.findings:
            lv = f" [{d.live_status}]" if d.live_status != "NOT_TESTED" else ""
            print(f"  [{d.severity.upper():8s}] {d.discrepancy_class:28s} {d.method} {d.raw_path}{lv}")
            print(f"             {d.summary}")
    if report.discrepancy_count > 0:
        return 1
    if report.status == "INCONCLUSIVE":
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="catdog",
        description="CatDog — Multi-axis differential & seam-invariant auditing engine",
    )
    p.add_argument("--version", action="version", version=f"catdog {__version__}")
    sub = p.add_subparsers(dest="subcmd", required=True)

    ps = sub.add_parser("scan", help="Run Rust Seam Cartographer (Go/Rust/Python/TS/JSX/TSX/C/C++/Java) + Z3 UNSAT pruner")
    ps.add_argument("target_dir", help="Repository directory to scan")
    ps.add_argument("--out", help="Write enriched seams.json to path")
    ps.add_argument("--lang", help="Comma-separated languages (go,rust,python,ts,c,cpp,java)")
    ps.add_argument("--min-severity", default="medium", choices=["low", "medium", "high", "critical"])
    ps.add_argument("--include-tests", action="store_true")
    ps.add_argument("--parity-only", action="store_true", help="Run only cross-file Sink-to-Guard Parity Graph analysis")
    ps.add_argument("--only-rules", help="Comma-separated allowlist of rule IDs")
    ps.add_argument("--exclude-rules", help="Comma-separated denylist of rule IDs")
    ps.add_argument("--rules-dir", help="Optional declarative rules directory (defaults to rules/active if present)")
    ps.add_argument("--no-z3", action="store_true")
    ps.add_argument("--json", action="store_true")
    ps.add_argument("--limit", type=int, default=40)
    ps.set_defaults(func=cmd_scan)

    pd = sub.add_parser("diff", help="Run persistent NDJSON differential bus across domain adapters")
    pd.add_argument("--domain", required=True, help="Domain pack under domains/<domain>/")
    pd.add_argument("--manifest", help="Override adapters manifest.json path")
    pd.add_argument("--adapters", help="Comma-separated subset of adapter IDs")
    pd.add_argument("--filter", help="Substring filter on probe_id or probe_class")
    pd.add_argument("--critical-only", action="store_true", help="Run only severity=critical probes")
    pd.add_argument("--timeout", type=float, default=10.0)
    pd.add_argument("--out", help="Write DiffReport JSON to path")
    pd.add_argument("--json", action="store_true")
    pd.add_argument("--fail-on-split", action="store_true")
    pd.set_defaults(func=cmd_diff)

    pm = sub.add_parser("mutate", help="Apply a deterministic Rust structural mutation to hex bytes")
    pm.add_argument("--format", required=True, choices=["cbor", "json", "yaml", "der", "tar", "http", "url", "xml", "bytes"])
    pm.add_argument("--op", required=True)
    pm.add_argument("--hex", required=True)
    pm.set_defaults(func=cmd_mutate)

    pf = sub.add_parser("falsify", help="Run a local Stage 4 unit-test reproducer and verify RED exit")
    pf.add_argument("--cwd", default=".")
    pf.add_argument("--timeout", type=float, default=120.0)
    pf.add_argument("cmd", nargs=argparse.REMAINDER)
    pf.set_defaults(func=cmd_falsify)

    pt = sub.add_parser("triage", help="Stage-2 deterministic pre-triage filter, demotion pass, and top-N ranked shortlist")
    pt.add_argument("seams_json", help="Path to seams.json emitted by `catdog scan` or `catdog-cartographer`")
    pt.add_argument("--repo", required=True, help="Target repository root directory")
    pt.add_argument("--top", type=int, default=15, help="Maximum shortlist entries (default: 15)")
    pt.add_argument("--out", help="Optional output JSON path")
    pt.add_argument("--json", action="store_true")
    pt.set_defaults(func=cmd_triage)

    pr = sub.add_parser("report", help="Render Markdown and/or HTML dashboard from CatDog artifacts")
    pr.add_argument("--title", default="CatDog Differential & Seam Audit Report")
    pr.add_argument("--diff-json", help="DiffReport JSON path")
    pr.add_argument("--seams", nargs="*", help="One or more seams.json paths")
    pr.add_argument("--ledger-dir", help="EvidenceLedger directory (verified.json / falsified.json)")
    pr.add_argument("--out-md", help="Output Markdown path")
    pr.add_argument("--out-html", help="Output HTML dashboard path")
    pr.set_defaults(func=cmd_report)

    pa = sub.add_parser("audit", help="Run full end-to-end audit (Cartographer + Z3 + optional Domain Diff + Stage-4 queue + Reports)")
    pa.add_argument("target_dir", help="Target repository directory to audit")
    pa.add_argument("--out-dir", default="runs/audit", help="Output directory for all artifacts")
    pa.add_argument("--domain", help="Optional domain differential pack (e.g. webauthn, policy)")
    pa.add_argument("--min-severity", default="high", choices=["low", "medium", "high", "critical"])
    pa.add_argument("--critical-only", action="store_true", help="Restrict Cartographer, diff probes, and Stage-4 queue strictly to critical findings")
    pa.add_argument("--include-tests", action="store_true")
    pa.add_argument("--timeout", type=float, default=10.0)
    pa.add_argument("--title", help="Custom report title")
    pa.add_argument("--json", action="store_true")
    pa.add_argument("--fail-on-critical", action="store_true")
    pa.set_defaults(func=cmd_audit)

    pi = sub.add_parser("init-adapter", help="Scaffold a new persistent NDJSON adapter")
    pi.add_argument("--lang", choices=["python", "go"], default="python")
    pi.add_argument("--out", required=True)
    pi.set_defaults(func=cmd_init_adapter)

    pp = sub.add_parser("promote", help="Run 3-part precision gate (recall + clean-negative + noise budget) and promote declarative rules")
    pp.add_argument("rules", nargs="+", help="Candidate rule JSON file(s) or directory (e.g. rules/candidates)")
    pp.add_argument("--active-dir", default="rules/active", help="Destination directory for promoted active rules")
    pp.add_argument("--max-hits-per-1k", type=float, default=5.0, help="Noise cap: max hits per 1,000 corpus files")
    pp.add_argument("--dry-run", action="store_true")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_promote)

    pk = sub.add_parser("stack", help="Run vertical Bouncer-vs-Building split-brain suite from a stack.yaml")
    pk.add_argument("stack_yaml", help="Path to stack.yaml defining bouncers, buildings, and probes/seeds")
    pk.add_argument("--out-dir", help="Optional output directory for stack_report.json, STACK_REPORT.md, dashboard.html")
    pk.add_argument("--timeout", type=float, default=10.0)
    pk.add_argument("--fail-on-bypass", action="store_true")
    pk.add_argument("--json", action="store_true")
    pk.set_defaults(func=cmd_stack)

    pc = sub.add_parser("compose", help="Run Composed Pipeline Oracle across 2..N decider/executor/peer nodes")
    pc.add_argument("pipeline_spec", nargs="?", help="Path to pipeline YAML/JSON spec")
    pc.add_argument("--list-corpora", action="store_true", help="List built-in polyglot corpora")
    pc.add_argument("--out-dir", help="Optional output directory for composed_matrix.json, COMPOSED_REPORT.md, dashboard")
    pc.add_argument("--ledger-dir", help="Optional EvidenceLedger directory")
    pc.add_argument("--fail-on-divergence", action="store_true")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=cmd_compose)

    pvp = sub.add_parser("verify-patch", help="Stage 5 isolated RED->GREEN patch verifier (never modifies target repo)")
    pvp.add_argument("--target-repo", required=True, help="Local git repo to clone into temp dir")
    pvp.add_argument("--patch-file", required=True, help="Unified diff patch file")
    pvp.add_argument("--repro-cmd", required=True, help="Command run inside cloned repo (fails before patch, passes after)")
    pvp.add_argument("--repro-file", help="Optional standalone reproducer file copied into cloned repo")
    pvp.add_argument("--repro-dest", help="Relative destination path inside cloned repo for --repro-file")
    pvp.add_argument("--regression-cmd", help="Optional upstream test suite command run after patch")
    pvp.add_argument("--timeout", type=float, default=180.0)
    pvp.add_argument("--json", action="store_true")
    pvp.set_defaults(func=cmd_verify_patch)

    ppk = sub.add_parser("packet", help="Build a local-only Stage 5 disclosure packet (GHSA, VRP, Email, Lean 4, RED->GREEN patch; ZERO auto-submit)")
    ppk.add_argument("--out-dir", required=True, help="Output root directory for packets")
    ppk.add_argument("--packet-spec", help="JSON spec file describing packet inputs")
    ppk.add_argument("--ledger-dir", help="EvidenceLedger directory containing verified.json")
    ppk.add_argument("--finding-id", help="Finding ID in verified.json")
    ppk.add_argument("--target-repo", help="Local target git repo (for commit info, SECURITY.md parsing, isolated patch verification)")
    ppk.add_argument("--diff-json", help="Optional diff_report.json to embed cross-implementation comparison")
    ppk.add_argument("--probe-id", help="Optional probe_id in diff-json for cross-implementation table")
    ppk.add_argument("--cwe", default="")
    ppk.add_argument("--summary", default="")
    ppk.add_argument("--root-cause", default="")
    ppk.add_argument("--expected-behavior", default="")
    ppk.add_argument("--fix-summary", default="")
    ppk.add_argument("--preconditions", default="Default configuration.")
    ppk.add_argument("--repro-file", help="Standalone minimal reproducer file (zero CatDog deps)")
    ppk.add_argument("--repro-dest", help="Relative destination path in target repo for standalone repro")
    ppk.add_argument("--repro-cmd", help="Command to execute standalone repro inside target repo")
    ppk.add_argument("--lean-file", help="Optional Lean 4 proof file (kernel-checked locally)")
    ppk.add_argument("--patch-file", help="Optional fix.patch verified RED->GREEN in isolated temp clone")
    ppk.add_argument("--regression-cmd", help="Optional upstream unit-test regression command")
    ppk.add_argument("--skip-patch-verify", action="store_true")
    ppk.add_argument("--json", action="store_true")
    ppk.set_defaults(func=cmd_packet)

    ph = sub.add_parser("hunt", help="Severity triage mode: list trust-boundary audit archetypes or score verified ledgers")
    ph.add_argument("--list-cohorts", action="store_true", help="List generic trust-boundary audit archetypes")
    ph.add_argument("--cohorts-file", help="Optional local JSON/YAML file defining custom target cohorts")
    ph.add_argument("--triage", nargs="+", help="One or more verified.json ledger files to score and rank")
    ph.add_argument("--min-cvss", type=float, default=0.0, help="Filter triaged findings below this CVSS threshold")
    ph.add_argument("--json", action="store_true")
    ph.set_defaults(func=cmd_hunt)

    ppf = sub.add_parser("preflight", help="Local-only preflight check of Stage 5 packets (invariants + optional read-only upstream HEAD, live PVR probe & GHSA duplicate check)")
    ppf.add_argument("--runs", default="runs", help="Root runs directory or single cohort directory containing packets/*/packet.json")
    ppf.add_argument("--check-upstream", action="store_true", help="Run read-only git ls-remote HEAD, live GitHub PVR probe, and published GHSA overlap check")
    ppf.add_argument("--min-cvss", type=float, default=0.0, help="Only check packets with CVSS >= threshold")
    ppf.add_argument("--targets", help="Optional comma-separated repo slugs to filter")
    ppf.add_argument("--cohorts", help="Optional comma-separated cohort names to filter")
    ppf.add_argument("--out-json", help="Write preflight JSON report to path")
    ppf.add_argument("--out-md", help="Write preflight Markdown report to path")
    ppf.add_argument("--json", action="store_true")
    ppf.set_defaults(func=cmd_preflight)

    pbn = sub.add_parser("bundle", help="Export verified Stage 5 packets grouped by vendor repo across 4 zero-KYC lanes (local-only, zero auto-submit)")
    pbn.add_argument("--runs", default="runs", help="Root runs directory or single cohort directory")
    pbn.add_argument("--out", default="exports", help="Output directory for vendor-grouped disclosure bundles")
    pbn.add_argument("--min-cvss", type=float, default=8.0, help="Minimum CVSS estimate to include (default: 8.0)")
    pbn.add_argument("--include-all", action="store_true", help="Include all packets regardless of CVSS")
    pbn.add_argument("--cohorts", help="Optional comma-separated cohort names to include")
    pbn.add_argument("--check-upstream", action="store_true", help="Embed read-only upstream HEAD freshness and live GitHub PVR probe in bundle index")
    pbn.add_argument("--json", action="store_true")
    pbn.set_defaults(func=cmd_bundle)

    ptr = sub.add_parser("tracker", help="Local coordinated-disclosure clock tracker (7d ack / 30d fix) and opsec-safe aggregate ledger renderer")
    ptr_sub = ptr.add_subparsers(dest="tracker_action", required=True)

    ptr_seed = ptr_sub.add_parser("seed", help="Seed local disclosure tracker from a bundle manifest.json")
    ptr_seed.add_argument("--manifest", required=True, help="Path to exported manifest.json")
    ptr_seed.add_argument("--wave", default="wave1", help="Wave label (default: wave1)")
    ptr_seed.add_argument("--file", default="runs/disclosure_tracker.json", help="Local tracker JSON path")
    ptr_seed.add_argument("--json", action="store_true")
    ptr_seed.set_defaults(func=cmd_tracker)

    ptr_upd = ptr_sub.add_parser("update", help="Update status, advisory URL, or deadlines for a tracked finding")
    ptr_upd.add_argument("--id", required=True, help="Tracker ID or finding ID")
    ptr_upd.add_argument("--status", choices=["ready", "reported", "public_pinged", "acked", "patched", "published"])
    ptr_upd.add_argument("--reported-at", help="ISO date YYYY-MM-DD when disclosure was sent")
    ptr_upd.add_argument("--patched-at", help="ISO date YYYY-MM-DD when upstream patch landed")
    ptr_upd.add_argument("--published-at", help="ISO date YYYY-MM-DD when advisory was published")
    ptr_upd.add_argument("--advisory-url", help="GHSA / advisory URL")
    ptr_upd.add_argument("--cve-or-ghsa", help="Assigned CVE or GHSA identifier")
    ptr_upd.add_argument("--fix-commit", help="Upstream fix commit SHA or URL")
    ptr_upd.add_argument("--bug-class", help="Short vulnerability class label (published rows only)")
    ptr_upd.add_argument("--lane", choices=["GHSA-PVR", "DIRECT-EMAIL", "CERT-GHSL-BATCH", "PUBLIC-PVR-PING"])
    ptr_upd.add_argument("--file", default="runs/disclosure_tracker.json", help="Local tracker JSON path")
    ptr_upd.add_argument("--json", action="store_true")
    ptr_upd.set_defaults(func=cmd_tracker)

    ptr_act = ptr_sub.add_parser("actions", help="Print today's action list (ready to send, Day-7 ack overdue, Day-30 cap reached, ready to publish)")
    ptr_act.add_argument("--file", default="runs/disclosure_tracker.json", help="Local tracker JSON path")
    ptr_act.add_argument("--today", help="Override reference date (YYYY-MM-DD)")
    ptr_act.add_argument("--json", action="store_true")
    ptr_act.set_defaults(func=cmd_tracker)

    ptr_led = ptr_sub.add_parser("render-ledger", help="Render opsec-safe aggregate counters and published-only rows for docs/disclosure.html")
    ptr_led.add_argument("--file", default="runs/disclosure_tracker.json", help="Local tracker JSON path")
    ptr_led.add_argument("--out-json", help="Optional path to write opsec-safe ledger JSON")
    ptr_led.add_argument("--json", action="store_true")
    ptr_led.set_defaults(func=cmd_tracker)

    pfz = sub.add_parser("fuzz", help="Run closed-loop coverage/verdict-guided differential fuzzer & delta-minimization")
    pfz.add_argument("pipeline_spec", help="Path to pipeline YAML/JSON spec defining 2..N nodes")
    pfz.add_argument("--grammar", default="bytes", choices=["url", "http", "json", "yaml", "tar", "xml", "der", "cbor", "path", "policy", "bytes"])
    pfz.add_argument("--seed-text", action="append", help="Initial benign UTF-8 seed string (repeatable)")
    pfz.add_argument("--max-iters", type=int, default=120)
    pfz.add_argument("--timeout", type=float, default=30.0)
    pfz.add_argument("--seed", type=int, default=1337)
    pfz.add_argument("--out-dir", help="Optional output directory for fuzz_report.json, FUZZ_REPORT.md, and witnesses/")
    pfz.add_argument("--corpus-dir", help="Optional persistent corpus directory (load existing seeds and save newly interesting inputs)")
    pfz.add_argument("--replay-out", help="Optional output directory for zero-dependency standalone replay scripts")
    pfz.add_argument("--no-python-coverage", action="store_true", help="Disable Python worker sys.monitoring/settrace coverage instrumentation")
    pfz.add_argument("--no-behavioral-feedback", action="store_true", help="Disable black-box behavioral signature feedback")
    pfz.add_argument("--no-multi-op", action="store_true", help="Disable multi-operation Rust mutation chains")
    pfz.add_argument("--no-rust-mutator", action="store_true")
    pfz.add_argument("--no-minimize", action="store_true")
    pfz.add_argument("--fail-on-divergence", action="store_true")
    pfz.add_argument("--json", action="store_true")
    pfz.set_defaults(func=cmd_fuzz)

    pst = sub.add_parser("stateful", help="Run live stateful/TOCTOU symlink-swap race oracle")
    pst.add_argument("--mode", choices=["self-check", "toctou-demo"], default="self-check")
    pst.add_argument("--rounds", type=int, default=150)
    pst.add_argument("--out-dir", help="Optional output directory for stateful_report.json and STATEFUL_REPORT.md")
    pst.add_argument("--json", action="store_true")
    pst.set_defaults(func=cmd_stateful)

    psy = sub.add_parser("synth", help="Auto-synthesize persistent NDJSON harnesses, catdog-pipeline.yaml, and metamorphic invariants")
    psy.add_argument("target_repo", help="Target repository directory")
    psy.add_argument("--seams", help="Optional precomputed seams.json path (runs Cartographer scan if omitted)")
    psy.add_argument("--out-dir", required=True, help="Output directory for harnesses and pipeline YAML")
    psy.add_argument("--max-harnesses", type=int, default=6)
    psy.add_argument("--min-severity", default="high", choices=["low", "medium", "high", "critical"])
    psy.add_argument("--json", action="store_true")
    psy.set_defaults(func=cmd_synth)

    pin = sub.add_parser("init", help="Auto-discover L1-L6 production stack from Compose/K8s/Helm/manifests and write catdog-stack.yaml")
    pin.add_argument("project_dir", nargs="?", default=".", help="Project root directory to inspect")
    pin.add_argument("--out-dir", help="Optional output directory (defaults to project_dir)")
    pin.add_argument("--write-workflow", action="store_true", help="Also emit .github/workflows/catdog-ci.yml")
    pin.add_argument("--json", action="store_true")
    pin.set_defaults(func=cmd_init)

    pmf = sub.add_parser(
        "manifest",
        help="Cross-repo manifest stack analyzer: link A->B->C deps from pyproject/package.json/Cargo.toml/go.mod and correlate multi-repo seams",
    )
    pmf.add_argument("target_dir", nargs="?", help="Optional project directory containing dependency/Compose manifests")
    pmf.add_argument("--repos", help="Comma-separated local repository paths forming an explicit A,B,C stack chain")
    pmf.add_argument("--search-dir", help="Comma-separated directories to resolve manifest dependencies to local checkouts")
    pmf.add_argument("--no-scan", action="store_true", help="Manifest-only advisory mode (skip Rust Cartographer source scans)")
    pmf.add_argument("--min-severity", default="low", choices=["low", "medium", "high", "critical"])
    pmf.add_argument("--out-dir", help="Optional output directory for manifest_stack.json and MANIFEST_STACK_REPORT.md")
    pmf.add_argument("--sarif-out", help="Optional SARIF 2.1.0 output path")
    pmf.add_argument("--json", action="store_true")
    pmf.set_defaults(func=cmd_manifest)

    pvr = sub.add_parser("verify", help="Run versioned public CatDog Seam Conformance Suites")
    pvr.add_argument("--list", action="store_true", help="List available public conformance suites")
    pvr.add_argument("--suite", help="Suite ID or id@version (e.g. oci-supply-chain@1.0)")
    pvr.add_argument("--suite-path", help="Custom conformance suite JSON file path")
    pvr.add_argument("--target-cmd", help="Persistent NDJSON worker command to verify")
    pvr.add_argument("--http", help="Live HTTP/HTTPS endpoint URL to verify directly over raw TCP/TLS sockets")
    pvr.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds for --http mode")
    pvr.add_argument("--self-check", action="store_true", help="Verify suite integrity against strict reference evaluator")
    pvr.add_argument("--out-dir", help="Optional output directory for JSON/MD/HTML Conformance Scorecard")
    pvr.add_argument("--replay-out", help="Optional output directory for zero-dependency standalone replay scripts")
    pvr.add_argument("--json", action="store_true")
    pvr.set_defaults(func=cmd_verify)

    pci = sub.add_parser("ci", help="Run diff-aware PR CI Gate + GitHub Code Scanning SARIF 2.1.0")
    pci.add_argument("repo_dir", nargs="?", default=".", help="Git repository directory")
    pci.add_argument("--base-ref", help="Git base ref for PR diff (e.g. origin/main)")
    pci.add_argument("--suite", help="Optional conformance suite ID (requires --target-cmd or explicit --self-check)")
    pci.add_argument("--target-cmd", help="Persistent NDJSON worker command to verify against --suite")
    pci.add_argument("--self-check", action="store_true", help="Run --suite against the built-in reference evaluator only (does not test repo)")
    pci.add_argument("--pipeline", help="Optional composed pipeline YAML/JSON spec to execute")
    pci.add_argument("--fail-on", default="proven", choices=["proven", "critical-seam", "any"], help="Blocking policy (default: proven)")
    pci.add_argument("--min-severity", default="high", choices=["low", "medium", "high", "critical"])
    pci.add_argument("--include-tests", action="store_true")
    pci.add_argument("--out-dir", help="Output directory for ci_gate_report.json, catdog.sarif, PR_COMMENT.md")
    pci.add_argument("--sarif-out", help="Explicit output path for SARIF 2.1.0 JSON")
    pci.add_argument("--pr-comment-out", help="Explicit output path for PR_COMMENT.md")
    pci.add_argument("--json", action="store_true")
    pci.set_defaults(func=cmd_ci)

    psf = sub.add_parser("surface", help="Emit a ranked Trust-Boundary Surface Map of the highest-risk functions")
    psf.add_argument("target_dir", help="Repository directory to map")
    psf.add_argument("--top", type=int, default=40, help="Maximum ranked entries (0 = all)")
    psf.add_argument("--lang", help="Comma-separated languages (go,rust,python,ts,c,cpp,java)")
    psf.add_argument("--category", help="Filter to one trust-boundary category")
    psf.add_argument("--include-tests", action="store_true")
    psf.add_argument("--out", help="Write surface_map.json to path")
    psf.add_argument("--json", action="store_true")
    psf.set_defaults(func=cmd_surface)

    plc = sub.add_parser("live-check", help="Run live metamorphic & differential security laws against HTTP endpoints, workers, or Python callables")
    plc.add_argument("--http", help="Live HTTP/HTTPS endpoint URL tested over raw TCP/TLS sockets (zero glue)")
    plc.add_argument("--proxy", help="Proxy HTTP/HTTPS URL for 2-endpoint differential proxy-vs-backend mode")
    plc.add_argument("--backend", help="Backend HTTP/HTTPS URL for 2-endpoint differential proxy-vs-backend mode")
    plc.add_argument("--protected-path", default="/admin", help="Protected path for HTTP path/header canonicalization probes (default: /admin)")
    plc.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds for HTTP modes")
    plc.add_argument("--target-cmd", help="Persistent NDJSON worker command")
    plc.add_argument("--worker-b", help="Optional second NDJSON worker command for live A-vs-B differential splits")
    plc.add_argument("--python-callable", help="Python callable spec (`module.path:func`)")
    plc.add_argument("--self-check", choices=["hardened", "vulnerable"], help="Run built-in hardened reference or vulnerable demo target")
    plc.add_argument("--laws", help=f"Comma-separated subset of laws ({','.join(ALL_LIVE_LAWS)} or {','.join(HTTP_LIVE_LAWS)})")
    plc.add_argument("--cwd", help="Optional working directory for worker process")
    plc.add_argument("--out-dir", help="Optional output directory for live_check_report.json / http_live_report.json")
    plc.add_argument("--replay-out", help="Optional output directory for zero-dependency standalone replay scripts")
    plc.add_argument("--json", action="store_true")
    plc.set_defaults(func=cmd_live_check)

    pma = sub.add_parser("mcp-audit", help="Run non-destructive live security audit against an MCP server over stdio or Streamable HTTP/SSE")
    pma.add_argument("--mcp-url", help="Streamable HTTP / SSE MCP endpoint URL")
    pma.add_argument("--mcp-cmd", help="Stdio MCP server command line (e.g. 'catdog-mcp --workspace-root .')")
    pma.add_argument("--timeout", type=float, default=5.0, help="Per-probe timeout in seconds")
    pma.add_argument("--out-dir", help="Optional output directory for mcp_audit_report.json and MCP_AUDIT_REPORT.md")
    pma.add_argument("--replay-out", help="Optional output directory for zero-dependency standalone replay scripts")
    pma.add_argument("--json", action="store_true")
    pma.set_defaults(func=cmd_mcp_audit)

    prp = sub.add_parser("replay", help="Generate zero-dependency standalone .py and .sh reproducers from any CatDog JSON report")
    prp.add_argument("report_json", help="Path to LiveCheckReport, MCPAuditReport, ConformanceScorecard, ComposedReport, or FuzzReport JSON")
    prp.add_argument("--out-dir", required=True, help="Output directory for replay_*.py, replay_*.sh, and REPLAY_INDEX.md")
    prp.add_argument("--target-url", help="Optional override URL for HTTP reproducers")
    prp.add_argument("--json", action="store_true")
    prp.set_defaults(func=cmd_replay)

    prd = sub.add_parser("route-diff", help="Z3 solver proving equivalence or synthesizing concrete witnesses between ingress configs and app routes/policies")
    prd.add_argument("--ingress", help="Ingress/proxy configuration file (nginx.conf, Caddyfile, K8s Ingress YAML, or declarative YAML/JSON)")
    prd.add_argument("--ingress-kind", choices=["nginx", "caddy", "k8s", "declarative"], help="Optional explicit ingress parser kind")
    prd.add_argument("--app", help="Backend application source file or declarative route YAML/JSON (Go/Python/TS/YAML/JSON)")
    prd.add_argument("--policy-a", help="Policy A YAML/JSON file for RBAC/ABAC policy equivalence solving")
    prd.add_argument("--policy-b", help="Policy B YAML/JSON file for RBAC/ABAC policy equivalence solving")
    prd.add_argument("--verify-http", help="Optional loopback HTTP URL to verify synthesized route-diff witnesses live")
    prd.add_argument("--allow-remote", action="store_true", help="Explicitly opt into non-loopback --verify-http targets")
    prd.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds for --verify-http")
    prd.add_argument("--out-dir", help="Optional output directory for route_diff_report.json and ROUTE_DIFF_REPORT.md")
    prd.add_argument("--json", action="store_true")
    prd.set_defaults(func=cmd_route_diff)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
