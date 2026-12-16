"""Push-button `catdog audit` pipeline: Stack Discovery + Cartographer + Z3 + Stage-2 Triage + Diff + SARIF + Report."""

from __future__ import annotations

import importlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from catdog.binaries import find_cartographer_bin
from catdog.bus import DifferentialBus, load_manifest
from catdog.ci_gate import build_sarif_210
from catdog.falsifier import EvidenceLedger, triage_seams
from catdog.init_stack import discover_stack
from catdog.report import render_html_dashboard, render_markdown_report
from catdog.schema import ProbeSpec, SeamReport
from catdog.z3_seams import enrich_seam_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_cartographer() -> Path:
    return find_cartographer_bin(REPO_ROOT)


def run_audit(
    target_dir: Path,
    out_dir: Path,
    *,
    domain: str | None = None,
    min_severity: str = "high",
    critical_only: bool = False,
    include_tests: bool = False,
    timeout: float = 10.0,
    title: str | None = None,
    top_n: int = 20,
) -> dict[str, Any]:
    """Execute end-to-end CatDog audit pipeline and return structured summary."""
    t0 = time.perf_counter()
    target = target_dir.resolve()
    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    effective_min_severity = "critical" if critical_only else min_severity

    # Stage 0: Non-invasive L1-L6 Stack Auto-Discovery
    stack_info = discover_stack(target)
    stack_path = out / "stack_discovery.json"
    stack_path.write_text(json.dumps(stack_info, indent=2) + "\n")

    # Stage 1: Rust Tree-sitter Cartographer + Active Rules + Z3 Seam Solver
    binary = _find_cartographer()
    cmd = [str(binary), "scan", str(target), "--min-severity", effective_min_severity]
    if include_tests:
        cmd.append("--include-tests")
    rules_dir = REPO_ROOT / "rules" / "active"
    if rules_dir.exists() and any(rules_dir.glob("*.json")):
        cmd.extend(["--rules-dir", str(rules_dir)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"catdog-cartographer failed: {proc.stderr.strip()}")

    seam_report = enrich_seam_report(SeamReport.from_dict(json.loads(proc.stdout)))
    seam_dict = seam_report.to_dict()
    seams_path = out / "seams.json"
    seams_path.write_text(json.dumps(seam_dict, indent=2) + "\n")

    # Stage 2: Deterministic Pre-Triage, Demotion, and Ranked Top-N Shortlist
    triage_dict = triage_seams(seam_dict, target, top_n=top_n)
    triage_path = out / "triage.json"
    triage_path.write_text(json.dumps(triage_dict, indent=2) + "\n")

    # Stage 3 (optional): Domain Differential + Metamorphic Bus
    diff_dict: dict[str, Any] | None = None
    diff_path: Path | None = None
    if domain:
        import re as _re

        if not _re.fullmatch(r"[A-Za-z0-9_-]{1,64}", domain):
            raise ValueError(f"invalid domain pack name: {domain!r}")
        domains_root = (REPO_ROOT / "domains").resolve()
        manifest = (domains_root / domain / "adapters" / "manifest.json").resolve()
        manifest.relative_to(domains_root)
        if not manifest.exists():
            raise FileNotFoundError(
                f"domain adapter manifest missing: {manifest} "
                "(domain packs require a CatDog source checkout)"
            )
        parent = str(domains_root.parent)
        import sys as _sys
        if parent not in _sys.path:
            _sys.path.insert(0, parent)
        specs = load_manifest(manifest)
        mod = importlib.import_module(f"domains.{domain}.probes")
        raw_probes = mod.build_probes()
        probes = [p if isinstance(p, ProbeSpec) else ProbeSpec.from_dict(p) for p in raw_probes]
        if critical_only:
            probes = [p for p in probes if p.severity == "critical"]
        bus = DifferentialBus(specs, root_dir=domains_root.parent, timeout=timeout)
        diff_report = bus.run_suite(domain, probes)
        diff_dict = diff_report.to_dict()
        diff_path = out / "diff_matrix.json"
        diff_path.write_text(json.dumps(diff_dict, indent=2) + "\n")

    # Stage 4: Synthesize actionable Stage-4 reproducer queue from triaged shortlist + diff splits
    stage4_queue: list[dict[str, Any]] = []
    allowed_sevs = ("critical",) if critical_only else ("critical", "high")
    for item in triage_dict.get("shortlist", []):
        if str(item.get("severity", "")).lower() in allowed_sevs:
            stage4_queue.append(
                {
                    "source": "cartographer",
                    "id": item.get("id", ""),
                    "severity": item.get("severity", "high"),
                    "triage_score": item.get("triage_score", 0.0),
                    "generator": item.get("generator", ""),
                    "location": f"{item.get('file', '')}:{item.get('line', 1)}",
                    "symbol": item.get("symbol", ""),
                    "title": item.get("title", ""),
                    "diff_summary": item.get("diff_summary", ""),
                    "z3_proven": any(
                        str((o or {}).get("z3_status") or "").startswith("SAT_")
                        for o in (item.get("z3_obligations") or [])
                    ),
                    "next_action": f"Write minimal local unit test targeting `{item.get('symbol', '')}` at {item.get('file', '')}:{item.get('line', 1)} and run `catdog falsify`.",
                }
            )
    proven_for_sarif: list[dict[str, Any]] = []
    if diff_dict:
        for r in diff_dict.get("rows", []):
            if r.get("verdict") in ("SPLIT_DIVERGENCE", "SPEC_VIOLATION", "CRASH_OR_PANIC") and r.get("expect") != "OBSERVE_SPLIT":
                entry = {
                    "source": "differential_bus",
                    "id": r["probe_id"],
                    "severity": r["severity"],
                    "generator": r["probe_class"],
                    "location": f"domain:{domain}",
                    "symbol": r["op"],
                    "title": r["title"],
                    "detail": f"verdict={r['verdict']} accept={r.get('accepting', [])} reject={r.get('rejecting', [])}",
                    "verdict": r["verdict"],
                    "accepting": r.get("accepting", []),
                    "rejecting": r.get("rejecting", []),
                    "next_action": f"Reproduce via `./bin/catdog diff --domain {domain} --filter {r['probe_id']}`.",
                }
                stage4_queue.append(entry)
                proven_for_sarif.append(entry)
    queue_path = out / "stage4_queue.json"
    queue_path.write_text(json.dumps(stage4_queue, indent=2) + "\n")

    # Stage 5: Load any verified/falsified ledger entries and render SARIF 2.1.0 + Markdown + HTML
    ledger = EvidenceLedger(out / "ledger")
    verified = [f.__dict__ for f in ledger.load_verified()]
    falsified = [f.__dict__ for f in ledger.load_falsified()]

    sarif_doc = build_sarif_210(
        repo_dir=target,
        proven_findings=proven_for_sarif,
        advisory_seams=list(triage_dict.get("shortlist", [])),
    )
    sarif_path = out / "audit.sarif"
    sarif_path.write_text(json.dumps(sarif_doc, indent=2) + "\n")

    report_title = title or f"CatDog Audit — {target.name}" + (f" (+ {domain} differential pack)" if domain else "")
    md_path = out / "AUDIT_REPORT.md"
    html_path = out / "dashboard.html"
    md_path.write_text(render_markdown_report(report_title, diff_dict, [seam_dict], verified, falsified))
    html_path.write_text(render_html_dashboard(report_title, diff_dict, [seam_dict], verified, falsified))

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return {
        "ok": True,
        "target": str(target),
        "domain": domain,
        "elapsed_ms": elapsed_ms,
        "scanned_files": seam_report.scanned_files,
        "seam_candidates": len(seam_report.candidates),
        "critical_seams": sum(1 for c in seam_report.candidates if c.severity == "critical"),
        "triage_summary": {
            "active_count": triage_dict["active_count"],
            "demoted_count": triage_dict["demoted_count"],
            "shortlist_count": triage_dict["shortlist_count"],
        },
        "stack_components": [c["component_id"] for c in stack_info.get("components", [])],
        "recommended_suites": list(stack_info.get("recommended_suites", [])),
        "diff_summary": diff_dict["summary"] if diff_dict else None,
        "stage4_queue_count": len(stage4_queue),
        "verified_count": len(verified),
        "falsified_count": len(falsified),
        "artifacts": {
            "stack_json": str(stack_path),
            "seams_json": str(seams_path),
            "triage_json": str(triage_path),
            "sarif_json": str(sarif_path),
            "diff_json": str(diff_path) if diff_path else None,
            "stage4_queue_json": str(queue_path),
            "audit_report_md": str(md_path),
            "dashboard_html": str(html_path),
        },
    }
