"""Vertical Bouncer-vs-Building Split-Brain Stack Runner (`catdog stack <stack.yaml>`)."""

from __future__ import annotations

import base64
import importlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from catdog.bus import AdapterSpec, DifferentialBus
from catdog.metamorphic import call_rust_mutator
from catdog.report import render_html_dashboard, render_markdown_report
from catdog.schema import ProbeSpec


@dataclass
class VerticalBypass:
    probe_id: str
    title: str
    severity: str
    bouncers_allowed: list[str]
    buildings_executed_danger: dict[str, str]
    buildings_parse_error: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "title": self.title,
            "severity": self.severity,
            "bouncers_allowed": self.bouncers_allowed,
            "buildings_executed_danger": self.buildings_executed_danger,
            "buildings_parse_error": self.buildings_parse_error,
        }


def _load_stack_probes(cfg: dict[str, Any], repo_root: Path) -> list[ProbeSpec]:
    probes: list[ProbeSpec] = []
    if mod_name := cfg.get("probes_module"):
        mod = importlib.import_module(mod_name)
        probes.extend(mod.build_probes())

    # Optional inline seed manifests expanded automatically via Rust `catdog-mutators`!
    for idx, seed in enumerate(cfg.get("seed_manifests", []), 1):
        fmt = seed.get("format", "yaml")
        kind = seed.get("kind", "k8s_pod")
        raw_text = seed["content"].encode("utf-8")
        ops = seed.get("mutate_ops") or (
            ["bool_yes", "bool_on", "octal_0o0", "dup_key_last", "multi_doc_append", "tilde_null"]
            if fmt == "yaml"
            else ["unicode_fold_key", "dup_key_last", "unicode_escape_key"]
        )
        for op in ops:
            try:
                mut_bytes, note = call_rust_mutator(fmt, op, raw_text, repo_root=repo_root)
            except Exception:
                continue
            probes.append(
                ProbeSpec(
                    probe_id=f"SEED-{idx:02d}-{op}",
                    probe_class="STACK_AUTO_MUTATED",
                    title=f"Auto-mutated seed #{idx} ({fmt}/{op}): {note}",
                    spec_ref=f"catdog-mutators:{fmt}/{op}",
                    op="eval_manifest",
                    expect="REJECT",
                    severity="critical",
                    payload={
                        "op": "eval_manifest",
                        "format": fmt,
                        "kind": kind,
                        "raw_b64": base64.b64encode(mut_bytes).decode("ascii"),
                    },
                )
            )
    return probes


def run_stack(
    stack_yaml: Path,
    *,
    repo_root: Path,
    out_dir: Path | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    t0 = time.monotonic()
    cfg = yaml.safe_load(stack_yaml.read_text())
    stack_name = cfg.get("name", stack_yaml.stem)

    bouncer_ids: set[str] = set()
    building_ids: set[str] = set()
    specs: list[AdapterSpec] = []

    for side_key, id_set in (("bouncers", bouncer_ids), ("buildings", building_ids)):
        for entry in cfg.get(side_key, []):
            aid = str(entry["adapter_id"])
            id_set.add(aid)
            specs.append(
                AdapterSpec(
                    adapter_id=aid,
                    language=entry.get("language", "unknown"),
                    cmd=list(entry["cmd"]),
                    cwd=str((repo_root / entry.get("cwd", ".")).resolve()),
                )
            )

    probes = _load_stack_probes(cfg, repo_root)
    bus = DifferentialBus(specs, root_dir=repo_root, timeout=timeout)
    diff_report = bus.run_suite(stack_name, probes)

    bypasses: list[VerticalBypass] = []
    parse_splits: list[dict[str, Any]] = []
    for row in diff_report.rows:
        b_allow: list[str] = []
        bld_danger: dict[str, str] = {}
        bld_perr: dict[str, str] = {}
        for aid, outcome in sorted(row.outcomes.items()):
            raw = outcome.raw if isinstance(outcome.raw, dict) else {}
            if aid in bouncer_ids and outcome.accepted is True:
                b_allow.append(aid)
            elif aid in building_ids:
                if raw.get("executed_danger") is True:
                    bld_danger[aid] = str(outcome.err or raw.get("err", "danger"))
                elif raw.get("parse_error") is True:
                    bld_perr[aid] = str(outcome.err or raw.get("err", "parse_error"))
        if b_allow and bld_danger:
            bypasses.append(
                VerticalBypass(
                    probe_id=row.probe_id,
                    title=row.title,
                    severity=row.severity,
                    bouncers_allowed=b_allow,
                    buildings_executed_danger=bld_danger,
                    buildings_parse_error=bld_perr,
                )
            )
        elif b_allow and bld_perr:
            parse_splits.append(
                {
                    "probe_id": row.probe_id,
                    "title": row.title,
                    "bouncers_allowed": b_allow,
                    "buildings_parse_error": bld_perr,
                }
            )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    result = {
        "schema_version": "1.0",
        "stack_name": stack_name,
        "stack_file": str(stack_yaml),
        "bouncers": sorted(bouncer_ids),
        "buildings": sorted(building_ids),
        "total_probes": len(probes),
        "vertical_bypass_count": len(bypasses),
        "parse_split_count": len(parse_splits),
        "elapsed_ms": elapsed_ms,
        "bypasses": [b.to_dict() for b in bypasses],
        "parse_splits": parse_splits,
    }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "stack_report.json").write_text(json.dumps(result, indent=2) + "\n")
        (out_dir / "diff_matrix.json").write_text(json.dumps(diff_report.to_dict(), indent=2) + "\n")
        verified_rows = [
            {
                "finding_id": b.probe_id,
                "target": f"{','.join(b.bouncers_allowed)} -> {','.join(b.buildings_executed_danger.keys())}",
                "commit": stack_name,
                "title": b.title,
                "severity": b.severity,
                "cvss_estimate": 9.0 if b.severity == "critical" else 7.8,
                "generator": "vertical_bouncer_vs_building",
                "location": b.probe_id,
                "reproducer_cmd": f"./bin/catdog stack {stack_yaml}",
                "red_output_excerpt": "; ".join(f"{k}=>{v}" for k, v in b.buildings_executed_danger.items()),
                "status": "RED_VERIFIED",
            }
            for b in bypasses
        ]
        md = render_markdown_report(
            title=f"CatDog Vertical Stack Report — {stack_name}",
            diff_data=diff_report.to_dict(),
            verified=verified_rows,
        )
        html = render_html_dashboard(
            title=f"CatDog Vertical Stack Report — {stack_name}",
            diff_data=diff_report.to_dict(),
            verified=verified_rows,
        )
        (out_dir / "STACK_REPORT.md").write_text(md)
        (out_dir / "dashboard.html").write_text(html)

    return result
