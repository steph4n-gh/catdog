"""Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for CatDog (no external MCP SDK dependency)."""

from __future__ import annotations

import argparse
import importlib
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from catdog import __version__
from catdog.audit import run_audit
from catdog.bus import DifferentialBus, load_manifest
from catdog.ci_gate import run_ci_gate
from catdog.compose import PipelineNode, load_pipeline_spec, run_compose_spec
from catdog.falsifier import run_reproducer, triage_seams
from catdog.fuzz import DifferentialFuzzer, FuzzConfig, write_fuzz_artifacts
from catdog.harness_synth import synthesize_harnesses
from catdog.http_driver import run_http_live_check, run_http_suite_verify
from catdog.init_stack import init_project_stack
from catdog.live_oracle import run_live_metamorphic_suite
from catdog.manifest_stack import analyze_manifest_stack
from catdog.mcp_auditor import audit_live_mcp_server
from catdog.metamorphic import call_rust_mutator
from catdog.replay import generate_replay_artifacts
from catdog.route_diff import (
    parse_app_routes,
    parse_ingress_config,
    solve_policy_diff,
    solve_route_diff,
    verify_route_diff_live,
    write_route_diff_artifacts,
)
from catdog.schema import ProbeSpec, SeamReport
from catdog.stateful import check_symlink_toctou_race, write_stateful_artifacts
from catdog.suites import list_suites, load_suite, verify_suite
from catdog.z3_seams import enrich_seam_report

REPO_ROOT = Path(__file__).resolve().parent.parent

TOOLS: list[dict[str, Any]] = [
    {
        "name": "catdog_scan",
        "description": "Scan a Go, Rust, Python, TypeScript, C, C++, or Java repository with the Rust Seam Cartographer + Z3 seam predicate solver.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Directory path to scan"},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high"},
                "lang": {"type": "string", "description": "Optional comma-separated language filter (go,rust,python,ts,c,cpp,java)"},
                "include_tests": {"type": "boolean", "default": False},
                "parity_only": {"type": "boolean", "default": False},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "catdog_parity",
        "description": "Run the cross-file Sink-to-Guard Parity Graph (`SIBLING_SINK_GUARD_PARITY`) across a repository to locate handlers reaching privileged sinks while omitting sibling security guards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository directory to analyze"},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high"},
                "lang": {"type": "string", "description": "Optional comma-separated language filter"},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "catdog_diff",
        "description": "Run the persistent multi-language NDJSON differential & metamorphic bus for a CatDog domain pack (e.g. splitbrain).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Domain pack name under domains/<domain>/"},
                "adapters": {"type": "string", "description": "Optional comma-separated subset of adapter IDs"},
                "filter": {"type": "string", "description": "Optional substring filter on probe_id or probe_class"},
                "timeout": {"type": "number", "default": 10.0},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "catdog_compose",
        "description": "Run a Composed Pipeline Oracle YAML/JSON spec across 2..N decider/executor/peer nodes (including hermetic container nodes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pipeline_spec": {"type": "string", "description": "Path to pipeline YAML/JSON specification"},
                "out_dir": {"type": "string", "description": "Optional output directory for reports"},
            },
            "required": ["pipeline_spec"],
        },
    },
    {
        "name": "catdog_fuzz",
        "description": "Run the closed-loop coverage/verdict-guided differential fuzzer with persistent corpus support and delta-minimization across a pipeline spec.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pipeline_spec": {"type": "string", "description": "Path to pipeline YAML/JSON specification"},
                "grammar": {"type": "string", "default": "bytes"},
                "max_iters": {"type": "integer", "default": 60},
                "seed": {"type": "integer", "default": 1337},
                "corpus_dir": {"type": "string", "description": "Optional persistent corpus directory"},
                "enable_python_coverage": {"type": "boolean", "default": True},
                "behavioral_feedback": {"type": "boolean", "default": True},
                "multi_op_chains": {"type": "boolean", "default": True},
                "out_dir": {"type": "string", "description": "Optional output directory for fuzz_report.json and minimized witnesses"},
            },
            "required": ["pipeline_spec"],
        },
    },
    {
        "name": "catdog_stateful",
        "description": "Run the live filesystem symlink-swap TOCTOU oracle self-check (`o_nofollow` vs naive check-then-open) and persist stateful report artifacts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["hardened_check", "naive_demo"], "default": "hardened_check"},
                "rounds": {"type": "integer", "default": 120},
                "out_dir": {"type": "string", "description": "Optional output directory"},
            },
        },
    },
    {
        "name": "catdog_verify_suite",
        "description": "List or run versioned public CatDog Seam Conformance Suites (`http-proxy-smuggling`, `oci-supply-chain`, `wasi-sandbox`, `mcp-server`, `oidc-saml-authn`, `rls-authz-metamorphic`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "list_only": {"type": "boolean", "default": False},
                "suite": {"type": "string", "description": "Suite ID or id@version"},
                "suite_path": {"type": "string", "description": "Optional custom suite JSON file path"},
                "self_check": {"type": "boolean", "default": True},
                "target_cmd": {"type": "string", "description": "Optional persistent NDJSON worker command"},
                "http_url": {"type": "string", "description": "Optional live HTTP/HTTPS endpoint URL (requires --allow-exec)"},
                "out_dir": {"type": "string", "description": "Optional output directory for scorecard JSON/MD/HTML"},
            },
        },
    },
    {
        "name": "catdog_init_stack",
        "description": "Auto-discover L1-L6 security spine components from Docker Compose, Kubernetes/Helm manifests, and dependency files, infer risk edges, and write `catdog-stack.yaml`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Project directory to analyze"},
                "out_dir": {"type": "string", "description": "Optional output directory (defaults to project_dir)"},
                "write_workflow": {"type": "boolean", "default": False},
            },
            "required": ["project_dir"],
        },
    },
    {
        "name": "catdog_ci_gate",
        "description": "Run the diff-aware PR CI Gate emitting GitHub Code Scanning SARIF 2.1.0 and `PR_COMMENT.md`. Pass `target_cmd` with `suite` or `pipeline_spec` for dynamic enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string", "description": "Repository directory to check"},
                "base_ref": {"type": "string", "description": "Optional git base ref (e.g. origin/main)"},
                "suite": {"type": "string", "description": "Optional conformance suite ID (requires target_cmd or self_check)"},
                "target_cmd": {"type": "string", "description": "Optional persistent NDJSON worker command to verify against suite"},
                "self_check": {"type": "boolean", "default": False},
                "pipeline_spec": {"type": "string", "description": "Optional pipeline spec path"},
                "fail_on": {"type": "string", "enum": ["proven", "critical-seam", "any"], "default": "proven"},
                "out_dir": {"type": "string", "description": "Optional output directory for SARIF & PR comment"},
            },
            "required": ["repo_dir"],
        },
    },
    {
        "name": "catdog_synth_harness",
        "description": "Synthesize persistent NDJSON worker harnesses, `catdog-pipeline.yaml`, and `metamorphic_invariants.json` from a repository and its Cartographer seams.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_repo": {"type": "string", "description": "Target repository directory"},
                "out_dir": {"type": "string", "description": "Output directory for generated harnesses"},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high"},
                "max_harnesses": {"type": "integer", "default": 4},
            },
            "required": ["target_repo", "out_dir"],
        },
    },
    {
        "name": "catdog_mutate",
        "description": "Apply a deterministic Rust structural mutation (CBOR, JSON, YAML, DER, TAR, HTTP, URL, XML, or raw bytes) to hex-encoded bytes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {"type": "string", "enum": ["cbor", "json", "yaml", "der", "tar", "http", "url", "xml", "bytes"]},
                "op": {"type": "string", "description": "Mutation operation name (e.g. dup_key_last, pax_path_override, cl_te_smuggle, backslash_authority, comment_split_text)"},
                "hex": {"type": "string", "description": "Hex-encoded input bytes"},
            },
            "required": ["format", "op", "hex"],
        },
    },
    {
        "name": "catdog_falsify",
        "description": "Run a local Stage-4 unit-test reproducer command and verify RED/GREEN exit status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {"type": "array", "items": {"type": "string"}},
                "cwd": {"type": "string", "default": "."},
                "timeout": {"type": "number", "default": 120.0},
            },
            "required": ["cmd"],
        },
    },
    {
        "name": "catdog_triage",
        "description": "Run Stage-2 deterministic pre-triage falsification, caller-guard/unit-test demotion, and ranked top-N shortlisting on a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Target repository directory"},
                "seams_json": {"type": "string", "description": "Optional precomputed seams.json path (runs cartographer scan if omitted)"},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high"},
                "top_n": {"type": "integer", "default": 15},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "catdog_audit",
        "description": "Run the complete end-to-end CatDog audit pipeline (Cartographer + Z3 + optional Domain Diff + Stage-4 queue + Markdown/HTML reports).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string"},
                "out_dir": {"type": "string"},
                "domain": {"type": "string"},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "high"},
            },
            "required": ["target_dir", "out_dir"],
        },
    },
    {
        "name": "catdog_manifest_stack",
        "description": "Cross-repo manifest stack analyzer: parse pyproject.toml, package.json, Cargo.toml, go.mod, or docker-compose.yml (or explicit repo paths), scan resolved local checkouts, and correlate emergent A->B->C composition seams.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Optional project directory with manifests"},
                "repos": {"type": "array", "items": {"type": "string"}, "description": "Optional explicit local repository paths forming an A->B->C stack"},
                "search_dirs": {"type": "array", "items": {"type": "string"}, "description": "Directories to resolve dependency checkouts"},
                "scan_sources": {"type": "boolean", "default": True},
                "min_severity": {"type": "string", "enum": ["low", "medium", "high", "critical"], "default": "low"},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "catdog_surface_map",
        "description": "Emit a ranked Trust-Boundary Surface Map categorizing security-critical entrypoints (authn, authz, proxy IP, redirect scrubbers, archive unpackers, duplicate header loops, PKI, HMAC).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_dir": {"type": "string", "description": "Repository directory to map"},
                "top": {"type": "integer", "default": 40},
                "lang": {"type": "string"},
                "category": {"type": "string"},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["target_dir"],
        },
    },
    {
        "name": "catdog_live_check",
        "description": "Execute 5 live metamorphic & differential security laws with greedy-minimized witnesses against a worker command, differential worker pair, Python callable, or built-in self-check target.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_cmd": {"type": "string"},
                "worker_b_cmd": {"type": "string"},
                "python_callable": {"type": "string"},
                "self_check": {"type": "string", "enum": ["hardened", "vulnerable"]},
                "laws": {"type": "array", "items": {"type": "string"}},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "catdog_http_live_check",
        "description": "Send raw-socket HTTP/1.1 security probes (single-endpoint or proxy-vs-backend differential) against a live HTTP/HTTPS service (requires --allow-exec).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_url": {"type": "string", "description": "Single HTTP/HTTPS endpoint URL"},
                "proxy_url": {"type": "string", "description": "Proxy URL for 2-endpoint differential mode"},
                "backend_url": {"type": "string", "description": "Backend URL for 2-endpoint differential mode"},
                "protected_path": {"type": "string", "default": "/admin"},
                "laws": {"type": "array", "items": {"type": "string"}},
                "timeout": {"type": "number", "default": 5.0},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "catdog_mcp_audit",
        "description": "Run a non-destructive live MCP security audit (JSON-RPC robustness, Host/Origin validation, session isolation, read-only path confinement) over stdio or HTTP/SSE (requires --allow-exec).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mcp_url": {"type": "string", "description": "Streamable HTTP / SSE MCP endpoint URL"},
                "mcp_cmd": {"type": "string", "description": "Stdio MCP server command line"},
                "timeout": {"type": "number", "default": 5.0},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "catdog_route_diff",
        "description": "Z3 solver proving equivalence or synthesizing concrete witnesses between ingress configs (Nginx/Caddy/K8s/YAML) and backend app routes or RBAC/ABAC policies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ingress_path": {"type": "string", "description": "Ingress config file path"},
                "ingress_kind": {"type": "string", "enum": ["nginx", "caddy", "k8s", "declarative"]},
                "app_path": {"type": "string", "description": "Backend app routes source or YAML/JSON path"},
                "policy_a": {"type": "string", "description": "Policy A YAML/JSON path for policy equivalence solving"},
                "policy_b": {"type": "string", "description": "Policy B YAML/JSON path for policy equivalence solving"},
                "verify_http": {"type": "string", "description": "Optional loopback HTTP URL to verify witnesses live (requires --allow-exec)"},
                "out_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "catdog_replay",
        "description": "Generate standalone zero-dependency Python and Bash reproducer scripts (`replay_*.py` / `replay_*.sh`) from any CatDog JSON report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_json": {"type": "string", "description": "Path to CatDog JSON report"},
                "out_dir": {"type": "string", "description": "Output directory for standalone replay scripts"},
                "target_url": {"type": "string", "description": "Optional override URL for HTTP reproducers"},
            },
            "required": ["report_json", "out_dir"],
        },
    },
]

_DOMAIN_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class CatDogMCPServer:
    def __init__(self, workspace_root: Path | None = None, *, allow_exec: bool = False):
        self.workspace_root = workspace_root.resolve() if workspace_root else None
        self.allow_exec = bool(allow_exec)

    def _require_exec(self, surface: str) -> None:
        if not self.allow_exec:
            raise PermissionError(
                f"`{surface}` executes caller-supplied commands or code and is disabled by default; "
                "restart `catdog-mcp` with `--allow-exec` (or `allow_exec=True`) to enable it"
            )

    def _confine(self, raw_path: str) -> Path:
        raw = Path(raw_path)
        if self.workspace_root is not None and not raw.is_absolute():
            p = (self.workspace_root / raw).resolve()
        else:
            p = raw.resolve()
        if self.workspace_root is not None:
            try:
                p.relative_to(self.workspace_root)
            except ValueError as exc:
                raise PermissionError(f"path {p} escapes --workspace-root {self.workspace_root}") from exc
        return p

    def _run_cartographer(
        self,
        target: Path,
        *,
        min_severity: str = "high",
        lang: str | None = None,
        include_tests: bool = False,
        parity_only: bool = False,
    ) -> dict[str, Any]:
        from catdog.binaries import find_cartographer_bin

        binary = find_cartographer_bin(REPO_ROOT)
        cmd = [str(binary), "scan", str(target), "--min-severity", min_severity]
        if lang:
            cmd.extend(["--lang", lang])
        if include_tests:
            cmd.append("--include-tests")
        if parity_only:
            cmd.append("--parity-only")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"cartographer rc={proc.returncode}")
        rep = enrich_seam_report(SeamReport.from_dict(json.loads(proc.stdout)))
        return rep.to_dict()

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "catdog_scan":
            target = self._confine(args["target_dir"])
            return self._run_cartographer(
                target,
                min_severity=str(args.get("min_severity", "high")),
                lang=str(args["lang"]) if args.get("lang") else None,
                include_tests=bool(args.get("include_tests", False)),
                parity_only=bool(args.get("parity_only", False)),
            )

        if name == "catdog_parity":
            target = self._confine(args["target_dir"])
            return self._run_cartographer(
                target,
                min_severity=str(args.get("min_severity", "high")),
                lang=str(args["lang"]) if args.get("lang") else None,
                include_tests=bool(args.get("include_tests", False)),
                parity_only=True,
            )

        if name == "catdog_diff":
            domain = str(args["domain"])
            if not _DOMAIN_NAME_RE.fullmatch(domain):
                raise ValueError(f"invalid domain pack name: {domain!r}")
            domains_root = (REPO_ROOT / "domains").resolve()
            manifest = (domains_root / domain / "adapters" / "manifest.json").resolve()
            try:
                manifest.relative_to(domains_root)
            except ValueError as exc:
                raise PermissionError(f"domain manifest {manifest} escapes domains directory") from exc
            if not manifest.exists():
                raise FileNotFoundError(f"domain adapter manifest missing: {manifest}")
            parent = str(domains_root.parent)
            if parent not in sys.path:
                sys.path.insert(0, parent)
            specs = load_manifest(manifest)
            if args.get("adapters"):
                wanted = {x.strip() for x in str(args["adapters"]).split(",")}
                specs = [s for s in specs if s.adapter_id in wanted]
            mod = importlib.import_module(f"domains.{domain}.probes")
            probes = [p if isinstance(p, ProbeSpec) else ProbeSpec.from_dict(p) for p in mod.build_probes()]
            if args.get("filter"):
                flt = str(args["filter"]).lower()
                probes = [p for p in probes if flt in p.probe_id.lower() or flt in p.probe_class.lower()]
            bus = DifferentialBus(specs, root_dir=domains_root.parent, timeout=float(args.get("timeout", 10.0)))
            return bus.run_suite(domain, probes).to_dict()

        if name == "catdog_compose":
            self._require_exec("catdog_compose")
            spec_path = self._confine(args["pipeline_spec"])
            out_dir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            return run_compose_spec(spec_path, repo_root=self.workspace_root or REPO_ROOT, out_dir=out_dir)

        if name == "catdog_fuzz":
            self._require_exec("catdog_fuzz")
            spec_path = self._confine(args["pipeline_spec"])
            out_dir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            corpus_dir = str(self._confine(args["corpus_dir"])) if args.get("corpus_dir") else None
            spec = load_pipeline_spec(spec_path, repo_root=self.workspace_root or REPO_ROOT)
            seeds = [inp.raw_bytes() for inp in spec.inputs] or [b"{}"]
            cfg = FuzzConfig(
                campaign_id=spec.pipeline_id,
                name=spec.name,
                mode=spec.mode,
                grammar=str(args.get("grammar", "bytes")),
                max_iters=int(args.get("max_iters", 60)),
                seed=int(args.get("seed", 1337)),
                corpus_dir=corpus_dir,
                enable_python_coverage=bool(args.get("enable_python_coverage", True)),
                behavioral_feedback=bool(args.get("behavioral_feedback", True)),
                multi_op_chains=bool(args.get("multi_op_chains", True)),
            )
            rep = DifferentialFuzzer(spec.nodes, seeds, cfg).run()
            out = rep.to_dict()
            if out_dir is not None:
                out["artifacts"] = write_fuzz_artifacts(rep, out_dir)
            return out

        if name == "catdog_stateful":
            import os

            mode = str(args.get("mode", "hardened_check"))
            rounds = int(args.get("rounds", 120))
            out_dir = self._confine(args["out_dir"]) if args.get("out_dir") else None

            if mode == "naive_demo":
                import time

                def _reader(sandbox: Path, rel: str) -> bytes | None:
                    p = sandbox / rel
                    if p.is_symlink():
                        return None
                    time.sleep(0.0005)
                    return p.read_bytes()
            else:
                def _reader(sandbox: Path, rel: str) -> bytes | None:
                    fd = os.open(str(sandbox / rel), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        return os.read(fd, 4096)
                    finally:
                        os.close(fd)

            rep = check_symlink_toctou_race(_reader, name=f"mcp-toctou-{mode}", rounds=rounds)
            out = rep.to_dict()
            if out_dir is not None:
                out["artifacts"] = write_stateful_artifacts(rep, out_dir)
            return out

        if name == "catdog_verify_suite":
            if args.get("list_only"):
                return {"suites": list_suites()}
            spath = self._confine(args["suite_path"]) if args.get("suite_path") else None
            out_dir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            suite = load_suite(args.get("suite"), suite_path=spath)
            if args.get("http_url"):
                self._require_exec("catdog_verify_suite(http_url)")
                return run_http_suite_verify(suite, str(args["http_url"]), out_dir=out_dir)
            tnode = None
            if args.get("target_cmd"):
                self._require_exec("catdog_verify_suite(target_cmd)")
                tnode = PipelineNode(
                    name="mcp-target",
                    role="decider",
                    command=shlex.split(str(args["target_cmd"])),
                )
            sc = verify_suite(suite, target_node=tnode, self_check=bool(args.get("self_check", tnode is None)), out_dir=out_dir)
            return sc.to_dict()

        if name == "catdog_init_stack":
            pdir = self._confine(args["project_dir"])
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else pdir
            return init_project_stack(pdir, out_dir=odir, write_workflow=bool(args.get("write_workflow", False)))

        if name == "catdog_ci_gate":
            if args.get("target_cmd"):
                self._require_exec("catdog_ci_gate(target_cmd)")
            if args.get("pipeline_spec"):
                self._require_exec("catdog_ci_gate(pipeline_spec)")
            rdir = self._confine(args["repo_dir"])
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            pspec = self._confine(args["pipeline_spec"]) if args.get("pipeline_spec") else None
            return run_ci_gate(
                rdir,
                base_ref=args.get("base_ref"),
                suite=args.get("suite"),
                suite_target_cmd=args.get("target_cmd"),
                suite_self_check=bool(args.get("self_check", False)),
                pipeline_spec=pspec,
                fail_on=str(args.get("fail_on", "proven")),
                out_dir=odir,
            )

        if name == "catdog_synth_harness":
            trepo = self._confine(args["target_repo"])
            odir = self._confine(args["out_dir"])
            seams = self._run_cartographer(trepo, min_severity=str(args.get("min_severity", "high")))
            return synthesize_harnesses(trepo, seams, odir, max_harnesses=int(args.get("max_harnesses", 4)))

        if name == "catdog_mutate":
            mutated, note = call_rust_mutator(
                str(args["format"]), str(args["op"]), bytes.fromhex(str(args["hex"])), repo_root=REPO_ROOT
            )
            return {"ok": True, "hex": mutated.hex(), "note": note}

        if name == "catdog_falsify":
            self._require_exec("catdog_falsify")
            cwd = self._confine(str(args.get("cwd", ".")))
            return run_reproducer([str(x) for x in args["cmd"]], cwd=cwd, timeout=float(args.get("timeout", 120.0)))

        if name == "catdog_triage":
            target = self._confine(args["target_dir"])
            if args.get("seams_json"):
                seams = json.loads(self._confine(args["seams_json"]).read_text())
            else:
                seams = self._run_cartographer(
                    target,
                    min_severity=str(args.get("min_severity", "high")),
                )
            return triage_seams(seams, target, top_n=int(args.get("top_n", 15)))

        if name == "catdog_audit":
            target = self._confine(args["target_dir"])
            out_dir = self._confine(args["out_dir"])
            domain_arg = args.get("domain")
            if domain_arg is not None and not _DOMAIN_NAME_RE.fullmatch(str(domain_arg)):
                raise ValueError(f"invalid domain pack name: {domain_arg!r}")
            return run_audit(
                target,
                out_dir,
                domain=str(domain_arg) if domain_arg is not None else None,
                min_severity=str(args.get("min_severity", "high")),
            )

        if name == "catdog_manifest_stack":
            tdir = self._confine(args["target_dir"]) if args.get("target_dir") else None
            repos = [self._confine(r) for r in (args.get("repos") or [])] or None
            sdirs = [self._confine(d) for d in (args.get("search_dirs") or [])] or None
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            return analyze_manifest_stack(
                tdir,
                explicit_repos=repos,
                search_dirs=sdirs,
                scan_sources=bool(args.get("scan_sources", True)),
                min_severity=str(args.get("min_severity", "low")),
                out_dir=odir,
                repo_root=REPO_ROOT,
            )

        if name == "catdog_surface_map":
            from catdog.binaries import find_cartographer_bin

            target = self._confine(args["target_dir"])
            binary = find_cartographer_bin(REPO_ROOT)
            cmd = [str(binary), "surface", str(target), "--top", str(int(args.get("top", 40)))]
            if args.get("lang"):
                cmd.extend(["--lang", str(args["lang"])])
            if args.get("category"):
                cmd.extend(["--category", str(args["category"])])
            if args.get("include_tests"):
                cmd.append("--include-tests")
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or f"surface rc={proc.returncode}")
            return json.loads(proc.stdout)

        if name == "catdog_live_check":
            if args.get("target_cmd") or args.get("worker_b_cmd") or args.get("python_callable"):
                self._require_exec("catdog_live_check(target_cmd/worker_b_cmd/python_callable)")
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            rep = run_live_metamorphic_suite(
                target_cmd=args.get("target_cmd"),
                worker_b_cmd=args.get("worker_b_cmd"),
                python_callable=args.get("python_callable"),
                self_check=args.get("self_check"),
                laws=args.get("laws"),
                cwd=self.workspace_root,
                repo_root=REPO_ROOT,
                out_dir=odir,
            )
            return rep.to_dict()

        if name == "catdog_http_live_check":
            self._require_exec("catdog_http_live_check")
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            rep = run_http_live_check(
                target_url=args.get("target_url"),
                proxy_url=args.get("proxy_url"),
                backend_url=args.get("backend_url"),
                protected_path=str(args.get("protected_path", "/admin")),
                laws=args.get("laws"),
                timeout=float(args.get("timeout", 5.0)),
                out_dir=odir,
            )
            return rep.to_dict()

        if name == "catdog_mcp_audit":
            self._require_exec("catdog_mcp_audit")
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            rep = audit_live_mcp_server(
                mcp_url=args.get("mcp_url"),
                mcp_cmd=args.get("mcp_cmd"),
                timeout=float(args.get("timeout", 5.0)),
                out_dir=odir,
            )
            return rep.to_dict()

        if name == "catdog_route_diff":
            odir = self._confine(args["out_dir"]) if args.get("out_dir") else None
            if args.get("policy_a") or args.get("policy_b"):
                if not (args.get("policy_a") and args.get("policy_b")):
                    raise ValueError("policy diff requires both policy_a and policy_b")
                pa = self._confine(str(args["policy_a"]))
                pb = self._confine(str(args["policy_b"]))
                prep = solve_policy_diff(pa, pb, name_a=pa.name, name_b=pb.name)
                out = prep.to_dict()
                if odir is not None:
                    odir.mkdir(parents=True, exist_ok=True)
                    jp = odir / "policy_diff_report.json"
                    jp.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
                    out["artifacts"] = {"policy_diff_json": str(jp)}
                return out

            if not args.get("ingress_path") or not args.get("app_path"):
                raise ValueError("catdog_route_diff requires ingress_path + app_path (or policy_a + policy_b)")
            ing_p = self._confine(str(args["ingress_path"]))
            app_p = self._confine(str(args["app_path"]))
            ing_rules = parse_ingress_config(ing_p, kind=args.get("ingress_kind"))
            app_rules = parse_app_routes(app_p)
            rep = solve_route_diff(ing_rules, app_rules, decider_source=ing_p.name, executor_source=app_p.name)
            if args.get("verify_http"):
                self._require_exec("catdog_route_diff(verify_http)")
                verify_route_diff_live(rep, str(args["verify_http"]), allow_remote=False)
            out = rep.to_dict()
            if odir is not None:
                out["artifacts"] = write_route_diff_artifacts(rep, odir)
            return out

        if name == "catdog_replay":
            rpath = self._confine(str(args["report_json"]))
            odir = self._confine(str(args["out_dir"]))
            report_dict = json.loads(rpath.read_text(encoding="utf-8"))
            return generate_replay_artifacts(
                report_dict,
                odir,
                target_url=args.get("target_url"),
            )

        raise ValueError(f"unknown tool: {name}")

    def handle_jsonrpc(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "invalid request: expected JSON object"},
            }

        if "method" not in msg or not isinstance(msg.get("method"), str) or not msg["method"].strip():
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32600, "message": "invalid request: missing or non-string method"},
            }
        method = msg["method"]

        # JSON-RPC 2.0 notifications omit `id` and must not receive a response
        if "id" not in msg or method == "notifications/initialized":
            return None

        req_id = msg.get("id")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "invalid params: expected JSON object"},
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "catdog-mcp", "version": __version__},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments")
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "invalid params: expected name (str) and arguments (object)"},
                }
            try:
                res = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "err": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="catdog-mcp", description="CatDog MCP JSON-RPC 2.0 stdio server")
    parser.add_argument(
        "--workspace-root",
        help="Optional directory confinement root for file and directory path arguments",
    )
    parser.add_argument(
        "--allow-exec",
        action="store_true",
        help="Opt into MCP tools/parameters that execute caller-supplied commands or pipeline specs",
    )
    args = parser.parse_args(argv)
    srv = CatDogMCPServer(
        Path(args.workspace_root) if args.workspace_root else None,
        allow_exec=bool(args.allow_exec),
    )

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        else:
            resp = srv.handle_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
