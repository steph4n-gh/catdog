"""CatDog v1.0 integration tests: push-button `audit`, `catdog-mcp` JSON-RPC 2.0 stdio, XSS-safe report, Policy probes."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from catdog.cli import main as cli_main
from catdog.mcp_server import CatDogMCPServer
from catdog.report import render_html_dashboard
from domains.splitbrain.probes import build_probes as build_splitbrain_probes

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_catdog_audit_end_to_end(tmp_path: Path):
    out_dir = tmp_path / "audit_out"
    rc = cli_main([
        "audit",
        str(REPO_ROOT / "fixtures" / "calibration"),
        "--out-dir",
        str(out_dir),
        "--include-tests",
        "--min-severity",
        "medium",
    ])
    assert rc == 0
    assert (out_dir / "seams.json").exists()
    assert (out_dir / "stage4_queue.json").exists()
    assert (out_dir / "AUDIT_REPORT.md").exists()
    assert (out_dir / "dashboard.html").exists()
    seams = json.loads((out_dir / "seams.json").read_text())
    gens = {c["generator"] for c in seams["candidates"]}
    assert "key_field_aliasing" in gens
    assert "sibling_drift" in gens
    assert "split_predicate" in gens


def test_catdog_mcp_stdio_and_workspace_confinement(tmp_path: Path):
    srv = CatDogMCPServer(workspace_root=REPO_ROOT)
    init_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "catdog-mcp"

    list_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"catdog_scan", "catdog_diff", "catdog_mutate", "catdog_falsify", "catdog_audit"} <= tool_names

    # Live mutate tool call through MCP
    mut_resp = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "catdog_mutate",
            "arguments": {"format": "json", "op": "dup_key_last", "hex": b'{"a":"1"}'.hex()},
        },
    })
    assert not mut_resp["result"]["isError"]
    payload = json.loads(mut_resp["result"]["content"][0]["text"])
    assert payload["ok"] is True

    # Workspace confinement blocks escaping paths
    esc_resp = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "catdog_scan", "arguments": {"target_dir": "/etc"}},
    })
    assert esc_resp["result"]["isError"] is True

    # End-to-end stdio subprocess handshake against bin/catdog-mcp
    proc = subprocess.run(
        [str(REPO_ROOT / "bin" / "catdog-mcp"), "--workspace-root", str(REPO_ROOT)],
        input=json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out["id"] == 10 and len(out["result"]["tools"]) >= 12


def test_html_dashboard_escapes_script_breakout():
    html_doc = render_html_dashboard(
        "XSS Test",
        verified=[{
            "finding_id": "X-1",
            "target": "t",
            "severity": "high",
            "generator": "g",
            "location": "a.ts:1",
            "title": "</script><img src=x onerror=alert(1)>",
        }],
    )
    assert "</script><img" not in html_doc
    assert "\\u003c/script\\u003e" in html_doc


def test_splitbrain_domain_probes_well_formed():
    probes = build_splitbrain_probes()
    assert len(probes) >= 24
    ids = [p.probe_id for p in probes]
    assert len(ids) == len(set(ids))


def test_yaml_mutator_and_promote_gate():
    from catdog.metamorphic import call_rust_mutator
    from catdog.promote import evaluate_and_promote_rule

    mut, note = call_rust_mutator("yaml", "bool_yes", b"privileged: true\n", repo_root=REPO_ROOT)
    assert b"yes" in mut and note
    mut2, _ = call_rust_mutator("json", "unicode_fold_key", b'{"hostNetwork":true}', repo_root=REPO_ROOT)
    assert b"\\u017f" in mut2

    res = evaluate_and_promote_rule(
        REPO_ROOT / "rules" / "candidates" / "RULE-CAL-01.json",
        repo_root=REPO_ROOT,
        active_dir=REPO_ROOT / "rules" / "active",
        corpus_dirs=[],
        dry_run=True,
    )
    assert res.passed and res.recall_ok and res.clean_negative_ok and res.noise_budget_ok


def test_stack_runner_vertical_bypass_detection(tmp_path: Path):
    import shutil
    import subprocess
    from catdog.stack import run_stack

    stack_yaml = REPO_ROOT / "domains" / "splitbrain" / "stack.yaml"
    go_suite_dir = REPO_ROOT / "domains" / "splitbrain" / "adapters" / "go_suite"
    go_bin = go_suite_dir / "splitbrain_go"

    has_go_adapter = go_bin.is_file()
    if not has_go_adapter and shutil.which("go") is not None:
        built_bin = tmp_path / "splitbrain_go"
        proc = subprocess.run(
            ["go", "build", "-o", str(built_bin), "."],
            cwd=str(go_suite_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0 and built_bin.is_file(), (
            f"go build failed for splitbrain_go:\n{proc.stderr}"
        )
        patched_yaml = tmp_path / "stack.yaml"
        patched_yaml.write_text(
            stack_yaml.read_text(encoding="utf-8").replace(
                "domains/splitbrain/adapters/go_suite/splitbrain_go",
                str(built_bin),
            ),
            encoding="utf-8",
        )
        stack_yaml = patched_yaml
        has_go_adapter = True

    res = run_stack(
        stack_yaml,
        repo_root=REPO_ROOT,
        out_dir=tmp_path / "sb_out",
    )
    expected_min = 10 if has_go_adapter else 4
    assert res["vertical_bypass_count"] >= expected_min
    assert (tmp_path / "sb_out" / "STACK_REPORT.md").exists()
    assert (tmp_path / "sb_out" / "dashboard.html").exists()


def test_disclosure_packet_anti_slop_channel_parsing_and_lean_proof(tmp_path: Path):
    from catdog.packet import (
        build_disclosure_packet,
        lint_anti_slop,
        resolve_disclosure_channels,
        verify_lean_proof,
    )
    from catdog.schema import VerifiedFinding

    # 1. Anti-slop linter catches boilerplate / AI tells and passes crisp prose
    slop = lint_anti_slop("Dear Security Team, I hope this finds you well. Let us delve into this robust issue.")
    assert not slop["passed"]
    assert slop["hit_count"] >= 4
    clean = lint_anti_slop("Duplicate header loop overwrites earlier Content-Length value when two framing headers arrive.")
    assert clean["passed"]

    # 2. Local SECURITY.md parsing extracts GHSA, bounty platform, and AI-disclosure policy
    fake_repo = tmp_path / "fake_repo"
    fake_repo.mkdir()
    (fake_repo / "SECURITY.md").write_text(
        "Report via https://hackerone.com/example or https://github.com/org/example/security/advisories/new.\n"
        "Please disclose any AI assistance upfront.\n"
    )
    ch = resolve_disclosure_channels("org/example", repo_dir=fake_repo)
    assert ch["requires_ai_disclosure"] is True
    assert ch["recommended"]["kind"] == "ghsa"
    bounty_entries = [c for c in ch["channels"] if c["kind"] == "bounty_platform"]
    assert len(bounty_entries) == 1
    assert bounty_entries[0]["rank"] > ch["recommended"]["rank"]

    # 3. Lean 4 proof checker verifies clean proof and rejects `sorry`
    bad_lean = tmp_path / "bad.lean"
    bad_lean.write_text("theorem bad : 1 = 1 := by sorry\n")
    bad_res = verify_lean_proof(bad_lean)
    assert bad_res.verified is False
    assert bad_res.no_sorry is False

    good_lean = tmp_path / "good.lean"
    good_lean.write_text("theorem ok_add : 1 + 1 = 2 := rfl\n")
    good_res = verify_lean_proof(good_lean)
    if good_res.lean_version:
        assert good_res.verified is True
        assert good_res.no_sorry is True
        assert good_res.no_custom_axioms is True

    # 4. Local-only packet generation emits GHSA, VRP, Email, CHANNELS, PREFLIGHT with anti-slop pass
    finding = VerifiedFinding(
        finding_id="CD-TEST-01",
        target="org/example",
        commit="deadbeef",
        title="Cache key omits algorithm constraint",
        severity="high",
        cvss_estimate=None,
        generator="cache_key_omission",
        location="tokens.go:1025",
        reproducer_cmd="go test -run TestCache",
        red_output_excerpt="expected false, got true",
    )
    meta = build_disclosure_packet(
        finding,
        tmp_path / "packets",
        target_repo=fake_repo,
        cwe="CWE-347",
        lean_file=good_lean if good_res.lean_version else None,
    )
    assert meta["local_only"] is True
    assert meta["auto_submit"] is False
    assert meta["anti_slop_passed"] is True
    pdir = Path(meta["packet_dir"])
    for fname in ("packet.json", "REPORT_GHSA.md", "REPORT_VRP.md", "REPORT_EMAIL.txt", "CHANNELS.md", "PREFLIGHT.md"):
        assert (pdir / fname).exists()


def test_critical_hunt_scoring_and_cohorts() -> None:
    from catdog.critical_hunt import AUDIT_ARCHETYPES, score_finding_critical_plus
    from catdog.schema import VerifiedFinding

    assert len(AUDIT_ARCHETYPES) >= 4
    assert all(len(c.targets) == 0 for c in AUDIT_ARCHETYPES)

    # Default-config security engine fail-open -> P0_CRITICAL_PLUS
    p0 = VerifiedFinding(
        finding_id="CD-TEST-P0",
        target="example-org/policy-engine",
        commit="deadbeef",
        title="PartialResult fail-open on undefined ref",
        severity="critical",
        cvss_estimate=9.1,
        generator="metamorphic_eval_vs_partial",
        location="policy/eval.go:197",
        reproducer_cmd="go test",
        red_output_excerpt="FAIL",
    )
    sc_p0 = score_finding_critical_plus(p0)
    assert sc_p0.tier == "P0_CRITICAL_PLUS"
    assert sc_p0.default_config is True
    assert sc_p0.enforces_decision is True
    assert sc_p0.downgrade_risks == []

    # Pure stdlib parser -> flagged with pure_parser_caller_responsibility and capped below P0
    parser_f = VerifiedFinding(
        finding_id="CD-TEST-PARSER",
        target="example-org/stdlib_url_parser",
        commit="deadbeef",
        title="Backslash authority split",
        severity="critical",
        cvss_estimate=8.6,
        generator="url_differential",
        location="url/parse.py",
        reproducer_cmd="python3",
        red_output_excerpt="SPLIT",
    )
    sc_parser = score_finding_critical_plus(parser_f)
    assert sc_parser.tier == "P2_HIGH"
    assert "pure_parser_caller_responsibility" in sc_parser.downgrade_risks
