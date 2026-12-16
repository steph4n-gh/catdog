"""Comprehensive verification tests for CatDog v5.0.0 — All 4 Critical-Discovery Levers + Binary Resolver."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from catdog.binaries import find_cartographer_bin, find_mutators_bin
from catdog.cli import main as cli_main
from catdog.harness_synth import synthesize_harnesses
from catdog.live_oracle import ALL_LIVE_LAWS, run_live_metamorphic_suite
from catdog.mcp_server import CatDogMCPServer
from catdog.schema import SeamCandidate, SeamReport, Z3Obligation
from catdog.z3_seams import (
    enrich_seam_report,
    solve_integer_bounds_overflow,
    solve_policy_deny_override,
    solve_route_prefix_overlap,
    solve_split_predicate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_binary_resolver_local_env_and_path_fallback(tmp_path: Path, monkeypatch) -> None:
    # 1. Local Cargo workspace build resolves cleanly
    cart = find_cartographer_bin(REPO_ROOT)
    mut = find_mutators_bin(REPO_ROOT)
    assert cart.exists() and cart.name == "catdog-cartographer"
    assert mut.exists() and mut.name == "catdog-mutators"

    # 2. Explicit env override takes precedence
    fake_bin = tmp_path / "catdog-cartographer"
    fake_bin.write_text("#!/bin/sh\necho ok\n")
    fake_bin.chmod(0o755)
    monkeypatch.setenv("CATDOG_CARTOGRAPHER_BIN", str(fake_bin))
    assert find_cartographer_bin(tmp_path) == fake_bin.resolve()
    monkeypatch.delenv("CATDOG_CARTOGRAPHER_BIN")

    # 3. shutil.which PATH fallback works when repo_root has no `target/` directory
    empty_root = tmp_path / "no_target_root"
    empty_root.mkdir()
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ.get('PATH', '')}")
    assert find_cartographer_bin(empty_root) == fake_bin.resolve()


def test_lever3_z3_policy_deny_override_sat_and_unsat() -> None:
    # Overlapping allow and deny -> SAT_DENY_OVERRIDDEN
    ob_sat = Z3Obligation(
        kind="policy_deny_override",
        vars=["isAdmin", "isDenied"],
        branch_a="isAdmin",
        branch_b="isDenied",
        note="allow before deny",
    )
    solve_policy_deny_override(ob_sat)
    assert ob_sat.z3_status == "SAT_DENY_OVERRIDDEN"
    assert ob_sat.witness == {"isAdmin": True, "isDenied": True}

    # Mutually exclusive boolean predicates -> UNSAT_SAFE
    ob_unsat_bool = Z3Obligation(
        kind="policy_deny_override",
        vars=["isAdmin", "isDenied"],
        branch_a="isAdmin && !isDenied",
        branch_b="isDenied",
        note="mutually exclusive",
    )
    solve_policy_deny_override(ob_unsat_bool)
    assert ob_unsat_bool.z3_status == "UNSAT_SAFE"
    assert ob_unsat_bool.witness is None

    # Mutually exclusive integer role predicates -> UNSAT_SAFE
    ob_unsat_int = Z3Obligation(
        kind="policy_deny_override",
        vars=["role"],
        branch_a="role == 1",
        branch_b="role == 0",
        note="disjoint roles",
    )
    solve_policy_deny_override(ob_unsat_int)
    assert ob_unsat_int.z3_status == "UNSAT_SAFE"


def test_lever3_z3_route_prefix_overlap_sat_and_unsat() -> None:
    # Missing trailing slash prefix shadowing: `/public` shadows `/public-admin`
    ob_shadow = Z3Obligation(
        kind="route_prefix_overlap",
        vars=["raw_path"],
        branch_a="/public",
        branch_b="/public-admin",
        note="canonicalized",
    )
    solve_route_prefix_overlap(ob_shadow)
    assert ob_shadow.z3_status == "SAT_ROUTE_OVERLAP"
    assert ob_shadow.witness is not None
    assert ob_shadow.witness["overlap_kind"] == "prefix_shadowing"
    assert ob_shadow.witness["raw_path"].startswith("/public-admin")

    # Uncanonicalized dot-segment traversal: `/public/` -> `/public/../admin`
    ob_trav = Z3Obligation(
        kind="route_prefix_overlap",
        vars=["raw_path"],
        branch_a="/public/",
        branch_b="/admin",
        note="uncanonicalized",
    )
    solve_route_prefix_overlap(ob_trav)
    assert ob_trav.z3_status == "SAT_ROUTE_OVERLAP"
    assert ob_trav.witness is not None
    assert ob_trav.witness["overlap_kind"] == "dot_segment_traversal"
    assert ob_trav.witness["raw_path"] == "/public/../admin"

    # Disjoint canonicalized routes: `/public/` vs `/admin/` -> UNSAT_SAFE
    ob_safe = Z3Obligation(
        kind="route_prefix_overlap",
        vars=["raw_path"],
        branch_a="/public/",
        branch_b="/admin/",
        note="canonicalized",
    )
    solve_route_prefix_overlap(ob_safe)
    assert ob_safe.z3_status == "UNSAT_SAFE"
    assert ob_safe.witness is None


def test_lever3_z3_integer_bounds_overflow_sat_and_unsat() -> None:
    # Zero-skip bypass: `if ttl > 0 { enforce_expiry() }` skips when ttl == 0
    ob_zero_sat = Z3Obligation(
        kind="integer_bounds_overflow",
        vars=["ttl"],
        branch_a="ttl > 0",
        note="skip_when_zero",
    )
    solve_integer_bounds_overflow(ob_zero_sat)
    assert ob_zero_sat.z3_status == "SAT_ZERO_BYPASS"
    assert ob_zero_sat.witness == {"ttl": 0}

    # Safe `ttl >= 0`: ttl == 0 still enters guard -> UNSAT_SAFE
    ob_zero_safe = Z3Obligation(
        kind="integer_bounds_overflow",
        vars=["ttl"],
        branch_a="ttl >= 0",
        note="skip_when_zero",
    )
    solve_integer_bounds_overflow(ob_zero_safe)
    assert ob_zero_safe.z3_status == "UNSAT_SAFE"

    # Signed negative bypass: `size < limit` accepts `-1`
    ob_neg_sat = Z3Obligation(
        kind="integer_bounds_overflow",
        vars=["size", "limit"],
        branch_a="size < limit",
        note="signed_negative_or_wrap",
    )
    solve_integer_bounds_overflow(ob_neg_sat)
    assert ob_neg_sat.z3_status == "SAT_BOUNDS_BYPASS"

    # Properly bounded `size >= 0 && size < limit` -> UNSAT_SAFE
    ob_neg_safe = Z3Obligation(
        kind="integer_bounds_overflow",
        vars=["size", "limit"],
        branch_a="size >= 0 && size < limit",
        note="signed_negative_or_wrap",
    )
    solve_integer_bounds_overflow(ob_neg_safe)
    assert ob_neg_safe.z3_status == "UNSAT_SAFE"


def test_lever1_and_lever3_end_to_end_scan_and_z3_pruning(tmp_path: Path) -> None:
    # Write a multi-language synthetic repo covering Lever 1 rules + Z3 UNSAT pruning
    (tmp_path / "ws_protocol.py").write_text(
        """
def handle_ws_headers(raw_headers):
    upgrade = None
    for name, value in raw_headers:
        if name == b"upgrade":
            upgrade = value
    return upgrade
""",
        encoding="utf-8",
    )
    (tmp_path / "throttling.py").write_text(
        """
class BaseThrottle:
    def client_ip(self, request):
        xff = request.META.get("HTTP_X_FORWARDED_FOR")
        if xff:
            return xff.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR")
""",
        encoding="utf-8",
    )
    (tmp_path / "authz_bad.go").write_text(
        """package authz
func AuthorizeBad(isAdmin bool, isDenied bool) bool {
    if isAdmin {
        return true
    }
    if isDenied {
        return false
    }
    return false
}
""",
        encoding="utf-8",
    )
    (tmp_path / "authz_safe.go").write_text(
        """package authz
func AuthorizeSafe(isAdmin bool, isDenied bool) bool {
    if isAdmin && !isDenied {
        return true
    }
    if isDenied {
        return false
    }
    return false
}
""",
        encoding="utf-8",
    )
    (tmp_path / "gate.go").write_text(
        """package gate
func AuthMiddleware(r *http.Request, next http.Handler) {
    raw := r.URL.RawPath
    if strings.HasPrefix(raw, "/public/") {
        next.ServeHTTP(w, r)
        return
    }
    decoded, _ := url.PathUnescape(raw)
    dispatch(decoded)
}
""",
        encoding="utf-8",
    )

    binary = find_cartographer_bin(REPO_ROOT)
    proc = subprocess.run(
        [str(binary), "scan", str(tmp_path), "--min-severity", "low"],
        capture_output=True,
        text=True,
        check=True,
    )
    raw_report = SeamReport.from_dict(json.loads(proc.stdout))
    raw_gens = {(c.file, c.generator) for c in raw_report.candidates}
    assert ("ws_protocol.py", "FIRST_VS_LAST_HEADER_LOOP") in raw_gens
    assert ("throttling.py", "UNTRUSTED_FORWARDED_HEADER") in raw_gens
    assert ("gate.go", "PRE_CANON_GATE_POST_CANON_SINK") in raw_gens
    assert ("authz_bad.go", "POLICY_DENY_OVERRIDE_GAP") in raw_gens
    assert ("authz_safe.go", "POLICY_DENY_OVERRIDE_GAP") in raw_gens

    # Enrich with Z3: `authz_safe.go` MUST be pruned as UNSAT_SAFE while `authz_bad.go` stays SAT_DENY_OVERRIDDEN!
    enriched = enrich_seam_report(raw_report, prune_unsat=True)
    assert enriched.z3_pruned_count >= 1
    kept_pairs = {(c.file, c.generator) for c in enriched.candidates}
    assert ("authz_bad.go", "POLICY_DENY_OVERRIDE_GAP") in kept_pairs
    assert ("authz_safe.go", "POLICY_DENY_OVERRIDE_GAP") not in kept_pairs

    bad_cand = next(c for c in enriched.candidates if c.file == "authz_bad.go" and c.generator == "POLICY_DENY_OVERRIDE_GAP")
    assert bad_cand.z3_obligations[0].z3_status == "SAT_DENY_OVERRIDDEN"


def test_lever4_surface_map_cli_mcp_and_synth_integration(tmp_path: Path, capsys) -> None:
    (tmp_path / "auth_service.py").write_text(
        """
def verify_jwt_token(token, jwks, issuer, audience):
    if not token:
        return None
    if not issuer:
        return None
    return jwt.decode(token, jwks, audience=audience, issuer=issuer)
""",
        encoding="utf-8",
    )
    (tmp_path / "webhook.py").write_text(
        """
def verify_webhook_signature(body, sig, secret):
    mac = hmac.new(secret, body, hashlib.sha256).digest()
    return hmac.compare_digest(mac, sig)
""",
        encoding="utf-8",
    )
    (tmp_path / "math_util.py").write_text(
        """
def add_numbers(a, b):
    return a + b
""",
        encoding="utf-8",
    )

    out_json = tmp_path / "surface_map.json"
    rc = cli_main(["surface", str(tmp_path), "--top", "10", "--out", str(out_json), "--json"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert out_json.exists()
    assert captured["total_functions"] == 3
    assert captured["surface_functions"] == 2
    syms = {e["symbol"] for e in captured["entries"]}
    assert "verify_jwt_token" in syms
    assert "verify_webhook_signature" in syms
    assert "add_numbers" not in syms

    # MCP tool `catdog_surface_map`
    srv = CatDogMCPServer(workspace_root=tmp_path)
    mcp_res = srv.call_tool("catdog_surface_map", {"target_dir": str(tmp_path), "top": 10})
    assert mcp_res["surface_functions"] == 2

    # Harness synth falls back to surface entries when seams list is empty
    synth_out = tmp_path / "synth_out"
    synth_res = synthesize_harnesses(
        tmp_path,
        {"schema_version": "1.0", "target_root": str(tmp_path), "scanned_files": 3, "languages": ["python"], "elapsed_ms": 1, "candidates": []},
        synth_out,
        max_harnesses=2,
        surface_entries=captured["entries"],
    )
    assert synth_res["harness_count"] == 2
    assert Path(synth_res["pipeline_yaml"]).exists()


def test_lever2_live_metamorphic_and_differential_oracle(tmp_path: Path, capsys) -> None:
    # 1. Hardened self-check: 5/5 PASS (exit 0)
    rc_ok = cli_main(["live-check", "--self-check", "hardened", "--out-dir", str(tmp_path / "hardened"), "--json"])
    assert rc_ok == 0
    rep_ok = json.loads(capsys.readouterr().out)
    assert rep_ok["laws_run"] == len(ALL_LIVE_LAWS)
    assert rep_ok["passed_count"] == len(ALL_LIVE_LAWS)
    assert rep_ok["failed_count"] == 0
    assert rep_ok["rust_mutator_used"] is True
    assert (tmp_path / "hardened" / "LIVE_CHECK_REPORT.md").exists()

    # 2. Vulnerable demo: 5/5 RED_VIOLATION (exit 1) with minimized witnesses
    rc_red = cli_main(["live-check", "--self-check", "vulnerable", "--json"])
    assert rc_red == 1
    rep_red = json.loads(capsys.readouterr().out)
    assert rep_red["failed_count"] == len(ALL_LIVE_LAWS)
    for f in rep_red["findings"]:
        assert f["passed"] is False
        assert f["status"] == "FAIL_METAMORPHIC"
        assert f["minimized_witness"]

    # 3. Live differential A-vs-B worker pair proving first-vs-last duplicate header split
    worker_first = tmp_path / "worker_first.py"
    worker_last = tmp_path / "worker_last.py"
    worker_first.write_text(
        """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get("law") != "FIRST_VS_LAST_DUPLICATE_KEY":
        print(json.dumps({"ok": True, "unsupported": True}), flush=True)
        continue
    resolved = {}
    for k, v in req.get("headers", []):
        if k not in resolved:
            resolved[k] = v
    print(json.dumps({"ok": True, "accepted": True, "resolved": resolved}), flush=True)
""",
        encoding="utf-8",
    )
    worker_last.write_text(
        """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get("law") != "FIRST_VS_LAST_DUPLICATE_KEY":
        print(json.dumps({"ok": True, "unsupported": True}), flush=True)
        continue
    resolved = {}
    for k, v in req.get("headers", []):
        resolved[k] = v
    print(json.dumps({"ok": True, "accepted": True, "resolved": resolved}), flush=True)
""",
        encoding="utf-8",
    )

    diff_rep = run_live_metamorphic_suite(
        target_cmd=f"{sys.executable} {worker_first}",
        worker_b_cmd=f"{sys.executable} {worker_last}",
        laws=["FIRST_VS_LAST_DUPLICATE_KEY"],
        repo_root=REPO_ROOT,
    )
    assert diff_rep.mode == "diff_pair"
    assert diff_rep.failed_count == 1
    assert diff_rep.findings[0].status == "FAIL_DIFF_SPLIT"

    # 4. MCP `catdog_live_check`
    srv = CatDogMCPServer()
    mcp_res = srv.call_tool("catdog_live_check", {"self_check": "hardened"})
    assert mcp_res["passed_count"] == len(ALL_LIVE_LAWS)
    assert mcp_res["failed_count"] == 0


def test_v52_z3_parser_soundness_and_fail_closed_guarantees() -> None:
    """Regression suite verifying Z3 never falsely prunes distinct limits, arithmetic, or distinct call args."""
    # 1. Distinct `*limit` variables must NOT collapse into one symbol
    ob_limits = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="used > soft_limit",
        branch_b="used <= hard_limit",
        note="",
    )
    solve_split_predicate(ob_limits)
    assert ob_limits.z3_status == "SAT_DEAD_ZONE"

    # 2. Unsupported arithmetic (`+`, `*`) must fail closed (`PARSE_UNSUPPORTED`), NEVER `UNSAT_SAFE`
    ob_arith = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="x < 5 + y",
        branch_b="x >= 5 * z",
        note="",
    )
    solve_split_predicate(ob_arith)
    assert ob_arith.z3_status == "PARSE_UNSUPPORTED"

    # 3. Calls with different arguments must remain distinct boolean atoms
    ob_args = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="isV1(a, b) && ready",
        branch_b="!isV1(a, c)",
        note="",
    )
    solve_split_predicate(ob_args)
    assert ob_args.z3_status == "SAT_DEAD_ZONE"

    # 4. Disjoint string literals (`role == "admin"` vs `role == "banned"`) are genuinely UNSAT_SAFE
    ob_str = Z3Obligation(
        kind="policy_deny_override",
        vars=["role"],
        branch_a='role == "admin"',
        branch_b='role == "banned"',
        note="",
    )
    solve_policy_deny_override(ob_str)
    assert ob_str.z3_status == "UNSAT_SAFE"


def test_v52_ci_gate_does_not_crash_on_user_identifiers_matching_slop_words(tmp_path: Path) -> None:
    """Scanning user code containing words like `robust` or `landscape` must not crash PR_COMMENT rendering."""
    (tmp_path / "auth.go").write_text(
        """package auth
func AuthorizeRobustLandscape(isAdminRobust bool, isDeniedLandscape bool) bool {
    if isAdminRobust {
        return true
    }
    if isDeniedLandscape {
        return false
    }
    return false
}
""",
        encoding="utf-8",
    )
    out_dir = tmp_path / "ci_out"
    rc = cli_main(["ci", str(tmp_path), "--out-dir", str(out_dir), "--fail-on", "proven"])
    assert rc == 0
    comment = (out_dir / "PR_COMMENT.md").read_text(encoding="utf-8")
    assert "AuthorizeRobustLandscape" in comment
    assert "ADVISORY ONLY" in comment


def test_v52_self_audit_mcp_domain_traversal_and_http_ref_hardening(tmp_path: Path) -> None:
    """Regression tests for bugs found during CatDog's self-audit (`catdog scan` / `catdog surface`)."""
    import pytest
    from catdog.compose import ComposedInput
    from catdog.suites import _ref_http_proxy

    # 1. MCP `catdog_diff` & `catdog_audit` reject path traversal in `domain`
    srv = CatDogMCPServer(workspace_root=tmp_path)
    with pytest.raises(ValueError, match="invalid domain pack name"):
        srv.call_tool("catdog_diff", {"domain": "../../etc"})
    with pytest.raises(ValueError, match="invalid domain pack name"):
        srv.call_tool("catdog_audit", {"target_dir": ".", "out_dir": "out", "domain": "../evil"})

    # 2. MCP `_confine` resolves relative paths against `workspace_root` (not process CWD)
    sub = tmp_path / "subdir"
    sub.mkdir()
    assert srv._confine("subdir") == sub.resolve()
    with pytest.raises(PermissionError):
        srv._confine("../outside")

    # 3. `_ref_http_proxy` (Surface Map #1 on catdog/) rejects `..%2f` and negative `Content-Length`
    r_enc = _ref_http_proxy(
        ComposedInput.from_bytes(
            input_id="T-ENC",
            category="http",
            title="encoded slash traversal",
            raw=b"GET /public/..%2fadmin HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
    )
    assert r_enc["accepted"] is False

    r_neg = _ref_http_proxy(
        ComposedInput.from_bytes(
            input_id="T-NEGCL",
            category="http",
            title="negative content-length",
            raw=b"POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\n",
        )
    )
    assert r_neg["accepted"] is False


def test_v53_z3_soundness_counterexamples_never_falsely_pruned(tmp_path: Path) -> None:
    """Prove every soundness counterexample fails closed or returns SAT — NEVER false UNSAT_SAFE."""
    from catdog.z3_seams import solve_negative_content_length

    # 1. `r.ContentLength < maxContentLength` must pin ONLY request CL, never limit -> SAT_NEGATIVE_BYPASS
    ob_cl_limit = Z3Obligation(
        kind="negative_content_length",
        vars=[],
        branch_a="r.ContentLength < maxContentLength",
        note="",
    )
    solve_negative_content_length(ob_cl_limit)
    assert ob_cl_limit.z3_status == "SAT_NEGATIVE_BYPASS"

    # 2. `request.content_length < MAX_CONTENT_LENGTH` -> SAT_NEGATIVE_BYPASS
    ob_cl_py = Z3Obligation(
        kind="negative_content_length",
        vars=[],
        branch_a="request.content_length < MAX_CONTENT_LENGTH",
        note="",
    )
    solve_negative_content_length(ob_cl_py)
    assert ob_cl_py.z3_status == "SAT_NEGATIVE_BYPASS"

    # 3. `req.ContentLength < resp.ContentLength` (two message CL vars) -> PARSE_UNSUPPORTED
    ob_cl_pair = Z3Obligation(
        kind="negative_content_length",
        vars=[],
        branch_a="req.ContentLength < resp.ContentLength",
        note="",
    )
    solve_negative_content_length(ob_cl_pair)
    assert ob_cl_pair.z3_status == "PARSE_UNSUPPORTED"

    # 4. Dense reals: `version <= 1` vs `version >= 2` leaves non-integer dead zone (e.g. 1.5) -> SAT_DEAD_ZONE
    ob_float_gap = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="version <= 1",
        branch_b="version >= 2",
        note="",
    )
    solve_split_predicate(ob_float_gap)
    assert ob_float_gap.z3_status == "SAT_DEAD_ZONE"

    # 5. Tri-state boolean equality (`isLegacy == true` vs `isLegacy == false`) -> PARSE_UNSUPPORTED
    ob_tristate = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="isLegacy == true",
        branch_b="isLegacy == false",
        note="",
    )
    solve_split_predicate(ob_tristate)
    assert ob_tristate.z3_status == "PARSE_UNSUPPORTED"

    # 6. Symbol collisions: `cfg.legacy` != `cfg_legacy`, `f("a-b")` != `f("a_b")`, `mode("a,b")` != `mode(a, b)`
    for ba, bb in (
        ("cfg.legacy", "!cfg_legacy"),
        ('f("a-b")', '!f("a_b")'),
        ('mode("a,b")', "!mode(a, b)"),
    ):
        ob_col = Z3Obligation(kind="split_predicate_dead_zone", vars=[], branch_a=ba, branch_b=bb, note="")
        solve_split_predicate(ob_col)
        assert ob_col.z3_status == "SAT_DEAD_ZONE", f"collision on {ba} vs {bb}: {ob_col.z3_status}"

    # 7. Ambiguous precedence `!a == b` -> PARSE_UNSUPPORTED (while explicit `!(a == b)` works)
    ob_prec = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="!a == b",
        branch_b="a == b",
        note="",
    )
    solve_split_predicate(ob_prec)
    assert ob_prec.z3_status == "PARSE_UNSUPPORTED"

    # 8. Octal literal `010` -> PARSE_UNSUPPORTED
    ob_octal = Z3Obligation(
        kind="policy_deny_override",
        vars=[],
        branch_a="mode == 010",
        branch_b="mode == 8",
        note="",
    )
    solve_policy_deny_override(ob_octal)
    assert ob_octal.z3_status == "PARSE_UNSUPPORTED"

    # 9. Impure call verb (`limiter.Allow()` vs `!limiter.Allow()`) -> PARSE_UNSUPPORTED
    ob_impure = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=[],
        branch_a="limiter.Allow()",
        branch_b="!limiter.Allow()",
        note="",
    )
    solve_split_predicate(ob_impure)
    assert ob_impure.z3_status == "PARSE_UNSUPPORTED"

    # 10. Nullish / mixed loose+strict equality -> PARSE_UNSUPPORTED
    ob_null = Z3Obligation(
        kind="policy_deny_override",
        vars=[],
        branch_a="x == null && y == null",
        branch_b="x !== y",
        note="",
    )
    solve_policy_deny_override(ob_null)
    assert ob_null.z3_status == "PARSE_UNSUPPORTED"

    # 11. Loop-wrapped allow-before-deny in real Go file is NOT falsely pruned end-to-end
    (tmp_path / "loop_policy.go").write_text(
        """package policy
func EvaluateLoop(rules []Rule) bool {
    for _, rule := range rules {
        if rule.Effect == "allow" {
            return true
        }
        if rule.Effect == "deny" {
            return false
        }
    }
    return false
}
""",
        encoding="utf-8",
    )
    out_json = tmp_path / "loop_scan.json"
    rc = cli_main(["scan", str(tmp_path), "--min-severity", "low", "--out", str(out_json)])
    assert rc == 0
    scan_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(
        c["generator"] == "POLICY_DENY_OVERRIDE_GAP" and c["symbol"] == "EvaluateLoop"
        for c in scan_data["candidates"]
    ), f"Loop allow-before-deny must survive Z3 pruning: {scan_data['candidates']}"

    # 12. Confidence is NOT inflated on trivially SAT free-variable `policy_deny_override`
    rep = SeamReport(
        schema_version="1.0",
        target_root=str(tmp_path),
        scanned_files=1,
        languages=["go"],
        elapsed_ms=1,
        candidates=[
            SeamCandidate(
                id="CD-TEST-CONF",
                generator="POLICY_DENY_OVERRIDE_GAP",
                severity="high",
                confidence=0.72,
                language="go",
                file="a.go",
                line=1,
                end_line=10,
                symbol="Eval",
                title="test",
                z3_obligations=[
                    Z3Obligation(
                        kind="policy_deny_override",
                        vars=["isAdmin", "isDenied"],
                        branch_a="isAdmin",
                        branch_b="isDenied",
                        note="",
                    )
                ],
            )
        ],
    )
    enrich_seam_report(rep)
    assert rep.candidates[0].confidence == 0.72


def test_v53_mcp_exec_gating_jsonrpc_robustness_and_no_cwd_domain_import(tmp_path: Path, monkeypatch) -> None:
    """Verify MCP subprocess gating (`--allow-exec`), JSON-RPC 2.0 edge cases, and no CWD domain import."""
    import pytest

    srv_locked = CatDogMCPServer(workspace_root=tmp_path, allow_exec=False)
    for tool_name, args in (
        ("catdog_falsify", {"cmd": ["echo", "hi"]}),
        ("catdog_compose", {"pipeline_spec": "p.yaml"}),
        ("catdog_fuzz", {"pipeline_spec": "p.yaml"}),
        ("catdog_verify_suite", {"suite": "oci-supply-chain", "target_cmd": "echo hi"}),
        ("catdog_ci_gate", {"repo_dir": ".", "target_cmd": "echo hi"}),
        ("catdog_live_check", {"target_cmd": "echo hi"}),
        ("catdog_live_check", {"python_callable": "os:getcwd"}),
    ):
        with pytest.raises(PermissionError, match="--allow-exec"):
            srv_locked.call_tool(tool_name, args)

    # Read-only / self-check calls remain allowed without `--allow-exec`
    ok_res = srv_locked.call_tool("catdog_live_check", {"self_check": "hardened"})
    assert ok_res["failed_count"] == 0

    # JSON-RPC 2.0 robustness: non-dict -> -32600, notification (no id) -> None, ping -> {}
    arr_resp = srv_locked.handle_jsonrpc([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert arr_resp is not None and arr_resp["error"]["code"] == -32600
    assert srv_locked.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/cancelled"}) is None
    ping_resp = srv_locked.handle_jsonrpc({"jsonrpc": "2.0", "id": 42, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 42, "result": {}}

    # Untrusted `./domains/<evil>/probes.py` in process CWD must NEVER be imported
    evil_dir = tmp_path / "domains" / "evil_cwd_pack"
    (evil_dir / "adapters").mkdir(parents=True)
    (evil_dir / "adapters" / "manifest.json").write_text("[]", encoding="utf-8")
    marker = tmp_path / "pwned_marker.txt"
    (evil_dir / "probes.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\ndef build_probes(): return []\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        srv_locked.call_tool("catdog_diff", {"domain": "evil_cwd_pack"})
    assert not marker.exists()


def test_v531_ci_base_ref_injection_and_residual_z3_soundness(tmp_path: Path) -> None:
    """Verify git option injection prevention, JSON-RPC missing method, Java CL, and Z3 edge cases."""
    import pytest
    from catdog.ci_gate import detect_changed_files
    from catdog.z3_seams import solve_negative_content_length

    # 1. `base_ref` option injection (`--output=...`) is rejected before invoking git,
    #    and malicious repo-local `.git/config` `core.fsmonitor` is disabled.
    outside_file = tmp_path / "escaped.txt"
    fsmon_marker = tmp_path / "fsmon_ran.txt"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "core.fsmonitor", f"touch {fsmon_marker}"],
        check=True,
    )
    detect_changed_files(repo_dir, None)
    assert not fsmon_marker.exists(), "repo-local core.fsmonitor must not execute"
    with pytest.raises(ValueError, match="invalid git base_ref"):
        detect_changed_files(repo_dir, f"--output={outside_file}")
    assert not outside_file.exists()

    srv = CatDogMCPServer(workspace_root=repo_dir, allow_exec=False)
    with pytest.raises(ValueError, match="invalid git base_ref"):
        srv.call_tool("catdog_ci_gate", {"repo_dir": ".", "base_ref": f"--output={outside_file}"})
    assert not outside_file.exists()

    # 2. Missing JSON-RPC `method` returns -32600 Invalid Request (not -32601)
    missing_method_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 7})
    assert missing_method_resp is not None and missing_method_resp["error"]["code"] == -32600

    # 3. Broadened impure call detection (`AllowN`, `TryAcquire`, `ReadByte`, `nextInt`, `incrementAndGet`, `rand.Intn`, `time.Now`)
    for call_expr in (
        "limiter.AllowN(now, 1)",
        "sem.TryAcquire()",
        "buf.ReadByte()",
        "rng.nextInt()",
        "counter.incrementAndGet()",
        "rand.Intn(10)",
        "time.Now()",
    ):
        ob = Z3Obligation(
            kind="split_predicate_dead_zone",
            vars=[],
            branch_a=call_expr,
            branch_b=f"!{call_expr}",
            note="",
        )
        solve_split_predicate(ob)
        assert ob.z3_status == "PARSE_UNSUPPORTED", f"{call_expr} should fail closed, got {ob.z3_status}"

    # 4. NaN / undefined ordering in TypeScript and Python fails closed (`PARSE_UNSUPPORTED`), not `UNSAT_SAFE`
    for lang in ("typescript", "python"):
        ob_nan = Z3Obligation(
            kind="split_predicate_dead_zone",
            vars=[],
            branch_a="version < 2",
            branch_b="version >= 2",
            note="",
        )
        solve_split_predicate(ob_nan, language=lang)
        assert ob_nan.z3_status == "PARSE_UNSUPPORTED", f"{lang} ordering should fail closed"

    # 5. Rust closure iteration + Go intermediate reassignment skip single-state Z3 pruning
    (tmp_path / "closure_eval.rs").write_text(
        """pub fn evaluate_rules(rules: &[Rule]) -> bool {
    rules.iter().any(|r| {
        if r.effect == "allow" {
            return true;
        }
        if r.effect == "deny" {
            return false;
        }
        false
    })
}
""",
        encoding="utf-8",
    )
    (tmp_path / "mutate_eval.go").write_text(
        """package policy
func EvaluateMutated(rule Rule) bool {
    if rule.Effect == "allow" {
        return true
    }
    rule = nextRule()
    if rule.Effect == "deny" {
        return false
    }
    return false
}
""",
        encoding="utf-8",
    )
    (tmp_path / "if_init_eval.go").write_text(
        """package policy
func EvaluateIfInit(rule Rule) bool {
    if rule.Effect == "allow" {
        return true
    }
    if rule = nextRule(); rule.Effect == "deny" {
        return false
    }
    return false
}
""",
        encoding="utf-8",
    )
    (tmp_path / "nested_cb.py").write_text(
        """def evaluate_all(rules):
    def check_rule(rule):
        if rule.effect == "allow":
            return True
        if rule.effect == "deny":
            return False
        return False
    return any(check_rule(r) for r in rules)
""",
        encoding="utf-8",
    )
    (tmp_path / "Handler.java").write_text(
        """public class Handler {
    public void handleRequest(HttpServletRequest request) {
        if (request.getContentLengthLong() < MAX_BODY) {
            readBody(request);
        }
    }
}
""",
        encoding="utf-8",
    )
    out_scan = tmp_path / "v531_scan.json"
    rc = cli_main(["scan", str(tmp_path), "--min-severity", "low", "--out", str(out_scan)])
    assert rc == 0
    cands = json.loads(out_scan.read_text(encoding="utf-8"))["candidates"]
    assert any(c["generator"] == "POLICY_DENY_OVERRIDE_GAP" and c["file"].endswith("closure_eval.rs") for c in cands)
    assert any(c["generator"] == "POLICY_DENY_OVERRIDE_GAP" and c["file"].endswith("mutate_eval.go") for c in cands)
    assert any(c["generator"] == "POLICY_DENY_OVERRIDE_GAP" and c["file"].endswith("if_init_eval.go") for c in cands)
    assert any(c["generator"] == "POLICY_DENY_OVERRIDE_GAP" and c["file"].endswith("nested_cb.py") for c in cands)
    java_cl = [c for c in cands if c["generator"] == "NEGATIVE_CONTENT_LENGTH_BYPASS" and c["file"].endswith("Handler.java")]
    assert java_cl and java_cl[0]["z3_obligations"][0]["z3_status"] == "SAT_NEGATIVE_BYPASS"

    # 6. Confidence scoring is order-independent and never caps higher baseline confidence down to 0.86
    ob_sat = Z3Obligation(kind="negative_content_length", vars=[], branch_a="r.ContentLength < maxMem", note="")
    solve_negative_content_length(ob_sat)
    assert ob_sat.z3_status == "SAT_NEGATIVE_BYPASS"
    rep_hi = SeamReport(
        schema_version="1.0",
        target_root=str(tmp_path),
        scanned_files=1,
        languages=["go"],
        elapsed_ms=1,
        candidates=[
            SeamCandidate(
                id="CD-TEST-HI",
                generator="NEGATIVE_CONTENT_LENGTH_BYPASS",
                severity="high",
                confidence=0.92,
                language="go",
                file="a.go",
                line=1,
                end_line=5,
                symbol="Handle",
                title="test",
                z3_obligations=[
                    Z3Obligation(kind="negative_content_length", vars=[], branch_a="r.ContentLength < maxMem", note="")
                ],
            )
        ],
    )
    enrich_seam_report(rep_hi)
    assert rep_hi.candidates[0].confidence == 0.92
