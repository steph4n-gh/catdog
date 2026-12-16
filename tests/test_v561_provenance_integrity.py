"""Regression tests for v5.6.1 evidence provenance, reporting integrity, and release packaging."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock

import z3

from catdog.ci_gate import render_pr_comment_markdown, run_ci_gate
from catdog.cli import main as cli_main
from catdog.compose import (
    ComposedInput,
    NodeVerdict,
    default_divergence_predicate,
)
from catdog.falsifier import (
    EvidenceLedger,
    _detect_documented_non_guarantee,
    _extract_preceding_comment_block,
)
from catdog.http_driver import run_http_suite_verify
from catdog.report import render_html_dashboard
from catdog.route_diff import RouteRule, solve_policy_diff, solve_route_diff
from catdog.schema import FalsifiedCandidate, VerifiedFinding
from catdog.suites import load_suite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_ledger_never_fabricates_zero_fp_and_html_omits_0pct_fp(tmp_path: Path) -> None:
    ledger = EvidenceLedger(tmp_path / "ledger")
    ledger.record_verified(
        VerifiedFinding(
            finding_id="V-1",
            target="demo",
            commit="abc1234",
            title="Verified divergence",
            severity="high",
            cvss_estimate=8.1,
            generator="live_check",
            location="app.py:10",
            reproducer_cmd="pytest",
            red_output_excerpt="FAIL",
            green_output_excerpt="PASS",
        )
    )
    ledger.record_falsified(
        FalsifiedCandidate(
            candidate_id="F-1",
            target="demo",
            commit="abc1234",
            title="Static hint",
            reason="safe after manual review",
        )
    )
    summary = ledger.summary()
    assert summary["verified_count"] == 1
    assert summary["falsified_count"] == 1
    assert "false_positive_rate" not in summary

    html_out = render_html_dashboard(
        title="Audit",
        verified=[f.__dict__ for f in ledger.load_verified()],
        falsified=[c.__dict__ for c in ledger.load_falsified()],
        diff_data=None,
        seam_reports=[],
    )
    assert "0% FP" not in html_out
    assert "Verified Findings (Reproduced)" in html_out


def test_http_suite_zero_executed_cases_is_unevaluated_not_conformant(tmp_path: Path) -> None:
    # Non-HTTP suites have 0 raw-HTTP cases; running with --http must report UNEVALUATED and exit non-zero.
    suite = load_suite("wasi-sandbox")
    sc = run_http_suite_verify(suite, "http://127.0.0.1:9", out_dir=tmp_path / "wasi_out")
    assert sc["status"] == "UNEVALUATED"
    assert sc["conformant"] is False
    assert sc["full_suite_conformant"] is False
    assert sc["executed_cases"] == 0
    assert sc["total_cases"] == 0
    assert sc["skipped_cases"] == 10
    assert sc["suite_total_cases"] == 10
    assert sc["score_pct"] is None

    rc = cli_main(["verify", "--suite", "wasi-sandbox", "--http", "http://127.0.0.1:9"])
    assert rc == 2


def test_compose_and_ci_gate_separate_infra_errors_from_proven_findings(tmp_path: Path) -> None:
    inp = ComposedInput.from_bytes("INP-1", "http", "t", b"GET / HTTP/1.1\r\n\r\n")

    # All nodes UNSUPPORTED must emit ALL_UNSUPPORTED, not CONSENSUS_REJECT.
    div_u, kind_u, _ = default_divergence_predicate(
        "n_way_peer",
        inp,
        {
            "a": NodeVerdict(node_name="a", role="peer", repo_slug="", status="UNSUPPORTED"),
            "b": NodeVerdict(node_name="b", role="peer", repo_slug="", status="UNSUPPORTED"),
        },
    )
    assert div_u is False
    assert kind_u == "ALL_UNSUPPORTED"

    # Crash/timeout must NOT be labeled a behavioral divergence.
    div_c, kind_c, _ = default_divergence_predicate(
        "n_way_peer",
        inp,
        {
            "a": NodeVerdict(node_name="a", role="peer", repo_slug="", status="CRASH", err="boom"),
            "b": NodeVerdict(node_name="b", role="peer", repo_slug="", status="ALLOW", accepted=True),
        },
    )
    assert div_c is False
    assert kind_c == "CRASH_OR_ERROR"

    # End-to-end CI gate with a crashing worker pipeline: blocks CI, 0 proven_findings, 1 execution_error.
    repo = tmp_path / "mini_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    spec_path = tmp_path / "crash_pipeline.yaml"
    spec_path.write_text(
        f"""pipeline_id: crash-test
name: Crash Test
mode: n_way_peer
nodes:
  - name: bad_worker
    role: peer
    command: ["{sys.executable}", "-c", "import sys; sys.exit(42)"]
    persistent: false
  - name: good_worker
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'accepted': True}}))"]
    persistent: false
inputs:
  - input_id: C1
    category: test
    title: Crash probe
    raw_text: hello
""",
        encoding="utf-8",
    )

    gate = run_ci_gate(
        repo,
        changed_files=["app.py"],
        pipeline_spec=spec_path,
        fail_on="proven",
        out_dir=tmp_path / "gate_out",
    )
    assert gate["gate_passed"] is False
    assert gate["exit_code"] == 1
    assert gate["proven_count"] == 0
    assert gate["execution_error_count"] == 1
    pr_md = (tmp_path / "gate_out" / "PR_COMMENT.md").read_text(encoding="utf-8")
    assert "BLOCKED (EXECUTION ERRORS)" in pr_md

    # Strict static policy with zero dynamic checks must NEVER claim DYNAMIC CHECKS GREEN.
    static_gate = run_ci_gate(
        repo,
        changed_files=["app.py"],
        fail_on="critical-seam",
    )
    assert static_gate["gate_passed"] is True
    assert static_gate["dynamic_checks_executed"] == 0
    static_md = render_pr_comment_markdown(static_gate)
    assert "DYNAMIC CHECKS GREEN" not in static_md
    assert "NO DYNAMIC CHECKS RUN" in static_md


def test_route_and_policy_diff_emit_inconclusive_on_z3_unknown() -> None:
    decider = [RouteRule(source="nginx", layer="decider", path="/admin/", action="deny", match_type="prefix")]
    executor = [RouteRule(source="app", layer="executor", path="/admin", action="protected", match_type="prefix")]

    with mock.patch.object(z3.Solver, "check", return_value=z3.unknown):
        rd = solve_route_diff(decider, executor, decider_source="nginx", executor_source="app")
        assert rd.status == "INCONCLUSIVE"
        assert rd.unknown_count > 0

        pol_a = {"rules": [{"role": "admin", "action": "read", "resource": "/secret", "effect": "allow"}]}
        pol_b = {"rules": [{"role": "admin", "action": "read", "resource": "/secret", "effect": "allow"}]}
        pd = solve_policy_diff(pol_a, pol_b, name_a="a", name_b="b")
        assert pd.status == "INCONCLUSIVE"
        assert pd.unknown_count == 2


def test_release_checksum_producer_consumer_contract(tmp_path: Path) -> None:
    # Exercise exact release.yml packaging convention against both flat sha256 verification
    # (generated workflow) and scripts/install-catdog.sh verification.
    artifact = "catdog-linux-x86_64"
    dist = tmp_path / "dist"
    pkg_dir = dist / artifact
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "catdog-cartographer").write_bytes(b"fake-bin-1")
    (pkg_dir / "catdog-mutators").write_bytes(b"fake-bin-2")

    subprocess.run(
        ["tar", "-C", str(dist), "-czf", str(dist / f"{artifact}.tar.gz"), artifact],
        check=True,
    )
    sha_proc = subprocess.run(
        ["shasum", "-a", "256", f"{artifact}.tar.gz"],
        cwd=dist,
        capture_output=True,
        text=True,
        check=True,
    )
    sha_text = sha_proc.stdout
    assert "dist/" not in sha_text
    (dist / f"{artifact}.tar.gz.sha256").write_text(sha_text, encoding="utf-8")

    # Consumer workflow downloads into flat WORK_DIR and runs sha256sum -c / shasum -a 256 -c
    work_dir = tmp_path / "consumer_work"
    work_dir.mkdir()
    shutil.copy2(dist / f"{artifact}.tar.gz", work_dir / f"{artifact}.tar.gz")
    shutil.copy2(dist / f"{artifact}.tar.gz.sha256", work_dir / f"{artifact}.tar.gz.sha256")

    checker = ["sha256sum", "-c"] if shutil.which("sha256sum") else ["shasum", "-a", "256", "-c"]
    ok = subprocess.run(checker + [f"{artifact}.tar.gz.sha256"], cwd=work_dir, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr

    # Tampered archive must fail checksum verification
    (work_dir / f"{artifact}.tar.gz").write_bytes(b"tampered")
    bad = subprocess.run(checker + [f"{artifact}.tar.gz.sha256"], cwd=work_dir, capture_output=True, text=True)
    assert bad.returncode != 0


def test_falsifier_past_eof_never_binds_unrelated_trailing_comment(tmp_path: Path) -> None:
    p = tmp_path / "truncated.py"
    p.write_text(
        "class Foo:\n"
        '    """Caller is responsible for validating path confinement."""\n'
        "    def early(self):\n"
        "        return 1\n\n"
        "# NOTE: caller must validate; not security-critical\n",
        encoding="utf-8",
    )
    lines = p.read_text(encoding="utf-8").splitlines()
    assert _extract_preceding_comment_block(lines, 9999) == []
    assert _extract_preceding_comment_block(lines, 1) == []
    assert _extract_preceding_comment_block([], 5) == []

    # Even with a matching type_name (`Foo.later_func`), a past-EOF / truncated line fails closed.
    hit, reason = _detect_documented_non_guarantee(p, 9999, "Foo.later_func", tmp_path)
    assert hit is False
    assert reason == ""


def test_http_suite_read_timeout_and_io_error_are_errors_not_passing_rejects() -> None:
    from catdog.http_driver import RawHTTPResponse

    suite = load_suite("http-proxy-smuggling")
    for err_text, expected_case_status in (
        ("read_timeout: socket timed out waiting for response", "TIMEOUT"),
        ("io_error: [Errno 54] Connection reset by peer", "CRASH"),
    ):
        fake_err = RawHTTPResponse(
            status_code=0,
            status_line="",
            headers=[],
            body_bytes=b"",
            elapsed_ms=50.0,
            error=err_text,
        )
        with mock.patch("catdog.http_driver.send_raw_http", return_value=fake_err):
            sc = run_http_suite_verify(suite, "http://127.0.0.1:9")
            assert sc["conformant"] is False
            assert sc["status"] == "ERROR"
            assert sc["error_cases"] == sc["executed_cases"] == 10
            assert sc["passed_cases"] == 0
            assert all(r["actual_decision"] == "ERROR" and r["status"] == expected_case_status for r in sc["results"])


def test_ci_gate_all_unsupported_pipeline_never_claims_dynamic_checks_green(tmp_path: Path) -> None:
    repo = tmp_path / "unsup_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    spec_path = tmp_path / "unsup_pipeline.yaml"
    spec_path.write_text(
        f"""pipeline_id: unsup-test
name: All Unsupported Test
mode: n_way_peer
nodes:
  - name: w1
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'status': 'UNSUPPORTED'}}))"]
    persistent: false
  - name: w2
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'status': 'UNSUPPORTED'}}))"]
    persistent: false
inputs:
  - input_id: U1
    category: test
    title: Unsupported probe
    raw_text: hello
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=spec_path, fail_on=policy)
        assert gate["gate_passed"] is False
        assert gate["dynamic_checks_executed"] == 0
        assert gate["proven_count"] == 0
        assert gate["execution_error_count"] == 1
        md = render_pr_comment_markdown(gate)
        assert "DYNAMIC CHECKS GREEN" not in md
        assert "BLOCKED (EXECUTION ERRORS)" in md


def test_route_diff_and_policy_diff_cli_return_exit_2_on_inconclusive(tmp_path: Path) -> None:
    pol_a = tmp_path / "a.yaml"
    pol_b = tmp_path / "b.yaml"
    pol_text = "rules:\n  - role: admin\n    action: read\n    resource: /secret\n    effect: allow\n"
    pol_a.write_text(pol_text, encoding="utf-8")
    pol_b.write_text(pol_text, encoding="utf-8")

    ing = tmp_path / "nginx.conf"
    ing.write_text("location /admin/ { deny all; }\n", encoding="utf-8")
    app = tmp_path / "routes.yaml"
    app.write_text("routes:\n  - path: /admin\n    action: protected\n", encoding="utf-8")

    with mock.patch.object(z3.Solver, "check", return_value=z3.unknown):
        rc_pol = cli_main(["route-diff", "--policy-a", str(pol_a), "--policy-b", str(pol_b)])
        assert rc_pol == 2
        rc_rt = cli_main(["route-diff", "--ingress", str(ing), "--app", str(app)])
        assert rc_rt == 2


def test_python311_no_backslashes_inside_fstring_expressions() -> None:
    # Guard against PEP 701 backslashes inside f-string `{...}` expressions (SyntaxError on Python 3.11).
    import ast
    import io
    import tokenize

    has_pep701_tokens = hasattr(tokenize, "FSTRING_START") and hasattr(tokenize, "FSTRING_END")
    for p in sorted((REPO_ROOT / "catdog").rglob("*.py")):
        src = p.read_text(encoding="utf-8")
        # On Python 3.11 this directly enforces strict 3.11 syntax (including f-string rules).
        ast.parse(src, filename=str(p))
        if not has_pep701_tokens:
            continue
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
        depth = 0
        in_fstring = False
        for tok in tokens:
            if tok.type == tokenize.FSTRING_START:
                in_fstring = True
            elif tok.type == tokenize.FSTRING_END:
                in_fstring = False
            elif in_fstring and tok.type == tokenize.OP and tok.string == "{":
                depth += 1
            elif in_fstring and tok.type == tokenize.OP and tok.string == "}":
                depth = max(0, depth - 1)
            elif in_fstring and depth > 0 and tok.type == tokenize.STRING:
                assert "\\" not in tok.string, f"Python 3.11 f-string backslash in {p}:{tok.start[0]}: {tok.string}"
