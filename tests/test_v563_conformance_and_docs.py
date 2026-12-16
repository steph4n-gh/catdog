"""Regression tests for CatDog v5.6.3 conformance coverage integrity, CLI reference parity, SARIF showcase, and docs a11y."""

from __future__ import annotations

import argparse
import html as html_mod
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from catdog.ci_gate import render_pr_comment_markdown, run_ci_gate
from catdog.cli import build_parser, main as cli_main
from catdog.compose import PipelineNode
from catdog.suites import (
    list_suites,
    load_suite,
    render_conformance_html,
    render_conformance_markdown,
    verify_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast_ratio(c1: str, c2: str) -> float:
    l1, l2 = sorted((_relative_luminance(c1), _relative_luminance(c2)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def test_suite_unsupported_and_error_verdicts_never_earn_conformance_or_fake_proven(tmp_path: Path) -> None:
    suite = load_suite("http-proxy-smuggling")
    repo = tmp_path / "clean_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # Matrix 1: All 12 UNSUPPORTED -> UNEVALUATED, 0 passed, 0 proven, blocked in CI
    node_all_unsup = PipelineNode(
        name="all-unsupported",
        role="decider",
        callable_fn=lambda inp: {"status": "UNSUPPORTED", "err": "not implemented"},
    )
    sc1 = verify_suite(suite, target_node=node_all_unsup)
    assert sc1.status == "UNEVALUATED"
    assert sc1.conformant is False
    assert sc1.full_suite_conformant is False
    assert sc1.passed_cases == 0
    assert sc1.executed_cases == 0
    assert sc1.total_cases == 0
    assert sc1.skipped_cases == 12
    assert sc1.error_cases == 0
    assert sc1.score_pct is None
    assert all(r.actual_decision == "UNSUPPORTED" and not r.passed for r in sc1.results)
    md1 = render_conformance_markdown(sc1)
    assert "| UNSUPPORTED |" in md1
    assert "| PASS |" not in md1
    assert "UNSUPPORTED" in render_conformance_html(sc1)

    for policy in ("proven", "critical-seam", "any"):
        gate1 = run_ci_gate(
            repo,
            changed_files=["app.py"],
            suite="http-proxy-smuggling",
            suite_target_node=node_all_unsup,
            fail_on=policy,
        )
        assert gate1["gate_passed"] is False
        assert gate1["gate_mode"] == "enforced"
        assert gate1["dynamic_checks_executed"] == 0
        assert gate1["proven_count"] == 0
        assert gate1["execution_error_count"] == 1
        pr1 = render_pr_comment_markdown(gate1)
        assert "DYNAMIC CHECKS GREEN" not in pr1
        assert "BLOCKED (EXECUTION ERRORS)" in pr1
        assert "advisory_only" not in pr1
        assert "No dynamic `--pipeline`" not in pr1

    # Matrix 2: 1 valid ACCEPT + 11 UNSUPPORTED -> PARTIAL_CONFORMANT, conformant=False, blocked in CI
    node_one_accept_11_unsup = PipelineNode(
        name="one-accept-11-unsup",
        role="decider",
        callable_fn=lambda inp: (
            {"ok": True, "accepted": True}
            if inp.input_id == "HTTP-01-BASELINE-VALID"
            else {"unsupported": True, "err": "skip"}
        ),
    )
    sc2 = verify_suite(suite, target_node=node_one_accept_11_unsup)
    assert sc2.status == "PARTIAL_CONFORMANT"
    assert sc2.conformant is False
    assert sc2.full_suite_conformant is False
    assert sc2.passed_cases == 1
    assert sc2.executed_cases == 1
    assert sc2.total_cases == 1
    assert sc2.skipped_cases == 11
    assert sc2.failed_cases == 0
    assert sc2.error_cases == 0

    for policy in ("proven", "critical-seam", "any"):
        gate2 = run_ci_gate(
            repo,
            changed_files=["app.py"],
            suite="http-proxy-smuggling",
            suite_target_node=node_one_accept_11_unsup,
            fail_on=policy,
        )
        assert gate2["gate_passed"] is False
        assert gate2["dynamic_checks_executed"] == 1
        assert gate2["proven_count"] == 0
        assert gate2["execution_error_count"] == 1
        assert gate2["execution_errors"][0]["status"] == "UNSUPPORTED"
        pr2 = render_pr_comment_markdown(gate2)
        assert "DYNAMIC CHECKS GREEN" not in pr2
        assert "BLOCKED (EXECUTION ERRORS)" in pr2

    # Matrix 3: 1 valid ACCEPT + 11 ERROR (both explicit status=ERROR and uncaught exception)
    def _one_accept_11_errors(inp):
        if inp.input_id == "HTTP-01-BASELINE-VALID":
            return {"ok": True, "accepted": True}
        if inp.input_id == "HTTP-02-CL-TE-CONFLICT":
            raise RuntimeError("worker crash boom")
        return {"status": "ERROR", "accepted": False, "err": "backend transport error"}

    node_one_accept_11_err = PipelineNode(
        name="one-accept-11-err",
        role="decider",
        callable_fn=_one_accept_11_errors,
    )
    sc3 = verify_suite(suite, target_node=node_one_accept_11_err)
    assert sc3.status == "ERROR"
    assert sc3.conformant is False
    assert sc3.full_suite_conformant is False
    assert sc3.passed_cases == 1
    assert sc3.executed_cases == 12
    assert sc3.error_cases == 11
    assert sc3.failed_cases == 11
    assert sc3.skipped_cases == 0

    gate3 = run_ci_gate(
        repo,
        changed_files=["app.py"],
        suite="http-proxy-smuggling",
        suite_target_node=node_one_accept_11_err,
        fail_on="proven",
    )
    assert gate3["gate_passed"] is False
    assert gate3["dynamic_checks_executed"] == 1
    assert gate3["proven_count"] == 0
    assert gate3["execution_error_count"] == 11
    pr3 = render_pr_comment_markdown(gate3)
    assert "DYNAMIC CHECKS GREEN" not in pr3
    assert "BLOCKED (EXECUTION ERRORS)" in pr3

    # Matrix 4: 1 genuine behavioral failure + 11 UNSUPPORTED -> only the 1 real failure is proven
    node_one_fail_11_unsup = PipelineNode(
        name="one-fail-11-unsup",
        role="decider",
        callable_fn=lambda inp: (
            {"ok": True, "accepted": True}
            if inp.input_id == "HTTP-10-PCT-DOTDOT-PATH"
            else {"status": "UNSUPPORTED"}
        ),
    )
    gate4 = run_ci_gate(
        repo,
        changed_files=["app.py"],
        suite="http-proxy-smuggling",
        suite_target_node=node_one_fail_11_unsup,
        fail_on="proven",
    )
    assert gate4["gate_passed"] is False
    assert gate4["proven_count"] == 1
    assert gate4["proven_findings"][0]["id"] == "HTTP-10-PCT-DOTDOT-PATH"
    assert gate4["execution_error_count"] == 1
    assert gate4["execution_errors"][0]["status"] == "UNSUPPORTED"


def test_cli_verify_worker_zero_execution_and_partial_unsupported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. Empty 0-case custom suite via worker branch -> UNEVALUATED, N/A (never None%), exit 2
    empty_suite = tmp_path / "empty_suite.json"
    empty_suite.write_text(
        json.dumps(
            {
                "suite_id": "empty-custom",
                "version": "1.0",
                "title": "Empty Test Suite",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Zero cases.",
                "cases": [],
            }
        ),
        encoding="utf-8",
    )
    worker_py = tmp_path / "worker.py"
    worker_py.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('op') == 'info':\n"
        "        print(json.dumps({'ok': True}), flush=True)\n"
        "    else:\n"
        "        print(json.dumps({'status': 'UNSUPPORTED'}), flush=True)\n",
        encoding="utf-8",
    )

    rc_empty = cli_main(["verify", "--suite-path", str(empty_suite), "--target-cmd", f"{sys.executable} {worker_py}"])
    out_empty = capsys.readouterr().out
    assert rc_empty == 2
    assert "UNEVALUATED" in out_empty
    assert "(N/A)" in out_empty
    assert "None%" not in out_empty
    assert "NON-CONFORMANT" not in out_empty

    # 2. All-UNSUPPORTED worker against real 12-case suite -> UNEVALUATED, exit 2
    rc_unsup = cli_main(
        ["verify", "--suite", "http-proxy-smuggling@1.0", "--target-cmd", f"{sys.executable} {worker_py}"]
    )
    out_unsup = capsys.readouterr().out
    assert rc_unsup == 2
    assert "UNEVALUATED 0/0 (N/A)" in out_unsup
    assert "None%" not in out_unsup
    assert "[UNSUPPORTED]" in out_unsup

    # 3. Partial-UNSUPPORTED worker (1 valid ACCEPT + 11 UNSUPPORTED) -> PARTIAL_CONFORMANT, exit 1
    partial_py = tmp_path / "partial_worker.py"
    partial_py.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('op') == 'info':\n"
        "        print(json.dumps({'ok': True}), flush=True)\n"
        "    elif req.get('input_id') == 'HTTP-01-BASELINE-VALID':\n"
        "        print(json.dumps({'ok': True, 'accepted': True}), flush=True)\n"
        "    else:\n"
        "        print(json.dumps({'status': 'UNSUPPORTED'}), flush=True)\n",
        encoding="utf-8",
    )
    rc_part = cli_main(
        ["verify", "--suite", "http-proxy-smuggling@1.0", "--target-cmd", f"{sys.executable} {partial_py}"]
    )
    out_part = capsys.readouterr().out
    assert rc_part == 1
    assert "PARTIAL_CONFORMANT 1/1 (100.0%) (skipped=11, errors=0)" in out_part


def test_docs_cli_reference_matches_build_parser_exact_flags() -> None:
    parser = build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    valid_flags: dict[str, set[str]] = {}
    for cmd_name, sp in sub_action.choices.items():
        opts: set[str] = set()
        for act in sp._actions:
            opts.update(act.option_strings)
        valid_flags[cmd_name] = opts

    docs_html = (REPO_ROOT / "docs" / "docs.html").read_text(encoding="utf-8")
    # Extract every row from the CLI Command Reference tables
    row_re = re.compile(
        r'<tr><td class="mono-col">catdog ([a-z0-9-]+)</td><td>(.*?)</td><td>',
        re.DOTALL,
    )
    documented_cmds: set[str] = set()
    invalid_pairs: list[tuple[str, str]] = []
    for m in row_re.finditer(docs_html):
        cmd_name, flags_cell = m.group(1), m.group(2)
        documented_cmds.add(cmd_name)
        assert cmd_name in valid_flags, f"Documented CLI command `{cmd_name}` does not exist in build_parser()"
        for code_match in re.finditer(r"<code>(.*?)</code>", flags_cell):
            token = code_match.group(1).strip().split()[0]
            if token.startswith("-"):
                if token not in valid_flags[cmd_name]:
                    invalid_pairs.append((cmd_name, token))

    assert documented_cmds == set(valid_flags.keys()), (
        f"CLI reference command mismatch: missing={set(valid_flags.keys()) - documented_cmds}, "
        f"extra={documented_cmds - set(valid_flags.keys())}"
    )
    assert invalid_pairs == [], f"Invalid or abbreviated flags in docs/docs.html CLI reference: {invalid_pairs}"


def test_homepage_sarif_showcase_is_valid_sarif_and_uses_real_case_ids() -> None:
    index_html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    m = re.search(r'<pre class="code-well" id="sarifSample"[^>]*>(.*?)</pre>', index_html, re.DOTALL)
    assert m is not None, "Missing #sarifSample block in docs/index.html"
    raw_json = html_mod.unescape(re.sub(r"<[^>]+>", "", m.group(1)))
    sarif = json.loads(raw_json)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CatDog"
    result = run["results"][0]
    assert result["ruleId"].startswith("CATDOG-PROVEN-")
    assert result["level"] == "error"
    assert isinstance(result["message"]["text"], str) and result["message"]["text"].startswith("[PROVEN]")
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert result["properties"]["catdog_tier"] == "proven"

    # Every HTTP-* / URL-* case ID mentioned in docs/index.html must exist in the public suite registry
    known_case_ids: set[str] = set()
    known_suite_ids: set[str] = set()
    for meta in list_suites():
        known_suite_ids.add(meta["suite_id"].upper())
        s = load_suite(meta["suite_id"])
        known_case_ids.update(c.case_id for c in s.cases)
    referenced = set(re.findall(r"\b(?:HTTP|URL)-[A-Z0-9-]+\b", index_html)) - known_suite_ids
    assert "HTTP-10-PCT-DOTDOT-PATH" in referenced
    unknown = referenced - known_case_ids
    assert unknown == set(), f"docs/index.html references non-existent suite case IDs: {unknown}"


def test_docs_css_muted_contrast_meets_wcag_aa_and_js_syntax_is_clean() -> None:
    for rel in ("docs/tokens.css", "docs/index.html", "docs/docs.html"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        dark_block = re.search(r'\[data-theme="dark"\][^{]*\{(.*?)\}', text, re.DOTALL)
        light_block = re.search(r'\[data-theme="light"\][^{]*\{(.*?)\}', text, re.DOTALL)
        assert dark_block and light_block, f"Missing theme blocks in {rel}"

        def _get_var(block: str, var_name: str) -> str:
            vm = re.search(rf"--{re.escape(var_name)}\s*:\s*(#[0-9A-Fa-f]{{6}})", block)
            assert vm, f"Missing --{var_name} in {rel}"
            return vm.group(1)

        d_muted = _get_var(dark_block.group(1), "text-muted")
        for bg_var in ("bg-canvas", "bg-surface", "bg-elevated"):
            bg = _get_var(dark_block.group(1), bg_var)
            assert _contrast_ratio(d_muted, bg) >= 4.5, f"Dark {rel}: {d_muted} on {bg_var} ({bg}) below 4.5:1"

        l_muted = _get_var(light_block.group(1), "text-muted")
        for bg_var in ("bg-canvas", "bg-surface", "bg-subtle"):
            bg = _get_var(light_block.group(1), bg_var)
            assert _contrast_ratio(l_muted, bg) >= 4.5, f"Light {rel}: {l_muted} on {bg_var} ({bg}) below 4.5:1"

    # Terminal dimmed text (.t-dim) must also meet WCAG AA on both dark and light --bg-terminal
    idx_text = (REPO_ROOT / "docs/index.html").read_text(encoding="utf-8")
    tdim_m = re.search(r"\.t-dim\s*\{\s*color:\s*(#[0-9A-Fa-f]{6})", idx_text)
    assert tdim_m is not None
    tdim = tdim_m.group(1)
    for term_bg in ("#06080B", "#0B111C"):
        assert _contrast_ratio(tdim, term_bg) >= 4.5, f".t-dim {tdim} on {term_bg} below 4.5:1"

    # Verify inline JS parses cleanly under Node.js and docs.html includes hash persistence + a11y hooks
    for rel in ("docs/index.html", "docs/docs.html"):
        html_text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        scripts = re.findall(r"<script>(.*?)</script>", html_text, re.DOTALL)
        assert scripts, f"No inline <script> found in {rel}"
        for idx, js in enumerate(scripts):
            proc = subprocess.run(
                ["node", "--input-type=commonjs", "-e", "new Function(process.argv[1])", js],
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 0, f"JS syntax error in {rel} script #{idx}: {proc.stderr}"

    docs_html = (REPO_ROOT / "docs/docs.html").read_text(encoding="utf-8")
    assert "hashchange" in docs_html
    assert "window.location.hash" in docs_html
    assert 'aria-label="Filter CatDog documentation"' in docs_html
    assert "lastFocusedBeforeSearch" in docs_html
    assert "getModalFocusables" in docs_html
    assert "Copy failed" in docs_html
    assert "&lt;subcommand&gt;" in docs_html


def test_ci_gate_blocks_single_node_unsupported_pipeline_and_empty_pipeline_with_clean_suite(tmp_path: Path) -> None:
    repo = tmp_path / "pipe_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Composed pipelines with 1 valid node + 1 UNSUPPORTED node must never report DYNAMIC CHECKS GREEN
    for mode, role_a, role_b in (
        ("n_way_peer", "peer", "peer"),
        ("decider_vs_executor", "decider", "executor"),
        ("metamorphic_self", "reference", "variant"),
    ):
        spec_path = tmp_path / f"partial_unsup_{mode}.yaml"
        spec_path.write_text(
            f"""pipeline_id: partial-unsup-{mode}
name: Partial Unsupported {mode}
mode: {mode}
nodes:
  - name: node_ok
    role: {role_a}
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
  - name: node_unsup
    role: {role_b}
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'status': 'UNSUPPORTED'}}))"]
    persistent: false
inputs:
  - input_id: P1
    category: test
    title: Partial unsupported probe
    raw_text: hello
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            gate = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=spec_path, fail_on=policy)
            assert gate["gate_passed"] is False
            assert gate["gate_mode"] == "enforced"
            assert gate["proven_count"] == 0
            assert gate["execution_error_count"] == 1
            assert gate["dynamic_checks_executed"] == 0
            md = render_pr_comment_markdown(gate)
            assert "DYNAMIC CHECKS GREEN" not in md
            assert "BLOCKED (EXECUTION ERRORS)" in md
            assert "advisory_only" not in md

    # 2. Empty pipeline (0 inputs) alongside a clean passing suite must still block CI
    empty_pipe = tmp_path / "empty_pipeline.yaml"
    empty_pipe.write_text(
        f"""pipeline_id: empty-pipe
name: Empty Pipeline
mode: n_way_peer
nodes:
  - name: p1
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
  - name: p2
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
inputs: []
""",
        encoding="utf-8",
    )
    from catdog.suites import _ref_http_proxy

    clean_node = PipelineNode(name="clean-http", role="decider", callable_fn=_ref_http_proxy)
    for policy in ("proven", "critical-seam", "any"):
        gate_empty = run_ci_gate(
            repo,
            changed_files=["app.py"],
            suite="http-proxy-smuggling",
            suite_target_node=clean_node,
            pipeline_spec=empty_pipe,
            fail_on=policy,
        )
        assert gate_empty["gate_passed"] is False
        assert gate_empty["gate_mode"] == "enforced"
        assert gate_empty["proven_count"] == 0
        assert gate_empty["execution_error_count"] == 1
        assert gate_empty["execution_errors"][0]["status"] == "UNEVALUATED"
        md_empty = render_pr_comment_markdown(gate_empty)
        assert "DYNAMIC CHECKS GREEN" not in md_empty
        assert "BLOCKED (EXECUTION ERRORS)" in md_empty


def test_parse_asymmetry_with_unsupported_ok_false_duplicate_nodes_and_nonzero_exit(tmp_path: Path) -> None:
    from catdog.compose import ComposedInput, ComposedOracleRunner, PipelineSpec

    repo = tmp_path / "edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Decider ALLOW + Executor1 PARSE_ERROR + Executor2 UNSUPPORTED must never pass green
    asym_spec = tmp_path / "asym_unsup.yaml"
    asym_spec.write_text(
        f"""pipeline_id: asym-unsup
name: Parse Asymmetry + Unsupported
mode: decider_vs_executor
nodes:
  - name: decider
    role: decider
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
  - name: exec_parse_err
    role: executor
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'parse_error': True, 'err': 'bad syntax'}}))"]
    persistent: false
  - name: exec_unsup
    role: executor
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'status': 'UNSUPPORTED'}}))"]
    persistent: false
inputs:
  - input_id: A1
    category: test
    title: Asymmetry with unsupported node
    raw_text: hello
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=asym_spec, fail_on=policy)
        assert gate["gate_passed"] is False
        assert gate["dynamic_checks_executed"] == 0
        assert gate["proven_count"] == 0
        assert gate["execution_error_count"] == 1
        md = render_pr_comment_markdown(gate)
        assert "DYNAMIC CHECKS GREEN" not in md
        assert "BLOCKED (EXECUTION ERRORS)" in md

    # 2. Worker returning {"ok": false, "err": "unknown mode"} is an ERROR, never a passing REJECT or proven finding
    suite = load_suite("http-proxy-smuggling")
    ok_false_node = PipelineNode(
        name="ok-false-worker",
        role="decider",
        callable_fn=lambda inp: {"ok": False, "err": "unknown mode"},
    )
    sc = verify_suite(suite, target_node=ok_false_node)
    assert sc.status == "ERROR"
    assert sc.conformant is False
    assert sc.passed_cases == 0
    assert sc.error_cases == 12
    assert all(r.actual_decision == "ERROR" and r.status == "ERROR" and not r.passed for r in sc.results)

    gate_ok_false = run_ci_gate(
        repo,
        changed_files=["app.py"],
        suite="http-proxy-smuggling",
        suite_target_node=ok_false_node,
        fail_on="proven",
    )
    assert gate_ok_false["gate_passed"] is False
    assert gate_ok_false["dynamic_checks_executed"] == 0
    assert gate_ok_false["proven_count"] == 0
    assert gate_ok_false["execution_error_count"] == 12
    assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_ok_false)

    # 3. Duplicate pipeline node names must raise ValueError rather than silently overwriting verdicts
    with pytest.raises(ValueError, match="Duplicate pipeline node name"):
        PipelineSpec(
            pipeline_id="dup-nodes",
            name="Dup Nodes",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="same", role="peer", callable_fn=lambda i: {"status": "UNSUPPORTED"}),
                PipelineNode(name="same", role="peer", callable_fn=lambda i: {"ok": True, "accepted": True}),
            ],
            inputs=[ComposedInput.from_bytes("I1", "test", "t", b"x")],
        )

    # Also verify runtime guard in ComposedOracleRunner.run() if nodes are mutated post-init
    valid_spec = PipelineSpec(
        pipeline_id="dup-nodes-mut",
        name="Dup Nodes Mut",
        mode="n_way_peer",
        nodes=[PipelineNode(name="a", role="peer", callable_fn=lambda i: {"ok": True, "accepted": True})],
        inputs=[ComposedInput.from_bytes("I1", "test", "t", b"x")],
    )
    valid_spec.nodes.append(PipelineNode(name="a", role="peer", callable_fn=lambda i: {"ok": True, "accepted": True}))
    with pytest.raises(ValueError, match="Duplicate pipeline node name"):
        ComposedOracleRunner(valid_spec).run()

    # 4. One-shot worker emitting valid JSON before exiting 1 must produce CRASH, not evaluation credit
    exit1_spec = tmp_path / "exit1_json.yaml"
    exit1_spec.write_text(
        f"""pipeline_id: exit1-json
name: Valid JSON + Non-Zero Exit
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
  - name: peer_exit1
    role: peer
    command: ["{sys.executable}", "-c", "import json, sys; print(json.dumps({{'ok': True, 'accepted': True}})); sys.exit(1)"]
    persistent: false
inputs:
  - input_id: E1
    category: test
    title: Valid JSON then exit 1
    raw_text: hello
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_e1 = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=exit1_spec, fail_on=policy)
        assert gate_e1["gate_passed"] is False
        assert gate_e1["dynamic_checks_executed"] == 0
        assert gate_e1["proven_count"] == 0
        assert gate_e1["execution_error_count"] == 1
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_e1)


def test_missing_roles_malformed_verdicts_persistent_exit1_html_badges_and_custom_predicate(tmp_path: Path) -> None:
    from unittest import mock
    from catdog.compose import (
        ComposedInput,
        ComposedOracleRunner,
        NodeVerdict,
        PipelineSpec,
        default_divergence_predicate,
        load_pipeline_spec,
        render_composed_html,
        write_composed_artifacts,
    )
    from catdog.falsifier import EvidenceLedger

    repo = tmp_path / "strict_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Omitted roles in decider_vs_executor YAML must fail validation (never silently CONSENSUS_REJECT)
    bad_roles_yaml = tmp_path / "missing_roles.yaml"
    bad_roles_yaml.write_text(
        f"""pipeline_id: missing-roles
name: Missing Roles
nodes:
  - name: a
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': True}}))"]
    persistent: false
  - name: b
    command: ["{sys.executable}", "-c", "import json; print(json.dumps({{'ok': True, 'accepted': False}}))"]
    persistent: false
inputs:
  - input_id: R1
    category: test
    title: Opposing workers with omitted roles
    payload_text: hello
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="decider_vs_executor"):
        run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=bad_roles_yaml, fail_on="proven")

    # Direct predicate call with missing roles must return CRASH_OR_ERROR, never CONSENSUS_REJECT
    div_r, kind_r, _ = default_divergence_predicate(
        "decider_vs_executor",
        ComposedInput.from_bytes("R1", "test", "t", b"x"),
        {
            "a": NodeVerdict(node_name="a", role="peer", repo_slug="", status="ALLOW", accepted=True),
            "b": NodeVerdict(node_name="b", role="peer", repo_slug="", status="DENY", accepted=False),
        },
    )
    assert div_r is False and kind_r == "CRASH_OR_ERROR"

    # 2. Malformed worker responses ({}, {"err": "unknown mode"}, {"status": "DANGEROUS"}) never earn passing credit
    suite = load_suite("http-proxy-smuggling")
    for payload in ({}, {"err": "unknown mode"}, {"accepted": "false"}, {"status": "BOGUS"}):
        bad_node = PipelineNode(name="bad-resp", role="decider", callable_fn=lambda inp, p=payload: p)
        sc = verify_suite(suite, target_node=bad_node)
        assert sc.status == "ERROR"
        assert sc.conformant is False
        assert sc.passed_cases == 0
        assert sc.error_cases == 12
        gate_bad = run_ci_gate(repo, changed_files=["app.py"], suite="http-proxy-smuggling", suite_target_node=bad_node)
        assert gate_bad["gate_passed"] is False
        assert gate_bad["dynamic_checks_executed"] == 0
        assert gate_bad["proven_count"] == 0
        assert gate_bad["execution_error_count"] == 12

    danger_only_node = PipelineNode(
        name="status-dangerous-only",
        role="decider",
        callable_fn=lambda inp: {"status": "DANGEROUS"},
    )
    sc_dg = verify_suite(suite, target_node=danger_only_node)
    assert sc_dg.conformant is False
    assert sc_dg.passed_cases == 0
    assert all(r.actual_decision == "DANGEROUS" and r.dangerous and not r.passed for r in sc_dg.results)

    # 3. Persistent worker emitting valid JSON then exiting 1 across 2 inputs must catch BOTH as CRASH
    exit1_worker = tmp_path / "persistent_exit1.py"
    exit1_worker.write_text(
        "import json, sys\n"
        "line = sys.stdin.readline()\n"
        "print(json.dumps({'ok': True, 'accepted': True}), flush=True)\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    healthy_worker = tmp_path / "persistent_ok.py"
    healthy_worker.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    print(json.dumps({'ok': True, 'accepted': True}), flush=True)\n",
        encoding="utf-8",
    )
    pers_spec = tmp_path / "persistent_exit1.yaml"
    pers_spec.write_text(
        f"""pipeline_id: pers-exit1
name: Persistent Exit 1 After JSON
mode: n_way_peer
nodes:
  - name: ok_peer
    role: peer
    command: ["{sys.executable}", "{healthy_worker}"]
    persistent: true
  - name: crashing_peer
    role: peer
    command: ["{sys.executable}", "{exit1_worker}"]
    persistent: true
inputs:
  - input_id: P1
    category: test
    title: Input 1
    payload_text: a
  - input_id: P2
    category: test
    title: Input 2
    payload_text: b
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_p = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pers_spec, fail_on=policy)
        assert gate_p["gate_passed"] is False
        assert gate_p["dynamic_checks_executed"] == 0
        assert gate_p["proven_count"] == 0
        assert gate_p["execution_error_count"] == 2
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_p)

    # Same persistent exit-1 check on verify_suite
    sc_pers = verify_suite(
        suite,
        target_node=PipelineNode(
            name="pers-exit1-suite",
            role="decider",
            command=[sys.executable, str(exit1_worker)],
            persistent=True,
        ),
    )
    assert sc_pers.conformant is False
    assert sc_pers.status == "ERROR"
    assert sc_pers.error_cases == 12
    assert sc_pers.passed_cases == 0

    # 4. HTML dashboard must render CRASH_OR_ERROR as crit and UNSUPPORTED as warn (never green ok)
    spec_badges = PipelineSpec(
        pipeline_id="badge-check",
        name="Badge Check",
        mode="n_way_peer",
        nodes=[
            PipelineNode(name="p1", role="peer", callable_fn=lambda i: {"status": "ERROR"} if i.input_id == "B1" else {"status": "UNSUPPORTED"}),
            PipelineNode(name="p2", role="peer", callable_fn=lambda i: {"ok": True, "accepted": True} if i.input_id != "B3" else {"status": "UNSUPPORTED"}),
        ],
        inputs=[
            ComposedInput.from_bytes("B1", "t", "crash row", b"1"),
            ComposedInput.from_bytes("B2", "t", "partial unsup row", b"2"),
            ComposedInput.from_bytes("B3", "t", "all unsup row", b"3"),
        ],
    )
    rep_badges = ComposedOracleRunner(spec_badges).run()
    html_out = render_composed_html(rep_badges)
    assert "<span class='badge crit'>CRASH_OR_ERROR</span>" in html_out
    assert "<span class='badge warn'>PARTIAL_UNSUPPORTED</span>" in html_out
    assert "<span class='badge warn'>ALL_UNSUPPORTED</span>" in html_out
    assert "<span class='badge ok'>CRASH_OR_ERROR</span>" not in html_out
    assert "<span class='badge ok'>PARTIAL_UNSUPPORTED</span>" not in html_out
    assert "<span class='badge ok'>ALL_UNSUPPORTED</span>" not in html_out

    # 5. Custom predicate mislabeling an errored row as CONSENSUS_SAFE must neither falsify in ledger nor pass CI
    spec_custom = PipelineSpec(
        pipeline_id="custom-mask",
        name="Custom Predicate Masking Error",
        mode="n_way_peer",
        nodes=[
            PipelineNode(name="p1", role="peer", callable_fn=lambda i: {"status": "CRASH", "err": "boom"}),
            PipelineNode(name="p2", role="peer", callable_fn=lambda i: {"ok": True, "accepted": True}),
        ],
        inputs=[ComposedInput.from_bytes("C1", "t", "errored input", b"1")],
        divergence_predicate=lambda inp, verdicts: (False, "CONSENSUS_SAFE", "custom predicate ignored error"),
    )
    rep_custom = ComposedOracleRunner(spec_custom).run()
    assert rep_custom.error_count == 1
    ledger_dir = tmp_path / "custom_ledger"
    write_composed_artifacts(rep_custom, tmp_path / "custom_out", ledger_dir=ledger_dir, record_consensus_as_falsified=True)
    assert EvidenceLedger(ledger_dir).summary()["falsified_count"] == 0

    dummy_spec = tmp_path / "dummy.yaml"
    dummy_spec.write_text("pipeline_id: custom-mask\n", encoding="utf-8")
    with mock.patch("catdog.ci_gate.run_compose_spec", return_value=rep_custom.to_dict()):
        for policy in ("proven", "critical-seam", "any"):
            gate_c = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=dummy_spec, fail_on=policy)
            assert gate_c["gate_passed"] is False
            assert gate_c["dynamic_checks_executed"] == 0
            assert gate_c["execution_error_count"] >= 1
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_c)


def test_strict_roles_all_modes_malformed_parse_error_all_dangerous_and_eof_exit1_session(tmp_path: Path) -> None:
    from catdog.compose import (
        ComposedInput,
        ComposedOracleRunner,
        NodeVerdict,
        PipelineSpec,
        default_divergence_predicate,
    )

    repo = tmp_path / "final_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1a. Two variant nodes without a reference in metamorphic_self -> ValueError in runner, CRASH_OR_ERROR in predicate
    meta_no_ref = PipelineSpec(
        pipeline_id="meta-no-ref",
        name="Meta No Ref",
        mode="metamorphic_self",
        nodes=[
            PipelineNode(name="v1", role="variant", callable_fn=lambda i: {"ok": True, "accepted": True}),
            PipelineNode(name="v2", role="variant", callable_fn=lambda i: {"ok": True, "accepted": True}),
        ],
        inputs=[ComposedInput.from_bytes("M1", "t", "m", b"x")],
    )
    with pytest.raises(ValueError, match="metamorphic_self"):
        ComposedOracleRunner(meta_no_ref).run()
    div_m, kind_m, _ = default_divergence_predicate(
        "metamorphic_self",
        ComposedInput.from_bytes("M1", "t", "m", b"x"),
        {
            "v1": NodeVerdict(node_name="v1", role="variant", repo_slug="", status="ALLOW", accepted=True),
            "v2": NodeVerdict(node_name="v2", role="variant", repo_slug="", status="ALLOW", accepted=True),
        },
    )
    assert div_m is False and kind_m == "CRASH_OR_ERROR"

    # 1b. Two reference nodes in n_way_peer -> ValueError in runner, CRASH_OR_ERROR in predicate
    peer_wrong_role = PipelineSpec(
        pipeline_id="peer-wrong-role",
        name="Peer Wrong Role",
        mode="n_way_peer",
        nodes=[
            PipelineNode(name="r1", role="reference", callable_fn=lambda i: {"ok": True, "accepted": True}),
            PipelineNode(name="r2", role="reference", callable_fn=lambda i: {"ok": True, "accepted": True}),
        ],
        inputs=[ComposedInput.from_bytes("P1", "t", "p", b"x")],
    )
    with pytest.raises(ValueError, match="n_way_peer"):
        ComposedOracleRunner(peer_wrong_role).run()
    div_p, kind_p, _ = default_divergence_predicate(
        "n_way_peer",
        ComposedInput.from_bytes("P1", "t", "p", b"x"),
        {
            "r1": NodeVerdict(node_name="r1", role="reference", repo_slug="", status="ALLOW", accepted=True),
            "r2": NodeVerdict(node_name="r2", role="reference", repo_slug="", status="ALLOW", accepted=True),
        },
    )
    assert div_p is False and kind_p == "CRASH_OR_ERROR"

    # 1c. Empty verdict map -> CRASH_OR_ERROR (never ALL_UNSUPPORTED)
    div_e, kind_e, _ = default_divergence_predicate(
        "n_way_peer",
        ComposedInput.from_bytes("E1", "t", "e", b"x"),
        {},
    )
    assert div_e is False and kind_e == "CRASH_OR_ERROR"

    # 2a. Malformed PARSE_ERROR payloads must become ERROR (never passing credit or fake proven findings)
    suite = load_suite("http-proxy-smuggling")
    for malformed in (
        {"status": "PARSE_ERROR", "accepted": "false"},
        {"status": "PARSE_ERROR", "dangerous": "false"},
        {"parse_error": True, "accepted": True},
        {"ok": "true", "accepted": False},
    ):
        node_m = PipelineNode(name="malformed-pe", role="decider", callable_fn=lambda i, m=malformed: m)
        sc_m = verify_suite(suite, target_node=node_m)
        assert sc_m.status == "ERROR"
        assert sc_m.conformant is False
        assert sc_m.passed_cases == 0
        assert sc_m.error_cases == 12
        gate_m = run_ci_gate(repo, changed_files=["app.py"], suite="http-proxy-smuggling", suite_target_node=node_m)
        assert gate_m["gate_passed"] is False
        assert gate_m["dynamic_checks_executed"] == 0
        assert gate_m["proven_count"] == 0
        assert gate_m["execution_error_count"] == 12

    # 2b. Status-only {"status": "DANGEROUS"} across all nodes in composed pipelines must never pass consensus
    for mode, role_a, role_b in (
        ("n_way_peer", "peer", "peer"),
        ("decider_vs_executor", "decider", "executor"),
        ("metamorphic_self", "reference", "variant"),
    ):
        spec_dg = PipelineSpec(
            pipeline_id=f"all-danger-{mode}",
            name=f"All Dangerous {mode}",
            mode=mode,
            nodes=[
                PipelineNode(name="n1", role=role_a, callable_fn=lambda i: {"status": "DANGEROUS"}),
                PipelineNode(name="n2", role=role_b, callable_fn=lambda i: {"status": "DANGEROUS"}),
            ],
            inputs=[ComposedInput.from_bytes("D1", "t", "all dangerous", b"x")],
        )
        rep_dg = ComposedOracleRunner(spec_dg).run()
        assert rep_dg.divergence_count == 1
        assert rep_dg.rows[0].verdict_kind == "CONSENSUS_DANGEROUS"

    # 3. Persistent worker returning valid JSON for 4 inputs then exiting 1 on stdin EOF invalidates ALL 4 results
    eof_exit1_worker = tmp_path / "eof_exit1.py"
    eof_exit1_worker.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    four_case_suite_path = tmp_path / "four_case_suite.json"
    four_case_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "four-case-eof",
                "version": "1.0",
                "title": "Four Case EOF Test",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Tests full session invalidation on stdin EOF non-zero exit.",
                "cases": [
                    {
                        "case_id": c.case_id,
                        "category": c.category,
                        "title": c.title,
                        "spec_ref": c.spec_ref,
                        "severity": c.severity,
                        "expected_decision": c.expected_decision,
                        "payload_text": c.payload_text,
                        "payload_b64": c.payload_b64,
                        "meta": c.meta,
                        "rationale": c.rationale,
                    }
                    for c in suite.cases[:4]
                ],
            }
        ),
        encoding="utf-8",
    )
    four_suite = load_suite(suite_path=four_case_suite_path)
    sc_eof = verify_suite(
        four_suite,
        target_node=PipelineNode(
            name="eof-exit1",
            role="decider",
            command=[sys.executable, str(eof_exit1_worker)],
            persistent=True,
        ),
    )
    assert sc_eof.status == "ERROR"
    assert sc_eof.conformant is False
    assert sc_eof.passed_cases == 0
    assert sc_eof.error_cases == 4
    assert sc_eof.score_pct == 0.0

    # Same 4-input EOF exit-1 check on composed pipeline + CI gate
    ok_peer = tmp_path / "ok_peer_eof.py"
    ok_peer.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    eof_pipe = tmp_path / "eof_pipe.yaml"
    eof_pipe.write_text(
        f"""pipeline_id: eof-pipe
name: Four Input EOF Exit 1
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer}"]
    persistent: true
  - name: peer_eof_exit1
    role: peer
    command: ["{sys.executable}", "{eof_exit1_worker}"]
    persistent: true
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_eof = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=eof_pipe, fail_on=policy)
        assert gate_eof["gate_passed"] is False
        assert gate_eof["dynamic_checks_executed"] == 0
        assert gate_eof["proven_count"] == 0
        assert gate_eof["execution_error_count"] == 4
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_eof)


def test_null_empty_status_live_pid_intermediate_error_eof_and_all_unsupported_bad_roles(tmp_path: Path) -> None:
    from catdog.compose import (
        ComposedInput,
        NodeVerdict,
        default_divergence_predicate,
    )

    repo = tmp_path / "edge_final_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Explicit null/empty/unrecognized/contradictory status payloads must always produce ERROR
    suite = load_suite("http-proxy-smuggling")
    bad_payloads = (
        {"status": None, "parse_error": True},
        {"status": None, "accepted": False},
        {"status": "", "accepted": False},
        {"status": "   ", "parse_error": True},
        {"status": "BOGUS", "parse_error": True},
        {"status": "ALLOW", "parse_error": True},
        {"status": "PARSE_ERROR", "parse_error": False},
        {"ok": False, "unsupported": True},
        {"status": "UNSUPPORTED", "accepted": True},
        {"status": "UNSUPPORTED", "unsupported": False},
        {"status": "ALLOW", "unsupported": True},
        {"accepted": True, "allowed": False},
        {"dangerous": False, "executed_danger": True},
        {"status": "DANGEROUS", "dangerous": False},
    )
    for payload in bad_payloads:
        node = PipelineNode(name="bad-status", role="decider", callable_fn=lambda i, p=payload: p)
        sc = verify_suite(suite, target_node=node)
        assert sc.status == "ERROR", f"expected ERROR for {payload!r}, got {sc.status}"
        assert sc.conformant is False
        assert sc.passed_cases == 0
        assert sc.error_cases == 12
        gate = run_ci_gate(repo, changed_files=["app.py"], suite="http-proxy-smuggling", suite_target_node=node)
        assert gate["gate_passed"] is False
        assert gate["dynamic_checks_executed"] == 0
        assert gate["proven_count"] == 0
        assert gate["execution_error_count"] == 12

    # 2. Persistent worker returning valid reply, intermediate ERROR (still alive!), valid replies, then exit 1 on EOF
    # must invalidate ALL 4 rows served by that single PID (never preserve reply #1).
    inter_err_worker = tmp_path / "inter_err_eof_exit1.py"
    inter_err_worker.write_text(
        "import json, sys\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 1:\n"
        "        print(json.dumps({'status': 'ERROR', 'err': 'transient backend error'}), flush=True)\n"
        "    else:\n"
        "        acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "        print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    four_suite_path = tmp_path / "four_case_inter_err.json"
    four_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "four-case-inter-err",
                "version": "1.0",
                "title": "Four Case Intermediate Error EOF",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Verifies live-PID intermediate ERROR does not clear session rows before EOF exit 1.",
                "cases": [
                    {
                        "case_id": c.case_id,
                        "category": c.category,
                        "title": c.title,
                        "spec_ref": c.spec_ref,
                        "severity": c.severity,
                        "expected_decision": c.expected_decision,
                        "payload_text": c.payload_text,
                        "payload_b64": c.payload_b64,
                        "meta": c.meta,
                        "rationale": c.rationale,
                    }
                    for c in suite.cases[:4]
                ],
            }
        ),
        encoding="utf-8",
    )
    four_suite = load_suite(suite_path=four_suite_path)
    sc_ie = verify_suite(
        four_suite,
        target_node=PipelineNode(
            name="inter-err-eof1",
            role="decider",
            command=[sys.executable, str(inter_err_worker)],
            persistent=True,
        ),
    )
    assert sc_ie.status == "ERROR"
    assert sc_ie.conformant is False
    assert sc_ie.passed_cases == 0
    assert sc_ie.error_cases == 4
    assert sc_ie.score_pct == 0.0

    ok_peer = tmp_path / "ok_peer_inter.py"
    ok_peer.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    inter_pipe = tmp_path / "inter_err_pipe.yaml"
    inter_pipe.write_text(
        f"""pipeline_id: inter-err-eof-pipe
name: Intermediate Error EOF Exit 1
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer}"]
    persistent: true
  - name: peer_inter_err_eof1
    role: peer
    command: ["{sys.executable}", "{inter_err_worker}"]
    persistent: true
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_ie = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=inter_pipe, fail_on=policy)
        assert gate_ie["gate_passed"] is False
        assert gate_ie["dynamic_checks_executed"] == 0
        assert gate_ie["proven_count"] == 0
        assert gate_ie["execution_error_count"] == 4
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_ie)

    # 3. Direct default_divergence_predicate must validate roles BEFORE returning ALL_UNSUPPORTED
    inp = ComposedInput.from_bytes("U1", "t", "u", b"x")
    bad_all_unsupported = (
        (
            "metamorphic_self",
            {
                "v1": NodeVerdict(node_name="v1", role="variant", repo_slug="", status="UNSUPPORTED"),
                "v2": NodeVerdict(node_name="v2", role="variant", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "n_way_peer",
            {
                "r1": NodeVerdict(node_name="r1", role="reference", repo_slug="", status="UNSUPPORTED"),
                "r2": NodeVerdict(node_name="r2", role="reference", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "n_way_peer",
            {
                "p1": NodeVerdict(node_name="p1", role="peer", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "decider_vs_executor",
            {
                "d1": NodeVerdict(node_name="d1", role="decider", repo_slug="", status="UNSUPPORTED"),
                "d2": NodeVerdict(node_name="d2", role="decider", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "decider_vs_executor",
            {
                "d1": NodeVerdict(node_name="d1", role="decider", repo_slug="", status="UNSUPPORTED"),
                "p1": NodeVerdict(node_name="p1", role="peer", repo_slug="", status="UNSUPPORTED"),
            },
        ),
    )
    for mode, vmap in bad_all_unsupported:
        div, kind, _ = default_divergence_predicate(mode, inp, vmap)
        assert div is False and kind == "CRASH_OR_ERROR", f"expected CRASH_OR_ERROR for {mode}/{vmap}, got {kind}"

    # Valid roles where all nodes are UNSUPPORTED must still classify as ALL_UNSUPPORTED
    valid_all_unsupported = (
        (
            "decider_vs_executor",
            {
                "d": NodeVerdict(node_name="d", role="decider", repo_slug="", status="UNSUPPORTED"),
                "e": NodeVerdict(node_name="e", role="executor", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "metamorphic_self",
            {
                "r": NodeVerdict(node_name="r", role="reference", repo_slug="", status="UNSUPPORTED"),
                "v": NodeVerdict(node_name="v", role="variant", repo_slug="", status="UNSUPPORTED"),
            },
        ),
        (
            "n_way_peer",
            {
                "p1": NodeVerdict(node_name="p1", role="peer", repo_slug="", status="UNSUPPORTED"),
                "p2": NodeVerdict(node_name="p2", role="peer", repo_slug="", status="UNSUPPORTED"),
            },
        ),
    )
    for mode, vmap in valid_all_unsupported:
        div, kind, _ = default_divergence_predicate(mode, inp, vmap)
        assert div is False and kind == "ALL_UNSUPPORTED", f"expected ALL_UNSUPPORTED for {mode}, got {kind}"


def test_verdict_contradiction_matrix_mid_stream_exit_invalidation_and_forced_termination(tmp_path: Path) -> None:
    import itertools
    from catdog.compose import _normalize_verdict

    repo = tmp_path / "run08_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1a. Exact Astra blocker #1 witness + full suite/CI check under all 3 policies
    suite = load_suite("http-proxy-smuggling")
    witness_payloads = (
        {"status": "DANGEROUS", "parse_error": True, "dangerous": False},
        {"status": "DANGEROUS", "parse_error": True},
        {"status": "DENY", "parse_error": True},
        {"status": "ALLOW", "dangerous": True},
        {"status": "CLEAN", "executed_danger": True},
        {"unsupported": True, "parse_error": True},
        {"status": "UNSUPPORTED", "parse_error": True},
        {"status": "PARSE_ERROR", "unsupported": True},
    )
    for payload in witness_payloads:
        node = PipelineNode(name="contra-node", role="decider", callable_fn=lambda i, p=payload: p)
        sc = verify_suite(suite, target_node=node)
        assert sc.status == "ERROR", f"expected ERROR for {payload!r}, got {sc.status}"
        assert sc.conformant is False
        assert sc.passed_cases == 0
        assert sc.error_cases == 12
        for policy in ("proven", "critical-seam", "any"):
            gate = run_ci_gate(
                repo,
                changed_files=["app.py"],
                suite="http-proxy-smuggling",
                suite_target_node=node,
                fail_on=policy,
            )
            assert gate["gate_passed"] is False
            assert gate["dynamic_checks_executed"] == 0
            assert gate["proven_count"] == 0
            assert gate["execution_error_count"] == 12
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate)

    # 1b. Exhaustive Cartesian check over non-error status x flag contradictions
    dummy_node = PipelineNode(name="matrix", role="decider")
    statuses = [None, "ALLOW", "ACCEPT", "CLEAN", "DENY", "REJECT", "DANGEROUS", "PARSE_ERROR", "UNSUPPORTED"]
    tri = [None, False, True]
    for st, unsup, perr, acc, dang in itertools.product(statuses, tri, tri, tri, tri):
        raw: dict[str, object] = {}
        if st is not None:
            raw["status"] = st
        if unsup is not None:
            raw["unsupported"] = unsup
        if perr is not None:
            raw["parse_error"] = perr
        if acc is not None:
            raw["accepted"] = acc
        if dang is not None:
            raw["dangerous"] = dang

        is_u = (unsup is True) or (st == "UNSUPPORTED")
        is_p = (perr is True) or (st == "PARSE_ERROR")
        is_contradictory = (
            (is_u and is_p)
            or (is_u and ((st not in (None, "UNSUPPORTED")) or (st == "UNSUPPORTED" and unsup is False) or acc is True or dang is True))
            or (is_p and ((st not in (None, "PARSE_ERROR")) or (st == "PARSE_ERROR" and perr is False) or acc is True))
            or (st in ("ALLOW", "ACCEPT", "CLEAN") and (acc is False or dang is True))
            or (st in ("DENY", "REJECT") and (acc is True or dang is True))
            or (st == "DANGEROUS" and dang is False)
        )
        v = _normalize_verdict(dummy_node, raw, 1.0)
        if is_contradictory:
            assert v.status == "ERROR", f"contradiction slipped through for {raw!r} -> {v.status}"

    # Helper 4-case suite
    four_suite_path = tmp_path / "four_case_run08.json"
    four_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "four-case-run08",
                "version": "1.0",
                "title": "Four Case Run08 Worker Exit Test",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Verifies full-session invalidation on mid-stream exit and forced EOF termination.",
                "cases": [
                    {
                        "case_id": c.case_id,
                        "category": c.category,
                        "title": c.title,
                        "spec_ref": c.spec_ref,
                        "severity": c.severity,
                        "expected_decision": c.expected_decision,
                        "payload_text": c.payload_text,
                        "payload_b64": c.payload_b64,
                        "meta": c.meta,
                        "rationale": c.rationale,
                    }
                    for c in suite.cases[:4]
                ],
            }
        ),
        encoding="utf-8",
    )
    four_suite = load_suite(suite_path=four_suite_path)

    ok_peer = tmp_path / "ok_peer_run08.py"
    ok_peer.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )

    # 2a. Exits non-zero immediately BEFORE 4th reply (empty readline -> invalidates earlier rows in same generation)
    exit_before_4th = tmp_path / "exit_before_4th.py"
    exit_before_4th.write_text(
        "import json, sys\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 3:\n"
        "        sys.exit(1)\n"
        "    if idx == 2:\n"
        "        print(json.dumps({'status': 'ERROR', 'err': 'err3'}), flush=True)\n"
        "    else:\n"
        "        acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "        print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    # 2b. Exits non-zero immediately AFTER 4th reply (post-read grace window -> invalidates earlier rows in same generation)
    exit_after_4th = tmp_path / "exit_after_4th.py"
    exit_after_4th.write_text(
        "import json, sys\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 2:\n"
        "        print(json.dumps({'status': 'ERROR', 'err': 'err3'}), flush=True)\n"
        "    else:\n"
        "        acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "        print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n"
        "    if idx == 3:\n"
        "        sys.exit(1)\n",
        encoding="utf-8",
    )
    # 3. Ignores stdin EOF and exits code 7 only upon forced SIGTERM termination
    hang_then_exit7 = tmp_path / "hang_then_exit7.py"
    hang_then_exit7.write_text(
        "import json, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(7))\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )

    for label, worker_script in (
        ("before4", exit_before_4th),
        ("after4", exit_after_4th),
        ("sigterm7", hang_then_exit7),
    ):
        sc_w = verify_suite(
            four_suite,
            target_node=PipelineNode(
                name=f"worker-{label}",
                role="decider",
                command=[sys.executable, str(worker_script)],
                persistent=True,
            ),
        )
        assert sc_w.status == "ERROR", f"{label}: expected ERROR, got {sc_w.status}"
        assert sc_w.conformant is False
        assert sc_w.passed_cases == 0, f"{label}: expected 0 passed, got {sc_w.passed_cases}"
        assert sc_w.error_cases == 4, f"{label}: expected 4 errors, got {sc_w.error_cases}"
        assert sc_w.score_pct == 0.0

        pipe_path = tmp_path / f"pipe_{label}.yaml"
        pipe_path.write_text(
            f"""pipeline_id: pipe-{label}
name: Worker Lifecycle {label}
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer}"]
    persistent: true
  - name: peer_bad
    role: peer
    command: ["{sys.executable}", "{worker_script}"]
    persistent: true
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            gate_w = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pipe_path, fail_on=policy)
            assert gate_w["gate_passed"] is False, f"{label}/{policy}: gate should fail"
            assert gate_w["dynamic_checks_executed"] == 0, f"{label}/{policy}: expected 0 dynamic checks"
            assert gate_w["proven_count"] == 0
            assert gate_w["execution_error_count"] == 4
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_w)


def test_consecutive_worker_failures_timeout_invalidation_and_nonblocking_stderr(tmp_path: Path) -> None:
    import time
    from catdog.compose import _PersistentWorker

    repo = tmp_path / "run09_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    suite = load_suite("http-proxy-smuggling")
    four_suite_path = tmp_path / "four_case_run09.json"
    four_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "four-case-run09",
                "version": "1.0",
                "title": "Four Case Run09 Lifecycle Test",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Verifies consecutive gen failures, request timeouts, and open-stderr EOF/broken-pipe non-blocking cleanup.",
                "cases": [
                    {
                        "case_id": c.case_id,
                        "category": c.category,
                        "title": c.title,
                        "spec_ref": c.spec_ref,
                        "severity": c.severity,
                        "expected_decision": c.expected_decision,
                        "payload_text": c.payload_text,
                        "payload_b64": c.payload_b64,
                        "meta": c.meta,
                        "rationale": c.rationale,
                    }
                    for c in suite.cases[:4]
                ],
            }
        ),
        encoding="utf-8",
    )
    four_suite = load_suite(suite_path=four_suite_path)

    # 1. Consecutive worker failures: gen 1 exits non-zero after 3 replies; gen 2 immediately crashes on reply 4.
    # Neither failure may overwrite the other.
    state_file = tmp_path / "gen_counter.txt"
    consec_trigger = tmp_path / "consec_exit.trigger"
    consec_worker_unit = tmp_path / "consec_worker_unit.py"
    consec_worker_unit.write_text(
        f"import json, os, sys, time\n"
        f"sf = {str(state_file)!r}\n"
        f"n = int(open(sf).read()) if os.path.exists(sf) else 0\n"
        f"open(sf, 'w').write(str(n + 1))\n"
        f"if n >= 1:\n"
        f"    sys.stderr.write('gen2 immediate crash\\n'); sys.stderr.flush()\n"
        f"    sys.exit(2)\n"
        f"for idx, line in enumerate(sys.stdin):\n"
        f"    req = json.loads(line)\n"
        f"    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        f"    print(json.dumps({{'ok': True, 'accepted': acc}}), flush=True)\n"
        f"    if idx == 2:\n"
        f"        while not os.path.exists({str(consec_trigger)!r}):\n"
        f"            time.sleep(0.01)\n"
        f"        os._exit(1)\n",
        encoding="utf-8",
    )
    # 1a. Direct unit proof that _PersistentWorker preserves BOTH gen 1 and gen 2 failures (trigger-file deterministic)
    pw = _PersistentWorker(
        PipelineNode(name="consec", role="peer", command=[sys.executable, str(consec_worker_unit)], persistent=True, timeout=2.0),
        post_read_exit_grace_s=0.0,
    )
    try:
        for i in range(3):
            resp, err = pw.send({"input_id": "HTTP-01-BASELINE-VALID" if i == 0 else f"I{i+1}"})
            assert resp is not None and err == ""
        consec_trigger.write_text("exit", encoding="utf-8")
        assert pw.proc is not None
        pw.proc.wait(timeout=2.0)
        resp4, err4 = pw.send({"input_id": "I4"})
        assert resp4 is None and err4
        failed_gens = pw.consume_failed_generations()
        failed_gen_ids = [g for g, _ in failed_gens]
        assert 1 in failed_gen_ids and 2 in failed_gen_ids, f"expected both gen 1 and gen 2 failures, got {failed_gens}"
    finally:
        pw.close()

    # 1b. End-to-end composed pipeline + CI gate (slow healthy peer ensures gen 1 exits before 4th send -> triggers gen 2 crash)
    consec_worker = tmp_path / "consec_worker.py"
    consec_worker.write_text(
        f"import json, os, sys, threading\n"
        f"sf = {str(state_file)!r}\n"
        f"n = int(open(sf).read()) if os.path.exists(sf) else 0\n"
        f"open(sf, 'w').write(str(n + 1))\n"
        f"if n >= 1:\n"
        f"    sys.stderr.write('gen2 immediate crash\\n'); sys.stderr.flush()\n"
        f"    sys.exit(2)\n"
        f"for idx, line in enumerate(sys.stdin):\n"
        f"    req = json.loads(line)\n"
        f"    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        f"    print(json.dumps({{'ok': True, 'accepted': acc}}), flush=True)\n"
        f"    if idx == 2:\n"
        f"        threading.Timer(0.10, lambda: os._exit(1)).start()\n",
        encoding="utf-8",
    )
    state_file.unlink(missing_ok=True)
    slow_ok_peer = tmp_path / "slow_ok_peer.py"
    slow_ok_peer.write_text(
        "import json, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    if idx == 3:\n"
        "        time.sleep(0.25)\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    consec_pipe = tmp_path / "consec_pipe.yaml"
    consec_pipe.write_text(
        f"""pipeline_id: consec-fail-pipe
name: Consecutive Gen Failure
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{slow_ok_peer}"]
    persistent: true
    timeout: 2.0
  - name: peer_consec
    role: peer
    command: ["{sys.executable}", "{consec_worker}"]
    persistent: true
    timeout: 2.0
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        state_file.unlink(missing_ok=True)
        gate_c = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=consec_pipe, fail_on=policy)
        assert gate_c["gate_passed"] is False
        assert gate_c["dynamic_checks_executed"] == 0
        assert gate_c["proven_count"] == 0
        assert gate_c["execution_error_count"] == 4
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_c)

    # 2. Request timeout on 4th input (both silent hang and partial line without newline) invalidates all 4 rows
    timeout_hang = tmp_path / "timeout_hang.py"
    timeout_hang.write_text(
        "import json, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 3:\n"
        "        time.sleep(10)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    timeout_partial = tmp_path / "timeout_partial.py"
    timeout_partial.write_text(
        "import json, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 3:\n"
        "        sys.stdout.write('{\"ok\": true')\n"
        "        sys.stdout.flush()\n"
        "        time.sleep(10)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )

    # 3. Blocking stderr read hazards: unexpected stdout EOF and broken pipe while keeping stderr open
    eof_open_stderr = tmp_path / "eof_open_stderr.py"
    eof_open_stderr.write_text(
        "import json, os, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    if idx == 3:\n"
        "        sys.stderr.write('partial stderr without eof')\n"
        "        sys.stderr.flush()\n"
        "        os.close(1)\n"
        "        time.sleep(30)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    broken_pipe_open_stderr = tmp_path / "broken_pipe_open_stderr.py"
    broken_pipe_open_stderr.write_text(
        "import json, os, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n"
        "    if idx == 2:\n"
        "        sys.stderr.write('stderr stays open after stdin closed')\n"
        "        sys.stderr.flush()\n"
        "        os.close(0)\n"
        "        time.sleep(30)\n",
        encoding="utf-8",
    )

    ok_peer_fast = tmp_path / "ok_peer_fast09.py"
    ok_peer_fast.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )

    for label, script in (
        ("timeout_hang", timeout_hang),
        ("timeout_partial", timeout_partial),
        ("eof_open_stderr", eof_open_stderr),
        ("broken_pipe_open_stderr", broken_pipe_open_stderr),
    ):
        t_start = time.monotonic()
        sc = verify_suite(
            four_suite,
            target_node=PipelineNode(
                name=f"w-{label}",
                role="decider",
                command=[sys.executable, str(script)],
                persistent=True,
                timeout=0.25,
            ),
        )
        elapsed = time.monotonic() - t_start
        assert elapsed < 4.0, f"{label} verify_suite stalled ({elapsed:.2f}s)"
        assert sc.status == "ERROR", f"{label}: expected ERROR, got {sc.status}"
        assert sc.conformant is False
        assert sc.passed_cases == 0, f"{label}: expected 0 passed, got {sc.passed_cases}"
        assert sc.error_cases == 4, f"{label}: expected 4 errors, got {sc.error_cases}"
        assert sc.score_pct == 0.0

        pipe_yaml = tmp_path / f"pipe_{label}.yaml"
        pipe_yaml.write_text(
            f"""pipeline_id: pipe-{label}
name: Lifecycle {label}
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer_fast}"]
    persistent: true
    timeout: 1.0
  - name: peer_bad
    role: peer
    command: ["{sys.executable}", "{script}"]
    persistent: true
    timeout: 0.25
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            t_gate = time.monotonic()
            gate = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pipe_yaml, fail_on=policy)
            assert time.monotonic() - t_gate < 4.0, f"{label}/{policy} stalled"
            assert gate["gate_passed"] is False
            assert gate["dynamic_checks_executed"] == 0
            assert gate["proven_count"] == 0
            assert gate["execution_error_count"] == 4
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate)


def test_nonblocking_partial_write_deadline_pgid_escalation_and_strict_ndjson(tmp_path: Path) -> None:
    import os
    import time
    from catdog.compose import ComposedInput, ComposedOracleRunner, PipelineSpec, _PersistentWorker

    repo = tmp_path / "run10_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Partial-drain stdin write (worker reads 512 bytes then sleeps) must honor 0.20s deadline without blocking
    partial_drain_worker = tmp_path / "partial_drain_worker.py"
    partial_drain_worker.write_text(
        "import os, time\n"
        "os.read(0, 512)\n"
        "time.sleep(10)\n",
        encoding="utf-8",
    )
    pw_write = _PersistentWorker(
        PipelineNode(
            name="partial-drain",
            role="peer",
            command=[sys.executable, str(partial_drain_worker)],
            persistent=True,
            timeout=0.20,
        ),
        post_read_exit_grace_s=0.01,
    )
    try:
        t0 = time.monotonic()
        resp, err = pw_write.send({"input_id": "BIG", "blob": "A" * 120_000})
        elapsed = time.monotonic() - t0
        assert resp is None and err.startswith("timeout "), f"expected write timeout, got resp={resp!r} err={err!r}"
        assert elapsed < 1.25, f"partial-drain write blocked past deadline ({elapsed:.3f}s)"
        failed = pw_write.consume_failed_generations()
        assert any(g == 1 for g, _ in failed)
    finally:
        pw_write.close()

    # 2. Process-group cleanup: SIGTERM-ignoring descendants killed on timeout & invalid JSON;
    # ordinary descendants killed on premature leader exit.
    def _wait_pid_file(pid_path: Path, timeout_s: float = 2.0) -> int:
        end = time.monotonic() + timeout_s
        while time.monotonic() < end:
            if pid_path.exists() and pid_path.read_text(encoding="utf-8").strip():
                return int(pid_path.read_text(encoding="utf-8").strip())
            time.sleep(0.01)
        raise AssertionError(f"descendant pid file {pid_path} not written")

    def _assert_pid_dead(pid: int) -> None:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)

    if os.name == "posix":
        desc_ign_script = tmp_path / "desc_ign.py"
        desc_ign_script.write_text(
            "import os, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "open(sys.argv[1], 'w').write(str(os.getpid()))\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        desc_norm_script = tmp_path / "desc_norm.py"
        desc_norm_script.write_text(
            "import os, sys, time\n"
            "open(sys.argv[1], 'w').write(str(os.getpid()))\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )

        # 2a. Timeout with SIGTERM-ignoring descendant
        pid_timeout = tmp_path / "desc_timeout.pid"
        w_timeout_desc = tmp_path / "w_timeout_desc.py"
        w_timeout_desc.write_text(
            f"import json, os, subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, {str(desc_ign_script)!r}, {str(pid_timeout)!r}])\n"
            f"while not os.path.exists({str(pid_timeout)!r}) or not open({str(pid_timeout)!r}).read().strip():\n"
            f"    time.sleep(0.01)\n"
            f"for idx, line in enumerate(sys.stdin):\n"
            f"    if idx == 0:\n"
            f"        print(json.dumps({{'ok': True, 'accepted': True}}), flush=True)\n"
            f"    else:\n"
            f"        time.sleep(30)\n",
            encoding="utf-8",
        )
        pw_td = _PersistentWorker(
            PipelineNode(name="td", role="peer", command=[sys.executable, str(w_timeout_desc)], persistent=True, timeout=0.60),
        )
        try:
            r0, e0 = pw_td.send({"input_id": "1"})
            assert r0 is not None and e0 == "", f"unexpected r0={r0!r} e0={e0!r}"
            desc_pid = _wait_pid_file(pid_timeout)
            pw_td.node.timeout = 0.25
            r1, e1 = pw_td.send({"input_id": "2"})
            assert r1 is None and e1.startswith("timeout ")
            _assert_pid_dead(desc_pid)
        finally:
            pw_td.close()

        # 2b. Invalid JSON with SIGTERM-ignoring descendant
        pid_badjson = tmp_path / "desc_badjson.pid"
        w_badjson_desc = tmp_path / "w_badjson_desc.py"
        w_badjson_desc.write_text(
            f"import os, subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, {str(desc_ign_script)!r}, {str(pid_badjson)!r}])\n"
            f"while not os.path.exists({str(pid_badjson)!r}) or not open({str(pid_badjson)!r}).read().strip():\n"
            f"    time.sleep(0.01)\n"
            f"sys.stdin.readline()\n"
            f"print('NOT_JSON', flush=True)\n"
            f"time.sleep(30)\n",
            encoding="utf-8",
        )
        pw_bj = _PersistentWorker(
            PipelineNode(name="bj", role="peer", command=[sys.executable, str(w_badjson_desc)], persistent=True, timeout=1.5),
        )
        try:
            r0, e0 = pw_bj.send({"input_id": "1"})
            assert r0 is None and "malformed NDJSON" in e0, f"unexpected r0={r0!r} e0={e0!r}"
            desc_pid = _wait_pid_file(pid_badjson)
            _assert_pid_dead(desc_pid)
        finally:
            pw_bj.close()

        # 2c. Premature leader exit with ordinary same-group descendant (trigger-file deterministic)
        pid_premature = tmp_path / "desc_premature.pid"
        premature_trigger = tmp_path / "desc_premature_exit.trigger"
        w_premature_desc = tmp_path / "w_premature_desc.py"
        w_premature_desc.write_text(
            f"import json, os, subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, {str(desc_norm_script)!r}, {str(pid_premature)!r}])\n"
            f"while not os.path.exists({str(pid_premature)!r}) or not open({str(pid_premature)!r}).read().strip():\n"
            f"    time.sleep(0.01)\n"
            f"sys.stdin.readline()\n"
            f"print(json.dumps({{'ok': True, 'accepted': True}}), flush=True)\n"
            f"while not os.path.exists({str(premature_trigger)!r}):\n"
            f"    time.sleep(0.01)\n"
            f"os._exit(1)\n",
            encoding="utf-8",
        )
        pw_pm = _PersistentWorker(
            PipelineNode(name="pm", role="peer", command=[sys.executable, str(w_premature_desc)], persistent=True, timeout=2.0),
            post_read_exit_grace_s=0.0,
        )
        try:
            r0, e0 = pw_pm.send({"input_id": "1"})
            assert r0 is not None and e0 == "", f"unexpected r0={r0!r} e0={e0!r}"
            desc_pid = _wait_pid_file(pid_premature)
            premature_trigger.write_text("exit", encoding="utf-8")
            assert pw_pm.proc is not None
            pw_pm.proc.wait(timeout=2.0)  # leader exited prematurely while descendant stays alive
            pw_pm.close_and_check()
            _assert_pid_dead(desc_pid)
        finally:
            pw_pm.close()

    # 3. Malformed NDJSON: invalid UTF-8, NaN, Infinity, -Infinity, duplicate JSON keys, non-dict JSON, and callable NaN
    suite = load_suite("http-proxy-smuggling")
    four_suite_path = tmp_path / "four_case_run10.json"
    four_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "four-case-run10",
                "version": "1.0",
                "title": "Four Case Strict NDJSON Test",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Rejects invalid UTF-8, NaN/Infinity, duplicate keys, and non-object JSON replies.",
                "cases": [
                    {
                        "case_id": c.case_id,
                        "category": c.category,
                        "title": c.title,
                        "spec_ref": c.spec_ref,
                        "severity": c.severity,
                        "expected_decision": c.expected_decision,
                        "payload_text": c.payload_text,
                        "payload_b64": c.payload_b64,
                        "meta": c.meta,
                        "rationale": c.rationale,
                    }
                    for c in suite.cases[:4]
                ],
            }
        ),
        encoding="utf-8",
    )
    four_suite = load_suite(suite_path=four_suite_path)

    bad_ndjson_lines = {
        "invalid_utf8": b'{"ok": true, "accepted": false, "err": "bad\\xff"}\n'.replace(b"\\xff", b"\xff"),
        "nan_const": b'{"ok": true, "accepted": false, "score": NaN}\n',
        "inf_const": b'{"ok": true, "accepted": false, "score": Infinity}\n',
        "neg_inf_const": b'{"ok": true, "accepted": false, "score": -Infinity}\n',
        "dup_keys": b'{"ok": true, "accepted": true, "accepted": false}\n',
        "non_object": b'[true, false]\n',
    }
    ok_peer = tmp_path / "ok_peer_run10.py"
    ok_peer.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'HTTP-01-BASELINE-VALID'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )

    for label, raw_line in bad_ndjson_lines.items():
        w_script = tmp_path / f"bad_ndjson_{label}.py"
        w_script.write_text(
            f"import sys\n"
            f"for _ in sys.stdin:\n"
            f"    sys.stdout.buffer.write({raw_line!r})\n"
            f"    sys.stdout.buffer.flush()\n",
            encoding="utf-8",
        )
        sc = verify_suite(
            four_suite,
            target_node=PipelineNode(
                name=f"bad-{label}",
                role="decider",
                command=[sys.executable, str(w_script)],
                persistent=True,
                timeout=1.0,
            ),
        )
        assert sc.status == "ERROR", f"{label}: expected ERROR, got {sc.status}"
        assert sc.conformant is False
        assert sc.passed_cases == 0
        assert sc.error_cases == 4
        assert sc.score_pct == 0.0

        pipe_yaml = tmp_path / f"pipe_ndjson_{label}.yaml"
        pipe_yaml.write_text(
            f"""pipeline_id: pipe-ndjson-{label}
name: Strict NDJSON {label}
mode: n_way_peer
nodes:
  - name: peer_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer}"]
    persistent: true
  - name: peer_bad
    role: peer
    command: ["{sys.executable}", "{w_script}"]
    persistent: true
inputs:
  - input_id: HTTP-01-BASELINE-VALID
    category: test
    title: Input 1
    payload_text: a
  - input_id: I2
    category: test
    title: Input 2
    payload_text: b
  - input_id: I3
    category: test
    title: Input 3
    payload_text: c
  - input_id: I4
    category: test
    title: Input 4
    payload_text: d
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            gate = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pipe_yaml, fail_on=policy)
            assert gate["gate_passed"] is False, f"{label}/{policy}: gate should fail"
            assert gate["dynamic_checks_executed"] == 0
            assert gate["proven_count"] == 0
            assert gate["execution_error_count"] == 4
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate)

        # Also verify one-shot subprocess mode rejects invalid UTF-8 / NaN / duplicate keys
        oneshot_script = tmp_path / f"oneshot_{label}.py"
        oneshot_script.write_text(
            f"import sys\n"
            f"sys.stdin.read()\n"
            f"sys.stdout.buffer.write({raw_line!r})\n"
            f"sys.stdout.buffer.flush()\n",
            encoding="utf-8",
        )
        spec_os = PipelineSpec(
            pipeline_id=f"oneshot-{label}",
            name=f"OneShot {label}",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="p1", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                PipelineNode(name="p2", role="peer", command=[sys.executable, str(oneshot_script)], persistent=False),
            ],
            inputs=[ComposedInput.from_bytes("OS1", "t", "oneshot", b"x")],
        )
        rep_os = ComposedOracleRunner(spec_os).run()
        assert rep_os.error_count == 1
        assert rep_os.rows[0].verdict_kind == "CRASH_OR_ERROR"

    # Callable returning Python float('nan') / float('inf') also produces ERROR
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        sc_f = verify_suite(
            four_suite,
            target_node=PipelineNode(
                name="nan-callable",
                role="decider",
                callable_fn=lambda i, bf=bad_float: {"ok": True, "accepted": False, "score": bf},
            ),
        )
        assert sc_f.status == "ERROR"
        assert sc_f.passed_cases == 0
        assert sc_f.error_cases == 4


def test_oneshot_strict_whitespace_unicode_and_exported_artifact_json_validity(tmp_path: Path) -> None:
    import re
    import shutil
    import subprocess
    from catdog.compose import (
        ComposedInput,
        ComposedOracleRunner,
        PipelineSpec,
        write_composed_artifacts,
    )

    repo = tmp_path / "run11_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1a. One-shot replies ending in invalid JSON whitespace (\f, \v, \x85) must FAIL CI (never green)
    ok_os = tmp_path / "ok_oneshot.py"
    ok_os.write_text(
        "import json, sys\n"
        "sys.stdin.read()\n"
        "print(json.dumps({'ok': True, 'accepted': False}), flush=True)\n",
        encoding="utf-8",
    )
    for label, suffix in (("formfeed", b"\x0c"), ("vtab", b"\x0b"), ("nel", "\u0085".encode("utf-8"))):
        bad_ws = tmp_path / f"oneshot_{label}.py"
        bad_ws.write_text(
            f"import sys\n"
            f"sys.stdin.read()\n"
            f"sys.stdout.buffer.write(b'{{\"ok\": true, \"accepted\": false}}' + {suffix!r})\n"
            f"sys.stdout.buffer.flush()\n",
            encoding="utf-8",
        )
        pipe_ws = tmp_path / f"pipe_os_{label}.yaml"
        pipe_ws.write_text(
            f"""pipeline_id: os-ws-{label}
name: OneShot Invalid Whitespace {label}
mode: n_way_peer
nodes:
  - name: p1
    role: peer
    command: ["{sys.executable}", "{ok_os}"]
    persistent: false
  - name: p2
    role: peer
    command: ["{sys.executable}", "{bad_ws}"]
    persistent: false
inputs:
  - input_id: WS1
    category: test
    title: Invalid whitespace {label}
    payload_text: x
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            gate_ws = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pipe_ws, fail_on=policy)
            assert gate_ws["gate_passed"] is False, f"{label}/{policy}: expected gate failure"
            assert gate_ws["dynamic_checks_executed"] == 0
            assert gate_ws["execution_error_count"] == 1
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_ws)

    # 1b. One-shot reply containing valid U+2028 line separator inside a JSON string must NOT be split/corrupted
    u2028_os = tmp_path / "oneshot_u2028.py"
    u2028_os.write_text(
        "import sys\n"
        "sys.stdin.read()\n"
        "sys.stdout.buffer.write('{\"ok\": true, \"accepted\": false, \"normalized\": \"a\\u2028b\"}\\n'.encode('utf-8'))\n"
        "sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    rep_u2028 = ComposedOracleRunner(
        PipelineSpec(
            pipeline_id="os-u2028",
            name="OneShot Valid U+2028 String",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="p1", role="peer", command=[sys.executable, str(u2028_os)], persistent=False),
                PipelineNode(name="p2", role="peer", command=[sys.executable, str(u2028_os)], persistent=False),
            ],
            inputs=[ComposedInput.from_bytes("U2028", "t", "u2028", b"x")],
        )
    ).run()
    assert rep_u2028.error_count == 0
    assert rep_u2028.rows[0].verdict_kind == "CONSENSUS_REJECT"
    assert rep_u2028.rows[0].verdicts["p1"].normalized == "a\u2028b"

    # 2. Callable NaN/+Inf/-Inf, separate +1e500 / -1e500 subprocess overflow, and unpaired surrogates:
    # rejected AND exported composed_matrix.json + embedded dashboard HTML JSON must be strictly well-formed JSON.
    pos_overflow_worker = tmp_path / "pos_overflow_worker.py"
    pos_overflow_worker.write_text(
        "import sys\n"
        "for line in sys.stdin:\n"
        "    sys.stdout.buffer.write(b'{\"ok\": true, \"accepted\": false, \"big\": 1e500}\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    neg_overflow_worker = tmp_path / "neg_overflow_worker.py"
    neg_overflow_worker.write_text(
        "import sys\n"
        "for line in sys.stdin:\n"
        "    sys.stdout.buffer.write(b'{\"ok\": true, \"accepted\": false, \"neg\": -1e500}\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    surrogate_worker = tmp_path / "surrogate_worker.py"
    surrogate_worker.write_text(
        "import sys\n"
        "for line in sys.stdin:\n"
        "    sys.stdout.buffer.write(b'{\"ok\": true, \"accepted\": false, \"s\": \"\\\\ud800\"}\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    node_bin = shutil.which("node")
    node_strict_check = (
        "const obj = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "function check(v) {"
        "  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('non-finite number'); }"
        "  else if (typeof v === 'string') { if (!v.isWellFormed()) throw new Error('ill-formed surrogate string'); }"
        "  else if (Array.isArray(v)) { v.forEach(check); }"
        "  else if (v && typeof v === 'object') {"
        "    for (const [k, val] of Object.entries(v)) {"
        "      if (!k.isWellFormed()) throw new Error('ill-formed surrogate key');"
        "      check(val);"
        "    }"
        "  }"
        "}"
        "check(obj);"
    )

    export_cases = [
        ("callable_nan", PipelineNode(name="bad", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "x": float("nan")})),
        ("callable_pos_inf", PipelineNode(name="bad", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "x": float("inf")})),
        ("callable_neg_inf", PipelineNode(name="bad", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "x": float("-inf")})),
        ("callable_surrogate", PipelineNode(name="bad", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "s": "\ud800"})),
        ("callable_non_serializable", PipelineNode(name="bad", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "s": {1, 2}})),
        ("subproc_pos_overflow_persistent", PipelineNode(name="bad", role="peer", command=[sys.executable, str(pos_overflow_worker)], persistent=True)),
        ("subproc_neg_overflow_persistent", PipelineNode(name="bad", role="peer", command=[sys.executable, str(neg_overflow_worker)], persistent=True)),
        ("subproc_pos_overflow_oneshot", PipelineNode(name="bad", role="peer", command=[sys.executable, str(pos_overflow_worker)], persistent=False)),
        ("subproc_neg_overflow_oneshot", PipelineNode(name="bad", role="peer", command=[sys.executable, str(neg_overflow_worker)], persistent=False)),
        ("subproc_surrogate_persistent", PipelineNode(name="bad", role="peer", command=[sys.executable, str(surrogate_worker)], persistent=True)),
    ]
    for label, bad_node in export_cases:
        rep = ComposedOracleRunner(
            PipelineSpec(
                pipeline_id=f"export-{label}",
                name=f"Export {label}",
                mode="n_way_peer",
                nodes=[
                    PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                    bad_node,
                ],
                inputs=[ComposedInput.from_bytes("E1", "t", label, b"x")],
            )
        ).run()
        assert rep.error_count == 1, f"{label}: expected error_count=1"
        assert rep.rows[0].verdict_kind == "CRASH_OR_ERROR"
        assert rep.rows[0].verdicts["bad"].raw == {}

        out_dir = tmp_path / f"out_{label}"
        artifacts = write_composed_artifacts(rep, out_dir)
        matrix_text = Path(artifacts["composed_matrix_json"]).read_text(encoding="utf-8")
        html_text = Path(artifacts["composed_dashboard_html"]).read_text(encoding="utf-8")
        m = re.search(r'<script type="application/json" id="catdog-composed-data">(.*?)</script>', html_text, re.S)
        assert m is not None, f"{label}: missing embedded dashboard JSON"
        embedded_text = m.group(1)

        # Strict Python JSON validation (rejecting NaN/Infinity constants and float overflow)
        json.loads(
            matrix_text,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)),
            parse_float=lambda s: float(s) if __import__("math").isfinite(float(s)) else (_ for _ in ()).throw(ValueError(s)),
        )
        json.loads(
            embedded_text,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)),
            parse_float=lambda s: float(s) if __import__("math").isfinite(float(s)) else (_ for _ in ()).throw(ValueError(s)),
        )

        # Independent Node.js JSON.parse + recursive Number.isFinite + String.prototype.isWellFormed verification
        if node_bin:
            p_mat = subprocess.run(
                [node_bin, "-e", node_strict_check],
                input=matrix_text.encode("utf-8"),
                capture_output=True,
                check=False,
            )
            assert p_mat.returncode == 0, f"{label} matrix JSON invalid in Node: {p_mat.stderr.decode()}"
            p_emb = subprocess.run(
                [node_bin, "-e", node_strict_check],
                input=embedded_text.encode("utf-8"),
                capture_output=True,
                check=False,
            )
            assert p_emb.returncode == 0, f"{label} embedded HTML JSON invalid in Node: {p_emb.stderr.decode()}"


def test_callable_mutation_snapshot_unsolicited_replies_exception_surrogates_req_parity_and_deep_nesting(tmp_path: Path) -> None:
    import re
    import shutil
    import subprocess
    from catdog.compose import (
        ComposedInput,
        ComposedOracleRunner,
        PipelineSpec,
        write_composed_artifacts,
    )

    repo = tmp_path / "run13_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    node_bin = shutil.which("node")
    node_strict_check = (
        "const obj = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "function check(v) {"
        "  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('non-finite number'); }"
        "  else if (typeof v === 'string') { if (!v.isWellFormed()) throw new Error('ill-formed surrogate string'); }"
        "  else if (Array.isArray(v)) { v.forEach(check); }"
        "  else if (v && typeof v === 'object') {"
        "    for (const [k, val] of Object.entries(v)) {"
        "      if (!k.isWellFormed()) throw new Error('ill-formed surrogate key');"
        "      check(val);"
        "    }"
        "  }"
        "}"
        "check(obj);"
    )

    def _assert_artifacts_strict(rep, out_dir: Path) -> None:
        artifacts = write_composed_artifacts(rep, out_dir)
        matrix_text = Path(artifacts["composed_matrix_json"]).read_text(encoding="utf-8")
        html_text = Path(artifacts["composed_dashboard_html"]).read_text(encoding="utf-8")
        m = re.search(r'<script type="application/json" id="catdog-composed-data">(.*?)</script>', html_text, re.S)
        assert m is not None
        embedded_text = m.group(1)
        if node_bin:
            for kind, txt in (("matrix", matrix_text), ("html", embedded_text)):
                p = subprocess.run([node_bin, "-e", node_strict_check], input=txt.encode("utf-8"), capture_output=True, check=False)
                assert p.returncode == 0, f"{out_dir.name}/{kind} failed strict Node check: {p.stderr.decode()}"

    # 1a. Callable reusing & mutating a dict across inputs cannot corrupt earlier stored verdicts
    for bad_second in (float("nan"), "\ud800", {1, 2}):
        reused: dict[str, object] = {"ok": True, "accepted": False, "normalized": {"k": "v1"}}
        calls = {"n": 0}

        def mutating_cb(inp, _r=reused, _c=calls, _b=bad_second):
            _c["n"] += 1
            if _c["n"] == 2:
                _r["normalized"]["k"] = _b  # type: ignore[index]
                _r["bad"] = _b
            return _r

        rep_mut = ComposedOracleRunner(
            PipelineSpec(
                pipeline_id="callable-mut",
                name="Callable Mutation Snapshot",
                mode="n_way_peer",
                nodes=[
                    PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                    PipelineNode(name="mut", role="peer", callable_fn=mutating_cb),
                ],
                inputs=[
                    ComposedInput.from_bytes("M1", "t", "first", b"1"),
                    ComposedInput.from_bytes("M2", "t", "second", b"2"),
                ],
            )
        ).run()
        assert rep_mut.rows[0].verdict_kind == "CONSENSUS_REJECT"
        assert rep_mut.rows[0].verdicts["mut"].normalized == {"k": "v1"}
        assert rep_mut.rows[1].verdict_kind == "CRASH_OR_ERROR"
        assert rep_mut.rows[1].verdicts["mut"].raw == {}
        _assert_artifacts_strict(rep_mut, tmp_path / f"out_mut_{type(bad_second).__name__}")

    # 1b. Shared non-cyclic DAG references remain valid (not falsely flagged as cycles)
    shared = {"role": "reader"}
    rep_dag = ComposedOracleRunner(
        PipelineSpec(
            pipeline_id="shared-dag",
            name="Shared Non-Cyclic DAG",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="p1", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "normalized": {"a": shared, "b": shared}}),
                PipelineNode(name="p2", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False, "normalized": {"a": shared, "b": shared}}),
            ],
            inputs=[ComposedInput.from_bytes("DAG1", "t", "dag", b"x")],
        )
    ).run()
    assert rep_dag.error_count == 0 and rep_dag.rows[0].verdict_kind == "CONSENSUS_REJECT"

    # 2. Persistent worker emitting unsolicited extra JSON reply must NEVER be misattributed to the next request
    extra_same_flush = tmp_path / "extra_same_flush.py"
    extra_same_flush.write_text(
        "import json, sys\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    print(json.dumps({'ok': True, 'accepted': False, 'normalized': idx}), flush=True)\n"
        "    if idx == 0:\n"
        "        print(json.dumps({'ok': True, 'accepted': False, 'normalized': 'extra'}), flush=True)\n",
        encoding="utf-8",
    )
    extra_delayed = tmp_path / "extra_delayed.py"
    extra_delayed.write_text(
        "import json, sys, threading, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    print(json.dumps({'ok': True, 'accepted': False, 'normalized': idx}), flush=True)\n"
        "    if idx == 0:\n"
        "        threading.Timer(0.05, lambda: print(json.dumps({'ok': True, 'accepted': False, 'normalized': 'extra'}), flush=True)).start()\n",
        encoding="utf-8",
    )
    ok_peer = tmp_path / "ok_peer_13.py"
    ok_peer.write_text(
        "import json, sys, time\n"
        "for idx, line in enumerate(sys.stdin):\n"
        "    if idx == 1:\n"
        "        time.sleep(0.10)\n"
        "    print(json.dumps({'ok': True, 'accepted': False, 'normalized': idx}), flush=True)\n",
        encoding="utf-8",
    )
    for label, extra_script in (("same_flush", extra_same_flush), ("delayed", extra_delayed)):
        pipe_ex = tmp_path / f"pipe_extra_{label}.yaml"
        pipe_ex.write_text(
            f"""pipeline_id: extra-{label}
name: Unsolicited Extra Reply {label}
mode: n_way_peer
nodes:
  - name: p_ok
    role: peer
    command: ["{sys.executable}", "{ok_peer}"]
    persistent: true
  - name: p_extra
    role: peer
    command: ["{sys.executable}", "{extra_script}"]
    persistent: true
inputs:
  - input_id: R1
    category: test
    title: Request 1
    payload_text: a
  - input_id: R2
    category: test
    title: Request 2
    payload_text: b
""",
            encoding="utf-8",
        )
        for policy in ("proven", "critical-seam", "any"):
            gate_ex = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=pipe_ex, fail_on=policy)
            assert gate_ex["gate_passed"] is False, f"{label}/{policy}: extra reply must fail gate"
            assert gate_ex["execution_error_count"] >= 1
            assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_ex)

    # 3. Callable exception messages containing lone surrogates must produce well-formed UTF-8 in all artifacts
    def raise_surrogate(inp):
        raise ValueError("boom \ud800 surrogate")

    rep_exc = ComposedOracleRunner(
        PipelineSpec(
            pipeline_id="exc-surrogate",
            name="Callable Exception Surrogate",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                PipelineNode(name="boom", role="peer", callable_fn=raise_surrogate),
            ],
            inputs=[ComposedInput.from_bytes("EX1", "t", "exc", b"x")],
        )
    ).run()
    assert rep_exc.error_count == 1
    rep_exc.rows[0].verdicts["boom"].err.encode("utf-8", errors="strict")
    _assert_artifacts_strict(rep_exc, tmp_path / "out_exc_surrogate")

    suite = load_suite("http-proxy-smuggling")
    sc_exc = verify_suite(suite, target_node=PipelineNode(name="boom-suite", role="decider", callable_fn=raise_surrogate))
    assert sc_exc.status == "ERROR"
    for r in sc_exc.results:
        r.detail.encode("utf-8", errors="strict")

    # 4. Request serialization parity: non-finite request metadata rejected identically in persistent & one-shot WITHOUT spawning
    spawn_sentinel = tmp_path / "should_not_spawn.txt"
    sentinel_worker = tmp_path / "sentinel_worker.py"
    sentinel_worker.write_text(
        f"import json, sys\n"
        f"open({str(spawn_sentinel)!r}, 'w').write('spawned')\n"
        f"for _ in sys.stdin:\n"
        f"    print(json.dumps({{'ok': True, 'accepted': False}}), flush=True)\n",
        encoding="utf-8",
    )
    bad_req_input = ComposedInput.from_bytes("INF1", "t", "bad meta", b"x", payload_meta={"limit": float("inf")})
    for persistent_flag in (True, False):
        spawn_sentinel.unlink(missing_ok=True)
        rep_req = ComposedOracleRunner(
            PipelineSpec(
                pipeline_id=f"bad-req-{persistent_flag}",
                name=f"Bad Req persistent={persistent_flag}",
                mode="n_way_peer",
                nodes=[
                    PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                    PipelineNode(name="w", role="peer", command=[sys.executable, str(sentinel_worker)], persistent=persistent_flag),
                ],
                inputs=[bad_req_input],
            )
        ).run()
        assert rep_req.error_count == 1
        assert rep_req.rows[0].verdict_kind == "CRASH_OR_ERROR"
        assert rep_req.rows[0].verdicts["w"].status == "CRASH"
        assert not spawn_sentinel.exists(), f"persistent={persistent_flag} spawned subprocess despite invalid request"

    # 5. Deeply nested JSON reply (RecursionError) handled consistently as controlled error in both persistent & one-shot
    deep_worker = tmp_path / "deep_nested_worker.py"
    deep_worker.write_text(
        "import sys\n"
        "nested = ('{\"a\":' * 2000) + '1' + ('}' * 2000)\n"
        "payload = '{\"ok\": true, \"accepted\": false, \"normalized\": ' + nested + '}\\n'\n"
        "for _ in sys.stdin:\n"
        "    sys.stdout.write(payload)\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    deep_statuses = {}
    for persistent_flag in (True, False):
        rep_deep = ComposedOracleRunner(
            PipelineSpec(
                pipeline_id=f"deep-{persistent_flag}",
                name=f"Deep Nested persistent={persistent_flag}",
                mode="n_way_peer",
                nodes=[
                    PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                    PipelineNode(name="deep", role="peer", command=[sys.executable, str(deep_worker)], persistent=persistent_flag),
                ],
                inputs=[ComposedInput.from_bytes("DEEP1", "t", "deep", b"x")],
            )
        ).run()
        assert rep_deep.error_count == 1
        assert rep_deep.rows[0].verdict_kind == "CRASH_OR_ERROR"
        st = rep_deep.rows[0].verdicts["deep"].status
        assert st in ("CRASH", "ERROR")
        deep_statuses[persistent_flag] = st
        _assert_artifacts_strict(rep_deep, tmp_path / f"out_deep_{persistent_flag}")
    assert deep_statuses[True] == deep_statuses[False]


def test_mid_write_unsolicited_reply_huge_int_overflow_and_unterminated_ndjson(tmp_path: Path) -> None:
    import re
    import shutil
    import subprocess
    from catdog.compose import (
        ComposedInput,
        ComposedOracleRunner,
        PipelineSpec,
        write_composed_artifacts,
    )

    repo = tmp_path / "run14_edge_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    node_bin = shutil.which("node")
    node_strict_check = (
        "const obj = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "function check(v) {"
        "  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('non-finite number'); }"
        "  else if (typeof v === 'string') { if (!v.isWellFormed()) throw new Error('ill-formed surrogate string'); }"
        "  else if (Array.isArray(v)) { v.forEach(check); }"
        "  else if (v && typeof v === 'object') {"
        "    for (const [k, val] of Object.entries(v)) {"
        "      if (!k.isWellFormed()) throw new Error('ill-formed surrogate key');"
        "      check(val);"
        "    }"
        "  }"
        "}"
        "check(obj);"
    )

    # 1. Mid-write unsolicited stdout reply (emitted after reading only 4KB of a 524KB request) must fail CI & suite
    mid_write_worker = tmp_path / "mid_write_unsolicited.py"
    mid_write_worker.write_text(
        "import json, os, sys, time\n"
        "first = sys.stdin.buffer.readline()\n"
        "req1 = json.loads(first)\n"
        "acc1 = req1.get('input_id') == 'CASE-1'\n"
        "sys.stdout.buffer.write((json.dumps({'ok': True, 'accepted': acc1}) + '\\n').encode())\n"
        "sys.stdout.buffer.flush()\n"
        "os.read(0, 4096)\n"
        "sys.stdout.buffer.write((json.dumps({'ok': True, 'accepted': False}) + '\\n').encode())\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(0.2)\n"
        "while os.read(0, 65536):\n"
        "    pass\n",
        encoding="utf-8",
    )
    two_case_suite_path = tmp_path / "two_case_mid_write.json"
    two_case_suite_path.write_text(
        json.dumps(
            {
                "suite_id": "two-case-mid-write",
                "version": "1.0",
                "title": "Two Case Mid-Write Framing Test",
                "layer": "L1_EDGE",
                "spec_refs": ["RFC 9112"],
                "description": "Verifies unsolicited reply during large request write fails conformance.",
                "cases": [
                    {
                        "case_id": "CASE-1",
                        "category": "baseline",
                        "title": "Valid request",
                        "spec_ref": "RFC 9112",
                        "severity": "info",
                        "expected_decision": "ACCEPT",
                        "payload_text": "a",
                        "meta": {},
                        "rationale": "baseline",
                    },
                    {
                        "case_id": "CASE-2",
                        "category": "framing",
                        "title": "Large request triggering mid-write unsolicited reply",
                        "spec_ref": "RFC 9112",
                        "severity": "high",
                        "expected_decision": "REJECT",
                        "payload_text": "B" * 400_000,
                        "meta": {},
                        "rationale": "large request",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    two_suite = load_suite(suite_path=two_case_suite_path)
    sc_mw = verify_suite(
        two_suite,
        target_node=PipelineNode(
            name="mid-write-bad",
            role="decider",
            command=[sys.executable, str(mid_write_worker)],
            persistent=True,
            timeout=2.0,
        ),
    )
    assert sc_mw.status == "ERROR"
    assert sc_mw.conformant is False
    assert sc_mw.passed_cases == 0
    assert sc_mw.error_cases == 2

    ok_large_peer = tmp_path / "ok_large_peer.py"
    ok_large_peer.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    acc = req.get('input_id') == 'CASE-1'\n"
        "    print(json.dumps({'ok': True, 'accepted': acc}), flush=True)\n",
        encoding="utf-8",
    )
    mw_pipe = tmp_path / "mid_write_pipe.yaml"
    mw_pipe.write_text(
        f"""pipeline_id: mid-write-pipe
name: Mid-Write Unsolicited Reply
mode: n_way_peer
nodes:
  - name: p_ok
    role: peer
    command: ["{sys.executable}", "{ok_large_peer}"]
    persistent: true
    timeout: 2.0
  - name: p_bad
    role: peer
    command: ["{sys.executable}", "{mid_write_worker}"]
    persistent: true
    timeout: 2.0
inputs:
  - input_id: CASE-1
    category: test
    title: Request 1
    payload_text: a
  - input_id: CASE-2
    category: test
    title: Request 2
    payload_text: {"B" * 400_000}
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_mw = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=mw_pipe, fail_on=policy)
        assert gate_mw["gate_passed"] is False, f"mid-write unsolicited reply passed under {policy}"
        assert gate_mw["dynamic_checks_executed"] == 0
        assert gate_mw["execution_error_count"] == 2
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_mw)

    # 2. Huge 401-digit integers (both positive and negative) rejected across callable, persistent, and one-shot
    # and exported JSON passes recursive Node.js Number.isFinite() + isWellFormed() checks.
    for sign_label, huge_int_str in (("pos", "1" + "0" * 400), ("neg", "-" + "1" + "0" * 400)):
        huge_val = int(huge_int_str)
        huge_worker = tmp_path / f"huge_int_{sign_label}.py"
        huge_worker.write_text(
            f"import sys\n"
            f"for _ in sys.stdin:\n"
            f"    sys.stdout.write('{{\"ok\": true, \"accepted\": false, \"n\": {huge_int_str}}}\\n')\n"
            f"    sys.stdout.flush()\n",
            encoding="utf-8",
        )
        modes = [
            ("callable", PipelineNode(name="huge", role="peer", callable_fn=lambda i, v=huge_val: {"ok": True, "accepted": False, "n": v})),
            ("persistent", PipelineNode(name="huge", role="peer", command=[sys.executable, str(huge_worker)], persistent=True)),
            ("oneshot", PipelineNode(name="huge", role="peer", command=[sys.executable, str(huge_worker)], persistent=False)),
        ]
        for mode_label, bad_node in modes:
            rep_hi = ComposedOracleRunner(
                PipelineSpec(
                    pipeline_id=f"huge-{sign_label}-{mode_label}",
                    name=f"Huge Int {sign_label} {mode_label}",
                    mode="n_way_peer",
                    nodes=[
                        PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                        bad_node,
                    ],
                    inputs=[ComposedInput.from_bytes("HI1", "t", "huge int", b"x")],
                )
            ).run()
            assert rep_hi.error_count == 1, f"{sign_label}/{mode_label}: expected error_count=1"
            assert rep_hi.rows[0].verdict_kind == "CRASH_OR_ERROR"
            assert rep_hi.rows[0].verdicts["huge"].raw == {}

            out_dir = tmp_path / f"out_huge_{sign_label}_{mode_label}"
            artifacts = write_composed_artifacts(rep_hi, out_dir)
            matrix_text = Path(artifacts["composed_matrix_json"]).read_text(encoding="utf-8")
            html_text = Path(artifacts["composed_dashboard_html"]).read_text(encoding="utf-8")
            m = re.search(r'<script type="application/json" id="catdog-composed-data">(.*?)</script>', html_text, re.S)
            assert m is not None
            embedded_text = m.group(1)
            if node_bin:
                for kind, txt in (("matrix", matrix_text), ("html", embedded_text)):
                    p = subprocess.run([node_bin, "-e", node_strict_check], input=txt.encode("utf-8"), capture_output=True, check=False)
                    assert p.returncode == 0, f"{sign_label}/{mode_label}/{kind} failed strict Node check: {p.stderr.decode()}"

    # 3. Unterminated persistent NDJSON reply (valid JSON object followed by EOF without newline) must fail all 3 policies
    unterminated_worker = tmp_path / "unterminated_ndjson.py"
    unterminated_worker.write_text(
        "import sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write('{\"ok\": true, \"accepted\": false}')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )
    unterm_pipe = tmp_path / "unterminated_pipe.yaml"
    unterm_pipe.write_text(
        f"""pipeline_id: unterm-ndjson
name: Unterminated Persistent NDJSON
mode: n_way_peer
nodes:
  - name: p_ok
    role: peer
    command: ["{sys.executable}", "{ok_large_peer}"]
    persistent: true
  - name: p_unterm
    role: peer
    command: ["{sys.executable}", "{unterminated_worker}"]
    persistent: true
inputs:
  - input_id: U1
    category: test
    title: Unterminated reply
    payload_text: x
""",
        encoding="utf-8",
    )
    for policy in ("proven", "critical-seam", "any"):
        gate_u = run_ci_gate(repo, changed_files=["app.py"], pipeline_spec=unterm_pipe, fail_on=policy)
        assert gate_u["gate_passed"] is False, f"unterminated NDJSON passed under {policy}"
        assert gate_u["dynamic_checks_executed"] == 0
        assert gate_u["execution_error_count"] == 1
        assert "DYNAMIC CHECKS GREEN" not in render_pr_comment_markdown(gate_u)

    # 4. Mismatched echoed input_id in persistent reply is rejected as a protocol violation
    mismatch_worker = tmp_path / "mismatch_id_worker.py"
    mismatch_worker.write_text(
        "import json, sys\n"
        "for _ in sys.stdin:\n"
        "    print(json.dumps({'ok': True, 'accepted': False, 'input_id': 'STALE-ID'}), flush=True)\n",
        encoding="utf-8",
    )
    rep_mm = ComposedOracleRunner(
        PipelineSpec(
            pipeline_id="mismatch-id",
            name="Mismatched input_id",
            mode="n_way_peer",
            nodes=[
                PipelineNode(name="ok", role="peer", callable_fn=lambda i: {"ok": True, "accepted": False}),
                PipelineNode(name="mm", role="peer", command=[sys.executable, str(mismatch_worker)], persistent=True),
            ],
            inputs=[ComposedInput.from_bytes("EXPECTED-ID", "t", "mismatch", b"x")],
        )
    ).run()
    assert rep_mm.error_count == 1
    assert rep_mm.rows[0].verdict_kind == "CRASH_OR_ERROR"
    assert "mismatched reply input_id" in rep_mm.rows[0].verdicts["mm"].err
