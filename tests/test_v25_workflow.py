"""Wave 3 live verification tests: Production Stack Auto-Discovery (`catdog init`), 6 Public Conformance Suites (`catdog verify`), and Zero-Noise PR CI Gate + SARIF 2.1.0 (`catdog ci`)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import yaml

from catdog.ci_gate import run_ci_gate
from catdog.compose import ComposedInput, PipelineNode
from catdog.init_stack import discover_stack, init_project_stack
from catdog.packet import lint_anti_slop
from catdog.suites import list_suites, load_suite, verify_suite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_init_stack_multi_service_fixture(tmp_path: Path):
    # 1. Synthetic realistic enterprise stack (docker-compose + K8s Ingress/AuthorizationPolicy + go.mod + package.json)
    proj = tmp_path / "enterprise_stack"
    (proj / "deploy" / "k8s").mkdir(parents=True)
    (proj / "docker-compose.yml").write_text(
        yaml.safe_dump({
            "services": {
                "edge": {"image": "envoyproxy/envoy:v1.31"},
                "idp": {"image": "quay.io/keycloak/keycloak:26.0"},
                "policy": {"image": "openpolicyagent/opa:0.68"},
                "secrets": {"image": "ghcr.io/openbao/openbao:2.1"},
                "cache": {"image": "redis:7-alpine"},
            }
        })
    )
    (proj / "deploy" / "k8s" / "ingress.yaml").write_text(
        "apiVersion: networking.k8s.io/v1\n"
        "kind: Ingress\n"
        "metadata:\n  name: api-edge\n"
        "spec:\n  ingressClassName: nginx\n"
        "---\n"
        "apiVersion: security.istio.io/v1\n"
        "kind: AuthorizationPolicy\n"
        "metadata:\n  name: mesh-authz\n"
        "spec:\n  action: ALLOW\n"
    )
    (proj / "go.mod").write_text(
        "module example.com/stack\n\nrequire (\n\tgithub.com/tetratelabs/wazero v1.8.0\n\tgithub.com/sigstore/cosign/v2 v2.4.0\n)\n"
    )
    (proj / "package.json").write_text(
        json.dumps({"name": "mcp-gateway", "dependencies": {"@modelcontextprotocol/sdk": "^1.0.0", "express": "^4.19.0"}})
    )

    out_dir = tmp_path / "init_out"
    res = init_project_stack(proj, out_dir=out_dir, write_workflow=True)
    comp_ids = {c["component_id"] for c in res["components"]}
    assert {"envoy", "keycloak", "opa", "openbao", "nginx", "wazero", "cosign", "mcp-sdk", "web-node"} <= comp_ids
    assert res["risk_edge_count"] >= 5
    assert {"http-proxy-smuggling", "oidc-saml-authn", "rls-authz-metamorphic", "oci-supply-chain", "wasi-sandbox", "mcp-server"} <= set(res["recommended_suites"])
    assert Path(res["artifacts"]["catdog_stack_yaml"]).exists()
    assert Path(res["artifacts"]["stack_discovery_md"]).exists()
    assert Path(res["artifacts"]["github_workflow_yml"]).exists()
    assert lint_anti_slop(Path(res["artifacts"]["stack_discovery_md"]).read_text())["passed"]


def test_all_six_public_conformance_suites_self_check_and_negative_catch(tmp_path: Path):
    reg = list_suites()
    assert len(reg) == 6
    expected_ids = {
        "http-proxy-smuggling",
        "oci-supply-chain",
        "wasi-sandbox",
        "mcp-server",
        "oidc-saml-authn",
        "rls-authz-metamorphic",
    }
    assert {s["suite_id"] for s in reg} == expected_ids

    # 1. Every suite passes --self-check at 100% AND fails loudly against a naive allow-all buggy target!
    buggy_allow_all = PipelineNode(
        name="buggy-allow-all",
        role="decider",
        language="python",
        callable_fn=lambda inp: {"ok": True, "accepted": True, "dangerous": False},
    )
    for entry in reg:
        sid = entry["suite_id"]
        suite = load_suite(f"{sid}@1.0")
        assert len(suite.cases) >= 10

        sc_pass = verify_suite(suite, self_check=True, out_dir=tmp_path / f"sc_{sid}")
        assert sc_pass.conformant is True, f"Suite {sid} failed self-check: {[r for r in sc_pass.results if not r.passed]}"
        assert sc_pass.score_pct == 100.0
        md = (tmp_path / f"sc_{sid}" / "CONFORMANCE_REPORT.md").read_text()
        assert lint_anti_slop(md)["passed"]
        assert "<!doctype html>" in (tmp_path / f"sc_{sid}" / "conformance_scorecard.html").read_text()

        sc_fail = verify_suite(suite, target_node=buggy_allow_all)
        assert sc_fail.conformant is False
        assert sc_fail.failed_cases >= 8, f"Suite {sid} should catch >=8 failures on allow-all node"

    # 2. Custom --suite-path loading
    custom_path = tmp_path / "custom_suite.json"
    custom_path.write_text(
        json.dumps({
            "suite_id": "custom-smoke",
            "version": "0.1",
            "title": "Custom Smoke Suite",
            "layer": "L6_DATA_APP",
            "cases": [
                {"case_id": "C1", "title": "reject evil", "expected_decision": "REJECT", "payload_text": "evil"},
                {"case_id": "C2", "title": "accept good", "expected_decision": "ACCEPT", "payload_text": "good"},
            ],
        })
    )
    custom_suite = load_suite(suite_path=custom_path)
    good_node = PipelineNode(
        name="custom-strict",
        role="decider",
        language="python",
        callable_fn=lambda inp: {"ok": True, "accepted": inp.raw_bytes() == b"good"},
    )
    sc_custom = verify_suite(custom_suite, target_node=good_node)
    assert sc_custom.conformant is True and sc_custom.passed_cases == 2


def test_zero_noise_pr_ci_gate_sarif_210_and_proven_blocking(tmp_path: Path):
    # Create a miniature git repository with a commit and a PR branch adding a sibling parity gap
    repo = tmp_path / "sample_pr_repo"
    (repo / "auth").mkdir(parents=True)
    (repo / "auth" / "oidc.go").write_text(
        "package auth\n"
        "type OIDC struct{}\n"
        "func (p *OIDC) AuthorizeSign(token string) error {\n"
        "    if !p.checkDomain(token) || p.DisableRenewal { return errDenied }\n"
        "    if !p.checkAudience(token) { return errDenied }\n"
        "    return ca.SignCertificate(token)\n"
        "}\n"
    )
    (repo / "auth" / "jwk.go").write_text(
        "package auth\n"
        "type JWK struct{}\n"
        "func (p *JWK) AuthorizeSign(token string) error {\n"
        "    if !p.checkDomain(token) || p.DisableRenewal { return errDenied }\n"
        "    if !p.checkAudience(token) { return errDenied }\n"
        "    return ca.SignCertificate(token)\n"
        "}\n"
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@catdog.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "CatDog CI"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)

    # PR branch adds a new provisioner missing guards (static advisory seam, NOT yet dynamically proven)
    subprocess.run(["git", "checkout", "-b", "pr-add-x5c"], cwd=repo, check=True, capture_output=True)
    (repo / "auth" / "x5c.go").write_text(
        "package auth\n"
        "type X5C struct{}\n"
        "func (p *X5C) AuthorizeSign(token string) error {\n"
        "    _ = token\n"
        "    return ca.SignCertificate(token)\n"
        "}\n"
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "add x5c provisioner"], cwd=repo, check=True, capture_output=True)

    # 1. Advisory mode (`fail_on="proven"` with no target worker): static parity seam is reported
    #    in SARIF & PR_COMMENT, and gate honestly reports `gate_mode="advisory_only"` (`exit_code == 0`).
    out_pass = tmp_path / "ci_pass"
    res_pass = run_ci_gate(
        repo,
        base_ref="main",
        fail_on="proven",
        out_dir=out_pass,
    )
    assert res_pass["changed_files"] == ["auth/x5c.go"]
    assert res_pass["advisory_count"] >= 1
    assert res_pass["proven_count"] == 0
    assert res_pass["gate_mode"] == "advisory_only"
    assert res_pass["dynamic_checks_executed"] == 0
    assert res_pass["gate_passed"] is True
    assert res_pass["exit_code"] == 0

    sarif = json.loads(Path(res_pass["artifacts"]["sarif"]).read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert len(sarif["runs"][0]["results"]) >= 1
    assert all(r["level"] in ("warning", "note") for r in sarif["runs"][0]["results"])
    assert lint_anti_slop(Path(res_pass["artifacts"]["pr_comment_md"]).read_text())["passed"]

    # 2. Strict mode (`fail_on="critical-seam"`): blocks when a critical static seam is introduced
    res_strict = run_ci_gate(repo, base_ref="main", fail_on="critical-seam")
    assert res_strict["gate_passed"] is False and res_strict["exit_code"] == 1

    # 3. Dynamic proven failure (`fail_on="proven"` + buggy target failing conformance suite):
    #    MUST block with exit_code == 1 and emit SARIF `level == "error"`!
    out_fail = tmp_path / "ci_fail"
    buggy_node = PipelineNode(
        name="buggy-x5c",
        role="decider",
        language="go",
        callable_fn=lambda inp: {"ok": True, "accepted": True},
    )
    res_fail = run_ci_gate(
        repo,
        base_ref="main",
        suite="oidc-saml-authn",
        suite_target_node=buggy_node,
        fail_on="proven",
        out_dir=out_fail,
    )
    assert res_fail["proven_count"] >= 8
    assert res_fail["gate_passed"] is False
    assert res_fail["exit_code"] == 1
    sarif_fail = json.loads(Path(res_fail["artifacts"]["sarif"]).read_text())
    assert any(r["level"] == "error" for r in sarif_fail["runs"][0]["results"])
    assert lint_anti_slop(Path(res_fail["artifacts"]["pr_comment_md"]).read_text())["passed"]


def test_mcp_server_v2_and_cli_v25_subcommands(tmp_path: Path):
    from catdog import __version__
    from catdog.cli import main as cli_main
    from catdog.mcp_server import CatDogMCPServer

    # 1. MCP Server v2 exposes all 14 tools and enforces workspace confinement
    srv = CatDogMCPServer(workspace_root=REPO_ROOT)
    init_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["version"] == __version__

    list_resp = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    expected_tools = {
        "catdog_scan",
        "catdog_parity",
        "catdog_diff",
        "catdog_compose",
        "catdog_fuzz",
        "catdog_stateful",
        "catdog_verify_suite",
        "catdog_init_stack",
        "catdog_ci_gate",
        "catdog_synth_harness",
        "catdog_mutate",
        "catdog_falsify",
        "catdog_audit",
    }
    assert expected_tools <= tool_names

    # Live MCP tool calls: verify_suite, parity, mutate (new url/tar/http/xml formats), stateful
    v_resp = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "catdog_verify_suite", "arguments": {"suite": "mcp-server", "self_check": True}},
    })
    assert not v_resp["result"]["isError"]
    v_data = json.loads(v_resp["result"]["content"][0]["text"])
    assert v_data["conformant"] is True and v_data["passed_cases"] == 10

    m_resp = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "catdog_mutate",
            "arguments": {"format": "url", "op": "backslash_authority", "hex": b"https://allowed.example/api".hex()},
        },
    })
    assert not m_resp["result"]["isError"]
    assert b"\\@" in bytes.fromhex(json.loads(m_resp["result"]["content"][0]["text"])["hex"])

    p_resp = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "catdog_parity", "arguments": {"target_dir": str(REPO_ROOT / "fixtures" / "calibration"), "include_tests": True}},
    })
    assert not p_resp["result"]["isError"]

    # Workspace confinement blocks escaping paths on new v2.5 tools
    esc = srv.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "catdog_init_stack", "arguments": {"project_dir": "/etc"}},
    })
    assert esc["result"]["isError"] is True

    # 2. CLI smoke tests for all new v2.5 subcommands
    assert cli_main(["verify", "--list"]) == 0
    assert cli_main(["verify", "--suite", "wasi-sandbox", "--self-check", "--out-dir", str(tmp_path / "cli_verify")]) == 0
    assert (tmp_path / "cli_verify" / "conformance_scorecard.json").exists()

    assert cli_main(["stateful", "--mode", "self-check", "--rounds", "40", "--out-dir", str(tmp_path / "cli_stateful")]) == 0
    assert (tmp_path / "cli_stateful" / "STATEFUL_REPORT.md").exists()

    assert cli_main(["init", str(REPO_ROOT / "fixtures" / "calibration"), "--out-dir", str(tmp_path / "cli_init")]) == 0
    assert (tmp_path / "cli_init" / "catdog-stack.yaml").exists()

    assert cli_main(["synth", str(REPO_ROOT / "fixtures" / "calibration"), "--out-dir", str(tmp_path / "cli_synth")]) == 0
    assert (tmp_path / "cli_synth" / "catdog-pipeline.yaml").exists()

    assert cli_main([
        "ci",
        str(REPO_ROOT / "fixtures" / "calibration"),
        "--include-tests",
        "--suite",
        "oci-supply-chain",
        "--self-check",
        "--out-dir",
        str(tmp_path / "cli_ci"),
        "--fail-on",
        "proven",
    ]) == 0
    assert (tmp_path / "cli_ci" / "catdog.sarif").exists()
    assert (tmp_path / "cli_ci" / "PR_COMMENT.md").exists()
