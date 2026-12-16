"""Tests for CatDog v4.0 Cross-Repo Manifest Stack Analyzer (`catdog manifest` / `catdog_manifest_stack`)."""

from __future__ import annotations

import json
from pathlib import Path

from catdog.cli import main as cli_main
from catdog.manifest_stack import analyze_manifest_stack, render_manifest_stack_sarif
from catdog.mcp_server import CatDogMCPServer
from catdog.packet import lint_anti_slop


def test_manifest_parsers_all_ecosystems_and_graph_reachability(tmp_path: Path) -> None:
    # 1. Python pyproject.toml (ingress + router + agent/MCP + http_client connected through app hub)
    py_dir = tmp_path / "py_app"
    py_dir.mkdir()
    (py_dir / "pyproject.toml").write_text(
        '[project]\nname = "demo-api"\ndependencies = ["fastapi>=0.115", "uvicorn[standard]", "starlette", "fastmcp", "httpx"]\n',
        encoding="utf-8",
    )
    py_res = analyze_manifest_stack(py_dir, scan_sources=False)
    py_rules = {f["rule_id"] for f in py_res["cross_repo_seams"]}
    assert "BOUNDARY-INGRESS-ROUTER" in py_rules
    assert "BOUNDARY-AGENT-HTTP" in py_rules
    assert all(len(f["graph_path"]) >= 2 for f in py_res["cross_repo_seams"])

    # 2. npm package.json (router + webhook + queue)
    js_dir = tmp_path / "js_app"
    js_dir.mkdir()
    (js_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "webhook-ingestor",
                "dependencies": {
                    "fastify": "^5.0.0",
                    "@octokit/webhooks": "^13.0.0",
                    "bullmq": "^5.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    js_res = analyze_manifest_stack(js_dir, scan_sources=False)
    js_rules = {f["rule_id"] for f in js_res["cross_repo_seams"]}
    assert "BOUNDARY-WEBHOOK-QUEUE" in js_rules

    # 3. Rust Cargo.toml (axum + tower-http + jsonwebtoken disambiguated from npm jose)
    rs_dir = tmp_path / "rs_app"
    rs_dir.mkdir()
    (rs_dir / "Cargo.toml").write_text(
        '[package]\nname = "rust-api"\nversion = "0.1.0"\n'
        '[dependencies]\naxum = "0.8"\ntower-http = "0.6"\njsonwebtoken = "9"\n',
        encoding="utf-8",
    )
    rs_res = analyze_manifest_stack(rs_dir, scan_sources=False)
    rs_nodes = {n["canonical"]: n["ecosystem"] for n in rs_res["nodes"]}
    assert rs_nodes.get("jsonwebtoken") == "cargo"
    assert "jose" not in rs_nodes
    assert any(f["rule_id"] == "BOUNDARY-ROUTER-AUTH" for f in rs_res["cross_repo_seams"])

    # 4. Disconnected manifests in separate subprojects must NOT be falsely correlated!
    dis_dir = tmp_path / "disconnected_monorepo"
    (dis_dir / "svc_a").mkdir(parents=True)
    (dis_dir / "svc_b").mkdir(parents=True)
    (dis_dir / "svc_a" / "package.json").write_text(
        json.dumps({"name": "svc-a", "dependencies": {"express": "^5.0.0"}}),
        encoding="utf-8",
    )
    (dis_dir / "svc_b" / "package.json").write_text(
        json.dumps({"name": "svc-b", "dependencies": {"jose": "^5.0.0"}}),
        encoding="utf-8",
    )
    dis_res = analyze_manifest_stack(dis_dir, scan_sources=False)
    assert dis_res["cross_repo_seam_count"] == 0, "Disconnected packages in separate apps must not correlate"

    # 5. Docker Compose proxy -> auth edge
    dc_dir = tmp_path / "compose_app"
    dc_dir.mkdir()
    (dc_dir / "docker-compose.yml").write_text(
        "services:\n"
        "  edge:\n"
        "    image: traefik:v3.2\n"
        "    depends_on: [auth]\n"
        "  auth:\n"
        "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.6\n",
        encoding="utf-8",
    )
    dc_res = analyze_manifest_stack(dc_dir, scan_sources=False)
    assert dc_res["edge_count"] == 1
    assert any(n["canonical"] == "traefik" for n in dc_res["nodes"])
    assert any(n["canonical"] == "oauth2-proxy" for n in dc_res["nodes"])


def test_manifest_stack_source_correlation_cli_sarif_and_mcp(tmp_path: Path) -> None:
    # Build two minimal local checkouts with genuine v4.0 structural triggers:
    # 1) router with UNTRUSTED_FORWARDED_HEADER
    # 2) auth lib with EMPTY_HMAC_KEY_ACCEPTANCE
    repos_root = tmp_path / "deps"
    gin_repo = repos_root / "gin"
    jwt_repo = repos_root / "golang-jwt"
    gin_repo.mkdir(parents=True)
    jwt_repo.mkdir(parents=True)

    (gin_repo / "go.mod").write_text("module github.com/gin-gonic/gin\n", encoding="utf-8")
    (gin_repo / "client_ip.go").write_text(
        "package gin\nimport \"net/http\"\n"
        "func ExtractClientIP(r *http.Request) string {\n"
        "\tif xff := r.Header.Get(\"X-Forwarded-For\"); xff != \"\" {\n"
        "\t\treturn xff\n\t}\n"
        "\treturn r.RemoteAddr\n}\n",
        encoding="utf-8",
    )
    (jwt_repo / "go.mod").write_text("module github.com/golang-jwt/jwt/v5\n", encoding="utf-8")
    (jwt_repo / "hmac.go").write_text(
        "package jwt\nimport \"crypto/hmac\"\n"
        "func VerifySignature(signingString string, sig []byte, key []byte) bool {\n"
        "\thasher := hmac.New(sha256.New, key)\n"
        "\thasher.Write([]byte(signingString))\n"
        "\treturn hmac.Equal(sig, hasher.Sum(nil))\n"
        "}\n",
        encoding="utf-8",
    )

    app_dir = tmp_path / "svc"
    app_dir.mkdir()
    (app_dir / "go.mod").write_text(
        "module example.com/svc\nrequire (\n"
        "\tgithub.com/gin-gonic/gin v1.10.0\n"
        "\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n)\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    sarif_path = out_dir / "stack.sarif"
    rc = cli_main([
        "manifest",
        str(app_dir),
        "--search-dir",
        str(repos_root),
        "--out-dir",
        str(out_dir),
        "--sarif-out",
        str(sarif_path),
    ])
    assert rc == 0

    data = json.loads((out_dir / "manifest_stack.json").read_text(encoding="utf-8"))
    assert data["both_sides_signal_count"] >= 1
    assert data["total_correlated_hits"] >= 2
    seams = [s for s in data["cross_repo_seams"] if s["rule_id"] == "BOUNDARY-ROUTER-AUTH"]
    assert seams and seams[0]["correlation_status"] == "BOTH_SIDES_SIGNAL"
    assert all(h["title"] for h in seams[0]["correlated_hits"]), "hits must populate real `title` field"
    gens = {h["generator"] for h in seams[0]["correlated_hits"]}
    assert "UNTRUSTED_FORWARDED_HEADER" in gens
    assert "EMPTY_HMAC_KEY_ACCEPTANCE" in gens

    md_text = (out_dir / "MANIFEST_STACK_REPORT.md").read_text(encoding="utf-8")
    assert lint_anti_slop(md_text)["passed"] is True

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2

    srv = CatDogMCPServer(workspace_root=tmp_path)
    mcp_res = srv.call_tool(
        "catdog_manifest_stack",
        {
            "target_dir": str(app_dir),
            "search_dirs": [str(repos_root)],
            "scan_sources": True,
        },
    )
    assert mcp_res["both_sides_signal_count"] >= 1
    assert render_manifest_stack_sarif(mcp_res)["version"] == "2.1.0"
