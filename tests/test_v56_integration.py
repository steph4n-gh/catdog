"""End-to-end integration tests for CatDog v5.6.0 CLI subcommands and MCP tools."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from catdog.cli import main as cli_main
from catdog.mcp_server import TOOLS, CatDogMCPServer


class _SimpleHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/admin") or ".." in self.path or "%2e" in self.path.lower():
            self.send_response(403)
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"forbidden")
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def _start_ephemeral_http() -> tuple[HTTPServer, str]:
    srv = HTTPServer(("127.0.0.1", 0), _SimpleHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    return srv, f"http://{host}:{port}"


def test_v56_cli_route_diff_mcp_audit_and_replay(tmp_path: Path, capsys: Any) -> None:
    # 1. route-diff CLI (ingress vs app -> discrepancy exit 1)
    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        """
server {
    location /admin/ {
        auth_request /_auth;
        proxy_pass http://app:8080;
    }
    location / {
        proxy_pass http://app:8080;
    }
}
""",
        encoding="utf-8",
    )
    app_py = tmp_path / "app.py"
    app_py.write_text(
        """
@app.get("/admin")
def admin_root():
    return "secret"

@app.get("/health")
def health():
    return "ok"
""",
        encoding="utf-8",
    )
    rd_out = tmp_path / "route_diff_out"
    rc = cli_main(
        [
            "route-diff",
            "--ingress",
            str(nginx_conf),
            "--app",
            str(app_py),
            "--out-dir",
            str(rd_out),
            "--json",
        ]
    )
    assert rc == 1
    rd_payload = json.loads(capsys.readouterr().out)
    assert rd_payload["status"] == "DISCREPANCY_FOUND"
    assert rd_payload["discrepancy_count"] >= 1
    assert (rd_out / "route_diff.json").exists()
    assert (rd_out / "ROUTE_DIFF.md").exists()

    # 2. route-diff CLI policy diff (--policy-a vs --policy-b)
    pol_a = tmp_path / "pol_a.json"
    pol_b = tmp_path / "pol_b.json"
    pol_a.write_text(
        json.dumps(
            {
                "rules": [
                    {"effect": "allow", "role": "admin", "action": "delete", "resource": "user"},
                ]
            }
        ),
        encoding="utf-8",
    )
    pol_b.write_text(
        json.dumps(
            {
                "rules": [
                    {"effect": "allow", "role": "admin", "action": "delete", "resource": "user"},
                    {"effect": "allow", "role": "guest", "action": "delete", "resource": "user"},
                ]
            }
        ),
        encoding="utf-8",
    )
    rc_pol = cli_main(["route-diff", "--policy-a", str(pol_a), "--policy-b", str(pol_b), "--json"])
    assert rc_pol == 1
    pol_payload = json.loads(capsys.readouterr().out)
    assert pol_payload["status"] == "SAT_DIVERGENT"
    assert pol_payload["divergence_count"] >= 1

    # 3. mcp-audit CLI against CatDog's OWN MCP server (stdio) -> PASS (exit 0)
    ws = tmp_path / "ws"
    ws.mkdir()
    audit_out = tmp_path / "mcp_audit_out"
    rc_mcp = cli_main(
        [
            "mcp-audit",
            "--mcp-cmd",
            f"{sys.executable} -m catdog.mcp_server --workspace-root {ws}",
            "--timeout",
            "10",
            "--out-dir",
            str(audit_out),
            "--json",
        ]
    )
    assert rc_mcp == 0
    mcp_payload = json.loads(capsys.readouterr().out)
    assert mcp_payload["failed_count"] == 0
    assert "catdog_route_diff" in mcp_payload["tools_discovered"]
    assert "catdog_replay" in mcp_payload["tools_discovered"]
    assert (audit_out / "mcp_audit_report.json").exists()

    # 4. live-check --self-check vulnerable + replay CLI
    live_out = tmp_path / "live_out"
    rc_live = cli_main(
        [
            "live-check",
            "--self-check",
            "vulnerable",
            "--out-dir",
            str(live_out),
            "--json",
        ]
    )
    assert rc_live == 1
    _ = json.loads(capsys.readouterr().out)
    rep_json = live_out / "live_check_report.json"
    assert rep_json.exists()

    replay_out = tmp_path / "replay_cli_out"
    rc_rep = cli_main(["replay", str(rep_json), "--out-dir", str(replay_out), "--json"])
    assert rc_rep == 0
    rep_meta = json.loads(capsys.readouterr().out)
    assert rep_meta["generated_count"] >= 1
    assert Path(rep_meta["index_md"]).exists()


def test_v56_mcp_server_21_tools_confinement_and_exec_gates(tmp_path: Path) -> None:
    tool_names = {t["name"] for t in TOOLS}
    assert len(TOOLS) == 21
    assert {
        "catdog_http_live_check",
        "catdog_mcp_audit",
        "catdog_route_diff",
        "catdog_replay",
    }.issubset(tool_names)

    ws = tmp_path / "confined"
    ws.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")

    # Default safe server (allow_exec=False)
    safe_srv = CatDogMCPServer(workspace_root=ws, allow_exec=False)

    # Network / exec tools must refuse when allow_exec=False
    for tool_name, arguments in [
        ("catdog_http_live_check", {"target_url": "http://127.0.0.1:9"}),
        ("catdog_mcp_audit", {"mcp_cmd": "echo hi"}),
        ("catdog_verify_suite", {"suite": "http-proxy-smuggling", "http_url": "http://127.0.0.1:9"}),
    ]:
        resp = safe_srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
        )
        assert resp is not None
        assert resp["result"]["isError"] is True
        err_obj = json.loads(resp["result"]["content"][0]["text"])
        assert "--allow-exec" in err_obj["err"]

    # Path escape blocked on catdog_replay and catdog_route_diff
    for tool_name, arguments in [
        ("catdog_replay", {"report_json": str(outside), "out_dir": "replays"}),
        ("catdog_route_diff", {"policy_a": str(outside), "policy_b": str(outside)}),
    ]:
        resp = safe_srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}}
        )
        assert resp is not None
        assert resp["result"]["isError"] is True
        assert "escapes --workspace-root" in resp["result"]["content"][0]["text"]

    # Static route_diff and replay work inside confined workspace WITHOUT allow_exec
    ing = ws / "nginx.conf"
    ing.write_text(
        "server {\n"
        "    location /admin/ {\n"
        "        auth_request /_a;\n"
        "        proxy_pass http://b;\n"
        "    }\n"
        "    location / {\n"
        "        proxy_pass http://b;\n"
        "    }\n"
        "}\n"
    )
    app = ws / "app.py"
    app.write_text('@app.get("/admin")\ndef adm(): return 1\n')
    rd_resp = safe_srv.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "catdog_route_diff",
                "arguments": {"ingress_path": "nginx.conf", "app_path": "app.py", "out_dir": "rd_out"},
            },
        }
    )
    assert rd_resp is not None and rd_resp["result"]["isError"] is False
    rd_data = json.loads(rd_resp["result"]["content"][0]["text"])
    assert rd_data["status"] == "DISCREPANCY_FOUND"
    assert rd_data["discrepancy_count"] >= 1

    # verify_http on catdog_route_diff still requires allow_exec
    rd_live_blocked = safe_srv.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "catdog_route_diff",
                "arguments": {"ingress_path": "nginx.conf", "app_path": "app.py", "verify_http": "http://127.0.0.1:9"},
            },
        }
    )
    assert rd_live_blocked is not None and rd_live_blocked["result"]["isError"] is True
    assert "--allow-exec" in rd_live_blocked["result"]["content"][0]["text"]

    # Replay inside workspace succeeds without allow_exec
    rep_file = ws / "sample_report.json"
    rep_file.write_text(
        json.dumps(
            {
                "laws_run": ["FIRST_VS_LAST_DUPLICATE_KEY"],
                "target": "demo",
                "findings": [
                    {
                        "law_id": "FIRST_VS_LAST_DUPLICATE_KEY",
                        "passed": False,
                        "detail": "dup key",
                        "minimized_witness": {"k": "v"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    replay_resp = safe_srv.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "catdog_replay", "arguments": {"report_json": "sample_report.json", "out_dir": "replays"}},
        }
    )
    assert replay_resp is not None and replay_resp["result"]["isError"] is False
    rep_data = json.loads(replay_resp["result"]["content"][0]["text"])
    assert rep_data["generated_count"] == 1

    # Positive control with allow_exec=True against ephemeral loopback HTTP server
    srv, url = _start_ephemeral_http()
    try:
        exec_srv = CatDogMCPServer(workspace_root=ws, allow_exec=True)
        http_resp = exec_srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "catdog_http_live_check",
                    "arguments": {
                        "target_url": url,
                        "laws": ["CANONICAL_ROUNDTRIP_PATH_URL"],
                        "out_dir": "http_out",
                    },
                },
            }
        )
        assert http_resp is not None and http_resp["result"]["isError"] is False
        http_data = json.loads(http_resp["result"]["content"][0]["text"])
        assert http_data["mode"] == "http_live"
    finally:
        srv.shutdown()
        srv.server_close()
