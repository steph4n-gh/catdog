"""Tests for Sprint 2 (`catdog/route_diff.py`): Z3 Ingress-vs-App Route & Policy Differential Solver."""

from __future__ import annotations

import posixpath
import socket
import threading
from pathlib import Path
from urllib.parse import unquote

import pytest

from catdog.route_diff import (
    parse_app_routes,
    parse_ingress_config,
    render_route_diff_markdown,
    solve_policy_diff,
    solve_route_diff,
    verify_route_diff_live,
    write_route_diff_artifacts,
)


def _start_raw_http_server(mode: str) -> tuple[str, threading.Event, threading.Thread]:
    """Start a minimal local loopback TCP HTTP/1.1 server simulating vulnerable vs hardened proxy+backend."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(8)
    srv.settimeout(0.1)
    stop = threading.Event()

    def _serve() -> None:
        try:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    raw = conn.recv(4096).decode("latin-1", errors="replace")
                    first = raw.split("\r\n", 1)[0]
                    parts = first.split()
                    req_path = parts[1] if len(parts) >= 2 else "/"

                    if mode == "vulnerable":
                        # Decider denies raw `/admin` prefix, allows `/public` without dot/percent normalization
                        if req_path.startswith("/admin"):
                            resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied"
                        else:
                            # Backend decodes percent-encoding & normalizes dot segments
                            norm = posixpath.normpath(unquote(req_path))
                            if norm == "/admin" or norm.startswith("/admin/"):
                                resp = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nadmin-data"
                            else:
                                resp = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npublic"
                    else:
                        # Hardened proxy normalizes and decodes BEFORE evaluating `/admin` deny
                        norm = posixpath.normpath(unquote(req_path))
                        if norm == "/admin" or norm.startswith("/admin/"):
                            resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied"
                        else:
                            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npublic"
                    conn.sendall(resp)
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return f"http://127.0.0.1:{port}", stop, t


def test_nginx_vs_app_route_diff_detects_traversal_trailing_slash_and_encoded_desync(tmp_path: Path) -> None:
    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        """
server {
    location /public {
        proxy_pass http://app_backend;
    }
    location /admin {
        deny all;
    }
}
""",
        encoding="utf-8",
    )
    app_py = tmp_path / "app.py"
    app_py.write_text(
        """
@app.get("/admin")
def admin_panel():
    return "secret"

@app.get("/public-admin")
def public_admin_panel():
    return "secret-2"
""",
        encoding="utf-8",
    )

    dec_rules = parse_ingress_config(nginx_conf)
    exec_rules = parse_app_routes(app_py)
    rep = solve_route_diff(dec_rules, exec_rules, decider_source="nginx.conf", executor_source="app.py")

    assert rep.status == "DISCREPANCY_FOUND"
    classes = {f.discrepancy_class for f in rep.findings}
    assert "missing_trailing_slash_prefix_shadow" in classes
    assert "dot_segment_traversal" in classes
    assert "encoded_slash_or_dot_desync" in classes
    assert any(f.raw_path == "/public/../admin" for f in rep.findings)
    assert any(f.raw_path == "/public/%2e%2e/admin" for f in rep.findings)
    assert any(f.raw_path.startswith("/public-admin") for f in rep.findings)

    # Hardened Nginx (trailing slash + URI normalization via proxy_pass with path) yields ALIGNED_UNSAT
    hardened_nginx = tmp_path / "nginx_hardened.conf"
    hardened_nginx.write_text(
        """
server {
    location /public/ {
        proxy_pass http://app_backend/public/;
    }
    location /admin {
        deny all;
    }
    location /public-admin {
        deny all;
    }
}
""",
        encoding="utf-8",
    )
    rep_safe = solve_route_diff(parse_ingress_config(hardened_nginx), exec_rules)
    assert rep_safe.status == "ALIGNED_UNSAT"
    assert rep_safe.discrepancy_count == 0


def test_caddy_k8s_case_matrix_and_method_discrepancies(tmp_path: Path) -> None:
    # 1. Caddyfile + Kubernetes Ingress parsing
    caddy = tmp_path / "Caddyfile"
    caddy.write_text(
        """
:8080 {
    handle /public* {
        reverse_proxy backend:9000
    }
    handle /admin* {
        respond 403
    }
}
""",
        encoding="utf-8",
    )
    caddy_rules = parse_ingress_config(caddy)
    assert len(caddy_rules) == 2
    assert any(r.path == "/admin" and r.action == "deny" for r in caddy_rules)

    k8s_ing = tmp_path / "ingress.yaml"
    k8s_ing.write_text(
        """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: demo-ingress
spec:
  rules:
    - host: app.example.invalid
      http:
        paths:
          - path: /public
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
""",
        encoding="utf-8",
    )
    k8s_rules = parse_ingress_config(k8s_ing)
    assert len(k8s_rules) == 1 and k8s_rules[0].host == "app.example.invalid"

    # 2. Case sensitivity, matrix param, and method filter discrepancies
    dec_yaml = """
routes:
  - path: /admin
    match_type: exact
    action: deny
    methods: ["GET", "POST"]
    case_sensitive: true
    strips_matrix_params: false
"""
    exec_yaml = """
routes:
  - path: /admin
    match_type: prefix
    action: protected
    methods: ["GET", "POST", "DELETE"]
    case_sensitive: false
    strips_matrix_params: true
"""
    rep = solve_route_diff(parse_ingress_config(dec_yaml, kind="yaml"), parse_app_routes(exec_yaml))
    classes = {f.discrepancy_class for f in rep.findings}
    assert {"case_sensitivity_mismatch", "matrix_or_semicolon_param_desync", "method_filter_or_override_gap"} <= classes
    assert any(f.method == "DELETE" for f in rep.findings)


def test_z3_policy_diff_divergent_and_equivalent() -> None:
    policy_first_match = {
        "combining": "first_match",
        "default": "deny",
        "rules": [
            {"effect": "allow", "roles": ["admin"], "actions": ["*"], "resources": ["/secrets/*"]},
            {"effect": "deny", "roles": ["admin"], "actions": ["delete"], "resources": ["/secrets/*"]},
        ],
    }
    policy_deny_overrides = {
        "combining": "deny_overrides",
        "default": "deny",
        "rules": [
            {"effect": "allow", "roles": ["admin"], "actions": ["*"], "resources": ["/secrets/*"]},
            {"effect": "deny", "roles": ["admin"], "actions": ["delete"], "resources": ["/secrets/*"]},
        ],
    }

    diff_rep = solve_policy_diff(policy_first_match, policy_deny_overrides, name_a="first_match", name_b="deny_overrides")
    assert diff_rep.status == "SAT_DIVERGENT"
    assert diff_rep.divergence_count == 1
    f = diff_rep.findings[0]
    assert f.role == "admin" and f.action == "delete" and f.decision_a == "ALLOW" and f.decision_b == "DENY"

    eq_rep = solve_policy_diff(policy_deny_overrides, policy_deny_overrides)
    assert eq_rep.status == "UNSAT_EQUIVALENT"
    assert eq_rep.divergence_count == 0


def test_route_diff_live_verification_and_loopback_guard(tmp_path: Path) -> None:
    nginx = """
location /public/ {
    proxy_pass http://app;
}
location /admin {
    deny all;
}
"""
    app_routes = """
routes:
  - path: /admin
    action: protected
    normalizes_dots: true
    decodes_percent: true
"""
    rep_vuln = solve_route_diff(parse_ingress_config(nginx, kind="nginx"), parse_app_routes(app_routes))
    assert rep_vuln.status == "DISCREPANCY_FOUND"

    # Non-loopback host is refused by default
    with pytest.raises(PermissionError, match="non-loopback"):
        verify_route_diff_live(rep_vuln, "http://example.invalid:8080")

    # 1. Vulnerable local HTTP server -> LIVE_CONFIRMED
    url_v, stop_v, th_v = _start_raw_http_server("vulnerable")
    try:
        verify_route_diff_live(rep_vuln, url_v)
        assert any(f.live_status == "LIVE_CONFIRMED" for f in rep_vuln.findings)
    finally:
        stop_v.set()
        th_v.join(timeout=2.0)

    # 2. Hardened local HTTP server -> LIVE_BLOCKED
    rep_hard = solve_route_diff(parse_ingress_config(nginx, kind="nginx"), parse_app_routes(app_routes))
    url_h, stop_h, th_h = _start_raw_http_server("hardened")
    try:
        verify_route_diff_live(rep_hard, url_h)
        assert all(f.live_status == "LIVE_BLOCKED" for f in rep_hard.findings)
    finally:
        stop_h.set()
        th_h.join(timeout=2.0)

    # 3. Markdown & JSON artifacts pass anti-slop lint cleanly
    arts = write_route_diff_artifacts(rep_vuln, tmp_path / "out")
    assert Path(arts["route_diff_json"]).exists()
    assert "LIVE_CONFIRMED" in render_route_diff_markdown(rep_vuln)
