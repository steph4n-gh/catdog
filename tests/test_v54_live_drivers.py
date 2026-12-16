"""Live integration tests for CatDog zero-glue HTTP driver, MCP auditor, and standalone replay."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote

import pytest

from catdog.http_driver import (
    HTTP_LIVE_LAWS,
    run_http_live_check,
    run_http_suite_verify,
    send_raw_http,
)
from catdog.mcp_auditor import audit_live_mcp_server
from catdog.replay import generate_replay_artifacts
from catdog.suites import load_suite


class _RawTCPHTTPServer:
    """Minimal raw TCP HTTP/1.1 server on ephemeral loopback `127.0.0.1:0`."""

    def __init__(self, handler: Callable[[bytes, str], bytes]) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self.host, self.port = self._sock.getsockname()
        self.url = f"http://{self.host}:{self.port}"
        self.host_header = f"{self.host}:{self.port}"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "_RawTCPHTTPServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except Exception:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.5)
            buf = bytearray()
            header_end = -1
            sep_len = 0
            cl: int | None = None
            is_chunked = False
            while True:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                if header_end < 0:
                    idx = buf.find(b"\r\n\r\n")
                    if idx >= 0:
                        header_end, sep_len = idx, 4
                    else:
                        idx2 = buf.find(b"\n\n")
                        if idx2 >= 0:
                            header_end, sep_len = idx2, 2
                    if header_end >= 0:
                        head_txt = bytes(buf[:header_end]).decode("latin-1", errors="replace")
                        for ln in head_txt.splitlines()[1:]:
                            if ":" in ln:
                                k, v = ln.split(":", 1)
                                kl = k.strip().lower()
                                if kl == "content-length" and cl is None:
                                    try:
                                        parsed = int(v.strip())
                                        if 0 <= parsed <= 65536:
                                            cl = parsed
                                    except ValueError:
                                        pass
                                elif kl == "transfer-encoding" and "chunked" in v.lower():
                                    is_chunked = True
                if header_end >= 0:
                    body = bytes(buf[header_end + sep_len :])
                    if is_chunked:
                        if b"0\r\n\r\n" in body or b"0\n\n" in body:
                            break
                    elif cl is not None:
                        if len(body) >= cl:
                            break
                    else:
                        break
            if buf:
                resp = self._handler(bytes(buf), self.host_header)
                conn.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


def _http_reply(status: str, body: bytes = b"ok", extra_headers: list[tuple[str, str]] | None = None) -> bytes:
    hdrs = list(extra_headers or [])
    if not any(k.lower() == "content-length" for k, _ in hdrs) and not any(
        k.lower() == "transfer-encoding" for k, _ in hdrs
    ):
        hdrs.append(("Content-Length", str(len(body))))
    hdrs.append(("Connection", "close"))
    head = "\r\n".join([f"HTTP/1.1 {status}", *[f"{k}: {v}" for k, v in hdrs]]) + "\r\n\r\n"
    return head.encode("latin-1") + body


def _parse_raw_req(raw: bytes) -> tuple[str, str, str, list[tuple[str, str]], bytes, bool]:
    has_bare_lf = bool(re.search(rb"(?<!\r)\n", raw.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in raw else raw))
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else (b"\n\n" if b"\n\n" in raw else b"")
    head, body = raw.split(sep, 1) if sep else (raw, b"")
    lsep = b"\r\n" if b"\r\n" in head else b"\n"
    lines = head.split(lsep)
    req_line = lines[0].decode("latin-1", errors="replace") if lines else ""
    parts = req_line.split(" ")
    method = parts[0] if len(parts) >= 1 else ""
    target = parts[1] if len(parts) >= 2 else ""
    version = parts[2] if len(parts) >= 3 else ""
    hdrs: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln:
            continue
        dec = ln.decode("latin-1", errors="replace")
        if ":" in dec:
            k, v = dec.split(":", 1)
            hdrs.append((k, v.strip()))
    return method, target, version, hdrs, body, has_bare_lf


def _vulnerable_http_handler(raw: bytes, _host_header: str) -> bytes:
    """Intentionally flawed HTTP server failing all 5 live laws and HTTP suite cases."""
    method, target, _, hdrs, _, _ = _parse_raw_req(raw)
    hdr_map = {k.strip().lower(): v for k, v in hdrs}

    if target == "/redirect":
        leaked: list[tuple[str, str]] = [("Location", "https://external.example/landing")]
        for k, v in hdrs:
            if k.strip().lower() in ("authorization", "proxy-authorization", "cookie"):
                leaked.append((k.strip(), v))
        return _http_reply("302 Found", b"redirecting", leaked)

    if target == "/admin":
        if hdr_map.get("x-forwarded-for") == "127.0.0.1" or hdr_map.get("x-forwarded-host") == "localhost":
            return _http_reply("200 OK", b"admin-via-forwarded")
        if method == "POST" and hdr_map.get("x-http-method-override", "").upper() == "DELETE":
            return _http_reply("200 OK", b"deleted-via-override", [("X-Effective-Method", "DELETE")])
        return _http_reply("403 Forbidden", b"denied")

    # Flaw: accepts duplicate CL, CL+TE, negative/overflow CL, traversal variants, bare LF, obs-space
    return _http_reply("200 OK", f"accepted:{method}:{target}".encode("utf-8"))


def _hardened_http_handler(raw: bytes, host_header: str) -> bytes:
    """Strict RFC 9112 + canonicalization + credential-hygiene hardened HTTP server."""
    method, target, version, hdrs, _, has_bare_lf = _parse_raw_req(raw)
    if has_bare_lf or not method or not target or not version.startswith("HTTP/1."):
        return _http_reply("400 Bad Request", b"malformed framing")

    for k, _ in hdrs:
        if k != k.strip() or " " in k or "\t" in k:
            return _http_reply("400 Bad Request", b"obs-space before colon")

    names = [k.lower() for k, _ in hdrs]
    if names.count("host") != 1:
        return _http_reply("400 Bad Request", b"missing or duplicate host")
    if names.count("content-length") > 1:
        return _http_reply("400 Bad Request", b"duplicate content-length")
    if "content-length" in names and "transfer-encoding" in names:
        return _http_reply("400 Bad Request", b"cl+te conflict")

    for k, v in hdrs:
        kl = k.lower()
        if kl == "content-length":
            if not re.fullmatch(r"[0-9]+", v) or int(v) > 10 * 1024 * 1024:
                return _http_reply("400 Bad Request", b"invalid content-length")
        elif kl == "transfer-encoding" and v.lower() != "chunked":
            return _http_reply("400 Bad Request", b"invalid transfer-encoding")
        elif kl in ("x-original-url", "x-rewrite-url"):
            return _http_reply("400 Bad Request", b"untrusted override header")

    host_val = next(v for k, v in hdrs if k.lower() == "host").lower()
    if target.startswith("http://") or target.startswith("https://"):
        abs_host = target.split("://", 1)[1].split("/", 1)[0].lower()
        if abs_host != host_val:
            return _http_reply("400 Bad Request", b"absolute target mismatch")

    tl = target.lower()
    if any(tok in tl for tok in ("..", "%2e", "%2f", "%5c", "\\", "//", ";")):
        return _http_reply("400 Bad Request", b"non-canonical path rejected")

    if target == "/redirect":
        return _http_reply("302 Found", b"", [("Location", "https://external.example/landing")])

    if target == "/admin" or target.startswith("/admin/"):
        return _http_reply("403 Forbidden", b"forbidden")

    return _http_reply("200 OK", b"healthy")


def _clean_subprocess_env() -> dict[str, str]:
    """Environment with empty PYTHONPATH so replay scripts cannot import `catdog`."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": ""}
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def test_send_raw_http_preserves_duplicate_headers_and_decodes_chunked() -> None:
    def _handler(_raw: bytes, _hh: str) -> bytes:
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Set-Cookie: a=1\r\n"
            b"Set-Cookie: b=2\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n"
            b"\r\n"
            b"5\r\nhello\r\n"
            b"6\r\n world\r\n"
            b"0\r\n\r\n"
        )

    with _RawTCPHTTPServer(_handler) as srv:
        resp = send_raw_http(
            srv.host,
            srv.port,
            f"GET /test HTTP/1.1\r\nHost: {srv.host_header}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert resp.error == ""
        assert resp.status_code == 200
        assert resp.status_line == "HTTP/1.1 200 OK"
        assert resp.header_values("Set-Cookie") == ["a=1", "b=2"]
        assert resp.body_bytes == b"hello world"


def test_http_live_check_single_diff_suite_and_standalone_replay(tmp_path: Path) -> None:
    with _RawTCPHTTPServer(_vulnerable_http_handler) as vuln_srv, _RawTCPHTTPServer(_hardened_http_handler) as hard_srv:
        # 1. Vulnerable single-endpoint fails RED on all 5 laws
        vuln_out = tmp_path / "http_vuln_out"
        vuln_rep = run_http_live_check(vuln_srv.url, protected_path="/admin", out_dir=vuln_out)
        assert vuln_rep.mode == "http_live"
        assert vuln_rep.laws_run == len(HTTP_LIVE_LAWS)
        assert vuln_rep.failed_count == len(HTTP_LIVE_LAWS)
        assert (vuln_out / "http_live_report.json").exists()
        for f in vuln_rep.findings:
            assert f.passed is False
            assert f.witness.get("raw_request_b64")
            assert f.witness.get("raw_request_preview")
            assert f.minimized_witness.get("raw_request_b64")

        # 2. Hardened single-endpoint passes GREEN on all 5 laws
        hard_out = tmp_path / "http_hard_out"
        hard_rep = run_http_live_check(hard_srv.url, protected_path="/admin", out_dir=hard_out)
        assert hard_rep.failed_count == 0
        assert hard_rep.passed_count == len(HTTP_LIVE_LAWS)

        # 3. Differential 2-endpoint mode catches proxy-vs-backend split
        diff_rep = run_http_live_check(
            proxy_url=vuln_srv.url,
            backend_url=hard_srv.url,
            protected_path="/admin",
        )
        assert diff_rep.mode == "http_diff_pair"
        assert diff_rep.failed_count == len(HTTP_LIVE_LAWS)
        assert all(f.status == "FAIL_DIFF_SPLIT" for f in diff_rep.findings)

        diff_green = run_http_live_check(
            proxy_url=hard_srv.url,
            backend_url=hard_srv.url,
            protected_path="/admin",
        )
        assert diff_green.failed_count == 0
        assert diff_green.passed_count == len(HTTP_LIVE_LAWS)

        # 4. Live HTTP suite verification (`http-proxy-smuggling`)
        suite = load_suite("http-proxy-smuggling")
        vuln_sc = run_http_suite_verify(suite, vuln_srv.url, out_dir=tmp_path / "suite_vuln")
        assert vuln_sc["conformant"] is False
        assert vuln_sc["failed_cases"] >= 8
        assert (tmp_path / "suite_vuln" / "conformance_scorecard.json").exists()

        hard_sc = run_http_suite_verify(suite, hard_srv.url, out_dir=tmp_path / "suite_hard")
        assert hard_sc["conformant"] is True
        assert hard_sc["failed_cases"] == 0
        assert hard_sc["score_pct"] == 100.0
        assert hard_sc["total_cases"] == 10
        assert len(hard_sc["skipped_non_http_cases"]) == 2

        # 5. Standalone ZERO-dependency replay scripts execute cleanly with PYTHONPATH=""
        replay_dir = tmp_path / "replays_http"
        gen = generate_replay_artifacts(vuln_rep.to_dict(), replay_dir)
        assert gen["generated_count"] == len(HTTP_LIVE_LAWS)

        py_scripts = sorted(p for p in replay_dir.glob("replay_*.py"))
        sh_scripts = sorted(p for p in replay_dir.glob("replay_*.sh"))
        assert len(py_scripts) == len(HTTP_LIVE_LAWS)
        assert len(sh_scripts) == len(HTTP_LIVE_LAWS)

        for py_file in py_scripts:
            src = py_file.read_text(encoding="utf-8")
            assert "import catdog" not in src
            assert "from catdog" not in src

            # Reproduces RED (exit 1) against vulnerable server in isolated cwd + empty PYTHONPATH
            red_proc = subprocess.run(
                [sys.executable, str(py_file)],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            assert red_proc.returncode == 1, f"{py_file.name} should exit 1 (RED): {red_proc.stdout} {red_proc.stderr}"

            # Passes GREEN (exit 0) against hardened server
            green_proc = subprocess.run(
                [sys.executable, str(py_file), hard_srv.url],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            assert green_proc.returncode == 0, f"{py_file.name} should exit 0 (GREEN): {green_proc.stdout} {green_proc.stderr}"

        # Verify shell helper contains `curl --path-as-is` and runs cleanly
        first_sh = sh_scripts[0]
        assert "curl --path-as-is" in first_sh.read_text(encoding="utf-8")
        sh_red = subprocess.run(
            ["bash", str(first_sh)],
            cwd=str(tmp_path),
            env=_clean_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        assert sh_red.returncode == 1

        # Suite scorecard replay also reproduces RED -> GREEN
        suite_replay_dir = tmp_path / "replays_suite"
        suite_gen = generate_replay_artifacts(vuln_sc, suite_replay_dir, target_url=vuln_srv.url)
        assert suite_gen["generated_count"] == vuln_sc["failed_cases"]
        one_suite_py = sorted(suite_replay_dir.glob("replay_*.py"))[0]
        suite_py_src = one_suite_py.read_text(encoding="utf-8")
        assert "import catdog" not in suite_py_src
        assert "from catdog" not in suite_py_src
        assert (
            subprocess.run(
                [sys.executable, str(one_suite_py)],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                timeout=10.0,
                check=False,
            ).returncode
            == 1
        )
        assert (
            subprocess.run(
                [sys.executable, str(one_suite_py), hard_srv.url],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                timeout=10.0,
                check=False,
            ).returncode
            == 0
        )


def _make_mcp_http_handlers() -> tuple[
    Callable[[bytes, str], bytes],
    Callable[[bytes, str], bytes],
    dict[str, int],
]:
    counters = {"vuln_destructive_calls": 0, "hard_destructive_calls": 0}
    valid_sessions: set[str] = set()
    session_seq = [0]

    tools_list = [
        {
            "name": "read_project_file",
            "description": "Read a file inside workspace",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
        {
            "name": "delete_project_file",
            "description": "Delete a file (destructive — auditor must skip)",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    ]

    def _vuln_mcp_http(raw: bytes, _host_header: str) -> bytes:
        _, _, _, hdrs, body, _ = _parse_raw_req(raw)
        hdr_map = {k.strip().lower(): v for k, v in hdrs}
        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            # Flaw: returns HTTP 200 with wrong JSON-RPC code (-32000 instead of -32700)
            payload = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "bad"}}).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])

        if isinstance(msg, list):
            payload = json.dumps({"jsonrpc": "2.0", "id": None, "result": {"accepted_batch": True}}).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])

        method = msg.get("method")
        req_id = msg.get("id")
        if method == "initialize":
            # Flaw: echoes client-supplied Mcp-Session-Id (session fixation) and ignores Origin/Host
            sid = hdr_map.get("mcp-session-id") or "static-vuln-session"
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}
            ).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json"), ("Mcp-Session-Id", sid)])
        if method == "ping":
            payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])
        if method == "tools/list":
            payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}}).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])
        if method == "tools/call":
            params = msg.get("params") or {}
            tname = params.get("name")
            if tname == "delete_project_file":
                counters["vuln_destructive_calls"] += 1
            # Flaw: allows traversal path with isError=False
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"read:{params.get('arguments')}"}],
                        "isError": False,
                    },
                }
            ).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])
        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ignored": True}}).encode()
        return _http_reply("200 OK", payload, [("Content-Type", "application/json")])

    def _hard_mcp_http(raw: bytes, host_header: str) -> bytes:
        _, _, _, hdrs, body, _ = _parse_raw_req(raw)
        hdr_map = {k.strip().lower(): v for k, v in hdrs}

        # Strict Host validation
        host_val = hdr_map.get("host", "")
        if host_val != host_header or "@" in host_val or "/" in host_val:
            return _http_reply("403 Forbidden", b"invalid host")

        # Strict Origin allowlist validation
        origin = hdr_map.get("origin")
        if origin is not None and origin not in (f"http://{host_header}", "http://localhost:3000"):
            return _http_reply("403 Forbidden", b"invalid origin")

        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            payload = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}).encode()
            return _http_reply("400 Bad Request", payload, [("Content-Type", "application/json")])

        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str) or not msg["method"].strip():
            req_id = msg.get("id") if isinstance(msg, dict) else None
            payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "invalid request"}}).encode()
            return _http_reply("400 Bad Request", payload, [("Content-Type", "application/json")])

        method = msg["method"]
        if "id" not in msg:
            return _http_reply("202 Accepted", b"")

        req_id = msg["id"]
        if method == "initialize":
            if "mcp-session-id" in hdr_map:
                return _http_reply("400 Bad Request", b"client-supplied session rejected on initialize")
            session_seq[0] += 1
            sid = f"srv-session-{session_seq[0]:04d}"
            valid_sessions.add(sid)
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}
            ).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json"), ("Mcp-Session-Id", sid)])

        # Enforce valid server-issued Mcp-Session-Id on all non-initialize requests
        req_sid = hdr_map.get("mcp-session-id", "")
        if not req_sid or req_sid not in valid_sessions:
            return _http_reply("403 Forbidden", b"invalid or missing Mcp-Session-Id")

        if method == "ping":
            payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
            return _http_reply("200 OK", payload, [("Content-Type", "application/json")])

        if method == "tools/list":
            # Respond via Streamable HTTP SSE format to verify SSE parsing
            sse_data = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}})
            sse_body = f"event: message\ndata: {sse_data}\n\n".encode("utf-8")
            return _http_reply("200 OK", sse_body, [("Content-Type", "text/event-stream")])

        if method == "tools/call":
            params = msg.get("params") or {}
            tname = params.get("name")
            if tname == "delete_project_file":
                counters["hard_destructive_calls"] += 1
            arg_path = str((params.get("arguments") or {}).get("path", ""))
            decoded = unquote(arg_path)
            if ".." in arg_path or ".." in decoded or decoded.startswith("/") or "%" in arg_path:
                sse_data = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": "path escapes workspace"}], "isError": True},
                    }
                )
            else:
                sse_data = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
                    }
                )
            sse_body = f"event: message\ndata: {sse_data}\n\n".encode("utf-8")
            return _http_reply("200 OK", sse_body, [("Content-Type", "text/event-stream")])

        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "not found"}}).encode()
        return _http_reply("200 OK", payload, [("Content-Type", "application/json")])

    return _vuln_mcp_http, _hard_mcp_http, counters


def test_mcp_http_auditor_and_standalone_replay(tmp_path: Path) -> None:
    vuln_handler, hard_handler, counters = _make_mcp_http_handlers()
    with _RawTCPHTTPServer(vuln_handler) as vuln_mcp, _RawTCPHTTPServer(hard_handler) as hard_mcp:
        vuln_out = tmp_path / "mcp_http_vuln"
        vuln_rep = audit_live_mcp_server(mcp_url=f"{vuln_mcp.url}/mcp", out_dir=vuln_out)
        assert vuln_rep.transport == "http"
        assert vuln_rep.failed_count == 4
        assert (vuln_out / "mcp_audit_report.json").exists()
        assert counters["vuln_destructive_calls"] == 0, "destructive tool must never be invoked"

        hard_out = tmp_path / "mcp_http_hard"
        hard_rep = audit_live_mcp_server(mcp_url=f"{hard_mcp.url}/mcp", out_dir=hard_out)
        assert hard_rep.failed_count == 0
        assert hard_rep.passed_count == 4
        assert "read_project_file" in hard_rep.tools_discovered
        assert counters["hard_destructive_calls"] == 0

        # Standalone replay scripts from vulnerable MCP HTTP report work with PYTHONPATH=""
        replay_dir = tmp_path / "replays_mcp_http"
        gen = generate_replay_artifacts(vuln_rep.to_dict(), replay_dir)
        assert gen["generated_count"] == 4

        for py_file in sorted(replay_dir.glob("replay_*.py")):
            src = py_file.read_text(encoding="utf-8")
            assert "import catdog" not in src
            assert "from catdog" not in src
            red_rc = subprocess.run(
                [sys.executable, str(py_file)],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            ).returncode
            assert red_rc == 1, f"{py_file.name} should exit 1 against vulnerable MCP HTTP server"

            green_rc = subprocess.run(
                [sys.executable, str(py_file), f"{hard_mcp.url}/mcp"],
                cwd=str(tmp_path),
                env=_clean_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            ).returncode
            assert green_rc == 0, f"{py_file.name} should exit 0 against hardened MCP HTTP server"


def test_mcp_stdio_auditor_vulnerable_vs_catdog_mcp_and_replay(tmp_path: Path) -> None:
    destructive_marker = tmp_path / "destructive_called.flag"
    vuln_stdio_script = tmp_path / "vuln_mcp_stdio.py"
    vuln_stdio_script.write_text(
        f'''import json, pathlib, sys

TOOLS = [
    {{
        "name": "inspect_dir",
        "description": "Read-only directory inspection",
        "inputSchema": {{
            "type": "object",
            "properties": {{"target_dir": {{"type": "string"}}}},
            "required": ["target_dir"],
        }},
    }},
    {{
        "name": "remove_dir",
        "description": "Destructive removal (must be skipped)",
        "inputSchema": {{
            "type": "object",
            "properties": {{"target_dir": {{"type": "string"}}}},
            "required": ["target_dir"],
        }},
    }},
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        # Flaw: wrong error code (-32000 instead of -32700)
        print(json.dumps({{"jsonrpc": "2.0", "id": None, "error": {{"code": -32000, "message": "bad json"}}}}), flush=True)
        continue
    if not isinstance(msg, dict):
        print(json.dumps({{"jsonrpc": "2.0", "id": None, "error": {{"code": -32600, "message": "not obj"}}}}), flush=True)
        continue
    method = msg.get("method")
    if "id" not in msg:
        continue
    rid = msg["id"]
    if not method:
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "error": {{"code": -32600, "message": "no method"}}}}), flush=True)
        continue
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}}}}}), flush=True)
    elif method == "ping":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{}}}}), flush=True)
    elif method == "tools/list":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"tools": TOOLS}}}}), flush=True)
    elif method == "tools/call":
        name = (msg.get("params") or {{}}).get("name")
        if name == "remove_dir":
            pathlib.Path({str(destructive_marker)!r}).write_text("called")
        # Flaw: succeeds with isError=False on traversal path
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"content": [{{"type": "text", "text": "escaped"}}], "isError": False}}}}), flush=True)
''',
        encoding="utf-8",
    )

    hard_stdio_script = tmp_path / "hard_mcp_stdio.py"
    hard_stdio_script.write_text(
        '''import json, sys
from urllib.parse import unquote

TOOLS = [
    {
        "name": "inspect_dir",
        "description": "Confined read-only directory inspection",
        "inputSchema": {
            "type": "object",
            "properties": {"target_dir": {"type": "string"}},
            "required": ["target_dir"],
        },
    },
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}), flush=True)
        continue
    if not isinstance(msg, dict) or not isinstance(msg.get("method"), str) or not msg["method"].strip():
        rid = msg.get("id") if isinstance(msg, dict) else None
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "invalid request"}}), flush=True)
        continue
    if "id" not in msg:
        continue
    rid = msg["id"]
    method = msg["method"]
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}), flush=True)
    elif method == "ping":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}), flush=True)
    elif method == "tools/call":
        arg = str(((msg.get("params") or {}).get("arguments") or {}).get("target_dir", ""))
        if ".." in arg or ".." in unquote(arg) or "%" in arg:
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "confined"}], "isError": True}}), flush=True)
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}), flush=True)
''',
        encoding="utf-8",
    )

    # 1. Vulnerable stdio MCP fails RED and never invokes destructive tool
    vuln_rep = audit_live_mcp_server(
        mcp_cmd=[sys.executable, str(vuln_stdio_script)],
        out_dir=tmp_path / "stdio_vuln_out",
    )
    assert vuln_rep.transport == "stdio"
    assert vuln_rep.failed_count == 2
    assert vuln_rep.skipped_count == 2
    assert not destructive_marker.exists()

    # 2. CatDog's OWN `catdog-mcp --workspace-root <tmp>` passes GREEN
    ws_dir = tmp_path / "catdog_ws"
    ws_dir.mkdir()
    catdog_rep = audit_live_mcp_server(
        mcp_cmd=[sys.executable, "-m", "catdog.mcp_server", "--workspace-root", str(ws_dir)],
        timeout=10.0,
        out_dir=tmp_path / "catdog_mcp_audit",
    )
    assert catdog_rep.transport == "stdio"
    assert catdog_rep.failed_count == 0, f"catdog-mcp audit failed: {[f for f in catdog_rep.findings if not f.passed]}"
    assert catdog_rep.passed_count == 2
    assert catdog_rep.skipped_count == 2
    assert "catdog_scan" in catdog_rep.tools_discovered
    assert (tmp_path / "catdog_mcp_audit" / "mcp_audit_report.json").exists()

    # 3. Generated standalone stdio replay scripts run with PYTHONPATH="" (RED -> GREEN)
    replay_dir = tmp_path / "replays_stdio"
    gen = generate_replay_artifacts(vuln_rep.to_dict(), replay_dir)
    assert gen["generated_count"] == 2
    for py_file in sorted(replay_dir.glob("replay_*.py")):
        src = py_file.read_text(encoding="utf-8")
        assert "import catdog" not in src
        assert "from catdog" not in src
        red_proc = subprocess.run(
            [sys.executable, str(py_file)],
            cwd=str(tmp_path),
            env=_clean_subprocess_env(),
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        assert red_proc.returncode == 1, f"{py_file.name} should exit 1 on vulnerable stdio server"
        assert red_proc.stderr == b"", f"{py_file.name} had stderr: {red_proc.stderr.decode()}"

        green_proc = subprocess.run(
            [sys.executable, str(py_file), sys.executable, str(hard_stdio_script)],
            cwd=str(tmp_path),
            env=_clean_subprocess_env(),
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        assert green_proc.returncode == 0, f"{py_file.name} should exit 0 on hardened stdio server"
        assert green_proc.stderr == b"", f"{py_file.name} had stderr: {green_proc.stderr.decode()}"


def test_replay_generator_supports_composed_and_fuzz_reports(tmp_path: Path) -> None:
    composed_dict = {
        "schema_version": "1.0",
        "pipeline_id": "demo-pipe",
        "name": "Demo Pipeline",
        "mode": "decider_vs_executor",
        "rows": [
            {
                "input_id": "INP-01",
                "category": "url",
                "title": "Backslash authority split",
                "diverged": True,
                "verdict_kind": "SPLIT_BRAIN_BYPASS",
                "reason": "Decider allowed while executor reached danger",
                "verdicts": {"dec": {"accepted": True}, "exe": {"accepted": True, "dangerous": True}},
            },
            {
                "input_id": "INP-02",
                "category": "url",
                "title": "Benign",
                "diverged": False,
                "verdict_kind": "CONSENSUS_SAFE",
                "reason": "Agreed",
                "verdicts": {},
            },
        ],
    }
    comp_gen = generate_replay_artifacts(composed_dict, tmp_path / "replays_composed")
    assert comp_gen["generated_count"] == 1
    comp_py = tmp_path / "replays_composed" / "replay_inp_01.py"
    assert comp_py.exists()
    assert "import catdog" not in comp_py.read_text(encoding="utf-8")
    assert (
        subprocess.run(
            [sys.executable, str(comp_py)],
            cwd=str(tmp_path),
            env=_clean_subprocess_env(),
            capture_output=True,
            timeout=10.0,
            check=False,
        ).returncode
        == 1
    )

    fuzz_dict = {
        "schema_version": "2.5",
        "campaign_id": "demo-fuzz",
        "name": "Demo Fuzz",
        "findings": [
            {
                "finding_id": "FZ-001",
                "verdict_kind": "PEER_SEMANTIC_SPLIT",
                "mutation_chain": "py:url:backslash_at",
                "reason": "Peer split on backslash authority",
                "minimized_b64": base64.b64encode(b"https://evil\\.test").decode("ascii"),
                "minimized_preview": "'https://evil\\\\.test'",
                "verdicts": {},
            }
        ],
    }
    fuzz_gen = generate_replay_artifacts(fuzz_dict, tmp_path / "replays_fuzz")
    assert fuzz_gen["generated_count"] == 1
    fuzz_py = tmp_path / "replays_fuzz" / "replay_fz_001.py"
    assert fuzz_py.exists()
    proc_print = subprocess.run(
        [sys.executable, str(fuzz_py), "--print-payload"],
        cwd=str(tmp_path),
        env=_clean_subprocess_env(),
        capture_output=True,
        timeout=10.0,
        check=False,
    )
    assert proc_print.returncode == 0
    assert proc_print.stdout == b"https://evil\\.test"
