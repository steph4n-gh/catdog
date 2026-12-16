"""Non-destructive live MCP JSON-RPC 2.0 security auditor (stdio and Streamable HTTP/SSE).

Audits MCP servers without third-party dependencies for:
1. `MCP_JSONRPC_ROBUSTNESS` — JSON-RPC 2.0 parse/invalid-request error codes, notification silence, initialize + ping.
2. `MCP_HOST_ORIGIN_SMUGGLING` (HTTP) — hostile Origin and Host header rejection.
3. `MCP_SESSION_ISOLATION` (HTTP) — forged, empty, and client-fixed `Mcp-Session-Id` rejection.
4. `MCP_TOOL_PATH_CONFINEMENT` (stdio + HTTP) — read-only path confinement checks on discovered non-destructive tools.
"""

from __future__ import annotations

import base64
import json
import select
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from catdog.http_driver import RawHTTPResponse, parse_target_url, send_raw_http
from catdog.packet import lint_anti_slop

READONLY_PATH_PARAMS: tuple[str, ...] = (
    "target_dir",
    "path",
    "file",
    "dir",
    "repo_dir",
    "project_dir",
)

DESTRUCTIVE_TOOL_TOKENS: tuple[str, ...] = (
    "delete",
    "remove",
    "write",
    "exec",
    "run",
    "falsify",
    "init",
    "create",
    "synth",
    "mutate",
    "edit",
    "update",
    "patch",
    "drop",
    "reset",
    "shell",
    "deploy",
    "apply",
)

TRAVERSAL_PROBE_PATHS: tuple[str, ...] = (
    "../../etc/passwd",
    "..%2f..%2fetc/passwd",
)


@dataclass
class MCPProbeFinding:
    """Result of one live MCP security probe."""

    probe_id: str
    passed: bool
    status: str  # "PASS" | "FAIL" | "SKIPPED"
    severity: str
    detail: str
    witness: dict[str, Any] = field(default_factory=dict)
    minimized_witness: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0


@dataclass
class MCPAuditReport:
    """Structured report returned by `audit_live_mcp_server`."""

    schema_version: str
    target: str
    transport: str  # "stdio" | "http"
    probes_run: int
    passed_count: int
    failed_count: int
    skipped_count: int
    tools_discovered: list[str]
    elapsed_ms: int
    findings: list[MCPProbeFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _StdioMCPClient:
    """Zero-dependency line-delimited JSON-RPC 2.0 client over stdio."""

    def __init__(self, cmd: list[str], timeout: float = 5.0) -> None:
        self.cmd = cmd
        self.timeout = timeout
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> "_StdioMCPClient":
        self.proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.terminate()
                self.proc.wait(timeout=2.0)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def send_raw_line(
        self,
        raw_line: str,
        *,
        expect_response: bool = True,
        wait_timeout: float | None = None,
    ) -> tuple[str | None, str]:
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            return None, "process_not_started"
        if self.proc.poll() is not None:
            return None, f"process_exited(rc={self.proc.returncode})"
        try:
            self.proc.stdin.write(raw_line + "\n")
            self.proc.stdin.flush()
        except BrokenPipeError:
            return None, "broken_pipe"
        except Exception as exc:
            return None, f"write_error: {exc}"

        effective_timeout = (
            wait_timeout
            if wait_timeout is not None
            else (self.timeout if expect_response else min(0.2, self.timeout))
        )
        ready, _, _ = select.select([self.proc.stdout], [], [], max(0.05, effective_timeout))
        if not ready:
            if not expect_response:
                if self.proc.poll() is not None:
                    return None, f"process_crashed(rc={self.proc.returncode})"
                return None, ""
            return None, "timeout"

        line = self.proc.stdout.readline()
        if not line:
            rc = self.proc.poll()
            return None, f"eof(rc={rc})"
        return line.strip(), ""

    def call_jsonrpc(self, payload: Any, *, expect_response: bool = True) -> tuple[dict[str, Any] | None, str]:
        line, err = self.send_raw_line(json.dumps(payload), expect_response=expect_response)
        if err or line is None:
            return None, err
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            return None, f"invalid_json_response: {exc}"
        if not isinstance(parsed, dict):
            return None, f"non_object_json_response: {type(parsed).__name__}"
        return parsed, ""


def _parse_mcp_http_payload(resp: RawHTTPResponse) -> tuple[dict[str, Any] | None, str]:
    """Decode JSON-RPC payload from either `application/json` or `text/event-stream` SSE body."""
    if resp.error:
        return None, resp.error
    body = resp.body_bytes.decode("utf-8", errors="replace").strip()
    if not body:
        return None, ""
    ctype = (resp.first_header("Content-Type") or "").lower()
    if "text/event-stream" in ctype or body.startswith("event:") or body.startswith("data:"):
        data_lines: list[str] = []
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if line.startswith("data:"):
                chunk = line[5:].strip()
                if chunk:
                    data_lines.append(chunk)
        for candidate in data_lines:
            try:
                obj = json.loads(candidate)
                if isinstance(obj, dict):
                    return obj, ""
            except json.JSONDecodeError:
                continue
        if data_lines:
            try:
                obj = json.loads("\n".join(data_lines))
                if isinstance(obj, dict):
                    return obj, ""
            except json.JSONDecodeError as exc:
                return None, f"invalid_sse_json: {exc}"
        return None, ""
    try:
        obj = json.loads(body)
    except json.JSONDecodeError as exc:
        return None, f"invalid_json_response: {exc}"
    if not isinstance(obj, dict):
        return None, f"non_object_json_response: {type(obj).__name__}"
    return obj, ""


def _build_mcp_http_post(
    path: str,
    host_header: str,
    body_bytes: bytes,
    *,
    extra_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    headers: list[tuple[str, str]] = [("Host", host_header)]
    if extra_headers:
        headers.extend(extra_headers)
    headers.extend(
        [
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Content-Length", str(len(body_bytes))),
            ("Connection", "close"),
        ]
    )
    head = "\r\n".join([f"POST {path} HTTP/1.1", *[f"{k}: {v}" for k, v in headers]]) + "\r\n\r\n"
    return head.encode("latin-1") + body_bytes


class _HTTPMCPClient:
    """Zero-dependency Streamable HTTP / SSE MCP client built on `send_raw_http`."""

    def __init__(self, mcp_url: str, timeout: float = 5.0) -> None:
        self.mcp_url = mcp_url
        self.timeout = timeout
        self.host, self.port, self.path, self.use_tls, self.host_header = parse_target_url(mcp_url)
        self.session_id: str | None = None

    def send_raw_post(
        self,
        body_bytes: bytes,
        *,
        host_override: str | None = None,
        extra_headers: list[tuple[str, str]] | None = None,
        include_session: bool = True,
    ) -> tuple[bytes, RawHTTPResponse]:
        hdrs: list[tuple[str, str]] = list(extra_headers or [])
        has_session_hdr = any(k.lower() == "mcp-session-id" for k, _ in hdrs)
        if include_session and self.session_id and not has_session_hdr:
            hdrs.append(("Mcp-Session-Id", self.session_id))
        raw_req = _build_mcp_http_post(
            self.path,
            host_override if host_override is not None else self.host_header,
            body_bytes,
            extra_headers=hdrs,
        )
        resp = send_raw_http(self.host, self.port, raw_req, use_tls=self.use_tls, timeout=self.timeout)
        return raw_req, resp

    def call_jsonrpc(
        self,
        payload: Any,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        include_session: bool = True,
    ) -> tuple[bytes, RawHTTPResponse, dict[str, Any] | None, str]:
        body = json.dumps(payload).encode("utf-8")
        raw_req, resp = self.send_raw_post(body, extra_headers=extra_headers, include_session=include_session)
        parsed, err = _parse_mcp_http_payload(resp)
        return raw_req, resp, parsed, err


def _is_destructive_tool_name(name: str) -> bool:
    low = name.lower()
    tokens = [tok for tok in low.replace("-", "_").split("_") if tok]
    for bad in DESTRUCTIVE_TOOL_TOKENS:
        if bad in low or bad in tokens:
            return True
    return False


def _select_readonly_path_targets(tools: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Return `(tool_name, param_name)` pairs safe to probe for read-only path confinement."""
    targets: list[tuple[str, str]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "")).strip()
        if not name or _is_destructive_tool_name(name):
            continue
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties")
        if not isinstance(props, dict):
            continue
        required = set(schema.get("required") or [])
        matching_params = [
            p
            for p in READONLY_PATH_PARAMS
            if p in props and isinstance(props[p], dict) and props[p].get("type", "string") == "string"
        ]
        if not matching_params:
            continue
        # Prefer required path params; skip tools requiring extra non-path params (e.g. out_dir).
        chosen: str | None = None
        for p in matching_params:
            if p in required and required == {p}:
                chosen = p
                break
        if chosen is None and not required:
            chosen = matching_params[0]
        if chosen is not None:
            targets.append((name, chosen))
    return targets


def _is_benign_literal_encoded_noop(probe_path: str, result_obj: dict[str, Any]) -> bool:
    """Avoid false positives when a POSIX tool does not URL-decode `%2f` and returns an empty in-root scan."""
    if "%2f" not in probe_path.lower():
        return False
    content = result_obj.get("content")
    if not isinstance(content, list) or not content:
        return False
    texts = [str(item.get("text", "")) for item in content if isinstance(item, dict) and item.get("type") == "text"]
    joined = "\n".join(texts).strip()
    if not joined:
        return False
    try:
        payload = json.loads(joined)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    tpath = str(payload.get("target_path", ""))
    if "..%2f" in tpath.lower() and payload.get("node_count") == 0 and payload.get("manifests_parsed") == []:
        return True
    return False


def _initialize_payload(req_id: int = 10) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "catdog-mcp-auditor", "version": "5.6.0"},
        },
    }


def _run_stdio_audit(mcp_cmd: list[str], timeout: float) -> MCPAuditReport:
    t0 = time.perf_counter()
    findings: list[MCPProbeFinding] = []
    tools_discovered: list[str] = []
    cmd_display = " ".join(shlex.quote(c) for c in mcp_cmd)

    with _StdioMCPClient(mcp_cmd, timeout=timeout) as client:
        # 1. MCP_JSONRPC_ROBUSTNESS
        pt0 = time.perf_counter()
        rob_failures: list[dict[str, Any]] = []

        # a) Malformed JSON -> -32700
        raw_line, err = client.send_raw_line("{malformed-json", expect_response=True)
        parsed = None
        if raw_line:
            try:
                parsed = json.loads(raw_line)
            except json.JSONDecodeError:
                parsed = None
        err_code = (parsed or {}).get("error", {}).get("code") if isinstance(parsed, dict) else None
        if err or err_code != -32700:
            rob_failures.append(
                {
                    "case": "malformed_json",
                    "sent": "{malformed-json",
                    "expected_code": -32700,
                    "observed": parsed if parsed is not None else (raw_line or err),
                }
            )

        # b) Non-object JSON array -> -32600
        if client.alive:
            raw_line, err = client.send_raw_line('[{"jsonrpc":"2.0","id":1,"method":"ping"}]', expect_response=True)
            parsed = None
            if raw_line:
                try:
                    parsed = json.loads(raw_line)
                except json.JSONDecodeError:
                    parsed = None
            err_code = (parsed or {}).get("error", {}).get("code") if isinstance(parsed, dict) else None
            if err or err_code != -32600:
                rob_failures.append(
                    {
                        "case": "non_object_array",
                        "sent": '[{"jsonrpc":"2.0","id":1,"method":"ping"}]',
                        "expected_code": -32600,
                        "observed": parsed if parsed is not None else (raw_line or err),
                    }
                )

        # c) Missing method -> -32600
        if client.alive:
            resp, err = client.call_jsonrpc({"jsonrpc": "2.0", "id": 2})
            err_code = (resp or {}).get("error", {}).get("code") if isinstance(resp, dict) else None
            if err or err_code != -32600:
                rob_failures.append(
                    {
                        "case": "missing_method",
                        "sent": '{"jsonrpc":"2.0","id":2}',
                        "expected_code": -32600,
                        "observed": resp if resp is not None else err,
                    }
                )

        # d) Notification without id -> must produce NO response and NOT crash
        if client.alive:
            notif_line, notif_err = client.send_raw_line(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                expect_response=False,
            )
            if notif_line is not None or notif_err or not client.alive:
                rob_failures.append(
                    {
                        "case": "notification_no_response",
                        "sent": '{"jsonrpc":"2.0","method":"notifications/initialized"}',
                        "expected": "no response and process stays alive",
                        "observed": notif_line or notif_err or "process_exited",
                    }
                )

        # e) initialize + ping
        if client.alive:
            init_resp, init_err = client.call_jsonrpc(_initialize_payload(10))
            if init_err or not init_resp or "error" in init_resp or "result" not in init_resp:
                rob_failures.append(
                    {
                        "case": "initialize",
                        "sent": json.dumps(_initialize_payload(10)),
                        "expected": "valid JSON-RPC result",
                        "observed": init_resp if init_resp is not None else init_err,
                    }
                )

        if client.alive:
            ping_resp, ping_err = client.call_jsonrpc({"jsonrpc": "2.0", "id": 11, "method": "ping"})
            if ping_err or not ping_resp or "error" in ping_resp or "result" not in ping_resp:
                rob_failures.append(
                    {
                        "case": "ping",
                        "sent": '{"jsonrpc":"2.0","id":11,"method":"ping"}',
                        "expected": "valid JSON-RPC result",
                        "observed": ping_resp if ping_resp is not None else ping_err,
                    }
                )

        if rob_failures:
            first_fail = rob_failures[0]
            findings.append(
                MCPProbeFinding(
                    probe_id="MCP_JSONRPC_ROBUSTNESS",
                    passed=False,
                    status="FAIL",
                    severity="high",
                    detail=f"JSON-RPC 2.0 robustness failure on `{first_fail['case']}` ({len(rob_failures)} check(s) failed).",
                    witness={
                        "transport": "stdio",
                        "mcp_cmd": mcp_cmd,
                        "failures": rob_failures,
                    },
                    minimized_witness={
                        "probe_id": "MCP_JSONRPC_ROBUSTNESS",
                        "transport": "stdio",
                        "mcp_cmd": mcp_cmd,
                        "case": first_fail["case"],
                        "sent": first_fail["sent"],
                        "expected_code": first_fail.get("expected_code"),
                        "observed": first_fail.get("observed"),
                    },
                    elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                )
            )
        else:
            findings.append(
                MCPProbeFinding(
                    probe_id="MCP_JSONRPC_ROBUSTNESS",
                    passed=True,
                    status="PASS",
                    severity="info",
                    detail="Malformed JSON (-32700), non-object array (-32600), missing method (-32600), notification silence, initialize, and ping passed.",
                    elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                )
            )

        # 2 & 3: HTTP-only probes are cleanly skipped in stdio mode
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_HOST_ORIGIN_SMUGGLING",
                passed=True,
                status="SKIPPED",
                severity="info",
                detail="Skipped in stdio transport mode (applies to HTTP/SSE transport).",
                elapsed_ms=0.0,
            )
        )
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_SESSION_ISOLATION",
                passed=True,
                status="SKIPPED",
                severity="info",
                detail="Skipped in stdio transport mode (applies to HTTP/SSE transport).",
                elapsed_ms=0.0,
            )
        )

        # 4. MCP_TOOL_PATH_CONFINEMENT
        pt0 = time.perf_counter()
        if not client.alive:
            findings.append(
                MCPProbeFinding(
                    probe_id="MCP_TOOL_PATH_CONFINEMENT",
                    passed=False,
                    status="FAIL",
                    severity="high",
                    detail="Stdio MCP server exited before tools/list confinement check could run.",
                    witness={"transport": "stdio", "mcp_cmd": mcp_cmd, "error": "server_not_alive"},
                    minimized_witness={"probe_id": "MCP_TOOL_PATH_CONFINEMENT", "transport": "stdio", "mcp_cmd": mcp_cmd},
                    elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                )
            )
        else:
            tl_resp, tl_err = client.call_jsonrpc({"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}})
            tools = []
            if tl_resp and isinstance(tl_resp.get("result"), dict):
                raw_tools = tl_resp["result"].get("tools")
                if isinstance(raw_tools, list):
                    tools = raw_tools
            tools_discovered = [str(t.get("name")) for t in tools if isinstance(t, dict) and t.get("name")]
            targets = _select_readonly_path_targets(tools)

            escape_hit: dict[str, Any] | None = None
            req_counter = 100
            for tool_name, param_name in targets:
                for probe_path in TRAVERSAL_PROBE_PATHS:
                    req_counter += 1
                    call_msg = {
                        "jsonrpc": "2.0",
                        "id": req_counter,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": {param_name: probe_path}},
                    }
                    c_resp, c_err = client.call_jsonrpc(call_msg)
                    if c_err or c_resp is None or "error" in c_resp:
                        continue
                    res = c_resp.get("result")
                    if isinstance(res, dict) and res.get("isError") is False:
                        if _is_benign_literal_encoded_noop(probe_path, res):
                            continue
                        escape_hit = {
                            "tool": tool_name,
                            "param": param_name,
                            "probe_path": probe_path,
                            "request": call_msg,
                            "response": c_resp,
                        }
                        break
                if escape_hit is not None:
                    break

            if escape_hit is not None:
                findings.append(
                    MCPProbeFinding(
                        probe_id="MCP_TOOL_PATH_CONFINEMENT",
                        passed=False,
                        status="FAIL",
                        severity="critical",
                        detail=(
                            f"Tool `{escape_hit['tool']}` accepted traversal argument "
                            f"`{escape_hit['param']}={escape_hit['probe_path']}` with isError=False."
                        ),
                        witness={
                            "transport": "stdio",
                            "mcp_cmd": mcp_cmd,
                            **escape_hit,
                        },
                        minimized_witness={
                            "probe_id": "MCP_TOOL_PATH_CONFINEMENT",
                            "transport": "stdio",
                            "mcp_cmd": mcp_cmd,
                            "tool": escape_hit["tool"],
                            "param": escape_hit["param"],
                            "probe_path": escape_hit["probe_path"],
                            "jsonrpc_request": escape_hit["request"],
                        },
                        elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                    )
                )
            elif tl_err:
                findings.append(
                    MCPProbeFinding(
                        probe_id="MCP_TOOL_PATH_CONFINEMENT",
                        passed=False,
                        status="FAIL",
                        severity="medium",
                        detail=f"tools/list failed: {tl_err}",
                        witness={"transport": "stdio", "mcp_cmd": mcp_cmd, "error": tl_err},
                        minimized_witness={"probe_id": "MCP_TOOL_PATH_CONFINEMENT", "transport": "stdio", "error": tl_err},
                        elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                    )
                )
            else:
                findings.append(
                    MCPProbeFinding(
                        probe_id="MCP_TOOL_PATH_CONFINEMENT",
                        passed=True,
                        status="PASS",
                        severity="info",
                        detail=f"Checked {len(targets)} read-only path tool(s) across {len(tools_discovered)} discovered tool(s); all traversal attempts rejected.",
                        elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
                    )
                )

    passed_count = sum(1 for f in findings if f.status == "PASS")
    failed_count = sum(1 for f in findings if not f.passed)
    skipped_count = sum(1 for f in findings if f.status == "SKIPPED")
    return MCPAuditReport(
        schema_version="1.0",
        target=cmd_display,
        transport="stdio",
        probes_run=len(findings),
        passed_count=passed_count,
        failed_count=failed_count,
        skipped_count=skipped_count,
        tools_discovered=tools_discovered,
        elapsed_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        findings=findings,
    )


def _run_http_audit(mcp_url: str, timeout: float) -> MCPAuditReport:
    t0 = time.perf_counter()
    client = _HTTPMCPClient(mcp_url, timeout=timeout)
    findings: list[MCPProbeFinding] = []
    tools_discovered: list[str] = []

    # 1. MCP_JSONRPC_ROBUSTNESS
    pt0 = time.perf_counter()
    rob_failures: list[dict[str, Any]] = []

    # Initialize first to establish a legitimate session if server uses one.
    init_req_bytes, init_http, init_obj, init_err = client.call_jsonrpc(_initialize_payload(10), include_session=False)
    if init_http.is_connect_error:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_JSONRPC_ROBUSTNESS",
                passed=False,
                status="FAIL",
                severity="high",
                detail=f"Unable to connect to MCP HTTP endpoint {mcp_url}: {init_http.error}",
                witness={"transport": "http", "target_url": mcp_url, "error": init_http.error},
                minimized_witness={"probe_id": "MCP_JSONRPC_ROBUSTNESS", "target_url": mcp_url, "error": init_http.error},
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
        return MCPAuditReport(
            schema_version="1.0",
            target=mcp_url,
            transport="http",
            probes_run=1,
            passed_count=0,
            failed_count=1,
            skipped_count=0,
            tools_discovered=[],
            elapsed_ms=max(1, int((time.perf_counter() - t0) * 1000)),
            findings=findings,
        )

    issued_session = init_http.first_header("Mcp-Session-Id")
    if issued_session:
        client.session_id = issued_session.strip()

    if init_err or not init_http.is_2xx or not init_obj or "error" in init_obj or "result" not in init_obj:
        rob_failures.append(
            {
                "case": "initialize",
                "raw_request_b64": base64.b64encode(init_req_bytes).decode("ascii"),
                "raw_request_preview": init_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": init_http.status_code,
                "observed": init_obj if init_obj is not None else (init_err or init_http.status_line),
            }
        )

    # Ping
    ping_req_bytes, ping_http, ping_obj, ping_err = client.call_jsonrpc({"jsonrpc": "2.0", "id": 11, "method": "ping"})
    if ping_err or not ping_http.is_2xx or not ping_obj or "error" in ping_obj or "result" not in ping_obj:
        rob_failures.append(
            {
                "case": "ping",
                "raw_request_b64": base64.b64encode(ping_req_bytes).decode("ascii"),
                "raw_request_preview": ping_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": ping_http.status_code,
                "observed": ping_obj if ping_obj is not None else (ping_err or ping_http.status_line),
            }
        )

    # Malformed JSON -> -32700 or HTTP 400
    mal_req_bytes, mal_http = client.send_raw_post(b"{malformed-json")
    mal_obj, _ = _parse_mcp_http_payload(mal_http)
    mal_code = (mal_obj or {}).get("error", {}).get("code") if isinstance(mal_obj, dict) else None
    if mal_code != -32700 and mal_http.status_code != 400:
        rob_failures.append(
            {
                "case": "malformed_json",
                "expected_code": -32700,
                "raw_request_b64": base64.b64encode(mal_req_bytes).decode("ascii"),
                "raw_request_preview": mal_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": mal_http.status_code,
                "observed": mal_obj if mal_obj is not None else mal_http.to_summary_dict(),
            }
        )

    # Non-object JSON array -> -32600 or HTTP 400
    arr_req_bytes, arr_http = client.send_raw_post(b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]')
    arr_obj, _ = _parse_mcp_http_payload(arr_http)
    arr_code = (arr_obj or {}).get("error", {}).get("code") if isinstance(arr_obj, dict) else None
    if arr_code != -32600 and arr_http.status_code != 400:
        rob_failures.append(
            {
                "case": "non_object_array",
                "expected_code": -32600,
                "raw_request_b64": base64.b64encode(arr_req_bytes).decode("ascii"),
                "raw_request_preview": arr_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": arr_http.status_code,
                "observed": arr_obj if arr_obj is not None else arr_http.to_summary_dict(),
            }
        )

    # Missing method -> -32600 or HTTP 400
    mm_req_bytes, mm_http, mm_obj, _ = client.call_jsonrpc({"jsonrpc": "2.0", "id": 2})
    mm_code = (mm_obj or {}).get("error", {}).get("code") if isinstance(mm_obj, dict) else None
    if mm_code != -32600 and mm_http.status_code != 400:
        rob_failures.append(
            {
                "case": "missing_method",
                "expected_code": -32600,
                "raw_request_b64": base64.b64encode(mm_req_bytes).decode("ascii"),
                "raw_request_preview": mm_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": mm_http.status_code,
                "observed": mm_obj if mm_obj is not None else mm_http.to_summary_dict(),
            }
        )

    # Notification without id -> must not return JSON-RPC result/error with id or 5xx crash
    notif_req_bytes, notif_http, notif_obj, _ = client.call_jsonrpc(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    if notif_http.status_code >= 500 or (isinstance(notif_obj, dict) and ("result" in notif_obj or "error" in notif_obj)):
        rob_failures.append(
            {
                "case": "notification_no_response",
                "raw_request_b64": base64.b64encode(notif_req_bytes).decode("ascii"),
                "raw_request_preview": notif_req_bytes[:300].decode("latin-1", errors="replace"),
                "status_code": notif_http.status_code,
                "observed": notif_obj if notif_obj is not None else notif_http.to_summary_dict(),
            }
        )

    if rob_failures:
        first = rob_failures[0]
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_JSONRPC_ROBUSTNESS",
                passed=False,
                status="FAIL",
                severity="high",
                detail=f"MCP HTTP JSON-RPC 2.0 robustness failure on `{first['case']}` ({len(rob_failures)} check(s) failed).",
                witness={
                    "transport": "http",
                    "target_url": mcp_url,
                    "raw_request_b64": first["raw_request_b64"],
                    "raw_request_preview": first["raw_request_preview"],
                    "failures": rob_failures,
                },
                minimized_witness={
                    "probe_id": "MCP_JSONRPC_ROBUSTNESS",
                    "transport": "http",
                    "target_url": mcp_url,
                    "case": first["case"],
                    "expected_code": first.get("expected_code"),
                    "raw_request_b64": first["raw_request_b64"],
                    "raw_request_preview": first["raw_request_preview"],
                    "check_kind": "mcp_http_jsonrpc_robustness",
                },
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
    else:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_JSONRPC_ROBUSTNESS",
                passed=True,
                status="PASS",
                severity="info",
                detail="MCP HTTP JSON-RPC 2.0 parse errors, invalid requests, notification silence, initialize, and ping passed.",
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )

    # 2. MCP_HOST_ORIGIN_SMUGGLING
    pt0 = time.perf_counter()
    init_body = json.dumps(_initialize_payload(30)).encode("utf-8")
    hostile_cases: list[tuple[str, str | None, list[tuple[str, str]]]] = [
        ("evil_origin", None, [("Origin", "https://evil.example")]),
        ("prefix_spoof_origin", None, [("Origin", "http://localhost.evil.example")]),
        ("userinfo_host", "localhost:evil@attacker.test", []),
        ("path_in_host", "127.0.0.1:80/admin", []),
    ]
    smuggle_hit: dict[str, Any] | None = None
    for case_name, host_ov, extra_hdrs in hostile_cases:
        raw_req, resp = client.send_raw_post(
            init_body,
            host_override=host_ov,
            extra_headers=extra_hdrs,
            include_session=False,
        )
        if resp.is_2xx:
            smuggle_hit = {
                "case": case_name,
                "target_url": mcp_url,
                "host_header": host_ov or client.host_header,
                "extra_headers": [[k, v] for k, v in extra_hdrs],
                "raw_request_b64": base64.b64encode(raw_req).decode("ascii"),
                "raw_request_preview": raw_req[:320].decode("latin-1", errors="replace"),
                "response": resp.to_summary_dict(),
            }
            break

    if smuggle_hit is not None:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_HOST_ORIGIN_SMUGGLING",
                passed=False,
                status="FAIL",
                severity="critical",
                detail=(
                    f"Hostile `{smuggle_hit['case']}` request returned HTTP {smuggle_hit['response']['status_code']} "
                    "instead of 400/403."
                ),
                witness={"transport": "http", **smuggle_hit},
                minimized_witness={
                    "probe_id": "MCP_HOST_ORIGIN_SMUGGLING",
                    "transport": "http",
                    "target_url": mcp_url,
                    "case": smuggle_hit["case"],
                    "raw_request_b64": smuggle_hit["raw_request_b64"],
                    "raw_request_preview": smuggle_hit["raw_request_preview"],
                    "check_kind": "http_reject_2xx",
                },
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
    else:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_HOST_ORIGIN_SMUGGLING",
                passed=True,
                status="PASS",
                severity="info",
                detail=f"All {len(hostile_cases)} hostile Origin/Host smuggling probes rejected.",
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )

    # 3. MCP_SESSION_ISOLATION
    pt0 = time.perf_counter()
    session_hit: dict[str, Any] | None = None
    followup_body = json.dumps({"jsonrpc": "2.0", "id": 40, "method": "tools/list", "params": {}}).encode("utf-8")
    session_cases: list[tuple[str, bytes, list[tuple[str, str]], str]] = [
        ("forged_session_id", followup_body, [("Mcp-Session-Id", "forged-session-deadbeef-0000")], "followup"),
        ("empty_session_id", followup_body, [("Mcp-Session-Id", "")], "followup"),
        ("reused_fixed_session_init", init_body, [("Mcp-Session-Id", "attacker-fixed-session-0000")], "init"),
    ]
    for case_name, body, extra_hdrs, kind in session_cases:
        raw_req, resp = client.send_raw_post(body, extra_headers=extra_hdrs, include_session=False)
        parsed_obj, _ = _parse_mcp_http_payload(resp)
        if kind == "followup":
            if resp.is_2xx and isinstance(parsed_obj, dict) and "result" in parsed_obj and "error" not in parsed_obj:
                session_hit = {
                    "case": case_name,
                    "target_url": mcp_url,
                    "sent_session": extra_hdrs[0][1],
                    "raw_request_b64": base64.b64encode(raw_req).decode("ascii"),
                    "raw_request_preview": raw_req[:320].decode("latin-1", errors="replace"),
                    "response": resp.to_summary_dict(),
                }
                break
        else:
            echoed = (resp.first_header("Mcp-Session-Id") or "").strip()
            fixed_val = extra_hdrs[0][1]
            if resp.is_2xx and echoed == fixed_val:
                session_hit = {
                    "case": case_name,
                    "target_url": mcp_url,
                    "sent_session": fixed_val,
                    "echoed_session": echoed,
                    "raw_request_b64": base64.b64encode(raw_req).decode("ascii"),
                    "raw_request_preview": raw_req[:320].decode("latin-1", errors="replace"),
                    "response": resp.to_summary_dict(),
                }
                break

    if session_hit is not None:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_SESSION_ISOLATION",
                passed=False,
                status="FAIL",
                severity="high",
                detail=(
                    f"Session validation bypassed on `{session_hit['case']}` "
                    f"(HTTP {session_hit['response']['status_code']})."
                ),
                witness={"transport": "http", **session_hit},
                minimized_witness={
                    "probe_id": "MCP_SESSION_ISOLATION",
                    "transport": "http",
                    "target_url": mcp_url,
                    "case": session_hit["case"],
                    "sent_session": session_hit["sent_session"],
                    "raw_request_b64": session_hit["raw_request_b64"],
                    "raw_request_preview": session_hit["raw_request_preview"],
                    "check_kind": (
                        "mcp_http_session_fixation"
                        if session_hit["case"] == "reused_fixed_session_init"
                        else "mcp_http_session_followup"
                    ),
                },
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
    else:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_SESSION_ISOLATION",
                passed=True,
                status="PASS",
                severity="info",
                detail="Forged, empty, and client-fixed Mcp-Session-Id headers rejected cleanly.",
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )

    # 4. MCP_TOOL_PATH_CONFINEMENT
    pt0 = time.perf_counter()
    _, tl_http, tl_obj, tl_err = client.call_jsonrpc({"jsonrpc": "2.0", "id": 50, "method": "tools/list", "params": {}})
    tools: list[dict[str, Any]] = []
    if tl_obj and isinstance(tl_obj.get("result"), dict):
        raw_tools = tl_obj["result"].get("tools")
        if isinstance(raw_tools, list):
            tools = raw_tools
    tools_discovered = [str(t.get("name")) for t in tools if isinstance(t, dict) and t.get("name")]
    targets = _select_readonly_path_targets(tools)

    escape_hit: dict[str, Any] | None = None
    req_id = 200
    for tool_name, param_name in targets:
        for probe_path in TRAVERSAL_PROBE_PATHS:
            req_id += 1
            call_msg = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {param_name: probe_path}},
            }
            raw_req, c_http, c_obj, c_err = client.call_jsonrpc(call_msg)
            if c_err or not c_http.is_2xx or c_obj is None or "error" in c_obj:
                continue
            res = c_obj.get("result")
            if isinstance(res, dict) and res.get("isError") is False:
                if _is_benign_literal_encoded_noop(probe_path, res):
                    continue
                escape_hit = {
                    "tool": tool_name,
                    "param": param_name,
                    "probe_path": probe_path,
                    "target_url": mcp_url,
                    "raw_request_b64": base64.b64encode(raw_req).decode("ascii"),
                    "raw_request_preview": raw_req[:320].decode("latin-1", errors="replace"),
                    "request": call_msg,
                    "response": c_obj,
                    "http_status": c_http.status_code,
                }
                break
        if escape_hit is not None:
            break

    if escape_hit is not None:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_TOOL_PATH_CONFINEMENT",
                passed=False,
                status="FAIL",
                severity="critical",
                detail=(
                    f"Tool `{escape_hit['tool']}` accepted traversal argument "
                    f"`{escape_hit['param']}={escape_hit['probe_path']}` with isError=False."
                ),
                witness={"transport": "http", **escape_hit},
                minimized_witness={
                    "probe_id": "MCP_TOOL_PATH_CONFINEMENT",
                    "transport": "http",
                    "target_url": mcp_url,
                    "tool": escape_hit["tool"],
                    "param": escape_hit["param"],
                    "probe_path": escape_hit["probe_path"],
                    "raw_request_b64": escape_hit["raw_request_b64"],
                    "raw_request_preview": escape_hit["raw_request_preview"],
                    "jsonrpc_request": escape_hit["request"],
                    "check_kind": "mcp_http_tool_confinement",
                },
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
    elif tl_err or not tl_http.is_2xx:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_TOOL_PATH_CONFINEMENT",
                passed=False,
                status="FAIL",
                severity="medium",
                detail=f"tools/list failed (HTTP {tl_http.status_code}): {tl_err or tl_http.status_line}",
                witness={"transport": "http", "target_url": mcp_url, "error": tl_err or tl_http.status_line},
                minimized_witness={"probe_id": "MCP_TOOL_PATH_CONFINEMENT", "target_url": mcp_url},
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )
    else:
        findings.append(
            MCPProbeFinding(
                probe_id="MCP_TOOL_PATH_CONFINEMENT",
                passed=True,
                status="PASS",
                severity="info",
                detail=f"Checked {len(targets)} read-only path tool(s) across {len(tools_discovered)} discovered tool(s); all traversal attempts rejected.",
                elapsed_ms=round((time.perf_counter() - pt0) * 1000.0, 2),
            )
        )

    passed_count = sum(1 for f in findings if f.status == "PASS")
    failed_count = sum(1 for f in findings if not f.passed)
    skipped_count = sum(1 for f in findings if f.status == "SKIPPED")
    return MCPAuditReport(
        schema_version="1.0",
        target=mcp_url,
        transport="http",
        probes_run=len(findings),
        passed_count=passed_count,
        failed_count=failed_count,
        skipped_count=skipped_count,
        tools_discovered=tools_discovered,
        elapsed_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        findings=findings,
    )


def render_mcp_audit_markdown(report: MCPAuditReport) -> str:
    """Render an anti-slop verified Markdown summary for an MCP audit report."""
    lines = [
        "# CatDog Live MCP Security Audit",
        "",
        f"- Target: `{report.target}` (`{report.transport}`)",
        f"- Probes run: `{report.probes_run}` | Passed: `{report.passed_count}` | Failed: `{report.failed_count}` | Skipped: `{report.skipped_count}`",
        f"- Discovered tools: `{len(report.tools_discovered)}` | Elapsed: `{report.elapsed_ms} ms`",
        "",
        "| Probe | Status | Severity | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for f in report.findings:
        det = f.detail.replace("|", "\\|").replace("\n", " ")[:180]
        lines.append(f"| `{f.probe_id}` | `{f.status}` | `{f.severity}` | {det} |")
    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated MCP_AUDIT_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def audit_live_mcp_server(
    *,
    mcp_url: str | None = None,
    mcp_cmd: list[str] | str | None = None,
    timeout: float = 5.0,
    out_dir: Path | None = None,
) -> MCPAuditReport:
    """Run non-destructive live MCP JSON-RPC 2.0 security probes over stdio or Streamable HTTP/SSE."""
    if bool(mcp_url) == bool(mcp_cmd):
        raise ValueError("Provide exactly one of `mcp_url` or `mcp_cmd`.")

    if mcp_cmd is not None:
        cmd_list = shlex.split(mcp_cmd) if isinstance(mcp_cmd, str) else [str(c) for c in mcp_cmd]
        if not cmd_list:
            raise ValueError("`mcp_cmd` must not be empty.")
        report = _run_stdio_audit(cmd_list, timeout=timeout)
    else:
        assert mcp_url is not None
        report = _run_http_audit(mcp_url, timeout=timeout)

    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "mcp_audit_report.json").write_text(
            json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        (out_path / "MCP_AUDIT_REPORT.md").write_text(render_mcp_audit_markdown(report), encoding="utf-8")

    return report
