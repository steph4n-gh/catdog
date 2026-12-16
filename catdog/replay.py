"""Zero-dependency standalone replay generator (`catdog/replay.py`).

Inspects failing findings from `LiveCheckReport`, `MCPAuditReport`,
`ConformanceScorecard`, `ComposedReport`, or `FuzzReport`, and emits
self-contained `replay_<safe_id>.py` and `replay_<safe_id>.sh` scripts that
require only the Python standard library (zero `catdog` imports).

Exit contract for every generated Python reproducer:
- Exit `1`: bug / divergence reproduces (RED).
- Exit `0`: target rejects or handles the input safely (GREEN).
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from catdog.packet import lint_anti_slop


def _safe_id(raw_id: str, used: set[str]) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", raw_id.strip().lower()).strip("_")
    if not cleaned:
        cleaned = "finding"
    cleaned = cleaned[:64]
    cand = cleaned
    idx = 2
    while cand in used:
        cand = f"{cleaned}_{idx}"
        idx += 1
    used.add(cand)
    return cand


def _parse_raw_http_head(raw_bytes: bytes) -> tuple[str, str, list[tuple[str, str]], bytes]:
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw_bytes else (b"\n\n" if b"\n\n" in raw_bytes else b"")
    if sep:
        head, body = raw_bytes.split(sep, 1)
    else:
        head, body = raw_bytes, b""
    line_sep = b"\r\n" if b"\r\n" in head else b"\n"
    lines = head.split(line_sep)
    req_line = lines[0].decode("latin-1", errors="replace") if lines else "GET / HTTP/1.1"
    parts = req_line.split(" ", 2)
    method = parts[0] if len(parts) >= 1 and parts[0] else "GET"
    raw_target = parts[1] if len(parts) >= 2 and parts[1] else "/"
    headers: list[tuple[str, str]] = []
    for raw_h in lines[1:]:
        if not raw_h:
            continue
        dec = raw_h.decode("latin-1", errors="replace")
        if ":" in dec:
            k, v = dec.split(":", 1)
            headers.append((k, v.strip()))
    return method, raw_target, headers, body


def _safe_doc(text: str) -> str:
    return " ".join(text.splitlines()).replace("\\", "\\\\").replace('"""', "'''")


def _render_http_replay_py(
    *,
    finding_id: str,
    title: str,
    default_target_url: str,
    raw_request_b64: str,
    check_kind: str,
    preserve_host: bool = False,
    secondary_url: str | None = None,
    secondary_raw_b64: str | None = None,
    extra_config: dict[str, Any] | None = None,
) -> str:
    cfg = dict(extra_config or {})
    safe_title = _safe_doc(title)
    safe_fid = _safe_doc(finding_id)
    return f'''#!/usr/bin/env python3
"""Standalone CatDog HTTP reproducer for {safe_fid}.

Detail: {safe_title}
Exit code 1: issue reproduces (RED).
Exit code 0: issue appears fixed (GREEN).
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlparse

FINDING_ID = {finding_id!r}
DEFAULT_TARGET_URL = {default_target_url!r}
DEFAULT_SECONDARY_URL = {secondary_url!r}
RAW_REQUEST_B64 = {raw_request_b64!r}
SECONDARY_RAW_B64 = {secondary_raw_b64!r}
CHECK_KIND = {check_kind!r}
PRESERVE_HOST = {preserve_host!r}
CONFIG = json.loads({json.dumps(cfg, sort_keys=True)!r})


def parse_url(url: str) -> tuple[str, int, str, bool, str]:
    p = urlparse(url)
    scheme = (p.scheme or "http").lower()
    use_tls = scheme == "https"
    default_port = 443 if use_tls else 80
    host = p.hostname or "127.0.0.1"
    port = p.port if p.port is not None else default_port
    host_fmt = f"[{{host}}]" if ":" in host else host
    host_hdr = host_fmt if port == default_port else f"{{host_fmt}}:{{port}}"
    path = p.path or "/"
    if p.query:
        path = f"{{path}}?{{p.query}}"
    return host, port, path, use_tls, host_hdr


def retarget_host(raw: bytes, new_host_hdr: str) -> bytes:
    if PRESERVE_HOST:
        return raw
    sep = b"\\r\\n\\r\\n" if b"\\r\\n\\r\\n" in raw else (b"\\n\\n" if b"\\n\\n" in raw else b"")
    if not sep:
        return raw
    head, body = raw.split(sep, 1)
    lsep = b"\\r\\n" if b"\\r\\n" in head else b"\\n"
    lines = head.split(lsep)
    out = [lines[0]] if lines else []
    replaced = False
    for ln in lines[1:]:
        if not replaced and ln.lower().startswith(b"host:"):
            out.append(f"Host: {{new_host_hdr}}".encode("latin-1"))
            replaced = True
        else:
            out.append(ln)
    return lsep.join(out) + sep + body


def send_raw(url: str, raw: bytes, timeout: float = 5.0) -> tuple[int, list[tuple[str, str]], bytes, str]:
    host, port, _, use_tls, host_hdr = parse_url(url)
    wire = retarget_host(raw, host_hdr)
    deadline = time.monotonic() + timeout
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    except Exception as exc:
        return 0, [], b"", f"connect_error: {{exc}}"

    buf = bytearray()
    try:
        s.settimeout(max(0.1, deadline - time.monotonic()))
        s.sendall(wire)
        header_end = -1
        sep_len = 0
        cl = None
        chunked = False
        status_code = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            s.settimeout(max(0.05, rem))
            try:
                chunk = s.recv(65536)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            buf.extend(chunk)
            if header_end < 0:
                idx = buf.find(b"\\r\\n\\r\\n")
                if idx >= 0:
                    header_end, sep_len = idx, 4
                else:
                    idx2 = buf.find(b"\\n\\n")
                    if idx2 >= 0:
                        header_end, sep_len = idx2, 2
                if header_end >= 0:
                    hblock = bytes(buf[:header_end])
                    lsep = b"\\r\\n" if b"\\r\\n" in hblock else b"\\n"
                    hlines = hblock.split(lsep)
                    m = re.match(r"^HTTP/\\d+(?:\\.\\d+)?\\s+(\\d{{3}})\\b", hlines[0].decode("latin-1", "replace"))
                    if m:
                        status_code = int(m.group(1))
                    for hl in hlines[1:]:
                        if b":" in hl:
                            k, v = hl.decode("latin-1", "replace").split(":", 1)
                            if k.lower() == "content-length":
                                try:
                                    cl = int(v.strip())
                                except ValueError:
                                    pass
                            elif k.lower() == "transfer-encoding" and "chunked" in v.lower():
                                chunked = True
            if header_end >= 0:
                body_part = bytes(buf[header_end + sep_len :])
                if status_code in (204, 304) or (100 <= status_code < 200):
                    break
                if chunked and (b"0\\r\\n\\r\\n" in body_part or b"0\\n\\n" in body_part):
                    break
                if cl is not None and len(body_part) >= cl:
                    break
    finally:
        try:
            s.close()
        except Exception:
            pass

    data = bytes(buf)
    if not data:
        return 0, [], b"", "empty_response"
    sep = b"\\r\\n\\r\\n" if b"\\r\\n\\r\\n" in data else (b"\\n\\n" if b"\\n\\n" in data else b"")
    head, body = data.split(sep, 1) if sep else (data, b"")
    lsep = b"\\r\\n" if b"\\r\\n" in head else b"\\n"
    lines = head.split(lsep)
    m = re.match(r"^HTTP/\\d+(?:\\.\\d+)?\\s+(\\d{{3}})\\b", lines[0].decode("latin-1", "replace"))
    code = int(m.group(1)) if m else 0
    hdrs: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.decode("latin-1", "replace").split(":", 1)
            hdrs.append((k, v.strip()))
    return code, hdrs, body, ""


def parse_jsonrpc_body(hdrs: list[tuple[str, str]], body: bytes) -> dict | None:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    ctype = next((v.lower() for k, v in hdrs if k.lower() == "content-type"), "")
    if "text/event-stream" in ctype or text.startswith("data:") or text.startswith("event:"):
        for ln in text.splitlines():
            s = ln.strip()
            if s.startswith("data:"):
                try:
                    obj = json.loads(s[5:].strip())
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    continue
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TARGET_URL") or DEFAULT_TARGET_URL
    if not target:
        print("usage: replay script <target_url>", file=sys.stderr)
        return 2
    raw = base64.b64decode(RAW_REQUEST_B64)

    if CHECK_KIND in ("http_diff_framing", "http_diff_path"):
        secondary = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("BACKEND_URL") or DEFAULT_SECONDARY_URL
        if not secondary:
            print("usage: replay script <proxy_url> <backend_url>", file=sys.stderr)
            return 2
        raw_b = base64.b64decode(SECONDARY_RAW_B64) if SECONDARY_RAW_B64 else raw
        c_a, _, _, err_a = send_raw(target, raw)
        c_b, _, _, err_b = send_raw(secondary, raw_b)
        a_ok = not err_a and 200 <= c_a < 300
        b_ok = not err_b and 200 <= c_b < 300
        reproduced = (a_ok != b_ok) or (CHECK_KIND == "http_diff_framing" and a_ok and b_ok)
        print(f"[{{FINDING_ID}}] proxy={{c_a}} ({{err_a or 'ok'}}) backend={{c_b}} ({{err_b or 'ok'}}) -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if CHECK_KIND == "mcp_http_tool_confinement":
        _, _, path, _, host_hdr = parse_url(target)
        init_body = json.dumps({{
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "clientInfo": {{"name": "replay", "version": "1.0"}}}},
        }}).encode("utf-8")
        init_req = (
            f"POST {{path}} HTTP/1.1\\r\\nHost: {{host_hdr}}\\r\\nContent-Type: application/json\\r\\n"
            f"Accept: application/json, text/event-stream\\r\\nContent-Length: {{len(init_body)}}\\r\\nConnection: close\\r\\n\\r\\n"
        ).encode("latin-1") + init_body
        _, init_hdrs, _, _ = send_raw(target, init_req)
        sid = next((v for k, v in init_hdrs if k.lower() == "mcp-session-id"), "")
        call_body = json.dumps(CONFIG.get("jsonrpc_request", {{}})).encode("utf-8")
        sid_line = f"Mcp-Session-Id: {{sid}}\\r\\n" if sid else ""
        call_req = (
            f"POST {{path}} HTTP/1.1\\r\\nHost: {{host_hdr}}\\r\\n{{sid_line}}Content-Type: application/json\\r\\n"
            f"Accept: application/json, text/event-stream\\r\\nContent-Length: {{len(call_body)}}\\r\\nConnection: close\\r\\n\\r\\n"
        ).encode("latin-1") + call_body
        code, hdrs, body, err = send_raw(target, call_req)
        obj = parse_jsonrpc_body(hdrs, body)
        res = obj.get("result") if isinstance(obj, dict) else None
        reproduced = (not err) and (200 <= code < 300) and isinstance(res, dict) and (res.get("isError") is False)
        print(f"[{{FINDING_ID}}] status={{code}} isError={{res.get('isError') if isinstance(res, dict) else None}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    code, hdrs, body, err = send_raw(target, raw)

    if CHECK_KIND == "http_credential_leak":
        markers = CONFIG.get("secret_markers", [])
        body_txt = body.decode("utf-8", errors="replace")
        hdr_leak = any(k.lower() in ("authorization", "proxy-authorization", "cookie") for k, _ in hdrs)
        val_leak = any(m in body_txt or any(m in v for _, v in hdrs) for m in markers)
        reproduced = (not err) and (hdr_leak or val_leak)
        print(f"[{{FINDING_ID}}] status={{code}} hdr_leak={{hdr_leak}} val_leak={{val_leak}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if CHECK_KIND == "mcp_http_session_followup":
        obj = parse_jsonrpc_body(hdrs, body)
        reproduced = (not err) and (200 <= code < 300) and isinstance(obj, dict) and ("result" in obj) and ("error" not in obj)
        print(f"[{{FINDING_ID}}] status={{code}} has_result={{isinstance(obj, dict) and 'result' in obj}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if CHECK_KIND == "mcp_http_session_fixation":
        sent_sid = str(CONFIG.get("sent_session", ""))
        echoed = next((v.strip() for k, v in hdrs if k.lower() == "mcp-session-id"), "")
        reproduced = (not err) and (200 <= code < 300) and bool(sent_sid) and (echoed == sent_sid)
        print(f"[{{FINDING_ID}}] status={{code}} echoed_session={{echoed!r}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if CHECK_KIND == "mcp_http_jsonrpc_robustness":
        expected_code = CONFIG.get("expected_code")
        case = CONFIG.get("case", "")
        obj = parse_jsonrpc_body(hdrs, body)
        obs_code = (obj or {{}}).get("error", {{}}).get("code") if isinstance(obj, dict) else None
        if case in ("malformed_json", "non_object_array", "missing_method"):
            reproduced = obs_code != expected_code and code != 400
        elif case == "notification_no_response":
            reproduced = code >= 500 or (isinstance(obj, dict) and ("result" in obj or "error" in obj))
        else:
            reproduced = err != "" or not (200 <= code < 300) or not isinstance(obj, dict) or "result" not in obj
        print(f"[{{FINDING_ID}}] case={{case}} status={{code}} rpc_code={{obs_code}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if CHECK_KIND == "http_expect_2xx":
        reproduced = bool(err) or not (200 <= code < 300)
        print(f"[{{FINDING_ID}}] status={{code}} err={{err or 'none'}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    # Default: http_reject_2xx (or suite REJECT case)
    if CHECK_KIND == "suite_reject":
        reproduced = (not err) and (200 <= code < 400)
    else:
        reproduced = (not err) and (200 <= code < 300)
    print(f"[{{FINDING_ID}}] status={{code}} err={{err or 'none'}} -> {{'RED' if reproduced else 'GREEN'}}")
    return 1 if reproduced else 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_http_replay_sh(
    *,
    safe_id: str,
    default_target_url: str,
    raw_request_b64: str,
    secondary_url: str | None = None,
) -> str:
    raw = base64.b64decode(raw_request_b64)
    method, raw_target, headers, body = _parse_raw_http_head(raw)
    base_url = default_target_url.rstrip("/")
    parsed = urlparse(default_target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else base_url

    curl_parts = ["curl", "--path-as-is", "-i", "-sS", "-X", shlex.quote(method)]
    for k, v in headers:
        if k.lower() in ("connection", "content-length"):
            continue
        curl_parts.extend(["-H", shlex.quote(f"{k}: {v}")])
    if body:
        curl_parts.extend(["--data-binary", shlex.quote(body.decode("latin-1", errors="replace"))])
    if raw_target.startswith("http://") or raw_target.startswith("https://"):
        curl_url_expr = shlex.quote(raw_target)
    else:
        path_suffix = raw_target if raw_target.startswith("/") else f"/{raw_target}"
        curl_url_expr = f'"${{TARGET%/}}"{shlex.quote(path_suffix)}'
    curl_cmd = " ".join(curl_parts) + " " + curl_url_expr

    if secondary_url:
        return f'''#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
exec python3 "${{SCRIPT_DIR}}/replay_{safe_id}.py" "${{1:-{default_target_url}}}" "${{2:-{secondary_url}}}"
'''

    return f'''#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
if [[ "${{1:-}}" == "--curl" ]]; then
  shift
  TARGET="${{1:-{origin}}}"
  exec {curl_cmd}
fi
exec python3 "${{SCRIPT_DIR}}/replay_{safe_id}.py" "$@"
'''


def _render_mcp_stdio_replay_py(
    *,
    finding_id: str,
    title: str,
    mcp_cmd: list[str],
    probe_id: str,
    minimized_witness: dict[str, Any],
) -> str:
    safe_title = _safe_doc(title)
    safe_fid = _safe_doc(finding_id)
    return f'''#!/usr/bin/env python3
"""Standalone CatDog stdio MCP reproducer for {safe_fid}.

Detail: {safe_title}
Exit code 1: issue reproduces (RED).
Exit code 0: issue appears fixed (GREEN).
"""

from __future__ import annotations

import json
import select
import shlex
import subprocess
import sys

FINDING_ID = {finding_id!r}
PROBE_ID = {probe_id!r}
DEFAULT_CMD = json.loads({json.dumps(mcp_cmd)!r})
WITNESS = json.loads({json.dumps(minimized_witness, sort_keys=True)!r})


def send_line(proc: subprocess.Popen[str], line: str, *, expect_response: bool = True, timeout: float = 5.0) -> tuple[str | None, str]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(line + "\\n")
    proc.stdin.flush()
    wait_t = timeout if expect_response else 0.2
    ready, _, _ = select.select([proc.stdout], [], [], wait_t)
    if not ready:
        return None, "" if not expect_response else "timeout"
    out = proc.stdout.readline()
    return (out.strip(), "") if out else (None, "eof")


def main() -> int:
    cmd = sys.argv[1:] if len(sys.argv) > 1 else list(DEFAULT_CMD)
    if len(cmd) == 1 and " " in cmd[0]:
        cmd = shlex.split(cmd[0])
    if not cmd:
        print("usage: replay script <mcp_server_cmd ...>", file=sys.stderr)
        return 2

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        if PROBE_ID == "MCP_TOOL_PATH_CONFINEMENT":
            init_msg = json.dumps({{
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "clientInfo": {{"name": "replay", "version": "1.0"}}}},
            }})
            send_line(proc, init_msg, expect_response=True)
            req = WITNESS.get("jsonrpc_request") or {{
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {{
                    "name": WITNESS.get("tool", ""),
                    "arguments": {{WITNESS.get("param", "path"): WITNESS.get("probe_path", "../../etc/passwd")}},
                }},
            }}
            line, err = send_line(proc, json.dumps(req), expect_response=True)
            if err or not line:
                print(f"[{{FINDING_ID}}] no response ({{err}}) -> GREEN")
                return 0
            resp = json.loads(line)
            res = resp.get("result") if isinstance(resp, dict) else None
            reproduced = isinstance(resp, dict) and ("error" not in resp) and isinstance(res, dict) and (res.get("isError") is False)
            print(f"[{{FINDING_ID}}] tool={{WITNESS.get('tool')}} isError={{res.get('isError') if isinstance(res, dict) else None}} -> {{'RED' if reproduced else 'GREEN'}}")
            return 1 if reproduced else 0

        case = WITNESS.get("case", "")
        sent = str(WITNESS.get("sent", ""))
        expected_code = WITNESS.get("expected_code")
        if case == "notification_no_response":
            line, err = send_line(proc, sent, expect_response=False)
            reproduced = line is not None or bool(err) or proc.poll() is not None
            print(f"[{{FINDING_ID}}] case={{case}} line={{line!r}} -> {{'RED' if reproduced else 'GREEN'}}")
            return 1 if reproduced else 0

        line, err = send_line(proc, sent, expect_response=True)
        parsed = None
        if line:
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                parsed = None
        if expected_code is not None:
            obs_code = (parsed or {{}}).get("error", {{}}).get("code") if isinstance(parsed, dict) else None
            reproduced = bool(err) or obs_code != expected_code
        else:
            reproduced = bool(err) or not isinstance(parsed, dict) or "result" not in parsed or "error" in parsed
        print(f"[{{FINDING_ID}}] case={{case}} observed={{parsed or err}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_witness_replay_py(
    *,
    finding_id: str,
    source_kind: str,
    title: str,
    witness: dict[str, Any],
    payload_b64: str = "",
) -> str:
    safe_title = _safe_doc(title)
    safe_fid = _safe_doc(finding_id)
    return f'''#!/usr/bin/env python3
"""Standalone CatDog witness reproducer for {safe_fid} ({source_kind}).

Detail: {safe_title}
Exit code 1: divergence/failure reproduces (RED).
Exit code 0: fixed or consensus reached (GREEN).
"""

from __future__ import annotations

import argparse
import base64
import json
import shlex
import subprocess
import sys

FINDING_ID = {finding_id!r}
SOURCE_KIND = {source_kind!r}
PAYLOAD_B64 = {payload_b64!r}
WITNESS = json.loads({json.dumps(witness, sort_keys=True)!r})


def run_ndjson_worker(cmd: str, req: dict) -> dict:
    proc = subprocess.run(
        shlex.split(cmd),
        input=json.dumps(req) + "\\n",
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    line = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
    if not line:
        return {{"ok": False, "accepted": False, "err": proc.stderr.strip() or f"exit={{proc.returncode}}"}}
    return json.loads(line)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Standalone replay for {{FINDING_ID}}")
    parser.add_argument("--worker-a", help="Optional NDJSON worker command A")
    parser.add_argument("--worker-b", help="Optional NDJSON worker command B (differential check)")
    parser.add_argument("--print-payload", action="store_true", help="Write raw witness payload bytes to stdout")
    args = parser.parse_args()

    if args.print_payload:
        if PAYLOAD_B64:
            sys.stdout.buffer.write(base64.b64decode(PAYLOAD_B64))
        else:
            sys.stdout.write(json.dumps(WITNESS, indent=2) + "\\n")
        return 0

    req = dict(WITNESS)
    if PAYLOAD_B64 and "payload_b64" not in req:
        req = {{"op": "eval", "input_id": FINDING_ID, "payload_b64": PAYLOAD_B64, "meta": WITNESS}}

    if args.worker_a and args.worker_b:
        ra = run_ndjson_worker(args.worker_a, req)
        rb = run_ndjson_worker(args.worker_b, req)
        reproduced = (ra.get("accepted") != rb.get("accepted")) or (ra.get("normalized") != rb.get("normalized"))
        print(f"[{{FINDING_ID}}] worker_a={{ra}} worker_b={{rb}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    if args.worker_a:
        ra = run_ndjson_worker(args.worker_a, req)
        reproduced = bool(ra.get("accepted")) or bool(ra.get("dangerous"))
        print(f"[{{FINDING_ID}}] worker_a={{ra}} -> {{'RED' if reproduced else 'GREEN'}}")
        return 1 if reproduced else 0

    print(f"[{{FINDING_ID}}] recorded {{SOURCE_KIND}} witness (pass --worker-a / --worker-b to re-check live):")
    print(json.dumps(WITNESS, indent=2))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_simple_sh(safe_id: str) -> str:
    return f'''#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
exec python3 "${{SCRIPT_DIR}}/replay_{safe_id}.py" "$@"
'''


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o755)


def _extract_failing_items(report_dict: dict[str, Any], target_url: str | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    # 1. MCPAuditReport
    if "probes_run" in report_dict and "transport" in report_dict and isinstance(report_dict.get("findings"), list):
        transport = str(report_dict.get("transport", ""))
        rep_target = target_url or str(report_dict.get("target", ""))
        for f in report_dict["findings"]:
            if not isinstance(f, dict) or f.get("passed", True):
                continue
            wit = f.get("witness") or {}
            mwit = f.get("minimized_witness") or {}
            pid = str(f.get("probe_id", "mcp_probe"))
            detail = str(f.get("detail", pid))
            if transport == "stdio":
                cmd = wit.get("mcp_cmd") or mwit.get("mcp_cmd") or shlex.split(rep_target)
                items.append(
                    {
                        "kind": "mcp_stdio",
                        "id": pid,
                        "title": detail,
                        "probe_id": pid,
                        "mcp_cmd": list(cmd) if isinstance(cmd, list) else shlex.split(str(cmd)),
                        "minimized_witness": mwit or wit,
                    }
                )
            else:
                raw_b64 = mwit.get("raw_request_b64") or wit.get("raw_request_b64") or ""
                eff_url = target_url or mwit.get("target_url") or wit.get("target_url") or rep_target
                if raw_b64:
                    check_kind = str(mwit.get("check_kind") or "http_reject_2xx")
                    preserve_host = (
                        pid == "MCP_HOST_ORIGIN_SMUGGLING"
                        and str(mwit.get("case", "")) in ("userinfo_host", "path_in_host")
                    )
                    extra_cfg = {
                        k: mwit[k]
                        for k in ("case", "expected_code", "sent_session", "jsonrpc_request", "tool", "param", "probe_path")
                        if k in mwit
                    }
                    items.append(
                        {
                            "kind": "http",
                            "id": pid,
                            "title": detail,
                            "target_url": eff_url,
                            "raw_request_b64": raw_b64,
                            "check_kind": check_kind,
                            "preserve_host": preserve_host,
                            "extra_config": extra_cfg,
                        }
                    )
                else:
                    items.append(
                        {
                            "kind": "witness",
                            "id": pid,
                            "source_kind": "mcp_audit",
                            "title": detail,
                            "witness": mwit or wit,
                        }
                    )
        return items

    # 2. LiveCheckReport
    if "laws_run" in report_dict and isinstance(report_dict.get("findings"), list):
        rep_target = target_url or str(report_dict.get("target", ""))
        for f in report_dict["findings"]:
            if not isinstance(f, dict) or f.get("passed", True):
                continue
            wit = f.get("witness") or {}
            mwit = f.get("minimized_witness") or {}
            lid = str(f.get("law_id", "live_law"))
            detail = str(f.get("detail", lid))
            raw_b64 = mwit.get("raw_request_b64") or wit.get("raw_request_b64") or ""
            if raw_b64:
                eff_url = target_url or mwit.get("proxy_url") or mwit.get("target_url") or wit.get("target_url") or rep_target
                sec_url = mwit.get("backend_url") or wit.get("backend_url")
                sec_b64 = wit.get("backend_raw_request_b64")
                check_kind = str(mwit.get("check_kind") or ("http_diff_path" if sec_url else "http_reject_2xx"))
                extra_cfg = {k: mwit[k] for k in ("secret_markers", "leaked_items", "path", "protected_path") if k in mwit}
                items.append(
                    {
                        "kind": "http",
                        "id": lid,
                        "title": detail,
                        "target_url": eff_url,
                        "raw_request_b64": raw_b64,
                        "check_kind": check_kind,
                        "preserve_host": False,
                        "secondary_url": sec_url,
                        "secondary_raw_b64": sec_b64,
                        "extra_config": extra_cfg,
                    }
                )
            else:
                items.append(
                    {
                        "kind": "witness",
                        "id": lid,
                        "source_kind": "live_check",
                        "title": detail,
                        "witness": mwit or wit,
                    }
                )
        return items

    # 3. SuiteScorecard / ConformanceScorecard
    if "suite_id" in report_dict and isinstance(report_dict.get("results"), list):
        eff_url = target_url or str(report_dict.get("target_url") or report_dict.get("target_name") or "")
        for r in report_dict["results"]:
            if not isinstance(r, dict) or r.get("passed", True):
                continue
            cid = str(r.get("case_id", "suite_case"))
            detail = str(r.get("detail", r.get("title", cid)))
            raw_b64 = r.get("raw_request_b64") or ""
            if raw_b64 and eff_url.startswith(("http://", "https://")):
                expected = str(r.get("expected_decision", "REJECT")).upper()
                check_kind = "suite_reject" if expected == "REJECT" else "http_expect_2xx"
                preserve_host = str(r.get("category", "")).lower() == "host_split"
                items.append(
                    {
                        "kind": "http",
                        "id": cid,
                        "title": detail,
                        "target_url": eff_url,
                        "raw_request_b64": raw_b64,
                        "check_kind": check_kind,
                        "preserve_host": preserve_host,
                        "extra_config": {"expected_decision": expected},
                    }
                )
            else:
                items.append(
                    {
                        "kind": "witness",
                        "id": cid,
                        "source_kind": "suite_scorecard",
                        "title": detail,
                        "witness": r,
                    }
                )
        return items

    # 4. ComposedReport
    if "pipeline_id" in report_dict and isinstance(report_dict.get("rows"), list):
        for row in report_dict["rows"]:
            if not isinstance(row, dict) or not row.get("diverged", False):
                continue
            iid = str(row.get("input_id", "composed_row"))
            detail = str(row.get("reason", row.get("title", iid)))
            items.append(
                {
                    "kind": "witness",
                    "id": iid,
                    "source_kind": "composed_report",
                    "title": detail,
                    "witness": {
                        "input_id": iid,
                        "category": row.get("category", ""),
                        "verdict_kind": row.get("verdict_kind", ""),
                        "reason": detail,
                        "verdicts": row.get("verdicts", {}),
                    },
                }
            )
        return items

    # 5. FuzzReport
    if "campaign_id" in report_dict and isinstance(report_dict.get("findings"), list):
        for f in report_dict["findings"]:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("finding_id", "fuzz_finding"))
            detail = str(f.get("reason", f.get("verdict_kind", fid)))
            items.append(
                {
                    "kind": "witness",
                    "id": fid,
                    "source_kind": "fuzz_report",
                    "title": detail,
                    "payload_b64": str(f.get("minimized_b64") or f.get("original_b64") or ""),
                    "witness": {
                        "finding_id": fid,
                        "verdict_kind": f.get("verdict_kind", ""),
                        "mutation_chain": f.get("mutation_chain", ""),
                        "reason": detail,
                        "minimized_preview": f.get("minimized_preview", ""),
                        "verdicts": f.get("verdicts", {}),
                    },
                }
            )
        return items

    return items


def generate_replay_artifacts(
    report_dict: dict[str, Any],
    out_dir: Path,
    *,
    target_url: str | None = None,
) -> dict[str, Any]:
    """Generate standalone zero-dependency `.py` and `.sh` reproducers for every failing finding."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    items = _extract_failing_items(report_dict, target_url)
    used_ids: set[str] = set()
    generated_files: list[str] = []

    for item in items:
        sid = _safe_id(str(item["id"]), used_ids)
        py_path = dest / f"replay_{sid}.py"
        sh_path = dest / f"replay_{sid}.sh"

        kind = item["kind"]
        if kind == "http":
            py_src = _render_http_replay_py(
                finding_id=str(item["id"]),
                title=str(item["title"]),
                default_target_url=str(item["target_url"]),
                raw_request_b64=str(item["raw_request_b64"]),
                check_kind=str(item["check_kind"]),
                preserve_host=bool(item.get("preserve_host", False)),
                secondary_url=item.get("secondary_url"),
                secondary_raw_b64=item.get("secondary_raw_b64"),
                extra_config=item.get("extra_config"),
            )
            sh_src = _render_http_replay_sh(
                safe_id=sid,
                default_target_url=str(item["target_url"]),
                raw_request_b64=str(item["raw_request_b64"]),
                secondary_url=item.get("secondary_url"),
            )
        elif kind == "mcp_stdio":
            py_src = _render_mcp_stdio_replay_py(
                finding_id=str(item["id"]),
                title=str(item["title"]),
                mcp_cmd=list(item["mcp_cmd"]),
                probe_id=str(item["probe_id"]),
                minimized_witness=dict(item["minimized_witness"]),
            )
            sh_src = _render_simple_sh(sid)
        else:
            py_src = _render_witness_replay_py(
                finding_id=str(item["id"]),
                source_kind=str(item.get("source_kind", "report")),
                title=str(item["title"]),
                witness=dict(item["witness"]),
                payload_b64=str(item.get("payload_b64", "")),
            )
            sh_src = _render_simple_sh(sid)

        _write_executable(py_path, py_src)
        _write_executable(sh_path, sh_src)
        generated_files.extend([str(py_path), str(sh_path)])

    index_lines = [
        "# CatDog Standalone Replay Artifacts",
        "",
        f"- Generated reproducers: `{len(items)}` (`{len(generated_files)}` files)",
        "- Contract: exit `1` reproduces failure (RED); exit `0` confirms fix (GREEN).",
        "",
    ]
    for fpath in generated_files:
        index_lines.append(f"- `{Path(fpath).name}`")
    index_md = "\n".join(index_lines).rstrip() + "\n"
    slop = lint_anti_slop(index_md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated REPLAY_INDEX.md failed anti-slop lint: {slop['hits']}")
    index_path = dest / "REPLAY_INDEX.md"
    index_path.write_text(index_md, encoding="utf-8")

    return {
        "generated_count": len(items),
        "files": generated_files,
        "index_md": str(index_path),
    }
