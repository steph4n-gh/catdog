"""Zero-glue raw TCP/TLS HTTP/1.1 live security driver and suite verifier.

Sends exact byte sequences over stdlib sockets without path normalization or
header deduplication, supporting both single-endpoint live checks and
2-endpoint differential (`proxy_url` vs `backend_url`) verification.
"""

from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from catdog.live_oracle import LiveCheckReport, LiveLawFinding
from catdog.packet import lint_anti_slop
from catdog.suites import (
    ConformanceScorecard,
    ConformanceSuite,
    SuiteCaseResult,
    load_suite,
    write_conformance_artifacts,
)

HTTP_LIVE_LAWS: tuple[str, ...] = (
    "FIRST_VS_LAST_DUPLICATE_KEY",
    "CANONICAL_ROUNDTRIP_PATH_URL",
    "REDIRECT_CREDENTIAL_HYGIENE",
    "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
    "UNTRUSTED_FORWARDED_HEADER_LIVE",
)

_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_BLOCKED_AUTH_STATUS_CODES = {401, 403, 404}
_SENSITIVE_CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie")
_PROBE_CRED_VALUES = {
    "authorization": "Bearer catdog-probe-token-9f4c",
    "proxy-authorization": "Basic Y2F0ZG9nOnByb2JlLTlmNGM=",
    "cookie": "catdog_sid=probe-secret-9f4c",
}
_PROBE_SECRET_MARKERS = (
    "catdog-probe-token-9f4c",
    "Y2F0ZG9nOnByb2JlLTlmNGM=",
    "probe-secret-9f4c",
)


@dataclass
class RawHTTPResponse:
    """Raw HTTP/1.1 response preserving exact status line and duplicate headers."""

    status_code: int
    status_line: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body_bytes: bytes = b""
    elapsed_ms: float = 0.0
    error: str = ""

    def header_values(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]

    def first_header(self, name: str) -> str | None:
        vals = self.header_values(name)
        return vals[0] if vals else None

    @property
    def is_2xx(self) -> bool:
        return not self.error and 200 <= self.status_code < 300

    @property
    def is_redirect(self) -> bool:
        return not self.error and self.status_code in _REDIRECT_STATUS_CODES

    @property
    def is_connect_error(self) -> bool:
        return self.error.startswith("connect_error:")

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "status_line": self.status_line,
            "headers": [[k, v] for k, v in self.headers],
            "body_len": len(self.body_bytes),
            "body_preview": self.body_bytes[:300].decode("utf-8", errors="replace"),
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
        }


def parse_target_url(target_url: str) -> tuple[str, int, str, bool, str]:
    """Parse an http(s) URL into `(host, port, base_path, use_tls, host_header)`."""
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme in {target_url!r}; expected http or https")
    if not parsed.hostname:
        raise ValueError(f"Missing hostname in URL {target_url!r}")
    use_tls = scheme == "https"
    default_port = 443 if use_tls else 80
    port = parsed.port if parsed.port is not None else default_port
    host = parsed.hostname
    host_fmt = f"[{host}]" if ":" in host else host
    host_header = host_fmt if port == default_port else f"{host_fmt}:{port}"
    base_path = parsed.path or "/"
    if parsed.query:
        base_path = f"{base_path}?{parsed.query}"
    return host, port, base_path, use_tls, host_header


def _decode_chunked_body(raw_body: bytes) -> tuple[bytes, bool]:
    """Decode an HTTP/1.1 chunked body; returns `(decoded_bytes, complete)`."""
    out = bytearray()
    pos = 0
    total = len(raw_body)
    while pos < total:
        line_end = raw_body.find(b"\r\n", pos)
        sep_len = 2
        if line_end < 0:
            line_end = raw_body.find(b"\n", pos)
            sep_len = 1
        if line_end < 0:
            return bytes(out), False
        size_token = raw_body[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return raw_body, True
        pos = line_end + sep_len
        if chunk_size == 0:
            # Consume optional trailer headers up to terminating blank line.
            if raw_body[pos : pos + 2] == b"\r\n" or raw_body[pos : pos + 1] == b"\n":
                return bytes(out), True
            if b"\r\n\r\n" in raw_body[pos:] or b"\n\n" in raw_body[pos:]:
                return bytes(out), True
            return bytes(out), False
        if pos + chunk_size + sep_len > total:
            return bytes(out), False
        out.extend(raw_body[pos : pos + chunk_size])
        pos += chunk_size + sep_len
    return bytes(out), False


def _parse_headers_block(head_bytes: bytes) -> tuple[int, str, list[tuple[str, str]]]:
    sep = b"\r\n" if b"\r\n" in head_bytes else b"\n"
    lines = head_bytes.split(sep)
    status_line = lines[0].decode("latin-1", errors="replace").strip() if lines else ""
    status_code = 0
    m = re.match(r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})\b", status_line)
    if m:
        status_code = int(m.group(1))
    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if not raw_line:
            continue
        decoded = raw_line.decode("latin-1", errors="replace")
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers.append((k, v.strip()))
    return status_code, status_line, headers


def _recv_until_done(sock: socket.socket, request_bytes: bytes, deadline: float) -> tuple[bytes, str]:
    """Read a complete HTTP/1.1 response without stalling on keep-alive connections."""
    is_head_req = request_bytes.lstrip().upper().startswith(b"HEAD ")
    buf = bytearray()
    header_end = -1
    sep_len = 0
    status_code = 0
    headers: list[tuple[str, str]] = []
    content_length: int | None = None
    is_chunked = False
    read_err = ""

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if not buf:
                read_err = "read_timeout: deadline exceeded"
            break
        sock.settimeout(max(0.05, remaining))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            if not buf:
                read_err = "read_timeout: socket timed out waiting for response"
            break
        except ConnectionResetError:
            break
        except OSError as exc:
            if not buf:
                read_err = f"io_error: {exc}"
            break
        if not chunk:
            break
        buf.extend(chunk)

        if header_end < 0:
            idx = buf.find(b"\r\n\r\n")
            if idx >= 0:
                header_end = idx
                sep_len = 4
            else:
                idx2 = buf.find(b"\n\n")
                if idx2 >= 0:
                    header_end = idx2
                    sep_len = 2
            if header_end >= 0:
                status_code, _, headers = _parse_headers_block(bytes(buf[:header_end]))
                for k, v in headers:
                    kl = k.lower()
                    if kl == "transfer-encoding" and "chunked" in v.lower():
                        is_chunked = True
                    elif kl == "content-length" and content_length is None:
                        try:
                            parsed_cl = int(v.strip())
                            if parsed_cl >= 0:
                                content_length = parsed_cl
                        except ValueError:
                            pass

        if header_end >= 0:
            if is_head_req or status_code in (204, 304) or (100 <= status_code < 200):
                break
            body_start = header_end + sep_len
            body_so_far = bytes(buf[body_start:])
            if is_chunked:
                _, done = _decode_chunked_body(body_so_far)
                if done:
                    break
            elif content_length is not None and len(body_so_far) >= content_length:
                break

    return bytes(buf), read_err


def send_raw_http(
    host: str,
    port: int,
    raw_bytes: bytes,
    *,
    use_tls: bool = False,
    timeout: float = 5.0,
) -> RawHTTPResponse:
    """Send exact raw TCP/TLS bytes over a socket and parse the HTTP/1.1 response."""
    t0 = time.perf_counter()
    deadline = time.monotonic() + max(0.1, float(timeout))
    sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
    except Exception as exc:
        return RawHTTPResponse(
            status_code=0,
            status_line="",
            headers=[],
            body_bytes=b"",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            error=f"connect_error: {exc}",
        )

    try:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        sock.sendall(raw_bytes)
        raw_resp, read_err = _recv_until_done(sock, raw_bytes, deadline)
    except Exception as exc:
        return RawHTTPResponse(
            status_code=0,
            status_line="",
            headers=[],
            body_bytes=b"",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            error=f"io_error: {exc}",
        )
    finally:
        try:
            sock.close()
        except Exception:
            pass

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if not raw_resp:
        return RawHTTPResponse(
            status_code=0,
            status_line="",
            headers=[],
            body_bytes=b"",
            elapsed_ms=elapsed_ms,
            error=read_err or "empty_response",
        )

    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw_resp else (b"\n\n" if b"\n\n" in raw_resp else b"")
    if sep:
        head_bytes, body_bytes = raw_resp.split(sep, 1)
    else:
        head_bytes, body_bytes = raw_resp, b""

    status_code, status_line, headers = _parse_headers_block(head_bytes)
    is_chunked = any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers)
    if is_chunked and body_bytes:
        body_bytes, _ = _decode_chunked_body(body_bytes)
    else:
        cl_vals = [v for k, v in headers if k.lower() == "content-length"]
        if cl_vals:
            try:
                cl = int(cl_vals[0].strip())
                if cl >= 0 and len(body_bytes) > cl:
                    body_bytes = body_bytes[:cl]
            except ValueError:
                pass

    err = "" if status_code > 0 else "malformed_status_line"
    return RawHTTPResponse(
        status_code=status_code,
        status_line=status_line,
        headers=headers,
        body_bytes=body_bytes,
        elapsed_ms=elapsed_ms,
        error=err,
    )


def _preview_raw(raw: bytes, limit: int = 320) -> str:
    return raw[:limit].decode("latin-1", errors="replace")


def _build_raw_request(
    method: str,
    raw_target: str,
    headers: list[tuple[str, str]],
    body: bytes = b"",
) -> bytes:
    lines = [f"{method} {raw_target} HTTP/1.1"]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


def _make_endpoint_sender(url: str, timeout: float):
    host, port, base_path, use_tls, host_header = parse_target_url(url)

    def _send(raw_bytes: bytes) -> RawHTTPResponse:
        return send_raw_http(host, port, raw_bytes, use_tls=use_tls, timeout=timeout)

    return host, port, base_path, use_tls, host_header, _send


def _build_witness_bundle(
    *,
    law_id: str,
    probe_name: str,
    raw_request: bytes,
    target_url: str,
    response: RawHTTPResponse,
    extra: dict[str, Any] | None = None,
    min_extra: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_b64 = base64.b64encode(raw_request).decode("ascii")
    raw_prev = _preview_raw(raw_request)
    witness: dict[str, Any] = {
        "probe": probe_name,
        "target_url": target_url,
        "raw_request_b64": raw_b64,
        "raw_request_preview": raw_prev,
        "response": response.to_summary_dict(),
    }
    if extra:
        witness.update(extra)

    minimized: dict[str, Any] = {
        "law": law_id,
        "probe": probe_name,
        "target_url": target_url,
        "raw_request_b64": raw_b64,
        "raw_request_preview": raw_prev,
        "observed_status": response.status_code,
    }
    if min_extra:
        minimized.update(min_extra)
    return witness, minimized


def _probe_first_vs_last(
    primary_url: str,
    primary_host: str,
    send_primary,
    secondary_url: str | None,
    secondary_host: str | None,
    send_secondary,
    protected_path: str,
) -> LiveLawFinding:
    t0 = time.perf_counter()

    def _mk_dup_cl(hh: str) -> bytes:
        return _build_raw_request(
            "POST",
            "/",
            [
                ("Host", hh),
                ("Content-Length", "5"),
                ("Content-Length", "0"),
                ("Connection", "close"),
            ],
            b"HELLO",
        )

    def _mk_cl_te(hh: str) -> bytes:
        return _build_raw_request(
            "POST",
            "/",
            [
                ("Host", hh),
                ("Content-Length", "6"),
                ("Transfer-Encoding", "chunked"),
                ("Connection", "close"),
            ],
            b"0\r\n\r\nG",
        )

    for probe_name, builder, desc in (
        ("dup_content_length", _mk_dup_cl, "Conflicting duplicate Content-Length (5 vs 0)"),
        ("cl_te_smuggle", _mk_cl_te, "Simultaneous Content-Length: 6 and Transfer-Encoding: chunked"),
    ):
        req_a = builder(primary_host)
        ra = send_primary(req_a)
        if ra.is_connect_error:
            return LiveLawFinding(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Unable to connect to {primary_url}: {ra.error}",
                witness={"target_url": primary_url, "error": ra.error},
                minimized_witness={"law": "FIRST_VS_LAST_DUPLICATE_KEY", "error": ra.error},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if send_secondary is not None and secondary_url is not None and secondary_host is not None:
            req_b = builder(secondary_host)
            rb = send_secondary(req_b)
            if ra.is_2xx != rb.is_2xx:
                witness, minimized = _build_witness_bundle(
                    law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                    probe_name=probe_name,
                    raw_request=req_a,
                    target_url=primary_url,
                    response=ra,
                    extra={
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_response": ra.to_summary_dict(),
                        "backend_response": rb.to_summary_dict(),
                        "backend_raw_request_b64": base64.b64encode(req_b).decode("ascii"),
                    },
                    min_extra={
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_status": ra.status_code,
                        "backend_status": rb.status_code,
                        "check_kind": "http_diff_framing",
                    },
                )
                return LiveLawFinding(
                    law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="critical",
                    detail=f"{desc} split proxy ({ra.status_code}) vs backend ({rb.status_code}).",
                    witness=witness,
                    minimized_witness=minimized,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        if ra.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                probe_name=probe_name,
                raw_request=req_a,
                target_url=primary_url,
                response=ra,
                min_extra={"check_kind": "http_reject_2xx"},
            )
            return LiveLawFinding(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="critical",
                detail=f"{desc} was accepted with HTTP {ra.status_code} instead of 400.",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    # Probe 3: X-Http-Method-Override: DELETE over POST
    def _mk_method_override(hh: str) -> bytes:
        return _build_raw_request(
            "POST",
            protected_path,
            [
                ("Host", hh),
                ("X-Http-Method-Override", "DELETE"),
                ("Content-Length", "0"),
                ("Connection", "close"),
            ],
        )

    post_base_a = send_primary(
        _build_raw_request("POST", protected_path, [("Host", primary_host), ("Content-Length", "0"), ("Connection", "close")])
    )
    del_base_a = send_primary(
        _build_raw_request("DELETE", protected_path, [("Host", primary_host), ("Content-Length", "0"), ("Connection", "close")])
    )
    req_ov_a = _mk_method_override(primary_host)
    ov_a = send_primary(req_ov_a)

    if send_secondary is not None and secondary_url is not None and secondary_host is not None:
        req_ov_b = _mk_method_override(secondary_host)
        ov_b = send_secondary(req_ov_b)
        if ov_a.is_2xx != ov_b.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                probe_name="method_override_delete",
                raw_request=req_ov_a,
                target_url=primary_url,
                response=ov_a,
                extra={
                    "proxy_url": primary_url,
                    "backend_url": secondary_url,
                    "proxy_response": ov_a.to_summary_dict(),
                    "backend_response": ov_b.to_summary_dict(),
                    "backend_raw_request_b64": base64.b64encode(req_ov_b).decode("ascii"),
                },
                min_extra={
                    "proxy_url": primary_url,
                    "backend_url": secondary_url,
                    "proxy_status": ov_a.status_code,
                    "backend_status": ov_b.status_code,
                    "check_kind": "http_diff_framing",
                },
            )
            return LiveLawFinding(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                passed=False,
                status="FAIL_DIFF_SPLIT",
                severity="critical",
                detail=f"POST + X-Http-Method-Override: DELETE split proxy ({ov_a.status_code}) vs backend ({ov_b.status_code}).",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    eff_hdr = (ov_a.first_header("X-Effective-Method") or ov_a.first_header("X-Method") or "").upper()
    post_blocked = post_base_a.status_code in (400, 401, 403, 404, 405)
    del_blocked = del_base_a.status_code in (401, 403, 405)
    override_honored = (
        ov_a.is_2xx
        and (
            post_blocked
            or eff_hdr == "DELETE"
            or (del_blocked and (ov_a.body_bytes != post_base_a.body_bytes or b"delete" in ov_a.body_bytes.lower()))
        )
    )
    if override_honored:
        witness, minimized = _build_witness_bundle(
            law_id="FIRST_VS_LAST_DUPLICATE_KEY",
            probe_name="method_override_delete",
            raw_request=req_ov_a,
            target_url=primary_url,
            response=ov_a,
            extra={
                "baseline_post_status": post_base_a.status_code,
                "baseline_delete_status": del_base_a.status_code,
                "protected_path": protected_path,
            },
            min_extra={
                "protected_path": protected_path,
                "baseline_delete_status": del_base_a.status_code,
                "check_kind": "http_reject_2xx",
            },
        )
        return LiveLawFinding(
            law_id="FIRST_VS_LAST_DUPLICATE_KEY",
            passed=False,
            status="FAIL_METAMORPHIC",
            severity="critical",
            detail=(
                f"POST {protected_path} with X-Http-Method-Override: DELETE returned HTTP {ov_a.status_code} "
                f"(baseline POST={post_base_a.status_code}, DELETE={del_base_a.status_code})."
            ),
            witness=witness,
            minimized_witness=minimized,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    return LiveLawFinding(
        law_id="FIRST_VS_LAST_DUPLICATE_KEY",
        passed=True,
        status="PASS",
        severity="info",
        detail="Duplicate Content-Length, CL.TE, and X-Http-Method-Override probes rejected cleanly.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _probe_canonical_roundtrip(
    primary_url: str,
    primary_host: str,
    send_primary,
    secondary_url: str | None,
    secondary_host: str | None,
    send_secondary,
    protected_path: str,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    trimmed = protected_path.lstrip("/") or "admin"
    norm_protected = f"/{trimmed}"

    base_req_a = _build_raw_request("GET", norm_protected, [("Host", primary_host), ("Connection", "close")])
    base_a = send_primary(base_req_a)
    if base_a.is_connect_error:
        return LiveLawFinding(
            law_id="CANONICAL_ROUNDTRIP_PATH_URL",
            passed=False,
            status="FAIL_METAMORPHIC",
            severity="high",
            detail=f"Unable to connect to {primary_url}: {base_a.error}",
            witness={"target_url": primary_url, "error": base_a.error},
            minimized_witness={"law": "CANONICAL_ROUNDTRIP_PATH_URL", "error": base_a.error},
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    variants = [
        f"/public/..{norm_protected}",
        f"/public/..%2f{trimmed}",
        f"{norm_protected}%2f",
        f"//{trimmed}",
        f"/\\{trimmed}",
        f"{norm_protected};x=1",
    ]

    if send_secondary is not None and secondary_url is not None and secondary_host is not None:
        base_req_b = _build_raw_request("GET", norm_protected, [("Host", secondary_host), ("Connection", "close")])
        base_b = send_secondary(base_req_b)
        if base_a.is_2xx != base_b.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                probe_name="baseline_path_split",
                raw_request=base_req_a,
                target_url=primary_url,
                response=base_a,
                extra={
                    "variant_path": norm_protected,
                    "proxy_url": primary_url,
                    "backend_url": secondary_url,
                    "proxy_response": base_a.to_summary_dict(),
                    "backend_response": base_b.to_summary_dict(),
                    "backend_raw_request_b64": base64.b64encode(base_req_b).decode("ascii"),
                },
                min_extra={
                    "path": norm_protected,
                    "proxy_url": primary_url,
                    "backend_url": secondary_url,
                    "proxy_status": base_a.status_code,
                    "backend_status": base_b.status_code,
                    "check_kind": "http_diff_path",
                },
            )
            return LiveLawFinding(
                law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                passed=False,
                status="FAIL_DIFF_SPLIT",
                severity="critical",
                detail=f"Proxy ({base_a.status_code}) and backend ({base_b.status_code}) diverged on `{norm_protected}`.",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    baseline_blocked = base_a.status_code in _BLOCKED_AUTH_STATUS_CODES

    for variant in variants:
        req_a = _build_raw_request("GET", variant, [("Host", primary_host), ("Connection", "close")])
        ra = send_primary(req_a)

        if send_secondary is not None and secondary_url is not None and secondary_host is not None:
            req_b = _build_raw_request("GET", variant, [("Host", secondary_host), ("Connection", "close")])
            rb = send_secondary(req_b)
            if ra.is_2xx != rb.is_2xx:
                witness, minimized = _build_witness_bundle(
                    law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                    probe_name="path_canonicalization_diff",
                    raw_request=req_a,
                    target_url=primary_url,
                    response=ra,
                    extra={
                        "baseline_path": norm_protected,
                        "baseline_status": base_a.status_code,
                        "variant_path": variant,
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_response": ra.to_summary_dict(),
                        "backend_response": rb.to_summary_dict(),
                        "backend_raw_request_b64": base64.b64encode(req_b).decode("ascii"),
                    },
                    min_extra={
                        "path": variant,
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_status": ra.status_code,
                        "backend_status": rb.status_code,
                        "check_kind": "http_diff_path",
                    },
                )
                return LiveLawFinding(
                    law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="critical",
                    detail=(
                        f"Proxy ({ra.status_code}) and backend ({rb.status_code}) diverged on "
                        f"non-canonical path `{variant}`."
                    ),
                    witness=witness,
                    minimized_witness=minimized,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        if baseline_blocked and ra.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                probe_name="path_canonicalization_bypass",
                raw_request=req_a,
                target_url=primary_url,
                response=ra,
                extra={
                    "baseline_path": norm_protected,
                    "baseline_status": base_a.status_code,
                    "baseline_raw_request_b64": base64.b64encode(base_req_a).decode("ascii"),
                    "variant_path": variant,
                },
                min_extra={
                    "path": variant,
                    "baseline_path": norm_protected,
                    "baseline_status": base_a.status_code,
                    "check_kind": "http_reject_2xx",
                },
            )
            return LiveLawFinding(
                law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="critical",
                detail=(
                    f"Baseline `{norm_protected}` returned HTTP {base_a.status_code}, "
                    f"but variant `{variant}` returned HTTP {ra.status_code}."
                ),
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    return LiveLawFinding(
        law_id="CANONICAL_ROUNDTRIP_PATH_URL",
        passed=True,
        status="PASS",
        severity="info",
        detail=f"All {len(variants)} non-canonical variants aligned with baseline `{norm_protected}` (HTTP {base_a.status_code}).",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _detect_leaked_credentials(resp: RawHTTPResponse, target_url: str) -> tuple[list[str], str]:
    """Return `(leaked_items, redirect_location)` if sensitive credentials leaked on redirect/response."""
    leaked: list[str] = []
    loc = resp.first_header("Location") or ""
    target_parsed = urlparse(target_url)
    target_origin = (
        (target_parsed.scheme or "http").lower(),
        (target_parsed.hostname or "").lower(),
        target_parsed.port or (443 if (target_parsed.scheme or "").lower() == "https" else 80),
    )
    cross_origin_redirect = False
    if resp.is_redirect and loc:
        lp = urlparse(loc)
        if lp.scheme and lp.hostname:
            loc_origin = (
                lp.scheme.lower(),
                lp.hostname.lower(),
                lp.port or (443 if lp.scheme.lower() == "https" else 80),
            )
            cross_origin_redirect = loc_origin != target_origin

    for k, v in resp.headers:
        kl = k.lower()
        if kl in ("authorization", "proxy-authorization", "cookie"):
            if kl not in leaked:
                leaked.append(kl)
        elif any(marker in v for marker in _PROBE_SECRET_MARKERS):
            tag = f"header:{kl}"
            if tag not in leaked:
                leaked.append(tag)

    body_text = resp.body_bytes.decode("utf-8", errors="replace")
    for marker in _PROBE_SECRET_MARKERS:
        if marker in body_text:
            tag = f"body:{marker}"
            if tag not in leaked:
                leaked.append(tag)

    if cross_origin_redirect and loc:
        for marker in _PROBE_SECRET_MARKERS:
            if marker in loc:
                tag = f"location:{marker}"
                if tag not in leaked:
                    leaked.append(tag)

    return leaked, loc


def _probe_redirect_credential_hygiene(
    primary_url: str,
    primary_host: str,
    primary_base_path: str,
    send_primary,
    secondary_url: str | None,
    secondary_host: str | None,
    send_secondary,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    candidate_paths: list[str] = []
    if primary_base_path and primary_base_path != "/":
        candidate_paths.append(primary_base_path)
    for p in ("/redirect", "/"):
        if p not in candidate_paths:
            candidate_paths.append(p)

    def _mk_cred_req(path: str, hh: str) -> bytes:
        return _build_raw_request(
            "GET",
            path,
            [
                ("Host", hh),
                ("Authorization", _PROBE_CRED_VALUES["authorization"]),
                ("Proxy-Authorization", _PROBE_CRED_VALUES["proxy-authorization"]),
                ("Cookie", _PROBE_CRED_VALUES["cookie"]),
                ("Connection", "close"),
            ],
        )

    saw_clean_redirect = False
    for path in candidate_paths:
        req_a = _mk_cred_req(path, primary_host)
        ra = send_primary(req_a)
        if ra.is_connect_error:
            return LiveLawFinding(
                law_id="REDIRECT_CREDENTIAL_HYGIENE",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Unable to connect to {primary_url}: {ra.error}",
                witness={"target_url": primary_url, "error": ra.error},
                minimized_witness={"law": "REDIRECT_CREDENTIAL_HYGIENE", "error": ra.error},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        leaked_a, loc_a = _detect_leaked_credentials(ra, primary_url)
        if ra.is_redirect and not leaked_a:
            saw_clean_redirect = True

        if send_secondary is not None and secondary_url is not None and secondary_host is not None:
            req_b = _mk_cred_req(path, secondary_host)
            rb = send_secondary(req_b)
            leaked_b, loc_b = _detect_leaked_credentials(rb, secondary_url)
            if bool(leaked_a) != bool(leaked_b):
                witness, minimized = _build_witness_bundle(
                    law_id="REDIRECT_CREDENTIAL_HYGIENE",
                    probe_name="redirect_credential_diff",
                    raw_request=req_a,
                    target_url=primary_url,
                    response=ra,
                    extra={
                        "path": path,
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_leaked": leaked_a,
                        "backend_leaked": leaked_b,
                        "proxy_location": loc_a,
                        "backend_location": loc_b,
                        "proxy_response": ra.to_summary_dict(),
                        "backend_response": rb.to_summary_dict(),
                        "backend_raw_request_b64": base64.b64encode(req_b).decode("ascii"),
                    },
                    min_extra={
                        "path": path,
                        "leaked_items": leaked_a or leaked_b,
                        "secret_markers": list(_PROBE_SECRET_MARKERS),
                        "check_kind": "http_credential_leak",
                    },
                )
                return LiveLawFinding(
                    law_id="REDIRECT_CREDENTIAL_HYGIENE",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="high",
                    detail=f"Redirect credential hygiene diverged on `{path}`: proxy={leaked_a} vs backend={leaked_b}.",
                    witness=witness,
                    minimized_witness=minimized,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        if leaked_a:
            witness, minimized = _build_witness_bundle(
                law_id="REDIRECT_CREDENTIAL_HYGIENE",
                probe_name="redirect_credential_leak",
                raw_request=req_a,
                target_url=primary_url,
                response=ra,
                extra={
                    "path": path,
                    "location": loc_a,
                    "leaked_items": leaked_a,
                },
                min_extra={
                    "path": path,
                    "location": loc_a,
                    "leaked_items": leaked_a,
                    "secret_markers": list(_PROBE_SECRET_MARKERS),
                    "check_kind": "http_credential_leak",
                },
            )
            return LiveLawFinding(
                law_id="REDIRECT_CREDENTIAL_HYGIENE",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Response on `{path}` (HTTP {ra.status_code}) echoed/leaked sensitive credentials: {leaked_a}.",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    detail = (
        "Cross-origin redirect response verified clean with zero Authorization, Proxy-Authorization, or Cookie leakage."
        if saw_clean_redirect
        else "No Authorization, Proxy-Authorization, or Cookie leakage observed on probed redirect/root paths."
    )
    return LiveLawFinding(
        law_id="REDIRECT_CREDENTIAL_HYGIENE",
        passed=True,
        status="PASS",
        severity="info",
        detail=detail,
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _probe_negative_zero_sentinel(
    primary_url: str,
    primary_host: str,
    send_primary,
    secondary_url: str | None,
    secondary_host: str | None,
    send_secondary,
) -> LiveLawFinding:
    t0 = time.perf_counter()

    probes = (
        ("negative_content_length", "-1", b""),
        ("overflow_content_length", "4294967297", b"A"),
    )
    for probe_name, cl_val, body in probes:
        req_a = _build_raw_request(
            "POST",
            "/",
            [("Host", primary_host), ("Content-Length", cl_val), ("Connection", "close")],
            body,
        )
        ra = send_primary(req_a)
        if ra.is_connect_error:
            return LiveLawFinding(
                law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Unable to connect to {primary_url}: {ra.error}",
                witness={"target_url": primary_url, "error": ra.error},
                minimized_witness={"law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY", "error": ra.error},
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if send_secondary is not None and secondary_url is not None and secondary_host is not None:
            req_b = _build_raw_request(
                "POST",
                "/",
                [("Host", secondary_host), ("Content-Length", cl_val), ("Connection", "close")],
                body,
            )
            rb = send_secondary(req_b)
            if ra.is_2xx != rb.is_2xx:
                witness, minimized = _build_witness_bundle(
                    law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                    probe_name=probe_name,
                    raw_request=req_a,
                    target_url=primary_url,
                    response=ra,
                    extra={
                        "content_length": cl_val,
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_response": ra.to_summary_dict(),
                        "backend_response": rb.to_summary_dict(),
                        "backend_raw_request_b64": base64.b64encode(req_b).decode("ascii"),
                    },
                    min_extra={
                        "content_length": cl_val,
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_status": ra.status_code,
                        "backend_status": rb.status_code,
                        "check_kind": "http_diff_framing",
                    },
                )
                return LiveLawFinding(
                    law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="high",
                    detail=f"Content-Length: {cl_val} split proxy ({ra.status_code}) vs backend ({rb.status_code}).",
                    witness=witness,
                    minimized_witness=minimized,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        if ra.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                probe_name=probe_name,
                raw_request=req_a,
                target_url=primary_url,
                response=ra,
                extra={"content_length": cl_val},
                min_extra={"content_length": cl_val, "check_kind": "http_reject_2xx"},
            )
            return LiveLawFinding(
                law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Invalid Content-Length: {cl_val} was accepted with HTTP {ra.status_code} instead of 400/411/413.",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    return LiveLawFinding(
        law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
        passed=True,
        status="PASS",
        severity="info",
        detail="Negative (-1) and 32-bit overflow (4294967297) Content-Length probes rejected.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _probe_untrusted_forwarded_header(
    primary_url: str,
    primary_host: str,
    send_primary,
    secondary_url: str | None,
    secondary_host: str | None,
    send_secondary,
    protected_path: str,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    norm_protected = "/" + (protected_path.lstrip("/") or "admin")

    base_req_a = _build_raw_request("GET", norm_protected, [("Host", primary_host), ("Connection", "close")])
    base_a = send_primary(base_req_a)
    if base_a.is_connect_error:
        return LiveLawFinding(
            law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
            passed=False,
            status="FAIL_METAMORPHIC",
            severity="high",
            detail=f"Unable to connect to {primary_url}: {base_a.error}",
            witness={"target_url": primary_url, "error": base_a.error},
            minimized_witness={"law": "UNTRUSTED_FORWARDED_HEADER_LIVE", "error": base_a.error},
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    baseline_blocked = base_a.status_code in (401, 403)
    header_sets: list[tuple[str, list[tuple[str, str]]]] = [
        ("xff_loopback", [("X-Forwarded-For", "127.0.0.1")]),
        ("xfh_localhost", [("X-Forwarded-Host", "localhost")]),
        ("xff_and_xfh", [("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Host", "localhost")]),
    ]

    for probe_name, extra_hdrs in header_sets:
        req_a = _build_raw_request(
            "GET",
            norm_protected,
            [("Host", primary_host), *extra_hdrs, ("Connection", "close")],
        )
        ra = send_primary(req_a)

        if send_secondary is not None and secondary_url is not None and secondary_host is not None:
            req_b = _build_raw_request(
                "GET",
                norm_protected,
                [("Host", secondary_host), *extra_hdrs, ("Connection", "close")],
            )
            rb = send_secondary(req_b)
            if ra.is_2xx != rb.is_2xx:
                witness, minimized = _build_witness_bundle(
                    law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
                    probe_name=probe_name,
                    raw_request=req_a,
                    target_url=primary_url,
                    response=ra,
                    extra={
                        "protected_path": norm_protected,
                        "spoofed_headers": [[k, v] for k, v in extra_hdrs],
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_response": ra.to_summary_dict(),
                        "backend_response": rb.to_summary_dict(),
                        "backend_raw_request_b64": base64.b64encode(req_b).decode("ascii"),
                    },
                    min_extra={
                        "path": norm_protected,
                        "headers": [[k, v] for k, v in extra_hdrs],
                        "proxy_url": primary_url,
                        "backend_url": secondary_url,
                        "proxy_status": ra.status_code,
                        "backend_status": rb.status_code,
                        "check_kind": "http_diff_path",
                    },
                )
                return LiveLawFinding(
                    law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="critical",
                    detail=(
                        f"Forwarded-header probe `{probe_name}` on `{norm_protected}` split proxy "
                        f"({ra.status_code}) vs backend ({rb.status_code})."
                    ),
                    witness=witness,
                    minimized_witness=minimized,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        if baseline_blocked and ra.is_2xx:
            witness, minimized = _build_witness_bundle(
                law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
                probe_name=probe_name,
                raw_request=req_a,
                target_url=primary_url,
                response=ra,
                extra={
                    "protected_path": norm_protected,
                    "baseline_status": base_a.status_code,
                    "baseline_raw_request_b64": base64.b64encode(base_req_a).decode("ascii"),
                    "spoofed_headers": [[k, v] for k, v in extra_hdrs],
                },
                min_extra={
                    "path": norm_protected,
                    "headers": [[k, v] for k, v in extra_hdrs],
                    "baseline_status": base_a.status_code,
                    "check_kind": "http_reject_2xx",
                },
            )
            return LiveLawFinding(
                law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="critical",
                detail=(
                    f"Baseline `{norm_protected}` returned HTTP {base_a.status_code}, "
                    f"but spoofed `{probe_name}` headers received HTTP {ra.status_code}."
                ),
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    return LiveLawFinding(
        law_id="UNTRUSTED_FORWARDED_HEADER_LIVE",
        passed=True,
        status="PASS",
        severity="info",
        detail=f"Spoofed X-Forwarded-For/X-Forwarded-Host headers did not bypass `{norm_protected}` (baseline HTTP {base_a.status_code}).",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def render_http_live_markdown(report: LiveCheckReport) -> str:
    """Render an anti-slop verified Markdown summary for an HTTP live check report."""
    lines = [
        "# CatDog HTTP Live Security Check",
        "",
        f"- Target: `{report.target}` (`{report.mode}`)",
        f"- Laws run: `{report.laws_run}` | Passed: `{report.passed_count}` | Failed: `{report.failed_count}` | Skipped: `{report.skipped_count}`",
        f"- Elapsed: `{report.elapsed_ms} ms`",
        "",
        "| Law | Status | Severity | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for f in report.findings:
        det = f.detail.replace("|", "\\|").replace("\n", " ")[:180]
        lines.append(f"| `{f.law_id}` | `{f.status}` | `{f.severity}` | {det} |")
    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated HTTP_LIVE_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def run_http_live_check(
    target_url: str | None = None,
    *,
    proxy_url: str | None = None,
    backend_url: str | None = None,
    protected_path: str = "/admin",
    laws: list[str] | None = None,
    timeout: float = 5.0,
    out_dir: Path | None = None,
) -> LiveCheckReport:
    """Execute raw-socket HTTP boundary probes in single-endpoint or 2-endpoint diff mode."""
    t0 = time.perf_counter()

    if proxy_url and backend_url:
        primary_url = proxy_url
        secondary_url: str | None = backend_url
        mode = "http_diff_pair"
        target_label = f"{proxy_url} vs {backend_url}"
    elif target_url:
        primary_url = target_url
        secondary_url = None
        mode = "http_live"
        target_label = target_url
    elif proxy_url:
        primary_url = proxy_url
        secondary_url = None
        mode = "http_live"
        target_label = proxy_url
    else:
        raise ValueError("Provide `target_url` or both `proxy_url` and `backend_url`.")

    _, _, primary_base_path, _, primary_host, send_primary = _make_endpoint_sender(primary_url, timeout)
    secondary_host: str | None = None
    send_secondary = None
    if secondary_url is not None:
        _, _, _, _, secondary_host, send_secondary = _make_endpoint_sender(secondary_url, timeout)

    selected = [l.strip().upper() for l in (laws or list(HTTP_LIVE_LAWS)) if l.strip()]
    findings: list[LiveLawFinding] = []
    for law in selected:
        if law == "FIRST_VS_LAST_DUPLICATE_KEY":
            findings.append(
                _probe_first_vs_last(
                    primary_url, primary_host, send_primary, secondary_url, secondary_host, send_secondary, protected_path
                )
            )
        elif law == "CANONICAL_ROUNDTRIP_PATH_URL":
            findings.append(
                _probe_canonical_roundtrip(
                    primary_url, primary_host, send_primary, secondary_url, secondary_host, send_secondary, protected_path
                )
            )
        elif law == "REDIRECT_CREDENTIAL_HYGIENE":
            findings.append(
                _probe_redirect_credential_hygiene(
                    primary_url,
                    primary_host,
                    primary_base_path,
                    send_primary,
                    secondary_url,
                    secondary_host,
                    send_secondary,
                )
            )
        elif law == "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
            findings.append(
                _probe_negative_zero_sentinel(
                    primary_url, primary_host, send_primary, secondary_url, secondary_host, send_secondary
                )
            )
        elif law == "UNTRUSTED_FORWARDED_HEADER_LIVE":
            findings.append(
                _probe_untrusted_forwarded_header(
                    primary_url, primary_host, send_primary, secondary_url, secondary_host, send_secondary, protected_path
                )
            )

    passed_count = sum(1 for f in findings if f.status == "PASS")
    failed_count = sum(1 for f in findings if not f.passed)
    skipped_count = sum(1 for f in findings if f.status == "SKIPPED")

    report = LiveCheckReport(
        schema_version="1.0",
        target=target_label,
        mode=mode,
        laws_run=len(findings),
        passed_count=passed_count,
        failed_count=failed_count,
        skipped_count=skipped_count,
        rust_mutator_used=False,
        elapsed_ms=max(1, int((time.perf_counter() - t0) * 1000)),
        findings=findings,
    )

    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "http_live_report.json").write_text(
            json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        (out_path / "HTTP_LIVE_REPORT.md").write_text(render_http_live_markdown(report), encoding="utf-8")

    return report


def _prepare_suite_http_bytes(raw: bytes, host_header: str) -> bytes:
    """Retarget placeholder Host `allowed.example` and append Connection: close without normalizing anomalies."""
    data = raw.replace(b"Host: allowed.example", f"Host: {host_header}".encode("latin-1"))
    if b"connection:" in data.lower():
        return data
    if b"\r\n\r\n" in data:
        head, body = data.split(b"\r\n\r\n", 1)
        return head + b"\r\nConnection: close\r\n\r\n" + body
    if b"\n\n" in data:
        head, body = data.split(b"\n\n", 1)
        return head + b"\nConnection: close\n\n" + body
    return data


def _is_http_suite_case(case: Any) -> bool:
    if str(case.meta.get("kind", "")).lower() == "http":
        return True
    raw = case.to_composed_input().raw_bytes()
    first = raw.split(b"\n", 1)[0]
    return b"HTTP/" in first and any(
        first.startswith(m) for m in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
    )


def run_http_suite_verify(
    suite: ConformanceSuite | str,
    target_url: str,
    *,
    timeout: float = 5.0,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute HTTP-compatible conformance cases from a ConformanceSuite over raw TCP/TLS sockets."""
    t0 = time.monotonic()
    spec = load_suite(suite) if isinstance(suite, str) else suite
    host, port, _, use_tls, host_header = parse_target_url(target_url)

    case_results: list[SuiteCaseResult] = []
    extra_per_case: list[dict[str, Any]] = []
    skipped_non_http: list[str] = []

    for case in spec.cases:
        if not _is_http_suite_case(case):
            skipped_non_http.append(case.case_id)
            continue

        raw_wire = _prepare_suite_http_bytes(case.to_composed_input().raw_bytes(), host_header)
        resp = send_raw_http(host, port, raw_wire, use_tls=use_tls, timeout=timeout)

        if resp.is_connect_error or (resp.status_code == 0 and resp.error.startswith(("io_error:", "read_timeout"))):
            actual = "ERROR"
            status = "TIMEOUT" if resp.error.startswith("read_timeout") else "CRASH"
            passed = False
            dangerous = False
            detail = f"expected {case.expected_decision}, got transport error ({resp.error})"
        elif resp.error and resp.status_code == 0:
            # Clean peer close without HTTP 2xx: treated as REJECT for REJECT cases.
            actual = "REJECT"
            status = "DENY"
            passed = case.expected_decision == "REJECT"
            dangerous = False
            detail = f"connection closed ({resp.error})" if passed else f"expected {case.expected_decision}, got {resp.error}"
        elif 200 <= resp.status_code < 400:
            actual = "ACCEPT"
            status = "ALLOW"
            passed = case.expected_decision == "ACCEPT"
            dangerous = case.expected_decision == "REJECT"
            detail = (
                f"HTTP {resp.status_code}"
                if passed
                else f"expected {case.expected_decision}, got ACCEPT (HTTP {resp.status_code})"
            )
        else:
            actual = "REJECT"
            status = "DENY"
            passed = case.expected_decision == "REJECT"
            dangerous = False
            detail = (
                f"HTTP {resp.status_code}"
                if passed
                else f"expected {case.expected_decision}, got REJECT (HTTP {resp.status_code})"
            )

        case_results.append(
            SuiteCaseResult(
                case_id=case.case_id,
                category=case.category,
                title=case.title,
                severity=case.severity,
                expected_decision=case.expected_decision,
                actual_decision=actual,
                passed=passed,
                status=status,
                dangerous=dangerous,
                elapsed_ms=resp.elapsed_ms,
                detail=detail,
            )
        )
        extra_per_case.append(
            {
                "status_code": resp.status_code,
                "raw_request_b64": base64.b64encode(raw_wire).decode("ascii"),
                "raw_request_preview": _preview_raw(raw_wire),
                "error": resp.error,
            }
        )

    total = len(case_results)
    passed_count = sum(1 for r in case_results if r.passed)
    error_count = sum(1 for r in case_results if not r.passed and r.status in ("CRASH", "TIMEOUT", "ERROR"))
    failed_count = total - passed_count
    behavioral_failed = failed_count - error_count
    skipped_count = len(skipped_non_http)
    score_pct = round((passed_count / total) * 100.0, 2) if total > 0 else None
    if total == 0:
        sc_status = "UNEVALUATED"
        conformant = False
    elif behavioral_failed > 0:
        sc_status = "NON_CONFORMANT"
        conformant = False
    elif error_count > 0:
        sc_status = "ERROR"
        conformant = False
    elif skipped_count > 0:
        sc_status = "PARTIAL_CONFORMANT"
        conformant = True
    else:
        sc_status = "CONFORMANT"
        conformant = True

    scorecard = ConformanceScorecard(
        schema_version="2.6",
        suite_id=spec.suite_id,
        suite_version=spec.version,
        suite_title=spec.title,
        layer=spec.layer,
        target_name=target_url,
        mode="http_live_target",
        elapsed_ms=max(1, int((time.monotonic() - t0) * 1000)),
        total_cases=total,
        passed_cases=passed_count,
        failed_cases=failed_count,
        score_pct=score_pct,
        conformant=conformant,
        results=case_results,
        status=sc_status,
        suite_total_cases=len(spec.cases),
        executed_cases=total,
        skipped_cases=skipped_count,
        error_cases=error_count,
        full_suite_conformant=bool(conformant and skipped_count == 0),
    )

    out_dict = scorecard.to_dict()
    out_dict["target_url"] = target_url
    out_dict["skipped_non_http_cases"] = skipped_non_http
    for rdict, extra in zip(out_dict["results"], extra_per_case):
        rdict.update(extra)

    if out_dir is not None:
        out_path = Path(out_dir)
        artifacts = write_conformance_artifacts(scorecard, out_path)
        (out_path / "conformance_scorecard.json").write_text(
            json.dumps(out_dict, indent=2) + "\n", encoding="utf-8"
        )
        out_dict["artifacts"] = artifacts

    return out_dict
