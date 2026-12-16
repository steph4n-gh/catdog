"""Coverage- and behavioral-guided fuzzing primitives for CatDog.

Provides:
- `PythonCoverageTracer` & `wrap_callable_with_coverage`: zero-setup Python line/branch edge
  tracing via Python 3.12+ `sys.monitoring` with safe `sys.settrace` fallback.
- `extract_behavioral_features`: deterministic black-box behavioral feedback extraction from
  cross-node verdicts so uninstrumented HTTP/NDJSON workers still drive corpus growth.
- `chain_rust_mutations`: 2-3 step multi-op mutation chaining across compatible formats using
  `catdog-mutators` (with deterministic Python fallback).
- `load_corpus_dir` & `save_seed_to_corpus`: deduplicated SHA-256 `.bin` corpus persistence
  with a compact `manifest.json` index.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import random
import re
import select
import subprocess
import sys
import sysconfig
import tempfile
import threading
import types
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from catdog.binaries import find_mutators_bin_optional

REPO_ROOT = Path(__file__).resolve().parent.parent
_SELF_REALPATH = os.path.realpath(__file__)
_MONITORING_LOCK = threading.Lock()

# Prefer free PEP 669 tool IDs first so debuggers (0), coverage.py (1), and profilers (2)
# are left untouched whenever possible.
_MONITORING_TOOL_CANDIDATES: tuple[int, ...] = (4, 3, 2, 5, 1)


def _collect_excluded_roots() -> tuple[str, ...]:
    """Return normalized stdlib and site-packages directory prefixes to skip during tracing."""
    roots: set[str] = set()
    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib", "purelib", "platlib"):
        val = paths.get(key)
        if val:
            rp = os.path.realpath(val)
            roots.add(rp if rp.endswith(os.sep) else rp + os.sep)
    os_dir = os.path.dirname(os.path.realpath(os.__file__))
    if os_dir:
        roots.add(os_dir if os_dir.endswith(os.sep) else os_dir + os.sep)
    return tuple(sorted(roots))


def _collect_stdlib_only_roots() -> tuple[str, ...]:
    roots: set[str] = set()
    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib"):
        val = paths.get(key)
        if val:
            rp = os.path.realpath(val)
            roots.add(rp if rp.endswith(os.sep) else rp + os.sep)
    os_dir = os.path.dirname(os.path.realpath(os.__file__))
    if os_dir:
        roots.add(os_dir if os_dir.endswith(os.sep) else os_dir + os.sep)
    return tuple(sorted(roots))


_EXCLUDED_LIBRARY_ROOTS = _collect_excluded_roots()
_STDLIB_ONLY_ROOTS = _collect_stdlib_only_roots()


def _unwrap_callable_file(fn: Callable[..., Any]) -> str | None:
    """Resolve the defining source file for a Python callable, if available."""
    cur: Any = fn
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, functools.partial):
            cur = cur.func
            continue
        code = getattr(cur, "__code__", None)
        if code is None and hasattr(cur, "__func__"):
            code = getattr(cur.__func__, "__code__", None)
        if code is None and callable(cur) and not isinstance(cur, type):
            call_attr = getattr(cur, "__call__", None)
            code = getattr(call_attr, "__code__", None)
        if code is not None:
            fname = getattr(code, "co_filename", "")
            if fname and not fname.startswith("<"):
                return os.path.realpath(fname)
            return None
        wrapped = getattr(cur, "__wrapped__", None)
        if wrapped is not None:
            cur = wrapped
            continue
        break
    return None


def _hash_edge(norm_filename: str, prev_line: int, cur_line: int) -> str:
    raw = f"{norm_filename}:{prev_line}->{cur_line}".encode("utf-8", errors="replace")
    return f"pyedge:{hashlib.blake2s(raw, digest_size=6).hexdigest()}"


# =============================================================================
# 1. Zero-Setup Python Coverage Tracer (`sys.monitoring` + `sys.settrace`)
# =============================================================================


class PythonCoverageTracer:
    """Captures executed `(filename, prev_line -> cur_line)` edge hashes for Python callables.

    Uses Python 3.12+ `sys.monitoring` when a tool ID is available and falls back cleanly to
    `sys.settrace` on Python 3.11 or when all monitoring tool IDs are busy. Monitoring hooks
    and trace functions are always restored in `finally:` blocks so pytest and external
    tracers are unaffected.
    """

    def __init__(
        self,
        *,
        include_files: Iterable[str | Path] | None = None,
        exclude_files: Iterable[str | Path] | None = None,
        prefer_monitoring: bool = True,
    ) -> None:
        self._include_raw: set[str] = set()
        self._include_real: set[str] = set()
        if include_files is not None:
            for item in include_files:
                s = str(item)
                if not s:
                    continue
                self._include_raw.add(s)
                if not s.startswith("<"):
                    self._include_real.add(os.path.realpath(s))

        self._exclude_real: set[str] = {_SELF_REALPATH}
        if exclude_files is not None:
            for item in exclude_files:
                s = str(item)
                if s and not s.startswith("<"):
                    self._exclude_real.add(os.path.realpath(s))

        self.prefer_monitoring = bool(prefer_monitoring)
        self.last_backend: str = ""

    def _build_filter(
        self,
        extra_allow_file: str | None,
    ) -> Callable[[types.CodeType], str | None]:
        """Build a fast per-trace code filter returning normalized filename or None."""
        cache: dict[types.CodeType, str | None] = {}
        file_cache: dict[str, str | None] = {}
        include_real = self._include_real
        include_raw = self._include_raw
        exclude_real = self._exclude_real
        has_explicit_includes = bool(include_real or include_raw)

        def check_filename(raw_name: str) -> str | None:
            if not raw_name:
                return None
            if raw_name.startswith("<"):
                return raw_name if raw_name in include_raw else None

            rp = os.path.realpath(raw_name)
            if rp in exclude_real:
                return None

            if has_explicit_includes:
                if rp in include_real or raw_name in include_raw:
                    return rp
                return None

            if extra_allow_file is not None and rp == extra_allow_file:
                return rp

            for prefix in _EXCLUDED_LIBRARY_ROOTS:
                if rp.startswith(prefix):
                    return None
            return rp

        def filter_code(code: types.CodeType) -> str | None:
            hit = cache.get(code, ...)
            if hit is not ...:
                return hit  # type: ignore[return-value]
            raw_name = code.co_filename
            if raw_name in file_cache:
                res = file_cache[raw_name]
            else:
                res = check_filename(raw_name)
                file_cache[raw_name] = res
            cache[code] = res
            return res

        return filter_code

    def _acquire_monitoring_tool_id(self) -> int | None:
        if not self.prefer_monitoring or not hasattr(sys, "monitoring"):
            return None
        mon = sys.monitoring
        with _MONITORING_LOCK:
            for tid in _MONITORING_TOOL_CANDIDATES:
                try:
                    if mon.get_tool(tid) is not None:
                        continue
                    mon.use_tool_id(tid, "catdog_coverage_fuzz")
                    return tid
                except ValueError:
                    continue
        return None

    def _trace_with_monitoring(
        self,
        tool_id: int,
        fn: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        filter_code: Callable[[types.CodeType], str | None],
    ) -> tuple[Any, list[str]]:
        mon = sys.monitoring
        events = mon.events
        edges: set[str] = set()
        prev_line_by_code: dict[types.CodeType, int] = {}

        def on_py_start(code: types.CodeType, _offset: int) -> None:
            if filter_code(code) is not None:
                prev_line_by_code[code] = 0

        def on_line(code: types.CodeType, line_number: int) -> None:
            norm = filter_code(code)
            if norm is None:
                return
            prev = prev_line_by_code.get(code, 0)
            edges.add(_hash_edge(norm, prev, line_number))
            prev_line_by_code[code] = line_number

        self.last_backend = "sys.monitoring"
        try:
            mon.register_callback(tool_id, events.PY_START, on_py_start)
            mon.register_callback(tool_id, events.LINE, on_line)
            mon.set_events(tool_id, events.PY_START | events.LINE)
            result = fn(*args, **kwargs)
        finally:
            try:
                mon.set_events(tool_id, 0)
            except Exception:
                pass
            for ev in (events.LINE, events.PY_START):
                try:
                    mon.register_callback(tool_id, ev, None)
                except Exception:
                    pass
            try:
                mon.free_tool_id(tool_id)
            except Exception:
                pass
        return result, sorted(edges)

    def _trace_with_settrace(
        self,
        fn: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        filter_code: Callable[[types.CodeType], str | None],
    ) -> tuple[Any, list[str]]:
        prev_trace = sys.gettrace()
        edges: set[str] = set()
        prev_lines: dict[int, int] = {}
        chained: dict[int, Any] = {}

        def _invoke_prev(frame: types.FrameType, event: str, arg: Any) -> Any:
            if prev_trace is None:
                return None
            fid = id(frame)
            if event == "call":
                try:
                    local_fn = prev_trace(frame, event, arg)
                except Exception:
                    local_fn = None
                if local_fn is not None:
                    chained[fid] = local_fn
                return local_fn
            local_fn = chained.get(fid)
            if local_fn is None:
                return None
            try:
                next_fn = local_fn(frame, event, arg)
            except Exception:
                next_fn = None
            if event == "return" or next_fn is None:
                chained.pop(fid, None)
            else:
                chained[fid] = next_fn
            return next_fn

        def _tracer(frame: types.FrameType, event: str, arg: Any) -> Any:
            if event == "call":
                norm = filter_code(frame.f_code)
                if norm is None:
                    return _invoke_prev(frame, event, arg)
                prev_lines[id(frame)] = 0
                _invoke_prev(frame, event, arg)
                return _tracer
            if event == "line":
                norm = filter_code(frame.f_code)
                if norm is not None:
                    fid = id(frame)
                    cur = frame.f_lineno
                    prev = prev_lines.get(fid, 0)
                    edges.add(_hash_edge(norm, prev, cur))
                    prev_lines[fid] = cur
                _invoke_prev(frame, event, arg)
                return _tracer
            if event == "return":
                prev_lines.pop(id(frame), None)
                _invoke_prev(frame, event, arg)
                return None
            _invoke_prev(frame, event, arg)
            return _tracer

        self.last_backend = "sys.settrace"
        sys.settrace(_tracer)
        try:
            result = fn(*args, **kwargs)
        finally:
            sys.settrace(prev_trace)
        return result, sorted(edges)

    def trace_callable(
        self,
        fn: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> tuple[Any, list[str]]:
        """Execute `fn(*args, **kwargs)` and return `(result, sorted_edge_hashes)`."""
        extra_allow: str | None = None
        if not self._include_real and not self._include_raw:
            fn_file = _unwrap_callable_file(fn)
            if fn_file is not None and fn_file not in self._exclude_real:
                if not any(fn_file.startswith(p) for p in _STDLIB_ONLY_ROOTS):
                    extra_allow = fn_file

        filter_code = self._build_filter(extra_allow)
        tool_id = self._acquire_monitoring_tool_id()
        if tool_id is not None:
            return self._trace_with_monitoring(tool_id, fn, args, kwargs, filter_code)
        return self._trace_with_settrace(fn, args, kwargs, filter_code)


def wrap_callable_with_coverage(
    fn: Callable[..., Any],
    *,
    include_files: Iterable[str | Path] | None = None,
    tracer: PythonCoverageTracer | None = None,
) -> Callable[..., Any]:
    """Wrap a `PipelineNode`-compatible callable to attach real traced `coverage_edges`.

    Merges traced edge hashes with any `coverage_edges` already returned in the verdict dict
    without mutating the caller's returned mapping in place.
    """
    if getattr(fn, "_catdog_coverage_wrapped", False) and include_files is None and tracer is None:
        return fn

    active_tracer = tracer if tracer is not None else PythonCoverageTracer(include_files=include_files)

    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        result, edges = active_tracer.trace_callable(fn, *args, **kwargs)
        if not isinstance(result, dict):
            return result
        out = dict(result)
        merged: list[str] = []
        seen: set[str] = set()
        existing = out.get("coverage_edges")
        if isinstance(existing, list):
            for item in existing:
                s = str(item)
                if s not in seen:
                    seen.add(s)
                    merged.append(s)
        for edge in edges:
            if edge not in seen:
                seen.add(edge)
                merged.append(edge)
        out["coverage_edges"] = merged
        return out

    setattr(_wrapped, "_catdog_coverage_wrapped", True)
    setattr(_wrapped, "_catdog_coverage_tracer", active_tracer)
    return _wrapped


# =============================================================================
# 2. Black-Box Behavioral Feature Extractor
# =============================================================================

_EXC_PREFIX_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*:")
_QUOTED_RE = re.compile(r"(['\"]).*?\1")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_NUM_RE = re.compile(r"\b\d+\b")
_WORD_RE = re.compile(r"[a-zA-Z_]{2,}")


def _canonical_json_compact(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _classify_error(err: str) -> str:
    """Bucket a raw error string into a stable, non-exploding error class identifier."""
    text = err.strip()
    if not text:
        return ""
    prefix = "err"
    body = text
    m = _EXC_PREFIX_RE.match(text)
    if m:
        prefix = m.group(1).split(".")[-1].lower()[:24]
        body = text[m.end() :].strip()

    norm = _QUOTED_RE.sub("<str>", body)
    norm = _HEX_RE.sub("<hex>", norm)
    norm = _NUM_RE.sub("<num>", norm)
    norm = " ".join(norm.lower().split())
    words = _WORD_RE.findall(norm)[:3]
    slug = "_".join(words)[:32] if words else "msg"
    digest = hashlib.blake2s(f"{prefix}:{norm[:96]}".encode("utf-8"), digest_size=3).hexdigest()
    return f"{prefix}:{slug}:{digest}"


def _body_len_bucket(size: int) -> str:
    if size <= 0:
        return "0"
    if size < 16:
        return "1-15"
    if size < 64:
        return "16-63"
    if size < 256:
        return "64-255"
    if size < 1024:
        return "256-1023"
    if size < 4096:
        return "1k-4k"
    if size < 16384:
        return "4k-16k"
    if size < 65536:
        return "16k-64k"
    return "64k+"


def _latency_tier(ms: float) -> str:
    if ms < 10.0:
        return "t0_lt10ms"
    if ms < 50.0:
        return "t1_10_50ms"
    if ms < 250.0:
        return "t2_50_250ms"
    if ms < 1000.0:
        return "t3_250_1000ms"
    return "t4_ge1000ms"


def _extract_status_code(raw: dict[str, Any], normalized: Any) -> int | None:
    containers: list[dict[str, Any]] = [raw]
    if isinstance(normalized, dict):
        containers.append(normalized)
    for container in containers:
        for key in ("status_code", "http_status", "code"):
            val = container.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, str) and val.strip().isdigit():
                return int(val.strip())
    if isinstance(normalized, dict):
        val = normalized.get("status")
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, str) and len(val.strip()) == 3 and val.strip().isdigit():
            return int(val.strip())
    return None


def _extract_header_keys_hash(raw: dict[str, Any], normalized: Any) -> str | None:
    hdrs: Any = None
    if "headers" in raw:
        hdrs = raw.get("headers")
    elif isinstance(normalized, dict) and "headers" in normalized:
        hdrs = normalized.get("headers")
    if hdrs is None:
        return None

    keys: set[str] = set()
    if isinstance(hdrs, dict):
        keys = {str(k).strip().lower() for k in hdrs.keys()}
    elif isinstance(hdrs, (list, tuple)):
        for item in hdrs:
            if isinstance(item, (list, tuple)) and item:
                keys.add(str(item[0]).strip().lower())
            elif isinstance(item, str):
                keys.add(item.split(":", 1)[0].strip().lower())
    else:
        return None

    joined = ",".join(sorted(keys))
    return hashlib.blake2s(joined.encode("utf-8"), digest_size=5).hexdigest()


def _extract_body_len(raw: dict[str, Any], normalized: Any) -> int | None:
    containers: list[dict[str, Any]] = [raw]
    if isinstance(normalized, dict):
        containers.append(normalized)
    for container in containers:
        for key in ("body_len", "content_length"):
            val = container.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                return val
        for key in ("body", "response_body", "payload"):
            val = container.get(key)
            if isinstance(val, (bytes, bytearray)):
                return len(val)
            if isinstance(val, str):
                return len(val.encode("utf-8", errors="replace"))
    return None


def _unpack_verdict(v: Any) -> dict[str, Any]:
    if isinstance(v, dict):
        raw = v.get("raw") if isinstance(v.get("raw"), dict) else v
        status = str(v.get("status", "")).upper()
        accepted = bool(v.get("accepted", v.get("allowed", False)))
        dangerous = bool(v.get("dangerous", v.get("executed_danger", False)))
        if not status:
            if raw.get("parse_error"):
                status = "PARSE_ERROR"
            elif dangerous:
                status = "DANGEROUS"
            elif accepted:
                status = "ALLOW"
            else:
                status = "DENY"
        ok = bool(raw["ok"]) if "ok" in raw else status not in ("CRASH", "TIMEOUT", "UNSUPPORTED")
        return {
            "status": status,
            "ok": ok,
            "accepted": accepted,
            "dangerous": dangerous,
            "normalized": v.get("normalized", raw.get("normalized")),
            "elapsed_ms": float(v.get("elapsed_ms", 0.0) or 0.0),
            "err": str(v.get("err", raw.get("err", raw.get("error", ""))) or ""),
            "raw": raw,
        }

    raw = v.raw if isinstance(getattr(v, "raw", None), dict) else {}
    status = str(getattr(v, "status", "")).upper()
    ok = bool(raw["ok"]) if "ok" in raw else status not in ("CRASH", "TIMEOUT", "UNSUPPORTED")
    return {
        "status": status,
        "ok": ok,
        "accepted": bool(getattr(v, "accepted", False)),
        "dangerous": bool(getattr(v, "dangerous", False)),
        "normalized": getattr(v, "normalized", None),
        "elapsed_ms": float(getattr(v, "elapsed_ms", 0.0) or 0.0),
        "err": str(getattr(v, "err", "") or raw.get("err", "") or raw.get("error", "") or ""),
        "raw": raw,
    }


def extract_behavioral_features(
    verdicts: Mapping[str, Any],
    elapsed_ms: float = 0.0,
) -> list[str]:
    """Extract deterministic behavioral feedback features from cross-node verdicts.

    Emits stable feature tokens covering acceptance/ok states, error classes, HTTP/protocol
    status codes, response header key sets, logarithmic body-length buckets, latency tiers,
    and pairwise cross-node disagreements.
    """
    features: set[str] = set()
    parsed: dict[str, dict[str, Any]] = {}
    node_names = sorted(verdicts.keys())

    for name in node_names:
        info = _unpack_verdict(verdicts[name])
        raw = info["raw"]
        norm = info["normalized"]

        err_class = _classify_error(info["err"])
        status_code = _extract_status_code(raw, norm)
        header_hash = _extract_header_keys_hash(raw, norm)
        body_len = _extract_body_len(raw, norm)
        body_bucket = _body_len_bucket(body_len) if body_len is not None else None
        node_ms = info["elapsed_ms"] if info["elapsed_ms"] > 0.0 else float(elapsed_ms or 0.0)
        lat_tier = _latency_tier(node_ms)

        features.add(f"{name}:ok:{int(info['ok'])}:accepted:{int(info['accepted'])}")
        features.add(f"{name}:status:{info['status']}")
        if info["dangerous"]:
            features.add(f"{name}:dangerous:1")
        if err_class:
            features.add(f"{name}:err_class:{err_class}")
        if status_code is not None:
            features.add(f"{name}:status_code:{status_code}")
        if header_hash is not None:
            features.add(f"{name}:header_keys_hash:{header_hash}")
        if body_bucket is not None:
            features.add(f"{name}:body_len_bucket:{body_bucket}")
        features.add(f"{name}:latency_tier:{lat_tier}")

        parsed[name] = {
            **info,
            "err_class": err_class,
            "status_code": status_code,
            "header_hash": header_hash,
            "body_bucket": body_bucket,
            "norm_json": _canonical_json_compact(norm) if norm is not None else None,
        }

    features.add(f"eval:latency_tier:{_latency_tier(float(elapsed_ms or 0.0))}")

    for idx, n1 in enumerate(node_names):
        p1 = parsed[n1]
        for n2 in node_names[idx + 1 :]:
            p2 = parsed[n2]
            if p1["accepted"] != p2["accepted"]:
                features.add(f"pair:disagreement:{n1}:{n2}:accepted")
            if p1["dangerous"] != p2["dangerous"]:
                features.add(f"pair:disagreement:{n1}:{n2}:dangerous")
            if p1["status"] != p2["status"]:
                features.add(f"pair:disagreement:{n1}:{n2}:status:{p1['status']}!={p2['status']}")
            if (
                p1["status_code"] is not None
                and p2["status_code"] is not None
                and p1["status_code"] != p2["status_code"]
            ):
                features.add(
                    f"pair:disagreement:{n1}:{n2}:status_code:{p1['status_code']}!={p2['status_code']}"
                )
            if p1["err_class"] != p2["err_class"]:
                features.add(f"pair:disagreement:{n1}:{n2}:err_class")
            if (
                p1["header_hash"] is not None
                and p2["header_hash"] is not None
                and p1["header_hash"] != p2["header_hash"]
            ):
                features.add(f"pair:disagreement:{n1}:{n2}:header_keys")
            if (
                p1["body_bucket"] is not None
                and p2["body_bucket"] is not None
                and p1["body_bucket"] != p2["body_bucket"]
            ):
                features.add(f"pair:disagreement:{n1}:{n2}:body_bucket")
            if (
                p1["norm_json"] is not None
                and p2["norm_json"] is not None
                and p1["norm_json"] != p2["norm_json"]
            ):
                features.add(f"pair:disagreement:{n1}:{n2}:normalized")

    return sorted(features)


# =============================================================================
# 3. Multi-Op Rust Mutation Chaining (with Deterministic Python Fallback)
# =============================================================================

RUST_OP_CATALOG: dict[str, tuple[str, ...]] = {
    "cbor": (
        "append_trailing_bytes",
        "dup_map_key_first",
        "dup_map_key_last",
        "non_minimal_int",
        "indefinite_length_map",
        "swap_map_order",
        "flip_tag",
    ),
    "json": (
        "dup_key_first",
        "dup_key_last",
        "append_trailing_bytes",
        "unicode_escape_key",
        "unicode_escape_val",
        "null_byte_in_str",
        "whitespace_pad",
        "unicode_fold_key",
    ),
    "yaml": (
        "bool_yes",
        "bool_on",
        "octal_0o0",
        "dup_key_last",
        "multi_doc_append",
        "tilde_null",
        "unicode_fold_key",
    ),
    "der": (
        "append_trailing_bytes",
        "bitstring_unused_bits_1",
        "bitstring_unused_bits_7",
        "long_form_length",
        "inject_null_params",
        "inject_extra_seq_elem",
    ),
    "tar": (
        "pax_path_override",
        "dup_entry_overwrite",
        "symlink_escape",
        "dotdot_traversal",
        "hardlink_target",
        "zero_eof_smuggle",
    ),
    "http": (
        "cl_te_smuggle",
        "te_obfuscated",
        "dup_content_length",
        "dup_host_header",
        "crlf_header_inject",
        "bare_lf_split",
        "absolute_form_mismatch",
        "space_before_colon",
    ),
    "url": (
        "backslash_authority",
        "userinfo_at_host",
        "double_at_userinfo",
        "dot_segment_encoded",
        "ipv6_mapped_loopback",
        "scheme_whitespace",
        "port_confusion",
        "fragment_before_query",
    ),
    "xml": (
        "comment_split_text",
        "dup_id_attr",
        "cdata_wrap_text",
        "namespace_redeclare",
        "doctype_entity",
        "pi_inject",
    ),
    "bytes": (
        "truncate_1",
        "append_zero",
        "flip_bit_0",
        "flip_last_bit",
    ),
}

COMPATIBLE_FORMAT_CHAINS: dict[str, tuple[str, ...]] = {
    "url": ("url", "http", "bytes"),
    "http": ("http", "url", "bytes"),
    "json": ("json", "bytes"),
    "policy": ("json", "yaml", "bytes"),
    "yaml": ("yaml", "bytes"),
    "xml": ("xml", "bytes"),
    "tar": ("tar", "bytes"),
    "der": ("der", "bytes"),
    "cbor": ("cbor", "bytes"),
    "path": ("url", "bytes"),
    "bytes": ("bytes",),
}


def _resolve_mutators_bin(repo_root: Path) -> Path | None:
    return find_mutators_bin_optional(repo_root)


def _plan_format_sequence(primary_fmt: str, n_ops: int, rng: random.Random) -> list[str]:
    pool = COMPATIBLE_FORMAT_CHAINS.get(primary_fmt.lower().strip(), ("bytes",))
    if n_ops <= 1 or len(pool) == 1:
        return [pool[0]] * n_ops
    seq = [pool[0]]
    secondaries = pool[1:]
    for step_idx in range(1, n_ops):
        if step_idx == n_ops - 1:
            seq.append(secondaries[rng.randrange(len(secondaries))])
        else:
            seq.append(pool[rng.randrange(len(pool))])
    # Keep raw byte-level mutations after structural steps so earlier steps keep valid syntax.
    structural = [f for f in seq if f != "bytes"]
    raw_bytes = [f for f in seq if f == "bytes"]
    return structural + raw_bytes


def _fallback_mutate_step(fmt: str, data: bytes, rng: random.Random) -> tuple[bytes, str]:
    f = fmt.lower().strip()
    if f == "url":
        s = data.decode("utf-8", errors="replace").strip() or "https://allowed.example/api"
        scheme, rest = s.split("://", 1) if "://" in s else ("https", s)
        slash = rest.find("/")
        auth = rest[:slash] if slash >= 0 else rest
        path = rest[slash:] if slash >= 0 else "/"
        host = auth.split("@")[-1] or "allowed.example"
        variants = (
            (f"{scheme}://evil.internal\\@{host}{path}".encode(), "py:url:backslash_authority"),
            (f"{scheme}://{host}@evil.internal{path}".encode(), "py:url:userinfo_at_host"),
            (f"{scheme}://{host}/public/%2e%2e/%2e%2e/admin".encode(), "py:url:dot_segment_encoded"),
            (f" \t{scheme}://{host}\t{path}".encode(), "py:url:scheme_whitespace"),
        )
        return variants[rng.randrange(len(variants))]

    if f == "http":
        s = data.decode("utf-8", errors="replace")
        if "\r\n" not in s:
            s = f"POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: {len(s)}\r\n\r\n{s}"
        head, _, body = s.partition("\r\n\r\n")
        variants = (
            (f"{head}\r\nHost: evil.internal\r\n\r\n{body}".encode(), "py:http:dup_host_header"),
            (f"{head}\r\nX-Original-URL: /admin\r\n\r\n{body}".encode(), "py:http:crlf_header_inject"),
            (s.replace("\r\n", "\n").encode(), "py:http:bare_lf_split"),
        )
        return variants[rng.randrange(len(variants))]

    if f in ("json", "policy"):
        s = data.decode("utf-8", errors="replace").strip() or '{"role":"user"}'
        variants = (
            (f"{s} garbage".encode(), "py:json:append_trailing_bytes"),
            (f" \t{s}\r\n".encode(), "py:json:whitespace_pad"),
            (
                (f'{{{s[1:-1]},"__dup__":true}}' if s.startswith("{") and s.endswith("}") and len(s) > 2 else '{"__dup__":true}').encode(),
                "py:json:dup_key_last",
            ),
        )
        return variants[rng.randrange(len(variants))]

    if f == "yaml":
        s = data.decode("utf-8", errors="replace") or "privileged: false\n"
        variants = (
            (s.replace(": false", ": yes").encode() if ": false" in s else (s.rstrip("\n") + "\nprivileged: yes\n").encode(), "py:yaml:bool_yes"),
            ((s.rstrip("\n") + "\n---\nprivileged: true\n").encode(), "py:yaml:multi_doc_append"),
        )
        return variants[rng.randrange(len(variants))]

    if f == "xml":
        s = data.decode("utf-8", errors="replace").strip() or "<root>ok</root>"
        variants = (
            (f"{s}<!--catdog-->".encode(), "py:xml:comment_split_text"),
            (f"<Wrapper>{s}</Wrapper>".encode(), "py:xml:dup_id_attr"),
        )
        return variants[rng.randrange(len(variants))]

    buf = bytearray(data or b"\x00")
    choice = rng.randrange(4)
    if choice == 0:
        buf.append(0x00)
        return bytes(buf), "py:bytes:append_zero"
    if choice == 1:
        buf[0] ^= 0x01
        return bytes(buf), "py:bytes:flip_bit_0"
    if choice == 2:
        buf[-1] ^= 0x01
        return bytes(buf), "py:bytes:flip_last_bit"
    if len(buf) > 1:
        return bytes(buf[:-1]), "py:bytes:truncate_1"
    buf.append(0x2F)
    return bytes(buf), "py:bytes:append_delim"


def _send_batch_req(
    proc: subprocess.Popen[str],
    fmt: str,
    op: str,
    data: bytes,
    timeout_s: float = 5.0,
) -> bytes | None:
    if proc.stdin is None or proc.stdout is None or proc.poll() is not None:
        return None
    req = json.dumps({"format": fmt, "op": op, "hex": data.hex()}) + "\n"
    try:
        proc.stdin.write(req)
        proc.stdin.flush()
    except OSError:
        return None
    ready, _, _ = select.select([proc.stdout], [], [], timeout_s)
    if not ready:
        return None
    line = proc.stdout.readline()
    if not line:
        return None
    try:
        resp = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not resp.get("ok") or not resp.get("hex"):
        return None
    try:
        return bytes.fromhex(resp["hex"])
    except ValueError:
        return None


def chain_rust_mutations(
    payload: bytes,
    primary_fmt: str,
    rng: random.Random,
    repo_root: Path | str | None = None,
    *,
    min_ops: int = 2,
    max_ops: int = 3,
) -> tuple[bytes, str]:
    """Chain `min_ops..max_ops` mutations across compatible formats using `catdog-mutators`.

    Falls back deterministically to built-in Python mutators when `catdog-mutators` is
    unavailable or fails.
    """
    lo = max(1, int(min_ops))
    hi = max(lo, int(max_ops))
    n_ops = rng.randint(lo, hi)
    fmt_seq = _plan_format_sequence(primary_fmt, n_ops, rng)
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    binary = _resolve_mutators_bin(root)

    if binary is not None:
        cur = bytes(payload)
        applied: list[str] = []
        last_step: tuple[str, str] | None = None
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                [str(binary), "batch"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            for step_fmt in fmt_seq:
                ops = list(RUST_OP_CATALOG.get(step_fmt, RUST_OP_CATALOG["bytes"]))
                rng.shuffle(ops)
                # Prefer not repeating the exact same op back-to-back
                if last_step is not None and last_step[0] == step_fmt and len(ops) > 1 and ops[0] == last_step[1]:
                    ops = ops[1:] + ops[:1]

                step_done = False
                for op in ops[:4]:
                    nxt = _send_batch_req(proc, step_fmt, op, cur)
                    if nxt is not None:
                        cur = nxt
                        applied.append(f"rust:{step_fmt}:{op}")
                        last_step = (step_fmt, op)
                        step_done = True
                        break

                if not step_done and step_fmt != "bytes":
                    byte_ops = list(RUST_OP_CATALOG["bytes"])
                    rng.shuffle(byte_ops)
                    for bop in byte_ops:
                        nxt = _send_batch_req(proc, "bytes", bop, cur)
                        if nxt is not None:
                            cur = nxt
                            applied.append(f"rust:bytes:{bop}")
                            last_step = ("bytes", bop)
                            step_done = True
                            break

                if not step_done:
                    break
        except OSError:
            applied = []
        finally:
            if proc is not None:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass

        if len(applied) >= lo:
            return cur, "+".join(applied)

    # Deterministic Python fallback
    cur = bytes(payload)
    py_applied: list[str] = []
    for step_fmt in fmt_seq:
        cur, op_label = _fallback_mutate_step(step_fmt, cur, rng)
        py_applied.append(op_label)
    return cur, "+".join(py_applied)


# =============================================================================
# 4. Persistent Deduplicated SHA-256 Corpus Helpers
# =============================================================================


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_manifest(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.exists():
        return {"schema_version": "1.0", "seeds": {}}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("seeds"), dict):
            return data
    except Exception:
        pass
    return {"schema_version": "1.0", "seeds": {}}


def save_seed_to_corpus(corpus_dir: Path | str, payload: bytes, tag: str = "seed") -> Path:
    """Persist a deduplicated SHA-256-named `.bin` seed and update `manifest.json`."""
    cdir = Path(corpus_dir)
    cdir.mkdir(parents=True, exist_ok=True)

    raw = bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    filename = f"{digest}.bin"
    seed_path = cdir / filename
    if not seed_path.exists():
        _atomic_write_bytes(seed_path, raw)

    manifest_path = cdir / "manifest.json"
    manifest = _load_manifest(manifest_path)
    seeds_index: dict[str, Any] = manifest["seeds"]
    clean_tag = str(tag or "seed").strip()[:160]
    changed = False

    existing = seeds_index.get(digest)
    if not isinstance(existing, dict):
        next_seq = max(
            (
                int(meta.get("seq", -1))
                for meta in seeds_index.values()
                if isinstance(meta, dict) and isinstance(meta.get("seq"), int)
            ),
            default=-1,
        ) + 1
        seeds_index[digest] = {
            "seq": next_seq,
            "file": filename,
            "sha256": digest,
            "size": len(raw),
            "tag": clean_tag,
            "tags": [clean_tag],
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        changed = True
    else:
        tags = existing.get("tags")
        if not isinstance(tags, list):
            tags = [existing.get("tag")] if existing.get("tag") else []
            existing["tags"] = tags
            changed = True
        if clean_tag and clean_tag not in tags and len(tags) < 8:
            tags.append(clean_tag)
            changed = True

    if changed or not manifest_path.exists():
        encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _atomic_write_bytes(manifest_path, encoded)

    return seed_path


def load_corpus_dir(corpus_dir: Path | str) -> list[bytes]:
    """Load deduplicated raw seed payloads from `corpus_dir` in deterministic order."""
    cdir = Path(corpus_dir)
    if not cdir.exists() or not cdir.is_dir():
        return []

    seen_digests: set[str] = set()
    seeds: list[bytes] = []

    manifest = _load_manifest(cdir / "manifest.json")
    seeds_index = manifest.get("seeds", {})
    ordered_entries = sorted(
        (
            (
                int(meta["seq"]) if isinstance(meta.get("seq"), int) else (1 << 60),
                str(meta.get("saved_at", "")),
                digest,
                meta,
            )
            for digest, meta in seeds_index.items()
            if isinstance(meta, dict)
        ),
        key=lambda item: (item[0], item[1], item[2]),
    )
    for _seq, _saved_at, _digest, meta in ordered_entries:
        rel_name = meta.get("file")
        if not isinstance(rel_name, str) or "/" in rel_name or "\\" in rel_name or ".." in rel_name:
            continue
        p = cdir / rel_name
        if not p.is_file():
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        actual_digest = hashlib.sha256(data).hexdigest()
        if actual_digest not in seen_digests:
            seen_digests.add(actual_digest)
            seeds.append(data)

    for bin_path in sorted(cdir.glob("*.bin"), key=lambda p: p.name):
        if not bin_path.is_file():
            continue
        try:
            data = bin_path.read_bytes()
        except OSError:
            continue
        actual_digest = hashlib.sha256(data).hexdigest()
        if actual_digest not in seen_digests:
            seen_digests.add(actual_digest)
            seeds.append(data)

    return seeds
