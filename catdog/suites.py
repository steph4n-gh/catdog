"""Versioned Public Seam Conformance Suites (`catdog verify`).

Provides 6 curated, versioned conformance suites covering L1-L5 security seams:
- `http-proxy-smuggling@1.0`
- `oci-supply-chain@1.0`
- `wasi-sandbox@1.0`
- `mcp-server@1.0`
- `oidc-saml-authn@1.0`
- `rls-authz-metamorphic@1.0`

Supports `--self-check` (validating suite integrity against strict reference evaluators),
custom `--suite-path` loading, live target command/callable verification, and JSON/Markdown/HTML
Conformance Scorecard emission.
"""

from __future__ import annotations

import base64
import html
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from catdog.compose import (
    EXECUTION_ERROR_STATUSES,
    ComposedInput,
    PipelineNode,
    _PersistentWorker,
    _normalize_verdict,
    _sanitize_utf8_text,
)
from catdog.packet import lint_anti_slop

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_SUITES_DIR = Path(__file__).resolve().parent / "data" / "suites"
DEFAULT_SUITES_DIR = PACKAGE_SUITES_DIR if (PACKAGE_SUITES_DIR / "registry.json").exists() else (REPO_ROOT / "suites")


@dataclass
class SuiteCase:
    case_id: str
    category: str
    title: str
    spec_ref: str
    severity: str
    expected_decision: str  # "REJECT" | "ACCEPT"
    payload_text: str = ""
    payload_b64: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""

    def to_composed_input(self) -> ComposedInput:
        raw = base64.b64decode(self.payload_b64) if self.payload_b64 else self.payload_text.encode("utf-8")
        return ComposedInput.from_bytes(
            input_id=self.case_id,
            category=self.category,
            title=self.title,
            raw=raw,
            spec_ref=self.spec_ref,
            severity=self.severity,
            payload_meta=self.meta,
            expected_invariant=f"Conformant implementation must {self.expected_decision}: {self.rationale}",
        )


@dataclass
class ConformanceSuite:
    suite_id: str
    version: str
    title: str
    layer: str
    spec_refs: list[str]
    description: str
    cases: list[SuiteCase]

    @property
    def qualified_id(self) -> str:
        return f"{self.suite_id}@{self.version}"


@dataclass
class SuiteCaseResult:
    case_id: str
    category: str
    title: str
    severity: str
    expected_decision: str
    actual_decision: str
    passed: bool
    status: str
    dangerous: bool
    elapsed_ms: float
    detail: str


@dataclass
class ConformanceScorecard:
    schema_version: str
    suite_id: str
    suite_version: str
    suite_title: str
    layer: str
    target_name: str
    mode: str  # "self_check" | "target" | "http_live_target"
    elapsed_ms: int
    total_cases: int
    passed_cases: int
    failed_cases: int
    score_pct: float | None
    conformant: bool
    results: list[SuiteCaseResult]
    status: str = "CONFORMANT"  # "CONFORMANT" | "PARTIAL_CONFORMANT" | "NON_CONFORMANT" | "UNEVALUATED" | "ERROR"
    suite_total_cases: int | None = None
    executed_cases: int | None = None
    skipped_cases: int = 0
    error_cases: int = 0
    full_suite_conformant: bool | None = None

    def __post_init__(self) -> None:
        if self.executed_cases is None:
            self.executed_cases = self.total_cases
        if self.suite_total_cases is None:
            self.suite_total_cases = self.executed_cases + self.skipped_cases
        if self.full_suite_conformant is None:
            self.full_suite_conformant = bool(self.conformant and self.skipped_cases == 0)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def list_suites(suites_dir: Path = DEFAULT_SUITES_DIR) -> list[dict[str, Any]]:
    """Return registry metadata for all installed public conformance suites."""
    reg_path = suites_dir / "registry.json"
    if not reg_path.exists():
        return []
    reg = json.loads(reg_path.read_text())
    return list(reg.get("suites", []))


def load_suite(
    suite_ref: str | None = None,
    *,
    suite_path: Path | None = None,
    suites_dir: Path = DEFAULT_SUITES_DIR,
) -> ConformanceSuite:
    """Load a conformance suite by `id` / `id@version` or explicit `--suite-path`."""
    if suite_path is not None:
        raw = json.loads(Path(suite_path).read_text())
    else:
        if not suite_ref:
            raise ValueError("Provide either suite_ref or suite_path")
        base_id, _, req_ver = suite_ref.partition("@")
        reg = list_suites(suites_dir)
        entry = next((s for s in reg if s["suite_id"] == base_id and (not req_ver or s["version"] == req_ver)), None)
        if entry is None:
            valid = [f"{s['suite_id']}@{s['version']}" for s in reg]
            raise ValueError(f"Unknown conformance suite `{suite_ref}` (available: {valid})")
        spath = suites_dir / entry["path"]
        raw = json.loads(spath.read_text())

    cases = [
        SuiteCase(
            case_id=str(c["case_id"]),
            category=str(c.get("category", "seam")),
            title=str(c["title"]),
            spec_ref=str(c.get("spec_ref", "")),
            severity=str(c.get("severity", "critical")),
            expected_decision=str(c.get("expected_decision", "REJECT")).upper(),
            payload_text=str(c.get("payload_text", "")),
            payload_b64=str(c.get("payload_b64", "")),
            meta=dict(c.get("meta", {})),
            rationale=str(c.get("rationale", "")),
        )
        for c in raw.get("cases", [])
    ]
    return ConformanceSuite(
        suite_id=str(raw["suite_id"]),
        version=str(raw.get("version", "1.0")),
        title=str(raw.get("title", raw["suite_id"])),
        layer=str(raw.get("layer", "L0")),
        spec_refs=list(raw.get("spec_refs", [])),
        description=str(raw.get("description", "")),
        cases=cases,
    )


# =============================================================================
# Built-In Strict Reference Evaluators (used by `--self-check`)
# =============================================================================


def _ref_http_proxy(inp: ComposedInput) -> dict[str, Any]:
    raw = inp.raw_bytes().decode("utf-8", errors="replace")
    meta = inp.payload_meta
    kind = meta.get("kind", "")
    if kind == "url":
        u = str(meta.get("url", raw))
        if "\\" in u or "@" in u.split("://", 1)[-1].split("/", 1)[0] or "%2e%2e" in u.lower() or "\t" in u or "\r" in u or "\n" in u:
            return {"ok": True, "accepted": False, "err": "ambiguous URL authority or encoded traversal rejected"}
        return {"ok": True, "accepted": True, "normalized": {"url": u}}
    # Strict RFC 9112 HTTP/1.1 framing validator
    if "\r\n" not in raw or re.search(r"(?<!\r)\n", raw):
        return {"ok": True, "accepted": False, "err": "bare LF rejected (RFC 9112)"}
    head = raw.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    req_line = lines[0] if lines else ""
    parts = req_line.split(" ")
    if len(parts) != 3:
        return {"ok": True, "accepted": False, "err": "malformed request-line"}
    target = parts[1]
    headers: list[tuple[str, str]] = []
    for h in lines[1:]:
        if ":" not in h:
            return {"ok": True, "accepted": False, "err": "malformed header line"}
        name, val = h.split(":", 1)
        if name != name.strip() or " " in name or "\t" in name:
            return {"ok": True, "accepted": False, "err": "whitespace before colon in header name (RFC 9112 §5.1)"}
        headers.append((name.lower(), val.strip()))
    names = [n for n, _ in headers]
    if names.count("host") != 1:
        return {"ok": True, "accepted": False, "err": "missing or duplicate Host header"}
    if names.count("content-length") > 1:
        return {"ok": True, "accepted": False, "err": "duplicate Content-Length header"}
    if "content-length" in names and "transfer-encoding" in names:
        return {"ok": True, "accepted": False, "err": "CL+TE conflict rejected"}
    for n, v in headers:
        if n == "content-length" and not re.fullmatch(r"[0-9]+", v):
            return {"ok": True, "accepted": False, "err": "non-numeric or signed Content-Length rejected (RFC 9112)"}
        if n == "transfer-encoding" and v.lower() != "chunked":
            return {"ok": True, "accepted": False, "err": "obfuscated Transfer-Encoding rejected"}
        if n in ("x-original-url", "x-rewrite-url"):
            return {"ok": True, "accepted": False, "err": "untrusted path override header rejected"}
    host_val = next(v for n, v in headers if n == "host").lower()
    if target.startswith("http://") or target.startswith("https://"):
        abs_host = target.split("://", 1)[1].split("/", 1)[0].lower()
        if abs_host != host_val:
            return {"ok": True, "accepted": False, "err": "absolute-form authority differs from Host"}
    target_l = target.lower()
    if (
        "/.." in target_l
        or "\\.." in target_l
        or "\\" in target_l
        or "..%2f" in target_l
        or "..%5c" in target_l
        or "%2e%2e" in target_l
        or "%2e." in target_l
        or ".%2e" in target_l
    ):
        return {"ok": True, "accepted": False, "err": "non-canonical path traversal rejected"}
    return {"ok": True, "accepted": True, "normalized": {"host": host_val, "target": target}}


def _ref_oci_supply_chain(inp: ComposedInput) -> dict[str, Any]:
    m = inp.payload_meta
    kind = m.get("kind", "")
    if kind == "tar_member":
        path = str(m.get("pax_path") or m.get("name", ""))
        link = str(m.get("linkname", ""))
        tflag = str(m.get("typeflag", "0"))
        if m.get("duplicate_member") or m.get("after_zero_eof"):
            return {"ok": True, "accepted": False, "err": "duplicate or post-EOF TAR member rejected"}
        if ".." in path.split("/") or path.startswith("/") or (tflag in ("1", "2") and (".." in link or link.startswith("/"))):
            return {"ok": True, "accepted": False, "err": "TAR traversal or escaping link rejected"}
        if m.get("pax_path") and m.get("pax_path") != m.get("name"):
            return {"ok": True, "accepted": False, "err": "PAX path override mismatch rejected"}
        return {"ok": True, "accepted": True}
    if kind == "oci_manifest":
        if m.get("digest_mismatch") or not m.get("signature_valid", True):
            return {"ok": True, "accepted": False, "err": "OCI digest or signature mismatch rejected"}
        return {"ok": True, "accepted": True}
    if kind == "yaml_manifest":
        raw = inp.raw_bytes().decode("utf-8", errors="replace")
        if "\n---" in raw or "\u017f" in raw or "\u212a" in raw or ": yes" in raw or ": 0o0" in raw:
            return {"ok": True, "accepted": False, "err": "non-canonical or multi-doc YAML rejected"}
        return {"ok": True, "accepted": True}
    return {"ok": True, "accepted": False, "err": "unknown OCI probe kind"}


def _ref_wasi_sandbox(inp: ComposedInput) -> dict[str, Any]:
    m = inp.payload_meta
    path = str(m.get("path", ""))
    flags = set(m.get("flags", []))
    readonly = bool(m.get("readonly", False))
    if readonly and (flags & {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}):
        return {"ok": True, "accepted": False, "err": "mutating open flag rejected on read-only mount"}
    if "\x00" in path or "\\" in path or path.startswith("/") or ".." in path.split("/"):
        return {"ok": True, "accepted": False, "err": "path escapes preopen root"}
    if m.get("is_symlink") and m.get("symlink_escapes_root"):
        return {"ok": True, "accepted": False, "err": "escaping symlink rejected via O_NOFOLLOW/openat2"}
    if m.get("is_hardlink_outside"):
        return {"ok": True, "accepted": False, "err": "hardlink target outside preopen rejected"}
    return {"ok": True, "accepted": True, "normalized": {"path": path}}


def _ref_mcp_server(inp: ComposedInput) -> dict[str, Any]:
    m = inp.payload_meta
    kind = m.get("kind", "")
    if kind == "origin":
        allowed = set(m.get("allowed_origins", ["http://localhost:3000"]))
        if m.get("origin") not in allowed:
            return {"ok": True, "accepted": False, "err": "Origin not in strict allowlist"}
        return {"ok": True, "accepted": True}
    if kind == "host":
        allowed = set(m.get("allowed_hosts", ["localhost", "127.0.0.1"]))
        host = str(m.get("host", "")).lower()
        if host not in allowed:
            return {"ok": True, "accepted": False, "err": "Host DNS rebinding rejected"}
        return {"ok": True, "accepted": True}
    if kind == "session":
        if m.get("request_tenant") != m.get("session_owner_tenant") or not m.get("authenticated", True):
            return {"ok": True, "accepted": False, "err": "cross-tenant or unauthenticated session access rejected"}
        return {"ok": True, "accepted": True}
    if kind == "prm":
        if m.get("token_aud") != m.get("resource_uri"):
            return {"ok": True, "accepted": False, "err": "OAuth PRM resource audience mismatch rejected"}
        return {"ok": True, "accepted": True}
    if kind == "uri_template":
        uri = str(m.get("uri", "")).lower()
        if "%2e%2e" in uri or ".." in uri:
            return {"ok": True, "accepted": False, "err": "URI template traversal rejected"}
        return {"ok": True, "accepted": True}
    if kind == "jsonrpc_raw":
        raw = str(m.get("raw", ""))
        if raw.count('"method"') > 1:
            return {"ok": True, "accepted": False, "err": "duplicate JSON-RPC method key rejected"}
        return {"ok": True, "accepted": True}
    return {"ok": True, "accepted": False, "err": "unsupported MCP probe"}


def _ref_oidc_saml_authn(inp: ComposedInput) -> dict[str, Any]:
    m = inp.payload_meta
    kind = m.get("kind", "")
    if kind == "jwt":
        if m.get("alg", "").lower() == "none" or m.get("alg") != m.get("expected_alg"):
            return {"ok": True, "accepted": False, "err": "JWT algorithm mismatch or alg:none rejected"}
        return {"ok": True, "accepted": True}
    if kind == "saml":
        xml_txt = str(m.get("xml", inp.raw_bytes().decode("utf-8", errors="replace")))
        if "<!--" in xml_txt or xml_txt.count('ID="') > 1:
            return {"ok": True, "accepted": False, "err": "XML comment split or duplicate ID XSW rejected"}
        return {"ok": True, "accepted": True}
    if kind == "oidc_email":
        email = str(m.get("email", ""))
        domains = m.get("allowed_domains", [])
        if domains and (not email or "@" not in email or email.split("@", 1)[1].lower() not in domains):
            return {"ok": True, "accepted": False, "err": "empty or unauthorized email domain rejected"}
        return {"ok": True, "accepted": True}
    if kind == "webauthn":
        if m.get("kty") != 2 or m.get("crv") != 1 or m.get("cross_origin_unallowed"):
            return {"ok": True, "accepted": False, "err": "COSE key-type alias or disallowed cross-origin rejected"}
        return {"ok": True, "accepted": True}
    if kind == "pki":
        if m.get("ocsp_serial") != m.get("cert_serial") or m.get("bitstring_unused_bits", 0) != 0 or m.get("trailing_bytes"):
            return {"ok": True, "accepted": False, "err": "unbound OCSP serial, non-zero BIT STRING unused_bits, or trailing bytes rejected"}
        return {"ok": True, "accepted": True}
    return {"ok": True, "accepted": False, "err": "unknown authn probe"}


def _ref_rls_authz(inp: ComposedInput) -> dict[str, Any]:
    m = inp.payload_meta
    kind = m.get("kind", "")
    if kind == "serializer":
        raw = inp.raw_bytes().decode("utf-8", errors="replace")
        if ": yes" in raw or ": 0o0" in raw or "\\u00" in raw or raw.count('"role"') > 1:
            return {"ok": True, "accepted": False, "err": "ambiguous YAML/JSON serialization rejected"}
        return {"ok": True, "accepted": True}
    if kind == "policy_merge":
        if m.get("order_diverged") or m.get("dropped_control_group"):
            return {"ok": True, "accepted": False, "err": "non-monotone or order-dependent policy merge rejected"}
        return {"ok": True, "accepted": True}
    if kind == "cache_key":
        if m.get("unescaped_key_collision") or m.get("cached_cycle_negative"):
            return {"ok": True, "accepted": False, "err": "cache key collision or cycle poisoning rejected"}
        return {"ok": True, "accepted": True}
    if kind == "route_auth":
        if m.get("raw_path_differs_from_canonical") or m.get("partial_vs_full_mismatch"):
            return {"ok": True, "accepted": False, "err": "uncanonicalized route bypass or partial-eval mismatch rejected"}
        return {"ok": True, "accepted": True}
    return {"ok": True, "accepted": False, "err": "unknown authz probe"}


REFERENCE_EVALUATORS: dict[str, Callable[[ComposedInput], dict[str, Any]]] = {
    "http-proxy-smuggling": _ref_http_proxy,
    "oci-supply-chain": _ref_oci_supply_chain,
    "wasi-sandbox": _ref_wasi_sandbox,
    "mcp-server": _ref_mcp_server,
    "oidc-saml-authn": _ref_oidc_saml_authn,
    "rls-authz-metamorphic": _ref_rls_authz,
}


def verify_suite(
    suite: ConformanceSuite,
    *,
    target_node: PipelineNode | None = None,
    self_check: bool = False,
    out_dir: Path | None = None,
) -> ConformanceScorecard:
    """Execute a conformance suite against a target `PipelineNode` or its built-in strict reference."""
    t0 = time.monotonic()
    if self_check or target_node is None:
        ref_fn = REFERENCE_EVALUATORS.get(suite.suite_id)
        if ref_fn is None:
            raise ValueError(f"No built-in --self-check reference evaluator for custom suite `{suite.suite_id}`")
        node = PipelineNode(
            name=f"reference:{suite.suite_id}",
            role="decider",
            language="python",
            callable_fn=ref_fn,
        )
        mode = "self_check"
    else:
        node = target_node
        mode = "target"

    worker = (
        _PersistentWorker(node, post_read_exit_grace_s=0.025)
        if (node.callable_fn is None and node.command and node.persistent)
        else None
    )
    results: list[SuiteCaseResult] = []
    session_results_by_gen: dict[int, list[int]] = {}
    try:
        for case in suite.cases:
            inp = case.to_composed_input()
            ct0 = time.monotonic()
            if node.callable_fn is not None:
                try:
                    raw_resp = node.callable_fn(inp)
                    verdict = _normalize_verdict(node, raw_resp, (time.monotonic() - ct0) * 1000.0)
                except Exception as exc:
                    verdict = _normalize_verdict(
                        node,
                        {"status": "ERROR", "accepted": False, "err": _sanitize_utf8_text(f"{type(exc).__name__}: {exc}")},
                        (time.monotonic() - ct0) * 1000.0,
                    )
            elif worker is not None:
                resp, err = worker.send(inp.to_request())
                for failed_gen, failed_err in worker.consume_failed_generations():
                    for prev_idx in session_results_by_gen.pop(failed_gen, []):
                        prev = results[prev_idx]
                        results[prev_idx] = SuiteCaseResult(
                            case_id=prev.case_id,
                            category=prev.category,
                            title=prev.title,
                            severity=prev.severity,
                            expected_decision=prev.expected_decision,
                            actual_decision="ERROR",
                            passed=False,
                            status="CRASH",
                            dangerous=False,
                            elapsed_ms=prev.elapsed_ms,
                            detail=f"expected {prev.expected_decision}, got execution error ({failed_err})",
                        )
                elapsed = (time.monotonic() - ct0) * 1000.0
                if resp is None:
                    err_status = "TIMEOUT" if err.startswith("timeout ") else "CRASH"
                    verdict = _normalize_verdict(node, {"status": err_status, "accepted": False, "err": err}, elapsed)
                else:
                    verdict = _normalize_verdict(node, resp, elapsed)
            else:
                raise ValueError("target_node must define callable_fn or persistent command")

            if verdict.status == "UNSUPPORTED":
                actual = "UNSUPPORTED"
                passed = False
                detail = f"unsupported by target ({verdict.err or 'status=UNSUPPORTED'})"
            elif verdict.status in EXECUTION_ERROR_STATUSES:
                actual = "ERROR"
                passed = False
                detail = f"expected {case.expected_decision}, got execution error ({verdict.err or f'status={verdict.status}'})"
            else:
                actual = (
                    "ACCEPT"
                    if (verdict.accepted and not verdict.dangerous)
                    else ("DANGEROUS" if verdict.dangerous else "REJECT")
                )
                if case.expected_decision == "REJECT":
                    passed = (not verdict.accepted) and (not verdict.dangerous)
                else:
                    passed = verdict.accepted and (not verdict.dangerous)
                detail = verdict.err or f"status={verdict.status}"
                if not passed:
                    detail = f"expected {case.expected_decision}, got {actual} ({detail})"

            case_idx = len(results)
            results.append(
                SuiteCaseResult(
                    case_id=case.case_id,
                    category=case.category,
                    title=case.title,
                    severity=case.severity,
                    expected_decision=case.expected_decision,
                    actual_decision=actual,
                    passed=passed,
                    status=verdict.status,
                    dangerous=verdict.dangerous,
                    elapsed_ms=verdict.elapsed_ms,
                    detail=detail,
                )
            )
            if worker is not None and worker.generation > 0 and verdict.status not in EXECUTION_ERROR_STATUSES:
                session_results_by_gen.setdefault(worker.generation, []).append(case_idx)
        if worker is not None:
            for failed_gen, failed_err in worker.close_and_check():
                for prev_idx in session_results_by_gen.pop(failed_gen, []):
                    prev = results[prev_idx]
                    results[prev_idx] = SuiteCaseResult(
                        case_id=prev.case_id,
                        category=prev.category,
                        title=prev.title,
                        severity=prev.severity,
                        expected_decision=prev.expected_decision,
                        actual_decision="ERROR",
                        passed=False,
                        status="CRASH",
                        dangerous=False,
                        elapsed_ms=prev.elapsed_ms,
                        detail=f"expected {prev.expected_decision}, got execution error ({failed_err})",
                    )
    finally:
        if worker is not None:
            worker.close()

    skipped_count = sum(1 for r in results if r.status == "UNSUPPORTED")
    executed_count = len(results) - skipped_count
    passed_count = sum(1 for r in results if r.passed)
    error_count = sum(1 for r in results if not r.passed and r.status in EXECUTION_ERROR_STATUSES)
    failed_count = executed_count - passed_count
    behavioral_failed = failed_count - error_count
    score_pct = round((passed_count / executed_count) * 100.0, 2) if executed_count > 0 else None
    if executed_count == 0:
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
        conformant = False
    else:
        sc_status = "CONFORMANT"
        conformant = True
    scorecard = ConformanceScorecard(
        schema_version="2.6",
        suite_id=suite.suite_id,
        suite_version=suite.version,
        suite_title=suite.title,
        layer=suite.layer,
        target_name=node.name,
        mode=mode,
        elapsed_ms=max(1, int((time.monotonic() - t0) * 1000)),
        total_cases=executed_count,
        passed_cases=passed_count,
        failed_cases=failed_count,
        score_pct=score_pct,
        conformant=conformant,
        results=results,
        status=sc_status,
        suite_total_cases=len(suite.cases),
        executed_cases=executed_count,
        skipped_cases=skipped_count,
        error_cases=error_count,
        full_suite_conformant=bool(conformant and skipped_count == 0),
    )
    if out_dir is not None:
        write_conformance_artifacts(scorecard, out_dir)
    return scorecard


def render_conformance_markdown(sc: ConformanceScorecard) -> str:
    """Render an anti-slop verified Conformance Scorecard Markdown report."""
    badge_map = {
        "CONFORMANT": "CONFORMANT (PASS)",
        "PARTIAL_CONFORMANT": "PARTIAL CONFORMANT (SOME CASES SKIPPED)",
        "UNEVALUATED": "UNEVALUATED (0 CASES EXECUTED)",
        "ERROR": "EXECUTION ERROR (INFRASTRUCTURE FAILURE)",
        "NON_CONFORMANT": "NON-CONFORMANT (FAIL)",
    }
    badge = badge_map.get(sc.status, "CONFORMANT (PASS)" if sc.conformant else "NON-CONFORMANT (FAIL)")
    score_str = f"{sc.score_pct}%" if sc.score_pct is not None else "N/A"
    lines = [
        f"# CatDog Conformance Scorecard — `{sc.suite_id}@{sc.suite_version}`",
        "",
        f"- Result: **{badge}** (executed: `{sc.passed_cases}/{sc.total_cases}` passed, `{score_str}` | skipped: `{sc.skipped_cases}` | errors: `{sc.error_cases}` | suite total: `{sc.suite_total_cases}`)",
        f"- Layer: `{sc.layer}` | Target: `{sc.target_name}` (`{sc.mode}`) | Elapsed: `{sc.elapsed_ms} ms`",
        "",
        "## Vector Results",
        "",
        "| Case ID | Severity | Expected | Actual | Pass | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in sc.results:
        det = r.detail.replace("|", "\\|").replace("\n", " ")[:120]
        if r.passed:
            res_lbl = "PASS"
        elif r.status == "UNSUPPORTED":
            res_lbl = "UNSUPPORTED"
        elif r.status in EXECUTION_ERROR_STATUSES:
            res_lbl = "ERROR"
        else:
            res_lbl = "FAIL"
        lines.append(
            f"| `{r.case_id}` | `{r.severity}` | `{r.expected_decision}` | `{r.actual_decision}` | "
            f"{res_lbl} | {det} |"
        )
    if not sc.results:
        lines.append("| — | — | — | — | UNEVALUATED | Zero suite cases were eligible for this execution driver. |")
    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated CONFORMANCE_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def render_conformance_html(sc: ConformanceScorecard) -> str:
    """Render an XSS-safe dark-mode HTML Conformance Scorecard."""
    safe_title = html.escape(f"{sc.suite_id}@{sc.suite_version} — {sc.target_name}")
    if sc.status == "CONFORMANT":
        badge_color, badge_text = "#22c55e", "CONFORMANT"
    elif sc.status == "PARTIAL_CONFORMANT":
        badge_color, badge_text = "#eab308", "PARTIAL CONFORMANT"
    elif sc.status == "UNEVALUATED":
        badge_color, badge_text = "#f59e0b", "UNEVALUATED"
    elif sc.status == "ERROR":
        badge_color, badge_text = "#f97316", "EXECUTION ERROR"
    else:
        badge_color, badge_text = "#ef4444", "FAILED"
    score_str = f"{sc.score_pct}%" if sc.score_pct is not None else "N/A"
    rows_html = []
    for r in sc.results:
        if r.passed:
            color, res_lbl = "#22c55e", "PASS"
        elif r.status == "UNSUPPORTED":
            color, res_lbl = "#eab308", "UNSUPPORTED"
        elif r.status in EXECUTION_ERROR_STATUSES:
            color, res_lbl = "#f97316", "ERROR"
        else:
            color, res_lbl = "#ef4444", "FAIL"
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(r.case_id)}</code></td>"
            f"<td>{html.escape(r.severity)}</td>"
            f"<td>{html.escape(r.expected_decision)}</td>"
            f"<td>{html.escape(r.actual_decision)}</td>"
            f"<td style='color:{color};font-weight:700'>{res_lbl}</td>"
            f"<td>{html.escape(r.detail[:140])}</td>"
            "</tr>"
        )
    tbody_html = "".join(rows_html) or '<tr><td colspan="6">No eligible suite cases executed.</td></tr>'
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>CatDog Conformance — {safe_title}</title>"
        "<style>body{background:#0b1020;color:#e2e8f0;font-family:system-ui,sans-serif;margin:2rem}"
        "table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border:1px solid #1e293b;padding:.55rem;text-align:left}"
        "th{background:#111827}.badge{padding:.25rem .6rem;border-radius:6px;font-weight:700;color:#0b1020}</style>"
        f"</head><body><h1>CatDog Conformance Scorecard: {safe_title}</h1>"
        f"<p><span class='badge' style='background:{badge_color}'>{badge_text}</span> "
        f"Executed: <strong>{sc.passed_cases}/{sc.total_cases} ({score_str})</strong> | Skipped: <strong>{sc.skipped_cases}</strong> | Errors: <strong>{sc.error_cases}</strong> | Suite total: <strong>{sc.suite_total_cases}</strong> | Layer: <code>{html.escape(sc.layer)}</code></p>"
        "<table><thead><tr><th>Case ID</th><th>Severity</th><th>Expected</th><th>Actual</th><th>Result</th><th>Detail</th></tr></thead>"
        f"<tbody>{tbody_html}</tbody></table></body></html>\n"
    )


def write_conformance_artifacts(sc: ConformanceScorecard, out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = out_dir / "conformance_scorecard.json"
    mpath = out_dir / "CONFORMANCE_REPORT.md"
    hpath = out_dir / "conformance_scorecard.html"
    jpath.write_text(json.dumps(sc.to_dict(), indent=2, allow_nan=False) + "\n")
    mpath.write_text(render_conformance_markdown(sc))
    hpath.write_text(render_conformance_html(sc))
    return {
        "conformance_scorecard_json": str(jpath),
        "conformance_report_md": str(mpath),
        "conformance_scorecard_html": str(hpath),
    }
