"""Z3 SMT Ingress-vs-App Route & Declarative Policy Equivalence Verifier (`catdog route-diff`).

Parses defensive configuration artifacts across two layers:
1. Decider / Ingress configs: Nginx (`nginx.conf`), Caddy (`Caddyfile`), Kubernetes
   `Ingress` YAML, or declarative CatDog route YAML/JSON.
2. Executor / App route definitions: declarative YAML/JSON route tables or lightweight
   route extraction from Go (`HandleFunc`/`r.Get`), Python FastAPI/Flask (`@app.get`),
   and Express/Fastify/Hono (`app.get`) source files.

Encodes route-matching rules, path-normalization assumptions (trailing slashes, dot
segments, percent-encoding, case folding, semicolon matrix parameters), and HTTP method
filters into Z3 String + Bool formulas to either:
- Prove configuration alignment (`UNSAT` discrepancy), OR
- Emit a concrete Z3 counterexample witness (`raw_path`, `method`, `discrepancy_class`)
  showing where the decider and executor disagree on a protected route.

Also includes `solve_policy_diff` for comparing two declarative RBAC/ABAC policy tables
(e.g., `first_match` vs `deny_overrides`) in Z3, and optional local test-server
verification (`verify_route_diff_live`) restricted by default to loopback targets
unless `allow_remote=True` is explicitly set.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
import z3

from catdog.packet import lint_anti_slop

_SOLVER_TIMEOUT_MS = 2000
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass
class RouteRule:
    source: str
    layer: str  # "decider" | "executor"
    path: str
    match_type: str = "prefix"  # "prefix" | "exact" | "regex"
    action: str = "allow"  # "allow" | "deny" | "require_auth" | "protected"
    methods: list[str] = field(default_factory=list)
    host: str = ""
    normalizes_dots: bool = True
    decodes_percent: bool = True
    case_sensitive: bool = True
    strips_matrix_params: bool = False
    raw_line: int = 1


@dataclass
class RouteDiffFinding:
    finding_id: str
    discrepancy_class: str
    severity: str
    raw_path: str
    method: str
    host: str
    decider_rule: dict[str, Any]
    executor_rule: dict[str, Any]
    summary: str
    z3_model: dict[str, Any] = field(default_factory=dict)
    live_status: str = "NOT_TESTED"  # "NOT_TESTED" | "LIVE_CONFIRMED" | "LIVE_BLOCKED" | "LIVE_ERROR"
    live_detail: str = ""


@dataclass
class RouteDiffReport:
    schema_version: str
    decider_source: str
    executor_source: str
    decider_rule_count: int
    executor_rule_count: int
    discrepancy_count: int
    status: str  # "ALIGNED_UNSAT" | "DISCREPANCY_FOUND" | "INCONCLUSIVE"
    elapsed_ms: int
    findings: list[RouteDiffFinding] = field(default_factory=list)
    unknown_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyDiffFinding:
    finding_id: str
    discrepancy_class: str
    severity: str
    role: str
    action: str
    resource: str
    decision_a: str
    decision_b: str
    summary: str
    z3_model: dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyDiffReport:
    schema_version: str
    policy_a_name: str
    policy_b_name: str
    status: str  # "UNSAT_EQUIVALENT" | "SAT_DIVERGENT" | "INCONCLUSIVE"
    divergence_count: int
    elapsed_ms: int
    findings: list[PolicyDiffFinding] = field(default_factory=list)
    unknown_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_solver() -> z3.Solver:
    s = z3.Solver()
    s.set("timeout", _SOLVER_TIMEOUT_MS)
    return s


# =============================================================================
# 1. Ingress / Proxy Config Parsers (Nginx, Caddy, Kubernetes Ingress, YAML)
# =============================================================================


def _parse_nginx_conf(text: str, source: str) -> list[RouteRule]:
    rules: list[RouteRule] = []
    lines = text.splitlines()
    loc_re = re.compile(r"^\s*location\s+(?:(=|\^~|~\*|~)\s+)?(\S+)\s*\{")
    i = 0
    while i < len(lines):
        m = loc_re.match(lines[i])
        if not m:
            i += 1
            continue
        mod = m.group(1) or ""
        path = m.group(2).strip().strip('"').strip("'")
        start_line = i + 1
        depth = lines[i].count("{") - lines[i].count("}")
        block_lines = [lines[i]]
        i += 1
        while i < len(lines) and depth > 0:
            depth += lines[i].count("{") - lines[i].count("}")
            block_lines.append(lines[i])
            i += 1
        block = "\n".join(block_lines)
        block_l = block.lower()

        match_type = "exact" if mod == "=" else ("regex" if mod in ("~", "~*") else "prefix")
        case_sensitive = mod != "~*"
        if "deny all" in block_l or "return 403" in block_l or "return 401" in block_l or "return 404" in block_l:
            action = "deny"
        elif "auth_request" in block_l or "auth_basic" in block_l:
            action = "require_auth"
        else:
            action = "allow"

        # Nginx `proxy_pass http://upstream;` (without URI part) forwards raw/unnormalized URI;
        # `merge_slashes off` disables slash collapsing; `limit_except` restricts methods.
        has_raw_proxy_pass = bool(re.search(r"proxy_pass\s+https?://[^/\s;]+;", block))
        normalizes_dots = not has_raw_proxy_pass
        decodes_percent = not has_raw_proxy_pass

        methods: list[str] = []
        m_lim = re.search(r"limit_except\s+([A-Z\s]+)\{", block)
        if m_lim:
            methods = [tok.strip().upper() for tok in m_lim.group(1).split() if tok.strip()]

        rules.append(
            RouteRule(
                source=source,
                layer="decider",
                path=path,
                match_type=match_type,
                action=action,
                methods=methods,
                normalizes_dots=normalizes_dots,
                decodes_percent=decodes_percent,
                case_sensitive=case_sensitive,
                strips_matrix_params=False,
                raw_line=start_line,
            )
        )
    return rules


def _parse_caddyfile(text: str, source: str) -> list[RouteRule]:
    rules: list[RouteRule] = []
    lines = text.splitlines()
    named_matchers: dict[str, list[str]] = {}
    for ln in lines:
        mm = re.match(r"^\s*(@[A-Za-z0-9_-]+)\s+path\s+(.+)$", ln)
        if mm:
            named_matchers[mm.group(1)] = [p.strip().rstrip("*") for p in mm.group(2).split() if p.strip()]

    handle_re = re.compile(r"^\s*(handle_path|handle|route)\s+([^\s{]+)\s*\{")
    i = 0
    while i < len(lines):
        m = handle_re.match(lines[i])
        if not m:
            i += 1
            continue
        raw_matcher = m.group(2).strip()
        start_line = i + 1
        depth = lines[i].count("{") - lines[i].count("}")
        block_lines = [lines[i]]
        i += 1
        while i < len(lines) and depth > 0:
            depth += lines[i].count("{") - lines[i].count("}")
            block_lines.append(lines[i])
            i += 1
        block_l = "\n".join(block_lines).lower()

        if "respond 403" in block_l or "respond 401" in block_l or "abort" in block_l:
            action = "deny"
        elif "basic_auth" in block_l or "basicauth" in block_l or "forward_auth" in block_l:
            action = "require_auth"
        else:
            action = "allow"

        paths = named_matchers.get(raw_matcher, [raw_matcher.rstrip("*")])
        for p in paths:
            if not p.startswith("/"):
                continue
            rules.append(
                RouteRule(
                    source=source,
                    layer="decider",
                    path=p,
                    match_type="exact" if (not raw_matcher.endswith("*") and raw_matcher not in named_matchers) else "prefix",
                    action=action,
                    normalizes_dots="clean_path" in block_l,
                    decodes_percent="decode" in block_l,
                    case_sensitive=True,
                    raw_line=start_line,
                )
            )
    return rules


def _parse_yaml_or_k8s_routes(text: str, source: str, default_layer: str) -> list[RouteRule]:
    rules: list[RouteRule] = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict):
            continue
        # Native CatDog declarative route spec: `routes: [...]`
        if isinstance(doc.get("routes"), list):
            for idx, item in enumerate(doc["routes"], start=1):
                if not isinstance(item, dict) or not item.get("path"):
                    continue
                rules.append(
                    RouteRule(
                        source=source,
                        layer=str(item.get("layer", default_layer)),
                        path=str(item["path"]),
                        match_type=str(item.get("match_type", "prefix")).lower(),
                        action=str(item.get("action", "protected" if default_layer == "executor" else "allow")).lower(),
                        methods=[str(x).upper() for x in (item.get("methods") or [])],
                        host=str(item.get("host", "")),
                        normalizes_dots=bool(item.get("normalizes_dots", True)),
                        decodes_percent=bool(item.get("decodes_percent", True)),
                        case_sensitive=bool(item.get("case_sensitive", True)),
                        strips_matrix_params=bool(item.get("strips_matrix_params", False)),
                        raw_line=idx,
                    )
                )
            continue

        # Kubernetes Ingress (`kind: Ingress`)
        if str(doc.get("kind", "")).lower() == "ingress":
            meta = doc.get("metadata") or {}
            annotations = {str(k).lower(): str(v) for k, v in (meta.get("annotations") or {}).items()}
            has_auth = any("auth-url" in k or "auth-type" in k or "forward-auth" in k for k in annotations)
            use_regex = annotations.get("nginx.ingress.kubernetes.io/use-regex", "").lower() == "true"
            spec = doc.get("spec") or {}
            for r_idx, rule in enumerate(spec.get("rules") or [], start=1):
                if not isinstance(rule, dict):
                    continue
                host = str(rule.get("host", ""))
                http_blk = rule.get("http") or {}
                for p_idx, p_entry in enumerate(http_blk.get("paths") or [], start=1):
                    if not isinstance(p_entry, dict) or not p_entry.get("path"):
                        continue
                    ptype = str(p_entry.get("pathType", "Prefix")).lower()
                    mtype = "exact" if ptype == "exact" else ("regex" if use_regex else "prefix")
                    rules.append(
                        RouteRule(
                            source=source,
                            layer="decider",
                            path=str(p_entry["path"]),
                            match_type=mtype,
                            action="require_auth" if has_auth else "allow",
                            host=host,
                            normalizes_dots=False,
                            decodes_percent=False,
                            case_sensitive=True,
                            raw_line=r_idx * 10 + p_idx,
                        )
                    )
    return rules


def parse_ingress_config(path_or_text: Path | str, *, kind: str | None = None) -> list[RouteRule]:
    """Parse an Nginx, Caddy, Kubernetes Ingress YAML, or declarative route config into RouteRules."""
    if isinstance(path_or_text, Path) or (
        isinstance(path_or_text, str) and "\n" not in path_or_text and Path(path_or_text).is_file()
    ):
        p = Path(path_or_text)
        text = p.read_text(encoding="utf-8", errors="ignore")
        source = p.name
        inferred = kind
        if inferred is None:
            nl = p.name.lower()
            if "caddy" in nl:
                inferred = "caddy"
            elif nl.endswith((".yaml", ".yml", ".json")):
                inferred = "yaml"
            elif "nginx" in nl or nl.endswith(".conf"):
                inferred = "nginx"
    else:
        text = str(path_or_text)
        source = "<inline-ingress>"
        inferred = kind

    if inferred is None:
        if "location " in text and "{" in text:
            inferred = "nginx"
        elif "handle " in text or "handle_path " in text or "forward_auth" in text:
            inferred = "caddy"
        else:
            inferred = "yaml"

    if inferred == "nginx":
        return _parse_nginx_conf(text, source)
    if inferred == "caddy":
        return _parse_caddyfile(text, source)
    return _parse_yaml_or_k8s_routes(text, source, default_layer="decider")


# =============================================================================
# 2. App / Backend Route Parsers (YAML/JSON + Go/Python/TS Source Extraction)
# =============================================================================

_PROTECTED_PATH_HINTS = ("admin", "internal", "private", "secret", "manage", "debug", "metrics", "billing", "users", "settings")

_ROUTE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Go http.HandleFunc("/admin", ...), r.Get("/admin", ...), mux.Handle("/admin", ...)
    ("go", re.compile(r"""(?:HandleFunc|Handle|\.(?:Get|Post|Put|Delete|Patch|Any|Handle))\(\s*"(/[^"]*)"\s*,""")),
    # Python FastAPI / Flask: @app.get("/admin"), @router.post("/internal/...")
    ("python", re.compile(r"""@\w+\.(?:get|post|put|delete|patch|route|api_route)\(\s*["'](/[^"']*)["']""")),
    # Express / Fastify / Hono: app.get("/admin", ...), router.all("/internal", ...)
    ("ts", re.compile(r"""\b(?:app|router|server|fastify)\.(?:get|post|put|delete|patch|all|use)\(\s*["'](/[^"']*)["']""")),
)


def parse_app_routes(path_or_text: Path | str) -> list[RouteRule]:
    """Parse backend/executor route declarations from YAML/JSON or Go/Python/TS source files."""
    if isinstance(path_or_text, Path) or (
        isinstance(path_or_text, str) and "\n" not in path_or_text and Path(path_or_text).exists()
    ):
        p = Path(path_or_text)
        if p.is_file():
            if p.suffix.lower() in (".yaml", ".yml", ".json"):
                return _parse_yaml_or_k8s_routes(p.read_text(encoding="utf-8", errors="ignore"), p.name, default_layer="executor")
            files = [p]
        else:
            files = [
                f for f in sorted(p.rglob("*"))
                if f.is_file() and f.suffix.lower() in (".go", ".py", ".ts", ".js", ".tsx", ".jsx")
            ]
        rules: list[RouteRule] = []
        seen: set[tuple[str, str]] = set()
        for f in files:
            txt = f.read_text(encoding="utf-8", errors="ignore")
            txt_l = txt.lower()
            case_sensitive = "casesensitive: false" not in txt_l and "strictrouting" not in txt_l
            strips_matrix = "matrix" in txt_l or "semicolon" in txt_l
            for idx, line in enumerate(txt.splitlines(), start=1):
                for _lang, rx in _ROUTE_PATTERNS:
                    m = rx.search(line)
                    if not m:
                        continue
                    rpath = m.group(1)
                    key = (f.name, rpath)
                    if key in seen:
                        continue
                    seen.add(key)
                    is_prot = any(h in rpath.lower() for h in _PROTECTED_PATH_HINTS) or "auth" in line.lower()
                    rules.append(
                        RouteRule(
                            source=f.name,
                            layer="executor",
                            path=rpath,
                            match_type="prefix",
                            action="protected" if is_prot else "allow",
                            normalizes_dots=True,
                            decodes_percent=True,
                            case_sensitive=case_sensitive,
                            strips_matrix_params=strips_matrix,
                            raw_line=idx,
                        )
                    )
        return rules

    return _parse_yaml_or_k8s_routes(str(path_or_text), "<inline-app>", default_layer="executor")


# =============================================================================
# 3. Z3 SMT String + Bool Route Differential Solver
# =============================================================================


def _z3_rule_matches(rule: RouteRule, raw_path: z3.SeqRef) -> z3.BoolRef:
    rp = z3.StringVal(rule.path)
    if rule.match_type == "exact":
        return raw_path == rp
    return z3.PrefixOf(rp, raw_path)


def _z3_decider_denies_path(decider_rules: list[RouteRule], raw_path: z3.SeqRef) -> z3.BoolRef:
    """True when any decider `deny` or `require_auth` rule matches `raw_path`."""
    denies = [_z3_rule_matches(r, raw_path) for r in decider_rules if r.action in ("deny", "require_auth")]
    return z3.Or(*denies) if denies else z3.BoolVal(False)


def solve_route_diff(
    decider_rules: list[RouteRule],
    executor_rules: list[RouteRule],
    *,
    decider_source: str = "decider",
    executor_source: str = "executor",
) -> RouteDiffReport:
    """Encode Decider vs Executor route matching in Z3 to synthesize configuration discrepancies."""
    t0 = time.perf_counter()
    findings: list[RouteDiffFinding] = []
    seen_sigs: set[tuple[str, str, str]] = set()
    unknown_count = 0

    def _is_sat(solver: z3.Solver) -> bool:
        nonlocal unknown_count
        res = solver.check()
        if res == z3.unknown:
            unknown_count += 1
        return res == z3.sat

    allow_deciders = [r for r in decider_rules if r.action == "allow"]
    deny_deciders = [r for r in decider_rules if r.action in ("deny", "require_auth")]
    protected_execs = [r for r in executor_rules if r.action in ("protected", "require_auth")]

    def _record(
        dclass: str,
        severity: str,
        raw_path_val: str,
        method_val: str,
        host_val: str,
        d_rule: RouteRule,
        e_rule: RouteRule,
        summary: str,
        model_dict: dict[str, Any],
    ) -> None:
        sig = (dclass, raw_path_val, method_val)
        if sig in seen_sigs:
            return
        seen_sigs.add(sig)
        findings.append(
            RouteDiffFinding(
                finding_id=f"RDIFF-{len(findings) + 1:03d}",
                discrepancy_class=dclass,
                severity=severity,
                raw_path=raw_path_val,
                method=method_val,
                host=host_val,
                decider_rule=asdict(d_rule),
                executor_rule=asdict(e_rule),
                summary=summary,
                z3_model=model_dict,
            )
        )

    for e_rule in protected_execs:
        prot_path = e_rule.path
        if not prot_path.startswith("/"):
            continue

        # Class 1: Missing trailing-slash prefix shadowing (e.g. decider allows `/public`, executor protects `/public-admin`)
        for d_rule in allow_deciders:
            if d_rule.match_type != "prefix" or not d_rule.path.startswith("/") or d_rule.path == "/":
                continue
            if d_rule.path.endswith("/"):
                continue
            raw_p = z3.String("raw_path")
            s = _make_solver()
            s.add(z3.PrefixOf(z3.StringVal(d_rule.path), raw_p))
            s.add(z3.PrefixOf(z3.StringVal(prot_path), raw_p))
            # Exclude if a more-specific decider deny/auth rule covers raw_p
            s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
            if _is_sat(s):
                w = s.model().evaluate(raw_p, model_completion=True).as_string()
                _record(
                    "missing_trailing_slash_prefix_shadow",
                    "high",
                    w,
                    "GET",
                    d_rule.host or e_rule.host,
                    d_rule,
                    e_rule,
                    f"Decider prefix `{d_rule.path}` (no trailing slash) allows `{w}` which routes to protected `{prot_path}`.",
                    {"raw_path": w, "decider_prefix": d_rule.path, "executor_protected": prot_path},
                )

        # Class 2: Dot-segment normalization mismatch (decider allows raw prefix without dot cleaning, executor cleans `..`)
        for d_rule in allow_deciders:
            if d_rule.match_type != "prefix" or not d_rule.path.startswith("/") or d_rule.path == "/":
                continue
            if d_rule.normalizes_dots or not e_rule.normalizes_dots:
                continue
            base = d_rule.path.rstrip("/")
            raw_p = z3.String("raw_path")
            cand_literal = f"{base}/..{prot_path}"
            s = _make_solver()
            s.add(z3.PrefixOf(z3.StringVal(d_rule.path), raw_p))
            s.add(raw_p == z3.StringVal(cand_literal))
            s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
            if _is_sat(s):
                w = s.model().evaluate(raw_p, model_completion=True).as_string()
                _record(
                    "dot_segment_traversal",
                    "critical",
                    w,
                    "GET",
                    d_rule.host or e_rule.host,
                    d_rule,
                    e_rule,
                    f"Decider matches unnormalized prefix `{d_rule.path}` on `{w}` without dot cleaning; executor normalizes to `{prot_path}`.",
                    {"raw_path": w, "normalized_path": prot_path},
                )

        # Class 3: Percent-encoding / encoded-dot or encoded-slash desync
        for d_rule in allow_deciders:
            if d_rule.match_type != "prefix" or not d_rule.path.startswith("/") or d_rule.path == "/":
                continue
            if d_rule.decodes_percent or not e_rule.decodes_percent:
                continue
            base = d_rule.path.rstrip("/")
            encoded_cand = f"{base}/%2e%2e{prot_path}"
            raw_p = z3.String("raw_path")
            s = _make_solver()
            s.add(z3.PrefixOf(z3.StringVal(d_rule.path), raw_p))
            s.add(raw_p == z3.StringVal(encoded_cand))
            s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
            if _is_sat(s):
                w = s.model().evaluate(raw_p, model_completion=True).as_string()
                _record(
                    "encoded_slash_or_dot_desync",
                    "critical",
                    w,
                    "GET",
                    d_rule.host or e_rule.host,
                    d_rule,
                    e_rule,
                    f"Decider does not percent-decode before matching `{d_rule.path}` (`{w}`), while executor decodes to `{prot_path}`.",
                    {"raw_path": w, "decoded_path": prot_path},
                )

        # Class 4, 5, 6: Decider deny/auth rule gaps vs executor semantics
        for d_rule in deny_deciders:
            if not prot_path.startswith(d_rule.path.rstrip("/")):
                continue

            # Class 4: Case-sensitivity mismatch (decider case-sensitive, executor case-insensitive)
            if d_rule.case_sensitive and not e_rule.case_sensitive and any(c.isalpha() for c in prot_path):
                alt_case = prot_path.swapcase()
                raw_p = z3.String("raw_path")
                s = _make_solver()
                s.add(raw_p == z3.StringVal(alt_case))
                s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
                if _is_sat(s):
                    w = s.model().evaluate(raw_p, model_completion=True).as_string()
                    _record(
                        "case_sensitivity_mismatch",
                        "high",
                        w,
                        "GET",
                        d_rule.host or e_rule.host,
                        d_rule,
                        e_rule,
                        f"Decider denies `{d_rule.path}` case-sensitively, missing `{w}` which case-insensitive executor routes to `{prot_path}`.",
                        {"raw_path": w, "executor_protected": prot_path},
                    )

            # Class 5: Matrix/semicolon parameter desync (`;v=1`)
            if e_rule.strips_matrix_params and not d_rule.strips_matrix_params:
                seg = prot_path.lstrip("/")
                matrix_cand = f"/{seg};v=1" if d_rule.match_type == "exact" else f"/;v=1{prot_path}"
                raw_p = z3.String("raw_path")
                s = _make_solver()
                s.add(raw_p == z3.StringVal(matrix_cand))
                s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
                if _is_sat(s):
                    w = s.model().evaluate(raw_p, model_completion=True).as_string()
                    _record(
                        "matrix_or_semicolon_param_desync",
                        "high",
                        w,
                        "GET",
                        d_rule.host or e_rule.host,
                        d_rule,
                        e_rule,
                        f"Decider rule `{d_rule.path}` does not strip semicolon parameters on `{w}`, while executor strips `;v=1` and routes to `{prot_path}`.",
                        {"raw_path": w, "stripped_path": prot_path},
                    )

            # Class 6: HTTP method restriction gap (`limit_except` or method-scoped deny)
            if d_rule.methods:
                exec_methods = e_rule.methods or ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"]
                m_var = z3.String("method")
                s = _make_solver()
                s.add(z3.Or(*(m_var == z3.StringVal(m) for m in exec_methods)))
                s.add(z3.Not(z3.Or(*(m_var == z3.StringVal(m) for m in d_rule.methods))))
                if _is_sat(s):
                    mw = s.model().evaluate(m_var, model_completion=True).as_string()
                    _record(
                        "method_filter_or_override_gap",
                        "high",
                        prot_path,
                        mw,
                        d_rule.host or e_rule.host,
                        d_rule,
                        e_rule,
                        f"Decider scopes `{d_rule.path}` to methods {d_rule.methods}, leaving `{mw} {prot_path}` uncovered on executor.",
                        {"raw_path": prot_path, "method": mw, "decider_methods": d_rule.methods},
                    )

            # Class 7: Trailing-slash guard omission (decider protects `/admin/`, executor serves `/admin` without slash)
            if d_rule.path.endswith("/") and d_rule.path.rstrip("/") == prot_path:
                raw_p = z3.String("raw_path")
                s = _make_solver()
                s.add(raw_p == z3.StringVal(prot_path))
                s.add(z3.Not(_z3_decider_denies_path(decider_rules, raw_p)))
                if allow_deciders:
                    s.add(z3.Or(*[_z3_rule_matches(a, raw_p) for a in allow_deciders]))
                if _is_sat(s):
                    w = s.model().evaluate(raw_p, model_completion=True).as_string()
                    _record(
                        "trailing_slash_guard_gap",
                        "high",
                        w,
                        "GET",
                        d_rule.host or e_rule.host,
                        d_rule,
                        e_rule,
                        f"Decider guards `{d_rule.path}` (trailing slash required), leaving `{w}` unguarded before reaching executor route `{prot_path}`.",
                        {"raw_path": w, "decider_guard": d_rule.path, "executor_protected": prot_path},
                    )

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    if findings:
        rd_status = "DISCREPANCY_FOUND"
    elif unknown_count > 0:
        rd_status = "INCONCLUSIVE"
    else:
        rd_status = "ALIGNED_UNSAT"
    return RouteDiffReport(
        schema_version="1.1",
        decider_source=decider_source,
        executor_source=executor_source,
        decider_rule_count=len(decider_rules),
        executor_rule_count=len(executor_rules),
        discrepancy_count=len(findings),
        status=rd_status,
        elapsed_ms=elapsed_ms,
        findings=findings,
        unknown_count=unknown_count,
    )


# =============================================================================
# 4. Z3 Declarative Policy Differential Solver (`solve_policy_diff`)
# =============================================================================


def _load_policy_doc(policy: dict[str, Any] | Path | str) -> dict[str, Any]:
    if isinstance(policy, dict):
        return policy
    p = Path(policy)
    if p.is_file():
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return yaml.safe_load(str(policy)) or {}


def _norm_str_list(rule: dict[str, Any], plural: str, singular: str) -> list[str]:
    val = rule.get(plural)
    if val is None:
        val = rule.get(singular)
    if val is None:
        return []
    if isinstance(val, (list, tuple, set)):
        return [str(x) for x in val if x is not None]
    return [str(val)]


def _z3_rule_pred(
    rule: dict[str, Any],
    z_role: z3.SeqRef,
    z_action: z3.SeqRef,
    z_res: z3.SeqRef,
) -> z3.BoolRef:
    clauses: list[z3.BoolRef] = []
    roles = _norm_str_list(rule, "roles", "role")
    if roles and "*" not in roles:
        clauses.append(z3.Or(*(z_role == z3.StringVal(r) for r in roles)))
    actions = _norm_str_list(rule, "actions", "action")
    if actions and "*" not in actions:
        clauses.append(z3.Or(*(z_action == z3.StringVal(a) for a in actions)))
    resources = _norm_str_list(rule, "resources", "resource")
    if resources and "*" not in resources:
        res_exprs = []
        for res in resources:
            if res.endswith("*"):
                res_exprs.append(z3.PrefixOf(z3.StringVal(res[:-1]), z_res))
            else:
                res_exprs.append(z_res == z3.StringVal(res))
        clauses.append(z3.Or(*res_exprs))
    return z3.And(*clauses) if clauses else z3.BoolVal(True)


def _z3_policy_allows(
    policy: dict[str, Any],
    z_role: z3.SeqRef,
    z_action: z3.SeqRef,
    z_res: z3.SeqRef,
) -> z3.BoolRef:
    combining = str(policy.get("combining", "deny_overrides")).lower()
    default_allow = str(policy.get("default", "deny")).lower() == "allow"
    rules = list(policy.get("rules") or [])

    if combining == "first_match":
        expr: z3.BoolRef = z3.BoolVal(default_allow)
        for rule in reversed(rules):
            cond = _z3_rule_pred(rule, z_role, z_action, z_res)
            eff_allow = str(rule.get("effect", "deny")).lower() == "allow"
            expr = z3.If(cond, z3.BoolVal(eff_allow), expr)
        return expr

    # Standard deny-overrides combining: any matching DENY blocks; else any matching ALLOW permits; else default.
    allow_preds = [_z3_rule_pred(r, z_role, z_action, z_res) for r in rules if str(r.get("effect", "")).lower() == "allow"]
    deny_preds = [_z3_rule_pred(r, z_role, z_action, z_res) for r in rules if str(r.get("effect", "")).lower() == "deny"]
    any_allow = z3.Or(*allow_preds) if allow_preds else z3.BoolVal(False)
    any_deny = z3.Or(*deny_preds) if deny_preds else z3.BoolVal(False)
    if default_allow:
        return z3.Not(any_deny)
    return z3.And(any_allow, z3.Not(any_deny))


def solve_policy_diff(
    policy_a: dict[str, Any] | Path | str,
    policy_b: dict[str, Any] | Path | str,
    *,
    name_a: str = "policy_a",
    name_b: str = "policy_b",
) -> PolicyDiffReport:
    """Compare two declarative RBAC/ABAC policies in Z3 and prove equivalence or emit witnesses."""
    t0 = time.perf_counter()
    doc_a = _load_policy_doc(policy_a)
    doc_b = _load_policy_doc(policy_b)

    z_role = z3.String("role")
    z_action = z3.String("action")
    z_res = z3.String("resource")

    # Constrain search domain to concrete non-empty identifiers + wildcard sentinel values
    domain_roles = {"anonymous", "user", "admin"}
    domain_actions = {"read", "write", "delete"}
    domain_resources = {"/public", "/admin", "/secrets"}
    for doc in (doc_a, doc_b):
        for r in doc.get("rules") or []:
            domain_roles.update(x for x in _norm_str_list(r, "roles", "role") if x != "*")
            domain_actions.update(x for x in _norm_str_list(r, "actions", "action") if x != "*")
            for rs in _norm_str_list(r, "resources", "resource"):
                if rs != "*":
                    domain_resources.add(rs.rstrip("*") + ("item" if rs.endswith("*") else ""))

    allow_a = _z3_policy_allows(doc_a, z_role, z_action, z_res)
    allow_b = _z3_policy_allows(doc_b, z_role, z_action, z_res)

    findings: list[PolicyDiffFinding] = []
    unknown_count = 0
    for direction, cond, dec_a, dec_b, dclass in (
        (
            "a_allows_b_denies",
            z3.And(allow_a, z3.Not(allow_b)),
            "ALLOW",
            "DENY",
            "policy_a_permissive_divergence",
        ),
        (
            "b_allows_a_denies",
            z3.And(z3.Not(allow_a), allow_b),
            "DENY",
            "ALLOW",
            "policy_b_permissive_divergence",
        ),
    ):
        s = _make_solver()
        s.add(z3.Or(*(z_role == z3.StringVal(v) for v in sorted(domain_roles))))
        s.add(z3.Or(*(z_action == z3.StringVal(v) for v in sorted(domain_actions))))
        s.add(z3.Or(*(z_res == z3.StringVal(v) for v in sorted(domain_resources))))
        s.add(cond)
        res = s.check()
        if res == z3.unknown:
            unknown_count += 1
        elif res == z3.sat:
            m = s.model()
            rv = m.evaluate(z_role, model_completion=True).as_string()
            av = m.evaluate(z_action, model_completion=True).as_string()
            resv = m.evaluate(z_res, model_completion=True).as_string()
            findings.append(
                PolicyDiffFinding(
                    finding_id=f"PDIFF-{len(findings) + 1:03d}",
                    discrepancy_class=dclass,
                    severity="high",
                    role=rv,
                    action=av,
                    resource=resv,
                    decision_a=dec_a,
                    decision_b=dec_b,
                    summary=f"For (role={rv!r}, action={av!r}, resource={resv!r}), {name_a}={dec_a} while {name_b}={dec_b}.",
                    z3_model={"role": rv, "action": av, "resource": resv, "direction": direction},
                )
            )

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    if findings:
        pd_status = "SAT_DIVERGENT"
    elif unknown_count > 0:
        pd_status = "INCONCLUSIVE"
    else:
        pd_status = "UNSAT_EQUIVALENT"
    return PolicyDiffReport(
        schema_version="1.1",
        policy_a_name=name_a,
        policy_b_name=name_b,
        status=pd_status,
        divergence_count=len(findings),
        elapsed_ms=elapsed_ms,
        findings=findings,
        unknown_count=unknown_count,
    )


# =============================================================================
# 5. Optional Loopback-First Live Regression Verification
# =============================================================================


def _send_raw_request(host: str, port: int, method: str, raw_path: str, *, use_tls: bool, timeout: float) -> tuple[int, str]:
    req = f"{method} {raw_path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode("latin-1")
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        sock: socket.socket = raw_sock
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        sock.sendall(req)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 65536:
                break
    head = b"".join(chunks).split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    parts = head.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, head


def verify_route_diff_live(
    report: RouteDiffReport,
    target_url: str,
    *,
    timeout: float = 5.0,
    allow_remote: bool = False,
) -> RouteDiffReport:
    """Verify synthesized RouteDiffReport witnesses against a local test HTTP server.

    Restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`) unless `allow_remote=True`.
    """
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"invalid target_url: {target_url!r}")
    if not allow_remote and host.lower() not in _LOOPBACK_HOSTS:
        raise PermissionError(
            f"verify_route_diff_live refuses non-loopback host {host!r} without explicit allow_remote=True"
        )
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)

    for finding in report.findings:
        prot_path = str(finding.executor_rule.get("path", "/admin"))
        try:
            base_code, base_head = _send_raw_request(host, port, "GET", prot_path, use_tls=use_tls, timeout=timeout)
            cand_code, cand_head = _send_raw_request(
                host, port, finding.method, finding.raw_path, use_tls=use_tls, timeout=timeout
            )
        except OSError as exc:
            finding.live_status = "LIVE_ERROR"
            finding.live_detail = str(exc)
            continue

        if base_code in (401, 403, 404) and 200 <= cand_code < 300:
            finding.live_status = "LIVE_CONFIRMED"
            finding.live_detail = f"baseline {prot_path} -> {base_code} ({base_head}); witness {finding.method} {finding.raw_path} -> {cand_code} ({cand_head})"
        else:
            finding.live_status = "LIVE_BLOCKED"
            finding.live_detail = f"baseline {prot_path} -> {base_code}; witness {finding.method} {finding.raw_path} -> {cand_code}"

    return report


def render_route_diff_markdown(report: RouteDiffReport) -> str:
    """Render an anti-slop verified Markdown summary for RouteDiffReport."""
    lines = [
        "# CatDog Route Configuration Differential Report",
        "",
        f"- Decider: `{report.decider_source}` ({report.decider_rule_count} rules)",
        f"- Executor: `{report.executor_source}` ({report.executor_rule_count} rules)",
        f"- Status: **{report.status}** ({report.discrepancy_count} discrepancies in {report.elapsed_ms} ms)",
        "",
    ]
    if not report.findings:
        lines.append("No route-matching discrepancies synthesized by Z3.")
    else:
        lines.extend(
            [
                "| ID | Severity | Class | Method | Witness Path | Live Status |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.finding_id}` | `{f.severity}` | `{f.discrepancy_class}` | `{f.method}` | `{f.raw_path}` | `{f.live_status}` |"
            )
    md = "\n".join(lines).rstrip() + "\n"
    template_lines = "\n".join(ln for ln in lines if not ln.startswith("| `"))
    slop = lint_anti_slop(template_lines)
    if not slop["passed"]:
        raise RuntimeError(f"route_diff markdown failed anti-slop lint: {slop['hits']}")
    return md


def write_route_diff_artifacts(report: RouteDiffReport, out_dir: Path) -> dict[str, str]:
    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "route_diff.json"
    md_path = out / "ROUTE_DIFF.md"
    json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_route_diff_markdown(report), encoding="utf-8")
    return {"route_diff_json": str(json_path), "route_diff_md": str(md_path)}
