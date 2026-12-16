"""Cross-Repo Manifest & Composition Stack Analyzer (`catdog manifest`).

Parses real dependency manifests (`pyproject.toml`, `requirements.txt`, `package.json`,
`Cargo.toml`, `go.mod`, `docker-compose.yml`) or explicit `--repos` lists to:
1. Build a normalized cross-repo dependency & trust-role graph (`A -> B -> C`).
2. Walk actual directed dependency/compose/stack-chain edges in that graph to flag
   cross-role trust-boundary pairs (edge proxy -> router, router -> auth/session,
   webhook -> queue, agent/MCP -> HTTP client, etc.).
3. Resolve local checkouts (`--search-dir`, `replace` directives, workspace paths, or
   `--repos`), run `catdog-cartographer` + Z3 UNSAT pruning in parallel across resolved
   repositories, and correlate static signals honestly across connected edges.
4. Emit `manifest_stack.json`, anti-slop-clean `MANIFEST_STACK_REPORT.md`, and SARIF 2.1.0.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import subprocess
import time
import tomllib
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from catdog.packet import lint_anti_slop
from catdog.schema import SeamReport
from catdog.z3_seams import enrich_seam_report

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "dist",
    "build",
    "testdata",
    "fixtures",
    "runs",
    "exports",
    "examples",
    "example",
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "e2e",
    "docs",
    "benches",
    "benchmark",
    "benchmarks",
    "scripts",
    "hack",
    "misc",
}

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class PackageRoleSpec:
    canonical: str
    ecosystem: str  # python | npm | cargo | go | container
    role: str  # proxy | ingress | router | middleware | auth_jwt | session | graphql | webhook | queue | http_client | mcp_agent | archive
    aliases: tuple[str, ...]
    repo_hints: tuple[str, ...] = ()


# Clean generic ecosystem role taxonomy (zero undisclosed findings or bug descriptions)
PACKAGE_ROLES: tuple[PackageRoleSpec, ...] = (
    # Reverse proxies & ingress
    PackageRoleSpec("envoy", "container", "proxy", ("envoy", "envoyproxy/envoy"), ("envoy",)),
    PackageRoleSpec("nginx", "container", "proxy", ("nginx", "openresty"), ("nginx",)),
    PackageRoleSpec("traefik", "container", "proxy", ("traefik", "github.com/traefik/traefik"), ("traefik",)),
    PackageRoleSpec("caddy", "container", "proxy", ("caddy", "github.com/caddyserver/caddy"), ("caddy",)),
    PackageRoleSpec("haproxy", "container", "proxy", ("haproxy",), ("haproxy",)),
    PackageRoleSpec("oauth2-proxy", "container", "auth_jwt", ("oauth2-proxy", "github.com/oauth2-proxy/oauth2-proxy"), ("oauth2-proxy",)),
    # Python
    PackageRoleSpec("uvicorn", "python", "ingress", ("uvicorn",), ("uvicorn",)),
    PackageRoleSpec("gunicorn", "python", "ingress", ("gunicorn",), ("gunicorn",)),
    PackageRoleSpec("hypercorn", "python", "ingress", ("hypercorn",), ("hypercorn",)),
    PackageRoleSpec("granian", "python", "ingress", ("granian",), ("granian",)),
    PackageRoleSpec("werkzeug", "python", "ingress", ("werkzeug",), ("werkzeug",)),
    PackageRoleSpec("starlette", "python", "router", ("starlette",), ("starlette",)),
    PackageRoleSpec("fastapi", "python", "router", ("fastapi",), ("fastapi",)),
    PackageRoleSpec("django", "python", "router", ("django",), ("django",)),
    PackageRoleSpec("flask", "python", "router", ("flask",), ("flask",)),
    PackageRoleSpec("aiohttp", "python", "http_client", ("aiohttp",), ("aiohttp",)),
    PackageRoleSpec("httpx", "python", "http_client", ("httpx",), ("httpx",)),
    PackageRoleSpec("requests", "python", "http_client", ("requests",), ("requests",)),
    PackageRoleSpec("gotenberg-client", "python", "http_client", ("gotenberg-client",), ("gotenberg-client",)),
    PackageRoleSpec("authlib", "python", "auth_jwt", ("authlib", "pyjwt", "python-jose", "django-allauth"), ("authlib",)),
    PackageRoleSpec("mcp", "python", "mcp_agent", ("mcp", "fastmcp", "pydantic-ai"), ("mcp-python-sdk", "fastmcp", "pydantic-ai")),
    # JS / TS
    PackageRoleSpec("@hono/node-server", "npm", "ingress", ("@hono/node-server", "hono-node-server"), ("hono-node-server",)),
    PackageRoleSpec("hono", "npm", "router", ("hono",), ("hono",)),
    PackageRoleSpec("fastify", "npm", "router", ("fastify",), ("fastify",)),
    PackageRoleSpec("express", "npm", "router", ("express",), ("express",)),
    PackageRoleSpec("koa", "npm", "router", ("koa",), ("koa",)),
    PackageRoleSpec("jose", "npm", "auth_jwt", ("jose", "jsonwebtoken"), ("jose",)),
    PackageRoleSpec("webhooks", "npm", "webhook", ("@octokit/webhooks", "webhooks-js", "svix", "standardwebhooks"), ("webhooks-js",)),
    PackageRoleSpec("bullmq", "npm", "queue", ("bullmq", "bull"), ("bullmq",)),
    PackageRoleSpec("@modelcontextprotocol/sdk", "npm", "mcp_agent", ("@modelcontextprotocol/sdk",), ("mcp-typescript-sdk",)),
    # Rust
    PackageRoleSpec("tower-http", "cargo", "middleware", ("tower-http",), ("tower-http",)),
    PackageRoleSpec("hyper", "cargo", "router", ("hyper", "hyper-util"), ("hyper",)),
    PackageRoleSpec("tonic", "cargo", "router", ("tonic",), ("tonic",)),
    PackageRoleSpec("axum", "cargo", "router", ("axum", "axum-extra", "axum-core"), ("axum",)),
    PackageRoleSpec("actix-web", "cargo", "router", ("actix-web", "actix-http", "actix-router"), ("actix-web",)),
    PackageRoleSpec("rocket", "cargo", "router", ("rocket",), ("rocket",)),
    PackageRoleSpec("warp", "cargo", "router", ("warp",), ("warp",)),
    PackageRoleSpec("async-graphql", "cargo", "graphql", ("async-graphql", "async-graphql-actix-web", "async-graphql-axum"), ("async-graphql",)),
    PackageRoleSpec("jsonwebtoken", "cargo", "auth_jwt", ("jsonwebtoken",), ("jsonwebtoken",)),
    PackageRoleSpec("reqwest", "cargo", "http_client", ("reqwest",), ("reqwest",)),
    # Go
    PackageRoleSpec("gin", "go", "router", ("github.com/gin-gonic/gin", "gin-gonic/gin", "gin"), ("gin",)),
    PackageRoleSpec("chi", "go", "router", ("github.com/go-chi/chi", "github.com/go-chi/chi/v5", "go-chi/chi", "chi"), ("chi",)),
    PackageRoleSpec("echo", "go", "router", ("github.com/labstack/echo", "github.com/labstack/echo/v4", "echo"), ("echo",)),
    PackageRoleSpec("fiber", "go", "router", ("github.com/gofiber/fiber", "github.com/gofiber/fiber/v2", "fiber"), ("fiber",)),
    PackageRoleSpec("gorilla/csrf", "go", "middleware", ("github.com/gorilla/csrf", "gorilla/csrf", "gorilla-csrf"), ("gorilla-csrf",)),
    PackageRoleSpec("scs", "go", "session", ("github.com/alexedwards/scs", "github.com/alexedwards/scs/v2", "alexedwards/scs", "scs"), ("scs",)),
    PackageRoleSpec("golang-jwt", "go", "auth_jwt", ("github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v5", "github.com/golang-jwt/jwt/v4", "golang-jwt"), ("golang-jwt",)),
    PackageRoleSpec("gqlgen", "go", "graphql", ("github.com/99designs/gqlgen", "99designs/gqlgen", "gqlgen"), ("gqlgen",)),
)


@dataclass(frozen=True)
class CompositionBoundaryRule:
    rule_id: str
    severity: str
    title: str
    left_roles: tuple[str, ...]
    right_roles: tuple[str, ...]
    boundary_class: str
    rationale: str
    relevant_generators: tuple[str, ...]


# Generic cross-role trust-boundary rules (applied ONLY across connected graph edges)
BOUNDARY_RULES: tuple[CompositionBoundaryRule, ...] = (
    CompositionBoundaryRule(
        "BOUNDARY-INGRESS-ROUTER",
        "high",
        "Ingress/Proxy <-> Application Router path, Host, and forwarded-header boundary",
        ("proxy", "ingress"),
        ("router", "graphql", "middleware"),
        "http_ingress_router_boundary",
        "Ingress servers and reverse proxies parse request targets, percent-encoding, and X-Forwarded-* headers independently from downstream application routers.",
        (
            "UNTRUSTED_FORWARDED_HEADER",
            "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
            "NEGATIVE_CONTENT_LENGTH_BYPASS",
            "STRING_LENGTH_AS_CONTENT_LENGTH",
            "SIBLING_SINK_GUARD_PARITY",
        ),
    ),
    CompositionBoundaryRule(
        "BOUNDARY-ROUTER-AUTH",
        "high",
        "HTTP Router/Middleware <-> Token/Session Verifier authentication boundary",
        ("router", "middleware", "ingress", "graphql"),
        ("auth_jwt", "session"),
        "http_authn_session_boundary",
        "Request routing, middleware control flow, and cookie/session commit lifecycles compose directly with token verification and revocation invariants.",
        (
            "EMPTY_HMAC_KEY_ACCEPTANCE",
            "UNTRUSTED_FORWARDED_HEADER",
            "UNSCOPED_SHARED_STORE_KEY",
            "cache_key_omission",
            "zero_value_fail_open",
            "SIBLING_SINK_GUARD_PARITY",
            "dropped_security_flag_return",
            "wrapper_type_assert",
        ),
    ),
    CompositionBoundaryRule(
        "BOUNDARY-ROUTER-MIDDLEWARE",
        "medium",
        "HTTP Router <-> Middleware ordering, path normalization, and body-limit boundary",
        ("router",),
        ("middleware", "graphql"),
        "http_middleware_order_boundary",
        "Outer path normalization, body-size limits, and CSRF/auth middleware must agree on normalized paths, methods, and content types with inner handlers.",
        (
            "NEGATIVE_CONTENT_LENGTH_BYPASS",
            "UNTRUSTED_FORWARDED_HEADER",
            "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
            "SIBLING_SINK_GUARD_PARITY",
            "SPLIT_PREDICATE_DISPATCH",
            "split_predicate",
        ),
    ),
    CompositionBoundaryRule(
        "BOUNDARY-WEBHOOK-QUEUE",
        "high",
        "HTTP/Webhook Verifier <-> Background Queue raw-body, framing, and job-key boundary",
        ("router", "webhook"),
        ("webhook", "queue"),
        "webhook_queue_ingestion_boundary",
        "Webhook signature verification operates on raw request bytes and unsigned HTTP headers before event payloads and delivery IDs flow into background queues.",
        (
            "EMPTY_HMAC_KEY_ACCEPTANCE",
            "STRING_LENGTH_AS_CONTENT_LENGTH",
            "UNSCOPED_SHARED_STORE_KEY",
            "SIBLING_SINK_GUARD_PARITY",
        ),
    ),
    CompositionBoundaryRule(
        "BOUNDARY-AGENT-HTTP",
        "high",
        "Agent/MCP Runtime <-> Outbound HTTP Client redirect, credential, and SSRF boundary",
        ("mcp_agent", "router", "graphql"),
        ("http_client", "mcp_agent"),
        "outbound_http_redirect_boundary",
        "Agent runtimes and backend resolvers forwarding caller headers or user-influenced URLs through HTTP clients cross redirect credential-stripping and proxy boundaries.",
        (
            "REDIRECT_CREDENTIAL_STRIP_GAP",
            "UNSCOPED_SHARED_STORE_KEY",
            "SIBLING_SINK_GUARD_PARITY",
        ),
    ),
)


@dataclass
class ManifestNode:
    package: str
    canonical: str
    ecosystem: str
    role: str
    version_spec: str = ""
    manifest_file: str = ""
    local_path: str | None = None
    scan_candidates: int = 0
    z3_pruned: int = 0
    scan_ms: int = 0


@dataclass
class ManifestEdge:
    source: str
    target: str
    edge_kind: str  # depends_on | compose_depends_on | stack_chain
    manifest_file: str = ""


@dataclass
class CrossRepoSeamFinding:
    seam_id: str
    rule_id: str
    severity: str
    title: str
    boundary_class: str
    left_package: str
    right_package: str
    graph_path: list[str]
    rationale: str
    correlation_status: str  # BOTH_SIDES_SIGNAL | SINGLE_SIDE_SIGNAL | MANIFEST_EDGE_ADVISORY
    correlated_hits: list[dict[str, Any]] = field(default_factory=list)


def _lookup_role(raw_name: str, ecosystem_hint: str = "") -> tuple[str, str, str]:
    norm = re.sub(r"\[.*\]$", "", raw_name.strip().lower()).strip()
    norm_dash = norm.replace("_", "-")
    passes = (
        [s for s in PACKAGE_ROLES if ecosystem_hint and s.ecosystem == ecosystem_hint],
        list(PACKAGE_ROLES),
    )
    for specs in passes:
        for spec in specs:
            for alias in spec.aliases:
                al = alias.lower()
                if norm == al or norm_dash == al:
                    return spec.canonical, spec.ecosystem, spec.role
                if "/" in al and norm.startswith(al + "/"):
                    return spec.canonical, spec.ecosystem, spec.role
    return norm, (ecosystem_hint or "unknown"), "library"


def _parse_pyproject(path: Path) -> tuple[str, list[tuple[str, str]]]:
    deps: list[tuple[str, str]] = []
    pkg_name = path.parent.name
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return pkg_name, deps
    proj = data.get("project") or {}
    if isinstance(proj.get("name"), str):
        pkg_name = proj["name"]
    raw_deps: list[str] = []
    if isinstance(proj.get("dependencies"), list):
        raw_deps.extend(str(x) for x in proj["dependencies"])
    opt = proj.get("optional-dependencies") or {}
    if isinstance(opt, dict):
        for vals in opt.values():
            if isinstance(vals, list):
                raw_deps.extend(str(x) for x in vals)
    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    if isinstance(poetry_deps, dict):
        for k, v in poetry_deps.items():
            if k.lower() != "python":
                deps.append((str(k), str(v) if isinstance(v, str) else ""))
    for spec in raw_deps:
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(.*)$", spec)
        if m:
            deps.append((m.group(1), m.group(2).split(";")[0].strip()))
    return pkg_name, deps


def _parse_requirements(path: Path) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith(("-", "git+", "http://", "https://")):
            continue
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(.*)$", s)
        if m:
            deps.append((m.group(1), m.group(2).split(";")[0].strip()))
    return deps


def _parse_package_json(path: Path) -> tuple[str, list[tuple[str, str]]]:
    deps: list[tuple[str, str]] = []
    pkg_name = path.parent.name
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return pkg_name, deps
    if isinstance(data.get("name"), str):
        pkg_name = data["name"]
    for key in ("dependencies", "peerDependencies", "optionalDependencies"):
        sec = data.get(key)
        if isinstance(sec, dict):
            for k, v in sec.items():
                deps.append((str(k), str(v)))
    return pkg_name, deps


def _parse_cargo_toml(path: Path) -> tuple[str, list[tuple[str, str, str | None]]]:
    deps: list[tuple[str, str, str | None]] = []
    pkg_name = path.parent.name
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return pkg_name, deps
    pkg = data.get("package") or {}
    if isinstance(pkg.get("name"), str):
        pkg_name = pkg["name"]
    for section in (data.get("dependencies"), (data.get("workspace") or {}).get("dependencies")):
        if not isinstance(section, dict):
            continue
        for k, v in section.items():
            if isinstance(v, str):
                deps.append((str(k), v, None))
            elif isinstance(v, dict):
                crate = str(v.get("package") or k)
                ver = str(v.get("version") or "")
                local = str((path.parent / v["path"]).resolve()) if isinstance(v.get("path"), str) else None
                deps.append((crate, ver, local))
    return pkg_name, deps


def _parse_go_mod(path: Path) -> tuple[str, list[tuple[str, str, str | None]]]:
    deps: list[tuple[str, str, str | None]] = []
    pkg_name = path.parent.name
    replaces: dict[str, str] = {}
    in_req = False
    in_rep = False
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.split("//", 1)[0].strip()
        if not s:
            continue
        if s.startswith("module "):
            pkg_name = s.split()[1].strip()
            continue
        if s.startswith("require ("):
            in_req = True
            continue
        if s.startswith("replace ("):
            in_rep = True
            continue
        if s == ")":
            in_req = False
            in_rep = False
            continue
        if in_rep or s.startswith("replace "):
            body = s[len("replace "):].strip() if s.startswith("replace ") else s
            if "=>" in body:
                lhs, rhs = [p.strip() for p in body.split("=>", 1)]
                lhs_mod = lhs.split()[0]
                rhs_tgt = rhs.split()[0]
                if rhs_tgt.startswith((".", "/")):
                    replaces[lhs_mod] = str((path.parent / rhs_tgt).resolve())
            continue
        if in_req or s.startswith("require "):
            body = s[len("require "):].strip() if s.startswith("require ") else s
            parts = body.split()
            if len(parts) >= 2:
                deps.append((parts[0], parts[1], None))
    return pkg_name, [(m, v, replaces.get(m)) for m, v, _ in deps]


def _iter_manifest_files(root: Path, max_files: int = 120) -> list[Path]:
    found: list[Path] = []
    stack = [root]
    manifest_names = {
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "cargo.toml",
        "go.mod",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    }
    while stack and len(found) < max_files:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name.lower() in _SKIP_DIRS:
                    continue
                if len(entry.relative_to(root).parts) <= 3:
                    stack.append(entry)
            elif entry.is_file() and entry.name.lower() in manifest_names:
                found.append(entry)
    return found


def _read_dir_declared_pkg_name(pkg_dir: Path, ecosystem: str) -> str | None:
    """Read the declared package/module name from a candidate checkout directory if present."""
    checks: list[tuple[str, str]] = []
    if ecosystem == "npm":
        checks = [("package.json", "npm")]
    elif ecosystem == "cargo":
        checks = [("Cargo.toml", "cargo")]
    elif ecosystem == "python":
        checks = [("pyproject.toml", "python")]
    elif ecosystem == "go":
        checks = [("go.mod", "go")]
    else:
        checks = [
            ("package.json", "npm"),
            ("Cargo.toml", "cargo"),
            ("pyproject.toml", "python"),
            ("go.mod", "go"),
        ]
    for fname, eco in checks:
        mf = pkg_dir / fname
        if not mf.is_file():
            continue
        try:
            if eco == "npm":
                data = json.loads(mf.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(data.get("name"), str) and data["name"].strip():
                    return data["name"].strip().lower()
            elif eco == "cargo":
                data = tomllib.loads(mf.read_text(encoding="utf-8", errors="ignore"))
                name = (data.get("package") or {}).get("name")
                if isinstance(name, str) and name.strip():
                    return name.strip().lower()
            elif eco == "python":
                data = tomllib.loads(mf.read_text(encoding="utf-8", errors="ignore"))
                name = (data.get("project") or {}).get("name") or ((data.get("tool") or {}).get("poetry") or {}).get("name")
                if isinstance(name, str) and name.strip():
                    return name.strip().lower()
            elif eco == "go":
                for ln in mf.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = ln.split("//", 1)[0].strip()
                    if s.startswith("module "):
                        return s.split()[1].strip().lower()
        except Exception:
            continue
    return None


def _dir_matches_package(pkg_dir: Path, canonical: str, raw_pkg: str, ecosystem: str) -> bool:
    """Prevent basename collisions (e.g. `@vendor/api` matching local `api/` declaring `@acme/api`)."""
    declared = _read_dir_declared_pkg_name(pkg_dir, ecosystem)
    if declared is None:
        # No manifest of this ecosystem in candidate dir: allow only for unscoped exact/role-hint matches
        return not raw_pkg.startswith("@")
    expected: set[str] = {
        canonical.lower(),
        canonical.lower().replace("_", "-"),
        raw_pkg.lower(),
        raw_pkg.lower().replace("_", "-"),
    }
    for spec in PACKAGE_ROLES:
        if spec.canonical == canonical:
            for al in spec.aliases:
                expected.add(al.lower())
                expected.add(al.lower().replace("_", "-"))
            for hint in spec.repo_hints:
                expected.add(hint.lower())
    dec_dash = declared.replace("_", "-")
    if declared in expected or dec_dash in expected:
        return True
    # Allow Go major-version suffixes like `github.com/gin-gonic/gin/v2`
    if ecosystem == "go" and any(declared.startswith(e + "/") or e.startswith(declared + "/") for e in expected if "/" in e):
        return True
    return False


def _resolve_local_checkout(
    canonical: str,
    raw_pkg: str,
    search_dirs: list[Path],
    ecosystem: str = "",
) -> Path | None:
    candidates: list[str] = []
    for spec in PACKAGE_ROLES:
        if spec.canonical == canonical:
            candidates.extend(spec.repo_hints)
            candidates.append(spec.canonical)
    is_scoped = raw_pkg.startswith("@")
    candidates.extend([canonical, canonical.lstrip("@").replace("/", "-"), raw_pkg.lstrip("@").replace("/", "-")])
    # Never fall back to bare unscoped basename (`sdk`, `api`, `core`) for `@scope/name` packages
    if not is_scoped:
        last_seg = raw_pkg.split("/")[-1].lstrip("@")
        candidates.extend([last_seg, last_seg.replace("_", "-")])
    seen: set[str] = set()
    ordered = [c for c in candidates if c and "/" not in c and not (c in seen or seen.add(c))]
    for sdir in search_dirs:
        if not sdir.exists():
            continue
        for cand in ordered:
            p = sdir / cand
            if p.is_dir() and _dir_matches_package(p, canonical, raw_pkg, ecosystem):
                return p.resolve()
    return None


def _find_cartographer_bin(repo_root: Path) -> Path:
    from catdog.binaries import find_cartographer_bin

    return find_cartographer_bin(repo_root)


def _scan_repo_with_z3(
    bin_path: Path,
    repo_dir: Path,
    out_json: Path,
    min_severity: str = "low",
) -> tuple[dict[str, Any], int]:
    out_json.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(bin_path), "scan", str(repo_dir), "--min-severity", min_severity, "--out", str(out_json)],
        capture_output=True,
        text=True,
        check=True,
    )
    raw = json.loads(out_json.read_text(encoding="utf-8"))
    report = enrich_seam_report(SeamReport.from_dict(raw), prune_unsat=True)
    pruned = int(getattr(report, "z3_pruned_count", 0))
    enriched = report.to_dict()
    out_json.write_text(json.dumps(enriched, indent=2) + "\n", encoding="utf-8")
    return enriched, pruned


def _shortest_path(adj: dict[str, set[str]], start: str, goal: str, max_hops: int = 3) -> list[str] | None:
    if start == goal:
        return None
    q: deque[list[str]] = deque([[start]])
    visited = {start}
    while q:
        path = q.popleft()
        if len(path) - 1 >= max_hops:
            continue
        for nxt in sorted(adj.get(path[-1], ())):
            if nxt == goal:
                return path + [nxt]
            if nxt not in visited:
                visited.add(nxt)
                q.append(path + [nxt])
    return None


def analyze_manifest_stack(
    target_path: Path | None = None,
    *,
    explicit_repos: list[Path] | None = None,
    search_dirs: list[Path] | None = None,
    scan_sources: bool = True,
    min_severity: str = "low",
    out_dir: Path | None = None,
    sarif_out: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Build cross-repo dependency graph, scan resolved checkouts, and correlate connected boundaries."""
    t0 = time.monotonic()
    cd_root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    sdirs = [p.resolve() for p in (search_dirs or [])]
    if target_path is not None:
        # Confine workspace auto-resolution strictly inside `target_path` (never climb to `target_path.parent`,
        # which could leak unrelated sibling repos; external checkouts must be passed via `--search-dir`).
        sdirs.append(target_path.resolve())

    nodes: dict[str, ManifestNode] = {}
    edges: list[ManifestEdge] = []
    manifests_parsed: list[str] = []

    def _upsert_node(
        raw_pkg: str,
        ecosystem: str,
        version_spec: str = "",
        manifest_file: str = "",
        local_path: Path | None = None,
    ) -> ManifestNode:
        canon, eco, role = _lookup_role(raw_pkg, ecosystem)
        existing = nodes.get(canon)
        resolved_lp = local_path or _resolve_local_checkout(canon, raw_pkg, sdirs, ecosystem=eco)
        if existing is None:
            node = ManifestNode(
                package=raw_pkg,
                canonical=canon,
                ecosystem=eco,
                role=role,
                version_spec=version_spec,
                manifest_file=manifest_file,
                local_path=str(resolved_lp) if resolved_lp else None,
            )
            nodes[canon] = node
            return node
        if resolved_lp and not existing.local_path:
            existing.local_path = str(resolved_lp)
        if version_spec and not existing.version_spec:
            existing.version_spec = version_spec
        return existing

    # 1. Explicit `--repos` chain mode
    if explicit_repos:
        prev_canon: str | None = None
        for rpath in explicit_repos:
            rp = rpath.resolve()
            if not rp.exists():
                raise FileNotFoundError(f"Explicit repo path does not exist: {rp}")
            inferred_name = rp.name
            eco = "unknown"
            if (rp / "pyproject.toml").exists():
                inferred_name, _ = _parse_pyproject(rp / "pyproject.toml")
                eco = "python"
            elif (rp / "package.json").exists():
                inferred_name, _ = _parse_package_json(rp / "package.json")
                eco = "npm"
            elif (rp / "Cargo.toml").exists():
                inferred_name, _ = _parse_cargo_toml(rp / "Cargo.toml")
                eco = "cargo"
            elif (rp / "go.mod").exists():
                inferred_name, _ = _parse_go_mod(rp / "go.mod")
                eco = "go"
            node = _upsert_node(inferred_name, eco, manifest_file="--repos", local_path=rp)
            if prev_canon and prev_canon != node.canonical:
                edges.append(ManifestEdge(prev_canon, node.canonical, "stack_chain", "--repos"))
            prev_canon = node.canonical

    # 2. Manifest discovery mode
    if target_path is not None:
        root = target_path.resolve()
        for mf in _iter_manifest_files(root):
            rel = mf.relative_to(root).as_posix()
            name_l = mf.name.lower()
            manifests_parsed.append(rel)
            if name_l == "pyproject.toml":
                src_name, deps = _parse_pyproject(mf)
                src_node = _upsert_node(src_name, "python", manifest_file=rel, local_path=mf.parent)
                for d_pkg, d_ver in deps:
                    tgt = _upsert_node(d_pkg, "python", d_ver, rel)
                    edges.append(ManifestEdge(src_node.canonical, tgt.canonical, "depends_on", rel))
            elif name_l == "requirements.txt":
                req_hub = mf.parent.name if mf.parent != root else root.name
                if req_hub.lower() in nodes and nodes[req_hub.lower()].ecosystem != "python":
                    req_hub = f"{req_hub}:python"
                src_node = _upsert_node(req_hub, "python", manifest_file=rel, local_path=mf.parent)
                for d_pkg, d_ver in _parse_requirements(mf):
                    tgt = _upsert_node(d_pkg, "python", d_ver, rel)
                    edges.append(ManifestEdge(src_node.canonical, tgt.canonical, "depends_on", rel))
            elif name_l == "package.json":
                src_name, deps = _parse_package_json(mf)
                src_node = _upsert_node(src_name, "npm", manifest_file=rel, local_path=mf.parent)
                for d_pkg, d_ver in deps:
                    tgt = _upsert_node(d_pkg, "npm", d_ver, rel)
                    edges.append(ManifestEdge(src_node.canonical, tgt.canonical, "depends_on", rel))
            elif name_l == "cargo.toml":
                src_name, deps = _parse_cargo_toml(mf)
                src_node = _upsert_node(src_name, "cargo", manifest_file=rel, local_path=mf.parent)
                for d_pkg, d_ver, d_local in deps:
                    lp = Path(d_local) if d_local else None
                    tgt = _upsert_node(d_pkg, "cargo", d_ver, rel, local_path=lp)
                    edges.append(ManifestEdge(src_node.canonical, tgt.canonical, "depends_on", rel))
            elif name_l == "go.mod":
                src_name, deps = _parse_go_mod(mf)
                src_node = _upsert_node(src_name, "go", manifest_file=rel, local_path=mf.parent)
                for d_pkg, d_ver, d_local in deps:
                    lp = Path(d_local) if d_local else None
                    tgt = _upsert_node(d_pkg, "go", d_ver, rel, local_path=lp)
                    edges.append(ManifestEdge(src_node.canonical, tgt.canonical, "depends_on", rel))
            elif name_l in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                try:
                    doc = yaml.safe_load(mf.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    doc = None
                if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
                    svc_to_canon: dict[str, str] = {}
                    for svc, cfg in doc["services"].items():
                        if not isinstance(cfg, dict):
                            continue
                        raw_img = str(cfg.get("image") or svc)
                        if "${" in raw_img:
                            img = str(svc)
                        else:
                            img = raw_img.split(":", 1)[0].split("/")[-1]
                        local_ctx = None
                        bld = cfg.get("build")
                        if isinstance(bld, str):
                            cand = (mf.parent / bld).resolve()
                            if cand.is_dir():
                                local_ctx = cand
                        elif isinstance(bld, dict) and isinstance(bld.get("context"), str):
                            cand = (mf.parent / bld["context"]).resolve()
                            if cand.is_dir():
                                local_ctx = cand
                        n = _upsert_node(img, "container", manifest_file=rel, local_path=local_ctx)
                        svc_to_canon[str(svc)] = n.canonical
                    for svc, cfg in doc["services"].items():
                        if not isinstance(cfg, dict):
                            continue
                        deps_on = cfg.get("depends_on")
                        dep_names = (
                            list(deps_on)
                            if isinstance(deps_on, list)
                            else list(deps_on.keys())
                            if isinstance(deps_on, dict)
                            else []
                        )
                        for dep in dep_names:
                            if str(svc) in svc_to_canon and str(dep) in svc_to_canon:
                                edges.append(
                                    ManifestEdge(
                                        svc_to_canon[str(svc)],
                                        svc_to_canon[str(dep)],
                                        "compose_depends_on",
                                        rel,
                                    )
                                )

    # 3. Parallel Rust Cartographer + Z3 UNSAT pruning scans for resolved checkouts
    scans_by_canon: dict[str, dict[str, Any]] = {}
    if scan_sources:
        resolved_nodes = [n for n in nodes.values() if n.local_path]
        if resolved_nodes:
            bin_path = _find_cartographer_bin(cd_root)
            scan_dir = (out_dir / "repo_scans") if out_dir else (cd_root / "runs" / ".tmp_manifest_scans")
            scan_dir.mkdir(parents=True, exist_ok=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(resolved_nodes))) as ex:
                futs = {
                    ex.submit(
                        _scan_repo_with_z3,
                        bin_path,
                        Path(n.local_path),  # type: ignore[arg-type]
                        scan_dir / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', n.canonical)}.json",
                        min_severity,
                    ): n
                    for n in resolved_nodes
                }
                for fut, node in futs.items():
                    data, pruned = fut.result()
                    scans_by_canon[node.canonical] = data
                    node.scan_candidates = len(data.get("candidates", []))
                    node.z3_pruned = pruned
                    node.scan_ms = int(data.get("elapsed_ms", 0))

    # 4. Build graph adjacency from ACTUAL manifest/compose/chain edges
    # An application manifest declaring both dep A and dep B connects them via the app hub (2 hops);
    # compose `depends_on` and `--repos` chains connect them directly (1..2 hops).
    adj: dict[str, set[str]] = {}
    for e in edges:
        adj.setdefault(e.source, set()).add(e.target)
        adj.setdefault(e.target, set()).add(e.source)

    node_list = sorted(nodes.values(), key=lambda n: n.canonical)
    findings: list[CrossRepoSeamFinding] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for rule in BOUNDARY_RULES:
        for left in node_list:
            if left.role not in rule.left_roles:
                continue
            for right in node_list:
                if left.canonical == right.canonical or right.role not in rule.right_roles:
                    continue
                pair_sig = (rule.rule_id, min(left.canonical, right.canonical), max(left.canonical, right.canonical))
                if pair_sig in seen_pairs:
                    continue

                gpath = _shortest_path(adj, left.canonical, right.canonical, max_hops=3)
                if gpath is None:
                    continue  # Disconnected in manifest graph: do NOT correlate!

                gen_set = {g.lower() for g in rule.relevant_generators}
                corr_hits: list[dict[str, Any]] = []
                sides_with_hits: set[str] = set()
                for side_label, n in (("left", left), ("right", right)):
                    sdata = scans_by_canon.get(n.canonical) or {}
                    for cand in sdata.get("candidates", []):
                        if not gen_set or str(cand.get("generator") or "").lower() in gen_set:
                            sides_with_hits.add(side_label)
                            corr_hits.append(
                                {
                                    "side": side_label,
                                    "package": n.canonical,
                                    "repo_path": n.local_path,
                                    "generator": cand.get("generator"),
                                    "severity": cand.get("severity"),
                                    "file": cand.get("file"),
                                    "line": cand.get("line"),
                                    "title": cand.get("title") or cand.get("summary") or "",
                                }
                            )

                if len(sides_with_hits) == 2:
                    corr_status = "BOTH_SIDES_SIGNAL"
                elif len(sides_with_hits) == 1:
                    corr_status = "SINGLE_SIDE_SIGNAL"
                else:
                    corr_status = "MANIFEST_EDGE_ADVISORY"

                eff_sev = rule.severity
                for h in corr_hits:
                    hs = str(h.get("severity") or "").lower()
                    if _SEV_RANK.get(hs, 9) < _SEV_RANK.get(eff_sev, 9):
                        eff_sev = hs

                findings.append(
                    CrossRepoSeamFinding(
                        seam_id=f"XSEAM-{len(findings) + 1:02d}",
                        rule_id=rule.rule_id,
                        severity=eff_sev,
                        title=rule.title,
                        boundary_class=rule.boundary_class,
                        left_package=left.canonical,
                        right_package=right.canonical,
                        graph_path=gpath,
                        rationale=rule.rationale,
                        correlation_status=corr_status,
                        correlated_hits=corr_hits,
                    )
                )
                seen_pairs.add(pair_sig)

    status_rank = {"BOTH_SIDES_SIGNAL": 0, "SINGLE_SIDE_SIGNAL": 1, "MANIFEST_EDGE_ADVISORY": 2}
    findings.sort(key=lambda f: (status_rank.get(f.correlation_status, 9), _SEV_RANK.get(f.severity, 9), f.seam_id))
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    result: dict[str, Any] = {
        "schema_version": "4.0",
        "target_path": str(target_path.resolve()) if target_path else None,
        "explicit_repos": [str(p.resolve()) for p in (explicit_repos or [])],
        "manifests_parsed": manifests_parsed,
        "node_count": len(node_list),
        "resolved_checkout_count": sum(1 for n in node_list if n.local_path),
        "edge_count": len(edges),
        "cross_repo_seam_count": len(findings),
        "both_sides_signal_count": sum(1 for f in findings if f.correlation_status == "BOTH_SIDES_SIGNAL"),
        "single_side_signal_count": sum(1 for f in findings if f.correlation_status == "SINGLE_SIDE_SIGNAL"),
        "manifest_advisory_count": sum(1 for f in findings if f.correlation_status == "MANIFEST_EDGE_ADVISORY"),
        "total_correlated_hits": sum(len(f.correlated_hits) for f in findings),
        "elapsed_ms": elapsed_ms,
        "nodes": [asdict(n) for n in node_list],
        "edges": [asdict(e) for e in edges],
        "cross_repo_seams": [asdict(f) for f in findings],
    }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / "manifest_stack.json"
        md_path = out_dir / "MANIFEST_STACK_REPORT.md"
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(render_manifest_stack_markdown(result), encoding="utf-8")
        result["artifacts"] = {
            "manifest_stack_json": str(json_path),
            "manifest_stack_md": str(md_path),
        }

    if sarif_out is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(render_manifest_stack_sarif(result), indent=2) + "\n", encoding="utf-8")
        result.setdefault("artifacts", {})["sarif"] = str(sarif_out)

    return result


def render_manifest_stack_markdown(report: dict[str, Any]) -> str:
    """Render an anti-slop-clean MANIFEST_STACK_REPORT.md summary."""
    lines = [
        "# CatDog Cross-Repo Manifest Stack Report",
        "",
        f"- Manifests parsed: `{len(report['manifests_parsed'])}`",
        f"- Packages / nodes in graph: **{report['node_count']}** (`{report['resolved_checkout_count']}` local checkouts scanned; `{report['edge_count']}` graph edges)",
        f"- Connected boundary edges flagged: **{report['cross_repo_seam_count']}** (`{report['both_sides_signal_count']}` both-sides signal, `{report['single_side_signal_count']}` single-side signal, `{report['manifest_advisory_count']}` manifest-only advisory)",
        f"- Elapsed: `{report['elapsed_ms']} ms`",
        "",
        "## 1. Stack Component Graph",
        "",
        "| Package | Ecosystem | Role | Version | Local Scan Hits | Z3 Pruned |",
        "|---|---|---|---|---:|---:|",
    ]
    for n in report["nodes"]:
        hits = str(n["scan_candidates"]) if n["local_path"] else "manifest-only"
        pruned = str(n["z3_pruned"]) if n["local_path"] else "—"
        lines.append(
            f"| `{n['canonical']}` | `{n['ecosystem']}` | `{n['role']}` | `{n['version_spec'] or '—'}` | {hits} | {pruned} |"
        )

    lines.extend(["", "## 2. Connected Trust-Boundary Seams (Advisory Until Dynamically Proven)", ""])
    if not report["cross_repo_seams"]:
        lines.append("No connected cross-role boundaries detected in this manifest graph.")
    else:
        lines.extend([
            "| ID | Rule | Sev | Graph Path | Status | Title |",
            "|---|---|---|---|---|---|",
        ])
        for f in report["cross_repo_seams"]:
            gpath = " -> ".join(f["graph_path"])
            lines.append(
                f"| `{f['seam_id']}` | `{f['rule_id']}` | **{f['severity'].upper()}** | `{gpath}` | `{f['correlation_status']}` ({len(f['correlated_hits'])}) | {f['title']} |"
            )

        for f in report["cross_repo_seams"]:
            if not f["correlated_hits"]:
                continue
            lines.extend([
                "",
                f"### {f['seam_id']} (`{' -> '.join(f['graph_path'])}`): {f['title']}",
                "",
                f"- **Rationale:** {f['rationale']}",
            ])
            for h in f["correlated_hits"]:
                lines.append(
                    f"- `[{h['package']}]` `[{h['severity']}]` `{h['generator']}` — `{h['file']}:{h['line']}`: {h['title']}"
                )

    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated MANIFEST_STACK_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def render_manifest_stack_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Render SARIF 2.1.0 for connected cross-repo trust boundaries."""
    sev_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report["cross_repo_seams"]:
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f["boundary_class"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["rationale"]},
            }
        if f["correlated_hits"]:
            for h in f["correlated_hits"]:
                results.append(
                    {
                        "ruleId": rid,
                        "level": sev_map.get(str(h.get("severity", "medium")).lower(), "warning"),
                        "message": {
                            "text": f"[{' -> '.join(f['graph_path'])}] {h['generator']}: {h['title']}"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"{h['package']}/{h['file']}"},
                                    "region": {"startLine": max(1, int(h.get("line") or 1))},
                                }
                            }
                        ],
                    }
                )
        else:
            results.append(
                {
                    "ruleId": rid,
                    "level": sev_map.get(str(f["severity"]).lower(), "warning"),
                    "message": {
                        "text": f"[Manifest Edge Advisory: {' -> '.join(f['graph_path'])}] {f['title']} — {f['rationale']}"
                    },
                }
            )

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CatDog Cross-Repo Manifest Stack",
                        "informationUri": "https://github.com/steph4n-gh/catdog",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
