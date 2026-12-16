"""Production Stack Auto-Discovery (`catdog init`).

Scans `docker-compose.yml`/`compose.yaml`, Kubernetes & Helm manifests (`Ingress`, `HTTPRoute`,
`Gateway`, `Deployment`, `ValidatingWebhookConfiguration`, `AuthorizationPolicy`, `Chart.yaml`,
`values.yaml`), and dependency manifests (`go.mod`, `Cargo.toml`, `package.json`, `pyproject.toml`,
`requirements.txt`, `pom.xml`, `Dockerfile`) to discover L1-L6 security-spine components, infer
Decider-vs-Executor seam risk edges, and emit `catdog-stack.yaml`, `STACK_DISCOVERY.md`, and an
optional `.github/workflows/catdog-ci.yml`.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from catdog.packet import lint_anti_slop

_SKIP_DIRS = {
    ".git",
    ".repos",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "dist",
    "build",
    ".lake",
    "testdata",
    "fixtures",
    "runs",
    "exports",
}


@dataclass(frozen=True)
class ComponentSignature:
    component_id: str
    layer: str  # L1_EDGE | L2_AUTHN | L3_POLICY | L4_SUPPLY_CHAIN | L5_SANDBOX_AI | L6_DATA_APP
    role: str  # decider | executor | both
    suite: str
    patterns: tuple[str, ...]
    description: str


# 48 curated internet-spine component signatures across L1-L6
SPINE_CATALOG: tuple[ComponentSignature, ...] = (
    # L1 Edge & Reverse Proxies
    ComponentSignature("envoy", "L1_EDGE", "decider", "http-proxy-smuggling", ("envoyproxy/envoy", "envoy", "go-control-plane"), "Envoy proxy / gateway"),
    ComponentSignature("nginx", "L1_EDGE", "decider", "http-proxy-smuggling", ("nginx", "openresty", "ingress-nginx", "ngx_http", "ngx_core", "nginx_version"), "NGINX / Ingress-NGINX reverse proxy"),
    ComponentSignature("traefik", "L1_EDGE", "decider", "http-proxy-smuggling", ("traefik",), "Traefik edge router"),
    ComponentSignature("haproxy", "L1_EDGE", "decider", "http-proxy-smuggling", ("haproxy", "hap_version", "spoe"), "HAProxy load balancer"),
    ComponentSignature("caddy", "L1_EDGE", "decider", "http-proxy-smuggling", ("caddyserver", "caddy"), "Caddy HTTP edge proxy"),
    ComponentSignature("kong", "L1_EDGE", "decider", "http-proxy-smuggling", ("kong",), "Kong API gateway"),
    ComponentSignature("apisix", "L1_EDGE", "decider", "http-proxy-smuggling", ("apisix",), "Apache APISIX gateway"),
    ComponentSignature("pingora", "L1_EDGE", "decider", "http-proxy-smuggling", ("pingora",), "Cloudflare Pingora Rust proxy"),
    ComponentSignature("ztunnel", "L1_EDGE", "decider", "http-proxy-smuggling", ("ztunnel", "istio/ztunnel"), "Istio Ambient ztunnel L4/HBONE proxy"),
    ComponentSignature("istio-gateway", "L1_EDGE", "decider", "http-proxy-smuggling", ("istio/proxyv2", "istio.io", "authorizationpolicy"), "Istio service mesh gateway/policy"),
    # L2 AuthN / Identity / PKI
    ComponentSignature("keycloak", "L2_AUTHN", "decider", "oidc-saml-authn", ("keycloak",), "Keycloak OIDC/SAML IdP"),
    ComponentSignature("dex", "L2_AUTHN", "decider", "oidc-saml-authn", ("dexidp/dex", "coreos/go-oidc"), "Dex OIDC identity broker"),
    ComponentSignature("ory-hydra", "L2_AUTHN", "decider", "oidc-saml-authn", ("oryd/hydra", "ory/hydra"), "Ory Hydra OAuth2/OIDC server"),
    ComponentSignature("ory-kratos", "L2_AUTHN", "decider", "oidc-saml-authn", ("oryd/kratos", "ory/kratos"), "Ory Kratos identity server"),
    ComponentSignature("authelia", "L2_AUTHN", "decider", "oidc-saml-authn", ("authelia",), "Authelia auth portal"),
    ComponentSignature("authentik", "L2_AUTHN", "decider", "oidc-saml-authn", ("authentik",), "Authentik IdP"),
    ComponentSignature("spring-security", "L2_AUTHN", "decider", "oidc-saml-authn", ("spring-security", "org.springframework.security"), "Spring Security authn/authz framework"),
    ComponentSignature("shiro", "L2_AUTHN", "decider", "oidc-saml-authn", ("apache/shiro", "org.apache.shiro", "shiro-core"), "Apache Shiro Java security framework"),
    ComponentSignature("pac4j", "L2_AUTHN", "decider", "oidc-saml-authn", ("pac4j", "org.pac4j"), "pac4j Java SAML/OIDC/JWT security engine"),
    ComponentSignature("oauth2-proxy", "L2_AUTHN", "decider", "oidc-saml-authn", ("oauth2-proxy",), "OAuth2 reverse proxy"),
    ComponentSignature("step-ca", "L2_AUTHN", "decider", "oidc-saml-authn", ("smallstep/step-ca", "smallstep/certificates"), "Smallstep step-ca PKI/ACME"),
    ComponentSignature("cert-manager", "L2_AUTHN", "decider", "oidc-saml-authn", ("cert-manager",), "Kubernetes cert-manager ACME/PKI"),
    ComponentSignature("spire", "L2_AUTHN", "decider", "oidc-saml-authn", ("spiffe/spire", "go-spiffe"), "SPIFFE/SPIRE workload identity"),
    ComponentSignature("webauthn", "L2_AUTHN", "decider", "oidc-saml-authn", ("go-webauthn", "simplewebauthn", "webauthn-rs", "py_webauthn"), "WebAuthn / FIDO2 relying party"),
    ComponentSignature("saml", "L2_AUTHN", "decider", "oidc-saml-authn", ("crewjam/saml", "gosaml2", "node-saml", "python3-saml", "xml-crypto", "signxml", "pac4j-saml", "opensaml"), "SAML 2.0 / XMLDSig verifier"),
    ComponentSignature("jwt", "L2_AUTHN", "decider", "oidc-saml-authn", ("golang-jwt", "lestrrat-go/jwx", "jsonwebtoken", "jose", "pyjwt", "authlib"), "JWT / JWS / JWK verifier"),
    ComponentSignature("clerk", "L2_AUTHN", "decider", "oidc-saml-authn", ("@clerk/backend", "@clerk/nextjs", "@clerk/clerk-react", "clerk_secret_key"), "Clerk AuthN / OAuth2 IdP"),
    # L3 Policy / AuthZ / Secrets
    ComponentSignature("opa", "L3_POLICY", "decider", "rls-authz-metamorphic", ("openpolicyagent/opa", "open-policy-agent/opa", "gatekeeper"), "Open Policy Agent / Gatekeeper"),
    ComponentSignature("kyverno", "L3_POLICY", "decider", "rls-authz-metamorphic", ("kyverno",), "Kyverno K8s admission controller"),
    ComponentSignature("cedar", "L3_POLICY", "decider", "rls-authz-metamorphic", ("cedar-policy", "cedar-go"), "AWS Cedar policy engine"),
    ComponentSignature("cel", "L3_POLICY", "decider", "rls-authz-metamorphic", ("cel-cpp", "cel-go", "google/cel", "cel_expr", "cel::", "cel_cpp"), "Common Expression Language policy evaluator"),
    ComponentSignature("spicedb", "L3_POLICY", "decider", "rls-authz-metamorphic", ("spicedb", "authzed"), "SpiceDB Zanzibar ReBAC"),
    ComponentSignature("openfga", "L3_POLICY", "decider", "rls-authz-metamorphic", ("openfga",), "OpenFGA Zanzibar ReBAC"),
    ComponentSignature("casbin", "L3_POLICY", "decider", "rls-authz-metamorphic", ("casbin",), "Casbin RBAC/ABAC enforcer"),
    ComponentSignature("openbao", "L3_POLICY", "both", "rls-authz-metamorphic", ("openbao",), "OpenBao secrets & PKI engine"),
    ComponentSignature("vault", "L3_POLICY", "both", "rls-authz-metamorphic", ("hashicorp/vault", "vaultproject"), "HashiCorp Vault secrets engine"),
    ComponentSignature("external-secrets", "L3_POLICY", "executor", "rls-authz-metamorphic", ("external-secrets",), "External Secrets Operator"),
    # L4 Supply Chain / OCI / GitOps
    ComponentSignature("cosign", "L4_SUPPLY_CHAIN", "decider", "oci-supply-chain", ("sigstore/cosign", "sigstore-go", "sigstore"), "Sigstore / Cosign artifact verification"),
    ComponentSignature("notation", "L4_SUPPLY_CHAIN", "decider", "oci-supply-chain", ("notaryproject/notation", "notation-go"), "Notary Notation artifact verifier"),
    ComponentSignature("trivy", "L4_SUPPLY_CHAIN", "decider", "oci-supply-chain", ("aquasecurity/trivy", "trivy"), "Trivy container/OCI scanner"),
    ComponentSignature("syft-grype", "L4_SUPPLY_CHAIN", "decider", "oci-supply-chain", ("anchore/syft", "anchore/grype"), "Anchore Syft/Grype SBOM & scanner"),
    ComponentSignature("containerd", "L4_SUPPLY_CHAIN", "executor", "oci-supply-chain", ("containerd", "runc", "crun", "libcrun", "libcontainer", "opencontainers"), "OCI container runtime / unpacker"),
    ComponentSignature("argo-cd", "L4_SUPPLY_CHAIN", "both", "oci-supply-chain", ("argoproj/argo-cd", "argocd"), "Argo CD GitOps controller"),
    ComponentSignature("flux", "L4_SUPPLY_CHAIN", "both", "oci-supply-chain", ("fluxcd",), "Flux GitOps controller"),
    ComponentSignature("helm", "L4_SUPPLY_CHAIN", "executor", "oci-supply-chain", ("helm.sh/helm", "chart.yaml"), "Helm chart renderer / installer"),
    ComponentSignature("oras", "L4_SUPPLY_CHAIN", "executor", "oci-supply-chain", ("oras-go", "oras.land", "go-containerregistry"), "OCI artifact distribution client"),
    # L5 Sandboxes / WASI / AI MCP Agents
    ComponentSignature("wazero", "L5_SANDBOX_AI", "executor", "wasi-sandbox", ("tetratelabs/wazero", "wazero"), "Wazero WASI sandbox runtime"),
    ComponentSignature("wasmtime", "L5_SANDBOX_AI", "executor", "wasi-sandbox", ("wasmtime", "cap-std"), "Wasmtime WASI sandbox runtime"),
    ComponentSignature("mcp-sdk", "L5_SANDBOX_AI", "both", "mcp-server", ("modelcontextprotocol", "@modelcontextprotocol/sdk", "mcp-go", "fastmcp"), "Model Context Protocol server/SDK"),
    ComponentSignature("gvisor-kata", "L5_SANDBOX_AI", "executor", "wasi-sandbox", ("gvisor", "kata-containers", "firecracker"), "MicroVM / kernel sandbox runtime"),
    # L6 Data & App Frameworks
    ComponentSignature("postgres", "L6_DATA_APP", "executor", "rls-authz-metamorphic", ("postgres", "pgx", "psycopg", "sqlalchemy"), "PostgreSQL relational store / RLS"),
    ComponentSignature("redis", "L6_DATA_APP", "executor", "rls-authz-metamorphic", ("redis", "valkey"), "Redis / Valkey shared cache/session store"),
    ComponentSignature("web-python", "L6_DATA_APP", "executor", "http-proxy-smuggling", ("fastapi", "starlette", "django", "flask", "uvicorn", "gunicorn"), "Python HTTP application server"),
    ComponentSignature("web-node", "L6_DATA_APP", "executor", "http-proxy-smuggling", ("express", "fastify", "next", "hono", "koa", "@effect/platform-node"), "Node/TypeScript HTTP application server"),
    ComponentSignature("electron", "L5_SANDBOX_AI", "both", "mcp-server", ("electron-builder", "electron-vite", "\"electron\""), "Electron desktop runtime / IPC host"),
    ComponentSignature("web-go", "L6_DATA_APP", "executor", "http-proxy-smuggling", ("gin-gonic", "labstack/echo", "gofiber", "go-chi/chi", "gorilla/mux"), "Go HTTP application router"),
    ComponentSignature("web-java", "L6_DATA_APP", "executor", "http-proxy-smuggling", ("spring-boot", "spring-security", "quarkus", "micronaut"), "Java HTTP application server"),
)


@dataclass
class DiscoveredComponent:
    component_id: str
    layer: str
    role: str
    suite: str
    description: str
    evidence_files: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)


@dataclass
class RiskEdge:
    edge_id: str
    decider: str
    executor: str
    seam_class: str
    recommended_suite: str
    severity: str
    rationale: str


def _match_text_to_components(text_l: str, rel_file: str, found: dict[str, DiscoveredComponent], service_name: str = "") -> None:
    for sig in SPINE_CATALOG:
        matched = False
        for pat in sig.patterns:
            # Word-ish boundary match so short tokens like `kong` or `opa` don't match unrelated substrings
            if len(pat) <= 5 and "/" not in pat and "-" not in pat:
                if re.search(rf"(?<![a-z0-9]){re.escape(pat)}(?![a-z0-9])", text_l):
                    matched = True
                    break
            elif pat in text_l:
                matched = True
                break
        if matched:
            comp = found.get(sig.component_id)
            if comp is None:
                comp = DiscoveredComponent(
                    component_id=sig.component_id,
                    layer=sig.layer,
                    role=sig.role,
                    suite=sig.suite,
                    description=sig.description,
                )
                found[sig.component_id] = comp
            if rel_file not in comp.evidence_files and len(comp.evidence_files) < 8:
                comp.evidence_files.append(rel_file)
            if service_name and service_name not in comp.services:
                comp.services.append(service_name)


def _iter_project_files(root: Path, max_files: int = 800) -> list[Path]:
    out: list[Path] = []
    stack = [root]
    while stack and len(out) < max_files:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name in _SKIP_DIRS:
                    continue
                # Bound recursion depth for massive monorepos
                if len(entry.relative_to(root).parts) <= 5:
                    stack.append(entry)
            elif entry.is_file():
                name_l = entry.name.lower()
                rel_depth = len(entry.relative_to(root).parts)
                if (
                    name_l in (
                        "docker-compose.yml",
                        "docker-compose.yaml",
                        "compose.yml",
                        "compose.yaml",
                        "go.mod",
                        "cargo.toml",
                        "package.json",
                        "pyproject.toml",
                        "requirements.txt",
                        "pom.xml",
                        "build.gradle",
                        "build.gradle.kts",
                        "settings.gradle",
                        "settings.gradle.kts",
                        "cmakelists.txt",
                        "module.bazel",
                        "workspace",
                        "workspace.bazel",
                        "configure.ac",
                        "meson.build",
                        "chart.yaml",
                        "values.yaml",
                        "dockerfile",
                        "nginx.h",
                        "version.h",
                    )
                    or (rel_depth <= 2 and name_l in ("makefile", "gnumakefile", "configure", "build", "build.bazel"))
                    or name_l.startswith("dockerfile.")
                    or entry.suffix.lower() in (".yml", ".yaml")
                ):
                    out.append(entry)
    return out


def discover_stack(project_dir: Path) -> dict[str, Any]:
    """Discover L1-L6 stack components, K8s/Compose resources, and Decider-vs-Executor seam edges."""
    root = project_dir.resolve()
    found: dict[str, DiscoveredComponent] = {}
    k8s_kinds: set[str] = set()
    compose_services: list[dict[str, Any]] = []
    manifests_scanned = 0

    for fpath in _iter_project_files(root):
        rel = fpath.relative_to(root).as_posix()
        name_l = fpath.name.lower()
        try:
            raw = fpath.read_text(errors="ignore")
        except OSError:
            continue
        if len(raw) > 512_000:
            raw = raw[:512_000]
        manifests_scanned += 1
        text_l = raw.lower()

        if name_l in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            try:
                doc = yaml.safe_load(raw)
            except Exception:
                doc = None
            if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
                for svc_name, svc_cfg in doc["services"].items():
                    if not isinstance(svc_cfg, dict):
                        continue
                    img = str(svc_cfg.get("image", ""))
                    compose_services.append({
                        "service": str(svc_name),
                        "image": img,
                        "file": rel,
                        "depends_on": list(svc_cfg.get("depends_on", [])) if isinstance(svc_cfg.get("depends_on"), list) else list((svc_cfg.get("depends_on") or {}).keys()) if isinstance(svc_cfg.get("depends_on"), dict) else [],
                    })
                    blob = f"{svc_name} {img} {json.dumps(svc_cfg, default=str)}".lower()
                    _match_text_to_components(blob, rel, found, service_name=str(svc_name))
            continue

        if fpath.suffix.lower() in (".yml", ".yaml"):
            if name_l == "chart.yaml":
                _match_text_to_components("chart.yaml " + text_l, rel, found)
            try:
                docs = list(yaml.safe_load_all(raw))
            except Exception:
                docs = []
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                kind = str(doc.get("kind", ""))
                if kind in (
                    "Ingress",
                    "HTTPRoute",
                    "Gateway",
                    "Deployment",
                    "StatefulSet",
                    "DaemonSet",
                    "ValidatingWebhookConfiguration",
                    "MutatingWebhookConfiguration",
                    "AuthorizationPolicy",
                    "ClusterPolicy",
                    "ConstraintTemplate",
                ):
                    k8s_kinds.add(kind)
                    doc_blob = json.dumps(doc, default=str).lower()
                    _match_text_to_components(doc_blob, rel, found, service_name=str((doc.get("metadata") or {}).get("name", kind)))
            continue

        # Dependency manifests & Dockerfiles
        _match_text_to_components(text_l, rel, found)

    components = sorted(found.values(), key=lambda c: (c.layer, c.component_id))

    # Infer Decider-vs-Executor seam risk edges
    edges: list[RiskEdge] = []
    by_layer: dict[str, list[DiscoveredComponent]] = {}
    for c in components:
        by_layer.setdefault(c.layer, []).append(c)

    def _add_edge(dec: str, exe: str, seam_cls: str, suite: str, sev: str, rationale: str) -> None:
        key = (dec, exe, suite)
        if any((e.decider, e.executor, e.recommended_suite) == key for e in edges):
            return
        edges.append(
            RiskEdge(
                edge_id=f"EDGE-{len(edges) + 1:02d}",
                decider=dec,
                executor=exe,
                seam_class=seam_cls,
                recommended_suite=suite,
                severity=sev,
                rationale=rationale,
            )
        )

    # L1 Edge -> L6 App / L2 AuthN
    for edge_comp in by_layer.get("L1_EDGE", []):
        targets = by_layer.get("L6_DATA_APP", []) + by_layer.get("L2_AUTHN", [])
        if targets:
            for tgt in targets[:4]:
                _add_edge(
                    edge_comp.component_id,
                    tgt.component_id,
                    "http_path_host_framing_split",
                    "http-proxy-smuggling",
                    "critical",
                    f"Edge proxy `{edge_comp.component_id}` routes and normalizes HTTP/URL boundaries before `{tgt.component_id}` executes requests.",
                )
        else:
            _add_edge(
                edge_comp.component_id,
                "upstream-backend",
                "http_path_host_framing_split",
                "http-proxy-smuggling",
                "high",
                f"Edge proxy `{edge_comp.component_id}` mediates HTTP/1.1 framing, Host, and path canonicalization.",
            )

    # L2 AuthN -> L3 Policy / L6 App
    for auth_comp in by_layer.get("L2_AUTHN", []):
        targets = by_layer.get("L3_POLICY", []) + by_layer.get("L6_DATA_APP", [])
        tgt_id = targets[0].component_id if targets else "relying-party"
        _add_edge(
            auth_comp.component_id,
            tgt_id,
            "authn_token_identity_binding",
            "oidc-saml-authn",
            "critical",
            f"Identity/PKI decider `{auth_comp.component_id}` mints or verifies credentials consumed by `{tgt_id}`.",
        )

    # L3 Policy/Secrets -> L6 Data / K8s Admission
    for pol_comp in by_layer.get("L3_POLICY", []):
        targets = by_layer.get("L6_DATA_APP", [])
        tgt_id = targets[0].component_id if targets else ("kubernetes-apiserver" if k8s_kinds else "resource-executor")
        _add_edge(
            pol_comp.component_id,
            tgt_id,
            "policy_serializer_and_rls_drift",
            "rls-authz-metamorphic",
            "critical",
            f"Policy/secrets engine `{pol_comp.component_id}` gates access to `{tgt_id}` across serialization and state boundaries.",
        )

    # L4 Supply Chain deciders -> executors
    l4_all = by_layer.get("L4_SUPPLY_CHAIN", [])
    l4_dec = [c for c in l4_all if c.role in ("decider", "both")]
    l4_exe = [c for c in l4_all if c.role in ("executor", "both")]
    for d in l4_dec:
        matched_exe = next((e for e in l4_exe if e.component_id != d.component_id), None)
        _add_edge(
            d.component_id,
            matched_exe.component_id if matched_exe else "oci-runtime-unpacker",
            "oci_tar_manifest_split_brain",
            "oci-supply-chain",
            "critical",
            f"Supply-chain verifier/controller `{d.component_id}` validates artifacts unpacked or deployed by `{matched_exe.component_id if matched_exe else 'oci-runtime-unpacker'}`.",
        )
    if not l4_dec and l4_exe:
        for e in l4_exe[:2]:
            _add_edge(
                "oci-verifier",
                e.component_id,
                "oci_tar_manifest_split_brain",
                "oci-supply-chain",
                "high",
                f"OCI/GitOps executor `{e.component_id}` unpacks archives and manifests requiring TAR/PAX parity.",
            )

    # L5 Sandbox / MCP
    for sbx in by_layer.get("L5_SANDBOX_AI", []):
        if sbx.suite == "mcp-server":
            _add_edge(
                sbx.component_id,
                "host-tool-executor",
                "mcp_origin_session_uri_boundary",
                "mcp-server",
                "critical",
                f"MCP transport/server `{sbx.component_id}` guards Origin, Host, session isolation, and URI templates before invoking tools.",
            )
        else:
            _add_edge(
                sbx.component_id,
                "host-filesystem",
                "wasi_sandbox_symlink_and_rofs_boundary",
                "wasi-sandbox",
                "critical",
                f"Sandbox runtime `{sbx.component_id}` enforces preopen confinement and read-only mount flags against host filesystem I/O.",
            )

    recommended_suites = sorted({e.recommended_suite for e in edges} | {c.suite for c in components})
    return {
        "schema_version": "2.5",
        "project_root": str(root),
        "project_name": root.name,
        "manifests_scanned": manifests_scanned,
        "k8s_resource_kinds": sorted(k8s_kinds),
        "compose_services": compose_services,
        "component_count": len(components),
        "components": [asdict(c) for c in components],
        "risk_edge_count": len(edges),
        "risk_edges": [asdict(e) for e in edges],
        "recommended_suites": recommended_suites,
    }


def render_stack_discovery_markdown(discovery: dict[str, Any]) -> str:
    """Render an anti-slop verified STACK_DISCOVERY.md summary."""
    lines = [
        f"# CatDog Stack Discovery — {discovery['project_name']}",
        "",
        f"- Manifests scanned: `{discovery['manifests_scanned']}`",
        f"- Spine components detected: **{discovery['component_count']}**",
        f"- Decider-vs-Executor risk edges inferred: **{discovery['risk_edge_count']}**",
        f"- Recommended conformance suites: `{', '.join(discovery['recommended_suites']) or 'none'}`",
    ]
    if discovery["k8s_resource_kinds"]:
        lines.append(f"- Kubernetes resource kinds: `{', '.join(discovery['k8s_resource_kinds'])}`")

    lines.extend(["", "## Detected Spine Components", ""])
    if not discovery["components"]:
        lines.append("No recognized L1-L6 spine manifests detected in this directory.")
    else:
        lines.extend([
            "| Component | Layer | Role | Recommended Suite | Evidence |",
            "| --- | --- | --- | --- | --- |",
        ])
        for c in discovery["components"]:
            ev = ", ".join(c["evidence_files"][:3])
            lines.append(
                f"| `{c['component_id']}` | `{c['layer']}` | `{c['role']}` | `{c['suite']}@1.0` | `{ev}` |"
            )

    lines.extend(["", "## Inferred Decider-vs-Executor Seam Risk Edges", ""])
    if not discovery["risk_edges"]:
        lines.append("No cross-component seam edges inferred.")
    else:
        lines.extend([
            "| Edge | Decider | Executor | Severity | Suite | Rationale |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for e in discovery["risk_edges"]:
            lines.append(
                f"| `{e['edge_id']}` | `{e['decider']}` | `{e['executor']}` | `{e['severity']}` | `{e['recommended_suite']}@1.0` | {e['rationale']} |"
            )

    lines.extend(["", "## Next Commands", ""])
    for suite in discovery["recommended_suites"][:4]:
        lines.append(f"- `catdog verify --suite {suite} --self-check`")
    lines.append("- `catdog ci --base-ref origin/main --sarif-out catdog.sarif`")

    md = "\n".join(lines).rstrip() + "\n"
    template_prose = "\n".join(
        ln for ln in lines if not ln.startswith("# ") and not ln.startswith("| `") and not ln.startswith("- Root:")
    )
    slop = lint_anti_slop(template_prose)
    if not slop["passed"]:
        raise RuntimeError(f"Generated STACK_DISCOVERY.md template failed anti-slop lint: {slop['hits']}")
    return md


def _render_ci_workflow(recommended_suites: list[str]) -> str:
    primary_suite = recommended_suites[0] if recommended_suites else "oci-supply-chain"
    return f"""name: CatDog Seam CI Gate

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  catdog-ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install CatDog (prebuilt binary + SHA-256 verification, cargo fallback)
        env:
          CATDOG_VERSION: v5.6.3
          INSTALL_DIR: ${{{{ runner.temp }}}}/catdog-bin
        run: |
          set -euo pipefail
          mkdir -p "$INSTALL_DIR"
          ARCHIVE="catdog-linux-x86_64.tar.gz"
          BASE_URL="https://github.com/steph4n-gh/catdog/releases/download/${{CATDOG_VERSION}}"
          WORK_DIR="$(mktemp -d)"
          trap 'rm -rf "$WORK_DIR"' EXIT
          if curl -fsSL "${{BASE_URL}}/${{ARCHIVE}}" -o "${{WORK_DIR}}/${{ARCHIVE}}" && \\
             curl -fsSL "${{BASE_URL}}/${{ARCHIVE}}.sha256" -o "${{WORK_DIR}}/${{ARCHIVE}}.sha256"; then
            (cd "${{WORK_DIR}}" && sha256sum -c "${{ARCHIVE}}.sha256")
            tar -xzf "${{WORK_DIR}}/${{ARCHIVE}}" -C "${{WORK_DIR}}"
            find "${{WORK_DIR}}" -maxdepth 2 -type f \\( -name catdog-cartographer -o -name catdog-mutators \\) -exec install -m 0755 {{}} "$INSTALL_DIR/" \\;
            python3 -m pip install "git+https://github.com/steph4n-gh/catdog.git@${{CATDOG_VERSION}}"
          else
            echo "Prebuilt archive unavailable for ${{CATDOG_VERSION}}; falling back to pinned cargo install --locked"
            git clone --depth 1 --branch "${{CATDOG_VERSION}}" https://github.com/steph4n-gh/catdog.git "${{WORK_DIR}}/catdog"
            cargo install --path "${{WORK_DIR}}/catdog/crates/catdog-cartographer" --locked --root "${{WORK_DIR}}/cargo-root"
            cargo install --path "${{WORK_DIR}}/catdog/crates/catdog-mutators" --locked --root "${{WORK_DIR}}/cargo-root"
            install -m 0755 "${{WORK_DIR}}/cargo-root/bin/catdog-cartographer" "$INSTALL_DIR/"
            install -m 0755 "${{WORK_DIR}}/cargo-root/bin/catdog-mutators" "$INSTALL_DIR/"
            python3 -m pip install "${{WORK_DIR}}/catdog"
          fi
          echo "$INSTALL_DIR" >> "$GITHUB_PATH"
      - name: Run CatDog PR Gate (advisory static scan until --target-cmd or --pipeline is wired)
        run: |
          # To enable blocking dynamic checks, add:
          #   --suite {primary_suite} --target-cmd "<your-ndjson-adapter>"
          # or:
          #   --pipeline catdog-pipeline.yaml
          BASE_REF="${{{{ github.event.pull_request.base.sha || 'HEAD~1' }}}}"
          catdog ci . \\
            --base-ref "$BASE_REF" \\
            --sarif-out catdog.sarif \\
            --pr-comment-out PR_COMMENT.md \\
            --fail-on proven
      - name: Upload CatDog SARIF to GitHub Code Scanning
        if: ${{{{ always() && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) }}}}
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: catdog.sarif
"""


def init_project_stack(
    project_dir: Path,
    *,
    out_dir: Path | None = None,
    write_workflow: bool = False,
) -> dict[str, Any]:
    """Run stack auto-discovery and write `catdog-stack.yaml`, `STACK_DISCOVERY.md`, and optional CI workflow."""
    discovery = discover_stack(project_dir)
    dest = (out_dir or project_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    stack_yaml_path = dest / "catdog-stack.yaml"
    md_path = dest / "STACK_DISCOVERY.md"

    stack_doc = {
        "schema_version": "2.5",
        "project_name": discovery["project_name"],
        "project_root": ".",
        "recommended_suites": [f"{s}@1.0" for s in discovery["recommended_suites"]],
        "components": discovery["components"],
        "risk_edges": discovery["risk_edges"],
        "ci_gate": {
            "fail_on": "proven",
            "sarif_out": "catdog.sarif",
            "pr_comment_out": "PR_COMMENT.md",
        },
    }
    stack_yaml_path.write_text(yaml.safe_dump(stack_doc, sort_keys=False))
    md_path.write_text(render_stack_discovery_markdown(discovery))

    artifacts = {
        "catdog_stack_yaml": str(stack_yaml_path),
        "stack_discovery_md": str(md_path),
    }
    if write_workflow:
        wf_path = dest / ".github" / "workflows" / "catdog-ci.yml"
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_path.write_text(_render_ci_workflow(discovery["recommended_suites"]))
        artifacts["github_workflow_yml"] = str(wf_path)

    discovery["artifacts"] = artifacts
    return discovery
