"""Severity triage scoring gate and abstract trust-boundary audit archetypes.

Provides:
- Generic security-boundary archetype templates (`AUDIT_ARCHETYPES`, aliased as `CRITICAL_COHORTS`
  for backwards compatibility) describing security invariants by architecture layer without
  shipping third-party target registries.
- `load_cohorts_file(path)`: loads user-supplied JSON/YAML target cohort specs locally.
- `score_finding_critical_plus(...)` & `triage_ledgers(...)`: ranks verified findings strictly
  by technical severity (`cvss_estimate`), decision-enforcement scope, and default-config reachability.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from catdog.packet import resolve_disclosure_channels
from catdog.schema import VerifiedFinding


@dataclass(frozen=True)
class CriticalCohort:
    cohort_id: str
    name: str
    blast_radius: str
    invariants: list[str]
    why_high_impact: str
    targets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


AUDIT_ARCHETYPES: list[CriticalCohort] = [
    CriticalCohort(
        cohort_id="saml_xmldsig",
        name="SAML 2.0 XMLDSig / XSW / C14N Authentication Engines",
        blast_radius="Enterprise SSO / IdP / SP authentication across Go, Python, Node, and Rust",
        invariants=[
            "Signed-Subtree == Extracted-Assertion AST identity (XSW1-XSW8)",
            "XML comment / CDATA / entity NameID canonicalization parity",
            "Duplicate xml:id / ID attribute resolution determinism",
            "C14N namespace & DTD round-trip signature binding",
        ],
        why_high_impact=(
            "Single-library default-config authentication bypasses directly break identity trust "
            "without requiring multi-hop proxy chains."
        ),
    ),
    CriticalCohort(
        cohort_id="authz_policy",
        name="Authorization, RBAC & ReBAC Policy Engines",
        blast_radius="Cloud IAM, admission control, and multi-tenant authorization backends",
        invariants=[
            "PartialEval(policy, unknowns) + Eval(residual) == Eval(policy)",
            "CheckPermission == LookupResources == LookupSubjects == BulkCheck",
            "Explicit deny dominates allow regardless of rule evaluation order",
            "Inter-query cache key injectivity & cycle-pruned negative isolation",
        ],
        why_high_impact=(
            "Internal metamorphic self-inconsistency inside a policy engine causes direct "
            "fail-open authorization decisions."
        ),
    ),
    CriticalCohort(
        cohort_id="artifact_supply_chain",
        name="Container, Archive & Artifact Signature Verification Pipelines",
        blast_radius="Container image scanning, signing, admission, and runtime layer unpacking",
        invariants=[
            "Scanner(layer_tar) == Unpacker(layer_tar) on duplicate entries, PAX overrides, whiteouts, symlinks",
            "Verifier(manifest_json) == Runtime(manifest_json) on duplicate/case-folded keys",
            "Signed envelope PAE / digest binding matches exact unpacked payload",
            "Unique key threshold counting & rollback/freeze monotonicity",
        ],
        why_high_impact=(
            "Split-brain between scanners/verifiers and runtime unpackers allows untrusted "
            "content to pass admission under a verified digest."
        ),
    ),
    CriticalCohort(
        cohort_id="proxy_oidc_boundary",
        name="Reverse Proxies, Gateways & OIDC Identity Servers",
        blast_radius="Production API gateways, ingress controllers, and OAuth2/OIDC token issuers",
        invariants=[
            "Gateway ACL path/host matcher == upstream router canonical target",
            "HTTP/1.1 framing + header/cookie normalization parity under live TCP",
            "OAuth2 redirect_uri / PKCE / audience / nonce cryptographic binding",
            "Cross-origin & TLS-downgrade redirect credential stripping",
        ],
        why_high_impact=(
            "Disagreements between ingress normalization and upstream dispatch yield direct "
            "authentication or ACL bypasses."
        ),
    ),
    CriticalCohort(
        cohort_id="sandbox_confinement",
        name="Capability Sandboxes & Confined Filesystem Virtualization",
        blast_radius="Serverless edge workers, plugin sandboxes, and multi-tenant hosts",
        invariants=[
            "Preopen confinement across openat2/RESOLVE_BENEATH, symlinks, trailing slashes, O_NOFOLLOW, and rename",
            "Read-only mount enforcement rejects O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, and O_APPEND",
        ],
        why_high_impact=(
            "Path-confinement or symlink-TOCTOU gaps directly break host-guest sandbox isolation."
        ),
    ),
    CriticalCohort(
        cohort_id="mcp_agent_boundary",
        name="Agent Tool Servers & MCP Protocol Boundaries",
        blast_radius="Local and cloud AI agent tool servers and OAuth-protected MCP endpoints",
        invariants=[
            "Strict Origin/Host DNS-rebinding guards on local and HTTP transports",
            "Protected Resource Metadata validation, session binding, and workspace path confinement",
        ],
        why_high_impact=(
            "Boundary gaps expose local developer tool servers and cloud agent gateways to "
            "DNS rebinding, session confusion, and workspace escape."
        ),
    ),
]

CRITICAL_COHORTS: list[CriticalCohort] = AUDIT_ARCHETYPES

PURE_PARSER_HINTS = (
    "stdlib_url_parser",
    "raw_parser_only",
    "urllib",
    "net/url",
    "archive/tar",
    "archive/zip",
)

EXPERIMENTAL_HINTS = (
    "experimental",
    "opt-in",
    "non-default",
    "preview-flag",
)


def load_cohorts_file(path: Path) -> list[CriticalCohort]:
    """Load user-supplied cohort definitions from a local JSON or YAML file."""
    raw_text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text) if path.suffix.lower() in (".yaml", ".yml") else json.loads(raw_text)
    entries = data.get("cohorts", data) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError(f"Expected a list of cohorts in {path}")
    out: list[CriticalCohort] = []
    for item in entries:
        out.append(
            CriticalCohort(
                cohort_id=str(item["cohort_id"]),
                name=str(item.get("name", item["cohort_id"])),
                blast_radius=str(item.get("blast_radius", "")),
                invariants=[str(x) for x in item.get("invariants", [])],
                why_high_impact=str(item.get("why_high_impact", "")),
                targets=[str(t) for t in item.get("targets", [])],
            )
        )
    return out


@dataclass
class CriticalScore:
    finding_id: str
    target: str
    title: str
    cvss_estimate: float
    tier: str
    default_config: bool
    enforces_decision: bool
    recommended_channel: str
    downgrade_risks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_finding_critical_plus(
    finding: VerifiedFinding,
    *,
    repo_dir: Path | None = None,
) -> CriticalScore:
    """Evaluate a verified finding strictly by technical impact, enforcement scope, and default reachability."""
    blob = f"{finding.target} {finding.title} {finding.notes} {finding.generator}".lower()
    risks: list[str] = []

    is_pure_parser = any(tok in blob for tok in PURE_PARSER_HINTS) and "crypto/x509" not in blob
    enforces_decision = not is_pure_parser
    if is_pure_parser:
        risks.append("pure_parser_caller_responsibility")

    needs_opt_in = any(tok in blob for tok in EXPERIMENTAL_HINTS)
    default_config = not needs_opt_in
    if needs_opt_in:
        risks.append("requires_non_default_flag")

    ch = resolve_disclosure_channels(finding.target, repo_dir=repo_dir)
    rec = ch.get("recommended") or {}
    rec_addr = str(rec.get("url_or_address") or "unknown")

    eff_cvss = float(finding.cvss_estimate or 0.0)
    if eff_cvss >= 8.5 and enforces_decision and default_config:
        tier = "P0_CRITICAL_PLUS"
    elif eff_cvss >= 8.0 and enforces_decision:
        tier = "P1_CRITICAL_CONDITIONAL"
    elif eff_cvss >= 7.5:
        tier = "P2_HIGH"
    else:
        tier = "P3_STANDARD"

    return CriticalScore(
        finding_id=finding.finding_id,
        target=finding.target,
        title=finding.title,
        cvss_estimate=eff_cvss,
        tier=tier,
        default_config=default_config,
        enforces_decision=enforces_decision,
        recommended_channel=rec_addr,
        downgrade_risks=risks,
    )


def triage_ledgers(ledger_paths: list[Path], *, min_cvss: float = 0.0) -> list[CriticalScore]:
    """Load verified.json ledgers and rank findings strictly by technical priority."""
    scored: list[CriticalScore] = []
    seen: set[str] = set()
    for lp in ledger_paths:
        if not lp.exists():
            continue
        raw = json.loads(lp.read_text(encoding="utf-8"))
        for item in raw:
            f = VerifiedFinding(**item)
            if f.finding_id in seen:
                continue
            seen.add(f.finding_id)
            sc = score_finding_critical_plus(f)
            if sc.cvss_estimate >= min_cvss:
                scored.append(sc)
    tier_rank = {
        "P0_CRITICAL_PLUS": 0,
        "P1_CRITICAL_CONDITIONAL": 1,
        "P2_HIGH": 2,
        "P3_STANDARD": 3,
    }
    scored.sort(key=lambda s: (tier_rank.get(s.tier, 9), -s.cvss_estimate, s.finding_id))
    return scored
