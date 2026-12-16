//! Trust-Boundary Surface Map (`catdog surface` / `catdog-cartographer surface`).
//!
//! Ranks security-relevant trust-boundary entrypoints (typically ~3-6% of parsed
//! functions in held-out evaluations) across 8 categories:
//! - `authn_verifier`: JWT/OIDC/OAuth/SAML/WebAuthn/session/token verification
//! - `authz_policy_eval`: RBAC/ABAC/ReBAC/ACL/middleware/policy evaluation
//! - `proxy_ip_resolver`: client IP / X-Forwarded-* / Forwarded / host / scheme resolvers
//! - `redirect_header_loop`: redirect credential scrubbers & SSRF/outbound request validators
//! - `archive_unpacker`: tar/zip/OCI archive unpackers & confined filesystem open handlers
//! - `duplicate_header_parser`: raw HTTP/WebSocket/header/framing/duplicate-key parsers
//! - `crypto_pki_verifier`: X.509/PKI/OCSP/CRL/TPM/attestation/TLS cert verifiers
//! - `webhook_hmac_verifier`: webhook signature & HMAC/constant-time MAC verifiers

use crate::parser::FunctionIR;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceEntry {
    pub rank: usize,
    pub priority_score: u32,
    pub category: String,
    pub secondary_categories: Vec<String>,
    pub language: String,
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub symbol: String,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceMapReport {
    pub schema_version: String,
    pub target_root: String,
    pub scanned_files: usize,
    pub total_functions: usize,
    pub surface_functions: usize,
    pub surface_ratio_pct: f64,
    pub elapsed_ms: u128,
    pub by_category: BTreeMap<String, usize>,
    pub entries: Vec<SurfaceEntry>,
}

struct CategoryMatch {
    category: &'static str,
    score: u32,
    signals: Vec<String>,
}

fn classify_function(f: &FunctionIR) -> Vec<CategoryMatch> {
    let mut matches = Vec::new();
    let name_l = f.name.to_ascii_lowercase();
    let sym_l = f.full_symbol.to_ascii_lowercase();
    let file_l = f.file.to_ascii_lowercase();
    let body_l = f.body_text.to_ascii_lowercase();
    let line_span = f.end_line.saturating_sub(f.start_line) + 1;

    // 1. authn_verifier
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if sym_l.contains("verify")
            || sym_l.contains("authenticate")
            || sym_l.contains("validate_token")
            || sym_l.contains("validatetoken")
            || sym_l.contains("parse_jwt")
            || sym_l.contains("parsejwt")
            || sym_l.contains("verify_jwt")
            || sym_l.contains("verifyjwt")
            || sym_l.contains("login")
            || sym_l.contains("saml")
            || sym_l.contains("oidc")
            || sym_l.contains("webauthn")
            || sym_l.contains("oauth")
        {
            s += 28;
            sigs.push("authn_symbol".into());
        }
        if body_l.contains("jwt")
            || body_l.contains("oidc")
            || body_l.contains("saml")
            || body_l.contains("webauthn")
            || body_l.contains("passkey")
            || body_l.contains("id_token")
            || body_l.contains("access_token")
            || body_l.contains("bearer ")
        {
            s += 25;
            sigs.push("authn_protocol_tokens".into());
        }
        if body_l.contains("issuer")
            || body_l.contains("audience")
            || body_l.contains("claims")
            || body_l.contains("nonce")
            || body_l.contains("jwks")
        {
            s += 16;
            sigs.push("token_claim_validation".into());
        }
        if file_l.contains("auth") || file_l.contains("oidc") || file_l.contains("jwt") || file_l.contains("saml") {
            s += 10;
            sigs.push("auth_module_path".into());
        }
        if s >= 45 {
            matches.push(CategoryMatch {
                category: "authn_verifier",
                score: s,
                signals: sigs,
            });
        }
    }

    // 2. authz_policy_eval
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if sym_l.contains("authorize")
            || sym_l.contains("enforce")
            || sym_l.contains("evaluate")
            || sym_l.contains("eval_policy")
            || sym_l.contains("check_perm")
            || sym_l.contains("has_perm")
            || sym_l.contains("rbac")
            || sym_l.contains("acl")
            || sym_l.contains("can_access")
            || sym_l.contains("is_allowed")
            || sym_l.contains("policy")
            || sym_l.contains("middleware")
        {
            s += 26;
            sigs.push("authz_symbol".into());
        }
        if (body_l.contains("allow") && body_l.contains("deny"))
            || body_l.contains("permission")
            || body_l.contains("rbac")
            || body_l.contains("role")
            || body_l.contains("statusforbidden")
            || body_l.contains("statusunauthorized")
            || body_l.contains("403")
        {
            s += 24;
            sigs.push("allow_deny_decision".into());
        }
        if body_l.contains("exempt")
            || body_l.contains("skip_auth")
            || body_l.contains("skipauth")
            || body_l.contains("public")
            || body_l.contains("hasprefix")
            || body_l.contains("startswith")
        {
            s += 12;
            sigs.push("route_or_exemption_gate".into());
        }
        if file_l.contains("authz") || file_l.contains("policy") || file_l.contains("rbac") || file_l.contains("acl") || file_l.contains("middleware") {
            s += 10;
            sigs.push("policy_module_path".into());
        }
        if s >= 45 {
            matches.push(CategoryMatch {
                category: "authz_policy_eval",
                score: s,
                signals: sigs,
            });
        }
    }

    let is_frontend = crate::is_frontend_ui_file(&f.file);

    // 3. proxy_ip_resolver
    if !is_frontend {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        let has_explicit_forwarded_hdr = body_l.contains("x-forwarded-for")
            || body_l.contains("x_forwarded_for")
            || body_l.contains("x-real-ip")
            || body_l.contains("x_real_ip")
            || body_l.contains("x-forwarded-host")
            || body_l.contains("x_forwarded_host")
            || body_l.contains("x-forwarded-proto")
            || body_l.contains("x_forwarded_proto")
            || body_l.contains("cf-connecting-ip")
            || body_l.contains("true-client-ip")
            || body_l.contains("header::forwarded")
            || body_l.contains("headers::forwarded")
            || ((body_l.contains("\"forwarded\"") || body_l.contains("'forwarded'") || body_l.contains("forwarded_for"))
                && (body_l.contains("header") || body_l.contains("req") || body_l.contains(".get(")));
        if has_explicit_forwarded_hdr {
            s += 35;
            sigs.push("forwarded_header_access".into());
        }
        let has_http_ip_ctx = body_l.contains("header")
            || body_l.contains("http")
            || body_l.contains("remote_ip")
            || body_l.contains("remoteaddr")
            || body_l.contains("client_ip")
            || body_l.contains("ipaddr")
            || body_l.contains("net.ip")
            || body_l.contains("socketaddr");
        if sym_l.contains("real_ip")
            || sym_l.contains("realip")
            || sym_l.contains("client_ip")
            || sym_l.contains("clientip")
            || sym_l.contains("remote_ip")
            || sym_l.contains("forwarded_for")
            || sym_l.contains("throttle")
            || sym_l.contains("ratelimit")
            || sym_l.contains("rate_limit")
            || (sym_l.contains("proxy") && has_http_ip_ctx)
        {
            s += 25;
            sigs.push("ip_or_proxy_symbol".into());
        }
        if has_explicit_forwarded_hdr
            && !(body_l.contains("trusted") || body_l.contains("cidr") || body_l.contains("allowlist"))
            && s >= 35
        {
            s += 12;
            sigs.push("no_local_trusted_proxy_check".into());
        }
        if s >= 45 {
            matches.push(CategoryMatch {
                category: "proxy_ip_resolver",
                score: s,
                signals: sigs,
            });
        }
    }

    // 4. redirect_header_loop
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if sym_l.contains("redirect") || body_l.contains("same_origin") || body_l.contains("cross_host") || body_l.contains("follow_redirect") {
            s += 30;
            sigs.push("redirect_handling".into());
        }
        if body_l.contains("authorization") || body_l.contains("proxy-authorization") || body_l.contains("cookie") {
            s += 24;
            sigs.push("credential_headers".into());
        }
        if body_l.contains("ssrf") || body_l.contains("is_private") || body_l.contains("is_loopback") || body_l.contains("169.254") {
            s += 22;
            sigs.push("egress_host_check".into());
        }
        if s >= 45 {
            matches.push(CategoryMatch {
                category: "redirect_header_loop",
                score: s,
                signals: sigs,
            });
        }
    }

    // 5. archive_unpacker
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if sym_l.contains("untar")
            || sym_l.contains("unzip")
            || sym_l.contains("extract")
            || sym_l.contains("unpack")
            || body_l.contains("tarfile")
            || body_l.contains("zipfile")
            || body_l.contains("tar.newreader")
            || body_l.contains("ziparchive")
        {
            s += 35;
            sigs.push("archive_extraction".into());
        }
        if body_l.contains("symlink")
            || body_l.contains("filepath.join")
            || body_l.contains("os.path.join")
            || body_l.contains("path.join")
            || body_l.contains("os.openfile")
            || body_l.contains("file::create")
            || body_l.contains("o_nofollow")
        {
            s += 22;
            sigs.push("filesystem_join_or_open".into());
        }
        if s >= 45 {
            matches.push(CategoryMatch {
                category: "archive_unpacker",
                score: s,
                signals: sigs,
            });
        }
    }

    // 6. duplicate_header_parser
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if (!f.loops.is_empty() || body_l.contains("for "))
            && (body_l.contains("headers") || body_l.contains("raw_headers") || body_l.contains("transfer-encoding") || body_l.contains("content-length"))
        {
            s += 32;
            sigs.push("header_iteration_loop".into());
        }
        if body_l.contains("upgrade")
            || body_l.contains("sec-websocket")
            || body_l.contains("transfer-encoding")
            || body_l.contains("content-length")
            || body_l.contains("contentlength")
            || body_l.contains("chunked")
        {
            s += 24;
            sigs.push("http_framing_or_upgrade".into());
        }
        if file_l.contains("http") || file_l.contains("parser") || file_l.contains("protocol") || file_l.contains("proxy") || file_l.contains("ws") {
            s += 10;
            sigs.push("protocol_module_path".into());
        }
        if s >= 48 {
            matches.push(CategoryMatch {
                category: "duplicate_header_parser",
                score: s,
                signals: sigs,
            });
        }
    }

    // 7. crypto_pki_verifier
    if !is_frontend {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        let has_pki_prim = body_l.contains("x509")
            || body_l.contains("certpool")
            || body_l.contains("ocsp")
            || body_l.contains("revocation_list")
            || body_l.contains("cert_revocation")
            || body_l.contains("revoked_cert")
            || body_l.contains("certificate")
            || body_l.contains("x5c")
            || body_l.contains("attestation")
            || body_l.contains("tpm")
            || body_l.contains("tlsconfig")
            || body_l.contains("tls_config")
            || body_l.contains("rustls")
            || body_l.contains("webpki")
            || body_l.contains("crypto/tls");
        if has_pki_prim {
            s += 28;
            sigs.push("pki_x509_primitives".into());
        }
        let is_cache_invalidation = name_l.contains("invalidate");
        if !is_cache_invalidation
            && (name_l.contains("verify")
                || name_l.contains("validate")
                || name_l.contains("check")
                || name_l.contains("attest")
                || name_l.contains("chain")
                || name_l.contains("cert"))
        {
            s += 22;
            sigs.push("pki_verifier_symbol".into());
        }
        if s >= 48 {
            matches.push(CategoryMatch {
                category: "crypto_pki_verifier",
                score: s,
                signals: sigs,
            });
        }
    }

    // 8. webhook_hmac_verifier
    {
        let mut s = 0u32;
        let mut sigs = Vec::new();
        if body_l.contains("hmac")
            || body_l.contains("createhmac")
            || body_l.contains("compare_digest")
            || body_l.contains("timingsafeequal")
            || body_l.contains("constanttimecompare")
            || body_l.contains("mac.getinstance")
        {
            s += 36;
            sigs.push("hmac_or_ct_compare".into());
        }
        if sym_l.contains("webhook") || sym_l.contains("signature") || sym_l.contains("verify") || sym_l.contains("mac") {
            s += 20;
            sigs.push("signature_verifier_symbol".into());
        }
        if s >= 48 {
            matches.push(CategoryMatch {
                category: "webhook_hmac_verifier",
                score: s,
                signals: sigs,
            });
        }
    }

    // Complexity & trust-surface bonus applied to matched categories
    let branch_bonus = (f.if_branches.len().min(6) as u32) * 3;
    let loop_bonus = (f.loops.len().min(3) as u32) * 4;
    let span_bonus = if line_span >= 15 { 6 } else { 0 };
    for m in &mut matches {
        m.score = (m.score + branch_bonus + loop_bonus + span_bonus).min(100);
        if f.if_branches.len() >= 3 {
            m.signals.push(format!("branches:{}", f.if_branches.len()));
        }
        if !f.loops.is_empty() {
            m.signals.push(format!("loops:{}", f.loops.len()));
        }
    }
    matches.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.category.cmp(b.category)));
    matches
}

pub fn build_surface_map(
    target_root: String,
    scanned_files: usize,
    funcs: &[FunctionIR],
    elapsed_ms: u128,
    top_n: usize,
    category_filter: Option<&str>,
) -> SurfaceMapReport {
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut entries: Vec<SurfaceEntry> = Vec::new();

    for f in funcs {
        let matched = classify_function(f);
        if matched.is_empty() {
            continue;
        }
        if let Some(cat_f) = category_filter {
            let cf = cat_f.trim().to_ascii_lowercase();
            if !matched.iter().any(|m| m.category == cf) {
                continue;
            }
        }
        let primary = &matched[0];
        *by_category.entry(primary.category.to_string()).or_insert(0) += 1;
        let secondary: Vec<String> = matched[1..].iter().map(|m| m.category.to_string()).collect();
        entries.push(SurfaceEntry {
            rank: 0,
            priority_score: primary.score,
            category: primary.category.to_string(),
            secondary_categories: secondary,
            language: f.language.as_str().to_string(),
            file: f.file.clone(),
            line: f.start_line,
            end_line: f.end_line,
            symbol: f.full_symbol.clone(),
            signals: primary.signals.clone(),
        });
    }

    entries.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let surface_functions = entries.len();
    if top_n > 0 && entries.len() > top_n {
        entries.truncate(top_n);
    }
    for (idx, e) in entries.iter_mut().enumerate() {
        e.rank = idx + 1;
    }

    let total_functions = funcs.len();
    let surface_ratio_pct = if total_functions > 0 {
        ((surface_functions as f64 / total_functions as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    SurfaceMapReport {
        schema_version: "1.0".into(),
        target_root,
        scanned_files,
        total_functions,
        surface_functions,
        surface_ratio_pct,
        elapsed_ms,
        by_category,
        entries,
    }
}
