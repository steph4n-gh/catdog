use crate::parity::{
    analyze_lexical_path_without_kernel_confinement, analyze_negated_unauth_criterion_gap,
    analyze_readonly_open_flag_gap, analyze_sink_guard_parity, analyze_unscoped_shared_store_key,
};
use crate::parser::{FunctionIR, SourceLang};
use crate::schema::{SeamCandidate, Severity, Z3Obligation};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub fn run_all_analyzers(funcs: &[FunctionIR]) -> Vec<SeamCandidate> {
    let mut raw = Vec::new();
    analyze_sibling_drift(funcs, &mut raw);
    analyze_sink_guard_parity(funcs, &mut raw);
    analyze_struct_merge_omission(funcs, &mut raw);
    analyze_unbound_subproof(funcs, &mut raw);
    analyze_split_predicate(funcs, &mut raw);
    analyze_wrapper_type_assert(funcs, &mut raw);
    analyze_loop_fallback(funcs, &mut raw);
    analyze_zero_value_fail_open(funcs, &mut raw);
    analyze_key_field_aliasing(funcs, &mut raw);
    analyze_cache_key_omission(funcs, &mut raw);
    analyze_broken_merge_comparator(funcs, &mut raw);
    analyze_dropped_security_flag_return(funcs, &mut raw);
    analyze_lexical_path_without_kernel_confinement(funcs, &mut raw);
    analyze_unscoped_shared_store_key(funcs, &mut raw);
    analyze_readonly_open_flag_gap(funcs, &mut raw);
    analyze_negated_unauth_criterion_gap(funcs, &mut raw);
    crate::structural_checks::run_structural_checks(funcs, &mut raw);

    finalize_candidates(raw)
}

pub fn run_parity_only(funcs: &[FunctionIR]) -> Vec<SeamCandidate> {
    let mut raw = Vec::new();
    analyze_sink_guard_parity(funcs, &mut raw);
    finalize_candidates(raw)
}

fn finalize_candidates(mut raw: Vec<SeamCandidate>) -> Vec<SeamCandidate> {
    // Deterministic sort: highest severity, highest confidence, file, line
    raw.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.generator.cmp(&b.generator))
    });

    // Deduplicate identical (generator, file, line, symbol, title)
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for mut c in raw {
        let key = (c.generator.clone(), c.file.clone(), c.line, c.symbol.clone(), c.title.clone());
        if seen.insert(key) {
            c.id = format!("SEAM-{:04}", out.len() + 1);
            out.push(c);
        }
    }
    out
}

fn is_security_entry(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "authorize", "verify", "validate", "attest", "authenticate", "finish", "handle",
        "check", "parse", "login", "sign", "revoke", "merge",
        "enroll", "issue", "eval", "enforce", "allow",
    ];
    PREFIXES.iter().any(|p| l.starts_with(p) || l.contains(&format!("_{p}")))
}

fn sibling_family(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    if l.starts_with("authorize") {
        Some("authorize")
    } else if l.starts_with("verifyattestation") || l.starts_with("verify_attestation") || l.contains("attestation") && l.starts_with("verify") {
        Some("verify_attestation")
    } else if l.starts_with("verify") {
        Some("verify")
    } else if l.starts_with("validate") {
        Some("validate")
    } else if l.starts_with("finish") && (l.contains("login") || l.contains("auth") || l.contains("registration")) {
        Some("finish_ceremony")
    } else if l.starts_with("handle") && (l.contains("request") || l.contains("auth")) {
        Some("handle_auth")
    } else if l.starts_with("attest") {
        Some("attest")
    } else {
        None
    }
}

// =============================================================================
// 1. Sibling Drift: Compare guard sets across sibling methods / handlers
// =============================================================================

fn compute_effective_guards(funcs: &[FunctionIR]) -> Vec<BTreeSet<String>> {
    // Build lookup by (dir, receiver_opt, func_name) -> indices
    let mut by_scope: BTreeMap<(String, Option<String>, String), Vec<usize>> = BTreeMap::new();
    let mut by_dir: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (idx, f) in funcs.iter().enumerate() {
        let dir = parent_dir(&f.file).to_string();
        by_scope
            .entry((dir.clone(), f.receiver.clone(), f.name.clone()))
            .or_default()
            .push(idx);
        by_dir.entry((dir, f.name.clone())).or_default().push(idx);
    }

    let mut eff: Vec<BTreeSet<String>> = funcs.iter().map(|f| f.guard_idents.clone()).collect();
    // 2-hop call-graph guard inheritance within same receiver or same package/directory
    for _ in 0..2 {
        let prev = eff.clone();
        for (idx, f) in funcs.iter().enumerate() {
            let dir = parent_dir(&f.file).to_string();
            for callee in &f.calls {
                if callee == &f.name {
                    continue;
                }
                let targets = by_scope
                    .get(&(dir.clone(), f.receiver.clone(), callee.clone()))
                    .or_else(|| {
                        by_dir.get(&(dir.clone(), callee.clone())).filter(|tidxs| {
                            tidxs.iter().all(|&t| funcs[t].receiver.is_none())
                                || (tidxs.len() == 1
                                    && !matches!(
                                        callee.to_ascii_lowercase().as_str(),
                                        "validate" | "verify" | "check" | "servehttp" | "handle" | "close" | "string" | "error"
                                    ))
                        })
                    });
                if let Some(tidxs) = targets {
                    for &t in tidxs {
                        eff[idx].extend(prev[t].iter().cloned());
                    }
                }
            }
        }
    }
    eff
}

fn analyze_sibling_drift(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    let eff_guards = compute_effective_guards(funcs);
    // Group by (parent_dir + receiver, sibling_family)
    let mut groups: BTreeMap<(String, &'static str), Vec<(usize, &FunctionIR)>> = BTreeMap::new();
    for (idx, f) in funcs.iter().enumerate() {
        let Some(fam) = sibling_family(&f.name) else {
            continue;
        };
        let scope = match &f.receiver {
            Some(r) => format!("recv:{}:{}", parent_dir(&f.file), r),
            None => format!("dir:{}", parent_dir(&f.file)),
        };
        groups.entry((scope, fam)).or_default().push((idx, f));
    }

    for ((_scope, fam), members) in groups {
        if members.len() < 2 {
            continue;
        }
        // Build frequency of effective guard tokens across siblings
        let mut guard_counts: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, _) in &members {
            for g in &eff_guards[*idx] {
                *guard_counts.entry(g.clone()).or_insert(0) += 1;
            }
        }

        for &(m_idx, m) in &members {
            // Skip short delegation wrappers that inherit guards from a callee
            if m.end_line.saturating_sub(m.start_line) <= 6 && !m.calls.is_empty() && eff_guards[m_idx].len() > m.guard_idents.len() {
                continue;
            }
            let m_l = m.name.to_ascii_lowercase();
            let m_is_schema_cfg = m_l.ends_with("settings") || m_l.ends_with("config") || m_l.ends_with("options");
            let best_sib = members
                .iter()
                .filter(|(_, other)| {
                    let o_l = other.name.to_ascii_lowercase();
                    let o_is_schema_cfg = o_l.ends_with("settings") || o_l.ends_with("config") || o_l.ends_with("options");
                    other.full_symbol != m.full_symbol
                        && other.language == m.language
                        && m_is_schema_cfg == o_is_schema_cfg
                        && !m.calls.contains(&other.name)
                        && !other.calls.contains(&m.name)
                })
                .max_by_key(|(o_idx, _)| eff_guards[*o_idx].len())
                .copied();
            let Some((sib_idx, sib)) = best_sib else { continue };

            let mut missing: Vec<String> = Vec::new();
            for g in &eff_guards[sib_idx] {
                if !eff_guards[m_idx].contains(g) && !m.body_text.contains(g.as_str()) {
                    let count = guard_counts.get(g).copied().unwrap_or(0);
                    let is_direct_pair = members.len() <= 4 || count * 2 >= members.len();
                    if is_direct_pair && is_high_value_policy_guard(g) {
                        missing.push(g.clone());
                    }
                }
            }

            let has_discard = !m.discarded_vars.is_empty();
            // Never emit `sibling_drift` with `missing_guards: []` (prevents Rust tuple-destructuring
            // wildcard FPs such as `let (_, _, x) = authorized.into_parts()`).
            if (missing.len() >= 2) || (has_discard && !missing.is_empty()) {
                let severity = if has_discard && !missing.is_empty() {
                    Severity::Critical
                } else if missing.len() >= 3 || has_discard {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let confidence = if has_discard && !missing.is_empty() {
                    0.94
                } else if has_discard {
                    0.84
                } else {
                    (0.58 + 0.08 * (missing.len().min(4) as f64)).min(0.90)
                };
                let discarded: Vec<String> = m
                    .discarded_vars
                    .iter()
                    .map(|(ln, v)| format!("L{ln}:{v}"))
                    .collect();
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "sibling_drift".into(),
                    severity,
                    confidence,
                    language: m.language.as_str().into(),
                    file: m.file.clone(),
                    line: m.start_line,
                    end_line: m.end_line,
                    symbol: m.full_symbol.clone(),
                    title: format!(
                        "Sibling `{}` misses {} security guard(s) enforced by `{}`{}",
                        m.full_symbol,
                        missing.len(),
                        sib.full_symbol,
                        if has_discard { " and explicitly discards variable(s)" } else { "" }
                    ),
                    evidence: json!({
                        "family": fam,
                        "sibling_symbol": sib.full_symbol,
                        "sibling_file": sib.file,
                        "sibling_line": sib.start_line,
                        "missing_guards": missing,
                        "discarded_vars": discarded,
                        "member_guard_count": eff_guards[m_idx].len(),
                        "sibling_guard_count": eff_guards[sib_idx].len(),
                        "call_graph_inherited": eff_guards[m_idx].len() > m.guard_idents.len(),
                    }),
                    z3_obligations: vec![],
                });
            }
        }
    }
}

fn is_high_value_policy_guard(tok: &str) -> bool {
    let l = tok.to_ascii_lowercase();
    const HIGH: &[&str] = &[
        "domain", "audience", "email", "verified", "revoked", "renew", "locked", "sealed",
        "restricted", "origin", "toporigin", "crossorigin", "rpid", "challenge", "userpresent",
        "userverified", "backup", "signcount", "fixedtpm", "fixedparent", "sensitivedataorigin",
        "checksignature", "validfor", "aaguid", "userhandle", "chain", "nonce", "allowlist",
        "denylist", "permission", "role", "scope", "tenant", "namespace", "sudo", "admin",
    ];
    HIGH.iter().any(|h| l.contains(h))
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

// =============================================================================
// 2. Struct Merge / Policy Composition Omission
// =============================================================================

fn analyze_struct_merge_omission(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let l = f.name.to_ascii_lowercase();
        let is_merge_fn = l.contains("merge")
            || l.contains("combine")
            || l.contains("compose");
        if !is_merge_fn {
            continue;
        }
        // Look for an insert-vs-merge branch pattern (`if !ok` / `if ok` / `if existing != nil` / `else`)
        // Compare security-relevant struct fields referenced in the create/insert side vs the merge side.
        let mut create_fields = BTreeSet::new();
        let mut merge_fields = BTreeSet::new();
        let mut found_two_sided = false;

        for br in &f.if_branches {
            let c = br.condition.to_ascii_lowercase();
            if c.contains("ok") || c.contains("exists") || c.contains("existing") || c.contains("found") || c.contains("!= nil") || c.contains("is not none") {
                found_two_sided = true;
                let fields = extract_dot_fields(&br.body);
                if c.contains('!') && !c.contains("!=") || c.contains("== nil") || c.contains("is none") {
                    create_fields.extend(fields);
                } else {
                    merge_fields.extend(fields);
                }
            }
        }

        // Also scan whole function for all security-relevant dot fields vs fields merged in merge branch
        let all_fields = extract_dot_fields(&f.body_text);
        if found_two_sided && !merge_fields.is_empty() {
            let mut omitted = Vec::new();
            for field in &all_fields {
                if is_security_struct_field(field) && !merge_fields.contains(field) {
                    omitted.push(field.clone());
                }
            }
            if !omitted.is_empty() {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "struct_merge_omission".into(),
                    severity: Severity::High,
                    confidence: 0.78,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: f.start_line,
                    end_line: f.end_line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Merge function `{}` omits security field(s) {:?} on existing-entry merge branch",
                        f.full_symbol, omitted
                    ),
                    evidence: json!({
                        "omitted_fields": omitted,
                        "merged_fields": merge_fields.into_iter().collect::<Vec<_>>(),
                        "create_fields": create_fields.into_iter().collect::<Vec<_>>(),
                    }),
                    z3_obligations: vec![],
                });
            }
        }
    }
}

fn extract_dot_fields(s: &str) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    let mut in_py_docstring = false;
    for raw_line in s.lines() {
        let trimmed = raw_line.trim();
        let triple_cnt = trimmed.matches("\"\"\"").count() + trimmed.matches("'''").count();
        if triple_cnt > 0 {
            if triple_cnt % 2 == 1 {
                in_py_docstring = !in_py_docstring;
            }
            continue;
        }
        if in_py_docstring || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if bytes[i] == b'.' && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                // Exclude method calls `foo.Bar(` (handle field at EOF safely)
                if bytes.get(end) != Some(&b'(') {
                    fields.insert(trimmed[start..end].to_string());
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }
    fields
}

fn is_security_struct_field(f: &str) -> bool {
    let l = f.to_ascii_lowercase();
    const FIELDS: &[&str] = &[
        "mfa", "denied", "allowed", "policy", "required", "require_", "failopen", "fail_open",
        "revoked", "validfor", "valid_for", "trusted", "kid", "audience", "constraints",
        "permissions", "userverification", "user_verification", "backup", "aaguid", "allowlist",
        "denylist", "admin", "scope", "tenant",
    ];
    FIELDS.iter().any(|k| l.contains(k))
}

// =============================================================================
// 3. Unbound Cryptographic Sub-Proofs (TPM, OCSP, Cert-vs-Key, Self-Signed)
// =============================================================================

fn analyze_unbound_subproof(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !is_security_entry(&f.name) {
            continue;
        }
        let body_l = f.body_text.to_ascii_lowercase();
        let name_l = f.name.to_ascii_lowercase();

        // Pattern 3A: TPM 2.0 attestation/certification missing standard hardware-residency key attributes
        if body_l.contains("pubarea") || body_l.contains("certinfo") || name_l.contains("tpm") {
            let checks_fixed_tpm = body_l.contains("fixedtpm") || body_l.contains("fixed_tpm");
            let checks_fixed_parent = body_l.contains("fixedparent") || body_l.contains("fixed_parent");
            let checks_sensitive = body_l.contains("sensitivedataorigin") || body_l.contains("sensitive_data_origin");
            let checks_restricted = body_l.contains("restricted");
            let has_pub_parse = body_l.contains("pubarea") || body_l.contains("decodepublic");

            if has_pub_parse && (!checks_fixed_tpm || !checks_fixed_parent || !checks_sensitive) {
                let mut missing_attrs = Vec::new();
                if !checks_fixed_tpm { missing_attrs.push("FixedTPM"); }
                if !checks_fixed_parent { missing_attrs.push("FixedParent"); }
                if !checks_sensitive { missing_attrs.push("SensitiveDataOrigin"); }
                if !checks_restricted { missing_attrs.push("Restricted"); }
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "unbound_subproof".into(),
                    severity: Severity::Critical,
                    confidence: 0.88,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: f.start_line,
                    end_line: f.end_line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "TPM verifier `{}` parses pubArea/TPM public key without checking hardware residency attributes {:?}",
                        f.full_symbol, missing_attrs
                    ),
                    evidence: json!({
                        "subproof_kind": "tpm_key_attributes",
                        "missing_tpm_attributes": missing_attrs,
                    }),
                    z3_obligations: vec![],
                });
            }
        }

        // Pattern 3B: OCSP verification without SerialNumber / CertID binding
        if (name_l.contains("ocsp") || name_l.contains("revocation"))
            && (body_l.contains("parseresponse") || body_l.contains("ocsp.response"))
            && !body_l.contains("serialnumber")
            && !body_l.contains("certid")
            && !body_l.contains("serial_number")
        {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "unbound_subproof".into(),
                severity: Severity::Critical,
                confidence: 0.89,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "OCSP verifier `{}` parses/checks OCSP response without binding SerialNumber/CertID to subject certificate",
                    f.full_symbol
                ),
                evidence: json!({
                    "subproof_kind": "ocsp_certid_unbound",
                }),
                z3_obligations: vec![],
            });
        }

        // Pattern 3C: Self-issued / self-signed cert check comparing Subject == Issuer without CheckSignatureFrom
        if (body_l.contains("subject") && body_l.contains("issuer") && name_l.contains("self"))
            && !body_l.contains("checksignature")
            && !body_l.contains("verify_directly_issued_by")
        {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "unbound_subproof".into(),
                severity: Severity::High,
                confidence: 0.84,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Self-issued cert handler `{}` checks Subject/Issuer without cryptographic self-signature verification",
                    f.full_symbol
                ),
                evidence: json!({
                    "subproof_kind": "self_issued_no_pop",
                }),
                z3_obligations: vec![],
            });
        }

        // Pattern 3D: Attestation / x5c cert chain verification without checking certificate validity dates or revocation
        if (name_l.contains("attestation") || name_l.contains("x5c") || name_l.contains("certchain"))
            && body_l.contains("x5c")
            && !body_l.contains("notafter")
            && !body_l.contains("not_valid_after")
            && !body_l.contains("verify(")
            && !body_l.contains("validate_certificate_chain")
            && !body_l.contains("validatecertificatepath")
            && !body_l.contains("verify_x5c")
        {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "unbound_subproof".into(),
                severity: Severity::High,
                confidence: 0.72,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Attestation verifier `{}` handles `x5c` without visible chain/expiry validation",
                    f.full_symbol
                ),
                evidence: json!({
                    "subproof_kind": "x5c_missing_chain_check",
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// 4. Split-Predicate Dispatch (Non-Complementary Multi-Branch Guards + Z3)
// =============================================================================

fn analyze_split_predicate(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if crate::is_frontend_ui_file(&f.file) || !is_security_entry(&f.name) || f.if_branches.len() < 2 {
            continue;
        }
        // Skip eBPF C verifier packet-bounds checks (`data_end`)
        if matches!(f.language, SourceLang::C | SourceLang::Cpp)
            && f.body_text.contains("data_end")
        {
            continue;
        }
        // Look for two separate independent (non-else-if) `if` branches in the same function
        // that branch on version/mode/format predicates; emit the raw branch conditions so Z3
        // checks shared-variable satisfiability and prunes UNSAT logical complements.
        let mode_branches: Vec<_> = f
            .if_branches
            .iter()
            .filter(|b| {
                let body_compact = b
                    .body
                    .trim()
                    .trim_matches(|c| matches!(c, '{' | '}' | '\n' | '\r' | ' ' | '\t'));
                let body_l = body_compact.to_ascii_lowercase();
                let is_memo_early_return = body_compact == "return"
                    && (b.condition.contains("_validated") || b.condition.contains("_initialized"));
                // Exclude sequential fail-closed validation guards (`if !has_x() { return Err(...) }`
                // or custom Go error helpers like `return "", missingFieldError(...)`)
                // where `!a && !b` represents the valid happy path rather than a dispatch dead zone.
                let is_fail_closed_guard =
                    crate::dataflow::is_fail_closed_branch_body(&b.body, f.language);
                // Exclude bitwise flag masks (e.g. `(flags & FLAG_MASK)`).
                let is_bitmask = b.condition.contains(" & ") && !b.condition.contains(" && ");
                // Exclude pure `if cond { val } else { default }` value-defaulting expressions.
                let is_default_expr = body_l.contains(" else ") && !body_l.contains("return ");
                !b.is_else_if
                    && !is_fail_closed_guard
                    && !is_bitmask
                    && !is_default_expr
                    && !is_memo_early_return
                    && is_mode_or_version_predicate(&b.condition)
            })
            .collect();

        if mode_branches.len() < 2 {
            continue;
        }

        'pair_search: for i in 0..mode_branches.len() {
            for j in (i + 1)..mode_branches.len() {
                let a = mode_branches[i];
                let b = mode_branches[j];
                let na = normalize_pred(&a.condition);
                let nb = normalize_pred(&b.condition);
                if na == nb || na == format!("!{nb}") || nb == format!("!{na}") {
                    continue;
                }
                // Require at least one branch to invoke an actual call/action (not pure assignment/exit)
                let has_action_call = a.body.contains('(') || b.body.contains('(');
                if !has_action_call {
                    continue;
                }
                let var_a = sanitize_z3_var(&pred_base_atom(&na));
                let var_b = sanitize_z3_var(&pred_base_atom(&nb));
                let vars_a = crate::defuse::extract_condition_vars(&a.condition, "");
                let vars_b = crate::defuse::extract_condition_vars(&b.condition, "");
                let shares_subject = var_a == var_b || vars_a.iter().any(|v| vars_b.contains(v));
                if !shares_subject {
                    continue;
                }
                // Skip if a trailing fail-closed `else { return Err(...) }` / `else: raise` catch-all
                // closes the dispatch immediately after branch `b` (eliminates false dead-zone witnesses).
                let rel_after_b = b.line.saturating_sub(f.start_line);
                let tail_text: String = f
                    .body_text
                    .lines()
                    .skip(rel_after_b)
                    .collect::<Vec<_>>()
                    .join("\n");
                let tail_l = tail_text.to_ascii_lowercase();
                let has_fail_closed_catchall = (tail_l.contains("else {")
                    || tail_l.contains("else:")
                    || tail_l.contains("else\n"))
                    && (tail_l.contains("return err(")
                        || tail_l.contains("raise valueerror")
                        || tail_l.contains("raise runtimeerror")
                        || tail_l.contains("raise httpexception")
                        || tail_l.contains("throw new "));
                if has_fail_closed_catchall {
                    continue;
                }
                let branch_vars = crate::defuse::extract_condition_vars(&a.condition, &b.condition);
                let skip_z3 = a.in_loop
                    || b.in_loop
                    || crate::defuse::has_state_mutation_or_mutating_call_between(
                        f,
                        a.line,
                        b.line,
                        &branch_vars,
                    );
                let z3_obs = if skip_z3 {
                    vec![]
                } else {
                    vec![Z3Obligation {
                        kind: "split_predicate_dead_zone".into(),
                        vars: vec![var_a, var_b],
                        branch_a: Some(a.condition.trim().to_string()),
                        branch_b: Some(b.condition.trim().to_string()),
                        note: "Check whether !(branch_a) && !(branch_b) is satisfiable over shared variables (UNSAT complements are pruned)".into(),
                    }]
                };
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "split_predicate".into(),
                    severity: Severity::Medium,
                    confidence: 0.65,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: a.line,
                    end_line: b.line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Candidate split-predicate dispatch in `{}`: `{}` (L{}) vs `{}` (L{}) may leave a dead zone or overlap",
                        f.full_symbol, a.condition, a.line, b.condition, b.line
                    ),
                    evidence: json!({
                        "branch_a_line": a.line,
                        "branch_a_cond": a.condition,
                        "branch_b_line": b.line,
                        "branch_b_cond": b.condition,
                        "in_loop": a.in_loop || b.in_loop,
                    }),
                    z3_obligations: z3_obs,
                });
                break 'pair_search;
            }
        }
    }
}

fn is_mode_or_version_predicate(cond: &str) -> bool {
    let l = cond.to_ascii_lowercase();
    const HINTS: &[&str] = &[
        "v1", "v2", "v3", "is_v", "legacy", "compat", "version", "mode", "protocol",
    ];
    HINTS.iter().any(|h| l.contains(h))
}

fn normalize_pred(s: &str) -> String {
    s.trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .replace("not ", "!")
        .trim()
        .to_string()
}

fn pred_base_atom(s: &str) -> String {
    s.trim_start_matches('!').trim().to_string()
}

fn sanitize_z3_var(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "pred".into()
    } else if trimmed.chars().next().unwrap().is_ascii_digit() {
        format!("p_{trimmed}")
    } else {
        trimmed.chars().take(64).collect()
    }
}

// =============================================================================
// 5. Wrapper-Blind Concrete Type Assertions
// =============================================================================

fn analyze_wrapper_type_assert(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !is_security_entry(&f.name) {
            continue;
        }
        for ta in &f.type_assertions {
            // Focus on pointer/class type assertions on verifier/key/cert/token interfaces
            let target_l = ta.target_var.to_ascii_lowercase();
            let type_l = ta.asserted_type.to_ascii_lowercase();
            let is_error_or_exc = type_l.ends_with("error") || type_l.ends_with("exception");
            let is_sec_type = !is_error_or_exc
                && (type_l.contains("verifier")
                    || type_l.contains("signer")
                    || type_l.contains("key")
                    || type_l.contains("ed25519")
                    || type_l.contains("ecdsa")
                    || type_l.contains("rsa")
                    || type_l.contains("cert")
                    || type_l.contains("token")
                    || type_l.contains("attestation")
                    || type_l.contains("credential"));
            let is_concrete_ptr = ta.asserted_type.starts_with('*') || f.language == SourceLang::Python;
            // Suppress idiomatic `jwt.ParseWithClaims(..., &MyClaims{}, ...)` followed by `token.Claims.(*MyClaims)`
            let is_jwt_parse_with_claims = f.language == SourceLang::Go
                && target_l.contains("claims")
                && f.body_text.contains("ParseWithClaims(");
            // Suppress standard Go `crypto.PublicKey`/`crypto.PrivateKey` key-format parsing helpers
            // (asserting on `any`/`crypto.PublicKey` rather than wrapped verifier interfaces).
            let is_go_crypto_key_parse = f.language == SourceLang::Go
                && (ta.asserted_type.ends_with(".PublicKey")
                    || ta.asserted_type.ends_with(".PrivateKey")
                    || ta.asserted_type.starts_with("*jwt.SigningMethod"))
                && !target_l.contains("verifier")
                && (!target_l.contains("signer") || target_l.ends_with(".public()"));
            // Suppress Go admission object casts (`GetObject().(`)
            let is_k8s_obj_cast = f.language == SourceLang::Go
                && (ta.expr.contains("GetObject().(") || ta.expr.contains("GetOldObject().("));
            if is_sec_type
                && is_concrete_ptr
                && !target_l.is_empty()
                && !is_jwt_parse_with_claims
                && !is_go_crypto_key_parse
                && !is_k8s_obj_cast
            {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "wrapper_type_assert".into(),
                    severity: Severity::High,
                    confidence: 0.84,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: ta.line,
                    end_line: ta.line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Wrapper-blind concrete type check `{}` in `{}` can become silent dead code behind interface wrappers",
                        ta.expr, f.full_symbol
                    ),
                    evidence: json!({
                        "expr": ta.expr,
                        "target_var": ta.target_var,
                        "asserted_type": ta.asserted_type,
                    }),
                    z3_obligations: vec![],
                });
            }
        }
    }
}

// =============================================================================
// 6. Loop-Carry Fail-Open Fallbacks
// =============================================================================

fn analyze_loop_fallback(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !is_security_entry(&f.name) && !f.name.to_ascii_lowercase().contains("retry") {
            continue;
        }
        for lp in &f.loops {
            if !lp.has_continue {
                continue;
            }
            // Find the code AFTER the loop inside this function (relative to body_start_line)
            let body_lines: Vec<&str> = f.body_text.lines().collect();
            let rel_end = lp.end_line.saturating_sub(f.body_start_line);
            if rel_end >= body_lines.len() {
                continue;
            }
            let after_loop = body_lines[rel_end..].join("\n");
            let after_l = after_loop.to_ascii_lowercase();

            for var in &lp.assigned_vars {
                let vl = var.to_ascii_lowercase();
                let is_result_var = vl.contains("res")
                    || vl.contains("resp")
                    || vl.contains("cert")
                    || vl.contains("token")
                    || vl.contains("key")
                    || vl.contains("sig")
                    || vl.contains("att");
                if !is_result_var || lp.cleared_before_continue.contains(var) {
                    continue;
                }
                let checked_non_nil = after_loop.contains(&format!("{var} != nil"))
                    || after_loop.contains(&format!("{var} is not None"))
                    || after_loop.contains(&format!("{var} !== null"))
                    || after_loop.contains(&format!("{var} != null"));
                if checked_non_nil && (after_l.contains("= nil") || after_l.contains("success") || after_l.contains("return")) {
                    out.push(SeamCandidate {
                        id: String::new(),
                        generator: "loop_fallback".into(),
                        severity: Severity::Critical,
                        confidence: 0.90,
                        language: f.language.as_str().into(),
                        file: f.file.clone(),
                        line: lp.line,
                        end_line: f.end_line,
                        symbol: f.full_symbol.clone(),
                        title: format!(
                            "Loop-carry fail-open fallback in `{}`: `{var}` is assigned in loop with `continue`, never cleared, and checked non-nil after loop",
                            f.full_symbol
                        ),
                        evidence: json!({
                            "loop_var": var,
                            "loop_start_line": lp.line,
                            "loop_end_line": lp.end_line,
                        }),
                        z3_obligations: vec![],
                    });
                }
            }
        }
    }
}

// =============================================================================
// 7. Zero-Value / Empty-Input Fail-Open Guards
// =============================================================================

fn analyze_zero_value_fail_open(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !is_security_entry(&f.name) && !f.name.to_ascii_lowercase().contains("init") && !f.name.to_ascii_lowercase().contains("client") {
            continue;
        }
        // 7A. Guard skipping allowlist/domain/issuer/audience/origin enforcement on empty string or empty slice
        for br in &f.if_branches {
            let c = br.condition.trim();
            let cl = c.to_ascii_lowercase();
            let body_l = br.body.to_ascii_lowercase();

            // Go/TS: `if p.Email != "" && len(o.Domains) > 0` or `if len(audience) > 0`
            let skips_on_empty_email = (cl.contains("email != \"\"") || cl.contains("email !== \"\""))
                && (cl.contains("domain") || body_l.contains("domain") || body_l.contains("allow"));
            let is_outbound_request_param_builder = (c == "audience" || c == "audiences")
                && (body_l.contains("data[")
                    || body_l.contains("params[")
                    || body_l.contains("payload[")
                    || body_l.contains("body["))
                && !body_l.contains("jwt")
                && !body_l.contains("decode")
                && !body_l.contains("verify")
                && !body_l.contains("assert")
                && !body_l.contains("raise")
                && !body_l.contains("throw");

            let skips_on_empty_sec_param = matches!(f.language, SourceLang::Python | SourceLang::TypeScript)
                && (c == "issuer"
                    || c == "expected_origin"
                    || c == "expectedOrigin"
                    || c == "audience"
                    || c == "audiences")
                && !br.has_else
                && !is_outbound_request_param_builder;
            let skips_on_empty_aud = (cl.contains("len(audience) > 0") || cl.contains("len(audiences) > 0") || cl.contains("audience.length > 0"))
                && !br.has_else;

            // Numeric zero-sentinel skip on expiry/TTL/limit enforcement (`if ttl > 0 { check_exp... }`)
            let skips_on_zero_bound = !br.has_else
                && (cl.contains("ttl > 0")
                    || cl.contains("exp > 0")
                    || cl.contains("expires > 0")
                    || cl.contains("max_age > 0")
                    || cl.contains("maxage > 0")
                    || cl.contains("rate_limit > 0")
                    || cl.contains("ratelimit > 0"))
                && (body_l.contains("expir")
                    || body_l.contains("now")
                    || body_l.contains("exceed")
                    || body_l.contains("limit")
                    || body_l.contains("err")
                    || body_l.contains("reject")
                    || body_l.contains("deny"));

            if skips_on_empty_email || skips_on_empty_sec_param || skips_on_empty_aud || skips_on_zero_bound {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "zero_value_fail_open".into(),
                    severity: Severity::High,
                    confidence: if skips_on_zero_bound { 0.72 } else { 0.80 },
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: br.line,
                    end_line: br.line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Empty/zero-value fail-open guard `if {}` in `{}` skips security check when input is empty or zero",
                        c, f.full_symbol
                    ),
                    evidence: json!({
                        "condition": c,
                        "has_else": br.has_else,
                        "numeric_zero_skip": skips_on_zero_bound,
                    }),
                    z3_obligations: vec![],
                });
            }
        }

        // 7B. Go x509.VerifyOptions with Roots: nil or returning nil *x509.CertPool without error
        if f.language == SourceLang::Go {
            let has_nil_roots = f.body_text.contains("x509.VerifyOptions")
                && f.body_text.lines().any(|line| {
                    let trimmed = line.trim();
                    trimmed
                        .strip_prefix("Roots:")
                        .map(|rest| rest.trim().trim_end_matches(',') == "nil")
                        .unwrap_or(false)
                });
            if has_nil_roots {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "zero_value_fail_open".into(),
                    severity: Severity::High,
                    confidence: 0.86,
                    language: "go".into(),
                    file: f.file.clone(),
                    line: f.start_line,
                    end_line: f.end_line,
                    symbol: f.full_symbol.clone(),
                    title: format!("`{}` uses `x509.VerifyOptions` with `Roots: nil` (falls back to OS system trust store)", f.full_symbol),
                    evidence: json!({ "pattern": "x509_nil_roots" }),
                    z3_obligations: vec![],
                });
            }
            if f.param_sig.contains("CertPool") || f.body_text.contains("x509.NewCertPool") {
                if f.body_text.contains("return nil, nil") && (f.body_text.contains("len(") && f.body_text.contains("== 0")) {
                    out.push(SeamCandidate {
                        id: String::new(),
                        generator: "zero_value_fail_open".into(),
                        severity: Severity::High,
                        confidence: 0.85,
                        language: "go".into(),
                        file: f.file.clone(),
                        line: f.start_line,
                        end_line: f.end_line,
                        symbol: f.full_symbol.clone(),
                        title: format!("`{}` returns `(nil, nil)` for empty CertPool (may trigger OS system root fallback in x509.Verify)", f.full_symbol),
                        evidence: json!({ "pattern": "empty_certpool_nil_nil" }),
                        z3_obligations: vec![],
                    });
                }
            }
        }
    }
}

// =============================================================================
// 8. Key / Token Field-Aliasing (Projecting Raw Fields Without Type/Alg Checks)
// =============================================================================

fn analyze_key_field_aliasing(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let name_l = f.name.to_ascii_lowercase();
        let body_l = f.body_text.to_ascii_lowercase();
        let is_key_helper = name_l.contains("cose")
            || name_l.contains("pkcs")
            || name_l.contains("u2f")
            || name_l.contains("pubkey")
            || name_l.contains("publickey")
            || name_l.contains("jwk");
        if !is_key_helper {
            continue;
        }
        // Pattern: projects raw x/y (-2/-3) coordinates from a COSE/key map without checking kty/crv/alg discriminator
        let reads_xy = (body_l.contains("[-2]") && body_l.contains("[-3]"))
            || (body_l.contains(".get(-2)") && body_l.contains(".get(-3)"))
            || (body_l.contains("0x04") && body_l.contains(".x") && body_l.contains(".y"));
        if !reads_xy {
            continue;
        }
        let checks_kty = body_l.contains("kty") || body_l.contains("ec2") || body_l.contains("keytype");
        let checks_crv = body_l.contains("crv") || body_l.contains("curve") || body_l.contains("p256") || body_l.contains("p_256");
        let checks_len = body_l.contains("length !== 32") || body_l.contains("length != 32") || body_l.contains("len(x) != 32") || body_l.contains("== 32");
        if !checks_kty || !checks_crv {
            let mut missing = Vec::new();
            if !checks_kty { missing.push("kty"); }
            if !checks_crv { missing.push("crv"); }
            if !checks_len { missing.push("coord_len_32"); }
            // Check if the parameter signature uses a typed public-JWK/EC key struct rather than a raw map/any.
            let sig_l = f.param_sig.to_ascii_lowercase();
            let is_raw_map_param = sig_l.contains("map")
                || sig_l.contains("record<")
                || sig_l.contains("any")
                || sig_l.contains("unknown")
                || sig_l.contains("dict")
                || sig_l.contains("interface{}")
                || sig_l.contains("object")
                || !sig_l.contains(':');
            let has_typed_public_jwk_param = !is_raw_map_param
                && (sig_l.contains("publicjwk") || sig_l.contains("ecpublickey") || sig_l.contains("jwk"));
            let (sev, conf) = if has_typed_public_jwk_param {
                (Severity::Medium, 0.55)
            } else {
                (Severity::Critical, 0.91)
            };
            out.push(SeamCandidate {
                id: String::new(),
                generator: "key_field_aliasing".into(),
                severity: sev,
                confidence: conf,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Key converter `{}` projects raw (x, y) fields without validating discriminator(s) {:?} (COSE/JWK key-type aliasing risk)",
                    f.full_symbol, missing
                ),
                evidence: json!({
                    "missing_discriminators": missing,
                    "pattern": "cose_xy_projection_without_kty_crv",
                    "typed_param_schema": has_typed_public_jwk_param,
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// 9. Cache-Key Omission & Unescaped Cache-Key Construction
// =============================================================================

fn analyze_cache_key_omission(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        // 9A. Unescaped delimiter concatenation fed into an explicit cache or memoization lookup
        let uses_builder_sep = (body.contains("WriteString(")
            && (body.contains("WriteString(\"-\")")
                || body.contains("WriteString(\":\")")
                || body.contains("WriteByte(0)")))
            || ((body_l.contains("cachekey") || body_l.contains("cache_key"))
                && (body.contains(" + \"-\" + ") || body.contains(" + \":\" + ")));
        let feeds_cache_or_memo = body_l.contains("cache") || body_l.contains("memo");
        let has_escaping_or_len_prefix = body_l.contains("escape")
            || body_l.contains("quote")
            || body_l.contains("marshal")
            || body_l.contains("sha256")
            || body_l.contains("strconv.itoa")
            || body_l.contains("binary.")
            || body_l.contains("tlv")
            || body.contains("EncodeKey(");
        if uses_builder_sep && feeds_cache_or_memo && !has_escaping_or_len_prefix {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "cache_key_omission".into(),
                severity: Severity::High,
                confidence: 0.78,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "`{}` builds cache/lookup key via unescaped delimiter concatenation (cross-query cache-key collision risk)",
                    f.full_symbol
                ),
                evidence: json!({
                    "pattern": "unescaped_delimited_cache_key",
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// 10. Broken Merge / Sort Comparator (Violates Equality=0 or Irreflexivity)
// =============================================================================

fn analyze_broken_merge_comparator(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let body = &f.body_text;

        // 10A. 3-way merge/dedup comparator returning -1 and 1 without ever returning 0 or delegating Compare
        let delegates_compare = body.contains(".Compare(")
            || body.contains("cmp.Compare(")
            || body.contains("return (int)(")
            || body.contains("return int(")
            || body.lines().any(|l| {
                let t = l.trim();
                t.starts_with("return ") && t.contains("Compare") && t.contains('(')
            });
        let has_binary_comparator = f.params.len() >= 2 || body.contains("func(");
        if has_binary_comparator
            && (body.contains("Merge(") || body.contains("Dedupe(") || body.contains("Compare"))
            && body.contains("return -1")
            && body.contains("return 1")
            && !body.contains("return 0")
            && !delegates_compare
        {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "broken_merge_comparator".into(),
                severity: Severity::Critical,
                confidence: 0.93,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "`{}` passes a 3-way merge/compare function returning -1 and 1 but never 0 (breaks deduplication & set-difference)",
                    f.full_symbol
                ),
                evidence: json!({
                    "pattern": "three_way_comparator_missing_zero",
                }),
                z3_obligations: vec![],
            });
        }

        // 10B. sort.Interface `Less(i, j int) bool` ending with `return true` (violates irreflexivity Less(x,x)==false)
        if f.name == "Less" && f.language == SourceLang::Go {
            let trimmed_lines: Vec<&str> = body
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("//") && *l != "}")
                .collect();
            if trimmed_lines.last().copied() == Some("return true") {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "broken_merge_comparator".into(),
                    severity: Severity::High,
                    confidence: 0.88,
                    language: "go".into(),
                    file: f.file.clone(),
                    line: f.start_line,
                    end_line: f.end_line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "`{}` ends in `return true`, violating strict weak ordering (`Less(x, x)` must be `false`)",
                        f.full_symbol
                    ),
                    evidence: json!({
                        "pattern": "sort_less_returns_true_on_equal",
                    }),
                    z3_obligations: vec![],
                });
            }
        }
    }
}

// =============================================================================
// 11. Dropped Security Flag / Discarded Validator Callback Error
// =============================================================================

fn analyze_dropped_security_flag_return(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    // 11A. `_ = <x>.Iter(func(...) error { ... return errors.New(...) })` discarding validation error
    for f in funcs {
        let body = &f.body_text;
        let discards_iter = body.contains("_ = ")
            && (body.contains(".Iter(") || body.contains(".Walk(") || body.contains(".ForEach("));
        let callback_returns_err = body.contains("errors.New(") || body.contains("fmt.Errorf(");
        if discards_iter && callback_returns_err {
            // Confirm `_ = ` actually precedes `.Iter(` / `.Walk(` / `.ForEach(` on the same line
            let has_discard_line = body.lines().any(|line| {
                let l = line.trim();
                l.starts_with("_ = ")
                    && (l.contains(".Iter(") || l.contains(".Walk(") || l.contains(".ForEach("))
            });
            if has_discard_line {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "dropped_security_flag_return".into(),
                    severity: Severity::High,
                    confidence: 0.85,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: f.start_line,
                    end_line: f.end_line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "`{}` explicitly discards error returned by iterator/validator callback (`_ = ...Iter(...)`)",
                        f.full_symbol
                    ),
                    evidence: json!({
                        "pattern": "discarded_iter_callback_error",
                    }),
                    z3_obligations: vec![],
                });
            }
        }
    }
}
