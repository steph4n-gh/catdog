//! Intra-function Def-Use Dataflow Analysis for CatDog Cartographer.
//!
//! Provides multi-language (Go, Rust, Python, TypeScript/JavaScript, C, C++, Java)
//! local variable definition, transitive alias/source propagation, mutation/mutating-call
//! tracking, non-negative clamp detection, logging-only header flow classification,
//! and pre-to-post canonicalization connectivity queries over `FunctionIR`.

use crate::dataflow::{contains_ident_token, is_fail_closed_branch_body};
use crate::parser::{has_state_mutation_between, CallSite, FunctionIR, SourceLang};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VarSourceKind {
    HeaderInput,
    PathInput,
    ArchiveEntry,
    ContentLength,
    SecretOrKey,
    Canonicalized,
    Validated,
    Other,
}

#[derive(Debug, Clone)]
pub struct VarBinding {
    pub name: String,
    pub line: usize,
    pub rhs: String,
    pub sources: BTreeSet<VarSourceKind>,
    pub aliases: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionDefUse {
    /// All local definitions and reassignments in source order
    pub bindings: Vec<VarBinding>,
    /// Aggregated def-use summary per variable name
    pub vars: BTreeMap<String, VarBinding>,
    /// All lines where a variable is assigned or reassigned (exact var name -> lines)
    pub write_lines: BTreeMap<String, BTreeSet<usize>>,
    /// All lines where a variable is mutated (reassignment, field write, `&var`/`&mut var`, mutating call)
    pub mutation_lines: BTreeMap<String, BTreeSet<usize>>,
    /// All lines where a variable is referenced/read (excluding pure LHS declarations)
    pub use_lines: BTreeMap<String, BTreeSet<usize>>,
    /// Lines where a content-length variable or expression was clamped/validated non-negative (lowercase key -> lines)
    pub non_neg_clamped_lines: BTreeMap<String, BTreeSet<usize>>,
    /// Request path field origins per variable (e.g. `"r::req_path"`)
    pub path_field_origins: BTreeMap<String, BTreeSet<String>>,
    /// Variable names derived directly or transitively from forwarded/client-IP headers
    pub forwarded_header_vars: BTreeSet<String>,
    /// Lines where forwarded/client-IP headers are read directly
    pub forwarded_header_read_lines: BTreeSet<usize>,
}

impl FunctionDefUse {
    pub fn analyze(f: &FunctionIR) -> Self {
        let mut du = Self::default();
        du.seed_from_params(f);
        du.collect_body_defuse(f);
        du.collect_branch_clamps(f);
        du.propagate_aliases_and_sources();
        du.collect_call_site_mutations(f);
        du
    }

    pub fn binding(&self, name: &str) -> Option<&VarBinding> {
        self.vars.get(name)
    }

    pub fn has_source(&self, name: &str, kind: VarSourceKind) -> bool {
        self.vars
            .get(name)
            .map(|b| b.sources.contains(&kind))
            .unwrap_or(false)
    }

    pub fn has_source_before(&self, name: &str, kind: VarSourceKind, line: usize) -> bool {
        self.bindings
            .iter()
            .any(|b| b.name == name && b.line < line && b.sources.contains(&kind))
    }

    pub fn vars_with_source(&self, kind: VarSourceKind) -> BTreeSet<String> {
        self.vars
            .iter()
            .filter(|(_, b)| b.sources.contains(&kind))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Returns the undirected connected component of variable names linked via alias edges
    /// (including `name`, upstream origins, and downstream derivatives).
    pub fn transitive_aliases(&self, name: &str) -> BTreeSet<String> {
        let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (k, b) in &self.vars {
            for a in &b.aliases {
                adj.entry(k.as_str()).or_default().insert(a.as_str());
                adj.entry(a.as_str()).or_default().insert(k.as_str());
            }
        }
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        visited.insert(name.to_string());
        q.push_back(name.to_string());
        while let Some(cur) = q.pop_front() {
            if let Some(neighbors) = adj.get(cur.as_str()) {
                for &nxt in neighbors {
                    if visited.insert(nxt.to_string()) {
                        q.push_back(nxt.to_string());
                    }
                }
            }
        }
        visited
    }

    pub fn are_connected(&self, a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        self.transitive_aliases(a).contains(b)
    }

    fn seed_from_params(&mut self, f: &FunctionIR) {
        let param_types = parse_param_types(&f.param_sig, f.language);
        for p in &f.params {
            if p.is_empty() || p == "_" {
                continue;
            }
            let pl = p.to_ascii_lowercase();
            let ty_l = param_types
                .get(p)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let mut sources = BTreeSet::new();
            if pl.contains("xff")
                || pl.contains("forwarded")
                || pl.contains("real_ip")
                || pl.contains("realip")
                || pl.contains("client_ip")
                || pl.contains("clientip")
                || ty_l.contains("header")
            {
                sources.insert(VarSourceKind::HeaderInput);
            }
            if pl.contains("rawpath")
                || pl.contains("raw_path")
                || pl.contains("rawuri")
                || pl.contains("raw_uri")
                || pl == "path"
                || pl.ends_with("_path")
                || pl.ends_with("path")
                || pl == "uri"
                || pl.ends_with("_uri")
                || pl == "pathname"
            {
                sources.insert(VarSourceKind::PathInput);
            }
            if pl.contains("content_length")
                || pl.contains("contentlength")
                || pl == "content_len"
            {
                sources.insert(VarSourceKind::ContentLength);
            }
            if pl.contains("entry")
                || pl.contains("member")
                || pl == "hdr"
                || ty_l.contains("tar")
                || ty_l.contains("zip")
            {
                sources.insert(VarSourceKind::ArchiveEntry);
            }
            if pl.contains("secret")
                || pl.contains("hmac_key")
                || pl.contains("hmackey")
                || pl.contains("signing_key")
                || pl.contains("api_key")
                || pl == "key"
            {
                sources.insert(VarSourceKind::SecretOrKey);
            }
            if sources.is_empty() {
                sources.insert(VarSourceKind::Other);
            }
            let binding = VarBinding {
                name: p.clone(),
                line: f.start_line,
                rhs: format!("param:{p}"),
                sources,
                aliases: BTreeSet::new(),
            };
            self.vars.insert(p.clone(), binding.clone());
            self.bindings.push(binding);
        }
    }

    fn collect_body_defuse(&mut self, f: &FunctionIR) {
        let mut declared: BTreeSet<String> = self.vars.keys().cloned().collect();

        for (idx, raw_line) in f.body_text.lines().enumerate() {
            let line_no = f.body_start_line + idx;
            let code = strip_line_comment(raw_line, f.language).trim();
            if code.is_empty() {
                continue;
            }

            if is_forwarded_header_expr(code) {
                self.forwarded_header_read_lines.insert(line_no);
            }

            let stmts = parse_statement_assignments(code, f.language);
            if stmts.is_empty() {
                for tok in extract_ident_tokens(code) {
                    self.use_lines.entry(tok).or_default().insert(line_no);
                }
                continue;
            }

            let mut lhs_simple_names: BTreeSet<String> = BTreeSet::new();

            for (lhs_raw, rhs_raw, is_compound) in stmts {
                // Record RHS identifier uses (and LHS for compound assignments like `x += 1` or `x++`)
                for tok in extract_ident_tokens(&rhs_raw) {
                    self.use_lines.entry(tok).or_default().insert(line_no);
                }
                if is_compound {
                    for tok in extract_ident_tokens(&lhs_raw) {
                        self.use_lines.entry(tok).or_default().insert(line_no);
                    }
                }

                let lhs_entries = extract_lhs_vars(&lhs_raw, f.language);
                let rhs_sources = classify_rhs_sources(&rhs_raw);
                let rhs_origins = extract_path_field_origins(&rhs_raw);
                let rhs_is_fwd = is_forwarded_header_expr(&rhs_raw);
                let rhs_is_clamp = is_non_neg_clamp_rhs(&rhs_raw);
                let rhs_is_nonneg_lit = is_non_neg_literal(&rhs_raw);

                for (slot_idx, (lhs_name, field_root)) in lhs_entries.into_iter().enumerate() {
                    if let Some(root) = field_root {
                        // Field or index mutation (e.g. `rule.Effect = "deny"`, `r.ContentLength = 0`)
                        self.write_lines.entry(root.clone()).or_default().insert(line_no);
                        self.mutation_lines.entry(root).or_default().insert(line_no);
                        let lhs_norm = lhs_name.trim().to_ascii_lowercase();
                        self.write_lines
                            .entry(lhs_norm.clone())
                            .or_default()
                            .insert(line_no);
                        if rhs_is_clamp || rhs_is_nonneg_lit {
                            self.non_neg_clamped_lines
                                .entry(lhs_norm)
                                .or_default()
                                .insert(line_no);
                        }
                        continue;
                    }

                    if lhs_name == "_" || lhs_name.is_empty() {
                        continue;
                    }
                    lhs_simple_names.insert(lhs_name.clone());

                    let is_reassignment = !declared.insert(lhs_name.clone()) || is_compound;
                    self.write_lines
                        .entry(lhs_name.clone())
                        .or_default()
                        .insert(line_no);
                    if is_reassignment {
                        self.mutation_lines
                            .entry(lhs_name.clone())
                            .or_default()
                            .insert(line_no);
                    }

                    // For multi-LHS like `clean, err := url.PathUnescape(raw)`, avoid propagating
                    // primary value sources onto secondary error/ok slots.
                    let is_aux_slot = slot_idx > 0
                        && matches!(
                            lhs_name.to_ascii_lowercase().as_str(),
                            "err" | "error" | "ok" | "exists" | "found"
                        );

                    let mut sources = if is_aux_slot {
                        let mut s = BTreeSet::new();
                        s.insert(VarSourceKind::Other);
                        s
                    } else {
                        rhs_sources.clone()
                    };

                    if !is_aux_slot && (rhs_is_clamp || rhs_is_nonneg_lit) {
                        if rhs_is_clamp {
                            sources.insert(VarSourceKind::Validated);
                        }
                        self.non_neg_clamped_lines
                            .entry(lhs_name.to_ascii_lowercase())
                            .or_default()
                            .insert(line_no);
                    }

                    if !is_aux_slot && rhs_is_fwd {
                        self.forwarded_header_vars.insert(lhs_name.clone());
                        sources.insert(VarSourceKind::HeaderInput);
                    }

                    if !is_aux_slot && !rhs_origins.is_empty() {
                        self.path_field_origins
                            .entry(lhs_name.clone())
                            .or_default()
                            .extend(rhs_origins.iter().cloned());
                    }

                    if sources.len() > 1 {
                        sources.remove(&VarSourceKind::Other);
                    }

                    let binding = VarBinding {
                        name: lhs_name.clone(),
                        line: line_no,
                        rhs: rhs_raw.clone(),
                        sources: sources.clone(),
                        aliases: BTreeSet::new(),
                    };
                    self.bindings.push(binding.clone());
                    self.vars
                        .entry(lhs_name)
                        .and_modify(|existing| {
                            existing.line = line_no;
                            existing.rhs = rhs_raw.clone();
                            existing.sources.extend(sources.iter().copied());
                            if existing.sources.len() > 1 {
                                existing.sources.remove(&VarSourceKind::Other);
                            }
                        })
                        .or_insert(binding);
                }
            }

            // If this line was an inline `if ... { x = ... }` or `if x := ...; cond`,
            // also record uses from the condition part (including vars initialized before `;`).
            if code.starts_with("if ") || code.starts_with("if(") {
                let cond_slice = if let Some((_, after_semi)) = code.split_once(';') {
                    after_semi.split('{').next().unwrap_or(after_semi)
                } else {
                    code.split('{').next().unwrap_or(code)
                };
                for tok in extract_ident_tokens(cond_slice) {
                    if code.contains(';') || !lhs_simple_names.contains(&tok) {
                        self.use_lines.entry(tok).or_default().insert(line_no);
                    }
                }
            }
        }
    }

    fn collect_branch_clamps(&mut self, f: &FunctionIR) {
        for br in &f.if_branches {
            let Some(target) = extract_negative_check_target(&br.condition) else {
                continue;
            };
            let target_key = target.to_ascii_lowercase();
            let clamps_in_body = branch_body_clamps_non_neg(&br.body, &target)
                || br.has_return_or_err
                || is_fail_closed_branch_body(&br.body, f.language);
            if clamps_in_body {
                self.non_neg_clamped_lines
                    .entry(target_key.clone())
                    .or_default()
                    .insert(br.line);
                // Mark lines inside the clamping branch body that set `target = <non-neg>`
                // so they are treated as clamping writes rather than unclamped overwrites.
                for (offset, line) in br.body.lines().enumerate() {
                    let ln = br.line + offset;
                    let ll = line.to_ascii_lowercase();
                    if ll.contains(&target_key) && ll.contains('=') {
                        self.non_neg_clamped_lines
                            .entry(target_key.clone())
                            .or_default()
                            .insert(ln);
                    }
                }
                if let Some(b) = self.vars.get_mut(&target) {
                    b.sources.insert(VarSourceKind::Validated);
                    b.sources.remove(&VarSourceKind::Other);
                }
            }
        }
    }

    fn propagate_aliases_and_sources(&mut self) {
        let known_vars: Vec<String> = self.vars.keys().cloned().collect();

        // Fixed-point propagation across intra-function bindings (bounded to 8 rounds).
        for _ in 0..8 {
            let mut changed = false;

            for i in 0..self.bindings.len() {
                let b_name = self.bindings[i].name.clone();
                let b_rhs = self.bindings[i].rhs.clone();
                let b_line = self.bindings[i].line;
                if b_rhs.starts_with("param:") {
                    continue;
                }

                let mut added_aliases: BTreeSet<String> = BTreeSet::new();
                let mut added_sources: BTreeSet<VarSourceKind> = BTreeSet::new();
                let mut added_origins: BTreeSet<String> = BTreeSet::new();
                let mut is_fwd = false;
                let mut inherits_clamp = false;

                for other in &known_vars {
                    if other == &b_name || !contains_ident_token(&b_rhs, other) {
                        continue;
                    }
                    let Some(other_binding) = self.vars.get(other) else {
                        continue;
                    };
                    // Prevent container params (`r`, `req`, `ctx`, `self`) from creating false
                    // alias links between unrelated fields (`r.URL.Path` vs `r.Header.Get(...)`).
                    let other_is_scalar = other_binding
                        .sources
                        .iter()
                        .any(|s| *s != VarSourceKind::Other);
                    if !other_is_scalar && only_used_as_member_receiver(&b_rhs, other) {
                        continue;
                    }

                    added_aliases.insert(other.clone());
                    for a in &other_binding.aliases {
                        if a != &b_name {
                            added_aliases.insert(a.clone());
                        }
                    }
                    for &s in &other_binding.sources {
                        if s != VarSourceKind::Other {
                            // Do not propagate `Validated` across arbitrary ops unless direct copy/clamp
                            if s == VarSourceKind::Validated
                                && !is_direct_var_copy(&b_rhs, other)
                                && !is_non_neg_clamp_rhs(&b_rhs)
                            {
                                continue;
                            }
                            // Keep `Canonicalized` flow-sensitive so later canonicalization of `other`
                            // does not propagate backward onto an earlier alias binding.
                            if s == VarSourceKind::Canonicalized
                                && !self.has_source_before(
                                    other,
                                    VarSourceKind::Canonicalized,
                                    b_line.saturating_add(1),
                                )
                            {
                                continue;
                            }
                            added_sources.insert(s);
                        }
                    }
                    if let Some(origins) = self.path_field_origins.get(other) {
                        added_origins.extend(origins.iter().cloned());
                    }
                    if self.forwarded_header_vars.contains(other) {
                        is_fwd = true;
                    }
                    if is_direct_var_copy(&b_rhs, other)
                        && cl_var_clamped_before_internal(self, other, b_line)
                    {
                        inherits_clamp = true;
                    }
                }

                let b_mut = &mut self.bindings[i];
                for a in &added_aliases {
                    if b_mut.aliases.insert(a.clone()) {
                        changed = true;
                    }
                }
                for &s in &added_sources {
                    if b_mut.sources.insert(s) {
                        changed = true;
                    }
                }
                if b_mut.sources.len() > 1 {
                    b_mut.sources.remove(&VarSourceKind::Other);
                }

                if let Some(agg) = self.vars.get_mut(&b_name) {
                    for a in &added_aliases {
                        if agg.aliases.insert(a.clone()) {
                            changed = true;
                        }
                    }
                    for &s in &added_sources {
                        if agg.sources.insert(s) {
                            changed = true;
                        }
                    }
                    if agg.sources.len() > 1 {
                        agg.sources.remove(&VarSourceKind::Other);
                    }
                }

                if !added_origins.is_empty() {
                    let entry = self.path_field_origins.entry(b_name.clone()).or_default();
                    for o in added_origins {
                        if entry.insert(o) {
                            changed = true;
                        }
                    }
                }
                if is_fwd && self.forwarded_header_vars.insert(b_name.clone()) {
                    changed = true;
                }
                if inherits_clamp {
                    if self
                        .non_neg_clamped_lines
                        .entry(b_name.to_ascii_lowercase())
                        .or_default()
                        .insert(b_line)
                    {
                        changed = true;
                    }
                }
            }

            if !changed {
                break;
            }
        }
    }

    fn collect_call_site_mutations(&mut self, f: &FunctionIR) {
        let known_vars: Vec<String> = self.vars.keys().cloned().collect();
        for cs in &f.call_sites {
            for v in &known_vars {
                if passes_var_by_ref(&cs.args, v) {
                    self.mutation_lines
                        .entry(v.clone())
                        .or_default()
                        .insert(cs.line);
                    continue;
                }
                if is_mutating_callee_name(&cs.callee) {
                    let recv_hit = cs
                        .receiver
                        .as_deref()
                        .is_some_and(|r| receiver_matches_var(r, v));
                    let arg_hit = contains_ident_token(&cs.args, v);
                    if recv_hit || arg_hit {
                        self.mutation_lines
                            .entry(v.clone())
                            .or_default()
                            .insert(cs.line);
                    }
                }
            }
        }
    }
}

// =============================================================================
// Public Query Helpers
// =============================================================================

/// Extract root variable names and dotted field expressions referenced in two branch conditions
/// (ignoring string literals, keywords, and function/method names directly followed by `(`).
pub fn extract_condition_vars(cond_a: &str, cond_b: &str) -> Vec<String> {
    let mut vars = BTreeSet::new();
    for cond in [cond_a, cond_b] {
        let cleaned = strip_string_literals(cond).replace("->", ".");
        let bytes = cleaned.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                let chain = cleaned[start..i].trim_matches('.');
                let next_non_ws = cleaned[i..].trim_start().as_bytes().first().copied();
                let is_direct_call = next_non_ws == Some(b'(');
                if chain.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = chain.split('.').filter(|s| !s.is_empty()).collect();
                if parts.is_empty() {
                    continue;
                }
                let root = parts[0];
                if is_keyword_or_literal(root) {
                    continue;
                }
                if !is_direct_call {
                    vars.insert(root.to_string());
                    if parts.len() >= 2 {
                        vars.insert(parts.join("."));
                    }
                } else if parts.len() >= 2 {
                    // Method call like `rule.IsAllowed()`: root `rule` is a branch variable,
                    // while `IsAllowed` is the method name.
                    vars.insert(root.to_string());
                }
            } else {
                i += 1;
            }
        }
    }
    vars.into_iter().collect()
}

/// Extends `parser::has_state_mutation_between` to ALSO detect helper calls between `line_a` and `line_b`
/// that pass a branch variable (or alias) by pointer/mutable-ref (`&rule`, `&mut rule`) or invoke a
/// mutating helper/method on a branch variable (`refresh(rule)`, `rule.update()`, `rule.reset()`, `next(rule)`).
pub fn has_state_mutation_or_mutating_call_between(
    f: &FunctionIR,
    line_a: usize,
    line_b: usize,
    branch_vars: &[String],
) -> bool {
    if has_state_mutation_between(f, line_a, line_b) {
        return true;
    }
    if line_b <= line_a {
        return false;
    }

    let du = FunctionDefUse::analyze(f);
    let mut tracked = BTreeSet::new();
    for raw_v in branch_vars {
        let v = raw_v.trim();
        if v.is_empty() || is_keyword_or_literal(v) {
            continue;
        }
        tracked.insert(v.to_string());
        let root = v.split(['.', '-']).next().unwrap_or(v).trim();
        if !root.is_empty() && !is_keyword_or_literal(root) {
            tracked.insert(root.to_string());
            for alias in du.transitive_aliases(root) {
                if !is_keyword_or_literal(&alias) {
                    tracked.insert(alias);
                }
            }
        }
        for alias in du.transitive_aliases(v) {
            if !is_keyword_or_literal(&alias) {
                tracked.insert(alias);
            }
        }
    }

    if tracked.is_empty() {
        return false;
    }

    // 1. Check def-use recorded mutation lines strictly between line_a and line_b
    for v in &tracked {
        if let Some(lines) = du.mutation_lines.get(v) {
            if lines.iter().any(|&ln| ln > line_a && ln < line_b) {
                return true;
            }
        }
    }

    // 2. Check AST call sites strictly between line_a and line_b (plus Go/C++ if-init on line_b)
    let line_b_init = f
        .body_text
        .lines()
        .nth(line_b.saturating_sub(f.body_start_line))
        .and_then(|l| strip_line_comment(l, f.language).split_once(';'))
        .map(|(init, _)| init.to_string());

    for cs in &f.call_sites {
        let in_strict_range = cs.line > line_a && cs.line < line_b;
        let in_line_b_init = cs.line == line_b
            && line_b_init
                .as_deref()
                .is_some_and(|init| init.contains(&cs.callee));
        if !in_strict_range && !in_line_b_init {
            continue;
        }

        for v in &tracked {
            if passes_var_by_ref(&cs.args, v) {
                return true;
            }
            if is_mutating_callee_name(&cs.callee) {
                let recv_hit = cs
                    .receiver
                    .as_deref()
                    .is_some_and(|r| receiver_matches_var(r, v));
                let arg_hit = contains_ident_token(&cs.args, v);
                if recv_hit || arg_hit {
                    return true;
                }
            }
        }
    }

    // 3. Fallback line scan between line_a and line_b for macro/pointer-ref invocations
    for (idx, raw_line) in f.body_text.lines().enumerate() {
        let cur_line = f.body_start_line + idx;
        if cur_line <= line_a || cur_line >= line_b {
            continue;
        }
        let code = strip_line_comment(raw_line, f.language).trim();
        if code.is_empty() || code.starts_with("return ") {
            continue;
        }
        if code.contains('(') {
            for v in &tracked {
                if passes_var_by_ref(code, v) {
                    return true;
                }
            }
        }
    }

    false
}

fn get_body_code_line<'a>(
    body_lines: &[&'a str],
    body_start_line: usize,
    lang: SourceLang,
    line_no: usize,
) -> &'a str {
    line_no
        .checked_sub(body_start_line)
        .and_then(|idx| body_lines.get(idx))
        .map(|l| strip_line_comment(l, lang).trim())
        .unwrap_or("")
}

/// Returns `true` when forwarded/client-IP header inputs (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`)
/// flow ONLY into logging, telemetry, or metrics sinks and NEVER into auth, allowlist, rate-limit,
/// client-IP return, or other security sinks.
pub fn header_input_is_logging_only(du: &FunctionDefUse, f: &FunctionIR) -> bool {
    if du.forwarded_header_vars.is_empty() && du.forwarded_header_read_lines.is_empty() {
        return false;
    }

    let body_lines: Vec<&str> = f.body_text.lines().collect();
    let mut saw_logging_sink = false;

    // 1. Check all direct forwarded-header read lines
    for &read_line in &du.forwarded_header_read_lines {
        let code = get_body_code_line(&body_lines, f.body_start_line, f.language, read_line);
        if code.is_empty() {
            continue;
        }
        // If this line defines a tracked forwarded-header variable, trace its downstream uses below.
        let defines_tracked = du
            .bindings
            .iter()
            .any(|b| b.line == read_line && du.forwarded_header_vars.contains(&b.name));
        if defines_tracked {
            continue;
        }
        if is_security_or_return_sink_line(code) {
            return false;
        }
        if is_line_logging_or_telemetry(f, read_line, code) {
            saw_logging_sink = true;
        } else {
            return false;
        }
    }

    // 2. Trace every use of every forwarded-header-derived variable
    for var in &du.forwarded_header_vars {
        let Some(uses) = du.use_lines.get(var) else {
            continue;
        };
        for &use_line in uses {
            let code = get_body_code_line(&body_lines, f.body_start_line, f.language, use_line);
            if code.is_empty() {
                continue;
            }
            if is_security_or_return_sink_line(code) {
                return false;
            }
            if is_line_logging_or_telemetry(f, use_line, code) {
                saw_logging_sink = true;
                continue;
            }
            // Allow pure local alias/formatting propagation to another tracked forwarded-header variable
            let propagates_to_tracked = du
                .bindings
                .iter()
                .any(|b| b.line == use_line && du.forwarded_header_vars.contains(&b.name));
            if propagates_to_tracked {
                continue;
            }
            // Allow simple emptiness/presence guard (`if ip != ""`) whose body ONLY logs/telemeters
            if is_logging_only_presence_guard(f, du, use_line, var) {
                continue;
            }
            return false;
        }
    }

    saw_logging_sink
}

/// Verifies that the pre-canonicalization gate at `gate_line` checks a `PathInput` variable
/// (or alias) that is actually connected to the variable decoded/normalized at `canon_line`
/// (or operates on the same request path field), preventing false positives from unrelated paths.
pub fn has_connected_pre_canon_to_post_canon_flow(
    du: &FunctionDefUse,
    f: &FunctionIR,
    gate_line: usize,
    canon_line: usize,
) -> bool {
    if gate_line >= canon_line {
        return false;
    }

    let body_lines: Vec<&str> = f.body_text.lines().collect();

    let gate_cond = f
        .if_branches
        .iter()
        .find(|b| b.line == gate_line)
        .map(|b| b.condition.as_str())
        .unwrap_or_else(|| get_body_code_line(&body_lines, f.body_start_line, f.language, gate_line));

    let canon_code = get_body_code_line(&body_lines, f.body_start_line, f.language, canon_line);
    let canon_args = extract_canon_call_args(f, canon_line, canon_code);
    if canon_args.is_empty() {
        return false;
    }

    // Collect gate path variables (excluding already-canonicalized variables) and path field origins
    let mut gate_vars = BTreeSet::new();
    let mut gate_origins = extract_path_field_origins(gate_cond);

    for (v, binding) in &du.vars {
        if !contains_ident_token(gate_cond, v) {
            continue;
        }
        // Skip generic request containers unless they are direct path variables
        let is_path_var = binding.sources.contains(&VarSourceKind::PathInput);
        if !is_path_var {
            continue;
        }
        // If this variable was already canonicalized before the gate, it is NOT a pre-canon gate
        if du.has_source_before(v, VarSourceKind::Canonicalized, gate_line) {
            continue;
        }
        gate_vars.insert(v.clone());
        for alias in du.transitive_aliases(v) {
            if let Some(origins) = du.path_field_origins.get(&alias) {
                gate_origins.extend(origins.iter().cloned());
            }
        }
        if let Some(origins) = du.path_field_origins.get(v) {
            gate_origins.extend(origins.iter().cloned());
        }
    }

    if gate_vars.is_empty() && gate_origins.is_empty() {
        return false;
    }

    // Collect canon input variables and path field origins
    let mut canon_vars = BTreeSet::new();
    let mut canon_origins = extract_path_field_origins(&canon_args);

    for v in du.vars.keys() {
        if !contains_ident_token(&canon_args, v) {
            continue;
        }
        // Skip generic container params when only dereferenced for a field (handled by canon_origins)
        let is_scalar = du
            .vars
            .get(v)
            .map(|b| b.sources.iter().any(|s| *s != VarSourceKind::Other))
            .unwrap_or(false);
        if !is_scalar && only_used_as_member_receiver(&canon_args, v) {
            continue;
        }
        canon_vars.insert(v.clone());
        for alias in du.transitive_aliases(v) {
            if let Some(origins) = du.path_field_origins.get(&alias) {
                canon_origins.extend(origins.iter().cloned());
            }
        }
        if let Some(origins) = du.path_field_origins.get(v) {
            canon_origins.extend(origins.iter().cloned());
        }
    }

    // Connected if any gate path variable shares a transitive alias component with any canon input var
    for gv in &gate_vars {
        let component = du.transitive_aliases(gv);
        if canon_vars.iter().any(|cv| component.contains(cv)) {
            return true;
        }
    }

    // Connected if both gate and canon operate on the same request path field (e.g. `r.URL.Path` / `r.URL.RawPath`)
    if !gate_origins.is_empty() && gate_origins.iter().any(|o| canon_origins.contains(o)) {
        return true;
    }

    false
}

/// Returns `true` if `cl_var` was explicitly clamped or validated `>= 0` (e.g., `if cl < 0 { cl = 0 }`,
/// `if cl < 0 { return err }`, or `cl = max(0, cl)`) before `line` without a subsequent unclamped overwrite.
pub fn cl_var_clamped_before(du: &FunctionDefUse, cl_var: &str, line: usize) -> bool {
    cl_var_clamped_before_internal(du, cl_var, line)
}

fn cl_var_clamped_before_internal(du: &FunctionDefUse, cl_var: &str, line: usize) -> bool {
    let key = cl_var.trim().to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    let Some(clamps) = du.non_neg_clamped_lines.get(&key) else {
        return false;
    };
    let Some(&latest_clamp) = clamps.range(..line).next_back() else {
        return false;
    };

    // Ensure no unclamped reassignment overwrote `cl_var` strictly between `latest_clamp` and `line`
    for (w_var, w_lines) in &du.write_lines {
        if w_var.to_ascii_lowercase() != key {
            continue;
        }
        for &wl in w_lines.range((latest_clamp + 1)..line) {
            if !clamps.contains(&wl) {
                return false;
            }
        }
    }
    true
}

/// Finds a content-length variable or field expression participating in an upper-bound `<` / `<=`
/// (or reversed `limit > cl`) comparison inside an `if` condition, ignoring negative/zero checks
/// (`< 0`, `<= 0`, `< -1`).
pub fn find_cl_upper_bound_var(cond: &str, du: &FunctionDefUse) -> Option<String> {
    let cl_vars = du.vars_with_source(VarSourceKind::ContentLength);

    for atom in split_logical_atoms(cond) {
        let trimmed = atom.trim().trim_start_matches('(').trim_end_matches(')').trim();
        if let Some((lhs, rhs)) = split_lt_comparison(trimmed) {
            if is_zero_or_neg_bound(rhs) {
                continue;
            }
            if is_cl_expr_or_var(lhs, &cl_vars) {
                return Some(lhs.to_string());
            }
        } else if let Some((lhs, rhs)) = split_gt_comparison(trimmed) {
            // Reversed form `limit > cl` (skip `0 > cl`, which means `cl < 0`)
            if is_zero_or_neg_bound(lhs) {
                continue;
            }
            if is_cl_expr_or_var(rhs, &cl_vars) {
                return Some(rhs.to_string());
            }
        }
    }
    None
}

// =============================================================================
// Internal Parsing & Classification Helpers
// =============================================================================

fn strip_line_comment(line: &str, lang: SourceLang) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if lang == SourceLang::Python {
            if b == b'#' {
                return &line[..i];
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn strip_string_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
                out.push(' ');
            }
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            quote = Some(ch);
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_ident_tokens(s: &str) -> Vec<String> {
    let cleaned = strip_string_literals(s);
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if cur.is_empty() && ch.is_ascii_digit() {
                continue;
            }
            cur.push(ch);
        } else {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_simple_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        }
        _ => false,
    }
}

fn is_keyword_or_literal(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "if" | "else"
            | "elif"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "return"
            | "break"
            | "continue"
            | "true"
            | "false"
            | "nil"
            | "null"
            | "none"
            | "undefined"
            | "not"
            | "and"
            | "or"
            | "in"
            | "is"
            | "let"
            | "const"
            | "var"
            | "mut"
            | "some"
            | "ok"
            | "err"
            | "len"
            | "cap"
            | "new"
            | "typeof"
            | "instanceof"
            | "void"
            | "fn"
            | "func"
            | "def"
    )
}

fn parse_param_types(param_sig: &str, lang: SourceLang) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let inner = param_sig.trim().trim_start_matches('(').trim_end_matches(')');
    for seg in inner.split(',') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = s.split_once(':') {
            let v = lhs.trim().trim_start_matches("mut ").trim();
            let ty = rhs
                .trim()
                .trim_start_matches(['&', '*'])
                .trim_start_matches("mut ")
                .split(['<', '=', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if is_simple_ident(v) && !ty.is_empty() {
                map.insert(v.to_string(), ty.to_string());
            }
        } else {
            let parts: Vec<&str> = s.split_whitespace().collect();
            if parts.len() >= 2 {
                match lang {
                    SourceLang::Go => {
                        let v = parts[0];
                        let ty = parts[1].trim_start_matches('*');
                        if is_simple_ident(v) && !ty.is_empty() {
                            map.insert(v.to_string(), ty.to_string());
                        }
                    }
                    SourceLang::Java | SourceLang::C | SourceLang::Cpp => {
                        let ty = parts[parts.len() - 2].trim_start_matches('*');
                        let v = parts[parts.len() - 1].trim_start_matches(['*', '&']);
                        if is_simple_ident(v) && !ty.is_empty() {
                            map.insert(v.to_string(), ty.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    map
}

fn parse_statement_assignments(code: &str, lang: SourceLang) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let trimmed = code.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("return ")
        || trimmed == "return"
        || trimmed.starts_with("while ")
        || trimmed.starts_with("for ")
        || trimmed.starts_with("switch ")
        || trimmed.starts_with("case ")
    {
        return out;
    }

    // Handle `if` headers: Go/C++ `if init; cond { ... }`, single-line `if cond { stmt }`,
    // Python single-line `if cond: stmt`.
    if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
        let after_if = trimmed
            .strip_prefix("if")
            .unwrap_or(trimmed)
            .trim();
        let (header, brace_body) = match after_if.find('{') {
            Some(pos) => (&after_if[..pos], Some(&after_if[pos + 1..])),
            None => (after_if, None),
        };
        if let Some((init_stmt, _)) = header.split_once(';') {
            let init_clean = init_stmt.trim().trim_start_matches('(').trim();
            if let Some(a) = split_single_assignment(init_clean) {
                out.push(a);
            }
        }
        if let Some(body_rest) = brace_body {
            let inner = body_rest.trim().trim_end_matches('}').trim();
            for sub in inner.split(';') {
                if let Some(a) = split_single_assignment(sub.trim()) {
                    out.push(a);
                }
            }
        } else if lang == SourceLang::Python {
            if let Some((_, after_colon)) = header.split_once(':') {
                let stmt = after_colon.trim();
                if !stmt.is_empty() {
                    if let Some(a) = split_single_assignment(stmt) {
                        out.push(a);
                    }
                }
            }
        }
        return out;
    }

    if let Some(a) = split_single_assignment(trimmed) {
        out.push(a);
    }
    out
}

fn split_single_assignment(stmt: &str) -> Option<(String, String, bool)> {
    let s = stmt.trim().trim_end_matches(';').trim();
    if s.is_empty() || s.starts_with("return ") {
        return None;
    }

    // Detect `x++`, `++x`, `x--`, `--x`
    if let Some(v) = s.strip_suffix("++").or_else(|| s.strip_suffix("--")) {
        let vt = v.trim();
        if !vt.is_empty() && !vt.contains(' ') {
            return Some((vt.to_string(), "incdec".to_string(), true));
        }
    }
    if let Some(v) = s.strip_prefix("++").or_else(|| s.strip_prefix("--")) {
        let vt = v.trim();
        if !vt.is_empty() && !vt.contains(' ') {
            return Some((vt.to_string(), "incdec".to_string(), true));
        }
    }

    // Find top-level `:=`, compound op `+=`/`-=`/..., or single `=` outside quotes & parens
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;

    for i in 0..bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'=' if paren == 0 && bracket == 0 && brace == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                // Skip `==`, `!=`, `<=`, `>=`, `=>`
                if next == b'=' || next == b'>' || matches!(prev, b'=' | b'!' | b'<' | b'>') {
                    continue;
                }
                if prev == b':' {
                    let lhs = s[..i - 1].trim();
                    let rhs = s[i + 1..].trim();
                    if !lhs.is_empty() && !rhs.is_empty() {
                        return Some((lhs.to_string(), rhs.to_string(), false));
                    }
                    return None;
                }
                if matches!(prev, b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^') {
                    let lhs = s[..i - 1].trim();
                    let rhs = s[i + 1..].trim();
                    if !lhs.is_empty() && !rhs.is_empty() {
                        return Some((lhs.to_string(), rhs.to_string(), true));
                    }
                    return None;
                }
                let lhs = s[..i].trim();
                let rhs = s[i + 1..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs.to_string(), rhs.to_string(), false));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

fn extract_lhs_vars(lhs_raw: &str, lang: SourceLang) -> Vec<(String, Option<String>)> {
    let trimmed = lhs_raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Check for field or index mutation (`rule.Effect`, `rule->effect`, `arr[i]`)
    let no_star = trimmed.trim_start_matches('*').trim();
    if !no_star.contains(' ')
        && !no_star.contains(':')
        && (no_star.contains('.') || no_star.contains("->") || no_star.contains('['))
    {
        let root = no_star
            .split(['.', '-', '['])
            .next()
            .unwrap_or("")
            .trim();
        if is_simple_ident(root) && !is_keyword_or_literal(root) {
            return vec![(no_star.to_string(), Some(root.to_string()))];
        }
        return Vec::new();
    }

    // Go `var x Type` / `var x`
    if lang == SourceLang::Go {
        if let Some(after_var) = trimmed.strip_prefix("var ") {
            let mut out = Vec::new();
            for slot in after_var.split(',') {
                if let Some(first) = slot.split_whitespace().next() {
                    let clean = first.trim();
                    if is_simple_ident(clean) {
                        out.push((clean.to_string(), None));
                    }
                }
            }
            return out;
        }
    }

    let mut out = Vec::new();
    for slot in split_top_level_commas(trimmed) {
        let mut s = slot.trim();
        for kw in ["const ", "let ", "var ", "mut ", "final ", "static ", "auto "] {
            if let Some(rest) = s.strip_prefix(kw) {
                s = rest.trim();
            }
        }
        // Strip Rust/TS/Python type annotations (`x: Type`)
        let before_colon = s.split(':').next().unwrap_or(s).trim();
        // Strip leading `mut ` after `let mut `
        let before_colon = before_colon.strip_prefix("mut ").unwrap_or(before_colon).trim();
        // Strip C/Java array suffixes (`buf[64]`)
        let before_bracket = before_colon.split('[').next().unwrap_or(before_colon).trim();
        let candidate = before_bracket
            .split_whitespace()
            .last()
            .unwrap_or(before_bracket)
            .trim_start_matches(['*', '&']);
        if is_simple_ident(candidate) && !is_keyword_or_literal(candidate) {
            out.push((candidate.to_string(), None));
        }
    }
    out
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        parts.push(&s[start..]);
    }
    parts
}

fn classify_rhs_sources(rhs: &str) -> BTreeSet<VarSourceKind> {
    let rl = rhs.to_ascii_lowercase();
    let mut sources = BTreeSet::new();

    if is_forwarded_header_expr(rhs)
        || rl.contains(".header.get(")
        || rl.contains(".headers.get(")
        || rl.contains("getheader(")
        || rl.contains(".headers[")
        || rl.contains("header.values(")
    {
        sources.insert(VarSourceKind::HeaderInput);
    }

    if !extract_path_field_origins(rhs).is_empty()
        || rl.contains("rawpath")
        || rl.contains("raw_path")
        || rl.contains("escapedpath")
        || rl.contains("requesturi")
        || rl.contains("request_uri")
        || rl.contains("raw_uri")
        || rl.contains("originalurl")
        || rl.contains("original_url")
    {
        sources.insert(VarSourceKind::PathInput);
    }

    if rl.contains("hdr.name")
        || rl.contains("header.name")
        || rl.contains("entry.path")
        || rl.contains("entry.name")
        || rl.contains("member.name")
        || rl.contains("m.name")
        || rl.contains("getnextentry(")
    {
        sources.insert(VarSourceKind::ArchiveEntry);
    }

    if rl.contains("contentlength")
        || rl.contains("content_length")
        || rl.contains("content-length")
        || rl.contains("getcontentlength")
    {
        sources.insert(VarSourceKind::ContentLength);
    }

    if rl.contains("hmac")
        || rl.contains("secret")
        || rl.contains("signing_key")
        || rl.contains("signingkey")
        || rl.contains("api_key")
        || rl.contains("apikey")
    {
        sources.insert(VarSourceKind::SecretOrKey);
    }

    if is_canon_expr(&rl) {
        sources.insert(VarSourceKind::Canonicalized);
    }

    if is_non_neg_clamp_rhs(rhs) {
        sources.insert(VarSourceKind::Validated);
    }

    if sources.is_empty() {
        sources.insert(VarSourceKind::Other);
    }
    sources
}

fn is_canon_expr(rl: &str) -> bool {
    rl.contains("pathunescape(")
        || rl.contains("queryunescape(")
        || rl.contains("unquote(")
        || rl.contains("decodeuricomponent(")
        || rl.contains("decodeuri(")
        || rl.contains("percent_decode")
        || rl.contains("filepath.clean(")
        || rl.contains("path.clean(")
        || rl.contains("normpath(")
        || rl.contains("path.normalize(")
        || rl.contains("cleanpath(")
        || rl.contains("clean_path(")
        || rl.contains("canonicalize(")
        || rl.contains("realpath(")
        || rl.contains("evalsymlinks(")
        || rl.contains("getcanonicalpath(")
}

fn is_forwarded_header_expr(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("x-forwarded-for")
        || l.contains("x_forwarded_for")
        || l.contains("xforwardedfor")
        || l.contains("headerxforwardedfor")
        || l.contains("x-real-ip")
        || l.contains("x_real_ip")
        || l.contains("xrealip")
        || l.contains("x-forwarded-host")
        || l.contains("x_forwarded_host")
        || l.contains("xforwardedhost")
        || l.contains("x-forwarded-proto")
        || l.contains("x_forwarded_proto")
        || l.contains("xforwardedproto")
        || ((l.contains("\"forwarded\"") || l.contains("'forwarded'") || l.contains("http_forwarded"))
            && (l.contains("header") || l.contains(".get(") || l.contains('[')))
}

fn extract_path_field_origins(expr: &str) -> BTreeSet<String> {
    let mut origins = BTreeSet::new();
    let norm = strip_string_literals(expr)
        .replace("->", ".")
        .replace("?.", ".")
        .to_ascii_lowercase();
    let bytes = norm.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'.'
                    || bytes[i] == b'('
                    || bytes[i] == b')')
            {
                i += 1;
            }
            let chain = norm[start..i].trim_matches('.');
            let parts: Vec<&str> = chain
                .split('.')
                .map(|p| p.trim_end_matches("()"))
                .filter(|p| !p.is_empty())
                .collect();
            if parts.len() >= 2 {
                let recv = parts[0];
                let tail = parts[1..].join(".");
                let is_req_path_tail = matches!(
                    tail.as_str(),
                    "url.path"
                        | "url.rawpath"
                        | "url.escapedpath"
                        | "url"
                        | "uri.path"
                        | "uri"
                        | "rawpath"
                        | "raw_path"
                        | "escapedpath"
                        | "requesturi"
                        | "request_uri"
                        | "raw_uri"
                        | "originalurl"
                        | "original_url"
                        | "path"
                        | "pathname"
                        | "getrequesturi"
                        | "getservletpath"
                        | "getpathinfo"
                );
                if is_req_path_tail && !matches!(recv, "filepath" | "path" | "os" | "url" | "urllib") {
                    origins.insert(format!("{recv}::req_path"));
                }
            }
        } else {
            i += 1;
        }
    }
    origins
}

fn only_used_as_member_receiver(expr: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = expr.as_bytes();
    let ib = ident.as_bytes();
    let mut found_any = false;
    let mut start = 0;
    while let Some(pos) = expr[start..].find(ident) {
        let abs = start + pos;
        let left_ok =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let end = abs + ib.len();
        let right_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            found_any = true;
            let after = expr[end..].trim_start();
            let is_member = after.starts_with('.') || after.starts_with("->") || after.starts_with("?.");
            if !is_member {
                return false;
            }
        }
        start = abs + expr[abs..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    found_any
}

fn is_direct_var_copy(rhs: &str, other: &str) -> bool {
    let r = rhs.trim().trim_start_matches(['*', '&']).trim();
    r == other
}

fn is_non_neg_literal(rhs: &str) -> bool {
    let r = rhs
        .trim()
        .trim_end_matches([';', 'l', 'L', 'u', 'U'])
        .trim_end_matches("i64")
        .trim_end_matches("u64")
        .trim_end_matches("i32")
        .trim_end_matches("u32")
        .trim_end_matches("usize")
        .trim_end_matches("isize")
        .trim();
    !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '_')
}

fn is_non_neg_clamp_rhs(rhs: &str) -> bool {
    let rl = rhs.to_ascii_lowercase();
    let compact: String = rl.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("max(0,")
        || compact.contains("max(0l,")
        || compact.contains("max(0i64,")
        || compact.contains("max(0_i64,")
        || (compact.contains("max(")
            && (compact.contains(",0)")
                || compact.contains(",0l)")
                || compact.contains(",0i64)")
                || compact.contains(",0_i64)")))
        || compact.contains(".max(0)")
        || compact.contains(".max(0i64)")
        || compact.contains(".max(0_i64)")
        || compact.contains(".max(0isize)")
        || compact.contains(".clamp(0,")
        || compact.contains(".clamp(0i64,")
        || compact.contains("usize::try_from(")
        || compact.contains("u64::try_from(")
        || compact.contains("u32::try_from(")
        || compact.contains(".unsigned_abs()")
        || compact.contains("math.abs(")
        || compact.contains("abs(")
        || compact.contains(".abs()")
        || compact.contains("saturating_")
    {
        return true;
    }
    // Ternary clamp: `cl < 0 ? 0 : cl` or `cl >= 0 ? cl : 0`
    if (compact.contains("<0?0:") || compact.contains("<=0?0:") || compact.contains("<0?0l:"))
        || ((compact.contains(">=0?") || compact.contains(">0?"))
            && (compact.ends_with(":0") || compact.ends_with(":0l")))
    {
        return true;
    }
    // Python conditional clamp: `0 if cl < 0 else cl` or `cl if cl >= 0 else 0`
    if (rl.contains("0 if ") && (rl.contains("< 0") || rl.contains("<= 0") || rl.contains("<0")))
        || (rl.contains(" if ")
            && (rl.contains(">= 0") || rl.contains("> 0") || rl.contains(">=0"))
            && rl.contains(" else 0"))
    {
        return true;
    }
    false
}

fn extract_negative_check_target(cond: &str) -> Option<String> {
    for atom in split_logical_atoms(cond) {
        let t = atom.trim().trim_start_matches('(').trim_end_matches(')').trim();
        if let Some((lhs, rhs)) = split_lt_comparison(t) {
            if is_zero_or_neg_bound(rhs) && !lhs.is_empty() {
                return Some(lhs.to_string());
            }
        }
        if let Some((lhs, rhs)) = split_gt_comparison(t) {
            if is_zero_or_neg_bound(lhs) && !rhs.is_empty() {
                return Some(rhs.to_string());
            }
        }
        if let Some((lhs, rhs)) = t.split_once("==") {
            let lt = lhs.trim();
            let rt = rhs.trim();
            if rt == "-1" && !lt.is_empty() {
                return Some(lt.to_string());
            }
            if lt == "-1" && !rt.is_empty() {
                return Some(rt.to_string());
            }
        }
    }
    None
}

fn branch_body_clamps_non_neg(body: &str, target: &str) -> bool {
    let target_l = target.to_ascii_lowercase();
    for line in body.lines() {
        let t = line.trim().trim_matches(|c| c == '{' || c == '}').trim();
        for sub in t.split(';') {
            if let Some((lhs, rhs, _)) = split_single_assignment(sub) {
                if lhs.trim().to_ascii_lowercase() == target_l
                    && (is_non_neg_literal(&rhs) || is_non_neg_clamp_rhs(&rhs))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn split_logical_atoms(cond: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = cond.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len()
            && ((bytes[i] == b'&' && bytes[i + 1] == b'&')
                || (bytes[i] == b'|' && bytes[i + 1] == b'|'))
        {
            out.push(&cond[start..i]);
            i += 2;
            start = i;
            continue;
        }
        if bytes[i..].starts_with(b" and ") {
            out.push(&cond[start..i]);
            i += 5;
            start = i;
            continue;
        }
        if bytes[i..].starts_with(b" or ") {
            out.push(&cond[start..i]);
            i += 4;
            start = i;
            continue;
        }
        i += 1;
    }
    if start < cond.len() {
        out.push(&cond[start..]);
    }
    out
}

fn split_lt_comparison(atom: &str) -> Option<(&str, &str)> {
    let bytes = atom.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'<' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            // Skip `<<`, `<-`
            if prev == b'<' || next == b'<' || next == b'-' {
                continue;
            }
            let rhs_start = if next == b'=' { i + 2 } else { i + 1 };
            let lhs = atom[..i].trim();
            let rhs = atom[rhs_start..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, rhs));
            }
        }
    }
    None
}

fn split_gt_comparison(atom: &str) -> Option<(&str, &str)> {
    let bytes = atom.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'>' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            // Skip `>>`, `->`, `=>`
            if prev == b'>' || prev == b'-' || prev == b'=' || next == b'>' {
                continue;
            }
            let rhs_start = if next == b'=' { i + 2 } else { i + 1 };
            let lhs = atom[..i].trim();
            let rhs = atom[rhs_start..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, rhs));
            }
        }
    }
    None
}

fn is_zero_or_neg_bound(s: &str) -> bool {
    let t = s
        .trim()
        .trim_end_matches(['l', 'L', 'u', 'U'])
        .trim_end_matches("i64")
        .trim_end_matches("i32")
        .trim_end_matches("isize")
        .trim();
    matches!(t, "0" | "-1") || t.starts_with('-')
}

fn is_cl_expr_or_var(expr: &str, cl_vars: &BTreeSet<String>) -> bool {
    let el = expr.to_ascii_lowercase();
    if el.contains("contentlength") || el.contains("content_length") {
        return true;
    }
    cl_vars.contains(expr.trim())
}

fn passes_var_by_ref(args: &str, var: &str) -> bool {
    if var.is_empty() {
        return false;
    }
    let bytes = args.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'&' {
            continue;
        }
        // Skip logical `&&`
        let prev_is_amp = i > 0 && bytes[i - 1] == b'&';
        let next_is_amp = i + 1 < bytes.len() && bytes[i + 1] == b'&';
        if prev_is_amp || next_is_amp {
            continue;
        }
        // Skip binary bitwise AND (`flags & var`): non-ws char before `&` must NOT be ident/digit/closing delim
        let prev_non_ws = args[..i].trim_end().as_bytes().last().copied();
        if let Some(p) = prev_non_ws {
            if p.is_ascii_alphanumeric() || p == b'_' || p == b')' || p == b']' {
                continue;
            }
        }
        let mut rest = args[i + 1..].trim_start();
        if let Some(after_mut) = rest.strip_prefix("mut") {
            if after_mut.starts_with(|c: char| c.is_whitespace() || c == '(') {
                rest = after_mut.trim_start();
            }
        }
        rest = rest.trim_start_matches('(').trim_start();
        if let Some(after_var) = rest.strip_prefix(var) {
            let boundary_ok = after_var
                .as_bytes()
                .first()
                .map(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                .unwrap_or(true);
            if boundary_ok {
                return true;
            }
        }
    }
    false
}

fn receiver_matches_var(receiver: &str, var: &str) -> bool {
    let r = receiver.trim().trim_start_matches(['*', '&']).trim();
    if r == var {
        return true;
    }
    let root = r.split(['.', '-']).next().unwrap_or(r).trim();
    if root == var {
        return true;
    }
    r.ends_with(&format!(".{var}")) || r.ends_with(&format!("->{var}"))
}

fn is_mutating_callee_name(callee: &str) -> bool {
    let cl = callee.to_ascii_lowercase();
    // Explicitly exclude read-only predicates, verifiers, getters, and loggers
    if cl.starts_with("is_")
        || cl.starts_with("has_")
        || cl.starts_with("get_")
        || cl.starts_with("check")
        || cl.starts_with("verify")
        || cl.starts_with("validate")
        || cl.starts_with("log")
        || cl.starts_with("print")
        || cl.starts_with("format")
        || cl.starts_with("fmt")
        || matches!(
            cl.as_str(),
            "len" | "count" | "contains" | "equals" | "eq" | "cmp" | "compare" | "clone" | "copy"
        )
    {
        return false;
    }

    const EXACT_MUTATORS: &[&str] = &[
        "refresh",
        "reload",
        "update",
        "reset",
        "clear",
        "next",
        "advance",
        "mutate",
        "modify",
        "set",
        "assign",
        "overwrite",
        "replace",
        "swap",
        "pop",
        "push",
        "append",
        "insert",
        "remove",
        "delete",
        "merge",
        "apply",
        "patch",
        "toggle",
        "flip",
        "step",
        "fetch",
        "load",
        "decode",
        "unmarshal",
        "scan",
        "consume",
        "drain",
        "invalidate",
        "revoke",
        "rotate",
        "reinit",
        "hydrate",
        "populate",
        "fill",
        "transition",
    ];
    if EXACT_MUTATORS.contains(&cl.as_str()) {
        return true;
    }

    const MUTATING_PREFIXES: &[&str] = &[
        "refresh_",
        "reload_",
        "update_",
        "reset_",
        "clear_",
        "next_",
        "advance_",
        "mutate_",
        "modify_",
        "set_",
        "replace_",
        "swap_",
        "apply_",
        "merge_",
        "load_",
        "fetch_",
        "pop_",
        "push_",
        "remove_",
        "delete_",
        "toggle_",
        "transition_",
        "read_next",
        "readnext",
    ];
    if MUTATING_PREFIXES.iter().any(|p| cl.starts_with(p)) {
        return true;
    }

    // CamelCase mutating verbs like `refreshRule`, `SetEffect`, `updatePolicy`, `resetState`, `nextRule`
    const CAMEL_VERBS: &[&str] = &[
        "refresh", "reload", "update", "reset", "clear", "next", "advance", "mutate", "modify",
        "set", "replace", "swap", "apply", "merge", "load", "fetch", "toggle",
    ];
    for verb in CAMEL_VERBS {
        if cl.starts_with(verb) && callee.len() > verb.len() {
            if let Some(next_ch) = callee[verb.len()..].chars().next() {
                if next_ch.is_ascii_uppercase() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_logging_or_telemetry_line(code: &str) -> bool {
    let l = code.to_ascii_lowercase();
    l.contains("log.")
        || l.contains("logger.")
        || l.contains("logging.")
        || l.contains("slog.")
        || l.contains("zap.")
        || l.contains("zerolog.")
        || l.contains("logrus.")
        || l.contains("klog.")
        || l.contains("tracing::")
        || l.contains("log::")
        || l.contains("console.log(")
        || l.contains("console.info(")
        || l.contains("console.warn(")
        || l.contains("console.debug(")
        || l.contains("console.error(")
        || l.contains("fmt.print")
        || l.contains("fmt.fprint")
        || l.contains("println!(")
        || l.contains("eprintln!(")
        || l.contains("dbg!(")
        || l.contains("info!(")
        || l.contains("debug!(")
        || l.contains("warn!(")
        || l.contains("trace!(")
        || l.contains("span.setattributes")
        || l.contains("span.setattribute")
        || l.contains("span.set_attribute")
        || l.contains("span.add_event")
        || l.contains("span.record")
        || l.contains("metric")
        || l.contains("prometheus.")
        || l.contains("statsd.")
        || l.contains("telemetry.")
        || l.contains("system.out.print")
        || l.starts_with("print(")
}

fn is_logging_or_telemetry_call(cs: &CallSite) -> bool {
    let cl = cs.callee.to_ascii_lowercase();
    let rl = cs
        .receiver
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(
        cl.as_str(),
        "println!" | "eprintln!" | "dbg!" | "info!" | "debug!" | "warn!" | "trace!" | "print"
    ) {
        return true;
    }
    if rl.contains("log")
        || rl.contains("slog")
        || rl.contains("zap")
        || rl.contains("tracing")
        || rl.contains("console")
        || rl.contains("metric")
        || rl.contains("telemetry")
        || rl.contains("prometheus")
        || rl.contains("statsd")
        || rl.contains("span")
        || rl == "fmt" && cl.starts_with("print")
        || rl == "system.out"
    {
        return true;
    }
    cl.contains("setattribute") || cl.contains("set_attribute") || cl.contains("metric")
}

fn is_line_logging_or_telemetry(f: &FunctionIR, line_no: usize, code: &str) -> bool {
    if is_logging_or_telemetry_line(code) {
        return true;
    }
    f.call_sites
        .iter()
        .any(|cs| cs.line <= line_no && line_no <= cs.end_line && is_logging_or_telemetry_call(cs))
}

fn is_security_or_return_sink_line(code: &str) -> bool {
    let l = code.to_ascii_lowercase();
    if l.starts_with("return ") || l == "return" {
        return true;
    }
    // Check explicit non-logging security/auth/rate-limit/allowlist/identity sinks
    if is_logging_or_telemetry_line(code) {
        return false;
    }
    l.contains("allowlist")
        || l.contains("whitelist")
        || l.contains("denylist")
        || l.contains("blacklist")
        || l.contains("ratelimit")
        || l.contains("rate_limit")
        || l.contains("limiter.")
        || l.contains("throttle")
        || l.contains(".allow(")
        || l.contains("authorize")
        || l.contains("authenticate")
        || l.contains("enforce(")
        || l.contains("check_perm")
        || l.contains("is_allowed")
        || l.contains("remoteaddr =")
        || l.contains("client_ip =")
        || l.contains("clientip =")
        || l.contains("statusforbidden")
        || l.contains("statusunauthorized")
        || l.contains("statustoomanyrequests")
}

fn is_logging_only_presence_guard(
    f: &FunctionIR,
    du: &FunctionDefUse,
    line_no: usize,
    var: &str,
) -> bool {
    let Some(br) = f.if_branches.iter().find(|b| b.line == line_no) else {
        return false;
    };
    let cond_compact: String = br
        .condition
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let is_simple_presence = cond_compact == var
        || cond_compact == format!("!{var}")
        || cond_compact == format!("{var}!=\"\"")
        || cond_compact == format!("{var}==\"\"")
        || cond_compact == format!("{var}!=''")
        || cond_compact == format!("{var}==''")
        || cond_compact == format!("{var}!=nil")
        || cond_compact == format!("{var}!=null")
        || cond_compact == format!("{var}!==null")
        || cond_compact == format!("len({var})>0")
        || cond_compact == format!("{var}.length>0")
        || cond_compact == format!("!{var}.is_empty()")
        || br.condition.contains(&format!("Some({var})"));
    if !is_simple_presence || br.has_return_or_err {
        return false;
    }

    // Verify every non-empty statement line in the branch body is logging/telemetry or pure local propagation
    let mut has_log = false;
    for (offset, raw) in br.body.lines().enumerate() {
        let code = strip_line_comment(raw, f.language)
            .trim()
            .trim_matches(|c| c == '{' || c == '}')
            .trim();
        if code.is_empty() {
            continue;
        }
        if is_security_or_return_sink_line(code) {
            return false;
        }
        if is_line_logging_or_telemetry(f, br.line + offset, code) {
            has_log = true;
            continue;
        }
        let propagates = du
            .bindings
            .iter()
            .any(|b| b.line == br.line + offset && du.forwarded_header_vars.contains(&b.name));
        if propagates {
            continue;
        }
        return false;
    }
    has_log
}

fn extract_canon_call_args(f: &FunctionIR, canon_line: usize, canon_code: &str) -> String {
    let mut parts = Vec::new();
    for cs in &f.call_sites {
        if cs.line <= canon_line && canon_line <= cs.end_line {
            let full = match &cs.receiver {
                Some(r) => format!("{r}.{}(", cs.callee),
                None => format!("{}(", cs.callee),
            };
            if is_canon_expr(&full.to_ascii_lowercase()) {
                parts.push(cs.args.clone());
            }
        }
    }
    if !parts.is_empty() {
        return parts.join(" ");
    }

    // Fallback: extract parenthesized argument slice on `canon_code`
    let cl = canon_code.to_ascii_lowercase();
    const CANON_PATTERNS: &[&str] = &[
        "pathunescape(",
        "queryunescape(",
        "unquote(",
        "decodeuricomponent(",
        "decodeuri(",
        "percent_decode",
        "filepath.clean(",
        "path.clean(",
        "normpath(",
        "path.normalize(",
        "cleanpath(",
        "clean_path(",
        "canonicalize(",
        "realpath(",
        "evalsymlinks(",
        "getcanonicalpath(",
    ];
    for pat in CANON_PATTERNS {
        if let Some(pos) = cl.find(pat) {
            let after = &canon_code[pos + pat.len()..];
            let arg_slice = if pat.ends_with('(') {
                after
            } else if let Some(open) = after.find('(') {
                &after[open + 1..]
            } else {
                after
            };
            if let Some(close) = arg_slice.find(')') {
                return arg_slice[..close].to_string();
            }
            return arg_slice.to_string();
        }
    }
    String::new()
}
