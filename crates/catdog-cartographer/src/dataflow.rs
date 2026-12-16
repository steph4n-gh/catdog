//! Lightweight intra-function branch-exit and local-assignment heuristics for CatDog.
//!
//! Provides general, language-agnostic syntactic helpers used by structural seam
//! checks (not a full interprocedural CFG or pointer-alias solver):
//! 1. `is_fail_closed_branch_body`: classifies early-exit error/rejection branches
//!    to separate fail-closed guards from dispatch fallthroughs.
//! 2. `FunctionDataflow`: intra-function local assignment, canonicalization/decoding
//!    step tracking, and 1-2 hop variable propagation.
//! 3. `extract_quoted_route_prefixes`: extracts literal URL path prefixes from conditions
//!    and function bodies.

use crate::parser::{FunctionIR, SourceLang};
use std::collections::{BTreeMap, BTreeSet};

/// Determine whether an `if` branch body unconditionally exits with a failure/rejection
/// (error return, custom error constructor, exception raise/throw, HTTP 401/403, or loop exit).
pub fn is_fail_closed_branch_body(body: &str, lang: SourceLang) -> bool {
    let compact = body
        .trim()
        .trim_matches(|c| matches!(c, '{' | '}' | '\n' | '\r' | ' ' | '\t'));
    if compact.is_empty() {
        return false;
    }
    let lower = compact.to_ascii_lowercase();

    // Common single-statement fail-closed exits across languages
    if lower.starts_with("return err(")
        || lower.starts_with("return errors.new")
        || lower.starts_with("return fmt.errorf")
        || lower.starts_with("raise ")
        || lower.starts_with("throw ")
        || lower == "break"
        || lower == "continue"
        || lower == "return false"
        || lower == "return false;"
        || lower == "return none"
        || lower == "return null;"
        || lower == "return ok(none)"
    {
        return true;
    }

    // Look at the final non-comment statement in the branch body
    let last_stmt = compact
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#') && *l != "}")
        .last()
        .unwrap_or("");
    let last_l = last_stmt.to_ascii_lowercase();

    if last_l.starts_with("raise ")
        || last_l.starts_with("throw ")
        || last_l.starts_with("return err(")
        || last_l.starts_with("return errors.")
        || last_l.starts_with("return fmt.errorf")
        || last_l == "return false"
        || last_l == "return false;"
        || last_l == "break"
        || last_l == "continue"
        || last_l.contains("statusunauthorized")
        || last_l.contains("statusforbidden")
        || last_l.contains("http.error(")
        || last_l.contains("abort(")
    {
        return true;
    }

    // Go multi-value error returns, including custom error constructors:
    // e.g. `return "", missingFieldError(...)`, `return nil, newInvalidError(...)`, `return nil, err`
    if lang == SourceLang::Go && last_l.starts_with("return ") {
        if let Some((_, rhs)) = last_stmt.rsplit_once(',') {
            let err_expr = rhs.trim();
            let err_l = err_expr.to_ascii_lowercase();
            if err_l != "nil"
                && err_l != "true"
                && (err_l == "err"
                    || err_l.starts_with("err")
                    || err_l.ends_with("err")
                    || err_l.contains("error(")
                    || err_l.contains("error{")
                    || err_l.contains("errorf(")
                    || err_l.contains("errors.")
                    || err_l.contains("err_"))
            {
                return true;
            }
        }
    }

    // Rust `return Err(...)` or trailing `Err(...)` expression
    if lang == SourceLang::Rust
        && (last_l.starts_with("err(") || last_l.contains("return err(") || last_l.starts_with("bail!("))
    {
        return true;
    }

    // Python / TS / Java explicit error returns
    if matches!(lang, SourceLang::Python | SourceLang::TypeScript | SourceLang::Java)
        && (last_l.starts_with("return new error(")
            || last_l.starts_with("throw new ")
            || last_l.starts_with("return none, ")
            || last_l.starts_with("return false, "))
    {
        return true;
    }

    false
}

/// Lightweight intra-function dataflow summary.
#[derive(Debug, Clone, Default)]
pub struct FunctionDataflow {
    /// Local variable or parameter -> inferred base type name (stripped of pointers/generics)
    pub var_types: BTreeMap<String, String>,
    /// Variables carrying untrusted external input (HTTP request, headers, URI, archive entry, claims)
    pub tainted_vars: BTreeSet<String>,
    /// Variables that have passed through URL decoding or path canonicalization
    pub canonicalized_vars: BTreeSet<String>,
    /// Variables holding raw undecoded/uncanonicalized request paths or URIs
    pub raw_path_vars: BTreeSet<String>,
    /// Local variable assignment expressions (`lhs -> rhs`) in source order
    pub assignments: Vec<(usize, String, String)>,
}

impl FunctionDataflow {
    pub fn analyze(f: &FunctionIR) -> Self {
        let mut df = Self::default();
        df.seed_from_params(f);
        df.collect_assignments(f);
        df.propagate_taint_and_canon();
        df
    }

    fn seed_from_params(&mut self, f: &FunctionIR) {
        // Seed explicit parameter types from `param_sig`
        for segment in f.param_sig.trim_matches(|c| c == '(' || c == ')').split(',') {
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            // TS/Rust/Python typed parameter: `name: Type`
            if let Some((lhs, rhs)) = seg.split_once(':') {
                let var = lhs.trim().trim_start_matches("mut ").trim();
                let ty = clean_base_type(rhs);
                if is_simple_ident(var) && !ty.is_empty() {
                    self.var_types.insert(var.to_string(), ty);
                }
            } else {
                // Go / Java / C: `name Type` or `Type name`
                let parts: Vec<&str> = seg.split_whitespace().collect();
                if parts.len() >= 2 {
                    match f.language {
                        SourceLang::Go => {
                            let var = parts[0];
                            let ty = clean_base_type(parts[1]);
                            if is_simple_ident(var) && !ty.is_empty() {
                                self.var_types.insert(var.to_string(), ty);
                            }
                        }
                        SourceLang::Java | SourceLang::C | SourceLang::Cpp => {
                            let ty = clean_base_type(parts[parts.len() - 2]);
                            let var = parts[parts.len() - 1].trim_start_matches('*');
                            if is_simple_ident(var) && !ty.is_empty() {
                                self.var_types.insert(var.to_string(), ty);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // Seed untrusted input taint from parameter names and inferred types
        for p in &f.params {
            let pl = p.to_ascii_lowercase();
            let ty_l = self
                .var_types
                .get(p)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if is_untrusted_source_token(&pl) || is_untrusted_type_token(&ty_l) {
                self.tainted_vars.insert(p.clone());
            }
            if pl.contains("rawpath") || pl.contains("raw_path") || pl.contains("rawuri") || pl.contains("raw_uri") {
                self.raw_path_vars.insert(p.clone());
            }
        }
    }

    fn collect_assignments(&mut self, f: &FunctionIR) {
        for (idx, line) in f.body_text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with("if ")
                || trimmed.starts_with("if(")
                || trimmed.starts_with("for ")
                || trimmed.starts_with("while ")
                || trimmed.starts_with("return ")
            {
                continue;
            }
            if let Some((lhs_raw, rhs_raw)) = split_assignment(trimmed) {
                let lhs = extract_assigned_ident(lhs_raw);
                if let Some(var) = lhs {
                    let line_no = f.body_start_line + idx;
                    // Infer constructor type (`x := NewFoo(...)`, `let x = Foo::new(...)`, `const x = new Foo(...)`)
                    if let Some(ty) = infer_rhs_type(rhs_raw) {
                        self.var_types.entry(var.clone()).or_insert(ty);
                    }
                    self.assignments.push((line_no, var, rhs_raw.to_string()));
                }
            }
        }
    }

    fn propagate_taint_and_canon(&mut self) {
        // Two passes of intra-function def-use propagation
        for _ in 0..2 {
            for (_, var, rhs) in &self.assignments {
                let rl = rhs.to_ascii_lowercase();
                let rhs_has_raw_path = rl.contains("rawpath")
                    || rl.contains("raw_path")
                    || rl.contains("escapedpath")
                    || rl.contains("requesturi")
                    || rl.contains("raw_uri")
                    || rl.contains("originalurl")
                    || rl.contains("original_url")
                    || rl.contains("req.url")
                    || rl.contains("r.url.path")
                    || rl.contains("request.path")
                    || rl.contains("uri().path()");
                let rhs_is_canon = rl.contains("pathunescape")
                    || rl.contains("queryunescape")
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
                    || rl.contains("canonicalize(");

                if rhs_is_canon {
                    self.canonicalized_vars.insert(var.clone());
                } else if rhs_has_raw_path {
                    self.raw_path_vars.insert(var.clone());
                    self.tainted_vars.insert(var.clone());
                }

                // Direct untrusted source expressions
                if rl.contains("headers")
                    || rl.contains(".header.")
                    || rl.contains("getheader(")
                    || rl.contains("r.url")
                    || rl.contains("req.url")
                    || rl.contains("request.")
                    || rl.contains("hdr.name")
                    || rl.contains("entry.path")
                    || rl.contains("member.name")
                {
                    self.tainted_vars.insert(var.clone());
                    continue;
                }

                // Propagate from previously tainted variables
                let tainted_hit = self
                    .tainted_vars
                    .iter()
                    .any(|tv| contains_ident_token(rhs, tv));
                if tainted_hit {
                    self.tainted_vars.insert(var.clone());
                }
            }
        }
    }

    pub fn is_tainted(&self, expr: &str) -> bool {
        let el = expr.to_ascii_lowercase();
        if el.contains("r.url")
            || el.contains("req.url")
            || el.contains("request.")
            || el.contains("headers")
            || el.contains("rawpath")
            || el.contains("raw_path")
            || el.contains("requesturi")
            || el.contains("originalurl")
        {
            return true;
        }
        self.tainted_vars
            .iter()
            .any(|tv| contains_ident_token(expr, tv))
    }
}

fn clean_base_type(raw: &str) -> String {
    let s = raw
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim_start_matches('*')
        .trim_start_matches("[]");
    let before_generic = s.split('<').next().unwrap_or(s);
    let before_eq = before_generic.split('=').next().unwrap_or(before_generic).trim();
    let base = before_eq
        .rsplit('.')
        .next()
        .unwrap_or(before_eq)
        .rsplit("::")
        .next()
        .unwrap_or(before_eq)
        .trim();
    base.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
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

fn is_untrusted_source_token(name_l: &str) -> bool {
    matches!(
        name_l,
        "req"
            | "request"
            | "r"
            | "headers"
            | "header"
            | "raw_headers"
            | "url"
            | "uri"
            | "path"
            | "raw_path"
            | "rawpath"
            | "query"
            | "params"
            | "body"
            | "payload"
            | "token"
            | "claims"
            | "cookie"
            | "cookies"
            | "entry"
            | "member"
            | "hdr"
            | "input"
            | "scope"
    ) || name_l.contains("request")
        || name_l.contains("header")
        || name_l.contains("token")
        || name_l.contains("payload")
}

fn is_untrusted_type_token(ty_l: &str) -> bool {
    ty_l.contains("request")
        || ty_l.contains("header")
        || ty_l.contains("uri")
        || ty_l.contains("url")
        || ty_l.contains("context")
        || ty_l.contains("entry")
        || ty_l.contains("tar")
        || ty_l.contains("zip")
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    if let Some((l, r)) = line.split_once(":=") {
        return Some((l.trim(), r.trim()));
    }
    // Single `=` that is not `==`, `!=`, `<=`, `>=`, `=>`
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if !matches!(prev, b'=' | b'!' | b'<' | b'>' | b':' | b'+' | b'-' | b'*' | b'/')
                && !matches!(next, b'=' | b'>')
            {
                return Some((line[..i].trim(), line[i + 1..].trim()));
            }
        }
    }
    None
}

fn extract_assigned_ident(lhs: &str) -> Option<String> {
    let cleaned = lhs
        .trim_start_matches("const ")
        .trim_start_matches("let ")
        .trim_start_matches("var ")
        .trim_start_matches("mut ")
        .trim();
    // Handle `x, err := ...` or `x: Type = ...`
    let first = cleaned.split(',').next().unwrap_or(cleaned).trim();
    let before_colon = first.split(':').next().unwrap_or(first).trim();
    let ident = before_colon
        .split_whitespace()
        .last()
        .unwrap_or(before_colon)
        .trim_start_matches('*');
    if is_simple_ident(ident) && ident != "_" {
        Some(ident.to_string())
    } else {
        None
    }
}

fn infer_rhs_type(rhs: &str) -> Option<String> {
    let r = rhs.trim();
    if let Some(rest) = r.strip_prefix("new ") {
        let ty = clean_base_type(rest.split('(').next().unwrap_or(rest));
        if !ty.is_empty() {
            return Some(ty);
        }
    }
    if let Some(idx) = r.find("::new(") {
        let ty = clean_base_type(&r[..idx]);
        if !ty.is_empty() {
            return Some(ty);
        }
    }
    if let Some(rest) = r.strip_prefix('&') {
        if let Some((ty_part, _)) = rest.split_once('{') {
            let ty = clean_base_type(ty_part);
            if !ty.is_empty() {
                return Some(ty);
            }
        }
    }
    None
}

pub fn contains_ident_token(text: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let ib = ident.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(ident) {
        let abs = start + pos;
        let left_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let end = abs + ib.len();
        let right_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Extract quoted URL path prefixes (strings starting with `/`) from a code snippet.
pub fn extract_quoted_route_prefixes(text: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut seen = BTreeSet::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let q = chars[i];
        if q == '"' || q == '\'' {
            let mut j = i + 1;
            let mut buf = String::new();
            while j < chars.len() && chars[j] != q {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    j += 2;
                    continue;
                }
                buf.push(chars[j]);
                j += 1;
            }
            if buf.starts_with('/')
                && buf.len() >= 2
                && buf.len() <= 64
                && !buf.contains(' ')
                && !buf.contains('\n')
                && seen.insert(buf.clone())
            {
                prefixes.push(buf);
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    prefixes
}
