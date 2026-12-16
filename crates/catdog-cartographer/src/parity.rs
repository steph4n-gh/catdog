//! Cross-file Sink-to-Guard Parity Graph (`SIBLING_SINK_GUARD_PARITY`) and
//! structural seam analyzers (`LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT`,
//! `UNSCOPED_SHARED_STORE_KEY`, `READONLY_OPEN_FLAG_GAP`, `NEGATED_UNAUTH_CRITERION_GAP`).

use crate::parser::{FunctionIR, SourceLang};
use crate::schema::{SeamCandidate, Severity};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_CALL_HOPS: usize = 4;
const MAX_SINK_HOPS: usize = 2;
const MAX_PARITY_CLUSTER_SIZE: usize = 20;

/// Unambiguous privileged sink names (excludes generic verbs like `create`, `put`, `open`, `spawn`, `exec`
/// which are only classified via qualified receiver context in `classify_qualified_sink`).
fn classify_privileged_sink(callee: &str) -> Option<&'static str> {
    let l = callee.to_ascii_lowercase();
    if matches!(
        l.as_str(),
        "signcertificate"
            | "createcertificate"
            | "issuecertificate"
            | "generatecertificate"
            | "signcsr"
            | "signjwt"
            | "signtoken"
            | "signx509"
            | "issuetoken"
            | "minttoken"
            | "createtoken"
            | "generatetoken"
    ) || l.starts_with("signcert")
        || l.starts_with("issuecert")
    {
        return Some("cert_or_token_issuance");
    }

    if matches!(
        l.as_str(),
        "openfile"
            | "openat"
            | "openat2"
            | "readfile"
            | "writefile"
            | "mkdirall"
            | "symlink"
            | "unlink"
            | "unlinkat"
            | "renameat"
            | "removeall"
            | "fopen"
            | "openinroot"
            | "createinroot"
    ) {
        return Some("filesystem_access");
    }

    if matches!(
        l.as_str(),
        "storageput"
            | "putsecret"
            | "writesecret"
            | "savesession"
            | "setsession"
            | "setcache"
            | "putitem"
            | "writeentry"
            | "deleteentry"
    ) {
        return Some("privileged_store_write");
    }

    if matches!(
        l.as_str(),
        "commandcontext"
            | "calltool"
            | "invoketool"
            | "executetool"
            | "servehttp"
            | "forwardrequest"
            | "proxyrequest"
    ) {
        return Some("exec_or_dispatch");
    }

    if matches!(
        l.as_str(),
        "verifytoken"
            | "validatetoken"
            | "verifysignature"
            | "checksignature"
            | "verifychain"
            | "verifycertificate"
            | "authenticate"
            | "authorize"
            | "validateassertion"
            | "parsewithclaims"
    ) {
        return Some("auth_or_crypto_verify");
    }

    None
}

/// Qualified receiver.method privileged sink classification for ambiguous verbs (`create`, `open`, `put`, `spawn`, `exec`, `sign`, `verify`).
fn classify_qualified_sink(qcall: &str) -> Option<&'static str> {
    let l = qcall.to_ascii_lowercase();
    let (recv, method) = l.rsplit_once('.')?;

    // Filesystem sinks with explicit OS/FS qualifier
    if matches!(
        method,
        "open" | "create" | "openfile" | "readfile" | "writefile" | "mkdirall" | "removeall" | "unlink"
    ) && (recv.ends_with("os")
        || recv.ends_with("fs")
        || recv.ends_with("file")
        || recv.ends_with("files")
        || recv.ends_with("ioutil")
        || recv.ends_with("pathrs")
        || recv.contains("std.fs")
        || recv.contains("tokio.fs")
        || recv.contains("sysfs"))
    {
        return Some("filesystem_access");
    }

    // Privileged store writes with explicit store/secret/session/vault qualifier
    // Exclude telemetry/observability ContextVars (`_trace_session_id.set`, span/metric/logger setters).
    let is_observability_recv = recv.contains("trace")
        || recv.contains("span")
        || recv.contains("metric")
        || recv.contains("logger")
        || recv.contains("logging")
        || recv.contains("ctxvar")
        || recv.contains("contextvar")
        || recv.contains("telemetry")
        || recv.contains("otel");
    if !is_observability_recv
        && matches!(method, "put" | "set" | "write" | "save" | "delete")
        && (recv.contains("store")
            || recv.contains("storage")
            || recv.contains("secret")
            || recv.contains("vault")
            || recv.contains("session")
            || recv.contains("kv")
            || recv.contains("redis")
            || recv.contains("token"))
    {
        return Some("privileged_store_write");
    }

    // Command / process execution with explicit OS/process qualifier (exclude async task `runtime.spawn`)
    if matches!(method, "exec" | "spawn" | "command" | "popen" | "run")
        && (recv.ends_with("exec")
            || recv.ends_with("os")
            || recv.ends_with("process")
            || recv.ends_with("subprocess")
            || recv.ends_with("child_process")
            || recv.ends_with("command"))
    {
        return Some("exec_or_dispatch");
    }

    // Crypto / JWT / SAML / PKI verification or signing with explicit crypto/auth receiver
    if matches!(method, "sign" | "issue")
        && (recv.contains("ca")
            || recv.contains("jwt")
            || recv.contains("jws")
            || recv.contains("signer")
            || recv.contains("token")
            || recv.contains("cert")
            || recv.contains("crypto")
            || recv.contains("x509"))
    {
        return Some("cert_or_token_issuance");
    }

    if matches!(method, "verify" | "validate" | "evaluate" | "enforce")
        && (recv.contains("jwt")
            || recv.contains("jws")
            || recv.contains("saml")
            || recv.contains("x509")
            || recv.contains("tls")
            || recv.contains("crypto")
            || recv.contains("policy")
            || recv.contains("rbac")
            || recv.contains("auth")
            || recv.contains("enforcer")
            || recv.contains("validator")
            || recv.contains("token"))
    {
        return Some("auth_or_crypto_verify");
    }

    None
}

fn has_security_guard_keyword(l: &str) -> bool {
    const SEC_TOKENS: &[&str] = &[
        "auth", "perm", "role", "token", "sig", "cert", "key", "origin", "host", "domain",
        "aud", "iss", "sub", "scope", "tenant", "namespace", "policy", "acl", "rbac", "user",
        "admin", "super", "active", "enabled", "disabled", "revok", "expir", "ban", "csrf",
        "nonce", "path", "root", "symlink", "nofollow", "saml", "oidc", "jwt", "jwk",
        "redirect", "recipient", "dest", "alg", "hmac", "hash", "mac", "pass", "cred", "session",
        "cookie", "access", "allow", "deny", "trust", "owner", "member", "group", "parent",
        "limit", "quota", "rate", "condition", "replay", "issuer", "audience", "subject",
        "object", "client", "secret", "csrf", "verified", "verify", "valid", "sanitiz", "confin",
    ];
    SEC_TOKENS.iter().any(|k| l.contains(k))
}

/// Security-relevant guard helper calls that count as effective guards along a call path.
/// Filters out debug/runtime assertions (thread, watermark, bounds, and null-check helpers).
fn is_guard_call(callee: &str) -> bool {
    let l = callee.to_ascii_lowercase();
    if l.len() < 5 {
        return false;
    }
    // Explicit denylist for non-security debug, thread, watermark, and container assertions
    if matches!(
        l.as_str(),
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "dcheck"
            | "checkerr"
            | "checkerror"
            | "checkstate"
            | "checkbounds"
            | "checksize"
            | "checklength"
            | "checkcapacity"
            | "checkarg"
            | "checkargument"
            | "checknotnil"
            | "checknotnull"
            | "asserttrue"
            | "assertfalse"
            | "assertequal"
            | "assertequals"
            | "assertnotnull"
            | "assertnotempty"
            | "assertthat"
            | "validatejson"
            | "ensurecapacity"
            | "requirenonnull"
            | "islevelenabled"
    ) || l.contains("watermark")
        || l.contains("test_thread")
        || l.contains("main_thread")
        || l.contains("debug_assert")
    {
        return false;
    }

    if matches!(
        l.as_str(),
        "has_perm" | "hasperm" | "has_perms" | "haspermission" | "bancheck" | "is_active" | "isactive" | "isenabled"
    ) {
        return true;
    }

    const STRICT_SECURITY_PREFIXES: &[&str] = &[
        "authorize", "authenticate", "enforce", "sanitize", "confine", "restrict",
        "isallowed", "isrevoked", "isexpired", "islocked", "haspermission", "canaccess",
        "matchdomain", "matchorigin", "verifyorigin", "checkorigin", "checkhost",
        "checkauth", "checkscope", "checktenant", "checknamespace", "checkaudience",
        "checkissuer", "checksignature", "deny", "allow",
    ];
    if STRICT_SECURITY_PREFIXES.iter().any(|p| l.starts_with(p)) {
        return true;
    }

    // Generic prefixes (`check*`, `assert*`, `validate*`, `verify*`, `require*`, `ensure*`, `guard*`)
    // must carry a security-domain keyword (or exact `verify`/`validate`) to prevent runtime-assertion noise.
    const QUALIFIED_PREFIXES: &[&str] = &[
        "check", "verify", "validate", "require", "ensure", "assert", "guard",
    ];
    if QUALIFIED_PREFIXES.iter().any(|p| l.starts_with(p)) {
        if matches!(l.as_str(), "verify" | "validate") {
            return true;
        }
        let suffix = QUALIFIED_PREFIXES
            .iter()
            .find_map(|p| l.strip_prefix(p))
            .unwrap_or("");
        return has_security_guard_keyword(suffix);
    }
    false
}

fn is_generic_callee(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "new"
            | "get"
            | "set"
            | "len"
            | "cap"
            | "append"
            | "make"
            | "close"
            | "string"
            | "error"
            | "format"
            | "println"
            | "printf"
            | "sprintf"
            | "errorf"
            | "log"
            | "debug"
            | "info"
            | "warn"
            | "clone"
            | "copy"
            | "unwrap"
            | "expect"
            | "ok"
            | "err"
            | "some"
            | "none"
            | "push"
            | "pop"
            | "insert"
            | "remove"
            | "contains"
            | "iter"
            | "map"
            | "filter"
            | "collect"
            | "tostring"
            | "equals"
            | "hashcode"
            | "init"
            | "create"
            | "put"
            | "open"
            | "decode"
            | "decode_inner"
            | "encode"
            | "default"
            | "install"
            | "parse"
            | "run"
            | "start"
            | "stop"
            | "build"
            | "execute"
            | "apply"
            | "handle"
            | "process"
            | "read"
            | "write"
            | "send"
            | "recv"
            | "flush"
            | "reset"
            | "clear"
            | "update"
            | "delete"
            | "add"
            | "find"
            | "lookup"
            | "load"
            | "match"
            | "next"
            | "done"
            | "finish"
            | "wait"
            | "notify"
            | "emit"
    )
}

fn is_high_signal_parity_guard(g: &str) -> bool {
    let l = g.to_ascii_lowercase();
    if l == "enabled" || l.ends_with(".enabled") || l.contains("islevelenabled") || l.contains("leveldebug") {
        return false;
    }
    if l.starts_with("call:") {
        let cname = &l[5..];
        return is_guard_call(cname);
    }
    const HIGH: &[&str] = &[
        "domain", "audience", "email", "verified",
        "revoked", "renew", "locked", "sealed",
        "restricted", "origin", "toporigin", "crossorigin", "rpid", "challenge", "userpresent",
        "userverified", "backup", "signcount", "fixedtpm", "fixedparent", "sensitivedataorigin",
        "checksignature", "validfor", "aaguid", "userhandle", "chain", "nonce", "allowlist",
        "denylist", "permission", "sudo", "admin", "namespace", "tenant", "issuer", "expiry",
        "expired", "notafter", "notbefore", "redirect", "serialnumber", "certid", "ocsp", "crl",
        "nofollow", "readonly", "symlink", "o_trunc", "o_creat", "o_wronly", "o_rdwr", "o_append",
        "policy", "scope", "signature", "digest", "algorithm", "kid", "csrf", "host",
        "has_perm", "hasperm", "is_active", "isactive", "enabled", "disabled",
        "role", "group", "is_superuser", "superuser",
    ];
    HIGH.iter().any(|h| l.contains(h))
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn file_stem_lower(path: &str) -> String {
    let fname = path.rsplit('/').next().unwrap_or(path);
    fname
        .split('.')
        .next()
        .unwrap_or(fname)
        .to_ascii_lowercase()
}

fn dir_segments_lower(path: &str) -> Vec<String> {
    parent_dir(path)
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn is_common_iface_method(callee: &str) -> bool {
    matches!(
        callee.to_ascii_lowercase().as_str(),
        "validate"
            | "verify"
            | "check"
            | "servehttp"
            | "handle"
            | "close"
            | "string"
            | "error"
            | "write"
            | "read"
    )
}

fn strip_known_ext(seg: &str) -> &str {
    for ext in [
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".go", ".java", ".h", ".hpp",
        ".hh", ".c", ".cc", ".cpp",
    ] {
        if let Some(stripped) = seg.strip_suffix(ext) {
            return stripped;
        }
    }
    seg
}

fn resolve_relative_segments(base_dir: &[String], rel_parts: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = base_dir.to_vec();
    for (idx, part) in rel_parts.iter().enumerate() {
        let p = part.trim();
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." {
            out.pop();
            continue;
        }
        let cleaned = if idx + 1 == rel_parts.len() {
            strip_known_ext(p)
        } else {
            p
        };
        if !cleaned.is_empty() {
            out.push(cleaned.to_ascii_lowercase());
        }
    }
    out
}

fn file_matches_caller_imports(
    caller_file: &str,
    caller_imports: &[String],
    lang: SourceLang,
    target_file: &str,
) -> bool {
    if caller_imports.is_empty() {
        return false;
    }

    let caller_dir = dir_segments_lower(caller_file);
    let caller_stem = file_stem_lower(caller_file);
    let target_dir = dir_segments_lower(target_file);
    let target_stem = file_stem_lower(target_file);
    let target_is_index = matches!(target_stem.as_str(), "mod" | "lib" | "index" | "__init__");

    let mut target_full_stem = target_dir.clone();
    if !target_is_index && !target_stem.is_empty() {
        target_full_stem.push(target_stem.clone());
    }

    // Strip standard language source roots where imports omit them
    let rust_full_stem: Vec<String> = if target_full_stem.first().map(String::as_str) == Some("src")
    {
        target_full_stem[1..].to_vec()
    } else {
        target_full_stem.clone()
    };
    let rust_dir: Vec<String> = if target_dir.first().map(String::as_str) == Some("src") {
        target_dir[1..].to_vec()
    } else {
        target_dir.clone()
    };

    let strip_java_root = |segs: &[String]| -> Vec<String> {
        if segs.len() >= 3
            && segs[0] == "src"
            && (segs[1] == "main" || segs[1] == "test")
            && segs[2] == "java"
        {
            segs[3..].to_vec()
        } else if segs.len() >= 2 && segs[0] == "src" && segs[1] == "java" {
            segs[2..].to_vec()
        } else if segs.first().map(String::as_str) == Some("src") {
            segs[1..].to_vec()
        } else {
            segs.to_vec()
        }
    };
    let java_full_stem = strip_java_root(&target_full_stem);
    let java_dir = strip_java_root(&target_dir);

    for raw_imp in caller_imports {
        let imp = raw_imp.trim();
        if imp.is_empty() {
            continue;
        }
        match lang {
            SourceLang::Go => {
                let imp_segs: Vec<String> = imp
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect();
                if !target_dir.is_empty() && imp_segs.ends_with(&target_dir) {
                    return true;
                }
            }
            SourceLang::Rust => {
                let parts: Vec<&str> = imp
                    .split("::")
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "*")
                    .collect();
                if parts.is_empty() {
                    continue;
                }
                if parts[0] == "super" || parts[0] == "self" {
                    let mut cur = caller_dir.clone();
                    if !matches!(caller_stem.as_str(), "mod" | "lib" | "main") {
                        cur.push(caller_stem.clone());
                    }
                    let mut idx = 0usize;
                    while idx < parts.len() {
                        if parts[idx] == "super" {
                            cur.pop();
                            idx += 1;
                        } else if parts[idx] == "self" {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    for seg in &parts[idx..] {
                        cur.push(seg.to_ascii_lowercase());
                    }
                    if cur == target_full_stem || (!target_dir.is_empty() && cur == target_dir) {
                        return true;
                    }
                    if cur.len() >= 2 {
                        let parent = &cur[..cur.len() - 1];
                        if parent == target_full_stem.as_slice()
                            || (!target_dir.is_empty() && parent == target_dir.as_slice())
                        {
                            return true;
                        }
                    }
                } else {
                    let start = if parts[0] == "crate" { 1 } else { 0 };
                    let imp_segs: Vec<String> = parts[start..]
                        .iter()
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                    if imp_segs.is_empty() {
                        continue;
                    }
                    if imp_segs == rust_full_stem
                        || (!rust_dir.is_empty() && imp_segs == rust_dir)
                        || imp_segs == target_full_stem
                        || (!target_dir.is_empty() && imp_segs == target_dir)
                    {
                        return true;
                    }
                    if imp_segs.len() >= 2 {
                        let parent = &imp_segs[..imp_segs.len() - 1];
                        if parent == rust_full_stem.as_slice()
                            || (!rust_dir.is_empty() && parent == rust_dir.as_slice())
                            || parent == target_full_stem.as_slice()
                            || (!target_dir.is_empty() && parent == target_dir.as_slice())
                        {
                            return true;
                        }
                    }
                    // `mod sibling;` declared inside caller's directory
                    if imp_segs.len() == 1 {
                        let mut sib = caller_dir.clone();
                        sib.push(imp_segs[0].clone());
                        if sib == target_full_stem || (!target_dir.is_empty() && sib == target_dir) {
                            return true;
                        }
                    }
                }
            }
            SourceLang::Python => {
                if imp.starts_with('.') {
                    let dots = imp.chars().take_while(|&c| c == '.').count();
                    let mut base = caller_dir.clone();
                    for _ in 1..dots {
                        base.pop();
                    }
                    let rest = &imp[dots..];
                    for seg in rest.split('.').filter(|s| !s.is_empty()) {
                        base.push(seg.to_ascii_lowercase());
                    }
                    if base == target_full_stem || (!target_dir.is_empty() && base == target_dir) {
                        return true;
                    }
                    if base.len() >= 2 {
                        let parent = &base[..base.len() - 1];
                        if parent == target_full_stem.as_slice()
                            || (!target_dir.is_empty() && parent == target_dir.as_slice())
                        {
                            return true;
                        }
                    }
                } else {
                    let imp_segs: Vec<String> = imp
                        .split('.')
                        .filter(|s| !s.is_empty() && *s != "*")
                        .map(str::to_ascii_lowercase)
                        .collect();
                    if imp_segs.is_empty() {
                        continue;
                    }
                    if imp_segs == target_full_stem
                        || (!target_dir.is_empty() && imp_segs == target_dir)
                    {
                        return true;
                    }
                    if imp_segs.len() >= 2 {
                        let parent = &imp_segs[..imp_segs.len() - 1];
                        if parent == target_full_stem.as_slice()
                            || (!target_dir.is_empty() && parent == target_dir.as_slice())
                            || target_full_stem.ends_with(&imp_segs)
                            || (!target_dir.is_empty() && target_dir.ends_with(&imp_segs))
                        {
                            return true;
                        }
                    }
                }
            }
            SourceLang::TypeScript => {
                if imp.starts_with("./") || imp.starts_with("../") {
                    let parts: Vec<&str> = imp.split('/').collect();
                    let resolved = resolve_relative_segments(&caller_dir, &parts);
                    if resolved == target_full_stem
                        || (!target_dir.is_empty() && resolved == target_dir)
                    {
                        return true;
                    }
                } else {
                    let trimmed = imp
                        .strip_prefix("@/")
                        .or_else(|| imp.strip_prefix("~/"))
                        .unwrap_or(imp);
                    let raw_parts: Vec<&str> =
                        trimmed.split('/').filter(|s| !s.is_empty()).collect();
                    let imp_segs: Vec<String> = raw_parts
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            if i + 1 == raw_parts.len() {
                                strip_known_ext(s).to_ascii_lowercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    if imp_segs == target_full_stem
                        || (!target_dir.is_empty() && imp_segs == target_dir)
                        || (imp_segs.len() >= 2
                            && (target_full_stem.ends_with(&imp_segs)
                                || (!target_dir.is_empty() && target_dir.ends_with(&imp_segs))))
                    {
                        return true;
                    }
                }
            }
            SourceLang::Java => {
                let imp_segs: Vec<String> = imp
                    .split('.')
                    .filter(|s| !s.is_empty() && *s != "*")
                    .map(str::to_ascii_lowercase)
                    .collect();
                if imp_segs.is_empty() {
                    continue;
                }
                if imp_segs == java_full_stem
                    || (!java_dir.is_empty() && imp_segs == java_dir)
                    || java_full_stem.ends_with(&imp_segs)
                    || (!java_dir.is_empty() && java_dir.ends_with(&imp_segs))
                {
                    return true;
                }
                if imp_segs.len() >= 2 {
                    let parent = &imp_segs[..imp_segs.len() - 1];
                    if parent == java_full_stem.as_slice() || java_full_stem.ends_with(parent) {
                        return true;
                    }
                }
            }
            SourceLang::C | SourceLang::Cpp => {
                let parts: Vec<&str> = imp.split('/').filter(|s| !s.is_empty()).collect();
                if imp.starts_with("./") || imp.starts_with("../") {
                    let resolved = resolve_relative_segments(&caller_dir, &parts);
                    if resolved == target_full_stem {
                        return true;
                    }
                } else {
                    let imp_segs: Vec<String> = parts
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            if i + 1 == parts.len() {
                                strip_known_ext(s).to_ascii_lowercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    if imp_segs == target_full_stem
                        || (imp_segs.len() >= 2 && target_full_stem.ends_with(&imp_segs))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn receiver_matches_caller(
    caller: &FunctionIR,
    target: &FunctionIR,
    qualifiers: &[&str],
) -> bool {
    if target.receiver.is_some() && target.receiver == caller.receiver {
        return true;
    }
    if let Some(trecv) = target.receiver.as_deref() {
        if qualifiers.iter().any(|q| q.eq_ignore_ascii_case(trecv)) {
            return true;
        }
    }
    target.receiver.is_none() && caller.receiver.is_none()
}

fn qualifier_matches_target(target: &FunctionIR, qualifiers: &[&str]) -> bool {
    let t_stem = file_stem_lower(&target.file);
    let t_last_dir = parent_dir(&target.file)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    for q in qualifiers {
        let ql = q.to_ascii_lowercase();
        if target
            .receiver
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case(q))
        {
            return true;
        }
        if !t_stem.is_empty() && ql == t_stem {
            return true;
        }
        if !t_last_dir.is_empty() && ql == t_last_dir {
            return true;
        }
    }
    false
}

fn top_subsystem(path: &str) -> String {
    let dir = parent_dir(path);
    let parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("{}/{}", parts[0], parts[1])
    } else if let Some(first) = parts.first() {
        (*first).to_string()
    } else {
        "root".to_string()
    }
}

fn entry_family(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    if l.starts_with("authorize") {
        Some("authorize")
    } else if l.starts_with("verify") {
        Some("verify")
    } else if l.starts_with("validate") {
        Some("validate")
    } else if l.starts_with("authenticate") || l.starts_with("authn") {
        Some("authenticate")
    } else if l.starts_with("handle") || (l.starts_with("serve") && !l.starts_with("server")) {
        Some("handler")
    } else if l.starts_with("open") || l.starts_with("stat") || l.starts_with("read") || l.starts_with("write") {
        Some("io_access")
    } else if l.starts_with("create") || l.starts_with("update") || l.starts_with("delete") || l.starts_with("put") || l.starts_with("revoke") || l.starts_with("renew") || l.starts_with("sign") || l.starts_with("issue") {
        Some("mutation_or_issue")
    } else if l.starts_with("process") || l.starts_with("execute") || l.starts_with("eval") || l.starts_with("enforce") || l.starts_with("check") {
        Some("policy_exec")
    } else {
        None
    }
}

struct RepoCallGraph {
    /// Directed edges: caller idx -> vec of callee indices
    edges: Vec<Vec<usize>>,
    /// Reverse edges: callee idx -> vec of caller indices
    inbound_edges: Vec<Vec<usize>>,
    /// Direct security guard tokens & guard-helper calls per function
    direct_guards: Vec<BTreeSet<String>>,
    /// Transitive effective guards up to MAX_CALL_HOPS
    effective_guards: Vec<BTreeSet<String>>,
    /// Transitive reachable privileged sinks: func_idx -> map<sink_key, (category, shortest_call_path)>
    reachable_sinks: Vec<BTreeMap<String, (String, Vec<String>)>>,
}

impl RepoCallGraph {
    fn build(funcs: &[FunctionIR]) -> Self {
        let n = funcs.len();
        let mut by_file_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut by_dir_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();

        for (idx, f) in funcs.iter().enumerate() {
            let dir = parent_dir(&f.file).to_string();
            by_file_name
                .entry((f.file.clone(), f.name.clone()))
                .or_default()
                .push(idx);
            by_dir_name
                .entry((dir, f.name.clone()))
                .or_default()
                .push(idx);
            by_name.entry(f.name.clone()).or_default().push(idx);
        }

        // Resolve call edges across files/packages/imports/receivers ranked by specificity:
        // (1) Same file + matching receiver (or same-file free/unambiguous helper)
        // (2) Same directory/package + matching receiver (or same-dir free/unambiguous helper)
        // (3) File whose directory/stem matches one of caller's imports
        // (4) Unique global definition (ONLY if callee >= 8 chars AND exactly 1 definition in repo)
        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut inbound_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut direct_guards: Vec<BTreeSet<String>> = Vec::with_capacity(n);

        for (idx, f) in funcs.iter().enumerate() {
            let dir = parent_dir(&f.file).to_string();
            let mut gset = f.guard_idents.clone();
            let mut targets_set: BTreeSet<usize> = BTreeSet::new();

            // Index call qualifiers (`recv.method` -> qualifiers for `method`) for receiver/package disambiguation
            let mut qualifiers_by_callee: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for qc in &f.qualified_calls {
                if let Some((qual_part, method)) = qc.rsplit_once('.') {
                    let last_qual = qual_part.rsplit('.').next().unwrap_or(qual_part);
                    if !last_qual.is_empty() {
                        qualifiers_by_callee
                            .entry(method)
                            .or_default()
                            .push(last_qual);
                    }
                }
            }

            for callee in &f.calls {
                if is_guard_call(callee) {
                    gset.insert(format!("call:{}", callee.to_ascii_lowercase()));
                }
                if callee == &f.name || is_generic_callee(callee) {
                    continue;
                }
                let quals: &[&str] = qualifiers_by_callee
                    .get(callee.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                // Rank 1: Same file + matching receiver (falling back to same-file free/unique helper)
                if let Some(file_cands) = by_file_name.get(&(f.file.clone(), callee.clone())) {
                    let same_lang: Vec<usize> = file_cands
                        .iter()
                        .copied()
                        .filter(|&t| t != idx && funcs[t].language == f.language)
                        .collect();
                    let recv_hits: Vec<usize> = same_lang
                        .iter()
                        .copied()
                        .filter(|&t| receiver_matches_caller(f, &funcs[t], quals))
                        .collect();
                    if !recv_hits.is_empty() {
                        targets_set.extend(recv_hits);
                        continue;
                    }
                    let free_or_unique: Vec<usize> = same_lang
                        .iter()
                        .copied()
                        .filter(|&t| {
                            funcs[t].receiver.is_none()
                                || (same_lang.len() == 1 && !is_common_iface_method(callee))
                        })
                        .collect();
                    if !free_or_unique.is_empty() {
                        targets_set.extend(free_or_unique);
                        continue;
                    }
                }

                // Rank 2: Same directory/package + matching receiver (falling back to same-dir free/unique helper)
                if let Some(dir_cands) = by_dir_name.get(&(dir.clone(), callee.clone())) {
                    let same_lang: Vec<usize> = dir_cands
                        .iter()
                        .copied()
                        .filter(|&t| t != idx && funcs[t].language == f.language)
                        .collect();
                    let recv_hits: Vec<usize> = same_lang
                        .iter()
                        .copied()
                        .filter(|&t| receiver_matches_caller(f, &funcs[t], quals))
                        .collect();
                    if !recv_hits.is_empty() {
                        targets_set.extend(recv_hits);
                        continue;
                    }
                    let free_or_unique: Vec<usize> = same_lang
                        .iter()
                        .copied()
                        .filter(|&t| {
                            funcs[t].receiver.is_none()
                                || (same_lang.len() == 1 && !is_common_iface_method(callee))
                        })
                        .collect();
                    if !free_or_unique.is_empty() {
                        targets_set.extend(free_or_unique);
                        continue;
                    }
                }

                let Some(global_cands) = by_name.get(callee) else {
                    continue;
                };
                let same_lang_global: Vec<usize> = global_cands
                    .iter()
                    .copied()
                    .filter(|&t| t != idx && funcs[t].language == f.language)
                    .collect();
                if same_lang_global.is_empty() {
                    continue;
                }

                // Rank 3: File whose directory/stem matches one of caller's imports
                let imported: Vec<usize> = same_lang_global
                    .iter()
                    .copied()
                    .filter(|&t| {
                        file_matches_caller_imports(
                            &f.file,
                            &f.imports,
                            f.language,
                            &funcs[t].file,
                        )
                    })
                    .collect();
                if !imported.is_empty() {
                    if imported.len() > 1 && !quals.is_empty() {
                        let narrowed: Vec<usize> = imported
                            .iter()
                            .copied()
                            .filter(|&t| qualifier_matches_target(&funcs[t], quals))
                            .collect();
                        if !narrowed.is_empty() {
                            targets_set.extend(narrowed);
                            continue;
                        }
                    }
                    targets_set.extend(imported);
                    continue;
                }

                // Rank 4: Unique global definition (ONLY if callee >= 8 chars AND only 1 definition across repo)
                if callee.len() >= 8 && same_lang_global.len() == 1 {
                    targets_set.insert(same_lang_global[0]);
                }
            }
            targets_set.remove(&idx);
            for &t in &targets_set {
                inbound_edges[t].push(idx);
            }
            edges[idx] = targets_set.into_iter().collect();
            direct_guards.push(gset);
        }

        // Propagate effective guards up to MAX_CALL_HOPS
        let mut effective_guards = direct_guards.clone();
        for _ in 0..MAX_CALL_HOPS {
            let prev = effective_guards.clone();
            let mut changed = false;
            for idx in 0..n {
                for &callee_idx in &edges[idx] {
                    for g in &prev[callee_idx] {
                        if effective_guards[idx].insert(g.clone()) {
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Count inbound callers of repo-internal functions that themselves touch privileged sinks or are named like sinks
        let mut reachable_sinks: Vec<BTreeMap<String, (String, Vec<String>)>> = vec![BTreeMap::new(); n];

        for start_idx in 0..n {
            let mut visited: BTreeSet<usize> = BTreeSet::new();
            let mut q: VecDeque<(usize, usize, Vec<String>)> = VecDeque::new();
            visited.insert(start_idx);
            q.push_back((start_idx, 0, vec![funcs[start_idx].full_symbol.clone()]));

            while let Some((curr, depth, path)) = q.pop_front() {
                let f = &funcs[curr];
                // 1. Check qualified receiver.method calls for privileged sinks (eliminates bare create/put/open FPs)
                for qcall in &f.qualified_calls {
                    if let Some(cat) = classify_qualified_sink(qcall) {
                        // Exclude Rust `RwLock::write()` lock acquisitions (`FOO.write().await` / `.write().unwrap()`)
                        if cat == "privileged_store_write" && f.language == SourceLang::Rust {
                            if let Some((_, m)) = qcall.rsplit_once('.') {
                                if m == "write" && f.body_text.contains(&format!("{qcall}()")) {
                                    continue;
                                }
                            }
                        }
                        // Exclude Java method-local `HashMap`/`LinkedHashMap`/`TreeMap` `.put(...)` from privileged_store_write
                        if cat == "privileged_store_write" && f.language == SourceLang::Java {
                            if let Some((recv, _)) = qcall.rsplit_once('.') {
                                let is_local_map = f.body_text.contains(&format!("{recv} = new HashMap"))
                                    || f.body_text.contains(&format!("{recv} = new LinkedHashMap"))
                                    || f.body_text.contains(&format!("{recv} = new TreeMap"));
                                if is_local_map {
                                    continue;
                                }
                            }
                        }
                        let sink_key = format!("{cat}::{qcall}");
                        if !reachable_sinks[start_idx].contains_key(&sink_key) {
                            let mut full_path = path.clone();
                            full_path.push(qcall.clone());
                            reachable_sinks[start_idx]
                                .insert(sink_key, (cat.to_string(), full_path));
                        }
                    }
                }
                // 2. Check unambiguous direct external or internal calls for privileged sinks
                for callee in &f.calls {
                    // In Java, `Set.removeAll` / `List.removeAll` is a collection op, not `os.RemoveAll`.
                    if f.language == SourceLang::Java && callee.eq_ignore_ascii_case("removeall") {
                        continue;
                    }
                    if let Some(cat) = classify_privileged_sink(callee) {
                        let sink_key = format!("{cat}::{callee}");
                        if !reachable_sinks[start_idx].contains_key(&sink_key) {
                            let mut full_path = path.clone();
                            full_path.push(callee.clone());
                            reachable_sinks[start_idx]
                                .insert(sink_key, (cat.to_string(), full_path));
                        }
                    }
                }
                if depth >= MAX_SINK_HOPS {
                    continue;
                }
                for &next_idx in &edges[curr] {
                    if visited.insert(next_idx) {
                        let mut next_path = path.clone();
                        next_path.push(funcs[next_idx].full_symbol.clone());
                        // Only record internal shared sinks when unambiguously security-privileged
                        if let Some(cat) = classify_privileged_sink(&funcs[next_idx].name) {
                            let sink_key = format!("internal::{}::{}", funcs[next_idx].file, funcs[next_idx].full_symbol);
                            reachable_sinks[start_idx]
                                .entry(sink_key)
                                .or_insert_with(|| (cat.to_string(), next_path.clone()));
                        }
                        q.push_back((next_idx, depth + 1, next_path));
                    }
                }
            }
        }

        Self {
            edges,
            inbound_edges,
            direct_guards,
            effective_guards,
            reachable_sinks,
        }
    }

    /// True if `src` reaches `dst` within `MAX_CALL_HOPS` call edges (used to avoid flagging a callee against its own caller/dispatcher).
    fn reaches(&self, src: usize, dst: usize) -> bool {
        if src == dst {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        visited.insert(src);
        q.push_back((src, 0usize));
        while let Some((curr, depth)) = q.pop_front() {
            if depth >= MAX_CALL_HOPS {
                continue;
            }
            for &nxt in &self.edges[curr] {
                if nxt == dst {
                    return true;
                }
                if visited.insert(nxt) {
                    q.push_back((nxt, depth + 1));
                }
            }
        }
        false
    }
}

/// Cross-file Sink-to-Guard Parity Graph analyzer (`SIBLING_SINK_GUARD_PARITY`).
pub fn analyze_sink_guard_parity(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    if funcs.len() < 2 {
        return;
    }
    let cg = RepoCallGraph::build(funcs);

    // Build clusters keyed by (language, subsystem, entry_family, sink_key) AND cross-file receiver interface families
    // (e.g., different provisioner implementations in the same directory/subsystem implementing `Authorize*` or reaching the same sink).
    let mut clusters: BTreeMap<(&'static str, String, String, String), Vec<(usize, String, Vec<String>)>> = BTreeMap::new();

    for (idx, f) in funcs.iter().enumerate() {
        // Skip frontend browser UI components (localStorage/DOM state is not a server sink)
        if crate::is_frontend_ui_file(&f.file) {
            continue;
        }
        // Skip Go 1.24+ `*os.Root` kernel-confined helpers (e.g., `createIfNotExists(root *os.Root, ...)`)
        if f.language == SourceLang::Go && f.param_sig.contains("*os.Root") {
            continue;
        }
        // Skip Java constructors (`Foo.<init>` or method name matching class receiver)
        if f.language == SourceLang::Java
            && (f.name == "<init>" || f.receiver.as_deref() == Some(f.name.as_str()))
        {
            continue;
        }
        // Skip non-*_test.go Go test helpers taking `testing.T`/`testing.B`/`testing.TB`
        if f.language == SourceLang::Go
            && (f.param_sig.contains("testing.T")
                || f.param_sig.contains("testing.B")
                || f.param_sig.contains("testing.TB"))
        {
            continue;
        }
        // Skip unconditional fail-closed stub implementations (e.g. NotImplemented / always-deny / build-tag disabled stubs)
        let is_not_impl_stub = (f.body_text.contains("StatusNotImplemented")
            || f.body_text.to_ascii_lowercase().contains("\"not implemented\"")
            || f.body_text.contains("ErrNotImplemented")
            || f.body_text.contains("raise NotImplementedError")
            || f.body_text.contains("unimplemented!(")
            || f.body_text.contains("todo!("))
            && f.end_line.saturating_sub(f.start_line) <= 12;
        let is_always_deny_stub = f.end_line.saturating_sub(f.start_line) <= 6
            && (f.body_text.contains("ErrForbidden") || f.body_text.contains("ErrUnauthorized"))
            && !f.body_text.contains("return nil");
        let is_disabled_zero_stub = f.end_line.saturating_sub(f.start_line) <= 4
            && f.if_branches.is_empty()
            && f.loops.is_empty()
            && f.body_text.contains("false")
            && f.receiver
                .as_deref()
                .map(|r| {
                    let rl = r.to_ascii_lowercase();
                    rl.contains("disabled") || rl.contains("noop") || rl.contains("nop") || rl.contains("stub")
                })
                .unwrap_or_else(|| f.file.to_ascii_lowercase().contains("disabled"));
        if is_not_impl_stub || is_always_deny_stub || is_disabled_zero_stub {
            continue;
        }
        // Skip very small 1-5 line pure forwarding wrappers that already inherit guards
        let line_span = f.end_line.saturating_sub(f.start_line);
        if line_span <= 5 && !cg.edges[idx].is_empty() && cg.effective_guards[idx].len() > cg.direct_guards[idx].len() {
            continue;
        }

        let fam = entry_family(&f.name);
        let subsys = top_subsystem(&f.file);
        let lang_str = f.language.as_str();

        // 1. Sink-clustered parity (cross-file within subsystem): functions reaching the SAME privileged sink
        for (sink_key, (cat, call_path)) in &cg.reachable_sinks[idx] {
            if let Some(fam_name) = fam {
                clusters
                    .entry((lang_str, subsys.clone(), fam_name.to_string(), sink_key.clone()))
                    .or_default()
                    .push((idx, cat.clone(), call_path.clone()));
            }
        }

        // 2. Cross-file sibling method parity: compare implementations of the SAME interface/method name
        // across different files/receivers within the same directory (e.g., sibling implementations of
        // `AuthorizeSign`, `Verify`, or `Authenticate`), without lumping unrelated helpers together.
        if let Some(fam_name) = fam {
            if matches!(fam_name, "authorize" | "verify" | "validate" | "authenticate" | "handler") {
                let dir_key = parent_dir(&f.file).to_string();
                let method_key = f.name.to_ascii_lowercase();
                let cluster_key = (
                    lang_str,
                    dir_key,
                    format!("xfile:{method_key}"),
                    format!("method_family::{method_key}"),
                );
                let first_sink_path = cg.reachable_sinks[idx]
                    .values()
                    .next()
                    .map(|(_, p)| p.clone())
                    .unwrap_or_else(|| vec![f.full_symbol.clone()]);
                clusters
                    .entry(cluster_key)
                    .or_default()
                    .push((idx, "cross_file_family".to_string(), first_sink_path));
            }
        }
    }

    // Collect best parity gap per function (at most one highest-signal candidate per function)
    let mut best_per_func: BTreeMap<usize, (usize, SeamCandidate)> = BTreeMap::new();

    for ((_lang, _subsys, fam_tag, sink_key), members) in clusters {
        // Skip singleton clusters AND oversized universal-hook fan-out clusters (e.g. global page renderers / notification hooks)
        if members.len() < 2 || members.len() > MAX_PARITY_CLUSTER_SIZE {
            continue;
        }
        // Require at least 2 distinct symbols
        let distinct_syms: BTreeSet<&str> = members
            .iter()
            .map(|(i, _, _)| funcs[*i].full_symbol.as_str())
            .collect();
        if distinct_syms.len() < 2 {
            continue;
        }
        // Check if this cluster actually spans multiple files (the core v1.5 cross-file capability)
        let distinct_files: BTreeSet<&str> = members
            .iter()
            .map(|(i, _, _)| funcs[*i].file.as_str())
            .collect();
        let is_cross_file = distinct_files.len() >= 2;
        // For `xfile:*` clusters, require cross-file siblings so we don't duplicate single-file `sibling_drift`
        if fam_tag.starts_with("xfile:") && !is_cross_file {
            continue;
        }

        // Count high-signal guards across cluster members
        let mut guard_members: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &(m_idx, _, _) in &members {
            for g in &cg.effective_guards[m_idx] {
                if is_high_signal_parity_guard(g) {
                    guard_members.entry(g.clone()).or_default().push(m_idx);
                }
            }
        }

        // Determine consensus guards for this sink cluster
        let cluster_len = members.len();
        let mut consensus_guards: Vec<(String, Vec<usize>)> = Vec::new();
        for (g, holders) in guard_members {
            let count = holders.len();
            // Majority invariant (>= 50% of cluster and at least 2 enforcing siblings, OR 1-of-2 when the enforcing peer has >=2 high-signal guards and target has 0)
            let is_majority = count >= 2 && count * 2 >= cluster_len;
            let is_strict_pair = cluster_len == 2 && count == 1;
            if is_majority || is_strict_pair {
                consensus_guards.push((g, holders));
            }
        }
        if consensus_guards.is_empty() {
            continue;
        }

        for &(m_idx, ref sink_cat, ref call_path) in &members {
            let f = &funcs[m_idx];
            let m_guards = &cg.effective_guards[m_idx];
            let body_l = f.body_text.to_ascii_lowercase();

            // Skip unimplemented/noop interface stubs
            let is_stub_receiver = f
                .receiver
                .as_deref()
                .map(|r| {
                    let rl = r.to_ascii_lowercase();
                    rl.starts_with("unimplemented")
                        || rl.starts_with("noop")
                        || rl.starts_with("nop")
                        || rl.ends_with("stub")
                })
                .unwrap_or(false)
                || (f.end_line.saturating_sub(f.start_line) <= 6
                    && (body_l.contains("unimplementederror(")
                        || body_l.contains("notimplementederror")
                        || body_l.contains("unimplemented!(")));
            if is_stub_receiver {
                continue;
            }

            let mut missing_guards: Vec<String> = Vec::new();
            let mut enforcing_siblings: BTreeSet<String> = BTreeSet::new();

            for (g, holders) in &consensus_guards {
                let raw_tok = g.strip_prefix("call:").unwrap_or(g);
                if !m_guards.contains(g) && !body_l.contains(&raw_tok.to_ascii_lowercase()) {
                    // For a 2-member cluster, only treat `g` as missing if the other member has >= 2 high-signal guards
                    // and `m` has significantly fewer (prevents noisy 1-guard vs 1-guard diffs).
                    if cluster_len == 2 {
                        let peer_idx = holders[0];
                        let peer_hi = cg.effective_guards[peer_idx]
                            .iter()
                            .filter(|x| is_high_signal_parity_guard(x))
                            .count();
                        let self_hi = m_guards
                            .iter()
                            .filter(|x| is_high_signal_parity_guard(x))
                            .count();
                        if peer_hi < 2 || self_hi * 2 >= peer_hi {
                            continue;
                        }
                    }
                    let non_caller_holders: Vec<usize> = holders
                        .iter()
                        .copied()
                        .filter(|&h_idx| {
                            h_idx != m_idx
                                && !cg.reaches(m_idx, h_idx)
                                && !cg.reaches(h_idx, m_idx)
                                && !call_path.iter().any(|p| p == &funcs[h_idx].full_symbol)
                        })
                        .collect();
                    if non_caller_holders.is_empty() {
                        continue;
                    }
                    missing_guards.push(g.clone());
                    for h_idx in non_caller_holders {
                        enforcing_siblings.insert(format!(
                            "{} ({}:{})",
                            funcs[h_idx].full_symbol, funcs[h_idx].file, funcs[h_idx].start_line
                        ));
                    }
                }
            }

            let has_discard = !f.discarded_vars.is_empty();
            let threshold_met = missing_guards.len() >= 2
                || (has_discard && !missing_guards.is_empty())
                || (missing_guards.len() == 1 && enforcing_siblings.len() >= 3);

            if !threshold_met || enforcing_siblings.is_empty() {
                continue;
            }

            let enforcing_vec: Vec<String> = enforcing_siblings.into_iter().take(6).collect();
            // 1-hop inbound caller guard check: if direct callers in the same subsystem already enforce
            // every missing guard (or an overarching authz/RBAC gate), annotate & downgrade severity.
            let subsys_m = top_subsystem(&f.file);
            let same_subsys_callers: Vec<usize> = cg.inbound_edges[m_idx]
                .iter()
                .copied()
                .filter(|&c_idx| top_subsystem(&funcs[c_idx].file) == subsys_m)
                .collect();
            let caller_guarded = !same_subsys_callers.is_empty()
                && same_subsys_callers.iter().all(|&c_idx| {
                    let caller = &funcs[c_idx];
                    // Avoid flow-insensitive false demotion in monolithic multi-arm dispatchers
                    // (`match`/`switch` routers spanning >80 lines): require the guard to dominate
                    // the callsite (appear before the first dispatch keyword or immediately above
                    // the call to `f.name` within the same match/case arm).
                    let is_monolithic_dispatcher = caller.end_line.saturating_sub(caller.start_line) > 80
                        && (caller.body_text.contains("match ") || caller.body_text.contains("switch "));
                    if is_monolithic_dispatcher {
                        let cb_l = caller.body_text.to_ascii_lowercase();
                        let fn_needle = format!("{}(", f.name.to_ascii_lowercase());
                        let dispatch_pos = cb_l
                            .find("match ")
                            .into_iter()
                            .chain(cb_l.find("switch "))
                            .min()
                            .unwrap_or(0);
                        let preamble = &cb_l[..dispatch_pos];
                        let pre_has_gate = preamble.contains("authorize")
                            || preamble.contains("rbac")
                            || preamble.contains("has_perm")
                            || preamble.contains("check_object_permissions");
                        let arm_has_gate = cb_l.find(&fn_needle).map(|call_pos| {
                            let win_start = call_pos.saturating_sub(320);
                            let arm_prefix = &cb_l[win_start..call_pos];
                            // Only inspect text after the most recent match/case arm header (`=>` or `case `)
                            let arm_local = arm_prefix
                                .rsplit("=>")
                                .next()
                                .unwrap_or(arm_prefix)
                                .rsplit("case ")
                                .next()
                                .unwrap_or(arm_prefix);
                            arm_local.contains("authenticate")
                                || arm_local.contains("authorize")
                                || arm_local.contains("rbac")
                                || arm_local.contains("has_perm")
                                || missing_guards.iter().all(|mg| {
                                    let tok = mg.strip_prefix("call:").unwrap_or(mg).to_ascii_lowercase();
                                    arm_local.contains(&tok)
                                })
                        }).unwrap_or(false);
                        return pre_has_gate || arm_has_gate;
                    }
                    let c_guards = &cg.effective_guards[c_idx];
                    missing_guards.iter().all(|mg| c_guards.contains(mg))
                        || c_guards.iter().any(|g| {
                            let gl = g.to_ascii_lowercase();
                            gl.contains("authorize")
                                || gl.contains("rbac")
                                || gl.contains("has_perm")
                                || gl.contains("check_object_permissions")
                        })
                });

            let mut severity = if (has_discard && !missing_guards.is_empty())
                || (missing_guards.len() >= 3 && enforcing_vec.len() >= 2)
            {
                Severity::Critical
            } else if missing_guards.len() >= 2 {
                Severity::High
            } else {
                Severity::Medium
            };
            if caller_guarded {
                severity = match severity {
                    Severity::Critical => Severity::Medium,
                    Severity::High => Severity::Low,
                    other => other,
                };
            }
            let confidence = (0.72
                + 0.06 * (missing_guards.len().min(3) as f64)
                + if is_cross_file { 0.05 } else { 0.0 }
                + if has_discard { 0.08 } else { 0.0 }
                - if caller_guarded { 0.20 } else { 0.0 })
                .clamp(0.45, 0.96);

            let display_sink = sink_key
                .rsplit("::")
                .next()
                .unwrap_or(sink_key.as_str());

            let score = missing_guards.len() * 10 + enforcing_vec.len() * 3 + if is_cross_file { 5 } else { 0 };
            let cand = SeamCandidate {
                id: String::new(),
                generator: "SIBLING_SINK_GUARD_PARITY".into(),
                severity,
                confidence,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Sink-to-guard parity gap in `{}` reaching `{}`: omits {} guard(s) enforced by {} sibling(s)",
                    f.full_symbol,
                    display_sink,
                    missing_guards.len(),
                    enforcing_vec.len()
                ),
                evidence: json!({
                    "sink": sink_key,
                    "sink_category": sink_cat,
                    "enforcing_siblings": enforcing_vec,
                    "missing_guards": missing_guards,
                    "call_path": call_path,
                    "cross_file": is_cross_file,
                    "caller_guarded": caller_guarded,
                    "cluster_size": cluster_len,
                    "member_guard_count": m_guards.len(),
                    "discarded_vars": f.discarded_vars.iter().map(|(ln, v)| format!("L{ln}:{v}")).collect::<Vec<_>>(),
                }),
                z3_obligations: vec![],
            };
            let replace = best_per_func
                .get(&m_idx)
                .map(|(prev_score, _)| score > *prev_score)
                .unwrap_or(true);
            if replace {
                best_per_func.insert(m_idx, (score, cand));
            }
        }
    }

    for (_, (_, cand)) in best_per_func {
        out.push(cand);
    }
}

// =============================================================================
// New Structural Analyzer 1: LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT
// =============================================================================

pub fn analyze_lexical_path_without_kernel_confinement(
    funcs: &[FunctionIR],
    out: &mut Vec<SeamCandidate>,
) {
    // Index lexical-only path-sanitization helpers per directory (e.g. Rust `sanitize_path`, `to_path_buf`)
    // so callers performing FS opens on their output are also caught across 1 hop.
    let mut lexical_helpers_by_dir: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in funcs {
        let bl = f.body_text.to_ascii_lowercase();
        let is_rust_lex_helper = f.language == SourceLang::Rust
            && (f.body_text.contains("starts_with(\"..\")")
                || (f.body_text.contains("to_path_buf(")
                    && (bl.contains("path_segment") || bl.contains("uri_segment") || bl.contains("uri") || f.body_text.contains("..")))
                || (f.body_text.contains("percent_decode") && f.body_text.contains("PathBuf")))
            && !bl.contains("canonicalize")
            && !bl.contains("o_nofollow")
            && !bl.contains("openat2")
            && !bl.contains("cap_std");
        if is_rust_lex_helper {
            lexical_helpers_by_dir
                .entry(parent_dir(&f.file).to_string())
                .or_default()
                .insert(f.name.clone());
        }
    }

    for f in funcs {
        if crate::is_frontend_ui_file(&f.file) {
            continue;
        }
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        // Skip pure kernel directory enumeration (`os.ReadDir` -> `entry.Name()` -> `os.Rename`)
        if f.language == SourceLang::Go
            && body.contains("os.ReadDir(")
            && body.contains("entry.Name()")
            && !body_l.contains("zip")
            && !body_l.contains("tar")
            && !body_l.contains("request")
        {
            continue;
        }

        // Ignore URL-scheme checks like `startswith(("http://", "https://"))` when testing for path prefix guards
        let has_startswith_path_guard = (body_l.contains("startswith(") || body_l.contains("starts_with("))
            && !(body_l.contains("startswith(\"http")
                || body_l.contains("startswith('http")
                || body_l.contains("startswith((\"http")
                || body_l.contains("startswith(('http")
                || body_l.contains("starts_with(\"http"));
        let has_prefix_or_rel_guard = body.contains("HasPrefix")
            || body.contains("filepath.Rel")
            || has_startswith_path_guard
            || body_l.contains("relative_to(")
            || body_l.contains("commonpath(")
            || body.contains("\"..\"")
            || body.contains("'..'");

        let has_lexical_norm = body.contains("filepath.Clean")
            || body.contains("path.Clean")
            || body.contains("filepath.Rel")
            || body.contains("os.path.normpath")
            || body.contains("os.path.abspath")
            || body.contains("path.normalize")
            || body.contains("path.resolve")
            || (f.language != SourceLang::Python && body.contains(".resolve("))
            || body.contains("to_path_buf(")
            || body_l.contains("cleanpath");

        let has_rust_path_ctx = body.contains("Path")
            || body_l.contains("path")
            || body_l.contains("dir")
            || body_l.contains("root")
            || body_l.contains("file");
        let joins_path = match f.language {
            SourceLang::TypeScript => body.contains("path.join(") || body.contains("path.resolve("),
            // In Rust, `.push(` matches `Vec::push`; require explicit `.join(` with path context
            SourceLang::Rust => body.contains(".join(") && has_rust_path_ctx,
            _ => body.contains("filepath.Join(") || body.contains("os.path.join(") || body.contains("path.join("),
        };

        // Require genuine path-confinement intent OR untrusted remote/archive/request path joining
        // (eliminating bare `os.Open(filepath.Clean(arg))` gosec G304 hygiene and internal storage-engine `segments` joins).
        let is_untrusted_join_ctx = joins_path
            && (body_l.contains("extract")
                || body_l.contains("archive")
                || body_l.contains("download")
                || body_l.contains("asset")
                || body_l.contains("backup")
                || body_l.contains("upload")
                || body.contains("os.RemoveAll(")
                || body_l.contains("static")
                || body_l.contains("percent_decode")
                || body_l.contains("path_segments")
                || body_l.contains("uri_segments")
                || body_l.contains("url_segments"));

        let calls_dir_rust_lex_helper = f.language == SourceLang::Rust
            && lexical_helpers_by_dir
                .get(parent_dir(&f.file))
                .map(|hs| f.calls.iter().any(|c| hs.contains(c)))
                .unwrap_or(false);

        let uses_lexical_confinement = (has_lexical_norm && has_prefix_or_rel_guard)
            || (joins_path && has_prefix_or_rel_guard)
            || is_untrusted_join_ctx
            || calls_dir_rust_lex_helper
            || (f.language == SourceLang::Rust
                && (body.contains("starts_with(\"..\")")
                    || (body.contains("to_path_buf(")
                        && (body_l.contains("path_segment") || body_l.contains("uri_segment") || body_l.contains("uri")))));

        if !uses_lexical_confinement {
            continue;
        }

        // Language-specific OS filesystem sink detection (avoid matching non-FS `.open(` like
        // `Mmap::open(`, `RocksDB::open(`, `window.open(`, or `imap::fetch` methods).
        let performs_fs_sink = match f.language {
            SourceLang::Rust => {
                body.contains("File::open(")
                    || body.contains("File::create(")
                    || body.contains("OpenOptions")
                    || body.contains("fs::read(")
                    || body.contains("fs::read_to_string(")
                    || body.contains("fs::write(")
                    || body.contains("fs::metadata(")
                    || body.contains("fs::remove")
                    || body.contains("fs::File")
                    || body.contains("tokio::fs::File")
                    || body.contains("tokio::fs::read")
                    || body.contains("tokio::fs::write")
            }
            SourceLang::TypeScript => {
                body.contains("fs.open")
                    || body.contains("fs.readFile")
                    || body.contains("fs.writeFile")
                    || body.contains("fs.createReadStream")
                    || body.contains("fs.createWriteStream")
                    || body.contains("fs.promises.")
                    || body.contains("fsPromises.")
            }
            SourceLang::Python => {
                body.contains("os.open(")
                    || body.contains("aiofiles.open(")
                    || body.contains("with open(")
                    || body.contains("= open(")
                    || body.contains(".write_bytes(")
                    || body.contains(".read_bytes(")
                    || body.contains(".write_text(")
                    || body.contains(".read_text(")
            }
            _ => {
                body.contains("os.Open(")
                    || body.contains("os.OpenFile(")
                    || body.contains("os.ReadFile(")
                    || body.contains("os.WriteFile(")
                    || body.contains("os.Create(")
                    || body.contains("os.Remove")
                    || body.contains("os.Mkdir")
                    || body.contains("fopen(")
                    || body.contains("Files.newInputStream")
                    || body.contains("Files.read")
                    || body.contains("Files.write")
                    || body.contains("FileInputStream")
            }
        };

        if !performs_fs_sink {
            continue;
        }
        // Exclude trusted pod workload-identity env token reads
        if body.contains("AZURE_FEDERATED_TOKEN_FILE") || body.contains("AWS_WEB_IDENTITY_TOKEN_FILE") {
            continue;
        }
        // Exclude pure in-memory `tar.Reader` inspection that never opens/writes archive entries on disk
        if body.contains("tar.NewReader(")
            && !body.contains("os.Create(")
            && !body.contains("os.OpenFile(")
            && !body.contains("os.WriteFile(")
            && !body.contains("os.Mkdir")
            && !body.contains("os.Symlink")
            && !body.contains("os.ReadFile(")
        {
            continue;
        }
        // Exclude daemon main entrypoint & private temp staging directories (`os.MkdirTemp`, `TemporaryDirectory`, random basenames)
        if f.name == "main" || body.contains("os.MkdirTemp(") {
            continue;
        }
        if f.language == SourceLang::Python
            && (body.contains("TemporaryDirectory(") || body.contains("tempfile.gettempdir(") || body.contains("tempfile.mkdtemp("))
            && (body.contains("os.path.basename(")
                || body.contains(".name")
                || body.contains("urandom(")
                || body.contains("token_hex(")
                || body.contains(".json\""))
            && !body_l.contains("tarfile")
            && !body_l.contains("zipfile")
        {
            continue;
        }
        // Exclude `/proc/<pid>/cmdline` identity comparisons using `normpath` with no filesystem write/open of that path
        if f.language == SourceLang::Python
            && body.contains("/proc/")
            && body.contains("cmdline")
            && !body.contains("os.open(")
            && !body.contains("write(")
        {
            continue;
        }

        let python_path_resolve_confinement = f.language == SourceLang::Python
            && body.contains(".resolve(")
            && (body.contains("is_relative_to(") || body.contains("relative_to("));

        let has_kernel_confinement = python_path_resolve_confinement
            || body_l.contains("o_nofollow")
            || body_l.contains("openat2")
            || body_l.contains("resolve_beneath")
            || body_l.contains("resolve_in_root")
            || body_l.contains("openroot")
            || body_l.contains("openinroot")
            || body_l.contains("createinroot")
            || body_l.contains("mkdirallinroot")
            || body_l.contains("pathrs.")
            || body_l.contains("pathrs::")
            || body_l.contains("os.root")
            || body_l.contains("cap_std")
            || body_l.contains("evalsymlinks")
            || body_l.contains("realpath")
            || body_l.contains("canonicalize(")
            || body_l.contains("openat(")
            || body_l.contains("lstat")
            || body_l.contains("link_option.nofollow_links")
            || body_l.contains("linkoption.nofollow_links")
            || body_l.contains("nofollow_links")
            || body_l.contains("file_flag_open_reparse_point")
            || body_l.contains("reparse_point")
            || body_l.contains("getfinalpathnamebyhandle")
            || body_l.contains("open_dir_beneath");

        if !has_kernel_confinement {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT".into(),
                severity: Severity::High,
                confidence: 0.76,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Candidate lexical path check or untrusted join without kernel confinement in `{}` (no `O_NOFOLLOW`/`openat2`/`os.OpenRoot`/`canonicalize`)",
                    f.full_symbol
                ),
                evidence: json!({
                    "pattern": "lexical_path_check_without_kernel_confinement",
                    "has_prefix_or_rel_guard": has_prefix_or_rel_guard,
                    "is_untrusted_join_ctx": is_untrusted_join_ctx,
                    "missing_controls": ["O_NOFOLLOW", "openat2/RESOLVE_BENEATH", "os.OpenRoot", "EvalSymlinks/canonicalize"],
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// New Structural Analyzer 2: UNSCOPED_SHARED_STORE_KEY
// =============================================================================

pub fn analyze_unscoped_shared_store_key(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let name_l = f.name.to_ascii_lowercase();
        let file_l = f.file.to_ascii_lowercase();
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        let is_store_context = name_l.contains("session")
            || name_l.contains("cache")
            || name_l.contains("store")
            || name_l.contains("token")
            || name_l.contains("secret")
            || file_l.contains("session")
            || file_l.contains("cache")
            || file_l.contains("store");

        if !is_store_context {
            continue;
        }

        // Look for direct bare-ID map/store indexing or Get/Set/Put with single bare identifier
        let has_bare_store_access = body.contains("sessions[id]")
            || body.contains("sessions[sessionID]")
            || body.contains("sessions[sessionId]")
            || body.contains("sessions[session_id]")
            || body.contains("store.Get(id)")
            || body.contains("store.Get(key)")
            || body.contains("store.Set(id,")
            || body.contains("store.Put(id,")
            || body.contains("cache.Get(key)")
            || body.contains("cache.Set(key,")
            || body.contains("cache[key]")
            || body.contains("sessions.get(session_id)")
            || body.contains("sessions.get(sessionId)")
            || body.contains(".get(sessionId)")
            || body.contains(".set(sessionId,");

        if !has_bare_store_access {
            continue;
        }
        // Suppress generic cache/KV container primitives where callers construct the key
        let is_generic_cache_container = f
            .receiver
            .as_deref()
            .map(|r| {
                let rl = r.to_ascii_lowercase();
                rl.ends_with("cache") || rl.ends_with("lru")
            })
            .unwrap_or(false);
        let has_local_composite_key = body.contains("key := fmt.Sprintf(")
            || body.contains("EncodeKey(")
            || body_l.contains("sha256");
        if is_generic_cache_container || has_local_composite_key {
            continue;
        }

        let has_scope_binding = body_l.contains("tenant")
            || body_l.contains("namespace")
            || body_l.contains("owner")
            || body_l.contains("userid")
            || body_l.contains("user_id")
            || body_l.contains("subject")
            || body_l.contains("principal")
            || body_l.contains("issuer")
            || body_l.contains("orgid")
            || body_l.contains("org_id")
            || body_l.contains("accountid")
            || body_l.contains("account_id")
            || body_l.contains("clientid")
            || body_l.contains("client_id");

        if !has_scope_binding {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "UNSCOPED_SHARED_STORE_KEY".into(),
                severity: Severity::High,
                confidence: 0.86,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "`{}` indexes shared session/cache/secret store by bare key without tenant, namespace, or principal scoping",
                    f.full_symbol
                ),
                evidence: json!({
                    "pattern": "unscoped_shared_store_key",
                    "missing_scope_dimensions": ["tenant", "namespace", "user_id/principal", "issuer"],
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// New Structural Analyzer 3: READONLY_OPEN_FLAG_GAP
// =============================================================================

pub fn analyze_readonly_open_flag_gap(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let file_l = f.file.to_ascii_lowercase();
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        let is_ro_context = sym_l.contains("readonly")
            || sym_l.contains("read_only")
            || sym_l.contains("rofs")
            || file_l.contains("rofs")
            || file_l.contains("readonly")
            || file_l.contains("read_only")
            || body_l.contains("readonly")
            || body_l.contains("read_only");

        if !is_ro_context {
            continue;
        }

        let checks_open_flags = f.if_branches.iter().any(|br| {
            let c = &br.condition;
            c.contains("O_WRONLY")
                || c.contains("O_RDWR")
                || c.contains("O_ACCMODE")
                || c.contains("O_CREAT")
                || c.contains("O_CREATE")
                || c.contains("O_TRUNC")
                || c.contains("O_APPEND")
        }) || (body.contains("match ")
            && (body.contains("O_WRONLY")
                || body.contains("O_RDWR")
                || body.contains("O_ACCMODE")
                || body.contains("O_CREAT")
                || body.contains("O_TRUNC")));

        if !checks_open_flags {
            continue;
        }

        let checks_write = body.contains("O_WRONLY") || body.contains("O_RDWR") || body.contains("O_ACCMODE");
        let checks_creat = body.contains("O_CREAT") || body.contains("O_CREATE");
        let checks_trunc = body.contains("O_TRUNC");
        let checks_append = body.contains("O_APPEND");

        let mut missing_flags = Vec::new();
        if !checks_write {
            missing_flags.push("O_WRONLY|O_RDWR");
        }
        if !checks_creat {
            missing_flags.push("O_CREAT/O_CREATE");
        }
        if !checks_trunc {
            missing_flags.push("O_TRUNC");
        }
        if !checks_append {
            missing_flags.push("O_APPEND");
        }

        if !missing_flags.is_empty() {
            out.push(SeamCandidate {
                id: String::new(),
                generator: "READONLY_OPEN_FLAG_GAP".into(),
                severity: Severity::Critical,
                confidence: 0.91,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Read-only open guard in `{}` checks open flags without rejecting mutating flag(s) {:?}",
                    f.full_symbol, missing_flags
                ),
                evidence: json!({
                    "pattern": "readonly_open_flag_gap",
                    "missing_flags": missing_flags,
                    "checks_write": checks_write,
                    "checks_creat": checks_creat,
                    "checks_trunc": checks_trunc,
                    "checks_append": checks_append,
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// New Structural Analyzer 4: NEGATED_UNAUTH_CRITERION_GAP
// =============================================================================

pub fn analyze_negated_unauth_criterion_gap(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let name_l = f.name.to_ascii_lowercase();
        let is_auth_gate = name_l.contains("auth")
            || name_l.contains("middleware")
            || name_l.contains("guard")
            || name_l.contains("filter")
            || name_l.contains("intercept")
            || name_l.contains("allow")
            || name_l.contains("permit")
            || name_l.contains("exempt")
            || name_l.contains("servehttp")
            || name_l.contains("handle");

        if !is_auth_gate {
            continue;
        }
        let fn_body_l = f.body_text.to_ascii_lowercase();
        let params_l = f.param_sig.to_ascii_lowercase();
        // Require a genuine HTTP/request/authz gate context (not pure reflection or DB schema validators)
        let is_http_or_authz_ctx = params_l.contains("req")
            || params_l.contains("http")
            || params_l.contains("ctx")
            || params_l.contains("context")
            || params_l.contains("token")
            || params_l.contains("session")
            || params_l.contains("principal")
            || fn_body_l.contains("http.")
            || fn_body_l.contains("statusunauthorized")
            || fn_body_l.contains("statusforbidden")
            || fn_body_l.contains("servehttp")
            || fn_body_l.contains("next(");
        if !is_http_or_authz_ctx
            || f.body_text.contains("reflect.")
            || (name_l.starts_with("has") && f.body_text.contains("IsNil("))
        {
            continue;
        }

        for br in &f.if_branches {
            let cond_l = br.condition.to_ascii_lowercase();
            let body_l = br.body.to_ascii_lowercase();

            // Pattern A: Negated path/host/method/auth criterion that immediately skips auth (early return nil / next / true)
            let has_negation = br.condition.contains('!')
                || cond_l.contains("not ")
                || cond_l.contains("exclude")
                || cond_l.contains("exempt")
                || cond_l.contains("skipauth")
                || cond_l.contains("skip_auth")
                || cond_l.contains("unauthenticated")
                || cond_l.contains("noauth");

            let touches_unauth_surface = cond_l.contains("path")
                || cond_l.contains("uri")
                || cond_l.contains("url")
                || cond_l.contains("prefix")
                || cond_l.contains("method")
                || cond_l.contains("header")
                || cond_l.contains("auth")
                || cond_l.contains("token")
                || cond_l.contains("public")
                || cond_l.contains("exempt")
                || cond_l.contains("unauthenticated");

            let is_fail_closed_branch = crate::dataflow::is_fail_closed_branch_body(&br.body, f.language)
                || body_l.contains("return err")
                || body_l.contains("return nil, err")
                || body_l.contains("return nil, e")
                || body_l.contains(".err")
                || body_l.contains("return nil, false, nil")
                || body_l.contains("return nil, false, err")
                || body_l.contains("return nil, fmt.errorf")
                || body_l.contains("configerror")
                || body_l.contains("return ok(none)")
                || body_l.contains("return err(")
                || body_l.contains("throw ")
                || body_l.contains("http.error(")
                || body_l.contains("statusforbidden")
                || body_l.contains("statusunauthorized")
                || body_l.contains("statusnotfound");
            if is_fail_closed_branch {
                continue;
            }

            let is_pure_next_delegate = body_l.contains("next(")
                && !body_l.contains("return nil")
                && !body_l.contains("return true")
                && !body_l.contains("allow = true")
                && !body_l.contains("allowed = true")
                && !cond_l.contains("skipauth")
                && !cond_l.contains("skip_auth")
                && !cond_l.contains("public")
                && !cond_l.contains("exempt")
                && !cond_l.contains("unauthenticated")
                && !cond_l.contains("hasprefix")
                && !cond_l.contains("startswith");
            if is_pure_next_delegate {
                continue;
            }

            let short_circuits_allow = body_l.contains("return nil")
                || body_l.contains("return true")
                || body_l.contains("next.servehttp")
                || body_l.contains("next(")
                || body_l.contains("return ok(")
                || body_l.contains("allow = true")
                || body_l.contains("allowed = true");

            let lacks_canonicalization = !f.body_text.to_ascii_lowercase().contains("clean(")
                && !f.body_text.to_ascii_lowercase().contains("canonical")
                && !f.body_text.to_ascii_lowercase().contains("normalize")
                && !f.body_text.to_ascii_lowercase().contains("unescape");

            // Require either negated criterion on raw path/header/method OR explicit unauth bypass branch without canonicalization
            let is_negated_match = (br.condition.contains('!') || cond_l.contains("not "))
                && touches_unauth_surface
                && short_circuits_allow
                && (cond_l.contains("hasprefix")
                    || cond_l.contains("startswith")
                    || cond_l.contains("contains")
                    || cond_l.contains("matches")
                    || cond_l.contains("path")
                    || cond_l.contains("uri")
                    || cond_l.contains("header")
                    || cond_l.contains("auth"));

            if has_negation && is_negated_match && lacks_canonicalization {
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "NEGATED_UNAUTH_CRITERION_GAP".into(),
                    severity: Severity::High,
                    confidence: 0.80,
                    language: f.language.as_str().into(),
                    file: f.file.clone(),
                    line: br.line,
                    end_line: br.line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Negated/unauthenticated bypass branch `if {}` in `{}` short-circuits to allow without path/header canonicalization",
                        br.condition, f.full_symbol
                    ),
                    evidence: json!({
                        "pattern": "negated_unauth_criterion_gap",
                        "condition": br.condition,
                        "branch_line": br.line,
                        "language": f.language.as_str(),
                    }),
                    z3_obligations: vec![],
                });
                break;
            }
        }
    }
}
