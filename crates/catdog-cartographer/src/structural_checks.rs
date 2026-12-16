//! General, language-agnostic structural seam analyzers for CatDog Cartographer v4.0.
//!
//! Strict engineering invariants for every check in this module:
//! - NO hardcoded upstream project names, repository paths, or specific function names.
//! - Every candidate uses honest advisory wording ("Candidate ...") and calibrated
//!   static-heuristic confidence (0.62..0.78).
//! - Arithmetic/predicate checks emit real Z3 SMT obligations so `catdog/z3_seams.py`
//!   can prove concrete counterexamples or prune UNSAT false positives.

use crate::dataflow::{contains_ident_token, is_fail_closed_branch_body};
use crate::defuse::{self, FunctionDefUse, VarSourceKind};
use crate::parser::{FunctionIR, SourceLang};
use crate::schema::{SeamCandidate, Severity, Z3Obligation};
use serde_json::json;

pub fn run_structural_checks(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    analyze_negative_content_length_bypass(funcs, out);
    analyze_string_length_as_content_length(funcs, out);
    analyze_redirect_credential_strip_gap(funcs, out);
    analyze_untrusted_forwarded_header(funcs, out);
    analyze_empty_hmac_key_acceptance(funcs, out);
    analyze_archive_extraction_traversal(funcs, out);
    analyze_first_vs_last_header_loop(funcs, out);
    analyze_pre_canon_gate_post_canon_sink(funcs, out);
    analyze_default_fail_open_config(funcs, out);
    analyze_policy_deny_override_gap(funcs, out);
}

// =============================================================================
// 1. NEGATIVE_CONTENT_LENGTH_BYPASS (with real Z3 Int obligation)
//    Flags `if <expr>.ContentLength < <limit>` (or `content_length <` / `contentLength <`)
//    in HTTP/body/upload handlers where chunked requests produce `-1`.
//    Emits the raw branch condition so Z3 evaluates `(content_length == -1) && guard`:
//    - `r.ContentLength < maxMem` -> Z3 SAT (witness: content_length = -1)
//    - `r.ContentLength >= 0 && r.ContentLength < maxMem` -> Z3 UNSAT -> PRUNED!
// =============================================================================

fn analyze_negative_content_length_bypass(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !matches!(
            f.language,
            SourceLang::Go | SourceLang::Rust | SourceLang::Python | SourceLang::TypeScript | SourceLang::Java
        ) {
            continue;
        }
        let body_l = f.body_text.to_ascii_lowercase();
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let file_l = f.file.to_ascii_lowercase();
        let has_cl_token = body_l.contains("contentlength") || body_l.contains("content_length");
        if !has_cl_token {
            continue;
        }
        // In Rust, unsigned integers (`u64`/`usize`/`u32`) cannot represent `-1`; skip unless signed int types appear.
        if f.language == SourceLang::Rust {
            let sig_and_body = format!("{} {}", f.param_sig, f.body_text);
            let uses_unsigned = sig_and_body.contains("u64")
                || sig_and_body.contains("usize")
                || sig_and_body.contains("u32");
            let uses_signed = sig_and_body.contains("i64")
                || sig_and_body.contains("isize")
                || sig_and_body.contains("i32");
            if uses_unsigned && !uses_signed {
                continue;
            }
        }
        // Skip cloud/blob storage object metadata properties (`props.ContentLength`, `attr.ContentLength`,
        // `obj.ContentLength`, `head.ContentLength`) that are not HTTP request `ContentLength` headers.
        let is_storage_obj_size = (body_l.contains("props.contentlength")
            || body_l.contains("attr.contentlength")
            || body_l.contains("obj.contentlength")
            || body_l.contains("head.contentlength")
            || body_l.contains("meta.contentlength"))
            && !(body_l.contains("r.contentlength")
                || body_l.contains("req.contentlength")
                || body_l.contains("request.contentlength")
                || body_l.contains("request.content_length"));
        if is_storage_obj_size {
            continue;
        }
        // Skip outbound HTTP response streaming/chunking helpers unless the condition reads a request's Content-Length
        let is_outbound_response = (sym_l.contains("response")
            || sym_l.contains("send_body")
            || sym_l.contains("write_response")
            || file_l.contains("response/"))
            && !(body_l.contains("req.contentlength")
                || body_l.contains("r.contentlength")
                || body_l.contains("request.content_length")
                || body_l.contains("req.content_length"));
        if is_outbound_response {
            continue;
        }
        let is_io_or_http_context = body_l.contains("readall")
            || body_l.contains("read_to_end")
            || body_l.contains("multipart")
            || body_l.contains("maxmemory")
            || body_l.contains("max_memory")
            || body_l.contains("maxbytes")
            || body_l.contains("body")
            || body_l.contains("limit");
        if !is_io_or_http_context {
            continue;
        }

        let du = FunctionDefUse::analyze(f);

        for br in &f.if_branches {
            let cond = br.condition.trim();
            let Some(cl_var) = defuse::find_cl_upper_bound_var(cond, &du) else {
                continue;
            };
            // Def-use clamp check: skip if the content-length variable/expression was explicitly
            // clamped or validated `>= 0` before this upper-bound comparison.
            if defuse::cl_var_clamped_before(&du, &cl_var, br.line) {
                continue;
            }
            // Quick syntactic pre-check: if the same function earlier rejects `< 0` with early return, skip
            let prior_neg_reject = f.if_branches.iter().any(|prev| {
                prev.line < br.line && {
                    let pl = prev.condition.to_ascii_lowercase();
                    (pl.contains("contentlength < 0")
                        || pl.contains("contentlength <= 0")
                        || pl.contains("contentlength == -1")
                        || pl.contains("content_length < 0")
                        || pl.contains("content_length == -1")
                        || pl.contains("contentlength() < 0")
                        || pl.contains("contentlength() == -1")
                        || pl.contains("contentlengthlong() < 0")
                        || pl.contains("contentlengthlong() == -1"))
                        && prev.has_return_or_err
                }
            });
            if prior_neg_reject {
                continue;
            }

            out.push(SeamCandidate {
                id: String::new(),
                generator: "NEGATIVE_CONTENT_LENGTH_BYPASS".into(),
                severity: Severity::High,
                confidence: 0.76,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: br.line,
                end_line: br.line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Candidate negative Content-Length threshold bypass in `{}`: `{}` may evaluate true for chunked/unknown-length requests (`ContentLength == -1`)",
                    f.full_symbol, cond
                ),
                evidence: json!({
                    "condition": cond,
                    "cl_var": cl_var,
                    "line": br.line,
                }),
                z3_obligations: vec![Z3Obligation {
                    kind: "negative_content_length".into(),
                    vars: vec!["content_length".into(), "limit".into()],
                    branch_a: Some(cond.to_string()),
                    branch_b: None,
                    note: "Check whether content_length == -1 with limit > 0 satisfies the upper-bound guard".into(),
                }],
            });
            break;
        }
    }
}

// =============================================================================
// 2. STRING_LENGTH_AS_CONTENT_LENGTH
//    JS/TS assigning string `.length` (UTF-16 code units) into HTTP
//    `Content-Length` without `Buffer.byteLength` / `TextEncoder`.
// =============================================================================

fn analyze_string_length_as_content_length(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if f.language != SourceLang::TypeScript {
            continue;
        }
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();
        if !body_l.contains("content-length") || !body.contains(".length") {
            continue;
        }
        if body.contains("Buffer.byteLength")
            || body.contains("TextEncoder")
            || body.contains("byteLength")
            || body.contains("Uint8Array")
        {
            continue;
        }

        // Scan individual lines for direct assignment of `...length` into a `content-length` header
        for (idx, line) in body.lines().enumerate() {
            let ll = line.to_ascii_lowercase();
            let assigns_cl = ll.contains("content-length")
                && (ll.contains("=") || ll.contains("setheader(") || ll.contains(".set("))
                && (ll.contains("body.length")
                    || ll.contains("payload.length")
                    || ll.contains("text.length")
                    || ll.contains("str.length")
                    || ll.contains("html.length")
                    || ll.contains("json.length")
                    || ll.contains("msg.length")
                    || ll.contains("data.length"))
                && !ll.contains("bytelength")
                && !ll.contains("buffer.from(");
            if assigns_cl {
                let hit_line = f.start_line + idx;
                out.push(SeamCandidate {
                    id: String::new(),
                    generator: "STRING_LENGTH_AS_CONTENT_LENGTH".into(),
                    severity: Severity::Medium,
                    confidence: 0.78,
                    language: "typescript".into(),
                    file: f.file.clone(),
                    line: hit_line,
                    end_line: hit_line,
                    symbol: f.full_symbol.clone(),
                    title: format!(
                        "Candidate UTF-16 `.length` used as HTTP `Content-Length` in `{}`: string `.length` under-counts multi-byte UTF-8 payloads compared to `Buffer.byteLength`",
                        f.full_symbol
                    ),
                    evidence: json!({
                        "line_text": line.trim(),
                    }),
                    z3_obligations: vec![],
                });
                break;
            }
        }
    }
}

// =============================================================================
// 3. REDIRECT_CREDENTIAL_STRIP_GAP
//    Cross-origin / host-change redirect header scrubber that strips
//    `Authorization` while omitting `Proxy-Authorization` or header sensitivity
//    checks (`is_sensitive`). Completely language- and library-agnostic.
// =============================================================================

fn analyze_redirect_credential_strip_gap(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let body_l = f.body_text.to_ascii_lowercase();
        let sym_l = f.full_symbol.to_ascii_lowercase();

        // Must clearly be redirect header handling checking host/origin/domain/scheme change
        let is_redirect_ctx = sym_l.contains("redirect")
            || body_l.contains("redirect")
            || body_l.contains("cross_host")
            || body_l.contains("same_origin")
            || body_l.contains("sameorigin");
        if !is_redirect_ctx {
            continue;
        }
        let checks_origin_change = body_l.contains("same_origin")
            || body_l.contains("sameorigin")
            || body_l.contains("cross_host")
            || body_l.contains("hostname")
            || ((body_l.contains("host")
                || body_l.contains("domain")
                || body_l.contains("origin")
                || body_l.contains("netloc"))
                && (body_l.contains("scheme") || body_l.contains("protocol") || body_l.contains("location")));
        if !checks_origin_change {
            continue;
        }

        let strips_auth_direct = body_l.contains("pop(\"authorization\"")
            || body_l.contains("pop('authorization'")
            || body_l.contains("remove(authorization")
            || body_l.contains("remove(\"authorization\"")
            || body_l.contains("del(\"authorization\"")
            || body_l.contains("delete(\"authorization\"")
            || body_l.contains("delete('authorization'");
        let strips_auth_loop = (body_l.contains("\"authorization\"") || body_l.contains("'authorization'"))
            && (body_l.contains("for ") || body_l.contains(".foreach("))
            && (body_l.contains(".delete(")
                || body_l.contains(".remove(")
                || body_l.contains(".pop(")
                || body_l.contains(".del(")
                || body_l.contains("delete ")
                || (body_l.contains("del ") && body_l.contains("headers[")));
        let strips_auth = strips_auth_direct || strips_auth_loop;
        if !strips_auth {
            continue;
        }

        let strips_proxy_auth = body_l.contains("proxy-authorization") || body_l.contains("proxy_authorization");
        let checks_sensitive_flag = body_l.contains("is_sensitive") || body_l.contains("sensitive_headers");

        if !strips_proxy_auth || (f.language == SourceLang::Rust && !checks_sensitive_flag) {
            let reason = if !strips_proxy_auth {
                "omits `Proxy-Authorization` (and custom auth headers) when scrubbing headers on origin/host change"
            } else {
                "removes a fixed header blocklist without stripping headers marked `is_sensitive()`"
            };
            out.push(SeamCandidate {
                id: String::new(),
                generator: "REDIRECT_CREDENTIAL_STRIP_GAP".into(),
                severity: Severity::Medium,
                confidence: 0.74,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Candidate cross-origin redirect credential-stripping gap in `{}`: {}",
                    f.full_symbol, reason
                ),
                evidence: json!({
                    "strips_proxy_authorization": strips_proxy_auth,
                    "checks_sensitive_flag": checks_sensitive_flag,
                }),
                z3_obligations: vec![],
            });
        }
    }
}

// =============================================================================
// 4. UNTRUSTED_FORWARDED_HEADER
//    Server/middleware code reading `X-Forwarded-For`, `X-Forwarded-Host`,
//    `X-Forwarded-Proto`, or RFC 7239 `Forwarded` without any trusted-proxy,
//    CIDR, or peer-IP validation check in the function.
// =============================================================================

fn analyze_untrusted_forwarded_header(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        if !matches!(
            f.language,
            SourceLang::Go | SourceLang::Rust | SourceLang::Python | SourceLang::TypeScript | SourceLang::Java
        ) {
            continue;
        }
        let body_l = f.body_text.to_ascii_lowercase();
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let name_l = f.name.to_ascii_lowercase();
        let file_l = f.file.to_ascii_lowercase();
        let is_req_ctx_file = file_l.contains("req")
            || file_l.contains("ctx")
            || file_l.contains("context")
            || file_l.contains("proxy")
            || file_l.contains("throttl")
            || file_l.contains("ratelimit")
            || file_l.contains("rate_limit");
        // Focus on functions explicitly resolving client IP, scheme, host, throttle/auth identity, or connection info
        let is_ip_or_origin_resolver = sym_l.contains("realip")
            || sym_l.contains("real_ip")
            || sym_l.contains("clientip")
            || sym_l.contains("client_ip")
            || sym_l.contains("remote_ip")
            || sym_l.contains("remoteip")
            || sym_l.contains("scheme")
            || sym_l.contains("connectioninfo")
            || sym_l.contains("forwarded")
            || sym_l.contains("client_addr")
            || sym_l.contains("ratelimit")
            || sym_l.contains("rate_limit")
            || sym_l.contains("throttle")
            || sym_l.contains("authorize")
            || sym_l.contains("auth")
            || sym_l.contains("allowlist")
            || (is_req_ctx_file && matches!(name_l.as_str(), "ip" | "ips" | "host" | "protocol" | "ident"));
        if !is_ip_or_origin_resolver {
            continue;
        }

        let reads_xff = body_l.contains("x-forwarded-for")
            || body_l.contains("x_forwarded_for")
            || body_l.contains("xforwardedfor")
            || body_l.contains("headerxforwardedfor");
        let reads_x_real_ip = body_l.contains("x-real-ip")
            || body_l.contains("x_real_ip");
        let reads_forwarded = (body_l.contains("\"forwarded\"") || body_l.contains("'forwarded'"))
            && (body_l.contains("header") || body_l.contains(".get(") || body_l.contains("headers["));
        let reads_xfp = body_l.contains("x-forwarded-proto")
            || body_l.contains("x_forwarded_proto")
            || body_l.contains("xforwardedproto");
        let reads_xfh = body_l.contains("x-forwarded-host")
            || body_l.contains("x_forwarded_host")
            || body_l.contains("xforwardedhost");

        if !(reads_xff || reads_x_real_ip || reads_forwarded || (reads_xfp && reads_xfh)) {
            continue;
        }

        let has_proxy_trust_check = body_l.contains("trusted")
            || body_l.contains("trust_proxy")
            || body_l.contains("trustproxy")
            || body_l.contains("isproxytrusted")
            || body_l.contains("cidr")
            || body_l.contains("subnet")
            || body_l.contains("allowlist")
            || body_l.contains("whitelist")
            || body_l.contains("is_private")
            || body_l.contains("isprivate")
            || body_l.contains("loopback")
            || body_l.contains("peer_in_")
            || body_l.contains("contains_ip");
        if has_proxy_trust_check {
            continue;
        }

        // Skip functions that only *set* or *append* outbound proxy headers rather than reading them
        let only_writes_header = (body_l.contains(".set(\"x-forwarded")
            || body_l.contains(".add(\"x-forwarded")
            || body_l.contains("insert(\"x-forwarded"))
            && !(body_l.contains(".get(")
                || body_l.contains("header_value")
                || body_l.contains("headers["));
        if only_writes_header {
            continue;
        }

        // Skip pure boolean header-name classifiers (e.g. `is_forwarded_header(expr)`) and
        // enum string-serialization helpers (`parse`, `as_str`, `from_id`, `from_str`, `fmt`)
        // that inspect string literals without reading a request/header map.
        let reads_header_map = body_l.contains("headers[")
            || body_l.contains("header.get(")
            || body_l.contains("headers.get(")
            || body_l.contains("headers.get_all(")
            || body_l.contains("req.header")
            || body_l.contains("r.header")
            || body_l.contains("request.header")
            || body_l.contains("metadata");
        let is_string_classifier_only = name_l.starts_with("is_")
            && (body_l.contains(".contains(\"x-forwarded") || body_l.contains(".contains('x-forwarded"))
            && !reads_header_map;
        let is_enum_string_codec = matches!(
            name_l.as_str(),
            "parse" | "as_str" | "from_id" | "from_str" | "to_str" | "to_string" | "fmt" | "display"
        ) && !reads_header_map;
        if is_string_classifier_only || is_enum_string_codec {
            continue;
        }

        // Def-use sink check: suppress logging/telemetry/metrics-only forwarded header reads
        let du = FunctionDefUse::analyze(f);
        if defuse::header_input_is_logging_only(&du, f) {
            continue;
        }

        out.push(SeamCandidate {
            id: String::new(),
            generator: "UNTRUSTED_FORWARDED_HEADER".into(),
            severity: Severity::Medium,
            confidence: 0.72,
            language: f.language.as_str().into(),
            file: f.file.clone(),
            line: f.start_line,
            end_line: f.end_line,
            symbol: f.full_symbol.clone(),
            title: format!(
                "Candidate untrusted forwarded-header resolution in `{}`: reads forwarded/real-IP headers without a local trusted-proxy or CIDR allowlist check",
                f.full_symbol
            ),
            evidence: json!({
                "reads_xff": reads_xff,
                "reads_x_real_ip": reads_x_real_ip,
                "reads_xfp": reads_xfp,
                "reads_xfh": reads_xfh,
            }),
            z3_obligations: vec![],
        });
    }
}

// =============================================================================
// 5. EMPTY_HMAC_KEY_ACCEPTANCE
//    HMAC signature verification computing an HMAC digest in a `verify`/`validate`
//    function without guarding against zero-length keys (`len(key) == 0`,
//    `key.is_empty()`, `!secret`, etc.).
// =============================================================================

fn analyze_empty_hmac_key_acceptance(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let name_l = f.name.to_ascii_lowercase();
        let is_verifier = name_l.contains("verify")
            || name_l.contains("validate")
            || name_l.contains("check_sig")
            || name_l.contains("checksig")
            || name_l.contains("parsejwt")
            || name_l.contains("parse_jwt");
        if !is_verifier {
            continue;
        }
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        let computes_hmac = match f.language {
            SourceLang::Go => {
                (body.contains("hmac.New(") && body.contains("hmac.Equal("))
                    || ((body.contains("jwt.ParseWithClaims(") || body.contains("jwt.Parse("))
                        && (body.contains("SigningMethodHMAC") || body.contains("HS256") || body.contains("HS512"))
                        && body.contains("[]byte("))
            }
            SourceLang::Python => {
                (body.contains("hmac.new(") && (body.contains("compare_digest(") || body.contains("hmac.compare_digest(")))
                    || (body.contains("jwt.decode(") && body.contains("HS256"))
            }
            SourceLang::TypeScript => body.contains("createHmac(") && (body.contains("timingSafeEqual(") || body.contains("verify")),
            SourceLang::Rust => (body.contains("new_from_slice(") || body.contains("hmac::Key::new(")) && (body.contains("verify") || body.contains("ct_eq")),
            SourceLang::Java => body.contains("Mac.getInstance(") && body.contains("MessageDigest.isEqual("),
            _ => false,
        };
        if !computes_hmac {
            continue;
        }

        let guards_empty_key = body_l.contains("len(key")
            || body_l.contains("len(secret")
            || body_l.contains(".is_empty()")
            || body_l.contains(".length === 0")
            || body_l.contains(".length == 0")
            || body_l.contains("if !key")
            || body_l.contains("if not key")
            || body_l.contains("if not secret")
            || body_l.contains("== \"\"")
            || body_l.contains("== ''")
            || body_l.contains("min_key")
            || body_l.contains("minkey");
        let derives_fixed_kdf_key = body_l.contains("pbkdf2")
            || body_l.contains("hkdf")
            || body_l.contains("scrypt")
            || body_l.contains("argon2");
        if guards_empty_key || derives_fixed_kdf_key {
            continue;
        }

        out.push(SeamCandidate {
            id: String::new(),
            generator: "EMPTY_HMAC_KEY_ACCEPTANCE".into(),
            severity: Severity::High,
            confidence: 0.74,
            language: f.language.as_str().into(),
            file: f.file.clone(),
            line: f.start_line,
            end_line: f.end_line,
            symbol: f.full_symbol.clone(),
            title: format!(
                "Candidate empty-key HMAC verification in `{}`: computes and compares an HMAC signature without guarding against a zero-length secret key",
                f.full_symbol
            ),
            evidence: json!({
                "language": f.language.as_str(),
            }),
            z3_obligations: vec![],
        });
    }
}

// =============================================================================
// 6. ARCHIVE_EXTRACTION_TRAVERSAL
//    Tar/Zip extraction joining an archive entry path with a destination directory
//    and writing/creating a file without `..`, absolute-path, or confinement checks.
// =============================================================================

fn analyze_archive_extraction_traversal(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();
        let sym_l = f.full_symbol.to_ascii_lowercase();

        let is_extract_ctx = sym_l.contains("untar")
            || sym_l.contains("unzip")
            || sym_l.contains("extract")
            || sym_l.contains("unpack");
        if !is_extract_ctx {
            continue;
        }

        let reads_archive_entry = match f.language {
            SourceLang::Go => body.contains("tar.NewReader") || body.contains("zip.File") || body.contains("hdr.Name") || body.contains("header.Name"),
            SourceLang::Python => {
                body.contains("tarfile")
                    || body.contains("zipfile")
                    || body.contains(".extractall(")
                    || body.contains(".namelist(")
                    || body.contains(".getmembers(")
                    || body.contains(".extractfile(")
            }
            SourceLang::Rust => body.contains("tar::Archive") || body.contains("ZipArchive") || body.contains("entry.path("),
            SourceLang::TypeScript => body.contains("tar.") || body.contains("unzip") || body.contains("entry.path") || body.contains("header.name"),
            SourceLang::Java => body.contains("ZipInputStream") || body.contains("TarArchiveInputStream") || body.contains("getNextEntry("),
            _ => false,
        };
        if !reads_archive_entry {
            continue;
        }

        let joins_and_writes = (body.contains("filepath.Join(")
            || body.contains("os.path.join(")
            || body.contains("path.join(")
            || body.contains(".join(")
            || body.contains("new File(")
            || body.contains(".extractall("))
            && (body.contains("os.OpenFile(")
                || body.contains("os.Create(")
                || body.contains("os.WriteFile(")
                || body.contains("File::create(")
                || body.contains("writeFile")
                || body.contains("open(")
                || body.contains("FileOutputStream")
                || body.contains(".extractall("));
        if !joins_and_writes {
            continue;
        }
        // Python stdlib `zipfile.ZipFile.extractall()` sanitizes `..`, absolute paths, and drive
        // letters and never creates OS symlinks (unlike `tarfile.extractall()` without `filter="data"`
        // or manual `open(os.path.join(dest, info.filename), "wb")` loops).
        if f.language == SourceLang::Python
            && body.contains("zipfile")
            && body.contains(".extractall(")
            && !body.contains("tarfile")
            && !body.contains("os.path.join(")
            && !body.contains("open(")
        {
            continue;
        }

        let has_traversal_guard = body.contains("..")
            || body_l.contains("isabs")
            || body_l.contains("is_absolute")
            || body_l.contains("startswith")
            || body_l.contains("hasprefix")
            || body_l.contains("starts_with")
            || body_l.contains("getcanonicalpath")
            || body_l.contains("realpath")
            || body_l.contains("evalsymlinks")
            || body_l.contains("openroot")
            || body_l.contains("os.root")
            || body_l.contains("inroot")
            || body_l.contains("filter=\"data\"")
            || body_l.contains("filter='data'");
        if has_traversal_guard {
            continue;
        }

        out.push(SeamCandidate {
            id: String::new(),
            generator: "ARCHIVE_EXTRACTION_TRAVERSAL".into(),
            severity: Severity::High,
            confidence: 0.76,
            language: f.language.as_str().into(),
            file: f.file.clone(),
            line: f.start_line,
            end_line: f.end_line,
            symbol: f.full_symbol.clone(),
            title: format!(
                "Candidate archive extraction path traversal in `{}`: extracts archive member into destination path without visible `..`, absolute-path, or root-confinement validation",
                f.full_symbol
            ),
            evidence: json!({
                "language": f.language.as_str(),
            }),
            z3_obligations: vec![],
        });
    }
}

// =============================================================================
// 7. FIRST_VS_LAST_HEADER_LOOP
//    Loop iterating over HTTP headers/raw_headers/entries that matches a single
//    security-sensitive header and overwrites a scalar local variable without
//    `break`, list accumulation, or duplicate-header rejection.
// =============================================================================

fn analyze_first_vs_last_header_loop(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    const SECURITY_HEADERS: &[&str] = &[
        "\"upgrade\"",
        "'upgrade'",
        "b\"upgrade\"",
        "b'upgrade'",
        "\"connection\"",
        "'connection'",
        "b\"connection\"",
        "b'connection'",
        "\"sec-websocket-key\"",
        "'sec-websocket-key'",
        "b\"sec-websocket-key\"",
        "\"sec-websocket-version\"",
        "'sec-websocket-version'",
        "b\"sec-websocket-version\"",
        "\"content-length\"",
        "'content-length'",
        "b\"content-length\"",
        "\"transfer-encoding\"",
        "'transfer-encoding'",
        "b\"transfer-encoding\"",
        "\"authorization\"",
        "'authorization'",
        "b\"authorization\"",
        "\"host\"",
        "'host'",
        "b\"host\"",
        "\"x-forwarded-for\"",
        "'x-forwarded-for'",
        "b\"x-forwarded-for\"",
        "\"x-real-ip\"",
        "'x-real-ip'",
        "b\"x-real-ip\"",
    ];

    for f in funcs {
        if f.loops.is_empty() {
            continue;
        }
        let body_l = f.body_text.to_ascii_lowercase();
        let is_header_context = body_l.contains("headers")
            || body_l.contains("raw_headers")
            || body_l.contains("header")
            || f.file.to_ascii_lowercase().contains("http")
            || f.file.to_ascii_lowercase().contains("protocol")
            || f.file.to_ascii_lowercase().contains("ws")
            || f.file.to_ascii_lowercase().contains("proxy");
        if !is_header_context {
            continue;
        }

        for lp in &f.loops {
            let lbody = &lp.body;
            let lbody_l = lbody.to_ascii_lowercase();
            let first_line_l = lbody.lines().next().unwrap_or("").trim().to_ascii_lowercase();

            // Skip infinite retry loops (`while true` / `loop {`) that are not iterating headers
            if first_line_l.starts_with("while true")
                || first_line_l.starts_with("while (true)")
                || first_line_l.starts_with("loop ")
                || first_line_l == "for {"
            {
                continue;
            }

            // Require each matched security header literal to appear in an actual comparison/match
            // expression (not as a dict/JSON/struct key like `"host": self._origin.host`).
            let matched_headers: Vec<&str> = SECURITY_HEADERS
                .iter()
                .copied()
                .filter(|h| {
                    lbody_l.lines().any(|line| {
                        let t = line.trim();
                        t.contains(h)
                            && (t.contains("==")
                                || t.contains("!=")
                                || t.starts_with("case ")
                                || t.contains("eq_ignore_ascii_case")
                                || t.contains("equalfold")
                                || t.contains("equalsignorecase")
                                || t.contains(" in (")
                                || t.contains(" in ["))
                    })
                })
                .collect();
            if matched_headers.is_empty() {
                continue;
            }

            let has_dup_guard_or_break = lbody_l.contains("break")
                || lbody_l.contains("duplicate")
                || lbody_l.contains("already")
                || lbody_l.contains("is not none")
                || lbody_l.contains("is none")
                || lbody_l.contains(".is_some()")
                || lbody_l.contains(".is_none()")
                || lbody_l.contains("!= \"\"")
                || lbody_l.contains("!== \"\"")
                || lbody_l.contains("!= nil")
                || lbody_l.contains("== nil")
                || lbody_l.contains("!= null")
                || lbody_l.contains("== null");
            if has_dup_guard_or_break {
                continue;
            }

            let body_lines: Vec<&str> = f.body_text.lines().collect();
            let rel_start = lp.line.saturating_sub(f.body_start_line).min(body_lines.len());
            let rel_end = lp.end_line.saturating_sub(f.body_start_line).min(body_lines.len());
            let before_loop = body_lines[..rel_start].join("\n");
            let after_loop = body_lines[rel_end..].join("\n");

            let mut overwritten_vars: Vec<String> = Vec::new();
            for var in &lp.assigned_vars {
                let vl = var.to_ascii_lowercase();
                if matches!(
                    vl.as_str(),
                    "k" | "v" | "key" | "val" | "value" | "name" | "header" | "h" | "i" | "idx" | "line"
                ) {
                    continue;
                }
                // Def-use liveness requirement: a first-vs-last overwrite MUST touch a loop-carried
                // variable that is either declared before the loop or live after the loop (never a
                // loop-local normalization temp like `lname = name.lower()`).
                let is_loop_carried = crate::dataflow::contains_ident_token(&before_loop, var)
                    || crate::dataflow::contains_ident_token(&after_loop, var);
                if !is_loop_carried {
                    continue;
                }
                let is_accumulated = lbody_l.contains(&format!("{vl}.append("))
                    || lbody_l.contains(&format!("{vl}.push("))
                    || lbody_l.contains(&format!("{vl}.extend("))
                    || lbody_l.contains(&format!("{vl}.add("))
                    || lbody_l.contains(&format!("{vl} +="))
                    || lbody_l.contains(&format!("append({vl},"))
                    || lbody_l.contains(&format!("{vl}["))
                    || lbody_l.contains(&format!(".append({vl})"))
                    || lbody_l.contains(&format!(".push({vl})"))
                    || lbody_l.contains(&format!(".add({vl})"))
                    || lbody_l.contains(&format!(".insert({vl})"));
                if is_accumulated {
                    continue;
                }
                let assigned_in_branch = lbody.lines().any(|line| {
                    let t = line.trim();
                    (t.starts_with(&format!("{var} = ")) || t.starts_with(&format!("{var}=")))
                        && !t.contains("==")
                        && !t.contains("True")
                        && !t.contains("False")
                        && !t.contains("true")
                        && !t.contains("false")
                });
                if assigned_in_branch {
                    overwritten_vars.push(var.clone());
                }
            }

            if overwritten_vars.is_empty() {
                continue;
            }

            out.push(SeamCandidate {
                id: String::new(),
                generator: "FIRST_VS_LAST_HEADER_LOOP".into(),
                severity: Severity::High,
                confidence: 0.78,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: lp.line,
                end_line: lp.end_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Candidate first-vs-last duplicate header overwrite loop in `{}`: overwrites scalar(s) {:?} on header match {:?} without `break` or duplicate-header rejection",
                    f.full_symbol, overwritten_vars, matched_headers
                ),
                evidence: json!({
                    "overwritten_vars": overwritten_vars,
                    "matched_headers": matched_headers,
                    "loop_line": lp.line,
                }),
                z3_obligations: vec![],
            });
            break;
        }
    }
}

// =============================================================================
// 8. PRE_CANON_GATE_POST_CANON_SINK
//    Auth/routing/ACL gate checks a raw undecoded/uncanonicalized request path
//    before URL-unescaping or path cleaning occurs later in the same function.
// =============================================================================

fn analyze_pre_canon_gate_post_canon_sink(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        let is_gate_or_router = sym_l.contains("auth")
            || sym_l.contains("middleware")
            || sym_l.contains("guard")
            || sym_l.contains("allow")
            || sym_l.contains("deny")
            || sym_l.contains("acl")
            || sym_l.contains("policy")
            || sym_l.contains("route")
            || sym_l.contains("servehttp")
            || sym_l.contains("handle")
            || sym_l.contains("dispatch")
            || sym_l.contains("filter")
            || body_l.contains("statusunauthorized")
            || body_l.contains("statusforbidden");
        if !is_gate_or_router {
            continue;
        }

        let du = FunctionDefUse::analyze(f);
        let raw_path_vars = du.vars_with_source(VarSourceKind::PathInput);
        let canonicalized_vars = du.vars_with_source(VarSourceKind::Canonicalized);

        let canon_lines: Vec<usize> = body
            .lines()
            .enumerate()
            .filter_map(|(idx, line)| {
                let ll = line.to_ascii_lowercase();
                let is_canon = ll.contains("pathunescape(")
                    || ll.contains("queryunescape(")
                    || ll.contains("unquote(")
                    || ll.contains("decodeuricomponent(")
                    || ll.contains("decodeuri(")
                    || ll.contains("percent_decode")
                    || ll.contains("filepath.clean(")
                    || ll.contains("path.clean(")
                    || ll.contains("normpath(")
                    || ll.contains("path.normalize(")
                    || ll.contains("cleanpath(")
                    || ll.contains("clean_path(");
                if is_canon {
                    Some(f.body_start_line + idx)
                } else {
                    None
                }
            })
            .collect();

        if canon_lines.is_empty() {
            continue;
        }

        for br in &f.if_branches {
            let cl = br.condition.to_ascii_lowercase();
            let checks_path_prefix = cl.contains("hasprefix")
                || cl.contains("startswith")
                || cl.contains("starts_with")
                || cl.contains("matches(")
                || cl.contains("== \"/")
                || cl.contains("== '/")
                || cl.contains("=== \"/")
                || cl.contains("=== '/");
            if !checks_path_prefix {
                continue;
            }
            let touches_raw_path = cl.contains("rawpath")
                || cl.contains("raw_path")
                || cl.contains("escapedpath")
                || cl.contains("requesturi")
                || cl.contains("raw_uri")
                || cl.contains("originalurl")
                || cl.contains("req.url")
                || cl.contains("r.url.path")
                || cl.contains("request.path")
                || raw_path_vars.iter().any(|v| contains_ident_token(&br.condition, v));
            if !touches_raw_path {
                continue;
            }
            if canonicalized_vars.iter().any(|v| {
                contains_ident_token(&br.condition, v)
                    && du.has_source_before(v, VarSourceKind::Canonicalized, br.line)
            }) {
                continue;
            }
            let bl = br.body.to_ascii_lowercase();
            let is_decision = bl.contains("return")
                || bl.contains("next")
                || bl.contains("allow")
                || bl.contains("deny")
                || bl.contains("forbidden")
                || bl.contains("unauthorized")
                || bl.contains("servehttp");
            if !is_decision {
                continue;
            }

            // Def-use connectivity check: require the gated raw path variable/field to actually
            // connect to a subsequent decoding/canonicalization step (eliminating unrelated path noise).
            let Some(&matched_canon_line) = canon_lines.iter().find(|&&canon_ln| {
                canon_ln > br.line
                    && defuse::has_connected_pre_canon_to_post_canon_flow(&du, f, br.line, canon_ln)
            }) else {
                continue;
            };

            out.push(SeamCandidate {
                id: String::new(),
                generator: "PRE_CANON_GATE_POST_CANON_SINK".into(),
                severity: Severity::High,
                confidence: 0.76,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: br.line,
                end_line: matched_canon_line,
                symbol: f.full_symbol.clone(),
                title: format!(
                    "Candidate pre-canonicalization path gate in `{}`: branch `if {}` (L{}) evaluates raw path before decoding/normalization at L{}",
                    f.full_symbol, br.condition.trim(), br.line, matched_canon_line
                ),
                evidence: json!({
                    "gate_line": br.line,
                    "gate_condition": br.condition.trim(),
                    "first_canon_line": matched_canon_line,
                    "raw_path_vars": raw_path_vars,
                    "canonicalized_vars": canonicalized_vars,
                }),
                z3_obligations: vec![],
            });
            break;
        }
    }
}

// =============================================================================
// 9. DEFAULT_FAIL_OPEN_CONFIG
//    Default configuration constructor enabling insecure trust-all defaults
//    (TLS skip-verify, CORS wildcard + credentials, or unconditional trust-proxy
//    / X-Real-IP / X-Forwarded-For trust).
// =============================================================================

fn analyze_default_fail_open_config(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let name_l = f.name.to_ascii_lowercase();
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let is_default_ctor = name_l == "default"
            || name_l.starts_with("default_")
            || name_l.starts_with("default")
            || name_l.ends_with("default")
            || name_l == "newconfig"
            || name_l == "new_config"
            || name_l == "newoptions"
            || name_l == "new_options";
        if !is_default_ctor {
            continue;
        }
        if sym_l.contains("insecure")
            || sym_l.contains("unsafe")
            || sym_l.contains("dev")
            || sym_l.contains("local")
            || sym_l.contains("mock")
            || sym_l.contains("test")
        {
            continue;
        }

        let body = &f.body_text;
        let body_l = body.to_ascii_lowercase();

        let insecure_tls_default = body_l.contains("insecureskipverify: true")
            || body_l.contains("insecureskipverify:true")
            || body_l.contains("rejectunauthorized: false")
            || body_l.contains("danger_accept_invalid_certs(true)")
            || body_l.contains("verify_ssl: false")
            || body_l.contains("verify_ssl=false");

        let cors_wildcard_creds = (body_l.contains("allowallorigins: true")
            || body_l.contains("allow_any_origin(true)")
            || body_l.contains("origin: \"*\"")
            || body_l.contains("origin: '*'"))
            && (body_l.contains("allowcredentials: true")
                || body_l.contains("allow_credentials(true)")
                || body_l.contains("credentials: true"));

        let trust_proxy_header_default = body_l.contains("trust_proxy: true")
            || body_l.contains("trustproxy: true")
            || body_l.contains("trust_x_forwarded_for: true");

        let reason = if insecure_tls_default {
            "disables TLS certificate verification by default"
        } else if cors_wildcard_creds {
            "enables wildcard CORS origins together with credentials by default"
        } else if trust_proxy_header_default {
            "unconditionally trusts spoofable proxy/IP headers by default without a trusted-proxy allowlist"
        } else {
            continue;
        };

        out.push(SeamCandidate {
            id: String::new(),
            generator: "DEFAULT_FAIL_OPEN_CONFIG".into(),
            severity: Severity::High,
            confidence: 0.75,
            language: f.language.as_str().into(),
            file: f.file.clone(),
            line: f.start_line,
            end_line: f.end_line,
            symbol: f.full_symbol.clone(),
            title: format!(
                "Candidate fail-open security default in `{}`: {}",
                f.full_symbol, reason
            ),
            evidence: json!({
                "insecure_tls_default": insecure_tls_default,
                "cors_wildcard_creds": cors_wildcard_creds,
                "trust_proxy_header_default": trust_proxy_header_default,
            }),
            z3_obligations: vec![],
        });
    }
}

// =============================================================================
// 10. POLICY_DENY_OVERRIDE_GAP (with real Z3 `policy_deny_override` obligation)
//     Authz / policy / RBAC evaluator where an independent `if <allow_cond>`
//     branch short-circuits to ALLOW *before* a subsequent `if <deny_cond>`
//     branch returning DENY. Z3 checks `allow_cond && deny_cond`:
//     - UNSAT (mutually exclusive) -> PRUNED automatically as `UNSAT_SAFE`!
//     - SAT -> emits concrete witness showing how allow shadows deny!
// =============================================================================

fn is_allow_return(body: &str) -> bool {
    let bl = body.to_ascii_lowercase();
    (bl.contains("return true")
        || bl.contains("return allow")
        || bl.contains("decision::allow")
        || bl.contains("effect::allow")
        || bl.contains("allowed: true")
        || bl.contains("allowed = true"))
        && !bl.contains("return false")
        && !bl.contains("decision::deny")
        && !bl.contains("effect::deny")
}

fn is_deny_return(body: &str, lang: SourceLang) -> bool {
    let bl = body.to_ascii_lowercase();
    bl.contains("return false")
        || bl.contains("return deny")
        || bl.contains("decision::deny")
        || bl.contains("effect::deny")
        || bl.contains("allowed: false")
        || bl.contains("allowed = false")
        || is_fail_closed_branch_body(body, lang)
}

fn analyze_policy_deny_override_gap(funcs: &[FunctionIR], out: &mut Vec<SeamCandidate>) {
    for f in funcs {
        let sym_l = f.full_symbol.to_ascii_lowercase();
        let is_policy_eval = sym_l.contains("authorize")
            || sym_l.contains("enforce")
            || sym_l.contains("evaluate")
            || sym_l.contains("eval_policy")
            || sym_l.contains("check_perm")
            || sym_l.contains("has_perm")
            || sym_l.contains("is_allowed")
            || sym_l.contains("can_access")
            || sym_l.contains("decide")
            || sym_l.contains("policy")
            || sym_l.contains("rbac")
            || sym_l.contains("acl");
        if !is_policy_eval || f.if_branches.len() < 2 {
            continue;
        }

        let mut allow_branches = Vec::new();
        let mut deny_branches = Vec::new();
        for br in &f.if_branches {
            if br.is_else_if {
                continue;
            }
            let cl = br.condition.to_ascii_lowercase();
            let is_allow_pred = is_allow_return(&br.body)
                && (cl.contains("allow")
                    || cl.contains("admin")
                    || cl.contains("role")
                    || cl.contains("permit")
                    || cl.contains("owner")
                    || cl.contains("grant")
                    || cl.contains("match")
                    || cl.contains("public")
                    || cl.contains("exempt"));
            let is_deny_pred = is_deny_return(&br.body, f.language)
                && (cl.contains("deny")
                    || cl.contains("denied")
                    || cl.contains("forbid")
                    || cl.contains("block")
                    || cl.contains("revoke")
                    || cl.contains("ban")
                    || cl.contains("restrict")
                    || cl.contains("suspend")
                    || cl.contains("disabled")
                    || cl.contains("expired"));
            if is_allow_pred {
                allow_branches.push(br);
            }
            if is_deny_pred {
                deny_branches.push(br);
            }
        }

        'found: for ab in &allow_branches {
            for db in &deny_branches {
                if ab.line < db.line {
                    // Never emit a single-evaluation Z3 conjunction across loop/closure-variant branches
                    // or across an intervening variable reassignment, pointer/ref mutation, mutating call, or goto.
                    let branch_vars = defuse::extract_condition_vars(&ab.condition, &db.condition);
                    let skip_z3 = ab.in_loop
                        || db.in_loop
                        || defuse::has_state_mutation_or_mutating_call_between(
                            f,
                            ab.line,
                            db.line,
                            &branch_vars,
                        );
                    let z3_obs = if skip_z3 {
                        vec![]
                    } else {
                        vec![Z3Obligation {
                            kind: "policy_deny_override".into(),
                            vars: vec!["allow_cond".into(), "deny_cond".into()],
                            branch_a: Some(ab.condition.trim().to_string()),
                            branch_b: Some(db.condition.trim().to_string()),
                            note: "Check whether allow_cond && deny_cond is satisfiable (mutually exclusive pairs are UNSAT_SAFE and pruned)".into(),
                        }]
                    };
                    out.push(SeamCandidate {
                        id: String::new(),
                        generator: "POLICY_DENY_OVERRIDE_GAP".into(),
                        severity: Severity::High,
                        confidence: 0.74,
                        language: f.language.as_str().into(),
                        file: f.file.clone(),
                        line: ab.line,
                        end_line: db.line,
                        symbol: f.full_symbol.clone(),
                        title: format!(
                            "Candidate policy deny-override gap in `{}`: allow branch `if {}` (L{}) returns allow before deny branch `if {}` (L{})",
                            f.full_symbol,
                            ab.condition.trim(),
                            ab.line,
                            db.condition.trim(),
                            db.line
                        ),
                        evidence: json!({
                            "allow_line": ab.line,
                            "allow_condition": ab.condition.trim(),
                            "deny_line": db.line,
                            "deny_condition": db.condition.trim(),
                            "in_loop": ab.in_loop || db.in_loop,
                        }),
                        z3_obligations: z3_obs,
                    });
                    break 'found;
                }
            }
        }
    }
}
