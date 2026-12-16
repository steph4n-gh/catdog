pub mod analyzers;
pub mod dataflow;
pub mod defuse;
pub mod parity;
pub mod parser;
pub mod registry;
pub mod rules;
pub mod schema;
pub mod structural_checks;
pub mod surface;

use crate::analyzers::{run_all_analyzers, run_parity_only};
use crate::parser::{parse_file_filtered, FunctionIR, SourceLang};
use crate::registry::RuleFilter;
use crate::rules::{load_rules_dir, run_declarative_rules};
use crate::schema::{SeamReport, Severity};
use crate::surface::{build_surface_map, SurfaceMapReport};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub languages: Vec<SourceLang>,
    pub min_severity: Severity,
    pub include_tests: bool,
    pub rules_dir: Option<PathBuf>,
    pub parity_only: bool,
    pub rule_filter: RuleFilter,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            languages: vec![
                SourceLang::Go,
                SourceLang::Rust,
                SourceLang::Python,
                SourceLang::TypeScript,
                SourceLang::C,
                SourceLang::Cpp,
                SourceLang::Java,
            ],
            min_severity: Severity::Low,
            include_tests: false,
            rules_dir: None,
            parity_only: false,
            rule_filter: RuleFilter::default(),
        }
    }
}

fn is_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "vendor"
            | "node_modules"
            | "target"
            | "dist"
            | "build"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".tox"
            | ".mypy_cache"
            | ".pytest_cache"
            | "testdata"
            | "fixtures"
            | "third_party"
            | "generated"
    )
}

pub(crate) fn is_frontend_ui_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".tsx")
        || lower.ends_with(".jsx")
        || lower.ends_with(".vue")
        || lower.ends_with(".svelte")
        || lower.starts_with("apps/client/")
        || lower.starts_with("app/src/")
        || lower.starts_with("frontend/src/")
        || lower.contains("/apps/client/")
        || lower.contains("/frontend/src/")
}

fn is_test_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(lower.as_str());
    lower.ends_with("_test.go")
        || lower.ends_with("_gen.go")
        || lower.ends_with(".pb.go")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".servertest.ts")
        || lower.ends_with(".servertest.tsx")
        || lower.ends_with(".servertest.js")
        || lower.ends_with(".stories.ts")
        || lower.ends_with(".stories.tsx")
        || lower.ends_with(".stories.js")
        || lower.ends_with(".stories.jsx")
        || lower.ends_with("_stories.tsx")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".spec.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.js")
        || lower.ends_with(".min.js")
        || lower.ends_with(".bundle.js")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.c")
        || lower.ends_with("_test.cc")
        || lower.ends_with("_test.cpp")
        || lower.ends_with("test.java")
        || lower.ends_with("tests.java")
        || lower.ends_with("_tests.rs")
        || filename == "tests.rs"
        || filename == "testing.go"
        || filename == "build.rs"
        || filename.ends_with(".config.ts")
        || filename.ends_with(".config.js")
        || filename.ends_with(".config.mjs")
        || filename.ends_with(".config.cjs")
        || filename.starts_with("test_")
        || filename.starts_with("mock_")
        || filename.starts_with("fake_")
        || filename.contains("_mock.")
        || filename.contains("_bench.")
        || filename.contains("bench_")
        || lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("e2e/")
        || lower.starts_with(".github/")
        || lower.starts_with("scripts/")
        || lower.starts_with("tooling/")
        || lower.starts_with("tools/")
        || lower.starts_with("misc/")
        || lower.starts_with("loadgen/")
        || lower.starts_with("fuzz/")
        || lower.starts_with("example/")
        || lower.starts_with("examples/")
        || lower.starts_with("benches/")
        || lower.starts_with("benchmark/")
        || lower.starts_with("benchmarks/")
        || lower.starts_with("hack/")
        || lower.starts_with("docs/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.contains("/__mocks__/")
        || lower.contains("/e2e/")
        || lower.contains("/.github/")
        || lower.contains("/scripts/")
        || lower.contains("/tooling/")
        || lower.contains("/tools/")
        || lower.contains("/misc/")
        || lower.contains("/loadgen/")
        || lower.contains("/fuzz/")
        || lower.contains("/test-utils/")
        || lower.contains("/test_helpers/")
        || lower.contains("/testutils/")
        || lower.contains("/testutil/")
        || lower.contains("/example/")
        || lower.contains("/examples/")
        || lower.contains("/mock/")
        || lower.contains("/mocks/")
        || lower.contains("/benches/")
        || lower.contains("/benchmark/")
        || lower.contains("/benchmarks/")
        || lower.contains("/hack/")
        || lower.contains("/docs/")
        || lower
            .rsplit_once('/')
            .map(|(dir, _)| {
                dir.split('/')
                    .any(|seg| seg.len() > 4 && (seg.ends_with("test") || seg.ends_with("tests")))
            })
            .unwrap_or(false)
}

fn is_generated_source(src: &str) -> bool {
    for line in src.lines().take(12) {
        let l = line.trim();
        let ll = l.to_ascii_lowercase();
        let is_comment = l.starts_with("//") || l.starts_with('#') || l.starts_with("/*") || l.starts_with('*');
        if !is_comment {
            continue;
        }
        if (ll.contains("code generated") || ll.contains("auto-generated") || ll.contains("autogenerated") || ll.contains("automatically generated"))
            || (ll.contains("generated by") && ll.contains("do not edit"))
            || ll.contains("@generated")
            || ll.contains("do not edit manually")
            || ll.contains("do not edit this file")
        {
            return true;
        }
    }
    false
}

fn collect_and_parse_directory(
    root: &Path,
    cfg: &ScanConfig,
) -> Result<(PathBuf, usize, BTreeSet<&'static str>, Vec<FunctionIR>), String> {
    let abs_root = root
        .canonicalize()
        .map_err(|e| format!("failed to resolve {}: {e}", root.display()))?;

    let allowed: BTreeSet<SourceLang> = cfg.languages.iter().copied().collect();
    let mut files: Vec<(PathBuf, String, SourceLang)> = Vec::new();

    for entry in WalkDir::new(&abs_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if is_skipped_dir(&name) {
                    return false;
                }
            }
            true
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = SourceLang::from_ext(ext) else {
            continue;
        };
        if !allowed.contains(&lang) {
            continue;
        }
        let rel = path
            .strip_prefix(&abs_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if !cfg.include_tests && is_test_path(&rel) {
            continue;
        }
        files.push((path.to_path_buf(), rel, lang));
    }

    let found_langs: BTreeSet<&'static str> = files.iter().map(|(_, _, l)| l.as_str()).collect();
    let parsed_per_file: Vec<(usize, Vec<FunctionIR>)> = files
        .par_iter()
        .map(|(path, rel, lang)| match fs::read_to_string(path) {
            Ok(src) => {
                if !cfg.include_tests && is_generated_source(&src) {
                    (0, Vec::new())
                } else {
                    (1, parse_file_filtered(rel, *lang, &src, !cfg.include_tests))
                }
            }
            Err(_) => (0, Vec::new()),
        })
        .collect();

    let mut scanned_files = 0usize;
    let mut funcs: Vec<FunctionIR> = Vec::new();
    for (counted, mut file_funcs) in parsed_per_file {
        scanned_files += counted;
        funcs.append(&mut file_funcs);
    }

    Ok((abs_root, scanned_files, found_langs, funcs))
}

pub fn scan_surface(
    root: &Path,
    cfg: &ScanConfig,
    top_n: usize,
    category_filter: Option<&str>,
) -> Result<SurfaceMapReport, String> {
    let started = Instant::now();
    let (abs_root, scanned_files, _langs, funcs) = collect_and_parse_directory(root, cfg)?;
    let mut report = build_surface_map(
        abs_root.to_string_lossy().into_owned(),
        scanned_files,
        &funcs,
        0,
        top_n,
        category_filter,
    );
    report.elapsed_ms = started.elapsed().as_millis();
    Ok(report)
}

pub fn scan_directory(root: &Path, cfg: &ScanConfig) -> Result<SeamReport, String> {
    let started = Instant::now();
    let (abs_root, scanned_files, found_langs, funcs) = collect_and_parse_directory(root, cfg)?;

    let mut candidates = if cfg.parity_only {
        run_parity_only(&funcs)
    } else {
        run_all_analyzers(&funcs)
    };
    if !cfg.parity_only {
        if let Some(ref rdir) = cfg.rules_dir {
            let extra_rules = load_rules_dir(rdir)?;
            if !extra_rules.is_empty() {
                let mut extra = Vec::new();
                run_declarative_rules(&funcs, &extra_rules, &mut extra);
                let start_idx = candidates.len();
                for (i, mut c) in extra.into_iter().enumerate() {
                    c.id = format!("SEAM-{:04}", start_idx + i + 1);
                    candidates.push(c);
                }
            }
        }
    }
    candidates.retain(|c| c.severity >= cfg.min_severity && cfg.rule_filter.allows(&c.generator));

    Ok(SeamReport {
        schema_version: "1.0".into(),
        target_root: abs_root.to_string_lossy().into_owned(),
        scanned_files,
        languages: found_langs.into_iter().map(String::from).collect(),
        elapsed_ms: started.elapsed().as_millis(),
        candidates,
    })
}

#[cfg(test)]
mod core_tests {
    use super::*;
    use crate::analyzers::{run_all_analyzers, run_parity_only};
    use crate::parser::{parse_file, SourceLang};
    use crate::registry::RULE_REGISTRY;

    #[test]
    fn test_cross_file_sink_guard_parity_and_multilang_parsing() {
        let f_enforcing_a = parse_file(
            "handlers/oidc.go",
            SourceLang::Go,
            r#"package handlers
type OIDC struct{}
func (p *OIDC) AuthorizeSign(token string) error {
    if !p.checkDomain(token) || p.DisableRenewal { return errDenied }
    if !p.checkAudience(token) { return errDenied }
    return ca.SignCertificate(token)
}
"#,
        );
        let f_enforcing_b = parse_file(
            "handlers/jwk.go",
            SourceLang::Go,
            r#"package handlers
type JWK struct{}
func (p *JWK) AuthorizeSign(token string) error {
    if !p.checkDomain(token) || p.DisableRenewal { return errDenied }
    if !p.checkAudience(token) { return errDenied }
    return ca.SignCertificate(token)
}
"#,
        );
        let f_missing = parse_file(
            "handlers/legacy.go",
            SourceLang::Go,
            r#"package handlers
type Legacy struct{}
func (p *Legacy) AuthorizeSign(token string) error {
    return ca.SignCertificate(token)
}
"#,
        );
        let mut funcs = Vec::new();
        funcs.extend(f_enforcing_a);
        funcs.extend(f_enforcing_b);
        funcs.extend(f_missing);

        let cands = run_parity_only(&funcs);
        assert!(
            cands
                .iter()
                .any(|c| c.generator == "SIBLING_SINK_GUARD_PARITY" && c.file == "handlers/legacy.go"),
            "expected cross-file parity gap on handlers/legacy.go, got: {cands:#?}"
        );
    }

    #[test]
    fn test_tsx_grammar_parses_jsx_components_cleanly() {
        let funcs = parse_file(
            "ui/Widget.tsx",
            SourceLang::TypeScript,
            r#"export function Greeting({ name }: { name: string }) {
    return <div className="box"><span>{name}</span></div>;
}
"#,
        );
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].name, "Greeting");
    }

    #[test]
    fn test_v4_general_structural_checks_and_rule_registry() {
        assert!(RULE_REGISTRY.len() >= 20);
        let mut funcs = Vec::new();
        funcs.extend(parse_file(
            "http/upload.go",
            SourceLang::Go,
            r#"package http
func HandleUpload(r *Request) error {
    if r.ContentLength < maxMemory {
        _, _ = io.ReadAll(r.Body)
    }
    return nil
}
"#,
        ));
        funcs.extend(parse_file(
            "http/resp.ts",
            SourceLang::TypeScript,
            r#"export function sendText(body: string, headers: Record<string, string>) {
    headers["content-length"] = String(body.length);
}
"#,
        ));
        funcs.extend(parse_file(
            "crypto/mac.go",
            SourceLang::Go,
            r#"package crypto
func VerifyTag(msg, sig, key []byte) bool {
    mac := hmac.New(sha256.New, key)
    mac.Write(msg)
    return hmac.Equal(sig, mac.Sum(nil))
}
"#,
        ));
        funcs.extend(parse_file(
            "archive/extract.py",
            SourceLang::Python,
            r#"def extract_archive(tar, dest):
    for m in tar.getmembers():
        out = os.path.join(dest, m.name)
        with open(out, "wb") as f:
            f.write(tar.extractfile(m).read())
"#,
        ));

        let cands = run_all_analyzers(&funcs);
        let gens: BTreeSet<&str> = cands.iter().map(|c| c.generator.as_str()).collect();
        for expected in [
            "NEGATIVE_CONTENT_LENGTH_BYPASS",
            "STRING_LENGTH_AS_CONTENT_LENGTH",
            "EMPTY_HMAC_KEY_ACCEPTANCE",
            "ARCHIVE_EXTRACTION_TRAVERSAL",
        ] {
            assert!(gens.contains(expected), "missing {expected}; got {gens:?}");
        }

        // Verify NEGATIVE_CONTENT_LENGTH_BYPASS emits a real Z3 obligation
        let cl = cands
            .iter()
            .find(|c| c.generator == "NEGATIVE_CONTENT_LENGTH_BYPASS")
            .unwrap();
        assert_eq!(cl.z3_obligations.len(), 1);
        assert_eq!(cl.z3_obligations[0].kind, "negative_content_length");
    }

    #[test]
    fn test_rule_filter_only_and_exclude() {
        let mut only = BTreeSet::new();
        only.insert("empty_hmac_key_acceptance".into());
        let rf = RuleFilter {
            only: Some(only),
            exclude: BTreeSet::new(),
        };
        assert!(rf.allows("EMPTY_HMAC_KEY_ACCEPTANCE"));
        assert!(!rf.allows("STRING_LENGTH_AS_CONTENT_LENGTH"));
    }

    #[test]
    fn test_v5_levers_rules_cfg_and_surface_map() {
        assert_eq!(RULE_REGISTRY.len(), 26);

        let mut funcs = Vec::new();
        // 1. FIRST_VS_LAST_HEADER_LOOP (duplicate header scalar overwrite without break)
        funcs.extend(parse_file(
            "http/ws_protocol.py",
            SourceLang::Python,
            r#"def check_ws_upgrade(headers):
    upgrade = None
    connection = None
    for name, value in headers:
        if name == b"upgrade":
            upgrade = value
        elif name == b"connection":
            connection = value
    return upgrade, connection
"#,
        ));
        // Clean negative for FIRST_VS_LAST_HEADER_LOOP (rejects duplicate)
        funcs.extend(parse_file(
            "http/ws_safe.py",
            SourceLang::Python,
            r#"def check_ws_upgrade_safe(headers):
    upgrade = None
    for name, value in headers:
        if name == b"upgrade":
            if upgrade is not None:
                raise ValueError("duplicate upgrade")
            upgrade = value
    return upgrade
"#,
        ));
        // 2. PRE_CANON_GATE_POST_CANON_SINK
        funcs.extend(parse_file(
            "middleware/auth.go",
            SourceLang::Go,
            r#"package middleware
func AuthMiddleware(r *http.Request, next http.Handler) {
    raw := r.URL.RawPath
    if strings.HasPrefix(raw, "/public/") {
        next.ServeHTTP(w, r)
        return
    }
    clean, _ := url.PathUnescape(raw)
    dispatch(clean)
}
"#,
        ));
        // 3. DEFAULT_FAIL_OPEN_CONFIG
        funcs.extend(parse_file(
            "config/default.rs",
            SourceLang::Rust,
            r#"impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            trust_proxy: true,
        }
    }
}
"#,
        ));
        // 4. POLICY_DENY_OVERRIDE_GAP (with Z3 obligation)
        funcs.extend(parse_file(
            "authz/eval.go",
            SourceLang::Go,
            r#"package authz
func AuthorizeAccess(isAdmin bool, isDenied bool) bool {
    if isAdmin {
        return true
    }
    if isDenied {
        return false
    }
    return false
}
"#,
        ));
        // 5. Array-loop redirect credential stripping omitting Proxy-Authorization
        funcs.extend(parse_file(
            "client/redirect.ts",
            SourceLang::TypeScript,
            r#"export function handleRedirect(req: any, location: URL) {
    if (req.hostname !== location.hostname) {
        for (const name of ['authorization', 'cookie']) {
            req.headers.delete(name);
        }
    }
}
"#,
        ));
        // 6. CFG fail-closed custom Go error helpers must NOT trigger split_predicate
        funcs.extend(parse_file(
            "auth/cred.go",
            SourceLang::Go,
            r#"package auth
func VerifyToken(version int, hasLegacy bool) (string, error) {
    if version == 0 {
        return "", missingFieldError("version")
    }
    if !hasLegacy {
        return "", invalidFieldError("legacy")
    }
    return "ok", nil
}
"#,
        ));
        // 7. Windows FILE_FLAG_OPEN_REPARSE_POINT must NOT trigger LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT
        funcs.extend(parse_file(
            "extract/win.rs",
            SourceLang::Rust,
            r#"pub fn extract_win(root: &Path, entry: &str) {
    let p = root.join(entry);
    if !p.starts_with(root) { return; }
    let flags = FILE_FLAG_OPEN_REPARSE_POINT;
    let _ = File::open(&p);
}
"#,
        ));
        // 8. PBKDF2-derived HMAC key must NOT trigger EMPTY_HMAC_KEY_ACCEPTANCE
        funcs.extend(parse_file(
            "crypto/kdf.rs",
            SourceLang::Rust,
            r#"pub fn verify_mac(pass: &[u8], salt: &[u8], tag: &[u8]) -> bool {
    let key = pbkdf2_hmac_array(pass, salt, 1000);
    let mac = HmacSha256::new_from_slice(&key).unwrap();
    mac.verify_slice(tag).is_ok()
}
"#,
        ));

        let cands = run_all_analyzers(&funcs);
        let gens: BTreeSet<&str> = cands.iter().map(|c| c.generator.as_str()).collect();
        for expected in [
            "FIRST_VS_LAST_HEADER_LOOP",
            "PRE_CANON_GATE_POST_CANON_SINK",
            "DEFAULT_FAIL_OPEN_CONFIG",
            "POLICY_DENY_OVERRIDE_GAP",
            "REDIRECT_CREDENTIAL_STRIP_GAP",
        ] {
            assert!(gens.contains(expected), "missing {expected}; got {gens:?}");
        }
        assert!(
            !cands.iter().any(|c| c.file == "http/ws_safe.py"),
            "clean duplicate-guarded header loop should not fire"
        );
        assert!(
            !cands.iter().any(|c| c.file == "auth/cred.go" && c.generator == "split_predicate"),
            "custom Go error helper guards should not fire split_predicate"
        );
        assert!(
            !cands.iter().any(|c| c.file == "extract/win.rs"),
            "Windows FILE_FLAG_OPEN_REPARSE_POINT should satisfy kernel confinement"
        );
        assert!(
            !cands.iter().any(|c| c.file == "crypto/kdf.rs"),
            "PBKDF2-derived fixed-length HMAC key should not fire EMPTY_HMAC_KEY_ACCEPTANCE"
        );

        let pdo = cands
            .iter()
            .find(|c| c.generator == "POLICY_DENY_OVERRIDE_GAP")
            .unwrap();
        assert_eq!(pdo.z3_obligations.len(), 1);
        assert_eq!(pdo.z3_obligations[0].kind, "policy_deny_override");

        let surf = crate::surface::build_surface_map(".".into(), 8, &funcs, 1, 20, None);
        assert!(surf.surface_functions >= 3, "expected surface map hits, got {surf:#?}");
        assert!(surf.by_category.contains_key("authz_policy_eval"));
    }

    #[test]
    fn test_v51_precision_and_cjs_extraction() {
        // 1. CommonJS `module.exports = function(...)` and `exports.verify = (...) => {...}` are indexed
        let cjs_funcs = parse_file(
            "lib/verify.js",
            SourceLang::TypeScript,
            r#"module.exports = function (token, secret) {
    if (!token) { throw new Error("missing"); }
    return hmac(secret, token);
};
exports.checkSig = (msg, sig) => {
    return sig === msg;
};
"#,
        );
        let cjs_names: BTreeSet<&str> = cjs_funcs.iter().map(|f| f.name.as_str()).collect();
        assert!(cjs_names.contains("verify"), "missing module.exports func: {cjs_names:?}");
        assert!(cjs_names.contains("checkSig"), "missing exports.checkSig func: {cjs_names:?}");

        // 2. Python `while True` retry loop with dict `"host": ...` must NOT trigger FIRST_VS_LAST_HEADER_LOOP
        let mut funcs = Vec::new();
        funcs.extend(parse_file(
            "http/conn.py",
            SourceLang::Python,
            r#"def _connect(self, request):
    kwargs = {}
    while True:
        kwargs = {
            "host": self._origin.host,
            "port": self._origin.port,
        }
        return dial(**kwargs)
"#,
        ));
        // 3. Go `return nil, nil, errors.New(...)` must NOT trigger NEGATED_UNAUTH_CRITERION_GAP
        funcs.extend(parse_file(
            "auth/refresh.go",
            SourceLang::Go,
            r#"package auth
func AuthorizeSessionRefresh(ctx context.Context, req *http.Request, ok bool) (any, any, error) {
    if !ok || !req.AuthMethodSupported() {
        return nil, nil, errors.New("not supported")
    }
    return nil, nil, nil
}
"#,
        ));
        // 4. Python redirect loop using `del new_request.headers[h]` omitting Proxy-Authorization SHOULD fire
        funcs.extend(parse_file(
            "http/client.py",
            SourceLang::Python,
            r#"def follow_redirect(orig, new_request):
    if orig.scheme != new_request.scheme or orig.netloc != new_request.netloc:
        for h in ["Authorization", "Cookie"]:
            del new_request.headers[h]
"#,
        ));

        let cands = run_all_analyzers(&funcs);
        assert!(
            !cands.iter().any(|c| c.file == "http/conn.py" && c.generator == "FIRST_VS_LAST_HEADER_LOOP"),
            "while True dict loop should not fire FIRST_VS_LAST_HEADER_LOOP: {cands:#?}"
        );
        assert!(
            !cands.iter().any(|c| c.file == "auth/refresh.go" && c.generator == "NEGATED_UNAUTH_CRITERION_GAP"),
            "Go multi-value error return should not fire NEGATED_UNAUTH_CRITERION_GAP: {cands:#?}"
        );
        assert!(
            cands.iter().any(|c| c.file == "http/client.py" && c.generator == "REDIRECT_CREDENTIAL_STRIP_GAP"),
            "Python del headers[h] redirect loop should fire REDIRECT_CREDENTIAL_STRIP_GAP: {cands:#?}"
        );

        // 5. `example/` singular is filtered alongside `examples/`
        assert!(is_test_path("example/server/storage.go"));
        assert!(is_test_path("pkg/example/demo.py"));
    }

    #[test]
    fn test_v53_loop_branch_skips_z3_pruning_obligation() {
        let mut funcs = Vec::new();
        funcs.extend(parse_file(
            "policy/eval_loop.go",
            SourceLang::Go,
            r#"package policy
func EvaluateRules(rules []Rule) bool {
    for _, rule := range rules {
        if rule.Effect == "allow" {
            return true
        }
        if rule.Effect == "deny" {
            return false
        }
    }
    return false
}
"#,
        ));
        funcs.extend(parse_file(
            "policy/eval_flat.go",
            SourceLang::Go,
            r#"package policy
func EvaluateSingle(rule Rule) bool {
    if rule.Effect == "allow" {
        return true
    }
    if rule.Effect == "deny" {
        return false
    }
    return false
}
"#,
        ));

        let cands = run_all_analyzers(&funcs);
        let loop_cand = cands
            .iter()
            .find(|c| c.file == "policy/eval_loop.go" && c.generator == "POLICY_DENY_OVERRIDE_GAP")
            .expect("loop policy deny override candidate");
        assert!(
            loop_cand.z3_obligations.is_empty(),
            "loop-based allow/deny checks must not emit a single-state Z3 obligation that would falsely prune cross-iteration deny overrides"
        );

        let flat_cand = cands
            .iter()
            .find(|c| c.file == "policy/eval_flat.go" && c.generator == "POLICY_DENY_OVERRIDE_GAP")
            .expect("flat policy deny override candidate");
        assert!(
            !flat_cand.z3_obligations.is_empty(),
            "non-loop single-rule allow/deny checks should emit policy_deny_override Z3 obligation"
        );
    }

    #[test]
    fn test_v56_defuse_dataflow_and_import_aware_parity() {
        let mut funcs = Vec::new();

        // 1A. Logging-only X-Forwarded-For must NOT trigger UNTRUSTED_FORWARDED_HEADER
        let log_xff_funcs = parse_file(
            "http/log_ip.go",
            SourceLang::Go,
            r#"package http
func LogClientIP(r *http.Request) {
    ip := r.Header.Get("X-Forwarded-For")
    logger.Info("incoming request", "client_ip", ip)
}
"#,
        );
        let log_du = crate::defuse::FunctionDefUse::analyze(&log_xff_funcs[0]);
        assert!(
            crate::defuse::header_input_is_logging_only(&log_du, &log_xff_funcs[0]),
            "logging-only X-Forwarded-For read should be classified as logging-only"
        );
        funcs.extend(log_xff_funcs);

        // 1B. Rate-limit / auth use of X-Forwarded-For MUST trigger UNTRUSTED_FORWARDED_HEADER
        let ratelimit_xff_funcs = parse_file(
            "http/rate_limit.go",
            SourceLang::Go,
            r#"package http
func RateLimitClientIP(r *http.Request, limiter *Limiter) bool {
    ip := r.Header.Get("X-Forwarded-For")
    if !limiter.Allow(ip) {
        return false
    }
    return true
}
"#,
        );
        let rl_du = crate::defuse::FunctionDefUse::analyze(&ratelimit_xff_funcs[0]);
        assert!(
            !crate::defuse::header_input_is_logging_only(&rl_du, &ratelimit_xff_funcs[0]),
            "rate-limit X-Forwarded-For use must NOT be classified as logging-only"
        );
        funcs.extend(ratelimit_xff_funcs);

        // 2A. Unrelated path variables must NOT trigger PRE_CANON_GATE_POST_CANON_SINK
        funcs.extend(parse_file(
            "middleware/unrelated_path.go",
            SourceLang::Go,
            r#"package middleware
func AuthMiddlewareUnrelated(r *http.Request, assetPath string, next http.Handler) {
    raw := r.URL.Path
    if strings.HasPrefix(raw, "/public/") {
        next.ServeHTTP(w, r)
        return
    }
    cleanAsset := filepath.Clean(assetPath)
    serveStatic(cleanAsset)
}
"#,
        ));

        // 2B. Connected `raw := r.URL.Path` -> alias -> gate -> `clean := path.Clean(raw)` -> sink MUST trigger
        let connected_funcs = parse_file(
            "middleware/connected_path.go",
            SourceLang::Go,
            r#"package middleware
func AuthMiddlewareConnected(r *http.Request, next http.Handler) {
    raw := r.URL.Path
    p := raw
    if strings.HasPrefix(p, "/public/") {
        next.ServeHTTP(w, r)
        return
    }
    clean := path.Clean(raw)
    dispatch(clean)
}
"#,
        );
        let conn_du = crate::defuse::FunctionDefUse::analyze(&connected_funcs[0]);
        assert!(
            conn_du.are_connected("p", "raw") && conn_du.are_connected("clean", "raw"),
            "expected transitive alias chain raw -> p -> clean"
        );
        funcs.extend(connected_funcs);

        // 3A. Clamped `cl = max(0, r.ContentLength)` before `cl < limit` must NOT trigger NEGATIVE_CONTENT_LENGTH_BYPASS
        funcs.extend(parse_file(
            "http/upload_clamped_py.py",
            SourceLang::Python,
            r#"def handle_upload_clamped(r, limit):
    cl = max(0, r.ContentLength)
    if cl < limit:
        return r.body.read()
    return b""
"#,
        ));

        // 3B. Branch-clamped `if cl < 0 { cl = 0 }` before `cl < limit` must NOT trigger
        funcs.extend(parse_file(
            "http/upload_clamped_go.go",
            SourceLang::Go,
            r#"package http
func HandleUploadClampedGo(r *Request, limit int64) error {
    cl := r.ContentLength
    if cl < 0 {
        cl = 0
    }
    if cl < limit {
        _, _ = io.ReadAll(r.Body)
    }
    return nil
}
"#,
        ));

        // 3C. Unclamped local `cl := r.ContentLength` before `cl < limit` MUST trigger
        funcs.extend(parse_file(
            "http/upload_unclamped.go",
            SourceLang::Go,
            r#"package http
func HandleUploadUnclamped(r *Request, limit int64) error {
    cl := r.ContentLength
    if cl < limit {
        _, _ = io.ReadAll(r.Body)
    }
    return nil
}
"#,
        ));

        // 4. Mutating helper `refresh(&rule)` between paired `if`s must skip Z3 single-state pruning
        let mut_call_funcs = parse_file(
            "policy/eval_mutating_call.go",
            SourceLang::Go,
            r#"package policy
func EvaluateWithRefresh(rule Rule) bool {
    if rule.Effect == "allow" {
        return true
    }
    refresh(&rule)
    if rule.Effect == "deny" {
        return false
    }
    return false
}
"#,
        );
        assert!(
            crate::defuse::has_state_mutation_or_mutating_call_between(
                &mut_call_funcs[0],
                3,
                7,
                &["rule".to_string(), "rule.Effect".to_string()],
            ),
            "refresh(&rule) between line 3 and line 7 must be detected as a mutating call"
        );
        funcs.extend(mut_call_funcs);

        let cands = run_all_analyzers(&funcs);

        assert!(
            !cands.iter().any(|c| c.file == "http/log_ip.go" && c.generator == "UNTRUSTED_FORWARDED_HEADER"),
            "logging-only X-Forwarded-For should not trigger UNTRUSTED_FORWARDED_HEADER: {cands:#?}"
        );
        assert!(
            cands.iter().any(|c| c.file == "http/rate_limit.go" && c.generator == "UNTRUSTED_FORWARDED_HEADER"),
            "rate-limit X-Forwarded-For should trigger UNTRUSTED_FORWARDED_HEADER: {cands:#?}"
        );
        assert!(
            !cands.iter().any(|c| c.file == "middleware/unrelated_path.go" && c.generator == "PRE_CANON_GATE_POST_CANON_SINK"),
            "unrelated path variables should not trigger PRE_CANON_GATE_POST_CANON_SINK: {cands:#?}"
        );
        assert!(
            cands.iter().any(|c| c.file == "middleware/connected_path.go" && c.generator == "PRE_CANON_GATE_POST_CANON_SINK"),
            "connected raw -> alias -> gate -> clean path should trigger PRE_CANON_GATE_POST_CANON_SINK: {cands:#?}"
        );
        assert!(
            !cands.iter().any(|c| c.file == "http/upload_clamped_py.py" && c.generator == "NEGATIVE_CONTENT_LENGTH_BYPASS"),
            "max(0, r.ContentLength) clamp should suppress NEGATIVE_CONTENT_LENGTH_BYPASS: {cands:#?}"
        );
        assert!(
            !cands.iter().any(|c| c.file == "http/upload_clamped_go.go" && c.generator == "NEGATIVE_CONTENT_LENGTH_BYPASS"),
            "if cl < 0 {{ cl = 0 }} clamp should suppress NEGATIVE_CONTENT_LENGTH_BYPASS: {cands:#?}"
        );
        assert!(
            cands.iter().any(|c| c.file == "http/upload_unclamped.go" && c.generator == "NEGATIVE_CONTENT_LENGTH_BYPASS"),
            "unclamped local cl := r.ContentLength should trigger NEGATIVE_CONTENT_LENGTH_BYPASS: {cands:#?}"
        );

        let mut_cand = cands
            .iter()
            .find(|c| c.file == "policy/eval_mutating_call.go" && c.generator == "POLICY_DENY_OVERRIDE_GAP")
            .expect("expected POLICY_DENY_OVERRIDE_GAP candidate on eval_mutating_call.go");
        assert!(
            mut_cand.z3_obligations.is_empty(),
            "mutating helper refresh(&rule) between paired ifs must skip single-state Z3 pruning"
        );

        // 5. Import-aware parity call graph: links imported sibling module while ignoring
        //    identically-named helpers in unimported packages.
        let mut parity_funcs = Vec::new();
        parity_funcs.extend(parse_file(
            "auth/guards.go",
            SourceLang::Go,
            r#"package auth
func CheckSignPolicy(token string) error {
    if !checkDomain(token) { return errDenied }
    if !checkAudience(token) { return errDenied }
    if !checkIssuer(token) { return errDenied }
    return nil
}
"#,
        ));
        parity_funcs.extend(parse_file(
            "other/guards.go",
            SourceLang::Go,
            r#"package other
func CheckSignPolicy(token string) error {
    return nil
}
"#,
        ));
        let handler_a = parse_file(
            "handlers/a.go",
            SourceLang::Go,
            r#"package handlers
import "myapp/auth"
type ProviderA struct{}
func (p *ProviderA) AuthorizeSign(token string) error {
    if token == "" {
        return errEmpty
    }
    if err := auth.CheckSignPolicy(token); err != nil {
        return err
    }
    return ca.SignCertificate(token)
}
"#,
        );
        assert!(
            handler_a[0].imports.iter().any(|i| i == "myapp/auth"),
            "expected Go import extraction on handlers/a.go, got: {:?}",
            handler_a[0].imports
        );
        parity_funcs.extend(handler_a);
        parity_funcs.extend(parse_file(
            "handlers/b.go",
            SourceLang::Go,
            r#"package handlers
import "myapp/auth"
type ProviderB struct{}
func (p *ProviderB) AuthorizeSign(token string) error {
    if token == "" {
        return errEmpty
    }
    if err := auth.CheckSignPolicy(token); err != nil {
        return err
    }
    return ca.SignCertificate(token)
}
"#,
        ));
        parity_funcs.extend(parse_file(
            "handlers/c.go",
            SourceLang::Go,
            r#"package handlers
import "myapp/other"
type ProviderC struct{}
func (p *ProviderC) AuthorizeSign(token string) error {
    if token == "" {
        return errEmpty
    }
    if err := other.CheckSignPolicy(token); err != nil {
        return err
    }
    return ca.SignCertificate(token)
}
"#,
        ));

        let parity_cands = run_parity_only(&parity_funcs);
        assert!(
            parity_cands
                .iter()
                .any(|c| c.generator == "SIBLING_SINK_GUARD_PARITY" && c.file == "handlers/c.go"),
            "expected import-aware parity gap on handlers/c.go (imports unguarded other/guards.go, must not inherit from unimported auth/guards.go): {parity_cands:#?}"
        );
        assert!(
            !parity_cands.iter().any(|c| c.file == "handlers/a.go" || c.file == "handlers/b.go"),
            "handlers importing auth/guards.go should inherit its guards cleanly: {parity_cands:#?}"
        );

        // Verify multi-language file-level import extraction (Rust, Python, TypeScript, Java)
        let rs_f = parse_file(
            "src/api/handler.rs",
            SourceLang::Rust,
            "use crate::auth::{check_domain, check_issuer};\nfn handle() {}\n",
        );
        assert!(rs_f[0].imports.iter().any(|i| i == "crate::auth::check_domain"));

        let py_f = parse_file(
            "api/views.py",
            SourceLang::Python,
            "from shared.guards import check_domain\ndef handle():\n    pass\n",
        );
        assert!(py_f[0].imports.iter().any(|i| i == "shared.guards"));

        let ts_f = parse_file(
            "src/api/handler.ts",
            SourceLang::TypeScript,
            "import { checkDomain } from \"../guards/domain\";\nexport function handle() {}\n",
        );
        assert!(ts_f[0].imports.iter().any(|i| i == "../guards/domain"));

        let java_f = parse_file(
            "src/main/java/com/acme/Handler.java",
            SourceLang::Java,
            "import com.acme.guards.DomainGuard;\nclass Handler { void handle() {} }\n",
        );
        assert!(java_f[0].imports.iter().any(|i| i == "com.acme.guards.DomainGuard"));
    }

    #[test]
    fn test_split_logical_atoms_multibyte_utf8_no_panic() {
        let utf8_f = parse_file(
            "src/utf8_cond.ts",
            SourceLang::TypeScript,
            r#"export function handleUtf8(cl: number, label: string) {
    if (label !== "a—b 🚀" && cl < 0) {
        cl = 0;
    }
    return cl;
}
"#,
        );
        let _ = crate::defuse::FunctionDefUse::analyze(&utf8_f[0]);
        let mixed_f = parse_file(
            "src/utf8_py.py",
            SourceLang::Python,
            "def f(a, b):\n    if a != 'α—β' and b != 'γ or δ' or a == '🚀':\n        return 1\n    return 0\n",
        );
        let _ = crate::defuse::FunctionDefUse::analyze(&mixed_f[0]);
    }
}
