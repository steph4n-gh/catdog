//! Central Rule Registry & Filtering for CatDog Cartographer.
//!
//! Every built-in static check is registered here with transparent category,
//! supported languages, default severity, and whether it emits Z3 SMT obligations
//! for downstream pruning.

use crate::schema::Severity;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub category: &'static str,
    pub default_severity: Severity,
    pub languages: &'static [&'static str],
    pub emits_z3: bool,
    pub description: &'static str,
}

#[derive(Debug, Clone, Default)]
pub struct RuleFilter {
    pub only: Option<BTreeSet<String>>,
    pub exclude: BTreeSet<String>,
}

impl RuleFilter {
    pub fn allows(&self, rule_id: &str) -> bool {
        let key = rule_id.to_ascii_lowercase();
        if self.exclude.contains(&key) {
            return false;
        }
        if let Some(ref only) = self.only {
            return only.contains(&key);
        }
        true
    }
}

pub const ALL_LANGS: &[&str] = &["go", "rust", "python", "typescript", "c", "cpp", "java"];

pub const RULE_REGISTRY: &[RuleMeta] = &[
    RuleMeta {
        id: "SIBLING_SINK_GUARD_PARITY",
        category: "parity",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Cross-file call-graph parity (up to 4-hop guard propagation, 2-hop sink reach): sibling functions reaching the same privileged sink disagree on consensus security guards.",
    },
    RuleMeta {
        id: "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
        category: "path",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate symlink/TOCTOU gap: lexical path normalization + prefix check before file I/O without kernel/symlink confinement (openat/O_NOFOLLOW/os.Root/cap_std/realpath).",
    },
    RuleMeta {
        id: "READONLY_OPEN_FLAG_GAP",
        category: "path",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate read-only boundary bypass: write/create/truncate open flags passed without checking a read-only mount or capability flag.",
    },
    RuleMeta {
        id: "UNSCOPED_SHARED_STORE_KEY",
        category: "isolation",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate cross-tenant key collision: shared cache/session store write keyed without tenant, user, or issuer scope.",
    },
    RuleMeta {
        id: "NEGATED_UNAUTH_CRITERION_GAP",
        category: "auth",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate deny-list fail-open: authorization or routing criterion negated without enforcing authentication or path canonicalization first.",
    },
    RuleMeta {
        id: "sibling_drift",
        category: "parity",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Same-file sibling security verifier functions diverge on guard checks.",
    },
    RuleMeta {
        id: "struct_merge_omission",
        category: "policy",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Policy or configuration merge function copies/combines fields while omitting a security-relevant field.",
    },
    RuleMeta {
        id: "unbound_subproof",
        category: "auth",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Cryptographic verification helper parses TPM, OCSP, self-issued certificate, or x5c sub-proofs without checking key residency, CertID/SerialNumber, signature, or expiry bindings.",
    },
    RuleMeta {
        id: "split_predicate",
        category: "logic",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: true,
        description: "Independent conditional branches in a verifier function with Z3 SMT dead-zone/overlap checking (UNSAT complements pruned).",
    },
    RuleMeta {
        id: "wrapper_type_assert",
        category: "auth",
        default_severity: Severity::Medium,
        languages: &["go", "python"],
        emits_z3: false,
        description: "Concrete pointer/class assertion on a security verifier interface that may silently bypass when wrapped.",
    },
    RuleMeta {
        id: "loop_fallback",
        category: "logic",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Loop branch executes `continue` without resetting security-relevant state assigned in a prior iteration.",
    },
    RuleMeta {
        id: "zero_value_fail_open",
        category: "logic",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate zero-value or empty-input fail-open guard on timeout, TTL, expiry, domain, or audience enforcement.",
    },
    RuleMeta {
        id: "key_field_aliasing",
        category: "auth",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate key-field aliasing when multiple header/claim fields map onto the same security attribute.",
    },
    RuleMeta {
        id: "cache_key_omission",
        category: "isolation",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate cache-key collision: builds a cache/memoization lookup key via unescaped delimiter concatenation without length-prefixing or hashing.",
    },
    RuleMeta {
        id: "broken_merge_comparator",
        category: "policy",
        default_severity: Severity::Medium,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate non-strict or asymmetric comparator in policy/priority ordering.",
    },
    RuleMeta {
        id: "dropped_security_flag_return",
        category: "auth",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Discarded return value (`_` / ignored result) from a security verification or validation call.",
    },
    RuleMeta {
        id: "NEGATIVE_CONTENT_LENGTH_BYPASS",
        category: "protocol",
        default_severity: Severity::High,
        languages: &["go", "rust", "python", "typescript", "java"],
        emits_z3: true,
        description: "Candidate chunked/unknown-length bypass: compares `ContentLength < limit` without guarding `>= 0` (Z3 verifies `content_length == -1`).",
    },
    RuleMeta {
        id: "STRING_LENGTH_AS_CONTENT_LENGTH",
        category: "protocol",
        default_severity: Severity::Medium,
        languages: &["typescript"],
        emits_z3: false,
        description: "Candidate HTTP framing mismatch: assigns JS/TS UTF-16 `.length` to HTTP `Content-Length` without UTF-8 byte-length calculation (`Buffer.byteLength`/`TextEncoder`).",
    },
    RuleMeta {
        id: "REDIRECT_CREDENTIAL_STRIP_GAP",
        category: "protocol",
        default_severity: Severity::Medium,
        languages: &["go", "rust", "python", "typescript", "java"],
        emits_z3: false,
        description: "Candidate cross-origin redirect credential leak: strips `Authorization` on origin/host change while omitting `Proxy-Authorization` or header sensitivity checks.",
    },
    RuleMeta {
        id: "UNTRUSTED_FORWARDED_HEADER",
        category: "protocol",
        default_severity: Severity::Medium,
        languages: &["go", "rust", "python", "typescript", "java"],
        emits_z3: false,
        description: "Candidate proxy-header spoofing: reads client IP/host/scheme from `X-Forwarded-*` or `Forwarded` headers without a visible trusted-proxy/CIDR allowlist check.",
    },
    RuleMeta {
        id: "EMPTY_HMAC_KEY_ACCEPTANCE",
        category: "auth",
        default_severity: Severity::High,
        languages: &["go", "rust", "python", "typescript", "java"],
        emits_z3: false,
        description: "Candidate empty-key HMAC verification: computes/verifies HMAC in a verifier without checking that the secret key is non-empty.",
    },
    RuleMeta {
        id: "ARCHIVE_EXTRACTION_TRAVERSAL",
        category: "path",
        default_severity: Severity::High,
        languages: &["go", "rust", "python", "typescript", "java"],
        emits_z3: false,
        description: "Candidate archive extraction traversal (Zip-Slip/Tar-Slip): joins archive member name with output directory and writes without `..`, absolute-path, or symlink checks.",
    },
    RuleMeta {
        id: "FIRST_VS_LAST_HEADER_LOOP",
        category: "protocol",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate first-vs-last header desync: loop iterating HTTP headers overwrites a scalar local variable on security-header match without `break`, list accumulation, or duplicate-header rejection.",
    },
    RuleMeta {
        id: "PRE_CANON_GATE_POST_CANON_SINK",
        category: "auth",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate pre-canonicalization gate mismatch: evaluates an auth/routing path prefix on a raw undecoded path before URL decoding or path normalization later in the function.",
    },
    RuleMeta {
        id: "DEFAULT_FAIL_OPEN_CONFIG",
        category: "auth",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: false,
        description: "Candidate fail-open security default: default config constructor disables TLS verification, enables wildcard CORS with credentials, or unconditionally trusts spoofable proxy IP headers.",
    },
    RuleMeta {
        id: "POLICY_DENY_OVERRIDE_GAP",
        category: "policy",
        default_severity: Severity::High,
        languages: ALL_LANGS,
        emits_z3: true,
        description: "Candidate policy deny-override: an allow branch short-circuits before a deny branch; Z3 verifies whether `allow && deny` is satisfiable and prunes mutually exclusive UNSAT pairs.",
    },
];
