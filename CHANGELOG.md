# Changelog

All notable changes to CatDog are documented in this file.

## [5.6.3]

### Fixed & Hardened (Conformance Coverage Integrity, CLI/Docs Accuracy & Accessibility)
- **Eliminated false conformance on `UNSUPPORTED` and `ERROR` worker verdicts (`catdog/compose.py`, `catdog/suites.py`, `catdog/ci_gate.py`):**
  - `_normalize_verdict` now enforces explicit verdict fields (rejecting `{}`, error-only payloads, unrecognized/contradictory statuses, non-boolean decision fields, and `ok=false` as `ERROR`, while honoring `status="DANGEROUS"` as `dangerous=True`); `PipelineSpec` and `ComposedOracleRunner` validate modes, required roles, and unique node names; both persistent and one-shot workers catch non-zero exits after emitting JSON as `CRASH`; HTML dashboards color error/unsupported badges red/amber instead of green; and `write_composed_artifacts` / `ci_gate.py` refuse to treat errored or unsupported rows as falsified consensus even under custom predicates.
  - `verify_suite` now routes `UNSUPPORTED` verdicts to `actual_decision="UNSUPPORTED"`, `passed=False`, and `skipped_cases` (never counting `UNSUPPORTED` as a passing `REJECT` or a proven behavioral failure), routes `CRASH`/`TIMEOUT`/`ERROR` (including uncaught callable exceptions) to `actual_decision="ERROR"` and `error_cases`, and sets `conformant=False` whenever `executed_cases == 0` (`UNEVALUATED`), `error_cases > 0` (`ERROR`), `behavioral_failed > 0` (`NON_CONFORMANT`), or worker-reported `skipped_cases > 0` (`PARTIAL_CONFORMANT`).
  - `run_ci_gate` and `render_pr_comment_markdown` count only completely evaluated checks toward `dynamic_checks_executed`, report zero-execution suites, empty pipelines, and single- or multi-node `UNSUPPORTED` gaps (`PARTIAL_UNSUPPORTED` / `ALL_UNSUPPORTED`) as blocking `execution_errors` under `gate_mode="enforced"` (never manufacturing `proven_findings` or contradictory `advisory_only` notices), and refuse to render `DYNAMIC CHECKS GREEN` unless all configured checks executed cleanly.
- **Aligned worker-branch `catdog verify` zero-execution output and exit codes (`catdog/cli.py`):**
  - The worker branch of `catdog verify` now matches the `--http` branch on zero-execution runs: prints `UNEVALUATED 0/0 (N/A)` (instead of `NON-CONFORMANT 0/0 (None%)`), distinguishes `[UNSUPPORTED]` / `[ERROR]` / `[FAIL]` rows, and exits with status `2`.
  - `catdog ci` terminal summary now includes `errors=<count>` alongside `proven=<count>`.
- **Documentation, CLI reference, SARIF showcase & accessibility polish (`docs/`, `README.md`, `BENCHMARKS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `assets/social-card-og.svg`, `catdog/manifest_stack.py`):**
  - Reconciled every flag in the `docs/docs.html` CLI reference against `catdog.cli.build_parser()`, documented `PARTIAL_CONFORMANT` and `UNEVALUATED`, clarified Quickstart prerequisites and placeholder worker paths, and replaced the `docs/index.html` terminal + SARIF showcase with captured output from a synthetic fixture matching the SARIF 2.1.0 schema and registered case `HTTP-10-PCT-DOTDOT-PATH`.
  - Updated CI gate copy across `docs/` and `README.md` to accurately reflect blocking on behavioral failures and execution errors, advisory-only default workflows, and SARIF upload vs local `PR_COMMENT.md` artifact generation.
  - Improved dark/light muted text contrast in `docs/tokens.css` to WCAG AA+ (`>= 5.6:1`), persisted active docs articles in `window.location.hash`, fixed copy-button success feedback to require resolved clipboard writes, and added search-input `aria-label`, modal focus containment, and focus restoration in `docs/docs.html`.
  - Generalized residual third-party package-name and historical checkout examples in `catdog/manifest_stack.py` and `CHANGELOG.md`, documented Node.js and Go prerequisites in `CONTRIBUTING.md`, added a private-mirror fallback contact note in `SECURITY.md`, and clarified historical benchmark denominators in `BENCHMARKS.md`.

## [5.6.2]

### Fixed & Hardened (Doc-Intent Scoping, Manifest Confinement, Static & Surface Precision)
- **Scoped `doc_intent` and unit-test intentional-behavior demotion (`catdog/falsifier.py`):**
  - `_detect_explicitly_tested_behavior` now splits unit-test files at recognized test starts (`func Test*`, `def test_*`, `#[test]`, `it(`/`test(`), retaining a short-file fallback, and requires both a word-bounded symbol reference and an intentional marker inside the same block to reduce file-wide keyword collisions across large test suites.
  - `_detect_documented_non_guarantee` now narrows broad phrases (`caller is responsible for ...`, `by design`, `intentionally allows`) using domain-specific contract keywords relevant to the finding rule, excludes sibling `.resolver`/`.controller`/`.service` implementation files from doc/interface scans, and checks only the adjacent declaration signature line.
- **Confined default manifest workspace discovery & fixed dependency parsing (`catdog/manifest_stack.py`):**
  - Removed implicit `target_path.parent` traversal from default workspace discovery so scanning a repository does not inspect unrelated sibling directories unless explicitly passed via `--search-dir` or referenced by manifest-declared local dependencies.
  - Added manifest-declared package-name verification (`package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`) and disabled bare unscoped basename matching for `@scope/name` packages to reduce scoped-package directory collisions.
  - Fixed Python dependency regexes (`pyproject.toml`, `requirements.txt`) to strip bracketed extras containing commas/spaces cleanly, excluded non-production `examples/`/`tests/`/`docs/`/`benches/`/`scripts/` manifests, isolated `requirements.txt` hubs from non-Python ecosystems, fell back to service names on unexpanded Docker Compose `${VAR}` images, and added `hyper`, `tonic`, `granian`, `django-allauth`, and `gotenberg-client` to the role catalog.
- **Reduced false positives on the included regression fixtures (`crates/catdog-cartographer/src/{lib.rs,parity.rs,analyzers.rs,structural_checks.rs}`):**
  - Tightened `LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT` to use language-specific OS filesystem sinks (excluding non-FS `.open(` calls and frontend `.tsx`/`.jsx` files), narrow Rust `.join(` / `path_segment` heuristics, ignore URL-scheme `startswith("http")` checks, recognize Python `Path.resolve()` + `is_relative_to()` canonicalization, and exclude private Python `TemporaryDirectory` random-basename writes.
  - Extended non-production/generated exclusions (`*.servertest.*`, `*.stories.*`, `/__mocks__/`, `misc/`, `tools/`, `loadgen/`, case-insensitive `auto-generated` / `@generated` headers, build-tag disabled zero stubs, and frontend UI components in server-side rules).
  - Made `caller_guarded` branch-aware inside monolithic `match`/`switch` dispatchers, stopped `sibling_drift` from emitting with `missing_guards: []`, required shared subject variables and rejected fail-closed `else` catch-alls in `split_predicate`, skipped Rust unsigned integers and storage metadata `props.ContentLength` in `NEGATIVE_CONTENT_LENGTH_BYPASS`, excluded enum string codecs in `UNTRUSTED_FORWARDED_HEADER`, and recognized Python stdlib `zipfile.ZipFile.extractall()` sanitization in `ARCHIVE_EXTRACTION_TRAVERSAL`.
- **Tightened Trust-Boundary Surface Map precision (`crates/catdog-cartographer/src/surface.rs`):**
  - Scoped `proxy_ip_resolver` to explicit HTTP forwarded-header / IP contexts (excluding distributed-shard proxies and React `forwardedProps`), and excluded cache-invalidation functions (`invalidate*`) and frontend UI files from `crypto_pki_verifier`.

## [5.6.1]

### Fixed & Hardened (Evidence Provenance, Reporting Integrity & Release Packaging)
- **Removed hardcoded `false_positive_rate: 0.0` & unsupported "0% FP" claims (`catdog/falsifier.py`, `catdog/report.py`, `catdog/cli.py`, `BENCHMARKS.md`):**
  - `Ledger.summary()` now reports exact `verified_count`, `falsified_count`, and `by_severity` counts without fabricating a `0.0` false-positive percentage; HTML dashboards, CLI help, and benchmarks no longer claim unconditional `0% FP`.
- **Conformance scorecard coverage & `UNEVALUATED` distinction (`catdog/suites.py`, `catdog/http_driver.py`, `catdog/cli.py`):**
  - `ConformanceScorecard` (schema `2.6`) now tracks `status` (`CONFORMANT` | `PARTIAL_CONFORMANT` | `NON_CONFORMANT` | `UNEVALUATED` | `ERROR`), `suite_total_cases`, `executed_cases`, `skipped_cases`, `error_cases`, and `full_suite_conformant`.
  - Running `catdog verify --http` against a suite with 0 raw-HTTP cases now returns `status="UNEVALUATED"`, `score_pct=None`, `conformant=False`, and exits with code `2` instead of reporting `100% CONFORMANT`.
- **Separated infrastructure errors from proven behavioral findings (`catdog/compose.py`, `catdog/ci_gate.py`):**
  - `default_divergence_predicate` now emits `ALL_UNSUPPORTED` when all nodes return `UNSUPPORTED` and sets `diverged=False` on `CRASH_OR_ERROR` (tracked in `ComposedReport.error_count` / `unsupported_count`).
  - `run_ci_gate` separates `execution_errors` from `proven_findings` (still blocking CI on crashes/timeouts/unevaluated suites, without mislabeling infra failures as proven behavioral findings) and renders `PASS (STATIC POLICY GREEN; NO DYNAMIC CHECKS RUN)` when strict static policies pass with zero dynamic checks executed.
- **Z3 solver timeout honesty (`catdog/route_diff.py`):**
  - Both `solve_route_diff` and `solve_policy_diff` now count `z3.unknown` checks (`unknown_count`) and emit `status="INCONCLUSIVE"` instead of `ALIGNED_UNSAT` / `UNSAT_EQUIVALENT` when any solver query times out.
- **Release checksum producer-consumer compatibility & wheel verification (`.github/workflows/release.yml`, `catdog/init_stack.py`, `scripts/install-catdog.sh`):**
  - `release.yml` now computes SHA-256 digests from inside `dist/` (`cd dist && shasum -a 256 ...`) so `.sha256` files match flat-directory verification in generated GitHub workflows (`sha256sum -c`) and `scripts/install-catdog.sh`.
  - Added isolated-venv built-wheel smoke testing to `release.yml` before publishing, and stopped pinned source-fallback clones from silently switching to the unpinned default branch.
- **Cohort 24 runtime crash fixes & Rust metric accuracy (`crates/catdog-cartographer/src/defuse.rs`, `lib.rs`, `catdog/falsifier.py`):**
  - Fixed a multi-byte UTF-8 byte-slicing panic in `split_logical_atoms` (`defuse.rs`) with a dedicated Rust unit test.
  - Fixed `_extract_preceding_comment_block` (`falsifier.py`) so out-of-bounds/past-EOF line numbers return `[]` without throwing `IndexError` or associating unrelated trailing comments.
  - Fixed `scan_surface` to measure `elapsed_ms` after surface-map construction and ranking, and counted `scanned_files` after file read and generated-source filtering.

## [5.6.0]

### Added
- **Zero-Glue Raw-Socket HTTP/1.1 & Proxy-vs-Backend Driver (`catdog/http_driver.py`, `catdog live-check --http / --proxy / --backend`, `catdog verify --http`, `catdog_http_live_check`):**
  - Sends exact TCP/TLS wire bytes without path normalization or header deduplication across 5 live HTTP security laws (`FIRST_VS_LAST_DUPLICATE_KEY`, `CANONICAL_ROUNDTRIP_PATH_URL`, `REDIRECT_CREDENTIAL_HYGIENE`, `NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY`, `UNTRUSTED_FORWARDED_HEADER_LIVE`), 2-endpoint differential proxy-vs-backend verification, and live `http-proxy-smuggling` conformance execution.
- **Live MCP Security Auditor (`catdog/mcp_auditor.py`, `catdog mcp-audit`, `catdog_mcp_audit`):**
  - Speaks MCP JSON-RPC 2.0 over stdio (`--mcp-cmd`) and Streamable HTTP/SSE (`--mcp-url`) with zero third-party dependencies, auditing JSON-RPC robustness (`-32700`/`-32600`/notification silence), Host/Origin smuggling, `Mcp-Session-Id` fixation/forgery, and non-destructive read-only tool path confinement.
- **Standalone Zero-Dependency Replay Generator (`catdog/replay.py`, `catdog replay`, `--replay-out`, `catdog_replay`):**
  - Converts failing findings from `LiveCheckReport`, `MCPAuditReport`, `ConformanceScorecard`, `ComposedReport`, or `FuzzReport` into standalone `replay_<id>.py` (exit `1` RED / exit `0` GREEN, zero `catdog` imports) and executable `replay_<id>.sh` (`curl --path-as-is`) reproducers plus `REPLAY_INDEX.md`.
- **Z3 SMT Ingress-vs-App Route & Declarative Policy Equivalence Solver (`catdog/route_diff.py`, `catdog route-diff`, `catdog_route_diff`):**
  - Parses Nginx (`nginx.conf`), Caddy (`Caddyfile`), Kubernetes `Ingress` YAML, declarative route tables, and Go/Python/TS route handlers into Z3 String + Bool constraints to prove configuration alignment (`ALIGNED_UNSAT`) or emit concrete counterexample witnesses across 7 discrepancy classes (missing trailing-slash prefix shadow, dot-segment traversal, percent-encoding desync, case-sensitivity mismatch, matrix/semicolon desync, method filter gap, trailing-slash guard gap), plus RBAC/ABAC policy equivalence solving (`--policy-a` / `--policy-b`) and loopback-default live verification (`--verify-http`).
- **Real Coverage-Guided Differential Fuzzing (`catdog/coverage_fuzz.py`, `catdog/fuzz.py`):**
  - Adds automatic Python worker branch-edge instrumentation (`sys.monitoring` / `sys.settrace`), black-box behavioral signature feedback for non-Python workers, multi-operation Rust mutation chains (`multi_op_chains`), and persistent `--corpus-dir` seed loading/saving across runs.
- **Intra-Function Def-Use Dataflow & Import-Aware Parity (`crates/catdog-cartographer/src/defuse.rs`, `parser.rs`, `structural_checks.rs`, `analyzers.rs`, `parity.rs`):**
  - Multi-language local def-use analysis suppressing logging/telemetry-only `UNTRUSTED_FORWARDED_HEADER` reads and pure `is_*` header classifiers, requiring connected pre-canon-to-post-canon variable/field flow in `PRE_CANON_GATE_POST_CANON_SINK`, tracking clamped/aliased `ContentLength` checks in `NEGATIVE_CONTENT_LENGTH_BYPASS`, recognizing first-wins (`is None` / `== nil` / `.is_none()`) and accumulator guards in `FIRST_VS_LAST_HEADER_LOOP`, and skipping Z3 pruning when branch variables pass through `&var`/`&mut var` or mutating helper calls.
  - Upgraded `RepoCallGraph` in `parity.rs` with AST file-level import extraction across all 7 languages and 4-tier receiver/directory/import/unique-global call resolution.
- **Doc-Intent Threat-Model Triage, Framework-Aware Harness Synthesis & Fast Prebuilt Installer (`catdog/falsifier.py`, `catdog/harness_synth.py`, `catdog/init_stack.py`, `scripts/install-catdog.sh`):**
  - `catdog triage` demotes candidates explicitly documented as intentional non-guarantees (e.g., `caller must validate`, `not security-critical`, `assumes trusted proxy`).
  - `catdog synth` detects Go (`net/http`, `chi`, `gin`, `echo`), Python (`fastapi`, `flask`, `starlette`, `aiohttp`), and TS/JS (`express`, `fastify`, `hono`) frameworks and emits runnable `httptest`/`TestClient`/Node HTTP harnesses alongside NDJSON wrappers.
  - Added SHA-256-verified `scripts/install-catdog.sh` (with `cargo install --locked` fallback) and updated `catdog init --write-workflow` to use prebuilt release binaries first.
- **MCP Server Expansion (`catdog/mcp_server.py`):**
  - Expanded `catdog-mcp` from 17 to **21 tools** (`catdog_http_live_check`, `catdog_mcp_audit`, `catdog_route_diff`, `catdog_replay`), enforcing `--workspace-root` confinement on all path parameters and `--allow-exec` gating on all command, pipeline, and live network-probing surfaces.

## [5.3.1]

### Fixed & Hardened
- **Clean-clone Go build & public domain hygiene (`domains/splitbrain/adapters/go_suite/go.mod`, `tests/test_catdog_v1.py`, `tests/test_v25_workflow.py`, `fixtures/calibration/positive_cases.go`):**
  - Removed the local `replace` directive pointing to an untracked checkout path and upgraded `opa` to `v1.23.2` so `domains/splitbrain/adapters/go_suite` builds cleanly from upstream modules on fresh clones and GitHub Actions.
  - Removed `targets/*`-bound research packs from the public release tree so only self-contained, clean-buildable suites (`catdog/data/suites/` and `domains/splitbrain/`) ship publicly; removed silent Go-build fallback in `test_stack_runner_vertical_bypass_detection` and scrubbed remaining corpus-derived test strings and `catdog/promote.py` local target defaults.
- **MCP `base_ref` git option injection & JSON-RPC fix (`catdog/ci_gate.py`, `catdog/mcp_server.py`):**
  - Validated `base_ref` in `detect_changed_files` (rejecting `-`-prefixed flags, whitespace, control characters, and range/pathspec tokens) and passed `--` after git refs so untrusted `base_ref` values cannot pass git flags such as `--output=...`.
  - Returned JSON-RPC `-32600` (Invalid Request) when `method` is missing or empty.
- **Z3 residual soundness & Java parity (`crates/catdog-cartographer/`, `catdog/z3_seams.py`):**
  - Extended single-state Z3 pruning opt-out in `parser.rs` to cover closure/lambda callbacks, `goto` functions, and intervening local variable reassignments between paired `if` branches.
  - Broadened impure-call detection (`rand.*`, `time.*`, `atomic.*`, camelCase verb tokens like `AllowN`, `TryAcquire`, `ReadByte`, `nextInt`, `incrementAndGet`), skipped ordering dead-zone pruning for `typescript`/`javascript`/`python` (`NaN`/`undefined`), and made confidence scoring order-independent without capping higher baseline scores down to `0.86`.
  - Added Java `getContentLengthLong()` / `getContentLength()` matching to `NEGATIVE_CONTENT_LENGTH_BYPASS` and clarified 2-hop sink reach in `registry.rs`.
- **CI & Docs polish (`.github/workflows/catdog.yml`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `docs/index.html`, `docs/docs.html`, `README.md`):**
  - Added explicit `permissions: contents: read` to `catdog.yml`, fixed the GitHub header link and footer asset caption in `docs/index.html`, updated `--allow-exec` wording in `README.md`, and bumped references to `v5.3.1`.

## [5.3.0]

### Hardened (Pre-Open-Source Release Verification)
- **Z3 SMT soundness (`catdog/z3_seams.py`, `crates/catdog-cartographer/src/parser.rs`, `structural_checks.rs`, `analyzers.rs`):**
  - Scoped `solve_negative_content_length` to require a single non-limit request `ContentLength` variable so guards such as `r.ContentLength < maxContentLength` pin only the request length and `req.ContentLength < resp.ContentLength` fails closed (`PARSE_UNSUPPORTED`).
  - Added AST loop-context tracking (`IfBranch.in_loop`) in `parser.rs` so loop-carried `POLICY_DENY_OVERRIDE_GAP` and `split_predicate` branches skip single-state Z3 pruning obligations.
  - Switched branch-partition and policy-override numeric comparisons to dense `z3.Real` (preventing false UNSAT pruning on float gaps such as `version <= 1` vs `version >= 2`).
  - Replaced lossy regex identifier/call normalization with injective canonical symbol & quote-aware call keys (`cfg.legacy` != `cfg_legacy`, `f("a-b")` != `f("a_b")`, `mode("a,b")` != `mode(a, b)`).
  - Hardened parser to fail closed (`PARSE_UNSUPPORTED`) on tri-state boolean equality (`== true`/`== false`), nullish comparisons (`null`/`nil`/`None`/`undefined`), mixed loose (`==`) and strict (`===`) equality, octal literals (`010`), ambiguous unary negation (`!a == b`), and stateful/mutating call verbs (`Allow()`, `Next()`, `Pop()`, etc.).
  - Enforced explicit `res == z3.unsat` checks with solver timeouts (returning `UNKNOWN` instead of failing open to `UNSAT_SAFE`) and stopped inflating confidence on trivially SAT free-variable checks.
- **Clean-clone CI & test portability (`.github/workflows/catdog.yml`, `.github/workflows/release.yml`, `tests/`):**
  - Added Go setup and `splitbrain_go` adapter build to CI and gated `release.yml` publishing behind a full `verify` test job with least-privilege job-scoped `contents: write`.
  - Updated `test_stack_runner_vertical_bypass_detection` to build `splitbrain_go` into a temp directory when missing and updated `test_tracked_repo_hygiene_zero_hardcoded_paths_or_leaked_ids` with a non-git filesystem fallback for sdist/`git archive` runs.
- **MCP security & runtime hygiene (`catdog/mcp_server.py`, `catdog/cli.py`, `catdog/audit.py`, `catdog/init_stack.py`):**
  - Gated command- and pipeline-executing MCP tools/parameters (`catdog_falsify`, `catdog_compose`, `catdog_fuzz`, `target_cmd`, `worker_b_cmd`, `python_callable`, `pipeline_spec`) behind explicit `--allow-exec` (`allow_exec=True`), keeping `--workspace-root` read-only/static by default.
  - Hardened MCP JSON-RPC 2.0 handling for non-object payloads (`-32600`), notifications (omitting `id` returns `None`), and `ping` (`{}`).
  - Removed untrusted CWD `./domains/` import fallback so domain packs load only from CatDog's own checkout.
  - Updated repository URLs and generated workflows to `steph4n-gh/catdog` (pinned `v5.3.0`, dynamic PR base ref, fork-safe SARIF upload, relative `project_root: "."` in `catdog-stack.yaml`).
- **Domain probe & analyzer cleanup (`domains/`, `crates/catdog-cartographer/`):**
  - Kept tracked domain packs (`domains/x509/`, `domains/policy/`, `domains/webauthn/`) strictly generic RFC/spec probes and removed residual corpus-specific tokens and suppressions from `analyzers.rs`, `parity.rs`, `registry.rs`, and `tests/test_preflight_bundle.py`.

## [5.2.0]

### Fixed & Hardened (Pre-Release Security & Soundness Audit)
- **Removed target-specific sub-patterns & suppressions (`crates/catdog-cartographer`):** Removed remaining project-specific tokens from `analyzers.rs`, `parity.rs`, `structural_checks.rs`, and `surface.rs`, keeping all 26 rules strictly general.
- **Z3 parser soundness (`catdog/z3_seams.py`):** Replaced permissive character-skipping with a strictly fail-closed tokenizer/parser (`PARSE_UNSUPPORTED` on unrecognized characters, binary arithmetic, unclosed parens, or trailing tokens), stopped collapsing distinct `*limit` names, preserved call arguments as distinct atoms, added exact `z3.String` literal equality (`role == "admin"` vs `role == "banned"`), and removed constant/tautological Rust Z3 emitters so all 3 production obligation kinds (`split_predicate_dead_zone`, `negative_content_length`, `policy_deny_override`) are empirically non-trivial.
- **Defensive repo hygiene & neutral channel resolution (`catdog/critical_hunt.py`, `catdog/packet.py`, `catdog/preflight.py`, `tests/test_v4_hardening.py`):** Removed hardcoded third-party target registries and channel tables in favor of generic audit archetypes, local `SECURITY.md` parsing, and user-supplied cohort files; replaced literal denylists in tests with generic regex checks.
- **Wheel packaging (`pyproject.toml`, `catdog/data/suites/`, `catdog/suites.py`):** Packaged conformance suites inside `catdog/data/suites/` for non-editable `pip install .` installs and stopped installing a top-level `domains` package into site-packages.
- **CI Gate, Action & Release fixes (`catdog/ci_gate.py`, `catdog/init_stack.py`, `.github/actions/catdog-check/action.yml`, `.github/workflows/release.yml`):** Scoped `PR_COMMENT.md` anti-slop lint to static template prose so scanned user identifiers never crash `catdog ci`; eliminated GitHub Actions bash input interpolation via `env:`; made `catdog init --write-workflow` emit a self-contained runnable workflow; replaced `macos-13` with `macos-latest` cross-compilation for `x86_64-apple-darwin`.
- **Live Oracle RFC accuracy (`catdog/live_oracle.py`):** Switched `FIRST_VS_LAST_DUPLICATE_KEY` to RFC 9112 single-value `Content-Length` duplicates (avoiding false flags on RFC-compliant `Upgrade` list combiners) and documented `POLICY_ORDER_AND_DENY_MONOTONICITY` scope for deny-overrides engines.
- **Docs & claim calibration (`README.md`, `BENCHMARKS.md`, `docs/`):** Aligned all CLI hero examples, language/tool counts, and technical descriptions with the running engine.

## [5.1.0]

### Improved
- **Header-loop precision (`FIRST_VS_LAST_HEADER_LOOP`):** Requires matched security header literals to appear inside actual comparison/match branches (`==`, `!=`, `case`, `eq_ignore_ascii_case`, `EqualFold`, `in (...)`) and excludes infinite retry loops (`while True`, `loop {`), eliminating TCP dial dict false positives.
- **Python redirect-loop recall (`REDIRECT_CREDENTIAL_STRIP_GAP`):** Recognizes `del <headers>[<var>]` inside cross-origin (`netloc`/`scheme`) redirect loops omitting `Proxy-Authorization`.
- **Fail-closed Go returns (`NEGATED_UNAUTH_CRITERION_GAP`):** Delegates branch rejection classification to `dataflow::is_fail_closed_branch_body`, preventing multi-value Go error returns (`return nil, nil, errors.New(...)`) from matching `return nil`.
- **Parity-graph stub & example filtering:** Excludes `Unimplemented*`/`Noop*`/`*Stub` interface placeholders in `SIBLING_SINK_GUARD_PARITY` and filters `example/` (singular) directories alongside `examples/`.
- **CommonJS extraction (`parser.rs`):** Indexes `module.exports = function(...)` and `exports.<name> = function(...)` / arrow assignments for JavaScript/Node packages.

## [5.0.0]

### Added
- **Branch-Exit & Local-Assignment Heuristics (`crates/catdog-cartographer/src/dataflow.rs`):** Adds multi-language fail-closed branch classification (`is_fail_closed_branch_body`), local assignment/canonicalization tracking, and literal route prefix extraction.
- **4 General Structural Rules (26 built-in rules total):**
  - `FIRST_VS_LAST_HEADER_LOOP`: Detects loop-carried scalar overwrites on security-sensitive HTTP header matches without `break`, list accumulation, or duplicate-header rejection.
  - `PRE_CANON_GATE_POST_CANON_SINK`: Detects auth/routing prefix gates operating on raw unnormalized paths before URL decoding or path cleaning.
  - `DEFAULT_FAIL_OPEN_CONFIG`: Detects default config constructors enabling insecure TLS skip-verify, wildcard CORS with credentials, or unconditional proxy-header trust.
  - `POLICY_DENY_OVERRIDE_GAP`: Detects allow branches returning before deny branches and emits real Z3 `policy_deny_override` obligations so mutually exclusive pairs are pruned as `UNSAT_SAFE`.
- **3 New Real Z3 SMT Solvers (`catdog/z3_seams.py`, 6 active obligation kinds total):**
  - `policy_deny_override` (`allow_cond && deny_cond`, pruning mutually exclusive `UNSAT_SAFE` pairs).
  - `route_prefix_overlap` (`z3.String` `PrefixOf` prefix-shadowing and uncanonicalized dot-segment traversal solver).
  - `integer_bounds_overflow` (zero-sentinel skip and negative/32-bit overflow bounds verifier).
- **Ranked Trust-Boundary Surface Map (`catdog surface` / `catdog-cartographer surface` / `catdog_surface_map`):** Categorizes and ranks the highest-risk trust-boundary entrypoints across 8 categories (`authn_verifier`, `authz_policy_eval`, `proxy_ip_resolver`, `redirect_header_loop`, `archive_unpacker`, `duplicate_header_parser`, `crypto_pki_verifier`, `webhook_hmac_verifier`), wired into `catdog synth` as a fallback when static rules emit zero candidates.
- **Automated Live Metamorphic & Differential Oracle (`catdog live-check` / `catdog_live_check`):** Executes 5 live metamorphic/differential laws (`FIRST_VS_LAST_DUPLICATE_KEY`, `CANONICAL_ROUNDTRIP_PATH_URL`, `POLICY_ORDER_AND_DENY_MONOTONICITY`, `REDIRECT_CREDENTIAL_HYGIENE`, `NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY`) against persistent NDJSON workers, differential A-vs-B worker pairs, Python callables, or built-in `--self-check` targets with greedy key-minimized witnesses.
- **Centralized Binary Resolver (`catdog/binaries.py`):** Resolves `catdog-cartographer` and `catdog-mutators` from environment overrides, local Cargo `target/` builds (newest mtime), `PATH` (`shutil.which`), or `~/.cargo/bin`.
- **Open-Source Packaging & Brand System:** Added `assets/` (1C dark/light/mono SVGs and OG social card), static `docs/` site, `BENCHMARKS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, cross-platform CI matrix, and tagged GitHub Release workflow.

### Improved
- `REDIRECT_CREDENTIAL_STRIP_GAP` now detects array/slice-loop header scrubbing in addition to direct `.pop()`/`.delete()` calls.
- `UNTRUSTED_FORWARDED_HEADER` covers rate-limit/throttle client-identity resolvers reading `X-Forwarded-For` without trusted-proxy allowlists.
- `LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT` recognizes Windows kernel reparse-point confinement (`FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandle`).
- `EMPTY_HMAC_KEY_ACCEPTANCE` skips KDF-derived fixed-length keys (`pbkdf2`, `hkdf`, `scrypt`, `argon2`).
- `split_predicate` uses `dataflow::is_fail_closed_branch_body` to filter custom multi-value Go error helpers cleanly.

## [4.2.0]

### Improved
- Receiver-safe call-graph resolution, `MAX_SINK_HOPS = 2`, `MAX_PARITY_CLUSTER_SIZE = 20`, and transitive `cg.reaches(a, b)` caller-callee filtering in `SIBLING_SINK_GUARD_PARITY`.
- Excluded Rust `RwLock::write()` lock acquisitions from `privileged_store_write` sinks and filtered non-runtime directories (`tooling/`, `scripts/`, `fuzz/`, `*test/`).
- Scoped `NEGATIVE_CONTENT_LENGTH_BYPASS` away from outbound HTTP response streaming helpers.

## [4.1.0]

### Improved
- Empirical precision and recall refinements derived from the first held-out benchmark (Cohort 19): narrowed `split_predicate`, `LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT`, `NEGATED_UNAUTH_CRITERION_GAP`, `wrapper_type_assert`, and `sibling_drift`; widened `UNTRUSTED_FORWARDED_HEADER` and `EMPTY_HMAC_KEY_ACCEPTANCE`.

## [4.0.0]

### Changed
- Reset static cartographer core to 22 strictly general structural rules with a central rule registry (`catdog-cartographer rules`, `--only-rules`, `--exclude-rules`), removing project-specific fingerprints.
- Replaced naive predicate string splitting with a recursive-descent Z3 boolean and integer parser and enabled real `UNSAT_SAFE` pruning (`enrich_seam_report(..., prune_unsat=True)`).
- Enforced strict CI gate semantics (`catdog ci --suite` requires `--target-cmd` or explicit `--self-check`; reports `gate_mode="advisory_only"` when no dynamic checks run).
- Upgraded `catdog manifest` to require real dependency graph reachability (`A -> B`) and source-anchored evidence.
- Added TSX grammar support, MIT `LICENSE`, and strict `--locked` Cargo builds.
