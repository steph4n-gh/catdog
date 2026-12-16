<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/catdog-lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/catdog-lockup-light.svg" />
    <img alt="CatDog — Security breaks at the seam." src="assets/catdog-lockup-dark.svg" height="56" />
  </picture>
</p>

**Security breaks at the seam.** CatDog checks whether components agree on how to interpret the same input. Run versioned conformance suites, compare implementations, and review static candidates with explicit evidence and coverage reporting.

[![Version](https://img.shields.io/badge/version-v5.6.3-F59E0B?style=flat-square)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-22D3EE?style=flat-square)](LICENSE)
[![Suites](https://img.shields.io/badge/conformance-6%20suites%20%C2%B7%2062%20cases-10B981?style=flat-square)](#public-conformance-suites)
[![CI & MCP](https://img.shields.io/badge/integration-SARIF%202.1.0%20%C2%B7%2021%20MCP%20tools-64748B?style=flat-square)](#mcp-server-for-coding-agents)

---

## Why CatDog

Production security failures cluster at the boundary between two components that each look valid in isolation:

- **Side A (Decider):** an ingress proxy, auth middleware, archive pre-check, or policy gate inspects an input and marks it **SAFE**.
- **Side B (Executor):** an upstream router, fallback token verifier, archive extractor, or OS syscall parses the same bytes under different normalization, header-precedence, or default rules and executes a **PRIVILEGED ACTION**.

Crash-only fuzzers wait for panics. Single-file SAST tools miss cross-boundary disagreements. CatDog audits the seam statically, symbolically (Z3), and live against real code — keeping **static candidates** advisory by default while configured **runtime checks** block CI on behavioral failures or execution errors.

---

## Local Demonstration

Requires Rust (`cargo`, edition 2024) and Python 3.11+ (plus Node.js 20+ and Go 1.26.0+ for the full test suite, matching `domains/splitbrain/adapters/go_suite/go.mod`).

```bash
# 1. Build Rust binaries (strict lockfile) and install the Python package
cargo build --release --locked
python3 -m pip install -e ".[dev]"

# 2. Run 5 live metamorphic security laws: hardened reference (PASS) vs flawed demo (RED + minimized witnesses)
catdog live-check --self-check hardened
catdog live-check --self-check vulnerable || true

# 3. Verify a public L4 supply-chain conformance suite against the strict reference evaluator
catdog verify --suite oci-supply-chain@1.0 --self-check

# 4. Run the 7-language Rust Cartographer + Z3 UNSAT pruner + Trust-Boundary Surface Map on synthetic calibration fixtures
catdog scan fixtures/calibration --include-tests --min-severity medium
catdog surface fixtures/calibration --include-tests --top 10

# 5. Run a live MCP audit or diff-aware SARIF 2.1.0 PR gate (advisory-only until a dynamic target is wired)
catdog mcp-audit --mcp-cmd "catdog-mcp --workspace-root ."
catdog ci fixtures/calibration --include-tests --out-dir /tmp/catdog-ci --fail-on proven
```

---

## Architecture & Capabilities (`v5.6.3`)

| Component | Implementation | Role |
|---|---|---|
| **Direct HTTP/1.1 & Proxy-vs-Backend Driver** | `catdog/http_driver.py` (`catdog live-check --http`, `--proxy`/`--backend`, `catdog verify --http`) | Raw TCP/TLS HTTP/1.1 driver sending exact wire bytes (no path normalization or header deduplication) across 5 live HTTP security laws, 2-endpoint differential proxy-vs-backend splits, and live `http-proxy-smuggling` raw-HTTP cases. |
| **Live MCP Security Auditor (`catdog mcp-audit`)** | `catdog/mcp_auditor.py` | Non-destructive MCP JSON-RPC 2.0 auditor over stdio (`--mcp-cmd`) and Streamable HTTP/SSE (`--mcp-url`) testing JSON-RPC robustness, Host/Origin smuggling, `Mcp-Session-Id` isolation, and read-only tool path confinement. |
| **Standalone Replay Generator (`catdog replay`)** | `catdog/replay.py` | Emits zero-dependency `replay_<id>.py` (exit `1` RED / exit `0` GREEN) and `replay_<id>.sh` (`curl --path-as-is`) reproducers directly from any CatDog JSON report. |
| **Z3 Ingress-vs-App Route & Policy Solver (`catdog route-diff`)** | `catdog/route_diff.py` | Parses Nginx, Caddy, Kubernetes Ingress YAML, declarative route tables, and Go/Python/TS routes + RBAC/ABAC policies into Z3 String/Bool constraints to check equivalence within the modeled rules (`UNSAT`), flag solver timeouts as `INCONCLUSIVE`, or emit concrete discrepancy witnesses with loopback-default live verification. |
| **Differential Bus & Pipeline Oracle** | `catdog/bus.py`, `catdog/compose.py` | Persistent NDJSON worker harness comparing 2..N implementations (`decider_vs_executor`, `n_way_peer`, `metamorphic_self`, plus hermetic `--network=none` container nodes) while separating behavioral divergences from infrastructure crashes/timeouts/errors (`CRASH_OR_ERROR`) and unsupported inputs (`ALL_UNSUPPORTED`). |
| **Live Metamorphic Oracle (`catdog live-check`)** | `catdog/live_oracle.py`, `catdog/metamorphic.py` | Executes 5 live metamorphic & differential laws (`FIRST_VS_LAST_DUPLICATE_KEY`, `CANONICAL_ROUNDTRIP_PATH_URL`, `POLICY_ORDER_AND_DENY_MONOTONICITY`, `REDIRECT_CREDENTIAL_HYGIENE`, `NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY`) against live HTTP endpoints, workers, A-vs-B pairs, or Python callables with greedy key-drop witness minimization. |
| **9-Format Structural Mutators** | `crates/catdog-mutators` | Deterministic Rust mutations and `fuzz-batch` JSONL generation across CBOR, JSON, YAML, DER/ASN.1, TAR, HTTP, URL, XML, and raw bytes. |
| **Coverage & Verdict-Guided Differential Fuzzer** | `catdog/fuzz.py`, `catdog/coverage_fuzz.py` | Closed-loop differential fuzzer with Python `sys.monitoring`/`settrace` line-transition edge instrumentation, black-box behavioral signature feedback, multi-operation Rust mutation chains, persistent `--corpus-dir` save/resume, and byte-stream witness shrinking (`minimize_bytes`). |
| **Stateful & Symlink TOCTOU Oracle** | `catdog/stateful.py` | Multi-step state invariants and live filesystem symlink-swap TOCTOU race harness (`O_NOFOLLOW` vs check-then-open). |
| **7-Language Seam Cartographer + Def-Use & Import-Aware Parity** | `crates/catdog-cartographer` (`defuse.rs`, `parity.rs`, `structural_checks.rs`) | Parallel Tree-sitter parser (`Go`, `Rust`, `Python`, `TypeScript/JS/TSX`, `C`, `C++`, `Java`), intra-function def-use tracking (logging-only XFF suppression, connected pre-to-post-canon flow, clamped Content-Length detection, mutating-call Z3 safety), **26 registered general rules**, and import/receiver-aware 4-hop `SIBLING_SINK_GUARD_PARITY`. |
| **Trust-Boundary Surface Map (`catdog surface`)** | `crates/catdog-cartographer/src/surface.rs` | Ranks security-relevant entrypoints (measured at ~3–6% of parsed functions in held-out evaluations) across 8 trust-boundary categories to direct human review, framework-aware `catdog synth`, and `catdog live-check`. |
| **Z3 Static UNSAT Pruner & Doc-Intent Triage** | `catdog/z3_seams.py`, `catdog/falsifier.py` | Fail-closed Z3 solver pruning explicit `UNSAT_SAFE` obligations (`split_predicate_dead_zone`, `negative_content_length`, `policy_deny_override`); Stage-2 triage demotes unit-tested behaviors, caller-guarded delegates, schema-validated entrypoints, and documented threat-model non-guarantees. |
| **Cross-Repo Manifest Stack Analyzer** | `catdog/manifest_stack.py` | Parses `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, and `docker-compose.yml` dependency graphs, checks manifest/compose graph connectivity (within 3 undirected hops), and correlates multi-repo static seams. |
| **CI Gates with Explicit Evidence & Fast Prebuilt Installer** | `catdog/ci_gate.py`, `scripts/install-catdog.sh` | Emits GitHub Code Scanning SARIF 2.1.0 and `PR_COMMENT.md` when configured, blocking on behavioral failures or execution/unsupported-coverage errors while keeping static candidates advisory under `--fail-on proven`; ships SHA-256-verified release binary installer with pinned `cargo install --locked` fallback. |
| **No-SDK MCP Server** | `catdog/mcp_server.py` (`catdog-mcp`) | JSON-RPC 2.0 stdio server (no external MCP SDK dependency; uses CatDog's standard Python runtime dependencies) exposing **21 tools** with `--workspace-root` path-argument confinement and opt-in `--allow-exec` gating for command, pipeline, and live network-probing tools. |

---

## Public Conformance Suites

Run `catdog verify --list` to inspect all 6 versioned suites (**62 cases total** across L1–L5):

| Suite ID | Layer | Cases | Focus |
|---|---|---:|---|
| `http-proxy-smuggling@1.0` | L1 Ingress | 12 | CL/TE framing splits, duplicate headers, authority/path normalization |
| `oidc-saml-authn@1.0` | L2 AuthN | 10 | Token algorithm/claim binding, XML/SAML canonicalization, issuer/audience checks |
| `rls-authz-metamorphic@1.0` | L3 AuthZ | 10 | Deny-dominates-allow monotonicity, policy merge order invariance, tenant isolation |
| `oci-supply-chain@1.0` | L4 Supply Chain | 10 | Archive traversal, PAX overrides, digest/signature binding |
| `wasi-sandbox@1.0` | L5 Sandbox | 10 | Symlink confinement, read-only open flag enforcement, path escapes |
| `mcp-server@1.0` | L5 Agent/MCP | 10 | Workspace confinement, tool argument escaping, boundary traversal |

Run HTTP-compatible cases (`http-proxy-smuggling@1.0`: 10 raw-HTTP cases — reporting `PARTIAL_CONFORMANT` when all 10 pass because 2 URL-parser cases require a worker) against a live HTTP service with `--http`, or run any of the 6 suites in full against a persistent NDJSON worker with `--target-cmd`:

```bash
# Direct live HTTP/1.1 raw-socket check + standalone reproducer generation
catdog live-check --http http://127.0.0.1:8080 --replay-out ./replays
catdog verify --suite http-proxy-smuggling@1.0 --http http://127.0.0.1:8080 --out-dir ./scorecard

# Or attach a persistent NDJSON worker for full 6-suite coverage (including non-HTTP layers)
catdog verify --suite http-proxy-smuggling@1.0 --target-cmd "python3 my_adapter.py" --out-dir ./scorecard
```

---

## Binary Discovery & Installation

Install prebuilt release binaries (with mandatory SHA-256 verification and automatic `cargo install --locked` fallback) or build directly from source:

```bash
# Option A: Fast prebuilt release installer (Linux x86_64, macOS arm64/x86_64)
./scripts/install-catdog.sh --version v5.6.3
python3 -m pip install .

# Option B: Build inside a local checkout
cargo build --release --locked
python3 -m pip install -e .

# Option C: Install Rust binaries onto PATH from source
cargo install --path crates/catdog-cartographer --locked
cargo install --path crates/catdog-mutators --locked
python3 -m pip install .
```

`catdog/binaries.py` locates `catdog-cartographer` and `catdog-mutators` in order:
1. `CATDOG_CARTOGRAPHER_BIN` / `CATDOG_MUTATORS_BIN` environment overrides
2. Local Cargo `target/release` or `target/debug` (newest modification time)
3. `PATH` lookup via `shutil.which`
4. `~/.cargo/bin/`

---

## MCP Server for Coding Agents

Start the MCP stdio server with path-argument confinement (tools and parameters that execute caller-supplied commands, pipeline specs, or live network probes stay disabled unless `--allow-exec` is explicitly passed; bundled checkout domain packs remain callable via `catdog_diff`):

```bash
# Static, Z3 route/policy diff, replay, and self-check tools (caller-supplied exec/network disabled)
catdog-mcp --workspace-root /path/to/repo

# Opt into dynamic worker, pipeline, HTTP live-check, and live MCP audit tools
catdog-mcp --workspace-root /path/to/repo --allow-exec
```

Exposed tools (21): `catdog_scan`, `catdog_parity`, `catdog_surface_map`, `catdog_live_check`, `catdog_http_live_check`, `catdog_mcp_audit`, `catdog_route_diff`, `catdog_replay`, `catdog_diff`, `catdog_compose`, `catdog_fuzz`, `catdog_stateful`, `catdog_verify_suite`, `catdog_init_stack`, `catdog_ci_gate`, `catdog_synth_harness`, `catdog_mutate`, `catdog_falsify`, `catdog_triage`, `catdog_audit`, and `catdog_manifest_stack`.

---

## Benchmarks, Docs, and Governance

- **Historical Benchmark Results:** See [BENCHMARKS.md](BENCHMARKS.md) for historical held-out precision, Z3 pruning, and Surface Map metrics across 54 unseen repositories (Cohorts 19–23).
- **Static Docs & Brand Assets:** Open [docs/index.html](docs/index.html) and [docs/docs.html](docs/docs.html); vector marks live in `assets/`.
- **Security Policy:** See [SECURITY.md](SECURITY.md) before reporting vulnerabilities.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License:** [MIT](LICENSE).
