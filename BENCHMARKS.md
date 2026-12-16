# CatDog Held-Out Empirical Benchmarks

CatDog separates **dynamically reproduced divergences** (`catdog live-check`, `catdog compose`, `catdog verify`, `catdog fuzz`) from **static advisory candidates** (`catdog scan`, `catdog surface`).

To measure real-world static precision, false-positive density, Z3 `UNSAT_SAFE` pruning, and Surface Map compression without overfitting, we evaluate engine releases on **strictly held-out repositories**:

1. **Freeze first:** Commit and freeze the engine version before cloning the evaluation cohort.
2. **Zero overlap:** Every repository in an evaluation cohort is previously unseen by CatDog.
3. **Zero post-clone tuning:** Do not edit analyzers, filters, or Z3 rules after cloning a cohort; record raw and pruned counts as observed.
4. **Hand-verify against disk:** Read the target source code for emitted candidates to classify True Positives (TP), Weak / Design-Adjacent Signals (Weak), and False Positives (FP).

Third-party repository names and specific unreported vulnerability details are omitted from this public benchmark summary.

---

## Summary Across 5 Strictly Held-Out Cohorts (54 Unseen Repositories)

| Held-Out Cohort | Frozen Version | Unseen Repos | Source Files | Raw Static | Z3 UNSAT Pruned | Kept Static | Noise / 1k Files (Non-Spike) | Static Rule Hits (TP / Weak) | Surface Map Compression |
|---|---|---:|---:|---:|---:|---:|---:|---|---:|
| **Cohort 19** | `v4.0.0` | 12 (Go, Rust, Py, TS) | 1,633 | 36 | 0 | 36 | 22.0 / 1k *(36 / 1,633)* | 2 TP, 4 Weak (16.7% actionable) | — |
| **Cohort 20** | `v4.1.0` | 12 (Go, Rust, Py, TS) | 3,708 *(3,496 non-spike)* | 244 *(33 non-spike)* | 0 | 244 *(33 non-spike)* | 9.4 / 1k *(33 / 3,496; 65.8 / 1k overall)* | 2 TP, 6 Weak in non-spike (24.2% actionable) | — |
| **Cohort 21** | `v4.2.0` | 10 (Go, Rust, Py, TS) | 468 | 10 | **1 (wild TN prune)** | 9 | 19.2 / 1k *(9 / 468)* | 0 TP, 2 Weak (22.2% actionable) | — |
| **Cohort 22** | `v5.0.0` | 10 (Go, Rust, Py, TS) | 398 *(286 non-spike)* | 33 *(9 outside 1 OIDC repo)* | 0 | 33 *(9 non-spike)* | 31.5 / 1k *(9 / 286; 82.9 / 1k overall)* | 0 TP, 3 Weak *(9.1% of all 33; 33.3% of 9 non-spike)* | 148 / 4,443 (3.33%) |
| **Cohort 23** | `v5.1.0` | 10 (Go, Rust, Py, TS) | 775 | 9 | **1 (wild De Morgan TN)** | 8 | **10.3 / 1k** *(8 / 775)* | 0 TP, 1 Weak (12.5% actionable; zero spikes) | 314 / 5,722 (5.49%) |

---

## Key Empirical Measurements

### 1. Parity-Graph Noise Reduction (`v4.1.0` -> `v4.2.0`)
Cohort 20 exposed a 188-candidate `SIBLING_SINK_GUARD_PARITY` spike on a single Go file-server repository caused by multi-hop transitive fan-out and cross-struct method collisions. Adding receiver-safe call-graph resolution, `MAX_SINK_HOPS = 2`, `MAX_PARITY_CLUSTER_SIZE = 20`, transitive `cg.reaches(a, b)` caller-callee filtering, and Rust `RwLock::write()` exclusion reduced total candidates on Cohort 20 from **244 -> 80 (-67.2%)** while retaining both confirmed Cohort 20 static true positives. On the subsequent unseen Cohorts 21 and 23, the engine produced **zero parity spikes**.

### 2. Real-World Z3 `UNSAT_SAFE` Pruning (`v4.2.0` -> `v5.3.1`)
- Across Cohorts 19–23 (332 raw static candidates), Z3 pruned **2 confirmed wild false positives**:
  - Cohort 21: `NEGATIVE_CONTENT_LENGTH_BYPASS` fired on a Go HTTP server guard containing an explicit non-negative lower bound (`contentLength >= 0 && contentLength < limit`); Z3 proved `content_length == -1` was `UNSAT_SAFE` and pruned it automatically.
  - Cohort 23: `split_predicate` fired on complementary Python token-validity branches; Z3 applied De Morgan's Law and pruned the dead-zone candidate as `UNSAT_SAFE`.
- Across `v5.2.0`–`v5.3.1`, Z3 production emitters were tightened to **3 non-tautological obligation kinds** (`split_predicate_dead_zone`, `negative_content_length`, `policy_deny_override`) and the solver was hardened to fail closed (`PARSE_UNSUPPORTED` / `UNKNOWN`, never pruned) on unsupported operators/arithmetic, tri-state/nullish comparisons, mixed loose/strict equality, octal literals, ambiguous `!a == b` precedence, heuristic impure call verbs/receivers, JS/TS/Python ordering pairs (`NaN`/`undefined`), multi-subject `ContentLength` comparisons, syntactic loops, closure callbacks, `goto`, and intervening reassignments, while modeling split/policy comparisons over dense `z3.Real` and injective symbol/call keys.

### 3. Static Rules vs Trust-Boundary Surface Map & Live Oracle
These held-out runs draw a clear empirical line between static heuristics and dynamic verification (note: Cohorts 19–23 span engine versions `v4.0.0`–`v5.1.0` as recorded per row above, so aggregate counts summarize historical progression rather than a single frozen release):
- **Static rule true positives are low-volume and advisory:** across the 54 unseen repositories in Cohorts 19–23 (**330 total kept candidates**; **95 non-spike kept candidates** excluding the single-repo parity/OIDC spikes in Cohorts 20 and 22), static rules produced **4 direct TPs** (`4 / 330 ≈ 1.21%` overall; `4 / 95 ≈ 4.21%` non-spike) and **16 Weak/design-adjacent signals** (with 0 direct static-rule TPs on Cohorts 21–23). Static scans are fast triage hints, never a blocking oracle.
- **`catdog surface` narrows manual & dynamic audit scope:** on Cohorts 22 and 23, `catdog surface` isolated **3.33%–5.49% of parsed functions** (148/4,443 and 314/5,722 functions) covering HTTP parsers, auth/session handlers, redirect scrubbers, archive unpackers, and policy evaluators.
- **`catdog live-check` proves live behavior:** binding `catdog live-check` to a ranked HTTP client entrypoint in Cohort 22 reproduced a cross-origin `Proxy-Authorization` redirect leak in **58 ms** (fixed upstream in the library's main branch).

### 4. Known Static Limitations & `v5.6.x` Precision / Provenance Upgrades
- Static Cartographer scans remain **advisory** and produce false positives on unseen codebases (across Cohorts 19–23, the overall TP + Weak actionable rate was **20 / 330 ≈ 6.1%** and **9.1%–24.2%** per cohort on all kept candidates except Cohort 20's non-spike row; on non-spike subsets across all 5 cohorts the range was **12.5%–33.3%**; overall direct static-rule TP rate was **4 / 330** across those historical versions).
- `v5.6.0`–`v5.6.3` adds intra-function def-use tracking (`defuse.rs`), AST import/receiver-aware call-graph resolution (`parity.rs`), doc-intent non-guarantee demotion (`catdog triage`), and conformance/CI reporting integrity fixes, while keeping cross-function pointer/type resolution outside scope. **No new held-out static precision cohort is published in this file for `v5.6.2` or `v5.6.3`** beyond the historical `v4.0.0`–`v5.1.0` benchmark table above.
- For blocking PR checks based on observed runtime behavior or explicit SMT counterexamples, use CatDog's dynamic and SMT engines (`catdog live-check --http` / `--proxy` / `--backend`, `catdog mcp-audit`, `catdog route-diff`, `catdog verify --suite ...`, `catdog fuzz --corpus-dir`, or `catdog ci --fail-on proven`), which separate confirmed behavioral divergences from execution errors (`CRASH_OR_ERROR`), unsupported/skipped cases (`UNSUPPORTED` / `PARTIAL_CONFORMANT`), unevaluated suites (`UNEVALUATED`), and solver timeouts (`INCONCLUSIVE`).
