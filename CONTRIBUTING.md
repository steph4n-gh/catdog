# Contributing to CatDog

Thank you for contributing to CatDog. Contributions that improve differential testing, format mutators, Z3 SMT reasoning, live metamorphic verification, or general multi-language static rules are welcome.

## Development Setup

Requirements:
- Rust toolchain (`cargo` + `rustc`, edition 2024)
- Python 3.11+
- Node.js 20+ (required by `pytest` for JS/TS differential worker assertions)
- Go 1.26.0+ (matching `domains/splitbrain/adapters/go_suite/go.mod`, or earlier Go with automatic toolchain downloads enabled; required to build and exercise the Go stack-runner adapters as in CI)

```bash
cargo test --locked
cargo build --release --locked
python3 -m pip install -e ".[dev]"
pytest -v
```

## Engineering Rules for New Analyzers and Suites

Every rule added to `crates/catdog-cartographer` must satisfy these invariants:

1. **General patterns only:** No hardcoded third-party repository names, internal paths, upstream symbol names, or single-commit fingerprints.
2. **Registered and filterable:** Every rule must be declared in `crates/catdog-cartographer/src/registry.rs` with accurate category, supported languages, and `emits_z3` flag.
3. **Both positive and clean-negative tests:** Every new rule or Z3 obligation must include unit tests proving both detection of a minimal vulnerable fixture and silence (or `UNSAT_SAFE` pruning) on a properly guarded fixture.
4. **Honest advisory wording:** Static cartographer rules report candidates (`"Candidate ..."`). Only dynamically reproduced divergences (`catdog live-check`, `catdog compose`, `catdog verify`, `catdog fuzz`) are classified as proven findings.
5. **Held-out validation before promotion:** Validate precision and noise density on unseen repositories rather than only on fixtures derived from the rule itself.
6. **Hygiene and clean prose:** Tracked files must never contain machine-specific filesystem paths, secrets, or undisclosed third-party findings. Public documentation must pass `catdog.packet.lint_anti_slop` with zero hits.

## Submitting Changes

1. Fork the repository and create a topic branch.
2. Run `cargo test --locked && cargo build --release --locked && pytest -v`.
3. Open a pull request describing the invariant, test coverage, and measured effect on false positives or recall.
