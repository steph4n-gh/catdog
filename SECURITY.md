# Security Policy

## Scope

This policy covers vulnerabilities in **CatDog itself** (the Rust binaries `catdog-cartographer` and `catdog-mutators`, the Python CLI and libraries under `catdog/`, the `catdog-mcp` server, and shipped conformance suites).

## Reporting a Vulnerability in CatDog

Please **do not** open a public GitHub issue for security vulnerabilities in CatDog.

1. Use **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab) to submit a private report when available on the public repository.
2. If Private Vulnerability Reporting is unavailable (for example, on a private mirror or pre-release clone), contact the repository owner (`@steph4n-gh` on GitHub) through a private channel or direct maintainer contact rather than filing a public issue.
3. Include the affected component, CatDog version (`catdog --version`), minimal reproduction steps, and expected vs actual behavior.
4. We acknowledge private reports within 3 business days and coordinate a fix and advisory before public disclosure.

## Responsible Use and Third-Party Findings

CatDog is a **defensive differential testing and static auditing tool** designed to verify your own code, stacks, and authorized targets.

- Do not submit undisclosed third-party vulnerabilities in public GitHub issues, pull requests, or discussions on this repository.
- When reporting vulnerabilities discovered in third-party projects using CatDog, follow each project's `SECURITY.md` and coordinated disclosure timelines.
- `catdog packet` writes disclosure drafts strictly to local disk (`auto_submit=False`) and never transmits reports over the network.
