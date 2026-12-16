"""Stage 5 local-only patch verification, Lean 4 proof checking, and anti-slop disclosure packets.

Hard invariants:
- 100% local. Zero network calls, zero auto-submission, zero external API writes.
- Evidence-first, minimalist prose enforced by `lint_anti_slop`.
- Channel resolution reads the target repository's own local `SECURITY.md` first, falling back
  to standard GitHub private vulnerability reporting when `owner/repo` is supplied.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from catdog.falsifier import EvidenceLedger
from catdog.schema import VerifiedFinding

ANTI_SLOP_PATTERNS: list[tuple[str, str]] = [
    (r"\bhope this (?:message |email )?finds you well\b", "boilerplate greeting"),
    (r"\bdear security team\b", "boilerplate greeting"),
    (r"\bthank you for your (?:time|attention)\b", "boilerplate signoff"),
    (r"\bi am writing to report\b", "boilerplate opener"),
    (r"\bplease (?:do not hesitate to |feel free to )?let me know\b", "boilerplate signoff"),
    (r"\bdelve\b", "AI-slop verb"),
    (r"\btapestry\b", "AI-slop noun"),
    (r"\blandscape\b", "AI-slop noun"),
    (r"\bparamount\b", "AI-slop adjective"),
    (r"\bcomprehensive\b", "AI-slop adjective"),
    (r"\bleverage\b", "AI-slop verb"),
    (r"\butilize\b", "AI-slop verb"),
    (r"\brobust\b", "AI-slop adjective"),
    (r"\bseamless(?:ly)?\b", "AI-slop modifier"),
    (r"\bcrucial\b", "AI-slop adjective"),
    (r"\bit is worth noting\b", "AI-slop filler"),
    (r"\bin summary\b", "AI-slop filler"),
    (r"\bin conclusion\b", "AI-slop filler"),
    (r"\bmoreover\b", "AI-slop transition"),
    (r"\bfurthermore\b", "AI-slop transition"),
    (r"\bunderscores?\b", "AI-slop verb"),
    (r"\bmitigate potential risks\b", "AI-slop cliché"),
    (r"\bcatastrophic\b", "hype language"),
    (r"\bdevastating\b", "hype language"),
    (r"\bgame-changing\b", "hype language"),
    (r"\btrivially exploitable\b", "hype language"),
]

# Optional user-configured channel overrides (none hardcoded by default; resolved from repo SECURITY.md).
KNOWN_CHANNELS: dict[str, list[dict[str, Any]]] = {}

CHANNEL_PRIORITY = {
    "ghsa": 1,
    "vendor_portal": 2,
    "bounty_platform": 3,
    "email": 4,
}

DISCLOSURE_POLICY_URL = "https://steph4n-gh.github.io/catdog/disclosure.html"
PUBLIC_PR_OPT_IN_LINE = (
    "Verified minimal patch attached; happy to open a public PR immediately "
    "if you prefer speed over an embargo."
)
KYC_PORTAL_DOMAINS: tuple[str, ...] = (
    "hackerone.com",
    "bugcrowd.com",
    "intigriti.com",
    "yeswehack.com",
    "huntr.com",
    "huntr.dev",
    "immunefi.com",
    "synack.com",
)


def is_kyc_gated_channel(channel: dict[str, Any]) -> bool:
    """Return True if a disclosure channel routes through a KYC-gated bounty/VRP portal."""
    if channel.get("kyc_required") is True:
        return True
    if channel.get("kind") == "bounty_platform":
        return True
    target = str(channel.get("url_or_address") or "").lower()
    return any(dom in target for dom in KYC_PORTAL_DOMAINS)


def render_public_pvr_ping(
    repo_slug: str,
    *,
    policy_url: str = DISCLOSURE_POLICY_URL,
    ack_days: int = 7,
) -> str:
    """Emit a strictly generic public PVR ping with zero subsystem, severity, or bug-class hints."""
    lines = [
        f"# Security Contact Request for `{repo_slug}`",
        "",
        f"We have a verified security report and a tested minimal patch ready for `{repo_slug}`.",
        "",
        f"Per our coordinated disclosure policy ({policy_url}), we do not submit reports through "
        "KYC-gated third-party portals and prefer direct private coordination with maintainers.",
        "",
        f"Could you enable GitHub Private Vulnerability Reporting "
        f"(`Settings -> Code security -> Private vulnerability reporting`) or share a non-KYC "
        f"private security contact within {ack_days} days so we can transmit the report and patch privately?",
        "",
        PUBLIC_PR_OPT_IN_LINE,
    ]
    return "\n".join(lines).strip() + "\n"


@dataclass
class LeanCheckResult:
    applicable: bool
    verified: bool
    lean_file: str = ""
    lean_version: str = ""
    no_sorry: bool = False
    no_custom_axioms: bool = False
    elapsed_ms: int = 0
    stdout: str = ""
    stderr: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PatchVerificationResult:
    verified_red_to_green: bool
    patch_file: str
    target_repo: str
    base_commit: str
    repro_cmd: list[str]
    red_returncode: int
    red_confirmed: bool
    red_excerpt: str
    patch_applied: bool
    patch_apply_stderr: str
    green_returncode: int
    green_confirmed: bool
    green_excerpt: str
    regression_cmd: list[str] = field(default_factory=list)
    regression_passed: bool | None = None
    regression_excerpt: str = ""
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def lint_anti_slop(text: str) -> dict[str, Any]:
    """Scan generated report text for AI-slop clichés, filler, and hype language."""
    hits: list[dict[str, str]] = []
    for pattern, category in ANTI_SLOP_PATTERNS:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            hits.append({"phrase": match.group(0), "category": category})
    return {"passed": len(hits) == 0, "hit_count": len(hits), "hits": hits}


def _find_lean_binary() -> str | None:
    found = shutil.which("lean")
    if found:
        return found
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.exists():
        return str(elan_lean)
    return None


def _strip_lean_comments(src: str) -> str:
    # Remove block comments /- ... -/ and line comments -- ...
    no_block = re.sub(r"/-.*?-/", "", src, flags=re.DOTALL)
    return "\n".join(re.sub(r"--.*$", "", line) for line in no_block.splitlines())


def verify_lean_proof(lean_path: Path, timeout: float = 60.0) -> LeanCheckResult:
    """Type-check a standalone Lean 4 proof locally and verify zero `sorry` / zero custom `axiom`."""
    lean_path = lean_path.resolve()
    if not lean_path.exists():
        return LeanCheckResult(
            applicable=True,
            verified=False,
            lean_file=str(lean_path),
            reason=f"Lean proof file not found: {lean_path}",
        )

    src = lean_path.read_text()
    code_only = _strip_lean_comments(src)
    no_sorry = not bool(re.search(r"\b(?:sorry|admit)\b", code_only))
    no_custom_axioms = not bool(re.search(r"^\s*axiom\b", code_only, flags=re.MULTILINE))

    lean_bin = _find_lean_binary()
    if not lean_bin:
        return LeanCheckResult(
            applicable=True,
            verified=False,
            lean_file=str(lean_path),
            no_sorry=no_sorry,
            no_custom_axioms=no_custom_axioms,
            reason="`lean` binary not found on PATH or ~/.elan/bin/lean",
        )

    ver_proc = subprocess.run(
        [lean_bin, "--version"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    lean_version = (ver_proc.stdout.strip().splitlines() or ["unknown"])[0]

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [lean_bin, str(lean_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return LeanCheckResult(
            applicable=True,
            verified=False,
            lean_file=str(lean_path),
            lean_version=lean_version,
            no_sorry=no_sorry,
            no_custom_axioms=no_custom_axioms,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            reason=f"lean timed out after {timeout}s: {exc}",
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ok = proc.returncode == 0 and no_sorry and no_custom_axioms
    reasons = []
    if proc.returncode != 0:
        reasons.append(f"lean exited with code {proc.returncode}")
    if not no_sorry:
        reasons.append("proof contains `sorry` or `admit`")
    if not no_custom_axioms:
        reasons.append("proof declares custom `axiom`")

    return LeanCheckResult(
        applicable=True,
        verified=ok,
        lean_file=str(lean_path),
        lean_version=lean_version,
        no_sorry=no_sorry,
        no_custom_axioms=no_custom_axioms,
        elapsed_ms=elapsed_ms,
        stdout=proc.stdout.strip()[-2000:],
        stderr=proc.stderr.strip()[-2000:],
        reason="; ".join(reasons) if reasons else "kernel-checked with zero sorry and zero custom axioms",
    )


def resolve_disclosure_channels(target: str, repo_dir: Path | None = None) -> dict[str, Any]:
    """Parse local SECURITY.md (if present) and list documented disclosure channels."""
    channels: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    policy_notes: list[str] = []
    security_md_path: str | None = None
    requires_ai_disclosure = False
    asks_cross_impl = False

    def _add(entry: dict[str, Any]) -> None:
        key = entry["url_or_address"].strip().lower()
        if key in seen_targets:
            return
        seen_targets.add(key)
        channels.append(entry)

    # 1. Inspect local SECURITY.md / docs/security.rst without network calls.
    if repo_dir and repo_dir.exists():
        for rel in ("SECURITY.md", "security.md", ".github/SECURITY.md", "docs/security.rst", "docs/SECURITY.md"):
            cand = repo_dir / rel
            if cand.exists():
                security_md_path = str(cand)
                txt = cand.read_text(errors="replace")
                low = txt.lower()
                if any(tok in low for tok in ("ai assistance", "ai-assisted", "ai-generated", "llm")):
                    requires_ai_disclosure = True
                    policy_notes.append(f"{rel} asks reporters to disclose AI assistance upfront.")
                if "other" in low and ("implementation" in low or "tls" in low):
                    asks_cross_impl = True
                    policy_notes.append(f"{rel} asks for comparison against other implementations (include CatDog diff table).")

                for m in re.finditer(r"https://github\.com/[\w.-]+/[\w.-]+/security/advisories/new", txt):
                    _add({
                        "kind": "ghsa",
                        "label": "GitHub Private Vulnerability Reporting (from SECURITY.md)",
                        "url_or_address": m.group(0),
                        "note": f"Parsed from local {rel}.",
                    })
                for m in re.finditer(r"https://(?:bughunters\.google\.com|msrc\.microsoft\.com|www\.facebook\.com/whitehat|whitehat\.facebook\.com)[^\s)\]>\"']*", txt):
                    _add({
                        "kind": "vendor_portal",
                        "label": "Vendor Security Portal (from SECURITY.md)",
                        "url_or_address": m.group(0),
                        "note": f"Parsed from local {rel}.",
                    })
                for m in re.finditer(
                    r"https://(?:www\.)?(?:hackerone\.com|bugcrowd\.com|intigriti\.com|yeswehack\.com|huntr\.com|huntr\.dev|immunefi\.com|synack\.com)/[^\s)\]>\"']*",
                    txt,
                ):
                    _add({
                        "kind": "bounty_platform",
                        "label": "Bug Bounty Platform (from SECURITY.md)",
                        "url_or_address": m.group(0),
                        "note": f"Parsed from local {rel}.",
                    })
                for m in re.finditer(
                    r"[A-Za-z0-9._%+-]*(?:security|vuln|psirt|disclosure)[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                    txt,
                    flags=re.IGNORECASE,
                ):
                    _add({
                        "kind": "email",
                        "label": "Security Email (from SECURITY.md)",
                        "url_or_address": m.group(0),
                        "note": f"Parsed from local {rel}.",
                    })
                break

    # 2. Merge optional user-provided channel overrides if configured.
    for entry in KNOWN_CHANNELS.get(target, []):
        _add(dict(entry))

    # 3. Generic GitHub fallback when no SECURITY.md GHSA URL was found and target looks like owner/repo.
    if not any(c["kind"] == "ghsa" for c in channels) and re.fullmatch(r"[\w.-]+/[\w.-]+", target):
        _add({
            "kind": "ghsa",
            "label": "GitHub Private Vulnerability Reporting (inferred)",
            "url_or_address": f"https://github.com/{target}/security/advisories/new",
            "note": "Default GitHub advisory URL if private vulnerability reporting is enabled on the repository.",
        })

    channels.sort(key=lambda c: CHANNEL_PRIORITY.get(c["kind"], 5))
    for idx, ch in enumerate(channels, start=1):
        ch["rank"] = idx
        ch["kyc_gated"] = is_kyc_gated_channel(ch)

    kyc_channels = [c for c in channels if c["kyc_gated"]]
    non_kyc_channels = [c for c in channels if not c["kyc_gated"]]

    return {
        "target": target,
        "security_md_path": security_md_path,
        "requires_ai_disclosure": requires_ai_disclosure,
        "asks_cross_impl_comparison": asks_cross_impl,
        "policy_notes": policy_notes,
        "recommended": channels[0] if channels else None,
        "channels": channels,
        "kyc_channels": kyc_channels,
        "non_kyc_channels": non_kyc_channels,
    }


def _inspect_local_repo(repo_dir: Path | None) -> dict[str, Any]:
    if not repo_dir or not repo_dir.exists():
        return {"available": False}
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), capture_output=True, text=True, check=False)
    desc = subprocess.run(["git", "describe", "--tags", "--always"], cwd=str(repo_dir), capture_output=True, text=True, check=False)
    date = subprocess.run(["git", "show", "-s", "--format=%ci", "HEAD"], cwd=str(repo_dir), capture_output=True, text=True, check=False)
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_dir), capture_output=True, text=True, check=False)
    return {
        "available": head.returncode == 0,
        "path": str(repo_dir.resolve()),
        "head_commit": head.stdout.strip(),
        "describe": desc.stdout.strip(),
        "commit_date": date.stdout.strip(),
        "working_tree_clean": dirty.stdout.strip() == "",
    }


def verify_patch_red_to_green(
    target_repo: Path,
    patch_file: Path,
    repro_cmd: list[str],
    *,
    repro_file: Path | None = None,
    repro_dest: str | None = None,
    red_expected_substring: str = "",
    regression_cmd: list[str] | None = None,
    timeout: float = 180.0,
) -> PatchVerificationResult:
    """Verify a patch in an isolated temp clone of `target_repo`: RED before patch -> GREEN after patch.

    Never modifies `target_repo` in place.
    """
    t0 = time.monotonic()
    target_repo = target_repo.resolve()
    patch_file = patch_file.resolve()
    base_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(target_repo), capture_output=True, text=True, check=False
    ).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="catdog-stage5-") as tmp:
        clone_dir = Path(tmp) / "repo"
        clone_proc = subprocess.run(
            ["git", "clone", "--local", "--no-hardlinks", str(target_repo), str(clone_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if clone_proc.returncode != 0:
            return PatchVerificationResult(
                verified_red_to_green=False,
                patch_file=str(patch_file),
                target_repo=str(target_repo),
                base_commit=base_commit,
                repro_cmd=repro_cmd,
                red_returncode=clone_proc.returncode,
                red_confirmed=False,
                red_excerpt=f"git clone failed: {clone_proc.stderr.strip()}",
                patch_applied=False,
                patch_apply_stderr="",
                green_returncode=1,
                green_confirmed=False,
                green_excerpt="",
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )

        if base_commit:
            subprocess.run(["git", "checkout", "--quiet", base_commit], cwd=str(clone_dir), check=False)

        if repro_file and repro_dest:
            dest_path = clone_dir / repro_dest
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(repro_file, dest_path)

        # 1. Run BEFORE patch -> expect RED (nonzero exit + optional marker substring)
        try:
            red_proc = subprocess.run(
                repro_cmd,
                cwd=str(clone_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            red_rc = red_proc.returncode
            red_out = (red_proc.stdout + "\n" + red_proc.stderr).strip()
        except subprocess.TimeoutExpired as exc:
            red_rc = 124
            red_out = f"TIMEOUT after {timeout}s running RED repro: {exc}"
        red_confirmed = red_rc != 0 and red_rc != 124 and (
            not red_expected_substring or red_expected_substring in red_out
        )

        # 2. Apply patch cleanly
        apply_proc = subprocess.run(
            ["git", "apply", "--check", str(patch_file)],
            cwd=str(clone_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        patch_applied = False
        apply_err = apply_proc.stderr.strip()
        if apply_proc.returncode == 0:
            do_apply = subprocess.run(
                ["git", "apply", str(patch_file)],
                cwd=str(clone_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            patch_applied = do_apply.returncode == 0
            apply_err = do_apply.stderr.strip()

        # 3. Run AFTER patch -> expect GREEN (exit 0)
        green_rc = 1
        green_out = ""
        green_confirmed = False
        if patch_applied:
            try:
                green_proc = subprocess.run(
                    repro_cmd,
                    cwd=str(clone_dir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                green_rc = green_proc.returncode
                green_out = (green_proc.stdout + "\n" + green_proc.stderr).strip()
                green_confirmed = green_proc.returncode == 0
            except subprocess.TimeoutExpired as exc:
                green_rc = 124
                green_out = f"TIMEOUT after {timeout}s running GREEN repro: {exc}"

        # 4. Optional upstream regression suite
        reg_passed: bool | None = None
        reg_out = ""
        if patch_applied and green_confirmed and regression_cmd:
            try:
                reg_proc = subprocess.run(
                    regression_cmd,
                    cwd=str(clone_dir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                reg_passed = reg_proc.returncode == 0
                reg_out = (reg_proc.stdout + "\n" + reg_proc.stderr).strip()[-2000:]
            except subprocess.TimeoutExpired as exc:
                reg_passed = False
                reg_out = f"TIMEOUT after {timeout}s running regression suite: {exc}"

        verified = red_confirmed and patch_applied and green_confirmed and (reg_passed is not False)
        return PatchVerificationResult(
            verified_red_to_green=verified,
            patch_file=str(patch_file),
            target_repo=str(target_repo),
            base_commit=base_commit,
            repro_cmd=repro_cmd,
            red_returncode=red_rc,
            red_confirmed=red_confirmed,
            red_excerpt=red_out[-2500:],
            patch_applied=patch_applied,
            patch_apply_stderr=apply_err,
            green_returncode=green_rc,
            green_confirmed=green_confirmed,
            green_excerpt=green_out[-2500:],
            regression_cmd=regression_cmd or [],
            regression_passed=reg_passed,
            regression_excerpt=reg_out,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )


def verify_patch_applies_and_tests(
    target_repo: Path,
    patch_file: Path,
    *,
    build_or_test_cmd: list[str] | None = None,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Defensive-only patch verifier: clones `target_repo` into a temp dir, runs `git apply --check`
    and `git apply`, and optionally runs the repo's existing build or unit tests.
    """
    t0 = time.monotonic()
    target_repo = target_repo.resolve()
    patch_file = patch_file.resolve()
    base_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(target_repo), capture_output=True, text=True, check=False
    ).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="catdog-patchcheck-") as tmp:
        clone_dir = Path(tmp) / "repo"
        clone_proc = subprocess.run(
            ["git", "clone", "--local", "--no-hardlinks", str(target_repo), str(clone_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if clone_proc.returncode != 0:
            return {
                "base_commit": base_commit,
                "patch_file": str(patch_file),
                "apply_check_passed": False,
                "patch_applied": False,
                "apply_stderr": clone_proc.stderr.strip(),
                "test_cmd": build_or_test_cmd or [],
                "tests_passed": None,
                "test_excerpt": "",
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }

        chk = subprocess.run(
            ["git", "apply", "--check", str(patch_file)],
            cwd=str(clone_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        apply_ok = chk.returncode == 0
        applied = False
        apply_err = chk.stderr.strip()
        if apply_ok:
            ap = subprocess.run(
                ["git", "apply", str(patch_file)],
                cwd=str(clone_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            applied = ap.returncode == 0
            apply_err = ap.stderr.strip()

        tests_passed: bool | None = None
        test_excerpt = ""
        if applied and build_or_test_cmd:
            try:
                tp = subprocess.run(
                    build_or_test_cmd,
                    cwd=str(clone_dir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                tests_passed = tp.returncode == 0
                test_excerpt = (tp.stdout + "\n" + tp.stderr).strip()[-2000:]
            except subprocess.TimeoutExpired as exc:
                tests_passed = False
                test_excerpt = f"TIMEOUT after {timeout}s running build/tests: {exc}"

        return {
            "base_commit": base_commit,
            "patch_file": str(patch_file),
            "apply_check_passed": apply_ok,
            "patch_applied": applied,
            "apply_stderr": apply_err,
            "test_cmd": build_or_test_cmd or [],
            "tests_passed": tests_passed,
            "test_excerpt": test_excerpt,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }


def _extract_cross_impl_row(diff_json: Path | None, probe_id: str | None) -> dict[str, Any] | None:
    if not diff_json or not diff_json.exists() or not probe_id:
        return None
    data = json.loads(diff_json.read_text())
    for row in data.get("rows", []):
        if row.get("probe_id") == probe_id:
            return {
                "probe_id": row["probe_id"],
                "title": row.get("title", ""),
                "spec_ref": row.get("spec_ref", ""),
                "verdict": row.get("verdict", ""),
                "accepting": row.get("accepting", []),
                "rejecting": row.get("rejecting", []),
                "crashed": row.get("crashed", []),
            }
    return None


def _render_ghsa_markdown(ctx: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# {ctx['title']}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(ctx["summary"])
    lines.append("")
    lines.append("## Affected Version")
    lines.append("")
    lines.append(f"- **Repository:** `{ctx['target']}`")
    lines.append(f"- **Tested commit:** `{ctx['commit']}`" + (f" (`{ctx['version_describe']}`)" if ctx.get("version_describe") else ""))
    lines.append(f"- **Location:** `{ctx['location']}`")
    if ctx.get("cwe"):
        lines.append(f"- **CWE:** `{ctx['cwe']}`")
    if ctx.get("preconditions"):
        lines.append(f"- **Preconditions:** {ctx['preconditions']}")
    lines.append("")
    if ctx.get("cross_impl"):
        ci = ctx["cross_impl"]
        lines.append("## Cross-Implementation Comparison")
        lines.append("")
        lines.append(f"- **Probe:** `{ci['probe_id']}` ({ci.get('spec_ref') or 'differential check'})")
        lines.append(f"- **Accepted:** `{', '.join(ci['accepting']) or 'none'}`")
        lines.append(f"- **Rejected:** `{', '.join(ci['rejecting']) or 'none'}`")
        lines.append("")
    if ctx.get("call_trace"):
        lines.append("## Entrypoint-to-Sink Call Trace")
        lines.append("")
        lines.append(ctx["call_trace"])
        lines.append("")
    if ctx.get("repro_filename") or ctx.get("repro_cmd_display"):
        lines.append("## Minimal Reproducer")
        lines.append("")
        if ctx.get("repro_filename"):
            lines.append(f"Standalone test file: `repro/{ctx['repro_filename']}` (zero external harness dependencies).")
            lines.append("")
        if ctx.get("repro_cmd_display"):
            lines.append("```bash")
            lines.append(ctx["repro_cmd_display"])
            lines.append("```")
            lines.append("")
        if ctx.get("observed_output"):
            lines.append("Observed output before fix:")
            lines.append("")
            lines.append("```text")
            lines.append(ctx["observed_output"])
            lines.append("```")
            lines.append("")
    lines.append("## Root Cause")
    lines.append("")
    lines.append(ctx["root_cause"])
    lines.append("")
    if ctx.get("lean_check") and ctx["lean_check"].get("verified"):
        lc = ctx["lean_check"]
        lines.append("## Formal Proof (Lean 4)")
        lines.append("")
        lines.append(
            f"A standalone Lean 4 proof is included in `proof/{Path(lc['lean_file']).name}` "
            f"(verified locally with `{lc['lean_version']}`, exit 0, zero `sorry`, zero custom axioms)."
        )
        lines.append("")
    lines.append("## Suggested Fix")
    lines.append("")
    lines.append(ctx["fix_summary"])
    if ctx.get("patch_verification") and ctx["patch_verification"].get("verified_red_to_green"):
        pv = ctx["patch_verification"]
        lines.append("")
        lines.append(
            f"Verified locally against `{pv['base_commit'][:12]}` with `patch/fix.patch`: "
            f"reproducer fails before patch (exit `{pv['red_returncode']}`) and passes after patch (exit `{pv['green_returncode']}`)."
        )
        if pv.get("regression_passed") is True:
            lines.append(f"Upstream regression suite (`{' '.join(pv['regression_cmd'])}`) passed with zero failures.")
    elif ctx.get("patch_apply_check") and ctx["patch_apply_check"].get("apply_check_passed"):
        pa = ctx["patch_apply_check"]
        lines.append("")
        msg = (
            f"Minimal patch `patch/fix.patch` verified locally against `{pa['base_commit'][:12]}` "
            "(`git apply --check` clean)."
        )
        if pa.get("tests_passed") is True and pa.get("test_cmd"):
            msg += f" Upstream check (`{' '.join(pa['test_cmd'])}`) passed with zero failures."
        lines.append(msg)
    if ctx.get("has_patch"):
        lines.append("")
        lines.append(PUBLIC_PR_OPT_IN_LINE)
    lines.append("")
    lines.append("## Coordinated Disclosure Policy")
    lines.append("")
    lines.append(
        f"Published policy (7-day acknowledgment / 30-day fix window, extendable while actively patching): "
        f"{DISCLOSURE_POLICY_URL}"
    )
    lines.append("")
    if ctx.get("requires_ai_disclosure"):
        lines.append("## Disclosure Note")
        lines.append("")
        lines.append(
            "AI tooling assisted in differential scanning and drafting; the bug, source trace, "
            "and patch verification were executed and verified directly against the upstream codebase."
        )
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def _render_vrp_markdown(ctx: dict[str, Any]) -> str:
    """Form-ready structure for Google VRP, Microsoft MSRC, and Meta Bug Bounty."""
    lines: list[str] = [
        f"# Vulnerability Report: {ctx['title']}",
        "",
        "## Product & Version",
        f"- Target: `{ctx['target']}`",
        f"- Commit / Release: `{ctx['commit']}`" + (f" ({ctx['version_describe']})" if ctx.get("version_describe") else ""),
        f"- Component / File: `{ctx['location']}`",
        "",
        "## Vulnerability Class",
        f"- CWE: `{ctx.get('cwe') or 'TBD'}`",
        f"- Severity assessment: `{ctx['severity']}`",
        "",
        "## Attack Scenario & Preconditions",
        ctx["summary"],
        f"- Preconditions: {ctx.get('preconditions') or 'Default configuration.'}",
        "",
        "## Reproduction Steps",
        "1. Check out the tested commit.",
    ]
    if ctx.get("repro_filename"):
        lines.append(f"2. Place `repro/{ctx['repro_filename']}` into the test path (`{ctx.get('repro_dest') or ctx['repro_filename']}`).")
        lines.append(f"3. Run: `{ctx['repro_cmd_display']}`")
    else:
        lines.append(f"2. Run: `{ctx['repro_cmd_display']}`")
    lines.extend([
        "",
        "### Observed Behavior",
        "```text",
        ctx["observed_output"],
        "```",
        "",
        "### Expected Behavior",
        ctx.get("expected_behavior") or "Reject the non-conforming input or enforce the security check consistently.",
        "",
        "## Root Cause",
        ctx["root_cause"],
        "",
        "## Proposed Fix",
        ctx["fix_summary"],
    ])
    if ctx.get("cross_impl"):
        ci = ctx["cross_impl"]
        lines.extend([
            "",
            "## Cross-Implementation Comparison",
            f"- Probe: `{ci['probe_id']}` ({ci.get('spec_ref') or 'differential check'})",
            f"- Accepted: `{', '.join(ci['accepting']) or 'none'}`",
            f"- Rejected: `{', '.join(ci['rejecting']) or 'none'}`",
        ])
    if ctx.get("lean_check") and ctx["lean_check"].get("verified"):
        lc = ctx["lean_check"]
        lines.extend([
            "",
            "## Formal Evidence",
            f"- Lean 4 proof: `proof/{Path(lc['lean_file']).name}` (`{lc['lean_version']}`, exit 0, zero `sorry`, zero custom axioms).",
        ])
    if ctx.get("patch_verification") and ctx["patch_verification"].get("verified_red_to_green"):
        pv = ctx["patch_verification"]
        lines.extend([
            "",
            "## Patch Verification",
            f"- Patch file: `patch/fix.patch`",
            f"- Before patch: exit `{pv['red_returncode']}` (RED)",
            f"- After patch: exit `{pv['green_returncode']}` (GREEN)",
            f"- Regression suite: `{'PASS' if pv.get('regression_passed') else 'not run'}`",
        ])
    if ctx.get("requires_ai_disclosure"):
        lines.extend([
            "",
            "## Tooling Note",
            "AI tooling assisted in differential scanning and drafting; all reproductions and patch checks ran directly against the upstream codebase.",
        ])
    return "\n".join(lines).strip() + "\n"


def _render_email_plaintext(ctx: dict[str, Any]) -> str:
    def wrap_para(p: str) -> str:
        return "\n".join(textwrap.fill(line, width=78) if line.strip() else "" for line in p.splitlines())

    parts = [
        f"Subject: [Security] {ctx['target']}: {ctx['title']}",
        "",
        "SUMMARY",
        wrap_para(ctx["summary"]),
        "",
        "AFFECTED VERSION",
        f"  Target:   {ctx['target']}",
        f"  Commit:   {ctx['commit']}" + (f" ({ctx['version_describe']})" if ctx.get("version_describe") else ""),
        f"  Location: {ctx['location']}",
    ]
    if ctx.get("cwe"):
        parts.append(f"  CWE:      {ctx['cwe']}")
    if ctx.get("preconditions"):
        parts.append(f"  Precond:  {ctx['preconditions']}")
    if ctx.get("call_trace"):
        parts.extend([
            "",
            "ENTRYPOINT-TO-SINK CALL TRACE",
            ctx["call_trace"],
        ])
    if ctx.get("repro_cmd_display"):
        parts.extend([
            "",
            "REPRODUCTION",
            f"  Command: {ctx['repro_cmd_display']}",
            "",
            "  Observed output:",
        ])
        for line in ctx["observed_output"].splitlines():
            parts.append(f"    {line}")
    parts.extend([
        "",
        "ROOT CAUSE",
        wrap_para(ctx["root_cause"]),
        "",
        "SUGGESTED FIX",
        wrap_para(ctx["fix_summary"]),
    ])
    if ctx.get("cross_impl"):
        ci = ctx["cross_impl"]
        parts.extend([
            "",
            "CROSS-IMPLEMENTATION COMPARISON",
            f"  Probe:    {ci['probe_id']} ({ci.get('spec_ref') or 'differential check'})",
            f"  Accepted: {', '.join(ci['accepting']) or 'none'}",
            f"  Rejected: {', '.join(ci['rejecting']) or 'none'}",
        ])
    if ctx.get("lean_check") and ctx["lean_check"].get("verified"):
        lc = ctx["lean_check"]
        parts.extend([
            "",
            "FORMAL PROOF",
            f"  Attached: proof/{Path(lc['lean_file']).name} ({lc['lean_version']}, exit 0, no sorry/axioms)",
        ])
    if ctx.get("patch_verification") and ctx["patch_verification"].get("verified_red_to_green"):
        parts.extend([
            "",
            "PATCH",
            "  Attached: patch/fix.patch (verified RED->GREEN locally on clean checkout)",
            f"  {PUBLIC_PR_OPT_IN_LINE}",
        ])
    elif ctx.get("has_patch"):
        pa = ctx.get("patch_apply_check") or {}
        status_note = "git apply --check clean"
        if pa.get("tests_passed") is True and pa.get("test_cmd"):
            status_note += f"; upstream check passed ({' '.join(pa['test_cmd'])})"
        parts.extend([
            "",
            "PATCH",
            f"  Attached: patch/fix.patch ({status_note})",
            f"  {PUBLIC_PR_OPT_IN_LINE}",
        ])
    parts.extend([
        "",
        "DISCLOSURE POLICY",
        f"  {DISCLOSURE_POLICY_URL}",
    ])
    if ctx.get("requires_ai_disclosure"):
        parts.extend([
            "",
            "NOTE",
            wrap_para("AI tooling assisted in differential scanning; all source traces and patch checks ran directly against the upstream codebase."),
        ])
    return "\n".join(parts).strip() + "\n"


def _render_channels_md(ch_info: dict[str, Any]) -> str:
    lines = [
        f"# Disclosure Channels — {ch_info['target']}",
        "",
        "> Local routing reference only. CatDog never auto-submits.",
        "",
        "| Rank | Channel | Kind | Target | Notes |",
        "| :---: | :--- | :--- | :--- | :--- |",
    ]
    for ch in ch_info["channels"]:
        lines.append(
            f"| {ch['rank']} | {ch['label']} | `{ch['kind']}` | `{ch['url_or_address']}` | {ch['note']} |"
        )
    if ch_info["policy_notes"]:
        lines.append("")
        lines.append("## Repo Policy Notes (from local SECURITY.md)")
        for note in ch_info["policy_notes"]:
            lines.append(f"- {note}")
    return "\n".join(lines).strip() + "\n"


def _render_preflight_md(
    finding: VerifiedFinding,
    repo_info: dict[str, Any],
    ch_info: dict[str, Any],
    slop_checks: dict[str, dict[str, Any]],
    lean_check: LeanCheckResult | None,
    patch_ver: PatchVerificationResult | None,
    falsified_overlap: list[str],
    preconditions: str,
) -> str:
    all_slop_clean = all(v["passed"] for v in slop_checks.values())
    rec = ch_info.get("recommended")
    lines = [
        f"# Pre-Flight Checklist — {finding.finding_id}",
        "",
        "- [x] **Zero auto-submit enforced:** packet is local-only.",
        f"- [{'x' if all_slop_clean else ' '}] **Anti-slop lint:** `{'PASS (0 hits)' if all_slop_clean else 'FAIL'}` across GHSA / VRP / Email drafts.",
        f"- [{'x' if not falsified_overlap else ' '}] **Falsified ledger cross-check:** `{'clear' if not falsified_overlap else ', '.join(falsified_overlap)}`.",
        f"- [{'x' if repo_info.get('available') else ' '}] **Local repo commit verified:** `{repo_info.get('head_commit') or finding.commit}`"
        + (f" (`{repo_info.get('describe')}`, `{repo_info.get('commit_date')}`)" if repo_info.get("available") else ""),
        f"- [ ] **Manual upstream HEAD check:** confirm bug is still open on upstream default branch before sending.",
        f"- [{'x' if rec else ' '}] **Documented security channel available:** "
        + (f"`{rec['url_or_address']}` (`{rec['kind']}`)" if rec else "none found"),
        f"- [x] **Preconditions documented:** {preconditions or 'Default configuration.'}",
    ]
    if lean_check and lean_check.applicable:
        lines.append(
            f"- [{'x' if lean_check.verified else ' '}] **Lean 4 proof:** "
            f"`{'VERIFIED' if lean_check.verified else 'FAILED'}` ({lean_check.reason})."
        )
    else:
        lines.append("- [x] **Lean 4 proof:** skipped (not applicable to this bug class).")
    if patch_ver:
        lines.append(
            f"- [{'x' if patch_ver.verified_red_to_green else ' '}] **Stage 5 RED->GREEN patch:** "
            f"`{'VERIFIED' if patch_ver.verified_red_to_green else 'FAILED'}` "
            f"(RED exit={patch_ver.red_returncode}, GREEN exit={patch_ver.green_returncode}, "
            f"regression={patch_ver.regression_passed})."
        )
    if ch_info.get("requires_ai_disclosure"):
        lines.append("- [x] **Repo AI-disclosure rule:** local `SECURITY.md` requests upfront AI-assistance disclosure (included in drafts).")
    if not all_slop_clean:
        lines.append("")
        lines.append("## Anti-Slop Hits to Remove")
        for fmt, res in slop_checks.items():
            for h in res["hits"]:
                lines.append(f"- `{fmt}`: `{h['phrase']}` ({h['category']})")
    return "\n".join(lines).strip() + "\n"


def build_disclosure_packet(
    finding: VerifiedFinding,
    out_root: Path,
    *,
    target_repo: Path | None = None,
    ledger_dir: Path | None = None,
    diff_json: Path | None = None,
    probe_id: str | None = None,
    cwe: str = "",
    summary: str = "",
    root_cause: str = "",
    call_trace: str = "",
    expected_behavior: str = "",
    fix_summary: str = "",
    preconditions: str = "Default configuration.",
    tier: str = "",
    bug_class: str = "",
    shared_class_group: str = "",
    repro_file: Path | None = None,
    repro_dest: str | None = None,
    repro_cmd: list[str] | None = None,
    repro_cmd_display: str = "",
    red_expected_substring: str = "",
    lean_file: Path | None = None,
    patch_file: Path | None = None,
    regression_cmd: list[str] | None = None,
    verify_patch: bool = True,
    patch_apply_check: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a self-contained, local-only disclosure & patch verification packet."""
    packet_dir = (out_root / finding.finding_id).resolve()
    packet_dir.mkdir(parents=True, exist_ok=True)

    repo_info = _inspect_local_repo(target_repo)
    ch_info = resolve_disclosure_channels(finding.target, repo_dir=target_repo)
    cross_impl = _extract_cross_impl_row(diff_json, probe_id)

    falsified_overlap: list[str] = []
    if ledger_dir and ledger_dir.exists():
        led = EvidenceLedger(ledger_dir)
        for fc in led.load_falsified():
            if fc.candidate_id == finding.finding_id or (fc.target == finding.target and fc.title == finding.title):
                falsified_overlap.append(f"{fc.candidate_id}: {fc.reason}")

    # Copy standalone reproducer if supplied
    repro_filename = ""
    if repro_file and repro_file.exists():
        repro_dir = packet_dir / "repro"
        repro_dir.mkdir(exist_ok=True)
        repro_filename = repro_file.name
        dst_repro = repro_dir / repro_filename
        if repro_file.resolve() != dst_repro.resolve():
            shutil.copy2(repro_file, dst_repro)

    # Check Lean 4 proof if supplied
    lean_check: LeanCheckResult | None = None
    if lean_file:
        lean_check = verify_lean_proof(lean_file)
        proof_dir = packet_dir / "proof"
        proof_dir.mkdir(exist_ok=True)
        if lean_file.exists():
            dst_lean = proof_dir / lean_file.name
            if lean_file.resolve() != dst_lean.resolve():
                shutil.copy2(lean_file, dst_lean)
        (proof_dir / "lean_check.json").write_text(json.dumps(lean_check.to_dict(), indent=2) + "\n")

    # Verify RED -> GREEN patch in isolated temp clone if supplied, or defensive apply+test check
    patch_ver: PatchVerificationResult | None = None
    has_patch = False
    if patch_file and patch_file.exists():
        patch_dir = packet_dir / "patch"
        patch_dir.mkdir(exist_ok=True)
        dst_patch = patch_dir / "fix.patch"
        if patch_file.resolve() != dst_patch.resolve():
            shutil.copy2(patch_file, dst_patch)
        has_patch = True
        if verify_patch and target_repo and repro_cmd:
            patch_ver = verify_patch_red_to_green(
                target_repo=target_repo,
                patch_file=patch_file,
                repro_cmd=repro_cmd,
                repro_file=repro_file,
                repro_dest=repro_dest,
                red_expected_substring=red_expected_substring,
                regression_cmd=regression_cmd,
            )
            (patch_dir / "red_green.json").write_text(json.dumps(patch_ver.to_dict(), indent=2) + "\n")
            if patch_ver.red_excerpt:
                repro_dir = packet_dir / "repro"
                repro_dir.mkdir(exist_ok=True)
                (repro_dir / "repro_output.txt").write_text(
                    f"$ {' '.join(repro_cmd)}\n[exit {patch_ver.red_returncode}]\n\n{patch_ver.red_excerpt}\n"
                )
        elif patch_apply_check is not None:
            (patch_dir / "apply_check.json").write_text(json.dumps(patch_apply_check, indent=2) + "\n")

    observed_output = (
        (patch_ver.red_excerpt if patch_ver and patch_ver.red_excerpt else "")
        or finding.red_output_excerpt
        or ""
    )
    if len(observed_output) > 1400:
        observed_output = observed_output[-1400:]

    repro_cmd_shown = repro_cmd_display or (" ".join(repro_cmd) if repro_cmd else finding.reproducer_cmd)

    ctx = {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "target": finding.target,
        "commit": repo_info.get("head_commit") or finding.commit,
        "version_describe": repo_info.get("describe", ""),
        "location": finding.location,
        "severity": finding.severity,
        "cwe": cwe,
        "tier": tier,
        "bug_class": bug_class,
        "shared_class_group": shared_class_group,
        "preconditions": preconditions,
        "summary": summary or finding.notes or finding.title,
        "call_trace": call_trace,
        "root_cause": root_cause or finding.notes or f"Fault at `{finding.location}`.",
        "expected_behavior": expected_behavior,
        "fix_summary": fix_summary or "Enforce the invariant consistently across all affected paths.",
        "repro_filename": repro_filename,
        "repro_dest": repro_dest or "",
        "repro_cmd_display": repro_cmd_shown,
        "observed_output": observed_output,
        "cross_impl": cross_impl,
        "lean_check": lean_check.to_dict() if lean_check else None,
        "patch_verification": patch_ver.to_dict() if patch_ver else None,
        "patch_apply_check": patch_apply_check,
        "has_patch": has_patch,
        "requires_ai_disclosure": ch_info["requires_ai_disclosure"],
    }

    ghsa_md = _render_ghsa_markdown(ctx)
    vrp_md = _render_vrp_markdown(ctx)
    email_txt = _render_email_plaintext(ctx)
    channels_md = _render_channels_md(ch_info)

    slop_checks = {
        "REPORT_GHSA.md": lint_anti_slop(ghsa_md),
        "REPORT_VRP.md": lint_anti_slop(vrp_md),
        "REPORT_EMAIL.txt": lint_anti_slop(email_txt),
    }

    preflight_md = _render_preflight_md(
        finding=finding,
        repo_info=repo_info,
        ch_info=ch_info,
        slop_checks=slop_checks,
        lean_check=lean_check,
        patch_ver=patch_ver,
        falsified_overlap=falsified_overlap,
        preconditions=preconditions,
    )

    (packet_dir / "REPORT_GHSA.md").write_text(ghsa_md)
    (packet_dir / "REPORT_VRP.md").write_text(vrp_md)
    (packet_dir / "REPORT_EMAIL.txt").write_text(email_txt)
    (packet_dir / "CHANNELS.md").write_text(channels_md)
    (packet_dir / "PREFLIGHT.md").write_text(preflight_md)

    packet_meta = {
        "schema_version": "1.0",
        "local_only": True,
        "auto_submit": False,
        "finding": asdict(finding),
        "context": ctx,
        "tier": tier,
        "bug_class": bug_class,
        "shared_class_group": shared_class_group,
        "repo_info": repo_info,
        "channels": ch_info,
        "anti_slop": slop_checks,
        "anti_slop_passed": all(v["passed"] for v in slop_checks.values()),
        "lean_check": lean_check.to_dict() if lean_check else {"applicable": False, "verified": False},
        "patch_verification": patch_ver.to_dict() if patch_ver else None,
        "patch_apply_check": patch_apply_check,
        "falsified_overlap": falsified_overlap,
        "packet_dir": str(packet_dir),
    }
    (packet_dir / "packet.json").write_text(json.dumps(packet_meta, indent=2) + "\n")
    return packet_meta
