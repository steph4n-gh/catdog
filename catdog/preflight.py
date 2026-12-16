"""Local-by-default preflight verification and vendor-grouped disclosure bundle exporter.

Hard invariants:
- Read-only with respect to upstream targets. Never submits advisories, PRs, issues, or emails.
- Runs strictly offline/local by default; passing `--check-upstream` opts into read-only
  `git ls-remote` HEAD checks and read-only GET lookups of published GitHub security advisories
  for duplicate detection.
- All exported Markdown passes `lint_anti_slop` with 0 hits.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from catdog.packet import (
    DISCLOSURE_POLICY_URL,
    is_kyc_gated_channel,
    lint_anti_slop,
    render_public_pvr_ping,
)

ZERO_KYC_LANES = ("GHSA-PVR", "DIRECT-EMAIL", "CERT-GHSL-BATCH", "PUBLIC-PVR-PING")
CERT_VINCE_URL = "https://kb.cert.org/vince/"

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_STOPWORDS = {
    "with", "from", "that", "this", "when", "into", "over", "only", "does",
    "have", "been", "without", "allow", "allows", "bypass", "bypasses",
    "check", "checks", "token", "tokens", "request", "requests", "error",
    "valid", "invalid", "missing", "default", "using", "after", "before",
    "under", "through", "between", "against", "across", "during", "while",
    "return", "returns", "accepts", "accept", "reject", "rejects",
}


def canonical_repo_slug(target: str) -> str:
    """Extract canonical `owner/repo` slug when present, otherwise return cleaned target."""
    raw = target.strip()
    if _OWNER_REPO_RE.match(raw):
        return raw
    # Handle strings like "example-org/std-lib (archive/zip, v1.0)"
    first = raw.split()[0] if raw else ""
    if _OWNER_REPO_RE.match(first):
        return first
    return raw


def slug_to_dirname(repo_slug: str) -> str:
    """Filesystem-safe folder name for a vendor repository bundle."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", repo_slug.replace("/", "__")).strip("_")
    return cleaned or "misc"


def discover_packets(
    runs_root: Path,
    *,
    min_cvss: float = 0.0,
    cohorts_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Discover Stage 5 disclosure packets under `runs_root/*/packets/*/packet.json`
    or `runs_root/packets/*/packet.json` (when `runs_root` is a single cohort directory).
    """
    results: list[dict[str, Any]] = []
    if not runs_root.exists():
        return results
    seen_paths: set[Path] = set()
    candidates = list(runs_root.glob("*/packets/*/packet.json")) + list(runs_root.glob("packets/*/packet.json"))
    for pkt_json in sorted(candidates):
        resolved = pkt_json.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        try:
            meta = json.loads(pkt_json.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        finding = meta.get("finding") or {}
        cvss = float(finding.get("cvss_estimate") or 0.0)
        if cvss < min_cvss:
            continue
        cohort = pkt_json.parents[2].name
        if cohorts_filter and cohort.lower() not in {c.lower() for c in cohorts_filter}:
            continue
        results.append({
            "cohort": cohort,
            "packet_dir": pkt_json.parent.resolve(),
            "packet_json": resolved,
            "meta": meta,
            "finding_id": str(finding.get("finding_id") or pkt_json.parent.name),
            "target": str(finding.get("target") or "unknown"),
            "repo_slug": canonical_repo_slug(str(finding.get("target") or "unknown")),
            "cvss": cvss,
        })
    results.sort(key=lambda r: (-r["cvss"], r["finding_id"]))
    return results


def check_upstream_head(repo_slug: str, tested_commit: str, *, timeout: float = 12.0) -> dict[str, Any]:
    """Read-only `git ls-remote` HEAD lookup against GitHub to detect drift from tested commit."""
    if not _OWNER_REPO_RE.match(repo_slug):
        return {
            "repo": repo_slug,
            "checked": False,
            "status": "non_github_slug",
            "upstream_head": "",
            "matches_tested": None,
        }
    url = f"https://github.com/{repo_slug}.git"
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "ls-remote", url, "HEAD"],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "repo": repo_slug,
            "checked": False,
            "status": f"error:{type(exc).__name__}",
            "upstream_head": "",
            "matches_tested": None,
        }
    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            "repo": repo_slug,
            "checked": False,
            "status": f"ls_remote_exit_{proc.returncode}",
            "upstream_head": "",
            "matches_tested": None,
        }
    head_sha = proc.stdout.strip().splitlines()[0].split()[0]
    tc = (tested_commit or "").strip()
    matches = bool(tc) and (head_sha.startswith(tc) or tc.startswith(head_sha))
    return {
        "repo": repo_slug,
        "checked": True,
        "status": "exact_head" if matches else "upstream_moved",
        "upstream_head": head_sha,
        "tested_commit": tc,
        "matches_tested": matches,
    }


def fetch_published_advisories(repo_slug: str, *, timeout: float = 12.0) -> dict[str, Any]:
    """Read-only GET of recent published GitHub security advisories for duplicate screening."""
    if not _OWNER_REPO_RE.match(repo_slug):
        return {"repo": repo_slug, "checked": False, "status": "non_github_slug", "advisories": []}
    url = f"https://api.github.com/repos/{repo_slug}/security-advisories?per_page=30"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "catdog-local-preflight/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return {
            "repo": repo_slug,
            "checked": False,
            "status": f"http_{exc.code}",
            "advisories": [],
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {
            "repo": repo_slug,
            "checked": False,
            "status": f"error:{type(exc).__name__}",
            "advisories": [],
        }
    if not isinstance(data, list):
        return {"repo": repo_slug, "checked": False, "status": "unexpected_payload", "advisories": []}
    advisories = []
    for item in data:
        if not isinstance(item, dict):
            continue
        advisories.append({
            "ghsa_id": str(item.get("ghsa_id") or ""),
            "cve_id": str(item.get("cve_id") or ""),
            "severity": str(item.get("severity") or ""),
            "summary": str(item.get("summary") or ""),
            "published_at": str(item.get("published_at") or ""),
            "html_url": str(item.get("html_url") or ""),
        })
    return {
        "repo": repo_slug,
        "checked": True,
        "status": "ok",
        "advisories": advisories,
    }


def _tokens_for_match(text: str) -> set[str]:
    toks = {t.lower() for t in re.findall(r"[A-Za-z0-9_]{4,}", text or "")}
    return {t for t in toks if t not in _STOPWORDS and not t.isdigit()}


def find_advisory_overlaps(
    title: str, location: str, advisories: list[dict[str, Any]], *, min_shared_tokens: int = 3
) -> list[dict[str, Any]]:
    """Heuristic keyword overlap check between a local finding and published repo advisories."""
    local_tokens = _tokens_for_match(f"{title} {location}")
    if not local_tokens:
        return []
    overlaps: list[dict[str, Any]] = []
    for adv in advisories:
        adv_tokens = _tokens_for_match(adv.get("summary", ""))
        shared = sorted(local_tokens & adv_tokens)
        if len(shared) >= min_shared_tokens:
            overlaps.append({
                "ghsa_id": adv.get("ghsa_id", ""),
                "cve_id": adv.get("cve_id", ""),
                "summary": adv.get("summary", ""),
                "published_at": adv.get("published_at", ""),
                "shared_tokens": shared,
            })
    return overlaps


def _resolve_github_token() -> str | None:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        return token.strip()
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return None
    try:
        proc = subprocess.run(
            [gh_bin, "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def check_github_pvr_enabled(
    repo_slug: str,
    *,
    timeout: float = 12.0,
    token: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only probe checking whether GitHub Private Vulnerability Reporting is enabled.

    Never submits, creates, or mutates any GitHub resource (`auto_submit=False`).
    """
    if not _OWNER_REPO_RE.match(repo_slug):
        return {
            "repo": repo_slug,
            "checked": False,
            "pvr_enabled": None,
            "status": "non_github_slug",
            "source": "none",
            "pvr_url": "",
        }

    pvr_url = f"https://github.com/{repo_slug}/security/advisories/new"
    tok = token if token is not None else _resolve_github_token()
    api_url = f"https://api.github.com/repos/{repo_slug}/private-vulnerability-reporting"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "catdog-local-preflight/1.0",
    }
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    req = urllib.request.Request(api_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(payload, dict) and "enabled" in payload:
                enabled = bool(payload["enabled"])
                return {
                    "repo": repo_slug,
                    "checked": True,
                    "pvr_enabled": enabled,
                    "status": "enabled_api" if enabled else "disabled_api",
                    "source": "github_rest_api",
                    "pvr_url": pvr_url if enabled else "",
                }
    except urllib.error.HTTPError as exc:
        if exc.code == 422:
            # GitHub returns HTTP 422 on public repos when PVR is disabled.
            return {
                "repo": repo_slug,
                "checked": True,
                "pvr_enabled": False,
                "status": "disabled_api_422",
                "source": "github_rest_api",
                "pvr_url": "",
            }
    except (OSError, ValueError, urllib.error.URLError):
        pass

    # Fallback: read-only GET of /security checking specifically for href=".../security/advisories/new"
    sec_url = f"https://github.com/{repo_slug}/security"
    req_html = urllib.request.Request(
        sec_url,
        headers={"User-Agent": "catdog-local-preflight/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req_html, timeout=timeout) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            m = re.search(r'href="([^"]*/security/advisories/new)"', html)
            enabled = m is not None
            resolved_url = (
                (f"https://github.com{m.group(1)}" if m.group(1).startswith("/") else m.group(1))
                if m
                else ""
            )
            return {
                "repo": repo_slug,
                "checked": True,
                "pvr_enabled": enabled,
                "status": "enabled_html" if enabled else "disabled_html",
                "source": "github_security_html",
                "pvr_url": resolved_url,
            }
    except (OSError, urllib.error.URLError) as exc:
        return {
            "repo": repo_slug,
            "checked": False,
            "pvr_enabled": None,
            "status": f"error:{type(exc).__name__}",
            "source": "error",
            "pvr_url": "",
        }


def route_no_kyc_lane(
    repo_slug: str,
    channels_info: dict[str, Any] | None,
    *,
    pvr_probe: dict[str, Any] | None = None,
    batch_eligible: bool = False,
) -> dict[str, Any]:
    """Route a disclosure strictly across 4 zero-KYC lanes:
      1. GHSA-PVR         — GitHub Private Vulnerability Reporting enabled
      2. DIRECT-EMAIL     — repo's non-KYC security@ email when PVR is off
      3. CERT-GHSL-BATCH  — multi-repo shared vulnerability class eligible for CERT/CC or GHSL batch
      4. PUBLIC-PVR-PING  — generic zero-leak ping when PVR is off and no non-KYC contact exists

    Automatically skips any third-party VRP/bounty portal requiring KYC (`kyc_skipped: True`).
    """
    ch_list = list((channels_info or {}).get("channels") or [])
    skipped_kyc = [
        str(c.get("url_or_address") or "")
        for c in ch_list
        if is_kyc_gated_channel(c)
    ]
    kyc_skipped = len(skipped_kyc) > 0

    non_kyc_emails = [
        c for c in ch_list
        if c.get("kind") == "email" and not is_kyc_gated_channel(c) and c.get("url_or_address")
    ]
    explicit_ghsa = [
        c for c in ch_list
        if c.get("kind") == "ghsa" and "inferred" not in str(c.get("label") or "").lower()
    ]

    pvr_enabled: bool | None = None
    pvr_url = f"https://github.com/{repo_slug}/security/advisories/new" if _OWNER_REPO_RE.match(repo_slug) else ""
    if pvr_probe and pvr_probe.get("checked"):
        pvr_enabled = bool(pvr_probe.get("pvr_enabled"))
        if pvr_probe.get("pvr_url"):
            pvr_url = str(pvr_probe["pvr_url"])

    if batch_eligible:
        return {
            "lane": "CERT-GHSL-BATCH",
            "channel_url": CERT_VINCE_URL,
            "pvr_enabled": pvr_enabled,
            "kyc_skipped": kyc_skipped,
            "skipped_kyc_channels": skipped_kyc,
            "routing_reason": "Multi-repo shared vulnerability class routed to CERT/CC VINCE / GHSL batch.",
        }

    if pvr_enabled is True:
        return {
            "lane": "GHSA-PVR",
            "channel_url": pvr_url,
            "pvr_enabled": True,
            "kyc_skipped": kyc_skipped,
            "skipped_kyc_channels": skipped_kyc,
            "routing_reason": "Live read-only probe confirmed GitHub Private Vulnerability Reporting is enabled.",
        }

    if pvr_enabled is None and explicit_ghsa:
        return {
            "lane": "GHSA-PVR",
            "channel_url": str(explicit_ghsa[0]["url_or_address"]),
            "pvr_enabled": None,
            "kyc_skipped": kyc_skipped,
            "skipped_kyc_channels": skipped_kyc,
            "routing_reason": "Offline routing: SECURITY.md specifies GitHub Private Vulnerability Reporting.",
        }

    if non_kyc_emails:
        addr = str(non_kyc_emails[0]["url_or_address"])
        reason = (
            "GitHub PVR is disabled; routed to non-KYC direct security email."
            if pvr_enabled is False
            else "Routed to non-KYC direct security email from SECURITY.md."
        )
        return {
            "lane": "DIRECT-EMAIL",
            "channel_url": addr if addr.startswith("mailto:") else f"mailto:{addr}",
            "pvr_enabled": pvr_enabled,
            "kyc_skipped": kyc_skipped,
            "skipped_kyc_channels": skipped_kyc,
            "routing_reason": reason,
        }

    if pvr_enabled is None and _OWNER_REPO_RE.match(repo_slug) and not kyc_skipped:
        return {
            "lane": "GHSA-PVR",
            "channel_url": pvr_url,
            "pvr_enabled": None,
            "kyc_skipped": False,
            "skipped_kyc_channels": [],
            "routing_reason": "Offline default GitHub PVR route (run --check-upstream to verify live PVR status).",
        }

    issues_url = f"https://github.com/{repo_slug}/issues/new" if _OWNER_REPO_RE.match(repo_slug) else ""
    reason = (
        "GitHub PVR is disabled and only KYC-gated portal(s) were listed; emit generic zero-leak public PVR ping."
        if kyc_skipped
        else "GitHub PVR is disabled and no non-KYC private security contact exists; emit generic zero-leak public PVR ping."
    )
    return {
        "lane": "PUBLIC-PVR-PING",
        "channel_url": issues_url,
        "pvr_enabled": pvr_enabled,
        "kyc_skipped": kyc_skipped,
        "skipped_kyc_channels": skipped_kyc,
        "routing_reason": reason,
    }


def run_preflight(
    runs_root: Path,
    *,
    check_upstream: bool = False,
    min_cvss: float = 0.0,
    targets_filter: set[str] | None = None,
    cohorts_filter: set[str] | None = None,
    pvr_probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Audit all Stage 5 packets for local invariants, upstream HEAD freshness, PVR status,
    No-KYC 4-lane routing, and published advisory overlaps.
    """
    discovered = discover_packets(runs_root, min_cvss=min_cvss, cohorts_filter=cohorts_filter)
    if targets_filter:
        lowered = {t.lower() for t in targets_filter}
        discovered = [
            d for d in discovered
            if d["repo_slug"].lower() in lowered or d["target"].lower() in lowered
        ]

    # Identify multi-repo shared vulnerability class groups eligible for CERT-GHSL-BATCH
    shared_group_repos: dict[str, set[str]] = defaultdict(set)
    for d in discovered:
        grp = str(d["meta"].get("shared_class_group") or (d["meta"].get("context") or {}).get("shared_class_group") or "").strip()
        if grp:
            shared_group_repos[grp].add(d["repo_slug"])

    upstream_cache: dict[str, dict[str, Any]] = {}
    advisory_cache: dict[str, dict[str, Any]] = {}
    pvr_cache: dict[str, dict[str, Any]] = {}
    probe_pvr = pvr_probe_fn or check_github_pvr_enabled
    if check_upstream or pvr_probe_fn is not None:
        seen_repos: dict[str, str] = {}
        for d in discovered:
            slug = d["repo_slug"]
            if slug not in seen_repos:
                commit = (d["meta"].get("repo_info") or {}).get("head_commit") or (d["meta"].get("finding") or {}).get("commit", "")
                seen_repos[slug] = commit
        for slug, commit in sorted(seen_repos.items()):
            pvr_cache[slug] = probe_pvr(slug)
            if check_upstream:
                upstream_cache[slug] = check_upstream_head(slug, commit)
                advisory_cache[slug] = fetch_published_advisories(slug)

    packet_results: list[dict[str, Any]] = []
    issues_found: list[str] = []

    for d in discovered:
        meta = d["meta"]
        fid = d["finding_id"]
        slug = d["repo_slug"]
        pdir: Path = d["packet_dir"]
        finding = meta.get("finding") or {}
        ch_info = meta.get("channels") or {}
        rec = ch_info.get("recommended") or {}
        pv = meta.get("patch_verification") or {}
        pa = meta.get("patch_apply_check") or {}
        lc = meta.get("lean_check") or {}

        pkt_issues: list[str] = []
        if meta.get("local_only") is not True:
            pkt_issues.append("local_only is not True")
        if meta.get("auto_submit") is not False:
            pkt_issues.append("auto_submit is not False")
        if meta.get("anti_slop_passed") is not True:
            pkt_issues.append("anti_slop_passed is not True")
        if not rec or not rec.get("url_or_address"):
            pkt_issues.append("recommended disclosure channel missing")
        if meta.get("falsified_overlap"):
            pkt_issues.append(f"falsified_overlap={meta['falsified_overlap']}")
        for req_file in ("REPORT_GHSA.md", "REPORT_VRP.md", "REPORT_EMAIL.txt", "CHANNELS.md", "PREFLIGHT.md"):
            if not (pdir / req_file).exists():
                pkt_issues.append(f"missing {req_file}")
        if (pv.get("verified_red_to_green") or pa.get("apply_check_passed")) and not (pdir / "patch" / "fix.patch").exists():
            pkt_issues.append("patch verification present but patch/fix.patch missing")
        if lc.get("verified"):
            proof_dir = pdir / "proof"
            if not proof_dir.exists() or not any(proof_dir.glob("*.lean")):
                pkt_issues.append("lean_check verified but proof/*.lean missing")

        tested_commit = (meta.get("repo_info") or {}).get("head_commit") or finding.get("commit", "")
        up_info: dict[str, Any] | None = None
        overlaps: list[dict[str, Any]] = []
        if check_upstream and slug in upstream_cache:
            base_up = dict(upstream_cache[slug])
            if base_up.get("checked") and tested_commit:
                uh = base_up["upstream_head"]
                matches = uh.startswith(tested_commit) or tested_commit.startswith(uh)
                base_up["tested_commit"] = tested_commit
                base_up["matches_tested"] = matches
                base_up["status"] = "exact_head" if matches else "upstream_moved"
            up_info = base_up
            advs = (advisory_cache.get(slug) or {}).get("advisories") or []
            overlaps = find_advisory_overlaps(
                str(finding.get("title") or ""),
                str(finding.get("location") or ""),
                advs,
            )

        grp = str(meta.get("shared_class_group") or (meta.get("context") or {}).get("shared_class_group") or "").strip()
        batch_eligible = bool(grp and len(shared_group_repos.get(grp, set())) >= 2)
        routing = route_no_kyc_lane(
            slug,
            ch_info,
            pvr_probe=pvr_cache.get(slug),
            batch_eligible=batch_eligible,
        )

        for iss in pkt_issues:
            issues_found.append(f"{fid}: {iss}")

        packet_results.append({
            "finding_id": fid,
            "cohort": d["cohort"],
            "tier": str(meta.get("tier") or (meta.get("context") or {}).get("tier") or ""),
            "target": d["target"],
            "repo_slug": slug,
            "cvss": d["cvss"],
            "tested_commit": tested_commit[:12],
            "red_to_green": bool(pv.get("verified_red_to_green")),
            "regression_passed": bool(pv.get("regression_passed") or pa.get("tests_passed")),
            "patch_apply_clean": bool(pa.get("apply_check_passed") or pv.get("patch_applied")),
            "lean_verified": bool(lc.get("verified")),
            "recommended_channel": rec.get("url_or_address", ""),
            "recommended_kind": rec.get("kind", ""),
            "lane": routing["lane"],
            "channel_url": routing["channel_url"],
            "pvr_enabled": routing["pvr_enabled"],
            "kyc_skipped": routing["kyc_skipped"],
            "skipped_kyc_channels": routing["skipped_kyc_channels"],
            "routing_reason": routing["routing_reason"],
            "anti_slop_passed": bool(meta.get("anti_slop_passed")),
            "invariant_issues": pkt_issues,
            "upstream": up_info,
            "advisory_overlaps": overlaps,
            "packet_dir": str(pdir),
        })

    lane_counts = {lane: sum(1 for r in packet_results if r["lane"] == lane) for lane in ZERO_KYC_LANES}

    return {
        "schema_version": "1.1",
        "local_only": True,
        "auto_submit": False,
        "check_upstream": check_upstream,
        "min_cvss": min_cvss,
        "summary": {
            "total_packets": len(packet_results),
            "invariant_pass_count": sum(1 for r in packet_results if not r["invariant_issues"]),
            "invariant_fail_count": sum(1 for r in packet_results if r["invariant_issues"]),
            "red_to_green_count": sum(1 for r in packet_results if r["red_to_green"]),
            "patch_apply_clean_count": sum(1 for r in packet_results if r["patch_apply_clean"]),
            "regression_pass_count": sum(1 for r in packet_results if r["regression_passed"]),
            "lean_verified_count": sum(1 for r in packet_results if r["lean_verified"]),
            "kyc_skipped_count": sum(1 for r in packet_results if r["kyc_skipped"]),
            "lane_counts": lane_counts,
            "upstream_exact_head_count": sum(
                1 for r in packet_results if (r.get("upstream") or {}).get("status") == "exact_head"
            ),
            "upstream_moved_count": sum(
                1 for r in packet_results if (r.get("upstream") or {}).get("status") == "upstream_moved"
            ),
            "advisory_overlap_packets": sum(1 for r in packet_results if r["advisory_overlaps"]),
        },
        "upstream_by_repo": upstream_cache,
        "pvr_by_repo": pvr_cache,
        "advisories_by_repo": {
            k: {"checked": v["checked"], "status": v["status"], "count": len(v["advisories"])}
            for k, v in advisory_cache.items()
        },
        "issues_found": issues_found,
        "packets": packet_results,
    }


def render_preflight_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# CatDog Local Preflight Report",
        "",
        "> Local-only verification (`auto_submit=false`). No advisories or network writes performed.",
        "",
        f"- **Packets audited:** `{s['total_packets']}` (`min_cvss={report['min_cvss']}`)",
        f"- **Local safety & anti-slop invariants passed:** `{s['invariant_pass_count']}/{s['total_packets']}`",
        f"- **RED->GREEN verified patches:** `{s['red_to_green_count']}` (upstream regressions green: `{s['regression_pass_count']}`)",
        f"- **Lean 4 kernel-verified proofs:** `{s['lean_verified_count']}`",
    ]
    if report["check_upstream"]:
        lines.append(
            f"- **Upstream HEAD freshness:** `{s['upstream_exact_head_count']}` exact HEAD, "
            f"`{s['upstream_moved_count']}` behind upstream HEAD, "
            f"`{s['advisory_overlap_packets']}` packet(s) with public advisory keyword overlap"
        )
    lines.extend([
        f"- **No-KYC 4-lane routing:** "
        + ", ".join(f"`{k}`={v}" for k, v in (s.get("lane_counts") or {}).items())
        + f" (`kyc_skipped={s.get('kyc_skipped_count', 0)}`)",
        "",
        "| ID | CVSS | Repo | Tested | Upstream | Patch | Lane | KYC Skip | Overlaps | Status |",
        "| :--- | :---: | :--- | :--- | :--- | :---: | :--- | :---: | :---: | :--- |",
    ])
    for r in report["packets"]:
        up = r.get("upstream") or {}
        up_str = up.get("status", "skipped")
        if up_str == "upstream_moved":
            up_str = f"moved (`{up.get('upstream_head', '')[:7]}`)"
        elif up_str == "exact_head":
            up_str = "exact"
        if r["red_to_green"] and r["regression_passed"]:
            patch_str = "GREEN+reg"
        elif r["red_to_green"]:
            patch_str = "GREEN"
        elif r.get("patch_apply_clean") and r["regression_passed"]:
            patch_str = "APPLY+tests"
        elif r.get("patch_apply_clean"):
            patch_str = "APPLY"
        else:
            patch_str = "none"
        ov_str = ", ".join(o["ghsa_id"] for o in r["advisory_overlaps"]) or "0"
        st_str = "PASS" if not r["invariant_issues"] else f"FAIL ({len(r['invariant_issues'])})"
        lines.append(
            f"| `{r['finding_id']}` | {r['cvss']:.1f} | `{r['repo_slug']}` | `{r['tested_commit'][:7]}` | "
            f"{up_str} | {patch_str} | `{r.get('lane', r['recommended_kind'])}` | "
            f"{'yes' if r.get('kyc_skipped') else 'no'} | {ov_str} | **{st_str}** |"
        )
    if report["issues_found"]:
        lines.extend(["", "## Invariant Failures"])
        for iss in report["issues_found"]:
            lines.append(f"- {iss}")
    return "\n".join(lines).strip() + "\n"


def build_vendor_bundles(
    runs_root: Path,
    out_dir: Path,
    *,
    min_cvss: float = 0.0,
    include_all: bool = False,
    preflight_report: dict[str, Any] | None = None,
    cohorts_filter: set[str] | None = None,
    pvr_probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Group Stage 5 disclosure packets into clean per-vendor manual submission bundles
    routed strictly across the 4 zero-KYC lanes.

    Strictly local; never transmits or submits anything.
    """
    discovered = discover_packets(
        runs_root,
        min_cvss=0.0 if include_all else min_cvss,
        cohorts_filter=cohorts_filter,
    )
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    pf_by_id: dict[str, dict[str, Any]] = {}
    pvr_by_repo: dict[str, dict[str, Any]] = {}
    if preflight_report:
        for row in preflight_report.get("packets", []):
            pf_by_id[row["finding_id"]] = row
        pvr_by_repo = dict(preflight_report.get("pvr_by_repo") or {})

    shared_group_repos: dict[str, set[str]] = defaultdict(set)
    for d in discovered:
        grp = str(d["meta"].get("shared_class_group") or (d["meta"].get("context") or {}).get("shared_class_group") or "").strip()
        if grp:
            shared_group_repos[grp].add(d["repo_slug"])

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in discovered:
        grouped[d["repo_slug"]].append(d)

    repo_entries: list[dict[str, Any]] = []
    finding_entries: list[dict[str, Any]] = []
    tracker_seq = 0

    for slug in sorted(grouped.keys(), key=lambda s: (-max(x["cvss"] for x in grouped[s]), s)):
        items = sorted(grouped[slug], key=lambda x: (-x["cvss"], x["finding_id"]))
        vdir = out_dir / slug_to_dirname(slug)
        if vdir.exists():
            shutil.rmtree(vdir)
        vdir.mkdir(parents=True, exist_ok=True)

        first_ch = (items[0]["meta"].get("channels") or {})
        rec = first_ch.get("recommended") or {}
        all_ch = first_ch.get("channels") or []

        pvr_probe = pvr_by_repo.get(slug)
        if pvr_probe is None and pvr_probe_fn is not None:
            pvr_probe = pvr_probe_fn(slug)
            pvr_by_repo[slug] = pvr_probe

        first_grp = str(
            items[0]["meta"].get("shared_class_group")
            or (items[0]["meta"].get("context") or {}).get("shared_class_group")
            or ""
        ).strip()
        vendor_routing = route_no_kyc_lane(
            slug,
            first_ch,
            pvr_probe=pvr_probe,
            batch_eligible=bool(first_grp and len(shared_group_repos.get(first_grp, set())) >= 2),
        )

        ping_md_path = ""
        if vendor_routing["lane"] == "PUBLIC-PVR-PING":
            ping_md = render_public_pvr_ping(slug, policy_url=DISCLOSURE_POLICY_URL)
            ping_slop = lint_anti_slop(ping_md)
            if not ping_slop["passed"]:
                raise ValueError(f"Anti-slop lint failed on {slug} public_pvr_ping.md: {ping_slop['hits']}")
            ping_file = vdir / "public_pvr_ping.md"
            ping_file.write_text(ping_md, encoding="utf-8")
            ping_md_path = str(ping_file)

        idx_lines = [
            f"# Manual Disclosure Bundle — `{slug}`",
            "",
            "> Local-only export (`auto_submit=false`). Review `PREFLIGHT.md` before manual submission.",
            "",
            f"- **Zero-KYC lane:** `{vendor_routing['lane']}` (`kyc_skipped={vendor_routing['kyc_skipped']}`)",
            f"- **Dispatch channel:** `{vendor_routing['channel_url'] or rec.get('url_or_address', 'n/a')}`",
            f"- **GitHub PVR enabled:** `{vendor_routing['pvr_enabled']}`",
            f"- **Findings in bundle:** `{len(items)}` (max CVSS `{max(x['cvss'] for x in items):.1f}`)",
        ]
        if ping_md_path:
            idx_lines.append("- **Generic public PVR ping draft:** `public_pvr_ping.md` (zero subsystem/severity/bug-class hints)")
        if len(all_ch) > 1:
            alts = [
                f"`{c['url_or_address']}` (`{c['kind']}`{', kyc_skipped' if is_kyc_gated_channel(c) else ''})"
                for c in all_ch[1:]
            ]
            if alts:
                idx_lines.append(f"- **Alternate documented channels:** {', '.join(alts)}")
        idx_lines.extend([
            "",
            "| Order | Finding ID | Tier | CVSS | Patch | Upstream | Drafts | Summary |",
            "| :---: | :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
        ])

        bundled_ids: list[str] = []
        for order, item in enumerate(items, 1):
            tracker_seq += 1
            fid = item["finding_id"]
            src_dir: Path = item["packet_dir"]
            dst_dir = vdir / fid
            shutil.copytree(src_dir, dst_dir)
            bundled_ids.append(fid)

            meta = item["meta"]
            pv = meta.get("patch_verification") or {}
            pa = meta.get("patch_apply_check") or {}
            lc = meta.get("lean_check") or {}
            if pv.get("verified_red_to_green") and pv.get("regression_passed"):
                patch_tag = "RED->GREEN+reg"
            elif pv.get("verified_red_to_green"):
                patch_tag = "RED->GREEN"
            elif pa.get("apply_check_passed") and pa.get("tests_passed"):
                patch_tag = "APPLY+tests"
            elif pa.get("apply_check_passed"):
                patch_tag = "APPLY"
            else:
                patch_tag = "none"

            pf_row = pf_by_id.get(fid) or {}
            up_st = (pf_row.get("upstream") or {}).get("status", "local")
            tier = str(meta.get("tier") or (meta.get("context") or {}).get("tier") or "tier1")
            bug_class = str(meta.get("bug_class") or (meta.get("context") or {}).get("bug_class") or "")
            title = str((meta.get("finding") or {}).get("title") or "").replace("|", "\\|")
            idx_lines.append(
                f"| {order} | `{fid}` | `{tier}` | **{item['cvss']:.1f}** | {patch_tag} | {up_st} | "
                f"`{fid}/REPORT_GHSA.md` · `{fid}/REPORT_EMAIL.txt` | {title} |"
            )

            patch_dst = dst_dir / "patch" / "fix.patch"
            repro_dst = dst_dir / "repro"
            grp = str(meta.get("shared_class_group") or (meta.get("context") or {}).get("shared_class_group") or "").strip()
            item_routing = (
                route_no_kyc_lane(
                    slug,
                    meta.get("channels") or first_ch,
                    pvr_probe=pvr_probe,
                    batch_eligible=bool(grp and len(shared_group_repos.get(grp, set())) >= 2),
                )
                if grp != first_grp
                else vendor_routing
            )

            finding_entries.append({
                "tracker_id": f"CD-W1-{tracker_seq:03d}",
                "finding_id": fid,
                "repo_slug": slug,
                "tier": tier,
                "cvss": item["cvss"],
                "bug_class": bug_class,
                "lane": item_routing["lane"],
                "channel_url": item_routing["channel_url"],
                "pvr_enabled": item_routing["pvr_enabled"],
                "kyc_skipped": item_routing["kyc_skipped"],
                "patch_file": str(patch_dst) if patch_dst.exists() else "",
                "patch_apply_clean": bool(pa.get("apply_check_passed") or pv.get("patch_applied")),
                "upstream_tests_passed": pa.get("tests_passed") if pa else pv.get("regression_passed"),
                "red_to_green": bool(pv.get("verified_red_to_green")),
                "repro_dir": str(repro_dst) if repro_dst.exists() else "",
                "public_pvr_ping_md": ping_md_path,
                "report_ghsa_md": str(dst_dir / "REPORT_GHSA.md"),
                "report_email_txt": str(dst_dir / "REPORT_EMAIL.txt"),
                "packet_dir": str(dst_dir),
            })

        idx_md = "\n".join(idx_lines).strip() + "\n"
        slop = lint_anti_slop(idx_md)
        if not slop["passed"]:
            raise ValueError(f"Anti-slop lint failed on {slug} SUBMISSION_INDEX.md: {slop['hits']}")
        (vdir / "SUBMISSION_INDEX.md").write_text(idx_md)

        repo_entries.append({
            "repo_slug": slug,
            "bundle_dir": str(vdir),
            "index_md": str(vdir / "SUBMISSION_INDEX.md"),
            "finding_ids": bundled_ids,
            "count": len(bundled_ids),
            "max_cvss": max(x["cvss"] for x in items),
            "lane": vendor_routing["lane"],
            "channel_url": vendor_routing["channel_url"],
            "pvr_enabled": vendor_routing["pvr_enabled"],
            "kyc_skipped": vendor_routing["kyc_skipped"],
            "public_pvr_ping_md": ping_md_path,
            "red_to_green_count": sum(
                1 for x in items if (x["meta"].get("patch_verification") or {}).get("verified_red_to_green")
            ),
            "patch_apply_clean_count": sum(
                1 for x in items
                if (x["meta"].get("patch_apply_check") or {}).get("apply_check_passed")
                or (x["meta"].get("patch_verification") or {}).get("patch_applied")
            ),
            "lean_count": sum(
                1 for x in items if (x["meta"].get("lean_check") or {}).get("verified")
            ),
            "recommended_channel": vendor_routing["channel_url"] or rec.get("url_or_address", ""),
            "recommended_kind": rec.get("kind", ""),
        })

    master_lines = [
        "# CatDog Master Local Disclosure Index",
        "",
        "> Strictly local-only bundle directory (`auto_submit=false`). Zero network submissions performed.",
        "",
        f"- **Vendor bundles:** `{len(repo_entries)}`",
        f"- **Total findings exported:** `{sum(r['count'] for r in repo_entries)}` (`min_cvss={0.0 if include_all else min_cvss}`)",
        f"- **Verified clean patches:** `{sum(r['patch_apply_clean_count'] for r in repo_entries)}`",
        f"- **RED->GREEN patches:** `{sum(r['red_to_green_count'] for r in repo_entries)}`",
        f"- **Lean 4 kernel proofs:** `{sum(r['lean_count'] for r in repo_entries)}`",
        f"- **KYC portals skipped:** `{sum(1 for f in finding_entries if f['kyc_skipped'])}`",
        "",
        "| Vendor Repo | Findings | Max CVSS | Lane | PVR | KYC Skip | Dispatch Channel | Bundle Index |",
        "| :--- | :---: | :---: | :--- | :---: | :---: | :--- | :--- |",
    ]
    for r in repo_entries:
        pvr_s = "yes" if r["pvr_enabled"] is True else ("no" if r["pvr_enabled"] is False else "unchecked")
        master_lines.append(
            f"| `{r['repo_slug']}` | {r['count']} | **{r['max_cvss']:.1f}** | `{r['lane']}` | "
            f"{pvr_s} | {'yes' if r['kyc_skipped'] else 'no'} | `{r['channel_url']}` | "
            f"`{Path(r['bundle_dir']).name}/SUBMISSION_INDEX.md` |"
        )
    master_md = "\n".join(master_lines).strip() + "\n"
    master_slop = lint_anti_slop(master_md)
    if not master_slop["passed"]:
        raise ValueError(f"Anti-slop lint failed on MASTER_DISCLOSURE_INDEX.md: {master_slop['hits']}")
    (out_dir / "MASTER_DISCLOSURE_INDEX.md").write_text(master_md)

    lane_counts = {lane: sum(1 for f in finding_entries if f["lane"] == lane) for lane in ZERO_KYC_LANES}
    manifest = {
        "schema_version": "1.1",
        "local_only": True,
        "auto_submit": False,
        "policy_url": DISCLOSURE_POLICY_URL,
        "min_cvss": 0.0 if include_all else min_cvss,
        "vendor_count": len(repo_entries),
        "total_findings": sum(r["count"] for r in repo_entries),
        "lane_counts": lane_counts,
        "anti_slop_passed": True,
        "master_index_md": str(out_dir / "MASTER_DISCLOSURE_INDEX.md"),
        "vendors": repo_entries,
        "findings": finding_entries,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest
