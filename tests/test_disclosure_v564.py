from __future__ import annotations

import io
import json
import re
import subprocess
import urllib.error
from pathlib import Path
from unittest import mock

from catdog.cli import main as cli_main
from catdog.packet import (
    DISCLOSURE_POLICY_URL,
    PUBLIC_PR_OPT_IN_LINE,
    build_disclosure_packet,
    is_kyc_gated_channel,
    lint_anti_slop,
    render_public_pvr_ping,
    resolve_disclosure_channels,
    verify_patch_applies_and_tests,
)
from catdog.preflight import (
    build_vendor_bundles,
    check_github_pvr_enabled,
    route_no_kyc_lane,
    run_preflight,
)
from catdog.schema import VerifiedFinding
from catdog.tracker import (
    compute_action_list,
    load_tracker,
    render_action_list_markdown,
    render_opsec_ledger,
    seed_tracker_from_manifest,
    update_tracker_entry,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_pvr_probe_api_and_html_fallback_strictly_read_only() -> None:
    # 1. REST API 200 enabled=true
    with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b'{"enabled": true}')):
        res = check_github_pvr_enabled("example-org/repo-a", token="tok")
    assert res["checked"] is True
    assert res["pvr_enabled"] is True
    assert res["source"] == "github_rest_api"
    assert res["pvr_url"] == "https://github.com/example-org/repo-a/security/advisories/new"

    # 2. REST API 422 -> disabled
    err_422 = urllib.error.HTTPError(
        "https://api.github.com/repos/example-org/repo-b/private-vulnerability-reporting",
        422,
        "Unprocessable Entity",
        {},
        io.BytesIO(b'{"message": "Repository must be public and have private vulnerability reporting enabled"}'),
    )
    with mock.patch("urllib.request.urlopen", side_effect=err_422):
        res = check_github_pvr_enabled("example-org/repo-b", token="tok")
    assert res["checked"] is True
    assert res["pvr_enabled"] is False
    assert res["status"] == "disabled_api_422"

    # 3. REST API 403 -> HTML fallback: plain text "Report a vulnerability" without href must NOT false-positive
    err_403 = urllib.error.HTTPError(
        "https://api.github.com/repos/example-org/repo-c/private-vulnerability-reporting",
        403,
        "Forbidden",
        {},
        io.BytesIO(b"{}"),
    )
    html_no_btn = b"<html><body><p>Report a vulnerability via our website.</p></body></html>"
    with mock.patch("urllib.request.urlopen", side_effect=[err_403, _FakeHTTPResponse(html_no_btn)]):
        res = check_github_pvr_enabled("example-org/repo-c", token="")
    assert res["checked"] is True
    assert res["pvr_enabled"] is False
    assert res["source"] == "github_security_html"

    # 4. HTML fallback with actual href="/example-org/repo-d/security/advisories/new" -> True
    html_with_btn = b'<html><body><a href="/example-org/repo-d/security/advisories/new">Report a vulnerability</a></body></html>'
    with mock.patch("urllib.request.urlopen", side_effect=[err_403, _FakeHTTPResponse(html_with_btn)]):
        res = check_github_pvr_enabled("example-org/repo-d", token="")
    assert res["checked"] is True
    assert res["pvr_enabled"] is True
    assert res["pvr_url"] == "https://github.com/example-org/repo-d/security/advisories/new"


def test_no_kyc_four_lane_routing_and_kyc_skip_flag(tmp_path: Path) -> None:
    # Repo 1: PVR enabled -> GHSA-PVR (even if HackerOne also listed, kyc_skipped=True)
    r1 = tmp_path / "r1"
    r1.mkdir()
    (r1 / "SECURITY.md").write_text("Report via https://hackerone.com/demo or GitHub advisories.\n")
    ch1 = resolve_disclosure_channels("example-org/r1", repo_dir=r1)
    assert any(is_kyc_gated_channel(c) for c in ch1["channels"])
    route1 = route_no_kyc_lane("example-org/r1", ch1, pvr_probe={"checked": True, "pvr_enabled": True, "pvr_url": "https://github.com/example-org/r1/security/advisories/new"})
    assert route1["lane"] == "GHSA-PVR"
    assert route1["kyc_skipped"] is True

    # Repo 2: PVR disabled, has security@ email + Bugcrowd -> DIRECT-EMAIL with kyc_skipped=True
    r2 = tmp_path / "r2"
    r2.mkdir()
    (r2 / "SECURITY.md").write_text("Submit on https://bugcrowd.com/demo or email security@example.org.\n")
    ch2 = resolve_disclosure_channels("example-org/r2", repo_dir=r2)
    route2 = route_no_kyc_lane("example-org/r2", ch2, pvr_probe={"checked": True, "pvr_enabled": False})
    assert route2["lane"] == "DIRECT-EMAIL"
    assert route2["channel_url"] == "mailto:security@example.org"
    assert route2["kyc_skipped"] is True

    # Repo 3: PVR disabled, ONLY Huntr (KYC-gated) and no non-KYC email -> PUBLIC-PVR-PING with kyc_skipped=True
    r3 = tmp_path / "r3"
    r3.mkdir()
    (r3 / "SECURITY.md").write_text("Please submit vulnerabilities via https://huntr.com/bounties/disclose.\n")
    ch3 = resolve_disclosure_channels("example-org/r3", repo_dir=r3)
    route3 = route_no_kyc_lane("example-org/r3", ch3, pvr_probe={"checked": True, "pvr_enabled": False})
    assert route3["lane"] == "PUBLIC-PVR-PING"
    assert route3["channel_url"] == "https://github.com/example-org/r3/issues/new"
    assert route3["kyc_skipped"] is True

    # Repo 4: Multi-repo shared vulnerability class -> CERT-GHSL-BATCH
    route4 = route_no_kyc_lane("example-org/r4", ch3, pvr_probe={"checked": True, "pvr_enabled": False}, batch_eligible=True)
    assert route4["lane"] == "CERT-GHSL-BATCH"
    assert "cert.org" in route4["channel_url"]


def test_generic_public_pvr_ping_has_zero_leak_hints_and_zero_slop() -> None:
    ping = render_public_pvr_ping("example-org/widget-server")
    assert lint_anti_slop(ping)["passed"] is True
    assert DISCLOSURE_POLICY_URL in ping
    assert "example-org/widget-server" in ping
    assert "within 7 days" in ping
    # Must contain ZERO CWE, CVSS, severity, file-path, or bug-class leaks
    forbidden = ("cwe-", "cvss", "critical", "high severity", "sql", "ssrf", "traversal", "oauth", "auth", ".go", ".rs", ".py", ".ts")
    low = ping.lower()
    for tok in forbidden:
        assert tok not in low, f"public_pvr_ping leaked forbidden token {tok!r}"


def test_defensive_packet_patch_apply_check_bundle_and_tracker_opsec(tmp_path: Path) -> None:
    # Build a tiny local git repo to test defensive `verify_patch_applies_and_tests`
    repo_dir = tmp_path / "demo_repo"
    repo_dir.mkdir()
    (repo_dir / "SECURITY.md").write_text("Report bugs via https://huntr.dev/bounties/demo.\n")
    (repo_dir / "guard.py").write_text("def allow(is_admin: bool) -> bool:\n    return True\n")
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True)
    head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), capture_output=True, text=True, check=True).stdout.strip()

    patch_path = tmp_path / "fix.patch"
    patch_path.write_text(
        "diff --git a/guard.py b/guard.py\n"
        "--- a/guard.py\n"
        "+++ b/guard.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def allow(is_admin: bool) -> bool:\n"
        "-    return True\n"
        "+    return is_admin\n"
    )
    pa = verify_patch_applies_and_tests(
        repo_dir,
        patch_path,
        build_or_test_cmd=["python3", "-c", "import guard; assert guard.allow(False) is False and guard.allow(True) is True"],
    )
    assert pa["apply_check_passed"] is True
    assert pa["patch_applied"] is True
    assert pa["tests_passed"] is True

    runs_cohort = tmp_path / "runs" / "cohort_demo"
    finding = VerifiedFinding(
        finding_id="CD-TEST-01",
        target="example-org/demo-repo",
        commit=head_sha,
        title="Missing admin check in guard.allow",
        severity="critical",
        cvss_estimate=9.5,
        generator="surface_audit",
        location="guard.py:2",
        reproducer_cmd="",
        red_output_excerpt="",
        status="VERIFIED_SOURCE",
        notes="Returns True unconditionally.",
    )
    meta = build_disclosure_packet(
        finding=finding,
        out_root=runs_cohort / "packets",
        target_repo=repo_dir,
        cwe="CWE-863",
        tier="tier1",
        bug_class="Authz Bypass",
        summary="guard.allow returns True without inspecting is_admin.",
        call_trace="1. Entrypoint `guard.allow(is_admin)` (`guard.py:1`)\n2. Sink: unconditional `return True` (`guard.py:2`)",
        root_cause="guard.allow ignores the is_admin parameter.",
        fix_summary="Return is_admin directly.",
        patch_file=patch_path,
        verify_patch=False,
        patch_apply_check=pa,
    )
    assert meta["anti_slop_passed"] is True
    pdir = Path(meta["packet_dir"])
    ghsa = (pdir / "REPORT_GHSA.md").read_text()
    email = (pdir / "REPORT_EMAIL.txt").read_text()
    assert DISCLOSURE_POLICY_URL in ghsa and DISCLOSURE_POLICY_URL in email
    assert PUBLIC_PR_OPT_IN_LINE in ghsa and PUBLIC_PR_OPT_IN_LINE in email
    assert "Entrypoint-to-Sink Call Trace" in ghsa

    # Run preflight + bundle with mocked PVR=False -> should route to PUBLIC-PVR-PING with kyc_skipped=True
    pf = run_preflight(
        runs_cohort,
        check_upstream=False,
        pvr_probe_fn=lambda slug: {"repo": slug, "checked": True, "pvr_enabled": False, "status": "disabled_api_422", "pvr_url": ""},
    )
    assert pf["summary"]["invariant_fail_count"] == 0
    assert pf["summary"]["lane_counts"]["PUBLIC-PVR-PING"] == 1
    assert pf["summary"]["kyc_skipped_count"] == 1

    exports_dir = tmp_path / "exports_wave1"
    manifest = build_vendor_bundles(runs_cohort, exports_dir, min_cvss=8.0, preflight_report=pf)
    assert manifest["total_findings"] == 1
    f0 = manifest["findings"][0]
    assert f0["tier"] == "tier1"
    assert f0["lane"] == "PUBLIC-PVR-PING"
    assert f0["pvr_enabled"] is False
    assert f0["kyc_skipped"] is True
    assert f0["patch_apply_clean"] is True
    assert f0["upstream_tests_passed"] is True
    assert f0["repro_dir"] == ""
    assert Path(f0["public_pvr_ping_md"]).exists()
    assert Path(f0["patch_file"]).exists()

    # Seed local disclosure tracker & verify 7/30-day clocks + strict opsec aggregate ledger
    tracker_file = tmp_path / "runs" / "disclosure_tracker.json"
    rc_seed = cli_main(["tracker", "seed", "--manifest", str(exports_dir / "manifest.json"), "--wave", "wave1", "--file", str(tracker_file)])
    assert rc_seed == 0
    tdata = load_tracker(tracker_file)
    assert len(tdata["entries"]) == 1
    assert tdata["entries"][0]["status"] == "ready"

    # Transition to reported on 2026-12-01 -> ack_deadline=2026-12-08, fix_deadline=2026-12-31
    upd = update_tracker_entry(tracker_file, "CD-TEST-01", status="reported", reported_at="2026-12-01")
    assert upd["ack_deadline"] == "2026-12-08"
    assert upd["fix_deadline"] == "2026-12-31"

    # Opsec check while active: NO repo name, NO finding ID, NO bug class in public ledger!
    ledger_active = render_opsec_ledger(load_tracker(tracker_file))
    assert ledger_active["aggregates"]["active_disclosures"] == 1
    assert ledger_active["aggregates"]["verified_patches_supplied"] == 1
    assert ledger_active["aggregates"]["patched_and_published"] == 0
    assert ledger_active["published_rows"] == []
    blob_active = json.dumps(ledger_active)
    assert "example-org/demo-repo" not in blob_active
    assert "CD-TEST-01" not in blob_active
    assert "Authz Bypass" not in blob_active

    # Action list checks across Day-9 (ack overdue) and Day-31 (fix cap reached)
    acts_day9 = compute_action_list(load_tracker(tracker_file), today="2026-12-09")
    assert len(acts_day9["ack_overdue"]) == 1
    assert len(acts_day9["fix_cap_reached"]) == 0
    assert "Day-7 Ack Overdue" in render_action_list_markdown(acts_day9)

    acts_day31 = compute_action_list(load_tracker(tracker_file), today="2026-12-31")
    assert len(acts_day31["fix_cap_reached"]) == 1
    assert len(acts_day31["ready_to_publish"]) == 1

    # Once published on 2026-12-11 -> row appears and median_time_to_patch_days == 10.0
    update_tracker_entry(
        tracker_file,
        "CD-TEST-01",
        status="published",
        patched_at="2026-12-11",
        published_at="2026-12-11",
        cve_or_ghsa="GHSA-xxxx-yyyy-zzzz",
        fix_commit="abcdef123456",
    )
    ledger_pub = render_opsec_ledger(load_tracker(tracker_file))
    assert ledger_pub["aggregates"]["active_disclosures"] == 0
    assert ledger_pub["aggregates"]["patched_and_published"] == 1
    assert ledger_pub["aggregates"]["median_time_to_patch_days"] == 10.0
    assert len(ledger_pub["published_rows"]) == 1
    assert ledger_pub["published_rows"][0]["cve_or_ghsa"] == "GHSA-xxxx-yyyy-zzzz"


def test_public_disclosure_page_links_contrast_and_opsec() -> None:
    disc_html = (REPO_ROOT / "docs/disclosure.html").read_text(encoding="utf-8")
    idx_html = (REPO_ROOT / "docs/index.html").read_text(encoding="utf-8")
    docs_html = (REPO_ROOT / "docs/docs.html").read_text(encoding="utf-8")

    assert 'href="disclosure.html"' in idx_html
    assert 'href="disclosure.html"' in docs_html
    assert "7-Day Ack / 30-Day Fix" in disc_html
    assert "Strict No-KYC-to-Submit" in disc_html
    assert "GHSA-PVR" in disc_html
    assert "DIRECT-EMAIL" in disc_html
    assert "CERT-GHSL-BATCH" in disc_html
    assert "PUBLIC-PVR-PING" in disc_html
    assert "#8596AD" in disc_html and "#526075" in disc_html

    m = re.search(r'<script id="disclosureLedgerData" type="application/json">\s*(\{.*?\})\s*</script>', disc_html, re.DOTALL)
    assert m is not None
    ledger = json.loads(m.group(1))
    assert ledger["opsec_mode"] == "aggregate_only_while_active"
    assert ledger["published_rows"] == []
