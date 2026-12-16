from __future__ import annotations

import json
from pathlib import Path

from catdog.cli import main as cli_main
from catdog.packet import build_disclosure_packet
from catdog.preflight import (
    build_vendor_bundles,
    canonical_repo_slug,
    find_advisory_overlaps,
    render_preflight_markdown,
    run_preflight,
)
from catdog.schema import VerifiedFinding


def _make_sample_packet(runs_root: Path, cohort: str, fid: str, target: str, cvss: float) -> None:
    finding = VerifiedFinding(
        finding_id=fid,
        target=target,
        commit="deadbeef12345678",
        title=f"Authorization check skipped in {fid} handler",
        severity="critical" if cvss >= 8.0 else "high",
        cvss_estimate=cvss,
        generator="unit_test_generator",
        location="pkg/auth/handler.go:42",
        reproducer_cmd="go test ./pkg/auth -run TestSample",
        red_output_excerpt="FAIL: unauthorized caller accepted",
        status="RED_VERIFIED",
        notes="Local unit test finding.",
    )
    build_disclosure_packet(
        finding=finding,
        out_root=runs_root / cohort / "packets",
        cwe="CWE-863",
        summary=f"The {fid} handler omits the caller group check.",
        root_cause="Missing guard in `pkg/auth/handler.go:42`.",
        fix_summary="Add group membership validation before allowing access.",
        verify_patch=False,
    )


def test_canonical_repo_slug_and_advisory_overlap() -> None:
    assert canonical_repo_slug("example-org/auth-service") == "example-org/auth-service"
    assert canonical_repo_slug("example-org/std-lib (archive/zip, v1.0)") == "example-org/std-lib"
    overlaps = find_advisory_overlaps(
        "MFA enrollment bypass for already enrolled credential in server/auth/mfa.go",
        "server/auth/mfa.go:42",
        [
            {"ghsa_id": "GHSA-aaaa-1111", "cve_id": "CVE-2026-0001", "summary": "MFA enrollment credential bypass in auth"},
            {"ghsa_id": "GHSA-bbbb-2222", "cve_id": "CVE-2026-0002", "summary": "Unrelated CSS injection in login page"},
        ],
    )
    assert len(overlaps) == 1
    assert overlaps[0]["ghsa_id"] == "GHSA-aaaa-1111"


def test_preflight_and_vendor_bundle_local_only(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    _make_sample_packet(runs_root, "cohort_a", "CD-DEMO-01", "example-org/auth-service", 9.1)
    _make_sample_packet(runs_root, "cohort_b", "CD-DEMO-02", "example-org/auth-service", 8.4)
    _make_sample_packet(runs_root, "cohort_b", "CD-DEMO-03", "example-org/policy-lib", 7.2)

    pf = run_preflight(runs_root, check_upstream=False, min_cvss=8.0)
    assert pf["local_only"] is True
    assert pf["auto_submit"] is False
    assert pf["summary"]["total_packets"] == 2
    assert pf["summary"]["invariant_pass_count"] == 2
    assert pf["summary"]["invariant_fail_count"] == 0
    md = render_preflight_markdown(pf)
    assert "CD-DEMO-01" in md and "CD-DEMO-02" in md and "CD-DEMO-03" not in md

    exports = tmp_path / "exports"
    manifest = build_vendor_bundles(runs_root, exports, min_cvss=8.0, preflight_report=pf)
    assert manifest["local_only"] is True
    assert manifest["auto_submit"] is False
    assert manifest["vendor_count"] == 1
    assert manifest["total_findings"] == 2
    svc_index = exports / "example-org__auth-service" / "SUBMISSION_INDEX.md"
    assert svc_index.exists()
    assert (exports / "example-org__auth-service" / "CD-DEMO-01" / "REPORT_GHSA.md").exists()
    assert (exports / "MASTER_DISCLOSURE_INDEX.md").exists()

    # CLI smoke test (include-all brings in example-org/policy-lib)
    rc = cli_main(["bundle", "--runs", str(runs_root), "--out", str(tmp_path / "exports_all"), "--include-all"])
    assert rc == 0
    all_manifest = json.loads((tmp_path / "exports_all" / "manifest.json").read_text())
    assert all_manifest["vendor_count"] == 2
    assert all_manifest["total_findings"] == 3
    rc_pf = cli_main(["preflight", "--runs", str(runs_root), "--min-cvss", "8.0"])
    assert rc_pf == 0
