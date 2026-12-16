"""Core test suite for CatDog Python engine, Z3 seam solver, NDJSON bus, metamorphic oracles, and CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from catdog.bus import DifferentialBus
from catdog.cli import main as cli_main
from catdog.falsifier import EvidenceLedger
from catdog.metamorphic import (
    call_rust_mutator,
    run_canonical_roundtrip_oracle,
    run_composition_monotonicity_oracle,
    run_cut_and_paste_oracle,
    run_order_invariance_oracle,
    shrink_bytes,
    shrink_json_dict,
)
from catdog.report import render_html_dashboard, render_markdown_report
from catdog.schema import AdapterSpec, FalsifiedCandidate, ProbeSpec, SeamCandidate, SeamReport, VerifiedFinding, Z3Obligation
from catdog.z3_seams import enrich_seam_report, solve_bound_alias

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_z3_split_predicate_dead_zone_and_alias():
    ob_dead = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=["has_v1_sth", "is_v2"],
        branch_a="has_v1_sth",
        branch_b="not is_v2",
        note="versioned mode dispatch dead zone",
    )
    ob_safe = Z3Obligation(
        kind="split_predicate_dead_zone",
        vars=["is_v2"],
        branch_a="is_v2",
        branch_b="not is_v2",
        note="exact complement",
    )
    report = SeamReport(
        schema_version="1.0",
        target_root="/tmp/repo",
        scanned_files=1,
        languages=["go"],
        elapsed_ms=5,
        candidates=[
            SeamCandidate(
                id="SEAM-0001",
                generator="split_predicate",
                severity="high",
                confidence=0.80,
                language="go",
                file="tlog.go",
                line=119,
                end_line=150,
                symbol="VerifyTlogEntry",
                title="split predicate",
                z3_obligations=[ob_dead, ob_safe],
            )
        ],
    )
    enrich_seam_report(report)
    assert ob_dead.z3_status == "SAT_DEAD_ZONE"
    assert ob_dead.witness == {"has_v1_sth": False, "is_v2": True}
    assert ob_safe.z3_status == "UNSAT_SAFE"

    # BN254 prime alias check (Num2Bits(254) admits x + p < 2^254)
    bn254_p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    alias = solve_bound_alias(254, bn254_p)
    assert alias["status"] == "SAT_ALIAS"
    assert alias["alias"] < (1 << 254)


def test_differential_bus_consensus_split_and_crash_recovery(tmp_path: Path):
    mock_strict = tmp_path / "strict.py"
    mock_strict.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req['op'] == 'info':\n"
        "        print(json.dumps({'ok': True, 'adapter_id': 'strict', 'version': '1.0'}), flush=True)\n"
        "    elif req.get('payload') == 'valid':\n"
        "        print(json.dumps({'ok': True, 'accepted': True}), flush=True)\n"
        "    else:\n"
        "        print(json.dumps({'ok': True, 'accepted': False, 'err': 'rejected'}), flush=True)\n"
    )
    mock_buggy = tmp_path / "buggy.py"
    mock_buggy.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req['op'] == 'info':\n"
        "        print(json.dumps({'ok': True, 'adapter_id': 'buggy', 'version': '1.0'}), flush=True)\n"
        "    elif req.get('payload') == 'crash_me':\n"
        "        sys.exit(139)\n"
        "    elif req.get('payload') in ('valid', 'smuggled'):\n"
        "        print(json.dumps({'ok': True, 'accepted': True}), flush=True)\n"
        "    else:\n"
        "        print(json.dumps({'ok': True, 'accepted': False, 'err': 'rejected'}), flush=True)\n"
    )

    specs = [
        AdapterSpec("strict", "python", [sys.executable, str(mock_strict)]),
        AdapterSpec("buggy", "python", [sys.executable, str(mock_buggy)]),
    ]
    probes = [
        ProbeSpec("P1", "C1", "valid baseline", "spec", "check", "ACCEPT", "info", {"payload": "valid"}),
        ProbeSpec("P2", "C1", "smuggled trailing bytes", "spec", "check", "REJECT", "high", {"payload": "smuggled"}),
        ProbeSpec("P3", "C1", "crash trigger", "spec", "check", "REJECT", "critical", {"payload": "crash_me"}),
        ProbeSpec("P4", "C1", "after crash recovery", "spec", "check", "ACCEPT", "info", {"payload": "valid"}),
    ]
    bus = DifferentialBus(specs, root_dir=tmp_path, timeout=5.0)
    report = bus.run_suite("mock", probes)
    by_id = {r.probe_id: r for r in report.rows}
    assert by_id["P1"].verdict == "CONSENSUS_ACCEPT"
    assert by_id["P2"].verdict == "SPLIT_DIVERGENCE"
    assert by_id["P2"].accepting == ["buggy"]
    assert by_id["P2"].rejecting == ["strict"]
    assert by_id["P3"].verdict == "CRASH_OR_PANIC"
    assert by_id["P3"].crashed == ["buggy"]
    assert by_id["P4"].verdict == "CONSENSUS_ACCEPT"  # Proves auto-restart!
    assert report.pairwise_splits["strict"]["buggy"] == 1


def test_metamorphic_oracles_and_shrinker():
    # Cut-and-paste oracle detects unbound sub-proof
    res = run_cut_and_paste_oracle(
        "LAW-1",
        "mock-lib",
        lambda r: r["cert_ok"] and r["key_ok"],  # forgot cert_id == key_id!
        {"cert_ok": True, "key_ok": True, "cert_id": 1, "key_id": 1},
        {"cert_ok": True, "key_ok": True, "cert_id": 2, "key_id": 2},
        {"cert_ok": True, "key_ok": True, "cert_id": 1, "key_id": 2},
    )
    assert not res.passed

    # Order invariance detects merge order bug
    r_ord = run_order_invariance_oracle("LAW-2", "mock-lib", lambda r: r["order"][0], {"order": ["strict", "base"]}, {"order": ["base", "strict"]})
    assert not r_ord.passed

    # Composition monotonicity detects ControlGroup erasure
    r_mono = run_composition_monotonicity_oracle("LAW-3", "mock-lib", lambda r: r["has_cg"], {"has_cg": True}, {"has_cg": False})
    assert not r_mono.passed

    # Canonical roundtrip detects malleability
    r_can = run_canonical_roundtrip_oracle("LAW-4", "mock-lib", lambda _: True, {"x": 1}, {"x": 2})
    assert not r_can.passed

    # Delta shrinker shrinks payload to minimal failing substring
    shrunk = shrink_bytes(b"aaaa_BOOM_bbbbbbbb", lambda b: b"BOOM" in b)
    assert shrunk == b"BOOM"
    shrunk_d = shrink_json_dict({"op": "v", "a": 1, "trigger": True, "b": 2}, lambda d: bool(d.get("trigger")))
    assert shrunk_d == {"op": "v", "trigger": True}


def test_rust_mutator_bridge_and_cli_scan_report(tmp_path: Path):
    mutated, note = call_rust_mutator("json", "dup_key_last", b'{"origin":"https://example.com"}', repo_root=REPO_ROOT)
    assert b"__catdog_evil__" in mutated
    assert note

    seams_out = tmp_path / "seams.json"
    rc = cli_main(["scan", str(REPO_ROOT / "fixtures" / "calibration"), "--include-tests", "--out", str(seams_out)])
    assert rc == 0
    seams = json.loads(seams_out.read_text())
    assert len(seams["candidates"]) >= 7
    # Confirm Z3 enriched the split_predicate candidate
    split = next(c for c in seams["candidates"] if c["generator"] == "split_predicate")
    assert split["z3_obligations"][0]["z3_status"] == "SAT_DEAD_ZONE"

    # Evidence ledger & report rendering
    ledger = EvidenceLedger(tmp_path / "ledger")
    ledger.record_verified(
        VerifiedFinding(
            finding_id="CD-001",
            target="mock",
            commit="deadbeef",
            title="Test Verified Finding",
            severity="critical",
            cvss_estimate=9.3,
            generator="unbound_subproof",
            location="a.go:42",
            reproducer_cmd="go test ./...",
            red_output_excerpt="FAIL",
        )
    )
    ledger.record_falsified(FalsifiedCandidate("FC-001", "mock", "deadbeef", "FP", "lib enforces it"))
    assert ledger.summary()["verified_count"] == 1
    assert ledger.summary()["falsified_count"] == 1

    md = render_markdown_report("Test Report", seam_reports=[seams], verified=[f.__dict__ for f in ledger.load_verified()])
    html_doc = render_html_dashboard("Test Report", seam_reports=[seams], verified=[f.__dict__ for f in ledger.load_verified()])
    assert "CD-001" in md
    assert "<!doctype html>" in html_doc
