"""Unit tests for CatDog Composed Pipeline Oracle (`catdog/compose.py`) and CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from catdog.cli import main as cli_main
from catdog.compose import (
    BUILTIN_CORPORA,
    ComposedInput,
    ComposedOracleRunner,
    PipelineNode,
    PipelineSpec,
    render_composed_html,
    render_composed_markdown,
    write_composed_artifacts,
)
from catdog.packet import KNOWN_CHANNELS, lint_anti_slop, resolve_disclosure_channels


def test_decider_vs_executor_detects_bypass_and_projection_split(tmp_path: Path) -> None:
    def decider(inp: ComposedInput) -> dict:
        data = json.loads(inp.raw_bytes().decode("utf-8"))
        # Naive decider inspects only first occurrence (simulated via meta) or exact key
        if inp.input_id == "CASE-BYPASS":
            return {"accepted": True, "normalized": {"privileged": False}}
        if inp.input_id == "CASE-PROJ":
            return {"accepted": True, "normalized": {"role": "viewer"}}
        return {"accepted": False}

    def executor(inp: ComposedInput) -> dict:
        if inp.input_id == "CASE-BYPASS":
            return {"accepted": True, "dangerous": True, "normalized": {"privileged": True}}
        if inp.input_id == "CASE-PROJ":
            return {"accepted": True, "dangerous": False, "normalized": {"role": "admin"}}
        return {"accepted": False}

    spec = PipelineSpec(
        pipeline_id="unit-decider-exec",
        name="Unit Decider vs Executor",
        mode="decider_vs_executor",
        nodes=[
            PipelineNode(name="gate", role="decider", repo_slug="org/gate", callable_fn=decider),
            PipelineNode(name="runtime", role="executor", repo_slug="org/runtime", callable_fn=executor),
        ],
        inputs=[
            ComposedInput.from_bytes("CASE-BYPASS", "json", "Bypass", b'{"privileged":false,"privileged":true}'),
            ComposedInput.from_bytes("CASE-PROJ", "json", "Projection split", b'{"role":"viewer","Role":"admin"}'),
            ComposedInput.from_bytes("CASE-REJECT", "json", "Consensus reject", b'{"privileged":true}'),
        ],
    )
    report = ComposedOracleRunner(spec).run()
    assert report.total_inputs == 3
    assert report.divergence_count == 2
    by_id = {r.input_id: r for r in report.rows}
    assert by_id["CASE-BYPASS"].verdict_kind == "SPLIT_BRAIN_BYPASS"
    assert by_id["CASE-PROJ"].verdict_kind == "SEMANTIC_PROJECTION_SPLIT"
    assert by_id["CASE-REJECT"].verdict_kind == "CONSENSUS_REJECT"

    md = render_composed_markdown(report)
    assert lint_anti_slop(md)["passed"]
    html_out = render_composed_html(report)
    assert "CASE-BYPASS" in html_out

    arts = write_composed_artifacts(report, tmp_path / "out", ledger_dir=tmp_path / "ledger", record_consensus_as_falsified=True)
    assert Path(arts["composed_matrix_json"]).exists()
    assert Path(arts["composed_report_md"]).exists()
    assert Path(arts["composed_dashboard_html"]).exists()
    falsified = json.loads((tmp_path / "ledger" / "falsified.json").read_text())
    assert len(falsified) == 1
    assert falsified[0]["candidate_id"] == "CASE-REJECT"


def test_n_way_peer_and_metamorphic_self() -> None:
    peer_spec = PipelineSpec(
        pipeline_id="unit-peer",
        name="Unit N-Way Peer",
        mode="n_way_peer",
        nodes=[
            PipelineNode(name="sdk-a", role="peer", callable_fn=lambda inp: {"accepted": True, "normalized": "a"}),
            PipelineNode(name="sdk-b", role="peer", callable_fn=lambda inp: {"accepted": False}),
            PipelineNode(name="sdk-c", role="peer", callable_fn=lambda inp: {"accepted": False}),
        ],
        inputs=[ComposedInput.from_bytes("P1", "origin", "Origin split", b"http://localhost.evil.test")],
    )
    peer_rep = ComposedOracleRunner(peer_spec).run()
    assert peer_rep.divergence_count == 1
    assert peer_rep.rows[0].verdict_kind == "PEER_SEMANTIC_SPLIT"

    meta_spec = PipelineSpec(
        pipeline_id="unit-meta",
        name="Unit Metamorphic",
        mode="metamorphic_self",
        nodes=[
            PipelineNode(name="direct", role="reference", callable_fn=lambda inp: {"accepted": False}),
            PipelineNode(name="cached", role="variant", callable_fn=lambda inp: {"accepted": True}),
        ],
        inputs=[ComposedInput.from_bytes("M1", "acl", "Fail-open cache", b"secret/prod")],
    )
    meta_rep = ComposedOracleRunner(meta_spec).run()
    assert meta_rep.divergence_count == 1
    assert meta_rep.rows[0].verdict_kind == "METAMORPHIC_VIOLATION"
    assert "FAIL-OPEN" in meta_rep.rows[0].reason


def test_persistent_ndjson_cli_compose_and_builtin_corpora(tmp_path: Path) -> None:
    # All 5 built-in corpora must generate non-empty valid ComposedInput lists
    assert set(BUILTIN_CORPORA.keys()) == {"oci_tar", "serialization", "wasi_path", "mcp_protocol", "acme_ct"}
    for name, gen in BUILTIN_CORPORA.items():
        items = gen()
        assert len(items) >= 8, f"corpus {name} too small"
        assert all(i.raw_bytes() for i in items)

    # Create two tiny persistent NDJSON adapter scripts and run via `catdog compose` CLI
    decider_py = tmp_path / "decider.py"
    decider_py.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    print(json.dumps({'accepted': True, 'normalized': {'saw': req['input_id']}}), flush=True)\n"
    )
    executor_py = tmp_path / "executor.py"
    executor_py.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    danger = req['input_id'] == 'OCI-TAR-DUP-ENTRY'\n"
        "    print(json.dumps({'accepted': True, 'dangerous': danger, 'normalized': {'saw': req['input_id']}}), flush=True)\n"
    )

    spec_file = tmp_path / "pipeline.json"
    spec_file.write_text(
        json.dumps(
            {
                "pipeline_id": "cli-test-oci",
                "name": "CLI Test OCI Pipeline",
                "mode": "decider_vs_executor",
                "corpus": "oci_tar",
                "nodes": [
                    {"name": "scanner", "role": "decider", "language": "python", "command": [sys.executable, str(decider_py)]},
                    {"name": "unpacker", "role": "executor", "language": "python", "command": [sys.executable, str(executor_py)]},
                ],
            }
        )
    )
    out_dir = tmp_path / "compose_out"
    rc = cli_main(["compose", str(spec_file), "--out-dir", str(out_dir), "--fail-on-divergence"])
    assert rc == 2
    matrix = json.loads((out_dir / "composed_matrix.json").read_text())
    assert matrix["divergence_count"] == 1
    assert (out_dir / "COMPOSED_REPORT.md").exists()
    assert (out_dir / "composed_dashboard.html").exists()


def test_disclosure_channels_no_hardcoded_third_party_directory_and_security_md_parsing(tmp_path: Path) -> None:
    assert KNOWN_CHANNELS == {}, "Public package must not ship hardcoded third-party target directories"
    repo = tmp_path / "sample"
    repo.mkdir()
    (repo / "SECURITY.md").write_text(
        "Report security bugs to security@example.org or "
        "https://github.com/example-org/sample/security/advisories/new.\n",
        encoding="utf-8",
    )
    info = resolve_disclosure_channels("example-org/sample", repo_dir=repo)
    assert info["recommended"]["kind"] == "ghsa"
    assert any(c["kind"] == "email" and c["url_or_address"] == "security@example.org" for c in info["channels"])

    inferred = resolve_disclosure_channels("example-org/other")
    assert inferred["recommended"]["url_or_address"] == "https://github.com/example-org/other/security/advisories/new"
