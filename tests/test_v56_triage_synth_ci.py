"""Sprint 3C tests: Doc-intent threat-model triage filter, framework-aware runnable `catdog synth`,
and fast prebuilt binary CI installer (`scripts/install-catdog.sh` + `catdog init --write-workflow`).
"""

from __future__ import annotations

import base64
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import yaml

from catdog.cli import main as cli_main
from catdog.falsifier import _detect_documented_non_guarantee, triage_seams
from catdog.harness_synth import detect_repo_profile, synthesize_harnesses
from catdog.live_oracle import ALL_LIVE_LAWS, run_live_metamorphic_suite
from catdog.packet import lint_anti_slop

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_doc_intent_non_guarantee_filter_and_triage_seams(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg" / "fs"
    pkg.mkdir(parents=True)

    # 1. Go dirFS with explicit threat-model non-guarantee GoDoc -> MUST be demoted with citation
    dirfs_go = pkg / "dirfs.go"
    dirfs_go.write_text(
        "package fs\n"
        "\n"
        "// dirFS exposes a host directory directly.\n"
        "// Note: escaping the directory via relative path lookups like ../../ is allowed.\n"
        "type dirFS string\n"
        "\n"
        "func (d dirFS) OpenFile(name string, flag int) error {\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. Go readOnlyFS with explicit security boundary promise -> MUST NOT be demoted
    rofs_go = pkg / "readonlyfs.go"
    rofs_go.write_text(
        "package fs\n"
        "\n"
        "// readOnlyFS wraps a filesystem so only read operations are permitted.\n"
        "func (r *readOnlyFS) OpenFile(name string, flag int) error {\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # 3. Go confinedFS promising to reject traversal -> MUST NOT be falsely demoted
    confined_go = pkg / "confinedfs.go"
    confined_go.write_text(
        "package fs\n"
        "\n"
        "// confinedFS rejects traversal and prevents escaping the directory via relative path lookups like ../../.\n"
        "func (c *confinedFS) OpenFile(name string, flag int) error {\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # 4. Sibling fsconfig.go documenting a non-guarantee for hostFS -> MUST demote hostfs.go
    (pkg / "fsconfig.go").write_text(
        "package fs\n"
        "\n"
        "// WithHostMount configures hostFS directly; it is not jailed and not a security boundary.\n"
        "func WithHostMount(dir string) {}\n",
        encoding="utf-8",
    )
    hostfs_go = pkg / "hostfs.go"
    hostfs_go.write_text(
        "package fs\n"
        "\n"
        "func (h *hostFS) OpenFile(name string, flag int) error {\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # 5. Python docstring non-guarantee disclaimer -> MUST be demoted
    storage_py = tmp_path / "storage.py"
    storage_py.write_text(
        "def open_relative(base_dir: str, rel_path: str):\n"
        '    """Open a file under base_dir.\n'
        "\n"
        "    Caller is responsible for validating path confinement.\n"
        '    """\n'
        "    return f'{base_dir}/{rel_path}'\n",
        encoding="utf-8",
    )

    # Direct helper checks
    hit_dir, reason_dir = _detect_documented_non_guarantee(dirfs_go, 7, "dirFS.OpenFile", tmp_path)
    assert hit_dir is True
    assert "pkg/fs/dirfs.go:4" in reason_dir
    assert "escaping the directory" in reason_dir.lower()

    hit_ro, reason_ro = _detect_documented_non_guarantee(rofs_go, 4, "readOnlyFS.OpenFile", tmp_path)
    assert hit_ro is False
    assert reason_ro == ""

    hit_conf, reason_conf = _detect_documented_non_guarantee(confined_go, 4, "confinedFS.OpenFile", tmp_path)
    assert hit_conf is False
    assert reason_conf == ""

    hit_host, reason_host = _detect_documented_non_guarantee(hostfs_go, 3, "hostFS.OpenFile", tmp_path)
    assert hit_host is True
    assert "pkg/fs/fsconfig.go:3" in reason_host

    hit_py, reason_py = _detect_documented_non_guarantee(storage_py, 6, "open_relative", tmp_path)
    assert hit_py is True
    assert "storage.py:4" in reason_py
    assert "caller is responsible for" in reason_py.lower()

    # Out-of-bounds line number past EOF must return (False, "") without IndexError or unrelated comment matching
    hit_eof, reason_eof = _detect_documented_non_guarantee(storage_py, 9999, "open_relative", tmp_path)
    assert hit_eof is False
    assert reason_eof == ""

    # End-to-end triage_seams ranking & demotion checks
    seams_report = {
        "schema_version": "1.0",
        "target_root": str(tmp_path),
        "candidates": [
            {
                "id": "SEAM-DIRFS",
                "generator": "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
                "severity": "critical",
                "confidence": 0.90,
                "language": "go",
                "file": "pkg/fs/dirfs.go",
                "line": 7,
                "symbol": "dirFS.OpenFile",
                "title": "Unconfined host open in dirFS",
            },
            {
                "id": "SEAM-ROFS",
                "generator": "READONLY_OPEN_FLAG_GAP",
                "severity": "critical",
                "confidence": 0.90,
                "language": "go",
                "file": "pkg/fs/readonlyfs.go",
                "line": 4,
                "symbol": "readOnlyFS.OpenFile",
                "title": "Read-only wrapper misses O_TRUNC",
            },
            {
                "id": "SEAM-CONFINED",
                "generator": "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
                "severity": "high",
                "confidence": 0.85,
                "language": "go",
                "file": "pkg/fs/confinedfs.go",
                "line": 4,
                "symbol": "confinedFS.OpenFile",
                "title": "Confined filesystem traversal check",
            },
            {
                "id": "SEAM-PY",
                "generator": "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
                "severity": "high",
                "confidence": 0.88,
                "language": "python",
                "file": "storage.py",
                "line": 6,
                "symbol": "open_relative",
                "title": "Unconfined path join",
            },
        ],
    }

    triaged = triage_seams(seams_report, tmp_path, top_n=10)
    active_ids = {c["id"] for c in triaged["shortlist"]}
    demoted_by_id = {c["id"]: c for c in triaged["demoted"]}

    assert "SEAM-ROFS" in active_ids
    assert "SEAM-CONFINED" in active_ids
    assert "SEAM-DIRFS" not in active_ids
    assert "SEAM-PY" not in active_ids

    assert "documented_non_guarantee" in demoted_by_id["SEAM-DIRFS"]["triage_flags"]
    assert any("pkg/fs/dirfs.go:4" in r for r in demoted_by_id["SEAM-DIRFS"]["demote_reasons"])
    assert demoted_by_id["SEAM-DIRFS"]["triage_score"] < next(
        c["triage_score"] for c in triaged["shortlist"] if c["id"] == "SEAM-ROFS"
    )

    assert "documented_non_guarantee" in demoted_by_id["SEAM-PY"]["triage_flags"]
    assert any("storage.py:4" in r for r in demoted_by_id["SEAM-PY"]["demote_reasons"])


def test_framework_aware_synth_and_live_python_asgi_harness(tmp_path: Path) -> None:
    # 1. Synthetic FastAPI repo -> detect framework, synthesize runnable harness, execute live over stdin/stdout
    py_repo = tmp_path / "fastapi_demo"
    py_repo.mkdir()
    (py_repo / "pyproject.toml").write_text(
        '[project]\nname = "fastapi-demo"\ndependencies = ["fastapi>=0.115.0"]\n',
        encoding="utf-8",
    )
    (py_repo / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/admin')\n"
        "def admin_panel():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    prof_py = detect_repo_profile(py_repo)
    assert prof_py["primary_language"] == "python"
    assert "fastapi" in prof_py["frameworks"]

    py_seams = {
        "schema_version": "1.0",
        "target_root": str(py_repo),
        "candidates": [
            {
                "id": "SEAM-PY-01",
                "generator": "PRE_CANON_GATE_POST_CANON_SINK",
                "severity": "critical",
                "confidence": 0.92,
                "language": "python",
                "file": "main.py",
                "line": 4,
                "symbol": "admin_panel",
                "title": "Pre-canonicalized route gate",
            }
        ],
    }
    py_out = tmp_path / "synth_fastapi"
    res_py = synthesize_harnesses(py_repo, py_seams, py_out)
    assert res_py["harness_count"] == 1
    harness_py = Path(res_py["harnesses"][0]["harness_file"])
    assert harness_py.name == "harness_1_fastapi.py"
    assert harness_py.exists()

    readme_py = Path(res_py["harness_readme_md"])
    assert readme_py.exists()
    readme_text = readme_py.read_text(encoding="utf-8")
    assert lint_anti_slop(readme_text)["passed"]
    assert "catdog live-check" in readme_text
    assert "catdog verify" in readme_text
    assert "catdog compose" in readme_text

    # Execute synthesized Python FastAPI harness live over stdin/stdout (both compose & live-check requests!)
    compose_raw = b"GET /health HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    compose_bad = b"GET /public/../admin HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    ndjson_reqs = "\n".join(
        json.dumps(r)
        for r in [
            {"op": "info"},
            {"op": "eval", "input_id": "C-OK", "category": "http", "payload_b64": base64.b64encode(compose_raw).decode("ascii"), "meta": {}},
            {"op": "eval", "input_id": "C-BAD", "category": "http", "payload_b64": base64.b64encode(compose_bad).decode("ascii"), "meta": {}},
            {"op": "live_check", "law": "FIRST_VS_LAST_DUPLICATE_KEY", "headers": [["content-length", "0"], ["content-length", "42"]]},
            {"op": "live_check", "law": "CANONICAL_ROUNDTRIP_PATH_URL", "path": "/public/../admin"},
            {"op": "live_check", "law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY", "content_length": -1, "limit": 1024},
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, str(harness_py)],
        input=ndjson_reqs,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(responses) == 6
    assert responses[0]["ok"] is True and responses[0]["framework"] == "fastapi"
    assert responses[1]["ok"] is True and responses[1]["accepted"] is True and responses[1]["normalized"]["framework"] == "fastapi"
    assert responses[2]["ok"] is True and responses[2]["accepted"] is False
    assert responses[3]["ok"] is True and responses[3]["accepted"] is False
    assert responses[4]["ok"] is True and responses[4]["accepted"] is False
    assert responses[5]["ok"] is True and responses[5]["accepted"] is False

    # Also prove real live ASGI 3.0 bridging works via CATDOG_APP_SPEC + CATDOG_TARGET_REPO (pure stdlib ASGI app)
    asgi_dir = tmp_path / "asgi_bridge_app"
    asgi_dir.mkdir()
    (asgi_dir / "mock_asgi.py").write_text(
        "async def app(scope, receive, send):\n"
        "    raw = scope.get('raw_path', b'/').decode('latin-1')\n"
        "    status = 403 if ('admin' in raw or '..' in raw) else 200\n"
        "    await send({'type': 'http.response.start', 'status': status, 'headers': [(b'content-type', b'text/plain')]})\n"
        "    await send({'type': 'http.response.body', 'body': b'ok'})\n",
        encoding="utf-8",
    )
    bridge_env = os.environ.copy()
    bridge_env["CATDOG_TARGET_REPO"] = str(asgi_dir)
    bridge_env["CATDOG_APP_SPEC"] = "mock_asgi:app"
    bridge_in = (
        json.dumps({"op": "info"}) + "\n"
        + json.dumps({"op": "live_check", "law": "CANONICAL_ROUNDTRIP_PATH_URL", "path": "/health"}) + "\n"
        + json.dumps({"op": "live_check", "law": "CANONICAL_ROUNDTRIP_PATH_URL", "path": "/admin"}) + "\n"
    )
    bridge_proc = subprocess.run(
        [sys.executable, str(harness_py)],
        input=bridge_in,
        env=bridge_env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=True,
    )
    b_resps = [json.loads(line) for line in bridge_proc.stdout.strip().splitlines()]
    assert b_resps[0]["bridge_mode"] == "asgi"
    assert b_resps[1]["accepted"] is True and b_resps[1]["status_code"] == 200
    assert b_resps[2]["accepted"] is False and b_resps[2]["status_code"] == 403

    # Verify full `run_live_metamorphic_suite` succeeds cleanly against the synthesized harness
    live_rep = run_live_metamorphic_suite(
        target_cmd=shlex.join([sys.executable, str(harness_py)]),
        repo_root=REPO_ROOT,
    )
    assert live_rep.laws_run == len(ALL_LIVE_LAWS)
    assert live_rep.failed_count == 0
    assert live_rep.passed_count == len(ALL_LIVE_LAWS)

    # 2. Synthetic Express repo
    node_repo = tmp_path / "express_demo"
    node_repo.mkdir()
    (node_repo / "package.json").write_text(
        json.dumps({"name": "express-demo", "dependencies": {"express": "^4.19.0"}}),
        encoding="utf-8",
    )
    prof_node = detect_repo_profile(node_repo)
    assert "express" in prof_node["frameworks"]
    res_node = synthesize_harnesses(node_repo, {"schema_version": "1.0", "candidates": []}, tmp_path / "synth_express")
    h_node = Path(res_node["harnesses"][0]["harness_file"])
    assert h_node.name == "harness_1_express.mjs"
    node_src = h_node.read_text(encoding="utf-8")
    assert "node:http" in node_src and "supertest" in node_src and "express-demo" in node_src
    assert lint_anti_slop(Path(res_node["harness_readme_md"]).read_text(encoding="utf-8"))["passed"]

    # 3. Synthetic Go chi repo
    go_repo = tmp_path / "chi_demo"
    go_repo.mkdir()
    (go_repo / "go.mod").write_text(
        "module example.invalid/chi-demo\n\ngo 1.24\n\nrequire github.com/go-chi/chi/v5 v5.1.0\n",
        encoding="utf-8",
    )
    prof_go = detect_repo_profile(go_repo)
    assert prof_go["primary_language"] == "go"
    assert "chi" in prof_go["frameworks"]
    res_go = synthesize_harnesses(go_repo, {"schema_version": "1.0", "candidates": []}, tmp_path / "synth_chi")
    h_go = Path(res_go["harnesses"][0]["harness_file"])
    assert h_go.name == "harness_1_chi.go"
    go_src = h_go.read_text(encoding="utf-8")
    assert "httptest.NewRecorder()" in go_src and "chi.NewRouter()" in go_src and "example.invalid/chi-demo" in go_src
    assert lint_anti_slop(Path(res_go["harness_readme_md"]).read_text(encoding="utf-8"))["passed"]

    # 4. Synthetic Rust axum repo
    rs_repo = tmp_path / "axum_demo"
    rs_repo.mkdir()
    (rs_repo / "Cargo.toml").write_text(
        '[package]\nname = "axum-demo"\nversion = "0.1.0"\n\n[dependencies]\naxum = "0.7"\n',
        encoding="utf-8",
    )
    prof_rs = detect_repo_profile(rs_repo)
    assert prof_rs["primary_language"] == "rust"
    assert "axum" in prof_rs["frameworks"]
    res_rs = synthesize_harnesses(rs_repo, {"schema_version": "1.0", "candidates": []}, tmp_path / "synth_axum")
    h_rs = Path(res_rs["harnesses"][0]["harness_file"])
    assert h_rs.name == "harness_1_axum.rs"
    rs_src = h_rs.read_text(encoding="utf-8")
    assert "tower::ServiceExt" in rs_src and "axum::" in rs_src and "axum_demo" in rs_src
    assert lint_anti_slop(Path(res_rs["harness_readme_md"]).read_text(encoding="utf-8"))["passed"]


def test_install_script_dry_run_and_init_write_workflow(tmp_path: Path) -> None:
    script = REPO_ROOT / "scripts" / "install-catdog.sh"
    assert script.exists()
    script_text = script.read_text(encoding="utf-8")
    assert "set -euo pipefail" in script_text
    assert "sha256sum -c" in script_text
    assert "shasum -a 256 -c" in script_text
    assert "cargo install" in script_text
    assert "--locked" in script_text
    assert "catdog-cartographer" in script_text
    assert "catdog-mutators" in script_text

    # Verify --dry-run target mapping and release URL generation without network calls
    for os_name, arch_name, expected_target in (
        ("Linux", "x86_64", "linux-x86_64"),
        ("Darwin", "arm64", "macos-arm64"),
        ("Darwin", "x86_64", "macos-x86_64"),
    ):
        proc = subprocess.run(
            ["bash", str(script), "--dry-run", "--os", os_name, "--arch", arch_name],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=True,
        )
        kv = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines() if "=" in line)
        assert kv["mode"] == "prebuilt"
        assert kv["version"] == "v5.6.3"
        assert kv["target"] == expected_target
        assert kv["archive_url"] == f"https://github.com/steph4n-gh/catdog/releases/download/v5.6.3/catdog-{expected_target}.tar.gz"
        assert kv["checksum_url"] == f"https://github.com/steph4n-gh/catdog/releases/download/v5.6.3/catdog-{expected_target}.tar.gz.sha256"

    proc_src = subprocess.run(
        ["bash", str(script), "--dry-run", "--from-source", "--os", "Linux", "--arch", "x86_64"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    kv_src = dict(line.split("=", 1) for line in proc_src.stdout.strip().splitlines() if "=" in line)
    assert kv_src["mode"] == "from-source"

    # Verify `catdog init --write-workflow` emits valid YAML with v5.6.3 prebuilt + SHA-256 + cargo fallback
    proj = tmp_path / "sample_web_stack"
    proj.mkdir()
    (proj / "pyproject.toml").write_text('[project]\nname = "sample-api"\ndependencies = ["fastapi"]\n', encoding="utf-8")

    out_dir = tmp_path / "init_out"
    rc = cli_main(["init", str(proj), "--out-dir", str(out_dir), "--write-workflow"])
    assert rc == 0

    stack_doc = yaml.safe_load((out_dir / "catdog-stack.yaml").read_text(encoding="utf-8"))
    assert stack_doc["project_root"] == "."

    wf_path = out_dir / ".github" / "workflows" / "catdog-ci.yml"
    assert wf_path.exists()
    wf_text = wf_path.read_text(encoding="utf-8")
    wf_doc = yaml.safe_load(wf_text)
    assert isinstance(wf_doc, dict)
    assert "catdog-ci" in wf_doc["jobs"]

    assert "https://github.com/steph4n-gh/catdog" in wf_text
    assert "v5.6.3" in wf_text
    assert "catdog-linux-x86_64.tar.gz" in wf_text
    assert ".sha256" in wf_text
    assert "sha256sum -c" in wf_text
    assert "cargo install" in wf_text
    assert "--locked" in wf_text
    assert "github.event.pull_request.base.sha || 'HEAD~1'" in wf_text
    assert "github.event.pull_request.head.repo.full_name == github.repository" in wf_text
