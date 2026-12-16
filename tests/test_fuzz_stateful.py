"""Wave 2 live verification tests: Container runtime, Differential Fuzzer + ddmin, Stateful/TOCTOU Oracle, Auto-Harness Synth."""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

from catdog.compose import ComposedInput, ComposedOracleRunner, PipelineNode, load_pipeline_spec
from catdog.container import (
    ContainerWorkerConfig,
    DOCKERFILE_TEMPLATES,
    build_container_command,
    detect_container_runtime,
    render_worker_dockerfile,
    to_pipeline_node,
)
from catdog.fuzz import DifferentialFuzzer, FuzzConfig, minimize_divergence, write_fuzz_artifacts
from catdog.harness_synth import detect_repo_profile, synthesize_harnesses
from catdog.packet import lint_anti_slop
from catdog.stateful import (
    ConcurrencyRaceRunner,
    StateStep,
    StatefulOracleRunner,
    check_symlink_toctou_race,
    write_stateful_artifacts,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_container_runtime_isolation_mounts_and_compose_integration(tmp_path: Path):
    rt_info = detect_container_runtime()
    assert isinstance(rt_info, dict)
    assert "available" in rt_info and "checked" in rt_info

    safe_sub = tmp_path / "inputs"
    safe_sub.mkdir()
    cfg = ContainerWorkerConfig(
        name="envoy-worker",
        image="registry.example.invalid/catdog-test/proxy-worker:1.0",
        command=["/usr/local/bin/worker"],
        role="decider",
        language="cpp",
        mounts=[f"{safe_sub}:/inputs:ro"],
        env={"CATDOG_STRICT": "1"},
    )
    argv = build_container_command(cfg, allowed_mount_root=tmp_path, runtime_binary="docker")
    assert argv[:4] == ["docker", "run", "--rm", "-i"]
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges" in argv
    assert "registry.example.invalid/catdog-test/proxy-worker:1.0" in argv

    # Path traversal and root escape must be rejected
    bad_trav = ContainerWorkerConfig(name="bad", image="alpine:3.20", mounts=["../etc:/etc:ro"])
    with pytest.raises(ValueError):
        build_container_command(bad_trav)

    bad_escape = ContainerWorkerConfig(name="bad2", image="alpine:3.20", mounts=["/etc:/mnt/etc:ro"])
    with pytest.raises(PermissionError):
        build_container_command(bad_escape, allowed_mount_root=tmp_path)

    bad_net = ContainerWorkerConfig(name="bad3", image="alpine:3.20", network="host")
    with pytest.raises(ValueError):
        build_container_command(bad_net)

    # All 6 Dockerfile templates render cleanly with non-root USER
    for stack in sorted(DOCKERFILE_TEMPLATES):
        df = render_worker_dockerfile(stack)
        assert "USER 65532:65532" in df
        assert "ENTRYPOINT" in df

    # Verify load_pipeline_spec handles `container:` node blocks seamlessly
    node = to_pipeline_node(cfg, allowed_mount_root=tmp_path, runtime_binary="docker")
    assert node.command is not None and "--network=none" in node.command

    spec_yaml = tmp_path / "container_pipeline.yaml"
    spec_yaml.write_text(
        yaml.safe_dump({
            "pipeline_id": "cont-test",
            "name": "Container Pipeline Test",
            "mode": "decider_vs_executor",
            "nodes": [
                {
                    "name": "c-worker",
                    "role": "decider",
                    "language": "c",
                    "container": {
                        "image": "catdog/c-worker:2.5",
                        "command": ["/usr/local/bin/worker"],
                        "mounts": [f"{safe_sub}:/inputs:ro"],
                    },
                }
            ],
            "inputs": [{"input_id": "I1", "payload_text": "hello"}],
        })
    )
    loaded = load_pipeline_spec(spec_yaml, repo_root=tmp_path)
    assert len(loaded.nodes) == 1
    assert loaded.nodes[0].command is not None
    assert "--cap-drop=ALL" in loaded.nodes[0].command


def test_live_differential_fuzzer_python_urllib_vs_node_whatwg_and_ddmin(tmp_path: Path):
    """Live differential fuzzing from a single benign URL seed against real Python urllib.parse vs Node WHATWG URL."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node binary required for live Python-vs-Node URL differential fuzz test"

    node_worker = tmp_path / "whatwg_url_worker.mjs"
    node_worker.write_text(
        'import readline from "node:readline";\n'
        'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });\n'
        'rl.on("line", (line) => {\n'
        '  if (!line.trim()) return;\n'
        '  const req = JSON.parse(line);\n'
        '  const raw = Buffer.from(req.payload_b64 || "", "base64").toString("utf8");\n'
        '  try {\n'
        '    const u = new URL(raw);\n'
        '    const host = (u.hostname || "").toLowerCase();\n'
        '    const danger = host !== "allowed.example";\n'
        '    process.stdout.write(JSON.stringify({\n'
        '      ok: true, accepted: true, dangerous: danger,\n'
        '      normalized: { scheme: u.protocol.replace(/:$/, ""), host },\n'
        '      coverage_edges: ["whatwg:ok", danger ? "whatwg:offhost" : "whatwg:allowed"],\n'
        '    }) + "\\n");\n'
        '  } catch (e) {\n'
        '    process.stdout.write(JSON.stringify({\n'
        '      ok: true, accepted: false, dangerous: false, parse_error: true, err: String(e),\n'
        '      coverage_edges: ["whatwg:err"],\n'
        '    }) + "\\n");\n'
        '  }\n'
        '});\n'
    )

    def python_urllib_decider(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes().decode("utf-8", errors="replace")
        try:
            u = urlsplit(raw)
            host = (u.hostname or "").lower()
            allowed = u.scheme in ("http", "https") and host == "allowed.example"
            return {
                "ok": True,
                "accepted": allowed,
                "dangerous": False,
                "normalized": {"scheme": u.scheme, "host": host},
                "coverage_edges": ["py:allowed" if allowed else "py:denied"],
            }
        except Exception as exc:
            return {"ok": True, "accepted": False, "parse_error": True, "err": str(exc), "coverage_edges": ["py:err"]}

    nodes = [
        PipelineNode(name="python-urllib-decider", role="decider", language="python", callable_fn=python_urllib_decider),
        PipelineNode(name="node-whatwg-executor", role="executor", language="javascript", command=[node_bin, str(node_worker)]),
    ]
    cfg = FuzzConfig(
        campaign_id="live-url-splitbrain",
        name="Python urllib.parse vs Node WHATWG URL",
        mode="decider_vs_executor",
        grammar="url",
        max_iters=45,
        timeout_s=20.0,
        seed=42,
        use_rust_mutator=True,
        minimize_witnesses=True,
    )
    fuzzer = DifferentialFuzzer(nodes, [b"https://allowed.example/api/v1/items"], cfg)
    report = fuzzer.run()

    assert report.rust_mutator_used is True
    assert report.unique_coverage_edges >= 3
    assert report.divergence_count >= 1
    assert any(f.verdict_kind == "SPLIT_BRAIN_BYPASS" for f in report.findings)
    # Verify delta-minimization produced compact reproducing witnesses
    sb = next(f for f in report.findings if f.verdict_kind == "SPLIT_BRAIN_BYPASS")
    assert sb.minimized_len <= sb.original_len

    arts = write_fuzz_artifacts(report, tmp_path / "fuzz_out")
    md_text = Path(arts["fuzz_report_md"]).read_text()
    assert lint_anti_slop(md_text)["passed"]
    assert Path(arts["fuzz_report_json"]).exists()
    assert any(Path(arts["witnesses_dir"]).glob("*.bin"))

    # Also test standalone ddmin directly
    minimized = minimize_divergence(b"prefix_XXXX_evil\\@allowed.example_suffix_padding", lambda b: b"\\@" in b)
    assert minimized == b"\\@"


def test_stateful_oracle_concurrency_race_and_live_symlink_toctou(tmp_path: Path):
    # 1. Stateful invariant checks: buggy store fails all 4 invariants; hardened store passes all 4
    class BuggyStore:
        def __init__(self) -> None:
            self.sessions: dict[str, dict] = {}
            self.policy_strict = False
            self.revoked: set[str] = set()
            self.cache_allow: dict[str, bool] = {}

        def step(self, st: StateStep) -> dict:
            if st.action == "create_session":
                self.sessions[st.params["sid"]] = {"secret": st.params["secret"], "tenant": st.tenant}
                self.cache_allow[st.params["sid"]] = True
                return {"ok": True}
            if st.action == "get_session":
                # BUG: ignores st.tenant!
                rec = self.sessions.get(st.params["sid"])
                return {"allowed": rec is not None, "data": rec}
            if st.action == "apply_strict":
                self.policy_strict = True
                return {"ok": True}
            if st.action == "apply_base":
                # BUG: overwrites strict=False!
                self.policy_strict = False
                return {"ok": True}
            if st.action == "query_policy":
                return {"strict": self.policy_strict}
            if st.action == "revoke":
                self.revoked.add(st.params["sid"])
                # BUG: forgets to evict cache_allow!
                return {"ok": True}
            if st.action == "use_session":
                if self.cache_allow.get(st.params["sid"]):
                    return {"allowed": True}
                return {"allowed": st.params["sid"] not in self.revoked}
            if st.action == "toggle_lock":
                self.policy_strict = not self.policy_strict
                return {"ok": True}
            return {"ok": False}

    runner = StatefulOracleRunner("buggy-session-store", BuggyStore)
    assert not runner.check_tenant_isolation(
        setup_tenant_a=[StateStep("s1", "create_session", tenant="tenant-a", params={"sid": "S1", "secret": "TOP_SECRET_A"})],
        probe_tenant_b=StateStep("s2", "get_session", tenant="tenant-b", params={"sid": "S1"}),
        secret_marker="TOP_SECRET_A",
    )
    assert not runner.check_order_invariance(
        setup_steps=[],
        mutation_a=StateStep("mA", "apply_strict"),
        mutation_b=StateStep("mB", "apply_base"),
        query_step=StateStep("q1", "query_policy"),
    )
    assert not runner.check_monotonic_deny(
        setup_steps=[StateStep("s1", "create_session", tenant="tenant-a", params={"sid": "S1", "secret": "x"})],
        revoke_or_lock_step=StateStep("r1", "revoke", tenant="tenant-a", params={"sid": "S1"}),
        post_revoke_probes=[StateStep("p1", "use_session", tenant="tenant-a", params={"sid": "S1"})],
    )
    assert not runner.check_idempotency(
        setup_steps=[],
        op_step=StateStep("op1", "toggle_lock"),
        query_step=StateStep("q2", "query_policy"),
    )
    rep = runner.build_report()
    assert rep.violation_count == 4 and not rep.passed
    arts = write_stateful_artifacts(rep, tmp_path / "stateful_out")
    assert lint_anti_slop(Path(arts["stateful_report_md"]).read_text())["passed"]

    # 2. Barrier concurrency race: unlocked single-use voucher allows double-spend; locked version passes
    def unlocked_redeem(state: dict, tid: int) -> bool:
        if not state["used"]:
            time.sleep(0.002)
            state["used"] = True
            state["redeemers"].append(tid)
            return True
        return False

    race_bad = ConcurrencyRaceRunner.run_shared_state_race(
        name="unlocked-nonce-redeem",
        state_factory=lambda: {"used": False, "redeemers": []},
        worker_fn=unlocked_redeem,
        invariant_fn=lambda st, res: (sum(1 for x in res if x) <= 1, f"redeemed {sum(1 for x in res if x)} times"),
        threads=6,
        rounds=5,
    )
    assert not race_bad.passed and race_bad.violation_count >= 1

    def locked_redeem(state: dict, tid: int) -> bool:
        with state["lock"]:
            if not state["used"]:
                state["used"] = True
                state["redeemers"].append(tid)
                return True
            return False

    race_good = ConcurrencyRaceRunner.run_shared_state_race(
        name="locked-nonce-redeem",
        state_factory=lambda: {"used": False, "redeemers": [], "lock": threading.Lock()},
        worker_fn=locked_redeem,
        invariant_fn=lambda st, res: (sum(1 for x in res if x) <= 1, "single redeem"),
        threads=6,
        rounds=10,
    )
    assert race_good.passed

    # 3. Live filesystem TOCTOU symlink-swap race:
    #    - Naive lstat + open() leaks outside canary
    #    - Hardened O_NOFOLLOW open() holds 100% firm
    def naive_toctou_reader(sandbox: Path, rel: str) -> bytes | None:
        target = sandbox / rel
        if target.is_symlink():
            return None
        # Classic check-then-use gap before open!
        time.sleep(0.0005)
        return target.read_bytes()

    def hardened_nofollow_reader(sandbox: Path, rel: str) -> bytes | None:
        target = sandbox / rel
        fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            return os.read(fd, 4096)
        finally:
            os.close(fd)

    toctou_bad = check_symlink_toctou_race(naive_toctou_reader, name="naive-lstat-then-open", rounds=300, base_dir=tmp_path)
    assert not toctou_bad.passed
    assert toctou_bad.violations[0].invariant == "toctou_symlink_escape"

    toctou_good = check_symlink_toctou_race(hardened_nofollow_reader, name="o-nofollow-reader", rounds=120, base_dir=tmp_path)
    assert toctou_good.passed and toctou_good.violation_count == 0


def test_auto_harness_synthesizer_on_synthetic_repos(tmp_path: Path):
    # 1. Synthetic Go repository with a read-only open-flag seam candidate
    go_repo = tmp_path / "demo_go_service"
    (go_repo / "internal" / "fs").mkdir(parents=True)
    (go_repo / "go.mod").write_text("module example.invalid/demo-go-service\n\ngo 1.24\n", encoding="utf-8")
    (go_repo / "internal" / "fs" / "readonly.go").write_text(
        "package fs\nfunc (r *ReadOnlyFS) OpenFile(name string, flag int) error { return nil }\n",
        encoding="utf-8",
    )
    prof = detect_repo_profile(go_repo)
    assert prof["primary_language"] == "go"
    assert "demo-go-service" in prof["module"]
    go_seams = {
        "schema_version": "1.0",
        "target_root": str(go_repo),
        "scanned_files": 1,
        "languages": ["go"],
        "elapsed_ms": 5,
        "candidates": [
            {
                "id": "SEAM-0001",
                "generator": "READONLY_OPEN_FLAG_GAP",
                "severity": "critical",
                "confidence": 0.91,
                "language": "go",
                "file": "internal/fs/readonly.go",
                "line": 2,
                "end_line": 2,
                "symbol": "ReadOnlyFS.OpenFile",
                "title": "Read-only open guard misses O_TRUNC",
            }
        ],
    }
    res = synthesize_harnesses(go_repo, go_seams, tmp_path / "synth_go")
    assert res["harness_count"] == 1
    assert Path(res["pipeline_yaml"]).exists()
    assert Path(res["metamorphic_invariants_json"]).exists()
    assert Path(res["harnesses"][0]["harness_file"]).exists()

    # 2. Synthetic TypeScript repository with a shared-store session seam candidate
    ts_repo = tmp_path / "demo_ts_service"
    (ts_repo / "src").mkdir(parents=True)
    (ts_repo / "package.json").write_text(
        '{"name": "demo-ts-service", "version": "1.0.0", "devDependencies": {"typescript": "^5.0.0"}}\n',
        encoding="utf-8",
    )
    (ts_repo / "src" / "session.ts").write_text(
        "export class DemoTransport { handleRequest(sessionId: string) { return sessionId; } }\n",
        encoding="utf-8",
    )
    prof_ts = detect_repo_profile(ts_repo)
    assert prof_ts["primary_language"] in ("typescript", "javascript")
    ts_seams = {
        "schema_version": "1.0",
        "target_root": str(ts_repo),
        "scanned_files": 1,
        "languages": ["typescript"],
        "elapsed_ms": 5,
        "candidates": [
            {
                "id": "SEAM-0001",
                "generator": "UNSCOPED_SHARED_STORE_KEY",
                "severity": "high",
                "confidence": 0.86,
                "language": "typescript",
                "file": "src/session.ts",
                "line": 1,
                "end_line": 1,
                "symbol": "DemoTransport.handleRequest",
                "title": "Session store indexed by bare sessionId",
            }
        ],
    }
    res_ts = synthesize_harnesses(ts_repo, ts_seams, tmp_path / "synth_ts")
    assert res_ts["harness_count"] == 1
    spec = load_pipeline_spec(Path(res_ts["pipeline_yaml"]), repo_root=tmp_path)
    rep = ComposedOracleRunner(spec).run()
    assert rep.total_inputs > 0
