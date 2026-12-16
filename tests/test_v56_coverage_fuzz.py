"""Tests for v5.6.0 coverage- and behavioral-guided fuzzing, multi-op chains, and persistent corpus."""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from catdog import coverage_fuzz as cov_mod
from catdog.compose import ComposedInput, NodeVerdict, PipelineNode
from catdog.coverage_fuzz import (
    PythonCoverageTracer,
    chain_rust_mutations,
    extract_behavioral_features,
    load_corpus_dir,
    save_seed_to_corpus,
    wrap_callable_with_coverage,
)
from catdog.fuzz import DifferentialFuzzer, FuzzConfig, write_fuzz_artifacts
from catdog.packet import lint_anti_slop

REPO_ROOT = Path(__file__).resolve().parent.parent


def _multi_branch_classifier(raw: bytes) -> str:
    """Multi-branch Python target used to verify line/branch edge tracing."""
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return "empty"
    if text.startswith("http://") or text.startswith("https://"):
        parsed = urlsplit(text)
        if parsed.username:
            return "url:userinfo"
        if "\\" in text:
            return "url:backslash"
        return "url:plain"
    if text.startswith("{") and text.endswith("}"):
        if '"admin"' in text:
            return "json:admin"
        return "json:plain"
    total = 0
    for ch in text[:8]:
        if ch.isdigit():
            total += 1
    return f"other:{total}"


def test_python_coverage_tracer_branches_fallback_and_cleanup():
    before_trace = sys.gettrace()
    tracer = PythonCoverageTracer()

    res1, edges1 = tracer.trace_callable(_multi_branch_classifier, b"https://allowed.example/a")
    res2, edges2 = tracer.trace_callable(_multi_branch_classifier, b"https://user@allowed.example/a")
    res3, edges3 = tracer.trace_callable(_multi_branch_classifier, b'{"role":"admin"}')
    res4, edges4 = tracer.trace_callable(_multi_branch_classifier, b"abc123")

    assert res1 == "url:plain"
    assert res2 == "url:userinfo"
    assert res3 == "json:admin"
    assert res4 == "other:3"

    for edges in (edges1, edges2, edges3, edges4):
        assert len(edges) > 0
        assert all(e.startswith("pyedge:") for e in edges)

    # Distinct branches must produce strictly distinct edge sets
    assert set(edges2) - set(edges1)
    assert set(edges3) - set(edges1)
    assert set(edges4) - set(edges3)

    # Hooks must be cleaned up reliably
    assert sys.gettrace() is before_trace
    if hasattr(sys, "monitoring"):
        for tid in range(6):
            assert sys.monitoring.get_tool(tid) != "catdog_coverage_fuzz"

    # Exceptions inside traced target must still clean up hooks
    def _boom() -> None:
        raise RuntimeError("expected test boom")

    with pytest.raises(RuntimeError, match="expected test boom"):
        tracer.trace_callable(_boom)
    assert sys.gettrace() is before_trace
    if hasattr(sys, "monitoring"):
        for tid in range(6):
            assert sys.monitoring.get_tool(tid) != "catdog_coverage_fuzz"

    # sys.settrace fallback produces identical edge hashes and restores sys.gettrace
    fallback_tracer = PythonCoverageTracer(prefer_monitoring=False)
    fb_res, fb_edges = fallback_tracer.trace_callable(_multi_branch_classifier, b'{"role":"admin"}')
    assert fallback_tracer.last_backend == "sys.settrace"
    assert fb_res == res3
    assert fb_edges == edges3
    assert sys.gettrace() is before_trace

    # Explicit include_files filter restricts tracing strictly to listed files
    other_filter_tracer = PythonCoverageTracer(include_files=["nonexistent_target_file.py"])
    _, filtered_edges = other_filter_tracer.trace_callable(_multi_branch_classifier, b"abc123")
    assert filtered_edges == []

    # wrap_callable_with_coverage merges with existing coverage_edges without mutating source dict
    shared_verdict = {"ok": True, "accepted": True, "coverage_edges": ["custom:edge"]}

    def _node_fn(inp: ComposedInput) -> dict:
        _ = _multi_branch_classifier(inp.raw_bytes())
        return shared_verdict

    wrapped = wrap_callable_with_coverage(_node_fn)
    assert wrap_callable_with_coverage(wrapped) is wrapped  # idempotent
    out = wrapped(ComposedInput.from_bytes("I1", "url", "t", b"https://allowed.example/x"))
    assert "custom:edge" in out["coverage_edges"]
    assert any(e.startswith("pyedge:") for e in out["coverage_edges"])
    assert shared_verdict["coverage_edges"] == ["custom:edge"]


def test_coverage_guided_fuzzing_discovers_deep_multi_branch_divergence(tmp_path: Path):
    """Multi-branch JSON/policy pair with zero manual coverage_edges reaches deep split-brain bypass."""

    def _has_role_anomaly(raw: bytes) -> bool:
        if raw.count(b'"role"') >= 2:
            return True
        if b"\\u0072ole" in raw:
            return True
        if b"__catdog_evil__" in raw:
            return True
        if b'"admin"' in raw:
            return True
        return False

    def _has_envelope_anomaly(raw: bytes) -> bool:
        stripped = raw.rstrip(b" \t\r\n")
        if b"\x00" in raw or b"\\u0000" in raw:
            return True
        if stripped and not stripped.endswith(b"}"):
            return True
        if raw[:1] in (b" ", b"\t", b"\r", b"\n"):
            return True
        return False

    def strict_decider(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes()
        # Branch 1: envelope check
        if not raw.lstrip().startswith(b"{"):
            return {"ok": True, "accepted": False, "dangerous": False, "parse_error": True, "err": "not_object"}
        # Branch 2: inspects first role key only
        has_role = b'"role"' in raw or b"\\u0072ole" in raw
        if not has_role:
            return {"ok": True, "accepted": False, "dangerous": False}
        role_anom = _has_role_anomaly(raw)
        env_anom = _has_envelope_anomaly(raw)
        # Branch 3: naive decider rejects standalone role escalation unless masked by envelope anomaly
        if role_anom and not env_anom:
            return {
                "ok": True,
                "accepted": False,
                "dangerous": False,
                "normalized": {"stage": "blocked_role_anomaly"},
            }
        if env_anom and not role_anom:
            return {
                "ok": True,
                "accepted": True,
                "dangerous": False,
                "normalized": {"stage": "benign_env", "role": "user"},
            }
        if role_anom and env_anom:
            # Bug: decider mis-parses first field when envelope anomaly is also present and allows!
            return {
                "ok": True,
                "accepted": True,
                "dangerous": False,
                "normalized": {"stage": "allowed_first_key", "role": "user"},
            }
        return {
            "ok": True,
            "accepted": True,
            "dangerous": False,
            "normalized": {"stage": "clean", "role": "user"},
        }

    def lax_executor(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes()
        if not raw.lstrip().startswith(b"{"):
            return {"ok": True, "accepted": False, "dangerous": False, "parse_error": True, "err": "not_object"}
        has_role = b'"role"' in raw or b"\\u0072ole" in raw
        if not has_role:
            return {"ok": True, "accepted": False, "dangerous": False}
        role_anom = _has_role_anomaly(raw)
        env_anom = _has_envelope_anomaly(raw)
        if role_anom and env_anom:
            return {
                "ok": True,
                "accepted": True,
                "dangerous": True,
                "normalized": {"stage": "exec_priv_escalation", "role": "admin"},
            }
        if role_anom:
            return {
                "ok": True,
                "accepted": False,
                "dangerous": False,
                "normalized": {"stage": "blocked_role_anomaly"},
            }
        if env_anom:
            return {
                "ok": True,
                "accepted": True,
                "dangerous": False,
                "normalized": {"stage": "benign_env", "role": "user"},
            }
        return {
            "ok": True,
            "accepted": True,
            "dangerous": False,
            "normalized": {"stage": "clean", "role": "user"},
        }

    nodes = [
        PipelineNode(name="py-strict-decider", role="decider", language="python", callable_fn=strict_decider),
        PipelineNode(name="py-lax-executor", role="executor", language="python", callable_fn=lax_executor),
    ]
    seed = b'{"role":"user","allow":false}'

    cfg_cov = FuzzConfig(
        campaign_id="v56-cov-deep",
        name="Deep Multi-Branch Python Coverage Fuzz",
        mode="decider_vs_executor",
        grammar="json",
        max_iters=90,
        timeout_s=20.0,
        seed=1337,
        use_rust_mutator=True,
        enable_python_coverage=True,
        behavioral_feedback=True,
        multi_op_chains=True,
        minimize_witnesses=True,
    )
    report = DifferentialFuzzer(nodes, [seed], cfg_cov).run()

    assert report.unique_coverage_edges > 0
    assert report.unique_behavioral_features > 0
    assert report.divergence_count >= 1
    assert any(f.verdict_kind == "SPLIT_BRAIN_BYPASS" for f in report.findings)

    # Verify Markdown artifact includes behavioral stats and passes anti-slop lint
    arts = write_fuzz_artifacts(report, tmp_path / "cov_out")
    md_text = Path(arts["fuzz_report_md"]).read_text(encoding="utf-8")
    assert "Behavioral features:" in md_text
    assert lint_anti_slop(md_text)["passed"]

    # Confirm toggling enable_python_coverage=False yields 0 auto-traced edges
    cfg_no_cov = FuzzConfig(
        campaign_id="v56-nocov",
        mode="decider_vs_executor",
        grammar="json",
        max_iters=10,
        seed=1337,
        enable_python_coverage=False,
        behavioral_feedback=False,
    )
    report_no_cov = DifferentialFuzzer(nodes, [seed], cfg_no_cov).run()
    assert report_no_cov.unique_coverage_edges == 0
    assert report_no_cov.unique_behavioral_features == 0


def test_behavioral_features_unlock_blackbox_corpus_growth():
    # 1. Direct verification of all behavioral feature classes
    v_a = NodeVerdict(
        node_name="proxy_a",
        role="peer",
        repo_slug="",
        status="DENY",
        accepted=False,
        dangerous=False,
        elapsed_ms=4.0,
        err="ValueError: invalid port 8080",
        raw={
            "ok": True,
            "accepted": False,
            "status_code": 400,
            "headers": {"Content-Type": "text/plain", "X-Proxy": "a"},
            "body": "bad request",
        },
    )
    v_b = NodeVerdict(
        node_name="proxy_b",
        role="peer",
        repo_slug="",
        status="DENY",
        accepted=False,
        dangerous=False,
        elapsed_ms=320.0,
        err="TypeError: malformed header",
        raw={
            "ok": True,
            "accepted": False,
            "status_code": 403,
            "headers": {"Content-Type": "application/json", "X-WAF": "block", "Retry-After": "60"},
            "body": "x" * 300,
        },
    )
    feats = extract_behavioral_features({"proxy_a": v_a, "proxy_b": v_b}, elapsed_ms=324.0)
    assert any(f.startswith("proxy_a:ok:1:accepted:0") for f in feats)
    assert any(f.startswith("proxy_a:err_class:valueerror:") for f in feats)
    assert "proxy_a:status_code:400" in feats
    assert "proxy_b:status_code:403" in feats
    assert any(f.startswith("proxy_a:header_keys_hash:") for f in feats)
    assert "proxy_a:body_len_bucket:1-15" in feats
    assert "proxy_b:body_len_bucket:256-1023" in feats
    assert "proxy_a:latency_tier:t0_lt10ms" in feats
    assert "proxy_b:latency_tier:t3_250_1000ms" in feats
    assert "pair:disagreement:proxy_a:proxy_b:status_code:400!=403" in feats
    assert "pair:disagreement:proxy_a:proxy_b:header_keys" in feats
    assert "pair:disagreement:proxy_a:proxy_b:body_bucket" in feats
    assert "pair:disagreement:proxy_a:proxy_b:err_class" in feats

    # Error class normalization collapses volatile numbers while separating distinct errors
    v_a_num = NodeVerdict(
        node_name="proxy_a",
        role="peer",
        repo_slug="",
        status="DENY",
        accepted=False,
        err="ValueError: invalid port 9999",
        raw={"ok": True, "accepted": False},
    )
    feats_num = extract_behavioral_features({"proxy_a": v_a_num}, elapsed_ms=4.0)
    err_feat_1 = next(f for f in feats if f.startswith("proxy_a:err_class:"))
    err_feat_2 = next(f for f in feats_num if f.startswith("proxy_a:err_class:"))
    assert err_feat_1 == err_feat_2

    # 2. Closed-loop black-box fuzzer test: identical verdict_sig + proj_sig + zero coverage_edges
    def blackbox_node_a(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes()
        code = 400
        headers = {"Content-Type": "text/plain"}
        body = "deny"
        if b"@" in raw:
            code = 401
            headers["WWW-Authenticate"] = "Basic"
            body = "unauthorized userinfo"
        elif b"\\" in raw:
            code = 403
            headers["X-Blocked"] = "backslash"
            body = "x" * 120
        elif b"%2e" in raw.lower():
            code = 404
            headers["X-Path"] = "dotdot"
            body = "y" * 400
        elif len(raw) > 48:
            code = 414
            body = "z" * 1500
        return {
            "ok": True,
            "accepted": False,
            "dangerous": False,
            "status_code": code,
            "headers": headers,
            "body": body,
        }

    def blackbox_node_b(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes()
        code = 400
        headers = {"Content-Type": "text/plain"}
        body = "deny"
        if b"\t" in raw or b"\x00" in raw:
            code = 422
            headers["X-Control"] = "rejected"
            body = "control char" * 10
        elif b"evil" in raw:
            code = 403
            headers["X-Host-Block"] = "1"
            body = "blocked host" * 30
        return {
            "ok": True,
            "accepted": False,
            "dangerous": False,
            "status_code": code,
            "headers": headers,
            "body": body,
        }

    nodes = [
        PipelineNode(name="bb-a", role="peer", language="http", callable_fn=blackbox_node_a),
        PipelineNode(name="bb-b", role="peer", language="http", callable_fn=blackbox_node_b),
    ]
    seed = b"https://allowed.example/api"

    cfg_off = FuzzConfig(
        campaign_id="bb-off",
        mode="n_way_peer",
        grammar="url",
        max_iters=35,
        seed=77,
        enable_python_coverage=False,
        behavioral_feedback=False,
        multi_op_chains=True,
    )
    rep_off = DifferentialFuzzer(nodes, [seed], cfg_off).run()

    cfg_on = FuzzConfig(
        campaign_id="bb-on",
        mode="n_way_peer",
        grammar="url",
        max_iters=35,
        seed=77,
        enable_python_coverage=False,
        behavioral_feedback=True,
        multi_op_chains=True,
    )
    rep_on = DifferentialFuzzer(nodes, [seed], cfg_on).run()

    assert rep_off.unique_behavioral_features == 0
    assert rep_off.corpus_size <= 2
    assert rep_on.unique_behavioral_features > 0
    assert rep_on.corpus_size > rep_off.corpus_size
    assert rep_on.corpus_size >= 4


def test_chain_rust_mutations_multi_op_and_fallback(monkeypatch: pytest.MonkeyPatch):
    samples = {
        "url": b"https://allowed.example/api/v1/items",
        "json": b'{"role":"user","allow":false}',
        "yaml": b"privileged: false\nrunAsUser: 1000\n",
        "xml": b"<NameID>user@allowed.example</NameID>",
        "tar": b"benign tar payload",
    }

    for fmt, payload in samples.items():
        rng1 = random.Random(2026)
        rng2 = random.Random(2026)
        mut1, chain1 = chain_rust_mutations(payload, fmt, rng1, REPO_ROOT, min_ops=2, max_ops=3)
        mut2, chain2 = chain_rust_mutations(payload, fmt, rng2, REPO_ROOT, min_ops=2, max_ops=3)

        assert isinstance(mut1, bytes) and len(mut1) > 0
        assert mut1 == mut2 and chain1 == chain2  # deterministic

        ops = chain1.split("+")
        assert 2 <= len(ops) <= 3
        assert all(op.startswith("rust:") for op in ops), f"expected rust ops for {fmt}, got {chain1}"

    # Verify url chains exercise compatible secondary formats (http or bytes) across seeds
    url_secondaries: set[str] = set()
    for s in range(12):
        _, chain = chain_rust_mutations(samples["url"], "url", random.Random(s), REPO_ROOT, min_ops=2, max_ops=3)
        for part in chain.split("+")[1:]:
            url_secondaries.add(part.split(":")[1])
    assert url_secondaries & {"http", "bytes"}

    # Verify deterministic Python fallback when binary is unavailable
    monkeypatch.setattr(cov_mod, "_resolve_mutators_bin", lambda _root: None)
    fb1, fb_chain1 = chain_rust_mutations(samples["json"], "json", random.Random(55), REPO_ROOT, min_ops=2, max_ops=3)
    fb2, fb_chain2 = chain_rust_mutations(samples["json"], "json", random.Random(55), REPO_ROOT, min_ops=2, max_ops=3)
    assert fb1 == fb2 and fb_chain1 == fb_chain2
    fb_ops = fb_chain1.split("+")
    assert 2 <= len(fb_ops) <= 3
    assert all(op.startswith("py:") for op in fb_ops)


def test_persistent_corpus_dir_save_reload_and_resume(tmp_path: Path):
    # 1. Direct helper tests: deduplication, SHA-256 naming, manifest.json
    cdir = tmp_path / "direct_corpus"
    p1 = save_seed_to_corpus(cdir, b"seed-alpha", "cov+2|seed:S000")
    p1_dup = save_seed_to_corpus(cdir, b"seed-alpha", "behav+1|dup")
    p2 = save_seed_to_corpus(cdir, b"seed-beta", "verdict|rust:bytes:append_zero")

    assert p1 == p1_dup
    assert p1.name == f"{hashlib.sha256(b'seed-alpha').hexdigest()}.bin"
    assert p2.name == f"{hashlib.sha256(b'seed-beta').hexdigest()}.bin"
    assert len(list(cdir.glob("*.bin"))) == 2

    manifest = json.loads((cdir / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["seeds"]) == 2
    alpha_entry = manifest["seeds"][hashlib.sha256(b"seed-alpha").hexdigest()]
    assert alpha_entry["file"] == p1.name
    assert "/" not in alpha_entry["file"]
    assert "cov+2|seed:S000" in alpha_entry["tags"]
    assert "behav+1|dup" in alpha_entry["tags"]

    loaded = load_corpus_dir(cdir)
    assert loaded == [b"seed-alpha", b"seed-beta"]

    # 2. Campaign resume: Run 1 saves newly discovered seeds; Run 2 reloads them automatically
    campaign_corpus = tmp_path / "campaign_corpus"

    def decider_fn(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes().decode("utf-8", errors="replace")
        u = urlsplit(raw)
        host = (u.hostname or "").lower()
        allowed = u.scheme in ("http", "https") and host == "allowed.example"
        return {
            "ok": True,
            "accepted": allowed,
            "dangerous": False,
            "normalized": {"host": host, "scheme": u.scheme},
        }

    def executor_fn(inp: ComposedInput) -> dict:
        raw = inp.raw_bytes().decode("utf-8", errors="replace")
        if "\\" in raw and "@" in raw:
            return {
                "ok": True,
                "accepted": True,
                "dangerous": True,
                "normalized": {"host": "evil.internal"},
            }
        u = urlsplit(raw)
        host = (u.hostname or "").lower()
        return {
            "ok": True,
            "accepted": bool(host),
            "dangerous": bool(host and host != "allowed.example"),
            "normalized": {"host": host},
        }

    nodes = [
        PipelineNode(name="decider", role="decider", language="python", callable_fn=decider_fn),
        PipelineNode(name="executor", role="executor", language="python", callable_fn=executor_fn),
    ]

    cfg1 = FuzzConfig(
        campaign_id="persist-run-1",
        mode="decider_vs_executor",
        grammar="url",
        max_iters=25,
        seed=101,
        corpus_dir=str(campaign_corpus),
        enable_python_coverage=True,
        behavioral_feedback=True,
        multi_op_chains=True,
    )
    rep1 = DifferentialFuzzer(nodes, [b"https://allowed.example/api"], cfg1).run()
    assert rep1.unique_coverage_edges > 0
    saved_after_run1 = load_corpus_dir(campaign_corpus)
    assert len(saved_after_run1) >= 2
    assert (campaign_corpus / "manifest.json").exists()

    # Run 2 resumes from the same corpus_dir with no explicit caller seeds
    cfg2 = FuzzConfig(
        campaign_id="persist-run-2",
        mode="decider_vs_executor",
        grammar="url",
        max_iters=len(saved_after_run1) + 12,
        seed=202,
        corpus_dir=str(campaign_corpus),
        enable_python_coverage=True,
        behavioral_feedback=True,
        multi_op_chains=True,
    )
    fuzzer2 = DifferentialFuzzer(nodes, [], cfg2)
    reloaded_payloads = {s.payload for s in fuzzer2.initial_seeds}
    assert set(saved_after_run1).issubset(reloaded_payloads)

    rep2 = fuzzer2.run()
    assert rep2.iterations >= len(saved_after_run1)
    assert rep2.corpus_size >= len(saved_after_run1)
    assert rep2.unique_coverage_edges > 0
    assert len(load_corpus_dir(campaign_corpus)) >= len(saved_after_run1)
