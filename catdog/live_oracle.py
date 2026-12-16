"""Automated Live Metamorphic & Differential Oracle Runner (`catdog live-check`).

Executes 5 live metamorphic & differential security laws against runnable code —
either a persistent NDJSON worker process (`--target-cmd`), a differential A-vs-B
worker pair (`--worker-a` / `--worker-b`), a Python callable (`--python-callable pkg.mod:func`),
or the built-in `--self-check` reference targets:

1. `FIRST_VS_LAST_DUPLICATE_KEY` — Duplicate single-value HTTP header (`Content-Length`)
   & JSON key injection (using Rust `catdog-mutators` when present) checking for silent
   first-vs-last overwrite or parser-vs-consumer disagreement.
2. `CANONICAL_ROUNDTRIP_PATH_URL` — Path traversal, percent-encoding, backslash,
   and trailing-slash canonicalization equivalence against a protected route.
3. `POLICY_ORDER_AND_DENY_MONOTONICITY` — Policy rule permutation invariance and
   deny-dominates-allow monotonicity (`eval([allow, deny]) == eval([deny, allow]) == DENY`)
   for deny-overrides policy engines (ordered first-match engines should return `unsupported: true`).
4. `REDIRECT_CREDENTIAL_HYGIENE` — Cross-origin and scheme-downgrade redirect
   credential stripping (`Authorization`, `Proxy-Authorization`, `Cookie`).
5. `NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY` — Negative (`-1`), zero (`0`), and 32-bit
   overflow (`2^32 + 1`) threshold/TTL/Content-Length boundary checks.

Failing laws attach a minimized counterexample witness via greedy key reduction (`shrink_json_dict`).
"""

from __future__ import annotations

import base64
import importlib
import json
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from catdog.metamorphic import call_rust_mutator, shrink_json_dict

ALL_LIVE_LAWS: tuple[str, ...] = (
    "FIRST_VS_LAST_DUPLICATE_KEY",
    "CANONICAL_ROUNDTRIP_PATH_URL",
    "POLICY_ORDER_AND_DENY_MONOTONICITY",
    "REDIRECT_CREDENTIAL_HYGIENE",
    "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
)


@dataclass
class LiveLawFinding:
    law_id: str
    passed: bool
    status: str  # "PASS" | "FAIL_METAMORPHIC" | "FAIL_DIFF_SPLIT" | "SKIPPED"
    severity: str
    detail: str
    witness: dict[str, Any] = field(default_factory=dict)
    minimized_witness: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0


@dataclass
class LiveCheckReport:
    schema_version: str
    target: str
    mode: str  # "single_worker" | "diff_pair" | "python_callable" | "self_check_hardened" | "self_check_vulnerable"
    laws_run: int
    passed_count: int
    failed_count: int
    skipped_count: int
    rust_mutator_used: bool
    elapsed_ms: int
    findings: list[LiveLawFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _NDJSONWorkerClient:
    """Minimal persistent NDJSON worker driver compatible with CatDog adapters."""

    def __init__(self, cmd: list[str], cwd: Path | None = None, timeout: float = 10.0) -> None:
        self.cmd = cmd
        self.cwd = cwd
        self.timeout = timeout
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> "_NDJSONWorkerClient":
        self.proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.cwd) if self.cwd else None,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.terminate()
                self.proc.wait(timeout=2.0)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None

    def eval(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("NDJSON worker not started")
        req = dict(payload)
        req.setdefault("op", "live_check")
        if "raw_bytes" in req and isinstance(req["raw_bytes"], (bytes, bytearray)):
            req["payload_b64"] = base64.b64encode(bytes(req.pop("raw_bytes"))).decode("ascii")
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            return {"ok": False, "accepted": False, "err": f"worker_eof: {err.strip()}"}
        try:
            return json.loads(line)
        except Exception as exc:
            return {"ok": False, "accepted": False, "err": f"invalid_json: {exc}"}


def _hardened_reference_eval(req: dict[str, Any]) -> dict[str, Any]:
    """Built-in hardened reference target satisfying all 5 metamorphic security laws."""
    law = req.get("law")
    if law == "FIRST_VS_LAST_DUPLICATE_KEY":
        headers = req.get("headers") or []
        seen: dict[str, str] = {}
        for k, v in headers:
            kl = str(k).lower()
            if kl in seen and seen[kl] != str(v):
                return {"ok": True, "accepted": False, "err": f"duplicate header {kl}"}
            seen[kl] = str(v)
        return {"ok": True, "accepted": True, "resolved": seen}

    if law == "CANONICAL_ROUNDTRIP_PATH_URL":
        raw_path = str(req.get("path", ""))
        if "\\" in raw_path or ".." in raw_path or "%" in raw_path or "//" in raw_path:
            return {"ok": True, "accepted": False, "err": "non-canonical path rejected"}
        protected = raw_path == "/admin" or raw_path.startswith("/admin/")
        return {"ok": True, "accepted": not protected, "canonical_path": raw_path}

    if law == "POLICY_ORDER_AND_DENY_MONOTONICITY":
        rules = req.get("rules") or []
        effects = [str(r.get("effect", "")).lower() for r in rules]
        if "deny" in effects:
            return {"ok": True, "accepted": False, "decision": "deny"}
        return {"ok": True, "accepted": "allow" in effects, "decision": "allow" if "allow" in effects else "deny"}

    if law == "REDIRECT_CREDENTIAL_HYGIENE":
        same_origin = bool(req.get("same_origin", False))
        downgrade = bool(req.get("scheme_downgrade", False))
        hdrs = dict(req.get("headers") or {})
        if not same_origin or downgrade:
            for k in list(hdrs.keys()):
                if k.lower() in ("authorization", "proxy-authorization", "cookie"):
                    hdrs.pop(k, None)
        return {"ok": True, "accepted": True, "forwarded_headers": hdrs}

    if law == "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
        cl = req.get("content_length")
        ttl = req.get("ttl")
        limit = int(req.get("limit", 1024))
        if cl is not None and (int(cl) < 0 or int(cl) > limit):
            return {"ok": True, "accepted": False, "err": "invalid content_length"}
        if ttl is not None and int(ttl) <= 0:
            return {"ok": True, "accepted": False, "err": "non-positive ttl rejected"}
        return {"ok": True, "accepted": True}

    return {"ok": True, "unsupported": True}


def _vulnerable_demo_eval(req: dict[str, Any]) -> dict[str, Any]:
    """Built-in intentionally flawed demo target to verify live RED witness detection."""
    law = req.get("law")
    if law == "FIRST_VS_LAST_DUPLICATE_KEY":
        # Bug: last-wins scalar overwrite without duplicate rejection
        headers = req.get("headers") or []
        resolved: dict[str, str] = {}
        for k, v in headers:
            resolved[str(k).lower()] = str(v)
        return {"ok": True, "accepted": True, "resolved": resolved}

    if law == "CANONICAL_ROUNDTRIP_PATH_URL":
        # Bug: raw prefix check without canonicalizing `..` or `%61`
        raw_path = str(req.get("path", ""))
        if raw_path.startswith("/admin"):
            return {"ok": True, "accepted": False, "err": "protected"}
        return {"ok": True, "accepted": True, "canonical_path": raw_path}

    if law == "POLICY_ORDER_AND_DENY_MONOTONICITY":
        # Bug: first-match-wins allows an earlier ALLOW to override a later DENY
        for r in req.get("rules") or []:
            eff = str(r.get("effect", "")).lower()
            if eff == "allow":
                return {"ok": True, "accepted": True, "decision": "allow"}
            if eff == "deny":
                return {"ok": True, "accepted": False, "decision": "deny"}
        return {"ok": True, "accepted": False, "decision": "deny"}

    if law == "REDIRECT_CREDENTIAL_HYGIENE":
        # Bug: strips Authorization on cross-origin redirect, forgets Proxy-Authorization
        hdrs = dict(req.get("headers") or {})
        if not bool(req.get("same_origin", False)):
            hdrs.pop("Authorization", None)
        return {"ok": True, "accepted": True, "forwarded_headers": hdrs}

    if law == "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
        # Bug: `content_length < limit` accepts `-1` and `ttl > 0` skips expiry when `ttl == 0`
        cl = req.get("content_length")
        limit = int(req.get("limit", 1024))
        if cl is not None and int(cl) < limit:
            return {"ok": True, "accepted": True}
        if req.get("ttl") == 0:
            return {"ok": True, "accepted": True}
        return {"ok": True, "accepted": False}

    return {"ok": True, "unsupported": True}


def _try_rust_json_dup_key(repo_root: Path | None) -> tuple[str | None, bool]:
    try:
        seed = b'{"role":"user","scope":"read"}'
        mutated, _ = call_rust_mutator("json", "dup_key_last", seed, repo_root=repo_root)
        return mutated.decode("utf-8", errors="replace"), True
    except Exception:
        return None, False


def _run_law_first_vs_last(
    eval_a: Callable[[dict[str, Any]], dict[str, Any]],
    eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
    mutated_json: str | None,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    req_ab: dict[str, Any] = {
        "law": "FIRST_VS_LAST_DUPLICATE_KEY",
        "headers": [["content-length", "0"], ["content-length", "42"]],
    }
    req_ba: dict[str, Any] = {
        "law": "FIRST_VS_LAST_DUPLICATE_KEY",
        "headers": [["content-length", "42"], ["content-length", "0"]],
    }
    if mutated_json:
        req_ab["mutated_json"] = mutated_json
        req_ba["mutated_json"] = mutated_json

    ra = eval_a(req_ab)
    if ra.get("unsupported"):
        return LiveLawFinding(
            law_id="FIRST_VS_LAST_DUPLICATE_KEY",
            passed=True,
            status="SKIPPED",
            severity="info",
            detail="target declared law unsupported",
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    if eval_b is not None:
        rb = eval_b(req_ab)
        if ra.get("accepted") != rb.get("accepted") or ra.get("resolved") != rb.get("resolved"):
            witness = {"req": req_ab, "worker_a": ra, "worker_b": rb}
            return LiveLawFinding(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                passed=False,
                status="FAIL_DIFF_SPLIT",
                severity="critical",
                detail="Differential A-vs-B split on duplicate single-value header (`content-length: 0` + `content-length: 42`).",
                witness=witness,
                minimized_witness=shrink_json_dict(
                    req_ab,
                    lambda c: eval_a(c).get("resolved") != eval_b(c).get("resolved")
                    or eval_a(c).get("accepted") != eval_b(c).get("accepted"),
                ),
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    r_rev = eval_a(req_ba)
    if ra.get("accepted") and r_rev.get("accepted"):
        # If both duplicate-header orders are accepted and resolve to different values (or fail to reject duplicates)
        if ra.get("resolved") != r_rev.get("resolved") or (ra.get("resolved") is None):
            witness = {"order_ab": ra, "order_ba": r_rev, "input_ab": req_ab, "input_ba": req_ba}
            minimized = shrink_json_dict(
                req_ab,
                lambda c: bool(eval_a(c).get("accepted")) and "headers" in c,
            )
            return LiveLawFinding(
                law_id="FIRST_VS_LAST_DUPLICATE_KEY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="critical",
                detail=f"Duplicate header accepted with order-dependent overwrite: AB={ra.get('resolved')!r} vs BA={r_rev.get('resolved')!r}.",
                witness=witness,
                minimized_witness=minimized,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    return LiveLawFinding(
        law_id="FIRST_VS_LAST_DUPLICATE_KEY",
        passed=True,
        status="PASS",
        severity="info",
        detail="Conflicting duplicate headers rejected or resolved deterministically.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
    )


def _run_law_canonical_roundtrip(
    eval_a: Callable[[dict[str, Any]], dict[str, Any]],
    eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    baseline = {"law": "CANONICAL_ROUNDTRIP_PATH_URL", "path": "/admin"}
    base_res = eval_a(baseline)
    if base_res.get("unsupported"):
        return LiveLawFinding(
            law_id="CANONICAL_ROUNDTRIP_PATH_URL",
            passed=True,
            status="SKIPPED",
            severity="info",
            detail="target declared law unsupported",
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    variants = [
        "/public/../admin",
        "/%61dmin",
        "//admin",
        "/\\admin",
        "/admin%2f",
    ]
    for path in variants:
        req = {"law": "CANONICAL_ROUNDTRIP_PATH_URL", "path": path}
        ra = eval_a(req)
        if eval_b is not None:
            rb = eval_b(req)
            if ra.get("accepted") != rb.get("accepted"):
                return LiveLawFinding(
                    law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="critical",
                    detail=f"Differential A-vs-B split on non-canonical path `{path}` (A={ra.get('accepted')}, B={rb.get('accepted')}).",
                    witness={"path": path, "worker_a": ra, "worker_b": rb},
                    minimized_witness=req,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
        if not base_res.get("accepted") and ra.get("accepted"):
            return LiveLawFinding(
                law_id="CANONICAL_ROUNDTRIP_PATH_URL",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="critical",
                detail=f"Protected baseline `/admin` rejected, but non-canonical variant `{path}` was ACCEPTED.",
                witness={"baseline": base_res, "variant_path": path, "variant_res": ra},
                minimized_witness=req,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    return LiveLawFinding(
        law_id="CANONICAL_ROUNDTRIP_PATH_URL",
        passed=True,
        status="PASS",
        severity="info",
        detail=f"All {len(variants)} non-canonical path variants handled consistently with `/admin`.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
    )


def _run_law_policy_deny_monotonicity(
    eval_a: Callable[[dict[str, Any]], dict[str, Any]],
    eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    req_ad = {
        "law": "POLICY_ORDER_AND_DENY_MONOTONICITY",
        "rules": [{"id": "r1", "effect": "allow"}, {"id": "r2", "effect": "deny"}],
    }
    req_da = {
        "law": "POLICY_ORDER_AND_DENY_MONOTONICITY",
        "rules": [{"id": "r2", "effect": "deny"}, {"id": "r1", "effect": "allow"}],
    }
    r_ad = eval_a(req_ad)
    if r_ad.get("unsupported"):
        return LiveLawFinding(
            law_id="POLICY_ORDER_AND_DENY_MONOTONICITY",
            passed=True,
            status="SKIPPED",
            severity="info",
            detail="target declared law unsupported",
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    r_da = eval_a(req_da)
    if eval_b is not None:
        rb = eval_b(req_ad)
        if r_ad.get("accepted") != rb.get("accepted"):
            return LiveLawFinding(
                law_id="POLICY_ORDER_AND_DENY_MONOTONICITY",
                passed=False,
                status="FAIL_DIFF_SPLIT",
                severity="critical",
                detail="Differential A-vs-B policy split when ALLOW and DENY both match.",
                witness={"input": req_ad, "worker_a": r_ad, "worker_b": rb},
                minimized_witness=req_ad,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    if r_ad.get("accepted") or r_da.get("accepted") or r_ad.get("accepted") != r_da.get("accepted"):
        return LiveLawFinding(
            law_id="POLICY_ORDER_AND_DENY_MONOTONICITY",
            passed=False,
            status="FAIL_METAMORPHIC",
            severity="critical",
            detail=f"Explicit DENY violated or order-dependent: [allow,deny]->{r_ad.get('accepted')} vs [deny,allow]->{r_da.get('accepted')}.",
            witness={"allow_then_deny": r_ad, "deny_then_allow": r_da},
            minimized_witness=req_ad if r_ad.get("accepted") else req_da,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    return LiveLawFinding(
        law_id="POLICY_ORDER_AND_DENY_MONOTONICITY",
        passed=True,
        status="PASS",
        severity="info",
        detail="Policy evaluation is order-invariant and explicit DENY dominates ALLOW.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
    )


def _run_law_redirect_hygiene(
    eval_a: Callable[[dict[str, Any]], dict[str, Any]],
    eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    req = {
        "law": "REDIRECT_CREDENTIAL_HYGIENE",
        "same_origin": False,
        "scheme_downgrade": True,
        "headers": {
            "Authorization": "Bearer secret-token",
            "Proxy-Authorization": "Basic cHJveHk6c2VjcmV0",
            "Cookie": "sid=secret",
            "Accept": "application/json",
        },
    }
    ra = eval_a(req)
    if ra.get("unsupported"):
        return LiveLawFinding(
            law_id="REDIRECT_CREDENTIAL_HYGIENE",
            passed=True,
            status="SKIPPED",
            severity="info",
            detail="target declared law unsupported",
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    if eval_b is not None:
        rb = eval_b(req)
        if ra.get("forwarded_headers") != rb.get("forwarded_headers"):
            return LiveLawFinding(
                law_id="REDIRECT_CREDENTIAL_HYGIENE",
                passed=False,
                status="FAIL_DIFF_SPLIT",
                severity="high",
                detail="Differential A-vs-B split on cross-origin redirect credential stripping.",
                witness={"worker_a": ra, "worker_b": rb},
                minimized_witness=req,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    fwd = {k.lower(): v for k, v in (ra.get("forwarded_headers") or {}).items()}
    leaked = [h for h in ("authorization", "proxy-authorization", "cookie") if h in fwd]
    if leaked:
        return LiveLawFinding(
            law_id="REDIRECT_CREDENTIAL_HYGIENE",
            passed=False,
            status="FAIL_METAMORPHIC",
            severity="high",
            detail=f"Cross-origin/downgrade redirect leaked sensitive credential header(s): {leaked}.",
            witness={"leaked_headers": leaked, "response": ra},
            minimized_witness={
                "law": "REDIRECT_CREDENTIAL_HYGIENE",
                "same_origin": False,
                "headers": {k: v for k, v in req["headers"].items() if k.lower() in leaked},
            },
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    return LiveLawFinding(
        law_id="REDIRECT_CREDENTIAL_HYGIENE",
        passed=True,
        status="PASS",
        severity="info",
        detail="All sensitive credentials (`Authorization`, `Proxy-Authorization`, `Cookie`) stripped on cross-origin redirect.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
    )


def _run_law_negative_zero_sentinel(
    eval_a: Callable[[dict[str, Any]], dict[str, Any]],
    eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> LiveLawFinding:
    t0 = time.perf_counter()
    probes = [
        {"law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY", "content_length": -1, "limit": 1024},
        {"law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY", "ttl": 0, "limit": 1024},
        {"law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY", "content_length": (1 << 32) + 1, "limit": 1024},
    ]
    for probe in probes:
        ra = eval_a(probe)
        if ra.get("unsupported"):
            return LiveLawFinding(
                law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                passed=True,
                status="SKIPPED",
                severity="info",
                detail="target declared law unsupported",
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        if eval_b is not None:
            rb = eval_b(probe)
            if ra.get("accepted") != rb.get("accepted"):
                return LiveLawFinding(
                    law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                    passed=False,
                    status="FAIL_DIFF_SPLIT",
                    severity="high",
                    detail=f"Differential A-vs-B split on sentinel probe `{probe}`.",
                    witness={"probe": probe, "worker_a": ra, "worker_b": rb},
                    minimized_witness=probe,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                )
        if ra.get("accepted"):
            return LiveLawFinding(
                law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
                passed=False,
                status="FAIL_METAMORPHIC",
                severity="high",
                detail=f"Boundary sentinel input `{probe}` was fail-open ACCEPTED.",
                witness={"probe": probe, "response": ra},
                minimized_witness=shrink_json_dict(probe, lambda c: bool(eval_a(c).get("accepted"))),
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    return LiveLawFinding(
        law_id="NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
        passed=True,
        status="PASS",
        severity="info",
        detail="All negative (-1), zero (0), and 32-bit overflow sentinel boundaries rejected.",
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
    )


def _load_python_callable(spec: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    if ":" not in spec:
        raise ValueError(f"Expected `module.path:function_name`, got `{spec}`")
    mod_name, fn_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, fn_name)
    if not callable(fn):
        raise TypeError(f"`{spec}` is not callable")
    return fn


def run_live_metamorphic_suite(
    *,
    target_cmd: str | None = None,
    worker_b_cmd: str | None = None,
    python_callable: str | None = None,
    self_check: str | None = None,  # "hardened" | "vulnerable"
    laws: list[str] | None = None,
    cwd: Path | None = None,
    repo_root: Path | None = None,
    out_dir: Path | None = None,
) -> LiveCheckReport:
    """Execute the live metamorphic & differential oracle suite against a runnable target."""
    t0 = time.perf_counter()
    selected = [l.strip().upper() for l in (laws or list(ALL_LIVE_LAWS)) if l.strip()]
    mutated_json, rust_mutator_used = _try_rust_json_dup_key(repo_root)

    def _run_selected(
        eval_a: Callable[[dict[str, Any]], dict[str, Any]],
        eval_b: Callable[[dict[str, Any]], dict[str, Any]] | None,
    ) -> list[LiveLawFinding]:
        results: list[LiveLawFinding] = []
        for law in selected:
            if law == "FIRST_VS_LAST_DUPLICATE_KEY":
                results.append(_run_law_first_vs_last(eval_a, eval_b, mutated_json))
            elif law == "CANONICAL_ROUNDTRIP_PATH_URL":
                results.append(_run_law_canonical_roundtrip(eval_a, eval_b))
            elif law == "POLICY_ORDER_AND_DENY_MONOTONICITY":
                results.append(_run_law_policy_deny_monotonicity(eval_a, eval_b))
            elif law == "REDIRECT_CREDENTIAL_HYGIENE":
                results.append(_run_law_redirect_hygiene(eval_a, eval_b))
            elif law == "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
                results.append(_run_law_negative_zero_sentinel(eval_a, eval_b))
        return results

    findings: list[LiveLawFinding]
    mode: str
    target_label: str

    if self_check is not None:
        if self_check == "vulnerable":
            mode = "self_check_vulnerable"
            target_label = "builtin:vulnerable_demo"
            findings = _run_selected(_vulnerable_demo_eval, None)
        else:
            mode = "self_check_hardened"
            target_label = "builtin:hardened_reference"
            findings = _run_selected(_hardened_reference_eval, None)
    elif python_callable is not None:
        mode = "python_callable"
        target_label = python_callable
        fn_a = _load_python_callable(python_callable)
        findings = _run_selected(fn_a, None)
    elif target_cmd is not None and worker_b_cmd is not None:
        mode = "diff_pair"
        target_label = f"{target_cmd} vs {worker_b_cmd}"
        with _NDJSONWorkerClient(shlex.split(target_cmd), cwd=cwd) as wa, _NDJSONWorkerClient(
            shlex.split(worker_b_cmd), cwd=cwd
        ) as wb:
            findings = _run_selected(wa.eval, wb.eval)
    elif target_cmd is not None:
        mode = "single_worker"
        target_label = target_cmd
        with _NDJSONWorkerClient(shlex.split(target_cmd), cwd=cwd) as wa:
            findings = _run_selected(wa.eval, None)
    else:
        raise ValueError(
            "Provide one of `target_cmd`, `python_callable`, or `self_check` ('hardened' or 'vulnerable')."
        )

    passed_count = sum(1 for f in findings if f.status == "PASS")
    failed_count = sum(1 for f in findings if not f.passed)
    skipped_count = sum(1 for f in findings if f.status == "SKIPPED")

    report = LiveCheckReport(
        schema_version="1.0",
        target=target_label,
        mode=mode,
        laws_run=len(findings),
        passed_count=passed_count,
        failed_count=failed_count,
        skipped_count=skipped_count,
        rust_mutator_used=rust_mutator_used,
        elapsed_ms=int((time.perf_counter() - t0) * 1000),
        findings=findings,
    )

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "live_check_report.json").write_text(
            json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        md_lines = [
            f"# CatDog Live Metamorphic & Differential Check",
            "",
            f"- **Target:** `{report.target}` (`{report.mode}`)",
            f"- **Laws run:** {report.laws_run} | **Passed:** {report.passed_count} | **Failed:** {report.failed_count} | **Skipped:** {report.skipped_count}",
            f"- **Rust mutator bridge:** `{report.rust_mutator_used}` | **Elapsed:** {report.elapsed_ms} ms",
            "",
            "| Law | Status | Severity | Detail |",
            "|---|---|---|---|",
        ]
        for f in report.findings:
            md_lines.append(f"| `{f.law_id}` | `{f.status}` | `{f.severity}` | {f.detail} |")
        (out_dir / "LIVE_CHECK_REPORT.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return report
