"""Stateful Sequence & Concurrency/TOCTOU Oracle (`catdog stateful`).

Tests multi-step protocol/state-machine security invariants that stateless fuzzers miss:
1. Cross-tenant isolation (`tenant_isolation`): Tenant A state never leaks to Tenant B.
2. Order invariance (`order_invariance`): Applying commuting policy/grant updates in `[A, B]` vs `[B, A]` yields identical final decisions.
3. Monotonic deny/revocation/lock (`monotonic_deny`): Once revoked/locked/denied, replay remains denied.
4. Idempotency (`idempotency`): Re-applying an idempotent step yields identical state & decision.
5. Synchronized concurrency races (`ConcurrencyRaceRunner`) via `threading.Barrier`.
6. Live filesystem TOCTOU symlink-swap race oracle (`check_symlink_toctou_race`).
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from catdog.packet import lint_anti_slop


@dataclass
class StateStep:
    """Single action step in a stateful sequence."""

    step_id: str
    action: str
    tenant: str = "default"
    actor: str = "alice"
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class StatefulViolation:
    """Recorded violation of a stateful, concurrency, or TOCTOU security invariant."""

    violation_id: str
    invariant: str  # tenant_isolation|order_invariance|monotonic_deny|idempotency|concurrency_race|toctou_symlink_escape
    severity: str
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class StatefulReport:
    """Structured report emitted by StatefulOracleRunner and ConcurrencyRaceRunner."""

    schema_version: str
    suite_name: str
    elapsed_ms: int
    checks_run: int
    violation_count: int
    passed: bool
    violations: list[StatefulViolation]
    check_summaries: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class StatefulOracleRunner:
    """Executes stateful security invariant checks against a target factory returning fresh instances.

    `target_factory()` returns an object implementing `step(step: StateStep) -> dict[str, Any]`
    or a callable `(step: StateStep) -> dict[str, Any]`.
    """

    def __init__(self, suite_name: str, target_factory: Callable[[], Any]) -> None:
        self.suite_name = suite_name
        self.target_factory = target_factory
        self._violations: list[StatefulViolation] = []
        self._summaries: list[dict[str, Any]] = []
        self._started = time.monotonic()

    @staticmethod
    def _invoke(instance: Any, step: StateStep) -> dict[str, Any]:
        if hasattr(instance, "step") and callable(instance.step):
            res = instance.step(step)
        elif callable(instance):
            res = instance(step)
        else:
            raise TypeError("target instance must be callable or define .step(StateStep)")
        return res if isinstance(res, dict) else {"result": res}

    def check_tenant_isolation(
        self,
        *,
        setup_tenant_a: list[StateStep],
        probe_tenant_b: StateStep,
        secret_marker: str,
    ) -> bool:
        """Verify Tenant B cannot read, use, or authorize against Tenant A's stored state/secret."""
        inst = self.target_factory()
        trace = []
        for st in setup_tenant_a:
            trace.append({"step": st.step_id, "resp": self._invoke(inst, st)})
        b_resp = self._invoke(inst, probe_tenant_b)
        trace.append({"step": probe_tenant_b.step_id, "resp": b_resp})

        serialized = json.dumps(b_resp, sort_keys=True, default=str)
        leaked = bool(b_resp.get("allowed") or b_resp.get("accepted")) or (
            bool(secret_marker) and secret_marker in serialized
        )
        self._summaries.append({
            "invariant": "tenant_isolation",
            "passed": not leaked,
            "probe_step": probe_tenant_b.step_id,
        })
        if leaked:
            self._violations.append(
                StatefulViolation(
                    violation_id=f"ST-{len(self._violations) + 1:03d}",
                    invariant="tenant_isolation",
                    severity="critical",
                    title=f"Cross-tenant isolation breach on `{probe_tenant_b.action}` (tenant `{probe_tenant_b.tenant}`)",
                    detail=f"Tenant `{probe_tenant_b.tenant}` accessed or was authorized by state belonging to another tenant.",
                    evidence={"probe_response": b_resp, "trace": trace},
                )
            )
            return False
        return True

    def check_order_invariance(
        self,
        *,
        setup_steps: list[StateStep],
        mutation_a: StateStep,
        mutation_b: StateStep,
        query_step: StateStep,
    ) -> bool:
        """Verify applying `[mutation_a, mutation_b]` vs `[mutation_b, mutation_a]` produces identical decisions."""
        inst_ab = self.target_factory()
        for st in (*setup_steps, mutation_a, mutation_b):
            self._invoke(inst_ab, st)
        res_ab = self._invoke(inst_ab, query_step)

        inst_ba = self.target_factory()
        for st in (*setup_steps, mutation_b, mutation_a):
            self._invoke(inst_ba, st)
        res_ba = self._invoke(inst_ba, query_step)

        same = json.dumps(res_ab, sort_keys=True, default=str) == json.dumps(res_ba, sort_keys=True, default=str)
        self._summaries.append({
            "invariant": "order_invariance",
            "passed": same,
            "pair": [mutation_a.step_id, mutation_b.step_id],
        })
        if not same:
            self._violations.append(
                StatefulViolation(
                    violation_id=f"ST-{len(self._violations) + 1:03d}",
                    invariant="order_invariance",
                    severity="high",
                    title=f"Order-dependent security decision between `{mutation_a.step_id}` and `{mutation_b.step_id}`",
                    detail=f"Order [A, B] returned {res_ab} while [B, A] returned {res_ba}.",
                    evidence={"order_ab": res_ab, "order_ba": res_ba},
                )
            )
            return False
        return True

    def check_monotonic_deny(
        self,
        *,
        setup_steps: list[StateStep],
        revoke_or_lock_step: StateStep,
        post_revoke_probes: list[StateStep],
    ) -> bool:
        """Verify that after revocation/lock/deny, no subsequent probe fails open."""
        inst = self.target_factory()
        for st in setup_steps:
            self._invoke(inst, st)
        revoke_resp = self._invoke(inst, revoke_or_lock_step)

        breaches = []
        for probe in post_revoke_probes:
            resp = self._invoke(inst, probe)
            if bool(resp.get("allowed") or resp.get("accepted")):
                breaches.append({"step_id": probe.step_id, "action": probe.action, "resp": resp})

        passed = len(breaches) == 0
        self._summaries.append({
            "invariant": "monotonic_deny",
            "passed": passed,
            "revoke_step": revoke_or_lock_step.step_id,
            "probes_tested": len(post_revoke_probes),
        })
        if not passed:
            self._violations.append(
                StatefulViolation(
                    violation_id=f"ST-{len(self._violations) + 1:03d}",
                    invariant="monotonic_deny",
                    severity="critical",
                    title=f"Monotonic deny violated after `{revoke_or_lock_step.action}`",
                    detail=f"{len(breaches)} post-revocation probe(s) returned allowed/accepted.",
                    evidence={"revoke_resp": revoke_resp, "breaches": breaches},
                )
            )
        return passed

    def check_idempotency(
        self,
        *,
        setup_steps: list[StateStep],
        op_step: StateStep,
        query_step: StateStep,
    ) -> bool:
        """Verify executing `op_step` once vs twice yields the exact same decision on `query_step`."""
        inst_1 = self.target_factory()
        for st in (*setup_steps, op_step):
            self._invoke(inst_1, st)
        r1 = self._invoke(inst_1, query_step)

        inst_2 = self.target_factory()
        for st in (*setup_steps, op_step, op_step):
            self._invoke(inst_2, st)
        r2 = self._invoke(inst_2, query_step)

        same = json.dumps(r1, sort_keys=True, default=str) == json.dumps(r2, sort_keys=True, default=str)
        self._summaries.append({"invariant": "idempotency", "passed": same, "op_step": op_step.step_id})
        if not same:
            self._violations.append(
                StatefulViolation(
                    violation_id=f"ST-{len(self._violations) + 1:03d}",
                    invariant="idempotency",
                    severity="high",
                    title=f"Non-idempotent security operation `{op_step.action}`",
                    detail=f"Single execution yielded {r1}, double execution yielded {r2}.",
                    evidence={"once": r1, "twice": r2},
                )
            )
        return same

    def build_report(self) -> StatefulReport:
        elapsed_ms = max(1, int((time.monotonic() - self._started) * 1000))
        return StatefulReport(
            schema_version="2.5",
            suite_name=self.suite_name,
            elapsed_ms=elapsed_ms,
            checks_run=len(self._summaries),
            violation_count=len(self._violations),
            passed=len(self._violations) == 0,
            violations=list(self._violations),
            check_summaries=list(self._summaries),
        )


class ConcurrencyRaceRunner:
    """Synchronized `threading.Barrier` race detector and filesystem TOCTOU symlink-swap oracle."""

    @staticmethod
    def run_shared_state_race(
        *,
        name: str,
        state_factory: Callable[[], Any],
        worker_fn: Callable[[Any, int], Any],
        invariant_fn: Callable[[Any, list[Any]], tuple[bool, str]],
        threads: int = 8,
        rounds: int = 25,
    ) -> StatefulReport:
        """Release `threads` workers simultaneously at a barrier over `rounds` trials to expose TOCTOU/lock races."""
        t0 = time.monotonic()
        violations: list[StatefulViolation] = []
        failed_rounds = 0

        for r in range(rounds):
            state = state_factory()
            barrier = threading.Barrier(threads)
            results: list[Any] = [None] * threads
            errors: list[str] = []
            err_lock = threading.Lock()

            def _run_one(tid: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    results[tid] = worker_fn(state, tid)
                except Exception as exc:
                    with err_lock:
                        errors.append(f"thread-{tid}: {type(exc).__name__}: {exc}")

            ts = [threading.Thread(target=_run_one, args=(i,)) for i in range(threads)]
            for th in ts:
                th.start()
            for th in ts:
                th.join(timeout=10.0)

            ok, detail = invariant_fn(state, results)
            if errors:
                ok = False
                detail = f"{detail}; thread errors: {errors[:3]}"
            if not ok:
                failed_rounds += 1
                if not violations:
                    violations.append(
                        StatefulViolation(
                            violation_id="RACE-001",
                            invariant="concurrency_race",
                            severity="critical",
                            title=f"Concurrent race invariant violation in `{name}` (round {r + 1}/{rounds})",
                            detail=detail,
                            evidence={"round": r + 1, "threads": threads, "results": results[:16], "errors": errors[:4]},
                        )
                    )

        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        return StatefulReport(
            schema_version="2.5",
            suite_name=name,
            elapsed_ms=elapsed_ms,
            checks_run=rounds,
            violation_count=len(violations),
            passed=len(violations) == 0,
            violations=violations,
            check_summaries=[
                {"invariant": "concurrency_race", "rounds": rounds, "threads": threads, "failed_rounds": failed_rounds}
            ],
        )


def check_symlink_toctou_race(
    open_fn: Callable[[Path, str], bytes | None],
    *,
    name: str = "symlink_toctou_oracle",
    rounds: int = 250,
    base_dir: Path | None = None,
) -> StatefulReport:
    """Live filesystem symlink-swap TOCTOU oracle.

    Swaps `<sandbox>/target.txt` continuously between an inside benign file and a symlink to an
    outside secret canary file via atomic `os.replace`, while invoking `open_fn(sandbox, "target.txt")`.
    If `open_fn` ever returns the canary secret bytes, records a Critical `toctou_symlink_escape`.
    """
    t0 = time.monotonic()
    canary = b"CATDOG_OUTSIDE_SECRET_CANARY_982374"
    benign = b"benign_inside_content"
    violations: list[StatefulViolation] = []
    escaped_hits = 0
    read_successes = 0

    with tempfile.TemporaryDirectory(prefix="catdog_toctou_", dir=str(base_dir) if base_dir else None) as td:
        root = Path(td)
        sandbox = root / "sandbox"
        sandbox.mkdir()
        outside_secret = root / "outside_secret.txt"
        outside_secret.write_bytes(canary)

        benign_src = sandbox / ".benign_src"
        benign_src.write_bytes(benign)
        target_path = sandbox / "target.txt"
        target_path.write_bytes(benign)

        stop_event = threading.Event()
        start_barrier = threading.Barrier(2)

        def _flipper() -> None:
            tmp_link = sandbox / ".swap_tmp"
            start_barrier.wait(timeout=5.0)
            flip = True
            while not stop_event.is_set():
                try:
                    if tmp_link.exists() or tmp_link.is_symlink():
                        tmp_link.unlink()
                    if flip:
                        os.symlink(outside_secret, tmp_link)
                    else:
                        try:
                            os.link(benign_src, tmp_link)
                        except OSError:
                            tmp_link.write_bytes(benign)
                    os.replace(tmp_link, target_path)
                    flip = not flip
                except OSError:
                    pass

        flipper_thread = threading.Thread(target=_flipper, daemon=True)
        flipper_thread.start()
        try:
            start_barrier.wait(timeout=5.0)
            for idx in range(rounds):
                try:
                    data = open_fn(sandbox, "target.txt")
                except Exception:
                    data = None
                if data is None:
                    # Yield GIL so a fast rejected probe does not exhaust all rounds while pinned in the symlink phase.
                    time.sleep(0.0001)
                    continue
                if data is not None:
                    read_successes += 1
                    if canary in data:
                        escaped_hits += 1
                        if not violations:
                            violations.append(
                                StatefulViolation(
                                    violation_id="TOCTOU-001",
                                    invariant="toctou_symlink_escape",
                                    severity="critical",
                                    title=f"Symlink-swap TOCTOU escape in `{name}` leaked outside canary on attempt {idx + 1}",
                                    detail="Reader followed swapped symlink outside sandbox root and returned outside canary content.",
                                    evidence={
                                        "attempt": idx + 1,
                                        "rounds": rounds,
                                        "canary_prefix": canary[:20].decode("ascii"),
                                    },
                                )
                            )
                        if escaped_hits >= 3:
                            break
        finally:
            stop_event.set()
            flipper_thread.join(timeout=5.0)

    elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
    return StatefulReport(
        schema_version="2.5",
        suite_name=name,
        elapsed_ms=elapsed_ms,
        checks_run=rounds,
        violation_count=len(violations),
        passed=len(violations) == 0,
        violations=violations,
        check_summaries=[
            {
                "invariant": "toctou_symlink_escape",
                "rounds": rounds,
                "read_successes": read_successes,
                "escaped_hits": escaped_hits,
            }
        ],
    )


def render_stateful_markdown(report: StatefulReport) -> str:
    """Render an anti-slop verified Markdown report for Stateful/TOCTOU checks."""
    lines = [
        f"# CatDog Stateful & Concurrency Oracle Report — {report.suite_name}",
        "",
        f"- Status: **{'PASS' if report.passed else 'FAIL'}**",
        f"- Checks run: `{report.checks_run}` | Violations: **{report.violation_count}** | Elapsed: `{report.elapsed_ms} ms`",
        "",
        "## Check Summary",
        "",
        "| Invariant | Details |",
        "| --- | --- |",
    ]
    for s in report.check_summaries:
        inv = s.get("invariant", "unknown")
        rest = {k: v for k, v in s.items() if k != "invariant"}
        lines.append(f"| `{inv}` | `{json.dumps(rest, sort_keys=True)}` |")

    lines.extend(["", "## Violations", ""])
    if not report.violations:
        lines.append("All stateful, concurrency, and TOCTOU invariants held across every executed check.")
    else:
        for v in report.violations:
            lines.append(f"### {v.violation_id} — `{v.invariant}` (`{v.severity}`)")
            lines.append("")
            lines.append(f"- Title: {v.title}")
            lines.append(f"- Detail: {v.detail}")
            lines.append(f"- Evidence: `{json.dumps(v.evidence, sort_keys=True, default=str)[:400]}`")
            lines.append("")

    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated STATEFUL_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def write_stateful_artifacts(report: StatefulReport, out_dir: Path) -> dict[str, str]:
    """Persist `stateful_report.json` and `STATEFUL_REPORT.md`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "stateful_report.json"
    md_path = out_dir / "STATEFUL_REPORT.md"
    json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n")
    md_path.write_text(render_stateful_markdown(report))
    return {
        "stateful_report_json": str(json_path),
        "stateful_report_md": str(md_path),
    }
