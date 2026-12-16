"""Metamorphic self-differential oracles, witness shrinker, and Rust mutator bridge."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class MetamorphicResult:
    law_id: str
    law_kind: str  # "cut_and_paste_swap" | "order_invariance" | "composition_monotonicity" | "canonical_roundtrip" | "sibling_parity" | "wrapper_transparency"
    passed: bool
    adapter_id: str
    detail: str
    witness: dict[str, Any] = field(default_factory=dict)


def run_cut_and_paste_oracle(
    law_id: str,
    adapter_id: str,
    eval_fn: Callable[[dict[str, Any]], bool],
    valid_a: dict[str, Any],
    valid_b: dict[str, Any],
    swapped_ab: dict[str, Any],
) -> MetamorphicResult:
    """Valid (A1, B1) and Valid (A2, B2) MUST NOT accept swapped (A1, B2)."""
    ok_a = eval_fn(valid_a)
    ok_b = eval_fn(valid_b)
    if not (ok_a and ok_b):
        return MetamorphicResult(
            law_id=law_id,
            law_kind="cut_and_paste_swap",
            passed=True,
            adapter_id=adapter_id,
            detail=f"precondition skipped (valid_a={ok_a}, valid_b={ok_b})",
        )
    ok_swap = eval_fn(swapped_ab)
    if ok_swap:
        return MetamorphicResult(
            law_id=law_id,
            law_kind="cut_and_paste_swap",
            passed=False,
            adapter_id=adapter_id,
            detail="VIOLATION: swapped sub-proof (A1, B2) ACCEPTED while both baselines passed",
            witness={"swapped_keys": list(swapped_ab.keys())},
        )
    return MetamorphicResult(
        law_id=law_id,
        law_kind="cut_and_paste_swap",
        passed=True,
        adapter_id=adapter_id,
        detail="swapped sub-proof rejected as required",
    )


def run_order_invariance_oracle(
    law_id: str,
    adapter_id: str,
    eval_fn: Callable[[dict[str, Any]], Any],
    req_ab: dict[str, Any],
    req_ba: dict[str, Any],
) -> MetamorphicResult:
    """Merge(A, B) MUST yield the same security decision as Merge(B, A)."""
    r_ab = eval_fn(req_ab)
    r_ba = eval_fn(req_ba)
    if r_ab != r_ba:
        return MetamorphicResult(
            law_id=law_id,
            law_kind="order_invariance",
            passed=False,
            adapter_id=adapter_id,
            detail=f"VIOLATION: Merge(A,B)={r_ab!r} != Merge(B,A)={r_ba!r}",
            witness={"ab": r_ab, "ba": r_ba},
        )
    return MetamorphicResult(
        law_id=law_id,
        law_kind="order_invariance",
        passed=True,
        adapter_id=adapter_id,
        detail=f"order-invariant ({r_ab!r})",
    )


def run_composition_monotonicity_oracle(
    law_id: str,
    adapter_id: str,
    requires_control_fn: Callable[[dict[str, Any]], bool],
    strict_only: dict[str, Any],
    composed_with_base: dict[str, Any],
) -> MetamorphicResult:
    """Adding a base/lenient object MUST NOT erase a strict control requirement."""
    s_req = requires_control_fn(strict_only)
    c_req = requires_control_fn(composed_with_base)
    if s_req and not c_req:
        return MetamorphicResult(
            law_id=law_id,
            law_kind="composition_monotonicity",
            passed=False,
            adapter_id=adapter_id,
            detail="VIOLATION: strict control enforced alone (True) but erased when composed (False)",
            witness={"strict_only": s_req, "composed": c_req},
        )
    return MetamorphicResult(
        law_id=law_id,
        law_kind="composition_monotonicity",
        passed=True,
        adapter_id=adapter_id,
        detail=f"monotonic (strict={s_req}, composed={c_req})",
    )


def run_canonical_roundtrip_oracle(
    law_id: str,
    adapter_id: str,
    eval_fn: Callable[[dict[str, Any]], bool],
    canonical_req: dict[str, Any],
    non_canonical_req: dict[str, Any],
) -> MetamorphicResult:
    """Strict parsers must reject non-canonical re-encodings of a valid artifact."""
    c_ok = eval_fn(canonical_req)
    nc_ok = eval_fn(non_canonical_req)
    if nc_ok:
        return MetamorphicResult(
            law_id=law_id,
            law_kind="canonical_roundtrip",
            passed=False,
            adapter_id=adapter_id,
            detail=f"VIOLATION: non-canonical encoding ACCEPTED (canonical={c_ok}, non_canonical={nc_ok})",
        )
    return MetamorphicResult(
        law_id=law_id,
        law_kind="canonical_roundtrip",
        passed=True,
        adapter_id=adapter_id,
        detail=f"canonical={c_ok}, non_canonical={nc_ok}",
    )


def shrink_bytes(data: bytes, still_triggers: Callable[[bytes], bool], max_steps: int = 128) -> bytes:
    """Delta-debugging byte shrinker: minimizes a failing witness while preserving `still_triggers`."""
    if not data or not still_triggers(data):
        return data
    cur = data
    steps = 0
    chunk = max(1, len(cur) // 2)
    while chunk >= 1 and steps < max_steps:
        improved = False
        i = 0
        while i < len(cur) and steps < max_steps:
            candidate = cur[:i] + cur[i + chunk :]
            steps += 1
            if candidate and still_triggers(candidate):
                cur = candidate
                improved = True
            else:
                i += chunk
        if not improved:
            chunk //= 2
    return cur


def shrink_json_dict(obj: dict[str, Any], still_triggers: Callable[[dict[str, Any]], bool]) -> dict[str, Any]:
    """Minimizes a failing JSON request dict by dropping non-essential keys."""
    if not still_triggers(obj):
        return obj
    cur = dict(obj)
    for key in list(cur.keys()):
        if key == "op":
            continue
        candidate = {k: v for k, v in cur.items() if k != key}
        if still_triggers(candidate):
            cur = candidate
    return cur


def call_rust_mutator(
    fmt: str,
    op: str,
    data: bytes,
    repo_root: Path | None = None,
) -> tuple[bytes, str]:
    """Invoke `catdog-mutators` for deterministic structural mutation."""
    from catdog.binaries import find_mutators_bin

    binary = find_mutators_bin(repo_root)
    proc = subprocess.run(
        [str(binary), "mutate", "--format", fmt, "--op", op, "--hex", data.hex()],
        capture_output=True,
        text=True,
        check=False,
    )
    resp = json.loads(proc.stdout)
    if not resp.get("ok"):
        raise ValueError(resp.get("err", "mutation failed"))
    return bytes.fromhex(resp["hex"]), resp.get("note", "")
