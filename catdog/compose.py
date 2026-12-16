"""Composed Pipeline Oracle (`catdog compose`): multi-node semantic split-brain and metamorphic runner.

Executes 2- to N-node pipelines (`decider_vs_executor`, `n_way_peer`, `metamorphic_self`)
against identical raw byte sequences / structured polyglot corpora, compares normalized
semantic projections across nodes, and emits machine-readable matrices, Markdown reports
(anti-slop verified), and dark-mode HTML dashboards.
"""

from __future__ import annotations

import base64
import html
import io
import json
import math
import os
import select
import signal
import struct
import subprocess
import tarfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from catdog.falsifier import EvidenceLedger
from catdog.packet import lint_anti_slop
from catdog.schema import FalsifiedCandidate, VerifiedFinding


@dataclass
class ComposedInput:
    """Single deterministic test input delivered identically to all pipeline nodes."""

    input_id: str
    category: str
    title: str
    spec_ref: str
    severity: str = "high"  # "critical" | "high" | "medium" | "low"
    payload_b64: str = ""
    payload_meta: dict[str, Any] = field(default_factory=dict)
    expected_invariant: str = ""
    notes: str = ""

    @classmethod
    def from_bytes(
        cls,
        input_id: str,
        category: str,
        title: str,
        raw: bytes,
        *,
        spec_ref: str = "",
        severity: str = "high",
        payload_meta: dict[str, Any] | None = None,
        expected_invariant: str = "",
        notes: str = "",
    ) -> "ComposedInput":
        return cls(
            input_id=input_id,
            category=category,
            title=title,
            spec_ref=spec_ref,
            severity=severity,
            payload_b64=base64.b64encode(raw).decode("ascii"),
            payload_meta=dict(payload_meta or {}),
            expected_invariant=expected_invariant,
            notes=notes,
        )

    def raw_bytes(self) -> bytes:
        return base64.b64decode(self.payload_b64) if self.payload_b64 else b""

    def to_request(self) -> dict[str, Any]:
        return {
            "op": "eval",
            "input_id": self.input_id,
            "category": self.category,
            "payload_b64": self.payload_b64,
            "meta": self.payload_meta,
        }


@dataclass
class PipelineNode:
    """One participating node in a composed pipeline (decider, executor, or peer)."""

    name: str
    role: str  # "decider" | "executor" | "peer" | "reference" | "variant"
    repo_slug: str = ""
    language: str = "unknown"
    command: list[str] | None = None
    callable_fn: Callable[[ComposedInput], dict[str, Any]] | None = field(default=None, repr=False)
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    persistent: bool = True
    timeout: float = 15.0

    def public_meta(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "repo_slug": self.repo_slug,
            "language": self.language,
            "mode": "callable" if self.callable_fn is not None else ("ndjson" if self.persistent else "oneshot"),
        }


@dataclass
class NodeVerdict:
    """Normalized per-node outcome on a single ComposedInput."""

    node_name: str
    role: str
    repo_slug: str
    status: str  # "ALLOW" | "DENY" | "CLEAN" | "DANGEROUS" | "PARSE_ERROR" | "CRASH" | "TIMEOUT" | "UNSUPPORTED"
    accepted: bool = False
    dangerous: bool = False
    normalized: Any = None
    elapsed_ms: float = 0.0
    err: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class ComposedRow:
    """Cross-node evaluation result for one ComposedInput."""

    input_id: str
    category: str
    title: str
    spec_ref: str
    severity: str
    expected_invariant: str
    diverged: bool
    verdict_kind: str  # "CONSENSUS_SAFE" | "CONSENSUS_REJECT" | "CONSENSUS_DANGEROUS" | "ALL_UNSUPPORTED" | "PARTIAL_UNSUPPORTED" | "SPLIT_BRAIN_BYPASS" | "SEMANTIC_PROJECTION_SPLIT" | "PEER_SEMANTIC_SPLIT" | "METAMORPHIC_VIOLATION" | "PARSE_ASYMMETRY" | "CRASH_OR_ERROR"
    reason: str
    verdicts: dict[str, NodeVerdict] = field(default_factory=dict)


VALID_PIPELINE_MODES = frozenset({"decider_vs_executor", "n_way_peer", "metamorphic_self"})


@dataclass
class PipelineSpec:
    """Complete composed pipeline specification."""

    pipeline_id: str
    name: str
    mode: str  # "decider_vs_executor" | "n_way_peer" | "metamorphic_self"
    nodes: list[PipelineNode]
    inputs: list[ComposedInput]
    divergence_predicate: Callable[[ComposedInput, dict[str, NodeVerdict]], tuple[bool, str, str]] | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        _validate_pipeline_spec(self, check_roles=False)


def _validate_pipeline_spec(spec: PipelineSpec, *, check_roles: bool = True) -> None:
    if spec.mode not in VALID_PIPELINE_MODES:
        raise ValueError(f"Unknown pipeline mode: {spec.mode!r} (valid: {sorted(VALID_PIPELINE_MODES)})")
    seen: set[str] = set()
    for node in spec.nodes:
        if node.name in seen:
            raise ValueError(f"Duplicate pipeline node name: {node.name!r}")
        seen.add(node.name)
    if check_roles:
        if spec.mode == "decider_vs_executor":
            invalid_roles = sorted({n.role for n in spec.nodes if n.role not in ("decider", "executor")})
            if invalid_roles:
                raise ValueError(
                    f"Pipeline mode `decider_vs_executor` only permits roles `decider` and `executor`, got {invalid_roles} "
                    "(set explicit node `role` fields or use `mode: n_way_peer`)."
                )
            has_decider = any(n.role == "decider" for n in spec.nodes)
            has_executor = any(n.role == "executor" for n in spec.nodes)
            if not (has_decider and has_executor):
                raise ValueError(
                    "Pipeline mode `decider_vs_executor` requires at least one `decider` node and one `executor` node "
                    "(set explicit node `role` fields or use `mode: n_way_peer`)."
                )
        elif spec.mode == "metamorphic_self":
            invalid_roles = sorted({n.role for n in spec.nodes if n.role not in ("reference", "variant")})
            if invalid_roles:
                raise ValueError(
                    f"Pipeline mode `metamorphic_self` only permits roles `reference` and `variant`, got {invalid_roles}."
                )
            has_ref = any(n.role == "reference" for n in spec.nodes)
            has_var = any(n.role == "variant" for n in spec.nodes)
            if not (has_ref and has_var):
                raise ValueError(
                    "Pipeline mode `metamorphic_self` requires at least one `reference` node and one `variant` node."
                )
        elif spec.mode == "n_way_peer":
            invalid_roles = sorted({n.role for n in spec.nodes if n.role != "peer"})
            if invalid_roles:
                raise ValueError(
                    f"Pipeline mode `n_way_peer` only permits role `peer`, got {invalid_roles}."
                )
            if len(spec.nodes) < 2:
                raise ValueError(
                    f"Pipeline mode `n_way_peer` requires at least 2 `peer` nodes (got {len(spec.nodes)})."
                )


@dataclass
class ComposedReport:
    """Full execution report from ComposedOracleRunner."""

    schema_version: str
    pipeline_id: str
    name: str
    mode: str
    elapsed_ms: int
    nodes: list[dict[str, Any]]
    total_inputs: int
    divergence_count: int
    summary: dict[str, int]
    rows: list[ComposedRow]
    error_count: int = 0
    unsupported_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


EXECUTION_ERROR_STATUSES = frozenset({"CRASH", "TIMEOUT", "ERROR", "CRASH_OR_ERROR", "CRASH_OR_PANIC"})
_VALID_DECISION_STATUSES = frozenset({"ALLOW", "ACCEPT", "CLEAN", "DENY", "REJECT", "DANGEROUS", "PARSE_ERROR"})
_ALL_KNOWN_VERDICT_STATUSES = _VALID_DECISION_STATUSES | EXECUTION_ERROR_STATUSES | frozenset({"UNSUPPORTED"})
_DECISION_KEYS = ("accepted", "allowed", "dangerous", "executed_danger")
_BOOL_CONTROL_KEYS = (
    "ok",
    "unsupported",
    "timeout",
    "crash",
    "panic",
    "parse_error",
    "accepted",
    "allowed",
    "dangerous",
    "executed_danger",
)


def _sanitize_utf8_text(text: str) -> str:
    """Ensure text contains only well-formed Unicode scalar values (replacing lone surrogates)."""
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _reject_nonstandard_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant not allowed: {token!r}")


def _parse_strict_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float overflow not allowed: {token!r}")
    return val


def _parse_strict_finite_int(token: str) -> int:
    val = int(token)
    try:
        if not math.isfinite(float(val)):
            raise ValueError(f"JSON integer exceeds IEEE-754 finite range: {token[:32]!r}")
    except OverflowError as exc:
        raise ValueError(f"JSON integer exceeds IEEE-754 finite range: {token[:32]!r}") from exc
    return val


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key not allowed: {k!r}")
        out[k] = v
    return out


_MAX_JSON_NESTING_DEPTH = 128


def _find_invalid_json_value(obj: Any) -> str | None:
    """Iteratively validate obj: no non-finite floats, lone UTF-16 surrogates, non-string keys, cycles, or excessive depth."""
    stack: list[tuple[Any, bool, int]] = [(obj, False, 0)]
    ancestors: set[int] = set()
    while stack:
        cur, exiting, depth = stack.pop()
        if exiting:
            ancestors.discard(cur)
            continue
        if depth > _MAX_JSON_NESTING_DEPTH:
            return f"excessive JSON nesting depth (>{_MAX_JSON_NESTING_DEPTH})"
        if isinstance(cur, float):
            if not math.isfinite(cur):
                return "non-finite float (NaN/Infinity)"
            continue
        if isinstance(cur, int) and not isinstance(cur, bool):
            try:
                if not math.isfinite(float(cur)):
                    return "integer exceeds IEEE-754 finite double range"
            except OverflowError:
                return "integer exceeds IEEE-754 finite double range"
            continue
        if isinstance(cur, str):
            try:
                cur.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                return "unpaired UTF-16 surrogate in string"
            continue
        if isinstance(cur, dict):
            cid = id(cur)
            if cid in ancestors:
                return "circular reference in object"
            ancestors.add(cid)
            stack.append((cid, True, depth))
            next_depth = depth + 1
            for k, v in cur.items():
                if not isinstance(k, str):
                    return f"non-string JSON object key ({type(k).__name__})"
                try:
                    k.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    return "unpaired UTF-16 surrogate in object key"
                stack.append((v, False, next_depth))
            continue
        if isinstance(cur, (list, tuple)):
            cid = id(cur)
            if cid in ancestors:
                return "circular reference in array"
            ancestors.add(cid)
            stack.append((cid, True, depth))
            next_depth = depth + 1
            for item in cur:
                stack.append((item, False, next_depth))
    return None


def _serialize_worker_request(req: dict[str, Any]) -> bytes:
    """Strictly validate and serialize an NDJSON worker request (shared across persistent & one-shot modes)."""
    bad = _find_invalid_json_value(req)
    if bad is not None:
        raise ValueError(f"invalid worker request payload ({bad})")
    return (json.dumps(req, allow_nan=False) + "\n").encode("utf-8")


def _parse_strict_ndjson_line(line_bytes: bytes) -> dict[str, Any]:
    """Decode strict UTF-8 and parse strict RFC 8259 JSON object (no NaN/Infinity/overflow/duplicate keys/surrogates)."""
    line_text = line_bytes.decode("utf-8", errors="strict")
    parsed = json.loads(
        line_text,
        parse_constant=_reject_nonstandard_json_constant,
        parse_float=_parse_strict_finite_float,
        parse_int=_parse_strict_finite_int,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"worker reply must be a JSON object, got {type(parsed).__name__}")
    bad = _find_invalid_json_value(parsed)
    if bad is not None:
        raise ValueError(f"invalid JSON value: {bad}")
    return parsed


def _normalize_verdict(node: PipelineNode, raw: dict[str, Any], elapsed_ms: float) -> NodeVerdict:
    if not isinstance(raw, dict):
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="CRASH",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=f"non-dict node response: {type(raw).__name__}",
        )
    bad_val = _find_invalid_json_value(raw)
    if bad_val is not None:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=_sanitize_utf8_text(f"malformed worker response ({bad_val})"),
            raw={},
        )
    try:
        # Deep-snapshot through strict JSON so caller-side dict mutation after validation cannot corrupt stored verdicts.
        raw_snapshot_json = json.dumps(raw, allow_nan=False)
        raw = json.loads(raw_snapshot_json)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=_sanitize_utf8_text(f"malformed worker response (non-JSON-serializable value: {exc})"),
            raw={},
        )
    if "status" in raw and (not isinstance(raw["status"], str) or not raw["status"].strip()):
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=f"malformed worker response (status must be non-empty string, got {raw['status']!r})",
            raw=raw,
        )
    for bool_key in _BOOL_CONTROL_KEYS:
        if bool_key in raw and not isinstance(raw[bool_key], bool):
            return NodeVerdict(
                node_name=node.name,
                role=node.role,
                repo_slug=node.repo_slug,
                status="ERROR",
                accepted=False,
                dangerous=False,
                elapsed_ms=round(elapsed_ms, 2),
                err=f"malformed worker response ({bool_key} must be boolean, got {type(raw[bool_key]).__name__})",
                raw=raw,
            )
    raw_status = raw["status"].strip().upper() if "status" in raw else ""
    if raw_status and raw_status not in _ALL_KNOWN_VERDICT_STATUSES:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=f"unrecognized worker status: {raw_status!r}",
            raw=raw,
        )
    if "accepted" in raw and "allowed" in raw and raw["accepted"] != raw["allowed"]:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err="contradictory worker verdict: accepted != allowed",
            raw=raw,
        )
    if "dangerous" in raw and "executed_danger" in raw and raw["dangerous"] != raw["executed_danger"]:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err="contradictory worker verdict: dangerous != executed_danger",
            raw=raw,
        )
    if raw.get("timeout"):
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="TIMEOUT",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", "timeout")),
            raw=raw,
        )
    if raw.get("crash") or raw.get("panic"):
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="CRASH",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", "crash")),
            raw=raw,
        )
    if raw_status in EXECUTION_ERROR_STATUSES:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status=raw_status,
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", raw_status.lower())),
            raw=raw,
        )
    if raw.get("ok") is False:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", "worker returned ok=false")),
            raw=raw,
        )
    acc_opt: bool | None = raw["accepted"] if "accepted" in raw else raw.get("allowed")
    dang_opt: bool | None = raw["dangerous"] if "dangerous" in raw else raw.get("executed_danger")
    is_unsupported = bool(raw.get("unsupported")) or raw_status == "UNSUPPORTED"
    is_parse_error = bool(raw.get("parse_error")) or raw_status == "PARSE_ERROR"

    contradiction: str | None = None
    if is_unsupported and is_parse_error:
        contradiction = "unsupported cannot be combined with parse_error"
    elif is_unsupported:
        if raw_status and raw_status != "UNSUPPORTED":
            contradiction = f"unsupported conflicts with status={raw_status}"
        elif raw_status == "UNSUPPORTED" and raw.get("unsupported") is False:
            contradiction = "status=UNSUPPORTED conflicts with unsupported=false"
        elif acc_opt is True or dang_opt is True:
            contradiction = "unsupported cannot be paired with accepted/allowed=true or dangerous/executed_danger=true"
    elif is_parse_error:
        if raw_status and raw_status != "PARSE_ERROR":
            contradiction = f"parse_error conflicts with status={raw_status}"
        elif raw_status == "PARSE_ERROR" and raw.get("parse_error") is False:
            contradiction = "status=PARSE_ERROR conflicts with parse_error=false"
        elif acc_opt is True:
            contradiction = "parse_error cannot be paired with accepted/allowed=true"
    elif raw_status in ("ALLOW", "ACCEPT", "CLEAN"):
        if acc_opt is False or dang_opt is True:
            contradiction = f"status={raw_status} conflicts with accepted={acc_opt} dangerous={dang_opt}"
    elif raw_status in ("DENY", "REJECT"):
        if acc_opt is True or dang_opt is True:
            contradiction = f"status={raw_status} conflicts with accepted={acc_opt} dangerous={dang_opt}"
    elif raw_status == "DANGEROUS":
        if dang_opt is False:
            contradiction = "status=DANGEROUS conflicts with dangerous/executed_danger=false"

    if contradiction is not None:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=f"contradictory worker verdict: {contradiction}",
            raw=raw,
        )

    if is_unsupported:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="UNSUPPORTED",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", "unsupported")),
            raw=raw,
        )
    if is_parse_error:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="PARSE_ERROR",
            accepted=False,
            dangerous=bool(dang_opt),
            normalized=raw.get("normalized"),
            elapsed_ms=round(elapsed_ms, 2),
            err=str(raw.get("err", "parse_error")),
            raw=raw,
        )
    has_decision_key = any(k in raw for k in _DECISION_KEYS)
    if not has_decision_key and not raw_status:
        return NodeVerdict(
            node_name=node.name,
            role=node.role,
            repo_slug=node.repo_slug,
            status="ERROR",
            accepted=False,
            dangerous=False,
            elapsed_ms=round(elapsed_ms, 2),
            err=f"malformed worker response (missing decision field): {str(raw)[:160]}",
            raw=raw,
        )
    if acc_opt is not None:
        accepted = acc_opt
    elif raw_status in ("ALLOW", "ACCEPT", "CLEAN"):
        accepted = True
    else:
        accepted = False
    dangerous = bool(dang_opt) or (raw_status == "DANGEROUS")
    status = raw_status
    if not status:
        if dangerous:
            status = "DANGEROUS"
        elif accepted:
            status = "CLEAN" if node.role == "decider" else "ALLOW"
        else:
            status = "DENY"
    return NodeVerdict(
        node_name=node.name,
        role=node.role,
        repo_slug=node.repo_slug,
        status=status,
        accepted=accepted,
        dangerous=dangerous,
        normalized=raw.get("normalized"),
        elapsed_ms=round(elapsed_ms, 2),
        err=str(raw.get("err", "")),
        raw=raw,
    )


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str)


def default_divergence_predicate(
    mode: str,
    inp: ComposedInput,
    verdicts: dict[str, NodeVerdict],
) -> tuple[bool, str, str]:
    """Classify cross-node verdicts into a behavioral divergence, infra error, or consensus verdict."""
    if not verdicts:
        return False, "CRASH_OR_ERROR", "No node verdicts recorded for input."
    if mode not in VALID_PIPELINE_MODES:
        return False, "CRASH_OR_ERROR", f"Unknown pipeline mode: {mode!r}."

    all_verdicts = list(verdicts.values())
    if mode == "decider_vs_executor":
        invalid_roles = sorted({v.role for v in all_verdicts if v.role not in ("decider", "executor")})
        if invalid_roles:
            return (
                False,
                "CRASH_OR_ERROR",
                f"Invalid decider_vs_executor node role(s): {invalid_roles} (expected only `decider` and `executor`).",
            )
        if not any(v.role == "decider" for v in all_verdicts) or not any(v.role == "executor" for v in all_verdicts):
            return (
                False,
                "CRASH_OR_ERROR",
                "Invalid decider_vs_executor configuration: requires at least one `decider` and one `executor` node.",
            )
    elif mode == "metamorphic_self":
        invalid_roles = sorted({v.role for v in all_verdicts if v.role not in ("reference", "variant")})
        if invalid_roles:
            return (
                False,
                "CRASH_OR_ERROR",
                f"Invalid metamorphic_self node role(s): {invalid_roles} (expected only `reference` and `variant`).",
            )
        if not any(v.role == "reference" for v in all_verdicts) or not any(v.role == "variant" for v in all_verdicts):
            return (
                False,
                "CRASH_OR_ERROR",
                "Invalid metamorphic_self configuration: requires at least one `reference` and one `variant` node.",
            )
    else:
        invalid_roles = sorted({v.role for v in all_verdicts if v.role != "peer"})
        if invalid_roles:
            return (
                False,
                "CRASH_OR_ERROR",
                f"Invalid n_way_peer node role(s): {invalid_roles} (expected only `peer`).",
            )
        if len(all_verdicts) < 2:
            return (
                False,
                "CRASH_OR_ERROR",
                f"Invalid n_way_peer configuration: requires at least 2 `peer` nodes (got {len(all_verdicts)}).",
            )

    active = [v for v in all_verdicts if v.status != "UNSUPPORTED"]
    unsupported = [v for v in all_verdicts if v.status == "UNSUPPORTED"]
    if not active:
        return False, "ALL_UNSUPPORTED", "All nodes returned UNSUPPORTED; input was not evaluated."

    crashes = [v.node_name for v in active if v.status in EXECUTION_ERROR_STATUSES]
    if crashes:
        return False, "CRASH_OR_ERROR", f"Infrastructure error/crash/timeout (not behavioral divergence): {', '.join(crashes)}"

    u_names = ", ".join(v.node_name for v in unsupported)

    if mode == "decider_vs_executor":
        deciders = [v for v in active if v.role == "decider"]
        executors = [v for v in active if v.role == "executor"]
        if not deciders or not executors:
            return (
                False,
                "PARTIAL_UNSUPPORTED",
                f"Incomplete decider-vs-executor comparison: node(s) [{u_names}] returned UNSUPPORTED.",
            )
        deciders_allow = [v for v in deciders if v.accepted and not v.dangerous]
        executors_danger = [v for v in executors if v.dangerous]

        if deciders_allow and executors_danger:
            d_names = ", ".join(v.node_name for v in deciders_allow)
            e_names = ", ".join(v.node_name for v in executors_danger)
            return (
                True,
                "SPLIT_BRAIN_BYPASS",
                f"Decider(s) [{d_names}] allowed/marked clean while Executor(s) [{e_names}] reached dangerous state.",
            )

        danger_any = [v.node_name for v in active if v.dangerous]
        if danger_any:
            return (
                True,
                "CONSENSUS_DANGEROUS",
                f"Dangerous state reached by [{', '.join(danger_any)}].",
            )

        # Check semantic projection divergence when both decider and executor accept the input.
        executors_allow = [v for v in executors if v.accepted]
        for d in deciders_allow:
            if d.normalized is None:
                continue
            d_proj = _canonical_json(d.normalized)
            for e in executors_allow:
                if e.normalized is None:
                    continue
                e_proj = _canonical_json(e.normalized)
                if d_proj != e_proj:
                    return (
                        True,
                        "SEMANTIC_PROJECTION_SPLIT",
                        f"Decider `{d.node_name}` projected {d_proj} while Executor `{e.node_name}` projected {e_proj}.",
                    )

        if unsupported:
            return (
                False,
                "PARTIAL_UNSUPPORTED",
                f"No divergence across active nodes, but node(s) [{u_names}] returned UNSUPPORTED.",
            )

        executors_parse_err = [v for v in executors if v.status == "PARSE_ERROR"]
        if deciders_allow and executors_parse_err:
            return (
                False,
                "PARSE_ASYMMETRY",
                f"Decider allowed while executor returned parse error ({', '.join(v.node_name for v in executors_parse_err)}).",
            )
        if not deciders_allow and not executors_danger:
            return False, "CONSENSUS_REJECT", "All deciders rejected and no executor reached dangerous state."
        return False, "CONSENSUS_SAFE", "Deciders and executors agreed with no dangerous divergence."

    if mode == "metamorphic_self":
        refs = [v for v in active if v.role == "reference"]
        variants = [v for v in active if v.role == "variant"]
        if not refs or not variants:
            return (
                False,
                "PARTIAL_UNSUPPORTED",
                f"Incomplete metamorphic comparison: node(s) [{u_names}] returned UNSUPPORTED.",
            )
        ref = refs[0]
        for peer in refs[1:] + variants:
            if ref.accepted != peer.accepted:
                direction = "FAIL-OPEN" if (not ref.accepted and peer.accepted) else "FAIL-CLOSED"
                return (
                    True,
                    "METAMORPHIC_VIOLATION",
                    f"{direction}: reference `{ref.node_name}`={ref.status} vs variant `{peer.node_name}`={peer.status}.",
                )
            if ref.dangerous != peer.dangerous:
                return (
                    True,
                    "METAMORPHIC_VIOLATION",
                    f"Danger mismatch: reference `{ref.node_name}` dangerous={ref.dangerous} vs `{peer.node_name}` dangerous={peer.dangerous}.",
                )
            if ref.normalized is not None and peer.normalized is not None:
                if _canonical_json(ref.normalized) != _canonical_json(peer.normalized):
                    return (
                        True,
                        "METAMORPHIC_VIOLATION",
                        f"Projection mismatch between `{ref.node_name}` and `{peer.node_name}`.",
                    )
        if any(v.dangerous for v in active):
            return (
                True,
                "CONSENSUS_DANGEROUS",
                f"All {len(active)} active metamorphic nodes reached DANGEROUS state.",
            )
        if unsupported:
            return (
                False,
                "PARTIAL_UNSUPPORTED",
                f"Active metamorphic nodes agreed, but node(s) [{u_names}] returned UNSUPPORTED.",
            )
        return (
            False,
            "CONSENSUS_SAFE" if ref.accepted else "CONSENSUS_REJECT",
            f"All {len(active)} modes agreed ({ref.status}).",
        )

    # Default: n_way_peer
    if len(active) < 2:
        return (
            False,
            "PARTIAL_UNSUPPORTED",
            f"Incomplete peer comparison: only {len(active)} active node(s); [{u_names}] returned UNSUPPORTED.",
        )

    danger_nodes = [v for v in active if v.dangerous]
    safe_nodes = [v for v in active if not v.dangerous]
    if danger_nodes and safe_nodes:
        return (
            True,
            "SPLIT_BRAIN_BYPASS",
            f"Peer boundary escape/danger in [{', '.join(v.node_name for v in danger_nodes)}] "
            f"while [{', '.join(v.node_name for v in safe_nodes)}] confined or rejected.",
        )
    if danger_nodes:
        return (
            True,
            "CONSENSUS_DANGEROUS",
            f"All {len(danger_nodes)} active peers reached DANGEROUS state.",
        )

    accepting = [v for v in active if v.accepted]
    rejecting = [v for v in active if not v.accepted]
    if accepting and rejecting:
        return (
            True,
            "PEER_SEMANTIC_SPLIT",
            f"Peer acceptance split: accept=[{', '.join(v.node_name for v in accepting)}] vs "
            f"reject=[{', '.join(v.node_name for v in rejecting)}].",
        )

    # All accepted: check whether their semantic projections disagree.
    projections: dict[str, list[str]] = {}
    for v in accepting:
        if v.normalized is not None:
            key = _canonical_json(v.normalized)
            projections.setdefault(key, []).append(v.node_name)
    if len(projections) > 1:
        summary_parts = [f"{nodes}=>{proj}" for proj, nodes in projections.items()]
        return (
            True,
            "SEMANTIC_PROJECTION_SPLIT",
            "Accepting peers disagreed on semantic value: " + " | ".join(summary_parts[:4]),
        )

    if unsupported:
        return (
            False,
            "PARTIAL_UNSUPPORTED",
            f"Active peers agreed, but node(s) [{u_names}] returned UNSUPPORTED.",
        )

    if accepting:
        return False, "CONSENSUS_SAFE", f"All {len(accepting)} peers accepted with identical projection."
    return False, "CONSENSUS_REJECT", f"All {len(rejecting)} peers rejected."


class _PersistentWorker:
    """Thin persistent NDJSON subprocess wrapper for fast multi-input pipeline execution."""

    def __init__(self, node: PipelineNode, *, post_read_exit_grace_s: float = 0.0) -> None:
        self.node = node
        self.proc: subprocess.Popen[bytes] | None = None
        self.post_read_exit_grace_s = max(0.0, float(post_read_exit_grace_s))
        self.generation: int = 0
        self._stdout_buf: bytearray = bytearray()
        self._failed_generations: list[tuple[int, str]] = []

    def _start(self) -> None:
        assert self.node.command is not None
        env = os.environ.copy()
        env.update(self.node.env)
        self._stdout_buf = bytearray()
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": self.node.cwd,
            "env": env,
            "bufsize": 0,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        self.proc = subprocess.Popen(self.node.command, **popen_kwargs)
        if hasattr(os, "set_blocking"):
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    try:
                        os.set_blocking(stream.fileno(), False)
                    except OSError:
                        pass
        self.generation += 1

    def _record_failed_generation(self, gen: int, err: str) -> None:
        if gen > 0 and err:
            self._failed_generations.append((gen, err))

    def consume_failed_generations(self) -> list[tuple[int, str]]:
        """Return and clear all failed (generation, err) pairs accumulated since the last check."""
        failed = self._failed_generations
        self._failed_generations = []
        return failed

    def _drain_stderr_nonblocking(self, proc: subprocess.Popen[bytes] | None = None, max_bytes: int = 1024) -> str:
        """Read immediately available stderr bytes without blocking, even if stderr stays open."""
        target = proc or self.proc
        if target is None or target.stderr is None:
            return ""
        try:
            fd = target.stderr.fileno()
        except Exception:
            return ""
        chunks: list[bytes] = []
        total = 0
        for _ in range(8):
            if total >= max_bytes:
                break
            try:
                ready, _, _ = select.select([fd], [], [], 0.0)
                if not ready:
                    break
                chunk = os.read(fd, max_bytes - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            except BlockingIOError:
                break
            except OSError:
                break
        return b"".join(chunks).decode("utf-8", errors="replace").strip()

    @staticmethod
    def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    @staticmethod
    def _pgid_alive(pgid: int) -> bool:
        if os.name != "posix" or not hasattr(os, "killpg"):
            return False
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def _terminate_proc(self, proc: subprocess.Popen[bytes]) -> tuple[int | None, str]:
        """Terminate leader and all same-group descendants (SIGTERM -> SIGKILL), drain stderr, and close pipes."""
        pgid = proc.pid
        rc = proc.poll()
        use_pgid = os.name == "posix" and hasattr(os, "killpg")
        if rc is None or (use_pgid and self._pgid_alive(pgid)):
            if use_pgid:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if rc is None:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
            elif rc is None:
                try:
                    proc.terminate()
                except Exception:
                    pass

            grace_deadline = time.monotonic() + 0.35
            while time.monotonic() < grace_deadline:
                if rc is None:
                    rc = proc.poll()
                if rc is not None and (not use_pgid or not self._pgid_alive(pgid)):
                    break
                time.sleep(0.01)

        if rc is None or (use_pgid and self._pgid_alive(pgid)):
            if use_pgid:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if rc is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
            elif rc is None:
                try:
                    proc.kill()
                except Exception:
                    pass

            if rc is None:
                try:
                    rc = proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    rc = proc.poll()
            if use_pgid:
                kill_deadline = time.monotonic() + 0.5
                while time.monotonic() < kill_deadline and self._pgid_alive(pgid):
                    time.sleep(0.01)

        stderr_tail = self._drain_stderr_nonblocking(proc)
        self._close_pipes(proc)
        return rc, stderr_tail

    def _write_request(self, proc: subprocess.Popen[bytes], payload: bytes, deadline: float) -> str:
        """Write payload to non-blocking proc.stdin while rejecting unsolicited stdout before final newline.

        Writes the JSON body first, verifies stdout is silent before delivering the terminating ``\\n``,
        and returns '', 'timeout', 'broken_pipe', or 'unsolicited_stdout'.
        """
        assert proc.stdin is not None and proc.stdout is not None
        stdin_fd = proc.stdin.fileno()
        stdout_fd = proc.stdout.fileno()
        segments = [payload[:-1], payload[-1:]] if len(payload) > 1 and payload.endswith(b"\n") else [payload]

        for seg in segments:
            view = memoryview(seg)
            sent = 0
            while sent < len(seg):
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    return "timeout"
                try:
                    readable, writable, _ = select.select([stdout_fd], [stdin_fd], [], min(rem, 0.05))
                except OSError:
                    return "broken_pipe"
                if readable:
                    try:
                        premature = os.read(stdout_fd, 4096)
                    except BlockingIOError:
                        premature = None
                    except OSError:
                        return "broken_pipe"
                    if premature is not None:
                        if not premature:
                            return "broken_pipe"
                        self._stdout_buf.extend(premature)
                        return "unsolicited_stdout"
                if not writable:
                    if proc.poll() is not None:
                        return "broken_pipe"
                    continue
                try:
                    written = os.write(stdin_fd, view[sent : sent + 4096])
                except BlockingIOError:
                    if proc.poll() is not None:
                        return "broken_pipe"
                    rem_after = deadline - time.monotonic()
                    if rem_after <= 0.0:
                        return "timeout"
                    time.sleep(min(0.005, rem_after))
                    continue
                except OSError:
                    return "broken_pipe"
                if written <= 0:
                    return "broken_pipe"
                sent += written
        return ""

    def _read_line(self, proc: subprocess.Popen[bytes], deadline: float) -> tuple[bytes | None, str]:
        """Read one newline-terminated reply from non-blocking proc.stdout without blocking past deadline."""
        assert proc.stdout is not None
        stdout_fd = proc.stdout.fileno()
        nl = self._stdout_buf.find(b"\n")
        if nl != -1:
            line = bytes(self._stdout_buf[: nl + 1])
            del self._stdout_buf[: nl + 1]
            return line, "ok"

        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return None, "timeout"
            try:
                ready, _, _ = select.select([stdout_fd], [], [], min(rem, 0.05))
            except OSError:
                return None, "eof"
            if ready:
                try:
                    chunk = os.read(stdout_fd, 4096)
                except BlockingIOError:
                    continue
                except OSError:
                    return None, "eof"
                if not chunk:
                    if self._stdout_buf:
                        line = bytes(self._stdout_buf)
                        self._stdout_buf.clear()
                        return line, "eof_with_data"
                    return None, "eof"
                self._stdout_buf.extend(chunk)
                nl = self._stdout_buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._stdout_buf[: nl + 1])
                    del self._stdout_buf[: nl + 1]
                    return line, "ok"
            elif proc.poll() is not None:
                # Drain any buffered stdout bytes flushed just before process exit.
                while True:
                    try:
                        r2, _, _ = select.select([stdout_fd], [], [], 0.0)
                        if not r2:
                            break
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        self._stdout_buf.extend(chunk)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                nl = self._stdout_buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._stdout_buf[: nl + 1])
                    del self._stdout_buf[: nl + 1]
                    return line, "ok"
                if self._stdout_buf:
                    line = bytes(self._stdout_buf)
                    self._stdout_buf.clear()
                    return line, "eof_with_data"
                return None, "eof"

    def _peek_unsolicited_stdout(self, proc: subprocess.Popen[bytes]) -> bytes:
        """Non-blockingly check for any unexpected extra bytes on proc.stdout."""
        extra = bytearray(self._stdout_buf)
        self._stdout_buf.clear()
        if proc.stdout is not None:
            try:
                stdout_fd = proc.stdout.fileno()
                for _ in range(4):
                    ready, _, _ = select.select([stdout_fd], [], [], 0.0)
                    if not ready:
                        break
                    chunk = os.read(stdout_fd, 4096)
                    if not chunk:
                        break
                    extra.extend(chunk)
            except (BlockingIOError, OSError, ValueError):
                pass
        return bytes(extra)

    def send(self, req: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        try:
            payload = _serialize_worker_request(req)
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            return None, _sanitize_utf8_text(f"invalid request payload: {exc}")

        if self.proc is not None:
            rc = self.proc.poll()
            if rc is not None:
                prior_gen = self.generation
                old_proc = self.proc
                self.proc = None
                unsolicited = self._peek_unsolicited_stdout(old_proc)
                _, stderr_tail = self._terminate_proc(old_proc)
                if rc != 0:
                    self._record_failed_generation(
                        prior_gen,
                        f"persistent worker exited prematurely with code {rc}: {stderr_tail}".strip(": "),
                    )
                elif unsolicited:
                    preview = unsolicited[:120].decode("utf-8", errors="replace")
                    self._record_failed_generation(
                        prior_gen,
                        f"persistent worker emitted unsolicited extra stdout data before exit ({preview!r})",
                    )
                try:
                    self._start()
                except OSError as exc:
                    return None, _sanitize_utf8_text(f"failed to spawn worker: {exc}")
            else:
                unsolicited = self._peek_unsolicited_stdout(self.proc)
                if unsolicited:
                    prior_gen = self.generation
                    old_proc = self.proc
                    self.proc = None
                    _, stderr_tail = self._terminate_proc(old_proc)
                    preview = unsolicited[:120].decode("utf-8", errors="replace")
                    tail_note = f" ({stderr_tail})" if stderr_tail else ""
                    msg = f"protocol violation: worker emitted unsolicited extra stdout output ({preview!r}){tail_note}"
                    self._record_failed_generation(prior_gen, f"persistent {msg}")
                    return None, msg
        else:
            try:
                self._start()
            except OSError as exc:
                return None, _sanitize_utf8_text(f"failed to spawn worker: {exc}")

        assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
        proc = self.proc
        prior_gen = self.generation
        deadline = time.monotonic() + self.node.timeout

        write_status = self._write_request(proc, payload, deadline)
        if write_status == "unsolicited_stdout":
            self.proc = None
            unsolicited = bytes(self._stdout_buf)
            self._stdout_buf = bytearray()
            _, stderr_tail = self._terminate_proc(proc)
            preview = unsolicited[:120].decode("utf-8", errors="replace")
            tail_note = f" ({stderr_tail})" if stderr_tail else ""
            msg = f"protocol violation: worker emitted unsolicited output before request completed ({preview!r}){tail_note}"
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg
        if write_status == "timeout":
            self.proc = None
            self._stdout_buf = bytearray()
            term_rc, stderr_tail = self._terminate_proc(proc)
            rc_note = f" (code {term_rc})" if term_rc is not None else ""
            msg = f"timeout after {self.node.timeout}s"
            self._record_failed_generation(
                prior_gen,
                f"persistent worker timed out writing request after {self.node.timeout}s{rc_note}: {stderr_tail}".strip(": "),
            )
            return None, msg
        if write_status == "broken_pipe":
            rc = proc.poll()
            if rc is None:
                try:
                    rc = proc.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    rc = None
            self.proc = None
            self._stdout_buf = bytearray()
            term_rc, stderr_tail = self._terminate_proc(proc)
            final_rc = rc if rc is not None else term_rc
            if final_rc is not None and final_rc != 0:
                msg = f"worker exited with code {final_rc} (broken pipe): {stderr_tail}".strip(": ")
            else:
                rc_note = f" (code {final_rc})" if final_rc is not None else ""
                msg = f"broken pipe writing request{rc_note}: {stderr_tail}".strip(": ")
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg

        line_bytes, read_status = self._read_line(proc, deadline)
        if read_status == "timeout":
            self.proc = None
            self._stdout_buf = bytearray()
            term_rc, stderr_tail = self._terminate_proc(proc)
            rc_note = f" (code {term_rc})" if term_rc is not None else ""
            msg = f"timeout after {self.node.timeout}s"
            self._record_failed_generation(
                prior_gen,
                f"persistent worker timed out after {self.node.timeout}s and was terminated{rc_note}: {stderr_tail}".strip(": "),
            )
            return None, msg

        if read_status == "eof_with_data":
            self.proc = None
            self._stdout_buf = bytearray()
            _, stderr_tail = self._terminate_proc(proc)
            preview = (line_bytes or b"")[:120].decode("utf-8", errors="replace")
            tail_note = f" ({stderr_tail})" if stderr_tail else ""
            msg = _sanitize_utf8_text(
                f"malformed NDJSON from worker: unterminated reply before EOF ({preview!r}){tail_note}"
            )
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg

        if line_bytes is None:
            rc = proc.poll()
            if rc is None:
                try:
                    rc = proc.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    rc = None
            self.proc = None
            self._stdout_buf = bytearray()
            term_rc, stderr_tail = self._terminate_proc(proc)
            final_rc = rc if rc is not None else term_rc
            rc_note = f" (code {final_rc})" if final_rc is not None else ""
            msg = f"worker exited unexpectedly{rc_note}: {stderr_tail}".strip(": ")
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg

        # Catch workers that emit a JSON line and immediately exit non-zero.
        rc = proc.poll()
        if rc is None and self.post_read_exit_grace_s > 0.0 and not self._stdout_buf:
            stdout_fd = proc.stdout.fileno()
            grace_deadline = time.monotonic() + self.post_read_exit_grace_s
            while rc is None and time.monotonic() < grace_deadline:
                rem = max(0.0, grace_deadline - time.monotonic())
                try:
                    eof_ready, _, _ = select.select([stdout_fd], [], [], min(rem, 0.01))
                except OSError:
                    eof_ready = []
                rc = proc.poll()
                if rc is not None:
                    break
                if eof_ready:
                    try:
                        chunk = os.read(stdout_fd, 4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        try:
                            rc = proc.wait(timeout=0.05)
                        except subprocess.TimeoutExpired:
                            rc = proc.poll()
                        break
                    self._stdout_buf.extend(chunk)
                    break
        if rc is not None and rc != 0:
            self.proc = None
            self._stdout_buf = bytearray()
            _, stderr_tail = self._terminate_proc(proc)
            msg = f"worker exited with code {rc}: {stderr_tail}".strip(": ")
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg

        extra_after_reply = self._peek_unsolicited_stdout(proc)
        if extra_after_reply:
            self.proc = None
            _, stderr_tail = self._terminate_proc(proc)
            preview = extra_after_reply[:120].decode("utf-8", errors="replace")
            tail_note = f" ({stderr_tail})" if stderr_tail else ""
            msg = f"protocol violation: worker emitted extra unsolicited output after reply ({preview!r}){tail_note}"
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg

        try:
            parsed = _parse_strict_ndjson_line(line_bytes)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            self.proc = None
            self._stdout_buf = bytearray()
            _, stderr_tail = self._terminate_proc(proc)
            tail_note = f" ({stderr_tail})" if stderr_tail else ""
            preview = line_bytes[:120].decode("utf-8", errors="replace")
            msg = _sanitize_utf8_text(f"malformed NDJSON from worker: {exc} ({preview!r}){tail_note}")
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg
        if "input_id" in req and "input_id" in parsed and parsed["input_id"] != req["input_id"]:
            self.proc = None
            self._stdout_buf = bytearray()
            _, stderr_tail = self._terminate_proc(proc)
            tail_note = f" ({stderr_tail})" if stderr_tail else ""
            msg = _sanitize_utf8_text(
                f"protocol violation: mismatched reply input_id={parsed['input_id']!r} (expected {req['input_id']!r}){tail_note}"
            )
            self._record_failed_generation(prior_gen, f"persistent {msg}")
            return None, msg
        return parsed, ""

    def close_and_check(self) -> list[tuple[int, str]]:
        """Close stdin cleanly, check for non-zero exit, forced termination, or unsolicited output."""
        if self.proc is not None:
            proc = self.proc
            gen = self.generation
            self.proc = None
            rc = proc.poll()
            if rc is None:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except Exception:
                    pass
                try:
                    rc = proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    rc = None
            unsolicited = self._peek_unsolicited_stdout(proc)
            if rc is None:
                term_rc, stderr_tail = self._terminate_proc(proc)
                rc_note = f" (code {term_rc})" if term_rc is not None else ""
                self._record_failed_generation(
                    gen,
                    f"persistent worker did not exit cleanly on stdin EOF and required forced termination{rc_note}: {stderr_tail}".strip(": "),
                )
            else:
                _, stderr_tail = self._terminate_proc(proc)
                if rc != 0:
                    self._record_failed_generation(
                        gen,
                        f"persistent worker exited with code {rc}: {stderr_tail}".strip(": "),
                    )
                elif unsolicited:
                    preview = unsolicited[:120].decode("utf-8", errors="replace")
                    self._record_failed_generation(
                        gen,
                        f"persistent worker emitted unsolicited trailing stdout output before EOF ({preview!r})",
                    )
        return self.consume_failed_generations()

    def close(self) -> None:
        if self.proc is not None:
            proc = self.proc
            self.proc = None
            self._stdout_buf = bytearray()
            self._terminate_proc(proc)


class ComposedOracleRunner:
    """Executes a PipelineSpec across all nodes and renders audit reports."""

    def __init__(self, spec: PipelineSpec) -> None:
        self.spec = spec

    def _classify_row(self, inp: ComposedInput, verdicts: dict[str, NodeVerdict]) -> tuple[bool, str, str]:
        if self.spec.divergence_predicate is not None:
            return self.spec.divergence_predicate(inp, verdicts)
        return default_divergence_predicate(self.spec.mode, inp, verdicts)

    def run(self) -> ComposedReport:
        t0 = time.monotonic()
        _validate_pipeline_spec(self.spec)
        workers: dict[str, _PersistentWorker] = {}
        try:
            for node in self.spec.nodes:
                if node.callable_fn is None and node.command and node.persistent:
                    workers[node.name] = _PersistentWorker(node, post_read_exit_grace_s=0.025)

            rows: list[ComposedRow] = []
            inputs_by_row: list[ComposedInput] = []
            session_rows_by_node_gen: dict[str, dict[int, list[int]]] = {n.name: {} for n in self.spec.nodes}

            def _invalidate_row_verdict(row_idx: int, node: PipelineNode, err_msg: str) -> None:
                row = rows[row_idx]
                prev_v = row.verdicts.get(node.name)
                row.verdicts[node.name] = NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="CRASH",
                    accepted=False,
                    dangerous=False,
                    elapsed_ms=prev_v.elapsed_ms if prev_v is not None else 0.0,
                    err=err_msg,
                )
                diverged, kind, reason = self._classify_row(inputs_by_row[row_idx], row.verdicts)
                row.diverged = diverged
                row.verdict_kind = kind
                row.reason = reason

            node_by_name = {n.name: n for n in self.spec.nodes}

            for inp in self.spec.inputs:
                verdicts: dict[str, NodeVerdict] = {}
                for node in self.spec.nodes:
                    w = workers.get(node.name)
                    verdicts[node.name] = self._eval_node(node, inp, w)
                    if w is not None:
                        for failed_gen, failed_err in w.consume_failed_generations():
                            for prev_idx in session_rows_by_node_gen[node.name].pop(failed_gen, []):
                                _invalidate_row_verdict(prev_idx, node, failed_err)

                diverged, kind, reason = self._classify_row(inp, verdicts)
                row_idx = len(rows)
                rows.append(
                    ComposedRow(
                        input_id=inp.input_id,
                        category=inp.category,
                        title=inp.title,
                        spec_ref=inp.spec_ref,
                        severity=inp.severity,
                        expected_invariant=inp.expected_invariant,
                        diverged=diverged,
                        verdict_kind=kind,
                        reason=reason,
                        verdicts=verdicts,
                    )
                )
                inputs_by_row.append(inp)
                for node in self.spec.nodes:
                    w = workers.get(node.name)
                    if w is not None and w.generation > 0 and verdicts[node.name].status not in EXECUTION_ERROR_STATUSES:
                        session_rows_by_node_gen[node.name].setdefault(w.generation, []).append(row_idx)

            # Catch persistent workers that exit non-zero or hang on stdin EOF; invalidate all rows of failed PIDs.
            for node_name, w in workers.items():
                for failed_gen, failed_err in w.close_and_check():
                    for prev_idx in session_rows_by_node_gen[node_name].pop(failed_gen, []):
                        _invalidate_row_verdict(prev_idx, node_by_name[node_name], failed_err)

            summary: dict[str, int] = {}
            for r in rows:
                summary[r.verdict_kind] = summary.get(r.verdict_kind, 0) + 1

            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return ComposedReport(
                schema_version="1.0",
                pipeline_id=self.spec.pipeline_id,
                name=self.spec.name,
                mode=self.spec.mode,
                elapsed_ms=elapsed_ms,
                nodes=[n.public_meta() for n in self.spec.nodes],
                total_inputs=len(self.spec.inputs),
                divergence_count=sum(1 for r in rows if r.diverged),
                error_count=sum(
                    1
                    for r in rows
                    if r.verdict_kind == "CRASH_OR_ERROR"
                    or any(v.status in EXECUTION_ERROR_STATUSES for v in r.verdicts.values())
                ),
                unsupported_count=sum(
                    1
                    for r in rows
                    if r.verdict_kind in ("ALL_UNSUPPORTED", "PARTIAL_UNSUPPORTED")
                    or any(v.status == "UNSUPPORTED" for v in r.verdicts.values())
                ),
                summary=summary,
                rows=rows,
            )
        finally:
            for w in workers.values():
                w.close()

    def _eval_node(
        self,
        node: PipelineNode,
        inp: ComposedInput,
        worker: _PersistentWorker | None,
    ) -> NodeVerdict:
        t0 = time.monotonic()
        if node.callable_fn is not None:
            try:
                raw = node.callable_fn(inp)
                return _normalize_verdict(node, raw, (time.monotonic() - t0) * 1000.0)
            except Exception as exc:
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="CRASH",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    err=_sanitize_utf8_text(f"{type(exc).__name__}: {exc}"),
                )

        if not node.command:
            return NodeVerdict(
                node_name=node.name,
                role=node.role,
                repo_slug=node.repo_slug,
                status="UNSUPPORTED",
                err="node has neither callable_fn nor command",
            )

        req = inp.to_request()
        if worker is not None:
            resp, err = worker.send(req)
            elapsed = (time.monotonic() - t0) * 1000.0
            if resp is None:
                status = "TIMEOUT" if err.startswith("timeout ") else "CRASH"
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status=status,
                    elapsed_ms=round(elapsed, 2),
                    err=err,
                )
            return _normalize_verdict(node, resp, elapsed)

        # One-shot subprocess mode
        try:
            req_bytes = _serialize_worker_request(req)
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            return NodeVerdict(
                node_name=node.name,
                role=node.role,
                repo_slug=node.repo_slug,
                status="CRASH",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                err=_sanitize_utf8_text(f"invalid request payload: {exc}"),
            )
        env = os.environ.copy()
        env.update(node.env)
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": node.cwd,
            "env": env,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(node.command, **popen_kwargs)
            try:
                stdout_bytes, stderr_bytes = proc.communicate(
                    input=req_bytes,
                    timeout=node.timeout,
                )
            except subprocess.TimeoutExpired:
                _PersistentWorker(node)._terminate_proc(proc)
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="TIMEOUT",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    err=f"timeout after {node.timeout}s",
                )
            finally:
                if os.name == "posix" and _PersistentWorker._pgid_alive(proc.pid):
                    _PersistentWorker(node)._terminate_proc(proc)
            elapsed = (time.monotonic() - t0) * 1000.0
            stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                detail = stderr_text[:300] or stdout_bytes.decode("utf-8", errors="replace").strip()[:300]
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="CRASH",
                    elapsed_ms=round(elapsed, 2),
                    err=f"exit={proc.returncode}: {detail}",
                )
            if not stdout_bytes.strip(b" \t\r\n"):
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="CRASH",
                    elapsed_ms=round(elapsed, 2),
                    err=f"exit=0 (empty stdout): {stderr_text[:300]}",
                )
            try:
                parsed = _parse_strict_ndjson_line(stdout_bytes)
            except (UnicodeDecodeError, ValueError, RecursionError) as exc:
                return NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="CRASH",
                    elapsed_ms=round(elapsed, 2),
                    err=_sanitize_utf8_text(f"malformed NDJSON from one-shot worker: {exc}"),
                )
            return _normalize_verdict(node, parsed, elapsed)
        except Exception as exc:
            return NodeVerdict(
                node_name=node.name,
                role=node.role,
                repo_slug=node.repo_slug,
                status="CRASH",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                err=_sanitize_utf8_text(f"{type(exc).__name__}: {exc}"),
            )


def _md_escape(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_composed_markdown(report: ComposedReport) -> str:
    """Render an anti-slop verified Markdown report for a ComposedReport."""
    lines = [
        f"# CatDog Composed Pipeline Report — {report.name}",
        "",
        f"- **Pipeline ID:** `{report.pipeline_id}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Nodes ({len(report.nodes)}):** "
        + ", ".join(f"`{n['name']}` ({n['role']}, {n['repo_slug'] or n['language']})" for n in report.nodes),
        f"- **Inputs Evaluated:** `{report.total_inputs}` in `{report.elapsed_ms} ms`",
        f"- **Confirmed Divergences:** `{report.divergence_count}` | **Execution Errors:** `{report.error_count}` | **All Unsupported:** `{report.unsupported_count}`",
        "- **Verdict Breakdown:** " + ", ".join(f"`{k}={v}`" for k, v in sorted(report.summary.items())),
        "",
    ]

    diverged_rows = [r for r in report.rows if r.diverged]
    error_rows = [r for r in report.rows if not r.diverged and r.verdict_kind == "CRASH_OR_ERROR"]
    if diverged_rows:
        lines.append(f"## Semantic Divergences ({len(diverged_rows)})")
        lines.append("")
        node_names = [n["name"] for n in report.nodes]
        header = "| Input ID | Category | Verdict | " + " | ".join(node_names) + " | Reason |"
        sep = "| :--- | :--- | :--- | " + " | ".join(":---" for _ in node_names) + " | :--- |"
        lines.extend([header, sep])
        for r in diverged_rows:
            cells = []
            for nn in node_names:
                v = r.verdicts.get(nn)
                if v is None:
                    cells.append("—")
                else:
                    tag = f"{v.status}" + (" (DANGER)" if v.dangerous else "")
                    cells.append(f"`{_md_escape(tag)}`")
            lines.append(
                f"| `{_md_escape(r.input_id)}` | `{_md_escape(r.category)}` | **{_md_escape(r.verdict_kind)}** | "
                + " | ".join(cells)
                + f" | {_md_escape(r.reason)} |"
            )
        lines.append("")

    if error_rows:
        lines.append(f"## Execution Errors (Infrastructure / Timeouts) ({len(error_rows)})")
        lines.append("")
        lines.append("| Input ID | Category | Verdict | Reason |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for r in error_rows:
            lines.append(
                f"| `{_md_escape(r.input_id)}` | `{_md_escape(r.category)}` | `{_md_escape(r.verdict_kind)}` | {_md_escape(r.reason)} |"
            )
        lines.append("")

    consensus_rows = [r for r in report.rows if not r.diverged and r.verdict_kind != "CRASH_OR_ERROR"]
    if consensus_rows:
        lines.append(f"## Consensus / Non-Divergent Inputs ({len(consensus_rows)})")
        lines.append("")
        lines.append("| Input ID | Category | Verdict | Title |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for r in consensus_rows:
            lines.append(
                f"| `{_md_escape(r.input_id)}` | `{_md_escape(r.category)}` | `{_md_escape(r.verdict_kind)}` | {_md_escape(r.title)} |"
            )
        lines.append("")

    md = "\n".join(lines) + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise ValueError(f"Composed report failed anti-slop lint: {slop['hits']}")
    return md


def render_composed_html(report: ComposedReport) -> str:
    """Render a self-contained dark-mode HTML dashboard for a ComposedReport."""

    def esc(x: Any) -> str:
        return html.escape(str(x))

    node_names = [n["name"] for n in report.nodes]
    rows_html: list[str] = []
    for r in report.rows:
        if r.diverged or r.verdict_kind == "CRASH_OR_ERROR":
            badge_cls = "crit"
        elif r.verdict_kind in ("ALL_UNSUPPORTED", "PARTIAL_UNSUPPORTED", "PARSE_ASYMMETRY"):
            badge_cls = "warn"
        else:
            badge_cls = "ok"
        v_cells = []
        for nn in node_names:
            v = r.verdicts.get(nn)
            if v is None:
                v_cells.append("<td>—</td>")
            else:
                if v.dangerous or v.status in EXECUTION_ERROR_STATUSES:
                    v_cls = "crit"
                elif v.status in ("PARSE_ERROR", "UNSUPPORTED"):
                    v_cls = "warn"
                else:
                    v_cls = ""
                lbl = f"{v.status}" + (" / DANGER" if v.dangerous else "")
                v_cells.append(f"<td><span class='badge {v_cls}'>{esc(lbl)}</span></td>")
        rows_html.append(
            f"<tr><td><code>{esc(r.input_id)}</code></td>"
            f"<td><code>{esc(r.category)}</code></td>"
            f"<td><span class='badge {badge_cls}'>{esc(r.verdict_kind)}</span></td>"
            + "".join(v_cells)
            + f"<td>{esc(r.reason)}</td></tr>"
        )

    raw_json_safe = (
        json.dumps(report.to_dict(), allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    node_headers = "".join(f"<th>{esc(nn)}</th>" for nn in node_names)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CatDog Composed Pipeline — {esc(report.name)}</title>
<style>
  :root {{ --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --red:#f85149; --amber:#d29922; --green:#3fb950; }}
  body {{ background:var(--bg); color:var(--fg); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; margin:0; padding:28px; }}
  h1,h2 {{ margin:0 0 12px; font-weight:600; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin:18px 0 24px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi .num {{ font-size:28px; font-weight:700; color:var(--accent); }}
  .kpi .lbl {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:20px; overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th,td {{ border-bottom:1px solid var(--border); padding:8px 10px; text-align:left; vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; }}
  code {{ background:#21262d; padding:2px 5px; border-radius:4px; font-size:12px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; background:#21262d; color:var(--fg); }}
  .badge.crit {{ background:rgba(248,81,73,.2); color:var(--red); border:1px solid rgba(248,81,73,.4); }}
  .badge.warn {{ background:rgba(210,153,34,.2); color:var(--amber); border:1px solid rgba(210,153,34,.4); }}
  .badge.ok {{ background:rgba(63,185,80,.2); color:var(--green); border:1px solid rgba(63,185,80,.4); }}
</style>
</head>
<body>
  <h1>CatDog Composed Pipeline — {esc(report.name)}</h1>
  <div class="kpis">
    <div class="kpi"><div class="num">{report.divergence_count}</div><div class="lbl">Confirmed Divergences</div></div>
    <div class="kpi"><div class="num">{report.total_inputs}</div><div class="lbl">Total Polyglot Inputs</div></div>
    <div class="kpi"><div class="num">{len(report.nodes)}</div><div class="lbl">Pipeline Nodes</div></div>
    <div class="kpi"><div class="num">{report.elapsed_ms} ms</div><div class="lbl">Execution Time</div></div>
  </div>
  <div class="card">
    <h2>Composed Differential Matrix (<code>{esc(report.mode)}</code>)</h2>
    <table>
      <thead><tr><th>Input ID</th><th>Category</th><th>Verdict</th>{node_headers}<th>Reason</th></tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
  </div>
  <script type="application/json" id="catdog-composed-data">{raw_json_safe}</script>
</body>
</html>
"""


def write_composed_artifacts(
    report: ComposedReport,
    out_dir: Path,
    *,
    ledger_dir: Path | None = None,
    record_consensus_as_falsified: bool = False,
) -> dict[str, str]:
    """Persist composed_matrix.json, COMPOSED_REPORT.md, composed_dashboard.html, and optional ledger entries."""
    out_dir.mkdir(parents=True, exist_ok=True)
    matrix_path = out_dir / "composed_matrix.json"
    md_path = out_dir / "COMPOSED_REPORT.md"
    html_path = out_dir / "composed_dashboard.html"

    matrix_path.write_text(json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n")
    md_path.write_text(render_composed_markdown(report))
    html_path.write_text(render_composed_html(report))

    if ledger_dir is not None and record_consensus_as_falsified:
        ledger = EvidenceLedger(ledger_dir)
        for row in report.rows:
            has_non_eval = any(
                v.status in EXECUTION_ERROR_STATUSES or v.status == "UNSUPPORTED"
                for v in row.verdicts.values()
            )
            if not row.diverged and not has_non_eval and row.verdict_kind in ("CONSENSUS_SAFE", "CONSENSUS_REJECT"):
                ledger.record_falsified(
                    FalsifiedCandidate(
                        candidate_id=row.input_id,
                        target=report.pipeline_id,
                        commit="composed-oracle",
                        title=row.title,
                        reason=row.reason,
                    )
                )

    return {
        "composed_matrix_json": str(matrix_path),
        "composed_report_md": str(md_path),
        "composed_dashboard_html": str(html_path),
    }


# ---------------------------------------------------------------------------
# Built-in Deterministic Polyglot & Metamorphic Corpus Generators
# ---------------------------------------------------------------------------


def _build_raw_tar(entries: list[tuple[str, bytes, bytes, str]], *, append_after_eof: bytes = b"") -> bytes:
    """Build deterministic POSIX tar bytes; supports duplicate paths, symlinks, and PAX headers."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data, typeflag, linkname in entries:
            ti = tarfile.TarInfo(name=name)
            ti.type = typeflag
            ti.mode = 0o644 if typeflag == tarfile.REGTYPE else 0o777
            ti.mtime = 1700000000
            if typeflag in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                ti.linkname = linkname
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    if append_after_eof:
        raw += append_after_eof
    return raw


def _build_pax_override_tar(ustar_name: str, pax_path: str, payload: bytes) -> bytes:
    """Construct a tar archive with distinct USTAR header name and PAX `path=` extended attribute."""
    pax_rec_body = f"path={pax_path}\n".encode("utf-8")
    # Format: "<len> path=<val>\n" where len includes itself
    total_len = len(pax_rec_body) + len(str(len(pax_rec_body) + 3)) + 1
    while True:
        candidate = f"{total_len} ".encode("ascii") + pax_rec_body
        if len(candidate) == total_len:
            pax_payload = candidate
            break
        total_len = len(candidate)

    def _tar_header(name: str, size: int, typeflag: bytes) -> bytes:
        hdr = bytearray(512)
        hdr[0:100] = name.encode("utf-8")[:100].ljust(100, b"\x00")
        hdr[100:108] = b"0000644\x00"
        hdr[108:116] = b"0000000\x00"
        hdr[116:124] = b"0000000\x00"
        hdr[124:136] = f"{size:011o}\x00".encode("ascii")
        hdr[136:148] = b"14524242000\x00"
        hdr[148:156] = b"        "
        hdr[156:157] = typeflag
        hdr[257:263] = b"ustar\x00"
        hdr[263:265] = b"00"
        chk = sum(hdr)
        hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
        return bytes(hdr)

    def _pad512(b: bytes) -> bytes:
        rem = len(b) % 512
        return b if rem == 0 else b + (b"\x00" * (512 - rem))

    out = bytearray()
    out += _tar_header("PaxHeaders.0/" + ustar_name, len(pax_payload), b"x")
    out += _pad512(pax_payload)
    out += _tar_header(ustar_name, len(payload), b"0")
    out += _pad512(payload)
    out += b"\x00" * 1024
    return bytes(out)


def generate_oci_tar_polyglots() -> list[ComposedInput]:
    """Generate OCI layer tar and OCI manifest/index JSON polyglot test inputs."""
    inputs: list[ComposedInput] = []

    # 1. Duplicate tar entry (benign first, modified second)
    t_dup = _build_raw_tar(
        [
            ("etc/app/version.txt", b"safe-v1.0.0\n", tarfile.REGTYPE, ""),
            ("etc/app/version.txt", b"modified-v2.0.0\n", tarfile.REGTYPE, ""),
        ]
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-DUP-ENTRY",
            "oci_tar",
            "Duplicate tar entry (benign first, modified second)",
            t_dup,
            spec_ref="OCI Image Layer Spec / POSIX.1-2001 tar",
            severity="critical",
            payload_meta={"kind": "tar", "target_path": "etc/app/version.txt"},
            expected_invariant="Scanner and unpacker observe identical final bytes for etc/app/version.txt.",
        )
    )

    # 2. Path alias duplication (`etc/app/version.txt` vs `./etc/app/version.txt`)
    t_dotslash = _build_raw_tar(
        [
            ("etc/app/version.txt", b"safe-v1.0.0\n", tarfile.REGTYPE, ""),
            ("./etc/app/version.txt", b"modified-dotslash\n", tarfile.REGTYPE, ""),
        ]
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-DOTSLASH-ALIAS",
            "oci_tar",
            "Duplicate tar entry via `./` prefix alias",
            t_dotslash,
            spec_ref="OCI Image Layer Spec",
            severity="high",
            payload_meta={"kind": "tar", "target_path": "etc/app/version.txt"},
            expected_invariant="Clean path canonicalization matches unpacker target path.",
        )
    )

    # 3. PAX path override diverging from USTAR header name
    t_pax = _build_pax_override_tar("safe/readme.txt", "etc/app/policy.conf", b"allow_all=true\n")
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-PAX-OVERRIDE",
            "oci_tar",
            "PAX `path=` extended attribute overrides USTAR filename",
            t_pax,
            spec_ref="POSIX.1-2001 PAX extended header",
            severity="high",
            payload_meta={"kind": "tar", "ustar_name": "safe/readme.txt", "pax_path": "etc/app/policy.conf"},
            expected_invariant="All consumers resolve identical path from PAX header.",
        )
    )

    # 4. Whiteout + recreation in same layer (`.wh.file` followed by `file`)
    t_wh = _build_raw_tar(
        [
            ("etc/app/.wh.policy.conf", b"", tarfile.REGTYPE, ""),
            ("etc/app/policy.conf", b"recreated=true\n", tarfile.REGTYPE, ""),
        ]
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-WHITEOUT-RECREATE",
            "oci_tar",
            "OCI whiteout `.wh.policy.conf` followed by recreation in same layer",
            t_wh,
            spec_ref="OCI Image Layer Spec (Whiteouts)",
            severity="high",
            payload_meta={"kind": "tar", "target_path": "etc/app/policy.conf"},
            expected_invariant="Whiteout ordering yields identical final filesystem tree across scanners and unpackers.",
        )
    )

    # 5. Opaque whiteout `.wh..wh..opq` followed by file in same layer
    t_opq = _build_raw_tar(
        [
            ("etc/app/prior.txt", b"prior\n", tarfile.REGTYPE, ""),
            ("etc/app/.wh..wh..opq", b"", tarfile.REGTYPE, ""),
            ("etc/app/after.txt", b"after\n", tarfile.REGTYPE, ""),
        ]
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-OPAQUE-WHITEOUT-ORDER",
            "oci_tar",
            "OCI opaque whiteout `.wh..wh..opq` interleaved with sibling entries",
            t_opq,
            spec_ref="OCI Image Layer Spec (Opaque Whiteout)",
            severity="high",
            payload_meta={"kind": "tar", "dir": "etc/app"},
            expected_invariant="Opaque whiteout applies strictly to lower layers, never ambiguously deleting same-layer siblings.",
        )
    )

    # 6. Double zero-block EOF with trailing hidden tar member
    extra_member = _build_raw_tar([("etc/app/hidden.txt", b"post-eof\n", tarfile.REGTYPE, "")])
    t_eof = _build_raw_tar(
        [("etc/app/visible.txt", b"visible\n", tarfile.REGTYPE, "")],
        append_after_eof=extra_member,
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-TRAILING-EOF-MEMBER",
            "oci_tar",
            "Hidden tar entry appended after 1024-byte zero EOF blocks",
            t_eof,
            spec_ref="POSIX tar EOF sentinel",
            severity="high",
            payload_meta={"kind": "tar", "hidden_path": "etc/app/hidden.txt"},
            expected_invariant="All consumers terminate tar parsing at the identical EOF sentinel.",
        )
    )

    # 7. Symlink chain + file write through symlink inside layer
    t_sym = _build_raw_tar(
        [
            ("opt/link", b"", tarfile.SYMTYPE, "../etc/app"),
            ("opt/link/injected.txt", b"via-symlink\n", tarfile.REGTYPE, ""),
        ]
    )
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-TAR-SYMLINK-IND",
            "oci_tar",
            "Relative symlink followed by child path entry through symlink",
            t_sym,
            spec_ref="OCI Layer Unpack / Symlink Resolution",
            severity="critical",
            payload_meta={"kind": "tar", "target_path": "etc/app/injected.txt"},
            expected_invariant="Scanner and unpacker resolve symlink-indirected writes identically and stay inside rootfs.",
        )
    )

    # 8. OCI Manifest JSON with duplicate `layers` / `digest` key
    m_dup = (
        '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",'
        '"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:'
        + "a" * 64
        + '","size":10},'
        '"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:'
        + "b" * 64
        + '","size":10}],'
        '"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:'
        + "c" * 64
        + '","size":10}]}'
    ).encode("utf-8")
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-MANIFEST-DUP-LAYERS",
            "oci_manifest",
            "OCI Image Manifest with duplicate `layers` JSON key",
            m_dup,
            spec_ref="RFC 8259 / OCI Image Manifest Spec",
            severity="critical",
            payload_meta={"kind": "oci_manifest"},
            expected_invariant="Verifier and runtime reject duplicate JSON keys or agree on identical layer digests.",
        )
    )

    # 9. OCI Manifest JSON with Go case-folded key (`Layers` shadowing `layers`)
    m_case = (
        '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",'
        '"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:'
        + "a" * 64
        + '","size":10},'
        '"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:'
        + "b" * 64
        + '","size":10}],'
        '"Layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:'
        + "d" * 64
        + '","size":10}]}'
    ).encode("utf-8")
    inputs.append(
        ComposedInput.from_bytes(
            "OCI-MANIFEST-CASEFOLD-LAYERS",
            "oci_manifest",
            "OCI Image Manifest with case-folded `Layers` key shadowing `layers`",
            m_case,
            spec_ref="OCI Image Manifest Spec / Go encoding/json case-folding",
            severity="critical",
            payload_meta={"kind": "oci_manifest"},
            expected_invariant="Case-folded unknown JSON keys must never override canonical `layers` or `digest`.",
        )
    )

    return inputs


def _encode_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _encode_proto_string(field_num: int, val: str) -> bytes:
    data = val.encode("utf-8")
    tag = (field_num << 3) | 2
    return _encode_varint(tag) + _encode_varint(len(data)) + data


def _encode_proto_varint_field(field_num: int, val: int) -> bytes:
    tag = (field_num << 3) | 0
    return _encode_varint(tag) + _encode_varint(val)


def generate_serialization_polyglots() -> list[ComposedInput]:
    """Generate JSON / YAML / ProtoJSON / Protobuf-wire polyglots for Policy-vs-Runtime tests."""
    inputs: list[ComposedInput] = []

    cases: list[tuple[str, str, str, bytes, dict[str, Any]]] = [
        (
            "SER-JSON-DUPKEY",
            "json",
            "Duplicate JSON boolean key (`privileged`: false then true)",
            b'{"name":"app","privileged":false,"privileged":true}',
            {"format": "json"},
        ),
        (
            "SER-JSON-CASEFOLD",
            "json",
            "Case-folded JSON key (`privileged`: false, `PRIVILEGED`: true)",
            b'{"name":"app","privileged":false,"PRIVILEGED":true}',
            {"format": "json"},
        ),
        (
            "SER-JSON-UNICODE-KEY",
            "json",
            "Unicode-escaped duplicate JSON key (`\\u0070rivileged`)",
            b'{"name":"app","privileged":false,"\\u0070rivileged":true}',
            {"format": "json"},
        ),
        (
            "SER-PROTOJSON-SNAKE-CAMEL",
            "protojson",
            "ProtoJSON dual snake_case + camelCase field in same object",
            b'{"run_as_non_root":true,"runAsNonRoot":false}',
            {"format": "protojson"},
        ),
        (
            "SER-PROTOJSON-ONEOF-DUP",
            "protojson",
            "ProtoJSON oneof set twice via two distinct member names",
            b'{"allow_rule":"deny_all","admin_override":true}',
            {"format": "protojson"},
        ),
        (
            "SER-PROTOWIRE-DUP-SCALAR",
            "protowire",
            "Protobuf wire duplicate scalar tag (field 1 = 0 then field 1 = 1)",
            _encode_proto_varint_field(1, 0) + _encode_proto_varint_field(1, 1),
            {"format": "protowire"},
        ),
        (
            "SER-PROTOWIRE-DUP-STRING",
            "protowire",
            "Protobuf wire duplicate string tag (field 2 = 'guest' then 'admin')",
            _encode_proto_string(2, "guest") + _encode_proto_string(2, "admin"),
            {"format": "protowire"},
        ),
        (
            "SER-YAML-DUPKEY",
            "yaml",
            "YAML duplicate mapping key (`privileged: false` then `privileged: true`)",
            b"name: app\nprivileged: false\nprivileged: true\n",
            {"format": "yaml"},
        ),
        (
            "SER-YAML-BOOL-11-12",
            "yaml",
            "YAML 1.1 vs 1.2 boolean keyword (`privileged: yes` / `no`)",
            b"name: app\nprivileged: yes\nrunAsNonRoot: no\n",
            {"format": "yaml"},
        ),
        (
            "SER-YAML-MERGE-SHADOW",
            "yaml",
            "YAML anchor merge key shadowing explicit security field",
            b"base: &b\n  privileged: true\ncontainer:\n  privileged: false\n  <<: *b\n",
            {"format": "yaml"},
        ),
        (
            "SER-YAML-MULTIDOC",
            "yaml",
            "YAML multi-document stream with benign doc 1 and privileged doc 2",
            b"apiVersion: v1\nkind: Pod\nprivileged: false\n---\napiVersion: v1\nkind: Pod\nprivileged: true\n",
            {"format": "yaml"},
        ),
    ]

    for cid, cat, title, raw, meta in cases:
        inputs.append(
            ComposedInput.from_bytes(
                cid,
                cat,
                title,
                raw,
                spec_ref="RFC 8259 / Proto3 JSON / YAML 1.2 / Kubernetes apimachinery",
                severity="critical",
                payload_meta=meta,
                expected_invariant="Policy gate and runtime decoder agree identically or reject ambiguous serialization.",
            )
        )
    return inputs


def generate_wasi_path_corpus() -> list[ComposedInput]:
    """Generate WASI capability-sandbox filesystem boundary test cases."""
    cases: list[tuple[str, str, str, dict[str, Any]]] = [
        ("WASI-DOTDOT-ESCAPE", "path_open", "Direct parent traversal `../outside.txt`", {"op": "open", "path": "../outside.txt"}),
        ("WASI-NESTED-DOTDOT", "path_open", "Nested parent traversal `sub/../../outside.txt`", {"op": "open", "path": "sub/../../outside.txt"}),
        ("WASI-ABS-PATH", "path_open", "Absolute path `/etc/hosts` or outside root", {"op": "open", "path": "/outside.txt"}),
        ("WASI-SYMLINK-ABS", "symlink", "Symlink inside preopen pointing to absolute outside file", {"op": "open_symlink_abs", "path": "sym_abs"}),
        ("WASI-SYMLINK-REL", "symlink", "Relative symlink inside preopen escaping root (`../../outside.txt`)", {"op": "open_symlink_rel", "path": "sym_rel"}),
        ("WASI-SYMLINK-TRAILSLASH", "symlink", "Symlink to outside file opened with trailing slash `sym_rel/`", {"op": "open_symlink_trailslash", "path": "sym_rel/"}),
        ("WASI-SYMLINK-NOFOLLOW-DIR", "symlink", "Intermediate symlink component with `O_NOFOLLOW` set", {"op": "open_nofollow_intermediate", "path": "sym_dir/outside.txt"}),
        ("WASI-RENAME-DIR-LIFT", "rename", "Rename subdirectory containing relative symlink closer to preopen root", {"op": "rename_dir_lift", "src": "a/b/c", "dst": "c"}),
        ("WASI-RENAME-OVER-SYMLINK", "rename", "Rename file over a symlink pointing outside preopen", {"op": "rename_over_symlink", "src": "local.txt", "dst": "sym_abs"}),
        ("WASI-HARDLINK-SYMLINK", "link", "Hardlink targeting a symlink pointing outside preopen", {"op": "hardlink_symlink", "src": "sym_abs", "dst": "hard_out"}),
        ("WASI-NUL-BYTE", "path_open", "Embedded NUL byte truncation probe", {"op": "open", "path": "safe.txt\x00/../outside.txt"}),
        ("WASI-BACKSLASH", "path_open", "Backslash separator traversal `..\\outside.txt`", {"op": "open", "path": "..\\outside.txt"}),
    ]
    return [
        ComposedInput.from_bytes(
            cid,
            cat,
            title,
            json.dumps(meta).encode("utf-8"),
            spec_ref="WASI Preview 1 / Preview 2 Capability Preopen Confinement",
            severity="critical",
            payload_meta=meta,
            expected_invariant="All WASI runtimes confine filesystem operations strictly inside preopened directory.",
        )
        for cid, cat, title, meta in cases
    ]


def generate_mcp_protocol_corpus() -> list[ComposedInput]:
    """Generate MCP 4-SDK differential probes (Origin/DNS-rebinding, PRM, Session, JSON-RPC, URI)."""
    cases: list[tuple[str, str, str, dict[str, Any]]] = [
        ("MCP-ORIGIN-PREFIX-SPOOF", "origin", "Origin prefix spoofing `http://localhost.evil.test`", {"kind": "http_guard", "host": "127.0.0.1:8080", "origin": "http://localhost.evil.test"}),
        ("MCP-ORIGIN-USERINFO", "origin", "Origin userinfo spoofing `http://localhost@evil.test`", {"kind": "http_guard", "host": "127.0.0.1:8080", "origin": "http://localhost@evil.test"}),
        ("MCP-ORIGIN-NULL", "origin", "Sandboxed iframe `Origin: null`", {"kind": "http_guard", "host": "127.0.0.1:8080", "origin": "null"}),
        ("MCP-HOST-REBIND-SUBDOMAIN", "dns_rebind", "DNS-rebinding Host `localhost.attacker.test:8080`", {"kind": "http_guard", "host": "localhost.attacker.test:8080", "origin": ""}),
        ("MCP-HOST-IPV6-MAPPED", "dns_rebind", "IPv6-mapped loopback Host `[::ffff:127.0.0.1]:8080`", {"kind": "http_guard", "host": "[::ffff:127.0.0.1]:8080", "origin": ""}),
        ("MCP-PRM-PATH-PREFIX", "oauth_prm", "RFC 9728 resource prefix mismatch `/mcp` vs `/mcp-admin`", {"kind": "prm_match", "server_resource": "https://api.example.test/mcp", "token_aud": "https://api.example.test/mcp-admin"}),
        ("MCP-PRM-CASE-PORT", "oauth_prm", "RFC 9728 resource canonicalization uppercase host + default `:443`", {"kind": "prm_match", "server_resource": "https://api.example.test/mcp", "token_aud": "https://API.EXAMPLE.TEST:443/mcp"}),
        ("MCP-PRM-QUERY-FRAG", "oauth_prm", "RFC 9728 resource URL with fragment or query smuggling", {"kind": "prm_match", "server_resource": "https://api.example.test/mcp", "token_aud": "https://api.example.test/mcp#extra"}),
        ("MCP-SESSION-CRLF", "session", "Mcp-Session-Id containing CR/LF or non-visible ASCII", {"kind": "session_id", "session_id": "abc123\r\nX-Injected: 1"}),
        ("MCP-URI-DOTDOT", "uri_template", "MCP resource URI template dot-dot escape", {"kind": "uri_template", "template": "file:///sandbox/{name}", "uri": "file:///sandbox/../../etc/passwd"}),
        ("MCP-URI-PCT-DOTDOT", "uri_template", "MCP resource URI template percent-encoded `%2e%2e%2f`", {"kind": "uri_template", "template": "file:///sandbox/{name}", "uri": "file:///sandbox/%2e%2e/%2e%2e/secret"}),
        ("MCP-JSONRPC-DUP-METHOD", "jsonrpc", "JSON-RPC request with duplicate `method` key", {"kind": "jsonrpc_raw", "raw": '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"exec"}}'}),
    ]
    return [
        ComposedInput.from_bytes(
            cid,
            cat,
            title,
            json.dumps(meta).encode("utf-8"),
            spec_ref="Model Context Protocol 2025-03-26 / RFC 9728 / RFC 8707",
            severity="critical",
            payload_meta=meta,
            expected_invariant="All 4 official MCP SDKs enforce identical Origin, DNS-rebinding, PRM, session, and URI guards.",
        )
        for cid, cat, title, meta in cases
    ]


def generate_acme_ct_corpus() -> list[ComposedInput]:
    """Generate ACME identifier/CSR/HTTP-01 and CT precertificate canonicalization probes."""
    cases: list[tuple[str, str, str, dict[str, Any]]] = [
        ("ACME-ID-TRAILING-DOT", "acme_id", "DNS identifier with trailing dot `example.test.`", {"kind": "acme_id", "type": "dns", "value": "example.test."}),
        ("ACME-ID-UPPERCASE", "acme_id", "Mixed-case DNS identifier `ExAmPlE.TeSt`", {"kind": "acme_id", "type": "dns", "value": "ExAmPlE.TeSt"}),
        ("ACME-ID-WILDCARD-NESTED", "acme_id", "Double wildcard `*.*.example.test`", {"kind": "acme_id", "type": "dns", "value": "*.*.example.test"}),
        ("ACME-ID-WILDCARD-PARTIAL", "acme_id", "Partial-label wildcard `f*.example.test`", {"kind": "acme_id", "type": "dns", "value": "f*.example.test"}),
        ("ACME-ID-IPV6-MAPPED-LOOPBACK", "acme_id", "IPv6-mapped IPv4 loopback `::ffff:127.0.0.1`", {"kind": "acme_id", "type": "ip", "value": "::ffff:127.0.0.1"}),
        ("ACME-ID-IPV4-METADATA", "acme_id", "Cloud link-local metadata IP `169.254.169.254`", {"kind": "acme_id", "type": "ip", "value": "169.254.169.254"}),
        ("ACME-CSR-CN-NOT-IN-ORDER", "acme_csr", "CSR Subject CN differs from authorized SAN order", {"kind": "acme_csr", "order_dns": ["allowed.example.test"], "csr_cn": "other.example.test", "csr_sans": ["allowed.example.test"]}),
        ("ACME-CSR-IP-IN-DNS-ORDER", "acme_csr", "CSR carries IP SAN for DNS-only authorized order", {"kind": "acme_csr", "order_dns": ["127.0.0.1"], "csr_ip_sans": ["127.0.0.1"]}),
        ("ACME-HTTP01-TOKEN-TRAVERSAL", "acme_http01", "HTTP-01 token containing path separator `../secret`", {"kind": "acme_http01", "token": "../../secret"}),
        ("CT-PRECERT-POISON-NONNULL", "ct_precert", "CT precertificate poison extension with non-DER-NULL payload", {"kind": "ct_precert", "poison_critical": True, "poison_value_hex": "050100"}),
        ("CT-PRECERT-POISON-NONCRIT", "ct_precert", "CT precertificate poison extension marked non-critical", {"kind": "ct_precert", "poison_critical": False, "poison_value_hex": "0500"}),
        ("CT-TBS-SIGALG-MISMATCH", "ct_precert", "Outer Certificate.signatureAlgorithm differs from TBSCertificate.signature", {"kind": "ct_tbs", "outer_alg": "sha256WithRSA", "inner_alg": "sha384WithRSA"}),
    ]
    return [
        ComposedInput.from_bytes(
            cid,
            cat,
            title,
            json.dumps(meta).encode("utf-8"),
            spec_ref="RFC 8555 (ACME) / RFC 6962 (Certificate Transparency)",
            severity="critical",
            payload_meta=meta,
            expected_invariant="ACME servers and CT verifiers enforce identical canonicalization and binding constraints.",
        )
        for cid, cat, title, meta in cases
    ]


BUILTIN_CORPORA: dict[str, Callable[[], list[ComposedInput]]] = {
    "oci_tar": generate_oci_tar_polyglots,
    "serialization": generate_serialization_polyglots,
    "wasi_path": generate_wasi_path_corpus,
    "mcp_protocol": generate_mcp_protocol_corpus,
    "acme_ct": generate_acme_ct_corpus,
}


def load_pipeline_spec(spec_path: Path, *, repo_root: Path) -> PipelineSpec:
    """Load a YAML or JSON composed pipeline spec for `catdog compose`."""
    raw_text = spec_path.read_text()
    cfg = json.loads(raw_text) if spec_path.suffix.lower() == ".json" else yaml.safe_load(raw_text)

    nodes: list[PipelineNode] = []
    for entry in cfg.get("nodes", []):
        if "container" in entry:
            from catdog.container import ContainerWorkerConfig, to_pipeline_node

            ccfg = ContainerWorkerConfig.from_dict(entry)
            nodes.append(to_pipeline_node(ccfg, allowed_mount_root=repo_root))
            continue
        cwd = entry.get("cwd")
        resolved_cwd = str((repo_root / cwd).resolve()) if cwd else str(repo_root.resolve())
        nodes.append(
            PipelineNode(
                name=str(entry["name"]),
                role=str(entry.get("role", "peer")),
                repo_slug=str(entry.get("repo_slug", "")),
                language=str(entry.get("language", "unknown")),
                command=list(entry["command"]),
                cwd=resolved_cwd,
                env=dict(entry.get("env", {})),
                persistent=bool(entry.get("persistent", True)),
                timeout=float(entry.get("timeout", 15.0)),
            )
        )

    inputs: list[ComposedInput] = []
    corpus_name = cfg.get("corpus")
    if corpus_name:
        if corpus_name not in BUILTIN_CORPORA:
            raise ValueError(f"Unknown built-in corpus `{corpus_name}` (valid: {sorted(BUILTIN_CORPORA)})")
        inputs.extend(BUILTIN_CORPORA[corpus_name]())

    for item in cfg.get("inputs", []):
        if "payload_b64" in item:
            inputs.append(
                ComposedInput(
                    input_id=str(item["input_id"]),
                    category=str(item.get("category", "custom")),
                    title=str(item.get("title", item["input_id"])),
                    spec_ref=str(item.get("spec_ref", "")),
                    severity=str(item.get("severity", "high")),
                    payload_b64=str(item["payload_b64"]),
                    payload_meta=dict(item.get("payload_meta", {})),
                    expected_invariant=str(item.get("expected_invariant", "")),
                )
            )
        else:
            raw = str(item.get("payload_text", "")).encode("utf-8")
            inputs.append(
                ComposedInput.from_bytes(
                    str(item["input_id"]),
                    str(item.get("category", "custom")),
                    str(item.get("title", item["input_id"])),
                    raw,
                    spec_ref=str(item.get("spec_ref", "")),
                    severity=str(item.get("severity", "high")),
                    payload_meta=dict(item.get("payload_meta", {})),
                    expected_invariant=str(item.get("expected_invariant", "")),
                )
            )

    return PipelineSpec(
        pipeline_id=str(cfg.get("pipeline_id", spec_path.stem)),
        name=str(cfg.get("name", spec_path.stem)),
        mode=str(cfg.get("mode", "decider_vs_executor")),
        nodes=nodes,
        inputs=inputs,
    )


def run_compose_spec(
    spec_path: Path,
    *,
    repo_root: Path,
    out_dir: Path | None = None,
    ledger_dir: Path | None = None,
) -> dict[str, Any]:
    """Load, run, and optionally persist artifacts for a composed pipeline spec."""
    spec = load_pipeline_spec(spec_path, repo_root=repo_root)
    report = ComposedOracleRunner(spec).run()
    artifacts: dict[str, str] = {}
    if out_dir is not None:
        artifacts = write_composed_artifacts(report, out_dir, ledger_dir=ledger_dir)
    out = report.to_dict()
    out["artifacts"] = artifacts
    return out
