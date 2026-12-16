"""Typed data models for CatDog Cartographer, Differential Bus, and Verification Ledger."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Z3Obligation:
    kind: str
    vars: list[str]
    note: str
    branch_a: str | None = None
    branch_b: str | None = None
    z3_status: str | None = None  # "SAT_DEAD_ZONE" | "SAT_OVERLAP" | "UNSAT_SAFE" | "SAT_VIOLATION"
    witness: dict[str, Any] | None = None


@dataclass
class SeamCandidate:
    id: str
    generator: str
    severity: str
    confidence: float
    language: str
    file: str
    line: int
    end_line: int
    symbol: str
    title: str
    evidence: dict[str, Any] = field(default_factory=dict)
    z3_obligations: list[Z3Obligation] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SeamCandidate":
        obs = [Z3Obligation(**o) for o in d.get("z3_obligations", [])]
        return cls(
            id=d["id"],
            generator=d["generator"],
            severity=d["severity"],
            confidence=float(d["confidence"]),
            language=d["language"],
            file=d["file"],
            line=int(d["line"]),
            end_line=int(d["end_line"]),
            symbol=d["symbol"],
            title=d["title"],
            evidence=dict(d.get("evidence", {})),
            z3_obligations=obs,
        )


@dataclass
class SeamReport:
    schema_version: str
    target_root: str
    scanned_files: int
    languages: list[str]
    elapsed_ms: int
    candidates: list[SeamCandidate] = field(default_factory=list)
    z3_pruned_count: int = 0

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SeamReport":
        return cls(
            schema_version=d["schema_version"],
            target_root=d["target_root"],
            scanned_files=int(d["scanned_files"]),
            languages=list(d.get("languages", [])),
            elapsed_ms=int(d.get("elapsed_ms", 0)),
            candidates=[SeamCandidate.from_dict(c) for c in d.get("candidates", [])],
            z3_pruned_count=int(d.get("z3_pruned_count", 0)),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AdapterSpec:
    adapter_id: str
    language: str
    cmd: list[str]
    target_repo: str = ""
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class ProbeSpec:
    probe_id: str
    probe_class: str
    title: str
    spec_ref: str
    op: str
    expect: str  # "ACCEPT" | "REJECT" | "OBSERVE_SPLIT" | "DETERMINISTIC_EQ"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    payload: dict[str, Any]
    notes: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ProbeSpec":
        return cls(
            probe_id=d["probe_id"],
            probe_class=d["probe_class"],
            title=d["title"],
            spec_ref=d.get("spec_ref", ""),
            op=d["op"],
            expect=d.get("expect", "REJECT"),
            severity=d.get("severity", "medium").lower(),
            payload=dict(d["payload"]),
            notes=d.get("notes", ""),
        )


@dataclass
class AdapterOutcome:
    adapter_id: str
    status: str  # "ACCEPT" | "REJECT" | "UNSUPPORTED" | "CRASH_OR_PANIC" | "TIMEOUT"
    accepted: bool = False
    elapsed_ms: float = 0.0
    err: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiffRow:
    probe_id: str
    probe_class: str
    title: str
    spec_ref: str
    op: str
    expect: str
    severity: str
    verdict: str  # "CONSENSUS_ACCEPT" | "CONSENSUS_REJECT" | "SPLIT_DIVERGENCE" | "SPEC_VIOLATION" | "CRASH_OR_PANIC" | "UNSUPPORTED"
    accepting: list[str] = field(default_factory=list)
    rejecting: list[str] = field(default_factory=list)
    crashed: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    outcomes: dict[str, AdapterOutcome] = field(default_factory=dict)
    notes: str = ""


@dataclass
class DiffReport:
    schema_version: str
    domain: str
    elapsed_ms: int
    adapters: list[dict[str, Any]]
    total_probes: int
    summary: dict[str, int]
    pairwise_splits: dict[str, dict[str, int]]
    rows: list[DiffRow]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerifiedFinding:
    finding_id: str
    target: str
    commit: str
    title: str
    severity: str
    cvss_estimate: float | None
    generator: str
    location: str
    reproducer_cmd: str
    red_output_excerpt: str
    green_output_excerpt: str = ""
    patch_path: str = ""
    status: str = "RED_VERIFIED"  # "RED_VERIFIED" | "RED_TO_GREEN_PATCHED"
    notes: str = ""


@dataclass
class FalsifiedCandidate:
    candidate_id: str
    target: str
    commit: str
    title: str
    reason: str
    reproducer_cmd: str = ""
    output_excerpt: str = ""
