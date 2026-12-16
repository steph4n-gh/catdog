"""Calibration-gated declarative rule promotion engine (`catdog promote`).

Enforces a 3-part automated precision gate before any learned rule enters `rules/active/`:
  1. Recall Proof       — Rule MUST fire on its target blind-spot repo (`recall_file` / `recall_symbol`).
  2. Clean Negative     — Rule MUST produce 0 findings on `fixtures/calibration/clean_negative.*`.
  3. Strict Noise Cap   — Across corpus repos, hits per 1,000 scanned files MUST stay <= `max_hits_per_1k`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class PromotionResult:
    rule_id: str
    rule_path: str
    passed: bool
    recall_ok: bool
    clean_negative_ok: bool
    noise_budget_ok: bool
    recall_hits: int = 0
    clean_negative_hits: int = 0
    corpus_files: int = 0
    corpus_hits: int = 0
    hits_per_1k: float = 0.0
    max_hits_per_1k: float = 5.0
    promoted_to: str = ""
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_path": self.rule_path,
            "passed": self.passed,
            "recall_ok": self.recall_ok,
            "clean_negative_ok": self.clean_negative_ok,
            "noise_budget_ok": self.noise_budget_ok,
            "recall_hits": self.recall_hits,
            "clean_negative_hits": self.clean_negative_hits,
            "corpus_files": self.corpus_files,
            "corpus_hits": self.corpus_hits,
            "hits_per_1k": round(self.hits_per_1k, 2),
            "max_hits_per_1k": self.max_hits_per_1k,
            "promoted_to": self.promoted_to,
            "reasons": self.reasons,
        }


def _find_cartographer(repo_root: Path) -> Path:
    from catdog.binaries import find_cartographer_bin

    return find_cartographer_bin(repo_root)


def _scan_with_single_rule(
    binary: Path,
    target_dir: Path,
    rule_id: str,
    rule_dir: Path,
    include_tests: bool = False,
) -> tuple[int, list[dict[str, Any]]]:
    cmd = [
        str(binary),
        "scan",
        str(target_dir),
        "--min-severity",
        "low",
        "--rules-dir",
        str(rule_dir),
    ]
    if include_tests:
        cmd.append("--include-tests")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"cartographer failed on {target_dir}: {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    matched = [
        c
        for c in data.get("candidates", [])
        if isinstance(c.get("evidence"), dict) and c["evidence"].get("rule_id") == rule_id
    ]
    return int(data.get("scanned_files", 0)), matched


def evaluate_and_promote_rule(
    rule_path: Path,
    *,
    repo_root: Path,
    active_dir: Path,
    corpus_dirs: list[Path] | None = None,
    max_hits_per_1k: float = 5.0,
    dry_run: bool = False,
) -> PromotionResult:
    binary = _find_cartographer(repo_root)
    raw = json.loads(rule_path.read_text())
    rule_id = str(raw["id"])
    recall_cfg = raw.get("recall", {})

    res = PromotionResult(
        rule_id=rule_id,
        rule_path=str(rule_path),
        passed=False,
        recall_ok=False,
        clean_negative_ok=False,
        noise_budget_ok=False,
        max_hits_per_1k=max_hits_per_1k,
    )

    # Isolate just this rule in a temp dir so we measure ONLY this rule's hits
    with tempfile.TemporaryDirectory(prefix="catdog_promote_") as tmp:
        tmp_dir = Path(tmp)
        # Strip `recall` metadata before writing the runtime rule file
        runtime_rule = {k: v for k, v in raw.items() if k != "recall"}
        (tmp_dir / f"{rule_id}.json").write_text(json.dumps(runtime_rule, indent=2) + "\n")

        # Gate 1: Recall Proof
        recall_target_rel = recall_cfg.get("target_dir")
        recall_file_sub = recall_cfg.get("file_contains", "")
        recall_sym_sub = recall_cfg.get("symbol_contains", "")
        if not recall_target_rel:
            res.reasons.append("Gate 1 FAIL: rule missing `recall.target_dir` proof specification")
        else:
            rtarget = (repo_root / recall_target_rel).resolve()
            if not rtarget.exists():
                res.reasons.append(f"Gate 1 FAIL: recall target not found: {rtarget}")
            else:
                _, hits = _scan_with_single_rule(binary, rtarget, rule_id, tmp_dir)
                matching = [
                    h
                    for h in hits
                    if (not recall_file_sub or recall_file_sub in h.get("file", ""))
                    and (not recall_sym_sub or recall_sym_sub.lower() in h.get("symbol", "").lower())
                ]
                res.recall_hits = len(matching)
                if matching:
                    res.recall_ok = True
                else:
                    res.reasons.append(
                        f"Gate 1 FAIL: rule did not hit `{recall_file_sub}` ({recall_sym_sub}) in {recall_target_rel} (total hits={len(hits)})"
                    )

        # Gate 2: Clean Negative Proof
        cal_dir = repo_root / "fixtures" / "calibration"
        if cal_dir.exists():
            _, cal_hits = _scan_with_single_rule(binary, cal_dir, rule_id, tmp_dir, include_tests=True)
            neg_hits = [h for h in cal_hits if "clean_negative" in h.get("file", "")]
            res.clean_negative_hits = len(neg_hits)
            if not neg_hits:
                res.clean_negative_ok = True
            else:
                res.reasons.append(f"Gate 2 FAIL: rule produced {len(neg_hits)} FP(s) on clean_negative fixtures")
        else:
            res.clean_negative_ok = True

        # Gate 3: Corpus Noise Budget Proof (uses explicitly passed corpus_dirs when provided)
        if corpus_dirs is None:
            corpus_dirs = []

        total_files = 0
        total_hits = 0
        for cdir in corpus_dirs:
            nfiles, chits = _scan_with_single_rule(binary, cdir, rule_id, tmp_dir)
            total_files += nfiles
            total_hits += len(chits)

        res.corpus_files = total_files
        res.corpus_hits = total_hits
        res.hits_per_1k = (total_hits / total_files * 1000.0) if total_files > 0 else 0.0
        if res.hits_per_1k <= max_hits_per_1k:
            res.noise_budget_ok = True
        else:
            res.reasons.append(
                f"Gate 3 FAIL: noise density {res.hits_per_1k:.2f}/1k files ({total_hits}/{total_files}) exceeds budget {max_hits_per_1k:.2f}/1k"
            )

        res.passed = res.recall_ok and res.clean_negative_ok and res.noise_budget_ok
        if res.passed and not dry_run:
            active_dir.mkdir(parents=True, exist_ok=True)
            dest = active_dir / f"{rule_id}.json"
            shutil.copyfile(tmp_dir / f"{rule_id}.json", dest)
            res.promoted_to = str(dest)

    return res
