"""Diff-Aware PR CI Gate + GitHub Code Scanning SARIF 2.1.0 (`catdog ci`).

Separates dynamically proven failures from static advisory candidates:
- `proven_findings`: dynamically confirmed divergences or conformance failures from
  `--suite ... --target-cmd <worker>` or `--pipeline <spec>`. Blocks PR under default
  `fail_on="proven"`.
- `advisory_seams`: static Cartographer + Z3 UNSAT-pruned candidates touching PR-changed
  files or their sibling parity neighborhood. Reported in `PR_COMMENT.md` and SARIF 2.1.0
  as `warning`/`note`, never breaking the build under `fail_on="proven"`.

Honesty invariant:
- Passing `--suite` without `--target-cmd` (and without explicit `--self-check`) fails
  loudly instead of silently testing the built-in reference evaluator against itself.
- Running `--fail-on proven` with zero dynamic target checks clearly reports
  `gate_mode="advisory_only"` rather than claiming dynamic regression coverage.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from catdog import __version__
from catdog.binaries import find_cartographer_bin
from catdog.compose import EXECUTION_ERROR_STATUSES, PipelineNode, run_compose_spec
from catdog.packet import lint_anti_slop
from catdog.schema import SeamReport
from catdog.suites import DEFAULT_SUITES_DIR, load_suite, verify_suite
from catdog.z3_seams import enrich_seam_report

REPO_ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


def _find_cartographer(repo_root: Path = REPO_ROOT) -> Path:
    return find_cartographer_bin(repo_root)


def _validate_git_ref(ref: str) -> str:
    """Reject git option injection (`-` prefix), whitespace, or control characters in `base_ref`."""
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError(f"invalid git base_ref (cannot be empty or start with '-'): {ref!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"invalid git base_ref (whitespace/control characters disallowed): {ref!r}")
    if ".." in cleaned or "@{" in cleaned or ":" in cleaned or "\\" in cleaned:
        raise ValueError(f"invalid git base_ref (range/pathspec syntax disallowed): {ref!r}")
    return cleaned


def detect_changed_files(repo_dir: Path, base_ref: str | None) -> list[str]:
    """Return normalized repo-relative paths modified since `base_ref` (or working tree diff if omitted)."""
    safe_ref = _validate_git_ref(base_ref) if base_ref is not None and base_ref != "" else None
    if not (repo_dir / ".git").exists():
        return []
    git_base = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-C",
        str(repo_dir),
        "diff",
        "--name-only",
    ]
    cmd = [*git_base, f"{safe_ref}...HEAD", "--"] if safe_ref else [*git_base, "HEAD", "--"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 and safe_ref:
        proc = subprocess.run(
            [*git_base, safe_ref, "HEAD", "--"],
            capture_output=True,
            text=True,
            check=False,
        )
    if proc.returncode != 0:
        return []
    return sorted({line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()})


def _filter_pr_seams(
    candidates: list[dict[str, Any]],
    changed_files: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split static seams into direct changed-file hits and sibling-parity neighborhood hits."""
    if not changed_files:
        return candidates, []
    changed_set = set(changed_files)
    changed_dirs = {str(Path(f).parent).replace("\\", "/") for f in changed_files}
    direct: list[dict[str, Any]] = []
    neighborhood: list[dict[str, Any]] = []
    for c in candidates:
        cfile = str(c.get("file", "")).replace("\\", "/")
        cdir = str(Path(cfile).parent).replace("\\", "/")
        if cfile in changed_set:
            direct.append(c)
        elif c.get("generator") in ("SIBLING_SINK_GUARD_PARITY", "sibling_drift") and cdir in changed_dirs:
            neighborhood.append(c)
    return direct, neighborhood


def build_sarif_210(
    *,
    repo_dir: Path,
    proven_findings: list[dict[str, Any]],
    advisory_seams: list[dict[str, Any]],
) -> dict[str, Any]:
    """Emit a valid GitHub Code Scanning SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _ensure_rule(rule_id: str, short_desc: str, default_level: str, tags: list[str]) -> None:
        if rule_id in rules_by_id:
            return
        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": short_desc[:200]},
            "defaultConfiguration": {"level": default_level},
            "properties": {"tags": tags},
        }

    for pf in proven_findings:
        rule_id = f"CATDOG-PROVEN-{pf.get('source', 'ORACLE').upper()}"
        _ensure_rule(
            rule_id,
            f"CatDog dynamically proven seam divergence ({pf.get('source', 'oracle')})",
            "error",
            ["security", "catdog", "proven"],
        )
        loc_uri = str(pf.get("file") or "catdog-stack.yaml")
        start_line = max(1, int(pf.get("line", 1)))
        fp_src = f"{rule_id}:{pf.get('id')}:{loc_uri}:{start_line}"
        results.append({
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": f"[PROVEN] {pf.get('title', pf.get('id', 'divergence'))}: {pf.get('detail', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc_uri},
                    "region": {"startLine": start_line},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(fp_src.encode()).hexdigest()[:32]
            },
            "properties": {
                "catdog_tier": "proven",
                "severity": pf.get("severity", "critical"),
            },
        })

    for sm in advisory_seams:
        gen = str(sm.get("generator", "seam"))
        rule_id = f"CATDOG-SEAM-{gen.upper()}"
        sev = str(sm.get("severity", "medium")).lower()
        level = "warning" if sev in ("critical", "high") else "note"
        _ensure_rule(
            rule_id,
            f"CatDog structural seam candidate ({gen})",
            level,
            ["security", "catdog", "advisory-seam"],
        )
        loc_uri = str(sm.get("file", "unknown"))
        start_line = max(1, int(sm.get("line", 1)))
        fp_src = f"{rule_id}:{loc_uri}:{start_line}:{sm.get('symbol', '')}"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"[ADVISORY SEAM] {sm.get('title', gen)} ({sm.get('symbol', '')})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc_uri},
                    "region": {"startLine": start_line},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(fp_src.encode()).hexdigest()[:32]
            },
            "properties": {
                "catdog_tier": "advisory",
                "severity": sev,
                "confidence": sm.get("confidence", 0.0),
                "symbol": sm.get("symbol", ""),
            },
        })

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CatDog",
                        "version": __version__,
                        "informationUri": "https://github.com/steph4n-gh/catdog",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "workingDirectory": {"uri": f"file://{repo_dir.resolve()}"},
                    }
                ],
                "results": results,
            }
        ],
    }


def render_pr_comment_markdown(gate_report: dict[str, Any]) -> str:
    """Render an anti-slop verified GitHub PR comment summarizing proven vs advisory results."""
    gate_mode = gate_report.get("gate_mode", "enforced")
    proven = gate_report["proven_findings"]
    exec_errors = gate_report.get("execution_errors", [])
    advisory = gate_report["advisory_seams"]
    neigh = gate_report["parity_neighborhood_seams"]
    dyn_checks = int(gate_report.get("dynamic_checks_executed", 0))
    z3_pruned = int(gate_report.get("z3_pruned_count", 0))

    suite_sum = gate_report.get("suite_summary") or {}
    pipe_sum = gate_report.get("pipeline_summary") or {}
    incomplete_coverage = (
        bool(
            suite_sum
            and (
                suite_sum.get("status") not in (None, "CONFORMANT")
                or int(suite_sum.get("executed_cases", suite_sum.get("total_cases", 0))) == 0
                or int(suite_sum.get("skipped_cases", 0)) > 0
                or int(suite_sum.get("error_cases", 0)) > 0
            )
        )
        or bool(
            pipe_sum
            and (
                int(pipe_sum.get("total_inputs", 0)) == 0
                or int(pipe_sum.get("evaluated_inputs", 0)) == 0
                or int(pipe_sum.get("unsupported_count", 0)) > 0
                or int(pipe_sum.get("error_count", 0)) > 0
            )
        )
    )

    if not gate_report["gate_passed"]:
        if exec_errors and not proven:
            status = "BLOCKED (EXECUTION ERRORS)"
        else:
            status = "BLOCKED"
    elif gate_mode == "advisory_only":
        status = "ADVISORY ONLY (NO DYNAMIC TARGET CONFIGURED)"
    elif dyn_checks == 0:
        status = "PASS (STATIC POLICY GREEN; NO DYNAMIC CHECKS RUN)"
    elif exec_errors or incomplete_coverage:
        status = "INCOMPLETE COVERAGE (UNSUPPORTED OR ERRORED CHECKS)"
    else:
        status = "PASS (DYNAMIC CHECKS GREEN)"

    lines = [
        f"## CatDog PR Gate — {status}",
        "",
        f"- Gate mode: `{gate_mode}` | Policy: `--fail-on {gate_report['fail_on']}` | Exit code: `{gate_report['exit_code']}`",
        f"- Dynamic target checks executed: `{dyn_checks}` | Z3 UNSAT candidates pruned: `{z3_pruned}`",
        f"- Changed files analyzed: `{len(gate_report['changed_files'])}` | Scanned files: `{gate_report['scanned_files']}` | Elapsed: `{gate_report['elapsed_ms']} ms`",
        f"- **Proven behavioral failures (blocking)**: `{len(proven)}`",
        f"- **Execution / infrastructure errors (blocking)**: `{len(exec_errors)}`",
        f"- **Advisory static candidates on changed files**: `{len(advisory)}`",
        f"- **Sibling-parity neighborhood candidates**: `{len(neigh)}`",
        "",
    ]

    if gate_mode == "advisory_only":
        lines.extend([
            "> **Note:** No dynamic `--pipeline` or `--suite ... --target-cmd` worker was executed against this repository. "
            "Static candidates below are advisory only and will not block under `--fail-on proven`.",
            "",
        ])

    if exec_errors:
        lines.extend([
            "### Execution Errors (Infrastructure / Timeouts — Blocking)",
            "",
            "| ID | Source | Status | Title | Detail |",
            "| --- | --- | --- | --- | --- |",
        ])
        for err_item in exec_errors:
            det = str(err_item.get("detail", "")).replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| `{err_item.get('id')}` | `{err_item.get('source')}` | `{err_item.get('status', 'ERROR')}` | {err_item.get('title')} | {det} |"
            )
        lines.append("")

    if proven:
        lines.extend([
            "### Proven Dynamic Findings (Blocking)",
            "",
            "| ID | Source | Severity | Title | Detail |",
            "| --- | --- | --- | --- | --- |",
        ])
        for pf in proven:
            det = str(pf.get("detail", "")).replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| `{pf.get('id')}` | `{pf.get('source')}` | `{pf.get('severity')}` | {pf.get('title')} | {det} |"
            )
        lines.append("")
    elif dyn_checks > 0 and not exec_errors and not incomplete_coverage:
        lines.extend([
            "### Proven Dynamic Findings",
            "",
            f"All `{dyn_checks}` dynamic target checks passed with zero divergences.",
            "",
        ])

    all_adv = advisory + neigh
    if all_adv:
        lines.extend([
            "### Advisory Static Candidates (Manual Review Queue)",
            "",
            "| Severity | Rule | Location | Symbol | Summary |",
            "| --- | --- | --- | --- | --- |",
        ])
        for sm in all_adv[:20]:
            title = str(sm.get("title", "")).replace("|", "\\|").replace("\n", " ")[:110]
            lines.append(
                f"| `{sm.get('severity')}` | `{sm.get('generator')}` | `{sm.get('file')}:{sm.get('line')}` | `{sm.get('symbol')}` | {title} |"
            )
        lines.append("")

    # Anti-slop lint only CatDog's own static template prose (never raw user code conditions/symbols)
    template_prose = "\n".join(
        ln for ln in lines if not ln.startswith("| `")
    )
    slop = lint_anti_slop(template_prose)
    if not slop["passed"]:
        raise RuntimeError(f"Generated PR_COMMENT.md template failed anti-slop lint: {slop['hits']}")
    return "\n".join(lines).rstrip() + "\n"


def run_ci_gate(
    repo_dir: Path,
    *,
    base_ref: str | None = None,
    changed_files: list[str] | None = None,
    suite: str | None = None,
    suite_target_node: Any = None,
    suite_target_cmd: str | None = None,
    suite_self_check: bool = False,
    pipeline_spec: Path | None = None,
    fail_on: str = "proven",  # "proven" | "critical-seam" | "any"
    min_severity: str = "high",
    include_tests: bool = False,
    out_dir: Path | None = None,
    sarif_out: Path | None = None,
    pr_comment_out: Path | None = None,
    catdog_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Execute the diff-aware PR CI gate and write SARIF 2.1.0 + PR comment."""
    if fail_on not in ("proven", "critical-seam", "any"):
        raise ValueError(f"invalid fail_on policy `{fail_on}` (valid: proven, critical-seam, any)")

    # Never silently pass `--suite` against the built-in reference evaluator!
    if suite and suite_target_node is None and not suite_target_cmd and not suite_self_check:
        raise ValueError(
            f"`catdog ci --suite {suite}` requires `--target-cmd <worker-cmd>` to test your repository "
            "(or pass `--self-check` explicitly to run suite-integrity verification only)."
        )

    t0 = time.monotonic()
    target = repo_dir.resolve()
    changed = list(changed_files) if changed_files is not None else detect_changed_files(target, base_ref)

    # 1. Static Cartographer v4 + Z3 UNSAT pruning scan
    binary = _find_cartographer(catdog_root)
    cmd = [str(binary), "scan", str(target), "--min-severity", min_severity]
    if include_tests:
        cmd.append("--include-tests")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"catdog-cartographer scan failed: {proc.stderr.strip()}")
    seam_report = enrich_seam_report(SeamReport.from_dict(json.loads(proc.stdout)), prune_unsat=True)
    all_candidates = seam_report.to_dict()["candidates"]
    direct_seams, neighborhood_seams = _filter_pr_seams(all_candidates, changed)

    # 2. Dynamic checks (Conformance suite against a real target and/or Composed Pipeline)
    proven_findings: list[dict[str, Any]] = []
    execution_errors: list[dict[str, Any]] = []
    suite_summary: dict[str, Any] | None = None
    dynamic_checks_executed = 0

    resolved_target_node = suite_target_node
    if resolved_target_node is None and suite_target_cmd:
        resolved_target_node = PipelineNode(
            name="ci-target",
            role="decider",
            command=shlex.split(suite_target_cmd),
        )

    if suite:
        candidate_dir = catdog_root / "suites"
        suites_dir = candidate_dir if (candidate_dir / "registry.json").exists() else DEFAULT_SUITES_DIR
        loaded_suite = load_suite(suite, suites_dir=suites_dir)
        sc = verify_suite(
            loaded_suite,
            target_node=resolved_target_node,
            self_check=(resolved_target_node is None and suite_self_check),
        )
        executed_suite_cases = int(sc.executed_cases if sc.executed_cases is not None else sc.total_cases)
        completed_suite_cases = max(0, executed_suite_cases - int(sc.error_cases or 0))
        if resolved_target_node is not None:
            dynamic_checks_executed += completed_suite_cases
        suite_summary = {
            "suite": loaded_suite.qualified_id,
            "mode": sc.mode,
            "status": sc.status,
            "conformant": sc.conformant,
            "full_suite_conformant": sc.full_suite_conformant,
            "passed_cases": sc.passed_cases,
            "total_cases": sc.total_cases,
            "executed_cases": executed_suite_cases,
            "suite_total_cases": sc.suite_total_cases,
            "skipped_cases": sc.skipped_cases,
            "error_cases": sc.error_cases,
            "score_pct": sc.score_pct,
        }
        if executed_suite_cases == 0:
            execution_errors.append({
                "id": f"{loaded_suite.suite_id}:unevaluated",
                "source": f"suite:{loaded_suite.suite_id}",
                "status": "UNEVALUATED",
                "title": f"Suite `{loaded_suite.qualified_id}` executed 0 cases",
                "detail": (
                    f"Zero of {sc.suite_total_cases} cases were evaluated against the target"
                    + (f" ({sc.skipped_cases} returned UNSUPPORTED)." if sc.skipped_cases else ".")
                ),
                "file": "catdog-stack.yaml",
                "line": 1,
            })
        elif sc.skipped_cases > 0:
            execution_errors.append({
                "id": f"{loaded_suite.suite_id}:unsupported_cases",
                "source": f"suite:{loaded_suite.suite_id}",
                "status": "UNSUPPORTED",
                "title": f"Suite `{loaded_suite.qualified_id}` left {sc.skipped_cases}/{sc.suite_total_cases} case(s) UNSUPPORTED",
                "detail": "Unsupported suite cases do not earn conformance credit; implement or filter unsupported cases explicitly.",
                "file": "catdog-stack.yaml",
                "line": 1,
            })
        for r in sc.results:
            if r.passed or r.status == "UNSUPPORTED":
                continue
            if r.status in EXECUTION_ERROR_STATUSES:
                execution_errors.append({
                    "id": r.case_id,
                    "source": f"suite:{loaded_suite.suite_id}",
                    "status": r.status,
                    "title": r.title,
                    "detail": r.detail,
                    "file": "catdog-stack.yaml",
                    "line": 1,
                })
            else:
                proven_findings.append({
                    "id": r.case_id,
                    "source": f"suite:{loaded_suite.suite_id}",
                    "severity": r.severity,
                    "title": r.title,
                    "detail": r.detail,
                    "file": "catdog-stack.yaml",
                    "line": 1,
                })

    pipeline_summary: dict[str, Any] | None = None
    if pipeline_spec is not None:
        comp = run_compose_spec(pipeline_spec, repo_root=target)
        total_pipeline_inputs = int(comp["total_inputs"])
        unsupported_inputs = int(comp.get("unsupported_count", 0))
        error_inputs = int(comp.get("error_count", 0))
        evaluated_pipeline_inputs = sum(
            1
            for row in comp["rows"]
            if row["verdict_kind"] not in ("CRASH_OR_ERROR", "ALL_UNSUPPORTED", "PARTIAL_UNSUPPORTED")
            and not any(
                str(v.get("status", "")).upper() == "UNSUPPORTED"
                or str(v.get("status", "")).upper() in EXECUTION_ERROR_STATUSES
                for v in (row.get("verdicts") or {}).values()
            )
        )
        dynamic_checks_executed += evaluated_pipeline_inputs
        pipeline_summary = {
            "pipeline_id": comp["pipeline_id"],
            "total_inputs": total_pipeline_inputs,
            "evaluated_inputs": evaluated_pipeline_inputs,
            "divergence_count": comp["divergence_count"],
            "error_count": error_inputs,
            "unsupported_count": unsupported_inputs,
        }
        if total_pipeline_inputs == 0:
            execution_errors.append({
                "id": f"{comp['pipeline_id']}:empty_pipeline",
                "source": f"pipeline:{comp['pipeline_id']}",
                "status": "UNEVALUATED",
                "title": f"Pipeline `{comp['pipeline_id']}` has 0 inputs",
                "detail": "Zero inputs were defined or evaluated for this pipeline.",
                "file": str(pipeline_spec.name),
                "line": 1,
            })
        elif unsupported_inputs == total_pipeline_inputs:
            execution_errors.append({
                "id": f"{comp['pipeline_id']}:all_unsupported",
                "source": f"pipeline:{comp['pipeline_id']}",
                "status": "UNEVALUATED",
                "title": f"Pipeline `{comp['pipeline_id']}` returned UNSUPPORTED for every input",
                "detail": f"0 of {total_pipeline_inputs} inputs had a complete cross-node evaluation.",
                "file": str(pipeline_spec.name),
                "line": 1,
            })
        elif unsupported_inputs > 0:
            execution_errors.append({
                "id": f"{comp['pipeline_id']}:partial_unsupported",
                "source": f"pipeline:{comp['pipeline_id']}",
                "status": "UNSUPPORTED",
                "title": f"Pipeline `{comp['pipeline_id']}` left {unsupported_inputs}/{total_pipeline_inputs} input(s) UNSUPPORTED",
                "detail": "Inputs with unsupported nodes do not earn dynamic pass coverage.",
                "file": str(pipeline_spec.name),
                "line": 1,
            })
        for row in comp["rows"]:
            row_verdicts = (row.get("verdicts") or {}).values()
            row_has_error = row["verdict_kind"] == "CRASH_OR_ERROR" or any(
                str(v.get("status", "")).upper() in EXECUTION_ERROR_STATUSES for v in row_verdicts
            )
            if row_has_error:
                execution_errors.append({
                    "id": row["input_id"],
                    "source": f"pipeline:{comp['pipeline_id']}",
                    "status": "CRASH_OR_ERROR",
                    "title": f"{row['verdict_kind']}: {row['title']}",
                    "detail": row["reason"],
                    "file": str(pipeline_spec.name),
                    "line": 1,
                })
            elif row["diverged"]:
                proven_findings.append({
                    "id": row["input_id"],
                    "source": f"pipeline:{comp['pipeline_id']}",
                    "severity": row["severity"],
                    "title": f"{row['verdict_kind']}: {row['title']}",
                    "detail": row["reason"],
                    "file": str(pipeline_spec.name),
                    "line": 1,
                })
        if error_inputs > 0 and not any(
            e.get("source") == f"pipeline:{comp['pipeline_id']}" and e.get("status") == "CRASH_OR_ERROR"
            for e in execution_errors
        ):
            execution_errors.append({
                "id": f"{comp['pipeline_id']}:error_count",
                "source": f"pipeline:{comp['pipeline_id']}",
                "status": "CRASH_OR_ERROR",
                "title": f"Pipeline `{comp['pipeline_id']}` reported {error_inputs} execution error(s)",
                "detail": "Execution errors cannot pass CI even when a custom predicate returns a consensus verdict.",
                "file": str(pipeline_spec.name),
                "line": 1,
            })

    # 3. Enforce Gate Policy honestly
    all_advisory = direct_seams + neighborhood_seams
    critical_advisory = [s for s in all_advisory if str(s.get("severity", "")).lower() == "critical"]
    dynamic_target_configured = (resolved_target_node is not None) or (pipeline_spec is not None)
    if fail_on == "proven":
        gate_passed = len(proven_findings) == 0 and len(execution_errors) == 0
        gate_mode = (
            "enforced"
            if (dynamic_checks_executed > 0 or dynamic_target_configured or execution_errors)
            else "advisory_only"
        )
    elif fail_on == "critical-seam":
        gate_passed = len(proven_findings) == 0 and len(execution_errors) == 0 and len(critical_advisory) == 0
        gate_mode = "enforced"
    else:  # "any"
        gate_passed = len(proven_findings) == 0 and len(execution_errors) == 0 and len(all_advisory) == 0
        gate_mode = "enforced"

    elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
    report: dict[str, Any] = {
        "schema_version": "4.1",
        "repo_root": str(target),
        "base_ref": base_ref or "",
        "fail_on": fail_on,
        "gate_mode": gate_mode,
        "gate_passed": gate_passed,
        "exit_code": 0 if gate_passed else 1,
        "dynamic_checks_executed": dynamic_checks_executed,
        "z3_pruned_count": int(getattr(seam_report, "z3_pruned_count", 0)),
        "elapsed_ms": elapsed_ms,
        "scanned_files": seam_report.scanned_files,
        "changed_files": changed,
        "proven_count": len(proven_findings),
        "execution_error_count": len(execution_errors),
        "advisory_count": len(direct_seams),
        "parity_neighborhood_count": len(neighborhood_seams),
        "proven_findings": proven_findings,
        "execution_errors": execution_errors,
        "advisory_seams": direct_seams,
        "parity_neighborhood_seams": neighborhood_seams,
        "suite_summary": suite_summary,
        "pipeline_summary": pipeline_summary,
    }

    sarif_doc = build_sarif_210(
        repo_dir=target,
        proven_findings=proven_findings,
        advisory_seams=all_advisory,
    )
    pr_comment_md = render_pr_comment_markdown(report)

    artifacts: dict[str, str] = {}
    if out_dir is not None:
        out_dir = out_dir.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        gate_json = out_dir / "ci_gate_report.json"
        gate_json.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        artifacts["ci_gate_report_json"] = str(gate_json)
        if sarif_out is None:
            sarif_out = out_dir / "catdog.sarif"
        if pr_comment_out is None:
            pr_comment_out = out_dir / "PR_COMMENT.md"

    if sarif_out is not None:
        sarif_out = sarif_out.resolve()
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n")
        artifacts["sarif"] = str(sarif_out)

    if pr_comment_out is not None:
        pr_comment_out = pr_comment_out.resolve()
        pr_comment_out.parent.mkdir(parents=True, exist_ok=True)
        pr_comment_out.write_text(pr_comment_md)
        artifacts["pr_comment_md"] = str(pr_comment_out)

    report["artifacts"] = artifacts
    report["sarif_result_count"] = len(sarif_doc["runs"][0]["results"])
    return report
