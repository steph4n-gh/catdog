"""Markdown and self-contained dark-mode HTML dashboard report generator."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def _md_cell(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown_report(
    title: str,
    diff_data: dict[str, Any] | None = None,
    seam_reports: list[dict[str, Any]] | None = None,
    verified: list[dict[str, Any]] | None = None,
    falsified: list[dict[str, Any]] | None = None,
) -> str:
    lines: list[str] = [f"# {title}", ""]

    if verified is not None or falsified is not None:
        v_list = verified or []
        f_list = falsified or []
        lines.append("## Executive Summary (Stage 4/5 Verified Ledger)")
        lines.append("")
        lines.append(f"- **Live-Verified Findings (RED→GREEN):** `{len(v_list)}`")
        lines.append(f"- **Falsified & Discarded Candidates:** `{len(f_list)}`")
        lines.append("")
        if v_list:
            lines.append("| ID | Target | Severity | Generator | Location | Status | Title |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
            for f in v_list:
                lines.append(
                    f"| `{f['finding_id']}` | `{f['target']}` | **{f['severity'].upper()}** | "
                    f"`{f['generator']}` | `{f['location']}` | `{f['status']}` | {f['title']} |"
                )
            lines.append("")

    if diff_data:
        lines.append(f"## Horizontal & Metamorphic Differential Matrix (`{diff_data.get('domain', 'unknown')}`)")
        lines.append("")
        lines.append(
            f"- **Probes:** `{diff_data.get('total_probes', 0)}` across "
            f"`{len([a for a in diff_data.get('adapters', []) if a.get('ready')])}` active adapters in "
            f"`{diff_data.get('elapsed_ms', 0)} ms`"
        )
        summary = diff_data.get("summary", {})
        lines.append("- **Verdict Breakdown:** " + ", ".join(f"`{k}={v}`" for k, v in sorted(summary.items())))
        lines.append("")

        interesting = [
            r
            for r in diff_data.get("rows", [])
            if r.get("verdict") in ("SPLIT_DIVERGENCE", "SPEC_VIOLATION", "CRASH_OR_PANIC")
        ]
        if interesting:
            lines.append(f"### Divergences, Spec Violations & Crashes ({len(interesting)})")
            lines.append("")
            lines.append("| Probe ID | Class | Expect | Verdict | Accepting | Rejecting | Crashed | Title |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
            for r in interesting:
                lines.append(
                    f"| `{_md_cell(r['probe_id'])}` | `{_md_cell(r['probe_class'])}` | `{_md_cell(r['expect'])}` | **{_md_cell(r['verdict'])}** | "
                    f"{_md_cell(', '.join(r.get('accepting', [])) or '—')} | "
                    f"{_md_cell(', '.join(r.get('rejecting', [])) or '—')} | "
                    f"{_md_cell(', '.join(r.get('crashed', [])) or '—')} | {_md_cell(r['title'])} |"
                )
            lines.append("")

    if seam_reports:
        lines.append("## Static Seam Cartographer + Z3 Summary")
        lines.append("")
        lines.append("| Target | Files | Elapsed | Candidates | Critical | High | Z3 Proven |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for sr in seam_reports:
            cands = sr.get("candidates", [])
            crit = sum(1 for c in cands if c.get("severity") == "critical")
            high = sum(1 for c in cands if c.get("severity") == "high")
            z3_sat = sum(
                1
                for c in cands
                for ob in c.get("z3_obligations", [])
                if str(ob.get("z3_status", "")).startswith("SAT_")
            )
            name = Path(sr.get("target_root", "unknown")).name
            lines.append(
                f"| `{name}` | {sr.get('scanned_files', 0)} | {sr.get('elapsed_ms', 0)} ms | "
                f"{len(cands)} | {crit} | {high} | {z3_sat} |"
            )
        lines.append("")

    if falsified:
        lines.append("## Explicitly Falsified Candidates (Discarded)")
        lines.append("")
        lines.append("| ID | Target | Title | Falsification Reason |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for fc in falsified:
            lines.append(f"| `{fc['candidate_id']}` | `{fc['target']}` | {fc['title']} | {fc['reason']} |")
        lines.append("")

    return "\n".join(lines) + "\n"


def render_html_dashboard(
    title: str,
    diff_data: dict[str, Any] | None = None,
    seam_reports: list[dict[str, Any]] | None = None,
    verified: list[dict[str, Any]] | None = None,
    falsified: list[dict[str, Any]] | None = None,
) -> str:
    v_list = verified or []
    f_list = falsified or []
    diff_rows = diff_data.get("rows", []) if diff_data else []
    splits = [r for r in diff_rows if r.get("verdict") in ("SPLIT_DIVERGENCE", "SPEC_VIOLATION", "CRASH_OR_PANIC")]
    total_seams = sum(len(s.get("candidates", [])) for s in (seam_reports or []))

    def esc(s: Any) -> str:
        return html.escape(str(s))

    split_rows_html = []
    for r in splits[:60]:
        badge_cls = "crit" if r["verdict"] in ("SPEC_VIOLATION", "CRASH_OR_PANIC") else "warn"
        split_rows_html.append(
            f"<tr><td><code>{esc(r['probe_id'])}</code></td>"
            f"<td><span class='badge {badge_cls}'>{esc(r['verdict'])}</span></td>"
            f"<td><code>{esc(r['expect'])}</code></td>"
            f"<td>{esc(', '.join(r.get('accepting', [])) or '—')}</td>"
            f"<td>{esc(', '.join(r.get('rejecting', [])) or '—')}</td>"
            f"<td>{esc(r['title'])}</td></tr>"
        )

    verified_html = []
    for f in v_list:
        verified_html.append(
            f"<tr><td><code>{esc(f['finding_id'])}</code></td>"
            f"<td><code>{esc(f['target'])}</code></td>"
            f"<td><span class='badge crit'>{esc(f['severity'].upper())}</span></td>"
            f"<td><code>{esc(f['generator'])}</code></td>"
            f"<td><code>{esc(f['location'])}</code></td>"
            f"<td>{esc(f['title'])}</td></tr>"
        )

    raw_json_safe = (
        json.dumps({"diff": diff_data, "seams": seam_reports, "verified": v_list, "falsified": f_list})
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(title)}</title>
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
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge.crit {{ background:rgba(248,81,73,.2); color:var(--red); border:1px solid rgba(248,81,73,.4); }}
  .badge.warn {{ background:rgba(210,153,34,.2); color:var(--amber); border:1px solid rgba(210,153,34,.4); }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <div class="kpis">
    <div class="kpi"><div class="num">{len(v_list)}</div><div class="lbl">Verified Findings (Reproduced)</div></div>
    <div class="kpi"><div class="num">{len(f_list)}</div><div class="lbl">Falsified Discards</div></div>
    <div class="kpi"><div class="num">{len(splits)} / {len(diff_rows)}</div><div class="lbl">Diff Splits / Probes</div></div>
    <div class="kpi"><div class="num">{total_seams}</div><div class="lbl">Cartographer Seams</div></div>
  </div>
  <div class="card">
    <h2>Live-Verified Findings</h2>
    <table>
      <thead><tr><th>ID</th><th>Target</th><th>Severity</th><th>Generator</th><th>Location</th><th>Title</th></tr></thead>
      <tbody>{''.join(verified_html) or '<tr><td colspan="6">No verified findings recorded yet.</td></tr>'}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Differential Splits & Spec Violations</h2>
    <table>
      <thead><tr><th>Probe</th><th>Verdict</th><th>Expect</th><th>Accepting</th><th>Rejecting</th><th>Title</th></tr></thead>
      <tbody>{''.join(split_rows_html) or '<tr><td colspan="6">No differential splits recorded.</td></tr>'}</tbody>
    </table>
  </div>
  <script type="application/json" id="catdog-raw-data">{raw_json_safe}</script>
</body>
</html>
"""
