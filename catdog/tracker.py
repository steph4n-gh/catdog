"""Local coordinated-disclosure clock tracker and opsec-safe public ledger renderer.

Hard invariants:
- Strictly local state under gitignored `runs/disclosure_tracker.json` by default.
- Never submits advisories, issues, or emails.
- Public ledger rendering (`render_opsec_ledger`) exposes ONLY rolled-up aggregate
  counters for active/embargoed items (zero per-bug rows, repos, timestamps,
  languages, or bug classes while on the clock) and lists individual rows ONLY
  after `status == "published"`.
"""

from __future__ import annotations

import json
import statistics
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

VALID_STATUSES = ("ready", "reported", "public_pinged", "acked", "patched", "published")
ACTIVE_STATUSES = ("reported", "public_pinged", "acked")
ACK_WINDOW_DAYS = 7
FIX_WINDOW_DAYS = 30


def _parse_iso_date(raw: str | None) -> date | None:
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if len(s) >= 10:
        try:
            return date.fromisoformat(s[:10])
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _utc_today(today: str | date | None = None) -> date:
    if isinstance(today, date):
        return today
    if isinstance(today, str) and today.strip():
        parsed = _parse_iso_date(today)
        if parsed is not None:
            return parsed
    return datetime.now(timezone.utc).date()


def load_tracker(tracker_path: Path) -> dict[str, Any]:
    if not tracker_path.exists():
        return {
            "schema_version": "1.0",
            "policy": {
                "ack_window_days": ACK_WINDOW_DAYS,
                "fix_window_days": FIX_WINDOW_DAYS,
                "policy_url": "https://steph4n-gh.github.io/catdog/disclosure.html",
            },
            "entries": [],
        }
    data = json.loads(tracker_path.read_text(encoding="utf-8"))
    if "entries" not in data or not isinstance(data["entries"], list):
        data["entries"] = []
    return data


def save_tracker(tracker_path: Path, data: dict[str, Any]) -> None:
    tracker_path.parent.mkdir(parents=True, exist_ok=True)
    tracker_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def seed_tracker_from_manifest(
    tracker_path: Path,
    manifest_path: Path,
    *,
    wave: str = "wave1",
) -> dict[str, Any]:
    """Idempotently seed `runs/disclosure_tracker.json` from an exported bundle `manifest.json`."""
    data = load_tracker(tracker_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    existing_by_fid = {str(e.get("finding_id")): e for e in data["entries"]}
    added = 0
    updated = 0

    findings = manifest.get("findings") or []
    if not findings:
        # Backward compatibility with manifests containing only `vendors`.
        for v in manifest.get("vendors") or []:
            for fid in v.get("finding_ids") or []:
                findings.append({
                    "finding_id": fid,
                    "tracker_id": fid,
                    "repo_slug": v.get("repo_slug", ""),
                    "tier": "tier1",
                    "lane": v.get("lane") or "GHSA-PVR",
                    "channel_url": v.get("channel_url") or v.get("recommended_channel", ""),
                    "kyc_skipped": bool(v.get("kyc_skipped", False)),
                    "patch_file": "",
                    "bug_class": "",
                })

    for item in findings:
        fid = str(item.get("finding_id") or "").strip()
        if not fid:
            continue
        if fid in existing_by_fid:
            rec = existing_by_fid[fid]
            # Refresh routing metadata without clobbering active clock/status.
            rec["lane"] = item.get("lane") or rec.get("lane", "")
            rec["channel_url"] = item.get("channel_url") or rec.get("channel_url", "")
            rec["kyc_skipped"] = bool(item.get("kyc_skipped", rec.get("kyc_skipped", False)))
            if item.get("tier"):
                rec["tier"] = item["tier"]
            if item.get("patch_file"):
                rec["has_verified_patch"] = True
            updated += 1
            continue

        entry = {
            "tracker_id": str(item.get("tracker_id") or fid),
            "finding_id": fid,
            "wave": wave,
            "tier": str(item.get("tier") or "tier1"),
            "repo": str(item.get("repo_slug") or item.get("repo") or ""),
            "lane": str(item.get("lane") or "GHSA-PVR"),
            "channel_url": str(item.get("channel_url") or ""),
            "kyc_skipped": bool(item.get("kyc_skipped", False)),
            "has_verified_patch": bool(item.get("patch_file") or item.get("patch_apply_clean")),
            "reported_at": None,
            "ack_deadline": None,
            "fix_deadline": None,
            "patched_at": None,
            "published_at": None,
            "advisory_url": "",
            "cve_or_ghsa": "",
            "fix_commit": "",
            "bug_class": str(item.get("bug_class") or ""),
            "status": "ready",
        }
        data["entries"].append(entry)
        existing_by_fid[fid] = entry
        added += 1

    save_tracker(tracker_path, data)
    return {
        "tracker_path": str(tracker_path),
        "wave": wave,
        "added": added,
        "updated": updated,
        "total_entries": len(data["entries"]),
    }


def update_tracker_entry(
    tracker_path: Path,
    entry_id: str,
    *,
    status: str | None = None,
    reported_at: str | None = None,
    patched_at: str | None = None,
    published_at: str | None = None,
    advisory_url: str | None = None,
    cve_or_ghsa: str | None = None,
    fix_commit: str | None = None,
    bug_class: str | None = None,
    lane: str | None = None,
    today: str | date | None = None,
) -> dict[str, Any]:
    """Update a tracked disclosure item and automatically compute 7d/30d deadlines."""
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(f"invalid status {status!r}; expected one of {VALID_STATUSES}")

    data = load_tracker(tracker_path)
    target = None
    for e in data["entries"]:
        if e.get("finding_id") == entry_id or e.get("tracker_id") == entry_id:
            target = e
            break
    if target is None:
        raise KeyError(f"tracker entry not found: {entry_id}")

    ref_day = _utc_today(today)
    if status is not None:
        target["status"] = status
    if lane is not None:
        target["lane"] = lane
    if advisory_url is not None:
        target["advisory_url"] = advisory_url
    if cve_or_ghsa is not None:
        target["cve_or_ghsa"] = cve_or_ghsa
    if fix_commit is not None:
        target["fix_commit"] = fix_commit
    if bug_class is not None:
        target["bug_class"] = bug_class

    if reported_at is not None:
        target["reported_at"] = reported_at
    elif target["status"] in ("reported", "public_pinged") and not target.get("reported_at"):
        target["reported_at"] = ref_day.isoformat()

    rep_date = _parse_iso_date(target.get("reported_at"))
    if rep_date is not None:
        target["ack_deadline"] = (rep_date + timedelta(days=ACK_WINDOW_DAYS)).isoformat()
        target["fix_deadline"] = (rep_date + timedelta(days=FIX_WINDOW_DAYS)).isoformat()

    if patched_at is not None:
        target["patched_at"] = patched_at
    elif target["status"] == "patched" and not target.get("patched_at"):
        target["patched_at"] = ref_day.isoformat()

    if published_at is not None:
        target["published_at"] = published_at
    elif target["status"] == "published" and not target.get("published_at"):
        target["published_at"] = ref_day.isoformat()
        if not target.get("patched_at"):
            target["patched_at"] = ref_day.isoformat()

    save_tracker(tracker_path, data)
    return target


def compute_action_list(
    data: dict[str, Any],
    *,
    today: str | date | None = None,
) -> dict[str, Any]:
    """Classify tracked disclosures into today's operational action buckets."""
    now = _utc_today(today)
    ready_to_send: list[dict[str, Any]] = []
    ack_overdue: list[dict[str, Any]] = []
    fix_cap_reached: list[dict[str, Any]] = []
    ready_to_publish: list[dict[str, Any]] = []

    for e in data.get("entries") or []:
        st = str(e.get("status") or "ready")
        ack_d = _parse_iso_date(e.get("ack_deadline"))
        fix_d = _parse_iso_date(e.get("fix_deadline"))

        if st == "ready":
            ready_to_send.append(e)
            continue
        if st == "patched":
            ready_to_publish.append(e)
            continue
        if st == "published":
            continue

        if fix_d is not None and now >= fix_d:
            fix_cap_reached.append(e)
            ready_to_publish.append(e)
        elif st in ("reported", "public_pinged") and ack_d is not None and now > ack_d:
            ack_overdue.append(e)

    return {
        "as_of": now.isoformat(),
        "total_tracked": len(data.get("entries") or []),
        "ready_to_send": ready_to_send,
        "ack_overdue": ack_overdue,
        "fix_cap_reached": fix_cap_reached,
        "ready_to_publish": ready_to_publish,
    }


def render_action_list_markdown(actions: dict[str, Any]) -> str:
    lines = [
        f"# CatDog Disclosure Action List ({actions['as_of']})",
        "",
        f"- **Ready to send:** `{len(actions['ready_to_send'])}`",
        f"- **Day-7 ack overdue:** `{len(actions['ack_overdue'])}`",
        f"- **Day-30 fix cap reached:** `{len(actions['fix_cap_reached'])}`",
        f"- **Ready to publish:** `{len(actions['ready_to_publish'])}`",
    ]
    buckets = [
        ("Ready to Send", actions["ready_to_send"]),
        ("Day-7 Ack Overdue", actions["ack_overdue"]),
        ("Day-30 Fix Cap Reached", actions["fix_cap_reached"]),
        ("Ready to Publish", actions["ready_to_publish"]),
    ]
    for title, rows in buckets:
        if not rows:
            continue
        lines.extend([
            "",
            f"## {title}",
            "",
            "| Tracker ID | Finding ID | Wave | Tier | Repo | Lane | Status | Ack Due | Fix Due |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for r in rows:
            lines.append(
                f"| `{r.get('tracker_id', '')}` | `{r.get('finding_id', '')}` | `{r.get('wave', '')}` | "
                f"`{r.get('tier', '')}` | `{r.get('repo', '')}` | `{r.get('lane', '')}` | "
                f"`{r.get('status', '')}` | `{r.get('ack_deadline') or '-'}` | `{r.get('fix_deadline') or '-'}` |"
            )
    return "\n".join(lines).strip() + "\n"


def render_opsec_ledger(data: dict[str, Any]) -> dict[str, Any]:
    """Build opsec-safe aggregate counters + published-only rows for `docs/disclosure.html`.

    Hard opsec invariant:
    - Non-published entries contribute ONLY to rolled-up aggregate counts.
    - ZERO target names, per-bug IDs, timestamps, languages, or bug classes appear
      for any non-published disclosure.
    """
    entries = data.get("entries") or []
    active_count = sum(1 for e in entries if e.get("status") in ACTIVE_STATUSES)
    verified_patches = sum(
        1 for e in entries
        if e.get("status") in (*ACTIVE_STATUSES, "patched", "published") and e.get("has_verified_patch")
    )
    published_entries = [e for e in entries if e.get("status") == "published"]

    patch_durations: list[int] = []
    published_rows: list[dict[str, str]] = []
    for e in published_entries:
        rep_d = _parse_iso_date(e.get("reported_at"))
        pat_d = _parse_iso_date(e.get("patched_at") or e.get("published_at"))
        if rep_d is not None and pat_d is not None and pat_d >= rep_d:
            patch_durations.append((pat_d - rep_d).days)
        published_rows.append({
            "cd_id": str(e.get("tracker_id") or e.get("finding_id") or ""),
            "repo": str(e.get("repo") or ""),
            "bug_class": str(e.get("bug_class") or ""),
            "cve_or_ghsa": str(e.get("cve_or_ghsa") or e.get("advisory_url") or "pending"),
            "fix_commit": str(e.get("fix_commit") or ""),
        })

    median_days: float | None = (
        round(float(statistics.median(patch_durations)), 1) if patch_durations else None
    )

    return {
        "schema_version": "1.0",
        "opsec_mode": "aggregate_only_while_active",
        "aggregates": {
            "active_disclosures": active_count,
            "verified_patches_supplied": verified_patches,
            "patched_and_published": len(published_rows),
            "median_time_to_patch_days": median_days,
        },
        "published_rows": published_rows,
    }
