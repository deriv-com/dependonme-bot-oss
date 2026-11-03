#!/usr/bin/env python3
"""One-time (or on-demand) analytics collection script.

Uses the already-stored SecurityIssue records in GCS to compute daily
snapshots — no GitHub API calls, no token issues.

Resolved-date logic
--------------------
An issue is considered "resolved" on the earliest of:
  - dismissed_at  (if status == "dismissed")
  - updated_at    (if status == "fixed" — best approximation we have)
  - None          (still open)

The outstanding window is half-open: created_at <= day < resolved_at
So an issue dismissed/fixed on the same day it was found does NOT
appear in that day's snapshot.

Usage — inside the running backend container (Docker)
------------------------------------------------------
::

    docker exec -it <backend-container> python scripts/collect_analytics.py

    # Force a full rebuild even if already collected today
    docker exec -it <backend-container> python scripts/collect_analytics.py --force

Usage — local development (venv)
----------------------------------
::

    cd backend
    set -a && source ../.env && set +a
    venv/bin/python3 scripts/collect_analytics.py

Required environment variables (same as the backend)::

    GCS_BUCKET_NAME
    ENCRYPTION_KEY

Progress is printed to stdout.
Monthly JSON files are written to GCS: data/analytics/MM-YYYY.json
"""

import argparse
import logging
import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

# ── Path setup ────────────────────────────────────────────────────────────────
BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("collect_analytics")

ANALYTICS_START_DATE = date(2026, 2, 1)
INTRADAY_COOLDOWN_HOURS = 6


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_date(iso: Optional[str]) -> Optional[date]:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).date()
    except Exception:
        return None


def _resolved_date(issue: dict) -> Optional[date]:
    """Return the date an issue was resolved, or None if still open.

    Priority:
      1. dismissed_at  — explicit dismissal timestamp
      2. updated_at    — for "fixed" issues (no fixed_at field exists yet)
      3. None          — still open
    """
    status = issue.get("status", "open")
    if status == "dismissed":
        return _parse_date(issue.get("dismissed_at")) or _parse_date(issue.get("updated_at"))
    if status == "fixed":
        return _parse_date(issue.get("updated_at"))
    return None


# ── Main ──────────────────────────────────────────────────────────────────────

def run(force: bool) -> None:
    from models.json_store import (
        repositories_store,
        subscriptions_store,
        security_issues_store,
        analytics_doc_store,
        monthly_analytics_store,
    )

    today = date.today()

    # ── Check cooldown ────────────────────────────────────────────────────────
    doc = analytics_doc_store.get()
    last_iso = doc.get("last_collected_at")
    if not force and last_iso:
        try:
            last_dt = datetime.fromisoformat(last_iso)
            elapsed_h = (datetime.now(timezone.utc) - last_dt).total_seconds() / 3600
            if elapsed_h < INTRADAY_COOLDOWN_HOURS:
                logger.info(
                    "Collected %.0f min ago — nothing to do. Use --force to rebuild.",
                    elapsed_h * 60,
                )
                return
        except Exception:
            pass

    logger.info("Starting analytics collection  %s → %s", ANALYTICS_START_DATE, today)

    analytics_doc_store.patch({"collection_status": "in_progress", "collection_error": None})

    # ── 1. Load repos: id → "owner/name" ─────────────────────────────────────
    all_repos = repositories_store.find_many()
    repo_name: Dict[str, str] = {}
    for r in all_repos:
        rid  = r.get("id", "")
        full = f"{r.get('owner', '')}/{r.get('name', '')}"
        if rid:
            repo_name[rid] = full
    logger.info("Loaded %d repo(s)", len(repo_name))

    # ── 2. Load all stored security issues ───────────────────────────────────
    all_issues = security_issues_store.find_many()
    logger.info("Loaded %d security issue(s) from store", len(all_issues))

    # Normalise into a flat list with pre-parsed dates
    alert_items = []
    skipped = 0
    for iss in all_issues:
        created = _parse_date(iss.get("created_at"))
        if not created:
            skipped += 1
            continue
        rid = iss.get("repository_id", "")
        alert_items.append({
            "id":           iss.get("id", ""),
            "repo":         repo_name.get(rid, rid),
            "alert_number": iss.get("github_alert_number", 0),
            "severity":     iss.get("severity", "low"),
            "package":      iss.get("package_name", ""),
            "_created":     created,
            "_resolved":    _resolved_date(iss),
        })

    if skipped:
        logger.warning("Skipped %d issue(s) with no created_at", skipped)
    logger.info("Using %d issue(s) for snapshot computation", len(alert_items))

    # ── 3. Subscription dates → repo_count per day ───────────────────────────
    all_subs = subscriptions_store.find_many()
    repo_earliest: Dict[str, date] = {}
    for sub in all_subs:
        rid = sub.get("repository_id", "")
        d   = _parse_date(sub.get("created_at"))
        if rid and d:
            if rid not in repo_earliest or d < repo_earliest[rid]:
                repo_earliest[rid] = d
    repo_sub_dates = sorted(repo_earliest.values())

    # ── 4. Decide date range ──────────────────────────────────────────────────
    if force or not last_iso:
        start_day = ANALYTICS_START_DATE
    else:
        last_date = _parse_date(last_iso)
        start_day = (last_date + timedelta(days=1)) if last_date and last_date < today else today

    logger.info("Computing snapshots from %s to %s …", start_day, today)

    # ── 5. Compute daily snapshots ────────────────────────────────────────────
    all_days: Dict[str, Any] = {}
    current = start_day
    while current <= today:
        date_str          = current.isoformat()
        outstanding       = []
        repos_with_issues = set()

        for item in alert_items:
            resolved = item["_resolved"]
            # Half-open: issue disappears ON its resolved date
            if item["_created"] <= current and (resolved is None or current < resolved):
                outstanding.append({
                    "id":           item["id"],
                    "repo":         item["repo"],
                    "alert_number": item["alert_number"],
                    "severity":     item["severity"],
                    "package":      item["package"],
                })
                repos_with_issues.add(item["repo"])

        active_repos = sum(1 for d in repo_sub_dates if d <= current)

        all_days[date_str] = {
            "date":        date_str,
            "repos":       sorted(repos_with_issues),
            "issues":      outstanding,
            "_repo_count": active_repos,
        }
        current += timedelta(days=1)

    logger.info("  %d day(s) computed", len(all_days))

    # ── 6. Write to GCS ───────────────────────────────────────────────────────
    logger.info("Writing monthly files to GCS …")
    monthly_analytics_store.save_days_batch(all_days)

    # ── 7. Update metadata ───────────────────────────────────────────────────
    analytics_doc_store.patch({
        "last_collected_at": datetime.now(timezone.utc).isoformat(),
        "collection_status": "success",
        "collection_error":  None,
        "repos_collected":   len(repo_name),
        "alerts_collected":  len(alert_items),
        "days_written":      len(all_days),
    })

    # ── Summary ───────────────────────────────────────────────────────────────
    logger.info("")
    logger.info("══════════════════════════════════════")
    logger.info(" Collection complete")
    logger.info("  repos   : %d", len(repo_name))
    logger.info("  issues  : %d (from local store)", len(alert_items))
    logger.info("  days    : %d  (%s → %s)", len(all_days), start_day, today)
    logger.info("══════════════════════════════════════")

    # Quick peek at today's snapshot
    today_snap = all_days.get(today.isoformat(), {})
    if today_snap.get("issues"):
        logger.info("Today's outstanding issues: %d across %d repo(s)",
                    len(today_snap["issues"]), len(today_snap.get("repos", [])))
        for sev in ("critical", "high", "medium", "low"):
            cnt = sum(1 for i in today_snap["issues"] if i.get("severity") == sev)
            if cnt:
                logger.info("  %-10s %d", sev, cnt)
    else:
        logger.info("Today: 0 outstanding issues")


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--force", "-f",
        action="store_true",
        help="Rebuild all days even if already collected recently.",
    )
    args = parser.parse_args()

    missing = [v for v in ("GCS_BUCKET_NAME", "ENCRYPTION_KEY") if not os.getenv(v)]
    if missing:
        logger.error("Missing env var(s): %s", ", ".join(missing))
        sys.exit(1)

    run(force=args.force)


if __name__ == "__main__":
    main()
