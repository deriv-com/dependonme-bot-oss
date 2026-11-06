"""Analytics service — collects and serves historical security-issue data.

Storage layout (GCS):
  data/analytics/02-2026.json   ← one file per calendar month
  data/analytics/03-2026.json
  …
  data/analytics.json           ← lightweight metadata (status, last run)

Each monthly file contains a "days" dict keyed by ISO date string::

    {
      "month": "02-2026",
      "generated_at": "…",
      "days": {
        "2026-02-01": {
          "date":   "2026-02-01",
          "repos":  ["owner/repo", …],          # unique repos with ≥1 open issue
          "issues": [
            {
              "id":           "GHSA-xxxx-xxxx-xxxx",  # advisory hash
              "repo":         "owner/repo",
              "alert_number": 42,
              "severity":     "high",
              "package":      "lodash"
            }
          ]
        }
      }
    }

An issue is considered "outstanding" on day D when:
  created_at.date()  <= D  <= (resolved_at.date() OR today)
"""

import asyncio
import logging
from datetime import date, datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set  # noqa: F401

if TYPE_CHECKING:
    from config import Settings

logger = logging.getLogger(__name__)

ANALYTICS_START_DATE = date(2026, 2, 1)

# How often today's snapshot is refreshed within the same calendar day.
# 4 collections/day → collect every 6 hours (00:00, 06:00, 12:00, 18:00).
INTRADAY_COOLDOWN_HOURS = 6


def strip_repository_from_monthly_analytics(full_name: str) -> None:
    """Remove *full_name* from every daily blob in monthly analytics files (issues + repos lists)."""
    fn = (full_name or "").strip()
    if not fn:
        return
    from models.json_store import monthly_analytics_store

    end = date.today()
    y, m = ANALYTICS_START_DATE.year, ANALYTICS_START_DATE.month
    while (y, m) <= (end.year, end.month):
        mkey = f"{m:02d}-{y}"
        data = monthly_analytics_store.get_month(mkey)
        days = data.get("days") if isinstance(data, dict) else None
        if not isinstance(days, dict) or not days:
            m += 1
            if m > 12:
                m = 1
                y += 1
            continue
        changed = False
        for _date_str, day in list(days.items()):
            if not isinstance(day, dict):
                continue
            repos_list = day.get("repos")
            if isinstance(repos_list, list) and fn in repos_list:
                day["repos"] = [r for r in repos_list if r != fn]
                changed = True
            issues_list = day.get("issues")
            if isinstance(issues_list, list):
                new_issues = [
                    i
                    for i in issues_list
                    if isinstance(i, dict)
                    and (i.get("repo") or "").strip() != fn
                ]
                if len(new_issues) != len(issues_list):
                    day["issues"] = new_issues
                    changed = True
        if changed:
            if isinstance(data, dict):
                data["generated_at"] = datetime.now(timezone.utc).isoformat()
            monthly_analytics_store.save_month(mkey, data)
        m += 1
        if m > 12:
            m = 1
            y += 1


def clear_analytics_doc_silent_scan_progress_for_repo(full_name: str) -> None:
    """If the analytics status doc shows silent-scan progress for this repo, clear it."""
    fn = (full_name or "").strip()
    if not fn:
        return
    from models.json_store import analytics_doc_store

    doc = analytics_doc_store.get()
    if not isinstance(doc, dict):
        return
    prog = doc.get("silent_scan_progress")
    if isinstance(prog, dict) and (prog.get("repo_full_name") or "").strip() == fn:
        analytics_doc_store.patch({"silent_scan_progress": None})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resolved_date(alert: dict) -> Optional[date]:
    """Return the earliest resolution date for a Dependabot alert, or None."""
    candidates = [
        alert.get("fixed_at"),
        alert.get("dismissed_at"),
        alert.get("auto_dismissed_at"),
    ]
    resolved = [c for c in candidates if c]
    if not resolved:
        return None
    iso = min(resolved)
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).date()
    except Exception:
        return None


def _parse_date(iso: Optional[str]) -> Optional[date]:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).date()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

class AnalyticsService:

    def __init__(
        self,
        *,
        settings: "Settings",
        github_service,
        auth_service,
        scanner_service=None,
        org_scan_service=None,
    ):
        self.settings = settings
        self.github_service = github_service
        self.auth_service = auth_service
        self.scanner_service = scanner_service
        self.org_scan_service = org_scan_service
        self._collection_lock = asyncio.Lock()

    def _repository_ids_with_open_issues_sync(self) -> Set[str]:
        """Repo IDs that still have at least one open or in-progress security issue locally."""
        from models.json_store import security_issues_store

        out: Set[str] = set()
        for iss in security_issues_store.find_many():
            if iss.get("status", "open") not in ("open", "in_progress"):
                continue
            rid = iss.get("repository_id")
            if rid:
                out.add(rid)
        return out

    async def _silent_scan_org_included_repos(self) -> None:
        """Refresh GitHub alerts only for ``org_scan_included`` repos that **already have open issues** locally.

        Repos with zero outstanding issues in our store are skipped (no API scan; data left as-is).
        Uses ``github_org_scan_token``. Does not list repos from GitHub.
        """
        from models.json_store import analytics_doc_store, repositories_store

        if not self.scanner_service:
            analytics_doc_store.patch(
                {
                    "silent_scan_skipped": True,
                    "silent_scan_skip_reason": "no_scanner",
                    "silent_scan_progress": None,
                    "collection_phase": None,
                }
            )
            return

        # Prefer GitHub App installation tokens (resolved per-org inside the loop below);
        # fall back to the GITHUB_ORG_SCAN_TOKEN PAT. Skip only if neither is available.
        github_app_ok = bool(
            self.github_service
            and getattr(self.github_service, "github_app_auth_service", None)
            and self.github_service.github_app_auth_service.is_github_app_configured()
        )
        pat_ok = bool((getattr(self.settings, "github_org_scan_token", None) or "").strip())
        if not (github_app_ok or pat_ok):
            logger.warning("[Analytics] Silent scan skipped — no GitHub App nor github_org_scan_token")
            analytics_doc_store.patch(
                {
                    "silent_scan_skipped": True,
                    "silent_scan_skip_reason": "no_org_token",
                    "silent_scan_progress": None,
                    "collection_phase": None,
                }
            )
            return

        all_org = [
            r
            for r in repositories_store.find_many()
            if r.get("org_scan_included") and r.get("id") and r.get("owner") and r.get("name")
        ]
        if not all_org:
            analytics_doc_store.patch(
                {
                    "silent_scan_skipped": True,
                    "silent_scan_skip_reason": "no_org_repos",
                    "silent_scan_progress": None,
                    "collection_phase": None,
                }
            )
            return

        with_issues = await asyncio.to_thread(self._repository_ids_with_open_issues_sync)
        rows = [r for r in all_org if r.get("id") in with_issues]
        rows.sort(key=lambda r: f"{r.get('owner', '')}/{r.get('name', '')}")
        total = len(rows)
        if total == 0:
            logger.info(
                "[Analytics] Silent scan skipped — no org-included repos with open issues locally (%d repo(s) clear)",
                len(all_org),
            )
            analytics_doc_store.patch(
                {
                    "silent_scan_skipped": True,
                    "silent_scan_skip_reason": "no_open_issues",
                    "silent_scan_progress": None,
                    "collection_phase": "aggregating",
                }
            )
            return

        analytics_doc_store.patch(
            {
                "silent_scan_skipped": False,
                "silent_scan_skip_reason": None,
                "collection_phase": "silent_scan",
            }
        )

        from services.github_service import RepositoryArchivedError
        from services.org_scan_service import purge_repository_data

        archived_purged = 0
        for idx, repo in enumerate(rows, start=1):
            full = f"{repo.get('owner')}/{repo.get('name')}"
            analytics_doc_store.patch(
                {
                    "silent_scan_progress": {
                        "current": idx,
                        "total": total,
                        "repo_full_name": full,
                    },
                }
            )
            try:
                # Per-org token: GitHub App installation token for repo's owner, or PAT fallback.
                token = await self.github_service.get_org_scan_token(repo.get("owner"))
                await self.scanner_service.scan_repository(repository=repo, token=token)
            except RepositoryArchivedError:
                # This loop runs hourly; the org scan's archived prune runs every few days. So
                # this is where a newly archived repository is normally met first, and leaving
                # it would keep its frozen alerts in every report until the next full scan.
                await purge_repository_data(repo["id"])
                archived_purged += 1
                logger.info(
                    "[Analytics] %s is archived — removed from monitoring (alerts are frozen)",
                    full,
                )
            except Exception as exc:
                logger.warning("[Analytics] Silent scan failed for %s: %s", full, exc)
            await asyncio.sleep(0)
            if idx % 20 == 0:
                await asyncio.sleep(0.05)

        analytics_doc_store.patch(
            {
                "silent_scan_progress": None,
                "collection_phase": "aggregating",
            }
        )
        if archived_purged:
            logger.info(
                "[Analytics] Silent scan finished — %d repo(s), %d archived repo(s) removed",
                total,
                archived_purged,
            )
        else:
            logger.info("[Analytics] Silent scan finished — %d repo(s)", total)

    # ── Public API ─────────────────────────────────────────────────────

    async def collect_daily_analytics(self, force: bool = False) -> Dict[str, Any]:
        """Run a collection pass.

        Scheduling strategy
        -------------------
        * **First run ever**: full backfill from ``ANALYTICS_START_DATE`` through today.
        * **Subsequent runs** (including force rescan): only write today and any
          missed days since last run. Past dates are never rewritten.
        * Runs up to 4×/day; each run is throttled by ``INTRADAY_COOLDOWN_HOURS``
          (6 h) unless ``force=True``.

        Before aggregating snapshots, optionally runs a **silent scan**: re-fetches alerts from
        GitHub for ``org_scan_included`` repos that **already have open/in-progress issues**
        locally (repos with none are skipped). Uses ``github_org_scan_token``. Skipped while the
        main **org scan** is running.
        """
        from models.json_store import analytics_doc_store

        if self._collection_lock.locked() and not force:
            return {"status": "skipped", "message": "Collection already in progress"}

        async with self._collection_lock:
            doc = analytics_doc_store.get()
            last_collected_iso = doc.get("last_collected_at")

            if not force and last_collected_iso:
                try:
                    raw = last_collected_iso.replace("Z", "+00:00")
                    last_dt = datetime.fromisoformat(raw)
                    if last_dt.tzinfo is None:
                        last_dt = last_dt.replace(tzinfo=timezone.utc)
                    elapsed = datetime.now(timezone.utc) - last_dt
                    if elapsed.total_seconds() < INTRADAY_COOLDOWN_HOURS * 3600:
                        mins = int(elapsed.total_seconds() // 60)
                        next_in = INTRADAY_COOLDOWN_HOURS * 60 - mins
                        return {
                            "status": "skipped",
                            "message": (
                                f"Last collected {mins} min ago — "
                                f"next refresh in ~{next_in} min "
                                f"({INTRADAY_COOLDOWN_HOURS}h cooldown, 4×/day)"
                            ),
                        }
                except Exception:
                    pass

            analytics_doc_store.patch(
                {
                    "collection_status": "in_progress",
                    "collection_error": None,
                    "silent_scan_progress": None,
                    "silent_scan_skipped": False,
                    "silent_scan_skip_reason": None,
                    "collection_phase": None,
                }
            )

            try:
                org_active = bool(
                    self.org_scan_service and self.org_scan_service.is_scanning()
                )
                if org_active:
                    logger.info(
                        "[Analytics] Skipping silent scan — organization scan is active"
                    )
                    analytics_doc_store.patch(
                        {
                            "silent_scan_skipped": True,
                            "silent_scan_skip_reason": "org_scan_active",
                            "silent_scan_progress": None,
                            "collection_phase": "aggregating",
                        }
                    )
                else:
                    if force:
                        logger.info(
                            "[Analytics] Force rescan: silent-scanning org-included repos"
                        )
                    await self._silent_scan_org_included_repos()

                analytics_doc_store.patch({"collection_phase": "aggregating"})
                first_run = not bool(last_collected_iso)
                result = await self._run_collection(full_rebuild=first_run)
                analytics_doc_store.patch(
                    {
                        "last_collected_at": datetime.now(timezone.utc).isoformat(),
                        "collection_status": "success",
                        "collection_error": None,
                        "repos_collected": result["repos_collected"],
                        "alerts_collected": result["alerts_collected"],
                        "days_written": result["days_written"],
                        "silent_scan_progress": None,
                        "collection_phase": None,
                    }
                )
                logger.info(
                    "[Analytics] Done — %d repos, %d alerts, %d days written",
                    result["repos_collected"],
                    result["alerts_collected"],
                    result["days_written"],
                )
                return {"status": "success", **result}
            except Exception as exc:
                logger.exception("[Analytics] Collection failed")
                analytics_doc_store.patch(
                    {
                        "collection_status": "failed",
                        "collection_error": str(exc),
                        "silent_scan_progress": None,
                        "collection_phase": None,
                    }
                )
                return {"status": "failed", "error": str(exc)}

    def get_status(self) -> Dict[str, Any]:
        from models.json_store import analytics_doc_store

        doc = analytics_doc_store.get()
        return {
            "last_collected_at": doc.get("last_collected_at"),
            "collection_status": doc.get("collection_status", "never"),
            "collection_error": doc.get("collection_error"),
            "repos_collected": doc.get("repos_collected", 0),
            "alerts_collected": doc.get("alerts_collected", 0),
            "days_written": doc.get("days_written", 0),
            "snapshot_count": doc.get("days_written", 0),
            "collection_phase": doc.get("collection_phase"),
            "silent_scan_progress": doc.get("silent_scan_progress"),
            "silent_scan_skipped": doc.get("silent_scan_skipped", False),
            "silent_scan_skip_reason": doc.get("silent_scan_skip_reason"),
        }

    def _live_today_snapshot(
        self,
        org: Optional[str] = None,
        repo: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build today's snapshot from current security_issues_store (open/in_progress only)
        so the chart matches the Outstanding Issues table. repo_count uses the same
        definition as historical snapshots: number of subscribed repos (from
        subscriptions_store), not repos-with-issues.
        """
        from models.json_store import (
            repositories_store,
            security_issues_store,
            subscriptions_store,
        )

        repo_map = {
            r.get("id", ""): f"{r.get('owner', '')}/{r.get('name', '')}"
            for r in repositories_store.find_many()
        }
        today_iso = date.today().isoformat()
        by_sev: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for iss in security_issues_store.find_many():
            if iss.get("status", "open") not in ("open", "in_progress"):
                continue
            repo_full = repo_map.get(iss.get("repository_id", ""), "")
            if repo and repo_full != repo:
                continue
            if org and not (repo_full.startswith(f"{org}/")):
                continue
            sev = iss.get("severity", "low")
            if sev in by_sev:
                by_sev[sev] += 1

        # repo_count = subscribed repos (same as _repo_count in historical snapshots).
        # Count a repo from its subscription created_at through today; if it's no longer
        # in subscriptions_store (unsubscribed), it won't be counted.
        today_date = date.today()
        subscribed_repos: set = set()
        for sub in subscriptions_store.find_many():
            sub_created = _parse_date(sub.get("created_at"))
            if not sub_created or sub_created > today_date:
                continue
            rid = sub.get("repository_id", "")
            repo_full = repo_map.get(rid, "")
            if not repo_full:
                continue
            if repo and repo_full != repo:
                continue
            if org and not repo_full.startswith(f"{org}/"):
                continue
            subscribed_repos.add(repo_full)

        return {
            "date": today_iso,
            "issue_count": sum(by_sev.values()),
            "critical": by_sev["critical"],
            "high": by_sev["high"],
            "medium": by_sev["medium"],
            "low": by_sev["low"],
            "repo_count": len(subscribed_repos),
        }

    def get_chart_data(
        self,
        from_date: Optional[str] = None,
        to_date: Optional[str] = None,
        org: Optional[str] = None,
        repo: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Load raw monthly files and compute per-day counts for the charts.

        For the current day, counts are always computed from live security_issues_store
        (open/in_progress only) so the graph matches the Outstanding Issues table.
        Historical days use pre-computed snapshots from GCS.

        Returns::

            {
              "snapshots": [
                {
                  "date":        "2026-02-01",
                  "issue_count": 12,
                  "critical":    2,
                  "high":        5,
                  "medium":      4,
                  "low":         1,
                  "repo_count":  3
                }, …
              ],
              "last_collected_at": "…",
              "collection_status": "success"
            }
        """
        from models.json_store import analytics_doc_store, monthly_analytics_store

        today = date.today()
        # Clamp to the range data can exist in: each month in the range is a separate storage
        # read, so an unbounded from_date (e.g. 0001-01-01) would mean ~24k reads per request.
        f = max(_parse_date(from_date) or ANALYTICS_START_DATE, ANALYTICS_START_DATE)
        t = min(_parse_date(to_date) or today, today)

        raw_days = monthly_analytics_store.get_days_range(f, t)
        snapshots = []
        for day in raw_days:
            all_issues = day.get("issues", [])

            # Apply org / repo filters on the stored per-issue repo field
            if repo:
                issues = [i for i in all_issues if i.get("repo") == repo]
            elif org:
                issues = [i for i in all_issues if i.get("repo", "").startswith(f"{org}/")]
            else:
                issues = all_issues

            by_sev: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for iss in issues:
                sev = iss.get("severity", "low")
                if sev in by_sev:
                    by_sev[sev] += 1

            # Repo count: when filtered, count distinct repos in the filtered set;
            # otherwise use the pre-computed total.
            if repo:
                repo_count = 1 if issues else 0
            elif org:
                repo_count = len({i.get("repo") for i in issues if i.get("repo")})
            else:
                repo_count = day.get("_repo_count", len(day.get("repos", [])))

            snapshots.append({
                "date": day["date"],
                "issue_count": len(issues),
                "critical": by_sev["critical"],
                "high": by_sev["high"],
                "medium": by_sev["medium"],
                "low": by_sev["low"],
                "repo_count": repo_count,
            })

        # Replace today with live counts so the graph matches the Outstanding Issues table
        if f <= today <= t:
            live_today = self._live_today_snapshot(org=org, repo=repo)
            for i, s in enumerate(snapshots):
                if s["date"] == live_today["date"]:
                    snapshots[i] = live_today
                    break
            else:
                snapshots.append(live_today)
                snapshots.sort(key=lambda x: x["date"])

        doc = analytics_doc_store.get()
        return {
            "snapshots": snapshots,
            "last_collected_at": doc.get("last_collected_at"),
            "collection_status": doc.get("collection_status", "never"),
        }

    def get_top_repos_for_date(
        self,
        for_date: Optional[str] = None,
        org: Optional[str] = None,
        repo: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return top repos by open issue count for a single date (for the bar chart).
        Each item has: repo, fullRepo, dependabot, secret_scanning, code_scanning, total, critical, high, medium, low.
        When for_date is today, uses live security_issues_store (open/in_progress only) so it
        matches the main chart and Outstanding Issues table.
        """
        from models.json_store import monthly_analytics_store, repositories_store, security_issues_store

        d = _parse_date(for_date) or date.today()
        today = date.today()

        if d == today:
            # Live data for today: same source as main chart and Outstanding Issues table
            repo_map = {
                r.get("id", ""): f"{r.get('owner', '')}/{r.get('name', '')}"
                for r in repositories_store.find_many()
            }
            by_repo: Dict[str, Dict[str, Any]] = {}
            for iss in security_issues_store.find_many():
                if iss.get("status", "open") not in ("open", "in_progress"):
                    continue
                repo_full = repo_map.get(iss.get("repository_id", ""), "")
                if repo and repo_full != repo:
                    continue
                if org and not (repo_full or "").startswith(f"{org}/"):
                    continue
                if not repo_full:
                    continue
                if repo_full not in by_repo:
                    by_repo[repo_full] = {
                        "dependabot": 0,
                        "secret_scanning": 0,
                        "code_scanning": 0,
                        "critical": 0,
                        "high": 0,
                        "medium": 0,
                        "low": 0,
                    }
                rec = by_repo[repo_full]
                t = (iss.get("type") or "dependabot").lower().replace("-", "_")
                if t == "dependabot":
                    rec["dependabot"] += 1
                elif t == "secret_scanning":
                    rec["secret_scanning"] += 1
                elif t == "code_scanning":
                    rec["code_scanning"] += 1
                else:
                    rec["dependabot"] += 1
                sev = (iss.get("severity") or "low").lower()
                if sev in rec:
                    rec[sev] += 1
            out = []
            for repo_name, counts in by_repo.items():
                total = counts["dependabot"] + counts["secret_scanning"] + counts["code_scanning"]
                if total == 0:
                    continue
                out.append({
                    "repo": repo_name[:36] + "…" if len(repo_name) > 36 else repo_name,
                    "fullRepo": repo_name,
                    **counts,
                    "total": total,
                })
            out.sort(key=lambda x: x["total"], reverse=True)
            return out[:12]

        # Past dates: use stored snapshot
        raw_days = monthly_analytics_store.get_days_range(d, d)
        if not raw_days:
            return []
        day = raw_days[0]
        issues = day.get("issues", [])
        if repo:
            issues = [i for i in issues if i.get("repo") == repo]
        elif org:
            issues = [i for i in issues if (i.get("repo") or "").startswith(f"{org}/")]
        by_repo = {}
        for i in issues:
            r = i.get("repo", "")
            if not r:
                continue
            if r not in by_repo:
                by_repo[r] = {
                    "dependabot": 0,
                    "secret_scanning": 0,
                    "code_scanning": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                }
            rec = by_repo[r]
            t = (i.get("type") or "dependabot").lower().replace("-", "_")
            if t == "dependabot":
                rec["dependabot"] += 1
            elif t == "secret_scanning":
                rec["secret_scanning"] += 1
            elif t == "code_scanning":
                rec["code_scanning"] += 1
            else:
                rec["dependabot"] += 1
            sev = (i.get("severity") or "low").lower()
            if sev in rec:
                rec[sev] += 1
        out = []
        for repo_name, counts in by_repo.items():
            total = counts["dependabot"] + counts["secret_scanning"] + counts["code_scanning"]
            if total == 0:
                continue
            out.append({
                "repo": repo_name[:36] + "…" if len(repo_name) > 36 else repo_name,
                "fullRepo": repo_name,
                **counts,
                "total": total,
            })
        out.sort(key=lambda x: x["total"], reverse=True)
        return out[:12]

    def get_analytics_issues_table(
        self,
        for_date: Optional[str],
        repo: Optional[str],
        severity: Optional[str],
    ) -> Dict[str, Any]:
        """Outstanding issues for the analytics table: live store for *today*, else daily snapshot."""
        from models.json_store import monthly_analytics_store, repositories_store, security_issues_store

        today = date.today()
        d = _parse_date(for_date) if for_date else today

        if d > today:
            return {"issues": [], "total": 0, "repos": []}

        if d < today:
            raw = monthly_analytics_store.get_days_range(d, d)
            if not raw:
                return {"issues": [], "total": 0, "repos": []}
            day = raw[0]
            items: List[Dict[str, Any]] = list(day.get("issues") or [])
            if repo:
                items = [i for i in items if i.get("repo") == repo]
            if severity:
                sev = severity.lower()
                items = [i for i in items if (i.get("severity") or "").lower() == sev]

            results: List[Dict[str, Any]] = []
            for item in items:
                sid = item.get("id")
                live = security_issues_store.find_one(id=sid) if sid else None
                if live:
                    results.append(
                        {
                            "id": sid,
                            "repo": item.get("repo") or "",
                            "alert_number": item.get("alert_number", live.get("github_alert_number")),
                            "type": live.get("type", item.get("type", "dependabot")),
                            "severity": (item.get("severity") or live.get("severity") or "low").lower(),
                            "title": live.get("title", ""),
                            "package": item.get("package")
                            or live.get("package_name", ""),
                            "vulnerable_version": live.get("vulnerable_version"),
                            "patched_version": live.get("patched_version"),
                            "cve_id": live.get("cve_id"),
                            "status": "open",
                            "created_at": live.get("created_at"),
                            "updated_at": live.get("updated_at"),
                        }
                    )
                else:
                    results.append(
                        {
                            "id": sid or "",
                            "repo": item.get("repo", ""),
                            "alert_number": item.get("alert_number"),
                            "type": item.get("type", "dependabot"),
                            "severity": (item.get("severity") or "low").lower(),
                            "title": "",
                            "package": item.get("package", ""),
                            "vulnerable_version": None,
                            "patched_version": None,
                            "cve_id": None,
                            "status": "open",
                            "created_at": None,
                            "updated_at": None,
                        }
                    )

            SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

            def _sort_key(x: Dict[str, Any]) -> tuple:
                ca = x.get("created_at")
                ts = 0.0
                if ca:
                    try:
                        ts = datetime.fromisoformat(
                            str(ca).replace("Z", "+00:00")
                        ).timestamp()
                    except Exception:
                        pass
                return (SEV_ORDER.get(x.get("severity", "low"), 9), -ts)

            results.sort(key=_sort_key)
            repos = sorted({r["repo"] for r in results if r.get("repo")})
            return {"issues": results, "total": len(results), "repos": repos}

        # d == today — live
        repo_map = {
            r.get("id", ""): f"{r.get('owner', '')}/{r.get('name', '')}"
            for r in repositories_store.find_many()
        }
        all_issues = security_issues_store.find_many()
        results = []
        for iss in all_issues:
            st = iss.get("status", "open")
            if st not in ("open", "in_progress"):
                continue
            repo_full = repo_map.get(iss.get("repository_id", ""), "")
            if repo and repo_full != repo:
                continue
            if severity and (iss.get("severity") or "").lower() != severity.lower():
                continue
            results.append(
                {
                    "id": iss.get("id"),
                    "repo": repo_full,
                    "alert_number": iss.get("github_alert_number"),
                    "type": iss.get("type", "dependabot"),
                    "severity": iss.get("severity", "low"),
                    "title": iss.get("title", ""),
                    "package": iss.get("package_name", ""),
                    "vulnerable_version": iss.get("vulnerable_version"),
                    "patched_version": iss.get("patched_version"),
                    "cve_id": iss.get("cve_id"),
                    "status": st,
                    "created_at": iss.get("created_at"),
                    "updated_at": iss.get("updated_at"),
                }
            )

        SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        results.sort(
            key=lambda x: (
                SEV_ORDER.get(x["severity"], 9),
                -(
                    datetime.fromisoformat(
                        x["created_at"].replace("Z", "+00:00")
                    ).timestamp()
                    if x.get("created_at")
                    else 0
                ),
            )
        )
        repos = sorted({r["repo"] for r in results if r["repo"]})
        return {"issues": results, "total": len(results), "repos": repos}

    # ── Internal ────────────────────────────────────────────────────────

    async def _run_collection(self, full_rebuild: bool = False) -> Dict[str, Any]:
        from models.json_store import (
            repositories_store,
            subscriptions_store,
            security_issues_store,
            monthly_analytics_store,
        )

        today = date.today()

        # Invalidate caches so we read latest issue state (e.g. after a fix + force rescan).
        security_issues_store.invalidate_cache()
        repositories_store.invalidate_cache()
        subscriptions_store.invalidate_cache()

        # ── 1. Load repos: id → "owner/name" ─────────────────────────
        all_repos = repositories_store.find_many()
        repo_name: Dict[str, str] = {}
        for r in all_repos:
            rid  = r.get("id", "")
            full = f"{r.get('owner', '')}/{r.get('name', '')}"
            if rid:
                repo_name[rid] = full

        # ── 2. Load stored security issues (no GitHub API needed) ─────
        all_issues = security_issues_store.find_many()
        all_alert_items: List[Dict[str, Any]] = []

        for iss in all_issues:
            created = _parse_date(iss.get("created_at"))
            if not created:
                continue
            rid = iss.get("repository_id", "")
            status = iss.get("status", "open")
            if status == "dismissed":
                resolved = _parse_date(iss.get("dismissed_at")) or _parse_date(iss.get("updated_at"))
            elif status == "fixed":
                resolved = _parse_date(iss.get("updated_at"))
            else:
                resolved = None

            all_alert_items.append({
                "id":           iss.get("id", ""),
                "repo":         repo_name.get(rid, rid),
                "alert_number": iss.get("github_alert_number", 0),
                "severity":     iss.get("severity", "low"),
                "package":      iss.get("package_name", ""),
                "type":         iss.get("type", "dependabot"),
                "_created":     created,
                "_resolved":    resolved,
            })

        alerts_collected = len(all_alert_items)
        repos_collected  = len(repo_name)
        logger.info("[Analytics] %d issue(s) from %d repo(s)", alerts_collected, repos_collected)

        # ── 3. Determine date range to write ─────────────────────────
        if full_rebuild:
            start_day = ANALYTICS_START_DATE
        else:
            # Incremental: always rewrite today (up to 4× per day so that issues
            # resolved during the day disappear from today's snapshot promptly).
            # Also backfill any days we may have missed since the last run (e.g.
            # server was down yesterday).
            from models.json_store import analytics_doc_store as _ads
            _last_iso = _ads.get().get("last_collected_at")
            _last_date = _parse_date(_last_iso) if _last_iso else None
            if _last_date and _last_date < today:
                # Fill missed historical days first, then update today
                start_day = _last_date + timedelta(days=1)
            else:
                start_day = today

        # ── 4. Compute outstanding issues per day ────────────────────
        # Subscription dates → active repo count per day
        all_subs = subscriptions_store.find_many()
        repo_earliest: Dict[str, date] = {}
        for sub in all_subs:
            rid = sub.get("repository_id", "")
            d = _parse_date(sub.get("created_at"))
            if rid and d:
                if rid not in repo_earliest or d < repo_earliest[rid]:
                    repo_earliest[rid] = d

        repo_sub_dates = sorted(repo_earliest.values())

        all_days: Dict[str, Dict[str, Any]] = {}
        current = start_day
        while current <= today:
            date_str = current.isoformat()

            outstanding = []
            repos_with_issues: set = set()

            for item in all_alert_items:
                resolved = item["_resolved"]
                # Half-open window: created_at <= D < resolved_at
                # An issue resolved on the same day it was created does NOT
                # appear in that day's snapshot. An open issue (resolved=None)
                # is always included for today and all past days.
                if item["_created"] <= current and (resolved is None or current < resolved):
                    outstanding.append({
                        "id": item["id"],
                        "repo": item["repo"],
                        "alert_number": item["alert_number"],
                        "severity": item["severity"],
                        "package": item["package"],
                        "type": item.get("type", "dependabot"),
                    })
                    repos_with_issues.add(item["repo"])

            # Repo count = repos whose subscription started on or before this day
            active_repos = sum(1 for d in repo_sub_dates if d <= current)

            all_days[date_str] = {
                "date": date_str,
                "repos": sorted(repos_with_issues),
                "issues": outstanding,
                # Store active_repos so we don't need sub data at read time
                "_repo_count": active_repos,
            }

            current += timedelta(days=1)

        # ── 5. Persist to monthly files ──────────────────────────────
        monthly_analytics_store.save_days_batch(all_days)

        return {
            "repos_collected": repos_collected,
            "alerts_collected": alerts_collected,
            "days_written": len(all_days),
        }
