"""Analytics router — reads for admin or analytics_viewer role; triggering collection is admin-only."""

import asyncio
import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Query

from deps import get_admin_user, get_analytics_viewer_or_admin

logger = logging.getLogger(__name__)
router = APIRouter()


def get_analytics_service():
    from main import app
    return app.state.analytics_service


@router.get("/status")
async def analytics_status(
    admin_user: dict = Depends(get_analytics_viewer_or_admin),
    analytics_service=Depends(get_analytics_service),
):
    """Return the current analytics collection status (no heavy work)."""
    return analytics_service.get_status()


@router.get("/repos")
async def analytics_repos(
    admin_user: dict = Depends(get_analytics_viewer_or_admin),
):
    """Return all subscribed repos grouped by org, for filter dropdowns."""
    from models.json_store import repositories_store

    all_repos = repositories_store.find_many()
    by_org: dict = {}
    for r in all_repos:
        owner = r.get("owner", "")
        name  = r.get("name", "")
        if not owner or not name:
            continue
        by_org.setdefault(owner, [])
        full = f"{owner}/{name}"
        if full not in by_org[owner]:
            by_org[owner].append(full)

    for org in by_org:
        by_org[org].sort()

    return {
        "orgs": sorted(by_org.keys()),
        "by_org": by_org,
    }


@router.get("/chart")
async def analytics_chart(
    from_date: Optional[str] = Query(None, description="ISO date, e.g. 2026-02-01"),
    to_date: Optional[str] = Query(None, description="ISO date, e.g. 2026-02-26"),
    org: Optional[str] = Query(None, description="Filter by GitHub org/owner"),
    repo: Optional[str] = Query(None, description="Filter by 'owner/repo'"),
    admin_user: dict = Depends(get_analytics_viewer_or_admin),
    analytics_service=Depends(get_analytics_service),
):
    """Return daily snapshots for rendering the analytics charts."""
    return analytics_service.get_chart_data(
        from_date=from_date, to_date=to_date, org=org, repo=repo
    )


@router.get("/top-repos-by-date")
async def analytics_top_repos_by_date(
    date: Optional[str] = Query(None, description="ISO date, e.g. 2026-03-10. Defaults to today."),
    org: Optional[str] = Query(None, description="Filter by GitHub org/owner"),
    repo: Optional[str] = Query(None, description="Filter by 'owner/repo'"),
    admin_user: dict = Depends(get_analytics_viewer_or_admin),
    analytics_service=Depends(get_analytics_service),
):
    """Return top repositories by open issue count for a single date (for the bar chart with date filter)."""
    return analytics_service.get_top_repos_for_date(for_date=date, org=org, repo=repo)


@router.get("/issues")
async def analytics_issues(
    repo: Optional[str] = Query(None, description="Filter by 'owner/repo'"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    for_date: Optional[str] = Query(
        None,
        alias="date",
        description="ISO date (YYYY-MM-DD). Past dates use stored daily snapshots; omit or today = live store.",
    ),
    admin_user: dict = Depends(get_analytics_viewer_or_admin),
    analytics_service=Depends(get_analytics_service),
):
    """Outstanding issues for the table: live data for today, historical rows from daily analytics snapshots."""
    return analytics_service.get_analytics_issues_table(
        for_date=for_date,
        repo=repo,
        severity=severity,
    )


@router.post("/collect")
async def trigger_collection(
    force: bool = Query(False, description="Re-collect even if already done today"),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    admin_user: dict = Depends(get_admin_user),
    analytics_service=Depends(get_analytics_service),
):
    """Trigger an analytics data collection pass (runs in the background). Admin only.

    A pass fans out GitHub API calls across every org repo, so read-only analytics viewers
    cannot start one. Returns immediately with the current status; poll /status to track progress.
    """
    async def _run():
        try:
            await analytics_service.collect_daily_analytics(force=force)
        except Exception:
            logger.exception("[Analytics] Background collection error")

    background_tasks.add_task(_run)
    return {
        "message": "Collection started in background",
        "current_status": analytics_service.get_status(),
    }
