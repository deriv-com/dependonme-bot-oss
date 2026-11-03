"""Stale repository report and the admin day-count setting."""

import asyncio
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from config import get_settings
from deps import (
    get_admin_user,
    get_github_service,
    get_notification_service,
)
from models.json_store import admin_audit_store, now_iso
from services.github_service import GitHubService
from services.notification_service import NotificationService
from services.stale_repo_service import (
    INACTIVE_DAYS_MAX,
    INACTIVE_DAYS_MIN,
    StaleRepoService,
    load_report,
    patch_report,
    report_view,
    validate_inactive_days,
)

admin_router = APIRouter()
logger = logging.getLogger(__name__)


class StaleDaysBody(BaseModel):
    inactive_days: int = Field(
        ...,
        ge=INACTIVE_DAYS_MIN,
        le=INACTIVE_DAYS_MAX,
        description="Whole days without a push before a repository is stale.",
    )


def _service(
    github_service: GitHubService,
    notification_service: NotificationService,
) -> StaleRepoService:
    return StaleRepoService(get_settings(), github_service, notification_service)


@admin_router.get("")
async def admin_get_stale_repos(
    _admin: dict = Depends(get_admin_user),
):
    """Stored stale report. Admin-only: it includes private repo names across every scanned org.

    The report read joins repository rows and Slack mappings. That work runs off the event
    loop so one page load does not block other requests.
    """
    return await asyncio.to_thread(_read_stale_report)


def _read_stale_report() -> dict:
    return report_view(load_report())


@admin_router.patch("/settings")
async def save_stale_days(
    body: StaleDaysBody,
    admin_user: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
    notification_service: NotificationService = Depends(get_notification_service),
):
    """Save the day count and rebuild the stale list from GitHub."""
    try:
        days = validate_inactive_days(body.inactive_days)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    previous = load_report()
    previous_days = previous.get("inactive_days") if isinstance(previous, dict) else None
    patch_report({"inactive_days": days})
    try:
        admin_audit_store.insert(
            {
                "action": "stale_repos_days_change",
                "admin_user_id": admin_user.get("id"),
                "admin_github_username": (admin_user.get("github_username") or "").strip(),
                "target_user_id": "",
                "target_github_username": "",
                "from_role": None,
                "to_role": None,
                "detail": f"Stale day count {previous_days} → {days}",
                "created_at": now_iso(),
            }
        )
    except Exception:
        logger.warning("Stale day-count audit was not recorded", exc_info=True)
    try:
        view = await _service(github_service, notification_service).refresh_orgs(post_slack=True)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="The day count was saved, but refreshing stale repositories failed.",
        ) from exc
    return view


@admin_router.post("/refresh")
async def admin_refresh_stale_repos(
    _admin: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
    notification_service: NotificationService = Depends(get_notification_service),
):
    """Re-list org repositories and reclassify. Does not start a security scan."""
    service = _service(github_service, notification_service)
    if service.saved_inactive_days() is None:
        raise HTTPException(
            status_code=400,
            detail="Save how many days without a push counts as stale before refreshing.",
        )
    try:
        view = await service.refresh_orgs(post_slack=True)
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Refreshing stale repositories failed.") from exc
    return view
