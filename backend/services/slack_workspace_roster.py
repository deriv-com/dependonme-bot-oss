"""Persist Slack workspace member roster (bot token) in GCS + in-memory admin cache."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List

from models.json_store import now_iso, slack_workspace_users_store
from services.notification_service import NotificationService, SlackUsersListError

logger = logging.getLogger(__name__)

# Must match routers.admin.SLACK_USERS_CACHE_SERVER_KEY (bot workspace roster).
_SLACK_SERVER_CACHE_KEY = "__server__"


def gcs_save_roster(users: List[Dict[str, Any]], fetched_at: float) -> None:
    """Write full roster JSON to GCS (data/slack_workspace_users.json)."""
    slack_workspace_users_store.set(
        {
            "version": 1,
            "fetched_at": fetched_at,
            "fetched_at_iso": now_iso(),
            "users": users,
        }
    )


def apply_roster_to_admin_cache(users: List[Dict[str, Any]], fetched_at: float) -> None:
    """Update in-memory admin Slack user cache for the shared bot workspace."""
    from routers import admin as admin_router

    admin_router._slack_users_cache[_SLACK_SERVER_CACHE_KEY] = {
        "users": users,
        "next_cursor": None,
        "fetched_at": fetched_at,
        "is_complete": True,
    }


def hydrate_admin_cache_from_gcs() -> bool:
    """Load roster from GCS into the admin in-memory cache. Returns True if data was applied."""
    doc = slack_workspace_users_store.get()
    users = doc.get("users")
    if not isinstance(users, list) or not users:
        return False
    raw_fetched = doc.get("fetched_at")
    try:
        fetched_at = float(raw_fetched) if raw_fetched is not None else time.time()
    except (TypeError, ValueError):
        fetched_at = time.time()
    apply_roster_to_admin_cache(users, fetched_at)
    logger.info("Slack roster loaded from GCS into memory: %s users", len(users))
    return True


async def sync_roster_from_slack(notification_service: NotificationService) -> Dict[str, Any]:
    """Fetch full users.list via bot token, persist to GCS, refresh admin cache."""
    token, err = notification_service._resolve_slack_bot_token()
    if not token:
        logger.info(
            "Slack roster sync skipped (no bot token: %s)",
            err or "missing",
        )
        return {"ok": False, "reason": "no_bot_token"}
    try:
        users = await notification_service.list_slack_workspace_users(token)
    except SlackUsersListError as e:
        logger.warning("Slack roster sync failed: %s", e)
        return {"ok": False, "error": str(e)}
    fetched_at = time.time()
    gcs_save_roster(users, fetched_at)
    apply_roster_to_admin_cache(users, fetched_at)
    logger.info("Slack roster synced from Slack API: %s users", len(users))
    return {"ok": True, "total": len(users)}
