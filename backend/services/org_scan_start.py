"""Shared entry point for starting the full organization scan (admin UI + scheduler)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict

from services.org_scan_service import OrgScanService, maybe_clear_stale_org_scan_progress

logger = logging.getLogger(__name__)

# Same role as the former lock in routers.admin: serialize mark_scan_queued + start.
_org_scan_start_lock = asyncio.Lock()


async def start_org_scan_background(org_scan_service: OrgScanService) -> Dict[str, Any]:
    """Start a full org scan (admin POST /api/admin/org-scan, the scheduler, the Slack agent).

    Returns ``{"ok": True}`` or ``{"ok": False, "error": "timeout_cancel" | "active"}``.
    """
    if not await org_scan_service.cancel_running_scan_and_wait(timeout=180.0):
        logger.warning("org scan: previous run did not stop in time (scheduler or admin)")
        return {"ok": False, "error": "timeout_cancel"}

    if not await org_scan_service.await_idle_single_repo_rescans(timeout=300.0):
        logger.warning("org scan: single-repo rescans did not finish in time")
        return {"ok": False, "error": "timeout_cancel"}

    async with _org_scan_start_lock:
        maybe_clear_stale_org_scan_progress(org_scan_service)
        if org_scan_service.has_active_scan_task():
            return {"ok": False, "error": "active"}
        org_scan_service.mark_scan_queued()

    org_scan_service.start_background_scan()
    return {"ok": True}
