"""Org scan hook: critical-only issues → bulk AI fix → open PR (org PAT)."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict

from config import get_settings
from models import (
    bulk_fix_suggestions_store,
    generate_id,
    now_iso,
    repositories_store,
    security_issues_store,
)

if TYPE_CHECKING:
    from fastapi import FastAPI

logger = logging.getLogger(__name__)

_org_autofix_sem = asyncio.Semaphore(2)

# Max time org scan will block on a repo stuck in generating / pr_creating before giving up.
_ORG_SCAN_BULK_WAIT_TIMEOUT_SEC = 7200.0
_ORG_SCAN_BULK_POLL_SEC = 2.0
# If ``pr_creating`` / ``generating`` stall (e.g. server restart killed the task), unblock org scan.
_STALE_PR_CREATING_SEC = 30 * 60
_STALE_GENERATING_SEC = 3 * 3600
_WAIT_STATUS_LOG_INTERVAL_SEC = 30.0


def _bulk_updated_at_age_seconds(bf: Dict[str, Any]) -> float:
    raw = bf.get("updated_at")
    if not raw or not isinstance(raw, str):
        return float("inf")
    s = raw.strip()
    try:
        if s.endswith("Z"):
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        else:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - dt).total_seconds())
    except Exception:
        return float("inf")


def _fail_stale_bulk_state(bf: Dict[str, Any], repo_label: str, detail: str) -> None:
    bulk_fix_suggestions_store.update(
        bf["id"],
        {
            "status": "error",
            "error_message": detail[:500],
            "updated_at": now_iso(),
        },
    )
    logger.warning("[OrgScan Autofix] %s: %s — bulk state cleared to error", repo_label, detail)


async def _await_bulk_generating_or_pr_creating_finish(
    repository_id: str,
    repo_label: str,
) -> None:
    """Block org scan until AI/PR work leaves ``generating`` or ``pr_creating`` (or timeout)."""
    deadline = time.monotonic() + _ORG_SCAN_BULK_WAIT_TIMEOUT_SEC
    last_status_log = 0.0
    while time.monotonic() < deadline:
        bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if not bf:
            return
        st = bf.get("status") or ""
        if st not in ("generating", "pr_creating"):
            return
        age = _bulk_updated_at_age_seconds(bf)
        if st == "pr_creating" and age > _STALE_PR_CREATING_SEC:
            _fail_stale_bulk_state(
                bf,
                repo_label,
                "Stale bulk status pr_creating (no heartbeat — often after a server restart). "
                "Open Bulk Fix in the app to retry or dismiss.",
            )
            return
        if st == "generating" and age > _STALE_GENERATING_SEC:
            _fail_stale_bulk_state(
                bf,
                repo_label,
                "Stale bulk status generating (AI/PR task likely interrupted). Retry from DependOnMe.",
            )
            return
        now_m = time.monotonic()
        if now_m - last_status_log >= _WAIT_STATUS_LOG_INTERVAL_SEC:
            logger.info(
                "[OrgScan Autofix] %s: holding org scan — bulk *%s* "
                "(age since last activity ~%ds; stale clears after %ds pr_creating / %ds generating)",
                repo_label,
                st,
                int(age),
                int(_STALE_PR_CREATING_SEC),
                int(_STALE_GENERATING_SEC),
            )
            last_status_log = now_m
        await asyncio.sleep(_ORG_SCAN_BULK_POLL_SEC)
    logger.warning(
        "[OrgScan Autofix] %s: timed out after %ss waiting for bulk generating/pr_creating",
        repo_label,
        int(_ORG_SCAN_BULK_WAIT_TIMEOUT_SEC),
    )


async def run_org_critical_autofix_pipeline(app: "FastAPI", repository_id: str) -> None:
    """Build critical-only bulk prompt, persist generating state, run AI + auto PR."""
    settings = get_settings()
    repo = repositories_store.get_by_id(repository_id)
    rname = (repo or {}).get("full_name") or repository_id

    if not settings.org_scan_auto_critical_fix:
        logger.debug(
            "[OrgScan Autofix] %s: skipped (org_scan_auto_critical_fix=false)",
            rname,
        )
        return

    if not repo or not repo.get("org_scan_included"):
        logger.debug("[OrgScan Autofix] %s: skipped (not an org-scan repo)", rname)
        return

    # GitHub App installation token for the repo's org (PAT fallback). Writes the fix branch/PR.
    try:
        token = await app.state.github_service.get_org_scan_token(repo.get("owner"))
    except Exception as e:
        logger.debug(
            "[OrgScan Autofix] %s: skipped (no GitHub App nor github_org_scan_token: %s)",
            rname,
            e,
        )
        return

    await _await_bulk_generating_or_pr_creating_finish(repository_id, rname)

    issues = security_issues_store.find_many(repository_id=repository_id)
    critical_open = [
        i
        for i in issues
        if i.get("status") != "dismissed"
        and (i.get("severity") or "medium").lower() == "critical"
    ]
    if not critical_open:
        logger.info(
            "[OrgScan Autofix] %s: no open critical issues — sending non-critical Slack summary",
            rname,
        )
        from routers.repos import _send_org_scan_non_critical_slack_dm

        try:
            await _send_org_scan_non_critical_slack_dm(
                app.state.notification_service,
                settings,
                repo,
                repository_id,
            )
        except Exception:
            logger.exception(
                "[OrgScan Autofix] %s: failed sending non-critical Slack summary",
                rname,
            )
        return

    bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    if bf:
        st = bf.get("status")
        if st == "pr_created":
            logger.info(
                "[OrgScan Autofix] %s: bulk fix already pr_created — posting channel alert (no duplicate autofix)",
                rname,
            )
            from routers.repos import _send_org_scan_critical_pr_slack_dm

            try:
                await _send_org_scan_critical_pr_slack_dm(
                    app.state.notification_service,
                    settings,
                    repo,
                    repository_id,
                    bf.get("pr_url"),
                    bf.get("pr_number"),
                    bf.get("stats"),
                    critical_open_count=len(critical_open),
                )
            except Exception:
                logger.exception(
                    "[OrgScan Autofix] %s: failed Slack reminder while bulk state pr_created",
                    rname,
                )
            return
        if st in ("generating", "pr_creating"):
            logger.warning(
                "[OrgScan Autofix] %s: bulk still *%s* after wait — not starting duplicate autofix",
                rname,
                st,
            )
            from routers.repos import _send_org_scan_non_critical_slack_dm

            try:
                await _send_org_scan_non_critical_slack_dm(
                    app.state.notification_service,
                    settings,
                    repo,
                    repository_id,
                    headline=(
                        f"DependOnMe org scan: bulk fix for `{rname}` stayed *{st}* past the max wait time. "
                        f"Check DependOnMe/GitHub; this scan will not start a second autofix. "
                        f"Remaining High/Medium/Low issues:"
                    ),
                )
            except Exception:
                logger.exception(
                    "[OrgScan Autofix] %s: Slack after bulk wait timeout (%s)",
                    rname,
                    st,
                )
            return
        if st == "ready":
            logger.info(
                "Org critical autofix skipped (bulk state=ready) for %s", repository_id
            )
            from routers.repos import _send_org_scan_non_critical_slack_dm

            try:
                await _send_org_scan_non_critical_slack_dm(
                    app.state.notification_service,
                    settings,
                    repo,
                    repository_id,
                    headline=(
                        f"DependOnMe org scan: new critical autofix was skipped for `{rname}` because "
                        f"bulk fix is already *ready* (review or create PR in the app). "
                        f"Remaining High/Medium/Low issues:"
                    ),
                )
            except Exception:
                logger.exception(
                    "[OrgScan Autofix] %s: failed Slack summary after bulk ready skip",
                    rname,
                )
            return

    from routers.repos import (
        _build_bulk_fix_prompt_response,
        _generate_bulk_fix_background,
    )

    fake_user = {"id": "org-scan", "_github_token": token}

    try:
        prompt_response = await _build_bulk_fix_prompt_response(
            repository_id,
            fake_user,
            app.state.github_service,
            exclude_admin_dismissables=False,
            only_severities=frozenset({"critical"}),
            skip_access_check=True,
        )
    except Exception:
        logger.exception("Org critical autofix: prompt build failed for %s", repository_id)
        return

    if not prompt_response.get("has_issues"):
        logger.info(
            "[OrgScan Autofix] %s: bulk prompt has no fixable critical issues — sending non-critical Slack summary",
            rname,
        )
        from routers.repos import _send_org_scan_non_critical_slack_dm

        try:
            await _send_org_scan_non_critical_slack_dm(
                app.state.notification_service,
                settings,
                repo,
                repository_id,
            )
        except Exception:
            logger.exception(
                "[OrgScan Autofix] %s: failed sending non-critical Slack summary after no-fixable-critical",
                rname,
            )
        return

    logger.info(
        "[OrgScan Autofix] %s: starting AI bulk fix + auto PR for %s critical issue(s) "
        "(Slack posts to configured channel only after PR is created)",
        rname,
        len(critical_open),
    )

    triggered_at = now_iso()
    if bf:
        bulk_fix_suggestions_store.update(
            bf["id"],
            {
                "status": "generating",
                "fixes": None,
                "summary": None,
                "stats": prompt_response["stats"],
                "pr_url": None,
                "pr_number": None,
                "error_message": None,
                "triggered_by_user_id": "org-scan",
                "triggered_at": triggered_at,
                "updated_at": triggered_at,
            },
        )
    else:
        bulk_fix_suggestions_store.insert(
            {
                "id": generate_id(),
                "repository_id": repository_id,
                "status": "generating",
                "fixes": None,
                "summary": None,
                "stats": prompt_response["stats"],
                "pr_url": None,
                "pr_number": None,
                "error_message": None,
                "triggered_by_user_id": "org-scan",
                "triggered_at": triggered_at,
                "created_at": triggered_at,
                "updated_at": triggered_at,
            }
        )

    await _generate_bulk_fix_background(
        repository_id,
        "org-scan",
        repo["full_name"],
        prompt_response["prompt"],
        prompt_response,
        app,
        auto_create_pr=True,
        github_token_for_pr=token,
        skip_slack_after_generate=True,
    )


async def _org_critical_autofix_guarded(app: "FastAPI", repository_id: str) -> None:
    async with _org_autofix_sem:
        await run_org_critical_autofix_pipeline(app, repository_id)


def schedule_org_critical_autofix_after_scan(app: "FastAPI", repository_id: str) -> None:
    """Fire-and-forget; limits concurrent autofix pipelines via semaphore."""
    try:
        asyncio.create_task(_org_critical_autofix_guarded(app, repository_id))
    except Exception:
        logger.exception(
            "schedule_org_critical_autofix_after_scan failed for %s", repository_id
        )
