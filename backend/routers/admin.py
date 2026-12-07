"""Admin router for administrative operations."""

import asyncio
import logging
import re
import time
from typing import List, Optional, Tuple, Dict, Any

from fastapi import APIRouter, Depends, Query, BackgroundTasks
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from models import (
    users_store,
    repositories_store,
    subscriptions_store,
    roles_store,
    admin_audit_store,
    bulk_fix_suggestions_store,
    security_issues_store,
    maintainer_slack_mappings_store,
)
from models.json_store import now_iso
from deps import (
    get_admin_user,
    get_notification_service,
    get_user_role,
    get_github_service,
    get_org_scan_service,
    ROLE_USER,
    ROLE_ADMIN,
    ROLE_ANALYTICS_VIEWER,
    ALL_ROLES,
)
from fastapi import HTTPException
from config import get_settings
from services.github_service import GitHubService
from services.notification_service import SlackUsersListError
from services.org_scan_service import OrgScanService, maybe_clear_stale_org_scan_progress
from services.org_scan_start import start_org_scan_background
from services.org_scan_schedule import (
    apply_admin_scan_settings_patch,
    auto_scan_enabled_from_doc,
    build_schedule_api_dict,
    get_admin_scan_settings_dict,
    interval_days_from_doc,
    scan_time_local_from_doc,
)
from services.issue_dismiss_analysis import (
    analyze_single_issue_with_token,
    count_dismissable_open_issues,
)
from models.json_store import (
    org_scan_repos_snapshot_store,
    org_scan_issues_snapshot_store,
    org_scan_issue_repo_map_store,
    org_scan_progress_store,
    org_scan_schedule_store,
    org_scan_slack_alerts_store,
)

router = APIRouter()
logger = logging.getLogger(__name__)


def _http_slack_member_list_unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail=(
            "Could not load the full Slack member list (rate limited or Slack unavailable). "
            "Try again in a minute or use Reload Slack list."
        ),
    )


def _raise_if_slack_server_token_bad(token_error: Optional[str]) -> None:
    """Raise when Slack API token resolution failed (invalid SLACK_BOT_TOKEN or bad stored ciphertext)."""
    if token_error == "invalid_format":
        raise HTTPException(
            status_code=500,
            detail="SLACK_BOT_TOKEN must be the Bot User OAuth Token (xoxb-...) from the Slack app install.",
        )
    if token_error == "decryption_failed":
        raise HTTPException(
            status_code=500,
            detail=(
                "Stored Slack token could not be decrypted. Set SLACK_BOT_TOKEN (xoxb-...) on the server, "
                "or set ENCRYPTION_KEY to match the deployment that encrypted user data, or reconnect Slack in Settings."
            ),
        )


# In-memory cache: workspace roster (see _slack_users_cache_key) -> { users, next_cursor, fetched_at, is_complete }
# Bot roster is also in GCS (data/slack_workspace_users.json) — hydrated at startup + periodic background sync.
_slack_users_cache: dict = {}
# When SLACK_BOT_TOKEN is set, all admins share one roster; otherwise key by admin user id (user OAuth token).
SLACK_USERS_CACHE_SERVER_KEY = "__server__"


def _persist_server_slack_roster_to_gcs(cache_key: str, users: list, fetched_at: float) -> None:
    """Persist full bot workspace roster to GCS (no-op for per-user OAuth cache keys)."""
    if cache_key != SLACK_USERS_CACHE_SERVER_KEY:
        return
    try:
        from services.slack_workspace_roster import gcs_save_roster

        gcs_save_roster(users, fetched_at)
    except Exception as e:
        logger.warning("Slack roster GCS save failed (non-critical): %s", e)


def _slack_users_cache_key(notification_service, admin_user: dict) -> str:
    bot, _ = notification_service._resolve_slack_bot_token()
    if bot:
        return SLACK_USERS_CACHE_SERVER_KEY
    return admin_user.get("id") or "__unknown__"


def _aggregate_github_user_maintainers_from_repos() -> Tuple[Dict[str, int], Dict[str, str]]:
    """Count user maintainers per GitHub login from stored repo metadata.

    Reloads repositories from GCS so org-scan updates on this or another instance
    are visible immediately (JSONStore otherwise caches up to ~120s).
    """
    repositories_store.invalidate_cache()
    counts: Dict[str, int] = {}
    display: Dict[str, str] = {}
    for repo in repositories_store.get_all():
        for m in repo.get("maintainers") or []:
            if (
                not isinstance(m, dict)
                or m.get("kind") != "user"
                or not _is_explicit_repo_maintainer_user(m)
            ):
                continue
            login = (m.get("login") or "").strip()
            if not login:
                continue
            key = login.lower()
            counts[key] = counts.get(key, 0) + 1
            display.setdefault(key, login)
    return counts, display


def _slack_ui_maintainer_counts_and_display() -> Tuple[Dict[str, int], Dict[str, str]]:
    """Load maintainer rows from ``data/maintainers.json`` (GCS) when it has entries.

    That document is updated incrementally during org scan, so the Slack mapping page
    stays current with Security-tab + display logins without waiting on a full
    ``repositories.json`` rescan. If the registry is empty (no run yet, or scan just
    reset), fall back to counting from stored repositories.
    """
    try:
        from services.maintainers_registry import build_maintainers_json_payload

        payload = build_maintainers_json_payload(enrich_slack=False)
    except Exception:
        logger.exception(
            "Slack UI: maintainers.json registry read failed; using repositories aggregate"
        )
        return _aggregate_github_user_maintainers_from_repos()

    counts: Dict[str, int] = {}
    display: Dict[str, str] = {}
    for m in payload.get("maintainers") or []:
        if not isinstance(m, dict):
            continue
        key = (m.get("github_login_normalized") or "").strip().lower()
        if not key:
            continue
        counts[key] = int(m.get("repo_count") or 0)
        display[key] = (m.get("github_login") or "").strip() or key

    if counts:
        return counts, display
    return _aggregate_github_user_maintainers_from_repos()


def _is_explicit_repo_maintainer_user(m: dict) -> bool:
    """True when a stored maintainer row should appear in Slack mapping.

    Matches GitHubService.collaborator_user_to_maintainer_dict: admin/maintain
    permissions, or repository roles whose name is security-related (e.g. custom
    “Security manager”). Rows with only ``push`` and no security/admin role are
    not included in the Security-tab list and stay excluded here.
    """
    perms = m.get("permissions") or {}
    if bool(perms.get("admin")) or bool(perms.get("maintain")):
        return True
    role_name = (m.get("role_name") or "").strip().lower()
    if role_name in {"admin", "maintain", "security"}:
        return True
    if "security" in role_name:
        return True
    return False


def build_unified_maintainers_for_picker() -> Dict[str, Any]:
    """Union of incremental registry (``maintainers.json``) and every org-scanned repo's metadata.

    Used by admin UI pickers (e.g. Slack mute list) so every GitHub login that appears as a
    maintainer or display contact on any org-scanned repository is selectable.
    """
    from services.maintainers_registry import build_maintainers_json_payload

    payload = build_maintainers_json_payload(enrich_slack=False)
    by_key: Dict[str, Dict[str, Any]] = {}
    for m in payload.get("maintainers") or []:
        if not isinstance(m, dict):
            continue
        k = (m.get("github_login_normalized") or "").strip().lower()
        if not k:
            continue
        by_key[k] = {
            "github_login": (m.get("github_login") or k).strip(),
            "github_login_normalized": k,
            "repo_count": int(m.get("repo_count") or 0),
            "repos": sorted(m.get("repos") or []),
            "sources": sorted(m.get("sources") or []),
        }

    repositories_store.invalidate_cache()
    for repo in repositories_store.get_all():
        if not repo.get("org_scan_included"):
            continue
        fn = (repo.get("full_name") or "").strip()
        if not fn:
            continue

        def touch(login_key: str, display: str, source: str) -> None:
            if not login_key or not display:
                return
            if login_key not in by_key:
                by_key[login_key] = {
                    "github_login": display,
                    "github_login_normalized": login_key,
                    "repo_count": 0,
                    "repos": [],
                    "sources": [],
                }
            e = by_key[login_key]
            if not (e.get("github_login") or "").strip():
                e["github_login"] = display
            rs = list(e.get("repos") or [])
            if fn not in rs:
                rs.append(fn)
            e["repos"] = sorted(rs)
            src = list(e.get("sources") or [])
            if source not in src:
                src.append(source)
            e["sources"] = sorted(src)
            e["repo_count"] = len(e["repos"])

        for raw in repo.get("maintainer_display_logins") or []:
            login = str(raw).strip()
            if not login:
                continue
            touch(login.lower(), login, "display_login")

        for m in repo.get("maintainers") or []:
            if not isinstance(m, dict) or m.get("kind") != "user":
                continue
            if not _is_explicit_repo_maintainer_user(m):
                continue
            login = (m.get("login") or "").strip()
            if not login:
                continue
            touch(login.lower(), login, "security_tab")

    rows: List[Dict[str, Any]] = []
    for k in sorted(by_key.keys()):
        e = by_key[k]
        rows.append(
            {
                "github_login": e.get("github_login") or k,
                "github_login_normalized": k,
                "repo_count": int(e.get("repo_count") or 0),
                "repos": e.get("repos") or [],
                "sources": e.get("sources") or [],
            }
        )

    return {
        "generated_at": payload.get("generated_at"),
        "maintainer_count": len(rows),
        "maintainers": rows,
        "unified": True,
    }


def _maintainer_mapping_record_id(github_login_normalized: str) -> str:
    return f"msm_{github_login_normalized}"


class UserRepositoryInfo(BaseModel):
    """Repository information for a user."""
    id: str
    full_name: str
    owner: str
    name: str
    private: bool
    subscription_id: str
    subscription_frequency: str
    subscription_enabled: bool


class AdminUserInfo(BaseModel):
    """User information for admin view."""
    id: str
    github_username: str
    email: str | None
    name: str | None
    avatar_url: str | None
    created_at: str
    slack_connected: bool = False
    slack_username: str | None = None
    slack_team_name: str | None = None
    repositories: List[UserRepositoryInfo] = []
    role: str = "user"  # user | admin | analytics_viewer
    role_updated_at: Optional[str] = None  # when role was last changed


class UpdateRoleRequest(BaseModel):
    """Request body for updating a user's role."""
    role: str  # user | admin | analytics_viewer


@router.get("/check", response_model=dict)
async def check_admin(
    current_user: dict = Depends(get_admin_user),
):
    """Check if the current user is an admin.
    
    Returns admin status. This endpoint requires admin access.
    """
    return {
        "is_admin": True,
        "github_username": current_user.get("github_username", ""),
    }


@router.get("/users", response_model=List[AdminUserInfo])
async def get_all_users(
    admin_user: dict = Depends(get_admin_user),
):
    """Get all users with their subscribed repositories.
    
    Admin-only endpoint. Returns list of all users and their repository subscriptions.
    """
    # Get all users
    all_users = users_store.find_many()
    
    # Get all subscriptions
    all_subscriptions = subscriptions_store.find_many()
    
    # Get all repositories
    all_repositories = repositories_store.find_many()
    
    # Create a map of repository_id -> repository for quick lookup
    repo_map = {repo["id"]: repo for repo in all_repositories}
    
    # Create a map of user_id -> subscriptions
    user_subscriptions_map = {}
    for subscription in all_subscriptions:
        user_id = subscription.get("user_id")
        if user_id:
            if user_id not in user_subscriptions_map:
                user_subscriptions_map[user_id] = []
            user_subscriptions_map[user_id].append(subscription)
    
    # Build response
    result = []
    for user in all_users:
        user_id = user.get("id")
        subscriptions = user_subscriptions_map.get(user_id, [])
        
        # Get repositories for this user's subscriptions
        user_repos = []
        for subscription in subscriptions:
            repo_id = subscription.get("repository_id")
            if repo_id and repo_id in repo_map:
                repo = repo_map[repo_id]
                user_repos.append(UserRepositoryInfo(
                    id=repo["id"],
                    full_name=repo.get("full_name", ""),
                    owner=repo.get("owner", ""),
                    name=repo.get("name", ""),
                    private=repo.get("private", False),
                    subscription_id=subscription["id"],
                    subscription_frequency=subscription.get("frequency", "weekly"),
                    subscription_enabled=subscription.get("enabled", True),
                ))
        
        role = get_user_role(user)
        role_record = roles_store.find_one(user_id=user_id)
        role_updated_at = None
        if role_record:
            role_updated_at = role_record.get("updated_at") or role_record.get("created_at")
        result.append(AdminUserInfo(
            id=user["id"],
            github_username=user.get("github_username", ""),
            email=user.get("email"),
            name=user.get("name"),
            avatar_url=user.get("avatar_url"),
            created_at=user.get("created_at", ""),
            slack_connected=bool(user.get("slack_user_id")),
            slack_username=user.get("slack_username"),
            slack_team_name=user.get("slack_team_name"),
            repositories=user_repos,
            role=role,
            role_updated_at=role_updated_at,
        ))
    
    return result


@router.put("/users/{user_id}/role")
async def update_user_role(
    user_id: str,
    body: UpdateRoleRequest,
    admin_user: dict = Depends(get_admin_user),
):
    """Update a user's role. Admin only. Allowed roles: user, admin, analytics_viewer."""
    if body.role not in ALL_ROLES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid role. Must be one of: {', '.join(ALL_ROLES)}",
        )
    user = users_store.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    from_role = get_user_role(user)
    github_username = (user.get("github_username") or "").strip().lower()
    existing = roles_store.find_one(user_id=user_id)
    updated_at = now_iso()
    if existing:
        # An explicit admin decision: no longer tied to ADMIN_GITHUB_LOGINS seeding.
        roles_store.update(existing["id"], {"role": body.role, "source": "admin_ui"})
    else:
        roles_store.insert({
            "user_id": user_id,
            "github_username": github_username,
            "role": body.role,
            "source": "admin_ui",
            "updated_at": updated_at,
        })
    admin_audit_store.insert({
        "action": "role_change",
        "admin_user_id": admin_user.get("id"),
        "admin_github_username": (admin_user.get("github_username") or "").strip(),
        "target_user_id": user_id,
        "target_github_username": user.get("github_username") or "",
        "from_role": from_role,
        "to_role": body.role,
        "created_at": updated_at,
    })
    return {"user_id": user_id, "role": body.role, "role_updated_at": updated_at}


class AdminAuditEntry(BaseModel):
    """Single admin audit log entry."""
    id: str
    action: str
    admin_user_id: str
    admin_github_username: str
    target_user_id: str
    target_github_username: str
    from_role: Optional[str] = None
    to_role: Optional[str] = None
    created_at: str
    detail: Optional[str] = None


@router.get("/audit-log", response_model=List[AdminAuditEntry])
async def get_admin_audit_log(
    admin_user: dict = Depends(get_admin_user),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """Get admin action audit log (role changes, etc.). Newest first. Admin only."""
    all_entries = admin_audit_store.get_all()
    all_entries.sort(key=lambda e: e.get("created_at", ""), reverse=True)
    page = all_entries[offset : offset + limit]
    return [
        AdminAuditEntry(
            id=e.get("id", ""),
            action=e.get("action", ""),
            admin_user_id=e.get("admin_user_id", ""),
            admin_github_username=e.get("admin_github_username", ""),
            target_user_id=e.get("target_user_id", ""),
            target_github_username=e.get("target_github_username", ""),
            from_role=e.get("from_role"),
            to_role=e.get("to_role"),
            created_at=e.get("created_at", ""),
            detail=e.get("detail") if isinstance(e.get("detail"), str) else None,
        )
        for e in page
    ]


class OutstandingFixEntry(BaseModel):
    """Single outstanding (in-progress or recently completed) bulk fix."""
    id: str
    repository_id: str
    repo_full_name: str
    status: str  # generating, ready, pr_creating, pr_created, error
    maintainers: List[str] = []  # GitHub usernames of repo subscribers (maintainers)
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    error_message: Optional[str] = None
    updated_at: str


@router.get("/outstanding-fixes", response_model=List[OutstandingFixEntry])
async def get_outstanding_fixes(
    admin_user: dict = Depends(get_admin_user),
):
    """List all bulk fixes that are in progress or recently completed (status != idle). Admin only."""
    all_bulk = bulk_fix_suggestions_store.get_all()
    # Exclude idle so we show only in-progress or completed
    bulk_list = [b for b in all_bulk if b.get("status") and b.get("status") != "idle"]
    bulk_list.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    repo_map = {r["id"]: r for r in repositories_store.get_all()}
    result = []
    for b in bulk_list:
        repo = repo_map.get(b.get("repository_id", ""))
        repo_full_name = repo.get("full_name", "") if repo else b.get("repository_id", "")
        repository_id = b.get("repository_id", "")
        # Maintainers = users subscribed to this repo (github usernames)
        maintainers: List[str] = []
        for sub in subscriptions_store.find_many(repository_id=repository_id):
            user_id = sub.get("user_id")
            if not user_id:
                continue
            u = users_store.get_by_id(user_id)
            if u:
                gh = (u.get("github_username") or "").strip()
                if gh and gh not in maintainers:
                    maintainers.append(gh)
        result.append(
            OutstandingFixEntry(
                id=b.get("id", ""),
                repository_id=repository_id,
                repo_full_name=repo_full_name,
                status=b.get("status", ""),
                maintainers=maintainers,
                pr_url=b.get("pr_url"),
                pr_number=b.get("pr_number"),
                error_message=b.get("error_message"),
                updated_at=b.get("updated_at", ""),
            )
        )
    return result


class BulkFixDetailsResponse(BaseModel):
    """Bulk fix details: summary, stats, and per-file fixed content. Admin only."""
    repository_id: str
    repo_full_name: str
    status: str
    summary: Optional[str] = None
    stats: Optional[dict] = None  # {total, critical, high, medium, low}
    fixes: Optional[dict] = None  # {file_path: fixed_content}


@router.get("/outstanding-fixes/{repository_id}/details", response_model=BulkFixDetailsResponse)
async def get_bulk_fix_details(
    repository_id: str,
    admin_user: dict = Depends(get_admin_user),
):
    """Get bulk fix details (summary, stats, code suggestions per file) for a repo. Admin only."""
    existing = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Bulk fix entry not found")
    repo = next((r for r in repositories_store.get_all() if r.get("id") == repository_id), None)
    repo_full_name = repo.get("full_name", repository_id) if repo else repository_id
    status = existing.get("status", "")
    # Only expose fixes/summary when ready or pr_created
    if status not in ("ready", "pr_created"):
        return BulkFixDetailsResponse(
            repository_id=repository_id,
            repo_full_name=repo_full_name,
            status=status,
            summary=None,
            stats=existing.get("stats"),
            fixes=None,
        )
    return BulkFixDetailsResponse(
        repository_id=repository_id,
        repo_full_name=repo_full_name,
        status=status,
        summary=existing.get("summary"),
        stats=existing.get("stats"),
        fixes=existing.get("fixes"),
    )


def _open_issue_count(repository_id: str) -> int:
    """Count open/in_progress issues (excludes dismissed) for a repo."""
    issues = security_issues_store.find_many(repository_id=repository_id)
    return sum(1 for i in issues if i.get("status") != "dismissed")


@router.delete("/outstanding-fixes/{repository_id}")
async def admin_clear_bulk_fix(
    repository_id: str,
    admin_user: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Clear (reset to idle) a bulk fix entry and close the PR on GitHub if one exists. Admin only."""
    existing = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Bulk fix entry not found")
    repo = next((r for r in repositories_store.get_all() if r.get("id") == repository_id), None)
    repo_full_name = repo.get("full_name", repository_id) if repo else repository_id
    pr_number = existing.get("pr_number")
    github_token = admin_user.get("_github_token")
    if pr_number and repo and github_token:
        try:
            await github_service.close_pull_request(
                owner=repo["owner"],
                repo=repo["name"],
                pr_number=pr_number,
                token=github_token,
            )
        except Exception:
            pass  # Clear state anyway so we don't leave orphaned data
    bulk_fix_suggestions_store.update(
        existing["id"],
        {
            "status": "idle",
            "fixes": None,
            "summary": None,
            "stats": None,
            "pr_url": None,
            "pr_number": None,
            "error_message": None,
            "updated_at": now_iso(),
        },
    )
    created_at = now_iso()
    admin_audit_store.insert({
        "action": "fix_deleted",
        "admin_user_id": admin_user.get("id", ""),
        "admin_github_username": (admin_user.get("github_username") or "").strip(),
        "target_user_id": repository_id,
        "target_github_username": repo_full_name,
        "from_role": None,
        "to_role": None,
        "created_at": created_at,
    })
    return {"success": True, "repository_id": repository_id}


@router.post("/security-issues/cleanup-orphans")
async def admin_cleanup_orphaned_security_issues(
    dry_run: bool = Query(
        False,
        description="Report what would be removed without deleting anything.",
    ),
    admin_user: dict = Depends(get_admin_user),
):
    """Delete security issues whose repository record no longer exists. Admin only.

    A repository purge deletes its issues and then its row in two separate writes; if anything
    interrupts the pair, the issues stay behind forever and no per-repository view can reach them.
    They only ever showed up in org-wide totals. Pass ``dry_run=true`` to see the damage first.
    """
    from services.orphaned_issue_cleanup import purge_orphaned_security_issues

    result = await asyncio.to_thread(purge_orphaned_security_issues, dry_run=dry_run)
    if result.get("issues_deleted"):
        logger.info(
            "🧹 [Admin] %s removed %s orphaned security issue(s)",
            admin_user.get("github_username") or admin_user.get("id"),
            result["issues_deleted"],
        )
    return result


@router.post("/outstanding-fixes/cleanup-zero-issues")
async def admin_cleanup_zero_issue_fixes(
    admin_user: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """For each outstanding fix (non-idle) where the repo has 0 open issues, close the PR on GitHub
    and clear the bulk fix state. Use when repos were fixed outside the app. Admin only."""
    all_bulk = bulk_fix_suggestions_store.get_all()
    non_idle = [b for b in all_bulk if b.get("status") and b.get("status") != "idle"]
    repo_map = {r["id"]: r for r in repositories_store.get_all()}
    github_token = admin_user.get("_github_token")
    cleaned = []
    for b in non_idle:
        repository_id = b.get("repository_id", "")
        if _open_issue_count(repository_id) != 0:
            continue
        repo = repo_map.get(repository_id)
        pr_number = b.get("pr_number")
        if pr_number and repo and github_token:
            try:
                await github_service.close_pull_request(
                    owner=repo["owner"],
                    repo=repo["name"],
                    pr_number=pr_number,
                    token=github_token,
                )
            except Exception:
                pass
        bulk_fix_suggestions_store.update(
            b["id"],
            {
                "status": "idle",
                "fixes": None,
                "summary": None,
                "stats": None,
                "pr_url": None,
                "pr_number": None,
                "error_message": None,
                "updated_at": now_iso(),
            },
        )
        cleaned.append(repository_id)
    return {"success": True, "cleaned_repository_ids": cleaned}


class SendFollowUpRequest(BaseModel):
    """Request to send a Slack follow-up for selected outstanding fixes."""
    repository_ids: List[str] = Field(..., description="Repository IDs to include in the follow-up")
    send_to_test_dm: bool = Field(True, description="If True, send to current admin's DM only (test)")


@router.post("/outstanding-fixes/send-follow-up")
async def send_follow_up_slack(
    body: SendFollowUpRequest,
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """Build a follow-up message tagging maintainers for each selected repo and send to Slack.
    When send_to_test_dm is True, sends to the current admin's DM only (for testing).
    Slack app must have bot scope chat:write to post messages; users:read is used elsewhere for lookups.
    """
    if not body.repository_ids:
        raise HTTPException(status_code=400, detail="Select at least one fix entry.")
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(status_code=400, detail="Connect your Slack in Settings to send follow-up messages.")
    if body.send_to_test_dm and not admin_user.get("slack_user_id"):
        raise HTTPException(status_code=400, detail="Your Slack is not connected. Connect Slack in Settings to receive the test DM.")
    from config import get_settings
    settings = get_settings()
    frontend_url = (settings.frontend_url or "").rstrip("/")
    repo_map = {r["id"]: r for r in repositories_store.get_all()}
    lines = [
        "Quick check on these fixes: Is the PR being reviewed? Why hasn't the PR been created yet?",
        "",
    ]
    for repository_id in body.repository_ids:
        repo = repo_map.get(repository_id)
        repo_full_name = repo.get("full_name", repository_id) if repo else repository_id
        seen_gh: set = set()
        maintainers: List[str] = []
        for sub in subscriptions_store.find_many(repository_id=repository_id):
            user_id = sub.get("user_id")
            if not user_id:
                continue
            u = users_store.get_by_id(user_id)
            if not u:
                continue
            gh = (u.get("github_username") or "").strip()
            if not gh or gh in seen_gh:
                continue
            seen_gh.add(gh)
            slack_id = u.get("slack_user_id")
            if slack_id:
                maintainers.append(f"<@{slack_id}>")
            else:
                maintainers.append(f"@{gh}")
        maintainers_str = " ".join(maintainers) if maintainers else ""
        bulk = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        pr_url = (bulk or {}).get("pr_url")
        if pr_url:
            link = f"<{pr_url}|View PR>"
        else:
            fix_url = f"{frontend_url}/app/repos?bulkFix={repository_id}" if frontend_url else ""
            link = f"<{fix_url}|Review fix>" if fix_url else "Review fix in app"
        part = f"• {repo_full_name}"
        if maintainers_str:
            part += f" – {maintainers_str}"
        part += f" – {link}"
        lines.append(part)
    admin_slack = admin_user.get("slack_username") or admin_user.get("github_username") or "Admin"
    lines.append("")
    lines.append(f"Dependabot Admin: @{admin_slack}")
    message = "\n".join(lines)
    if body.send_to_test_dm:
        target_id = admin_user["slack_user_id"]
        success, err = await notification_service.send_message_to_slack_user_id(
            slack_token, target_id, message
        )
        if not success:
            raise HTTPException(status_code=502, detail=f"Failed to send test DM: {err}")
        return {"success": True, "sent_to": "your DM (test)", "message_preview": message[:500]}
    raise HTTPException(status_code=400, detail="Only test DM is supported for now. Use send_to_test_dm: true.")


@router.get("/slack/org-notify-channel-debug")
async def slack_org_notify_channel_debug(
    channel: Optional[str] = Query(
        None,
        description="Channel name, #name, or C…/G… id; defaults to settings slack_org_scan_notify_channel",
    ),
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """Verify ``SLACK_BOT_TOKEN`` (`auth.test`) and resolve org-notify channel for debugging ``channel_not_found``."""
    settings = get_settings()
    hint = (channel or settings.slack_org_scan_notify_channel or "").strip()
    if not hint:
        raise HTTPException(
            status_code=400,
            detail="No channel: pass ?channel=… or set slack_org_scan_notify_channel / SLACK_ORG_SCAN_NOTIFY_CHANNEL.",
        )
    token, terr = notification_service._resolve_slack_bot_token()
    if terr == "invalid_format":
        _raise_if_slack_server_token_bad(terr)
    if not token:
        raise HTTPException(
            status_code=400,
            detail="SLACK_BOT_TOKEN is not set or is empty. Add the bot token (xoxb-…) from your Slack app install.",
        )
    auth, aerr = await notification_service.slack_auth_test(token)
    if not auth:
        raise HTTPException(
            status_code=502,
            detail=f"Slack auth.test failed: {aerr}. Check SLACK_BOT_TOKEN.",
        )
    normalized = notification_service.normalize_slack_chat_channel(hint)
    cname = notification_service.channel_name_from_config_value(hint)
    resolved_id: Optional[str] = None
    resolve_err: Optional[str] = None
    if cname:
        resolved_id, resolve_err = (
            await notification_service.resolve_broadcast_channel_id_by_name(token, cname)
        )
    else:
        resolve_err = "skipped (value looks like a channel/DM id, not a name)"
        if re.match(r"^[CG][A-Z0-9]{8,}$", hint.strip(), re.IGNORECASE):
            resolved_id = hint.strip()

    return {
        "configured_value": hint,
        "normalized_for_post_message": normalized,
        "resolved_channel_id": resolved_id,
        "resolve_error": resolve_err,
        "auth_test": auth,
        "hints": [
            "If postMessage returns channel_not_found: invite the app to the channel, or set "
            "SLACK_ORG_SCAN_NOTIFY_CHANNEL to the exact channel ID (C… public, G… private).",
            "Resolve by name requires bot scopes channels:read and groups:read (private). chat:write is required to post.",
        ],
    }


@router.post("/users/{user_id}/nudge")
async def send_nudge_to_user(
    user_id: str,
    admin_user: dict = Depends(get_admin_user),
    notification_service = Depends(get_notification_service),
):
    """Send a nudge Slack message to a user encouraging them to subscribe to repositories.
    
    Admin-only endpoint. Only works for users who have Slack connected but no repositories.
    """
    from config import get_settings
    settings = get_settings()
    
    # Get the target user
    user = users_store.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Check if user has Slack connected
    if not user.get("slack_user_id") or not user.get("slack_access_token"):
        raise HTTPException(
            status_code=400,
            detail="User does not have Slack connected"
        )
    
    # Check if user has any repositories
    user_subscriptions = subscriptions_store.find_many(user_id=user_id)
    if user_subscriptions:
        raise HTTPException(
            status_code=400,
            detail="User already has subscribed repositories"
        )
    
    # Send the nudge message
    success, error_message = await notification_service.send_nudge_message(
        user_id=user_id,
        app_url=settings.frontend_url,
    )
    
    if not success:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to send nudge message: {error_message}"
        )
    
    return {
        "success": True,
        "message": "Nudge message sent successfully",
    }


class SlackUserInfo(BaseModel):
    """Slack workspace user (for dropdown)."""
    id: str
    name: str
    real_name: str
    display_name: str
    profile_image: str = ""


class MaintainerSlackRow(BaseModel):
    """GitHub maintainer (from stored repo metadata) and optional Slack mapping."""
    github_login: str
    repo_count: int = 0
    mapped_slack_id: Optional[str] = None
    mapped_slack_username: Optional[str] = None
    mapped_slack_display_name: Optional[str] = None
    mapped_slack_image: Optional[str] = None
    inactive: bool = False


class MaintainerSlackMappingBody(BaseModel):
    slack_user_id: str = Field(..., min_length=1, max_length=64)
    slack_username: str = Field("", max_length=200)
    slack_display_name: str = Field("", max_length=500)
    slack_image: str = Field("", max_length=2000)


class MaintainerSlackInactivePatchBody(BaseModel):
    """Toggle whether this mapping is used for Slack @mentions in repo scan alerts."""

    inactive: bool


class SlackAlertMappingPatchBody(BaseModel):
    github_org: str = Field(..., min_length=1, max_length=200)
    slack_destination_id: Optional[str] = Field(None, max_length=64)


def _validate_slack_destination_id_value(raw: Optional[str]) -> Optional[str]:
    """Normalize Slack channel / conversation ID (``C…``, ``D…``, etc.)."""
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    if len(s) > 64:
        raise HTTPException(
            status_code=400,
            detail="Slack destination ID is too long",
        )
    if not re.fullmatch(r"[A-Za-z0-9]+", s):
        raise HTTPException(
            status_code=400,
            detail="Slack destination ID must be alphanumeric (Slack channel or conversation ID)",
        )
    return s


@router.get("/slack-users", response_model=List[SlackUserInfo])
async def get_slack_users(
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
    limit: int = Query(100, ge=1, le=200, description="Page size"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    refresh: bool = Query(False, description="Force refresh cache from Slack"),
):
    """List Slack users (paginated). Fetches from Slack one page at a time so first request is fast."""
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first to list workspace users.",
        )
    cache_key = _slack_users_cache_key(notification_service, admin_user)
    now = time.time()
    entry = _slack_users_cache.get(cache_key)
    if refresh or not entry:
        entry = {"users": [], "next_cursor": None, "fetched_at": now, "is_complete": False}
        _slack_users_cache[cache_key] = entry
    users = entry["users"]
    need_until = offset + limit
    # Fetch from Slack one page at a time until we have enough (max one Slack API call per request)
    try:
        while len(users) < need_until:
            next_cursor = entry.get("next_cursor")
            # Slack allows up to 200 per page; fetch larger pages to fill the cache faster.
            page, new_cursor = await notification_service.fetch_slack_users_page(
                slack_token, limit=min(200, max(limit, 100)), cursor=next_cursor
            )
            if not page and not users:
                break
            users.extend(page)
            entry["users"] = users
            entry["next_cursor"] = new_cursor
            if new_cursor:
                entry["is_complete"] = False
            elif page or next_cursor:
                # Mark complete only when we positively reached end-of-pagination.
                entry["is_complete"] = True
            if not page or not new_cursor:
                break
    except SlackUsersListError as e:
        logger.warning("Slack users.list failed (paginated): %s", e)
        raise _http_slack_member_list_unavailable() from e
    page = users[offset : offset + limit]
    return [SlackUserInfo(id=u["id"], name=u["name"], real_name=u["real_name"], display_name=u["display_name"], profile_image=u.get("profile_image", "")) for u in page]


@router.get("/slack-users/all", response_model=List[SlackUserInfo])
async def get_all_slack_users(
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """List all Slack users in one response for UI dropdowns."""
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first to list workspace users.",
        )
    cache_key = _slack_users_cache_key(notification_service, admin_user)
    now = time.time()
    entry = _slack_users_cache.get(cache_key)
    if entry and entry.get("is_complete") is True:
        users = entry["users"]
    else:
        try:
            users = await notification_service.list_slack_workspace_users(slack_token)
        except SlackUsersListError as e:
            logger.warning("Slack users.list failed (all): %s", e)
            raise _http_slack_member_list_unavailable() from e
        _slack_users_cache[cache_key] = {
            "users": users,
            "next_cursor": None,
            "fetched_at": now,
            "is_complete": True,
        }
        _persist_server_slack_roster_to_gcs(cache_key, users, now)
    return [
        SlackUserInfo(
            id=u["id"],
            name=u["name"],
            real_name=u["real_name"],
            display_name=u["display_name"],
            profile_image=u.get("profile_image", ""),
        )
        for u in users
    ]


@router.post("/slack-users/fetch-all")
async def post_slack_users_fetch_all(
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """Load every Slack workspace member (all API pages) into memory and GCS (bot workspace).

    Use after Slack membership changes. Periodic background sync also updates GCS. Requires Slack
    ``users:read`` (and a user token with access to the full roster in large workspaces).
    """
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first to list workspace users.",
        )
    cache_key = _slack_users_cache_key(notification_service, admin_user)
    try:
        slack_users = await notification_service.list_slack_workspace_users(slack_token)
    except SlackUsersListError as e:
        logger.warning("Slack users.list failed (fetch-all): %s", e)
        raise _http_slack_member_list_unavailable() from e
    ts = time.time()
    _slack_users_cache[cache_key] = {
        "users": slack_users,
        "next_cursor": None,
        "fetched_at": ts,
        "is_complete": True,
    }
    _persist_server_slack_roster_to_gcs(cache_key, slack_users, ts)
    return {"total": len(slack_users)}


@router.get("/slack-channels")
async def admin_list_slack_channels(
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """List Slack channels (public + private) for admin pickers via ``conversations.list``."""
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first, or configure SLACK_BOT_TOKEN on the server.",
        )
    channels, err = await notification_service.list_slack_conversations_for_admin(slack_token)
    if err:
        raise HTTPException(
            status_code=503,
            detail=f"Could not list Slack channels: {err}",
        )
    return {"channels": channels}


@router.get("/slack-alerts")
async def admin_get_slack_alerts(
    _admin_user: dict = Depends(get_admin_user),
):
    """GitHub orgs configured for org scan and per-org Slack alert destinations (GCS JSON).

    ``mappings`` keys are GitHub org logins (lowercase). Values are Slack channel / conversation IDs.
    """
    doc = org_scan_slack_alerts_store.get()
    mappings: Dict[str, str] = {}
    if isinstance(doc, dict):
        raw = doc.get("mappings")
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(k, str) and isinstance(v, str) and v.strip():
                    mappings[k.strip().lower()] = v.strip()

    settings = get_settings()
    orgs_out: List[Dict[str, Any]] = []
    for o in settings.org_scan_github_orgs or []:
        o = (o or "").strip()
        if not o:
            continue
        lk = o.lower()
        orgs_out.append(
            {
                "github_org": o,
                "slack_destination_id": mappings.get(lk),
            }
        )
    orgs_out.sort(key=lambda x: (x.get("github_org") or "").lower())
    return {
        "updated_at": doc.get("updated_at") if isinstance(doc, dict) else None,
        "orgs": orgs_out,
    }


@router.patch("/slack-alerts")
async def admin_patch_slack_alert(
    body: SlackAlertMappingPatchBody,
    _admin_user: dict = Depends(get_admin_user),
):
    """Set or clear the Slack destination ID for one org-scan GitHub organization."""
    dest = _validate_slack_destination_id_value(body.slack_destination_id)
    org_raw = (body.github_org or "").strip()
    if not org_raw:
        raise HTTPException(status_code=400, detail="github_org is required")

    allowed = {
        (x or "").strip().lower()
        for x in (get_settings().org_scan_github_orgs or [])
        if (x or "").strip()
    }
    if org_raw.lower() not in allowed:
        raise HTTPException(
            status_code=404,
            detail="GitHub organization is not in the configured org scan list (ORG_SCAN_GITHUB_ORGS).",
        )

    key = org_raw.lower()
    doc = org_scan_slack_alerts_store.get()
    if not isinstance(doc, dict):
        doc = {}
    prev_maps = doc.get("mappings")
    mappings: Dict[str, str] = {}
    if isinstance(prev_maps, dict):
        for k, v in prev_maps.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                mappings[k.strip().lower()] = v.strip()

    if dest is None:
        mappings.pop(key, None)
    else:
        mappings[key] = dest

    doc["mappings"] = mappings
    doc["updated_at"] = now_iso()
    org_scan_slack_alerts_store.set(doc)
    return {"ok": True, "github_org": org_raw, "slack_destination_id": dest}


@router.get("/maintainer-slack-mappings", response_model=List[MaintainerSlackRow])
async def list_maintainer_slack_mappings(
    _admin_user: dict = Depends(get_admin_user),
):
    """List GitHub maintainers from ``data/maintainers.json`` when populated, else repositories."""
    counts, display = _slack_ui_maintainer_counts_and_display()
    rows: List[MaintainerSlackRow] = []
    for key in sorted(counts.keys()):
        rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
        rows.append(
            MaintainerSlackRow(
                github_login=display[key],
                repo_count=counts[key],
                mapped_slack_id=rec.get("slack_user_id") if rec else None,
                mapped_slack_username=rec.get("slack_username") if rec else None,
                mapped_slack_display_name=rec.get("slack_display_name") if rec else None,
                mapped_slack_image=rec.get("slack_image") if rec else None,
                inactive=bool(rec.get("inactive")) if rec else False,
            )
        )
    return rows


@router.get("/maintainers.json")
async def admin_get_maintainers_json(
    _admin_user: dict = Depends(get_admin_user),
    download: bool = Query(
        False,
        description='If true, suggest saving the response as maintainers.json (Content-Disposition attachment).',
    ),
):
    """Incremental org-scan maintainer registry in GCS (``data/maintainers.json``).

    Updated after each repository as the scan runs — does not depend on re-reading all of
    ``repositories.json``.
    """
    from services.maintainers_registry import build_maintainers_json_payload

    payload = build_maintainers_json_payload()
    if download:
        return JSONResponse(
            content=payload,
            headers={
                "Content-Disposition": 'attachment; filename="maintainers.json"',
            },
        )
    return payload


@router.get("/maintainers-unified")
async def admin_get_maintainers_unified(
    _admin_user: dict = Depends(get_admin_user),
):
    """Full maintainer union across orgs (registry + all org-scanned repos) for admin pickers."""
    return build_unified_maintainers_for_picker()


@router.post("/maintainer-slack-mappings/match-by-email")
@router.post("/maintainer-slack-mappings/match-by-email/")
async def match_maintainer_slack_mappings_by_email(
    _admin_user: dict = Depends(get_admin_user),
    org_scan_service=Depends(get_org_scan_service),
):
    """Start a background email match. The page polls GET on this path for progress.

    Registered before ``/{github_login:path}`` so this path is not captured as a login.
    Returns immediately. A second start while a job is running does not start another one
    (``started`` is false and ``running`` stays true). A missing bot token is HTTP 503
    before any job is stored. Inactive rows and rows that already have a Slack id are left
    as they are. The bot token needs the ``users:read.email`` scope.
    """
    from services.email_slack_mapping import SlackEmailMappingError, start_email_match_job

    if org_scan_service is None:
        raise HTTPException(status_code=503, detail="Organization scan is not available.")
    try:
        return await start_email_match_job(org_scan_service)
    except SlackEmailMappingError as exc:
        raise HTTPException(status_code=503, detail=exc.detail) from exc


@router.get("/maintainer-slack-mappings/match-by-email")
@router.get("/maintainer-slack-mappings/match-by-email/")
async def maintainer_slack_email_match_status(
    _admin_user: dict = Depends(get_admin_user),
):
    """Current Match by email job: who is being processed, and whether it is still running.

    Registered before ``/{github_login:path}`` so this path is not captured as a login.
    """
    from services.email_slack_mapping import email_match_job_status

    return email_match_job_status()


@router.put("/maintainer-slack-mappings/{github_login:path}")
async def put_maintainer_slack_mapping(
    github_login: str,
    body: MaintainerSlackMappingBody,
    _admin_user: dict = Depends(get_admin_user),
):
    """Map a GitHub maintainer login (from stored repos) to a Slack workspace user."""
    key = github_login.strip().lower()
    if not key or "/" in key:
        raise HTTPException(status_code=400, detail="Invalid GitHub login.")
    counts, display = _slack_ui_maintainer_counts_and_display()
    if key not in counts:
        raise HTTPException(
            status_code=404,
            detail="This GitHub user is not a stored user-maintainer on any repository.",
        )
    canonical = display[key]
    record_id = _maintainer_mapping_record_id(key)
    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
    payload: dict[str, Any] = {
        "github_login": canonical,
        "github_login_normalized": key,
        "slack_user_id": body.slack_user_id.strip(),
        "slack_username": body.slack_username.strip(),
        "slack_display_name": body.slack_display_name.strip(),
        "slack_image": (body.slack_image or "").strip(),
        # Assigning a Slack user always re-enables mentions for that mapping.
        "inactive": False,
        "updated_at": now_iso(),
    }
    if existing:
        maintainer_slack_mappings_store.update(existing["id"], payload)
    else:
        maintainer_slack_mappings_store.insert({**payload, "id": record_id})
    return {"success": True}


@router.delete("/maintainer-slack-mappings/{github_login:path}")
async def delete_maintainer_slack_mapping(
    github_login: str,
    _admin_user: dict = Depends(get_admin_user),
):
    key = github_login.strip().lower()
    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
    if not existing:
        raise HTTPException(status_code=404, detail="No mapping for this maintainer.")
    maintainer_slack_mappings_store.delete(existing["id"])
    return {"success": True}


@router.patch("/maintainer-slack-mappings/{github_login:path}")
async def patch_maintainer_slack_mapping_inactive(
    github_login: str,
    body: MaintainerSlackInactivePatchBody,
    _admin_user: dict = Depends(get_admin_user),
):
    """Mark inactive (no @mentions in scan alerts) or reactivate.

    Inactive **without** a Slack user is stored as a stub row (empty ``slack_user_id``) so former
    maintainers are still excluded from ``@login`` fallbacks. Reactivating a stub deletes the row.
    """
    key = github_login.strip().lower()
    if not key or "/" in key:
        raise HTTPException(status_code=400, detail="Invalid GitHub login.")
    counts, display = _slack_ui_maintainer_counts_and_display()
    if key not in counts:
        raise HTTPException(
            status_code=404,
            detail="This GitHub user is not a stored user-maintainer on any repository.",
        )
    canonical = display[key]
    record_id = _maintainer_mapping_record_id(key)
    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key)

    if body.inactive:
        if existing:
            maintainer_slack_mappings_store.update(existing["id"], {"inactive": True})
        else:
            maintainer_slack_mappings_store.insert(
                {
                    "id": record_id,
                    "github_login": canonical,
                    "github_login_normalized": key,
                    "slack_user_id": "",
                    "slack_username": "",
                    "slack_display_name": "",
                    "slack_image": "",
                    "inactive": True,
                }
            )
        return {"success": True, "inactive": True}

    if not existing:
        raise HTTPException(
            status_code=404,
            detail="No inactive flag or mapping for this maintainer.",
        )
    sid = (existing.get("slack_user_id") or "").strip()
    if not sid:
        maintainer_slack_mappings_store.delete(existing["id"])
    else:
        maintainer_slack_mappings_store.update(existing["id"], {"inactive": False})
    return {"success": True, "inactive": False}


@router.post("/maintainer-slack-mappings/{github_login:path}/nudge")
async def nudge_maintainer_slack_mapping(
    github_login: str,
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """DM the mapped Slack user for this maintainer (same template as user nudge-mapped)."""
    from config import get_settings

    settings = get_settings()
    key = github_login.strip().lower()
    rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
    if not rec or not rec.get("slack_user_id"):
        raise HTTPException(status_code=400, detail="No Slack mapping for this maintainer.")
    if rec.get("inactive"):
        raise HTTPException(
            status_code=400,
            detail="This maintainer mapping is inactive — reactivate it before sending a nudge.",
        )
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first to send nudges.",
        )
    success, error_message = await notification_service.send_nudge_to_slack_user_id(
        slack_token=slack_token,
        slack_user_id=rec["slack_user_id"],
        app_url=settings.frontend_url,
    )
    if not success:
        raise HTTPException(status_code=500, detail=f"Failed to send nudge: {error_message}")
    return {"success": True, "message": "Nudge sent via maintainer Slack mapping"}


class NudgeBySlackUsernameRequest(BaseModel):
    """Request body for nudge (by Slack username or user ID)."""
    slack_username: str | None = Field(None, description="Slack handle or display name (for manual entry)")
    slack_user_id: str | None = Field(None, description="Slack user ID (when selected from dropdown)")


@router.post("/nudge-by-slack-username")
async def nudge_by_slack_username(
    body: NudgeBySlackUsernameRequest,
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """Nudge a dev by Slack (they don't need to have connected Slack in the app).
    
    Provide either slack_user_id (from dropdown) or slack_username (manual). Uses admin's Slack.
    """
    from config import get_settings
    settings = get_settings()
    
    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first so we can look up users in your workspace and send the nudge.",
        )
    
    if body.slack_user_id:
        slack_user_id = body.slack_user_id.strip()
    elif body.slack_username:
        slack_user_id = await notification_service.lookup_slack_user_id_by_username(
            slack_token, body.slack_username
        )
        if not slack_user_id:
            raise HTTPException(
                status_code=404,
                detail=f"Slack user '{body.slack_username}' not found in your workspace. Try their Slack handle (e.g. jane) or display name.",
            )
    else:
        raise HTTPException(status_code=400, detail="Provide slack_user_id or slack_username.")
    
    success, error_message = await notification_service.send_nudge_to_slack_user_id(
        slack_token=slack_token,
        slack_user_id=slack_user_id,
        app_url=settings.frontend_url,
    )
    if not success:
        raise HTTPException(status_code=500, detail=f"Failed to send nudge: {error_message}")
    
    return {"success": True, "message": "Nudge sent successfully"}


class SlackMappingRequest(BaseModel):
    slack_user_id: str
    slack_username: str
    slack_display_name: str
    slack_image: str = ""


@router.post("/users/{user_id}/slack-mapping")
async def set_slack_mapping(
    user_id: str,
    body: SlackMappingRequest,
    admin_user: dict = Depends(get_admin_user),
):
    """Admin confirms a Slack mapping for a user who hasn't self-integrated.

    The mapping is stored only when the user has no real Slack integration.
    It will never override a user's own connected Slack account.
    """
    user = users_store.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.get("slack_user_id"):
        raise HTTPException(
            status_code=409,
            detail="User already has their own Slack integration — mapping not needed.",
        )
    users_store.update(user_id, {
        "slack_user_id_mapped": body.slack_user_id,
        "slack_username_mapped": body.slack_username,
        "slack_display_name_mapped": body.slack_display_name,
        "slack_image_mapped": body.slack_image,
    })
    return {"success": True}


@router.delete("/users/{user_id}/slack-mapping")
async def remove_slack_mapping(
    user_id: str,
    admin_user: dict = Depends(get_admin_user),
):
    """Remove admin-assigned Slack mapping from a user."""
    user = users_store.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    users_store.update(user_id, {
        "slack_user_id_mapped": None,
        "slack_username_mapped": None,
        "slack_display_name_mapped": None,
        "slack_image_mapped": None,
    })
    return {"success": True}


@router.post("/users/{user_id}/nudge-mapped")
async def nudge_mapped_user(
    user_id: str,
    admin_user: dict = Depends(get_admin_user),
    notification_service=Depends(get_notification_service),
):
    """Send a nudge to a user via the admin-confirmed Slack mapping.

    Uses the admin's Slack token. Only works when the user has a confirmed mapping
    and hasn't self-integrated Slack (which would take priority).
    """
    from config import get_settings
    settings = get_settings()

    user = users_store.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Real integration always takes priority
    if user.get("slack_user_id"):
        raise HTTPException(
            status_code=409,
            detail="User has their own Slack integration — use the standard nudge instead.",
        )

    slack_user_id = user.get("slack_user_id_mapped")
    if not slack_user_id:
        raise HTTPException(status_code=400, detail="No Slack mapping confirmed for this user.")

    slack_token, token_error = await notification_service._get_valid_slack_token(admin_user)
    if not slack_token:
        _raise_if_slack_server_token_bad(token_error)
        raise HTTPException(
            status_code=400,
            detail="Connect your Slack in Settings first to send nudges.",
        )

    success, error_message = await notification_service.send_nudge_to_slack_user_id(
        slack_token=slack_token,
        slack_user_id=slack_user_id,
        app_url=settings.frontend_url,
    )
    if not success:
        raise HTTPException(status_code=500, detail=f"Failed to send nudge: {error_message}")

    return {"success": True, "message": "Nudge sent via mapped Slack user"}


# ---------------------------------------------------------------------------
# Phase 2 — Organization-wide PAT scanning (admin)
# ---------------------------------------------------------------------------

# --- Admin Monitored repositories → Generate Fix (dismissability; not part of org repo discovery scan) ---


async def _admin_generate_fix_dismiss_job(repository_id: str) -> None:
    """Background: **low-severity** open issues only; uses ``GITHUB_ORG_SCAN_TOKEN``. Does not touch Issues UI flow."""
    from main import app

    settings = get_settings()
    github_service = app.state.github_service
    ai_service = app.state.ai_service
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        return
    # GitHub App installation token for the repo's org (PAT fallback).
    try:
        token = await github_service.get_org_scan_token(repo.get("owner"))
    except Exception as e:
        repositories_store.update(
            repository_id,
            {
                "admin_dismiss_scan_status": "error",
                "admin_dismiss_scan_error": f"No GitHub App nor GITHUB_ORG_SCAN_TOKEN: {e}",
            },
        )
        return
    repositories_store.update(
        repository_id,
        {
            "admin_dismiss_scan_status": "running",
            "admin_dismiss_scan_error": None,
        },
    )
    try:
        issues = security_issues_store.find_many(repository_id=repository_id)
        open_issues = [
            i
            for i in issues
            if i.get("status") != "dismissed"
            and (i.get("severity") or "medium").lower() == "low"
        ]
        for issue in open_issues:
            await analyze_single_issue_with_token(
                github_service,
                ai_service,
                issue,
                repo,
                token,
                skip_if_done=True,
            )
        repositories_store.update(
            repository_id,
            {
                "admin_dismiss_scan_status": "done",
                "admin_dismiss_scan_error": None,
            },
        )
    except Exception as exc:
        repositories_store.update(
            repository_id,
            {
                "admin_dismiss_scan_status": "error",
                "admin_dismiss_scan_error": str(exc),
            },
        )


class BulkDismissOrgBody(BaseModel):
    issue_ids: List[str] = Field(..., min_length=1)
    comment: Optional[str] = None


class MaintainerDisplayLoginsPatchBody(BaseModel):
    """Replace displayed maintainer GitHub logins for an org-scanned repo (picker = maintainers.json / registry)."""

    maintainer_display_logins: List[str] = Field(default_factory=list, max_length=64)


class SlackMentionIgnoreLoginsPatchBody(BaseModel):
    """GitHub logins omitted from Slack @mentions for this repo; does not change maintainer lists."""

    slack_mention_ignore_logins: List[str] = Field(default_factory=list, max_length=64)


def _allowed_slack_ignore_github_logins_normalized(repo: dict) -> set[str]:
    """Normalized logins allowed on per-repo Slack ignore (unified org list + this repo's maintainers)."""
    allowed = set(_merged_allowed_github_logins_for_picker().keys())
    for x in repo.get("maintainer_display_logins") or []:
        nk = str(x).strip().lstrip("@").lower()
        if nk:
            allowed.add(nk)
    for m in repo.get("maintainers") or []:
        if isinstance(m, dict) and m.get("kind") == "user":
            lg = (m.get("login") or "").strip().lower()
            if lg:
                allowed.add(lg)
    return allowed


def _canonical_slack_ignore_login(nk: str, repo: dict, registry: Dict[str, str]) -> str:
    if nk in registry:
        return registry[nk]
    for x in repo.get("maintainer_display_logins") or []:
        xs = str(x).strip()
        if xs.lower() == nk:
            return xs
    for m in repo.get("maintainers") or []:
        if isinstance(m, dict) and m.get("kind") == "user":
            lg = (m.get("login") or "").strip()
            if lg.lower() == nk:
                return lg
    return nk


def _allowed_github_logins_for_maintainer_picker() -> Dict[str, str]:
    """Normalized lowercase GitHub login -> canonical display string (maintainers.json or repo aggregate)."""
    _, display = _slack_ui_maintainer_counts_and_display()
    return dict(display)


def _merged_allowed_github_logins_for_picker() -> Dict[str, str]:
    """Union of Slack UI maintainer map and :func:`build_unified_maintainers_for_picker` (all org-scanned repos)."""
    out = dict(_allowed_github_logins_for_maintainer_picker())
    try:
        uni = build_unified_maintainers_for_picker()
        for m in uni.get("maintainers") or []:
            if not isinstance(m, dict):
                continue
            k = (m.get("github_login_normalized") or "").strip().lower()
            gl = (m.get("github_login") or "").strip()
            if k and gl:
                out.setdefault(k, gl)
    except Exception:
        logger.exception("_merged_allowed_github_logins_for_picker: unified merge failed")
    return out


@router.patch("/repositories/{repository_id}/maintainer-display-logins")
async def admin_patch_maintainer_display_logins(
    repository_id: str,
    body: MaintainerDisplayLoginsPatchBody,
    admin_user: dict = Depends(get_admin_user),
):
    """Update ``maintainer_display_logins`` and user rows in ``maintainers`` for an org-scanned repository."""
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        raise HTTPException(status_code=404, detail="Repository not found or not org-scanned")

    from services.repo_maintainers import (
        UnknownMaintainerLogin,
        apply_repo_maintainer_display_logins,
    )

    allowed = _merged_allowed_github_logins_for_picker()
    if not allowed:
        raise HTTPException(
            status_code=400,
            detail="No maintainers in registry yet. Run an organization scan first.",
        )

    # Shared with the Slack agent's update_repo_maintainers so both write identical state.
    try:
        canonical = apply_repo_maintainer_display_logins(
            repository_id, repo, body.maintainer_display_logins, allowed
        )
    except UnknownMaintainerLogin as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    return {"ok": True, "maintainer_display_logins": canonical}


@router.patch("/repositories/{repository_id}/slack-mention-ignore-logins")
async def admin_patch_slack_mention_ignore_logins(
    repository_id: str,
    body: SlackMentionIgnoreLoginsPatchBody,
    admin_user: dict = Depends(get_admin_user),
):
    """Omit listed GitHub logins from Slack @mentions for this repo; maintainer rows are unchanged."""
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        raise HTTPException(status_code=404, detail="Repository not found or not org-scanned")

    allowed_nk = _allowed_slack_ignore_github_logins_normalized(repo)
    registry = _merged_allowed_github_logins_for_picker()

    seen: set[str] = set()
    canonical: List[str] = []
    for raw in body.slack_mention_ignore_logins:
        nk = str(raw).strip().lstrip("@").lower()
        if not nk:
            continue
        if nk not in allowed_nk:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown login (not in registry or this repo's maintainers): {raw}",
            )
        if nk in seen:
            continue
        seen.add(nk)
        canonical.append(_canonical_slack_ignore_login(nk, repo, registry))

    repositories_store.update(
        repository_id,
        {"slack_mention_ignore_logins": canonical},
    )
    return {"ok": True, "slack_mention_ignore_logins": canonical}


@router.post("/repositories/{repository_id}/analyze-dismissables")
async def admin_analyze_dismissables(
    repository_id: str,
    background_tasks: BackgroundTasks,
    admin_user: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Admin Monitored repos → Generate Fix: AI dismissability for **low** severity open issues (GitHub App / org PAT)."""
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        raise HTTPException(status_code=404, detail="Repository not found or not org-scanned")
    if (repo.get("admin_dismiss_scan_status") or "") == "running":
        raise HTTPException(status_code=409, detail="Dismissability analysis already running for this repository.")
    # Verify a token is resolvable (GitHub App installation token, or PAT fallback).
    try:
        await github_service.get_org_scan_token(repo.get("owner"))
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"No GitHub App nor GITHUB_ORG_SCAN_TOKEN configured: {e}",
        )
    background_tasks.add_task(_admin_generate_fix_dismiss_job, repository_id)
    return {"status": "started", "message": "Dismissability analysis started."}


@router.get("/repositories/{repository_id}/dismissable-issues")
async def admin_list_dismissable_issues(
    repository_id: str,
    admin_user: dict = Depends(get_admin_user),
):
    """Low-severity open issues marked dismissable by AI (Admin Generate Fix / bulk dismiss)."""
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        raise HTTPException(status_code=404, detail="Repository not found or not org-scanned")
    issues = security_issues_store.find_many(repository_id=repository_id)
    out: List[dict] = []
    for i in issues:
        if i.get("status") == "dismissed":
            continue
        if (i.get("severity") or "medium").lower() != "low":
            continue
        if not (i.get("ai_dismissable") and i.get("ai_dismiss_analysis_status") == "done"):
            continue
        out.append(
            {
                "id": i["id"],
                "title": i.get("title", ""),
                "type": i.get("type", "dependabot"),
                "severity": i.get("severity", "medium"),
                "ai_dismiss_reason": i.get("ai_dismiss_reason"),
                "ai_dismiss_explanation": i.get("ai_dismiss_explanation") or "",
            }
        )
    return {"issues": out}


@router.post("/repositories/{repository_id}/bulk-dismiss")
async def admin_bulk_dismiss_org_issues(
    repository_id: str,
    body: BulkDismissOrgBody,
    admin_user: dict = Depends(get_admin_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Admin bulk dismiss (low severity only); GitHub App / org PAT + stored AI reasons. Separate from Issues page dismiss."""
    repo = repositories_store.get_by_id(repository_id)
    if not repo or not repo.get("org_scan_included"):
        raise HTTPException(status_code=404, detail="Repository not found or not org-scanned")
    owner = repo["owner"]
    # GitHub App installation token for the repo's org (PAT fallback).
    try:
        token = await github_service.get_org_scan_token(owner)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"No GitHub App nor GITHUB_ORG_SCAN_TOKEN configured: {e}")
    name = repo["name"]
    dismissed: List[str] = []
    failed: List[dict] = []
    for iid in body.issue_ids:
        issue = security_issues_store.get_by_id(iid)
        if not issue or issue.get("repository_id") != repository_id:
            failed.append({"issue_id": iid, "error": "Issue not found in this repository"})
            continue
        if issue.get("status") == "dismissed":
            failed.append({"issue_id": iid, "error": "Already dismissed"})
            continue
        if not issue.get("ai_dismissable"):
            failed.append({"issue_id": iid, "error": "Not marked dismissable by AI"})
            continue
        if (issue.get("severity") or "medium").lower() != "low":
            failed.append({"issue_id": iid, "error": "Admin bulk dismiss is limited to low severity"})
            continue
        reason = issue.get("ai_dismiss_reason")
        if not reason:
            failed.append({"issue_id": iid, "error": "No dismiss reason stored"})
            continue
        try:
            alert_no = issue.get("github_alert_number", 0)
            itype = issue.get("type", "dependabot")
            if itype == "dependabot":
                success = await github_service.dismiss_dependabot_alert(
                    owner=owner,
                    repo=name,
                    alert_number=alert_no,
                    reason=reason,
                    token=token,
                )
            elif itype == "secret_scanning":
                success = await github_service.dismiss_secret_scanning_alert(
                    owner=owner,
                    repo=name,
                    alert_number=alert_no,
                    reason=reason,
                    token=token,
                )
            else:
                success = await github_service.dismiss_code_scanning_alert(
                    owner=owner,
                    repo=name,
                    alert_number=alert_no,
                    reason=reason,
                    token=token,
                )
            if success:
                security_issues_store.update(
                    issue["id"],
                    {
                        "status": "dismissed",
                        "dismissed_reason": reason,
                        "dismissed_at": now_iso(),
                    },
                )
                dismissed.append(iid)
            else:
                failed.append({"issue_id": iid, "error": "GitHub API returned failure"})
        except Exception:
            # The exception text can include upstream URLs and response bodies.
            # Keep it in the server log and return a generic message to the admin client.
            logger.exception("Admin bulk dismiss failed for issue %s", iid)
            failed.append({"issue_id": iid, "error": "Could not dismiss this issue"})
    return {"dismissed": dismissed, "failed": failed}


class AdminScanSettingsPatchBody(BaseModel):
    """Partial update for org-wide automatic scan schedule (admin)."""

    interval_days: Optional[int] = None
    auto_scan_enabled: Optional[bool] = None
    scan_hour: Optional[int] = None
    scan_minute: Optional[int] = None


@router.get("/scan-settings")
async def admin_get_scan_settings(
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Org scan cadence and auto-scan toggle (persisted in GCS)."""
    maybe_clear_stale_org_scan_progress(org_scan_service)
    prog = org_scan_progress_store.get()
    scanning = bool(prog.get("scanning"))
    return get_admin_scan_settings_dict(scanning=scanning)


@router.patch("/scan-settings")
async def admin_patch_scan_settings(
    body: AdminScanSettingsPatchBody,
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Update org scan interval, local run time (SCHEDULE_TIMEZONE), and/or auto-scan switch."""
    maybe_clear_stale_org_scan_progress(org_scan_service)
    if (
        body.interval_days is None
        and body.auto_scan_enabled is None
        and body.scan_hour is None
        and body.scan_minute is None
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "Provide at least one of: interval_days, auto_scan_enabled, "
                "scan_hour, scan_minute"
            ),
        )
    raw_before = org_scan_schedule_store.get()
    doc_before = raw_before if isinstance(raw_before, dict) else {}
    prev_interval = interval_days_from_doc(doc_before)
    prev_auto = auto_scan_enabled_from_doc(doc_before)
    prev_h, prev_m = scan_time_local_from_doc(doc_before)

    try:
        result = apply_admin_scan_settings_patch(
            interval_days=body.interval_days,
            auto_scan_enabled=body.auto_scan_enabled,
            scan_hour=body.scan_hour,
            scan_minute=body.scan_minute,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    new_interval = int(result.get("interval_days") or prev_interval)
    new_auto = bool(result.get("auto_scan_enabled"))
    new_h = int(result.get("scan_hour", prev_h))
    new_m = int(result.get("scan_minute", prev_m))
    changed = (
        prev_interval != new_interval
        or prev_auto != new_auto
        or prev_h != new_h
        or prev_m != new_m
    )
    if changed:
        detail = (
            f"Scan interval {prev_interval} → {new_interval} day(s); "
            f"automatic scanning {'on' if prev_auto else 'off'} → {'on' if new_auto else 'off'}; "
            f"time {get_settings().schedule_timezone} {prev_h:02d}:{prev_m:02d} → {new_h:02d}:{new_m:02d}"
        )
        ts = now_iso()
        admin_audit_store.insert(
            {
                "action": "scan_settings_change",
                "admin_user_id": admin_user.get("id"),
                "admin_github_username": (admin_user.get("github_username") or "").strip(),
                "target_user_id": "",
                "target_github_username": "org_scan_schedule",
                "from_role": None,
                "to_role": None,
                "detail": detail,
                "created_at": ts,
            }
        )
    return result


@router.get("/org-repositories")
async def admin_get_org_repositories(
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Repositories from the last org scan; includes live scan progress while a run is active."""
    maybe_clear_stale_org_scan_progress(org_scan_service)

    doc = org_scan_repos_snapshot_store.get()
    raw_repos = doc.get("repos") or []

    org_repo_ids = {
        r["id"]
        for r in repositories_store.get_all()
        if r.get("org_scan_included") and r.get("id")
    }
    snapshot_ids = {r.get("id") for r in raw_repos if r.get("id")}

    # Rebuild when the persisted snapshot is missing rows, stale, or out of sync with the DB.
    # (Previously we only handled an empty snapshot; a partial GCS doc could leave the UI stuck
    # at e.g. 81 repos while hundreds exist in repositories_store.)
    needs_rebuild = False
    if not org_repo_ids:
        needs_rebuild = bool(raw_repos)
    else:
        needs_rebuild = not raw_repos or org_repo_ids != snapshot_ids

    if needs_rebuild:
        org_scan_service.flush_snapshots(set())
        doc = org_scan_repos_snapshot_store.get()
        raw_repos = doc.get("repos") or []

    prog = org_scan_progress_store.get()
    # Stale-reset text was mistakenly stored in ``error`` (renders as red). Scrub once from GCS.
    if (
        isinstance(prog, dict)
        and not prog.get("scanning")
        and isinstance(prog.get("error"), str)
        and "no active worker" in prog["error"].lower()
    ):
        org_scan_progress_store.patch({"error": None})
        prog = org_scan_progress_store.get()

    completed_raw = prog.get("completed_full_names")
    completed_full_names = (
        list(completed_raw)
        if isinstance(completed_raw, list)
        else []
    )
    scan = {
        "scanning": bool(prog.get("scanning")),
        "current_full_name": prog.get("current_full_name"),
        "repos_completed": int(prog.get("repos_completed") or 0),
        "repos_total": int(prog.get("repos_total") or 0),
        "last_completed_full_name": prog.get("last_completed_full_name"),
        "completed_full_names": completed_full_names,
        "error": prog.get("error"),
        "started_at": prog.get("started_at"),
        "cancel_requested": bool(prog.get("cancel_requested")),
    }
    schedule = build_schedule_api_dict(scanning=bool(prog.get("scanning")))
    repos = []
    for row in raw_repos:
        r = dict(row)
        rid = r.get("id")
        if rid:
            r["workflow_status"] = org_scan_service._repo_workflow_status(rid)
            live = repositories_store.get_by_id(rid)
            if live:
                r["dismissable_count"] = count_dismissable_open_issues(rid)
                r["dismiss_scan_status"] = live.get("admin_dismiss_scan_status") or "idle"
                r["dismiss_scan_error"] = live.get("admin_dismiss_scan_error")
                r["maintainer_display_logins"] = live.get("maintainer_display_logins") or []
                r["slack_mention_ignore_logins"] = live.get("slack_mention_ignore_logins") or []
                r["maintainer_opt_out_logins"] = live.get("maintainer_opt_out_logins") or []
                # Snapshot ``counts`` go stale after scans remove/insert issues in the store; badges
                # must match GET /issues for the same repo + severity.
                live_counts = org_scan_service._issue_counts(rid)
                r["counts"] = live_counts
                r["open_issues_total"] = live_counts["total"]
        repos.append(r)
    return {
        "updated_at": doc.get("updated_at"),
        "repos": repos,
        "scan": scan,
        "schedule": schedule,
    }


@router.post("/org-repositories/{repository_id}/rescan")
async def admin_rescan_single_org_repository(
    repository_id: str,
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Rescan one org-included repository in the background (full maintainer refresh + security scan)."""
    result = org_scan_service.start_single_repo_rescan_background(repository_id)
    if not result.get("ok"):
        err = result.get("error")
        if err == "not_found":
            raise HTTPException(
                status_code=404,
                detail="Repository not found or not included in organization scan.",
            )
        if err == "org_scan_in_progress":
            raise HTTPException(
                status_code=409,
                detail="Organization scan is in progress. Try again when it finishes.",
            )
        if err == "already_running":
            raise HTTPException(
                status_code=409,
                detail="A rescan is already running for this repository.",
            )
        if err == "no_token":
            raise HTTPException(
                status_code=503,
                detail="Organization scan token is not configured on the server.",
            )
        if err == "invalid_id":
            raise HTTPException(status_code=400, detail="Invalid repository id.")
        raise HTTPException(status_code=500, detail="Could not start rescan.")
    return JSONResponse(
        status_code=202,
        content={"status": "accepted", "repository_id": repository_id},
    )


@router.get("/org-scan/snapshots")
async def admin_get_org_scan_snapshots(
    admin_user: dict = Depends(get_admin_user),
):
    """Full snapshot documents: issues JSON and issue-id → repository map."""
    return {
        "repos_document": org_scan_repos_snapshot_store.get(),
        "issues_document": org_scan_issues_snapshot_store.get(),
        "issue_repo_map_document": org_scan_issue_repo_map_store.get(),
    }


@router.post("/org-scan")
async def admin_trigger_org_scan(
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Run a full organization scan in the background; snapshots update after each repository.

    Always stops any in-flight scan on this worker first so GCS progress resets to 0 / … and
    the previous task cannot keep writing ``repos_completed`` from mid-run.
    """

    result = await start_org_scan_background(org_scan_service)
    if not result.get("ok"):
        if result.get("error") == "timeout_cancel":
            raise HTTPException(
                status_code=503,
                detail=(
                    "Previous organization scan did not stop in time; try again in a moment or "
                    "use Cancel scan and wait for it to finish."
                ),
            )
        raise HTTPException(
            status_code=503,
            detail="Organization scan is still active; try again.",
        )
    return {
        "status": "started",
        "message": "Organization scan started.",
    }


@router.post("/org-scan/cancel")
async def admin_cancel_org_scan(
    admin_user: dict = Depends(get_admin_user),
    org_scan_service: OrgScanService = Depends(get_org_scan_service),
):
    """Request cooperative cancellation of the in-progress organization scan."""

    if org_scan_service.request_cancel_scan():
        return {
            "status": "requested",
            "message": "Cancellation requested; scan will stop after the current repository.",
        }
    return {
        "status": "idle",
        "message": "No organization scan is in progress.",
    }

