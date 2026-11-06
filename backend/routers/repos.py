"""Repository management router."""

import asyncio
import logging
import re
import time
from typing import AbstractSet, Any, Dict, List, Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from models import (
    RepositoryInfo,
    RepositoryResponse,
    SubscriptionResponse,
    OtherSubscriber,
    repositories_store,
    subscriptions_store,
    security_issues_store,
    fix_suggestions_store,
    bulk_fix_suggestions_store,
    generate_id,
    now_iso,
)
from models.schemas import SubscriptionFrequency
from services import GitHubService, ScannerService
from services.cron_service import calculate_next_scan_at
from services.github_service import UnsafeRepoWritePath, pr_attribution_footer
from services.dependency_name_guard import (
    format_npm_allowlist_for_prompt,
    validate_bulk_fix_against_dep_allowlist,
)
from config import get_settings
from services.rate_limit import rate_limited
from deps import (
    get_current_user,
    get_github_service,
    get_scanner_service,
    is_admin_user,
    is_super_admin_user,
)
from services.repo_access import (
    allowed_fix_paths_for_issues,
    guard_fix_path,
    resolve_github_action_token,
    user_has_live_repo_write,
    user_is_scanned_org_member,
    user_may_access_org_scanned_repo,
    user_may_access_org_scanned_repo_or_live_github_write,
)
from services.issue_dismiss_analysis import is_admin_pipeline_dismissable_issue

router = APIRouter()
logger = logging.getLogger(__name__)

# GitHub owner / repository name characters; "." and ".." are rejected separately.
_GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _org_scan_slack_bulk_fix_actions_block(repository_id: str, base_app: str) -> Dict[str, Any]:
    """Slack Block Kit actions — same deep links as scheduled scan DMs (remote vs local tab)."""
    base = (base_app or "").rstrip("/")
    return {
        "type": "actions",
        "elements": [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "🤖 Fix with AI", "emoji": True},
                "style": "primary",
                "url": f"{base}/app/repos?bulkFix={repository_id}&tab=remote",
            },
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Copy Fix Prompt", "emoji": True},
                "url": f"{base}/app/repos?bulkFix={repository_id}&tab=local",
            },
        ],
    }


def _stats_critical_int(stats: Any) -> int:
    """Bulk-fix ``stats`` object or dict from GCS."""
    if stats is None:
        return 0
    if isinstance(stats, dict):
        return int(stats.get("critical") or 0)
    return int(getattr(stats, "critical", 0) or 0)


def _critical_issue_count_phrase(n: int) -> str:
    """e.g. *1 critical issue* / *2 critical issues* (bold in Slack mrkdwn)."""
    n = max(0, int(n))
    if n == 1:
        return "*1 critical issue*"
    return f"*{n} critical issues*"


def _format_open_issues_compact_slack(counts: Dict[str, int]) -> str:
    """One line, e.g. ``[🔴 High — 5] [🟢 Low — 14]`` — saves vertical space vs ASCII tables."""
    order = (
        ("critical", "🟣", "Critical"),
        ("high", "🔴", "High"),
        ("medium", "🟡", "Medium"),
        ("low", "🟢", "Low"),
    )
    parts: list[str] = []
    for key, emoji, label in order:
        n = int(counts.get(key) or 0)
        if n > 0:
            parts.append(f"[{emoji} {label} — {n}]")
    return " ".join(parts) if parts else "No open issues"


async def _user_can_access_bulk_fix(
    current_user: dict,
    repo: dict,
    github_service: GitHubService,
) -> bool:
    """Read gate (stored bulk-fix state): no GitHub call is made with the App token."""
    if repo.get("org_scan_included"):
        # Deliberately NO app-role-admin bypass and no subscription shortcut: a subscription
        # row was push-checked only when created. Maintainers snapshot, super-admin, or live
        # push/admin. Admin UI visibility is a separate, read-only concern.
        return await user_may_access_org_scanned_repo_or_live_github_write(
            current_user,
            repo,
            repo.get("owner") or "",
            repo.get("name") or "",
            github_service,
        )
    return bool(
        subscriptions_store.find_one(
            repository_id=repo["id"],
            user_id=current_user["id"],
        )
    )


async def _user_can_write_bulk_fix(
    current_user: dict,
    repo: dict,
    github_service: GitHubService,
) -> bool:
    """Gate for bulk-fix actions that run with the org-wide App token (or change shared state).

    Org-scanned repos need **live** push/maintain/admin on GitHub (60s cache): neither a
    subscription row nor the maintainer snapshot (which includes security-manager roles)
    is enough. Other repos use the subscriber's own OAuth token, so GitHub enforces access.
    """
    if repo.get("org_scan_included"):
        return await user_has_live_repo_write(
            current_user,
            repo.get("owner") or "",
            repo.get("name") or "",
            github_service,
        )
    return bool(
        subscriptions_store.find_one(
            repository_id=repo["id"],
            user_id=current_user["id"],
        )
    )


_BULK_FIX_WRITE_DENIED = (
    "Write access to this repository on GitHub (push, maintain or admin) is required for bulk fixes."
)


async def _require_bulk_fix_write(
    current_user: dict, repo: dict, github_service: GitHubService
) -> None:
    """404 when the user cannot even see the repo; 403 when they can see it but cannot write."""
    if await _user_can_write_bulk_fix(current_user, repo, github_service):
        return
    if await _user_can_access_bulk_fix(current_user, repo, github_service):
        raise HTTPException(status_code=403, detail=_BULK_FIX_WRITE_DENIED)
    raise HTTPException(status_code=404, detail="Repository not found")


def _bulk_fix_allowed_paths(repository_id: str, state: Optional[dict]) -> set[str]:
    """Files a bulk fix may write: recorded at generation time, else derived from stored alerts."""
    recorded = (state or {}).get("allowed_files")
    if isinstance(recorded, list) and recorded:
        return {p for p in recorded if isinstance(p, str)}
    return allowed_fix_paths_for_issues(
        i
        for i in security_issues_store.find_many(repository_id=repository_id)
        if i.get("status") != "dismissed"
    )


def _filter_fixes_to_allowed_paths(
    fixes: Dict[str, str], allowed: AbstractSet[str], label: str
) -> tuple[Dict[str, str], List[str]]:
    """Keep only fixes whose path passes :func:`guard_fix_path`; returns (kept, rejected paths)."""
    kept: Dict[str, str] = {}
    rejected: List[str] = []
    for path, content in (fixes or {}).items():
        try:
            kept[guard_fix_path(path, allowed)] = content
        except UnsafeRepoWritePath as e:
            rejected.append(str(path))
            logger.warning("[Bulk Fix] %s: dropped fix for disallowed path: %s", label, e)
    return kept, rejected


def _resolve_repo_for_bulk_fix(repository_id: str) -> Optional[dict]:
    """Resolve repository by internal id, with GitHub-id fallback.

    Some historical/org-snapshot payloads can surface a GitHub numeric id in places
    that now expect the internal repository id. Accept both to avoid false 404s.
    """
    repo = repositories_store.get_by_id(repository_id)
    if repo:
        return repo
    rid = (repository_id or "").strip()
    if rid.isdigit():
        try:
            return repositories_store.find_one(github_id=int(rid))
        except Exception:
            return None
    return None


def _touch_bulk_fix_progress(repository_id: str) -> None:
    """Refresh ``updated_at`` so org-scan wait can tell live PR/AI work from orphaned state."""
    bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    if bf:
        bulk_fix_suggestions_store.update(bf["id"], {"updated_at": now_iso()})


class BulkFixStats(BaseModel):
    """Statistics for bulk fix."""
    total: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class BulkFixPRRequest(BaseModel):
    """Request body for creating a bulk fix PR."""
    fixes: Dict[str, str] = Field(..., description="Dictionary mapping file paths to fixed content")
    summary: str = Field(..., description="AI-generated summary of the fixes")
    stats: BulkFixStats = Field(..., description="Statistics about the issues being fixed")


class BulkFixClosePRRequest(BaseModel):
    """Request body for closing a bulk fix PR."""
    pr_number: int


class BulkFixGenerateRequest(BaseModel):
    """Request body for generating bulk fixes."""
    custom_instructions: str | None = None


def get_issue_counts(repository_id: str) -> dict:
    """Get issue counts by severity for a repository.
    
    Counts all non-dismissed issues (open, in_progress, fixed).
    """
    all_issues = security_issues_store.find_many(repository_id=repository_id)
    # Exclude dismissed issues to match the issues list behavior
    issues = [i for i in all_issues if i.get("status") != "dismissed"]
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    for issue in issues:
        severity = issue.get("severity", "medium")
        if severity in counts:
            counts[severity] += 1
        counts["total"] += 1
    return counts


@router.get("/available", response_model=list[RepositoryInfo])
async def list_available_repos(
    page: int = Query(1, ge=1),
    per_page: int = Query(100, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """List repositories available to the user from GitHub.

    Fetches ALL organization/collaborated repos with admin access.
    Personal repos under user's username are excluded.
    """
    github_token = current_user.get("_github_token")
    if not github_token:
        raise HTTPException(status_code=401, detail="GitHub token not available")

    # Service returns ALL admin-access, non-personal repos from all organizations
    repos = await github_service.get_user_repos(
        token=github_token,
        page=page,
        per_page=per_page,
    )

    return [RepositoryInfo(**repo) for repo in repos]


class RepoDirectoryEntry(BaseModel):
    """Lightweight row for the one-shot org repo directory (client-side search)."""

    id: str
    github_id: int
    owner: str
    name: str
    full_name: str
    private: bool = False
    open_issues_count: int = 0


# One-shot directory of every org-scanned repo, kept in process memory so typing in the
# search box never hits GitHub or rescans the store per keystroke. Rebuilt lazily after TTL.
_repo_directory_cache: dict[str, Any] = {"built_at": 0.0, "payload": None}
_REPO_DIRECTORY_TTL_SECONDS = 60 * 60  # refresh hourly


def _build_repo_directory() -> list[RepoDirectoryEntry]:
    rows = [r for r in repositories_store.get_all() if r.get("org_scan_included")]
    open_counts: dict[str, int] = {}
    for issue in security_issues_store.find_many():
        if issue.get("status") == "dismissed":
            continue
        rid = _norm_repo_id(issue.get("repository_id"))
        if rid:
            open_counts[rid] = open_counts.get(rid, 0) + 1
    rows.sort(key=lambda r: str(r.get("full_name") or "").lower())
    return [
        RepoDirectoryEntry(
            id=r["id"],
            github_id=r.get("github_id") or 0,
            owner=r.get("owner") or "",
            name=r.get("name") or "",
            full_name=r.get("full_name") or "",
            private=bool(r.get("private", False)),
            open_issues_count=open_counts.get(_norm_repo_id(r.get("id")), 0),
        )
        for r in rows
    ]


@router.get("/directory", response_model=list[RepoDirectoryEntry])
async def repo_directory(
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Every org-scanned repository in one response (scanned-org members only).

    The client fetches this once and filters locally while typing — no per-keystroke
    requests. Served from an in-process cache rebuilt at most hourly.
    """
    if not await user_is_scanned_org_member(current_user, github_service):
        raise HTTPException(
            status_code=403,
            detail="You must be a member of a scanned organization to list repositories",
        )
    now = time.monotonic()
    payload = _repo_directory_cache.get("payload")
    if payload is None or (now - _repo_directory_cache["built_at"]) > _REPO_DIRECTORY_TTL_SECONDS:
        payload = _build_repo_directory()
        _repo_directory_cache["payload"] = payload
        _repo_directory_cache["built_at"] = now
    return payload


@router.get("/search", response_model=list[RepositoryResponse])
async def search_repos(
    q: str = Query(..., min_length=2, description="Search query"),
    per_page: int = Query(30, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Search **all org-scanned repositories** by name (scanned-org members only).

    Searches our store, not the user's OAuth-visible repos — any org member can find any scanned
    repo and pin it to their list. Finding a repo grants read only; PR / bulk-fix endpoints keep
    their per-repo access checks.
    """
    if not await user_is_scanned_org_member(current_user, github_service):
        raise HTTPException(
            status_code=403,
            detail="You must be a member of a scanned organization to search repositories",
        )

    ql = q.strip().lower()
    matches = [
        r
        for r in repositories_store.get_all()
        if r.get("org_scan_included")
        and (
            ql in str(r.get("full_name") or "").lower()
            or ql in str(r.get("name") or "").lower()
        )
    ]
    matches.sort(key=lambda r: str(r.get("full_name") or "").lower())
    matches = matches[:per_page]

    user_id = current_user["id"]
    subscription_map = {
        sub["repository_id"]: sub
        for sub in subscriptions_store.find_many(user_id=user_id)
    }
    return _build_repository_responses(matches, subscription_map, current_user)


class SubscribeByUrlRequest(BaseModel):
    """Request body for subscribing to a repository by URL."""
    url: str


@router.post("/subscribe-by-url", response_model=RepositoryResponse)
async def subscribe_by_url(
    request: SubscribeByUrlRequest,
    frequency: SubscriptionFrequency = Query(SubscriptionFrequency.daily),
    schedule_hour: int = Query(9),
    schedule_day_of_week: Optional[int] = Query(None),
    schedule_day_of_month: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("scan")),
    github_service: GitHubService = Depends(get_github_service),
    scanner_service: ScannerService = Depends(get_scanner_service),
):
    """Subscribe to a repository by providing its GitHub URL.
    
    Accepts URLs in formats:
    - https://github.com/owner/repo
    - https://github.com/owner/repo.git
    - owner/repo
    """
    import re
    
    github_token = current_user.get("_github_token")
    if not github_token:
        raise HTTPException(status_code=401, detail="GitHub token not available")
    
    user_id = current_user["id"]
    url = request.url.strip()
    
    # Parse owner/repo from URL
    # Match: https://github.com/owner/repo or https://github.com/owner/repo.git or owner/repo
    patterns = [
        r"github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$",
        r"^([^/]+)/([^/]+)$",
    ]
    
    owner = None
    repo = None
    
    for pattern in patterns:
        match = re.search(pattern, url)
        if match:
            owner = match.group(1)
            repo = match.group(2)
            break
    
    if (
        not owner
        or not repo
        or not _GITHUB_NAME_RE.fullmatch(owner)
        or not _GITHUB_NAME_RE.fullmatch(repo)
        or owner in (".", "..")
        or repo in (".", "..")
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub URL format. Expected format: https://github.com/owner/repo or owner/repo"
        )
    
    # Get repository details
    try:
        github_repo = await github_service.get_repository(owner, repo, github_token)
    except HTTPException as e:
        raise e
    except Exception:
        logger.exception("subscribe-by-url: failed to fetch %s/%s", owner, repo)
        raise HTTPException(
            status_code=500,
            detail="Failed to fetch repository from GitHub. Please try again."
        )
    
    permissions = github_repo.get("permissions", {})
    # Allow users who can see security tab (push or admin access)
    if not (permissions.get("admin", False) or permissions.get("push", False)):
        raise HTTPException(
            status_code=403,
            detail="Push or admin access is required to monitor security alerts (you must be able to see the security tab)"
        )
    
    # Check if repository already exists (by github_id)
    # If it exists, reuse it; if not, create a new one
    # Multiple users can subscribe to the same repo
    existing_repo = repositories_store.find_one(
        github_id=github_repo["id"],
    )
    
    if existing_repo:
        repo_id = existing_repo["id"]
    else:
        repo_id = generate_id()
        repositories_store.insert({
            "id": repo_id,
            "github_id": github_repo["id"],
            "owner": github_repo["owner"]["login"],
            "name": github_repo["name"],
            "full_name": github_repo["full_name"],
            "private": github_repo["private"],
            "default_branch": github_repo.get("default_branch", "main"),
            "user_id": user_id,  # Store the first user who created the repo entry
        })
    
    # Check if current user already has a subscription to this repo
    existing_subscription = subscriptions_store.find_one(
        user_id=user_id,
        repository_id=repo_id,
    )
    
    if existing_subscription:
        raise HTTPException(
            status_code=400,
            detail=f"You are already subscribed to {github_repo['full_name']}"
        )
    
    sub_id = generate_id()
    next_scan_at = calculate_next_scan_at(
        frequency=frequency.value,
        schedule_hour=schedule_hour,
        schedule_day_of_week=schedule_day_of_week,
        schedule_day_of_month=schedule_day_of_month,
    )
    subscriptions_store.insert({
        "id": sub_id,
        "user_id": user_id,
        "repository_id": repo_id,
        "frequency": frequency.value,
        "enabled": True,
        "schedule_hour": schedule_hour,
        "schedule_day_of_week": schedule_day_of_week,
        "schedule_day_of_month": schedule_day_of_month,
        "next_scan_at": next_scan_at,
    })
    
    try:
        repo_data = repositories_store.get_by_id(repo_id)
        await scanner_service.scan_repository(
            repository=repo_data,
            token=github_token,
        )
    except Exception as e:
        print(f"Initial scan failed: {e}")
    
    counts = get_issue_counts(repo_id)
    subscription = subscriptions_store.get_by_id(sub_id)
    
    # Get other subscribers for this repo (excluding current user)
    from models import users_store
    all_repo_subscriptions = subscriptions_store.find_many(repository_id=repo_id)
    other_subscribers = []
    for sub in all_repo_subscriptions:
        if sub.get("user_id") != user_id:
            sub_user = users_store.get_by_id(sub.get("user_id"))
            if sub_user:
                github_username = sub_user.get("github_username") or ""
                if github_username:  # Only add if username exists
                    other_subscribers.append(OtherSubscriber(
                        github_username=github_username,
                        avatar_url=sub_user.get("avatar_url"),
                    ))
    
    repo_row = repositories_store.get_by_id(repo_id) or {}
    last_scan = repo_row.get("last_scan_at")
    return RepositoryResponse(
        id=repo_id,
        github_id=github_repo["id"],
        owner=github_repo["owner"]["login"],
        name=github_repo["name"],
        full_name=github_repo["full_name"],
        private=github_repo["private"],
        default_branch=github_repo.get("default_branch", "main"),
        org_scan_included=bool(repo_row.get("org_scan_included")),
        last_scan_at=last_scan,
        subscription=SubscriptionResponse(
            id=subscription["id"],
            repository_id=subscription["repository_id"],
            frequency=subscription["frequency"],
            enabled=subscription.get("enabled", True),
            schedule_hour=subscription.get("schedule_hour", 9),
            schedule_day_of_week=subscription.get("schedule_day_of_week"),
            schedule_day_of_month=subscription.get("schedule_day_of_month"),
            last_scan_at=last_scan,
            next_scan_at=subscription.get("next_scan_at"),
            created_at=subscription["created_at"],
        ),
        open_issues_count=counts["total"],
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        other_subscribers=other_subscribers,
    )


def _subscription_payload(repo: dict, subscription: dict | None) -> SubscriptionResponse | None:
    """Optional legacy per-user subscription. Org-maintainer visibility does not require a row."""
    if not subscription:
        return None
    last_scan = repo.get("last_scan_at")
    return SubscriptionResponse(
        id=subscription["id"],
        repository_id=subscription["repository_id"],
        frequency=subscription["frequency"],
        enabled=subscription.get("enabled", True),
        schedule_hour=subscription.get("schedule_hour", 9),
        schedule_day_of_week=subscription.get("schedule_day_of_week"),
        schedule_day_of_month=subscription.get("schedule_day_of_month"),
        last_scan_at=last_scan,
        next_scan_at=subscription.get("next_scan_at"),
        created_at=subscription["created_at"],
    )


def _norm_repo_id(value: object) -> str:
    return str(value or "").strip()


def _build_repository_responses(
    repos: list[dict],
    subscription_map: dict[str, dict],
    current_user: dict,
) -> list[RepositoryResponse]:
    """Store rows → ``RepositoryResponse`` list with non-dismissed issue counts attached.

    `subscription` is only for UI (schedule / enable toggle) — visibility never depends on it.
    `other_subscribers` is unused by the app — omitting avoids a second full subscriptions read
    + users_store read per request.

    ``can_write`` mirrors the write-path gates using stored data only (subscription row, or
    maintainers snapshot / super-admin for org-scanned repos) — no live GitHub call per row.
    A maintainer missing from a stale snapshot sees actions hidden until the next org scan,
    but the server-side live-write fallback would still allow them.
    """

    def _can_write(repo: dict) -> bool:
        if subscription_map.get(repo["id"]):
            return True
        if repo.get("org_scan_included"):
            return user_may_access_org_scanned_repo(current_user, repo)
        return False
    repo_id_set = frozenset(
        _norm_repo_id(r.get("id")) for r in repos if r.get("id")
    )
    if repo_id_set:
        # One store read + one pass over issues (avoid O(repos × issues) nested scans).
        repo_issues: dict[str, list] = {rid: [] for rid in repo_id_set}
        for issue in security_issues_store.find_many():
            if issue.get("status") == "dismissed":
                continue
            rid = _norm_repo_id(issue.get("repository_id"))
            if not rid or rid not in repo_id_set:
                continue
            repo_issues[rid].append(issue)
    else:
        repo_issues = {}

    def get_counts_for_repo(repo_id: str) -> dict:
        issues = repo_issues.get(repo_id, [])
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        for issue in issues:
            severity = issue.get("severity", "medium")
            if severity in counts:
                counts[severity] += 1
            counts["total"] += 1
        return counts

    result = []
    for repo in repos:
        subscription = subscription_map.get(repo["id"])
        counts = get_counts_for_repo(_norm_repo_id(repo.get("id")))
        result.append(
            RepositoryResponse(
                id=repo["id"],
                github_id=repo["github_id"],
                owner=repo["owner"],
                name=repo["name"],
                full_name=repo["full_name"],
                private=repo.get("private", False),
                default_branch=repo.get("default_branch", "main"),
                org_scan_included=bool(repo.get("org_scan_included")),
                last_scan_at=repo.get("last_scan_at"),
                subscription=_subscription_payload(repo, subscription),
                can_write=_can_write(repo),
                open_issues_count=counts["total"],
                critical_count=counts["critical"],
                high_count=counts["high"],
                medium_count=counts["medium"],
                low_count=counts["low"],
                other_subscribers=[],
            )
        )

    return result


@router.get("", response_model=list[RepositoryResponse])
async def list_subscribed_repos(
    names: Optional[str] = Query(
        None,
        description="Comma-separated repo full names the client has pinned (localStorage list)",
    ),
    ids: Optional[str] = Query(
        None, description="Comma-separated internal repo ids to include (deep links)"
    ),
    issue: Optional[str] = Query(
        None, description="Issue id whose repository should be included (deep links)"
    ),
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """List repositories for /app/repos.

    **Visibility** (what rows appear) does **not** use a live crawl of the user's OAuth repos —
    that crawl silently omits orgs that never approved the OAuth app (SAML), which made the list
    unreliable for normal accounts. Instead:

    - **Super-admin:** every **org-scanned** repository in our store (``org_scan_included``).

    - **Everyone else:** repos with a legacy subscription row, plus — for **scanned-org
      members** (checked with the App token, see ``user_is_scanned_org_member``) — the
      org-scanned repos the client asked for via ``names`` / ``ids`` / ``issue``. The client
      remembers searched/visited repos in localStorage and sends them as ``names``.

    Listing a repo grants **read only** — PR creation, bulk fix, and other writes keep their
    per-repo access checks.
    """
    user_id = current_user["id"]

    all_subscriptions = subscriptions_store.find_many(user_id=user_id)
    subscription_map = {sub["repository_id"]: sub for sub in all_subscriptions}

    # Repositories our org scan has ingested (single source of truth for “what we scanned”).
    org_scanned_rows = [
        r for r in repositories_store.get_all() if r.get("org_scan_included")
    ]

    if is_super_admin_user(current_user):
        repos = list(org_scanned_rows)
    else:
        selected: dict[str, dict] = {}
        for sub in all_subscriptions:
            row = repositories_store.get_by_id(sub.get("repository_id") or "")
            if row:
                selected[row["id"]] = row

        requested_names = {
            n.strip().lower() for n in (names or "").split(",") if n.strip()
        }
        requested_ids = {i.strip() for i in (ids or "").split(",") if i.strip()}
        issue_repo_id = ""
        if issue and issue.strip():
            issue_row = security_issues_store.get_by_id(issue.strip())
            if issue_row:
                issue_repo_id = _norm_repo_id(issue_row.get("repository_id"))

        if (requested_names or requested_ids or issue_repo_id) and (
            await user_is_scanned_org_member(current_user, github_service)
        ):
            for row in org_scanned_rows:
                fn = str(row.get("full_name") or "").strip().lower()
                rid = _norm_repo_id(row.get("id"))
                if fn in requested_names or rid in requested_ids or (
                    issue_repo_id and rid == issue_repo_id
                ):
                    selected[row["id"]] = row

        repos = list(selected.values())

    repos.sort(key=lambda r: str(r.get("full_name") or "").lower())
    return _build_repository_responses(repos, subscription_map, current_user)



@router.post("/{owner}/{repo}/subscribe", response_model=RepositoryResponse)
async def subscribe_repo(
    owner: str,
    repo: str,
    frequency: SubscriptionFrequency = SubscriptionFrequency.daily,
    schedule_hour: int = 9,
    schedule_day_of_week: Optional[int] = None,
    schedule_day_of_month: Optional[int] = None,
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("scan")),
    github_service: GitHubService = Depends(get_github_service),
    scanner_service: ScannerService = Depends(get_scanner_service),
):
    """Subscribe to monitor a repository."""
    if not _GITHUB_NAME_RE.fullmatch(owner) or not _GITHUB_NAME_RE.fullmatch(repo):
        raise HTTPException(status_code=400, detail="Invalid repository name")
    github_token = current_user.get("_github_token")
    if not github_token:
        raise HTTPException(status_code=401, detail="GitHub token not available")
    
    user_id = current_user["id"]
    
    github_repo = await github_service.get_repository(owner, repo, github_token)
    
    permissions = github_repo.get("permissions", {})
    # Allow users who can see security tab (push or admin access)
    if not (permissions.get("admin", False) or permissions.get("push", False)):
        raise HTTPException(
            status_code=403,
            detail="Push or admin access is required to monitor security alerts (you must be able to see the security tab)"
        )
    
    # Check if repository already exists (by github_id)
    # If it exists, reuse it; if not, create a new one
    # Multiple users can subscribe to the same repo
    existing_repo = repositories_store.find_one(
        github_id=github_repo["id"],
    )
    
    if existing_repo:
        repo_id = existing_repo["id"]
    else:
        repo_id = generate_id()
        repositories_store.insert({
            "id": repo_id,
            "github_id": github_repo["id"],
            "owner": github_repo["owner"]["login"],
            "name": github_repo["name"],
            "full_name": github_repo["full_name"],
            "private": github_repo["private"],
            "default_branch": github_repo.get("default_branch", "main"),
            "user_id": user_id,  # Store the first user who created the repo entry
        })
    
    # Check if current user already has a subscription to this repo
    existing_subscription = subscriptions_store.find_one(
        user_id=user_id,
        repository_id=repo_id,
    )
    
    if existing_subscription:
        raise HTTPException(
            status_code=400,
            detail=f"You are already subscribed to {github_repo['full_name']}"
        )
    
    sub_id = generate_id()
    # Calculate initial next_scan_at based on frequency and schedule parameters
    next_scan_at = calculate_next_scan_at(
        frequency=frequency.value,
        schedule_hour=schedule_hour,
        schedule_day_of_week=schedule_day_of_week,
        schedule_day_of_month=schedule_day_of_month,
    )
    subscriptions_store.insert({
        "id": sub_id,
        "user_id": user_id,
        "repository_id": repo_id,
        "frequency": frequency.value,
        "enabled": True,
        "schedule_hour": schedule_hour,
        "schedule_day_of_week": schedule_day_of_week,
        "schedule_day_of_month": schedule_day_of_month,
        "next_scan_at": next_scan_at,
    })
    
    try:
        repo_data = repositories_store.get_by_id(repo_id)
        await scanner_service.scan_repository(
            repository=repo_data,
            token=github_token,
        )
    except Exception as e:
        print(f"Initial scan failed: {e}")
    
    counts = get_issue_counts(repo_id)
    subscription = subscriptions_store.get_by_id(sub_id)
    
    # Get other subscribers for this repo (excluding current user)
    from models import users_store
    all_repo_subscriptions = subscriptions_store.find_many(repository_id=repo_id)
    other_subscribers = []
    for sub in all_repo_subscriptions:
        if sub.get("user_id") != user_id:
            sub_user = users_store.get_by_id(sub.get("user_id"))
            if sub_user:
                github_username = sub_user.get("github_username") or ""
                if github_username:  # Only add if username exists
                    other_subscribers.append(OtherSubscriber(
                        github_username=github_username,
                        avatar_url=sub_user.get("avatar_url"),
                    ))
    
    repo_row = repositories_store.get_by_id(repo_id) or {}
    last_scan = repo_row.get("last_scan_at")
    return RepositoryResponse(
        id=repo_id,
        github_id=github_repo["id"],
        owner=github_repo["owner"]["login"],
        name=github_repo["name"],
        full_name=github_repo["full_name"],
        private=github_repo["private"],
        default_branch=github_repo.get("default_branch", "main"),
        org_scan_included=bool(repo_row.get("org_scan_included")),
        last_scan_at=last_scan,
        subscription=SubscriptionResponse(
            id=subscription["id"],
            repository_id=subscription["repository_id"],
            frequency=subscription["frequency"],
            enabled=subscription.get("enabled", True),
            schedule_hour=subscription.get("schedule_hour", 9),
            schedule_day_of_week=subscription.get("schedule_day_of_week"),
            schedule_day_of_month=subscription.get("schedule_day_of_month"),
            last_scan_at=last_scan,
            next_scan_at=subscription.get("next_scan_at"),
            created_at=subscription["created_at"],
        ),
        open_issues_count=counts["total"],
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        other_subscribers=other_subscribers,
    )


@router.delete("/{owner}/{repo}/unsubscribe")
async def unsubscribe_repo(
    owner: str,
    repo: str,
    current_user: dict = Depends(get_current_user),
):
    """Unsubscribe from monitoring a repository and clean up all associated data."""
    full_name = f"{owner}/{repo}"
    user_id = current_user["id"]

    # Look up the repo by full_name only; the user_id on the repo record reflects
    # the first subscriber, not necessarily the current user.
    repository = repositories_store.find_one(full_name=full_name)

    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")

    if repository.get("org_scan_included"):
        raise HTTPException(
            status_code=400,
            detail="This repository is managed by organization scanning and cannot be unsubscribed.",
        )

    repository_id = repository["id"]

    # Verify the current user actually has a subscription to this repo
    subscription = subscriptions_store.find_one(user_id=user_id, repository_id=repository_id)
    if not subscription:
        raise HTTPException(status_code=404, detail="You are not subscribed to this repository")

    # Remove only this user's subscription
    subscriptions_store.delete(subscription["id"])
    print(f"🧹 [Unsubscribe] Removed subscription for user {user_id} from {full_name}")

    # Check whether other users are still subscribed to this repo
    remaining_subscriptions = subscriptions_store.find_many(repository_id=repository_id)

    if remaining_subscriptions:
        # Other subscribers exist — keep the shared repo record and issue data intact
        print(f"🧹 [Unsubscribe] {len(remaining_subscriptions)} other subscriber(s) remain for {full_name}; keeping shared data")
        return {"success": True, "message": f"Unsubscribed from {full_name}"}

    # No remaining subscribers — safe to clean up all shared data
    issues = security_issues_store.find_many(repository_id=repository_id)
    issue_ids = [issue["id"] for issue in issues]

    deleted_fix_count = 0
    for issue_id in issue_ids:
        deleted = fix_suggestions_store.delete_many(issue_id=issue_id)
        deleted_fix_count += deleted

    print(f"🧹 [Unsubscribe] Deleted {deleted_fix_count} fix suggestion(s) for {len(issue_ids)} issue(s) in repository {full_name}")

    deleted_bulk_fix_count = bulk_fix_suggestions_store.delete_many(repository_id=repository_id)
    print(f"🧹 [Unsubscribe] Deleted {deleted_bulk_fix_count} bulk fix suggestion(s) for repository {full_name}")

    security_issues_store.delete_many(repository_id=repository_id)
    repositories_store.delete(repository_id)

    return {"success": True, "message": f"Unsubscribed from {full_name} and cleaned up all associated data"}


@router.post("/{owner}/{repo}/scan")
async def scan_repo(
    owner: str,
    repo: str,
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("scan")),
    scanner_service: ScannerService = Depends(get_scanner_service),
    github_service: GitHubService = Depends(get_github_service),
):
    """Manually trigger a scan for a repository."""
    settings = get_settings()
    full_name = f"{owner}/{repo}"
    user_id = current_user["id"]

    repository = repositories_store.find_one(full_name=full_name)

    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")

    if repository.get("org_scan_included"):
        allowed = await user_may_access_org_scanned_repo_or_live_github_write(
            current_user,
            repository,
            owner,
            repo,
            github_service,
        )
        if not allowed:
            raise HTTPException(
                status_code=403,
                detail="You do not have access to this repository",
            )
        token = await resolve_github_action_token(settings, repository, current_user, github_service)
    else:
        github_token = current_user.get("_github_token")
        if not github_token:
            raise HTTPException(status_code=401, detail="GitHub token not available")
        subscription = subscriptions_store.find_one(
            user_id=user_id, repository_id=repository["id"]
        )
        if not subscription:
            raise HTTPException(
                status_code=403,
                detail="You are not subscribed to this repository",
            )
        token = github_token

    try:
        gh_live = await github_service.get_repository(owner, repo, token)
    except HTTPException:
        raise

    if gh_live.get("archived"):
        from services.org_scan_service import purge_repository_data

        await purge_repository_data(repository["id"])
        return {
            "success": True,
            "repository": full_name,
            "archived_removed": True,
            "issues_found": 0,
            "by_type": {
                "dependabot": 0,
                "secret_scanning": 0,
                "code_scanning": 0,
            },
            "message": "Repository is archived on GitHub and has been removed from monitoring.",
        }

    from services.github_service import GitHubAlertsFetchError

    try:
        results = await scanner_service.scan_repository(
            repository=repository,
            token=token,
        )
    except GitHubAlertsFetchError:
        logger.exception("Manual scan of %s: alert fetch failed", full_name)
        raise HTTPException(
            status_code=502,
            detail="Could not read security alerts for this repository from GitHub. Please try again later or contact an admin.",
        )

    security_issues_store.invalidate_cache()
    repositories_store.invalidate_cache()

    if repository.get("org_scan_included"):
        from services.org_scan_service import rebuild_org_scan_json_snapshots

        org_ids = {
            r["id"]
            for r in repositories_store.get_all()
            if r.get("org_scan_included")
        }
        rebuild_org_scan_json_snapshots(org_ids)

    return {
        "success": True,
        "repository": full_name,
        "issues_found": results["open_total"],
        "by_type": {
            "dependabot": results["open_dependabot"],
            "secret_scanning": results["open_secret_scanning"],
            "code_scanning": results["open_code_scanning"],
        },
        "newly_discovered": results["total"],
    }


@router.get("/{repository_id}/bulk-fix-state")
async def get_bulk_fix_state(
    repository_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Get the current bulk fix state for a repository."""
    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    if not await _user_can_access_bulk_fix(current_user, repo, github_service):
        raise HTTPException(status_code=404, detail="Repository not found")
    repository_id = repo["id"]

    # Find existing bulk fix suggestion for this user+repo combination (with legacy fallback)
    existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)

    if existing_state:
        return {
            "success": True,
            "has_state": True,
            "state": {
                "status": existing_state.get("status", "idle"),
                "fixes": existing_state.get("fixes"),
                "summary": existing_state.get("summary"),
                "stats": existing_state.get("stats"),
                "pr_url": existing_state.get("pr_url"),
                "pr_number": existing_state.get("pr_number"),
                "error_message": existing_state.get("error_message"),
                "created_at": existing_state.get("created_at"),
                "updated_at": existing_state.get("updated_at"),
            }
        }
    else:
        return {
            "success": True,
            "has_state": False,
            "state": None
        }


async def _build_bulk_fix_prompt_response(
    repository_id: str,
    current_user: dict,
    github_service: GitHubService,
    exclude_admin_dismissables: bool = False,
    only_severities: AbstractSet[str] | None = None,
    skip_access_check: bool = False,
) -> dict:
    """Shared implementation for bulk-fix prompt (optionally excludes admin dismissable issues)."""
    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    if not skip_access_check:
        # Reads private file contents with the App token on org-scanned repos.
        await _require_bulk_fix_write(current_user, repo, github_service)
    repository_id = repo["id"]

    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    all_issues = security_issues_store.find_many(repository_id=repository_id)
    open_issues = [i for i in all_issues if i.get("status") != "dismissed"]
    if exclude_admin_dismissables:
        open_issues = [
            i for i in open_issues if not is_admin_pipeline_dismissable_issue(i)
        ]
    if only_severities:
        sev_allow = {s.lower() for s in only_severities}
        open_issues = [
            i
            for i in open_issues
            if (i.get("severity") or "medium").lower() in sev_allow
        ]

    if not open_issues:
        return {
            "success": True,
            "has_issues": False,
            "message": "No open security issues to fix",
            "prompt": None,
            "issues": [],
            "files": {},
            "stats": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        }
    
    # Group issues by severity
    issues_by_severity = {
        "critical": [],
        "high": [],
        "medium": [],
        "low": [],
    }
    
    stats = {"total": len(open_issues), "critical": 0, "high": 0, "medium": 0, "low": 0}
    
    for issue in open_issues:
        severity = issue.get("severity", "medium")
        stats[severity] = stats.get(severity, 0) + 1
        issues_by_severity[severity].append(issue)
    
    # Collect unique files that need to be fetched
    files_to_fetch = {}  # {file_path: [issue_ids]}
    lock_to_manifest = {
        "package-lock.json": "package.json",
        "yarn.lock": "package.json",
        "pnpm-lock.yaml": "package.json",
        "pipfile.lock": "Pipfile",
        "poetry.lock": "pyproject.toml",
        "composer.lock": "composer.json",
        "gemfile.lock": "Gemfile",
        "cargo.lock": "Cargo.toml",
        "go.sum": "go.mod",
    }
    
    for issue in open_issues:
        file_path = issue.get("file_path")
        if not file_path:
            continue
        
        # For lock files, we need the manifest file instead
        actual_file_path = file_path
        for lock_file, manifest_file in lock_to_manifest.items():
            if lock_file in file_path.lower():
                # Replace with manifest file
                if "/" in file_path:
                    dir_path = "/".join(file_path.split("/")[:-1])
                    actual_file_path = f"{dir_path}/{manifest_file}" if dir_path else manifest_file
                else:
                    actual_file_path = manifest_file
                break
        
        if actual_file_path not in files_to_fetch:
            files_to_fetch[actual_file_path] = []
        files_to_fetch[actual_file_path].append(issue["id"])
    
    # Fetch all files in parallel for better performance
    async def fetch_file(file_path: str, issue_ids: list):
        """Fetch a single file and return result."""
        try:
            content = await github_service.get_file_content(
                owner=repo["owner"],
                repo=repo["name"],
                path=file_path,
                token=github_token,
                branch=repo.get("default_branch", "main"),
            )
            return (file_path, {
                "content": content,
                "issue_ids": issue_ids,
                "issue_count": len(issue_ids),
            })
        except Exception:
            logger.exception("[Bulk Fix] Failed to fetch file %s", file_path)
            return (file_path, {
                "content": None,
                "error": "Could not fetch this file from GitHub",
                "issue_ids": issue_ids,
                "issue_count": len(issue_ids),
            })

    # Fetch all files concurrently (parallel API calls)
    file_tasks = [fetch_file(path, ids) for path, ids in files_to_fetch.items()]
    file_results = await asyncio.gather(*file_tasks)

    # Build files_content dict from results
    files_content = {path: content for path, content in file_results}
    
    # Generate comprehensive prompt
    prompt = _generate_comprehensive_prompt(
        repo=repo,
        issues_by_severity=issues_by_severity,
        stats=stats,
        files_content=files_content,
        lock_to_manifest=lock_to_manifest,
        open_issues=open_issues,
    )
    
    return {
        "success": True,
        "has_issues": True,
        "prompt": prompt,
        "issues": open_issues,
        "files": files_content,
        "stats": stats,
        "repository": {
            "id": repo["id"],
            "full_name": repo["full_name"],
            "owner": repo["owner"],
            "name": repo["name"],
        },
    }


@router.get("/{repository_id}/bulk-fix-prompt")
async def generate_bulk_fix_prompt(
    repository_id: str,
    exclude_admin_dismissables: bool = Query(False),
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Generate a comprehensive prompt for fixing all security issues in a repository at once.

    When ``exclude_admin_dismissables`` is true (Admin Monitored repos flow), low-severity issues
    that the AI marked as dismissable are omitted from the prompt and from bulk generation.
    """
    return await _build_bulk_fix_prompt_response(
        repository_id,
        current_user,
        github_service,
        exclude_admin_dismissables=exclude_admin_dismissables,
    )


def _generate_comprehensive_prompt(
    repo: dict,
    issues_by_severity: dict,
    stats: dict,
    files_content: dict,
    lock_to_manifest: dict,
    open_issues: List[dict],
) -> str:
    """Generate a comprehensive AI prompt for fixing all issues."""
    
    repo_name = repo["full_name"]
    allowlist_block = format_npm_allowlist_for_prompt(files_content, open_issues)
    
    prompt = f"""You are a security expert fixing ALL security issues in a repository.

## Repository: {repo_name}
## Total Issues: {stats['total']} ({stats['critical']} critical, {stats['high']} high, {stats['medium']} medium, {stats['low']} low)
{allowlist_block}## Issues List:

"""
    
    # Add issues by severity
    issue_counter = 1
    for severity in ["critical", "high", "medium", "low"]:
        issues = issues_by_severity[severity]
        if not issues:
            continue
        
        prompt += f"### {severity.upper()} Issues ({len(issues)}):\n\n"
        
        for issue in issues:
            issue_type = issue.get("type", "unknown").replace("_", " ").title()
            title = issue.get("title", "Unknown")
            file_path = issue.get("file_path", "Unknown")
            
            # Check if this is a lock file and suggest the manifest instead
            fix_file = file_path
            lock_file_note = ""
            for lock, manifest in lock_to_manifest.items():
                if lock in file_path.lower():
                    if "/" in file_path:
                        dir_path = "/".join(file_path.split("/")[:-1])
                        fix_file = f"{dir_path}/{manifest}" if dir_path else manifest
                    else:
                        fix_file = manifest
                    lock_file_note = f" → **FIX IN: {fix_file}**"
                    break
            
            prompt += f"{issue_counter}. [{issue_type}] {title}\n"
            prompt += f"   - File: {file_path}{lock_file_note}\n"
            
            if issue.get("line_number"):
                prompt += f"   - Line: {issue.get('line_number')}\n"
            
            if issue.get("package_name"):
                prompt += f"   - Package: {issue.get('package_name')}\n"
                if issue.get("vulnerable_version"):
                    prompt += f"   - Current: {issue.get('vulnerable_version')}\n"
                if issue.get("patched_version"):
                    prompt += f"   - Required: {issue.get('patched_version')}\n"
            
            if issue.get("cve_id"):
                prompt += f"   - CVE: {issue.get('cve_id')}\n"
            
            prompt += "\n"
            issue_counter += 1
    
    # Add file contents
    prompt += "## Files Needing Changes:\n\n"
    
    for file_path, file_info in files_content.items():
        if file_info.get("content") is None:
            prompt += f"### {file_path} ({file_info['issue_count']} issue(s) - **FILE NOT ACCESSIBLE**)\n"
            prompt += f"Error: {file_info.get('error', 'Unknown error')}\n\n"
            continue
        
        # Determine file extension for syntax highlighting hint
        ext = file_path.split(".")[-1] if "." in file_path else "txt"
        syntax_map = {
            "json": "json",
            "js": "javascript",
            "ts": "typescript",
            "py": "python",
            "rb": "ruby",
            "go": "go",
            "java": "java",
            "rs": "rust",
            "toml": "toml",
            "yaml": "yaml",
            "yml": "yaml",
        }
        syntax = syntax_map.get(ext, ext)
        
        content = file_info["content"]
        # Truncate very large files (keep first 10k chars)
        if len(content) > 10000:
            content = content[:10000] + "\n\n... [FILE TRUNCATED - showing first 10,000 characters] ..."
        
        prompt += f"### {file_path} ({file_info['issue_count']} issue(s) to fix)\n\n"
        prompt += f"```{syntax}\n{content}\n```\n\n"
    
    # Add task instructions
    prompt += """## TASK:
Fix ALL security issues across all files. Provide complete fixed file content for each modified file.

## ⚠️ CRITICAL: Pre-Fix Analysis (DO THIS FIRST!)

Before making ANY changes, you MUST analyze:

### 1. Impact Assessment
- Review the current package versions and their dependencies
- Identify which packages are being updated and by how much (major/minor/patch)
- Check for any breaking changes in the changelog/release notes of updated packages
- Assess if version updates might introduce API changes that break existing code

### 2. Architecture Compatibility
- Examine how the vulnerable packages are used in the codebase
- Check if updated versions are compatible with the current framework/runtime versions
- Verify that peer dependencies are satisfied by the new versions
- Look for any TypeScript/type definition changes that might affect the codebase

### 3. Breaking Change Detection
- **Major version updates**: These ALWAYS require careful review for breaking changes
- **Peer dependency conflicts**: Check if updating one package breaks another's peer dependency requirements
- **API deprecations**: Check if the fix removes or changes APIs that the codebase uses
- **Build tool changes**: Ensure webpack/vite/rollup configs remain compatible

### 4. Dependency Graph Analysis (CRITICAL FOR TRANSITIVE DEPENDENCIES)
For transitive dependencies (dependencies of dependencies):
- **FIRST**: Identify the complete dependency chain (root package → intermediate → vulnerable package)
- **PREFER**: Upgrade the **root package** (direct dependency) to a version that uses a safe version of the vulnerable transitive dependency
  - Example: If `copy-webpack-plugin` depends on vulnerable `tar`, upgrade `copy-webpack-plugin` instead of overriding `tar`
  - This is the **best practice** approach (like Dependabot does)
- **ONLY IF NEEDED**: Use overrides/resolutions as a last resort if:
  - The root package cannot be upgraded (no newer version available)
  - Upgrading the root package would cause breaking changes that cannot be resolved
- **DO NOT** use overrides as the default solution - they create maintenance burden and can cause conflicts
- Document why the specific update path was chosen (root package upgrade vs override)

## CRITICAL Rules:
0. **Package names (SECURITY — MANDATORY)**: Do **not** add a **new** npm package name to any `package.json` unless that exact name already appears in a `package.json` in this repo, or is the **Package** from an issue. **Never** use typos or lookalikes (e.g. `@radiv-ui/...` instead of `@radix-ui/...`) — that is a supply-chain risk. **Only** bump version strings for **existing** dependency keys (or the vulnerable package when it is direct). The system **rejects** any fix that adds unknown package keys or unknown scoped `import` strings.
1. For lock files (package-lock.json, yarn.lock, go.sum, etc.), suggest fixes in the manifest file (package.json, go.mod, etc.) — **never** hand-edit `go.sum`; only change `go.mod`, then the correct refresh is `go get <module>@<version> && go mod tidy`.
2. **For transitive dependencies: PREFER upgrading root packages over overrides**
   - Identify which direct dependency depends on the vulnerable transitive dependency
   - Upgrade that root package to a version with a safe transitive dependency
   - Only use overrides/resolutions if root package upgrade is not feasible
   - Example: If `tar` is vulnerable and used by `copy-webpack-plugin`, upgrade `copy-webpack-plugin` (not override `tar`)
3. **Maintain all functionality** - If a fix might break something, clearly state it and provide alternatives
4. Add comments explaining security fixes where appropriate
5. For secrets, replace with environment variable placeholders
6. For code vulnerabilities, use secure coding patterns
7. **Ensure all fixes are compatible** with the existing code, build tools, and runtime environment
8. **Test major updates carefully** - Major version bumps (e.g., 4.x → 5.x) often have breaking changes
9. **Check peer dependencies** - Ensure updated packages don't conflict with other dependencies
10. **Document risks** - If a fix has potential issues, document them in the summary with mitigation steps

## Response Format:
For EACH file that needs changes, use this exact format:

---FILE: path/to/file.ext---
[Complete fixed file content here]

After all files, provide a summary:

---SUMMARY---
Fixed {total} security issues:
- [List each fix with CVE/issue reference]
- [Explain what was changed and why]
- [Note any breaking changes or risks]
- [Provide testing recommendations]
- [List any manual steps needed]

### ⚠️ Risk Assessment:
- **Low Risk**: Patch version updates with no breaking changes
- **Medium Risk**: Minor version updates, may need testing
- **High Risk**: Major version updates, requires careful review and testing
[For each fix, specify the risk level and why]

### 🧪 Testing Checklist:
- [ ] Run full test suite
- [ ] Test affected features manually
- [ ] Verify build succeeds
- [ ] Check for TypeScript/type errors
- [ ] Test in development environment before production
- [ ] [Add specific testing steps based on the changes made]

## Important Notes:
- **Only modify files listed under "Files Needing Changes"** — changes to any other path are discarded by the system
- Only include files that need changes in your response
- Provide the COMPLETE file content, not just snippets
- If a fix requires changes across multiple listed files, include all of them
- If you cannot fix an issue safely (e.g., requires major breaking changes), explain why in the summary and suggest alternatives
- **NEVER apply a fix that will definitely break the application** - instead, document the issue and provide migration guidance
"""
    
    return prompt


def _call_ai_sync(ai_service, prompt: str) -> str:
    """Synchronous streamed AI call — run in a thread pool. Returns the response text."""
    response_text = ""
    stream = ai_service.client.chat.completions.create(
        model=ai_service.settings.llm_model,
        max_tokens=60000,
        messages=[{"role": "user", "content": prompt}],
        stream=True,
    )
    for chunk in stream:
        if chunk.choices and chunk.choices[0].delta.content:
            response_text += chunk.choices[0].delta.content
    return response_text


async def _generate_bulk_fix_background(
    repository_id: str,
    user_id: str,
    repo_full_name: str,
    prompt: str,
    prompt_response: dict,
    app,
    *,
    auto_create_pr: bool = False,
    github_token_for_pr: Optional[str] = None,
    skip_slack_after_generate: bool = False,
):
    """Background task to generate bulk fixes with AI"""
    from models import now_iso, users_store, repositories_store
    from types import SimpleNamespace
    import asyncio

    print(f"🚀 [Bulk Fix Background] Task started for repository {repo_full_name}")

    try:
        # Early check: Verify repository still exists before doing any work
        repo = repositories_store.find_one(id=repository_id)
        if not repo:
            print(f"⚠️ [Bulk Fix Background] Repository {repository_id} no longer exists, aborting task")
            return

        # Early check: Verify the user's bulk fix state still exists
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if not existing_state:
            print(f"⚠️ [Bulk Fix Background] Bulk fix state for {repository_id} no longer exists, aborting task")
            return

        # Early check: Verify state is still "generating" (not cancelled/cleared)
        if existing_state.get("status") != "generating":
            print(f"⚠️ [Bulk Fix Background] Bulk fix state for {repository_id} is no longer 'generating' (status: {existing_state.get('status')}), aborting task")
            return

        ai_service = app.state.ai_service

        print(f"🤖 [Bulk Fix Background] Calling AI for repository {repo_full_name}...")
        print(f"📊 [Bulk Fix Background] Fixing {prompt_response['stats']['total']} issues across {len(prompt_response['files'])} files")

        _touch_bulk_fix_progress(repository_id)

        # Run the synchronous AI call in a thread pool to avoid blocking
        response_text = await asyncio.to_thread(_call_ai_sync, ai_service, prompt)

        print(f"✅ [Bulk Fix Background] AI response received ({len(response_text)} characters)")

        # Parse the multi-file response
        fixes = _parse_bulk_fix_response(response_text)

        # The model chooses the paths: keep only files the server identified for these alerts
        # (the fetched manifests / alert files), never e.g. .github/workflows/*.
        allowed_files = sorted(
            allowed_fix_paths_for_issues(
                {"file_path": p}
                for p, info in (prompt_response.get("files") or {}).items()
                if isinstance(info, dict) and info.get("content") is not None
            )
        )
        fixes["files"], rejected_paths = _filter_fixes_to_allowed_paths(
            fixes["files"], set(allowed_files), repo_full_name
        )
        if rejected_paths:
            note = (
                "\n\n> ⚠️ DependOnMe discarded AI changes to files outside the alerted set: "
                + ", ".join(f"`{p}`" for p in rejected_paths[:20])
            )
            fixes["summary"] = (fixes.get("summary") or "") + note

        if fixes["files"]:
            dep_ok, dep_err = validate_bulk_fix_against_dep_allowlist(
                fixes["files"],
                prompt_response.get("files") or {},
                prompt_response.get("issues") or [],
            )
            if not dep_ok:
                error_msg = dep_err
                existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
                if existing_state:
                    bulk_fix_suggestions_store.update(
                        existing_state["id"],
                        {
                            "status": "error",
                            "error_message": error_msg,
                            "updated_at": now_iso(),
                        },
                    )
                print(f"❌ [Bulk Fix Background] {error_msg}")
                print(f"🛑 [Bulk Fix Background] Task stopped for repository {repo_full_name}")
                return

        if not fixes["files"]:
            # Update state with error
            error_msg = "AI did not provide any file fixes. Please try again or contact support."
            existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
            if existing_state:
                bulk_fix_suggestions_store.update(
                    existing_state["id"],
                    {
                        "status": "error",
                        "error_message": error_msg,
                        "updated_at": now_iso(),
                    }
                )
            print(f"❌ [Bulk Fix Background] {error_msg}")
            print(f"🛑 [Bulk Fix Background] Task stopped for repository {repo_full_name}")
            return

        print(f"📦 [Bulk Fix Background] Parsed {len(fixes['files'])} file fixes")

        # Update per-user bulk fix state
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)

        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "ready",
                    "fixes": fixes["files"],
                    "summary": fixes["summary"],
                    "stats": prompt_response["stats"],
                    "allowed_files": allowed_files,
                    "updated_at": now_iso(),
                }
            )
            print(f"✅ [Bulk Fix Background] Updated bulk fix state for repo {repository_id}")
        else:
            triggered_at = now_iso()
            bulk_fix_suggestions_store.insert({
                "id": generate_id(),
                "repository_id": repository_id,
                "status": "ready",
                "fixes": fixes["files"],
                "summary": fixes["summary"],
                "stats": prompt_response["stats"],
                "allowed_files": allowed_files,
                "pr_url": None,
                "pr_number": None,
                "triggered_by_user_id": user_id,
                "triggered_at": triggered_at,
                "created_at": triggered_at,
                "updated_at": triggered_at,
            })
            print(f"✅ [Bulk Fix Background] Created bulk fix state for repo {repository_id}")

        if auto_create_pr and github_token_for_pr:
            repo = repositories_store.find_one(id=repository_id)
            if repo:
                existing_state = bulk_fix_suggestions_store.find_one(
                    repository_id=repository_id
                )
                if existing_state:
                    bulk_fix_suggestions_store.update(
                        existing_state["id"],
                        {
                            "status": "pr_creating",
                            "updated_at": now_iso(),
                        },
                    )
                sd = prompt_response.get("stats") or {}
                stats_ns = SimpleNamespace(
                    total=sd.get("total", 0),
                    critical=sd.get("critical", 0),
                    high=sd.get("high", 0),
                    medium=sd.get("medium", 0),
                    low=sd.get("low", 0),
                )
                await _create_bulk_fix_pr_background(
                    repository_id,
                    user_id,
                    repo,
                    fixes["files"],
                    fixes.get("summary") or "",
                    stats_ns,
                    github_token_for_pr,
                    app,
                )
        elif not skip_slack_after_generate:
            # Send Slack notification (manual flow: review then create PR)
            try:
                slack_user = users_store.find_one(id=user_id)
                if slack_user and slack_user.get("slack_user_id"):
                    from services import NotificationService

                    notification_service = NotificationService(get_settings())

                    repo_for_slack = repositories_store.find_one(id=repository_id)
                    if repo_for_slack:
                        deep_link_url = f"{get_settings().frontend_url.rstrip('/')}/app/repos?bulkFix={repository_id}"

                        message = f"🎉 *Bulk Fix Complete!*\n\n"
                        message += f"Generated fixes for *{prompt_response['stats']['total']} security issues* in `{repo_for_slack['full_name']}`\n\n"
                        message += f"<{deep_link_url}|Review and create PR →>"

                        dm_ok = await notification_service.send_dm(user_id, message)
                        if dm_ok:
                            print(f"📨 [Bulk Fix Background] Sent Slack notification to user {user_id}")
                        else:
                            print(
                                "⚠️ [Bulk Fix Background] Slack DM not accepted "
                                f"(chat.postMessage ok=false) user={user_id}"
                            )
            except Exception as slack_error:
                print(f"⚠️ [Bulk Fix Background] Failed to send Slack notification: {slack_error}")

        print(f"✅ [Bulk Fix Background] Task completed successfully for repository {repo_full_name}")

    except Exception:
        error_msg = "Failed to generate bulk fixes. Please try again."
        logger.exception("[Bulk Fix Background] Error for %s", repo_full_name)

        # Update per-user state with error
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "error",
                    "error_message": error_msg,
                    "updated_at": now_iso(),
                }
            )

        print(f"🛑 [Bulk Fix Background] Task stopped with error for repository {repo_full_name}")


@router.post("/{repository_id}/bulk-fix-generate")
async def generate_bulk_fix(
    repository_id: str,
    background_tasks: BackgroundTasks,
    request_body: BulkFixGenerateRequest | None = None,
    exclude_admin_dismissables: bool = Query(False),
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("ai")),
    github_service: GitHubService = Depends(get_github_service),
):
    """Generate AI fixes for all security issues in a repository (without creating PR).

    This endpoint:
    1. Generates the bulk fix prompt
    2. Starts AI generation in background
    3. Returns immediately with processing status
    4. User gets Slack notification when ready
    """
    from main import app
    from models import now_iso

    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    await _require_bulk_fix_write(current_user, repo, github_service)
    repository_id = repo["id"]

    prompt_response = await _build_bulk_fix_prompt_response(
        repository_id,
        current_user,
        github_service,
        exclude_admin_dismissables=exclude_admin_dismissables,
    )

    if not prompt_response["has_issues"]:
        return {
            "success": False,
            "error": "No open security issues to fix",
        }

    prompt = prompt_response["prompt"]

    # Append custom instructions if provided
    if request_body and request_body.custom_instructions:
        custom_section = f"\n\n## 📝 Custom Instructions from User\n\n{request_body.custom_instructions}\n\nPlease follow these custom instructions while generating the fixes, in addition to the security guidelines above."
        prompt = prompt + custom_section

    # Create or update state to "generating"
    existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)

    triggered_at = now_iso()
    if existing_state:
        bulk_fix_suggestions_store.update(
            existing_state["id"],
            {
                "status": "generating",
                "triggered_by_user_id": current_user["id"],
                "triggered_at": triggered_at,
                "updated_at": triggered_at,
            }
        )
    else:
        bulk_fix_suggestions_store.insert({
            "id": generate_id(),
            "repository_id": repository_id,
            "status": "generating",
            "fixes": None,
            "summary": None,
            "stats": prompt_response["stats"],
            "pr_url": None,
            "pr_number": None,
            "error_message": None,
            "triggered_by_user_id": current_user["id"],
            "triggered_at": triggered_at,
            "created_at": triggered_at,
            "updated_at": triggered_at,
        })

    # Start background task
    background_tasks.add_task(
        _generate_bulk_fix_background,
        repository_id,
        current_user["id"],
        repo["full_name"],
        prompt,
        prompt_response,
        app,
    )

    print(f"🚀 [Bulk Fix] Started background generation for {repo['full_name']}")

    # Return immediately with processing status
    return {
        "success": True,
        "processing": True,
        "message": "Bulk fix generation started in background. You'll be notified in Slack when ready.",
    }


def _count_open_non_critical_issues(repository_id: str) -> int:
    n = 0
    for issue in security_issues_store.find_many(repository_id=repository_id):
        if issue.get("status") == "dismissed":
            continue
        if (issue.get("severity") or "medium").lower() == "critical":
            continue
        n += 1
    return n


def _count_open_issues_by_severity(repository_id: str) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for issue in security_issues_store.find_many(repository_id=repository_id):
        if issue.get("status") == "dismissed":
            continue
        sev = (issue.get("severity") or "medium").lower()
        if sev not in counts:
            sev = "medium"
        counts[sev] += 1
    return counts


async def _send_org_scan_non_critical_slack_dm(
    notification_service,
    settings,
    repo: dict,
    repository_id: str,
    *,
    headline: Optional[str] = None,
) -> None:
    """Merge into consolidated org-scan Slack digest (high/medium/low + optional headline)."""
    import logging

    from services.org_scan_slack_digest import (
        append_org_scan_slack_digest_repo,
        slack_org_scan_channel_for_org,
    )

    log = logging.getLogger(__name__)
    gh_org = (repo.get("full_name") or "").split("/")[0].lower() if "/" in (repo.get("full_name") or "") else ""
    target = slack_org_scan_channel_for_org(settings, gh_org)
    target_normalized = notification_service.normalize_slack_chat_channel(target)
    if not target:
        log.info(
            "Org-scan non-critical Slack post skipped — set SLACK_ORG_SCAN_NOTIFY_CHANNEL to enable"
        )
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        log.warning(
            "Org-scan non-critical Slack post skipped — SLACK_BOT_TOKEN not configured"
        )
        return

    counts = _count_open_issues_by_severity(repository_id)
    non_critical_total = counts["high"] + counts["medium"] + counts["low"]
    if non_critical_total <= 0 and not (headline is not None and str(headline).strip()):
        log.info(
            "[OrgScan Slack] Non-critical digest skipped repo=%s (no high/medium/low open issues)",
            repo.get("full_name", repository_id),
        )
        return

    full_name = repo.get("full_name", repository_id)
    log.info(
        "[OrgScan Slack] Non-critical digest merge repo=%s repo_id=%s target=%s high=%s medium=%s low=%s",
        full_name,
        repository_id,
        target_normalized or target,
        counts["high"],
        counts["medium"],
        counts["low"],
    )
    try:
        await append_org_scan_slack_digest_repo(
            notification_service,
            settings,
            repo,
            repository_id,
            kind="non_critical",
            headline=headline,
        )
    except Exception:
        log.exception(
            "[OrgScan Slack] Non-critical digest merge failed repo=%s",
            full_name,
        )


async def _send_org_scan_critical_pr_slack_dm(
    notification_service,
    settings,
    repo: dict,
    repository_id: str,
    pr_url: Optional[str],
    pr_number: Optional[int],
    stats,
    *,
    critical_open_count: Optional[int] = None,
) -> None:
    """Merge critical / PR info into consolidated org-scan Slack digest."""
    import logging

    from services.org_scan_slack_digest import (
        append_org_scan_slack_digest_repo,
        slack_org_scan_channel_for_org,
    )

    log = logging.getLogger(__name__)
    gh_org = (repo.get("full_name") or "").split("/")[0].lower() if "/" in (repo.get("full_name") or "") else ""
    target = slack_org_scan_channel_for_org(settings, gh_org)
    target_normalized = notification_service.normalize_slack_chat_channel(target)
    if not target:
        log.info(
            "Org-scan critical PR Slack post skipped — set SLACK_ORG_SCAN_NOTIFY_CHANNEL to enable"
        )
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        log.warning(
            "Org-scan critical PR Slack post skipped — SLACK_BOT_TOKEN not configured"
        )
        return

    crit = (
        int(critical_open_count)
        if critical_open_count is not None
        else _stats_critical_int(stats)
    )
    full_name = repo.get("full_name", repository_id)
    other_n = _count_open_non_critical_issues(repository_id)
    log.info(
        "[OrgScan Slack] Critical digest merge repo=%s repo_id=%s target=%s critical=%s other=%s pr=%s",
        full_name,
        repository_id,
        target_normalized or target,
        crit,
        other_n,
        pr_url or "none",
    )
    try:
        await append_org_scan_slack_digest_repo(
            notification_service,
            settings,
            repo,
            repository_id,
            kind="critical_pr",
            pr_url=pr_url,
            pr_number=pr_number,
            stats=stats,
            critical_open_count=critical_open_count,
        )
    except Exception:
        log.exception(
            "[OrgScan Slack] Critical digest merge failed repo=%s",
            full_name,
        )


async def _send_org_scan_bulk_pr_failure_slack_dm(
    notification_service,
    settings,
    repo: dict,
    error_text: str,
    *,
    repository_id: str,
) -> None:
    import logging

    from services.org_scan_slack_digest import (
        append_org_scan_slack_digest_repo,
        slack_org_scan_channel_for_org,
    )

    log = logging.getLogger(__name__)
    gh_org = (repo.get("full_name") or "").split("/")[0].lower() if "/" in (repo.get("full_name") or "") else ""
    target = slack_org_scan_channel_for_org(settings, gh_org)
    target_normalized = notification_service.normalize_slack_chat_channel(target)
    if not target:
        return
    slack_token, _ = notification_service._resolve_slack_bot_token()
    if not slack_token:
        return
    full_name = repo.get("full_name", "")
    snippet = (error_text or "")[:280]
    log.info(
        "[OrgScan Slack] Bulk PR failure digest merge repo=%s target=%s error_snippet=%s",
        full_name,
        target_normalized or target,
        snippet,
    )
    try:
        await append_org_scan_slack_digest_repo(
            notification_service,
            settings,
            repo,
            repository_id,
            kind="bulk_pr_failure",
            error_text=error_text,
        )
    except Exception:
        log.exception(
            "[OrgScan Slack] Bulk PR failure digest merge failed repo=%s",
            full_name,
        )


async def _create_bulk_fix_pr_background(
    repository_id: str,
    user_id: str,
    repo: dict,
    fixes: dict,
    summary: str,
    stats,
    github_token: str,
    app,
):
    """Background task: create branch, run lock file workflow, open PR, notify via Slack."""
    import logging
    import traceback
    _logger = logging.getLogger(__name__)

    from config import get_settings
    from models import users_store
    github_service = app.state.github_service
    notification_service = app.state.notification_service
    settings = get_settings()

    # Every caller (web endpoint, Slack agent, org-scan critical autofix) goes through here, so
    # this is the last check before content reaches the git tree.
    fixes, rejected_paths = _filter_fixes_to_allowed_paths(
        fixes,
        _bulk_fix_allowed_paths(
            repository_id, bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        ),
        repo.get("full_name") or repository_id,
    )
    if not fixes:
        _logger.error(
            "[Bulk Fix PR] %s: no fix targets an allowed file (rejected: %s)",
            repo.get("full_name"),
            rejected_paths,
        )
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "error",
                    "error_message": "None of the fixed files are files identified for these security alerts; PR not created.",
                    "updated_at": now_iso(),
                },
            )
        return

    branch_name = f"dependonme/bulk-fix-{repository_id[:8]}"
    if (
        stats.total > 0
        and stats.critical == stats.total
        and getattr(stats, "high", 0) == 0
        and getattr(stats, "medium", 0) == 0
        and getattr(stats, "low", 0) == 0
    ):
        pr_title = f"[DependOnMe] Critical security fix - {stats.total} issue(s)"
        pr_intro = (
            f"This pull request was automatically generated by DependOnMe to fix "
            f"**{stats.total} critical security issue(s)**."
        )
    else:
        pr_title = f"[DependOnMe] Bulk security fix - {stats.total} issues"
        pr_intro = (
            f"This pull request was automatically generated by DependOnMe to fix "
            f"**{stats.total} security issues** at once."
        )

    pr_body = f"""## Bulk Security Fix

{pr_intro}

### Issues Fixed
- **Critical**: {stats.critical}
- **High**: {stats.high}
- **Medium**: {stats.medium}
- **Low**: {stats.low}

### Files Modified
{chr(10).join([f"- `{file_path}`" for file_path in fixes.keys()])}

### AI Summary
{summary}

---
{pr_attribution_footer(get_settings())}
"""

    # Discover ALL package.json paths in the branch so every subfolder gets its lock file
    # (not only the ones in fixes — e.g. mcps/package.json may have no vulns but still needs lock)
    package_json_paths_for_workflow: list[str] = []
    package_manager_for_workflow: Optional[str] = None
    go_mod_paths_for_workflow: list[str] = sorted(
        {p for p in fixes if p.lower().endswith("go.mod")}
    )

    if any(p.endswith("package.json") for p in fixes.keys()):
        # First, try to detect from the repository's existing lock files
        repo_issues = security_issues_store.find_many(repository_id=repository_id)
        all_issue_paths = [issue.get("file_path", "") for issue in repo_issues]
        package_manager_for_workflow = github_service._detect_package_manager_from_repo_files(all_issue_paths)
        
        # If still not detected, default to npm (most common)
        if not package_manager_for_workflow:
            _logger.warning(
                f"[Bulk Fix PR] Could not detect package manager from issues, defaulting to npm for {repo['owner']}/{repo['name']}"
            )
            package_manager_for_workflow = "npm"

    # GitHub App installation token for LOCKFILE_WORKFLOW_REPO's owner, else the
    # LOCKFILE_DISPATCH_TOKEN PAT; None when lock-file workflows are not configured.
    dispatch_token = await github_service.get_dispatch_token()
    will_run_node_lock_workflow = bool(
        package_manager_for_workflow is not None and dispatch_token
    )
    will_run_go_lock_workflow = bool(dispatch_token and go_mod_paths_for_workflow)

    try:
        # Step 1 — Create branch + commit package.json
        await github_service.create_branch_with_files(
            owner=repo["owner"],
            repo=repo["name"],
            base_branch=repo.get("default_branch", "main"),
            head_branch=branch_name,
            files=fixes,
            commit_message=f"fix(security): Bulk fix for {stats.total} security issues",
            token=github_token,
        )
        _logger.info(f"✅ [Bulk Fix PR] Branch {branch_name} created")
        _touch_bulk_fix_progress(repository_id)

        # Step 2a — Node: run lock workflow for each package.json in the repo (root + all subfolders)
        # Discover paths from default branch (main) so we get a complete list; recursive tree on
        # the new branch can be truncated for large repos and miss folders like mcps.
        if will_run_node_lock_workflow:
            default_branch = repo.get("default_branch", "main")
            package_json_paths_for_workflow = await github_service.get_package_json_paths_in_branch(
                owner=repo["owner"],
                repo=repo["name"],
                branch=default_branch,
                token=github_token,
            )
            fix_package_jsons = [p for p in fixes.keys() if p.endswith("package.json")]
            if not package_json_paths_for_workflow:
                package_json_paths_for_workflow = fix_package_jsons
            else:
                # Include any package.json from fixes that might not be on default branch (e.g. new folder)
                for p in fix_package_jsons:
                    if p not in package_json_paths_for_workflow:
                        package_json_paths_for_workflow.append(p)
                package_json_paths_for_workflow = sorted(package_json_paths_for_workflow)
            _touch_bulk_fix_progress(repository_id)
            for idx, package_json_path in enumerate(package_json_paths_for_workflow):
                _touch_bulk_fix_progress(repository_id)
                _logger.info(
                    f"⏳ [Bulk Fix PR] Node lock workflow {idx + 1}/{len(package_json_paths_for_workflow)} "
                    f"path={package_json_path} pm={package_manager_for_workflow}"
                )
                await github_service.trigger_lock_file_workflow_and_wait(
                    owner=repo["owner"],
                    repo=repo["name"],
                    branch=branch_name,
                    package_json_path=package_json_path,
                    package_manager=package_manager_for_workflow,
                    dispatch_token=dispatch_token,
                    default_branch=repo.get("default_branch", "main"),
                )
            _logger.info(
                f"✅ [Bulk Fix PR] Node lock workflow(s) done for {len(package_json_paths_for_workflow)} path(s)"
            )

        # Step 2b — Go: go mod tidy per module touched by fixes
        if will_run_go_lock_workflow:
            _touch_bulk_fix_progress(repository_id)
            for idx, go_mod_path in enumerate(go_mod_paths_for_workflow):
                _touch_bulk_fix_progress(repository_id)
                _logger.info(
                    f"⏳ [Bulk Fix PR] Go lock workflow {idx + 1}/{len(go_mod_paths_for_workflow)} "
                    f"go_mod={go_mod_path}"
                )
                await github_service.trigger_go_lock_file_workflow_and_wait(
                    owner=repo["owner"],
                    repo=repo["name"],
                    branch=branch_name,
                    go_mod_path=go_mod_path,
                    dispatch_token=dispatch_token,
                    default_branch=repo.get("default_branch", "main"),
                )
            _logger.info(
                f"✅ [Bulk Fix PR] Go lock workflow(s) done for {len(go_mod_paths_for_workflow)} path(s)"
            )

        # Step 3 — Open the PR
        _touch_bulk_fix_progress(repository_id)
        result = await github_service.create_pull_request_from_branch(
            owner=repo["owner"],
            repo=repo["name"],
            base_branch=repo.get("default_branch", "main"),
            head_branch=branch_name,
            pr_title=pr_title,
            pr_body=pr_body,
            token=github_token,
        )

        pr_url = result.get("pr_url")
        pr_number = result.get("pr_number")

        # Step 4 — Persist PR info in state
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "pr_created",
                    "pr_url": pr_url,
                    "pr_number": pr_number,
                    "updated_at": now_iso(),
                },
            )
        _logger.info(f"✅ [Bulk Fix PR] PR created: {pr_url}")

        # Step 5 — Slack notification with PR link
        user = users_store.get_by_id(user_id)
        if user_id == "org-scan":
            try:
                await _send_org_scan_critical_pr_slack_dm(
                    notification_service,
                    settings,
                    repo,
                    repository_id,
                    pr_url,
                    pr_number,
                    stats,
                )
                _logger.info(
                    "✅ [Bulk Fix PR] Org-scan maintainer-summary Slack channel post dispatched"
                )
            except Exception as notify_err:
                _logger.warning(
                    "⚠️ [Bulk Fix PR] Org-scan Slack channel post failed: %s", notify_err
                )
        elif user and user.get("slack_user_id"):
            dm_ok = False
            try:
                dm_ok = await notification_service.send_dm(
                    user_id=user_id,
                    message=(
                        f"✅ *Bulk security fix PR is ready!*\n"
                        f"*Repo:* `{repo['full_name']}`\n"
                        f"*Issues fixed:* {stats.total} "
                        f"({stats.critical} critical, {stats.high} high, "
                        f"{stats.medium} medium, {stats.low} low)\n"
                        f"*PR:* {pr_url}"
                    ),
                )
            except Exception as notify_err:
                _logger.warning(f"⚠️ [Bulk Fix PR] Slack notification failed: {notify_err}")
            if dm_ok:
                _logger.info(f"✅ [Bulk Fix PR] Slack notification sent to user {user_id}")

    except Exception as e:
        _logger.error(f"❌ [Bulk Fix PR] Failed: {e}\n{traceback.format_exc()}")
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "error",
                    # Shown in the app; GitHub's raw response stays in the server log.
                    "error_message": "Failed to create the pull request on GitHub. Please try again.",
                    "updated_at": now_iso(),
                },
            )

        # Notify user of failure via Slack
        try:
            if user_id == "org-scan":
                await _send_org_scan_bulk_pr_failure_slack_dm(
                    notification_service,
                    settings,
                    repo,
                    str(e),
                    repository_id=repository_id,
                )
            else:
                user = users_store.get_by_id(user_id)
                if user and user.get("slack_user_id"):
                    await notification_service.send_dm(
                        user_id=user_id,
                        message=(
                            f"❌ *Bulk security fix PR failed*\n"
                            f"*Repo:* `{repo['full_name']}`\n"
                            f"*Error:* Failed to create the pull request on GitHub. Please try again."
                        ),
                    )
        except Exception:
            pass


@router.post("/{repository_id}/bulk-fix-create-pr")
async def create_bulk_fix_pr(
    repository_id: str,
    request_body: BulkFixPRRequest,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Start PR creation for bulk fixes in the background.

    Returns immediately with processing=True. The frontend should poll
    bulk-fix-state until status becomes 'pr_created' or 'error'.
    A Slack notification with the PR link is sent on completion.

    The file **contents** always come from the server-stored generated fix (the UI does not
    let users edit them); ``request_body.fixes`` only selects which of those files to include.
    Every selected path must also be one of the files identified for the repo's alerts.
    """
    settings = get_settings()
    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    await _require_bulk_fix_write(current_user, repo, github_service)
    repository_id = repo["id"]

    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    # Guard: don't start a second PR creation if one is already running
    existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    if existing_state and existing_state.get("status") == "pr_creating":
        return {"success": True, "processing": True, "message": "PR creation already in progress"}

    stored_fixes = (existing_state or {}).get("fixes")
    if not isinstance(stored_fixes, dict) or not stored_fixes:
        raise HTTPException(
            status_code=409,
            detail="No generated fix is ready for this repository. Generate fixes first.",
        )
    allowed_paths = _bulk_fix_allowed_paths(repository_id, existing_state)
    stored_by_path: Dict[str, str] = {}
    for path, content in stored_fixes.items():
        try:
            stored_by_path[guard_fix_path(path, allowed_paths)] = content
        except UnsafeRepoWritePath:
            continue
    selected_fixes: Dict[str, str] = {}
    for path in request_body.fixes.keys():
        try:
            normalized = guard_fix_path(path, allowed_paths)
        except UnsafeRepoWritePath:
            raise HTTPException(
                status_code=400,
                detail="One or more files are not among the files identified for this repository's security alerts.",
            )
        if normalized not in stored_by_path:
            raise HTTPException(
                status_code=400,
                detail="One or more files are not part of the generated fix. Regenerate fixes and try again.",
            )
        selected_fixes[normalized] = stored_by_path[normalized]
    if not selected_fixes:
        raise HTTPException(status_code=400, detail="Select at least one file to include in the PR.")
    summary = existing_state.get("summary") or request_body.summary

    # Mark as pr_creating immediately so the frontend can start polling
    triggered_at = now_iso()
    if existing_state:
        bulk_fix_suggestions_store.update(
            existing_state["id"],
            {
                "status": "pr_creating",
                "triggered_by_user_id": current_user["id"],
                "triggered_at": triggered_at,
                "updated_at": triggered_at,
            },
        )

    from main import app
    background_tasks.add_task(
        _create_bulk_fix_pr_background,
        repository_id=repository_id,
        user_id=current_user["id"],
        repo=repo,
        fixes=selected_fixes,
        summary=summary,
        stats=request_body.stats,
        github_token=github_token,
        app=app,
    )

    return {"success": True, "processing": True, "message": "PR creation started in background. You'll be notified in Slack when ready."}


@router.post("/{repository_id}/bulk-fix-close-pr")
async def close_bulk_fix_pr(
    repository_id: str,
    request_body: BulkFixClosePRRequest,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Close the bulk fix PR to allow regeneration of fixes."""
    # Extract from request body
    pr_number = request_body.pr_number

    settings = get_settings()
    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    await _require_bulk_fix_write(current_user, repo, github_service)
    repository_id = repo["id"]

    existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
    # Only the PR this bulk fix opened may be closed here — not any PR number in the repo.
    if not existing_state or existing_state.get("pr_number") != pr_number:
        raise HTTPException(
            status_code=400,
            detail="That pull request is not the open bulk fix PR for this repository.",
        )
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    try:
        await github_service.close_pull_request(
            owner=repo["owner"],
            repo=repo["name"],
            pr_number=pr_number,
            token=github_token,
        )

        # Reset per-user bulk fix state to allow regeneration
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "idle",
                    "fixes": None,
                    "summary": None,
                    "stats": None,
                    "pr_url": None,
                    "pr_number": None,
                    "error_message": None,
                    "updated_at": now_iso(),
                }
            )
            print(f"✅ [Bulk Fix] Reset state after closing PR #{pr_number}")

        return {
            "success": True,
            "message": f"PR #{pr_number} closed successfully",
        }

    except Exception:
        logger.exception("[Close Bulk PR] Failed to close PR #%s for %s", pr_number, repo.get("full_name"))
        raise HTTPException(status_code=500, detail="Failed to close the pull request on GitHub. Please try again.")


@router.post("/{repository_id}/bulk-fix-clear")
async def clear_bulk_fix(
    repository_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Clear the bulk fix state to allow regeneration."""
    repo = _resolve_repo_for_bulk_fix(repository_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    await _require_bulk_fix_write(current_user, repo, github_service)
    repository_id = repo["id"]

    try:
        # Reset per-user bulk fix state
        existing_state = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if existing_state:
            bulk_fix_suggestions_store.update(
                existing_state["id"],
                {
                    "status": "idle",
                    "fixes": None,
                    "summary": None,
                    "stats": None,
                    "pr_url": None,
                    "pr_number": None,
                    "error_message": None,
                    "updated_at": now_iso(),
                }
            )
            print(f"✅ [Bulk Fix] Cleared state for repository {repository_id}")

        return {"success": True}

    except Exception:
        logger.exception("[Bulk Fix] Failed to clear state for %s", repository_id)
        raise HTTPException(status_code=500, detail="Failed to clear bulk fix state. Please try again.")


def _parse_bulk_fix_response(response_text: str) -> dict:
    """Parse AI response containing multiple file fixes.
    
    Expected format:
    ---FILE: path/to/file.ext---
    [file content]
    ---FILE: another/file.ext---
    [file content]
    ---SUMMARY---
    [summary text]
    """
    files = {}
    summary = ""
    
    # Split by file markers
    parts = response_text.split("---FILE:")
    
    for part in parts[1:]:  # Skip first part (before any file marker)
        if "---" not in part:
            continue
        
        # Extract file path and content
        lines = part.split("\n", 1)
        if len(lines) < 2:
            continue
        
        file_path = lines[0].strip().rstrip("---").strip()
        rest = lines[1]
        
        # Check if there's a summary or another file marker
        if "---SUMMARY---" in rest:
            content_part, summary_part = rest.split("---SUMMARY---", 1)
            content = content_part.strip()
            summary = summary_part.strip()
        elif "---FILE:" in rest:
            # Another file follows
            content = rest.split("---FILE:")[0].strip()
        else:
            content = rest.strip()
        
        # Remove code fence if present
        if content.startswith("```"):
            lines = content.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines)
        
        files[file_path] = content
    
    # Extract summary if not already found
    if not summary and "---SUMMARY---" in response_text:
        summary = response_text.split("---SUMMARY---")[-1].strip()
    
    return {
        "files": files,
        "summary": summary,
    }
