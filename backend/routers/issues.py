"""Security issues router."""

import re
import asyncio
import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks

from models import (
    SecurityIssueResponse,
    SecurityIssueListResponse,
    FixRequest,
    FixResponse,
    CommitResponse,
    PRRequest,
    PRResponse,
    DismissRequest,
    DismissResponse,
    repositories_store,
    subscriptions_store,
    security_issues_store,
    fix_suggestions_store,
    users_store,
    generate_id,
    now_iso,
)
from services import GitHubService, AIService, NotificationService
from services.rate_limit import rate_limited
from deps import get_github_service, get_ai_service, get_current_user, get_notification_service
from config import get_settings
from services.github_service import UnsafeRepoWritePath, pr_attribution_footer
from services.repo_access import (
    allowed_fix_paths_for_issues,
    guard_fix_path,
    require_live_repo_write,
    require_user_github_token,
    resolve_github_action_token,
    user_is_scanned_org_member,
    user_may_access_org_scanned_repo_or_live_github_write,
    user_may_list_issues_for_org_repo,
)

router = APIRouter()
_log = logging.getLogger(__name__)


async def _get_repo_for_user(
    repository_id: str,
    current_user: dict,
    github_service: GitHubService,
):
    """Return the repository if the user may access it (subscription or org-scanned), else None."""
    user_id = current_user["id"]
    repo = repositories_store.get_by_id(repository_id)
    if not repo:
        return None
    if repo.get("org_scan_included"):
        owner = (repo.get("owner") or "").strip()
        name = (repo.get("name") or "").strip()
        if not owner or not name:
            return None
        allowed = await user_may_access_org_scanned_repo_or_live_github_write(
            current_user,
            repo,
            owner,
            name,
            github_service,
        )
        if not allowed:
            return None
        return repo
    subscription = subscriptions_store.find_one(
        user_id=user_id, repository_id=repository_id
    )
    if not subscription:
        return None
    return repo


async def _get_repo_for_user_write(
    repository_id: str,
    current_user: dict,
    github_service: GitHubService,
):
    """Strict gate for fix / commit / PR actions; raises 403 instead of returning None.

    Org-scanned repos run these with the org-wide App token, so the user needs **live**
    push/maintain/admin on GitHub (cached 60s) — the stored maintainer snapshot (which also
    lists security-manager roles) is not enough. Other repos use the subscriber's own token.
    """
    repo = await _get_repo_for_user(repository_id, current_user, github_service)
    if not repo:
        raise HTTPException(status_code=403, detail="Access denied")
    await require_live_repo_write(current_user, repo, github_service)
    return repo


def _guarded_fix_target_path(issue: dict, fix: dict) -> str:
    """The file a single-issue fix writes, checked by the shared path guard (400 when unsafe)."""
    target = fix.get("target_file_path") or issue.get("file_path")
    try:
        return guard_fix_path(target, allowed_fix_paths_for_issues([issue]))
    except UnsafeRepoWritePath:
        raise HTTPException(
            status_code=400,
            detail="This fix targets a file that DependOnMe does not write (e.g. under .github/).",
        )


async def _get_repo_for_user_read(
    repository_id: str,
    current_user: dict,
    github_service: GitHubService,
):
    """Read-only variant of :func:`_get_repo_for_user`.

    Scanned-org members may **read** issues of any org-scanned repo (the repo list is
    search/pin driven, not permission driven). Writes (fix, commit, PR, dismiss) must keep
    using the strict :func:`_get_repo_for_user`.
    """
    repo = repositories_store.get_by_id(repository_id)
    if not repo:
        return None
    if repo.get("org_scan_included") and await user_is_scanned_org_member(
        current_user, github_service
    ):
        return repo
    return await _get_repo_for_user(repository_id, current_user, github_service)




async def _generate_fix_background(
    issue_id: str,
    user_id: str,
    github_token: str,
    issue: dict,
    repo: dict,
    fix_file_path: str,
    file_content: str,
    repository_tree: str,
    is_lock_file: bool,
    regenerate: bool,
    user_instructions: Optional[str],
    line_number: Optional[int],
):
    """Background task to generate AI fix and send Slack notification when done."""
    import logging
    logger = logging.getLogger(__name__)
    
    from main import app
    ai_service = app.state.ai_service
    notification_service = app.state.notification_service
    settings = get_settings()
    
    logger.info(f"🔄 [Fix Generation] Background task started for issue {issue_id}")
    logger.info(f"   Issue: {issue.get('title', 'Unknown')}")
    logger.info(f"   File: {fix_file_path}")
    logger.info(f"   File size: {len(file_content):,} characters")
    logger.info(f"   Regenerate: {regenerate}")
    if user_instructions:
        logger.info(f"   User instructions: {user_instructions[:200]}..." if len(user_instructions) > 200 else f"   User instructions: {user_instructions}")
    else:
        logger.info(f"   User instructions: None")

    # Check current status in DB
    current_issue = security_issues_store.get_by_id(issue_id)
    current_status = current_issue.get("fix_generation_status", "unknown") if current_issue else "not_found"
    logger.info(f"📊 [Fix Generation] Issue {issue_id}: Current status in DB: {current_status}")
    
    try:
        print(f"🤖 [Fix Generation] Calling AI service for issue {issue_id}...")
        result = await ai_service.analyze_issue(
            issue_type=issue["type"],
            title=issue["title"],
            description=issue.get("description") or "",
            file_content=file_content,
            file_path=fix_file_path,
            package_name=issue.get("package_name"),
            vulnerable_version=issue.get("vulnerable_version"),
            patched_version=issue.get("patched_version"),
            regenerate=regenerate,
            user_instructions=user_instructions,
            repository_tree=repository_tree,
            line_number=line_number,
            is_lock_file_source=is_lock_file,
        )
        
        print(f"✅ [Fix Generation] AI service completed for issue {issue_id}")
        
        if "error" in result:
            # Reset generation flag to allow regeneration
            error_message = result.get("error", "Unknown error occurred")
            logger.error(f"❌ [Fix Generation] Issue {issue_id}: AI service returned error: {error_message}")
            logger.info(f"🔄 [Fix Generation] Issue {issue_id}: Resetting status to 'idle' after error")
            security_issues_store.update(issue_id, {
                "fix_generation_status": "idle",
                "fix_generation_started_at": None
            })

            # Verify the update
            updated_issue = security_issues_store.get_by_id(issue_id)
            updated_status = updated_issue.get("fix_generation_status", "unknown") if updated_issue else "not_found"
            logger.info(f"✅ [Fix Generation] Issue {issue_id}: Status reset in DB. New status: {updated_status}")
            
            # Send error notification with same format as success
            user = users_store.get_by_id(user_id)
            error_message = result.get("error", "Unknown error occurred")
            repo_name = repo.get("full_name", "Unknown")
            
            if user and user.get("slack_user_id"):
                try:
                    issue_url = f"{settings.frontend_url}/app/issues?open={issue_id}"
                    await notification_service.send_fix_notification(
                        user_id=user_id,
                        issue_title=issue.get("title", "Unknown"),
                        repo_name=repo_name,
                        issue_url=issue_url,
                        fix_details={
                            "error": error_message,
                        },
                    )
                    print(f"✅ [Fix Generation] Error notification sent to Slack for issue {issue_id}")
                except Exception as e:
                    print(f"⚠️ [Fix Generation] Failed to send error notification to Slack for issue {issue_id}: {e}")
            else:
                print(f"⚠️ [Fix Generation] User {user_id} does not have Slack configured, skipping notification")
            
            print(f"❌ [Fix Generation] Fix generation failed for issue {issue_id}: {error_message}")
            return
        
        # Save the fix
        print(f"💾 [Fix Generation] Saving fix to database for issue {issue_id}...")
        fix_id = generate_id()
        fix_suggestions_store.insert({
            "id": fix_id,
            "issue_id": issue["id"],
            "target_file_path": fix_file_path,
            "is_lock_file_fix": is_lock_file,
            "original_content": file_content,
            "fixed_content": result["fixed_content"],
            "diff": result.get("diff", ""),
            "explanation": result["explanation"],
            "category": result["category"].value if hasattr(result["category"], "value") else result["category"],
            "requires_review": result["requires_review"],
            "has_breaking_changes": result.get("has_breaking_changes", False),
            "breaking_details": result.get("breaking_details"),
            "no_changes_needed": result.get("no_changes_needed", False),
        })

        # Reload issue to get the start time that was set when generation began
        updated_issue = security_issues_store.get_by_id(issue["id"])
        fix_started_at_str = updated_issue.get("fix_generation_started_at") if updated_issue else None

        # Update issue status and mark fix generation as complete
        logger.info(f"💾 [Fix Generation] Issue {issue_id}: Updating status to 'ready' in database")
        update_data = {
            "fix_generation_status": "ready",
            "fix_generation_started_at": None
        }
        if result.get("no_changes_needed"):
            update_data["status"] = "fixed"
            logger.info(f"✅ [Fix Generation] Issue {issue_id}: No changes needed, marking as 'fixed'")
            security_issues_store.update(issue["id"], update_data)
        else:
            update_data["status"] = "in_progress"
            logger.info(f"✅ [Fix Generation] Issue {issue_id}: Fix ready, marking as 'in_progress'")
            security_issues_store.update(issue["id"], update_data)

        # Verify the update
        updated_issue = security_issues_store.get_by_id(issue_id)
        updated_status = updated_issue.get("fix_generation_status", "unknown") if updated_issue else "not_found"
        logger.info(f"✅ [Fix Generation] Issue {issue_id}: Status updated in DB. New status: {updated_status}")
        
        # Send Slack notification only if fix generation took longer than 30 seconds
        # (same threshold as frontend toast - only notify if user had to wait)
        from datetime import datetime, timezone
        should_send_slack = False
        
        if fix_started_at_str:
            try:
                fix_started_at = datetime.fromisoformat(fix_started_at_str.replace("Z", "+00:00"))
                elapsed_seconds = (datetime.now(timezone.utc) - fix_started_at).total_seconds()
                should_send_slack = elapsed_seconds > 30  # Only send if took longer than 30 seconds
                print(f"⏱️ [Fix Generation] Fix generation took {elapsed_seconds:.1f} seconds for issue {issue_id}")
            except Exception as e:
                print(f"⚠️ [Fix Generation] Failed to parse start time for issue {issue_id}: {e}")
                # If we can't parse the time, default to sending notification (safe fallback)
                should_send_slack = True
        else:
            # If no start time recorded, default to sending notification (safe fallback)
            print(f"⚠️ [Fix Generation] No start time recorded for issue {issue_id}, sending notification")
            should_send_slack = True
        
        if should_send_slack:
            print(f"📧 [Fix Generation] Sending Slack notification for issue {issue_id} (took longer than 30 seconds)...")
            user = users_store.get_by_id(user_id)
            if user and user.get("slack_user_id"):
                try:
                    issue_url = f"{settings.frontend_url}/app/issues?open={issue_id}"
                    repo_name = repo.get("full_name", "Unknown")
                    
                    # Prepare fix details for the notification
                    category = result.get("category")
                    if hasattr(category, "value"):
                        category = category.value
                    elif category is None:
                        category = "unknown"
                    
                    fix_details = {
                        "category": category,
                        "requires_review": result.get("requires_review", True),
                        "has_breaking_changes": result.get("has_breaking_changes", False),
                        "no_changes_needed": result.get("no_changes_needed", False),
                    }
                    
                    await notification_service.send_fix_notification(
                        user_id=user_id,
                        issue_title=issue.get("title", "Unknown"),
                        repo_name=repo_name,
                        issue_url=issue_url,
                        fix_details=fix_details,
                    )
                    print(f"✅ [Fix Generation] Slack notification sent for issue {issue_id}")
                except Exception as e:
                    print(f"⚠️ [Fix Generation] Failed to send Slack notification for issue {issue_id}: {e}")
        else:
            print(f"⏭️ [Fix Generation] Skipping Slack notification for issue {issue_id} (completed in <30 seconds)")
        
        print(f"✅ [Fix Generation] Successfully completed fix generation for issue {issue_id}")
                
    except Exception as e:
        import traceback
        error_traceback = traceback.format_exc()
        error_message = str(e)
        print(f"❌ [Fix Generation] Exception during fix generation for issue {issue_id}: {error_message}")
        print(f"   Traceback: {error_traceback}")

        # Always reset generation flag to allow regeneration, even if notification fails
        try:
            security_issues_store.update(issue_id, {
                "fix_generation_status": "idle",
                "fix_generation_started_at": None
            })
            print(f"✅ [Fix Generation] Reset generation flag to 'idle' for issue {issue_id}")
        except Exception as update_error:
            print(f"⚠️ [Fix Generation] Failed to reset generation flag for issue {issue_id}: {update_error}")
        
        # Send error notification with same format as success
        user = users_store.get_by_id(user_id)
        repo_name = repo.get("full_name", "Unknown") if repo else "Unknown"
        
        if user and user.get("slack_user_id"):
            try:
                issue_url = f"{settings.frontend_url}/app/issues?open={issue_id}"
                # Truncate long error messages for Slack
                display_error = error_message[:500] + "..." if len(error_message) > 500 else error_message
                await notification_service.send_fix_notification(
                    user_id=user_id,
                    issue_title=issue.get("title", "Unknown"),
                    repo_name=repo_name,
                    issue_url=issue_url,
                    fix_details={
                        "error": display_error,
                    },
                )
                print(f"✅ [Fix Generation] Error notification sent to Slack for issue {issue_id}")
            except Exception as notify_error:
                print(f"⚠️ [Fix Generation] Failed to send error notification to Slack for issue {issue_id}: {notify_error}")
        else:
            print(f"⚠️ [Fix Generation] User {user_id} does not have Slack configured, skipping notification")


def _parse_severities_param(severities: Optional[str], single_severity: Optional[str]) -> Optional[set[str]]:
    """Return allowed severity set, or None = no severity filter."""
    _allowed = frozenset({"critical", "high", "medium", "low"})
    if severities and str(severities).strip():
        out = {s.strip().lower() for s in str(severities).split(",") if s.strip()}
        out = {s for s in out if s in _allowed}
        return out if out else None
    if single_severity and str(single_severity).strip() in _allowed:
        return {str(single_severity).strip().lower()}
    return None


@router.get("", response_model=SecurityIssueListResponse)
async def list_issues(
    organization: Optional[str] = Query(
        None,
        max_length=100,
        description="Filter by GitHub organization (repository `owner` login, case-insensitive)",
    ),
    repository: Optional[str] = Query(None, description="Filter by repository full_name"),
    repos: Optional[str] = Query(
        None,
        description="Comma-separated repo full names the client has pinned (localStorage list)",
    ),
    severity: Optional[str] = Query(None, description="Filter by a single severity (ignored if `severities` is set)"),
    severities: Optional[str] = Query(
        None, description="Comma-separated severities, e.g. critical,high,low"
    ),
    q: Optional[str] = Query(None, max_length=500, description="Search title, description, CVE, package, path, repo name"),
    issue_type: Optional[str] = Query(None, description="Filter by issue type"),
    status: Optional[str] = Query(None, description="Filter by status (open, in_progress, fixed, dismissed)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """List security issues across subscribed and organization-scanned repositories."""
    user_id = current_user["id"]

    # One membership check per request (cached). Org members may read issues for org-scanned
    # repos they pinned (``repos`` names from the client's localStorage list) on top of the
    # maintainer/admin visibility that existed before; writes stay gated per repo.
    is_org_member = await user_is_scanned_org_member(current_user, github_service)
    pinned_names = {n.strip().lower() for n in (repos or "").split(",") if n.strip()}

    def _may_read_org_repo(row: dict) -> bool:
        if user_may_list_issues_for_org_repo(current_user, row):
            return True
        fn = str(row.get("full_name") or "").strip().lower()
        return is_org_member and fn in pinned_names

    user_subs = subscriptions_store.find_many(user_id=user_id)
    repo_ids_from_subs: list[str] = []
    for sub in user_subs:
        rid = sub.get("repository_id")
        if not rid:
            continue
        row = repositories_store.get_by_id(rid)
        if not row:
            continue
        if row.get("org_scan_included") and not (
            is_org_member or user_may_list_issues_for_org_repo(current_user, row)
        ):
            continue
        repo_ids_from_subs.append(rid)
    org_repo_ids = [
        r["id"]
        for r in repositories_store.get_all()
        if r.get("org_scan_included") and _may_read_org_repo(r)
    ]
    repo_ids = list(dict.fromkeys(org_repo_ids + repo_ids_from_subs))
    user_repos = [repositories_store.get_by_id(rid) for rid in repo_ids]
    user_repos = [r for r in user_repos if r]
    if organization and (org_f := organization.strip().lower()):
        user_repos = [
            r for r in user_repos if (r.get("owner") or "").lower() == org_f
        ]
        repo_ids = [r["id"] for r in user_repos]
    repo_map = {r["id"]: r["full_name"] for r in user_repos}

    if not repo_ids:
        return SecurityIssueListResponse(
            items=[],
            total=0,
            page=page,
            page_size=page_size,
            total_pages=0,
        )

    all_issues = []
    for repo_id in repo_ids:
        issues = security_issues_store.find_many(repository_id=repo_id)
        all_issues.extend(issues)

    if repository:
        repo = repositories_store.find_one(full_name=repository)
        if repo and repo["id"] in repo_ids:
            all_issues = [i for i in all_issues if i["repository_id"] == repo["id"]]
        else:
            all_issues = []
    
    sev_filter = _parse_severities_param(severities, severity)
    if sev_filter is not None:
        all_issues = [i for i in all_issues if (i.get("severity") or "").lower() in sev_filter]
    
    if issue_type:
        all_issues = [i for i in all_issues if i.get("type") == issue_type]
    
    if status:
        all_issues = [i for i in all_issues if i.get("status") == status]
    else:
        # By default, exclude dismissed issues unless explicitly requested
        all_issues = [i for i in all_issues if i.get("status") != "dismissed"]

    if q and (qstrip := q.strip().lower()):
        def _search_blob(iss: dict) -> str:
            rname = repo_map.get(iss.get("repository_id") or "", "") or ""
            parts = [
                rname,
                str(iss.get("title") or ""),
                str(iss.get("description") or ""),
                str(iss.get("cve_id") or ""),
                str(iss.get("package_name") or ""),
                str(iss.get("file_path") or ""),
            ]
            return " ".join(parts).lower()

        all_issues = [i for i in all_issues if qstrip in _search_blob(i)]
    
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_issues.sort(key=lambda x: (
        severity_order.get(x.get("severity", "medium"), 2),
        x.get("created_at", "")
    ))
    all_issues.reverse()
    
    total = len(all_issues)
    total_pages = (total + page_size - 1) // page_size
    start = (page - 1) * page_size
    end = start + page_size
    paginated_issues = all_issues[start:end]

    # Batch load all fix suggestions for paginated issues (fix N+1 pattern)
    # This reduces from (1 + N) GCS reads to just 2 GCS reads total
    issue_ids = [issue["id"] for issue in paginated_issues]
    all_fix_suggestions = fix_suggestions_store.find_many()
    fixes_by_issue = {fix["issue_id"]: fix for fix in all_fix_suggestions if fix.get("issue_id") in issue_ids}

    items = []
    for issue in paginated_issues:
        fix_suggestion = fixes_by_issue.get(issue["id"])  # Memory lookup instead of GCS read
        has_fix = fix_suggestion is not None
        # PR info: check issue first (persisted), fallback to fix_suggestion
        pr_url = issue.get("pr_url") or (fix_suggestion.get("pr_url") if fix_suggestion else None)
        pr_merged = issue.get("pr_merged", False) or (fix_suggestion.get("merged", False) if fix_suggestion else False)

        items.append(SecurityIssueResponse(
            id=issue["id"],
            repository_id=issue["repository_id"],
            repository_name=repo_map.get(issue["repository_id"], "Unknown"),
            github_alert_number=issue["github_alert_number"],
            github_html_url=issue.get("github_html_url"),
            type=issue["type"],
            severity=issue["severity"],
            title=issue["title"],
            description=issue.get("description") or "",
            cve_id=issue.get("cve_id"),
            cwes=issue.get("cwes"),
            package_name=issue.get("package_name"),
            vulnerable_version=issue.get("vulnerable_version"),
            patched_version=issue.get("patched_version"),
            file_path=issue.get("file_path"),
            line_number=issue.get("line_number"),
            status=issue["status"],
            dismissed_reason=issue.get("dismissed_reason"),
            dismissed_at=issue.get("dismissed_at"),
            has_fix_suggestion=has_fix,
            pr_url=pr_url,
            pr_merged=pr_merged,
            ai_dismissable=issue.get("ai_dismissable", False),
            ai_dismiss_reason=issue.get("ai_dismiss_reason"),
            ai_dismiss_explanation=issue.get("ai_dismiss_explanation"),
            ai_dismiss_analysis_status=issue.get("ai_dismiss_analysis_status"),
            fix_generation_status=issue.get("fix_generation_status", "idle"),
            created_at=issue["created_at"],
            updated_at=issue.get("updated_at", issue["created_at"]),
        ))
    
    return SecurityIssueListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{issue_id}", response_model=SecurityIssueResponse)
async def get_issue(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Get details of a specific security issue."""
    issue = security_issues_store.get_by_id(issue_id)
    
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_read(
        issue["repository_id"], current_user, github_service
    )
    if not repo:
        raise HTTPException(status_code=403, detail="Access denied")

    fix_suggestion = fix_suggestions_store.find_one(issue_id=issue["id"])
    has_fix = fix_suggestion is not None
    pr_url = issue.get("pr_url") or (fix_suggestion.get("pr_url") if fix_suggestion else None)
    pr_merged = issue.get("pr_merged", False) or (fix_suggestion.get("merged", False) if fix_suggestion else False)

    return SecurityIssueResponse(
        id=issue["id"],
        repository_id=issue["repository_id"],
        repository_name=repo["full_name"],
        github_alert_number=issue["github_alert_number"],
        github_html_url=issue.get("github_html_url"),
        type=issue["type"],
        severity=issue["severity"],
        title=issue["title"],
        description=issue.get("description") or "",
        cve_id=issue.get("cve_id"),
        cwes=issue.get("cwes"),
        package_name=issue.get("package_name"),
        vulnerable_version=issue.get("vulnerable_version"),
        patched_version=issue.get("patched_version"),
        file_path=issue.get("file_path"),
        line_number=issue.get("line_number"),
        status=issue["status"],
        dismissed_reason=issue.get("dismissed_reason"),
        dismissed_at=issue.get("dismissed_at"),
        has_fix_suggestion=has_fix,
        pr_url=pr_url,
        pr_merged=pr_merged,
        ai_dismissable=issue.get("ai_dismissable", False),
        ai_dismiss_reason=issue.get("ai_dismiss_reason"),
        ai_dismiss_explanation=issue.get("ai_dismiss_explanation"),
        ai_dismiss_analysis_status=issue.get("ai_dismiss_analysis_status"),
        fix_generation_status=issue.get("fix_generation_status", "idle"),
        created_at=issue["created_at"],
        updated_at=issue.get("updated_at", issue["created_at"]),
    )


async def _analyze_dismiss_background(
    issue_id: str,
    issue: dict,
    repo: dict,
    file_content: str,
    repository_tree: str,
    installed_version: Optional[str],
):
    """Background task: run AI dismissability analysis and update issue."""
    import logging
    logger = logging.getLogger(__name__)
    from main import app
    ai_service = app.state.ai_service
    logger.info(f"🔄 [Dismiss Analysis] Background task started for issue {issue_id}")
    try:
        result = await ai_service.analyze_dismissability(
            issue_type=issue["type"],
            severity=issue["severity"],
            title=issue["title"],
            description=issue.get("description", ""),
            package_name=issue.get("package_name"),
            cve_id=issue.get("cve_id"),
            vulnerable_version=issue.get("vulnerable_version"),
            patched_version=issue.get("patched_version"),
            installed_version=installed_version,
            file_content=file_content[:5000] if file_content else None,
            repository_tree=repository_tree,
        )
        claude_status = (result.get("claude_api_status") or "success").lower()
        via_claude = claude_status in ("success", "failure")
        security_issues_store.update(issue_id, {
            "ai_dismissable": result["dismissable"],
            "ai_dismiss_reason": result.get("reason"),
            "ai_dismiss_explanation": result["explanation"],
            "ai_dismiss_analysis_status": "done",
            "ai_dismiss_via_claude": via_claude and claude_status == "success",
        })
        logger.info(f"✅ [Dismiss Analysis] Issue {issue_id}: analysis done, dismissable={result['dismissable']}")
    except Exception as e:
        logger.exception(f"❌ [Dismiss Analysis] Issue {issue_id}: {e}")
        security_issues_store.update(issue_id, {"ai_dismiss_analysis_status": "idle"})


@router.post("/{issue_id}/analyze-dismiss")
async def analyze_dismiss(
    issue_id: str,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("ai")),
    github_service: GitHubService = Depends(get_github_service),
    ai_service: AIService = Depends(get_ai_service),
):
    """Analyze whether an issue can be safely dismissed using AI."""
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user(
        issue["repository_id"], current_user, github_service
    )
    if not repo:
        raise HTTPException(status_code=403, detail="Access denied")

    # Check if there's a fix suggestion that says no changes needed (already patched)
    fix_suggestion = fix_suggestions_store.find_one(issue_id=issue["id"])
    if fix_suggestion and fix_suggestion.get("no_changes_needed"):
        result = {
            "dismissable": True,
            "reason": "fix_started",  # Use "fix_started" since the issue is already resolved
            "explanation": "This issue can be safely dismissed. The AI fix analysis determined that no code changes are needed because the current version already includes the security fix. The vulnerability has already been patched in your codebase.",
        }
        # Store and return
        security_issues_store.update(issue["id"], {
            "ai_dismissable": True,
            "ai_dismiss_reason": result["reason"],
            "ai_dismiss_explanation": result["explanation"],
            "ai_dismiss_analysis_status": "done",
            "ai_dismiss_via_claude": False,
        })
        return result
    
    # Check if already analyzed (cached result)
    if issue.get("ai_dismiss_explanation") and issue.get("ai_dismiss_analysis_status") != "analyzing":
        return {
            "dismissable": issue.get("ai_dismissable", False),
            "reason": issue.get("ai_dismiss_reason"),
            "explanation": issue.get("ai_dismiss_explanation"),
        }
    
    # Analysis already in progress — return immediately for polling
    if issue.get("ai_dismiss_analysis_status") == "analyzing":
        return {"processing": True}
    
    # Fetch file content and tree in request (same as fix generation), then run AI in background
    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)
    installed_version = None
    file_content = ""
    repository_tree = ""
    
    if github_token:
        try:
            repository_tree = await github_service.get_repository_tree(
                owner=repo["owner"],
                repo=repo["name"],
                token=github_token,
                branch=repo.get("default_branch", "main"),
            )
        except Exception:
            pass
        if issue.get("file_path") and issue.get("package_name"):
            try:
                original_file_path = issue.get("file_path", "")
                fix_file_path = original_file_path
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
                for lock_file, manifest_file in lock_to_manifest.items():
                    if lock_file in original_file_path.lower():
                        fix_file_path = original_file_path.replace(lock_file, manifest_file)
                        if "/" in original_file_path:
                            dir_path = "/".join(original_file_path.split("/")[:-1])
                            fix_file_path = f"{dir_path}/{manifest_file}" if dir_path else manifest_file
                        else:
                            fix_file_path = manifest_file
                        break
                file_content = await github_service.get_file_content(
                    owner=repo["owner"],
                    repo=repo["name"],
                    path=fix_file_path,
                    token=github_token,
                )
                package_name = issue.get("package_name", "")
                if package_name and file_content:
                    if "package.json" in fix_file_path.lower():
                        pattern = rf'"{re.escape(package_name)}"\s*:\s*"([^"]+)"'
                        match = re.search(pattern, file_content)
                        if match:
                            installed_version = match.group(1)
                    elif any(x in fix_file_path.lower() for x in ["requirements", "pipfile", "pyproject"]):
                        pattern = rf'{re.escape(package_name)}[=<>!]+([^\s,]+)'
                        match = re.search(pattern, file_content, re.IGNORECASE)
                        if match:
                            installed_version = match.group(1)
            except Exception:
                pass
    
    # Mark as analyzing and start background task
    security_issues_store.update(issue["id"], {"ai_dismiss_analysis_status": "analyzing"})
    background_tasks.add_task(
        _analyze_dismiss_background,
        issue_id=issue["id"],
        issue=issue,
        repo=repo,
        file_content=file_content[:5000] if file_content else "",
        repository_tree=repository_tree,
        installed_version=installed_version,
    )
    return {"processing": True}


@router.get("/{issue_id}/pr-status")
async def get_pr_status(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Poll PR creation status for an issue.

    Returns pr_creation_status: 'creating' | 'done' | 'error' | None
    Frontend polls this until status is 'done' or 'error'.
    """
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_read(
        issue["repository_id"], current_user, github_service
    )
    if not repo:
        raise HTTPException(status_code=403, detail="Access denied")

    return {
        "issue_id": issue_id,
        "pr_creation_status": issue.get("pr_creation_status"),  # creating | done | error | None
        "pr_url": issue.get("pr_url"),
        "pr_number": issue.get("pr_number"),
        "pr_merged": issue.get("pr_merged", False),
    }


@router.get("/{issue_id}/fix/status")
async def get_fix_status(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Get the current status of fix generation for an issue."""
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_read(
        issue["repository_id"], current_user, github_service
    )
    if not repo:
        raise HTTPException(status_code=403, detail="Access denied")

    fix_generation_status = issue.get("fix_generation_status", "idle")
    existing_fix = fix_suggestions_store.find_one(issue_id=issue["id"])

    return {
        "issue_id": issue_id,
        "status": fix_generation_status,
        "has_fix": existing_fix is not None,
        "issue_title": issue.get("title", "Unknown"),
        "file_path": issue.get("file_path", "Unknown"),
        "updated_at": issue.get("updated_at", issue.get("created_at", "")),
    }


@router.get("/{issue_id}/fix", response_model=FixResponse)
async def get_fix(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Get existing fix suggestion for an issue (if available)."""
    import logging
    logger = logging.getLogger(__name__)
    
    logger.info(f"📥 [Fix Generation] GET /api/issues/{issue_id}/fix - Checking fix status")
    
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        logger.error(f"❌ [Fix Generation] Issue {issue_id}: Issue not found")
        raise HTTPException(status_code=404, detail="Issue not found")

    # Returns the repository file's full contents, so scanned-org membership alone is not
    # enough: the caller must be a maintainer of this repository (or have live push).
    repo = await _get_repo_for_user(
        issue["repository_id"], current_user, github_service
    )
    if not repo:
        logger.error(f"❌ [Fix Generation] Issue {issue_id}: Access denied")
        raise HTTPException(status_code=403, detail="Access denied")

    existing_fix = fix_suggestions_store.find_one(issue_id=issue["id"])
    fix_generation_status = issue.get("fix_generation_status", "idle")

    logger.info(f"📊 [Fix Generation] Issue {issue_id}: Status={fix_generation_status}, has_existing_fix={bool(existing_fix)}")

    if existing_fix:
        logger.info(f"✅ [Fix Generation] Issue {issue_id}: Returning existing fix")
        return FixResponse(
            success=True,
            issue_id=issue["id"],
            processing=False,
            original_content=existing_fix.get("original_content"),
            fixed_content=existing_fix.get("fixed_content"),
            diff=existing_fix.get("diff"),
            explanation=existing_fix.get("explanation"),
            category=existing_fix.get("category"),
            requires_review=existing_fix.get("requires_review", True),
            has_breaking_changes=existing_fix.get("has_breaking_changes", False),
            breaking_details=existing_fix.get("breaking_details"),
            no_changes_needed=existing_fix.get("no_changes_needed", False),
        )
    
    # Check if fix generation is in progress
    if fix_generation_status == "generating":
        logger.info(f"⏳ [Fix Generation] Issue {issue_id}: Still generating, returning processing=true")
        return FixResponse(
            success=True,
            issue_id=issue["id"],
            processing=True,
        )
    
    # No fix and not generating
    logger.info(f"❌ [Fix Generation] Issue {issue_id}: No fix available, status={fix_generation_status}")
    return FixResponse(
        success=False,
        issue_id=issue["id"],
        processing=False,
        error="No fix suggestion available",
    )


@router.post("/{issue_id}/fix", response_model=FixResponse)
async def generate_fix(
    issue_id: str,
    background_tasks: BackgroundTasks,
    request: FixRequest = None,
    current_user: dict = Depends(get_current_user),
    _rate_limit: None = Depends(rate_limited("ai")),
    github_service: GitHubService = Depends(get_github_service),
    notification_service: NotificationService = Depends(get_notification_service),
):
    """Generate an AI fix suggestion for an issue. Returns immediately and processes in background."""
    import logging
    logger = logging.getLogger(__name__)
    
    logger.info(f"🚀 [Fix Generation] POST /api/issues/{issue_id}/fix - Starting fix generation request")
    
    # Handle optional request body
    regenerate = request.regenerate if request else False
    user_instructions = request.instructions if request else None
    logger.info(f"📝 [Fix Generation] Issue {issue_id}: regenerate={regenerate}, has_instructions={bool(user_instructions)}")
    
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        logger.error(f"❌ [Fix Generation] Issue {issue_id}: Issue not found")
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_write(
        issue["repository_id"], current_user, github_service
    )

    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    existing_fix = fix_suggestions_store.find_one(issue_id=issue["id"])

    # Check if fix generation is already in progress
    fix_generation_status = issue.get("fix_generation_status", "idle")
    logger.info(f"📊 [Fix Generation] Issue {issue_id}: Current status={fix_generation_status}, has_existing_fix={bool(existing_fix)}")

    if fix_generation_status == "generating" and not regenerate:
        # Fix generation is already in progress, return processing status
        logger.info(f"⏸️ [Fix Generation] Issue {issue_id}: Already generating, returning processing status")
        return FixResponse(
            success=True,
            issue_id=issue["id"],
            processing=True,
        )

    # If status is "failed" or "idle", allow regeneration (reset to idle if needed)
    if fix_generation_status == "failed":
        logger.info(f"🔄 [Fix Generation] Issue {issue_id}: Resetting from 'failed' to 'idle'")
        security_issues_store.update(issue["id"], {"fix_generation_status": "idle"})

    # If regenerating, delete the existing fix and reset status
    if regenerate and existing_fix:
        fix_suggestions_store.delete(existing_fix["id"])
        existing_fix = None
        security_issues_store.update(issue["id"], {"fix_generation_status": "idle"})

    # If fix already exists, return it immediately
    if existing_fix:
        return FixResponse(
            success=True,
            issue_id=issue["id"],
            processing=False,
            original_content=existing_fix.get("original_content"),
            fixed_content=existing_fix.get("fixed_content"),
            diff=existing_fix.get("diff"),
            explanation=existing_fix.get("explanation"),
            category=existing_fix.get("category"),
            requires_review=existing_fix.get("requires_review", True),
            has_breaking_changes=existing_fix.get("has_breaking_changes", False),
            breaking_details=existing_fix.get("breaking_details"),
            no_changes_needed=existing_fix.get("no_changes_needed", False),
        )
    
    # Determine the actual file to fix
    original_file_path = issue.get("file_path") or ""
    fix_file_path = original_file_path
    
    # For lock files, we need to update the manifest file instead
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
    
    is_lock_file = False
    for lock_file, manifest_file in lock_to_manifest.items():
        if lock_file in original_file_path.lower():
            is_lock_file = True
            # Replace the lock file path with the manifest file path
            fix_file_path = original_file_path.replace(lock_file, manifest_file)
            # Also check for case variations
            fix_file_path = fix_file_path.replace(lock_file.lower(), manifest_file)
            if "/" in original_file_path:
                # Keep the directory path
                dir_path = "/".join(original_file_path.split("/")[:-1])
                fix_file_path = f"{dir_path}/{manifest_file}" if dir_path else manifest_file
            else:
                fix_file_path = manifest_file
            break
    
    # Get repository tree structure for context (do this before background task)
    repository_tree = ""
    try:
        repository_tree = await github_service.get_repository_tree(
            owner=repo["owner"],
            repo=repo["name"],
            token=github_token,
            branch=repo.get("default_branch", "main"),
        )
    except Exception:
        pass  # Continue without tree structure
    
    # Get file content (do this before background task)
    file_content = ""
    if fix_file_path:
        try:
            file_content = await github_service.get_file_content(
                owner=repo["owner"],
                repo=repo["name"],
                path=fix_file_path,
                token=github_token,
                branch=repo.get("default_branch", "main"),  # Specify branch for better reliability
            )
        except Exception:
            logger.exception(f"❌ [Fix Generation] Issue {issue_id}: Failed to fetch file {fix_file_path}")
            return FixResponse(
                success=False,
                issue_id=issue["id"],
                processing=False,
                error=f"Could not fetch file content for {fix_file_path} from GitHub.",
            )
    
    # Mark issue as generating to prevent duplicate requests
    # Store start time to track how long fix generation takes
    from datetime import datetime, timezone
    start_time = datetime.now(timezone.utc).isoformat()
    logger.info(f"📝 [Fix Generation] Issue {issue_id}: Updating status to 'generating' with start_time={start_time}")
    security_issues_store.update(issue["id"], {
        "fix_generation_status": "generating",
        "fix_generation_started_at": start_time
    })

    # Verify the update was successful
    updated_issue = security_issues_store.get_by_id(issue_id)
    updated_status = updated_issue.get("fix_generation_status", "unknown")
    logger.info(f"✅ [Fix Generation] Issue {issue_id}: Status updated in DB. Current status: {updated_status}")

    # Start background task to generate fix
    logger.info(f"🚀 [Fix Generation] Issue {issue_id}: Starting background task")
    background_tasks.add_task(
        _generate_fix_background,
        issue_id=issue_id,
        user_id=current_user["id"],
        github_token=github_token,
        issue=issue,
        repo=repo,
        fix_file_path=fix_file_path,
        file_content=file_content,
        repository_tree=repository_tree,
        is_lock_file=is_lock_file,
        regenerate=regenerate,
        user_instructions=user_instructions,
        line_number=issue.get("line_number"),
    )
    
    # Return immediately with processing status
    logger.info(f"📤 [Fix Generation] Issue {issue_id}: Returning response with processing=true")
    return FixResponse(
        success=True,
        issue_id=issue["id"],
        processing=True,
    )


@router.post("/{issue_id}/commit", response_model=CommitResponse)
async def commit_fix(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
    ai_service: AIService = Depends(get_ai_service),
):
    """Commit an AI fix straight to the default branch.

    Runs with the **signed-in user's own GitHub token** (never the App token), so GitHub's
    branch protection and the user's real permissions apply.
    """
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_write(
        issue["repository_id"], current_user, github_service
    )

    fix = fix_suggestions_store.find_one(issue_id=issue["id"])
    if not fix:
        raise HTTPException(status_code=404, detail="No fix suggestion found")

    if not (fix.get("target_file_path") or issue.get("file_path")) or not fix.get("fixed_content"):
        return CommitResponse(
            success=False,
            error="Cannot commit: no file path or fix content",
        )
    target_file_path = _guarded_fix_target_path(issue, fix)
    user_token = require_user_github_token(current_user, "Committing directly to the default branch")
    
    commit_message = ai_service.generate_commit_message(
        issue_type=issue["type"],
        title=issue["title"],
        package_name=issue.get("package_name"),
    )
    
    try:
        result = await github_service.commit_file(
            owner=repo["owner"],
            repo=repo["name"],
            path=target_file_path,
            content=fix["fixed_content"],
            message=commit_message,
            token=user_token,
            branch=repo.get("default_branch", "main"),
        )
        
        fix_suggestions_store.update(fix["id"], {
            "commit_sha": result["commit_sha"],
            "commit_url": result["commit_url"],
        })
        security_issues_store.update(issue["id"], {"status": "fixed"})
        
        return CommitResponse(
            success=True,
            commit_sha=result["commit_sha"],
            commit_url=result["commit_url"],
        )
        
    except HTTPException as e:
        _log.warning(
            "Direct commit to %s refused by GitHub (status=%s): %s",
            repo.get("full_name"), e.status_code, e.detail,
        )
        if e.status_code in (401, 403, 404, 409, 422):
            raise HTTPException(
                status_code=403,
                detail=(
                    "GitHub refused the direct commit with your account (missing permission or "
                    "branch protection). Create a pull request instead."
                ),
            )
        return CommitResponse(success=False, error="Failed to commit the fix on GitHub. Please try again.")
    except Exception:
        _log.exception("Direct commit to %s failed", repo.get("full_name"))
        return CommitResponse(success=False, error="Failed to commit the fix on GitHub. Please try again.")


async def _create_pr_background(
    issue_id: str,
    user_id: str,
    repo: dict,
    issue: dict,
    fix: dict,
    target_file_path: str,
    branch_name: str,
    commit_message: str,
    pr_title: str,
    pr_body: str,
    github_token: str,
    package_manager: Optional[str],
    will_run_lock_workflow: bool,
    use_go_lock_workflow: bool,
    dispatch_token: str,
    auto_merge: bool,
    app,
    merge_token: Optional[str] = None,
):
    """Background task: create branch, run lock file workflow if needed, open PR, notify Slack.

    ``github_token`` (App token on org-scanned repos) creates the branch and PR; the optional
    auto-merge runs with ``merge_token``, the requesting user's own OAuth token.
    """
    import logging
    import traceback
    _logger = logging.getLogger(__name__)

    github_service = app.state.github_service
    notification_service = app.state.notification_service

    try:
        if will_run_lock_workflow:
            # Step 1 — Create branch + commit package.json
            await github_service.create_branch_with_files(
                owner=repo["owner"],
                repo=repo["name"],
                base_branch=repo.get("default_branch", "main"),
                head_branch=branch_name,
                files={target_file_path: fix["fixed_content"]},
                commit_message=commit_message,
                token=github_token,
            )

            # Step 2 — Wait for lock file workflow before opening PR
            if use_go_lock_workflow:
                _logger.info(
                    f"⏳ [PR BG] Waiting for Go lock workflow "
                    f"{repo['full_name']} branch={branch_name} go_mod={target_file_path}"
                )
                await github_service.trigger_go_lock_file_workflow_and_wait(
                    owner=repo["owner"],
                    repo=repo["name"],
                    branch=branch_name,
                    go_mod_path=target_file_path,
                    dispatch_token=dispatch_token,
                    default_branch=repo.get("default_branch", "main"),
                )
            else:
                _logger.info(
                    f"⏳ [PR BG] Waiting for lock file workflow "
                    f"{repo['full_name']} branch={branch_name} pm={package_manager}"
                )
                await github_service.trigger_lock_file_workflow_and_wait(
                    owner=repo["owner"],
                    repo=repo["name"],
                    branch=branch_name,
                    package_json_path=target_file_path,
                    package_manager=package_manager,
                    dispatch_token=dispatch_token,
                    default_branch=repo.get("default_branch", "main"),
                )

            # Step 3 — Open PR with both package.json + lock file already committed
            result = await github_service.create_pull_request_from_branch(
                owner=repo["owner"],
                repo=repo["name"],
                base_branch=repo.get("default_branch", "main"),
                head_branch=branch_name,
                pr_title=pr_title,
                pr_body=pr_body,
                token=github_token,
            )
        else:
            result = await github_service.create_pull_request(
                owner=repo["owner"],
                repo=repo["name"],
                base_branch=repo.get("default_branch", "main"),
                head_branch=branch_name,
                file_path=target_file_path,
                content=fix["fixed_content"],
                commit_message=commit_message,
                pr_title=pr_title,
                pr_body=pr_body,
                token=github_token,
                auto_merge=auto_merge,
                merge_token=merge_token,
            )

        pr_url = result.get("pr_url")
        pr_number = result.get("pr_number")
        merged = result.get("merged", False)

        fix_suggestions_store.update(fix["id"], {
            "pr_number": pr_number,
            "pr_url": pr_url,
            "merged": merged,
        })

        if merged:
            security_issues_store.update(issue_id, {
                "status": "fixed",
                "pr_number": pr_number,
                "pr_url": pr_url,
                "pr_merged": True,
                "pr_creation_status": "done",
            })
        else:
            security_issues_store.update(issue_id, {
                "status": "in_progress",
                "pr_number": pr_number,
                "pr_url": pr_url,
                "pr_merged": False,
                "pr_creation_status": "done",
            })

        _logger.info(f"✅ [PR BG] PR created: {pr_url}")

        # Slack notification with PR link
        user = users_store.get_by_id(user_id)
        if user and user.get("slack_user_id"):
            try:
                await notification_service.send_dm(
                    user_id=user_id,
                    message=(
                        f"✅ *Security fix PR is ready!*\n"
                        f"*Repo:* `{repo['full_name']}`\n"
                        f"*Issue:* {issue.get('title', 'Unknown')}\n"
                        f"*Severity:* {issue.get('severity', '').upper()}\n"
                        f"*PR:* {pr_url}"
                    ),
                )
            except Exception as notify_err:
                _logger.warning(f"⚠️ [PR BG] Slack notification failed: {notify_err}")

    except Exception as e:
        _logger.error(f"❌ [PR BG] Failed for issue {issue_id}: {e}\n{traceback.format_exc()}")
        security_issues_store.update(issue_id, {"pr_creation_status": "error"})

        # Notify user of failure
        try:
            user = users_store.get_by_id(user_id)
            if user and user.get("slack_user_id"):
                await notification_service.send_dm(
                    user_id=user_id,
                    message=(
                        f"❌ *Security fix PR failed*\n"
                        f"*Repo:* `{repo['full_name']}`\n"
                        f"*Issue:* {issue.get('title', 'Unknown')}\n"
                        f"*Error:* Failed to create the pull request on GitHub. Please try again."
                    ),
                )
        except Exception:
            pass


@router.post("/{issue_id}/create-pr", response_model=PRResponse)
async def create_pr(
    issue_id: str,
    request: PRRequest,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
    ai_service: AIService = Depends(get_ai_service),
):
    """Start PR creation in the background.

    Returns immediately with processing=True. Poll GET /{issue_id}/pr-status
    until pr_creation_status is 'done' or 'error'.
    A Slack notification with the PR link is sent on completion.
    """
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_write(
        issue["repository_id"], current_user, github_service
    )

    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    fix = fix_suggestions_store.find_one(issue_id=issue["id"])
    if not fix:
        raise HTTPException(status_code=404, detail="No fix suggestion found")

    # Guard: don't start a second PR creation if one is already running
    if issue.get("pr_creation_status") == "creating":
        return PRResponse(success=True, processing=True)

    target_file_path = fix.get("target_file_path") or issue.get("file_path")
    if not target_file_path or not fix.get("fixed_content"):
        return PRResponse(success=False, error="Cannot create PR: no file path or fix content")
    target_file_path = _guarded_fix_target_path(issue, fix)

    # Merging bypasses review, so it runs as the user (branch protection applies), never the App.
    merge_token = (
        require_user_github_token(current_user, "Auto-merge")
        if request.auto_merge
        else None
    )

    original_file_path = issue.get("file_path", "")
    package_manager = github_service._detect_package_manager(original_file_path)
    is_go_lock = github_service._detect_go_lockfile(original_file_path)
    will_run_lock_workflow = (
        fix.get("is_lock_file_fix", False)
        and (package_manager is not None or is_go_lock)
    )

    branch_name = f"dependonme/fix-{issue['id'][:8]}"
    commit_message = ai_service.generate_commit_message(
        issue_type=issue["type"],
        title=issue["title"],
        package_name=issue.get("package_name"),
    )

    pr_title = f"[DependOnMe] {commit_message}"
    if will_run_lock_workflow:
        lock_file_note = f"""
### 🔒 Lock File
The vulnerability was detected in `{original_file_path}`.
This PR updates `{target_file_path}` and the lock file is **automatically regenerated** by DependOnMe on this branch.
"""
    elif fix.get("is_lock_file_fix", False):
        lock_file_note = f"""
### ⚠️ Lock File Note
The vulnerability was detected in a lock file (`{original_file_path}`).
This PR updates `{target_file_path}` - **you must run your package manager** after merging to regenerate the lock file.
"""
    else:
        lock_file_note = ""

    pr_body = f"""## Security Fix

This pull request was automatically generated by DependOnMe to fix a security issue.

### Issue Details
- **Type**: {issue['type'].replace('_', ' ').title()}
- **Severity**: {issue['severity'].upper()}
- **Title**: {issue['title']}
- **File Changed**: `{target_file_path}`

### Description
{issue.get('description', 'No description available.')}
{lock_file_note}
### AI Fix Explanation
{fix.get('explanation', 'No explanation available.')}

---
{pr_attribution_footer(get_settings())}
"""

    settings = get_settings()
    # GitHub App installation token for LOCKFILE_WORKFLOW_REPO's owner, else the
    # LOCKFILE_DISPATCH_TOKEN PAT; None when lock-file workflows are not configured.
    dispatch_token = await github_service.get_dispatch_token()
    will_run_lock_workflow = (
        will_run_lock_workflow and bool(dispatch_token) and not request.auto_merge
    )
    use_go_lock_workflow = bool(will_run_lock_workflow and is_go_lock)

    # Mark as creating so the frontend can start polling
    security_issues_store.update(issue_id, {"pr_creation_status": "creating"})

    from main import app
    background_tasks.add_task(
        _create_pr_background,
        issue_id=issue_id,
        user_id=current_user["id"],
        repo=repo,
        issue=issue,
        fix=fix,
        target_file_path=target_file_path,
        branch_name=branch_name,
        commit_message=commit_message,
        pr_title=pr_title,
        pr_body=pr_body,
        github_token=github_token,
        package_manager=package_manager,
        will_run_lock_workflow=will_run_lock_workflow,
        use_go_lock_workflow=use_go_lock_workflow,
        dispatch_token=dispatch_token or "",
        auto_merge=request.auto_merge,
        app=app,
        merge_token=merge_token,
    )

    return PRResponse(success=True, processing=True)


@router.post("/{issue_id}/close-pr", response_model=PRResponse)
async def close_pr(
    issue_id: str,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Close an open pull request for an issue."""
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    repo = await _get_repo_for_user_write(
        issue["repository_id"], current_user, github_service
    )

    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    pr_number = issue.get("pr_number")
    if not pr_number:
        fix = fix_suggestions_store.find_one(issue_id=issue["id"])
        pr_number = fix.get("pr_number") if fix else None
    
    if not pr_number:
        return PRResponse(success=False, error="No PR found for this issue")
    
    if issue.get("pr_merged"):
        return PRResponse(success=False, error="Cannot close a merged PR")

    fix = fix_suggestions_store.find_one(issue_id=issue["id"])

    try:
        await github_service.close_pull_request(
            owner=repo["owner"],
            repo=repo["name"],
            pr_number=pr_number,
            token=github_token,
            delete_branch=True,
        )

        # Clear PR info from issue and fix suggestion
        security_issues_store.update(issue["id"], {
            "status": "open",
            "pr_number": None,
            "pr_url": None,
            "pr_merged": False,
        })

        # Clear the fix suggestion so any subscriber can regenerate
        if fix:
            fix_suggestions_store.delete(fix["id"])

        return PRResponse(success=True, pr_number=pr_number)

    except Exception:
        _log.exception("Closing PR #%s for issue %s failed", pr_number, issue_id)
        return PRResponse(success=False, error="Failed to close the pull request on GitHub. Please try again.")


@router.post("/{issue_id}/dismiss", response_model=DismissResponse)
async def dismiss_issue(
    issue_id: str,
    request: DismissRequest,
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Dismiss a security issue."""
    issue = security_issues_store.get_by_id(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue not found")

    # Dismissal writes to GitHub with the org App token, so the stored maintainer snapshot
    # (possibly stale, includes roles without push) is not enough: require live write access.
    repo = await _get_repo_for_user_write(
        issue["repository_id"], current_user, github_service
    )

    settings = get_settings()
    github_token = await resolve_github_action_token(settings, repo, current_user, github_service)

    try:
        if issue["type"] == "dependabot":
            success = await github_service.dismiss_dependabot_alert(
                owner=repo["owner"],
                repo=repo["name"],
                alert_number=issue["github_alert_number"],
                reason=request.reason,
                token=github_token,
            )
        elif issue["type"] == "secret_scanning":
            success = await github_service.dismiss_secret_scanning_alert(
                owner=repo["owner"],
                repo=repo["name"],
                alert_number=issue["github_alert_number"],
                reason=request.reason,
                token=github_token,
            )
        else:
            success = await github_service.dismiss_code_scanning_alert(
                owner=repo["owner"],
                repo=repo["name"],
                alert_number=issue["github_alert_number"],
                reason=request.reason,
                token=github_token,
            )
        
        if success:
            security_issues_store.update(issue["id"], {
                "status": "dismissed",
                "dismissed_reason": request.reason,
                "dismissed_at": now_iso(),
            })

            return DismissResponse(success=True)
        else:
            return DismissResponse(success=False, error="GitHub API call failed")
            
    except Exception:
        _log.exception("Dismissing issue %s on GitHub failed", issue_id)
        return DismissResponse(success=False, error="Failed to dismiss the alert on GitHub. Please try again.")