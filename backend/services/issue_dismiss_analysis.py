"""
AI dismissability helpers for **Admin → Monitored repositories → Generate Fix** only.

Uses ``GITHUB_ORG_SCAN_TOKEN`` from the admin route; analyzes **low** severity issues only.
Does **not** replace or alter ``routers/issues.py`` analyze-dismiss (Issues page / drawer).
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Optional, Tuple

from models import fix_suggestions_store, security_issues_store
from services.ai_service import AIService
from services.github_service import GitHubService

logger = logging.getLogger(__name__)

# Admin “Generate Fix” pipeline: only **low** severity (more likely dismissable; fewer AI calls).
_ADMIN_GENERATE_FIX_DISMISS_SEVERITY = "low"


def _is_admin_generate_fix_target_severity(issue: Dict[str, Any]) -> bool:
    return (issue.get("severity") or "medium").lower() == _ADMIN_GENERATE_FIX_DISMISS_SEVERITY


def is_admin_pipeline_dismissable_issue(issue: Dict[str, Any]) -> bool:
    """Same criteria as admin dismissable list: low + AI dismissable + analysis done."""
    if (issue.get("severity") or "medium").lower() != _ADMIN_GENERATE_FIX_DISMISS_SEVERITY:
        return False
    return bool(
        issue.get("ai_dismissable")
        and issue.get("ai_dismiss_analysis_status") == "done"
    )


async def fetch_dismiss_analysis_context(
    github_service: GitHubService,
    issue: Dict[str, Any],
    repo: Dict[str, Any],
    token: str,
) -> Tuple[str, str, Optional[str]]:
    """Load repo tree, manifest file slice, and installed package version when possible."""
    installed_version: Optional[str] = None
    file_content = ""
    repository_tree = ""

    if not token:
        return file_content, repository_tree, installed_version

    try:
        repository_tree = await github_service.get_repository_tree(
            owner=repo["owner"],
            repo=repo["name"],
            token=token,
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
                token=token,
            )
            package_name = issue.get("package_name", "")
            if package_name and file_content:
                if "package.json" in fix_file_path.lower():
                    pattern = rf'"{re.escape(package_name)}"\s*:\s*"([^"]+)"'
                    match = re.search(pattern, file_content)
                    if match:
                        installed_version = match.group(1)
                elif any(x in fix_file_path.lower() for x in ["requirements", "pipfile", "pyproject"]):
                    pattern = rf"{re.escape(package_name)}[=<>!]+([^\s,]+)"
                    match = re.search(pattern, file_content, re.IGNORECASE)
                    if match:
                        installed_version = match.group(1)
        except Exception:
            pass

    return file_content, repository_tree, installed_version


async def run_ai_dismiss_analysis(
    ai_service: AIService,
    issue: Dict[str, Any],
    file_content: str,
    repository_tree: str,
    installed_version: Optional[str],
) -> Dict[str, Any]:
    """Call AI and return result dict (dismissable, reason, explanation)."""
    return await ai_service.analyze_dismissability(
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


def apply_no_changes_needed_dismiss(issue_id: str) -> None:
    """Mark issue dismissable when fix analysis said no code changes needed."""
    security_issues_store.update(
        issue_id,
        {
            "ai_dismissable": True,
            "ai_dismiss_reason": "fix_started",
            "ai_dismiss_explanation": (
                "This issue can be safely dismissed. The AI fix analysis determined that no code "
                "changes are needed because the current version already includes the security fix. "
                "The vulnerability has already been patched in your codebase."
            ),
            "ai_dismiss_analysis_status": "done",
        },
    )


async def analyze_single_issue_with_token(
    github_service: GitHubService,
    ai_service: AIService,
    issue: Dict[str, Any],
    repo: Dict[str, Any],
    token: str,
    *,
    skip_if_done: bool = True,
) -> None:
    """
    Run dismissability for **one** issue (Admin Generate Fix only). Skips non–low severity.

    Issues UI / ``POST /issues/{id}/analyze-dismiss`` uses a separate code path in ``issues.py``
    (that path posts ``claude_api_call`` / stores ``ai_dismiss_via_claude``; this admin bulk path does not).
    """
    issue_id = issue["id"]
    if issue.get("status") == "dismissed":
        return

    if not _is_admin_generate_fix_target_severity(issue):
        return

    fix_suggestion = fix_suggestions_store.find_one(issue_id=issue_id)
    if fix_suggestion and fix_suggestion.get("no_changes_needed"):
        apply_no_changes_needed_dismiss(issue_id)
        return

    if skip_if_done and issue.get("ai_dismiss_analysis_status") == "done" and issue.get(
        "ai_dismiss_explanation"
    ):
        return

    file_content, repository_tree, installed_version = await fetch_dismiss_analysis_context(
        github_service, issue, repo, token
    )

    security_issues_store.update(issue_id, {"ai_dismiss_analysis_status": "analyzing"})
    try:
        result = await run_ai_dismiss_analysis(
            ai_service,
            issue,
            file_content,
            repository_tree,
            installed_version,
        )
        security_issues_store.update(
            issue_id,
            {
                "ai_dismissable": result["dismissable"],
                "ai_dismiss_reason": result.get("reason"),
                "ai_dismiss_explanation": result["explanation"],
                "ai_dismiss_analysis_status": "done",
            },
        )
        logger.info(
            "Dismiss analysis done issue=%s dismissable=%s",
            issue_id,
            result["dismissable"],
        )
    except Exception:
        logger.exception("Dismiss analysis failed issue=%s", issue_id)
        security_issues_store.update(issue_id, {"ai_dismiss_analysis_status": "idle"})


def count_dismissable_open_issues(repository_id: str) -> int:
    """Count AI-dismissable **low** issues only (matches Admin Generate Fix scope)."""
    issues = security_issues_store.find_many(repository_id=repository_id)
    n = 0
    for i in issues:
        if i.get("status") == "dismissed":
            continue
        if not _is_admin_generate_fix_target_severity(i):
            continue
        if i.get("ai_dismissable") and i.get("ai_dismiss_analysis_status") == "done":
            n += 1
    return n
