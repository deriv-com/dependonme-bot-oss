"""Access control and token selection for repositories (Phase 2 org scan + legacy subscriptions)."""

from __future__ import annotations

import logging
import time
from typing import Any, Iterable

from fastapi import HTTPException

from config import get_settings
from deps import is_admin_user, is_super_admin_user
from services.github_service import (
    GitHubService,
    UnsafeRepoWritePath,
    normalize_repo_write_path,
)

logger = logging.getLogger(__name__)

# github_username (lowercase) -> (checked_at_monotonic, is_member). Login is open to any GitHub
# account, so scanned-org membership is the read-visibility boundary; 15 min staleness is fine —
# offboarded members lose store reads on expiry, and write paths have their own strict gates.
_scanned_org_membership_cache: dict[str, tuple[float, bool]] = {}
_SCANNED_ORG_MEMBERSHIP_TTL_SECONDS = 15 * 60


async def user_is_scanned_org_member(
    current_user: dict, github_service: GitHubService
) -> bool:
    """Whether the user belongs to any org we scan (``org_scan_github_orgs``).

    Checked with the **org-scan (GitHub App) token**, never the user's OAuth token — the user
    token silently omits orgs that have not approved the OAuth app (SAML), which is the exact
    unreliability this gate exists to avoid. Result is cached per login for 15 minutes.

    This is a **read** gate (repo search / list / issue viewing). PR creation, bulk fix, and
    other writes keep their per-repo maintainer / live-write checks.
    """
    if is_super_admin_user(current_user):
        return True
    username = (current_user.get("github_username") or "").strip().lower()
    if not username:
        return False
    now = time.monotonic()
    cached = _scanned_org_membership_cache.get(username)
    if cached and (now - cached[0]) < _SCANNED_ORG_MEMBERSHIP_TTL_SECONDS:
        return cached[1]
    member = False
    inconclusive_orgs: list[str] = []
    for org in get_settings().org_scan_github_orgs:
        try:
            token = await github_service.get_org_scan_token(org)
            verdict = await github_service.is_org_member(org, username, token)
        except Exception:
            verdict = None
        if verdict is True:
            member = True
            break
        if verdict is None:
            # App lacks "Organization members: Read-only" (GitHub answered 302) or the call
            # failed — private membership is invisible to the App token for this org.
            inconclusive_orgs.append(org)
    if not member and inconclusive_orgs:
        # Self-scoped fallback with the user's own OAuth token. Subject to org OAuth-app
        # approval, so it can miss — but any True is definitive.
        user_token = current_user.get("_github_token")
        if user_token:
            for org in inconclusive_orgs:
                try:
                    if await github_service.is_own_org_membership_active(org, user_token):
                        member = True
                        break
                except Exception:
                    continue
    _scanned_org_membership_cache[username] = (now, member)
    return member


def user_login_in_repo_security_maintainers(repo: dict, github_username: str) -> bool:
    """True if ``github_username`` matches a **user** entry in stored repo maintainers (admin, maintain, security role, or merged from recent commits when admin/security).

    **Read / visibility only.** The snapshot includes security-manager style roles without
    push and can be stale; actions that write with the App token use
    :func:`require_live_repo_write` instead.
    """
    if not github_username or not str(github_username).strip():
        return False
    ghl = str(github_username).strip().lower()
    for m in repo.get("maintainers") or []:
        if not isinstance(m, dict):
            continue
        if m.get("kind") != "user":
            continue
        if (m.get("login") or "").strip().lower() == ghl:
            return True
    return False


async def user_may_access_org_scanned_repo_or_live_github_write(
    current_user: dict,
    repo: dict,
    owner: str,
    repo_name: str,
    github_service: GitHubService,
) -> bool:
    """Org-scanned repo access: stored maintainers/super-admin, else live OAuth ``push``/``admin``.

    Use this anywhere UI visibility is driven by GitHub permissions but org-scan rows still carry a
    possibly stale ``maintainers`` snapshot.
    """
    if user_may_access_org_scanned_repo(current_user, repo):
        return True
    user_gh = current_user.get("_github_token")
    if not user_gh:
        return False
    try:
        gh_as_user = await github_service.get_repository(owner, repo_name, user_gh)
    except HTTPException:
        return False
    up = gh_as_user.get("permissions") or {}
    return bool(up.get("admin") or up.get("push"))


def user_may_access_org_scanned_repo(current_user: dict, repo: dict) -> bool:
    """Organization-scanned repo in the **app**: visible if user is a maintainer on the repo record, or a configured super-admin login.

    Maintainers are refreshed on each org scan (GitHub collaborators + teams, excluding PAT test accounts).

    Super-admins (``super_admin_github_logins``) bypass maintainer checks so operations accounts can
    use the same org-scan PAT path as maintainers across all ``org_scan_included`` repos.

    App **role** admin does **not** widen access here — use ``/api/admin/...`` for org-wide admin UI,
    or add the login to ``super_admin_github_logins`` for in-app org-scan powers.
    """
    if not repo.get("org_scan_included"):
        return True
    if is_super_admin_user(current_user):
        return True
    return user_login_in_repo_security_maintainers(repo, current_user.get("github_username") or "")


def user_may_list_issues_for_org_repo(
    current_user: dict, repo: dict, is_scanned_org_member: bool = False
) -> bool:
    """Whether ``GET /issues`` may aggregate issues from this repo.

    **App admins** may list issues for every ``org_scan_included`` repository so the Admin
    Repositories severity breakdown matches drill-down results. **Scanned-org members**
    (pass ``is_scanned_org_member`` from :func:`user_is_scanned_org_member`, computed once per
    request) may read issues for any org-scanned repo — reads are org-wide; only writes
    (PR / bulk fix / dismiss) require per-repo access. Everyone else falls back to the
    maintainer-snapshot check.
    """
    if is_admin_user(current_user):
        return True
    if is_scanned_org_member and repo.get("org_scan_included"):
        return True
    return user_may_access_org_scanned_repo(current_user, repo)


async def resolve_github_action_token(
    settings: Any,
    repo: dict,
    current_user: dict,
    github_service: GitHubService,
) -> str:
    """Get token for GitHub write APIs: GitHub App installation token or PAT for org-scanned repos; user's OAuth token otherwise.
    
    For org-scanned repos, prefers GitHub App authentication over PAT.
    For user repos, uses the user's OAuth token.
    
    Args:
        settings: Application settings
        repo: Repository record from the store
        current_user: Current user dict with _github_token
        github_service: GitHubService instance (provides get_org_scan_token)
    
    Returns:
        GitHub access token
    
    Raises:
        HTTPException: If token is not available or configured
    """
    if repo.get("org_scan_included"):
        try:
            # Use GitHubService to get token (GitHub App per-org installation, or PAT fallback)
            owner = (repo.get("owner") or "").strip() or None
            token = await github_service.get_org_scan_token(owner)
            return token
        except ValueError:
            logger.exception("Org-scan token unavailable for %s", repo.get("full_name"))
            raise HTTPException(
                status_code=503,
                detail="Organization GitHub credentials are not configured. Contact an admin.",
            )
    
    # For non-org-scan repos, use user's OAuth token
    t = current_user.get("_github_token")
    if not t:
        raise HTTPException(status_code=401, detail="GitHub token not available")
    return t


# ---------------------------------------------------------------------------------------------
# Write gate: live push/maintain/admin for actions that run with the org-wide App token.
# ---------------------------------------------------------------------------------------------

# (user key, "owner/repo" lowercase) -> (checked_at_monotonic, has_write). Short TTL: losing push
# on GitHub must stop App-token writes within a minute, while one modal session does not
# re-hit GitHub on every click.
_live_write_cache: dict[tuple[str, str], tuple[float, bool]] = {}
_LIVE_WRITE_TTL_SECONDS = 60


async def user_has_live_repo_write(
    current_user: dict,
    owner: str,
    repo_name: str,
    github_service: GitHubService,
) -> bool:
    """Whether the signed-in user **currently** has push, maintain or admin on ``owner/repo``.

    Required before any action that writes (or reads private content) with the org-wide
    GitHub App / PAT token. Subscriptions and the stored maintainer snapshot do not count:
    subscriptions are checked only at creation, and the snapshot includes security-manager
    roles without push.

    1. The user's own OAuth token: ``GET /repos/{o}/{r}`` → ``permissions``. A 200 answer is
       definitive.
    2. If that token cannot see the repo (missing, expired, SAML/OAuth-app approval), the App
       token asks GitHub for the collaborator permission of the user's login.

    Super-admins (``super_admin_github_logins``) bypass. Results are cached 60s per user+repo.
    """
    if is_super_admin_user(current_user):
        return True
    owner = (owner or "").strip()
    repo_name = (repo_name or "").strip()
    if not owner or not repo_name:
        return False
    login = (current_user.get("github_username") or "").strip()
    user_key = str(current_user.get("id") or login.lower())
    if not user_key:
        return False
    key = (user_key, f"{owner}/{repo_name}".lower())
    now = time.monotonic()
    cached = _live_write_cache.get(key)
    if cached and (now - cached[0]) < _LIVE_WRITE_TTL_SECONDS:
        return cached[1]

    verdict: bool | None = None
    user_token = current_user.get("_github_token")
    if user_token:
        try:
            gh_as_user = await github_service.get_repository(owner, repo_name, user_token)
            perms = gh_as_user.get("permissions") or {}
            verdict = bool(perms.get("admin") or perms.get("maintain") or perms.get("push"))
        except Exception:
            verdict = None
    if verdict is None and login:
        try:
            app_token = await github_service.get_org_scan_token(owner)
            verdict = await github_service.user_has_repo_write_permission(
                owner, repo_name, login, app_token
            )
        except Exception:
            logger.exception("Live write check via App token failed for %s on %s/%s", login, owner, repo_name)
            verdict = None
    if verdict is None:
        # Inconclusive: deny, but do not cache so a transient GitHub error clears quickly.
        return False
    _live_write_cache[key] = (now, verdict)
    return verdict


async def require_live_repo_write(
    current_user: dict,
    repo: dict,
    github_service: GitHubService,
) -> None:
    """Raise 403 unless :func:`user_has_live_repo_write` allows ``repo`` (org-scanned repos only).

    Non org-scanned repos write with the user's own OAuth token, so GitHub itself enforces
    permissions there and this is a no-op.
    """
    if not repo.get("org_scan_included"):
        return
    if await user_has_live_repo_write(
        current_user, repo.get("owner") or "", repo.get("name") or "", github_service
    ):
        return
    raise HTTPException(
        status_code=403,
        detail=(
            "Write access to this repository on GitHub (push, maintain or admin) is required "
            "for this action."
        ),
    )


def require_user_github_token(current_user: dict, action: str) -> str:
    """The signed-in user's own GitHub OAuth token, or 403 — for actions that must run as the user."""
    token = current_user.get("_github_token")
    if not token:
        raise HTTPException(
            status_code=403,
            detail=(
                f"{action} runs with your own GitHub account so branch protection applies, but "
                "no GitHub authorization is available for you. Sign out and sign in with GitHub again."
            ),
        )
    return token


# ---------------------------------------------------------------------------------------------
# Path guard: which files a fix may write.
# ---------------------------------------------------------------------------------------------

# Lock files are never hand-edited: the fix goes into the manifest next to it.
LOCK_TO_MANIFEST = {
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


def fix_target_path_for_alert(file_path: str) -> str:
    """The file a fix for an alert on ``file_path`` edits: the manifest for lock files, else itself."""
    file_path = file_path or ""
    for lock_file, manifest_file in LOCK_TO_MANIFEST.items():
        if lock_file in file_path.lower():
            if "/" in file_path:
                dir_path = "/".join(file_path.split("/")[:-1])
                return f"{dir_path}/{manifest_file}" if dir_path else manifest_file
            return manifest_file
    return file_path


def allowed_fix_paths_for_issues(issues: Iterable[dict]) -> set[str]:
    """Normalised paths the server itself identified for these alerts (alert file + its manifest).

    Unsafe alert paths (e.g. a code-scanning alert in ``.github/workflows``) are left out.
    """
    allowed: set[str] = set()
    for issue in issues or []:
        raw = (issue or {}).get("file_path")
        if not raw:
            continue
        for candidate in (raw, fix_target_path_for_alert(raw)):
            try:
                allowed.add(normalize_repo_write_path(candidate))
            except UnsafeRepoWritePath:
                continue
    return allowed


def guard_fix_path(path: Any, allowed: Iterable[str]) -> str:
    """Normalise ``path`` and require it to be one of ``allowed``; raises :class:`UnsafeRepoWritePath`.

    The single check every write path uses (bulk PR, single-issue commit / PR, critical
    autofix) before content reaches the git tree.
    """
    normalized = normalize_repo_write_path(path)
    allowed_norm: set[str] = set()
    for a in allowed or []:
        try:
            allowed_norm.add(normalize_repo_write_path(a))
        except UnsafeRepoWritePath:
            continue
    if normalized not in allowed_norm:
        raise UnsafeRepoWritePath(
            f"{normalized} is not one of the files identified for these security alerts"
        )
    return normalized
