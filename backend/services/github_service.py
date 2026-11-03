"""GitHub API service for repository and security operations."""

import asyncio
import base64
import logging
import httpx
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any, Tuple
from fastapi import HTTPException
from urllib.parse import quote

from config import Settings

logger = logging.getLogger(__name__)


class GitHubAlertsFetchError(Exception):
    """An alert-listing endpoint failed (permissions, wrong App installation, outage).

    Raised instead of returning an empty list so callers can never mistake "no access"
    for "no open alerts" — that mistake deletes stored issues and reports a clean repo.
    """

    def __init__(self, endpoint: str, status_code: int, message: str):
        self.endpoint = endpoint
        self.status_code = status_code
        super().__init__(message)


class RepositoryArchivedError(Exception):
    """GitHub answered that the repository is archived, so its alerts are frozen.

    Distinct from :class:`GitHubAlertsFetchError` because it is not a failure to report and
    retry: an archived repository can never gain, lose or fix an alert again, and its stored
    issues are unactionable — nobody can open a PR against it. Callers stop tracking the
    repository instead of surfacing an error.
    """

    def __init__(self, owner: str, repo: str, message: str = ""):
        self.owner = owner
        self.repo = repo
        self.full_name = f"{owner}/{repo}"
        super().__init__(message or f"{owner}/{repo} is archived on GitHub")


def _github_alert_archived_403(response) -> bool:
    """True when a 403 from an alert endpoint means the repository is archived.

    GitHub answers ``403 "Dependabot alerts are not available for archived repositories."``
    Checked before :func:`_github_alert_feature_disabled_403`, whose phrases it does not
    match, so an archived repo would otherwise read as a plain permission failure and be
    retried on every scan forever.
    """
    try:
        message = (response.json() or {}).get("message") or ""
    except Exception:
        return False
    return "archived" in message.lower()


def _github_alert_feature_disabled_403(response) -> bool:
    """True when a 403 from an alert endpoint means the feature is OFF, not "no access".

    GitHub returns 403 (not 404) with messages like "Code Security must be enabled for
    this repository to use code scanning." or "Dependabot alerts are disabled for this
    repository." on repos where the feature simply isn't turned on. Genuine permission
    failures say "Resource not accessible by integration" / "must have ... permission"
    and never match these phrases.
    """
    try:
        message = (response.json() or {}).get("message") or ""
    except Exception:
        return False
    m = message.lower()
    return "must be enabled" in m or "are disabled" in m or "is disabled" in m


def _github_login_from_commit_object(commit: Dict[str, Any]) -> str:
    """Resolve ``author.login`` or ``committer.login``.

    Squash merges, imports, and web edits often leave ``author`` null while ``committer`` is set.
    """
    if not isinstance(commit, dict):
        return ""
    for key in ("author", "committer"):
        u = commit.get(key)
        if isinstance(u, dict):
            login = (u.get("login") or "").strip()
            if login:
                return login
    return ""


def _github_next_url_from_link_header(link_header: Optional[str]) -> Optional[str]:
    """Next page URL from a GitHub ``Link`` header (cursor pagination; no ``page`` param)."""
    if not link_header or not isinstance(link_header, str):
        return None
    for segment in link_header.split(","):
        segment = segment.strip()
        if 'rel="next"' not in segment and "rel='next'" not in segment:
            continue
        if not segment.startswith("<"):
            continue
        end = segment.find(">", 1)
        if end > 1:
            return segment[1:end]
    return None


def collaborator_user_to_maintainer_dict(u: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map a GitHub collaborator user to a maintainer row (admin, maintain, or security role)."""
    if not isinstance(u, dict):
        return None
    login = (u.get("login") or "").strip()
    if not login:
        return None
    perms = u.get("permissions") or {}
    role = (u.get("role_name") or "").lower()
    is_admin = bool(perms.get("admin"))
    is_maintain = bool(perms.get("maintain"))
    # Custom repository roles often include "security" in the name (e.g. security manager).
    if not (
        is_admin
        or is_maintain
        or role in ("admin", "maintain", "security")
        or "security" in role
    ):
        return None
    return {
        "kind": "user",
        "login": login,
        "id": u.get("id"),
        "avatar_url": u.get("avatar_url"),
        "role_name": u.get("role_name"),
        "permissions": {
            "admin": is_admin,
            "maintain": is_maintain,
            "push": bool(perms.get("push")),
        },
    }


def collaborator_user_eligible_admin_or_security_merge(u: Dict[str, Any]) -> bool:
    """True if a recent committer should be appended when missing: repo admin or security role."""
    if not isinstance(u, dict):
        return False
    perms = u.get("permissions") or {}
    role = (u.get("role_name") or "").lower()
    if perms.get("admin"):
        return True
    if role == "security" or "security" in role:
        return True
    return False


class UnsafeRepoWritePath(ValueError):
    """A file path that must never be written to a repository by the bot."""


# First path segments the bot never writes: CI workflows / repo automation and git internals.
_FORBIDDEN_WRITE_PATH_ROOTS = frozenset({".github", ".git"})


def normalize_repo_write_path(path: Any) -> str:
    """Structural guard for every path the bot commits: returns the normalised relative path.

    Rejects empty, absolute, backslash, control-character and ``..`` paths, any ``.git``
    segment, and anything under ``.github/`` (case-insensitive) — the App token can write
    workflows, so a written ``.github/workflows/*.yml`` would run attacker-chosen code with
    repository secrets. ``.`` / empty segments are dropped (``./a//b`` → ``a/b``).

    This is only the structural half; callers also restrict the result to the files the
    server identified for the alerts being fixed (see ``services.repo_access``).
    """
    if not isinstance(path, str):
        raise UnsafeRepoWritePath("File path must be a string")
    raw = path.strip()
    if not raw:
        raise UnsafeRepoWritePath("File path is empty")
    if "\\" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise UnsafeRepoWritePath(f"File path contains invalid characters: {raw!r}")
    if raw.startswith("/") or raw.startswith("~"):
        raise UnsafeRepoWritePath(f"File path must be relative: {raw!r}")
    segments = [s for s in raw.split("/") if s not in ("", ".")]
    if not segments:
        raise UnsafeRepoWritePath(f"File path is empty: {raw!r}")
    for seg in segments:
        if seg == "..":
            raise UnsafeRepoWritePath(f"File path must not contain '..': {raw!r}")
        if seg.lower() == ".git":
            raise UnsafeRepoWritePath(f"File path must not touch .git: {raw!r}")
    if segments[0].lower() in _FORBIDDEN_WRITE_PATH_ROOTS:
        raise UnsafeRepoWritePath(f"Writing under {segments[0]}/ is not allowed: {raw!r}")
    return "/".join(segments)


def pr_attribution_footer(settings: Settings) -> str:
    """Last line of pull requests the bot opens: bot name, linked when PROJECT_URL is set."""
    name = settings.bot_name
    url = (settings.project_url or "").strip()
    label = f"[{name}]({url})" if url else name
    return f"*This PR was created by {label} - Automated Security Issue Management*"


class GitHubService:
    """Service for interacting with GitHub API."""
    
    BASE_URL = "https://api.github.com"
    
    def __init__(self, settings: Settings, github_app_auth_service=None):
        self.settings = settings
        self.github_app_auth_service = github_app_auth_service
    
    async def get_org_scan_token(self, org: Optional[str] = None) -> str:
        """Get token for org-scan operations (GitHub App installation token or PAT fallback).

        Prefers GitHub App authentication if configured, falls back to PAT. When ``org`` is
        provided, the App's per-org installation token is used (each org has its own installation).

        Args:
            org: Org login (e.g. "acme") to resolve the correct installation. Optional.

        Returns:
            GitHub access token

        Raises:
            ValueError: If neither GitHub App nor PAT is configured
        """
        # Try GitHub App first
        if self.github_app_auth_service and self.github_app_auth_service.is_github_app_configured():
            try:
                inst_id = self.github_app_auth_service.installation_id_for_org(org)
                token = await self.github_app_auth_service.get_installation_access_token(
                    installation_id=inst_id
                )
                logger.debug(
                    "🔑 [GitHub] Using GitHub App installation token for org-scan (org=%s)", org
                )
                return token
            except Exception as e:
                logger.warning(
                    f"⚠️ [GitHub] Failed to get GitHub App token, falling back to PAT: {e}"
                )
        
        # Fallback to PAT
        pat = (self.settings.github_org_scan_token or "").strip()
        if pat:
            logger.debug("🔑 [GitHub] Using PAT for org-scan (GitHub App not configured)")
            return pat
        
        raise ValueError(
            "Neither GitHub App (GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY, GITHUB_APP_INSTALLATION_ID) "
            "nor PAT (GITHUB_ORG_SCAN_TOKEN) is configured"
        )
    
    def _lockfile_workflow_repo(self) -> Optional[Tuple[str, str]]:
        """``(owner, repo)`` of LOCKFILE_WORKFLOW_REPO, or None when lock-file workflows are off."""
        if not self.settings.lockfile_workflows_enabled:
            return None
        owner, _, name = self.settings.lockfile_workflow_repo.partition("/")
        owner, name = owner.strip(), name.strip()
        if not owner or not name:
            return None
        return owner, name

    def _lockfile_workflow_api_base(self) -> Optional[str]:
        target = self._lockfile_workflow_repo()
        if target is None:
            return None
        return f"{self.BASE_URL}/repos/{target[0]}/{target[1]}"

    async def _lockfile_workflow_ref(self, dispatch_token: str) -> str:
        """Branch to dispatch the lock-file workflows on: the workflow repo's default branch."""
        cached = getattr(self, "_lockfile_workflow_ref_cache", None)
        if cached:
            return cached
        base = self._lockfile_workflow_api_base()
        ref = "main"
        if base:
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.get(base, headers=self._headers(dispatch_token))
                if resp.status_code == 200:
                    ref = (resp.json().get("default_branch") or "").strip() or ref
                    self._lockfile_workflow_ref_cache = ref
                else:
                    logger.warning(
                        "⚠️ [LockFile] Could not read default branch of %s (status=%s); using %s",
                        self.settings.lockfile_workflow_repo,
                        resp.status_code,
                        ref,
                    )
            except Exception as e:
                logger.warning(
                    "⚠️ [LockFile] Could not read default branch of %s: %s; using %s",
                    self.settings.lockfile_workflow_repo,
                    e,
                    ref,
                )
        return ref

    async def get_dispatch_token(self) -> Optional[str]:
        """Token with Actions:write on LOCKFILE_WORKFLOW_REPO to dispatch lock-file workflows.

        The node/go lock-file workflows live in the repository named by ``LOCKFILE_WORKFLOW_REPO``
        (``owner/repo``). Prefers a GitHub App installation token resolved for that owner and
        falls back to the ``LOCKFILE_DISPATCH_TOKEN`` PAT.

        Returns:
            An access token string, or None when lock-file workflows are not configured.
        """
        target = self._lockfile_workflow_repo()
        if target is None:
            logger.info(
                "[LockFile] Lock-file workflows disabled "
                "(LOCKFILE_WORKFLOW_REPO / LOCKFILE_DISPATCH_TOKEN not set)"
            )
            return None
        workflow_owner = target[0]

        if self.github_app_auth_service and self.github_app_auth_service.is_github_app_configured():
            try:
                inst_id = self.github_app_auth_service.installation_id_for_org(workflow_owner)
                token = await self.github_app_auth_service.get_installation_access_token(
                    installation_id=inst_id
                )
                logger.debug("🔑 [GitHub] Using GitHub App installation token for workflow dispatch")
                return token
            except Exception as e:
                logger.warning(
                    f"⚠️ [GitHub] Failed to get GitHub App dispatch token, falling back to PAT: {e}"
                )

        pat = (self.settings.lockfile_dispatch_token or "").strip()
        if pat:
            logger.debug("🔑 [GitHub] Using PAT for workflow dispatch (GitHub App not configured)")
            return pat

        return None

    async def is_org_member(self, org: str, username: str, token: str) -> Optional[bool]:
        """Whether ``username`` is a member of ``org`` (``GET /orgs/{org}/members/{username}``).

        Call with an **org-scan (App installation) token** so the answer does not depend on the
        user's OAuth token being approved for the org — that approval gap is exactly why
        user-token-based visibility is unreliable.

        Returns True on 204 (member), False on 404 (definitively not a member), and **None when
        inconclusive**: GitHub answers 302 when the requester may not see private membership —
        for App tokens that means the App lacks the *Organization members: Read-only* permission.
        We follow the redirect (public-members check) first; a private member still 404s there,
        so callers should treat None as "unknown" and try another signal, not as "no".
        """
        org = (org or "").strip()
        username = (username or "").strip()
        if not org or not username:
            return False
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            response = await client.get(
                f"{self.BASE_URL}/orgs/{org}/members/{username}",
                headers=self._headers(token),
            )
            if response.status_code == 204:
                return True
            if response.status_code == 404:
                return False
            if response.status_code == 302:
                public = await client.get(
                    f"{self.BASE_URL}/orgs/{org}/public_members/{username}",
                    headers=self._headers(token),
                )
                if public.status_code == 204:
                    return True
                return None  # private membership not visible to this token
        return None

    async def is_own_org_membership_active(self, org: str, user_token: str) -> bool:
        """Whether the token's user has an active membership in ``org`` (``GET /user/memberships/orgs/{org}``).

        Fallback for :meth:`is_org_member` returning None. Uses the **user's OAuth token** on a
        self-scoped endpoint; still subject to org OAuth-app approval, so False is not definitive
        — but a True is.
        """
        org = (org or "").strip()
        if not org or not user_token:
            return False
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/user/memberships/orgs/{org}",
                headers=self._headers(user_token),
            )
        if response.status_code != 200:
            return False
        try:
            return (response.json().get("state") or "") == "active"
        except Exception:
            return False

    async def user_has_repo_write_permission(
        self, owner: str, repo: str, username: str, token: str
    ) -> Optional[bool]:
        """Whether ``username`` has push/maintain/admin on ``owner/repo`` (collaborator permission API).

        Called with the org-scan (App) token as a fallback when the user's own OAuth token
        cannot see the repo (e.g. SAML / OAuth-app approval). Triage, read and
        security-manager-only access are **not** write. Returns None when GitHub did not give
        a usable answer (caller treats that as "no").
        """
        username = (username or "").strip()
        if not owner or not repo or not username or not token:
            return None
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/collaborators/{quote(username, safe='')}/permission",
                headers=self._headers(token),
            )
        if response.status_code == 404:
            return False
        if response.status_code != 200:
            logger.warning(
                "Collaborator permission check for %s on %s/%s returned %s",
                username, owner, repo, response.status_code,
            )
            return None
        try:
            data = response.json() or {}
        except Exception:
            return None
        perms = (data.get("user") or {}).get("permissions") or {}
        if perms:
            return bool(perms.get("admin") or perms.get("maintain") or perms.get("push"))
        return (data.get("permission") or "").lower() in ("admin", "maintain", "write")

    def _headers(self, token: str) -> dict:
        """Get headers for GitHub API requests."""
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    
    # =========================================================================
    # Repository Operations
    # =========================================================================
    
    async def get_user_repos(
        self,
        token: str,
        page: int = 1,
        per_page: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get repositories accessible to the user.

        Fetches ALL repos from all organizations where user has admin access,
        but excludes personal repos under the user's own namespace.
        Only returns repos where user has admin access.
        """
        all_repos = []
        current_page = page

        # First, get the authenticated user's username to filter out personal repos
        authenticated_user = None
        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                user_response = await client.get(
                    f"{self.BASE_URL}/user",
                    headers=self._headers(token),
                )
                if user_response.status_code == 200:
                    authenticated_user = user_response.json().get("login")
                    print(f"🔍 [GitHub] Fetching repos for user: {authenticated_user}")
            except Exception as e:
                print(f"⚠️ [GitHub] Could not fetch authenticated user: {e}")

        async with httpx.AsyncClient(timeout=60.0) as client:
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/user/repos",
                    headers=self._headers(token),
                    params={
                        "visibility": "all",
                        # Include ALL affiliations (owner, collaborator, org member)
                        # We'll filter out personal repos by owner username later
                        "affiliation": "owner,collaborator,organization_member",
                        "sort": "updated",
                        "per_page": per_page,
                        "page": current_page,
                    },
                )

                if response.status_code != 200:
                    raise HTTPException(
                        status_code=response.status_code,
                        detail="Failed to fetch repositories"
                    )

                repos = response.json()
                if not repos:
                    break

                all_repos.extend(repos)

                # Stop if we got less than per_page (last page)
                if len(repos) < per_page:
                    break

                current_page += 1

                # Continue fetching all pages - no artificial limit
                # GitHub API will naturally stop when there are no more repos
            
            # Transform to our format and filter for admin access only
            # Also exclude personal repos (repos under user's own namespace)
            print(f"📊 [GitHub] Fetched {len(all_repos)} total repos from GitHub API")

            # Filter for repos where user can see security tab (push or admin access)
            # Users with push or admin access can see the security tab
            accessible_repos = [
                r for r in all_repos 
                if r.get("permissions", {}).get("admin", False) or r.get("permissions", {}).get("push", False)
            ]
            print(f"✅ [GitHub] {len(accessible_repos)} repos with push/admin access (can see security tab)")

            # Debug: Show organizations in accessible repos
            admin_orgs = set(repo["owner"]["login"] for repo in accessible_repos)
            print(f"🏢 [GitHub] Organizations with admin repos: {sorted(admin_orgs)}")

            # Exclude personal repos
            filtered_repos = [
                {
                    "id": repo["id"],
                    "owner": repo["owner"]["login"],
                    "name": repo["name"],
                    "full_name": repo["full_name"],
                    "private": repo["private"],
                    "default_branch": repo.get("default_branch", "main"),
                    "permissions": repo.get("permissions", {}),
                    "html_url": repo["html_url"],
                    "description": repo.get("description"),
                    # User can see security tab (has push or admin access)
                    "has_admin_access": repo.get("permissions", {}).get("admin", False),
                }
                for repo in accessible_repos
                # Exclude personal repos (where owner matches authenticated user)
                if not authenticated_user or repo["owner"]["login"] != authenticated_user
            ]

            personal_count = len(accessible_repos) - len(filtered_repos)
            if personal_count > 0:
                print(f"🚫 [GitHub] Excluded {personal_count} personal repos under @{authenticated_user}")

            # Debug: Show final organizations
            final_orgs = set(repo["owner"] for repo in filtered_repos)
            print(f"📦 [GitHub] Final organizations: {sorted(final_orgs)}")
            print(f"📦 [GitHub] Returning {len(filtered_repos)} repos (org/collab with push/admin access)")
            return filtered_repos
    
    async def search_repositories(
        self,
        query: str,
        token: str,
        per_page: int = 30,
    ) -> List[Dict[str, Any]]:
        """Search repositories accessible to the user.
        
        Loads all user's repositories with admin access and filters them client-side.
        This is more reliable than GitHub's search API which may not index all repos.
        """
        import logging
        logger = logging.getLogger(__name__)
        
        query_clean = query.strip() if query else ""
        logger.info(f"🔍 [GitHub] Starting search for: '{query_clean}'")
        
        # Load all repositories with admin access (batched)
        try:
            all_user_repos = await self.get_user_repos(token, page=1, per_page=100)
            logger.info(f"🔍 [GitHub] Loaded {len(all_user_repos)} repos with admin access")
        except Exception as e:
            logger.error(f"❌ [GitHub] Error loading user repos: {e}")
            return []
        
        # If no query, return all repos (up to per_page limit)
        if not query_clean or len(query_clean) < 1:
            logger.info(f"🔍 [GitHub] No query provided, returning first {per_page} repos")
            return all_user_repos[:per_page]
        
        # Filter repos that match the query (case-insensitive partial/substring match)
        query_lower = query_clean.lower()
        matching_repos = []
        
        for repo in all_user_repos:
            repo_name = repo.get("name", "").lower()
            full_name = repo.get("full_name", "").lower()
            description = (repo.get("description") or "").lower()
            
            # Check if query matches:
            # 1. Exact match in full_name (e.g., "acme/web-app")
            # 2. Substring in repo name (e.g., "web" in "web-app" or "acme-web-app")
            # 3. Substring in full_name
            # 4. Substring in description
            matches = False
            
            # If query contains a slash, try exact owner/repo match first
            if "/" in query_clean:
                if full_name == query_lower:
                    matches = True
                    logger.debug(f"✅ [GitHub] Exact full_name match: {repo.get('full_name')}")
            
            # Substring matching
            if not matches:
                if (query_lower in repo_name or 
                    query_lower in full_name or 
                    query_lower in description):
                    matches = True
                    logger.debug(f"✅ [GitHub] Substring match: {repo.get('full_name')} (query '{query_clean}' found in name/description)")
            
            if matches:
                matching_repos.append(repo)
        
        logger.info(f"🔍 [GitHub] Search '{query_clean}': found {len(matching_repos)} matching repos out of {len(all_user_repos)} total")
        
        # Return up to per_page results
        return matching_repos[:per_page]
    
    async def get_user_organizations(self, token: str) -> List[Dict[str, Any]]:
        """Get organizations the user belongs to.
        
        Returns organizations with information about whether the OAuth app
        has been approved for each organization.
        """
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Get all organizations the user belongs to
            orgs = []
            page = 1
            per_page = 100
            
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/user/orgs",
                    headers=self._headers(token),
                    params={
                        "per_page": per_page,
                        "page": page,
                    },
                )
                
                if response.status_code != 200:
                    print(f"⚠️ [GitHub] Failed to fetch organizations: {response.status_code}")
                    break
                
                page_orgs = response.json()
                if not page_orgs:
                    break
                
                orgs.extend(page_orgs)
                
                if len(page_orgs) < per_page:
                    break
                
                page += 1
            
            # For each organization, check if we can access it (indicates OAuth approval)
            orgs_with_status = []
            for org in orgs:
                org_login = org.get("login")
                org_id = org.get("id")
                
                # Try to list repos for this org to check if OAuth app is approved
                # If we get a 403 with specific error, it means OAuth app is not approved
                # If we can access (even empty list), it means OAuth app is approved
                has_oauth_approval = False
                try:
                    repos_response = await client.get(
                        f"{self.BASE_URL}/orgs/{org_login}/repos",
                        headers=self._headers(token),
                        params={
                            "per_page": 1,  # Just check access, don't need all repos
                            "type": "all",
                        },
                    )
                    
                    # 200 or 404 (no repos) means we have access
                    # 403 usually means OAuth app not approved
                    if repos_response.status_code in [200, 404]:
                        has_oauth_approval = True
                    elif repos_response.status_code == 403:
                        error_data = repos_response.json() if repos_response.headers.get("content-type", "").startswith("application/json") else {}
                        error_message = error_data.get("message", "")
                        # Some 403s are for other reasons (e.g., private org), but if it says
                        # "Resource not accessible by integration" it's likely OAuth approval issue
                        if "integration" in error_message.lower() or "oauth" in error_message.lower():
                            has_oauth_approval = False
                        else:
                            # Might be a different 403 (e.g., org settings), assume approved
                            has_oauth_approval = True
                except Exception as e:
                    print(f"⚠️ [GitHub] Error checking org {org_login}: {e}")
                    # On error, assume not approved to be safe
                    has_oauth_approval = False
                
                orgs_with_status.append({
                    "id": org_id,
                    "login": org_login,
                    "name": org.get("name", org_login),
                    "avatar_url": org.get("avatar_url"),
                    "description": org.get("description"),
                    "has_oauth_approval": has_oauth_approval,
                })
            
            print(f"🏢 [GitHub] Found {len(orgs_with_status)} organizations")
            approved_count = sum(1 for org in orgs_with_status if org["has_oauth_approval"])
            print(f"✅ [GitHub] {approved_count} organizations have OAuth app approved")
            
            return orgs_with_status
    
    async def get_repository(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> Dict[str, Any]:
        """Get repository details."""
        import logging
        logger = logging.getLogger(__name__)
        
        # Log token info (first 10 chars only for security)
        token_prefix = token[:10] + "..." if len(token) > 10 else token
        logger.info(f"🔍 [GitHub] Fetching repository {owner}/{repo} with token: {token_prefix}")
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            url = f"{self.BASE_URL}/repos/{owner}/{repo}"
            headers = self._headers(token)
            
            logger.info(f"🔍 [GitHub] Request URL: {url}")
            logger.info(f"🔍 [GitHub] Headers: Authorization=Bearer {token_prefix}, Accept={headers.get('Accept')}")
            
            response = await client.get(url, headers=headers)
            
            # Log full response details for debugging
            logger.info(f"📡 [GitHub] Response status: {response.status_code}")
            logger.info(f"📡 [GitHub] Response headers: {dict(response.headers)}")
            
            response_text = response.text
            logger.info(f"📡 [GitHub] Response body (first 500 chars): {response_text[:500]}")
            
            if response.status_code == 404:
                raise HTTPException(
                    status_code=404,
                    detail=f"Repository {owner}/{repo} not found. Please check the repository name and ensure it exists."
                )
            
            if response.status_code == 403:
                # Try to get more details from the error response
                try:
                    error_data = response.json()
                    error_message = error_data.get("message", "Access forbidden")
                    documentation_url = error_data.get("documentation_url", "")
                    
                    logger.error(f"❌ [GitHub] 403 Forbidden - Message: {error_message}")
                    logger.error(f"❌ [GitHub] Documentation URL: {documentation_url}")
                    logger.error(f"❌ [GitHub] Full error data: {error_data}")
                    
                    # Check for specific error types
                    if "SAML" in error_message or "organization" in error_message.lower() or "SAML enforcement" in error_message:
                        # Provide a direct link to authorize the token for SAML
                        authorization_url = f"https://github.com/settings/tokens?type=oauth"
                        raise HTTPException(
                            status_code=403,
                            detail=f"Access denied to {owner}/{repo}. This repository is protected by organization SAML enforcement. You need to authorize your OAuth token for the '{owner}' organization. Please visit {authorization_url} to authorize your token, or re-authenticate through the app to grant access."
                        )
                    elif "rate limit" in error_message.lower():
                        raise HTTPException(
                            status_code=403,
                            detail=f"GitHub API rate limit exceeded. Please try again later."
                        )
                    else:
                        raise HTTPException(
                            status_code=403,
                            detail=f"Access denied to {owner}/{repo}. GitHub API error: {error_message}. Documentation: {documentation_url}"
                        )
                except HTTPException:
                    raise
                except Exception as e:
                    logger.error(f"❌ [GitHub] Error parsing 403 response: {e}")
                    logger.error(f"❌ [GitHub] Raw response: {response_text}")
                    raise HTTPException(
                        status_code=403,
                        detail=f"Access denied to {owner}/{repo}. Raw error: {response_text[:200]}"
                    )
            
            if response.status_code == 401:
                logger.error(f"❌ [GitHub] 401 Unauthorized - Token may be invalid or expired")
                try:
                    error_data = response.json()
                    error_message = error_data.get("message", "Unauthorized")
                    logger.error(f"❌ [GitHub] Error message: {error_message}")
                except:
                    logger.error(f"❌ [GitHub] Raw response: {response_text}")
                
                raise HTTPException(
                    status_code=401,
                    detail="Authentication failed. Please re-authenticate with GitHub."
                )
            
            if response.status_code != 200:
                error_text = response.text
                try:
                    error_data = response.json()
                    error_message = error_data.get("message", error_text)
                except:
                    error_message = error_text or f"GitHub API returned status {response.status_code}"
                
                logger.error(f"⚠️ [GitHub] Failed to fetch repository {owner}/{repo}: {response.status_code} - {error_message}")
                raise HTTPException(
                    status_code=response.status_code,
                    detail=f"Failed to fetch repository {owner}/{repo}: {error_message}"
                )
            
            repo_data = response.json()
            logger.info(f"✅ [GitHub] Successfully fetched repository {owner}/{repo}")
            logger.info(f"✅ [GitHub] Repository permissions: {repo_data.get('permissions', {})}")
            
            return repo_data
    
    async def get_file_content(
        self,
        owner: str,
        repo: str,
        path: str,
        token: str,
        branch: Optional[str] = None,
    ) -> str:
        """Get file content from a repository."""
        async with httpx.AsyncClient() as client:
            # URL encode the path to handle special characters and spaces
            # Each path segment needs to be encoded separately
            encoded_path = "/".join(quote(segment, safe="") for segment in path.split("/"))
            
            params = {"ref": branch} if branch else {}
            
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{encoded_path}",
                headers=self._headers(token),
                params=params,
            )
            
            if response.status_code == 404:
                raise HTTPException(status_code=404, detail="File not found")
            
            if response.status_code != 200:
                # Try to get more detailed error from GitHub API response
                error_detail = "Failed to fetch file"
                try:
                    error_data = response.json()
                    if isinstance(error_data, dict):
                        error_message = error_data.get("message", "")
                        error_detail = f"Failed to fetch file: {error_message}"
                        
                        # Provide helpful guidance for SAML enforcement errors
                        if "SAML enforcement" in error_message or "organization SAML" in error_message:
                            error_detail = (
                                f"Failed to fetch file: {error_message}\n\n"
                                "This repository is protected by organization SAML enforcement. "
                                "You need to authorize your OAuth token for this organization. "
                                "Please visit https://github.com/settings/tokens and authorize the token for your organization, "
                                "or re-authenticate through the app to grant access."
                            )
                except:
                    error_detail = f"Failed to fetch file: HTTP {response.status_code}"
                
                raise HTTPException(
                    status_code=response.status_code,
                    detail=error_detail
                )
            
            data = response.json()
            
            if data.get("type") != "file":
                raise HTTPException(status_code=400, detail="Path is not a file")
            
            content = data.get("content", "")
            return base64.b64decode(content).decode("utf-8")
    
    async def get_repository_tree(
        self,
        owner: str,
        repo: str,
        token: str,
        branch: Optional[str] = None,
        max_depth: int = 3,
        max_files: int = 200,
    ) -> str:
        """
        Get a simplified file tree structure of the repository.
        Returns a formatted string representation of the directory structure.
        """
        async with httpx.AsyncClient() as client:
            # Get the branch SHA
            ref = branch or "main"
            try:
                ref_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/ref/heads/{ref}",
                    headers=self._headers(token),
                )
                if ref_response.status_code != 200:
                    # Try master if main doesn't work
                    ref = "master"
                    ref_response = await client.get(
                        f"{self.BASE_URL}/repos/{owner}/{repo}/git/ref/heads/{ref}",
                        headers=self._headers(token),
                    )
                if ref_response.status_code != 200:
                    return ""  # Can't get tree, return empty
                
                tree_sha = ref_response.json()["object"]["sha"]
            except Exception:
                return ""  # Can't get tree, return empty
            
            # Get the recursive tree
            try:
                tree_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees/{tree_sha}",
                    headers=self._headers(token),
                    params={"recursive": "1"},
                )
                
                if tree_response.status_code != 200:
                    return ""
                
                tree_data = tree_response.json()
                tree_items = tree_data.get("tree", [])
            except Exception:
                return ""
            
            # Filter and organize files
            ignored_patterns = {
                "node_modules", ".git", ".next", "dist", "build", "__pycache__",
                ".venv", "venv", "env", ".env", "target", ".idea", ".vscode",
                "*.pyc", "*.pyo", "*.log", ".DS_Store", "coverage", ".pytest_cache"
            }
            
            # Build directory structure
            structure = {}
            file_count = 0
            
            for item in tree_items:
                path = item.get("path", "")
                path_parts = path.split("/")
                
                # Skip ignored files/directories
                if any(ignored in path.lower() for ignored in ignored_patterns):
                    continue
                
                # Limit depth
                if len(path_parts) > max_depth:
                    continue
                
                # Limit total files
                if file_count >= max_files:
                    break
                
                # Build nested structure
                current = structure
                for i, part in enumerate(path_parts):
                    if i == len(path_parts) - 1:
                        # It's a file
                        current[part] = item.get("type", "blob")
                        file_count += 1
                    else:
                        # It's a directory
                        if part not in current:
                            current[part] = {}
                        current = current[part]
            
            # Convert to string representation
            def format_tree(node, prefix="", is_last=True):
                lines = []
                items = sorted(node.items())
                for i, (name, value) in enumerate(items):
                    is_last_item = i == len(items) - 1
                    current_prefix = "└── " if is_last_item else "├── "
                    next_prefix = prefix + ("    " if is_last_item else "│   ")
                    
                    if isinstance(value, dict):
                        lines.append(f"{prefix}{current_prefix}{name}/")
                        lines.extend(format_tree(value, next_prefix, is_last_item))
                    else:
                        lines.append(f"{prefix}{current_prefix}{name}")
                
                return lines
            
            tree_lines = format_tree(structure)
            return "\n".join(tree_lines[:300])  # Limit to 300 lines

    async def get_package_json_paths_in_branch(
        self,
        owner: str,
        repo: str,
        branch: str,
        token: str,
    ) -> List[str]:
        """
        Return all package.json paths in the given branch (recursive tree).
        Used so we run the lock-file workflow for every package.json in the repo,
        not only the ones that were part of the bulk fix.
        """
        async with httpx.AsyncClient() as client:
            ref = branch
            try:
                ref_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/ref/heads/{ref.replace('/', '%2F')}",
                    headers=self._headers(token),
                )
                if ref_response.status_code != 200:
                    return []
                tree_sha = ref_response.json()["object"]["sha"]
            except Exception:
                return []
            try:
                tree_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees/{tree_sha}",
                    headers=self._headers(token),
                    params={"recursive": "1"},
                )
                if tree_response.status_code != 200:
                    return []
                tree_data = tree_response.json()
                tree_items = tree_data.get("tree", [])
            except Exception:
                return []
            ignored = {"node_modules", ".git", ".next", "dist", "build", ".venv", "venv"}
            paths = []
            for item in tree_items:
                path = item.get("path", "")
                if not path.endswith("package.json"):
                    continue
                if item.get("type") != "blob":
                    continue
                if any(ign in path for ign in ignored):
                    continue
                paths.append(path)
            return sorted(paths)

    async def commit_file(
        self,
        owner: str,
        repo: str,
        path: str,
        content: str,
        message: str,
        token: str,
        branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Commit a file change to the repository."""
        path = normalize_repo_write_path(path)
        async with httpx.AsyncClient() as client:
            # First, get the current file SHA
            params = {"ref": branch} if branch else {}
            
            sha_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{path}",
                headers=self._headers(token),
                params=params,
            )
            
            sha = None
            if sha_response.status_code == 200:
                sha = sha_response.json().get("sha")
            
            # Commit the file
            payload = {
                "message": message,
                "content": base64.b64encode(content.encode()).decode(),
            }
            
            if sha:
                payload["sha"] = sha
            
            if branch:
                payload["branch"] = branch
            
            response = await client.put(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{path}",
                headers=self._headers(token),
                json=payload,
            )
            
            if response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=response.status_code,
                    detail=f"Failed to commit file: {response.text}"
                )
            
            data = response.json()
            commit = data.get("commit", {})
            
            return {
                "commit_sha": commit.get("sha"),
                "commit_url": commit.get("html_url"),
            }
    
    async def create_bulk_pull_request(
        self,
        owner: str,
        repo: str,
        base_branch: str,
        head_branch: str,
        files: Dict[str, str],  # {file_path: content}
        commit_message: str,
        pr_title: str,
        pr_body: str,
        token: str,
    ) -> Dict[str, Any]:
        """
        Create a pull request with multiple file changes:
        1. Create a new branch from base
        2. Create a tree with all file changes
        3. Create a commit with the tree
        4. Update the branch reference
        5. Create a pull request
        """
        files = {normalize_repo_write_path(fp): c for fp, c in files.items()}
        async with httpx.AsyncClient(timeout=120.0) as client:
            # Step 1: Get the SHA of the base branch
            ref_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{base_branch}",
                headers=self._headers(token),
            )
            
            if ref_response.status_code != 200:
                raise HTTPException(
                    status_code=ref_response.status_code,
                    detail=f"Failed to get base branch ref: {ref_response.text}"
                )
            
            base_sha = ref_response.json()["object"]["sha"]
            
            # Step 2: Get the base tree
            commit_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/commits/{base_sha}",
                headers=self._headers(token),
            )
            
            if commit_response.status_code != 200:
                raise HTTPException(
                    status_code=commit_response.status_code,
                    detail=f"Failed to get base commit: {commit_response.text}"
                )
            
            base_tree_sha = commit_response.json()["tree"]["sha"]
            
            # Step 3: Create blobs for each file
            blobs = []
            for file_path, content in files.items():
                blob_response = await client.post(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/blobs",
                    headers=self._headers(token),
                    json={
                        "content": content,
                        "encoding": "utf-8",
                    },
                )
                
                if blob_response.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=blob_response.status_code,
                        detail=f"Failed to create blob for {file_path}: {blob_response.text}"
                    )
                
                blob_sha = blob_response.json()["sha"]
                blobs.append({
                    "path": file_path,
                    "mode": "100644",  # Regular file
                    "type": "blob",
                    "sha": blob_sha,
                })
            
            # Step 4: Create a new tree with all blobs
            tree_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees",
                headers=self._headers(token),
                json={
                    "base_tree": base_tree_sha,
                    "tree": blobs,
                },
            )
            
            if tree_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=tree_response.status_code,
                    detail=f"Failed to create tree: {tree_response.text}"
                )
            
            new_tree_sha = tree_response.json()["sha"]
            
            # Step 5: Create a commit with the new tree
            commit_create_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/commits",
                headers=self._headers(token),
                json={
                    "message": commit_message,
                    "tree": new_tree_sha,
                    "parents": [base_sha],
                },
            )
            
            if commit_create_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=commit_create_response.status_code,
                    detail=f"Failed to create commit: {commit_create_response.text}"
                )
            
            new_commit_sha = commit_create_response.json()["sha"]
            
            # Step 6: Create the branch (or update if exists)
            create_ref_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs",
                headers=self._headers(token),
                json={
                    "ref": f"refs/heads/{head_branch}",
                    "sha": new_commit_sha,
                },
            )
            
            # Branch might already exist, try to update it
            if create_ref_response.status_code == 422:
                update_ref_response = await client.patch(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
                    headers=self._headers(token),
                    json={"sha": new_commit_sha, "force": True},
                )
                if update_ref_response.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=update_ref_response.status_code,
                        detail=f"Failed to update branch: {update_ref_response.text}"
                    )
            elif create_ref_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=create_ref_response.status_code,
                    detail=f"Failed to create branch: {create_ref_response.text}"
                )
            
            # Step 7: Create the pull request
            pr_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/pulls",
                headers=self._headers(token),
                json={
                    "title": pr_title,
                    "body": pr_body,
                    "head": head_branch,
                    "base": base_branch,
                },
            )
            
            # PR might already exist
            if pr_response.status_code == 422:
                # Try to find the existing PR
                prs_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/pulls",
                    headers=self._headers(token),
                    params={"head": f"{owner}:{head_branch}", "base": base_branch, "state": "open"},
                )
                if prs_response.status_code == 200 and prs_response.json():
                    pr_data = prs_response.json()[0]
                    return {
                        "pr_number": pr_data["number"],
                        "pr_url": pr_data["html_url"],
                        "merged": False,
                        "message": "PR already exists and was updated",
                    }
            
            if pr_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=pr_response.status_code,
                    detail=f"Failed to create PR: {pr_response.text}"
                )
            
            pr_data = pr_response.json()
            
            return {
                "pr_number": pr_data["number"],
                "pr_url": pr_data["html_url"],
                "merged": False,
            }

    async def create_pull_request(
        self,
        owner: str,
        repo: str,
        base_branch: str,
        head_branch: str,
        file_path: str,
        content: str,
        commit_message: str,
        pr_title: str,
        pr_body: str,
        token: str,
        auto_merge: bool = False,
        merge_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Create a pull request with the fix:
        1. Create a new branch from base
        2. Commit the fix to the new branch
        3. Create a pull request
        4. Optionally merge the PR

        ``token`` (may be the GitHub App token) creates the branch and opens the PR. The
        optional merge uses ``merge_token`` — the signed-in user's own OAuth token — so
        branch protection and the user's real permissions apply. Without ``merge_token`` the
        PR is left open; the App token is never used to merge.
        """
        file_path = normalize_repo_write_path(file_path)
        async with httpx.AsyncClient(timeout=60.0) as client:
            # Step 1: Get the SHA of the base branch
            ref_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{base_branch}",
                headers=self._headers(token),
            )
            
            if ref_response.status_code != 200:
                raise HTTPException(
                    status_code=ref_response.status_code,
                    detail=f"Failed to get base branch ref: {ref_response.text}"
                )
            
            base_sha = ref_response.json()["object"]["sha"]
            
            # Step 2: Create the new branch
            create_ref_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs",
                headers=self._headers(token),
                json={
                    "ref": f"refs/heads/{head_branch}",
                    "sha": base_sha,
                },
            )
            
            # Branch might already exist, try to update it
            if create_ref_response.status_code == 422:
                # Branch exists, update it
                update_ref_response = await client.patch(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
                    headers=self._headers(token),
                    json={"sha": base_sha, "force": True},
                )
                if update_ref_response.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=update_ref_response.status_code,
                        detail=f"Failed to update branch: {update_ref_response.text}"
                    )
            elif create_ref_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=create_ref_response.status_code,
                    detail=f"Failed to create branch: {create_ref_response.text}"
                )
            
            # Step 3: Get the current file SHA (if exists)
            file_sha = None
            file_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{file_path}",
                headers=self._headers(token),
                params={"ref": head_branch},
            )
            if file_response.status_code == 200:
                file_sha = file_response.json().get("sha")
            
            # Step 4: Commit the fix to the new branch
            commit_payload = {
                "message": commit_message,
                "content": base64.b64encode(content.encode()).decode(),
                "branch": head_branch,
            }
            if file_sha:
                commit_payload["sha"] = file_sha
            
            commit_response = await client.put(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contents/{file_path}",
                headers=self._headers(token),
                json=commit_payload,
            )
            
            if commit_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=commit_response.status_code,
                    detail=f"Failed to commit file: {commit_response.text}"
                )
            
            # Extract commit SHA from response
            commit_data = commit_response.json()
            commit_sha = commit_data.get("commit", {}).get("sha")
            
            # Debug: Log if commit_sha is missing
            if not commit_sha:
                print(f"⚠️  Warning: commit_sha not found in commit response. Response keys: {commit_data.keys()}")
                if "commit" in commit_data:
                    print(f"⚠️  Commit object keys: {commit_data['commit'].keys()}")
            
            # Step 5: Create the pull request
            pr_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/pulls",
                headers=self._headers(token),
                json={
                    "title": pr_title,
                    "body": pr_body,
                    "head": head_branch,
                    "base": base_branch,
                },
            )
            
            if pr_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=pr_response.status_code,
                    detail=f"Failed to create PR: {pr_response.text}"
                )
            
            pr_data = pr_response.json()
            pr_number = pr_data["number"]
            pr_url = pr_data["html_url"]
            merged = False
            
            # If commit_sha wasn't extracted from commit response, try to get it from PR head
            if not commit_sha and pr_data.get("head", {}).get("sha"):
                commit_sha = pr_data["head"]["sha"]
                print(f"🔍 Got commit_sha from PR head: {commit_sha}")
            
            # Step 6: Auto-merge if requested — as the user, never with the App token
            if auto_merge and not merge_token:
                logger.warning(
                    "Auto-merge requested for %s/%s#%s without a user token; leaving PR open",
                    owner, repo, pr_number,
                )
            if auto_merge and merge_token:
                merge_response = await client.put(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/pulls/{pr_number}/merge",
                    headers=self._headers(merge_token),
                    json={
                        "commit_title": f"Merge: {commit_message}",
                        "merge_method": "squash",
                    },
                )
                
                if merge_response.status_code == 200:
                    merged = True
                    # Delete the branch after merge
                    await client.delete(
                        f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
                        headers=self._headers(token),
                    )
                else:
                    logger.warning(
                        "Auto-merge of %s/%s#%s as the user was refused by GitHub (status=%s); "
                        "PR left open",
                        owner, repo, pr_number, merge_response.status_code,
                    )

            return {
                "pr_number": pr_number,
                "pr_url": pr_url,
                "merged": merged,
                "commit_sha": commit_sha,
            }
    
    # =========================================================================
    # Lock File Workflow
    # =========================================================================

    def _detect_package_manager(self, file_path: str) -> Optional[str]:
        """Detect Node.js package manager from the original lock file path.

        Returns 'npm', 'yarn', 'pnpm', or None if not a Node lock file.
        """
        path_lower = file_path.lower()
        if "package-lock.json" in path_lower:
            return "npm"
        if "yarn.lock" in path_lower:
            return "yarn"
        if "pnpm-lock.yaml" in path_lower:
            return "pnpm"
        return None

    def _detect_package_manager_from_repo_files(self, file_paths: List[str]) -> Optional[str]:
        """Detect Node.js package manager from a list of file paths in the repo.

        Used for bulk fixes where the fix set contains manifest files but not
        necessarily lock files. Checks all paths for known lock file names.
        Returns 'npm', 'yarn', 'pnpm', or None.
        """
        for path in file_paths:
            pm = self._detect_package_manager(path)
            if pm:
                return pm
        return None

    def _detect_go_lockfile(self, file_path: str) -> bool:
        """True if the security finding is in a Go module lock/manifest (regenerate go.sum via tidy)."""
        pl = (file_path or "").lower()
        if "go.sum" in pl:
            return True
        if pl.endswith("go.mod"):
            return True
        return False

    async def create_branch_with_files(
        self,
        owner: str,
        repo: str,
        base_branch: str,
        head_branch: str,
        files: Dict[str, str],
        commit_message: str,
        token: str,
    ) -> None:
        """Create a branch and commit multiple files to it without opening a PR.

        Extracted from create_bulk_pull_request so the branch can exist before
        the lock file workflow is dispatched.
        """
        files = {normalize_repo_write_path(fp): c for fp, c in files.items()}
        async with httpx.AsyncClient(timeout=120.0) as client:
            # Get base branch SHA
            ref_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{base_branch}",
                headers=self._headers(token),
            )
            if ref_response.status_code != 200:
                raise HTTPException(
                    status_code=ref_response.status_code,
                    detail=f"Failed to get base branch ref: {ref_response.text}",
                )
            base_sha = ref_response.json()["object"]["sha"]

            # Get base tree SHA
            commit_response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/commits/{base_sha}",
                headers=self._headers(token),
            )
            if commit_response.status_code != 200:
                raise HTTPException(
                    status_code=commit_response.status_code,
                    detail=f"Failed to get base commit: {commit_response.text}",
                )
            base_tree_sha = commit_response.json()["tree"]["sha"]

            # Create blobs for each file
            blobs = []
            for file_path, content in files.items():
                blob_response = await client.post(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/blobs",
                    headers=self._headers(token),
                    json={"content": content, "encoding": "utf-8"},
                )
                if blob_response.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=blob_response.status_code,
                        detail=f"Failed to create blob for {file_path}: {blob_response.text}",
                    )
                blobs.append({
                    "path": file_path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": blob_response.json()["sha"],
                })

            # Create tree
            tree_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/trees",
                headers=self._headers(token),
                json={"base_tree": base_tree_sha, "tree": blobs},
            )
            if tree_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=tree_response.status_code,
                    detail=f"Failed to create tree: {tree_response.text}",
                )
            new_tree_sha = tree_response.json()["sha"]

            # Create commit
            commit_create_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/commits",
                headers=self._headers(token),
                json={"message": commit_message, "tree": new_tree_sha, "parents": [base_sha]},
            )
            if commit_create_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=commit_create_response.status_code,
                    detail=f"Failed to create commit: {commit_create_response.text}",
                )
            new_commit_sha = commit_create_response.json()["sha"]

            # Create or update branch ref
            create_ref_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs",
                headers=self._headers(token),
                json={"ref": f"refs/heads/{head_branch}", "sha": new_commit_sha},
            )
            if create_ref_response.status_code == 422:
                update_ref_response = await client.patch(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
                    headers=self._headers(token),
                    json={"sha": new_commit_sha, "force": True},
                )
                if update_ref_response.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=update_ref_response.status_code,
                        detail=f"Failed to update branch: {update_ref_response.text}",
                    )
            elif create_ref_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=create_ref_response.status_code,
                    detail=f"Failed to create branch: {create_ref_response.text}",
                )

    async def create_pull_request_from_branch(
        self,
        owner: str,
        repo: str,
        base_branch: str,
        head_branch: str,
        pr_title: str,
        pr_body: str,
        token: str,
    ) -> Dict[str, Any]:
        """Open a PR from an already-existing branch."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            pr_response = await client.post(
                f"{self.BASE_URL}/repos/{owner}/{repo}/pulls",
                headers=self._headers(token),
                json={
                    "title": pr_title,
                    "body": pr_body,
                    "head": head_branch,
                    "base": base_branch,
                },
            )

            # PR might already exist
            if pr_response.status_code == 422:
                prs_response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/pulls",
                    headers=self._headers(token),
                    params={"head": f"{owner}:{head_branch}", "base": base_branch, "state": "open"},
                )
                if prs_response.status_code == 200 and prs_response.json():
                    pr_data = prs_response.json()[0]
                    return {
                        "pr_number": pr_data["number"],
                        "pr_url": pr_data["html_url"],
                        "merged": False,
                    }

            if pr_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=pr_response.status_code,
                    detail=f"Failed to create PR: {pr_response.text}",
                )

            pr_data = pr_response.json()
            return {
                "pr_number": pr_data["number"],
                "pr_url": pr_data["html_url"],
                "merged": False,
            }

    async def trigger_lock_file_workflow(
        self,
        owner: str,
        repo: str,
        branch: str,
        package_json_path: str,
        package_manager: str,
        dispatch_token: str,
        node_version: str = "20",
        default_branch: Optional[str] = None,
        pnpm_version: Optional[str] = None,
    ) -> Optional[str]:
        """Dispatch the node-lock-file-updater workflow in LOCKFILE_WORKFLOW_REPO.

        This is fire-and-forget — the caller should not await a result.
        Returns the workflow dispatch URL for logging, or None on failure.

        Args:
            owner: Target repo owner (e.g. 'acme')
            repo: Target repo name (e.g. 'web-app')
            branch: Fix branch name (e.g. 'dependonme/fix-abc12345')
            package_json_path: Path to package.json in the target repo
            package_manager: 'npm', 'yarn', or 'pnpm'
            dispatch_token: Token with Actions:write on LOCKFILE_WORKFLOW_REPO
                (GitHub App installation token or PAT; see get_dispatch_token)
            node_version: Node.js version to use in the runner
            default_branch: GitHub default branch of the target repo (main/master) for package.json diff;
                omit to let the workflow auto-detect.
            pnpm_version: Optional pnpm version for package_manager=pnpm (workflow can also read packageManager).
        """
        import logging
        logger = logging.getLogger(__name__)

        workflow_base = self._lockfile_workflow_api_base()
        if workflow_base is None:
            logger.info("[LockFile] Lock-file workflows disabled; skipping dispatch")
            return None
        dispatch_url = f"{workflow_base}/actions/workflows/node-lock-file-updater.yml/dispatches"

        inputs: Dict[str, Any] = {
            "target_repo": f"{owner}/{repo}",
            "branch": branch,
            "package_json_path": package_json_path,
            "package_manager": package_manager,
            "node_version": node_version,
        }
        if (default_branch or "").strip():
            inputs["default_branch"] = (default_branch or "").strip()
        if (pnpm_version or "").strip():
            inputs["pnpm_version"] = (pnpm_version or "").strip()

        payload = {
            "ref": await self._lockfile_workflow_ref(dispatch_token),
            "inputs": inputs,
        }

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.post(
                    dispatch_url,
                    headers=self._headers(dispatch_token),
                    json=payload,
                )

            # 204 No Content is the success response for workflow_dispatch
            if response.status_code == 204:
                logger.info(
                    f"✅ [LockFile] Workflow dispatched for {owner}/{repo} "
                    f"branch={branch} pm={package_manager}"
                )
                return dispatch_url
            else:
                logger.error(
                    f"❌ [LockFile] Workflow dispatch failed: "
                    f"status={response.status_code} body={response.text[:200]}"
                )
                return None

        except Exception as e:
            logger.error(f"❌ [LockFile] Workflow dispatch exception: {e}")
            return None

    async def trigger_lock_file_workflow_and_wait(
        self,
        owner: str,
        repo: str,
        branch: str,
        package_json_path: str,
        package_manager: str,
        dispatch_token: str,
        node_version: str = "20",
        default_branch: Optional[str] = None,
        pnpm_version: Optional[str] = None,
        poll_interval: int = 10,
        timeout: int = 300,
    ) -> bool:
        """Dispatch the lock file workflow and wait for it to complete.

        Polls the workflow runs API until the run triggered by this dispatch
        finishes (success or failure) or the timeout is reached.

        Returns True if the workflow completed successfully, False otherwise.
        Used when the PR must not be opened until the lock file is committed.
        """
        import logging
        import time
        logger = logging.getLogger(__name__)

        dispatched_at = time.time()

        # Dispatch the workflow
        dispatched = await self.trigger_lock_file_workflow(
            owner=owner,
            repo=repo,
            branch=branch,
            package_json_path=package_json_path,
            package_manager=package_manager,
            dispatch_token=dispatch_token,
            node_version=node_version,
            default_branch=default_branch,
            pnpm_version=pnpm_version,
        )

        if not dispatched:
            logger.error("❌ [LockFile] Dispatch failed, proceeding without lock file")
            return False
        workflow_base = self._lockfile_workflow_api_base()

        # Give GitHub a moment to register the run before we start polling
        import asyncio
        await asyncio.sleep(5)

        # Poll for the workflow run that was created after dispatch
        deadline = dispatched_at + timeout
        run_id: Optional[int] = None

        async with httpx.AsyncClient(timeout=15.0) as client:
            while time.time() < deadline:
                # Find the most recent run for this workflow triggered after dispatch
                runs_response = await client.get(
                    f"{workflow_base}/actions/workflows/node-lock-file-updater.yml/runs",
                    headers=self._headers(dispatch_token),
                    params={"per_page": 5, "event": "workflow_dispatch"},
                )

                if runs_response.status_code == 200:
                    runs = runs_response.json().get("workflow_runs", [])
                    for run in runs:
                        # Match by branch input and creation time (after dispatch)
                        run_created = run.get("created_at", "")
                        if run_created and run.get("status") in ("queued", "in_progress", "completed"):
                            if run_id is None:
                                run_id = run["id"]
                                logger.info(f"⏳ [LockFile] Found workflow run {run_id}, waiting...")
                            break

                if run_id:
                    # Check the specific run status
                    run_response = await client.get(
                        f"{workflow_base}/actions/runs/{run_id}",
                        headers=self._headers(dispatch_token),
                    )
                    if run_response.status_code == 200:
                        run_data = run_response.json()
                        status = run_data.get("status")
                        conclusion = run_data.get("conclusion")

                        if status == "completed":
                            if conclusion == "success":
                                logger.info(f"✅ [LockFile] Workflow run {run_id} completed successfully")
                                return True
                            else:
                                logger.error(f"❌ [LockFile] Workflow run {run_id} failed: {conclusion}")
                                return False

                await asyncio.sleep(poll_interval)

        logger.warning(f"⚠️ [LockFile] Workflow timed out after {timeout}s, proceeding anyway")
        return False

    async def trigger_go_lock_file_workflow(
        self,
        owner: str,
        repo: str,
        branch: str,
        go_mod_path: str,
        dispatch_token: str,
        go_version: str = "",
        default_branch: Optional[str] = None,
    ) -> Optional[str]:
        """Dispatch go-lock-file-updater.yml in LOCKFILE_WORKFLOW_REPO (go mod tidy on target branch).

        go_version: empty = use the `go` line in the target go.mod (no workflow-driven bump).
        """
        import logging

        logger = logging.getLogger(__name__)

        workflow_base = self._lockfile_workflow_api_base()
        if workflow_base is None:
            logger.info("[GoLockFile] Lock-file workflows disabled; skipping dispatch")
            return None
        dispatch_url = f"{workflow_base}/actions/workflows/go-lock-file-updater.yml/dispatches"

        inputs: Dict[str, Any] = {
            "target_repo": f"{owner}/{repo}",
            "branch": branch,
            "go_mod_path": go_mod_path.strip(),
        }
        if (go_version or "").strip():
            inputs["go_version"] = (go_version or "").strip()
        if (default_branch or "").strip():
            inputs["default_branch"] = (default_branch or "").strip()

        payload = {"ref": await self._lockfile_workflow_ref(dispatch_token), "inputs": inputs}

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.post(
                    dispatch_url,
                    headers=self._headers(dispatch_token),
                    json=payload,
                )

            if response.status_code == 204:
                logger.info(
                    f"✅ [GoLockFile] Workflow dispatched for {owner}/{repo} "
                    f"branch={branch} go_mod_path={go_mod_path}"
                )
                return dispatch_url
            logger.error(
                f"❌ [GoLockFile] Workflow dispatch failed: "
                f"status={response.status_code} body={response.text[:200]}"
            )
            return None
        except Exception as e:
            logger.error(f"❌ [GoLockFile] Workflow dispatch exception: {e}")
            return None

    async def trigger_go_lock_file_workflow_and_wait(
        self,
        owner: str,
        repo: str,
        branch: str,
        go_mod_path: str,
        dispatch_token: str,
        go_version: str = "",
        default_branch: Optional[str] = None,
        poll_interval: int = 10,
        timeout: int = 300,
    ) -> bool:
        """Dispatch go-lock-file-updater and wait until the run completes."""
        import logging
        import time

        logger = logging.getLogger(__name__)
        dispatched_at = time.time()

        dispatched = await self.trigger_go_lock_file_workflow(
            owner=owner,
            repo=repo,
            branch=branch,
            go_mod_path=go_mod_path,
            dispatch_token=dispatch_token,
            go_version=go_version,
            default_branch=default_branch,
        )

        if not dispatched:
            logger.error("❌ [GoLockFile] Dispatch failed, proceeding without go.sum update")
            return False
        workflow_base = self._lockfile_workflow_api_base()

        import asyncio

        await asyncio.sleep(5)

        deadline = dispatched_at + timeout
        run_id: Optional[int] = None

        async with httpx.AsyncClient(timeout=15.0) as client:
            while time.time() < deadline:
                runs_response = await client.get(
                    f"{workflow_base}/actions/workflows/go-lock-file-updater.yml/runs",
                    headers=self._headers(dispatch_token),
                    params={"per_page": 5, "event": "workflow_dispatch"},
                )

                if runs_response.status_code == 200:
                    runs = runs_response.json().get("workflow_runs", [])
                    for run in runs:
                        run_created = run.get("created_at", "")
                        if run_created and run.get("status") in ("queued", "in_progress", "completed"):
                            if run_id is None:
                                run_id = run["id"]
                                logger.info(f"⏳ [GoLockFile] Found workflow run {run_id}, waiting...")
                            break

                if run_id:
                    run_response = await client.get(
                        f"{workflow_base}/actions/runs/{run_id}",
                        headers=self._headers(dispatch_token),
                    )
                    if run_response.status_code == 200:
                        run_data = run_response.json()
                        status = run_data.get("status")
                        conclusion = run_data.get("conclusion")

                        if status == "completed":
                            if conclusion == "success":
                                logger.info(f"✅ [GoLockFile] Workflow run {run_id} completed successfully")
                                return True
                            logger.error(f"❌ [GoLockFile] Workflow run {run_id} failed: {conclusion}")
                            return False

                await asyncio.sleep(poll_interval)

        logger.warning(f"⚠️ [GoLockFile] Workflow timed out after {timeout}s, proceeding anyway")
        return False

    async def get_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        token: str,
    ) -> Optional[Dict[str, Any]]:
        """GET /repos/{owner}/{repo}/pulls/{number}. Returns None if 404."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/pulls/{pr_number}",
                headers=self._headers(token),
            )
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                logger.warning(
                    "GitHub get_pull_request %s/%s #%s: HTTP %s",
                    owner,
                    repo,
                    pr_number,
                    response.status_code,
                )
                return None
            data = response.json()
            return data if isinstance(data, dict) else None

    async def close_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        token: str,
        delete_branch: bool = True,
    ) -> Dict[str, Any]:
        """Close a pull request and optionally delete the branch."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Close the PR
            close_response = await client.patch(
                f"{self.BASE_URL}/repos/{owner}/{repo}/pulls/{pr_number}",
                headers=self._headers(token),
                json={"state": "closed"},
            )
            
            if close_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=close_response.status_code,
                    detail=f"Failed to close PR: {close_response.text}"
                )
            
            pr_data = close_response.json()
            head_branch = pr_data.get("head", {}).get("ref")
            
            # Delete the branch if requested
            if delete_branch and head_branch:
                try:
                    await client.delete(
                        f"{self.BASE_URL}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
                        headers=self._headers(token),
                    )
                except Exception:
                    pass  # Branch deletion is best-effort
            
            return {"success": True, "pr_number": pr_number}
    
    # =========================================================================
    # Security Alert Operations
    # =========================================================================

    async def _probe_one_open_alert_stream(
        self,
        client: httpx.AsyncClient,
        owner: str,
        repo: str,
        token: str,
        path_suffix: str,
    ) -> str:
        """First-page verdict for one alert stream.

        ``nonempty`` (an alert is there), ``empty`` (none, or the feature is off),
        ``archived`` (repository archived — alerts frozen), ``unknown`` (anything else).
        """
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/{path_suffix}"
        try:
            response = await client.get(
                url,
                headers=self._headers(token),
                params={"state": "open", "per_page": 1},
                timeout=30.0,
            )
        except Exception as exc:
            logger.warning(
                "probe open alerts %s/%s %s: %s",
                owner,
                repo,
                path_suffix,
                exc,
            )
            return "unknown"
        if response.status_code == 403:
            # Archived ⇒ frozen alerts, stop tracking the repo rather than scanning it.
            if _github_alert_archived_403(response):
                return "archived"
            # Feature disabled (e.g. "Code Security must be enabled…") ⇒ no alerts;
            # any other 403 is a permission problem ⇒ unknown, run the full scan.
            if _github_alert_feature_disabled_403(response):
                return "empty"
            return "unknown"
        if response.status_code == 404:
            # dependabot/alerts 404s only when the repo is invisible to the token
            # (e.g. wrong-org App installation) — never treat that as "no alerts",
            # or the trust-zero fast path wipes the repo's stored issues.
            # secret/code scanning 404 legitimately means the feature is off.
            if path_suffix == "dependabot/alerts":
                return "unknown"
            return "empty"
        if response.status_code != 200:
            return "unknown"
        data = response.json()
        if not isinstance(data, list):
            return "unknown"
        return "nonempty" if len(data) > 0 else "empty"

    async def probe_open_security_alerts_status(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> str:
        """Cheap parallel probe (``per_page=1``) for open Dependabot, secret, and code scanning alerts.

        Returns:
            ``"archived"`` — the repository is archived; its alerts are frozen forever.
            ``"has_open"`` — at least one open alert exists.
            ``"zero"`` — all three streams report no open alerts on the first page (200/404 empty).
            ``"unknown"`` — permission error, network failure, or unexpected response — run full scan.
        """
        async with httpx.AsyncClient() as client:
            dep, sec, code = await asyncio.gather(
                self._probe_one_open_alert_stream(
                    client, owner, repo, token, "dependabot/alerts"
                ),
                self._probe_one_open_alert_stream(
                    client, owner, repo, token, "secret-scanning/alerts"
                ),
                self._probe_one_open_alert_stream(
                    client, owner, repo, token, "code-scanning/alerts"
                ),
            )
        # Archived wins over everything: there is nothing to scan and nothing to fix.
        if "archived" in (dep, sec, code):
            return "archived"
        if "unknown" in (dep, sec, code):
            return "unknown"
        if "nonempty" in (dep, sec, code):
            return "has_open"
        return "zero"

    async def get_dependabot_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "open",
    ) -> List[Dict[str, Any]]:
        """Get Dependabot alerts for a repository (first page only, up to 100)."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/dependabot/alerts",
                headers=self._headers(token),
                params={"state": state, "per_page": 100},
            )
            
            if response.status_code == 403:
                logger.warning(
                    "GitHub 403 on dependabot/alerts (single page) for %s/%s — see get_all_dependabot_alerts logs.",
                    owner,
                    repo,
                )
                return []
            if response.status_code != 200:
                return []
            data = response.json()
            if not isinstance(data, list):
                return []
            return data

    async def get_all_dependabot_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "all",
        *,
        max_items: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch ALL Dependabot alerts for a repository across all pages.

        Used for analytics backfill — returns both open and resolved alerts
        with their created_at, fixed_at, dismissed_at dates.
        """
        all_alerts: List[Dict[str, Any]] = []
        per_page = 100
        path = f"{self.BASE_URL}/repos/{owner}/{repo}/dependabot/alerts"
        first_params = {"state": state, "per_page": per_page}
        next_url: Optional[str] = None
        async with httpx.AsyncClient() as client:
            while True:
                if next_url:
                    response = await client.get(
                        next_url,
                        headers=self._headers(token),
                        timeout=30.0,
                    )
                else:
                    response = await client.get(
                        path,
                        headers=self._headers(token),
                        params=first_params,
                        timeout=30.0,
                    )
                if response.status_code == 403:
                    if _github_alert_archived_403(response):
                        # "Dependabot alerts are not available for archived repositories."
                        raise RepositoryArchivedError(owner, repo)
                    if _github_alert_feature_disabled_403(response):
                        # "Dependabot alerts are disabled for this repository." — feature
                        # off ⇒ genuinely no alerts, not a permission failure.
                        break
                    raise GitHubAlertsFetchError(
                        "dependabot",
                        403,
                        f"GitHub 403 on dependabot/alerts for {owner}/{repo} — the token lacks "
                        "Dependabot alerts access (classic: security_events scope; fine-grained: "
                        "Dependabot alerts → Read).",
                    )
                if response.status_code == 404:
                    raise GitHubAlertsFetchError(
                        "dependabot",
                        404,
                        f"GitHub 404 on dependabot/alerts for {owner}/{repo} — the repository is "
                        "not visible to this token. If auth uses a GitHub App, check that "
                        "GITHUB_APP_INSTALLATION_IDS maps this org to its own installation "
                        "(a wrong-org installation token sees nothing here).",
                    )
                if response.status_code != 200:
                    raise GitHubAlertsFetchError(
                        "dependabot",
                        response.status_code,
                        f"GitHub HTTP {response.status_code} on dependabot/alerts for "
                        f"{owner}/{repo}: {(response.text or '')[:200]}",
                    )
                data = response.json()
                if not isinstance(data, list):
                    break
                if not data:
                    break
                all_alerts.extend(data)
                if max_items is not None and len(all_alerts) >= max_items:
                    return all_alerts[:max_items]
                next_url = _github_next_url_from_link_header(
                    response.headers.get("Link")
                )
                if not next_url:
                    break
        if max_items is not None:
            return all_alerts[:max_items]
        return all_alerts

    async def get_all_secret_scanning_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "open",
        *,
        max_items: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch all secret scanning alerts (paginated). Matches Security → Secret scanning."""
        all_alerts: List[Dict[str, Any]] = []
        page = 1
        per_page = 100
        async with httpx.AsyncClient() as client:
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/secret-scanning/alerts",
                    headers=self._headers(token),
                    params={"state": state, "per_page": per_page, "page": page},
                    timeout=30.0,
                )
                if response.status_code == 403:
                    if _github_alert_archived_403(response):
                        raise RepositoryArchivedError(owner, repo)
                    if _github_alert_feature_disabled_403(response):
                        # Secret scanning disabled on this repo (usually a 404, but some
                        # plans answer 403). Feature off ⇒ genuinely no alerts.
                        break
                    raise GitHubAlertsFetchError(
                        "secret_scanning",
                        403,
                        f"GitHub 403 on secret-scanning/alerts for {owner}/{repo} — the token lacks "
                        "Secret scanning alerts access (security_events or fine-grained Secret "
                        "scanning alerts → Read).",
                    )
                if response.status_code == 404:
                    # Secret scanning not enabled for this repo (no GHAS) — a real,
                    # common state, distinct from "no access": repo-invisible tokens are
                    # caught by the dependabot fetch, which raises on 404 and runs first.
                    break
                if response.status_code != 200:
                    raise GitHubAlertsFetchError(
                        "secret_scanning",
                        response.status_code,
                        f"GitHub HTTP {response.status_code} on secret-scanning/alerts for "
                        f"{owner}/{repo}: {(response.text or '')[:200]}",
                    )
                data = response.json()
                if not isinstance(data, list) or not data:
                    break
                all_alerts.extend(data)
                if max_items is not None and len(all_alerts) >= max_items:
                    return all_alerts[:max_items]
                if len(data) < per_page:
                    break
                page += 1
        if max_items is not None:
            return all_alerts[:max_items]
        return all_alerts

    async def get_all_code_scanning_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "open",
        *,
        max_items: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch all code scanning alerts (paginated). Matches Security → Code scanning."""
        all_alerts: List[Dict[str, Any]] = []
        page = 1
        per_page = 100
        async with httpx.AsyncClient() as client:
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/code-scanning/alerts",
                    headers=self._headers(token),
                    params={"state": state, "per_page": per_page, "page": page},
                    timeout=30.0,
                )
                if response.status_code == 403:
                    if _github_alert_archived_403(response):
                        raise RepositoryArchivedError(owner, repo)
                    if _github_alert_feature_disabled_403(response):
                        # Code Security / code scanning not enabled on this repo — GitHub
                        # answers 403 (not 404) here. Feature off ⇒ genuinely no alerts.
                        break
                    raise GitHubAlertsFetchError(
                        "code_scanning",
                        403,
                        f"GitHub 403 on code-scanning/alerts for {owner}/{repo} — the token lacks "
                        "Code scanning alerts access (security_events or fine-grained Code "
                        "scanning alerts → Read).",
                    )
                if response.status_code == 404:
                    # Code scanning never set up on this repo ("no analysis found") — a real,
                    # common state; repo-invisible tokens are caught by the dependabot fetch.
                    break
                if response.status_code != 200:
                    raise GitHubAlertsFetchError(
                        "code_scanning",
                        response.status_code,
                        f"GitHub HTTP {response.status_code} on code-scanning/alerts for "
                        f"{owner}/{repo}: {(response.text or '')[:200]}",
                    )
                data = response.json()
                if not isinstance(data, list) or not data:
                    break
                all_alerts.extend(data)
                if max_items is not None and len(all_alerts) >= max_items:
                    return all_alerts[:max_items]
                if len(data) < per_page:
                    break
                page += 1
        if max_items is not None:
            return all_alerts[:max_items]
        return all_alerts

    async def get_secret_scanning_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "open",
    ) -> List[Dict[str, Any]]:
        """Get secret scanning alerts for a repository (first page only). Prefer get_all_secret_scanning_alerts."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/secret-scanning/alerts",
                headers=self._headers(token),
                params={"state": state, "per_page": 100},
            )

            if response.status_code == 403:
                return []

            if response.status_code != 200:
                return []

            # Ensure response is a list (GitHub API should return a list, but handle edge cases)
            data = response.json()
            if not isinstance(data, list):
                # If response is not a list (e.g., error dict), return empty list
                return []
            return data

    async def get_code_scanning_alerts(
        self,
        owner: str,
        repo: str,
        token: str,
        state: str = "open",
    ) -> List[Dict[str, Any]]:
        """Get code scanning alerts for a repository (first page only). Prefer get_all_code_scanning_alerts."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/code-scanning/alerts",
                headers=self._headers(token),
                params={"state": state, "per_page": 100},
            )

            if response.status_code == 403:
                return []

            if response.status_code != 200:
                return []

            # Ensure response is a list (GitHub API should return a list, but handle edge cases)
            data = response.json()
            if not isinstance(data, list):
                # If response is not a list (e.g., error dict), return empty list
                return []
            return data
    
    # =========================================================================
    # Dismiss Alerts
    # =========================================================================
    
    async def dismiss_dependabot_alert(
        self,
        owner: str,
        repo: str,
        alert_number: int,
        reason: str,
        token: str,
    ) -> bool:
        """Dismiss a Dependabot alert."""
        # Map our reasons to GitHub API reasons
        reason_map = {
            "fix_started": "fix_started",
            "inaccurate": "inaccurate",
            "no_bandwidth": "no_bandwidth",
            "not_used": "not_used",
            "tolerable_risk": "tolerable_risk",
        }
        
        github_reason = reason_map.get(reason, "tolerable_risk")
        
        async with httpx.AsyncClient() as client:
            response = await client.patch(
                f"{self.BASE_URL}/repos/{owner}/{repo}/dependabot/alerts/{alert_number}",
                headers=self._headers(token),
                json={
                    "state": "dismissed",
                    "dismissed_reason": github_reason,
                },
            )
            
            return response.status_code == 200
    
    async def dismiss_secret_scanning_alert(
        self,
        owner: str,
        repo: str,
        alert_number: int,
        reason: str,
        token: str,
    ) -> bool:
        """Dismiss a secret scanning alert."""
        reason_map = {
            "false_positive": "false_positive",
            "wont_fix": "wont_fix",
            "revoked": "revoked",
            "used_in_tests": "used_in_tests",
        }
        
        github_reason = reason_map.get(reason, "wont_fix")
        
        async with httpx.AsyncClient() as client:
            response = await client.patch(
                f"{self.BASE_URL}/repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}",
                headers=self._headers(token),
                json={
                    "state": "resolved",
                    "resolution": github_reason,
                },
            )
            
            return response.status_code == 200
    
    async def dismiss_code_scanning_alert(
        self,
        owner: str,
        repo: str,
        alert_number: int,
        reason: str,
        token: str,
    ) -> bool:
        """Dismiss a code scanning alert."""
        reason_map = {
            "false_positive": "false positive",
            "wont_fix": "won't fix",
            "used_in_tests": "used in tests",
        }
        
        github_reason = reason_map.get(reason, "won't fix")
        
        async with httpx.AsyncClient() as client:
            response = await client.patch(
                f"{self.BASE_URL}/repos/{owner}/{repo}/code-scanning/alerts/{alert_number}",
                headers=self._headers(token),
                json={
                    "state": "dismissed",
                    "dismissed_reason": github_reason,
                },
            )
            
            return response.status_code == 200

    # -------------------------------------------------------------------------
    # Organization scan (Phase 2 — PAT-backed)
    # -------------------------------------------------------------------------

    async def list_organization_repositories(
        self,
        org: str,
        token: str,
    ) -> List[Dict[str, Any]]:
        """List all non-archived repositories for an organization (paginated)."""
        import logging
        logger = logging.getLogger(__name__)
        all_repos: List[Dict[str, Any]] = []
        page = 1
        per_page = 100
        async with httpx.AsyncClient(timeout=90.0) as client:
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/orgs/{org}/repos",
                    headers=self._headers(token),
                    params={
                        "type": "all",
                        "per_page": per_page,
                        "page": page,
                        "sort": "updated",
                    },
                )
                if response.status_code != 200:
                    logger.warning(
                        "list_organization_repositories failed for %s: %s %s",
                        org,
                        response.status_code,
                        response.text[:200],
                    )
                    break
                batch = response.json()
                if not batch:
                    break
                for repo in batch:
                    if repo.get("archived"):
                        continue
                    all_repos.append(repo)
                if len(batch) < per_page:
                    break
                page += 1
        return all_repos

    async def get_public_user_email(self, login: str, token: str) -> Optional[str]:
        """Public profile email. None when GitHub hides it or the user cannot be read."""
        login = (login or "").strip()
        if not login:
            return None
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/users/{quote(login)}",
                headers=self._headers(token),
            )
        if response.status_code != 200:
            return None
        data = response.json() if response.content else {}
        if not isinstance(data, dict):
            return None
        email = data.get("email")
        return email.strip() if isinstance(email, str) and email.strip() else None

    async def latest_commit_identity(
        self, owner: str, repo: str, token: str, *, author: Optional[str] = None
    ) -> Optional[Dict[str, str]]:
        """Latest commit's GitHub login and author email, optionally limited to ``author``."""
        params: Dict[str, Any] = {"per_page": 1}
        if author:
            params["author"] = author
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{quote(owner)}/{quote(repo)}/commits",
                headers=self._headers(token),
                params=params,
            )
        if response.status_code != 200:
            return None
        batch = response.json() if response.content else []
        if not isinstance(batch, list) or not batch or not isinstance(batch[0], dict):
            return None
        commit = batch[0]
        gh_author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
        git_author = {}
        inner = commit.get("commit")
        if isinstance(inner, dict) and isinstance(inner.get("author"), dict):
            git_author = inner["author"]
        login = str(gh_author.get("login") or "").strip()
        email = str(git_author.get("email") or "").strip()
        if not login and not email:
            return None
        return {"login": login, "email": email}

    async def list_org_open_alert_repos(
        self,
        org: str,
        token: str,
        path_suffix: str,
    ) -> Optional[List[str]]:
        """Repository full names for each open org alert (one entry per alert).

        ``path_suffix`` is ``dependabot/alerts``, ``secret-scanning/alerts``, or
        ``code-scanning/alerts``. Returns None when the call failed so callers do
        not treat a permission error as zero issues. Secret values are not kept.
        """
        names: List[str] = []
        params: Dict[str, Any] = {"state": "open", "per_page": 100}
        if path_suffix == "secret-scanning/alerts":
            params["hide_secret"] = "true"
        next_url: Optional[str] = None
        async with httpx.AsyncClient(timeout=90.0) as client:
            while True:
                if next_url:
                    response = await client.get(
                        next_url,
                        headers=self._headers(token),
                    )
                else:
                    response = await client.get(
                        f"{self.BASE_URL}/orgs/{org}/{path_suffix}",
                        headers=self._headers(token),
                        params=params,
                    )
                if response.status_code == 403:
                    if _github_alert_feature_disabled_403(response):
                        return names
                    logger.warning(
                        "org %s %s returned 403; open-alert counts for this stream skipped",
                        org,
                        path_suffix,
                    )
                    return None
                if response.status_code != 200:
                    logger.warning(
                        "org %s %s failed: %s %s",
                        org,
                        path_suffix,
                        response.status_code,
                        (response.text or "")[:200],
                    )
                    return None
                batch = response.json()
                if not isinstance(batch, list) or not batch:
                    break
                for alert in batch:
                    if not isinstance(alert, dict):
                        continue
                    repo = alert.get("repository")
                    full_name = ""
                    if isinstance(repo, dict):
                        full_name = str(repo.get("full_name") or "").strip()
                        if not full_name:
                            owner = repo.get("owner")
                            login = (
                                str(owner.get("login") or "").strip()
                                if isinstance(owner, dict)
                                else ""
                            )
                            name = str(repo.get("name") or "").strip()
                            if login and name:
                                full_name = f"{login}/{name}"
                    if full_name:
                        names.append(full_name)
                next_url = _github_next_url_from_link_header(response.headers.get("Link"))
                if not next_url:
                    break
        return names

    async def _paginate_repo_collaborator_users(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> List[Dict[str, Any]]:
        """All collaborator user records (``affiliation=all``), one page loop."""
        import logging

        logger = logging.getLogger(__name__)
        out: List[Dict[str, Any]] = []
        page = 1
        per_page = 100
        async with httpx.AsyncClient(timeout=60.0) as client:
            while True:
                response = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/collaborators",
                    headers=self._headers(token),
                    params={
                        "per_page": per_page,
                        "page": page,
                        "affiliation": "all",
                    },
                )
                if response.status_code == 404:
                    return []
                if response.status_code != 200:
                    logger.warning(
                        "collaborators %s/%s: %s",
                        owner,
                        repo,
                        response.status_code,
                    )
                    break
                batch = response.json()
                if not batch:
                    break
                for u in batch:
                    if isinstance(u, dict) and u.get("login"):
                        out.append(u)
                if len(batch) < per_page:
                    break
                page += 1
        return out

    async def _fetch_repo_team_maintainers(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> List[Dict[str, Any]]:
        """Teams with admin or maintain on the repository."""
        import logging

        logger = logging.getLogger(__name__)
        maintainers: List[Dict[str, Any]] = []
        per_page = 100
        tpage = 1
        async with httpx.AsyncClient(timeout=60.0) as client:
            while True:
                tresp = await client.get(
                    f"{self.BASE_URL}/repos/{owner}/{repo}/teams",
                    headers=self._headers(token),
                    params={"per_page": per_page, "page": tpage},
                )
                if tresp.status_code == 404:
                    break
                if tresp.status_code == 403:
                    logger.warning(
                        "repo teams %s/%s: %s (need repo or org access to list teams)",
                        owner,
                        repo,
                        tresp.status_code,
                    )
                    break
                if tresp.status_code != 200:
                    logger.warning(
                        "repo teams %s/%s: %s",
                        owner,
                        repo,
                        tresp.status_code,
                    )
                    break
                tbatch = tresp.json()
                if not tbatch:
                    break
                for t in tbatch:
                    if not isinstance(t, dict):
                        continue
                    perm_raw = (t.get("permission") or "").lower()
                    if perm_raw not in ("admin", "maintain"):
                        continue
                    is_team_admin = perm_raw == "admin"
                    is_team_maintain = perm_raw == "maintain"
                    slug = (t.get("slug") or "").strip()
                    if not slug:
                        continue
                    team_name = (t.get("name") or slug).strip()
                    maintainers.append({
                        "kind": "team",
                        "login": slug,
                        "name": team_name,
                        "id": t.get("id"),
                        "html_url": t.get("html_url"),
                        "role_name": "admin" if is_team_admin else "maintain",
                        "permissions": {
                            "admin": is_team_admin,
                            "maintain": is_team_maintain,
                            "push": False,
                        },
                    })
                if len(tbatch) < per_page:
                    break
                tpage += 1
        return maintainers

    async def list_security_maintainers_and_raw_collaborators(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Return (maintainers list, raw collaborator users) with one user pagination.

        Users include admin, maintain, and **security** repository roles. Raw users are used
        to merge committers and to derive write-access logins without a second collaborators pass.
        """
        raw_users = await self._paginate_repo_collaborator_users(owner, repo, token)
        user_maintainers: List[Dict[str, Any]] = []
        for u in raw_users:
            entry = collaborator_user_to_maintainer_dict(u)
            if entry:
                user_maintainers.append(entry)
        team_maintainers = await self._fetch_repo_team_maintainers(owner, repo, token)
        maintainers = user_maintainers + team_maintainers
        maintainers.sort(
            key=lambda m: (
                0 if (m.get("permissions") or {}).get("admin") else 1,
                0 if m.get("kind") == "user" else 1,
                (m.get("login") or "").lower(),
            )
        )
        return maintainers, raw_users

    async def list_repo_security_maintainers(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> List[Dict[str, Any]]:
        """Users (admin, maintain, security role) and teams (admin, maintain) for repo access metadata."""
        m, _ = await self.list_security_maintainers_and_raw_collaborators(owner, repo, token)
        return m

    async def list_repo_user_logins_with_write_access(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> List[str]:
        """Collaborator **users** with admin, maintain, or push (deduplicated, stable order).

        Used to match top contributors to real repo access. Wider than Security-tab
        admin/maintain-only lists so contributors with **push** still qualify for display.
        """
        users = await self._paginate_repo_collaborator_users(owner, repo, token)
        ordered: List[str] = []
        seen: set[str] = set()
        for u in users:
            perms = u.get("permissions") or {}
            if not (
                perms.get("admin")
                or perms.get("maintain")
                or perms.get("push")
            ):
                continue
            login = (u.get("login") or "").strip()
            if not login:
                continue
            key = login.lower()
            if key in seen:
                continue
            seen.add(key)
            ordered.append(login)
        return ordered

    async def _fetch_repo_stats_contributors(
        self,
        owner: str,
        repo: str,
        token: str,
    ) -> List[Dict[str, Any]]:
        """GET ``/repos/.../stats/contributors`` — same weekly series as *Insights → Contributors*.

        GitHub returns **202** while stats are computed; we retry with backoff until **200** or give up.
        """
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/stats/contributors"
        headers = self._headers(token)
        max_attempts = 6
        for attempt in range(max_attempts):
            async with httpx.AsyncClient(timeout=90.0) as client:
                response = await client.get(url, headers=headers)
            if response.status_code == 202:
                wait = min(2.0 + float(attempt) * 1.5, 10.0)
                logger.info(
                    "stats/contributors %s/%s: 202 (building); retry in %.1fs (%s/%s)",
                    owner,
                    repo,
                    wait,
                    attempt + 1,
                    max_attempts,
                )
                await asyncio.sleep(wait)
                continue
            if response.status_code == 404:
                return []
            if response.status_code != 200:
                logger.warning(
                    "stats/contributors %s/%s: %s %s",
                    owner,
                    repo,
                    response.status_code,
                    (response.text or "")[:200],
                )
                return []
            data = response.json()
            return data if isinstance(data, list) else []
        logger.warning(
            "stats/contributors %s/%s: gave up after %s attempts (still 202)",
            owner,
            repo,
            max_attempts,
        )
        return []

    def _contributor_lookback_cutoff(
        self, recent_months: int
    ) -> Tuple[datetime, int, str]:
        """UTC cutoff for ``recent_months`` (~31 days each), unix seconds, and RFC3339 ``since``."""
        days = max(1, int(recent_months) * 31)
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff_ts = int(cutoff.timestamp())
        since_iso = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        return cutoff, cutoff_ts, since_iso

    async def _rank_commit_authors_by_frequency_since(
        self,
        owner: str,
        repo: str,
        token: str,
        since_iso: str,
        limit: int,
    ) -> List[str]:
        """Rank authors by commit count via ``GET .../commits`` since ``since_iso``.

        Uses :func:`_github_login_from_commit_object` so squash/imported commits still count.
        """
        cap = max(1, min(int(limit), 100))
        tally: Dict[str, int] = {}
        canonical: Dict[str, str] = {}
        first_seen: List[str] = []
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/commits"
        headers = self._headers(token)
        max_pages = 40
        per_page = 100

        for page in range(1, max_pages + 1):
            async with httpx.AsyncClient(timeout=90.0) as client:
                response = await client.get(
                    url,
                    headers=headers,
                    params={
                        "since": since_iso,
                        "per_page": per_page,
                        "page": page,
                    },
                )
            if response.status_code == 404:
                break
            if response.status_code != 200:
                logger.warning(
                    "commits %s/%s (since=%s page=%s): %s %s",
                    owner,
                    repo,
                    since_iso,
                    page,
                    response.status_code,
                    (response.text or "")[:200],
                )
                break
            batch = response.json()
            if not isinstance(batch, list) or len(batch) == 0:
                break
            for commit in batch:
                if not isinstance(commit, dict):
                    continue
                login = _github_login_from_commit_object(commit)
                if not login:
                    continue
                lk = login.lower()
                if lk not in canonical:
                    canonical[lk] = login
                    first_seen.append(lk)
                tally[lk] = tally.get(lk, 0) + 1
            if len(batch) < per_page:
                break

        if not tally:
            return []

        sorted_lks = sorted(
            tally.keys(),
            key=lambda lk: (-tally[lk], first_seen.index(lk)),
        )
        out: List[str] = []
        for lk in sorted_lks:
            out.append(canonical[lk])
            if len(out) >= cap:
                break
        return out

    async def list_repo_all_time_contributor_logins(
        self,
        owner: str,
        repo: str,
        token: str,
        *,
        limit: int = 10,
    ) -> List[str]:
        """All-time contributors, most commits first.

        A stale repository has no recent commits, so this is who still counts as its owner.
        """
        return await self._list_repo_contributors_all_time(owner, repo, token, limit=limit)

    async def _list_repo_contributors_all_time(
        self,
        owner: str,
        repo: str,
        token: str,
        *,
        limit: int,
    ) -> List[str]:
        """``GET /repos/.../contributors`` — all-time totals, first page (used only as last resort)."""
        cap = max(1, min(int(limit), 100))
        ordered: List[str] = []
        async with httpx.AsyncClient(timeout=60.0) as client:
            response = await client.get(
                f"{self.BASE_URL}/repos/{owner}/{repo}/contributors",
                headers=self._headers(token),
                params={"per_page": cap, "page": 1},
            )
            if response.status_code == 404:
                return []
            if response.status_code != 200:
                logger.warning(
                    "contributors (all-time) %s/%s: %s %s",
                    owner,
                    repo,
                    response.status_code,
                    (response.text or "")[:200],
                )
                return []
            batch = response.json()
            if not isinstance(batch, list):
                return []
            for row in batch:
                if not isinstance(row, dict):
                    continue
                login = (row.get("login") or "").strip()
                if not login:
                    continue
                ordered.append(login)
                if len(ordered) >= cap:
                    break
        return ordered

    async def list_repo_top_contributor_logins(
        self,
        owner: str,
        repo: str,
        token: str,
        *,
        limit: int = 30,
        recent_months: int = 6,
    ) -> List[str]:
        """GitHub logins for maintainer **@mentions** (recent activity preferred).

        Order of attempt:

        1. **Commits** — ``GET .../commits?since=`` on the default branch, tally by
           ``author``/``committer`` login. Most reliable when stats are wrong or empty.
        2. **Stats** — ``GET .../stats/contributors`` weekly buckets in the lookback window.
        3. **All-time contributors** — ``GET .../contributors`` first page only if (1) and (2)
           yield nobody, so we do not leave ``maintainer_display_logins`` empty after a scan.
        """
        cap = max(1, min(int(limit), 100))
        _, cutoff_ts, since_iso = self._contributor_lookback_cutoff(recent_months)

        from_commits = await self._rank_commit_authors_by_frequency_since(
            owner, repo, token, since_iso, cap
        )
        if from_commits:
            return from_commits

        stats = await self._fetch_repo_stats_contributors(owner, repo, token)
        scored: List[Tuple[str, int]] = []
        for row in stats:
            if not isinstance(row, dict):
                continue
            author = row.get("author")
            if not isinstance(author, dict):
                continue
            login = (author.get("login") or "").strip()
            if not login:
                continue
            weeks = row.get("weeks")
            if not isinstance(weeks, list):
                continue
            commit_count = 0
            for wk in weeks:
                if not isinstance(wk, dict):
                    continue
                wk_ts = wk.get("w")
                if wk_ts is None:
                    continue
                try:
                    wk_i = int(wk_ts)
                except (TypeError, ValueError):
                    continue
                if wk_i > 10_000_000_000:
                    wk_i = wk_i // 1000
                if wk_i >= cutoff_ts:
                    try:
                        commit_count += int(wk.get("c") or 0)
                    except (TypeError, ValueError):
                        pass
            if commit_count > 0:
                scored.append((login, commit_count))

        scored.sort(key=lambda x: -x[1])
        out: List[str] = []
        seen: set[str] = set()
        for login, _ in scored:
            lk = login.lower()
            if lk in seen:
                continue
            seen.add(lk)
            out.append(login)
            if len(out) >= cap:
                return out

        if out:
            return out

        legacy = await self._list_repo_contributors_all_time(owner, repo, token, limit=cap)
        if legacy:
            logger.info(
                "contributors %s/%s: recent window empty; using all-time top %s as fallback",
                owner,
                repo,
                len(legacy),
            )
        return legacy
