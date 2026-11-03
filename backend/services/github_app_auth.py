"""GitHub App authentication service for generating installation access tokens.

This service handles the GitHub App authentication flow:
1. Generate a JWT signed with the App's private key
2. Use the JWT to request an installation access token
3. Cache tokens until they expire (1 hour default)

References:
- https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app
- https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
"""

import time
import logging
from typing import Optional, Dict, Any
from datetime import datetime, timedelta, timezone

import jwt
import httpx

from config import Settings

logger = logging.getLogger(__name__)


class GitHubAppAuthService:
    """Service for GitHub App authentication and token management."""

    # Cache installation tokens (they're valid for 1 hour)
    _token_cache: Dict[str, Dict[str, Any]] = {}

    def __init__(self, settings: Settings):
        self.settings = settings
        self.base_url = "https://api.github.com"

    def _generate_jwt(self) -> str:
        """Generate a JWT for GitHub App authentication.

        The JWT is used to authenticate as the GitHub App itself (not an installation).
        Valid for up to 10 minutes, we use 8 minutes to allow for clock drift.

        Returns:
            JWT token string

        Raises:
            ValueError: If GitHub App credentials are not configured
        """
        app_id = (self.settings.github_app_id or "").strip()
        private_key = (self.settings.github_app_private_key or "").strip()

        if not app_id:
            raise ValueError("GITHUB_APP_ID is not configured")
        if not private_key:
            raise ValueError("GITHUB_APP_PRIVATE_KEY is not configured")

        # Issued at time (60 seconds in the past to allow for clock drift)
        now = int(time.time())
        iat = now - 60

        # Expiration time (8 minutes from now, max is 10 minutes)
        exp = now + (8 * 60)

        payload = {
            "iat": iat,  # Issued at
            "exp": exp,  # Expires at
            "iss": app_id,  # Issuer (GitHub App ID)
        }

        try:
            # Sign with RS256 algorithm
            token = jwt.encode(payload, private_key, algorithm="RS256")
            return token
        except Exception as e:
            logger.error(f"❌ [GitHubApp] Failed to generate JWT: {e}")
            raise ValueError(f"Failed to generate GitHub App JWT: {e}")

    def installation_id_for_org(self, org: Optional[str] = None) -> Optional[str]:
        """Resolve the installation ID for a given org.

        A GitHub App has a separate installation ID per org. Looks up
        GITHUB_APP_INSTALLATION_IDS by org login (case-insensitive), falling back to the
        single GITHUB_APP_INSTALLATION_ID when the org is absent or not provided.

        Args:
            org: Org login (e.g. "acme"). Optional.

        Returns:
            Installation ID as string, or None if none is configured.
        """
        ids = getattr(self.settings, "github_app_installation_ids", None) or {}
        if org:
            mapped = ids.get(org.strip().lower())
            if mapped:
                return str(mapped).strip()
        single = (self.settings.github_app_installation_id or "").strip()
        return single or None

    async def get_installation_access_token(
        self,
        installation_id: Optional[str] = None,
        force_refresh: bool = False,
    ) -> str:
        """Get an installation access token for the GitHub App.

        Installation access tokens are valid for 1 hour and are cached.
        The token can be used to make API requests on behalf of the installation.

        Args:
            installation_id: Optional installation ID. If not provided, uses the
                configured GITHUB_APP_INSTALLATION_ID.
            force_refresh: If True, bypass cache and fetch a new token

        Returns:
            Installation access token

        Raises:
            ValueError: If configuration is missing
            httpx.HTTPError: If API request fails
        """
        # Use configured installation ID if not provided
        inst_id = installation_id or (self.settings.github_app_installation_id or "").strip()
        if not inst_id:
            raise ValueError("GITHUB_APP_INSTALLATION_ID is not configured")

        # Check cache (tokens are valid for 1 hour, we refresh 5 minutes early)
        cache_key = f"installation_{inst_id}"
        if not force_refresh and cache_key in self._token_cache:
            cached = self._token_cache[cache_key]
            expires_at = cached.get("expires_at", 0)
            # Refresh 5 minutes before expiry
            if time.time() < (expires_at - 300):
                logger.debug(
                    f"🔑 [GitHubApp] Using cached token for installation {inst_id}"
                )
                return cached["token"]

        # Generate JWT for app authentication
        try:
            jwt_token = self._generate_jwt()
        except ValueError as e:
            logger.error(f"❌ [GitHubApp] JWT generation failed: {e}")
            raise

        # Request installation access token
        url = f"{self.base_url}/app/installations/{inst_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(url, headers=headers)

                if response.status_code != 201:
                    error_text = response.text
                    try:
                        error_data = response.json()
                        error_message = error_data.get("message", error_text)
                    except Exception:
                        error_message = error_text

                    logger.error(
                        f"❌ [GitHubApp] Failed to get installation token: "
                        f"status={response.status_code} error={error_message}"
                    )
                    raise ValueError(
                        f"Failed to get GitHub App installation token: {error_message}"
                    )

                data = response.json()
                token = data.get("token")
                expires_at_str = data.get("expires_at")

                if not token:
                    raise ValueError("No token in GitHub App response")

                # Parse expiration time
                expires_at = time.time() + 3600  # Default 1 hour
                if expires_at_str:
                    try:
                        expires_dt = datetime.fromisoformat(
                            expires_at_str.replace("Z", "+00:00")
                        )
                        expires_at = expires_dt.timestamp()
                    except Exception:
                        pass

                # Cache the token
                self._token_cache[cache_key] = {
                    "token": token,
                    "expires_at": expires_at,
                }

                logger.info(
                    f"✅ [GitHubApp] Generated new installation token for {inst_id} "
                    f"(expires at {datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat()})"
                )
                return token

        except httpx.HTTPError as e:
            logger.error(f"❌ [GitHubApp] HTTP error getting installation token: {e}")
            raise

    async def get_installation_id_for_repo(
        self,
        owner: str,
        repo: str,
    ) -> Optional[str]:
        """Get the installation ID for a specific repository.

        This is useful when the app is installed on multiple organizations
        and you need to find which installation has access to a specific repo.

        Args:
            owner: Repository owner (org or user)
            repo: Repository name

        Returns:
            Installation ID as string, or None if not found

        Raises:
            ValueError: If GitHub App credentials are not configured
        """
        try:
            jwt_token = self._generate_jwt()
        except ValueError as e:
            logger.error(f"❌ [GitHubApp] JWT generation failed: {e}")
            raise

        url = f"{self.base_url}/repos/{owner}/{repo}/installation"
        headers = {
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(url, headers=headers)

                if response.status_code == 200:
                    data = response.json()
                    installation_id = data.get("id")
                    if installation_id:
                        logger.info(
                            f"✅ [GitHubApp] Found installation {installation_id} for {owner}/{repo}"
                        )
                        return str(installation_id)

                elif response.status_code == 404:
                    logger.warning(
                        f"⚠️ [GitHubApp] No installation found for {owner}/{repo}"
                    )
                    return None

                else:
                    logger.error(
                        f"❌ [GitHubApp] Failed to get installation for {owner}/{repo}: "
                        f"status={response.status_code}"
                    )
                    return None

        except httpx.HTTPError as e:
            logger.error(
                f"❌ [GitHubApp] HTTP error getting installation for {owner}/{repo}: {e}"
            )
            return None

    def clear_token_cache(self) -> None:
        """Clear the cached installation tokens.

        Useful for testing or when tokens need to be regenerated immediately.
        """
        self._token_cache.clear()
        logger.info("🔄 [GitHubApp] Token cache cleared")

    def is_github_app_configured(self) -> bool:
        """Check if GitHub App credentials are configured.

        Returns:
            True if app_id, private_key, and installation_id are all set
        """
        return bool(
            (self.settings.github_app_id or "").strip()
            and (self.settings.github_app_private_key or "").strip()
            and (self.settings.github_app_installation_id or "").strip()
        )
