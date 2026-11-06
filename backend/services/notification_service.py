"""Notification service for Slack messaging."""

import asyncio
import hashlib
import os
import random
import re
from typing import List, Dict, Any, Optional, Tuple
from urllib.parse import quote_plus
from datetime import datetime
import httpx
import logging

from config import Settings
from models import repositories_store, users_store
from services.maintainer_slack_mentions import slack_maintainer_mentions_for_repo

logger = logging.getLogger(__name__)

# Slack Web API: bound connect/read; transient failures retried in _chat_post_message.
def _slack_escape(text: Any) -> str:
    """Escape &, <, > so repository-authored text cannot form Slack links or @-mentions."""
    return str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_SLACK_HTTP_TIMEOUT = httpx.Timeout(25.0, connect=10.0)
_SLACK_POST_MAX_ATTEMPTS = 3


def _slack_post_error_is_probably_transient(err: str, exc: Optional[BaseException] = None) -> bool:
    """True for timeouts / connection issues — not for Slack API JSON errors like not_in_channel."""
    if exc is not None and isinstance(
        exc,
        (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError, httpx.NetworkError),
    ):
        return True
    e = (err or "").lower()
    if not e.strip():
        return True
    return any(
        t in e
        for t in (
            "timeout",
            "timed out",
            "connect",
            "connection",
            "unreachable",
            "tls",
            "ssl",
            "network",
            "read",
        )
    )

# users.list: avoid treating transient rate limits as "end of pagination"
_SLACK_USERS_LIST_MAX_ATTEMPTS = 20
# Slack tiers users.list; ~0.4s/page still tripped 429 on large workspaces — pace more conservatively.
_SLACK_USERS_LIST_PAGE_GAP_SEC = 1.0


class SlackUsersListError(RuntimeError):
    """Slack users.list failed after retries or returned a non-recoverable error."""


class NotificationService:
    """Service for sending notifications via Slack."""
    
    SLACK_API_URL = "https://slack.com/api"
    
    def __init__(self, settings: Settings):
        self.settings = settings
        # Coalesce concurrent full-roster fetches (same token) — e.g. React Strict Mode double mount or two tabs.
        self._slack_full_roster_lock = asyncio.Lock()
        self._slack_full_roster_tasks: Dict[str, asyncio.Task] = {}

    def _resolve_slack_bot_token(self) -> Tuple[Optional[str], Optional[str]]:
        """Return (token, error) for workspace bot token only — no user / GCS decryption.

        Order: ``os.environ["SLACK_BOT_TOKEN"]`` (runtime, e.g. injected by a secret manager), then
        :attr:`Settings.slack_bot_token` (pydantic / .env). Reading ``os.environ`` first avoids missing
        tokens when only the process environment is set (not the .env file).

        If ``SLACK_BOT_TOKEN`` is set to a **non-empty** value that is not ``xoxb-...``, returns
        ``(None, "invalid_format")`` so we do not fall back to decrypting stored user tokens.
        """
        env_raw = os.environ.get("SLACK_BOT_TOKEN")
        settings_raw = self.settings.slack_bot_token or ""

        def norm(x: str) -> str:
            return (x or "").strip().strip('"').strip("'")

        env_t = norm(env_raw) if env_raw is not None else ""
        set_t = norm(settings_raw)

        for t in (env_t, set_t):
            if t.startswith("xoxb-"):
                return t, None

        if env_raw is not None and env_t:
            logger.warning(
                "SLACK_BOT_TOKEN is set but is not a Bot User OAuth Token (expected prefix xoxb-)"
            )
            return None, "invalid_format"

        return None, None

    async def _get_valid_slack_token(self, user: dict) -> Tuple[Optional[str], Optional[str]]:
        """Get a valid Slack token for a user, handling decryption.
        
        Returns (token, error_reason). token is set if valid; otherwise error_reason
        is one of: "missing", "decryption_failed", "invalid_format".
        
        **Always** prefers ``SLACK_BOT_TOKEN`` / :attr:`Settings.slack_bot_token` (plain ``xoxb-...``)
        over decrypting per-user ``slack_access_token`` from storage (avoids ENCRYPTION_KEY / GCS mismatches).

        Set env ``SLACK_ONLY_SERVER_BOT_TOKEN=1`` to **never** use per-user OAuth tokens (server bot only).

        Bot tokens (xoxb-*) don't expire unless revoked.
        """
        server_bot, bot_err = self._resolve_slack_bot_token()
        if server_bot:
            return server_bot, None
        if bot_err == "invalid_format":
            return None, "invalid_format"

        only_server = os.environ.get("SLACK_ONLY_SERVER_BOT_TOKEN", "").lower() in (
            "1",
            "true",
            "yes",
        )
        if only_server:
            logger.warning(
                "SLACK_ONLY_SERVER_BOT_TOKEN is set but SLACK_BOT_TOKEN is missing or invalid"
            )
            return None, "missing"

        if not user or not user.get("slack_user_id") or not user.get("slack_access_token"):
            return None, "missing"

        from services.auth_service import AuthService
        auth_service = AuthService(self.settings)

        try:
            slack_token = auth_service.decrypt_token(user["slack_access_token"])
            if slack_token and slack_token.startswith("xoxb-"):
                return slack_token, None
            logger.warning("Decrypted token doesn't look valid for user %s", user.get("id"))
            return None, "invalid_format"
        except Exception as e:
            logger.warning(
                "Failed to decrypt Slack token for user %s: %s",
                user.get("id"),
                e,
            )
            return None, "decryption_failed"
    
    async def send_dm(
        self,
        user_id: str,
        message: str,
        blocks: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """Send a direct message to a user via Slack.
        
        Uses bot token which doesn't expire unless revoked.
        """
        user = users_store.get_by_id(user_id)
        
        slack_token, _ = await self._get_valid_slack_token(user)
        if not slack_token:
            logger.error(f"Failed to get valid Slack token for user {user_id}")
            return False
        
        try:
            payload = {
                "channel": user["slack_user_id"],
                "text": message,
            }
            if blocks:
                payload["blocks"] = blocks
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                
                data = response.json()
                if not data.get("ok", False):
                    error = data.get("error", "unknown")
                    logger.error(f"Slack API error in send_dm: {error}. User ID: {user_id}")
                    # If token is invalid, log it but don't try to refresh (bot tokens don't refresh)
                    # The token might have been revoked, requiring user to reconnect
                    return False
                
                return True
                
        except Exception as e:
            logger.error(f"Failed to send Slack DM: {e}")
            return False
    
    async def send_fix_notification(
        self,
        user_id: str,
        issue_title: str,
        repo_name: str,
        issue_url: str,
        fix_details: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Send a Slack notification about an AI-generated fix."""
        issue_title = _slack_escape(issue_title)
        user = users_store.get_by_id(user_id)
        
        if not user or not user.get("slack_user_id") or not user.get("slack_access_token"):
            return False
        
        # Build GitHub repository URL
        github_repo_url = f"https://github.com/{repo_name}"
        
        # Determine if this is an error notification
        is_error = fix_details and "error" in fix_details
        
        # Build blocks
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "AI Generated Fix" if not is_error else "AI Fix Generation Failed",
                },
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f":github_logo: <{github_repo_url}|{repo_name}>",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Issue*\n```\n{issue_title}\n```",
                },
            },
        ]
        
        # Add error message if this is an error notification
        if fix_details and "error" in fix_details:
            error_message = _slack_escape(fix_details["error"])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Error:*\n```{error_message}```",
                },
            })
        
        blocks.append({
            "type": "divider",
        })
        
        # Add button to view fix
        blocks.append({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": "View & Review Fix" if not (fix_details and "error" in fix_details) else "View Issue",
                    },
                    "url": issue_url,
                    "style": "primary",
                },
            ],
        })
        
        # Get valid token using helper method
        slack_token, _ = await self._get_valid_slack_token(user)
        if not slack_token:
            return False
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "channel": user["slack_user_id"],
                        "text": f"AI fix generated for issue: {issue_title}",
                        "blocks": blocks,
                    },
                )
                
                data = response.json()
                if not data.get("ok", False):
                    error = data.get("error", "unknown")
                    logger.error(f"Slack API error in send_fix_notification: {error}. User ID: {user_id}")
                    return False
                
                return True
                
        except Exception as e:
            logger.error(f"Failed to send fix notification: {e}")
            return False
    
    async def send_issue_notification(
        self,
        user_id: str,
        repo_name: str,
        issues: List[Dict[str, Any]],
        app_url: str,
        github_username: str = None,
        slack_username: str = None,
        frequency: str = "weekly",
        last_scan_at: Optional[str] = None,
        repository_id: Optional[str] = None,
    ) -> bool:
        """Send a Slack notification about security issues."""
        user = users_store.get_by_id(user_id)
        
        if not user or not user.get("slack_user_id") or not user.get("slack_access_token"):
            return False
        
        # Use provided usernames or fall back to user data
        github_username = github_username or user.get("github_username", "")
        slack_username = slack_username or user.get("slack_username")
        
        maintainer_mentions = ""
        if repository_id:
            repo_row = repositories_store.get_by_id(repository_id)
            if repo_row:
                maintainer_mentions = slack_maintainer_mentions_for_repo(repo_row)

        # Build message blocks
        blocks = self._build_issue_message_blocks(
            repo_name,
            issues,
            app_url,
            github_username,
            slack_username,
            frequency,
            last_scan_at,
            repository_id,
            maintainer_mentions=maintainer_mentions,
        )
        
        # Get valid token using helper method
        slack_token, _ = await self._get_valid_slack_token(user)
        if not slack_token:
            return False
        
        try:
            # Build plain text summary for fallback
            severity_counts = {
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            }
            for issue in issues:
                # Normalize severity - ensure it's lowercase and handle variations
                severity_raw = issue.get("severity", "medium")
                severity = str(severity_raw).lower().strip()
                
                # Map common variations to standard severity levels
                severity_map = {
                    "urgent": "critical",
                    "crit": "critical",
                    "c": "critical",
                }
                severity = severity_map.get(severity, severity)
                
                if severity in severity_counts:
                    severity_counts[severity] += 1
                # Debug: Log if severity doesn't match expected values
                elif severity not in ["low", "medium", "high", "critical"]:
                    print(f"⚠️ [NotificationService] Unknown severity '{severity}' for issue {issue.get('id', 'unknown')} in fallback text, defaulting to medium")
                    severity_counts["medium"] += 1
            
            # Build severity summary in priority order: Critical, High, Medium, Low
            # This ensures critical issues are always shown first
            severity_parts = []
            if severity_counts["critical"] > 0:
                severity_parts.append(f"Urgent: {severity_counts['critical']}")
            if severity_counts["high"] > 0:
                severity_parts.append(f"High: {severity_counts['high']}")
            if severity_counts["medium"] > 0:
                severity_parts.append(f"Medium: {severity_counts['medium']}")
            if severity_counts["low"] > 0:
                severity_parts.append(f"Low: {severity_counts['low']}")
            
            severity_summary = ", ".join(severity_parts) if severity_parts else "No issues"
            fallback_lines = []
            if maintainer_mentions.strip():
                fallback_lines.append(maintainer_mentions.strip())
            fallback_lines.append(f"Repo: {repo_name}")
            fallback_lines.append(severity_summary)
            fallback_text = "\n".join(fallback_lines)

            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "channel": user["slack_user_id"],
                        "text": fallback_text,
                        "blocks": blocks,
                    },
                )
                
                data = response.json()
                return data.get("ok", False)
                
        except Exception as e:
            print(f"Failed to send Slack notification: {e}")
            return False
    
    async def send_nudge_message(
        self,
        user_id: str,
        app_url: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Send a nudge message to a user encouraging them to subscribe to repositories.
        
        Returns:
            tuple[bool, str]: (success, error_message)
        """
        user = users_store.get_by_id(user_id)
        
        if not user or not user.get("slack_user_id") or not user.get("slack_access_token"):
            return False, "User not found or Slack not connected"
        
        # Get valid token using helper method
        slack_token, token_error = await self._get_valid_slack_token(user)
        if not slack_token:
            if token_error == "decryption_failed":
                return False, (
                    "Slack token could not be decrypted. "
                    "If this backend is running locally against production data, set ENCRYPTION_KEY to the production value (see docs/CONFIGURATION.md). "
                    "Otherwise the user may need to reconnect Slack in Settings."
                )
            if token_error == "invalid_format":
                return False, "Slack token is invalid or corrupted. Ask the user to reconnect Slack in Settings."
            return False, "Failed to get valid Slack token"
        
        base_url = (app_url or self.settings.frontend_url).rstrip("/")
        repos_url = f"{base_url}/app/repos"
        
        blocks = [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "Ready to subscribe to your repositories and fix the security issues?",
                },
            },
            {
                "type": "divider",
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "Add Repository",
                        },
                        "url": repos_url,
                        "style": "primary",
                    },
                ],
            },
        ]
        
        try:
            # Use the exact same approach as send_issue_notification (which works in cron)
            # Bot token can send DMs directly to user ID
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "channel": user["slack_user_id"],
                        "text": "Ready to subscribe to your repositories and fix the security issues?",
                        "blocks": blocks,
                    },
                )
                
                # Check HTTP status
                if response.status_code != 200:
                    error_msg = f"HTTP {response.status_code} - {response.text}"
                    logger.error(f"Failed to send nudge message: {error_msg}")
                    return False, error_msg
                
                data = response.json()
                if not data.get("ok", False):
                    error = data.get("error", "unknown error")
                    # Log full response for debugging
                    logger.error(f"Slack API error for nudge: {error}. User ID: {user_id}, Slack User ID: {user.get('slack_user_id')}, Full response: {data}")
                    
                    # Include full error details in response for debugging
                    error_details = {
                        "error": error,
                        "slack_user_id": user.get("slack_user_id"),
                        "full_response": data,
                    }
                    
                    # Provide helpful error messages for common issues
                    if error == "invalid_auth":
                        error_msg = f"Slack authentication failed (error: {error}). Full details: {error_details}. Please check if cron notifications are working for this user."
                    elif error == "token_revoked":
                        error_msg = f"Slack token was revoked. Details: {error_details}"
                    elif error == "account_inactive":
                        error_msg = f"Slack account is inactive. Details: {error_details}"
                    elif error == "channel_not_found":
                        error_msg = f"Slack channel/user not found. Slack User ID: {user.get('slack_user_id')}. Details: {error_details}"
                    else:
                        error_msg = f"Slack API error: {error}. Full details: {error_details}"
                    return False, error_msg
                
                logger.info(f"Successfully sent nudge message to user {user_id}")
                return True, ""
                
        except Exception as e:
            import traceback
            error_msg = f"Exception: {str(e)}"
            logger.error(f"Failed to send nudge message: {error_msg}")
            logger.error(traceback.format_exc())
            return False, error_msg
    
    async def lookup_slack_user_id_by_username(self, slack_token: str, username: str) -> Optional[str]:
        """Resolve a Slack username (handle or display name) to a Slack user ID via users.list.
        
        Requires token with users:read. Matches against name (handle), display_name, and real_name.
        """
        if not username or not slack_token:
            return None
        search = username.strip().lstrip("@").lower()
        if not search:
            return None
        cursor = None
        async with httpx.AsyncClient() as client:
            while True:
                params = {"limit": 200}
                if cursor:
                    params["cursor"] = cursor
                response = await client.get(
                    f"{self.SLACK_API_URL}/users.list",
                    headers={"Authorization": f"Bearer {slack_token}"},
                    params=params,
                )
                if response.status_code != 200:
                    logger.warning(f"users.list HTTP {response.status_code}: {response.text}")
                    return None
                data = response.json()
                if not data.get("ok", False):
                    logger.warning(f"users.list not ok: {data.get('error')}")
                    return None
                members = data.get("members") or []
                for m in members:
                    if m.get("deleted") or m.get("is_bot") or m.get("is_app_user"):
                        continue
                    uid = m.get("id")
                    name = (m.get("name") or "").lower()
                    profile = m.get("profile") or {}
                    display = (profile.get("display_name") or "").lower()
                    real = (profile.get("real_name") or "").lower()
                    if name == search or display == search or real == search:
                        return uid
                    if search in name or search in display or search in real:
                        return uid
                cursor = (data.get("response_metadata") or {}).get("next_cursor")
                if not cursor:
                    break
        return None

    async def lookup_slack_user_by_email(
        self, slack_token: str, email: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Resolve a Slack member from the email on their Slack profile.

        Returns ``(user, None)`` on a hit, ``(None, None)`` when Slack has no such member,
        and ``(None, error)`` for ``missing_scope`` or another API failure. The bot token
        needs ``users:read.email``.
        """
        address = (email or "").strip()
        if not slack_token or not address:
            return None, None
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(
                f"{self.SLACK_API_URL}/users.lookupByEmail",
                headers={"Authorization": f"Bearer {slack_token}"},
                params={"email": address},
            )
        try:
            data = response.json()
        except Exception:
            return None, "invalid_response"
        if data.get("ok") and isinstance(data.get("user"), dict):
            user = data["user"]
            profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
            return {
                "id": user.get("id") or "",
                "name": user.get("name") or "",
                "real_name": profile.get("real_name") or user.get("real_name") or "",
                "display_name": profile.get("display_name") or "",
                "profile_image": profile.get("image_72") or profile.get("image_48") or "",
            }, None
        error = str(data.get("error") or "lookup_failed")
        if error == "users_not_found":
            return None, None
        return None, error

    def _slack_users_list_retry_delay_sec(
        self,
        attempt: int,
        *,
        response: Optional[httpx.Response] = None,
        retry_after_json: Optional[float] = None,
    ) -> float:
        """Compute backoff delay; prefer Slack Retry-After / retry_after when present."""
        if retry_after_json is not None:
            base = float(retry_after_json)
        elif response is not None:
            ra = response.headers.get("Retry-After")
            try:
                base = float(ra) if ra else 1.0 * (2 ** min(attempt, 8))
            except ValueError:
                base = 1.0 * (2 ** min(attempt, 8))
        else:
            base = 1.0 * (2 ** min(attempt, 8))
        return min(120.0, base) + random.uniform(0, 0.35)

    async def fetch_slack_users_page(
        self, slack_token: str, limit: int = 100, cursor: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """Fetch one page of Slack users (for on-demand pagination).

        Retries on HTTP 429 / 5xx and Slack ``ratelimited`` so callers never see a false
        "end of list" (``[], None``) from transient limits. Raises :class:`SlackUsersListError`
        if the roster cannot be read after retries or on non-retryable API errors.
        """
        if not slack_token:
            return [], None
        params = {"limit": min(limit, 200)}
        if cursor:
            params["cursor"] = cursor

        url = f"{self.SLACK_API_URL}/users.list"
        headers = {"Authorization": f"Bearer {slack_token}"}

        for attempt in range(_SLACK_USERS_LIST_MAX_ATTEMPTS):
            async with httpx.AsyncClient(timeout=httpx.Timeout(90.0)) as client:
                response = await client.get(url, headers=headers, params=params)

            # Retry transient HTTP conditions
            if response.status_code == 429:
                delay = self._slack_users_list_retry_delay_sec(
                    attempt, response=response
                )
                logger.warning(
                    "users.list HTTP 429 (attempt %s/%s), retry in %.1fs",
                    attempt + 1,
                    _SLACK_USERS_LIST_MAX_ATTEMPTS,
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            if response.status_code >= 500:
                delay = self._slack_users_list_retry_delay_sec(attempt)
                logger.warning(
                    "users.list HTTP %s (attempt %s/%s), retry in %.1fs",
                    response.status_code,
                    attempt + 1,
                    _SLACK_USERS_LIST_MAX_ATTEMPTS,
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            if response.status_code != 200:
                logger.warning(
                    "users.list HTTP %s: %s", response.status_code, response.text[:500]
                )
                raise SlackUsersListError(
                    f"users.list HTTP {response.status_code}"
                )

            try:
                data = response.json()
            except ValueError as e:
                raise SlackUsersListError("users.list: invalid JSON response") from e

            if data.get("ok", False):
                result = []
                members = data.get("members") or []
                for m in members:
                    if m.get("deleted") or m.get("is_bot") or m.get("is_app_user"):
                        continue
                    profile = m.get("profile") or {}
                    image_url = (
                        profile.get("image_72")
                        or profile.get("image_48")
                        or profile.get("image_32")
                        or profile.get("image_24")
                        or ""
                    )
                    result.append({
                        "id": m.get("id"),
                        "name": m.get("name") or "",
                        "real_name": profile.get("real_name") or "",
                        "display_name": profile.get("display_name") or "",
                        "profile_image": image_url,
                    })
                meta = data.get("response_metadata") or {}
                raw_cursor = meta.get("next_cursor")
                next_cursor = raw_cursor if raw_cursor and isinstance(raw_cursor, str) else None
                return result, next_cursor

            err = (data.get("error") or "").strip()
            retry_after_raw = data.get("retry_after")
            try:
                retry_after_json = (
                    float(retry_after_raw) if retry_after_raw is not None else None
                )
            except (TypeError, ValueError):
                retry_after_json = None

            if err in ("ratelimited", "service_unavailable", "internal_error"):
                delay = self._slack_users_list_retry_delay_sec(
                    attempt, retry_after_json=retry_after_json
                )
                logger.warning(
                    "users.list error=%s (attempt %s/%s), retry in %.1fs",
                    err,
                    attempt + 1,
                    _SLACK_USERS_LIST_MAX_ATTEMPTS,
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            logger.warning("users.list not ok: %s", err)
            raise SlackUsersListError(f"users.list error: {err}")

        raise SlackUsersListError(
            "users.list: exhausted retries (rate limited or server errors)"
        )

    @staticmethod
    def _slack_roster_cache_key(slack_token: str) -> str:
        return hashlib.sha256(slack_token.encode("utf-8")).hexdigest()[:32]

    async def _list_slack_workspace_users_impl(self, slack_token: str) -> List[Dict[str, Any]]:
        """Single full users.list pagination (all pages)."""
        result: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        page_idx = 0
        while True:
            if page_idx > 0:
                await asyncio.sleep(_SLACK_USERS_LIST_PAGE_GAP_SEC)
            page, cursor = await self.fetch_slack_users_page(
                slack_token, limit=200, cursor=cursor
            )
            page_idx += 1
            result.extend(page)
            if not cursor:
                break
        logger.info("list_slack_workspace_users: fetched %s users", len(result))
        return result

    async def list_slack_workspace_users(self, slack_token: str) -> List[Dict[str, Any]]:
        """List all non-bot, non-deleted users (fetches all pages).

        Concurrent calls with the same token share one in-flight pagination so we do not
        duplicate Slack API traffic (e.g. duplicate React effects or multiple admin endpoints).
        """
        if not slack_token:
            return []
        key = self._slack_roster_cache_key(slack_token)
        async with self._slack_full_roster_lock:
            existing = self._slack_full_roster_tasks.get(key)
            if existing is not None and not existing.done():
                task = existing
            else:
                task = asyncio.create_task(
                    self._list_slack_workspace_users_impl(slack_token)
                )
                self._slack_full_roster_tasks[key] = task
        try:
            return await task
        finally:
            async with self._slack_full_roster_lock:
                if self._slack_full_roster_tasks.get(key) is task and task.done():
                    del self._slack_full_roster_tasks[key]
    
    async def send_nudge_to_slack_user_id(
        self, slack_token: str, slack_user_id: str, app_url: str
    ) -> Tuple[bool, str]:
        """Send the nudge message to a Slack user by ID (e.g. after lookup by username).
        
        Message targets users who haven't connected Slack yet: invites them to connect
        Slack and add repositories.
        """
        base = app_url.rstrip("/")
        settings_url = f"{base}/app/settings"
        repos_url = f"{base}/app/repos"
        text = (
            "Get security alerts in Slack and fix issues in your repos. "
            "Connect Slack in the app, then add your repositories."
        )
        blocks = [
            {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            {"type": "divider"},
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Connect Slack"},
                        "url": settings_url,
                        "style": "primary",
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Add repositories"},
                        "url": repos_url,
                    },
                ],
            },
        ]
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "channel": slack_user_id,
                        "text": text,
                        "blocks": blocks,
                    },
                )
                if response.status_code != 200:
                    return False, f"HTTP {response.status_code}: {response.text}"
                data = response.json()
                if not data.get("ok", False):
                    return False, data.get("error", "unknown error")
                return True, ""
        except Exception as e:
            logger.exception("send_nudge_to_slack_user_id failed")
            return False, str(e)

    @staticmethod
    def normalize_slack_chat_channel(channel_or_id: str) -> str:
        """Turn plain channel name or ID into chat.postMessage ``channel`` value."""
        s = (channel_or_id or "").strip()
        if not s:
            return ""
        if s.startswith("#"):
            return s
        # Channel (C…), private channel / MPIM (G…), DM (D…)
        if re.match(r"^[CGD][A-Z0-9]{8,}$", s, re.IGNORECASE):
            return s
        return f"#{s.lstrip('#')}"

    @staticmethod
    def channel_name_from_config_value(channel_or_id: str) -> str:
        """Lowercase channel name without ``#`` for lookups (empty if value is an ID)."""
        s = (channel_or_id or "").strip().lstrip("#")
        if not s:
            return ""
        if re.match(r"^[CGD][A-Z0-9]{8,}$", s, re.IGNORECASE):
            return ""
        return s.lower()

    async def slack_auth_test(self, slack_token: str) -> Tuple[Optional[Dict[str, Any]], str]:
        """Call ``auth.test``; returns (payload dict or None, error string)."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/auth.test",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={},
                    timeout=15.0,
                )
                if response.status_code != 200:
                    return None, f"HTTP {response.status_code}: {response.text[:200]}"
                data = response.json()
                if not data.get("ok"):
                    return None, data.get("error", "unknown_error")
                out = {
                    k: data.get(k)
                    for k in (
                        "team",
                        "team_id",
                        "url",
                        "user",
                        "user_id",
                    )
                }
                return out, ""
        except Exception as e:
            logger.exception("slack_auth_test failed")
            return None, str(e)

    async def resolve_broadcast_channel_id_by_name(
        self, slack_token: str, name_without_hash: str
    ) -> Tuple[Optional[str], str]:
        """Resolve a channel **name** to ID via ``conversations.list`` (public + private the bot can see).

        Requires bot scopes ``channels:read`` and, for private channels, ``groups:read``.
        """
        want = (name_without_hash or "").strip().lower()
        if not want:
            return None, "empty_channel_name"
        cursor: Optional[str] = None
        try:
            async with httpx.AsyncClient() as client:
                for _ in range(60):
                    params: Dict[str, Any] = {
                        "types": "public_channel,private_channel",
                        "limit": 200,
                    }
                    if cursor:
                        params["cursor"] = cursor
                    response = await client.get(
                        f"{self.SLACK_API_URL}/conversations.list",
                        headers={
                            "Authorization": f"Bearer {slack_token}",
                        },
                        params=params,
                        timeout=30.0,
                    )
                    if response.status_code != 200:
                        return None, f"HTTP {response.status_code}: {response.text[:200]}"
                    data = response.json()
                    if not data.get("ok"):
                        return None, data.get("error", "conversations_list_failed")
                    for ch in data.get("channels") or []:
                        if (ch.get("name") or "").lower() == want:
                            cid = ch.get("id")
                            if cid:
                                return str(cid), ""
                    cursor = (data.get("response_metadata") or {}).get("next_cursor")
                    if not cursor:
                        break
            return None, "channel_name_not_found_in_list"
        except Exception as e:
            logger.exception("resolve_broadcast_channel_id_by_name failed")
            return None, str(e)

    async def list_slack_conversations_for_admin(
        self, slack_token: str
    ) -> Tuple[List[Dict[str, Any]], str]:
        """List channels for admin pickers via ``conversations.list`` (paginated).

        Uses public + private channels the bot can access. Requires ``channels:read`` and
        ``groups:read`` for private channels. For DM or other IDs, admins can paste the
        conversation ID in the UI.

        Each item: ``id``, ``name``, ``label`` (``#name``), ``is_private``, ``is_im`` (always False here).
        """
        out: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        try:
            async with httpx.AsyncClient() as client:
                for _ in range(80):
                    params: Dict[str, Any] = {
                        "types": "public_channel,private_channel",
                        "limit": 200,
                        "exclude_archived": "true",
                    }
                    if cursor:
                        params["cursor"] = cursor
                    response = await client.get(
                        f"{self.SLACK_API_URL}/conversations.list",
                        headers={
                            "Authorization": f"Bearer {slack_token}",
                        },
                        params=params,
                        timeout=30.0,
                    )
                    if response.status_code != 200:
                        return [], f"HTTP {response.status_code}: {response.text[:200]}"
                    data = response.json()
                    if not data.get("ok"):
                        return [], str(data.get("error", "conversations_list_failed"))
                    for ch in data.get("channels") or []:
                        if ch.get("is_archived"):
                            continue
                        cid = ch.get("id")
                        if not cid:
                            continue
                        name = (ch.get("name") or "").strip()
                        label = f"#{name}" if name else str(cid)
                        out.append(
                            {
                                "id": str(cid),
                                "name": name,
                                "label": label,
                                "is_private": bool(ch.get("is_private")),
                                "is_im": False,
                            }
                        )
                    cursor = (data.get("response_metadata") or {}).get("next_cursor")
                    if not cursor:
                        break
            out.sort(key=lambda x: (x.get("label") or "").lower())
            return out, ""
        except Exception as e:
            logger.exception("list_slack_conversations_for_admin failed")
            return [], str(e)

    async def _chat_post_message(
        self,
        slack_token: str,
        channel: str,
        text: str,
        blocks: Optional[List[Dict[str, Any]]] = None,
        thread_ts: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[str], Optional[str]]:
        """chat.postMessage with optional Block Kit ``blocks`` (``text`` is required fallback).

        Pass ``thread_ts`` to post a reply in a thread (mentions stay in the thread).

        Returns (ok, error, message_ts, channel_id) for digest (initial post or metadata).
        """
        last_exc: Optional[BaseException] = None
        for attempt in range(_SLACK_POST_MAX_ATTEMPTS):
            try:
                async with httpx.AsyncClient(timeout=_SLACK_HTTP_TIMEOUT) as client:
                    payload: Dict[str, Any] = {"channel": channel, "text": text}
                    if blocks:
                        payload["blocks"] = blocks
                    if thread_ts:
                        payload["thread_ts"] = thread_ts
                    response = await client.post(
                        f"{self.SLACK_API_URL}/chat.postMessage",
                        headers={
                            "Authorization": f"Bearer {slack_token}",
                            "Content-Type": "application/json",
                        },
                        json=payload,
                    )
                    if response.status_code != 200:
                        return False, f"HTTP {response.status_code}: {response.text}", None, None
                    data = response.json()
                    if not data.get("ok", False):
                        return False, data.get("error", "unknown error"), None, None
                    ts = data.get("ts")
                    if not ts and isinstance(data.get("message"), dict):
                        ts = data["message"].get("ts")
                    ch = data.get("channel")
                    return (
                        True,
                        "",
                        ts if isinstance(ts, str) else None,
                        ch if isinstance(ch, str) else None,
                    )
            except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as e:
                last_exc = e
                if attempt + 1 < _SLACK_POST_MAX_ATTEMPTS:
                    delay = 0.25 * (2**attempt)
                    logger.warning(
                        "chat.postMessage transient error (attempt %s/%s): %s — retry in %.2fs",
                        attempt + 1,
                        _SLACK_POST_MAX_ATTEMPTS,
                        e,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                logger.warning(
                    "chat.postMessage failed after %s attempts: %s",
                    _SLACK_POST_MAX_ATTEMPTS,
                    e,
                )
                return False, str(e) or type(e).__name__, None, None
            except Exception as e:
                logger.exception("chat.postMessage failed")
                return False, str(e), None, None

    async def chat_update_channel_message(
        self,
        slack_token: str,
        channel: str,
        message_ts: str,
        text: str,
        blocks: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[bool, str]:
        """chat.update — edit an existing channel message in place (same ``ts``).

        Uses the same ``chat:write`` scope as ``chat.postMessage``. Updating avoids
        re-posting, which would re-trigger @mentions and channel notifications on
        every refresh (e.g. org-scan digest as each repo completes).

        Omit ``blocks`` for a text-only message (parent summary without Block Kit).
        """
        dest = self.normalize_slack_chat_channel(channel)
        if not dest:
            return False, "empty_channel"
        try:
            async with httpx.AsyncClient(timeout=_SLACK_HTTP_TIMEOUT) as client:
                payload: Dict[str, Any] = {
                    "channel": dest,
                    "ts": message_ts,
                    "text": text,
                }
                if blocks is not None:
                    payload["blocks"] = blocks
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.update",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                if response.status_code != 200:
                    return False, f"HTTP {response.status_code}: {response.text}"
                data = response.json()
                if not data.get("ok", False):
                    return False, data.get("error", "unknown error")
                return True, ""
        except Exception as e:
            logger.exception("chat.update failed")
            return False, str(e)

    async def chat_delete_channel_message(
        self,
        slack_token: str,
        channel: str,
        message_ts: str,
    ) -> Tuple[bool, str]:
        """chat.delete — remove a message the bot posted (``chat:write``). Optional cleanup."""
        dest = self.normalize_slack_chat_channel(channel)
        if not dest:
            return False, "empty_channel"
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.delete",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={"channel": dest, "ts": message_ts},
                )
                if response.status_code != 200:
                    return False, f"HTTP {response.status_code}: {response.text}"
                data = response.json()
                if not data.get("ok", False):
                    return False, data.get("error", "unknown error")
                return True, ""
        except Exception as e:
            logger.exception("chat.delete failed")
            return False, str(e)

    async def _chat_post_plain_text(
        self, slack_token: str, channel: str, message: str
    ) -> Tuple[bool, str]:
        ok, err, _ts, _ch = await self._chat_post_message(
            slack_token, channel, message, None, None
        )
        return ok, err

    async def send_message_to_slack_user_id(
        self, slack_token: str, slack_user_id: str, message: str
    ) -> Tuple[bool, str]:
        """Send a plain text message to a Slack user by ID (e.g. for follow-up DMs).
        Requires bot scope: chat:write. Uses the same chat.postMessage as other DMs.
        """
        return await self._chat_post_plain_text(slack_token, slack_user_id, message)

    async def send_bot_dm_blocks_to_slack_user_id(
        self,
        slack_token: str,
        slack_user_id: str,
        text: str,
        blocks: List[Dict[str, Any]],
    ) -> Tuple[bool, str]:
        """Post a Block Kit DM using the bot token (``channel`` = member ``U…`` id)."""
        dest = (slack_user_id or "").strip()
        if not dest:
            return False, "empty_slack_user_id"
        ok, err, _ts, _ch = await self._chat_post_message(
            slack_token, dest, text, blocks, None
        )
        return ok, err

    async def send_message_to_slack_channel(
        self, slack_token: str, channel: str, message: str
    ) -> Tuple[bool, str]:
        """Post plain text to a channel (#name or channel ID). Requires chat:write; bot must join channel."""
        dest = self.normalize_slack_chat_channel(channel)
        if not dest:
            logger.warning("[Slack] send_message_to_slack_channel skipped: empty destination")
            return False, "empty_channel"
        logger.info(
            "[Slack] Posting plain-text channel message to %s (len=%s)",
            dest,
            len(message or ""),
        )
        ok, err, _ts, _ch = await self._chat_post_message(slack_token, dest, message, None, None)
        if (
            not ok
            and err == "channel_not_found"
            and dest.startswith("#")
        ):
            cname = self.channel_name_from_config_value(channel)
            if cname:
                cid, rerr = await self.resolve_broadcast_channel_id_by_name(
                    slack_token, cname
                )
                if cid:
                    logger.info(
                        "[Slack] Resolved #%s → %s (retry postMessage)",
                        cname,
                        cid,
                    )
                    ok, err, _ts, _ch = await self._chat_post_message(
                        slack_token, cid, message, None, None
                    )
                    if ok:
                        dest = cid
                else:
                    logger.warning(
                        "[Slack] Could not resolve #%s via conversations.list: %s",
                        cname,
                        rerr,
                    )
        if not ok:
            auth, aerr = await self.slack_auth_test(slack_token)
            if auth:
                logger.warning(
                    "[Slack] postMessage failed for %s (error=%s). auth.test ok: team=%s bot_user=%s",
                    dest,
                    err,
                    auth.get("team"),
                    auth.get("user_id"),
                )
            else:
                logger.warning(
                    "[Slack] postMessage failed for %s (error=%s). auth.test failed: %s",
                    dest,
                    err,
                    aerr,
                )
            if not _slack_post_error_is_probably_transient(err):
                logger.warning(
                    "[Slack] Fix: invite the bot to the channel, set slack_org_scan_notify_channel "
                    "to the channel ID (C…/G…), and ensure scopes chat:write plus channels:read "
                    "(groups:read for private channels)."
                )
            else:
                logger.warning(
                    "[Slack] Transient network error talking to Slack; postMessage may succeed on retry."
                )
        if ok:
            logger.info("[Slack] Channel message sent successfully to %s", dest)
        else:
            logger.warning("[Slack] Channel message failed to %s: %s", dest, err)
        return ok, err

    async def send_message_to_slack_channel_blocks(
        self,
        slack_token: str,
        channel: str,
        text: str,
        blocks: List[Dict[str, Any]],
        *,
        thread_ts: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[str], Optional[str]]:
        """Post Block Kit message to a channel (``text`` fallback for notifications). Same # resolution as plain.

        Pass ``thread_ts`` to post as a reply in a thread.

        Returns ``(ok, error, message_ts, channel_id)`` when ``ok`` is true.
        """
        dest = self.normalize_slack_chat_channel(channel)
        if not dest:
            logger.warning(
                "[Slack] send_message_to_slack_channel_blocks skipped: empty destination"
            )
            return False, "empty_channel", None, None
        logger.info(
            "[Slack] Posting channel message with blocks to %s (text_len=%s block_count=%s)",
            dest,
            len(text or ""),
            len(blocks),
        )
        ok, err, ts, posted_ch = await self._chat_post_message(
            slack_token, dest, text, blocks, thread_ts
        )
        if (
            not ok
            and err == "channel_not_found"
            and dest.startswith("#")
        ):
            cname = self.channel_name_from_config_value(channel)
            if cname:
                cid, rerr = await self.resolve_broadcast_channel_id_by_name(
                    slack_token, cname
                )
                if cid:
                    logger.info(
                        "[Slack] Resolved #%s → %s (retry postMessage with blocks)",
                        cname,
                        cid,
                    )
                    ok, err, ts, posted_ch = await self._chat_post_message(
                        slack_token, cid, text, blocks, thread_ts
                    )
                    if ok:
                        dest = cid
                else:
                    logger.warning(
                        "[Slack] Could not resolve #%s via conversations.list: %s",
                        cname,
                        rerr,
                    )
        if not ok:
            auth, aerr = await self.slack_auth_test(slack_token)
            if auth:
                logger.warning(
                    "[Slack] postMessage (blocks) failed for %s (error=%s). auth.test ok: team=%s bot_user=%s",
                    dest,
                    err,
                    auth.get("team"),
                    auth.get("user_id"),
                )
            else:
                logger.warning(
                    "[Slack] postMessage (blocks) failed for %s (error=%s). auth.test failed: %s",
                    dest,
                    err,
                    aerr,
                )
            if not _slack_post_error_is_probably_transient(err):
                logger.warning(
                    "[Slack] Fix: invite the bot to the channel, set slack_org_scan_notify_channel "
                    "to the channel ID (C…/G…), and ensure scopes chat:write plus channels:read "
                    "(groups:read for private channels)."
                )
            else:
                logger.warning(
                    "[Slack] Transient network error talking to Slack; postMessage may succeed on retry."
                )
        if ok:
            logger.info("[Slack] Channel blocks message sent successfully to %s", dest)
        else:
            logger.warning("[Slack] Channel blocks message failed to %s: %s", dest, err)
        ch_out = posted_ch if ok else None
        return ok, err, ts if ok else None, ch_out

    async def send_message_to_slack_channel_text(
        self,
        slack_token: str,
        channel: str,
        text: str,
        *,
        thread_ts: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[str], Optional[str]]:
        """Post mrkdwn/plain text to a channel, optional thread reply (same # resolution as blocks)."""
        dest = self.normalize_slack_chat_channel(channel)
        if not dest:
            logger.warning(
                "[Slack] send_message_to_slack_channel_text skipped: empty destination"
            )
            return False, "empty_channel", None, None
        logger.info(
            "[Slack] Posting channel text to %s (len=%s thread=%s)",
            dest,
            len(text or ""),
            bool(thread_ts),
        )
        ok, err, ts, posted_ch = await self._chat_post_message(
            slack_token, dest, text, None, thread_ts
        )
        if (
            not ok
            and err == "channel_not_found"
            and dest.startswith("#")
        ):
            cname = self.channel_name_from_config_value(channel)
            if cname:
                cid, rerr = await self.resolve_broadcast_channel_id_by_name(
                    slack_token, cname
                )
                if cid:
                    ok, err, ts, posted_ch = await self._chat_post_message(
                        slack_token, cid, text, None, thread_ts
                    )
                    if ok:
                        dest = cid
        if not ok:
            logger.warning("[Slack] Channel text failed to %s: %s", dest, err)
        ch_out = posted_ch if ok else None
        return ok, err, ts if ok else None, ch_out

    def _get_display_width(self, text: str) -> int:
        """Get display width accounting for emoji (emojis count as 2 characters in monospace)."""
        import unicodedata
        width = 0
        for char in text:
            # Check if character is a wide character (emojis, CJK characters, etc.)
            # East Asian Wide (W) and East Asian Fullwidth (F) characters take 2 spaces
            # Most emojis fall into these categories
            char_width = unicodedata.east_asian_width(char)
            if char_width in ('W', 'F'):
                width += 2
            else:
                width += 1
        return width
    
    def _pad_text(self, text: str, width: int) -> str:
        """Pad text to specified display width for table alignment."""
        display_width = self._get_display_width(text)
        padding_needed = width - display_width
        if padding_needed > 0:
            return text + " " * padding_needed
        return text
    
    def _format_scan_date(self, last_scan_at: Optional[str]) -> str:
        """Format last scan date for display."""
        if not last_scan_at:
            return "Never"
        
        try:
            # Parse ISO format with Z suffix
            if last_scan_at.endswith("Z"):
                dt = datetime.fromisoformat(last_scan_at.replace("Z", "+00:00"))
            else:
                dt = datetime.fromisoformat(last_scan_at)
            
            # Format as: January 26, 2026 at 02:13 PM UTC
            return dt.strftime("%B %d, %Y at %I:%M %p UTC")
        except Exception:
            return "Unknown"
    
    def _create_category_table(self, category_label: str, severities: Dict[str, int]) -> str:
        """Create a properly formatted table for a single category using code blocks."""
        severity_emojis = {
            "low": "🟢",
            "medium": "🟡",
            "high": "🔴",
            "critical": "🟣",
        }
        
        severity_labels = {
            "low": "Low",
            "medium": "Medium",
            "high": "High",
            "critical": "Urgent",
        }
        
        # Build severity rows
        severity_rows = []
        # Show critical first (most important), then high, medium, low
        for severity_key in ["critical", "high", "medium", "low"]:
            count = severities.get(severity_key, 0)
            if count > 0:
                emoji = severity_emojis[severity_key]
                severity_label = severity_labels[severity_key]
                severity_rows.append(f"{emoji} {severity_label}: {count}")
        
        if not severity_rows:
            return "```\nSeverity      │ Count\n──────────────┼───────\nNo issues\n```"
        
        # Calculate column widths - fixed 12 characters for first column
        col1_width = 12  # Fixed width for consistent spacing
        col2_width = max(5, max(len(str(v)) for v in severities.values() if v > 0))  # 'Count' = 5
        
        # Build table rows
        rows = [
            [self._pad_text("Severity", col1_width), self._pad_text("Count", col2_width)],
            ["─" * col1_width, "─" * col2_width],
        ]
        
        # Show critical first (most important), then high, medium, low
        for severity_key in ["critical", "high", "medium", "low"]:
            count = severities.get(severity_key, 0)
            if count > 0:
                emoji = severity_emojis[severity_key]
                severity_label = severity_labels[severity_key]
                rows.append([
                    self._pad_text(f"{emoji} {severity_label}", col1_width),
                    self._pad_text(str(count), col2_width)
                ])
        
        # Format table with pipe separators
        table_text = "\n".join(
            f"{row[0]} │ {row[1]}" for row in rows
        )
        
        return f"```\n{table_text}\n```"
    
    def _generate_bulk_fix_prompt(
        self,
        repo_name: str,
        issues: List[Dict[str, Any]],
    ) -> Optional[str]:
        """Generate a bulk fix prompt for all issues in the repository."""
        if not issues:
            return None

        # Group issues by file
        from collections import defaultdict
        files = defaultdict(lambda: {"issues": [], "content": ""})

        for issue in issues:
            # Get file path from issue data
            file_path = issue.get("file_path", issue.get("path", "Unknown"))
            files[file_path]["issues"].append(issue)

        # Build prompt
        prompt = f"# Security Issues Report for {repo_name}\n\n"
        prompt += f"Please analyze and fix the following {len(issues)} security issue(s):\n\n"

        # Add issues grouped by severity
        severity_groups = {"critical": [], "high": [], "medium": [], "low": []}
        for issue in issues:
            severity = issue.get("severity", "medium").lower()
            # Map variations
            if severity in ("urgent", "crit", "c"):
                severity = "critical"
            if severity in severity_groups:
                severity_groups[severity].append(issue)

        for severity_level in ["critical", "high", "medium", "low"]:
            severity_issues = severity_groups[severity_level]
            if severity_issues:
                prompt += f"## {severity_level.upper()} Severity ({len(severity_issues)} issue(s))\n\n"
                for issue in severity_issues:
                    prompt += f"### {issue.get('title', 'Untitled Issue')}\n"
                    prompt += f"- **Type**: {issue.get('type', 'Unknown')}\n"
                    prompt += f"- **Package**: {issue.get('package_name', 'N/A')}\n"
                    if issue.get("file_path"):
                        prompt += f"- **File**: {issue.get('file_path')}\n"
                    if issue.get("description"):
                        prompt += f"- **Description**: {issue.get('description')}\n"
                    prompt += "\n"

        prompt += "\nPlease provide fixes for these security issues following best practices.\n"
        return prompt

    def _build_issue_message_blocks(
        self,
        repo_name: str,
        issues: List[Dict[str, Any]],
        app_url: str,
        github_username: str = "",
        slack_username: str = None,
        frequency: str = "weekly",
        last_scan_at: Optional[str] = None,
        repository_id: Optional[str] = None,
        maintainer_mentions: str = "",
    ) -> List[Dict[str, Any]]:
        """Build Slack Block Kit message for issues (maintainers first; Fix with AI / Copy prompt buttons)."""
        # Debug logging to track critical issues
        critical_issues = [i for i in issues if i.get("severity", "").lower() in ("critical", "urgent", "crit", "c")]
        if critical_issues:
            print(f"🔴 [NotificationService] Found {len(critical_issues)} critical issue(s) for {repo_name}")
            for issue in critical_issues:
                print(f"   - Issue {issue.get('id', 'unknown')}: type={issue.get('type')}, severity={issue.get('severity')}, status={issue.get('status')}")

        # Count total severities across all categories
        total_severities = {"low": 0, "medium": 0, "high": 0, "critical": 0}

        for issue in issues:
            # Normalize severity - ensure it's lowercase and handle variations
            severity_raw = issue.get("severity", "medium")
            severity = str(severity_raw).lower().strip()

            # Map common variations to standard severity levels
            severity_map = {
                "urgent": "critical",
                "crit": "critical",
                "c": "critical",
            }
            severity = severity_map.get(severity, severity)

            if severity in total_severities:
                total_severities[severity] += 1
            # Debug: Log if severity doesn't match expected values
            elif severity not in ["low", "medium", "high", "critical"]:
                print(f"⚠️ [NotificationService] Unknown severity '{severity}' for issue {issue.get('id', 'unknown')}, defaulting to medium")
                total_severities["medium"] += 1

        # Debug: Log final counts
        if total_severities.get("critical", 0) > 0:
            print(f"✅ [NotificationService] Total: {total_severities['critical']} critical issue(s) counted")
        
        # Create single combined severity table
        severity_table = self._create_category_table("Security Issues", total_severities)

        blocks: List[Dict[str, Any]] = []
        mm = (maintainer_mentions or "").strip()
        if mm:
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": mm,
                    },
                }
            )
            blocks.append({"type": "divider"})

        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": severity_table,
                },
            }
        )
        blocks.append({"type": "divider"})
        
        # Add footer message and buttons
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "Review the issues and use AI to fix them all at once.",
            },
        })
        blocks.append({
            "type": "divider",
        })

        # Use repository ID if available, otherwise fall back to repo name (stable deep links per repo)
        bulk_fix_param = repository_id if repository_id else quote_plus(repo_name)
        base_app = (app_url or "").rstrip("/")

        blocks.append({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": "🤖 Fix with AI",
                        "emoji": True,
                    },
                    "style": "primary",
                    "url": f"{base_app}/app/repos?bulkFix={bulk_fix_param}&tab=remote",
                },
                {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": "Copy Fix Prompt",
                        "emoji": True,
                    },
                    "url": f"{base_app}/app/repos?bulkFix={bulk_fix_param}&tab=local",
                },
            ],
        })

        return blocks
    
    async def send_fix_confirmation(
        self,
        user_id: str,
        repo_name: str,
        issue_title: str,
        commit_url: str,
    ) -> bool:
        """Send a confirmation when a fix is committed."""
        issue_title = _slack_escape(issue_title)
        user = users_store.get_by_id(user_id)
        
        # Get valid token using helper method
        slack_token, _ = await self._get_valid_slack_token(user)
        if not slack_token:
            return False
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{self.SLACK_API_URL}/chat.postMessage",
                    headers={
                        "Authorization": f"Bearer {slack_token}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "channel": user["slack_user_id"],
                        "text": f"✅ Fix committed: {issue_title}",
                        "blocks": [
                            {
                                "type": "section",
                                "text": {
                                    "type": "mrkdwn",
                                    "text": f"✅ *Fix committed successfully*\n*Repository:* {repo_name}\n*Issue:* {issue_title}",
                                },
                            },
                            {
                                "type": "actions",
                                "elements": [
                                    {
                                        "type": "button",
                                        "text": {
                                            "type": "plain_text",
                                            "text": "View Commit",
                                        },
                                        "url": commit_url,
                                    },
                                ],
                            },
                        ],
                    },
                )
                
                data = response.json()
                if not data.get("ok", False):
                    error = data.get("error", "unknown")
                    logger.error(f"Slack API error in send_fix_confirmation: {error}. User ID: {user_id}")
                    return False
                
                return True
                
        except Exception as e:
            logger.error(f"Failed to send fix confirmation: {e}")
            return False
