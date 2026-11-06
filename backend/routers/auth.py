"""Authentication router for GitHub and Slack OAuth."""

from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Optional

from pydantic import BaseModel

from models import (
    OAuthLoginResponse,
    OAuthCallbackRequest,
    AuthTokenResponse,
    AuthStatusResponse,
    SlackConnectResponse,
    UserInfo,
    UserResponse,
    users_store,
    generate_id,
)
from services import AuthService, GitHubService
from deps import (
    get_auth_service,
    get_current_user,
    get_github_service,
    get_optional_user,
    is_admin_user,
    is_super_admin_user,
    get_user_role,
    get_notification_service,
)
from config import get_settings

router = APIRouter()


@router.get("/github/login", response_model=OAuthLoginResponse)
async def github_login(
    auth_service: AuthService = Depends(get_auth_service),
    current_user: Optional[dict] = Depends(get_optional_user),
) -> OAuthLoginResponse:
    """Get GitHub OAuth login URL.
    
    Note: GitHub caches OAuth authorizations. If the app was previously authorized,
    GitHub will skip the authorization screen. Users must manually revoke the app
    in GitHub Settings > Applications > Authorized OAuth Apps if they need to
    re-authorize organizations.
    """
    from config import get_settings
    settings = get_settings()
    
    if not settings.github_client_id:
        raise HTTPException(
            status_code=503,
            detail="GitHub OAuth not configured"
        )
    
    # Clear token from our database if user is logged in
    # This ensures we start fresh, but GitHub may still cache the authorization
    if current_user:
        user_id = current_user.get("id")
        if user_id:
            users_store.update(user_id, {
                "github_access_token": None,
            })
    
    # Generate OAuth URL
    auth_url, state = auth_service.generate_github_oauth_url(force_reauth=True)
    return OAuthLoginResponse(auth_url=auth_url, state=state)


@router.post("/github/callback", response_model=AuthTokenResponse)
async def github_callback(
    request: OAuthCallbackRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthTokenResponse:
    """Handle GitHub OAuth callback."""
    import logging
    import time
    logger = logging.getLogger(__name__)
    start_time = time.time()
    logger.info("🔵 [GitHub Callback] Starting callback")
    
    from config import get_settings
    settings = get_settings()
    
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=503, detail="GitHub OAuth not configured")
    
    # The state must be one this server issued in the last few minutes (login CSRF protection).
    if not request.state or not auth_service.verify_state(request.state, "github"):
        logger.warning("[GitHub Callback] Rejected sign-in with a missing or invalid OAuth state")
        raise HTTPException(
            status_code=400,
            detail="Sign-in link expired or invalid. Please start signing in again.",
        )
    
    logger.info(f"🔵 [GitHub Callback] Exchanging code for token... (elapsed: {time.time() - start_time:.2f}s)")
    github_token = await auth_service.exchange_github_code(request.code)
    logger.info(f"🔵 [GitHub Callback] Getting GitHub user... (elapsed: {time.time() - start_time:.2f}s)")
    github_user = await auth_service.get_github_user(github_token)
    logger.info(f"🔵 [GitHub Callback] GitHub user: {github_user.get('login')} (elapsed: {time.time() - start_time:.2f}s)")
    
    # Verify organization access - log which organizations the token can access
    logger.info(f"🔵 [GitHub Callback] Checking organization access... (elapsed: {time.time() - start_time:.2f}s)")
    try:
        github_service = get_github_service()
        orgs = await github_service.get_user_organizations(github_token)
        approved_orgs = [org["login"] for org in orgs if org.get("has_oauth_approval")]
        logger.info(f"🔵 [GitHub Callback] Organizations with OAuth approval: {approved_orgs} (elapsed: {time.time() - start_time:.2f}s)")
    except Exception as e:
        logger.warning(f"⚠️ [GitHub Callback] Could not check organization access: {e}")
    
    logger.info(f"🔵 [GitHub Callback] Looking up user in store... (elapsed: {time.time() - start_time:.2f}s)")
    user_data = users_store.find_one(github_id=github_user["id"])
    logger.info(f"🔵 [GitHub Callback] User lookup complete: {'found' if user_data else 'not found'} (elapsed: {time.time() - start_time:.2f}s)")
    
    if user_data:
        logger.info(f"🔵 [GitHub Callback] Updating existing user... (elapsed: {time.time() - start_time:.2f}s)")
        users_store.update(user_data["id"], {
            "github_username": github_user["login"],
            "email": github_user.get("email"),
            "avatar_url": github_user.get("avatar_url"),
            "name": github_user.get("name"),
            "github_access_token": auth_service.encrypt_token(github_token),
        })
        logger.info(f"🔵 [GitHub Callback] User updated (elapsed: {time.time() - start_time:.2f}s)")
        user_id = user_data["id"]
    else:
        logger.info(f"🔵 [GitHub Callback] Inserting new user... (elapsed: {time.time() - start_time:.2f}s)")
        user_id = generate_id()
        users_store.insert({
            "id": user_id,
            "github_id": github_user["id"],
            "github_username": github_user["login"],
            "email": github_user.get("email"),
            "avatar_url": github_user.get("avatar_url"),
            "name": github_user.get("name"),
            "github_access_token": auth_service.encrypt_token(github_token),
        })
        logger.info(f"🔵 [GitHub Callback] User inserted (elapsed: {time.time() - start_time:.2f}s)")
    
    # GitHub token is stored encrypted in database, NOT in JWT
    logger.info(f"🔵 [GitHub Callback] Creating session token... (elapsed: {time.time() - start_time:.2f}s)")
    jwt_token, expires_in = auth_service.create_session_token(
        user_id=user_id,
        github_username=github_user["login"],
    )
    logger.info(f"🔵 [GitHub Callback] Callback complete! (total elapsed: {time.time() - start_time:.2f}s)")
    
    return AuthTokenResponse(
        access_token=jwt_token,
        expires_in=expires_in,
        user=UserInfo(
            id=github_user["id"],
            login=github_user["login"],
            name=github_user.get("name"),
            avatar_url=github_user.get("avatar_url"),
            email=github_user.get("email"),
        ),
    )


@router.get("/me", response_model=AuthStatusResponse)
async def get_current_user_status() -> AuthStatusResponse:
    """Get current authentication status."""
    return AuthStatusResponse(authenticated=False)


@router.get("/profile", response_model=UserResponse)
async def get_user_profile(
    current_user: dict = Depends(get_current_user),
) -> UserResponse:
    """Get current user's profile including Slack connection status, role, and admin status."""
    role = get_user_role(current_user)
    return UserResponse(
        id=current_user["id"],
        github_username=current_user["github_username"],
        email=current_user.get("email"),
        avatar_url=current_user.get("avatar_url"),
        name=current_user.get("name"),
        slack_connected=bool(current_user.get("slack_user_id")),
        slack_user_id=current_user.get("slack_user_id"),
        slack_team_name=current_user.get("slack_team_name"),
        slack_username=current_user.get("slack_username"),
        slack_display_name=current_user.get("slack_display_name"),
        slack_avatar=current_user.get("slack_avatar"),
        created_at=current_user.get("created_at", ""),
        is_admin=(role == "admin"),
        is_super_admin=is_super_admin_user(current_user),
        role=role,
    )


@router.get("/github/organizations")
async def get_github_organizations(
    current_user: dict = Depends(get_current_user),
    github_service: GitHubService = Depends(get_github_service),
):
    """Get list of organizations the user belongs to and their OAuth approval status.
    
    This helps identify which organizations have approved the OAuth app,
    which is necessary for accessing organization repositories.
    """
    github_token = current_user.get("_github_token")
    if not github_token:
        raise HTTPException(status_code=401, detail="GitHub token not available")
    
    orgs = await github_service.get_user_organizations(github_token)
    return orgs


@router.post("/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    """End every session of the signed-in user (tokens issued before now stop working)."""
    import time

    users_store.update(current_user["id"], {"sessions_valid_after": int(time.time())})
    return {"message": "Logged out successfully"}


@router.get("/slack/connect", response_model=SlackConnectResponse)
async def slack_connect(
    auth_service: AuthService = Depends(get_auth_service),
    current_user: dict = Depends(get_current_user),
) -> SlackConnectResponse:
    """Get Slack OAuth URL for connecting notifications.
    
    Security: Requires authentication. Uses authenticated user's ID
    instead of accepting user_id as parameter.
    """
    from config import get_settings
    settings = get_settings()
    
    if not settings.slack_client_id:
        raise HTTPException(status_code=503, detail="Slack integration not configured")
    
    # Use authenticated user's GitHub ID (not user-provided)
    user_id = str(current_user.get("github_id"))
    auth_url, state = auth_service.generate_slack_oauth_url(user_id)
    return SlackConnectResponse(auth_url=auth_url, state=state)


_SLACK_LINK_TTL_SEC = 600


def _slack_settings_redirect(query: str):
    from fastapi.responses import RedirectResponse

    return RedirectResponse(url=f"{get_settings().frontend_url}/app/settings?{query}")


async def _slack_bot_team_id() -> Optional[str]:
    """Workspace ID of the configured bot token, or None when no bot token is set."""
    import httpx

    token = (get_settings().slack_bot_token or "").strip()
    if not token:
        return None
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://slack.com/api/auth.test", headers={"Authorization": f"Bearer {token}"}
        )
    data = resp.json() if resp.status_code == 200 else {}
    if not data.get("ok") or not data.get("team_id"):
        raise HTTPException(status_code=502, detail="Could not verify the Slack workspace")
    return str(data["team_id"])


@router.get("/slack/callback")
async def slack_callback(
    code: str = Query(...),
    state: str = Query(...),
    auth_service: AuthService = Depends(get_auth_service),
):
    """Slack OAuth callback (unauthenticated: Slack redirects the browser here).

    The link is not applied here. The ``state`` only says which account *started* the flow, not
    which browser finished it, so applying it directly would let someone send their connect
    link to a victim and have the victim's Slack identity attached to their own account. The
    result is parked on the starting account behind a one-time nonce, and the signed-in web
    app completes it with ``POST /slack/complete`` (which must be the same account).
    """
    import hashlib
    import secrets
    import time

    github_user_id = auth_service.get_slack_state_user_id(state)
    if not github_user_id:
        raise HTTPException(status_code=400, detail="Invalid state parameter")

    if not auth_service.verify_state(state, f"slack:{github_user_id}"):
        raise HTTPException(status_code=400, detail="Invalid state parameter")

    slack_data = await auth_service.exchange_slack_code(code)

    bot_token = slack_data.get("access_token")
    authed_user = slack_data.get("authed_user", {})
    slack_user_id = authed_user.get("id")
    team_info = slack_data.get("team", {}) or {}
    team_name = team_info.get("name", "")

    if not bot_token or not slack_user_id:
        raise HTTPException(status_code=400, detail="Failed to get Slack token")

    # Only identities from the bot's own workspace may be linked.
    expected_team = await _slack_bot_team_id()
    if expected_team and str(team_info.get("id") or "") != expected_team:
        return _slack_settings_redirect("slack_callback=true&error=wrong_workspace")

    slack_username = ""
    slack_avatar = ""
    slack_display_name = ""

    import httpx
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                "https://slack.com/api/users.info",
                headers={"Authorization": f"Bearer {bot_token}"},
                params={"user": slack_user_id},
            )
            if response.status_code == 200:
                user_info = response.json()
                if user_info.get("ok"):
                    profile = user_info.get("user", {}).get("profile", {})
                    slack_username = user_info.get("user", {}).get("name", "")
                    slack_display_name = profile.get("display_name") or profile.get("real_name", "")
                    slack_avatar = profile.get("image_192", "") or profile.get("image_72", "")
    except Exception:
        pass

    user_data = users_store.find_one(github_id=int(github_user_id))
    if not user_data:
        raise HTTPException(status_code=404, detail="User not found")

    nonce = secrets.token_urlsafe(32)
    users_store.update(user_data["id"], {
        "slack_pending_link": {
            "nonce_sha256": hashlib.sha256(nonce.encode()).hexdigest(),
            "expires_at": int(time.time()) + _SLACK_LINK_TTL_SEC,
            "slack_user_id": slack_user_id,
            # Bot tokens (xoxb-*) do not expire; stored encrypted.
            "slack_access_token": auth_service.encrypt_token(bot_token),
            "slack_team_name": team_name,
            "slack_username": slack_username,
            "slack_display_name": slack_display_name,
            "slack_avatar": slack_avatar,
        },
    })
    return _slack_settings_redirect(f"slack_callback=true&slack_link={nonce}")


class SlackCompleteRequest(BaseModel):
    link: str


@router.post("/slack/complete")
async def slack_complete(
    body: SlackCompleteRequest,
    current_user: dict = Depends(get_current_user),
):
    """Apply a pending Slack link, only for the signed-in account that started the flow."""
    import hashlib
    import hmac
    import time

    user = users_store.get_by_id(current_user["id"]) or {}
    pending = user.get("slack_pending_link") or {}
    given = hashlib.sha256((body.link or "").encode()).hexdigest()
    if (
        not pending
        or not hmac.compare_digest(str(pending.get("nonce_sha256") or ""), given)
        or int(pending.get("expires_at") or 0) < int(time.time())
    ):
        raise HTTPException(
            status_code=400,
            detail="This Slack connection link is invalid or has expired. Connect Slack again.",
        )
    slack_user_id = pending.get("slack_user_id")
    other = users_store.find_one(slack_user_id=slack_user_id)
    if other and other.get("id") != user.get("id"):
        users_store.update(user["id"], {"slack_pending_link": None})
        raise HTTPException(
            status_code=409,
            detail="That Slack account is already linked to another Dependonme user.",
        )
    users_store.update(user["id"], {
        "slack_user_id": slack_user_id,
        "slack_access_token": pending.get("slack_access_token"),
        "slack_team_name": pending.get("slack_team_name", ""),
        "slack_username": pending.get("slack_username", ""),
        "slack_display_name": pending.get("slack_display_name", ""),
        "slack_avatar": pending.get("slack_avatar", ""),
        "slack_pending_link": None,
    })
    return {"success": True}


@router.post("/slack/test-message")
async def slack_test_message(
    current_user: dict = Depends(get_current_user),
    notification_service = Depends(get_notification_service),
):
    """Send a test Slack message to the current user.
    
    Security: Requires authentication. Only sends test message to the authenticated user.
    """
    user_id = current_user.get("id")
    
    # Send a simple test message using send_dm (same method used by cron notifications)
    test_message = "✅ Test message from DependOnMe! Your Slack integration is working correctly."
    
    success = await notification_service.send_dm(
        user_id=user_id,
        message=test_message,
    )
    
    if not success:
        raise HTTPException(
            status_code=500,
            detail="Failed to send test message. Please check your Slack connection."
        )
    
    return {
        "success": True,
        "message": "Test message sent successfully",
    }


@router.delete("/slack/disconnect")
async def slack_disconnect(
    current_user: dict = Depends(get_current_user),
):
    """Disconnect Slack from user account.
    
    Security: Requires authentication. Only disconnects the authenticated user's
    Slack - cannot disconnect other users.
    """
    user_id = current_user.get("id")
    
    users_store.update(user_id, {
        "slack_user_id": None,
        "slack_access_token": None,
        "slack_team_name": None,
        "slack_username": None,
        "slack_display_name": None,
        "slack_avatar": None,
    })
    
    return {"success": True, "message": "Slack disconnected"}