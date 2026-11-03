"""FastAPI dependencies for authentication and services."""

from typing import Optional
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from models import users_store, roles_store

# Security scheme for JWT auth
security = HTTPBearer(auto_error=False)


def get_auth_service():
    """Dependency to get Auth service."""
    from main import app
    return app.state.auth_service


def get_github_service():
    """Dependency to get GitHub service."""
    from main import app
    return app.state.github_service


def get_github_app_auth_service():
    """Dependency to get GitHub App Auth service."""
    from main import app
    return app.state.github_app_auth_service


def get_scanner_service():
    """Dependency to get Scanner service."""
    from main import app
    return app.state.scanner_service


def get_ai_service():
    """Dependency to get AI service."""
    from main import app
    return app.state.ai_service


def get_notification_service():
    """Dependency to get Notification service."""
    from main import app
    return app.state.notification_service


def get_org_scan_service():
    """Dependency for Phase 2 organization-wide PAT scanning."""
    from main import app
    return app.state.org_scan_service


def _session_revoked(payload: dict, user_data: dict) -> bool:
  """True when the token was issued before the user's last logout."""
  valid_after = user_data.get("sessions_valid_after")
  if not valid_after:
    return False
  try:
    return int(payload.get("iat") or 0) < int(valid_after)
  except (TypeError, ValueError):
    return True


def _user_from_session_token(auth_service, token: str) -> dict:
  """Verify a session JWT and return the user with the decrypted GitHub token attached."""
  payload = auth_service.verify_session_token(token)
  user_data = users_store.get_by_id(payload.get("sub"))
  if not user_data:
    raise HTTPException(status_code=401, detail="User not found")
  # Logging out moves sessions_valid_after forward, which ends every earlier session.
  if _session_revoked(payload, user_data):
    raise HTTPException(status_code=401, detail="Session ended. Please sign in again.")
  encrypted_token = user_data.get("github_access_token")
  user_data["_github_token"] = auth_service.decrypt_token(encrypted_token) if encrypted_token else None
  return user_data


async def get_current_user(
  credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
  request: Request = None,
) -> dict:
  """
  Dependency to get the current authenticated user from the session JWT.

  The token comes from ``Authorization: Bearer <jwt>`` (or ``X-User-Authorization`` when a proxy
  in front of the API uses the Authorization header itself). Raises 401 if not authenticated.

  The GitHub token is stored encrypted in the database, not in the JWT payload (which the
  client can read).
  """
  auth_service = get_auth_service()

  user_token = None
  if request:
    header = request.headers.get("X-User-Authorization") or ""
    if header:
      user_token = header[7:] if header.startswith("Bearer ") else header
  if not user_token and credentials:
    user_token = credentials.credentials

  if not user_token:
    raise HTTPException(
      status_code=401,
      detail="Not authenticated. Please login with GitHub.",
      headers={"WWW-Authenticate": "Bearer"},
    )
  return _user_from_session_token(auth_service, user_token)


async def get_optional_user(
  credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[dict]:
  """Dependency to get user if authenticated, None otherwise."""
  if not credentials:
    return None
  try:
    return _user_from_session_token(get_auth_service(), credentials.credentials)
  except HTTPException:
    return None


# Allowed role values (stored in roles_store)
ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLE_ANALYTICS_VIEWER = "analytics_viewer"
ALL_ROLES = (ROLE_USER, ROLE_ADMIN, ROLE_ANALYTICS_VIEWER)


def _with_github_id(user: dict) -> dict:
    """Return ``user`` with its numeric ``github_id``, looked up from the dashboard account if needed.

    Callers such as the Slack agent may pass only ``{"github_username": login}``. Returns the
    input unchanged when no dashboard account can be found (privileged checks then fail closed).
    """
    if user.get("github_id") not in (None, ""):
        return user
    row = None
    try:
        if user.get("id"):
            row = users_store.get_by_id(user["id"])
        elif user.get("github_username"):
            row = users_store.find_one(github_username=(user.get("github_username") or "").strip())
    except Exception:
        row = None
    if row and row.get("github_id") not in (None, ""):
        return {**user, "github_id": row["github_id"]}
    return user


def is_configured_admin(user: dict) -> bool:
    """Whether ``ADMIN_GITHUB_LOGINS`` names this user, bound to their numeric GitHub account."""
    from config import get_settings
    from services.identity_pins import login_matches_pinned

    return login_matches_pinned(_with_github_id(user), get_settings().ADMIN_USERS)


def get_user_role(user: dict) -> str:
    """Get a user's role from the roles store. Fallback: ADMIN_GITHUB_LOGINS -> admin, else user.

    Roles are keyed by the internal user id. A caller that only has a GitHub login is resolved to
    that login's dashboard account; without one there is no elevated role.
    """
    user_id = user.get("id")
    if not user_id:
        github_username = (user.get("github_username") or "").strip()
        if not github_username:
            return ROLE_USER
        try:
            row = users_store.find_one(github_username=github_username)
        except Exception:
            row = None
        if not row or not row.get("id"):
            return ROLE_USER
        return get_user_role(row)
    record = roles_store.find_one(user_id=user_id)
    if record and record.get("role") in ALL_ROLES:
        return record["role"]
    if is_configured_admin(user):
        return ROLE_ADMIN
    return ROLE_USER


def is_admin_user(user: dict) -> bool:
    """Check if a user has the admin role."""
    return get_user_role(user) == ROLE_ADMIN


def is_super_admin_user(user: dict) -> bool:
    """Service / operations GitHub login: all org-scanned repos + org PAT for fixes, dismiss, bulk PR."""
    from config import get_settings

    from services.identity_pins import login_matches_pinned

    allowed = getattr(get_settings(), "super_admin_github_logins", None) or []
    if not allowed or not (user.get("github_username") or "").strip():
        return False
    return login_matches_pinned(_with_github_id(user), allowed)


def can_access_analytics(user: dict) -> bool:
    """Check if a user may access analytics (admin or analytics_viewer)."""
    role = get_user_role(user)
    return role in (ROLE_ADMIN, ROLE_ANALYTICS_VIEWER)


async def get_admin_user(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Dependency to ensure the current user is an admin.
    
    Raises HTTPException 403 if user is not an admin.
    Returns the user dict if admin.
    """
    if not is_admin_user(current_user):
        raise HTTPException(
            status_code=403,
            detail="Admin access required. You do not have permission to access this resource."
        )
    return current_user


async def get_analytics_viewer_or_admin(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Dependency: allow admin or analytics_viewer. Raises 403 otherwise."""
    if not can_access_analytics(current_user):
        raise HTTPException(
            status_code=403,
            detail="Analytics access required. You do not have permission to access this resource."
        )
    return current_user
