"""Authentication service for GitHub and Slack OAuth."""

import httpx
import jwt
import secrets
import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
from fastapi import HTTPException
from cryptography.fernet import Fernet

from config import Settings


class AuthService:
    """Handles OAuth flows and JWT session management."""
    
    GITHUB_AUTH_URL = "https://github.com/login/oauth/authorize"
    GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
    GITHUB_API_URL = "https://api.github.com"
    
    SLACK_AUTH_URL = "https://slack.com/oauth/v2/authorize"
    SLACK_TOKEN_URL = "https://slack.com/api/oauth.v2.access"
    
    def __init__(self, settings: Settings):
        self.settings = settings
        self._pending_states: dict[str, datetime] = {}
        self._slack_state_user_map: dict[str, str] = {}
        
        # Initialize encryption
        if settings.encryption_key:
            # Derive a Fernet-compatible key from the encryption key
            key = base64.urlsafe_b64encode(
                hashlib.sha256(settings.encryption_key.encode()).digest()
            )
            self._fernet = Fernet(key)
        else:
            self._fernet = None
    
    def encrypt_token(self, token: str) -> str:
        """Encrypt a token for storage."""
        if self._fernet:
            return self._fernet.encrypt(token.encode()).decode()
        return token  # Fallback (not recommended for production)
    
    def decrypt_token(self, encrypted: str) -> str:
        """Decrypt a stored token."""
        if self._fernet:
            return self._fernet.decrypt(encrypted.encode()).decode()
        return encrypted
    
    def _clean_expired_states(self):
        """Remove expired state tokens."""
        now = datetime.now(timezone.utc)
        expired = [
            state for state, created in self._pending_states.items()
            if now - created > timedelta(minutes=10)
        ]
        for state in expired:
            del self._pending_states[state]
            # Also clean from slack map if present
            if state in self._slack_state_user_map:
                del self._slack_state_user_map[state]
    
    # =========================================================================
    # GitHub OAuth
    # =========================================================================
    
    def generate_github_oauth_url(self, force_reauth: bool = True) -> Tuple[str, str]:
        """Generate GitHub OAuth authorization URL.
        
        Args:
            force_reauth: If True, adds a unique parameter to force GitHub to show
                         the authorization screen (even if app was previously authorized).
        """
        state = self._sign_github_state()

        from urllib.parse import urlencode
        redirect_uri = f"{self.settings.frontend_url}/auth/callback"
        
        params = {
            "client_id": self.settings.github_client_id,
            "redirect_uri": redirect_uri,
            # Scopes: repo (commit to PRs), read:user (profile), user:email, read:org (see org repos)
            "scope": "repo read:user user:email read:org",
            "state": state,
        }
        
        # Add a unique parameter to force GitHub to show the authorization screen
        # GitHub doesn't support "prompt" parameter, but adding a unique value
        # might help bypass the cached authorization
        if force_reauth:
            # Add a timestamp-based parameter to make each URL unique
            # This doesn't guarantee re-auth, but helps ensure fresh authorization flow
            import time
            params["_"] = str(int(time.time() * 1000))  # Milliseconds timestamp
        
        query = urlencode(params)
        return f"{self.GITHUB_AUTH_URL}?{query}", state
    
    async def exchange_github_code(self, code: str) -> str:
        """Exchange authorization code for access token."""
        # Ensure no whitespace issues with secrets
        client_id = (self.settings.github_client_id or "").strip()
        client_secret = (self.settings.github_client_secret or "").strip()
        redirect_uri = f"{self.settings.frontend_url}/auth/callback"
        
        import logging
        logger = logging.getLogger(__name__)
        logger.info(f"GitHub token exchange - redirect_uri: {redirect_uri}, client_id: {client_id[:10] if client_id else 'None'}...")
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.GITHUB_TOKEN_URL,
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                },
                headers={"Accept": "application/json"},
            )
            
            # Try to parse response as JSON first to get detailed error
            try:
                data = response.json()
            except:
                data = {}
            
            if response.status_code != 200:
                error_text = response.text
                error_detail = data.get("error_description", data.get("error", error_text))
                logger.error(f"GitHub token exchange failed: status={response.status_code}, error={data.get('error')}, error_description={error_detail}, redirect_uri={redirect_uri}, client_id_prefix={client_id[:10] if client_id else 'None'}, full_response={error_text}")
                raise HTTPException(status_code=400, detail=error_detail or f"Failed to exchange code: {error_text}")
            
            if "error" in data:
                error_msg = data.get("error_description", data["error"])
                logger.error(f"GitHub OAuth error: {data.get('error')} - {error_msg}, redirect_uri={redirect_uri}, full_response={data}")
                raise HTTPException(status_code=400, detail=error_msg)
            
            access_token = data.get("access_token")
            if not access_token:
                raise HTTPException(status_code=400, detail="No access token received")
            
            return access_token
    
    async def get_github_user(self, access_token: str) -> dict:
        """Get GitHub user info."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self.GITHUB_API_URL}/user",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                },
            )
            
            if response.status_code != 200:
                raise HTTPException(status_code=401, detail="Failed to get user info")
            
            user_data = response.json()
            
            # Get primary email if not public
            if not user_data.get("email"):
                emails_response = await client.get(
                    f"{self.GITHUB_API_URL}/user/emails",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/vnd.github+json",
                    },
                )
                
                if emails_response.status_code == 200:
                    emails = emails_response.json()
                    primary = next((e for e in emails if e.get("primary")), None)
                    if primary:
                        user_data["email"] = primary["email"]
            
            return user_data
    
    # =========================================================================
    # Slack OAuth
    # =========================================================================
    
    def generate_slack_oauth_url(self, user_id: str) -> Tuple[str, str]:
        """Generate Slack OAuth authorization URL."""
        self._clean_expired_states()
        
        state = secrets.token_urlsafe(32)
        self._pending_states[state] = datetime.now(timezone.utc)
        self._slack_state_user_map[state] = user_id
        
        from urllib.parse import urlencode
        # Slack redirects to backend endpoint, not frontend
        # CRITICAL: Must use backend_url, never frontend_url
        backend_url = self.settings.backend_url
        
        # Validate that backend_url is set
        if not backend_url:
            import logging
            logger = logging.getLogger(__name__)
            logger.error(f"❌ [Slack OAuth] BACKEND_URL is not set!")
            raise ValueError("BACKEND_URL environment variable must be set")
        
        # Allow same domain for local development (.local, localhost)
        # In unified container deployments, backend is served on same domain via Nginx
        # So same domain is allowed in production for unified deployments
        is_local_dev = (
            ".local" in backend_url or 
            "localhost" in backend_url or 
            "127.0.0.1" in backend_url
        )
        
        # Note: In unified container architecture, backend_url can be same as frontend_url
        # because the API is served at /api/ path on the same domain via Nginx
        # This is valid and expected for this deployment model
        
        redirect_uri = f"{backend_url}/api/auth/slack/callback"
        
        # Log the redirect URI for debugging
        import logging
        logger = logging.getLogger(__name__)
        logger.info(f"🔗 [Slack OAuth] Generating OAuth URL - backend_url: {backend_url}, frontend_url: {self.settings.frontend_url}, redirect_uri: {redirect_uri}")
        
        params = {
            "client_id": self.settings.slack_client_id,
            "redirect_uri": redirect_uri,
            "scope": "chat:write,users:read",
            "user_scope": "identify",
            "state": state,
        }
        
        query = urlencode(params)
        oauth_url = f"{self.SLACK_AUTH_URL}?{query}"
        logger.info(f"🔗 [Slack OAuth] Full OAuth URL: {oauth_url[:200]}...")  # Log first 200 chars to see the redirect_uri
        return oauth_url, state
    
    def get_slack_state_user_id(self, state: str) -> Optional[str]:
        """Get user ID associated with a Slack OAuth state."""
        return self._slack_state_user_map.get(state)
    
    async def exchange_slack_code(self, code: str) -> dict:
        """Exchange Slack authorization code for access token."""
        # Ensure no whitespace issues with secrets
        client_id = (self.settings.slack_client_id or "").strip()
        client_secret = (self.settings.slack_client_secret or "").strip()
        # Slack redirects to backend endpoint, not frontend
        redirect_uri = f"{self.settings.backend_url}/api/auth/slack/callback"
        
        import logging
        logger = logging.getLogger(__name__)
        logger.info(f"Slack token exchange - redirect_uri: {redirect_uri}, client_id: {client_id[:10] if client_id else 'None'}...")
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.SLACK_TOKEN_URL,
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                },
            )
            
            # Try to parse response as JSON first to get detailed error
            try:
                data = response.json()
            except:
                data = {}
            
            if response.status_code != 200:
                error_text = response.text
                error_detail = data.get("error", error_text)
                logger.error(f"Slack token exchange failed: status={response.status_code}, error={error_detail}, redirect_uri={redirect_uri}, client_id_prefix={client_id[:10] if client_id else 'None'}, full_response={error_text}")
                raise HTTPException(status_code=400, detail=error_detail or f"Failed to exchange Slack code: {error_text}")
            
            if not data.get("ok"):
                error_msg = data.get("error", "Slack OAuth failed")
                logger.error(f"Slack OAuth error: {error_msg}, redirect_uri={redirect_uri}, full_response={data}")
                raise HTTPException(
                    status_code=400,
                    detail=error_msg
                )
            
            return data
    
    # =========================================================================
    # JWT Session Management
    # =========================================================================
    
    def create_session_token(
        self,
        user_id: str,
        github_username: str,
    ) -> Tuple[str, int]:
        """Create a JWT session token.
        
        Note: GitHub token is NOT included in JWT for security.
        It's stored encrypted in the database and retrieved server-side when needed.
        """
        expires_in = self.settings.jwt_expiry_hours * 3600
        expires_at = datetime.now(timezone.utc) + timedelta(hours=self.settings.jwt_expiry_hours)
        
        payload = {
            "sub": user_id,
            "username": github_username,
            "exp": expires_at,
            "iat": datetime.now(timezone.utc),
        }
        
        token = jwt.encode(payload, self.settings.secret_key, algorithm="HS256")
        return token, expires_in
    
    def verify_session_token(self, token: str) -> dict:
        """Verify and decode a JWT session token."""
        try:
            payload = jwt.decode(
                token,
                self.settings.secret_key,
                algorithms=["HS256"],
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Token expired")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid token")
    
    # GitHub sign-in state: signed and time-limited, so it survives restarts and works across
    # replicas. The browser also checks it against the value it stored before redirecting,
    # which is what stops login CSRF (an attacker's own state is validly signed).
    GITHUB_STATE_MAX_AGE_SEC = 600

    def _github_state_mac(self, payload: str) -> str:
        import hashlib
        import hmac

        key = hashlib.sha256(f"github-oauth-state:{self.settings.secret_key}".encode()).digest()
        return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()

    def _sign_github_state(self) -> str:
        import time

        payload = f"{secrets.token_urlsafe(16)}.{int(time.time())}"
        return f"{payload}.{self._github_state_mac(payload)}"

    def _verify_github_state(self, state: str) -> bool:
        import hmac
        import time

        try:
            nonce, issued, mac = state.split(".")
            issued_at = int(issued)
        except (ValueError, AttributeError):
            return False
        if not hmac.compare_digest(mac, self._github_state_mac(f"{nonce}.{issued}")):
            return False
        age = time.time() - issued_at
        return -60 <= age <= self.GITHUB_STATE_MAX_AGE_SEC

    def verify_state(self, state: str, prefix: str = "") -> bool:
        """Verify an OAuth state token."""
        if prefix == "github":
            return self._verify_github_state(state or "")

        self._clean_expired_states()
        
        if state in self._pending_states:
            del self._pending_states[state]
            return True
        
        return False