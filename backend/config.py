"""Configuration management for the DependOnMe backend.

Every organisation-specific value (GitHub orgs, admins, Slack channels and users, LLM provider,
URLs, timezone, bot name) is read from the environment. Defaults are neutral: optional
integrations are off until configured. See ``.env.example`` for the full list.
"""

import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

logger = logging.getLogger(__name__)

# A list setting written in the environment as a comma-separated string ("a,b,c").
CsvList = Annotated[list[str], NoDecode]


def _split_csv(v, *, lower: bool = False) -> list[str]:
    """Parse a comma-separated env value (or a list) into a clean list of strings."""
    if v is None or v == "":
        return []
    if isinstance(v, str):
        items = v.split(",")
    elif isinstance(v, (list, tuple, set)):
        items = list(v)
    else:
        return []
    out = [str(x).strip() for x in items if str(x).strip()]
    return [x.lower() for x in out] if lower else out


def _parse_str_map(v) -> dict[str, str]:
    """Parse a JSON object (or dict) into ``{lowercase key: value}``; invalid input → ``{}``."""
    if v is None or v == "":
        return {}
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except json.JSONDecodeError:
            return {}
    if not isinstance(v, dict):
        return {}
    return {
        str(k).strip().lower(): str(val).strip()
        for k, val in v.items()
        if str(k).strip() and str(val).strip()
    }


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(Path(__file__).parent.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ------------------------------------------------------------------
    # Security
    # ------------------------------------------------------------------
    secret_key: str = ""  # REQUIRED: JWT signing key
    encryption_key: str = ""  # REQUIRED: token encryption key

    # GitHub logins that always get the admin role (seeded into the roles store at startup).
    # Env: ADMIN_GITHUB_LOGINS (comma-separated). Set at least one to administer a new install.
    ADMIN_USERS: CsvList = Field(default_factory=list, validation_alias="ADMIN_GITHUB_LOGINS")

    # GitHub logins with full visibility and app-backed actions on every org-scanned repository
    # (typically a service account). Not the same as admins unless listed in both.
    # Env: SUPER_ADMIN_GITHUB_LOGINS (comma-separated).
    super_admin_github_logins: CsvList = Field(default_factory=list)

    @field_validator("ADMIN_USERS", mode="before")
    @classmethod
    def parse_admin_users(cls, v):
        return _split_csv(v)

    @field_validator("super_admin_github_logins", mode="before")
    @classmethod
    def parse_super_admin_github_logins(cls, v):
        return _split_csv(v, lower=True)

    # ------------------------------------------------------------------
    # Branding
    # ------------------------------------------------------------------
    # Name the Slack agent uses for itself in prompts, DMs and pull request footers. Env: BOT_NAME
    bot_name: str = "DependOnMe"
    # Optional organisation name used in prompts and UI copy ("scans Acme's repositories").
    # Env: ORG_DISPLAY_NAME
    org_display_name: str = ""
    # Optional link to the project, shown in pull request footers. Empty = no link. Env: PROJECT_URL
    project_url: str = ""

    @field_validator("bot_name", mode="before")
    @classmethod
    def default_bot_name(cls, v):
        s = str(v or "").strip()
        return s or "DependOnMe"

    # Timezone for the org-scan schedule and day-based Slack threads. Env: SCHEDULE_TIMEZONE
    schedule_timezone: str = "UTC"

    @field_validator("schedule_timezone", mode="before")
    @classmethod
    def validate_schedule_timezone(cls, v):
        s = str(v or "").strip() or "UTC"
        try:
            ZoneInfo(s)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"SCHEDULE_TIMEZONE '{s}' is not a valid IANA timezone") from exc
        return s

    @property
    def schedule_tz(self) -> ZoneInfo:
        return ZoneInfo(self.schedule_timezone)

    # ------------------------------------------------------------------
    # LLM (any OpenAI-compatible endpoint: OpenAI, Anthropic, Azure, OpenRouter, LiteLLM, Ollama…)
    # ------------------------------------------------------------------
    # Empty key = AI features disabled. Env: LLM_API_KEY
    llm_api_key: str = ""
    # Empty = the OpenAI SDK default (https://api.openai.com/v1). Env: LLM_BASE_URL
    llm_base_url: str = ""
    # Required when LLM_API_KEY is set. Env: LLM_MODEL
    llm_model: str = ""
    # Extra HTTP headers for gateways that need them, as a JSON object. Env: LLM_EXTRA_HEADERS
    llm_extra_headers: dict[str, str] = Field(default_factory=dict)
    # Request timeout in seconds. Env: LLM_TIMEOUT_SEC
    llm_timeout_sec: float = 600.0

    @field_validator("llm_api_key", "llm_model", mode="before")
    @classmethod
    def strip_llm_strings(cls, v):
        return str(v or "").strip()

    @field_validator("llm_base_url", mode="before")
    @classmethod
    def strip_llm_base_url(cls, v):
        return str(v or "").strip().rstrip("/")

    @field_validator("llm_extra_headers", mode="before")
    @classmethod
    def parse_llm_extra_headers(cls, v):
        if v is None or v == "":
            return {}
        if isinstance(v, str):
            try:
                v = json.loads(v)
            except json.JSONDecodeError as exc:
                raise ValueError("LLM_EXTRA_HEADERS must be a JSON object") from exc
        if not isinstance(v, dict):
            raise ValueError("LLM_EXTRA_HEADERS must be a JSON object")
        return {str(k): str(val) for k, val in v.items()}

    @property
    def ai_configured(self) -> bool:
        return bool(self.llm_api_key and self.llm_model)

    # ------------------------------------------------------------------
    # GitHub
    # ------------------------------------------------------------------
    # OAuth app (user sign-in)
    github_client_id: str = ""
    github_client_secret: str = ""

    # GitHub App (org-scan operations)
    github_app_id: str = ""
    github_app_private_key: str = ""  # PEM content or path to a .pem file
    github_app_installation_id: str = ""  # Fallback installation ID (used when org not in the map)
    # Per-org installation IDs, JSON object keyed by org login (case-insensitive):
    # {"acme": "123", "acme-labs": "456"}. Env: GITHUB_APP_INSTALLATION_IDS
    github_app_installation_ids: dict[str, str] = Field(default_factory=dict)

    @field_validator("github_app_private_key", mode="before")
    @classmethod
    def load_github_app_private_key(cls, v):
        """Load the GitHub App private key from a path, or use it as-is if it is PEM content."""
        if not v or not isinstance(v, str):
            return ""
        v = v.strip()
        if not v:
            return ""
        # Secret managers often store PEMs on one line with literal "\n"; un-escape them.
        if "\\n" in v:
            v = v.replace("\\r\\n", "\n").replace("\\n", "\n").strip()
        if not v.startswith("-----BEGIN"):
            try:
                key_path = Path(v)
                if key_path.exists() and key_path.is_file():
                    return key_path.read_text().strip()
            except Exception:
                pass
        return v

    @field_validator("github_app_installation_ids", mode="before")
    @classmethod
    def parse_github_app_installation_ids(cls, v):
        return _parse_str_map(v)

    # DEPRECATED fallback: PAT for org-wide security scanning when no GitHub App is configured.
    # Classic PAT scopes: repo, security_events, read:org. Fine-grained: Metadata (R),
    # Administration (R), Contents (RW), Pull requests (RW), Dependabot / Secret scanning /
    # Code scanning alerts (RW). Env: GITHUB_ORG_SCAN_TOKEN
    github_org_scan_token: str = ""

    # Lock-file updater workflows (.github/workflows/*-lock-file-updater.yml). After a dependency
    # fix, the backend dispatches them in LOCKFILE_WORKFLOW_REPO (``owner/repo``, the repository
    # that hosts the workflows), using the GitHub App installation for that owner, or
    # LOCKFILE_DISPATCH_TOKEN (Actions: read/write on that repo). Empty repo = feature off.
    lockfile_workflow_repo: str = ""
    lockfile_dispatch_token: str = ""

    @field_validator("lockfile_workflow_repo", "lockfile_dispatch_token", mode="before")
    @classmethod
    def strip_lockfile_strings(cls, v):
        return str(v or "").strip()

    @property
    def lockfile_workflows_enabled(self) -> bool:
        has_token = bool(
            self.lockfile_dispatch_token or (self.github_app_id and self.github_app_private_key)
        )
        return has_token and "/" in self.lockfile_workflow_repo

    # ------------------------------------------------------------------
    # Org scan
    # ------------------------------------------------------------------
    # Organisations to scan. Env: ORG_SCAN_GITHUB_ORGS (comma-separated). Empty = org scan off.
    org_scan_github_orgs: CsvList = Field(default_factory=list)

    @field_validator("org_scan_github_orgs", mode="before")
    @classmethod
    def parse_org_scan_github_orgs(cls, v):
        return _split_csv(v)

    # When true, after each org-scanned repo is scanned, critical issues get an AI fix and a pull
    # request automatically. Off by default because it opens PRs without a person asking.
    org_scan_auto_critical_fix: bool = False

    # When True, more than one API replica may serve traffic while an org scan runs elsewhere;
    # stale cleanup then trusts heartbeat_at so one instance does not clear another's scan.
    org_scan_multi_instance: bool = False

    # GitHub logins never treated as maintainers (bots, service accounts, test users).
    # Env: ORG_SCAN_EXCLUDED_GITHUB_LOGINS (comma-separated).
    org_scan_excluded_github_logins: CsvList = Field(default_factory=list)

    @field_validator("org_scan_excluded_github_logins", mode="before")
    @classmethod
    def parse_org_scan_excluded_github_logins(cls, v):
        return _split_csv(v, lower=True)

    # Cap each of Dependabot / secret / code alert lists per repo per scan. 0 = no cap.
    org_scan_max_alerts_per_repo: int = Field(default=0, ge=0)
    # Testing / previews only: max repos scanned per GitHub org in one run. 0 = no limit.
    org_scan_max_repos_per_org: int = Field(default=0, ge=0)
    # Quick preview mode: scan one repository per configured organisation, then finish normally.
    org_scan_one_repo_per_org: bool = False

    # ------------------------------------------------------------------
    # Slack
    # ------------------------------------------------------------------
    slack_client_id: str = ""
    slack_client_secret: str = ""
    slack_signing_secret: str = ""
    # Bot User OAuth Token (xoxb-...) for the Slack Web API. Env: SLACK_BOT_TOKEN
    slack_bot_token: str = ""
    # App-Level Token (xapp-...) with connections:write for Socket Mode. Empty = Slack agent off.
    slack_app_token: str = ""
    # Channel @mentions and thread replies that only talk ABOUT the bot get an emoji reaction
    # instead of an answer (services/slack_mention_triage.py).
    slack_mention_triage_enabled: bool = True

    @field_validator("slack_bot_token", "slack_app_token", mode="before")
    @classmethod
    def normalize_slack_tokens(cls, v):
        """Strip whitespace / quotes from .env so xoxb-... / xapp-... is recognised."""
        if v is None:
            return ""
        if isinstance(v, str):
            return v.strip().strip('"').strip("'")
        return v

    # Workspace roster background sync interval and initial delay (seconds).
    slack_roster_refresh_interval_sec: int = 21600
    slack_roster_initial_delay_sec: int = 30

    # Channel for org-scan digests and critical autofix notifications. Plain name, #name, or
    # channel ID. The bot must be in the channel. Empty = no channel posts.
    slack_org_scan_notify_channel: str = ""
    # Optional per-GitHub-org overrides, JSON object {org login: channel}.
    slack_org_scan_notify_channels: dict[str, str] = Field(default_factory=dict)

    @field_validator("slack_org_scan_notify_channels", mode="before")
    @classmethod
    def parse_slack_org_scan_notify_channels(cls, v):
        return _parse_str_map(v)

    # Channel that mirrors what maintainers do through the Slack agent (fix triggered, PR opened,
    # alerts muted, maintainer opt-out). Empty disables the mirror.
    slack_activity_alerts_channel: str = ""

    # Slack member ID people are pointed to when their GitHub and Slack accounts cannot be
    # matched. Empty = generic "ask an admin" wording. Env: SLACK_SUPPORT_CONTACT_ID
    slack_support_contact_id: str = ""
    # Slack member ID tagged when a maintainer confirms a stale repository can be archived.
    # Empty = no one tagged. Env: STALE_ARCHIVE_NOTIFY_SLACK_USER_ID
    stale_archive_notify_slack_user_id: str = ""

    @field_validator(
        "slack_activity_alerts_channel",
        "slack_org_scan_notify_channel",
        "slack_org_scan_dm_test_user_id",
        "slack_support_contact_id",
        "stale_archive_notify_slack_user_id",
        mode="before",
    )
    @classmethod
    def strip_slack_ids(cls, v):
        return str(v or "").strip()

    # When set (Slack member ID), org-scan digest DMs go only to this user instead of mapped
    # maintainers (local / QA testing).
    slack_org_scan_dm_test_user_id: str = ""

    # When a Slack agent list shows at most this many repositories, each is re-checked on GitHub
    # and rescanned before answering. 0 disables the refresh.
    slack_list_rescan_max_repos: int = 15

    # ------------------------------------------------------------------
    # App
    # ------------------------------------------------------------------
    debug: bool = False
    frontend_url: str = "http://localhost:4321"
    backend_url: str = "http://localhost:8000"
    cors_origins: CsvList = [
        "http://localhost:4321",
        "http://127.0.0.1:4321",
    ]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v):
        if isinstance(v, str):
            if v.strip().startswith("["):
                return json.loads(v)
            return _split_csv(v)
        return v

    # Storage: Google Cloud Storage bucket for data files.
    gcs_bucket_name: str = ""

    @field_validator("gcs_bucket_name", mode="after")
    @classmethod
    def validate_gcs_bucket_name(cls, v):
        if not v:
            return v
        v = v.strip()
        if len(v) < 3 or len(v) > 63:
            raise ValueError(f"GCS_BUCKET_NAME must be 3-63 characters long. Got: {len(v)}")
        if not v[0].isalnum() or not v[-1].isalnum():
            raise ValueError("GCS_BUCKET_NAME must start and end with a letter or number.")
        if not re.match(r"^[a-z0-9_.-]+$", v, re.IGNORECASE):
            raise ValueError(
                "GCS_BUCKET_NAME can only contain letters, numbers, dots, hyphens and underscores."
            )
        return v

    # When false, this process does not open a Slack Socket Mode websocket or compete for the
    # background-worker lease (scheduled org scans). Auto-disabled when DEBUG=true or the URLs
    # point at localhost, unless set explicitly. Env: ENABLE_REMOTE_SOCKETS
    enable_remote_sockets: bool = True

    # Per-user hourly limits on actions that spend LLM tokens or GitHub API quota. 0 = no limit.
    # Counted in memory per backend replica. Env: RATE_LIMIT_AI_PER_HOUR (fix generation, bulk
    # fixes, dismiss analysis), RATE_LIMIT_SCAN_PER_HOUR (manual repository scans),
    # RATE_LIMIT_SLACK_TURNS_PER_HOUR (messages and button clicks handled by the Slack agent).
    rate_limit_ai_per_hour: int = Field(default=30, ge=0)
    rate_limit_scan_per_hour: int = Field(default=30, ge=0)
    rate_limit_slack_turns_per_hour: int = Field(default=60, ge=0)

    # JWT
    jwt_expiry_hours: int = 24
    refresh_token_expiry_days: int = 30

    @model_validator(mode="after")
    def resolve_enable_remote_sockets(self):
        """Keep sockets on in production; auto-disable for local backends unless overridden."""
        if "enable_remote_sockets" in self.model_fields_set:
            return self
        urls = f"{self.frontend_url} {self.backend_url}".lower()
        if self.debug or "localhost" in urls or "127.0.0.1" in urls:
            self.enable_remote_sockets = False
        return self

    def feature_summary(self) -> dict[str, bool]:
        """Which optional integrations are configured (logged once at startup)."""
        return {
            "ai": self.ai_configured,
            "github_app": bool(self.github_app_id and self.github_app_private_key),
            "org_scan": bool(self.org_scan_github_orgs),
            "org_scan_auto_critical_fix": self.org_scan_auto_critical_fix,
            "slack_bot": bool(self.slack_bot_token),
            "slack_agent": bool(self.slack_app_token) and self.enable_remote_sockets,
            "slack_activity_alerts": bool(self.slack_activity_alerts_channel),
            "lockfile_workflows": self.lockfile_workflows_enabled,
        }


# SECRET_KEY signs session tokens and ENCRYPTION_KEY derives the key that encrypts stored
# GitHub/Slack tokens; short values are guessable offline.
MIN_KEY_LENGTH = 32


@lru_cache
def get_settings() -> Settings:
    """Get the cached settings instance."""
    settings = Settings()

    if not settings.secret_key:
        raise ValueError(
            "SECURITY ERROR: SECRET_KEY is required. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    if not settings.encryption_key:
        raise ValueError(
            "SECURITY ERROR: ENCRYPTION_KEY is required. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    for name, value in (("SECRET_KEY", settings.secret_key), ("ENCRYPTION_KEY", settings.encryption_key)):
        if len(value) < MIN_KEY_LENGTH:
            raise ValueError(
                f"SECURITY ERROR: {name} must be at least {MIN_KEY_LENGTH} characters. "
                "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
            )
    if settings.llm_api_key and not settings.llm_model:
        raise ValueError("LLM_MODEL is required when LLM_API_KEY is set.")

    if not settings.gcs_bucket_name:
        logger.warning("[Config] GCS_BUCKET_NAME is not set; data storage will not work.")
    if not settings.ADMIN_USERS:
        logger.warning("[Config] ADMIN_GITHUB_LOGINS is empty; no one has the admin role yet.")

    return settings
