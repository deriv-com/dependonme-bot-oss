"""Pydantic schemas for API requests and responses."""

from datetime import datetime
from enum import Enum
from typing import Optional, List
from pydantic import BaseModel, Field


# =============================================================================
# Enums
# =============================================================================

class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class IssueType(str, Enum):
    dependabot = "dependabot"
    secret_scanning = "secret_scanning"
    code_scanning = "code_scanning"


class IssueStatus(str, Enum):
    open = "open"
    in_progress = "in_progress"
    fixed = "fixed"
    dismissed = "dismissed"


class SubscriptionFrequency(str, Enum):
    daily = "daily"
    weekly = "weekly"
    monthly = "monthly"


class FixCategory(str, Enum):
    dependency_update = "dependency_update"
    secret_removal = "secret_removal"
    code_fix = "code_fix"
    configuration = "configuration"


# =============================================================================
# User Schemas
# =============================================================================

class UserInfo(BaseModel):
    """GitHub user information."""
    id: int
    login: str
    name: Optional[str] = None
    avatar_url: Optional[str] = None
    email: Optional[str] = None


class UserCreate(BaseModel):
    """User creation payload."""
    github_id: int
    github_username: str
    email: Optional[str] = None
    avatar_url: Optional[str] = None
    name: Optional[str] = None


class UserResponse(BaseModel):
    """User response model."""
    id: str
    github_username: str
    email: Optional[str] = None
    avatar_url: Optional[str] = None
    name: Optional[str] = None
    slack_connected: bool = False
    slack_user_id: Optional[str] = None
    slack_team_name: Optional[str] = None
    slack_username: Optional[str] = None
    slack_display_name: Optional[str] = None
    slack_avatar: Optional[str] = None
    created_at: str
    is_admin: bool = False
    is_super_admin: bool = False
    role: str = "user"  # user | admin | analytics_viewer


# =============================================================================
# Repository Schemas
# =============================================================================

class RepositoryInfo(BaseModel):
    """Repository information from GitHub."""
    id: int
    owner: str
    name: str
    full_name: str
    private: bool
    default_branch: str = "main"
    permissions: dict = Field(default_factory=dict)
    html_url: Optional[str] = None
    description: Optional[str] = None
    has_admin_access: bool = False


class OtherSubscriber(BaseModel):
    """Information about another user subscribed to the same repository."""
    github_username: str
    avatar_url: Optional[str] = None


class RepositoryResponse(BaseModel):
    """Repository response with subscription info."""
    id: str
    github_id: int
    owner: str
    name: str
    full_name: str
    private: bool
    default_branch: str = "main"
    org_scan_included: bool = False
    last_scan_at: Optional[str] = None
    subscription: Optional["SubscriptionResponse"] = None
    # Whether the current user may run write actions (scan, bulk fix, PR, dismiss) on this
    # repo. Pinning/searching a repo grants read only — the UI hides write actions when False.
    can_write: bool = True
    open_issues_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    other_subscribers: List[OtherSubscriber] = []  # Other users subscribed to this repo


# =============================================================================
# Subscription Schemas
# =============================================================================

class SubscriptionCreate(BaseModel):
    """Subscription creation payload."""
    repository_id: str
    frequency: SubscriptionFrequency = SubscriptionFrequency.weekly
    schedule_hour: int = 9  # Hour of day to run scan (0-23, UTC)
    schedule_day_of_week: Optional[int] = None  # Day of week for weekly scans (0=Monday, 6=Sunday)
    schedule_day_of_month: Optional[int] = None  # Day of month for monthly scans (1-31)


class SubscriptionUpdate(BaseModel):
    """Subscription update payload."""
    frequency: Optional[SubscriptionFrequency] = None
    enabled: Optional[bool] = None
    schedule_hour: Optional[int] = None
    schedule_day_of_week: Optional[int] = None
    schedule_day_of_month: Optional[int] = None


class SubscriptionResponse(BaseModel):
    """Subscription response model."""
    id: str
    repository_id: str
    frequency: str
    enabled: bool = True
    schedule_hour: int = 9
    schedule_day_of_week: Optional[int] = None
    schedule_day_of_month: Optional[int] = None
    last_scan_at: Optional[str] = None
    next_scan_at: Optional[str] = None
    created_at: str


# =============================================================================
# Security Issue Schemas
# =============================================================================

class SecurityIssueResponse(BaseModel):
    """Security issue response model."""
    id: str
    repository_id: str
    repository_name: str
    github_alert_number: int
    github_html_url: Optional[str] = None
    type: str
    severity: str
    title: str
    description: str = ""
    cve_id: Optional[str] = None
    cwes: Optional[List[str]] = None
    package_name: Optional[str] = None
    vulnerable_version: Optional[str] = None
    patched_version: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    status: str
    dismissed_reason: Optional[str] = None
    dismissed_at: Optional[str] = None
    has_fix_suggestion: bool = False
    # PR info (if created)
    pr_url: Optional[str] = None
    pr_merged: bool = False
    # AI dismissal suggestion
    ai_dismissable: bool = False
    ai_dismiss_reason: Optional[str] = None
    ai_dismiss_explanation: Optional[str] = None
    ai_dismiss_analysis_status: Optional[str] = None  # "idle", "analyzing", "done"
    fix_generation_status: Optional[str] = None  # "idle", "generating", "ready", "failed"
    created_at: str
    updated_at: str


class SecurityIssueListResponse(BaseModel):
    """Paginated list of security issues."""
    items: List[SecurityIssueResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


# =============================================================================
# Fix Schemas
# =============================================================================

class FixRequest(BaseModel):
    """Request to generate a fix."""
    regenerate: bool = False
    instructions: Optional[str] = None


class FixResponse(BaseModel):
    """Fix generation response."""
    success: bool
    issue_id: str
    processing: bool = False  # True if fix is being generated in background
    original_content: Optional[str] = None
    fixed_content: Optional[str] = None
    diff: Optional[str] = None
    explanation: Optional[str] = None
    category: Optional[FixCategory] = None
    requires_review: bool = True
    has_breaking_changes: bool = False
    breaking_details: Optional[str] = None
    no_changes_needed: bool = False
    error: Optional[str] = None


class CommitRequest(BaseModel):
    """Request to commit a fix."""
    issue_id: str


class CommitResponse(BaseModel):
    """Commit response."""
    success: bool
    commit_sha: Optional[str] = None
    commit_url: Optional[str] = None
    error: Optional[str] = None


class PRRequest(BaseModel):
    """Request to create a pull request."""
    auto_merge: bool = Field(
        False,
        description="Whether to automatically merge the PR after creation"
    )


class PRResponse(BaseModel):
    """Pull request response."""
    success: bool
    processing: bool = False  # True when PR creation is running in background
    pr_number: Optional[int] = None
    pr_url: Optional[str] = None
    merged: bool = False
    error: Optional[str] = None


class DismissRequest(BaseModel):
    """Request to dismiss an issue."""
    reason: str = Field(
        ...,
        description="Reason for dismissal",
        examples=["fix_started", "no_bandwidth", "tolerable_risk", "inaccurate", "not_used", "false_positive", "wont_fix", "revoked", "used_in_tests"]
    )
    comment: Optional[str] = Field(
        None,
        description="Optional comment for the dismissal"
    )


class DismissResponse(BaseModel):
    """Dismiss response."""
    success: bool
    error: Optional[str] = None


# =============================================================================
# Auth Schemas
# =============================================================================

class OAuthLoginResponse(BaseModel):
    """OAuth login URL response."""
    auth_url: str
    state: str


class OAuthCallbackRequest(BaseModel):
    """OAuth callback request."""
    code: str
    state: Optional[str] = None


class AuthTokenResponse(BaseModel):
    """Authentication token response."""
    access_token: str
    expires_in: int
    user: UserInfo


class AuthStatusResponse(BaseModel):
    """Authentication status response."""
    authenticated: bool
    user: Optional[UserInfo] = None


class SlackConnectResponse(BaseModel):
    """Slack OAuth URL response."""
    auth_url: str
    state: str


# =============================================================================
# Health Schema
# =============================================================================

class HealthResponse(BaseModel):
    """Health check response."""
    status: str  # "healthy", "partial" (GitHub sign-in not configured), "degraded" (storage unreachable)
    storage_connected: bool = False
    github_configured: bool = False
    slack_configured: bool = False
    ai_configured: bool = False


# Update forward references
RepositoryResponse.model_rebuild()
