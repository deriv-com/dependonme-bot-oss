"""Models package - Pydantic schemas and JSON storage."""

from .schemas import (
    # Enums
    Severity,
    IssueType,
    IssueStatus,
    SubscriptionFrequency,
    FixCategory,
    # User schemas
    UserInfo,
    UserCreate,
    UserResponse,
    # Repository schemas
    RepositoryInfo,
    RepositoryResponse,
    OtherSubscriber,
    # Subscription schemas
    SubscriptionCreate,
    SubscriptionUpdate,
    SubscriptionResponse,
    # Security Issue schemas
    SecurityIssueResponse,
    SecurityIssueListResponse,
    # Fix schemas
    FixRequest,
    FixResponse,
    CommitRequest,
    CommitResponse,
    PRRequest,
    PRResponse,
    DismissRequest,
    DismissResponse,
    # Auth schemas
    OAuthLoginResponse,
    OAuthCallbackRequest,
    AuthTokenResponse,
    AuthStatusResponse,
    SlackConnectResponse,
    # Health
    HealthResponse,
)

from .json_store import (
    # Data classes
    User,
    Repository,
    Subscription,
    SecurityIssue,
    FixSuggestion,
    AuditLog,
    BulkFixSuggestion,
    # Stores
    users_store,
    repositories_store,
    subscriptions_store,
    security_issues_store,
    fix_suggestions_store,
    audit_logs_store,
    bulk_fix_suggestions_store,
    roles_store,
    admin_audit_store,
    maintainer_slack_mappings_store,
    # Helpers
    generate_id,
    now_iso,
    dict_to_user,
    dict_to_repository,
    dict_to_subscription,
    dict_to_security_issue,
    dict_to_fix_suggestion,
    dict_to_bulk_fix_suggestion,
)

__all__ = [
    # Enums
    "Severity",
    "IssueType",
    "IssueStatus",
    "SubscriptionFrequency",
    "FixCategory",
    # User
    "UserInfo",
    "UserCreate",
    "UserResponse",
    # Repository
    "RepositoryInfo",
    "RepositoryResponse",
    "OtherSubscriber",
    # Subscription
    "SubscriptionCreate",
    "SubscriptionUpdate",
    "SubscriptionResponse",
    # Security Issue
    "SecurityIssueResponse",
    "SecurityIssueListResponse",
    # Fix
    "FixRequest",
    "FixResponse",
    "CommitRequest",
    "CommitResponse",
    "PRRequest",
    "PRResponse",
    "DismissRequest",
    "DismissResponse",
    # Auth
    "OAuthLoginResponse",
    "OAuthCallbackRequest",
    "AuthTokenResponse",
    "AuthStatusResponse",
    "SlackConnectResponse",
    # Health
    "HealthResponse",
    # Data classes
    "User",
    "Repository",
    "Subscription",
    "SecurityIssue",
    "FixSuggestion",
    "AuditLog",
    "BulkFixSuggestion",
    # Stores
    "users_store",
    "repositories_store",
    "subscriptions_store",
    "security_issues_store",
    "fix_suggestions_store",
    "audit_logs_store",
    "bulk_fix_suggestions_store",
    "roles_store",
    "admin_audit_store",
    "maintainer_slack_mappings_store",
    # Helpers
    "generate_id",
    "now_iso",
    "dict_to_user",
    "dict_to_repository",
    "dict_to_subscription",
    "dict_to_security_issue",
    "dict_to_fix_suggestion",
    "dict_to_bulk_fix_suggestion",
]
