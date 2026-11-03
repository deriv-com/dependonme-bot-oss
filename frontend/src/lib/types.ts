// =============================================================================
// User Types
// =============================================================================

export interface UserInfo {
  id: number;
  login: string;
  name?: string;
  avatar_url?: string;
  email?: string;
  slack_connected?: boolean;
  slack_user_id?: string;
  slack_username?: string;
  is_admin?: boolean;
  /** Service / ops: all org-scanned repos + bulk fix / dismiss / PR via org token */
  is_super_admin?: boolean;
  role?: string; // "user" | "admin" | "analytics_viewer"
}

// =============================================================================
// Repository Types
// =============================================================================

export interface RepositoryInfo {
  id: number;
  name: string;
  full_name: string;
  owner: string;
  private: boolean;
  default_branch: string;
  description?: string;
  has_admin_access: boolean;
}

export interface OtherSubscriber {
  github_username: string;
  avatar_url?: string;
}

export interface Repository {
  id: string;
  github_id: number;
  owner: string;
  name: string;
  full_name: string;
  private: boolean;
  default_branch: string;
  /** True when the repo is included in org-wide scanning (schedule is org-managed). */
  org_scan_included?: boolean;
  /** Last security scan time (from repository record; org scans do not use a subscription row). */
  last_scan_at?: string;
  subscription?: Subscription;
  /** Write actions (scan, bulk fix, PR, dismiss) allowed? Pinned-but-inaccessible repos are view-only. */
  can_write?: boolean;
  open_issues_count: number;
  critical_count: number;
  high_count: number;
  medium_count?: number;
  low_count?: number;
  other_subscribers?: OtherSubscriber[];
}

// =============================================================================
// Subscription Types
// =============================================================================

export type SubscriptionFrequency = "daily" | "weekly" | "monthly";

export interface Subscription {
  id: string;
  repository_id: string;
  frequency: SubscriptionFrequency;
  enabled: boolean;
  schedule_hour?: number;
  schedule_day_of_week?: number;
  schedule_day_of_month?: number;
  last_scan_at?: string;
  next_scan_at?: string;
  created_at: string;
}

// =============================================================================
// Security Issue Types
// =============================================================================

export type Severity = "critical" | "high" | "medium" | "low";
export type IssueType = "dependabot" | "secret_scanning" | "code_scanning";
export type IssueStatus = "open" | "dismissed" | "fixed" | "in_progress";
export type FixCategory =
  | "dependency_upgrade"
  | "config_change"
  | "code_refactor"
  | "secret_rotation"
  | "architecture_change";

export interface SecurityIssue {
  id: string;
  repository_id: string;
  repository_name: string;
  github_alert_number: number;
  github_html_url?: string;
  type: IssueType;
  severity: Severity;
  title: string;
  description: string;
  cve_id?: string;
  cwes?: string[];
  package_name?: string;
  vulnerable_version?: string;
  patched_version?: string;
  file_path?: string;
  line_number?: number;
  status: IssueStatus;
  dismissed_reason?: string;
  dismissed_at?: string;
  has_fix_suggestion: boolean;
  // PR info
  pr_url?: string;
  pr_merged?: boolean;
  // AI dismissal suggestion
  ai_dismissable?: boolean;
  ai_dismiss_reason?: string;
  ai_dismiss_explanation?: string;
  ai_dismiss_analysis_status?: "idle" | "analyzing" | "done";
  fix_generation_status?: "idle" | "generating" | "ready" | "failed";
  created_at: string;
  updated_at: string;
}

export interface SecurityIssueList {
  items: SecurityIssue[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

// =============================================================================
// Fix Types
// =============================================================================

export interface FixResponse {
  success: boolean;
  issue_id: string;
  processing?: boolean; // True if fix is being generated in background
  original_content?: string;
  fixed_content?: string;
  diff?: string;
  explanation?: string;
  category?: FixCategory;
  requires_review?: boolean;
  has_breaking_changes?: boolean;
  breaking_details?: string;
  no_changes_needed?: boolean;
  error?: string;
}

export interface CommitResponse {
  success: boolean;
  commit_sha?: string;
  commit_url?: string;
  error?: string;
}

export interface PRResponse {
  success: boolean;
  processing?: boolean;  // true when PR creation is running in background
  pr_number?: number;
  pr_url?: string;
  merged?: boolean;
  error?: string;
}

export interface PRStatusResponse {
  issue_id: string;
  pr_creation_status: "creating" | "done" | "error" | null;
  pr_url?: string | null;
  pr_number?: number | null;
  pr_merged?: boolean;
}

export interface DismissResponse {
  success: boolean;
  error?: string;
}

// =============================================================================
// Auth Types
// =============================================================================

export interface AuthTokenResponse {
  access_token: string;
  expires_in: number;
  user: UserInfo;
}

export interface AuthStatus {
  authenticated: boolean;
  user?: UserInfo;
}

// =============================================================================
// API Response Types
// =============================================================================

export interface HealthResponse {
  status: "healthy" | "partial" | "degraded";
  storage_connected: boolean;
  github_configured: boolean;
  slack_configured: boolean;
  ai_configured: boolean;
}
