/**
 * API client for the Dependonme backend.
 */

import type {
  UserInfo as User,
  Repository,
  RepositoryInfo,
  SecurityIssue,
  SecurityIssueList,
  Subscription,
  FixResponse,
  CommitResponse,
  PRResponse,
  DismissResponse,
  AuthTokenResponse,
  HealthResponse,
  SubscriptionFrequency,
  Severity,
  IssueType,
  IssueStatus,
} from "./types";
import { getAuthToken } from "./auth";
import { saveReturnPathAfterAuth } from "./postLoginRedirect";

/**
 * Base URL for API fetches (paths are like `/admin/...` — this value must include `/api`).
 *
 * - **Production:** `VITE_API_URL` at build time, or same-origin `/api`.
 * - **Development:** Defaults to `http://localhost:8000/api` so traffic **skips the Vite proxy**.
 *   The dev proxy can truncate large JSON bodies (~400KB+), which breaks `GET /admin/org-repositories`
 *   (200 in uvicorn logs but `response.json()` fails / DevTools shows "Failed to load response data").
 *   Set `VITE_API_URL=/api` in `.env` if you intentionally want the proxy (e.g. custom backend host).
 */
function resolveApiBase(): string {
  const raw = (import.meta.env.VITE_API_URL ?? "").trim().replace(/\/$/, "");
  if (raw) {
    if (raw.startsWith("/")) {
      return raw;
    }
    if (raw.startsWith("http://") || raw.startsWith("https://")) {
      try {
        const u = new URL(raw);
        if (u.pathname === "" || u.pathname === "/") {
          return `${u.origin}/api`;
        }
      } catch {
        /* use raw below */
      }
    }
    return raw;
  }
  if (import.meta.env.DEV) {
    // Only default to the direct backend URL when the page itself is on localhost.
    // Behind a local vhost (e.g. https://dependonme.local), calling localhost:8000
    // cross-origin breaks the OAuth callback on CORS — same-origin `/api` goes through
    // nginx straight to uvicorn (no Vite proxy, so no body-truncation concern).
    const host = window.location.hostname;
    if (host === "localhost" || host === "127.0.0.1") {
      return "http://localhost:8000/api";
    }
  }
  return "/api";
}

const API_BASE = resolveApiBase();

function getHeaders(): HeadersInit {
  const headers: HeadersInit = {
    "Content-Type": "application/json",
  };

  const token = getAuthToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  return headers;
}

function clearAllAuthData(): void {
  // Clear all auth-related localStorage items
  localStorage.removeItem("dependonme_token");
  localStorage.removeItem("dependonme_user");
  localStorage.removeItem("auth_token"); // legacy key just in case
  // Clear any cached data
  localStorage.removeItem("repos_cache");
  localStorage.removeItem("api_cache");
}

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const error = await response
      .json()
      .catch(() => ({ detail: "Unknown error" }));

    const errorMessage = error.detail || `HTTP error ${response.status}`;

    // Check for token expiry or unauthorized errors
    // Only redirect if not already on login/callback page to prevent loops
    const path = window.location.pathname;
    const isAuthPage =
      path === "/login" ||
      path === "/auth/callback" ||
      path === "/auth/slack/callback" ||
      path === "/";

    // Auto-logout only for auth failures (not for 500s — a single endpoint error shouldn't log the user out)
    if (
      !isAuthPage &&
      (response.status === 401 ||
        errorMessage.toLowerCase().includes("token expired") ||
        errorMessage.toLowerCase().includes("invalid token") ||
        errorMessage.toLowerCase().includes("not authenticated"))
    ) {
      saveReturnPathAfterAuth(
        `${window.location.pathname}${window.location.search}`,
        "replace",
      );
      clearAllAuthData();
      window.location.replace("/");
      throw new Error("Session expired. Please log in again.");
    }
    
    // Check for SAML enforcement errors - provide helpful guidance
    if (
      errorMessage.toLowerCase().includes("saml enforcement") ||
      errorMessage.toLowerCase().includes("organization saml") ||
      errorMessage.toLowerCase().includes("must grant your oauth token")
    ) {
      throw new Error(
        "This repository is protected by organization SAML enforcement. " +
        "Please re-authenticate through the app to grant access to your organization. " +
        "You may also need to authorize the token at https://github.com/settings/tokens"
      );
    }

    throw new Error(errorMessage);
  }
  const text = await response.text();
  if (!text) {
    throw new Error(`Empty response body (HTTP ${response.status})`);
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    const snip = text.length > 240 ? `${text.slice(0, 240)}…` : text;
    throw new Error(
      `Invalid JSON from API (HTTP ${response.status}). If this is a large admin response in dev, ` +
        `ensure API calls use the backend directly (default http://localhost:8000/api). Body starts with: ${snip}`,
    );
  }
}

// =============================================================================
// Health Check
// =============================================================================

export async function checkHealth(): Promise<HealthResponse> {
  const response = await fetch(`${API_BASE}/health`);
  return handleResponse<HealthResponse>(response);
}

// =============================================================================
// Version
// =============================================================================

export interface VersionResponse {
  backend: string;
}

export async function getVersion(): Promise<VersionResponse> {
  const response = await fetch(`${API_BASE}/version`);
  return handleResponse<VersionResponse>(response);
}

// =============================================================================
// Public config (unauthenticated branding / deployment info)
// =============================================================================

/** GET /config/public — deployment-specific names shown in the UI. */
export interface PublicConfig {
  /** Name the bot/app goes by in the UI and in Slack. */
  bot_name: string;
  /** Organization name shown in the UI (may be empty). */
  org_display_name: string;
  /** Link to the project (e.g. its source repository); may be empty. */
  project_url: string;
  /** IANA timezone the org-scan schedule runs in (e.g. "UTC"). */
  schedule_timezone: string;
}

export async function getPublicConfig(): Promise<PublicConfig> {
  const response = await fetch(`${API_BASE}/config/public`);
  if (!response.ok) {
    throw new Error(`HTTP error ${response.status}`);
  }
  return (await response.json()) as PublicConfig;
}

// =============================================================================
// Authentication
// =============================================================================

export async function getGitHubLoginUrl(): Promise<{
  auth_url: string;
  state: string;
}> {
  const response = await fetch(`${API_BASE}/auth/github/login`);
  return handleResponse(response);
}

export async function exchangeGitHubCode(
  code: string,
  state?: string,
): Promise<AuthTokenResponse> {
  const response = await fetch(`${API_BASE}/auth/github/callback`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, state }),
  });
  return handleResponse<AuthTokenResponse>(response);
}

/** End the session on the server so the stored token stops working. Never throws. */
export async function logoutSession(): Promise<void> {
  try {
    await fetch(`${API_BASE}/auth/logout`, { method: "POST", headers: getHeaders() });
  } catch {
    // Offline or already signed out: the local sign-out still happens.
  }
}

export async function getSlackConnectUrl(): Promise<{
  auth_url: string;
  state: string;
}> {
  // Security: Backend uses authenticated user's ID from JWT token
  const response = await fetch(`${API_BASE}/auth/slack/connect`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function disconnectSlack(): Promise<void> {
  // Security: Backend uses authenticated user's ID from JWT token
  const response = await fetch(`${API_BASE}/auth/slack/disconnect`, {
    method: "DELETE",
    headers: getHeaders(),
  });
  if (!response.ok) {
    throw new Error("Failed to disconnect Slack");
  }
}

export async function exchangeSlackCode(
  code: string,
  state: string,
): Promise<{ success: boolean; message: string }> {
  const response = await fetch(
    `${API_BASE}/auth/slack/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
    {
      method: "POST",
      headers: getHeaders(),
    },
  );
  return handleResponse(response);
}

export interface UserProfile {
  id: string;
  github_username: string;
  email?: string;
  avatar_url?: string;
  name?: string;
  slack_connected: boolean;
  slack_user_id?: string;
  slack_team_name?: string;
  slack_username?: string;
  slack_display_name?: string;
  slack_avatar?: string;
  created_at: string;
  is_admin: boolean;
  /** Full org-scanned repo access + org PAT actions (service account). */
  is_super_admin?: boolean;
  role: string; // "user" | "admin" | "analytics_viewer"
}

export async function getUserProfile(): Promise<UserProfile> {
  const response = await fetch(`${API_BASE}/auth/profile`, {
    headers: getHeaders(),
  });
  const data = await handleResponse<UserProfile>(response);
  return data;
}

export interface GitHubOrganization {
  id: number;
  login: string;
  name: string;
  avatar_url?: string;
  description?: string;
  has_oauth_approval: boolean;
}

export async function getGitHubOrganizations(): Promise<GitHubOrganization[]> {
  const response = await fetch(`${API_BASE}/auth/github/organizations`, {
    headers: getHeaders(),
  });
  return handleResponse<GitHubOrganization[]>(response);
}

// =============================================================================
// Repositories
// =============================================================================

export async function getAvailableRepos(
  page: number = 1,
  perPage: number = 50,
): Promise<RepositoryInfo[]> {
  const response = await fetch(
    `${API_BASE}/repos/available?page=${page}&per_page=${perPage}`,
    { headers: getHeaders() },
  );
  return handleResponse<RepositoryInfo[]>(response);
}

// eslint-disable-next-line import/order
import { getMyRepoNames } from "./myRepos";

/** Search ALL org-scanned repositories by name (org members only) — not just repos the user's OAuth token can see. */
export async function searchRepos(
  query: string,
  perPage: number = 30,
): Promise<Repository[]> {
  const response = await fetch(
    `${API_BASE}/repos/search?q=${encodeURIComponent(query)}&per_page=${perPage}`,
    { headers: getHeaders() },
  );
  return handleResponse<Repository[]>(response);
}

/** One row of the one-shot org repo directory (GET /repos/directory). */
export interface RepoDirectoryEntry {
  id: string;
  github_id: number;
  owner: string;
  name: string;
  full_name: string;
  private: boolean;
  open_issues_count: number;
}

const REPO_DIRECTORY_CACHE_KEY = "dependonme_repo_directory_v1";
const REPO_DIRECTORY_TTL_MS = 60 * 60 * 1000; // matches the backend's hourly cache

/**
 * Every org-scanned repo in one shot, for instant client-side search — no per-keystroke
 * requests. Cached in localStorage for an hour (the backend caches its side hourly too).
 */
export async function getRepoDirectory(): Promise<RepoDirectoryEntry[]> {
  try {
    const raw = localStorage.getItem(REPO_DIRECTORY_CACHE_KEY);
    if (raw) {
      const cached = JSON.parse(raw);
      if (
        Array.isArray(cached?.entries) &&
        typeof cached?.at === "number" &&
        Date.now() - cached.at < REPO_DIRECTORY_TTL_MS
      ) {
        return cached.entries as RepoDirectoryEntry[];
      }
    }
  } catch {
    /* fall through to network */
  }
  const response = await fetch(`${API_BASE}/repos/directory`, {
    headers: getHeaders(),
  });
  const entries = await handleResponse<RepoDirectoryEntry[]>(response);
  try {
    localStorage.setItem(
      REPO_DIRECTORY_CACHE_KEY,
      JSON.stringify({ at: Date.now(), entries }),
    );
  } catch {
    /* cache is best-effort (quota) */
  }
  return entries;
}

/**
 * List the user's repos. `names` is the pinned localStorage list (see lib/myRepos.ts);
 * `ids`/`issue` let deep links (?bulkFix=, ?open=) resolve repos not pinned yet.
 * Without any of them, normal accounts only get repos with a legacy subscription.
 */
export async function getSubscribedRepos(options?: {
  names?: string[];
  ids?: string[];
  issue?: string;
}): Promise<Repository[]> {
  const params = new URLSearchParams();
  const names = options?.names ?? getMyRepoNames();
  if (names.length) params.set("names", names.join(","));
  if (options?.ids?.length) params.set("ids", options.ids.join(","));
  if (options?.issue) params.set("issue", options.issue);
  const qs = params.toString();
  const response = await fetch(`${API_BASE}/repos${qs ? `?${qs}` : ""}`, {
    headers: getHeaders(),
    cache: "no-store",
  });
  return handleResponse<Repository[]>(response);
}

export async function subscribeRepoByUrl(
  url: string,
  frequency: "daily" | "weekly" | "monthly" = "daily",
  scheduleHour: number = 9,
  scheduleDayOfWeek?: number,
  scheduleDayOfMonth?: number,
): Promise<Repository> {
  const params = new URLSearchParams({
    frequency,
    schedule_hour: scheduleHour.toString(),
  });
  
  if (scheduleDayOfWeek !== undefined) {
    params.append("schedule_day_of_week", scheduleDayOfWeek.toString());
  }
  if (scheduleDayOfMonth !== undefined) {
    params.append("schedule_day_of_month", scheduleDayOfMonth.toString());
  }

  const response = await fetch(
    `${API_BASE}/repos/subscribe-by-url?${params.toString()}`,
    {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ url }),
    },
  );
  return handleResponse<Repository>(response);
}

export async function subscribeRepo(
  owner: string,
  repo: string,
  frequency: SubscriptionFrequency = "daily",
  scheduleHour?: number,
  scheduleDayOfWeek?: number,
  scheduleDayOfMonth?: number,
): Promise<Repository> {
  const params = new URLSearchParams({ frequency });

  if (scheduleHour !== undefined) {
    params.append("schedule_hour", scheduleHour.toString());
  }
  if (scheduleDayOfWeek !== undefined) {
    params.append("schedule_day_of_week", scheduleDayOfWeek.toString());
  }
  if (scheduleDayOfMonth !== undefined) {
    params.append("schedule_day_of_month", scheduleDayOfMonth.toString());
  }

  const response = await fetch(
    `${API_BASE}/repos/${owner}/${repo}/subscribe?${params.toString()}`,
    {
      method: "POST",
      headers: getHeaders(),
    },
  );
  return handleResponse<Repository>(response);
}

export async function unsubscribeRepo(
  owner: string,
  repo: string,
): Promise<void> {
  const response = await fetch(
    `${API_BASE}/repos/${owner}/${repo}/unsubscribe`,
    {
      method: "DELETE",
      headers: getHeaders(),
    },
  );
  if (!response.ok) {
    const error = await response
      .json()
      .catch(() => ({ detail: "Unknown error" }));
    throw new Error(error.detail || "Failed to unsubscribe");
  }
}

export async function scanRepo(
  owner: string,
  repo: string,
): Promise<{
  success: boolean;
  issues_found: number;
  by_type: {
    dependabot: number;
    secret_scanning: number;
    code_scanning: number;
  };
  archived_removed?: boolean;
  message?: string;
}> {
  const response = await fetch(`${API_BASE}/repos/${owner}/${repo}/scan`, {
    method: "POST",
    headers: getHeaders(),
  });
  const data = await handleResponse<{
    success: boolean;
    issues_found: number;
    by_type: {
      dependabot: number;
      secret_scanning: number;
      code_scanning: number;
    };
    archived_removed?: boolean;
    message?: string;
  }>(response);

  return data;
}

export interface BulkFixPromptResponse {
  success: boolean;
  has_issues: boolean;
  prompt: string | null;
  issues: SecurityIssue[];
  files: Record<string, {
    content: string | null;
    error?: string;
    issue_ids: string[];
    issue_count: number;
  }>;
  stats: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  repository?: {
    id: string;
    full_name: string;
    owner: string;
    name: string;
  };
  message?: string;
}

export interface BulkFixGenerateResponse {
  success: boolean;
  processing?: boolean;
  fixes?: Record<string, string>;  // {path: content}
  summary?: string;
  files_count?: number;
  issues_count?: number;
  stats?: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  error?: string;
}

export interface BulkFixCreatePRResponse {
  success: boolean;
  processing?: boolean;  // true when PR creation is running in background
  pr_url?: string;
  pr_number?: number;
  files_modified?: number;
  issues_fixed?: number;
  summary?: string;
  error?: string;
  message?: string;
}

export interface BulkFixClosePRResponse {
  success: boolean;
  message?: string;
  error?: string;
}

export async function getBulkFixState(
  repositoryId: string
): Promise<{
  success: boolean;
  has_state: boolean;
  state: {
    status: string;
    fixes: Record<string, string> | null;
    summary: string | null;
    stats: { total: number; critical: number; high: number; medium: number; low: number } | null;
    pr_url: string | null;
    pr_number: number | null;
    error_message: string | null;
  } | null;
}> {
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-state`,
    {
      method: "GET",
      headers: getHeaders(),
    }
  );
  return handleResponse(response);
}

export async function getBulkFixPrompt(
  repositoryId: string,
  options?: { excludeAdminDismissables?: boolean }
): Promise<BulkFixPromptResponse> {
  const params = new URLSearchParams();
  if (options?.excludeAdminDismissables) {
    params.set("exclude_admin_dismissables", "true");
  }
  const q = params.toString();
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-prompt${q ? `?${q}` : ""}`,
    {
      method: "GET",
      headers: getHeaders(),
    }
  );
  return handleResponse<BulkFixPromptResponse>(response);
}

export async function generateBulkFixes(
  repositoryId: string,
  customInstructions?: string,
  options?: { excludeAdminDismissables?: boolean }
): Promise<BulkFixGenerateResponse> {
  const params = new URLSearchParams();
  if (options?.excludeAdminDismissables) {
    params.set("exclude_admin_dismissables", "true");
  }
  const q = params.toString();
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-generate${q ? `?${q}` : ""}`,
    {
      method: "POST",
      headers: getHeaders(),
      body: customInstructions ? JSON.stringify({ custom_instructions: customInstructions }) : undefined,
    }
  );
  return handleResponse<BulkFixGenerateResponse>(response);
}

export async function createBulkFixPR(
  repositoryId: string,
  fixes: Record<string, string>,
  summary: string,
  stats: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }
): Promise<BulkFixCreatePRResponse> {
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-create-pr`,
    {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ fixes, summary, stats }),
    }
  );
  return handleResponse<BulkFixCreatePRResponse>(response);
}

export async function closeBulkFixPR(
  repositoryId: string,
  prNumber: number
): Promise<BulkFixClosePRResponse> {
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-close-pr`,
    {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ pr_number: prNumber }),
    }
  );
  return handleResponse<BulkFixClosePRResponse>(response);
}

export async function clearBulkFix(
  repositoryId: string
): Promise<{ success: boolean }> {
  const response = await fetch(
    `${API_BASE}/repos/${repositoryId}/bulk-fix-clear`,
    {
      method: "POST",
      headers: getHeaders(),
    }
  );
  return handleResponse<{ success: boolean }>(response);
}

// =============================================================================
// Security Issues
// =============================================================================

export interface IssueFilters {
  /** GitHub org login (matches repository `owner`); sent as `organization` query param */
  organization?: string;
  repository?: string;
  /** Single-severity; ignored by API if `severities` is set */
  severity?: Severity;
  /** When non-empty, sent as `severities=critical,high` (takes precedence over `severity`) */
  severities?: Severity[];
  /** Server-side search across title, description, CVE, package, path, repo */
  q?: string;
  issue_type?: IssueType;
  status?: IssueStatus;
  page?: number;
  page_size?: number;
}

export async function getIssues(
  filters: IssueFilters = {},
): Promise<SecurityIssueList> {
  const params = new URLSearchParams();

  if (filters.page) params.set("page", filters.page.toString());
  if (filters.page_size) params.set("page_size", filters.page_size.toString());
  if (filters.organization) params.set("organization", filters.organization);
  if (filters.repository) params.set("repository", filters.repository);
  if (filters.severities && filters.severities.length > 0) {
    params.set("severities", filters.severities.join(","));
  } else if (filters.severity) {
    params.set("severity", filters.severity);
  }
  if (filters.q && filters.q.trim()) params.set("q", filters.q.trim());
  if (filters.issue_type) params.set("issue_type", filters.issue_type);
  if (filters.status) params.set("status", filters.status);

  // Pinned repos widen the server's read scope for org members (see lib/myRepos.ts).
  const pinned = getMyRepoNames();
  if (pinned.length) params.set("repos", pinned.join(","));

  const response = await fetch(`${API_BASE}/issues?${params}`, {
    headers: getHeaders(),
  });

  return handleResponse<SecurityIssueList>(response);
}

export interface StaleRepoDmEvent {
  kind: "stale_archive";
  slack_user_id: string;
  github_login: string;
  slack_name: string;
  sent_at: string;
  status: "success" | "failure";
  run_id?: string;
}

export interface StaleRepoMaintainerLabel {
  name: string;
  past_contributor: boolean;
}

export interface StaleRepoRow {
  full_name: string;
  html_url: string;
  last_push_at?: string | null;
  days_inactive: number;
  inactive_days: number;
  visibility: string;
  open_dependabot: number;
  open_secret_scanning: number;
  open_code_scanning: number;
  open_security_issues: number;
  archive_status?: "pending" | "archive" | "keep";
  archive_decided_by?: string | null;
  archive_decided_at?: string | null;
  dm_history?: StaleRepoDmEvent[];
  maintainer_labels?: StaleRepoMaintainerLabel[];
}

export interface StaleRepoOrg {
  org: string;
  error?: string | null;
  repos: StaleRepoRow[];
}

export interface StaleReposReport {
  inactive_days: number | null;
  generated_at?: string | null;
  total: number;
  orgs: StaleRepoOrg[];
}

export async function getStaleRepos(): Promise<StaleReposReport> {
  const response = await fetch(`${API_BASE}/admin/stale-repos`, {
    headers: getHeaders(),
  });
  return handleResponse<StaleReposReport>(response);
}

export async function saveStaleDays(inactiveDays: number): Promise<StaleReposReport> {
  const response = await fetch(`${API_BASE}/admin/stale-repos/settings`, {
    method: "PATCH",
    headers: getHeaders(),
    body: JSON.stringify({ inactive_days: inactiveDays }),
  });
  return handleResponse<StaleReposReport>(response);
}

export interface EmailMatchSummary {
  mapped: number;
  already_mapped: number;
  no_email: number;
  slack_miss: number;
  pending_left?: number;
  skipped_cooldown?: number;
  lookup_error?: number;
  stopped?: number;
}

export interface EmailMatchJob {
  running: boolean;
  current_login: string | null;
  error: string | null;
  summary: EmailMatchSummary | null;
  started?: boolean;
}

export async function startMaintainerEmailMatch(): Promise<EmailMatchJob> {
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/match-by-email`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<EmailMatchJob>(response);
}

export async function getMaintainerEmailMatchStatus(): Promise<EmailMatchJob> {
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/match-by-email`, {
    headers: getHeaders(),
  });
  return handleResponse<EmailMatchJob>(response);
}

export async function refreshAdminStaleRepos(): Promise<StaleReposReport> {
  const response = await fetch(`${API_BASE}/admin/stale-repos/refresh`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<StaleReposReport>(response);
}

export async function getIssue(issueId: string): Promise<SecurityIssue> {
  const response = await fetch(`${API_BASE}/issues/${issueId}`, {
    headers: getHeaders(),
  });
  return handleResponse<SecurityIssue>(response);
}

export async function getFix(issueId: string): Promise<FixResponse> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/fix`, {
    method: "GET",
    headers: getHeaders(),
  });
  return handleResponse<FixResponse>(response);
}

export async function generateFix(
  issueId: string,
  regenerate: boolean = false,
  instructions?: string,
): Promise<FixResponse> {
  try {
    // Add timeout to prevent hanging requests (30 seconds for initial response)
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 30000);

    try {
      const response = await fetch(`${API_BASE}/issues/${issueId}/fix`, {
        method: "POST",
        headers: getHeaders(),
        body: JSON.stringify({ regenerate, instructions }),
        signal: controller.signal,
      });
      clearTimeout(timeoutId);
      return handleResponse<FixResponse>(response);
    } catch (fetchError) {
      clearTimeout(timeoutId);
      if (fetchError instanceof Error && fetchError.name === "AbortError") {
        throw new Error(
          "Request timeout. The server is taking too long to respond. Please try again.",
        );
      }
      throw fetchError;
    }
  } catch (error) {
    // Handle network errors (fetch failures, timeouts, CORS, etc.)
    if (error instanceof TypeError) {
      if (
        error.message.includes("fetch") ||
        error.message.includes("Failed to fetch")
      ) {
        throw new Error(
          "Connection error. Unable to reach the server. Please check your network connection and try again.",
        );
      }
    }
    // Re-throw other errors as-is
    throw error;
  }
}

export async function commitFix(issueId: string): Promise<CommitResponse> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/commit`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<CommitResponse>(response);
}

export async function createPR(
  issueId: string,
  autoMerge: boolean = false,
): Promise<PRResponse> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/create-pr`, {
    method: "POST",
    headers: getHeaders(),
    body: JSON.stringify({ auto_merge: autoMerge }),
  });
  return handleResponse<PRResponse>(response);
}

export async function closePR(issueId: string): Promise<PRResponse> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/close-pr`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<PRResponse>(response);
}

export async function getPRStatus(issueId: string): Promise<{
  issue_id: string;
  pr_creation_status: "creating" | "done" | "error" | null;
  pr_url?: string | null;
  pr_number?: number | null;
  pr_merged?: boolean;
}> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/pr-status`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function analyzeDismiss(issueId: string): Promise<
  | { processing: true }
  | { dismissable: boolean; reason: string | null; explanation: string }
> {
  const response = await fetch(
    `${API_BASE}/issues/${issueId}/analyze-dismiss`,
    {
      method: "POST",
      headers: getHeaders(),
    },
  );
  return handleResponse(response);
}

export async function dismissIssue(
  issueId: string,
  reason: string,
  comment?: string,
  signal?: AbortSignal,
): Promise<DismissResponse> {
  const response = await fetch(`${API_BASE}/issues/${issueId}/dismiss`, {
    method: "POST",
    headers: getHeaders(),
    body: JSON.stringify({ reason, comment }),
    signal,
  });
  return handleResponse<DismissResponse>(response);
}

// =============================================================================
// Subscriptions
// =============================================================================

export async function getSubscriptions(): Promise<Subscription[]> {
  const response = await fetch(`${API_BASE}/subscriptions`, {
    headers: getHeaders(),
  });
  return handleResponse<Subscription[]>(response);
}

export async function updateSubscription(
  subscriptionId: string,
  updates: {
    frequency?: SubscriptionFrequency;
    enabled?: boolean;
    schedule_hour?: number;
    schedule_day_of_week?: number;
    schedule_day_of_month?: number;
  },
): Promise<Subscription> {
  const response = await fetch(`${API_BASE}/subscriptions/${subscriptionId}`, {
    method: "PATCH",
    headers: getHeaders(),
    body: JSON.stringify(updates),
  });
  return handleResponse<Subscription>(response);
}

export async function deleteSubscription(
  subscriptionId: string,
): Promise<void> {
  const response = await fetch(`${API_BASE}/subscriptions/${subscriptionId}`, {
    method: "DELETE",
    headers: getHeaders(),
  });
  if (!response.ok) {
    throw new Error("Failed to delete subscription");
  }
}

// =============================================================================
// Admin
// =============================================================================

export interface AdminUserRepository {
  id: string;
  full_name: string;
  owner: string;
  name: string;
  private: boolean;
  subscription_id: string;
  subscription_frequency: string;
  subscription_enabled: boolean;
}

export interface AdminUser {
  id: string;
  github_username: string;
  email?: string;
  name?: string;
  avatar_url?: string;
  created_at: string;
  slack_connected: boolean;
  slack_username?: string;
  slack_team_name?: string;
  repositories: AdminUserRepository[];
  role: string; // "user" | "admin" | "analytics_viewer"
  role_updated_at?: string | null; // ISO date when role was last changed
}

export const ROLES = ["user", "admin", "analytics_viewer"] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_LABELS: Record<Role, string> = {
  user: "User",
  admin: "Admin",
  analytics_viewer: "Viewer",
};

export async function getAllUsers(): Promise<AdminUser[]> {
  const response = await fetch(`${API_BASE}/admin/users`, {
    headers: getHeaders(),
  });
  return handleResponse<AdminUser[]>(response);
}

export interface OrgScanRepoMaintainer {
  /** `"user"` (default) or org **team** with maintain/admin on the repo. */
  kind?: "user" | "team";
  login: string;
  /** Display name for `kind: "team"` (GitHub team name). */
  name?: string;
  html_url?: string;
  id?: number;
  avatar_url?: string;
  role_name?: string;
  permissions?: { admin?: boolean; maintain?: boolean; push?: boolean };
}

/** Repo roll-up: PR creating > PR open > bulk fix ready/generating > per-issue fix_ready > idle. */
export type OrgRepoWorkflowStatus =
  | "idle"
  | "fix_ready"
  | "pr_creating"
  | "pr"
  | "bulk_fix_ready"
  | "bulk_fix_generating";

export interface AdminOrgRepository {
  id: string;
  github_id?: number;
  full_name: string;
  owner: string;
  name: string;
  private?: boolean;
  default_branch?: string;
  maintainers: OrgScanRepoMaintainer[];
  /** Up to 3 GitHub usernames: admin/maintain users who appear among recent commit authors (org scan). */
  maintainer_display_logins?: string[];
  /** GitHub logins never @mentioned on Slack for this repo (maintainer chips unchanged). */
  slack_mention_ignore_logins?: string[];
  /** Removed from this repo (by themselves or an admin); org scans never add them back. */
  maintainer_opt_out_logins?: string[];
  last_scan_at?: string;
  last_maintainers_sync_at?: string;
  open_issues_total: number;
  counts: {
    critical?: number;
    high?: number;
    medium?: number;
    low?: number;
    total?: number;
  };
  workflow_status?: OrgRepoWorkflowStatus;
  /** Open issues AI-marked dismissable (after “Generate Fix” / dismissability run). */
  dismissable_count?: number;
  dismiss_scan_status?: "idle" | "running" | "done" | "error";
  dismiss_scan_error?: string | null;
}

export interface AdminDismissableIssue {
  id: string;
  title: string;
  type: IssueType;
  severity: Severity;
  ai_dismiss_reason?: string | null;
  ai_dismiss_explanation: string;
}

/** Live org-scan progress (same payload as GET /admin/org-repositories `scan`). */
export interface OrgScanProgress {
  scanning: boolean;
  current_full_name: string | null;
  repos_completed: number;
  repos_total: number;
  last_completed_full_name?: string | null;
  /** Full names (owner/repo) finished in the current or last run, in scan order. */
  completed_full_names?: string[];
  error?: string | null;
  started_at?: string | null;
  /** True when a cancel was requested (persists across workers). */
  cancel_requested?: boolean;
}

/** Org scan schedule (GET /admin/org-repositories `schedule`). */
export interface OrgScanSchedule {
  enabled: boolean;
  auto_scan_enabled?: boolean;
  interval_days?: number;
  /** Local hour (0–23) in the schedule ``timezone`` when the scan runs. */
  scan_hour?: number;
  scan_minute?: number;
  /** Local "HH:MM" in the schedule ``timezone``. */
  scan_time_local?: string;
  next_scheduled_at: string | null;
  /** Server-formatted next run in the schedule ``timezone`` (optional; see ``nextScheduledLabel``). */
  next_scheduled_label_local?: string | null;
  /** IANA timezone name the schedule runs in (server-configured, default "UTC"). */
  timezone: string;
  cadence: string;
  overdue: boolean;
}

export interface AdminScanIntervalOption {
  value: number;
  label: string;
}

/** GET/PATCH /admin/scan-settings */
export interface AdminScanSettingsResponse {
  interval_days: number;
  auto_scan_enabled: boolean;
  scan_hour: number;
  scan_minute: number;
  /** Local "HH:MM" in the schedule ``timezone``. */
  scan_time_local?: string;
  interval_options: AdminScanIntervalOption[];
  /** IANA timezone name the schedule runs in (server-configured, default "UTC"). */
  timezone: string;
  cadence: string;
  next_scheduled_at: string | null;
  next_scheduled_label_local?: string | null;
  overdue: boolean;
}

/**
 * Human label for the next scheduled org scan, in the schedule's timezone.
 * Prefers the server-formatted label; otherwise formats ``next_scheduled_at``
 * client-side (e.g. "2026-01-31 02:00 UTC").
 */
export function nextScheduledLabel(s: {
  next_scheduled_at: string | null;
  next_scheduled_label_local?: string | null;
  timezone?: string | null;
}): string | null {
  if (s.next_scheduled_label_local) return s.next_scheduled_label_local;
  if (!s.next_scheduled_at) return null;
  const raw = s.next_scheduled_at;
  const d = new Date(/(?:Z|[+-]\d{2}:\d{2})$/i.test(raw) ? raw : `${raw}Z`);
  if (Number.isNaN(d.getTime())) return null;
  const timeZone = s.timezone || "UTC";
  try {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    }).formatToParts(d);
    const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "";
    return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")} ${timeZone}`;
  } catch {
    return d.toISOString();
  }
}

export async function getAdminScanSettings(): Promise<AdminScanSettingsResponse> {
  const response = await fetch(`${API_BASE}/admin/scan-settings`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function patchAdminScanSettings(body: {
  interval_days?: number;
  auto_scan_enabled?: boolean;
  scan_hour?: number;
  scan_minute?: number;
}): Promise<AdminScanSettingsResponse> {
  const response = await fetch(`${API_BASE}/admin/scan-settings`, {
    method: "PATCH",
    headers: getHeaders(),
    body: JSON.stringify(body),
  });
  return handleResponse(response);
}

export async function getAdminOrgRepositories(): Promise<{
  updated_at?: string;
  repos: AdminOrgRepository[];
  scan: OrgScanProgress;
  schedule?: OrgScanSchedule;
}> {
  const response = await fetch(`${API_BASE}/admin/org-repositories`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function postAdminAnalyzeDismissables(
  repositoryId: string,
): Promise<{ status: string; message: string }> {
  const response = await fetch(
    `${API_BASE}/admin/repositories/${encodeURIComponent(repositoryId)}/analyze-dismissables`,
    { method: "POST", headers: getHeaders() },
  );
  return handleResponse(response);
}

export async function getAdminDismissableIssues(
  repositoryId: string,
): Promise<{ issues: AdminDismissableIssue[] }> {
  const response = await fetch(
    `${API_BASE}/admin/repositories/${encodeURIComponent(repositoryId)}/dismissable-issues`,
    { headers: getHeaders() },
  );
  return handleResponse(response);
}

export async function postAdminBulkDismiss(
  repositoryId: string,
  issueIds: string[],
  comment?: string,
): Promise<{
  dismissed: string[];
  failed: { issue_id: string; error: string }[];
}> {
  const response = await fetch(
    `${API_BASE}/admin/repositories/${encodeURIComponent(repositoryId)}/bulk-dismiss`,
    {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({
        issue_ids: issueIds,
        comment: comment ?? undefined,
      }),
    },
  );
  return handleResponse(response);
}

export async function triggerOrgScan(): Promise<{
  status: string;
  message: string;
}> {
  const response = await fetch(`${API_BASE}/admin/org-scan`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse(response);
}

/** Background single-repo org rescan (maintainers + security scan); returns 202 Accepted. */
export async function postAdminOrgRepositoryRescan(
  repositoryId: string,
): Promise<{ status: string; repository_id: string }> {
  const response = await fetch(
    `${API_BASE}/admin/org-repositories/${encodeURIComponent(repositoryId)}/rescan`,
    { method: "POST", headers: getHeaders() },
  );
  return handleResponse(response);
}

export async function cancelOrgScan(): Promise<{
  status: string;
  message: string;
}> {
  const response = await fetch(`${API_BASE}/admin/org-scan/cancel`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse(response);
}

/** Row from GET /admin/maintainers.json (registry). */
export interface AdminMaintainersJsonRow {
  github_login: string;
  github_login_normalized: string;
  repo_count?: number;
}

export interface AdminMaintainersJsonPayload {
  generated_at?: string;
  maintainer_count?: number;
  maintainers: AdminMaintainersJsonRow[];
}

export async function getAdminMaintainersJson(): Promise<AdminMaintainersJsonPayload> {
  const response = await fetch(`${API_BASE}/admin/maintainers.json`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

/** Full union of registry + every org-scanned repo (admin pickers: Slack mute, etc.). */
export async function getAdminMaintainersUnified(): Promise<AdminMaintainersJsonPayload> {
  const response = await fetch(`${API_BASE}/admin/maintainers-unified`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function patchAdminMaintainerDisplayLogins(
  repositoryId: string,
  maintainer_display_logins: string[],
): Promise<{ ok: boolean; maintainer_display_logins: string[] }> {
  const response = await fetch(
    `${API_BASE}/admin/repositories/${encodeURIComponent(repositoryId)}/maintainer-display-logins`,
    {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify({ maintainer_display_logins }),
    },
  );
  return handleResponse(response);
}

export async function patchAdminSlackMentionIgnoreLogins(
  repositoryId: string,
  slack_mention_ignore_logins: string[],
): Promise<{ ok: boolean; slack_mention_ignore_logins: string[] }> {
  const response = await fetch(
    `${API_BASE}/admin/repositories/${encodeURIComponent(repositoryId)}/slack-mention-ignore-logins`,
    {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify({ slack_mention_ignore_logins }),
    },
  );
  return handleResponse(response);
}

export async function updateUserRole(
  userId: string,
  role: Role,
): Promise<{ user_id: string; role: string; role_updated_at: string }> {
  const response = await fetch(`${API_BASE}/admin/users/${userId}/role`, {
    method: "PUT",
    headers: getHeaders(),
    body: JSON.stringify({ role }),
  });
  return handleResponse<{ user_id: string; role: string; role_updated_at: string }>(response);
}

export interface AdminAuditEntry {
  id: string;
  action: string;
  admin_user_id: string;
  admin_github_username: string;
  target_user_id: string;
  target_github_username: string;
  from_role: string | null;
  to_role: string | null;
  created_at: string;
  /** Human-readable line for actions like ``scan_settings_change``. */
  detail?: string | null;
}

export async function getAdminAuditLog(params?: {
  limit?: number;
  offset?: number;
}): Promise<AdminAuditEntry[]> {
  const sp = new URLSearchParams();
  if (params?.limit != null) sp.set("limit", String(params.limit));
  if (params?.offset != null) sp.set("offset", String(params.offset));
  const q = sp.toString();
  const response = await fetch(`${API_BASE}/admin/audit-log${q ? `?${q}` : ""}`, {
    headers: getHeaders(),
  });
  return handleResponse<AdminAuditEntry[]>(response);
}

export interface OutstandingFixEntry {
  id: string;
  repository_id: string;
  repo_full_name: string;
  status: string;
  maintainers: string[];
  pr_url: string | null;
  pr_number: number | null;
  error_message: string | null;
  updated_at: string;
}

export async function getOutstandingFixes(): Promise<OutstandingFixEntry[]> {
  const response = await fetch(`${API_BASE}/admin/outstanding-fixes`, {
    headers: getHeaders(),
  });
  return handleResponse<OutstandingFixEntry[]>(response);
}

export interface BulkFixDetails {
  repository_id: string;
  repo_full_name: string;
  status: string;
  summary: string | null;
  stats: { total?: number; critical?: number; high?: number; medium?: number; low?: number } | null;
  fixes: Record<string, string> | null; // file_path -> fixed_content
}

export async function getBulkFixDetails(repositoryId: string): Promise<BulkFixDetails> {
  const response = await fetch(
    `${API_BASE}/admin/outstanding-fixes/${encodeURIComponent(repositoryId)}/details`,
    { headers: getHeaders() },
  );
  return handleResponse<BulkFixDetails>(response);
}

export async function adminClearBulkFix(repositoryId: string): Promise<void> {
  const response = await fetch(`${API_BASE}/admin/outstanding-fixes/${encodeURIComponent(repositoryId)}`, {
    method: "DELETE",
    headers: getHeaders(),
  });
  await handleResponse<{ success: boolean; repository_id: string }>(response);
}

/** Clean up fix entries for repos that have 0 open issues (e.g. fixed outside app). Closes PRs and clears state. */
export async function adminCleanupZeroIssueFixes(): Promise<{ success: boolean; cleaned_repository_ids: string[] }> {
  const response = await fetch(`${API_BASE}/admin/outstanding-fixes/cleanup-zero-issues`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<{ success: boolean; cleaned_repository_ids: string[] }>(response);
}

export async function sendFollowUpSlack(params: {
  repository_ids: string[];
  send_to_test_dm: boolean;
}): Promise<{ success: boolean; sent_to: string; message_preview?: string }> {
  const response = await fetch(`${API_BASE}/admin/outstanding-fixes/send-follow-up`, {
    method: "POST",
    headers: { ...getHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      repository_ids: params.repository_ids,
      send_to_test_dm: params.send_to_test_dm,
    }),
  });
  return handleResponse<{ success: boolean; sent_to: string; message_preview?: string }>(response);
}

export async function sendNudgeToUser(userId: string): Promise<void> {
  const response = await fetch(`${API_BASE}/admin/users/${userId}/nudge`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<void>(response);
}

export interface SlackUserInfo {
  id: string;
  name: string;
  real_name: string;
  display_name: string;
  profile_image?: string;
}

/** Fetch Slack users (paginated). Load 100 at a time; search is done client-side. */
export async function getSlackUsers(params?: {
  limit?: number;
  offset?: number;
  refresh?: boolean;
}): Promise<SlackUserInfo[]> {
  const sp = new URLSearchParams();
  sp.set("limit", String(params?.limit ?? 100));
  sp.set("offset", String(params?.offset ?? 0));
  if (params?.refresh) sp.set("refresh", "1");
  const response = await fetch(`${API_BASE}/admin/slack-users?${sp}`, {
    headers: getHeaders(),
  });
  return handleResponse<SlackUserInfo[]>(response);
}

/** In-flight dedupe so React Strict Mode / double effects do not fire two identical roster fetches. */
let _inflightGetAllSlackUsers: Promise<SlackUserInfo[]> | null = null;

/** Fetch full Slack user list in one response (for dropdowns). */
export async function getAllSlackUsers(): Promise<SlackUserInfo[]> {
  if (_inflightGetAllSlackUsers) {
    return _inflightGetAllSlackUsers;
  }
  _inflightGetAllSlackUsers = (async () => {
    const response = await fetch(`${API_BASE}/admin/slack-users/all`, {
      headers: getHeaders(),
    });
    return handleResponse<SlackUserInfo[]>(response);
  })();
  try {
    return await _inflightGetAllSlackUsers;
  } finally {
    _inflightGetAllSlackUsers = null;
  }
}

/** Fetch every Slack workspace member server-side and refresh the cache (use when the paginated list is incomplete). */
export async function fetchAllSlackUsers(): Promise<{ total: number }> {
  const response = await fetch(`${API_BASE}/admin/slack-users/fetch-all`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<{ total: number }>(response);
}

// =============================================================================
// Maintainer Slack mapping (GitHub logins from stored repo maintainers)
// =============================================================================

export interface MaintainerSlackRow {
  github_login: string;
  repo_count: number;
  mapped_slack_id: string | null;
  mapped_slack_username: string | null;
  mapped_slack_display_name: string | null;
  mapped_slack_image: string | null;
  /** When true, this mapping is skipped for Slack @mentions in org scan / repo alerts. */
  inactive: boolean;
}

export async function getMaintainerSlackMappings(): Promise<MaintainerSlackRow[]> {
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings`, {
    headers: getHeaders(),
  });
  return handleResponse<MaintainerSlackRow[]>(response);
}

export async function putMaintainerSlackMapping(
  githubLogin: string,
  mapping: {
    slack_user_id: string;
    slack_username: string;
    slack_display_name: string;
    slack_image?: string;
  }
): Promise<void> {
  const enc = encodeURIComponent(githubLogin);
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/${enc}`, {
    method: "PUT",
    headers: { ...getHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ ...mapping, slack_image: mapping.slack_image ?? "" }),
  });
  return handleResponse<void>(response);
}

export async function deleteMaintainerSlackMapping(githubLogin: string): Promise<void> {
  const enc = encodeURIComponent(githubLogin);
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/${enc}`, {
    method: "DELETE",
    headers: getHeaders(),
  });
  return handleResponse<void>(response);
}

export async function patchMaintainerSlackMappingInactive(
  githubLogin: string,
  inactive: boolean,
): Promise<void> {
  const enc = encodeURIComponent(githubLogin);
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/${enc}`, {
    method: "PATCH",
    headers: { ...getHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ inactive }),
  });
  return handleResponse<void>(response);
}

// =============================================================================
// Org scan Slack alerts (per GitHub organization)
// =============================================================================

export interface SlackAlertOrgRow {
  github_org: string;
  slack_destination_id: string | null;
}

export async function getSlackAlerts(): Promise<{
  updated_at?: string | null;
  orgs: SlackAlertOrgRow[];
}> {
  const response = await fetch(`${API_BASE}/admin/slack-alerts`, {
    headers: getHeaders(),
  });
  return handleResponse(response);
}

export async function patchSlackAlert(
  githubOrg: string,
  slackDestinationId: string | null,
): Promise<{
  ok: boolean;
  github_org: string;
  slack_destination_id: string | null;
}> {
  const response = await fetch(`${API_BASE}/admin/slack-alerts`, {
    method: "PATCH",
    headers: getHeaders(),
    body: JSON.stringify({
      github_org: githubOrg,
      slack_destination_id: slackDestinationId,
    }),
  });
  return handleResponse(response);
}

export async function nudgeMaintainerSlackMapping(githubLogin: string): Promise<void> {
  const enc = encodeURIComponent(githubLogin);
  const response = await fetch(`${API_BASE}/admin/maintainer-slack-mappings/${enc}/nudge`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<void>(response);
}

// =============================================================================
// Admin user Slack mapping (manual)
// =============================================================================

export async function setSlackMapping(
  userId: string,
  mapping: { slack_user_id: string; slack_username: string; slack_display_name: string; slack_image?: string }
): Promise<void> {
  const response = await fetch(`${API_BASE}/admin/users/${userId}/slack-mapping`, {
    method: "POST",
    headers: getHeaders(),
    body: JSON.stringify({ ...mapping, slack_image: mapping.slack_image ?? "" }),
  });
  return handleResponse<void>(response);
}

export async function removeSlackMapping(userId: string): Promise<void> {
  const response = await fetch(`${API_BASE}/admin/users/${userId}/slack-mapping`, {
    method: "DELETE",
    headers: getHeaders(),
  });
  return handleResponse<void>(response);
}

export async function nudgeMappedUser(userId: string): Promise<void> {
  const response = await fetch(`${API_BASE}/admin/users/${userId}/nudge-mapped`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<void>(response);
}

/** Nudge by Slack user ID (from dropdown) or username (manual). */
export async function sendNudgeBySlack(
  options: { slack_user_id?: string; slack_username?: string }
): Promise<void> {
  const body: { slack_user_id?: string; slack_username?: string } = {};
  if (options.slack_user_id) body.slack_user_id = options.slack_user_id;
  if (options.slack_username) body.slack_username = options.slack_username.trim();
  const response = await fetch(`${API_BASE}/admin/nudge-by-slack-username`, {
    method: "POST",
    headers: getHeaders(),
    body: JSON.stringify(body),
  });
  return handleResponse<void>(response);
}

// =============================================================================
// Analytics
// =============================================================================

export interface DailySnapshot {
  date: string;
  issue_count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  repo_count: number;
}

export interface AnalyticsChartData {
  snapshots: DailySnapshot[];
  last_collected_at: string | null;
  collection_status: "never" | "in_progress" | "success" | "failed";
}

export interface SilentScanProgress {
  current: number;
  total: number;
  repo_full_name: string;
}

export interface AnalyticsStatus {
  last_collected_at: string | null;
  collection_status: "never" | "in_progress" | "success" | "failed";
  collection_error: string | null;
  repos_collected: number;
  alerts_collected: number;
  snapshot_count: number;
  /** ``silent_scan`` → ``aggregating`` while a run is in progress */
  collection_phase?: string | null;
  silent_scan_progress?: SilentScanProgress | null;
  silent_scan_skipped?: boolean;
  silent_scan_skip_reason?: string | null;
}

export async function getAnalyticsChart(params?: {
  from_date?: string;
  to_date?: string;
  org?: string;
  repo?: string;
}): Promise<AnalyticsChartData> {
  const sp = new URLSearchParams();
  if (params?.from_date) sp.set("from_date", params.from_date);
  if (params?.to_date) sp.set("to_date", params.to_date);
  if (params?.org) sp.set("org", params.org);
  if (params?.repo) sp.set("repo", params.repo);
  const qs = sp.toString() ? `?${sp}` : "";
  const response = await fetch(`${API_BASE}/analytics/chart${qs}`, {
    headers: getHeaders(),
    cache: "no-store",
  });
  return handleResponse<AnalyticsChartData>(response);
}

export interface AnalyticsRepos {
  orgs: string[];
  by_org: Record<string, string[]>;
}

export async function getAnalyticsRepos(): Promise<AnalyticsRepos> {
  const response = await fetch(`${API_BASE}/analytics/repos`, {
    headers: getHeaders(),
  });
  return handleResponse<AnalyticsRepos>(response);
}

export async function getAnalyticsStatus(): Promise<AnalyticsStatus> {
  const response = await fetch(`${API_BASE}/analytics/status`, {
    headers: getHeaders(),
  });
  return handleResponse<AnalyticsStatus>(response);
}

export async function triggerAnalyticsCollection(force = false): Promise<{ message: string }> {
  const response = await fetch(`${API_BASE}/analytics/collect?force=${force}`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<{ message: string }>(response);
}

export interface AnalyticsIssue {
  id: string;
  repo: string;
  alert_number: number | null;
  type: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  package: string;
  vulnerable_version: string | null;
  patched_version: string | null;
  cve_id: string | null;
  status: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface AnalyticsIssuesResponse {
  issues: AnalyticsIssue[];
  total: number;
  repos: string[];
}

export async function getAnalyticsIssues(params?: {
  repo?: string;
  severity?: string;
  /** ISO date; past dates use stored daily snapshots */
  date?: string;
}): Promise<AnalyticsIssuesResponse> {
  const sp = new URLSearchParams();
  if (params?.repo) sp.set("repo", params.repo);
  if (params?.severity) sp.set("severity", params.severity);
  if (params?.date) sp.set("date", params.date);
  const qs = sp.toString() ? `?${sp}` : "";
  const response = await fetch(`${API_BASE}/analytics/issues${qs}`, {
    headers: getHeaders(),
    cache: "no-store",
  });
  return handleResponse<AnalyticsIssuesResponse>(response);
}

export interface TopReposByDateEntry {
  repo: string;
  fullRepo: string;
  dependabot: number;
  secret_scanning: number;
  code_scanning: number;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export async function getTopReposByDate(params?: {
  date?: string;
  org?: string;
  repo?: string;
}): Promise<TopReposByDateEntry[]> {
  const sp = new URLSearchParams();
  if (params?.date) sp.set("date", params.date);
  if (params?.org) sp.set("org", params.org);
  if (params?.repo) sp.set("repo", params.repo);
  const qs = sp.toString() ? `?${sp}` : "";
  const response = await fetch(`${API_BASE}/analytics/top-repos-by-date${qs}`, {
    headers: getHeaders(),
    cache: "no-store",
  });
  return handleResponse<TopReposByDateEntry[]>(response);
}

// =============================================================================
// Slack Test Message
// =============================================================================

export async function sendSlackTestMessage(): Promise<{ success: boolean; message: string }> {
  const response = await fetch(`${API_BASE}/auth/slack/test-message`, {
    method: "POST",
    headers: getHeaders(),
  });
  return handleResponse<{ success: boolean; message: string }>(response);
}
