import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Parse server timestamps consistently.
 * Backend stores UTC timestamps without timezone suffix; treat those as UTC.
 */
function parseServerDate(dateString: string): Date {
  const raw = (dateString || "").trim();
  if (!raw) return new Date(Number.NaN);
  const hasTimezone = /(?:Z|[+\-]\d{2}:\d{2})$/i.test(raw);
  return new Date(hasTimezone ? raw : `${raw}Z`);
}

export function formatDate(dateString: string): string {
  const date = parseServerDate(dateString);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function formatDateTime(dateString: string): string {
  const date = parseServerDate(dateString);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

export function formatRelativeTime(dateString: string): string {
  const date = parseServerDate(dateString);
  if (Number.isNaN(date.getTime())) return "—";
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / (1000 * 60));
  const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
  const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));

  if (diffMins < 1) return "just now";
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return formatDate(dateString);
}

/** Relative elapsed time for admin “Last scanned” (e.g. ``1 min ago``, ``2 weeks ago``). */
export function formatLastScannedAgo(iso: string | undefined | null): string {
  if (iso == null || typeof iso !== "string" || !iso.trim()) {
    return "—";
  }
  const date = parseServerDate(iso);
  const t = date.getTime();
  if (Number.isNaN(t)) return "—";

  const diffMs = Date.now() - t;
  if (diffMs < 0) return formatDateTime(iso);

  const mins = Math.floor(diffMs / (1000 * 60));
  if (mins < 1) return "just now";
  if (mins < 60) return mins === 1 ? "1 min ago" : `${mins} mins ago`;

  const hrs = Math.floor(diffMs / (1000 * 60 * 60));
  if (hrs < 24) return hrs === 1 ? "1 hr ago" : `${hrs} hrs ago`;

  const days = Math.floor(diffMs / (1000 * 60 * 60 * 24));
  if (days < 7) return days === 1 ? "1 day ago" : `${days} days ago`;

  const weeks = Math.floor(days / 7);
  if (weeks < 5) return weeks === 1 ? "1 week ago" : `${weeks} weeks ago`;

  const months = Math.floor(days / 30);
  if (months < 12) return months <= 1 ? "1 month ago" : `${months} months ago`;

  const years = Math.floor(days / 365);
  return years <= 1 ? "1 year ago" : `${years} years ago`;
}

export function getSeverityColor(severity: string): string {
  switch (severity) {
    case "critical":
      return "badge-critical";
    case "high":
      return "badge-high";
    case "medium":
      return "badge-medium";
    case "low":
      return "badge-low";
    default:
      return "badge-medium";
  }
}

export function getIssueTypeLabel(type: string): string {
  switch (type) {
    case "dependabot":
      return "Dependency";
    case "secret_scanning":
      return "Secret";
    case "code_scanning":
      return "Code";
    default:
      return type;
  }
}

export function getStatusLabel(status: string): string {
  switch (status) {
    case "open":
      return "Open";
    case "dismissed":
      return "Dismissed";
    case "fixed":
      return "Fixed";
    case "in_progress":
      return "In Progress";
    default:
      return status;
  }
}

export function getFrequencyLabel(frequency: string): string {
  switch (frequency) {
    case "daily":
      return "Daily";
    case "weekly":
      return "Weekly";
    case "monthly":
      return "Monthly";
    default:
      return frequency;
  }
}

const MAX_ERROR_DISPLAY_LEN = 420;

/**
 * User-safe, compact copy for AI/dismiss error strings: redact keys, shorten proxy/JSON noise.
 */
export function formatDismissErrorForDisplay(raw: string): string {
  const s = (raw || "").trim();
  if (!s) return "Something went wrong. Please try again.";

  const low = s.toLowerCase();
  if (
    low.includes("proxy server") ||
    low.includes("token_not_found")
  ) {
    return "The AI check could not run (server or authentication). Try again later, or ask an admin to verify the app’s AI configuration.";
  }
  if (low.includes("401") && (low.includes("auth") || low.includes("api key"))) {
    return "The AI check failed (authentication). Try again later or contact an admin.";
  }

  let t = s
    .replace(/sk-[a-zA-Z0-9-_]{8,}/g, "sk-…[redacted]")
    .replace(/Key Hash \(Token\) =[0-9a-f\s]*/gi, "Key hash [redacted] ")
    .replace(/[0-9a-f]{48,}/gi, "…[redacted]");

  if (t.length > MAX_ERROR_DISPLAY_LEN) {
    t = `${t.slice(0, MAX_ERROR_DISPLAY_LEN)}…`;
  }
  return t;
}

/** Strip obvious secrets from any issue text; does not change wording length otherwise. */
export function redactSensitiveTokensInText(raw: string): string {
  if (!raw) return raw;
  return raw
    .replace(/sk-[a-zA-Z0-9-_]{8,}/g, "sk-…[redacted]")
    .replace(/Key Hash \(Token\) =[0-9a-f\s]*/gi, "Key hash [redacted] ")
    .replace(/[0-9a-f]{48,}/g, "…[redacted]");
}
