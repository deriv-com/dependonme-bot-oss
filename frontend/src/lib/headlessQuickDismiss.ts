import { analyzeDismiss, dismissIssue, getIssue } from "@/src/lib/api";
import { DISMISS_REASONS } from "@/src/lib/dismissReasons";
import type { IssueType, SecurityIssue } from "@/src/lib/types";

const POLL_MS = 1500;
const MAX_WAIT_MS = 90_000;

function defaultReason(issueType: IssueType): string {
  return (
    (DISMISS_REASONS[issueType] || DISMISS_REASONS.dependabot)[0]?.value ??
    "tolerable_risk"
  );
}

export type HeadlessQuickDismissResult =
  | { ok: true }
  | {
      ok: false;
      code: "not_recommended" | "dismiss_failed" | "analysis_failed" | "timeout";
      message?: string;
    };

/**
 * AI pre-check + GitHub alert dismiss with no modal.
 * Call only for issues with no completed pre-check yet (`ai_dismiss_analysis_status !== "done"`).
 */
export async function runHeadlessQuickDismiss(
  issue: SecurityIssue,
  options?: { signal?: AbortSignal },
): Promise<HeadlessQuickDismissResult> {
  const { signal } = options ?? {};
  const issueId = issue.id;
  const issueType = issue.type;

  const result = await analyzeDismiss(issueId);
  if (signal?.aborted) {
    return { ok: false, code: "analysis_failed", message: "Aborted" };
  }

  if ("processing" in result && result.processing) {
    const started = Date.now();
    for (;;) {
      if (signal?.aborted) {
        return { ok: false, code: "analysis_failed", message: "Aborted" };
      }
      if (Date.now() - started > MAX_WAIT_MS) {
        return { ok: false, code: "timeout" };
      }
      await new Promise((r) => setTimeout(r, POLL_MS));
      if (signal?.aborted) {
        return { ok: false, code: "analysis_failed", message: "Aborted" };
      }
      const updated = await getIssue(issueId);
      const status = updated.ai_dismiss_analysis_status;
      if (status === "done") {
        if (updated.ai_dismissable === false) {
          return { ok: false, code: "not_recommended" };
        }
        const reason = updated.ai_dismiss_reason || defaultReason(issueType);
        const res = await dismissIssue(issueId, reason, undefined, signal);
        if (res.success) return { ok: true };
        return {
          ok: false,
          code: "dismiss_failed",
          message: res.error || "Failed to dismiss",
        };
      }
      if (status === "idle" && Date.now() - started > 2000) {
        return { ok: false, code: "analysis_failed" };
      }
    }
  }

  if (!("processing" in result)) {
    if (!result.dismissable) {
      return { ok: false, code: "not_recommended" };
    }
    const reason = result.reason || defaultReason(issueType);
    const res = await dismissIssue(issueId, reason, undefined, signal);
    if (res.success) return { ok: true };
    return {
      ok: false,
      code: "dismiss_failed",
      message: res.error || "Failed to dismiss",
    };
  }

  return { ok: false, code: "analysis_failed" };
}

/** Quick control is only for issues that still need an AI pre-check. */
export function canShowHeadlessQuickDismiss(issue: SecurityIssue): boolean {
  return (
    issue.status !== "dismissed" && issue.ai_dismiss_analysis_status !== "done"
  );
}

/** Shown on the list quick action so X is not mistaken for “delete issue”. */
export const HEADLESS_QUICK_DISMISS_TOOLTIP =
  "AI dismiss check, then close the security alert on GitHub. This does not delete the issue or remove the repo from monitoring.";
