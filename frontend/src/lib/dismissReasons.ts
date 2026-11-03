import type { IssueType } from "@/src/lib/types";

export const DISMISS_REASONS: Record<
  IssueType,
  { value: string; label: string }[]
> = {
  dependabot: [
    { value: "fix_started", label: "A fix has already been started" },
    { value: "no_bandwidth", label: "No bandwidth to fix this" },
    { value: "tolerable_risk", label: "Risk is tolerable to this project" },
    { value: "inaccurate", label: "This alert is inaccurate or incorrect" },
    { value: "not_used", label: "Vulnerable code is not actually used" },
  ],
  secret_scanning: [
    { value: "false_positive", label: "This is a false positive" },
    { value: "wont_fix", label: "Won't fix - acceptable risk" },
    { value: "revoked", label: "Secret has been revoked" },
    { value: "used_in_tests", label: "Used in tests only" },
  ],
  code_scanning: [
    { value: "false_positive", label: "This is a false positive" },
    { value: "wont_fix", label: "Won't fix - acceptable risk" },
    { value: "used_in_tests", label: "Used in tests only" },
  ],
};

export function dismissReasonLabel(
  issueType: IssueType,
  value: string | null | undefined,
): string {
  if (!value) return "—";
  const list = DISMISS_REASONS[issueType] || DISMISS_REASONS.dependabot;
  return list.find((r) => r.value === value)?.label ?? value;
}
