import type { SecurityIssue } from "@/src/lib/types";

/** Lower = higher priority; ascending sort yields critical → high → medium → low. */
const SEVERITY_SORT_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function sortIssuesBySeverityHighestFirst(
  issues: SecurityIssue[],
): SecurityIssue[] {
  return [...issues].sort((a, b) => {
    const sa = (a.severity || "low").toLowerCase();
    const sb = (b.severity || "low").toLowerCase();
    return (
      (SEVERITY_SORT_ORDER[sa] ?? 99) - (SEVERITY_SORT_ORDER[sb] ?? 99)
    );
  });
}
