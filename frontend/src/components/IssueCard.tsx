import { useState } from "react";
import {
  AlertTriangle,
  Package,
  Key,
  Code,
  ExternalLink,
  CheckCircle,
  Loader2,
  X,
} from "lucide-react";
import type { SecurityIssue } from "@/src/lib/types";
import { cn, formatRelativeTime, getIssueTypeLabel } from "@/src/lib/utils";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { AiDismissStatusIndicator } from "@/src/components/AiDismissStatusIndicator";
import {
  canShowHeadlessQuickDismiss,
  HEADLESS_QUICK_DISMISS_TOOLTIP,
  runHeadlessQuickDismiss,
} from "@/src/lib/headlessQuickDismiss";
import { toast } from "sonner";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

interface IssueCardProps {
  issue: SecurityIssue;
  onUpdate?: () => void;
  onOpen?: () => void;
}

export function IssueCard({ issue, onUpdate, onOpen }: IssueCardProps) {
  const [headlessQuickBusy, setHeadlessQuickBusy] = useState(false);

  const getTypeIcon = () => {
    switch (issue.type) {
      case "dependabot":
        return Package;
      case "secret_scanning":
        return Key;
      case "code_scanning":
        return Code;
      default:
        return AlertTriangle;
    }
  };

  const getSeverityBadgeVariant = (severity: string) => {
    switch (severity) {
      case "critical":
        return "danger";
      case "high":
        return "warning";
      case "medium":
        return "info";
      case "low":
        return "success";
      default:
        return "outline";
    }
  };

  const TypeIcon = getTypeIcon();
  const showHeadlessQuick = canShowHeadlessQuickDismiss(issue);

  return (
    <Card
      className="transition-all hover:border-buy/50 cursor-pointer"
      onClick={onOpen}
    >
      <CardContent className="p-4">
        {/* Header */}
        <div className="flex items-start gap-4">
          <div
            className={cn(
              "p-2 rounded-lg",
              issue.severity === "critical" && "bg-red-500/10",
              issue.severity === "high" && "bg-orange-500/10",
              issue.severity === "medium" && "bg-yellow-500/10",
              issue.severity === "low" && "bg-green-500/10",
            )}
          >
            <TypeIcon
              className={cn(
                "w-5 h-5",
                issue.severity === "critical" && "text-red-500",
                issue.severity === "high" && "text-orange-500",
                issue.severity === "medium" && "text-yellow-500",
                issue.severity === "low" && "text-green-500",
              )}
            />
          </div>

          <div className="flex-1 min-w-0">
            <div className="flex items-start justify-between gap-1">
              <div className="flex items-center gap-2 flex-wrap min-w-0">
                <Badge variant={getSeverityBadgeVariant(issue.severity)}>
                  {issue.severity}
                </Badge>
                <Badge variant="outline" className="text-xs font-normal">
                  {getIssueTypeLabel(issue.type)}
                </Badge>
                <AiDismissStatusIndicator
                  ai_dismiss_analysis_status={issue.ai_dismiss_analysis_status}
                  ai_dismissable={issue.ai_dismissable}
                  ai_dismiss_explanation={issue.ai_dismiss_explanation}
                />
                <span className="text-xs text-muted-foreground">•</span>
                <a
                  href={`https://github.com/${issue.repository_name}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-muted-foreground hover:text-primary hover:underline"
                  onClick={(e) => e.stopPropagation()}
                >
                  {issue.repository_name}
                </a>
                {issue.pr_url && (
                  <>
                    <span className="text-xs text-muted-foreground">•</span>
                    <Badge
                      variant={issue.pr_merged ? "success" : "outline"}
                      className={issue.pr_merged ? "text-xs" : "text-xs border-transparent bg-yellow-600 text-white dark:bg-yellow-700"}
                    >
                      {issue.pr_merged ? "PR Merged" : "PR Open"}
                    </Badge>
                  </>
                )}
                {issue.fix_generation_status === "generating" && (
                  <>
                    <span className="text-xs text-muted-foreground">•</span>
                    <Badge
                      variant="warning"
                      className="text-xs flex items-center gap-1"
                    >
                      <Loader2 className="w-3 h-3 animate-spin" />
                      Generating Fix
                    </Badge>
                  </>
                )}
                {issue.has_fix_suggestion &&
                  !issue.pr_url &&
                  issue.fix_generation_status !== "generating" && (
                    <>
                      <span className="text-xs text-muted-foreground">•</span>
                      <Badge
                        variant="success"
                        className="text-xs flex items-center gap-1"
                      >
                        <CheckCircle className="w-3 h-3" />
                        Fix Ready
                      </Badge>
                    </>
                  )}
              </div>
              {showHeadlessQuick && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        className="h-5 w-5 min-w-5 p-0 text-muted-foreground hover:text-destructive"
                        aria-label="AI dismiss check and GitHub alert dismiss, not delete"
                        disabled={headlessQuickBusy}
                        onClick={async (e) => {
                          e.stopPropagation();
                          if (headlessQuickBusy) return;
                          setHeadlessQuickBusy(true);
                          try {
                            const r = await runHeadlessQuickDismiss(issue);
                            if (r.ok) {
                              toast.success("Issue dismissed");
                              onUpdate?.();
                            } else if (r.code === "not_recommended") {
                              toast.message(
                                "AI does not recommend dismissing. Open the issue to use the full dismiss flow.",
                              );
                              onUpdate?.();
                            } else if (r.code === "timeout") {
                              toast.error("Dismiss check timed out. Try again.");
                            } else {
                              toast.error(
                                r.message ||
                                  "Could not dismiss. Try from the issue panel.",
                              );
                            }
                          } finally {
                            setHeadlessQuickBusy(false);
                          }
                        }}
                      >
                        {headlessQuickBusy ? (
                          <Loader2
                            className="h-2.5 w-2.5 animate-spin"
                            aria-hidden
                          />
                        ) : (
                          <X className="h-2.5 w-2.5" aria-hidden />
                        )}
                      </Button>
                    </span>
                  </TooltipTrigger>
                  <TooltipContent side="left" className="max-w-xs text-left">
                    {HEADLESS_QUICK_DISMISS_TOOLTIP}
                  </TooltipContent>
                </Tooltip>
              )}
            </div>

            <h3 className="font-medium mt-1 text-foreground">{issue.title}</h3>

            {issue.package_name && (
              <p className="text-sm text-muted-foreground mt-1">
                {issue.package_name}
                {issue.vulnerable_version && ` ${issue.vulnerable_version}`}
                {issue.patched_version && ` → ${issue.patched_version}`}
              </p>
            )}

            <div className="flex items-center gap-2 mt-2">
              <p className="text-xs text-muted-foreground">
                {formatRelativeTime(issue.created_at)}
                {issue.cve_id && ` • ${issue.cve_id}`}
              </p>
              <a
                href={
                  issue.github_html_url ||
                  `https://github.com/${issue.repository_name}/security/${
                    issue.type === "dependabot"
                      ? "dependabot"
                      : issue.type === "secret_scanning"
                        ? "secret-scanning"
                        : "code-scanning"
                  }/${issue.github_alert_number}`
                }
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-muted-foreground hover:text-primary flex items-center gap-1"
                onClick={(e) => e.stopPropagation()}
                title="View on GitHub"
              >
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
