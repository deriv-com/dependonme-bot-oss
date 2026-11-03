import { useState, useEffect, useRef } from "react";
import {
  AlertTriangle,
  Package,
  Key,
  Code,
  FileText,
  CheckCircle,
  X,
  ExternalLink,
  Loader2,
  GitPullRequest,
  GitMerge,
  RefreshCw,
} from "lucide-react";
import type { SecurityIssue, FixResponse } from "@/src/lib/types";
import { cn, formatRelativeTime, getIssueTypeLabel } from "@/src/lib/utils";
import {
  getFix,
  generateFix,
  createPR,
  closePR,
  getPRStatus,
} from "@/src/lib/api";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { IssueAlertDismissDialog } from "@/src/components/IssueAlertDismissDialog";

interface IssueDetailsProps {
  issue: SecurityIssue;
  /** User lacks write access to the repo — hide write actions (dismiss etc.); server enforces regardless. */
  readOnly?: boolean;
  onUpdate?: () => void;
  /**
   * Closes the parent sheet (e.g. from the list/drawer). Used for long-running
   * **fix generation** (see 30s toast path), not for successful **per-issue
   * alert dismiss** — that path intentionally does not call onClose. Repository
   * **bulk fix** uses `BulkFixModal`, not this component.
   */
  onClose?: () => void;
  /**
   * Fires when a nested Radix dialog (dismiss) opens or closes. Parent `Sheet` should
   * use this to `preventDefault` on `onPointerDownOutside` / `onInteractOutside` on
   * `SheetContent` — otherwise the portaled inner dialog is treated as “outside” the
   * sheet and the drawer closes, killing the dismiss modal.
   */
  onNestedDialogOpenChange?: (open: boolean) => void;
}

export function IssueDetails({
  issue,
  readOnly = false,
  onUpdate,
  onClose,
  onNestedDialogOpenChange,
}: IssueDetailsProps) {
  const manualPollIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const [fixState, setFixState] = useState<
    "idle" | "loading" | "generating" | "ready" | "committing"
  >("idle");
  const [fixData, setFixData] = useState<FixResponse | null>(null);
  const [showDismissDialog, setShowDismissDialog] = useState(false);
  const [isClosingPR, setIsClosingPR] = useState(false);
  const [showRegenerateDialog, setShowRegenerateDialog] = useState(false);
  const [regenerateInstructions, setRegenerateInstructions] = useState("");
  const [showLongRunningMessage, setShowLongRunningMessage] = useState(false);

  // Ref to track if we're currently fetching to prevent multiple simultaneous requests
  const isFetchingRef = useRef(false);
  // Ref to track if we're generating to prevent state reset on issue refresh
  const isGeneratingRef = useRef(false);
  // Ref to track the long-running message timeout so we can clear it when fix completes
  const longRunningTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const onNestedDialogOpenChangeRef = useRef(onNestedDialogOpenChange);
  onNestedDialogOpenChangeRef.current = onNestedDialogOpenChange;

  useEffect(() => {
    onNestedDialogOpenChangeRef.current?.(showDismissDialog);
    return () => {
      onNestedDialogOpenChangeRef.current?.(false);
    };
  }, [showDismissDialog]);

  // Reset fixData when issue changes
  useEffect(() => {
    setFixData(null);
    // Don't reset fixState to "idle" if we're currently generating or loading
    // This prevents the button from reverting when onUpdate refreshes the issue
    // Also check fixState to prevent reset during active generation or loading
    // If issue has fix ready, set loading state immediately to show loading button
    if (issue.fix_generation_status === "ready" && issue.has_fix_suggestion) {
      setFixState("loading");
    } else if (!isGeneratingRef.current && fixState !== "committing" && fixState !== "generating" && fixState !== "loading") {
      setFixState("idle");
    }
    isFetchingRef.current = false;
  }, [issue.id]);

  // Check fix generation status on mount and when issue changes
  useEffect(() => {
    let pollInterval: NodeJS.Timeout | null = null;
    let timeoutMessageId: NodeJS.Timeout | null = null;

    const checkFixStatus = async () => {
      try {
        const response = await getFix(issue.id);
        // Check if fix is actually ready (has fix data)
        const isFixReady =
          response.success &&
          !response.processing &&
          (response.diff ||
            response.fixed_content ||
            response.no_changes_needed);

        if (isFixReady) {
          // Fix is ready - clear everything and update UI
          clearInterval(pollInterval!);
          clearTimeout(timeoutMessageId!);
          // Clear the long-running timeout if it exists
          if (longRunningTimeoutRef.current) {
            clearTimeout(longRunningTimeoutRef.current);
            longRunningTimeoutRef.current = null;
          }
          setFixData(response);
          setFixState("ready");
          setShowLongRunningMessage(false);
          onUpdate?.();
        } else if (response.processing) {
          setFixState("generating");
          // Only show toast if still processing and we haven't shown it yet
          if (
            !showLongRunningMessage &&
            !timeoutMessageId &&
            !longRunningTimeoutRef.current
          ) {
            timeoutMessageId = setTimeout(async () => {
              // Double-check we're still processing before showing toast
              // Only show toast if fix is still processing AND no fix data exists yet
              try {
                const currentStatus = await getFix(issue.id);
                const isCurrentFixReady =
                  currentStatus.success &&
                  !currentStatus.processing &&
                  (currentStatus.diff ||
                    currentStatus.fixed_content ||
                    currentStatus.no_changes_needed);

                // Only show toast if still processing and fix is NOT ready
                if (
                  currentStatus.processing &&
                  isGeneratingRef.current &&
                  !isCurrentFixReady
                ) {
                  setShowLongRunningMessage(true);
                  toast.info(
                    "Fix generation is taking longer than expected. We'll notify you on Slack once it's complete!",
                    { duration: 10000 },
                  );
                  // Close the drawer when toast shows
                  onClose?.();
                } else if (isCurrentFixReady) {
                  // Fix is ready, clear timeout to prevent toast
                  if (longRunningTimeoutRef.current) {
                    clearTimeout(longRunningTimeoutRef.current);
                    longRunningTimeoutRef.current = null;
                  }
                }
              } catch (err) {
                // If check fails, don't show toast
                console.error("Failed to check fix status for toast:", err);
              }
            }, 30000);
            longRunningTimeoutRef.current = timeoutMessageId;
          }
        } else {
          setFixState("idle");
          setShowLongRunningMessage(false);
          clearInterval(pollInterval!);
          clearTimeout(timeoutMessageId!);
        }
      } catch (err) {
        console.error("Polling for fix failed:", err);
        setFixState("idle");
        setShowLongRunningMessage(false);
        clearInterval(pollInterval!);
        clearTimeout(timeoutMessageId!);
      }
    };

    // If we're actively generating (via handleGenerateFix), don't reset state
    // even if issue status hasn't updated yet (prevents race condition in production)
    // Also check if fixState is already "generating" to prevent reset
    if (isGeneratingRef.current || fixState === "generating") {
      // We're generating, keep state as "generating" and let manual polling handle it
      // Don't reset state even if issue.fix_generation_status hasn't updated yet
      setFixState("generating");
      
      // IMPORTANT: Don't return early - we need to ensure polling continues
      // The manual polling from handleGenerateFix should be running, but if it was
      // cleared by a previous cleanup, we need to restart it if issue status is "generating"
      if (issue.fix_generation_status === "generating" && !manualPollIntervalRef.current && !fixData) {
        // Manual polling was cleared but we're still generating - restart it
        pollInterval = setInterval(checkFixStatus, 5000);
        manualPollIntervalRef.current = pollInterval;
      }
      return; // Don't run the rest of the effect
    }

    if (issue.fix_generation_status === "generating" && !fixData) {
      // Only start polling if we don't already have fix data
      setFixState("generating");
      pollInterval = setInterval(checkFixStatus, 5000);
    } else if (issue.fix_generation_status === "generating" && fixData) {
      // If we already have fix data but status is still "generating",
      // it might be stale - just set state to ready
      setFixState("ready");
    } else if (
      issue.fix_generation_status === "ready" &&
      issue.has_fix_suggestion &&
      !fixData &&
      !isFetchingRef.current
    ) {
      // Only fetch if we don't already have the fix data and we're not already fetching
      isFetchingRef.current = true;
      setFixState("loading"); // Set loading state while fetching
      getFix(issue.id)
        .then((response) => {
          isFetchingRef.current = false;
          if (response.success && !response.processing) {
            setFixData(response);
            setFixState("ready");
          } else {
            setFixState("idle");
          }
        })
        .catch(() => {
          isFetchingRef.current = false;
          setFixState("idle");
        });
    } else if (issue.fix_generation_status === "ready" && fixData) {
      // Already have fix data, just set state
      setFixState("ready");
    } else if (issue.fix_generation_status === "failed") {
      setFixState("idle");
    } else if (issue.has_fix_suggestion && !fixData && !isFetchingRef.current) {
      // Only fetch if we don't already have the fix data and we're not already fetching
      isFetchingRef.current = true;
      setFixState("loading"); // Set loading state while fetching
      getFix(issue.id)
        .then((response) => {
          isFetchingRef.current = false;
          if (response.success && !response.processing) {
            setFixData(response);
            setFixState("ready");
          } else {
            setFixState("idle");
          }
        })
        .catch(() => {
          isFetchingRef.current = false;
          setFixState("idle");
        });
    } else {
      // Only reset to idle if we're not currently generating
      // This prevents the button from reverting when issue object refreshes
      // isGeneratingRef is the source of truth for whether we're actively generating
      if (!isGeneratingRef.current) {
        setFixState("idle");
      }
    }

    return () => {
      if (pollInterval) clearInterval(pollInterval);
      if (timeoutMessageId) clearTimeout(timeoutMessageId);
      if (longRunningTimeoutRef.current) {
        clearTimeout(longRunningTimeoutRef.current);
        longRunningTimeoutRef.current = null;
      }
      // DON'T clear manualPollIntervalRef if we're actively generating
      // The manual polling from handleGenerateFix should continue even if this effect re-runs
      // Only clear it if we're not generating (isGeneratingRef is the source of truth)
      if (manualPollIntervalRef.current && !isGeneratingRef.current) {
        clearInterval(manualPollIntervalRef.current);
        manualPollIntervalRef.current = null;
      }
      isFetchingRef.current = false; // Reset on cleanup
    };
  }, [
    issue.id,
    issue.fix_generation_status,
    issue.has_fix_suggestion,
    // Removed onUpdate from dependencies - it was causing the effect to run
    // when onUpdate is called, which could reset state before isGeneratingRef is set
    // onUpdate is only used inside the effect, not as a dependency
    // Removed fixData from dependencies to prevent infinite loop
    // fixData is checked in the conditions above to prevent re-fetching
    // Using isFetchingRef to prevent multiple simultaneous requests
  ]);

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

  const TypeIcon = getTypeIcon();

  const getSeverityBadgeVariant = (severity: string) => {
    switch (severity) {
      case "critical":
        return "danger" as const;
      case "high":
        return "warning" as const;
      case "medium":
        return "info" as const;
      case "low":
        return "success" as const;
      default:
        return "outline" as const;
    }
  };

  const handleGenerateFix = async (
    regenerate: boolean = false,
    instructions?: string,
  ) => {
    setFixState("generating");
    isGeneratingRef.current = true;
    setShowRegenerateDialog(false);
    setShowLongRunningMessage(false);
    try {
      const response = await generateFix(issue.id, regenerate, instructions);
      if (response.success) {
        if (response.processing) {
          // Don't show toast immediately - only show if it takes longer than 30 seconds
          // Start polling immediately when processing starts
          // Don't wait for issue object to update
          // Clear any existing manual polling interval and timeout
          if (manualPollIntervalRef.current) {
            clearInterval(manualPollIntervalRef.current);
          }
          if (longRunningTimeoutRef.current) {
            clearTimeout(longRunningTimeoutRef.current);
            longRunningTimeoutRef.current = null;
          }

          // Set timeout for long-running message (30 seconds)
          longRunningTimeoutRef.current = setTimeout(async () => {
            // Double-check we're still processing before showing toast
            // Only show toast if fix is still processing AND no fix data exists yet
            try {
              const currentStatus = await getFix(issue.id);
              // Check if fix is actually ready (has fix data)
              const isFixReady =
                currentStatus.success &&
                !currentStatus.processing &&
                (currentStatus.diff ||
                  currentStatus.fixed_content ||
                  currentStatus.no_changes_needed);

              // Only show toast if still processing and fix is NOT ready
              if (
                currentStatus.processing &&
                isGeneratingRef.current &&
                !isFixReady
              ) {
                setShowLongRunningMessage(true);
                toast.info(
                  "Fix generation is taking longer than expected. We'll notify you on Slack once it's complete!",
                  { duration: 10000 },
                );
                // Close the drawer when toast shows
                onClose?.();
              } else if (isFixReady) {
                // Fix is ready, clear timeout to prevent toast
                if (longRunningTimeoutRef.current) {
                  clearTimeout(longRunningTimeoutRef.current);
                  longRunningTimeoutRef.current = null;
                }
              }
            } catch (err) {
              // If check fails, don't show toast
              console.error("Failed to check fix status for toast:", err);
            }
          }, 30000);

          manualPollIntervalRef.current = setInterval(async () => {
            try {
              const statusResponse = await getFix(issue.id);
              // Check if fix is actually ready (has fix data)
              const isFixReady =
                statusResponse.success &&
                !statusResponse.processing &&
                (statusResponse.diff ||
                  statusResponse.fixed_content ||
                  statusResponse.no_changes_needed);

              if (isFixReady) {
                // Fix is ready - clear everything and update UI
                if (manualPollIntervalRef.current) {
                  clearInterval(manualPollIntervalRef.current);
                  manualPollIntervalRef.current = null;
                }
                // Clear the long-running timeout if it exists
                if (longRunningTimeoutRef.current) {
                  clearTimeout(longRunningTimeoutRef.current);
                  longRunningTimeoutRef.current = null;
                }
                isGeneratingRef.current = false;
                setFixData(statusResponse);
                setFixState("ready");
                setShowLongRunningMessage(false);
                onUpdate?.();
              } else if (!statusResponse.processing && statusResponse.error) {
                if (manualPollIntervalRef.current) {
                  clearInterval(manualPollIntervalRef.current);
                  manualPollIntervalRef.current = null;
                }
                // Clear the long-running timeout if it exists
                if (longRunningTimeoutRef.current) {
                  clearTimeout(longRunningTimeoutRef.current);
                  longRunningTimeoutRef.current = null;
                }
                isGeneratingRef.current = false;
                setFixState("idle");
                toast.error(statusResponse.error || "Fix generation failed");
              }
            } catch (err) {
              console.error("Polling for fix failed:", err);
            }
          }, 5000);

          // Stop polling after 10 minutes
          setTimeout(() => {
            if (manualPollIntervalRef.current) {
              clearInterval(manualPollIntervalRef.current);
              manualPollIntervalRef.current = null;
            }
            if (longRunningTimeoutRef.current) {
              clearTimeout(longRunningTimeoutRef.current);
              longRunningTimeoutRef.current = null;
            }
            isGeneratingRef.current = false;
          }, 600000);
          onUpdate?.();
        } else {
          setFixData(response);
          setFixState("ready");
          if (regenerate) {
            toast.success("New fix suggestion generated!");
          }
        }
      } else {
        isGeneratingRef.current = false;
        toast.error(response.error || "Failed to generate fix");
        setFixState("idle");
      }
    } catch (err) {
      isGeneratingRef.current = false;
      toast.error(
        err instanceof Error ? err.message : "Failed to generate fix",
      );
      setFixState("idle");
    }
  };

  const handleOpenRegenerateDialog = () => {
    setRegenerateInstructions("");
    setShowRegenerateDialog(true);
  };

  const handleRegenerate = () => {
    handleGenerateFix(true, regenerateInstructions || undefined);
  };

  const handleCreatePR = async (autoMerge: boolean = false) => {
    setFixState("committing");
    try {
      const response = await createPR(issue.id, autoMerge);

      if (response.processing) {
        // PR creation is running in the background — poll for status
        toast.info("PR creation started. This may take a minute while the lock file is updated...");
        const pollInterval = setInterval(async () => {
          try {
            const status = await getPRStatus(issue.id);
            if (status.pr_creation_status === "done") {
              clearInterval(pollInterval);
              if (status.pr_merged) {
                toast.success("PR created and merged successfully!");
              } else {
                toast.success("Pull request created successfully!");
              }
              if (status.pr_url) {
                window.open(status.pr_url, "_blank");
              }
              onUpdate?.();
            } else if (status.pr_creation_status === "error") {
              clearInterval(pollInterval);
              toast.error("Failed to create PR. Check Slack for details.");
              setFixState("ready");
            }
          } catch {
            // keep polling on transient errors
          }
        }, 5000);
        // Stop polling after 15 minutes
        setTimeout(() => {
          clearInterval(pollInterval);
          if (fixState === "committing") {
            toast.error("PR creation is taking longer than expected. Check Slack for updates.");
            setFixState("ready");
          }
        }, 900000);
        return;
      }

      if (response.success) {
        if (response.merged) {
          toast.success("PR created and merged successfully!");
        } else {
          toast.success("Pull request created successfully!");
        }
        if (response.pr_url) {
          window.open(response.pr_url, "_blank");
        }
        onUpdate?.();
      } else {
        toast.error(response.error || "Failed to create PR");
        setFixState("ready");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create PR");
      setFixState("ready");
    }
  };

  const handleClosePR = async () => {
    setIsClosingPR(true);
    try {
      const response = await closePR(issue.id);
      if (response.success) {
        toast.success(
          "PR closed successfully. You can now generate a new fix.",
        );
        setFixState("idle");
        setFixData(null);
        onUpdate?.();
      } else {
        toast.error(response.error || "Failed to close PR");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to close PR");
    } finally {
      setIsClosingPR(false);
    }
  };

  return (
    <div className="flex flex-col h-full">
      {/* Fixed Header */}
      <div className="flex-shrink-0 p-6 pb-4">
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
            <div className="flex items-center gap-2 flex-wrap mb-2">
              <Badge variant={getSeverityBadgeVariant(issue.severity)}>
                {issue.severity}
              </Badge>
              <Badge variant="outline" className="text-xs font-normal">
                {getIssueTypeLabel(issue.type)}
              </Badge>
              <span className="text-xs text-muted-foreground">•</span>
              <a
                href={`https://github.com/${issue.repository_name}`}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-muted-foreground hover:text-primary hover:underline"
              >
                {issue.repository_name}
              </a>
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
            </div>

            <h2 className="text-xl font-semibold text-foreground mb-2">
              {issue.title}
            </h2>

            {issue.package_name && (
              <p className="text-sm text-muted-foreground mb-2">
                {issue.package_name}
                {issue.vulnerable_version && ` ${issue.vulnerable_version}`}
                {issue.patched_version && ` → ${issue.patched_version}`}
              </p>
            )}

            <div className="flex items-center gap-2">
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
                title="View on GitHub"
              >
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        </div>
      </div>

      {/* Divider */}
      <div className="flex-shrink-0 border-t border-border"></div>

      {/* Scrollable Content */}
      <div className="flex-1 overflow-y-auto p-6 pt-4">
        <div className="space-y-6">
          {/* Description */}
          {issue.description && (
            <div>
              <h3 className="text-sm font-medium text-foreground mb-2">
                Description
              </h3>
              <p className="text-sm text-muted-foreground whitespace-pre-wrap">
                {issue.description}
              </p>
            </div>
          )}

          {/* File location */}
          {issue.file_path && (
            <div>
              <h3 className="text-sm font-medium text-foreground mb-2">
                File Location
              </h3>
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <FileText className="w-4 h-4" />
                <code className="font-mono text-xs bg-surface-primary px-2 py-1 rounded">
                  {issue.file_path}
                  {issue.line_number && `:${issue.line_number}`}
                </code>
              </div>
            </div>
          )}

        </div>
      </div>

      {/* Divider */}
      <div className="flex-shrink-0 border-t border-border"></div>

      {/* Fixed Footer Actions */}
      <div className="flex-shrink-0 p-6 pt-4">
        <div className="flex items-center gap-2 flex-wrap">
          {readOnly && (
            <span className="text-xs text-muted-foreground italic">
              View only — you don&apos;t have access to this repository
            </span>
          )}
          {!readOnly && issue.status !== "dismissed" && (
            <Button
              onClick={() => setShowDismissDialog(true)}
              variant="outline"
              size="sm"
              className="text-destructive border-destructive/30 hover:bg-destructive/10"
            >
              <X className="w-4 h-4" />
              Dismiss
            </Button>
          )}

          {issue.cve_id && (
            <Button
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              asChild
            >
              <a
                href={`https://nvd.nist.gov/vuln/detail/${issue.cve_id}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                <ExternalLink className="w-4 h-4" />
                View CVE
              </a>
            </Button>
          )}
        </div>
      </div>

      <IssueAlertDismissDialog
        issue={issue}
        open={showDismissDialog}
        onOpenChange={setShowDismissDialog}
        onUpdate={onUpdate}
      />
    </div>
  );
}
