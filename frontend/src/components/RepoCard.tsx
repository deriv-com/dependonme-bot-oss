import { useState, useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import {
  FolderGit2,
  Lock,
  Globe,
  RefreshCw,
  AlertTriangle,
  AlertOctagon,
  AlertCircle,
  Info,
  Loader2,
  Slack,
  ExternalLink,
  CheckCircle,
  Wand2,
  ChevronUp,
  X,
} from "lucide-react";
import BulkFixModal from "./BulkFixModal";
import { SlackNotificationsDialog } from "./SlackNotificationsDialog";
import { IssueDetails } from "./IssueDetails";
import { AiDismissStatusIndicator } from "@/src/components/AiDismissStatusIndicator";
import {
  canShowHeadlessQuickDismiss,
  HEADLESS_QUICK_DISMISS_TOOLTIP,
  runHeadlessQuickDismiss,
} from "@/src/lib/headlessQuickDismiss";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import type { Repository, SecurityIssue } from "@/src/lib/types";
import { sortIssuesBySeverityHighestFirst } from "@/src/lib/issueSort";
import { cn } from "@/src/lib/utils";
import {
  scanRepo,
  updateSubscription,
  getSlackConnectUrl,
  getIssue,
  getIssues,
  type UserProfile,
} from "@/src/lib/api";
import { useAuth } from "@/src/hooks/useAuth";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import {
  Sheet,
  SheetContent,
} from "@/components/ui/sheet";

interface RepoCardProps {
  repo: Repository;
  /** Return a Promise so callers can await a refetch after scans / subscription changes. */
  onUpdate?: () => void | Promise<void>;
  userProfile?: UserProfile | null;
  /** Unpin from the user's repo list (lib/myRepos.ts). Omitted → no remove control. */
  onRemove?: () => void;
}

export function RepoCard({ repo, onUpdate, userProfile, onRemove }: RepoCardProps) {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [headlessQuickLoadingIds, setHeadlessQuickLoadingIds] = useState<
    Set<string>
  >(() => new Set());

  const [scanning, setScanning] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [showSlackDialog, setShowSlackDialog] = useState(false);
  const [showIssues, setShowIssues] = useState(false);
  const [issues, setIssues] = useState<SecurityIssue[]>([]);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [connectingSlack, setConnectingSlack] = useState(false);

  // Track which openIssueId we've already fetched to prevent duplicate requests
  const fetchedIssueIdRef = useRef<string | null>(null);
  // Track if a fetch is currently in progress to prevent concurrent requests
  const isFetchingRef = useRef(false);
  /** When IssueDetails opens a nested Dialog (dismiss), prevent the Sheet from treating the portaled content as "outside" and closing. */
  const blockSheetForNestedDialogRef = useRef(false);

  // Get selected issue from URL params
  const openIssueId = searchParams.get("open");
  const selectedIssue = openIssueId
    ? issues.find(issue => issue.id === openIssueId) || null
    : null;

  /** Backend-computed write access; default true so stale payloads without the flag keep working. */
  const canWrite = repo.can_write !== false;

  // Get bulk fix modal state from URL params
  // Only show bulk fix if there's NO open issue drawer (issue drawer takes priority)
  const bulkFixParam = searchParams.get("bulkFix");
  const shouldShowBulkFix = bulkFixParam === repo.id && !openIssueId && canWrite;

  // Deep link to bulk fix on a repo the user can't write to: explain instead of opening.
  useEffect(() => {
    if (bulkFixParam === repo.id && !openIssueId && !canWrite) {
      toast.error(
        `You don't have access to ${repo.full_name} — write actions are disabled.`,
        { id: `no-access-${repo.id}` },
      );
      const newParams = new URLSearchParams(searchParams);
      newParams.delete("bulkFix");
      setSearchParams(newParams, { replace: true });
    }
  }, [bulkFixParam, openIssueId, canWrite, repo.id, repo.full_name]);

  // Auto-fetch issues when URL has an openIssueId param
  useEffect(() => {
    // Only fetch if issues are showing for THIS repo (showIssues === true)
    // This prevents ALL repo cards from fetching when only one needs the issue
    if (openIssueId && openIssueId !== fetchedIssueIdRef.current && showIssues && issues.length === 0 && !loadingIssues) {
      fetchedIssueIdRef.current = openIssueId;
      fetchIssues();
    }
    // Reset the ref when openIssueId is cleared
    if (!openIssueId) {
      fetchedIssueIdRef.current = null;
    }
  }, [openIssueId, showIssues]);

  const handleScan = async () => {
    setScanning(true);
    try {
      const [owner, name] = repo.full_name.split("/");
      const result = await scanRepo(owner, name);
      if (result.success) {
        if (result.archived_removed) {
          toast.success(
            result.message ||
              "Repository is archived on GitHub and has been removed from monitoring.",
          );
          await onUpdate?.();
          return;
        }
        toast.success(`Scan complete: ${result.issues_found} issues found`);
        await onUpdate?.();
        // Refresh issues if they're currently showing
        if (showIssues) {
          void fetchIssues();
        }
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanning(false);
    }
  };

  const fetchIssues = async () => {
    // Prevent concurrent fetches - if already fetching, skip this call
    if (isFetchingRef.current) {
      return;
    }

    isFetchingRef.current = true;
    setLoadingIssues(true);
    try {
      const result = await getIssues({
        repository: repo.full_name,
        page_size: 100, // Get all issues for this repo
      });
      setIssues(sortIssuesBySeverityHighestFirst(result.items));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Failed to load issues");
    } finally {
      setLoadingIssues(false);
      isFetchingRef.current = false;
    }
  };

  const toggleIssues = () => {
    const newShowIssues = !showIssues;
    setShowIssues(newShowIssues);
    if (newShowIssues && issues.length === 0) {
      fetchIssues();
    }
  };

  const handleToggleEnabled = async () => {
    if (!repo.subscription) return;

    setUpdating(true);
    try {
      const newEnabled = !repo.subscription.enabled;
      await updateSubscription(repo.subscription.id, { enabled: newEnabled });
      toast.success(newEnabled ? "Scanning enabled" : "Scanning disabled");
      await onUpdate?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update");
    } finally {
      setUpdating(false);
    }
  };

  const handleConnectSlack = async () => {
    if (!user?.id) return;

    setConnectingSlack(true);
    try {
      const { auth_url } = await getSlackConnectUrl();
      window.location.href = auth_url;
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to connect Slack",
      );
      setConnectingSlack(false);
    }
  };

  const isEnabled = repo.subscription?.enabled !== false;

  return (
    <Card
      className={cn(
        "transition-all",
        isEnabled ? "hover:border-primary/50" : "opacity-60",
      )}
    >
      <CardContent className="p-4">
        <div className="flex items-start gap-4">
          {/* Icon */}
          <div className="p-2 rounded-lg bg-surface-primary">
            <FolderGit2 className="w-5 h-5 text-primary" />
          </div>

          {/* Content */}
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <div className="flex items-center gap-2 flex-1 min-w-0">
                <a
                  href={`https://github.com/${repo.full_name}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-medium truncate text-foreground hover:text-primary hover:underline"
                  onClick={(e) => e.stopPropagation()}
                >
                  {repo.full_name}
                </a>
                <a
                  href={`https://github.com/${repo.full_name}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-muted-foreground hover:text-primary shrink-0"
                  onClick={(e) => e.stopPropagation()}
                  title="Open in GitHub"
                >
                  <ExternalLink className="w-4 h-4" />
                </a>
                {repo.private ? (
                  <Lock className="w-4 h-4 text-muted-foreground shrink-0" />
                ) : (
                  <Globe className="w-4 h-4 text-muted-foreground shrink-0" />
                )}
              </div>
              {!isEnabled && (
                <Badge variant="outline" className="text-xs shrink-0">
                  Paused
                </Badge>
              )}
            </div>

            {/* Issue counts with severity breakdown */}
            <div className="flex items-center gap-2 mt-2 flex-wrap">
              {repo.critical_count > 0 && (
                <Badge
                  variant="outline"
                  className="gap-1 cursor-pointer bg-red-500/20 text-red-700 border-red-500/40 dark:bg-red-500/20 dark:text-red-400 dark:border-red-500/50 hover:bg-red-500/30 dark:hover:bg-red-500/30"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleIssues();
                  }}
                >
                  <AlertOctagon className="w-3 h-3" />
                  {repo.critical_count} critical
                </Badge>
              )}
              {repo.high_count > 0 && (
                <Badge
                  variant="outline"
                  className="gap-1 cursor-pointer bg-orange-500/20 text-orange-700 border-orange-500/40 dark:bg-orange-500/20 dark:text-orange-400 dark:border-orange-500/50 hover:bg-orange-500/30 dark:hover:bg-orange-500/30"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleIssues();
                  }}
                >
                  <AlertTriangle className="w-3 h-3" />
                  {repo.high_count} high
                </Badge>
              )}
              {(repo.medium_count ?? 0) > 0 && (
                <Badge
                  variant="outline"
                  className="gap-1 cursor-pointer bg-yellow-500/20 text-yellow-700 border-yellow-500/40 dark:bg-yellow-500/20 dark:text-yellow-400 dark:border-yellow-500/50 hover:bg-yellow-500/30 dark:hover:bg-yellow-500/30"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleIssues();
                  }}
                >
                  <AlertCircle className="w-3 h-3" />
                  {repo.medium_count} medium
                </Badge>
              )}
              {(repo.low_count ?? 0) > 0 && (
                <Badge
                  variant="outline"
                  className="gap-1 cursor-pointer bg-blue-500/20 text-blue-700 border-blue-500/40 dark:bg-blue-500/20 dark:text-blue-400 dark:border-blue-500/50 hover:bg-blue-500/30 dark:hover:bg-blue-500/30"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleIssues();
                  }}
                >
                  <Info className="w-3 h-3" />
                  {repo.low_count} low
                </Badge>
              )}
              {repo.open_issues_count === 0 && (
                <span className="text-sm text-green-500 flex items-center gap-1">
                  <CheckCircle className="w-4 h-4" />
                  No issues
                </span>
              )}
            </div>

          </div>

          {/* Quick toggle & Actions */}
          <div className="flex items-center gap-3">
            {!canWrite && (
              <span
                className="text-xs text-muted-foreground italic"
                title="You don't have access to this repository on GitHub — actions are disabled"
              >
                View only — no access to this repo
              </span>
            )}

            {/* Enable/Disable toggle */}
            {canWrite && repo.subscription && (
              <Switch
                checked={isEnabled}
                onCheckedChange={handleToggleEnabled}
                disabled={updating}
                title={isEnabled ? "Disable scanning" : "Enable scanning"}
              />
            )}

            <div className="flex items-center gap-1 border-l border-border pl-3">
              {canWrite && (
                <>
                  <Button
                    onClick={handleScan}
                    disabled={scanning || !isEnabled}
                    variant="ghost"
                    size="icon-sm"
                    title="Scan now"
                  >
                    {scanning ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <RefreshCw className="w-4 h-4" />
                    )}
                  </Button>

                  <Button
                    onClick={() => {
                      const newParams = new URLSearchParams(searchParams);
                      newParams.delete("open"); // Remove open param if present
                      newParams.set("bulkFix", repo.id);
                      setSearchParams(newParams);
                    }}
                    disabled={!isEnabled}
                    variant="ghost"
                    size="icon-sm"
                    title={
                      !isEnabled
                        ? "Repository is disabled"
                        : "Bulk fix all issues"
                    }
                    className="text-purple-600 hover:bg-purple-50 dark:text-purple-400 dark:hover:bg-purple-950"
                  >
                    <Wand2 className="w-4 h-4" />
                  </Button>
                </>
              )}

              <Button
                onClick={() => setShowSlackDialog(true)}
                variant="ghost"
                size="icon-sm"
                title="Setup Slack notifications"
                className="text-[#611f69] hover:bg-[#611f69]/10 dark:text-[#E01E5A] dark:hover:bg-[#E01E5A]/10"
              >
                <Slack className="w-4 h-4" />
              </Button>

              {onRemove && (
                <Button
                  onClick={onRemove}
                  variant="ghost"
                  size="icon-sm"
                  title="Remove from my repositories"
                  className="text-muted-foreground hover:text-destructive"
                >
                  <X className="w-4 h-4" />
                </Button>
              )}
            </div>
          </div>
        </div>

      </CardContent>

      <SlackNotificationsDialog
        open={showSlackDialog}
        onOpenChange={setShowSlackDialog}
        userProfile={userProfile}
        contextLabel={repo.full_name}
        onConnect={handleConnectSlack}
        connectingSlack={connectingSlack}
      />

        {/* Issues List - Expandable */}
        {showIssues && (
          <div className="mt-3 pt-3 border-t border-border">
            <div className="flex items-center justify-between mb-2 px-3">
              <h3 className="text-xs font-medium text-muted-foreground uppercase tracking-wide">
                Issues ({issues.length})
              </h3>
              <button
                onClick={() => setShowIssues(false)}
                className="text-muted-foreground hover:text-foreground transition-colors"
              >
                <ChevronUp className="h-3.5 w-3.5" />
              </button>
            </div>

            {loadingIssues ? (
              <div className="flex items-center justify-center py-4">
                <Loader2 className="h-5 w-5 animate-spin text-primary" />
              </div>
            ) : issues.length === 0 ? (
              <div className="text-center py-4 text-muted-foreground">
                <p className="text-xs">No open issues</p>
              </div>
            ) : (
              <div className="space-y-0.5">
                {issues.map((issue) => {
                  const config = issue.severity === "critical"
                    ? { icon: AlertOctagon, color: "text-red-600 dark:text-red-400" }
                    : issue.severity === "high"
                    ? { icon: AlertTriangle, color: "text-orange-600 dark:text-orange-400" }
                    : issue.severity === "medium"
                    ? { icon: AlertCircle, color: "text-yellow-600 dark:text-yellow-400" }
                    : { icon: Info, color: "text-blue-600 dark:text-blue-400" };
                  
                  const Icon = config.icon;
                  const rowLoading = headlessQuickLoadingIds.has(issue.id);
                  const showHeadlessQuick =
                    canWrite && canShowHeadlessQuickDismiss(issue);

                  return (
                    <div
                      key={issue.id}
                      className="flex items-center gap-0.5 pl-1 pr-1 rounded hover:bg-muted/80 transition-colors group/row"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          const newParams = new URLSearchParams(searchParams);
                          newParams.delete("bulkFix"); // Remove bulkFix param if present
                          newParams.set("open", issue.id);
                          setSearchParams(newParams);
                        }}
                        className="flex-1 min-w-0 text-left flex items-center gap-3 py-2 pl-2 pr-1"
                      >
                        <Icon className={cn("h-4 w-4 flex-shrink-0", config.color)} />
                        <AiDismissStatusIndicator
                          ai_dismiss_analysis_status={
                            issue.ai_dismiss_analysis_status
                          }
                          ai_dismissable={issue.ai_dismissable}
                          ai_dismiss_explanation={issue.ai_dismiss_explanation}
                          className="shrink-0"
                        />
                        <span className="text-sm text-foreground truncate flex-1 min-w-0">
                          {issue.title}
                        </span>
                        {issue.package_name && (
                          <span className="text-xs text-muted-foreground truncate max-w-[120px]">
                            {issue.package_name}
                          </span>
                        )}
                      </button>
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
                                disabled={rowLoading}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  if (rowLoading) return;
                                  setHeadlessQuickLoadingIds((prev) =>
                                    new Set(prev).add(issue.id),
                                  );
                                  void (async () => {
                                    try {
                                      const r = await runHeadlessQuickDismiss(issue);
                                      if (r.ok) {
                                        toast.success("Issue dismissed");
                                        setIssues((prev) =>
                                          sortIssuesBySeverityHighestFirst(
                                            prev.filter(
                                              (i) => i.id !== issue.id,
                                            ),
                                          ),
                                        );
                                      } else if (r.code === "not_recommended") {
                                        toast.message(
                                          "AI does not recommend dismissing. Open the issue to use the full dismiss flow.",
                                        );
                                        try {
                                          const u = await getIssue(issue.id);
                                          setIssues((prev) =>
                                            sortIssuesBySeverityHighestFirst(
                                              prev.map((i) =>
                                                i.id === issue.id ? u : i,
                                              ),
                                            ),
                                          );
                                        } catch {
                                          /* keep row as-is; toast is enough */
                                        }
                                      } else if (r.code === "timeout") {
                                        toast.error(
                                          "Dismiss check timed out. Try again.",
                                        );
                                      } else {
                                        toast.error(
                                          r.message ||
                                            "Could not dismiss. Try from the issue panel.",
                                        );
                                      }
                                    } finally {
                                      setHeadlessQuickLoadingIds((prev) => {
                                        const next = new Set(prev);
                                        next.delete(issue.id);
                                        return next;
                                      });
                                    }
                                  })();
                                }}
                              >
                                {rowLoading ? (
                                  <Loader2 className="h-2.5 w-2.5 animate-spin" />
                                ) : (
                                  <X className="h-2.5 w-2.5" />
                                )}
                              </Button>
                            </span>
                          </TooltipTrigger>
                          <TooltipContent
                            side="left"
                            className="max-w-xs text-left"
                          >
                            {HEADLESS_QUICK_DISMISS_TOOLTIP}
                          </TooltipContent>
                        </Tooltip>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

      {/* Issue Details Drawer */}
      {selectedIssue && (
        <Sheet
          open={!!selectedIssue}
          onOpenChange={(open) => {
            if (!open) {
              const newParams = new URLSearchParams(searchParams);
              newParams.delete("open");
              setSearchParams(newParams);
            }
          }}
        >
          <SheetContent
            side="right"
            className="w-full sm:max-w-xl p-0 overflow-hidden"
            onPointerDownOutside={(e) => {
              if (blockSheetForNestedDialogRef.current) e.preventDefault();
            }}
            onInteractOutside={(e) => {
              if (blockSheetForNestedDialogRef.current) e.preventDefault();
            }}
            onFocusOutside={(e) => {
              if (blockSheetForNestedDialogRef.current) e.preventDefault();
            }}
          >
            <IssueDetails
              issue={selectedIssue}
              readOnly={!canWrite}
              onUpdate={async () => {
                await fetchIssues();
                await onUpdate?.();
              }}
              onClose={() => {
                const newParams = new URLSearchParams(searchParams);
                newParams.delete("open");
                setSearchParams(newParams);
              }}
              onNestedDialogOpenChange={(o) => {
                blockSheetForNestedDialogRef.current = o;
              }}
            />
          </SheetContent>
        </Sheet>
      )}

      {/* Bulk Fix Modal */}
      {shouldShowBulkFix && (
        <BulkFixModal
          repositoryId={repo.id}
          repositoryName={repo.full_name}
          onClose={() => {
            const newParams = new URLSearchParams(searchParams);
            newParams.delete("bulkFix");
            setSearchParams(newParams);
            onUpdate?.(); // Refresh repo data after bulk fix
          }}
        />
      )}
    </Card>
  );
}
