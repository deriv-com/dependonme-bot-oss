import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, Wrench, ExternalLink, Trash2, FileCode, MessageSquare } from "lucide-react";
import { getOutstandingFixes, adminClearBulkFix, adminCleanupZeroIssueFixes, getBulkFixDetails, sendFollowUpSlack, type OutstandingFixEntry, type BulkFixDetails } from "@/src/lib/api";
import { useAuth } from "@/src/hooks/useAuth";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog";
import { Checkbox } from "@/components/ui/checkbox";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

const STATUS_LABELS: Record<string, string> = {
  generating: "Generating",
  ready: "Ready",
  pr_creating: "Creating PR",
  pr_created: "PR created",
  error: "Error",
};

function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
  } catch {
    return iso;
  }
}

export function OutstandingFixes() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [entries, setEntries] = useState<OutstandingFixEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [clearTarget, setClearTarget] = useState<OutstandingFixEntry | null>(null);
  const [clearing, setClearing] = useState(false);
  const [detailEntry, setDetailEntry] = useState<OutstandingFixEntry | null>(null);
  const [detailFixContent, setDetailFixContent] = useState<BulkFixDetails | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const [selectedRepoIds, setSelectedRepoIds] = useState<Set<string>>(new Set());
  const [showFollowUpDialog, setShowFollowUpDialog] = useState(false);
  const [sendingFollowUp, setSendingFollowUp] = useState(false);
  const [cleanupZeroing, setCleanupZeroing] = useState(false);

  const role = (user?.role as string) ?? "user";
  const isAdmin = role === "admin";

  useEffect(() => {
    if (!isAdmin) {
      navigate("/admin", { replace: true });
      return;
    }
  }, [isAdmin, navigate]);

  useEffect(() => {
    let cancelled = false;
    getOutstandingFixes()
      .then((data) => {
        if (!cancelled) setEntries(data);
      })
      .catch(() => {
        if (!cancelled) toast.error("Failed to load fixes.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  // When details popup opens for a ready/pr_created entry, fetch code suggestion
  useEffect(() => {
    if (!detailEntry) {
      setDetailFixContent(null);
      return;
    }
    if (detailEntry.status !== "ready" && detailEntry.status !== "pr_created") {
      setDetailFixContent(null);
      return;
    }
    setLoadingDetails(true);
    setDetailFixContent(null);
    let cancelled = false;
    getBulkFixDetails(detailEntry.repository_id)
      .then((data) => {
        if (!cancelled) setDetailFixContent(data);
      })
      .catch(() => {
        if (!cancelled) toast.error("Failed to load fix details.");
      })
      .finally(() => {
        if (!cancelled) setLoadingDetails(false);
      });
    return () => { cancelled = true; };
  }, [detailEntry?.id, detailEntry?.repository_id, detailEntry?.status]);

  const allRepoIds = entries.map((e) => e.repository_id);
  const allSelected = allRepoIds.length > 0 && allRepoIds.every((id) => selectedRepoIds.has(id));
  const toggleSelectAll = () => {
    if (allSelected) setSelectedRepoIds(new Set());
    else setSelectedRepoIds(new Set(allRepoIds));
  };
  const toggleSelect = (repositoryId: string) => {
    setSelectedRepoIds((prev) => {
      const next = new Set(prev);
      if (next.has(repositoryId)) next.delete(repositoryId);
      else next.add(repositoryId);
      return next;
    });
  };

  const handleClear = async (entry: OutstandingFixEntry) => {
    setClearing(true);
    try {
      await adminClearBulkFix(entry.repository_id);
      setEntries((prev) => prev.filter((e) => e.id !== entry.id));
      toast.success("Fix entry cleared and PR closed (if any).");
      setClearTarget(null);
    } catch {
      toast.error("Failed to clear fix entry.");
    } finally {
      setClearing(false);
    }
  };

  const handleCleanupZeroIssues = async () => {
    setCleanupZeroing(true);
    try {
      const res = await adminCleanupZeroIssueFixes();
      const n = res.cleaned_repository_ids?.length ?? 0;
      if (n > 0) {
        setEntries((prev) => prev.filter((e) => !res.cleaned_repository_ids!.includes(e.repository_id)));
        toast.success(`${n} fix entr${n === 1 ? "y" : "ies"} cleaned (0 open issues). PRs closed.`);
      } else {
        toast.info("No fix entries with 0 open issues.");
      }
    } catch {
      toast.error("Failed to run cleanup.");
    } finally {
      setCleanupZeroing(false);
    }
  };

  if (!isAdmin) return null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <Wrench className="w-6 h-6" />
          Fixes
        </h1>
        <p className="text-muted-foreground mt-1">
          Repos with a bulk fix in progress or recently completed. PR status and maintainers where relevant.
        </p>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">Repos being fixed</CardTitle>
          <p className="text-xs text-muted-foreground">
            Excludes idle state. Sorted by last updated (newest first). Clear entries to remove old or obsolete fix state (we only use bulk fixes now).
          </p>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
            </div>
          ) : entries.length === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              No fixes in progress. Trigger a bulk fix from a repo to see it here.
            </p>
          ) : (
            <>
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-8 text-xs font-medium w-[40px] pr-0">
                    <Checkbox
                      checked={allSelected}
                      onCheckedChange={toggleSelectAll}
                      aria-label="Select all"
                    />
                  </TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[min(220px,25%)]">Repo</TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[120px]">Status</TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[140px] min-w-[120px]">Maintainers</TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[100px]">PR created</TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[140px]">Last updated</TableHead>
                  <TableHead className="h-8 text-xs font-medium w-[60px]"></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((e) => (
                  <TableRow
                    key={e.id}
                    className="h-11 cursor-pointer hover:bg-muted/50"
                    onClick={() => setDetailEntry(e)}
                  >
                    <TableCell className="py-1.5 w-[40px] pr-0" onClick={(ev) => ev.stopPropagation()}>
                      <Checkbox
                        checked={selectedRepoIds.has(e.repository_id)}
                        onCheckedChange={() => toggleSelect(e.repository_id)}
                        aria-label={`Select ${e.repo_full_name || e.repository_id}`}
                      />
                    </TableCell>
                    <TableCell className="py-1.5 text-sm font-medium min-w-0 max-w-[220px]">
                      <span className="truncate block" title={e.repo_full_name || e.repository_id || ""}>
                        {e.repo_full_name || e.repository_id || "—"}
                      </span>
                    </TableCell>
                    <TableCell className="py-1.5 w-[120px]">
                      <Badge
                        variant={e.status === "error" ? "danger" : "outline"}
                        className={
                          e.status === "error"
                            ? "text-xs"
                            : e.status === "generating"
                              ? "text-xs border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400"
                              : e.status === "ready"
                                ? "text-xs border-green-500/50 bg-green-500/10 text-green-600 dark:text-green-400"
                                : e.status === "pr_creating"
                                  ? "text-xs border-violet-500/50 bg-violet-500/10 text-violet-600 dark:text-violet-400"
                                  : e.status === "pr_created"
                                    ? "text-xs border-blue-500/50 bg-blue-500/10 text-blue-600 dark:text-blue-400"
                                    : "text-xs"
                        }
                      >
                        {STATUS_LABELS[e.status] ?? e.status}
                      </Badge>
                      {e.error_message && (
                        <p className="text-xs text-destructive mt-1 truncate max-w-[200px]" title={e.error_message}>
                          {e.error_message}
                        </p>
                      )}
                    </TableCell>
                    <TableCell className="py-1.5 w-[140px] min-w-[120px] text-xs text-muted-foreground">
                      {e.maintainers?.length
                        ? e.maintainers.map((m) => `@${m}`).join(", ")
                        : "—"}
                    </TableCell>
                    <TableCell className="py-1.5 w-[100px]" onClick={(ev) => ev.stopPropagation()}>
                      {e.pr_url ? (
                        <a
                          href={e.pr_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                        >
                          #{e.pr_number ?? "PR"}
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="py-1.5 w-[140px] text-xs text-muted-foreground whitespace-nowrap">
                      {formatDate(e.updated_at)}
                    </TableCell>
                    <TableCell className="py-1.5 w-[60px]" onClick={(ev) => ev.stopPropagation()}>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 w-7 p-0 text-muted-foreground hover:text-destructive"
                        onClick={() => setClearTarget(e)}
                        title="Clear this fix entry"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="flex items-center gap-2 pt-4 border-t border-border mt-4 flex-wrap">
              <Button
                variant="outline"
                size="sm"
                disabled={cleanupZeroing || entries.length === 0}
                onClick={handleCleanupZeroIssues}
                title="Clear fix state and close PRs for repos that have 0 open issues (e.g. fixed outside the app)"
              >
                {cleanupZeroing ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <Trash2 className="w-4 h-4 mr-2" />}
                Clean up repos with 0 issues
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={selectedRepoIds.size === 0}
                onClick={() => setShowFollowUpDialog(true)}
              >
                <MessageSquare className="w-4 h-4 mr-2" />
                Send follow-up (Slack)
              </Button>
              {selectedRepoIds.size > 0 && (
                <span className="text-xs text-muted-foreground">
                  {selectedRepoIds.size} selected
                </span>
              )}
            </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={!!detailEntry} onOpenChange={(open) => !open && (setDetailEntry(null), setDetailFixContent(null))}>
        <DialogContent className="max-w-3xl max-h-[90vh] overflow-hidden flex flex-col">
          <DialogHeader>
            <DialogTitle>Fix details</DialogTitle>
            <DialogDescription>
              {detailEntry?.repo_full_name || detailEntry?.repository_id || "Repository"}
            </DialogDescription>
          </DialogHeader>
          <div className="flex-1 overflow-y-auto space-y-4 text-sm pr-1">
            {detailEntry && (
              <>
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
                  <div>
                    <span className="text-muted-foreground">Status</span>
                    <div className="mt-1">
                      <Badge
                        variant={detailEntry.status === "error" ? "danger" : "outline"}
                        className={
                          detailEntry.status === "error"
                            ? "text-xs"
                            : detailEntry.status === "generating"
                              ? "text-xs border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400"
                              : detailEntry.status === "ready"
                                ? "text-xs border-green-500/50 bg-green-500/10 text-green-600 dark:text-green-400"
                                : detailEntry.status === "pr_creating"
                                  ? "text-xs border-violet-500/50 bg-violet-500/10 text-violet-600 dark:text-violet-400"
                                  : detailEntry.status === "pr_created"
                                    ? "text-xs border-blue-500/50 bg-blue-500/10 text-blue-600 dark:text-blue-400"
                                    : "text-xs"
                        }
                      >
                        {STATUS_LABELS[detailEntry.status] ?? detailEntry.status}
                      </Badge>
                    </div>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Maintainers</span>
                    <p className="mt-1 font-medium">
                      {detailEntry.maintainers?.length
                        ? detailEntry.maintainers.map((m) => `@${m}`).join(", ")
                        : "—"}
                    </p>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Last updated</span>
                    <p className="mt-1">{formatDate(detailEntry.updated_at)}</p>
                  </div>
                </div>
                {detailEntry.error_message && (
                  <div>
                    <span className="text-muted-foreground">Error</span>
                    <p className="mt-1 rounded-md bg-destructive/10 border border-destructive/20 p-3 text-destructive whitespace-pre-wrap">
                      {detailEntry.error_message}
                    </p>
                  </div>
                )}
                {detailEntry.pr_url && (
                  <div>
                    <span className="text-muted-foreground">PR</span>
                    <p className="mt-1">
                      <a
                        href={detailEntry.pr_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                      >
                        #{detailEntry.pr_number ?? "PR"}
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    </p>
                  </div>
                )}

                {/* Code suggestion when status is Ready or PR created */}
                {(detailEntry.status === "ready" || detailEntry.status === "pr_created") && (
                  <div>
                    <h3 className="text-sm font-medium text-foreground mb-2">Code suggestion</h3>
                    {loadingDetails ? (
                      <div className="rounded-lg border border-border bg-muted/30 p-6 flex items-center justify-center gap-2 text-muted-foreground">
                        <Loader2 className="w-5 h-5 animate-spin" />
                        <span>Loading fix details…</span>
                      </div>
                    ) : detailFixContent?.summary || (detailFixContent?.fixes && Object.keys(detailFixContent.fixes).length > 0) ? (
                      <div className="rounded-lg border border-border overflow-hidden space-y-4">
                        {detailFixContent?.stats && (
                          <div className="px-4 py-2 bg-muted/30 text-xs text-muted-foreground border-b border-border">
                            {detailFixContent.stats.total ?? 0} issues
                            {[["critical", detailFixContent.stats.critical], ["high", detailFixContent.stats.high], ["medium", detailFixContent.stats.medium], ["low", detailFixContent.stats.low]]
                              .filter(([, n]) => typeof n === "number" && n > 0)
                              .map(([label, n]) => `${n} ${label}`)
                              .join(", ")}
                          </div>
                        )}
                        {detailFixContent?.summary && (
                          <div className="px-4 py-3 border-b border-border">
                            <p className="text-xs text-muted-foreground mb-1">Summary</p>
                            <p className="text-sm whitespace-pre-wrap">{detailFixContent.summary}</p>
                          </div>
                        )}
                        {detailFixContent?.fixes && Object.keys(detailFixContent.fixes).length > 0 && (
                          <div className="px-4 pb-4 space-y-3">
                            <p className="text-xs text-muted-foreground">Fixed files</p>
                            <div className="space-y-3 max-h-[320px] overflow-y-auto">
                              {Object.entries(detailFixContent.fixes).map(([filePath, content]) => (
                                <div key={filePath} className="rounded-md border border-border bg-muted/20 overflow-hidden">
                                  <div className="px-3 py-1.5 bg-muted/40 text-xs font-mono flex items-center gap-2">
                                    <FileCode className="h-3.5 w-3.5 shrink-0" />
                                    {filePath}
                                  </div>
                                  <pre className="p-3 text-xs font-mono whitespace-pre-wrap overflow-x-auto max-h-[200px] overflow-y-auto border-t border-border">
                                    {content}
                                  </pre>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-muted-foreground text-sm">No fix content available.</p>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={showFollowUpDialog} onOpenChange={(open) => !open && setShowFollowUpDialog(false)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Send follow-up (Slack)</DialogTitle>
            <DialogDescription>
              Send a Slack message asking maintainers what&apos;s going on (e.g. is the PR being reviewed? why isn&apos;t it created yet?). Each line has a link to the PR or the fix page. Ends with Dependabot Admin: @you. For now it is sent only to your DM as a test.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">
              {selectedRepoIds.size} repo(s) selected. Each line: repo name, tagged maintainers, and a link to the PR or fix page.
            </p>
            <Button
              className="w-full"
              disabled={sendingFollowUp}
              onClick={async () => {
                setSendingFollowUp(true);
                try {
                  await sendFollowUpSlack({
                    repository_ids: Array.from(selectedRepoIds),
                    send_to_test_dm: true,
                  });
                  toast.success("Follow-up sent to your DM.");
                  setShowFollowUpDialog(false);
                } catch (err) {
                  toast.error(err instanceof Error ? err.message : "Failed to send follow-up.");
                } finally {
                  setSendingFollowUp(false);
                }
              }}
            >
              {sendingFollowUp ? (
                <>
                  <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  Sending…
                </>
              ) : (
                <>
                  <MessageSquare className="w-4 h-4 mr-2" />
                  Send to my DM (test)
                </>
              )}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!clearTarget} onOpenChange={(open) => !open && setClearTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Clear this fix entry?</AlertDialogTitle>
            <AlertDialogDescription>
              This will close the PR on GitHub (if one was created) and reset the bulk fix state for{" "}
              <strong>{clearTarget?.repo_full_name || clearTarget?.repository_id || "this repo"}</strong> to idle.
              The entry will disappear from the list. You can trigger a new bulk fix from the repo page if needed.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => clearTarget && handleClear(clearTarget)}
              disabled={clearing}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {clearing ? "Clearing…" : "Clear"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
