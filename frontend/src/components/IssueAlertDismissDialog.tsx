import { useState, useEffect, useId, useRef } from "react";
import { X, Loader2, Bot } from "lucide-react";
import type { SecurityIssue } from "@/src/lib/types";
import {
  cn,
  formatDismissErrorForDisplay,
  redactSensitiveTokensInText,
} from "@/src/lib/utils";
import { getIssue, dismissIssue, analyzeDismiss } from "@/src/lib/api";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DISMISS_REASONS } from "@/src/lib/dismissReasons";

export type IssueAlertDismissDialogProps = {
  issue: SecurityIssue;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /**
   * Called after: AI pre-check finished (incl. async/poll) and after successful
   * GitHub dismiss — parent should refetch the issue or list.
   */
  onUpdate?: () => void;
  /** Fires when the AI pre-check is actively running (for external spinners). */
  onDismissCheckLoadingChange?: (loading: boolean) => void;
};

export function IssueAlertDismissDialog({
  issue,
  open,
  onOpenChange,
  onUpdate,
  onDismissCheckLoadingChange,
}: IssueAlertDismissDialogProps) {
  const idPrefix = useId();
  const onUpdateRef = useRef(onUpdate);
  onUpdateRef.current = onUpdate;
  const [githubAlertDismissing, setGithubAlertDismissing] = useState(false);
  const [analyzingIssueAlertDismiss, setAnalyzingIssueAlertDismiss] =
    useState(false);
  const [selectedDismissReason, setSelectedDismissReason] = useState("");
  const [dismissComment, setDismissComment] = useState("");
  const [dismissAnalysis, setDismissAnalysis] = useState<{
    dismissable: boolean;
    reason: string | null;
    explanation: string;
  } | null>(null);

  const pollTimeoutsRef = useRef<ReturnType<typeof setTimeout>[]>([]);
  const cancelRef = useRef(false);

  const dismissReasons =
    DISMISS_REASONS[issue.type] || DISMISS_REASONS.dependabot;

  const clearPollTimeouts = () => {
    for (const t of pollTimeoutsRef.current) {
      clearTimeout(t);
    }
    pollTimeoutsRef.current = [];
  };

  const scheduleTimeout = (fn: () => void, ms: number) => {
    const id = setTimeout(fn, ms);
    pollTimeoutsRef.current.push(id);
  };

  useEffect(() => {
    if (!open) {
      clearPollTimeouts();
      cancelRef.current = true;
      return;
    }

    cancelRef.current = false;
    setDismissAnalysis(null);
    setSelectedDismissReason("");
    setDismissComment("");
    setAnalyzingIssueAlertDismiss(true);
    onDismissCheckLoadingChange?.(true);

    let startedPolling = false;

    const run = async () => {
      try {
        const result = await analyzeDismiss(issue.id);
        if (cancelRef.current) return;
        if ("processing" in result && result.processing) {
          startedPolling = true;
          const pollIntervalMs = 1500;
          const maxWaitMs = 90_000;
          const started = Date.now();

          const poll = async (): Promise<void> => {
            if (cancelRef.current) return;
            const elapsed = Date.now() - started;
            if (elapsed >= maxWaitMs) {
              setDismissAnalysis({
                dismissable: false,
                reason: null,
                explanation: "Analysis timed out. Please try again.",
              });
              setAnalyzingIssueAlertDismiss(false);
              onDismissCheckLoadingChange?.(false);
              return;
            }
            const updated = await getIssue(issue.id);
            if (cancelRef.current) return;
            const status = updated.ai_dismiss_analysis_status;
            if (status === "done") {
              setDismissAnalysis({
                dismissable: updated.ai_dismissable ?? false,
                reason: updated.ai_dismiss_reason ?? null,
                explanation: updated.ai_dismiss_explanation ?? "",
              });
              if (updated.ai_dismiss_reason) {
                setSelectedDismissReason(updated.ai_dismiss_reason);
              }
              setAnalyzingIssueAlertDismiss(false);
              onDismissCheckLoadingChange?.(false);
              // Defer so the dialog completes open layout before the parent (e.g. list) refetches.
              queueMicrotask(() => onUpdateRef.current?.());
              return;
            }
            if (status === "idle" && elapsed > 2000) {
              setDismissAnalysis({
                dismissable: false,
                reason: null,
                explanation: "Analysis failed. Please try again.",
              });
              setAnalyzingIssueAlertDismiss(false);
              onDismissCheckLoadingChange?.(false);
              return;
            }
            scheduleTimeout(() => void poll(), pollIntervalMs);
          };
          scheduleTimeout(() => void poll(), pollIntervalMs);
          return;
        }
        if (!("processing" in result)) {
          setDismissAnalysis(result);
          if (result.reason) {
            setSelectedDismissReason(result.reason);
          }
          // Cached / immediate result: defer so parent list refresh (e.g. on /app/repos) does not
          // run in the same synchronous turn as opening, which can fight Radix + loading UI.
          queueMicrotask(() => onUpdateRef.current?.());
        }
      } catch (err) {
        if (cancelRef.current) return;
        setDismissAnalysis({
          dismissable: false,
          reason: null,
          explanation: formatDismissErrorForDisplay(
            err instanceof Error ? err.message : "Failed to analyze issue",
          ),
        });
      } finally {
        if (cancelRef.current) return;
        if (!startedPolling) {
          setAnalyzingIssueAlertDismiss(false);
          onDismissCheckLoadingChange?.(false);
        }
      }
    };

    void run();

    return () => {
      cancelRef.current = true;
      clearPollTimeouts();
      setAnalyzingIssueAlertDismiss(false);
      onDismissCheckLoadingChange?.(false);
    };
    // Only re-run when the dialog opens for this issue. onUpdate is read from onUpdateRef.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, issue.id, issue.type]);

  const handleDismiss = async () => {
    if (!selectedDismissReason) {
      toast.error("Please select a reason to dismiss");
      return;
    }
    setGithubAlertDismissing(true);
    try {
      const response = await dismissIssue(
        issue.id,
        selectedDismissReason,
        dismissComment || undefined,
      );
      if (response.success) {
        toast.success("Issue dismissed successfully");
        onOpenChange(false);
        onUpdateRef.current?.();
      } else {
        toast.error(response.error || "Failed to dismiss issue");
      }
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to dismiss issue",
      );
    } finally {
      setGithubAlertDismissing(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && (analyzingIssueAlertDismiss || githubAlertDismissing)) {
          toast.message(
            "Please wait for this single-issue alert dismiss to finish.",
          );
          return;
        }
        onOpenChange(next);
        if (!next) {
          setSelectedDismissReason("");
          setDismissComment("");
        }
      }}
    >
      <DialogContent className="max-w-md min-w-0 w-[min(100vw-2rem,28rem)] overflow-x-hidden">
        <DialogHeader>
          <DialogTitle>Select a reason to dismiss</DialogTitle>
        </DialogHeader>

        {analyzingIssueAlertDismiss ? (
          <div className="p-4 rounded-lg border mb-4 bg-blue-500/10 border-blue-500/20">
            <div className="flex items-center gap-3">
              <Loader2 className="w-5 h-5 text-blue-500 animate-spin" />
              <div>
                <p className="text-sm font-medium text-blue-500">
                  Analyzing with AI...
                </p>
                <p className="text-sm text-muted-foreground">
                  Checking if this issue can be safely dismissed.
                </p>
              </div>
            </div>
          </div>
        ) : dismissAnalysis ? (
          <div
            className={cn(
              "p-4 rounded-lg border mb-4",
              dismissAnalysis.dismissable
                ? "bg-green-500/10 border-green-500/20"
                : "bg-amber-500/10 border-amber-500/20",
            )}
          >
            <div className="flex items-start gap-3">
              <Bot
                className={cn(
                  "w-5 h-5 mt-0.5 flex-shrink-0",
                  dismissAnalysis.dismissable
                    ? "text-green-500"
                    : "text-amber-500",
                )}
              />
              <div className="flex-1 min-w-0">
                <p
                  className={cn(
                    "text-sm font-medium mb-1",
                    dismissAnalysis.dismissable
                      ? "text-green-500"
                      : "text-amber-500",
                  )}
                >
                  {dismissAnalysis.dismissable
                    ? "✓ AI Recommends Dismissal"
                    : "⚠ AI Does Not Recommend Dismissal"}
                </p>
                <div className="max-h-[200px] min-w-0 overflow-y-auto overflow-x-hidden pr-1">
                  <p className="text-sm text-muted-foreground whitespace-pre-wrap break-words [overflow-wrap:anywhere]">
                    {dismissAnalysis.dismissable
                      ? redactSensitiveTokensInText(dismissAnalysis.explanation)
                      : formatDismissErrorForDisplay(
                          dismissAnalysis.explanation,
                        )}
                  </p>
                </div>
                {dismissAnalysis.reason && dismissAnalysis.dismissable && (
                  <p className="text-xs text-muted-foreground mt-2">
                    Suggested reason:{" "}
                    <span className="font-medium text-foreground">
                      {dismissReasons.find(
                        (r) => r.value === dismissAnalysis.reason,
                      )?.label || dismissAnalysis.reason}
                    </span>
                  </p>
                )}
              </div>
            </div>
          </div>
        ) : null}

        <RadioGroup
          value={selectedDismissReason}
          onValueChange={setSelectedDismissReason}
          className="space-y-3"
        >
          {dismissReasons.map((reason) => (
            <div key={reason.value} className="flex items-center space-x-3">
              <RadioGroupItem
                value={reason.value}
                id={`${idPrefix}-reason-${reason.value}`}
              />
              <Label
                htmlFor={`${idPrefix}-reason-${reason.value}`}
                className="text-sm font-medium cursor-pointer"
              >
                {reason.label}
              </Label>
            </div>
          ))}
        </RadioGroup>

        <div className="mt-4 pt-4 border-t border-border space-y-2">
          <Label
            htmlFor={`${idPrefix}-dismiss-comment`}
            className="text-muted-foreground"
          >
            Dismissal comment
          </Label>
          <Textarea
            id={`${idPrefix}-dismiss-comment`}
            placeholder="Add a comment"
            value={dismissComment}
            onChange={(e) => setDismissComment(e.target.value)}
            className="min-h-[80px] resize-none"
          />
        </div>

        <DialogFooter className="mt-4 w-full min-w-0 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end sm:gap-2">
          <Button
            type="button"
            onClick={() => onOpenChange(false)}
            variant="ghost"
            disabled={githubAlertDismissing}
            className="w-full sm:w-auto shrink-0"
          >
            Cancel
          </Button>
          <Button
            type="button"
            onClick={handleDismiss}
            disabled={githubAlertDismissing || !selectedDismissReason}
            variant="outline"
            className="inline-flex w-full min-w-0 sm:w-auto shrink-0 items-center justify-center gap-2 text-destructive border-destructive/30 hover:bg-destructive/10"
          >
            {githubAlertDismissing ? (
              <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
            ) : (
              <X className="h-4 w-4 shrink-0" />
            )}
            Dismiss alert
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
