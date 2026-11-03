import { useState, useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import { X, Copy, Check, AlertCircle, Info, FileCode, Loader2, Sparkles, GitPullRequest, XCircle, RefreshCw, FileJson, FileText, File, Trash2 } from "lucide-react";
import type { BulkFixPromptResponse, BulkFixGenerateResponse, BulkFixCreatePRResponse } from "../lib/api";
import {
  getBulkFixState,
  getBulkFixPrompt,
  generateBulkFixes,
  createBulkFixPR,
  closeBulkFixPR,
  clearBulkFix,
} from "../lib/api";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Checkbox } from "@/components/ui/checkbox";
import { toast } from "sonner";
import { DiffViewer } from "./DiffViewer";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";

interface BulkFixModalProps {
  repositoryId: string;
  repositoryName: string;
  onClose: () => void;
}

// Helper to get file icon based on extension
function getFileIcon(filePath: string) {
  const ext = filePath.split('.').pop()?.toLowerCase();
  switch (ext) {
    case 'json':
      return FileJson;
    case 'js':
    case 'ts':
    case 'jsx':
    case 'tsx':
      return FileCode;
    case 'html':
    case 'htm':
    case 'xml':
      return FileText;
    case 'md':
    case 'txt':
      return FileText;
    default:
      return File;
  }
}

// Helper to get issue count badge color
function getIssueCountColor(count: number) {
  if (count >= 10) return "bg-red-500/10 text-red-500 border-red-500/20";
  if (count >= 5) return "bg-orange-500/10 text-orange-500 border-orange-500/20";
  if (count >= 3) return "bg-yellow-500/10 text-yellow-500 border-yellow-500/20";
  return "bg-blue-500/10 text-blue-500 border-blue-500/20";
}

// Simple unified diff generator
function generateUnifiedDiff(originalContent: string, fixedContent: string, filePath: string): string {
  const originalLines = originalContent.split('\n');
  const fixedLines = fixedContent.split('\n');

  let diff = `--- a/${filePath}\n+++ b/${filePath}\n`;

  // Simple line-by-line comparison
  const maxLines = Math.max(originalLines.length, fixedLines.length);
  let headerAdded = false;

  for (let i = 0; i < maxLines; i++) {
    const origLine = originalLines[i];
    const fixedLine = fixedLines[i];

    if (origLine !== fixedLine) {
      if (!headerAdded) {
        diff += `@@ -${i + 1},${originalLines.length - i} +${i + 1},${fixedLines.length - i} @@\n`;
        headerAdded = true;
      }

      if (origLine !== undefined) {
        diff += `-${origLine}\n`;
      }
      if (fixedLine !== undefined) {
        diff += `+${fixedLine}\n`;
      }
    } else if (origLine !== undefined) {
      diff += ` ${origLine}\n`;
    }
  }

  return diff;
}

export default function BulkFixModal({
  repositoryId,
  repositoryName,
  onClose,
}: BulkFixModalProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [loading, setLoading] = useState(true);
  const [promptData, setPromptData] = useState<BulkFixPromptResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Get tab from query params, default to "remote"
  const activeTab = searchParams.get("tab") || "remote";

  // Remote AI Fix states
  const [generating, setGenerating] = useState(false);
  const [generatedFixes, setGeneratedFixes] = useState<Record<string, string> | null>(null);
  const [generatedSummary, setGeneratedSummary] = useState<string>("");
  const [creatingPR, setCreatingPR] = useState(false);
  const [prData, setPRData] = useState<{url: string; number: number} | null>(null);
  const [closingPR, setClosingPR] = useState(false);
  const [showLongRunningMessage, setShowLongRunningMessage] = useState(false);
  const [showCustomPromptDialog, setShowCustomPromptDialog] = useState(false);
  const [customInstructions, setCustomInstructions] = useState("");
  const [showFileSelectionDialog, setShowFileSelectionDialog] = useState(false);
  const [selectedFiles, setSelectedFiles] = useState<Set<string>>(new Set());
  const [clearingFix, setClearingFix] = useState(false);

  // Refs for managing timeouts and polling
  const longRunningTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const pollIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const countdownIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const isGeneratingRef = useRef(false);

  useEffect(() => {
    loadState();

    // Cleanup on unmount
    return () => {
      if (longRunningTimeoutRef.current) {
        clearTimeout(longRunningTimeoutRef.current);
      }
      if (pollIntervalRef.current) {
        clearTimeout(pollIntervalRef.current);
      }
      if (countdownIntervalRef.current) {
        clearInterval(countdownIntervalRef.current);
      }
    };
  }, [repositoryId]);

  const startPRPolling = () => {
    const poll = async () => {
      try {
        const stateResponse = await getBulkFixState(repositoryId);
        if (stateResponse.has_state && stateResponse.state) {
          const state = stateResponse.state;
          if (state.status === "pr_created" && state.pr_url && state.pr_number) {
            setCreatingPR(false);
            setGeneratedFixes(state.fixes || {});
            setGeneratedSummary(state.summary || "");
            setPRData({ url: state.pr_url, number: state.pr_number });
            toast.success(`PR #${state.pr_number} created successfully!`);
            return;
          } else if (state.status === "error") {
            setCreatingPR(false);
            setError(state.error_message || "Failed to create PR");
            toast.error(state.error_message || "Failed to create PR");
            return;
          }
        }
        pollIntervalRef.current = setTimeout(poll, 5000);
      } catch {
        pollIntervalRef.current = setTimeout(poll, 5000);
      }
    };
    poll();
    // Stop after 15 minutes
    setTimeout(() => {
      if (pollIntervalRef.current) {
        clearTimeout(pollIntervalRef.current);
        pollIntervalRef.current = null;
      }
      setCreatingPR(false);
    }, 900000);
  };

  const startPolling = () => {
    const poll = async () => {
      try {
        const stateResponse = await getBulkFixState(repositoryId);

        if (stateResponse.has_state && stateResponse.state) {
          const state = stateResponse.state;

          if (state.status === "ready" && state.fixes) {
            // Generation complete!
            if (pollIntervalRef.current) {
              clearTimeout(pollIntervalRef.current);
              pollIntervalRef.current = null;
            }
            if (longRunningTimeoutRef.current) {
              clearTimeout(longRunningTimeoutRef.current);
              longRunningTimeoutRef.current = null;
            }
            if (countdownIntervalRef.current) {
              clearInterval(countdownIntervalRef.current);
              countdownIntervalRef.current = null;
            }

            isGeneratingRef.current = false;
            setGenerating(false);
            setGeneratedFixes(state.fixes);
            setGeneratedSummary(state.summary || "");
            setShowLongRunningMessage(false);

            toast.success("Bulk fixes generated successfully!");
            return; // Stop polling
          } else if (state.status === "error") {
            // Generation failed with error
            if (pollIntervalRef.current) {
              clearTimeout(pollIntervalRef.current);
              pollIntervalRef.current = null;
            }
            if (longRunningTimeoutRef.current) {
              clearTimeout(longRunningTimeoutRef.current);
              longRunningTimeoutRef.current = null;
            }
            if (countdownIntervalRef.current) {
              clearInterval(countdownIntervalRef.current);
              countdownIntervalRef.current = null;
            }

            isGeneratingRef.current = false;
            setGenerating(false);
            setShowLongRunningMessage(false);
            setError(state.error_message || "Failed to generate bulk fixes");

            toast.error(state.error_message || "Failed to generate bulk fixes");
            return; // Stop polling
          }
        }

        // Schedule next poll only after this one completes
        pollIntervalRef.current = setTimeout(poll, 3000);
      } catch (err) {
        console.error("Polling error:", err);

        // Stop polling on persistent errors (404, 401, etc.)
        // These indicate the repo was deleted or access was revoked
        if (err instanceof Error && (
          err.message.includes("404") ||
          err.message.includes("401") ||
          err.message.includes("403") ||
          err.message.includes("not found") ||
          err.message.includes("Not found")
        )) {
          console.log("Stopping polling due to persistent error");
          isGeneratingRef.current = false;
          setGenerating(false);
          setShowLongRunningMessage(false);
          setError("Repository not found or access denied");
          toast.error("Repository not found or access denied");
          return; // Stop polling
        }

        // For transient errors (network issues), retry
        pollIntervalRef.current = setTimeout(poll, 3000);
      }
    };

    poll(); // Start first poll immediately
  };

  const loadState = async () => {
    try {
      setLoading(true);
      setError(null);

      // Check if there's existing state first
      const stateResponse = await getBulkFixState(repositoryId);

      if (stateResponse.has_state && stateResponse.state) {
        const state = stateResponse.state;

        // Load the saved state
        if (state.status === "generating") {
          // Still generating - start polling
          setGenerating(true);
          isGeneratingRef.current = true;
          setShowLongRunningMessage(true);
          startPolling();
        } else if (state.status === "ready" && state.fixes) {
          setGeneratedFixes(state.fixes);
          setGeneratedSummary(state.summary || "");
        } else if (state.status === "pr_creating") {
          // PR creation is in progress in the background - resume polling
          setGeneratedFixes(state.fixes || {});
          setGeneratedSummary(state.summary || "");
          setCreatingPR(true);
          startPRPolling();
        } else if (state.status === "pr_created" && state.pr_url && state.pr_number) {
          setGeneratedFixes(state.fixes || {});
          setGeneratedSummary(state.summary || "");
          setPRData({ url: state.pr_url, number: state.pr_number });
        } else if (state.status === "error") {
          setError(state.error_message || "Failed to generate bulk fixes");
          // If fixes were already generated before the error (e.g. PR creation
          // failed), restore them so the "Clear Fixes" button is visible and
          // the user isn't stuck with no way to reset.
          if (state.fixes) {
            setGeneratedFixes(state.fixes);
            setGeneratedSummary(state.summary || "");
          }
        }
      }

      const data = await getBulkFixPrompt(repositoryId);
      setPromptData(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load data");
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = () => {
    if (promptData?.prompt) {
      navigator.clipboard.writeText(promptData.prompt);
      setCopied(true);
      toast.success("Prompt copied to clipboard!");
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleGenerate = async (customPrompt?: string) => {
    try {
      setGenerating(true);
      setError(null);
      isGeneratingRef.current = true;

      // Set 30-second timeout
      longRunningTimeoutRef.current = setTimeout(() => {
        // Clear countdown interval
        if (countdownIntervalRef.current) {
          clearInterval(countdownIntervalRef.current);
          countdownIntervalRef.current = null;
        }

        if (isGeneratingRef.current) {
          setShowLongRunningMessage(true);
          toast.info(
            "Bulk fix generation is taking longer than expected. It will continue in the background, and you'll be notified in Slack when it's ready.",
            { duration: 10000 }
          );

          // Close the modal after showing the message
          setTimeout(() => {
            onClose();
          }, 1000);

          // Start polling to check status
          startPolling();
        }
      }, 30000); // 30 seconds

      const result = await generateBulkFixes(repositoryId, customPrompt);

      if (result.success && result.fixes) {
        // Clear timeouts only if we got successful fixes
        if (longRunningTimeoutRef.current) {
          clearTimeout(longRunningTimeoutRef.current);
          longRunningTimeoutRef.current = null;
        }
        if (countdownIntervalRef.current) {
          clearInterval(countdownIntervalRef.current);
          countdownIntervalRef.current = null;
        }

        isGeneratingRef.current = false;

        setGeneratedFixes(result.fixes);
        setGeneratedSummary(result.summary || "");
        setGenerating(false);
        setShowLongRunningMessage(false);
        toast.success("Fixes generated successfully!");
      } else if (result.processing) {
        // Backend is still processing - start polling
        // Keep isGeneratingRef.current = true so timeout can fire properly
        // Don't clear timeouts, let them handle the 30-second UI update
        startPolling();
      } else {
        // Clear timeouts on error
        if (longRunningTimeoutRef.current) {
          clearTimeout(longRunningTimeoutRef.current);
          longRunningTimeoutRef.current = null;
        }
        if (countdownIntervalRef.current) {
          clearInterval(countdownIntervalRef.current);
          countdownIntervalRef.current = null;
        }
        isGeneratingRef.current = false;
        throw new Error(result.error || "Failed to generate fixes");
      }
    } catch (err) {
      if (longRunningTimeoutRef.current) {
        clearTimeout(longRunningTimeoutRef.current);
        longRunningTimeoutRef.current = null;
      }
      if (countdownIntervalRef.current) {
        clearInterval(countdownIntervalRef.current);
        countdownIntervalRef.current = null;
      }
      isGeneratingRef.current = false;

      const errorMsg = err instanceof Error ? err.message : "Failed to generate fixes";
      setError(errorMsg);
      setGenerating(false);
      toast.error(errorMsg);
    }
  };

  const handleRegenerateWithCustomPrompt = () => {
    // Close dialog first
    setShowCustomPromptDialog(false);

    // Clear any existing fixes to show fresh generating state
    setGeneratedFixes(null);
    setGeneratedSummary("");

    // Small delay to ensure dialog closes before generating starts
    setTimeout(() => {
      handleGenerate(customInstructions || undefined);
      setCustomInstructions(""); // Reset after use
    }, 100);
  };

  const handleCreatePR = () => {
    if (!generatedFixes || !promptData) return;

    // Initialize all files as selected
    const allFiles = new Set(Object.keys(generatedFixes));
    setSelectedFiles(allFiles);
    setShowFileSelectionDialog(true);
  };

  const handleConfirmCreatePR = async () => {
    if (!generatedFixes || !promptData || selectedFiles.size === 0) return;

    try {
      setCreatingPR(true);
      setError(null);
      setShowFileSelectionDialog(false);

      // Filter fixes to only include selected files
      const selectedFixes = Object.fromEntries(
        Object.entries(generatedFixes).filter(([path]) => selectedFiles.has(path))
      );

      const result = await createBulkFixPR(
        repositoryId,
        selectedFixes,
        generatedSummary,
        promptData.stats
      );

      if (result.processing) {
        // PR creation is running in the background — keep loading and poll
        toast.info("PR creation started. This may take a minute while the lock file is updated...");
        startPRPolling();
        return; // don't call setCreatingPR(false) — polling will do it
      }

      if (result.success && result.pr_url && result.pr_number) {
        setPRData({ url: result.pr_url, number: result.pr_number });
        toast.success(`PR #${result.pr_number} created successfully!`);
        setCreatingPR(false);
      } else {
        throw new Error(result.error || "Failed to create PR");
      }
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : "Failed to create PR";
      setError(errorMsg);
      toast.error(errorMsg);
      setCreatingPR(false);
    }
  };

  const toggleFileSelection = (filePath: string) => {
    setSelectedFiles((prev) => {
      const newSet = new Set(prev);
      if (newSet.has(filePath)) {
        newSet.delete(filePath);
      } else {
        newSet.add(filePath);
      }
      return newSet;
    });
  };

  const handleClosePR = async () => {
    if (!prData) return;

    try {
      setClosingPR(true);
      await closeBulkFixPR(repositoryId, prData.number);
      setPRData(null);
      setGeneratedFixes(null);
      setGeneratedSummary("");
      toast.success("PR closed successfully. You can now generate new fixes.");

      // Reload state to show updated UI
      await loadState();
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : "Failed to close PR";
      toast.error(errorMsg);
    } finally {
      setClosingPR(false);
    }
  };

  const handleClearFix = async () => {
    try {
      setClearingFix(true);
      await clearBulkFix(repositoryId);
      setGeneratedFixes(null);
      setGeneratedSummary("");
      toast.success("Fixes cleared. You can now generate new fixes.");
      try {
        const promptRefresh = await getBulkFixPrompt(repositoryId);
        setPromptData(promptRefresh);
      } catch {
        /* ignore */
      }
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : "Failed to clear fixes";
      toast.error(errorMsg);
    } finally {
      setClearingFix(false);
    }
  };

  const canGenerate = !generating && !generatedFixes && !prData;

  const handleTabChange = (value: string) => {
    const newParams = new URLSearchParams(searchParams);
    newParams.set("tab", value);
    setSearchParams(newParams);
  };

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className="bg-background dark:bg-background rounded-lg shadow-xl max-w-6xl w-full max-h-[90vh] flex flex-col border border-border">
        {/* Header */}
        <div className="flex items-center justify-between p-6 border-b border-border">
          <div>
            <h2 className="text-2xl font-bold text-foreground">Bulk Fix All Issues</h2>
            <p className="text-sm text-muted-foreground mt-1">{repositoryName}</p>
          </div>
          <button
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground transition-colors"
          >
            <X className="h-6 w-6" />
          </button>
        </div>

        {/* Loading State */}
        {loading && (
          <div className="flex-1 overflow-y-auto p-6">
            <div className="flex items-center justify-center py-12">
              <Loader2 className="h-8 w-8 animate-spin text-primary" />
              <span className="ml-3 text-muted-foreground">Loading issue details...</span>
            </div>
          </div>
        )}

        {/* Error State */}
        {!loading && error && (
          <div className="flex-1 overflow-y-auto p-6">
            <div className="bg-destructive/10 border border-destructive/20 rounded-lg p-4 flex items-start">
              <AlertCircle className="h-5 w-5 text-destructive mr-3 mt-0.5 flex-shrink-0" />
              <div>
                <h3 className="font-medium text-destructive">Error</h3>
                <p className="text-sm text-destructive/80 mt-1">{error}</p>
              </div>
            </div>
          </div>
        )}

        {/* No Issues State */}
        {!loading && promptData && !promptData.has_issues && (
          <div className="flex-1 overflow-y-auto p-6">
            <div className="bg-green-500/10 border border-green-500/20 rounded-lg p-6 text-center">
              <Check className="h-12 w-12 text-green-500 mx-auto mb-3" />
              <h3 className="font-medium text-green-500 text-lg">No Issues to Fix</h3>
              <p className="text-sm text-green-500/80 mt-1">
                {promptData.message || "All security issues have been resolved!"}
              </p>
            </div>
          </div>
        )}

        {/* Main Content - Tabs */}
        {!loading && promptData && promptData.has_issues && (
          <Tabs value={activeTab} onValueChange={handleTabChange} className="flex-1 flex flex-col overflow-hidden">
            <div className="px-6 pt-4 border-b border-border">
              <TabsList className="grid w-full max-w-md grid-cols-2">
                <TabsTrigger value="remote">
                  <Sparkles className="h-4 w-4 mr-2" />
                  Remote AI Fix
                </TabsTrigger>
                <TabsTrigger value="local">
                  <Copy className="h-4 w-4 mr-2" />
                  Local AI Fix
                </TabsTrigger>
              </TabsList>
            </div>

            {/* Remote AI Fix Tab */}
            <TabsContent value="remote" className="flex-1 overflow-y-auto p-6 mt-0">
              <div className="space-y-6">
                {/* Issue Stats */}
                <div className="grid grid-cols-5 gap-4">
                  <div className="bg-muted rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-foreground">
                      {promptData.stats.total}
                    </div>
                    <div className="text-sm text-muted-foreground">Total Issues</div>
                  </div>
                  <div className="bg-red-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-red-600 dark:text-red-400">
                      {promptData.stats.critical}
                    </div>
                    <div className="text-sm text-red-600/80 dark:text-red-400/80">Critical</div>
                  </div>
                  <div className="bg-orange-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-orange-600 dark:text-orange-400">
                      {promptData.stats.high}
                    </div>
                    <div className="text-sm text-orange-600/80 dark:text-orange-400/80">High</div>
                  </div>
                  <div className="bg-yellow-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-yellow-600 dark:text-yellow-400">
                      {promptData.stats.medium}
                    </div>
                    <div className="text-sm text-yellow-600/80 dark:text-yellow-400/80">Medium</div>
                  </div>
                  <div className="bg-blue-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                      {promptData.stats.low}
                    </div>
                    <div className="text-sm text-blue-600/80 dark:text-blue-400/80">Low</div>
                  </div>
                </div>

                {/* Files Affected */}
                <div>
                  <h3 className="font-semibold text-foreground mb-3 flex items-center text-base">
                    <FileCode className="h-5 w-5 mr-2 text-primary" />
                    Files Affected ({Object.keys(promptData.files).length})
                  </h3>
                  <div className="space-y-2 max-h-64 overflow-y-auto pr-2">
                    {Object.entries(promptData.files)
                      .sort((a, b) => b[1].issue_count - a[1].issue_count)
                      .map(([path, info]) => {
                        const IconComponent = getFileIcon(path);
                        const fileName = path.split('/').pop() || path;
                        const dirPath = path.substring(0, path.lastIndexOf('/'));

                        return (
                          <div
                            key={path}
                            className="group flex items-center gap-2.5 py-2 px-3 rounded-lg border border-border bg-surface-primary hover:bg-muted/50 transition-all"
                          >
                            <div className="flex-shrink-0">
                              <IconComponent className="h-4 w-4 text-muted-foreground group-hover:text-primary transition-colors" />
                            </div>
                            <div className="flex-1 min-w-0">
                              <div className="font-mono text-xs font-medium text-foreground truncate">
                                {fileName}
                              </div>
                              {dirPath && (
                                <div className="font-mono text-[10px] text-muted-foreground truncate mt-0.5">
                                  {dirPath}
                                </div>
                              )}
                            </div>
                            <div className="flex-shrink-0">
                              <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium border ${getIssueCountColor(info.issue_count)}`}>
                                {info.issue_count} {info.issue_count === 1 ? "issue" : "issues"}
                              </span>
                            </div>
                          </div>
                        );
                      })}
                  </div>
                </div>

                {/* Generate Button (only show if no fixes generated and no PR) */}
                {canGenerate && (
                  <div className="flex items-center justify-center py-8">
                    <Button
                      onClick={() => handleGenerate()}
                      disabled={generating}
                      variant="sell"
                    >
                      {generating ? (
                        <>
                          <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                          Generating Fixes...
                        </>
                      ) : (
                        <>
                          <Sparkles className="h-4 w-4 mr-2" />
                          Generate Bulk Fix
                        </>
                      )}
                    </Button>
                  </div>
                )}

                {/* Generated Fixes Preview */}
                {generatedFixes && !prData && (
                  <div className="space-y-4">
                    <div className="bg-green-500/10 border border-green-500/20 rounded-lg p-4">
                      <div className="flex items-start">
                        <Check className="h-5 w-5 text-green-500 mr-3 mt-0.5 flex-shrink-0" />
                        <div className="flex-1">
                          <h3 className="font-medium text-green-500">
                            Fixes Generated Successfully!
                          </h3>
                          <p className="text-sm text-green-500/80 mt-1">
                            Generated fixes for {Object.keys(generatedFixes).length} files. Review the changes below.
                          </p>
                        </div>
                      </div>
                    </div>

                    {/* Summary */}
                    {generatedSummary && (
                      <div>
                        <h3 className="font-medium text-foreground mb-2">AI Summary</h3>
                        <div className="bg-muted rounded-lg p-4 text-sm text-muted-foreground whitespace-pre-wrap">
                          {generatedSummary}
                        </div>
                      </div>
                    )}

                    {/* File Changes with Diff View */}
                    <div>
                      <h3 className="font-medium text-foreground mb-2">Modified Files</h3>
                      <div className="space-y-4">
                        {Object.entries(generatedFixes).map(([path, fixedContent]) => {
                          const originalContent = promptData?.files[path]?.content || "";
                          const diff = generateUnifiedDiff(originalContent, fixedContent, path);

                          return (
                            <div key={path} className="space-y-2">
                              <DiffViewer
                                diff={diff}
                                fileName={path}
                              />
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                )}

                {/* PR Created State */}
                {prData && (
                  <div className="space-y-4">
                    <div className="bg-green-500/10 border border-green-500/20 rounded-lg p-6">
                      <div className="flex items-start">
                        <Check className="h-6 w-6 text-green-500 mr-3 mt-0.5 flex-shrink-0" />
                        <div className="flex-1">
                          <h3 className="font-medium text-green-500 text-lg">
                            Pull Request Created!
                          </h3>
                          <p className="text-sm text-green-500/80 mt-1">
                            Successfully created PR #{prData.number} with all the fixes.
                          </p>
                          <a
                            href={prData.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center mt-3 text-sm font-medium text-green-500 hover:text-green-600 underline"
                          >
                            <GitPullRequest className="h-4 w-4 mr-1" />
                            View Pull Request #{prData.number}
                          </a>
                        </div>
                      </div>
                    </div>

                    <div className="bg-blue-500/10 border border-blue-500/20 rounded-lg p-4">
                      <p className="text-sm text-blue-600 dark:text-blue-400">
                        <strong>Note:</strong> To generate new fixes, you need to close this PR first.
                      </p>
                    </div>

                    {/* Close PR Button */}
                    <div className="flex justify-center">
                      <Button
                        onClick={handleClosePR}
                        disabled={closingPR}
                        variant="outline"
                      >
                        {closingPR ? (
                          <>
                            <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                            Closing PR...
                          </>
                        ) : (
                          <>
                            <XCircle className="h-4 w-4 mr-2" />
                            Close PR
                          </>
                        )}
                      </Button>
                    </div>
                  </div>
                )}

                {/* Generating State */}
                {generating && (
                  <div className="flex flex-col items-center justify-center py-12 space-y-4">
                    <div className="flex items-center">
                      <Loader2 className="h-8 w-8 animate-spin text-primary mr-3" />
                      <span className="text-muted-foreground">
                        {showLongRunningMessage
                          ? "Generation is taking longer than expected..."
                          : "AI is generating fixes for all issues..."}
                      </span>
                    </div>
                    {showLongRunningMessage && (
                      <p className="text-sm text-muted-foreground text-center max-w-md">
                        This is running in the background. You can close this modal and you'll receive a Slack notification when it's ready.
                      </p>
                    )}
                  </div>
                )}
              </div>
            </TabsContent>

            {/* Local AI Fix Tab */}
            <TabsContent value="local" className="flex-1 overflow-y-auto p-6 mt-0">
              <div className="space-y-4">
                {/* Issue Stats */}
                <div className="grid grid-cols-5 gap-4">
                  <div className="bg-muted rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-foreground">
                      {promptData.stats.total}
                    </div>
                    <div className="text-sm text-muted-foreground">Total Issues</div>
                  </div>
                  <div className="bg-red-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-red-600 dark:text-red-400">
                      {promptData.stats.critical}
                    </div>
                    <div className="text-sm text-red-600/80 dark:text-red-400/80">Critical</div>
                  </div>
                  <div className="bg-orange-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-orange-600 dark:text-orange-400">
                      {promptData.stats.high}
                    </div>
                    <div className="text-sm text-orange-600/80 dark:text-orange-400/80">High</div>
                  </div>
                  <div className="bg-yellow-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-yellow-600 dark:text-yellow-400">
                      {promptData.stats.medium}
                    </div>
                    <div className="text-sm text-yellow-600/80 dark:text-yellow-400/80">Medium</div>
                  </div>
                  <div className="bg-blue-500/10 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                      {promptData.stats.low}
                    </div>
                    <div className="text-sm text-blue-600/80 dark:text-blue-400/80">Low</div>
                  </div>
                </div>

                {/* Files Affected - Hidden in Local AI Fix tab */}
                {activeTab !== "local" && (
                  <div>
                    <h3 className="font-semibold text-foreground mb-3 flex items-center text-base">
                      <FileCode className="h-5 w-5 mr-2 text-primary" />
                      Files Affected ({Object.keys(promptData.files).length})
                    </h3>
                    <div className="space-y-2 max-h-48 overflow-y-auto pr-2">
                      {Object.entries(promptData.files)
                        .sort((a, b) => b[1].issue_count - a[1].issue_count)
                        .map(([path, info]) => {
                          const IconComponent = getFileIcon(path);
                          const fileName = path.split('/').pop() || path;
                          const dirPath = path.substring(0, path.lastIndexOf('/'));

                          return (
                            <div
                              key={path}
                              className="group flex items-center gap-2.5 py-2 px-3 rounded-lg border border-border bg-surface-primary hover:bg-muted/50 transition-all"
                            >
                              <div className="flex-shrink-0">
                                <IconComponent className="h-4 w-4 text-muted-foreground group-hover:text-primary transition-colors" />
                              </div>
                              <div className="flex-1 min-w-0">
                                <div className="font-mono text-xs font-medium text-foreground truncate">
                                  {fileName}
                                </div>
                                {dirPath && (
                                  <div className="font-mono text-[10px] text-muted-foreground truncate mt-0.5">
                                    {dirPath}
                                  </div>
                                )}
                              </div>
                              <div className="flex-shrink-0">
                                <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium border ${getIssueCountColor(info.issue_count)}`}>
                                  {info.issue_count} {info.issue_count === 1 ? "issue" : "issues"}
                                </span>
                              </div>
                            </div>
                          );
                        })}
                    </div>
                  </div>
                )}

                {/* Prompt Viewer */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-sm font-medium text-foreground">
                      AI Prompt for Local Use
                    </label>
                    <Button
                      onClick={copyToClipboard}
                      variant="outline"
                      size="sm"
                    >
                      {copied ? (
                        <>
                          <Check className="h-4 w-4 mr-1" />
                          Copied!
                        </>
                      ) : (
                        <>
                          <Copy className="h-4 w-4 mr-1" />
                          Copy Prompt
                        </>
                      )}
                    </Button>
                  </div>
                  <Textarea
                    value={promptData.prompt || ""}
                    readOnly
                    className="font-mono text-xs text-muted-foreground bg-surface-primary h-[400px] resize-none"
                    style={{ fontSize: '12px' }}
                    spellCheck={false}
                  />
                  <p className="text-xs text-muted-foreground">
                    Copy this prompt and paste it into Claude, ChatGPT, Cursor, or your local AI
                    assistant to generate fixes manually. The prompt includes built-in safeguards
                    to prevent breaking changes: AI will analyze impact, check compatibility, and
                    provide risk assessments before suggesting fixes.
                  </p>
                </div>
              </div>
            </TabsContent>
          </Tabs>
        )}

        {/* Sticky Footer - Action Buttons */}
        {!loading && promptData && promptData.has_issues && generatedFixes && !prData && (
          <div className="border-t border-border bg-background px-4 pt-3 pb-4 space-y-3">
            <div className="flex items-start gap-2 rounded-md border border-blue-500/30 bg-blue-500/10 px-3 py-2 text-xs text-blue-400">
              <Info className="h-3.5 w-3.5 mt-0.5 flex-shrink-0" />
              <span>
                Lock files (<code className="font-mono">package-lock.json</code>, <code className="font-mono">yarn.lock</code>, <code className="font-mono">pnpm-lock.yaml</code>) will be regenerated automatically in the PR. This runs in the background and may take a minute.
              </span>
            </div>
            <div className="flex justify-center gap-3">
              <Button
                onClick={() => setShowCustomPromptDialog(true)}
                disabled={generating}
                variant="outline"
              >
                <RefreshCw className="h-4 w-4 mr-2" />
                Generate New Fix
              </Button>
              <Button
                onClick={handleCreatePR}
                disabled={creatingPR}
                variant="buy"
              >
                {creatingPR ? (
                  <>
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    Creating PR...
                  </>
                ) : (
                  <>
                    <GitPullRequest className="h-4 w-4 mr-2" />
                    Create PR
                  </>
                )}
              </Button>
              <Button
                onClick={handleClearFix}
                disabled={clearingFix}
                variant="sell"
              >
                {clearingFix ? (
                  <>
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    Clearing...
                  </>
                ) : (
                  <>
                    <Trash2 className="h-4 w-4 mr-2" />
                    Clear Fixes
                  </>
                )}
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Custom Prompt Dialog */}
      <Dialog open={showCustomPromptDialog} onOpenChange={setShowCustomPromptDialog}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Generate New Fix with Custom Instructions</DialogTitle>
            <DialogDescription>
              Provide optional instructions to guide the AI on how you want the fixes to be generated.
              Leave empty to regenerate with the default approach.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label htmlFor="custom-instructions">
                Custom Instructions (Optional)
              </Label>
              <Textarea
                id="custom-instructions"
                placeholder="Example: Focus on updating dependencies to the latest secure versions. Avoid breaking changes. Keep the existing API structure..."
                value={customInstructions}
                onChange={(e) => setCustomInstructions(e.target.value)}
                className="min-h-[150px] font-mono text-sm"
              />
              <p className="text-xs text-muted-foreground">
                The AI will consider your instructions when generating new fixes.
                Be specific about what you want changed or improved.
              </p>
            </div>
          </div>

          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setShowCustomPromptDialog(false);
                setCustomInstructions("");
              }}
            >
              Cancel
            </Button>
            <Button
              variant="sell"
              onClick={handleRegenerateWithCustomPrompt}
              disabled={generating}
            >
              {generating ? (
                <>
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  Generating...
                </>
              ) : (
                <>
                  <Sparkles className="h-4 w-4 mr-2" />
                  Generate Fixes
                </>
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* File Selection Dialog */}
      <Dialog open={showFileSelectionDialog} onOpenChange={setShowFileSelectionDialog}>
        <DialogContent className="max-w-2xl max-h-[80vh] flex flex-col">
          <DialogHeader>
            <DialogTitle>Select Files for PR</DialogTitle>
            <DialogDescription>
              Choose which files to include in the pull request. At least one file must be selected.
            </DialogDescription>
          </DialogHeader>

          <div className="flex-1 overflow-y-auto py-4">
            <div className="space-y-2">
              {generatedFixes && Object.keys(generatedFixes).map((filePath) => {
                const isSelected = selectedFiles.has(filePath);
                const IconComponent = getFileIcon(filePath);
                const fileName = filePath.split('/').pop() || filePath;
                const dirPath = filePath.substring(0, filePath.lastIndexOf('/'));

                return (
                  <div
                    key={filePath}
                    className="flex items-center gap-3 p-3 rounded-lg border border-border bg-surface-primary hover:bg-muted/50 transition-all cursor-pointer"
                    onClick={() => toggleFileSelection(filePath)}
                  >
                    <Checkbox
                      checked={isSelected}
                      onCheckedChange={() => toggleFileSelection(filePath)}
                      onClick={(e) => e.stopPropagation()}
                    />
                    <div className="flex-shrink-0">
                      <IconComponent className="h-4 w-4 text-muted-foreground" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="font-mono text-xs font-medium text-foreground truncate">
                        {fileName}
                      </div>
                      {dirPath && (
                        <div className="font-mono text-[10px] text-muted-foreground truncate mt-0.5">
                          {dirPath}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="px-1 pb-3">
            <div className="flex items-start gap-2 rounded-md border border-blue-500/30 bg-blue-500/10 px-3 py-2 text-xs text-blue-400">
              <Info className="h-3.5 w-3.5 mt-0.5 flex-shrink-0" />
              <span>
                Lock files (<code className="font-mono">package-lock.json</code>, <code className="font-mono">yarn.lock</code>, <code className="font-mono">pnpm-lock.yaml</code>) will be regenerated automatically after the PR is created. This may take a minute.
              </span>
            </div>
          </div>

          <DialogFooter>
            <div className="flex items-center justify-between w-full">
              <span className="text-sm text-muted-foreground">
                {selectedFiles.size} of {generatedFixes ? Object.keys(generatedFixes).length : 0} files selected
              </span>
              <div className="flex gap-2">
                <Button
                  variant="ghost"
                  onClick={() => setShowFileSelectionDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  variant="buy"
                  onClick={handleConfirmCreatePR}
                  disabled={selectedFiles.size === 0 || creatingPR}
                >
                  {creatingPR ? (
                    <>
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      Creating PR...
                    </>
                  ) : (
                    <>
                      <GitPullRequest className="h-4 w-4 mr-2" />
                      Create PR with {selectedFiles.size} {selectedFiles.size === 1 ? 'file' : 'files'}
                    </>
                  )}
                </Button>
              </div>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
