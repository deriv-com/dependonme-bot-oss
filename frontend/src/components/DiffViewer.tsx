import { useState } from "react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { LayoutGrid, List, Copy, Check, AlertTriangle, ChevronDown, ChevronUp } from "lucide-react";
import { toast } from "sonner";

interface DiffViewerProps {
  diff: string;
  originalContent?: string;
  fixedContent?: string;
  fileName?: string;
}

interface DiffLine {
  type: "added" | "removed" | "unchanged" | "header" | "info";
  content: string;
  oldLineNum?: number;
  newLineNum?: number;
}

function parseDiff(diff: string): DiffLine[] {
  const lines = diff.split("\n");
  const result: DiffLine[] = [];
  let oldLineNum = 0;
  let newLineNum = 0;

  for (const line of lines) {
    if (line.startsWith("@@")) {
      // Parse hunk header like @@ -1,5 +1,6 @@
      const match = line.match(/@@ -(\d+),?\d* \+(\d+),?\d* @@/);
      if (match) {
        oldLineNum = parseInt(match[1], 10) - 1;
        newLineNum = parseInt(match[2], 10) - 1;
      }
      result.push({ type: "info", content: line });
    } else if (line.startsWith("---") || line.startsWith("+++")) {
      result.push({ type: "header", content: line });
    } else if (line.startsWith("+")) {
      newLineNum++;
      result.push({
        type: "added",
        content: line.slice(1),
        newLineNum,
      });
    } else if (line.startsWith("-")) {
      oldLineNum++;
      result.push({
        type: "removed",
        content: line.slice(1),
        oldLineNum,
      });
    } else if (line.startsWith(" ") || line === "") {
      oldLineNum++;
      newLineNum++;
      result.push({
        type: "unchanged",
        content: line.slice(1) || "",
        oldLineNum,
        newLineNum,
      });
    }
  }

  return result;
}

function getSideBySideLines(
  diffLines: DiffLine[],
): { left: DiffLine | null; right: DiffLine | null }[] {
  const result: { left: DiffLine | null; right: DiffLine | null }[] = [];
  let i = 0;

  while (i < diffLines.length) {
    const line = diffLines[i];

    if (line.type === "header" || line.type === "info") {
      result.push({ left: line, right: line });
      i++;
    } else if (line.type === "unchanged") {
      result.push({ left: line, right: line });
      i++;
    } else if (line.type === "removed") {
      // Check if next line is added (replacement)
      const nextLine = diffLines[i + 1];
      if (nextLine && nextLine.type === "added") {
        result.push({ left: line, right: nextLine });
        i += 2;
      } else {
        result.push({ left: line, right: null });
        i++;
      }
    } else if (line.type === "added") {
      result.push({ left: null, right: line });
      i++;
    } else {
      i++;
    }
  }

  return result;
}

export function DiffViewer({
  diff,
  originalContent,
  fixedContent,
  fileName,
}: DiffViewerProps) {
  const [viewMode, setViewMode] = useState<"split" | "unified">("split");
  const [copied, setCopied] = useState(false);
  const [isCollapsed, setIsCollapsed] = useState(false);

  const diffLines = parseDiff(diff);
  const sideBySideLines = getSideBySideLines(diffLines);

  // Calculate stats
  const addedCount = diffLines.filter((l) => l.type === "added").length;
  const removedCount = diffLines.filter((l) => l.type === "removed").length;

  // Detect suspicious diff (major replacement - 10x more deletions than additions)
  const isSuspiciousDiff =
    removedCount > 50 && addedCount < 10 && removedCount > addedCount * 10;

  const handleCopyDiff = async () => {
    try {
      await navigator.clipboard.writeText(diff);
      setCopied(true);
      toast.success("Diff copied to clipboard");
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error("Failed to copy diff");
    }
  };

  const lineStyles = {
    added: "bg-green-500/20 text-green-400",
    removed: "bg-red-500/20 text-red-400",
    unchanged: "text-muted-foreground",
    header: "text-blue-400 bg-blue-500/10",
    info: "text-purple-400 bg-purple-500/10",
  };

  const lineNumStyles = {
    added: "text-green-500/60",
    removed: "text-red-500/60",
    unchanged: "text-muted-foreground/40",
    header: "text-blue-400/40",
    info: "text-purple-400/40",
  };

  return (
    <div className="rounded-lg border border-border overflow-hidden bg-background">
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 bg-surface-primary border-b border-border">
        <button
          onClick={() => setIsCollapsed(!isCollapsed)}
          className="flex items-center gap-2 hover:opacity-80 transition-opacity"
        >
          {isCollapsed ? (
            <ChevronDown className="w-4 h-4 text-muted-foreground" />
          ) : (
            <ChevronUp className="w-4 h-4 text-muted-foreground" />
          )}
          {fileName && (
            <code className="text-xs font-mono text-muted-foreground">
              {fileName}
            </code>
          )}
        </button>
        <div className="flex items-center gap-1">
          <Button
            variant={viewMode === "split" ? "outline" : "ghost"}
            size="icon-sm"
            onClick={() => setViewMode("split")}
            title="Split view"
            className={cn(
              viewMode === "split" &&
                "bg-primary/10 text-primary border border-primary/20",
            )}
          >
            <LayoutGrid className="w-3.5 h-3.5" />
          </Button>
          <Button
            variant={viewMode === "unified" ? "outline" : "ghost"}
            size="icon-sm"
            onClick={() => setViewMode("unified")}
            title="Unified view"
            className={cn(
              viewMode === "unified" &&
                "bg-primary/10 text-primary border border-primary/20",
            )}
          >
            <List className="w-3.5 h-3.5" />
          </Button>
          <div className="w-px h-4 bg-border mx-1" />
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={handleCopyDiff}
            title="Copy diff"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-green-500" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
          </Button>
        </div>
      </div>

      {/* Suspicious diff warning */}
      {!isCollapsed && isSuspiciousDiff && (
        <div className="px-3 py-2 bg-amber-500/10 border-b border-amber-500/20 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-500 flex-shrink-0" />
          <p className="text-xs text-amber-500">
            <strong>Warning:</strong> This fix removes significantly more code
            than it adds ({removedCount} deletions vs {addedCount} additions).
            Please review carefully before applying.
          </p>
        </div>
      )}

      {/* Diff Content */}
      {!isCollapsed && (
      <div>
        {viewMode === "unified" ? (
          // Unified View
          <div className="overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <tbody>
              {diffLines.map((line, idx) => (
                <tr
                  key={idx}
                  className={cn(
                    "border-b border-border/30 last:border-b-0",
                    lineStyles[line.type],
                  )}
                >
                  <td
                    className={cn(
                      "px-2 py-0.5 text-right select-none w-10 border-r border-border/30",
                      lineNumStyles[line.type],
                    )}
                  >
                    {line.oldLineNum || ""}
                  </td>
                  <td
                    className={cn(
                      "px-2 py-0.5 text-right select-none w-10 border-r border-border/30",
                      lineNumStyles[line.type],
                    )}
                  >
                    {line.newLineNum || ""}
                  </td>
                  <td className="px-2 py-0.5 whitespace-pre">
                    {line.type === "added" && (
                      <span className="text-green-500 mr-1">+</span>
                    )}
                    {line.type === "removed" && (
                      <span className="text-red-500 mr-1">-</span>
                    )}
                    {line.content}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        ) : (
          // Split View (Side by Side)
          <div className="flex">
            {/* Left Side (Original) */}
            <div className="w-1/2 border-r border-border overflow-x-auto">
              <div className="px-3 py-1.5 bg-red-500/10 text-red-400 text-xs font-medium border-b border-border">
                Original
              </div>
              <table className="w-full text-xs font-mono">
                <tbody>
                  {sideBySideLines.map((pair, idx) => (
                    <tr
                      key={idx}
                      className={cn(
                        "border-b border-border/30 last:border-b-0",
                        pair.left ? lineStyles[pair.left.type] : "bg-muted/20",
                      )}
                    >
                      <td
                        className={cn(
                          "px-2 py-0.5 text-right select-none w-10 border-r border-border/30",
                          pair.left
                            ? lineNumStyles[pair.left.type]
                            : "text-muted-foreground/20",
                        )}
                      >
                        {pair.left?.oldLineNum || ""}
                      </td>
                      <td className="px-2 py-0.5 whitespace-pre">
                        {pair.left?.type === "header" ||
                        pair.left?.type === "info"
                          ? pair.left.content
                          : pair.left?.content || ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Right Side (Fixed) */}
            <div className="w-1/2 overflow-x-auto">
              <div className="px-3 py-1.5 bg-green-500/10 text-green-400 text-xs font-medium border-b border-border">
                Fixed
              </div>
              <table className="w-full text-xs font-mono">
                <tbody>
                  {sideBySideLines.map((pair, idx) => (
                    <tr
                      key={idx}
                      className={cn(
                        "border-b border-border/30 last:border-b-0",
                        pair.right
                          ? lineStyles[pair.right.type]
                          : "bg-muted/20",
                      )}
                    >
                      <td
                        className={cn(
                          "px-2 py-0.5 text-right select-none w-10 border-r border-border/30",
                          pair.right
                            ? lineNumStyles[pair.right.type]
                            : "text-muted-foreground/20",
                        )}
                      >
                        {pair.right?.newLineNum || ""}
                      </td>
                      <td className="px-2 py-0.5 whitespace-pre">
                        {pair.right?.type === "header" ||
                        pair.right?.type === "info"
                          ? pair.right.content
                          : pair.right?.content || ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
      )}

      {/* Stats */}
      {!isCollapsed && (
      <div className="px-3 py-2 bg-surface-primary border-t border-border flex items-center gap-4 text-xs">
        <span className="text-green-500">+{addedCount} additions</span>
        <span className="text-red-500">-{removedCount} deletions</span>
      </div>
      )}
    </div>
  );
}
