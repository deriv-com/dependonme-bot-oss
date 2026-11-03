import { X, ExternalLink, AlertTriangle, AlertOctagon, AlertCircle, Info } from "lucide-react";
import type { SecurityIssue } from "../lib/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "../lib/utils";
import { useState } from "react";
import { dismissIssue } from "../lib/api";
import { toast } from "sonner";

interface IssueDrawerProps {
  issue: SecurityIssue;
  onClose: () => void;
  onDismiss?: () => void;
}

const severityConfig = {
  critical: {
    icon: AlertOctagon,
    color: "text-red-600 dark:text-red-400",
  },
  high: {
    icon: AlertTriangle,
    color: "text-orange-600 dark:text-orange-400",
  },
  medium: {
    icon: AlertCircle,
    color: "text-yellow-600 dark:text-yellow-400",
  },
  low: {
    icon: Info,
    color: "text-blue-600 dark:text-blue-400",
  },
};

const dismissReasons = {
  dependabot: [
    { value: "fix_started", label: "Fix has already been started" },
    { value: "no_bandwidth", label: "No bandwidth to fix this" },
    { value: "tolerable_risk", label: "Risk is tolerable to this project" },
    { value: "inaccurate", label: "This alert is inaccurate or incorrect" },
    { value: "not_used", label: "Vulnerable code is not actually used" },
  ],
  secret_scanning: [
    { value: "false_positive", label: "False positive" },
    { value: "wont_fix", label: "Won't fix - acceptable risk" },
    { value: "revoked", label: "Secret has been revoked" },
    { value: "used_in_tests", label: "Used in tests only" },
  ],
  code_scanning: [
    { value: "false_positive", label: "False positive" },
    { value: "wont_fix", label: "Won't fix - acceptable risk" },
    { value: "used_in_tests", label: "Used in tests only" },
  ],
};

export default function IssueDrawer({ issue, onClose, onDismiss }: IssueDrawerProps) {
  const [dismissing, setDismissing] = useState(false);
  const [showDismissForm, setShowDismissForm] = useState(false);
  const [dismissReason, setDismissReason] = useState("");

  const config = severityConfig[issue.severity as keyof typeof severityConfig] || severityConfig.medium;
  const SeverityIcon = config.icon;

  const handleDismiss = async () => {
    if (!dismissReason) {
      toast.error("Please select a reason for dismissing");
      return;
    }

    try {
      setDismissing(true);
      await dismissIssue(issue.id, dismissReason);
      toast.success("Issue dismissed successfully");
      onDismiss?.();
      onClose();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Failed to dismiss issue");
    } finally {
      setDismissing(false);
    }
  };

  const reasons = dismissReasons[issue.type as keyof typeof dismissReasons] || dismissReasons.code_scanning;

  return (
    <>
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/50 z-40"
        onClick={onClose}
      />

      {/* Drawer */}
      <div className="fixed inset-y-0 right-0 w-full max-w-2xl bg-background shadow-2xl z-50 flex flex-col">
        {/* Header */}
        <div className="flex items-center justify-between p-6 border-b border-border">
          <div className="flex items-center space-x-3 flex-1 min-w-0">
            <SeverityIcon className={cn("h-6 w-6 flex-shrink-0", config.color)} />
            <div className="flex-1 min-w-0">
              <h2 className="text-xl font-semibold text-foreground truncate">
                {issue.title}
              </h2>
              <div className="flex items-center space-x-2 mt-1">
                <Badge variant="outline" className="text-xs">
                  {issue.type.replace("_", " ")}
                </Badge>
                <Badge variant={issue.severity === "critical" ? "danger" : "outline"} className="text-xs uppercase">
                  {issue.severity}
                </Badge>
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground transition-colors ml-4"
          >
            <X className="h-6 w-6" />
          </button>
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Description */}
          {issue.description && (
            <div>
              <h3 className="text-sm font-medium text-foreground mb-2">Description</h3>
              <p className="text-sm text-muted-foreground whitespace-pre-wrap">{issue.description}</p>
            </div>
          )}

          {/* Details */}
          <div className="grid grid-cols-2 gap-4">
            {issue.file_path && (
              <div>
                <h3 className="text-sm font-medium text-foreground mb-1">File</h3>
                <code className="text-xs text-foreground bg-muted px-2 py-1 rounded">
                  {issue.file_path}
                  {issue.line_number && `:${issue.line_number}`}
                </code>
              </div>
            )}

            {issue.package_name && (
              <div>
                <h3 className="text-sm font-medium text-foreground mb-1">Package</h3>
                <code className="text-xs text-foreground bg-muted px-2 py-1 rounded">
                  {issue.package_name}
                </code>
              </div>
            )}

            {issue.vulnerable_version && (
              <div>
                <h3 className="text-sm font-medium text-foreground mb-1">Vulnerable Version</h3>
                <code className="text-xs text-foreground bg-muted px-2 py-1 rounded">
                  {issue.vulnerable_version}
                </code>
              </div>
            )}

            {issue.patched_version && (
              <div>
                <h3 className="text-sm font-medium text-foreground mb-1">Patched Version</h3>
                <code className="text-xs text-green-700 dark:text-green-400 bg-green-100 dark:bg-green-950 px-2 py-1 rounded">
                  {issue.patched_version}
                </code>
              </div>
            )}
          </div>

          {/* CVE Info */}
          {issue.cve_id && (
            <div>
              <h3 className="text-sm font-medium text-foreground mb-2">CVE Information</h3>
              <a
                href={`https://nvd.nist.gov/vuln/detail/${issue.cve_id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center text-sm text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300"
              >
                {issue.cve_id}
                <ExternalLink className="h-4 w-4 ml-1" />
              </a>
              {issue.cwes && issue.cwes.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-2">
                  {issue.cwes.map((cwe) => (
                    <a
                      key={cwe}
                      href={`https://cwe.mitre.org/data/definitions/${cwe.replace("CWE-", "")}.html`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-xs text-muted-foreground hover:text-foreground underline"
                    >
                      {cwe}
                    </a>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* GitHub Alert Link */}
          {issue.github_html_url && (
            <div>
              <a
                href={issue.github_html_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center text-sm text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300"
              >
                View on GitHub
                <ExternalLink className="h-4 w-4 ml-1" />
              </a>
            </div>
          )}

          {/* Dismiss Form */}
          {showDismissForm && issue.status !== "dismissed" && (
            <div className="border border-border rounded-lg p-4 bg-muted">
              <h3 className="text-sm font-medium text-foreground mb-3">Dismiss Issue</h3>
              <select
                value={dismissReason}
                onChange={(e) => setDismissReason(e.target.value)}
                className="w-full px-3 py-2 border border-border bg-background text-foreground rounded-lg text-sm mb-3 focus:outline-none focus:ring-2 focus:ring-primary"
              >
                <option value="">Select a reason...</option>
                {reasons.map((reason) => (
                  <option key={reason.value} value={reason.value}>
                    {reason.label}
                  </option>
                ))}
              </select>
              <div className="flex space-x-2">
                <Button
                  onClick={handleDismiss}
                  disabled={!dismissReason || dismissing}
                  size="sm"
                  className="bg-red-600 hover:bg-red-700"
                >
                  {dismissing ? "Dismissing..." : "Confirm Dismiss"}
                </Button>
                <Button
                  onClick={() => setShowDismissForm(false)}
                  disabled={dismissing}
                  variant="outline"
                  size="sm"
                >
                  Cancel
                </Button>
              </div>
            </div>
          )}

          {/* Already Dismissed */}
          {issue.status === "dismissed" && issue.dismissed_reason && (
            <div className="bg-muted border border-border rounded-lg p-4">
              <h3 className="text-sm font-medium text-foreground mb-1">Dismissed</h3>
              <p className="text-sm text-muted-foreground">
                Reason: {issue.dismissed_reason.replace(/_/g, " ")}
              </p>
              {issue.dismissed_at && (
                <p className="text-xs text-muted-foreground mt-1">
                  {new Date(issue.dismissed_at).toLocaleString()}
                </p>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        {issue.status !== "dismissed" && (
          <div className="p-6 border-t border-border bg-muted flex justify-between">
            <Button onClick={onClose} variant="ghost">
              Close
            </Button>
            {!showDismissForm && (
              <Button
                onClick={() => setShowDismissForm(true)}
                variant="outline"
                className="text-red-600 dark:text-red-400 border-red-300 dark:border-red-800 hover:bg-red-50 dark:hover:bg-red-950"
              >
                Dismiss Issue
              </Button>
            )}
          </div>
        )}

        {issue.status === "dismissed" && (
          <div className="p-6 border-t border-border bg-muted">
            <Button onClick={onClose} variant="outline" className="w-full">
              Close
            </Button>
          </div>
        )}
      </div>
    </>
  );
}

