import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  FolderGit2,
  Loader2,
  ScanSearch,
  ExternalLink,
  Search,
  X,
  Pencil,
  RefreshCw,
  VolumeX,
} from "lucide-react";
import { toast } from "sonner";
import {
  getAdminOrgRepositories,
  getAdminMaintainersUnified,
  getIssues,
  cancelOrgScan,
  triggerOrgScan,
  postAdminOrgRepositoryRescan,
  patchAdminScanSettings,
  patchAdminMaintainerDisplayLogins,
  patchAdminSlackMentionIgnoreLogins,
  type AdminOrgRepository,
  type AdminMaintainersJsonRow,
  type OrgRepoWorkflowStatus,
  type OrgScanProgress,
  type OrgScanSchedule,
  nextScheduledLabel,
} from "@/src/lib/api";
import BulkFixModal from "@/src/components/BulkFixModal";
import type { SecurityIssue, Severity } from "@/src/lib/types";
import { sortIssuesBySeverityHighestFirst } from "@/src/lib/issueSort";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { formatDateTime, formatLastScannedAgo } from "@/src/lib/utils";

const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

const emptyScan: OrgScanProgress = {
  scanning: false,
  current_full_name: null,
  repos_completed: 0,
  repos_total: 0,
  last_completed_full_name: null,
  completed_full_names: [],
  error: null,
  started_at: null,
  cancel_requested: false,
};

function optimisticScanProgress(): OrgScanProgress {
  return {
    scanning: true,
    current_full_name: "Starting…",
    repos_completed: 0,
    repos_total: 0,
    last_completed_full_name: null,
    completed_full_names: [],
    error: null,
    started_at: new Date().toISOString(),
    cancel_requested: false,
  };
}

/** Live tick for “Elapsed …” while org scan is running (server already sends `started_at`). */
function useScanElapsedSeconds(
  startedAt: string | null | undefined,
  active: boolean,
): number | null {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active || !startedAt) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active, startedAt]);
  if (!startedAt || !active) return null;
  const raw = startedAt.trim();
  const hasTz = /(?:Z|[+\-]\d{2}:\d{2})$/i.test(raw);
  const startMs = new Date(hasTz ? raw : `${raw}Z`).getTime();
  if (Number.isNaN(startMs)) return null;
  return Math.max(0, Math.floor((now - startMs) / 1000));
}

function formatScanDuration(totalSeconds: number): string {
  const h = Math.floor(totalSeconds / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function parseNextScheduledAtMs(iso: string | null | undefined): number | null {
  if (!iso?.trim()) return null;
  const raw = iso.trim();
  const hasTz = /(?:Z|[+\-]\d{2}:\d{2})$/i.test(raw);
  const ms = new Date(hasTz ? raw : `${raw}Z`).getTime();
  if (Number.isNaN(ms)) return null;
  return ms;
}

/** Compact countdown for the next scheduled instant (matches tabular-nums line). */
function formatCountdownUntil(remainingMs: number): string {
  if (remainingMs <= 0) return "0s";
  const sec = Math.floor(remainingMs / 1000);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const parts: string[] = [];
  if (d > 0) parts.push(`${d}d`);
  if (h > 0 || d > 0) parts.push(`${h}h`);
  if (m > 0 || h > 0 || d > 0) parts.push(`${m}m`);
  parts.push(`${s}s`);
  return parts.join(" ");
}

/** Live tick until ``next_scheduled_at`` (ISO); returns null when overdue or unparsable. */
function useNextScanCountdown(
  nextScheduledAt: string | null | undefined,
  overdue: boolean,
): string | null {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setNow(Date.now());
  }, [nextScheduledAt]);
  useEffect(() => {
    if (overdue || !nextScheduledAt?.trim()) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [overdue, nextScheduledAt]);

  if (overdue || !nextScheduledAt?.trim()) return null;
  const target = parseNextScheduledAtMs(nextScheduledAt);
  if (target === null) return null;
  const remaining = target - now;
  if (remaining <= 0) return null;
  return formatCountdownUntil(remaining);
}

/**
 * Linear ETA: (repos left) × (elapsed / repos done) = time for remaining at current pace.
 */
function estimateScanRemainingSeconds(
  reposCompleted: number,
  reposTotal: number,
  elapsedSec: number,
): number | null {
  if (reposTotal <= 0 || elapsedSec < 0) return null;
  const remaining = reposTotal - reposCompleted;
  if (remaining <= 0) return 0;
  if (reposCompleted <= 0 || elapsedSec <= 0) return null;
  return Math.ceil((remaining * elapsedSec) / reposCompleted);
}

const WORKFLOW_TITLE: Record<OrgRepoWorkflowStatus, string> = {
  idle: "No open PR or pending bulk fix",
  fix_ready: "Single-issue fix suggestion available",
  pr_creating: "Pull request is being created on GitHub",
  pr: "Security fix pull request is open",
  bulk_fix_ready: "Bulk AI fix generated — review or merge",
  bulk_fix_generating: "Bulk AI fix is generating",
};

/** Short, single-line labels so the status column never wraps awkwardly. */
const WORKFLOW_LABEL: Record<OrgRepoWorkflowStatus, string> = {
  idle: "Idle",
  fix_ready: "Fix",
  pr_creating: "Creating PR…",
  pr: "PR open",
  bulk_fix_ready: "Ready",
  bulk_fix_generating: "Running…",
};

/** True when org scan is actively processing this repository (matches progress ``current_full_name``). */
function repoIsCurrentlyOrgScanning(
  repoFullName: string,
  progress: OrgScanProgress | null,
  isScanning: boolean,
): boolean {
  if (!isScanning || !progress?.current_full_name) return false;
  const cur = progress.current_full_name.trim();
  if (
    cur === "Discovering repositories…" ||
    cur === "Posting Slack digest…" ||
    cur === "Starting…"
  ) {
    return false;
  }
  return cur.toLowerCase() === repoFullName.trim().toLowerCase();
}

/** Finished in the current org-scan run (``completed_full_names``), excluding the repo actively scanning. */
function repoCompletedInCurrentOrgScan(
  repoFullName: string,
  progress: OrgScanProgress | null,
  isScanning: boolean,
  completedSet: Set<string> | null,
): boolean {
  if (!isScanning || !completedSet?.size) return false;
  if (repoIsCurrentlyOrgScanning(repoFullName, progress, isScanning)) return false;
  return completedSet.has(repoFullName.trim().toLowerCase());
}

function normalizeWorkflow(
  s: AdminOrgRepository["workflow_status"],
): OrgRepoWorkflowStatus {
  if (
    s === "pr" ||
    s === "pr_creating" ||
    s === "fix_ready" ||
    s === "idle" ||
    s === "bulk_fix_ready" ||
    s === "bulk_fix_generating"
  ) {
    return s;
  }
  return "idle";
}

function WorkflowStatusPill({
  wf,
  onOpenBulkFix,
}: {
  wf: OrgRepoWorkflowStatus;
  onOpenBulkFix?: () => void;
}) {
  const label = WORKFLOW_LABEL[wf];
  const title = WORKFLOW_TITLE[wf];
  const styles: Record<OrgRepoWorkflowStatus, string> = {
    idle:
      "bg-muted/80 text-muted-foreground ring-1 ring-border/80",
    fix_ready:
      "bg-sky-500/12 text-sky-700 dark:text-sky-300 ring-1 ring-sky-500/25",
    pr_creating:
      "bg-amber-500/15 text-amber-900 dark:text-amber-200 ring-1 ring-amber-500/35",
    pr: "bg-emerald-500/12 text-emerald-800 dark:text-emerald-300 ring-1 ring-emerald-500/30",
    bulk_fix_ready:
      "bg-emerald-500/12 text-emerald-800 dark:text-emerald-300 ring-1 ring-emerald-500/30",
    bulk_fix_generating:
      "bg-amber-500/15 text-amber-900 dark:text-amber-200 ring-1 ring-amber-500/35",
  };
  const interactive = Boolean(onOpenBulkFix);
  const className = cn(
    "inline-flex max-w-[9.5rem] items-center justify-center whitespace-nowrap rounded-md px-2 py-1 text-[11px] font-semibold leading-none tracking-tight",
    styles[wf],
    interactive &&
      "transition-[filter,opacity] hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
  );
  if (interactive) {
    return (
      <button
        type="button"
        onClick={onOpenBulkFix}
        title={`${title} — Open bulk fix`}
        className={cn(className, "cursor-pointer")}
        aria-label={`Bulk fix — ${title}`}
      >
        {label}
      </button>
    );
  }
  return (
    <span title={title} className={className}>
      {label}
    </span>
  );
}

const SEVERITY_META: Record<Severity, { label: string; segmentClass: string }> = {
  critical: {
    label: "Critical",
    segmentClass: "bg-[#b91c1c] text-white",
  },
  high: {
    label: "High",
    segmentClass: "bg-[#c2410c] text-white",
  },
  medium: {
    label: "Medium",
    segmentClass: "bg-[#ca8a04] text-white",
  },
  low: {
    label: "Low",
    segmentClass: "bg-slate-800 text-slate-50",
  },
};

function SeverityTagBadges({
  counts,
  onOpen,
}: {
  counts: AdminOrgRepository["counts"];
  onOpen: (severity: Severity) => void;
}) {
  const bySev: Record<Severity, number> = {
    critical: counts?.critical ?? 0,
    high: counts?.high ?? 0,
    medium: counts?.medium ?? 0,
    low: counts?.low ?? 0,
  };
  const order: Severity[] = ["critical", "high", "medium", "low"];
  const segments = order.filter((s) => bySev[s] > 0);
  if (segments.length === 0) return null;

  return (
    <div
      className="inline-flex overflow-hidden rounded-[3px] ring-1 ring-black/30 dark:ring-white/15"
      role="group"
      aria-label="Open issues by severity"
    >
      {segments.map((severity) => {
        const n = bySev[severity];
        const meta = SEVERITY_META[severity];
        return (
          <button
            key={severity}
            type="button"
            onClick={() => onOpen(severity)}
            className={cn(
              "inline-flex min-h-[26px] min-w-[28px] shrink-0 items-center justify-center px-2 py-1 text-[11px] font-semibold tabular-nums leading-none",
              "border-r border-black/25 last:border-r-0",
              "transition-[filter] hover:brightness-110 focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
              meta.segmentClass,
            )}
            aria-label={`${meta.label}: ${n} issues`}
          >
            {n}
          </button>
        );
      })}
    </div>
  );
}

export function AdminRepositories() {
  const [repos, setRepos] = useState<AdminOrgRepository[]>([]);
  const [updatedAt, setUpdatedAt] = useState<string | undefined>();
  const [scanProgress, setScanProgress] = useState<OrgScanProgress | null>(null);
  const [orgScanSchedule, setOrgScanSchedule] = useState<OrgScanSchedule | null>(
    null,
  );
  const [loading, setLoading] = useState(true);
  const [hydrated, setHydrated] = useState(false);
  const [search, setSearch] = useState("");
  const [orgFilter, setOrgFilter] = useState<string>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const [issuesBreakdown, setIssuesBreakdown] = useState<{
    fullName: string;
    severity: Severity;
  } | null>(null);
  const [issuesLoading, setIssuesLoading] = useState(false);
  const [issuesList, setIssuesList] = useState<SecurityIssue[]>([]);
  const [issuesTotal, setIssuesTotal] = useState(0);
  const [issuesError, setIssuesError] = useState<string | null>(null);
  const [bulkFixModalRepo, setBulkFixModalRepo] =
    useState<AdminOrgRepository | null>(null);
  const [maintainerEditRepo, setMaintainerEditRepo] =
    useState<AdminOrgRepository | null>(null);
  const [maintainerPickerLoading, setMaintainerPickerLoading] = useState(false);
  const [maintainerPickerSearch, setMaintainerPickerSearch] = useState("");
  const [maintainerOptions, setMaintainerOptions] = useState<
    AdminMaintainersJsonRow[]
  >([]);
  const [maintainerSelection, setMaintainerSelection] = useState<Set<string>>(
    () => new Set(),
  );
  const [maintainerSaving, setMaintainerSaving] = useState(false);
  const [maintainerSuggestOpen, setMaintainerSuggestOpen] = useState(false);
  const [ignoreSelection, setIgnoreSelection] = useState<Set<string>>(
    () => new Set(),
  );
  const [ignorePickerSearch, setIgnorePickerSearch] = useState("");
  const [ignoreSuggestOpen, setIgnoreSuggestOpen] = useState(false);
  /** True after user clicks Cancel until the org scan actually stops (scanning becomes false). */
  const [stoppingScan, setStoppingScan] = useState(false);
  const [cancelScanConfirmOpen, setCancelScanConfirmOpen] = useState(false);
  const [scannedReposOpen, setScannedReposOpen] = useState(false);
  /** Bumps on an interval so “Last scanned” relative strings stay fresh. */
  const [, setLastScanTick] = useState(0);
  /** Repos with an in-flight background rescan (poll until cleared). */
  const [rescanningRepoIds, setRescanningRepoIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [turningAutoScanOn, setTurningAutoScanOn] = useState(false);

  const scanning = scanProgress?.scanning ?? false;

  const nextScanCountdown = useNextScanCountdown(
    orgScanSchedule?.next_scheduled_at,
    Boolean(orgScanSchedule?.overdue),
  );

  /** Lowercased owner/repo keys for repos already scanned in this run (for table tint while scanning). */
  const orgScanCompletedSet = useMemo(() => {
    const names = scanProgress?.completed_full_names;
    if (!names?.length) return null;
    return new Set(names.map((n) => n.trim().toLowerCase()).filter(Boolean));
  }, [scanProgress?.completed_full_names]);

  const bulkFixWorkflowActive = useMemo(
    () =>
      repos.some((r) => normalizeWorkflow(r.workflow_status) === "bulk_fix_generating"),
    [repos],
  );

  const orgOptions = useMemo(() => {
    const s = new Set<string>();
    for (const r of repos) {
      const o = (r.owner || "").trim();
      if (o) s.add(o);
    }
    return Array.from(s).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  }, [repos]);

  const repoCountByOrg = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of repos) {
      const o = (r.owner || "").trim();
      if (!o) continue;
      m.set(o, (m.get(o) ?? 0) + 1);
    }
    return m;
  }, [repos]);

  const filteredRepos = useMemo(() => {
    let list = repos;
    if (orgFilter !== "all") {
      list = list.filter((r) => (r.owner || "") === orgFilter);
    }
    const q = search.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (r) =>
          (r.full_name || "").toLowerCase().includes(q) ||
          (r.name || "").toLowerCase().includes(q),
      );
    }
    return [...list].sort((a, b) => {
      const ta = a.open_issues_total ?? 0;
      const tb = b.open_issues_total ?? 0;
      const aZero = ta === 0 ? 1 : 0;
      const bZero = tb === 0 ? 1 : 0;
      if (aZero !== bZero) return aZero - bZero;
      if (tb !== ta) return tb - ta;
      return (a.full_name || "").localeCompare(b.full_name || "", undefined, {
        sensitivity: "base",
      });
    });
  }, [repos, orgFilter, search]);

  const totalFiltered = filteredRepos.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
  const clampedPage = Math.min(Math.max(1, page), totalPages);
  const pageStart = totalFiltered === 0 ? 0 : (clampedPage - 1) * pageSize + 1;
  const pageEnd = totalFiltered === 0 ? 0 : Math.min(clampedPage * pageSize, totalFiltered);

  const paginatedRepos = useMemo(() => {
    const start = (clampedPage - 1) * pageSize;
    return filteredRepos.slice(start, start + pageSize);
  }, [filteredRepos, clampedPage, pageSize]);

  useEffect(() => {
    setPage(1);
  }, [search, orgFilter, pageSize]);

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  useEffect(() => {
    if (orgFilter !== "all" && orgOptions.length > 0 && !orgOptions.includes(orgFilter)) {
      setOrgFilter("all");
    }
  }, [orgFilter, orgOptions]);

  /** Serialize GET /admin/org-repositories so a new request never starts until the previous one settles. */
  const loadTailRef = useRef<Promise<void>>(Promise.resolve());

  useEffect(() => {
    if (!scanning) setStoppingScan(false);
  }, [scanning]);

  useEffect(() => {
    const id = window.setInterval(() => setLastScanTick((n) => n + 1), 30_000);
    return () => window.clearInterval(id);
  }, []);

  const load = useCallback((quiet?: boolean) => {
    const task = async (): Promise<void> => {
      try {
        if (!quiet) setLoading(true);
        const data = await getAdminOrgRepositories();
        setRepos(data.repos || []);
        setUpdatedAt(data.updated_at);
        setScanProgress(data.scan ?? emptyScan);
        setOrgScanSchedule(data.schedule ?? null);
      } catch (e) {
        const msg =
          e instanceof Error
            ? e.message
            : "Failed to load organization repositories";
        // Quiet when offline / tab backgrounded — fetch() throws "Failed to fetch"; avoid toast spam during polling.
        if (!msg.toLowerCase().includes("failed to fetch")) {
          toast.error(msg);
        }
      } finally {
        if (!quiet) setLoading(false);
        setHydrated(true);
      }
    };

    const p = loadTailRef.current.then(() => task());
    loadTailRef.current = p.catch(() => {});
    return p;
  }, []);

  const handleTurnOnAutoScan = useCallback(async () => {
    setTurningAutoScanOn(true);
    try {
      await patchAdminScanSettings({ auto_scan_enabled: true });
      toast.success("Automatic org scanning is on again");
      await load(true);
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : "Could not turn on automatic scanning",
      );
    } finally {
      setTurningAutoScanOn(false);
    }
  }, [load]);

  /** Maintainer chips for the dialog: registry rows plus synthetic rows when the repo lists a login not yet in maintainers.json. */
  const selectedMaintainerRows = useMemo((): AdminMaintainersJsonRow[] => {
    if (!maintainerEditRepo) return [];
    const byNorm = new Map(
      maintainerOptions.map((o) => [
        o.github_login_normalized.trim().toLowerCase(),
        o,
      ]),
    );
    const seen = new Set<string>();
    const out: AdminMaintainersJsonRow[] = [];
    const pick = (raw: string) => {
      const nk = raw.trim().toLowerCase();
      if (!nk || !maintainerSelection.has(nk) || seen.has(nk)) return;
      seen.add(nk);
      const row = byNorm.get(nk);
      out.push(
        row ?? {
          github_login: raw.trim(),
          github_login_normalized: nk,
        },
      );
    };
    for (const raw of maintainerEditRepo.maintainer_display_logins ?? []) {
      pick(raw);
    }
    for (const nk of Array.from(maintainerSelection)) {
      if (seen.has(nk)) continue;
      pick(nk);
    }
    return out;
  }, [maintainerEditRepo, maintainerOptions, maintainerSelection]);

  /** Registry rows not yet selected — search narrows; empty query shows a short default list. */
  const addableMaintainerOptions = useMemo(() => {
    const q = maintainerPickerSearch.trim().toLowerCase();
    const pool = maintainerOptions.filter(
      (o) =>
        !maintainerSelection.has(o.github_login_normalized.trim().toLowerCase()),
    );
    const sorted = [...pool].sort((a, b) =>
      a.github_login.localeCompare(b.github_login, undefined, {
        sensitivity: "base",
      }),
    );
    if (!q) return sorted;
    return sorted.filter(
      (o) =>
        o.github_login.toLowerCase().includes(q) ||
        o.github_login_normalized.toLowerCase().includes(q),
    );
  }, [maintainerOptions, maintainerPickerSearch, maintainerSelection]);

  /** Slack-mute chips: same as maintainers — include logins stored on the repo even if missing from the registry export. */
  const selectedIgnoreRows = useMemo((): AdminMaintainersJsonRow[] => {
    if (!maintainerEditRepo) return [];
    const byNorm = new Map(
      maintainerOptions.map((o) => [
        o.github_login_normalized.trim().toLowerCase(),
        o,
      ]),
    );
    const seen = new Set<string>();
    const out: AdminMaintainersJsonRow[] = [];
    const pick = (raw: string) => {
      const nk = raw.trim().toLowerCase();
      if (!nk || !ignoreSelection.has(nk) || seen.has(nk)) return;
      seen.add(nk);
      const row = byNorm.get(nk);
      out.push(
        row ?? {
          github_login: raw.trim(),
          github_login_normalized: nk,
        },
      );
    };
    for (const raw of maintainerEditRepo.slack_mention_ignore_logins ?? []) {
      pick(raw);
    }
    for (const nk of Array.from(ignoreSelection)) {
      if (seen.has(nk)) continue;
      pick(nk);
    }
    return out;
  }, [maintainerEditRepo, maintainerOptions, ignoreSelection]);

  const addableIgnoreOptions = useMemo(() => {
    const q = ignorePickerSearch.trim().toLowerCase();
    const pool = maintainerOptions.filter(
      (o) =>
        !ignoreSelection.has(o.github_login_normalized.trim().toLowerCase()),
    );
    const sorted = [...pool].sort((a, b) =>
      a.github_login.localeCompare(b.github_login, undefined, {
        sensitivity: "base",
      }),
    );
    if (!q) return sorted;
    return sorted.filter(
      (o) =>
        o.github_login.toLowerCase().includes(q) ||
        o.github_login_normalized.toLowerCase().includes(q),
    );
  }, [maintainerOptions, ignorePickerSearch, ignoreSelection]);

  const openMaintainerDialog = useCallback(async (r: AdminOrgRepository) => {
    setMaintainerEditRepo(r);
    setMaintainerPickerSearch("");
    setMaintainerSuggestOpen(false);
    setIgnorePickerSearch("");
    setIgnoreSuggestOpen(false);
    setMaintainerPickerLoading(true);
    try {
      const data = await getAdminMaintainersUnified();
      setMaintainerOptions(data.maintainers || []);
      setMaintainerSelection(
        new Set(
          (r.maintainer_display_logins || []).map((x) => x.trim().toLowerCase()),
        ),
      );
      setIgnoreSelection(
        new Set(
          (r.slack_mention_ignore_logins || []).map((x) =>
            x.trim().toLowerCase(),
          ),
        ),
      );
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : "Failed to load maintainers list",
      );
      setMaintainerEditRepo(null);
    } finally {
      setMaintainerPickerLoading(false);
    }
  }, []);

  const addMaintainerFromSearch = useCallback((o: AdminMaintainersJsonRow) => {
    const nk = o.github_login_normalized.trim().toLowerCase();
    setMaintainerSelection((prev) => {
      const next = new Set(prev);
      next.add(nk);
      return next;
    });
    setMaintainerPickerSearch("");
  }, []);

  const removeMaintainerTag = useCallback((normalized: string) => {
    const k = normalized.trim().toLowerCase();
    setMaintainerSelection((prev) => {
      const next = new Set(prev);
      next.delete(k);
      return next;
    });
  }, []);

  const addIgnoreFromSearch = useCallback((o: AdminMaintainersJsonRow) => {
    const nk = o.github_login_normalized.trim().toLowerCase();
    setIgnoreSelection((prev) => {
      const next = new Set(prev);
      next.add(nk);
      return next;
    });
    setIgnorePickerSearch("");
  }, []);

  const removeIgnoreTag = useCallback((normalized: string) => {
    const k = normalized.trim().toLowerCase();
    setIgnoreSelection((prev) => {
      const next = new Set(prev);
      next.delete(k);
      return next;
    });
  }, []);

  const saveMaintainerPicks = useCallback(async () => {
    if (!maintainerEditRepo) return;
    const logins = selectedMaintainerRows.map((o) => o.github_login);
    const ignoreLogins = selectedIgnoreRows.map((o) => o.github_login);
    setMaintainerSaving(true);
    try {
      await patchAdminMaintainerDisplayLogins(maintainerEditRepo.id, logins);
      await patchAdminSlackMentionIgnoreLogins(
        maintainerEditRepo.id,
        ignoreLogins,
      );
      toast.success("Maintainers and Slack settings updated");
      setMaintainerEditRepo(null);
      setMaintainerPickerSearch("");
      setIgnorePickerSearch("");
      void load(true);
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : "Failed to save maintainer settings",
      );
    } finally {
      setMaintainerSaving(false);
    }
  }, [
    maintainerEditRepo,
    selectedMaintainerRows,
    selectedIgnoreRows,
    load,
  ]);

  useEffect(() => {
    void load(false);
  }, [load]);

  useEffect(() => {
    if (!issuesBreakdown) {
      setIssuesList([]);
      setIssuesTotal(0);
      setIssuesError(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      setIssuesLoading(true);
      setIssuesError(null);
      try {
        const data = await getIssues({
          repository: issuesBreakdown.fullName,
          severity: issuesBreakdown.severity,
          page_size: 100,
          page: 1,
        });
        if (cancelled) return;
        setIssuesList(sortIssuesBySeverityHighestFirst(data.items));
        setIssuesTotal(data.total);
      } catch (e) {
        if (!cancelled) {
          setIssuesError(e instanceof Error ? e.message : "Failed to load issues");
          setIssuesList([]);
          setIssuesTotal(0);
        }
      } finally {
        if (!cancelled) setIssuesLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [issuesBreakdown]);

  /** Poll while scanning — interval + immediate tick so progress survives re-renders and ref timing. */
  useEffect(() => {
    if (!scanning) return;
    void load(true);
    const id = window.setInterval(() => void load(true), 1500);
    return () => window.clearInterval(id);
  }, [scanning, load]);

  const rescanningRepoKey = Array.from(rescanningRepoIds)
    .sort()
    .join(",");

  /** Poll while a per-repo rescan is running so the row updates when the job finishes. */
  useEffect(() => {
    if (!rescanningRepoKey) return;
    void load(true);
    const id = window.setInterval(() => void load(true), 2000);
    return () => window.clearInterval(id);
  }, [rescanningRepoKey, load]);

  useEffect(() => {
    if (!bulkFixWorkflowActive) return;
    const id = setInterval(() => void load(true), 3000);
    return () => clearInterval(id);
  }, [bulkFixWorkflowActive, load]);

  const handleScanAll = () => {
    setScanProgress(optimisticScanProgress());
    void (async () => {
      try {
        await triggerOrgScan();
        toast.success("Scan started");
        void load(true);
      } catch (e) {
        setScanProgress(emptyScan);
        try {
          await load(true);
        } catch {
          /* ignore */
        }
        toast.error(e instanceof Error ? e.message : "Failed to start scan");
      }
    })();
  };

  const handleRescanRepo = useCallback(
    async (r: AdminOrgRepository) => {
      if (scanning) {
        toast.message(
          "Organization scan is in progress. Wait for it to finish before rescanning a single repository.",
        );
        return;
      }
      let skip = false;
      setRescanningRepoIds((prev) => {
        if (prev.has(r.id)) {
          skip = true;
          return prev;
        }
        return new Set(prev).add(r.id);
      });
      if (skip) return;
      try {
        await postAdminOrgRepositoryRescan(r.id);
        toast.success(`Rescan queued for ${r.full_name}`);
      } catch (e) {
        setRescanningRepoIds((prev) => {
          const next = new Set(prev);
          next.delete(r.id);
          return next;
        });
        toast.error(e instanceof Error ? e.message : "Failed to start rescan");
        return;
      }
      window.setTimeout(() => {
        setRescanningRepoIds((prev) => {
          const next = new Set(prev);
          next.delete(r.id);
          return next;
        });
      }, 90_000);
    },
    [scanning],
  );

  const handleCancelScan = () => {
    if (stoppingScan) return;
    setStoppingScan(true);
    void (async () => {
      try {
        const res = await cancelOrgScan();
        if (res.status === "requested") {
          toast.success("Stopping… scan will end after the current repository.");
        } else {
          toast.message(res.message);
          setStoppingScan(false);
        }
        void load(true);
      } catch (e) {
        setStoppingScan(false);
        toast.error(e instanceof Error ? e.message : "Failed to cancel scan");
      }
    })();
  };

  const showIdleEmpty = hydrated && !scanning && repos.length === 0;
  const showCardSpinner =
    !scanning && (!hydrated || (loading && repos.length === 0));

  const scanElapsedSec = useScanElapsedSeconds(
    scanProgress?.started_at,
    scanning,
  );

  const scanEtaSeconds = useMemo(() => {
    if (!scanning || scanElapsedSec === null || !scanProgress) return null;
    return estimateScanRemainingSeconds(
      scanProgress.repos_completed,
      scanProgress.repos_total,
      scanElapsedSec,
    );
  }, [
    scanning,
    scanElapsedSec,
    scanProgress?.repos_completed,
    scanProgress?.repos_total,
  ]);

  const autoOrgScanOff = Boolean(
    orgScanSchedule &&
      (orgScanSchedule.auto_scan_enabled === false ||
        orgScanSchedule.enabled === false),
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 flex-1 space-y-1">
          <h1 className="text-2xl font-bold text-foreground">Repositories</h1>
          {autoOrgScanOff ? (
            <Alert variant="warning" className="mt-3 max-w-2xl" size="sm">
              <AlertTitle size="sm">Automatic org scanning is off</AlertTitle>
              <AlertDescription size="sm" className="space-y-3">
                <p>
                  Scheduled organization-wide scans are paused until this is turned back on.
                  You can enable it here or in{" "}
                  <Link
                    to="/admin/settings"
                    className="font-medium underline underline-offset-2 text-foreground hover:text-foreground/90"
                  >
                    Admin → Settings
                  </Link>
                  . Manual scans from this page still run when you start them.
                </p>
                <div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={turningAutoScanOn}
                    onClick={() => void handleTurnOnAutoScan()}
                    className="gap-2"
                  >
                    {turningAutoScanOn ? (
                      <Loader2 className="h-4 w-4 animate-spin shrink-0" aria-hidden />
                    ) : null}
                    Turn on automatic scanning
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          ) : null}
          {orgScanSchedule && nextScheduledLabel(orgScanSchedule) ? (
            <p className="text-sm text-muted-foreground mt-1">
              Next scheduled org scan:{" "}
              <span className="font-medium text-foreground/90 tabular-nums">
                {nextScheduledLabel(orgScanSchedule)}
              </span>
              {nextScanCountdown ? (
                <span className="text-muted-foreground ml-2">
                  Starts in{" "}
                  <span className="font-medium text-foreground/90 tabular-nums">
                    {nextScanCountdown}
                  </span>
                </span>
              ) : null}
              {orgScanSchedule.overdue && !scanning ? (
                <span className="text-amber-600 dark:text-amber-400 ml-2">
                  Overdue — runs shortly after the server is up.
                </span>
              ) : null}
            </p>
          ) : null}
          {updatedAt && (
            <p className="text-xs text-muted-foreground mt-2">
              Snapshot updated: {formatDateTime(updatedAt)}
            </p>
          )}
          {scanning && (
            <div className="mt-3 w-full max-w-2xl rounded-md border border-border bg-muted/30 px-3 py-3 text-sm overflow-visible">
              <div className="flex items-center gap-3 text-foreground">
                <Loader2 className="w-6 h-6 animate-spin shrink-0 text-primary" />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    Scanning
                  </p>
                  <p className="font-medium break-words [overflow-wrap:anywhere] whitespace-normal">
                    {scanProgress?.current_full_name
                      ? scanProgress.current_full_name ===
                          "Discovering repositories…" ||
                        scanProgress.current_full_name ===
                          "Posting Slack digest…" ||
                        scanProgress.current_full_name === "Starting…"
                        ? scanProgress.current_full_name
                        : scanProgress.current_full_name
                      : "Scan in progress"}
                  </p>
                </div>
              </div>
              <p className="text-muted-foreground text-xs mt-2">
                {scanProgress?.repos_completed ?? 0} /{" "}
                {scanProgress?.repos_total
                  ? scanProgress.repos_total
                  : "…"}{" "}
                repositories completed
              </p>
              {scanProgress?.started_at ? (
                <div className="mt-2 space-y-0.5 text-xs text-muted-foreground">
                  <p>
                    Started:{" "}
                    <span className="tabular-nums text-foreground/90">
                      {formatDateTime(scanProgress.started_at)}
                    </span>
                  </p>
                  {scanElapsedSec !== null ? (
                    <p className="tabular-nums">
                      Elapsed Time:{" "}
                      <span className="text-foreground/90">
                        {formatScanDuration(scanElapsedSec)}
                      </span>
                    </p>
                  ) : null}
                  {scanElapsedSec !== null &&
                  scanProgress &&
                  scanProgress.repos_total > 0 ? (
                    scanEtaSeconds !== null ? (
                      <p className="tabular-nums">
                        Estimated Remaining:{" "}
                        <span className="text-foreground/90">
                          {scanEtaSeconds === 0
                            ? "— finishing up"
                            : formatScanDuration(scanEtaSeconds)}
                        </span>
                      </p>
                    ) : scanProgress.repos_completed === 0 ? (
                      <p className="text-muted-foreground/90 tabular-nums">
                        Estimated Remaining:{" "}
                        <span className="text-foreground/90">
                          — after the first repository completes
                        </span>
                      </p>
                    ) : null
                  ) : null}
                </div>
              ) : null}
              {scanProgress?.last_completed_full_name && (
                <p className="text-xs text-muted-foreground mt-2 break-words [overflow-wrap:anywhere]">
                  Last saved: {scanProgress.last_completed_full_name}
                </p>
              )}
              {(stoppingScan || scanProgress?.cancel_requested) && (
                <p className="text-xs text-amber-600 dark:text-amber-400 mt-2">
                  Stopping… current repository will finish, then the scan ends.
                </p>
              )}
              {scanProgress && (
                <div className="mt-3 pt-2 border-t border-border">
                  <button
                    type="button"
                    onClick={() => setScannedReposOpen(true)}
                    className="text-sm font-medium text-primary underline-offset-4 hover:underline"
                  >
                    View scanned repositories
                    <span className="text-muted-foreground font-normal">
                      {" "}
                      ({scanProgress.completed_full_names?.length ?? 0})
                    </span>
                  </button>
                </div>
              )}
            </div>
          )}
          {!scanning &&
            scanProgress &&
            (scanProgress.completed_full_names?.length ?? 0) > 0 && (
              <div className="mt-2">
                <button
                  type="button"
                  onClick={() => setScannedReposOpen(true)}
                  className="text-sm font-medium text-primary underline-offset-4 hover:underline"
                >
                  View scanned repositories
                  <span className="text-muted-foreground font-normal">
                    {" "}
                    ({scanProgress.completed_full_names?.length ?? 0})
                  </span>
                </button>
              </div>
            )}
          {scanProgress?.error && !scanning && (
            <p className="text-sm text-destructive mt-2">{scanProgress.error}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {scanning && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setCancelScanConfirmOpen(true)}
              disabled={stoppingScan || scanProgress?.cancel_requested}
              className="gap-2 text-destructive border-destructive/50 hover:bg-destructive/10 disabled:opacity-70"
            >
              {stoppingScan || scanProgress?.cancel_requested ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <X className="w-4 h-4" />
              )}
              {stoppingScan || scanProgress?.cancel_requested
                ? "Stopping…"
                : "Cancel scan"}
            </Button>
          )}
          <Button
            size="sm"
            onClick={handleScanAll}
            disabled={scanning}
            className="gap-2"
          >
            {scanning ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <ScanSearch className="w-4 h-4" />
            )}
            Scan all orgs
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-lg flex items-center gap-2">
            <FolderGit2 className="w-5 h-5" />
            Monitored repositories
          </CardTitle>
        </CardHeader>
        <CardContent>
          {showCardSpinner ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground gap-2">
              <Loader2 className="w-8 h-8 animate-spin" />
              <p className="text-sm">Loading…</p>
            </div>
          ) : showIdleEmpty ? (
            <p className="text-muted-foreground text-sm py-8 text-center">
              No snapshot yet. Use <strong>Scan all orgs</strong> to populate this list.
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-end">
                <div className="flex-1 min-w-[min(100%,220px)]">
                  <label
                    htmlFor="admin-repo-search"
                    className="mb-1 block text-xs font-medium text-muted-foreground"
                  >
                    Search
                  </label>
                  <div className="relative">
                    <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground pointer-events-none" />
                    <Input
                      id="admin-repo-search"
                      size="md"
                      className={cn("h-9 pl-8", search ? "pr-9" : "")}
                      placeholder="owner/repo or repository name…"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      autoComplete="off"
                    />
                    {search ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        className="absolute right-0.5 top-1/2 h-7 w-7 -translate-y-1/2 rounded-md text-muted-foreground hover:text-foreground"
                        onClick={() => setSearch("")}
                        aria-label="Clear search"
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    ) : null}
                  </div>
                </div>
                <div className="w-full min-w-[min(100%,180px)] sm:w-48">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">
                    Organization
                  </span>
                  <Select value={orgFilter} onValueChange={setOrgFilter}>
                    <SelectTrigger className="h-9">
                      <SelectValue placeholder="Organization" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All organizations</SelectItem>
                      {orgOptions.map((org) => (
                        <SelectItem key={org} value={org}>
                          {`${org} (${repoCountByOrg.get(org) ?? 0})`}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="w-full min-w-[min(100%,120px)] sm:w-36">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">
                    Per page
                  </span>
                  <Select
                    value={String(pageSize)}
                    onValueChange={(v) => setPageSize(Number(v))}
                  >
                    <SelectTrigger className="h-9">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PAGE_SIZE_OPTIONS.map((n) => (
                        <SelectItem key={n} value={String(n)}>
                          {n}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="rounded-md border border-border overflow-hidden">
                {scanning && repos.length === 0 && (
                <div className="flex flex-col items-center gap-2 text-muted-foreground text-sm py-10 px-4 border-b border-border">
                  <Loader2 className="w-6 h-6 animate-spin" />
                  <span>
                    Scan running — repositories will appear here as each one finishes.
                  </span>
                </div>
                )}
                {repos.length > 0 && totalFiltered === 0 && (
                  <div className="text-center text-muted-foreground text-sm py-10 px-4 border-b border-border">
                    No repositories match your search or organization filter.
                  </div>
                )}
                {paginatedRepos.length > 0 && (
                  <>
                  <Table>
                    <TableHeader>
                      <TableRow className="border-b border-border/80 hover:bg-transparent">
                        <TableHead className="min-w-[180px] text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Repository
                        </TableHead>
                        <TableHead className="min-w-[140px] max-w-[220px] text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Maintainers
                        </TableHead>
                        <TableHead className="min-w-[120px] text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Severity
                        </TableHead>
                        <TableHead className="min-w-[5rem] text-right text-xs font-medium uppercase tracking-wide text-muted-foreground tabular-nums whitespace-nowrap">
                          Issues
                        </TableHead>
                        <TableHead className="min-w-[7.5rem] text-xs font-medium uppercase tracking-wide text-muted-foreground whitespace-nowrap">
                          Last scanned
                        </TableHead>
                        <TableHead className="w-[9rem] min-w-[9rem] text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Status
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {paginatedRepos.map((r) => {
                        const wf = normalizeWorkflow(r.workflow_status);
                        const issueTotal = r.open_issues_total ?? 0;
                        const isZeroIssues = issueTotal === 0;
                        const rowScanning = repoIsCurrentlyOrgScanning(
                          r.full_name,
                          scanProgress,
                          scanning,
                        );
                        const rowScannedThisRun = repoCompletedInCurrentOrgScan(
                          r.full_name,
                          scanProgress,
                          scanning,
                          orgScanCompletedSet,
                        );
                        const slackIgnoreSet = new Set(
                          (r.slack_mention_ignore_logins || []).map((x) =>
                            x.trim().toLowerCase(),
                          ),
                        );
                        const displayLogins = r.maintainer_display_logins || [];
                        const muteOnlyLogins = (r.slack_mention_ignore_logins || []).filter(
                          (ig) => {
                            const nk = ig.trim().toLowerCase();
                            if (!nk) return false;
                            return !displayLogins.some(
                              (d) => d.trim().toLowerCase() === nk,
                            );
                          },
                        );
                        const optOutLogins = r.maintainer_opt_out_logins || [];
                        return (
                          <TableRow
                            key={r.id}
                            title={
                              rowScannedThisRun
                                ? "Scanned in this org scan run"
                                : rowScanning
                                  ? "Organization scan in progress on this repository"
                                  : undefined
                            }
                            className={cn(
                              "border-border/50 transition-colors hover:bg-muted/40",
                              isZeroIssues &&
                                !rowScannedThisRun &&
                                "opacity-50 hover:opacity-80",
                              rowScannedThisRun &&
                                "bg-emerald-500/[0.06] dark:bg-emerald-500/[0.09] hover:bg-emerald-500/[0.1] dark:hover:bg-emerald-500/[0.12]",
                              rowScanning &&
                                "bg-primary/10 ring-1 ring-inset ring-primary/25 hover:bg-primary/15",
                            )}
                          >
                            <TableCell className="font-medium align-middle">
                              <span className="inline-flex flex-wrap items-center gap-2 min-w-0">
                                <a
                                  href={`https://github.com/${r.full_name}`}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 hover:text-primary truncate max-w-[min(100vw-8rem,28rem)]"
                                >
                                  <span className="truncate">{r.full_name}</span>
                                  <ExternalLink className="w-3 h-3 opacity-50 shrink-0" />
                                </a>
                                {r.private && (
                                  <Badge
                                    variant="outline"
                                    className="text-[10px] font-normal shrink-0"
                                  >
                                    Private
                                  </Badge>
                                )}
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-sm"
                                  className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground"
                                  title="Rescan this repository (refresh maintainers and security scan)"
                                  disabled={
                                    scanning ||
                                    rowScanning ||
                                    rescanningRepoIds.has(r.id)
                                  }
                                  aria-label={`Rescan ${r.full_name}`}
                                  onClick={() => void handleRescanRepo(r)}
                                >
                                  {rescanningRepoIds.has(r.id) ? (
                                    <Loader2
                                      className="h-3.5 w-3.5 animate-spin"
                                      aria-hidden
                                    />
                                  ) : (
                                    <RefreshCw
                                      className="h-3.5 w-3.5"
                                      aria-hidden
                                    />
                                  )}
                                </Button>
                              </span>
                            </TableCell>
                            <TableCell className="align-middle py-3">
                              <div className="flex flex-wrap items-start gap-1.5">
                                <div className="flex min-w-0 flex-1 flex-wrap gap-1.5">
                                  {displayLogins.length === 0 &&
                                  muteOnlyLogins.length === 0 &&
                                  optOutLogins.length === 0 ? (
                                    <span className="text-[11px] text-muted-foreground/90">—</span>
                                  ) : (
                                    <>
                                    {displayLogins.map((login) => {
                                      const muted = slackIgnoreSet.has(
                                        login.trim().toLowerCase(),
                                      );
                                      return (
                                        <a
                                          key={login}
                                          href={`https://github.com/${encodeURIComponent(login)}`}
                                          target="_blank"
                                          rel="noreferrer"
                                          className={cn(
                                            "inline-flex max-w-[11rem] items-center gap-1 rounded-md px-2 py-0.5",
                                            "bg-muted/70 text-[11px] font-medium text-foreground",
                                            "ring-1 ring-border/70 transition-colors hover:bg-muted hover:ring-border",
                                          )}
                                          title={
                                            muted
                                              ? `@${login} — maintainer; Slack @mentions muted for this repo`
                                              : `@${login} on GitHub`
                                          }
                                        >
                                          <span className="min-w-0 truncate">
                                            @{login}
                                          </span>
                                          {muted && (
                                            <VolumeX
                                              className="h-3 w-3 shrink-0 text-amber-600 dark:text-amber-500"
                                              aria-hidden
                                            />
                                          )}
                                        </a>
                                      );
                                    })}
                                    {muteOnlyLogins.map((login) => (
                                      <a
                                        key={`mute-only-${login}`}
                                        href={`https://github.com/${encodeURIComponent(login)}`}
                                        target="_blank"
                                        rel="noreferrer"
                                        className={cn(
                                          "inline-flex max-w-[11rem] items-center gap-1 rounded-md px-2 py-0.5",
                                          "bg-muted/70 text-[11px] font-medium text-foreground",
                                          "ring-1 ring-border/70 transition-colors hover:bg-muted hover:ring-border",
                                        )}
                                        title={`@${login} — Slack @mentions muted; not in the maintainer chips shown for this repo`}
                                      >
                                        <span className="min-w-0 truncate">
                                          @{login}
                                        </span>
                                        <VolumeX
                                          className="h-3 w-3 shrink-0 text-amber-600 dark:text-amber-500"
                                          aria-hidden
                                        />
                                      </a>
                                    ))}
                                    {optOutLogins.map((login) => (
                                      <span
                                        key={`opt-out-${login}`}
                                        className={cn(
                                          "inline-flex max-w-[11rem] items-center gap-1 rounded-md px-2 py-0.5",
                                          "border border-dashed border-border/70 text-[11px] text-muted-foreground line-through",
                                        )}
                                        title={`@${login} — removed from this repo; org scans will not add them back. Add them again in Edit to undo.`}
                                      >
                                        <span className="min-w-0 truncate">@{login}</span>
                                      </span>
                                    ))}
                                    </>
                                  )}
                                </div>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-sm"
                                  className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground"
                                  title="Edit maintainers and Slack mention settings"
                                  disabled={rowScanning}
                                  onClick={() => void openMaintainerDialog(r)}
                                >
                                  <Pencil className="h-3.5 w-3.5" aria-hidden />
                                </Button>
                              </div>
                            </TableCell>
                            <TableCell className="align-middle">
                              <SeverityTagBadges
                                counts={r.counts ?? {}}
                                onOpen={(severity) =>
                                  setIssuesBreakdown({
                                    fullName: r.full_name,
                                    severity,
                                  })
                                }
                              />
                            </TableCell>
                            <TableCell
                              className={cn(
                                "text-right align-middle text-sm font-medium tabular-nums",
                                isZeroIssues
                                  ? "text-muted-foreground"
                                  : "text-foreground",
                              )}
                            >
                              {r.open_issues_total}
                            </TableCell>
                            <TableCell
                              className="align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap"
                              title={
                                r.last_scan_at
                                  ? formatDateTime(r.last_scan_at)
                                  : undefined
                              }
                            >
                              {formatLastScannedAgo(r.last_scan_at)}
                            </TableCell>
                            <TableCell className="align-middle py-3">
                              {rowScanning ? (
                                <span
                                  className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-1 text-[11px] font-semibold leading-none bg-primary/15 text-primary ring-1 ring-primary/30"
                                  title="Organization scan is running on this repository"
                                >
                                  <Loader2
                                    className="h-3.5 w-3.5 animate-spin shrink-0"
                                    aria-hidden
                                  />
                                  Scanning
                                </span>
                              ) : (
                                <div className="flex flex-col gap-1.5 items-start min-w-0 max-w-[11rem]">
                                  <WorkflowStatusPill
                                    wf={wf}
                                    onOpenBulkFix={() => setBulkFixModalRepo(r)}
                                  />
                                </div>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                  {scanning && (orgScanCompletedSet?.size ?? 0) > 0 && (
                    <p className="text-xs text-muted-foreground px-3 py-2 border-t border-border bg-muted/15">
                      A light green tint marks repositories already scanned in this org
                      run (current page).
                    </p>
                  )}
                  </>
                )}

                <Dialog
                  open={maintainerEditRepo !== null}
                  onOpenChange={(open) => {
                    if (!open && !maintainerSaving) {
                      setMaintainerEditRepo(null);
                      setMaintainerPickerSearch("");
                      setMaintainerSuggestOpen(false);
                      setIgnorePickerSearch("");
                      setIgnoreSuggestOpen(false);
                    }
                  }}
                >
                  <DialogContent className="max-w-md max-h-[min(90vh,720px)] flex flex-col gap-3">
                    <DialogHeader>
                      <DialogTitle>Maintainers & Slack</DialogTitle>
                      <DialogDescription className="break-all">
                        {maintainerEditRepo
                          ? `Maintainer tags and Slack @mention mute list for ${maintainerEditRepo.full_name}.`
                          : ""}
                      </DialogDescription>
                    </DialogHeader>
                    {maintainerPickerLoading ? (
                      <div className="flex flex-col items-center justify-center gap-2 py-10 text-muted-foreground">
                        <Loader2 className="h-8 w-8 animate-spin" />
                        <span className="text-sm">Loading maintainer registry…</span>
                      </div>
                    ) : (
                      <div className="space-y-4">
                        <div>
                          <p className="text-xs font-medium text-muted-foreground mb-2">
                            Selected
                          </p>
                          <div className="flex min-h-[2.25rem] flex-wrap gap-1.5 rounded-md border border-border bg-muted/20 p-2">
                            {selectedMaintainerRows.length === 0 ? (
                              <span className="text-sm text-muted-foreground">
                                No maintainers yet — search below to add.
                              </span>
                            ) : (
                              selectedMaintainerRows.map((o) => {
                                const nk = o.github_login_normalized
                                  .trim()
                                  .toLowerCase();
                                return (
                                  <Badge
                                    key={nk}
                                    variant="outline"
                                    className="gap-0.5 pr-1 font-normal"
                                  >
                                    <span className="max-w-[14rem] truncate">
                                      @{o.github_login}
                                    </span>
                                    <button
                                      type="button"
                                      className="rounded-sm p-0.5 hover:bg-background/80"
                                      disabled={maintainerSaving}
                                      aria-label={`Remove ${o.github_login}`}
                                      onClick={() => removeMaintainerTag(nk)}
                                    >
                                      <X className="h-3 w-3 opacity-70" />
                                    </button>
                                  </Badge>
                                );
                              })
                            )}
                          </div>
                        </div>
                        <div className="relative">
                          <p className="text-xs font-medium text-muted-foreground mb-2">
                            Add maintainer
                          </p>
                          <Input
                            placeholder="Search by GitHub login…"
                            value={maintainerPickerSearch}
                            onChange={(e) => {
                              setMaintainerPickerSearch(e.target.value);
                              setMaintainerSuggestOpen(true);
                            }}
                            onFocus={() => setMaintainerSuggestOpen(true)}
                            onBlur={() => {
                              window.setTimeout(
                                () => setMaintainerSuggestOpen(false),
                                180,
                              );
                            }}
                            disabled={maintainerPickerLoading || maintainerSaving}
                            autoComplete="off"
                          />
                          {maintainerSuggestOpen &&
                            addableMaintainerOptions.length > 0 && (
                              <ul
                                className={cn(
                                  "absolute left-0 right-0 top-full z-50 mt-1 max-h-[min(24rem,70vh)] overflow-auto rounded-md border border-border bg-popover p-1 shadow-md",
                                )}
                                role="listbox"
                              >
                                {addableMaintainerOptions.map((o) => {
                                  const nk = o.github_login_normalized
                                    .trim()
                                    .toLowerCase();
                                  return (
                                    <li key={nk} role="option">
                                      <button
                                        type="button"
                                        className="w-full rounded-sm px-2 py-2 text-left text-sm hover:bg-muted"
                                        onMouseDown={(e) => {
                                          e.preventDefault();
                                          addMaintainerFromSearch(o);
                                        }}
                                      >
                                        @{o.github_login}
                                      </button>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                          {maintainerSuggestOpen &&
                            maintainerPickerSearch.trim() &&
                            addableMaintainerOptions.length === 0 && (
                              <p className="absolute left-0 right-0 top-full z-50 mt-1 rounded-md border border-border bg-popover px-2 py-2 text-xs text-muted-foreground shadow-md">
                                No matching logins to add
                                {maintainerOptions.length === 0
                                  ? ". Run an org scan to populate the registry."
                                  : " (or all matches are already added)."}
                              </p>
                            )}
                        </div>
                        <div className="relative border-t border-border pt-4">
                          <p className="text-xs font-medium text-muted-foreground mb-2">
                            Slack: do not @mention
                          </p>
                          <p className="text-[11px] text-muted-foreground/90 mb-2">
                            These users stay as maintainers above but are omitted from Slack messages
                            for this repository.
                          </p>
                          <div className="flex min-h-[2.25rem] flex-wrap gap-1.5 rounded-md border border-border bg-muted/20 p-2 mb-2">
                            {selectedIgnoreRows.length === 0 ? (
                              <span className="text-sm text-muted-foreground">
                                No one muted — search below to add.
                              </span>
                            ) : (
                              selectedIgnoreRows.map((o) => {
                                const nk = o.github_login_normalized
                                  .trim()
                                  .toLowerCase();
                                return (
                                  <Badge
                                    key={nk}
                                    variant="outline"
                                    className="gap-0.5 pr-1 font-normal border-dashed"
                                  >
                                    <span className="max-w-[14rem] truncate">
                                      @{o.github_login}
                                    </span>
                                    <button
                                      type="button"
                                      className="rounded-sm p-0.5 hover:bg-background/80"
                                      disabled={maintainerSaving}
                                      aria-label={`Remove ${o.github_login} from Slack mute`}
                                      onClick={() => removeIgnoreTag(nk)}
                                    >
                                      <X className="h-3 w-3 opacity-70" />
                                    </button>
                                  </Badge>
                                );
                              })
                            )}
                          </div>
                          <div className="relative">
                            <Input
                              placeholder="Search registry to mute on Slack…"
                              value={ignorePickerSearch}
                              onChange={(e) => {
                                setIgnorePickerSearch(e.target.value);
                                setIgnoreSuggestOpen(true);
                              }}
                              onFocus={() => setIgnoreSuggestOpen(true)}
                              onBlur={() => {
                                window.setTimeout(
                                  () => setIgnoreSuggestOpen(false),
                                  180,
                                );
                              }}
                              disabled={
                                maintainerPickerLoading || maintainerSaving
                              }
                              autoComplete="off"
                            />
                            {ignoreSuggestOpen &&
                              addableIgnoreOptions.length > 0 && (
                                <ul
                                  className={cn(
                                    "absolute left-0 right-0 top-full z-50 mt-1 max-h-[min(24rem,70vh)] overflow-auto rounded-md border border-border bg-popover p-1 shadow-md",
                                  )}
                                  role="listbox"
                                >
                                  {addableIgnoreOptions.map((o) => {
                                    const nk = o.github_login_normalized
                                      .trim()
                                      .toLowerCase();
                                    return (
                                      <li key={nk} role="option">
                                        <button
                                          type="button"
                                          className="w-full rounded-sm px-2 py-2 text-left text-sm hover:bg-muted"
                                          onMouseDown={(e) => {
                                            e.preventDefault();
                                            addIgnoreFromSearch(o);
                                          }}
                                        >
                                          @{o.github_login}
                                        </button>
                                      </li>
                                    );
                                  })}
                                </ul>
                              )}
                            {ignoreSuggestOpen &&
                              ignorePickerSearch.trim() &&
                              addableIgnoreOptions.length === 0 && (
                                <p className="absolute left-0 right-0 top-full z-50 mt-1 rounded-md border border-border bg-popover px-2 py-2 text-xs text-muted-foreground shadow-md">
                                  No matching logins
                                  {maintainerOptions.length === 0
                                    ? ". Run an org scan to populate the registry."
                                    : " (or all matches are already muted)."}
                                </p>
                              )}
                          </div>
                        </div>
                      </div>
                    )}
                    <DialogFooter className="gap-2 sm:gap-0">
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => {
                          setMaintainerEditRepo(null);
                          setMaintainerPickerSearch("");
                          setMaintainerSuggestOpen(false);
                          setIgnorePickerSearch("");
                          setIgnoreSuggestOpen(false);
                        }}
                        disabled={maintainerSaving}
                      >
                        Cancel
                      </Button>
                      <Button
                        type="button"
                        onClick={() => void saveMaintainerPicks()}
                        disabled={
                          maintainerSaving ||
                          maintainerPickerLoading ||
                          !maintainerEditRepo
                        }
                      >
                        {maintainerSaving ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          "Save"
                        )}
                      </Button>
                    </DialogFooter>
                  </DialogContent>
                </Dialog>

                <Dialog
                  open={issuesBreakdown !== null}
                  onOpenChange={(open) => {
                    if (!open) setIssuesBreakdown(null);
                  }}
                >
                  <DialogContent className="max-w-lg max-h-[min(85vh,560px)] overflow-y-auto">
                    <DialogHeader>
                      <DialogTitle>
                        {issuesBreakdown
                          ? `${SEVERITY_META[issuesBreakdown.severity].label} issues`
                          : "Issues"}
                      </DialogTitle>
                      <DialogDescription className="break-all">
                        {issuesBreakdown?.fullName}
                      </DialogDescription>
                    </DialogHeader>
                    {issuesLoading && (
                      <div className="flex flex-col items-center justify-center gap-2 py-10 text-muted-foreground">
                        <Loader2 className="h-8 w-8 animate-spin" />
                        <span className="text-sm">Loading issues…</span>
                      </div>
                    )}
                    {issuesError && !issuesLoading && (
                      <p className="text-sm text-destructive">{issuesError}</p>
                    )}
                    {!issuesLoading && !issuesError && issuesList.length === 0 && (
                      <p className="text-sm text-muted-foreground py-2">
                        No issues in this category.
                      </p>
                    )}
                    {!issuesLoading && issuesList.length > 0 && (
                      <ul className="space-y-2.5 pt-1">
                        {issuesList.map((issue) => (
                          <li
                            key={issue.id}
                            className="rounded-md border border-border bg-muted/30 px-3 py-2.5 text-sm"
                          >
                            <div className="font-medium text-foreground leading-snug">
                              {issue.title}
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                              <Badge variant="outline" className="text-[10px] font-normal">
                                {issue.type.replace(/_/g, " ")}
                              </Badge>
                              <span className="capitalize">{issue.status.replace("_", " ")}</span>
                              {issue.package_name && (
                                <span className="truncate max-w-[12rem]">
                                  {issue.package_name}
                                </span>
                              )}
                            </div>
                            <div className="mt-2 flex flex-wrap gap-3">
                              <a
                                href={`/app/issues?open=${encodeURIComponent(issue.id)}`}
                                target="_blank"
                                rel="noreferrer"
                                className="text-xs text-primary underline-offset-4 hover:underline"
                              >
                                View
                              </a>
                              {issue.github_html_url && (
                                <a
                                  href={issue.github_html_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 text-xs text-primary underline-offset-4 hover:underline"
                                >
                                  GitHub alert
                                  <ExternalLink className="h-3 w-3" />
                                </a>
                              )}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                    {!issuesLoading &&
                      issuesTotal > issuesList.length &&
                      issuesList.length > 0 && (
                        <p className="text-xs text-muted-foreground pt-2 border-t border-border mt-2">
                          Showing {issuesList.length} of {issuesTotal} issues (max 100 per request).
                        </p>
                      )}
                  </DialogContent>
                </Dialog>

                {repos.length > 0 && (
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between px-3 py-2.5 border-t border-border bg-muted/20 text-sm text-muted-foreground">
                  <span>
                    Showing{" "}
                    <span className="font-medium text-foreground">
                      {totalFiltered === 0 ? 0 : pageStart}
                    </span>
                    –
                    <span className="font-medium text-foreground">{pageEnd}</span> of{" "}
                    <span className="font-medium text-foreground">{totalFiltered}</span>
                    {totalFiltered !== repos.length && (
                      <span className="text-xs"> (filtered from {repos.length})</span>
                    )}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8"
                      disabled={clampedPage <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <span className="text-xs tabular-nums px-1">
                      Page {clampedPage} / {totalPages}
                    </span>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8"
                      disabled={clampedPage >= totalPages}
                      onClick={() =>
                        setPage((p) => Math.min(totalPages, p + 1))
                      }
                    >
                      Next
                    </Button>
                  </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={scannedReposOpen} onOpenChange={setScannedReposOpen}>
        <DialogContent className="max-w-lg max-h-[min(85vh,560px)] flex flex-col">
          <DialogHeader>
            <DialogTitle>Scanned repositories</DialogTitle>
            <DialogDescription>
              Owner/repo names finished in this run, in scan order.
            </DialogDescription>
          </DialogHeader>
          <div className="overflow-y-auto max-h-[min(50vh,400px)] min-h-[4rem] pr-1 -mr-1">
            {(scanProgress?.completed_full_names?.length ?? 0) === 0 ? (
              <p className="text-sm text-muted-foreground">
                None yet — they appear here as each repository completes.
              </p>
            ) : (
              <ul className="space-y-1.5 text-sm">
                {(scanProgress?.completed_full_names ?? []).map((fn) => (
                  <li key={fn}>
                    <a
                      href={`https://github.com/${fn}`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-primary break-all inline-flex items-center gap-1.5 hover:underline"
                    >
                      {fn}
                      <ExternalLink className="h-3.5 w-3.5 shrink-0 opacity-70" />
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </DialogContent>
      </Dialog>

      {bulkFixModalRepo ? (
        <BulkFixModal
          repositoryId={String(bulkFixModalRepo.id || bulkFixModalRepo.github_id || "")}
          repositoryName={bulkFixModalRepo.full_name}
          onClose={() => {
            setBulkFixModalRepo(null);
            void load(true);
          }}
        />
      ) : null}

      <AlertDialog
        open={cancelScanConfirmOpen}
        onOpenChange={setCancelScanConfirmOpen}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Cancel organization scan?</AlertDialogTitle>
            <AlertDialogDescription>
              The current repository will finish scanning, then this run stops. Completed
              repositories in this run are already saved.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep scanning</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                setCancelScanConfirmOpen(false);
                handleCancelScan();
              }}
            >
              Stop scan
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
