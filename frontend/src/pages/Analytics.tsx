import { useState, useEffect, useCallback, useMemo } from "react";
import {
  AreaChart, Area, BarChart, Bar,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, LabelList,
} from "recharts";
import { BarChart2, RefreshCw, Loader2, AlertCircle, Calendar as CalendarIcon, ChevronUp, ChevronDown, ChevronsUpDown, ExternalLink, Clock } from "lucide-react";
import { format } from "date-fns";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Calendar } from "@/components/ui/calendar";
import {
  getAnalyticsChart, getAnalyticsStatus, triggerAnalyticsCollection,
  getAnalyticsIssues, getAnalyticsRepos, getTopReposByDate,
  type DailySnapshot, type AnalyticsStatus, type AnalyticsIssue, type AnalyticsRepos, type TopReposByDateEntry,
} from "@/src/lib/api";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { useAuth } from "@/src/hooks/useAuth";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const DATE_RANGES = [
  { label: "Last 7 days", days: 7 },
  { label: "Last 30 days", days: 30 },
  { label: "Last 90 days", days: 90 },
  { label: "All time", days: null },
] as const;

/** Chart range ending on ``endStr`` (YYYY-MM-DD), e.g. last 30 days ending that day. */
function isoDateRangeEnding(days: number | null, endStr: string): { from?: string; to?: string } {
  const end = new Date(endStr + "T12:00:00");
  if (!days) {
    return { to: localISODate(end) };
  }
  const from = new Date(end);
  from.setDate(from.getDate() - days + 1);
  return { from: localISODate(from), to: localISODate(end) };
}

/** Calendar day in local timezone (matches date-fns ``format(d, 'yyyy-MM-dd')`` from the picker). */
function localISODate(d: Date = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function fmt(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function statusBadge(status: AnalyticsStatus["collection_status"]) {
  const map = {
    never: "bg-gray-500/20 text-gray-400 border-gray-500/30",
    in_progress: "bg-blue-500/20 text-blue-400 border-blue-500/30",
    success: "bg-green-500/20 text-green-400 border-green-500/30",
    failed: "bg-red-500/20 text-red-400 border-red-500/30",
  };
  return (
    <Badge variant="outline" className={cn("text-xs capitalize", map[status])}>
      {status === "in_progress" ? "collecting…" : status}
    </Badge>
  );
}

// ---------------------------------------------------------------------------
// Chart theme and tooltips
// ---------------------------------------------------------------------------
const CHART = {
  palette: {
    dependabot: "#0ea5e9",      // sky-500
    secret_scanning: "#f59e0b",  // amber-500
    code_scanning: "#10b981",   // emerald-500
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#3b82f6",
  },
  grid: { strokeDasharray: "3 3", stroke: "hsl(var(--border))" },
  axis: { tick: { fontSize: 11 }, stroke: "hsl(var(--muted-foreground))" },
} as const;

function ChartTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-card/95 backdrop-blur border border-border rounded-xl px-4 py-3 text-xs shadow-xl shadow-black/20">
      <p className="font-semibold text-foreground mb-2">{label}</p>
      <div className="space-y-1">
        {payload.map((p: any) => (
          <p key={p.dataKey} className="flex items-center justify-between gap-4" style={{ color: p.color }}>
            <span>{p.name}</span>
            <span className="font-medium tabular-nums">{p.value}</span>
          </p>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Next-scan countdown
// ---------------------------------------------------------------------------
const INTRADAY_COOLDOWN_MS = 6 * 60 * 60 * 1000; // 6 hours in ms

function useNextScanCountdown(lastCollectedAt: string | null | undefined) {
  const [label, setLabel] = useState<string>("");

  useEffect(() => {
    if (!lastCollectedAt) {
      setLabel("");
      return;
    }

    function compute() {
      const last = new Date(lastCollectedAt!).getTime();
      const next = last + INTRADAY_COOLDOWN_MS;
      const diff = next - Date.now();

      if (diff <= 0) {
        setLabel("due now");
        return;
      }

      const totalSec = Math.floor(diff / 1000);
      const h = Math.floor(totalSec / 3600);
      const m = Math.floor((totalSec % 3600) / 60);
      const s = totalSec % 60;

      if (h > 0) setLabel(`${h}h ${m}m`);
      else if (m > 0) setLabel(`${m}m ${s}s`);
      else setLabel(`${s}s`);
    }

    compute();
    const id = setInterval(compute, 1000);
    return () => clearInterval(id);
  }, [lastCollectedAt]);

  return label;
}

// ---------------------------------------------------------------------------
// Severity helpers
// ---------------------------------------------------------------------------
const SEV_COLORS: Record<string, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high:     "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium:   "bg-yellow-500/15 text-yellow-400 border-yellow-500/30",
  low:      "bg-blue-500/15 text-blue-400 border-blue-500/30",
};

function SevBadge({ sev }: { sev: string }) {
  return (
    <Badge variant="outline" className={cn("text-xs capitalize font-medium", SEV_COLORS[sev] ?? "")}>
      {sev}
    </Badge>
  );
}

function fmtDate(iso: string | null) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

// ---------------------------------------------------------------------------
// Issue table
// ---------------------------------------------------------------------------
type SortKey = "severity" | "created_at" | "repo" | "package";
type SortDir = "asc" | "desc";
const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function IssueTable({ issues }: { issues: AnalyticsIssue[] }) {
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  function toggleSort(key: SortKey) {
    if (key === sortKey) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else { setSortKey(key); setSortDir("asc"); }
  }

  const sorted = [...issues].sort((a, b) => {
    let cmp = 0;
    if (sortKey === "severity") cmp = (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9);
    else if (sortKey === "created_at") cmp = (a.created_at ?? "").localeCompare(b.created_at ?? "");
    else if (sortKey === "repo") cmp = a.repo.localeCompare(b.repo);
    else if (sortKey === "package") cmp = (a.package ?? "").localeCompare(b.package ?? "");
    return sortDir === "asc" ? cmp : -cmp;
  });

  useEffect(() => {
    setPage(1);
  }, [issues, pageSize]);

  const total = sorted.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const clampedPage = Math.min(Math.max(1, page), totalPages);
  const startIdx = (clampedPage - 1) * pageSize;
  const endIdx = Math.min(startIdx + pageSize, total);
  const paginated = sorted.slice(startIdx, endIdx);

  function SortIcon({ k }: { k: SortKey }) {
    if (sortKey !== k) return <ChevronsUpDown className="w-3 h-3 opacity-40" />;
    return sortDir === "asc"
      ? <ChevronUp className="w-3 h-3" />
      : <ChevronDown className="w-3 h-3" />;
  }

  function Th({ label, k }: { label: string; k: SortKey }) {
    return (
      <th
        onClick={() => toggleSort(k)}
        className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground cursor-pointer select-none hover:text-foreground transition-colors"
      >
        <span className="flex items-center gap-1">
          {label}
          <SortIcon k={k} />
        </span>
      </th>
    );
  }

  if (!sorted.length) return (
    <p className="text-sm text-muted-foreground text-center py-8">No issues match the filter.</p>
  );

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-border">
            <Th label="Severity" k="severity" />
            <Th label="Repository" k="repo" />
            <Th label="Package" k="package" />
            <th className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground">Title</th>
            <th className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground">CVE</th>
            <Th label="Discovered" k="created_at" />
            <th className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground">Fix available</th>
          </tr>
        </thead>
        <tbody>
          {paginated.map((iss) => (
            <tr key={iss.id} className="border-b border-border/50 hover:bg-muted/30 transition-colors">
              <td className="px-4 py-3 whitespace-nowrap">
                <SevBadge sev={iss.severity} />
              </td>
              <td className="px-4 py-3 whitespace-nowrap">
                <a
                  href={`https://github.com/${iss.repo}/security/dependabot/${iss.alert_number ?? ""}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-1 text-primary hover:underline font-mono text-xs"
                >
                  {iss.repo}
                  <ExternalLink className="w-3 h-3 shrink-0" />
                </a>
              </td>
              <td className="px-4 py-3">
                <span className="font-mono text-xs">{iss.package || "—"}</span>
                {iss.vulnerable_version && (
                  <span className="ml-1 text-muted-foreground text-xs">@{iss.vulnerable_version}</span>
                )}
              </td>
              <td className="px-4 py-3 max-w-xs">
                <span className="line-clamp-2 text-xs text-foreground/80">{iss.title || "—"}</span>
              </td>
              <td className="px-4 py-3 whitespace-nowrap">
                {iss.cve_id ? (
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${iss.cve_id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs text-primary hover:underline font-mono"
                  >
                    {iss.cve_id}
                  </a>
                ) : <span className="text-muted-foreground text-xs">—</span>}
              </td>
              <td className="px-4 py-3 whitespace-nowrap text-xs text-muted-foreground">
                {fmtDate(iss.created_at)}
              </td>
              <td className="px-4 py-3 whitespace-nowrap">
                {iss.patched_version ? (
                  <span className="text-xs text-green-400 font-mono">→ {iss.patched_version}</span>
                ) : <span className="text-muted-foreground text-xs">—</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between px-4 py-3 text-xs text-muted-foreground">
        <div className="flex items-center gap-2">
          <span>
            Showing <span className="text-foreground font-medium">{startIdx + 1}</span>–
            <span className="text-foreground font-medium">{endIdx}</span> of{" "}
            <span className="text-foreground font-medium">{total}</span>
          </span>
          <span className="hidden sm:inline">•</span>
          <label className="flex items-center gap-1.5">
            <span>Per page</span>
            <select
              value={String(pageSize)}
              onChange={(e) => setPageSize(Number(e.target.value))}
              className="text-xs bg-background border border-border rounded-md px-2 py-1 text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
            >
              {[10, 25, 50, 100].map((n) => (
                <option key={n} value={String(n)}>{n}</option>
              ))}
            </select>
          </label>
        </div>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 px-2 text-xs"
            disabled={clampedPage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            Previous
          </Button>
          <span className="tabular-nums">Page {clampedPage} / {totalPages}</span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 px-2 text-xs"
            disabled={clampedPage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          >
            Next
          </Button>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Main page
// ---------------------------------------------------------------------------
export function Analytics() {
  // Only admins may force a collection run (the API refuses analytics viewers).
  const isAdmin = (useAuth().user?.role as string | undefined) === "admin";
  const [snapshots, setSnapshots] = useState<DailySnapshot[]>([]);
  const [status, setStatus] = useState<AnalyticsStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [collecting, setCollecting] = useState(false);
  const [selectedRange, setSelectedRange] = useState<number | null>(30);

  // Global org/repo filter (affects both charts and issue table)
  const [repoMeta, setRepoMeta] = useState<AnalyticsRepos>({ orgs: [], by_org: {} });
  const [orgFilter, setOrgFilter] = useState<string>("");
  const [globalRepoFilter, setGlobalRepoFilter] = useState<string>("");

  // Issue table severity filter (local to table only)
  const [allIssues, setAllIssues] = useState<AnalyticsIssue[]>([]);
  const [sevFilter, setSevFilter] = useState<string>("");
  const [loadingIssues, setLoadingIssues] = useState(false);

  // Top repos by date (for the bar chart with date filter; default today)
  const [topReposDate, setTopReposDate] = useState<string>(() => localISODate());
  const [topReposByDateData, setTopReposByDateData] = useState<TopReposByDateEntry[]>([]);
  const [topReposLoading, setTopReposLoading] = useState(false);
  const [topReposDatePickerOpen, setTopReposDatePickerOpen] = useState(false);

  // When org changes, reset repo selection
  const handleOrgChange = (org: string) => {
    setOrgFilter(org);
    setGlobalRepoFilter("");
  };

  // Repos available in the selected org (or all if no org selected)
  const availableRepos = orgFilter
    ? (repoMeta.by_org[orgFilter] ?? [])
    : Object.values(repoMeta.by_org).flat().sort();

  useEffect(() => {
    getAnalyticsRepos().then(setRepoMeta).catch(() => {});
  }, []);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const range = isoDateRangeEnding(selectedRange, topReposDate);
      const [chart, stat] = await Promise.all([
        getAnalyticsChart({
          from_date: range.from,
          to_date: range.to,
          org: globalRepoFilter ? undefined : (orgFilter || undefined),
          repo: globalRepoFilter || undefined,
        }),
        getAnalyticsStatus(),
      ]);
      setSnapshots(chart.snapshots);
      setStatus(stat);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load analytics");
    } finally {
      setLoading(false);
    }
  }, [selectedRange, orgFilter, globalRepoFilter, topReposDate]);

  useEffect(() => {
    let cancelled = false;
    setTopReposLoading(true);
    getTopReposByDate({
      date: topReposDate,
      org: orgFilter || undefined,
      repo: globalRepoFilter || undefined,
    })
      .then((list) => {
        if (!cancelled) setTopReposByDateData(list);
      })
      .catch((e) => {
        if (!cancelled) {
          toast.error(e instanceof Error ? e.message : "Failed to load top repos for date");
          setTopReposByDateData([]);
        }
      })
      .finally(() => {
        if (!cancelled) setTopReposLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [topReposDate, orgFilter, globalRepoFilter]);

  const loadIssues = useCallback(async () => {
    setLoadingIssues(true);
    try {
      const data = await getAnalyticsIssues({
        date: topReposDate,
        repo: globalRepoFilter || undefined,
        severity: sevFilter || undefined,
      });
      // If org filter is set but no specific repo, filter client-side
      const filtered = orgFilter && !globalRepoFilter
        ? { ...data, issues: data.issues.filter(i => i.repo.startsWith(`${orgFilter}/`)) }
        : data;
      setAllIssues(filtered.issues);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load issues");
    } finally {
      setLoadingIssues(false);
    }
  }, [topReposDate, globalRepoFilter, orgFilter, sevFilter]);

  useEffect(() => { loadData(); }, [loadData]);
  useEffect(() => { loadIssues(); }, [loadIssues]);

  // Poll while collection is in progress
  useEffect(() => {
    if (status?.collection_status !== "in_progress") return;
    const id = setInterval(async () => {
      try {
        const stat = await getAnalyticsStatus();
        setStatus(stat);
        if (stat.collection_status !== "in_progress") {
          clearInterval(id);
          loadData();
        }
      } catch { /* ignore */ }
    }, 3000);
    return () => clearInterval(id);
  }, [status?.collection_status, loadData]);

  const handleForceRescan = async () => {
    setCollecting(true);
    try {
      await triggerAnalyticsCollection(true);
      toast.success("Rescan started — data will update shortly");
      setStatus((s) => s ? { ...s, collection_status: "in_progress" } : s);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to start rescan");
    } finally {
      setCollecting(false);
    }
  };

  const hasData = snapshots.length > 0;
  const nextScanIn = useNextScanCountdown(status?.last_collected_at);

  // Top repos for the date-filtered bar chart (normalized for display: truncated repo label)
  const topReposChartData = useMemo(() => {
    return topReposByDateData.map((row) => ({
      ...row,
      repo: row.fullRepo.length > 36 ? row.fullRepo.slice(0, 33) + "…" : row.fullRepo,
    }));
  }, [topReposByDateData]);

  const summaryDay = useMemo(
    () => snapshots.find((s) => s.date === topReposDate) ?? null,
    [snapshots, topReposDate],
  );

  const asOfLabel = format(new Date(topReposDate + "T12:00:00"), "MMM d, yyyy");
  const isViewingToday = topReposDate === localISODate();

  // Top repos by open issue count (stacked by type) + severity for tooltip) — used only for non–date-filtered contexts
  const topReposByIssues = useMemo(() => {
    type Counts = {
      dependabot: number;
      secret_scanning: number;
      code_scanning: number;
      critical: number;
      high: number;
      medium: number;
      low: number;
    };
    const byRepo = new Map<string, Counts>();
    for (const i of allIssues) {
      const t = (i.type || "other").toLowerCase().replace(/-/g, "_");
      const sev = (i.severity || "low").toLowerCase();
      const key = i.repo;
      if (!byRepo.has(key)) {
        byRepo.set(key, {
          dependabot: 0, secret_scanning: 0, code_scanning: 0,
          critical: 0, high: 0, medium: 0, low: 0,
        });
      }
      const rec = byRepo.get(key)!;
      if (t === "dependabot") rec.dependabot++;
      else if (t === "secret_scanning") rec.secret_scanning++;
      else if (t === "code_scanning") rec.code_scanning++;
      else rec.dependabot++;
      if (sev === "critical") rec.critical++;
      else if (sev === "high") rec.high++;
      else if (sev === "medium") rec.medium++;
      else rec.low++;
    }
    return Array.from(byRepo.entries())
      .map(([repo, counts]) => ({
        repo: repo.length > 36 ? repo.slice(0, 33) + "…" : repo,
        fullRepo: repo,
        ...counts,
        total: counts.dependabot + counts.secret_scanning + counts.code_scanning,
      }))
      .filter((r) => r.total > 0)
      .sort((a, b) => b.total - a.total)
      .slice(0, 12);
  }, [allIssues]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between flex-wrap gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <BarChart2 className="w-6 h-6 text-primary" />
            Analytics
          </h1>
          <p className="text-muted-foreground mt-1">
            Historical security issue trends across all monitored repositories
          </p>
        </div>

        {/* Status + actions */}
        <div className="flex items-center gap-3 flex-wrap">
          {status && (
            <div className="flex flex-col items-end gap-1.5 text-xs text-muted-foreground">
              <div className="flex items-center gap-2 flex-wrap justify-end">
                {statusBadge(status.collection_status)}
                {status.last_collected_at && (
                  <span>Last run: {fmt(status.last_collected_at)}</span>
                )}
                {status.collection_status === "success" && (
                  <span>· {status.repos_collected} repos · {status.alerts_collected} alerts</span>
                )}
                {nextScanIn && status.collection_status !== "in_progress" && (
                  <span className="flex items-center gap-1 text-muted-foreground/70 border border-border/50 rounded-full px-2 py-0.5">
                    <Clock className="w-3 h-3" />
                    {nextScanIn === "due now" ? "scan due now" : `next scan in ${nextScanIn}`}
                  </span>
                )}
              </div>
              {status.collection_status === "in_progress" && (
                <div className="max-w-md text-right space-y-0.5">
                  {status.silent_scan_progress && (
                    <p className="text-foreground font-medium tabular-nums">
                      Scanning{" "}
                      <span className="text-primary">{status.silent_scan_progress.repo_full_name}</span>
                      {" "}— {status.silent_scan_progress.current}/{status.silent_scan_progress.total}
                    </p>
                  )}
                  {!status.silent_scan_progress && status.collection_phase === "aggregating" && (
                    <p className="text-foreground/90">Building daily snapshots…</p>
                  )}
                  {status.silent_scan_skipped && status.silent_scan_skip_reason === "org_scan_active" && (
                    <p className="text-amber-500/90">
                      Repo refresh skipped — organization scan is running
                    </p>
                  )}
                </div>
              )}
            </div>
          )}
          {isAdmin && !collecting && status?.collection_status !== "in_progress" && (
            <Button
              variant="outline"
              size="sm"
              onClick={handleForceRescan}
              title="Force an immediate rescan, bypassing the 6-hour cooldown"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Force rescan
            </Button>
          )}
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex flex-wrap items-center gap-3 p-3 rounded-lg border border-border bg-muted/20">
        {/* Date range */}
        <div className="flex items-center gap-1.5">
          <CalendarIcon className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
          <div className="flex gap-1">
            {DATE_RANGES.map((r) => (
              <button
                key={String(r.days)}
                onClick={() => setSelectedRange(r.days)}
                className={cn(
                  "px-2.5 py-1 rounded-full text-xs font-medium border transition-colors",
                  selectedRange === r.days
                    ? "bg-primary text-primary-foreground border-primary"
                    : "border-border text-muted-foreground hover:text-foreground hover:border-foreground/40",
                )}
              >
                {r.label}
              </button>
            ))}
          </div>
        </div>

        <div className="w-px h-5 bg-border shrink-0" />

        {/* Org filter */}
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-muted-foreground shrink-0">Org</span>
          <select
            value={orgFilter}
            onChange={(e) => handleOrgChange(e.target.value)}
            className="text-xs bg-background border border-border rounded-md px-2.5 py-1.5 text-foreground focus:outline-none focus:ring-1 focus:ring-primary min-w-[120px]"
          >
            <option value="">All orgs</option>
            {repoMeta.orgs.map((o) => (
              <option key={o} value={o}>{o}</option>
            ))}
          </select>
        </div>

        {/* Repo filter */}
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-muted-foreground shrink-0">Repo</span>
          <select
            value={globalRepoFilter}
            onChange={(e) => setGlobalRepoFilter(e.target.value)}
            className="text-xs bg-background border border-border rounded-md px-2.5 py-1.5 text-foreground focus:outline-none focus:ring-1 focus:ring-primary min-w-[180px]"
          >
            <option value="">
              {orgFilter ? `All in ${orgFilter}` : "All repos"}
            </option>
            {availableRepos.map((r) => (
              <option key={r} value={r}>
                {orgFilter ? r.split("/")[1] : r}
              </option>
            ))}
          </select>
        </div>

        {(orgFilter || globalRepoFilter) && (
          <button
            onClick={() => { handleOrgChange(""); }}
            className="text-xs text-muted-foreground hover:text-foreground underline ml-auto"
          >
            Clear
          </button>
        )}
      </div>

      {/* Empty / loading state */}
      {loading ? (
        <div className="flex items-center justify-center py-24">
          <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
        </div>
      ) : !hasData ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-20 gap-3">
            <Loader2 className="w-8 h-8 animate-spin text-muted-foreground opacity-50" />
            <div className="text-center">
              <p className="font-semibold text-foreground">Collecting analytics data…</p>
              <p className="text-sm text-muted-foreground mt-1">
                The server is pulling historical Dependabot alerts from 1 Feb 2026.
                This only happens once — refresh in a moment.
              </p>
            </div>
          </CardContent>
        </Card>
      ) : (
        <>
          {/* ── Chart 1: Outstanding issues ─────────────────────────── */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Outstanding Security Issues Over Time</CardTitle>
              <p className="text-xs text-muted-foreground">
                Count of issues that were open (created but not yet resolved) on each day
              </p>
            </CardHeader>
            <CardContent>
              <ResponsiveContainer width="100%" height={300}>
                <AreaChart data={snapshots} margin={{ top: 8, right: 20, bottom: 8, left: 8 }}>
                  <defs>
                    <linearGradient id="gradCritical" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART.palette.critical} stopOpacity={0.35} />
                      <stop offset="95%" stopColor={CHART.palette.critical} stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gradHigh" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART.palette.high} stopOpacity={0.35} />
                      <stop offset="95%" stopColor={CHART.palette.high} stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gradMedium" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART.palette.medium} stopOpacity={0.35} />
                      <stop offset="95%" stopColor={CHART.palette.medium} stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gradLow" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={CHART.palette.low} stopOpacity={0.25} />
                      <stop offset="95%" stopColor={CHART.palette.low} stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid {...CHART.grid} />
                  <XAxis
                    dataKey="date"
                    {...CHART.axis}
                    tickFormatter={(v) => {
                      const d = new Date(v);
                      return `${d.toLocaleString("default", { month: "short" })} ${d.getDate()}`;
                    }}
                  />
                  <YAxis {...CHART.axis} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip />} />
                  <Legend wrapperStyle={{ fontSize: 11 }} iconSize={10} iconType="circle" />
                  <Area type="monotone" dataKey="critical" name="Critical" stroke={CHART.palette.critical} fill="url(#gradCritical)" strokeWidth={2} dot={false} />
                  <Area type="monotone" dataKey="high" name="High" stroke={CHART.palette.high} fill="url(#gradHigh)" strokeWidth={2} dot={false} />
                  <Area type="monotone" dataKey="medium" name="Medium" stroke={CHART.palette.medium} fill="url(#gradMedium)" strokeWidth={2} dot={false} />
                  <Area type="monotone" dataKey="low" name="Low" stroke={CHART.palette.low} fill="url(#gradLow)" strokeWidth={2} dot={false} />
                </AreaChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          {/* ── Chart 2: Top repos with open issues (by type) ──────── */}
          <Card>
            <CardHeader className="pb-2">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="text-base">Top Repositories by Open Issues</CardTitle>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Repositories with the most open security alerts, by type (Dependabot, Secret scanning, Code scanning).
                    The date also drives the summary totals and issue list below.
                  </p>
                </div>
                <Popover open={topReposDatePickerOpen} onOpenChange={setTopReposDatePickerOpen}>
                  <PopoverTrigger asChild>
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-w-[140px] justify-start text-left font-normal"
                    >
                      <CalendarIcon className="mr-2 h-3.5 w-3.5" />
                      {format(new Date(topReposDate + "T12:00:00"), "MMM d, yyyy")}
                    </Button>
                  </PopoverTrigger>
                  <PopoverContent className="w-auto p-0 overflow-hidden" align="end">
                    {/* label caption: dropdown mode conflicts with shared Calendar nav/dropdown CSS */}
                    <Calendar
                      key={topReposDate}
                      mode="single"
                      captionLayout="label"
                      defaultMonth={new Date(topReposDate + "T12:00:00")}
                      selected={new Date(topReposDate + "T12:00:00")}
                      onSelect={(d) => {
                        if (d) {
                          setTopReposDate(format(d, "yyyy-MM-dd"));
                          setTopReposDatePickerOpen(false);
                        }
                      }}
                      initialFocus
                      disabled={(d) => d > new Date()}
                    />
                  </PopoverContent>
                </Popover>
              </div>
            </CardHeader>
            <CardContent>
              {topReposLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : topReposChartData.length === 0 ? (
                <p className="text-sm text-muted-foreground py-8 text-center">No open issues for this date in monitored repositories.</p>
              ) : (
                <ResponsiveContainer width="100%" height={Math.max(300, topReposChartData.length * 36)}>
                  <BarChart
                    data={topReposChartData}
                    layout="vertical"
                    margin={{ top: 8, right: 52, bottom: 8, left: 8 }}
                    barCategoryGap="12%"
                    barGap={0}
                  >
                    <CartesianGrid {...CHART.grid} horizontal={false} />
                    <XAxis type="number" {...CHART.axis} allowDecimals={false} />
                    <YAxis
                      type="category"
                      dataKey="repo"
                      width={180}
                      tick={{ fontSize: 11 }}
                      stroke="hsl(var(--muted-foreground))"
                      tickLine={false}
                    />
                    <Tooltip
                      content={({ active, payload }) => {
                        if (!active || !payload?.length) return null;
                        const row = payload[0]?.payload as (typeof topReposChartData)[0];
                        if (!row) return null;
                        const sevCounts = [
                          { key: "critical", label: "Critical", color: CHART.palette.critical, count: row.critical },
                          { key: "high", label: "High", color: CHART.palette.high, count: row.high },
                          { key: "medium", label: "Medium", color: CHART.palette.medium, count: row.medium },
                          { key: "low", label: "Low", color: CHART.palette.low, count: row.low },
                        ].filter((s) => s.count > 0);
                        return (
                          <div className="bg-card/95 backdrop-blur border border-border rounded-xl px-4 py-3 text-xs shadow-xl shadow-black/20 min-w-[200px]">
                            <p className="font-semibold text-foreground mb-2 break-all">{row.fullRepo}</p>
                            <div className="space-y-1.5">
                              <p className="flex justify-between gap-4 text-muted-foreground">
                                <span>Total</span>
                                <span className="font-semibold text-foreground tabular-nums">{row.total}</span>
                              </p>
                              {row.dependabot > 0 && (
                                <p className="flex justify-between gap-4" style={{ color: CHART.palette.dependabot }}>
                                  <span>Dependabot</span>
                                  <span className="font-medium tabular-nums">{row.dependabot}</span>
                                </p>
                              )}
                              {row.secret_scanning > 0 && (
                                <p className="flex justify-between gap-4" style={{ color: CHART.palette.secret_scanning }}>
                                  <span>Secret scanning</span>
                                  <span className="font-medium tabular-nums">{row.secret_scanning}</span>
                                </p>
                              )}
                              {row.code_scanning > 0 && (
                                <p className="flex justify-between gap-4" style={{ color: CHART.palette.code_scanning }}>
                                  <span>Code scanning</span>
                                  <span className="font-medium tabular-nums">{row.code_scanning}</span>
                                </p>
                              )}
                            </div>
                            {sevCounts.length > 0 && (
                              <>
                                <p className="text-muted-foreground font-medium mt-2 mb-1 pt-2 border-t border-border">By severity</p>
                                <div className="space-y-1">
                                  {sevCounts.map((s) => (
                                    <p key={s.key} className="flex justify-between gap-4" style={{ color: s.color }}>
                                      <span>{s.label}</span>
                                      <span className="font-medium tabular-nums">{s.count}</span>
                                    </p>
                                  ))}
                                </div>
                              </>
                            )}
                          </div>
                        );
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} iconSize={10} iconType="circle" />
                    <Bar dataKey="dependabot" name="Dependabot" stackId="a" fill={CHART.palette.dependabot} radius={[0, 0, 0, 0]} />
                    <Bar dataKey="secret_scanning" name="Secret scanning" stackId="a" fill={CHART.palette.secret_scanning} radius={[0, 0, 0, 0]} />
                    <Bar dataKey="code_scanning" name="Code scanning" stackId="a" fill={CHART.palette.code_scanning} radius={[0, 4, 4, 0]}>
                      <LabelList dataKey="total" position="right" className="fill-muted-foreground" style={{ fontSize: 10 }} />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              )}
            </CardContent>
          </Card>

          {/* ── Summary row (same calendar day as Top repos date picker) ── */}
          {summaryDay ? (
            <div>
              <p className="text-xs text-muted-foreground mb-2">
                Outstanding totals as of <span className="text-foreground font-medium">{asOfLabel}</span>
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                {[
                  { label: "Total open", value: summaryDay.issue_count, color: "text-foreground" },
                  { label: "Critical", value: summaryDay.critical, color: "text-red-500" },
                  { label: "High", value: summaryDay.high, color: "text-orange-500" },
                  { label: "Medium", value: summaryDay.medium, color: "text-yellow-500" },
                  { label: "Low", value: summaryDay.low, color: "text-blue-500" },
                ].map((s) => (
                  <Card key={s.label} className="text-center">
                    <CardContent className="py-4">
                      <p className={cn("text-3xl font-bold", s.color)}>{s.value}</p>
                      <p className="text-xs text-muted-foreground mt-1">{s.label}</p>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </div>
          ) : (
            !loading && (
              <p className="text-sm text-muted-foreground text-center py-2 border border-dashed border-border rounded-lg">
                No stored snapshot for {asOfLabel}. Choose a day in range or run analytics collection.
              </p>
            )
          )}

          {/* ── Outstanding issues list ────────────────────────────── */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-start justify-between flex-wrap gap-3">
                <div>
                  <CardTitle className="text-base">Outstanding Issues</CardTitle>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {isViewingToday
                      ? "All currently open security alerts across monitored repositories"
                      : `Alerts that were outstanding on ${asOfLabel} (from daily snapshots; details filled when the issue still exists in the store)`}
                  </p>
                </div>
                {loadingIssues && <Loader2 className="w-4 h-4 animate-spin text-muted-foreground mt-1" />}
              </div>

              {/* Severity filter */}
              <div className="flex flex-wrap items-center gap-2 mt-2">
                <span className="text-xs text-muted-foreground">Severity</span>
                {["", "critical", "high", "medium", "low"].map((s) => (
                  <button
                    key={s || "all"}
                    onClick={() => setSevFilter(s)}
                    className={cn(
                      "px-2.5 py-0.5 rounded-full text-xs font-medium border transition-colors",
                      sevFilter === s
                        ? "bg-primary text-primary-foreground border-primary"
                        : "border-border text-muted-foreground hover:text-foreground hover:border-foreground/40",
                    )}
                  >
                    {s ? s.charAt(0).toUpperCase() + s.slice(1) : "All"}
                  </button>
                ))}
                <span className="ml-auto text-xs text-muted-foreground">{allIssues.length} issue{allIssues.length !== 1 ? "s" : ""}</span>
              </div>
            </CardHeader>
            <CardContent className="pt-0 px-0">
              <IssueTable issues={allIssues} />
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
