import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ShieldAlert,
  Filter,
  Loader2,
  ChevronLeft,
  ChevronRight,
  X,
} from "lucide-react";
import type {
  SecurityIssue,
  Severity,
  IssueType,
  IssueStatus,
  Repository,
} from "@/src/lib/types";
import {
  getIssues,
  getSubscribedRepos,
  getIssue,
  dismissIssue,
  type IssueFilters,
} from "@/src/lib/api";
import { toast } from "sonner";
import { IssueCard } from "@/src/components/IssueCard";
import { IssueDetails } from "@/src/components/IssueDetails";
import { cn } from "@/src/lib/utils";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Progress } from "@/components/ui/progress";

/** Delay between GitHub dismiss calls to reduce rate-limit risk (ms). */
const BULK_DISMISS_GITHUB_INTERVAL_MS = 1500;
/** Small pause between local issue list pages (ms). */
const BULK_DISMISS_LIST_PAGE_INTERVAL_MS = 120;
/** Progress UI updates at most this often while dismissing (ms). */
const BULK_DISMISS_PROGRESS_UI_MS = 400;
/** Max characters shown for the issue title while bulk dismissing. */
const BULK_DISMISS_TITLE_MAX_CHARS = 72;

const SEVERITY_OPTIONS: { value: Severity; label: string }[] = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];
const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 20;
const SEVERITY_ALL: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
];

function truncateForDisplay(text: string, maxChars: number): string {
  const t = text.trim();
  if (t.length <= maxChars) return t;
  return `${t.slice(0, Math.max(0, maxChars - 1))}…`;
}

function dismissReasonForIssueType(type: IssueType): string {
  if (type === "dependabot") return "tolerable_risk";
  if (type === "secret_scanning") return "wont_fix";
  return "wont_fix";
}

const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export function Issues() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [issues, setIssues] = useState<SecurityIssue[]>([]);
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [openIssueId, setOpenIssueId] = useState<string | null>(null);
  const [openIssue, setOpenIssue] = useState<SecurityIssue | null>(null);
  const [loadingIssue, setLoadingIssue] = useState(false);
  const blockSheetForNestedDialogRef = useRef(false);

  // Read filters from URL params
  const getFiltersFromUrl = useCallback((): IssueFilters => {
    const sevParam = searchParams.get("sev");
    const legacySev = searchParams.get("severity");
    let severities: Severity[] = [];
    if (sevParam) {
      severities = sevParam
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter((s): s is Severity => SEVERITY_ALL.includes(s as Severity));
    } else if (legacySev && SEVERITY_ALL.includes(legacySev as Severity)) {
      severities = [legacySev as Severity];
    }
    const perRaw = parseInt(searchParams.get("per") || String(DEFAULT_PAGE_SIZE), 10);
    const page_size = PAGE_SIZE_OPTIONS.includes(
      perRaw as (typeof PAGE_SIZE_OPTIONS)[number],
    )
      ? perRaw
      : DEFAULT_PAGE_SIZE;
    return {
      organization: searchParams.get("org") || undefined,
      repository: searchParams.get("repository") || undefined,
      severities: severities.length > 0 ? severities : undefined,
      issue_type: (searchParams.get("type") as IssueType) || undefined,
      status: (searchParams.get("status") as IssueStatus) || undefined,
      q: searchParams.get("q")?.trim() || undefined,
      page_size,
    };
  }, [searchParams]);

  const [filters, setFilters] = useState<IssueFilters>(getFiltersFromUrl);
  const page = parseInt(searchParams.get("page") || "1", 10);

  const lowOpenScopeFilters = useMemo(
    (): IssueFilters => ({
      organization: filters.organization,
      repository: filters.repository,
      issue_type: filters.issue_type,
      severity: "low",
      status: "open",
      page: 1,
      page_size: 1,
    }),
    [filters.organization, filters.repository, filters.issue_type],
  );

  const bulkListFilters = useMemo(
    (): IssueFilters => ({
      organization: filters.organization,
      repository: filters.repository,
      issue_type: filters.issue_type,
      severity: "low",
      status: "open",
      page_size: 100,
    }),
    [filters.organization, filters.repository, filters.issue_type],
  );

  const [lowOpenTotal, setLowOpenTotal] = useState(0);
  const [lowOpenTotalLoading, setLowOpenTotalLoading] = useState(true);
  const bulkDismissCancelledRef = useRef(false);
  const bulkDismissLockRef = useRef(false);
  const inFlightDismissAbortRef = useRef<AbortController | null>(null);
  const [bulkDismissPhase, setBulkDismissPhase] = useState<
    "idle" | "collecting" | "dismissing"
  >("idle");
  const [bulkDismissProgress, setBulkDismissProgress] = useState({
    total: 0,
    processed: 0,
    succeeded: 0,
    failed: 0,
    currentRepositoryName: null as string | null,
    currentIssueTitle: null as string | null,
    currentIssueTitleFull: null as string | null,
  });

  const [qDraft, setQDraft] = useState(() => searchParams.get("q") || "");
  const qDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const orgOptions = useMemo(() => {
    const s = new Set(
      repos.map((r) => (r.owner || "").trim()).filter(Boolean),
    );
    return Array.from(s).sort((a, b) =>
      a.toLowerCase().localeCompare(b.toLowerCase()),
    );
  }, [repos]);

  // Check if any filters are active
  const hasActiveFilters = !!(
    filters.organization ||
    filters.repository ||
    (filters.severities && filters.severities.length > 0) ||
    (filters.q && filters.q.length > 0) ||
    filters.issue_type ||
    filters.status ||
    (filters.page_size && filters.page_size !== DEFAULT_PAGE_SIZE)
  );
  const [showFilters, setShowFilters] = useState(hasActiveFilters);

  // Sync filters with URL params on mount and URL change
  useEffect(() => {
    const urlFilters = getFiltersFromUrl();
    setFilters(urlFilters);
    // Auto-show filters panel if URL has filters
    if (
      urlFilters.organization ||
      urlFilters.repository ||
      (urlFilters.severities && urlFilters.severities.length > 0) ||
      (urlFilters.q && urlFilters.q.length > 0) ||
      urlFilters.issue_type ||
      urlFilters.status ||
      (urlFilters.page_size && urlFilters.page_size !== DEFAULT_PAGE_SIZE)
    ) {
      setShowFilters(true);
    }
    setQDraft(urlFilters.q || "");
  }, [searchParams, getFiltersFromUrl]);

  // Debounce search `q` → URL
  useEffect(() => {
    if (qDebounceRef.current) clearTimeout(qDebounceRef.current);
    qDebounceRef.current = setTimeout(() => {
      setSearchParams((prev) => {
        const p = new URLSearchParams(prev);
        const want = qDraft.trim();
        if (want === (p.get("q") || "").trim()) return p;
        if (want) p.set("q", want);
        else p.delete("q");
        p.delete("page");
        return p;
      });
    }, 400);
    return () => {
      if (qDebounceRef.current) clearTimeout(qDebounceRef.current);
    };
  }, [qDraft, setSearchParams]);

  const fetchIssues = async () => {
    setLoading(true);
    try {
      const data = await getIssues({ ...filters, page });
      setIssues(data.items);
      setTotal(data.total);
      setTotalPages(data.total_pages);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load issues");
    } finally {
      setLoading(false);
    }
  };

  const fetchRepos = async () => {
    try {
      const data = await getSubscribedRepos();
      setRepos(data);
    } catch (err) {
      // Ignore
    }
  };

  const finishBulkDismissUi = async () => {
    bulkDismissLockRef.current = false;
    setBulkDismissPhase("idle");
    setBulkDismissProgress({
      total: 0,
      processed: 0,
      succeeded: 0,
      failed: 0,
      currentRepositoryName: null,
      currentIssueTitle: null,
      currentIssueTitleFull: null,
    });
    fetchIssues();
    try {
      const c = await getIssues(lowOpenScopeFilters);
      setLowOpenTotal(c.total);
    } catch {
      setLowOpenTotal(0);
    }
  };

  const handleCancelBulkDismiss = () => {
    bulkDismissCancelledRef.current = true;
    inFlightDismissAbortRef.current?.abort();
    toast.message("Bulk dismiss cancelled");
  };

  const handleBulkDismissLow = async () => {
    if (bulkDismissLockRef.current || lowOpenTotal < 1) return;
    bulkDismissLockRef.current = true;
    bulkDismissCancelledRef.current = false;
    setBulkDismissPhase("collecting");
    setBulkDismissProgress({
      total: 0,
      processed: 0,
      succeeded: 0,
      failed: 0,
      currentRepositoryName: null,
      currentIssueTitle: null,
      currentIssueTitleFull: null,
    });

    try {
      const issuesToDismiss: SecurityIssue[] = [];
      let page = 1;
      while (true) {
        if (bulkDismissCancelledRef.current) {
          await finishBulkDismissUi();
          return;
        }
        const data = await getIssues({ ...bulkListFilters, page });
        for (const item of data.items) {
          if (item.severity === "low" && item.status === "open") {
            issuesToDismiss.push(item);
          }
        }
        if (page >= data.total_pages) break;
        page += 1;
        await delay(BULK_DISMISS_LIST_PAGE_INTERVAL_MS);
      }

      if (bulkDismissCancelledRef.current) {
        await finishBulkDismissUi();
        return;
      }

      const total = issuesToDismiss.length;
      if (total === 0) {
        toast.info("No open low severity issues to dismiss.");
        await finishBulkDismissUi();
        return;
      }

      setBulkDismissPhase("dismissing");
      setBulkDismissProgress({
        total,
        processed: 0,
        succeeded: 0,
        failed: 0,
        currentRepositoryName: null,
        currentIssueTitle: null,
        currentIssueTitleFull: null,
      });

      let succeeded = 0;
      let failed = 0;
      let lastUiReport = 0;

      for (let i = 0; i < issuesToDismiss.length; i += 1) {
        if (bulkDismissCancelledRef.current) {
          break;
        }

        const issue = issuesToDismiss[i];

        setBulkDismissProgress((prev) => ({
          ...prev,
          total,
          currentRepositoryName: issue.repository_name,
          currentIssueTitle: truncateForDisplay(
            issue.title,
            BULK_DISMISS_TITLE_MAX_CHARS,
          ),
          currentIssueTitleFull: issue.title,
        }));

        if (issue.severity !== "low") {
          failed += 1;
          const processed = i + 1;
          const now = Date.now();
          if (
            now - lastUiReport >= BULK_DISMISS_PROGRESS_UI_MS ||
            processed === total
          ) {
            lastUiReport = now;
            setBulkDismissProgress((prev) => ({
              ...prev,
              total,
              processed,
              succeeded,
              failed,
            }));
          }
          continue;
        }

        const controller = new AbortController();
        inFlightDismissAbortRef.current = controller;
        try {
          const res = await dismissIssue(
            issue.id,
            dismissReasonForIssueType(issue.type),
            undefined,
            controller.signal,
          );
          if (res.success) succeeded += 1;
          else failed += 1;
        } catch (e: unknown) {
          const aborted =
            (typeof DOMException !== "undefined" &&
              e instanceof DOMException &&
              e.name === "AbortError") ||
            (e instanceof Error && e.name === "AbortError");
          if (aborted) {
            break;
          }
          failed += 1;
        } finally {
          inFlightDismissAbortRef.current = null;
        }

        const processed = i + 1;
        const now = Date.now();
        if (
          now - lastUiReport >= BULK_DISMISS_PROGRESS_UI_MS ||
          processed === total
        ) {
          lastUiReport = now;
          setBulkDismissProgress((prev) => ({
            ...prev,
            total,
            processed,
            succeeded,
            failed,
          }));
        }

        if (
          i < issuesToDismiss.length - 1 &&
          !bulkDismissCancelledRef.current
        ) {
          await delay(BULK_DISMISS_GITHUB_INTERVAL_MS);
        }
      }

      await finishBulkDismissUi();

      if (!bulkDismissCancelledRef.current) {
        toast.success(
          `Finished: ${succeeded} dismissed${failed ? `, ${failed} failed` : ""}.`,
        );
      }
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : "Bulk dismiss failed unexpectedly",
      );
      await finishBulkDismissUi();
    }
  };

  useEffect(() => {
    fetchRepos();
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLowOpenTotalLoading(true);
    (async () => {
      try {
        const data = await getIssues(lowOpenScopeFilters);
        if (!cancelled) setLowOpenTotal(data.total);
      } catch {
        if (!cancelled) setLowOpenTotal(0);
      } finally {
        if (!cancelled) setLowOpenTotalLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [lowOpenScopeFilters]);

  useEffect(() => {
    fetchIssues();
  }, [filters, page]);

  // Handle ?open=[issue_id] URL parameter
  useEffect(() => {
    const openParam = searchParams.get("open");
    if (openParam) {
      setOpenIssueId(openParam);
      // Check if issue is in current page
      const issueInPage = issues.find((i) => i.id === openParam);
      if (issueInPage) {
        setOpenIssue(issueInPage);
      } else {
        // Fetch the issue if not on current page
        setLoadingIssue(true);
        getIssue(openParam)
          .then((issue) => {
            setOpenIssue(issue);
          })
          .catch((err) => {
            toast.error(
              err instanceof Error ? err.message : "Failed to load issue",
            );
            // Remove invalid open param
            const newParams = new URLSearchParams(searchParams);
            newParams.delete("open");
            setSearchParams(newParams);
            setOpenIssueId(null);
          })
          .finally(() => {
            setLoadingIssue(false);
          });
      }
    } else {
      setOpenIssueId(null);
      setOpenIssue(null);
    }
    // Only depend on searchParams, not issues - prevents refetch when drawer closes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, setSearchParams]);

  const handleOpenIssue = (issueId: string) => {
    const newParams = new URLSearchParams(searchParams);
    newParams.set("open", issueId);
    setSearchParams(newParams);
  };

  const handleCloseIssue = () => {
    const newParams = new URLSearchParams(searchParams);
    newParams.delete("open");
    setSearchParams(newParams);
  };

  // Update URL when filters change (repository / type / status)
  const updateFilter = (key: keyof IssueFilters, value: string | undefined) => {
    if (key === "severities" || key === "q" || key === "page_size") return;
    setSearchParams((prev) => {
      const newParams = new URLSearchParams(prev);
      const paramMap: Record<string, string> = {
        organization: "org",
        repository: "repository",
        issue_type: "type",
        status: "status",
      };
      const paramKey = paramMap[key] || key;
      if (value) {
        newParams.set(paramKey, value);
      } else {
        newParams.delete(paramKey);
      }
      if (key === "organization" && value) {
        const repo = newParams.get("repository");
        if (repo && !repo.toLowerCase().startsWith(`${value.toLowerCase()}/`)) {
          newParams.delete("repository");
        }
      }
      newParams.delete("page");
      return newParams;
    });
  };

  const setPageSizeInUrl = (n: (typeof PAGE_SIZE_OPTIONS)[number]) => {
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      if (n === DEFAULT_PAGE_SIZE) p.delete("per");
      else p.set("per", String(n));
      p.delete("page");
      return p;
    });
  };

  const toggleSeverity = (s: Severity) => {
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      p.delete("severity");
      p.delete("page");
      const raw = p.get("sev");
      const cur: Severity[] = raw
        ? raw
            .split(",")
            .map((x) => x.trim().toLowerCase())
            .filter((x): x is Severity => SEVERITY_ALL.includes(x as Severity))
        : [];
      let next: Severity[];
      if (cur.length === 0) {
        next = [s];
      } else if (cur.includes(s)) {
        next = cur.filter((x) => x !== s);
      } else {
        next = [...cur, s].sort(
          (a, b) => SEVERITY_ALL.indexOf(a) - SEVERITY_ALL.indexOf(b),
        );
      }
      if (next.length === 0) p.delete("sev");
      else p.set("sev", next.join(","));
      return p;
    });
  };

  const clearFilterKey = (key: string) => {
    if (key === "q") setQDraft("");
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      p.delete("page");
      if (key === "severities" || key === "severity") {
        p.delete("sev");
        p.delete("severity");
        return p;
      }
      if (key === "q") {
        p.delete("q");
        return p;
      }
      if (key === "page_size") {
        p.delete("per");
        return p;
      }
      if (key === "organization") {
        p.delete("org");
        return p;
      }
      if (key === "repository") p.delete("repository");
      if (key === "issue_type") p.delete("type");
      if (key === "status") p.delete("status");
      return p;
    });
  };

  const setPage = (newPage: number) => {
    const newParams = new URLSearchParams(searchParams);
    if (newPage === 1) {
      newParams.delete("page");
    } else {
      newParams.set("page", newPage.toString());
    }
    setSearchParams(newParams);
  };

  const clearAllFilters = () => {
    setQDraft("");
    const o = searchParams.get("open");
    const p = new URLSearchParams();
    if (o) p.set("open", o);
    setSearchParams(p);
  };

  // Get active filter badges
  const getActiveFilterBadges = () => {
    const badges: { key: string; label: string; value: string }[] = [];
    if (filters.organization) {
      badges.push({
        key: "organization",
        label: "Org",
        value: filters.organization,
      });
    }
    if (filters.repository) {
      badges.push({
        key: "repository",
        label: "Repo",
        value: filters.repository,
      });
    }
    if (filters.severities && filters.severities.length > 0) {
      badges.push({
        key: "severities",
        label: "Severity",
        value: filters.severities.join(", "),
      });
    }
    if (filters.q) {
      badges.push({
        key: "q",
        label: "Search",
        value: truncateForDisplay(filters.q, 40),
      });
    }
    if (filters.page_size && filters.page_size !== DEFAULT_PAGE_SIZE) {
      badges.push({
        key: "page_size",
        label: "Per page",
        value: String(filters.page_size),
      });
    }
    if (filters.issue_type) {
      const typeLabels: Record<string, string> = {
        dependabot: "Dependency",
        secret_scanning: "Secret",
        code_scanning: "Code",
      };
      badges.push({
        key: "issue_type",
        label: "Type",
        value: typeLabels[filters.issue_type] || filters.issue_type,
      });
    }
    if (filters.status) {
      badges.push({ key: "status", label: "Status", value: filters.status });
    }
    return badges;
  };

  const activeFilters = getActiveFilterBadges();

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground">
            Security Issues
          </h1>
          <p className="text-muted-foreground">
            {total} issue{total !== 1 ? "s" : ""} found
          </p>
        </div>
        <div className="flex items-center gap-2">
          {hasActiveFilters && (
            <Button
              onClick={clearAllFilters}
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
            >
              <X className="w-4 h-4" />
              Clear filters
            </Button>
          )}
          <Button
            onClick={() => setShowFilters(!showFilters)}
            variant={showFilters ? "brand" : "outline"}
          >
            <Filter className="w-4 h-4" />
            Filters
            {activeFilters.length > 0 && (
              <span
                className={cn(
                  "ml-1.5 px-1.5 py-0.5 text-xs font-medium rounded-full min-w-[1.25rem] text-center",
                  showFilters
                    ? "bg-white/20 text-white"
                    : "bg-primary text-primary-foreground",
                )}
              >
                {activeFilters.length}
              </span>
            )}
          </Button>
        </div>
      </div>

      {/* Active Filter Badges */}
      {activeFilters.length > 0 && !showFilters && (
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm text-muted-foreground">Filtered by:</span>
          {activeFilters.map((filter) => (
            <Badge
              key={filter.key}
              variant="outline"
              className="gap-1.5 cursor-pointer hover:bg-destructive/10 hover:border-destructive/50 border-border bg-surface-primary text-foreground px-2.5 py-1"
              onClick={() => clearFilterKey(filter.key)}
            >
              <span className="text-xs font-medium">
                {filter.label}: {filter.value}
              </span>
              <X className="w-3 h-3 hover:text-destructive" />
            </Badge>
          ))}
        </div>
      )}

      {/* Filters */}
      {showFilters && (
        <Card>
          <CardContent className="pt-6 space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label
                  className="text-sm text-muted-foreground mb-1 block"
                  htmlFor="issues-search"
                >
                  Search
                </label>
                <Input
                  id="issues-search"
                  type="search"
                  placeholder="Title, CVE, package, file path, repository…"
                  value={qDraft}
                  onChange={(e) => setQDraft(e.target.value)}
                  className="w-full"
                />
                <p className="text-xs text-muted-foreground mt-1.5">
                  Matches open issues the server has already loaded for your
                  repos (not full-text GitHub search).
                </p>
              </div>
              <div>
                <label className="text-sm text-muted-foreground mb-1 block">
                  Per page
                </label>
                <Select
                  value={String(
                    filters.page_size ?? DEFAULT_PAGE_SIZE,
                  )}
                  onValueChange={(v) =>
                    setPageSizeInUrl(
                      parseInt(v, 10) as (typeof PAGE_SIZE_OPTIONS)[number],
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {PAGE_SIZE_OPTIONS.map((n) => (
                      <SelectItem key={n} value={String(n)}>
                        {n} per page
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
              {/* Organization */}
              <div>
                <label className="text-sm text-muted-foreground mb-1 block">
                  Organization
                </label>
                <Select
                  value={filters.organization || "all"}
                  onValueChange={(value) =>
                    updateFilter(
                      "organization",
                      value === "all" ? undefined : value,
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue placeholder="All organizations" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All organizations</SelectItem>
                    {orgOptions.map((org) => (
                      <SelectItem key={org} value={org}>
                        {org}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              {/* Repository */}
              <div>
                <label className="text-sm text-muted-foreground mb-1 block">
                  Repository
                </label>
                <Select
                  value={filters.repository || "all"}
                  onValueChange={(value) =>
                    updateFilter(
                      "repository",
                      value === "all" ? undefined : value,
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue placeholder="All repositories" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All repositories</SelectItem>
                    {(filters.organization
                      ? repos.filter(
                          (r) => r.owner === filters.organization,
                        )
                      : repos
                    ).map((repo) => (
                      <SelectItem key={repo.id} value={repo.full_name}>
                        {repo.full_name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              {/* Type */}
              <div>
                <label className="text-sm text-muted-foreground mb-1 block">
                  Type
                </label>
                <Select
                  value={filters.issue_type || "all"}
                  onValueChange={(value) =>
                    updateFilter(
                      "issue_type",
                      value === "all" ? undefined : (value as IssueType),
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue placeholder="All types" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All types</SelectItem>
                    <SelectItem value="dependabot">Dependency</SelectItem>
                    <SelectItem value="secret_scanning">Secret</SelectItem>
                    <SelectItem value="code_scanning">Code</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {/* Status */}
              <div>
                <label className="text-sm text-muted-foreground mb-1 block">
                  Status
                </label>
                <Select
                  value={filters.status || "all"}
                  onValueChange={(value) =>
                    updateFilter(
                      "status",
                      value === "all" ? undefined : (value as IssueStatus),
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue placeholder="All statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All statuses</SelectItem>
                    <SelectItem value="open">Open</SelectItem>
                    <SelectItem value="in_progress">In Progress</SelectItem>
                    <SelectItem value="fixed">Fixed</SelectItem>
                    <SelectItem value="dismissed">Dismissed</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div>
              <span className="text-sm text-muted-foreground block mb-2">
                Severities
              </span>
              <p className="text-xs text-muted-foreground mb-2">
                None selected: include all severities. Select one or more to
                narrow the list.
              </p>
              <div className="flex flex-wrap gap-4">
                {SEVERITY_OPTIONS.map(({ value, label }) => {
                  const active =
                    (filters.severities?.length ?? 0) > 0 &&
                    (filters.severities ?? []).includes(value);
                  return (
                    <div
                      key={value}
                      className="flex items-center gap-2"
                    >
                      <Checkbox
                        id={`sev-${value}`}
                        checked={active}
                        onCheckedChange={() => toggleSeverity(value)}
                      />
                      <Label
                        htmlFor={`sev-${value}`}
                        className="text-sm font-normal cursor-pointer"
                      >
                        {label}
                      </Label>
                    </div>
                  );
                })}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      <Card className="transition-all hover:border-buy/50">
        <CardContent className="p-4 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between sm:gap-6">
            <div className="min-w-0 flex-1 space-y-2">
              <h2 className="text-sm font-semibold text-foreground">
                Open low severity issues
              </h2>
              <p className="text-sm text-muted-foreground">
                {lowOpenTotalLoading ? (
                  <span className="inline-flex items-center gap-2">
                    <Loader2 className="h-4 w-4 animate-spin shrink-0" />
                    Counting…
                  </span>
                ) : (
                  <>
                    <span className="font-medium text-foreground tabular-nums">
                      {lowOpenTotal.toLocaleString()}
                    </span>{" "}
                    {lowOpenTotal === 1 ? "issue" : "issues"} (severity{" "}
                    <span className="font-medium text-emerald-600 dark:text-emerald-400">
                      low
                    </span>
                    , status{" "}
                    <span className="font-semibold text-foreground">open</span>),
                    scoped to your repository and type filters above.
                  </>
                )}
              </p>
              {bulkDismissPhase === "idle" && !lowOpenTotalLoading && (
                <p className="text-xs text-muted-foreground max-w-2xl leading-relaxed">
                  Bulk dismiss calls GitHub for each issue with a standard
                  dismiss reason per alert type, with a delay between requests to
                  limit rate limiting. Only{" "}
                  <span className="font-medium text-emerald-600 dark:text-emerald-400">
                    low
                  </span>{" "}
                  severity and{" "}
                  <span className="font-semibold text-foreground">open</span>{" "}
                  issues are included.
                </p>
              )}
            </div>
            {bulkDismissPhase === "idle" ? (
              <Button
                variant="outline"
                className="shrink-0"
                disabled={lowOpenTotalLoading || lowOpenTotal < 1}
                onClick={() => void handleBulkDismissLow()}
              >
                Bulk dismiss
              </Button>
            ) : (
              <Button
                variant="outline"
                className="shrink-0"
                onClick={handleCancelBulkDismiss}
              >
                Cancel
              </Button>
            )}
          </div>

          {bulkDismissPhase === "collecting" && (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin shrink-0" />
              Gathering issues…
            </div>
          )}

          {bulkDismissPhase === "dismissing" && (
            <div className="space-y-2">
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1 text-xs text-muted-foreground">
                <span>
                  Processed{" "}
                  <span className="tabular-nums font-medium text-foreground">
                    {bulkDismissProgress.processed}
                  </span>{" "}
                  of{" "}
                  <span className="tabular-nums font-medium text-foreground">
                    {bulkDismissProgress.total}
                  </span>
                </span>
                <span className="tabular-nums">
                  {bulkDismissProgress.succeeded} dismissed
                  {bulkDismissProgress.failed > 0
                    ? ` · ${bulkDismissProgress.failed} failed`
                    : ""}
                </span>
              </div>
              {(bulkDismissProgress.currentRepositoryName ||
                bulkDismissProgress.currentIssueTitle) && (
                <div className="rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs min-w-0 space-y-1">
                  {bulkDismissProgress.currentRepositoryName ? (
                    <p className="text-muted-foreground min-w-0">
                      <span className="font-medium text-muted-foreground/90">
                        Repository:{" "}
                      </span>
                      <span className="font-mono text-foreground break-all">
                        {bulkDismissProgress.currentRepositoryName}
                      </span>
                    </p>
                  ) : null}
                  {bulkDismissProgress.currentIssueTitle ? (
                    <p
                      className="text-foreground/95 leading-snug min-w-0"
                      title={
                        bulkDismissProgress.currentIssueTitleFull || undefined
                      }
                    >
                      <span className="font-medium text-muted-foreground">
                        Issue:{" "}
                      </span>
                      <span className="text-foreground">
                        {bulkDismissProgress.currentIssueTitle}
                      </span>
                    </p>
                  ) : null}
                </div>
              )}
              <Progress
                value={
                  bulkDismissProgress.total
                    ? Math.min(
                        100,
                        Math.round(
                          (bulkDismissProgress.processed /
                            bulkDismissProgress.total) *
                            100,
                        ),
                      )
                    : 0
                }
              />
            </div>
          )}
        </CardContent>
      </Card>

      {/* Issue List */}
      {loading ? (
        <div className="flex items-center justify-center py-16">
          <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
        </div>
      ) : issues.length === 0 ? (
        <Card className="text-center py-16">
          <CardContent>
            <ShieldAlert className="w-16 h-16 mx-auto mb-4 text-muted-foreground opacity-50" />
            <h2 className="text-xl font-semibold mb-2 text-foreground">
              No issues found
            </h2>
            <p className="text-muted-foreground">
              {filters.status === "open"
                ? "Your repositories are secure!"
                : "Try adjusting your filters."}
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {issues.map((issue) => (
            <IssueCard
              key={issue.id}
              issue={issue}
              onUpdate={fetchIssues}
              onOpen={() => handleOpenIssue(issue.id)}
            />
          ))}
        </div>
      )}

      {/* Issue Details Drawer */}
      <Sheet
        open={!!openIssueId}
        onOpenChange={(open) => !open && handleCloseIssue()}
      >
        <SheetContent
          side="right"
          className="w-full sm:max-w-2xl flex flex-col p-0"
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
          {loadingIssue ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
            </div>
          ) : openIssue ? (
            <IssueDetails
              issue={openIssue}
              onUpdate={() => {
                // Only refetch if drawer is still open (user performed an action)
                // Don't refetch all issues - just update the single issue to avoid slow API calls
                if (openIssueId) {
                  getIssue(openIssueId)
                    .then((updatedIssue) => {
                      setOpenIssue(updatedIssue);
                      // Update the issue in the list if it's on the current page
                      setIssues((prevIssues) =>
                        prevIssues.map((i) =>
                          i.id === openIssueId ? updatedIssue : i
                        )
                      );
                    })
                    .catch(() => {
                      // Ignore errors
                    });
                }
              }}
              onClose={handleCloseIssue}
              onNestedDialogOpenChange={(o) => {
                blockSheetForNestedDialogRef.current = o;
              }}
            />
          ) : null}
        </SheetContent>
      </Sheet>

      {/* Pagination */}
      {!loading && totalPages > 1 && (
        <div className="flex items-center justify-center gap-1">
          {/* Previous button */}
          <Button
            onClick={() => setPage(Math.max(1, page - 1))}
            disabled={page === 1}
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground hover:text-foreground"
          >
            <ChevronLeft className="w-4 h-4" />
          </Button>

          {/* Page numbers */}
          {(() => {
            const pages: (number | string)[] = [];
            const showEllipsisStart = page > 3;
            const showEllipsisEnd = page < totalPages - 2;

            // Always show first page
            pages.push(1);

            // Show ellipsis or page 2
            if (showEllipsisStart) {
              pages.push("...");
            } else if (totalPages > 1) {
              pages.push(2);
            }

            // Show pages around current page
            for (
              let i = Math.max(3, page - 1);
              i <= Math.min(totalPages - 2, page + 1);
              i++
            ) {
              if (!pages.includes(i)) {
                pages.push(i);
              }
            }

            // Show ellipsis or second to last page
            if (showEllipsisEnd) {
              pages.push("...");
            } else if (totalPages > 2) {
              if (!pages.includes(totalPages - 1)) {
                pages.push(totalPages - 1);
              }
            }

            // Always show last page
            if (totalPages > 1 && !pages.includes(totalPages)) {
              pages.push(totalPages);
            }

            return pages.map((p, idx) =>
              typeof p === "string" ? (
                <span
                  key={`ellipsis-${idx}`}
                  className="px-2 text-muted-foreground"
                >
                  {p}
                </span>
              ) : (
                <Button
                  key={p}
                  onClick={() => setPage(p)}
                  variant="ghost"
                  size="icon-sm"
                  className={cn(
                    "min-w-[2rem]",
                    page === p
                      ? "bg-red-500 text-white hover:bg-red-600 hover:text-white pointer-events-none"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {p}
                </Button>
              ),
            );
          })()}

          {/* Next button */}
          <Button
            onClick={() => setPage(Math.min(totalPages, page + 1))}
            disabled={page === totalPages}
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground hover:text-foreground"
          >
            <ChevronRight className="w-4 h-4" />
          </Button>
        </div>
      )}
    </div>
  );
}
