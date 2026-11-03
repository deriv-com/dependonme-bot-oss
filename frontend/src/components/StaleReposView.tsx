import { useEffect, useMemo, useState } from "react";
import { Hourglass, Loader2, RefreshCw, Search, X } from "lucide-react";
import { toast } from "sonner";
import { StaleDaysEditor } from "@/src/components/StaleDaysEditor";
import {
  getStaleRepos,
  refreshAdminStaleRepos,
  saveStaleDays,
  type StaleRepoDmEvent,
  type StaleRepoMaintainerLabel,
  type StaleRepoRow,
  type StaleReposReport,
} from "@/src/lib/api";
import { cn, formatDate, formatDateTime } from "@/src/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const PAGE_SIZES = [20, 50, 100];

type FlatRow = StaleRepoRow & { org: string };

function githubSecurityUrl(fullName: string, kind: "dependabot" | "secret-scanning" | "code-scanning") {
  return `https://github.com/${fullName}/security/${kind}`;
}

export function ArchiveStatusBadge({
  status,
  decidedBy,
}: {
  status?: StaleRepoRow["archive_status"];
  decidedBy?: string | null;
}) {
  if (status === "archive") {
    return (
      <span className="inline-flex flex-col items-start gap-0.5">
        <Badge variant="warning">Confirmed to archive</Badge>
        {decidedBy ? <span className="text-xs text-muted-foreground">by {decidedBy}</span> : null}
      </span>
    );
  }
  if (status === "keep") {
    return <Badge variant="outline">Kept active</Badge>;
  }
  return null;
}

function SecurityCountBadges({ row }: { row: StaleRepoRow }) {
  if (row.open_security_issues <= 0) {
    return <span className="text-sm text-muted-foreground">None</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {row.open_dependabot > 0 ? (
        <a
          href={githubSecurityUrl(row.full_name, "dependabot")}
          target="_blank"
          rel="noreferrer"
        >
          <Badge variant="warning">Dependabot {row.open_dependabot}</Badge>
        </a>
      ) : null}
      {row.open_secret_scanning > 0 ? (
        <a
          href={githubSecurityUrl(row.full_name, "secret-scanning")}
          target="_blank"
          rel="noreferrer"
        >
          <Badge variant="warning">Secrets {row.open_secret_scanning}</Badge>
        </a>
      ) : null}
      {row.open_code_scanning > 0 ? (
        <a
          href={githubSecurityUrl(row.full_name, "code-scanning")}
          target="_blank"
          rel="noreferrer"
        >
          <Badge variant="warning">Code {row.open_code_scanning}</Badge>
        </a>
      ) : null}
    </div>
  );
}

const DM_KIND_LABEL: Record<StaleRepoDmEvent["kind"], string> = {
  stale_archive: "Archive question",
};

function dmPerson(event: StaleRepoDmEvent): string {
  return event.github_login || event.slack_name || event.slack_user_id || "Unknown";
}

function successfulArchiveAsks(row: StaleRepoRow): StaleRepoDmEvent[] {
  const latest = new Map<string, StaleRepoDmEvent>();
  for (const event of row.dm_history ?? []) {
    if (event.kind !== "stale_archive" || event.status !== "success") continue;
    const key = event.slack_user_id || event.github_login || event.slack_name;
    const previous = latest.get(key);
    if (!previous || event.sent_at > previous.sent_at) latest.set(key, event);
  }
  return Array.from(latest.values()).sort((a, b) => b.sent_at.localeCompare(a.sent_at));
}

function wasAskedAboutArchive(row: StaleRepoRow): boolean {
  return successfulArchiveAsks(row).length > 0;
}

function archiveAskLabel(row: StaleRepoRow): string {
  if (row.archive_status === "archive") {
    return row.archive_decided_by ? `Confirmed to archive by ${row.archive_decided_by}` : "Confirmed to archive";
  }
  if (row.archive_status === "keep") {
    return row.archive_decided_by ? `Kept active by ${row.archive_decided_by}` : "Kept active";
  }
  return "Awaiting confirmation";
}

function MaintainerCell({ labels }: { labels?: StaleRepoMaintainerLabel[] }) {
  const people = (labels ?? []).filter((label) => label.name.trim());
  if (people.length === 0) {
    return <span className="text-sm text-muted-foreground">—</span>;
  }
  return (
    <div className="flex max-w-[14rem] flex-col gap-1 text-sm">
      {people.map((person, index) => (
        <span key={`${person.name}-${index}`}>
          {person.name}
          {person.past_contributor ? (
            <span className="block text-xs text-muted-foreground">Past contributor</span>
          ) : null}
        </span>
      ))}
    </div>
  );
}

function MessagedCell({ row }: { row: StaleRepoRow }) {
  const asked = successfulArchiveAsks(row);
  const history = [...(row.dm_history ?? [])].sort((a, b) => b.sent_at.localeCompare(a.sent_at));
  if (asked.length === 0 && history.length === 0) {
    return <span className="text-sm text-muted-foreground">Not messaged</span>;
  }
  return (
    <div className="flex flex-col items-start gap-1">
      {asked.length === 0 ? (
        <span className="text-sm text-muted-foreground">Not messaged</span>
      ) : (
        <>
          {asked.map((event) => (
            <span key={`${event.slack_user_id}-${event.sent_at}`} className="text-sm">
              {dmPerson(event)}
              {event.sent_at ? (
                <span className="text-muted-foreground"> · {formatDate(event.sent_at)}</span>
              ) : null}
            </span>
          ))}
          <span className="text-xs text-muted-foreground">{archiveAskLabel(row)}</span>
        </>
      )}
      {history.length > 0 ? (
        <Popover>
          <PopoverTrigger asChild>
            <Button type="button" variant="ghost" size="sm" className="h-7 px-2 text-xs">
              {history.length === 1 ? "1 DM" : `${history.length} DMs`}
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-80">
            <p className="mb-2 text-sm font-medium">DM history</p>
            <ul className="space-y-2">
              {history.map((event, index) => (
                <li key={`${event.kind}-${event.slack_user_id}-${event.sent_at}-${index}`} className="text-sm">
                  <span className="font-medium">{dmPerson(event)}</span>
                  <span className="text-muted-foreground">
                    {" "}
                    · {DM_KIND_LABEL[event.kind] ?? event.kind} · {event.status === "success" ? "Sent" : "Failed"}
                    {event.sent_at ? ` · ${formatDateTime(event.sent_at)}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          </PopoverContent>
        </Popover>
      ) : null}
    </div>
  );
}

function flatten(report: StaleReposReport | null): FlatRow[] {
  if (!report) return [];
  return report.orgs
    .flatMap((entry) => (entry.repos ?? []).map((repo) => ({ ...repo, org: entry.org })))
    .sort((a, b) => b.days_inactive - a.days_inactive || a.full_name.localeCompare(b.full_name));
}

export function StaleReposView() {
  const [report, setReport] = useState<StaleReposReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [search, setSearch] = useState("");
  const [orgFilter, setOrgFilter] = useState("all");
  const [securityFilter, setSecurityFilter] = useState("all");
  const [archiveFilter, setArchiveFilter] = useState("all");
  const [dmFilter, setDmFilter] = useState("all");
  const [pageSize, setPageSize] = useState(20);
  const [page, setPage] = useState(1);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const next = await getStaleRepos();
        if (!cancelled) setReport(next);
      } catch (err) {
        if (!cancelled) {
          toast.error(err instanceof Error ? err.message : "Failed to load stale repositories");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const allRows = useMemo(() => flatten(report), [report]);
  const orgCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of allRows) counts.set(row.org, (counts.get(row.org) ?? 0) + 1);
    return counts;
  }, [allRows]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return allRows.filter((row) => {
      if (orgFilter !== "all" && row.org !== orgFilter) return false;
      if (securityFilter === "security" && row.open_security_issues <= 0) return false;
      if (securityFilter === "dependabot" && row.open_dependabot <= 0) return false;
      if (archiveFilter !== "all" && (row.archive_status ?? "pending") !== archiveFilter) return false;
      if (dmFilter === "messaged" && !wasAskedAboutArchive(row)) return false;
      if (dmFilter === "not_messaged" && wasAskedAboutArchive(row)) return false;
      if (!query) return true;
      return (
        row.full_name.toLowerCase().includes(query) ||
        row.org.toLowerCase().includes(query)
      );
    });
  }, [allRows, archiveFilter, dmFilter, orgFilter, search, securityFilter]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pageCount);
  const pageRows = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const withSecurity = allRows.filter((row) => row.open_security_issues > 0).length;
  const withDependabot = allRows.filter((row) => row.open_dependabot > 0).length;
  const confirmedToArchive = allRows.filter((row) => row.archive_status === "archive").length;
  const messagedCount = allRows.filter((row) => wasAskedAboutArchive(row)).length;

  useEffect(() => {
    setPage(1);
  }, [search, orgFilter, securityFilter, archiveFilter, dmFilter, pageSize]);

  const save = async (days: number) => {
    setSaving(true);
    try {
      setReport(await saveStaleDays(days));
      toast.success("Stale window updated from GitHub");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to save the day count");
    } finally {
      setSaving(false);
    }
  };

  const refresh = async () => {
    setRefreshing(true);
    try {
      setReport(await refreshAdminStaleRepos());
      toast.success("Stale repositories refreshed from GitHub");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to refresh stale repositories");
    } finally {
      setRefreshing(false);
    }
  };

  const busy = saving || refreshing;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <Hourglass className="w-6 h-6 text-amber-500" />
            Stale repositories
          </h1>
          <p className="text-muted-foreground mt-1">
            {report?.inactive_days == null
              ? "Set how many days without a push should flag a repository."
              : `Repositories with no push for more than ${report.inactive_days} days.`}
            {report?.generated_at ? ` Last checked ${formatDateTime(report.generated_at)}.` : ""}
          </p>
        </div>
        <Button
          variant="outline"
          onClick={() => void refresh()}
          disabled={busy || loading || report?.inactive_days == null}
        >
          {refreshing ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
          Refresh from GitHub
        </Button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="p-4">
            <p className="text-2xl font-bold tabular-nums">{report?.inactive_days == null ? "—" : allRows.length}</p>
            <p className="text-sm text-muted-foreground">Stale repositories</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-2xl font-bold tabular-nums">{orgCounts.size || "—"}</p>
            <p className="text-sm text-muted-foreground">Organizations</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-2xl font-bold tabular-nums">{report?.inactive_days ?? "—"}</p>
            <p className="text-sm text-muted-foreground">Day window</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-2xl font-bold tabular-nums">{report?.inactive_days == null ? "—" : withDependabot}</p>
            <p className="text-sm text-muted-foreground">Have Dependabot alerts</p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Day window</CardTitle>
          <CardDescription>
            Saving checks GitHub now and updates this list. It does not start a security scan.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading && !report ? (
            <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
          ) : (
            <StaleDaysEditor
              inactiveDays={report?.inactive_days ?? null}
              saving={saving}
              onSave={save}
            />
          )}
          {saving ? (
            <p className="text-sm text-muted-foreground mt-3">Checking organization repositories on GitHub…</p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-lg">Inactive repositories</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground gap-2">
              <Loader2 className="w-8 h-8 animate-spin" />
              <p className="text-sm">Loading…</p>
            </div>
          ) : report?.inactive_days == null ? (
            <p className="text-muted-foreground text-sm py-8 text-center">
              Set a day count above. Nothing is flagged until then.
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-end">
                <div className="flex-1 min-w-[min(100%,220px)]">
                  <label htmlFor="stale-repo-search" className="mb-1 block text-xs font-medium text-muted-foreground">
                    Search
                  </label>
                  <div className="relative">
                    <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground pointer-events-none" />
                    <Input
                      id="stale-repo-search"
                      size="md"
                      className={cn("h-9 pl-8", search ? "pr-9" : "")}
                      placeholder="owner/repo or repository name…"
                      value={search}
                      onChange={(event) => setSearch(event.target.value)}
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
                <div className="w-full min-w-[min(100%,180px)] sm:w-56">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">Organization</span>
                  <Select value={orgFilter} onValueChange={setOrgFilter}>
                    <SelectTrigger className="h-9">
                      <SelectValue placeholder="Organization" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All organizations ({allRows.length})</SelectItem>
                      {Array.from(orgCounts.entries())
                        .sort((a, b) => a[0].localeCompare(b[0]))
                        .map(([org, count]) => (
                        <SelectItem key={org} value={org}>
                          {org} ({count})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="w-full min-w-[min(100%,180px)] sm:w-52">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">Security issues</span>
                  <Select value={securityFilter} onValueChange={setSecurityFilter}>
                    <SelectTrigger className="h-9">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All repositories</SelectItem>
                      <SelectItem value="dependabot">Dependabot alerts ({withDependabot})</SelectItem>
                      <SelectItem value="security">Any security issue ({withSecurity})</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="w-full min-w-[min(100%,180px)] sm:w-56">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">Archive</span>
                  <Select value={archiveFilter} onValueChange={setArchiveFilter}>
                    <SelectTrigger className="h-9">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All repositories</SelectItem>
                      <SelectItem value="archive">Confirmed to archive ({confirmedToArchive})</SelectItem>
                      <SelectItem value="keep">Kept active</SelectItem>
                      <SelectItem value="pending">Awaiting confirmation</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="w-full min-w-[min(100%,180px)] sm:w-52">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">Messaged</span>
                  <Select value={dmFilter} onValueChange={setDmFilter}>
                    <SelectTrigger className="h-9">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All repositories</SelectItem>
                      <SelectItem value="messaged">Messaged ({messagedCount})</SelectItem>
                      <SelectItem value="not_messaged">Not messaged ({allRows.length - messagedCount})</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="w-full min-w-[min(100%,120px)] sm:w-36">
                  <span className="mb-1 block text-xs font-medium text-muted-foreground">Per page</span>
                  <Select value={String(pageSize)} onValueChange={(value) => setPageSize(Number(value))}>
                    <SelectTrigger className="h-9">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PAGE_SIZES.map((size) => (
                        <SelectItem key={size} value={String(size)}>
                          {size}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              {filtered.length === 0 ? (
                <p className="text-center text-muted-foreground text-sm py-10">
                  {allRows.length === 0
                    ? "No repositories are past that window."
                    : "No repositories match your search or organization filter."}
                </p>
              ) : (
                <div className="rounded-md border border-border overflow-hidden">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-b border-border/80 hover:bg-transparent">
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Repository
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Organization
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Maintainer
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Visibility
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Last push
                        </TableHead>
                        <TableHead className="text-right text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Days inactive
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Security issues
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Archive
                        </TableHead>
                        <TableHead className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Messaged
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {pageRows.map((row) => (
                        <TableRow key={`${row.org}/${row.full_name}`}>
                          <TableCell>
                            <a
                              href={row.html_url}
                              target="_blank"
                              rel="noreferrer"
                              className="font-medium text-primary hover:underline"
                            >
                              {row.full_name}
                            </a>
                          </TableCell>
                          <TableCell className="text-muted-foreground">{row.org}</TableCell>
                          <TableCell>
                            <MaintainerCell labels={row.maintainer_labels} />
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="capitalize">
                              {row.visibility}
                            </Badge>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {row.last_push_at ? formatDate(row.last_push_at) : "Unknown"}
                          </TableCell>
                          <TableCell className="text-right tabular-nums font-medium">
                            {row.days_inactive}
                          </TableCell>
                          <TableCell>
                            <SecurityCountBadges row={row} />
                          </TableCell>
                          <TableCell>
                            <ArchiveStatusBadge status={row.archive_status} decidedBy={row.archive_decided_by} />
                          </TableCell>
                          <TableCell>
                            <MessagedCell row={row} />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}

              {filtered.length > 0 ? (
                <div className="flex items-center justify-between gap-3 text-sm text-muted-foreground">
                  <span>
                    {(currentPage - 1) * pageSize + 1}–{Math.min(currentPage * pageSize, filtered.length)} of{" "}
                    {filtered.length}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={currentPage <= 1}
                      onClick={() => setPage(currentPage - 1)}
                    >
                      Previous
                    </Button>
                    <span className="tabular-nums">
                      {currentPage} / {pageCount}
                    </span>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={currentPage >= pageCount}
                      onClick={() => setPage(currentPage + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              ) : null}

              {report?.orgs.some((entry) => entry.error) ? (
                <p className="text-sm text-destructive">
                  Some organizations could not be listed. Their previous rows were kept.
                </p>
              ) : null}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
