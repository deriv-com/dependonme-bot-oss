import { useState, useEffect, useMemo, useRef } from "react";
import {
  Loader2, Search, ChevronsUpDown, X,
  UserX, RotateCcw,
} from "lucide-react";
import {
  getAllSlackUsers,
  startMaintainerEmailMatch,
  getMaintainerEmailMatchStatus,
  getMaintainerSlackMappings, putMaintainerSlackMapping,
  deleteMaintainerSlackMapping, patchMaintainerSlackMappingInactive,
  type SlackUserInfo, type MaintainerSlackRow, type EmailMatchJob, type EmailMatchSummary,
} from "@/src/lib/api";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Command, CommandEmpty, CommandGroup, CommandItem, CommandList,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";

const MAINTAINER_PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;

function githubLoginEq(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

// ---------------------------------------------------------------------------
// Maintainer → Slack
// ---------------------------------------------------------------------------
interface MaintainerSlackPickerProps {
  slackUsers: SlackUserInfo[];
  row: MaintainerSlackRow;
  busy: boolean;
  inactive: boolean;
  onPick: (u: SlackUserInfo) => void;
  onClear: () => void;
}

/** Single control: open → search → pick saves immediately; mapped rows can clear from the list. */
function MaintainerSlackPicker({
  slackUsers,
  row,
  busy,
  inactive,
  onPick,
  onClear,
}: MaintainerSlackPickerProps) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const isMapped = !!row.mapped_slack_id;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return slackUsers;
    return slackUsers.filter(
      (u) =>
        (u.name || "").toLowerCase().includes(q) ||
        (u.real_name || "").toLowerCase().includes(q) ||
        (u.display_name || "").toLowerCase().includes(q)
    );
  }, [slackUsers, search]);

  const displayLabel =
    row.mapped_slack_display_name || row.mapped_slack_username || "";

  return (
    <Popover
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (o) setSearch("");
      }}
    >
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={busy || inactive}
          className={cn(
            "h-9 w-full max-w-[min(100%,22rem)] justify-between gap-2 font-normal px-2",
            inactive && "opacity-60",
          )}
        >
          {busy ? (
            <Loader2 className="h-4 w-4 animate-spin shrink-0 text-muted-foreground" />
          ) : isMapped ? (
            <span className="flex items-center gap-2 min-w-0 text-left">
              <Avatar className="h-6 w-6 shrink-0">
                <AvatarImage src={row.mapped_slack_image ?? undefined} />
                <AvatarFallback className="text-[10px]">
                  {displayLabel.charAt(0).toUpperCase()}
                </AvatarFallback>
              </Avatar>
              <span className="truncate text-sm">{displayLabel}</span>
              {row.mapped_slack_username ? (
                <span className="text-muted-foreground text-xs shrink-0 hidden sm:inline">
                  @{row.mapped_slack_username}
                </span>
              ) : null}
            </span>
          ) : inactive ? (
            <span className="text-muted-foreground text-sm truncate">No Slack user (inactive)</span>
          ) : (
            <span className="text-muted-foreground text-sm truncate">Select Slack user…</span>
          )}
          <ChevronsUpDown className="h-4 w-4 shrink-0 opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[min(100vw-2rem,320px)] p-0" align="start">
        <Command shouldFilter={false}>
          <div className="flex items-center border-b px-2">
            <Search className="h-3.5 w-3.5 shrink-0 opacity-50 mr-1.5" />
            <Input
              placeholder="Search by name or handle…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="h-9 border-0 bg-transparent shadow-none focus-visible:ring-0 focus-visible:ring-offset-0 text-sm"
            />
          </div>
          <CommandList className="max-h-[min(60vh,280px)]">
            <CommandEmpty>No users found.</CommandEmpty>
            {isMapped ? (
              <CommandGroup heading="Mapping">
                <CommandItem
                  value="__clear__"
                  onSelect={() => {
                    onClear();
                    setOpen(false);
                  }}
                  className="text-destructive aria-selected:text-destructive"
                >
                  Clear mapping
                </CommandItem>
              </CommandGroup>
            ) : null}
            <CommandGroup heading="Workspace members">
              {filtered.map((u) => {
                const label = u.display_name || u.real_name || u.name || u.id;
                return (
                  <CommandItem
                    key={u.id}
                    value={`${u.id}-${label}`}
                    onSelect={() => {
                      onPick(u);
                      setOpen(false);
                    }}
                  >
                    <Avatar className="h-5 w-5 shrink-0 mr-2">
                      <AvatarImage src={u.profile_image} />
                      <AvatarFallback className="text-[9px]">{label.charAt(0).toUpperCase()}</AvatarFallback>
                    </Avatar>
                    <span className="truncate text-sm">{label}</span>
                    {u.name ? (
                      <span className="text-muted-foreground text-xs ml-1 shrink-0">@{u.name}</span>
                    ) : null}
                  </CommandItem>
                );
              })}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}

interface MaintainerSlackMapperProps {
  slackUsers: SlackUserInfo[];
  reloadToken?: number;
}

function MaintainerSlackMapper({
  slackUsers,
  reloadToken = 0,
}: MaintainerSlackMapperProps) {
  const [rows, setRows] = useState<MaintainerSlackRow[]>([]);
  const [loadingRows, setLoadingRows] = useState(false);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const [savingFor, setSavingFor] = useState<string | null>(null);
  const [removingFor, setRemovingFor] = useState<string | null>(null);
  const [togglingInactiveFor, setTogglingInactiveFor] = useState<string | null>(null);

  const filteredRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    let list = rows;
    if (q) {
      list = rows.filter((r) => {
        const gh = (r.github_login || "").toLowerCase();
        const su = (r.mapped_slack_username || "").toLowerCase();
        const sd = (r.mapped_slack_display_name || "").toLowerCase();
        return gh.includes(q) || su.includes(q) || sd.includes(q);
      });
    }
    return [...list].sort((a, b) =>
      (a.github_login || "").localeCompare(b.github_login || "", undefined, {
        sensitivity: "base",
      }),
    );
  }, [rows, search]);

  const totalFiltered = filteredRows.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
  const clampedPage = Math.min(Math.max(1, page), totalPages);
  const pageStart = totalFiltered === 0 ? 0 : (clampedPage - 1) * pageSize + 1;
  const pageEnd = totalFiltered === 0 ? 0 : Math.min(clampedPage * pageSize, totalFiltered);

  const paginatedRows = useMemo(() => {
    const start = (clampedPage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, clampedPage, pageSize]);

  useEffect(() => {
    setPage(1);
  }, [search, pageSize]);

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  const loadMappingsOnly = async () => {
    setLoadingRows(true);
    try {
      const nextRows = await getMaintainerSlackMappings();
      setRows(nextRows);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load maintainers");
    } finally {
      setLoadingRows(false);
    }
  };

  useEffect(() => {
    void loadMappingsOnly();
  }, [reloadToken]);

  const handleAssign = async (githubLogin: string, slackUser: SlackUserInfo) => {
    setSavingFor(githubLogin);
    try {
      await putMaintainerSlackMapping(githubLogin, {
        slack_user_id: slackUser.id,
        slack_username: slackUser.name,
        slack_display_name: slackUser.display_name || slackUser.real_name || slackUser.name,
        slack_image: slackUser.profile_image ?? "",
      });
      toast.success(`Mapped @${githubLogin} → ${slackUser.display_name || slackUser.name}`);
      const displayName = slackUser.display_name || slackUser.real_name || slackUser.name;
      setRows((prev) =>
        prev.map((r) =>
          githubLoginEq(r.github_login, githubLogin)
            ? {
                ...r,
                inactive: false,
                mapped_slack_id: slackUser.id,
                mapped_slack_username: slackUser.name,
                mapped_slack_display_name: displayName,
                mapped_slack_image: slackUser.profile_image ?? null,
              }
            : r,
        ),
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to save mapping");
    } finally {
      setSavingFor(null);
    }
  };

  const handleRemove = async (githubLogin: string) => {
    setRemovingFor(githubLogin);
    try {
      await deleteMaintainerSlackMapping(githubLogin);
      toast.success("Mapping removed");
      setRows((prev) =>
        prev.map((r) =>
          githubLoginEq(r.github_login, githubLogin)
            ? {
                ...r,
                inactive: false,
                mapped_slack_id: null,
                mapped_slack_username: null,
                mapped_slack_display_name: null,
                mapped_slack_image: null,
              }
            : r,
        ),
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to remove mapping");
    } finally {
      setRemovingFor(null);
    }
  };

  const handleSetInactive = async (githubLogin: string, inactive: boolean) => {
    setTogglingInactiveFor(githubLogin);
    try {
      await patchMaintainerSlackMappingInactive(githubLogin, inactive);
      toast.success(inactive ? "Marked inactive — no Slack @mentions in scan alerts" : "Mapping reactivated");
      setRows((prev) =>
        prev.map((r) => {
          if (!githubLoginEq(r.github_login, githubLogin)) return r;
          if (inactive) {
            return { ...r, inactive: true };
          }
          const noSlack = !(r.mapped_slack_id || "").toString().trim();
          if (r.inactive && noSlack) {
            return {
              ...r,
              inactive: false,
              mapped_slack_id: null,
              mapped_slack_username: null,
              mapped_slack_display_name: null,
              mapped_slack_image: null,
            };
          }
          return { ...r, inactive: false };
        }),
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to update status");
    } finally {
      setTogglingInactiveFor(null);
    }
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="min-w-0 space-y-1">
          <CardTitle className="text-base">Maintainer → Slack</CardTitle>
          <p className="text-xs text-muted-foreground font-normal">
            Use <span className="font-medium text-foreground">Match by email</span> to fill unmapped rows from a shared
            GitHub and Slack email. You can still pick a Slack user by hand, or mark someone inactive so they are
            excluded from @mentions and from the @GitHub fallback in scan alerts. Reactivate clears that rule; if there
            was no Slack mapping, the stored inactive flag is cleared.
          </p>
        </div>
      </CardHeader>
      <CardContent className="pt-0">
        {loadingRows && rows.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-muted-foreground gap-2">
            <Loader2 className="w-8 h-8 animate-spin" />
            <p className="text-sm">Loading maintainers…</p>
          </div>
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground text-center py-8">
            No user maintainers found on stored repositories yet. Run an org scan or ensure repos have maintainer metadata.
          </p>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-end">
              <div className="flex-1 min-w-[min(100%,220px)]">
                <label
                  htmlFor="maintainer-slack-search"
                  className="mb-1 block text-xs font-medium text-muted-foreground"
                >
                  Search
                </label>
                <div className="relative">
                  <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground pointer-events-none" />
                  <Input
                    id="maintainer-slack-search"
                    size="md"
                    className={cn("h-9 pl-8", search ? "pr-9" : "")}
                    placeholder="GitHub @handle or Slack name…"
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
              <div className="w-full min-w-[min(100%,120px)] sm:w-36">
                <span className="mb-1 block text-xs font-medium text-muted-foreground">Per page</span>
                <Select value={String(pageSize)} onValueChange={(v) => setPageSize(Number(v))}>
                  <SelectTrigger className="h-9">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {MAINTAINER_PAGE_SIZE_OPTIONS.map((n) => (
                      <SelectItem key={n} value={String(n)}>
                        {n}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            {filteredRows.length === 0 ? (
              <p className="text-sm text-muted-foreground text-center py-8 border border-border rounded-md">
                No maintainers match your search.
              </p>
            ) : (
              <>
                <div className="rounded-md border border-border overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>GitHub</TableHead>
                        <TableHead className="w-[88px]">Repos</TableHead>
                        <TableHead className="min-w-[200px]">Slack</TableHead>
                        <TableHead className="w-[1%] whitespace-nowrap text-right">Alert mentions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {paginatedRows.map((r) => {
                        const rowBusy =
                          savingFor === r.github_login ||
                          removingFor === r.github_login ||
                          togglingInactiveFor === r.github_login;
                        const inactive = Boolean(r.inactive);
                        return (
                          <TableRow
                            key={r.github_login}
                            className={cn(inactive && "bg-muted/30")}
                          >
                            <TableCell className="font-medium">
                              <div className="flex flex-col gap-0.5">
                                <span
                                  className={cn("text-sm", inactive && "text-muted-foreground")}
                                >
                                  @{r.github_login}
                                </span>
                                {inactive ? (
                                  <Badge variant="outline" className="text-[10px] w-fit text-muted-foreground">
                                    Inactive
                                  </Badge>
                                ) : null}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="text-xs tabular-nums">
                                {r.repo_count}
                              </Badge>
                            </TableCell>
                            <TableCell className="align-middle">
                              <MaintainerSlackPicker
                                slackUsers={slackUsers}
                                row={r}
                                busy={rowBusy}
                                inactive={inactive}
                                onPick={(u) => void handleAssign(r.github_login, u)}
                                onClear={() => void handleRemove(r.github_login)}
                              />
                            </TableCell>
                            <TableCell className="align-middle text-right">
                              {inactive ? (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="h-8 gap-1.5"
                                  disabled={rowBusy}
                                  onClick={() => void handleSetInactive(r.github_login, false)}
                                >
                                  <RotateCcw className="h-3.5 w-3.5" />
                                  Reactivate
                                </Button>
                              ) : (
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="sm"
                                  className="h-8 gap-1.5 text-muted-foreground hover:text-foreground"
                                  disabled={rowBusy}
                                  onClick={() => void handleSetInactive(r.github_login, true)}
                                >
                                  <UserX className="h-3.5 w-3.5" />
                                  Mark inactive
                                </Button>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>

                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between px-1 py-2 text-sm text-muted-foreground">
                  <span>
                    Showing{" "}
                    <span className="font-medium text-foreground">
                      {totalFiltered === 0 ? 0 : pageStart}
                    </span>
                    –
                    <span className="font-medium text-foreground">{pageEnd}</span> of{" "}
                    <span className="font-medium text-foreground">{totalFiltered}</span>
                    {totalFiltered !== rows.length && (
                      <span className="text-xs"> (filtered from {rows.length})</span>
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
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Main Users page
// ---------------------------------------------------------------------------

function emailMatchMessage(summary: EmailMatchSummary): string {
  const left = summary.pending_left ?? 0;
  const skipped = summary.skipped_cooldown ?? 0;
  let base = `Mapped ${summary.mapped} · already mapped ${summary.already_mapped} · no email ${summary.no_email} · Slack miss ${summary.slack_miss}`;
  const lookupErrors = summary.lookup_error ?? 0;
  if (lookupErrors > 0) {
    base += ` · ${lookupErrors} lookup errors (will retry)`;
  }
  if (skipped > 0) {
    base += ` · ${skipped} tried in the last 7 days (skipped)`;
  }
  if (left > 0) {
    return `${base}. ${left} left — click again to continue.`;
  }
  return base;
}

function finishEmailMatch(job: EmailMatchJob): void {
  if (job.error) {
    toast.error(job.error);
    return;
  }
  const summary = job.summary;
  if (!summary) return;
  const message = emailMatchMessage(summary);
  if (summary.mapped > 0) {
    toast.success(message);
  } else {
    toast.warning(message);
  }
}

export function Users() {
  const [slackUsersFull, setSlackUsersFull] = useState<SlackUserInfo[]>([]);
  const [mappingReload, setMappingReload] = useState(0);
  const [job, setJob] = useState<EmailMatchJob | null>(null);
  const [finishedSummary, setFinishedSummary] = useState<EmailMatchSummary | null>(null);
  const [starting, setStarting] = useState(false);
  const wasRunning = useRef(false);
  const mappedSeen = useRef<number | null>(null);

  const loadSlackUsers = async () => {
    try {
      const users = await getAllSlackUsers();
      setSlackUsersFull(users);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load Slack users");
    }
  };

  useEffect(() => {
    void loadSlackUsers();
  }, []);

  useEffect(() => {
    let cancelled = false;
    void getMaintainerEmailMatchStatus()
      .then((status) => {
        if (cancelled) return;
        setJob(status);
        wasRunning.current = status.running;
        mappedSeen.current = status.summary?.mapped ?? null;
      })
      .catch(() => {
        // The button still works if the first status read fails. A later poll or click retries.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const running = Boolean(job?.running);

  useEffect(() => {
    if (!running) return;
    const tick = () => {
      void getMaintainerEmailMatchStatus()
        .then((status) => {
          setJob(status);
          const mapped = status.summary?.mapped ?? 0;
          if (mappedSeen.current !== null && mapped !== mappedSeen.current) {
            setMappingReload((n) => n + 1);
          }
          mappedSeen.current = mapped;
          if (wasRunning.current && !status.running) {
            wasRunning.current = false;
            finishEmailMatch(status);
            setFinishedSummary(status.error ? null : status.summary);
            setMappingReload((n) => n + 1);
          } else {
            wasRunning.current = status.running;
          }
        })
        .catch(() => {
          // Keep the last status so the button stays disabled until a poll succeeds.
        });
    };
    tick();
    const timer = window.setInterval(tick, 2000);
    return () => window.clearInterval(timer);
  }, [running]);

  const onMatch = () => {
    if (running || starting) return;
    setStarting(true);
    setFinishedSummary(null);
    void startMaintainerEmailMatch()
      .then((status) => {
        setJob(status);
        wasRunning.current = status.running;
        mappedSeen.current = status.summary?.mapped ?? 0;
        if (!status.running) {
          finishEmailMatch(status);
          setFinishedSummary(status.error ? null : status.summary);
          setMappingReload((n) => n + 1);
        }
      })
      .catch((err: unknown) => {
        toast.error(err instanceof Error ? err.message : "Email matching failed");
      })
      .finally(() => {
        setStarting(false);
      });
  };

  const summary = job?.summary;
  const hasCounts = Boolean(
    summary &&
      (summary.mapped > 0 ||
        summary.already_mapped > 0 ||
        summary.no_email > 0 ||
        summary.slack_miss > 0 ||
        (summary.skipped_cooldown ?? 0) > 0 ||
        (summary.lookup_error ?? 0) > 0),
  );
  const statusLine = running
    ? `Matching ${job?.current_login ? `@${job.current_login}` : "the next maintainer"}${
        hasCounts && summary ? ` · ${emailMatchMessage(summary)}` : ""
      }`
    : null;

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-3">
          <h1 className="text-3xl font-bold">Slack Mapping</h1>
          <Button
            type="button"
            variant="outline"
            disabled={running || starting}
            onClick={onMatch}
          >
            {running || starting ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
                Matching…
              </>
            ) : (
              "Match by email"
            )}
          </Button>
        </div>
        {statusLine ? (
          <p className="text-sm text-muted-foreground" role="status">
            {statusLine}
          </p>
        ) : null}
        {!running && job?.error ? (
          <p className="text-sm text-destructive" role="alert">
            {job.error}
          </p>
        ) : null}
        {!running && !job?.error && finishedSummary ? (
          <p className="text-sm text-muted-foreground">{emailMatchMessage(finishedSummary)}</p>
        ) : null}
      </div>

      <MaintainerSlackMapper slackUsers={slackUsersFull} reloadToken={mappingReload} />

    </div>
  );
}

