import { useState, useEffect, useMemo, useRef } from "react";
import {
  FolderGit2,
  Loader2,
  Plus,
  Search,
  X,
  ChevronLeft,
  ChevronRight,
} from "lucide-react";
import type { Repository } from "@/src/lib/types";
import {
  getSubscribedRepos,
  getUserProfile,
  getSlackConnectUrl,
  getRepoDirectory,
  type RepoDirectoryEntry,
  type UserProfile,
} from "@/src/lib/api";
import {
  addMyRepoNames,
  getMyRepoNames,
  removeMyRepoName,
} from "@/src/lib/myRepos";
import { useAuth } from "@/src/hooks/useAuth";
import { RepoCard } from "@/src/components/RepoCard";
import { SlackNotificationsDialog } from "@/src/components/SlackNotificationsDialog";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { toast } from "sonner";

/** Repos per page (2-column grid on large screens). */
const PAGE_SIZE = 30;

export function Repositories() {
  const { user } = useAuth();
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [slackNudgeOpen, setSlackNudgeOpen] = useState(false);
  const [connectingSlackNudge, setConnectingSlackNudge] = useState(false);
  /** One 50% attempt per page load (refresh resets; avoids duplicate opens on re-renders). */
  const slackNudgeRolledThisMount = useRef(false);

  const fetchRepos = async (options?: { silent?: boolean }) => {
    const silent = options?.silent === true;
    if (!silent) {
      setLoading(true);
    }
    try {
      // Deep links (?open=<issueId> / ?bulkFix=<repoId>) must resolve even for repos the
      // user hasn't pinned yet — the backend includes them and we pin them below ("visited
      // repos show up in the list").
      const urlParams = new URLSearchParams(window.location.search);
      const openIssue = urlParams.get("open");
      const bulkFixRepo = urlParams.get("bulkFix");
      const data = await getSubscribedRepos({
        names: getMyRepoNames(),
        ids: bulkFixRepo ? [bulkFixRepo] : undefined,
        issue: openIssue ?? undefined,
      });
      addMyRepoNames(data.map((r) => r.full_name));
      setRepos(data);
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to load repositories",
      );
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  };

  /** One-shot org repo directory (cached ~1h client+server) filtered locally while typing. */
  const [directory, setDirectory] = useState<RepoDirectoryEntry[] | null>(null);
  const [searchingOrg, setSearchingOrg] = useState(false);
  const [addingRepoId, setAddingRepoId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setSearchingOrg(true);
    getRepoDirectory()
      .then((entries) => {
        if (!cancelled) setDirectory(entries);
      })
      .catch((err) => {
        if (cancelled) return;
        toast.error(
          err instanceof Error
            ? `Failed to load organization repositories: ${err.message}`
            : "Failed to load organization repositories",
          { id: "org-repo-directory" },
        );
      })
      .finally(() => {
        if (!cancelled) setSearchingOrg(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const addRepoToList = async (entry: RepoDirectoryEntry) => {
    addMyRepoNames([entry.full_name]);
    setAddingRepoId(entry.id);
    try {
      // Refetch so the new card carries authoritative data (counts, can_write, subscription).
      await fetchRepos({ silent: true });
    } finally {
      setAddingRepoId(null);
    }
  };

  const removeRepoFromList = (repo: Repository) => {
    removeMyRepoName(repo.full_name);
    setRepos((prev) => prev.filter((r) => r.id !== repo.id));
  };

  useEffect(() => {
    fetchRepos();
    getUserProfile()
      .then(setUserProfile)
      .catch(() => {});
  }, []);

  /**
   * If Slack is not connected: 50% chance to open the nudge each time this screen mounts
   * (refresh, or navigate away and back to /app/repos). Nothing is written to sessionStorage—
   * persisting "dismiss" was blocking every later visit after closing the dialog once.
   */
  useEffect(() => {
    if (loading || !userProfile || userProfile.slack_connected) return;
    if (slackNudgeRolledThisMount.current) return;

    slackNudgeRolledThisMount.current = true;
    if (Math.random() < 0.5) {
      setSlackNudgeOpen(true);
    }
  }, [loading, userProfile]);

  useEffect(() => {
    if (userProfile?.slack_connected) setSlackNudgeOpen(false);
  }, [userProfile?.slack_connected]);

  const handleSlackConnectFromNudge = async () => {
    if (!user?.id) return;
    setConnectingSlackNudge(true);
    try {
      const { auth_url } = await getSlackConnectUrl();
      window.location.href = auth_url;
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to connect Slack",
      );
      setConnectingSlackNudge(false);
    }
  };

  const filteredRepos = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter((r) => r.full_name.toLowerCase().includes(q));
  }, [repos, search]);

  const newOrgResults = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (q.length < 2 || !directory) return [];
    const inList = new Set(repos.map((r) => r.id));
    return directory
      .filter(
        (e) => !inList.has(e.id) && e.full_name.toLowerCase().includes(q),
      )
      .slice(0, 50);
  }, [directory, repos, search]);

  useEffect(() => {
    setPage(1);
  }, [search]);

  const totalPages = Math.max(1, Math.ceil(filteredRepos.length / PAGE_SIZE));

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  const paginatedRepos = useMemo(() => {
    const start = (page - 1) * PAGE_SIZE;
    return filteredRepos.slice(start, start + PAGE_SIZE);
  }, [filteredRepos, page]);

  // A ?bulkFix= deep link only opens its modal if that repo's card is rendered — jump to
  // the page containing it after the list loads, and say so when the link can't resolve
  // (stale id, or a link minted by another environment whose internal ids differ).
  useEffect(() => {
    if (loading) return;
    const bulkFixRepo = new URLSearchParams(window.location.search).get(
      "bulkFix",
    );
    if (!bulkFixRepo) return;
    if (!repos.some((r) => r.id === bulkFixRepo)) {
      toast.error(
        "The repository in this link could not be found — the link may be stale or from a different environment.",
        { id: `bulkfix-missing-${bulkFixRepo}` },
      );
      return;
    }
    const idx = filteredRepos.findIndex((r) => r.id === bulkFixRepo);
    if (idx < 0) {
      // Present in the list but hidden by the search filter — clear it so the card can render.
      setSearch("");
      return;
    }
    const targetPage = Math.floor(idx / PAGE_SIZE) + 1;
    setPage((current) => (current === targetPage ? current : targetPage));
  }, [loading, repos, filteredRepos]);

  const rangeStart =
    filteredRepos.length === 0 ? 0 : (page - 1) * PAGE_SIZE + 1;
  const rangeEnd = Math.min(page * PAGE_SIZE, filteredRepos.length);

  return (
    <div className="space-y-6">
      <SlackNotificationsDialog
        open={slackNudgeOpen}
        onOpenChange={setSlackNudgeOpen}
        userProfile={userProfile}
        onConnect={handleSlackConnectFromNudge}
        connectingSlack={connectingSlackNudge}
      />
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Repositories</h1>
          <p className="text-muted-foreground">
            Your repository list — search to add any repository from your
            organizations
          </p>
        </div>
        {!loading ? (
          <div className="w-full lg:max-w-md shrink-0">
            <label
              htmlFor="repos-search"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Search
            </label>
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground pointer-events-none" />
              <Input
                id="repos-search"
                size="md"
                className={cn("h-9 pl-8", search ? "pr-9" : "")}
                placeholder="Search your list or all org repos…"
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
        ) : null}
      </div>

      {loading ? (
        <div className="flex flex-col items-center justify-center py-16 gap-3">
          <Loader2 className="w-8 h-8 animate-spin text-primary" />
          <p className="text-muted-foreground">Loading repositories...</p>
        </div>
      ) : repos.length === 0 && !search.trim() ? (
        <Card className="text-center py-16">
          <CardContent>
            <FolderGit2 className="w-16 h-16 mx-auto mb-4 text-muted-foreground opacity-50" />
            <h2 className="text-xl font-semibold mb-2 text-foreground">
              Your repository list is empty
            </h2>
            <p className="text-muted-foreground max-w-md mx-auto">
              Search above for any repository in your organizations.
              Repositories you search for or visit are added to your list
              automatically.
            </p>
          </CardContent>
        </Card>
      ) : filteredRepos.length === 0 &&
        newOrgResults.length === 0 &&
        !searchingOrg ? (
        <Card className="text-center py-12">
          <CardContent>
            <Search className="w-12 h-12 mx-auto mb-4 text-muted-foreground opacity-50" />
            <h2 className="text-lg font-semibold mb-2 text-foreground">
              No matching repositories
            </h2>
            <p className="text-muted-foreground text-sm max-w-md mx-auto">
              Nothing matches &quot;{search.trim()}&quot;. Try a different name
              or clear the search.
            </p>
            <Button
              variant="outline"
              className="mt-4"
              onClick={() => setSearch("")}
            >
              Clear search
            </Button>
          </CardContent>
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
            {paginatedRepos.map((repo) => (
              <RepoCard
                key={repo.id}
                repo={repo}
                onUpdate={() => fetchRepos({ silent: true })}
                userProfile={userProfile}
                onRemove={
                  repo.subscription
                    ? undefined
                    : () => removeRepoFromList(repo)
                }
              />
            ))}
          </div>

          {totalPages > 1 && filteredRepos.length > 0 ? (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-t border-border pt-4">
              <p className="text-sm text-muted-foreground tabular-nums">
                Showing {rangeStart}–{rangeEnd} of {filteredRepos.length}
                {search.trim() ? ` (filtered from ${repos.length})` : ""}
              </p>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="gap-1"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  aria-label="Previous page"
                >
                  <ChevronLeft className="h-4 w-4" />
                  Previous
                </Button>
                <span className="text-sm text-muted-foreground tabular-nums px-2 min-w-[7rem] text-center">
                  Page {page} of {totalPages}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="gap-1"
                  disabled={page >= totalPages}
                  onClick={() =>
                    setPage((p) => Math.min(totalPages, p + 1))
                  }
                  aria-label="Next page"
                >
                  Next
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground pt-1">
              {filteredRepos.length} repositor
              {filteredRepos.length === 1 ? "y" : "ies"}
              {search.trim() ? ` matching “${search.trim()}”` : ""}
            </p>
          )}

          {search.trim().length >= 2 &&
          (searchingOrg || newOrgResults.length > 0) ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2 border-t border-border pt-4">
                <h2 className="text-sm font-semibold text-foreground">
                  From your organizations
                </h2>
                {searchingOrg ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
                ) : null}
              </div>
              {newOrgResults.length > 0 ? (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-2">
                  {newOrgResults.map((repo) => (
                    <div
                      key={repo.id}
                      className="flex items-center justify-between rounded-lg border border-border bg-card px-4 py-3"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <FolderGit2 className="h-4 w-4 shrink-0 text-muted-foreground" />
                        <span className="truncate text-sm font-medium text-foreground">
                          {repo.full_name}
                        </span>
                        {repo.open_issues_count > 0 ? (
                          <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                            {repo.open_issues_count} open issue
                            {repo.open_issues_count === 1 ? "" : "s"}
                          </span>
                        ) : null}
                      </div>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="ml-3 shrink-0 gap-1"
                        disabled={addingRepoId === repo.id}
                        onClick={() => addRepoToList(repo)}
                      >
                        {addingRepoId === repo.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Plus className="h-3.5 w-3.5" />
                        )}
                        Add
                      </Button>
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
