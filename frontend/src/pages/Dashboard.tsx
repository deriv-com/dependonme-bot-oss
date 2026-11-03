import { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  ShieldAlert,
  AlertTriangle,
  Package,
  FolderGit2,
  ArrowRight,
  RefreshCw,
  Loader2,
} from "lucide-react";
import type { Repository, SecurityIssue } from "@/src/lib/types";
import { getSubscribedRepos, getIssues } from "@/src/lib/api";
import { invalidateCache } from "@/src/lib/cache";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { formatRelativeTime, getIssueTypeLabel } from "@/src/lib/utils";

export function Dashboard() {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [recentIssues, setRecentIssues] = useState<SecurityIssue[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async (clearCache = false) => {
    setLoading(true);
    try {
      // Clear all caches if refresh button clicked
      if (clearCache) {
        invalidateCache();
      }

      const [reposData, issuesData] = await Promise.all([
        getSubscribedRepos(),
        getIssues({ status: "open", page_size: 5 }),
      ]);
      setRepos(reposData);
      setRecentIssues(issuesData.items);
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to load dashboard",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Calculate stats
  const totalIssues = repos.reduce((acc, r) => acc + r.open_issues_count, 0);
  const criticalCount = repos.reduce((acc, r) => acc + r.critical_count, 0);
  const highCount = repos.reduce((acc, r) => acc + r.high_count, 0);

  const stats = [
    {
      label: "Repos maintained",
      value: repos.length,
      icon: FolderGit2,
      color: "text-blue-500",
      bgColor: "bg-blue-500/10",
    },
    {
      label: "Open Issues",
      value: totalIssues,
      icon: ShieldAlert,
      color: "text-purple-500",
      bgColor: "bg-purple-500/10",
    },
    {
      label: "Critical",
      value: criticalCount,
      icon: AlertTriangle,
      color: "text-red-500",
      bgColor: "bg-red-500/10",
    },
    {
      label: "High",
      value: highCount,
      icon: Package,
      color: "text-orange-500",
      bgColor: "bg-orange-500/10",
    },
  ];

  const getSeverityBadgeVariant = (severity: string) => {
    switch (severity) {
      case "critical":
        return "danger";
      case "high":
        return "warning";
      case "medium":
        return "info";
      case "low":
        return "success";
      default:
        return "outline";
    }
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground">Dashboard</h1>
          <p className="text-muted-foreground">
            Security overview across your repositories
          </p>
        </div>
        <Button onClick={() => fetchData(true)} disabled={loading} variant="outline">
          {loading ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <RefreshCw className="w-4 h-4" />
          )}
          Refresh
        </Button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4">
        {stats.map((stat) => (
          <Card key={stat.label}>
            <CardContent className="p-4">
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-lg ${stat.bgColor}`}>
                  <stat.icon className={`w-5 h-5 ${stat.color}`} />
                </div>
                <div>
                  <p className="text-2xl font-bold text-foreground">
                    {stat.value}
                  </p>
                  <p className="text-sm text-muted-foreground">{stat.label}</p>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="grid md:grid-cols-2 gap-6">
        {/* Recent Issues */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-lg">Recent Issues</CardTitle>
            <Link
              to="/app/issues"
              className="text-sm text-primary hover:text-primary-hover flex items-center gap-1"
            >
              View all
              <ArrowRight className="w-4 h-4" />
            </Link>
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="flex items-center justify-center py-8">
                <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
              </div>
            ) : recentIssues.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <ShieldAlert className="w-12 h-12 mx-auto mb-2 opacity-50" />
                <p>No open issues</p>
                <p className="text-sm">Your repositories are secure!</p>
              </div>
            ) : (
              <div className="space-y-3">
                {recentIssues.map((issue) => (
                  <Link
                    key={issue.id}
                    to={`/app/issues?open=${encodeURIComponent(issue.id)}`}
                    className="block p-3 rounded-lg bg-surface-primary hover:bg-secondary-subtle transition-colors"
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <Badge variant={getSeverityBadgeVariant(issue.severity)}>
                        {issue.severity}
                      </Badge>
                      <span className="text-xs text-muted-foreground">
                        {getIssueTypeLabel(issue.type)}
                      </span>
                    </div>
                    <p className="font-medium text-sm truncate text-foreground">
                      {issue.title}
                    </p>
                    <p className="text-xs text-muted-foreground mt-1">
                      {issue.repository_name} •{" "}
                      {formatRelativeTime(issue.created_at)}
                    </p>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Repositories at Risk */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-lg">Repositories at Risk</CardTitle>
            <Link
              to="/app/repos"
              className="text-sm text-primary hover:text-primary-hover flex items-center gap-1"
            >
              Manage
              <ArrowRight className="w-4 h-4" />
            </Link>
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="flex items-center justify-center py-8">
                <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
              </div>
            ) : repos.filter((r) => r.critical_count > 0 || r.high_count > 0)
                .length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <FolderGit2 className="w-12 h-12 mx-auto mb-2 opacity-50" />
                <p>No high-risk repositories</p>
                <p className="text-sm">
                  All maintained repositories are in good shape!
                </p>
              </div>
            ) : (
              <div className="space-y-3">
                {repos
                  .filter((r) => r.critical_count > 0 || r.high_count > 0)
                  .slice(0, 5)
                  .map((repo) => (
                    <div
                      key={repo.id}
                      className="p-3 rounded-lg bg-surface-primary"
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <FolderGit2 className="w-4 h-4 text-primary" />
                          <span className="font-medium text-sm text-foreground">
                            {repo.full_name}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          {repo.critical_count > 0 && (
                            <Badge variant="danger">
                              {repo.critical_count}
                            </Badge>
                          )}
                          {repo.high_count > 0 && (
                            <Badge variant="default">{repo.high_count}</Badge>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {repos.length === 0 && !loading && (
        <Card className="text-center py-12">
          <CardContent>
            <FolderGit2 className="w-16 h-16 mx-auto mb-4 text-muted-foreground opacity-50" />
            <h2 className="text-xl font-semibold mb-2 text-foreground">
              No repositories yet
            </h2>
            <p className="text-muted-foreground max-w-md mx-auto">
              Repositories your organization maintains will appear here after they
              are synced.
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
