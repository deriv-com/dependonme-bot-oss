import { useCallback, useEffect, useState } from "react";
import { Bell, Loader2 } from "lucide-react";
import { toast } from "sonner";
import {
  getSlackAlerts,
  patchSlackAlert,
  type SlackAlertOrgRow,
} from "@/src/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatDateTime } from "@/src/lib/utils";

function rowIsDirty(row: SlackAlertOrgRow, draft: string): boolean {
  const saved = (row.slack_destination_id ?? "").trim();
  const d = draft.trim();
  return d !== saved;
}

export function AdminSlackAlerts() {
  const [orgs, setOrgs] = useState<SlackAlertOrgRow[]>([]);
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [savingOrg, setSavingOrg] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getSlackAlerts();
      setOrgs(data.orgs || []);
      setUpdatedAt(data.updated_at ?? null);
      const next: Record<string, string> = {};
      for (const o of data.orgs || []) {
        next[o.github_org] = o.slack_destination_id ?? "";
      }
      setDrafts(next);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load Slack alerts");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  const setDraft = (githubOrg: string, value: string) => {
    setDrafts((prev) => ({ ...prev, [githubOrg]: value }));
  };

  const saveRow = async (row: SlackAlertOrgRow) => {
    const raw = (drafts[row.github_org] ?? "").trim();
    const nextVal = raw === "" ? null : raw;
    if (!rowIsDirty(row, drafts[row.github_org] ?? "")) {
      return;
    }
    setSavingOrg(row.github_org);
    try {
      await patchSlackAlert(row.github_org, nextVal);
      toast.success(`Saved ${row.github_org}`);
      await loadAlerts();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to save");
    } finally {
      setSavingOrg(null);
    }
  };

  const clearRow = async (row: SlackAlertOrgRow) => {
    setSavingOrg(row.github_org);
    try {
      await patchSlackAlert(row.github_org, null);
      toast.success(`Cleared ${row.github_org}`);
      await loadAlerts();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to clear");
    } finally {
      setSavingOrg(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <Bell className="w-7 h-7" />
          Slack alerts
        </h1>
        <p className="text-sm text-muted-foreground mt-1 max-w-2xl">
          Paste a Slack channel or conversation ID per GitHub org (from{" "}
          <code className="text-xs bg-muted px-1 py-0.5 rounded">ORG_SCAN_GITHUB_ORGS</code>
          ). Overrides env defaults for that org.
        </p>
        {updatedAt ? (
          <p className="text-xs text-muted-foreground mt-2">
            Last saved: {formatDateTime(updatedAt)}
          </p>
        ) : null}
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Organizations</CardTitle>
        </CardHeader>
        <CardContent>
          {loading && orgs.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground gap-2">
              <Loader2 className="w-8 h-8 animate-spin" />
              <p className="text-sm">Loading…</p>
            </div>
          ) : orgs.length === 0 ? (
            <p className="text-sm text-muted-foreground py-8 text-center">
              No organizations in{" "}
              <code className="text-xs bg-muted px-1 py-0.5 rounded">ORG_SCAN_GITHUB_ORGS</code>
              .
            </p>
          ) : (
            <div className="rounded-md border border-border overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="min-w-[8rem] w-[28%]">Organization</TableHead>
                    <TableHead className="min-w-[16rem]">
                      Slack destination ID
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {orgs.map((row) => {
                    const draft = drafts[row.github_org] ?? "";
                    const busy = savingOrg === row.github_org;
                    const dirty = rowIsDirty(row, draft);
                    const canClear =
                      !!(row.slack_destination_id?.trim() || draft.trim());
                    return (
                      <TableRow key={row.github_org}>
                        <TableCell className="font-medium align-middle py-3">
                          {row.github_org}
                        </TableCell>
                        <TableCell className="align-middle py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <div className="w-full max-w-[14rem] min-w-0 shrink-0">
                              <Input
                                className="font-mono text-xs h-9 w-full"
                                placeholder="e.g. C0123ABC"
                                value={draft}
                                disabled={busy}
                                onChange={(e) =>
                                  setDraft(row.github_org, e.target.value)
                                }
                                aria-label={`Slack ID for ${row.github_org}`}
                              />
                            </div>
                            {dirty ? (
                              <Button
                                type="button"
                                size="sm"
                                className="shrink-0"
                                disabled={busy}
                                onClick={() => void saveRow(row)}
                              >
                                {busy ? (
                                  <Loader2 className="w-4 h-4 animate-spin" />
                                ) : (
                                  "Save"
                                )}
                              </Button>
                            ) : null}
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="shrink-0"
                              disabled={busy || !canClear}
                              onClick={() => void clearRow(row)}
                            >
                              Clear
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
