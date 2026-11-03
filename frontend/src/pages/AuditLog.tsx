import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, FileText, ChevronLeft, ChevronRight } from "lucide-react";
import { getAdminAuditLog, ROLE_LABELS, type AdminAuditEntry, type Role } from "@/src/lib/api";
import { useAuth } from "@/src/hooks/useAuth";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Button } from "@/components/ui/button";

const PAGE_SIZE = 20;

function formatDate(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, {
      dateStyle: "short",
      timeStyle: "short",
    });
  } catch {
    return iso;
  }
}

function formatAction(entry: AdminAuditEntry): string {
  if (entry.action === "role_change") {
    const from = entry.from_role ? ROLE_LABELS[entry.from_role as Role] ?? entry.from_role : "—";
    const to = entry.to_role ? ROLE_LABELS[entry.to_role as Role] ?? entry.to_role : "—";
    return `${from} → ${to}`;
  }
  if (entry.action === "fix_deleted") return "Cleared bulk fix";
  if (entry.action === "scan_settings_change" && entry.detail?.trim()) {
    return entry.detail.trim();
  }
  if (entry.action === "scan_settings_change") return "Scan settings updated";
  return entry.action;
}

export function AuditLog() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [entries, setEntries] = useState<AdminAuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);

  const role = (user?.role as string) ?? "user";
  const isAdmin = role === "admin";

  useEffect(() => {
    if (!isAdmin) {
      navigate("/admin", { replace: true });
      return;
    }
  }, [isAdmin, navigate]);

  useEffect(() => {
    let cancelled = false;
    getAdminAuditLog({ limit: 500, offset: 0 })
      .then((data) => {
        if (!cancelled) setEntries(data);
      })
      .catch(() => {
        if (!cancelled) toast.error("Failed to load audit log.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const totalPages = Math.max(1, Math.ceil(entries.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const paginated = entries.slice(
    (currentPage - 1) * PAGE_SIZE,
    currentPage * PAGE_SIZE,
  );

  if (!isAdmin) return null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <FileText className="w-6 h-6" />
          Audit log
        </h1>
        <p className="text-muted-foreground mt-1">
          Admin actions: role changes, scan settings, bulk fix clears, and when they occurred.
        </p>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">Admin actions</CardTitle>
          <p className="text-xs text-muted-foreground">
            Role changes, org scan schedule updates, and bulk fix clears. Newest first.
          </p>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
            </div>
          ) : entries.length === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              No admin actions logged yet.
            </p>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="h-8 text-xs font-medium w-[140px]">Date</TableHead>
                    <TableHead className="h-8 text-xs font-medium">Admin</TableHead>
                    <TableHead className="h-8 text-xs font-medium">Target</TableHead>
                    <TableHead className="h-8 text-xs font-medium">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {paginated.map((e) => (
                    <TableRow key={e.id} className="h-11">
                      <TableCell className="py-1.5 text-xs text-muted-foreground">
                        {formatDate(e.created_at)}
                      </TableCell>
                      <TableCell className="py-1.5 text-sm">
                        @{e.admin_github_username || "—"}
                      </TableCell>
                      <TableCell className="py-1.5 text-sm">
                        {e.action === "scan_settings_change"
                          ? "Org scan (global)"
                          : e.action === "fix_deleted"
                            ? e.target_github_username || e.target_user_id || "—"
                            : e.target_github_username
                              ? `@${e.target_github_username}`
                              : "—"}
                      </TableCell>
                      <TableCell className="py-1.5 text-sm">
                        {formatAction(e)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {entries.length > PAGE_SIZE && (
                <div className="flex items-center justify-between border-t pt-3 mt-3 gap-4 flex-wrap">
                  <p className="text-xs text-muted-foreground">
                    Showing {(currentPage - 1) * PAGE_SIZE + 1}–{Math.min(currentPage * PAGE_SIZE, entries.length)} of {entries.length}
                  </p>
                  <div className="flex items-center gap-1">
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 w-7 p-0"
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      disabled={currentPage <= 1}
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                    </Button>
                    <span className="text-xs text-muted-foreground px-2">
                      Page {currentPage} of {totalPages}
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 w-7 p-0"
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                      disabled={currentPage >= totalPages}
                    >
                      <ChevronRight className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
