import { useState, useEffect, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, Shield, Search, ChevronLeft, ChevronRight, Info } from "lucide-react";
import {
  getAllUsers,
  updateUserRole,
  ROLE_LABELS,
  type AdminUser,
  type Role,
} from "@/src/lib/api";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";

const ROLES: Role[] = ["user", "admin", "analytics_viewer"];
const PAGE_SIZE = 10;

function formatRoleDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
  } catch {
    return iso;
  }
}

export function Roles() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [pendingUpdate, setPendingUpdate] = useState<{
    user: AdminUser;
    newRole: Role;
  } | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);

  const role = (user?.role as string) ?? "user";
  const isAdmin = role === "admin";

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        (u.github_username || "").toLowerCase().includes(q) ||
        (u.name || "").toLowerCase().includes(q) ||
        (u.email || "").toLowerCase().includes(q),
    );
  }, [users, search]);

  const totalPages = Math.max(1, Math.ceil(filteredUsers.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const paginatedUsers = useMemo(
    () =>
      filteredUsers.slice(
        (currentPage - 1) * PAGE_SIZE,
        currentPage * PAGE_SIZE,
      ),
    [filteredUsers, currentPage],
  );

  useEffect(() => {
    setPage((p) => (p > totalPages ? totalPages : p));
  }, [totalPages]);

  useEffect(() => {
    if (!isAdmin) {
      navigate("/admin", { replace: true });
      return;
    }
  }, [isAdmin, navigate]);

  useEffect(() => {
    let cancelled = false;
    getAllUsers()
      .then((data) => {
        if (!cancelled) setUsers(data);
      })
      .catch(() => {
        if (!cancelled) toast.error("Failed to load users.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const handleRoleChange = async (userId: string, newRole: Role) => {
    setPendingUpdate(null);
    setUpdatingId(userId);
    try {
      const result = await updateUserRole(userId, newRole);
      setUsers((prev) =>
        prev.map((u) =>
          u.id === userId
            ? { ...u, role: newRole, role_updated_at: result.role_updated_at ?? u.role_updated_at }
            : u,
        ),
      );
      toast.success("Role updated.");
    } catch {
      toast.error("Failed to update role.");
    } finally {
      setUpdatingId(null);
    }
  };

  if (!isAdmin) return null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <Shield className="w-6 h-6" />
          Roles
        </h1>
        <p className="text-muted-foreground mt-1">
          View and update user roles. Only admins can change roles.
        </p>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-2 flex-wrap">
            <CardTitle className="text-base">All users</CardTitle>
            <Dialog>
              <DialogTrigger asChild>
                <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground gap-1.5">
                  <Info className="h-3.5 w-3.5" />
                  About roles
                </Button>
              </DialogTrigger>
              <DialogContent className="sm:max-w-md">
                <DialogHeader>
                  <DialogTitle>Roles</DialogTitle>
                  <DialogDescription>What each role can do.</DialogDescription>
                </DialogHeader>
                <ul className="space-y-3 text-sm">
                  <li className="rounded-lg border border-slate-500/30 bg-slate-500/10 pl-3 pr-3 py-2.5">
                    <span className="font-semibold text-slate-300">User</span>
                    <p className="text-slate-400 mt-0.5">Default access. Can use the app dashboard (repos, issues, settings). Cannot access the admin area.</p>
                  </li>
                  <li className="rounded-lg border border-blue-500/40 bg-blue-500/10 pl-3 pr-3 py-2.5">
                    <span className="font-semibold text-blue-400">Viewer</span>
                    <p className="text-blue-300/90 mt-0.5">Can only open the admin area and see Analytics. Cannot access Users or Roles.</p>
                  </li>
                  <li className="rounded-lg border border-amber-500/40 bg-amber-500/10 pl-3 pr-3 py-2.5">
                    <span className="font-semibold text-amber-400">Admin</span>
                    <p className="text-amber-200/90 mt-0.5">Full admin. Can access Users, Analytics, and Roles. Can update any user’s role.</p>
                  </li>
                </ul>
              </DialogContent>
            </Dialog>
          </div>
          <div className="relative mt-2 max-w-xs">
            <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search by name or username..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              className="h-8 pl-8 text-sm"
            />
          </div>
        </CardHeader>
        <CardContent className="pt-0">
          {loading ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
            </div>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="h-8 text-xs font-medium">User</TableHead>
                    <TableHead className="h-8 text-xs font-medium w-[140px]">Role</TableHead>
                    <TableHead className="h-8 text-xs font-medium w-[130px]">Last modified</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {paginatedUsers.map((u) => (
                    <TableRow key={u.id} className="h-12">
                      <TableCell className="py-1.5">
                        <div className="flex items-center gap-2">
                          <Avatar className="h-6 w-6">
                            <AvatarImage src={u.avatar_url} />
                            <AvatarFallback className="text-[10px]">
                              {(u.github_username || u.name || "?").charAt(0).toUpperCase()}
                            </AvatarFallback>
                          </Avatar>
                          <div className="min-w-0">
                            <p className="text-sm font-medium truncate">
                              {u.name || u.github_username || "—"}
                            </p>
                            <p className="text-xs text-muted-foreground truncate">
                              @{u.github_username}
                            </p>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="py-1.5">
                        <Select
                          value={u.role}
                          onValueChange={(value) =>
                            setPendingUpdate({ user: u, newRole: value as Role })
                          }
                          disabled={updatingId === u.id}
                        >
                          <SelectTrigger className="h-8 w-[130px] text-xs">
                            {updatingId === u.id ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <SelectValue placeholder="Role" />
                            )}
                          </SelectTrigger>
                          <SelectContent>
                            {ROLES.map((r) => (
                              <SelectItem key={r} value={r} className="text-xs">
                                {ROLE_LABELS[r]}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </TableCell>
                      <TableCell className="py-1.5 text-xs text-muted-foreground">
                        {formatRoleDate(u.role_updated_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {filteredUsers.length > PAGE_SIZE && (
                <div className="flex items-center justify-between border-t pt-3 mt-3 gap-4 flex-wrap">
                  <p className="text-xs text-muted-foreground">
                    Showing {(currentPage - 1) * PAGE_SIZE + 1}–{Math.min(currentPage * PAGE_SIZE, filteredUsers.length)} of {filteredUsers.length}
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
                    {(() => {
                      const show = 2;
                      const nums = new Set<number>([1, totalPages]);
                      for (let i = Math.max(1, currentPage - show); i <= Math.min(totalPages, currentPage + show); i++) {
                        nums.add(i);
                      }
                      const sorted = Array.from(nums).sort((a, b) => a - b);
                      const items: (number | "ellipsis")[] = [];
                      for (let i = 0; i < sorted.length; i++) {
                        if (i > 0 && sorted[i]! - sorted[i - 1]! > 1) items.push("ellipsis");
                        items.push(sorted[i]!);
                      }
                      return items.map((p, idx) =>
                        p === "ellipsis" ? (
                          <span key={`ell-${idx}`} className="h-7 px-2 flex items-center text-xs text-muted-foreground">…</span>
                        ) : (
                          <Button
                            key={p}
                            variant={currentPage === p ? "brand" : "outline"}
                            size="sm"
                            className="h-7 min-w-7 text-xs"
                            onClick={() => setPage(p)}
                          >
                            {p}
                          </Button>
                        ),
                      );
                    })()}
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

      <AlertDialog open={!!pendingUpdate} onOpenChange={(open) => !open && setPendingUpdate(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Update role?</AlertDialogTitle>
            <AlertDialogDescription>
              Change role for <strong>{pendingUpdate?.user.name || pendingUpdate?.user.github_username || "this user"}</strong>{" "}
              (@{pendingUpdate?.user.github_username}) from{" "}
              <strong>{pendingUpdate && ROLE_LABELS[pendingUpdate.user.role as Role]}</strong> to{" "}
              <strong>{pendingUpdate && ROLE_LABELS[pendingUpdate.newRole]}</strong>?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                pendingUpdate &&
                handleRoleChange(pendingUpdate.user.id, pendingUpdate.newRole)
              }
            >
              Confirm
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
