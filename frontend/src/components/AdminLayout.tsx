import { Outlet, NavLink, useNavigate, useLocation } from "react-router-dom";
import {
  LogOut,
  Menu,
  X,
  Sun,
  Moon,
  BarChart2,
  FolderGit2,
  Hourglass,
  AppWindow,
  Shield,
  FileText,
  Link2,
  Bell,
  Settings,
} from "lucide-react";
import { useState, useMemo, useEffect, useLayoutEffect } from "react";
import { saveReturnPathAfterAuth } from "@/src/lib/postLoginRedirect";
import { useAuth } from "@/src/hooks/useAuth";
import { LoginRequiredView } from "@/src/components/LoginRequiredView";
import { useTheme } from "@/src/hooks/useTheme";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";

const allAdminNavItems = [
  { to: "/admin/repositories", icon: FolderGit2, label: "Repositories", end: false },
  { to: "/admin/stale-repos", icon: Hourglass, label: "Stale Repos", end: false },
  { to: "/admin/slack-alerts", icon: Bell, label: "Slack Alerts", end: false },
  { to: "/admin/slack-mapping", icon: Link2, label: "Slack Mapping", end: false },
  { to: "/admin/analytics", icon: BarChart2, label: "Analytics", end: false },
  { to: "/admin/roles", icon: Shield, label: "Roles", end: false },
  { to: "/admin/audit", icon: FileText, label: "Audit log", end: false },
  { to: "/admin/settings", icon: Settings, label: "Settings", end: false },
];

export function AdminLayout() {
  const { user, logout, isAuthenticated, isLoading } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const role = (user?.role as string) ?? "user";
  const canAccessAdmin = role === "admin" || role === "analytics_viewer";
  const adminNavItems = useMemo(
    () =>
      role === "admin"
        ? allAdminNavItems
        : allAdminNavItems.filter((item) =>
            item.to === "/admin/analytics",
          ),
    [role],
  );

  useLayoutEffect(() => {
    if (isLoading) return;
    if (!isAuthenticated) {
      saveReturnPathAfterAuth(
        `${location.pathname}${location.search}`,
        "replace",
      );
    }
  }, [isLoading, isAuthenticated, location.pathname, location.search]);

  useEffect(() => {
    if (isLoading || !isAuthenticated) return;
    if (!canAccessAdmin) {
      navigate("/app", { replace: true });
    }
  }, [isLoading, isAuthenticated, canAccessAdmin, navigate]);

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <div className="text-center text-muted-foreground text-sm">Loading…</div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return (
      <LoginRequiredView
        title="Sign in to access Admin"
        description="Sign in with GitHub. After authorization, you will return to this admin page."
      />
    );
  }

  if (!canAccessAdmin) {
    return null;
  }

  const logoSrc =
    theme === "dark"
      ? "/asset/images/logo.svg"
      : "/asset/images/logo-light.svg";

  return (
    <div className="min-h-screen flex bg-background">
      {/* Sidebar - Desktop */}
      <aside className="hidden md:flex w-64 h-screen flex-col bg-card border-r border-border fixed left-0 top-0">
        <div className="p-6 border-b border-border flex items-center justify-between">
          <img src={logoSrc} alt="DependOnMe" className="h-10" />
          <Button
            onClick={toggleTheme}
            variant="ghost"
            size="icon-sm"
            title={
              theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
            }
          >
            {theme === "dark" ? (
              <Sun className="w-4 h-4" />
            ) : (
              <Moon className="w-4 h-4" />
            )}
          </Button>
        </div>

        <nav className="flex-1 p-4 overflow-y-auto">
          <ul className="space-y-1">
            {adminNavItems.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center gap-3 px-4 py-3 rounded-lg transition-colors",
                      isActive
                        ? "bg-primary/10 text-primary"
                        : "text-muted-foreground hover:bg-secondary-subtle hover:text-foreground",
                    )
                  }
                >
                  <item.icon className="w-5 h-5 shrink-0" />
                  <span className="font-medium">{item.label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        <div className="px-4 pb-2">
          <NavLink
            to="/app"
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 px-4 py-3 rounded-lg transition-colors",
                isActive
                  ? "bg-primary/10 text-primary"
                  : "text-muted-foreground hover:bg-secondary-subtle hover:text-foreground",
              )
            }
          >
            <AppWindow className="w-5 h-5" />
            <span className="font-medium">App</span>
          </NavLink>
        </div>

        <div className="p-4 border-t border-border">
          <div className="flex items-center gap-3 px-4 py-3">
            <Avatar className="h-8 w-8">
              <AvatarImage src={user?.avatar_url} alt={user?.login} />
              <AvatarFallback>
                {user?.login?.charAt(0).toUpperCase()}
              </AvatarFallback>
            </Avatar>
            <div className="flex-1 min-w-0">
              <p className="font-medium text-sm truncate text-foreground">
                {user?.name || user?.login}
              </p>
              <p className="text-xs text-muted-foreground truncate">
                @{user?.login}
              </p>
            </div>
            <Button
              onClick={logout}
              variant="ghost"
              size="icon-sm"
              title="Logout"
            >
              <LogOut className="w-4 h-4" />
            </Button>
          </div>
        </div>
      </aside>

      {/* Mobile header */}
      <div className="md:hidden fixed top-0 left-0 right-0 z-40 bg-card border-b border-border">
        <div className="flex items-center justify-between px-4 py-3">
          <img src={logoSrc} alt="DependOnMe" className="h-8" />
          <div className="flex items-center gap-1">
            <Button
              onClick={toggleTheme}
              variant="ghost"
              size="icon-sm"
              title={
                theme === "dark"
                  ? "Switch to light mode"
                  : "Switch to dark mode"
              }
            >
              {theme === "dark" ? (
                <Sun className="w-5 h-5" />
              ) : (
                <Moon className="w-5 h-5" />
              )}
            </Button>
            <Button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              variant="ghost"
              size="icon-sm"
            >
              {mobileMenuOpen ? (
                <X className="w-5 h-5" />
              ) : (
                <Menu className="w-5 h-5" />
              )}
            </Button>
          </div>
        </div>

        {mobileMenuOpen && (
          <nav className="px-4 pb-4 bg-card">
            <ul className="space-y-1">
              {adminNavItems.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    onClick={() => setMobileMenuOpen(false)}
                    className={({ isActive }) =>
                      cn(
                        "flex items-center gap-3 px-4 py-3 rounded-lg transition-colors",
                        isActive
                          ? "bg-primary/10 text-primary"
                          : "text-muted-foreground hover:bg-secondary-subtle",
                      )
                    }
                  >
                    <item.icon className="w-5 h-5" />
                    <span>{item.label}</span>
                  </NavLink>
                </li>
              ))}
              <li>
                <NavLink
                  to="/app"
                  onClick={() => setMobileMenuOpen(false)}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center gap-3 px-4 py-3 rounded-lg transition-colors",
                      isActive
                        ? "bg-primary/10 text-primary"
                        : "text-muted-foreground hover:bg-secondary-subtle",
                    )
                  }
                >
                  <AppWindow className="w-5 h-5" />
                  <span>App</span>
                </NavLink>
              </li>
            </ul>
          </nav>
        )}
      </div>

      <main className="flex-1 md:ml-64 md:p-8 p-4 pt-20 md:pt-8 overflow-auto bg-background">
        <Outlet />
      </main>
    </div>
  );
}
