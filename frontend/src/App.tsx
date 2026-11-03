import { Routes, Route, Navigate, useLocation } from "react-router-dom";
import { AuthProvider, useAuth } from "@/src/hooks/useAuth";
import { ThemeProvider } from "@/src/hooks/useTheme";
import { PublicConfigProvider } from "@/src/hooks/usePublicConfig";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Layout } from "@/src/components/Layout";
import { AdminLayout } from "@/src/components/AdminLayout";
import { Landing } from "@/src/pages/Landing";
import { Dashboard } from "@/src/pages/Dashboard";
import { Repositories } from "@/src/pages/Repositories";
import { Issues } from "@/src/pages/Issues";
import { Settings } from "@/src/pages/Settings";
import { Users } from "@/src/pages/Users";
import { AdminRepositories } from "@/src/pages/AdminRepositories";
import { Analytics } from "@/src/pages/Analytics";
import { Roles } from "@/src/pages/Roles";
import { AuditLog } from "@/src/pages/AuditLog";
import AdminSettings from "@/src/pages/AdminSettings";
import { AdminSlackAlerts } from "@/src/pages/AdminSlackAlerts";
import { AdminStaleRepos } from "@/src/pages/AdminStaleRepos";
import { AuthCallback } from "@/src/pages/AuthCallback";

/** Redirect keeping the query string — deep links like /repos?bulkFix=… must survive. */
function RedirectWithSearch({ to }: { to: string }) {
  const location = useLocation();
  return <Navigate to={`${to}${location.search}`} replace />;
}

function AdminIndexRedirect() {
  const role = (useAuth().user?.role as string) ?? "user";
  return (
    <Navigate
      to={role === "admin" ? "/admin/repositories" : "/admin/analytics"}
      replace
    />
  );
}

function App() {
  return (
    <ThemeProvider>
      <PublicConfigProvider>
        <AuthProvider>
          <TooltipProvider delayDuration={200}>
            <Toaster />
            <Routes>
              {/* Public routes */}
              <Route path="/" element={<Landing />} />
              <Route path="/auth/callback" element={<AuthCallback />} />
              <Route path="/auth/slack/callback" element={<AuthCallback />} />

              {/* Legacy/short deep links (Slack DMs, hand-typed URLs) */}
              <Route
                path="/repos"
                element={<RedirectWithSearch to="/app/repos" />}
              />
              <Route
                path="/issues"
                element={<RedirectWithSearch to="/app/issues" />}
              />

              {/* Client dashboard */}
              <Route path="/app" element={<Layout />}>
                <Route index element={<Dashboard />} />
                <Route path="repos" element={<Repositories />} />
                <Route path="stale" element={<Navigate to="/admin/stale-repos" replace />} />
                <Route path="issues" element={<Issues />} />
                <Route path="settings" element={<Settings />} />
              </Route>

              {/* Admin-only dashboard */}
              <Route path="/admin" element={<AdminLayout />}>
                <Route index element={<AdminIndexRedirect />} />
                <Route path="repositories" element={<AdminRepositories />} />
                <Route path="stale-repos" element={<AdminStaleRepos />} />
                <Route path="settings" element={<AdminSettings />} />
                <Route path="slack-alerts" element={<AdminSlackAlerts />} />
                <Route
                  path="users"
                  element={<Navigate to="/admin/slack-mapping" replace />}
                />
                <Route path="slack-mapping" element={<Users />} />
                <Route path="analytics" element={<Analytics />} />
                <Route path="roles" element={<Roles />} />
                <Route
                  path="outstanding-fixes"
                  element={<Navigate to="/admin/repositories" replace />}
                />
                <Route path="audit" element={<AuditLog />} />
              </Route>

              {/* Fallback */}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </TooltipProvider>
        </AuthProvider>
      </PublicConfigProvider>
    </ThemeProvider>
  );
}

export default App;
