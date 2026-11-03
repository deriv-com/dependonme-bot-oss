import { Navigate } from "react-router-dom";
import { StaleReposView } from "@/src/components/StaleReposView";
import { useAuth } from "@/src/hooks/useAuth";

export function AdminStaleRepos() {
  const { user } = useAuth();
  if (user?.role !== "admin") {
    return <Navigate to="/admin/analytics" replace />;
  }
  return <StaleReposView />;
}
