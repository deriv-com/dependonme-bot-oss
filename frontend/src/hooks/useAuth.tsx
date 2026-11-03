import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  type ReactNode,
} from "react";
import type { UserInfo } from "@/src/lib/types";
import {
  getAuthToken,
  setAuthToken,
  getStoredUser,
  setStoredUser,
  clearAuth,
  isAuthenticated as checkAuth,
} from "@/src/lib/auth";
import { getGitHubLoginUrl, exchangeGitHubCode, getUserProfile, logoutSession } from "@/src/lib/api";
import { clearPostLoginRedirect } from "@/src/lib/postLoginRedirect";

/** sessionStorage key for the GitHub OAuth state of the sign-in this tab started. */
export const OAUTH_STATE_KEY = "dependonme_oauth_state";

interface AuthContextType {
  user: UserInfo | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  isLoggingIn: boolean;
  login: () => Promise<void>;
  logout: () => Promise<void>;
  handleCallback: (code: string, state?: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  // Initialize auth state
  useEffect(() => {
    const storedUser = getStoredUser();
    if (storedUser && checkAuth()) {
      setUser(storedUser);
      // Fetch profile to get admin status
      getUserProfile()
        .then((profile) => {
          const updatedUser = {
            ...storedUser,
            is_admin: profile.is_admin,
            is_super_admin: profile.is_super_admin ?? false,
            role: profile.role ?? "user",
          };
          setStoredUser(updatedUser);
          setUser(updatedUser);
        })
        .catch(() => {
          // If profile fetch fails, continue with stored user
        });
    }
    setIsLoading(false);
  }, []);

  // Listen for storage changes (e.g., token cleared in another tab or by API)
  useEffect(() => {
    const handleStorageChange = () => {
      // If token was cleared, update state
      if (!checkAuth()) {
        setUser(null);
      }
    };

    // Check periodically if auth is still valid (handles same-tab localStorage changes)
    const interval = setInterval(() => {
      if (user && !checkAuth()) {
        setUser(null);
      }
    }, 1000);

    window.addEventListener("storage", handleStorageChange);
    return () => {
      window.removeEventListener("storage", handleStorageChange);
      clearInterval(interval);
    };
  }, [user]);

  const login = useCallback(async () => {
    setIsLoggingIn(true);
    try {
      const { auth_url, state } = await getGitHubLoginUrl();
      // The callback page accepts only the state this tab started with (login CSRF protection).
      try {
        sessionStorage.setItem(OAUTH_STATE_KEY, state);
      } catch {
        // Storage blocked: the callback will ask the user to try again.
      }
      // Note: We don't set isLoggingIn to false here because we're redirecting
      // The state will reset when the component unmounts or page reloads
      window.location.href = auth_url;
    } catch (error) {
      console.error("Failed to get login URL:", error);
      setIsLoggingIn(false);
      throw error;
    }
  }, []);

  const logout = useCallback(async () => {
    await logoutSession();
    clearPostLoginRedirect();
    clearAuth();
    setUser(null);
    window.location.href = "/";
  }, []);

  const handleCallback = useCallback(async (code: string, state?: string) => {
    try {
      const response = await exchangeGitHubCode(code, state);
      setAuthToken(response.access_token);
      setStoredUser(response.user);
      setUser(response.user);
      
      // Fetch profile to get admin status
      try {
        const profile = await getUserProfile();
        const updatedUser = {
          ...response.user,
          is_admin: profile.is_admin,
          is_super_admin: profile.is_super_admin ?? false,
          role: profile.role ?? "user",
        };
        setStoredUser(updatedUser);
        setUser(updatedUser);
      } catch (err) {
        // If profile fetch fails, continue with user from callback
        console.warn("Failed to fetch profile:", err);
      }
    } catch (error) {
      console.error("Failed to exchange code:", error);
      throw error;
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated: !!user && checkAuth(),
        isLoading,
        isLoggingIn,
        login,
        logout,
        handleCallback,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
