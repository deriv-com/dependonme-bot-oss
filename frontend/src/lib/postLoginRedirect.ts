/**
 * Persist intended URL across GitHub OAuth so Slack deep links (e.g. /app/repos?bulkFix=…)
 * work after login. Prevents open redirects: only same-app paths under /app and /admin.
 */

export const POST_LOGIN_REDIRECT_KEY = "dependonme_post_login_redirect";

const MAX_LEN = 2048;

function isSafeReturnPath(fullPath: string): boolean {
  const trimmed = fullPath.trim();
  if (!trimmed || trimmed.length > MAX_LEN) return false;
  if (trimmed.includes("#")) return false;
  const q = trimmed.indexOf("?");
  const pathname = q >= 0 ? trimmed.slice(0, q) : trimmed;
  const hash = pathname.indexOf("#");
  if (hash >= 0) return false;
  if (!pathname.startsWith("/") || pathname.startsWith("//")) return false;
  if (pathname === "/" || pathname === "/login") return false;
  if (pathname.startsWith("/auth")) return false;
  if (pathname === "/app" || pathname.startsWith("/app/")) return true;
  if (pathname === "/admin" || pathname.startsWith("/admin/")) return true;
  return false;
}

export type SaveRedirectStrategy = "first-wins" | "replace";

/**
 * Store path+query for post-login navigation.
 * - first-wins: used when sending unauthenticated users to the landing page so a Slack deep link
 *   is not overwritten by a later navigation.
 * - replace: used on session expiry (401) so we return to the page the user was on.
 */
export function saveReturnPathAfterAuth(
  pathWithQuery: string,
  strategy: SaveRedirectStrategy = "first-wins",
): void {
  const trimmed = pathWithQuery.trim();
  if (!isSafeReturnPath(trimmed)) return;
  try {
    if (strategy === "first-wins") {
      const existing = localStorage.getItem(POST_LOGIN_REDIRECT_KEY);
      if (existing) return;
    }
    localStorage.setItem(POST_LOGIN_REDIRECT_KEY, trimmed);
  } catch {
    // storage full / disabled
  }
}

/** Read and remove stored path. Returns null if missing or invalid. */
export function consumePostLoginRedirect(): string | null {
  try {
    const raw = localStorage.getItem(POST_LOGIN_REDIRECT_KEY);
    localStorage.removeItem(POST_LOGIN_REDIRECT_KEY);
    if (!raw || !isSafeReturnPath(raw)) return null;
    return raw;
  } catch {
    return null;
  }
}

export function clearPostLoginRedirect(): void {
  try {
    localStorage.removeItem(POST_LOGIN_REDIRECT_KEY);
  } catch {
    /* ignore */
  }
}
