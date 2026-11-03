/**
 * The user's pinned repo list ("my repos"), kept in localStorage.
 *
 * The backend no longer decides which repos a normal account sees (the OAuth-crawl visibility
 * was unreliable for orgs that never approved the OAuth app). Instead, every repo the user has
 * searched for or visited is remembered here and sent to `GET /repos` as `names=`. Pinning a
 * repo is read-only — PR creation and bulk fix are still access-checked server-side.
 */

const STORAGE_KEY = "dependonme_my_repos";

/** Cap so the `names=` query string stays well under URL limits (~30 chars per full name). */
const MAX_PINNED = 300;

function save(names: string[]) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(names.slice(-MAX_PINNED)));
  } catch {
    // Quota/serialization failures just mean the pin isn't remembered.
  }
}

/** Pinned repo full names (lowercase `owner/repo`), oldest first. */
export function getMyRepoNames(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((n): n is string => typeof n === "string" && n.includes("/"));
  } catch {
    return [];
  }
}

/** Pin repos (idempotent). Call with every repo the user searches for, visits, or gets back from the API. */
export function addMyRepoNames(fullNames: string[]) {
  const current = getMyRepoNames();
  const seen = new Set(current);
  let changed = false;
  for (const name of fullNames) {
    const normalized = name.trim().toLowerCase();
    if (!normalized || !normalized.includes("/") || seen.has(normalized)) continue;
    seen.add(normalized);
    current.push(normalized);
    changed = true;
  }
  if (changed) save(current);
}

/** Unpin a repo. Repos with an active subscription reappear on the next fetch. */
export function removeMyRepoName(fullName: string) {
  const normalized = fullName.trim().toLowerCase();
  const next = getMyRepoNames().filter((n) => n !== normalized);
  save(next);
}
