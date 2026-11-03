/**
 * Simple in-memory cache with localStorage persistence for API responses.
 * Cache is invalidated on mutations (add, delete, update operations).
 */

import type {
  SecurityIssueList,
  Repository,
  SecurityIssue,
  RepositoryInfo,
} from "./types";
import type { UserProfile } from "./api";

interface CacheEntry<T> {
  data: T;
  timestamp: number;
  key: string;
}

// Cache TTLs (in milliseconds)
const CACHE_TTL = {
  issues: 5 * 60 * 1000, // 5 minutes
  repos: 10 * 60 * 1000, // 10 minutes
  issue: 2 * 60 * 1000, // 2 minutes for individual issues
  availableRepos: 30 * 60 * 1000, // 30 minutes
  profile: 15 * 60 * 1000, // 15 minutes - profile rarely changes
};

// Cache keys
const CACHE_KEYS = {
  issues: (filters: Record<string, any>) => {
    // Sort keys to ensure consistent cache keys regardless of property order
    const sortedKeys = Object.keys(filters).sort();
    const params = new URLSearchParams();
    sortedKeys.forEach((key) => {
      const value = filters[key];
      if (value !== undefined && value !== null) {
        params.set(key, String(value));
      }
    });
    return `issues:${params.toString()}`;
  },
  allIssues: () => "issues:all", // Cache key for all issues (no filters)
  repos: () => "repos:subscribed",
  issue: (id: string) => `issue:${id}`,
  availableRepos: (page: number, perPage: number) =>
    `availableRepos:${page}:${perPage}`,
  profile: () => "profile:current", // User profile
};

// In-memory cache (faster than localStorage for frequent access)
const memoryCache = new Map<string, CacheEntry<any>>();

// Load cache from localStorage on init
function loadCacheFromStorage() {
  try {
    const stored = localStorage.getItem("api_cache");
    if (stored) {
      const entries = JSON.parse(stored);
      Object.entries(entries).forEach(([key, entry]: [string, any]) => {
        if (entry && entry.timestamp) {
          // Determine appropriate TTL based on cache key prefix
          let ttl = CACHE_TTL.issues; // default
          if (key.startsWith("repos:")) {
            ttl = CACHE_TTL.repos;
          } else if (key.startsWith("issue:")) {
            ttl = CACHE_TTL.issue;
          } else if (key.startsWith("availableRepos:")) {
            ttl = CACHE_TTL.availableRepos;
          } else if (key.startsWith("profile:")) {
            ttl = CACHE_TTL.profile;
          }
          
          const age = Date.now() - entry.timestamp;
          // Allow future timestamps (age can be negative) but check TTL for past timestamps
          if (age < ttl) {
            memoryCache.set(key, entry);
          }
        }
      });
    }
  } catch {
    // Ignore parse errors
  }
}

// Save cache to localStorage (debounced)
let saveTimeout: NodeJS.Timeout | null = null;
function saveCacheToStorage() {
  if (saveTimeout) clearTimeout(saveTimeout);
  saveTimeout = setTimeout(() => {
    try {
      const entries: Record<string, CacheEntry<any>> = {};
      memoryCache.forEach((entry, key) => {
        entries[key] = entry;
      });
      localStorage.setItem("api_cache", JSON.stringify(entries));
    } catch {
      // Ignore storage errors (quota exceeded, etc.)
    }
  }, 1000);
}

// Initialize cache from storage
loadCacheFromStorage();

/**
 * Get cached data if available and not expired
 */
export function getCached<T>(
  cacheType: keyof typeof CACHE_TTL,
  keyGenerator: () => string,
): T | null {
  const key = keyGenerator();
  const entry = memoryCache.get(key);

  if (!entry) {
    return null;
  }

  const ttl = CACHE_TTL[cacheType];
  const age = Date.now() - entry.timestamp;

  if (age > ttl) {
    // Expired, remove from cache
    memoryCache.delete(key);
    return null;
  }

  return entry.data as T;
}

/**
 * Set cached data
 */
export function setCached<T>(
  cacheType: keyof typeof CACHE_TTL,
  keyGenerator: () => string,
  data: T,
): void {
  const key = keyGenerator();
  const entry: CacheEntry<T> = {
    data,
    timestamp: Date.now(),
    key,
  };

  memoryCache.set(key, entry);
  saveCacheToStorage();
}

/**
 * Invalidate cache by pattern
 */
export function invalidateCache(pattern?: string): void {
  if (!pattern) {
    // Clear all cache
    memoryCache.clear();
    try {
      localStorage.removeItem("api_cache");
    } catch {
      // Ignore
    }
    return;
  }

  // Clear matching keys
  const keysToDelete: string[] = [];
  memoryCache.forEach((_, key) => {
    if (key.startsWith(pattern)) {
      keysToDelete.push(key);
    }
  });

  keysToDelete.forEach((key) => memoryCache.delete(key));
  saveCacheToStorage();
}

/**
 * Cache helper functions for specific endpoints
 */
export const cacheHelpers = {
  getAllIssues: () =>
    getCached<SecurityIssue[]>("issues", CACHE_KEYS.allIssues),
  setAllIssues: (data: SecurityIssue[]) =>
    setCached("issues", CACHE_KEYS.allIssues, data),
  
  // Legacy methods (kept for backward compatibility, but will use getAllIssues internally)
  getIssues: (filters: Record<string, any>) =>
    getCached<SecurityIssueList>("issues", () => CACHE_KEYS.issues(filters)),
  setIssues: (filters: Record<string, any>, data: SecurityIssueList) =>
    setCached("issues", () => CACHE_KEYS.issues(filters), data),
  invalidateIssues: () => {
    // Clear both filtered cache and all issues cache
    invalidateCache("issues:");
  },

  getRepos: () => getCached<Repository[]>("repos", CACHE_KEYS.repos),
  setRepos: (data: Repository[]) => setCached("repos", CACHE_KEYS.repos, data),
  invalidateRepos: () => invalidateCache("repos:"),

  getIssue: (id: string) =>
    getCached<SecurityIssue>("issue", () => CACHE_KEYS.issue(id)),
  setIssue: (id: string, data: SecurityIssue) =>
    setCached("issue", () => CACHE_KEYS.issue(id), data),
  invalidateIssue: (id: string) => invalidateCache(`issue:${id}`),

  getAvailableRepos: (page: number, perPage: number) =>
    getCached<RepositoryInfo[]>("availableRepos", () =>
      CACHE_KEYS.availableRepos(page, perPage),
    ),
  setAvailableRepos: (page: number, perPage: number, data: RepositoryInfo[]) =>
    setCached(
      "availableRepos",
      () => CACHE_KEYS.availableRepos(page, perPage),
      data,
    ),
  invalidateAvailableRepos: () => invalidateCache("availableRepos:"),

  getProfile: () => getCached<UserProfile>("profile", CACHE_KEYS.profile),
  setProfile: (data: UserProfile) =>
    setCached("profile", CACHE_KEYS.profile, data),
  invalidateProfile: () => invalidateCache("profile:"),
};

