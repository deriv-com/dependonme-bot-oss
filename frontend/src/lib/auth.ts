/**
 * Authentication utilities.
 */

import type { UserInfo } from "./types";

const AUTH_TOKEN_KEY = "dependonme_token";
const AUTH_USER_KEY = "dependonme_user";

export function getAuthToken(): string | null {
  return localStorage.getItem(AUTH_TOKEN_KEY);
}

export function setAuthToken(token: string): void {
  localStorage.setItem(AUTH_TOKEN_KEY, token);
}

export function removeAuthToken(): void {
  localStorage.removeItem(AUTH_TOKEN_KEY);
}

export function getStoredUser(): UserInfo | null {
  const data = localStorage.getItem(AUTH_USER_KEY);
  if (!data) return null;
  try {
    return JSON.parse(data);
  } catch {
    return null;
  }
}

export function setStoredUser(user: UserInfo): void {
  localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user));
}

export function removeStoredUser(): void {
  localStorage.removeItem(AUTH_USER_KEY);
}

export function clearAuth(): void {
  removeAuthToken();
  removeStoredUser();
  // Clear API cache since it contains user-specific data
  localStorage.removeItem("api_cache");
  localStorage.removeItem("repos_cache");
}

export function isAuthenticated(): boolean {
  return !!getAuthToken();
}
