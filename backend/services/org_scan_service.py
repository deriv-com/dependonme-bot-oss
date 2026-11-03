"""Organization-wide security scanning using a dedicated GitHub PAT (Phase 2)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import HTTPException

from config import Settings, get_settings
from models.json_store import (
    bulk_fix_suggestions_store,
    fix_suggestions_store,
    generate_id,
    now_iso,
    org_scan_issue_repo_map_store,
    org_scan_issues_snapshot_store,
    org_scan_progress_store,
    org_scan_repos_snapshot_store,
    repositories_store,
    security_issues_store,
    subscriptions_store,
)
from services.github_service import (
    GitHubService,
    RepositoryArchivedError,
    collaborator_user_eligible_admin_or_security_merge,
    collaborator_user_to_maintainer_dict,
)
from services.scanner_service import ScannerService

logger = logging.getLogger(__name__)

# Returned from _upsert_and_scan_repo when cancel is detected — loop must stop, not advance to next repo.
ORG_SCAN_CANCELLED_SENTINEL = "__org_scan_cancelled__"

# If GCS says ``scanning`` but heartbeat is older than this, no live worker is updating progress.
_ORG_SCAN_STALE_HEARTBEAT_SECONDS = 90.0
_ORG_SCAN_HEARTBEAT_INTERVAL_SECONDS = 30.0


def _age_seconds_from_iso(iso_ts: str) -> float:
    """Age in seconds for timestamps from :func:`models.json_store.now_iso` (naive UTC)."""
    from datetime import timezone

    raw = (iso_ts or "").strip()
    if not raw:
        return float("inf")
    if raw.endswith("Z"):
        raw = raw[:-1]
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return float("inf")
    if dt.tzinfo is not None:
        return (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds()
    return (datetime.utcnow() - dt).total_seconds()


def maybe_clear_stale_org_scan_progress(org_scan_service: "OrgScanService") -> None:
    """Clear ``scanning`` in GCS when no worker is alive (restart, crash, scaled-to-zero).

    Live workers patch ``heartbeat_at`` every ~30s. With multiple API replicas, a fresh
    heartbeat can mean another instance is scanning — see ``Settings.org_scan_multi_instance``.

    With a single replica (default), if this process has no running scan task but GCS says
    ``scanning``, we always clear. Otherwise a killed process leaves a fresh heartbeat for up to
    ~90s and the admin UI stays stuck on "in progress" after restart.
    """
    doc = org_scan_progress_store.get()
    if not isinstance(doc, dict) or not doc.get("scanning"):
        return

    t = org_scan_service._scan_task
    if t is not None and not t.done():
        return

    if get_settings().org_scan_multi_instance:
        hb = doc.get("heartbeat_at")
        if isinstance(hb, str) and hb.strip():
            if _age_seconds_from_iso(hb) <= _ORG_SCAN_STALE_HEARTBEAT_SECONDS:
                return

    try:
        # Do not set ``error`` — that field is for real scan failures and renders in red on the admin UI.
        org_scan_progress_store.patch(
            {
                "scanning": False,
                "cancel_requested": False,
                "current_full_name": None,
                "error": None,
                "heartbeat_at": None,
                "repos_completed": 0,
                "repos_total": 0,
                "last_completed_full_name": None,
                "started_at": None,
                "completed_full_names": [],
                "scan_batch_run_id": None,
            }
        )
        logger.info("Cleared stale org-scan progress (heartbeat / task check)")
    except Exception:
        logger.exception("Failed to clear stale org-scan progress")


def _parse_github_pull_number(url: str) -> int | None:
    """Extract PR number from a github.com pull URL."""
    if not url or not isinstance(url, str):
        return None
    m = re.search(r"/pull/(\d+)", url, re.IGNORECASE)
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return None
    return None


def _filter_excluded_maintainer_users(
    maintainers: List[Dict[str, Any]],
    excluded_logins: Set[str],
) -> List[Dict[str, Any]]:
    """Drop excluded user entries (e.g. org PAT test account); keep teams."""
    out: List[Dict[str, Any]] = []
    for m in maintainers:
        if m.get("kind") == "user":
            login = (m.get("login") or "").strip().lower()
            if login in excluded_logins:
                continue
        out.append(m)
    return out


def _merge_commit_authors_into_maintainers(
    maintainers: List[Dict[str, Any]],
    contributor_logins: List[str],
    raw_collaborator_users: List[Dict[str, Any]],
    excluded_logins: Set[str],
) -> List[Dict[str, Any]]:
    """Append top contributors (by commits) who have admin or security role but were not already listed."""
    user_keys = {
        (m.get("login") or "").strip().lower()
        for m in maintainers
        if m.get("kind") == "user" and (m.get("login") or "").strip()
    }
    collab_by_login = {
        (u.get("login") or "").strip().lower(): u
        for u in raw_collaborator_users
        if isinstance(u, dict) and (u.get("login") or "").strip()
    }
    out = list(maintainers)
    for raw in contributor_logins:
        lk = (raw or "").strip().lower()
        if not lk or lk in excluded_logins or lk in user_keys:
            continue
        u = collab_by_login.get(lk)
        if not u or not collaborator_user_eligible_admin_or_security_merge(u):
            continue
        entry = collaborator_user_to_maintainer_dict(u)
        if not entry:
            continue
        out.append(entry)
        user_keys.add(lk)
    out.sort(
        key=lambda m: (
            0 if (m.get("permissions") or {}).get("admin") else 1,
            0 if m.get("kind") == "user" else 1,
            (m.get("login") or "").lower(),
        )
    )
    return out


def _is_likely_github_bot_login(login: str) -> bool:
    s = (login or "").strip().lower()
    if not s:
        return True
    if s.endswith("[bot]"):
        return True
    return s in ("dependabot", "renovate", "renovate-bot")


def _maintainer_display_logins_from_contributor_api(
    contributor_logins: List[str],
    excluded_logins: Set[str],
    max_display: int = 3,
) -> List[str]:
    """First ``max_display`` contributor logins (recent-commit order from stats API), excluding excluded/bots."""
    out: List[str] = []
    seen: set[str] = set()
    for raw in contributor_logins:
        if not raw:
            continue
        login = raw.strip()
        lk = login.lower()
        if lk in excluded_logins or _is_likely_github_bot_login(login):
            continue
        if lk in seen:
            continue
        seen.add(lk)
        out.append(login)
        if len(out) >= max_display:
            break
    return out


def _all_org_scanned_repository_ids() -> Set[str]:
    """Every repository id marked ``org_scan_included`` (full admin table, not just this run)."""
    return {
        r["id"]
        for r in repositories_store.get_all()
        if r.get("org_scan_included") and r.get("id")
    }


def _remove_repo_from_org_scan_progress_metadata(full_name: str) -> None:
    """Remove a repo name from in-progress scan progress (best-effort; avoids stale UI lists)."""
    fn = (full_name or "").strip()
    if not fn:
        return
    doc = org_scan_progress_store.get()
    if not isinstance(doc, dict):
        return
    patch: Dict[str, Any] = {}
    prev = list(doc.get("completed_full_names") or [])
    if fn in prev:
        patch["completed_full_names"] = [x for x in prev if x != fn]
    if (doc.get("current_full_name") or "").strip() == fn:
        patch["current_full_name"] = None
    if patch:
        org_scan_progress_store.patch(patch)


def _remove_repository_from_org_scan_repos_snapshot(repository_id: str) -> None:
    """Drop one repo row from the cached admin org-repos table (GCS) after purge."""
    rid = (repository_id or "").strip()
    if not rid:
        return
    doc = org_scan_repos_snapshot_store.get()
    if not isinstance(doc, dict):
        return
    repos = doc.get("repos")
    if not isinstance(repos, list):
        return
    new_repos = [r for r in repos if isinstance(r, dict) and (r.get("id") or "") != rid]
    if len(new_repos) == len(repos):
        return
    org_scan_repos_snapshot_store.set({"updated_at": now_iso(), "repos": new_repos})


async def purge_repository_data(repository_id: str) -> None:
    """Delete all application data for a repository and scrub derived snapshots (no orphan rows)."""
    rec = repositories_store.get_by_id(repository_id)
    if not rec:
        return
    full_name = (rec.get("full_name") or "").strip()
    if full_name:
        try:
            from services.maintainers_registry import remove_repo_from_maintainers_registry

            remove_repo_from_maintainers_registry(full_name)
        except Exception:
            logger.exception(
                "remove_repo_from_maintainers_registry failed for %s (non-fatal)",
                full_name,
            )
    for sub in subscriptions_store.find_many(repository_id=repository_id):
        subscriptions_store.delete(sub["id"])
    issues = security_issues_store.find_many(repository_id=repository_id)
    for issue in issues:
        fix_suggestions_store.delete_many(issue_id=issue["id"])
    bulk_fix_suggestions_store.delete_many(repository_id=repository_id)
    security_issues_store.delete_many(repository_id=repository_id)
    if full_name:
        try:
            from services.analytics_service import (
                clear_analytics_doc_silent_scan_progress_for_repo,
                strip_repository_from_monthly_analytics,
            )

            strip_repository_from_monthly_analytics(full_name)
            clear_analytics_doc_silent_scan_progress_for_repo(full_name)
        except Exception:
            logger.exception(
                "Analytics cleanup failed for %s (non-fatal)",
                full_name,
            )
        try:
            _remove_repo_from_org_scan_progress_metadata(full_name)
        except Exception:
            logger.exception(
                "org_scan_progress metadata cleanup failed for %s (non-fatal)",
                full_name,
            )
    try:
        from services.org_scan_slack_digest import (
            remove_repository_from_org_scan_slack_digest,
        )

        await remove_repository_from_org_scan_slack_digest(repository_id, get_settings())
    except Exception:
        logger.exception(
            "remove_repository_from_org_scan_slack_digest failed for %s (non-fatal)",
            repository_id,
        )
    repositories_store.delete(repository_id)
    try:
        remaining_org_ids = _all_org_scanned_repository_ids()
        rebuild_org_scan_json_snapshots(remaining_org_ids)
    except Exception:
        logger.exception("rebuild_org_scan_json_snapshots after purge (non-fatal)")
    try:
        _remove_repository_from_org_scan_repos_snapshot(repository_id)
    except Exception:
        logger.exception("org_scan_repos snapshot strip after purge (non-fatal)")
    try:
        subscriptions_store.invalidate_cache()
        security_issues_store.invalidate_cache()
        fix_suggestions_store.invalidate_cache()
        bulk_fix_suggestions_store.invalidate_cache()
        repositories_store.invalidate_cache()
    except Exception:
        logger.exception("invalidate_cache after purge (non-fatal)")


def rebuild_org_scan_json_snapshots(org_repo_ids: Set[str]) -> None:
    """Persist issues list + issue_id → repo full_name maps for org-scanned repositories."""
    if not org_repo_ids:
        org_scan_issues_snapshot_store.set({"updated_at": now_iso(), "issues": []})
        org_scan_issue_repo_map_store.set({"updated_at": now_iso(), "map": {}})
        return

    all_issues = security_issues_store.find_many()
    issues = [
        i
        for i in all_issues
        if i.get("repository_id") in org_repo_ids and i.get("status") != "dismissed"
    ]
    issue_map: Dict[str, str] = {}
    for i in issues:
        rid = i.get("repository_id")
        repo = repositories_store.get_by_id(rid) if rid else None
        fn = (repo or {}).get("full_name", "")
        issue_map[i["id"]] = fn

    org_scan_issues_snapshot_store.set({"updated_at": now_iso(), "issues": issues})
    org_scan_issue_repo_map_store.set({"updated_at": now_iso(), "map": issue_map})


def _full_name_from_gh(gh: Dict[str, Any]) -> str:
    return (gh.get("full_name") or f"{gh['owner']['login']}/{gh['name']}").strip()


def _org_scan_repo_sort_keys_by_open_issues() -> Dict[str, Tuple[int, int, int, int, int, str]]:
    """Map lowercased ``full_name`` → sort tuple: repositories with more severe open issues scan first."""
    tallies: Dict[str, Dict[str, int]] = {}
    for issue in security_issues_store.find_many():
        if issue.get("status") == "dismissed":
            continue
        rid = issue.get("repository_id")
        if not rid:
            continue
        repo = repositories_store.get_by_id(rid)
        if not repo or not repo.get("org_scan_included"):
            continue
        fn = (repo.get("full_name") or "").strip().lower()
        if not fn:
            continue
        if fn not in tallies:
            tallies[fn] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        sev = (issue.get("severity") or "medium").lower()
        if sev in tallies[fn]:
            tallies[fn][sev] += 1
    out: Dict[str, Tuple[int, int, int, int, int, str]] = {}
    for fn, d in tallies.items():
        tot = d["critical"] + d["high"] + d["medium"] + d["low"]
        out[fn] = (
            -d["critical"],
            -d["high"],
            -d["medium"],
            -d["low"],
            -tot,
            fn,
        )
    return out


class OrgScanService:
    """Discover org repositories, resolve Security-tab maintainers, run security scans."""

    def __init__(
        self,
        settings: Settings,
        github_service: GitHubService,
        scanner_service: ScannerService,
        notification_service: Any = None,
    ):
        self.settings = settings
        self.github_service = github_service
        self.scanner_service = scanner_service
        self.notification_service = notification_service
        self._run_lock = asyncio.Lock()
        self._scan_task: Optional[asyncio.Task] = None
        self._single_repo_rescan_tasks: Dict[str, asyncio.Task] = {}

    async def _get_org_scan_token(self, org: Optional[str] = None) -> str:
        """Get token for org-scan operations (GitHub App per-org installation, or PAT fallback).

        Uses github_service.get_org_scan_token(org), which resolves the correct GitHub App
        installation token for ``org`` (falling back to PAT when the App is not configured).
        """
        return await self.github_service.get_org_scan_token(org)

    def _org_scan_auth_available(self) -> bool:
        """Sync check: is any org-scan credential configured (GitHub App or PAT)?

        Does not make a network call — used by sync guards that cannot await a token fetch.
        """
        svc = getattr(self.github_service, "github_app_auth_service", None)
        if svc is not None and svc.is_github_app_configured():
            return True
        return bool((self.settings.github_org_scan_token or "").strip())

    def _effective_org_scan_max_repos_per_org(self) -> int:
        """Resolve per-org repo cap for this run.

        ``ORG_SCAN_ONE_REPO_PER_ORG=true`` forces a single repo per org and is intended
        for fast preview runs that still exercise normal completion/finalization.
        """
        if bool(getattr(self.settings, "org_scan_one_repo_per_org", False)):
            return 1
        return int(getattr(self.settings, "org_scan_max_repos_per_org", 0) or 0)

    def _progress_doc(self, **updates: Any) -> Dict[str, Any]:
        cur = org_scan_progress_store.get()
        base: Dict[str, Any] = {
            "scanning": False,
            "started_at": None,
            "updated_at": now_iso(),
            "current_full_name": None,
            "repos_completed": 0,
            "repos_total": 0,
            "last_completed_full_name": None,
            "completed_full_names": [],
            "error": None,
            # Persisted so POST /cancel works across workers / container instances (not in-memory only).
            "cancel_requested": False,
            # Must survive each _write_progress (patched by _org_scan_heartbeat_loop); else stale
            # cleanup clears scanning while a worker is still running (multi-instance or GET on idle worker).
            "heartbeat_at": None,
            # Identifies one org scan run (stale-archive DM log rows reference it).
            "scan_batch_run_id": None,
        }
        if isinstance(cur, dict):
            base.update({k: v for k, v in cur.items() if k in base})
        base.update(updates)
        base["updated_at"] = now_iso()
        return base

    def _write_progress(self, **updates: Any) -> None:
        doc = self._progress_doc(**updates)
        # If another worker (or patch from POST /cancel) set cancel_requested, do not wipe it
        # when this process writes progress — stale merges were dropping the flag.
        latest = org_scan_progress_store.get()
        if (
            isinstance(latest, dict)
            and latest.get("cancel_requested")
            and updates.get("cancel_requested") is not False
        ):
            doc["cancel_requested"] = True
        if updates.get("scanning") is False:
            doc["heartbeat_at"] = None
        org_scan_progress_store.set(doc)

    def is_scanning(self) -> bool:
        doc = org_scan_progress_store.get()
        return bool(isinstance(doc, dict) and doc.get("scanning"))

    def has_active_scan_task(self) -> bool:
        """True when this process still has a running asyncio org-scan task (source of truth vs GCS)."""
        t = self._scan_task
        return t is not None and not t.done()

    def _is_cancel_requested(self) -> bool:
        doc = org_scan_progress_store.get()
        return bool(isinstance(doc, dict) and doc.get("cancel_requested"))

    def mark_scan_queued(self) -> None:
        """Persist in-progress state before the worker starts (instant UI + survives refresh).

        Uses :meth:`DocumentStore.set` with a full document so counters never inherit stale
        ``repos_completed`` / ``repos_total`` from the previous run via merge bugs.
        """
        doc: Dict[str, Any] = {
            "scanning": True,
            "started_at": now_iso(),
            "updated_at": now_iso(),
            "current_full_name": "Discovering repositories…",
            "repos_completed": 0,
            "repos_total": 0,
            "last_completed_full_name": None,
            "completed_full_names": [],
            "error": None,
            "cancel_requested": False,
            "heartbeat_at": None,
            "scan_batch_run_id": str(uuid.uuid4()),
        }
        org_scan_progress_store.set(doc)
        try:
            from services.maintainers_registry import reset_maintainers_registry_for_new_scan

            reset_maintainers_registry_for_new_scan()
        except Exception:
            logger.exception("mark_scan_queued: reset maintainers registry failed")
        try:
            from services.org_scan_slack_digest import (
                queue_org_scan_slack_digest_parents_for_stale_termination,
            )

            queue_org_scan_slack_digest_parents_for_stale_termination(self.settings)
        except Exception:
            logger.exception(
                "mark_scan_queued: queue stale Slack digest termination + reset failed"
            )

    def request_cancel_scan(self) -> bool:
        """Ask the in-progress org scan to stop (cooperative flag + asyncio task cancel).

        Uses DocumentStore.patch so a concurrent scan progress write cannot overwrite the flag
        (merge in GCS instead of read-modify-set via _write_progress).
        Cancels the running asyncio task so the scan stops at the next ``await`` on this instance.

        If GCS says ``scanning`` is false but a task is still running (desync), we still cancel
        the task so the UI can recover.
        """
        t = self._scan_task
        if t is not None and not t.done():
            try:
                org_scan_progress_store.patch({"cancel_requested": True})
            except Exception:
                logger.exception("request_cancel_scan: patch cancel_requested failed")
            self._cancel_scan_task()
            return True
        if not self.is_scanning():
            return False
        org_scan_progress_store.patch({"cancel_requested": True})
        self._cancel_scan_task()
        return True

    def _cancel_scan_task(self) -> None:
        t = self._scan_task
        if t is not None and not t.done():
            t.cancel()

    async def cancel_running_scan_and_wait(self, timeout: float = 180.0) -> bool:
        """Cancel any in-flight org scan on this worker and wait for the task to finish.

        Call this before :meth:`mark_scan_queued` so a new run always begins with
        ``repos_completed`` / ``repos_total`` reset in GCS and no old task overwriting
        progress mid-run.

        Returns ``False`` if the task did not finish within *timeout* seconds.
        """
        t = self._scan_task
        if t is not None and not t.done():
            try:
                org_scan_progress_store.patch({"cancel_requested": True})
            except Exception:
                logger.exception("cancel_running_scan_and_wait: patch cancel_requested failed")
            self._cancel_scan_task()
            done, pending = await asyncio.wait([t], timeout=timeout)
            if pending:
                logger.error(
                    "Org scan task still running after %ss (cancel requested)",
                    timeout,
                )
                return False
        maybe_clear_stale_org_scan_progress(self)
        return True

    async def _org_scan_heartbeat_loop(self, stop: asyncio.Event) -> None:
        """Write ``heartbeat_at`` to GCS every ~30s so admins can detect dead workers."""
        try:
            org_scan_progress_store.patch({"heartbeat_at": now_iso()})
        except Exception:
            logger.exception("org scan initial heartbeat failed")
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=_ORG_SCAN_HEARTBEAT_INTERVAL_SECONDS)
                return
            except asyncio.TimeoutError:
                try:
                    org_scan_progress_store.patch({"heartbeat_at": now_iso()})
                except Exception:
                    logger.exception("org scan heartbeat patch failed")

    def start_background_scan(self) -> None:
        """Run :meth:`run_full_org_scan` as an asyncio task (replaces Starlette BackgroundTasks)."""
        if self._scan_task is not None and not self._scan_task.done():
            return

        async def _runner() -> None:
            try:
                await self.run_full_org_scan()
            except asyncio.CancelledError:
                logger.info("Org scan task cancelled (asyncio.CancelledError)")
                raise
            finally:
                self._scan_task = None

        self._scan_task = asyncio.create_task(_runner())

    async def join_background_scan_task(self) -> None:
        """Await the org-scan asyncio task started by :meth:`start_background_scan`, if any."""
        t = self._scan_task
        if t is not None:
            await t

    async def await_idle_single_repo_rescans(self, timeout: float = 300.0) -> bool:
        """Wait for in-flight per-repository org rescans so a full org scan can acquire the lock."""
        deadline = time.monotonic() + timeout
        while True:
            pending = [t for t in self._single_repo_rescan_tasks.values() if not t.done()]
            if not pending:
                return True
            if time.monotonic() >= deadline:
                return False
            rem = min(1.0, max(0.0, deadline - time.monotonic()))
            await asyncio.wait(pending, timeout=rem)

    def start_single_repo_rescan_background(self, repository_id: str) -> Dict[str, Any]:
        """Queue a single-org repository rescan (maintainers + security scan + snapshots)."""
        rid = (repository_id or "").strip()
        if not rid:
            return {"ok": False, "error": "invalid_id"}
        if not self._org_scan_auth_available():
            return {"ok": False, "error": "no_token"}
        rec = repositories_store.get_by_id(rid)
        if not rec or not rec.get("org_scan_included"):
            return {"ok": False, "error": "not_found"}
        if self.is_scanning():
            return {"ok": False, "error": "org_scan_in_progress"}
        if self.has_active_scan_task():
            return {"ok": False, "error": "org_scan_in_progress"}
        existing_task = self._single_repo_rescan_tasks.get(rid)
        if existing_task is not None and not existing_task.done():
            return {"ok": False, "error": "already_running"}

        async def _runner() -> None:
            try:
                await self._rescan_single_org_repository_impl(rid)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "Single-repo org rescan failed for repository_id=%s", rid
                )
            finally:
                self._single_repo_rescan_tasks.pop(rid, None)

        self._single_repo_rescan_tasks[rid] = asyncio.create_task(_runner())
        return {"ok": True}

    async def _rescan_single_org_repository_impl(self, repository_id: str) -> None:
        if not self._org_scan_auth_available():
            logger.error("Single-repo rescan: org scan token not configured")
            return
        rec = repositories_store.get_by_id(repository_id)
        if not rec or not rec.get("org_scan_included"):
            logger.warning(
                "Single-repo rescan: repository not found or not org-scanned (%s)",
                repository_id,
            )
            return
        owner = (rec.get("owner") or "").strip()
        name = (rec.get("name") or "").strip()
        if not owner or not name:
            return
        token = await self._get_org_scan_token(owner)

        async with self._run_lock:
            if self.is_scanning() or self.has_active_scan_task():
                logger.info(
                    "Single-repo rescan skipped (org scan active) for %s/%s",
                    owner,
                    name,
                )
                return
            try:
                gh = await self.github_service.get_repository(owner, name, token)
            except HTTPException as e:
                logger.error(
                    "Single-repo rescan: GitHub repo fetch failed for %s/%s: %s",
                    owner,
                    name,
                    e.detail,
                )
                return
            except Exception:
                logger.exception(
                    "Single-repo rescan: GitHub repo fetch failed for %s/%s",
                    owner,
                    name,
                )
                return

            scanned_ids: Set[str] = set()
            errors: List[str] = []
            try:
                repo_id = await self._upsert_and_scan_repo(gh, token, scanned_ids, errors)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "Single-repo rescan: _upsert_and_scan_repo failed for %s/%s",
                    owner,
                    name,
                )
                return

            for msg in errors:
                logger.warning("Single-repo rescan %s/%s: %s", owner, name, msg)

            if repo_id == ORG_SCAN_CANCELLED_SENTINEL:
                logger.info(
                    "Single-repo rescan: cancel sentinel for %s/%s (unexpected)",
                    owner,
                    name,
                )
                return
            self.flush_snapshots(scanned_ids)

    def build_repo_docs(self, scanned_ids: Set[str]) -> List[Dict[str, Any]]:
        """Build admin snapshot rows for a set of repository ids (sorted by full_name)."""
        repo_docs: List[Dict[str, Any]] = []
        for rid in sorted(
            scanned_ids,
            key=lambda i: (
                repositories_store.get_by_id(i) or {}
            ).get("full_name", ""),
        ):
            r = repositories_store.get_by_id(rid)
            if not r or not r.get("org_scan_included"):
                continue
            counts = self._issue_counts(rid)
            repo_docs.append(
                {
                    "id": r["id"],
                    "github_id": r.get("github_id"),
                    "full_name": r.get("full_name", ""),
                    "owner": r.get("owner", ""),
                    "name": r.get("name", ""),
                    "private": r.get("private", False),
                    "default_branch": r.get("default_branch", "main"),
                    "maintainers": r.get("maintainers") or [],
                    "maintainer_display_logins": r.get("maintainer_display_logins") or [],
                    "slack_mention_ignore_logins": r.get("slack_mention_ignore_logins") or [],
                    "maintainer_opt_out_logins": r.get("maintainer_opt_out_logins") or [],
                    "last_scan_at": r.get("last_scan_at"),
                    "last_maintainers_sync_at": r.get("last_maintainers_sync_at"),
                    "open_issues_total": counts["total"],
                    "counts": counts,
                    "workflow_status": self._repo_workflow_status(rid),
                }
            )
        return repo_docs

    def flush_snapshots(self, scanned_ids: Set[str]) -> None:
        """Persist admin repo table + issue JSON snapshots.

        Always includes **all** org-scanned repos in the DB, not only ``scanned_ids`` from this run,
        so a partial rescan does not shrink the UI from ~1k rows down to the current progress.
        """
        display_ids = _all_org_scanned_repository_ids() | set(scanned_ids)
        org_scan_repos_snapshot_store.set(
            {
                "updated_at": now_iso(),
                "repos": self.build_repo_docs(display_ids),
            }
        )
        rebuild_org_scan_json_snapshots(display_ids)

    async def _prune_stale_org_repositories_for_scan(
        self,
        orgs: List[str],
        active_full_names_lower: Set[str],
    ) -> List[str]:
        """Remove archived org-scan records; update stored full_name when GitHub renamed the repo.

        GitHub includes ``"archived": true`` on repository objects (REST). We only remove a stored
        repo when the API confirms it is archived. Rows missing from ``active_full_names_lower`` but
        still active under another name (same ``github_id``) are updated.

        ``active_full_names_lower`` must be the complete non-archived set for configured orgs
        (before any per-org preview cap).
        """
        errs: List[str] = []
        orgs_lower = {o.strip().lower() for o in orgs if o and o.strip()}
        if not orgs_lower:
            return errs

        for r in list(repositories_store.get_all()):
            if not r.get("org_scan_included") or not r.get("id"):
                continue
            owner = (r.get("owner") or "").strip()
            name = (r.get("name") or "").strip()
            fn = (r.get("full_name") or "").strip()
            if not owner or not name:
                continue
            if owner.lower() not in orgs_lower:
                continue
            if fn.lower() in active_full_names_lower:
                continue

            try:
                token = await self._get_org_scan_token(owner)
                gh = await self.github_service.get_repository(owner, name, token)
            except HTTPException as e:
                if e.status_code == 404:
                    logger.info(
                        "Org prune: %s/%s not found on GitHub (skip)",
                        owner,
                        name,
                    )
                else:
                    msg = f"{owner}/{name}: {e.detail}"
                    errs.append(msg)
                    logger.warning("Org prune: %s", msg)
                continue
            except Exception as exc:
                errs.append(f"{owner}/{name}: {exc!s}")
                logger.exception("Org prune: fetch failed for %s/%s", owner, name)
                continue

            if gh.get("archived"):
                await purge_repository_data(r["id"])
                logger.info(
                    "Org prune: removed archived repository %s",
                    fn or f"{owner}/{name}",
                )
                continue

            gh_id = gh.get("id")
            stored_gh_id = r.get("github_id")
            if gh_id is None or stored_gh_id is None:
                continue
            try:
                same = int(gh_id) == int(stored_gh_id)
            except (TypeError, ValueError):
                same = gh_id == stored_gh_id
            if not same:
                continue

            new_owner = gh["owner"]["login"]
            new_name = gh["name"]
            new_fn = (gh.get("full_name") or f"{new_owner}/{new_name}").strip()
            if new_fn.lower() != fn.lower():
                repositories_store.update(
                    r["id"],
                    {
                        "owner": new_owner,
                        "name": new_name,
                        "full_name": new_fn,
                    },
                )
                logger.info("Org prune: updated renamed repository %s -> %s", fn, new_fn)

        return errs

    async def run_full_org_scan(self) -> Dict[str, Any]:
        """Scan all configured organizations; flush snapshot after each repo for live UI progress.

        Expects ``mark_scan_queued()`` to have been called from the HTTP layer so progress is
        visible immediately. Do not short-circuit on ``is_scanning()`` — that flag is already true.

        Can be stopped via :meth:`request_cancel_scan` (GCS flag + ``asyncio.Task.cancel``).
        """
        scanned_ids: Set[str] = set()
        try:
            result = await self._run_full_org_scan_locked(scanned_ids)
        except asyncio.CancelledError:
            logger.info("Organization scan cancelled; clearing progress state")
            self._write_progress(
                scanning=False,
                current_full_name=None,
                cancel_requested=False,
                error=None,
            )
            try:
                if scanned_ids:
                    self.flush_snapshots(scanned_ids)
            except Exception:
                logger.exception("flush_snapshots after cancel failed")
            raise
        if isinstance(result, dict) and result.get("ok") and not result.get("cancelled"):
            try:
                from services.email_slack_mapping import match_unmapped_maintainers

                summary = await match_unmapped_maintainers(self)
                logger.info("GitHub to Slack email match after scan: %s", summary)
            except Exception:
                logger.exception("GitHub to Slack email match after scan failed")
        return result

    async def _run_full_org_scan_locked(self, scanned_ids: Set[str]) -> Dict[str, Any]:
        async with self._run_lock:
            # Per-org installation tokens are resolved per org/repo below (each org has its own
            # GitHub App installation); here we only verify a credential is configured at all.
            if not self._org_scan_auth_available():
                self._write_progress(
                    scanning=False,
                    current_full_name=None,
                    repos_completed=0,
                    repos_total=0,
                    error="Organization scan token is not configured on the server.",
                    cancel_requested=False,
                )
                return {
                    "ok": False,
                    "error": "GITHUB_ORG_SCAN_TOKEN is not configured",
                    "repos_scanned": 0,
                    "orgs": [],
                }

            stop_hb = asyncio.Event()
            hb_task = asyncio.create_task(self._org_scan_heartbeat_loop(stop_hb))
            slack_digest_outcome = "completed"
            preview_slack_finalized_orgs: Set[str] = set()
            try:
                if self.notification_service is not None:
                    try:
                        from services.org_scan_slack_digest import (
                            flush_queued_org_scan_slack_parent_terminations,
                        )

                        await flush_queued_org_scan_slack_parent_terminations(
                            self.notification_service, self.settings
                        )
                    except Exception:
                        logger.exception(
                            "flush_queued_org_scan_slack_parent_terminations failed"
                        )
                # Refresh label while listing (started_at preserved via _progress_doc merge)
                self._write_progress(
                    scanning=True,
                    current_full_name="Discovering repositories…",
                    repos_completed=0,
                    repos_total=0,
                    last_completed_full_name=None,
                    error=None,
                )

                orgs = [o.strip() for o in (self.settings.org_scan_github_orgs or []) if o and o.strip()]
                # Flat list: (org_login, gh_repo_dict)
                todo: List[Tuple[str, Dict[str, Any]]] = []
                summary_orgs: List[Dict[str, Any]] = []
                errors: List[str] = []
                # Full org listings for stale classification, before any per-org scan cap.
                stale_listings: Dict[str, Any] = {}

                for org in orgs:
                    if self._is_cancel_requested():
                        slack_digest_outcome = "terminated"
                        self._write_progress(
                            scanning=False,
                            current_full_name=None,
                            repos_completed=0,
                            repos_total=0,
                            error=None,
                            cancel_requested=False,
                        )
                        return {
                            "ok": True,
                            "cancelled": True,
                            "repos_scanned": 0,
                            "orgs": summary_orgs,
                            "errors": errors,
                            "repo_ids": [],
                        }
                    org_entry: Dict[str, Any] = {"org": org, "repos": 0, "error": None}
                    try:
                        org_token = await self._get_org_scan_token(org)
                        gh_repos = await self.github_service.list_organization_repositories(
                            org, org_token
                        )
                    except Exception as exc:
                        org_entry["error"] = str(exc)
                        errors.append(f"{org}: {exc}")
                        summary_orgs.append(org_entry)
                        stale_listings[org] = exc
                        logger.exception("Org list failed for %s", org)
                        continue
                    for gh in gh_repos:
                        todo.append((org, gh))
                    stale_listings[org] = gh_repos
                    summary_orgs.append(org_entry)

                if self._is_cancel_requested():
                    slack_digest_outcome = "terminated"
                    self._write_progress(
                        scanning=False,
                        current_full_name=None,
                        repos_completed=0,
                        repos_total=0,
                        error=None,
                        cancel_requested=False,
                    )
                    return {
                        "ok": True,
                        "cancelled": True,
                        "repos_scanned": 0,
                        "orgs": summary_orgs,
                        "errors": errors,
                        "repo_ids": [],
                    }

                try:
                    from services.stale_repo_service import StaleRepoService

                    # Reuse the listings already fetched for the security scan. Do not page
                    # extra org-alert APIs while this lock is held, and do not Slack from here.
                    # The archive question goes out later, inside the scan's maintainer DM.
                    await StaleRepoService(
                        self.settings,
                        self.github_service,
                        self.notification_service,
                    ).apply_listings(
                        orgs,
                        stale_listings,
                        post_slack=False,
                        fetch_github_alerts=False,
                    )
                except Exception:
                    logger.exception("Stale repository classification failed")

                sort_keys = _org_scan_repo_sort_keys_by_open_issues()
                todo.sort(
                    key=lambda item: sort_keys.get(
                        _full_name_from_gh(item[1]).lower(),
                        (0, 0, 0, 0, 0, _full_name_from_gh(item[1]).lower()),
                    )
                )

                # Full active set from GitHub (non-archived only), before preview cap — used to prune
                # archived rows and fix renames without false positives when ORG_SCAN_MAX_REPOS_PER_ORG>0.
                active_full_names_lower = {
                    _full_name_from_gh(gh).strip().lower() for _org, gh in todo
                }
                try:
                    prune_errs = await self._prune_stale_org_repositories_for_scan(
                        orgs, active_full_names_lower
                    )
                    errors.extend(prune_errs)
                    self.flush_snapshots(set())
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Prune stale org repositories failed")
                    errors.append("prune stale org repositories failed (see logs)")

                max_per_org = self._effective_org_scan_max_repos_per_org()
                if max_per_org > 0:
                    per_org_counts: Dict[str, int] = {}
                    limited_todo: List[Tuple[str, Dict[str, Any]]] = []
                    for org, gh in todo:
                        c = per_org_counts.get(org, 0)
                        if c >= max_per_org:
                            continue
                        limited_todo.append((org, gh))
                        per_org_counts[org] = c + 1
                    logger.warning(
                        "Per-org scan cap=%s applied (ORG_SCAN_MAX_REPOS_PER_ORG / "
                        "ORG_SCAN_ONE_REPO_PER_ORG) — scanning %s repo pair(s) "
                        "(preview cap; disable preview env(s) for full runs)",
                        max_per_org,
                        len(limited_todo),
                    )
                    todo = limited_todo

                total = len(todo)
                # Slack seed used to run before repos_total was set — UI stayed on "Discovering…" with 0/N
                # while chat.postMessage blocked on timeouts/invalid_auth. Show real totals first.
                self._write_progress(
                    scanning=True,
                    current_full_name=(
                        "Posting Slack digest…"
                        if self.notification_service is not None
                        else "Starting repository scans…"
                    ),
                    repos_completed=0,
                    repos_total=total,
                    last_completed_full_name=None,
                    error=None,
                )

                if self.notification_service is not None:
                    try:
                        from services.org_scan_slack_digest import (
                            seed_org_scan_slack_digest_parents,
                        )

                        await asyncio.wait_for(
                            seed_org_scan_slack_digest_parents(
                                self.notification_service, self.settings, orgs
                            ),
                            timeout=90.0,
                        )
                    except asyncio.TimeoutError:
                        logger.warning(
                            "seed_org_scan_slack_digest_parents exceeded 90s; continuing scan "
                            "(Slack may be slow or unreachable)"
                        )
                    except Exception:
                        logger.exception("seed_org_scan_slack_digest_parents failed")

                if self._is_cancel_requested():
                    slack_digest_outcome = "terminated"
                    self._write_progress(
                        scanning=False,
                        current_full_name=None,
                        repos_completed=0,
                        repos_total=len(todo),
                        error=None,
                        cancel_requested=False,
                    )
                    return {
                        "ok": True,
                        "cancelled": True,
                        "repos_scanned": 0,
                        "orgs": summary_orgs,
                        "errors": errors,
                        "repo_ids": [],
                    }

                scanned_ids.clear()
                repos_scanned = 0

                self._write_progress(
                    scanning=True,
                    current_full_name=None,
                    repos_completed=0,
                    repos_total=total,
                    last_completed_full_name=None,
                    error=None,
                )

                if total == 0:
                    # Do not flush_snapshots(set()) — that would wipe the admin UI snapshot while
                    # repositories_store may still hold all previously scanned org repos.
                    err_msg: str | None
                    if errors:
                        err_msg = "No repositories to scan. " + "; ".join(errors[:5])
                    else:
                        err_msg = (
                            "No repositories returned for configured organizations "
                            "(check ORG_SCAN_GITHUB_ORGS and token access)."
                        )
                    self._write_progress(
                        scanning=False,
                        current_full_name=None,
                        repos_completed=0,
                        repos_total=0,
                        error=err_msg,
                        cancel_requested=False,
                    )
                    return {
                        "ok": True,
                        "repos_scanned": 0,
                        "orgs": summary_orgs,
                        "errors": errors,
                        "repo_ids": [],
                    }

                try:
                    for index, (_org, gh) in enumerate(todo):
                        if self._is_cancel_requested():
                            slack_digest_outcome = "terminated"
                            self._write_progress(
                                scanning=False,
                                current_full_name=None,
                                repos_completed=index,
                                repos_total=total,
                                error=None,
                                cancel_requested=False,
                            )
                            self.flush_snapshots(scanned_ids)
                            return {
                                "ok": True,
                                "cancelled": True,
                                "repos_scanned": repos_scanned,
                                "orgs": summary_orgs,
                                "errors": errors,
                                "repo_ids": list(scanned_ids),
                            }

                        full_name = gh.get("full_name") or (
                            f"{gh['owner']['login']}/{gh['name']}"
                        )
                        self._write_progress(
                            scanning=True,
                            current_full_name=full_name,
                            repos_completed=index,
                            repos_total=total,
                        )

                        repo_token = await self._get_org_scan_token(_org)
                        repo_id = await self._upsert_and_scan_repo(
                            gh,
                            repo_token,
                            scanned_ids,
                            errors,
                        )
                        if repo_id == ORG_SCAN_CANCELLED_SENTINEL:
                            slack_digest_outcome = "terminated"
                            self._write_progress(
                                scanning=False,
                                current_full_name=None,
                                repos_completed=index,
                                repos_total=total,
                                error=None,
                                cancel_requested=False,
                            )
                            self.flush_snapshots(scanned_ids)
                            return {
                                "ok": True,
                                "cancelled": True,
                                "repos_scanned": repos_scanned,
                                "orgs": summary_orgs,
                                "errors": errors,
                                "repo_ids": list(scanned_ids),
                            }
                        if repo_id:
                            repos_scanned += 1
                            for oe in summary_orgs:
                                if oe.get("org") == _org and oe.get("error") is None:
                                    oe["repos"] = oe.get("repos", 0) + 1
                                    break

                        prog_doc = org_scan_progress_store.get()
                        prev_completed = (
                            list((prog_doc or {}).get("completed_full_names") or [])
                            if isinstance(prog_doc, dict)
                            else []
                        )
                        fn_done = (full_name or "").strip()
                        if fn_done and fn_done not in prev_completed:
                            prev_completed.append(fn_done)
                        self._write_progress(
                            scanning=True,
                            repos_completed=index + 1,
                            last_completed_full_name=full_name,
                            current_full_name=None,
                            repos_total=total,
                            completed_full_names=prev_completed,
                        )
                        self.flush_snapshots(scanned_ids)

                        cap = self._effective_org_scan_max_repos_per_org()
                        if (
                            cap > 0
                            and self.notification_service is not None
                            and slack_digest_outcome == "completed"
                        ):
                            org_norm = _org.strip().lower()
                            has_more_same = any(
                                todo[j][0].strip().lower() == org_norm
                                for j in range(index + 1, len(todo))
                            )
                            if not has_more_same:
                                try:
                                    from services.org_scan_slack_digest import (
                                        finalize_org_scan_slack_digest_one_org,
                                    )

                                    finalized_ok = await finalize_org_scan_slack_digest_one_org(
                                        self.notification_service,
                                        self.settings,
                                        _org,
                                        outcome="completed",
                                    )
                                    if finalized_ok:
                                        preview_slack_finalized_orgs.add(org_norm)
                                except Exception:
                                    logger.exception(
                                        "finalize_org_scan_slack_digest_one_org failed org=%s",
                                        _org,
                                    )

                        await asyncio.sleep(0)

                    # Issues whose repository row vanished mid-purge are unreachable per repo and
                    # would otherwise pile up in org-wide totals as a phantom repository.
                    try:
                        from services.orphaned_issue_cleanup import (
                            purge_orphaned_security_issues,
                        )

                        swept = await asyncio.to_thread(purge_orphaned_security_issues)
                        if swept.get("issues_deleted"):
                            logger.info(
                                "Org scan swept %s orphaned security issue(s) from %s missing "
                                "repository record(s)",
                                swept["issues_deleted"],
                                len(swept.get("orphaned_repository_ids") or []),
                            )
                    except Exception:
                        logger.exception("Orphaned security issue sweep failed (non-fatal)")

                    self._write_progress(
                        scanning=False,
                        current_full_name=None,
                        repos_completed=total,
                        repos_total=total,
                        error=None,
                        cancel_requested=False,
                    )

                    return {
                        "ok": True,
                        "repos_scanned": repos_scanned,
                        "orgs": summary_orgs,
                        "errors": errors,
                        "repo_ids": list(scanned_ids),
                    }
                except asyncio.CancelledError:
                    slack_digest_outcome = "terminated"
                    raise
                except Exception as exc:
                    logger.exception("Org scan aborted")
                    slack_digest_outcome = "terminated"
                    errors.append(str(exc))
                    self._write_progress(
                        scanning=False,
                        error=str(exc),
                        cancel_requested=False,
                    )
                    self.flush_snapshots(scanned_ids)
                    return {
                        "ok": False,
                        "error": str(exc),
                        "repos_scanned": repos_scanned,
                        "orgs": summary_orgs,
                        "errors": errors,
                        "repo_ids": list(scanned_ids),
                    }

            except asyncio.CancelledError:
                # task.cancel() can fire during flush, org list, seed, or any await outside the
                # inner for-loop try — those paths never set slack_digest_outcome.
                slack_digest_outcome = "terminated"
                raise
            finally:
                stop_hb.set()
                hb_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await hb_task
                try:
                    if self.notification_service is not None:
                        from services.org_scan_slack_digest import (
                            finalize_org_scan_slack_digest,
                        )

                        _cap = self._effective_org_scan_max_repos_per_org()
                        _skip = (
                            preview_slack_finalized_orgs
                            if _cap > 0 and slack_digest_outcome == "completed"
                            else None
                        )
                        await finalize_org_scan_slack_digest(
                            self.notification_service,
                            self.settings,
                            outcome=slack_digest_outcome,
                            skip_org_keys=_skip,
                        )
                except Exception:
                    logger.exception("finalize_org_scan_slack_digest failed")

    def _issue_counts(self, repository_id: str) -> Dict[str, int]:
        issues = security_issues_store.find_many(repository_id=repository_id)
        active = [i for i in issues if i.get("status") != "dismissed"]
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        for issue in active:
            sev = issue.get("severity", "medium")
            if sev in counts:
                counts[sev] += 1
            counts["total"] += 1
        return counts

    def _repo_workflow_status(self, repository_id: str) -> str:
        """Roll up: PR being created > open PRs > bulk-fix PR > bulk fix ready/generating > fix_ready > idle."""
        issues = security_issues_store.find_many(repository_id=repository_id)
        active = [i for i in issues if i.get("status") != "dismissed"]
        for i in active:
            if i.get("pr_creation_status") == "creating":
                return "pr_creating"
        bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if bf:
            st = bf.get("status")
            if st == "pr_creating":
                return "pr_creating"
        for i in active:
            if i.get("pr_merged"):
                continue
            if i.get("pr_url") or i.get("pr_creation_status") == "done":
                return "pr"
        if bf:
            st = bf.get("status")
            if st == "pr_created":
                return "pr"
            if st == "ready":
                return "bulk_fix_ready"
            if st == "generating":
                return "bulk_fix_generating"
        for i in active:
            if i.get("fix_generation_status") == "ready":
                return "fix_ready"
            fix = fix_suggestions_store.find_one(issue_id=i.get("id"))
            if fix and fix.get("fixed_content"):
                return "fix_ready"
        return "idle"

    async def _sync_github_pr_workflow_state(
        self,
        owner: str,
        name: str,
        repository_id: str,
        token: str,
    ) -> None:
        """Align stored PR metadata with GitHub so merged/closed PRs no longer show as ``pr`` workflow."""
        issues = security_issues_store.find_many(repository_id=repository_id)
        active = [i for i in issues if i.get("status") != "dismissed"]

        pr_to_issues: Dict[int, List[str]] = {}
        for i in active:
            num = i.get("pr_number")
            if num is None and i.get("pr_url"):
                num = _parse_github_pull_number(i["pr_url"])
            if num is None:
                continue
            try:
                pr_to_issues.setdefault(int(num), []).append(i["id"])
            except (TypeError, ValueError):
                continue

        for pr_number, issue_ids in pr_to_issues.items():
            try:
                pr_data = await self.github_service.get_pull_request(
                    owner, name, pr_number, token
                )
            except Exception:
                logger.exception(
                    "PR state sync failed for %s/%s #%s", owner, name, pr_number
                )
                continue

            if pr_data is None:
                for iid in issue_ids:
                    security_issues_store.update(
                        iid,
                        {
                            "status": "open",
                            "pr_number": None,
                            "pr_url": None,
                            "pr_merged": False,
                            "pr_creation_status": None,
                        },
                    )
                    fix = fix_suggestions_store.find_one(issue_id=iid)
                    if fix:
                        fix_suggestions_store.delete(fix["id"])
                continue

            merged = bool(pr_data.get("merged"))
            state = (pr_data.get("state") or "").lower()

            if merged:
                for iid in issue_ids:
                    security_issues_store.update(
                        iid,
                        {
                            "status": "fixed",
                            "pr_merged": True,
                            "pr_number": None,
                            "pr_url": None,
                            "pr_creation_status": None,
                        },
                    )
            elif state == "closed":
                for iid in issue_ids:
                    security_issues_store.update(
                        iid,
                        {
                            "status": "open",
                            "pr_number": None,
                            "pr_url": None,
                            "pr_merged": False,
                            "pr_creation_status": None,
                        },
                    )
                    fix = fix_suggestions_store.find_one(issue_id=iid)
                    if fix:
                        fix_suggestions_store.delete(fix["id"])

        bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if not bf or bf.get("status") != "pr_created":
            return

        bfn = bf.get("pr_number")
        if bfn is None and bf.get("pr_url"):
            parsed = _parse_github_pull_number(bf["pr_url"])
            bfn = parsed
        if bfn is None:
            return

        try:
            pr_data = await self.github_service.get_pull_request(
                owner, name, int(bfn), token
            )
        except Exception:
            logger.exception(
                "Bulk-fix PR state sync failed for %s/%s #%s",
                owner,
                name,
                bfn,
            )
            return

        if pr_data is None:
            bulk_fix_suggestions_store.update(
                bf["id"],
                {
                    "status": "idle",
                    "pr_url": None,
                    "pr_number": None,
                    "updated_at": now_iso(),
                },
            )
            return

        merged = bool(pr_data.get("merged"))
        state = (pr_data.get("state") or "").lower()
        if merged or state == "closed":
            bulk_fix_suggestions_store.update(
                bf["id"],
                {
                    "status": "idle",
                    "pr_url": None,
                    "pr_number": None,
                    "updated_at": now_iso(),
                },
            )

    async def _reset_bulk_fix_if_no_open_security_issues(
        self,
        owner: str,
        name: str,
        repository_id: str,
        token: str,
    ) -> None:
        """If the repo has no open security issues, clear bulk-fix state and close an open bulk PR.

        Avoids stuck *pr_created* / *ready* / *generating* workflow when GitHub alerts are gone
        but DependOnMe still points at an open automation PR.
        """
        counts = self._issue_counts(repository_id)
        if int(counts.get("total") or 0) > 0:
            return

        bf = bulk_fix_suggestions_store.find_one(repository_id=repository_id)
        if not bf:
            return

        st = (bf.get("status") or "idle").strip().lower()
        if st == "idle":
            return

        pr_raw = bf.get("pr_number")
        if pr_raw is None and bf.get("pr_url"):
            pr_raw = _parse_github_pull_number(bf["pr_url"])
        pr_num: int | None
        try:
            pr_num = int(pr_raw) if pr_raw is not None else None
        except (TypeError, ValueError):
            pr_num = None

        if pr_num is not None:
            try:
                pr_data = await self.github_service.get_pull_request(
                    owner, name, pr_num, token
                )
            except Exception:
                logger.exception(
                    "Bulk-fix PR check failed for %s/%s #%s", owner, name, pr_num
                )
                pr_data = None

            if pr_data and (pr_data.get("state") or "").lower() == "open":
                try:
                    await self.github_service.close_pull_request(
                        owner,
                        name,
                        pr_num,
                        token,
                        delete_branch=False,
                    )
                    logger.info(
                        "Closed bulk-fix PR #%s for %s/%s (no open security issues after scan)",
                        pr_num,
                        owner,
                        name,
                    )
                except Exception:
                    logger.exception(
                        "Failed to close bulk-fix PR #%s for %s/%s",
                        pr_num,
                        owner,
                        name,
                    )

        bulk_fix_suggestions_store.update(
            bf["id"],
            {
                "status": "idle",
                "fixes": None,
                "summary": None,
                "stats": None,
                "pr_url": None,
                "pr_number": None,
                "error_message": None,
                "updated_at": now_iso(),
            },
        )
        logger.info(
            "Reset bulk-fix state to idle for repository_id=%s (no open security issues)",
            repository_id,
        )

    async def _upsert_and_scan_repo(
        self,
        gh: Dict[str, Any],
        token: str,
        scanned_ids: Set[str],
        errors: List[str],
    ) -> str | None:
        if self._is_cancel_requested():
            return ORG_SCAN_CANCELLED_SENTINEL

        owner = gh["owner"]["login"]
        name = gh["name"]
        full_name = gh.get("full_name") or f"{owner}/{name}"
        if gh.get("archived"):
            existing = repositories_store.find_one(github_id=gh["id"])
            if existing and existing.get("org_scan_included"):
                await purge_repository_data(existing["id"])
                logger.info(
                    "Removed archived org-scanned repository from storage: %s", full_name
                )
            return None

        excluded = {
            x.strip().lower()
            for x in (self.settings.org_scan_excluded_github_logins or [])
            if x and str(x).strip()
        }

        existing = repositories_store.find_one(github_id=gh["id"])

        alert_probe = "unknown"
        try:
            alert_probe = await self.github_service.probe_open_security_alerts_status(
                owner, name, token
            )
        except Exception as exc:
            errors.append(f"{full_name} security alert probe: {exc}")
            alert_probe = "unknown"

        # The org listing already drops archived repositories, so reaching here means the repo
        # was archived after that listing — or this is a single-repo rescan. Either way there is
        # nothing to scan: stop tracking it now rather than leaving frozen alerts in the totals
        # until the next full scan's prune.
        if alert_probe == "archived":
            if existing:
                await purge_repository_data(existing["id"])
                logger.info(
                    "Removed archived repository from storage (alert probe): %s", full_name
                )
            return None

        skip_maintainers = alert_probe == "zero"

        if skip_maintainers:
            branch = gh.get("default_branch") or "main"
            stored_maintainers = list((existing or {}).get("maintainers") or [])
            stored_display = list((existing or {}).get("maintainer_display_logins") or [])
            base = {
                "owner": owner,
                "name": name,
                "full_name": full_name,
                "private": gh.get("private", False),
                "default_branch": branch,
                "org_scan_included": True,
                "maintainers": stored_maintainers,
                "maintainer_display_logins": stored_display,
            }
            if existing:
                repo_id = existing["id"]
                repositories_store.update(repo_id, base)
            else:
                repo_id = generate_id()
                repositories_store.insert(
                    {
                        "id": repo_id,
                        "github_id": gh["id"],
                        "user_id": "",
                        **base,
                    }
                )
            try:
                from services.maintainers_registry import merge_repo_maintainers_into_registry

                merge_repo_maintainers_into_registry(
                    full_name, stored_maintainers, stored_display
                )
            except Exception:
                logger.exception(
                    "Maintainers registry merge failed for %s (non-fatal)", full_name
                )
        else:
            try:
                maintainers, raw_collab_users = (
                    await self.github_service.list_security_maintainers_and_raw_collaborators(
                        owner, name, token
                    )
                )
            except Exception as exc:
                errors.append(f"{full_name} maintainers: {exc}")
                maintainers = []
                raw_collab_users = []

            # People removed from this repo (themselves or by an admin) are excluded here too, so
            # the scan does not add them back; pinned people are merged in after the auto picks.
            from services.repo_maintainers import (
                apply_decisions_to_maintainer_rows,
                repo_opt_outs,
                resolve_scanned_display_logins,
            )

            repo_excluded = excluded | repo_opt_outs(existing)
            maintainers = _filter_excluded_maintainer_users(maintainers, repo_excluded)

            if self._is_cancel_requested():
                return ORG_SCAN_CANCELLED_SENTINEL

            branch = gh.get("default_branch") or "main"
            contributors_fetch_ok = False
            try:
                contributor_logins = await self.github_service.list_repo_top_contributor_logins(
                    owner,
                    name,
                    token,
                    limit=30,
                )
                contributors_fetch_ok = True
            except Exception as exc:
                errors.append(f"{full_name} contributors: {exc}")
                contributor_logins = []

            if self._is_cancel_requested():
                return ORG_SCAN_CANCELLED_SENTINEL

            maintainers = _merge_commit_authors_into_maintainers(
                maintainers,
                contributor_logins,
                raw_collab_users,
                repo_excluded,
            )
            maintainers = apply_decisions_to_maintainer_rows(maintainers, existing)

            maintainer_display_logins = resolve_scanned_display_logins(
                _maintainer_display_logins_from_contributor_api(
                    contributor_logins,
                    repo_excluded,
                    max_display=3,
                ),
                existing,
                excluded,
            )

            existing = repositories_store.find_one(github_id=gh["id"])
            incoming_maintainers_empty = len(maintainers or []) == 0
            preserve_maintainers_row = (
                existing is not None
                and incoming_maintainers_empty
                and (existing.get("maintainers") or [])
            )
            if preserve_maintainers_row:
                stored_maintainers = existing.get("maintainers") or []
            else:
                stored_maintainers = maintainers

            if contributors_fetch_ok:
                stored_display = maintainer_display_logins
            else:
                stored_display = list((existing or {}).get("maintainer_display_logins") or [])

            base = {
                "owner": owner,
                "name": name,
                "full_name": full_name,
                "private": gh.get("private", False),
                "default_branch": branch,
                "org_scan_included": True,
                "maintainers": stored_maintainers,
                "maintainer_display_logins": stored_display,
            }
            base["last_maintainers_sync_at"] = now_iso()

            if existing:
                repo_id = existing["id"]
                repositories_store.update(repo_id, base)
            else:
                repo_id = generate_id()
                repositories_store.insert(
                    {
                        "id": repo_id,
                        "github_id": gh["id"],
                        "user_id": "",
                        **base,
                    }
                )

            try:
                from services.maintainers_registry import merge_repo_maintainers_into_registry

                merge_repo_maintainers_into_registry(
                    full_name, stored_maintainers, stored_display
                )
            except Exception:
                logger.exception(
                    "Maintainers registry merge failed for %s (non-fatal)", full_name
                )

        repo_data = repositories_store.get_by_id(repo_id)
        if not repo_data:
            return None

        if self._is_cancel_requested():
            scanned_ids.add(repo_id)
            return ORG_SCAN_CANCELLED_SENTINEL

        scan_result: Dict[str, int] | None = None
        scan_started = time.monotonic()
        try:
            scan_result = await self.scanner_service.scan_repository(
                repository=repo_data,
                token=token,
                trust_github_zero_open_alerts=skip_maintainers,
            )
        except RepositoryArchivedError:
            # Archived between the org listing and this scan. Not an error to report — the
            # repository simply stops being ours to track.
            await purge_repository_data(repo_id)
            logger.info("Removed archived repository from storage (mid-scan): %s", full_name)
            return None
        except Exception as exc:
            errors.append(f"{full_name} scan: {exc}")
            logger.exception("Scan failed for %s", full_name)
        scan_duration_ms = int((time.monotonic() - scan_started) * 1000)
        if scan_result is not None:
            logger.info(
                "[OrgScan] Repository security scan finished repo=%s duration_ms=%s new_alerts_total=%s",
                full_name,
                scan_duration_ms,
                int(scan_result.get("total") or 0),
            )
        else:
            logger.warning(
                "[OrgScan] Repository security scan finished with errors repo=%s duration_ms=%s",
                full_name,
                scan_duration_ms,
            )

        try:
            await self._sync_github_pr_workflow_state(owner, name, repo_id, token)
        except Exception:
            logger.exception("PR workflow sync failed for %s", full_name)

        try:
            await self._reset_bulk_fix_if_no_open_security_issues(
                owner, name, repo_id, token
            )
        except Exception:
            logger.exception(
                "Reset bulk fix when no open issues failed for %s", full_name
            )

        scanned_ids.add(repo_id)

        try:
            from main import app as fastapi_app
            from services.org_scan_critical_autofix import (
                run_org_critical_autofix_pipeline,
            )
            # Block org-scan progression until critical autofix pipeline completes
            # (including PR creation path) for the current repository.
            await run_org_critical_autofix_pipeline(fastapi_app, repo_id)
        except Exception:
            logger.exception(
                "Org critical autofix pipeline failed for %s", full_name
            )

        logger.info(
            "[OrgScan] Repository processing finished repo=%s repository_id=%s",
            full_name,
            repo_id,
        )
        return repo_id
