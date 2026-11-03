"""Incremental ``maintainers.json`` in GCS (``data/maintainers.json``).

Updated on each org-scanned repository as soon as GitHub maintainer data is fetched — no need to
read back ``repositories.json`` in bulk. Reset when a new org scan is queued.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from models.json_store import (
    maintainer_slack_mappings_store,
    maintainers_registry_store,
    now_iso,
)

logger = logging.getLogger(__name__)


def _is_explicit_repo_maintainer_user(m: dict) -> bool:
    """Same rules as ``routers.admin._is_explicit_repo_maintainer_user``."""
    perms = m.get("permissions") or {}
    if bool(perms.get("admin")) or bool(perms.get("maintain")):
        return True
    role_name = (m.get("role_name") or "").strip().lower()
    if role_name in {"admin", "maintain", "security"}:
        return True
    if "security" in role_name:
        return True
    return False


def reset_maintainers_registry_for_new_scan() -> None:
    """Clear registry when a new org scan is queued (fresh accumulation for this run)."""
    try:
        maintainers_registry_store.set(
            {
                "updated_at": now_iso(),
                "scan_started_at": now_iso(),
                "by_login": {},
            }
        )
    except Exception:
        logger.exception("reset_maintainers_registry_for_new_scan failed")


def merge_repo_maintainers_into_registry(
    full_name: str,
    maintainers: List[Dict[str, Any]],
    maintainer_display_logins: List[str],
) -> None:
    """Merge one repo's maintainer rows into the live registry document."""
    fn = (full_name or "").strip()
    if not fn:
        return

    doc = maintainers_registry_store.get()
    by_login = doc.get("by_login")
    if not isinstance(by_login, dict):
        by_login = {}

    def _touch(
        key: str,
        display_login: str,
        source: str,
    ) -> None:
        entry = by_login.get(key)
        if not isinstance(entry, dict):
            entry = {
                "github_login": display_login,
                "github_login_normalized": key,
                "sources": [],
                "repos": [],
            }
        if display_login and not (entry.get("github_login") or "").strip():
            entry["github_login"] = display_login
        sources = list(entry.get("sources") or [])
        if source not in sources:
            sources.append(source)
        entry["sources"] = sources
        repos = list(entry.get("repos") or [])
        if fn not in repos:
            repos.append(fn)
        entry["repos"] = repos
        by_login[key] = entry

    for m in maintainers or []:
        if not isinstance(m, dict) or m.get("kind") != "user":
            continue
        if not _is_explicit_repo_maintainer_user(m):
            continue
        login = (m.get("login") or "").strip()
        if not login:
            continue
        _touch(login.lower(), login, "security_tab")

    for raw in maintainer_display_logins or []:
        login = str(raw).strip()
        if not login:
            continue
        _touch(login.lower(), login, "display_login")

    maintainers_registry_store.set(
        {
            "updated_at": now_iso(),
            "scan_started_at": doc.get("scan_started_at"),
            "by_login": by_login,
        }
    )


def remove_repo_from_maintainers_registry(full_name: str) -> None:
    """Remove ``full_name`` from every entry's ``repos`` list (e.g. archived repo dropped from org scan)."""
    fn = (full_name or "").strip()
    if not fn:
        return
    doc = maintainers_registry_store.get()
    if not isinstance(doc, dict):
        return
    by_login = doc.get("by_login")
    if not isinstance(by_login, dict):
        return
    changed = False
    for _key, entry in list(by_login.items()):
        if not isinstance(entry, dict):
            continue
        repos = list(entry.get("repos") or [])
        if fn not in repos:
            continue
        entry["repos"] = [r for r in repos if r != fn]
        changed = True
        by_login[_key] = entry
    if changed:
        maintainers_registry_store.set(
            {
                "updated_at": now_iso(),
                "scan_started_at": doc.get("scan_started_at"),
                "by_login": by_login,
            }
        )


def build_maintainers_json_payload(
    *,
    enrich_slack: bool = True,
) -> Dict[str, Any]:
    """Shape returned by GET and by the export script (list + optional Slack fields)."""
    doc = maintainers_registry_store.get()
    by_login = doc.get("by_login")
    if not isinstance(by_login, dict):
        by_login = {}

    rows: List[Dict[str, Any]] = []
    for key in sorted(by_login.keys()):
        entry = by_login[key]
        if not isinstance(entry, dict):
            continue
        display = (entry.get("github_login") or key).strip() or key
        sources = sorted(entry.get("sources") or [])
        repos = sorted(entry.get("repos") or [])
        row: Dict[str, Any] = {
            "github_login": display,
            "github_login_normalized": key,
            "repo_count": len(repos),
            "repos": repos,
            "sources": sources,
        }
        if enrich_slack:
            rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
            if rec:
                if rec.get("slack_user_id"):
                    row["slack_user_id"] = rec.get("slack_user_id")
                if rec.get("slack_username"):
                    row["slack_username"] = rec.get("slack_username")
                if rec.get("slack_display_name"):
                    row["slack_display_name"] = rec.get("slack_display_name")
        rows.append(row)

    return {
        "generated_at": doc.get("updated_at") or now_iso(),
        "scan_started_at": doc.get("scan_started_at"),
        "description": (
            "Maintainers discovered during the current or last org scan, merged incrementally "
            "per repository (Security-tab metadata plus maintainer_display_logins for display). "
            "Slack @mentions use only maintainer_display_logins. Slack fields are copied from "
            "maintainer_slack_mappings when present."
        ),
        "maintainer_count": len(rows),
        "maintainers": rows,
    }


def registry_document_raw() -> Dict[str, Any]:
    """Internal storage shape (by_login)."""
    doc = maintainers_registry_store.get()
    return doc if isinstance(doc, dict) else {}
