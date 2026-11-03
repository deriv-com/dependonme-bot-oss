"""Delete security issues whose repository record is gone.

Both purge paths (``routers.repos`` and ``services.org_scan_service.purge_repository_data``)
delete a repository's issues before deleting the repository row, but the two writes are not
atomic: a crash, a cancelled scan, or an error in between leaves the issues behind with nothing
left to sweep them. Orphans are invisible per repository — every lookup is keyed by
``repository_id`` — and only surface in org-wide totals, where they used to be lumped together as
one fictional repository named "unknown".

This module is that missing sweep: it finds issues pointing at a ``repository_id`` no repository
row claims, and removes them together with the fix suggestions hanging off them.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Set

from models.json_store import (
    bulk_fix_suggestions_store,
    fix_suggestions_store,
    repositories_store,
    security_issues_store,
)

logger = logging.getLogger(__name__)


def find_orphaned_security_issues() -> Dict[str, Any]:
    """Report orphaned issues without deleting anything (the dry run behind the cleanup)."""
    known: Set[str] = {str(r["id"]) for r in repositories_store.get_all() if r.get("id")}
    orphans: List[dict] = []
    by_repo_id: Dict[str, int] = {}
    for issue in security_issues_store.get_all():
        rid = str(issue.get("repository_id") or "")
        if rid in known:
            continue
        orphans.append(issue)
        by_repo_id[rid] = by_repo_id.get(rid, 0) + 1
    open_n = sum(1 for i in orphans if (i.get("status") or "open") == "open")
    return {
        "issues": orphans,
        "total": len(orphans),
        "open": open_n,
        "dismissed_or_resolved": len(orphans) - open_n,
        "repository_ids": by_repo_id,
    }


def purge_orphaned_security_issues(*, dry_run: bool = False) -> Dict[str, Any]:
    """Delete every issue whose repository row is missing, plus its fix suggestions.

    Returns what was found and what was removed. ``dry_run`` reports without writing, so an admin
    can see the damage before agreeing to it.
    """
    found = find_orphaned_security_issues()
    orphans = found.pop("issues")
    result: Dict[str, Any] = {
        "ok": True,
        "dry_run": bool(dry_run),
        "orphaned_issues_found": found["total"],
        "orphaned_open_issues": found["open"],
        "orphaned_repository_ids": sorted(found["repository_ids"]),
        "issues_by_repository_id": found["repository_ids"],
        "issues_deleted": 0,
        "fix_suggestions_deleted": 0,
        "bulk_fixes_deleted": 0,
    }
    if not orphans or dry_run:
        return result

    issue_ids = {str(i["id"]) for i in orphans if i.get("id")}
    try:
        result["fix_suggestions_deleted"] = fix_suggestions_store.delete_where_field_in(
            "issue_id", issue_ids
        )
    except Exception:
        logger.exception("Orphan cleanup: fix suggestion delete failed — continuing with issues")
    for rid in found["repository_ids"]:
        try:
            result["bulk_fixes_deleted"] += bulk_fix_suggestions_store.delete_many(
                repository_id=rid
            )
        except Exception:
            logger.exception("Orphan cleanup: bulk fix delete failed for repository_id=%s", rid)
    result["issues_deleted"] = security_issues_store.delete_ids(sorted(issue_ids))

    logger.info(
        "🧹 [Orphan cleanup] Removed %s issue(s) (%s open) from %s missing repository record(s)",
        result["issues_deleted"],
        found["open"],
        len(found["repository_ids"]),
    )
    return result
