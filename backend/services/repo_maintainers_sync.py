"""Re-resolve one repository's maintainers from GitHub, outside a full org scan.

The org scan fills ``maintainer_display_logins`` from recent committers, but it skips that work
for any repo whose open-alert probe comes back ``zero`` — so a repository that was quiet when it
was first seen can keep an empty maintainer list indefinitely, and nobody gets its alerts. This
runs exactly the resolution the scan runs, for a single repository, on demand.

It reuses the scan's own helpers rather than reimplementing them, so a repo synced here and a repo
synced by the scan end up with identical state. When the result is still empty, the ``reason``
says which of the possible causes it was — no recent commits, everyone excluded or a bot, or an
API call that failed — because "no maintainers" is otherwise indistinguishable from a silent
failure.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from models.json_store import now_iso, repositories_store

logger = logging.getLogger(__name__)

# The org scan's resolution helpers; importing them keeps the two paths from drifting apart.
from services.org_scan_service import (  # noqa: E402
    _filter_excluded_maintainer_users,
    _is_likely_github_bot_login,
    _maintainer_display_logins_from_contributor_api as _display_from_contributors,
    _merge_commit_authors_into_maintainers,
)

MAINTAINER_DISPLAY_LIMIT = 3


def _excluded_logins(settings: Any) -> Set[str]:
    return {
        str(x).strip().lower()
        for x in (getattr(settings, "org_scan_excluded_github_logins", None) or [])
        if str(x).strip()
    }


def _empty_reason(
    contributors: List[str], excluded: Set[str], fetch_failed: bool, error: Optional[str]
) -> str:
    if fetch_failed:
        return (
            f"GitHub did not return contributors for this repository ({error or 'API error'}), "
            "so the stored list was left untouched."
        )
    if not contributors:
        return (
            "GitHub reports no commits in the lookback window and no contributors at all — "
            "nothing to derive a maintainer from."
        )
    skipped = [
        c for c in contributors
        if c.strip().lower() in excluded or _is_likely_github_bot_login(c)
    ]
    if len(skipped) == len(contributors):
        return (
            "Every contributor GitHub returned is a bot, on ORG_SCAN_EXCLUDED_GITHUB_LOGINS, or "
            "removed from this repo (opted out): "
            f"{', '.join(skipped[:10])}."
        )
    return "No contributor survived filtering."


async def resync_repo_maintainers(
    repo: Dict[str, Any],
    *,
    github_service: Any,
    settings: Any,
) -> Dict[str, Any]:
    """Refetch contributors and collaborators for *repo* and rewrite its maintainer fields.

    Returns the before/after lists plus diagnostics. The stored list is only replaced when GitHub
    actually answered — a failed fetch never empties a good list.
    """
    owner = (repo.get("owner") or "").strip()
    full_name = (repo.get("full_name") or "").strip()
    name = (repo.get("name") or "").strip() or (
        full_name.split("/", 1)[1] if "/" in full_name else ""
    )
    if not owner or not name:
        return {"error": f"Repository '{full_name or repo.get('id')}' has no owner/name recorded."}

    before_display = [str(x) for x in (repo.get("maintainer_display_logins") or [])]
    before_maintainers = repo.get("maintainers") or []

    try:
        token = await github_service.get_org_scan_token(owner)
    except Exception as exc:
        logger.warning("Maintainer resync: no GitHub token for %s: %s", full_name, exc)
        return {"error": f"Could not get a GitHub token for {owner}: {exc}"}

    from services.repo_maintainers import (
        apply_decisions_to_maintainer_rows,
        repo_opt_outs,
        resolve_scanned_display_logins,
    )

    # Same per-repo decisions as the org scan: opted-out people stay out, pinned people stay in.
    global_excluded = _excluded_logins(settings)
    excluded = global_excluded | repo_opt_outs(repo)

    collab_error: Optional[str] = None
    try:
        maintainers, raw_collab_users = (
            await github_service.list_security_maintainers_and_raw_collaborators(
                owner, name, token
            )
        )
    except Exception as exc:
        collab_error = str(exc)
        logger.warning("Maintainer resync: collaborator fetch failed for %s: %s", full_name, exc)
        maintainers, raw_collab_users = [], []
    maintainers = _filter_excluded_maintainer_users(maintainers, excluded)

    contributors_error: Optional[str] = None
    try:
        contributor_logins = await github_service.list_repo_top_contributor_logins(
            owner, name, token, limit=30
        )
        contributors_fetch_ok = True
    except Exception as exc:
        contributors_error = str(exc)
        contributor_logins = []
        contributors_fetch_ok = False
        logger.warning("Maintainer resync: contributor fetch failed for %s: %s", full_name, exc)

    maintainers = _merge_commit_authors_into_maintainers(
        maintainers, contributor_logins, raw_collab_users, excluded
    )
    maintainers = apply_decisions_to_maintainer_rows(maintainers, repo)
    display = resolve_scanned_display_logins(
        _display_from_contributors(contributor_logins, excluded, max_display=MAINTAINER_DISPLAY_LIMIT),
        repo,
        global_excluded,
    )

    updates: Dict[str, Any] = {"last_maintainers_sync_at": now_iso()}
    # A failed fetch must never wipe a list that is still correct.
    if contributors_fetch_ok:
        updates["maintainer_display_logins"] = display
    if maintainers:
        updates["maintainers"] = maintainers
    repositories_store.update(repo["id"], updates)

    after_display = updates.get("maintainer_display_logins", before_display)
    if after_display:
        try:
            from services.maintainers_registry import merge_repo_maintainers_into_registry

            merge_repo_maintainers_into_registry(
                full_name, updates.get("maintainers", before_maintainers), after_display
            )
        except Exception:
            logger.exception("Maintainer resync: registry merge failed for %s", full_name)

    out: Dict[str, Any] = {
        "ok": True,
        "repository": full_name,
        "maintainers_before": before_display,
        "maintainers_after": list(after_display),
        "changed": list(after_display) != before_display,
        "contributors_seen": len(contributor_logins),
        "security_contacts": len(maintainers or []),
        "synced_at": updates["last_maintainers_sync_at"],
    }
    if not after_display:
        out["reason"] = _empty_reason(
            contributor_logins, excluded, not contributors_fetch_ok, contributors_error
        )
    if contributors_error:
        out["contributors_error"] = contributors_error[:300]
    if collab_error:
        out["collaborators_error"] = collab_error[:300]
    logger.info(
        "🔄 [Maintainer resync] %s: %s → %s (contributors seen: %s)",
        full_name,
        before_display or "none",
        list(after_display) or "none",
        len(contributor_logins),
    )
    return out
