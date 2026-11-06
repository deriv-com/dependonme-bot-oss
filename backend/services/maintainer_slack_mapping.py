"""GitHub↔Slack maintainer mapping: shared reads/writes for the admin UI and the Slack agent.

Rows live in the ``maintainer_slack_mappings`` store (one per GitHub login, id ``msm_<login>``)
and are the single source of truth for every ``<@U…>`` Dependonme posts — see
:mod:`services.maintainer_slack_mentions`. The admin dashboard writes them through
``routers.admin``; this module exposes the same semantics to the Slack agent so an admin can
list and fix mappings without leaving Slack.

Slack identities are resolved from the persisted workspace roster
(``data/slack_workspace_users.json``, refreshed by :mod:`services.slack_workspace_roster`);
callers with a live Slack client can pass a freshly fetched profile instead.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from models.json_store import (
    maintainer_slack_mappings_store,
    now_iso,
    slack_workspace_users_store,
)

logger = logging.getLogger(__name__)

# Mapping lifecycle states, as reported to admins.
STATUS_MAPPED = "mapped"
STATUS_UNMAPPED = "unmapped"
STATUS_INACTIVE = "inactive"
STATUSES = (STATUS_UNMAPPED, STATUS_MAPPED, STATUS_INACTIVE, "all")


def mapping_record_id(github_login_normalized: str) -> str:
    """Must match ``routers.admin._maintainer_mapping_record_id`` — one row per GitHub login."""
    return f"msm_{github_login_normalized}"


def normalize_login(raw: Any) -> str:
    """'@Octocat' → 'octocat' (the ``github_login_normalized`` key)."""
    return str(raw or "").strip().lstrip("@").lower()


def maintainer_counts_and_display() -> tuple[Dict[str, int], Dict[str, str]]:
    """(repo counts, canonical display login) keyed by normalized login — same set as the admin page."""
    from routers.admin import _slack_ui_maintainer_counts_and_display

    return _slack_ui_maintainer_counts_and_display()


def find_mapping(github_login: str) -> Optional[dict]:
    key = normalize_login(github_login)
    if not key:
        return None
    return maintainer_slack_mappings_store.find_one(github_login_normalized=key)


def mapping_status(record: Optional[dict]) -> str:
    """``mapped`` (active Slack id), ``inactive`` (never mention), or ``unmapped``.

    An ``inactive`` row may have no Slack id at all: that stub marks a former maintainer so
    ``@login`` fallbacks skip them too.
    """
    if not record:
        return STATUS_UNMAPPED
    if record.get("inactive"):
        return STATUS_INACTIVE
    return STATUS_MAPPED if str(record.get("slack_user_id") or "").strip() else STATUS_UNMAPPED


def mapping_row(key: str, display_login: str, repo_count: int, record: Optional[dict]) -> Dict[str, Any]:
    """One admin-facing row describing a maintainer and their Slack mapping."""
    rec = record or {}
    return {
        "github_login": display_login or key,
        "repo_count": int(repo_count or 0),
        "status": mapping_status(record),
        "slack_user_id": str(rec.get("slack_user_id") or "").strip() or None,
        "slack_username": str(rec.get("slack_username") or "").strip() or None,
        "slack_display_name": str(rec.get("slack_display_name") or "").strip() or None,
        "updated_at": rec.get("updated_at"),
    }


def list_mapping_rows(
    status: str = STATUS_UNMAPPED,
    query: str = "",
    limit: int = 30,
) -> Dict[str, Any]:
    """Maintainers filtered by mapping ``status``, busiest repositories first.

    ``status='unmapped'`` is the working list for an admin filling gaps: every GitHub maintainer
    Dependonme knows about that would currently fall back to a plain ``@login`` in Slack.
    """
    wanted = (status or STATUS_UNMAPPED).strip().lower()
    if wanted not in STATUSES:
        wanted = STATUS_UNMAPPED
    q = normalize_login(query)
    limit = max(1, min(int(limit or 30), 100))

    counts, display = maintainer_counts_and_display()
    totals: Dict[str, int] = {STATUS_MAPPED: 0, STATUS_UNMAPPED: 0, STATUS_INACTIVE: 0}
    rows: List[Dict[str, Any]] = []
    for key in sorted(counts.keys(), key=lambda k: (-counts.get(k, 0), k)):
        record = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
        st = mapping_status(record)
        totals[st] = totals.get(st, 0) + 1
        if wanted != "all" and st != wanted:
            continue
        if q and q not in key:
            continue
        rows.append(mapping_row(key, display.get(key, key), counts.get(key, 0), record))

    return {
        "status_filter": wanted,
        "query": query or None,
        "maintainers_total": len(counts),
        "counts_by_status": totals,
        "matching": len(rows),
        "maintainers": rows[:limit],
        "truncated": len(rows) > limit,
    }


def upsert_mapping(github_login: str, slack_user: Dict[str, Any]) -> Dict[str, Any]:
    """Create or replace the Slack mapping for a GitHub login.

    ``slack_user`` is a roster/``users.info`` record (``id``, ``name``, ``display_name``,
    ``real_name``, ``profile_image``). Assigning a Slack user always clears ``inactive``, so a
    remap also re-enables mentions — same rule as the dashboard.
    """
    key = normalize_login(github_login)
    slack_user_id = str(slack_user.get("id") or "").strip()
    if not key or not slack_user_id:
        raise ValueError("upsert_mapping needs a GitHub login and a Slack member id.")

    _, display = maintainer_counts_and_display()
    payload: Dict[str, Any] = {
        "github_login": display.get(key) or str(github_login).strip().lstrip("@") or key,
        "github_login_normalized": key,
        "slack_user_id": slack_user_id,
        "slack_username": str(slack_user.get("name") or "").strip(),
        "slack_display_name": str(
            slack_user.get("display_name") or slack_user.get("real_name") or slack_user.get("name") or ""
        ).strip(),
        "slack_image": str(slack_user.get("profile_image") or "").strip(),
        "inactive": False,
        "updated_at": now_iso(),
    }

    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
    if existing:
        maintainer_slack_mappings_store.update(existing["id"], payload)
    else:
        maintainer_slack_mappings_store.insert({**payload, "id": mapping_record_id(key)})
    return {"previous": existing, "record": payload, "created": existing is None}


def set_inactive(github_login: str, inactive: bool) -> Dict[str, Any]:
    """Mark a maintainer inactive (never @-mentioned) or reactivate them.

    Same semantics as the dashboard's PATCH endpoint. Marking someone inactive **without** a
    Slack mapping stores a stub row (empty ``slack_user_id``) so the ``@login`` fallback skips
    them too — that is the whole point for someone who has left. Reactivating a stub deletes the
    row rather than leaving an empty mapping behind.

    Returns ``{"ok", "inactive", "changed", "had_mapping", "record"}``; ``ok`` is False only when
    reactivating someone who was never marked inactive.
    """
    key = normalize_login(github_login)
    if not key:
        raise ValueError("set_inactive needs a GitHub login.")

    _, display = maintainer_counts_and_display()
    canonical = display.get(key) or str(github_login).strip().lstrip("@") or key
    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key)

    if inactive:
        if existing:
            if existing.get("inactive"):
                return {
                    "ok": True, "inactive": True, "changed": False,
                    "had_mapping": bool(str(existing.get("slack_user_id") or "").strip()),
                    "record": existing,
                }
            maintainer_slack_mappings_store.update(
                existing["id"], {"inactive": True, "updated_at": now_iso()}
            )
            return {
                "ok": True, "inactive": True, "changed": True,
                "had_mapping": bool(str(existing.get("slack_user_id") or "").strip()),
                "record": {**existing, "inactive": True},
            }
        stub = {
            "id": mapping_record_id(key),
            "github_login": canonical,
            "github_login_normalized": key,
            "slack_user_id": "",
            "slack_username": "",
            "slack_display_name": "",
            "slack_image": "",
            "inactive": True,
            "updated_at": now_iso(),
        }
        maintainer_slack_mappings_store.insert(stub)
        return {"ok": True, "inactive": True, "changed": True, "had_mapping": False, "record": stub}

    if not existing or not existing.get("inactive"):
        return {
            "ok": False, "inactive": False, "changed": False,
            "had_mapping": bool(existing and str(existing.get("slack_user_id") or "").strip()),
            "record": existing,
        }
    sid = str(existing.get("slack_user_id") or "").strip()
    if not sid:
        # Stub row existed only to suppress mentions — drop it entirely.
        maintainer_slack_mappings_store.delete(existing["id"])
        return {"ok": True, "inactive": False, "changed": True, "had_mapping": False, "record": None}
    maintainer_slack_mappings_store.update(
        existing["id"], {"inactive": False, "updated_at": now_iso()}
    )
    return {
        "ok": True, "inactive": False, "changed": True, "had_mapping": True,
        "record": {**existing, "inactive": False},
    }


def delete_mapping(github_login: str) -> Optional[dict]:
    """Remove a mapping entirely; returns the deleted row, or None when there was none."""
    key = normalize_login(github_login)
    existing = maintainer_slack_mappings_store.find_one(github_login_normalized=key) if key else None
    if not existing:
        return None
    maintainer_slack_mappings_store.delete(existing["id"])
    return existing


# ---------------------------------------------------------------------------
# Slack workspace roster lookups (persisted copy — no Slack API call)
# ---------------------------------------------------------------------------

def roster_users() -> List[Dict[str, Any]]:
    """Persisted workspace roster rows (``id``/``name``/``display_name``/``real_name``)."""
    doc = slack_workspace_users_store.get()
    users = doc.get("users") if isinstance(doc, dict) else None
    if not isinstance(users, list):
        return []
    return [u for u in users if isinstance(u, dict) and u.get("id")]


def roster_user_by_id(slack_user_id: str) -> Optional[Dict[str, Any]]:
    sid = str(slack_user_id or "").strip()
    if not sid:
        return None
    return next((u for u in roster_users() if str(u.get("id") or "").strip() == sid), None)


def search_roster_by_name(text: str, limit: int = 8) -> List[Dict[str, Any]]:
    """Roster users whose handle/display/real name matches ``text``; exact matches win.

    Returns several candidates on an ambiguous handle so the caller can ask which person was
    meant rather than mapping the wrong one.
    """
    needle = str(text or "").strip().lstrip("@").lower()
    if not needle:
        return []
    by_username: List[Dict[str, Any]] = []
    others: List[Dict[str, Any]] = []
    for u in roster_users():
        username = str(u.get("name") or "").strip().lower()
        fields = [
            username,
            str(u.get("display_name") or "").strip().lower(),
            str(u.get("real_name") or "").strip().lower(),
        ]
        if username and needle == username:
            by_username.append(u)
        elif any(needle in f for f in fields if f):
            others.append(u)
    # Only the Slack username is unique and admin-controlled. Display and real names are
    # chosen by each member, so an exact display-name hit must not outrank the real person:
    # those all compete as candidates.
    return (by_username or others)[: max(1, int(limit or 8))]


def is_username_match(text: str, user: Dict[str, Any]) -> bool:
    """True when ``text`` is exactly ``user``'s Slack username (unique, unlike display names)."""
    needle = str(text or "").strip().lstrip("@").lower()
    return bool(needle) and needle == str(user.get("name") or "").strip().lower()


def describe_slack_user(user: Dict[str, Any]) -> Dict[str, Any]:
    """Compact identity for tool output (no ``<@id>`` so reports never ping by accident)."""
    return {
        "slack_user_id": str(user.get("id") or "").strip(),
        "slack_username": str(user.get("name") or "").strip() or None,
        "slack_display_name": str(
            user.get("display_name") or user.get("real_name") or user.get("name") or ""
        ).strip()
        or None,
    }
