"""Slack @mentions for repo maintainers (org-scan admin UI + scheduled issue DMs)."""

from __future__ import annotations

from typing import List, Optional, Set

from models import maintainer_slack_mappings_store


def _maintainer_display_logins_normalized(repo: dict) -> List[str]:
    """GitHub logins from ``maintainer_display_logins`` only; stripped, non-empty, order preserved."""
    raw_list = repo.get("maintainer_display_logins")
    if not isinstance(raw_list, list):
        return []
    return [str(x).strip() for x in raw_list if str(x).strip()]


def _slack_mention_ignore_normalized(repo: dict) -> Set[str]:
    """Lowercased GitHub logins never tagged in Slack for this repo (admin ``slack_mention_ignore_logins``)."""
    raw = repo.get("slack_mention_ignore_logins")
    if not isinstance(raw, list):
        return set()
    out: Set[str] = set()
    for x in raw:
        s = str(x).strip().lstrip("@")
        if s:
            out.add(s.lower())
    return out


def _maintainer_display_logins_for_slack(repo: dict) -> List[str]:
    """``maintainer_display_logins`` minus per-repo Slack ignore list."""
    ignore = _slack_mention_ignore_normalized(repo)
    if not ignore:
        return _maintainer_display_logins_normalized(repo)
    return [
        x
        for x in _maintainer_display_logins_normalized(repo)
        if x.lower() not in ignore
    ]


def slack_maintainer_plain_labels_for_repo(repo: dict) -> str:
    """Comma-separated GitHub logins for display **without** Slack user mentions.

    Use in org-scan **channel** digests so thread replies do not ping people via ``<@U…>`` or
    ``@username``.     Same source as :func:`slack_maintainer_mentions_for_repo` (``maintainer_display_logins`` minus ignore).
    """
    logins = _maintainer_display_logins_for_slack(repo)
    if not logins:
        return ""
    return ", ".join(logins)


def slack_login_to_mention(login: str, seen: Set[str]) -> Optional[str]:
    """One Slack mention for a GitHub login, or None if duplicate or mapping marked inactive."""
    login = (login or "").strip()
    if not login:
        return None
    key = login.lower()
    if key in seen:
        return None
    seen.add(key)
    rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
    if rec and rec.get("inactive"):
        return None
    sid = (rec or {}).get("slack_user_id") if rec else None
    if sid and str(sid).strip():
        return f"<@{str(sid).strip()}>"
    return f"@{login}"


def slack_maintainer_slack_user_ids_for_repo(repo: dict) -> List[str]:
    """Slack member IDs (``U…``) for maintainers with an active mapping.

    Same GitHub logins as :func:`slack_maintainer_mentions_for_repo` (``maintainer_display_logins``
    minus ``slack_mention_ignore_logins``); only entries with a non-empty ``slack_user_id`` in
    ``maintainer_slack_mappings_store`` are returned. Order preserved, duplicates removed.
    """
    logins = _maintainer_display_logins_for_slack(repo)
    out: List[str] = []
    seen: Set[str] = set()
    for login in logins:
        key = login.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
        if rec and rec.get("inactive"):
            continue
        sid = (rec or {}).get("slack_user_id") if rec else None
        s = str(sid).strip() if sid else ""
        if s and s not in out:
            out.append(s)
    return out


def slack_maintainer_mentions_for_repo(repo: dict) -> str:
    """Build Slack @mention text for tagging repo contacts (DMs / per-user issue alerts).

    **Single source of truth:** ``maintainer_display_logins`` — the same list the org scan fills
    from recent committers (with push access) and the admin UI can edit. Logins listed in
    ``slack_mention_ignore_logins`` are omitted here (still shown as maintainers in the admin UI).
    Maintainer Slack mappings marked ``inactive`` are omitted from mentions (no ``<@U…>`` or ``@login``).
    We never infer tags from Security-tab ``maintainers`` or any other user list. If there are no
    logins left after filtering, returns ``""``.

    For **org-scan channel threads**, prefer :func:`slack_maintainer_plain_labels_for_repo` to avoid
    noisy mention + thread notifications.
    """
    logins = _maintainer_display_logins_for_slack(repo)
    if not logins:
        return ""

    parts: list[str] = []
    seen: set[str] = set()
    for login in logins:
        m = slack_login_to_mention(login, seen)
        if m:
            parts.append(m)
    return " ".join(parts)


def slack_maintainer_contacts_for_repo(repo: dict) -> List[dict]:
    """Structured maintainer contacts: GitHub login plus the mapped Slack identity.

    Same source and filters as :func:`slack_maintainer_mentions_for_repo`
    (``maintainer_display_logins`` minus ``slack_mention_ignore_logins``, inactive mappings
    dropped) — so this lists exactly the people a Slack alert for the repo would reach.

    Deliberately returns **no** ``<@U…>`` text: reports that name maintainers across many
    repositories would otherwise notify everyone listed. Callers that really want a ping build
    it from ``slack_user_id`` themselves.
    """
    out: List[dict] = []
    seen: Set[str] = set()
    for login in _maintainer_display_logins_for_slack(repo):
        key = login.lower()
        if key in seen:
            continue
        seen.add(key)
        rec = maintainer_slack_mappings_store.find_one(github_login_normalized=key)
        if rec and rec.get("inactive"):
            continue
        sid = str((rec or {}).get("slack_user_id") or "").strip()
        name = str((rec or {}).get("slack_display_name") or "").strip() or str(
            (rec or {}).get("slack_username") or ""
        ).strip()
        out.append(
            {
                "github_login": login,
                "slack_user_id": sid or None,
                "slack_name": name or None,
                "mapped": bool(sid),
            }
        )
    return out
