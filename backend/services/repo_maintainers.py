"""Editing a repository's maintainer list (``maintainer_display_logins``).

That field is the single source of truth for who Dependonme @-mentions about a repo — see
:mod:`services.maintainer_slack_mentions` — so writes go through here rather than being
open-coded per caller. The admin dashboard (``routers.admin``) and the Slack agent both use
these helpers, which keeps one definition of "set this repo's maintainers": canonicalize the
logins, rebuild the user rows in ``maintainers``, and merge the result into the incremental
registry the pickers read.

The org scan rebuilds ``maintainer_display_logins`` from GitHub's recent contributors, so a manual
edit alone would be undone by the next scan. Each edit is therefore also recorded as a per-repo
decision the scan honours:

* ``maintainer_opt_out_logins`` — removed from this repo (by themselves or an admin). The scan
  never adds them back; the next contributor takes the slot.
* ``maintainer_pinned_logins`` — added to this repo by hand. The scan always keeps them.

Adding someone clears their opt-out; removing someone clears their pin.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

# Mutations the Slack agent exposes; "replace" is the dashboard's whole-list semantic.
MAINTAINER_ACTIONS = ("add", "remove", "replace")

OPT_OUT_FIELD = "maintainer_opt_out_logins"
PINNED_FIELD = "maintainer_pinned_logins"


class UnknownMaintainerLogin(ValueError):
    """A login that is not selectable — i.e. absent from the maintainer registry."""

    def __init__(self, raw: Any):
        self.raw = raw
        super().__init__(f"Unknown maintainer (not in maintainers registry): {raw}")


def normalize_login(raw: Any) -> str:
    """'@Octocat' → 'octocat'."""
    return str(raw or "").strip().lstrip("@").lower()


def minimal_user_maintainer(login: str) -> Dict[str, Any]:
    """Synthetic Security-tab–style row so repo access + registry merge behave like an org scan."""
    return {
        "kind": "user",
        "login": (login or "").strip(),
        "permissions": {"admin": False, "maintain": True, "push": True},
        "role_name": "maintain",
    }


def registry_allowed_logins() -> Dict[str, str]:
    """Selectable maintainers: normalized login → canonical display login (org-wide registry)."""
    from routers.admin import _merged_allowed_github_logins_for_picker

    return _merged_allowed_github_logins_for_picker()


def repo_display_logins(repo: dict) -> List[str]:
    """This repo's stored ``maintainer_display_logins``, stripped and de-duplicated."""
    out: List[str] = []
    seen: set[str] = set()
    for raw in repo.get("maintainer_display_logins") or []:
        s = str(raw).strip()
        k = s.lstrip("@").lower()
        if not k or k in seen:
            continue
        seen.add(k)
        out.append(s)
    return out


def allowed_with_repo_logins(repo: dict) -> Dict[str, str]:
    """Registry plus logins already stored on this repo.

    Without the repo's own entries, removing one maintainer could fail because a *different*
    stale login left in the list is no longer in the registry. Only values already persisted on
    the repo are admitted, so this never widens who can be newly added beyond the registry —
    :func:`resolve_maintainer_delta` checks additions against the registry separately.
    """
    allowed = dict(registry_allowed_logins())
    for login in repo_display_logins(repo):
        allowed.setdefault(login.lstrip("@").lower(), login.lstrip("@"))
    return allowed


def canonicalize_maintainer_logins(
    raw_logins: Sequence[Any], allowed: Dict[str, str]
) -> List[str]:
    """Validate against ``allowed`` and return canonical display logins, order preserved, deduped.

    Raises :class:`UnknownMaintainerLogin` on the first login that is not selectable.
    """
    seen: set[str] = set()
    canonical: List[str] = []
    for raw in raw_logins:
        nk = normalize_login(raw)
        if not nk:
            continue
        if nk not in allowed:
            raise UnknownMaintainerLogin(raw)
        if nk in seen:
            continue
        seen.add(nk)
        canonical.append(allowed[nk])
    return canonical


def resolve_maintainer_delta(
    repo: dict,
    action: str,
    github_logins: Sequence[Any],
    allowed: Optional[Dict[str, str]] = None,
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Compute the new maintainer list for ``action``.

    Returns ``(new_logins, added, removed, no_ops)``. ``add`` and ``replace`` validate against
    the registry; ``remove`` does not, so a stale or renamed login can always be taken off a
    repo. Deltas are computed server-side from the stored list, so a caller never has to restate
    the whole roster to change one entry — which is what keeps the Slack agent from silently
    dropping maintainers it forgot to mention.
    """
    act = (action or "").strip().lower()
    if act not in MAINTAINER_ACTIONS:
        raise ValueError(f"action must be one of {', '.join(MAINTAINER_ACTIONS)}")

    current = repo_display_logins(repo)
    current_keys = {x.lstrip("@").lower() for x in current}

    if act == "remove":
        drop, no_ops = [], []
        for raw in github_logins:
            nk = normalize_login(raw)
            if not nk:
                continue
            (drop if nk in current_keys else no_ops).append(nk)
        drop_set = set(drop)
        new_logins = [x for x in current if x.lstrip("@").lower() not in drop_set]
        removed = [x for x in current if x.lstrip("@").lower() in drop_set]
        return new_logins, [], removed, no_ops

    allowed = allowed if allowed is not None else registry_allowed_logins()
    requested = canonicalize_maintainer_logins(github_logins, allowed)

    if act == "replace":
        new_keys = {x.lstrip("@").lower() for x in requested}
        added = [x for x in requested if x.lstrip("@").lower() not in current_keys]
        removed = [x for x in current if x.lstrip("@").lower() not in new_keys]
        return requested, added, removed, []

    added, no_ops = [], []
    new_logins = list(current)
    for login in requested:
        if login.lstrip("@").lower() in current_keys:
            no_ops.append(login)
            continue
        new_logins.append(login)
        current_keys.add(login.lstrip("@").lower())
        added.append(login)
    return new_logins, added, [], no_ops


def _login_list(raw: Any) -> List[str]:
    """Stored login list: stripped, '@' removed, de-duplicated case-insensitively, order kept."""
    out: List[str] = []
    seen: set[str] = set()
    for item in raw or []:
        s = str(item or "").strip().lstrip("@")
        if s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out


def repo_opt_outs(repo: Optional[dict]) -> set:
    """Lowercased logins removed from this repo; the scan must not add them back."""
    return {x.lower() for x in _login_list((repo or {}).get(OPT_OUT_FIELD))}


def repo_pins(repo: Optional[dict]) -> List[str]:
    """Logins added to this repo by hand; the scan always keeps them."""
    return _login_list((repo or {}).get(PINNED_FIELD))


def decisions_after_edit(repo: dict, new_display: Sequence[str]) -> Dict[str, List[str]]:
    """Opt-out / pin lists after the maintainer list changes from the stored one to *new_display*."""
    old = {x.lstrip("@").lower(): x for x in repo_display_logins(repo)}
    new = {str(x).strip().lstrip("@").lower(): str(x).strip() for x in new_display if str(x).strip()}
    removed = [old[k] for k in old if k not in new]
    added = [new[k] for k in new if k not in old]

    opt_outs = [x for x in _login_list(repo.get(OPT_OUT_FIELD)) if x.lower() not in new]
    pins = [x for x in _login_list(repo.get(PINNED_FIELD)) if x.lower() in new]
    opt_outs = _login_list(opt_outs + removed)
    pins = _login_list(pins + added)
    return {OPT_OUT_FIELD: opt_outs, PINNED_FIELD: pins}


def resolve_scanned_display_logins(
    auto_display: Sequence[str], repo: Optional[dict], excluded: set
) -> List[str]:
    """The scan's list after this repo's decisions: pinned people first, then the auto picks.

    *auto_display* must already have been computed with :func:`repo_opt_outs` in *excluded*, so
    an opted-out contributor's slot went to the next contributor.
    """
    opted_out = repo_opt_outs(repo)
    out: List[str] = []
    seen: set[str] = set()
    for login in list(repo_pins(repo)) + [str(x).strip() for x in auto_display]:
        key = login.lstrip("@").lower()
        if not key or key in seen or key in opted_out or key in excluded:
            continue
        seen.add(key)
        out.append(login)
    return out


def apply_decisions_to_maintainer_rows(maintainers: List[Dict[str, Any]], repo: Optional[dict]) -> List[Dict[str, Any]]:
    """Drop opted-out users from the scan's maintainer rows and make sure pinned users have one."""
    opted_out = repo_opt_outs(repo)
    rows = [
        m for m in maintainers or []
        if not (
            isinstance(m, dict)
            and m.get("kind") == "user"
            and str(m.get("login") or "").lower() in opted_out
        )
    ]
    have = {
        str(m.get("login") or "").lower()
        for m in rows
        if isinstance(m, dict) and m.get("kind") == "user"
    }
    for login in repo_pins(repo):
        if login.lower() not in have and login.lower() not in opted_out:
            rows.append(minimal_user_maintainer(login))
    return rows


def apply_repo_maintainer_display_logins(
    repository_id: str,
    repo: dict,
    logins: Sequence[Any],
    allowed: Dict[str, str],
) -> List[str]:
    """Persist ``logins`` as the repo's maintainers and sync the registry.

    Rebuilds the ``user`` rows in ``maintainers`` (non-user rows such as teams are kept) so repo
    access checks and the registry merge see the same people, then records the edit time.
    """
    from models.json_store import now_iso, repositories_store

    canonical = canonicalize_maintainer_logins(logins, allowed)
    decisions = decisions_after_edit(repo, canonical)

    old_maintainers = repo.get("maintainers") or []
    non_users = [
        m for m in old_maintainers
        if not (isinstance(m, dict) and m.get("kind") == "user")
    ]
    updated_maintainers = non_users + [minimal_user_maintainer(x) for x in canonical]

    repositories_store.update(
        repository_id,
        {
            "maintainer_display_logins": canonical,
            "maintainers": updated_maintainers,
            "last_maintainers_sync_at": now_iso(),
            **decisions,
        },
    )

    full_name = (repo.get("full_name") or "").strip()
    if full_name:
        try:
            from services.maintainers_registry import merge_repo_maintainers_into_registry

            merge_repo_maintainers_into_registry(full_name, updated_maintainers, canonical)
        except Exception:
            logger.exception(
                "merge_repo_maintainers_into_registry after maintainer edit failed for %s",
                full_name,
            )
    return canonical
