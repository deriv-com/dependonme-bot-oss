"""Bind configured privileged GitHub logins to a numeric GitHub account ID.

``ADMIN_GITHUB_LOGINS`` and ``SUPER_ADMIN_GITHUB_LOGINS`` name accounts by login, and GitHub
logins can be renamed and re-registered by someone else. The first account that signs in with a
listed login claims it: its numeric GitHub ID is stored, and from then on that login grants the
role only to the same account. To move a login to a different account, remove its entry from
``data/admin_identity_pins.json``.
"""

from __future__ import annotations

import logging
from typing import Iterable, Optional

from models.json_store import DocumentStore

logger = logging.getLogger(__name__)

_pins_store = DocumentStore("admin_identity_pins", cache_ttl=60)


def _normalise(login: Optional[str]) -> str:
    return (login or "").strip().lower()


def login_matches_pinned(user: dict, configured_logins: Iterable[str]) -> bool:
    """True when ``user`` has one of ``configured_logins`` and is the account pinned to it.

    Fails closed: no GitHub ID on the user, or an unreadable pin store, means no match.
    """
    login = _normalise(user.get("github_username"))
    if not login or login not in {_normalise(x) for x in configured_logins if _normalise(x)}:
        return False
    github_id = user.get("github_id")
    if github_id in (None, ""):
        return False
    github_id = str(github_id)

    try:
        pins = _pins_store.get() or {}
        pinned = pins.get(login)
        if pinned is None:

            def _claim(current: dict) -> dict:
                if current.get(login):
                    return dict(current)
                return {**current, login: github_id}

            pins = _pins_store.update(_claim)
            pinned = pins.get(login)
            if pinned == github_id:
                logger.info("[Identity] Pinned privileged login %s to GitHub account %s", login, github_id)
    except Exception:
        logger.exception("[Identity] Could not read or write identity pins; refusing %s", login)
        return False

    if str(pinned) != github_id:
        logger.warning(
            "[Identity] Refused privileged login %s: GitHub account %s is not the pinned account",
            login,
            github_id,
        )
        return False
    return True
