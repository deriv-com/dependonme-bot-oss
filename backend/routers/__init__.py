"""Routers package."""

from . import auth
from . import repos
from . import issues
from . import subscriptions
from . import admin
from . import analytics
from . import stale_repos

__all__ = [
    "auth",
    "repos",
    "issues",
    "subscriptions",
    "admin",
    "analytics",
    "stale_repos",
]
