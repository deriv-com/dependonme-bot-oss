"""Per-user rate limits for actions that spend LLM tokens or GitHub API quota.

Limits are hourly sliding windows kept in memory, so with several backend replicas each replica
enforces its own count. A limit of 0 turns that limit off.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Deque, Dict, Optional

from fastapi import Depends, HTTPException

WINDOW_SEC = 3600


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_sec: int = WINDOW_SEC) -> Optional[int]:
        """Record one action for ``key``. Returns seconds to wait if over ``limit``, else None."""
        if limit <= 0:
            return None
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= window_sec:
                hits.popleft()
            if len(hits) >= limit:
                return max(1, int(window_sec - (now - hits[0])) + 1)
            hits.append(now)
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()

# Setting name on config.Settings for each limited action.
_LIMIT_SETTINGS = {
    "ai": "rate_limit_ai_per_hour",
    "scan": "rate_limit_scan_per_hour",
    "slack": "rate_limit_slack_turns_per_hour",
}


def check(action: str, subject: str) -> Optional[int]:
    """Count one ``action`` by ``subject``; returns seconds to wait when the limit is reached."""
    from config import get_settings

    limit = int(getattr(get_settings(), _LIMIT_SETTINGS[action], 0) or 0)
    return limiter.hit(f"{action}:{subject}", limit)


def rate_limited(action: str):
    """FastAPI dependency that applies the ``action`` limit to the signed-in user."""
    from deps import get_current_user

    async def _dependency(current_user: dict = Depends(get_current_user)) -> None:
        retry_after = check(action, str(current_user.get("id") or ""))
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail=f"Too many requests. Try again in {max(1, retry_after // 60)} minute(s).",
                headers={"Retry-After": str(retry_after)},
            )

    return _dependency
