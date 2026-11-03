"""Single-writer lease for background loops that mutate shared GCS state.

Every backend process starts the same background loops: the analytics collection (whose
silent scan rewrites ``security_issues``) and the org-scan scheduler (which starts full
scans). Those loops assume they are the only writer. They are not — the bucket is shared,
so any second process pointed at it runs them too.

A second writer is not harmless. An old deployment left running against the same bucket
with stale credentials can read failed alert fetches as "no open alerts" and delete stored
issues as resolved, or win the scheduler race and run scans with the wrong credentials.

This module makes those loops refuse to run unless the process holds a bucket-wide lease.
One holder at a time; a holder that stops renewing (crash, redeploy, scaled-to-zero revision)
loses it after the TTL and another process takes over. The lease is taken with a GCS
generation precondition, so two processes racing for a free lease cannot both win.

It fails **closed**: any doubt about ownership — an unreadable lease, a lost race, a GCS
error — means this process does not hold it and skips the work. Skipping a cycle of analytics
costs an hour of freshness; running a second writer costs the whole issue store.

Work a person asked for (an admin or Slack "run the scan now") is deliberately *not* gated:
it runs on the instance serving that request, which is by definition the live one.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from google.api_core.exceptions import PreconditionFailed
from google.cloud.exceptions import NotFound

logger = logging.getLogger(__name__)

# Identity of THIS process, regenerated on every start so a restarted instance never
# mistakes a lease written by its predecessor for one it still holds.
INSTANCE_ID = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"

BLOB_NAME = "data/background_worker_lease.json"

# How long a lease stays valid without renewal, and how often the holder renews it.
# The gap absorbs several missed renewals before another instance may take over.
LEASE_TTL_SECONDS = 300
LEASE_RENEW_SECONDS = 60

_state_lock = threading.Lock()
# Local expiry of the lease this process last won; None when it holds nothing.
_held_until: Optional[datetime] = None
# Last owner we observed, to log takeovers once rather than every renewal.
_last_logged_owner: Optional[str] = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(value: object) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _read_lease() -> tuple[dict, int]:
    """Current lease document and its GCS generation (``{}``, 0 when it does not exist).

    Raises on anything else, so an unreadable lease can never be mistaken for a free one.
    """
    from models.json_store import _get_gcs_bucket

    bucket = _get_gcs_bucket()
    try:
        blob = bucket.get_blob(BLOB_NAME)
    except NotFound:
        return {}, 0
    if blob is None:
        return {}, 0
    content = blob.download_as_text()
    generation = int(blob.generation or 0)
    if not content:
        return {}, generation
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError(f"{BLOB_NAME} holds {type(data).__name__}, expected an object")
    return data, generation


def acquire_or_renew(ttl_seconds: int = LEASE_TTL_SECONDS) -> bool:
    """Take the lease, or renew it when this process already holds it.

    Returns True only when this process is the confirmed holder afterwards.
    """
    global _held_until, _last_logged_owner

    from version import BACKEND_VERSION

    try:
        current, generation = _read_lease()
    except Exception as exc:
        logger.warning("[Lease] Could not read %s (%s) — standing down", BLOB_NAME, exc)
        with _state_lock:
            _held_until = None
        return False

    owner = current.get("owner")
    expires_at = _parse_iso(current.get("expires_at"))
    now = _now()

    if owner and owner != INSTANCE_ID and expires_at and expires_at > now:
        with _state_lock:
            _held_until = None
            if _last_logged_owner != owner:
                _last_logged_owner = owner
                logger.info(
                    "[Lease] Background jobs are held by %s until %s — this instance (%s) "
                    "will not run them",
                    owner,
                    expires_at.isoformat(),
                    INSTANCE_ID,
                )
        return False

    new_expiry = now + timedelta(seconds=max(30, int(ttl_seconds)))
    payload = {
        "owner": INSTANCE_ID,
        "acquired_at": (
            current.get("acquired_at")
            if owner == INSTANCE_ID and current.get("acquired_at")
            else now.isoformat()
        ),
        "renewed_at": now.isoformat(),
        "expires_at": new_expiry.isoformat(),
        "backend_version": BACKEND_VERSION,
    }

    try:
        from models.json_store import _get_gcs_bucket

        blob = _get_gcs_bucket().blob(BLOB_NAME)
        blob.upload_from_string(
            json.dumps(payload, indent=2),
            content_type="application/json",
            if_generation_match=generation,
        )
    except PreconditionFailed:
        # Another instance claimed the free lease microseconds earlier. It is the holder.
        with _state_lock:
            _held_until = None
        logger.info("[Lease] Lost the race for background jobs — another instance holds them")
        return False
    except Exception as exc:
        logger.warning("[Lease] Could not write %s (%s) — standing down", BLOB_NAME, exc)
        with _state_lock:
            _held_until = None
        return False

    with _state_lock:
        was_holding = _held_until is not None
        _held_until = new_expiry
        _last_logged_owner = INSTANCE_ID
    if not was_holding:
        logger.info(
            "[Lease] This instance (%s, backend %s) now runs the background jobs",
            INSTANCE_ID,
            BACKEND_VERSION,
        )
    return True


def holds_lease() -> bool:
    """True when this process took the lease and it has not lapsed locally.

    Cheap and non-blocking: the loops call it on every tick, the renewer does the I/O.
    """
    with _state_lock:
        return _held_until is not None and _held_until > _now()


def release() -> None:
    """Give the lease up on a clean shutdown so a redeploy takes over at once."""
    global _held_until

    with _state_lock:
        holding = _held_until is not None
        _held_until = None
    if not holding:
        return

    try:
        current, generation = _read_lease()
        if current.get("owner") != INSTANCE_ID:
            return
        from models.json_store import _get_gcs_bucket

        _get_gcs_bucket().blob(BLOB_NAME).delete(if_generation_match=generation)
        logger.info("[Lease] Released background jobs on shutdown (%s)", INSTANCE_ID)
    except Exception as exc:
        # The TTL expiry is the backstop; a failed release costs one lease period.
        logger.warning("[Lease] Release failed (%s) — it will lapse in ≤%ss", exc, LEASE_TTL_SECONDS)
