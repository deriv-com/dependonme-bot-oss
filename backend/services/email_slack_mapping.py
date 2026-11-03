"""Fill missing GitHub-to-Slack mappings from an email both sides share.

Writes go through :func:`services.maintainer_slack_mapping.upsert_mapping`, the same row
(``msm_<login>`` in ``maintainer_slack_mappings``) the Slack Mapping page and the Slack agent use.
GitHub's public profile email is tried first, then that person's latest commit email.
Slack ``users.lookupByEmail`` returns the member id. Addresses are not stored.
A row an admin already mapped, or marked inactive, is left alone.

Failed lookups (``no_email`` / ``slack_miss``) are recorded so the next click skips that login
for :data:`ATTEMPT_SKIP_DAYS` and prefers untried maintainers first. ``missing_scope`` records
nothing and stops the run.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_NOREPLY = "noreply.github.com"
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Bound one scan so a large unmapped set does not hold the follow-up for hours.
LOOKUP_LIMIT = 80
# A running job with no local task and no fresh heartbeat is treated as dead.
_JOB_STALE_SECONDS = 180
ATTEMPT_SKIP_DAYS = 7
# Bot credential problems. Stop the run and do not remember the maintainer.
_AUTH_STOP_ERRORS = frozenset(
    {"missing_scope", "invalid_auth", "token_revoked", "account_inactive", "not_authed"}
)
_MISSING_TOKEN = (
    "Slack bot token is missing. Set SLACK_BOT_TOKEN to an xoxb- token, "
    "and reinstall the Slack app with the users:read.email scope."
)
_SCOPE_STOP = "Slack rejected the email lookup. The bot needs the users:read.email scope."
_AUTH_STOP = "Slack rejected the email lookup. The bot token is invalid, revoked, or inactive."
_STALE_JOB = "Email matching stopped before it finished. Click Match by email to try again."
_job_task: Optional[asyncio.Task] = None
_start_guard: Optional[tuple] = None
_match_guard: Optional[tuple] = None


class SlackEmailMappingError(Exception):
    """Email matching cannot run. The admin route turns this into HTTP 503."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def usable_email(value: Any) -> Optional[str]:
    """A real mailbox Slack can look up. GitHub noreply addresses are rejected."""
    if not isinstance(value, str):
        return None
    email = value.strip().lower()
    if not _EMAIL.match(email):
        return None
    if email.endswith(f"@{_NOREPLY}") or email.endswith(f".{_NOREPLY}"):
        return None
    return email


def prefer_profile_email(profile: Any, commit_email: Any) -> Optional[str]:
    """Profile email wins. The commit email is the fallback."""
    return usable_email(profile) or usable_email(commit_email)


def _parse_attempt_at(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _load_attempts() -> Dict[str, dict]:
    from models.json_store import maintainer_email_match_attempts_store

    doc = maintainer_email_match_attempts_store.get()
    if not isinstance(doc, dict):
        return {}
    by_login = doc.get("by_login")
    if not isinstance(by_login, dict):
        return {}
    out: Dict[str, dict] = {}
    for key, rec in by_login.items():
        login = str(key or "").strip().lower()
        if not login or not isinstance(rec, dict):
            continue
        out[login] = rec
    return out


def _save_attempts(attempts: Dict[str, dict]) -> None:
    from models.json_store import maintainer_email_match_attempts_store, now_iso

    maintainer_email_match_attempts_store.set(
        {"by_login": attempts, "updated_at": now_iso()}
    )


def _record_attempt(attempts: Dict[str, dict], login: str, reason: str, now: datetime) -> None:
    key = str(login or "").strip().lower()
    if not key:
        return
    attempts[key] = {"reason": reason, "at": now.astimezone(timezone.utc).isoformat()}


def _clear_attempt(attempts: Dict[str, dict], login: str) -> None:
    key = str(login or "").strip().lower()
    if key:
        attempts.pop(key, None)


def _attempt_age(rec: Optional[dict], now: datetime) -> Optional[timedelta]:
    if not isinstance(rec, dict):
        return None
    at = _parse_attempt_at(rec.get("at"))
    if at is None:
        return None
    return now - at


def _is_in_cooldown(rec: Optional[dict], now: datetime) -> bool:
    age = _attempt_age(rec, now)
    if age is None:
        return False
    return age < timedelta(days=ATTEMPT_SKIP_DAYS)


def _order_eligible(logins: List[str], attempts: Dict[str, dict], now: datetime) -> List[str]:
    """Untried first (alphabetical), then expired-cooldown retries oldest first."""
    untried: List[str] = []
    retry: List[Tuple[datetime, str]] = []
    for login in logins:
        key = login.strip().lower()
        rec = attempts.get(key)
        age = _attempt_age(rec, now)
        if age is None:
            untried.append(login)
            continue
        if age >= timedelta(days=ATTEMPT_SKIP_DAYS):
            at = _parse_attempt_at(rec.get("at")) or now
            retry.append((at, login))
    untried.sort(key=lambda s: s.lower())
    retry.sort(key=lambda item: (item[0], item[1].lower()))
    return untried + [login for _at, login in retry]


def _report_progress(
    on_progress: Optional[Callable[[Optional[str], Dict[str, Any]], None]],
    login: Optional[str],
    counts: Dict[str, Any],
) -> None:
    if on_progress is None:
        return
    try:
        on_progress(login, dict(counts))
    except Exception:
        logger.exception("Email match progress update failed")


async def match_unmapped_maintainers(
    org_scan_service: Any,
    *,
    limit: int = LOOKUP_LIMIT,
    on_progress: Optional[Callable[[Optional[str], Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Map up to ``limit`` maintainers who do not yet have a Slack user id.

    A genuine Slack miss (``users_not_found``, returned as ``(None, None)``) and a missing
    GitHub email are recorded for :data:`ATTEMPT_SKIP_DAYS`. Auth failures and
    ``missing_scope`` stop the run and record nothing. Other Slack errors increment
    ``lookup_error`` and are retried next time. ``pending_left`` counts only maintainers
    still eligible this run who were not finished.

    ``on_progress`` is called with the login currently being matched and a copy of the
    counts so far. The daily scan omits it. The admin button uses it to publish status.
    """
    from services.maintainer_slack_mapping import find_mapping, maintainer_counts_and_display, upsert_mapping

    counts = {
        "mapped": 0,
        "already_mapped": 0,
        "no_email": 0,
        "slack_miss": 0,
        "stopped": 0,
        "pending_left": 0,
        "skipped_cooldown": 0,
        "lookup_error": 0,
    }
    notification = getattr(org_scan_service, "notification_service", None)
    github = getattr(org_scan_service, "github_service", None)
    if notification is None or github is None:
        raise SlackEmailMappingError("Organization scan is not available.")
    token, _err = notification._resolve_slack_bot_token()
    if not token:
        logger.warning("Email Slack mapping unavailable — no bot token")
        raise SlackEmailMappingError(_MISSING_TOKEN)

    now = datetime.now(timezone.utc)
    attempts = _load_attempts()
    attempts_dirty = False

    maintainer_counts, display = maintainer_counts_and_display()
    candidates: List[str] = []
    for key in sorted(maintainer_counts):
        existing = find_mapping(key)
        # An admin mapping or an inactive flag is a decision. Do not replace it, and do not
        # clear ``inactive`` — upsert_mapping would, because assigning a Slack user re-enables mentions.
        if existing and (
            existing.get("inactive") or str(existing.get("slack_user_id") or "").strip()
        ):
            counts["already_mapped"] += 1
            continue
        candidates.append(display.get(key) or key)

    eligible_raw: List[str] = []
    for login in candidates:
        key = login.strip().lower()
        if _is_in_cooldown(attempts.get(key), now):
            counts["skipped_cooldown"] += 1
            continue
        eligible_raw.append(login)

    eligible = _order_eligible(eligible_raw, attempts, now)
    if not eligible:
        counts["pending_left"] = 0
        return counts

    batch = eligible[: max(1, limit)]
    repo_for_login = _one_repo_per_login()
    seen_email: Dict[str, Tuple[Optional[dict], Optional[str]]] = {}
    processed = 0
    for login in batch:
        _report_progress(on_progress, login, counts)
        try:
            email = await _email_for_login(github, org_scan_service, login, repo_for_login.get(login.lower()))
            address = usable_email(email)
            if not address:
                counts["no_email"] += 1
                _record_attempt(attempts, login, "no_email", now)
                attempts_dirty = True
                processed += 1
                continue
            if address in seen_email:
                slack_user, error = seen_email[address]
            else:
                slack_user, error = await notification.lookup_slack_user_by_email(token, address)
                seen_email[address] = (slack_user, error)
                await asyncio.sleep(0.25)
            if error in _AUTH_STOP_ERRORS:
                logger.warning("Slack email lookup stopped: %s", error)
                counts["stopped"] += 1
                counts["stop_reason"] = error
                # Do not record an attempt — the bot is misconfigured, not this maintainer.
                break
            if error:
                counts["lookup_error"] += 1
                continue
            if not slack_user or not str(slack_user.get("id") or "").strip():
                counts["slack_miss"] += 1
                _record_attempt(attempts, login, "slack_miss", now)
                attempts_dirty = True
                processed += 1
                continue
            try:
                upsert_mapping(login, slack_user)
            except Exception:
                logger.exception("Could not save Slack mapping for %s", login)
                counts["slack_miss"] += 1
                _record_attempt(attempts, login, "slack_miss", now)
                attempts_dirty = True
                processed += 1
                continue
            _clear_attempt(attempts, login)
            attempts_dirty = True
            counts["mapped"] += 1
            processed += 1
            logger.info("Mapped GitHub login %s to Slack from a shared email", login)
        finally:
            _report_progress(on_progress, login, counts)

    if attempts_dirty:
        _save_attempts(attempts)
    counts["pending_left"] = max(0, len(eligible) - processed)
    return counts


def _one_repo_per_login() -> Dict[str, str]:
    """Lowercased login to one stored ``owner/repo`` that lists them."""
    from models.json_store import repositories_store

    found: Dict[str, str] = {}
    try:
        repos = repositories_store.get_all()
    except Exception:
        logger.warning("Could not read repositories for email mapping", exc_info=True)
        return found
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        full_name = str(repo.get("full_name") or "").strip()
        if "/" not in full_name:
            continue
        for login in repo.get("maintainer_display_logins") or []:
            key = str(login or "").strip().lower()
            if key and key not in found:
                found[key] = full_name
    return found


async def _email_for_login(github: Any, org_scan_service: Any, login: str, full_name: Optional[str]) -> Optional[str]:
    org = (full_name or "").split("/", 1)[0]
    settings = getattr(org_scan_service, "settings", None)
    configured = [
        str(item).strip()
        for item in (getattr(settings, "org_scan_github_orgs", None) or [])
        if str(item).strip()
    ]
    token_org = org or (configured[0] if configured else "")
    try:
        token = await github.get_org_scan_token(token_org) if token_org else None
    except Exception:
        logger.warning("No GitHub token for email lookup of %s", login)
        return None
    if not token:
        return None
    profile = await github.get_public_user_email(login, token)
    commit_email = None
    if full_name and "/" in full_name and not usable_email(profile):
        owner, repo = full_name.split("/", 1)
        identity = await github.latest_commit_identity(owner, repo, token, author=login)
        if isinstance(identity, dict):
            commit_email = identity.get("email")
    return prefer_profile_email(profile, commit_email)


def email_match_finished_today(moment: Optional[datetime] = None) -> bool:
    """True when today's pass (SCHEDULE_TIMEZONE calendar day) already wrote through the store."""
    from config import get_settings
    from models.json_store import maintainer_email_match_store

    now = moment or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    day = now.astimezone(get_settings().schedule_tz).date().isoformat()
    progress = maintainer_email_match_store.get()
    return (
        isinstance(progress, dict)
        and progress.get("day") == day
        and progress.get("completed") is True
    )


async def maybe_match_maintainers_by_email(org_scan_service: Any) -> Dict[str, Any]:
    """Run one email match per calendar day (SCHEDULE_TIMEZONE) on the lease-holding scheduler.

    Already-mapped and inactive rows are skipped inside :func:`match_unmapped_maintainers`.
    A missing bot token or a Slack scope failure still closes the day so the loop does not
    retry every minute. The admin button surfaces the missing token as HTTP 503.
    """
    from config import get_settings
    from models.json_store import maintainer_email_match_store, now_iso

    now = datetime.now(timezone.utc)
    day = now.astimezone(get_settings().schedule_tz).date().isoformat()
    if email_match_finished_today(now):
        return {"skipped": "done_today"}
    # Share the lock with the admin button so a click and the daily pass do not
    # look up the same maintainers at the same time.
    try:
        async with _match_lock():
            summary = await match_unmapped_maintainers(org_scan_service)
    except SlackEmailMappingError as exc:
        # Close the day so a missing token does not retry every scheduler tick.
        logger.warning("Daily GitHub to Slack email match unavailable: %s", exc.detail)
        summary = {
            "mapped": 0,
            "already_mapped": 0,
            "no_email": 0,
            "slack_miss": 0,
            "stopped": 0,
            "pending_left": 0,
            "skipped_cooldown": 0,
            "lookup_error": 0,
            "error": exc.detail,
        }
    logger.info("Daily GitHub to Slack email match: %s", summary)
    maintainer_email_match_store.set(
        {"day": day, "completed": True, "summary": summary, "updated_at": now_iso()}
    )
    return summary


def _empty_counts() -> Dict[str, Any]:
    return {
        "mapped": 0,
        "already_mapped": 0,
        "no_email": 0,
        "slack_miss": 0,
        "stopped": 0,
        "pending_left": 0,
        "skipped_cooldown": 0,
        "lookup_error": 0,
    }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _job_store():
    from models.json_store import maintainer_email_match_job_store

    return maintainer_email_match_job_store


def _read_job() -> dict:
    doc = _job_store().get()
    return doc if isinstance(doc, dict) else {}


def _local_job_alive() -> bool:
    task = _job_task
    return task is not None and not task.done()


def _multi_instance() -> bool:
    try:
        from config import get_settings

        return bool(get_settings().org_scan_multi_instance)
    except Exception:
        logger.warning("Could not read org_scan_multi_instance", exc_info=True)
        return False


def _heartbeat_fresh(doc: dict) -> bool:
    raw = doc.get("updated_at")
    if not isinstance(raw, str) or not raw.strip():
        return False
    try:
        at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - at).total_seconds() < _JOB_STALE_SECONDS


def _public_job(doc: dict) -> Dict[str, Any]:
    summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else None
    login = doc.get("current_login")
    error = doc.get("error")
    return {
        "running": bool(doc.get("running")),
        "current_login": login.strip() if isinstance(login, str) and login.strip() else None,
        "error": error if isinstance(error, str) and error.strip() else None,
        "summary": summary,
        "started_at": doc.get("started_at"),
        "updated_at": doc.get("updated_at"),
        "finished_at": doc.get("finished_at"),
    }


def _lock_for(slot: str) -> asyncio.Lock:
    global _start_guard, _match_guard
    loop_id = id(asyncio.get_running_loop())
    current = _start_guard if slot == "start" else _match_guard
    if current is None or current[0] != loop_id:
        current = (loop_id, asyncio.Lock())
        if slot == "start":
            _start_guard = current
        else:
            _match_guard = current
    return current[1]


def _start_lock() -> asyncio.Lock:
    return _lock_for("start")


def _match_lock() -> asyncio.Lock:
    return _lock_for("match")


def reconcile_email_match_job() -> Dict[str, Any]:
    """Drop a running flag left by a dead process so Match by email can start again.

    One API process (the default) clears the flag whenever this process has no task.
    Several replicas keep a fresh ``updated_at`` so they do not cancel each other's job.
    """
    global _job_task
    doc = _read_job()
    if not doc.get("running"):
        return _public_job(doc)
    if _local_job_alive():
        return _public_job(doc)
    if _multi_instance() and _heartbeat_fresh(doc):
        return _public_job(doc)
    now = _now_iso()
    cleared = {
        **doc,
        "running": False,
        "current_login": None,
        "error": doc.get("error") or _STALE_JOB,
        "finished_at": doc.get("finished_at") or now,
        "updated_at": now,
    }
    try:
        _job_store().set(cleared)
    except Exception:
        logger.exception("Could not clear a stale email match job")
    _job_task = None
    return _public_job(cleared)


def email_match_job_status() -> Dict[str, Any]:
    return reconcile_email_match_job()


def _stop_message(summary: Dict[str, Any]) -> Optional[str]:
    if not summary.get("stopped"):
        return None
    if str(summary.get("stop_reason") or "") == "missing_scope":
        return _SCOPE_STOP
    return _AUTH_STOP


async def start_email_match_job(org_scan_service: Any) -> Dict[str, Any]:
    """Start one background match and return immediately.

    A second call while that job is running returns the same status with ``started`` false.
    """
    global _job_task
    async with _start_lock():
        current = reconcile_email_match_job()
        if current.get("running"):
            return {**current, "started": False}
        notification = getattr(org_scan_service, "notification_service", None)
        github = getattr(org_scan_service, "github_service", None)
        if notification is None or github is None:
            raise SlackEmailMappingError("Organization scan is not available.")
        token, _token_error = notification._resolve_slack_bot_token()
        if not token:
            logger.warning("Email Slack mapping unavailable — no bot token")
            raise SlackEmailMappingError(_MISSING_TOKEN)
        now = _now_iso()
        initial = {
            "running": True,
            "current_login": None,
            "error": None,
            "summary": _empty_counts(),
            "started_at": now,
            "updated_at": now,
            "finished_at": None,
        }
        _job_store().set(initial)
        _job_task = asyncio.create_task(_run_email_match_job(org_scan_service))
        return {**_public_job(initial), "started": True}


async def _run_email_match_job(org_scan_service: Any) -> None:
    # Repeat counts for the same login at most every couple of seconds. A new login is
    # written immediately so the page can show who is being processed.
    last_write = 0.0
    last_login: Optional[str] = None

    def on_progress(login: Optional[str], counts: Dict[str, Any]) -> None:
        nonlocal last_write, last_login
        now = time.monotonic()
        if login == last_login and last_write and now - last_write < 2:
            return
        last_write = now
        last_login = login
        try:
            _job_store().patch(
                {
                    "running": True,
                    "current_login": login,
                    "summary": counts,
                    "updated_at": _now_iso(),
                }
            )
        except Exception:
            logger.exception("Could not save email match progress")

    summary: Dict[str, Any] = _empty_counts()
    error: Optional[str] = None
    try:
        async with _match_lock():
            summary = await match_unmapped_maintainers(
                org_scan_service, limit=LOOKUP_LIMIT, on_progress=on_progress
            )
        error = _stop_message(summary)
        summary = dict(summary)
        summary.pop("stop_reason", None)
    except SlackEmailMappingError as exc:
        error = exc.detail
    except Exception:
        logger.exception("Email matching job failed")
        error = "Email matching failed."
    now = _now_iso()
    try:
        _job_store().patch(
            {
                "running": False,
                "current_login": None,
                "summary": summary,
                "error": error,
                "finished_at": now,
                "updated_at": now,
            }
        )
    except Exception:
        logger.exception("Could not save email match result")
