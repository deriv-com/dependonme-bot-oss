"""Automatic org scan on a configurable interval and local time (SCHEDULE_TIMEZONE), persisted in GCS."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, time, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from zoneinfo import ZoneInfo

from config import get_settings
from models.json_store import (
    now_iso,
    org_scan_progress_store,
    org_scan_schedule_store,
)
from services import background_lease
from services.org_scan_service import OrgScanService
from services.org_scan_start import start_org_scan_background

logger = logging.getLogger(__name__)


def _schedule_tz() -> ZoneInfo:
    """Timezone the schedule runs in (resolved per call so tests and reloads see changes)."""
    return get_settings().schedule_tz


def _schedule_tz_name() -> str:
    return get_settings().schedule_timezone


def _email_match_sleep_cap() -> float:
    """Wake within the hour, or within a minute while today's email match has not finished."""
    try:
        from services.email_slack_mapping import email_match_finished_today

        if email_match_finished_today():
            return 3600.0
    except Exception:
        logger.exception("Email match progress could not be read")
    return 60.0

# Calendar-day step in the schedule timezone (1 = daily, 7 = weekly, 14 = biweekly).
ALLOWED_INTERVAL_DAYS: Tuple[int, ...] = (1, 2, 3, 5, 7, 14)
DEFAULT_INTERVAL_DAYS = 3


def _to_utc_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_utc_iso(iso_ts: Optional[str]) -> Optional[datetime]:
    """Parse stored ISO timestamps (naive UTC from :func:`now_iso` or Z-suffixed)."""
    if not iso_ts or not isinstance(iso_ts, str):
        return None
    raw = iso_ts.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _to_utc_aware(dt)


def _schedule_doc() -> dict:
    raw = org_scan_schedule_store.get()
    return raw if isinstance(raw, dict) else {}


def _clamp_hour_minute(hour: int, minute: int) -> Tuple[int, int]:
    return max(0, min(23, int(hour))), max(0, min(59, int(minute)))


def scan_time_local_from_doc(doc: Optional[dict] = None) -> Tuple[int, int]:
    """Wall-clock time in the schedule timezone when the scheduled run fires (default 00:00)."""
    d = doc if isinstance(doc, dict) else _schedule_doc()
    h_raw, m_raw = d.get("scan_hour"), d.get("scan_minute")
    h, m = 0, 0
    if isinstance(h_raw, bool):
        h_raw = 0
    if isinstance(m_raw, bool):
        m_raw = 0
    if isinstance(h_raw, (int, float)) and int(h_raw) == h_raw:
        h = int(h_raw)
    elif isinstance(h_raw, str):
        try:
            h = int(h_raw.strip())
        except ValueError:
            h = 0
    if isinstance(m_raw, (int, float)) and int(m_raw) == m_raw:
        m = int(m_raw)
    elif isinstance(m_raw, str):
        try:
            m = int(m_raw.strip())
        except ValueError:
            m = 0
    return _clamp_hour_minute(h, m)


def interval_days_from_doc(doc: Optional[dict] = None) -> int:
    """Return validated interval in days (1,2,3,5,7,14); default 3."""
    d = doc if isinstance(doc, dict) else _schedule_doc()
    v = d.get("interval_days")
    if isinstance(v, bool):
        return DEFAULT_INTERVAL_DAYS
    if isinstance(v, int) and v in ALLOWED_INTERVAL_DAYS:
        return v
    if isinstance(v, float) and int(v) == v:
        iv = int(v)
        if iv in ALLOWED_INTERVAL_DAYS:
            return iv
    if isinstance(v, str):
        try:
            iv = int(v.strip())
            if iv in ALLOWED_INTERVAL_DAYS:
                return iv
        except ValueError:
            pass
    return DEFAULT_INTERVAL_DAYS


def auto_scan_enabled_from_doc(doc: Optional[dict] = None) -> bool:
    """Default True when missing (legacy documents)."""
    d = doc if isinstance(doc, dict) else _schedule_doc()
    if "auto_scan_enabled" not in d:
        return True
    return bool(d.get("auto_scan_enabled"))


def _format_hhmm_local(hour: int, minute: int) -> str:
    h, m = _clamp_hour_minute(hour, minute)
    return f"{h:02d}:{m:02d}"


def cadence_label(interval_days: int, hour: int = 0, minute: int = 0) -> str:
    t = _format_hhmm_local(hour, minute)
    tz = _schedule_tz_name()
    if interval_days == 1:
        return f"Every day at {t} {tz}"
    if interval_days == 7:
        return f"Every week (7 days) at {t} {tz}"
    if interval_days == 14:
        return f"Every 2 weeks (14 days) at {t} {tz}"
    return f"Every {interval_days} days at {t} {tz}"


def interval_options_for_api() -> List[Dict[str, Any]]:
    labels = {
        1: "1 day",
        2: "2 days",
        3: "3 days",
        5: "5 days",
        7: "1 week",
        14: "2 weeks",
    }
    return [{"value": n, "label": labels[n]} for n in ALLOWED_INTERVAL_DAYS]


def next_scan_slot_local_utc(
    after_utc: datetime, interval_days: int, hour: int, minute: int
) -> datetime:
    """Next scheduled instant: *hour*:*minute* local time on (local calendar date + *interval_days*)."""
    if interval_days not in ALLOWED_INTERVAL_DAYS:
        interval_days = DEFAULT_INTERVAL_DAYS
    h, m = _clamp_hour_minute(hour, minute)
    au = _to_utc_aware(after_utc)
    tz = _schedule_tz()
    local = au.astimezone(tz)
    d = local.date()
    target_date = d + timedelta(days=interval_days)
    target_local = datetime.combine(
        target_date,
        time(h, m, 0, tzinfo=tz),
    )
    return target_local.astimezone(timezone.utc)


def _format_iso_utc(dt: datetime) -> str:
    au = _to_utc_aware(dt)
    return au.isoformat().replace("+00:00", "Z")


def _format_local_label(utc_dt: datetime) -> str:
    local = _to_utc_aware(utc_dt).astimezone(_schedule_tz())
    return f"{local.strftime('%Y-%m-%d %H:%M')} {_schedule_tz_name()}"


def _cadence_from_doc(doc: dict, interval: Optional[int] = None) -> str:
    iv = interval if interval is not None else interval_days_from_doc(doc)
    sh, sm = scan_time_local_from_doc(doc)
    return cadence_label(iv, sh, sm)


def ensure_next_scheduled_initialized() -> str:
    """Ensure ``next_scheduled_at`` exists when auto-scan is on; return its ISO string."""
    doc = _schedule_doc()
    interval = interval_days_from_doc(doc)
    auto = auto_scan_enabled_from_doc(doc)
    sh, sm = scan_time_local_from_doc(doc)

    existing = doc.get("next_scheduled_at")
    if (
        auto
        and isinstance(existing, str)
        and existing.strip()
        and parse_utc_iso(existing.strip()) is not None
    ):
        return existing.strip()

    if not auto:
        return (
            existing.strip()
            if isinstance(existing, str) and existing.strip()
            else ""
        )

    nxt = next_scan_slot_local_utc(datetime.now(timezone.utc), interval, sh, sm)
    iso = _format_iso_utc(nxt)
    org_scan_schedule_store.patch(
        {
            "next_scheduled_at": iso,
            "updated_at": now_iso(),
            "timezone": _schedule_tz_name(),
            "interval_days": interval,
            "scan_hour": sh,
            "scan_minute": sm,
            "cadence": cadence_label(interval, sh, sm),
        }
    )
    logger.info(
        "Org scan schedule initialized: next_scheduled_at=%s (%s) interval_days=%s time=%02d:%02d",
        iso,
        _format_local_label(nxt),
        interval,
        sh,
        sm,
    )
    return iso


def patch_next_after_run_completed() -> None:
    """Advance schedule after a scheduled run finishes (any outcome)."""
    doc = _schedule_doc()
    interval = interval_days_from_doc(doc)
    sh, sm = scan_time_local_from_doc(doc)
    nxt = next_scan_slot_local_utc(datetime.now(timezone.utc), interval, sh, sm)
    iso = _format_iso_utc(nxt)
    org_scan_schedule_store.patch(
        {
            "next_scheduled_at": iso,
            "updated_at": now_iso(),
            "interval_days": interval,
            "scan_hour": sh,
            "scan_minute": sm,
            "cadence": cadence_label(interval, sh, sm),
        }
    )
    logger.info(
        "Org scan schedule advanced after run: next_scheduled_at=%s (%s)",
        iso,
        _format_local_label(nxt),
    )


def build_schedule_api_dict(scanning: bool) -> Dict[str, Any]:
    """Payload for GET /admin/org-repositories ``schedule`` key."""
    doc = _schedule_doc()
    interval = interval_days_from_doc(doc)
    auto = auto_scan_enabled_from_doc(doc)
    sh, sm = scan_time_local_from_doc(doc)
    cad = _cadence_from_doc(doc, interval)

    if not auto:
        return {
            "enabled": False,
            "auto_scan_enabled": False,
            "interval_days": interval,
            "scan_hour": sh,
            "scan_minute": sm,
            "next_scheduled_at": None,
            "next_scheduled_label_local": None,
            "timezone": _schedule_tz_name(),
            "cadence": cad,
            "overdue": False,
        }

    ensure_next_scheduled_initialized()
    doc = _schedule_doc()
    sh, sm = scan_time_local_from_doc(doc)
    cad = _cadence_from_doc(doc, interval)
    next_iso: Optional[str] = None
    raw = doc.get("next_scheduled_at")
    if isinstance(raw, str) and raw.strip():
        next_iso = raw.strip()

    if not next_iso:
        return {
            "enabled": True,
            "auto_scan_enabled": True,
            "interval_days": interval,
            "scan_hour": sh,
            "scan_minute": sm,
            "next_scheduled_at": None,
            "next_scheduled_label_local": None,
            "timezone": _schedule_tz_name(),
            "cadence": cad,
            "overdue": False,
        }

    next_dt = parse_utc_iso(next_iso)
    if next_dt is None:
        return {
            "enabled": True,
            "auto_scan_enabled": True,
            "interval_days": interval,
            "scan_hour": sh,
            "scan_minute": sm,
            "next_scheduled_at": next_iso,
            "next_scheduled_label_local": None,
            "timezone": _schedule_tz_name(),
            "cadence": cad,
            "overdue": False,
        }

    now = datetime.now(timezone.utc)
    overdue = (now >= next_dt) and not scanning

    return {
        "enabled": True,
        "auto_scan_enabled": True,
        "interval_days": interval,
        "scan_hour": sh,
        "scan_minute": sm,
        "next_scheduled_at": next_iso,
        "next_scheduled_label_local": _format_local_label(next_dt),
        "timezone": _schedule_tz_name(),
        "cadence": cad,
        "overdue": overdue,
    }


def get_admin_scan_settings_dict(scanning: bool) -> Dict[str, Any]:
    """Flat payload for GET /admin/scan-settings."""
    sched = build_schedule_api_dict(scanning=scanning)
    doc = _schedule_doc()
    interval = interval_days_from_doc(doc)
    sh, sm = scan_time_local_from_doc(doc)
    return {
        "interval_days": interval,
        "auto_scan_enabled": auto_scan_enabled_from_doc(doc),
        "scan_hour": sh,
        "scan_minute": sm,
        "interval_options": interval_options_for_api(),
        "timezone": sched.get("timezone") or _schedule_tz_name(),
        "cadence": sched.get("cadence") or _cadence_from_doc(doc, interval),
        "next_scheduled_at": sched.get("next_scheduled_at"),
        "next_scheduled_label_local": sched.get("next_scheduled_label_local"),
        "overdue": bool(sched.get("overdue")),
    }


def apply_admin_scan_settings_patch(
    *,
    interval_days: Optional[int] = None,
    auto_scan_enabled: Optional[bool] = None,
    scan_hour: Optional[int] = None,
    scan_minute: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate, persist org scan schedule fields, recompute next run when needed."""
    doc = _schedule_doc()
    cur_interval = interval_days_from_doc(doc)
    cur_auto = auto_scan_enabled_from_doc(doc)
    cur_h, cur_m = scan_time_local_from_doc(doc)

    new_interval = cur_interval
    if interval_days is not None:
        if interval_days not in ALLOWED_INTERVAL_DAYS:
            raise ValueError(
                f"interval_days must be one of {list(ALLOWED_INTERVAL_DAYS)}"
            )
        new_interval = interval_days

    new_auto = cur_auto if auto_scan_enabled is None else bool(auto_scan_enabled)

    new_h, new_m = cur_h, cur_m
    if scan_hour is not None:
        if isinstance(scan_hour, bool) or (
            not isinstance(scan_hour, (int, float, str))
        ):
            raise ValueError("scan_hour must be an integer 0–23")
        try:
            new_h = int(float(str(scan_hour).strip()))
        except (TypeError, ValueError) as exc:
            raise ValueError("scan_hour must be an integer 0–23") from exc
        new_h = _clamp_hour_minute(new_h, 0)[0]
    if scan_minute is not None:
        if isinstance(scan_minute, bool) or (
            not isinstance(scan_minute, (int, float, str))
        ):
            raise ValueError("scan_minute must be an integer 0–59")
        try:
            new_m = int(float(str(scan_minute).strip()))
        except (TypeError, ValueError) as exc:
            raise ValueError("scan_minute must be an integer 0–59") from exc
        new_m = _clamp_hour_minute(0, new_m)[1]

    new_h, new_m = _clamp_hour_minute(new_h, new_m)

    patch: Dict[str, Any] = {
        "updated_at": now_iso(),
        "interval_days": new_interval,
        "auto_scan_enabled": new_auto,
        "scan_hour": new_h,
        "scan_minute": new_m,
        "cadence": cadence_label(new_interval, new_h, new_m),
        "timezone": _schedule_tz_name(),
    }

    if not new_auto:
        patch["next_scheduled_at"] = None
    else:
        nxt = next_scan_slot_local_utc(
            datetime.now(timezone.utc), new_interval, new_h, new_m
        )
        patch["next_scheduled_at"] = _format_iso_utc(nxt)

    org_scan_schedule_store.patch(patch)
    prog = org_scan_progress_store.get()
    scanning = bool(isinstance(prog, dict) and prog.get("scanning"))
    return get_admin_scan_settings_dict(scanning=scanning)


async def run_org_scan_scheduler_loop(org_scan_service: OrgScanService) -> None:
    """Background loop: fire overdue scans when auto-scan is on; sleep until each next slot."""
    await asyncio.sleep(15)

    while True:
        try:
            # Only the instance holding the background lease fires scheduled scans. A second
            # process pointed at the same bucket would otherwise race for the cron slot and
            # advance next_scheduled_at for everyone — which is how a stale revision ran the
            # scheduled scans with credentials the live instance had already replaced.
            if not background_lease.holds_lease():
                await asyncio.sleep(60)
                continue

            try:
                from services.email_slack_mapping import maybe_match_maintainers_by_email

                await maybe_match_maintainers_by_email(org_scan_service)
            except Exception:
                logger.exception("Daily GitHub to Slack email match failed")

            doc = _schedule_doc()
            if not auto_scan_enabled_from_doc(doc):
                await asyncio.sleep(60)
                continue

            ensure_next_scheduled_initialized()
            doc = _schedule_doc()
            next_iso = (doc or {}).get("next_scheduled_at")
            if not isinstance(next_iso, str) or not next_iso.strip():
                ensure_next_scheduled_initialized()
                doc = _schedule_doc()
                next_iso = (doc or {}).get("next_scheduled_at")

            next_dt = parse_utc_iso(next_iso)
            if next_dt is None:
                await asyncio.sleep(300)
                continue

            now = datetime.now(timezone.utc)

            if now >= next_dt:
                logger.info(
                    "Scheduled org scan is due (next_scheduled_at=%s); starting",
                    next_iso,
                )
                result = await start_org_scan_background(org_scan_service)
                if not result.get("ok"):
                    logger.warning(
                        "Scheduled org scan did not start: %s; retry in 1h",
                        result.get("error"),
                    )
                    await asyncio.sleep(3600)
                    continue

                try:
                    await org_scan_service.join_background_scan_task()
                finally:
                    patch_next_after_run_completed()
                continue

            delay = (next_dt - now).total_seconds()
            if delay <= 0:
                continue
            await asyncio.sleep(min(delay, _email_match_sleep_cap()))
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Org scan scheduler loop error; retry in 5 min")
            await asyncio.sleep(300)
