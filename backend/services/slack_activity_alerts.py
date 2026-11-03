"""Mirror maintainer actions taken through Slack into one tracking channel.

Maintainers act on their security issues privately — the scan summary lands in a DM and every
button there runs as the clicker. Nothing about that is visible to the team, so each action is
echoed as a single line into ``SLACK_ACTIVITY_ALERTS_CHANNEL`` (the mirror is off when unset):
who triggered a fix, who opened a PR, who muted a repository, who removed themselves as a
maintainer. Only the action is mirrored — never the conversation around it.

Lines are replies in one thread per day (``SCHEDULE_TIMEZONE``, the same day as the scan schedule)
so the channel shows one message a day instead of every action. The day's parent is posted by the
first action of the day; after a restart it is found again in the channel history rather than
posted twice. If no thread can be started, the line is posted to the channel as before.

Posting is best-effort: a missing channel, a bot that was never invited, or a Slack outage is
logged and swallowed, because a mirror must never break the action it is reporting.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import date, datetime, time
from typing import Any, Dict, Optional
from urllib.parse import quote
from zoneinfo import ZoneInfo

logger = logging.getLogger(__name__)

# "C…:2026-10-23" → ts of that day's parent message. The lock stops two actions at the start of a
# day from both posting a parent.
_day_threads: Dict[str, str] = {}
_day_threads_lock = asyncio.Lock()

_GH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")


def activity_alerts_channel(settings: Any) -> str:
    """Configured tracking channel, or "" when the mirror is disabled."""
    return (getattr(settings, "slack_activity_alerts_channel", None) or "").strip()


def slack_repo_link(full_name: str) -> str:
    """``org/repo`` as a GitHub link, or the plain name when it cannot be linked safely."""
    fn = (full_name or "").strip()
    parts = fn.split("/")
    if len(parts) != 2 or any(c in fn for c in "<>|"):
        return fn or "(unknown repository)"
    owner, repo = parts[0].strip(), parts[1].strip()
    if not (_GH_SEGMENT_RE.match(owner) and _GH_SEGMENT_RE.match(repo)):
        return fn
    return f"<https://github.com/{quote(owner, safe='')}/{quote(repo, safe='')}|{fn}>"


def actor_mention(slack_user_id: str) -> str:
    sid = (slack_user_id or "").strip()
    return f"<@{sid}>" if sid else "Someone"


def surface_label(channel_id: Optional[str]) -> str:
    """Where the action came from — a DM reads differently from a public thread."""
    ch = (channel_id or "").strip()
    if ch.startswith("D"):
        return "from scan DM"
    if ch:
        return f"in <#{ch}>"
    return ""


# Fields of a mirror line are separated by a middle dot, the way Slack's own metadata reads.
SEP = "  ·  "

_LINK_RE = re.compile(r"<(?:[^|>]+)\|([^>]+)>")


def _notification_fallback(body: str) -> str:
    """Plain-text twin of the line, for notifications and clients that ignore blocks."""
    text = _LINK_RE.sub(r"\1", body)
    return text.replace("*", "").replace(SEP, " · ").strip()


def activity_blocks(body: str) -> list:
    """One ``context`` block — small muted text, so a log line does not shout like a message."""
    return [{"type": "context", "elements": [{"type": "mrkdwn", "text": body}]}]


def _settings_or_global(settings: Any, attr: str) -> Any:
    """``settings.<attr>``, falling back to the app settings — resolved per call, never at import."""
    value = getattr(settings, attr, None)
    if value is None:
        from config import get_settings

        value = getattr(get_settings(), attr)
    return value


def _activity_tz(settings: Any = None) -> ZoneInfo:
    """The schedule timezone (SCHEDULE_TIMEZONE), so a day here is the same day as the scans."""
    return _settings_or_global(settings, "schedule_tz")


def _bot_name(settings: Any = None) -> str:
    return str(_settings_or_global(settings, "bot_name") or "").strip() or "DependOnMe"


def _today(settings: Any = None) -> date:
    return datetime.now(_activity_tz(settings)).date()


def day_thread_title(day: date, bot_name: str) -> str:
    """Plain text of the day's parent message, also how it is found again after a restart."""
    return f"{bot_name} activity — {day:%a} {day.day} {day:%b %Y}"


async def _find_day_thread(client: Any, channel: str, day: date, settings: Any = None) -> Optional[str]:
    """ts of the day's parent already in the channel, if any."""
    title = day_thread_title(day, _bot_name(settings))
    oldest = datetime.combine(day, time(), _activity_tz(settings)).timestamp()
    page = None
    for _ in range(5):
        resp = await client.conversations_history(
            channel=channel, oldest=f"{oldest:.6f}", limit=200, cursor=page
        )
        for msg in resp.get("messages") or []:
            if msg.get("bot_id") and msg.get("text") == title:
                return msg.get("ts")
        page = ((resp.get("response_metadata") or {}).get("next_cursor") or "").strip()
        if not page:
            return None
    return None


async def _day_thread_ts(client: Any, channel: str, settings: Any = None) -> Optional[str]:
    """ts of today's parent message, posting it when this is the day's first action."""
    day = _today(settings)
    key = f"{channel}:{day.isoformat()}"
    if key in _day_threads:
        return _day_threads[key]
    async with _day_threads_lock:
        if key in _day_threads:
            return _day_threads[key]
        ts = None
        try:
            ts = await _find_day_thread(client, channel, day, settings)
        except Exception as exc:
            # Without channels:history a restart can start a second thread for the day.
            logger.warning("[Activity mirror] could not look up today's thread in %s: %s", channel, exc)
        if not ts:
            title = day_thread_title(day, _bot_name(settings))
            try:
                resp = await client.chat_postMessage(
                    channel=channel,
                    text=title,
                    blocks=[{"type": "section", "text": {"type": "mrkdwn", "text": f"*{title}*"}}],
                )
                ts = resp.get("ts")
            except Exception:
                logger.exception("[Activity mirror] could not start today's thread in %s", channel)
                return None
        if ts:
            for old in [k for k in _day_threads if not k.endswith(day.isoformat())]:
                del _day_threads[old]
            _day_threads[key] = ts
        return ts


async def post_activity_alert(
    settings: Any,
    text: str,
    *,
    client: Any = None,
    notification_service: Any = None,
    channel_id: Optional[str] = None,
) -> bool:
    """Post one mirror line. Give it a Slack ``client`` (agent) or a ``notification_service``.

    ``channel_id`` is the surface the action happened on and is appended as a final field.
    """
    dest = activity_alerts_channel(settings)
    body = (text or "").strip()
    if not dest or not body:
        return False
    surface = surface_label(channel_id)
    if surface:
        body = f"{body}{SEP}{surface}"
    blocks = activity_blocks(body)
    fallback = _notification_fallback(body)

    try:
        if client is None and notification_service is not None:
            token, _ = notification_service._resolve_slack_bot_token()
            if not token:
                logger.warning("[Activity mirror] skipped — SLACK_BOT_TOKEN not configured")
                return False
            from slack_sdk.web.async_client import AsyncWebClient

            client = AsyncWebClient(token=token)
        if client is None:
            logger.warning("[Activity mirror] skipped — no Slack client or notification service given")
            return False
        thread_ts = await _day_thread_ts(client, dest, settings)
        kwargs: Dict[str, Any] = {"thread_ts": thread_ts} if thread_ts else {}
        await client.chat_postMessage(channel=dest, text=fallback, blocks=blocks, **kwargs)
        return True
    except Exception:
        logger.exception("[Activity mirror] post failed to %s", dest)
        return False
