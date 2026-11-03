"""Tracking-channel lines go into one thread per day instead of the channel itself."""

import asyncio
from datetime import date
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from zoneinfo import ZoneInfo

import pytest

import services.slack_activity_alerts as alerts

SETTINGS = SimpleNamespace(
    slack_activity_alerts_channel="CLOG",
    schedule_tz=ZoneInfo("America/New_York"),
    bot_name="Sentinel",
)
DAY = date(2026, 10, 23)


@pytest.fixture(autouse=True)
def _fresh_cache():
    alerts._day_threads.clear()
    with patch.object(alerts, "_today", return_value=DAY):
        yield
    alerts._day_threads.clear()


def _client(history=None):
    posted = []

    async def post(**kwargs):
        posted.append(kwargs)
        return {"ok": True, "ts": f"9.{len(posted)}"}

    client = SimpleNamespace(
        chat_postMessage=AsyncMock(side_effect=post),
        conversations_history=AsyncMock(return_value={"messages": history or []}),
    )
    return client, posted


def _post(client, text="*Fix triggered*  ·  <@U1>", channel_id="D1"):
    return asyncio.run(alerts.post_activity_alert(SETTINGS, text, client=client, channel_id=channel_id))


def test_first_line_of_the_day_starts_the_thread_and_replies_in_it():
    client, posted = _client()
    assert _post(client) is True
    parent, line = posted
    assert parent["text"] == "Sentinel activity — Fri 23 Oct 2026" and "thread_ts" not in parent
    assert line["thread_ts"] == "9.1" and line["text"] == "Fix triggered · <@U1> · from scan DM"


def test_later_lines_reuse_the_thread_without_looking_it_up_again():
    client, posted = _client()
    _post(client)
    _post(client, "*PR opened*  ·  <@U2>")
    assert [p.get("thread_ts") for p in posted] == [None, "9.1", "9.1"]
    client.conversations_history.assert_awaited_once()


def test_after_a_restart_the_days_thread_is_found_instead_of_posted_again():
    history = [
        {"ts": "5.0", "bot_id": "B1", "text": "<@U00000001> confirmed that x can be archived"},
        {"ts": "4.0", "user": "U9", "text": "Sentinel activity — Fri 23 Oct 2026"},  # a person, not the bot
        {"ts": "3.0", "bot_id": "B1", "text": "Sentinel activity — Fri 23 Oct 2026"},
    ]
    client, posted = _client(history)
    _post(client)
    assert len(posted) == 1 and posted[0]["thread_ts"] == "3.0"
    oldest = client.conversations_history.await_args.kwargs["oldest"]
    assert oldest == "1792728000.000000"  # 2026-10-23 00:00 in the schedule timezone


def test_a_new_day_starts_a_new_thread():
    client, posted = _client()
    _post(client)
    with patch.object(alerts, "_today", return_value=date(2026, 10, 24)):
        _post(client)
    assert posted[2]["text"] == "Sentinel activity — Sat 24 Oct 2026"
    assert posted[3]["thread_ts"] == "9.3"
    assert list(alerts._day_threads) == ["CLOG:2026-10-24"]


def test_simultaneous_first_lines_start_only_one_thread():
    client, posted = _client()

    async def both():
        await asyncio.gather(
            alerts.post_activity_alert(SETTINGS, "*one*", client=client),
            alerts.post_activity_alert(SETTINGS, "*two*", client=client),
        )

    asyncio.run(both())
    assert sum("thread_ts" not in p for p in posted) == 1


def test_history_lookup_failure_still_threads_the_line():
    client, posted = _client()
    client.conversations_history.side_effect = RuntimeError("missing_scope")
    _post(client)
    assert posted[1]["thread_ts"] == "9.1"


def test_line_is_posted_to_the_channel_when_no_thread_can_be_started():
    client = SimpleNamespace(
        conversations_history=AsyncMock(return_value={"messages": []}),
        chat_postMessage=AsyncMock(side_effect=[RuntimeError("rate_limited"), {"ok": True}]),
    )
    assert _post(client) is True
    assert "thread_ts" not in client.chat_postMessage.await_args.kwargs
    assert alerts._day_threads == {}
