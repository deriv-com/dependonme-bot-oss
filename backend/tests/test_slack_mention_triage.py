"""Channel mentions that only talk about the bot get a reaction instead of an answer."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import services.slack_agent as agent
from services.slack_mention_triage import ADDRESSED, parse_triage, triage_mention, triage_prompt

BOT = "Sentinel"


def test_parse_maps_each_category_to_its_emoji():
    cases = {
        "note": "noted",
        "acknowledge": "eyes",
        "failure": "cry",
        "joke": "rolling_on_the_floor_laughing",
    }
    for category, emoji in cases.items():
        t = parse_triage(f'{{"addressed": false, "category": "{category}"}}')
        assert t.addressed is False and t.reaction == emoji and t.category == category


def test_parse_treats_anything_uncertain_as_addressed():
    for raw in (
        '{"addressed": true}',
        '{"addressed": false, "category": "something_else"}',
        '{"addressed": "no"}',
        "not json",
        "",
        None,
    ):
        assert parse_triage(raw) == ADDRESSED
    # Model wrapped the JSON in prose / a code fence.
    assert parse_triage('Sure:\n```json\n{"addressed": false, "category": "joke"}\n```').reaction == (
        "rolling_on_the_floor_laughing"
    )


def _llm(content=None, exc=None):
    seen = {}

    def create(**kwargs):
        seen.update(kwargs)
        if exc:
            raise exc
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])

    return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create))), seen


def test_triage_sends_thread_context_with_bot_named():
    llm, seen = _llm('{"addressed": false, "category": "note"}')
    thread = [{"role": "user", "content": "the digest is too long"}, {"role": "assistant", "content": "ok"}]
    t = asyncio.run(triage_mention(llm, "m", "we should make <@UBOT> post weekly", thread, "UBOT",
                                   bot_name=BOT))
    assert t.reaction == "noted"
    user_msg = seen["messages"][1]["content"]
    assert "@Sentinel post weekly" in user_msg and "Person: the digest is too long" in user_msg
    assert "Sentinel: ok" in user_msg
    assert "Sentinel tagged in this message: yes" in user_msg
    system = seen["messages"][0]["content"]
    assert '"Sentinel"' in system and "{bot}" not in system


def test_triage_defaults_to_the_default_bot_name():
    llm, seen = _llm('{"addressed": true}')
    asyncio.run(triage_mention(llm, "m", "<@UBOT> hi", [], "UBOT"))
    assert "DependOnMe tagged in this message: yes" in seen["messages"][1]["content"]


def test_conversation_category_means_silent_for_untagged_and_eyes_for_tagged():
    llm, seen = _llm('{"addressed": false, "category": "conversation"}')
    untagged = asyncio.run(triage_mention(llm, "m", "I'll check after lunch", [], "UBOT",
                                          mentioned=False, other_people=2))
    assert untagged.addressed is False and untagged.reaction is None
    assert "Other people in the thread besides the sender: 2" in seen["messages"][1]["content"]
    tagged = asyncio.run(triage_mention(llm, "m", "<@UBOT> lol", [], "UBOT", mentioned=True))
    assert tagged.reaction == "eyes"


def test_triage_answers_when_llm_missing_or_failing():
    assert asyncio.run(triage_mention(None, "m", "hi <@UBOT>", [], "UBOT")) == ADDRESSED
    llm, _ = _llm(exc=RuntimeError("gateway down"))
    assert asyncio.run(triage_mention(llm, "m", "hi <@UBOT>", [], "UBOT")) == ADDRESSED


class _SlackError(Exception):
    def __init__(self, error):
        super().__init__(error)
        self.response = SimpleNamespace(data={"error": error})


def _service(triage_result, reactions_add=None, other_people=0):
    svc = agent.SlackAgentService.__new__(agent.SlackAgentService)
    svc.settings = SimpleNamespace(slack_mention_triage_enabled=True, llm_model="m", bot_name=BOT)
    svc._llm = object()
    svc._bot_user_id = "UBOT"
    svc._seen_events = {}
    svc._known_threads = {}
    svc._bolt_app = SimpleNamespace(client=SimpleNamespace(reactions_add=reactions_add or AsyncMock()))
    svc._is_duplicate = lambda body: False
    svc._thread_people = AsyncMock(return_value=([], other_people))
    svc._deliver_answer = AsyncMock()
    svc._remember_thread = lambda channel, ts: svc._known_threads.__setitem__(f"{channel}:{ts}", True)
    return svc, patch("services.slack_mention_triage.triage_mention", AsyncMock(return_value=triage_result))


MENTION = {"type": "app_mention", "channel": "C1", "ts": "1.1", "user": "U1",
           "text": "we should get <@UBOT> to post weekly"}


def _run(svc, event):
    asyncio.run(svc._handle_event({}, dict(event), AsyncMock()))


def test_passing_mention_reacts_and_does_not_answer():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "note"}'))
    with triage:
        _run(svc, MENTION)
    svc._bolt_app.client.reactions_add.assert_awaited_once_with(channel="C1", timestamp="1.1", name="noted")
    svc._deliver_answer.assert_not_awaited()
    assert svc._known_threads == {}  # later replies in that thread are not treated as questions


def test_addressed_mention_is_answered():
    svc, triage = _service(ADDRESSED)
    with triage:
        _run(svc, {**MENTION, "text": "<@UBOT> share the top inactive repos"})
    svc._deliver_answer.assert_awaited_once()
    svc._bolt_app.client.reactions_add.assert_not_awaited()


def test_direct_messages_skip_triage():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "joke"}'))
    with triage as mocked:
        _run(svc, {"type": "message", "channel_type": "im", "channel": "D1", "ts": "2.2",
                   "user": "U1", "text": "lol"})
    mocked.assert_not_awaited()
    svc._deliver_answer.assert_awaited_once()


def test_missing_custom_emoji_falls_back_to_eyes():
    add = AsyncMock(side_effect=[_SlackError("invalid_name"), None])
    svc, triage = _service(parse_triage('{"addressed": false, "category": "note"}'), add)
    with triage:
        _run(svc, MENTION)
    assert [c.kwargs["name"] for c in add.await_args_list] == ["noted", "eyes"]
    svc._deliver_answer.assert_not_awaited()


def test_reaction_failure_answers_instead_of_going_silent():
    add = AsyncMock(side_effect=_SlackError("missing_scope"))
    svc, triage = _service(parse_triage('{"addressed": false, "category": "failure"}'), add)
    with triage:
        _run(svc, MENTION)
    svc._deliver_answer.assert_awaited_once()


def test_triage_can_be_switched_off():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "joke"}'))
    svc.settings.slack_mention_triage_enabled = False
    with triage as mocked:
        _run(svc, MENTION)
    mocked.assert_not_awaited()
    svc._deliver_answer.assert_awaited_once()


THREAD_REPLY = {"type": "message", "channel_type": "channel", "channel": "C1", "ts": "3.3",
                "thread_ts": "1.0", "user": "U1", "text": "and for acme/api?"}


def test_one_to_one_thread_reply_is_answered_without_asking_the_model():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "conversation"}'), other_people=0)
    with triage as mocked:
        _run(svc, THREAD_REPLY)
    mocked.assert_not_awaited()
    svc._deliver_answer.assert_awaited_once()


def test_thread_reply_for_the_bot_is_answered_when_others_are_present():
    svc, triage = _service(ADDRESSED, other_people=2)
    with triage as mocked:
        _run(svc, THREAD_REPLY)
    assert mocked.await_args.kwargs == {"mentioned": False, "other_people": 2, "bot_name": BOT}
    svc._deliver_answer.assert_awaited_once()


def test_people_talking_to_each_other_get_no_answer_and_no_reaction():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "conversation"}'), other_people=1)
    with triage:
        _run(svc, {**THREAD_REPLY, "text": "<@U2> can you check this after lunch?"})
    svc._deliver_answer.assert_not_awaited()
    svc._bolt_app.client.reactions_add.assert_not_awaited()


def test_untagged_thread_reply_about_the_bot_failing_gets_cry():
    svc, triage = _service(parse_triage('{"addressed": false, "category": "failure"}'), other_people=1)
    with triage:
        _run(svc, {**THREAD_REPLY, "text": "it got the count wrong again"})
    svc._bolt_app.client.reactions_add.assert_awaited_once_with(channel="C1", timestamp="3.3", name="cry")
    svc._deliver_answer.assert_not_awaited()


def test_thread_people_counts_other_humans_only():
    svc = agent.SlackAgentService.__new__(agent.SlackAgentService)
    svc.settings = SimpleNamespace(bot_name=BOT)
    svc._bot_user_id = "UBOT"
    messages = [
        {"ts": "1.0", "user": "U1", "text": "<@UBOT> top repos?"},
        {"ts": "1.1", "user": "UBOT", "text": "here they are"},
        {"ts": "1.2", "bot_id": "B9", "text": "another bot"},
        {"ts": "1.3", "user": "U2", "text": "nice"},
        {"ts": "3.3", "user": "U1", "text": "and for acme/api?"},
    ]
    svc._bolt_app = SimpleNamespace(client=SimpleNamespace(
        conversations_replies=AsyncMock(return_value={"messages": messages})))
    history, others = asyncio.run(svc._thread_people("C1", THREAD_REPLY))
    assert others == 1  # U2 — not the sender, not the bot, not another bot
    assert [m["role"] for m in history] == ["user", "assistant", "assistant", "user"]


def test_prompt_answers_banter_aimed_at_the_bot_and_notes_plans_about_it():
    prompt = triage_prompt(BOT)
    # Talking to the bot, even teasing, gets an answer; a serious plan about it gets :noted:.
    assert '"stop laughing @Sentinel"' in prompt
    assert "@Sentinel should we call you dumb?" in prompt
    assert "Never when the sender says they are serious or that it is not a joke" in prompt
    assert "news, plans or decisions about Sentinel" in prompt
    assert "{bot}" not in prompt


def test_thread_history_shows_reactions_the_bot_added():
    svc = agent.SlackAgentService.__new__(agent.SlackAgentService)
    svc.settings = SimpleNamespace(bot_name=BOT)
    svc._bot_user_id = "UBOT"
    messages = [
        {"ts": "1.0", "user": "U1", "text": "<@UBOT> is a good candidate",
         "reactions": [{"name": "rolling_on_the_floor_laughing", "users": ["U2", "UBOT"]},
                       {"name": "+1", "users": ["U3"]}]},
        {"ts": "3.3", "user": "U1", "text": "stop laughing <@UBOT>"},
    ]
    svc._bolt_app = SimpleNamespace(client=SimpleNamespace(
        conversations_replies=AsyncMock(return_value={"messages": messages})))
    event = {**THREAD_REPLY, "text": "stop laughing <@UBOT>"}
    expected = [{"role": "user",
                 "content": "<@U1>: <@UBOT> is a good candidate [Sentinel reacted :rolling_on_the_floor_laughing:]"}]
    history, _ = asyncio.run(svc._thread_people("C1", event))
    assert history == expected
    assert asyncio.run(svc._fetch_thread_context("C1", event)) == expected
