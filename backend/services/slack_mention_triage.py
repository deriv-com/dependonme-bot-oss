"""Triage: decide whether a channel message is actually addressed to the bot.

People often tag the bot while talking to each other — "we should get @bot to support X",
"@bot fell over again 😅", "@bot already posted that above" — and keep chatting in threads the
bot has replied in. Answering those is noise. Before the agent answers a channel mention, or a
thread reply that does not tag it, one short LLM call reads the message (and the thread around
it) and returns either ``addressed`` — the bot answers as usual — or a reaction:

* ``noted``                          — something for the bot to take note of: a feature wanted, a
                                       fix needed, or news, plans or decisions about the bot
* ``eyes``                           — they are just pointing at the bot / acknowledging a discussion
* ``cry``                            — they are talking about the bot's failures or mistakes
* ``rolling_on_the_floor_laughing``  — the bot was tagged in an actual joke about it

A question or remark said to the bot is answered even when it is teasing or off-topic ("stop
laughing @bot", "@bot should we call you dumb?"); only a joke made about the bot gets the laugh.

or, for an untagged thread reply only, ``conversation``: people talking to each other and not
about the bot — no answer and no reaction.

The prompt names the bot by its configured name (``BOT_NAME``), the same name people see in Slack.

A thread reply where nobody but the sender and the bot has spoken is a one-to-one conversation and
is always answered without asking the model (see the agent). Anything uncertain — no LLM, a failed
call, unparseable output — counts as addressed, so a real question is never silently swallowed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

REACTIONS = {
    "note": "noted",
    "acknowledge": "eyes",
    "failure": "cry",
    "joke": "rolling_on_the_floor_laughing",
}
# Used when a custom emoji (``noted``) does not exist in the workspace.
FALLBACK_REACTION = "eyes"

TRIAGE_PROMPT = """You decide whether a Slack message in a channel is addressed TO the bot \
"{bot}" (it expects {bot} to reply or do something), or is people talking about {bot} or to each other.

{bot} is a Slack assistant for GitHub security: it answers questions about repositories, security issues, \
org scans, AI fixes, maintainers and alert settings, and can run actions on request.

Addressed to {bot} (answer): {bot} is asked a question or told to do something, even casually or \
without a question mark — "@{bot} share the top inactive repos", "@{bot} what's open on \
acme/web-app?", "@{bot} rescan it", "hey @{bot} can you mute these alerts". Teasing or off-topic \
questions and commands aimed at {bot} are addressed too, and {bot} answers them briefly — "stop \
laughing @{bot}", "@{bot} should we call you dumb?", "@{bot} are you even listening?". A statement \
told to {bot} that asks or tells it nothing is NOT addressed: it is a note (below). In a \
thread, a follow-up to {bot}'s last answer ("and for acme/api?", "do it", "thanks, now open \
the PR") or a reply to a question {bot} asked ("archive", "keep it", "yes") is also addressed to \
{bot}, even without a tag. Thread lines may show "[{bot} reacted :emoji:]": a message reacting to \
that ("why the laugh @{bot}?") is addressed to {bot}.

NOT addressed to {bot} (react instead), with the category:
- note: something {bot} should take note of, with nothing to answer — a feature people want in \
{bot}, something in {bot} to fix, or news, plans or decisions about {bot}: "we should make @{bot} post \
weekly", "@{bot} needs to support GitLab", "can someone fix @{bot}'s digest format". This includes \
a statement told to {bot} directly that asks it nothing, even in the second person: "@{bot} heads \
up, we're replacing you next quarter", "@{bot} seriously, we are moving you to another team".
- failure: people talk about {bot} failing or getting something wrong — "@{bot} gave the wrong \
count again", "looks like @{bot} is down".
- joke: the message itself is a joke about {bot} told to other people, with nothing asked of \
{bot}. Never when the sender says they are serious or that it is not a joke, never when it is a \
question or request to {bot}, and never just because earlier messages in the thread were funny.
- acknowledge: anything else that only points at {bot} — "@{bot} already posted that above", \
"FYI @{bot} handles this now".
- conversation: ONLY when {bot} is not tagged — people talking to each other in the thread, \
not to {bot} and not about {bot} ("@alex can you check this?", "I'll look after lunch").

You are told whether {bot} was tagged and how many other people are in the thread. When unsure \
whether it is for {bot}, choose addressed.

Reply with JSON only: {"addressed": true} or {"addressed": false, "category": \
"note" | "failure" | "joke" | "acknowledge" | "conversation"}"""

# Thread lines the agent labelled with their author, e.g. "<@U123ABC>: text".
_AUTHOR_PREFIX = re.compile(r"^(?:<@[UW][A-Z0-9]+>|\[app [^\]]*\]): ")

# Default name when none is configured (matches the BOT_NAME default).
DEFAULT_BOT_NAME = "DependOnMe"


def triage_prompt(bot_name: str = DEFAULT_BOT_NAME) -> str:
    """TRIAGE_PROMPT with the bot's configured name filled in."""
    return TRIAGE_PROMPT.replace("{bot}", (bot_name or "").strip() or DEFAULT_BOT_NAME)


@dataclass(frozen=True)
class Triage:
    addressed: bool
    reaction: Optional[str] = None
    category: Optional[str] = None


ADDRESSED = Triage(addressed=True)


def parse_triage(raw: Any) -> Triage:
    """Model output → Triage. Anything unexpected is treated as addressed."""
    text = str(raw or "").strip()
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return ADDRESSED
    try:
        data = json.loads(match.group(0))
    except ValueError:
        return ADDRESSED
    if not isinstance(data, dict) or data.get("addressed") is not False:
        return ADDRESSED
    category = str(data.get("category") or "").strip()
    if category == "conversation":
        return Triage(addressed=False, reaction=None, category=category)
    reaction = REACTIONS.get(category)
    if reaction is None:
        return ADDRESSED
    return Triage(addressed=False, reaction=reaction, category=category)


def _transcript(
    text: str,
    thread: List[Dict[str, str]],
    bot_user_id: Optional[str],
    mentioned: bool,
    other_people: int,
    bot_name: str = DEFAULT_BOT_NAME,
) -> str:
    def clean(value: str) -> str:
        if bot_user_id:
            value = value.replace(f"<@{bot_user_id}>", f"@{bot_name}")
        return value[:1500]

    lines = []
    for msg in thread[-8:]:
        content = clean(str(msg.get("content") or ""))
        if msg.get("role") == "assistant":
            lines.append(f"{bot_name}: {content}")
        elif _AUTHOR_PREFIX.match(content):
            # The agent already labels each person's line with its author ("<@U…>: text").
            lines.append(content)
        else:
            lines.append(f"Person: {content}")
    context = "\n".join(lines) if lines else "(no earlier messages)"
    return (
        f"{bot_name} tagged in this message: {'yes' if mentioned else 'no'}\n"
        f"Other people in the thread besides the sender: {other_people}\n\n"
        f"Earlier in the thread:\n{context}\n\nMessage to classify:\n{clean(text)}"
    )


async def triage_mention(
    llm: Any,
    model: str,
    text: str,
    thread: List[Dict[str, str]],
    bot_user_id: Optional[str],
    *,
    mentioned: bool = True,
    other_people: int = 0,
    bot_name: str = DEFAULT_BOT_NAME,
) -> Triage:
    """Classify one channel message. Never raises; uncertainty means addressed."""
    if llm is None or not (text or "").strip():
        return ADDRESSED
    bot_name = (bot_name or "").strip() or DEFAULT_BOT_NAME

    def _call() -> str:
        resp = llm.chat.completions.create(
            model=model,
            max_tokens=40,
            temperature=0,
            messages=[
                {"role": "system", "content": triage_prompt(bot_name)},
                {"role": "user", "content": _transcript(
                    text, thread, bot_user_id, mentioned, other_people, bot_name
                )},
            ],
        )
        return resp.choices[0].message.content or ""

    try:
        raw = await asyncio.wait_for(asyncio.to_thread(_call), timeout=15)
    except Exception as exc:
        logger.info("ℹ️ [Slack agent] mention triage unavailable (%s) — answering", exc)
        return ADDRESSED
    result = parse_triage(raw)
    if mentioned and result.category == "conversation":
        # A tagged message is never just background chatter — at least acknowledge it.
        return Triage(addressed=False, reaction=REACTIONS["acknowledge"], category="acknowledge")
    return result
