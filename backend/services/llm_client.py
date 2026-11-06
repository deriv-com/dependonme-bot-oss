"""One provider-neutral LLM client for every AI call.

All AI features talk to an OpenAI-compatible ``/chat/completions`` endpoint through the
``openai`` SDK. That covers OpenAI, Anthropic (OpenAI compatibility endpoint), Azure OpenAI,
OpenRouter, a LiteLLM proxy, and local servers such as Ollama or vLLM. Provider quirks are
handled here so the rest of the code only asks for a client.
"""

from __future__ import annotations

from typing import Optional

import httpx
from openai import OpenAI

from config import Settings

_HTTP_LIMITS = httpx.Limits(max_connections=1000, max_keepalive_connections=100)


def get_llm_client(settings: Settings, *, timeout_sec: Optional[float] = None) -> Optional[OpenAI]:
    """Return an OpenAI-compatible client, or ``None`` when AI is not configured.

    ``timeout_sec`` overrides ``LLM_TIMEOUT_SEC`` for callers that want a shorter budget
    (for example the interactive Slack agent).
    """
    if not settings.ai_configured:
        return None
    timeout = timeout_sec if timeout_sec is not None else settings.llm_timeout_sec
    http_client = httpx.Client(
        timeout=httpx.Timeout(timeout=timeout, connect=5.0),
        limits=_HTTP_LIMITS,
        # A redirect would carry LLM_EXTRA_HEADERS (often a gateway key) and the prompt body
        # to another host; httpx only strips Authorization on cross-origin redirects.
        follow_redirects=False,
    )
    kwargs = {"api_key": settings.llm_api_key, "http_client": http_client}
    if settings.llm_base_url:
        kwargs["base_url"] = settings.llm_base_url
    if settings.llm_extra_headers:
        kwargs["default_headers"] = dict(settings.llm_extra_headers)
    return OpenAI(**kwargs)
