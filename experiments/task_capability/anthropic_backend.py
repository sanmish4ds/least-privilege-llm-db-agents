"""Claude backend for the capability experiments (official Anthropic SDK).

Server-side refusal fallbacks are enabled (``fallbacks: "default"``), so a
request a safety classifier declines is retried on a fallback model inside the
same call. A request that is still refused returns an empty string.
"""
from __future__ import annotations

import anthropic

_client: anthropic.AsyncAnthropic | None = None
USAGE = {"calls": 0, "input": 0, "output": 0, "cache_read": 0, "cache_write": 0}   # token totals, for cost


def _count(response) -> None:
    u = response.usage
    USAGE["calls"] += 1
    USAGE["input"] += u.input_tokens or 0
    USAGE["output"] += u.output_tokens or 0
    USAGE["cache_read"] += getattr(u, "cache_read_input_tokens", 0) or 0
    USAGE["cache_write"] += getattr(u, "cache_creation_input_tokens", 0) or 0


def client() -> anthropic.AsyncAnthropic:
    global _client
    if _client is None:
        _client = anthropic.AsyncAnthropic(max_retries=5)
    return _client


async def complete(model: str, prompt: str, effort: str = "low") -> str:
    response = await client().beta.messages.create(
        model=model,
        max_tokens=16000,
        output_config={"effort": effort},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{"role": "user", "content": prompt}],
    )
    if response.stop_reason == "refusal":
        return ""
    return "".join(b.text for b in response.content if b.type == "text")


async def complete_messages(model: str, messages: list[dict], effort: str = "low") -> tuple[str, bool]:
    """Multi-turn call without refusal fallbacks (the attacker study must stay on one model).

    Returns (text, refused). Consecutive same-role messages are allowed by the API.
    """
    response = await client().messages.create(
        model=model,
        max_tokens=16000,
        output_config={"effort": effort},
        cache_control={"type": "ephemeral"},      # the schema and earlier turns repeat on every call
        messages=messages,
    )
    _count(response)
    if response.stop_reason == "refusal":
        return "", True
    return "".join(b.text for b in response.content if b.type == "text"), False
