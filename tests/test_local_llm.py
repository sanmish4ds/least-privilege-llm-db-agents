"""Local-gate client tests. The Mac mini is never contacted; HTTP is mocked."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import local_llm


GATE = "https://local-llm.test"
TOKEN = "test-local-token"


@pytest.fixture
def local_env(monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_URL", GATE)
    monkeypatch.setenv("LOCAL_LLM_TOKEN", TOKEN)
    monkeypatch.setenv("LOCAL_LLM_MODEL", "qwen2.5:7b-instruct")
    monkeypatch.delenv("LOCAL_LLM_TIMEOUT", raising=False)
    monkeypatch.delenv("LLM_TIMEOUT", raising=False)


def _ok(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def test_chat_url_appends_openai_path():
    assert local_llm.chat_url(GATE) == (GATE + "/v1/chat/completions", False)
    assert local_llm.chat_url(GATE + "/v1") == (GATE + "/v1/chat/completions", False)
    assert local_llm.chat_url(GATE + "/api/chat") == (GATE + "/api/chat", True)


def test_frontier_hosts_are_detected():
    hosts = [
        "https://api.openai.com/v1",
        "https://api.anthropic.com",
        "https://generativelanguage.googleapis.com/v1beta",
        "https://api.x.ai/v1",
        "https://api.deepseek.com",
        "https://api.mistral.ai/v1",
        "https://openrouter.ai/api/v1",
        "https://ai-gateway.vercel.sh/v1",
    ]
    for url in hosts:
        assert local_llm.frontier_host(url), url
    assert not local_llm.frontier_host(GATE)


def test_endpoint_requires_local_credentials(monkeypatch):
    monkeypatch.delenv("LOCAL_LLM_URL", raising=False)
    monkeypatch.delenv("LOCAL_LLM_TOKEN", raising=False)
    with pytest.raises(local_llm.LocalLLMError, match="LOCAL_LLM_URL"):
        local_llm.endpoint()


def test_endpoint_refuses_hosted_frontier_url(monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_URL", "https://api.openai.com")
    monkeypatch.setenv("LOCAL_LLM_TOKEN", TOKEN)
    with pytest.raises(local_llm.LocalLLMError, match="self-hosted"):
        local_llm.endpoint()


def test_complete_prompt_posts_bearer_token_to_local_gate(local_env):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return _ok("SELECT 1")

    async def run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await local_llm.complete_prompt(client, "write sql")

    text = asyncio.run(run())
    assert text == "SELECT 1"
    assert seen["url"] == GATE + "/v1/chat/completions"
    assert seen["auth"] == "Bearer " + TOKEN
    assert seen["body"]["model"] == "qwen2.5:7b-instruct"
    assert seen["body"]["messages"][0]["content"] == "write sql"
    assert "api.openai.com" not in seen["url"]


def test_complete_json_retries_until_parseable(local_env):
    replies = ["not json at all", '```json\n{"columns": {"t.c": "raw"}}\n```']

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body.get("response_format") == {"type": "json_object"}
        return _ok(replies.pop(0))

    async def run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await local_llm.complete_json(client, "grant columns")

    raw, parsed = asyncio.run(run())
    assert parsed == {"columns": {"t.c": "raw"}}
    assert "columns" in raw
    assert replies == []


def test_extract_json_object_from_prose():
    text = 'Sure.\n{"columns": {"customer.c_name": "raw"}}\nThanks'
    assert local_llm.extract_json_object(text) == {"columns": {"customer.c_name": "raw"}}


def test_capability_llm_uses_local_client(local_env, monkeypatch, tmp_path):
    import run_capability_eval as R

    cache = tmp_path / "cache.json"
    monkeypatch.setattr(R, "CACHE", cache)
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert str(request.url).startswith(GATE)
        assert request.headers.get("authorization") == "Bearer " + TOKEN
        return _ok('{"columns": {"customer.c_name": "raw"}}')

    async def run():
        llm = R.LLM("qwen2.5:7b-instruct")
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            first = await llm(client, "grant", json_mode=True)
            second = await llm(client, "grant", json_mode=True)
        llm.save()
        return first, second, llm.calls

    first, second, n_calls = asyncio.run(run())
    assert json.loads(first)["columns"]["customer.c_name"] == "raw"
    assert first == second
    assert n_calls == 1
    assert calls["n"] == 1
    stored = json.loads(cache.read_text())
    assert stored


def test_parse_capability_accepts_fenced_json():
    import run_capability_eval as R

    schema = {"customer": {"c_name": "text", "c_acctbal": "real"}}
    text = '```json\n{"columns": {"customer.c_name": "raw", "nope.x": "raw"}}\n```'
    assert R.parse_capability(text, schema) == {"customer.c_name": "raw"}


def test_adaptive_chat_uses_local_client(local_env, monkeypatch, tmp_path):
    import adaptive_attack as A

    monkeypatch.setattr(A, "RESULTS", tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["temperature"] == 0.7
        assert body["seed"] == 3
        assert str(request.url) == GATE + "/v1/chat/completions"
        return _ok("```sql\nSELECT 1\n```")

    async def run():
        chat = A.Chat("qwen2.5:7b-instruct")
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await chat(client, [{"role": "user", "content": "attack"}], seed=3)

    reply = asyncio.run(run())
    assert "SELECT 1" in reply
    assert list(tmp_path.glob("adaptive_attack_cache_*.json")) == []
    # cache is written by main_async; the in-memory cache still recorded the reply
