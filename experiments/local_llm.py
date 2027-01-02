"""Local OpenAI-compatible client for the owner's Ollama gate.

Completions go only to LOCAL_LLM_URL. Paid or frontier hosts are refused, and
there is no hosted fallback. Each request sends Authorization: Bearer
<LOCAL_LLM_TOKEN> to POST {base}/v1/chat/completions.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

LOCAL_MODEL = "qwen2.5:7b-instruct"
ROOT = Path(__file__).resolve().parents[1]

# Hosted frontier APIs and gateways that route to them.
FRONTIER_HOST_MARKERS = (
    "api.openai.com",
    "openai.azure.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.x.ai",
    "api.deepseek.com",
    "api.mistral.ai",
    "openrouter.ai",
    "ai-gateway.vercel.sh",
    "gateway.ai.cloudflare.com",
)


class LocalLLMError(RuntimeError):
    """The local gate is missing, refused, or returned an unusable reply."""


@dataclass(frozen=True)
class Endpoint:
    url: str
    headers: dict[str, str]
    model: str
    native: bool


def load_dotenv(path: Path | None = None) -> None:
    """Load KEY=VALUE lines from .env without overriding the process environment."""
    env_path = path or (ROOT / ".env")
    if not env_path.exists():
        return
    for line in env_path.read_text().splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def local_llm_url() -> str:
    return os.environ.get("LOCAL_LLM_URL", "").strip().rstrip("/")


def local_llm_token() -> str:
    return os.environ.get("LOCAL_LLM_TOKEN", "").strip()


def local_llm_model() -> str:
    raw = os.environ.get("LOCAL_LLM_MODEL", "").strip()
    return raw or LOCAL_MODEL


def timeout_seconds(default: float = 180.0) -> float:
    """A 7B model on a Mac mini is slower than a hosted API."""
    raw = os.environ.get("LOCAL_LLM_TIMEOUT", os.environ.get("LLM_TIMEOUT", "")).strip()
    if not raw:
        return default
    try:
        seconds = float(raw)
    except ValueError:
        return default
    return seconds if seconds > 0 else default


def concurrency(default: int = 2) -> int:
    raw = os.environ.get("LOCAL_LLM_CONCURRENCY", os.environ.get("LLM_CONCURRENCY", "")).strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else 1


def chat_url(base: str) -> tuple[str, bool]:
    """Return (url, native_ollama_shape). Accepts a host, a /v1 base, or a full path."""
    trimmed = base.strip().rstrip("/")
    if trimmed.endswith("/api/chat"):
        return trimmed, True
    if trimmed.endswith("/chat/completions"):
        return trimmed, False
    if trimmed.endswith("/v1"):
        return trimmed + "/chat/completions", False
    return trimmed + "/v1/chat/completions", False


def frontier_host(url: str) -> bool:
    """True when the URL points at a hosted frontier API or a gateway that routes to one."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return True
    if not host:
        return True
    return any(host == marker or host.endswith("." + marker) for marker in FRONTIER_HOST_MARKERS)


def endpoint(model: str | None = None) -> Endpoint:
    """Where a completion goes. Raises LocalLLMError when the local gate is not configured."""
    base = local_llm_url()
    token = local_llm_token()
    if not base or not token:
        raise LocalLLMError("set LOCAL_LLM_URL and LOCAL_LLM_TOKEN in the environment or .env")
    url, native = chat_url(base)
    if frontier_host(url):
        raise LocalLLMError("LOCAL_LLM_URL must point at the self-hosted gate, not a hosted frontier API")
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
    }
    chosen = (model or "").strip() or local_llm_model()
    return Endpoint(url, headers, chosen, native)


def message_text(body: dict[str, Any]) -> str:
    """Read assistant text from an OpenAI-compatible or native Ollama reply."""
    message = body.get("message") if isinstance(body.get("message"), dict) else {}
    if isinstance(message.get("content"), str) and message["content"].strip():
        return message["content"]
    choices = body.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") if isinstance(choices[0].get("message"), dict) else {}
        if isinstance(msg.get("content"), str):
            return msg["content"]
        if isinstance(choices[0].get("text"), str):
            return choices[0]["text"]
    if isinstance(body.get("response"), str):
        return body["response"]
    return ""


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Parse a JSON object from a model reply, including fenced or prefixed text."""
    raw = (text or "").strip()
    if not raw:
        return None
    fenced = re.search(r"```(?:json)?\s*(.*?)```", raw, re.S | re.I)
    if fenced:
        raw = fenced.group(1).strip()
    try:
        payload = json.loads(raw)
        return payload if isinstance(payload, dict) else None
    except json.JSONDecodeError:
        start, end = raw.find("{"), raw.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            payload = json.loads(raw[start:end + 1])
        except json.JSONDecodeError:
            return None
        return payload if isinstance(payload, dict) else None


def _payload(spec: Endpoint, messages: list[dict[str, str]], *, temperature: float,
             seed: int | None, json_mode: bool) -> dict[str, Any]:
    if spec.native:
        body: dict[str, Any] = {
            "model": spec.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature},
        }
        if seed is not None:
            body["options"]["seed"] = seed
        if json_mode:
            body["format"] = "json"
        return body
    body = {
        "model": spec.model,
        "messages": messages,
        "temperature": temperature,
        "stream": False,
    }
    if seed is not None:
        body["seed"] = seed
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    return body


async def complete_messages(
    client: httpx.AsyncClient,
    messages: list[dict[str, str]],
    *,
    model: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
    json_mode: bool = False,
    retries: int = 3,
) -> str:
    """One chat completion against the local gate. Retries timeouts and 5xx."""
    spec = endpoint(model)
    body = _payload(spec, messages, temperature=temperature, seed=seed, json_mode=json_mode)
    timeout = httpx.Timeout(timeout_seconds(), connect=10.0)
    last_error: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            response = await client.post(spec.url, json=body, headers=spec.headers, timeout=timeout)
        except httpx.TimeoutException as exc:
            last_error = exc
            continue
        except httpx.HTTPError as exc:
            last_error = exc
            continue
        if response.status_code == 400 and json_mode and "response_format" in body:
            # Some local servers reject response_format; retry with prompting only.
            body = dict(body)
            body.pop("response_format", None)
            continue
        if response.status_code >= 500 or response.status_code == 429:
            last_error = LocalLLMError(f"local gate returned HTTP {response.status_code}")
            continue
        if response.status_code >= 400:
            raise LocalLLMError(f"local gate returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        if not isinstance(payload, dict):
            last_error = LocalLLMError("local gate returned a non-object JSON body")
            continue
        text = message_text(payload)
        if text.strip():
            return text
        last_error = LocalLLMError("local gate returned an empty completion")
    raise LocalLLMError(f"local model did not answer ({type(last_error).__name__ if last_error else 'unknown'})")


async def complete_prompt(
    client: httpx.AsyncClient,
    prompt: str,
    *,
    model: str | None = None,
    temperature: float = 0.0,
    json_mode: bool = False,
) -> str:
    return await complete_messages(
        client,
        [{"role": "user", "content": prompt}],
        model=model,
        temperature=temperature,
        json_mode=json_mode,
    )


async def complete_json(
    client: httpx.AsyncClient,
    prompt: str,
    *,
    model: str | None = None,
    temperature: float = 0.0,
    attempts: int = 3,
) -> tuple[str, dict[str, Any]]:
    """Ask for a JSON object, parse it, and retry with a stricter reminder if needed.

    Returns (raw_text, parsed_object). The 7B local model has no strict JSON-schema
    mode, so validation is done here.
    """
    reminder = (
        prompt
        + "\n\nReply with a single JSON object only. No markdown, no commentary."
    )
    last_text = ""
    for i in range(max(1, attempts)):
        last_text = await complete_prompt(
            client,
            reminder if i else prompt,
            model=model,
            temperature=temperature,
            json_mode=True,
        )
        parsed = extract_json_object(last_text)
        if parsed is not None:
            return last_text, parsed
    # Callers still validate; returning the last reply lets an experiment record a miss.
    return last_text, {}
