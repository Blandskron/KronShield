"""LLM provider protocol and implementations (local llama.cpp + optional Groq)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable
import os

import httpx

from kronshield.core import settings


@runtime_checkable
class LLMProvider(Protocol):
    """Minimal contract for local or optional external chat completion providers."""

    name: str
    is_external: bool

    def chat_with_usage(
        self,
        messages: list[dict],
        max_tokens: int | None = None,
    ) -> tuple[str, int, int]:
        """Return (content, input_tokens, output_tokens)."""
        ...


class LocalLlamaCppProvider:
    """Offline local inference provider talking to an internal llama.cpp OpenAI-compatible server."""

    name = "local_llama_cpp"
    is_external = False

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self._base_url = (
            base_url
            or os.environ.get("PENTEST_AGENT_LOCAL_LLM_URL")
            or "http://127.0.0.1:8081"
        ).rstrip("/")
        self._model = model or settings.llm().get("local_model", "qwen2.5-1.5b-instruct")
        self._timeout = timeout_seconds or float(settings.inference_budget().timeout_seconds)

    def chat_with_usage(
        self,
        messages: list[dict],
        max_tokens: int | None = None,
    ) -> tuple[str, int, int]:
        payload = {
            "model": self._model,
            "messages": messages,
            "max_tokens": max_tokens or int(settings.llm().get("max_completion_tokens", 1024)),
            "temperature": float(settings.llm().get("temperature", 0.2)),
            "stream": False,
        }
        with httpx.Client(timeout=self._timeout) as client:
            response = client.post(f"{self._base_url}/v1/chat/completions", json=payload)
            response.raise_for_status()
            body = response.json()
        choices = body.get("choices") or []
        content = (choices[0].get("message", {}).get("content") or "").strip() if choices else ""
        usage = body.get("usage") or {}
        return content, int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)


class GroqProvider:
    """Optional external Groq provider (requires the `ai-external` extra and explicit opt-in)."""

    name = "groq"
    is_external = True

    def __init__(self, *, token: str | None = None) -> None:
        self._token = token

    def chat_with_usage(
        self,
        messages: list[dict],
        max_tokens: int | None = None,
    ) -> tuple[str, int, int]:
        from kronshield.gpt import client as gpt_client

        if self._token:
            gpt_client.init(token=self._token)
        return gpt_client.chat_with_usage(messages=messages, max_tokens=max_tokens)


def resolve_provider(provider_name: str | None = None) -> LLMProvider:
    """Return the configured LLMProvider instance (defaults to local llama.cpp when set)."""
    name = (provider_name or str(settings.llm().get("provider", "local_llama_cpp"))).strip().lower()
    if name in {"local", "llama.cpp", "llama_cpp", "local_llama_cpp"}:
        return LocalLlamaCppProvider()
    if name == "groq":
        return GroqProvider()
    raise ValueError(f"Proveedor LLM desconocido: {name}")
