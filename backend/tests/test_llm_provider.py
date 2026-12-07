"""Tests for offline-first LLMProvider abstraction and optional Groq extra (Issue #16)."""

from __future__ import annotations

import pytest

from kronshield.gpt import client as gpt_client
from kronshield.llm import GroqProvider, LLMProvider, LocalLlamaCppProvider, resolve_provider


def test_resolve_provider_supports_local_and_groq():
    local = resolve_provider("local_llama_cpp")
    assert isinstance(local, LocalLlamaCppProvider)
    assert isinstance(local, LLMProvider)
    assert local.is_external is False

    groq_provider = resolve_provider("groq")
    assert isinstance(groq_provider, GroqProvider)
    assert isinstance(groq_provider, LLMProvider)
    assert groq_provider.is_external is True

    with pytest.raises(ValueError, match="Proveedor LLM desconocido"):
        resolve_provider("unknown_provider")


def test_groq_client_fails_cleanly_when_optional_extra_missing(monkeypatch):
    monkeypatch.setattr(gpt_client, "Groq", None)
    monkeypatch.setattr(gpt_client, "_client", None)
    with pytest.raises(RuntimeError, match="ai-external"):
        gpt_client.init(token="gsk-" + "synthetic" + "A" * 16)
