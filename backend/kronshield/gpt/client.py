"""
Groq LLM client wrapper.

Uses the Groq Chat Completions API (OpenAI-compatible) with the
`openai/gpt-oss-120b` model by default. Configuration comes from
`core.settings` (config/config.yaml + environment).
"""
from typing import Any

try:
    from groq import Groq as _Groq
    Groq: Any = _Groq
except ImportError:  # pragma: no cover - optional [ai-external] extra
    Groq = None

from kronshield.core import settings

_client: Any = None


def init(token: str | None = None):
    """
    Initialize the Groq client.

    Args:
        token: Groq API key. If omitted, falls back to GROQ_API_KEY in the env.

    Raises:
        RuntimeError: if no API key can be resolved.
    """
    global _client
    token = token or settings.api_key()
    if not token:
        raise RuntimeError(
            "No se encontró la API key de Groq. Define GROQ_API_KEY en config/.env"
        )
    if Groq is None:
        raise RuntimeError(
            "El paquete opcional 'groq' no está instalado. Instálalo con: uv sync --extra ai-external"
        )
    _client = Groq(
        api_key=token,
        timeout=settings.inference_budget().timeout_seconds,
        max_retries=1,
    )
    return _client


def get_client() -> Any:
    """Return the initialized client, initializing lazily from the env if needed."""
    if _client is None:
        init()
    return _client


def chat_with_usage(messages: list[dict], max_tokens: int | None = None) -> tuple[str, int, int]:
    """Send a chat completion request to Groq and return (content, input_tokens, output_tokens)."""
    cfg = settings.llm()
    client = get_client()
    response = client.chat.completions.create(
        model=cfg.get("model", "openai/gpt-oss-120b"),
        messages=messages,
        temperature=cfg.get("temperature", 1),
        top_p=cfg.get("top_p", 1),
        max_completion_tokens=max_tokens or cfg.get("max_completion_tokens", 2048),
        reasoning_effort=cfg.get("reasoning_effort", "medium"),
        stream=False,
    )
    content = (response.choices[0].message.content or "").strip() if response.choices else ""
    usage = getattr(response, "usage", None)
    input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
    output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
    return content, input_tokens, output_tokens


def chat(messages: list[dict], max_tokens: int | None = None) -> str:
    """
    Send a chat completion request to Groq and return the text content.

    Args:
        messages: list of {"role", "content"} dicts.
        max_tokens: optional override for max_completion_tokens.

    Returns:
        The assistant message content (stripped).
    """
    content, _, _ = chat_with_usage(messages, max_tokens=max_tokens)
    return content


_ORIGINAL_CHAT = chat
