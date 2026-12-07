"""Generate a professional audit report from findings using Groq."""
from datetime import datetime, timezone
from hashlib import sha256
import json

from kronshield.application.privacy import assert_external_provider_allowed
from kronshield.application.redaction import redact_summary_payload, redact_text
from kronshield.core import settings
from kronshield.core.logger import logger
from kronshield.domain.budget import InferenceBudget
from kronshield.gpt import client, prompts


def generate_summary(
    data: dict,
    *,
    budget: InferenceBudget | None = None,
    external_ai_policy: dict | None = None,
) -> str:
    """
    Generate a professional web-audit report using the Groq LLM.

    Applies deterministic PII/secret redaction before and after inference,
    enforces an independent InferenceBudget, optionally checks the org
    external_ai_policy fail-closed, and logs metadata-only egress records.
    """
    cfg = settings.llm()
    provider = str(cfg.get("provider", "groq"))
    if external_ai_policy is not None:
        assert_external_provider_allowed(external_ai_policy, provider)

    sanitized, redactions = redact_summary_payload(data)
    canonical = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    prompt = prompts.summary_prompt(sanitized)
    prompt_bytes = len(prompt.encode("utf-8"))
    estimated_input_tokens = max(1, (prompt_bytes + 2) // 3)
    governor = budget or InferenceBudget(settings.inference_budget())
    requested_output_tokens = min(int(cfg.get("max_completion_tokens", 2048)), governor.limits.max_output_tokens)
    governor.admit(
        input_bytes=prompt_bytes,
        estimated_input_tokens=estimated_input_tokens,
        requested_output_tokens=requested_output_tokens,
    )

    audit_record = {
        "event": "external_ai_egress",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": provider,
        "model": cfg.get("model", "openai/gpt-oss-120b"),
        "findings_count": len(sanitized.get("findings", [])),
        "input_sha256": sha256(canonical).hexdigest(),
        "redactions": redactions,
    }
    logger.info(json.dumps(audit_record, sort_keys=True, ensure_ascii=False))

    messages = [
        {
            "role": "system",
            "content": "Eres un experto en ciberseguridad que redacta informes de auditoría claros y accionables.",
        },
        {"role": "user", "content": prompt},
    ]
    if hasattr(client, "chat_with_usage") and getattr(client, "chat") is getattr(client, "_ORIGINAL_CHAT", getattr(client, "chat")):
        raw_output, input_tokens, output_tokens = client.chat_with_usage(
            messages=messages,
            max_tokens=requested_output_tokens,
        )
    else:
        raw_output = client.chat(messages=messages, max_tokens=requested_output_tokens)
        input_tokens, output_tokens = estimated_input_tokens, max(1, (len(raw_output.encode("utf-8")) + 2) // 3)

    actual_in = input_tokens if input_tokens > 0 else estimated_input_tokens
    actual_out = output_tokens if output_tokens > 0 else (max(1, (len(raw_output.encode("utf-8")) + 2) // 3) if raw_output else 0)
    governor.settle(input_tokens=actual_in, output_tokens=actual_out)

    post_redacted = redact_text(raw_output)
    if post_redacted.total_redactions > 0:
        logger.info(
            json.dumps(
                {
                    "event": "external_ai_output_redacted",
                    "provider": provider,
                    "output_redactions": post_redacted.counts,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
        )
    return post_redacted.text
