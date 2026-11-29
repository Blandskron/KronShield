"""Generate a professional audit report from findings using Groq."""
from datetime import datetime, timezone
from hashlib import sha256
import json

from application.redaction import redact_summary_payload
from core import settings
from core.logger import logger
from gpt import client, prompts


def generate_summary(data: dict) -> str:
    """
    Generate a professional web-audit report using the Groq LLM.

    Applies deterministic PII/secret redaction and logs a metadata-only
    egress audit record before contacting the external provider.
    """
    sanitized, redactions = redact_summary_payload(data)
    canonical = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    cfg = settings.llm()
    audit_record = {
        "event": "external_ai_egress",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": cfg.get("provider", "groq"),
        "model": cfg.get("model", "openai/gpt-oss-120b"),
        "findings_count": len(sanitized.get("findings", [])),
        "input_sha256": sha256(canonical).hexdigest(),
        "redactions": redactions,
    }
    logger.info(json.dumps(audit_record, sort_keys=True, ensure_ascii=False))

    prompt = prompts.summary_prompt(sanitized)
    return client.chat(
        messages=[
            {
                "role": "system",
                "content": "Eres un experto en ciberseguridad que redacta informes de auditoría claros y accionables.",
            },
            {"role": "user", "content": prompt},
        ],
        max_tokens=2048,
    )
