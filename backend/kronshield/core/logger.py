"""Structured JSON logging with deterministic PII/secret redaction (PRIV-006)."""

from collections import Counter
from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os

from kronshield.application.redaction import redact_text


class RedactingJSONFormatter(logging.Formatter):
    """Emit structured JSON log lines with all PII and secrets redacted."""

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        redacted = redact_text(raw_message)
        total_counts: Counter[str] = Counter(redacted.counts)
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redacted.text,
        }
        for attr in ("event", "request_id", "method", "path", "status", "duration_ms"):
            value = getattr(record, attr, None)
            if value is not None:
                if isinstance(value, str):
                    attr_redacted = redact_text(value)
                    payload[attr] = attr_redacted.text
                    total_counts.update(attr_redacted.counts)
                else:
                    payload[attr] = value
        if record.exc_info:
            exc_redacted = redact_text(self.formatException(record.exc_info))
            payload["exception"] = exc_redacted.text
            total_counts.update(exc_redacted.counts)
        if total_counts:
            payload["redactions"] = dict(sorted(total_counts.items()))
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)


def configure_logger(name: str = "pentest-agent", *, log_file: str | None = None) -> logging.Logger:
    """Configure a logger that writes redacted JSON to stderr and optionally a rotating file."""
    target = logging.getLogger(name)
    target.setLevel(logging.INFO)
    target.propagate = False
    for existing in list(target.handlers):
        target.removeHandler(existing)
        existing.close()

    formatter = RedactingJSONFormatter()
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    target.addHandler(stream_handler)

    configured_file = log_file if log_file is not None else os.getenv("PENTEST_AGENT_LOG_FILE")
    if configured_file:
        file_handler = RotatingFileHandler(
            configured_file,
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        target.addHandler(file_handler)

    return target


logger = configure_logger()
