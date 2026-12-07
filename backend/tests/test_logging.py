"""Tests for redacted JSON structured logging (PRIV-006)."""

import json
import logging

from kronshield.core.logger import RedactingJSONFormatter, configure_logger


def test_redacting_json_formatter_scrubs_secrets_and_pii():
    formatter = RedactingJSONFormatter()
    record = logging.LogRecord(
        name="pentest-agent",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=(
            "Usuario alice@example.invalid con Bearer tok_synthetic_1234567890 "
            "y clave gsk_syntheticGroqKey1234567890abcd desde 10.1.2.3"
        ),
        args=(),
        exc_info=None,
    )
    record.request_id = "req-123"
    record.event = "http_request"

    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["request_id"] == "req-123"
    assert parsed["event"] == "http_request"
    assert "alice@example.invalid" not in parsed["message"]
    assert "tok_synthetic_1234567890" not in parsed["message"]
    assert "gsk_syntheticGroqKey1234567890abcd" not in parsed["message"]
    assert "10.1.2.3" not in parsed["message"]
    assert "[REDACTED:EMAIL]" in parsed["message"]
    assert "[REDACTED:BEARER_TOKEN]" in parsed["message"]
    assert "[REDACTED:API_KEY]" in parsed["message"]
    assert "[REDACTED:PRIVATE_IP]" in parsed["message"]
    assert parsed["redactions"]["EMAIL"] == 1


def test_configure_logger_does_not_create_pentest_log_by_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PENTEST_AGENT_LOG_FILE", raising=False)
    log = configure_logger("pentest-agent-test-default")
    log.info("Mensaje sintetico sin archivo")
    assert not (tmp_path / "pentest.log").exists()


def test_configure_logger_supports_opt_in_rotating_file(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    log = configure_logger("pentest-agent-test-file", log_file=str(log_path))
    log.info("Acceso con email bob@example.invalid")
    for handler in list(log.handlers):
        handler.flush()
        handler.close()
        log.removeHandler(handler)
    content = log_path.read_text(encoding="utf-8").strip()
    parsed = json.loads(content)
    assert "bob@example.invalid" not in content
    assert "[REDACTED:EMAIL]" in parsed["message"]


def test_redacting_json_formatter_preserves_and_redacts_exc_info():
    formatter = RedactingJSONFormatter()
    secret_uri = "postgresql://" + "admin:synthExcPass123@db.local:5432/app"
    try:
        raise RuntimeError(f"Connection failed for {secret_uri} (alice@example.invalid)")
    except RuntimeError:
        import sys

        exc_info = sys.exc_info()

    record = logging.LogRecord(
        name="pentest-agent",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Fallo controlado en repositorio",
        args=(),
        exc_info=exc_info,
    )
    parsed = json.loads(formatter.format(record))
    assert "exception" in parsed
    assert "synthExcPass123" not in parsed["exception"]
    assert "alice@example.invalid" not in parsed["exception"]
    assert "[REDACTED:URL_CREDENTIAL]" in parsed["exception"]
    assert "[REDACTED:EMAIL]" in parsed["exception"]
    assert parsed["redactions"]["URL_CREDENTIAL"] >= 1
    assert parsed["redactions"]["EMAIL"] >= 1
