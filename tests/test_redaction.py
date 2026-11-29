"""Unit tests for deterministic PII and secret redaction (PRIV-003)."""

import pytest

from application.redaction import redact_finding, redact_summary_payload, redact_text


_SYNTH_GROQ = "gsk_" + "syntheticGroqKey1234567890abcd"
_SYNTH_OPENAI = "sk-" + "syntheticOpenAIKey1234567890abcd"
_SYNTH_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_SYNTH_GITHUB = "ghp_" + "1234567890abcdefghij1234567890abcdef"


@pytest.mark.parametrize(
    ("raw", "secret", "expected_tag", "category"),
    [
        ("Contacto: persona.sintetica@example.invalid en respuesta", "persona.sintetica@example.invalid", "[REDACTED:EMAIL]", "EMAIL"),
        ("Header:\nAuthorization: Bearer supersecret-token-value-1234", "supersecret-token-value-1234", "[REDACTED:HEADER_SECRET]", "HEADER_SECRET"),
        ("Set-Cookie: session_id=abc123456789; HttpOnly", "abc123456789", "[REDACTED:HEADER_SECRET]", "HEADER_SECRET"),
        ("Cookie: __Host-pentest-session=opaque-secret-token", "opaque-secret-token", "[REDACTED:HEADER_SECRET]", "HEADER_SECRET"),
        ("X-Api-Key: secret-api-header-value", "secret-api-header-value", "[REDACTED:HEADER_SECRET]", "HEADER_SECRET"),
        ("Token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c expuesto", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "[REDACTED:JWT]", "JWT"),
        ("Usa Bearer tok_synthetic_9876543210 en llamada", "tok_synthetic_9876543210", "[REDACTED:BEARER_TOKEN]", "BEARER_TOKEN"),
        (f"Clave {_SYNTH_GROQ}", _SYNTH_GROQ, "[REDACTED:API_KEY]", "API_KEY"),
        (f"Clave {_SYNTH_OPENAI}", _SYNTH_OPENAI, "[REDACTED:API_KEY]", "API_KEY"),
        (f"AWS {_SYNTH_AWS} en cuerpo", _SYNTH_AWS, "[REDACTED:API_KEY]", "API_KEY"),
        (f"GitHub {_SYNTH_GITHUB}", _SYNTH_GITHUB, "[REDACTED:API_KEY]", "API_KEY"),
        ("URL https://alice:secretpass@scope.example/api?token=xyz123&page=2", "secretpass", "[REDACTED:URL_CREDENTIAL]", "URL_CREDENTIAL"),
        ("URL https://scope.example/reset?access_token=tok999&lang=es", "tok999", "[REDACTED:URL_PARAM]", "URL_PARAM"),
        ("URL https://scope.example/login?password=mySecret123&next=/", "mySecret123", "[REDACTED:URL_PARAM]", "URL_PARAM"),
        ("URL https://scope.example/profile?email=user@example.invalid", "user@example.invalid", "[REDACTED:URL_PARAM]", "URL_PARAM"),
        ("RUT cliente 11.111.111-1 detectado", "11.111.111-1", "[REDACTED:CHILEAN_RUT]", "CHILEAN_RUT"),
        ("RUT sin puntos 12345678-5 detectado", "12345678-5", "[REDACTED:CHILEAN_RUT]", "CHILEAN_RUT"),
        ("Tarjeta 4532-0151-1283-0366 reflejada", "4532-0151-1283-0366", "[REDACTED:PAYMENT_CARD]", "PAYMENT_CARD"),
        ("Tarjeta 4111 1111 1111 1111 reflejada", "4111 1111 1111 1111", "[REDACTED:PAYMENT_CARD]", "PAYMENT_CARD"),
        ("Host interno 10.20.30.40 expuesto", "10.20.30.40", "[REDACTED:PRIVATE_IP]", "PRIVATE_IP"),
        ("Host interno 192.168.1.50 expuesto", "192.168.1.50", "[REDACTED:PRIVATE_IP]", "PRIVATE_IP"),
        ("Host interno 172.16.5.9 expuesto", "172.16.5.9", "[REDACTED:PRIVATE_IP]", "PRIVATE_IP"),
        ("Loopback 127.0.0.1 expuesto", "127.0.0.1", "[REDACTED:PRIVATE_IP]", "PRIVATE_IP"),
        ("Metadata AWS 169.254.169.254 expuesto", "169.254.169.254", "[REDACTED:PRIVATE_IP]", "PRIVATE_IP"),
    ],
)
def test_redact_text_scrubs_synthetic_pii_and_secrets(raw, secret, expected_tag, category):
    result = redact_text(raw)
    assert secret not in result.text
    assert expected_tag in result.text
    assert result.counts[category] >= 1
    assert result.total_redactions >= 1


def test_redact_text_preserves_technical_security_identifiers():
    technical = (
        "Hallazgo CVE-2024-12345 (CWE-79) en https://scope.example/api/v1?page=2 "
        "HTTP 403 X-Frame-Options postgres-syntax "
        "UUID 11111111-1111-4111-8111-111111111111 "
        "IP publica 93.184.216.34 numero invalido 12345678-9 tarjeta invalida 4111111111111112"
    )
    result = redact_text(technical)
    assert result.text == technical
    assert result.counts == {}
    assert result.total_redactions == 0


def test_redact_summary_payload_strips_raw_payload_and_redacts_fields():
    raw = {
        "url": "https://scope.example/app?token=fixture-secret&view=1",
        "findings": [
            {
                "type": "sqli",
                "detail": "Error para usuario alice@example.invalid desde 10.0.0.5 con RUT 11.111.111-1",
                "url": "https://scope.example/search?api_key=secret-key-99",
                "payload": "' OR 1=1 -- secret-payload",
                "extra": {"missing_security_headers": ["X-Frame-Options"], "raw_body": "should-be-dropped"},
            }
        ],
    }

    sanitized, counts = redact_summary_payload(raw)
    serialized = str(sanitized)
    assert "fixture-secret" not in serialized
    assert "alice@example.invalid" not in serialized
    assert "10.0.0.5" not in serialized
    assert "11.111.111-1" not in serialized
    assert "secret-key-99" not in serialized
    assert "secret-payload" not in serialized
    assert "payload" not in sanitized["findings"][0]
    assert "raw_body" not in serialized
    assert sanitized["findings"][0]["extra"] == {"missing_security_headers": ["X-Frame-Options"]}
    assert counts["EMAIL"] == 1
    assert counts["PRIVATE_IP"] == 1
    assert counts["CHILEAN_RUT"] == 1
    assert counts["URL_PARAM"] == 2


def test_redact_finding_handles_minimal_input():
    cleaned, counts = redact_finding({"type": "info", "detail": "Sin datos sensibles"})
    assert cleaned == {"type": "info", "detail": "Sin datos sensibles"}
    assert counts == {}
