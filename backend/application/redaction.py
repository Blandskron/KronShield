"""Deterministic DLP redaction of PII and secrets for external egress and logs (PRIV-003)."""

from collections import Counter
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----"
)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)(.+)$"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_API_KEY_RE = re.compile(
    r"\b(?:gsk_[A-Za-z0-9]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"
)
_URL_RE = re.compile(
    r"(?:https?|postgresql|postgres|redis|rediss|amqp|amqps|mongodb(?:\+srv)?|mysql)://[^\s<>\"'`]+"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:password|passwd|pwd|secret|client_secret|api_key|apikey|private_key|'
    r'access_token|refresh_token|id_token|auth_token)"\s*:\s*")([^"\r\n]{1,512})(")'
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(
    r"(?<![0-9A-Fa-f-])(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5})(?![0-9A-Fa-f-])"
)
_RUT_RE = re.compile(r"\b(\d{1,2}\.?\d{3}\.?\d{3})-([0-9Kk])\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:"
    r"::ffff:(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?"
    r"|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}"
    r"|::1"
    r")(?:%[A-Za-z0-9._-]+)?(?![0-9A-Fa-f:])"
)
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")

_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "id_token", "refresh_token", "api_key", "apikey", "key",
    "secret", "client_secret", "password", "passwd", "pwd", "auth", "authorization",
    "session", "session_id", "sid", "jwt", "bearer", "email", "mail", "rut", "run",
    "dni", "ssn", "phone", "tel", "user", "username", "credit_card", "card",
})


@dataclass(frozen=True)
class RedactionResult:
    """Sanitized text plus per-category counts (never retains original values)."""

    text: str
    counts: dict[str, int]

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _rut_valid(body: str, verifier: str) -> bool:
    digits = body.replace(".", "")
    if not (7 <= len(digits) <= 8) or not digits.isdigit():
        return False
    acc = 0
    factor = 2
    for ch in reversed(digits):
        acc += int(ch) * factor
        factor = 2 if factor == 7 else factor + 1
    remainder = 11 - (acc % 11)
    expected = "0" if remainder == 11 else "K" if remainder == 10 else str(remainder)
    return verifier.upper() == expected


def _redact_url_match(match: re.Match[str], counts: Counter[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in ".,);]":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    try:
        parts = urlsplit(raw)
    except ValueError:
        return match.group(0)

    changed = False
    netloc = parts.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED:URL_CREDENTIAL]@{hostport}"
        counts["URL_CREDENTIAL"] += 1
        changed = True

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        query_changed = False
        for key, value in pairs:
            if key.lower() in _SENSITIVE_QUERY_KEYS and value:
                new_pairs.append((key, "[REDACTED:URL_PARAM]"))
                counts["URL_PARAM"] += 1
                query_changed = True
            else:
                new_pairs.append((key, value))
        if query_changed:
            query = urlencode(new_pairs, safe="[]:")
            changed = True

    if not changed:
        return match.group(0)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)) + trailing


def redact_text(text: str) -> RedactionResult:
    """Deterministically redact PII and secrets while preserving technical security terms."""
    if not text:
        return RedactionResult(text=text, counts={})

    counts: Counter[str] = Counter()
    current = text

    def _sub_pem(_: re.Match[str]) -> str:
        counts["PRIVATE_KEY"] += 1
        return "[REDACTED:PRIVATE_KEY]"

    current = _PEM_PRIVATE_KEY_RE.sub(_sub_pem, current)

    def _sub_header(match: re.Match[str]) -> str:
        counts["HEADER_SECRET"] += 1
        return f"{match.group(1)}[REDACTED:HEADER_SECRET]"

    current = _SENSITIVE_HEADER_RE.sub(_sub_header, current)

    def _sub_jwt(_: re.Match[str]) -> str:
        counts["JWT"] += 1
        return "[REDACTED:JWT]"

    current = _JWT_RE.sub(_sub_jwt, current)

    def _sub_bearer(match: re.Match[str]) -> str:
        value = match.group(2)
        if value.startswith("[REDACTED:"):
            return match.group(0)
        counts["BEARER_TOKEN"] += 1
        return f"{match.group(1)}[REDACTED:BEARER_TOKEN]"

    current = _BEARER_RE.sub(_sub_bearer, current)

    def _sub_api_key(_: re.Match[str]) -> str:
        counts["API_KEY"] += 1
        return "[REDACTED:API_KEY]"

    current = _API_KEY_RE.sub(_sub_api_key, current)

    current = _URL_RE.sub(lambda m: _redact_url_match(m, counts), current)

    def _sub_json_secret(match: re.Match[str]) -> str:
        value = match.group(2)
        if value.startswith("[REDACTED:"):
            return match.group(0)
        counts["JSON_SECRET"] += 1
        return f"{match.group(1)}[REDACTED:JSON_SECRET]{match.group(3)}"

    current = _JSON_SECRET_RE.sub(_sub_json_secret, current)

    def _sub_email(_: re.Match[str]) -> str:
        counts["EMAIL"] += 1
        return "[REDACTED:EMAIL]"

    current = _EMAIL_RE.sub(_sub_email, current)

    def _sub_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _luhn_valid(digits):
            counts["PAYMENT_CARD"] += 1
            return "[REDACTED:PAYMENT_CARD]"
        return raw

    current = _CARD_RE.sub(_sub_card, current)

    def _sub_rut(match: re.Match[str]) -> str:
        if _rut_valid(match.group(1), match.group(2)):
            counts["CHILEAN_RUT"] += 1
            return "[REDACTED:CHILEAN_RUT]"
        return match.group(0)

    current = _RUT_RE.sub(_sub_rut, current)

    def _sub_private_ipv6(match: re.Match[str]) -> str:
        raw = match.group(0)
        candidate = raw.split("%", 1)[0]
        try:
            addr = ipaddress.IPv6Address(candidate)
        except ValueError:
            return raw
        mapped = addr.ipv4_mapped
        is_sensitive = (
            (mapped is not None and (mapped.is_private or mapped.is_loopback or mapped.is_link_local))
            or addr.is_loopback
            or addr.is_link_local
            or addr in _IPV6_ULA
        )
        if is_sensitive:
            counts["PRIVATE_IP"] += 1
            return "[REDACTED:PRIVATE_IP]"
        return raw

    current = _IPV6_RE.sub(_sub_private_ipv6, current)

    def _sub_private_ip(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return raw
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            counts["PRIVATE_IP"] += 1
            return "[REDACTED:PRIVATE_IP]"
        return raw

    current = _IPV4_RE.sub(_sub_private_ip, current)

    return RedactionResult(text=current, counts=dict(sorted(counts.items())))


def redact_finding(finding: dict) -> tuple[dict, dict[str, int]]:
    """Return a minimized, redacted finding dictionary without raw payloads."""
    counts: Counter[str] = Counter()
    cleaned: dict = {}

    ftype = redact_text(str(finding.get("type", "info")))
    counts.update(ftype.counts)
    cleaned["type"] = ftype.text

    detail = redact_text(str(finding.get("detail", "")))
    counts.update(detail.counts)
    cleaned["detail"] = detail.text

    if finding.get("url"):
        redacted_url = redact_text(str(finding["url"]))
        counts.update(redacted_url.counts)
        cleaned["url"] = redacted_url.text

    extra = finding.get("extra")
    if isinstance(extra, dict) and extra.get("missing_security_headers"):
        headers = []
        for header in extra["missing_security_headers"]:
            res = redact_text(str(header))
            counts.update(res.counts)
            headers.append(res.text)
        cleaned["extra"] = {"missing_security_headers": headers}

    return cleaned, dict(sorted(counts.items()))


def redact_summary_payload(data: dict) -> tuple[dict, dict[str, int]]:
    """Sanitize a summary payload prior to external LLM egress (strips raw payloads)."""
    counts: Counter[str] = Counter()
    sanitized: dict = {}

    if data.get("url"):
        url_res = redact_text(str(data["url"]))
        counts.update(url_res.counts)
        sanitized["url"] = url_res.text

    findings_out = []
    for item in data.get("findings", []):
        if isinstance(item, dict):
            cleaned, item_counts = redact_finding(item)
            counts.update(item_counts)
            findings_out.append(cleaned)
    sanitized["findings"] = findings_out

    return sanitized, dict(sorted(counts.items()))
