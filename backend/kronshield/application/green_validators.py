"""Offline syntactic, semantic, and security validators for GREEN defensive artifacts (EVO-C6-01)."""

import re
import yaml
from pydantic import BaseModel, ConfigDict, Field


class ValidationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    syntax_ok: bool
    semantic_ok: bool
    synthetic_test_passed: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


_SECRULE_ID_RE = re.compile(r"\bid:(\d+)\b")
_SECRULE_PHASE_RE = re.compile(r"\bphase:([1-5])\b")
_SECRULE_ACTION_RE = re.compile(r"\b(?:deny|block|log|pass)\b")
_SECRULE_RX_RE = re.compile(r'"@rx\s+([^"]+)"')
_REDOS_PATTERNS = (
    re.compile(r"\([^)]*[+*][^)]*\)[+*]"),
    re.compile(r"\(\.\*[^)]*\)\{\d+,\}"),
    re.compile(r"^\.\*$"),
)


def validate_sigma_rule(
    yaml_text: str,
    *,
    synthetic_events: list[dict] | None = None,
) -> ValidationReport:
    """Validate a Sigma Specification 2.0 rule offline and optionally test against synthetic events."""
    errors: list[str] = []
    warnings: list[str] = []
    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError:
        return ValidationReport(
            valid=False, syntax_ok=False, semantic_ok=False, synthetic_test_passed=False,
            errors=["sigma_invalid_yaml"],
        )
    if not isinstance(doc, dict):
        return ValidationReport(
            valid=False, syntax_ok=False, semantic_ok=False, synthetic_test_passed=False,
            errors=["sigma_root_must_be_mapping"],
        )

    for required in ("title", "id", "status", "description", "logsource", "detection", "level"):
        if not doc.get(required):
            errors.append(f"sigma_missing_field:{required}")

    detection = doc.get("detection")
    condition = detection.get("condition") if isinstance(detection, dict) else None
    if not isinstance(detection, dict) or not isinstance(condition, str) or not condition.strip():
        errors.append("sigma_missing_detection_condition")
    else:
        selection_keys = [k for k in detection if k != "condition"]
        if not selection_keys:
            errors.append("sigma_missing_selection_block")

    if doc.get("level") not in {"informational", "low", "medium", "high", "critical"}:
        errors.append("sigma_invalid_level")
    if not doc.get("falsepositives"):
        warnings.append("sigma_missing_falsepositives")

    syntax_ok = not any(e.startswith("sigma_invalid_yaml") or e.startswith("sigma_root") for e in errors)
    semantic_ok = len(errors) == 0

    synthetic_ok = True
    if semantic_ok and synthetic_events:
        # Evaluate simple substring/equality selection against synthetic events
        selection = next((v for k, v in detection.items() if k != "condition" and isinstance(v, dict)), {})
        for idx, evt in enumerate(synthetic_events):
            payload = evt.get("payload", {})
            expect_match = bool(evt.get("expect_match", False))
            matched = True
            for key, expected in selection.items():
                field_name = key.split("|", 1)[0]
                modifier = key.split("|", 1)[1] if "|" in key else ""
                actual = str(payload.get(field_name, ""))
                terms = expected if isinstance(expected, list) else [expected]
                if "contains" in modifier:
                    if not any(str(t).lower() in actual.lower() for t in terms):
                        matched = False
                        break
                else:
                    if actual not in {str(t) for t in terms}:
                        matched = False
                        break
            if matched != expect_match:
                synthetic_ok = False
                errors.append(f"sigma_synthetic_mismatch:{idx}")

    return ValidationReport(
        valid=syntax_ok and semantic_ok and synthetic_ok,
        syntax_ok=syntax_ok,
        semantic_ok=semantic_ok,
        synthetic_test_passed=synthetic_ok,
        errors=errors,
        warnings=warnings,
    )


def validate_waf_secrule(
    rule_text: str,
    *,
    synthetic_pairs: list[tuple[str, str]] | None = None,
) -> ValidationReport:
    """Validate ModSecurity/OWASP CRS SecRule syntax, private ID range, anti-ReDoS, and synthetic CapturePairs."""
    errors: list[str] = []
    warnings: list[str] = []
    stripped = rule_text.strip()
    if not stripped.startswith("SecRule "):
        return ValidationReport(
            valid=False, syntax_ok=False, semantic_ok=False, synthetic_test_passed=False,
            errors=["waf_must_start_with_secrule"],
        )

    id_match = _SECRULE_ID_RE.search(stripped)
    if not id_match:
        errors.append("waf_missing_rule_id")
    else:
        rule_id = int(id_match.group(1))
        if not (900000 <= rule_id <= 999999):
            errors.append("waf_rule_id_outside_private_range")

    if not _SECRULE_PHASE_RE.search(stripped):
        errors.append("waf_missing_valid_phase")
    if not _SECRULE_ACTION_RE.search(stripped):
        errors.append("waf_missing_valid_action")

    rx_match = _SECRULE_RX_RE.search(stripped)
    compiled = None
    if rx_match:
        pattern = rx_match.group(1)
        if any(p.search(pattern) for p in _REDOS_PATTERNS):
            errors.append("waf_redos_or_overly_broad_regex")
        else:
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error:
                errors.append("waf_invalid_regex")

    syntax_ok = "waf_invalid_regex" not in errors
    semantic_ok = len(errors) == 0

    synthetic_ok = True
    if semantic_ok and synthetic_pairs and compiled is not None:
        for idx, (baseline, attack) in enumerate(synthetic_pairs):
            if compiled.search(baseline):
                synthetic_ok = False
                errors.append(f"waf_false_positive_on_baseline:{idx}")
            if not compiled.search(attack):
                synthetic_ok = False
                errors.append(f"waf_missed_attack_sample:{idx}")

    return ValidationReport(
        valid=syntax_ok and semantic_ok and synthetic_ok,
        syntax_ok=syntax_ok,
        semantic_ok=semantic_ok,
        synthetic_test_passed=synthetic_ok,
        errors=errors,
        warnings=warnings,
    )


def validate_nginx_config(config_text: str) -> ValidationReport:
    """Validate Nginx defensive snippet syntax balance and block insecure directives."""
    errors: list[str] = []
    warnings: list[str] = []
    depth = 0
    for ch in config_text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append("nginx_unbalanced_braces")
                break
    if depth != 0:
        errors.append("nginx_unbalanced_braces")

    lower = config_text.lower()
    if re.search(r"\bautoindex\s+on\s*;", lower):
        errors.append("nginx_unsafe_autoindex_on")
    if re.search(r"\bserver_tokens\s+on\s*;", lower):
        errors.append("nginx_unsafe_server_tokens_on")
    if re.search(r"\bssl_protocols\b[^;]*(?:sslv2|sslv3|tlsv1(?:\.1)?\b)", lower):
        errors.append("nginx_unsafe_legacy_tls")
    if re.search(r"content-security-policy[^;]*unsafe-eval", lower):
        errors.append("nginx_unsafe_csp_unsafe_eval")

    for line in config_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.lower().startswith("add_header ") and " always;" not in s.lower():
            errors.append("nginx_add_header_missing_always")

    syntax_ok = "nginx_unbalanced_braces" not in errors
    semantic_ok = len(errors) == 0
    return ValidationReport(
        valid=syntax_ok and semantic_ok,
        syntax_ok=syntax_ok,
        semantic_ok=semantic_ok,
        synthetic_test_passed=semantic_ok,
        errors=errors,
        warnings=warnings,
    )


def validate_hardening_policy(policy_text: str) -> ValidationReport:
    """Validate structured hardening recommendation YAML/JSON with MITRE D3FEND and rollback plan."""
    errors: list[str] = []
    try:
        doc = yaml.safe_load(policy_text)
    except yaml.YAMLError:
        return ValidationReport(
            valid=False, syntax_ok=False, semantic_ok=False, synthetic_test_passed=False,
            errors=["hardening_invalid_yaml"],
        )
    if not isinstance(doc, dict):
        return ValidationReport(
            valid=False, syntax_ok=False, semantic_ok=False, synthetic_test_passed=False,
            errors=["hardening_root_must_be_mapping"],
        )
    for field in ("title", "control_id", "mitre_d3fend_ids", "rollback_plan", "limitations"):
        if not doc.get(field):
            errors.append(f"hardening_missing_field:{field}")
    valid = len(errors) == 0
    return ValidationReport(
        valid=valid, syntax_ok=True, semantic_ok=valid, synthetic_test_passed=valid, errors=errors
    )
