from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network

import pytest

from kronshield.application.policy import ScopeReason, evaluate_scope
from kronshield.application.scope_review import REVIEW_OPERATION, canonical_json, fingerprint, review
from kronshield.domain.authorization import Attribution, Authorization, AuthorizationStatus, RuleEffect, ScopeRule, ScopeTarget
from kronshield.domain.targets import canonical_host, canonical_http_target


START = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
END = START + timedelta(hours=1)
ORGANIZATION_ID = "org-test-001"
PROJECT_ID = "proj-test-001"
TARGET = ScopeTarget("api.example.com", "lab", Attribution.FIRST_PARTY)
ALLOW = ScopeRule("allow-api", RuleEffect.ALLOW, TARGET.host)


def make_authorization(**changes):
    authorization = Authorization(
        id="OA-TEST-2026-001",
        revision=1,
        organization_id=ORGANIZATION_ID,
        project_id=PROJECT_ID,
        delegator_id="asset-owner-test",
        document_reference="document-test-001",
        document_sha256="d" * 64,
        status=AuthorizationStatus.APPROVED,
        valid_from=START,
        valid_until=END,
        environment="lab",
        techniques=frozenset({REVIEW_OPERATION, "http-baseline"}),
        rules=(ALLOW,),
        verified_by="reviewer-test",
    )
    return replace(authorization, **changes)


def check(authorization, target=TARGET, *, at=START, **context):
    request = {
        "organization_id": ORGANIZATION_ID,
        "project_id": PROJECT_ID,
        "technique": REVIEW_OPERATION,
    }
    return evaluate_scope(authorization, target, clock=lambda: at, **(request | context))


def test_canonical_host_normalizes_case_and_fqdn_trailing_dot():
    assert canonical_host("API.EXAMPLE.COM.") == "api.example.com"
    assert canonical_host("api.example.com") == "api.example.com"


@pytest.mark.parametrize(
    "host",
    [
        "admin@example.com",
        "example.com?next=/",
        "example.com#fragment",
        r"example.com\evil.example",
        "example.com\x00",
        "example.com\r\n",
        "example.com\n",
        "example.com ",
        "example.com:8443",
    ],
)
def test_canonical_host_rejects_userinfo_query_fragment_backslash_controls_and_ports(host):
    with pytest.raises(ValueError):
        canonical_host(host)


@pytest.mark.parametrize(
    "url",
    [
        "https://admin@example.com/",
        "https://example.com?next=/",
        "https://example.com#fragment",
        r"https://example.com\evil.example/",
        "https://example.com\x00/",
        "https://example.com\r\n/",
    ],
)
def test_canonical_http_target_rejects_userinfo_query_fragment_backslash_and_controls(url):
    with pytest.raises(ValueError):
        canonical_http_target(url, environment="lab", attribution=Attribution.FIRST_PARTY)


def test_nonstandard_port_is_explicit_and_not_silently_rewritten():
    target = canonical_http_target(
        "https://API.EXAMPLE.COM.:8443/v1",
        environment="lab",
        attribution=Attribution.FIRST_PARTY,
    )

    assert target.host == "api.example.com"
    assert target.port == 8443
    assert target.scheme == "https"
    assert target.path == ("v1",)
    assert check(make_authorization(rules=(replace(ALLOW, ports={443}),)), target).reason is ScopeReason.NO_ALLOW_RULE


def test_deny_precedes_allow_for_nested_subdomains():
    allow = ScopeRule("allow-example", RuleEffect.ALLOW, "example.com", subdomains=True)
    deny = ScopeRule("deny-staging", RuleEffect.DENY, "staging.example.com", subdomains=True)
    authorization = make_authorization(rules=(allow, deny))
    target = replace(TARGET, host="dev.api.example.com")

    assert check(authorization, target).allowed
    decision = check(authorization, replace(target, host="dev.staging.example.com"))

    assert decision.reason is ScopeReason.EXCLUDED
    assert decision.rule_id == deny.id


@pytest.mark.parametrize(
    "host",
    ["dev.api.example.com", "staging.example.com", "api.example.com.staging.example"],
)
def test_nested_subdomain_exclusions_do_not_escape_exact_suffix(host):
    allow = ScopeRule("allow-example", RuleEffect.ALLOW, "example.com", subdomains=True)
    deny = ScopeRule("deny-api", RuleEffect.DENY, "api.example.com", subdomains=True)
    authorization = make_authorization(rules=(allow, deny))
    decision = check(authorization, replace(TARGET, host=host))

    if host == "dev.api.example.com":
        assert decision.reason is ScopeReason.EXCLUDED
    else:
        assert decision.reason is not ScopeReason.EXCLUDED


def test_deny_precedes_allow_on_overlapping_cidrs_and_specific_ip():
    allow = ScopeRule("allow-range", RuleEffect.ALLOW, ip_network("198.51.100.0/24"))
    deny = ScopeRule("deny-specific", RuleEffect.DENY, ip_network("198.51.100.128/25"))
    authorization = make_authorization(rules=(allow, deny))
    target = replace(TARGET, host=ip_address("198.51.100.129"), port=443)

    inside = check(authorization, target)
    outside = check(authorization, replace(target, host=ip_address("198.51.100.10")))

    assert inside.reason is ScopeReason.EXCLUDED
    assert inside.rule_id == deny.id
    assert outside.allowed


def test_valid_from_is_inclusive_and_one_second_early_is_not_valid():
    authorization = make_authorization(valid_from=START + timedelta(seconds=1))

    assert check(authorization, at=START + timedelta(seconds=1)).allowed
    assert check(authorization, at=START).reason is ScopeReason.NOT_YET_VALID


def test_valid_until_is_exclusive_and_one_second_past_is_expired():
    authorization = make_authorization(valid_until=END - timedelta(seconds=1))

    assert check(authorization, at=END - timedelta(seconds=2)).allowed
    assert check(authorization, at=END - timedelta(seconds=1)).reason is ScopeReason.EXPIRED
    assert check(make_authorization(), at=END + timedelta(seconds=1)).reason is ScopeReason.EXPIRED


@pytest.mark.parametrize(
    "status,reason",
    [
        (AuthorizationStatus.DRAFT, ScopeReason.NOT_APPROVED),
        (AuthorizationStatus.REVOKED, ScopeReason.REVOKED),
    ],
)
def test_draft_and_revoked_are_denied(status, reason):
    assert check(make_authorization(status=status)).reason is reason


def test_project_organization_and_environment_mismatches_are_denied():
    authorization = make_authorization()

    assert check(authorization, organization_id="org-other").reason is ScopeReason.PROJECT_MISMATCH
    assert check(authorization, project_id="proj-other").reason is ScopeReason.PROJECT_MISMATCH
    assert check(authorization, replace(TARGET, environment="prod")).reason is ScopeReason.ENVIRONMENT_MISMATCH


def test_unknown_attribution_is_denied():
    target = replace(TARGET, attribution=Attribution.UNKNOWN)

    assert check(make_authorization(), target).reason is ScopeReason.UNKNOWN_ATTRIBUTION


def test_third_party_requires_explicit_matching_identity():
    target = replace(TARGET, attribution=Attribution.THIRD_PARTY, third_party_id="partner-test")
    general_allow = make_authorization(rules=(ALLOW,))

    assert check(general_allow, target).reason is ScopeReason.THIRD_PARTY_NOT_ALLOWED

    matching_allow = replace(ALLOW, attribution=Attribution.THIRD_PARTY, third_party_id="partner-test")
    assert check(make_authorization(rules=(matching_allow,)), target).allowed

    mismatched_allow = replace(ALLOW, attribution=Attribution.THIRD_PARTY, third_party_id="partner-other")
    assert check(make_authorization(rules=(mismatched_allow,)), target).reason is ScopeReason.THIRD_PARTY_NOT_ALLOWED


def review_record():
    return {
        "revision": 1,
        "delegator_id": "asset-owner-test",
        "document_evidence_id": "document-test-001",
        "document_reference": "document-test-001",
        "document_digest": "d" * 64,
        "status": "approved",
        "valid_from": START,
        "valid_until": END,
        "environment": "lab",
        "scope_rules": [
            {
                "kind": "application",
                "destination": "api.example.com",
                "effect": "allow",
                "scheme": None,
                "ports": [],
            }
        ],
        "limits": {},
        "verifier_id": "reviewer-test",
    }


def review_target():
    return {
        "version": 1,
        "id": "11111111-1111-4111-8111-111111111111",
        "canonical_address": "api.example.com",
        "environment": "lab",
        "attribution": "first_party",
        "third_party_id": None,
    }


def run_review(
    *,
    project_state=None,
    record_changes=None,
    latest_revision=1,
):
    record = review_record()
    record.update(record_changes or {})
    return review(
        organization_id=ORGANIZATION_ID,
        project_id=PROJECT_ID,
        project_state=project_state or {"state": "active", "kill_switch": False, "version": 1},
        selection={"authorization_id": "OA-TEST-2026-001", "assessment_id": "assessment-test-001"},
        record=record,
        latest_revision=latest_revision,
        targets=[review_target()],
        now=START,
    )


def test_scope_review_is_dry_run_execution_disabled_and_deterministic_fingerprint():
    result = run_review()

    assert result["mode"] == "dry-run"
    assert result["execution"] == "disabled"
    assert result["status"] == "reviewed"
    assert result["denials"] == []
    assert result["targets"][0]["reason"] == "allowed"

    value = {"z": 1, "a": {"y": 2, "x": 3}, "items": [{"b": 2, "a": 1}]}
    reordered = {"items": [{"a": 1, "b": 2}], "a": {"x": 3, "y": 2}, "z": 1}
    assert canonical_json(value) == canonical_json(reordered)
    assert fingerprint(value) == fingerprint(reordered)
    assert len(fingerprint(value)) == 64


def test_scope_review_project_archived_is_blocked():
    result = run_review(project_state={"state": "archived", "kill_switch": False, "version": 1})

    assert result["status"] == "blocked"
    assert "project_archived" in result["denials"]
    assert result["execution"] == "disabled"


def test_scope_review_organization_kill_switch_is_blocked():
    result = run_review(project_state={"state": "active", "kill_switch": True, "version": 1})

    assert result["status"] == "blocked"
    assert "organization_kill_switch" in result["denials"]
    assert result["execution"] == "disabled"


def test_scope_review_superseded_authorization_is_blocked():
    result = run_review(latest_revision=2)

    assert result["status"] == "blocked"
    assert "authorization_superseded" in result["denials"]
    assert result["execution"] == "disabled"


def test_scope_review_missing_authorization_document_is_blocked():
    result = run_review(record_changes={"document_evidence_id": None})

    assert result["status"] == "blocked"
    assert "authorization_document_missing" in result["denials"]
    assert result["execution"] == "disabled"
