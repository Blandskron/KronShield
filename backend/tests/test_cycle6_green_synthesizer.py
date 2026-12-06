"""Cycle 6 tests: GREEN Team defensive artifact synthesizer, offline validators, and migration 0029 (EVO-C6-01/02)."""

from pathlib import Path

import pytest

from adapters.api.contract import SCHEMA_REVISION
from application.green_synthesizer import (
    DefensiveArtifactRequest,
    synthesize_defensive_artifact,
)
from application.green_validators import (
    validate_hardening_policy,
    validate_nginx_config,
    validate_sigma_rule,
    validate_waf_secrule,
)


@pytest.mark.parametrize("kind", ["sigma_rule", "waf_secrule", "nginx_config", "hardening_policy"])
def test_synthesizer_produces_validated_draft_artifacts_with_d3fend(kind):
    req = DefensiveArtifactRequest(
        artifact_kind=kind,
        title=f"Defensa offline {kind}",
        finding_type="xss",
        evidence_digests=["a" * 64],
        indicator="<script>",
        baseline_sample="GET /health HTTP/1.1",
        attack_sample="GET /search?q=<script>alert(1)</script> HTTP/1.1",
        rule_id=900201,
    )
    draft = synthesize_defensive_artifact(req)
    assert draft.status == "draft"
    assert draft.schema_version == "defensive-artifacts-v1"
    assert draft.validation_report.valid is True
    assert draft.validation_report.synthetic_test_passed is True
    assert len(draft.content_sha256) == 64
    assert len(draft.mitre_d3fend_ids) >= 1
    assert len(draft.limitations) >= 1


def test_waf_validator_rejects_redos_public_id_and_false_positives():
    # ReDoS nested quantifier
    redos = validate_waf_secrule('SecRule ARGS "@rx (a+)+$" "id:900100,phase:2,deny"')
    assert not redos.valid
    assert "waf_redos_or_overly_broad_regex" in redos.errors

    # Rule ID outside private range 900000-999999
    bad_id = validate_waf_secrule('SecRule ARGS "@rx script" "id:100,phase:2,deny"')
    assert not bad_id.valid
    assert "waf_rule_id_outside_private_range" in bad_id.errors

    # False positive on baseline sample
    fp = validate_waf_secrule(
        'SecRule ARGS "@rx health" "id:900101,phase:2,deny"',
        synthetic_pairs=[("GET /health", "GET /attack?x=1")],
    )
    assert not fp.valid
    assert "waf_false_positive_on_baseline:0" in fp.errors
    assert "waf_missed_attack_sample:0" in fp.errors


def test_nginx_validator_rejects_insecure_directives():
    bad = (
        "server {\n"
        "  autoindex on;\n"
        "  server_tokens on;\n"
        "  ssl_protocols TLSv1.1 TLSv1.2;\n"
        "  add_header X-Frame-Options \"DENY\";\n"
        "  add_header Content-Security-Policy \"default-src 'unsafe-eval'\" always;\n"
        "}\n"
    )
    report = validate_nginx_config(bad)
    assert not report.valid
    assert "nginx_unsafe_autoindex_on" in report.errors
    assert "nginx_unsafe_server_tokens_on" in report.errors
    assert "nginx_unsafe_legacy_tls" in report.errors
    assert "nginx_unsafe_csp_unsafe_eval" in report.errors
    assert "nginx_add_header_missing_always" in report.errors


def test_sigma_and_hardening_validators_reject_incomplete_specs():
    bad_sigma = validate_sigma_rule("title: Incomplete\nlevel: bogus\n")
    assert not bad_sigma.valid
    assert "sigma_missing_detection_condition" in bad_sigma.errors
    assert "sigma_invalid_level" in bad_sigma.errors

    bad_hardening = validate_hardening_policy("title: Only title\n")
    assert not bad_hardening.valid
    assert "hardening_missing_field:rollback_plan" in bad_hardening.errors


def test_migration_0029_defensive_artifacts_and_pii_catalog_alignment():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0029_defensive_artifacts.py").read_text(encoding="utf-8")
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")

    assert SCHEMA_REVISION == "0029_defensive_artifacts"
    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    assert "defensive_artifact:" in catalog
    assert "FORCE ROW LEVEL SECURITY" in mig
    assert "status = 'draft'" in mig
