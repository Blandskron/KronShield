"""Positive and negative fixture tests for Phase D offline capabilities (D01-D02, D07-D13)."""

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import ValidationError
import pytest

from kronshield.application.sarif import SarifLocation, SarifProjection, SarifProvenance
from kronshield.application.team_capabilities import (
    CapturePair,
    GoldRiskInput,
    LearningCaseInput,
    RemediationPair,
    ReviewedRiskItem,
    TabletopScenario,
    TabletopState,
    TabletopTransition,
    YELLOW_MAPPING_VERSION,
    aggregate_gold_risk_brief,
    build_orange_learning_card,
    build_white_scope_minutes,
    compare_green_remediation,
    evaluate_red_capture,
    evaluate_yellow_sarif,
    run_black_tabletop,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
NOW = datetime(2026, 11, 29, 18, 0, tzinfo=timezone.utc)


def test_d01_d02_red_team_capture_pair_preserves_uncertainty_and_rejects_foreign_asset():
    target_id = uuid4()
    # Pre-existing SQLi signature in baseline keeps low confidence observation
    pair_baseline = CapturePair(
        target_id=target_id,
        check="sqli",
        captured_at=NOW,
        response_body="ERROR: syntax error at or near 'SELECT'",
        baseline_body="ERROR: syntax error at or near 'SELECT'",
    )
    obs = evaluate_red_capture(pair_baseline, expected_target_id=target_id, source_digest=DIGEST_A)
    assert obs.status == "observed"
    assert obs.confidence == "low"
    assert obs.baseline_present is True
    assert obs.citations == (DIGEST_A,)

    # Missing response stays inconclusive
    pair_missing = CapturePair(
        target_id=target_id,
        check="sqli",
        captured_at=NOW,
        response_body=None,
        baseline_body="ok",
    )
    inconclusive = evaluate_red_capture(pair_missing, expected_target_id=target_id, source_digest=DIGEST_A)
    assert inconclusive.status == "inconclusive"

    # Foreign target rejected
    with pytest.raises(ValueError, match="authorized asset"):
        evaluate_red_capture(pair_baseline, expected_target_id=uuid4(), source_digest=DIGEST_A)

    # XSS without marker rejected
    with pytest.raises(ValidationError):
        CapturePair(target_id=target_id, check="xss", captured_at=NOW, response_body="<p>hi</p>")


def test_d07_yellow_team_maps_asvs_ssdf_and_declares_unmapped_rules():
    target_id = uuid4()
    projection = SarifProjection(
        target_id=target_id,
        provenance=SarifProvenance(
            producer="semgrep",
            producer_version="1.90.0",
            repository_uri="https://github.com/Blandskron/KronShield",
            revision_id="a" * 40,
        ),
        locations=(
            SarifLocation(rule_id="python.lang.security.audit.sqli", path="infra/query.py", start_line=42, end_line=42),
            SarifLocation(rule_id="custom.unknown.rule", path="app/main.py", start_line=10, end_line=10),
        ),
    )
    draft = evaluate_yellow_sarif(projection, source_digest=DIGEST_A)
    assert draft.mapping_version == YELLOW_MAPPING_VERSION
    assert draft.items[0].mapping_status == "mapped"
    assert draft.items[0].asvs_id.startswith("ASVS-5.0-")
    assert draft.items[0].ssdf_id.startswith("SSDF-")
    assert draft.items[1].mapping_status == "unmapped"
    assert "Sin fragmento" in draft.items[1].limitation


def test_d08_orange_team_requires_reuse_permission_and_deidentifies_summary():
    blocked = LearningCaseInput(
        case_id=uuid4(),
        source_team="yellow",
        reuse_permitted=False,
        audience="Backend devs",
        learning_objective="Evitar SQLi",
        control_id="asvs-v5-sqli",
        summary="Hallazgo en cliente",
        evidence_digest=DIGEST_A,
    )
    with pytest.raises(ValueError, match="reuse_permission_required"):
        build_orange_learning_card(blocked)

    allowed = LearningCaseInput(
        case_id=uuid4(),
        source_team="red",
        reuse_permitted=True,
        audience="Equipo web",
        learning_objective="Validar entradas",
        control_id="asvs-v5-xss",
        summary="Reflejo observado para cliente alice@example.invalid en 10.0.0.5",
        evidence_digest=DIGEST_A,
    )
    card = build_orange_learning_card(allowed)
    assert "alice@example.invalid" not in card.deidentified_summary
    assert "10.0.0.5" not in card.deidentified_summary
    assert "[REDACTED:EMAIL]" in card.deidentified_summary
    assert len(card.rubric_criteria) == 3


def test_d09_green_team_compares_improved_persists_and_incomparable():
    target_a, target_b = uuid4(), uuid4()
    improved = compare_green_remediation(RemediationPair(
        control_id="xss-output-encoding", owner="team-web",
        before_target_id=target_a, after_target_id=target_a,
        before_analyzer="kronshield.core.xss", after_analyzer="kronshield.core.xss",
        before_status="observed", after_status="missing",
        before_digest=DIGEST_A, after_digest=DIGEST_B, human_reviewed=False,
    ))
    assert improved.outcome == "improved"
    assert improved.review_state == "pending_human_review"

    persists = compare_green_remediation(RemediationPair(
        control_id="xss-output-encoding", owner="team-web",
        before_target_id=target_a, after_target_id=target_a,
        before_analyzer="kronshield.core.xss", after_analyzer="kronshield.core.xss",
        before_status="observed", after_status="observed",
        before_digest=DIGEST_A, after_digest=DIGEST_B, human_reviewed=True,
    ))
    assert persists.outcome == "persists"
    assert persists.review_state == "approved"

    incomparable = compare_green_remediation(RemediationPair(
        control_id="xss-output-encoding", owner="team-web",
        before_target_id=target_a, after_target_id=target_b,
        before_analyzer="kronshield.core.xss", after_analyzer="kronshield.core.xss",
        before_status="observed", after_status="missing",
        before_digest=DIGEST_A, after_digest=DIGEST_B,
    ))
    assert incomparable.outcome == "inconclusive"


def test_d10_white_team_scope_minutes_handles_reviewed_and_blocked_plans():
    plan_id, target_id = uuid4(), uuid4()
    reviewed = build_white_scope_minutes({
        "id": str(plan_id),
        "hash": DIGEST_A,
        "status": "reviewed",
        "denials": [],
        "authorization": {
            "document_digest": DIGEST_B,
            "valid_from": "2026-11-01T00:00:00Z",
            "valid_until": "2026-12-01T00:00:00Z",
        },
        "targets": [{"id": str(target_id), "reason": "allowed"}],
    })
    assert reviewed.admissible_for_analysis is True
    assert reviewed.allowed_targets == (str(target_id),)

    blocked = build_white_scope_minutes({
        "id": str(plan_id),
        "hash": DIGEST_A,
        "status": "blocked",
        "denials": ["organization_stopped"],
        "authorization": {
            "document_digest": DIGEST_B,
            "valid_from": "2026-11-01T00:00:00Z",
            "valid_until": "2026-12-01T00:00:00Z",
        },
        "targets": [{"id": str(target_id), "reason": "organization_stopped"}],
    })
    assert blocked.admissible_for_analysis is False
    assert blocked.denials == ("organization_stopped",)


def test_d11_d12_black_team_tabletop_validates_graph_and_separates_simulated_vs_measured():
    target_id = uuid4()
    scenario = TabletopScenario(
        scenario_id=uuid4(),
        target_id=target_id,
        owner="sre-lead",
        declared_dependencies=("postgres", "backup-key"),
        rto_minutes=60,
        initial_state="db-down",
        states=(
            TabletopState(
                id="db-down",
                transitions=(
                    TabletopTransition(
                        action="restore-from-dump",
                        next_state="recovered",
                        simulated_minutes=45,
                        dependency="postgres",
                    ),
                ),
            ),
            TabletopState(id="recovered", terminal=True),
        ),
        decisions=("restore-from-dump",),
        measured_recovery_minutes=75,
    )
    record = run_black_tabletop(scenario)
    assert record.completed is True
    assert record.simulated_minutes == 45
    assert record.measured_recovery_minutes == 75
    assert record.rto_met_simulated is True
    assert record.rto_met_measured is False
    assert len(record.gaps) == 1

    # Undeclared dependency rejected
    with pytest.raises(ValidationError, match="Undeclared dependency"):
        TabletopScenario(
            scenario_id=uuid4(),
            target_id=target_id,
            owner="sre-lead",
            declared_dependencies=("postgres",),
            rto_minutes=60,
            initial_state="start",
            states=(
                TabletopState(
                    id="start",
                    transitions=(TabletopTransition(action="go", next_state="end", simulated_minutes=5, dependency="redis"),),
                ),
                TabletopState(id="end", terminal=True),
            ),
            decisions=("go",),
        )


def test_d13_gold_team_deduplicates_excludes_drafts_and_tracks_pending_criticality():
    asset = uuid4()
    reviewed_high = ReviewedRiskItem(
        item_id="r-1", asset_id=asset, control_id="ctrl-auth", csf_function="PR",
        reviewed=True, criticality="high", owner="sec-lead", evidence_digest=DIGEST_A,
    )
    reviewed_pending = ReviewedRiskItem(
        item_id="r-2", asset_id=asset, control_id="ctrl-log", csf_function="DE",
        reviewed=True, criticality="pending", owner="ops-lead", evidence_digest=DIGEST_B,
    )
    draft_item = ReviewedRiskItem(
        item_id="r-3", asset_id=asset, control_id="ctrl-bak", csf_function="RC",
        reviewed=False, criticality="high", owner="ops-lead", evidence_digest=DIGEST_B,
    )
    brief = aggregate_gold_risk_brief(GoldRiskInput(
        cutoff_date=NOW,
        items=(reviewed_high, reviewed_high, reviewed_pending, draft_item),
    ))
    assert brief.reviewed_total == 2
    assert brief.excluded_drafts == 1
    assert brief.pending_criticality_count == 1
    assert brief.by_csf_function == {"DE": 1, "PR": 1}
    assert brief.by_criticality == {"high": 1, "medium": 0, "low": 0, "pending": 1}
