import subprocess
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from kronshield.application.access import AccessError
from kronshield.application.analyses import AnalysisDraft, CoverageScenario
from kronshield.application.analysis_dispatch import (
    OfflineInput, StepOutput, StepWork, capture_review, check_capability_result,
    code_review, coverage_review, dispatch_step, event_review, learning_brief,
    next_tool, remediation_comparison, risk_summary, tabletop_review,
)
from kronshield.domain.team_modes import TEAM_CATALOG, TeamId, ToolId
from kronshield.reports.report_html import render_analysis_report


def test_frozen_rainbow_only_admits_the_next_step():
    rainbow = TEAM_CATALOG[TeamId.RAINBOW]
    snapshot = {"manifest": rainbow.model_dump(mode="json"), "manifest_digest": rainbow.digest,
                "stage_manifests": {step.id: TEAM_CATALOG[step.team].model_dump(mode="json") for step in rainbow.workflow}}
    assert next_tool(snapshot, set(), "white") == ToolId.SCOPE_RECORD_REVIEW
    assert next_tool(snapshot, {"white"}, "red") == ToolId.CAPTURE_REVIEW
    with pytest.raises(AccessError, match="analysis_transition_invalid"):
        next_tool(snapshot, set(), "red")
    with pytest.raises(AccessError, match="unknown_analysis_step"):
        next_tool(snapshot, set(), "other")
    snapshot["stage_manifests"]["white"]["version"] = 99
    with pytest.raises(AccessError, match="analysis_manifest_changed"):
        next_tool(snapshot, set(), "white")


@pytest.fixture
def inputs():
    target = uuid4()
    return (OfflineInput(
        digest="a" * 64,
        scope={"plan_id": uuid4(), "plan_hash": "e" * 64, "status": "reviewed", "authorization_revision": 1,
               "target_id": target, "target_version": 1, "attribution": "first_party", "outcome": "allowed"},
        source={"id": uuid4(), "target_id": target, "origin": "legacy", "confidence": "unverified", "finding_count": 3},
    ),)


def test_dispatch_passes_only_projected_inputs_and_does_not_use_os_tools(inputs, monkeypatch):
    def deny(*_args, **_kwargs):
        pytest.fail("Offline dispatch must not open a process or filesystem path")

    port = Mock()
    run, reservation = uuid4(), uuid4()
    tool = ToolId.SCOPE_RECORD_REVIEW
    port.start.return_value = StepWork(reservation, tool, inputs)
    handler = Mock(return_value=StepOutput(status="observed", citations=(inputs[0].digest,)))
    with monkeypatch.context() as guarded:
        guarded.setattr(subprocess, "Popen", deny)
        guarded.setattr(Path, "open", deny)
        dispatch_step(port, {tool: handler}, run, "white", "dispatch-test-key")
    handler.assert_called_once_with(StepWork(reservation, tool, inputs))
    port.finish.assert_called_once_with(run, "white", "dispatch-test-key", reservation,
                                        output=StepOutput(status="observed", citations=(inputs[0].digest,)),
                                        failure=None)


@pytest.mark.parametrize("proposed", [
    {"status": "observed", "citations": ("b" * 64,)},
    {"status": "inconclusive", "private_payload": "discard this"},
    StepOutput.model_construct(status="observed", citations=()),
])
def test_dispatch_discards_unattributed_or_untyped_output(inputs, proposed):
    port = Mock()
    run, reservation = uuid4(), uuid4()
    tool = ToolId.SCOPE_RECORD_REVIEW
    port.start.return_value = StepWork(reservation, tool, inputs)
    dispatch_step(port, {tool: lambda _: proposed}, run, "white", "dispatch-test-key")
    port.finish.assert_called_once_with(run, "white", "dispatch-test-key", reservation,
                                        output=None, failure="analysis_output_invalid")


def test_completed_or_processing_receipt_does_not_reinvoke_handler():
    port = Mock()
    tool = ToolId.SCOPE_RECORD_REVIEW
    port.start.return_value = {"state": "processing"}
    handler = Mock()
    assert dispatch_step(port, {tool: handler}, uuid4(), "white", "dispatch-test-key") == {"state": "processing"}
    handler.assert_not_called()
    port.finish.assert_not_called()


def test_event_review_distinguishes_matches_covered_negative_and_missing_source(inputs):
    scope = inputs[0].scope
    event = {"event_id": str(uuid4()), "occurred_at": "2026-01-01T14:10:00Z", "kind": "login-failure"}
    batch = {"target_id": str(scope.target_id), "producer": "identity-audit", "window_start": "2026-01-01T14:00:00Z",
             "window_end": "2026-01-01T15:00:00Z", "events": [event]}
    positive = OfflineInput(digest="b" * 64, scope=scope, source=batch)
    duplicate = OfflineInput(digest="c" * 64, scope=scope, source=batch)
    negative = OfflineInput(digest="d" * 64, scope=scope, source={**batch, "events": [{**event, "kind": "login-success"}]})
    other_producer = OfflineInput(digest="f" * 64, scope=scope, source={**batch, "producer": "other-audit"})
    absent = event_review((*inputs, other_producer))
    assert (absent.status, absent.citations, absent.triage.batches_evaluated) == ("inconclusive", (), 0)
    covered = event_review((negative,))
    assert (covered.status, covered.citations, covered.triage.matching_events) == ("missing", (negative.digest,), 0)
    matched = event_review((duplicate, negative, positive, other_producer))
    assert matched.status == "observed" and matched.citations == (positive.digest, duplicate.digest, negative.digest)
    assert (matched.triage.batches_evaluated, matched.triage.matching_events) == (3, 1)
    with pytest.raises(ValueError, match="Unknown event rule"):
        event_review((positive,), "unsafe-expression")
    with pytest.raises(ValueError):
        AnalysisDraft(permission_id=uuid4(), permission_revision=1, selection_version=1,
                      sources=(positive.digest,), event_rule="unsafe-expression")


def test_coverage_matrix_excludes_gaps_and_unrelated_batches_from_the_denominator(inputs):
    scope = inputs[0].scope

    def batch(digest, start, end, events=(), producer="identity-audit"):
        return OfflineInput(digest=digest * 64, scope=scope, source={
            "target_id": str(scope.target_id), "producer": producer,
            "window_start": f"2026-01-01T14:{start}:00Z", "window_end": f"2026-01-01T14:{end}:00Z", "events": events,
        })

    observations = (
        batch("b", "05", "10", [{"event_id": str(uuid4()), "occurred_at": "2026-01-01T14:05:00Z", "kind": "login-failure"}]),
        batch("c", "20", "25"), batch("d", "25", "30"), batch("e", "42", "46"),
        batch("f", "40", "50", producer="other-audit"),
    )
    scenario = CoverageScenario(scenario_id=uuid4(), target_id=scope.target_id, checks=[
        {"control_id": name, "rule_id": "identity-login-failure-v1",
         "window_start": f"2026-01-01T11:{start}:00-03:00", "window_end": f"2026-01-01T14:{end}:00Z"}
        for name, start, end in (("expected-detection", "00", "10"), ("complete-negative", "20", "30"), ("gap", "40", "50"))
    ])
    result = coverage_review(observations, scenario)
    assert result == coverage_review(tuple(reversed(observations)), scenario)
    assert (result.coverage.detected, result.coverage.evaluated) == (1, 2)
    assert [(row.status, row.citations) for row in result.coverage.rows] == [
        ("detected", ("b" * 64,)), ("not_detected", ("c" * 64, "d" * 64)), ("no_data", ("e" * 64,)),
    ]
    assert coverage_review((observations[-1],), scenario).coverage.evaluated == 0
    complete_negative = coverage_review(observations[1:3], scenario)
    assert (complete_negative.status, complete_negative.coverage.evaluated) == ("missing", 1)
    assert coverage_review(observations, scenario.model_copy(update={"target_id": uuid4()})).coverage.evaluated == 0
    with pytest.raises(ValueError, match="Expected distinct rule and window combinations"):
        CoverageScenario(scenario_id=uuid4(), target_id=scope.target_id,
                         checks=(scenario.checks[0], scenario.checks[0].model_copy(update={"control_id": "duplicate"})))


def test_code_review_maps_sarif_projections_deterministically(inputs):
    scope = inputs[0].scope
    provenance = {
        "repository_uri": "https://git.example/org/app",
        "revision_id": "a" * 40,
        "producer": "semgrep",
        "producer_version": "1.99.0",
    }
    sarif_a = OfflineInput(digest="b" * 64, scope=scope, source={
        "target_id": str(scope.target_id),
        "provenance": provenance,
        "locations": [
            {"rule_id": "python.lang.sqli.raw-query", "path": "app/db.py", "start_line": 42, "end_line": 42},
            {"rule_id": "custom.local.lint", "path": "app/util.py", "start_line": 7, "end_line": 9},
        ],
    })
    sarif_empty = OfflineInput(digest="c" * 64, scope=scope, source={
        "target_id": str(scope.target_id),
        "provenance": provenance,
        "locations": [],
    })

    assert code_review(inputs).status == "inconclusive"
    empty_out = code_review((sarif_empty,))
    assert empty_out.status == "missing"
    assert empty_out.citations == ("c" * 64,)
    assert empty_out.code_review is not None and empty_out.code_review.items == ()

    result = code_review((sarif_empty, sarif_a))
    assert result == code_review((sarif_a, sarif_empty))
    assert result.status == "observed"
    assert result.citations == ("b" * 64, "c" * 64)
    assert result.code_review is not None
    assert [item.mapping_status for item in result.code_review.items] == ["mapped", "unmapped"]
    assert result.code_review.items[0].asvs_id == "ASVS-5.0-V5.3.4"

    check_capability_result(ToolId.CODE_REVIEW, {}, result, (sarif_a, sarif_empty))
    with pytest.raises(ValueError, match="frozen inputs"):
        check_capability_result(ToolId.CODE_REVIEW, {}, empty_out, (sarif_a, sarif_empty))


def test_capture_review_evaluates_xss_and_sqli_offline(inputs):
    scope = inputs[0].scope
    xss_pair = OfflineInput(digest="b" * 64, scope=scope, source={
        "target_id": str(scope.target_id),
        "check": "xss",
        "captured_at": "2026-01-01T14:00:00Z",
        "content_type": "text/html",
        "marker": "probe-marker-77",
        "response_body": "<html><body>probe-marker-77</body></html>",
        "baseline_body": "<html><body>clean</body></html>",
    })
    clean_sqli = OfflineInput(digest="c" * 64, scope=scope, source={
        "target_id": str(scope.target_id),
        "check": "sqli",
        "captured_at": "2026-01-01T14:05:00Z",
        "response_body": "<html>ok</html>",
        "baseline_body": "<html>ok</html>",
    })

    assert capture_review(inputs).status == "inconclusive"
    clean_out = capture_review((clean_sqli,))
    assert clean_out.status == "missing"
    assert clean_out.exposure is not None and clean_out.exposure[0].status == "none"

    observed = capture_review((clean_sqli, xss_pair))
    assert observed == capture_review((xss_pair, clean_sqli))
    assert observed.status == "observed"
    assert observed.citations == ("b" * 64, "c" * 64)
    assert observed.exposure is not None and len(observed.exposure) == 2

    check_capability_result(ToolId.CAPTURE_REVIEW, {}, observed, (xss_pair, clean_sqli))
    with pytest.raises(ValueError, match="frozen inputs"):
        check_capability_result(ToolId.CAPTURE_REVIEW, {}, clean_out, (xss_pair, clean_sqli))


def test_render_analysis_report_includes_code_review_asvs_section(inputs):
    scope = inputs[0].scope
    sarif_input = OfflineInput(digest="b" * 64, scope=scope, source={
        "target_id": str(scope.target_id),
        "provenance": {
            "repository_uri": "https://git.example/org/app",
            "revision_id": "a" * 40,
            "producer": "semgrep",
            "producer_version": "1.99.0",
        },
        "locations": [{"rule_id": "python.lang.sqli.raw-query", "path": "app/db.py", "start_line": 42, "end_line": 42}],
    })
    out = code_review((sarif_input,))
    html = render_analysis_report({
        "analysis_id": str(uuid4()),
        "plan_id": str(scope.plan_id),
        "plan_hash": scope.plan_hash,
        "snapshot_digest": "f" * 64,
        "author_id": str(uuid4()),
        "publisher_id": str(uuid4()),
        "published_at": "2026-01-01T15:00:00Z",
        "mode_id": "yellow",
        "mode_version": 1,
        "selection_version": 1,
        "template_version": "offline-analysis-html-v1",
        "rejected": 0,
        "approved": [{
            "id": "code-review.observation",
            "status": out.status,
            "citations": list(out.citations),
            "observation": None,
            "code_review": out.code_review.model_dump(mode="json"),
            "provenance": {"tool": "code-review", "mode_id": "yellow", "mode_version": 1},
            "reviewer_id": str(uuid4()),
            "reason": "Aprobado por revisión humana",
            "decided_at": "2026-01-01T14:55:00Z",
        }],
    })
    assert "Revisión de código (ASVS / SSDF)" in html
    assert "ASVS-5.0-V5.3.4" in html
    assert "app/db.py:42" in html


def test_remaining_phase_d_dispatch_handlers_orange_green_black_gold(inputs):
    scope = inputs[0].scope
    digest = "b" * 64

    orange_in = OfflineInput(digest=digest, scope=scope, source={
        "case_id": str(uuid4()),
        "source_team": "yellow",
        "reuse_permitted": True,
        "audience": "Equipo backend",
        "learning_objective": "Prevenir inyección SQL",
        "control_id": "ASVS-5.0-V5.3.4",
        "summary": "Consulta sin parametrizar detectada para user@example.org",
        "evidence_digest": digest,
    })
    orange_out = learning_brief((orange_in,))
    assert orange_out.status == "observed" and orange_out.learning_cards is not None
    assert "user@example.org" not in orange_out.learning_cards[0].deidentified_summary
    check_capability_result(ToolId.LEARNING_BRIEF, {}, orange_out, (orange_in,))

    green_in = OfflineInput(digest=digest, scope=scope, source={
        "control_id": "ASVS-5.0-V5.3.4",
        "owner": "Backend Lead",
        "before_target_id": str(scope.target_id),
        "after_target_id": str(scope.target_id),
        "before_analyzer": "semgrep-v1",
        "after_analyzer": "semgrep-v1",
        "before_status": "observed",
        "after_status": "missing",
        "before_digest": digest,
        "after_digest": "c" * 64,
        "human_reviewed": True,
    })
    green_out = remediation_comparison((green_in,))
    assert green_out.status == "observed" and green_out.remediations is not None
    assert green_out.remediations[0].outcome == "improved"
    check_capability_result(ToolId.REMEDIATION_COMPARISON, {}, green_out, (green_in,))

    black_in = OfflineInput(digest=digest, scope=scope, source={
        "scenario_id": str(uuid4()),
        "target_id": str(scope.target_id),
        "owner": "SRE Lead",
        "declared_dependencies": ["postgres", "redis"],
        "rto_minutes": 60,
        "initial_state": "degraded",
        "states": [
            {"id": "degraded", "terminal": False, "transitions": [
                {"action": "failover-db", "next_state": "recovered", "simulated_minutes": 25, "dependency": "postgres"},
            ]},
            {"id": "recovered", "terminal": True, "transitions": []},
        ],
        "decisions": ["failover-db"],
        "measured_recovery_minutes": 30,
    })
    black_out = tabletop_review((black_in,))
    assert black_out.status == "observed" and black_out.continuity is not None
    assert black_out.continuity[0].rto_met_simulated is True
    check_capability_result(ToolId.TABLETOP_SCENARIO, {}, black_out, (black_in,))

    gold_in = OfflineInput(digest=digest, scope=scope, source={
        "cutoff_date": "2026-11-30T12:00:00Z",
        "items": [
            {
                "item_id": "risk-1",
                "asset_id": str(scope.target_id),
                "control_id": "ASVS-5.0-V5.3.4",
                "csf_function": "PR",
                "reviewed": True,
                "criticality": "high",
                "owner": "CISO",
                "evidence_digest": digest,
            },
            {
                "item_id": "risk-draft",
                "asset_id": str(scope.target_id),
                "control_id": "ASVS-5.0-V2.1.1",
                "csf_function": "DE",
                "reviewed": False,
                "criticality": "pending",
                "owner": "CISO",
                "evidence_digest": digest,
            },
        ],
    })
    gold_out = risk_summary((gold_in,))
    assert gold_out.status == "observed" and gold_out.risk_brief is not None
    assert gold_out.risk_brief.reviewed_total == 1 and gold_out.risk_brief.excluded_drafts == 1
    check_capability_result(ToolId.RISK_SUMMARY, {}, gold_out, (gold_in,))

    html = render_analysis_report({
        "analysis_id": str(uuid4()),
        "plan_id": str(scope.plan_id),
        "plan_hash": scope.plan_hash,
        "snapshot_digest": "f" * 64,
        "author_id": str(uuid4()),
        "publisher_id": str(uuid4()),
        "published_at": "2026-11-30T12:30:00Z",
        "mode_id": "gold",
        "mode_version": 1,
        "selection_version": 1,
        "template_version": "offline-analysis-html-v1",
        "rejected": 0,
        "approved": [
            {
                "id": "learning-brief.observation",
                "status": orange_out.status,
                "citations": list(orange_out.citations),
                "observation": None,
                "learning_cards": [c.model_dump(mode="json") for c in orange_out.learning_cards],
                "provenance": {"tool": "learning-brief", "mode_id": "orange", "mode_version": 1},
                "reviewer_id": str(uuid4()),
                "reason": "Aprobado",
                "decided_at": "2026-11-30T12:10:00Z",
            },
            {
                "id": "remediation-comparison.observation",
                "status": green_out.status,
                "citations": list(green_out.citations),
                "observation": None,
                "remediations": [r.model_dump(mode="json") for r in green_out.remediations],
                "provenance": {"tool": "remediation-comparison", "mode_id": "green", "mode_version": 1},
                "reviewer_id": str(uuid4()),
                "reason": "Aprobado",
                "decided_at": "2026-11-30T12:11:00Z",
            },
            {
                "id": "tabletop-scenario.observation",
                "status": black_out.status,
                "citations": list(black_out.citations),
                "observation": None,
                "continuity": [c.model_dump(mode="json") for c in black_out.continuity],
                "provenance": {"tool": "tabletop-scenario", "mode_id": "black", "mode_version": 1},
                "reviewer_id": str(uuid4()),
                "reason": "Aprobado",
                "decided_at": "2026-11-30T12:12:00Z",
            },
            {
                "id": "risk-summary.observation",
                "status": gold_out.status,
                "citations": list(gold_out.citations),
                "observation": None,
                "risk_brief": gold_out.risk_brief.model_dump(mode="json"),
                "provenance": {"tool": "risk-summary", "mode_id": "gold", "mode_version": 1},
                "reviewer_id": str(uuid4()),
                "reason": "Aprobado",
                "decided_at": "2026-11-30T12:13:00Z",
            },
        ],
    })
    assert "Fichas de aprendizaje (Orange Team)" in html
    assert "Comparación de remediación (Green Team)" in html
    assert "Simulación de continuidad (Black Team)" in html
    assert "Resumen ejecutivo de riesgo (Gold Team · NIST CSF 2.0)" in html
