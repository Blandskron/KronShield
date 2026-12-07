"""Cycle 7 tests: All 9 specialties unified eligibility, SourceKind pairing, and migration 0030 (EVO-C7-01/02)."""

from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from kronshield.adapters.api.contract import SCHEMA_REVISION
from kronshield.application.evidence import Classification, Source, SourceKind
from kronshield.domain.team_modes import TEAM_CATALOG, TeamId, ToolId


def test_all_nine_specialties_are_eligible_for_offline_analysis():
    eligible = {mode.id for mode in TEAM_CATALOG.values() if mode.eligible_for_analysis}
    assert eligible == {
        TeamId.WHITE,
        TeamId.RED,
        TeamId.BLUE,
        TeamId.PURPLE,
        TeamId.YELLOW,
        TeamId.ORANGE,
        TeamId.GREEN,
        TeamId.BLACK,
        TeamId.GOLD,
    }
    assert TEAM_CATALOG[TeamId.RAINBOW].eligible_for_analysis is False


@pytest.mark.parametrize(
    ("kind", "capability", "wrong_capability"),
    [
        (SourceKind.CAPTURE_PAIR, ToolId.CAPTURE_REVIEW, ToolId.EVENT_REVIEW),
        (SourceKind.LEARNING_CASE, ToolId.LEARNING_BRIEF, ToolId.CODE_REVIEW),
        (SourceKind.REMEDIATION_PAIR, ToolId.REMEDIATION_COMPARISON, ToolId.CAPTURE_REVIEW),
        (SourceKind.TABLETOP_SCENARIO, ToolId.TABLETOP_SCENARIO, ToolId.RISK_SUMMARY),
        (SourceKind.RISK_SUMMARY, ToolId.RISK_SUMMARY, ToolId.TABLETOP_SCENARIO),
    ],
)
def test_specialty_source_kinds_enforce_matching_capability(kind, capability, wrong_capability):
    valid = Source(
        digest="a" * 64,
        kind=kind,
        size_bytes=512,
        target_id=uuid4(),
        classification=Classification.INTERNAL,
        capability=capability,
    )
    assert valid.kind is kind
    assert valid.capability is capability

    with pytest.raises(ValidationError):
        Source(
            digest="a" * 64,
            kind=kind,
            size_bytes=512,
            target_id=uuid4(),
            classification=Classification.INTERNAL,
            capability=wrong_capability,
        )


def test_migration_0030_all_specialty_sources_and_pii_catalog_alignment():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0030_all_specialty_sources.py").read_text(
        encoding="utf-8"
    )
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")

    assert SCHEMA_REVISION == "0030_all_specialty_sources"
    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    for kind in ("capture-pair-v1", "learning-case-v1", "remediation-pair-v1", "tabletop-scenario-v1", "risk-summary-v1"):
        assert kind in mig
    assert "NOT p.kill_switch" in mig
