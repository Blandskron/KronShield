"""Verify the machine-readable PII catalog structure and local SQLite parity (PRIV-001)."""

from pathlib import Path

import yaml

from kronshield.adapters.api.contract import SCHEMA_REVISION
from kronshield.infra.db import Base
import kronshield.infra.models  # noqa: F401 — register ORM tables on Base.metadata

CATALOG_PATH = Path(__file__).resolve().parents[2] / "docs" / "compliance" / "schema-pii-catalog.yaml"
VALID_PII_CLASSES = {"none", "indirect", "direct", "credential", "special_risk"}
VALID_DSAR_ACTIONS = {"none", "export", "rectify", "delete", "pseudonymize", "preserve_audit"}
VALID_LEGAL_BASES = {"contract", "legal_obligation", "legitimate_interest", "consent"}


def _load_catalog() -> dict:
    return yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))


def test_pii_catalog_matches_current_alembic_revision():
    catalog = _load_catalog()
    assert catalog["schema_revision"] == SCHEMA_REVISION
    assert catalog["postgres"]["schema"] == "pentest_agent"
    assert len(catalog["postgres"]["tables"]) >= 30


def test_pii_catalog_entries_have_valid_classifications():
    catalog = _load_catalog()
    for section in ("postgres", "sqlite_local"):
        tables = catalog[section]["tables"]
        assert tables
        for table_name, table_spec in tables.items():
            assert table_spec["legal_basis"] in VALID_LEGAL_BASES, f"{table_name} has invalid legal_basis"
            columns = table_spec["columns"]
            assert columns, f"{table_name} has no columns"
            for col_name, col_spec in columns.items():
                assert col_spec["pii_class"] in VALID_PII_CLASSES, f"{table_name}.{col_name} invalid pii_class"
                assert col_spec["dsar_action"] in VALID_DSAR_ACTIONS, f"{table_name}.{col_name} invalid dsar_action"
                assert isinstance(col_spec["purpose"], str) and col_spec["purpose"]
                assert isinstance(col_spec["retention_rule"], str) and col_spec["retention_rule"]


def test_pii_catalog_covers_every_sqlite_orm_table_and_column():
    catalog = _load_catalog()
    catalog_tables = catalog["sqlite_local"]["tables"]
    orm_tables = {table.name: {col.name for col in table.columns} for table in Base.metadata.tables.values()}
    assert set(catalog_tables) == set(orm_tables)
    for table_name, orm_columns in orm_tables.items():
        assert set(catalog_tables[table_name]["columns"]) == orm_columns, f"SQLite drift in {table_name}"
