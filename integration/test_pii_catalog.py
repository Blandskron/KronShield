"""Verify that docs/compliance/schema-pii-catalog.yaml covers every PostgreSQL table and column (PRIV-001)."""

import os
from pathlib import Path

import pytest
import yaml
from sqlalchemy import create_engine, text

CATALOG_PATH = Path(__file__).resolve().parent.parent / "docs" / "compliance" / "schema-pii-catalog.yaml"


def verify_postgres_schema_matches_pii_catalog(engine) -> bool:
    catalog = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    expected_tables = catalog["postgres"]["tables"]

    with engine.connect() as connection:
        rows = connection.execute(text("""
            SELECT table_name, column_name
            FROM information_schema.columns
            WHERE table_schema = 'pentest_agent'
            ORDER BY table_name, ordinal_position
        """)).all()

    if not rows:
        return False

    actual: dict[str, set[str]] = {}
    for table_name, column_name in rows:
        actual.setdefault(table_name, set()).add(column_name)

    missing_tables = set(actual) - set(expected_tables)
    extra_tables = set(expected_tables) - set(actual)
    assert not missing_tables, f"Tables missing from schema-pii-catalog.yaml: {sorted(missing_tables)}"
    assert not extra_tables, f"Stale tables in schema-pii-catalog.yaml: {sorted(extra_tables)}"

    for table_name, actual_columns in actual.items():
        expected_columns = set(expected_tables[table_name]["columns"])
        missing_cols = actual_columns - expected_columns
        extra_cols = expected_columns - actual_columns
        assert not missing_cols, f"Uncataloged columns in {table_name}: {sorted(missing_cols)}"
        assert not extra_cols, f"Stale columns in {table_name}: {sorted(extra_cols)}"
    return True


def verify_all_pentest_agent_tables_enforce_rls(engine) -> bool:
    """Quality Gate PRIV-029: fail CI if any table in pentest_agent lacks forced RLS."""
    catalog = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    exempt = {
        name for name, spec in catalog["postgres"]["tables"].items()
        if spec.get("rls_required") is False
    }

    with engine.connect() as connection:
        rows = connection.execute(text("""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'pentest_agent' AND c.relkind IN ('r', 'p')
            ORDER BY c.relname
        """)).all()

    if not rows:
        return False

    unprotected = [
        name for name, enabled, forced in rows
        if name not in exempt and not (enabled and forced)
    ]
    assert not unprotected, f"Tables missing ENABLE/FORCE ROW LEVEL SECURITY: {unprotected}"
    return True


def test_postgres_schema_matches_pii_catalog():
    admin_url = os.getenv("PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL")
    if not admin_url:
        pytest.skip("Set PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL to run PostgreSQL schema catalog verification")

    engine = create_engine(admin_url)
    try:
        if not verify_postgres_schema_matches_pii_catalog(engine):
            pytest.skip("pentest_agent schema not migrated in this database instance")
    finally:
        engine.dispose()


def test_all_pentest_agent_tables_enforce_row_level_security():
    """Quality Gate PRIV-029: fail CI if any table in pentest_agent lacks forced RLS."""
    admin_url = os.getenv("PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL")
    if not admin_url:
        pytest.skip("Set PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL to run PostgreSQL RLS verification")

    engine = create_engine(admin_url)
    try:
        if not verify_all_pentest_agent_tables_enforce_rls(engine):
            pytest.skip("pentest_agent schema not migrated in this database instance")
    finally:
        engine.dispose()
