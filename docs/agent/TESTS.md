# Estrategia de Pruebas y Validación para Agentes

## 1. Comandos de validación según tipo de cambio

| Tipo de cambio | Comandos obligatorios |
|---|---|
| Cambio en Python (`domain/`, `application/`, `adapters/`, `infra/`, `cli/`, `reports/`) | `uv run --no-sync python -m flake8 adapters application cli core domain gpt infra migrations reports tests integration main.py migrate.py --select=E9,F63,F7,F82`<br>`uv run --no-sync python -m pytest` |
| Cambio en rutas/modelos API (`adapters/api/`) | `uv run --no-sync python -m contracts.export --check`<br>`npm --prefix frontend run contract`<br>`npm --prefix frontend run build` |
| Nueva migración Alembic (`migrations/versions/`) | Actualizar `SCHEMA_REVISION` en `adapters/api/contract.py` y `docs/compliance/schema-pii-catalog.yaml`; ejecutar `pytest tests/test_pii_catalog.py` y (con PG 17) `pytest integration` |
| Cambio en Frontend (`frontend/src/`) | `npm --prefix frontend run build`<br>`npm --prefix frontend test` |
| Gobernanza y seguridad | `npx kronforge doctor`<br>`npx kronforge validate`<br>`npx kronforge score` |

## 2. Reglas estrictas

- `tests/conftest.py` bloquea toda conexión de red en pruebas unitarias; usa siempre dobles de prueba y **datos sintéticos**.
- El test de symlink en `tests/test_reports.py` puede omitirse únicamente en Windows sin privilegios de enlace simbólico; en Linux debe pasar.
- Si una prueba falla, corrige la causa raíz. Está prohibido eliminar o relajar aserciones para forzar un verde.
