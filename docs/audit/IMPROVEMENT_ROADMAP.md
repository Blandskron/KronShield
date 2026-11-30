# Roadmap Incremental de Mejora — KronShield (Estándar KronForge v3.5.0)

- **Principio operativo:** `Auditar → Planificar → Aprobar → Aplicar → Validar`
- **Estado actual:** **Ciclos 0, 1, 2, 3, 4 y 5 completados** (CI `8/8` verde en `main`, KronForge Score `100/100 · Nivel A`); **Ciclo 6 cerrado a nivel técnico** con [RELEASE_READINESS.md](RELEASE_READINESS.md) — pendientes únicamente `KF-T14` (ensayo `F02` en entorno Compose) y `KF-T15` (firmas legales `ORG-001`–`ORG-007` + aprobación de release).
- **Criterio de alcance:** Tareas incrementales estrictamente justificadas por los hallazgos `KF-001` a `KF-012` y las fases pendientes de [ROADMAP.md](../../ROADMAP.md), sin reconstrucciones innecesarias.

---

## Ciclo 0 — Diagnóstico y establecimiento de línea base *(Completado en esta fase)*

- **Objetivo:** Fijar línea base objetiva con KronForge v3.5.0 (`score: 47/100`), catálogo de packs y matriz de hallazgos (`KF-001`–`KF-012`).
- **Entregables:** `docs/audit/AUDIT_REPORT.md`, `MATURITY_ASSESSMENT.md`, `QUALITY_GATES.md`, `IMPROVEMENT_ROADMAP.md`, `AUDIT_EVIDENCE.md`.
- **Quality Gate (`QG-C0`):** Aprobación humana de este roadmap antes de pasar a `Aplicar`.

---

## Ciclo 1 — Seguridad, secretos y riesgos críticos

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T01** | `KF-001` | Refactorizar las cadenas de prueba sintéticas en `tests/test_redaction.py` para construirlas dinámicamente (p. ej. `"ghp_" + "a" * 36`, `"AKIA" + "0" * 16`, `"sk-" + "s" * 24`) evitando falsos positivos en KronForge y `gitleaks`. | `npx kronforge validate` = `0` errores `SECRET_DETECTED`; `pytest tests/test_redaction.py` 100% verde. |
| **KF-T02** | `KF-003` | Crear `SECURITY.md` en la raíz con política de reporte responsable, versiones soportadas y plazos de respuesta. | `npx kronforge validate` elimina `MISSING_SECURITY_MD`. |
| **KF-T03** | `KF-002` | Validar en vivo la ejecución de GitHub Actions (`postgres` con migraciones `0001`–`0023` + `test_pii_catalog.py` 100% RLS + `security-compliance` con `bandit`/`pip-audit`/`npm audit`/`gitleaks`) y corregir cualquier hallazgo real detectado. | 100% de los jobs de CI en verde sobre `main`. |

- **Quality Gate (`QG-C1`):** `QG-KF-01` (0 errores `HIGH`), `QG-KF-04` y `QG-KF-06` en estado `SUPERADO`.

---

## Ciclo 2 — Arquitectura, integración Fase D y deuda técnica

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T04** | `KF-005` | Completar instrumentación de `infra/audit_log.py` (`security_audit_event`) en cambios de membresía, descarga de mandatos PDF, `kill_switch` y eventos DSAR con contexto de organización. | Pruebas de integración validan emisión y `verify_audit_chain() == True`. |
| **KF-T05** | `KF-006` | Cablear en `application/evidence.py`, `application/analysis_dispatch.py` y `adapters/api/analyses.py` las especialidades de Fase D ya implementadas en `application/team_capabilities.py` (priorizando Red `D01`–`D02` y Yellow `D07`, luego White/Orange/Green/Black/Gold). | Cada especialidad pasa su fixture positivo/negativo en integración PG y actualiza `eligible_for_analysis`. |
| **KF-T06** | `KF-008` | Consolidar `pyproject.toml` + `uv.lock` como única fuente de dependencias (deprecar o sincronizar automáticamente `requirements.txt`) y eliminar `pentest.log` vacío residual. | Cero deriva de dependencias y workspace limpio. |

- **Quality Gate (`QG-C2`):** Contrato OpenAPI v1 sin breaking changes (`oasdiff`), 0 regresiones en `tests/` e `integration/`.

---

## Ciclo 3 — Calidad, testing y estabilidad

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T07** | `KF-007` | Añadir `frontend/tests/privacy.spec.ts` (Playwright + `@axe-core/playwright`) cubriendo aviso de privacidad en login, otorgamiento/revocación de consentimientos TS 27560, exportación DSAR y verificación de 0 errores de consola CSP. | `npm --prefix frontend test` 100% verde con 0 violaciones axe-core y 0 violaciones CSP. |
| **KF-T08** | `KF-009` | Ampliar análisis estático Python en CI (`ruff` o `flake8` ampliado + `mypy` gradual sobre `domain/` y `application/`). | CI ejecuta lint ampliado y chequeo de tipos con 0 errores. |

- **Quality Gate (`QG-C3`):** `QG-KF-02`, `QG-KF-03` y `QG-KF-05` en estado `SUPERADO`.

---

## Ciclo 4 — Rendimiento y experiencia de usuario

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T09** | `KF-010` | Ejecutar benchmark reproducible (`F03` de `ROADMAP.md` bajo protocolo `engineering-protocols.benchmark` de KronForge) con 1, 5 y 20 sesiones sintéticas en modo determinista y `llama.cpp`. | Informe de benchmark publicado con p50/p95, consumo de memoria y verificación frente a SLO (< 500 ms p95 GET). |
| **KF-T10** | `KF-006` | Integrar en el dashboard (`frontend/src/features/offline-analysis.tsx`) las vistas de las especialidades de Fase D cableadas en `KF-T05`, manteniendo navegación por teclado y WCAG 2.2 AA. | Playwright + axe-core en verde en 360/768/1440 px. |

- **Quality Gate (`QG-C4`):** `QG-KF-07` superado y accesibilidad WCAG 2.2 AA verificada.

---

## Ciclo 5 — Documentación, DevSecOps y gobernanza Agents-First

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T11** | `KF-004` | Tras aprobación explícita, ejecutar `npx kronforge init --profile opensource` e instalar el pack `spec-driven` (`npx kronforge install spec-driven`). | `npx kronforge doctor` = `OK` con lock SHA-256 íntegro y 0 conflictos. |
| **KF-T12** | `KF-004`, `KF-003` | Crear `AGENTS.md`, `docs/agent/` (`PERMISSIONS.md`, `RUNBOOK.md`, `TESTS.md`, `SECURITY.md`) documentando el stack dual `Python/uv` + `Node/Vite/Playwright`, más `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` y `CHANGELOG.md`. | `npx kronforge validate` = `PASS` y `npx kronforge score >= 88/100` (Nivel A/B). |
| **KF-T13** | `KF-011` | Crear índice unificado `docs/adr/README.md` referenciando las decisiones de `ROADMAP.md` (`D1`–`D9`) y `docs/compliance/EXECUTIVE_AUDIT_REPORT.md` (`ADR-PRIV-001`–`006`). | Todos los ADRs navegables sin duplicar contenido. |

- **Quality Gate (`QG-C5`):** `QG-KF-01` superado (`PASS`, `score >= 88/100`), enlaces Markdown 100% válidos.

---

## Ciclo 6 — Validación integral y preparación para release

| Tarea | Hallazgo | Acción concreta | Criterio de aceptación |
|---|---|---|---|
| **KF-T14** | `KF-002` | Ejecutar ensayo completo de respaldo y restauración en piloto Compose aislado aplicando `withdrawals.csv` + `dsar_tombstones.csv` y verificando SHA-256 (`F02`). | Acta de ensayo reproducible documentada en `docs/OPERATIONS.md` con RPO/RTO medidos. |
| **KF-T15** | `KF-012` | Verificar cierre y firmas de las 7 obligaciones legales/organizacionales (`ORG-001`–`ORG-007`) en `docs/compliance/GOVERNANCE_TRACKER.md` y ejecutar `npx kronforge report --format md` de cierre de release. | `QG-KF-01` a `QG-KF-07` y `QG-KF-09` aprobados con evidencia verificable (`AFP-004`). |

- **Quality Gate (`QG-C6` — Release Readiness):** `npx kronforge audit` = `PASS` (`Nivel A`), 100% CI verde y acta de aprobación para publicación de versión.
