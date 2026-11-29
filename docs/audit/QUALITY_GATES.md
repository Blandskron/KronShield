# Quality Gates y Criterios de Aceptación (KronForge `AFP-004`)

- **Estándar aplicado:** KronForge v3.5.0 (`engineering-protocols.evidence-and-gates`, `completion-and-stop`, `release-readiness`).
- **Regla anti-patrón (`unverified-gate-claim`):** Ningún gate puede marcarse como `Superado` sin comando ejecutado y evidencia reproducible sobre el SHA evaluado.

---

## 1. Estado Actual de los Quality Gates de KronShield (`510535a`)

| Gate | Categoría | Estado actual | Evidencia / Comando | Criterio de paso obligatorio |
|---|---|---|---|---|
| **QG-KF-01** | Gobernanza KronForge (`validate` / `score`) | **FALLIDO** | `npx kronforge validate` → `FAIL` (3 `HIGH` `SECRET_DETECTED`, 2 `MEDIUM`); `score` = `47/100`. | `npx kronforge validate` = `PASS` (0 errores, 0 advertencias críticas) y `score >= 85/100`. |
| **QG-KF-02** | Suite unitaria y lint Python | **SUPERADO** | `python -m flake8 ... --select=E9,F63,F7,F82` (0 errores); `python -m pytest` (`530 passed, 1 skipped` en Windows por symlink). | 0 fallos en matriz Windows/Linux; en Linux el test de symlink debe pasar sin skip. |
| **QG-KF-03** | Contrato OpenAPI v1 y build Frontend | **SUPERADO** | `python -m contracts.export --check` (0 diff); `npm --prefix frontend run contract` + `npm --prefix frontend run build` (`tsc --noEmit && vite build`, 0 errores). | 0 deriva entre backend, `contracts/openapi-v1.json` y `frontend/src/api.generated.ts`; `oasdiff` sin breaking changes en PR. |
| **QG-KF-04** | Integración PostgreSQL 17, migraciones `0001`–`0023` y 100% RLS | **PENDIENTE** | No ejecutado localmente por ausencia de servicio PostgreSQL 17 activo; definido en CI (`postgres` job: `pytest integration`). | `pytest integration` 100% verde contra PG 17 real, incluyendo `test_pii_catalog.py` y `test_all_pentest_agent_tables_enforce_row_level_security`. |
| **QG-KF-05** | E2E Playwright, accesibilidad WCAG 2.2 AA y CSP | **PENDIENTE** | `frontend/tests/pilot.spec.ts` y `shell.spec.ts` corren en CI; falta cobertura E2E de `privacy.tsx` y validación de 0 violaciones CSP. | `npm --prefix frontend test` en verde (incluyendo `privacy.spec.ts`), 0 violaciones axe-core y 0 errores CSP en consola. |
| **QG-KF-06** | Seguridad CI (`bandit`, `pip-audit`, `npm audit`, `gitleaks`, SBOM) | **PENDIENTE** | Job `security-compliance` recién agregado en `510535a`; pendiente de primera ejecución en GitHub Actions tras corregir `KF-001`. | 0 secretos en `gitleaks`, 0 hallazgos críticos/altos en `pip-audit`, `npm audit` y `bandit`, SBOM CycloneDX generado. |
| **QG-KF-07** | Rendimiento y capacidad (`F03`) | **PENDIENTE** | Sin ejecución de benchmark reproducible en hardware declarado. | Benchmark reproducible con 1, 5 y 20 sesiones sintéticas cumpliendo p95 < 500 ms en lecturas y memoria acotada en `llama.cpp`. |
| **QG-KF-08** | Ejecución activa contra objetivos (R1–R3) | **NO APLICABLE** | Ejecución activa deshabilitada por diseño (`execution: disabled`). | Requiere nueva EIPD, protocolo `ORG-006` (Ley 21.459) y gate explícito futuro. |
| **QG-KF-09** | Go-Live Legal y Organizacional (`ORG-001`–`ORG-007`) | **PENDIENTE** | 7 obligaciones registradas en `docs/compliance/GOVERNANCE_TRACKER.md`. | Aprobación y firma formal de Dirección, Legal y DPO antes de tratar datos personales reales en producción. |

---

## 2. Reglas de Detención (*Completion & Stop Protocol*)

Siguiendo `engineering-protocols.completion-and-stop` de KronForge:

1. No avanzar de ciclo mientras exista un hallazgo `HIGH` o `CRITICAL` abierto en el ciclo actual.
2. Nunca relajar, comentar o eliminar una prueba para hacer pasar un gate.
3. Todo gate que no pueda ejecutarse localmente (p. ej. PostgreSQL 17, Docker Compose o `gitleaks` en Actions) debe registrarse explícitamente como **`PENDIENTE`**, nunca como `SUPERADO`.
