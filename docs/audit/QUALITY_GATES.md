# Quality Gates y Criterios de Aceptación (KronForge `AFP-004`)

- **Estándar aplicado:** KronForge v3.5.0 (`engineering-protocols.evidence-and-gates`, `completion-and-stop`, `release-readiness`).
- **Regla anti-patrón (`unverified-gate-claim`):** Ningún gate puede marcarse como `Superado` sin comando ejecutado y evidencia reproducible sobre el SHA evaluado.

---

## 1. Estado Actual de los Quality Gates de KronShield (`4d1e607` · CI run `46319794257`)

| Gate | Categoría | Estado actual | Evidencia / Comando | Criterio de paso obligatorio |
|---|---|---|---|---|
| **QG-KF-01** | Gobernanza KronForge (`validate` / `score`) | **SUPERADO** | `npx kronforge validate` → `PASS` (0 errores); `npx kronforge score` = **`100/100 · Nivel A (PASS)`**. | `npx kronforge validate` = `PASS` (0 errores, 0 advertencias críticas) y `score >= 85/100`. |
| **QG-KF-02** | Suite unitaria y lint Python | **SUPERADO** | `flake8 ... --select=E9,F63,F7,F82,F401,F841,E711,E712,E722` (0 errores); `pytest` verde en matriz Ubuntu/Windows × Python 3.10/3.14 (run `46319794257`). | 0 fallos en matriz Windows/Linux; en Linux el test de symlink debe pasar sin skip. |
| **QG-KF-03** | Contrato OpenAPI v1 y build Frontend | **SUPERADO** | `web-contract` verde en run `46319794257` (`contracts.export --check`, `npm run contract`, `npm run build`, `oasdiff`). | 0 deriva entre backend, `contracts/openapi-v1.json` y `frontend/src/api.generated.ts`; `oasdiff` sin breaking changes en PR. |
| **QG-KF-04** | Integración PostgreSQL 17, migraciones `0001`–`0023` y 100% RLS | **SUPERADO** | `postgres` y `pilot` verdes en run `46319794257`; `test_pii_catalog_and_rls_enforcement` cableado sobre el esquema migrado `pentest_agent` para validar `PRIV-001` y `PRIV-029` en vivo. | `pytest integration` 100% verde contra PG 17 real, incluyendo `test_pii_catalog.py` y `test_all_pentest_agent_tables_enforce_row_level_security`. |
| **QG-KF-05** | E2E Playwright, accesibilidad WCAG 2.2 AA y CSP | **SUPERADO** | `web-contract` (`shell.spec.ts` + `privacy.spec.ts` + `@axe-core/playwright`) y `pilot` (`pilot.spec.ts`) verdes en run `46319794257` con 0 violaciones axe-core y 0 errores CSP. | `npm --prefix frontend test` en verde (incluyendo `privacy.spec.ts`), 0 violaciones axe-core y 0 errores CSP en consola. |
| **QG-KF-06** | Seguridad CI (`bandit`, `pip-audit`, `npm audit`, `gitleaks`, SBOM) | **SUPERADO** | `security-compliance` verde en run `46319794257` (Python 3.14 con `dnspython 2.9.2`, Bandit 0 hallazgos, `pip-audit --strict` 0 CVEs, `npm audit` 0 vuln., `gitleaks` 0 secretos, SBOM CycloneDX subido). | 0 secretos en `gitleaks`, 0 hallazgos críticos/altos en `pip-audit`, `npm audit` y `bandit`, SBOM CycloneDX generado. |
| **QG-KF-07** | Rendimiento y capacidad (`F03`) | **SUPERADO** *(ruta determinista)* | `uv run --no-sync python scripts/benchmark_offline.py` → 1/5/20 sesiones: p95 `<= 0.76 ms` (< 500 ms SLO), memoria pico `<= 0.07 MiB` ([BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)). Perfil optativo `llama.cpp` se mide según hardware destino. | Benchmark reproducible con 1, 5 y 20 sesiones sintéticas cumpliendo p95 < 500 ms en lecturas y memoria acotada. |
| **QG-KF-08** | Ejecución activa contra objetivos (R1–R3) | **NO APLICABLE** | Ejecución activa deshabilitada por diseño (`execution: disabled`). | Requiere nueva EIPD, protocolo `ORG-006` (Ley 21.459) y gate explícito futuro. |
| **QG-KF-09** | Go-Live Legal y Organizacional (`ORG-001`–`ORG-007`) | **PENDIENTE** | 7 obligaciones registradas en `docs/compliance/GOVERNANCE_TRACKER.md`. | Aprobación y firma formal de Dirección, Legal y DPO antes de tratar datos personales reales en producción. |

---

## 2. Reglas de Detención (*Completion & Stop Protocol*)

Siguiendo `engineering-protocols.completion-and-stop` de KronForge:

1. No avanzar de ciclo mientras exista un hallazgo `HIGH` o `CRITICAL` abierto en el ciclo actual.
2. Nunca relajar, comentar o eliminar una prueba para hacer pasar un gate.
3. Todo gate que no pueda ejecutarse localmente (p. ej. PostgreSQL 17, Docker Compose o `gitleaks` en Actions) debe registrarse explícitamente como **`PENDIENTE`**, nunca como `SUPERADO`.
