# Acta de Preparación para Release (Ciclo 8 — Evolución KronShield & KronForge `AFP-004`)

- **Repositorio:** `Blandskron/KronShield` (`main`)
- **Fecha de actualización:** `2026-12-06`
- **Esquema PostgreSQL vigente:** `0030_all_specialty_sources` (`30` migraciones con `ENABLE + FORCE ROW LEVEL SECURITY` y catálogo PII `v1.10.0`)
- **Estándares aplicados:** KronForge `v3.5.0` (`opensource` + `spec-driven`, `AFP-004`) · BLANDSKRON `BLK-ENG-001` v1.0 (Perfil A)
- **Ejecución activa contra objetivos remotos:** **Deshabilitada por diseño (`execution: disabled`)**

---

## 1. Resumen de Capacidades Integradas (Ciclos 0–8 + PR #11)

| Ciclo | Capacidad entregada | Evidencia principal |
|---|---|---|
| **Ciclo 0** | Investigación técnica, auditoría E2E, arquitectura objetivo, 10 ADRs y roadmap | `docs/evolution/` (11 entregables) · `docs/adr/EVOLUTION_ADRS.md` |
| **Ciclo 1** | Hardening Pilot lockout, `decrypt_evidence`, `scope_review`, RLS `0024`, DLP endurecido y suite edge cases (+ PR #11) | `0024_rls_and_retention_hardening.py` · `test_security_edge_cases.py` · `test_scope_edge_cases.py` |
| **Ciclo 2** | Kill Switch por proyecto, pausa/reanudación de análisis, `InferenceBudget`, DLP post-LLM Groq y rate limiting API | `0025_project_stop_and_pause.py` · `domain/budget.py` · `adapters/api/app.py` |
| **Ciclo 3** | Cadena de custodia inmutable con trigger, manifiestos JCS RFC 8785 + Ed25519 y CLI offline `evidence verify-manifest` | `0026_chain_of_custody.py` · `application/custody_manifest.py` · `cli/evidence.py` |
| **Ciclo 4** | Bus outbox `war_room_event` (`NOTIFY`), telemetría redactada sin CoT, SSE autenticado, Nginx SSE y vista React `#war-room` | `0027_war_room_events.py` · `core/telemetry.py` · `frontend/src/features/war-room.tsx` |
| **Ciclo 5** | Tactical Memory Zero-PII en 4 compuertas (anti-evasión y anti-`T1698`), cuarentena `candidate -> verified` y vista `#memoria` | `0028_tactical_memory.py` · `application/tactical_memory.py` · `frontend/src/features/tactical-memory.tsx` |
| **Ciclo 6** | Sintetizador GREEN `defensive-artifacts-v1` (Sigma, WAF anti-ReDoS, Nginx, Hardening MITRE D3FEND), 4 ojos `draft -> approved` sin auto-despliegue y vista `#green` | `0029_defensive_artifacts.py` · `application/green_synthesizer.py` · `frontend/src/features/green-artifacts.tsx` |
| **Ciclo 7** | Paridad completa de las 9 especialidades en `TeamMode`, `SourceKind`, RLS `0030` y UI | `0030_all_specialty_sources.py` · `frontend/src/features/analysis-evidence.tsx` |
| **Ciclo 8** | Auditoría E2E de CI, corrección de test integración 9 especialidades, sincronización documental y actualización de acta | `test_postgres_tenancy.py` · `CONTRIBUTING.md` · `docs/DEVELOPMENT.md` · `CHANGELOG.md` |

---

## 2. Matriz de Quality Gates (`QG-KF-01`–`QG-KF-14`)

| Gate | Estado | Evidencia verificada |
|---|---|---|
| **QG-KF-01** Gobernanza KronForge | **SUPERADO** | `100/100 · Nivel A (PASS)` · `BLK-ENG-001` Perfil A |
| **QG-KF-02** Suite Python y lint ampliado | **SUPERADO** | `635 passed, 0 failed` + `flake8` ampliado 0 errores en Ubuntu/Windows × Python 3.10/3.14 |
| **QG-KF-03** Contrato OpenAPI v1 y Frontend | **SUPERADO** | `contracts.export --check`, `openapi-typescript`, `vite build` (`FE_BUILD=0`), `oasdiff` sin breaking changes |
| **QG-KF-04** PostgreSQL 17, migraciones `0001`–`0030` y RLS | **SUPERADO** | Todas las tablas con `ENABLE + FORCE RLS` y catálogo PII `v1.10.0` verificado |
| **QG-KF-05** E2E Playwright, WCAG 2.2 AA y CSP | **SUPERADO** | `shell.spec.ts`, `privacy.spec.ts`, `offline-analysis.spec.ts`, `yellow-analysis.spec.ts`, `pilot.spec.ts` |
| **QG-KF-06** Seguridad CI (`bandit`, `pip-audit`, `npm audit`, `gitleaks`, SBOM) | **SUPERADO** | 0 secretos, 0 vulnerabilidades altas, SBOM CycloneDX generado |
| **QG-KF-07** Rendimiento y capacidad (`F03`) | **SUPERADO** *(determinista)* | `p95 <= 0.76 ms` (< 500 ms SLO), memoria pico `<= 0.07 MiB` |
| **QG-KF-08** Ejecución activa (R1–R3) | **NO APLICABLE** | Deshabilitada por diseño (`execution: disabled`) |
| **QG-KF-09** Go-Live Legal y Organizacional (`ORG-001`–`ORG-007`) | **PENDIENTE DE FIRMA HUMANA** | 7 obligaciones rastreadas en [GOVERNANCE_TRACKER.md](../compliance/GOVERNANCE_TRACKER.md) |
| **QG-KF-10** Edge Cases, Concurrencia y Fuzzing Determinista | **SUPERADO** | `test_security_edge_cases.py` + `test_scope_edge_cases.py` (PR #11) |
| **QG-KF-11** HITL, Kill Switch Dual y Presupuestos Deterministas | **SUPERADO** | `test_cycle2_budget_hitl.py` + `0025_project_stop_and_pause.py` |
| **QG-KF-12** Cadena de Custodia Inmutable y Manifiestos Ed25519 | **SUPERADO** | `test_cycle3_chain_of_custody.py` + `0026_chain_of_custody.py` + CLI offline |
| **QG-KF-13** War Room Sin CoT y Tactical Memory Zero-PII / Anti-`T1698` | **SUPERADO** | `test_cycle4_war_room.py` + `test_cycle5_tactical_memory.py` |
| **QG-KF-14** Artefactos GREEN Draft-Only y Paridad 9 Especialidades | **SUPERADO** | `test_cycle6_green_synthesizer.py` + `test_cycle7_nine_specialties.py` |

---

## 3. Elementos pendientes de aprobación / ejecución humana antes de producción

Siguiendo `AGENTS.md` (regla #6) y `BLK-ENG-001` (`blandskron-git-release`):

1. **`KF-T14` (`F02` — Ensayo de respaldo y restauración):** ejecutar en un entorno piloto Docker Compose aislado el procedimiento de [docs/OPERATIONS.md](../OPERATIONS.md) aplicando `withdrawals.csv` + `dsar_tombstones.csv` y registrando RPO/RTO y SHA-256.
2. **`KF-T15` (`ORG-001`–`ORG-007`):** obtener firmas formales de Dirección, Legal y DPO en [GOVERNANCE_TRACKER.md](../compliance/GOVERNANCE_TRACKER.md) antes de tratar datos personales reales en producción.
3. **Actualización recomendada de contenedor (`deploy/Dockerfile`):** migrar la imagen base [deploy/Dockerfile](../../deploy/Dockerfile#L15) de `python:3.10-slim` (EOL) a `python:3.14-slim` fijada por digest SHA-256 (requiere aprobación humana previa por ser cambio de infraestructura crítica).
4. **Etiquetado SemVer (solo tras aprobación explícita del mantenedor):**
   ```bash
   git switch main
   git pull --ff-only origin main
   # Confirmar SHA validado y CI 8/8 verde
   git tag -a v0.3.0 -m "Release v0.3.0" <SHA>
   git push origin v0.3.0
   ```
