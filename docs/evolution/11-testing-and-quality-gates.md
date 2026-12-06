# 11 — Estrategia de Pruebas y Quality Gates

> **Reglas inquebrantables (`AGENTS.md`):** Solo datos sintéticos; nunca relajar, omitir ni eliminar pruebas para hacer pasar un gate; ejecución hermética sin red en la suite unitaria; `execution: disabled` verificado en todo momento.

---

## 1. Pirámide de Pruebas Herméticas

| Nivel | Herramienta | Entorno / Red | Qué valida |
|---|---|---|---|
| **1. Unitarias deterministas** | `pytest` + `conftest.py` (sockets bloqueados) | Sin red, Ubuntu + Windows, Python 3.10 y 3.14 | Reglas de negocio, `policy.py`, `scope_review.py`, `redaction.py`, `budget.py`, `custody_manifest.py`, `tactical_memory.py`, `green_synthesizer.py`, `green_validators.py`. |
| **2. Property-Based & Fuzzing** | `Hypothesis` (`derandomize=True, database=None`) + `Schemathesis` ASGI | Sin red, semillas reproducibles en CI | Canonicalización de hosts/IP/IDNA, conflictos `DENY > ALLOW`, concurrencia de `ExecutionBudget`, anti-ReDoS en DLP y SecLang, fuzzing de `contracts/openapi-v1.json`. |
| **3. Seguridad Adversaria (LLM & Custodia)** | `pytest` (corpus sintético) | Sin red (mocks de `LocalProposalProvider` y `Groq`) | Prompt Injection indirecta (`MITRE T1698` / `LLM01`), contaminación de Tactical Memory (`LLM04`), prohibición de mecanismos de evasión, bloqueo de CoT en SSE/OTel, manipulación de hashes/firmas Ed25519. |
| **4. Integración PostgreSQL 17 & RLS** | `pytest backend/integration` | PostgreSQL 17 en servicio CI | Migraciones `0001`–`0030`, `ENABLE + FORCE RLS` en todas las tablas, aislamiento en pool de conexiones, persistencia de lockout Pilot (`H-01`), `legal_hold` en `sweep_all_retention` (`H-02`), trigger anti-mutación en `evidence_custody_event`, `LISTEN/NOTIFY` SSE, catálogo PII (`test_pii_catalog.py`). |
| **5. Contrato API & Frontend A11y** | `contracts.export --check`, `oasdiff`, `openapi-typescript`, Playwright + `@axe-core/playwright` | Local / Chromium headless | Paridad OpenAPI v1 sin breaking changes, TypeScript estricto, 0 violaciones **WCAG 2.2 AA** en `320/360/768/1440px` (`dark`/`light`/`reduced-motion`) para las 9 especialidades, War Room, Tactical Memory y GREEN Team. |
| **6. E2E Contenerizado (Pilot)** | Docker Compose (`deploy/compose*.yaml`) + `frontend/tests/pilot.spec.ts` | Loopback `127.0.0.1` + redes `internal: true` | Bootstrap, RBAC 4 ojos, Kill Switch, SSE tras Nginx `gateway.conf`, verificación CLI `verify-manifest`, persistencia tras `down/up`, no exposición de PostgreSQL. |

---

## 2. Cobertura Obligatoria de Edge Cases de Seguridad (Sección 6)

| Vector de prueba | Módulo auditado | Invariante fail-closed esperado |
|---|---|---|
| **Canonicalización de hosts/IP** | `domain/targets.py`, `domain/authorization.py` | Rechaza `localhost`, `*.localhost`, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), zone IDs (`%eth0`), credenciales embebidas, backslashes, `//` y `%2e%2e`. |
| **Normalización Unicode / entradas** | `domain/targets.py`, `application/sarif.py`, `core/settings.py` | Rechaza claves JSON/YAML duplicadas, bytes NUL, homóglifos inválidos en IDNA y payloads que superen límites de bytes. |
| **Exclusiones multinivel & conflictos** | `application/policy.py`, `application/scope_review.py` | `DENY` siempre prevalece sobre `ALLOW` (por CIDR, host o subruta); `attribution`/`third_party_id`/`methods`/`techniques` se evalúan fielmente. |
| **Autorizaciones expiradas o revocadas** | `application/policy.py`, `infra/scope_reviews.py` | En borde exacto `now >= valid_until` o `status == REVOKED`, `evaluate_scope` deniega y `verify_plan` marca inválido. |
| **Kill Switch (Org y Proyecto)** | `infra/engagements.py`, `infra/analysis_dispatch.py`, `adapters/api/war_room.py` | Bloquea creación de planes, avance de pasos y cierra streams SSE inmediatamente (`event: control_revoked`). |
| **Agotamiento de presupuestos** | `domain/budget.py`, `infra/analyses.py`, `gpt/summarize.py` | Rechazo determinista al agotar operaciones, bytes, tiempo, concurrencia o tokens (sin intervención ni override del LLM). |
| **Condiciones de carrera / concurrencia** | `domain/budget.py`, `infra/analyses.py`, `infra/pilot_auth.py` | Locks transaccionales impiden superar `PROJECT_CONCURRENCY = 2`; lockout Pilot persiste bajo intentos simultáneos. |
| **Aislamiento multi-tenant y RLS** | `infra/tenancy.py`, `backend/migrations/` | Consultas cruzadas de org/proyecto devuelven 0 filas o 404 (sin enumeración) incluso reutilizando conexiones del pool tras rollback. |
| **Manipulación de evidencias** | `application/documents.py`, `infra/custody.py`, `application/custody_manifest.py` | Alterar 1 byte en ciphertext, AAD, digest, evento de custodia o firma Ed25519 falla cerrado (`503` o código no-cero en CLI). |
| **Fallos de infraestructura/dependencias** | `adapters/api/app.py`, `infra/local_inference.py` | Caída de PostgreSQL o `llama.cpp` devuelve RFC 9457 redactado (`503`) sin stack traces ni secretos; paso falla cerrado sin corrupción de estado. |
| **Contaminación de memoria** | `application/tactical_memory.py`, `application/analysis_proposals.py` | Patrones `candidate` o con PII residual son excluidos; payloads con instrucciones adversarias (`T1698`) no alteran el esquema JSON ni generan bypass. |

---

## 3. Quality Gates (Extensión de KronForge y `BLK-ENG-001`)

### Gates Git Flow (`G1`–`G5`)
- **G1:** Rama temporal válida (`feature/`, `fix/`, `docs/`, `security/`, `test/`, etc.) y Conventional Commits.
- **G2:** Cero secretos (`gitleaks`), cero artefactos ignorados rastreados (`git ls-files -ci --exclude-standard`).
- **G3:** Controles estáticos y seguridad (`flake8`, `bandit -ll -ii`, `pip-audit --strict`, `npm audit --audit-level=high`, CycloneDX SBOM).
- **G4:** Pruebas verdes (unitarias multiplataforma + Hypothesis + PG17 integración + contrato OpenAPI + `oasdiff` + Playwright/axe + Pilot E2E).
- **G5:** Revisión humana en etapa `Presentar` (aprobación obligatoria para migraciones, RLS, infraestructura y releases).

### Gates KronForge Evolucionados (`QG-KF-01` a `QG-KF-14`)
- `QG-KF-01` a `QG-KF-09`: Se preservan intactos según [`docs/audit/RELEASE_READINESS.md`](../audit/RELEASE_READINESS.md) (`QG-KF-08` permanece `N/A` por `execution: disabled`; `QG-KF-09` exige firma humana).
- **`QG-KF-10` (Nuevo — Ciclo 1):** Suite `Hypothesis` + `Schemathesis` 100% hermética verde en Ubuntu y Windows.
- **`QG-KF-11` (Nuevo — Ciclo 2):** Límites de presupuesto de ejecución e inferencia + Kill Switch dual + bloqueo Pilot verificados deterministamente sin intervención LLM.
- **`QG-KF-12` (Nuevo — Ciclo 3):** Trigger anti-mutación en `evidence_custody_event`, verificación CLI offline de manifiestos Ed25519 y respeto de `legal_hold` en `sweep_all_retention()`.
- **`QG-KF-13` (Nuevo — Ciclos 4–5):** Cero fugas de CoT/prompts/secretos en War Room SSE/OTel y 100% de bloqueo en pruebas adversarias Zero-PII y `T1698` de Tactical Memory.
- **`QG-KF-14` (Nuevo — Ciclos 6–7):** 100% de artefactos GREEN validados sintáctica/semánticamente (sin ReDoS ni directivas inseguras), bloqueados en `draft` hasta aprobación 4 ojos, y paridad 9/9 especialidades con 0 violaciones WCAG 2.2 AA.
