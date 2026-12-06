# 02 — Auditoría del Estado Actual y Análisis de Brechas (E2E)

> **Base auditada:** Rama `main` en commit `1f307b3` (v0.2.0 + Unreleased Fase D / `BLK-ENG-001`)  
> **Método:** Inspección directa de código fuente (`backend/`, `frontend/`, `contracts/`, `deploy/`, `config/`), migraciones `0001`–`0023`, suites de pruebas, `.github/workflows/python-app.yml`, PRs #1–#10 y documentación en `docs/`.

---

## 1. Inventario Verificado del Repositorio

| Capa | Estado verificado | Evidencia en código |
|---|---|---|
| **Backend Core & Domain** | Sólido y modular; `execution: disabled` forzado en código y contrato. | [`backend/domain/authorization.py`](../../backend/domain/authorization.py), [`targets.py`](../../backend/domain/targets.py), [`budget.py`](../../backend/domain/budget.py), [`team_modes.py`](../../backend/domain/team_modes.py), [`backend/application/policy.py`](../../backend/application/policy.py), [`scope_review.py`](../../backend/application/scope_review.py) |
| **API HTTP v1** | 66 rutas, 87 operaciones, 126 esquemas Pydantic v2 (`extra="forbid"`), RFC 9457 `application/problem+json`, OIDC RS256>=2048 + modo Pilot, CSRF + Origin. | [`backend/adapters/api/app.py`](../../backend/adapters/api/app.py), [`contract.py`](../../backend/adapters/api/contract.py), [`contracts/openapi-v1.json`](../../contracts/openapi-v1.json) |
| **Base de Datos & RLS** | PostgreSQL 17, 23 migraciones (`0023_security_audit_log`), 27 tablas en esquema `pentest_agent` (26 con `ENABLE + FORCE RLS` para `pentest_agent_runtime`, 1 catálogo estático `role`). | [`backend/migrations/versions/`](../../backend/migrations/versions/), [`docs/compliance/schema-pii-catalog.yaml`](../compliance/schema-pii-catalog.yaml) |
| **Inferencia IA** | Dos rutas separadas: `llama.cpp` local air-gapped (`qwen2.5-1.5b-instruct-q4_k_m` SHA-256 verificado, gramática JSON) y Groq CLI (`backend/gpt/`) con DLP pre-egreso. | [`backend/infra/local_inference.py`](../../backend/infra/local_inference.py), [`backend/application/analysis_proposals.py`](../../backend/application/analysis_proposals.py), [`backend/gpt/summarize.py`](../../backend/gpt/summarize.py) |
| **Frontend Web** | React 19, TypeScript 5.9, Vite 8, Tailwind 4, TanStack Query, tokens CSS `light-dark()`, 0 violaciones axe WCAG 2.2 AA en pruebas Playwright. | [`frontend/src/workspace.tsx`](../../frontend/src/workspace.tsx), [`frontend/src/features/`](../../frontend/src/features/), [`frontend/tests/`](../../frontend/tests/) |
| **CLI (`pentest-agent`)** | Typer con subcomandos de auditoría offline, auth pilot, proyectos, planes, lab seed y privacidad. | [`backend/cli/entrypoint.py`](../../backend/cli/entrypoint.py), [`audit.py`](../../backend/cli/audit.py), [`web.py`](../../backend/cli/web.py), [`report.py`](../../backend/cli/report.py) |
| **Despliegue & CI/CD** | Docker Compose hardened (redes `internal: true`, `read_only`, `cap_drop: ALL`), 5 jobs CI / 8 checks incluyendo `oasdiff`, `bandit`, `pip-audit`, `npm audit`, `gitleaks`, CycloneDX SBOM y E2E pilot. | [`deploy/compose.yaml`](../../deploy/compose.yaml), [`deploy/compose.inference.yaml`](../../deploy/compose.inference.yaml), [`.github/workflows/python-app.yml`](../../.github/workflows/python-app.yml) |
| **Pruebas** | 36 módulos unitarios (216 funciones herméticas con sockets bloqueados) + 3 módulos integración PG17 (7 funciones, 1.625 líneas en `test_postgres_tenancy.py`) + 5 specs Playwright. | [`backend/tests/`](../../backend/tests/), [`backend/integration/`](../../backend/integration/), [`frontend/tests/`](../../frontend/tests/) |

---

## 2. Hallazgos Concretos de Auditoría (Verificados en Código)

### [CRÍTICO] H-01 — Bloqueo de cuentas piloto revertido por rollback de transacción
- **Ubicación:** [`backend/infra/pilot_auth.py:66-88`](../../backend/infra/pilot_auth.py#L66-L88)
- **Evidencia:** Dentro de `with self.engine.begin() as connection:`, ante contraseña inválida se ejecuta `UPDATE pentest_agent.pilot_account SET failed_attempts = :attempts, locked_until = :locked_until` e inmediatamente se lanza `raise AccessError(401, "invalid_credentials")` **dentro del mismo bloque `with`**. SQLAlchemy hace `ROLLBACK` ante cualquier excepción no capturada, por lo que `failed_attempts` y `locked_until` nunca se persisten.
- **Impacto:** El control anti-fuerza bruta `PRIV-010` es inoperante en modo Pilot.

### [ALTO] H-02 — `sweep_evidence_retention()` omite `project.legal_hold` y usa `SECURITY INVOKER`
- **Ubicación:** [`backend/migrations/versions/0009_evidence_retention.py:92-109`](../../backend/migrations/versions/0009_evidence_retention.py#L92-L109) y [`0021_retention_automation.py:31`](../../backend/migrations/versions/0021_retention_automation.py#L31)
- **Evidencia:** `sweep_all_retention()` invoca primero `sweep_evidence_retention()`, la cual elimina filas de `evidence_projection` tras expirar 7/30 días sin verificar `project.legal_hold = false`. Además, ambas funciones son `SECURITY INVOKER` sobre tablas con `FORCE ROW LEVEL SECURITY`, por lo que si se ejecutan con un rol sin `BYPASSRLS` devuelven 0 filas silenciosamente.
- **Impacto:** Posible destrucción de evidencias sujetas a retención legal o purga silenciosamente inoperante.

### [MEDIO] H-03 — `scope_review._scope_rule()` descarta `attribution`, `third_party_id`, `methods` y `techniques`
- **Ubicación:** [`backend/application/scope_review.py:25-37`](../../backend/application/scope_review.py#L25-L37) y línea 56
- **Evidencia:** `_scope_rule()` construye `ScopeRule` omitiendo los campos `attribution`, `third_party_id`, `methods` y `techniques` almacenados en `authorization.scope_rules`. Como `ScopeRule.matches_attribution()` restringe `ALLOW` sin atribución a `FIRST_PARTY`, las reglas `third_party`/`shared` nunca pueden autorizarse en `scope_review.review()`. En la línea 56, `str(record["document_evidence_id"])` convierte `None` en `"None"`.

### [MEDIO] H-04 — Cobertura incompleta de las 9 especialidades de extremo a extremo
- **Ubicación:** [`backend/domain/team_modes.py:103-104`](../../backend/domain/team_modes.py#L103-L104), [`backend/application/evidence.py:26-30`](../../backend/application/evidence.py#L26-L30), [`frontend/src/features/analysis-evidence.tsx:33-38,86,279`](../../frontend/src/features/analysis-evidence.tsx#L33-L38), [`backend/adapters/api/analyses.py:181-188`](../../backend/adapters/api/analyses.py#L181-L188)
- **Evidencia:**
  1. `TeamMode.eligible_for_analysis` solo habilita `{WHITE, BLUE, PURPLE, YELLOW}`.
  2. `SourceKind` y las políticas RLS de `evidence_projection` solo contemplan 4 formatos (`control-observations-v1`, `event-batch-v1`, `sarif-v1`, `legacy-reference-v1`), faltando ingestión validada y RLS para `CapturePair` (Red), `LearningCaseInput` (Orange), `RemediationPair` (Green), `TabletopScenario` (Black) y `GoldRiskInput` (Gold), aunque sus funciones puras existen en `team_capabilities.py`.
  3. En la UI, `RequestEvidence` solo habilita White/Blue/Purple/Yellow, y `EvidencePermission` oculta "Crear análisis offline" para Yellow (`!yellow`).
  4. `strategy="assisted"` solo está cableado a `review_scope` (White Team); `build_white_scope_minutes` no está conectado en `analysis_dispatch.py`.

### [MEDIO] H-05 — Brechas en DLP (`redaction.py`), logging de excepciones y ruta externa Groq (`backend/gpt/`)
- **Ubicación:** [`backend/application/redaction.py`](../../backend/application/redaction.py), [`backend/core/logger.py:15-30`](../../backend/core/logger.py#L15-L30), [`backend/gpt/client.py`](../../backend/gpt/client.py), [`backend/gpt/summarize.py`](../../backend/gpt/summarize.py)
- **Evidencia:**
  - `redact_text()` no cubre IPv6 privadas/loopback/link-local (`::1`, `fc00::/7`, `fe80::/10`), cadenas de conexión no-HTTP (`postgresql://`, `redis://`, `amqp://`), claves privadas PEM ni secretos en JSON (`"password": "..."`).
  - `RedactingJSONFormatter.format()` ignora `record.exc_info`.
  - La ruta CLI Groq (`backend/gpt/`) carece de DLP post-LLM, medición de tokens/presupuesto, configuración de timeout/reintentos y consulta a `organization.external_ai_policy`.

### [BAJO / EDGE] H-06 — Edge cases en criptografía, RLS, presupuesto, transporte, CLI y Dockerfile
- [`backend/application/documents.py:179-182`](../../backend/application/documents.py#L179-L182): `decrypt_evidence()` captura solo `InvalidTag` (no `ValueError` como `decrypt()`).
- [`backend/migrations/versions/0013_analysis_lifecycle.py:51-52`](../../backend/migrations/versions/0013_analysis_lifecycle.py#L51-L52): políticas RLS de `analysis_cancellation` omiten `TO pentest_agent_runtime`.
- [`backend/migrations/versions/0023_security_audit_log.py:46-48`](../../backend/migrations/versions/0023_security_audit_log.py#L46-L48): `next_audit_chain_head` declarada `STABLE` en lugar de `VOLATILE`; integridad del hash encadenado aplicada solo en Python sin trigger en BD.
- [`backend/domain/budget.py:127-142`](../../backend/domain/budget.py#L127-L142): excepción en `receive()` no reembolsa bytes reservados; `DnsResolver` no contabiliza bytes DNS TCP.
- **Rate limiting:** Nginx (`deploy/gateway.conf`) solo limita `/api/v1/(auth/local/|bootstrap/)`; no hay rate limiting por tenant/usuario en la API.
- **Tablas huérfanas:** `pentest_agent.scope` (`0001`) en desuso; `pentest_agent.assessment_plan_outbox` (`0004`) sin consumidor.
- **CLI incompleto:** Faltan subcomandos para permisos de evidencia, análisis offline, revisiones, membresías y Kill Switch; `auth login` bloqueado en Windows nativo (`os.name != "posix"`).
- **Dockerfile:** [`deploy/Dockerfile`](../../deploy/Dockerfile) aún usa `python:3.10-slim` (EOL recomendado a `python:3.14-slim` en `RELEASE_READINESS.md`).
- **Deriva documental menor:** Rutas previas a refactorización en `CONTRIBUTING.md`, `docs/DEVELOPMENT.md`, `docs/OPERATIONS.md` y `README.md`.

---

## 3. Matriz de Capacidades: Implementado vs. Parcial vs. Faltante

| Capacidad solicitada | Estado real | Qué existe ya (no duplicar) | Brecha real a cubrir |
|---|---|---|---|
| **1. Tactical Memory Zero-PII** | **Faltante (10%)** | `redaction.py`, `build_orange_learning_card` (puro, sin BD). | Modelo de datos con RLS, pipeline Zero-PII en 4 compuertas, cuarentena/promoción, correlación histórica, decay/TTL, integración segura en prompts. |
| **2. War Room (Tiempo real)** | **Faltante (15%)** | `analysis_event`, `assessment_plan_event`, `security_audit_event`, `assessment_plan_outbox` (sin consumidor), polling en UI. | Bus de eventos unificado + SSE autenticado, instrumentación OpenTelemetry local, métricas de tokens/latencia/errores, vista War Room WCAG 2.2 AA para 9 especialidades. |
| **3. HITL, Fail-Closed y Budget** | **Parcial (65%)** | `policy.py`, `budget.py`, `infra/analyses.py` (reservas PG), `organization_stop_event`, cancelación 2 pasos, RBAC 4 roles. | Fix `pilot_auth` lockout, Kill Switch por proyecto, pausa/reanudación de análisis, presupuesto de inferencia en todas las rutas (incluido Groq/local), hardening concurrencia y recovery. |
| **4. Chain of Custody** | **Parcial (40%)** | `DocumentCipher` (AES-256-GCM + AAD + `key_id`), `security_audit_event` SHA-256 chain, `report_digest` + `ETag`. | Tabla `evidence_custody_event` inmutable con trigger, firmas Ed25519, manifiestos JCS verificables offline vía CLI, linaje `original/redacted/derived`, sellado temporal local/RFC 3161 opcional, fix `legal_hold` en purga. |
| **5. GREEN Team Defensivo** | **Parcial (20%)** | `compare_green_remediation` (comparador puro), `offline-proposals-v1` (solo White), `CapturePair` & `SARIF 2.1.0`. | Esquema `defensive-artifacts-v1`, sintetizadores Sigma/WAF/Nginx/Hardening en estado `draft`, validadores sintácticos/semánticos y pruebas sintéticas, aprobación cuatro ojos, mapeo MITRE D3FEND. |
| **6. Security Hardening & Testing** | **Parcial (55%)** | 216 unit tests herméticos, 7 integration tests PG17 RLS, Bandit/Gitleaks/pip-audit. | Property-based testing (`Hypothesis`), fuzzing controlado, `Schemathesis`, tests dedicados de edge cases (`evaluate_scope`, `scope_review`, concurrencia, RLS pool, tamper evidencia, prompt injection). |
| **7. Integración 9 Especialidades** | **Parcial (50%)** | Catálogo de 10 modos, funciones puras en `team_capabilities.py`, renderers HTML y React para los 9 equipos. | Ingestión de evidencias + RLS + UI + CLI + War Room + Tactical Memory unificados para las 9 especialidades (incluyendo Red, Orange, Green, Black, Gold y botón Yellow). |
| **8. Gobernanza & Release** | **Parcial (70%)** | `BLK-ENG-001`, 12 skills, `schema-pii-catalog.yaml`, `DPIA_ISO29134.md`, `GOVERNANCE_TRACKER.md`. | Actualización de DPIA/catálogo PII para nuevas tablas, corrección de deriva documental, cierre de `KF-T14`/`KF-T15` con firma humana. |
