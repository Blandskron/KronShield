# 07 — Roadmap Detallado por Ciclos y Tareas (Ciclos 0 a 4)

> **Principio de diseño:** Cada tarea es atómica, independiente, verificable y apta para una Pull Request bajo `BLK-ENG-001` (Squash merge a `main`, gates `G1`–`G5`).  
> **Flujo de seguimiento:** `Por hacer → En progreso → Presentar → Terminado` (en `Presentar`, un mantenedor humano revisa, acepta o rechaza el trabajo de humanos o agentes).

---

## Ciclo 0 — Investigación, Auditoría y Arquitectura Objetivo

### `EVO-C0-01` — Aprobación formal del paquete documental, ADRs (`ADR-EVO-001`–`010`) y corrección de deriva documental
- **Título y descripción:** Revisar y aprobar el informe técnico, la auditoría E2E, los 10 ADRs propuestos y corregir la deriva de rutas en `CONTRIBUTING.md`, `docs/DEVELOPMENT.md`, `docs/OPERATIONS.md` y `README.md`.
- **Problema que resuelve:** Evita implementar funcionalidades sobre supuestos no validados y corrige comandos desactualizados tras la reorganización a `backend/` y `deploy/` (PR #7).
- **Investigación y justificación técnica:** La auditoría verificó comandos obsoletos (`flake8 adapters ...`, `pytest integration`, `docker compose` sin `-f deploy/compose.yaml`, `feat/` en vez de `feature/`) que confunden a nuevos colaboradores.
- **Estado actual verificado:** Documentos de evolución generados en `docs/evolution/` y `docs/adr/EVOLUTION_ADRS.md`; deriva confirmada en `CONTRIBUTING.md:13,18`, `docs/DEVELOPMENT.md:31,36`, `docs/OPERATIONS.md:8-10,41-81`, `README.md:78-102`.
- **Solución propuesta:** Sesión de aprobación humana de `ADR-EVO-001`–`010`, promoción de los ADRs aprobados a `docs/adr/README.md` y PR exclusiva `docs/fix-doc-paths` para sincronizar comandos.
- **Alcance y exclusiones:** Incluye solo documentación y gobernanza; excluye código productivo, migraciones y contratos API.
- **Prioridad y complejidad:** P0 (Bloqueante) · Complejidad: Baja (S).
- **Dependencias y tareas bloqueantes:** Ninguna; desbloquea Ciclos 1–8.
- **Archivos y componentes afectados:** `docs/adr/README.md`, `docs/adr/EVOLUTION_ADRS.md`, `CONTRIBUTING.md`, `docs/DEVELOPMENT.md`, `docs/OPERATIONS.md`, `README.md`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Ninguno.
- **Consideraciones de seguridad y privacidad:** Mantener `execution: disabled` y no declarar cumplimiento normativo sin evidencia.
- **Criterios de aceptación verificables:** 1) Los 10 ADRs tienen decisión explícita (`Aprobado`/`Rechazado`/`Diferido`). 2) Todos los comandos documentados en `README.md`, `DEVELOPMENT.md` y `OPERATIONS.md` coinciden con `.github/workflows/python-app.yml`.
- **Pruebas aplicables:** Revisión editorial + validación de enlaces Markdown y ejecución en seco de comandos CLI/CI documentados.
- **Documentación que deberá actualizarse:** `docs/adr/README.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** `git revert` del commit squash en PR.
- **Quality Gates:** G1 (Conventional Commits), G2 (sin secretos), G5 (revisión humana).
- **Perfil de colaborador requerido:** Mantenedor / Arquitecto de Seguridad.
- **Posibilidad de ejecución paralela:** Secuencial al inicio (la corrección de rutas puede correr en paralelo a la revisión de ADRs).
- **Definition of Done:** ADRs aprobados, deriva documental corregida, PR squash-merged en `main`.

---

## Ciclo 1 — Security Hardening, Autorización y Edge Cases

### `EVO-C1-01` — Corrección crítica del lockout de cuentas Pilot y hardening de `DocumentCipher.decrypt_evidence`
- **Título y descripción:** Garantizar persistencia atómica de `failed_attempts`/`locked_until` en `PilotStore.authenticate()` y uniformar captura de `ValueError` en `DocumentCipher.decrypt_evidence()`.
- **Problema que resuelve:** Hallazgos `H-01` (CRÍTICO: rollback de SQLAlchemy anula el bloqueo anti-fuerza bruta `PRIV-010`) y `H-06` (`decrypt_evidence()` no captura `ValueError` ante nonce/digest corrupto).
- **Investigación y justificación técnica:** OWASP ASVS 5.0 V2 (protección contra fuerza bruta) y V6 (manejo fail-closed de errores criptográficos).
- **Estado actual verificado:** En `backend/infra/pilot_auth.py:66-88`, `raise AccessError(401, "invalid_credentials")` se lanza dentro de `with self.engine.begin()`, revertiendo el `UPDATE`. En `backend/application/documents.py:179-182`, solo se captura `InvalidTag`.
- **Solución propuesta:** Capturar el resultado fallido dentro de la transacción, salir de `with self.engine.begin()` para confirmar el `UPDATE`, y lanzar `AccessError(401, "invalid_credentials")` fuera del bloque. En `decrypt_evidence()`, capturar `(InvalidTag, ValueError)` devolviendo `AccessError(503, "evidence_unavailable")`.
- **Alcance y exclusiones:** Solo `pilot_auth.py`, `documents.py` y pruebas; no cambia esquemas DB ni API.
- **Prioridad y complejidad:** P0 (Crítico) · Complejidad: Baja (S).
- **Dependencias y tareas bloqueantes:** Ninguna (puede ejecutarse de inmediato).
- **Archivos y componentes afectados:** `backend/infra/pilot_auth.py`, `backend/application/documents.py`, `backend/integration/test_postgres_tenancy.py`, `backend/tests/test_documents.py`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Ninguno (mantiene respuestas 401/429/503 existentes).
- **Consideraciones de seguridad y privacidad:** Evitar enumeración de usuarios (mismo mensaje 401) y registrar evento `pilot_account_locked` en `security_audit_event` sin exponer contraseñas.
- **Criterios de aceptación verificables:** 1) Tras 5 intentos fallidos reales contra PG17, `failed_attempts == 5` y `locked_until > now()` persisten en BD y el 6.º intento retorna `429 account_locked`. 2) Nonce de longitud inválida en `decrypt_evidence` retorna `AccessError(503, "evidence_unavailable")`.
- **Pruebas aplicables:** Unitaria en `test_documents.py`; integración real PG17 en `backend/integration/test_postgres_tenancy.py`; regresión de login exitoso reiniciando `failed_attempts = 0`.
- **Documentación que deberá actualizarse:** `CHANGELOG.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `pytest backend/integration`, `bandit`, `gitleaks`.
- **Perfil de colaborador requerido:** Backend Security Engineer (Python/SQLAlchemy/PostgreSQL).
- **Posibilidad de ejecución paralela:** Alta (independiente de `EVO-C1-02`, `EVO-C1-03`, `EVO-C1-04`).
- **Definition of Done:** PR aprobada con test de integración PG17 demostrando persistencia del lockout y CI 8/8 verde.

### `EVO-C1-02` — Reparación de `scope_review._scope_rule()` y saneamiento de RLS (`0013` y `0023`)
- **Título y descripción:** Propagar `attribution`, `third_party_id`, `methods` y `techniques` en `scope_review._scope_rule()`, corregir `document_reference=None` y emitir migración `0024` de saneamiento RLS (`0013` `TO pentest_agent_runtime`, `0023` `VOLATILE`, fix `legal_hold` en `sweep_evidence_retention`).
- **Problema que resuelve:** Hallazgos `H-02` (ALTO: purga ignora `legal_hold`), `H-03` (MEDIO: reglas `third_party`/`shared` inalcanzables) y `H-06` (políticas RLS menores).
- **Investigación y justificación técnica:** Aislamiento multi-tenant estricto (`D4`), retención legal (GDPR Art. 17.3.e / Ley 21.719) y exactitud determinista en `evaluate_scope`.
- **Estado actual verificado:** `backend/application/scope_review.py:25-37,56`; `0009_evidence_retention.py:92-109`; `0013_analysis_lifecycle.py:51-52`; `0023_security_audit_log.py:46-48`.
- **Solución propuesta:** Mapear explícitamente todos los campos de `ScopeRule` en `_scope_rule()`; manejar `document_evidence_id is None` sin convertir a `"None"`; migración Alembic `0024_rls_and_retention_hardening` que añade `p.legal_hold = false` en `sweep_evidence_retention()`, explicita `TO pentest_agent_runtime` en `analysis_cancellation`, cambia `next_audit_chain_head` a `VOLATILE`, y actualiza `SCHEMA_REVISION`.
- **Alcance y exclusiones:** Incluye migración `0024` y `scope_review.py`; no elimina todavía `pentest_agent.scope` (se marca deprecada).
- **Prioridad y complejidad:** P0 (Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** Requiere aprobación humana explícita (regla 6 de `AGENTS.md`: cambio de políticas RLS/migración).
- **Archivos y componentes afectados:** `backend/application/scope_review.py`, `backend/migrations/versions/0024_rls_and_retention_hardening.py`, `backend/adapters/api/contract.py`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** BD: nueva migración `0024`; API: `SCHEMA_REVISION` actualizado (sin breaking changes en OpenAPI v1).
- **Consideraciones de seguridad y privacidad:** Preserva `ENABLE + FORCE RLS` en todas las tablas y garantiza que proyectos con `legal_hold=true` jamás pierdan evidencias al ejecutar `sweep_all_retention()`.
- **Criterios de aceptación verificables:** 1) `scope_review.review()` autoriza targets `third_party` cuando existe regla `ALLOW` con `third_party_id` coincidente y deniega si hay conflicto `DENY`. 2) `sweep_all_retention()` conserva `evidence_projection` cuando `project.legal_hold = true` y purga cuando es `false`. 3) `pytest backend/integration/test_pii_catalog.py` pasa 100%.
- **Pruebas aplicables:** Unitarias en `test_scope_review.py`, `test_policy.py`; integración PG17 en `test_postgres_tenancy.py` y `test_pii_catalog.py`.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `CHANGELOG.md`.
- **Estrategia de rollback:** Downgrade de migración `0024` + `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `pytest backend/integration`, `contracts.export --check`, `oasdiff`.
- **Perfil de colaborador requerido:** Backend / PostgreSQL Security Engineer.
- **Posibilidad de ejecución paralela:** Media (coordina `SCHEMA_REVISION` secuencialmente con otras migraciones).
- **Definition of Done:** Aprobación humana registrada, migración idempotente probada en PG17, catálogo PII actualizado, CI verde.

### `EVO-C1-03` — Endurecimiento DLP (`redaction.py`) y preservación redactada de trazas en `logger.py`
- **Título y descripción:** Ampliar `application/redaction.py` para redactar IPv6 privadas/loopback/link-local, URIs de bases de datos/colas, claves privadas PEM y secretos en JSON; corregir `RedactingJSONFormatter` para formatear y redactar `exc_info`.
- **Problema que resuelve:** Hallazgo `H-05` (brechas de DLP y pérdida silenciosa de excepciones en logs estructurados).
- **Investigación y justificación técnica:** OWASP `LLM02:2025`, GDPR Art. 5.1.c (minimización) y prerrequisito indispensable para Tactical Memory Zero-PII (Ciclo 5) y War Room (Ciclo 4).
- **Estado actual verificado:** `backend/application/redaction.py:10-240` solo redacta IPv4 privadas y `https?://`; `backend/core/logger.py:15-30` ignora `record.exc_info`.
- **Solución propuesta:** Añadir patrones deterministas compilados para IPv6 (`::1`, `fc00::/7`, `fe80::/10`), URIs (`postgresql`, `postgres`, `redis`, `rediss`, `amqp`, `amqps`, `mongodb`, `mysql`), bloques `-----BEGIN ... PRIVATE KEY-----` y claves JSON sensibles (`password`, `secret`, `token`, `api_key`, `private_key`). En `RedactingJSONFormatter`, incluir campo `exception` pasado obligatoriamente por `redact_text()`.
- **Alcance y exclusiones:** Solo redacción determinista en Python; no introduce modelos NER externos.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** Ninguna (pronta ejecución; bloquea Ciclo 4 y Ciclo 5).
- **Archivos y componentes afectados:** `backend/application/redaction.py`, `backend/core/logger.py`, `backend/tests/test_redaction.py`, `backend/tests/test_logging.py`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Ninguno.
- **Consideraciones de seguridad y privacidad:** Todas las cadenas de prueba deben construirse dinámicamente (regla 4 de `AGENTS.md`) para no disparar falsos positivos en `gitleaks`.
- **Criterios de aceptación verificables:** 1) 100% de los nuevos patrones son redactados con marcadores `[REDACTED_*]` y contabilizados en `RedactionStats`. 2) `logger.exception()` emite campo `exception` completamente redactado sin exponer credenciales en stack traces.
- **Pruebas aplicables:** Unitarias sintéticas dinámicas + property-based (`Hypothesis` en `EVO-C1-04`) garantizando ausencia de ReDoS (<5 ms por 64 KiB).
- **Documentación que deberá actualizarse:** `docs/DEVELOPMENT.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `gitleaks`, `bandit`.
- **Perfil de colaborador requerido:** Security / Python Engineer (apto para contribución Open Source).
- **Posibilidad de ejecución paralela:** Alta.
- **Definition of Done:** Pruebas herméticas sin falsos positivos de `gitleaks`, benchmark anti-ReDoS verde, PR revisada.

### `EVO-C1-04` — Suite de Property-Based Testing (`Hypothesis`), Edge Cases de Seguridad y Fuzzing de Contrato (`Schemathesis`)
- **Título y descripción:** Incorporar `hypothesis` y `schemathesis` en `dev` y crear suites herméticas de edge cases para canonicalización, `evaluate_scope`, exclusiones multinivel, conflictos de políticas, concurrencia, tamper de evidencias, `sarif.read_report` y contrato OpenAPI v1.
- **Problema que resuelve:** Ausencia total de property-based testing y fuzzing verificada en auditoría; cubre todos los vectores del punto 6 del requerimiento.
- **Investigación y justificación técnica:** `ADR-EVO-008`, NIST SSDF `PW.8`/`RV.1`, OWASP ASVS 5.0 V5.
- **Estado actual verificado:** `pyproject.toml:31-32` solo tiene `flake8` y `pytest`; cero uso de `hypothesis` o `schemathesis`.
- **Solución propuesta:** Añadir `hypothesis>=6.100` y `schemathesis>=3.30` al grupo `dev` (`uv.lock`), configurar perfil determinista (`derandomize=True, database=None, max_examples=100` en CI), y crear `backend/tests/test_security_properties.py` + `backend/tests/test_openapi_fuzz.py` cubriendo: IDNA/Punycode, `::ffff:127.0.0.1`, zone IDs, homóglifos/NFKC, exclusiones DENY>ALLOW, expiración en borde exacto, concurrencia de `ExecutionBudget`, tamper de SHA-256/AAD, y fuzzing ASGI offline.
- **Alcance y exclusiones:** 100% hermético (sin red, sockets bloqueados en `conftest.py`); excluye fuzzing contra instancias reales.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** Se beneficia de `EVO-C1-01`–`03`, pero puede iniciar inmediatamente en rama paralela.
- **Archivos y componentes afectados:** `pyproject.toml`, `uv.lock`, `backend/tests/test_security_properties.py`, `backend/tests/test_openapi_fuzz.py`, `.github/workflows/python-app.yml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** CI añade paso determinista de propiedades; sin cambios en runtime productivo.
- **Consideraciones de seguridad y privacidad:** Exclusivamente datos sintéticos generados por estrategias Hypothesis.
- **Criterios de aceptación verificables:** 1) Ejecución completa en <30 s sin acceso a red en Windows y Ubuntu. 2) Cubre las 13 categorías de edge cases del punto 6 con invariantes fail-closed demostrables.
- **Pruebas aplicables:** Property-based, regresión de bugs encontrados, fuzzing ASGI contra `contracts/openapi-v1.json`.
- **Documentación que deberá actualizarse:** `docs/DEVELOPMENT.md`, `docs/evolution/11-testing-and-quality-gates.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `uv sync --locked`, `flake8`, `pytest`, `pip-audit`, CI 8/8 verde.
- **Perfil de colaborador requerido:** Security QA / Python Testing Engineer (**Línea Open Source #1**).
- **Posibilidad de ejecución paralela:** Muy alta.
- **Definition of Done:** Suite determinista verde en Linux y Windows, 0 fallos intermitentes, PR aprobada.

---

## Ciclo 2 — Execution Budget, Fail-Closed y Control Humano (HITL)

### `EVO-C2-01` — Kill Switch por Proyecto (`project_stop_event`) y Estado Pausa/Reanudación de Análisis
- **Título y descripción:** Añadir Kill Switch granular a nivel de proyecto (complementando `organization_stop_event`) y estados `paused`/`resumed` en `offline_analysis` con control RBAC (`approver`/`project_admin`/`org_admin`).
- **Problema que resuelve:** Hoy detener una operación problemática obliga a cancelar el análisis (destructivo) o activar el Kill Switch de toda la organización (afectando proyectos sanos).
- **Investigación y justificación técnica:** `ADR-EVO-004`, NIST AI RMF `MANAGE 2.4`, OWASP `LLM06:2025`.
- **Estado actual verificado:** Existe `organization_stop_event` (`0010_organization_stop.py`) y `analysis_cancellation` (`0013_analysis_lifecycle.py`), pero no `project_stop_event` ni pausa reversible.
- **Solución propuesta:** Migración `0025_project_stop_and_pause` con tabla `pentest_agent.project_stop_event` (`FORCE RLS`) y estados `paused` en `offline_analysis`; endpoints aditivos `GET/PUT /api/v1/projects/{project_id}/stop` (`If-Match`) y `PUT /api/v1/projects/{project_id}/analyses/{analysis_id}/pause` (con `action: pause | resume`, `reason`). `scope_review` y `PostgresDispatch.start/finish` verifican ambos Kill Switches y `paused` en modo fail-closed.
- **Alcance y exclusiones:** Solo endpoints aditivos v1 (cero breaking changes); preserva `execution: disabled`.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C1-02` (migración `0024`), aprobación humana para migración/RLS.
- **Archivos y componentes afectados:** `backend/migrations/versions/0025_project_stop_and_pause.py`, `backend/infra/engagements.py`, `backend/infra/analysis_dispatch.py`, `backend/adapters/api/engagements.py`, `backend/adapters/api/analyses.py`, `backend/adapters/api/contract.py`, `contracts/openapi-v1.json`, `frontend/src/api.generated.ts`, `frontend/src/features/offline-analysis.tsx`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** API: 3 operaciones aditivas; FE: botón Pausar/Reanudar y banner Kill Switch de proyecto; CLI: `project stop`; BD: tabla `project_stop_event`.
- **Consideraciones de seguridad y privacidad:** Separación RBAC (un `viewer` jamás pausa ni detiene; todo evento se registra en `security_audit_event`).
- **Criterios de aceptación verificables:** 1) Activar Kill Switch de proyecto bloquea nuevos planes y pasos en ese proyecto sin afectar otros proyectos de la misma org. 2) Pausar un análisis impide avanzar pasos y reanudar restaura el flujo desde el último checkpoint seguro. 3) `oasdiff` reporta 0 breaking changes.
- **Pruebas aplicables:** Unitarias de máquina de estados, integración PG17 (RLS + concurrencia pausa vs step), Playwright E2E + axe.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/OPERATIONS.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** Downgrade `0025` + `git revert`.
- **Quality Gates:** `contracts.export --check`, `oasdiff`, `npm run contract/build/test`, `pytest backend/integration`.
- **Perfil de colaborador requerido:** Full-stack Senior Engineer (FastAPI + PG17 + React).
- **Posibilidad de ejecución paralela:** Media (coordina migración `0025` con `EVO-C2-02`).
- **Definition of Done:** Contrato OpenAPI regenerado, catálogo PII al día, pruebas de concurrencia y UI verdes.

### `EVO-C2-02` — Presupuesto de Inferencia Unificado (Local + Groq), Hardening de `ExecutionBudget` y Rate Limiting API
- **Título y descripción:** Unificar presupuestos independientes de inferencia (tokens entrada/salida, llamadas, bytes, tiempo) tanto en `llama.cpp` como en `backend/gpt/` (Groq), conectar `backend/gpt/` con `ExternalAIPolicy` y DLP post-LLM, corregir reembolso de bytes en `ExecutionBudget.read()` y añadir rate limiting determinista por tenant/usuario en FastAPI.
- **Problema que resuelve:** Hallazgos `H-05`/`H-06` y riesgo `R-05`/`R-13`/`R-14` (`LLM10:2025` Unbounded Consumption).
- **Investigación y justificación técnica:** `ADR-EVO-004`, OWASP `LLM10:2025`, `config/config.yaml` (`execution` + nueva sección `inference_budget`).
- **Estado actual verificado:** `backend/domain/budget.py` no reembolsa en fallo de `receive()`; `backend/adapters/dns.py` no contabiliza bytes DNS TCP; `backend/gpt/client.py` descarta `response.usage` y carece de timeout/DLP post-LLM; FastAPI no tiene rate limiter.
- **Solución propuesta:** Añadir `InferenceBudget` determinista en `backend/domain/budget.py` (configurable en `config/config.yaml` con límites duros máximos), aplicarlo en `LocalProposalProvider` y `backend/gpt/summarize.py` (añadiendo DLP post-LLM y verificación `ExternalAIPolicy`), reembolsar bytes no leídos en `ExecutionBudget.read()` en excepción controlada, y añadir middleware de rate limiting por `(org_id, user_id, route_group)` respaldado por memoria local o Redis (ya en `compose.yaml`) devolviendo `429 rate_limited` con `Retry-After`.
- **Alcance y exclusiones:** Ningún LLM tiene acceso a modificar presupuestos; `execution: disabled` intacto.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** `EVO-C1-03` (DLP endurecido).
- **Archivos y componentes afectados:** `config/config.yaml`, `backend/core/settings.py`, `backend/domain/budget.py`, `backend/adapters/dns.py`, `backend/gpt/client.py`, `backend/gpt/summarize.py`, `backend/adapters/api/app.py`, `backend/tests/test_budget.py`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** API: headers `Retry-After` en 429; Config: sección `inference_budget` validada estrictamente en `settings.py`; Infra: sin nuevos contenedores.
- **Consideraciones de seguridad y privacidad:** Fail-closed si se agotan tokens, llamadas o tiempo; DLP aplicado antes y después del LLM externo.
- **Criterios de aceptación verificables:** 1) Superar el límite de tokens/llamadas aborta deterministamente antes o al liquidar con código tipado. 2) `backend/gpt/summarize.py` aplica DLP post-LLM y respeta timeout configurado. 3) Rate limiter retorna `429 application/problem+json` bajo ráfaga controlada.
- **Pruebas aplicables:** Unitarias (concurrencia multihilo en `test_budget.py`, mocks de Groq con `usage`), integración ASGI de rate limit.
- **Documentación que deberá actualizarse:** `docs/OPERATIONS.md`, `docs/DEVELOPMENT.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `contracts.export --check`, `bandit`.
- **Perfil de colaborador requerido:** Backend Security / Systems Engineer.
- **Posibilidad de ejecución paralela:** Alta respecto a `EVO-C2-01` (si no toca migraciones).
- **Definition of Done:** Límites verificados por pruebas deterministas sin participación del LLM, CI 8/8 verde.

---

## Ciclo 3 — Cadena de Custodia e Integridad de Evidencias (`Chain of Custody`)

### `EVO-C3-01` — Ledger de Custodia Inmutable (`evidence_custody_event`) y Linaje Diferenciado de Evidencias
- **Título y descripción:** Crear tabla append-only `pentest_agent.evidence_custody_event` con trigger PostgreSQL anti-UPDATE/DELETE, encadenamiento SHA-256 por organización/evidencia y clasificación explícita de linaje (`original_encrypted`, `redacted_projection`, `derived_conclusion`, `defensive_artifact_draft`, `published_report`).
- **Problema que resuelve:** Diferencia integridad criptográfica de procedencia y cadena de custodia continua (NIST SP 800-86, ISO/IEC 27037:2012), registrando ingestión, accesos, redacciones, transferencias, exportaciones y disposiciones.
- **Investigación y justificación técnica:** `ADR-EVO-005`; reutiliza patrón de `security_audit_event` (`0023`) pero reforzado con trigger de inmutabilidad en BD y sin almacenar PII (solo digests SHA-256 y UUIDs).
- **Estado actual verificado:** `evidence_projection` guarda `digest` y `key_id`, pero no existe historial cronológico encadenado de accesos/transformaciones/exportaciones ni distinción de linaje en BD.
- **Solución propuesta:** Migración `0026_chain_of_custody` con `evidence_custody_event` (`ENABLE + FORCE RLS`, solo `SELECT`/`INSERT` para `pentest_agent_runtime`, trigger `prevent_custody_mutation()`), servicio `backend/infra/custody.py` invocado desde `evidence.py`, `analyses.py`, `analysis_reviews.py` y `sweep_all_retention()`.
- **Alcance y exclusiones:** Sin almacenamiento de PII ni payloads crudos en `evidence_custody_event`; compatible con supresión DSAR.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C2-01` (migración `0025`), aprobación humana para migración/RLS.
- **Archivos y componentes afectados:** `backend/migrations/versions/0026_chain_of_custody.py`, `backend/infra/custody.py`, `backend/infra/evidence.py`, `backend/infra/analysis_reviews.py`, `backend/adapters/api/contract.py`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** BD: tabla `evidence_custody_event` + trigger; API: `GET /api/v1/projects/{project_id}/evidence-permissions/{permission_id}/custody` (aditivo).
- **Consideraciones de seguridad y privacidad:** Cero PII en custodia; al borrar evidencia por retención/DSAR se registra evento `evidence_disposed` manteniendo cadena íntegra.
- **Criterios de aceptación verificables:** 1) Cualquier `UPDATE`/`DELETE` sobre `evidence_custody_event` falla en PostgreSQL incluso para roles con permisos elevados. 2) `verify_custody_chain()` detecta cualquier alteración de orden o campo. 3) Flujo completo ingestión→redacción→análisis→publicación genera cadena completa con linajes diferenciados.
- **Pruebas aplicables:** Unitarias de cadena y linaje; integración PG17 probando trigger anti-mutación, RLS multi-tenant y compatibilidad con `erasure_user`/`sweep_all_retention`.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/OPERATIONS.md`.
- **Estrategia de rollback:** Downgrade `0026` + `git revert`.
- **Quality Gates:** `pytest backend/integration` (`test_pii_catalog.py`), `contracts.export --check`, `oasdiff`.
- **Perfil de colaborador requerido:** Backend / Cryptography & PostgreSQL Engineer.
- **Posibilidad de ejecución paralela:** Bloquea `EVO-C3-02`; paralelo con preparación de Ciclo 4/6 en lógica pura.
- **Definition of Done:** Trigger probado en PG17, catálogo PII actualizado, CI verde.

### `EVO-C3-02` — Manifiestos Verificables JCS (RFC 8785), Firmas Ed25519, Sellado Temporal y Verificador CLI Offline
- **Título y descripción:** Implementar generación de manifiestos de evidencia canónicos (`manifest-v1.json`, JCS RFC 8785) firmados con Ed25519 (`signing_key_id` rotado), sellado temporal local firmado (y RFC 3161 opt-in), y subcomando CLI `pentest-agent evidence verify-manifest` 100% offline.
- **Problema que resuelve:** Permite a un auditor externo verificar criptográficamente autenticidad, integridad y procedencia de un paquete de evidencias/reportes sin acceso a la base de datos de KronShield.
- **Investigación y justificación técnica:** `ADR-EVO-005`, ISO/IEC 27037:2012, RFC 8785 (JCS), Ed25519 vía `cryptography>=44` (ya instalado).
- **Estado actual verificado:** `deploy/pilot.py export-incident-bundle` solo calcula SHA-256 sin firma asimétrica; no existe verificador CLI independiente de manifiestos.
- **Solución propuesta:** Módulo puro `backend/application/custody_manifest.py` (canonicalización JCS, generación y verificación Ed25519 con keyring `signing_key_id`, soporte opcional RFC 3161 deshabilitado por defecto), endpoint `GET .../analyses/{analysis_id}/publication/manifest`, generación de clave Ed25519 en `deploy/pilot.py seed`, y CLI `pentest-agent evidence verify-manifest --manifest ... --public-key ...`.
- **Alcance y exclusiones:** Modo offline por defecto; RFC 3161 requiere configuración explícita opt-in y nunca se invoca en pruebas herméticas.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** `EVO-C3-01` (para embeber resumen de cadena de custodia en el manifiesto).
- **Archivos y componentes afectados:** `backend/application/custody_manifest.py`, `backend/adapters/api/analyses.py`, `backend/cli/evidence.py`, `backend/cli/entrypoint.py`, `deploy/pilot.py`, `contracts/openapi-v1.json`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** API: 1 endpoint GET aditivo; CLI: nuevo grupo `evidence verify-manifest`; Infra: `pilot.py seed` genera `signing-key.pem` (0o440).
- **Consideraciones de seguridad y privacidad:** Clave privada Ed25519 separada de `document-key` AES; verificación por clave pública sin exponer secretos.
- **Criterios de aceptación verificables:** 1) Manifiesto exportado pasa `verify-manifest` offline (código salida 0). 2) Alterar 1 byte del reporte, digest, timestamp o firma provoca fallo determinista (código salida no-cero) con diagnóstico claro.
- **Pruebas aplicables:** Unitarias de firma/rotación/tamper, CLI `CliRunner`, E2E en `pilot.spec.ts`.
- **Documentación que deberá actualizarse:** `docs/OPERATIONS.md`, `docs/DEVELOPMENT.md`, `README.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `contracts.export --check`, `oasdiff`, `bandit`.
- **Perfil de colaborador requerido:** Security / Cryptography Python Engineer.
- **Posibilidad de ejecución paralela:** La librería pura `custody_manifest.py` + CLI puede desarrollarse en paralelo a `EVO-C3-01`.
- **Definition of Done:** Verificación offline probada end-to-end, rotación de clave probada, CI verde.

---

## Ciclo 4 — Arquitectura de Eventos, Trazabilidad y War Room

### `EVO-C4-01` — Bus de Eventos Transaccional (`war_room_event`), Stream SSE Autenticado e Instrumentación OpenTelemetry Local
- **Título y descripción:** Unificar eventos operativos de las 9 especialidades en tabla outbox `pentest_agent.war_room_event` con `FORCE RLS` + `LISTEN/NOTIFY`, exponer stream SSE autenticado (`GET /api/v1/projects/{project_id}/war-room/stream`) con reconexión `Last-Event-ID`, y añadir trazabilidad OpenTelemetry opt-in con `RedactingSpanProcessor`.
- **Problema que resuelve:** Elimina polling ciego en la UI, provee correlación `traceparent`/`request_id`/`analysis_id`/`step_id` y métricas en tiempo real (latencia, errores, tokens, presupuestos) sin exponer CoT ni evidencias.
- **Investigación y justificación técnica:** `ADR-EVO-002`, `ADR-EVO-003`, NIST CSF 2.0 `DE.CM`, `sse-starlette` (BSD-3) + `opentelemetry-api/sdk` (Apache-2.0).
- **Estado actual verificado:** `assessment_plan_outbox` sin consumidor; sin SSE/WebSockets; sin OpenTelemetry; `deploy/gateway.conf` requiere bloque `proxy_buffering off` para SSE.
- **Solución propuesta:** Migración `0027_war_room_events` (`war_room_event` + índices por `(org_id, project_id, seq_id)`), hub SSE con cierre inmediato ante revocación de sesión o Kill Switch (`event: control_revoked`), lista blanca estricta de campos (prohibiendo prompts/CoT/cuerpos), ajuste en `deploy/gateway.conf` para `/war-room/stream`, y módulo `backend/core/telemetry.py` con OTel opt-in local.
- **Alcance y exclusiones:** Solo lectura en SSE (mutaciones continúan vía REST CSRF); sin colectores externos obligatorios.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C1-03` (DLP), `EVO-C2-01`/`02` (estados pausa/Kill Switch y métricas de tokens), `EVO-C3-01` (migración `0026`).
- **Archivos y componentes afectados:** `backend/migrations/versions/0027_war_room_events.py`, `backend/core/telemetry.py`, `backend/infra/war_room.py`, `backend/adapters/api/war_room.py`, `deploy/gateway.conf`, `pyproject.toml`, `uv.lock`, `contracts/openapi-v1.json`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** API: endpoints `/war-room/stream` y `/war-room/events` (cursor fallback); BD: `war_room_event`; Infra: `proxy_buffering off` en `gateway.conf`.
- **Consideraciones de seguridad y privacidad:** Bloqueo estricto de CoT, prompts, secretos y PII en eventos SSE y spans OTel; aislamiento RLS por proyecto/org.
- **Criterios de aceptación verificables:** 1) Eventos de inicio/fin/error/pausa/cancelación/aprobación llegan en <500 ms vía SSE con `Last-Event-ID` funcional. 2) Revocar sesión o activar Kill Switch cierra el stream inmediatamente. 3) Pruebas negativas confirman 0 fugas de prompts/secretos en payloads SSE y spans OTel.
- **Pruebas aplicables:** Unitarias de sanitización OTel/SSE, integración PG17 `LISTEN/NOTIFY` + aislamiento multi-tenant + revocación de stream.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/OPERATIONS.md`, `docs/DEVELOPMENT.md`.
- **Estrategia de rollback:** Downgrade `0027` + revertir bloque SSE en `gateway.conf` + `git revert`.
- **Quality Gates:** `contracts.export --check`, `oasdiff`, `pytest backend/integration`, `pip-audit`, `bandit`.
- **Perfil de colaborador requerido:** Senior Backend / Distributed Systems Engineer.
- **Posibilidad de ejecución paralela:** `backend/core/telemetry.py` puede implementarse en paralelo antes de la migración `0027`.
- **Definition of Done:** Stream SSE validado tras Nginx gateway en `pilot.spec.ts`, 0 fugas de datos, CI 8/8 verde.

### `EVO-C4-02` — Interfaz War Room Transversal (React 19 · Design System · WCAG 2.2 AA)
- **Título y descripción:** Construir la vista `#war-room` en el workspace React 19 consumiendo SSE (con fallback automático a cursor REST), mostrando procesos activos/bloqueados/pendientes, línea temporal de eventos e intervenciones humanas, justificaciones verificables (modelo/digest/citas/confianza) y medidores de presupuesto/tokens.
- **Problema que resuelve:** Provee un centro de operaciones unificado y humano-amigable para supervisar las 9 especialidades en tiempo real y actuar (pausar, cancelar, aprobar/rechazar) sin cambiar de pantalla.
- **Investigación y justificación técnica:** Design System de KronShield (`tokens.css`), heurísticas UX/UI, WCAG 2.2 AA (`aria-live="polite"` con throttling para no saturar lectores de pantalla, `prefers-reduced-motion`).
- **Estado actual verificado:** `frontend/src/workspace.tsx` tiene 9 pestañas pero ninguna vista de observabilidad transversal; `offline-analysis.tsx` usa polling local por análisis.
- **Solución propuesta:** Crear `frontend/src/features/war-room.tsx` y `frontend/src/features/war-room-stream.ts` (cliente `EventSource` con backoff, `Last-Event-ID`, y botón de pausa de feed), integrando tarjetas de estado de presupuesto, filtro por especialidad/correlación, inspector de justificación verificable (sin CoT) y controles HITL directos.
- **Alcance y exclusiones:** Sin librerías pesadas de gráficos que degraden rendimiento/accesibilidad; usa semántica HTML/CSS con `tokens.css`.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C4-01` (contrato SSE y REST de War Room).
- **Archivos y componentes afectados:** `frontend/src/workspace.tsx`, `frontend/src/features/war-room.tsx`, `frontend/src/features/war-room-stream.ts`, `frontend/src/api.generated.ts`, `frontend/tests/war-room.spec.ts`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Frontend únicamente (consumiendo contrato de `EVO-C4-01`).
- **Consideraciones de seguridad y privacidad:** Escape estricto de datos de eventos, limpieza de estado al cambiar de organización/proyecto o cerrar sesión.
- **Criterios de aceptación verificables:** 1) Renderiza eventos SSE en vivo y recupera historial tras desconexión simulada. 2) 0 violaciones `@axe-core/playwright` (`wcag22aa`) en `320/360/768/1440px` en temas `dark` y `light`. 3) Cambio de proyecto cancela y cierra el `EventSource` anterior sin condiciones de carrera.
- **Pruebas aplicables:** Playwright E2E + axe (`frontend/tests/war-room.spec.ts`), pruebas de reconexión y cancelación en cambio de proyecto.
- **Documentación que deberá actualizarse:** `docs/DEVELOPMENT.md`, `README.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `npm run contract`, `npm run build`, `npm test` (Playwright + axe).
- **Perfil de colaborador requerido:** Frontend Engineer (React 19, TypeScript, A11y).
- **Posibilidad de ejecución paralela:** Puede avanzar en paralelo contra mocks SSE apenas se congele el contrato en `EVO-C4-01`.
- **Definition of Done:** 0 violaciones WCAG 2.2 AA, responsive verificado, CI `web-contract` verde.
