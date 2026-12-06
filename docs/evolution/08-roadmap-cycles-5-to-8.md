# 08 — Roadmap Detallado por Ciclos y Tareas (Ciclos 5 a 8)

> Continuación de [`07-roadmap-cycles-0-to-4.md`](./07-roadmap-cycles-0-to-4.md). Todas las tareas mantienen el formato obligatorio de 20 campos apto para Pull Requests bajo `BLK-ENG-001`.

---

## Ciclo 5 — Tactical Memory y Tactical Learning Zero-PII

### `EVO-C5-01` — Motor Zero-PII en 4 Compuertas y Modelo de Datos de Tactical Memory (`tactical_pattern`)
- **Título y descripción:** Diseñar e implementar el esquema relacional de Tactical Memory en PostgreSQL 17 (`tactical_pattern`, `tactical_observation_link`, `tactical_feedback`) con `FORCE RLS`, FTS `tsvector` + `pg_trgm`, TTL/decay y el pipeline determinista Zero-PII en 4 compuertas (minimización, DLP endurecido, verificador fail-closed post-redacción y cuarentena `candidate`).
- **Problema que resuelve:** Habilita correlación histórica de evidencias, falsos positivos y patrones de fricción (`403`/`429`, superficies estáticas, características tecnológicas) reduciendo ruido sin almacenar PII ni permitir contaminación directa.
- **Investigación y justificación técnica:** `ADR-EVO-001`, OWASP `LLM01`/`LLM02`/`LLM04`/`LLM08:2025`, GDPR Arts. 5 y 25, Ley 21.719.
- **Estado actual verificado:** Solo existe `build_orange_learning_card` en memoria (`backend/application/team_capabilities.py`); cero persistencia táctica en BD.
- **Solución propuesta:** Migración `0028_tactical_memory` (`FORCE RLS` estricto por `organization_id` y `project_id`), módulo puro `backend/application/tactical_memory.py` (compuertas A–D, esquemas cerrados `extra="forbid"`, detector de residuales/entropía fail-closed, guarda anti-evasión que prohíbe recomendaciones de bypass), y repositorio `backend/infra/tactical_memory.py` integrado con `sweep_all_retention()` (respetando `legal_hold`).
- **Alcance y exclusiones:** Sin embeddings ni `pgvector` en esta fase (diferido tras DPIA); cero compartición entre organizaciones; promoción cross-project deshabilitada por defecto.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C1-03` (DLP endurecido), `EVO-C4-01` (migración `0027`), aprobación humana de migración/RLS y actualización DPIA.
- **Archivos y componentes afectados:** `backend/migrations/versions/0028_tactical_memory.py`, `backend/application/tactical_memory.py`, `backend/infra/tactical_memory.py`, `backend/adapters/api/contract.py`, `docs/compliance/schema-pii-catalog.yaml`, `docs/compliance/DPIA_ISO29134.md`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** BD: 3 tablas con `FORCE RLS` + extensión `sweep_all_retention()`; API/FE en `EVO-C5-02`.
- **Consideraciones de seguridad y privacidad:** Fail-closed si el verificador Zero-PII detecta cualquier residual; `candidate` nunca se inyecta en prompts; procedencia obligatoria (`source_analysis_id`, `source_evidence_digest`).
- **Criterios de aceptación verificables:** 1) Candidatos con PII sintética residual, IPv4/6 no anonimizada o alta entropía son rechazados sin persistirse. 2) Aislamiento RLS impide leer patrones de otra org o proyecto. 3) Patrones vencidos (`expires_at < now()`) son purgados por `sweep_all_retention()` salvo `legal_hold = true`.
- **Pruebas aplicables:** Unitarias + `Hypothesis` sobre compuertas Zero-PII y anti-evasión; integración PG17 (RLS multi-tenant/multi-proyecto, retención, DSAR).
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/compliance/DPIA_ISO29134.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** Downgrade `0028` + `git revert`.
- **Quality Gates:** `pytest backend/integration` (`test_pii_catalog.py`), `flake8`, `bandit`, `gitleaks`.
- **Perfil de colaborador requerido:** Security & Privacy Backend Engineer (**Línea Open Source #2** para módulo puro `application/tactical_memory.py`).
- **Posibilidad de ejecución paralela:** Alta para el módulo puro de 4 compuertas + pruebas Hypothesis (antes de la migración `0028`).
- **Definition of Done:** 4 compuertas verificadas con pruebas adversarias, RLS probado en PG17, DPIA y catálogo PII actualizados.

### `EVO-C5-02` — API, UI de Cuarentena/Promoción y Recuperación Segura en `offline-proposals-v1`
- **Título y descripción:** Exponer endpoints REST de Tactical Memory (consulta, feedback de falso positivo, promoción/revocación humana `candidate -> verified | revoked`), construir panel de gestión en React 19 y conectar recuperación tipada (hechos estructurados, nunca instrucciones) en `analysis_proposals.py` y `analysis_dispatch.py`.
- **Problema que resuelve:** Cierra el ciclo de aprendizaje táctico permitiendo contextualizar nuevos análisis y suprimir ruido redundante bajo supervisión humana sin riesgo de prompt injection indirecta (`T1698`).
- **Investigación y justificación técnica:** `ADR-EVO-001`, OWASP `LLM01:2025`, MITRE ATT&CK `T1698`.
- **Estado actual verificado:** `backend/application/analysis_proposals.py` solo recibe evidencias del análisis actual sin contexto histórico.
- **Solución propuesta:** Endpoints aditivos bajo `/api/v1/projects/{project_id}/tactical-memory` (`GET`, `POST /feedback`, `PUT /{pattern_id}/decision` con RBAC `approver`, `DELETE /{pattern_id}`), inyección de hasta N hechos `verified` estructurados dentro del presupuesto de tokens en `prepare_proposal()` con delimitadores estrictos y verificación de citas intacta, y vista `#memoria` (o subpestaña en `#planificador`) con WCAG 2.2 AA.
- **Alcance y exclusiones:** Nunca inyecta registros `candidate` ni `revoked`; nunca genera sugerencias de evasión WAF/429.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C5-01`.
- **Archivos y componentes afectados:** `backend/adapters/api/tactical_memory.py`, `backend/application/analysis_proposals.py`, `backend/application/analysis_dispatch.py`, `contracts/openapi-v1.json`, `frontend/src/features/tactical-memory.tsx`, `frontend/src/workspace.tsx`, `frontend/tests/tactical-memory.spec.ts`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** API: 4 endpoints aditivos; FE: panel de cuarentena/promoción/revocación; CLI: `memory list` / `memory revoke`.
- **Consideraciones de seguridad y privacidad:** Pruebas negativas de prompt injection indirecta (`T1698`) demostrando que texto malicioso en hechos tácticos no altera esquema de salida ni citas.
- **Criterios de aceptación verificables:** 1) Un patrón promovido a `verified` reduce falsos positivos repetidos en un segundo análisis sintético y aparece citado por `pattern_id`. 2) Un patrón `candidate` o `revoked` nunca se recupera para inferencia. 3) 0 violaciones axe WCAG 2.2 AA.
- **Pruebas aplicables:** Unitarias de prompt injection `T1698`, integración PG17, Playwright E2E + axe.
- **Documentación que deberá actualizarse:** `docs/DEVELOPMENT.md`, `docs/compliance/DPIA_ISO29134.md`, aviso ISO 29184.
- **Estrategia de rollback:** Feature flag / `git revert` en PR.
- **Quality Gates:** `contracts.export --check`, `oasdiff`, `npm run contract/build/test`, `pytest`.
- **Perfil de colaborador requerido:** Full-stack / AI Security Engineer.
- **Posibilidad de ejecución paralela:** Media (UI puede desarrollarse en paralelo con mocks tras congelar OpenAPI).
- **Definition of Done:** Ciclo completo cuarentena→promoción→contextualización→revocación probado y verde en CI.

---

## Ciclo 6 — Sintetizador de Artefactos Defensivos GREEN Team

### `EVO-C6-01` — Motor Determinista `defensive-artifacts-v1` y Validadores Sintácticos/Semánticos Offline (Sigma, WAF, Nginx, Hardening)
- **Título y descripción:** Crear el motor puro `backend/application/green_synthesizer.py` y los validadores offline `backend/application/green_validators.py` para sintetizar y validar reglas Sigma (Sigma Spec 2.0), propuestas WAF SecLang, configuraciones Nginx (`crossplane`) y guías de hardening a partir de `CapturePair`, `SARIF 2.1.0` y `EventBatch` verificados.
- **Problema que resuelve:** Evoluciona GREEN Team más allá de `compare_green_remediation` hacia la generación verificable y segura de artefactos defensivos listos para revisión humana.
- **Investigación y justificación técnica:** `ADR-EVO-006`, MITRE D3FEND 1.6.0, Sigma Spec 2.0 (Public Domain), `nginxinc/crossplane` (Apache-2.0), OWASP `LLM05:2025`.
- **Estado actual verificado:** `team_capabilities.py` solo tiene `compare_green_remediation`; `offline-proposals-v1` solo cubre `ControlObservation` (White).
- **Solución propuesta:** Modelos Pydantic v2 `DefensiveArtifactDraft` (`extra="forbid"`, `status="draft"`, procedencia, evidencias, justificación, versión, confianza, limitaciones, `mitre_d3fend_ids`, `synthetic_validation_report`); sintetizadores deterministas por tipo de hallazgo; validadores offline: 1) Sigma Spec 2.0 + evaluación contra `EventBatch` sintético; 2) Parser SecLang (ID `900000–999999`, detector anti-ReDoS, prueba contra `CapturePair` bloqueando ataque y permitiendo baseline); 3) AST Nginx vía `crossplane` + lint anti-directivas inseguras (`autoindex on`, TLS < 1.2, `add_header` sin `always`, CSP débil); 4) Hardening mapeado a ASVS 5.0 / D3FEND.
- **Alcance y exclusiones:** 100% offline y puro (sin BD ni despliegue); `pySigma` queda solo como extra opcional (`green-sigma`).
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** Ninguna para el núcleo puro (puede iniciar inmediatamente como **Línea Open Source #3**).
- **Archivos y componentes afectados:** `backend/application/green_synthesizer.py`, `backend/application/green_validators.py`, `pyproject.toml`, `uv.lock`, `backend/tests/test_green_synthesizer.py`, `backend/tests/test_green_validators.py`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Dependencia `crossplane` (Apache-2.0) en `pyproject.toml`; sin cambios BD/API en esta tarea.
- **Consideraciones de seguridad y privacidad:** Todo artefacto nace en `draft`; cualquier regla con ReDoS, directiva Nginx insegura o fallo en prueba sintética queda bloqueada y no puede pasar a revisión.
- **Criterios de aceptación verificables:** 1) Genera artefactos válidos para los 4 tipos desde fixtures `CapturePair` y `SARIF` sintéticos. 2) Rechaza deterministamente regex catastróficos (ReDoS), directivas Nginx inseguras y reglas Sigma malformadas. 3) 100% hermético sin red.
- **Pruebas aplicables:** Unitarias, `Hypothesis` sobre validadores SecLang/Sigma/Nginx, pruebas de regresión con corpus sintético positivo y negativo.
- **Documentación que deberá actualizarse:** `docs/DEVELOPMENT.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `flake8`, `pytest`, `pip-audit`, `bandit`.
- **Perfil de colaborador requerido:** Detection Engineering / Defensive Security Python Developer (**Línea Open Source #3**).
- **Posibilidad de ejecución paralela:** Muy alta (módulo puro independiente de migraciones).
- **Definition of Done:** 4 tipos de artefactos y validadores cubiertos con >90% cobertura de ramas críticas, CI verde.

### `EVO-C6-02` — Persistencia `defensive_artifact`, Refinamiento Asistido `llama.cpp`, Revisión 4 Ojos y UI GREEN Team
- **Título y descripción:** Persistir artefactos defensivos en `pentest_agent.defensive_artifact` (`FORCE RLS` + evento en `evidence_custody_event`), conectar refinamiento optativo vía `llama.cpp` (bajo gramática JSON y presupuesto de tokens), habilitar flujo `draft -> in_review -> approved | rejected` con separación de 4 ojos y construir UI de inspección/exportación manual (sin auto-despliegue).
- **Problema que resuelve:** Permite revisar, aprobar/rechazar y exportar artefactos defensivos con trazabilidad completa y aprobación humana obligatoria.
- **Investigación y justificación técnica:** `ADR-EVO-006`, ISO/IEC 42001, EU AI Act Art. 50.
- **Estado actual verificado:** `analysis_reviews.py` solo soporta conclusiones de análisis; no existe tabla ni UI de artefactos defensivos descargables.
- **Solución propuesta:** Migración `0029_defensive_artifacts` (`FORCE RLS`), endpoints aditivos `/api/v1/projects/{project_id}/analyses/{analysis_id}/defensive-artifacts` (`POST` sintetizar, `GET` listar/ver, `PUT /{artifact_id}/decision` para `approver` distinto del creador, `GET /{artifact_id}/export` solo cuando `status == "approved"`), integración en War Room y vista React `frontend/src/features/green-artifacts.tsx`.
- **Alcance y exclusiones:** Prohibido cualquier botón o endpoint de despliegue/aplicación en infraestructura real.
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C6-01`, `EVO-C5-01` (migración `0028`), `EVO-C3-01` (custodia), aprobación humana para migración/RLS.
- **Archivos y componentes afectados:** `backend/migrations/versions/0029_defensive_artifacts.py`, `backend/infra/defensive_artifacts.py`, `backend/adapters/api/defensive_artifacts.py`, `contracts/openapi-v1.json`, `frontend/src/features/green-artifacts.tsx`, `frontend/tests/green-artifacts.spec.ts`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** BD: `defensive_artifact`; API: 4 endpoints aditivos; FE: panel de revisión y diff/exportación; CLI: `green export`.
- **Consideraciones de seguridad y privacidad:** Regla de 4 ojos (`creator != approver`), exportación bloqueada en estado `draft`/`rejected`, registro en `evidence_custody_event` y `security_audit_event`.
- **Criterios de aceptación verificables:** 1) No se puede exportar un artefacto en `draft` (retorna `409 artifact_not_approved`). 2) El mismo actor que genera el artefacto no puede aprobarlo (`403 four_eyes_required`). 3) 0 violaciones axe WCAG 2.2 AA en la vista GREEN.
- **Pruebas aplicables:** Integración PG17 (RLS + 4 ojos + custodia), Playwright E2E + axe, `oasdiff`.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/OPERATIONS.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** Downgrade `0029` + `git revert`.
- **Quality Gates:** `contracts.export --check`, `oasdiff`, `pytest backend/integration`, `npm test`.
- **Perfil de colaborador requerido:** Full-stack Security Engineer.
- **Posibilidad de ejecución paralela:** UI en paralelo contra mocks tras definir OpenAPI.
- **Definition of Done:** Flujo `draft -> approved -> export` verificado E2E, catálogo PII actualizado, CI verde.

---

## Ciclo 7 — Integración Transversal entre las Nueve Especialidades

### `EVO-C7-01` — Ingestión, `SourceKind`, RLS y Despacho Completo para las 9 Especialidades (incl. Red, Orange, Green, Black, Gold y Yellow)
- **Título y descripción:** Habilitar los `SourceKind` faltantes (`capture-pair-v1`, `learning-case-v1`, `remediation-pair-v1`, `tabletop-scenario-v1`, `risk-summary-v1`) con políticas RLS explícitas en `evidence_projection`, actualizar `TeamMode.eligible_for_analysis` para cubrir las 9 especialidades y conectar `build_white_scope_minutes` en `analysis_dispatch.py`.
- **Problema que resuelve:** Hallazgo `H-04` (las funciones puras de Red, Orange, Green, Black y Gold existen pero no pueden ingerir evidencias ni ejecutarse de extremo a extremo vía API/BD).
- **Investigación y justificación técnica:** `ADR-EVO-007`, paridad entre catálogo `TEAM_CATALOG` (`backend/domain/team_modes.py`) y pipeline real.
- **Estado actual verificado:** `TeamMode.eligible_for_analysis` limita a `{WHITE, BLUE, PURPLE, YELLOW}`; `evidence.py` solo define 4 `SourceKind`.
- **Solución propuesta:** Migración `0030_all_specialty_sources` extendiendo las políticas RLS de `evidence_projection` para los 5 nuevos `SourceKind`, validadores Pydantic `extra="forbid"` con límites de tamaño en `backend/application/evidence.py`, conexión de `build_white_scope_minutes` en `analysis_dispatch.py`, y enlace automático con Chain of Custody, War Room y Tactical Memory.
- **Alcance y exclusiones:** Todos los análisis siguen 100% offline (`execution: disabled`).
- **Prioridad y complejidad:** P1 (Alto) · Complejidad: Alta (L).
- **Dependencias y tareas bloqueantes:** `EVO-C6-02` (migración `0029`), aprobación humana de migración/RLS.
- **Archivos y componentes afectados:** `backend/migrations/versions/0030_all_specialty_sources.py`, `backend/domain/team_modes.py`, `backend/application/evidence.py`, `backend/application/analysis_dispatch.py`, `backend/adapters/api/evidence.py`, `contracts/openapi-v1.json`, `docs/compliance/schema-pii-catalog.yaml`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** BD: políticas RLS `0030`; API: extensión aditiva de enum `SourceKind`.
- **Consideraciones de seguridad y privacidad:** Cada `SourceKind` mantiene aislamiento por `purpose` y `project_id` bajo `FORCE RLS`.
- **Criterios de aceptación verificables:** 1) Las 9 especialidades completan el ciclo permiso→upload→análisis→revisión→publicación→custodia en PostgreSQL 17. 2) `oasdiff` sin breaking changes.
- **Pruebas aplicables:** Integración PG17 parametrizada sobre las 9 especialidades + `test_pii_catalog.py`.
- **Documentación que deberá actualizarse:** `docs/compliance/schema-pii-catalog.yaml`, `docs/OPERATIONS.md`, `CHANGELOG.md`.
- **Estrategia de rollback:** Downgrade `0030` + `git revert`.
- **Quality Gates:** `contracts.export --check`, `oasdiff`, `pytest backend/integration`.
- **Perfil de colaborador requerido:** Backend Platform Engineer.
- **Posibilidad de ejecución paralela:** Baja (consolida las 9 especialidades tras Ciclos 3–6).
- **Definition of Done:** Matriz 9/9 especialidades verde en integración PG17, CI verde.

### `EVO-C7-02` — Paridad UI y CLI para las 9 Especialidades (incl. Botón Yellow Team y Subcomandos CLI)
- **Título y descripción:** Desbloquear todas las 9 especialidades en `frontend/src/features/analysis-evidence.tsx` (eliminando la restricción de 4 modos y el bloqueo `!yellow` en "Crear análisis offline") y añadir paridad CLI (`evidence`, `analysis`, `project stop`, `memory`, `green`) + soporte multiplataforma de `auth login` (o flujo seguro documentado en Windows).
- **Problema que resuelve:** Elimina la asimetría verificada entre backend, frontend y CLI (hallazgo `H-04` y brechas CLI de auditoría).
- **Investigación y justificación técnica:** `ADR-EVO-007`, WCAG 2.2 AA, paridad web/CLI verificada en `pilot.spec.ts`.
- **Estado actual verificado:** `frontend/src/features/analysis-evidence.tsx:33-38,86,279` bloquea 5 equipos y oculta creación para Yellow; `backend/cli/web.py` carece de subcomandos de análisis/evidencias/stop.
- **Solución propuesta:** Actualizar `analysis-evidence.tsx` para derivar dinámicamente los formularios de permiso/upload desde `GET /team-modes` y habilitar "Crear análisis offline" para las 9 especialidades; añadir subcomandos Typer `analysis`, `evidence`, `project stop` con salida JSON determinista y `--idempotency-key`.
- **Alcance y exclusiones:** Sin cambios de diseño visual disruptivos; conserva `tokens.css` y componentes `ui.tsx`.
- **Prioridad y complejidad:** P2 (Medio-Alto) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** `EVO-C7-01`.
- **Archivos y componentes afectados:** `frontend/src/features/analysis-evidence.tsx`, `frontend/tests/offline-analysis.spec.ts`, `backend/cli/web.py`, `backend/cli/analysis.py`, `backend/tests/test_web_cli.py`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Frontend y CLI únicamente.
- **Consideraciones de seguridad y privacidad:** Token CLI almacenado con permisos restrictivos (POSIX `0o600` / Windows ACL usuario actual) y nunca impreso en stdout/logs.
- **Criterios de aceptación verificables:** 1) Las 9 especialidades permiten solicitar evidencia y crear análisis desde la UI con 0 violaciones axe WCAG 2.2 AA. 2) CLI y UI producen resultados equivalentes verificados en `pilot.spec.ts`.
- **Pruebas aplicables:** Playwright (`offline-analysis.spec.ts` actualizado + `pilot.spec.ts`), `CliRunner` en Linux y Windows.
- **Documentación que deberá actualizarse:** `README.md`, `docs/OPERATIONS.md`.
- **Estrategia de rollback:** `git revert` en PR.
- **Quality Gates:** `npm run build`, `npm test`, `pytest` (Ubuntu + Windows).
- **Perfil de colaborador requerido:** Full-stack + CLI Engineer.
- **Posibilidad de ejecución paralela:** Alta entre la parte CLI y la parte Frontend una vez congelado `EVO-C7-01`.
- **Definition of Done:** Paridad 9/9 web/CLI verde en CI multiplataforma.

---

## Ciclo 8 — Auditoría E2E, Seguridad, Rendimiento y Release Readiness

### `EVO-C8-01` — Actualización de Runtime (`python:3.14-slim`), Benchmark de Rendimiento y Auditoría E2E de Seguridad/Privacidad
- **Título y descripción:** Ejecutar auditoría E2E completa (seguridad, aislamiento RLS, Chain of Custody, War Room SSE, Tactical Memory Zero-PII, GREEN Team), migrar `deploy/Dockerfile` de `python:3.10-slim` (EOL) a `python:3.14-slim` pineado por SHA-256 previa aprobación humana, y re-ejecutar benchmarks reproducibles + drill de backup/restore (`KF-T14`).
- **Problema que resuelve:** Cierra deuda de supply chain (`R-06`), verifica ausencia de regresiones de rendimiento/latencia y genera evidencia objetiva para Release Readiness.
- **Investigación y justificación técnica:** `docs/audit/RELEASE_READINESS.md`, NIST SSDF `RV.1`, ISO/IEC 27001 A.8.28.
- **Estado actual verificado:** `deploy/Dockerfile` usa `python:3.10-slim`; `KF-T14` y `KF-T15` pendientes de ejecución y firma humana.
- **Solución propuesta:** Actualizar base image con digest SHA-256 tras aprobación explícita; ejecutar suite completa (unit, Hypothesis, Schemathesis, PG17 integration, Playwright + axe, Pilot Docker E2E, Bandit, pip-audit, npm audit, gitleaks, SBOM); documentar resultados en nuevo acta `docs/audit/RELEASE_READINESS.md` sin omitir pendientes legales (`ORG-001`–`ORG-007`).
- **Alcance y exclusiones:** No publica release ni tag SemVer sin aprobación humana expresa.
- **Prioridad y complejidad:** P0 (Cierre de ciclo) · Complejidad: Media (M).
- **Dependencias y tareas bloqueantes:** Ciclos 1–7 completos; aprobación humana para cambio de `Dockerfile` y cierre de `KF-T14`/`KF-T15`.
- **Archivos y componentes afectados:** `deploy/Dockerfile`, `docs/audit/RELEASE_READINESS.md`, `docs/compliance/DPIA_ISO29134.md`, `docs/compliance/GOVERNANCE_TRACKER.md`, `CHANGELOG.md`.
- **Cambios en API, frontend, CLI, BD e infraestructura:** Infra: actualización imagen base `python:3.14-slim`.
- **Consideraciones de seguridad y privacidad:** Verificación de que `execution: disabled` sigue inviolable, 0 secretos en git/logs, 0 violaciones RLS y 0 fugas PII.
- **Criterios de aceptación verificables:** 1) Todos los Quality Gates `QG-KF-01`–`QG-KF-14` en verde. 2) Drill `KF-T14` con RPO/RTO y SHA-256 registrados. 3) Acta de Release Readiness lista para decisión humana de tag SemVer.
- **Pruebas aplicables:** Suite completa E2E (unit + property + contract + PG17 + Playwright + Pilot Compose + benchmark + security scan).
- **Documentación que deberá actualizarse:** `docs/audit/RELEASE_READINESS.md`, `CHANGELOG.md`, `docs/compliance/DPIA_ISO29134.md`.
- **Estrategia de rollback:** Revertir digest en `deploy/Dockerfile` vía PR.
- **Quality Gates:** `QG-KF-01` a `QG-KF-14`, `G1`–`G5`, firma humana obligatoria (`QG-KF-09`).
- **Perfil de colaborador requerido:** Security Lead / Release Manager + DPO/Legal (para sign-offs).
- **Posibilidad de ejecución paralela:** Secuencial al final del roadmap.
- **Definition of Done:** Evidencias auditables archivadas, acta actualizada y autorización humana lista para `blandskron-git-release`.
