# Propuestas de Decisiones Arquitectónicas (ADRs de Evolución — `ADR-EVO-001` a `ADR-EVO-010`)

> **Estado global:** `Propuesto (Ciclo 0)` — Pendiente de revisión y aprobación humana antes de pasar al registro vigente [`docs/adr/README.md`](./README.md).  
> **Relación con ADRs vigentes:** Extienden `D1`–`D9` y `ADR-PRIV-001`–`ADR-PRIV-006` sin alterar el principio `execution: disabled` ni introducir microservicios innecesarios.

---

## ADR-EVO-001: Memoria Táctica Estructurada Zero-PII en PostgreSQL 17 (Sin Vector DB Externa en Fase 1)
- **Estado:** Propuesto · **Ciclo:** 5
- **Contexto:** Se requiere correlacionar evidencias, falsos positivos y patrones de fricción (`403`/`429`, superficies estáticas, huellas tecnológicas) entre análisis sin violar aislamiento multi-tenant ni el DPIA vigente (que excluye embeddings/RAG).
- **Decisión:** Implementar Tactical Memory mediante tablas estructuradas en PostgreSQL 17 (`pentest_agent.tactical_pattern`, `tactical_observation_link`, `tactical_feedback`) con JSONB, índice FTS `tsvector` + `pg_trgm`, `ENABLE + FORCE ROW LEVEL SECURITY`, pipeline Zero-PII de 4 compuertas, cuarentena inicial (`candidate -> verified`) y TTL/decay integrado en `sweep_all_retention()`. Diferir `pgvector` a una Fase 2 opt-in sujeta a nuevo DPIA.
- **Consecuencias:** Cero servicios nuevos; 100% auditable, determinista y compatible con DSAR; elimina riesgo de inversión de embeddings (`LLM08:2025`). Trade-off: menor recall en sinonimia libre, mitigado con taxonomías controladas.

## ADR-EVO-002: Streaming de Observabilidad en Tiempo Real vía SSE + Outbox Transaccional PG17
- **Estado:** Propuesto · **Ciclo:** 4
- **Contexto:** El War Room necesita visibilidad en tiempo real para las 9 especialidades sin polling agresivo ni nueva infraestructura de mensajería.
- **Decisión:** Usar Server-Sent Events (`text/event-stream` con `Last-Event-ID`) alimentado por una tabla outbox transaccional (`pentest_agent.war_room_event`) con `FORCE RLS` y `PostgreSQL LISTEN/NOTIFY`. Mantener todas las acciones de control humano (pausa, cancelación, aprobación) como mutaciones REST idempotentes con CSRF + `If-Match`.
- **Consecuencias:** Atomicidad entre estado y evento; compatibilidad nativa con `deploy/gateway.conf` (`proxy_buffering off`); cierre inmediato del stream ante revocación de sesión o Kill Switch.

## ADR-EVO-003: Telemetría OpenTelemetry Local Opt-In con Redacción Estricta (Prohibición de CoT)
- **Estado:** Propuesto · **Ciclo:** 4
- **Contexto:** Se requiere correlación distribuida (`traceparent`, `request_id`, `analysis_id`, `step_id`), latencias, errores y consumo de tokens sin exponer prompts ni razonamientos internos.
- **Decisión:** Instrumentar con `opentelemetry-api` + `opentelemetry-sdk` (Apache-2.0) usando un `RedactingSpanProcessor` con lista blanca de atributos (prohibiendo prompts, cuerpos HTTP, PII y *chain-of-thought*) y exportador local OTLP/JSONL deshabilitado por defecto hasta activación explícita.
- **Consecuencias:** Trazabilidad estándar W3C offline-first sin dependencia obligatoria de colectores externos ni fugas de información sensible.

## ADR-EVO-004: Gobernanza Determinista de Presupuestos, Pausa/Reanudación y Kill Switch Dual (Org + Proyecto)
- **Estado:** Propuesto · **Ciclo:** 2
- **Contexto:** Actualmente solo existe Kill Switch organizacional, los análisis no soportan pausa/reanudación, `pilot_auth` revierte lockouts en rollback y la ruta Groq no aplica presupuestos de tokens.
- **Decisión:** Introducir `project_stop_event` (Kill Switch por proyecto), transiciones de estado `paused`/`resumed` en `offline_analysis`, presupuesto de inferencia unificado (tokens de entrada/salida, llamadas y bytes) en todas las rutas LLM (local `llama.cpp` y externa Groq), y rate limiting determinista en FastAPI. Ningún LLM puede leer ni mutar límites.
- **Consecuencias:** Fail-closed consistente ante agotamiento de cuota, pérdida de autorización o parada de emergencia; control granular por proyecto sin detener toda la organización.

## ADR-EVO-005: Cadena de Custodia Verificable con Linaje, Trigger Inmutable y Manifiestos Ed25519 (JCS RFC 8785)
- **Estado:** Propuesto · **Ciclo:** 3
- **Contexto:** Un hash SHA-256 aislado no garantiza autenticidad, procedencia ni custodia continua, y `sweep_evidence_retention()` omite `legal_hold`.
- **Decisión:** Añadir `pentest_agent.evidence_custody_event` (append-only con trigger anti-UPDATE/DELETE y cadena SHA-256 verificada), metadatos de linaje (`original_encrypted`, `redacted_projection`, `derived_conclusion`, `defensive_artifact_draft`, `published_report`), firma digital **Ed25519** (`cryptography>=44`) sobre manifiestos canónicos **JCS (RFC 8785)** verificables offline vía CLI (`pentest-agent evidence verify-manifest`), sellado temporal local firmado (y RFC 3161 opt-in), y corrección obligatoria de `legal_hold` en purgas.
- **Consecuencias:** Diferencia criptográficamente integridad, autenticidad, procedencia y custodia sin almacenar PII en la cadena (preservando compatibilidad DSAR).

## ADR-EVO-006: Sintetizador Defensivo GREEN Team (`defensive-artifacts-v1`) Draft-Only con Validación Sintáctica y Semántica
- **Estado:** Propuesto · **Ciclo:** 6
- **Contexto:** `offline-proposals-v1` solo cubre observaciones de alcance (White Team). GREEN Team requiere generar reglas Sigma, propuestas WAF, configuraciones Nginx y hardening a partir de `CapturePair` y `SARIF` verificados.
- **Decisión:** Crear el motor `defensive-artifacts-v1` (determinista primero, asistido optativo por `llama.cpp` con gramática JSON), validando cada artefacto offline contra **Sigma Specification 2.0** (Public Domain, `pySigma` solo extra opcional), parser SecLang propio con detector anti-ReDoS, **`nginxinc/crossplane`** (Apache-2.0) y pruebas contra datos sintéticos. Todo artefacto nace en `draft`, exige aprobación humana 4 ojos y jamás se auto-despliega.
- **Consecuencias:** Salidas defensivas auditables, mapeadas a **MITRE D3FEND 1.6.0**, seguras y compatibles con licencia MIT.

## ADR-EVO-007: Unificación de Ingestión, RLS y UI para las 9 Especialidades
- **Estado:** Propuesto · **Ciclo:** 7
- **Contexto:** `TeamMode.eligible_for_analysis`, `SourceKind`, `evidence_projection` RLS y `frontend/src/features/analysis-evidence.tsx` solo habilitan completamente 3–4 de las 9 especialidades.
- **Decisión:** Registrar `SourceKind` versionados y políticas RLS explícitas para las 9 especialidades (`capture-pair-v1`, `learning-case-v1`, `remediation-pair-v1`, `tabletop-scenario-v1`, `risk-summary-v1`), habilitar el flujo completo de creación/revisión en UI (incluyendo Yellow Team) y CLI, y conectar `build_white_scope_minutes`.
- **Consecuencias:** Paridad real backend–API–CLI–UI para las 9 especialidades sin duplicar pipelines.

## ADR-EVO-008: Pruebas Basadas en Propiedades (`Hypothesis`) y Fuzzing de Contrato (`Schemathesis`) Herméticos
- **Estado:** Propuesto · **Ciclo:** 1
- **Contexto:** La suite actual carece de property-based testing y fuzzing para entradas adversarias de hosts, CIDR, SARIF, DLP y contratos API.
- **Decisión:** Incorporar `hypothesis` (MPL-2.0) y `schemathesis` (MIT) en `[dependency-groups] dev` ejecutándose de forma 100% hermética (sin red, semillas deterministas en CI) sobre `evaluate_scope`, `canonical_http_target`, `ScopeRule`, `redact_text`, `sarif.read_report`, `ExecutionBudget` y `contracts/openapi-v1.json`.
- **Consecuencias:** Detección sistemática de edge cases de canonicalización, conflictos de políticas y violaciones de contrato antes del merge.

## ADR-EVO-009: Corrección de Deuda de Seguridad Prioritaria y Limpieza de Esquema
- **Estado:** Propuesto · **Ciclo:** 1
- **Contexto:** La auditoría reveló `H-01` (rollback de lockout en `pilot_auth.py`), `H-02` (`legal_hold` en `sweep_evidence_retention`), `H-03` (`scope_review._scope_rule`), `H-05` (brechas DLP), `H-06` (`decrypt_evidence`, `TO pentest_agent_runtime` en `0013`, `VOLATILE` en `0023`).
- **Decisión:** Priorizar la remediación de todos los hallazgos `H-01`–`H-06` en el Ciclo 1 antes de añadir nuevas tablas o funcionalidades, deprecando de forma controlada la tabla huérfana `pentest_agent.scope` y consolidando el patrón outbox.
- **Consecuencias:** Base endurecida y libre de regresiones conocidas sobre la cual construir los Ciclos 2–8.

## ADR-EVO-010: Gobierno de Contribuciones Open Source y Flujo `Por hacer → En progreso → Presentar → Terminado`
- **Estado:** Propuesto · **Ciclo:** 0
- **Contexto:** Se habilitarán contribuciones paralelas de humanos y agentes en 3 líneas independientes (Security Tests, Tactical Memory Zero-PII, GREEN Team) bajo `BLK-ENG-001`.
- **Decisión:** Adoptar tablero de 4 estados con compuerta formal en **`Presentar`** (revisión humana obligatoria de seguridad, contrato OpenAPI, catálogo PII, RLS y Quality Gates `G1`–`G5`) y aislamiento de rutas por línea de contribución para evitar conflictos de merge.
- **Consecuencias:** Escalabilidad segura para colaboradores externos sin degradar garantías de privacidad ni estabilidad de `main`.
