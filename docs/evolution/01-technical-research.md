# 01 — Informe de Investigación Técnica: Evolución de KronShield

> **Versión:** 1.0 (Propuesta — Ciclo 0) · **Fecha:** 2026-12-06  
> **Estado:** Pendiente de aprobación humana · **Principio rector:** `execution: disabled` (sin ejecución activa contra objetivos remotos)

Este informe consolida la investigación técnica, arquitectónica y normativa para la siguiente etapa evolutiva de **KronShield** (`blandskron-pentest-agent`), respaldada por la auditoría del código fuente existente y fuentes primarias vigentes.

---

## 1. Tactical Memory — Tactical Learning Zero-PII

### 1.1 Requisitos y restricciones verificadas en el repositorio
- KronShield ya posee un módulo determinista de redacción DLP ([`backend/application/redaction.py`](../../backend/application/redaction.py)) que redacta cabeceras sensibles, JWT, tokens Bearer, claves API, credenciales en URL, correos, tarjetas (Luhn), RUT chilenos (Módulo 11) e IPv4 privadas/loopback, y un prototipo de tarjetas de aprendizaje en Orange Team (`build_orange_learning_card` en [`backend/application/team_capabilities.py`](../../backend/application/team_capabilities.py)) con guarda `reuse_permitted`.
- Sin embargo, **no existe persistencia táctica** en PostgreSQL ni correlación histórica entre análisis, hallazgos, falsos positivos o patrones de fricción (`403`/`429`, superficies estáticas, huellas tecnológicas defensivas).
- **Límite de privacidad no negociable:** La redacción regex/determinista **no garantiza por sí sola ausencia de PII** (fugas contextuales, nombres propios, identificadores propietarios o IPv6 privadas/cadenas `postgresql://` actualmente no cubiertas en `redaction.py`). Además, el DPIA vigente ([`docs/compliance/DPIA_ISO29134.md`](../compliance/DPIA_ISO29134.md)) excluye explícitamente RAG/embeddings sin una nueva evaluación de impacto.

### 1.2 Evaluación de paradigmas de memoria

| Paradigma | Ventajas | Desventajas / Riesgos | Veredicto para KronShield |
|---|---|---|---|
| **Memoria estructurada relacional (PostgreSQL 17 + JSONB + FTS `tsvector` + `pg_trgm`)** | Reutiliza PostgreSQL 17, `FORCE RLS`, transacciones ACID, auditoría SHA-256, retención y `legal_hold` sin nuevas infraestructuras; 100% determinista, auditable y explicable; cero vectores invertibles. | Menor recall semántico en sinonimia libre de texto no estructurado. | **Recomendado como núcleo (Fase 1 / Ciclo 5)** |
| **Event Sourcing puro** | Trazabilidad total de mutaciones y reconstrucción temporal. | Complejidad alta de proyecciones, incompatible con borrado físico/seudonimización DSAR simple sin crypto-shredding adicional. | **Parcial:** usar bitácora append-only de eventos tácticos + proyecciones mutables gobernadas por retención/DSAR. |
| **Búsqueda vectorial (`pgvector` + embeddings locales)** | Recuperación semántica sobre descripciones heterogéneas. | Riesgo OWASP `LLM08:2025` (Vector/Embedding Weaknesses), ataques de inversión de embeddings, necesidad de segundo modelo local de embeddings en red `internal: true`, y requerimiento de nuevo DPIA. | **Opcional/Diferido (Fase 2, tras DPIA):** solo sobre campos ya minimizados/clasificados `tactical_pattern` con filtro RLS obligatorio previo a la búsqueda ANN. |
| **RAG / GraphRAG completo** | Relación multi-salto entre activos, hallazgos y técnicas ATT&CK/D3FEND. | Alto coste computacional en CPU local (`Qwen2.5-1.5B` con ventana de `2048` tokens en `local_inference.py`), alta superficie de contaminación indirecta (`LLM01`/`LLM04`). | **No justificado como motor grafo externo**; las relaciones entidad-técnica se modelan con tablas relacionales de aristas tipadas (`tactical_edge`) en PostgreSQL 17. |

### 1.3 Diseño Zero-PII y defensas contra contaminación
1. **Separación estricta de alcances (Tenant & Project Isolation):** Toda tabla de memoria táctica (`tactical_pattern`, `tactical_observation_link`, `tactical_feedback`) residirá en el esquema `pentest_agent` con `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY` y políticas por `organization_id` y `project_id`. La transferencia entre proyectos de la misma organización estará **deshabilitada por defecto** y solo será posible mediante promoción explícita aprobada por `approver`/`org_admin` a un patrón abstracto libre de identificadores de proyecto. **Nunca** existirá compartición entre organizaciones.
2. **Pipeline Zero-PII en 4 compuertas (Defense-in-Depth):**
   - *Compuerta A (Minimización estructural):* Solo se admiten esquemas estructurados cerrados (`extra="forbid"`) sin cuerpos HTTP crudos ni rutas con parámetros libres.
   - *Compuerta B (DLP endurecido):* Ampliación de `application/redaction.py` (IPv6 privadas/link-local, URIs de bases de datos/colas, claves PEM, secretos JSON, heurística de entropía controlada).
   - *Compuerta C (Verificador Zero-PII post-redacción):* Validador determinista independiente que rechaza (`fail-closed`) cualquier candidato que aún contenga tokens sospechosos, direcciones IP no anonimizadas, dominios fuera de plantilla o alta entropía.
   - *Compuerta D (Cuarentena y promoción humana):* Todo patrón inferido nace en estado `candidate` (no inyectable en prompts). Solo pasa a `verified` tras validación determinista repetida o aprobación humana explícita.
3. **Defensa anti-prompt-injection y anti-evasión:**
   - Los registros tácticos se almacenan como **hechos tipados** (`pattern_kind`: `false_positive_signature`, `friction_403_429`, `static_surface`, `tech_fingerprint`, `recurring_finding`), nunca como instrucciones en lenguaje natural.
   - Al inyectarse en `offline-proposals-v1`, se envuelven en bloques de datos estructurados con delimitadores explícitos y validación de citas (`_validate_proposal` en `analysis_proposals.py`), prohibiendo la generación de recomendaciones de bypass/evasión de WAF o rate-limits.
4. **Procedencia, retención y caducidad:** Cada patrón registra `source_analysis_id`, `source_evidence_digest`, `created_at`, `last_confirmed_at`, `expires_at` (TTL configurable por política organizacional, p. ej. 90/180 días), `confidence_decay` y `revoked_at`, integrándose en `sweep_all_retention()` con respeto estricto a `project.legal_hold`.

---

## 2. War Room — Observabilidad en Tiempo Real

### 2.1 Estado actual y brecha
- Actualmente el backend emite logs JSON redactados en `stderr` (`backend/core/logger.py`), persiste eventos en `assessment_plan_event`, `analysis_event` y `security_audit_event`, y tiene una tabla `assessment_plan_outbox` sin consumidor (`0004_scope_review.py`).
- El frontend (`frontend/src/features/offline-analysis.tsx`) utiliza **polling periódico** mientras el análisis está en estado `processing`. No existen SSE, WebSockets ni trazas OpenTelemetry.

### 2.2 Evaluación de tecnologías de observabilidad y streaming

| Componente | Opciones evaluadas | Decisión técnica | Justificación |
|---|---|---|---|
| **Transporte tiempo real hacia UI** | SSE (`sse-starlette` / FastAPI `StreamingResponse`) vs. WebSockets vs. Polling largo | **Server-Sent Events (SSE)** sobre HTTP/1.1–HTTP/2 (`text/event-stream`) con reconexión `Last-Event-ID` y respaldo de cursor REST. | El War Room es fundamentalmente un flujo unidireccional servidor→cliente (las acciones humanas como pausa/cancelación/aprobación ya son mutaciones REST idempotentes con CSRF + `If-Match`). SSE atraviesa `deploy/gateway.conf` (Nginx) con `proxy_buffering off` sin abrir superficies bidireccionales WebSocket ni duplicar lógica CSRF. |
| **Bus interno de eventos (local-first)** | PostgreSQL `LISTEN/NOTIFY` + tabla outbox transaccional vs. Redis Pub/Sub vs. Kafka/NATS | **Outbox transaccional en PostgreSQL 17 + `LISTEN/NOTIFY`** (o Redis Streams ya presente en `deploy/compose.yaml` solo como fan-out efímero opcional). | Garantiza atomicidad entre cambio de estado y emisión de evento (sin eventos fantasma), cero nuevos servicios obligatorios, y recuperación determinista mediante `Last-Event-ID`. |
| **Telemetría estructurada** | OpenTelemetry (`opentelemetry-api` + `opentelemetry-sdk`, Apache-2.0) con exportador local OTLP/JSONL opcional vs. Prometheus/Grafana dedicados | **OpenTelemetry SDK (opt-in local)** + tabla de telemetría operativa acotada en PostgreSQL para métricas de War Room (latencia, errores, tokens, presupuestos). | Permite correlación W3C `traceparent` + `request_id` + `analysis_id` + `step_id` entre API, despacho determinista e inferencia local `llama.cpp`, funcionando 100% offline sin exigir colector externo. |

### 2.3 Privacidad y seguridad en observabilidad
- **Prohibición estricta:** Ningún evento del War Room ni span OpenTelemetry podrá incluir razonamientos internos privados (*chain-of-thought*), prompts completos, secretos, PII ni cuerpos de evidencias.
- **Justificaciones verificables:** El War Room expone únicamente `policy_version`, `prompt_version`, `model_id`, `model_digest`, `evidence_digests` citados, `deterministic_rule_id`, `confidence_score`, `usage` (tokens/bytes/latencia) y estado de revisión humana (`unreviewed-draft` / `approved` / `rejected`).
- **Autorización por stream:** Cada conexión SSE valida sesión/bearer, rol de proyecto (`Action.READ`) y contexto RLS; si se revoca la sesión o se activa el Kill Switch organizacional, el stream se cierra inmediatamente (`event: control_revoked`).

---

## 3. Human-in-the-Loop, Fail-Closed y Execution Budget

### 3.1 Controles existentes verificados vs. debilidades críticas
- **Fortalezas verificadas:** `evaluate_scope` (`backend/application/policy.py`) es puro y fail-closed; `ExecutionBudget` (`backend/domain/budget.py`) aplica límites deterministas en proceso; `infra/analyses.py` usa reservas y liquidaciones transaccionales en PostgreSQL con `PROJECT_CONCURRENCY = 2`; `organization_stop_event` implementa Kill Switch organizacional; `analysis_cancellation` permite cancelación en 2 pasos.
- **Brechas críticas verificadas en auditoría:**
  1. **Bloqueo de cuentas piloto inefectivo (CRÍTICO):** En [`backend/infra/pilot_auth.py:66-88`](../../backend/infra/pilot_auth.py#L66-L88), el `UPDATE` de `failed_attempts`/`locked_until` se revierte al lanzar `AccessError(401)` dentro del mismo bloque `engine.begin()`.
  2. **Ausencia de Kill Switch a nivel de proyecto** (solo existe `organization_stop_event`) y **ausencia de estado `paused`/`resumed`** para supervisión humana intermedia sin destruir el análisis.
  3. **Presupuestos de inferencia desacoplados en ruta Groq (`backend/gpt/`):** `client.py` y `summarize.py` no miden `response.usage`, no aplican límites de tokens/llamadas ni consultan `organization.external_ai_policy`.
  4. **Recuperación ante fallos de `ExecutionBudget.read()`:** Si `receive()` lanza excepción, los bytes reservados no se devuelven; `DnsResolver` no contabiliza bytes de respuesta DNS TCP.
  5. **Separación determinista garantizada:** Ningún LLM tiene acceso a herramientas de escritura ni a tablas de presupuesto/política; la validación `check_budget` y `Usage.fits(allowance)` debe extenderse a todas las 9 especialidades y a cualquier llamada de inferencia local o externa.

---

## 4. Chain of Custody — Cadena de Custodia Digital

### 4.1 Distinción conceptual rigurosa (NIST SP 800-86 & ISO/IEC 27037:2012)
Un hash SHA-256 aislado únicamente prueba **integridad de bytes en un instante**, pero **no** garantiza:
- **Integridad criptográfica:** Inmutabilidad verificable de los datos (`SHA-256` del payload + AAD en AES-256-GCM).
- **Autenticidad:** Certeza criptográfica de quién emitió o custodió la evidencia (firma digital asimétrica **Ed25519** sobre el manifiesto con clave de firma rotada por `signing_key_id`, distinta de la clave AES de cifrado).
- **Procedencia (*Provenance*):** Trazabilidad verificable del origen (`source_kind`, actor, herramienta/versión, commit/entorno, `evidence_permission_id`, revisión y diferenciación explícita entre `original`, `redacted` y `derived`).
- **Cadena de custodia (*Chain of Custody*):** Registro cronológico continuo, append-only y resistente a manipulaciones de cada transferencia, acceso, transformación, exportación y disposición/borrado, enlazado criptográficamente (`prev_hash -> event_hash`) y respaldado opcionalmente por sellado temporal confiable (**RFC 3161 TSA** cuando haya conectividad autorizada o **sello temporal local firmado + ancla Merkle periódica** en modo air-gapped).

### 4.2 Reutilización de infraestructura existente
- KronShield ya implementa `DocumentCipher` (AES-256-GCM con `key_id` y AAD por tenant/proyecto/digest en [`backend/application/documents.py`](../../backend/application/documents.py)), `security_audit_event` encadenado por SHA-256 ([`backend/infra/audit_log.py`](../../backend/infra/audit_log.py)), y `report_digest` verificado al leer reportes ([`backend/infra/analysis_reviews.py`](../../backend/infra/analysis_reviews.py)).
- **Evolución propuesta:**
  - Crear tabla `evidence_custody_event` (append-only, `FORCE RLS`, trigger de inmutabilidad en PostgreSQL, encadenada por SHA-256 por organización/evidencia) vinculada a `security_audit_event`.
  - Clasificar cada artefacto con `artifact_lineage` (`original_encrypted`, `redacted_projection`, `derived_conclusion`, `defensive_artifact_draft`, `published_report`) y `parent_digest`.
  - Generar **Manifiestos de Evidencia Verificables** (`manifest-v1.json`, JSON canónico JCS RFC 8785) firmados con Ed25519 (usando `cryptography>=44`, ya presente en `pyproject.toml`), verificables offline mediante un subcomando CLI independiente (`pentest-agent evidence verify-manifest`) sin acceso a la base de datos.
  - **Compatibilidad con GDPR / Ley 21.719 (DSAR y retención):** Los registros de custodia almacenan **únicamente digests SHA-256, UUIDs y metadatos mínimos**, nunca PII ni payload crudo. Al ejecutarse una purga por retención o supresión DSAR, la evidencia cifrada se elimina o seudonimiza mientras el evento `evidence_disposed` / `dsar_tombstone` preserva la integridad de la cadena de custodia sin retener datos personales.

---

## 5. GREEN Team — Sintetizador de Artefactos Defensivos

### 5.1 Estado actual
- `offline-proposals-v1` ([`backend/application/analysis_proposals.py`](../../backend/application/analysis_proposals.py)) solo genera `ReadProposal | DraftProposal | Abstention` con citas literales sobre `ControlObservation` (White Team).
- `compare_green_remediation` ([`backend/application/team_capabilities.py`](../../backend/application/team_capabilities.py)) compara pares deterministas antes/después, pero no genera artefactos defensivos accionables.

### 5.2 Arquitectura de síntesis defensiva `defensive-artifacts-v1` (Offline & Draft-Only)
Se diseña un sintetizador híbrido (**plantillas deterministas primero + refinamiento asistido optativo por `llama.cpp` bajo esquema JSON estricto**) alimentado exclusivamente por evidencias verificadas (`CapturePair`, `SARIF 2.1.0`, `EventBatch`, `ControlObservations`):

| Artefacto defensivo | Validador sintáctico offline | Validador semántico / seguridad | Licencias y compatibilidad MIT |
|---|---|---|---|
| **Reglas Sigma (SIEM)** | Esquema JSON/YAML contra **Sigma Specification 2.0** (Public Domain) + `PyYAML` (MIT) / validador propio o `pySigma` (LGPL-2.1, solo como extra opcional para evitar fricción de licencias). | Verificación de `logsource`, `detection`, `condition`, nivel, falsos positivos conocidos, mapeo ATT&CK/D3FEND y evaluación contra eventos sintéticos. | **Preferir validador nativo contra Sigma Spec 2.0 (Public Domain) + PyYAML (MIT)**; `pySigma` solo opt-in. |
| **Propuestas de reglas WAF (OWASP CRS / ModSecurity SecLang)** | Parser determinista de directivas `SecRule` (ID rango privado `900000–999999`, fases `1–5`, acciones `deny`/`log`/`pass`, operadores válidos). | Detección de ReDoS (regex catastrófico), reglas demasiado permisivas (`.*`), bloqueo accidental de rutas de salud, prueba contra `CapturePair` sintético (debe bloquear el ataque y permitir el baseline). | Implementación propia MIT en Python (sin binarios C externos obligatorios). |
| **Configuraciones defensivas Nginx** | **`nginxinc/crossplane`** (Apache-2.0, 100% Python offline, AST) + reglas de lint propias. | Prohibición de directivas inseguras (`add_header` sin `always` o sobrescribiendo herencia, `autoindex on`, TLS < 1.2, `server_tokens on`, CSP con `unsafe-eval`/`*`). | **Apache-2.0** (compatible con MIT). |
| **Hardening y políticas defensivas** | Esquema Pydantic v2 estricto (`extra="forbid"`) + mapeo OWASP ASVS 5.0 / NIST CSF 2.0 / MITRE D3FEND 1.6.0. | Verificación de prerrequisitos, impacto operacional, plan de rollback y limitaciones explícitas. | Nativo MIT. |

- **Metadatos obligatorios de cada artefacto:** `artifact_id`, `artifact_kind`, `version`, `schema_version`, `status` (siempre `draft` inicial; transiciones `draft -> in_review -> approved | rejected | superseded`), `provenance` (`analysis_id`, `evidence_digests`, `generator_mode: deterministic | assisted`, `model_version`), `justification`, `confidence`, `limitations`, `synthetic_validation_report` (pasó/falló pruebas sintéticas y lint de seguridad), `mitre_d3fend_ids`, `reviewer_id`, `decision_reason`.
- **Invariante de seguridad:** Ningún artefacto GREEN se despliega, recarga ni aplica contra infraestructura real; solo se exporta tras aprobación explícita de `approver` (cuatro ojos).

---

## 6. Security Hardening — Edge Cases y Estrategia de Verificación

La auditoría directa sobre [`backend/application/policy.py`](../../backend/application/policy.py), [`backend/application/scope_review.py`](../../backend/application/scope_review.py), [`backend/domain/authorization.py`](../../backend/domain/authorization.py), [`backend/domain/targets.py`](../../backend/domain/targets.py), [`backend/domain/budget.py`](../../backend/domain/budget.py), [`backend/adapters/transport.py`](../../backend/adapters/transport.py) y [`backend/infra/`](../../backend/infra/) identifica 13 clases de casos borde prioritarios (ver detalles en `02-current-state-audit-and-gaps.md` y `11-testing-and-quality-gates.md`):
- Canonicalización IDNA/Punycode, etiquetas con punto final, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), zone IDs (`fe80::1%eth0`), normalización Unicode (NFKC/homoglifos), percent-encoding doble (`%2e%2e`, `%2f`).
- Exclusiones multinivel (DENY por CIDR vs ALLOW por host, DENY por subruta vs ALLOW raíz) y pérdida de `attribution`/`third_party_id`/`methods`/`techniques` en `scope_review._scope_rule()`.
- Expiración exacta en borde de timestamp (`valid_from == now`, `valid_until == now`), revocación concurrente con creación de plan, Kill Switch concurrente con despacho de paso.
- Condiciones de carrera en reservas de presupuesto/concurrencia (`PROJECT_CONCURRENCY = 2`), lockout de cuentas piloto (`pilot_auth.py`), y aislamiento RLS en reutilización de conexiones del pool.
- **Herramientas recomendadas:** `pytest` (ya instalado), **Hypothesis** (MPL-2.0, property-based testing 100% offline/hermético), fuzzing acotado determinista en Python (corpus reproducible sin red) y **Schemathesis** (MIT, opt-in en dev) contra `contracts/openapi-v1.json`.

---

## 7. Investigación Normativa y Tecnológica (Fuentes Primarias Verificadas)

| Marco / Estándar | Versión / Edición | Fecha oficial | Aplicabilidad en KronShield |
|---|---|---|---|
| **NIST CSF** | **2.0** | Febrero 2024 | Taxonomía de Gold Team (`risk_summary`), gobernanza (GV), protección (PR), detección (DE) y respuesta (RS). |
| **NIST AI RMF & GenAI Profile** | **AI RMF 1.0** + **NIST AI 600-1** | Ene 2023 / Jul 2024 | Gestión de riesgos de `llama.cpp` y Groq, alucinaciones, contaminación de memoria táctica y supervisión humana. |
| **NIST SP 800-86** | Rev. inicial vigente | Agosto 2006 | Principios de recolección, examen, análisis y reporte forense para Chain of Custody. |
| **ISO/IEC 27001** | **2022** | Octubre 2022 | Controles de acceso (RBAC), criptografía (AES-256-GCM/Ed25519), logging inmutable y gestión de vulnerabilidades. |
| **ISO/IEC 27037** | **2012** (confirmada) | Octubre 2012 | Identificación, recolección, adquisición y preservación de evidencia digital (integridad vs. procedencia vs. custodia). |
| **ISO/IEC 29184** | **2020** | Junio 2020 | Avisos de privacidad por capas (`GET /api/v1/privacy/notice`). |
| **ISO/IEC TS 27560** | **2023** | Agosto 2023 | Estructura interoperable de registros y recibos de consentimiento (`consent_record`). |
| **ISO/IEC 42001** | **2023** | Diciembre 2023 | Sistema de Gestión de IA (AIMS): inventario de modelos, política organizacional, transparencia y revisión humana. |
| **OWASP ASVS** | **5.0.0** | Mayo 2025 | Verificación de seguridad aplicativa (auth, sesiones, RBAC, validación, criptografía) y mapeo de Yellow Team. |
| **NIST SSDF** | **SP 800-218 v1.1** + **SP 800-218A** | Feb 2022 / Jul 2024 | Prácticas de desarrollo seguro (incluyendo IA generativa) y Quality Gates CI/CD. |
| **OWASP Top 10 for LLM Applications** | **2025** (`LLM01`–`LLM10`) | Noviembre 2024 | Mitigación de Prompt Injection (`LLM01`), Sensitive Info Disclosure (`LLM02`), Poisoning (`LLM04`), Excessive Agency (`LLM06`), Vector Weaknesses (`LLM08`) y Unbounded Consumption (`LLM10`). |
| **MITRE ATT&CK** | **v20** | Octubre 2026 | Taxonomía de amenazas incluyendo técnicas de IA (`T1698` Indirect / `T1699` Direct Prompt Injection) y tácticas *Stealth* / *Defense Impairment*. |
| **MITRE D3FEND** | **Ontology 1.6.0** | 2026 | Mapeo semántico de artefactos defensivos GREEN Team (Sigma, WAF, Nginx, Hardening) a contramedidas defensivas. |
| **GDPR** | Reglamento (UE) 2016/679 | Vigente (May 2018) | Minimización (Art. 5), privacidad por diseño (Art. 25), DPIA (Art. 35), derechos ARCO/DSAR (Arts. 15–22), notificación 72h (Art. 33). |
| **Legislación chilena de datos personales** | **Ley N° 21.719** (modificada por **Ley N° 21.855**) | Pub. Dic 2024 / Nov 2026; vigencia **15 Oct 2027** | Reforma Ley 19.628, crea Agencia de Protección de Datos Personales (5 consejeros), bases de licitud, DPIA, derechos ARCOP y notificación de brechas (coordinada con Ley 21.663 / CSIRT-ANCI 3h). |
| **WCAG** | **2.2 Nivel AA** | Octubre 2023 | Accesibilidad obligatoria en War Room, Tactical Memory y revisión GREEN Team (verificada con `@axe-core/playwright`). |

> **Nota de rigor normativo:** Este informe define **controles técnicos de alineación y trazabilidad**. KronShield **no declara cumplimiento legal ni certificación** ISO/IEC, GDPR o Ley 21.719 mientras sigan pendientes los controles organizacionales y firmas legales registradas en [`docs/compliance/GOVERNANCE_TRACKER.md`](../compliance/GOVERNANCE_TRACKER.md) (`ORG-001`–`ORG-007`).
