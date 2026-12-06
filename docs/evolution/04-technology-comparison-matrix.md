# 04 — Matriz Comparativa de Tecnologías

> **Criterios de evaluación:** Compatibilidad con licencia **MIT**, operación **100% local / offline-first**, compatibilidad con el stack vigente (**Python 3.10–3.14, FastAPI, PostgreSQL 17, React 19, `llama.cpp`**), coste operacional, mantenibilidad y perfil de riesgo.

---

## 1. Tactical Memory Zero-PII

| Alternativa | Licencia | Offline / Local | Nuevos servicios | Ventajas clave | Desventajas / Riesgos | Recomendación |
|---|---|---|---|---|---|---|
| **PostgreSQL 17 Relacional + JSONB + FTS (`tsvector`) + `pg_trgm`** | PostgreSQL License (compatible MIT) | Sí | **Ninguno** | Reutiliza `FORCE RLS`, transacciones ACID, auditoría SHA-256, `sweep_all_retention` y `legal_hold`. Cero vectores invertibles. 100% determinista y auditable. | Menor recall semántico en sinónimos no normalizados. | **Adoptar (Ciclo 5 — Núcleo)** |
| **PostgreSQL 17 + `pgvector` + embeddings locales** | PostgreSQL License + cliente MIT | Sí (requiere modelo embeddings local) | Modelo adicional en `inference` | Mejora recuperación semántica de patrones heterogéneos. | Riesgo OWASP `LLM08:2025` (inversión de embeddings, fugas en índices ANN si no se pre-filtra RLS), mayor RAM/CPU local, exige nuevo DPIA. | **Diferir a Fase 2 (opt-in tras DPIA)** |
| **Base vectorial dedicada (Qdrant / Milvus / Chroma)** | Apache-2.0 | Sí | **+1 servicio** | Rendimiento ANN a gran escala (>10M vectores). | Rompe simplicidad de `D1`, duplica aislamiento multi-tenant (sin RLS nativo unificado), aumenta complejidad de backup/DSAR. | **Descartar** |
| **GraphRAG / Neo4j** | GPLv3 (Community) / Comercial | Sí | **+1 servicio** | Consultas multi-salto ricas en grafos masivos. | Licencia GPLv3 incompatible con distribución simple; sobrecarga desproporcionada para ventana de 2048 tokens de `Qwen2.5-1.5B`. | **Descartar** (usar tabla `tactical_edge` en PG17) |

---

## 2. War Room y Observabilidad en Tiempo Real

| Alternativa | Licencia | Offline / Local | Nuevos servicios | Ventajas clave | Desventajas / Riesgos | Recomendación |
|---|---|---|---|---|---|---|
| **FastAPI SSE (`sse-starlette` BSD-3 / nativo) + Outbox PG17 + `LISTEN/NOTIFY`** | BSD-3-Clause / MIT | Sí | **Ninguno** | Flujo unidireccional ideal para monitoreo; reconexión `Last-Event-ID`; atomicidad transaccional; atraviesa `deploy/gateway.conf` con `proxy_buffering off`; sin nueva superficie CSRF. | Unidireccional (mutaciones siguen vía REST idempotente, lo cual es deseable). | **Adoptar (Ciclo 4)** |
| **WebSockets (FastAPI/Starlette)** | BSD-3-Clause | Sí | Ninguno | Bidireccional de baja latencia. | Complejidad de autenticación/CSRF en handshake, reconexión manual, estado de sesión en memoria, innecesario cuando las acciones humanas son REST. | **Descartar** |
| **OpenTelemetry Python (`opentelemetry-api` + `sdk`)** | Apache-2.0 | Sí (exportador OTLP/JSONL local opt-in) | Ninguno obligatorio | Estándar W3C `traceparent`, correlación end-to-end (API → Dispatch → `llama.cpp`), integración futura sin vendor lock-in. | Requiere sanitizador estricto en `SpanProcessor` para nunca registrar prompts/PII. | **Adoptar (Ciclo 4 — opt-in local)** |
| **Stack externo (Kafka + Prometheus + Grafana + Loki)** | Apache-2.0 / AGPLv3 | Parcial | **+3–4 servicios** | Observabilidad empresarial de alto volumen. | Excesivo para despliegue local/pilot; rompe restricción de recursos y complejidad (`D9`); Grafana/Loki AGPLv3. | **Descartar como dependencia core** (soportar vía OTLP opt-in) |

---

## 3. Chain of Custody — Criptografía, Firmas y Sellado Temporal

| Alternativa | Licencia | Offline / Local | Nuevos servicios | Ventajas clave | Desventajas / Riesgos | Recomendación |
|---|---|---|---|---|---|---|
| **`cryptography>=44` (Ed25519 + SHA-256 + AES-256-GCM) + JCS (RFC 8785)** | Apache-2.0 / BSD-3 | **100% Offline** | **Ninguno** (ya instalada) | Cero dependencias nuevas; Ed25519 es rápido, determinista y seguro; manifiestos verificables por CLI sin BD. | Sin autoridad temporal externa en modo air-gapped (mitigado con ancla Merkle local firmada). | **Adoptar (Ciclo 3 — Base obligatoria)** |
| **RFC 3161 Time-Stamp Authority (TSA) opt-in** | Estándar abierto (ASN.1 / `cryptography`) | No (solo si el usuario habilita TSA externo) | Ninguno | Prueba criptográfica ante terceros de existencia en una fecha dada. | Requiere egreso HTTP controlado; debe permanecer deshabilitado por defecto (Privacy/Offline-First). | **Adoptar como modo opt-in (Ciclo 3)** |
| **Sigstore / Rekor público** | Apache-2.0 | No (log público) | Externo | Transparencia pública global. | **Riesgo de fuga de metadatos** en un log público inmutable para auditorías confidenciales. | **Descartar para evidencias confidenciales** |
| **Blockchain / DLT dedicada** | Varias | Complejo | **+1 red** | Inmutabilidad distribuida. | Complejidad operativa extrema, conflicto con DSAR/retención, innecesario frente a cadena SHA-256 + Ed25519 + trigger PG. | **Descartar** |

---

## 4. GREEN Team — Validadores de Artefactos Defensivos

| Artefacto | Alternativa | Licencia | Offline / Local | Pros / Contras | Recomendación |
|---|---|---|---|---|---|
| **Sigma (SIEM)** | Validador nativo contra **Sigma Specification 2.0** (`PyYAML`) | **Public Domain (Spec) + MIT (`PyYAML`)** | Sí | Cero fricción de licencias; validación estricta de `logsource`, `detection`, `condition`, nivel y prueba contra eventos sintéticos. | **Adoptar (Ciclo 6)** |
| **Sigma (SIEM)** | `pySigma` | **LGPL-2.1** | Sí | Conversión a backends SIEM (Splunk, Elastic, Sentinel). | **Solo extra opcional** (`--extra green-sigma`) para evitar acoplamiento LGPL en el núcleo MIT. |
| **Nginx** | `nginxinc/crossplane` | **Apache-2.0** | Sí | Parser oficial AST en Python puro sin requerir binario `nginx -t` en el contenedor API. | **Adoptar (Ciclo 6)** |
| **WAF (ModSecurity / OWASP CRS)** | Parser SecLang determinista propio en Python | **MIT** | Sí | Valida sintaxis `SecRule`, fases, acciones, rango de IDs privados (`900000-999999`), detección ReDoS y prueba contra `CapturePair` sin dependencias C/Go. | **Adoptar (Ciclo 6)** |
| **WAF (Coraza Go CLI)** | `corazawaf/coraza` | Apache-2.0 | Sí (requiere binario Go) | Motor WAF completo. | **Diferir como validador externo opt-in** (evita añadir toolchain Go al Dockerfile Python). |

---

## 5. Security Hardening & Testing

| Herramienta | Licencia | Offline / Hermético | Rol en KronShield | Recomendación |
|---|---|---|---|---|
| **`pytest`** | MIT | Sí | Suite principal unitaria e integración (ya instalada). | **Mantener y expandir** |
| **`Hypothesis`** | MPL-2.0 | Sí (con `@settings(database=None, derandomize=True)` en CI) | Property-based testing sobre `evaluate_scope`, `canonical_http_target`, `ScopeRule`, `redact_text`, `sarif.read_report`, `ExecutionBudget`. | **Adoptar en grupo `dev` (Ciclo 1)** |
| **`Schemathesis`** | MIT | Sí (contra ASGI en memoria usando `contracts/openapi-v1.json`) | Fuzzing de contrato OpenAPI v1 (verifica `extra="forbid"`, RFC 9457, ausencia de 500s). | **Adoptar en grupo `dev` (Ciclo 1)** |
| **`Atheris` (libFuzzer)** | Apache-2.0 | Sí (Linux only) | Fuzzing guiado por cobertura en C/Python. | **Opcional** (no soporta Windows nativo; preferir Hypothesis + corpus determinista multiplataforma). |
