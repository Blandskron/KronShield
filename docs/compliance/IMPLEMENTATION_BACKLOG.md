# Backlog de Tareas Ejecutables de Privacidad y Cumplimiento (`PRIV-001` a `PRIV-032`)

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Propósito:** Backlog autocontenido para que un agente o equipo de ingeniería ejecute la evolución de cumplimiento **ciclo por ciclo** (Ciclos 0 a 9) sin repetir la investigación normativa.
- **Convenciones:**
  - **Prioridad:** `P0` (Crítica / Bloqueante inmediato), `P1` (Alta / Requerida para producción), `P2` (Media / Consolidación).
  - **Complejidad estimada:** `S` (<= 1 día), `M` (2–3 días), `L` (4–5 días).
  - Toda nueva tabla en `pentest_agent` DEBE incluir `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY` y políticas para `pentest_agent_runtime`.
  - Toda modificación de API DEBE actualizar `contracts/openapi-v1.json` y `frontend/src/api.generated.ts` sin romper compatibilidad v1 (`oasdiff`).

---

## Ciclo 0 — Diagnóstico, inventario y alcance normativo

### `PRIV-001` · Crear catálogo de clasificación PII verificable por máquina
- **Objetivo:** Formalizar en YAML la clasificación PII, base legal y retención de todas las tablas y columnas de `pentest_agent` y SQLite local.
- **Alcance:** Crear `docs/compliance/schema-pii-catalog.yaml` y un script/test validador que contraste las columnas reales de PostgreSQL (Alembic `head`) contra el catálogo.
- **Componentes afectados:** `docs/compliance/schema-pii-catalog.yaml`, `integration/test_pii_catalog.py`.
- **Fundamento normativo:** GDPR Art. 30; Ley 21.719 Art. 3; ISO/IEC 27701:2025 A.1; ISO/IEC 29100:2024 (`GAP-001`).
- **Dependencias:** Ninguna. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** Cada tabla y columna en `pentest_agent` está catalogada con `pii_class` (`none|indirect|direct|credential|special_risk`), `purpose`, `retention_rule` y `dsar_action`.
- **Pruebas requeridas:** `pytest integration/test_pii_catalog.py` falla si existe una columna en PostgreSQL ausente del catálogo.
- **Definición de terminado (DoD):** Catálogo versionado en git, test verde en CI de PostgreSQL.

### `PRIV-002` · Crear registro de seguimiento de obligaciones legales y organizacionales
- **Objetivo:** Habilitar una matriz operativa para que Legal/Dirección cierren `ORG-001` a `ORG-007` en paralelo a los ciclos de ingeniería.
- **Alcance:** Plantillas de ROPA, checklist de DPA/SCC y matriz RACI en `docs/compliance/GOVERNANCE_TRACKER.md`.
- **Componentes afectados:** `docs/compliance/GOVERNANCE_TRACKER.md`.
- **Fundamento normativo:** GDPR Art. 24; Ley 21.719 Art. 49 (`GAP-023`).
- **Dependencias:** Ninguna. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** Cada obligación `ORG-001`–`ORG-007` tiene dueño, evidencia esperada y fecha objetivo previa a producción.
- **Pruebas requeridas:** Revisión documental en QG-0.
- **DoD:** Documento aprobado y enlazado desde `docs/compliance/README.md`.

---

## Ciclo 1 — Riesgos críticos y vulneraciones existentes

### `PRIV-003` · Implementar motor determinista de redacción DLP de PII y secretos
- **Objetivo:** Evitar fuga de PII o credenciales en prompts externos, importaciones y logs mediante un módulo puro sin dependencias externas pesadas.
- **Alcance:** Crear `application/redaction.py` con detección y reemplazo determinista (`[REDACTED:<TYPE>]`) para emails, tokens Bearer/JWT, claves API (`gsk_`, `sk-`, `AKIA`), cabeceras `Authorization`/`Cookie`/`Set-Cookie`, RUT chileno, tarjetas (Luhn), IPs privadas y querystrings sensibles en URLs.
- **Componentes afectados:** `application/redaction.py`, `tests/test_redaction.py`.
- **Fundamento normativo:** GDPR Arts. 5(1)(c), 25, 32; Ley 21.719 Art. 3(c); ISO/IEC 29151:2026 (`GAP-003`, `GAP-015`).
- **Dependencias:** Ninguna. · **Prioridad:** `P0` · **Complejidad:** `M`
- **Criterios de aceptación:** `redact_text()` y `redact_finding()` devuelven texto sanitizado + estadísticas de redacción (conteo por categoría, sin incluir los valores originales).
- **Pruebas requeridas:** Suite con corpus sintético de >= 25 patrones (emails, JWT, RUT, cookies, URLs con `?token=`, claves API) verificando 0% de fuga y preservación de datos técnicos válidos (CVE, CWE, códigos HTTP).
- **DoD:** Código tipado, 100% tests unitarios en verde, sin dependencias externas nuevas.

### `PRIV-004` · Proteger egreso a Groq en CLI (`report generate --with-ai`) con DLP y puerta de consentimiento
- **Objetivo:** Eliminar el envío sin control de hallazgos crudos a Groq (EE. UU.).
- **Alcance:** (1) Exigir confirmación explícita `--confirm-external-ai` (o variable `PENTEST_AGENT_ALLOW_EXTERNAL_AI=1`) en `cli/report.py`; (2) aplicar `application/redaction.py` sobre `url`, `detail` y `extra` y **excluir `payload`** del prompt por defecto en `gpt/prompts.py`; (3) emitir registro local estructurado de transferencia (sin contenido crudo: timestamp, proveedor, modelo, conteo de redacciones, hash del input).
- **Componentes afectados:** `cli/report.py`, `gpt/prompts.py`, `gpt/summarize.py`, `gpt/client.py`, `tests/test_report_cli.py`.
- **Fundamento normativo:** GDPR Arts. 5, 44–49; Ley 21.719 Arts. 27–28 (`GAP-003`).
- **Dependencias:** `PRIV-003`. · **Prioridad:** `P0` · **Complejidad:** `M`
- **Criterios de aceptación:** Ejecutar `report generate --with-ai` sin `--confirm-external-ai` aborta con código de salida 2 y mensaje claro sobre transferencia a Groq (EE. UU.); con confirmación, el payload HTTP enviado al mock de Groq no contiene PII ni `payload` crudo.
- **Pruebas requeridas:** Tests unitarios con mock de `gpt.client` verificando bloqueo por defecto, redacción efectiva y ausencia del campo `payload`.
- **DoD:** Tests en verde, `README.md` actualizado con el nuevo flag y advertencia de transferencia.

### `PRIV-005` · Incorporar etiquetado de transparencia IA conforme a EU AI Act Art. 50
- **Objetivo:** Marcar visiblemente y de forma legible por máquina todo contenido generado o asistido por IA en reportes HTML (tanto `llama.cpp` como Groq).
- **Alcance:** Añadir en `reports/report_html.py` metadatos `<meta name="ai-generated" content="true">`, `<meta name="ai-provider" ...>`, `<meta name="ai-model" ...>` y un bloque visible de advertencia de origen IA + estado de supervisión humana (`revisado por aprobador` vs. `borrador no revisado` en CLI).
- **Componentes afectados:** `reports/report_html.py`, `tests/test_reports.py`.
- **Fundamento normativo:** EU AI Act (Reg. UE 2024/1689) Art. 50 (vigente desde 2 ago 2026) (`GAP-017`).
- **Dependencias:** `PRIV-004`. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** Todo HTML con resumen Groq o conclusión de modelo local incluye meta-tags estándar y aviso escapado; reportes 100% deterministas omiten `ai-generated=true`.
- **Pruebas requeridas:** Assertions en `tests/test_reports.py` para reportes deterministas, `llama.cpp` y Groq.
- **DoD:** Tests verdes, CSP del HTML preservada intacta.

---

## Ciclo 2 — Fundamentos arquitectónicos y seguridad

### `PRIV-006` · Reemplazar `core/logger.py` por logging JSON estructurado con redacción y rotación
- **Objetivo:** Eliminar `pentest.log` sin rotación ni redacción y habilitar logs de acceso redactados para API/gateway.
- **Alcance:** Refactorizar `core/logger.py` para usar formateador JSON a `stdout` por defecto, filtro de redacción vía `application/redaction.py`, rotación `RotatingFileHandler` solo si se configura `PENTEST_AGENT_LOG_FILE`, y habilitar logging estructurado en API excluyendo headers `Authorization`/`Cookie` y query params sensibles.
- **Componentes afectados:** `core/logger.py`, `adapters/api/app.py`, `deploy/gateway.conf`, `tests/test_logging.py`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.15; GDPR Art. 32 (`GAP-011`).
- **Dependencias:** `PRIV-003`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Logs emitidos son JSON válido con `timestamp`, `level`, `request_id`, `event`; cualquier secreto/email/token sintético se redacta antes de escribirse.
- **Pruebas requeridas:** Tests unitarios que inyectan Bearer tokens, cookies y emails en mensajes de log y verifican redacción 100%.
- **DoD:** `pentest.log` ya no se crea por defecto en el directorio de trabajo; tests verdes.

### `PRIV-007` · Añadir versionado de claves (`key_id`) y soporte keyring en `DocumentCipher`
- **Objetivo:** Habilitar rotación de claves de cifrado AES-256-GCM sin downtime y preparar integración futura con KMS (`ADR-PRIV-006`).
- **Alcance:** Migración Alembic `0017_document_key_version` añadiendo `key_id text NOT NULL DEFAULT 'v1'` a `authorization_document` y `evidence_projection`; actualizar `application/documents.py` para aceptar un mapa `{key_id: key}` (manteniendo retrocompatibilidad con una clave única `v1`) e incluir `key_id` en el AAD para registros nuevos (`v2+`).
- **Componentes afectados:** `migrations/versions/0017_document_key_version.py`, `application/documents.py`, `infra/engagements.py`, `infra/evidence.py`, `tests/test_documents.py`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.24; GDPR Art. 32 (`GAP-008`).
- **Dependencias:** Ninguna. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Registros existentes (`v1`) siguen descifrándose tras rotar la clave activa a `v2`; nuevos documentos se cifran con `v2`; comando de re-cifrado offline disponible en `deploy/pilot.py`.
- **Pruebas requeridas:** Tests unitarios y de integración PostgreSQL verificando cifrado `v1`, rotación a `v2`, lectura mixta y fallo limpio si falta una clave.
- **DoD:** Migración reversible (`upgrade`/`downgrade`), `SCHEMA_REVISION` actualizado, tests verdes.

### `PRIV-008` · Endurecer cabeceras de seguridad en Nginx Gateway (CSP y perfil HTTPS/HSTS)
- **Objetivo:** Cerrar brechas de cabeceras web defensivas en `deploy/gateway.conf`.
- **Alcance:** Añadir `Content-Security-Policy` estricta compatible con el bundle Vite (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), `Permissions-Policy: geolocation=(), microphone=(), camera=()`, y plantilla `deploy/gateway-tls.conf.example` con TLS 1.3 y `Strict-Transport-Security`.
- **Componentes afectados:** `deploy/gateway.conf`, `deploy/gateway-tls.conf.example`, `frontend/tests/`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.20, A.8.28; GDPR Art. 32 (`GAP-008`).
- **Dependencias:** Ninguna. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** La app web carga sin errores de CSP en consola durante `playwright test`; las cabeceras aparecen en respuestas `/` y `/api/v1/*`.
- **Pruebas requeridas:** Test Playwright verifica ausencia de violaciones CSP y presencia de cabeceras de seguridad.
- **DoD:** E2E `pilot.spec.ts` en verde sin errores de consola.

### `PRIV-009` · Habilitar autenticación en Redis y validación TLS PostgreSQL en modo producción
- **Objetivo:** Eliminar servicios internos sin autenticación y exigir cifrado en tránsito para PostgreSQL en modo OIDC/producción.
- **Alcance:** Generar secreto Redis en `deploy/pilot.py seed` y arrancar Redis con `--requirepass` en `compose.yaml`; validar en `adapters/api/app.py` (modo `oidc`) que `PENTEST_AGENT_RUNTIME_URL` incluye `sslmode` en `{require, verify-ca, verify-full}` salvo override explícito de test local.
- **Componentes afectados:** `compose.yaml`, `deploy/pilot.py`, `adapters/api/app.py`, `tests/test_oidc.py`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.20, A.8.24; GDPR Art. 32 (`GAP-008`).
- **Dependencias:** Ninguna. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** `redis-cli ping` sin contraseña devuelve `NOAUTH`; `create_app()` en modo `oidc` rechaza URLs PostgreSQL sin `sslmode` seguro.
- **Pruebas requeridas:** Test unitario de `create_app()` + smoke check en Compose.
- **DoD:** Compose piloto arranca sano y tests verdes.

### `PRIV-010` · Implementar lockout progresivo en cuentas locales y revocación masiva de sesiones
- **Objetivo:** Mitigar fuerza bruta distribuida y permitir cierre inmediato de todas las sesiones ante compromiso o baja de usuario.
- **Alcance:** Añadir columnas `failed_attempts`, `locked_until` a `pilot_account` (migración Alembic), bloqueo progresivo tras 5 fallos consecutivos, y endpoint `POST /api/v1/auth/sessions/revoke-all` (para el propio usuario y para `platform_admin` sobre un `user_id` objetivo).
- **Componentes afectados:** `migrations/versions/0018_auth_hardening.py`, `infra/pilot_auth.py`, `infra/auth_store.py`, `adapters/api/auth.py`, `contracts/openapi-v1.json`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.5.17, A.8.5; GDPR Art. 32 (`GAP-007`).
- **Dependencias:** `PRIV-007`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** 5 intentos fallidos bloquean autenticación con `429 account_locked`; `revoke-all` elimina todas las filas de `web_session` y `pilot_token` del usuario.
- **Pruebas requeridas:** Tests unitarios e integración PostgreSQL de lockout y revocación global.
- **DoD:** Contrato OpenAPI actualizado sin breaking changes, tests verdes.

---

## Ciclo 3 — Licitud, consentimiento y transparencia

### `PRIV-011` · Modelar avisos de privacidad versionados y registros de consentimiento (ISO 29184 / TS 27560)
- **Objetivo:** Crear la persistencia con RLS para avisos de privacidad y recibos auditables de consentimiento (`ADR-PRIV-005`).
- **Alcance:** Migración Alembic `0019_privacy_consent` con tablas `privacy_notice_version` (`version`, `locale`, `content_sha256`, `effective_from`, `summary_json`) y `consent_record` (`id`, `user_id`, `org_id`, `purpose`, `notice_version`, `status` [`granted|revoked`], `granted_at`, `revoked_at`, `proof_digest`), ambas con `ENABLE/FORCE RLS`.
- **Componentes afectados:** `migrations/versions/0019_privacy_consent.py`, `application/privacy.py`, `infra/privacy.py`.
- **Fundamento normativo:** GDPR Arts. 7, 12–14; Ley 21.719 Arts. 12, 14 ter; ISO 29184:2020; ISO TS 27560:2023 (`GAP-004`, `GAP-005`).
- **Dependencias:** `PRIV-010`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Un usuario solo puede leer/gestionar sus propios consentimientos bajo RLS; los registros de otorgamiento/revocación son auditables y generan recibo JSON compatible con ISO/IEC TS 27560.
- **Pruebas requeridas:** Tests de integración RLS verificando aislamiento entre usuarios y generación de recibo TS 27560.
- **DoD:** Migración reversible, cobertura RLS 100%, tests verdes.

### `PRIV-012` · Exponer API de aviso de privacidad y gestión granular de consentimientos
- **Objetivo:** Permitir consultar el aviso vigente y otorgar/revocar consentimientos opcionales desde Web y CLI.
- **Alcance:** Endpoints `GET /api/v1/privacy/notice` (público), `GET /api/v1/privacy/consents`, `POST /api/v1/privacy/consents`, `DELETE /api/v1/privacy/consents/{purpose}` y `GET /api/v1/privacy/consents/{id}/receipt` (formato TS 27560).
- **Componentes afectados:** `adapters/api/privacy.py`, `adapters/api/app.py`, `contracts/openapi-v1.json`, `frontend/src/api.generated.ts`.
- **Fundamento normativo:** GDPR Arts. 7, 12–14; Ley 21.719 Arts. 12, 14 ter (`GAP-004`, `GAP-005`).
- **Dependencias:** `PRIV-011`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Revocar un consentimiento surte efecto inmediato; las respuestas llevan `Cache-Control: no-store` y protección CSRF en mutaciones web.
- **Pruebas requeridas:** Tests de API (`tests/test_privacy_api.py`) + verificación OpenAPI `oasdiff`.
- **DoD:** Contrato actualizado, tests verdes.

### `PRIV-013` · Integrar Aviso de Privacidad y Centro de Preferencias en Frontend Web
- **Objetivo:** Cumplir transparencia por capas (ISO 29184) y facilitar la gestión de consentimientos al usuario final.
- **Alcance:** Enlace "Privacidad" en `signin.tsx` y `workspace.tsx`, modal/vista accesible con el aviso por capas (responsable, finalidades, plazos, transferencias, derechos, cookies estrictamente necesarias, uso B2B +18) y panel de consentimientos con descarga de recibo JSON.
- **Componentes afectados:** `frontend/src/features/signin.tsx`, `frontend/src/workspace.tsx`, `frontend/src/features/privacy.tsx`, `frontend/tests/`.
- **Fundamento normativo:** GDPR Arts. 12–14; Ley 21.719 Art. 14 ter; ISO 29184:2020; ePrivacy (`GAP-004`, `GAP-005`, `GAP-015`).
- **Dependencias:** `PRIV-012`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Accesibilidad WCAG/axe-core sin violaciones; el usuario puede leer el aviso antes de iniciar sesión y otorgar/revocar consentimientos tras autenticar.
- **Pruebas requeridas:** Test Playwright (`frontend/tests/privacy.spec.ts`) incluyendo `axe-core`.
- **DoD:** Build frontend sin errores TS y tests Playwright en verde.

### `PRIV-014` · Añadir avisos de minimización en formularios y clasificación visible en reportes HTML
- **Objetivo:** Prevenir ingesta incidental de PII en campos libres (`reason`, `label`) y etiquetar la confidencialidad de reportes descargados.
- **Alcance:** Textos de ayuda en formularios de motivos/etiquetas indicando no introducir PII; añadir cabecera/pie de clasificación (`CONFIDENCIAL · USO AUTORIZADO`) y fecha de vigencia en `reports/report_html.py`.
- **Componentes afectados:** `frontend/src/features/planning.tsx`, `frontend/src/features/administration.tsx`, `reports/report_html.py`, `tests/test_reports.py`.
- **Fundamento normativo:** GDPR Art. 5(1)(c), 25; ISO 27002:2022 A.5.12 (`GAP-002`, `GAP-019`).
- **Dependencias:** `PRIV-005`. · **Prioridad:** `P2` · **Complejidad:** `S`
- **Criterios de aceptación:** Todos los reportes HTML muestran clasificación y marca temporal UTC; formularios muestran recordatorio de minimización.
- **Pruebas requeridas:** Assertions en `tests/test_reports.py`.
- **DoD:** Tests verdes.

---

## Ciclo 4 — Derechos de los titulares (ARCO / DSAR)

### `PRIV-015` · Implementar exportación de datos del titular (Derecho de Acceso y Portabilidad)
- **Objetivo:** Permitir al usuario descargar en JSON estructurado todos los datos personales asociados a su identidad.
- **Alcance:** Endpoint `GET /api/v1/privacy/me/export` que reúne (bajo RLS del propio usuario) `identity`, membresías de organización/proyecto, sesiones activas (solo metadatos sin tokens), consentimientos y listado de registros donde figura como actor.
- **Componentes afectados:** `application/privacy.py`, `infra/privacy.py`, `adapters/api/privacy.py`, `tests/test_dsar.py`.
- **Fundamento normativo:** GDPR Arts. 15, 20; Ley 19.628 Art. 12; Ley 21.719 Arts. 5, 9 (`GAP-006`).
- **Dependencias:** `PRIV-012`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Devuelve JSON válido con `Content-Disposition: attachment`, SHA-256 en cabecera `ETag`, nunca expone hashes de contraseñas, salts, tokens ni datos de otros usuarios/tenants.
- **Pruebas requeridas:** Tests de integración verificando completitud de datos propios y aislamiento estricto frente a otros usuarios.
- **DoD:** Contrato OpenAPI actualizado, tests verdes.

### `PRIV-016` · Implementar rectificación y restricción/bloqueo temporal de cuenta
- **Objetivo:** Habilitar los derechos de rectificación (p. ej. cambio de `username` en piloto o sincronización de atributos OIDC) y limitación/bloqueo temporal del tratamiento.
- **Alcance:** Migración `0020_dsar_lifecycle` añadiendo `processing_restricted boolean NOT NULL DEFAULT false` y `deleted_at timestamptz` a `identity`, más tabla `dsar_request` (con plazo límite `due_at` a 30 días) y `dsar_tombstone`; endpoints `PATCH /api/v1/privacy/me` y `POST /api/v1/privacy/dsar`.
- **Componentes afectados:** `migrations/versions/0020_dsar_lifecycle.py`, `infra/privacy.py`, `adapters/api/privacy.py`, `adapters/api/auth.py`.
- **Fundamento normativo:** GDPR Arts. 16, 18, 21; Ley 21.719 Arts. 6, 8 (`GAP-006`).
- **Dependencias:** `PRIV-015`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Una cuenta con `processing_restricted=true` puede consultar sus propios datos DSAR pero queda bloqueada para nuevos análisis/operaciones; cada solicitud DSAR registra fecha de recepción y vencimiento legal.
- **Pruebas requeridas:** Tests de integración PostgreSQL verificando transición de estados y bloqueo operativo.
- **DoD:** Migración reversible, RLS verificado, tests verdes.

### `PRIV-017` · Implementar supresión por seudonimización irreversible y tombstones (`ADR-PRIV-002`)
- **Objetivo:** Cumplir el derecho de supresión sin destruir la integridad forense e inmutabilidad de autorizaciones y decisiones históricas.
- **Alcance:** Procedimiento transaccional `erasure_user(user_id)` que: (1) revoca y elimina físicamente `web_session`, `pilot_token`, `pilot_account`, `organization_membership`, `project_membership`, `platform_admin`; (2) reemplaza `identity.subject` por `deleted:<sha256(user_id || random_salt_descartado)>` y marca `deleted_at = now()`; (3) registra `dsar_tombstone(user_id, executed_at, reason_code)` para re-aplicación en restauraciones de backup.
- **Componentes afectados:** `infra/privacy.py`, `application/privacy.py`, `adapters/api/privacy.py`, `tests/test_dsar.py`.
- **Fundamento normativo:** GDPR Art. 17(1) y 17(3)(b)/(e); Ley 21.719 Art. 7 (`GAP-006`).
- **Dependencias:** `PRIV-016`. · **Prioridad:** `P1` · **Complejidad:** `L`
- **Criterios de aceptación:** Tras ejecutar supresión, el usuario no puede iniciar sesión, sus credenciales/sesiones = 0 filas, el `subject` original no existe en PostgreSQL, y los planes/publicaciones históricos conservan sus hashes SHA-256 válidos.
- **Pruebas requeridas:** Test de integración completo de creación de actividad → supresión → verificación de 0 PII residual + integridad de reportes históricos.
- **DoD:** Tests verdes, documentación del modelo de tombstone actualizada.

### `PRIV-018` · Exponer portal de derechos DSAR en Frontend Web y CLI
- **Objetivo:** Hacer accesibles los derechos de exportación, rectificación, restricción y solicitud de supresión directamente al titular.
- **Alcance:** Sección "Mis datos y privacidad" en `frontend/src/features/privacy.tsx` y subcomandos `pentest-agent privacy export` / `privacy consents` en `cli/web.py`.
- **Componentes afectados:** `frontend/src/features/privacy.tsx`, `cli/web.py`, `frontend/tests/privacy.spec.ts`.
- **Fundamento normativo:** GDPR Art. 12(2); Ley 21.719 Art. 11 (`GAP-006`).
- **Dependencias:** `PRIV-017`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** El titular puede descargar su exportación JSON y gestionar solicitudes desde la UI con confirmación explícita en acciones destructivas (supresión).
- **Pruebas requeridas:** Test E2E Playwright verificando descarga de exportación y solicitud DSAR.
- **DoD:** Paridad web/CLI verificada, tests en verde.

---

## Ciclo 5 — Gestión del ciclo de vida de los datos

### `PRIV-019` · Implementar `legal_hold` y función SQL unificada `sweep_all_retention()`
- **Objetivo:** Automatizar la purga de sesiones vencidas, evidencias expiradas y datos sujetos a `organization.retention_days` (`ADR-PRIV-003`).
- **Alcance:** Migración `0021_retention_automation` añadiendo `legal_hold boolean NOT NULL DEFAULT false` en `project` y función `pentest_agent.sweep_all_retention()` que: (1) invoca `sweep_evidence_retention()`; (2) purga `login_attempt`, `web_session` y `pilot_token` expirados (> 24 h); (3) purga proyecciones/reportes expirados según `organization.retention_days` omitiendo proyectos con `legal_hold=true`.
- **Componentes afectados:** `migrations/versions/0021_retention_automation.py`, `deploy/pilot.py`, `integration/test_retention.py`.
- **Fundamento normativo:** GDPR Art. 5(1)(e); Ley 21.719 Art. 3(f); ISO 27701:2025 (`GAP-010`).
- **Dependencias:** `PRIV-017`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Ejecución repetida es 100% idempotente; proyectos con `legal_hold=true` nunca son purgados; devuelve resumen JSON con conteos eliminados por tabla.
- **Pruebas requeridas:** Tests de integración PostgreSQL con registros expirados, vigentes y bajo `legal_hold`.
- **DoD:** Migración reversible, subcomando `python deploy/pilot.py sweep-all` operativo y probado.

### `PRIV-020` · Integrar `dsar_tombstones.csv` y cifrado de dumps en el procedimiento de respaldo y restauración
- **Objetivo:** Garantizar que una restauración desde backup nunca resucite identidades suprimidas ni evidencias retiradas.
- **Alcance:** Actualizar `docs/OPERATIONS.md` y añadir script/subcomando de verificación en `deploy/pilot.py` que exporte `dsar_tombstone` junto a `withdrawals.csv`, re-aplique ambos en el destino aislado antes de levantar la API y documente el cifrado del dump en reposo.
- **Componentes afectados:** `deploy/pilot.py`, `docs/OPERATIONS.md`, `tests/test_pilot_recovery.py`.
- **Fundamento normativo:** GDPR Arts. 17, 32; ISO 27002:2022 A.8.13 (`GAP-022`).
- **Dependencias:** `PRIV-019`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Ensayo de restauración automatizado demuestra que un usuario suprimido después del backup queda seudonimizado inmediatamente tras restaurar y antes de aceptar tráfico HTTP.
- **Pruebas requeridas:** Test de recuperación en `tests/test_pilot_recovery.py`.
- **DoD:** Runbook actualizado y ensayo verificado.

### `PRIV-021` · Añadir limpieza segura y TTL configurable para SQLite local y artefactos CLI
- **Objetivo:** Evitar acumulación indefinida de hallazgos sin cifrar en máquinas locales de operadores.
- **Alcance:** Comando `pentest-agent audit purge-local --older-than-days N` que elimina archivos expirados en `results/` y filas vencidas en SQLite local (ejecutando `VACUUM` tras borrar).
- **Componentes afectados:** `cli/audit.py`, `infra/offline_results.py`, `tests/test_saved_results.py`.
- **Fundamento normativo:** GDPR Art. 5(1)(e); ISO 29151:2026 (`GAP-010`, `GAP-011`).
- **Dependencias:** Ninguna. · **Prioridad:** `P2` · **Complejidad:** `S`
- **Criterios de aceptación:** Archivos y registros anteriores a N días son eliminados y `VACUUM` libera páginas de SQLite; modo `--dry-run` muestra qué se eliminaría sin modificar disco.
- **Pruebas requeridas:** Tests unitarios con archivos y SQLite temporales.
- **DoD:** Tests verdes, comando documentado en `README.md`.

---

## Ciclo 6 — Proveedores, integraciones y transferencias

### `PRIV-022` · Implementar política de allowlist de proveedores externos por organización
- **Objetivo:** Permitir que cada organización controle explícitamente si autoriza inferencia externa y qué proveedores/regiones están permitidos.
- **Alcance:** Migración `0022_provider_policy` añadiendo `external_ai_policy jsonb NOT NULL DEFAULT '{"enabled":false,"allowed_providers":[]}'` en `organization` y validación en API/configuración antes de cualquier invocación externa futura.
- **Componentes afectados:** `migrations/versions/0022_provider_policy.py`, `infra/engagements.py`, `adapters/api/engagements.py`, `contracts/openapi-v1.json`.
- **Fundamento normativo:** GDPR Arts. 28, 44–49; Ley 21.719 Arts. 27–28 (`GAP-014`).
- **Dependencias:** `PRIV-019`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Por defecto `enabled=false` (*Privacy by Default*); solo `org_admin` puede modificar la política; intentos hacia proveedores fuera de `allowed_providers` fallan con `403 provider_not_allowed`.
- **Pruebas requeridas:** Tests de integración verificando denegación por defecto y control de rol `org_admin`.
- **DoD:** Contrato OpenAPI actualizado, tests verdes.

### `PRIV-023` · Publicar Registro de Subencargados y Matriz de Transferencias Internacionales
- **Objetivo:** Documentar de forma transparente todos los subencargados, jurisdicciones, garantías de transferencia y controles técnicos asociados.
- **Alcance:** Crear `docs/compliance/SUBPROCESSORS_AND_TRANSFERS.md` con tabla viva de proveedores (Groq, OIDC IdP, hosting/backup, registros de imágenes), mecanismos legales requeridos (SCC / adecuación / consentimiento explícito) y enlaces a `ORG-001`.
- **Componentes afectados:** `docs/compliance/SUBPROCESSORS_AND_TRANSFERS.md`.
- **Fundamento normativo:** GDPR Arts. 28(2), 44–49; Ley 21.719 Arts. 27–28 (`GAP-014`).
- **Dependencias:** `PRIV-022`. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** Todo proveedor identificado en `DATA_INVENTORY_AND_FLOWS.md` figura con rol, país, datos transferidos y requisito contractual.
- **Pruebas requeridas:** Revisión de consistencia en QG-6.
- **DoD:** Documento versionado y enlazado desde el aviso de privacidad.

---

## Ciclo 7 — Gobernanza, auditoría y gestión de riesgos

### `PRIV-024` · Crear bitácora append-only `security_audit_event` con encadenamiento hash y RLS
- **Objetivo:** Disponer de trazabilidad forense inmutable de eventos de seguridad y privacidad (`ADR-PRIV-004`).
- **Alcance:** Migración `0023_security_audit_log` creando `pentest_agent.security_audit_event` (`id`, `org_id`, `seq`, `actor_id`, `event_type`, `resource_type`, `resource_id`, `request_id`, `metadata_json`, `prev_hash`, `event_hash`, `occurred_at`) con `ENABLE/FORCE RLS`, únicamente `INSERT`/`SELECT` para `pentest_agent_runtime` (sin `UPDATE`/`DELETE`) y helper de emisión en `infra/audit_log.py`.
- **Componentes afectados:** `migrations/versions/0023_security_audit_log.py`, `infra/audit_log.py`, `integration/test_audit_log.py`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.15; GDPR Art. 5(2), 32; Ley 21.663 (`GAP-012`).
- **Dependencias:** `PRIV-022`. · **Prioridad:** `P1` · **Complejidad:** `L`
- **Criterios de aceptación:** Intentos de `UPDATE` o `DELETE` con rol runtime fallan por permisos PostgreSQL; función verificadora comprueba la integridad de `prev_hash -> event_hash` por organización; `metadata_json` pasa por `application/redaction.py`.
- **Pruebas requeridas:** Tests de integración de inmutabilidad, detección de alteración de hash y aislamiento multi-tenant.
- **DoD:** Migración reversible, tests verdes.

### `PRIV-025` · Instrumentar eventos clave de seguridad y privacidad en la API
- **Objetivo:** Registrar en `security_audit_event` todas las acciones críticas de identidad, acceso y privacidad.
- **Alcance:** Emitir eventos en: login exitoso/fallido, lockout, logout, `revoke-all`, cambios de membresía, descarga de mandato PDF, otorgamiento/revocación de consentimiento, creación/ejecución de DSAR, cambios de `kill_switch` y cambios de `external_ai_policy`. Exponer consulta paginada `GET /api/v1/organizations/{org_id}/audit-events` para `org_admin`.
- **Componentes afectados:** `adapters/api/auth.py`, `adapters/api/pilot.py`, `adapters/api/memberships.py`, `adapters/api/engagements.py`, `adapters/api/privacy.py`, `contracts/openapi-v1.json`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.15; GDPR Art. 5(2); Ley 21.663 (`GAP-012`).
- **Dependencias:** `PRIV-024`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Cada acción crítica genera exactamente 1 evento verificable con `request_id` correlacionado y 0 secretos en `metadata_json`.
- **Pruebas requeridas:** Tests de API verificando emisión de eventos y acceso exclusivo de `org_admin`.
- **DoD:** Contrato OpenAPI actualizado, tests verdes.

### `PRIV-026` · Elaborar Evaluación de Impacto en Privacidad (EIPD/DPIA) conforme a ISO/IEC 29134:2023
- **Objetivo:** Cumplir la obligación legal de EIPD previa para tratamientos de alto riesgo (plataforma de auditoría de seguridad + componentes de IA).
- **Alcance:** Crear `docs/compliance/DPIA_ISO29134.md` evaluando necesidad, proporcionalidad, riesgos a los derechos y libertades de titulares, controles mitigadores y criterios de re-evaluación (obligatoria antes de activar R1–R3 o RAG/MCP).
- **Componentes afectados:** `docs/compliance/DPIA_ISO29134.md`.
- **Fundamento normativo:** GDPR Art. 35; Ley 21.719 Art. 15 ter; ISO/IEC 29134:2023 (`GAP-016`).
- **Dependencias:** `PRIV-025`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** Cubre los 4 ejes de ISO 29134:2023 (descripción sistemática, necesidad/proporcionalidad, evaluación de riesgos, plan de tratamiento) con sección de firma para `ORG-004`.
- **Pruebas requeridas:** Revisión contra checklist ISO 29134 en QG-7.
- **DoD:** Documento versionado listo para firma legal/DPO.

### `PRIV-027` · Crear SOP de respuesta a incidentes y notificación de brechas (3 h ANCI / 72 h GDPR-APDP)
- **Objetivo:** Dotar a operación y seguridad de un procedimiento ejecutable y una herramienta de exportación forense ante brechas.
- **Alcance:** Crear `docs/compliance/INCIDENT_RESPONSE_SOP.md` (clasificación de severidad, contención vía `kill_switch` + `revoke-all`, plazos legales 3 h CSIRT/ANCI, 72 h GDPR/APDP, comunicación a titulares) y subcomando `deploy/pilot.py export-incident-bundle --org-id ...` que exporta eventos de auditoría y metadatos con SHA-256.
- **Componentes afectados:** `docs/compliance/INCIDENT_RESPONSE_SOP.md`, `deploy/pilot.py`, `tests/test_incident_bundle.py`.
- **Fundamento normativo:** GDPR Arts. 33–34; Ley 21.719 Art. 14 sexies; Ley 21.663 Arts. 8–9; ISO 27002:2022 A.5.24–A.5.28 (`GAP-013`).
- **Dependencias:** `PRIV-025`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** El bundle forense se genera en < 10 s con datos sintéticos, incluye hash de verificación y excluye secretos/contraseñas.
- **Pruebas requeridas:** Test automatizado de exportación + acta de simulacro tabletop documentada.
- **DoD:** SOP versionado, comando probado en verde.

---

## Ciclo 8 — Automatización del cumplimiento y Quality Gates (CI/CD)

### `PRIV-028` · Integrar SAST, SCA, secret scanning y SBOM en GitHub Actions
- **Objetivo:** Automatizar la detección de vulnerabilidades, secretos y composición de dependencias en cada PR.
- **Alcance:** Añadir job `security-compliance` en `.github/workflows/python-app.yml` ejecutando `bandit -r adapters application cli core domain gpt infra reports`, `pip-audit`, `npm audit --audit-level=high` (en `frontend/`), `gitleaks` y generación de SBOM CycloneDX como artefacto de workflow.
- **Componentes afectados:** `.github/workflows/python-app.yml`.
- **Fundamento normativo:** ISO/IEC 27002:2022 A.8.25–A.8.31; NIST PF (`GAP-020`).
- **Dependencias:** `PRIV-006`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** El job bloquea el merge si detecta secretos, vulnerabilidades críticas/altas sin excepción documentada o hallazgos SAST de severidad alta.
- **Pruebas requeridas:** Ejecución verificada en PR de prueba en GitHub Actions.
- **DoD:** Job verde y SBOM descargable en artefactos CI.

### `PRIV-029` · Añadir Quality Gate automatizado de cobertura 100% RLS en PostgreSQL
- **Objetivo:** Impedir regresiones de aislamiento multi-tenant al agregar nuevas tablas en futuras migraciones.
- **Alcance:** Añadir test en `integration/test_postgres_tenancy.py` que consulte `pg_class` / `pg_namespace` y verifique que **todas** las tablas en `pentest_agent` (salvo catálogos globales explícitamente permitidos como `role`) tienen `relrowsecurity = true` y `relforcerowsecurity = true`.
- **Componentes afectados:** `integration/test_postgres_tenancy.py`.
- **Fundamento normativo:** GDPR Arts. 25, 32; ISO 27701:2025 (`GAP-009`).
- **Dependencias:** `PRIV-024`. · **Prioridad:** `P1` · **Complejidad:** `S`
- **Criterios de aceptación:** El test falla inmediatamente si se crea una tabla sin RLS forzado.
- **Pruebas requeridas:** `pytest integration/test_postgres_tenancy.py`.
- **DoD:** Test activo en el job `postgres` de GitHub Actions.

### `PRIV-030` · Añadir suite de regresión anti-prompt-injection y gate arquitectónico para IA futura
- **Objetivo:** Blindar el motor de inferencia local contra inyección indirecta y establecer gate preventivo para RAG/MCP (`GAP-024`).
- **Alcance:** Añadir fixtures sintéticos con instrucciones hostiles y secretos falsos en `tests/test_local_inference.py` verificando adherencia estricta a `json_schema` y no-exfiltración; añadir sección obligatoria de privacidad/EIPD en plantilla de PR (`.github/PULL_REQUEST_TEMPLATE.md`).
- **Componentes afectados:** `tests/test_local_inference.py`, `.github/PULL_REQUEST_TEMPLATE.md`.
- **Fundamento normativo:** EU AI Act; ISO 27002:2022 A.8.25; NIST PF 1.1 (`GAP-021`, `GAP-024`).
- **Dependencias:** `PRIV-028`. · **Prioridad:** `P2` · **Complejidad:** `S`
- **Criterios de aceptación:** Pruebas de inyección indirecta en verde; plantilla de PR incluye verificación de PII, RLS y EIPD.
- **Pruebas requeridas:** `pytest tests/test_local_inference.py`.
- **DoD:** Tests y plantilla integrados en `main`.

---

## Ciclo 9 — Validación integral y preparación para producción

### `PRIV-031` · Ejecutar auditoría técnica integral de cierre y ensayo E2E de cumplimiento
- **Objetivo:** Verificar de extremo a extremo todos los controles técnicos de los Ciclos 0 a 8 sobre una instancia limpia del piloto/staging.
- **Alcance:** Ejecutar suite completa (Python, integración PostgreSQL/RLS, Playwright/axe-core, seguridad CI), ensayo de rotación de claves, ensayo DSAR completo, ensayo `sweep-all` + restauración con tombstones y simulacro de incidente.
- **Componentes afectados:** `docs/compliance/VALIDATION_REPORT.md` (evidencias de ejecución).
- **Fundamento normativo:** GDPR Art. 24, 32(1)(d); ISO 27701:2025 Cláusula 9 (`QG-9`).
- **Dependencias:** `PRIV-001` a `PRIV-030`. · **Prioridad:** `P1` · **Complejidad:** `M`
- **Criterios de aceptación:** 100% de los ítems técnicos (`PII-01` a `PII-15`) del Checklist Maestro en verde con evidencia reproducible (commit SHA y logs sintéticos).
- **Pruebas requeridas:** Todas las suites automatizadas + ensayos operativos documentados.
- **DoD:** Informe de validación sin incumplimientos críticos ni altos abiertos.

### `PRIV-032` · Cierre de Go-Live Readiness y verificación de firmas legales/organizacionales
- **Objetivo:** Confirmar que no se despliegue en producción con datos personales reales hasta cerrar los requisitos fuera de código (`ORG-001`–`ORG-007`).
- **Alcance:** Revisión conjunta Ingeniería + Seguridad + Legal/DPO del Checklist Maestro (`LEG-01` a `LEG-07`), actualización de `docs/STATUS.md` y registro de la versión de cumplimiento lista para producción.
- **Componentes afectados:** `docs/compliance/TARGET_ARCHITECTURE_AND_ROADMAP.md`, `docs/compliance/GOVERNANCE_TRACKER.md`, `docs/STATUS.md`.
- **Fundamento normativo:** GDPR Art. 24; Ley 21.719 Art. 49; ISO/IEC 27701:2025 (`GAP-023`).
- **Dependencias:** `PRIV-031`. · **Prioridad:** `P0` (para Go-Live) · **Complejidad:** `S`
- **Criterios de aceptación:** Checklist `PII-01`–`PII-15` y `LEG-01`–`LEG-07` firmados con fecha y responsable.
- **Pruebas requeridas:** Revisión formal de QG-9.
- **DoD:** Acta de aprobación de paso a producción archivada y repositorio etiquetado.
