# Arquitectura Objetivo, Roadmap por Ciclos, Estrategia de Pruebas y Checklist de Cumplimiento

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Principios rectores:** *Privacy by Design*, *Privacy by Default*, *Security by Design*, *Defense in Depth*, *Least Privilege*, *Data Minimization*, *Zero Trust* (en fronteras de red y datos), *Compliance as Code* y *Accountability*.

---

## 1. Propuesta de Arquitectura Objetivo

La arquitectura objetivo **respeta estrictamente** la estructura hexagonal existente de KronShield (`domain/`, `application/`, `adapters/`, `infra/`, `cli/`, `frontend/`, `migrations/`), su modelo multi-tenant con PostgreSQL RLS y su filosofía *offline-first*. No se introducen microservicios, colas externas ni dependencias pesadas innecesarias.

### 1.1 Diagrama de Arquitectura Objetivo de Privacidad y Cumplimiento

```mermaid
flowchart TD
    subgraph Client["Capa Cliente (Web React + CLI Typer)"]
        WebUI["Web UI + Aviso Privacidad (ISO 29184) + Portal DSAR"]
        CLI["CLI Typer + Puerta Consentimiento IA Externa"]
    end

    subgraph Edge["Perímetro y Seguridad"]
        GW["Nginx Gateway (CSP + HSTS Prod + Access Log Redactado)"]
    end

    subgraph App["Núcleo de Aplicación (FastAPI + Domain/Application)"]
        Auth["Auth & Sessions (OIDC MFA / Lockout / Revoke-All)"]
        DLP["Motor DLP / Redactor PII (Determinista)"]
        PrivacySvc["Servicio Privacidad: Consentimientos (TS 27560) + DSAR"]
        Cipher["DocumentCipher v2 (AES-256-GCM + key_id / Keyring / KMS-ready)"]
        AuditLog["Logger JSON Redactado + Emisor security_audit_event"]
    end

    subgraph Data["Persistencia y Mantenimiento (PostgreSQL 17 RLS)"]
        PGCore["Tablas Negocio + RLS 100% verificado en CI"]
        PGPriv["consent_record · privacy_notice_version · dsar_request · dsar_tombstone"]
        PGAudit["security_audit_event (Append-Only + Hash Chain)"]
        Sweeper["Maintenance Sweeper (sweep-all: evidencias + sesiones + retention_days)"]
    end

    subgraph AI["Motores de IA"]
        LocalLLM["llama.cpp Local (Air-gapped, Default)"]
        ExtLLM["Groq / Proveedor Externo (Opt-in + Allowlist + DLP + Audit)"]
    end

    WebUI --> GW --> Auth
    WebUI --> GW --> PrivacySvc
    CLI --> DLP --> ExtLLM
    Auth --> AuditLog --> PGAudit
    PrivacySvc --> PGPriv
    PrivacySvc --> PGCore
    Cipher --> PGCore
    Sweeper --> PGCore
    Sweeper --> PGPriv
    App --> LocalLLM
```

### 1.2 Resumen de adaptaciones por capa (sin sobreingeniería)

| Capa / Módulo | Adaptación propuesta | Qué NO cambia (preservación arquitectónica) |
|---|---|---|
| **Aplicación — DLP y Egreso IA** (`application/redaction.py`, `gpt/prompts.py`, `cli/report.py`) | Nuevo módulo puro `application/redaction.py` con detección y redacción determinista de PII/secretos (emails, JWT/Bearer, API keys, cookies, RUT/DNI, tarjetas, IPs privadas). Puerta obligatoria en `--with-ai` + registro de egreso. | No se reemplaza `llama.cpp` ni se alteran sus contratos de inferencia local. |
| **Dominio / Aplicación — Privacidad** (`application/privacy.py`, `adapters/api/privacy.py`, `infra/privacy.py`) | Gestión de versiones de aviso de privacidad (`ISO 29184`), registros de consentimiento (`ISO TS 27560`) y flujos DSAR (exportación JSON portátil, rectificación, restricción y supresión por seudonimización/tombstone `ADR-PRIV-002`). | Se preserva la inmutabilidad criptográfica de `authorization_decision`, `evidence_disposition` y `analysis_publication`. |
| **Criptografía y Seguridad** (`application/documents.py`, `deploy/gateway.conf`, `compose.yaml`) | Añadir `key_id` + keyring multi-clave a `DocumentCipher` (`ADR-PRIV-006`); añadir CSP y perfil HTTPS/HSTS en Nginx; activar autenticación/ACL en Redis; revocación masiva de sesiones y lockout en `PilotStore`. | Se mantiene AES-256-GCM con AAD y el modelo de cookies `__Host-`. |
| **Observabilidad y Auditoría** (`core/logger.py`, nueva migración `security_audit_event`) | Formateador JSON con redactor automático de secretos/PII + tabla append-only `security_audit_event` encadenada por hash por organización con RLS. | Se conservan las tablas de decisiones de negocio y `X-Request-ID`. |
| **Ciclo de vida y Retención** (`deploy/pilot.py`, nueva función SQL `sweep_all_retention`) | Subcomando `maintenance sweep-all` que ejecuta `sweep_evidence_retention()`, purga `web_session`/`login_attempt`/`pilot_token` expirados y aplica `organization.retention_days` respetando `legal_hold`. | Se mantiene el mecanismo de `evidence_disposition` y el flujo de `withdrawals.csv` extendido con `dsar_tombstone.csv`. |
| **Frontend y Reportes** (`frontend/src/`, `reports/report_html.py`) | Enlace/vista de Aviso de Privacidad, centro de preferencias/DSAR del usuario, metadato `<meta name="ai-generated">` (EU AI Act Art. 50) y banner de clasificación en informes HTML. | Se mantiene React + Vite + TanStack Query sin librerías CMP externas. |
| **CI/CD — Compliance as Code** (`.github/workflows/python-app.yml`) | Jobs/pasos de `pip-audit`, `npm audit`, SAST (`bandit`), secret scanning (`gitleaks`), SBOM CycloneDX y test de introspección 100% RLS en PostgreSQL. | Se preservan los 4 jobs actuales (`checks`, `postgres`, `web-contract`, `pilot`). |

---

## 2. Roadmap de Implementación por Ciclos (Ciclos 0 a 9)

Cada ciclo concluye con un **Quality Gate (`QG-n`) verificable y bloqueante**: no se avanza al siguiente ciclo mientras existan incumplimientos críticos en su alcance.

| Ciclo | Nombre y objetivo | Tareas del backlog | Brechas cerradas | Quality Gate bloqueante (`QG`) |
|---|---|---|---|---|
| **Ciclo 0** | **Diagnóstico, inventario vivo y línea base normativa** — Formalizar el catálogo de PII verificable por máquina y los criterios de revisión legal inicial. | `PRIV-001`, `PRIV-002` | GAP-001 | **QG-0:** Inventario PII en formato verificable (`schema-pii-catalog.yaml`) validado contra todas las tablas existentes de Alembic `0016` sin columnas huérfanas; obligaciones `ORG-001`–`ORG-007` asignadas a responsables. |
| **Ciclo 1** | **Riesgos críticos y vulneraciones existentes** — Cerrar la fuga de PII hacia Groq y aplicar marcado inmediato de transparencia IA (EU AI Act Art. 50). | `PRIV-003`, `PRIV-004`, `PRIV-005` | GAP-003, GAP-017 | **QG-1:** 100% de pruebas DLP con PII/secretos sintéticos muestran 0 fugas hacia Groq; `--with-ai` falla cerrado sin confirmación explícita; HTML generado incluye metadato `ai-generated` y aviso visible. |
| **Ciclo 2** | **Fundamentos arquitectónicos y seguridad** — Endurecer logging redactado, rotación de claves `DocumentCipher`, cabeceras CSP/HSTS, Redis ACL y revocación de sesiones/lockout. | `PRIV-006`, `PRIV-007`, `PRIV-008`, `PRIV-009`, `PRIV-010` | GAP-007, GAP-008, GAP-011 | **QG-2:** Ningún log contiene tokens/emails/contraseñas en pruebas sintéticas; `DocumentCipher` supera test de rotación `v1 -> v2`; Nginx emite CSP estricta; Redis rechaza conexión sin credenciales; revocación masiva invalida todas las sesiones del usuario. |
| **Ciclo 3** | **Licitud, consentimiento y transparencia** — Implementar avisos de privacidad versionados (ISO 29184), registros de consentimiento (TS 27560), avisos de minimización y clasificación de reportes. | `PRIV-011`, `PRIV-012`, `PRIV-013`, `PRIV-014` | GAP-002, GAP-004, GAP-005, GAP-015, GAP-019 | **QG-3:** API y Web UI exponen aviso de privacidad versionado (accesibilidad axe-core sin errores); recibo JSON de consentimiento cumple estructura TS 27560; revocar consentimiento bloquea el tratamiento dependiente; reportes HTML muestran clasificación. |
| **Ciclo 4** | **Derechos de los titulares (ARCO / DSAR)** — Implementar exportación portátil, rectificación, restricción y supresión por seudonimización/tombstone preservando integridad forense. | `PRIV-015`, `PRIV-016`, `PRIV-017`, `PRIV-018` | GAP-006 | **QG-4:** Prueba E2E completa de los 5 derechos (acceso/exportación JSON, rectificación, restricción, oposición y supresión) sobre usuario sintético; tras supresión, `pilot_account`/`web_session`/`pilot_token` = 0 filas, `identity.subject` seudonimizado irreversiblemente y hashes de planes/publicaciones siguen íntegros. |
| **Ciclo 5** | **Gestión del ciclo de vida de los datos** — Automatizar purga de evidencias, sesiones expiradas y `organization.retention_days` con `legal_hold` y restauración segura de backups. | `PRIV-019`, `PRIV-020`, `PRIV-021` | GAP-010, GAP-022 | **QG-5:** `maintenance sweep-all` ejecutado dos veces es idempotente; purga sesiones/evidencias vencidas y respeta `legal_hold`; ensayo de restauración re-aplica `withdrawals.csv` y `dsar_tombstones.csv` dejando 0 registros suprimidos accesibles. |
| **Ciclo 6** | **Proveedores, integraciones y transferencias** — Política de allowlist de proveedores por organización, registro de subencargados y verificación de requisitos de transferencia internacional. | `PRIV-022`, `PRIV-023` | GAP-014 | **QG-6:** Intento de usar proveedor externo no autorizado por la organización devuelve `403 provider_not_allowed`; registro de subencargados documenta jurisdicción, mecanismo de transferencia y estado DPA (`ORG-001`). |
| **Ciclo 7** | **Gobernanza, auditoría y gestión de riesgos** — Bitácora append-only `security_audit_event` con hash chain, EIPD/DPIA (ISO 29134), SOP de respuesta a brechas (3 h / 72 h) y paquete PIMS. | `PRIV-024`, `PRIV-025`, `PRIV-026`, `PRIV-027` | GAP-012, GAP-013, GAP-016, GAP-023 | **QG-7:** `security_audit_event` rechaza `UPDATE`/`DELETE` para rol runtime y valida integridad de cadena hash; EIPD inicial y SOP de brechas completados; simulacro tabletop documentado con contención vía `kill_switch` + exportación forense. |
| **Ciclo 8** | **Automatización del cumplimiento y Quality Gates (CI/CD)** — Integrar SAST, SCA, secret scanning, SBOM, verificación 100% RLS y pruebas de regresión de privacidad/prompt injection en GitHub Actions. | `PRIV-028`, `PRIV-029`, `PRIV-030` | GAP-009, GAP-020, GAP-021, GAP-024 | **QG-8:** Workflow CI en verde con 0 hallazgos críticos/altos en `pip-audit`, `npm audit`, `bandit` y secret scanning; test de introspección confirma 100% RLS en `pentest_agent.*`; test de prompt injection sobre `llama.cpp` en verde; SBOM publicado como artefacto de build. |
| **Ciclo 9** | **Validación integral y preparación para producción** — Auditoría de cierre, verificación de obligaciones legales/organizacionales (`ORG-001`–`ORG-007`) y firma de *Go-Live Readiness*. | `PRIV-031`, `PRIV-032` | Todas (`GAP-001`–`GAP-024`) | **QG-9 (Go-Live Gate):** 100% de QG-0 a QG-8 aprobados; 0 riesgos residuales en nivel Crítico o Alto sin plan de mitigación firmado; evidencia firmada de cierre de `ORG-001` a `ORG-007` para despliegues productivos con datos reales. |

---

## 3. Estrategia de Pruebas y Compliance as Code

Toda prueba debe utilizar **exclusivamente datos sintéticos** (identidades ficticias, RUT/emails de prueba RFC 2606 `@example.invalid`, tokens sintéticos, PDFs mínimos sintéticos).

| Nivel de prueba | Herramientas / Ubicación | Qué valida | Frecuencia |
|---|---|---|---|
| **Unitarias de privacidad y DLP** | `pytest` (`tests/test_redaction.py`, `tests/test_privacy_models.py`, `tests/test_documents.py`) | Redacción determinista de PII/secretos, esquema TS 27560, rotación `key_id`, metadatos EU AI Act Art. 50, filtro redactor de logs. | Cada push / PR |
| **Integración PostgreSQL + RLS** | `pytest integration/` (`integration/test_postgres_tenancy.py`, `test_privacy_rls.py`) | Aislamiento multi-tenant de tablas nuevas (`consent_record`, `dsar_request`, `security_audit_event`), introspección `pg_class` 100% RLS, cadena hash append-only, purga `sweep-all` y `legal_hold`. | Cada push / PR |
| **Contrato OpenAPI + Frontend E2E** | `contracts.export --check`, `oasdiff`, Playwright + `@axe-core/playwright` (`frontend/tests/`) | Compatibilidad hacia atrás del contrato API v1, visibilidad y accesibilidad del Aviso de Privacidad, gestión de consentimientos y flujo DSAR en navegador. | Cada push / PR |
| **Seguridad y Supply Chain CI** | `bandit`, `pip-audit`, `npm audit`, `gitleaks`, `cyclonedx-py` | Ausencia de secretos en historial/diff, vulnerabilidades en dependencias Python/Node, patrones inseguros en código y SBOM reproducible. | Cada PR + semanal programado |
| **Ensayos operativos y resiliencia** | `docs/OPERATIONS.md` + `tests/test_pilot_recovery.py` | Restauración aislada con re-aplicación de retiros y tombstones DSAR; simulacro de contención de brecha (`kill_switch` + `revoke-all`). | Por release / trimestral |

---

## 4. Checklist Maestro de Cumplimiento (Preparación para Producción)

Marcar como `[x]` únicamente con evidencia verificable (commit, salida de CI o documento firmado).

### Controles técnicos (Ingeniería)
- [x] **PII-01:** Catálogo de PII (`schema-pii-catalog.yaml`) sincronizado y validado en CI contra migraciones Alembic (`PRIV-001` — `tests/test_pii_catalog.py`, `integration/test_pii_catalog.py`).
- [x] **PII-02:** Egreso a Groq (`--with-ai`) bloqueado por defecto, con redacción DLP verificada y registro de auditoría (`PRIV-003`, `PRIV-004` — `application/redaction.py`, `cli/report.py`, `gpt/prompts.py`, `gpt/summarize.py`).
- [x] **PII-03:** Metadatos y avisos de contenido generado por IA (EU AI Act Art. 50) presentes en todos los reportes asistidos por IA (`PRIV-005` — `reports/report_html.py`, `tests/test_reports.py`).
- [x] **PII-04:** `core/logger.py` y logs del gateway/API estructurados en JSON, rotados y con redacción automática de PII/secretos (`PRIV-006` — `core/logger.py`, `adapters/api/app.py`, `deploy/gateway.conf`, `tests/test_logging.py`).
- [x] **PII-05:** `DocumentCipher` soporta rotación de claves (`key_id` + keyring) sin tiempo de inactividad (`PRIV-007` — `application/documents.py`, `migrations/versions/0017_document_key_version.py`, `tests/test_documents.py`).
- [x] **PII-06:** Gateway Nginx emite CSP estricta (y HSTS en perfil HTTPS); Redis requiere autenticación/ACL; PostgreSQL usa TLS en modo producción (`PRIV-008`, `PRIV-009` — `deploy/gateway.conf`, `deploy/gateway-tls.conf.example`, `compose.yaml`, `adapters/api/app.py`, `tests/test_security_hardening.py`).
- [x] **PII-07:** Lockout progresivo en login local y endpoint `revoke-all` de sesiones operativos (`PRIV-010` — `migrations/versions/0018_auth_hardening.py`, `infra/pilot_auth.py`, `infra/auth_store.py`, `adapters/api/auth.py`, `tests/test_security_hardening.py`).
- [x] **PII-08:** Aviso de privacidad versionado (ISO 29184) visible en Web UI y API (`PRIV-011`, `PRIV-012`, `PRIV-013` — `migrations/versions/0019_privacy_consent.py`, `adapters/api/privacy.py`, `frontend/src/features/privacy.tsx`, `frontend/src/features/signin.tsx`).
- [x] **PII-09:** Registro y revocación de consentimientos (ISO TS 27560) persistidos con RLS y verificados por pruebas (`PRIV-011`, `PRIV-012`, `PRIV-013` — `application/privacy.py`, `infra/privacy.py`, `tests/test_privacy.py`).
- [x] **PII-10:** Flujos DSAR completos (exportación JSON portátil, rectificación, restricción, oposición y supresión/seudonimización) probados (`PRIV-015`–`PRIV-018` — `migrations/versions/0020_dsar_lifecycle.py`, `infra/privacy.py`, `adapters/api/privacy.py`, `frontend/src/features/privacy.tsx`, `cli/web.py`, `tests/test_dsar.py`).
- [x] **PII-11:** Purga automatizada (`sweep_all_retention` / `deploy/pilot.py sweep-all` y `audit purge-local`) cubre evidencias, sesiones/tokens expirados y `organization.retention_days` respetando `legal_hold` (`PRIV-019`, `PRIV-021`).
- [x] **PII-12:** Procedimiento de backup/restauración documenta cifrado de dumps y exportación/re-aplicación de `withdrawals.csv` + `dsar_tombstones.csv` (`PRIV-020` — `deploy/pilot.py`, `docs/OPERATIONS.md`).
- [x] **PII-13:** Allowlist de proveedores de IA por organización aplicada en servidor con default cerrado (`PRIV-022`, `PRIV-023` — `migrations/versions/0022_provider_policy.py`, `adapters/api/privacy.py`, `docs/compliance/SUBPROCESSORS_AND_TRANSFERS.md`).
- [x] **PII-14:** Bitácora `security_audit_event` append-only con hash chain y RLS verificada (`PRIV-024`, `PRIV-025`, `PRIV-027` — `migrations/versions/0023_security_audit_log.py`, `infra/audit_log.py`, `docs/compliance/INCIDENT_RESPONSE_SOP.md`).
- [x] **PII-15:** CI ejecuta SAST (`bandit`), SCA (`pip-audit`, `npm audit`), secret scanning (`gitleaks`), SBOM CycloneDX, verificación 100% RLS y prueba de prompt injection (`PRIV-028`–`PRIV-030`).

### Controles legales y organizacionales (No resolubles solo por código)
- [ ] **LEG-01 (`ORG-001`):** DPAs y garantías de transferencia internacional (SCC / ZDR) firmados con subencargados activos.
- [ ] **LEG-02 (`ORG-002`):** Aviso de Privacidad y Términos de Uso validados por asesoría legal.
- [ ] **LEG-03 (`ORG-003`):** DPO / Encargado de Prevención (Ley 21.719) designado y canal de titulares habilitado.
- [ ] **LEG-04 (`ORG-004`):** ROPA/RAT y EIPD/DPIA (ISO 29134) aprobados y firmados.
- [ ] **LEG-05 (`ORG-005`):** SOP de notificación de brechas (3 h ANCI/CSIRT, 72 h APDP/DPA) aprobado y ensayado.
- [ ] **LEG-06 (`ORG-006`):** Protocolo de validación jurídica de mandatos de pentesting vigente antes de abrir perfiles activos R1–R3.
- [ ] **LEG-07 (`ORG-007`):** Programa de alfabetización en IA (EU AI Act Art. 4) y privacidad ejecutado para el equipo.
