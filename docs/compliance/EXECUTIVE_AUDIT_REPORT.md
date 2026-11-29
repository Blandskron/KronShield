# Informe Ejecutivo de Auditoría, Aplicabilidad Normativa y Decisiones Arquitectónicas

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Sistema auditado:** KronShield (`blandskron-pentest-agent` v0.2.0)
- **Alcance:** Repositorio completo (API FastAPI, dominio, aplicación, infraestructura PostgreSQL/Alembic, CLI Typer, Frontend React/Vite, motores de IA local `llama.cpp` y externo `Groq`, Docker Compose, Nginx Gateway y CI/CD GitHub Actions).

---

## 1. Informe Ejecutivo de Auditoría

### 1.1 Resumen del estado actual

**KronShield** es una plataforma open source (licencia MIT) para la gestión de autorizaciones de auditoría de seguridad, revisión offline de alcance, análisis de evidencias (White, Blue, Purple y Yellow Team) y generación de informes verificables. Actualmente la ejecución activa contra objetivos remotos está deshabilitada y el despliegue principal corresponde a un piloto en Docker Compose con modo de autenticación local (`pilot`) o federada (`oidc`).

Desde el punto de vista de **ingeniería de seguridad base**, el proyecto exhibe una madurez inusualmente alta para una versión `0.2.0`:

- **Aislamiento multi-tenant estricto en base de datos:** PostgreSQL 17 con `ENABLE` y `FORCE ROW LEVEL SECURITY` en todas las tablas de negocio, rol de ejecución sin privilegios (`pentest_agent_runtime`, `NOSUPERUSER`, `NOBYPASSRLS`) validado en cada conexión (`infra/auth_store.py:18-27`, `adapters/api/app.py:192-199`) y claves foráneas compuestas por `(org_id, project_id)`.
- **Segregación de funciones (SoD):** separación criptográfica y en RLS entre `operator` y `approver` para autorizaciones, permisos de evidencia y publicación de análisis (`migrations/versions/0003_engagements.py`, `0008_evidence_permissions.py`, `0014_analysis_publication.py`).
- **Cifrado autenticado en reposo para artefactos sensibles:** `AES-256-GCM` con AAD vinculado a tenant, proyecto, documento y digest SHA-256 para mandatos PDF y proyecciones de evidencia (`application/documents.py:18-69`).
- **Privacidad ejemplar en inferencia local:** servicio `llama.cpp` (`Qwen2.5-1.5B-Instruct`) confinado en red interna sin salida a internet (`internal: true`), sistema de archivos solo lectura, `--no-cache-prompt --log-disable`, verificación SHA-256 de pesos, opt-in explícito por permiso y bloqueo por diseño de evidencia `restricted` y `SARIF` (`compose.inference.yaml`, `application/evidence.py:84-87`).
- **Protección de sesiones y cookies:** cookies opacas con `__Host-`, `HttpOnly`, `SameSite=Lax`, `Secure` (en OIDC), tokens almacenados solo como hash SHA-256, `scrypt` con mitigación de timing attacks y protección CSRF por origen + token en comparación constante (`adapters/api/auth.py`, `infra/pilot_auth.py`).

Sin embargo, desde la perspectiva de **protección de datos personales, privacidad demostrable y cumplimiento normativo integral (GDPR, Ley 21.719 de Chile, ISO/IEC 27701:2025, EU AI Act)**, el sistema presenta **brechas críticas y altas** que impiden declararlo listo para producción con datos personales reales:

| Dimensión | Nivel actual | Hallazgo principal |
|---|---|---|
| **Aislamiento y control de acceso** | Alto (sólido) | RLS + SoD + RBAC bien implementados; falta MFA/step-up en modo local, gestión de expiración/rotación de claves y aislamiento TLS interno para producción. |
| **IA externa y transferencias internacionales** | **Crítico (incumplido)** | `report generate --with-ai` envía `url`, `detail`, `payload` y `extra` sin redacción de PII ni puerta de consentimiento/auditoría al proveedor estadounidense **Groq** (`cli/report.py:27-33`, `gpt/prompts.py:1-48`). |
| **Transparencia, avisos y consentimiento** | **Crítico (incumplido)** | Ausencia total de aviso de privacidad, registro de bases legales, gestión de consentimientos (ISO 29184 / TS 27560) y divulgación formal de IA (EU AI Act Art. 50) en UI, API y CLI. |
| **Derechos de los titulares (ARCO / DSAR)** | **Crítico (incumplido)** | No existen endpoints, flujos ni procedimientos de acceso/exportación, rectificación, supresión/seudonimización, oposición ni portabilidad para `identity`, `pilot_account`, sesiones o referencias en tablas inmutables. |
| **Ciclo de vida y retención de datos** | **Alto (parcial)** | `evidence_retention` existe pero su purga (`sweep_evidence_retention`) es solo manual (`deploy/pilot.py:97-102`). `organization.retention_days` se almacena (`0001_tenancy.py:22`) pero **no se aplica en ningún proceso**. `web_session`, `login_attempt` y `pilot_token` expirados nunca se purgan automáticamente. |
| **Logs, auditoría y trazabilidad** | **Alto (parcial)** | Existen tablas inmutables de decisiones de negocio, pero `core/logger.py` escribe `pentest.log` en texto plano sin rotación ni redacción de PII; paralelamente, `deploy/gateway.conf:12` tiene `access_log off;` y `compose.yaml:50` ejecuta `--no-access-log`, dejando un vacío de auditoría HTTP/seguridad. |
| **Seguridad perimetral y CI/CD** | Medio (parcial) | Falta `Content-Security-Policy` y `Strict-Transport-Security` en el gateway; falta escaneo SAST, SCA/vulnerabilidades de dependencias, secret scanning y SBOM en `.github/workflows/python-app.yml`. |
| **Gobernanza, incidentes y cumplimiento legal** | **Crítico (ausente)** | Sin Registro de Actividades de Tratamiento (ROPA/RAT), sin DPIA/EIPD, sin SOP de notificación de brechas (72 h GDPR / Ley 21.719 / 3 h alerta temprana ANCI Ley 21.663) ni contratos DPA con subencargados. |

### 1.2 Resumen cuantitativo de la evaluación (24 requisitos consolidados)

- **Cumplido:** 2 (`8,3%`) — Aislamiento multi-tenant RLS y control de inferencia local air-gapped.
- **Parcialmente cumplido:** 9 (`37,5%`) — Autenticación/RBAC, cifrado en reposo/tránsito, minimización/clasificación, retención de evidencias, auditoría de decisiones, seguridad de reportes HTML, protección de datos sensibles/menores por diseño acotado, gobernanza de alcance legal.
- **Incumplido:** 11 (`45,8%`) — Egreso PII a Groq, avisos de privacidad/transparencia, consentimiento y registros TS 27560, derechos ARCO/DSAR, purga automatizada de sesiones/retención organizacional, logging estructurado y redactado, gestión de incidentes/brechas, gestión de proveedores/transferencias, EIPD/DPIA, cumplimiento continuo/Quality Gates, gobernanza documental/legal.
- **Pendiente de verificación:** 1 (`4,2%`) — Protección de respaldos externos y volúmenes Redis/SeaweedFS en despliegues de producción (dependiente del entorno del operador).
- **No aplicable:** 1 (`4,2%`) — Entrenamiento/fine-tuning de modelos propios y bases vectoriales/RAG/MCP (no presentes en el código actual; marcados como controles preventivos para el roadmap futuro).

---

## 2. Investigación y Matriz de Aplicabilidad Normativa

> **Nota metodológica (corte al 29 de noviembre de 2026):** Se verificaron versiones vigentes, enmiendas y fechas de entrada en vigor a partir de fuentes oficiales (EUR-Lex, Biblioteca del Congreso Nacional de Chile / Diario Oficial, ISO/IEC, NIST y OCDE). Se distingue explícitamente entre **Obligación legal**, **Estándar voluntario certificable/guía**, **Buena práctica** y **Recomendación de ingeniería**.

### 2.1 Marco legal obligatorio (según jurisdicción de despliegue y titulares)

| Norma / Jurisdicción | Versión y estado vigente (nov 2026) | Naturaleza | Aplicabilidad a KronShield | Requisitos clave verificables |
|---|---|---|---|---|
| **GDPR — Reglamento (UE) 2016/679** + **Reglamento Procesal (UE) 2025/2518** | 2016/679 vigente desde 25 may 2018. Reglamento procesal (UE) 2025/2518 publicado 12 dic 2025, en vigor 1 ene 2026, **aplicable desde 2 abr 2027** (casos transfronterizos). | **Obligación legal** (UE/EEE y extraterritorial Art. 3) | **Aplicable** si el operador despliega en UE/EEE o trata datos de usuarios/objetivos en la UE/EEE. | Principios (Art. 5), licitud (Art. 6), consentimiento (Art. 7), transparencia (Arts. 12–14), derechos DSAR (Arts. 15–22), privacidad desde el diseño/por defecto (Art. 25), encargados/DPA (Art. 28), ROPA (Art. 30), seguridad (Art. 32), notificación brechas 72 h (Arts. 33–34), DPIA (Art. 35), transferencias internacionales Cap. V (Arts. 44–49). |
| **Chile — Ley N° 19.628** (Protección de la Vida Privada) | Vigente actualmente con sus modificaciones hasta la plena entrada en vigencia de la Ley 21.719. | **Obligación legal** (Chile) | **Aplicable hoy** para despliegues/operaciones en Chile (BLANDSKRON). | Licitud/autorización expresa (Art. 4), deber de secreto y cuidado (Arts. 7, 11), derechos de acceso, modificación, cancelación y bloqueo (Art. 12), datos sensibles (Art. 10). |
| **Chile — Ley N° 21.719** (Protección de Datos Personales y creación de la APDP) modificada por **Ley N° 21.855** | Publicada 13 dic 2024. Vigencia original (1 dic 2026) **postergada al 15 de octubre de 2027** por **Ley N° 21.855** (Diario Oficial, 23 nov 2026). | **Obligación legal** (Chile — ventana de adecuación activa hasta oct 2027) | **Aplicable** (prioridad estratégica alta: el proyecto tiene origen en Chile y debe quedar alineado antes de oct 2027). | Principios de licitud, finalidad, proporcionalidad, calidad, responsabilidad, seguridad, transparencia y confidencialidad (Art. 3); derechos ARCO + portabilidad + bloqueo + oposición a decisiones automatizadas (Arts. 4–11); deber de información (Art. 14 ter); notificación de vulneraciones a la APDP y titulares (Art. 14 sexies); EIPD (Art. 15 ter); privacidad por diseño/defecto (Art. 14 quinquies); transferencias internacionales (Arts. 27–28); Modelo de Prevención de Infracciones y Encargado de Prevención (Art. 49). |
| **Chile — Ley N° 21.663** (Ley Marco de Ciberseguridad / ANCI) | Publicada 8 abr 2024. Vigencia general y ANCI desde **1 ene 2025**; deberes de reporte al CSIRT Nacional (Arts. 8–9) y régimen sancionatorio vigentes desde **1 mar 2025**. | **Obligación legal sectorial** (Chile: organismos del Estado, servicios esenciales y OIV) | **Aplicable indirecta/sectorialmente** cuando clientes de KronShield sean servicios esenciales u Operadores de Importancia Vital (OIV) o el SaaS califique como proveedor crítico. | Deber de reporte temprano de incidentes significativos al CSIRT Nacional (alerta temprana en **3 horas**, actualización 72 h, informe final 15 días), gestión continua de riesgos, trazabilidad y conservación de logs de seguridad. |
| **Chile — Ley N° 21.459** (Delitos Informáticos — Convenio de Budapest) | Publicada 20 jun 2022, vigente plenamente desde dic 2022; incorporada a Ley N° 20.393 (RPPJ). | **Obligación legal penal** (Chile; análogos en CFAA EE. UU., Directiva UE 2013/40/UE) | **Directamente aplicable** por la naturaleza de ciberseguridad/pentesting de KronShield. | Prohibición de acceso ilícito (Art. 2), interceptación ilícita (Art. 3), ataque a integridad de datos/sistemas (Arts. 1, 4). Exige trazabilidad irrefutable de autorización previa expresa (`authorization` + PDF cifrado + SoD) antes de habilitar cualquier fase activa futura (R1–R3). |
| **EU AI Act — Reglamento (UE) 2024/1689** + **Digital Omnibus on AI (UE) 2026/1744** | En vigor 1 ago 2024. Prohibiciones y alfabetización IA (Arts. 4–5) desde 2 feb 2025; GPAI desde 2 ago 2025; **transparencia Art. 50 y potestades sancionatorias vigentes desde 2 ago 2026**; plazo transitorio marcado Art. 50(2) al 2 dic 2026; Anexo III (alto riesgo) aplazado al **2 dic 2027** por Reg. (UE) 2026/1744. | **Obligación legal** (UE/EEE y salida usada en UE, Art. 2) | **Aplicable** a los flujos de IA (resumen Groq y propuestas `llama.cpp`) cuando se usen en la UE/EEE. | Obligación de alfabetización en IA (Art. 4), transparencia de contenido generado por IA (Art. 50 — etiquetado visible y metadatos legibles por máquina), prohibición de prácticas inaceptables (Art. 5), supervisión humana (ya presente en análisis offline, ausente en CLI `--with-ai`). |
| **Directiva ePrivacy 2002/58/CE** (Art. 5.3) | Vigente en UE/EEE (transpuesta en leyes nacionales). | **Obligación legal** (UE/EEE) | **Aplicable (exención técnica)** mientras solo se usen cookies estrictamente necesarias. | Las cookies actuales (`__Host-pentest-session`, `__Host-pentest-login`, `pentest-pilot-session`) son estrictamente necesarias para autenticación; no hay trackers ni cookies de terceros. Debe mantenerse documentado y verificado por pruebas. |

### 2.2 Estándares internacionales voluntarios, marcos y buenas prácticas

| Estándar / Marco | Edición vigente (nov 2026) | Naturaleza | Rol en KronShield |
|---|---|---|---|
| **OECD Privacy Guidelines** | Revisión **2013** (vigente; complementada por OECD AI Principles 2024). | Marco de referencia internacional (buena práctica) | Base conceptual de los 8 principios (Collection Limitation, Data Quality, Purpose Specification, Use Limitation, Security Safeguards, Openness, Individual Participation, Accountability). |
| **ISO/IEC 29100:2024** | **2.ª edición (2024)** — reemplaza 2011 + Amd 1:2018. | Estándar voluntario (marco de privacidad) | Terminología, roles (PII Controller / PII Processor) y 11 principios de privacidad usados para clasificar datos y flujos en `DATA_INVENTORY_AND_FLOWS.md`. |
| **ISO/IEC 27701:2025** | **2.ª edición (octubre 2025)** — reemplaza 2019; **ahora es un estándar de sistema de gestión independiente (PIMS)** con Anexo A reestructurado (Controlador, Encargado y Controles compartidos). | Estándar voluntario certificable | Referente objetivo para el PIMS de KronShield tanto en rol de proveedor SaaS (Encargado / Processor) como de operador de plataforma (Controlador / Controller). |
| **ISO/IEC 29151:2026** | **2.ª edición (2026)** — actualiza controles y requisitos de protección de PII. | Estándar voluntario (guía de controles PII) | Guía técnica para controles de minimización, redacción, enmascaramiento, retención y transferencia segura de PII. |
| **ISO/IEC 27001:2022/Amd 1:2024** y **ISO/IEC 27002:2022** | 3.ª edición (2022) + Enmienda 1:2024 (cambio climático en Cláusulas 4.1 y 4.2 para 27001); 93 controles en 4 temas en 27002:2022. | Estándar voluntario certificable (27001) / guía (27002) | Base de controles de seguridad técnica y organizacional (A.5.15–A.5.36, A.8.1–A.8.34): gestión de identidades, criptografía, logging, SDLC seguro, gestión de proveedores e incidentes. |
| **ISO/IEC 29134:2023** | **2.ª edición (2023)** — reemplaza 2017. | Estándar voluntario (guía PIA) | Metodología para ejecutar la Evaluación de Impacto en Privacidad (EIPD/DPIA) antes de habilitar IA externa, análisis sobre logs reales o fase activa R1–R3. |
| **ISO/IEC 29184:2020** | 1.ª edición (2020, vigente). | Estándar voluntario | Diseño de avisos de privacidad claros, por capas y mecanismos de consentimiento granular en la Web UI y la CLI. |
| **ISO/IEC TS 27560:2023** | Especificación técnica 1.ª edición (2023). | Estándar voluntario (estructura de datos) | Esquema JSON/relacional de registros y recibos de consentimiento (`consent_record`) para auditar otorgamiento, alcance y revocación. |
| **ISO/IEC 31700-1:2023** y **TR 31700-2:2026** | Parte 1 (2023) y Parte 2 casos de uso (2026). | Estándar voluntario (PbD) | Criterios de ingeniería de *Privacy by Design* y *Privacy by Default* durante todo el ciclo de vida del producto. |
| **NIST Privacy Framework** | **v1.0 (2020)** estándar final vigente; **v1.1 Initial Public Draft (CSWP 40, abr 2025)** alineado con NIST CSF 2.0 y riesgos de IA. | Marco voluntario (buena práctica) | Taxonomía operativa (Identify-P, Govern-P, Control-P, Communicate-P, Protect-P) utilizada para estructurar los Quality Gates y métricas continuas. |

### 2.3 Distinción de responsabilidades: Software Open Source vs. Operador de Despliegue

KronShield se distribuye bajo licencia MIT como software instalable (`docker compose` / paquete Python) y puede operarse en dos modelos:

1. **Modelo Self-Hosted (despliegue por cliente):** el cliente que despliega KronShield es el **Responsable del Tratamiento (Controller)** (o Encargado respecto a sus propios clientes auditados). BLANDSKRON actúa como **fabricante de software**, responsable de proveer capacidades de *Privacy by Design / by Default* (Art. 25 GDPR, Art. 14 quinquies Ley 21.719, ISO 31700-1) para que el desplegador pueda cumplir la ley.
2. **Modelo SaaS / Servicio Gestionado (operado por BLANDSKRON o un tercero):** el operador es **Responsable** respecto a los datos de cuentas, facturación y seguridad de la plataforma, y **Encargado (Processor)** respecto a los datos de proyectos, autorizaciones y evidencias de cada organización cliente. En este escenario aplican íntegramente las obligaciones legales de ROPA, DPA, DPIA, notificación de brechas y atención de DSAR.

Esta auditoría diseña las adaptaciones para que el software habilite el cumplimiento demostrable en **ambos modelos**.

---

## 3. Decisiones Arquitectónicas de Privacidad y Cumplimiento (ADRs)

| ID | Decisión | Justificación y trade-off | Referencia |
|---|---|---|---|
| **ADR-PRIV-001** | **Egreso de IA externa bloqueado por defecto y protegido por pipeline DLP/Redacción + Consentimiento explícito** | El flujo `cli/report.py --with-ai` envía hallazgos crudos a Groq (EE. UU.). Se exigirá sanitización determinista de PII/secretos previa al envío, confirmación auditable de transferencia internacional (o política de organización) y etiquetado explícito de salida generada por IA. Se evita añadir dependencias pesadas de NLP usando reglas deterministas + patrones regex validados y allowlist de campos. | GDPR Arts. 5, 44–49; Ley 21.719 Arts. 27–28; EU AI Act Art. 50; ISO 29151:2026 |
| **ADR-PRIV-002** | **Supresión de titulares (DSAR) mediante seudonimización/tombstone en registros inmutables + borrado físico en tablas de credenciales** | KronShield exige trazabilidad forense inmutable de autorizaciones, decisiones y publicaciones (`authorization_decision`, `evidence_disposition`, `analysis_publication`). Borrar en cascada destruiría la integridad probatoria (Ley 21.459 / ISO 27001). Por ello, al ejercer el derecho de supresión, se eliminan físicamente `pilot_account`, `web_session`, `pilot_token` y atributos identificables de `identity`, reemplazando `subject` por un identificador seudonimizado irreversible (`deleted:<sha256_salted>`) y revocando toda membresía activa. | GDPR Art. 17(3)(b)/(e); Ley 21.719 Art. 7; ISO/IEC 27701:2025 |
| **ADR-PRIV-003** | **Motor unificado de retención y purga programada dentro de `deploy/pilot.py` / worker ligero (sin orquestador externo pesado)** | Actualmente `sweep_evidence_retention()` es manual y `organization.retention_days` no se ejecuta. Para evitar sobreingeniería (sin introducir Celery/Airflow), se añade un subcomando idempotente `maintenance sweep-all` ejecutable por cron/systemd/Kubernetes CronJob que purga evidencias vencidas, sesiones/tokens/login_attempts expirados y aplica `organization.retention_days` respetando `legal_hold`. | GDPR Art. 5(1)(e); Ley 21.719 Art. 3(f); ISO 27701:2025 |
| **ADR-PRIV-004** | **Bitácora de auditoría estructurada (JSON) con redacción de PII y tabla append-only `security_audit_event` en PostgreSQL** | `core/logger.py` escribe `pentest.log` sin rotación ni redacción, mientras el gateway y uvicorn tienen logs de acceso apagados. Se reemplaza el logging plano por un formateador JSON con lista blanca de campos y redacción automática de tokens/emails/IPs sensibles, más una tabla append-only con RLS por organización para eventos de seguridad y privacidad (login, fallos, cambios de rol, DSAR, consentimientos, retiros, exportaciones). | ISO 27002:2022 A.8.15; GDPR Art. 5(2) y 32; Ley 21.663 |
| **ADR-PRIV-005** | **Registro de consentimiento y avisos alineado a ISO/IEC TS 27560:2023 en PostgreSQL** | Se modela una tabla `privacy_notice_version` y `consent_record` con `subject_id`, `purpose`, `notice_version`, `status`, `granted_at`, `revoked_at`, `proof_digest`, cubierta por RLS. Permite evidenciar consentimiento granular y revocación sin frameworks de CMP externos. | GDPR Art. 7; Ley 21.719 Art. 12; ISO/IEC 29184:2020; ISO/IEC TS 27560:2023 |
| **ADR-PRIV-006** | **Envoltura criptográfica versionada (`key_id`) en `DocumentCipher` preparada para rotación y KMS externo** | `DocumentCipher` usa hoy una sola clave estática de 32 bytes sin identificador de versión (`application/documents.py:18-26`), lo que impide rotar claves sin re-cifrar todo en ventana de parada. Añadir columna `key_id` (default `'v1'`) y soporte de keyring multi-clave habilita rotación sin downtime y posterior integración con KMS (AWS KMS / Vault / GCP KMS) sin romper el formato AES-256-GCM actual. | ISO 27002:2022 A.8.24; GDPR Art. 32; NIST PF PR.DS-P |

---

## 4. Referencias Oficiales Verificadas

1. **GDPR — Reglamento (UE) 2016/679:** EUR-Lex, DOUE L 119, 4.5.2016 (`https://eur-lex.europa.eu/eli/reg/2016/679/oj`).
2. **Reglamento Procesal GDPR — Reglamento (UE) 2025/2518:** EUR-Lex, DOUE L, 12.12.2025 (aplicable desde 2.4.2027).
3. **Chile — Ley N° 19.628:** Biblioteca del Congreso Nacional (BCN), Ley Chile (`https://www.bcn.cl/leychile/navegar?idNorma=141599`).
4. **Chile — Ley N° 21.719** (13 dic 2024) y **Ley N° 21.855** (23 nov 2026, prórroga al 15 oct 2027): Diario Oficial de la República de Chile / BCN Ley Chile.
5. **Chile — Ley N° 21.663** (Ley Marco de Ciberseguridad, 8 abr 2024) y **ANCI** (`https://www.anci.gob.cl/`).
6. **Chile — Ley N° 21.459** (Delitos Informáticos, 20 jun 2022): BCN Ley Chile (`https://www.bcn.cl/leychile/navegar?idNorma=1177743`).
7. **EU AI Act — Reglamento (UE) 2024/1689** y **Digital Omnibus on AI — Reglamento (UE) 2026/1744:** EUR-Lex / Comisión Europea (`https://digital-strategy.ec.europa.eu/`).
8. **OECD Privacy Guidelines (2013):** OCDE (`https://www.oecd.org/en/topics/sub-issues/privacy-and-data-protection.html`).
9. **ISO/IEC 29100:2024**, **ISO/IEC 27701:2025**, **ISO/IEC 29151:2026**, **ISO/IEC 27001:2022/Amd 1:2024**, **ISO/IEC 27002:2022**, **ISO/IEC 29134:2023**, **ISO/IEC 29184:2020**, **ISO/IEC TS 27560:2023**, **ISO/IEC 31700-1:2023**, **ISO/IEC TR 31700-2:2026**: Catálogo oficial ISO/IEC (`https://www.iso.org/`).
10. **NIST Privacy Framework v1.0 (2020) y v1.1 IPD (CSWP 40, abr 2025):** NIST (`https://www.nist.gov/privacy-framework`).
