# Inventario de Datos Personales, Mapa de Flujos y Auditoría de Componentes de IA

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Base metodológica:** ISO/IEC 29100:2024 (clasificación PII), GDPR Art. 30 (ROPA), Ley 21.719 Art. 3 y 14, EU AI Act Art. 50.

---

## 1. Inventario y Clasificación de Datos Personales

### 1.1 Almacén principal: PostgreSQL 17 (`schema: pentest_agent`)

| Tabla / Activo | Campos con PII o potencial PII | Categoría de datos | Titulares afectados | Protección actual | Retención actual |
|---|---|---|---|---|---|
| `identity` (`0001_tenancy.py:26-31`) | `id` (UUID), `issuer` (URI IdP), `subject` (ID federado o `username` en piloto; puede ser email/sub en OIDC) | Identificadores personales (PII directa/indirecta) | Usuarios de plataforma (operadores, aprobadores, admins) | RLS (`id = user_id` o lookup por `issuer/subject`). Sin cifrado a nivel de campo. | **Indefinida** (sin borrado ni seudonimización). |
| `pilot_account` (`0006_pilot_memberships.py:64-70`) | `user_id`, `username`, `salt`, `password_hash` | Credenciales e identificadores (PII + secreto de autenticación) | Usuarios locales del piloto | `scrypt` (N=32768, r=8, p=1) + salt 16 B + RLS estricto por `pilot_username`. | **Indefinida** (sin desactivación ni baja de cuentas). |
| `web_session`, `login_attempt`, `pilot_token` (`0002_authentication.py`, `0006_pilot_memberships.py`) | `user_id`, `username` (en `pilot_token`), `token_hash`/`digest`, `csrf`, `nonce`, `verifier`, `expires_at` | Datos de sesión y autenticación | Usuarios autenticados (Web y CLI) | Tokens hasheados (SHA-256), RLS por hash de credencial, cookies `HttpOnly`/`SameSite=Lax`/`__Host-`. | TTL lógico (5 min / 8 h / 1 h), **sin purga física automática** de filas vencidas. |
| `organization_membership`, `project_membership`, `platform_admin` | `user_id`, `org_id`, `project_id`, `role_id` | Datos laborales / perfiles de autorización | Personal de organizaciones clientes y admins | RLS estricto; `DELETE` disponible para `org_admin` (excepto auto-modificación). | Mientras exista la membresía; sin historial auditado de cambios de rol. |
| `customer` (`0001_tenancy.py:41-49`) | `name`, `slug` | Datos corporativos (puede contener nombres de personas naturales si el cliente es unipersonal) | Clientes auditados | RLS por `org_id`. | Indefinida (permite `DELETE` por `org_admin`). |
| `authorization` y `authorization_document` (`0001_tenancy.py`, `0003_engagements.py`) | `requester_id`, `delegator_id`, `verifier_id`, `document_reference`, **PDF binario** (suele contener nombres completos, cargos, correos, firmas, RUT/DNI de firmantes) | **PII directa + datos contractuales/legales** en PDF adjunto | Representantes legales, firmantes de mandatos, operadores, aprobadores | PDF cifrado en reposo con **AES-256-GCM + AAD** (`application/documents.py:32-49`); lectura restringida a `uploader` o `approver`. | **Indefinida** (inmutable; no responde a `organization.retention_days`). |
| `authorization_decision`, `evidence_decision`, `evidence_disposition`, `analysis_review_decision`, `organization_stop_event` | `actor_id`, `reason` (texto libre 1–500 chars), `created_at`/`decided_at` | Identificador de actor + texto libre (riesgo de PII incidental en `reason`) | Operadores, aprobadores, org_admins | RLS por proyecto/org; inmutable (append-only). | **Indefinida** (inmutable por trazabilidad). |
| `evidence_projection` (`0008_evidence_permissions.py`, `0009_evidence_retention.py`) | Proyección cifrada de `control-observations-v1`, `event-batch-v1` (timestamps y tipos de eventos de login, sin usernames), `sarif-v1` (rutas relativas de código y `ruleId`, descartando `message.text`) | Datos técnicos minimizados (bajo riesgo PII gracias a validación Pydantic estricta `extra="forbid"`) | Mínimo (sin PII directa en esquemas actuales) | **AES-256-GCM + AAD** + RLS restrictivo (`retained_projection`) que bloquea lectura al vencer. | 7 días (`restricted`) / 30 días (`internal`); **purga física solo manual** (`deploy/pilot.py sweep-evidence`). |
| `legacy_import` (`0005_legacy_import.py`) | `actor_id`, `findings` (JSONB hasta 1000 hallazgos con `url`, `detail`, `type`) | **PII incidental potencial** (URLs con parámetros/identificadores o `detail` con fragmentos de respuesta) | Usuarios finales de sistemas auditados, operadores | RLS por proyecto; omite `payload` y evidencia libre al importar. | **Indefinida** (inmutable). |
| `assessment`, `assessment_plan`, `offline_analysis`, `analysis_publication` | `actor_id`, `label`, `snapshot`, `report` (HTML hasta 1 MiB) | Identificadores de actores (`author_id`, `publisher_id`, `reviewer_id`) + metadatos de activos | Operadores, aprobadores | RLS; HTML escapado con CSP estricta (`reports/report_html.py:88-89`). | **Indefinida** (acceso a `analysis_publication` se bloquea si caducan sus fuentes, pero los bytes permanecen en DB). |

### 1.2 Almacenes locales (CLI, logs, navegador y contenedores)

| Almacén / Ruta | Contenido con PII o secretos | Protección actual | Brecha identificada |
|---|---|---|---|
| `pentest.log` (`core/logger.py:11-20`) | Mensajes de log de la CLI en texto plano | Ninguna (archivo local en directorio de trabajo, ignorado por `.gitignore`) | Sin rotación, sin TTL, sin redacción de PII/URLs/tokens. |
| SQLite local (`infra/models.py`, `audit save`) | `url`, `observed_url`, `detail`, `payload`, `extra`, `snapshot` | Ninguna (archivo SQLite sin cifrar en disco local) | Puede contener PII capturada en respuestas HTTP; sin política de expiración ni borrado seguro. |
| `results/report-<id>.html` y JSON (`infra/artifacts.py`, `reports/report_html.py`) | Hallazgos, `url`, `detail`, `payload` y resumen generado por IA (Groq) | CSP restrictiva en HTML, escaping XSS, enlaces duros locales | Sin cifrado en reposo local, sin marca de clasificación ni metadatos de retención. |
| `session.json` CLI (`cli/web.py:46-76`) | `origin` y `access_token` del piloto (1 h) | Solo POSIX, permisos `0o700` en directorio y archivo atómico (rechaza symlinks) | Token en claro en disco (aceptable en piloto con `0o700`, pero sin soporte keyring del SO para Windows/macOS). |
| `config/.env` (local) | `GROQ_API_KEY` y variables locales | Excluido en `.gitignore` (`.env`, `.env.*`) | Sin verificación automática pre-commit/CI contra fuga de secretos en commits. |
| Volúmenes `redis-data` y `object-data` (`compose.yaml:85-112`) | Reservados para colas/objetos futuros (sin tráfico de negocio activo aún en piloto) | Red interna `storage`; SeaweedFS con credenciales generadas; Redis **sin contraseña (`requirepass`) ni TLS** | Redis sin autenticación/ACL ni cifrado en tránsito; volúmenes sin política de backup/borrado documentada. |
| Navegador (`frontend/src/`) | Estado en memoria (`React Query`), cookies de sesión, `localStorage` solo para tema visual (`ThemeControl`) | `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `cache.clear()` al cerrar sesión | Sin `Content-Security-Policy` en Nginx Gateway (`deploy/gateway.conf`). |

---

## 2. Mapa de Flujos de Datos (DFD)

### 2.1 Flujos de plataforma Web / API / Inferencia Local

```mermaid
flowchart LR
    User["Usuario Web / CLI"] -->|"HTTPS (OIDC) / HTTP loopback (Piloto)"| GW["Nginx Gateway :8080"]
    GW -->|"HTTP interno (red web)"| API["FastAPI API :8000"]
    API <-->|"HTTPS OIDC Code+PKCE / Introspect"| IdP["Proveedor OIDC Externo (solo modo oidc)"]
    API <-->|"SQL + RLS (red data)"| PG["PostgreSQL 17 (pentest_agent.*)"]
    API -.->|"AES-256-GCM en memoria"| PG
    API -->|"HTTP interno (red inference, sin internet)"| LLM["llama.cpp Local (Qwen2.5-1.5B)"]
    PG -->|"pg_dump manual + document-key"| Backup["Respaldos Externos"]
```

### 2.2 Flujo CLI Local y Egreso a Proveedor Externo de IA (Riesgo Crítico)

```mermaid
flowchart LR
    Capture["Capturas HTTP / JSON auditoría (local)"] -->|"audit analyze / save"| SQLite["SQLite local + results/*.json"]
    SQLite -->|"report generate"| HTML["results/report-id.html (local)"]
    SQLite -->|"report generate --with-ai (SIN REDACCIÓN PII)"| GroqClient["gpt/client.py + gpt/prompts.py"]
    GroqClient -->|"HTTPS TLS -> EE. UU. (url, detail, payload, extra)"| Groq["Groq Cloud API (openai/gpt-oss-120b)"]
    Groq -->|"Resumen Markdown"| HTML
```

---

## 3. Evaluación Específica de Componentes de Inteligencia Artificial

KronShield contiene **dos arquitecturas de IA completamente distintas** con perfiles de riesgo opuestos:

### 3.1 Motor de Inferencia Local (`infra/local_inference.py` + `compose.inference.yaml`) — *Madurez Alta*

- **Modelo:** `Qwen2.5-1.5B-Instruct` (GGUF Q4_K_M, Apache-2.0), verificado por SHA-256 antes de arrancar.
- **Controles existentes verificados:**
  - Opt-in explícito por permiso de evidencia (`allow_local_inference: bool = False` por defecto en `application/evidence.py:75`).
  - Bloqueo determinista de evidencia `restricted` y `sarif-v1` (`application/evidence.py:84-87`).
  - Aislamiento de red total (`internal: true`, comprobado `ENETUNREACH` hacia internet en `docs/OPERATIONS.md:280`).
  - Sin persistencia ni caché de prompts (`--no-cache-prompt --log-disable`, `read_only: true`, `cap_drop: [ALL]`).
  - Presupuesto estricto de tokens/tiempo/bytes (`CONTEXT_TOKENS=2048`, `TIMEOUT_SECONDS=12`, `ENVELOPE_BYTES=65536`) y salida restringida a `json_schema`.
  - Supervisión humana obligatoria: toda propuesta requiere revisión y decisión explícita de un aprobador distinto del autor antes de publicarse (`0014_analysis_publication.py`).
- **Brechas remanentes en inferencia local:**
  - Falta aviso visible y metadato estructurado de cumplimiento **EU AI Act Art. 50** (marcado legible por máquina de contenido generado por IA en el HTML exportado, además de la sección actual de procedencia).
  - Falta prueba automatizada en CI de resistencia a *indirect prompt injection* y no-fuga de PII sintética.

### 3.2 Integración Externa con Groq (`gpt/client.py`, `gpt/prompts.py`, `gpt/summarize.py`, `cli/report.py`) — *Riesgo Crítico*

- **Modelo por defecto:** `openai/gpt-oss-120b` vía API cloud de Groq (jurisdicción EE. UU.).
- **Evidencia de brechas críticas:**
  1. **Ausencia de redacción/DLP previo al egreso:** `gpt/prompts.py:6-19` inserta directamente `url`, `detail`, `payload` y `missing_security_headers` en el prompt sin sanitizar emails, tokens, cookies, IPs privadas, RUT/DNI, nombres o secretos que puedan haber quedado en capturas HTTP.
  2. **Transferencia internacional sin salvaguarda técnica ni contractual:** No verifica existencia de política/consentimiento organizacional, DPA, cláusulas contractuales tipo (SCC) ni cabecera/configuración de *Zero Data Retention* (ZDR) del proveedor.
  3. **Responsabilidad delegada manualmente al usuario:** `README.md:92` solo incluye una nota textual (*"Revisa si esos campos contienen datos sensibles"*).
  4. **Sin registro de auditoría de egreso:** No se registra qué hallazgos, cuándo, bajo qué versión de prompt ni con qué autorización salieron hacia Groq.
  5. **Sin supervisión humana obligatoria ni marcado EU AI Act Art. 50:** El resumen de Groq se inyecta directamente en el HTML publicado (`reports/report_html.py:143-144`) sin metadato de procedencia de modelo/proveedor ni revisión previa.

### 3.3 Componentes de IA NO presentes actualmente (Alcance preventivo para roadmap)

- **RAG / Embeddings / Bases vectoriales:** **No presentes** en el repositorio actual. Si se incorporan en versiones futuras (`docs/planning/AI_ARCHITECTURE.md`), exigirán aislamiento por tenant en el índice vectorial, trazabilidad de borrado DSAR sobre embeddings y EIPD previa.
- **Agentes autónomos / MCP / Tool-calling con efectos:** **No presentes** en ejecución real (`--no-agent` en `compose.inference.yaml:17`, ejecución activa cerrada). El diseño objetivo en `docs/planning/AI_ARCHITECTURE.md` establece correctamente herramientas tipadas de solo lectura y separación de autoridad; deberá validarse con Quality Gate antes de habilitarse.
- **Entrenamiento / Fine-tuning de modelos:** **No presente**. Se debe prohibir contractualmente el uso de datos enviados a proveedores externos (Groq u otros) para entrenamiento de modelos.

---

## 4. Proveedores, Subencargados y Transferencias Internacionales

| Proveedor / Destino | Rol | Jurisdicción | Datos transferidos | Estado actual y riesgo |
|---|---|---|---|---|
| **Groq Inc.** (`console.groq.com`) | Subencargado / Proveedor LLM externo (opt-in en CLI `--with-ai`) | EE. UU. | `url`, `detail`, `payload`, `extra` de hallazgos de auditoría | **Crítico:** sin DPA, sin verificación de ZDR/no-entrenamiento, sin redacción PII ni registro de transferencia. |
| **Proveedor OIDC configurado** (p. ej. Keycloak, Entra ID, Okta, Auth0) | Proveedor de identidad (solo modo `oidc`) | Variable según despliegue | `code`, `id_token` (`iss`, `sub`, `aud`), `access_token` (introspección) | **Medio:** protocolo bien implementado (PKCE S256, RS256 >=2048b, HTTPS obligatorio), pero depende del contrato DPA y minimización de claims (`scope=openid` ya es mínimo). |
| **GitHub / GHCR / HuggingFace** | Infraestructura de build/CI y descarga de pesos | EE. UU. / Global | Solo código fuente, imágenes de contenedor y pesos públicos (sin PII de producción) | **Bajo:** imágenes Docker fijadas por digest SHA-256 (`compose.yaml`, `Dockerfile`), acciones GitHub fijadas por commit SHA (`.github/workflows/python-app.yml`). |
| **Infraestructura de hosting / backups** (PostgreSQL, Redis, SeaweedFS) | Subencargado de infraestructura (en despliegues SaaS) | Variable según operador | Toda la base `pentest_agent` y backups | **Pendiente de verificación:** requiere selección de región, cifrado de disco/backup y DPA según entorno productivo. |
