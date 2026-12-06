# 03 — Arquitectura Objetivo y Diagramas Transversales

> **Principios preservados:** Monolito modular (`D1`), Agents-First / Human-Friendly, Security & Privacy by Design, Local-First & Offline-First, PostgreSQL 17 con `FORCE RLS`, `llama.cpp` air-gapped en red `internal: true`, `execution: disabled`.  
> **Cero microservicios innecesarios:** Todas las nuevas capacidades se integran como módulos de dominio/aplicación/infraestructura dentro del monolito `backend/` compartiendo el mismo motor PostgreSQL 17, contrato OpenAPI v1 y shell React 19.

---

## 1. Vista de Arquitectura Transversal (9 Especialidades)

```mermaid
flowchart TB
    subgraph UI["Frontend Web (React 19 · Vite 8 · WCAG 2.2 AA)"]
        WS["Workspace & 9 Especialidades"]
        WR["War Room (SSE + Timeline + Presupuestos)"]
        TMUI["Tactical Memory & Revisión Humana"]
        GRUI["GREEN Defensive Artifacts (Draft -> Approved)"]
    end

    subgraph CLI["CLI (Typer · pentest-agent)"]
        CLICMD["plan · analysis · evidence · custody · verify-manifest"]
    end

    subgraph API["FastAPI Gateway & Control Plane (backend/adapters/api)"]
        AUTH["OIDC / Pilot Auth + RBAC + CSRF + Rate Limit"]
        SSE["SSE Stream Hub (/api/v1/war-room/stream)"]
        REST["REST OpenAPI v1 (Idempotency-Key · If-Match)"]
    end

    subgraph CORE["Servicios Transversales Deterministas (backend/application & domain)"]
        POL["Policy & Scope Engine (evaluate_scope · Fail-Closed)"]
        BUD["Budget & Concurrency Governor (Ops + Bytes + Tokens)"]
        HITL["HITL & Kill Switch (Org + Project · Pause/Cancel/Approve)"]
        CUST["Chain of Custody Engine (SHA-256 · Ed25519 · JCS Manifest)"]
        DLP["Zero-PII DLP Gate (4 Compuertas)"]
        TMEM["Tactical Memory Service (Structured + Quarantine + TTL)"]
        DISP["9-Specialty Orchestrator (White·Red·Blue·Purple·Yellow·Orange·Green·Black·Gold)"]
        GSYN["GREEN Defensive Synthesizer (Sigma · WAF · Nginx · Hardening)"]
        OBS["Observability & OTel Facade (Redacted · No CoT)"]
    end

    subgraph DATA["Persistencia & Inferencia Local (Redes internal: true)"]
        PG["PostgreSQL 17 (pentest_agent · FORCE RLS · Outbox + LISTEN/NOTIFY)"]
        LLM["llama.cpp Local Air-Gapped (Qwen2.5-1.5B · SHA-256 · JSON Schema)"]
    end

    WS --> REST
    WR --> SSE
    TMUI --> REST
    GRUI --> REST
    CLICMD --> REST

    AUTH --> REST
    AUTH --> SSE
    REST --> POL
    REST --> HITL
    REST --> CUST
    REST --> DISP
    REST --> TMEM
    REST --> GSYN

    DISP --> POL
    DISP --> BUD
    DISP --> HITL
    DISP --> CUST
    DISP --> TMEM
    DISP --> GSYN
    DISP --> OBS

    TMEM --> DLP
    GSYN --> DLP
    DISP --> LLM
    GSYN --> LLM

    POL --> PG
    BUD --> PG
    HITL --> PG
    CUST --> PG
    TMEM --> PG
    OBS --> PG
    PG --> SSE
```

---

## 2. Pipeline Tactical Memory Zero-PII (Defense-in-Depth)

```mermaid
flowchart LR
    EV["Evidencia / Hallazgo Verificado"] --> G1["Compuerta 1: Minimización Estructural (extra=forbid, sin cuerpos crudos)"]
    G1 --> G2["Compuerta 2: DLP Endurecido (redaction.py: PII, secretos, IPv4/6, PEM, URIs)"]
    G2 --> G3["Compuerta 3: Verificador Zero-PII (Fail-Closed: rechaza residuales o alta entropía)"]
    G3 -->|Falla| REJ["Rechazo + Evento de Auditoría (sin persistir payload)"]
    G3 -->|Pasa| QUAR["Estado: candidate (Cuarentena en PG17 · FORCE RLS)"]
    QUAR --> REV{"Promoción Humana (approver) o Confirmación Determinista"}
    REV -->|Rechazado| EXP["Descartado / Revocado"]
    REV -->|Aprobado| VER["Estado: verified (Con TTL, Decay, Procedencia)"]
    VER --> INJ["Recuperación Tipada (Structured Facts · Nunca instrucciones libres)"]
    INJ --> PROP["offline-proposals-v1 (Validación de citas + Anti-evasión)"]
```

**Invariantes clave:**
- Ningún registro en estado `candidate` entra al contexto de inferencia.
- Ningún patrón cruza fronteras de `organization_id`. El cruce de `project_id` dentro de una organización requiere abstracción explícita y aprobación `org_admin`/`approver`.
- `sweep_all_retention()` purga registros expirados respetando `project.legal_hold`.

---

## 3. Flujo de Observabilidad y War Room en Tiempo Real

```mermaid
sequenceDiagram
    participant UI as War Room UI
    participant API as FastAPI SSE Hub
    participant PG as PostgreSQL 17 (FORCE RLS)
    participant ENG as Orchestrator / Budget / HITL
    participant LLM as llama.cpp (internal: true)

    UI->>API: GET /api/v1/projects/{id}/war-room/stream (Last-Event-ID)
    API->>PG: Valida sesión, RBAC (READ) y Kill Switch
    API-->>UI: 200 text/event-stream (replay desde outbox)

    ENG->>PG: TX corta: reserva presupuesto + estado step_running + INSERT war_room_outbox + NOTIFY
    PG-->>API: NOTIFY war_room_event (id, org_id, project_id)
    API->>PG: Lee evento redactado bajo RLS
    API-->>UI: event: step_started (correlation_id, usage, status)

    ENG->>LLM: POST /completion (sin lock DB, timeout 12s, JSON schema)
    LLM-->>ENG: ProposalReply (tokens, latency, sin CoT)

    ENG->>PG: TX corta: liquida tokens + valida citas + INSERT outbox + NOTIFY
    API-->>UI: event: step_completed (citations, confidence, model_digest)

    Note over UI,API: Si se activa Kill Switch o revocación de sesión -> API cierra stream con event: control_revoked
```

---

## 4. Cadena de Custodia Digital Verificable (`Chain of Custody`)

```mermaid
flowchart TD
    SRC["Evidencia Ingerida (Upload / SARIF / CapturePair)"] --> H1["SHA-256 + Clasificación de Linaje (original_encrypted)"]
    H1 --> ENC["DocumentCipher AES-256-GCM (AAD: org|project|id|digest|key_id)"]
    H1 --> E1["evidence_custody_event #1 (action=ingested, prev_hash=genesis)"]
    ENC --> RED["Proyección Redactada (lineage=redacted_projection, parent_digest=H1)"]
    RED --> E2["evidence_custody_event #2 (action=projected_redacted, prev_hash=E1.hash)"]
    RED --> AN["Análisis / Artefacto Derivado (lineage=derived_conclusion, parent_digest=RED)"]
    AN --> E3["evidence_custody_event #3 (action=analyzed, prev_hash=E2.hash)"]
    E3 --> MAN["Manifiesto Canónico JCS RFC 8785 (manifest-v1.json)"]
    MAN --> SIG["Firma Ed25519 (signing_key_id) + Sello Temporal (Local / RFC 3161 opt-in)"]
    SIG --> VER["Verificación Offline Independiente (CLI verify-manifest sin DB)"]
```

---

## 5. Sintetizador Defensivo GREEN Team (`defensive-artifacts-v1`)

```mermaid
flowchart LR
    IN["Evidencias Verificadas (CapturePair · SARIF · EventBatch · Observations)"] --> DET["Sintetizador Determinista (Plantillas + Mapeo MITRE D3FEND)"]
    DET --> OPT{"¿Modo Assisted Opt-In + Consentimiento?"}
    OPT -->|No| VAL
    OPT -->|Sí| LLM["llama.cpp local (JSON Schema estricto · Budget tokens)"]
    LLM --> VAL["Validación Sintáctica (Sigma Spec 2.0 · SecLang · Crossplane Nginx · Pydantic)"]
    VAL --> SEM["Validación Semántica & Seguridad (Anti-ReDoS · No unsafe directives · Prueba Sintética)"]
    SEM -->|Falla| BLOCK["Bloqueado / Error Tipado (No publicable)"]
    SEM -->|Pasa| DRAFT["Persistencia en Estado DRAFT (FORCE RLS + Custody Event)"]
    DRAFT --> HITL["Revisión Humana Obligatoria (approver · 4 ojos)"]
    HITL -->|Approve| EXP["Exportación Manual Verificada (Nunca auto-despliegue)"]
    HITL -->|Reject| REJ["Rechazado con Razón Auditada"]
```

---

## 6. Reutilización entre las 9 Especialidades

| Especialidad | Modo / Fuente de evidencia objetivo | Servicios transversales reutilizados | Salida defensiva / revisión |
|---|---|---|---|
| **White** | `control-observations-v1` + Scope Review | Policy, Budget, Custody, War Room, Tactical Memory | Actas de alcance y controles |
| **Red** | `capture-pair-v1` (`CapturePair` offline) | Custody, DLP, Tactical Memory (`friction_403_429`, `static_surface`), War Room | Hallazgos de exposición + insumos para GREEN |
| **Blue** | `event-batch-v1` | Custody, Tactical Memory (`false_positive_signature`), War Room | Triage determinista + reglas Sigma (GREEN) |
| **Purple** | `control-observations-v1` + `event-batch-v1` | Custody, Tactical Memory, War Room | Matriz de cobertura ATT&CK/D3FEND |
| **Yellow** | `sarif-v1` (habilitar botón UI + análisis) | Custody, Tactical Memory (`recurring_finding`), War Room | Revisión ASVS 5.0 / SSDF + hardening GREEN |
| **Orange** | `learning-case-v1` (Zero-PII) | DLP, Tactical Memory (promoción controlada), War Room | Tarjetas educativas reutilizables |
| **Green** | `remediation-pair-v1` + `CapturePair` + `SARIF` | GREEN Synthesizer, Validadores, Custody, HITL, War Room | Sigma, WAF, Nginx, Hardening (`draft -> approved`) |
| **Black** | `tabletop-scenario-v1` | Custody, HITL, War Room | Simulación de continuidad / RTO |
| **Gold** | `risk-summary-v1` (agregación) | Custody, War Room, métricas de presupuesto/riesgo | Resumen ejecutivo NIST CSF 2.0 |
