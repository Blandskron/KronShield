# 09 — Mapa de Dependencias y Estrategia de Paralelización

> **Objetivo:** Permitir que múltiples colaboradores humanos y agentes trabajen en paralelo con **cero conflictos de migraciones Alembic (`SCHEMA_REVISION`)**, **cero colisiones en `contracts/openapi-v1.json`** y **control estricto de compuertas de aprobación humana**.

---

## 1. Grafo de Dependencias y Camino Crítico

```mermaid
flowchart LR
    C0["EVO-C0-01\nAprobación ADRs + Docs"]

    subgraph C1["Ciclo 1: Hardening & Tests"]
        C1_01["EVO-C1-01\nFix Lockout + Cipher"]
        C1_02["EVO-C1-02\nScopeRule + Mig 0024"]
        C1_03["EVO-C1-03\nDLP + Logger"]
        C1_04["EVO-C1-04\nHypothesis + Schemathesis\n[OSS #1]"]
    end

    subgraph C2["Ciclo 2: HITL & Budget"]
        C2_01["EVO-C2-01\nProject Stop + Pause\n(Mig 0025)"]
        C2_02["EVO-C2-02\nInferenceBudget + RateLimit"]
    end

    subgraph C3["Ciclo 3: Chain of Custody"]
        C3_01["EVO-C3-01\nCustody Ledger\n(Mig 0026)"]
        C3_02["EVO-C3-02\nJCS + Ed25519 + CLI"]
    end

    subgraph C4["Ciclo 4: War Room"]
        C4_01["EVO-C4-01\nSSE + Outbox + OTel\n(Mig 0027)"]
        C4_02["EVO-C4-02\nWar Room UI"]
    end

    subgraph C5["Ciclo 5: Tactical Memory"]
        C5_01["EVO-C5-01\n4-Gate Zero-PII + PG17\n(Mig 0028) [OSS #2]"]
        C5_02["EVO-C5-02\nAPI + UI + Proposals"]
    end

    subgraph C6["Ciclo 6: GREEN Team"]
        C6_01["EVO-C6-01\nSintetizador + Validadores\n[OSS #3]"]
        C6_02["EVO-C6-02\nPersistencia + 4 Ojos + UI\n(Mig 0029)"]
    end

    subgraph C7["Ciclo 7: 9 Especialidades"]
        C7_01["EVO-C7-01\n9 SourceKind + RLS\n(Mig 0030)"]
        C7_02["EVO-C7-02\nParidad UI + CLI"]
    end

    C8["EVO-C8-01\nAuditoría E2E + Py 3.14 + Release"]

    C0 --> C1_01
    C0 --> C1_02
    C0 --> C1_03
    C0 --> C1_04

    C1_02 --> C2_01
    C1_03 --> C2_02
    C2_01 --> C3_01
    C3_01 --> C3_02
    C3_01 --> C4_01
    C2_02 --> C4_01
    C1_03 --> C4_01
    C4_01 --> C4_02
    C4_01 --> C5_01
    C1_03 --> C5_01
    C5_01 --> C5_02
    C5_01 --> C6_02
    C6_01 --> C6_02
    C3_01 --> C6_02
    C6_02 --> C7_01
    C7_01 --> C7_02
    C7_02 --> C8
    C4_02 --> C8
    C5_02 --> C8
    C3_02 --> C8
```

**Camino crítico de migraciones secuenciales (`SCHEMA_REVISION`):**  
`0023` (actual) → `0024` (`EVO-C1-02`) → `0025` (`EVO-C2-01`) → `0026` (`EVO-C3-01`) → `0027` (`EVO-C4-01`) → `0028` (`EVO-C5-01`) → `0029` (`EVO-C6-02`) → `0030` (`EVO-C7-01`).

---

## 2. Clasificación: Ejecución Inmediata vs. Requiere Aprobación Previa

| Categoría | Tareas / Módulos | Motivo |
|---|---|---|
| **Inicio inmediato (tras aprobar Ciclo 0, sin migración BD)** | `EVO-C1-01` (fix `pilot_auth` + `documents`), `EVO-C1-03` (DLP + logger), `EVO-C1-04` (Hypothesis + Schemathesis — **OSS #1**), módulo puro `backend/application/tactical_memory.py` (**OSS #2**), `EVO-C6-01` (`green_synthesizer.py` + `green_validators.py` — **OSS #3**), módulo puro `custody_manifest.py` (Ed25519/JCS), `backend/core/telemetry.py`. | Cero cambios en esquema PostgreSQL, políticas RLS, infraestructura o contratos OpenAPI v1; aislamiento total de archivos. |
| **Requiere aprobación humana explícita (`AGENTS.md` Regla 6)** | `EVO-C1-02` (`0024`), `EVO-C2-01` (`0025`), `EVO-C3-01` (`0026`), `EVO-C4-01` (`0027` + `gateway.conf`), `EVO-C5-01` (`0028` + DPIA), `EVO-C6-02` (`0029`), `EVO-C7-01` (`0030`), `EVO-C8-01` (`Dockerfile` `python:3.14-slim` + Release). | Involucran migraciones Alembic, políticas `FORCE RLS`, infraestructura Nginx/Docker, actualización de DPIA o publicación de release. |

---

## 3. Olas de Ejecución Paralela (Sin Conflictos de Merge)

| Ola | Carril A (Core / Migraciones — secuencial) | Carril B (Security & Testing — OSS #1) | Carril C (Lógica Pura / Módulos — OSS #2 & #3) | Carril D (Frontend / CLI) |
|---|---|---|---|---|
| **Ola 1** | `EVO-C0-01` → `EVO-C1-01` → `EVO-C1-02` (`0024`) | `EVO-C1-04` (Hypothesis + Schemathesis) | `EVO-C1-03` (DLP + logger) + `EVO-C6-01` (GREEN puro) | Corrección deriva docs |
| **Ola 2** | `EVO-C2-01` (`0025`) | `EVO-C2-02` (InferenceBudget + RateLimit) | `custody_manifest.py` (Ed25519/JCS) + `tactical_memory.py` (4 compuertas puro) | UI Pausa/Project Stop |
| **Ola 3** | `EVO-C3-01` (`0026`) → `EVO-C4-01` (`0027`) | Pruebas de tamper y revocación SSE | `EVO-C3-02` (CLI `verify-manifest`) | `EVO-C4-02` (War Room UI) |
| **Ola 4** | `EVO-C5-01` (`0028`) → `EVO-C6-02` (`0029`) | Pruebas `T1698` Prompt Injection & ReDoS | `EVO-C5-02` (API/Proposals Tactical Memory) | UI Tactical Memory + UI GREEN |
| **Ola 5** | `EVO-C7-01` (`0030`) → `EVO-C8-01` | Auditoría E2E + Benchmark | `EVO-C7-02` (CLI 9 especialidades) | `EVO-C7-02` (UI 9 especialidades) |

---

## 4. Reglas de Contención de Archivos entre Carriles

1. **Un solo propietario simultáneo** para `backend/adapters/api/contract.py` (`SCHEMA_REVISION`), `contracts/openapi-v1.json`, `frontend/src/api.generated.ts` y `docs/compliance/schema-pii-catalog.yaml` (siempre el Carril A al integrar una migración).
2. **Las 3 líneas Open Source** trabajan exclusivamente sobre módulos nuevos y archivos de pruebas aislados (`backend/tests/test_security_properties.py`, `backend/application/tactical_memory.py`, `backend/application/green_synthesizer.py`, `backend/application/green_validators.py`), evitando colisiones con PRs de infraestructura o BD.
