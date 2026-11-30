# Registro de Decisiones Arquitectónicas (ADRs) — KronShield

Resumen consolidado de las decisiones arquitectónicas y de privacidad vigentes en la versión final de KronShield.

## 1. Arquitectura de Plataforma (`D1`–`D9`)

| ID | Decisión vigente |
|---|---|
| **D1** | Monolito modular: FastAPI, Typer, React 19/Vite 8, SQLAlchemy 2/Alembic y PostgreSQL 17. |
| **D2** | Orquestación determinista con capacidades explícitas declarativas (`domain/team_modes.py`, `application/analysis_dispatch.py`). |
| **D3** | Selección de especialidad independiente de la versión del plan v1. |
| **D4** | Aislamiento por organización, proyecto y finalidad mediante permisos de evidencia y `FORCE ROW LEVEL SECURITY`. |
| **D5** | Procesamiento offline acotado por pasos con transacciones cortas sin mantener locks DB durante inferencia. |
| **D6** | Inferencia local optativa (`llama.cpp` air-gapped en red `internal: true`, pesos verificados por SHA-256). |
| **D7** | Integraciones offline por archivo (JSON minimizado y SARIF 2.1.0 acotado sin acceso al sistema de archivos ni red). |
| **D8** | Persistencia mínima cifrada (AES-256-GCM con `DocumentCipher`) y trazabilidad por digest SHA-256. |
| **D9** | Control de complejidad, presupuestos compartidos y ejecución activa remota deshabilitada (`execution: disabled`). |

## 2. Privacidad y Cumplimiento (`ADR-PRIV-001`–`ADR-PRIV-006`)

| ID | Decisión vigente |
|---|---|
| **ADR-PRIV-001** | Egreso a IA externa bloqueado por defecto (`external_ai_policy.enabled = false`), protegido por DLP determinista (`application/redaction.py`) y consentimiento explícito. |
| **ADR-PRIV-002** | Supresión DSAR mediante borrado físico de credenciales + seudonimización irreversible y tombstones preservando integridad legal. |
| **ADR-PRIV-003** | Purga unificada idempotente (`sweep_all_retention` / `deploy/pilot.py sweep-all`) respetando `legal_hold`. |
| **ADR-PRIV-004** | Logging JSON redactado (`core/logger.py`) + bitácora append-only encadenada por SHA-256 (`security_audit_event`). |
| **ADR-PRIV-005** | Avisos de privacidad ISO/IEC 29184 y recibos de consentimiento ISO/IEC TS 27560 en PostgreSQL con RLS. |
| **ADR-PRIV-006** | Rotación de claves sin downtime mediante `key_id` y keyring en `DocumentCipher`. |
