# Índice Unificado de Decisiones Arquitectónicas (ADRs) — KronShield

Este índice consolida sin duplicar contenido las decisiones arquitectónicas vigentes del proyecto.

## 1. Decisiones de Arquitectura de Plataforma ([ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones))

| ID | Decisión | Referencia |
|---|---|---|
| **D1** | Monolito modular (FastAPI, Typer, React/Vite, SQLAlchemy/Alembic, PostgreSQL 17) | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D2** | Un único agente orquestador con capacidades explícitas declarativas | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D3** | Selección de especialidad independiente de la versión del plan v1 | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D4** | Aislamiento por proyecto y finalidad mediante permiso específico de evidencia | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D5** | Procesamiento local acotado por pasos sin mantener locks DB durante inferencia | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D6** | Inferencia local optativa (`llama.cpp` air-gapped en red `internal: true`) | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D7** | Integraciones offline por archivo (JSON minimizado y SARIF 2.1.0 acotado) | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D8** | Persistencia mínima cifrada y trazabilidad por digest SHA-256 | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |
| **D9** | Control de complejidad y presupuestos compartidos en PostgreSQL | [ROADMAP.md](../../ROADMAP.md#2-arquitectura-objetivo-y-decisiones) |

## 2. Decisiones de Privacidad y Cumplimiento ([EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs))

| ID | Decisión | Referencia |
|---|---|---|
| **ADR-PRIV-001** | Egreso de IA externa bloqueado por defecto, protegido por DLP determinista y consentimiento explícito | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
| **ADR-PRIV-002** | Supresión DSAR mediante borrado físico de credenciales + seudonimización irreversible/tombstones preservando auditoría legal | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
| **ADR-PRIV-003** | Purga unificada idempotente (`sweep_all_retention` / `deploy/pilot.py sweep-all`) sin orquestadores externos pesados | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
| **ADR-PRIV-004** | Logging JSON redactado (`core/logger.py`) + bitácora append-only encadenada `security_audit_event` | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
| **ADR-PRIV-005** | Avisos de privacidad ISO/IEC 29184 y recibos de consentimiento ISO/IEC TS 27560 en PostgreSQL con RLS | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
| **ADR-PRIV-006** | Rotación de claves sin downtime mediante `key_id` + keyring en `DocumentCipher` (KMS-ready) | [EXECUTIVE_AUDIT_REPORT.md](../compliance/EXECUTIVE_AUDIT_REPORT.md#3-decisiones-arquitectónicas-de-privacidad-y-cumplimiento-adrs) |
