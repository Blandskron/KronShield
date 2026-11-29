# Changelog — KronShield

Todos los cambios relevantes del proyecto se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Auditoría y cumplimiento normativo (Ciclos 0–9):**
  - Catálogo PII verificable por máquina (`docs/compliance/schema-pii-catalog.yaml`) y gate 100% RLS en `integration/test_pii_catalog.py`.
  - Motor determinista de redacción DLP (`application/redaction.py`) y puerta de consentimiento `--confirm-external-ai` en `cli/report.py` para egreso a Groq.
  - Etiquetado de transparencia IA conforme a EU AI Act Art. 50 y banda de clasificación en `reports/report_html.py`.
  - Logging JSON estructurado y redactado (`core/logger.py`), rotación de claves `key_id` en `DocumentCipher` (`0017_document_key_version`), CSP/HSTS en gateway, autenticación Redis, validación TLS PostgreSQL en OIDC, lockout progresivo y `POST /api/v1/auth/sessions/revoke-all` (`0018_auth_hardening`).
  - Avisos de privacidad versionados ISO/IEC 29184 y consentimientos ISO/IEC TS 27560 (`0019_privacy_consent`), flujos ARCO/DSAR con exportación JSON y supresión por tombstone (`0020_dsar_lifecycle`), portal Web (`frontend/src/features/privacy.tsx`) y comandos CLI `privacy`.
  - Purga unificada `sweep_all_retention()` con `legal_hold` (`0021_retention_automation`), `audit purge-local` con `VACUUM`, allowlist organizacional `external_ai_policy` (`0022_provider_policy`) y bitácora append-only `security_audit_event` encadenada por SHA-256 (`0023_security_audit_log`).
  - Job `security-compliance` en CI (`bandit`, `pip-audit`, `npm audit`, `gitleaks`, SBOM CycloneDX) y paquete documental en `docs/compliance/`.
- **Fase D (capacidades offline deterministas):**
  - `application/team_capabilities.py` con Red (`D01`–`D02`), Yellow ASVS/SSDF (`D07`), Orange (`D08`), Green (`D09`), White (`D10`), Black (`D11`–`D12`) y Gold (`D13`).
- **Gobernanza KronForge y Open Source:**
  - Auditoría integral `docs/audit/` (KronForge `v3.5.0`, protocolo `AFP-004`), inicialización del perfil `opensource` + pack `spec-driven`, `AGENTS.md`, `docs/agent/*`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` y `docs/adr/README.md`.

## [0.2.0] - 2026-11-26

### Added
- Piloto offline en Docker Compose con PostgreSQL 17, RLS multi-tenant, OIDC/piloto local, mandatos PDF cifrados con AES-256-GCM, revisión de alcance v1, selector de especialidad, permisos y retención de evidencias, inferencia local `llama.cpp`, Blue Team, Purple Team y carga SARIF de Yellow Team.
