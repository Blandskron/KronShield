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
- **Fase D (capacidades offline deterministas y UI):**
  - `application/team_capabilities.py` con Red (`D01`–`D02`), Yellow ASVS/SSDF (`D07`), Orange (`D08`), Green (`D09`), White (`D10`), Black (`D11`–`D12`) y Gold (`D13`).
  - Cableado end-to-end de Yellow Team (`D07`, `ToolId.CODE_REVIEW`) y dispatch offline de Red Team (`D01`–`D02`, `ToolId.CAPTURE_REVIEW`) con contrato OpenAPI v1 aditivo y renderizado HTML ASVS/SSDF (`KF-T05`).
  - Tablas accesibles WCAG 2.2 AA para `code_review` y `exposure` en `frontend/src/features/offline-analysis.tsx`, validadas con Playwright + `@axe-core/playwright` en 360/768/1440 px (`KF-T10`).
- **Calidad, rendimiento y gobernanza (`BLK-ENG-001` + KronForge `100/100 · Nivel A`):**
  - Auditoría integral `docs/audit/` (KronForge `v3.5.0`, protocolo `AFP-004`), perfil `opensource` + pack `spec-driven`, `AGENTS.md`, `docs/agent/*`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/adr/README.md` y [docs/audit/RELEASE_READINESS.md](docs/audit/RELEASE_READINESS.md).
  - Adopción formal de BLANDSKRON `BLK-ENG-001` v1.0 (Perfil A): `docs/engineering/git-flow.md`, 12 skills en `.agents/skills/blandskron-git-*/SKILL.md`, `docs/engineering/skills-manifest.json`, `.github/pull_request_template.md`, `concurrency` y omisión de `pilot` en PRs draft.
  - Gate `PRIV-001` / `PRIV-029` activo en vivo contra PostgreSQL 17, lint `flake8` ampliado (`KF-T08`) y benchmark reproducible `scripts/benchmark_offline.py` (`KF-T09` / `F03`, `p95 <= 0.76 ms`).

## [0.2.0] - 2026-11-26

### Added
- Piloto offline en Docker Compose con PostgreSQL 17, RLS multi-tenant, OIDC/piloto local, mandatos PDF cifrados con AES-256-GCM, revisión de alcance v1, selector de especialidad, permisos y retención de evidencias, inferencia local `llama.cpp`, Blue Team, Purple Team y carga SARIF de Yellow Team.
