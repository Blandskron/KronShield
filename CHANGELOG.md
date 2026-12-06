# Changelog — KronShield

Todos los cambios relevantes del proyecto se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Evolución Arquitectónica y de Seguridad (Ciclos 0–8):**
  - **Ciclo 0 (Investigación, Auditoría y Roadmap):** Paquete de 11 entregables en `docs/evolution/` y 10 ADRs propuestos (`ADR-EVO-001`–`010`) en `docs/adr/EVOLUTION_ADRS.md`.
  - **Ciclo 1 (Security Hardening):** Fix crítico del rollback en lockout de cuentas Pilot (`infra/pilot_auth.py`), captura fail-closed de `ValueError` en `DocumentCipher.decrypt_evidence`, propagación de `attribution`/`third_party_id`/`methods`/`techniques` en `scope_review._scope_rule()`, migración `0024_rls_and_retention_hardening` (`legal_hold` en `sweep_evidence_retention`, `TO pentest_agent_runtime`, `VOLATILE`), DLP ampliado (PEM, URIs DB/colas, secretos JSON, IPv6 privadas), redacción de `exc_info` en `RedactingJSONFormatter` y suite hermética `test_security_edge_cases.py` + batería externa PR #11 (`test_scope_edge_cases.py`).
  - **Ciclo 2 (HITL, Fail-Closed y Budget):** Kill Switch por proyecto (`project_stop_event`, `GET/PUT /projects/{id}/stop`) y pausa/reanudación de análisis (`analysis_pause_event`, `PUT /analyses/{id}/pause`) en migración `0025_project_stop_and_pause`; `InferenceBudget` determinista, DLP post-LLM y política `ExternalAIPolicy` en Groq; reembolso de bytes en `ExecutionBudget.read()` y `ApiRateLimiter` (`429 rate_limited`).
  - **Ciclo 3 (Chain of Custody):** Ledger inmutable `evidence_custody_event` con trigger `prevent_custody_mutation()` y linaje diferenciado (`0026_chain_of_custody`), manifiestos JCS RFC 8785 firmados con Ed25519 (`application/custody_manifest.py`) y verificador CLI offline `pentest-agent evidence verify-manifest`.
  - **Ciclo 4 (War Room & Observabilidad):** Tabla outbox `war_room_event` con `FORCE RLS` + `NOTIFY` (`0027_war_room_events`), telemetría redactada con lista blanca sin CoT (`core/telemetry.py`), endpoints REST/SSE (`/war-room/events`, `/war-room/stream`), `proxy_buffering off` en `deploy/gateway.conf` y vista React `#war-room` WCAG 2.2 AA.
  - **Ciclo 5 (Tactical Memory Zero-PII):** Motor de 4 compuertas fail-closed con anti-evasión y anti-`MITRE T1698` (`application/tactical_memory.py`), tablas `tactical_pattern` y `tactical_feedback` con `FORCE RLS` y purga por TTL respetando `legal_hold` (`0028_tactical_memory`), API con aprobación 4 ojos y vista React `#memoria`.
  - **Ciclo 6 (GREEN Team Defensivo):** Sintetizador `defensive-artifacts-v1` y validadores offline (Sigma Spec 2.0, WAF SecLang anti-ReDoS, Nginx, Hardening MITRE D3FEND 1.6.0), tabla `defensive_artifact` (`0029_defensive_artifacts`), API 4 ojos `draft -> approved` sin auto-despliegue y vista React `#green`.
  - **Ciclo 7 (Paridad 9 Especialidades):** `TeamMode.eligible_for_analysis`, nuevos `SourceKind` versionados, políticas RLS `0030_all_specialty_sources` y desbloqueo completo en `frontend/src/features/analysis-evidence.tsx`.
  - **Ciclo 8 (Auditoría E2E y Release Readiness):** Corrección de deriva documental, validación CI completa 8/8 en PostgreSQL 17 y actualización de [docs/audit/RELEASE_READINESS.md](docs/audit/RELEASE_READINESS.md).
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
