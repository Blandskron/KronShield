# Evaluación de Madurez por Dominio — KronShield (KronForge v3.5.0)

- **Fecha:** 29 de noviembre de 2026 · **Commit:** `510535a`
- **Escala de madurez:** `1` Inicial · `2` Gestionado · `3` Definido · `4` Cuantitativamente Verificado · `5` Optimizado / Producción

---

## 1. KronForge Engineering Score (Medición Oficial `AFP-004`)

| Dimensión KronForge | Puntaje actual | Meta tras Ciclos 0–5 | Causa de brecha actual |
|---|---:|---:|---|
| Preparación para agentes | **4 / 20** | >= 18 / 20 | KronForge no inicializado; sin `AGENTS.md` ni `docs/agent/*`. |
| Documentación y especificación | **6 / 20** | >= 17 / 20 | Faltan `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md` e índice de ADRs. |
| Calidad y pruebas | **20 / 20** | 20 / 20 | **Fortaleza:** 530 tests unitarios, integración PG, contrato OpenAPI y Playwright. |
| Seguridad y gobernanza | **4 / 20** | >= 18 / 20 | Penalizado por 3 `SECRET_DETECTED` en `tests/test_redaction.py` y falta de `SECURITY.md`. |
| Operación y trazabilidad | **13 / 20** | >= 18 / 20 | Falta lock de gobernanza KronForge, `CHANGELOG.md` y benchmarks `F03`. |
| **Total Engineering Score** | **47 / 100 (Nivel F — FAIL)** | **>= 91 / 100 (Nivel A — PASS)** | Remediable de forma incremental sin reescrituras. |

---

## 2. Evaluación Detallada por los 13 Dominios de Ingeniería

| # | Dominio auditado | Nivel (1–5) | Estado | Evidencia clave | Brecha principal |
|---|---|---:|---|---|---|
| 1 | **Arquitectura, modularidad y deuda técnica** | **4.0** | Sólido | Separación hexagonal (`domain/`, `application/`, `adapters/`, `infra/`, `cli/`, `reports/`), contratos Pydantic `extra="forbid"`, sin dependencias innecesarias. | Coexistencia `requirements.txt` / `pyproject.toml`; Fase D pura aún no cableada en `analysis_dispatch.py`. |
| 2 | **Calidad del código, patrones y SOLID** | **3.5** | Bueno | Uso consistente de `Protocol` (`IdentityProvider`, `AuthStore`, `DispatchPort`), dataclasses congeladas, funciones puras en dominio. | CI solo corre `flake8 --select=E9,F63,F7,F82` sin `ruff`/`mypy` en Python. |
| 3 | **Seguridad de aplicaciones, OWASP, dependencias y secretos** | **3.5** | Parcial | Cookies `__Host-`, CSRF constante, `scrypt` + lockout, AES-256-GCM + AAD + `key_id`, CSP en gateway y reportes HTML, job `security-compliance` añadido. | 3 fixtures literales disparan `SECRET_DETECTED` (`KF-001`); falta `SECURITY.md` y ejecución en vivo del nuevo job CI. |
| 4 | **Autenticación, autorización, RBAC y multi-tenancy** | **4.5** | Muy sólido | OIDC (PKCE S256, RS256 >= 2048b, introspección), SoD `operator`/`approver`, `FORCE ROW LEVEL SECURITY` en PostgreSQL 17, `revoke-all`. | Falta verificación en vivo en PG 17 de las nuevas políticas RLS (`0017`–`0023`). |
| 5 | **Seguridad de IA, privacidad y trazabilidad** | **4.0** | Sólido | `llama.cpp` air-gapped con SHA-256 y aprobación humana; DLP determinista + puerta `--confirm-external-ai` en Groq; EU AI Act Art. 50; ISO 29184 / TS 27560 / DSAR. | Faltan firmas legales `ORG-001`–`ORG-007` y cobertura total de emisores a `security_audit_event`. |
| 6 | **Controles de autorización y límites operativos** | **4.5** | Muy sólido | Ejecución activa deshabilitada por diseño, `ExecutionBudget`, presupuestos por análisis/proyecto, `kill_switch` organizacional, validación DNS/IP estricta. | Validación jurídica de mandatos (`ORG-006`) obligatoria antes de cualquier fase activa futura. |
| 7 | **Backend, frontend, API, CLI, persistencia y migraciones** | **4.0** | Sólido | FastAPI + OpenAPI 3.1 + `openapi-typescript` + `oasdiff`, Typer CLI con paridad web, 23 migraciones Alembic reversibles. | Falta paridad CLI/UI para las 7 especialidades restantes de Fase D y Fase E (`Rainbow`). |
| 8 | **Rendimiento, accesibilidad y UX/UI** | **3.5** | Bueno | Design system propio con fuentes locales (sin CDN), temas claro/oscuro/sistema, `@axe-core/playwright` en CI. | Sin benchmark reproducible `F03`; falta test Playwright+axe de `frontend/src/features/privacy.tsx`. |
| 9 | **Testing (unitario, integración, contratos, E2E)** | **4.0** | Sólido | 530 tests unitarios en verde, pruebas de integración PG, `oasdiff` contra base, Playwright E2E con piloto Compose. | Falta E2E del portal de privacidad y ejecución en vivo de los nuevos tests `integration/test_pii_catalog.py`. |
| 10 | **Docker, CI/CD, Git Flow y reproducibilidad** | **4.0** | Sólido | Imágenes fijadas por digest SHA-256, acciones GitHub fijadas por commit SHA, `read_only`, `cap_drop: [ALL]`, `uv.lock` y `package-lock.json`. | Falta verificación del nuevo job `security-compliance` en Actions y proceso formal de releases (`CHANGELOG.md`). |
| 11 | **Observabilidad, errores, respaldos y recuperación** | **3.5** | Bueno | RFC 7807 `Problem` + `X-Request-ID`, logger JSON redactado, `docs/OPERATIONS.md` con `sweep-all`, `export-tombstones` y `export-incident-bundle`. | Emisión a `security_audit_event` aún parcial; falta ensayo documentado de restauración con `dsar_tombstones.csv` y métricas/alertas productivas. |
| 12 | **Documentación, gobernanza OS y preparación agents-first** | **2.0** | **Brecha** | Documentación técnica y de cumplimiento muy completa en `docs/`. | Faltan `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md` e inicialización KronForge. |
| 13 | **Madurez general y preparación para producción** | **3.0** | Piloto avanzado | Listo como piloto offline y base técnica de privacidad; no listo para producción con datos personales reales hasta cerrar `KF-001`, `KF-002` y `ORG-001`–`007`. | Cierre de CI en vivo, gobernanza open source y firmas legales/organizacionales. |
