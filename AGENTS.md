# AGENTS.md — Instrucciones Operativas para Agentes en KronShield

**KronShield** (`blandskron-pentest-agent`) es una plataforma open source de ciberseguridad ética, gestión de autorizaciones, revisión offline de alcance y análisis de evidencias. **La ejecución activa contra objetivos remotos está deshabilitada por diseño (`execution: disabled`).**

## 1. Stack dual verificado

| Componente | Tecnología | Gestor / Runtime | Ubicación |
|---|---|---|---|
| Backend, API, CLI y migraciones | Python `>=3.10`, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, Typer, PostgreSQL 17 | `uv` (`pyproject.toml`, `uv.lock`) | `backend/` (`adapters/`, `application/`, `cli/`, `core/`, `domain/`, `gpt/`, `infra/`, `reports/`, `migrations/`, `tests/`, `integration/`, `scripts/`) |
| Frontend Web | React 19, TypeScript 5.9, Vite 8, TanStack Query, Tailwind CSS 4 | Node `24` + `npm` (`frontend/package-lock.json`) | `frontend/` |
| Despliegue local e inferencia optativa | Docker Compose, Nginx unprivileged, `llama.cpp` (`Qwen2.5-1.5B-Instruct` GGUF, SHA-256 verificado, red `internal: true`) | Docker Compose | `deploy/` (`Dockerfile`, `compose*.yaml`, `gateway.conf`, `pilot.py`) |
| Gobernanza de ingeniería | KronForge `v3.5.0` (perfil `opensource` + pack `spec-driven`) | `npx kronforge` | `.kronforge/` |

## 2. Comandos reales verificados

```bash
# Dependencias y pruebas Python (suite hermética sin red)
uv sync --locked --no-editable --extra api --extra postgres
uv run --no-sync python -m flake8 backend contracts deploy --select=E9,F63,F7,F82,F401,F841,E711,E712,E722
uv run --no-sync python -m pytest

# Integración PostgreSQL 17 (requiere PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL)
uv run --no-sync python -m pytest backend/integration

# Contrato OpenAPI v1 y Frontend
uv run --no-sync python -m contracts.export --check
npm --prefix frontend run contract
npm --prefix frontend run build
npm --prefix frontend test

# Gobernanza KronForge
npx kronforge doctor
npx kronforge validate
npx kronforge score
```

## 3. Reglas obligatorias para agentes

1. **Nunca habilites ejecución activa contra objetivos externos** ni elimines los guardas de autorización/alcance (`execution: disabled`).
2. **Aislamiento multi-tenant obligatorio:** Toda tabla nueva en el esquema `pentest_agent` DEBE incluir `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY` y políticas explícitas para `pentest_agent_runtime`, actualizar `SCHEMA_REVISION` en `adapters/api/contract.py` y registrarse en [docs/compliance/schema-pii-catalog.yaml](docs/compliance/schema-pii-catalog.yaml).
3. **Paridad de contrato API:** Tras cualquier cambio en `adapters/api/`, ejecuta `uv run --no-sync python -m contracts.export` y `npm --prefix frontend run contract` sin introducir *breaking changes* en OpenAPI v1.
4. **Cero secretos reales ni literales detectables:** Nunca leas ni expongas `config/.env` ni claves reales. En pruebas de redacción/DLP, construye cadenas sintéticas dinámicamente para evitar falsos positivos en `kronforge validate` y `gitleaks`.
5. **Solo datos sintéticos en pruebas:** Nunca relajes, omitas ni elimines pruebas para hacer pasar un gate.
6. **Aprobación humana obligatoria para acciones sensibles:** Toda operación sensible —incluyendo migraciones en producción, cambios de políticas RLS/permisos, infraestructura crítica, publicación de releases o activación de proveedores externos— requiere **aprobación humana explícita** antes de ejecutarse (`Auditar → Planificar → Aprobar → Aplicar → Validar`).

## 4. Mapa documental para lectura profunda

- Permisos y archivos protegidos: [docs/agent/PERMISSIONS.md](docs/agent/PERMISSIONS.md)
- Ejecución local y depuración: [docs/agent/RUNBOOK.md](docs/agent/RUNBOOK.md)
- Estrategia de pruebas y gates: [docs/agent/TESTS.md](docs/agent/TESTS.md)
- Reglas de seguridad para agentes: [docs/agent/SECURITY.md](docs/agent/SECURITY.md)
- Decisiones arquitectónicas (ADRs): [docs/adr/README.md](docs/adr/README.md)
- Acta de cierre y Release Readiness: [docs/audit/RELEASE_READINESS.md](docs/audit/RELEASE_READINESS.md)
- Privacidad y cumplimiento: [docs/compliance/GOVERNANCE_TRACKER.md](docs/compliance/GOVERNANCE_TRACKER.md) · [docs/compliance/DPIA_ISO29134.md](docs/compliance/DPIA_ISO29134.md) · [docs/compliance/INCIDENT_RESPONSE_SOP.md](docs/compliance/INCIDENT_RESPONSE_SOP.md)
- Estándar Git Flow y skills: [docs/engineering/git-flow.md](docs/engineering/git-flow.md) · [docs/engineering/skills-manifest.json](docs/engineering/skills-manifest.json)

## 5. Gobernanza Git Flow (`BLK-ENG-001` v1.0 — Perfil A)

- **Topología obligatoria:** `main` es la única rama permanente (sin `develop`). Todo cambio nace en una rama temporal (`feature/`, `fix/`, `hotfix/`, `docs/`, `refactor/`, `test/`, `chore/`, `ci/`, `perf/`, `security/`, `spike/`) y se integra mediante Pull Request con Squash merge y CI verde.
- **Enrutamiento persistente de skills (`.agents/skills/`):**
  - Al iniciar tarea o cambiar política: leer `.agents/skills/blandskron-git-governance/SKILL.md`.
  - Antes de editar archivos: leer `.agents/skills/blandskron-git-workflow/SKILL.md` y `.agents/skills/blandskron-git-branching/SKILL.md`.
  - Antes de commit o squash: leer `.agents/skills/blandskron-git-commits/SKILL.md`.
  - Antes de integrar PR: leer `.agents/skills/blandskron-git-quality-gates/SKILL.md` y `.agents/skills/blandskron-git-pull-request/SKILL.md`.
  - Después del merge y en revisión semanal: leer `.agents/skills/blandskron-git-hygiene/SKILL.md`.
  - Al cierre de ciclo o auditoría: leer `.agents/skills/blandskron-git-audit/SKILL.md`.
  - Por evento (bootstrap, release, hotfix, rollback): usar las skills homónimas en `.agents/skills/blandskron-git-*/SKILL.md`.
