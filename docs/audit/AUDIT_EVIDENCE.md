# Evidencia Verificable de Auditoría KronForge (`AFP-004`)

- **Fecha de ejecución:** 29 de noviembre de 2026 (`2026-11-29T21:53:35Z` – `21:54:47Z`)
- **Repositorio:** `c:\Users\BlandskronNotebook\Documents\blandskron\pentest-agent` (rama `main`, commit `510535a`)
- **Entorno:** Windows · Node.js `v24.15.0` · npm `11.14.1` · `kronforge@3.5.0` (ejecutado vía `npx`, sin clonar KronForge)

---

## 1. Comandos ejecutados y resultados observados

| Comando | Exit code | Resultado verificado |
|---|---:|---|
| `node --version` | `0` | `v24.15.0` |
| `npm --version` | `0` | `11.14.1` |
| `npm view kronforge version` | `0` | `3.5.0` |
| `npx --yes kronforge --help` | `0` | CLI `KronForge v3.5.0` — comandos verificados (`prompt`, `list`, `show`, `domains`, `packs`, `detect`, `doctor`, `init`, `install`, `validate`, `score`, `audit`, `report`). |
| `npx kronforge detect` | `0` | Lenguajes: `python` · Gestores: `uv` · Agentes: `ninguno detectado` · Perfil recomendado: `opensource` · Packs: `agents-first, testing, gitflow, security`. |
| `npx kronforge doctor` | `0` | Estado: `OK · perfil: no inicializado` · `NOT_INITIALIZED` (INFO) · `NO_AGENTS_MD` (WARN). |
| `npx kronforge init --profile opensource --dry-run` | `0` | `crear: 22 · actualizar: 0 · sin cambios: 0 · conflictos: 0` (packs: `agents-first`, `testing`, `security`, `gitflow` + adapter `copilot`). |
| `npx kronforge install security testing spec-driven --dry-run --json` | `0` | `crear: 19 · actualizar: 0 · sin cambios: 0 · conflictos: 0` · `planSha256: c4ccc0556750bc902bf6a9a4252766f5fae8da151ce4b67079716992c698520a`. |
| `npx kronforge validate` | `1` | Estado: **`FAIL`** · 3 errores `[ERROR] SECRET_DETECTED` (`GITHUB_TOKEN`, `OPENAI_STYLE_KEY`, `AWS_ACCESS_KEY`) en `tests/test_redaction.py` · 2 advertencias (`MISSING_AGENTS_MD`, `MISSING_SECURITY_MD`). |
| `npx kronforge score` | `0` | **`47/100 · Nivel F (FAIL)`** — Agentes `4/20`, Documentación `6/20`, Calidad y pruebas `20/20`, Seguridad y gobernanza `4/20`, Operación y trazabilidad `13/20`. |
| `npx kronforge audit` | `0` | Protocolo `AFP-004` · Veredicto `FAIL` · SHA-256 evidencia: `501b6bc75b1849af34725aacf51b38b9ac84845007d1256717f30fb261a99241`. |
| `npx kronforge report --format md` | `0` | Protocolo `AFP-004` · Veredicto `FAIL` · SHA-256 evidencia: `b8021853509b70243e61a43f109d4ad59a761e41d6bafba25b90881e74f1dd7f`. |
| `npx kronforge packs` / `domains` / `list` / `prompt` | `0` | 3 perfiles (`startup`, `opensource`, `enterprise`), 7 packs, 18 dominios verificados. |

---

## 2. Verificaciones técnicas locales previas sobre el mismo commit (`510535a`)

- `uv run --no-sync python -m flake8 adapters application cli core domain gpt infra migrations reports tests integration main.py migrate.py --select=E9,F63,F7,F82`: **0 errores**.
- `uv run --no-sync python -m contracts.export --check`: **0 diferencias** en `contracts/openapi-v1.json`.
- `npm --prefix frontend run build` (`tsc --noEmit && vite build`): **compilación limpia sin errores**.
- `uv run --no-sync python -m pytest`: **530 passed, 1 skipped** (test de symlink de directorio omitido en Windows por permisos del SO), **0 failed**.

---

## 3. Archivos y áreas inspeccionadas

- **Raíz y configuración:** `pyproject.toml`, `uv.lock`, `requirements.txt`, `Dockerfile`, `compose.yaml`, `compose.inference.yaml`, `compose.inference-api.yaml`, `.gitignore`, `.github/workflows/python-app.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `deploy/gateway.conf`, `deploy/gateway-tls.conf.example`, `deploy/pilot.py`.
- **Backend y dominio:** `domain/team_modes.py`, `application/documents.py`, `application/evidence.py`, `application/redaction.py`, `application/privacy.py`, `application/analyses.py`, `application/analysis_dispatch.py`, `application/team_capabilities.py`, `adapters/api/app.py`, `adapters/api/auth.py`, `adapters/api/oidc.py`, `adapters/api/privacy.py`, `infra/auth_store.py`, `infra/pilot_auth.py`, `infra/privacy.py`, `infra/audit_log.py`, `infra/local_inference.py`, `core/logger.py`, `gpt/client.py`, `gpt/prompts.py`, `gpt/summarize.py`, `reports/report_html.py`.
- **Base de datos y migraciones:** `migrations/versions/0001_tenancy.py` a `0023_security_audit_log.py`, `infra/models.py`.
- **Frontend y CLI:** `frontend/package.json`, `frontend/src/workspace.tsx`, `frontend/src/features/signin.tsx`, `frontend/src/features/privacy.tsx`, `frontend/tests/*`, `cli/audit.py`, `cli/report.py`, `cli/web.py`, `cli/entrypoint.py`.
- **Documentación existente:** `README.md`, `ROADMAP.md`, `docs/STATUS.md`, `docs/OPERATIONS.md`, `docs/planning/*`, `docs/compliance/*`.

---

## 4. Limitaciones explícitas de esta auditoría

1. **Sin ejecución de PostgreSQL 17 ni Docker Compose en vivo en esta sesión:** Las migraciones `0017`–`0023` y las pruebas `integration/` (incluyendo `integration/test_pii_catalog.py`) están verificadas estáticamente y en pruebas unitarias, pero su ejecución en vivo contra PostgreSQL 17 figura como **`PENDIENTE`** hasta validar el run de GitHub Actions.
2. **Sin ejecución local de Playwright ni `bandit`/`pip-audit`/`gitleaks`:** Estos controles están declarados en CI (`.github/workflows/python-app.yml`) y permanecen **`PENDIENTES`** de evidencia de corrida en vivo.
3. **Sin acceso a secretos reales ni datos de producción:** No se inspeccionó `config/.env` ni se utilizaron datos personales reales; toda evidencia usa exclusivamente datos sintéticos.
4. **Sin modificaciones funcionales:** En cumplimiento estricto de la regla operativa de KronForge (`Auditar → Planificar → Aprobar → Aplicar → Validar`), solo se crearon los 5 documentos de auditoría bajo `docs/audit/`.
