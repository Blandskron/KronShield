# Permisos y Fronteras de Edición para Agentes

## 1. Rutas editables en tareas de ingeniería aprobadas

- Código fuente: `domain/`, `application/`, `adapters/`, `infra/`, `cli/`, `core/`, `gpt/`, `reports/`, `frontend/src/`.
- Pruebas y contratos: `tests/`, `integration/`, `frontend/tests/`, `contracts/openapi-v1.json`, `frontend/src/api.generated.ts`.
- Documentación técnica: `docs/`, `README.md`, `CHANGELOG.md`.

## 2. Rutas protegidas (requieren revisión cuidadosa o aprobación explícita)

- **Migraciones ya publicadas (`migrations/versions/0001`–`0023`):** Nunca reescribir migraciones existentes; crear siempre una nueva migración reversible.
- **Políticas RLS y roles de base de datos:** `infra/auth_store.py` (`RUNTIME_ROLE_QUERY`), `infra/tenancy.py`, `deploy/pilot.py`.
- **Workflows CI/CD e infraestructura:** `.github/workflows/python-app.yml`, `Dockerfile`, `compose*.yaml`, `deploy/gateway.conf`.
- **Gobernanza KronForge:** `.kronforge/` (gestionado exclusivamente vía `npx kronforge init|install|update|repair`).
- **Archivos locales excluidos de git (NUNCA leer ni commitear):** `config/.env`, `*.db`, `*.dump`, `document-key`, `results/`.

## 3. Operaciones prohibidas para agentes

- Habilitar escaneos activos contra hosts reales o de terceros.
- Exponer secretos, credenciales o datos personales reales en código, logs o respuestas.
- Ejecutar `git push --force`, reescribir historial en `main` o publicar releases sin aprobación explícita.
- Declarar un Quality Gate como aprobado sin ejecutar su comando verificador o sin evidenciar limitaciones locales.
