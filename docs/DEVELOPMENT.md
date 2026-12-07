# Desarrollo y validación

El repositorio contiene una CLI Typer, una API FastAPI, migraciones Alembic y un frontend React con Vite. El [acta de cierre y Release Readiness](audit/RELEASE_READINESS.md) resume el estado final verificado.

## Verificar el repositorio y la rama

El remoto oficial es [Blandskron/KronShield](https://github.com/Blandskron/KronShield). Una copia existente puede conservar el nombre de carpeta `pentest-agent`. Desde esa carpeta, comprueba las URL de lectura y escritura:

```bash
git remote get-url origin
git remote get-url --push origin
```

Si la URL de lectura apunta a otro repositorio, corrígela con `git remote set-url origin https://github.com/Blandskron/KronShield.git`. Si la copia tiene una URL de escritura explícita para otro repositorio, actualízala con `git remote set-url --push origin https://github.com/Blandskron/KronShield.git`.

```bash
git fetch origin
git status --short --branch --untracked-files=all
git rev-list --left-right --count main...origin/main
```

El resultado `0  0` confirma que ambos `main` apuntan al mismo historial. Para confirmar la igualdad del árbol de trabajo, verifica además que la rama activa sea `main` y que `git status` solo muestre la línea de rama. Revisa cualquier archivo que aparezca antes de incluirlo en una publicación.

## Entorno local

Desde la raíz del repositorio, instala Python 3.12 o posterior, uv, Node.js 24 y Docker Compose para las pruebas con servicios. CI prueba Python 3.12 y 3.14 en Ubuntu y Windows.

```bash
uv sync --locked --no-editable --extra api --extra postgres
uv run --no-sync python -m pytest --cov=kronshield --cov-fail-under=50
uv run --no-sync python -m flake8 backend contracts deploy --select=E9,F63,F7,F82,F401,F841,E711,E712,E722
uv run --no-sync ruff check backend contracts deploy
uv run --no-sync mypy
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run test:unit
npm --prefix frontend run build
```

La suite Python normal bloquea DNS y conexiones de red en el proceso de pruebas. El caso de enlaces simbólicos puede omitirse en Windows según los permisos de la cuenta. Los tests de PostgreSQL usan una base vacía y desechable. El fixture crea roles y aplica, revierte y reaplica las migraciones. Configura `PENTEST_AGENT_TEST_POSTGRES_ADMIN_URL` con un DSN `postgresql+psycopg://` de administrador de esa instancia y ejecuta `uv run --no-sync python -m pytest backend/integration`.

## Contrato de API

La fuente del contrato es la aplicación y sus modelos de entrada y salida. Si cambias una ruta o un esquema público, revisa el impacto en clientes y vuelve a generar los artefactos.

```bash
uv run --no-sync python -m contracts.export
npm --prefix frontend run contract
uv run --no-sync python -m contracts.export --check
```

Versiona juntos `contracts/openapi-v1.json` y `frontend/src/api.generated.ts`. CI comprueba que coincidan con el código y compara la compatibilidad del contrato en pull requests con una versión anterior del esquema. El [contrato publicado](../contracts/openapi-v1.json) es la referencia para rutas, parámetros y respuestas.

## Frontend y piloto

En `frontend`, `npm run dev` inicia Vite y usa el proxy de API local. El modo de desarrollo acepta `PENTEST_AGENT_API_PROXY` para cambiar el backend. Para probar el login real, usa el origen de loopback anunciado por Compose. Para OIDC, sirve frontend y API desde el mismo origen HTTPS configurado.

```bash
cd frontend
npx playwright install chromium
npm test -- shell.spec.ts
```

La prueba de extremo a extremo `pilot.spec.ts` necesita un proyecto Compose nuevo y verifica alta, permisos, aprobación separada, CLI, descarga y reinicio. Usa `PENTEST_AGENT_E2E_PROJECT` con el nombre del proyecto, `PENTEST_AGENT_E2E_ORIGIN` con su origen HTTP local y `PENTEST_AGENT_E2E_BOOTSTRAP` con el secreto de ese piloto de prueba. CI ejecuta el flujo en un proyecto desechable.

## Datos de desarrollo

`uv.lock` y `frontend/package-lock.json` fijan las dependencias de las instalaciones documentadas. Mantén capturas, bases locales, informes y claves fuera del repositorio y del contexto de Docker. Usa fixtures sintéticos en CI y en ensayos de recuperación. Consulta la [guía de operación](OPERATIONS.md) para respaldar los datos del piloto.
