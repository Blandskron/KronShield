# KronShield — Intelligent Cybersecurity

[Español](README.md) · [English](README.en.md)

![KronShield](frontend/src/assets/kronshield-lockup.svg)

**Intelligent Security. Responsible by Design.**

Open Source · By BLANDSKRON

Plataforma open source offline para gestionar autorizaciones, revisar alcance y analizar evidencias en 9 especialidades defensivas (White, Red, Blue, Purple, Yellow, Orange, Green, Black y Gold) con aislamiento multi-tenant PostgreSQL 17 (100% RLS), cumplimiento de privacidad (ISO 29184 / TS 27560 / DSAR / DLP) e inferencia local optativa (`llama.cpp`). **La ejecución activa contra objetivos remotos está deshabilitada por diseño (`execution: disabled`).**

## Quickstart (3 comandos)

```bash
git clone https://github.com/Blandskron/KronShield.git && cd KronShield
uv sync --locked --no-editable --no-dev
uv run --no-sync kronshield audit plan --url https://scope.example/api/ --environment lab
```

## Arquitectura de alto nivel

```mermaid
flowchart LR
  UI["React 19 + TS Web UI"] --> GW["Nginx Unprivileged Gateway"]
  CLI["CLI (kronshield / pentest-agent)"] --> API["FastAPI API (kronshield.adapters.api)"]
  GW --> API
  API --> APP["Application & Domain (Zero-PII, DLP, Scope, Chain of Custody)"]
  APP --> PG["PostgreSQL 17 (100% FORCE RLS)"]
  APP -. "opt-in local" .-> LLAMA["llama.cpp (red internal: true)"]
```

- [Landing page (GitHub Pages)](https://blandskron.github.io/KronShield/)
- [Desarrollo y pruebas](docs/DEVELOPMENT.md)
- [Operación, copias y restauración](docs/OPERATIONS.md)
- [Acta de cierre y Release Readiness](docs/audit/RELEASE_READINESS.md)
- [Gobernanza de privacidad y cumplimiento](docs/compliance/GOVERNANCE_TRACKER.md)
- [Política de seguridad](SECURITY.md) · [Historial de cambios](CHANGELOG.md) · [Estándar Git Flow](docs/engineering/git-flow.md)

## Capturas de la plataforma

| Acceso y aviso de privacidad (ISO/IEC 29184) | Dashboard principal |
|---|---|
| ![Acceso y privacidad](docs/screenshots/01-login-privacy.png) | ![Dashboard principal](docs/screenshots/02-dashboard-overview.png) |

| Planificador de alcance offline | Análisis Yellow (ASVS/SSDF) y Gold (NIST CSF 2.0) |
|---|---|
| ![Planificador de alcance](docs/screenshots/03-scope-planner.png) | ![Análisis Yellow y Gold](docs/screenshots/04-offline-analysis-yellow-gold.png) |

| Centro de privacidad (TS 27560 y DSAR) | Vista responsive móvil (WCAG 2.2 AA) |
|---|---|
| ![Centro de privacidad](docs/screenshots/05-privacy-center.png) | ![Vista móvil responsive](docs/screenshots/06-mobile-responsive.png) |

## Piloto en Docker Compose

```bash
docker compose -f deploy/compose.yaml up --build -d --wait
docker compose -f deploy/compose.yaml exec -T api cat /run/pilot/bootstrap
```

Abre [http://localhost:8080](http://localhost:8080/) y selecciona **Primer acceso**. Usa el código de un solo uso para crear el administrador de plataforma. En **Gestión**, crea las cuentas locales y asigna una cuenta distinta como administradora de cada organización. Con esa cuenta, registra un cliente y un proyecto. Asigna por separado los roles de operador y aprobador mediante las membresías de organización y proyecto.

El operador registra el activo, la evaluación y el mandato. El aprobador revisa la autorización. El planificador muestra el resultado de la simulación y sus motivos. Solo el gateway tiene puerto de host. PostgreSQL, Redis y el almacén de objetos tienen volúmenes persistentes. Los documentos de autorización se cifran y guardan en PostgreSQL. Conserva también el volumen de secretos al respaldar o recuperar la base. `docker compose down` conserva esos volúmenes. [Servicios de Docker Compose](https://docs.docker.com/reference/compose-file/services/)

```bash
docker compose -f deploy/compose.yaml run --rm cli status
docker compose -f deploy/compose.yaml run --rm cli auth login --username operador
docker compose -f deploy/compose.yaml run --rm cli project organizations
docker compose -f deploy/compose.yaml run --rm cli project list --org-id UUID_ORG
docker compose -f deploy/compose.yaml run --rm cli lab seed --org-id UUID_ORG --project-id UUID_PROYECTO
docker compose -f deploy/compose.yaml run --rm cli target list --org-id UUID_ORG --project-id UUID_PROYECTO
docker compose -f deploy/compose.yaml run --rm cli assessment list --org-id UUID_ORG --project-id UUID_PROYECTO
docker compose -f deploy/compose.yaml run --rm cli authorization list --org-id UUID_ORG --project-id UUID_PROYECTO
docker compose -f deploy/compose.yaml run --rm cli plan create --org-id UUID_ORG --project-id UUID_PROYECTO --assessment-id UUID_EVALUACION --authorization-id UUID_AUTORIZACION --revision 1 --target-id UUID_ACTIVO
docker compose -f deploy/compose.yaml run --rm cli auth logout
```

`plan create` y `plan show` devuelven JSON con `browser_url` para abrir el plan con una sesión web del mismo proyecto. Cada plan guardado ofrece un informe HTML descargable desde la web. También puedes exportarlo desde la CLI con `docker compose -f deploy/compose.yaml run --rm -T cli plan report --org-id UUID_ORG --project-id UUID_PROYECTO --plan-id UUID_PLAN > revision.html`. El informe conserva el hash y el resultado de la simulación registrada.

La CLI del piloto guarda una credencial revocable de una hora en un volumen dedicado. Para una API OIDC, define `PENTEST_AGENT_API_URL` con el origen HTTPS y proporciona un access token vigente mediante `PENTEST_AGENT_API_TOKEN`.

## Instalación

Se requiere Python 3.12 o posterior y [uv](https://docs.astral.sh/uv/getting-started/installation/).

```bash
git clone https://github.com/Blandskron/KronShield.git
cd KronShield
uv sync --locked --no-editable --no-dev
uv run --no-sync pentest-agent --help
```

Para usar `pentest-agent` desde otra carpeta, activa el entorno con `source .venv/bin/activate` en Bash o `.\.venv\Scripts\Activate.ps1` en PowerShell. Los ejemplos con `python backend/main.py` siguen funcionando desde la raíz del repositorio.

Para elegir un archivo de configuración desde cualquier carpeta, define `PENTEST_AGENT_CONFIG` con su ruta absoluta. Sin esa variable, la CLI busca `config/config.yaml` en el directorio de trabajo y después usa `%APPDATA%/pentest-agent/config.yaml` en Windows o `$XDG_CONFIG_HOME/pentest-agent/config.yaml` en Linux (`~/.config/pentest-agent/config.yaml` si no se define la variable). Si no hay archivo, aplica valores por defecto. El archivo `.env` opcional se lee desde el directorio de configuración seleccionado.

## Planificación y análisis local

```bash
pentest-agent audit plan --url https://scope.example/api/ --environment lab
pentest-agent audit plan --url https://scope.example:8443 --profile tcp-baseline
pentest-agent audit analyze --input respuesta.txt --baseline base.txt --check xss --marker test-marker --content-type text/html
pentest-agent audit analyze --input respuesta.txt --baseline base.txt --check sqli
pentest-agent audit analyze --response-missing --check sqli
```

`audit plan` valida la estructura del destino y muestra el perfil, el presupuesto configurado y el estado de ejecución. El plan local indica `missing_authorization` y `disabled`. La vista previa funciona sin consultar DNS ni servicios. Para una revisión persistida con una autorización de proyecto, usa el planificador web o `plan create`.

`audit analyze` recibe capturas UTF-8 de hasta 256 KiB cada una. Usa una respuesta base comparable del mismo endpoint. Un reflejo escapado o una firma de base de datos que ya aparece en esa respuesta se registra como observación de confianza baja. Una señal nueva en el contexto adecuado puede quedar como sospecha de confianza media. Si falta la respuesta de prueba, `--response-missing` registra un resultado inconcluso. El análisis de XSS usa el tipo de contenido capturado y conserva el contexto estático del HTML. La confirmación se reserva para una validación posterior. Los comandos de planificación y análisis funcionan sin una clave Groq.

Si conservas un `config/config.yaml` anterior, elimina `xss_payloads` y `sqli_payloads`. Los parámetros de límites se configuran en `execution`. El comando heredado `audit run` informa que la ejecución activa está cerrada.

## Resultados guardados

`pentest-agent audit save --input captura.json` valida un JSON de auditoría, publica una copia con un ID propio en `results` y confirma sus hallazgos en SQLite. `--database ruta/base.db` selecciona la base local. La URL del objetivo y la URL observada de cada hallazgo se guardan por separado.

Si SQLite falla, el comando devuelve código 5 e indica la copia JSON conservada con estado `json_only`. Reintenta usando ese archivo como entrada para conservar el ID y evitar duplicados en la base. Una nueva entrada sin ID genera un resultado independiente. El comando admite bases heredadas mediante tablas adicionales.

## Informes guardados

`report generate` procesa el JSON de auditorías anteriores y crea un HTML local sin credenciales. Admite hasta 1 MiB de entrada y 1.000 hallazgos. Cada ejecución publica un archivo `results/report-<id>.html` con nombre propio. El directorio `results` debe ser local al directorio de trabajo y estar en un sistema de archivos que admita enlaces duros.

```bash
pentest-agent report generate --input ruta/al/resultado.json
```

Con `--with-ai --confirm-external-ai` (o `PENTEST_AGENT_ALLOW_EXTERNAL_AI=1`), la CLI redacta automáticamente PII y secretos detectables en el tipo y detalle de los hallazgos (excluyendo `payload`) y los envía a Groq (EE. UU.) para añadir un resumen marcado conforme al EU AI Act Art. 50. Configura `GROQ_API_KEY` en el entorno o en el archivo `.env` del directorio de configuración. El modelo se configura en la sección `llm` o mediante `GROQ_MODEL`.

## Esquema PostgreSQL y API

El backend utiliza migraciones Alembic (`0001`–`0030`) con `ENABLE` y `FORCE ROW LEVEL SECURITY` en el esquema `pentest_agent` (catalogado en [docs/compliance/schema-pii-catalog.yaml](docs/compliance/schema-pii-catalog.yaml)). `audit save` utiliza SQLite local.

La API ofrece inicio de sesión web OIDC y piloto local, control de acceso RBAC por organización y proyecto, gestión de inventario, mandatos PDF cifrados con AES-256-GCM, análisis offline y portales de privacidad/DSAR. Consulta [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) y [docs/OPERATIONS.md](docs/OPERATIONS.md) para despliegue y variables de entorno.

## Resultados históricos

Valida un JSON o SQLite local antes de importarlo:

```bash
pentest-agent audit import-legacy --input copia.db --format sqlite --org-id UUID_ORG --project-id UUID_PROYECTO --dry-run
```

Para guardar el lote en PostgreSQL, configura `PENTEST_AGENT_API_TOKEN`, usa `--api-url https://tu-api.example` y retira `--dry-run`. Para SQLite, usa un respaldo consistente en modo de rollback journal sin archivos `-wal` o `-journal` activos. La importación conserva el tipo, el detalle, las URL disponibles y la procedencia. Omite el payload y los campos libres de evidencia. El SHA-256 de los bytes identifica el lote dentro del proyecto.

## Contrato y aplicación web

El contrato OpenAPI v1 está en [contracts/openapi-v1.json](contracts/openapi-v1.json). Con la API iniciada, consulta `/api/v1/docs`, `/api/v1/health` y `/api/v1/ready`. El último comprueba la conexión y la revisión de Alembic.

```bash
cd frontend
npm ci
npm run build
```

Define `PENTEST_AGENT_WEB_DIST` con la ruta absoluta a `frontend/dist` antes de iniciar la API. Sirve la aplicación desde el mismo origen HTTPS configurado para OIDC. Para probar el shell con datos simulados, desde `frontend` ejecuta `npx playwright install chromium` y `npm test`.

## Licencia

MIT © 2025 Bastián Landskron
