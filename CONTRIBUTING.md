# Contribuir a KronShield

¡Gracias por tu interés en contribuir a **KronShield**! Este proyecto sigue los estándares de ingeniería de **KronForge** y un enfoque *offline-first* y *privacy-by-design*.

## 1. Requisitos previos

- Python `>= 3.10` y [uv](https://docs.astral.sh/uv/getting-started/installation/).
- Node.js `>= 24` y `npm` (para el frontend y validación con KronForge).
- Docker + Compose v2 (opcional, para ensayos del piloto completo).

## 2. Flujo de trabajo

1. Crea una rama descriptiva desde `main` (`feature/...`, `fix/...`, `docs/...`, `chore/...`, `security/...`, `test/...`) conforme a `BLK-ENG-001`.
2. Lee [AGENTS.md](AGENTS.md) y [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) antes de modificar archivos protegidos o contratos.
3. Implementa cambios pequeños, con pruebas basadas **exclusivamente en datos sintéticos**.
4. Antes de abrir el Pull Request, ejecuta:
   ```bash
   uv run --no-sync python -m flake8 backend contracts deploy --select=E9,F63,F7,F82,F401,F841,E711,E712,E722
   uv run --no-sync python -m pytest
   uv run --no-sync python -m contracts.export --check
   npm --prefix frontend run build
   npx kronforge validate
   ```
5. Si modificaste rutas o modelos en `adapters/api/`, regenera `contracts/openapi-v1.json` (`python -m contracts.export`) y `frontend/src/api.generated.ts` (`npm --prefix frontend run contract`).
6. Completa todos los puntos aplicables de [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).

## 3. Seguridad y conducta

- Reporta vulnerabilidades en privado según [SECURITY.md](SECURITY.md).
- Participa respetando el [Código de Conducta](CODE_OF_CONDUCT.md).
