---
name: blandskron-git-quality-gates
description: Ejecuta y verifica los controles G1–G5 y quality gates del stack de KronShield antes de integrar o publicar.
---

# Objetivo
Prevenir integraciones defectuosas o inseguras verificando evidencia real de todos los gates aplicables.

# Activadores
- Antes de abrir PR lista para merge, integrar en `main` o publicar una versión.

# Procedimiento
1. Ejecutar localmente los controles aplicables al cambio:
   - Python lint ampliado: `uv run --no-sync python -m flake8 adapters application cli core domain gpt infra migrations reports tests integration main.py migrate.py --select=E9,F63,F7,F82,F401,F841,E711,E712,E722`
   - Tests Python: `uv run --no-sync python -m pytest`
   - Contrato OpenAPI y Frontend (si aplica): `uv run --no-sync python -m contracts.export --check`, `npm --prefix frontend run contract`, `npm --prefix frontend run build`, `npm --prefix frontend test`
   - Gobernanza KronForge: `npx kronforge validate && npx kronforge score`
2. Confirmar en CI los gates remotos (`checks`, `postgres`, `web-contract`, `pilot`, `security-compliance`).
3. Reportar únicamente comandos realmente ejecutados y sus resultados exactos.

# Prohibiciones
- Nunca fabricar evidencia ni relajar, omitir o eliminar pruebas para hacer pasar un gate.

# Criterios de cierre
- 100% de gates aplicables en verde con evidencia verificable.

# Referencias locales
- `docs/audit/QUALITY_GATES.md`
- `docs/agent/TESTS.md`
