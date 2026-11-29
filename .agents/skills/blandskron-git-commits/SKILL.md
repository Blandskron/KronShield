---
name: blandskron-git-commits
description: Valida Conventional Commits, staging explícito y ausencia de secretos antes de commit o squash.
---

# Objetivo
Garantizar historial trazable, limpio y libre de secretos o datos reales.

# Activadores
- Antes de ejecutar `git commit` o preparar el mensaje de Squash merge.

# Procedimiento
1. Revisar `git diff` y seleccionar archivos explícitamente (`git add <ruta>`), evitando `git add -A` ciego.
2. Revisar `git diff --cached` comprobando ausencia de `config/.env`, secretos reales o artefactos temporales.
3. Redactar mensaje en Conventional Commits: `<tipo>(<scope opcional>): <descripción>` usando tipos permitidos (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `build`, `ci`, `perf`, `style`, `revert`, `security`). Marcar breaking changes con `!` o `BREAKING CHANGE:`.
4. Entregar SHA resultante y resumen de validación.

# Prohibiciones
- Prohibido incluir credenciales reales o datos personales en commits o mensajes.

# Criterios de cierre
- Commit creado con SHA verificable y diff revisado.

# Referencias locales
- `docs/engineering/git-flow.md`
