---
name: blandskron-git-rollback
description: Revierte regresiones o despliegues fallidos mediante git revert en PR y plan de recuperación de datos.
---

# Objetivo
Restaurar el servicio a un estado saludable sin reescribir historia pública.

# Activadores
- Regresión confirmada en `main` o fallo tras despliegue.

# Procedimiento
1. Identificar el SHA culpable y el último artefacto saludable.
2. Evaluar compatibilidad de migraciones de base de datos; si hay cambios incompatibles, aplicar plan de recuperación validado (`docs/OPERATIONS.md`).
3. Crear rama `fix/<id>-revert-<slug>` desde `main`, ejecutar `git revert <SHA>`, validar gates y abrir PR.

# Prohibiciones
- Prohibido `git reset --hard` o `git push --force` sobre ramas protegidas (`main` o `release/*`).

# Criterios de cierre
- Revert integrado por PR con CI verde y estado operativo confirmado.

# Referencias locales
- `docs/OPERATIONS.md`
- `docs/engineering/git-flow.md`
