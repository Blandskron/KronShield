---
name: blandskron-git-hygiene
description: Verifica y limpia ramas temporales locales y remotas tras merge o revisión semanal sin perder trabajo.
---

# Objetivo
Mantener el repositorio libre de ramas obsoletas sin destruir trabajo no integrado.

# Activadores
- Inmediatamente después de fusionar una PR y durante la revisión semanal.

# Procedimiento
1. Sincronizar `main` y podar referencias remotas obsoletas: `git switch main && git pull --ff-only origin main && git fetch --prune origin`.
2. Inventariar ramas con `git branch -vv` y `git branch --merged main`.
3. Eliminar rama integrada con `git branch -d <rama>`. Si Squash merge impide detección por ancestros, confirmar explícitamente PR fusionada, SHA de cabeza y ausencia de trabajo pendiente antes de usar `git branch -D <rama>` únicamente sobre esa rama concreta.
4. En revisión semanal: alertar a los 7 días sin actividad y resolver con el propietario a los 14 días.

# Prohibiciones
- Prohibido automatizar `git branch -D` en masa o borrar ramas solo por antigüedad.
- Nunca borrar `main`, tags ni ramas `release/*` vigentes.

# Criterios de cierre
- Solo ramas activas vigentes permanecen; referencias remotas podadas.

# Referencias locales
- `docs/engineering/git-flow.md`
