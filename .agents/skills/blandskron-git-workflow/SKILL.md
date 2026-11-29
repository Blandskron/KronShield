---
name: blandskron-git-workflow
description: Orquesta branching, commits, PR, gates e higiene antes de modificar código en KronShield.
---

# Objetivo
Coordinar el ciclo diario completo de BLK-ENG-001 antes de editar archivos.

# Activadores
- Antes de modificar cualquier archivo del repositorio.

# Procedimiento
1. Verificar objetivo, criterios de aceptación y estado del árbol (`git status --short`).
2. Si existen cambios ajenos no relacionados, aislar en un worktree seguro o detenerse y pedir instrucción.
3. Activar `blandskron-git-branching` para operar en rama temporal desde `origin/main`.
4. Iterar localmente con validación rápida; antes de commit activar `blandskron-git-commits`.
5. Al completar el lote, activar `blandskron-git-quality-gates` y `blandskron-git-pull-request`; tras el merge activar `blandskron-git-hygiene`.

# Prohibiciones
- No ocultar cambios ajenos mediante `git stash` automático.
- No trabajar ni hacer push directo a `main` saltándose la PR.

# Criterios de cierre
- Cambio integrado vía PR con gates verdes y rama temporal eliminada.

# Referencias locales
- `docs/engineering/git-flow.md`
