---
name: blandskron-git-branching
description: Crea, nombra y actualiza ramas temporales conforme a BLK-ENG-001 sin dañar colaboradores.
---

# Objetivo
Asegurar topología limpia con `main` como tronco único y ramas efímeras válidas.

# Activadores
- Al crear, cambiar o sincronizar una rama de trabajo.

# Procedimiento
1. Actualizar `main` con `git switch main && git pull --ff-only origin main`.
2. Crear rama temporal en minúsculas ASCII y kebab-case con prefijo autorizado: `feature/`, `fix/`, `hotfix/`, `docs/`, `refactor/`, `test/`, `chore/`, `ci/`, `perf/`, `security/`, `spike/` o `release/<major>.<minor>`.
3. Mantener vida objetivo < 1 día laboral (revisar bloqueo a los 2 días; justificar > 5 días).
4. Si la rama es exclusiva, se permite `git rebase origin/main`; si es compartida, coordinar y usar merge.

# Prohibiciones
- Sin nombres personales, espacios, datos sensibles ni ramas backup permanentes.
- Nunca reescribir `main` ni una rama compartida sin acuerdo explícito.

# Criterios de cierre
- Rama activa creada desde `origin/main` con nomenclatura válida.

# Referencias locales
- `docs/engineering/git-flow.md`
