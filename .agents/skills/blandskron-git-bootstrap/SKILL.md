---
name: blandskron-git-bootstrap
description: Inventaria ramas, PR, tags, CI y permisos al crear, clonar o migrar un repositorio bajo BLK-ENG-001.
---

# Objetivo
Inicializar o alinear un repositorio con BLK-ENG-001 siguiendo los ciclos 0–4 de adopción sin pérdidas de trabajo.

# Activadores
- Creación, clonado inicial o migración de repositorio al estándar BLK-ENG-001.

# Procedimiento
1. Inventariar ramas locales/remotas, PR abiertas, tags, workflows CI y permisos remotos.
2. Seleccionar perfil por riesgo y criticidad (Perfil A en KronShield) y documentarlo en `docs/engineering/git-flow.md`.
3. Materializar plantilla PR (`.github/pull_request_template.md`), las 12 skills en `.agents/skills/` y `docs/engineering/skills-manifest.json`.
4. Verificar descubrimiento de skills, validez YAML e idempotencia.

# Prohibiciones
- No borrar ni renombrar ramas durante el inventario.
- No modificar protecciones remotas sin autorización explícita.

# Criterios de cierre
- Política, skills y manifiesto sincronizados en `docs/engineering/git-flow.md` y `docs/engineering/skills-manifest.json`.

# Referencias locales
- `docs/engineering/git-flow.md`
- `docs/engineering/skills-manifest.json`
