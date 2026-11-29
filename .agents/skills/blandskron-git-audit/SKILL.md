---
name: blandskron-git-audit
description: Contrasta política, CI, ramas y evidencias al cierre de ciclo o auditoría bajo BLK-ENG-001.
---

# Objetivo
Verificar cumplimiento real de BLK-ENG-001 y KronForge al cierre de cada ciclo.

# Activadores
- Cierre de ciclo del roadmap, revisión mensual o solicitud de auditoría.

# Procedimiento
1. Inspeccionar ramas activas, PR recientes, estado de workflows CI, `docs/engineering/skills-manifest.json` y controles remotos.
2. Clasificar cada control como `conforme`, `parcial`, `incumple`, `no verificable` o `no aplica`.
3. Ejecutar `npx kronforge validate && npx kronforge score` y actualizar `docs/audit/QUALITY_GATES.md` / `docs/engineering/adoption-report.md`.

# Prohibiciones
- No declarar cumplimiento automatizado inexistente; registrar toda brecha con control compensatorio.

# Criterios de cierre
- Informe con hallazgos, responsable, prioridad y remediación publicado.

# Referencias locales
- `docs/engineering/adoption-report.md`
- `docs/audit/QUALITY_GATES.md`
