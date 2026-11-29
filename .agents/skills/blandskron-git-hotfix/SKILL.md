---
name: blandskron-git-hotfix
description: Gestiona correcciones urgentes en producción con rama hotfix, PR urgente y propagación controlada.
---

# Objetivo
Mitigar incidentes de producción sin romper la trazabilidad ni introducir regresiones.

# Activadores
- Incidente o vulnerabilidad crítica en producción.

# Procedimiento
1. Identificar versión, tag y SHA desplegados; clasificar severidad y responsable.
2. Si `main` solo tiene cambios desplegables, crear `hotfix/<id>-<slug>` desde `main`; si no, partir del tag o línea `release/` desplegada.
3. Aplicar corrección mínima con test de regresión, abrir PR urgente, validar gates y publicar parche.
4. Propagar el fix a `main` mediante backport/forward-port si partió de una rama `release/`.

# Prohibiciones
- No asumir que `main` coincide con producción ni omitir postmortem ante excepciones de emergencia.

# Criterios de cierre
- Parche validado, etiquetado y propagado a `main`.

# Referencias locales
- `docs/engineering/git-flow.md`
- `SECURITY.md`
