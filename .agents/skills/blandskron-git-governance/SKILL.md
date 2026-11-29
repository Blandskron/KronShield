---
name: blandskron-git-governance
description: Determina perfil, reglas vigentes y bloqueos de Git Flow (BLK-ENG-001) al iniciar una tarea o cambiar políticas.
---

# Objetivo
Aplicar el marco normativo BLK-ENG-001 (Perfil A — Individual / educativo en KronShield) al inicio de toda tarea.

# Activadores
- Inicio de cualquier tarea de código, documentación, CI o gobernanza.
- Solicitud de cambio de políticas, perfiles o excepciones de ramas.

# Entradas y precondiciones
- Leer `docs/engineering/git-flow.md` y `AGENTS.md`.
- Verificar perfil activo (`A`), excepciones documentadas y permisos del entorno.

# Procedimiento
1. Confirmar `main` como única rama permanente y Perfil A vigente.
2. Evaluar si la tarea involucra cambios sensibles (migraciones en producción, RLS/permisos, infraestructura crítica, releases) que exijan aprobación humana explícita.
3. Emitir decisión de flujo (prefijo de rama, gates aplicables) o detenerse y documentar el bloqueo si hay conflicto con una regla superior.

# Prohibiciones
- No elegir un perfil inferior por conveniencia ni omitir gates obligatorios.
- No crear `develop`/`qa`/`staging` sin excepción contractual documentada.

# Criterios de cierre
- Perfil, prefijo de rama y gates confirmados; sin bloqueos sin resolver.

# Referencias locales
- `docs/engineering/git-flow.md`
- `AGENTS.md`
