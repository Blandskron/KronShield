---
name: blandskron-git-pull-request
description: Abre, documenta e integra PRs hacia main con plantilla completa, Squash merge y gates verdes.
---

# Objetivo
Asegurar que toda integración a `main` sea trazable, revisable y cumpla los gates de Perfil A.

# Activadores
- Al abrir, actualizar, revisar o integrar una PR hacia `main`.

# Procedimiento
1. Completar la plantilla `.github/pull_request_template.md` (ID, alcance, exclusiones, evidencia real de pruebas, impacto de seguridad/datos/OpenAPI/RLS y plan de rollback).
2. Abrir PR (en `draft` si sigue en progreso para omitir `pilot`, o lista para revisión para ejecutar los 8/8 gates).
3. Verificar 100% de checks verdes en GitHub Actions y revisar el diff completo.
4. Integrar mediante Squash merge (`gh pr merge --squash --delete-branch`).

# Prohibiciones
- No hacer merge directo a `main` desde CLI.
- No simular aprobaciones humanas independientes con IA ni ignorar checks fallidos.

# Criterios de cierre
- PR fusionada por Squash merge con CI verde y enlace/SHA registrado.

# Referencias locales
- `.github/pull_request_template.md`
- `docs/engineering/git-flow.md`
