---
name: blandskron-git-release
description: Prepara versiones reproducibles SemVer 2.0.0 desde main con tag anotado y autorización explícita.
---

# Objetivo
Publicar releases trazables, reproducibles e inmutables exclusivamente desde un SHA validado de `main`.

# Activadores
- Solicitud explícita del mantenedor para preparar o publicar una versión.

# Procedimiento
1. Verificar `main` actualizado (`git pull --ff-only origin main`) y CI 8/8 en verde sobre el SHA objetivo.
2. Actualizar `CHANGELOG.md` y versión vía PR si corresponde.
3. Solicitar aprobación humana explícita antes de etiquetar o publicar.
4. Crear tag anotado SemVer (`git tag -a vX.Y.Z -m "Release vX.Y.Z" <SHA>`) y registrar SHA, digest y notas.

# Prohibiciones
- Nunca publicar desde una rama de trabajo ni modificar un tag ya publicado.
- Nunca publicar sin autorización humana explícita.

# Criterios de cierre
- Tag anotado en `main`, artefactos/notas verificados y changelog sincronizado.

# Referencias locales
- `CHANGELOG.md`
- `docs/engineering/git-flow.md`
