# Informe de Adopción — Estándar Git Flow (`BLK-ENG-001` v1.0 + Anexo A)

- **Repositorio:** `Blandskron/KronShield`
- **Fecha:** `2026-11-29`
- **Perfil adoptado:** **Perfil A · Individual / educativo** (`main` protegida + ramas temporales + PR propia + Squash merge + CI verde; sin `develop`).
- **Versión del estándar:** `BLK-ENG-001 v1.0 + Anexo A` (`12/12` skills materializadas).

## 1. Artefactos instalados y verificados

| Artefacto | Ruta | Estado |
|---|---|---|
| Política operativa local | [docs/engineering/git-flow.md](git-flow.md) | Conforme |
| Manifiesto SHA-256 de skills | [docs/engineering/skills-manifest.json](skills-manifest.json) | Conforme (`12/12` skills) |
| Skills ejecutables | `.agents/skills/blandskron-git-*/SKILL.md` | Conforme (frontmatter YAML + paridad de nombres validados) |
| Plantilla de Pull Request | [.github/pull_request_template.md](../../.github/pull_request_template.md) | Conforme |
| Pipeline CI con `concurrency` y filtro `draft` | [.github/workflows/python-app.yml](../../.github/workflows/python-app.yml) | Conforme |
| Enrutamiento persistente en agente | [AGENTS.md](../../AGENTS.md) | Conforme |

## 2. Brechas remotas y controles compensatorios

| Control remoto (`BLK-ENG-001` p. 12) | Estado | Control compensatorio / acción |
|---|---|---|
| Branch protection / Rulesets en GitHub (`main`: exigir PR, checks obligatorios, bloquear force-push y borrado, borrado automático de ramas tras merge) | **No modificado automáticamente** (requiere acción del propietario en Settings → Rules/Branches de GitHub) | Operar estrictamente vía PR (`gh pr create` + `gh pr merge --squash --delete-branch`) y activar `Automatically delete head branches` + Ruleset de `main` desde GitHub Settings. |
| Descubrimiento nativo de `.agents/skills/` en sesión nueva | **Parcial** (depende del cliente de agente) | Enrutamiento explícito añadido en `AGENTS.md` conforme al Anexo A (p. 15 y p. 18). |
