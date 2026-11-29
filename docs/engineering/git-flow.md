# Git Flow Operativo — KronShield (`BLK-ENG-001` v1.0)

Este documento materializa el estándar corporativo **BLANDSKRON `BLK-ENG-001` v1.0** (Git Flow + Anexo A) para el repositorio **KronShield** (`Blandskron/KronShield`).

## 1. Perfil seleccionado: Perfil A — Individual / educativo

- **Motivo:** Repositorio mantenido actualmente por un único mantenedor asistido por agentes de IA.
- **Reglas del Perfil A:**
  - `main` es la **única rama permanente** (no se usa `develop`, `qa` ni `staging` salvo excepción contractual documentada).
  - Todo cambio nace en una **rama temporal** desde `origin/main` actualizado y se integra a `main` mediante **Pull Request (PR)** propia con revisión del diff y **CI 100% verde**.
  - **Cero aprobaciones externas ficticias** cuando no existe otro mantenedor; una aprobación de IA **no equivale** a revisión humana independiente.
  - Cambios críticos (migraciones en producción, RLS/permisos, infraestructura crítica, publicación de releases) requieren **aprobación humana explícita** antes de aplicarse.

## 2. Arquitectura y nomenclatura de ramas

- **Rama permanente única:** `main` (siempre compilable y apta para entrega).
- **Prefijos permitidos (minúsculas ASCII, kebab-case, con ID de trabajo):**
  - `feature/<id>-<slug>` — Nueva capacidad funcional (ej. `feature/kf-c4-perf-ux`).
  - `fix/<id>-<slug>` / `hotfix/<id>-<slug>` — Corrección ordinaria o incidente urgente.
  - `docs/` · `refactor/` · `test/` · `chore/` — Documentación, estructura, pruebas y mantenimiento.
  - `ci/` · `perf/` · `security/` · `spike/` — Pipeline, rendimiento, seguridad e investigación acotada.
  - `release/<major>.<minor>` — Estabilización o soporte paralelo bajo aprobación.
- **Ciclo de vida objetivo:** inferior a 1 día laboral; revisar bloqueo a los 2 días; justificar si supera 5 días laborables.

## 3. Flujo diario rápido (sin perder tiempo en CI por cada micro-push)

```bash
git status --short
git switch main
git pull --ff-only origin main
git switch -c feature/<id>-<slug>

# Iterar localmente con validación rápida (flake8, pytest, vite build)
git add <archivos-explícitos>
git diff --cached
git commit -m "feat(scope): descripción concisa"
git push -u origin feature/<id>-<slug>   # NO dispara el CI completo todavía
```

- Al completar el lote, abrir **una sola PR hacia `main`** (usando `.github/pull_request_template.md`).
- El workflow [python-app.yml](../../.github/workflows/python-app.yml) aplica `concurrency` (cancela runs obsoletos en PR) y omite el job pesado `pilot` (Docker Compose E2E) en PRs `draft`, ejecutando los **8/8 gates completos** cuando la PR pasa a lista para revisión (`ready_for_review`) y al integrarse en `main`.
- Integrar mediante **Squash merge** y eliminar la rama remota y local inmediatamente (`gh pr merge --squash --delete-branch`, `git fetch --prune origin`).

## 4. Commits y Quality Gates (`G1`–`G5`)

- **Conventional Commits:** `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `build`, `ci`, `perf`, `style`, `revert`, `security`.
- **G1 (Trazabilidad):** PR vinculada a tarea/ciclo, nomenclatura válida, autor identificado.
- **G2 (Calidad funcional):** `flake8` ampliado, `pytest`, `contracts.export --check`, `npm run contract`, `npm run build`, `npm test`, `pytest integration` (PG17).
- **G3 (Seguridad y privacidad):** `bandit`, `pip-audit --strict`, CycloneDX SBOM, `npm audit`, `gitleaks`, `PRIV-001` / `PRIV-029` (100% RLS) y `kronforge validate` (`PASS`).
- **G4 (Revisión e integración):** diff revisado, checks en verde, Squash merge sin merge directo a `main` desde CLI.
- **G5 (Entrega y reversión):** SemVer 2.0.0 desde `main` con tag anotado (`git tag -a vX.Y.Z`), rollback mediante `git revert <SHA>` en PR dedicada (prohibido `reset --hard` o `force push` en `main`).

## 5. Higiene de ramas y agentes de IA

- Eliminar toda rama temporal al fusionar (máximo al siguiente día hábil). Nunca automatizar `git branch -D` en masa.
- Revisión semanal de ramas activas (7 días alerta, 14 días resolución con propietario).
- Las 12 capacidades ejecutables de `BLK-ENG-001` Anexo A residen en `.agents/skills/blandskron-git-*/SKILL.md` e inventario en [skills-manifest.json](skills-manifest.json).
