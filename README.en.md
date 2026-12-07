# KronShield — Intelligent Cybersecurity

[Español](README.md) · [English](README.en.md)

![KronShield](frontend/src/assets/kronshield-lockup.svg)

**Intelligent Security. Responsible by Design.**

Open Source · By BLANDSKRON

Offline-first open-source platform for ethical cybersecurity governance, authorization management, scope review, and evidence analysis across 9 defensive specialties (White, Red, Blue, Purple, Yellow, Orange, Green, Black, and Gold) with multi-tenant PostgreSQL 17 isolation (100% `FORCE ROW LEVEL SECURITY`), privacy compliance (ISO 29184 / TS 27560 / DSAR / deterministic DLP), and optional local inference (`llama.cpp`). **Active execution against remote targets is disabled by design (`execution: disabled`).**

## Quickstart (3 commands)

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```bash
git clone https://github.com/Blandskron/KronShield.git && cd KronShield
uv sync --locked --no-editable --no-dev
uv run --no-sync kronshield audit plan --url https://scope.example/api/ --environment lab
```

> External AI (`groq`) is strictly optional and never installed by default. To opt in: `uv sync --locked --extra ai-external`.

## High-Level Architecture

```mermaid
flowchart LR
  UI["React 19 + TS Web UI"] --> GW["Nginx Unprivileged Gateway"]
  CLI["CLI (kronshield / pentest-agent)"] --> API["FastAPI API (kronshield.adapters.api)"]
  GW --> API
  API --> APP["Application & Domain (Zero-PII, DLP, Scope, Chain of Custody)"]
  APP --> PG["PostgreSQL 17 (100% FORCE RLS)"]
  APP -. "opt-in local" .-> LLAMA["llama.cpp (internal network)"]
```

## Local Pilot (Docker Compose)

```bash
docker compose -f deploy/compose.yaml up --build -d --wait
docker compose -f deploy/compose.yaml exec -T api cat /run/pilot/bootstrap
```

Open [http://localhost:8080](http://localhost:8080/) and select **First access** to bootstrap the local platform administrator using the one-time code.

## Key Security & Privacy Controls

- **Execution invariant (`execution: disabled`):** Zero active scanning, DNS lookups, or remote exploitation.
- **Multi-tenant isolation:** 100% of tables in schema `pentest_agent` enforce `ENABLE` and `FORCE ROW LEVEL SECURITY` with explicit `pentest_agent_runtime` policies (migrations `0001`–`0030`).
- **Zero-PII Tactical Memory:** 4-gate fail-closed ingestion with deterministic DLP, Shannon entropy secret detection, anti-evasion, and indirect prompt injection (MITRE T1698) guards.
- **Supply Chain:** Digest-pinned container images, SHA-pinned GitHub Actions, CodeQL, Bandit, `pip-audit`, `npm audit`, `gitleaks`, CycloneDX SBOMs (Python + Frontend), Dependabot, and OpenSSF Scorecard.

## Documentation

- [Landing Page (GitHub Pages)](https://blandskron.github.io/KronShield/)
- [Development & Testing](docs/DEVELOPMENT.md)
- [Operations, Backup & Recovery](docs/OPERATIONS.md)
- [Release Readiness](docs/audit/RELEASE_READINESS.md)
- [Privacy Governance](docs/compliance/GOVERNANCE_TRACKER.md)
- [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Git Flow Standard](docs/engineering/git-flow.md)
