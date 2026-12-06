# KronShield — Paquete de Investigación, Arquitectura y Roadmap de Evolución (Ciclo 0)

> **Fecha:** 2026-12-06 · **Base auditada:** `main` (`1f307b3`) · **Estado:** Pendiente de aprobación humana  
> **Restricción cumplida:** Cero modificaciones en código productivo, contratos API, esquemas de base de datos o infraestructura. No se han publicado issues, PRs ni releases.

Este directorio adapta a la estructura documental vigente (`docs/`) los **11 entregables** solicitados para diseñar, auditar y planificar la siguiente etapa evolutiva de **KronShield** preservando `execution: disabled`, Local-First / Offline-First, PostgreSQL 17 con `FORCE RLS` y gobernanza `BLK-ENG-001`.

---

## Índice de Entregables

| # | Entregable | Ubicación | Contenido principal |
|---|---|---|---|
| 1 | **Informe de investigación técnica** | [`01-technical-research.md`](./01-technical-research.md) | Tactical Memory Zero-PII, War Room SSE/OTel, HITL/Fail-Closed/Budget, Chain of Custody, GREEN Team, Security Hardening y fuentes normativas primarias. |
| 2 | **Auditoría del estado actual y análisis de brechas** | [`02-current-state-audit-and-gaps.md`](./02-current-state-audit-and-gaps.md) | Inventario verificado con archivos/líneas reales, hallazgos `H-01` (CRÍTICO) a `H-06` y matriz implementado vs. parcial vs. faltante. |
| 3 | **Arquitectura objetivo y diagramas** | [`03-target-architecture.md`](./03-target-architecture.md) | 5 diagramas Mermaid transversales y tabla de reutilización para las 9 especialidades sin microservicios adicionales. |
| 4 | **Matriz comparativa de tecnologías** | [`04-technology-comparison-matrix.md`](./04-technology-comparison-matrix.md) | Evaluación offline/MIT/coste/riesgo para memoria, streaming/observabilidad, criptografía/TSA, validadores GREEN y testing. |
| 5 | **Matriz de riesgos y amenazas** | [`05-risk-and-threat-matrix.md`](./05-risk-and-threat-matrix.md) | 18 riesgos (`R-01`–`R-18`) combinando STRIDE, OWASP LLM Top 10 2025, MITRE ATT&CK v20 (`T1698`/`T1699`) y privacidad. |
| 6 | **Matriz de trazabilidad normativa** | [`06-regulatory-traceability-matrix.md`](./06-regulatory-traceability-matrix.md) | Mapeo verificable a NIST CSF 2.0, AI RMF/600-1, SP 800-86, ISO 27001/27037/29184/42001/TS 27560, ASVS 5.0, SSDF, ATT&CK v20, D3FEND 1.6.0, GDPR, Ley 21.719/21.855 y WCAG 2.2 AA. |
| 7 | **ADR de decisiones arquitectónicas** | [`../adr/EVOLUTION_ADRS.md`](../adr/EVOLUTION_ADRS.md) | 10 ADRs propuestos (`ADR-EVO-001`–`010`) extendiendo `D1`–`D9` y `ADR-PRIV-001`–`006`. |
| 8 | **Roadmap detallado por ciclos y tareas** | [`07-roadmap-cycles-0-to-4.md`](./07-roadmap-cycles-0-to-4.md) · [`08-roadmap-cycles-5-to-8.md`](./08-roadmap-cycles-5-to-8.md) | Ciclos 0–8 descompuestos en 15 tareas atómicas listas para PR, cada una con los 20 campos obligatorios completos. |
| 9 | **Mapa de dependencias y paralelización** | [`09-dependency-and-parallelization-map.md`](./09-dependency-and-parallelization-map.md) | Grafo de camino crítico (`0024`–`0030`), olas paralelas, tareas de inicio inmediato vs. aprobación previa y reglas de contención. |
| 10 | **Catálogo de issues Open Source** | [`10-open-source-issues-catalog.md`](./10-open-source-issues-catalog.md) | 15 issues etiquetados (`OSS-01`–`OSS-15`), las 3 líneas independientes y flujo `Por hacer → En progreso → Presentar → Terminado`. |
| 11 | **Estrategia de pruebas y Quality Gates** | [`11-testing-and-quality-gates.md`](./11-testing-and-quality-gates.md) | Pirámide hermética (`pytest`, `Hypothesis`, `Schemathesis`, PG17 RLS, Playwright/axe), matriz de 11 vectores adversarios y `QG-KF-01`–`QG-KF-14`. |

---

## Próximos Pasos para Aprobación

1. Revisar los hallazgos críticos (`H-01` lockout Pilot, `H-02` `legal_hold` en purga, `H-03` `scope_review._scope_rule`) en [`02-current-state-audit-and-gaps.md`](./02-current-state-audit-and-gaps.md).
2. Aprobar o ajustar los 10 ADRs propuestos en [`../adr/EVOLUTION_ADRS.md`](../adr/EVOLUTION_ADRS.md).
3. Autorizar el inicio del **Ciclo 1** y la publicación selectiva de los issues de inicio inmediato del [`10-open-source-issues-catalog.md`](./10-open-source-issues-catalog.md).
