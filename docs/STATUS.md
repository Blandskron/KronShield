# Estado de KronShield

Revisión del 29 de noviembre de 2026. Incluye la auditoría y evolución integral de privacidad y cumplimiento normativo (Ciclos 0–9, migraciones hasta `0023_security_audit_log`) y las capacidades offline deterministas de Fase D (`application/team_capabilities.py`). Los números del roadmap identifican hitos funcionales. La versión del paquete Python en `pyproject.toml` es `0.2.0`.

El recorrido actual permite iniciar sesión en el piloto, configurar una organización y un proyecto, registrar activos y evaluaciones, gestionar autorizaciones con aprobación separada y simular el alcance. La web y la CLI consultan el mismo plan guardado. El informe HTML refleja la instantánea histórica de la revisión. La ejecución activa está deshabilitada.

| Área | Disponible |
|---|---|
| CLI local | Vista previa de destinos, análisis de capturas HTTP guardadas, persistencia en JSON/SQLite, purga local (`audit purge-local`), comandos `privacy` e informes locales con puerta DLP/consentimiento para Groq (`--confirm-external-ai`). |
| Piloto | Docker Compose, gateway con CSP/logs redactados en loopback, PostgreSQL 17, Redis autenticado, login local con lockout progresivo y bootstrap de un solo uso, y cliente Typer. |
| API y web | OIDC con TLS PG exigido, membresías, inventario, mandatos PDF cifrados con rotación `key_id`, avisos ISO 29184, consentimientos ISO TS 27560, portal DSAR (exportación, rectificación, restricción, supresión por tombstone), política `external_ai_policy` y bitácora append-only `security_audit_event`. |
| Análisis offline | Selección de especialidad por proyecto, permisos de evidencia, revisión determinista de registros de alcance, inferencia local optativa, aprobación y descarga del informe marcado conforme a EU AI Act Art. 50. |
| Especialidades Fase D | Blue Team (eventos y triaje), Purple Team (matriz de cobertura), Yellow Team (SARIF + mapeo ASVS/SSDF `D07`), Red Team (`D01`–`D02`), Orange Team (`D08`), Green Team (`D09`), White Team (`D10`), Black Team (`D11`–`D12`) y Gold Team (`D13`) en dominio/aplicación offline. |
| Trazabilidad | SHA-256 del mandato, del plan y de la bitácora encadenada `security_audit_event`, revisiones inmutables, decisiones y eventos de la simulación. |
| Entrega | Contrato OpenAPI v1, tipos TypeScript generados, CI de Python, PostgreSQL (incluyendo gate 100% RLS y catálogo PII), seguridad (`bandit`, `pip-audit`, `npm audit`, `gitleaks`, SBOM), accesibilidad y paridad web/CLI. |
| Cumplimiento | Paquete completo en [docs/compliance/README.md](compliance/README.md) con 15/15 controles técnicos verificados ([VALIDATION_REPORT.md](compliance/VALIDATION_REPORT.md)) y seguimiento de 7 obligaciones legales/organizacionales ([GOVERNANCE_TRACKER.md](compliance/GOVERNANCE_TRACKER.md)). |

## Backlog verificado

| Tareas | Estado | Alcance |
|---|---|---|
| TASK-001–013 | Implementadas | Núcleo offline, empaquetado, PostgreSQL, aislamiento, autenticación e inventario con autorizaciones. |
| TASK-014 | Parcial | Evaluaciones, planes, idempotencia y evento con outbox de revisión. |
| TASK-015–020 | Implementadas en el piloto | Importación legada, contrato, web, altas, Compose y cliente CLI. El modo OIDC de CLI consume un access token emitido por el proveedor. |
| TASK-021–024 | Pendientes | Infraestructura y control operativo previstos en el roadmap. |
| TASK-025 | Parcial | Recorrido de simulación, descarga y exportación de informes HTML deterministas. |
| TASK-026–040 | Pendientes | Capacidades, custodia, integraciones y validación empresarial del roadmap. |
| TASK-041 | Parcial | Copia y ensayo de recuperación de PostgreSQL y de la clave de documentos en un piloto aislado. |
| TASK-042–043 | Pendientes | Integraciones de terceros y certificación del piloto multiempresa. |
| TASK-044 | Parcial | Guías operativas y de desarrollo del piloto actual. |
| TASK-045–046 | Pendientes | Validación de producción y entrega versionada. |

La prueba del piloto verifica que un plan creado por CLI abre en la web y conserva el hash y los bytes del informe después de reiniciar. Consulta las ejecuciones por commit en [GitHub Actions](https://github.com/Blandskron/KronShield/actions).

- [Inicio y comandos](../README.md)
- [Desarrollo y validación](DEVELOPMENT.md)
- [Operación y recuperación](OPERATIONS.md)
- [Backlog detallado](planning/TASK_BACKLOG.md)
