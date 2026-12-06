# 10 — Catálogo de Issues para Colaboradores Open Source

> **Aviso de gobernanza:** Este catálogo prepara los issues **en borrador documental**. **No publicar en GitHub Issues sin aprobación expresa del mantenedor.**  
> **Flujo de trabajo obligatorio (humanos y agentes):** `Por hacer → En progreso → Presentar → Terminado`.

---

## 1. Flujo Operativo y Compuerta de Revisión (`Presentar`)

```mermaid
flowchart LR
    TODO["Por hacer\n(Issue aprobado, contrato y límites definidos)"] --> WIP["En progreso\n(Rama temporal BLK-ENG-001, pruebas herméticas)"]
    WIP --> PRES["Presentar\n(PR Draft/Ready: Revisión Humana Obligatoria)"]
    PRES -->|Aceptar| DONE["Terminado\n(Squash merge a main + limpieza rama)"]
    PRES -->|Solicitar cambios / Rechazar| WIP
```

### Rúbrica de la etapa `Presentar` (Checklist para aceptar o rechazar)
Antes de mover una tarea de **`Presentar`** a **`Terminado`**, el revisor humano verifica:
1. **Alcance y no-duplicación:** Solo toca los archivos autorizados por el issue; no duplica funciones existentes ni altera `execution: disabled`.
2. **Seguridad y privacidad:** Cero secretos reales ni literales detectables (`gitleaks`), cero PII en logs/pruebas (solo datos sintéticos dinámicos), `extra="forbid"` en modelos Pydantic.
3. **Contrato y BD (si aplica):** `contracts.export --check`, `oasdiff` sin breaking changes, `FORCE RLS` + `schema-pii-catalog.yaml` al día.
4. **Quality Gates verdes:** `G1`–`G5`, `flake8`, `pytest` (Ubuntu + Windows), `bandit`, `pip-audit` y `npm test` (si toca UI).
5. **Decisión explícita:** El mantenedor registra `Aprobado` (Squash merge) o `Rechazado / Cambios requeridos` con observaciones verificables.

---

## 2. Tres Líneas de Contribución Independientes (Listas para Paralelizar)

### Línea OSS #1 — Edge Cases y Cobertura de Pruebas de Seguridad
- **Propósito:** Fortalecer la cobertura adversaria de autorización, canonicalización, presupuesto, DLP y contrato OpenAPI sin modificar código de infraestructura ni BD.
- **Límites de archivos:** `backend/tests/test_security_properties.py`, `backend/tests/test_openapi_fuzz.py`, `backend/tests/test_redaction.py`, `backend/tests/test_budget.py`, `pyproject.toml` (solo grupo `dev`).
- **Contratos que consume (solo lectura):** `backend/application/policy.py`, `backend/application/scope_review.py`, `backend/domain/targets.py`, `backend/domain/authorization.py`, `backend/domain/budget.py`, `backend/application/redaction.py`, `contracts/openapi-v1.json`.
- **Estado de inicio:** **Inmediato** (no bloqueado por migraciones ni ADRs de BD).

### Línea OSS #2 — Tactical Memory Zero-PII sobre Eventos Redactados mediante DLP
- **Propósito:** Construir el motor puro de 4 compuertas Zero-PII, esquemas de patrones tácticos (`false_positive_signature`, `friction_403_429`, `static_surface`, `tech_fingerprint`), validador fail-closed de residuales/entropía y guarda anti-evasión.
- **Límites de archivos:** `backend/application/tactical_memory.py`, `backend/tests/test_tactical_memory.py`.
- **Contratos que consume:** `backend/application/redaction.py` (`redact_text`), `backend/application/team_capabilities.py` (`build_orange_learning_card`). **No** crea migraciones Alembic ni tablas (la persistencia `0028` pertenece al Carril A tras aprobación).
- **Estado de inicio:** **Inmediato para el núcleo puro** (una vez aprobada la interfaz de `ADR-EVO-001`; idealmente tras `EVO-C1-03`).

### Línea OSS #3 — Generación Offline de Artefactos Defensivos GREEN
- **Propósito:** Implementar los sintetizadores deterministas (`defensive-artifacts-v1`) y validadores sintácticos/semánticos offline para reglas Sigma (Spec 2.0), WAF SecLang (anti-ReDoS), Nginx (`crossplane`) y hardening mapeado a MITRE D3FEND 1.6.0.
- **Límites de archivos:** `backend/application/green_synthesizer.py`, `backend/application/green_validators.py`, `backend/tests/test_green_synthesizer.py`, `backend/tests/test_green_validators.py`.
- **Contratos que consume:** `CapturePair` (`backend/application/team_capabilities.py`), `SarifProjection` (`backend/application/sarif.py`), `EventBatch` (`backend/application/evidence.py`). **Prohibido** añadir despliegue automático o conexiones de red.
- **Estado de inicio:** **Inmediato** (100% puro y offline; independiente de migraciones).

---

## 3. Catálogo de Issues Preparados (Borrador)

| ID Issue | Línea / Ciclo | Título propuesto | Etiquetas | Inicio | Criterios de aceptación resumidos |
|---|---|---|---|---|---|
| **OSS-01** | Docs / C0 | Sincronizar rutas `backend/` y `deploy/` en `CONTRIBUTING.md`, `DEVELOPMENT.md`, `OPERATIONS.md` y `README.md` | `good first issue`, `documentation` | **Inmediato** | Comandos verificados contra `.github/workflows/python-app.yml`; prefijo `feature/` conforme a `BLK-ENG-001`. |
| **OSS-02** | Línea #1 / C1 | Añadir pruebas `Hypothesis` de canonicalización de hosts, IDNA, IPv4-mapped IPv6 y zone IDs | `good first issue`, `testing`, `security` | **Inmediato** | 100% hermético (`derandomize=True`); cubre `::ffff:127.0.0.1`, `fe80::1%eth0`, homóglifos y double-encoding. |
| **OSS-03** | Línea #1 / C1 | Pruebas de propiedades para `evaluate_scope` (exclusiones multinivel `DENY > ALLOW`, conflictos y expiración en borde) | `help wanted`, `testing`, `security` | **Inmediato** | Invariante fail-closed demostrado en 100+ ejemplos generados; cubre `third_party`/`shared`. |
| **OSS-04** | Línea #1 / C1 | Ampliar `application/redaction.py` (IPv6 privadas, URIs DB/colas, PEM, secretos JSON) y preservar `exc_info` redactado en `logger.py` | `help wanted`, `security`, `enhancement` | **Inmediato** | 0 falsos positivos en `gitleaks`; <5 ms por 64 KiB (anti-ReDoS); `logger.exception()` redactado. |
| **OSS-05** | Línea #1 / C1 | Fuzzing offline de contrato OpenAPI v1 con `Schemathesis` contra ASGI en memoria | `help wanted`, `testing`, `security` | **Inmediato** | Cero respuestas `500` inesperadas; valida `extra="forbid"` y `application/problem+json` sin red. |
| **OSS-06** | Línea #1 / C1 | Pruebas de concurrencia y condiciones de carrera en `ExecutionBudget` y tamper de `DocumentCipher` | `help wanted`, `testing`, `security` | **Inmediato** | Hilos concurrentes nunca exceden `max_concurrent`/`max_operations`/`max_bytes`; tamper AAD/nonce falla cerrado. |
| **OSS-07** | Línea #2 / C5 | Implementar esquemas cerrados y verificador Zero-PII post-DLP (`fail-closed` + detector de entropía) para Tactical Memory | `help wanted`, `security`, `architecture`, `enhancement` | **Tras aprobar ADR-EVO-001** | Rechaza PII residual sintética, IPv4/6 no anonimizadas y alta entropía; 0 dependencia de BD. |
| **OSS-08** | Línea #2 / C5 | Implementar guarda anti-evasión y suite de pruebas de Prompt Injection indirecta (`MITRE T1698`) para Tactical Memory | `help wanted`, `security`, `testing`, `research` | **Tras OSS-07** | Patrones `403`/`429` jamás generan instrucciones de bypass; texto malicioso no rompe JSON Schema ni citas. |
| **OSS-09** | Línea #3 / C6 | Validador sintáctico y semántico offline de reglas Sigma (Sigma Spec 2.0) contra `EventBatch` sintético | `good first issue`, `help wanted`, `security`, `enhancement` | **Inmediato** | Valida `logsource`/`detection`/`condition` sin `pySigma` obligatorio; evalúa verdaderos/falsos positivos sintéticos. |
| **OSS-10** | Línea #3 / C6 | Parser y validador SecLang (WAF OWASP CRS) con detector anti-ReDoS y prueba contra `CapturePair` sintético | `help wanted`, `security`, `enhancement` | **Inmediato** | Exige IDs `900000–999999`, detecta regex catastróficos, verifica bloqueo de ataque y paso de baseline. |
| **OSS-11** | Línea #3 / C6 | Validador AST de configuraciones defensivas Nginx usando `crossplane` (Apache-2.0) y lint de seguridad | `good first issue`, `help wanted`, `security`, `enhancement` | **Inmediato** | Rechaza `autoindex on`, TLS < 1.2, `server_tokens on`, `add_header` sin `always` y CSP permisiva. |
| **OSS-12** | Línea #3 / C6 | Sintetizador determinista `defensive-artifacts-v1` con mapeo MITRE D3FEND 1.6.0 y estado `draft` obligatorio | `help wanted`, `architecture`, `enhancement` | **Tras OSS-09/10/11** | Genera artefactos con procedencia, limitaciones, confianza y reporte de validación sintética; nunca auto-despliega. |
| **OSS-13** | Custodia / C3 | Librería pura de manifiestos canónicos JCS (RFC 8785) + firmas Ed25519 y CLI `evidence verify-manifest` | `help wanted`, `security`, `enhancement` | **Tras aprobar ADR-EVO-005** | Verificación 100% offline con clave pública; 1 byte alterado falla deterministamente. |
| **OSS-14** | Observabilidad / C4 | `RedactingSpanProcessor` para OpenTelemetry local opt-in con lista blanca estricta (sin CoT ni prompts) | `help wanted`, `architecture`, `security` | **Tras aprobar ADR-EVO-003** | Pruebas negativas confirman 0 atributos de prompt/secreto/CoT en spans exportados. |
| **OSS-15** | Investigación / C5 | Estudio comparativo de embeddings locales air-gapped + `pgvector` vs. FTS para Fase 2 (insumo para nuevo DPIA) | `research`, `architecture`, `documentation` | **Inmediato** | Informe técnico con riesgos `LLM08:2025`, consumo RAM/CPU en `llama.cpp` y análisis de privacidad. |
