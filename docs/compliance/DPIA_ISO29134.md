# Evaluación de Impacto en la Protección de Datos (EIPD / DPIA — ISO/IEC 29134:2023) (`PRIV-026`)

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Fundamento normativo:** GDPR Art. 35; Chile Ley 21.719 Art. 15 ter; ISO/IEC 29134:2023; EU AI Act Arts. 4, 50.
- **Estado de aprobación:** Borrador técnico completo listo para revisión y firma del DPO / Dirección (`ORG-004`).

---

## 1. Descripción sistemática de los tratamientos evaluados

KronShield gestiona autorizaciones de auditoría de seguridad, inventarios de activos, análisis offline de evidencias (White/Blue/Purple/Yellow Team) y generación de informes verificables.

- **Tratamientos cubiertos:** (a) gestión de identidades y RBAC/RLS multi-tenant; (b) custodia cifrada de mandatos PDF de autorización; (c) análisis offline sobre proyecciones minimizadas; (d) asistencia opcional por IA local (`llama.cpp`) y resumen opcional en CLI vía Groq (EE. UU.).
- **Tratamientos excluidos (requieren nueva EIPD obligatoria antes de habilitarse):** ejecución activa contra objetivos remotos (perfiles R1–R3), bases vectoriales/RAG/embeddings y servidores MCP (`GAP-024`).

## 2. Evaluación de necesidad y proporcionalidad

| Principio | Evaluación y controles técnicos verificados |
|---|---|
| **Finalidad explícita** | Cada permiso de evidencia fija propósito (`offline-review` / `local-inference`), ventana temporal y activos permitidos (`application/evidence.py`). |
| **Minimización** | OIDC solicita solo `scope=openid`; los esquemas Pydantic usan `extra="forbid"`; SARIF descarta `message.text`; el egreso a Groq elimina `payload` y aplica `application/redaction.py`. |
| **Limitación de conservación** | Evidencias limitadas a 7 días (`restricted`) o 30 días (`internal`); `sweep_all_retention()` purga evidencias vencidas, sesiones/tokens expirados (> 24 h) y aplica `organization.retention_days` respetando `legal_hold`. |
| **Derechos de los titulares** | Flujos DSAR implementados: exportación JSON portátil (`/privacy/me/export`), rectificación/restricción (`PATCH /privacy/me`), registro de solicitudes (plazo 30 días) y supresión por seudonimización irreversible + tombstones (`/privacy/me/erasure`). |

## 3. Evaluación de riesgos a derechos y libertades y controles mitigadores

| Riesgo para titulares | Prob. / Imp. inicial | Controles técnicos y organizacionales aplicados | Riesgo residual |
|---|---|---|---|
| Fuga de PII o credenciales en prompts hacia LLM externo (Groq) | Alta / Crítico | Bloqueo por defecto (`--confirm-external-ai` + `external_ai_policy`), redacción DLP determinista (`PRIV-003`), exclusión de `payload` y auditoría de egreso. Requiere DPA/ZDR (`ORG-001`). | **Bajo** (tras cierre `ORG-001`) |
| Acceso cruzado entre organizaciones/tenants | Media / Crítico | PostgreSQL `ENABLE/FORCE ROW LEVEL SECURITY` en 100% de tablas de negocio, rol `pentest_agent_runtime` no privilegiado y gate automatizado en CI (`PRIV-029`). | **Bajo** |
| Pérdida de confidencialidad de mandatos PDF (datos de firmantes) | Media / Alto | Cifrado `AES-256-GCM` con AAD por tenant/documento, rotación de claves `key_id` (`PRIV-007`), acceso restringido a `uploader` y `approver`. | **Bajo** |
| Resurrección de datos suprimidos tras restauración de backup | Media / Alto | Exportación y re-aplicación obligatoria de `withdrawals.csv` + `dsar_tombstones.csv` antes de reanudar tráfico (`PRIV-020`). | **Bajo** |
| Decisiones automatizadas opacas o sin supervisión humana | Media / Alto | Aprobación humana obligatoria en análisis offline (`0014_analysis_publication.py`) y marcado visible + `<meta name="ai-generated">` conforme a EU AI Act Art. 50 (`PRIV-005`). | **Bajo** |

## 4. Criterios de re-evaluación obligatoria

Esta EIPD DEBE actualizarse y re-aprobarse antes de: (1) habilitar ejecución activa R1–R3, (2) incorporar RAG/embeddings/MCP, (3) añadir nuevos proveedores de IA externos o (4) cambiar la base legal o categoría de datos personales tratados.

## 5. Aprobación (`ORG-004`)

- **Revisor de Seguridad / CISO:** ______________________ · Fecha: __________
- **DPO / Encargado de Prevención (Ley 21.719):** ______________________ · Fecha: __________
- **Responsable del Tratamiento / Dirección:** ______________________ · Fecha: __________
