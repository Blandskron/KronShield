# Registro de Seguimiento de Gobernanza Legal y Organizacional (`PRIV-002`)

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Propósito:** Rastrear las obligaciones legales, contractuales y organizacionales (`ORG-001` a `ORG-007`) que **no pueden resolverse únicamente mediante código** y son condición bloqueante del Quality Gate `QG-9` antes de operar KronShield en producción con datos personales reales.

---

## 1. Tablero de seguimiento de obligaciones (`ORG-001` a `ORG-007`)

| ID | Obligación | Fundamento legal | Responsable (R/A) | Evidencia requerida para cierre | Estado actual | Fecha objetivo |
|---|---|---|---|---|---|---|
| **ORG-001** | Firma de DPA y garantías de transferencia internacional (SCC / ZDR / no entrenamiento) con Groq Inc. (si se habilita), proveedor OIDC y proveedor de infraestructura/backups. | GDPR Arts. 28, 44–46; Ley 21.719 Arts. 27–28 | Legal (R) / Dirección (A) | Contratos DPA/SCC firmados y archivados; confirmación escrita de ZDR para LLM externo. | `Pendiente` | Previo a producción (máx. oct 2027 Chile) |
| **ORG-002** | Redacción y validación jurídica del Aviso de Privacidad (por capas, ISO 29184) y Términos de Uso B2B (+18). | GDPR Arts. 12–14; Ley 21.719 Art. 14 ter | Legal (R) / DPO (A) | Texto legal aprobado y cargado como versión `v1` en `privacy_notice_version`. | `Pendiente` | Previo a Ciclo 3 / Go-Live |
| **ORG-003** | Designación formal de DPO (GDPR) y/o Encargado de Prevención de Infracciones (Ley 21.719 Art. 49) + canal oficial de atención a titulares. | GDPR Arts. 37–39; Ley 21.719 Art. 49 | Dirección (A) / Legal (R) | Acta de designación, correo/canal publicado en Aviso de Privacidad. | `Pendiente` | Previo a producción |
| **ORG-004** | Aprobación del Registro de Actividades de Tratamiento (ROPA/RAT) y de la Evaluación de Impacto en Privacidad (EIPD/DPIA ISO 29134). | GDPR Arts. 30, 35; Ley 21.719 Art. 15 ter | DPO (R) / CISO (C) / Dirección (A) | ROPA firmado y `DPIA_ISO29134.md` aprobado con riesgos residuales aceptados. | `Pendiente` | Previo a Ciclo 7 / Go-Live |
| **ORG-005** | Aprobación y simulacro del Procedimiento de Notificación de Brechas (3 h alerta temprana CSIRT/ANCI Ley 21.663; 72 h GDPR/APDP). | GDPR Arts. 33–34; Ley 21.719 Art. 14 sexies; Ley 21.663 Arts. 8–9 | CISO (R) / Legal (C) / Dirección (A) | `INCIDENT_RESPONSE_SOP.md` aprobado + acta de simulacro tabletop anual. | `Pendiente` | Previo a Ciclo 7 / Go-Live |
| **ORG-006** | Protocolo de validación jurídica de mandatos de autorización de pentesting antes de habilitar fases activas (R1–R3). | Chile Ley 21.459; Convenio de Budapest; CFAA | Legal (R) / Aprobador (C) | Checklist de verificación de poderes y titularidad incorporado al flujo de aprobación. | `Pendiente` | Bloqueante antes de habilitar R1–R3 |
| **ORG-007** | Programa de alfabetización en IA y capacitación en privacidad para operadores, aprobadores y desarrolladores. | EU AI Act Art. 4 (vigente desde feb 2025); ISO 27001 A.6.3 | Seguridad / RR. HH. (R) | Registro de asistencia y material de capacitación vigente. | `Pendiente` | Continuo / Previo a producción |

---

## 2. Plantilla base de Registro de Actividades de Tratamiento (ROPA / RAT — GDPR Art. 30)

| Actividad | Rol (Controller / Processor) | Finalidad | Base legal | Categorías de titulares | Categorías de datos | Destinatarios / Transferencias | Plazo de retención |
|---|---|---|---|---|---|---|---|
| Gestión de cuentas, autenticación y RBAC | Controller (SaaS) / Operador (Self-hosted) | Autenticación segura, control de acceso y segregación de funciones | Ejecución de contrato / Interés legítimo | Usuarios de plataforma | `identity`, `pilot_account`, `web_session`, `pilot_token`, membresías | Proveedor OIDC (si aplica) | Vigencia de cuenta; sesiones expiradas purgadas en <= 24 h |
| Custodia de mandatos de autorización | Processor (SaaS) / Controller (Self-hosted) | Acreditar autorización legal previa para auditorías (Ley 21.459) | Obligación legal / Contrato | Firmantes de mandatos, operadores, aprobadores | `authorization`, `authorization_document` (PDF cifrado AES-256-GCM), `authorization_decision` | Ninguno | Plazo de prescripción legal / `organization.retention_days` |
| Análisis offline y gobernanza de evidencias | Processor / Controller | Revisión de alcance, triaje Blue/Purple/Yellow e inferencia local opt-in | Contrato | Mínimo (datos técnicos minimizados; actores de revisión) | `evidence_projection` (cifrada), `offline_analysis`, `analysis_publication` | Ninguno (`llama.cpp` air-gapped) | 7 días (`restricted`) / 30 días (`internal`) o fin de permiso |
| Resumen opcional de reportes CLI vía IA externa | Controller (usuario/org que invoca `--with-ai`) | Redacción asistida de resumen ejecutivo sobre hallazgos redactados | Consentimiento explícito / Contrato con DPA | Mínimo tras redacción DLP obligatoria | Solo `type` y `detail` redactados (`payload` excluido) | **Groq Inc. (EE. UU.)** — requiere DPA/SCC/ZDR (`ORG-001`) | Sin retención en proveedor (ZDR requerido); reporte local bajo control del operador |

---

## 3. Checklist contractual de DPA / Transferencia Internacional (`ORG-001`)

Antes de autorizar en producción cualquier proveedor externo (p. ej. Groq Inc., IdP OIDC o hosting cloud):

- [ ] Contrato de Encargo de Tratamiento (DPA) firmado que incluya instrucciones documentadas y deber de confidencialidad (GDPR Art. 28).
- [ ] Cláusula explícita de **no entrenamiento de modelos** con datos del cliente y **Zero Data Retention (ZDR)** para proveedores LLM.
- [ ] Mecanismo válido de transferencia internacional (decisión de adecuación, Cláusulas Contractuales Tipo UE / garantías equivalentes bajo Ley 21.719 Arts. 27–28).
- [ ] Compromiso contractual de notificación de brechas al Responsable en <= 24–48 horas (para permitir cumplir plazos de 3 h ANCI / 72 h GDPR-APDP).
- [ ] Lista de subencargados del proveedor revisada y mecanismo de objeción documentado.

---

## 4. Matriz RACI de Privacidad y Cumplimiento

`R` = Responsable de ejecución · `A` = Aprobador final (*Accountable*) · `C` = Consultado · `I` = Informado

| Proceso | Dirección | Legal / DPO | Seguridad / CISO | Ingeniería |
|---|:---:|:---:|:---:|:---:|
| Mantenimiento del catálogo PII (`schema-pii-catalog.yaml`) | I | C | C | **R / A** |
| Revisión y firma de DPA / SCC / Aviso de Privacidad | **A** | **R** | C | I |
| Implementación de controles técnicos (`PRIV-001`–`PRIV-031`) | I | C | **A** | **R** |
| Atención técnica y legal de solicitudes DSAR | I | **A** | C | **R** |
| Gestión y notificación de brechas de seguridad/privacidad | **A** | **R** (autoridad) | **R** (contención) | **R** (forense) |
| Aprobación de EIPD/DPIA antes de nuevas capacidades IA o R1–R3 | **A** | **R** | **R** | C |
