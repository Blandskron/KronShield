# Procedimiento de Respuesta a Incidentes y Notificación de Brechas (`PRIV-027`)

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Fundamento normativo:** GDPR Arts. 33–34 (**72 horas**); Chile Ley 21.719 Art. 14 sexies (APDP y titulares); Chile Ley 21.663 Arts. 8–9 (**3 horas** alerta temprana al CSIRT Nacional / ANCI cuando aplique); ISO/IEC 27002:2022 A.5.24–A.5.28.

---

## 1. Plazos legales obligatorios

| Autoridad / Destinatario | Plazo máximo | Condición de disparo |
|---|---|---|
| **CSIRT Nacional / ANCI (Chile — Ley 21.663)** | **3 horas** (alerta temprana), **72 horas** (actualización), **15 días** (informe final) | Incidentes significativos de ciberseguridad si la entidad u organización afectada es servicio esencial u OIV. |
| **Autoridad de Control UE (GDPR Art. 33) / APDP Chile (Ley 21.719 Art. 14 sexies)** | **Sin dilación indebida / <= 72 horas** desde que se tiene constancia | Brecha de seguridad que afecte datos personales, salvo que sea improbable que entrañe riesgo para los titulares. |
| **Titulares afectados (GDPR Art. 34 / Ley 21.719 Art. 14 sexies)** | **Sin dilación indebida** | Cuando la brecha implique alto riesgo para los derechos y libertades (p. ej. exposición de credenciales, mandatos sin cifrar o datos sensibles). |

## 2. Runbook técnico de contención e investigación (< 30 minutos)

1. **Contener la organización afectada (Kill Switch):**
   - Invocar `PUT /api/v1/organizations/{org_id}/stop` con `{"enabled": true, "reason": "INC-<ID>"}` e `If-Match` vigente. Bloquea de inmediato nuevos planes y admisión de evidencias.
2. **Invalidar sesiones y tokens comprometidos:**
   - Invocar `POST /api/v1/auth/sessions/revoke-all` (como `platform_admin` sobre el `user_id` afectado) para eliminar todas las filas de `web_session` y `pilot_token`.
3. **Preservar evidencia bajo `legal_hold`:**
   - Marcar `legal_hold = true` en los proyectos afectados para evitar que `sweep_all_retention()` purgue evidencia durante la investigación forense.
4. **Exportar paquete forense íntegro con SHA-256:**
   ```bash
   docker compose run --rm --no-deps -T migrate python deploy/pilot.py export-incident-bundle <ORG_UUID> > incident-bundle.json
   ```
   - El paquete incluye la bitácora append-only `security_audit_event` (con `prev_hash` y `event_hash` verificables vía `infra.audit_log.verify_audit_chain()`), los eventos de `organization_stop_event` y `bundle_sha256`, excluyendo secretos y contraseñas.
5. **Rotar secretos/claves si hubo compromiso de infraestructura:**
   - Rotar clave activa en `DocumentCipher` (`key_id: v1 -> v2`), secretos de PostgreSQL/Redis y credenciales OIDC.

## 3. Contenido mínimo de la notificación a la autoridad

1. Naturaleza de la brecha, fecha/hora de detección y contención, y categorías/número aproximado de titulares y registros afectados.
2. Datos de contacto del DPO / Encargado de Prevención (`ORG-003`).
3. Consecuencias probables y medidas técnicas ya adoptadas (`kill_switch`, `revoke-all`, rotación de claves, SHA-256 del paquete forense).

## 4. Simulacro y mantenimiento (`ORG-005`)

- Ejecutar al menos **un simulacro tabletop anual** con datos sintéticos verificando detección → contención (`kill_switch` + `revoke-all`) → exportación `export-incident-bundle` → borrador de notificación en menos de **2 horas**.
