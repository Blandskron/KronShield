# Reglas de Seguridad y Privacidad para Agentes

1. **Secretos y credenciales:** Nunca inspecciones `config/.env`, claves privadas ni dumps reales. En tests DLP/redacción, construye tokens sintéticos dinámicamente para evitar falsos positivos en `kronforge validate` y `gitleaks`.
2. **RLS obligatorio:** Toda tabla nueva en `pentest_agent` debe habilitar y forzar RLS (`ENABLE` + `FORCE ROW LEVEL SECURITY`) y pasar el gate `integration/test_pii_catalog.py::test_all_pentest_agent_tables_enforce_row_level_security`.
3. **Egreso a IA externa:** Todo envío a Groq o proveedor externo debe pasar por `application/redaction.py`, excluir `payload`, respetar `organization.external_ai_policy` (`enabled=false` por defecto) y marcar la salida conforme a EU AI Act Art. 50.
4. **Inferencia local (`llama.cpp`):** Mantener la red `internal: true`, `read_only: true`, `cap_drop: [ALL]`, `--no-cache-prompt --log-disable`, verificación SHA-256 de pesos y aprobación humana obligatoria.
5. **Logs y auditoría:** Usar exclusivamente `core/logger.py` (JSON redactado) e `infra/audit_log.py` (`security_audit_event` append-only). Nunca registrar tokens, cookies, contraseñas ni PII en claro.
6. **Referencias:** [SECURITY.md](../../SECURITY.md) · [docs/compliance/GOVERNANCE_TRACKER.md](../compliance/GOVERNANCE_TRACKER.md) · [docs/compliance/INCIDENT_RESPONSE_SOP.md](../compliance/INCIDENT_RESPONSE_SOP.md).
