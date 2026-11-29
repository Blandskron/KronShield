## Descripción del cambio

<!-- Resume el objetivo técnico y el alcance del Pull Request -->

## Checklist de Privacidad, Seguridad y Cumplimiento (Quality Gate)

- [ ] **Catálogo PII (`PRIV-001`):** Si se añadieron o modificaron tablas/columnas, se actualizó `docs/compliance/schema-pii-catalog.yaml` y `SCHEMA_REVISION`.
- [ ] **Aislamiento RLS (`PRIV-029`):** Toda tabla nueva en `pentest_agent` tiene `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY` y políticas explícitas para `pentest_agent_runtime`.
- [ ] **Minimización y DLP (`PRIV-003`):** Ningún dato personal o secreto se registra en logs sin redacción ni se envía a proveedores externos sin consentimiento y DLP.
- [ ] **IA y Transparencia (`PRIV-005` / `GAP-024`):** Si el cambio introduce o modifica flujos de IA, RAG, embeddings o MCP, cuenta con EIPD/DPIA actualizada (`docs/compliance/DPIA_ISO29134.md`) y etiquetado EU AI Act Art. 50.
- [ ] **Contrato OpenAPI v1:** Si cambió la API, se regeneraron `contracts/openapi-v1.json` y `frontend/src/api.generated.ts` sin breaking changes.
- [ ] **Pruebas con datos sintéticos:** Todas las pruebas usan exclusivamente datos sintéticos (sin PII real ni secretos).
