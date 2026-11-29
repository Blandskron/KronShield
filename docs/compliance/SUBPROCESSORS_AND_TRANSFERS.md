# Registro de Subencargados y Transferencias Internacionales (`PRIV-023`)

- **Versión:** `1.0.0` · **Fecha:** 29 de noviembre de 2026
- **Fundamento normativo:** GDPR Arts. 28, 44–49; Chile Ley 21.719 Arts. 27–28; ISO/IEC 27701:2025; ISO/IEC 27002:2022 A.5.19–A.5.22.

---

## 1. Registro vivo de proveedores y subencargados

| Proveedor | Función / Servicio | Jurisdicción | Datos transferidos | Control técnico implementado | Garantía contractual requerida (`ORG-001`) |
|---|---|---|---|---|---|
| **Groq Inc.** (`console.groq.com`) | Inferencia LLM externa opcional en CLI (`--with-ai`) | EE. UU. | Solo `type` y `detail` redactados por `application/redaction.py` (`payload` excluido) | Desactivado por defecto; requiere `--confirm-external-ai` o política `organization.external_ai_policy.enabled=true` + `groq` en `allowed_providers` (`403 provider_not_allowed`). | DPA (GDPR Art. 28), Cláusulas Contractuales Tipo (SCC) / garantías Ley 21.719 Art. 28, confirmación escrita de *Zero Data Retention (ZDR)* y no entrenamiento. |
| **Proveedor OIDC configurado** (Keycloak, Entra ID, Okta, Auth0, etc.) | Autenticación federada (solo modo `oidc`) | Variable según despliegue | `code`, `id_token` (`iss`, `sub`, `aud`), `access_token` (introspección) | HTTPS obligatorio, PKCE S256, RS256 >= 2048 bits, `scope=openid` mínimo (`adapters/api/oidc.py`). | DPA con el proveedor de identidad elegido por el operador. |
| **Inferencia local (`llama.cpp` / `Qwen2.5-1.5B-Instruct`)** | Asistencia opcional en análisis offline | **Local (sin transferencia)** | Proyecciones no restringidas (`internal`), excluyendo `restricted` y `SARIF` | Contenedor air-gapped (`internal: true`), `--no-cache-prompt --log-disable`, SHA-256 verificado, `read_only: true`, aprobación humana obligatoria. | No aplica transferencia internacional (ejecución 100% local). |
| **Infraestructura cloud / hosting / backups** (PostgreSQL, Redis, SeaweedFS) | Almacenamiento y respaldo (despliegues SaaS) | Variable según región seleccionada | Base `pentest_agent` y respaldos cifrados | TLS `sslmode=require/verify-full` en modo OIDC, Redis `--requirepass`, AES-256-GCM con rotación `key_id` para documentos/evidencias. | DPA, selección de región adecuada y acuerdo de cifrado/borrado de backups. |

## 2. Regla de gobernanza (*Privacy by Default*)

- Ninguna organización puede transferir datos a proveedores externos de IA mientras `organization.external_ai_policy.enabled` sea `false` (valor por defecto en migración `0022_provider_policy`).
- Toda alta de un nuevo subencargado requiere: (1) actualización previa de este registro, (2) verificación de DPA/SCC (`ORG-001`), y (3) validación de redacción DLP en pruebas automatizadas.
