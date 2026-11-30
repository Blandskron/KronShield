# Política de Seguridad — KronShield

**KronShield** es una plataforma open source de ciberseguridad ética mantenida por **BLANDSKRON**. La seguridad de los usuarios, los datos y la integridad de las autorizaciones son requisitos prioritarios del proyecto.

## Versiones soportadas

| Versión | Estado de soporte de seguridad |
|---|---|
| `0.2.x` (`main`) | Soportada activamente |
| `< 0.2.0` | Sin soporte |

## Cómo reportar una vulnerabilidad

**No publiques vulnerabilidades de seguridad en issues públicos ni en pull requests abiertos.**

Utiliza el canal privado de divulgación coordinada de GitHub:

- **GitHub Security Advisories:** https://github.com/Blandskron/KronShield/security/advisories/new

Incluye en tu reporte:

1. Descripción clara de la vulnerabilidad y componente afectado (API, RLS, cifrado, CLI, frontend, inferencia local o Docker).
2. Pasos reproducibles mínimos utilizando **exclusivamente datos sintéticos** y entornos locales aislados.
3. Impacto estimado y, si aplica, sugerencia de mitigación.

## Plazos de respuesta objetivo

- **Acuse de recibo:** dentro de **48 horas hábiles**.
- **Evaluación inicial y severidad:** dentro de **5 días hábiles**.
- **Plan de remediación y divulgación coordinada:** acordado con el reportante según severidad crítica/alta/media.

## Límites de seguridad y uso responsable

- La ejecución activa contra objetivos remotos está **deshabilitada por diseño** en el piloto actual (`execution: disabled`).
- No ejecutes pruebas contra activos de terceros sin autorización legal previa verificable (ver [docs/compliance/INCIDENT_RESPONSE_SOP.md](docs/compliance/INCIDENT_RESPONSE_SOP.md) y [docs/compliance/GOVERNANCE_TRACKER.md](docs/compliance/GOVERNANCE_TRACKER.md)).
- Nunca subas archivos `.env`, claves de documentos (`document-key`), volcados de base de datos ni datos personales reales al repositorio.
