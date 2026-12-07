"""Privacy notice (ISO/IEC 29184:2020) and consent records (ISO/IEC TS 27560:2023) (PRIV-011)."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from os import urandom
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


ConsentPurpose = Literal["external-ai-summary", "local-inference-assistance"]
ConsentStatus = Literal["granted", "revoked"]
DSARKind = Literal["access", "rectification", "erasure", "restriction", "objection", "portability"]
DSARStatus = Literal["open", "completed", "rejected"]
ExternalAIProvider = Literal["groq"]
DSAR_LEGAL_WINDOW_DAYS = 30


def assert_external_provider_allowed(policy: dict | None, provider: str) -> None:
    """Enforce organization-level external AI allowlist (Privacy by Default: disabled) (PRIV-022)."""
    from kronshield.application.access import AccessError

    effective = policy or {"enabled": False, "allowed_providers": []}
    if not effective.get("enabled") or provider not in effective.get("allowed_providers", []):
        raise AccessError(403, "provider_not_allowed")


def pseudonymize_subject(user_id: UUID) -> str:
    """Generate an irreversible deleted subject tombstone (ADR-PRIV-002)."""
    digest = sha256(user_id.bytes + urandom(32)).hexdigest()
    return f"deleted:{digest}"

SUPPORTED_PURPOSES: dict[str, dict[str, str]] = {
    "external-ai-summary": {
        "title": "Resumen asistido por IA externa (Groq — EE. UU.)",
        "description": (
            "Envío opcional de hallazgos redactados (sin payload ni PII detectable) a Groq Inc. (EE. UU.) "
            "para redactar resúmenes ejecutivos. Desactivado por defecto."
        ),
        "transfer_jurisdiction": "US",
    },
    "local-inference-assistance": {
        "title": "Asistencia de análisis mediante inferencia local (llama.cpp)",
        "description": (
            "Procesamiento opcional de proyecciones de evidencia no restringidas en el contenedor local "
            "sin acceso a internet, sujeto siempre a revisión humana."
        ),
        "transfer_jurisdiction": "local-only",
    },
}

DEFAULT_PRIVACY_NOTICE_VERSION = "v1"
DEFAULT_PRIVACY_NOTICE_LOCALE = "es"
DEFAULT_PRIVACY_NOTICE_EFFECTIVE_FROM = "2026-11-29T00:00:00Z"

DEFAULT_PRIVACY_NOTICE_SUMMARY: dict[str, object] = {
    "standard": "ISO/IEC 29184:2020",
    "audience": "Uso profesional B2B exclusivamente para mayores de 18 años.",
    "controller_note": (
        "En despliegues autogestionados (self-hosted), el Responsable del Tratamiento es la organización "
        "que opera esta instancia de KronShield."
    ),
    "purposes": [
        {
            "id": "authentication_and_access",
            "title": "Autenticación, aislamiento multi-tenant y control de acceso",
            "legal_basis": "Ejecución de contrato / Interés legítimo",
            "retention": "Durante la vigencia de la cuenta; sesiones expiradas purgadas en <= 24 h.",
        },
        {
            "id": "mandate_and_scope_governance",
            "title": "Custodia cifrada de mandatos de autorización y trazabilidad de alcance",
            "legal_basis": "Obligación legal (Ley 21.459 / Convenio de Budapest) y contrato",
            "retention": "Según plazo legal aplicable y política organization.retention_days.",
        },
        {
            "id": "offline_evidence_analysis",
            "title": "Análisis offline de evidencias minimizadas e informes verificables",
            "legal_basis": "Ejecución de contrato",
            "retention": "Máximo 7 días (restricted) o 30 días (internal) desde el inicio del permiso.",
        },
        {
            "id": "optional_ai_assistance",
            "title": "Asistencia opcional por IA (local air-gapped o externa bajo consentimiento)",
            "legal_basis": "Consentimiento explícito y revocable (GDPR Art. 7 / Ley 21.719 Art. 12)",
            "retention": "Sin retención en inferencia local; proveedores externos requieren ZDR y DPA.",
        },
    ],
    "cookies": (
        "Esta aplicación utiliza únicamente cookies estrictamente necesarias para autenticación y protección CSRF "
        "(__Host-pentest-session, __Host-pentest-login o pentest-pilot-session). No utiliza cookies de seguimiento ni analítica."
    ),
    "transfers": (
        "Por defecto no existen transferencias internacionales. El uso opcional de IA externa (Groq Inc., EE. UU.) "
        "requiere confirmación explícita, redacción DLP previa y garantías contractuales (DPA/SCC)."
    ),
    "rights": [
        "Acceso y portabilidad (exportación JSON)",
        "Rectificación",
        "Supresión (borrado de credenciales y seudonimización irreversible preservando auditoría legal)",
        "Limitación / bloqueo temporal del tratamiento y oposición",
        "Revocación del consentimiento en cualquier momento sin efecto retroactivo",
    ],
}


def notice_content_sha256(summary: dict[str, object]) -> str:
    canonical = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256(canonical).hexdigest()


def consent_proof_digest(
    *,
    consent_id: UUID,
    user_id: UUID,
    purpose: str,
    notice_version: str,
    notice_sha256: str,
    status: str,
    recorded_at: datetime,
) -> str:
    payload = {
        "consent_id": str(consent_id),
        "user_id": str(user_id),
        "purpose": purpose,
        "notice_version": notice_version,
        "notice_sha256": notice_sha256,
        "status": status,
        "recorded_at": recorded_at.astimezone(timezone.utc).isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(canonical).hexdigest()


class ConsentReceiptTS27560(BaseModel):
    """Consent receipt aligned with ISO/IEC TS 27560:2023."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["iso-ts-27560-v1"] = "iso-ts-27560-v1"
    consent_record_id: UUID
    pii_principal_id: UUID
    org_id: UUID | None = None
    purpose: ConsentPurpose
    notice_version: str
    notice_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: ConsentStatus
    granted_at: datetime
    revoked_at: datetime | None = None
    proof_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


def build_ts27560_receipt(record: dict) -> ConsentReceiptTS27560:
    return ConsentReceiptTS27560(
        consent_record_id=record["id"],
        pii_principal_id=record["user_id"],
        org_id=record.get("org_id"),
        purpose=record["purpose"],
        notice_version=record["notice_version"],
        notice_sha256=record["notice_sha256"],
        status=record["status"],
        granted_at=record["granted_at"],
        revoked_at=record.get("revoked_at"),
        proof_digest=record["proof_digest"],
    )
