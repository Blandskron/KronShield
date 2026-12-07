"""Offline GREEN Team defensive artifact synthesizer (defensive-artifacts-v1, draft-only) (EVO-C6-01)."""

from hashlib import sha256
import re
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from kronshield.application.green_validators import (
    ValidationReport,
    validate_hardening_policy,
    validate_nginx_config,
    validate_sigma_rule,
    validate_waf_secrule,
)
from kronshield.application.redaction import redact_text

ArtifactKind = Literal["sigma_rule", "waf_secrule", "nginx_config", "hardening_policy"]
ArtifactStatus = Literal["draft", "in_review", "approved", "rejected", "superseded"]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class DefensiveArtifactInvalid(ValueError):
    def __init__(self, report: ValidationReport) -> None:
        super().__init__(",".join(report.errors) or "defensive_artifact_invalid")
        self.report = report


class DefensiveArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_kind: ArtifactKind
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=4, max_length=160)]
    finding_type: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=64)]
    evidence_digests: list[Digest] = Field(min_length=1, max_length=16)
    indicator: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=128)] = "script"
    baseline_sample: str = "GET /health HTTP/1.1"
    attack_sample: str = "GET /search?q=<script>alert(1)</script> HTTP/1.1"
    rule_id: int = Field(default=900100, ge=900000, le=999999)


class DefensiveArtifactDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["defensive-artifacts-v1"] = "defensive-artifacts-v1"
    artifact_kind: ArtifactKind
    version: int = 1
    status: Literal["draft"] = "draft"
    title: str
    content: str
    content_sha256: Digest
    evidence_digests: list[Digest]
    justification: str
    confidence: float = Field(ge=0.0, le=1.0)
    limitations: list[str]
    mitre_d3fend_ids: list[str]
    generator_mode: Literal["deterministic", "assisted"] = "deterministic"
    validation_report: ValidationReport


def synthesize_defensive_artifact(req: DefensiveArtifactRequest) -> DefensiveArtifactDraft:
    """Deterministically synthesize and validate a draft-only defensive artifact (never auto-deployed)."""
    safe_title = redact_text(req.title).text
    safe_indicator = re.sub(r"[^A-Za-z0-9_<>/=: -]", "", redact_text(req.indicator).text).strip() or "script"

    if req.artifact_kind == "sigma_rule":
        rule_uuid = str(uuid4())
        content = (
            f"title: {safe_title}\n"
            f"id: {rule_uuid}\n"
            f"status: experimental\n"
            f"description: Deteccion defensiva generada offline para {req.finding_type}.\n"
            f"logsource:\n"
            f"  category: webserver\n"
            f"detection:\n"
            f"  selection:\n"
            f"    cs-uri-query|contains:\n"
            f"      - '{safe_indicator}'\n"
            f"  condition: selection\n"
            f"falsepositives:\n"
            f"  - Pruebas autorizadas o trafico administrativo legitimo\n"
            f"level: medium\n"
        )
        report = validate_sigma_rule(
            content,
            synthetic_events=[
                {"payload": {"cs-uri-query": req.baseline_sample}, "expect_match": False},
                {"payload": {"cs-uri-query": req.attack_sample}, "expect_match": True},
            ],
        )
        d3fend = ["D3-DA", "D3-PSA"]
        limitations = ["Requiere validacion en entorno de staging SIEM antes de habilitar alertas activas."]
    elif req.artifact_kind == "waf_secrule":
        escaped = re.escape(safe_indicator)
        content = (
            f'SecRule ARGS|REQUEST_URI "@rx {escaped}" '
            f'"id:{req.rule_id},phase:2,deny,status:403,log,msg:\'KronShield GREEN {safe_title}\'"'
        )
        report = validate_waf_secrule(content, synthetic_pairs=[(req.baseline_sample, req.attack_sample)])
        d3fend = ["D3-WAF", "D3-IV"]
        limitations = ["Revisar falsos positivos en rutas de negocio; permanecer en DetectionOnly antes de bloquear."]
    elif req.artifact_kind == "nginx_config":
        content = (
            "# Propuesta defensiva Nginx (estado DRAFT — no aplicar sin revision humana)\n"
            "server_tokens off;\n"
            "add_header X-Content-Type-Options \"nosniff\" always;\n"
            "add_header X-Frame-Options \"DENY\" always;\n"
            "add_header Referrer-Policy \"no-referrer\" always;\n"
            "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;\n"
        )
        report = validate_nginx_config(content)
        d3fend = ["D3-SBA", "D3-PH"]
        limitations = ["Validar compatibilidad con cabeceras heredadas en bloques location/server existentes."]
    else:
        content = (
            f"title: {safe_title}\n"
            f"control_id: ASVS-5.0-V5\n"
            f"finding_type: {req.finding_type}\n"
            f"mitre_d3fend_ids:\n"
            f"  - D3-IV\n"
            f"  - D3-PH\n"
            f"rollback_plan: Revertir cambio de configuracion desde control de versiones tras validar humo.\n"
            f"limitations:\n"
            f"  - Propuesta generada offline; requiere aprobacion humana y prueba en entorno aislado.\n"
        )
        report = validate_hardening_policy(content)
        d3fend = ["D3-IV", "D3-PH"]
        limitations = ["Aplicar manualmente tras evaluacion de impacto operacional."]

    if not report.valid:
        raise DefensiveArtifactInvalid(report)

    return DefensiveArtifactDraft(
        artifact_kind=req.artifact_kind,
        title=safe_title,
        content=content,
        content_sha256=sha256(content.encode("utf-8")).hexdigest(),
        evidence_digests=list(req.evidence_digests),
        justification=f"Sintetizado deterministamente desde {len(req.evidence_digests)} evidencia(s) verificada(s) para {req.finding_type}.",
        confidence=0.85,
        limitations=limitations,
        mitre_d3fend_ids=d3fend,
        generator_mode="deterministic",
        validation_report=report,
    )
