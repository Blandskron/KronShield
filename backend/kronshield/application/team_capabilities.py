"""Pure deterministic offline capabilities for Phase D specialties (D01-D02, D07-D13)."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, StringConstraints, field_validator, model_validator

from kronshield.application.evidence import Digest, EvidenceModel, normalize_utc
from kronshield.application.redaction import redact_text
from kronshield.application.sarif import SarifProjection
from kronshield.core import sqli, xss


MAX_CAPTURE_CHARS = 256 * 1024
ShortId = Annotated[str, StringConstraints(min_length=1, max_length=64)]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=500)]


# ---------------------------------------------------------------------------
# D01 & D02 — Red Team (capture pair reader + offline XSS/SQLi evaluation)
# ---------------------------------------------------------------------------

class CapturePair(EvidenceModel):
    """Authorized HTTP capture + comparable baseline for offline Red Team review (D01)."""

    target_id: UUID
    check: Literal["xss", "sqli"]
    captured_at: AwareDatetime = Field(strict=True)
    content_type: Annotated[str, StringConstraints(max_length=128)] | None = None
    marker: Annotated[str, StringConstraints(min_length=1, max_length=128)] | None = None
    response_body: Annotated[str, StringConstraints(max_length=MAX_CAPTURE_CHARS)] | None = None
    baseline_body: Annotated[str, StringConstraints(max_length=MAX_CAPTURE_CHARS)] | None = None

    @field_validator("captured_at")
    @classmethod
    def normalize_ts(cls, value):
        return normalize_utc(value)

    @model_validator(mode="after")
    def validate_check_fields(self):
        if self.check == "xss" and not self.marker:
            raise ValueError("XSS capture review requires a marker")
        if self.check == "sqli" and (self.marker is not None or self.content_type is not None):
            raise ValueError("SQLi capture review does not accept XSS marker or content_type")
        return self


class RedExposureObservation(EvidenceModel):
    target_id: UUID
    check: Literal["xss", "sqli"]
    status: Literal["observed", "suspected", "inconclusive", "none"]
    confidence: Literal["low", "medium"] | None = None
    detail: str
    baseline_present: bool
    citations: tuple[Digest, ...]


def evaluate_red_capture(
    pair: CapturePair,
    *,
    expected_target_id: UUID,
    source_digest: Digest,
) -> RedExposureObservation:
    """Evaluate a saved capture pair using core.xss / core.sqli without network I/O (D02)."""
    if pair.target_id != expected_target_id:
        raise ValueError("Capture pair target does not match authorized asset")

    if pair.check == "xss":
        finding = xss.analyze(
            pair.response_body,
            pair.marker or "",
            baseline=pair.baseline_body,
            content_type=pair.content_type,
        )
    else:
        finding = sqli.analyze(pair.response_body, baseline=pair.baseline_body)

    if finding is None:
        return RedExposureObservation(
            target_id=pair.target_id,
            check=pair.check,
            status="none",
            confidence=None,
            detail="No se observaron señales del indicador en la captura comparada.",
            baseline_present=pair.baseline_body is not None,
            citations=(source_digest,),
        )

    return RedExposureObservation(
        target_id=pair.target_id,
        check=pair.check,
        status=finding.status.value if finding.status else "observed",
        confidence=finding.confidence.value if finding.confidence else None,
        detail=finding.detail,
        baseline_present=pair.baseline_body is not None,
        citations=(source_digest,),
    )


# ---------------------------------------------------------------------------
# D07 — Yellow Team (versioned ASVS 5.0.0 / SSDF 1.1 mapping on SARIF)
# ---------------------------------------------------------------------------

YELLOW_MAPPING_VERSION = "asvs-5.0.0-ssdf-1.1-v1"

_ASVS_SSDF_RULES: dict[str, tuple[str, str, str]] = {
    "sqli": ("ASVS-5.0-V5.3.4", "SSDF-PW.7", "Validar consultas parametrizadas y evitar concatenación SQL."),
    "xss": ("ASVS-5.0-V5.3.3", "SSDF-PW.7", "Aplicar codificación contextual y CSP estricta en salidas HTML."),
    "ssrf": ("ASVS-5.0-V12.6.1", "SSDF-PW.8", "Restringir destinos salientes con allowlist y validación DNS/IP."),
    "secret": ("ASVS-5.0-V2.10.4", "SSDF-PS.1", "Eliminar credenciales en código y gestionar secretos fuera del repo."),
    "path-traversal": ("ASVS-5.0-V12.3.1", "SSDF-PW.7", "Canonicalizar rutas relativas y validar contención en directorio raíz."),
    "crypto": ("ASVS-5.0-V6.2.1", "SSDF-PW.7", "Usar algoritmos autenticados vigentes (AES-256-GCM / SHA-256+)."),
    "auth": ("ASVS-5.0-V2.1.1", "SSDF-PW.8", "Verificar control de acceso en servidor y expiración de sesiones."),
}


class CodeReviewItem(EvidenceModel):
    rule_id: str
    path: str
    start_line: int | None = None
    asvs_id: str
    ssdf_id: str
    mapping_status: Literal["mapped", "unmapped"]
    review_criterion: str
    limitation: str


class CodeReviewDraft(EvidenceModel):
    target_id: UUID
    mapping_version: str
    repository: str
    revision: str
    items: tuple[CodeReviewItem, ...]
    citations: tuple[Digest, ...]


def evaluate_yellow_sarif(
    projection: SarifProjection,
    *,
    source_digest: Digest,
) -> CodeReviewDraft:
    """Map imported SARIF locations to versioned OWASP ASVS / NIST SSDF review criteria (D07)."""
    items: list[CodeReviewItem] = []
    for loc in projection.locations:
        rule_lower = loc.rule_id.lower()
        matched = next((vals for key, vals in _ASVS_SSDF_RULES.items() if key in rule_lower), None)
        if matched is not None:
            asvs_id, ssdf_id, criterion = matched
            mapping_status: Literal["mapped", "unmapped"] = "mapped"
        else:
            asvs_id, ssdf_id = "unmapped", "unmapped"
            criterion = "Mapeo ausente en catálogo; revisar manualmente la regla contra OWASP ASVS 5.0.0."
            mapping_status = "unmapped"
        items.append(CodeReviewItem(
            rule_id=loc.rule_id,
            path=loc.path,
            start_line=loc.start_line,
            asvs_id=asvs_id,
            ssdf_id=ssdf_id,
            mapping_status=mapping_status,
            review_criterion=criterion,
            limitation="Sin fragmento de código adjunto; referencia acotada a ubicación SARIF sin abrir archivos.",
        ))

    return CodeReviewDraft(
        target_id=projection.target_id,
        mapping_version=YELLOW_MAPPING_VERSION,
        repository=projection.provenance.repository_uri,
        revision=projection.provenance.revision_id,
        items=tuple(items),
        citations=(source_digest,),
    )


# ---------------------------------------------------------------------------
# D08 — Orange Team (de-identified secure development learning card & rubric)
# ---------------------------------------------------------------------------

class LearningCaseInput(EvidenceModel):
    case_id: UUID
    source_team: Literal["red", "yellow"]
    reuse_permitted: bool
    audience: ShortText
    learning_objective: ShortText
    control_id: ShortId
    summary: ShortText
    evidence_digest: Digest


class LearningCard(EvidenceModel):
    case_id: UUID
    source_team: Literal["red", "yellow"]
    control_id: str
    audience: str
    learning_objective: str
    deidentified_summary: str
    exercise_prompt: str
    rubric_criteria: tuple[str, ...]
    citations: tuple[Digest, ...]


def build_orange_learning_card(case: LearningCaseInput) -> LearningCard:
    """Create a de-identified secure coding brief and rubric from an authorized case (D08)."""
    if not case.reuse_permitted:
        raise ValueError("reuse_permission_required")

    clean_summary = redact_text(case.summary).text
    clean_objective = redact_text(case.learning_objective).text
    clean_audience = redact_text(case.audience).text

    return LearningCard(
        case_id=case.case_id,
        source_team=case.source_team,
        control_id=case.control_id,
        audience=clean_audience,
        learning_objective=clean_objective,
        deidentified_summary=clean_summary,
        exercise_prompt=(
            f"Revisar el control '{case.control_id}' sobre un ejemplo sintético equivalente y "
            "proponer una validación defensiva sin depender de datos del cliente."
        ),
        rubric_criteria=(
            "Identifica la causa raíz de diseño sin introducir dependencias inseguras.",
            "Aplica validación en servidor y mínimo privilegio.",
            "Incluye prueba unitaria positiva y negativa con datos sintéticos.",
        ),
        citations=(case.evidence_digest,),
    )


# ---------------------------------------------------------------------------
# D09 — Green Team (before/after remediation comparator)
# ---------------------------------------------------------------------------

class RemediationPair(EvidenceModel):
    control_id: ShortId
    owner: ShortText
    before_target_id: UUID
    after_target_id: UUID
    before_analyzer: ShortId
    after_analyzer: ShortId
    before_status: Literal["observed", "missing", "inconclusive"]
    after_status: Literal["observed", "missing", "inconclusive"]
    before_digest: Digest
    after_digest: Digest
    human_reviewed: bool = False


class RemediationRecord(EvidenceModel):
    control_id: str
    owner: str
    outcome: Literal["improved", "persists", "inconclusive"]
    review_state: Literal["approved", "pending_human_review"]
    rationale: str
    citations: tuple[Digest, ...]


def compare_green_remediation(pair: RemediationPair) -> RemediationRecord:
    """Compare immutable before/after observations for the same asset and analyzer (D09)."""
    citations = tuple(sorted({pair.before_digest, pair.after_digest}))
    review_state: Literal["approved", "pending_human_review"] = (
        "approved" if pair.human_reviewed else "pending_human_review"
    )
    if pair.before_target_id != pair.after_target_id or pair.before_analyzer != pair.after_analyzer:
        return RemediationRecord(
            control_id=pair.control_id,
            owner=pair.owner,
            outcome="inconclusive",
            review_state=review_state,
            rationale="Evidencias no comparables: activo o analizador distinto entre antes y después.",
            citations=citations,
        )
    if pair.before_status == "inconclusive" or pair.after_status == "inconclusive":
        return RemediationRecord(
            control_id=pair.control_id,
            owner=pair.owner,
            outcome="inconclusive",
            review_state=review_state,
            rationale="Una de las evidencias es inconclusa; se requiere nueva captura comparable.",
            citations=citations,
        )
    if pair.before_status == "observed" and pair.after_status == "missing":
        return RemediationRecord(
            control_id=pair.control_id,
            owner=pair.owner,
            outcome="improved",
            review_state=review_state,
            rationale="Mejora observada: la señal presente antes del cambio no se observa después.",
            citations=citations,
        )
    if pair.after_status == "observed":
        return RemediationRecord(
            control_id=pair.control_id,
            owner=pair.owner,
            outcome="persists",
            review_state=review_state,
            rationale="La observación persiste en la evidencia posterior al cambio.",
            citations=citations,
        )
    return RemediationRecord(
        control_id=pair.control_id,
        owner=pair.owner,
        outcome="inconclusive",
        review_state=review_state,
        rationale="Sin señal inicial observada para acreditar remediación.",
        citations=citations,
    )


# ---------------------------------------------------------------------------
# D10 — White Team (scope arbitration minutes from projected v1 plan)
# ---------------------------------------------------------------------------

class ScopeMinutes(EvidenceModel):
    plan_id: UUID
    plan_hash: Digest
    status: Literal["reviewed", "blocked"]
    mandate_digest: Digest
    valid_from: str
    valid_until: str
    allowed_targets: tuple[str, ...]
    excluded_targets: tuple[str, ...]
    denials: tuple[str, ...]
    admissible_for_analysis: bool


def build_white_scope_minutes(plan_snapshot: dict) -> ScopeMinutes:
    """Produce scope arbitration minutes from a projected v1 plan snapshot (D10)."""
    status = plan_snapshot["status"]
    auth = plan_snapshot["authorization"]
    targets = plan_snapshot.get("targets", [])
    allowed = tuple(sorted(str(t["id"]) for t in targets if t.get("reason") == "allowed"))
    excluded = tuple(sorted(str(t["id"]) for t in targets if t.get("reason") != "allowed"))
    denials = tuple(plan_snapshot.get("denials", ()))
    return ScopeMinutes(
        plan_id=UUID(str(plan_snapshot["id"])),
        plan_hash=plan_snapshot["hash"],
        status=status,
        mandate_digest=auth["document_digest"],
        valid_from=str(auth["valid_from"]),
        valid_until=str(auth["valid_until"]),
        allowed_targets=allowed,
        excluded_targets=excluded,
        denials=denials,
        admissible_for_analysis=(status == "reviewed" and len(allowed) > 0),
    )


# ---------------------------------------------------------------------------
# D11 & D12 — Black Team (in-memory resilience tabletop state machine)
# ---------------------------------------------------------------------------

class TabletopTransition(EvidenceModel):
    action: ShortId
    next_state: ShortId
    simulated_minutes: Annotated[int, Field(strict=True, ge=0, le=10080)]
    dependency: ShortId


class TabletopState(EvidenceModel):
    id: ShortId
    terminal: bool = False
    transitions: tuple[TabletopTransition, ...] = ()


class TabletopScenario(EvidenceModel):
    """Finite-state tabletop resilience exercise (D11)."""

    scenario_id: UUID
    target_id: UUID
    owner: ShortText
    declared_dependencies: Annotated[tuple[ShortId, ...], Field(min_length=1, max_length=32)]
    rto_minutes: Annotated[int, Field(strict=True, gt=0, le=10080)]
    initial_state: ShortId
    states: Annotated[tuple[TabletopState, ...], Field(min_length=2, max_length=32)]
    decisions: Annotated[tuple[ShortId, ...], Field(min_length=1, max_length=32)]
    measured_recovery_minutes: Annotated[int, Field(strict=True, ge=0, le=10080)] | None = None

    @model_validator(mode="after")
    def validate_graph(self):
        state_map = {s.id: s for s in self.states}
        if len(state_map) != len(self.states):
            raise ValueError("Duplicate tabletop state id")
        if self.initial_state not in state_map:
            raise ValueError("Unknown initial tabletop state")
        deps = set(self.declared_dependencies)
        for state in self.states:
            if not state.terminal and not state.transitions:
                raise ValueError(f"Non-terminal state '{state.id}' has no transitions")
            for tr in state.transitions:
                if tr.next_state not in state_map:
                    raise ValueError(f"Unknown destination state '{tr.next_state}'")
                if tr.dependency not in deps:
                    raise ValueError(f"Undeclared dependency '{tr.dependency}'")
        return self


class ContinuityRecord(EvidenceModel):
    scenario_id: UUID
    target_id: UUID
    owner: str
    final_state: str
    completed: bool
    rto_minutes: int
    simulated_minutes: int
    measured_recovery_minutes: int | None
    rto_met_simulated: bool
    rto_met_measured: bool | None
    gaps: tuple[str, ...]


def run_black_tabletop(scenario: TabletopScenario) -> ContinuityRecord:
    """Execute an in-memory resilience tabletop simulation without touching real services (D12)."""
    state_map = {s.id: s for s in scenario.states}
    current = state_map[scenario.initial_state]
    total_simulated = 0
    for decision in scenario.decisions:
        match = next((tr for tr in current.transitions if tr.action == decision), None)
        if match is None:
            raise ValueError(f"Invalid tabletop decision '{decision}' from state '{current.id}'")
        total_simulated += match.simulated_minutes
        current = state_map[match.next_state]

    gaps: list[str] = []
    if not current.terminal:
        gaps.append(f"Ejercicio incompleto: detenido en estado no terminal '{current.id}'.")
    rto_met_sim = total_simulated <= scenario.rto_minutes
    if not rto_met_sim:
        gaps.append(f"Tiempo simulado ({total_simulated} min) excede RTO ({scenario.rto_minutes} min).")
    rto_met_meas: bool | None = None
    if scenario.measured_recovery_minutes is not None:
        rto_met_meas = scenario.measured_recovery_minutes <= scenario.rto_minutes
        if not rto_met_meas:
            gaps.append(
                f"Tiempo medido ({scenario.measured_recovery_minutes} min) excede RTO ({scenario.rto_minutes} min)."
            )

    return ContinuityRecord(
        scenario_id=scenario.scenario_id,
        target_id=scenario.target_id,
        owner=scenario.owner,
        final_state=current.id,
        completed=current.terminal,
        rto_minutes=scenario.rto_minutes,
        simulated_minutes=total_simulated,
        measured_recovery_minutes=scenario.measured_recovery_minutes,
        rto_met_simulated=rto_met_sim,
        rto_met_measured=rto_met_meas,
        gaps=tuple(gaps),
    )


# ---------------------------------------------------------------------------
# D13 — Gold Team (deterministic risk aggregation + NIST CSF 2.0 mapping)
# ---------------------------------------------------------------------------

CsfFunction = Literal["GV", "ID", "PR", "DE", "RS", "RC"]
Criticality = Literal["high", "medium", "low", "pending"]


class ReviewedRiskItem(EvidenceModel):
    item_id: ShortId
    asset_id: UUID
    control_id: ShortId
    csf_function: CsfFunction
    reviewed: bool
    criticality: Criticality
    owner: ShortText
    evidence_digest: Digest


class GoldRiskInput(EvidenceModel):
    cutoff_date: AwareDatetime = Field(strict=True)
    items: Annotated[tuple[ReviewedRiskItem, ...], Field(min_length=1, max_length=200)]

    @field_validator("cutoff_date")
    @classmethod
    def normalize_cutoff(cls, value):
        return normalize_utc(value)


class RiskBrief(EvidenceModel):
    cutoff_date: AwareDatetime
    reviewed_total: int
    excluded_drafts: int
    pending_criticality_count: int
    by_csf_function: dict[str, int]
    by_criticality: dict[str, int]
    owners: tuple[str, ...]
    citations: tuple[Digest, ...]


def aggregate_gold_risk_brief(data: GoldRiskInput) -> RiskBrief:
    """Deterministically aggregate reviewed decisions with NIST CSF 2.0 grouping (D13)."""
    deduped: dict[tuple[str, UUID, str], ReviewedRiskItem] = {}
    excluded_drafts = 0
    for item in data.items:
        if not item.reviewed:
            excluded_drafts += 1
            continue
        key = (item.item_id, item.asset_id, item.control_id)
        deduped.setdefault(key, item)

    by_csf: dict[str, int] = {}
    by_crit: dict[str, int] = {"high": 0, "medium": 0, "low": 0, "pending": 0}
    owners: set[str] = set()
    citations: set[str] = set()

    for item in deduped.values():
        by_csf[item.csf_function] = by_csf.get(item.csf_function, 0) + 1
        by_crit[item.criticality] += 1
        owners.add(item.owner)
        citations.add(item.evidence_digest)

    return RiskBrief(
        cutoff_date=data.cutoff_date,
        reviewed_total=len(deduped),
        excluded_drafts=excluded_drafts,
        pending_criticality_count=by_crit["pending"],
        by_csf_function=dict(sorted(by_csf.items())),
        by_criticality=by_crit,
        owners=tuple(sorted(owners)),
        citations=tuple(sorted(citations)),
    )
