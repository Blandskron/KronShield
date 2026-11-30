import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Link, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, ApiError, type Models } from "../api";
import { Status } from "../records";
import { Button, Card } from "../ui";
import { type ViewContext, write } from "./administration";
import { EvidencePermission, RequestEvidence } from "./analysis-evidence";
import { analysisError, analysisFailure, analysisPath, plannerLink, type PlannerReference } from "./analysis-links";
import { Form, required, uuid } from "./forms";

type Strategy = NonNullable<Models["AnalysisAdvance"]["strategy"]>;
const strategyNames: Record<Strategy, string> = { deterministic: "Determinista", assisted: "Inferencia local" };
const resultNames: Record<Models["AnalysisConclusion"]["status"], string> = {
  observed: "Observado", missing: "No observado", inconclusive: "Inconcluso",
};
const stepLabels: Record<string, string> = {
  "scope-record-review": "Revisión de registros de alcance",
  "event-review": "Triaje de eventos",
  "coverage-comparison": "Cobertura de detección",
  "code-review": "Revisión de código (ASVS / SSDF)",
  "capture-review": "Revisión de capturas HTTP",
  "learning-brief": "Fichas de aprendizaje (Orange Team)",
  "remediation-comparison": "Comparación de remediación (Green Team)",
  "tabletop-scenario": "Simulación de continuidad (Black Team)",
  "risk-summary": "Resumen ejecutivo de riesgo (Gold Team)",
};
const stepLabel = (id: string) => stepLabels[id] ?? id;

export function OfflineAnalysis({ ctx, reference, plan, frozen }: {
  ctx: ViewContext; reference: PlannerReference | null; plan?: Models["Plan"]; frozen: boolean;
}) {
  const canRequest = ctx.permissions.includes("evidence:request");
  const canReview = ctx.permissions.includes("analyses:publish");
  const { id, permission, analysis } = reference ?? {};
  const region = useRef<HTMLElement>(null);
  const resource = analysis ?? permission;
  const previousResource = useRef(resource);
  useEffect(() => {
    if (resource && previousResource.current !== resource) region.current?.focus();
    previousResource.current = resource;
  }, [resource]);
  if (!ctx.permissions.includes("project:read") || (reference && (reference.org !== ctx.org || reference.project !== ctx.project))) return null;

  return <section ref={region} tabIndex={-1} className="section-stack offline-flow" aria-label="Análisis offline">
    {plan?.status === "reviewed" && !permission && !analysis && canRequest && !frozen && <RequestEvidence key={plan.id} ctx={ctx} plan={plan} />}
    {plan?.status === "blocked" && !permission && !analysis && canRequest && <Card className="form-card">
      <p>El plan está bloqueado. Se requiere un plan revisado para solicitar evidencia.</p>
    </Card>}
    {!analysis && !permission && <div className="feature-grid">
      <Form title="Abrir análisis offline" fields={[{ name: "id", label: "UUID del análisis", rule: uuid }]}
        label="Abrir análisis" action={async ({ id: selected }) => { location.hash = plannerLink(ctx, { id, analysis: selected }); }} />
      {(canRequest || canReview) && <Form title="Abrir permiso de evidencia"
        fields={[{ name: "id", label: "UUID del permiso", rule: uuid }]} label="Abrir permiso"
        action={async ({ id: selected }) => { location.hash = plannerLink(ctx, { id, permission: selected }); }} />}
    </div>}
    {permission && !analysis && (canRequest || canReview) && <>
      <div><ShareLink href={plannerLink(ctx, { id, permission })} label="Copiar enlace del permiso" /></div>
      <EvidencePermission key={permission} ctx={ctx} id={permission} planId={id} frozen={frozen} />
    </>}
    {permission && !analysis && !canRequest && !canReview && <Card className="form-card">
      <h2>Permiso de evidencia</h2><p>Tu rol no permite consultar solicitudes de evidencia.</p>
    </Card>}
    {analysis && <div className="section-stack">
      <Card className="form-card plan-result">
        <h2>Análisis offline</h2>
        <p>UUID del análisis <code>{analysis}</code></p>
        <div className="offline-actions">
          <ShareLink href={plannerLink(ctx, { analysis })} label="Copiar enlace del análisis" />
          {permission && canRequest && <Button asChild><a href={plannerLink(ctx, { id, permission })}>Volver al permiso de evidencia</a></Button>}
        </div>
      </Card>
      {canRequest && <AnalysisRun key={analysis} ctx={ctx} id={analysis} permissionId={permission} frozen={frozen} />}
      {canReview && <AnalysisReview key={analysis} ctx={ctx} id={analysis} />}
      <DownloadReport key={"report-" + analysis} ctx={ctx} id={analysis} />
    </div>}
  </section>;
}

function ShareLink({ href, label }: { href: string; label: string }) {
  const copy = useMutation({ mutationFn: () => navigator.clipboard.writeText(new URL(href, location.href).href) });
  return <>
    <Button onClick={() => copy.mutate()}><Link size={16} aria-hidden /> {label}</Button>
    {copy.isSuccess && <span role="status">Enlace copiado.</span>}
    {copy.error && <span role="alert">Copia el enlace desde la barra de direcciones.</span>}
  </>;
}

function AnalysisRun({ ctx, id, permissionId, frozen }: { ctx: ViewContext; id: string; permissionId?: string; frozen: boolean }) {
  const [strategy, setStrategy] = useState<Strategy>("deterministic");
  const [confirmCancellation, setConfirmCancellation] = useState(false);
  const cache = useQueryClient();
  const key = ["project-data", ctx.user, ctx.org, ctx.project, "offline-analysis", id];
  const path = `analyses/${id}`;
  const run = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<Models["AnalysisDetail"]>(analysisPath(ctx, path), { signal }),
    refetchInterval: (query) => query.state.data?.state === "processing" ? 2_000 : false,
    retry: false,
  });
  const permission = useQuery({
    queryKey: ["project-data", ctx.user, ctx.org, ctx.project, "evidence-permission", permissionId],
    enabled: Boolean(permissionId),
    queryFn: ({ signal }) => api<Models["PermissionDetail"]>(analysisPath(ctx, `evidence-permissions/${permissionId}`), { signal }),
    retry: false,
  });
  const refresh = () => cache.invalidateQueries({ queryKey: key, exact: true });
  const advance = useMutation({
    mutationFn: ({ step, selected }: { step: string; selected: Strategy }) => api<Models["AnalysisStepReceipt"]>(
      analysisPath(ctx, `${path}/steps/${encodeURIComponent(step)}`), {
        method: "POST", body: JSON.stringify({ strategy: selected } satisfies Models["AnalysisAdvance"]),
        headers: { "Content-Type": "application/json", "X-CSRF-Token": ctx.csrf,
          "Idempotency-Key": `offline-${id}-${step}-${selected}` },
      }),
    onSettled: refresh,
  });
  const cancel = useMutation({
    mutationFn: () => write(ctx.csrf, analysisPath(ctx, path + "/cancellation"), undefined, "PUT"),
    onSettled: refresh,
  });
  const detail = run.data;
  if (run.isError) return <Card className="form-card"><p role="alert">{analysisFailure(run.error)}</p>
    <Button onClick={() => { void run.refetch(); }}>Actualizar análisis</Button></Card>;
  if (!detail) return <p role="status">Cargando análisis…</p>;
  const runnable = !frozen && (detail.state === "draft" || detail.state === "ready") && detail.next_step;
  const deterministicOnly = detail.mode_id === "purple" || detail.mode_id === "yellow"
    || detail.next_step === "event-review" || detail.next_step === "code-review";
  const allowInference = !deterministicOnly && !permission.isError && permission.data?.spec.allow_local_inference &&
    permission.data.spec.plan_id === detail.plan_id && permission.data.spec.plan_hash === detail.plan_hash &&
    permission.data.status === "approved" && Date.parse(permission.data.spec.valid_until) > Date.now() &&
    Date.parse(permission.data.spec.valid_from) <= Date.now();
  const selected = allowInference ? strategy : "deterministic";
  const busy = advance.isPending || cancel.isPending;
  const mode = detail.mode_id.charAt(0).toUpperCase() + detail.mode_id.slice(1) + " Team";
  return <Card className="form-card plan-result">
    <div className="panel-title"><h2>Estado del análisis</h2><Status state={detail.state} /></div>
    <p>Especialidad guardada · {mode} · Versión {detail.mode_version}</p>
    <div className="offline-actions">
      <Button asChild><a href={plannerLink(ctx, { id: detail.plan_id })}>Consultar plan de origen</a></Button>
      <Button onClick={() => { void run.refetch(); }}><RefreshCw size={16} aria-hidden /> Actualizar análisis</Button>
    </div>
    {detail.state === "processing" && <p role="status">Paso en curso. El estado se actualizará automáticamente.</p>}
    {detail.state === "awaiting_review" && <p role="status">Comparte el enlace con el aprobador del permiso para revisar las conclusiones.</p>}
    {frozen && <p>El proyecto archivado no admite avances.</p>}
    {detail.steps.length > 0 && <ol className="offline-steps" aria-label="Recibos de pasos">
      {detail.steps.map((step) => <li key={step.reservation_id ?? step.step_id + step.created_at}>
        <div className="panel-title"><strong>{stepLabel(step.step_id)}</strong><Status state={step.state} /></div>
        <p>{strategyNames[step.strategy]}</p>
        {step.reason && <p role="status">{analysisError(step.reason)}</p>}
        {step.proposal_error && <p role="status">{analysisError(step.proposal_error)} Se conservó el resultado determinista.</p>}
      </li>)}
    </ol>}
    {runnable && <div className="offline-actions">
      <label className="input-field">Modo de análisis
        <select value={selected} disabled={busy} onChange={(event) => {
          advance.reset();
          setStrategy(event.target.value === "assisted" ? "assisted" : "deterministic");
        }}>
          <option value="deterministic">Determinista</option>
          {allowInference && <option value="assisted">Inferencia local</option>}
        </select>
      </label>
      <Button variant="primary" disabled={busy} onClick={() => advance.mutate({ step: runnable, selected })}>
        {advance.isPending ? "Avanzando…" : "Avanzar siguiente paso"}
      </Button>
    </div>}
    {(detail.state === "draft" || detail.state === "ready" || detail.state === "processing" || detail.state === "awaiting_review") &&
      <div className="offline-actions">{confirmCancellation ? <>
        <p>Se descartará cualquier paso en curso.</p>
        <Button disabled={cancel.isPending} onClick={() => cancel.mutate(undefined, {
          onSuccess: () => setConfirmCancellation(false),
        })}>Confirmar cancelación</Button>
        <Button disabled={cancel.isPending} onClick={() => setConfirmCancellation(false)}>Volver</Button>
      </> : <Button onClick={() => setConfirmCancellation(true)}>Cancelar análisis</Button>}</div>}
    {(advance.error || cancel.error) && <p role="alert">{analysisFailure((advance.error || cancel.error)!)}</p>}
  </Card>;
}

function AnalysisReview({ ctx, id }: { ctx: ViewContext; id: string }) {
  const cache = useQueryClient();
  const key = ["project-data", ctx.user, ctx.org, ctx.project, "analysis-review", id];
  const path = `analyses/${id}`;
  const review = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<Models["AnalysisReview"]>(analysisPath(ctx, path + "/review"), { signal }),
    retry: false,
  });
  const publish = useMutation({
    mutationFn: () => write<Models["AnalysisPublication"]>(ctx.csrf, analysisPath(ctx, path + "/publication"), undefined, "PUT"),
  });
  const data = review.data;
  const publication = !review.isError ? publish.data ?? data?.publication : null;
  const waiting = review.error instanceof ApiError && review.error.code === "analysis_review_unavailable";
  return <div className="section-stack">
    <Card className="form-card plan-result">
      <h2>Revisión humana</h2>
      {review.isPending && <p role="status">Cargando conclusiones…</p>}
      {review.error && <p role={waiting ? "status" : "alert"}>{analysisFailure(review.error)}</p>}
      {data && !review.isError && <p>{data.decisions.length} de {data.conclusions.length} conclusiones con decisión.</p>}
      <div className="offline-actions">
        <Button onClick={() => { void review.refetch(); }}>Actualizar revisión</Button>
        {!publication && data && !review.isError && data.conclusions.length > 0 && data.decisions.length === data.conclusions.length &&
          <Button variant="primary" onClick={() => publish.mutate()} disabled={publish.isPending}>
            {publish.isPending ? "Publicando…" : "Publicar informe"}
          </Button>}
      </div>
      {publish.error && <p role="alert">{analysisFailure(publish.error)}</p>}
      {publication && <p role="status">Informe publicado · SHA-256 <code>{publication.report_digest}</code></p>}
    </Card>
    {!review.isError && data?.conclusions.map((conclusion) => {
      const decision = data.decisions.find((item) => item.conclusion_id === conclusion.id);
      const triage = conclusion.triage;
      const coverage = conclusion.coverage;
      const codeReview = conclusion.code_review;
      const exposure = conclusion.exposure;
      const learningCards = conclusion.learning_cards;
      const remediations = conclusion.remediations;
      const continuity = conclusion.continuity;
      const riskBrief = conclusion.risk_brief;
      return <Card className="form-card plan-result" key={conclusion.id}>
        <h2>{coverage ? "Cobertura de detección" : codeReview ? "Revisión de código (ASVS / SSDF)"
          : exposure ? "Observaciones de exposición (capturas HTTP)"
          : learningCards ? "Fichas de aprendizaje (Orange Team)"
          : remediations ? "Comparación de remediación (Green Team)"
          : continuity ? "Simulación de continuidad (Black Team)"
          : riskBrief ? "Resumen ejecutivo de riesgo (Gold Team · NIST CSF 2.0)"
          : triage ? "Triaje de eventos"
          : conclusion.observation ? "Control · " + conclusion.observation.control : "Observación del alcance"}</h2>
        {!coverage && <p>{triage && conclusion.status === "inconclusive" ? "Sin datos de la fuente requerida" : resultNames[conclusion.status]}
          {!triage && " · " + stepLabel(conclusion.provenance.tool)}</p>}
        {coverage && <CoverageTable matrix={coverage} />}
        {codeReview && <CodeReviewTable draft={codeReview} />}
        {exposure && exposure.length > 0 && <ExposureTable items={exposure} />}
        {learningCards && learningCards.length > 0 && <LearningCardTable items={learningCards} />}
        {remediations && remediations.length > 0 && <RemediationTable items={remediations} />}
        {continuity && continuity.length > 0 && <ContinuityTable items={continuity} />}
        {riskBrief && <RiskBriefView brief={riskBrief} />}
        {triage && <dl>
          <dt>Regla</dt><dd><code>{triage.rule_id}</code></dd>
          <dt>Lotes evaluados</dt><dd>{triage.batches_evaluated}</dd>
          <dt>Eventos coincidentes</dt><dd>{triage.matching_events}</dd>
        </dl>}
        {!coverage && conclusion.citations.length > 0 && <details><summary>Referencias de evidencia ({conclusion.citations.length})</summary>
          <ul>{conclusion.citations.map((citation) => <li key={citation}><code>{citation}</code></li>)}</ul></details>}
        {decision ? <p>Decisión registrada · {decision.decision === "approve" ? "Aprobada" : "Rechazada"} · {decision.reason}</p>
          : <div className="offline-decision">
            <Form title={"Decidir conclusión · " + conclusion.id} fields={[
              { name: "decision", label: "Decisión de la conclusión", rule: required,
                options: [{ value: "approve", label: "Aprobar" }, { value: "reject", label: "Rechazar" }] },
              { name: "reason", label: "Motivo de la decisión", rule: required.max(500) },
            ]} label="Registrar decisión" action={({ decision: value, reason }) =>
              write(ctx.csrf, analysisPath(ctx, `${path}/review/decisions/${encodeURIComponent(conclusion.id)}`), { decision: value, reason }, "PUT")
            } completed={() => { void cache.invalidateQueries({ queryKey: key, exact: true }); }} />
          </div>}
      </Card>;
    })}
  </div>;
}

function CoverageTable({ matrix }: { matrix: Models["CoverageMatrix"] }) {
  const labels: Record<Models["CoverageRow"]["status"], string> = {
    detected: "Detectado", not_detected: "No detectado", no_data: "Sin datos suficientes",
  };
  return <>
    <p>Escenario <code>{matrix.scenario_id}</code> · Activo <code>{matrix.target_id}</code></p>
    <p>{matrix.detected} de {matrix.evaluated} controles evaluados detectados.
      {" "}{matrix.rows.length - matrix.evaluated} sin datos suficientes.</p>
    <div className="table-wrap" role="region" tabIndex={0} aria-label="Matriz de cobertura">
      <table>
        <thead><tr>{["Control", "Ventana UTC", "Resultado", "Evidencia"].map((label) =>
          <th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{matrix.rows.map((row) => <tr key={row.control_id}>
          <th scope="row">{row.control_id}<br /><code>{row.rule_id}</code></th>
          <td><time dateTime={row.window_start}>{row.window_start}</time><br />
            <time dateTime={row.window_end}>{row.window_end}</time></td>
          <td>{labels[row.status]}</td>
          <td>{row.citations.length ? <details><summary>{row.citations.length} SHA-256</summary>
            <ul>{row.citations.map((digest) => <li key={digest}><code>{digest}</code></li>)}</ul></details> : "Sin fuentes"}</td>
        </tr>)}</tbody>
      </table>
    </div>
  </>;
}

function CodeReviewTable({ draft }: { draft: Models["CodeReviewDraft"] }) {
  const mappedCount = draft.items.filter((item) => item.mapping_status === "mapped").length;
  return <>
    <p>Catálogo <code>{draft.mapping_version}</code> · Repositorio <code>{draft.repository}</code> · Revisión <code>{draft.revision.slice(0, 12)}</code></p>
    <p>{mappedCount} de {draft.items.length} ubicaciones SARIF mapeadas a OWASP ASVS / NIST SSDF.</p>
    {draft.items.length > 0 ? <div className="table-wrap" role="region" tabIndex={0} aria-label="Revisión de código ASVS y SSDF">
      <table>
        <thead><tr>{["Regla y ubicación", "ASVS", "SSDF", "Estado", "Criterio de revisión"].map((label) =>
          <th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{draft.items.map((item, idx) => <tr key={`${item.rule_id}-${item.path}-${item.start_line ?? idx}`}>
          <th scope="row"><code>{item.rule_id}</code><br /><code>{item.path}{item.start_line ? `:${item.start_line}` : ""}</code></th>
          <td><code>{item.asvs_id}</code></td>
          <td><code>{item.ssdf_id}</code></td>
          <td>{item.mapping_status === "mapped" ? "Mapeado" : "Sin mapeo"}</td>
          <td>{item.review_criterion}</td>
        </tr>)}</tbody>
      </table>
    </div> : <p>No se registraron ubicaciones SARIF en las fuentes autorizadas.</p>}
  </>;
}

function ExposureTable({ items }: { items: Models["RedExposureObservation"][] }) {
  const labels: Record<Models["RedExposureObservation"]["status"], string> = {
    observed: "Observado", suspected: "Sospechado", inconclusive: "Inconcluso", none: "Sin señal",
  };
  return <div className="table-wrap" role="region" tabIndex={0} aria-label="Observaciones de capturas HTTP">
    <table>
      <thead><tr>{["Prueba", "Estado", "Confianza", "Línea base", "Detalle"].map((label) =>
        <th key={label} scope="col">{label}</th>)}</tr></thead>
      <tbody>{items.map((item, idx) => <tr key={`${item.check}-${item.citations[0] ?? idx}`}>
        <th scope="row"><code>{item.check.toUpperCase()}</code></th>
        <td>{labels[item.status]}</td>
        <td>{item.confidence ?? "—"}</td>
        <td>{item.baseline_present ? "Presente" : "Ausente"}</td>
        <td>{item.detail}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function LearningCardTable({ items }: { items: Models["LearningCard"][] }) {
  return <div className="table-wrap" role="region" tabIndex={0} aria-label="Fichas de aprendizaje Orange Team">
    <table>
      <thead><tr>{["Control", "Audiencia", "Objetivo", "Resumen desidentificado"].map((label) =>
        <th key={label} scope="col">{label}</th>)}</tr></thead>
      <tbody>{items.map((card) => <tr key={card.case_id}>
        <th scope="row"><code>{card.control_id}</code></th>
        <td>{card.audience}</td>
        <td>{card.learning_objective}</td>
        <td>{card.deidentified_summary}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function RemediationTable({ items }: { items: Models["RemediationRecord"][] }) {
  const outcomes: Record<Models["RemediationRecord"]["outcome"], string> = {
    improved: "Mejorado", persists: "Persiste", inconclusive: "Inconcluso",
  };
  return <div className="table-wrap" role="region" tabIndex={0} aria-label="Comparación de remediación Green Team">
    <table>
      <thead><tr>{["Control", "Responsable", "Resultado", "Justificación"].map((label) =>
        <th key={label} scope="col">{label}</th>)}</tr></thead>
      <tbody>{items.map((rec, idx) => <tr key={`${rec.control_id}-${idx}`}>
        <th scope="row"><code>{rec.control_id}</code></th>
        <td>{rec.owner}</td>
        <td>{outcomes[rec.outcome]}</td>
        <td>{rec.rationale}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function ContinuityTable({ items }: { items: Models["ContinuityRecord"][] }) {
  return <div className="table-wrap" role="region" tabIndex={0} aria-label="Simulación de continuidad Black Team">
    <table>
      <thead><tr>{["Escenario", "Estado final", "RTO (min)", "Simulado (min)", "Cumple RTO"].map((label) =>
        <th key={label} scope="col">{label}</th>)}</tr></thead>
      <tbody>{items.map((rec) => <tr key={rec.scenario_id}>
        <th scope="row"><code>{rec.scenario_id.slice(0, 8)}</code></th>
        <td>{rec.final_state}</td>
        <td>{rec.rto_minutes}</td>
        <td>{rec.simulated_minutes}</td>
        <td>{rec.rto_met_simulated ? "Sí" : "No"}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function RiskBriefView({ brief }: { brief: Models["RiskBrief"] }) {
  return <dl>
    <dt>Fecha de corte</dt><dd><time dateTime={brief.cutoff_date}>{brief.cutoff_date}</time></dd>
    <dt>Hallazgos revisados</dt><dd>{brief.reviewed_total}</dd>
    <dt>Borradores excluidos</dt><dd>{brief.excluded_drafts}</dd>
    <dt>Criticidad pendiente</dt><dd>{brief.pending_criticality_count}</dd>
    <dt>Funciones NIST CSF 2.0</dt><dd>{Object.entries(brief.by_csf_function).map(([k, v]) => `${k}: ${v}`).join(" · ") || "Sin datos"}</dd>
  </dl>;
}

function DownloadReport({ ctx, id }: { ctx: ViewContext; id: string }) {
  const download = useMutation({
    mutationFn: async () => {
      const response = await fetch("/api/v1" + analysisPath(ctx, `analyses/${id}/publication/report`), { credentials: "same-origin" });
      if (!response.ok) {
        const problem = await response.json().catch(() => null) as { code?: string } | null;
        throw new ApiError(response.status, problem?.code);
      }
      if (!response.headers.get("content-type")?.startsWith("text/html")) throw new Error("El informe no tiene un formato válido.");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = `analysis-${id}.html`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
  });
  return <Card className="form-card">
    <h2>Informe de análisis</h2>
    <Button onClick={() => download.mutate()} disabled={download.isPending}>
      <Download size={16} aria-hidden /> {download.isPending ? "Descargando…" : "Descargar informe publicado"}
    </Button>
    {download.error && <p role="alert">{analysisFailure(download.error)}</p>}
  </Card>;
}
