import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { api, ApiError, type Models } from "../api";
import { Button, Card } from "../ui";

type PurposeEntry = {
  id: string;
  title: string;
  legal_basis: string;
  retention: string;
};

type NoticeSummary = {
  standard?: string;
  audience?: string;
  controller_note?: string;
  purposes?: PurposeEntry[];
  cookies?: string;
  transfers?: string;
  rights?: string[];
};

const CONSENT_PURPOSES: {
  id: Models["ConsentInput"]["purpose"];
  title: string;
  detail: string;
}[] = [
  {
    id: "local-inference-assistance",
    title: "Asistencia de análisis mediante inferencia local (llama.cpp)",
    detail: "Procesamiento opcional en contenedor local aislado sin acceso a internet, sujeto a revisión humana.",
  },
  {
    id: "external-ai-summary",
    title: "Resumen asistido por IA externa (Groq — EE. UU.)",
    detail: "Transferencia internacional opcional de hallazgos redactados (sin payload ni PII detectable). Desactivado por defecto.",
  },
];

export function PrivacyNoticePanel({ onClose }: { onClose?: () => void }) {
  const notice = useQuery({
    queryKey: ["privacy-notice"],
    queryFn: ({ signal }) => api<Models["PrivacyNotice"]>("/privacy/notice", { signal }),
  });

  if (notice.isPending) return <Card><p role="status">Cargando aviso de privacidad…</p></Card>;
  if (notice.isError || !notice.data) {
    return <Card><p role="alert">No se pudo cargar el aviso de privacidad vigente.</p></Card>;
  }

  const data = notice.data;
  const summary = (data.summary ?? {}) as NoticeSummary;

  return <Card className="form-card">
    <div className="panel-title">
      <h2>Aviso de privacidad ({data.version})</h2>
      <ShieldCheck size={20} aria-hidden />
    </div>
    <p>
      <strong>Estándar:</strong> {summary.standard ?? "ISO/IEC 29184:2020"} ·{" "}
      <strong>SHA-256:</strong> <code>{data.content_sha256.slice(0, 16)}…</code>
    </p>
    {summary.audience && <p><strong>Uso previsto:</strong> {summary.audience}</p>}
    {summary.controller_note && <p>{summary.controller_note}</p>}

    {summary.purposes && summary.purposes.length > 0 && <>
      <h3>Finalidades, base legal y retención</h3>
      <ul>
        {summary.purposes.map((item) => (
          <li key={item.id}>
            <strong>{item.title}</strong> — Base legal: {item.legal_basis}. Retención: {item.retention}
          </li>
        ))}
      </ul>
    </>}

    {summary.cookies && <>
      <h3>Cookies</h3>
      <p>{summary.cookies}</p>
    </>}

    {summary.transfers && <>
      <h3>Transferencias internacionales</h3>
      <p>{summary.transfers}</p>
    </>}

    {summary.rights && summary.rights.length > 0 && <>
      <h3>Derechos de los titulares (GDPR / Ley 21.719)</h3>
      <ul>{summary.rights.map((right) => <li key={right}>{right}</li>)}</ul>
    </>}

    <p>
      <strong>Minimización:</strong> Evita ingresar datos personales de terceros en campos libres de motivos, etiquetas o notas.
    </p>
    {onClose && <Button onClick={onClose}>Cerrar aviso</Button>}
  </Card>;
}

export function PrivacyCenter({ csrf, org }: { csrf: string; org: string }) {
  const cache = useQueryClient();
  const [feedback, setFeedback] = useState("");
  const [dsarKind, setDsarKind] = useState<Models["DSARCreateInput"]["kind"]>("access");
  const [dsarReason, setDsarReason] = useState("");
  const [confirmErasure, setConfirmErasure] = useState(false);

  const notice = useQuery({
    queryKey: ["privacy-notice"],
    queryFn: ({ signal }) => api<Models["PrivacyNotice"]>("/privacy/notice", { signal }),
  });
  const consents = useQuery({
    queryKey: ["privacy-consents"],
    queryFn: ({ signal }) => api<Models["ConsentList"]>("/privacy/consents", { signal }),
  });
  const dsarList = useQuery({
    queryKey: ["privacy-dsar"],
    queryFn: ({ signal }) => api<Models["DSARRequestList"]>("/privacy/dsar", { signal }),
  });

  const grant = useMutation({
    mutationFn: (purpose: Models["ConsentInput"]["purpose"]) =>
      api<Models["ConsentReceiptTS27560"]>("/privacy/consents", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({
          purpose,
          notice_version: notice.data?.version ?? "v1",
          org_id: org || null,
        }),
      }),
    onSuccess: (receipt) => {
      setFeedback(`Consentimiento otorgado para ${receipt.purpose} (recibo ${receipt.consent_record_id}).`);
      void cache.invalidateQueries({ queryKey: ["privacy-consents"] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? `No se pudo registrar el consentimiento (${err.code}).` : "Error al registrar consentimiento.");
    },
  });

  const revoke = useMutation({
    mutationFn: (purpose: Models["ConsentInput"]["purpose"]) =>
      api<Models["ConsentReceiptTS27560"]>(`/privacy/consents/${purpose}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrf },
      }),
    onSuccess: (receipt) => {
      setFeedback(`Consentimiento revocado para ${receipt.purpose}.`);
      void cache.invalidateQueries({ queryKey: ["privacy-consents"] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? `No se pudo revocar el consentimiento (${err.code}).` : "Error al revocar consentimiento.");
    },
  });

  const restrict = useMutation({
    mutationFn: (restricted: boolean) =>
      api<Models["IdentityPrivacyOut"]>("/privacy/me", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ processing_restricted: restricted }),
      }),
    onSuccess: (profile) => {
      setFeedback(profile.processing_restricted
        ? "Tratamiento restringido temporalmente: tu cuenta queda en modo solo lectura para datos propios."
        : "Restricción temporal levantada.");
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? `No se pudo actualizar la restricción (${err.code}).` : "Error al actualizar restricción.");
    },
  });

  const submitDsar = useMutation({
    mutationFn: () =>
      api<Models["DSARRequestOut"]>("/privacy/dsar", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ kind: dsarKind, reason: dsarReason }),
      }),
    onSuccess: (req) => {
      setDsarReason("");
      setFeedback(`Solicitud DSAR (${req.kind}) registrada con vencimiento legal ${req.due_at}.`);
      void cache.invalidateQueries({ queryKey: ["privacy-dsar"] });
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? `No se pudo registrar la solicitud DSAR (${err.code}).` : "Error al registrar solicitud DSAR.");
    },
  });

  const erase = useMutation({
    mutationFn: () =>
      api<Models["ErasureReceipt"]>("/privacy/me/erasure", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ confirm: true, reason_code: "dsar_erasure" }),
      }),
    onSuccess: () => {
      cache.clear();
      location.assign("/");
    },
    onError: (err) => {
      setFeedback(err instanceof ApiError ? `No se pudo completar la supresión (${err.code}).` : "Error al ejecutar supresión.");
    },
  });

  const items = consents.data?.items ?? [];
  const latestByPurpose = new Map<string, Models["ConsentRecordOut"]>();
  for (const item of items) {
    if (!latestByPurpose.has(item.purpose)) latestByPurpose.set(item.purpose, item);
  }

  return <div className="section-stack">
    <PrivacyNoticePanel />
    <Card className="form-card">
      <div className="panel-title">
        <h2>Preferencias de consentimiento (ISO/IEC TS 27560)</h2>
        <ShieldCheck size={20} aria-hidden />
      </div>
      <p>Los tratamientos opcionales de IA están desactivados por defecto y pueden revocarse en cualquier momento.</p>
      {feedback && <p role="status">{feedback}</p>}
      {consents.isPending ? <p role="status">Cargando consentimientos…</p> : <div className="section-stack">
        {CONSENT_PURPOSES.map((entry) => {
          const current = latestByPurpose.get(entry.id);
          const active = current?.status === "granted";
          return <div key={entry.id} className="notice">
            <h3>{entry.title}</h3>
            <p>{entry.detail}</p>
            <p>
              <strong>Estado actual:</strong> {active ? "Otorgado" : current ? "Revocado" : "No otorgado (por defecto)"}
            </p>
            <div className="hero-actions">
              {active ? (
                <Button disabled={revoke.isPending} onClick={() => revoke.mutate(entry.id)}>
                  Revocar consentimiento
                </Button>
              ) : (
                <Button variant="primary" disabled={grant.isPending || notice.isPending} onClick={() => grant.mutate(entry.id)}>
                  Otorgar consentimiento
                </Button>
              )}
              {current && (
                <Button asChild>
                  <a href={`/api/v1/privacy/consents/${current.id}/receipt`} download={`consent-receipt-${current.id}.json`}>
                    Descargar recibo JSON
                  </a>
                </Button>
              )}
            </div>
          </div>;
        })}
      </div>}
    </Card>

    <Card className="form-card">
      <div className="panel-title">
        <h2>Mis datos y derechos ARCO / DSAR</h2>
        <ShieldCheck size={20} aria-hidden />
      </div>
      <p>Ejerce tus derechos de acceso, portabilidad, limitación y supresión (GDPR Arts. 15–21 / Ley 21.719 Arts. 4–11).</p>
      <div className="hero-actions">
        <Button asChild variant="primary">
          <a href="/api/v1/privacy/me/export" download="kronshield-personal-data.json">
            Exportar mis datos (JSON)
          </a>
        </Button>
        <Button disabled={restrict.isPending} onClick={() => restrict.mutate(true)}>
          Restringir tratamiento
        </Button>
        <Button disabled={restrict.isPending} onClick={() => restrict.mutate(false)}>
          Levantar restricción
        </Button>
      </div>

      <h3>Registrar solicitud DSAR</h3>
      <form className="login-form" onSubmit={(e) => { e.preventDefault(); submitDsar.mutate(); }}>
        <label className="input-field">Tipo de derecho
          <select value={dsarKind} onChange={(e) => setDsarKind(e.target.value as Models["DSARCreateInput"]["kind"])}>
            <option value="access">Acceso</option>
            <option value="portability">Portabilidad</option>
            <option value="rectification">Rectificación</option>
            <option value="restriction">Limitación / bloqueo</option>
            <option value="objection">Oposición</option>
            <option value="erasure">Supresión</option>
          </select>
        </label>
        <label className="input-field">Motivo (opcional, evita ingresar PII de terceros)
          <input value={dsarReason} maxLength={500} onChange={(e) => setDsarReason(e.target.value)} />
        </label>
        <Button type="submit" disabled={submitDsar.isPending}>Enviar solicitud</Button>
      </form>

      {dsarList.data && dsarList.data.items.length > 0 && <>
        <h3>Solicitudes registradas</h3>
        <ul>
          {dsarList.data.items.map((req) => (
            <li key={req.id}>
              <strong>{req.kind}</strong> · Estado: {req.status} · Plazo legal: {req.due_at}
            </li>
          ))}
        </ul>
      </>}

      <h3>Supresión de cuenta (seudonimización irreversible)</h3>
      <p>
        Elimina credenciales, sesiones activas y membresías, y seudonimiza tu identificador de forma irreversible
        preservando la integridad criptográfica de auditorías legales previas.
      </p>
      <label className="input-field">
        <input type="checkbox" checked={confirmErasure} onChange={(e) => setConfirmErasure(e.target.checked)} />
        {" "}Confirmo que deseo suprimir mi cuenta de forma irreversible.
      </label>
      <Button disabled={!confirmErasure || erase.isPending} onClick={() => erase.mutate()}>
        Ejecutar supresión de cuenta
      </Button>
    </Card>
  </div>;
}
