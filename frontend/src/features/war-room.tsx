import { useQuery } from "@tanstack/react-query";
import { Pause, Play, Radio, RefreshCw } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { api, type Models } from "../api";
import { Empty, Status } from "../records";
import { Button, Card } from "../ui";
import type { ViewContext } from "./administration";

type WarRoomEvent = Models["WarRoomEventOutput"];

const SPECIALTIES = [
  "",
  "white",
  "red",
  "blue",
  "purple",
  "yellow",
  "orange",
  "green",
  "black",
  "gold",
  "rainbow",
  "system",
] as const;

const STATUSES = [
  "",
  "queued",
  "running",
  "paused",
  "awaiting_review",
  "approved",
  "rejected",
  "blocked",
  "cancelled",
  "completed",
  "failed",
] as const;

export function WarRoom({ ctx }: { ctx: ViewContext }) {
  const [specialty, setSpecialty] = useState("");
  const [status, setStatus] = useState("");
  const [live, setLive] = useState(true);
  const [streamEvents, setStreamEvents] = useState<WarRoomEvent[]>([]);
  const [revokedReason, setRevokedReason] = useState<string | null>(null);
  const specId = useId();
  const statusId = useId();

  const query = useQuery({
    queryKey: ["war-room", ctx.org, ctx.project, specialty, status],
    queryFn: () => {
      const params = new URLSearchParams({ org_id: ctx.org, limit: "50" });
      if (specialty) params.set("specialty", specialty);
      if (status) params.set("status", status);
      return api<Models["WarRoomEventList"]>(
        `/projects/${ctx.project}/war-room/events?${params.toString()}`,
      );
    },
    enabled: Boolean(ctx.org && ctx.project),
  });

  useEffect(() => {
    setStreamEvents([]);
    setRevokedReason(null);
    if (!live || !ctx.org || !ctx.project || typeof EventSource === "undefined") {
      return;
    }
    const url = `/api/v1/projects/${ctx.project}/war-room/stream?org_id=${encodeURIComponent(ctx.org)}`;
    const source = new EventSource(url, { withCredentials: true });
    source.addEventListener("control_revoked", (evt) => {
      try {
        const parsed = JSON.parse((evt as MessageEvent).data) as { reason?: string };
        setRevokedReason(parsed.reason ?? "control_revoked");
      } catch {
        setRevokedReason("control_revoked");
      }
      source.close();
    });
    source.onmessage = (evt) => {
      try {
        const item = JSON.parse(evt.data) as WarRoomEvent;
        setStreamEvents((prev) => (prev.some((e) => e.seq === item.seq) ? prev : [...prev, item]));
      } catch {
        // Ignore malformed heartbeat frames
      }
    };
    return () => {
      source.close();
    };
  }, [ctx.org, ctx.project, live]);

  const baseItems = query.data?.items ?? [];
  const merged = [...baseItems, ...streamEvents.filter((item) => !baseItems.some((b) => b.seq === item.seq))];
  const filtered = merged.filter(
    (item) => (!specialty || item.specialty === specialty) && (!status || item.status === status),
  );
  const halted = Boolean(query.data?.halted || revokedReason);

  return (
    <div className="section-stack">
      <Card>
        <div className="panel-title">
          <h2>
            <Radio size={18} aria-hidden /> War Room — Observabilidad en tiempo real
          </h2>
          <div className="hero-actions">
            <Button onClick={() => setLive((v) => !v)} aria-pressed={live}>
              {live ? <Pause size={15} aria-hidden /> : <Play size={15} aria-hidden />}{" "}
              {live ? "Pausar feed" : "Reanudar feed"}
            </Button>
            <Button onClick={() => { void query.refetch(); }}>
              <RefreshCw size={15} aria-hidden /> Actualizar
            </Button>
          </div>
        </div>
        <p>
          Supervisa las nueve especialidades, trazabilidad por correlación, consumo de presupuestos y
          decisiones humanas sin exponer razonamientos internos ni evidencias sensibles.
        </p>

        {halted && (
          <div className="notice" role="alert">
            <p>
              Operación detenida por Kill Switch ({revokedReason ?? "stop_active"}). El stream de eventos
              fue cerrado de forma segura (fail-closed).
            </p>
          </div>
        )}

        <div className="selectors" style={{ marginTop: "1rem" }}>
          <div className="select-field">
            <label htmlFor={specId}>Especialidad</label>
            <select id={specId} value={specialty} onChange={(e) => setSpecialty(e.target.value)}>
              {SPECIALTIES.map((item) => (
                <option key={item || "all"} value={item}>
                  {item ? item.toUpperCase() : "Todas las especialidades"}
                </option>
              ))}
            </select>
          </div>
          <div className="select-field">
            <label htmlFor={statusId}>Estado</label>
            <select id={statusId} value={status} onChange={(e) => setStatus(e.target.value)}>
              {STATUSES.map((item) => (
                <option key={item || "all"} value={item}>
                  {item || "Todos los estados"}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      <Card>
        <h3>Línea temporal de eventos</h3>
        {query.isPending && <p role="status">Cargando eventos del War Room…</p>}
        {query.isError && (
          <div className="notice" role="alert">
            <p>No se pudieron consultar los eventos del War Room.</p>
          </div>
        )}
        {!query.isPending && !query.isError && filtered.length === 0 ? (
          <Empty>No hay eventos registrados para los filtros seleccionados.</Empty>
        ) : (
          <div className="table-wrap" role="region" aria-label="Eventos de War Room" tabIndex={0}>
            <table aria-live="polite">
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Especialidad</th>
                  <th scope="col">Evento</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Correlación</th>
                  <th scope="col">Fecha (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">{item.seq}</th>
                    <td>{item.specialty}</td>
                    <td>
                      <code>{item.event_type}</code>
                    </td>
                    <td>
                      <Status state={item.status} />
                    </td>
                    <td>
                      <code>{item.correlation_id.slice(0, 8)}</code>
                    </td>
                    <td>{new Date(item.occurred_at).toISOString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
