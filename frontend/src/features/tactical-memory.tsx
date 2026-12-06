import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Brain, CheckCircle2, XCircle } from "lucide-react";
import { useId, useState } from "react";
import { api, type Models } from "../api";
import { Empty, Status } from "../records";
import { Button, Card } from "../ui";
import type { ViewContext } from "./administration";

const STATUSES = ["", "candidate", "verified", "revoked", "expired"] as const;

export function TacticalMemory({ ctx }: { ctx: ViewContext }) {
  const cache = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const statusId = useId();
  const canDecide = ctx.permissions.includes("analyses:publish");

  const query = useQuery({
    queryKey: ["tactical-memory", ctx.org, ctx.project, statusFilter],
    queryFn: () => {
      const params = new URLSearchParams({ org_id: ctx.org, limit: "50" });
      if (statusFilter) params.set("status", statusFilter);
      return api<Models["TacticalPatternList"]>(
        `/projects/${ctx.project}/tactical-memory?${params.toString()}`,
      );
    },
    enabled: Boolean(ctx.org && ctx.project),
  });

  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "verified" | "revoked" }) =>
      api<Models["TacticalPatternOutput"]>(
        `/projects/${ctx.project}/tactical-memory/${id}/decision?org_id=${encodeURIComponent(ctx.org)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": ctx.csrf ?? "" },
          body: JSON.stringify({
            decision,
            reason: decision === "verified" ? "Promoción aprobada tras revisión Zero-PII" : "Revocado por revisor",
          }),
        },
      ),
    onSuccess: () => {
      void cache.invalidateQueries({ queryKey: ["tactical-memory", ctx.org, ctx.project] });
    },
  });

  const items = query.data?.items ?? [];

  return (
    <div className="section-stack">
      <Card>
        <div className="panel-title">
          <h2>
            <Brain size={18} aria-hidden /> Memoria Táctica Zero-PII
          </h2>
        </div>
        <p>
          Patrones históricos redactados mediante DLP y aislados por organización y proyecto. Todo
          patrón nuevo nace en cuarentena (<code>candidate</code>) y requiere aprobación de cuatro ojos
          para pasar a <code>verified</code>.
        </p>
        <div className="selectors" style={{ marginTop: "1rem" }}>
          <div className="select-field">
            <label htmlFor={statusId}>Estado de cuarentena</label>
            <select id={statusId} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              {STATUSES.map((s) => (
                <option key={s || "all"} value={s}>
                  {s || "Todos los estados"}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      <Card>
        <h3>Patrones registrados</h3>
        {query.isPending && <p role="status">Cargando memoria táctica…</p>}
        {query.isError && (
          <div className="notice" role="alert">
            <p>No se pudo consultar la memoria táctica de este proyecto.</p>
          </div>
        )}
        {decide.isError && (
          <div className="notice" role="alert">
            <p>No se pudo registrar la decisión (recuerda la separación de cuatro ojos).</p>
          </div>
        )}
        {!query.isPending && !query.isError && items.length === 0 ? (
          <Empty>No hay patrones tácticos registrados para este filtro.</Empty>
        ) : (
          <div className="table-wrap" role="region" aria-label="Patrones de memoria táctica" tabIndex={0}>
            <table>
              <thead>
                <tr>
                  <th scope="col">Tipo</th>
                  <th scope="col">Especialidad</th>
                  <th scope="col">Clave</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Expira (UTC)</th>
                  {canDecide && <th scope="col">Revisión</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">
                      <code>{item.pattern_kind}</code>
                    </th>
                    <td>{item.specialty}</td>
                    <td>{item.fingerprint_key}</td>
                    <td>
                      <Status state={item.status} />
                    </td>
                    <td>{new Date(item.expires_at).toISOString().slice(0, 10)}</td>
                    {canDecide && (
                      <td>
                        <div className="hero-actions">
                          {item.status === "candidate" && (
                            <Button
                              disabled={decide.isPending}
                              onClick={() => decide.mutate({ id: item.id, decision: "verified" })}
                            >
                              <CheckCircle2 size={14} aria-hidden /> Aprobar
                            </Button>
                          )}
                          {item.status !== "revoked" && (
                            <Button
                              disabled={decide.isPending}
                              onClick={() => decide.mutate({ id: item.id, decision: "revoked" })}
                            >
                              <XCircle size={14} aria-hidden /> Revocar
                            </Button>
                          )}
                        </div>
                      </td>
                    )}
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
