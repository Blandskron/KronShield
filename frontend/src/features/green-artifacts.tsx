import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, ShieldPlus, XCircle } from "lucide-react";
import { useId, useState } from "react";
import { api, type Models } from "../api";
import { Empty, Status } from "../records";
import { Button, Card } from "../ui";
import type { ViewContext } from "./administration";

const KINDS = ["", "sigma_rule", "waf_secrule", "nginx_config", "hardening_policy"] as const;

export function GreenArtifacts({ ctx }: { ctx: ViewContext }) {
  const cache = useQueryClient();
  const [kindFilter, setKindFilter] = useState("");
  const kindId = useId();
  const canDecide = ctx.permissions.includes("analyses:publish");

  const query = useQuery({
    queryKey: ["green-artifacts", ctx.org, ctx.project, kindFilter],
    queryFn: () => {
      const params = new URLSearchParams({ org_id: ctx.org, limit: "50" });
      if (kindFilter) params.set("artifact_kind", kindFilter);
      return api<Models["DefensiveArtifactList"]>(
        `/projects/${ctx.project}/defensive-artifacts?${params.toString()}`,
      );
    },
    enabled: Boolean(ctx.org && ctx.project),
  });

  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      api<Models["DefensiveArtifactOutput"]>(
        `/projects/${ctx.project}/defensive-artifacts/${id}/decision?org_id=${encodeURIComponent(ctx.org)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": ctx.csrf ?? "" },
          body: JSON.stringify({
            decision,
            reason: decision === "approved" ? "Aprobado tras revision sintactica y semantica" : "Rechazado por revisor",
          }),
        },
      ),
    onSuccess: () => {
      void cache.invalidateQueries({ queryKey: ["green-artifacts", ctx.org, ctx.project] });
    },
  });

  const items = query.data?.items ?? [];

  return (
    <div className="section-stack">
      <Card>
        <div className="panel-title">
          <h2>
            <ShieldPlus size={18} aria-hidden /> GREEN Team — Artefactos Defensivos
          </h2>
        </div>
        <p>
          Propuestas offline de reglas Sigma, WAF SecLang, configuraciones Nginx y hardening mapeadas a
          MITRE D3FEND. Permanecen en <code>draft</code> hasta aprobación humana (4 ojos) y{" "}
          <strong>nunca se despliegan automáticamente</strong>.
        </p>
        <div className="selectors" style={{ marginTop: "1rem" }}>
          <div className="select-field">
            <label htmlFor={kindId}>Tipo de artefacto</label>
            <select id={kindId} value={kindFilter} onChange={(e) => setKindFilter(e.target.value)}>
              {KINDS.map((k) => (
                <option key={k || "all"} value={k}>
                  {k || "Todos los tipos"}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      <Card>
        <h3>Artefactos sintetizados</h3>
        {query.isPending && <p role="status">Cargando artefactos defensivos…</p>}
        {query.isError && (
          <div className="notice" role="alert">
            <p>No se pudieron consultar los artefactos defensivos.</p>
          </div>
        )}
        {decide.isError && (
          <div className="notice" role="alert">
            <p>No se pudo registrar la decisión (se requiere separación de cuatro ojos).</p>
          </div>
        )}
        {!query.isPending && !query.isError && items.length === 0 ? (
          <Empty>No hay artefactos defensivos generados en este proyecto.</Empty>
        ) : (
          <div className="table-wrap" role="region" aria-label="Artefactos defensivos GREEN" tabIndex={0}>
            <table>
              <thead>
                <tr>
                  <th scope="col">Tipo</th>
                  <th scope="col">Título</th>
                  <th scope="col">D3FEND</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Acciones</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">
                      <code>{item.artifact_kind}</code>
                    </th>
                    <td>{item.title}</td>
                    <td>{item.mitre_d3fend_ids.join(", ")}</td>
                    <td>
                      <Status state={item.status} />
                    </td>
                    <td>
                      <div className="hero-actions">
                        {canDecide && item.status === "draft" && (
                          <>
                            <Button
                              disabled={decide.isPending}
                              onClick={() => decide.mutate({ id: item.id, decision: "approved" })}
                            >
                              <CheckCircle2 size={14} aria-hidden /> Aprobar
                            </Button>
                            <Button
                              disabled={decide.isPending}
                              onClick={() => decide.mutate({ id: item.id, decision: "rejected" })}
                            >
                              <XCircle size={14} aria-hidden /> Rechazar
                            </Button>
                          </>
                        )}
                        {item.status === "approved" && (
                          <Button asChild>
                            <a
                              href={`/api/v1/projects/${ctx.project}/defensive-artifacts/${item.id}/export?org_id=${encodeURIComponent(ctx.org)}`}
                              download
                            >
                              <Download size={14} aria-hidden /> Exportar
                            </a>
                          </Button>
                        )}
                      </div>
                    </td>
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
