import re
from html import escape

from kronshield.application.report_input import SavedAudit
from kronshield.domain.models import FindingConfidence, FindingStatus
from kronshield.infra.artifacts import publish_report


_STATUS_LABELS = {
    FindingStatus.OBSERVED: "Observación",
    FindingStatus.SUSPECTED: "Sospecha",
    FindingStatus.INCONCLUSIVE: "Inconcluso",
}
_CONFIDENCE_LABELS = {FindingConfidence.LOW: "Baja", FindingConfidence.MEDIUM: "Media"}


def _inline(text: str) -> str:
    """Render the supported inline Markdown on escaped text."""
    text = escape(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"`(.+?)`", r"<code>\1</code>", text)
    return text


def _render_body(body: str) -> str:
    """Render a block of Markdown (paragraphs + bullet/numbered lists) to HTML."""
    html_parts = []
    list_buffer = []

    def flush_list():
        if list_buffer:
            items = "".join(f"<li>{_inline(i)}</li>" for i in list_buffer)
            html_parts.append(f"<ul>{items}</ul>")
            list_buffer.clear()

    for raw in body.split("\n"):
        line = raw.strip()
        if not line:
            flush_list()
            continue
        m = re.match(r"^(?:[-*]|\d+[\.\)])\s+(.*)$", line)
        if m:
            list_buffer.append(m.group(1))
        else:
            flush_list()
            html_parts.append(f"<p>{_inline(line)}</p>")
    flush_list()
    return "\n".join(html_parts)


def _render_markdown(content: str) -> str:
    # Parse line by line so that headings are detected only at the start of a
    # line (avoids "### " being mistaken for a "## " section).
    blocks = []
    buffer: list[str] = []

    def flush_buffer():
        text = "\n".join(buffer).strip()
        if text:
            blocks.append(_render_body(text))
        buffer.clear()

    for line in content.strip().splitlines():
        stripped = line.strip()
        if stripped.startswith("### "):
            flush_buffer()
            blocks.append(f"<h3>{_inline(stripped[4:].strip())}</h3>")
        elif stripped.startswith("## "):
            flush_buffer()
            blocks.append(f"<h2>{_inline(stripped[3:].strip())}</h2>")
        elif stripped.startswith("# "):
            flush_buffer()
            blocks.append(f"<h2>{_inline(stripped[2:].strip())}</h2>")
        else:
            buffer.append(line)
    flush_buffer()
    return "\n".join(blocks)


def _ai_meta_tags(ai_metadata: dict[str, str] | None) -> str:
    if not ai_metadata:
        return ""
    lines = ['    <meta name="ai-generated" content="true">']
    for key, meta_name in (
        ("provider", "ai-provider"),
        ("model", "ai-model"),
        ("human_oversight", "ai-human-oversight"),
    ):
        value = ai_metadata.get(key)
        if value:
            lines.append(f'    <meta name="{meta_name}" content="{escape(str(value), quote=True)}">')
    return "\n" + "\n".join(lines)


def _ai_disclosure_banner(ai_metadata: dict[str, str]) -> str:
    provider = escape(str(ai_metadata.get("provider", "externo")))
    model = escape(str(ai_metadata.get("model", "no especificado")))
    oversight = ai_metadata.get("human_oversight", "unreviewed-draft")
    if oversight == "approved-by-reviewer":
        oversight_text = "Revisado y aprobado por un revisor humano antes de su publicación."
    else:
        oversight_text = "Borrador asistido por IA pendiente de revisión humana."
    return (
        '<aside class="ai-notice" role="note">'
        "<strong>Aviso de transparencia IA (EU AI Act Art. 50):</strong> "
        "Este informe contiene contenido asistido por inteligencia artificial "
        f"(proveedor: <code>{provider}</code>, modelo: <code>{model}</code>). "
        f"{oversight_text}"
        "</aside>"
    )


def _document(target: str, body_html: str, *, heading: str = "Informe Técnico de Auditoría",
              subject_label: str = "Objetivo", title: str = "Informe de Auditoría",
              ai_metadata: dict[str, str] | None = None) -> str:
    label = escape(target)
    ai_meta = _ai_meta_tags(ai_metadata)
    ai_style = (
        "\n        .ai-notice { background: #f4f7fb; border-left: 4px solid #0055a5; padding: .75em 1em; margin: 1em 0; }"
        if ai_metadata
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta http-equiv="Content-Security-Policy"
          content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">{ai_meta}
    <title>{escape(title)} - {label}</title>
    <style>
        body {{ font-family: Arial, Helvetica, sans-serif; margin: 2em; background: #fefefe; color: #333; }}
        h1 {{ text-align: center; color: #004080; }}
        h2 {{ color: #0055a5; border-bottom: 1px solid #ccc; margin-top: 1.5em; padding-bottom: .2em; }}
        h3 {{ color: #003366; margin-top: 1em; }}
        p {{ line-height: 1.6; }}
        ul {{ line-height: 1.6; }}
        code {{ background: #f2f2f2; padding: 1px 4px; border-radius: 3px; font-family: Consolas, monospace; }}
        .target {{ text-align: center; overflow-wrap: anywhere; }}{ai_style}
        p, code, dd, td {{ overflow-wrap: anywhere; }}
        dt {{ font-weight: bold; margin-top: .65em; }}
        dd {{ margin-left: 0; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ text-align: left; border-bottom: 1px solid #ddd; padding: .4em; }}
        .container {{ max-width: 820px; margin: auto; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>{escape(heading)}</h1>
        <p class="target">{escape(subject_label)}: {label}</p>
{body_html}
    </div>
</body>
</html>"""


def generate_html_report(content: str, domain: str) -> str:
    """Publish the supported Markdown with the supplied label displayed as text."""
    return str(publish_report(_document(domain, _render_markdown(content)), "html"))


def _classification_banner(label: str = "CONFIDENCIAL · USO AUTORIZADO") -> str:
    return (
        '<p class="classification-banner" role="note">'
        f"<strong>Clasificación:</strong> {escape(label)} — "
        "No redistribuir fuera del alcance autorizado."
        "</p>"
    )


def generate_audit_html_report(
    audit: SavedAudit,
    summary: str | None = None,
    *,
    ai_metadata: dict[str, str] | None = None,
) -> str:
    """Publish a deterministic report of the saved observations."""
    blocks = [
        _classification_banner(),
        "<h2>Hallazgos registrados</h2>",
        f"<p>Total de registros: {len(audit.findings)}</p>",
    ]
    for index, finding in enumerate(audit.findings, 1):
        blocks.append(f"<h3>{index}. {escape(finding.type)}</h3>")
        if finding.status is not None:
            blocks.append(f"<p>Estado: {_STATUS_LABELS[finding.status]}</p>")
        if finding.confidence is not None:
            blocks.append(f"<p>Confianza: {_CONFIDENCE_LABELS[finding.confidence]}</p>")
        blocks.append(f"<p>{escape(finding.detail)}</p>")
        if finding.url:
            blocks.append(f"<p>Ubicación: {escape(finding.url)}</p>")
        if finding.payload:
            blocks.append(f"<p>Valor de prueba: <code>{escape(finding.payload)}</code></p>")
        if finding.extra and finding.extra.missing_security_headers:
            headers = ", ".join(finding.extra.missing_security_headers)
            blocks.append(f"<p>Cabeceras ausentes: {escape(headers)}</p>")
        if finding.extra and finding.extra.signatures:
            signatures = ", ".join(finding.extra.signatures)
            blocks.append(f"<p>Firmas de error: {escape(signatures)}</p>")
    effective_ai = None
    if summary:
        effective_ai = ai_metadata or {
            "provider": "external-llm",
            "model": "unspecified",
            "human_oversight": "unreviewed-draft",
        }
        blocks.extend((
            "<h2>Resumen asistido por IA</h2>",
            _ai_disclosure_banner(effective_ai),
            _render_markdown(summary),
        ))
    return str(publish_report(_document(audit.url, "\n".join(blocks), ai_metadata=effective_ai), "html"))


def render_scope_review_report(plan: dict, assessment_label: str) -> str:
    """Render a deterministic HTML report from the saved review snapshot."""
    authorization = plan["authorization"]

    def fields(pairs):
        return "\n".join(f"<dt>{escape(label)}</dt><dd>{escape(str(value))}</dd>" for label, value in pairs)

    metadata = (
        ("Evaluación", assessment_label), ("Organización", plan["org_id"]), ("Proyecto", plan["project_id"]),
        ("Revisión registrada", plan["checked_at"]), ("Estado", plan["status"]), ("SHA-256 del plan", plan["hash"]),
    )
    mandate = (
        ("Autorización", authorization["id"]), ("Revisión", authorization["revision"]),
        ("Estado al revisar", authorization["status"]), ("Vigente desde", authorization["valid_from"]),
        ("Vigente hasta", authorization["valid_until"]), ("SHA-256 del mandato", authorization["document_digest"]),
    )
    denials = "".join(f"<li>{escape(reason)}</li>" for reason in plan["denials"])
    denial_list = f"<ul>{denials}</ul>" if denials else "<p>Sin motivos registrados.</p>"
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(str(field))}</td>" for field in (
            item["canonical_address"], item["environment"], item["version"], item["reason"], item["rule_id"] or "—",
        )) + "</tr>"
        for item in plan["targets"]
    )
    body = (
        "<p>Simulación de alcance. Ejecución deshabilitada.</p>"
        f"<h2>Registro de la revisión</h2><dl>{fields(metadata)}</dl>"
        f"<h2>Autorización revisada</h2><dl>{fields(mandate)}</dl>"
        f"<h2>Motivos de bloqueo</h2>{denial_list}"
        "<h2>Activos revisados</h2><table><thead><tr>"
        "<th scope='col'>Dirección</th><th scope='col'>Entorno</th><th scope='col'>Versión</th>"
        "<th scope='col'>Resultado</th><th scope='col'>Regla</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )
    return _document(str(plan["id"]), body, heading="Informe de revisión de alcance",
                     subject_label="Plan", title="Revisión de alcance")


def render_analysis_report(publication: dict) -> str:
    """Render the frozen offline publication with plain-text evidence references."""
    def fields(pairs):
        return "\n".join(f"<dt>{escape(label)}</dt><dd>{escape(str(value))}</dd>" for label, value in pairs)

    ai_models = [
        item["provenance"]["model"]["id"]
        for item in publication["approved"]
        if "model" in item.get("provenance", {})
    ]
    ai_metadata = (
        {
            "provider": "local-inference",
            "model": ", ".join(sorted(set(ai_models))),
            "human_oversight": "approved-by-reviewer",
        }
        if ai_models
        else None
    )

    metadata = (
        ("Plan", publication["plan_id"]), ("SHA-256 del plan", publication["plan_hash"]),
        ("SHA-256 del análisis", publication["snapshot_digest"]), ("Autor", publication["author_id"]),
        ("Publicó", publication["publisher_id"]), ("Publicación", publication["published_at"]),
        ("Modo", publication["mode_id"]), ("Versión del modo", publication["mode_version"]),
        ("Versión de selección", publication["selection_version"]), ("Plantilla", publication["template_version"]),
        ("Conclusiones rechazadas", publication["rejected"]),
    )
    body = [_classification_banner()]
    if ai_metadata is not None:
        body.append(_ai_disclosure_banner(ai_metadata))
    body.extend((f"<h2>Registro de publicación</h2><dl>{fields(metadata)}</dl>", "<h2>Conclusiones aprobadas</h2>"))
    if not publication["approved"]:
        body.append("<p>Sin conclusiones aprobadas.</p>")
    statuses = {"observed": "Observado", "missing": "No observado", "inconclusive": "Inconcluso"}
    for item in publication["approved"]:
        evidence = "".join(f"<li><code>{escape(digest)}</code></li>" for digest in item["citations"])
        proof = item["provenance"]
        triage = item.get("triage")
        status = "Sin datos de la fuente requerida" if triage and item["status"] == "inconclusive" else statuses[item["status"]]
        conclusion = [
            ("Estado", status), ("Revisor", item["reviewer_id"]),
            ("Motivo", item["reason"]), ("Decisión registrada", item["decided_at"]),
            ("Herramienta", proof["tool"]), ("Especialidad", proof["mode_id"]),
            ("Versión de especialidad", proof["mode_version"]),
        ]
        if item["observation"]:
            conclusion.append(("Control", item["observation"]["control"]))
        if triage:
            conclusion.extend((
                ("Regla", triage["rule_id"]), ("Lotes evaluados", triage["batches_evaluated"]),
                ("Eventos coincidentes", triage["matching_events"]),
            ))
        if "model" in proof:
            conclusion.extend((
                ("Política", proof["policy_version"]), ("Prompt", proof["prompt_version"]),
                ("Modelo", proof["model"]["id"]), ("SHA-256 del modelo", proof["model"]["digest"]),
            ))
        body.append(f"<h3>{escape(item['id'])}</h3><dl>{fields(conclusion)}</dl>")
        if matrix := item.get("coverage"):
            body.append("<h4>Cobertura de detección</h4><dl>" + fields((
                ("Escenario", matrix["scenario_id"]), ("Activo", matrix["target_id"]),
                ("Controles detectados", matrix["detected"]), ("Controles evaluados", matrix["evaluated"]),
            )) + "</dl>")
            labels = {"detected": "Detectado", "not_detected": "No detectado", "no_data": "Sin datos suficientes"}
            for row in matrix["rows"]:
                body.append(f"<h5>{escape(row['control_id'])}</h5><dl>" + fields((
                    ("Estado", labels[row["status"]]), ("Regla", row["rule_id"]),
                    ("Desde", row["window_start"]), ("Hasta", row["window_end"]),
                    ("SHA-256 de la evidencia", ", ".join(row["citations"]) or "Sin fuentes"),
                )) + "</dl>")
        if draft := item.get("code_review"):
            body.append("<h4>Revisión de código (ASVS / SSDF)</h4><dl>" + fields((
                ("Versión de mapeo", draft["mapping_version"]),
                ("Repositorio", draft["repository"]),
                ("Revisión", draft["revision"]),
                ("Hallazgos evaluados", len(draft["items"])),
            )) + "</dl>")
            for entry in draft["items"]:
                location = f"{entry['path']}:{entry['start_line']}" if entry.get("start_line") else entry["path"]
                body.append(f"<h5>{escape(entry['rule_id'])} ({escape(location)})</h5><dl>" + fields((
                    ("ASVS", entry["asvs_id"]), ("SSDF", entry["ssdf_id"]),
                    ("Estado de mapeo", entry["mapping_status"]),
                    ("Criterio", entry["review_criterion"]),
                    ("Limitación", entry["limitation"]),
                )) + "</dl>")
        if cards := item.get("learning_cards"):
            body.append("<h4>Fichas de aprendizaje (Orange Team)</h4>")
            for card in cards:
                body.append(f"<h5>{escape(card['control_id'])}</h5><dl>" + fields((
                    ("Audiencia", card["audience"]),
                    ("Objetivo", card["learning_objective"]),
                    ("Resumen desidentificado", card["deidentified_summary"]),
                    ("Ejercicio", card["exercise_prompt"]),
                )) + "</dl>")
        if remediations := item.get("remediations"):
            body.append("<h4>Comparación de remediación (Green Team)</h4>")
            for rec in remediations:
                body.append(f"<h5>{escape(rec['control_id'])}</h5><dl>" + fields((
                    ("Responsable", rec["owner"]),
                    ("Resultado", rec["outcome"]),
                    ("Revisión", rec["review_state"]),
                    ("Justificación", rec["rationale"]),
                )) + "</dl>")
        if continuity := item.get("continuity"):
            body.append("<h4>Simulación de continuidad (Black Team)</h4>")
            for rec in continuity:
                body.append(f"<h5>{escape(rec['scenario_id'])}</h5><dl>" + fields((
                    ("Responsable", rec["owner"]),
                    ("Estado final", rec["final_state"]),
                    ("RTO objetivo (min)", rec["rto_minutes"]),
                    ("Tiempo simulado (min)", rec["simulated_minutes"]),
                    ("Cumple RTO simulado", "Sí" if rec["rto_met_simulated"] else "No"),
                )) + "</dl>")
        if risk := item.get("risk_brief"):
            body.append("<h4>Resumen ejecutivo de riesgo (Gold Team · NIST CSF 2.0)</h4><dl>" + fields((
                ("Fecha de corte", risk["cutoff_date"]),
                ("Hallazgos revisados", risk["reviewed_total"]),
                ("Borradores excluidos", risk["excluded_drafts"]),
                ("Criticidad pendiente", risk["pending_criticality_count"]),
                ("Funciones CSF", ", ".join(f"{k}: {v}" for k, v in risk["by_csf_function"].items()) or "Sin datos"),
            )) + "</dl>")
        if evidence and not matrix:
            body.append(f"<h4>Referencias de evidencia</h4><ul>{evidence}</ul>")
    return _document(publication["analysis_id"], "\n".join(body), heading="Informe de análisis offline",
                     subject_label="Análisis", title="Análisis offline", ai_metadata=ai_metadata)
