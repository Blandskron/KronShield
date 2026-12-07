"""Build a local HTML report from previously captured audit data."""

import os
from pathlib import Path

import typer

from kronshield.application.redaction import redact_summary_payload
from kronshield.application.report_input import read_saved_audit
from kronshield.core import settings
from kronshield.gpt import client, summarize
from kronshield.reports.report_html import generate_audit_html_report


app = typer.Typer(help="Genera reportes visuales desde auditorías guardadas.")


@app.command("generate")
def generate(
    input_file: Path = typer.Option(..., "--input", "-i", exists=True, dir_okay=False, readable=True),
    with_ai: bool = typer.Option(False, "--with-ai", help="Envía tipo y detalle redactados de los hallazgos a Groq (EE. UU.)."),
    confirm_external_ai: bool = typer.Option(
        False,
        "--confirm-external-ai",
        help="Confirma explícitamente la transferencia internacional de datos redactados hacia Groq (EE. UU.).",
    ),
):
    try:
        audit = read_saved_audit(input_file)
    except (OSError, ValueError):
        typer.echo("Entrada inválida. Se espera un JSON de auditoría válido de hasta 1 MiB.", err=True)
        raise typer.Exit(2) from None

    summary = None
    ai_metadata = None
    if with_ai:
        if not (confirm_external_ai or os.getenv("PENTEST_AGENT_ALLOW_EXTERNAL_AI") == "1"):
            typer.echo(
                "Transferencia externa bloqueada por defecto: --with-ai envía hallazgos redactados a Groq (EE. UU.). "
                "Confirma explícitamente con --confirm-external-ai o PENTEST_AGENT_ALLOW_EXTERNAL_AI=1.",
                err=True,
            )
            raise typer.Exit(2)
        sanitized, _ = redact_summary_payload(audit.summary_input())
        try:
            client.init()
            summary = summarize.generate_summary(sanitized)
        except Exception:
            typer.echo("No se pudo obtener el resumen de Groq. Revisa la configuración del proveedor.", err=True)
            raise typer.Exit(5) from None
        cfg = settings.llm()
        ai_metadata = {
            "provider": str(cfg.get("provider", "groq")),
            "model": str(cfg.get("model", "openai/gpt-oss-120b")),
            "human_oversight": "unreviewed-draft",
        }

    try:
        output = generate_audit_html_report(audit, summary, ai_metadata=ai_metadata)
    except (OSError, ValueError, RuntimeError):
        typer.echo("No se pudo publicar el informe en el directorio results.", err=True)
        raise typer.Exit(5) from None
    typer.echo(f"Reporte HTML generado en: {output}")
