"""Offline CLI commands for Chain of Custody manifest verification (EVO-C3-02)."""

import json
from pathlib import Path
from typing import Annotated

import typer

from kronshield.application.custody_manifest import verify_manifest_bundle

app = typer.Typer(help="Verificación offline de manifiestos de cadena de custodia.")


@app.command("verify-manifest")
def verify_manifest(
    manifest: Annotated[Path, typer.Option("--manifest", "-m", help="Ruta al archivo manifest-v1.json firmado.")],
    public_key: Annotated[Path, typer.Option("--public-key", "-k", help="Ruta a la clave pública Ed25519 en PEM.")],
    key_id: Annotated[str | None, typer.Option("--key-id", help="Identificador de clave pública (opcional).")] = None,
    artifact: Annotated[
        list[Path] | None,
        typer.Option("--artifact", "-a", help="Archivo de evidencia/reporte local a verificar por SHA-256."),
    ] = None,
) -> None:
    """Verifica criptográficamente un manifiesto de custodia sin acceso a la base de datos ni red."""
    try:
        bundle_data = json.loads(manifest.read_text(encoding="utf-8"))
        pub_pem = public_key.read_bytes()
    except (OSError, ValueError) as exc:
        typer.echo(json.dumps({"verified": False, "errors": [f"read_error:{type(exc).__name__}"]}))
        raise typer.Exit(code=2) from None

    effective_key_id = key_id or (
        bundle_data.get("signature", {}).get("key_id") if isinstance(bundle_data, dict) else None
    ) or "sign-v1"

    artifacts_map: dict[str, bytes] | None = None
    if artifact:
        artifacts_map = {}
        for path in artifact:
            try:
                artifacts_map[path.name] = path.read_bytes()
            except OSError:
                typer.echo(json.dumps({"verified": False, "errors": [f"artifact_unreadable:{path.name}"]}))
                raise typer.Exit(code=2) from None

    ok, errors = verify_manifest_bundle(
        bundle_data,
        {effective_key_id: pub_pem},
        artifact_bytes=artifacts_map,
    )
    payload = {
        "verified": ok,
        "key_id": effective_key_id,
        "manifest_sha256": (
            bundle_data.get("signature", {}).get("manifest_sha256") if isinstance(bundle_data, dict) else None
        ),
        "errors": errors,
    }
    typer.echo(json.dumps(payload, sort_keys=True, ensure_ascii=False))
    if not ok:
        raise typer.Exit(code=2)
