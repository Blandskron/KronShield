"""Cycle 3 tests: Chain of Custody hash ledger, Ed25519 JCS manifests, and offline CLI verification (EVO-C3-01/02)."""

from hashlib import sha256
import json
from pathlib import Path
from uuid import uuid4

from typer.testing import CliRunner

from adapters.api.contract import SCHEMA_REVISION
from application.custody_manifest import (
    CustodyManifest,
    ManifestArtifact,
    ManifestSigner,
    canonical_jcs,
    verify_manifest_bundle,
)
from cli.entrypoint import app as cli_app
from infra.custody import GENESIS_HASH, _sanitize_metadata, compute_custody_hash, verify_custody_chain


def test_custody_chain_verifies_multi_lineage_sequence_and_detects_tamper():
    org_id, project_id, actor_id = uuid4(), uuid4(), uuid4()
    orig_digest = "a" * 64
    redacted_digest = "b" * 64

    events = []
    prev = GENESIS_HASH
    steps = [
        ("ingested", "original_encrypted", None, {"source": "sarif-v1"}),
        ("projected_redacted", "redacted_projection", orig_digest, {"redactions": 2}),
        ("analyzed", "derived_conclusion", redacted_digest, {"mode": "yellow"}),
        ("exported", "published_report", redacted_digest, {"format": "html"}),
        ("disposed", "original_encrypted", None, {"reason": "retention_elapsed"}),
    ]
    for seq, (action, lineage, parent, meta) in enumerate(steps, start=1):
        event_hash = compute_custody_hash(
            org_id=org_id,
            project_id=project_id,
            evidence_digest=orig_digest,
            seq=seq,
            action=action,
            artifact_lineage=lineage,
            parent_digest=parent,
            actor_id=actor_id,
            metadata=meta,
            prev_hash=prev,
        )
        events.append({
            "org_id": org_id,
            "project_id": project_id,
            "evidence_digest": orig_digest,
            "seq": seq,
            "action": action,
            "artifact_lineage": lineage,
            "parent_digest": parent,
            "actor_id": actor_id,
            "metadata_json": meta,
            "prev_hash": prev,
            "event_hash": event_hash,
        })
        prev = event_hash

    assert verify_custody_chain(events) is True

    # Tampering any single field breaks verification
    tampered_meta = [dict(e) for e in events]
    tampered_meta[2]["metadata_json"] = {"mode": "tampered"}
    assert verify_custody_chain(tampered_meta) is False

    # Reordering or dropping an event breaks verification
    assert verify_custody_chain([events[0], events[2]]) is False


def test_custody_metadata_sanitizer_scrubs_pii():
    cleaned = _sanitize_metadata({"note": "contact ops@example.invalid from 10.0.0.7"})
    assert "ops@example.invalid" not in cleaned["note"]
    assert "10.0.0.7" not in cleaned["note"]
    assert "[REDACTED:EMAIL]" in cleaned["note"]
    assert "[REDACTED:PRIVATE_IP]" in cleaned["note"]


def test_ed25519_manifest_signing_key_rotation_and_tamper_detection():
    signer_v1 = ManifestSigner.generate(key_id="sign-v1")
    signer_v2 = ManifestSigner.generate(key_id="sign-v2")
    keyring = {"sign-v1": signer_v1.public_pem(), "sign-v2": signer_v2.public_pem()}

    report_bytes = b"<html><body>KronShield Verified Report</body></html>"
    report_digest = sha256(report_bytes).hexdigest()
    manifest = CustodyManifest(
        org_id=uuid4(),
        project_id=uuid4(),
        signing_key_id="sign-v2",
        artifacts=[
            ManifestArtifact(
                name="report.html",
                digest=report_digest,
                lineage="published_report",
                parent_digest="c" * 64,
                media_type="text/html",
                size_bytes=len(report_bytes),
            )
        ],
        custody_head_hash="d" * 64,
        custody_event_count=4,
    )

    bundle = signer_v2.sign(manifest)
    ok, errors = verify_manifest_bundle(bundle, keyring, artifact_bytes={"report.html": report_bytes})
    assert ok is True
    assert errors == []

    # JCS canonicalization is order-independent
    assert canonical_jcs({"b": 1, "a": 2}) == canonical_jcs({"a": 2, "b": 1})

    # Tampering 1 byte in artifact fails closed
    bad_ok, bad_errors = verify_manifest_bundle(
        bundle, keyring, artifact_bytes={"report.html": report_bytes + b" "}
    )
    assert bad_ok is False
    assert "artifact_size_mismatch:report.html" in bad_errors
    assert "artifact_digest_mismatch:report.html" in bad_errors

    # Verifying with wrong key_id fails closed
    wrong_key_ok, wrong_key_errors = verify_manifest_bundle(bundle, {"sign-v2": signer_v1.public_pem()})
    assert wrong_key_ok is False
    assert "invalid_ed25519_signature" in wrong_key_errors

    # Tampering manifest metadata fails closed
    tampered_bundle = json.loads(json.dumps(bundle))
    tampered_bundle["manifest"]["custody_event_count"] = 99
    t_ok, t_errors = verify_manifest_bundle(tampered_bundle, keyring)
    assert t_ok is False
    assert "manifest_digest_mismatch" in t_errors
    assert "invalid_ed25519_signature" in t_errors


def test_cli_evidence_verify_manifest_offline(tmp_path):
    signer = ManifestSigner.generate(key_id="sign-v1")
    artifact_path = tmp_path / "evidence.json"
    artifact_bytes = b'{"observations":[]}'
    artifact_path.write_bytes(artifact_bytes)

    manifest = CustodyManifest(
        org_id=uuid4(),
        project_id=uuid4(),
        signing_key_id="sign-v1",
        artifacts=[
            ManifestArtifact(
                name="evidence.json",
                digest=sha256(artifact_bytes).hexdigest(),
                lineage="redacted_projection",
                media_type="application/json",
                size_bytes=len(artifact_bytes),
            )
        ],
        custody_head_hash="e" * 64,
        custody_event_count=2,
    )
    manifest_path = tmp_path / "manifest-v1.json"
    pub_path = tmp_path / "signing.pub"
    manifest_path.write_text(json.dumps(signer.sign(manifest), indent=2), encoding="utf-8")
    pub_path.write_bytes(signer.public_pem())

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "evidence",
            "verify-manifest",
            "--manifest",
            str(manifest_path),
            "--public-key",
            str(pub_path),
            "--artifact",
            str(artifact_path),
        ],
    )
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.output)
    assert parsed["verified"] is True
    assert parsed["errors"] == []

    # Mutate artifact -> CLI must exit with code 2
    artifact_path.write_bytes(b'{"observations":["tampered"]}')
    bad_res = runner.invoke(
        cli_app,
        [
            "evidence",
            "verify-manifest",
            "--manifest",
            str(manifest_path),
            "--public-key",
            str(pub_path),
            "--artifact",
            str(artifact_path),
        ],
    )
    assert bad_res.exit_code == 2
    assert json.loads(bad_res.output)["verified"] is False


def test_migration_0026_chain_of_custody_alignment():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0026_chain_of_custody.py").read_text(encoding="utf-8")
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")

    assert SCHEMA_REVISION == "0026_chain_of_custody"
    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    assert "evidence_custody_event:" in catalog
    assert "prevent_custody_mutation" in mig
    assert "FORCE ROW LEVEL SECURITY" in mig
    assert "next_custody_chain_head" in mig
