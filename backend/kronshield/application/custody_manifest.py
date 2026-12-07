"""Offline-verifiable Chain of Custody manifests (JCS RFC 8785 + Ed25519 signatures) (EVO-C3-02)."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Annotated, Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
KeyId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

ArtifactLineage = Literal[
    "original_encrypted",
    "redacted_projection",
    "derived_conclusion",
    "defensive_artifact_draft",
    "published_report",
]


def canonical_jcs(value: dict) -> bytes:
    """Serialize a JSON object deterministically (RFC 8785 JCS-compatible for UTF-8/int/bool/str)."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class ManifestArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    digest: Digest
    lineage: ArtifactLineage
    parent_digest: Digest | None = None
    media_type: Annotated[str, StringConstraints(min_length=1, max_length=128)] = "application/octet-stream"
    size_bytes: int = Field(ge=0)


class CustodyManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["manifest-v1"] = "manifest-v1"
    manifest_id: UUID = Field(default_factory=uuid4)
    org_id: UUID
    project_id: UUID
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    signing_key_id: KeyId
    artifacts: list[ManifestArtifact] = Field(min_length=1)
    custody_head_hash: Digest
    custody_event_count: int = Field(ge=0)
    timestamp_authority: Literal["local-signed", "rfc3161-opt-in"] = "local-signed"


class ManifestSignature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["Ed25519"] = "Ed25519"
    key_id: KeyId
    manifest_sha256: Digest
    value: Annotated[str, StringConstraints(min_length=16, max_length=256)]


class SignedManifestBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest: CustodyManifest
    signature: ManifestSignature


class ManifestSigner:
    """Sign custody manifests with Ed25519 and support key rotation via key_id."""

    def __init__(self, private_key: Ed25519PrivateKey, *, key_id: str = "sign-v1") -> None:
        if not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError("Invalid signing key_id")
        self.key_id = key_id
        self._private_key = private_key

    @classmethod
    def generate(cls, *, key_id: str = "sign-v1") -> "ManifestSigner":
        return cls(Ed25519PrivateKey.generate(), key_id=key_id)

    @classmethod
    def from_pem(cls, pem_bytes: bytes, *, key_id: str = "sign-v1") -> "ManifestSigner":
        key = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Expected an Ed25519 private key")
        return cls(key, key_id=key_id)

    def private_pem(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def sign(self, manifest: CustodyManifest) -> dict:
        if manifest.signing_key_id != self.key_id:
            raise ValueError("Manifest signing_key_id does not match active signer key_id")
        manifest_dict = manifest.model_dump(mode="json")
        canonical = canonical_jcs(manifest_dict)
        digest = sha256(canonical).hexdigest()
        raw_sig = self._private_key.sign(canonical)
        encoded_sig = urlsafe_b64encode(raw_sig).decode("ascii").rstrip("=")
        bundle = SignedManifestBundle.model_validate(
            {
                "manifest": manifest_dict,
                "signature": {
                    "algorithm": "Ed25519",
                    "key_id": self.key_id,
                    "manifest_sha256": digest,
                    "value": encoded_sig,
                },
            }
        )
        return bundle.model_dump(mode="json")


def load_public_key(key_or_pem: bytes | Ed25519PublicKey) -> Ed25519PublicKey:
    if isinstance(key_or_pem, Ed25519PublicKey):
        return key_or_pem
    loaded = serialization.load_pem_public_key(key_or_pem)
    if not isinstance(loaded, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key")
    return loaded


def verify_manifest_bundle(
    bundle_data: dict,
    public_keys: dict[str, bytes | Ed25519PublicKey],
    *,
    artifact_bytes: dict[str, bytes] | None = None,
) -> tuple[bool, list[str]]:
    """
    Independently verify a signed custody manifest offline (no DB required).

    Checks:
    1. Strict schema compliance (extra=forbid)
    2. Manifest canonical JCS SHA-256 integrity
    3. Ed25519 authenticity against keyring[key_id]
    4. Optional SHA-256 verification of supplied artifact byte payloads
    """
    errors: list[str] = []
    try:
        bundle = SignedManifestBundle.model_validate(bundle_data)
    except Exception:
        return False, ["invalid_manifest_schema"]

    manifest_raw = bundle_data.get("manifest")
    if not isinstance(manifest_raw, dict):
        return False, ["invalid_manifest_schema"]

    canonical = canonical_jcs(manifest_raw)
    computed_sha = sha256(canonical).hexdigest()
    if computed_sha != bundle.signature.manifest_sha256:
        errors.append("manifest_digest_mismatch")

    if bundle.manifest.signing_key_id != bundle.signature.key_id:
        errors.append("signing_key_id_mismatch")

    key_entry = public_keys.get(bundle.signature.key_id)
    if key_entry is None:
        errors.append("unknown_signing_key_id")
    else:
        try:
            pub = load_public_key(key_entry)
            padded = bundle.signature.value + ("=" * ((4 - len(bundle.signature.value) % 4) % 4))
            sig_bytes = urlsafe_b64decode(padded.encode("ascii"))
            pub.verify(sig_bytes, canonical)
        except (InvalidSignature, ValueError):
            errors.append("invalid_ed25519_signature")

    if artifact_bytes is not None:
        expected_by_name = {art.name: art for art in bundle.manifest.artifacts}
        for name, payload in artifact_bytes.items():
            art = expected_by_name.get(name)
            if art is None:
                errors.append(f"unexpected_artifact:{name}")
                continue
            if len(payload) != art.size_bytes:
                errors.append(f"artifact_size_mismatch:{name}")
            if sha256(payload).hexdigest() != art.digest:
                errors.append(f"artifact_digest_mismatch:{name}")

    return len(errors) == 0, errors
