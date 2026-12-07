"""Protect authorization documents and evidence projections before storing them in PostgreSQL."""

from base64 import b64decode
from binascii import Error as Base64Error
from hashlib import sha256
import json
from os import urandom
import re
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from kronshield.application.access import AccessError


MAX_DOCUMENT_SIZE = 1024 * 1024
DEFAULT_KEY_ID = "v1"
_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _decode_key(encoded_key: str) -> AESGCM:
    try:
        key = b64decode(encoded_key, validate=True)
    except (Base64Error, ValueError):
        key = b""
    if len(key) != 32:
        raise ValueError("PENTEST_AGENT_DOCUMENT_KEY must be a base64-encoded 32-byte key")
    return AESGCM(key)


def _validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ValueError("Document key_id must match ^[a-z0-9][a-z0-9_-]{0,31}$")
    return key_id


class DocumentCipher:
    def __init__(
        self,
        encoded_key: str,
        *,
        key_id: str = DEFAULT_KEY_ID,
        fallback_keys: dict[str, str] | None = None,
    ) -> None:
        self.active_key_id = _validate_key_id(key_id)
        ciphers: dict[str, AESGCM] = {}
        if fallback_keys:
            for prior_id, prior_encoded in fallback_keys.items():
                ciphers[_validate_key_id(prior_id)] = _decode_key(prior_encoded)
        active = _decode_key(encoded_key)
        ciphers[self.active_key_id] = active
        self._ciphers = ciphers
        self.cipher = active

    @classmethod
    def from_keyring(cls, active_key_id: str, keys: dict[str, str]) -> "DocumentCipher":
        active_id = _validate_key_id(active_key_id)
        if active_id not in keys:
            raise ValueError(f"Active key_id '{active_id}' not found in keyring")
        fallbacks = {k: v for k, v in keys.items() if k != active_id}
        return cls(keys[active_id], key_id=active_id, fallback_keys=fallbacks)

    @classmethod
    def from_env(
        cls,
        primary_key: str,
        *,
        active_key_id: str | None = None,
        keyring_json: str | None = None,
    ) -> "DocumentCipher":
        if keyring_json:
            try:
                parsed = json.loads(keyring_json)
            except ValueError as exc:
                raise ValueError("PENTEST_AGENT_DOCUMENT_KEYRING must be valid JSON") from exc
            if not isinstance(parsed, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
            ):
                raise ValueError("PENTEST_AGENT_DOCUMENT_KEYRING must map key_id strings to base64 keys")
            keys = {**parsed}
            chosen = active_key_id or DEFAULT_KEY_ID
            if primary_key and chosen not in keys:
                keys[chosen] = primary_key
            return cls.from_keyring(chosen, keys)
        return cls(primary_key, key_id=active_key_id or DEFAULT_KEY_ID)

    @staticmethod
    def _context(org_id: UUID, project_id: UUID, document_id: UUID, digest: str, key_id: str = DEFAULT_KEY_ID) -> bytes:
        base = org_id.bytes + project_id.bytes + document_id.bytes + bytes.fromhex(digest)
        if key_id == DEFAULT_KEY_ID:
            return b"pentest-agent:authorization:pdf:v1:" + base
        return b"pentest-agent:authorization:pdf:v2:" + key_id.encode("ascii") + b":" + base

    def encrypt(self, org_id: UUID, project_id: UUID, document_id: UUID, payload: bytes) -> tuple[str, bytes, bytes]:
        if len(payload) > MAX_DOCUMENT_SIZE:
            raise AccessError(413, "document_too_large")
        if not payload.startswith(b"%PDF-"):
            raise AccessError(422, "invalid_document")
        digest, nonce = sha256(payload).hexdigest(), urandom(12)
        associated_data = self._context(org_id, project_id, document_id, digest, self.active_key_id)
        return digest, nonce, self.cipher.encrypt(nonce, payload, associated_data)

    def decrypt(
        self,
        org_id: UUID,
        project_id: UUID,
        document_id: UUID,
        digest: str,
        nonce: bytes,
        ciphertext: bytes,
        *,
        key_id: str = DEFAULT_KEY_ID,
    ) -> bytes:
        cipher = self._ciphers.get(key_id)
        if cipher is None:
            raise AccessError(503, "document_unavailable")
        try:
            payload = cipher.decrypt(nonce, ciphertext, self._context(org_id, project_id, document_id, digest, key_id))
        except (InvalidTag, ValueError):
            raise AccessError(503, "document_unavailable") from None
        if sha256(payload).hexdigest() != digest:
            raise AccessError(503, "document_unavailable")
        return payload

    @staticmethod
    def _evidence_context(
        org_id: UUID,
        project_id: UUID,
        evidence_id: UUID,
        permission_id: UUID,
        revision: int,
        source_digest: str,
        key_id: str = DEFAULT_KEY_ID,
    ) -> bytes:
        base = (
            org_id.bytes + project_id.bytes + evidence_id.bytes
            + permission_id.bytes + revision.to_bytes(4, "big") + bytes.fromhex(source_digest)
        )
        if key_id == DEFAULT_KEY_ID:
            return b"pentest-agent:evidence:projection:v1:" + base
        return b"pentest-agent:evidence:projection:v2:" + key_id.encode("ascii") + b":" + base

    def encrypt_evidence(
        self,
        org_id: UUID,
        project_id: UUID,
        evidence_id: UUID,
        permission_id: UUID,
        revision: int,
        source_digest: str,
        projection: bytes,
    ) -> tuple[bytes, bytes]:
        context = self._evidence_context(
            org_id, project_id, evidence_id, permission_id, revision, source_digest, self.active_key_id
        )
        nonce = urandom(12)
        return nonce, self.cipher.encrypt(nonce, projection, context)

    def decrypt_evidence(
        self,
        org_id: UUID,
        project_id: UUID,
        evidence_id: UUID,
        permission_id: UUID,
        revision: int,
        source_digest: str,
        nonce: bytes,
        ciphertext: bytes,
        *,
        key_id: str = DEFAULT_KEY_ID,
    ) -> bytes:
        cipher = self._ciphers.get(key_id)
        if cipher is None:
            raise AccessError(503, "evidence_unavailable")
        try:
            context = self._evidence_context(
                org_id, project_id, evidence_id, permission_id, revision, source_digest, key_id
            )
            return cipher.decrypt(nonce, ciphertext, context)
        except (InvalidTag, ValueError):
            raise AccessError(503, "evidence_unavailable") from None
