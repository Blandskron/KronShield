from base64 import b64encode
from hashlib import sha256
from uuid import uuid4

import pytest

from kronshield.application.access import AccessError
from kronshield.application.documents import DocumentCipher


def test_encrypted_document_is_bound_to_its_context():
    cipher = DocumentCipher(b64encode(b"a" * 32).decode())
    org, project, document = uuid4(), uuid4(), uuid4()
    payload = b"%PDF-1.7\nSynthetic document\n%%EOF"
    digest, nonce, encrypted = cipher.encrypt(org, project, document, payload)
    assert sha256(payload).hexdigest() == digest
    assert payload not in encrypted
    assert cipher.decrypt(org, project, document, digest, nonce, encrypted) == payload

    changes = [
        (uuid4(), project, document, digest, nonce, encrypted),
        (org, uuid4(), document, digest, nonce, encrypted),
        (org, project, uuid4(), digest, nonce, encrypted),
        (org, project, document, "0" * 64, nonce, encrypted),
        (org, project, document, digest, nonce, bytes([encrypted[0] ^ 1]) + encrypted[1:]),
    ]
    for args in changes:
        with pytest.raises(AccessError, match="document_unavailable"):
            cipher.decrypt(*args)


@pytest.mark.parametrize("configured_key", ["invalid", b64encode(b"short").decode()])
def test_document_key_must_decode_to_32_bytes(configured_key):
    with pytest.raises(ValueError, match="32-byte key"):
        DocumentCipher(configured_key)



def test_document_cipher_supports_zero_downtime_key_rotation():
    key_v1 = b64encode(b"1" * 32).decode()
    key_v2 = b64encode(b"2" * 32).decode()
    org, project, doc1, doc2 = uuid4(), uuid4(), uuid4(), uuid4()
    pdf1 = b"%PDF-1.7\nV1 mandate\n%%EOF"
    pdf2 = b"%PDF-1.7\nV2 mandate\n%%EOF"

    cipher_v1 = DocumentCipher(key_v1)
    d1, n1, c1 = cipher_v1.encrypt(org, project, doc1, pdf1)

    rotated = DocumentCipher.from_keyring("v2", {"v1": key_v1, "v2": key_v2})
    assert rotated.active_key_id == "v2"
    d2, n2, c2 = rotated.encrypt(org, project, doc2, pdf2)

    assert rotated.decrypt(org, project, doc1, d1, n1, c1, key_id="v1") == pdf1
    assert rotated.decrypt(org, project, doc2, d2, n2, c2, key_id="v2") == pdf2

    with pytest.raises(AccessError, match="document_unavailable"):
        rotated.decrypt(org, project, doc2, d2, n2, c2, key_id="v1")
    with pytest.raises(AccessError, match="document_unavailable"):
        rotated.decrypt(org, project, doc2, d2, n2, c2, key_id="v3")


def test_evidence_cipher_supports_key_rotation():
    key_v1 = b64encode(b"3" * 32).decode()
    key_v2 = b64encode(b"4" * 32).decode()
    org, project, ev_id, perm_id = uuid4(), uuid4(), uuid4(), uuid4()
    digest = "a" * 64
    raw = b'{"observations":[]}'

    v1 = DocumentCipher(key_v1)
    n1, c1 = v1.encrypt_evidence(org, project, ev_id, perm_id, 1, digest, raw)

    rotated = DocumentCipher.from_keyring("v2", {"v1": key_v1, "v2": key_v2})
    n2, c2 = rotated.encrypt_evidence(org, project, ev_id, perm_id, 2, digest, raw)

    assert rotated.decrypt_evidence(org, project, ev_id, perm_id, 1, digest, n1, c1, key_id="v1") == raw
    assert rotated.decrypt_evidence(org, project, ev_id, perm_id, 2, digest, n2, c2, key_id="v2") == raw
    with pytest.raises(AccessError, match="evidence_unavailable"):
        rotated.decrypt_evidence(org, project, ev_id, perm_id, 2, digest, n2, c2, key_id="unknown")


def test_evidence_cipher_fails_closed_on_malformed_nonce_or_digest():
    cipher = DocumentCipher(b64encode(b"5" * 32).decode())
    org, project, ev_id, perm_id = uuid4(), uuid4(), uuid4(), uuid4()
    digest = "b" * 64
    nonce, ciphertext = cipher.encrypt_evidence(org, project, ev_id, perm_id, 1, digest, b"{}")

    with pytest.raises(AccessError, match="evidence_unavailable"):
        cipher.decrypt_evidence(org, project, ev_id, perm_id, 1, digest, b"", ciphertext)
    with pytest.raises(AccessError, match="evidence_unavailable"):
        cipher.decrypt_evidence(org, project, ev_id, perm_id, 1, "not-valid-hex", nonce, ciphertext)
