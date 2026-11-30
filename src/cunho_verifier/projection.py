"""A verdict as only its reader can open it.

Whoever starts a session gets, once, a capability secret (the API's handle, the till's secret). From it and the
session's id a key pair is derived; the session keeps the public key and the SHA-256 of the secret, never the
secret. The verdict is sealed to that public key with HPKE (RFC 9180, base mode, DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, AES-256-GCM), with the session's id in `info`, which enters HPKE's key schedule: a projection opened
for another session fails. So what the store holds of a verdict cannot be opened by the verifier at rest, nor by
anyone with the database or a backup; it is opened only while its reader presents the secret, and then forgotten.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"foaap-verifier/projection/1"
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class ProjectionError(Exception):
    """A projection that does not open: another secret, another session, or not a projection."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _raw(text: object) -> bytes:
    """What text holds, if it is base64url as this module writes it (no padding, nothing else); else an error."""
    try:
        if not isinstance(text, str):
            raise ValueError("not text")
        raw = base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
        if _b64(raw) != text:
            raise ValueError("not as this module writes it")
    except (ValueError, TypeError) as exc:
        raise ProjectionError("not base64url") from exc
    return raw


def new_secret() -> str:
    """A capability secret: 32 random bytes, as the text its reader keeps."""
    return _b64(secrets.token_bytes(32))


def _secret(secret: object) -> bytes:
    raw = _raw(secret)
    if len(raw) != 32:
        raise ProjectionError("not a capability secret")
    return raw


def _private(secret: str, session_id: str) -> X25519PrivateKey:
    raw = _secret(secret)
    derived = HKDF(hashes.SHA256(), 32, session_id.encode(), INFO).derive(raw)
    return X25519PrivateKey.from_private_bytes(derived)


def secret_hash(secret: str) -> str:
    """What a session keeps of its reader's secret: the SHA-256 of its 32 bytes."""
    return hashlib.sha256(_secret(secret)).hexdigest()


def reader(secret: str, session_id: str) -> tuple[str, str]:
    """What a session keeps of its reader: the public key verdicts are sealed to, and the hash of the secret."""
    public = (
        _private(secret, session_id)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return _b64(public), secret_hash(secret)


def is_reader(secret: str, kept_hash: str) -> bool:
    """Whether secret is the one whose hash was kept, compared in constant time. Anything that is not a capability
    secret (not text, not base64url, not 32 bytes) is simply not the reader's."""
    try:
        given = secret_hash(secret)
    except ProjectionError:
        return False
    return isinstance(kept_hash, str) and hmac.compare_digest(given.encode(), kept_hash.encode("ascii", "replace"))


def seal(public: str, session_id: str, plaintext: bytes) -> str:
    key = X25519PublicKey.from_public_bytes(_raw(public))
    return _b64(SUITE.encrypt(plaintext, key, INFO + b"|" + session_id.encode()))


def unseal(secret: str, session_id: str, sealed: str) -> bytes:
    """The projection, for the reader who holds the secret; ProjectionError otherwise."""
    try:
        return SUITE.decrypt(_raw(sealed), _private(secret, session_id), INFO + b"|" + session_id.encode())
    except ProjectionError:
        raise
    except Exception as exc:  # noqa: BLE001 - whatever the library raises for a ciphertext that is not this reader's
        raise ProjectionError("the projection does not open") from exc
