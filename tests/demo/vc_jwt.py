"""W3C Verifiable Credentials and Presentations as JWT, made the way an issuer and a wallet make them (VCDM 1.1 with
its vc and vp claims, VCDM 2.0 with the credential as the payload), for the tests of the jwt_vc_json format: the
signatures (ES256, ES384, EdDSA), did:key and did:jwk of a key, and a Bitstring Status List credential."""

from __future__ import annotations

import base64
import gzip
import json
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

V1 = "https://www.w3.org/2018/credentials/v1"
V2 = "https://www.w3.org/ns/credentials/v2"
STATUS_2021 = "https://w3id.org/vc/status-list/2021/v1"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

PrivateKey = ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
PublicKey = ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def part(value: Any) -> str:
    return b64u(json.dumps(value, separators=(",", ":")).encode())


def alg_of(key: PrivateKey) -> str:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "EdDSA"
    return "ES384" if isinstance(key.curve, ec.SECP384R1) else "ES256"


def raw_signature(key: PrivateKey, data: bytes) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    size, digest = (48, hashes.SHA384()) if isinstance(key.curve, ec.SECP384R1) else (32, hashes.SHA256())
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(digest)))
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def sign(key: PrivateKey, header: dict[str, Any], payload: Any, raw: bytes | None = None) -> str:
    """A compact JWS of header and payload (raw: the payload's bytes as they are, for duplicate members)."""
    head = part(header)
    body = b64u(raw) if raw is not None else part(payload)
    return f"{head}.{body}.{b64u(raw_signature(key, f'{head}.{body}'.encode()))}"


def jwk(key: PublicKey) -> dict[str, str]:
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"kty": "OKP", "crv": "Ed25519", "x": b64u(key.public_bytes_raw())}
    size, crv = (48, "P-384") if isinstance(key.curve, ec.SECP384R1) else (32, "P-256")
    numbers = key.public_numbers()
    return {
        "kty": "EC",
        "crv": crv,
        "x": b64u(numbers.x.to_bytes(size, "big")),
        "y": b64u(numbers.y.to_bytes(size, "big")),
    }


def did_jwk(key: PublicKey) -> str:
    return "did:jwk:" + part(jwk(key))


def base58(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    text = ""
    while number:
        number, rest = divmod(number, 58)
        text = ALPHABET[rest] + text
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + text


def did_key(key: PublicKey) -> str:
    """did:key of an Ed25519 key (multicodec 0xed) or a P-256 key (0x1200, the point compressed)."""
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "did:key:z" + base58(b"\xed\x01" + key.public_bytes_raw())
    point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    return "did:key:z" + base58(b"\x80\x24" + point)


def did_key_jcs(key: PublicKey) -> str:
    """did:key of the jwk_jcs-pub multicodec (0xeb51), as walt.id writes it with useJwkJcsPub (the EBSI form): the
    public JWK's members alone, in JCS (RFC 8785) form."""
    held = jwk(key)
    return "did:key:z" + base58(b"\xd1\xd6\x03" + json.dumps(held, sort_keys=True, separators=(",", ":")).encode())


def fingerprint(key: PublicKey) -> str:
    """The SHA-256 of the key's SubjectPublicKeyInfo, as signer_keys names keys."""
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def credential11(
    iss: str, subject: dict[str, Any], types: list[str], *, issued: int, ends: int | None = None, **more: Any
) -> dict[str, Any]:
    """A VCDM 1.1 credential as a JWT payload: the credential in vc, iss, sub, nbf and exp beside it."""
    vc: dict[str, Any] = {
        "@context": [V1],
        "type": ["VerifiableCredential", *types],
        "issuer": iss,
        "issuanceDate": moment(issued),
        "credentialSubject": subject,
    }
    payload: dict[str, Any] = {"iss": iss, "nbf": issued, "iat": issued, "vc": vc}
    if "id" in subject:
        payload["sub"] = subject["id"]
    if ends is not None:
        vc["expirationDate"] = moment(ends)
        payload["exp"] = ends
    return payload | more


def credential20(
    iss: str, subject: dict[str, Any], types: list[str], *, issued: int, ends: int | None = None, **more: Any
) -> dict[str, Any]:
    """A VCDM 2.0 credential, the payload itself (vc-jose-cose), with iss beside its issuer."""
    payload: dict[str, Any] = {
        "@context": [V2],
        "type": ["VerifiableCredential", *types],
        "issuer": {"id": iss, "name": "Universidade de Teste"},
        "validFrom": moment(issued),
        "credentialSubject": subject,
        "iss": iss,
        "iat": issued,
    }
    if ends is not None:
        payload["validUntil"] = moment(ends)
    return payload | more


def moment(seconds: int) -> str:
    import datetime as dt

    return dt.datetime.fromtimestamp(seconds, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def status_entry(uri: str, index: int, purpose: str = "revocation", kind: str = "BitstringStatusListEntry") -> Any:
    return {
        "id": f"{uri}#{index}",
        "type": kind,
        "statusPurpose": purpose,
        "statusListIndex": str(index),
        "statusListCredential": uri,
    }


def presentation(
    credentials: list[str],
    holder: PrivateKey,
    *,
    nonce: str | None,
    aud: str | None,
    iat: int,
    version: str = "1.1",
    header: dict[str, Any] | None = None,
    **more: Any,
) -> str:
    """A VP JWT holding credentials, signed by holder: VCDM 1.1 (vp claim) or 2.0 (the presentation the payload,
    each credential enveloped)."""
    payload: dict[str, Any]
    if version == "1.1":
        payload = {"vp": {"@context": [V1], "type": ["VerifiablePresentation"], "verifiableCredential": credentials}}
    else:
        payload = {
            "@context": [V2],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": [
                {"@context": [V2], "type": "EnvelopedVerifiableCredential", "id": f"data:application/vc+jwt,{held}"}
                for held in credentials
            ],
        }
    payload["iat"] = iat
    if nonce is not None:
        payload["nonce"] = nonce
    if aud is not None:
        payload["aud"] = aud
    typ = "JWT" if version == "1.1" else "vp+jwt"
    return sign(holder, header or {"alg": alg_of(holder), "typ": typ}, payload | more)


def bitstring(size: int, on: dict[int, int] | None = None) -> str:
    """A Bitstring Status List's encodedList: size bits, those of on set (index 0 the left-most bit of the first
    byte), GZIP, multibase base64url ("u")."""
    data = bytearray(size // 8)
    for index, value in (on or {}).items():
        if value:
            data[index // 8] |= 0x80 >> (index % 8)
    return "u" + b64u(gzip.compress(bytes(data)))


def list_credential(
    uri: str,
    iss: str,
    purpose: str,
    encoded: str,
    *,
    issued: int,
    kind: str = "BitstringStatusList",
) -> dict[str, Any]:
    """A status list credential (VCDM 2.0 for a Bitstring Status List, 1.1 for a StatusList2021) as a JWT
    payload."""
    subject = {"id": f"{uri}#list", "type": kind, "statusPurpose": purpose, "encodedList": encoded}
    if kind == "StatusList2021":
        vc = {
            "@context": [V1, STATUS_2021],
            "id": uri,
            "type": ["VerifiableCredential", "StatusList2021Credential"],
            "issuer": iss,
            "issuanceDate": moment(issued),
            "credentialSubject": subject,
        }
        return {"iss": iss, "jti": uri, "iat": issued, "nbf": issued, "vc": vc}
    return {
        "@context": [V2],
        "id": uri,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": iss,
        "validFrom": moment(issued),
        "credentialSubject": subject,
        "iss": iss,
        "iat": issued,
    }
