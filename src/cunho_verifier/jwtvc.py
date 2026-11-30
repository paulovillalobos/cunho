"""What the verifier checks in a presentation of a W3C Verifiable Credential as a JWT (format jwt_vc_json, OpenID4VP
1.0 Appendix B.1): a Verifiable Presentation JWT, signed by the holder, holding exactly one Verifiable Credential
JWT. Both encodings are read, by one function that tells them apart by the payload's shape: VCDM 1.1 (the
credential in the vc claim, the presentation in vp) and VCDM 2.0 (the credential, or the presentation, is the
payload itself, vc-jose-cose); a payload that could be read as either is refused. It is check.py's counterpart for a
third format, in the same two steps, with the same codes, so a party and a till read every format alike.

authenticate() is the terminal test: the presentation and the credential read (strict JSON, canonical base64url,
exactly three parts, ES256, ES384 or EdDSA and nothing else); the credential names its issuer once (its iss, and the
issuer the encoding carries, equal); its signature verifies under the leaf of its x5c, or, with no x5c, under a key
the credential's header or iss names as a did:key or did:jwk read here (never resolved over the network); it is
bound to a holder's key (its subject's did:key or did:jwk, or its cnf.jwk); the presentation is signed by that very
key, for this request's nonce and client_id, recently; and then the credential is one of the query's entries: an
x5c under the entry's roots with its name, as an SD-JWT VC's (check.issuer_of), or a key the entry pins
(signer_keys). A presentation that fails it is a Hint, which ends nothing. judge() gives an authentic presentation
its verdict: the type, the dates, the claims asked for, the status list. Its failures are Refused.

Two rules hold here above all. A credential is taken only from the holder its subject is
bound to: another holder's credential, wrapped in a presentation someone else signed, is not (no binding, no
credential). And a credential is its issuer's only by its iss and the issuer it carries, both present and equal: one
that carries no issuer, or two, names nobody."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cunho.jose import JoseError, b64u, b64u_decode, strict_json
from cunho_verifier import paths as claim_paths
from cunho_verifier.check import (
    KB_MAX_AGE,
    LEEWAY,
    MAX_CHAIN,
    MAX_DEPTH,
    NOT_OURS_TO_REFUSE,
    Accepted,
    ChainCheck,
    Hint,
    IssuerEntry,
    Presented,
    Refused,
    _decode,
    _too_deep,
    _x5c,
    authority_ids,
    issuer_of,
    revocation_unreadable,
)

FORMAT = "jwt_vc_json"  # OpenID4VP 1.0 B.1.3.1: a W3C VC (VCDM 1.1 or 2.0) secured as a JWT
ALGORITHMS = ("ES256", "ES384", "EdDSA")  # for the issuer's signature and the holder's; none and all else refused
MAX_JWT = 128 * 1024  # bytes of one presentation or credential JWT
V1 = "https://www.w3.org/2018/credentials/v1"
V2 = "https://www.w3.org/ns/credentials/v2"
# The header members read here. Any other is refused: crit names what must be understood, and jku and x5u are keys
# fetched from where the sender says, which nothing here ever does.
HEADER = frozenset({"alg", "typ", "cty", "kid", "x5c", "jwk", "x5t#S256"})
# typ where each encoding defines it (VC-JWT 1.1: JWT; vc-jose-cose: vc+jwt, vp+jwt). Checked, and never trusted
# for anything else: it is not what tells a credential from a presentation (the payload's shape is).
TYP = {
    ("vc", "1.1"): ("JWT",),
    ("vc", "2.0"): ("vc+jwt", "JWT"),
    ("vp", "1.1"): ("JWT",),
    ("vp", "2.0"): ("vp+jwt", "JWT"),
}
ENVELOPED = "data:application/vc+jwt,"  # VCDM 2.0 §4.13: a credential secured as a JWT inside a presentation
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DID_KEY = re.compile(r"did:key:z[1-9A-HJ-NP-Za-km-z]{1,400}")
# The multicodec of a did:key, as its varint in its shortest form: ed25519-pub (0xed), p256-pub (0x1200) and
# jwk_jcs-pub (0xeb51: the public JWK in JCS form, as walt.id writes it with useJwkJcsPub and EBSI uses).
ED25519_PUB, P256_PUB, JWK_JCS_PUB = b"\xed\x01", b"\x80\x24", b"\xd1\xd6\x03"
# The members of a JWK in a jwk_jcs-pub did:key, and nothing else (walt.id writes no kid there).
JCS_MEMBERS = {"EC": {"crv", "kty", "x", "y"}, "OKP": {"crv", "kty", "x"}}
DID_JWK = re.compile(r"did:jwk:[A-Za-z0-9_-]{1,1024}")
# The status a credential may carry: a W3C Bitstring Status List entry or its predecessor, StatusList2021 (purpose
# revocation or suspension, one bit), and the IETF Token Status List of an SD-JWT VC (status.status_list).
STATUS_TYPES = ("BitstringStatusListEntry", "StatusList2021Entry")
# The list credential each kind of entry is judged by, and by no other: an entry of one names a list of its own.
LIST_OF = {
    "BitstringStatusListEntry": "BitstringStatusListCredential",
    "StatusList2021Entry": "StatusList2021Credential",
}
PURPOSES = ("revocation", "suspension")
MAX_STATUS = 4  # credentialStatus entries of one credential
INDEX = re.compile(r"0|[1-9][0-9]{0,9}")
# What a status lookup says of one credential's entry, for a W3C list with the purpose and the kind of list (LIST_OF)
# the credential's entry gives it, or for a Token Status List (purpose and kind ""): status.Statuses.purposed.
PurposedLookup = Callable[[Presented, str, int, float, str, str], str]
PublicKey = ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey
_SPKI = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
# What a hint says, in its flag, when something raised that none of the checks expected once the credential's trust
# was decided (mdoc.INTERNAL, which app.py tells as an error of ours).
INTERNAL = "internal_after_binding"


@dataclass(frozen=True)
class Jwt:
    """A compact JWS as read: its header and payload, what was signed, and the signature's bytes."""

    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


@dataclass
class JwtPresented(Presented):
    """An authentic W3C credential: its payload, its issuer's entry, chain (none for a pinned key) and what is known
    of its revocation (Presented); the credential as the encoding holds it, and the issuer's key where no
    certificate carries it (by key_fingerprint), which the status lookup asks of the list signers' keys."""

    credential: dict[str, Any] = field(default_factory=dict)
    signer_key: str = ""


def compact(token: Any) -> tuple[str, str, str] | None:
    """The three parts of a compact JWS, or None: ASCII text of at most MAX_JWT bytes, exactly two dots and no part
    empty (a JWS with no signature is none of ours)."""
    if not isinstance(token, str) or not token.isascii() or len(token) > MAX_JWT or token.count(".") != 2:
        return None
    head, body, signature = token.split(".")
    if not head or not body or not signature:
        return None
    return head, body, signature


def read_jwt(token: Any, depth: int = MAX_DEPTH + 2) -> Jwt:
    """A JWS whose header and payload are JSON objects, read by cunho's strict parser (check._decode: canonical
    base64url, no member twice, no NaN, no lone surrogate), the payload no deeper than depth, the header of members
    this reader knows and an algorithm it takes. Hint("malformed") otherwise."""
    parts = compact(token)
    if parts is None:
        raise Hint("malformed", "jwt")
    head, body, signature = parts
    try:
        header, payload, raw = _decode(head), _decode(body), b64u_decode(signature)
    except (ValueError, JoseError) as exc:
        raise Hint("malformed", "jwt") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict) or _too_deep(payload, depth):
        raise Hint("malformed", "jwt")
    if not set(header) <= HEADER or header.get("alg") not in ALGORITHMS:
        raise Hint("malformed", "header")
    return Jwt(header, payload, f"{head}.{body}".encode(), raw)


def verify(alg: Any, key: Any, signing_input: bytes, signature: bytes) -> bool:
    """Whether signature is alg's, by key, over signing_input: ES256 by a P-256 key, ES384 by a P-384 key (each r||s
    of the curve's size), EdDSA by an Ed25519 key. Any other pairing is not a signature."""
    try:
        if alg == "EdDSA" and isinstance(key, ed25519.Ed25519PublicKey) and len(signature) == 64:
            # R a point of large order in its one encoding, and the key too (ed25519_key): the library's check
            # alone lets the neutral element "sign" anything with R = itself and S = 0.
            if ed25519_key(signature[:32]) is None or ed25519_key(key.public_bytes_raw()) is None:
                return False
            key.verify(signature, signing_input)
            return True
        if alg in ("ES256", "ES384") and isinstance(key, ec.EllipticCurvePublicKey):
            curve, digest, size = (ec.SECP256R1, SHA256, 32) if alg == "ES256" else (ec.SECP384R1, SHA384, 48)
            if not isinstance(key.curve, curve) or len(signature) != 2 * size:
                return False
            r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
            key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(digest()))
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


ED25519_P = 2**255 - 19
# The y of each Ed25519 point of small order: the neutral element (1), the point of order 2 (p - 1), the two of order
# 4 (0) and the four of order 8 (ED25519_Y8 and p - ED25519_Y8); with either sign of x, these are the eight points and
# their other encodings. (Written as numbers: a quoted 32-byte value is what tools/shipped_keys.py lists as a key.)
ED25519_Y8 = 55188659117513257062467267217118295137698188065244968500265048394206261417927
SMALL_ORDER_Y = frozenset({0, 1, ED25519_P - 1, ED25519_Y8, ED25519_P - ED25519_Y8})


def ed25519_key(raw: Any) -> ed25519.Ed25519PublicKey | None:
    """An Ed25519 public key (or a signature's R) of 32 bytes in its one encoding (y below p) and of large order:
    never one of the small-order points, with which a "signature" holds over any message for no secret (R the
    neutral element, S = 0), nor another spelling of a point (y = p + 1 is the neutral element too, and gives
    another fingerprint). None otherwise, or when the library does not read it as a point."""
    if not isinstance(raw, bytes) or len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= ED25519_P or y in SMALL_ORDER_Y:
        return None
    try:
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        return None


def key_fingerprint(key: Any) -> str:
    """The SHA-256 of a public key's SubjectPublicKeyInfo, in lower-case hex: how signer_keys and status.former name
    a key (check.key_id, for a key no certificate carries)."""
    return hashlib.sha256(key.public_bytes(*_SPKI)).hexdigest()


def jwk_public_key(jwk: Any) -> PublicKey | None:
    """A public JWK of a kind taken here: EC P-256 or P-384 (its coordinates of the curve's size, the point on the
    curve) or OKP Ed25519; None for anything else, a private key among them."""
    if not isinstance(jwk, dict) or {"d", "p", "q", "k"} & set(jwk):
        return None
    try:
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            x = b64u_decode(jwk.get("x"))
            return ed25519_key(x)
        if jwk.get("kty") == "EC" and jwk.get("crv") in ("P-256", "P-384"):
            curve, size = (ec.SECP256R1(), 32) if jwk["crv"] == "P-256" else (ec.SECP384R1(), 48)
            x, y = b64u_decode(jwk.get("x")), b64u_decode(jwk.get("y"))
            if len(x) != size or len(y) != size:
                return None
            numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve)
            return numbers.public_key()
    except (JoseError, ValueError, TypeError):
        return None
    return None


def _base58(text: str) -> bytes:
    """base58btc (the alphabet is checked by DID_KEY), its leading 1s zero bytes."""
    number = 0
    for char in text:
        number = number * 58 + B58.index(char)
    return b"\0" * (len(text) - len(text.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def _base58_text(data: bytes) -> str:
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, rest = divmod(number, 58)
        text = B58[rest] + text
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + text


def did_public_key(did: Any) -> PublicKey | None:
    """The key a did:key (Ed25519, multicodec 0xed; P-256, 0x1200 with the point compressed) or a did:jwk (a public
    JWK, jwk_public_key) names, read here, in its one spelling (encoded again, it gives the same text); a DID URL's
    fragment, where given, must be the did:key's own identifier or did:jwk's 0. None for any other DID: no DID is
    ever resolved over the network."""
    if not isinstance(did, str):
        return None
    did, _, fragment = did.partition("#")
    try:
        if DID_KEY.fullmatch(did):
            if fragment not in ("", did[8:]):
                return None
            data = _base58(did[9:])
            if "did:key:z" + _base58_text(data) != did:
                return None
            if data[:2] == ED25519_PUB and len(data) == 34:
                return ed25519_key(data[2:])
            if data[:3] == JWK_JCS_PUB:
                return _jcs_key(data[3:])
            if data[:2] == P256_PUB and len(data) == 35:
                return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data[2:])
            return None
        if DID_JWK.fullmatch(did) and fragment in ("", "0"):
            return jwk_public_key(strict_json(b64u_decode(did[8:])))
    except (JoseError, ValueError, TypeError, RecursionError):
        return None
    return None


def _jcs_key(raw: bytes) -> PublicKey | None:
    """The key of a jwk_jcs-pub did:key: a public JWK of P-256 or Ed25519 (jwk_public_key, with its small-order
    checks), of exactly its members (JCS_MEMBERS), whose bytes are its JCS form (RFC 8785: members in order, no white
    space, no escape a JCS writer would not write), so one key has one such DID. strict_json refuses a member twice.
    None otherwise."""
    try:
        jwk = strict_json(raw)
    except (JoseError, ValueError, RecursionError):
        return None
    if not isinstance(jwk, dict) or set(jwk) != JCS_MEMBERS.get(str(jwk.get("kty")), set()):
        return None
    if jwk.get("crv") not in ("P-256", "Ed25519") or not all(isinstance(value, str) for value in jwk.values()):
        return None
    if raw != json.dumps(jwk, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode():
        return None
    return jwk_public_key(jwk)


def same(first: Any, second: Any) -> bool:
    """Whether two public keys are one key."""
    return first is not None and second is not None and first.public_bytes(*_SPKI) == second.public_bytes(*_SPKI)


def shape(payload: dict[str, Any], kind: str) -> tuple[dict[str, Any], str]:
    """The credential (kind vc) or presentation (kind vp) a JWT payload holds, and its encoding: VCDM 1.1 when the
    payload carries the vc (or vp) claim, an object, and nothing of the data model beside it; VCDM 2.0 when the
    payload is the credential itself (an @context and a type, and no vc or vp claim). The first @context is the
    model's own (V1 or V2), so a payload never reads as both. Hint("malformed") for anything else, and for a
    credential's payload that is a presentation's, or the reverse."""
    other = "vp" if kind == "vc" else "vc"
    if other in payload:
        raise Hint("malformed", "shape")
    if kind in payload:
        held = payload[kind]
        if not isinstance(held, dict) or {"@context", "type", "credentialSubject", "verifiableCredential"} & set(
            payload
        ):
            raise Hint("malformed", "shape")
        context, version = held.get("@context"), "1.1"
    elif "@context" in payload:
        held, context, version = payload, payload["@context"], "2.0"
    else:
        raise Hint("malformed", "shape")
    if not isinstance(context, list) or not context or context[0] != (V1 if version == "1.1" else V2):
        raise Hint("malformed", "context")
    if not all(isinstance(item, str | dict) for item in context):
        raise Hint("malformed", "context")
    types = held.get("type")
    wanted = "VerifiableCredential" if kind == "vc" else "VerifiablePresentation"
    if kind == "vp" and version == "1.1" and types is None:
        types = [wanted]  # (a 1.1 vp claim may leave its type to the claim's name)
    if not isinstance(types, list) or wanted not in types or not all(isinstance(t, str) for t in types):
        raise Hint("malformed", "type")
    return held, version


def _typ(header: dict[str, Any], kind: str, version: str) -> None:
    if "typ" in header and header["typ"] not in TYP[(kind, version)]:
        raise Hint("malformed", "typ")
    if "cty" in header and header["cty"] != kind:
        raise Hint("malformed", "cty")


def issuer(payload: dict[str, Any], credential: dict[str, Any], version: str) -> str:
    """The credential's issuer: its iss, which must be present, and equal to every other form of the issuer the
    encoding carries (vc.issuer in 1.1, which may be left to iss; issuer in 2.0, which must be there), as text or
    as an object's id. Hint("malformed", "issuer") otherwise: a credential with no issuer of its own, or two, names
    nobody, whatever check a reader of one of them would make."""
    iss = payload.get("iss")
    if not isinstance(iss, str) or not iss:
        raise Hint("malformed", "issuer")
    if "issuer" not in credential:
        if version == "2.0":
            raise Hint("malformed", "issuer")
        return iss
    named = credential["issuer"]
    named = named.get("id") if isinstance(named, dict) else named
    if named != iss:
        raise Hint("malformed", "issuer")
    return iss


def holder_key(payload: dict[str, Any], credential: dict[str, Any]) -> tuple[PublicKey, str]:
    """The key the credential is bound to, and the subject's id: its subject's id as a did:key or did:jwk read
    here, or the cnf.jwk of its payload; where both are given, they are one key. In 1.1, sub is the subject's id
    where both are given. Hint("key_binding", "holder_binding") when it binds no key, or two: a credential bound to
    nobody is anyone's to present, and is taken from no one."""
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        raise Hint("key_binding", "holder_binding")
    named = subject.get("id")
    if "sub" in payload:
        if named is not None and payload["sub"] != named:
            raise Hint("key_binding", "holder_binding")
        named = payload["sub"]
    keys = []
    if named is not None:
        if not isinstance(named, str):
            raise Hint("key_binding", "holder_binding")
        by_did = did_public_key(named)
        if by_did is not None:
            keys.append(by_did)
    if "cnf" in payload:
        cnf = payload["cnf"]
        by_cnf = jwk_public_key(cnf.get("jwk")) if isinstance(cnf, dict) else None
        if by_cnf is None:
            raise Hint("key_binding", "holder_binding")
        keys.append(by_cnf)
    if not keys or any(not same(keys[0], key) for key in keys):
        raise Hint("key_binding", "holder_binding")
    return keys[0], named if isinstance(named, str) else ""


def named_key(header: dict[str, Any], iss: str) -> PublicKey | None:
    """The key a credential with no x5c is signed with, as its header and iss name it: a jwk header, a kid that is
    a did:key or did:jwk URL, and an iss that is one; each one given names the same key, and one at least must.
    None otherwise (a kid of another DID method among them: never resolved)."""
    keys: list[Any] = []
    if "jwk" in header:
        keys.append(jwk_public_key(header["jwk"]))
    kid = header.get("kid")
    if isinstance(kid, str) and kid.startswith("did:"):
        keys.append(did_public_key(kid))
    if iss.startswith("did:"):
        keys.append(did_public_key(iss))
    if not keys or any(not same(keys[0], key) for key in keys):
        return None
    return keys[0]


def pinned_issuer(
    key: PublicKey, iss: str, entries: Sequence[IssuerEntry], everyone: Sequence[IssuerEntry] = ()
) -> IssuerEntry | None:
    """The entry whose pinned keys (signer_keys) hold the key that signed a credential with no x5c, and whose iss is
    the credential's: no certificate, so no name or role by name; the pin is the whole of the trust, and a key some
    entry the node holds lists in status.former signs nothing. Such a key is Ed25519 or P-256 (issuer_key). Only an
    entry whose iss is a did:key or did:jwk takes one: on an https entry signer_keys only narrows which certificates
    sign, as for the other formats, and a pinned key never signs there without its certificate (path, name, dates,
    revocation)."""
    if not issuer_key(key):
        return None
    held = key_fingerprint(key)
    # A key some entry pins for its lists (status.signer_keys), or once had sign them (status.former), signs no card.
    former = frozenset().union(*(other.former | other.status_keys for other in (*entries, *everyone)))
    for entry in entries:
        named = entry.iss.startswith(("did:key:", "did:jwk:"))
        if entry.format == FORMAT and named and entry.iss == iss and held in entry.signer_keys and held not in former:
            return entry
    return None


def issuer_key(key: Any) -> bool:
    """Whether a key an issuer may sign with, named without a certificate, is of a kind taken for it: Ed25519 or
    P-256 (a holder's key may also be P-384, by did:jwk or cnf.jwk)."""
    return isinstance(key, ed25519.Ed25519PublicKey) or (
        isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    )


def _credentials(presentation: dict[str, Any]) -> list[str]:
    """The credentials a presentation holds, each a JWT: as text, or enveloped (VCDM 2.0: an
    EnvelopedVerifiableCredential whose id is a data: URL of application/vc+jwt)."""
    held = presentation.get("verifiableCredential")
    held = held if isinstance(held, list) else [held]
    found = []
    for item in held:
        if isinstance(item, dict) and item.get("type") == "EnvelopedVerifiableCredential":
            item = item.get("id")
            if not isinstance(item, str) or not item.startswith(ENVELOPED):
                raise Hint("malformed", "credentials")
            item = item[len(ENVELOPED) :]
        if not isinstance(item, str):
            raise Hint("malformed", "credentials")
        found.append(item)
    return found


def authenticate(
    presentation: Any,
    *,
    nonce: str,
    client_id: str,
    entries: Sequence[IssuerEntry],
    now: float,
    revocation: ChainCheck | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> JwtPresented:
    """The terminal test (_authenticate), under the mdoc module's rule: nothing a wallet sends makes it raise
    anything but a Hint, an unexpected exception flagged INTERNAL once the credential's trust was decided (an error
    of ours) and "unexpected" before (the sender's doing)."""
    bound: list[bool] = []
    try:
        return _authenticate(
            presentation,
            nonce=nonce,
            client_id=client_id,
            entries=entries,
            now=now,
            revocation=revocation,
            everyone=everyone,
            bound=bound,
        )
    except Hint:
        raise
    except Exception as exc:  # noqa: BLE001 - the module's rule: its own refusals only
        raise Hint("malformed", INTERNAL if bound else "unexpected") from exc


def _authenticate(
    presentation: Any,
    *,
    nonce: str,
    client_id: str,
    entries: Sequence[IssuerEntry],
    now: float,
    revocation: ChainCheck | None,
    everyone: Sequence[IssuerEntry],
    bound: list[bool],
) -> JwtPresented:
    """The terminal test of one presentation, in this order: the VP JWT reads, a presentation of exactly one
    credential (malformed); the VC JWT reads, a credential with one issuer (malformed); the issuer's signature
    verifies under the leaf of its x5c, or under the key its header and iss name where it has none (signature); the
    credential binds a holder's key, and the presentation is signed by that key, names no other holder, and carries
    this request's nonce and client_id and a recent iat (key_binding); then, and only then, the credential is one of
    the query's entries (issuer_not_listed, flagged for the operator when it is only the certificate's dates), and
    its chain's revocation is asked, as for an SD-JWT VC."""
    vp = read_jwt(presentation, 4)
    held, vp_version = shape(vp.payload, "vp")
    _typ(vp.header, "vp", vp_version)
    credentials = _credentials(held)
    if len(credentials) != 1:  # exactly the one credential the query asks for (a query asks for one)
        raise Hint("malformed", "credentials")
    vc = read_jwt(credentials[0])
    credential, version = shape(vc.payload, "vc")
    _typ(vc.header, "vc", version)
    iss = issuer(vc.payload, credential, version)
    if "jti" in vc.payload and "id" in credential and vc.payload["jti"] != credential["id"]:
        raise Hint("malformed", "id")  # (VC-JWT 1.1: jti is the credential's id)
    # The issuer's signature: under the leaf of its x5c, or, with none, a key its header and iss name.
    chain: list[x509.Certificate] = []
    if "x5c" in vc.header:
        if "jwk" in vc.header or not isinstance(vc.header["x5c"], list) or not 1 <= len(vc.header["x5c"]) <= MAX_CHAIN:
            raise Hint("malformed", "x5c")
        chain = _x5c(vc.header)
        if not chain:
            raise Hint("malformed", "x5c")
        if "x5t#S256" in vc.header and vc.header["x5t#S256"] != b64u(
            hashlib.sha256(chain[0].public_bytes(Encoding.DER)).digest()
        ):
            raise Hint("malformed", "x5t")
        try:
            key: Any = chain[0].public_key()
        except Exception as exc:  # noqa: BLE001 - a certificate the wallet sent whose key does not read
            raise Hint("signature") from exc
    else:
        key = named_key(vc.header, iss)
    if key is None or not verify(vc.header["alg"], key, vc.signing_input, vc.signature):
        raise Hint("signature")
    # The holder: the key the credential binds signed the presentation, for this request.
    holder, subject_id = holder_key(vc.payload, credential)
    if not verify(vp.header["alg"], holder, vp.signing_input, vp.signature):
        raise Hint("key_binding")
    named = [vp.payload.get("iss"), held.get("holder")]
    named += [vp.header["kid"]] if isinstance(vp.header.get("kid"), str) and vp.header["kid"].startswith("did:") else []
    for who in named:
        who = who.get("id") if isinstance(who, dict) else who
        if who is not None and who != subject_id and not same(did_public_key(who), holder):
            raise Hint("key_binding", "holder_named")
    if "jwk" in vp.header and not same(jwk_public_key(vp.header["jwk"]), holder):
        raise Hint("key_binding", "holder_named")
    aud = vp.payload.get("aud")
    if vp.payload.get("nonce") != nonce or (aud != client_id and aud != [client_id]):
        raise Hint("key_binding")
    iat = vp.payload.get("iat")
    if type(iat) is not int or not now - KB_MAX_AGE - LEEWAY <= iat <= now + LEEWAY:
        raise Hint("key_binding")
    for name, late in (("exp", True), ("nbf", False)):
        value = vp.payload.get(name)
        if value is not None and (type(value) is not int or (now > value + LEEWAY if late else now < value - LEEWAY)):
            raise Hint("key_binding")
    # The issuer's entry only once the holder's signature verified, as for the other formats.
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    if chain:
        entry = issuer_of(chain, iss, entries, moment, everyone, FORMAT)
        if entry is None:
            try:
                was = issuer_of(chain, iss, entries, max(cert.not_valid_before_utc for cert in chain), everyone, FORMAT)
            except Exception:  # noqa: BLE001
                was = None
            raise Hint("issuer_not_listed", "issuer_cert_dates" if was else "", was.id if was else "")
    else:
        entry = pinned_issuer(key, iss, entries, everyone)
        if entry is None:
            raise Hint("issuer_not_listed", "unpinned_key")
    bound.append(True)
    state = revocation(chain, entry.anchors, now, entry.id) if revocation is not None and chain else "good"
    if state == "revoked":
        raise Hint("issuer_not_listed", "issuer_cert_revoked", entry.id)
    signer = "" if chain else key_fingerprint(key)
    return JwtPresented(vc.payload, [], chain, entry, state, credential, signer)


def _moment(value: Any) -> float:
    """An RFC 3339 date-time with its offset (the VC data model's dateTimeStamp), as seconds. ValueError otherwise."""
    if not isinstance(value, str) or not claim_paths.MOMENT.fullmatch(value):
        raise ValueError("not a date-time with an offset")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def validity(
    payload: dict[str, Any], credential: dict[str, Any], version: str
) -> tuple[list[float], list[float], list[float]]:
    """When the credential begins and ends, by every field that says it, whichever data model's names it uses (an
    issuer between 1.1 and 2.0 may write either, and signed what it wrote): nbf, issuanceDate and validFrom (its
    beginnings); exp, expirationDate and validUntil (its ends); and iat, which says when it was signed and may not
    be ahead either (the first list: the beginnings and iat). ValueError for a field that is not a time. (version is
    the encoding's, which no longer decides which names are read.)"""
    begins: list[float] = []
    ends: list[float] = []
    signed: list[float] = []
    for name, into in (("nbf", begins), ("exp", ends), ("iat", signed)):
        if name in payload:
            if type(payload[name]) is not int:
                raise ValueError(f"{name} is not a time")
            into.append(float(payload[name]))
    for name, into in (("issuanceDate", begins), ("validFrom", begins), ("expirationDate", ends), ("validUntil", ends)):
        if name in credential:
            into.append(_moment(credential[name]))
    return begins + signed, begins, ends


def credential_status(payload: dict[str, Any], credential: dict[str, Any]) -> list[tuple[str, int, str, str]]:
    """The status entries a credential carries, each (list URI, index, purpose, the kind of list credential it is
    judged by, LIST_OF; "" for a token): its credentialStatus, an entry or a
    list of at most MAX_STATUS, each a BitstringStatusListEntry or a StatusList2021Entry of purpose revocation or
    suspension, one bit (statusSize 1 where given), its index decimal text; and a Token Status List
    (status.status_list) of purpose "". Refused("no_status") when it carries none, or one of a kind not read here."""
    found: list[tuple[str, int, str, str]] = []
    held = credential.get("credentialStatus")
    if held is not None:
        held = held if isinstance(held, list) else [held]
        if not 1 <= len(held) <= MAX_STATUS:
            raise Refused("no_status")
        for item in held:
            if not isinstance(item, dict) or item.get("type") not in STATUS_TYPES:
                raise Refused("no_status")
            purpose, index, uri = (
                item.get("statusPurpose"),
                item.get("statusListIndex"),
                item.get("statusListCredential"),
            )
            if purpose not in PURPOSES or not isinstance(uri, str) or not isinstance(index, str):
                raise Refused("no_status")
            size = item.get("statusSize", 1)
            if not INDEX.fullmatch(index) or type(size) is not int or size != 1 or "statusMessage" in item:
                raise Refused("no_status")
            found.append((uri, int(index), str(purpose), LIST_OF[item["type"]]))
    token = payload.get("status")
    if token is not None:
        listed = token.get("status_list") if isinstance(token, dict) else None
        if not isinstance(listed, dict) or type(listed.get("uri")) is not str or type(listed.get("idx")) is not int:
            raise Refused("no_status")
        if listed["idx"] < 0:
            raise Refused("no_status")
        found.append((listed["uri"], listed["idx"], "", ""))
    if not found:
        raise Refused("no_status")
    return found


def judge(
    presented: JwtPresented,
    *,
    types: Sequence[Sequence[str]],
    status: PurposedLookup,
    wanted: Sequence[str | claim_paths.Path],
    now: float,
    value_types: Sequence[tuple[claim_paths.Path, str]] = (),
) -> Accepted:
    """The verdict (_judge), under the module's rule: it raises Refused, or, for an exception none of its checks
    expected, Hint("malformed", INTERNAL): an error of ours, for the operator."""
    try:
        return _judge(presented, types=types, status=status, wanted=wanted, now=now, value_types=value_types)
    except Refused:
        raise
    except Exception as exc:  # noqa: BLE001 - the module's rule: its own refusals only
        raise Hint("malformed", INTERNAL) from exc


def _judge(
    presented: JwtPresented,
    *,
    types: Sequence[Sequence[str]],
    status: PurposedLookup,
    wanted: Sequence[str | claim_paths.Path],
    now: float,
    value_types: Sequence[tuple[claim_paths.Path, str]] = (),
) -> Accepted:
    """The verdict of an authentic credential, short of the party's own rule, in the order and with the codes of
    check.judge: its type holds every value of one of the query's sets (type); every date it carries holds now,
    within LEEWAY (credential_expired when any end is past, not_yet_valid when any beginning is ahead, so a card
    expired by one field is expired whatever another says), and those of one kind agree to the second (disclosure:
    the issuer is to issue it again); every claim asked for is in its credentialSubject (claims), whose selection is
    what is given; the revocation of its signing chain is known (else try_again); every status entry it carries
    says valid (no_status, revoked, suspended, try_again)."""
    payload, credential = presented.payload, presented.credential
    version = "1.1" if "vc" in payload else "2.0"
    held_types = credential.get("type", [])
    if not any(all(kind in held_types for kind in wanted_set) for wanted_set in types):
        raise Refused("type")
    try:
        starts, begins, ends = validity(payload, credential, version)
    except ValueError as exc:
        raise Refused("disclosure") from exc
    if any(now > end + LEEWAY for end in ends):
        raise Refused("credential_expired")
    if any(now < start - LEEWAY for start in starts):
        raise Refused("not_yet_valid")
    if any(len(held) > 1 and max(held) - min(held) >= 1 for held in (begins, ends)):
        raise Refused("disclosure")
    subject = {key: value for key, value in credential["credentialSubject"].items()}
    asked = [(step,) if isinstance(step, str) else step for step in wanted]
    try:
        shown = claim_paths.reduced(subject, asked)
    except KeyError as exc:
        raise Refused("claims") from exc
    if any(
        not claim_paths.fits(kind, value, FORMAT)
        for path, kind in value_types
        for value in claim_paths.at(subject, path)
    ):
        raise Refused("disclosure")
    if presented.revocation == "stale":
        raise Refused("status_stale", outcome="try_again")
    if presented.revocation != "good":
        raise Refused("status_unavailable", outcome="try_again")
    states = [
        status(presented, uri, index, now, purpose, kind)
        for uri, index, purpose, kind in credential_status(payload, credential)
    ]
    if "signer_overlap" in states:  # signed with a status-list key: not the issuer's credential (status.lookup)
        raise Refused("disclosure")
    for code in ("revoked", "suspended", *NOT_OURS_TO_REFUSE):
        if code in states:
            raise Refused(code, outcome="refused" if code in ("revoked", "suspended") else "try_again")
    if any(state != "valid" for state in states):
        raise Refused("status_unavailable", outcome="try_again")
    return Accepted(shown, presented.entry.iss, "valid", presented.entry.id)


def _sample_key(header: dict[str, Any], iss: str) -> tuple[Any, list[x509.Certificate]]:
    if "x5c" in header:
        chain = _x5c(header) if isinstance(header["x5c"], list) and len(header["x5c"]) <= MAX_CHAIN else []
        return (chain[0].public_key() if chain else None), chain
    return named_key(header, iss), []


def check_sample(entry: IssuerEntry, sample: str, now: float, authorities: bool) -> str | None:
    """What is wrong with a jwt_vc_json entry, shown by one sample credential of its issuer (a VC JWT); None when
    nothing is. As check.check_sample: its signature verifies under its x5c (or the key it names, which the entry
    pins), its issuer is the entry's, its type holds one the entry grants, its chain and name are the entry's; and,
    with authorities, for an x5c, a certificate of its chain names one of the entry's roots as its authority key
    identifier."""
    try:
        held = read_jwt(sample.strip())
        credential, version = shape(held.payload, "vc")
        iss = issuer(held.payload, credential, version)
    except Hint:
        return "the sample is not a W3C credential as a JWT (VCDM 1.1 or 2.0) signed with ES256, ES384 or EdDSA"
    key, chain = _sample_key(held.header, iss)
    if key is None or not verify(held.header["alg"], key, held.signing_input, held.signature):
        return "the sample's signature does not verify under its x5c, or the key it names"
    types = credential.get("type", [])
    if not any(kind in types for kind in entry.types):
        return "the sample is not of a credential type the entry grants"
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    if chain:
        if issuer_of(chain, iss, [entry], moment, (), FORMAT) is None:
            return "the sample's certificate chain, name, key usage, pinned key or iss is not the entry's"
        if revocation_unreadable(chain, entry.anchors):
            return (
                "a certificate of the sample names a revocation list this verifier cannot read (it reads a complete "
                "CRL at an http or https distribution point)"
            )
    elif pinned_issuer(key, iss, [entry]) is None:
        return f"the sample's signing key ({key_fingerprint(key)}) or iss is not one the entry pins (signer_keys, iss)"
    if authorities and chain:
        wanted = set(authority_ids(entry.anchors))
        for cert in chain:
            try:
                aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
            except Exception:  # noqa: BLE001 - none, or one that does not parse
                continue
            if aki is not None and b64u(aki) in wanted:
                return None
        return "no certificate of the sample names one of the entry's roots as its authority key identifier"
    return None


def sample_chain(sample: str) -> tuple[x509.Certificate, ...]:
    """The x5c of a sample credential, as check_sample read it; empty when it carries none (a pinned key's)."""
    try:
        held = read_jwt(sample.strip())
    except Hint:
        return ()
    return tuple(_x5c(held.header)) if isinstance(held.header.get("x5c"), list) else ()
