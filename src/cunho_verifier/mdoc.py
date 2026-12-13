"""What the verifier checks in a presentation of an ISO/IEC 18013-5 mdoc (format mso_mdoc), answered over OpenID4VP
1.0 as HAIP 1.0 profiles it: a base64url DeviceResponse holding one Document. It is check.py's counterpart for the
other credential format, in the same two steps.

authenticate() is the terminal test: the DeviceResponse reads; the issuer's COSE_Sign1 (issuerAuth) verifies under
the document signer certificate in its x5chain; that chain is a valid path to an issuer entry of the query, and its
leaf has the profile of a document signer; and the device signature, by the key the issuer bound the document to,
covers this very session (its SessionTranscript, built here from the request this verifier signed). A presentation
that fails it is a Hint, which ends nothing. judge() gives an authentic presentation its verdict: the document type,
the MSO's validity, every item shown against the digests the issuer signed, the claims asked for, the status list;
a failure there is Refused, with the codes the SD-JWT VC check uses, so a party and a till read both formats alike.

The CBOR is read here by a reader of its own (read), written for bytes anyone may send: definite lengths only, the
shortest form of every head, no map key twice, map keys that are integers or text only, a bounded size, depth and
number of items, and text that is UTF-8. A byte string tagged 24 (embedded CBOR) is kept as the bytes received,
tag and length included (Embedded), so that a digest is computed over what the issuer signed and the device
signature over what the wallet sent, never over a re-encoding: a reader that decodes and encodes again can be shown
one item and check another. cunho.cose is the issuer's: its decoder trusts cbor2 with untrusted bytes and turns
values into Python objects, so it is not used here. Only cunho.cose.public_key is, for the device key: it checks the
COSE_Key's kind, curve, coordinate sizes and that the point is on the curve, and reads nothing else.

The claims a party is given are those its query asks by [namespace, element], from as many namespaces as it names,
nested by namespace ({namespace: {element: value}}, paths.py), each value as JSON (to_json), so its rules and its
backend read both formats the same way.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512

from cunho.cose import CoseError
from cunho.cose import public_key as cose_public_key
from cunho.jose import JoseError, _readable, b64u, b64u_decode, is_self_signed
from cunho_verifier import paths as claim_paths
from cunho_verifier.check import (
    LEEWAY,
    MAX_CHAIN,
    NOT_OURS_TO_REFUSE,
    Accepted,
    ChainCheck,
    Hint,
    IssuerEntry,
    Presented,
    Refused,
    StatusLookup,
    _trusted,
    authority_ids,
    has_profile,
    held_to_country,
    lists_anywhere,
    pinned,
    revocation_unreadable,
    sample_country,
)

FORMAT = "mso_mdoc"  # OpenID4VP 1.0 B.2: the credential format identifier, and HAIP 1.0 §5.3.1
MAX_SIZE = 256 * 1024  # bytes of CBOR read at once: a posted response is no larger (app.MAX_RESPONSE)
MAX_DEPTH = 16  # how deep arrays, maps and tags nest
MAX_ITEMS = 20_000  # data items in one read
ITEM = {"digestID", "random", "elementIdentifier", "elementValue"}  # an IssuerSignedItem's members
MIN_RANDOM = 16  # ISO/IEC 18013-5 §9.1.2.5: the random of an IssuerSignedItem is at least 16 bytes
MDOC_DS = "1.0.18013.5.1.2"  # id-mdl-kp-mdlDS, the extended key usage of a document signer (ISO/IEC 18013-5 B.1.4)
ISO_23220_DS = "1.0.23220.4.1.2"  # mdocDS of ISO/IEC 23220-4, which a document signer may carry beside it
# id-eudi-iso-pid-kp-DS, the document signer purpose of a PID provider (PID Rulebook, ARF 1.4.0 Annex 3.1 §3.2.1:
# used "in exactly the same way" as id-mdl-kp-mdlDS). The EU reference issuer's PID document signers carry it, and
# it alone. It makes a document signer as id-mdl-kp-mdlDS does, and so never a status list signer.
EUDI_PID_DS = "1.3.130.2.0.0.1.2"
DS_PURPOSES = frozenset({MDOC_DS, EUDI_PID_DS})
# COSE algorithms taken for the device's signature: ECDSA on P-256 with SHA-256, as the polymorphic ES256 (-7) or
# the fully specified ESP256 (-9) (HAIP 1.0 §7: "COSE algorithm identifier -7 or -9"); and for the issuer's, those
# and ES384 (-35) and ES512 (-36), which ISO/IEC 18013-5 has a reader support. Each with its curve and hash.
DEVICE_ALGORITHMS = (-7, -9)
ALGORITHMS = (-7, -9, -35, -36)
CURVES = {-7: (ec.SECP256R1, SHA256, 32), -9: (ec.SECP256R1, SHA256, 32), -35: (ec.SECP384R1, SHA384, 48)}
CURVES[-36] = (ec.SECP521R1, SHA512, 66)
MAX_NAMESPACES, MAX_NAMESPACE_ITEMS, MAX_DIGESTS = 16, 256, 1024  # per document, per namespace
MAX_VALUE_DEPTH = 8  # how deep a data element's value nests (check.MAX_DEPTH)
MAX_JSON_INT = 2**53  # an integer a party's JSON reader holds exactly
# The digest algorithms of ISO/IEC 18013-5 Table 21 (HAIP 1.0 §8 requires SHA-256 of all).
DIGESTS = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512}
ALG, CRIT, X5CHAIN = 1, 2, 33
# The protected header labels this verifier understands (RFC 9052 §3.1, RFC 9360, RFC 9597): alg, content type,
# kid, the CWT claims, typ, x5chain, x5t and x5u. Anything else protected is refused, since a verifier must
# understand what is integrity-protected. x5chain belongs in the unprotected header (ISO/IEC 18013-5 §9.1.2.4) and
# a reader should support it in the protected one: it is taken from either, never from both. x5u is never fetched.
PROTECTED = frozenset({1, 3, 4, 15, 16, 33, 34, 35})
X5T = 34
# A validity date: UTC, written with Z. ISO/IEC 18013-5 §9.1.2.4 has no fraction of a second there, and issuers in
# use write one all the same (the EU reference issuer: 2025-12-19T08:03:22.321379844Z): up to nine digits are read
# and take no part in what is decided, which is in whole seconds with LEEWAY around them. An offset is still
# refused: Z is the one way to say UTC, and two readers never differ over it.
TDATE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z")
FULL_DATE = 1004  # RFC 8943
# The tags the reader takes; any other is refused where it is read: 0 (tdate) and 1004 (full-date) in data elements,
# 18 (COSE_Sign1), 24 (embedded CBOR) and 61 (CWT, RFC 8392 §6) around what is signed. A bignum (2, 3), an epoch date
# (1), a self-described CBOR (55799) or any other has no place in what is read here.
TAGS = frozenset({0, 18, 24, 61, FULL_DATE})


class CborError(ValueError):
    """Bytes that are not one CBOR item this reader takes."""


@dataclass(frozen=True)
class Tag:
    """A tagged item other than 24, kept as its number and value: a date stays the text that was signed."""

    number: int
    value: Any


@dataclass(frozen=True)
class Embedded:
    """#6.24(bstr): embedded CBOR. raw is the whole item exactly as received (the tag's head, the byte string's head
    and its content); inner is the content alone. A digest is over raw, and what is inside is read from inner, by
    another read, only where the structure says it is CBOR."""

    raw: bytes
    inner: bytes


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at, self.items = data, 0, 0

    def take(self, size: int) -> bytes:
        if size > len(self.data) - self.at:
            raise CborError("cut short")
        chunk = self.data[self.at : self.at + size]
        self.at += size
        return chunk

    def head(self) -> tuple[int, int, int]:
        """The major type, the additional information and the argument of the next head, in its shortest form."""
        first = self.take(1)[0]
        major, info = first >> 5, first & 31
        if info < 24:
            return major, info, info
        if info > 27:  # 28 to 30 are reserved, 31 is an indefinite length or a break
            raise CborError("an indefinite length, or a reserved head")
        value = int.from_bytes(self.take(1 << (info - 24)), "big")
        if major != 7 and value < (24, 256, 65536, 1 << 32)[info - 24]:
            # A longer head than the value needs is a second encoding of the same item: refused, so the bytes
            # signed and the item read stay one.
            raise CborError("a head longer than its value needs")
        return major, info, value

    def item(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise CborError("nested too deep")
        self.items += 1
        if self.items > MAX_ITEMS:
            raise CborError("too many items")
        start = self.at
        major, info, value = self.head()
        if major == 0:
            return value
        if major == 1:
            return -1 - value
        if major == 2:
            return self.take(value)
        if major == 3:
            try:
                return self.take(value).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CborError("text that is not UTF-8") from exc
        if major == 4:
            if value > len(self.data) - self.at:  # each item takes a byte at least: a huge count is refused now
                raise CborError("an array longer than the bytes left")
            return [self.item(depth + 1) for _ in range(value)]
        if major == 5:
            if value * 2 > len(self.data) - self.at:
                raise CborError("a map longer than the bytes left")
            held: dict[Any, Any] = {}
            seen: set[tuple[type, Any]] = set()
            for _ in range(value):
                key = self.item(depth + 1)
                if type(key) not in (int, str):
                    raise CborError("a map key that is not an integer or text")
                if (type(key), key) in seen:
                    raise CborError("a map key named twice")
                seen.add((type(key), key))
                held[key] = self.item(depth + 1)
            return held
        if major == 6:
            inside = self.item(depth + 1)
            if value == 24:
                if type(inside) is not bytes:
                    raise CborError("tag 24 on something that is not a byte string")
                return Embedded(self.data[start : self.at], inside)
            if value not in TAGS:
                raise CborError("a tag this reader does not take")
            return Tag(value, inside)
        # major 7: false, true and null. A float is refused: no structure read here holds one, nor any data element
        # of the credentials taken here, and a float has several encodings of one value (and -0.0).
        if info in (20, 21, 22):
            return {20: False, 21: True, 22: None}[info]
        raise CborError("a float, undefined, or a simple value other than false, true or null")


def read(data: Any, limit: int = MAX_SIZE) -> Any:
    """One CBOR item that is the whole of data, read as described above. CborError otherwise."""
    if not isinstance(data, bytes) or len(data) > limit:
        raise CborError("not bytes, or more than the limit")
    reader = _Reader(data)
    value = reader.item()
    if reader.at != len(data):
        raise CborError("bytes follow the item")
    return value


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | info]) + value.to_bytes(size, "big")
    raise CborError("an integer too large")


def encode(value: Any) -> bytes:
    """The CBOR of what this verifier builds itself (the transcript, the structures signed over): preferred
    serialisation, maps in the order given. An Embedded item is written as the bytes it was received as."""
    if value is None or isinstance(value, bool):
        return bytes([0xF6 if value is None else 0xF5 if value else 0xF4])
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, list | tuple):
        return _head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    if isinstance(value, Embedded):
        return value.raw
    if isinstance(value, Tag):
        return _head(6, value.number) + encode(value.value)
    raise CborError(f"{type(value).__name__} is not written here")


def embed(value: Any) -> Embedded:
    """#6.24(bstr .cbor value), made here."""
    inner = encode(value)
    return Embedded(_head(6, 24) + _head(2, len(inner)) + inner, inner)


# COSE_Sign1 (RFC 9052 §4.2), read from untrusted CBOR.


@dataclass(frozen=True)
class Sign1:
    protected_raw: bytes  # the protected header as received: it is what was signed
    protected: dict[Any, Any]
    unprotected: dict[Any, Any]
    payload: bytes | None  # None: detached, as a device signature's is
    signature: bytes


def sign1(value: Any) -> Sign1:
    """A COSE_Sign1, tagged (18) or not, with an algorithm taken here in its protected header, no label in both
    headers, no crit, and no protected label this verifier does not understand. CborError otherwise."""
    if isinstance(value, Tag):
        if value.number != 18:
            raise CborError("a tag other than COSE_Sign1")
        value = value.value
    if not isinstance(value, list) or len(value) != 4:
        raise CborError("a COSE_Sign1 is an array of four")
    raw, unprotected, payload, signature = value
    if type(raw) is not bytes or not isinstance(unprotected, dict) or type(signature) is not bytes:
        raise CborError("a COSE_Sign1 of the wrong shape")
    if payload is not None and type(payload) is not bytes:
        raise CborError("a payload that is not a byte string")
    protected = read(raw) if raw else {}
    if not isinstance(protected, dict):
        raise CborError("a protected header that is not a map")
    if set(protected) & set(unprotected) or CRIT in protected or CRIT in unprotected:
        raise CborError("a label in both headers, or crit")
    if not set(protected) <= PROTECTED:
        raise CborError("a protected header label this verifier does not understand")
    if protected.get(ALG) not in ALGORITHMS or type(protected.get(ALG)) is not int:
        raise CborError("an algorithm other than ES256, ESP256, ES384 or ES512 in the protected header")
    return Sign1(raw, protected, unprotected, payload, signature)


def verified(message: Sign1, key: Any, payload: bytes) -> bool:
    """Whether message's signature, by key on the curve of its algorithm, verifies over its protected header as
    received and payload (the Sig_structure of RFC 9052 §4.4, with no external data), as raw r || s.

    A signature with a high s (n - s) verifies too: RFC 9053 §2.1 does not ask ECDSA signatures in COSE to be in low-S
    form, so a reader that refused them would refuse what a conforming signer may make. It changes nothing here: a
    session settles once, by its first authentic answer, and nothing is kept or compared by an answer's bytes."""
    curve, digest, size = CURVES[message.protected[ALG]]
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, curve):
        return False
    if len(message.signature) != 2 * size:
        return False
    signed = encode(["Signature1", message.protected_raw, b"", payload])
    r, s = int.from_bytes(message.signature[:size], "big"), int.from_bytes(message.signature[size:], "big")
    try:
        key.verify(encode_dss_signature(r, s), signed, ec.ECDSA(digest()))
    except (InvalidSignature, ValueError):
        return False
    return True


def x5chain(message: Sign1) -> list[x509.Certificate]:
    """The certificates of x5chain, leaf first: one byte string, or an array of 1 to MAX_CHAIN, in the unprotected
    header or the protected one (sign1 refuses it in both). Empty when there is none or a certificate does not
    read. Where x5t is protected, it must be the SHA-256 of the leaf (else empty: the signature is not the leaf's)."""
    held = message.unprotected.get(X5CHAIN, message.protected.get(X5CHAIN))
    chain = [held] if type(held) is bytes else held
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_CHAIN or any(type(c) is not bytes for c in chain):
        return []
    try:
        certificates = [x509.load_der_x509_certificate(der) for der in chain]
        for cert in certificates:
            # Read whole now, as the SD-JWT VC's x5c is (cunho.jose._readable), names compared and printed too:
            # the library parses lazily, and a part that does not parse must not raise later, in the checks.
            _readable(cert)
            _ = (cert.issuer == cert.subject, cert.issuer.rfc4514_string(), cert.subject.rfc4514_string())
            is_self_signed(cert)
    except Exception:  # noqa: BLE001 - whatever a certificate anyone may send makes the parser say
        return []
    thumb = message.protected.get(X5T, message.unprotected.get(X5T))
    if thumb is not None and thumb != [-16, hashlib.sha256(chain[0]).digest()]:
        return []
    return certificates


# The Mobile Security Object (ISO/IEC 18013-5 §9.1.2.4).


@dataclass(frozen=True)
class Mso:
    doctype: str
    digest: str  # its digestAlgorithm
    digests: dict[str, dict[int, bytes]]  # valueDigests: by namespace, the digest of each digestID
    device_key: ec.EllipticCurvePublicKey | None  # None: not a public EC2 COSE_Key on P-256
    signed: float
    valid_from: float
    valid_until: float
    status: Any  # the status member as the issuer signed it, or None


def _tdate(value: Any) -> float:
    """A tdate (#6.0) in UTC, as ISO/IEC 18013-5 §9.1.2.4 writes it, YYYY-MM-DDTHH:MM:SSZ, or with the fraction of
    a second some issuers add (TDATE): its whole second, the fraction dropped."""
    if not isinstance(value, Tag) or value.number != 0 or not isinstance(value.value, str):
        raise CborError("a date that is not a tdate")
    read = TDATE.fullmatch(value.value)
    if read is None:
        raise CborError("a tdate with an offset, or not of the form YYYY-MM-DDTHH:MM:SS[.fraction]Z")
    try:
        return dt.datetime.fromisoformat(f"{read.group(1)}+00:00").timestamp()
    except ValueError as exc:
        raise CborError("a tdate that is no time") from exc


def mso(payload: bytes) -> Mso:
    """The MSO the issuer signed: its payload is MobileSecurityObjectBytes, #6.24(bstr .cbor MobileSecurityObject),
    and what the byte string holds is a map: a second tag 24 inside it is refused, never unwrapped again."""
    outer = read(payload)
    if not isinstance(outer, Embedded):
        raise CborError("the payload is not MobileSecurityObjectBytes")
    held = read(outer.inner)
    if not isinstance(held, dict):
        raise CborError("the MSO is not a map")
    if held.get("version") != "1.0" or held.get("digestAlgorithm") not in DIGESTS:
        raise CborError("an MSO of another version, or a digest algorithm not taken here")
    size = DIGESTS[held["digestAlgorithm"]]().digest_size
    value_digests = held.get("valueDigests")
    if not isinstance(value_digests, dict) or not 0 < len(value_digests) <= MAX_NAMESPACES:
        raise CborError("no valueDigests, or too many namespaces")
    digests: dict[str, dict[int, bytes]] = {}
    for namespace, ids in value_digests.items():
        if type(namespace) is not str or not isinstance(ids, dict) or not 0 < len(ids) <= MAX_DIGESTS:
            raise CborError("valueDigests of the wrong shape")
        for digest_id, digest in ids.items():
            # A DigestID is a uint below 2^31 (ISO/IEC 18013-5 §9.1.2.4).
            if (
                type(digest_id) is not int
                or not 0 <= digest_id < 2**31
                or type(digest) is not bytes
                or len(digest) != size
            ):
                raise CborError("a digest of the wrong shape")
        digests[namespace] = dict(ids)
    info = held.get("deviceKeyInfo")
    key: ec.EllipticCurvePublicKey | None
    try:
        key = cose_public_key(info.get("deviceKey") if isinstance(info, dict) else None)
    except CoseError:
        key = None  # no device key this verifier takes: authenticate() says key_binding
    if key is not None and not isinstance(key.curve, ec.SECP256R1):
        key = None
    doctype, validity = held.get("docType"), held.get("validityInfo")
    if type(doctype) is not str or not doctype or not isinstance(validity, dict):
        raise CborError("no docType, or no validityInfo")
    signed, start, until = (_tdate(validity.get(name)) for name in ("signed", "validFrom", "validUntil"))
    if not signed <= start < until:  # §9.1.2.4: validFrom is no earlier than signed, and before validUntil
        raise CborError("a validity that is no period")
    return Mso(held["docType"], held["digestAlgorithm"], digests, key, signed, start, until, held.get("status"))


# The DeviceResponse (ISO/IEC 18013-5 §8.3.2.1.2.2) and the session it answers (§9.1.5.1, OpenID4VP 1.0 B.2.6.1).


@dataclass(frozen=True)
class Document:
    doctype: str
    items: dict[str, list[Embedded]]  # IssuerSignedItemBytes, by namespace, as received
    issuer_auth: Sign1
    device_namespaces: Embedded  # DeviceNameSpacesBytes, as received: what the device signature covers
    device_signature: Sign1


def _fields(value: Any, required: set[str]) -> dict[str, Any]:
    """A map of text keys holding at least required. Other text keys are ignored: the CDDL of ISO/IEC 18013-5 gives
    each of these structures `* tstr => RFU`, room for members a later edition adds."""
    if not isinstance(value, dict) or not required <= set(value) or any(type(key) is not str for key in value):
        raise CborError("a map without the members this structure has, or with a key that is not text")
    return value


def issuer_items(value: Any) -> dict[str, list[Embedded]]:
    """IssuerNameSpaces: each namespace's items, each an IssuerSignedItemBytes, as received; at most MAX_NAMESPACES
    namespaces of at most MAX_NAMESPACE_ITEMS items."""
    if not isinstance(value, dict) or len(value) > MAX_NAMESPACES:
        raise CborError("nameSpaces is not a map, or has too many namespaces")
    items: dict[str, list[Embedded]] = {}
    for namespace, listed in value.items():
        if type(namespace) is not str or not isinstance(listed, list) or not 1 <= len(listed) <= MAX_NAMESPACE_ITEMS:
            raise CborError("a namespace of the wrong shape")
        if not all(isinstance(item, Embedded) for item in listed):
            raise CborError("an item that is not IssuerSignedItemBytes")
        items[namespace] = listed
    return items


def document(presentation: Any) -> Document:
    """The one Document of a DeviceResponse given as base64url (OpenID4VP 1.0 B.2.5). CborError (malformed) for what
    does not read as one; Hint wallet_error for a wallet that says it cannot answer (a status other than 0, or no
    document); Hint key_binding for a device part this verifier does not take:

    - one document only (HAIP 1.0 §5.3.1: each mdoc in a DeviceResponse of its own, and a query here asks for one),
      and no document errors beside it; zkDocuments and encryptedDocuments (second edition) are not read;
    - no device-signed elements: DeviceNameSpaces must be empty (nothing is asked of the device itself, and any
      element there would need KeyAuthorizations);
    - a device signature, never a MAC: a MAC needs a key agreed with the reader's ephemeral key, which OpenID4VP's
      redirects do not have (EReaderKeyBytes is null, B.2.6.1), and HAIP 1.0 §7 has the verifier check
      deviceSignature; its protected header exactly an algorithm of DEVICE_ALGORITHMS (ISO/IEC 18013-5: "Other
      elements should not be present in the protected header"), and its payload null (detached)."""
    if not isinstance(presentation, str) or not presentation.isascii():
        raise CborError("not base64url")
    try:
        raw = b64u_decode(presentation)
    except JoseError as exc:
        raise CborError("not base64url") from exc
    response = _fields(read(raw), {"version", "status"})
    if response["version"] != "1.0" or type(response["status"]) is not int:
        raise CborError("a DeviceResponse of another version")
    if "zkDocuments" in response or "encryptedDocuments" in response:
        raise CborError("documents of a kind not read here")
    documents = response.get("documents")
    if response["status"] != 0 or documents is None:
        raise Hint("wallet_error", "device_response_status")
    if not isinstance(documents, list) or len(documents) != 1 or "documentErrors" in response:
        raise CborError("not exactly one document")
    held = _fields(documents[0], {"docType", "issuerSigned"})
    issuer = _fields(held["issuerSigned"], {"issuerAuth"})
    if type(held["docType"]) is not str or not 0 < len(held["docType"]) <= 256:
        raise CborError("a docType that is not text")
    items = issuer_items(issuer.get("nameSpaces", {}))
    issuer_auth = sign1(issuer["issuerAuth"])
    if issuer_auth.payload is None:
        raise CborError("an issuerAuth without its payload")
    try:
        device = _fields(held.get("deviceSigned"), {"nameSpaces", "deviceAuth"})
        namespaces, auth = device["nameSpaces"], device["deviceAuth"]
        if not isinstance(namespaces, Embedded) or read(namespaces.inner) != {}:
            raise Hint("key_binding", "device_namespaces")
        if isinstance(auth, dict) and "deviceMac" in auth:
            raise Hint("key_binding", "device_mac")
        signature = sign1(_fields(auth, {"deviceSignature"})["deviceSignature"])
    except CborError as exc:
        raise Hint("key_binding", "device_signed") from exc
    if len(auth) != 1 or signature.protected not in ({ALG: -7}, {ALG: -9}) or signature.payload is not None:
        raise Hint("key_binding", "device_signature")
    return Document(held["docType"], items, issuer_auth, namespaces, signature)


def session_transcript(client_id: str, nonce: str, thumbprint: bytes | None, response_uri: str) -> list[Any]:
    """SessionTranscript for OpenID4VP's redirects (OpenID4VP 1.0 B.2.6.1): DeviceEngagementBytes and
    EReaderKeyBytes null, and the OpenID4VPHandover, which is the SHA-256 of OpenID4VPHandoverInfo encoded as CBOR:
    [clientId, nonce, jwkThumbprint, responseUri]. clientId with its prefix, all four from the request object this
    verifier signed; jwkThumbprint the RFC 7638 thumbprint of the key the response is encrypted to (direct_post.jwt),
    as a byte string, and null for a response that is not encrypted."""
    info = encode([client_id, nonce, thumbprint, response_uri])
    return [None, None, ["OpenID4VPHandover", hashlib.sha256(info).digest()]]


def device_authentication(transcript: list[Any], doctype: str, namespaces: Embedded) -> bytes:
    """DeviceAuthenticationBytes (ISO/IEC 18013-5 §9.1.3.4): #6.24(bstr .cbor ["DeviceAuthentication",
    SessionTranscript, DocType, DeviceNameSpacesBytes]), DeviceNameSpacesBytes as the wallet sent them."""
    return encode(embed(["DeviceAuthentication", transcript, doctype, namespaces]))


# The terminal test and the verdict.


@dataclass
class MdocPresented(Presented):
    """An authentic mdoc: its issuer's entry, its signing chain and what is known of its revocation (Presented),
    and the MSO and the items shown, which judge() reads."""

    mso: Mso | None = None
    items: dict[str, list[Embedded]] = field(default_factory=dict)


def document_signer(leaf: x509.Certificate, entry: IssuerEntry) -> bool:
    """Whether the leaf has the profile of a document signer (ISO/IEC 18013-5 Table B.3) for the entry: a key usage
    for digital signatures and not for certificates or CRLs, the extended key usage of a document signer
    (id-mdl-kp-mdlDS, or a PID provider's id-eudi-iso-pid-kp-DS: DS_PURPOSES), and no other extended key usage
    than the entry's eku. Where the entry names one, its name in the subjectAltName, exactly."""
    allowed = DS_PURPOSES | {ISO_23220_DS} | entry.eku
    names = [entry.name] if entry.name else []
    if names and not has_profile(leaf, names, allowed):
        return False
    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        purposes = {p.dotted_string for p in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
    except Exception:  # noqa: BLE001 - a key usage or extended key usage missing, or not parsing, signs no mdoc
        return False
    if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
        return False
    return bool(purposes & DS_PURPOSES) and purposes <= allowed


def signer_purpose(leaf: x509.Certificate) -> bool:
    """Whether the leaf carries the extended key usage of a document signer (id-mdl-kp-mdlDS, or mdocDS of ISO/IEC
    23220-4), or one that does not read. Such a certificate signs mdocs, and so never an mdoc entry's status list:
    the two roles are told apart by the certificate itself, never by the chain it is sent with."""
    try:
        purposes = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    except Exception:  # noqa: BLE001 - an extension that does not parse is taken for the purpose it may hold
        return True
    return bool({purpose.dotted_string for purpose in purposes} & (DS_PURPOSES | {ISO_23220_DS}))


def issuer_of(
    chain: list[x509.Certificate],
    entries: Sequence[IssuerEntry],
    moment: dt.datetime,
    everyone: Sequence[IssuerEntry] = (),
) -> IssuerEntry | None:
    """The mdoc entry this document signer's chain belongs to: a valid path to the entry's own roots (its IACA), and
    a leaf with the profile of a document signer for it. An entry of another format is never one. A certificate
    that any entry the node holds (everyone) takes as its status lists' signer, now or formerly, signs no mdoc
    (lists_anywhere); where the entry pins its signers' keys (signer_keys), no other key signs for it."""
    for entry in entries:
        if entry.format != FORMAT or not _trusted(chain, list(entry.anchors), moment):
            continue
        if document_signer(chain[0], entry) and pinned(chain[0], entry) and not lists_anywhere(chain, entry, everyone):
            return entry
    return None


# What a hint says, in its flag, when something raised that none of the checks expected once the credential's trust
# was decided (a listed issuer's signer and a device signature over this session): an error of ours, which app.py
# tells as the SD-JWT VC path tells one (503 try_again, internal, hint_internal). Before that point such an exception
# is the sender's doing: a malformed hint flagged "unexpected", logged with where it was raised.
INTERNAL = "internal_after_binding"


def authenticate(
    presentation: Any,
    *,
    nonce: str,
    client_id: str,
    response_uri: str,
    thumbprint: bytes | None,
    entries: Sequence[IssuerEntry],
    now: float,
    revocation: ChainCheck | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> MdocPresented:
    """The terminal test (_authenticate), under one rule: nothing a wallet sends makes it raise anything but a Hint.
    An exception none of the checks expected is Hint("malformed"), flagged INTERNAL once the device signature had
    verified (an error of ours, for the operator) and "unexpected" before (the sender's doing)."""
    bound: list[bool] = []
    try:
        return _authenticate(
            presentation,
            nonce=nonce,
            client_id=client_id,
            response_uri=response_uri,
            thumbprint=thumbprint,
            entries=entries,
            now=now,
            revocation=revocation,
            bound=bound,
            everyone=everyone,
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
    response_uri: str,
    thumbprint: bytes | None,
    entries: Sequence[IssuerEntry],
    now: float,
    revocation: ChainCheck | None = None,
    bound: list[bool],
    everyone: Sequence[IssuerEntry] = (),
) -> MdocPresented:
    """The terminal test of one mdoc, in this order: the DeviceResponse reads, its device part of the form taken here
    (malformed, wallet_error, key_binding); issuerAuth's algorithm is one taken here and its signature verifies under
    the leaf of its x5chain (signature); the MSO reads (malformed); the Document's docType is the MSO's (malformed);
    the device signature, with an algorithm taken here and by the MSO's device key, verifies over
    DeviceAuthenticationBytes built from this session's transcript (key_binding); then, and only then, no
    certificate of the chain is self-signed (issuer_not_listed, root_in_chain) and the chain is a valid path to one
    of the query's mdoc entries with a document signer for it (issuer_not_listed, flagged for the operator when it
    is only the certificate's dates). Then the chain's revocation, as for an SD-JWT VC: a revoked chain is a hint,
    what cannot be told now goes to judge().

    nonce, client_id and response_uri are this session's, as its signed request object says them; thumbprint is the
    SHA-256 thumbprint (RFC 7638) of the key the response was encrypted to. A DeviceResponse made for any other
    session, party, till, response_uri or encryption key does not verify."""
    try:
        shown = document(presentation)
    except CborError as exc:
        raise Hint("malformed") from exc
    chain = x5chain(shown.issuer_auth)
    payload = shown.issuer_auth.payload
    if not chain or payload is None or not verified(shown.issuer_auth, chain[0].public_key(), payload):
        raise Hint("signature")
    try:
        held = mso(payload)
    except CborError as exc:
        raise Hint("malformed") from exc
    if shown.doctype != held.doctype:
        raise Hint("malformed", "doctype")
    # The device signature before the issuer's entry is looked for: a hint that names an entry for the operator
    # (a certificate that ended or was revoked) comes only from a holder's own answer to this session, never from
    # anyone who copied an issuer's signed MSO (the first attacker's L1).
    transcript = session_transcript(client_id, nonce, thumbprint, response_uri)
    signed = device_authentication(transcript, shown.doctype, shown.device_namespaces)
    if held.device_key is None or not verified(shown.device_signature, held.device_key, signed):
        raise Hint("key_binding")
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    # No self-signed certificate in x5chain (ISO/IEC 18013-5 B.1.1: the IACA is not included): an attacker's root,
    # or a trusted root carried in the chain, is never a link of it. That is said as such (root_in_chain, no entry),
    # never as a certificate that ran out: path validation would drop a trailing trusted root and find it valid.
    try:
        rooted = any(is_self_signed(cert) for cert in chain)
    except Exception as exc:  # noqa: BLE001 - a certificate the wallet sent that does not read is no chain
        raise Hint("malformed", "certificate") from exc
    if rooted:
        raise Hint("issuer_not_listed", "root_in_chain")
    entry = issuer_of(chain, entries, moment, everyone)
    if entry is None:
        try:
            was = issuer_of(chain, entries, max(cert.not_valid_before_utc for cert in chain), everyone)
        except Exception:  # noqa: BLE001
            was = None
        raise Hint("issuer_not_listed", "issuer_cert_dates" if was else "", was.id if was else "")
    # From here the credential's trust is decided (a listed issuer's signer, a device signature over this
    # session): an exception none of the checks expected is an error of ours, never an outsider's doing.
    bound.append(True)
    state = revocation(chain, entry.anchors, now, entry.id) if revocation is not None else "good"
    if state == "revoked":
        raise Hint("issuer_not_listed", "issuer_cert_revoked", entry.id)
    return MdocPresented({}, [], chain, entry, state, held, shown.items)


def to_json(value: Any, depth: int = 0) -> Any:
    """A data element's value as the party is given it: text, true, false and null as they are; an integer within
    +/- 2^53 (what a JSON reader holds exactly); a full-date (#6.1004, a calendar date) and a tdate (#6.0) as their
    text; a byte string (a portrait, say) as base64url text; arrays, and maps of text keys, likewise, nested at most
    MAX_VALUE_DEPTH. ValueError for anything else: a float (no data element of the PID, the mDL or cunho's
    attestations is one, and its JSON is not exact), another tag (an epoch date, embedded CBOR), a map key that is
    not text."""
    if depth > MAX_VALUE_DEPTH:
        raise ValueError("nested too deep")
    if value is None or isinstance(value, bool | str):
        return value
    if isinstance(value, int) and -MAX_JSON_INT <= value <= MAX_JSON_INT:
        return value
    if isinstance(value, bytes):
        # A byte string keeps its type: {"bytes": "<base64url>"}, an object no text can ever equal (a rule
        # compares JSON types), never the bare base64url text, which b'EUR' would share with the text "RVVS".
        return {"bytes": b64u(value)}
    if isinstance(value, Tag) and value.number == 0 and isinstance(value.value, str):
        # A tdate is an RFC 3339 date-time (RFC 8949 §3.4.1), or it is no date.
        if not claim_paths.MOMENT.fullmatch(value.value):
            raise ValueError("a tdate that is not a date-time")
        dt.datetime.fromisoformat(value.value.replace("Z", "+00:00"))
        return value.value
    if isinstance(value, Tag) and value.number == FULL_DATE and isinstance(value.value, str):
        dt.date.fromisoformat(value.value)  # (ValueError when it is no calendar date)
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.value):
            raise ValueError("a full-date that is not YYYY-MM-DD")
        return value.value
    if isinstance(value, list):
        return [to_json(item, depth + 1) for item in value]
    if isinstance(value, dict) and all(type(key) is str for key in value):
        return {key: to_json(item, depth + 1) for key, item in value.items()}
    raise ValueError("a value that has no JSON form here")


def opened(presented: MdocPresented) -> dict[str, dict[str, Any]]:
    """Every item shown, checked against the MSO: an IssuerSignedItem of exactly its four members (the 2021 text has
    no other; the second edition's draft leaves room for more, which no issuer is known to use, and which would be
    data a party never asked a type of: refused, the stricter reading), a random of at least 16 bytes, its
    namespace and digestID in valueDigests, the digest over the bytes received equal to the one signed, no digestID
    and no element shown twice in a namespace. The values by namespace and element; Refused("disclosure") at the
    first item that fails."""
    held = presented.mso
    assert held is not None
    digest = DIGESTS[held.digest]
    values: dict[str, dict[str, Any]] = {}
    for namespace, items in presented.items.items():
        signed = held.digests.get(namespace)
        if signed is None:
            raise Refused("disclosure")
        ids: set[int] = set()
        for item in items:
            try:
                fields = _fields(read(item.inner), ITEM)
            except CborError as exc:
                raise Refused("disclosure") from exc
            if set(fields) != ITEM:  # exactly its four members (ISO/IEC 18013-5:2021 §8.3.2.1.2.2)
                raise Refused("disclosure")
            digest_id, name = fields["digestID"], fields["elementIdentifier"]
            if type(digest_id) is not int or not 0 <= digest_id < 2**31 or type(name) is not str:
                raise Refused("disclosure")
            if type(fields["random"]) is not bytes:
                raise Refused("disclosure")
            if len(fields["random"]) < MIN_RANDOM or digest_id in ids or name in values.get(namespace, {}):
                raise Refused("disclosure")
            if signed.get(digest_id) != digest(item.raw).digest():
                raise Refused("disclosure")
            ids.add(digest_id)
            values.setdefault(namespace, {})[name] = fields["elementValue"]
    return values


def judge(
    presented: MdocPresented,
    *,
    doctype: str,
    status: StatusLookup,
    wanted: Sequence[tuple[str, str] | tuple[Any, ...] | str],
    now: float,
    namespace: str = "",
    value_types: Sequence[tuple[Any, str]] = (),
) -> Accepted:
    """The verdict (_judge), under the module's rule: it raises Refused, or, for an exception none of its checks
    expected, Hint("malformed", INTERNAL): the device signature has verified, so it is an error of ours for the
    operator, and the wallet is told malformed."""
    try:
        return _judge(
            presented,
            doctype=doctype,
            status=status,
            wanted=wanted,
            now=now,
            namespace=namespace,
            value_types=value_types,
        )
    except Refused:
        raise
    except Exception as exc:  # noqa: BLE001 - the module's rule: its own refusals only
        raise Hint("malformed", INTERNAL) from exc


def _judge(
    presented: MdocPresented,
    *,
    doctype: str,
    status: StatusLookup,
    wanted: Sequence[tuple[str, str] | tuple[Any, ...] | str],
    now: float,
    namespace: str = "",
    value_types: Sequence[tuple[Any, str]] = (),
) -> Accepted:
    """The verdict of an authentic mdoc, short of the party's own rule, in the order and with the codes of
    check.judge: the MSO's docType is the one asked (type); its validity holds now, within LEEWAY (not_yet_valid
    when validFrom or signed is ahead, credential_expired past validUntil); every item shown is what the issuer
    signed (disclosure); every [namespace, element] asked for is shown (claims), the claims given nested by
    namespace (paths.py); the revocation of the
    signing chain is known (else try_again); and the status list the MSO names says valid (no_status when it names
    no status at all; status_unmapped, try_again, when it names only the identifier list of ISO/IEC 18013-5, which
    is not read here; revoked, suspended, or try_again). Between the dates and the items: the MSO signed within its
    document signer's validity (disclosure)."""
    held = presented.mso
    assert held is not None
    if held.doctype != doctype:
        raise Refused("type")
    if now < held.valid_from - LEEWAY or now < held.signed - LEEWAY:
        raise Refused("not_yet_valid")
    if now > held.valid_until + LEEWAY:
        raise Refused("credential_expired")
    # The MSO was signed while its document signer's certificate was valid (ISO/IEC 18013-5 §9.3.1): one signed
    # outside it is the issuer's error, and the card is to be issued again.
    leaf = presented.chain[0]
    if not leaf.not_valid_before_utc.timestamp() <= held.signed <= leaf.not_valid_after_utc.timestamp():
        raise Refused("disclosure")
    values = opened(presented)
    asked = [(namespace, step) if isinstance(step, str) else (str(step[0]), str(step[1])) for step in wanted]
    if [path for path in asked if path[1] not in values.get(path[0], {})]:
        raise Refused("claims")
    # The value type the query declares for an element, checked in its CBOR (a full-date is tag 1004, bytes a
    # byte string): an element of another type is not what the party asked for.
    for (space, element), kind in value_types:
        held_value = values.get(space, {}).get(element, None)
        if element in values.get(space, {}) and not claim_paths.fits(kind, held_value, FORMAT):
            raise Refused("disclosure")
    claims: dict[str, dict[str, Any]] = {}
    try:
        for space, element in asked:
            claims.setdefault(space, {})[element] = to_json(values[space][element])
    except (ValueError, RecursionError) as exc:
        raise Refused("disclosure") from exc
    # The issuer's country, as its entry records it: the document signer's, and every issuing_country shown.
    held_to_country(
        presented.entry,
        leaf,
        [items["issuing_country"] for items in values.values() if "issuing_country" in items],
        [items["issuing_jurisdiction"] for items in values.values() if "issuing_jurisdiction" in items],
    )
    if presented.revocation == "stale":
        raise Refused("status_stale", outcome="try_again")
    if presented.revocation != "good":
        raise Refused("status_unavailable", outcome="try_again")
    listed = held.status.get("status_list") if isinstance(held.status, dict) else None
    if listed is None and isinstance(held.status, dict) and "identifier_list" in held.status:
        # The other revocation mechanism of ISO/IEC 18013-5 (the identifier list), which an RP is to support as well
        # (ARF VCR_12) and this verifier does not read yet: not the holder's fault, so try again, never refused.
        raise Refused("status_unmapped", outcome="try_again")
    if not isinstance(listed, dict) or type(listed.get("uri")) is not str or type(listed.get("idx")) is not int:
        raise Refused("no_status")
    if listed["idx"] < 0:
        raise Refused("no_status")
    state = status(presented, listed["uri"], listed["idx"], now)
    if state == "signer_overlap":  # signed with the status-list key: not the issuer's credential (status.lookup)
        raise Refused("disclosure")
    if state in NOT_OURS_TO_REFUSE:
        raise Refused(state, outcome="try_again")
    if state in ("revoked", "suspended"):
        raise Refused(state)
    if state != "valid":
        raise Refused("status_unavailable", outcome="try_again")
    # Who the issuer is, as the operator named it: the entry's name, or its id (an mdoc has no iss).
    return Accepted(
        claims, presented.entry.name or presented.entry.id, state, presented.entry.id, presented.entry.country
    )


def sample_signer(sample: str) -> x509.Certificate | None:
    """The document signer certificate of a sample (an IssuerSigned in base64url), or None when it has none that
    reads: for the warnings apply prints (Annex B), never for a decision."""
    chain = sample_chain(sample)
    return chain[0] if chain else None


def sample_chain(sample: str) -> tuple[x509.Certificate, ...]:
    """The x5chain of a sample (an IssuerSigned in base64url), as check_sample read it; empty when it carries none
    that reads. Asked again with every entry of the file when it loads (parties.names_apart), as an SD-JWT VC's is."""
    try:
        return tuple(x5chain(sign1(_fields(read(b64u_decode(sample.strip())), {"issuerAuth"})["issuerAuth"])))
    except (CborError, JoseError):
        return ()


def check_sample(entry: IssuerEntry, sample: str, now: float, authorities: bool) -> str | None:
    """What is wrong with an mdoc entry, shown by one sample of its issuer (its IssuerSigned in base64url, as the
    issuer's credential response gives it); None when nothing is. As check.check_sample: its signature verifies under
    its x5chain, the chain and leaf are the entry's, its docType is one the entry grants, and, with authorities, a
    certificate of its chain names one of the entry's roots as its authority key identifier."""
    try:
        held = _fields(read(b64u_decode(sample.strip())), {"issuerAuth"})
        issuer_auth = sign1(held["issuerAuth"])
    except (CborError, JoseError):
        return "the sample is not an mdoc's IssuerSigned in base64url, signed with ES256"
    chain = x5chain(issuer_auth)
    if (
        not chain
        or issuer_auth.payload is None
        or not verified(issuer_auth, chain[0].public_key(), issuer_auth.payload)
    ):
        return "the sample's signature does not verify under its x5chain"
    try:
        signed = mso(issuer_auth.payload)
    except CborError:
        return "the sample's MSO does not read"
    if signed.doctype not in entry.types:
        return "the sample is not of a document type the entry grants"
    if issuer_of(chain, [entry], dt.datetime.fromtimestamp(now, dt.UTC)) is None:
        return "the sample's certificate chain, name or document signer profile is not the entry's"
    wrong = sample_country(entry, chain[0], _sample_issuing_country(held) if entry.country else [])
    if wrong:
        return wrong
    if revocation_unreadable(chain, entry.anchors):
        return (
            "a certificate of the sample names a revocation list this verifier cannot read (it reads a complete "
            "CRL at an http or https distribution point)"
        )
    if authorities:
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


def _sample_issuing_country(issuer_signed: dict[str, Any]) -> list[Any]:
    """Every issuing_country a sample's IssuerSigned holds, in any namespace; none when its items do not read (the
    sample's other checks are not this one's)."""
    try:
        spaces = issuer_items(issuer_signed.get("nameSpaces", {}))
    except CborError:
        return []
    found: list[Any] = []
    for items in spaces.values():
        for item in items:
            try:
                fields = _fields(read(item.inner), ITEM)
            except CborError:
                continue
            if fields.get("elementIdentifier") == "issuing_country":
                found.append(fields.get("elementValue"))
    return found


# What a wallet does with an mdoc it holds: for the simulated wallet (wallet.py), the probe and the tests.


def present(
    issuer_signed: str,
    holder: ec.EllipticCurvePrivateKey,
    *,
    client_id: str,
    nonce: str,
    thumbprint: bytes | None,
    response_uri: str,
    wanted: dict[str, list[str]] | None = None,
) -> str:
    """A DeviceResponse in base64url for one mdoc (its IssuerSigned as the issuer gave it, base64url): the items of
    the elements wanted (by namespace; all of them with None) as the issuer made them, byte for byte, and a device
    signature by holder over this session's transcript."""
    held = _fields(read(b64u_decode(issuer_signed)), {"issuerAuth"})
    doctype = _named_doctype(held["issuerAuth"])
    chosen: dict[str, list[Embedded]] = {}
    for namespace, items in issuer_items(held.get("nameSpaces", {})).items():
        for item in items:
            fields = read(item.inner)
            name = fields.get("elementIdentifier") if isinstance(fields, dict) else None
            if wanted is None or name in wanted.get(namespace, []):
                chosen.setdefault(namespace, []).append(item)
    namespaces = embed({})
    transcript = session_transcript(client_id, nonce, thumbprint, response_uri)
    protected = encode({ALG: -7})
    to_sign = encode(["Signature1", protected, b"", device_authentication(transcript, doctype, namespaces)])
    r, s = decode_dss_signature(holder.sign(to_sign, ec.ECDSA(SHA256())))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    issuer_part: dict[str, Any] = (
        {"nameSpaces": chosen, "issuerAuth": held["issuerAuth"]} if chosen else {"issuerAuth": held["issuerAuth"]}
    )
    response = {
        "version": "1.0",
        "documents": [
            {
                "docType": doctype,
                "issuerSigned": issuer_part,
                "deviceSigned": {
                    "nameSpaces": namespaces,
                    "deviceAuth": {"deviceSignature": [protected, {}, None, signature]},
                },
            }
        ],
        "status": 0,
    }
    return b64u(encode(response))


def _named_doctype(issuer_auth: Any) -> str:
    """The docType the MSO of an issuerAuth names, read as a wallet reads its own credential: without judging it
    (a wallet presents what it holds; the verifier judges)."""
    try:
        payload = issuer_auth.value[2] if isinstance(issuer_auth, Tag) else issuer_auth[2]
        held = read(read(payload).inner)
        return str(held["docType"]) if isinstance(held, dict) else ""
    except (CborError, AttributeError, KeyError, TypeError, IndexError):
        return ""


def doctype_of(issuer_signed: str) -> str:
    """The docType an IssuerSigned's MSO names (for a wallet choosing what to present); empty when it names none.
    CborError when it is not an IssuerSigned."""
    try:
        held = _fields(read(b64u_decode(issuer_signed)), {"issuerAuth"})
    except JoseError as exc:
        raise CborError("not base64url") from exc
    return _named_doctype(held["issuerAuth"])
