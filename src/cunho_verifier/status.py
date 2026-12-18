"""The status lists of the issuers a verifier's parties accept (Token Status List, draft-ietf-oauth-status-list).

Only the lists an issuer entry names are ever fetched, by a refresher that runs beside the requests; a credential
never causes a fetch, and no response waits for one. Each list is kept as its last verified token, in memory and in
the store, so a restart does not depend on the issuer's host. A response is judged from that copy: by what it says
of the credential when the copy is usable and fresh enough for the query, and otherwise as "try again", never as
accepted and never as revoked.

Two ages are kept for a copy. Its checked age is the time since we last fetched it and verified its signature; a
query's max_status_age bounds it. Its issued age is the time since its own iat; the entry's max_issued_age bounds
it, so an issuer's host that keeps serving an old token cannot hide a revocation for longer than that.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import datetime as dt
import hashlib
import math
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from cunho.jose import JoseError, b64u, b64u_decode
from cunho.store import Store
from cunho_verifier import jwtvc, mdoc
from cunho_verifier.check import (
    LEEWAY,
    MAX_CHAIN,
    MAX_LIST,
    ChainCheck,
    Hint,
    IssuerEntry,
    Presented,
    StatusLookup,
    _decode,
    _key,
    _signed,
    _trusted,
    _x5c,
    carries,
    has_profile,
    inflate,
    key_id,
    signed_by,
)
from cunho_verifier.watch import say

MAX_TOKEN = 256 * 1024  # bytes of a status token as it is fetched
MIN_INTERVAL = 30  # seconds: no listed issuer makes us fetch more often
MAX_INTERVAL = 300
RETRIES = (6, 12, 24)  # seconds after a failed refresh, and then every MIN_INTERVAL until one succeeds
LIVE_AGE = 1.0  # seconds old a copy may be when a live_status query judges by it; older, it is fetched again first
NOT_READY_AFTER = 60  # seconds a list may be not fresh before the queries that use it stop taking presentations
WORKERS = 8
Key = tuple[str, str, str]  # party, issuer entry, list URI


class StatusError(Exception):
    """A status token that is not believed, with why (for the operator's log)."""


@dataclass(frozen=True)
class StatusCopy:
    """One verified status token, opened."""

    digest: str  # of the token it was opened from (the token itself is in the store, not kept here)
    iat: int
    exp: int | None
    ttl: int | None
    bits: int
    data: bytes
    checked: float  # when we last fetched it and verified its signature
    ends: float  # when the first certificate of its signer's chain ends
    # Its signer's chain, asked about again whenever the copy is used: a signing certificate revoked after the
    # copy was verified stops the copy from deciding anything.
    chain: tuple[x509.Certificate, ...] = field(default=(), compare=False, repr=False)
    # A Token Status List's (form "token": its bits from the least significant of each byte), or a W3C status list
    # credential's (form "w3c": one bit, index 0 the most significant bit of the first byte), whose purpose
    # (revocation or suspension) says what a set bit means.
    form: str = "token"
    purpose: str = ""
    kind: str = ""  # a W3C list's credential type (BitstringStatusListCredential, StatusList2021Credential)
    # The key that signed it where no certificate carries it (a DID issuer's pinned list key), by its fingerprint:
    # remembered as a list signer's (ListKeys.remember), as a certificate's key is.
    signer_key: str = ""

    def usable(self, entry: IssuerEntry, now: float) -> bool:
        """Within its own exp, where it has one (it is recommended, not required), no older by its iat than the
        entry allows, and not from the future."""
        if self.exp is not None and self.exp < now - LEEWAY:
            return False
        return self.iat <= now + LEEWAY and now - self.iat <= entry.max_issued_age

    def value(self, index: int) -> int | None:
        position = index * self.bits
        if index < 0 or position // 8 >= len(self.data):
            return None
        if self.form == "w3c":
            return (self.data[index // 8] >> (7 - index % 8)) & 1
        return (self.data[position // 8] >> (position % 8)) & ((1 << self.bits) - 1)


def open_token(
    token: str,
    uri: str,
    entry: IssuerEntry,
    now: float,
    checked: float | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> StatusCopy:
    """The token as a verified copy, or StatusError. It is a statuslist+jwt signed with ES256 for this very URI; its
    signing certificate chains to the same entry's roots, has the profile of a signer, and carries one of the
    entry's signers names (a certificate the same CA issued to someone else does not sign this issuer's lists);
    and its list decompresses within the cap."""
    token = token.strip()
    if len(token) > MAX_TOKEN or token.count(".") != 2 or not token.isascii():
        raise StatusError("not a status token")
    head, body, signature = token.split(".")
    try:
        header, payload = _decode(head), _decode(body)
    except ValueError as exc:
        raise StatusError("not a status token") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise StatusError("not a status token")
    if header.get("typ") != "statuslist+jwt" or header.get("alg") != "ES256":
        raise StatusError("not a statuslist+jwt signed with ES256")
    if payload.get("sub") != uri:
        raise StatusError("for another list")
    if not isinstance(header.get("x5c"), list) or len(header["x5c"]) > MAX_CHAIN:
        raise StatusError("no x5c, or one too long")
    chain = _x5c(header)
    if not chain or not _trusted(chain, list(entry.list_roots), dt.datetime.fromtimestamp(now, dt.UTC)):
        raise StatusError("its signer is not under the entry's roots")
    if not has_profile(chain[0], entry.signers, entry.eku):
        raise StatusError("its signer is not one the entry names")
    if _signs_cards(chain, entry, everyone):
        raise StatusError("its signer is the entry's credential signer, which signs no list (one_key apart)")
    if not _signed(_key(chain[0]), f"{head}.{body}", signature):
        raise StatusError("its signature does not verify")
    iat, exp, ttl = payload.get("iat"), payload.get("exp"), payload.get("ttl")
    if type(iat) is not int or (exp is not None and type(exp) is not int):
        raise StatusError("no iat, or an exp that is not a time")
    held = payload.get("status_list")
    bits = held.get("bits") if isinstance(held, dict) else None
    if not isinstance(held, dict) or type(bits) is not int or bits not in (1, 2, 4, 8):
        raise StatusError("no readable status_list")
    if not isinstance(held.get("lst"), str):
        raise StatusError("no readable status_list")
    try:
        data = inflate(b64u_decode(held["lst"]), MAX_LIST)
    except ValueError as exc:
        raise StatusError("a list that does not decompress, is larger than the cap, or is cut short") from exc
    below = [cert for cert in chain if cert not in entry.list_roots]
    ends = min(cert.not_valid_after_utc for cert in below).timestamp()
    lives = ttl if type(ttl) is int and ttl > 0 else None
    digest = hashlib.sha256(token.encode()).hexdigest()
    return StatusCopy(digest, iat, exp, lives, bits, data, now if checked is None else checked, ends, tuple(chain))


CWT_TYPE = "application/statuslist+cwt"
# The claims of a Status List Token in CWT form (draft-ietf-oauth-status-list -14 §5.2, the version HAIP 1.0 pins):
# sub, exp, iat (RFC 8392), ttl and status_list.
SUB, EXP, IAT, TTL, STATUS_LIST = 2, 4, 6, 65534, 65533


def open_cwt(
    raw: bytes,
    uri: str,
    entry: IssuerEntry,
    now: float,
    checked: float | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> StatusCopy:
    """A Status List Token in CWT form as a verified copy, or StatusError: what an mdoc's issuer serves (CIR
    2024/2979 Annex II EAA-6.2.10.1-07: "a status list token in CWT format"). It is read by the mdoc module's strict
    CBOR reader and judged as the JWT form is: a COSE_Sign1 whose protected header names the type
    application/statuslist+cwt and ES256 (-7 or -9); its x5chain (protected, where CIR 2024/2979 EAA-6.2.10.1-08
    puts it, or unprotected) a valid path to the entry's status roots (list_roots), never to a root the credential
    names, its leaf the profile of a signer carrying one of the entry's signers; the signature over the protected
    header and payload as received; sub this very URI, iat a time, exp a time where given; and status_list's lst
    the raw zlib bytes (not base64url, as in the JWT), inflated within the cap. Its digest is over the bytes."""
    if not isinstance(raw, bytes) or len(raw) > MAX_TOKEN:
        raise StatusError("not a status token")
    try:
        token = mdoc.read(raw, MAX_TOKEN)
        if isinstance(token, mdoc.Tag) and token.number == 61:
            token = token.value  # the CWT tag (RFC 8392 §6), which a CWT may carry around its COSE_Sign1
        message = mdoc.sign1(token)
        claims = mdoc.read(message.payload) if message.payload is not None else None
    except mdoc.CborError as exc:
        raise StatusError("not a status token in CWT form") from exc
    if message.protected.get(16) != CWT_TYPE or message.protected.get(1) not in (-7, -9):
        raise StatusError("not a statuslist+cwt signed with ES256")
    if not isinstance(claims, dict) or claims.get(SUB) != uri:
        raise StatusError("for another list")
    chain = mdoc.x5chain(message)
    if not chain or not _trusted(chain, list(entry.list_roots), dt.datetime.fromtimestamp(now, dt.UTC)):
        raise StatusError("its signer is not under the entry's roots")
    if not has_profile(chain[0], entry.signers, entry.eku):
        raise StatusError("its signer is not one the entry names")
    if _signs_cards(chain, entry, everyone):
        raise StatusError("its signer is the entry's credential signer, which signs no list (one_key apart)")
    if message.payload is None or not mdoc.verified(message, _key(chain[0]), message.payload):
        raise StatusError("its signature does not verify")
    iat, exp, ttl = claims.get(IAT), claims.get(EXP), claims.get(TTL)
    if type(iat) is not int or (exp is not None and type(exp) is not int):
        raise StatusError("no iat, or an exp that is not a time")
    held = claims.get(STATUS_LIST)
    bits = held.get("bits") if isinstance(held, dict) else None
    if (
        not isinstance(held, dict)
        or type(bits) is not int
        or bits not in (1, 2, 4, 8)
        or type(held.get("lst")) is not bytes
    ):
        raise StatusError("no readable status_list")
    try:
        data = inflate(held["lst"], MAX_LIST)
    except ValueError as exc:
        raise StatusError("a list that does not decompress, is larger than the cap, or is cut short") from exc
    below = [cert for cert in chain if cert not in entry.list_roots]
    ends = min(cert.not_valid_after_utc for cert in below).timestamp()
    lives = ttl if type(ttl) is int and ttl > 0 else None
    digest = hashlib.sha256(raw).hexdigest()
    return StatusCopy(digest, iat, exp, lives, bits, data, now if checked is None else checked, ends, tuple(chain))


# A W3C status list credential (form vc of an entry's status): the credential types it is of, the subject's type in
# each, and how its encodedList is written (Bitstring Status List: multibase base64url, "u"; StatusList2021: plain
# base64url), each GZIP.
VC_LISTS = {
    "BitstringStatusListCredential": ("BitstringStatusList", "u"),
    "StatusList2021Credential": ("StatusList2021", ""),
}


def open_vc_list(
    token: str,
    uri: str,
    entry: IssuerEntry,
    now: float,
    checked: float | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> StatusCopy:
    """A W3C status list credential as a JWT (a BitstringStatusListCredential, or a StatusList2021Credential) as a
    verified copy, or StatusError: what an issuer of W3C credentials serves for their credentialStatus. It is read
    by jwtvc's reader (the same strict JSON, the same shapes, one issuer) and judged as a statuslist+jwt is: its x5c
    a valid path to the entry's list roots, its leaf a signer that carries one of the entry's signers and none of a
    credential signer's names (_signs_cards), its signature verifying (ES256 or ES384), its id this very URI (jti
    and id, each where given, one at least), iat (or else nbf) a time, every end it carries not past; its subject
    one list of purpose revocation or suspension, its encodedList inflated within the cap. A list signer is known by
    its certificate's name; a key named without x5c signs a list only for an issuer known by its DID that pins it
    for its lists (status.signer_keys), never one any entry the node holds takes for its credentials
    (signer_keys) or lists in status.former (_bare_signer)."""
    token = token.strip()
    try:
        held = jwtvc.read_jwt(token)
        credential, version = jwtvc.shape(held.payload, "vc")
        iss = jwtvc.issuer(held.payload, credential, version)
    except Hint as exc:
        raise StatusError("not a W3C status list credential as a JWT") from exc
    if held.header.get("typ") not in (None, "JWT", "vc+jwt"):
        raise StatusError("not a W3C status list credential as a JWT")
    if "x5c" not in held.header and not entry.status_keys:
        raise StatusError("no x5c, and the entry pins no key for its lists (status.signer_keys)")
    if "x5c" in held.header and (
        not isinstance(held.header["x5c"], list) or not 1 <= len(held.header["x5c"]) <= MAX_CHAIN
    ):
        raise StatusError("no x5c, or one too long")
    ids = [value for value in (held.payload.get("jti"), credential.get("id")) if value is not None]
    if not ids or any(value != uri for value in ids):
        raise StatusError("for another list")
    named = [kind for kind in credential.get("type", []) if kind in VC_LISTS]
    kinds = [VC_LISTS[kind] for kind in named]
    subject = credential.get("credentialSubject")
    if len(kinds) != 1 or not isinstance(subject, dict) or subject.get("type") != kinds[0][0]:
        raise StatusError("not a Bitstring Status List or StatusList2021 credential")
    # One bit an entry (the only size an entry is read with, jwtvc.credential_status): a list that says another size,
    # or carries the messages of a larger one, would put another credential's bits under an index.
    size = subject.get("statusSize", 1)
    if type(size) is not int or size != 1 or "statusMessage" in subject:
        raise StatusError("a list whose entries are not one bit")
    purpose, encoded = subject.get("statusPurpose"), subject.get("encodedList")
    if purpose not in jwtvc.PURPOSES or not isinstance(encoded, str) or not encoded.startswith(kinds[0][1]):
        raise StatusError("no readable list of purpose revocation or suspension")
    chain: list[x509.Certificate] = []
    bare = ""
    if "x5c" in held.header:
        chain = _x5c(held.header)
        if not chain or not _trusted(chain, list(entry.list_roots), dt.datetime.fromtimestamp(now, dt.UTC)):
            raise StatusError("its signer is not under the entry's roots")
        if not has_profile(chain[0], entry.signers, entry.eku):
            raise StatusError("its signer is not one the entry names")
        if _signs_cards(chain, entry, everyone):
            raise StatusError("its signer is the entry's credential signer, which signs no list (one_key apart)")
        if held.header["alg"] == "EdDSA" or not jwtvc.verify(
            held.header["alg"], _key(chain[0]), held.signing_input, held.signature
        ):
            raise StatusError("its signature does not verify")
    else:
        bare = _bare_signer(held, iss, entry, everyone)
    try:
        begins, _, ends = jwtvc.validity(held.payload, credential, version)
    except ValueError as exc:
        raise StatusError("a time that is not one") from exc
    iat = held.payload.get("iat", held.payload.get("nbf"))
    if type(iat) is not int:
        raise StatusError("no iat (nor nbf)")
    if any(begin > now + LEEWAY for begin in begins):
        raise StatusError("not valid yet")
    try:
        data = inflate(b64u_decode(encoded[len(kinds[0][1]) :]), MAX_LIST, gzip=True)
    except (ValueError, JoseError) as exc:
        raise StatusError("a list that does not decompress, is larger than the cap, or is cut short") from exc
    below = [cert for cert in chain if cert not in entry.list_roots]
    # (A list signed by a pinned key has no certificate to end: its end is the key's taking out of the file.)
    ends_at = min(cert.not_valid_after_utc for cert in below).timestamp() if below else 0.0
    exp = int(min(ends)) if ends else None
    digest = hashlib.sha256(token.encode()).hexdigest()
    made = now if checked is None else checked
    copy = StatusCopy(digest, iat, exp, None, 1, data, made, ends_at, tuple(chain), "w3c", str(purpose), named[0])
    return dataclasses.replace(copy, signer_key=bare)


def _bare_signer(held: jwtvc.Jwt, iss: str, entry: IssuerEntry, everyone: Sequence[IssuerEntry]) -> str:
    """A list that comes with no certificate is taken only signed by a key its header and iss name alike
    (jwtvc.named_key: a jwk, a did:key or did:jwk kid or iss; never resolved), Ed25519 or P-256, that the entry pins
    for its lists (status.signer_keys); never a key some entry the node holds takes for its credentials (signer_keys)
    or lists in status.former, whatever the file says. Its fingerprint; StatusError otherwise."""
    key = jwtvc.named_key(held.header, iss)
    if key is None or not jwtvc.issuer_key(key):
        raise StatusError("no key named alike by its header and iss, of a kind taken (Ed25519, P-256)")
    held_key = jwtvc.key_fingerprint(key)
    if held_key not in entry.status_keys:
        raise StatusError("its key is not one the entry pins for its lists (status.signer_keys)")
    for other in (entry, *everyone):
        if held_key in other.signer_keys or held_key in other.former:
            raise StatusError("its key signs credentials, or once signed lists (signer_keys, status.former)")
    if not jwtvc.verify(held.header["alg"], key, held.signing_input, held.signature):
        raise StatusError("its signature does not verify")
    return held_key


def _signs_cards(chain: list[x509.Certificate], entry: IssuerEntry, everyone: Sequence[IssuerEntry] = ()) -> bool:
    """Whether a list's signer is one that some entry the node holds takes for its credentials' signer: a leaf that
    carries the name of any SD-JWT VC (or W3C credential) entry's credential signer (this entry, or any of everyone,
    every party),
    whatever it is under and whatever chain comes with it, or one that carries a document signer's extended key
    usage (id-mdl-kp-mdlDS, or ISO/IEC 23220-4's mdocDS), since an issuer's x5chain may stop below the IACA and a
    key of that purpose signs mdocs. One exception: an entry that says one_key takes the certificate of its own
    name as its lists' signer too, whichever other entry names it for credentials (another party's record of the
    same issuer never changes how this one is judged)."""
    if mdoc.signer_purpose(chain[0]):
        return True
    for other in (entry, *everyone):
        if other.format not in ("dc+sd-jwt", jwtvc.FORMAT) or not other.name or not carries(chain[0], [other.name]):
            continue
        if entry.one_key and other.name == entry.name:
            continue
        return True
    return False


def opened(
    token: str | bytes,
    uri: str,
    entry: IssuerEntry,
    now: float,
    checked: float | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> StatusCopy:
    """A token of the form the entry's lists are served in (entry.status_form): the JWT as text, the CWT as bytes,
    a W3C status list credential (vc) as text."""
    if entry.status_form == "vc":
        return open_vc_list(token if isinstance(token, str) else "", uri, entry, now, checked, everyone)
    if entry.status_form == "cwt":
        return open_cwt(token if isinstance(token, bytes) else b"", uri, entry, now, checked, everyone)
    return open_token(token if isinstance(token, str) else "", uri, entry, now, checked, everyone)


PER_ENTRY = 64  # list signers' keys remembered for one issuer entry of one party, at most
KEPT_AFTER = 7 * 86400  # seconds a key is kept after its certificate's notAfter (clocks apart, a late revocation)
# How long a list key that no certificate carries (a DID issuer's pinned list key) is kept after it last signed a
# list this node verified: it has no notAfter to keep it by, so a fixed long time, past a year of rotations.
BARE_KEPT = 400 * 86400
SUBJECTS = 8  # names one remembered key was certified under, kept with it (the issuers its certificates name)


class KeysFull(StatusError):
    """An entry's lists came with more list signers' keys than the node keeps for it, none of whose certificates
    has run out: the list is not taken (a key not remembered could sign a credential later), and the operator is
    told."""


@dataclass
class _Seen:
    """A key the node verified in a status list's chain of one entry: of the list certificates it came in, the one
    that lives longest; the names it was certified under (the issuer a certificate it signed names); and until when
    it is kept: the latest notAfter of any certificate the node saw it in, a list chain's or a credential chain's
    that verified, and KEPT_AFTER beyond."""

    cert: x509.Certificate
    until: float
    subjects: tuple[str, ...] = ()


def _merged(held: _Seen | None, seen: _Seen) -> _Seen:
    """What is known of one key from two sightings of it: the longer-lived list certificate, the later end, the
    names of both (the latest SUBJECTS)."""
    if held is None:
        return seen
    cert = seen.cert if seen.cert.not_valid_after_utc > held.cert.not_valid_after_utc else held.cert
    subjects = held.subjects + tuple(name for name in seen.subjects if name not in held.subjects)
    return _Seen(cert, max(held.until, seen.until), subjects[-SUBJECTS:])


def _name(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except Exception:  # noqa: BLE001 - a name that does not print is no name a remembered key was certified under
        return ""


class ListKeys:
    """The keys of the status-list signers of every list chain the node verified, for each entry of each party
    apart (an issuer's lists fill only its own entry's place): the current signer and those before a rotation. A
    credential whose chain holds one of them, or a certificate one of them signed, is not its issuer's (overlap),
    whichever list it names. A row is a key, not a certificate (an issuer that certifies one key again for every
    token fills one row), kept until the latest notAfter of the certificates the node saw it in, with KEPT_AFTER
    beyond: until then such a certificate could pass for a credential signer's. They are kept in the store, so a
    restart forgets none; at most PER_ENTRY for one entry, and when an entry would pass that with no key's
    certificates run out, its list is refused (KeysFull) rather than a key forgotten.

    one_key is never stored: it is asked at every answer, of the entry the credential is verified under. A
    remembered key signs a card only for an entry that says one_key now and whose list signer it is now (its list
    certificate carries a name of the entry's status.signers); for every other entry, of this party or another,
    and for the same entry once one_key is out or under another id, it signs none."""

    def __init__(self, store: Store | None) -> None:
        self.store = store
        self._seen: dict[str, dict[str, _Seen]] = {}
        # Keys that signed lists with no certificate, by owner and fingerprint: until when each is kept (BARE_KEPT).
        self._bare: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()
        if store is None:
            return
        for row, value in store.items("listbarekeys"):
            try:
                owner, held, until = str(value["owner"]), str(value["key"]), float(value["until"])
            except (KeyError, TypeError, ValueError):
                continue
            if row == f"{owner}|{held}":
                self._bare.setdefault(owner, {})[held] = until
        # The release before kept its list signers in the namespace listkey. No node runs it (only trials did), so
        # nothing is carried over: its rows go.
        for row, _ in store.items("listkey"):
            store.delete("listkey", row)
        again: dict[str, tuple[str, list[str]]] = {}
        for row, value in store.items("listkeys"):
            try:
                owner = str(value["owner"])
                cert = x509.load_der_x509_certificate(b64u_decode(value["cert"]))
                subjects = value.get("subjects", [_name(cert.subject)])
                kept = _Seen(cert, float(value["until"]), tuple(str(name) for name in subjects)[-SUBJECTS:])
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            name = f"{owner}|{key_id(cert)}"
            place = self._seen.setdefault(owner, {})
            place[name] = _merged(place.get(name), kept)
            if name != row:
                # A row of one certificate (an earlier release wrote them, with a mark of one_key that is not
                # read): written again as its key's.
                again.setdefault(name, (owner, []))[1].append(row)
        for name, (owner, rows) in again.items():
            self._write(name, owner, self._seen[owner][name], time.time())
            for row in rows:
                store.delete("listkeys", row)

    def _write(self, row: str, owner: str, kept: _Seen, now: float) -> None:
        if self.store is None:
            return
        value = {
            "owner": owner,
            "key": row.rsplit("|", 1)[1],
            "cert": b64u(kept.cert.public_bytes(Encoding.DER)),
            "until": kept.until,
            "subjects": list(kept.subjects),
        }
        self.store.put("listkeys", row, value, max(kept.until - now, 60.0))

    @staticmethod
    def seen_keys(store: Store) -> set[str]:
        """The keys (as key_id names them) the store remembers having signed a list of any entry: what `cv apply`
        compares the keys of status.former with."""
        listed = [row for namespace in ("listkeys", "listbarekeys") for row, _ in store.items(namespace)]
        return {row.rsplit("|", 1)[1] for row in listed}

    def remember(
        self, chain: Sequence[x509.Certificate], entry: IssuerEntry, now: float, owner: str, bare: str = ""
    ) -> None:
        """The signer of a list chain just verified under the entry of owner (party|entry), or, for a list that came
        with no certificate, its key by fingerprint (bare: remember_bare). KeysFull when the entry's place is full of
        keys whose certificates are all still valid."""
        if not chain:
            if bare:
                self.remember_bare(bare, now, owner)
            return
        leaf = chain[0]
        row = f"{owner}|{key_id(leaf)}"
        seen = _Seen(leaf, leaf.not_valid_after_utc.timestamp() + KEPT_AFTER, (_name(leaf.subject),))
        gone: list[str] = []
        with self._lock:
            place = self._seen.setdefault(owner, {})
            held = place.get(row)
            kept = _merged(held, seen)
            if held is not None and kept == held:
                return
            if held is None:
                gone = [name for name, was in place.items() if was.until < now]
                for name in gone:
                    del place[name]
                if len(place) >= PER_ENTRY:
                    raise KeysFull(
                        f"its lists came with more than {PER_ENTRY} signers' keys still valid; none is forgotten"
                    )
            place[row] = kept
        if self.store is None:
            return
        for name in gone:
            self.store.delete("listkeys", name)
        self._write(row, owner, kept, now)

    def remember_bare(self, key: str, now: float, owner: str) -> None:
        """A list key that no certificate carries, by its fingerprint, under owner (party|entry): kept BARE_KEPT
        after the last list it signed that this node verified (written again at most once a day), in the store, so a
        restart forgets none; at most PER_ENTRY such keys for one entry, as for certificates' keys (KeysFull)."""
        until = now + BARE_KEPT
        with self._lock:
            place = self._bare.setdefault(owner, {})
            if key in place and place[key] >= until - 86400:
                return
            gone = [held for held, kept in place.items() if kept < now]
            for held in gone:
                del place[held]
            if key not in place and len(place) >= PER_ENTRY:
                raise KeysFull(
                    f"its lists came with more than {PER_ENTRY} pinned list keys still kept; none is forgotten"
                )
            place[key] = until
        if self.store is None:
            return
        for held in gone:
            self.store.delete("listbarekeys", f"{owner}|{held}")
        self.store.put("listbarekeys", f"{owner}|{key}", {"owner": owner, "key": key, "until": until}, BARE_KEPT)

    def _bare_keys(self, now: float) -> set[str]:
        with self._lock:
            return {held for place in self._bare.values() for held, until in place.items() if until >= now}

    @classmethod
    def held(cls, chain: Sequence[x509.Certificate], entry: IssuerEntry, now: float, owner: str) -> ListKeys:
        """The signer of one list chain of owner alone, remembered nowhere."""
        made = cls(None)
        made.remember(chain, entry, now, owner)
        return made

    def overlap(self, chain: Sequence[x509.Certificate], now: float, entry: IssuerEntry | None = None) -> bool:
        """Whether a credential's chain, verified under entry, holds a key the node saw sign a list (any party, any
        entry), or a certificate such a key signed; one_key aside, as the entry says it now (the class's
        docstring). A certificate of the chain that holds a remembered key keeps that key remembered as long as it
        lives, where that is longer."""

        def exempt(kept: _Seen) -> bool:
            return entry is not None and entry.one_key and has_profile(kept.cert, entry.signers, entry.eku)

        bare = self._bare_keys(now)  # a certificate of a key that signed lists with none signs no card either
        if bare and any(key_id(cert) in bare for cert in chain):
            return True

        with self._lock:
            seen = [
                (owner, row, kept)
                for owner, held in self._seen.items()
                for row, kept in held.items()
                if kept.until >= now
            ]
        if not seen:
            return False
        keys = {key_id(cert): cert for cert in chain}
        self._extend(
            [
                (owner, row, kept, keys[row.rsplit("|", 1)[1]])
                for owner, row, kept in seen
                if row.rsplit("|", 1)[1] in keys
            ],
            now,
        )
        counted = [(row.rsplit("|", 1)[1], kept) for _, row, kept in seen if not exempt(kept)]
        if any(key in keys for key, _ in counted):
            return True
        for cert in chain:
            issuer = _name(cert.issuer)
            if any(issuer in kept.subjects and signed_by(cert, kept.cert) for _, kept in counted):
                return True
        return False

    def holds(self, key: str, now: float, entry: IssuerEntry | None = None) -> bool:
        """Whether a credential's signing key that no certificate carries (a key the entry pins, jwtvc.py), by its
        fingerprint, is a key the node saw sign a list (any party, any entry); one_key aside, as overlap says."""
        if key in self._bare_keys(now):  # (a key that signed lists with no certificate: no one_key for it)
            return True
        with self._lock:
            seen = [kept for held in self._seen.values() for row, kept in held.items() if row.endswith(f"|{key}")]
        return any(
            kept.until >= now
            and not (entry is not None and entry.one_key and has_profile(kept.cert, entry.signers, entry.eku))
            for kept in seen
        )

    def _extend(self, found: list[tuple[str, str, _Seen, x509.Certificate]], now: float) -> None:
        """Each remembered key that a credential's chain holds (a chain that verified), kept as long as that
        certificate of it lives too, where that is later."""
        for owner, row, kept, cert in found:
            until = cert.not_valid_after_utc.timestamp() + KEPT_AFTER
            if until <= kept.until:
                continue
            longer = _Seen(kept.cert, until, kept.subjects)
            with self._lock:
                place = self._seen.get(owner, {})
                if place.get(row) is not kept:
                    continue
                place[row] = longer
            self._write(row, owner, longer, now)


@dataclass
class Wanted:
    """A list some party's entry names: the entry it is verified under, and the smallest max_status_age of the
    queries that use it."""

    entry: IssuerEntry
    max_status_age: int


@dataclass
class _Slot:
    entry: IssuerEntry  # the entry its copy was verified under: a copy is never used under another
    copy: StatusCopy | None = None
    loaded: bool = False  # whether the store was asked for a copy kept from before
    due: float = 0.0  # when it is fetched next
    schedule: float = 0.0  # when its regular refresh is next; retries do not move it
    failed: int = 0
    busy: bool = False
    refreshed: bool = False  # whether a refresh has succeeded since this process started


def log(line: str) -> None:
    say(f"verifier status: {line}")


class Statuses:
    """The verified copies, one per party, issuer entry and list, and the refresher that keeps them."""

    def __init__(
        self,
        store: Store,
        fetch: Callable[[str], str | None],
        wanted: Callable[[], dict[Key, Wanted]],
        tell: Callable[[str, Key, bool], None] | None = None,
        chains: ChainCheck | None = None,
        fetch_cwt: Callable[[str], bytes | None] | None = None,
        everyone: Callable[[], Sequence[IssuerEntry]] | None = None,
        fetch_vc: Callable[[str], str | None] | None = None,
    ) -> None:
        self.store = store
        # Every issuer entry the node holds, every party: a list's signer that one of them takes as its credentials'
        # signer signs no list of any (_signs_cards). None: the entries whose lists are wanted.
        self._everyone = everyone or (lambda: [want.entry for want in self._wanted().values()])
        self.list_keys = ListKeys(store)
        self._fetch = fetch
        # A list in CWT form is fetched as bytes (Accept: application/statuslist+cwt); none: such lists are not had.
        self._fetch_cwt = fetch_cwt or (lambda uri: None)
        # A W3C status list credential is fetched as text (Accept: application/vc+jwt); none: such lists are not had.
        self._fetch_vc = fetch_vc or (lambda uri: None)
        self._wanted = wanted
        # What is known of the revocation of a list signer's certificates (crl.py): a token whose signer is revoked
        # is not taken, and a copy is used only while its signer is known not to be revoked.
        self._chains = chains
        # Told when a list's token was already half its allowed age when fetched ("old"): its issuer may have
        # stopped publishing. (Whether a list is down is asked, not told: see down().)
        self._tell = tell or (lambda what, key, holds: None)
        self._slots: dict[Key, _Slot] = {}
        self._unmapped_said: dict[tuple[str, str, str], float] = {}
        self._running: list[concurrent.futures.Future[None]] = []
        self._known: set[Key] | None = None  # the lists wanted when the store was last cleared of the others
        self._lock = threading.Lock()
        self._live: dict[Key, threading.Lock] = {}  # one live fetch of a list at a time; the others wait for it
        self._pool = concurrent.futures.ThreadPoolExecutor(WORKERS, thread_name_prefix="status")

    @staticmethod
    def _row(key: Key) -> str:
        return "|".join(key)

    @staticmethod
    def interval(wanted: Wanted, copy: StatusCopy | None) -> float:
        """How long until the list's next regular refresh: no more than its own ttl, half of what the strictest
        query tolerates, a third of what the entry tolerates, or five minutes; and no less than half a minute."""
        bounds: list[float] = [wanted.max_status_age / 2, wanted.entry.max_issued_age / 3, MAX_INTERVAL]
        if copy is not None and copy.ttl is not None:
            bounds.append(copy.ttl)
        return max(MIN_INTERVAL, min(bounds))

    def _slot(self, key: Key, wanted: Wanted, now: float) -> _Slot:
        """The list's slot, made on first sight with the copy the store kept, if that copy is still believed under
        the entry as it is now. An entry that changed under the same id (other roots, other signers) starts over:
        what was verified under the old one is not used under the new one, and the list is fetched at once."""
        with self._lock:
            slot = self._slots.get(key)
            if slot is None or slot.entry != wanted.entry:
                slot = self._slots[key] = _Slot(wanted.entry)
            if slot.loaded:
                return slot
        row = self.store.get("status", self._row(key))  # a store that fails here is asked again at the next look
        at = self.store.get("statusat", self._row(key))
        kept = None
        if isinstance(row, dict):
            try:
                verified = max(float(row["verified"]), float(at) if isinstance(at, int | float) else 0.0)
                if not math.isfinite(verified) or verified > now + LEEWAY:
                    raise ValueError("a time that cannot be")
                held = b64u_decode(str(row["token"])) if row.get("form") == "cwt" else str(row["token"])
                kept = opened(held, key[2], wanted.entry, now, verified, self._everyone())
                self.list_keys.remember(kept.chain, wanted.entry, now, f"{key[0]}|{key[1]}", kept.signer_key)
            except (StatusError, KeyError, TypeError, ValueError):
                kept = None
        with self._lock:
            if not slot.loaded:
                slot.loaded = True
                if slot.copy is None and kept is not None and kept.usable(wanted.entry, now):
                    slot.copy = kept
        return slot

    def refresh_one(self, key: Key, wanted: Wanted, now: float | None = None) -> bool:
        """Fetch the list and keep it if it verifies and is not older than the copy held. False is a failed refresh:
        nothing is replaced, and the time the copy was checked does not move."""
        now = time.time() if now is None else now
        slot = self._slot(key, wanted, now)
        try:
            form = wanted.entry.status_form
            token: str | bytes | None = (
                self._fetch_cwt(key[2])
                if form == "cwt"
                else self._fetch_vc(key[2])
                if form == "vc"
                else self._fetch(key[2])
            )
            if token is None:
                raise StatusError("it could not be fetched")
            fresh = opened(token, key[2], wanted.entry, now, None, self._everyone())
            if not fresh.usable(wanted.entry, now):
                raise StatusError("the token fetched is expired, too old or from the future")
            owner = f"{key[0]}|{key[1]}"
            chains = self._chains if fresh.chain else None  # (a pinned list key has no certificate to revoke)
            if chains is not None and chains(fresh.chain, wanted.entry.list_roots, now, owner) == "revoked":
                raise StatusError("its signer's certificate is revoked")
            held = slot.copy
            if held is not None and held.usable(wanted.entry, now) and fresh.iat < held.iat:
                raise StatusError("the token fetched is older than the one held")
            self.list_keys.remember(fresh.chain, wanted.entry, now, owner, fresh.signer_key)
        except StatusError as exc:
            log(f"a list of {key[0]}/{key[1]} was not refreshed: {exc}")
            if isinstance(exc, KeysFull):
                self._tell("keys_full", key, True)
            return False
        with self._lock:
            if self._slots.get(key) is not slot:  # the list left its entry, or the entry changed, meanwhile
                return False
            same = held is not None and held.digest == fresh.digest
            slot.copy = fresh
        row = self._row(key)
        if same:
            # The same token as before: only the time it was checked moves, in a row of its own, so a large list
            # is not written again at every refresh.
            self.store.put("statusat", row, now, None)
        else:
            kept = {"token": b64u(token), "form": "cwt"} if isinstance(token, bytes) else {"token": token.strip()}
            self.store.put("status", row, kept | {"verified": now}, None)
        with self.store.atomic():
            ends = self.store.get("issuercert", f"{key[0]}|{key[1]}")
            ends = dict(ends) if isinstance(ends, dict) else {}
            if fresh.chain:  # (a list signed by a pinned key has no certificate's end to show)
                self.store.put("issuercert", f"{key[0]}|{key[1]}", ends | {"status": fresh.ends}, None)
        if now - fresh.iat > wanted.entry.max_issued_age / 2:
            log(f"a list of {key[0]}/{key[1]} was already old when fetched: is its issuer still publishing?")
            self._tell("old", key, True)
        return True

    def _attempt(self, key: Key, wanted: Wanted, slot: _Slot) -> None:
        now = time.time()
        try:
            done = self.refresh_one(key, wanted, now)
        except Exception as exc:  # noqa: BLE001 - a store or a fetcher that fails once is tried again
            log(f"a refresh failed ({type(exc).__name__})")
            done = False
        with self._lock:
            if done:
                # The token just fetched may ask to be fetched again sooner than the one before it did (its ttl).
                slot.schedule = min(slot.schedule, now + self.interval(wanted, slot.copy))
                slot.failed, slot.due, slot.refreshed = 0, max(slot.schedule, now), True
            else:
                slot.due = now + (RETRIES[slot.failed] if slot.failed < len(RETRIES) else MIN_INTERVAL)
                slot.failed += 1
                if slot.failed == len(RETRIES) + 1:
                    log(f"a list of {key[0]}/{key[1]} has not refreshed after {len(RETRIES)} retries")
            slot.busy = False

    def tick(self, wait: bool = False) -> None:
        """Start the refresh of every list that is due, each on a thread of the pool, so one slow issuer stalls
        nobody else; forget the lists no entry names any more. With wait, return once those refreshes ended."""
        now, wanted = time.time(), self._wanted()
        started = []
        for key, want in wanted.items():
            slot = self._slot(key, want, now)
            with self._lock:
                if slot.busy or now < slot.due:
                    continue
                slot.busy = True
                if now >= slot.schedule:
                    slot.schedule = now + self.interval(want, slot.copy)
            started.append(self._pool.submit(self._attempt, key, want, slot))
        with self._lock:
            self._running = [future for future in self._running if not future.done()] + started
        with self._lock:
            for key in [key for key in self._slots if key not in wanted]:
                del self._slots[key]
        if set(wanted) != self._known:
            # What the store keeps of lists no entry names any more goes, whenever that set changes and at the
            # start: also a list taken out while the verifier was down, or written by a refresh that was under way.
            rows = {self._row(key) for key in wanted}
            for namespace in ("status", "statusat"):
                for row, _ in self.store.items(namespace):
                    if row not in rows:
                        self.store.delete(namespace, row)
            self._known = set(wanted)
        if wait:
            concurrent.futures.wait(started)

    def live(self, party: str, entries: Sequence[str], now: float | None = None) -> None:
        """For a query with live_status: every list of the party's named entries whose copy was checked more than
        LIVE_AGE seconds ago is fetched again, now, before the response is judged. Responses that arrive together
        wait for one fetch of a list, not one each. A fetch that fails changes nothing: the copy held judges as
        before, by its own ages, so an issuer's host that is down makes this no less safe than without it."""
        wanted = self._wanted()
        for key, want in wanted.items():
            if key[0] != party or key[1] not in entries:
                continue
            with self._lock:
                gate = self._live.setdefault(key, threading.Lock())
            with gate:
                at = time.time() if now is None else now
                held = self.copy(key, want.entry)
                if held is not None and -LEEWAY <= at - held.checked <= LIVE_AGE:
                    continue  # fetched by another response a moment ago
                try:
                    self.refresh_one(key, want, at)
                except Exception as exc:  # noqa: BLE001 - the copy held still judges, as without live_status
                    log(f"a live fetch failed ({type(exc).__name__})")

    def refresh(self) -> None:
        """Every wanted list, fetched now, whatever its schedule: for a start, and for the tests. A refresh that is
        under way is waited for first, so what this returns with is no older than the call."""
        with self._lock:
            running = list(self._running)
        concurrent.futures.wait(running)
        with self._lock:
            for slot in self._slots.values():
                slot.due = 0.0
        self.tick(wait=True)

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    def copy(self, key: Key, entry: IssuerEntry | None = None) -> StatusCopy | None:
        """The copy held of the list; with entry, only if it was verified under that very entry."""
        with self._lock:
            slot = self._slots.get(key)
            if slot is None or (entry is not None and slot.entry != entry):
                return None
            return slot.copy

    def keys(self) -> list[Key]:
        """The lists looked after now."""
        with self._lock:
            return list(self._slots)

    def down(self) -> dict[Key, bool | None]:
        """For each list looked after, whether its scheduled refresh and every retry after it have failed; None
        while that is not known yet: since this process started the list has neither refreshed nor run out of
        retries, so what was said of it before the start still stands."""
        with self._lock:
            return {
                key: True if slot.failed > len(RETRIES) else False if slot.refreshed else None
                for key, slot in self._slots.items()
            }

    def fresh_until(self, key: Key, entry: IssuerEntry, max_status_age: int, now: float) -> float | None:
        """Until when the copy held is fresh for a query with this max_status_age: usable, and checked no longer
        ago than that. None when no copy is held under this entry, or the one held is dated ahead of the clock.
        Until a refresh has succeeded since the process started the answer has no grace: a copy the store kept
        from before counts only while it is fresh itself, so a start never takes presentations it cannot judge."""
        with self._lock:
            slot = self._slots.get(key)
            held = slot.copy if slot is not None and slot.entry == entry else None
            refreshed = slot is not None and slot.refreshed
        if held is None or held.checked > now + LEEWAY or held.iat > now + LEEWAY:
            return None
        ends = min(held.checked + max_status_age, held.iat + entry.max_issued_age)
        ends = ends if held.exp is None else min(ends, held.exp + LEEWAY)
        return ends + (NOT_READY_AFTER if refreshed else 0)

    def aging(self, now: float) -> dict[Key, bool]:
        """For each list held, whether its copy has passed five sixths of the age its entry allows: its issuer has
        stopped publishing, or its host serves an old token, and it will soon not be believed at all."""
        with self._lock:
            held = {key: (slot.entry, slot.copy) for key, slot in self._slots.items() if slot.copy is not None}
        return {key: now - copy.iat > entry.max_issued_age * 5 / 6 for key, (entry, copy) in held.items() if copy}

    def _unmapped(self, party: str, entry: str, uri: str, now: float) -> None:
        """The list a credential of a trusted issuer names, and the party's file does not: one line of the log
        with its URI, which is what the operator needs to add it. The same list is said once an hour, and at
        most 64 different ones are remembered, so that no stream of cards writes a line each."""
        key = (party, entry, uri)
        with self._lock:
            said = self._unmapped_said
            last = said.get(key)
            if last is not None and 0 <= now - last < 3600:
                return
            for old in [name for name, at in said.items() if not 0 <= now - at < 3600]:
                del said[old]
            if len(said) >= 64:
                return
            said[key] = now
        shown = "".join(char if char.isprintable() else "?" for char in uri[:2048])
        log(f"status_unmapped: a credential of {party}/{entry} names a list the party's file does not: {shown}")

    def lookup(self, party: str, max_status_age: int, pending: Callable[[], None] | None = None) -> StatusLookup:
        """What a party's session asks of a credential's status, from the copies held: no fetch, no wait. pending
        is told when the answer is status_unavailable only because a distribution point of the list signer's chain
        has not been fetched yet (crl.py): the refresher fetches it now, and the operator is not alerted for it."""
        return self._state(party, max_status_age, pending)

    def purposed(
        self, party: str, max_status_age: int, pending: Callable[[], None] | None = None
    ) -> jwtvc.PurposedLookup:
        """lookup, for a W3C credential's status entries too (_state)."""
        return self._state(party, max_status_age, pending)

    def _state(self, party: str, max_status_age: int, pending: Callable[[], None] | None = None) -> Callable[..., str]:
        """What lookup and purposed answer. Each status entry of a W3C credential names the purpose of its list
        (revocation or suspension) and the kind of list it is (jwtvc.LIST_OF), and is judged only by a W3C list of that
        very purpose and kind; a Token Status List
        (purpose "") only by a token. A set bit of a W3C list is revoked or suspended as the list's purpose says. A
        list of another form or purpose than the entry names decides nothing (status_unavailable)."""

        def state(presented: Presented, uri: str, index: int, now: float, purpose: str = "", kind: str = "") -> str:
            entry = presented.entry
            # A credential whose chain holds a key the node saw in a verified list chain, of any list of any entry
            # (ListKeys): not the issuer's, whichever list it names, unless one_key covers the pair. A key no
            # certificate carries (one the entry pins) is asked by itself.
            if self.list_keys.overlap(presented.chain, now, entry):
                return "signer_overlap"
            signer_key = presented.signer_key if isinstance(presented, jwtvc.JwtPresented) else ""
            if signer_key and self.list_keys.holds(signer_key, now, entry):
                return "signer_overlap"
            if uri not in entry.lists:  # compared as the exact string: no prefix, no normalisation
                self._unmapped(party, entry.id, uri, now)
                return "status_unmapped"
            held = self.copy((party, entry.id, uri), entry)
            if held is not None and (held.form, held.purpose, held.kind) != (
                "w3c" if purpose else "token",
                purpose,
                kind,
            ):
                return "status_unavailable"
            value: Any = held.value(index) if held is not None and held.usable(entry, now) else None
            if held is None or value not in (0, 1, 2):
                return "status_unavailable"
            # The list that judges it, too, though it was not refreshed by this node's refresher (ListKeys).
            owner = f"{party}|{entry.id}"
            if held.chain and ListKeys.held(held.chain, entry, now, owner).overlap(presented.chain, now, entry):
                return "signer_overlap"
            # Checked too long ago, or at a time ahead of the clock (a clock set back): not known to be fresh.
            if not -LEEWAY <= now - held.checked <= max_status_age:
                return "status_stale"
            # Its signer's certificates, asked about now: revoked since, or not known now, and the list decides
            # nothing (a list signed with a key its CA revoked could say anything).
            chains = self._chains if held.chain else None  # (a pinned list key has no certificate to revoke)
            signer = chains(held.chain, entry.list_roots, now, owner) if chains is not None else "good"
            if signer == "stale":
                return "status_stale"
            if signer == "pending" and pending is not None:
                pending()
            if signer != "good":
                return "status_unavailable"
            if purpose and value:
                return "revoked" if purpose == "revocation" else "suspended"
            return ("valid", "revoked", "suspended")[value]

        return state
