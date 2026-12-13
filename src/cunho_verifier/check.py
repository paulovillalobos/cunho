"""What the verifier checks in a presentation of an SD-JWT VC (RFC 9901 and draft-ietf-oauth-sd-jwt-vc), in two
steps. authenticate() is the terminal test: the issuer's signature and its chain to a trusted root, and the key
binding JWT (the wallet's key, this request's nonce and client_id, the hash of what it presents); a presentation
that fails it is a Hint, which ends nothing. judge() gives an authentic presentation its verdict: the type, the
time, every disclosure against the digests the issuer signed, the claims asked for, the status list; then the
asker's own rule (check_rules). A failure there is Refused, with the outcome and a code."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
import zlib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PSS, PKCS1v15
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cunho.jose import JoseError, b64u, b64u_decode, strict_json, validate_path
from cunho.revocation import crl_url
from cunho_verifier import paths

_SPKI = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
LEEWAY = 60  # seconds of clock difference taken between the wallet, the issuer and the verifier
KB_MAX_AGE = 300  # how old a key binding JWT may be
MAX_DISCLOSURES = 64
# The claims an SD-JWT VC never discloses selectively (draft-ietf-oauth-sd-jwt-vc: iss, iat, nbf, exp, cnf, vct,
# vct#integrity, aka_vcts, status; RFC 9901: _sd, _sd_alg, ...), as cunho's own issuer has them
# (src/cunho/credentials.py NEVER_DISCLOSED): the verdict rests on them, and is read from what the issuer signed in
# the clear. A disclosure that names one is refused: an exp the holder could withhold would otherwise make an
# expired card one without an end. (sub is not among them: the specification lets it be disclosed, and the verifier
# decides nothing by it.)
NEVER_DISCLOSED = frozenset(
    {"iss", "iat", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status", "_sd", "_sd_alg", "..."}
)
MAX_DEPTH = 8  # how deep the credential's claims, and each disclosed value, may nest
MAX_CHAIN = 4  # certificates in an x5c
MAX_LIST = 1024 * 1024  # bytes of a status list, decompressed
# An issuer identifier as every reader parses it alike: https, a host of lower-case letters, digits and hyphens
# whose last label begins with a letter (so no reader takes it for an address), an optional port, and an optional
# path. No user part, backslash, query, fragment or white space: those are where urllib and a browser disagree on
# which host a URL names (`https://evil.example\@issuer.test` is issuer.test to one and evil.example to the other).
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ISS = re.compile(
    rf"https://(?P<host>(?:{_LABEL}\.)*[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?)(?::(?P<port>[0-9]{{1,5}}))?"
    r"(?P<path>/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?"
)
# What a certificate's revocation, where it names a CRL distribution point, is now (crl.py): good, revoked, or not
# known (pending, unavailable, stale). Asked with the chain of a credential or of a status list, the roots it was
# validated to, the time, and the issuer entry it was matched to (whose distribution points those are).
ChainCheck = Callable[[Sequence[x509.Certificate], Sequence[x509.Certificate], float, str], str]


class Hint(Exception):
    """A posted response that fails the terminal test: it ends nothing, and is only counted by its code."""

    def __init__(self, code: str, flag: str = "", entry: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.flag = flag  # one word more for the operator's log, never for a screen
        self.entry = entry  # with the flag issuer_cert_dates: the issuer entry whose certificate ran out


class Refused(Exception):
    """An authentic presentation that gets a verdict other than accepted: refused, or try_again when it is a check
    of ours that could not be completed. The code says why; the sentence a screen shows belongs to the catalogue."""

    def __init__(self, code: str, claim: str | None = None, outcome: str = "refused") -> None:
        super().__init__(code)
        self.code = code
        self.claim = claim  # the claim a party's rule refused, by name
        self.outcome = outcome


@dataclass(frozen=True)
class IssuerEntry:
    """One issuer a relying party accepts, as its operator recorded it: the roots its signing certificate must chain
    to, the name that certificate must carry, the exact iss of its credentials, and the credential types it is
    accepted for. That a certificate chains to a root on some list is never enough.

    loose is the demo till's own entry and nothing else: any issuer under its roots whose certificate names the iss
    of its credential, with no name, iss or profile of its own. No party's entry is ever loose."""

    id: str
    anchors: tuple[x509.Certificate, ...]
    name: str  # a DNS name, or a URI when it holds "://": looked for among the names of that type only
    iss: str
    types: frozenset[str] = frozenset()
    eku: frozenset[str] = frozenset()
    kind: str = "eaa"  # the credential class the operator recorded; never read from a credential
    loose: bool = False
    # Its status lists: the exact URIs that are ever fetched, the names a list's signing certificate may carry (the
    # issuer's own name unless said), and how old a list's token may be, by its own iat, to be believed.
    lists: tuple[str, ...] = ()
    signers: frozenset[str] = frozenset()
    max_issued_age: int = 0
    # The credential format the entry's issuer is taken for: an SD-JWT VC (dc+sd-jwt), an ISO mdoc (mso_mdoc,
    # mdoc.py), whose anchors are the issuer's IACA and whose types are document types, or a W3C credential as a JWT
    # (jwt_vc_json, jwtvc.py), whose types are VC types. An entry is one format: a credential of another is never its
    # issuer's, whatever root it chains to.
    format: str = "dc+sd-jwt"
    # The roots its status lists are signed under, where they are not the entry's own (an mdoc's IACA signs
    # document signers, not status list signers); empty: the entry's anchors.
    status_anchors: tuple[x509.Certificate, ...] = ()
    # The form its status lists are served in: the JWT (as SD-JWT VC issuers and cunho serve them) or the CWT (as an
    # mdoc issuer serves them, CIR 2024/2979 EAA-6.2.10.1-07), fetched with the Accept of that form.
    status_form: str = "jwt"
    # Whether the operator recorded that the issuer signs its credentials and its status lists with one key
    # (status.one_key): only then may the certificate of the entry's own name sign its lists too, and for this
    # entry alone (list_names, status._signs_cards). Otherwise a certificate is taken for one role alone, asked of
    # every entry the node holds (lists_anywhere), and a credential signed with a status-list key is not the
    # issuer's (status.ListKeys): that key is online to sign lists again every few minutes, and its loss must cost
    # freshness only.
    one_key: bool = False
    # The keys that once signed this issuer's lists (status.former), as SHA-256 of their SubjectPublicKeyInfo in
    # hex: none of them signs a credential of any entry, ever, whatever certificate it comes in.
    former: frozenset[str] = frozenset()
    # Where the operator pins them (signer_keys), the only keys that sign this entry's credentials, as above.
    signer_keys: frozenset[str] = frozenset()
    # The keys a W3C credential issuer known by its DID signs its status lists with, with no certificate
    # (status.signer_keys, jwtvc.py): each a list signer's, so it signs no credential of any entry, ever.
    status_keys: frozenset[str] = frozenset()
    # The country whose issuer this is, as the operator recorded it (ISO 3166-1 alpha-2, upper case; required of a
    # pid entry): the country its signing certificate names, where it names one, and the only issuing_country a
    # credential of the entry may show (held_to_country). A verdict gives it as issuer_country: which country's
    # issuer signed is the entry's to say, never the credential's.
    country: str = ""
    # Whether the operator recorded that this issuer's credentials may show any issuing_country (country_claim:
    # any): a test issuer that signs as one country and writes whatever country its tester typed (the EU reference
    # issuer, whose certificates name UT). The certificate is still held to the entry's country, and the verdict's
    # issuer_country is still the entry's.
    any_country_claim: bool = False
    # The chain of the sample credential the entry was loaded with, where it was read: asked again with every entry
    # of the file (parties.names_apart), so what an answer would refuse is refused when the file loads.
    sample_chain: tuple[x509.Certificate, ...] = field(default=(), compare=False, repr=False)

    @property
    def list_roots(self) -> tuple[x509.Certificate, ...]:
        """The roots a status list of this entry must chain to."""
        return self.status_anchors or self.anchors

    def same_issuer(self, other: IssuerEntry) -> bool:
        """Whether two entries of one party describe the same issuer (who()), or are two mdoc entries of one IACA
        of which one names no signer: a signer of the named one would match the unnamed one too, and a verdict
        could name the wrong entry."""
        if self.who() == other.who():
            return True
        both = self.format == other.format == "mso_mdoc"
        same_root = both and self.who()[2] == other.who()[2]
        return same_root and (not self.name or not other.name)

    def who(self) -> tuple[Any, ...]:
        """Which issuer the entry describes, for the rule that two entries of one party never describe the same one:
        an SD-JWT VC's by its name and iss; an mdoc's by its roots and the name its document signer carries (an
        IACA is an issuing authority's own)."""
        if self.format == "dc+sd-jwt":
            return (self.name, self.iss)
        if self.format == "jwt_vc_json":  # (a W3C credential's issuer, as an SD-JWT VC's: its name and iss)
            return (self.format, self.name, self.iss)
        return (self.format, self.name, frozenset(root.fingerprint(SHA256()) for root in self.anchors))


def demo_entry(anchors: Iterable[x509.Certificate]) -> IssuerEntry:
    return IssuerEntry("demo", tuple(anchors), "", "", loose=True)


@dataclass
class Presented:
    """A presentation that passed the terminal test: an issuer the query lists signed it, and the wallet that holds
    its key answered this very request. revocation is what is known of the revocation of its signing chain: good
    (no certificate of it is revoked, or none names a distribution point), or unavailable or stale, which judge()
    turns into try_again. A revoked chain never gets here: it is a hint."""

    payload: dict[str, Any]
    disclosures: list[str]
    chain: list[x509.Certificate]
    entry: IssuerEntry
    revocation: str = "good"


@dataclass
class Accepted:
    claims: dict[str, Any]
    issuer: str  # the iss of the entry that matched
    status: str
    entry: str = ""  # the id of that entry: who the issuer is, as the operator named it
    country: str = ""  # the country the operator recorded for that entry, where it recorded one


def country_of(cert: x509.Certificate) -> str | None:
    """The one country a certificate names in its subject (countryName), in upper case; None when it names none,
    or more than one."""
    named = cert.subject.get_attributes_for_oid(x509.NameOID.COUNTRY_NAME)
    if len(named) != 1 or not isinstance(named[0].value, str):
        return None
    return named[0].value.upper()


def held_to_country(
    entry: IssuerEntry, leaf: x509.Certificate, shown: Iterable[Any], regions: Iterable[Any] = ()
) -> None:
    """An issuer is one country's: an entry that records its country takes no credential whose signing certificate
    names another, none that shows another as its issuing_country (shown: every issuing_country the presentation
    opened, asked for or not), and none that shows an issuing_jurisdiction outside it (regions: an ISO 3166-2
    code begins with its country's, PT-03). A provider under an accepted root could otherwise sign a credential
    that says it is another Member State's, and a party that reads the claim would take its holder for that
    State's. Raises Refused("issuer_country"). A credential that shows neither has none to compare: the verdict's
    issuer_country is the entry's own record either way. An entry without a country holds nothing to this."""
    if not entry.country:
        return
    named = country_of(leaf)
    if named is not None and named != entry.country:
        raise Refused("issuer_country")
    if entry.any_country_claim:
        return
    if any(value != entry.country for value in shown):
        raise Refused("issuer_country")
    if any(not isinstance(value, str) or not value.startswith(f"{entry.country}-") for value in regions):
        raise Refused("issuer_country")


def _decode(segment: str) -> Any:
    """One base64url JSON segment, read by cunho's strict parser as every other part of cunho is: a member named
    twice, NaN or Infinity, text that is not UTF-8 and a lone surrogate (an escape that names no character) are
    refused, so no other reader of the same bytes can see another credential than this one, and nothing read here
    fails later when it is hashed, stored or written. ValueError when it is not one."""
    try:
        return strict_json(b64u_decode(segment))
    except RecursionError as exc:
        raise ValueError("nested too deep") from exc


def inflate(raw: bytes, cap: int = MAX_LIST, gzip: bool = False) -> bytes:
    """A status list's bytes, decompressed (zlib, or with gzip one GZIP member, as a W3C Bitstring Status List is) no
    further than cap: the output is bounded as it is made, so a small token that would inflate to gigabytes stops at
    cap + 1 bytes. ValueError beyond the cap, when the data is cut short, or when it does not decompress."""
    inflater = zlib.decompressobj(31 if gzip else 15)
    try:
        data = inflater.decompress(raw, cap + 1)
    except zlib.error as exc:
        raise ValueError("a list that does not decompress") from exc
    if len(data) > cap or inflater.unconsumed_tail or not inflater.eof:
        raise ValueError("a list larger than the cap, or cut short")
    if inflater.unused_data:  # bytes after the end of the zlib stream: one list, nothing beside it
        raise ValueError("bytes after the end of the list")
    return data


def iss_host(iss: Any) -> str | None:
    """The host of an issuer identifier, when every reader reads the same host in it (ISS); None otherwise."""
    if not isinstance(iss, str) or len(iss) > 2048:
        return None
    match = ISS.fullmatch(iss)
    if match is None or (match["port"] is not None and not 0 < int(match["port"]) <= 65535):
        return None
    return match["host"]


def _too_deep(node: Any, limit: int = MAX_DEPTH) -> bool:
    """Whether node nests containers deeper than limit, without recursion."""
    level: list[Any] = [node]
    for _ in range(limit + 1):
        level = [
            child
            for item in level
            if isinstance(item, dict | list)
            for child in (item.values() if isinstance(item, dict) else item)
        ]
        if not any(isinstance(item, dict | list) for item in level):
            return False
    return True


def _verify_es256(key: ec.EllipticCurvePublicKey, signing_input: bytes, signature: bytes) -> bool:
    if not isinstance(key.curve, ec.SECP256R1) or len(signature) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        key.verify(der, signing_input, ec.ECDSA(SHA256()))
    except InvalidSignature:
        return False
    return True


def _public_key(jwk: Any) -> ec.EllipticCurvePublicKey:
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or "d" in jwk:
        raise Hint("key_binding")
    try:
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(b64u_decode(jwk["x"]), "big"), int.from_bytes(b64u_decode(jwk["y"]), "big"), ec.SECP256R1()
        )
        return numbers.public_key()
    except (KeyError, ValueError, TypeError) as exc:
        raise Hint("key_binding") from exc


def _trusted(chain: list[x509.Certificate], anchors: list[x509.Certificate], now: dt.datetime) -> bool:
    """The chain is a valid certification path to one of the roots (RFC 5280 §6.1, as cunho validates its own
    trust paths): signatures, validity, basic constraints and key usage of every certificate."""
    try:
        validate_path(chain, anchors, now)
    except JoseError:
        return False
    return True


def _names(leaf: x509.Certificate, iss: Any) -> bool:
    """Whether the certificate's subjectAltName names the issuer URL: the URL itself, or its host. The URL must be
    one whose host every reader reads alike (iss_host): https, and nothing that urllib and a browser parse apart."""
    host = iss_host(iss)
    if host is None:
        return False
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except Exception:  # noqa: BLE001 - no such extension, two of them, or one that does not parse: it names nobody
        return False
    dns = [name.lower() for name in names.get_values_for_type(x509.DNSName)]
    return iss in names.get_values_for_type(x509.UniformResourceIdentifier) or host in dns


def _names_or_under(leaf: x509.Certificate, host: str) -> bool:
    """Whether the leaf's subjectAltName carries the DNS name host, or a name under it."""
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except Exception:  # noqa: BLE001 - none, or one that does not parse
        return False
    return any(
        n == host or n.endswith(f".{host}") for n in (v.lower() for v in names.get_values_for_type(x509.DNSName))
    )


def authority_ids(anchors: Iterable[x509.Certificate]) -> list[str]:
    """The key identifier of each root, as trusted_authorities of type aki carries it (OpenID4VP 1.0 6.1.1.1): its
    subject key identifier, which is the authority key identifier of the certificate below it, or the SHA-1 of its
    public key where the root has no such extension."""
    values: list[str] = []
    for anchor in anchors:
        try:
            digest = anchor.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except Exception:  # noqa: BLE001 - no such extension, or one that does not parse
            digest = x509.SubjectKeyIdentifier.from_public_key(anchor.public_key()).digest
        value = b64u(digest)
        if value not in values:
            values.append(value)
    return values


def has_profile(leaf: x509.Certificate, names: Iterable[str], eku: frozenset[str]) -> bool:
    """Whether the leaf is a signing certificate that carries one of names. Its subjectAltName holds the name
    exactly, among the names of the name's own kind (a URI is never taken for a DNS name of the same letters, nor
    the reverse). It carries a key usage, for digital signatures and not for signing certificates or revocation
    lists. Every extended key usage it carries is one of eku: with none allowed, a leaf that carries any does not
    have the profile. (Its key is P-256 and its signatures ES256 because nothing else verifies; the path above it
    is held to cunho's agreed curves and hashes, not to P-256 alone, since a root may well be stronger.)"""
    try:
        held = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns, uris = held.get_values_for_type(x509.DNSName), held.get_values_for_type(x509.UniformResourceIdentifier)
        if not any(name in (uris if "://" in name else dns) for name in names):
            return False
    except Exception:  # noqa: BLE001 - an extension that is missing or does not parse describes no entry
        return False
    return signs(leaf, eku)


def signs(leaf: x509.Certificate, eku: frozenset[str]) -> bool:
    """Whether the leaf has the profile of a signing certificate, whatever names it carries: a key usage for
    digital signatures and not for signing certificates or revocation lists, and no extended key usage outside
    eku (with eku empty, none at all)."""
    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
            return False
        try:
            purposes = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            return True
        return {purpose.dotted_string for purpose in purposes} <= eku
    except Exception:  # noqa: BLE001 - an extension that is missing or does not parse describes no signer
        return False


def _listed(leaf: x509.Certificate, entry: IssuerEntry) -> bool:
    """Whether the leaf is the certificate the entry describes: its name, with the profile of a signer."""
    return has_profile(leaf, [entry.name], entry.eku)


def signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Whether the certificate's signature verifies under the issuer's key, whatever names the two carry."""
    key = issuer.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            hashed = cert.signature_hash_algorithm
            if hashed is None:
                return False
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashed))
        elif isinstance(key, rsa.RSAPublicKey):
            padding = cert.signature_algorithm_parameters
            hashed = cert.signature_hash_algorithm
            if not isinstance(padding, PKCS1v15 | PSS) or hashed is None:
                return False
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding, hashed)
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
    except Exception:  # noqa: BLE001 - a signature that does not verify, or a key or certificate that does not read
        return False
    return True


def under(chain: Sequence[x509.Certificate], roots: Iterable[x509.Certificate]) -> bool:
    """Whether the chain's leaf is under one of roots, whatever certificates the sender appended to the chain or
    left out of it. From the leaf up, while each certificate was issued by the next (by name and signature), the
    first that holds a root's key, or whose signature verifies under a root's key, answers yes. Dates and the other
    checks of a path are not asked: they say whether a path holds now, not which role a certificate was made for.
    So the leaf of a list signer issued by a status root is under it alone, with the card root appended or not, and
    under a cross-certificate of that root's key too."""
    held = list(roots)
    for index, cert in enumerate(chain):
        if index:
            try:
                chain[index - 1].verify_directly_issued_by(cert)
            except Exception:  # noqa: BLE001 - a link that does not hold: nothing above it is the leaf's
                return False
        if any(same_key(cert, root) or signed_by(cert, root) for root in held):
            return True
    return False


def signs_lists(chain: Sequence[x509.Certificate], entry: IssuerEntry) -> bool:
    """Whether the entry takes the chain's leaf for its status lists' signer: a leaf with the profile of a signer
    that carries one of its status.signers, under its list roots. Asked of a credential's signer, whose chain the
    presenter sends, the answer must not follow the chain's shape: so it is under(), on every certificate of the
    chain, and not a path to the list roots, which the presenter makes fail by appending the card root to it."""
    return has_profile(chain[0], entry.signers, entry.eku) and under(chain, entry.list_roots)


def signs_cards(chain: Sequence[x509.Certificate], entry: IssuerEntry) -> bool:
    """Whether the entry takes the chain's leaf for its SD-JWT VC credentials' signer: a leaf with the profile of a
    signer that carries its name, under its roots (under(), as for signs_lists). (An mdoc's is told by its extended
    key usage alone: status._signs_cards.)"""
    return _listed(chain[0], entry) and under(chain, entry.anchors)


def same_key(first: x509.Certificate, second: x509.Certificate) -> bool:
    """Whether two certificates certify one key (whatever their names, serials or issuers)."""
    try:
        return first.public_key().public_bytes(*_SPKI) == second.public_key().public_bytes(*_SPKI)
    except Exception:  # noqa: BLE001 - a key that does not read is no key of either
        return False


def key_id(cert: x509.Certificate) -> str:
    """The SHA-256 of the certificate's SubjectPublicKeyInfo, in lower-case hex: how status.former and signer_keys
    name a key, whatever certificates it is in (`cv key fingerprint` prints it)."""
    return hashlib.sha256(cert.public_key().public_bytes(*_SPKI)).hexdigest()


def folded(name: str, kind: str | None = None) -> tuple[str, str]:
    """A name as two names are told apart, its kind beside it (a URI or a DNS name: in a certificate, the type it is
    written as; in a file, a URI when it holds "://"): in lower case, without a trailing dot or slash, so that no
    twin of a name passes for another name. One folding, at a load (parties) and at an answer (carries)."""
    return (kind or ("uri" if "://" in name else "dns"), name.lower().rstrip("./"))


def carries(leaf: x509.Certificate, names: Iterable[str]) -> bool:
    """Whether the leaf's subjectAltName holds one of names, among the names of the name's own kind, folded as a
    load folds them (folded), whatever else the certificate is. It only ever refuses (a certificate that carries a
    list signer's name signs no card, one that carries a card signer's name signs no list), so a twin of a name in
    any case or with a trailing dot counts as the name; has_profile, which gives a role, matches exactly."""
    wanted = {folded(name) for name in names}
    if not wanted:
        return False
    try:
        held = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns, uris = held.get_values_for_type(x509.DNSName), held.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        return False
    except Exception:  # noqa: BLE001 - a name that does not read could be any name: taken for one
        return True
    return bool(wanted & ({folded(name, "dns") for name in dns} | {folded(name, "uri") for name in uris}))


def list_names(entry: IssuerEntry) -> frozenset[str]:
    """The names that make a certificate a status-list signer of the entry, for every entry's credentials: its
    status.signers, but for its own name where it says one_key (then the certificate of that name is its credential
    signer, which one_key lets sign its lists; it says nothing of any other entry)."""
    own = folded(entry.name) if entry.one_key else None
    return frozenset(signer for signer in entry.signers if folded(signer) != own)


def lists_anywhere(chain: Sequence[x509.Certificate], cards: IssuerEntry, everyone: Iterable[IssuerEntry]) -> bool:
    """Whether the chain's leaf signs status lists, now or formerly, for any entry the node holds (every party,
    both formats): it carries a name of some entry's list_names, whatever it is under and whatever chain comes with
    it (a certificate of two names is a list signer); or some certificate of the chain holds a key some entry lists
    in status.former, or pins for its lists (status.signer_keys). Such a leaf signs no credential of any entry: the
    name is the rule, the key is the memory."""
    entries = (cards, *everyone)
    if carries(chain[0], frozenset().union(*(list_names(other) for other in entries))):
        return True
    # The keys that sign lists with no certificate (status.signer_keys) count as list signers' keys too.
    former = frozenset().union(*(other.former | other.status_keys for other in entries))
    return bool(former) and any(key_id(cert) in former for cert in chain)


def pinned(leaf: x509.Certificate, entry: IssuerEntry) -> bool:
    """Whether the leaf's key is one the entry takes for its credentials: any, unless signer_keys pins them."""
    return not entry.signer_keys or key_id(leaf) in entry.signer_keys


def issuer_of(
    chain: list[x509.Certificate],
    iss: Any,
    entries: Sequence[IssuerEntry],
    moment: dt.datetime,
    everyone: Sequence[IssuerEntry] = (),
    fmt: str = "dc+sd-jwt",
) -> IssuerEntry | None:
    """The entry this signing chain and iss belong to, or None. The chain must be a valid path to the entry's own
    roots (validity, basic constraints, path length, no unknown critical extension, no name constraints); the leaf
    must carry the entry's name and have its profile (_listed); and iss must be the entry's, exactly. The identity
    of the issuer is then the entry, never what the credential says of itself. The demo till's loose entry holds
    the leaf to the same profile of a signer (a key usage for signatures, no extended key usage) and its iss to an
    https URL whose host every reader reads alike: it is a weaker judge of who the issuer is, never of what a
    signing certificate is. everyone is every entry the node holds: a certificate that one of them takes as its
    status lists' signer, now or formerly, is no entry's credential signer (lists_anywhere); and where the entry
    pins its signers' keys (signer_keys), no other key signs for it. fmt is the format of the credential (an
    SD-JWT VC, or a W3C credential as a JWT, jwtvc.py, whose x5c is judged alike): an entry of another is never
    its issuer's."""
    for entry in entries:
        if entry.format != fmt or not _trusted(chain, list(entry.anchors), moment):
            continue
        if entry.loose:
            if _names(chain[0], iss) and signs(chain[0], entry.eku):
                return entry
        elif isinstance(iss, str) and iss == entry.iss and _listed(chain[0], entry):
            # A certificate any entry takes as its status lists' signer signs no credential of it (one_key apart).
            if not pinned(chain[0], entry) or lists_anywhere(chain, entry, everyone):
                continue
            return entry
    return None


def revocation_unreadable(chain: Sequence[x509.Certificate], anchors: Sequence[x509.Certificate]) -> bool:
    """Whether a certificate of the chain below the roots names a CRL distribution point that this verifier cannot
    read: one with reasons or a CRL issuer of its own (a partitioned or indirect list), or with no http or https
    URL. Its revocation could then never be told, and every credential signed under it would be try again."""
    for cert in chain:
        if cert in anchors:
            continue
        try:
            cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
        except x509.ExtensionNotFound:
            continue
        except Exception:  # noqa: BLE001 - an extension that does not parse is not one that can be read
            return True
        if crl_url(cert) is None:
            return True
    return False


def check_sample(entry: IssuerEntry, sample: str, now: float, authorities: bool) -> str | None:
    """What is wrong with the entry, shown by one sample credential of its issuer; None when nothing is. The
    sample's signature must verify under its x5c, and that chain and its iss must be the entry's, so an entry that
    could never match a real credential is found when it is written and not at a till. With authorities, some
    certificate of the chain must also carry, as its authority key identifier, one of the values a query lists in
    trusted_authorities: a wallet that goes by that list would otherwise offer no card."""
    issuer_jwt = sample.strip().split("~")[0]
    if issuer_jwt.count(".") != 2:
        return "the sample is not an SD-JWT VC"
    head, body, signature = issuer_jwt.split(".")
    try:
        header, payload = _decode(head), _decode(body)
    except ValueError:
        return "the sample is not an SD-JWT VC"
    if not isinstance(header, dict) or not isinstance(payload, dict) or not isinstance(header.get("x5c"), list):
        return "the sample carries no x5c"
    if header.get("typ") != "dc+sd-jwt" or header.get("alg") != "ES256":
        return "the sample is not an SD-JWT VC signed with ES256"
    if len(header["x5c"]) > MAX_CHAIN:
        return "the sample's x5c is longer than a presentation's may be"
    chain = _x5c(header)
    if not chain or not _signed(_key(chain[0]), f"{head}.{body}", signature):
        return "the sample's signature does not verify under its x5c"
    if payload.get("vct") not in entry.types:
        return "the sample is not of a credential type the entry grants"
    if not pinned(chain[0], entry):
        return f"the sample's signing key ({key_id(chain[0])}) is not among the entry's signer_keys"
    if lists_anywhere(chain, entry, ()):
        return (
            "the sample's signer is a status-list signer of the entry, now or formerly (status.signers, status.former)"
        )
    if issuer_of(chain, payload.get("iss"), [entry], dt.datetime.fromtimestamp(now, dt.UTC)) is None:
        return "the sample's certificate chain, name, key usage or iss is not the entry's"
    wrong = sample_country(entry, chain[0], sample_issuing_country(payload, sample) if entry.country else [])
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
                held = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
            except Exception:  # noqa: BLE001 - none, or one that does not parse
                continue
            if held is not None and b64u(held) in wanted:
                return None
        return "no certificate of the sample names one of the entry's roots as its authority key identifier"
    return None


def sample_country(entry: IssuerEntry, leaf: x509.Certificate, shown: Iterable[Any]) -> str | None:
    """What a sample shows to be wrong with an entry's country; None when nothing is (held_to_country, said for
    the operator)."""
    if not entry.country:
        return None
    named = country_of(leaf)
    if named is not None and named != entry.country:
        return f"the sample's signing certificate names the country {named}, not the entry's ({entry.country})"
    other = [] if entry.any_country_claim else [value for value in shown if value != entry.country]
    if other:
        return (
            f"the sample's issuing_country is not the entry's country ({entry.country}); for a test issuer that "
            "writes any country, say country_claim: any"
        )
    return None


def sample_issuing_country(payload: dict[str, Any], sample: str) -> list[Any]:
    """Every issuing_country an SD-JWT VC sample holds, in the clear or in a disclosure that comes with it; none
    when its disclosures do not read (the sample's other checks are not this one's)."""
    try:
        claims = _reveal(payload, [part for part in sample.strip().split("~")[1:] if part and part.count(".") != 2])
    except (TypeError, ValueError, RecursionError, Refused):
        return []
    return [claims["issuing_country"]] if "issuing_country" in claims else []


def _x5c(header: dict[str, Any]) -> list[x509.Certificate]:
    try:
        return [x509.load_der_x509_certificate(base64.b64decode(c, validate=True)) for c in header.get("x5c", [])]
    except (ValueError, TypeError):
        return []


def read_status(
    token: str,
    uri: str,
    index: int,
    signer: x509.Certificate,
    anchors: list[x509.Certificate],
    now: float,
    name: str = "",
    revocation: ChainCheck | None = None,
) -> str:
    """The status of one index in a status list token (draft-ietf-oauth-status-list): "valid", "invalid",
    "suspended", or "unknown" when the token does not check out. The token must be signed by a certificate on a
    valid path to the trusted roots with the profile of a signer, and that certificate must be the card's own
    signing certificate or carry name, the host the card's own certificate was matched by: a list another issuer
    under the same CA signed could hide a revocation. Its list is inflated no further than MAX_LIST, and, with
    revocation, its signer's chain must be known not to be revoked."""
    try:
        head, body, signature = token.strip().split(".")
        header, payload = _decode(head), _decode(body)
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return "unknown"
        if header.get("typ") != "statuslist+jwt" or header.get("alg") != "ES256" or payload.get("sub") != uri:
            return "unknown"
        if not isinstance(header.get("x5c"), list) or len(header["x5c"]) > MAX_CHAIN:
            return "unknown"
        chain = _x5c(header)
        if not chain:
            return "unknown"
        moment = dt.datetime.fromtimestamp(now, dt.UTC)
        # The card's own signing certificate, or one that carries the same issuer's name or a name under it (its
        # status publisher, status.<host>); on a valid path to the trusted roots, and a signer's: never one some
        # other party under the same CA was given. (The demo till's loose judge alone: a party's entry names its
        # list signers, and keeps the two roles apart, parties._roles.)
        own = chain[0] == signer or (bool(name) and _names_or_under(chain[0], name))
        if not own or not signs(chain[0], frozenset()) or not _trusted(chain, anchors, moment):
            return "unknown"
        if revocation is not None and revocation(chain, anchors, now, "demo") != "good":
            return "unknown"
        key = _key(chain[0])
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return "unknown"
        if not _verify_es256(key, f"{head}.{body}".encode(), b64u_decode(signature)):
            return "unknown"
        if not isinstance(payload.get("exp"), int) or payload["exp"] < now - LEEWAY:
            return "unknown"
        bits = payload["status_list"]["bits"]
        if type(bits) is not int or bits not in (1, 2, 4, 8) or not isinstance(payload["status_list"]["lst"], str):
            return "unknown"
        data = inflate(b64u_decode(payload["status_list"]["lst"]))
        position = index * bits
        if index < 0 or position // 8 >= len(data):
            return "unknown"
        value = (data[position // 8] >> (position % 8)) & ((1 << bits) - 1)
    except (ValueError, KeyError, TypeError, IndexError, zlib.error, UnicodeDecodeError, RecursionError):
        return "unknown"
    return {0: "valid", 1: "invalid", 2: "suspended"}.get(value, "unknown")


def _reveal(payload: dict[str, Any], disclosures: list[str]) -> dict[str, Any]:
    """The claims the disclosures open, each disclosure used exactly once against a digest the issuer signed."""
    by_digest: dict[str, list[Any]] = {}
    for disclosure in disclosures:
        digest = b64u(hashlib.sha256(disclosure.encode()).digest())
        if digest in by_digest:
            raise Refused("disclosure")
        try:
            item = _decode(disclosure)
        except ValueError as exc:
            raise Refused("disclosure") from exc
        if not isinstance(item, list) or len(item) not in (2, 3):
            raise Refused("disclosure")
        by_digest[digest] = item
    used: set[str] = set()

    def open_node(node: Any) -> Any:
        if isinstance(node, dict):
            out = {k: open_node(v) for k, v in node.items() if k not in ("_sd", "_sd_alg")}
            for digest in node.get("_sd", []):
                item = by_digest.get(digest)
                if item is not None and len(item) == 3:
                    if digest in used or item[1] in out or item[1] in NEVER_DISCLOSED:
                        raise Refused("disclosure")
                    used.add(digest)
                    out[item[1]] = open_node(item[2])
            return out
        if isinstance(node, list):
            items = []
            for element in node:
                if isinstance(element, dict) and set(element) == {"..."}:
                    item = by_digest.get(element["..."])
                    if item is not None and len(item) == 2 and element["..."] not in used:
                        used.add(element["..."])
                        items.append(open_node(item[1]))
                    continue
                items.append(open_node(element))
            return items
        return node

    claims = open_node(payload)
    if used != set(by_digest):
        raise Refused("disclosure")
    return claims


def _key(cert: x509.Certificate) -> Any:
    """The certificate's public key, or None when it is of a kind this library does not read."""
    try:
        return cert.public_key()
    except Exception:  # noqa: BLE001 - whatever a certificate anyone may send makes the parser say
        return None


def _signed(key: Any, signing_input: str, signature: str) -> bool:
    try:
        raw = b64u_decode(signature)
    except ValueError:
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and _verify_es256(key, signing_input.encode(), raw)


def authenticate(
    presentation: str,
    *,
    nonce: str,
    client_id: str,
    entries: Sequence[IssuerEntry],
    now: float,
    revocation: ChainCheck | None = None,
    everyone: Sequence[IssuerEntry] = (),
) -> Presented:
    """The part of the terminal test that reads the presentation: it parses as one SD-JWT VC with a key binding,
    within the size limits; its issuer's signature verifies under the leaf of its x5c; the key binding is by the key
    the credential is bound to, for this request's nonce and client identifier, over what was presented, and
    recent; and then that chain is one of the query's issuer entries. Raises Hint with the code of the first test
    that fails: such a response ends nothing, because anyone who read the code could have sent it.

    With revocation, the signing chain is then asked about (crl.py): a chain one of whose certificates its CA has
    revoked is no path to the entry's roots, and the presentation is a hint like any other from an issuer not
    listed (flagged issuer_cert_revoked, with the entry, for the operator). What cannot be told now goes with the
    presentation to judge(), which makes it try_again. everyone is every entry the node holds (issuer_of)."""
    parts = presentation.split("~")
    if not presentation.isascii() or len(parts) < 2 or not parts[-1]:
        raise Hint("malformed")
    issuer_jwt, disclosures, kb_jwt = parts[0], [d for d in parts[1:-1] if d], parts[-1]
    if len(disclosures) > MAX_DISCLOSURES or issuer_jwt.count(".") != 2 or kb_jwt.count(".") != 2:
        raise Hint("malformed")
    head, body, signature = issuer_jwt.split(".")
    kb_head, kb_body, kb_signature = kb_jwt.split(".")
    try:
        header, payload = _decode(head), _decode(body)
        kb_header, kb_payload = _decode(kb_head), _decode(kb_body)
    except ValueError as exc:
        raise Hint("malformed") from exc
    if not all(isinstance(part, dict) for part in (header, payload, kb_header, kb_payload)):
        raise Hint("malformed")
    if header.get("typ") != "dc+sd-jwt" or header.get("alg") != "ES256":
        raise Hint("malformed")
    if payload.get("_sd_alg", "sha-256") != "sha-256" or _too_deep(payload):
        raise Hint("malformed")
    if isinstance(header.get("x5c"), list) and len(header["x5c"]) > MAX_CHAIN:
        raise Hint("malformed")
    for disclosure in disclosures:
        try:
            shown = _decode(disclosure)
        except ValueError:
            continue  # authentic or not is decided first: an unreadable disclosure is judged afterwards
        if _too_deep(shown):  # the disclosure's own array stands where the credential's claims object does
            raise Hint("malformed")

    # The issuer's signature, and its certificate chain to a root this request trusts.
    chain = _x5c(header) if isinstance(header.get("x5c"), list) else []
    if not chain or not _signed(_key(chain[0]), f"{head}.{body}", signature):
        raise Hint("signature")
    # The key binding JWT: the key the card is bound to signed this request's nonce and audience, over what it shows.
    cnf = payload.get("cnf")
    holder = _public_key(cnf.get("jwk") if isinstance(cnf, dict) else None)
    if kb_header.get("typ") != "kb+jwt" or kb_header.get("alg") != "ES256":
        raise Hint("key_binding")
    if not _signed(holder, f"{kb_head}.{kb_body}", kb_signature):
        raise Hint("key_binding")
    presented = presentation[: len(presentation) - len(kb_jwt)]
    if (
        kb_payload.get("nonce") != nonce
        or kb_payload.get("aud") != client_id
        or kb_payload.get("sd_hash") != b64u(hashlib.sha256(presented.encode()).digest())
    ):
        raise Hint("key_binding")
    iat = kb_payload.get("iat")
    if type(iat) is not int or not now - KB_MAX_AGE - LEEWAY <= iat <= now + LEEWAY:
        raise Hint("key_binding")
    # The issuer's entry only once the key binding verified: a hint that names an entry for the operator (a
    # certificate that ended, or was revoked) then comes from a holder's own answer to this request, never from
    # anyone who copied an issuer's signed JWT.
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    entry = issuer_of(chain, payload.get("iss"), entries, moment, everyone)
    if entry is None:
        # For the operator: a chain that would be an entry's but for its dates is an issuer's certificate that
        # ran out. The flag is for the log only, and never turns a hint into a failure of ours.
        try:
            begun = max(cert.not_valid_before_utc for cert in chain)
            was = issuer_of(chain, payload.get("iss"), entries, begun, everyone)
        except Exception:  # noqa: BLE001
            was = None
        raise Hint("issuer_not_listed", "issuer_cert_dates" if was else "", was.id if was else "")
    state = revocation(chain, entry.anchors, now, entry.id) if revocation is not None else "good"
    if state == "revoked":
        raise Hint("issuer_not_listed", "issuer_cert_revoked", entry.id)
    return Presented(payload, disclosures, chain, entry, state)


# What a status lookup says of one credential: the value its issuer's list holds for it, or why we cannot tell.
StatusLookup = Callable[[Presented, str, int, float], str]
NOT_OURS_TO_REFUSE = ("status_unmapped", "status_unavailable", "status_stale")


def judge(
    presented: Presented,
    *,
    vct: str,
    status: StatusLookup,
    wanted: Sequence[str | paths.Path],
    now: float,
    value_types: Sequence[tuple[paths.Path, str]] = (),
) -> Accepted:
    """The verdict of an authentic presentation, short of the asker's own rule: its type, its dates, its
    disclosures, every claim asked for (a name, or a path into the claims: paths.py, whose selection is what is
    accepted: paths.reduced), and its status, in that order; the first that fails decides. Raises Refused
    with the code, and with the outcome try_again where the failure is not the holder's: a status list that is not
    one of the issuer's listed ones, that we hold no usable copy of, or whose copy is older than the query allows.
    Nothing here reaches the network: status is a lookup in what was fetched and verified before."""
    payload = presented.payload
    if payload.get("vct") != vct:
        raise Refused("type")
    for name, late, code in (("exp", True, "credential_expired"), ("nbf", False, "not_yet_valid")):
        value = payload.get(name)
        if value is None:
            continue
        if type(value) is not int or (now > value + LEEWAY if late else now < value - LEEWAY):
            raise Refused(code)
    try:
        claims = _reveal(payload, presented.disclosures)
    except (TypeError, ValueError, RecursionError) as exc:
        # What the issuer signed is not a readable set of digests, or disclosures open one inside another deeper
        # than the interpreter goes: the card is at fault, not the verifier.
        raise Refused("disclosure") from exc
    asked = [(step,) if isinstance(step, str) else step for step in wanted]
    try:
        shown = paths.reduced(claims, asked)
    except KeyError as exc:
        raise Refused("claims") from exc
    # The value type the query declares for a claim: a value of another type is not what the party asked for.
    if any(not paths.fits(kind, value, "dc+sd-jwt") for path, kind in value_types for value in paths.at(claims, path)):
        raise Refused("disclosure")
    # The issuer's country, as its entry records it: the certificate's, and the issuing_country the card shows.
    held_to_country(
        presented.entry,
        presented.chain[0],
        [claims[name] for name in ("issuing_country",) if name in claims],
        [claims[name] for name in ("issuing_jurisdiction",) if name in claims],
    )
    # Whether the issuer's own certificates are revoked, where one names a CRL distribution point: not known now
    # is try_again, as a status list's is, never accepted.
    if presented.revocation == "stale":
        raise Refused("status_stale", outcome="try_again")
    if presented.revocation != "good":
        raise Refused("status_unavailable", outcome="try_again")
    held = payload.get("status")
    entry = held.get("status_list") if isinstance(held, dict) else None
    if not isinstance(entry, dict) or not isinstance(entry.get("uri"), str) or type(entry.get("idx")) is not int:
        raise Refused("no_status")
    state = status(presented, entry["uri"], entry["idx"], now)
    if state == "signer_overlap":  # signed with the status-list key: not the issuer's credential (status.lookup)
        raise Refused("disclosure")
    if state in NOT_OURS_TO_REFUSE:
        raise Refused(state, outcome="try_again")
    if state in ("revoked", "suspended"):
        raise Refused(state)
    if state != "valid":
        raise Refused("status_unavailable", outcome="try_again")
    return Accepted(shown, str(payload.get("iss", "")), state, presented.entry.id, presented.entry.country)


def fetched_status(fetch_status: Callable[[str], str | None], revocation: ChainCheck | None = None) -> StatusLookup:
    """The demo till's lookup: the list the credential names is fetched there and then, only at an https URL and
    only through what fetch_status is (the guarded fetcher: public addresses only, no redirect, a size cap), and
    believed when the card's own signing certificate, or one that carries the same issuer's name, signed it. No
    party's session uses it."""

    def lookup(presented: Presented, uri: str, index: int, now: float) -> str:
        if not uri.startswith("https://"):
            return "status_unavailable"
        token = fetch_status(uri)
        roots = list(presented.entry.anchors)
        name = iss_host(presented.payload.get("iss")) or ""
        state = read_status(token, uri, index, presented.chain[0], roots, now, name, revocation) if token else "unknown"
        return {"invalid": "revoked", "unknown": "status_unavailable"}.get(state, state)

    return lookup


def check_presentation(
    presentation: str,
    *,
    nonce: str,
    client_id: str,
    vct: str,
    anchors: list[x509.Certificate],
    fetch_status: Callable[[str], str | None],
    wanted: list[str],
    now: float,
) -> Accepted:
    """The terminal test and the verdict in one call, as the demo till trusts: any issuer under anchors whose
    certificate names the iss of its credential. Hint when the presentation is not authentic, Refused when it is
    and does not pass."""
    entries = [demo_entry(anchors)]
    presented = authenticate(presentation, nonce=nonce, client_id=client_id, entries=entries, now=now)
    return judge(presented, vct=vct, status=fetched_status(fetch_status), wanted=wanted, now=now)


def check_rules(
    claims: dict[str, Any],
    equal: dict[str, str | bool | int] | Sequence[tuple[paths.Path, str | bool | int]],
    dates: Sequence[str | paths.Path],
    today: dt.date,
) -> None:
    """A party's own rule over the claims shown: each claim in equal must have exactly that value, of the same JSON
    type (true is not 1, nor "true"), and each claim in dates must be an ISO date, or date and time, no earlier than
    today. A claim is a name or a path of names (paths.py). Raises Refused("rule") naming the claim that failed (its
    name or path, never its value)."""

    def one(path: paths.Path) -> Any:
        found = paths.at(claims, path)
        return found[0] if len(found) == 1 else None

    pairs = [((name,), value) for name, value in equal.items()] if isinstance(equal, dict) else list(equal)
    for path, value in pairs:
        shown = one(path)
        if type(shown) is not type(value) or shown != value:
            raise Refused("rule", claim=paths.label(path))
    for step in dates:
        path = (step,) if isinstance(step, str) else step
        name = paths.label(path)
        shown = one(path)
        try:
            if not isinstance(shown, str):
                raise ValueError("not text")
            until = dt.datetime.fromisoformat(shown).date() if "T" in shown else dt.date.fromisoformat(shown)
        except ValueError as exc:
            raise Refused("rule", claim=name) from exc
        if until < today:
            raise Refused("rule", claim=name)


def sample_chain(sample: str) -> tuple[x509.Certificate, ...]:
    """The x5c of a sample SD-JWT VC, as check_sample read it; empty when it carries none that reads."""
    head = sample.strip().split("~")[0].split(".")[0]
    try:
        header = _decode(head)
    except ValueError:
        return ()
    return tuple(_x5c(header)) if isinstance(header, dict) and isinstance(header.get("x5c"), list) else ()
