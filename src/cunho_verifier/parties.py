"""The parties one verifier serves: each a relying party (a university's canteen, a library, a hospital) that asks
wallets through it, under its own name, for the attributes its register entry lists and nothing more.

One JSON file, VERIFIER_PARTIES, holds them all:

    {"parties": [{
        "id": "university-canteen",
        "name": "Example University Canteen",
        "purpose": "Student discount at the canteen",
        "key_sha256": ["<SHA-256 of the party's API key, in hex>"],
        "registered": ["student_status", "institution", "valid_until"],
        "issuers": [{
            "id": "university",
            "class": "eaa",
            "anchors": "university-root.pem",
            "name": "issuer.example",
            "iss": "https://issuer.example/course",
            "types": ["https://foaap.app/vct/student-card/1"],
            "eku": [],
            "sample": "university-sample.txt",
            "status": {
                "lists": ["https://issuer.example/course/status/1"],
                "signers": ["issuer.example"],
                "max_issued_age": 600}}],
        "queries": {"student-card": {
            "vct": "https://foaap.app/vct/student-card/1",
            "claims": ["student_status", "institution", "valid_until"],
            "equal": {"student_status": "Ativo"},
            "dates": ["valid_until"],
            "issuers": ["university"],
            "max_status_age": 600}}}]}

- registered is what the party's entry in the register of wallet-relying parties says it will ask for
  (Implementing Regulation (EU) 2025/848): a query that asks for anything else stops the file from loading, so the
  verifier cannot ask a wallet for more than the party registered.
- issuers are the issuers the party accepts, one entry each. A credential is taken only from an entry its query
  names, and only when its signing certificate chains to that entry's anchors (a PEM file of roots, relative to the
  parties file), carries the entry's name in its subjectAltName (a DNS name or a URI, exactly), and its iss is the
  entry's iss, exactly. types are the credential types (vct) the entry is accepted for. eku lists the extended key
  usages (dotted OIDs) the signing certificate may carry: with none listed, a certificate that carries any is not
  accepted, and one that carries none is. class is what kind of attestation the operator recorded the issuer's
  to be (below). sample is a file with one credential of that issuer, issued
  to a made-up holder: the entry loads only if that credential's own signature, chain, name and iss are the
  entry's, so a mistyped entry is found here and not at a till. Taking an entry out is how an issuer is dropped.
- status says how the entry's credentials are checked for revocation. lists are the exact https URIs of the
  issuer's status lists: only these are ever fetched, in the background, and a credential that names any other list
  cannot be checked until its URI is added here. signers (optional) are the names a list's signing certificate may
  carry, each a DNS name or a URI like name; without it, the issuer's own name (for an SD-JWT VC entry, the
  two roles must then be told apart otherwise: _roles). max_issued_age (180 to 86400
  seconds) is how old a list may be, by its own iat, to be believed: agree three times the issuer's publication
  interval.
- A query's max_status_age (60 to 86400 seconds) is how long ago, at most, the verifier must have fetched and
  verified the list it judges a credential by. Past it the answer is "try again", never accepted.
- key_sha256 is all the verifier keeps of the party's API key, the key itself staying with the party: one digest,
  or a list of them, so a new key can be added before the old one is taken out.
- audit_key_sha256 (optional) is the digest of the party's audit key, or a list of them: a second key, which the
  customer makes and gives only the digest of, accepted only by its stop switch, its state and its record of lines
  (GET /v1/parties/<party>/lines); it starts no session and reads no verdict.
- per_minute (optional) is how many requests the party may start in a minute (otherwise the verifier's default).
- redirect_uris (optional) are the party's own pages a wallet sends the person back to after a session on the same
  device: 1 to 8 https URLs, with no fragment and no user part. A start on the same device names one of them,
  exactly, and its verdict is read only with the response code the wallet was sent back with. A party with none has
  sessions shown as a code on another device only.
- An entry's anchors file holds exactly one certificate, its root, in PEM and nothing else; its iss is an https URL
  whose host every reader reads alike (check.ISS).
- A query's issuers are the ids of the entries it accepts; each must grant the query's vct and be of its format.
- format (an entry's and a query's, optional) is dc+sd-jwt, an SD-JWT VC (the default), or mso_mdoc, an ISO/IEC
  18013-5 mdoc (mdoc.py). An mdoc entry's anchors are its issuer's IACA, its types document types, its sample an
  IssuerSigned in base64url; it has no iss, and its name, optional, is one its document signer must carry (a
  verdict's issuer is that name, or the entry's id). status.anchors (optional, either format) is the root its
  status lists are signed under where it is not the entry's own. An mdoc query names doctype and namespace in
  place of vct, and its claims are elements of that namespace. An SD-JWT VC's vct is an https URL or a URN
  (urn:eudi:pid:1).
- format jwt_vc_json is a W3C Verifiable Credential as a JWT (jwtvc.py). Its entry's types are W3C credential
  types; its iss an https URL (with the name its x5c certificate carries) or a did:key or did:jwk whose key
  signer_keys pins (no name); its status.form vc where its lists are W3C status list credentials. Its query names
  type in place of vct, and type_values (optional, DCQL meta.type_values: sets of types, each holding type); its
  claims are paths into the credential's credentialSubject.
- class is the operator's record of the issuer's attestations: pid, eaa, qeaa or pub-eaa, never a trust decision.
- country (required of a pid entry, optional otherwise, not for jwt_vc_json) is the country whose issuer the entry
  is, two capital letters (PT). A credential of the entry is refused (issuer_country) when its signing certificate
  names another country or it shows another as its issuing_country, and a verdict gives the entry's as
  issuer_country. country_claim: any (beside country, for a test issuer that writes whatever country its tester
  typed) leaves the claim free and keeps the rest; it is warned of at every load.
- claims, dates, till_display, the keys of equal and value_types are names or paths (paths.py: a name is the
  one-element path, as every file written before paths meant it); registered holds names or typed entries
  {format, type, path}. status.form (optional) is jwt, cwt or vc, the form the issuer serves its lists in.
- issuers, beside parties at the top of the file (optional), are issuer entries written once, for every party:
  {"issuers": [{"id": "pid-pt", "class": "pid", "country": "PT", ...}, ...], "parties": [...]}. A party's own
  issuers then names one by its id ("pid-pt"), or every one of a class ("class:pid"), beside or in place of
  entries written in full. A query's issuers may be "all": every entry its party holds for the query's type and
  format. With both, a country's PID provider added to the file's issuers is accepted by every party that names
  class:pid, from the next load, and by none that does not. Each of the file's issuers is checked as a party's own
  is, whether or not a party names it.
- callback (a party's, optional) is one https URL of the party's backend. When a request the party started through
  the API has a verdict, {"event": "verdict", "party": "<id>", "id": "<the request's id>"} is posted there: a
  reason to read the verdict, with the party's key as ever, and nothing of the verdict itself.
- any_of (a party's, optional) holds its choices: {"pid": {"queries": ["pid-sd-jwt", "pid-mdoc"], "claims":
  {"family_name": {"pid-sd-jwt": "family_name", "pid-mdoc": ["eu.europa.ec.eudi.pid.1", "family_name"]}}}}. A
  request started for a choice asks the wallet for a credential of any one of its queries (2 to 4, each of
  another type or format), in one code: the PID as an SD-JWT VC or as an mdoc, whichever the wallet holds. The
  answer is held to the query it answers, whole (its issuers, its rule, its status), and the verdict names that
  query. claims (optional) gives names the verdict's claims come under whichever query was answered: each name
  maps, for every query of the choice, to a claim that query asks for. A choice is started through the API only.
- equal and dates are the party's rule: each claim in equal must have exactly that value, of the same JSON type (true
  is not "true", and 18 is not "18"); each claim in dates must be an ISO date, or date and time, no earlier than
  today. Both may only name claims the query asks for.

The file is read again whenever it, or a file it names, changes. A file that no longer loads leaves the verifier
serving no party until it is fixed: a party taken out must not keep working because the edit had a typo.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import hmac
import json
import re
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509

from cunho import annex_b
from cunho_verifier import jwtvc, mdoc
from cunho_verifier import paths as claim_paths
from cunho_verifier.check import (
    IssuerEntry,
    check_sample,
    folded,
    iss_host,
    issuer_of,
    key_id,
    same_key,
    sample_chain,
)

ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
CLAIM = re.compile(r"[A-Za-z0-9_]{1,64}")
OID = re.compile(r"[0-2](\.\d{1,10}){1,20}")
# The classes an operator may record an issuer's attestations to be (the ARF's PID, EAA, QEAA and PuB-EAA). The class is
# a record of what the operator was told, never read from a credential, and is not a trust decision: that is the
# entry's roots and names. What a party may ask is bounded by its registered attributes.
CLASSES = ("eaa", "pid", "qeaa", "pub-eaa")
# An SD-JWT VC (check.py), an ISO/IEC 18013-5 mdoc (mdoc.py), a W3C credential as a JWT (jwtvc.py).
FORMATS = ("dc+sd-jwt", "mso_mdoc", "jwt_vc_json")
# A W3C credential type, as a query and an entry name it (UniversityDegreeCredential, VerifiableAttestation, or a
# URL): letters, digits and . _ - : / #, beginning with a letter.
VC_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9._:/#-]{0,199}")
MAX_TYPE_SETS, MAX_TYPE_VALUES = 4, 8
# An mdoc document type or namespace, as ISO/IEC 18013-5 and the EUDI rulebooks write them (org.iso.18013.5.1.mDL,
# eu.europa.ec.eudi.pid.1): letters, digits, dots, hyphens and underscores, beginning with a letter or digit.
DOCTYPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
# An SD-JWT VC type that is a URN, as the EUDI PID's is (urn:eudi:pid:1): its namespace, and printable ASCII after it.
URN = re.compile(r"urn:[a-z0-9][a-z0-9-]{0,31}:[!-~]{1,200}")
KEY_DIGEST = re.compile(r"[0-9a-f]{64}")
COUNTRY = re.compile(r"[A-Z]{2}")
MAX_FILE = 1024 * 1024
# What a wrong key is compared with when the party does not exist, so both take the same time.
NO_PARTY = ("0" * 64,)
RETRY = 1.0  # seconds between attempts to load a file that does not load
# An anchors file is one certificate in PEM and nothing else: white space around it at most.
ONE_PEM = re.compile(rb"\s*-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*")
MAX_REDIRECTS = 8


class PartiesError(Exception):
    """The parties file does not load, with what is wrong in it."""


@dataclass(frozen=True)
class Query:
    id: str
    vct: str
    # The claims asked, each a path (paths.py): for an SD-JWT VC into its JSON, for an mdoc [namespace, element].
    claims: tuple[claim_paths.Path, ...]
    # The party's rule: each (path, value) must hold exactly, and each path in dates be a date no earlier than today.
    equal: tuple[tuple[claim_paths.Path, str | bool | int], ...]
    dates: tuple[claim_paths.Path, ...]
    issuers: tuple[str, ...] = ()  # the ids of the issuer entries it accepts
    max_status_age: int = 0  # seconds since the status list it is judged by was last fetched and verified
    till_display: tuple[claim_paths.Path, ...] = ()  # the claims a hosted till shows on an accepted result
    # The credential format asked. For an SD-JWT VC, vct is its type; for an mdoc (mso_mdoc), vct holds the document
    # type the query asks (doctype in the file), and namespace (optional) the one a claim written as a name is in.
    format: str = "dc+sd-jwt"
    namespace: str = ""
    # The value type the query declares for a claim (paths.TYPES), checked in the credential's own encoding: a
    # claim of another type is not taken (disclosure).
    value_types: tuple[tuple[claim_paths.Path, str], ...] = ()
    # For a W3C credential (jwt_vc_json), vct holds the type the query asks (type in the file), and type_values the
    # sets of DCQL meta.type_values, each holding it: the credential's type must hold every value of one of them.
    type_values: tuple[tuple[str, ...], ...] = ()
    # Whether a response waits for its lists to be fetched again when the copies held are more than LIVE_AGE seconds
    # old: a revocation then counts from the moment its issuer publishes it, not from the refresher's next look. The
    # issuer sees when the party judges a credential (not which one), so it is off unless the party asks for it.
    live_status: bool = False


@dataclass(frozen=True)
class Choice:
    """One request that a wallet may answer with a credential of any one of several of the party's queries (any_of):
    the PID as an SD-JWT VC or as an mdoc, whichever the person's wallet holds. names, where the party gives them
    (claims), are the names its verdict's claims come under whichever query was answered: for each name, the path
    of the claim in each of queries, in their order."""

    id: str
    queries: tuple[str, ...]
    names: tuple[tuple[str, tuple[claim_paths.Path, ...]], ...] = ()


MAX_CHOICE = 4  # the queries one choice may hold
MAX_CATALOGUE = 256  # the issuer entries a file may hold of its own, for its parties to name


def choices(where: str, value: Any, queries: dict[str, Query]) -> dict[str, Choice]:
    """A party's any_of: {"<id>": {"queries": [2 to MAX_CHOICE of its query ids], "claims": {"<name>": {"<query
    id>": <that query's claim, as the query writes it>}}}}. An id is no query's; claims (optional) names, for every
    one of its queries, a claim that query asks for, so that a verdict reads the same whichever was answered."""
    if not isinstance(value, dict) or not value:
        raise PartiesError(f"{where} must name at least one choice")
    made: dict[str, Choice] = {}
    for choice_id, held in value.items():
        here = f"{where}.{choice_id}"
        if not isinstance(choice_id, str) or not ID.fullmatch(choice_id):
            raise PartiesError(f"{where}: an id must be lowercase letters, digits and -")
        if choice_id in queries:
            raise PartiesError(f"{here} has the id of one of the party's queries")
        fields = _fields(here, held, {"queries"}, {"claims"})
        named = fields["queries"]
        if (
            not isinstance(named, list)
            or not 2 <= len(named) <= MAX_CHOICE
            or not all(isinstance(query, str) for query in named)
            or len(set(named)) != len(named)
        ):
            raise PartiesError(f"{here}.queries must name 2 to {MAX_CHOICE} of the party's queries, each once")
        for query in named:
            if query not in queries:
                raise PartiesError(f"{here}.queries names {query!r}, which is not one of the party's queries")
        asked = {(queries[query].format, queries[query].vct) for query in named}
        if len(asked) != len(named):
            # Two queries for one type and format are one query with both their issuers: a wallet could answer
            # either with the same credential, and which rule it was held to would be the wallet's to pick.
            raise PartiesError(f"{here}.queries names two queries for the same credential type and format")
        names = fields.get("claims", {})
        if not isinstance(names, dict):
            raise PartiesError(f"{here}.claims must map each name to a claim of every one of its queries")
        mapped = []
        for name, by_query in names.items():
            if not isinstance(name, str) or not CLAIM.fullmatch(name):
                raise PartiesError(f"{here}.claims: a name is letters, digits and _")
            if not isinstance(by_query, dict) or set(by_query) != set(named):
                raise PartiesError(f"{here}.claims.{name} must name a claim for each of: {', '.join(named)}")
            paths = []
            for query in named:
                asks = queries[query]
                [path] = _paths(f"{here}.claims.{name}.{query}", [by_query[query]], asks.format, asks.namespace)
                if path not in asks.claims or not claim_paths.plain(path):
                    raise PartiesError(
                        f"{here}.claims.{name}.{query} is not a claim the query {query!r} asks for (or is a path "
                        "into an array)"
                    )
                paths.append(path)
            mapped.append((name, tuple(paths)))
        made[choice_id] = Choice(choice_id, tuple(named), tuple(mapped))
    return made


@dataclass(frozen=True)
class Party:
    id: str
    name: str
    purpose: str
    keys_sha256: tuple[str, ...]
    issuers: dict[str, IssuerEntry]
    registered: frozenset[claim_paths.Registered]  # what it may ask (paths.allowed)
    queries: dict[str, Query]
    per_minute: int | None = None
    pilot: Any = None  # what the party has beyond this in a pilot deployment (applied.Pilot); None in the demo's
    # Where a wallet sends the person back after a same-device session, each exactly as the party registered it:
    # a start on the same device names one of them, and its verdict is then read only with the response code
    # that the wallet was given in it.
    redirect_uris: tuple[str, ...] = ()
    # The digests of the party's audit keys (audit_key_sha256, optional): a key the customer holds for its own
    # switch, its state and its record of lines, and nothing else (it starts no session and reads no verdict).
    audit_sha256: tuple[str, ...] = ()
    # Its choices (any_of, optional): requests a wallet may answer with a credential of any one of several queries.
    any_of: dict[str, Choice] = dataclasses.field(default_factory=dict)
    # Where the party's backend is told that a request of its own has a verdict (callback, optional): one https
    # URL. What is posted there names the request and nothing of its verdict, which is read as ever with the key.
    callback: str = ""

    def accepted_by(self, query: Query) -> list[IssuerEntry] | None:
        """The issuer entries the query names, as the party holds them now; None when one of them is gone, or no
        longer grants the query's type: the query then stands for nothing."""
        entries = [self.issuers.get(issuer) for issuer in query.issuers]
        if not entries or any(
            entry is None or query.vct not in entry.types or entry.format != query.format for entry in entries
        ):
            return None
        return [entry for entry in entries if entry is not None]

    def holds(self, key: str) -> bool:
        """Whether key is one of this party's API keys, each compared in constant time."""
        return _matches(key, self.keys_sha256)

    def audits(self, key: str) -> bool:
        """Whether key is one of this party's audit keys (or one of its API keys, which may do all an audit key
        may), each compared in constant time."""
        return _matches(key, (*self.keys_sha256, *self.audit_sha256))


EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()  # the digest of no key at all: an unset variable, hashed


def no_empty_key(where: str, field: str, keys: list[str] | tuple[str, ...]) -> None:
    """A key digest read from a party file is never that of the empty string (e3b0c442…): it is what hashing an
    unset variable gives, and it would stand for a request with no key at all."""
    if EMPTY_DIGEST in keys:
        raise PartiesError(
            f"{where}.{field} holds the digest of an empty key ({EMPTY_DIGEST[:8]}…): the key was not set when it "
            "was hashed; hash the real key"
        )


def audit_keys(where: str, value: Any, api: tuple[str, ...] | list[str] = (), strict: bool = True) -> tuple[str, ...]:
    """A party's audit_key_sha256: one digest, or a list of them (a new key added before the old goes); never the
    empty key's, and never one of the party's API key digests (api): an audit key that is also the API key would be
    a full API key under another name. Without strict (a set applied before, read by the process), neither is
    refused: such a digest is left out, and an empty key matches nothing anyway (_matches)."""
    keys = [value] if isinstance(value, str) else value
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and KEY_DIGEST.fullmatch(k) for k in keys):
        raise PartiesError(f"{where}.audit_key_sha256 must be 64 lowercase hex digits, or a list of them")
    if not strict:
        return tuple(key for key in keys if key != EMPTY_DIGEST and key not in api)
    no_empty_key(where, "audit_key_sha256", keys)
    both = sorted(set(keys) & set(api))
    if both:
        raise PartiesError(
            f"{where}: the digest {both[0][:8]}… is both in key_sha256 and in audit_key_sha256: the audit key is a key "
            "of its own"
        )
    return tuple(keys)


def _matches(key: str, digests: tuple[str, ...]) -> bool:
    """An empty key matches nothing, whatever the party file holds: the digest of no key at all (what hashing an
    unset variable gives) would otherwise let a request with no Authorization header pass for the party."""
    if not key:
        return False
    given = hashlib.sha256(key.encode()).hexdigest()
    return sum(hmac.compare_digest(given, digest) for digest in digests) > 0


def _fields(where: str, value: Any, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PartiesError(f"{where} is not an object")
    missing, unknown = required - value.keys(), value.keys() - required - (optional or set())
    if missing:
        raise PartiesError(f"{where} lacks {', '.join(sorted(missing))}")
    if unknown:
        raise PartiesError(f"{where} has unknown fields: {', '.join(sorted(unknown))}")
    return value


def _text(where: str, value: Any, limit: int = 200) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
        raise PartiesError(f"{where} must be printable text of 1 to {limit} characters")
    return value


def _claims(where: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(c, str) and CLAIM.fullmatch(c) for c in value):
        raise PartiesError(f"{where} must be a list of claim names (letters, digits and _)")
    if len(set(value)) != len(value):
        raise PartiesError(f"{where} names a claim twice")
    return tuple(value)


def _https(where: str, value: Any, limit: int = 500) -> str:
    """An https URL as it is compared, exactly: its host in lower-case ASCII, nothing around it."""
    url = _text(where, value, limit)
    host = urlsplit(url).netloc if url.startswith("https://") else ""
    if not host or not url.isascii() or host != host.lower() or url != url.strip() or " " in url:
        raise PartiesError(f"{where} must be an https URL with its host in lower case")
    return url


def _name(where: str, value: Any) -> str:
    """A name a certificate carries: a DNS name, or a URI when it holds "://", in lower case and with no wildcard."""
    name = _text(where, value, 500)
    host = urlsplit(name).netloc if "://" in name else name
    if not name.isascii() or " " in name or "*" in name or not host or host != host.lower():
        raise PartiesError(f"{where} must be a DNS name or a URI, its host in lower case and no wildcard")
    return name


def _iss(where: str, value: Any) -> str:
    """An issuer identifier as a credential must carry it exactly: an https URL whose host every reader parses
    alike (check.ISS): no user part, backslash, query, fragment, upper-case host or address."""
    url = _https(where, value)
    if iss_host(url) is None:
        raise PartiesError(
            f"{where} must be an https URL of a host name in lower case, with an optional port and path, and no "
            "user part, backslash, query or fragment"
        )
    return url


def redirects(where: str, value: Any) -> tuple[str, ...]:
    """The party's redirect URIs for same-device sessions: 1 to MAX_REDIRECTS https URLs, each once, with no
    fragment (the response code goes there) and no user part."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_REDIRECTS or len(set(map(str, value))) != len(value):
        raise PartiesError(f"{where} must list 1 to {MAX_REDIRECTS} https URLs, each once")
    for uri in value:
        parts = urlsplit(_https(where, uri, 500))
        if parts.fragment or "#" in uri or "@" in parts.netloc or "\\" in uri:
            raise PartiesError(f"{where}: a redirect URI is an https URL with no fragment and no user part")
    return tuple(value)


def callback_url(where: str, value: Any) -> str:
    """A party's callback: one https URL of its backend, with no fragment and no user part."""
    parts = urlsplit(_https(where, value, 500))
    if parts.fragment or "#" in value or "@" in parts.netloc or "\\" in value:
        raise PartiesError(f"{where} is one https URL with no fragment and no user part")
    return str(value)


def _whole(where: str, value: Any, least: int, most: int) -> int:
    if type(value) is not int or not least <= value <= most:
        raise PartiesError(f"{where} must be a whole number from {least} to {most}")
    return value


def _status(where: str, value: Any, name: str) -> tuple[tuple[str, ...], frozenset[str], int]:
    """An entry's status lists, the names that may sign them, and how old a list may be. (Its optional anchors, the
    roots of its lists where they are not the entry's, are read by _issuer.)"""
    optional = {"signers", "anchors", "form", "one_key", "former", "signer_keys"}
    fields = _fields(where, value, {"lists", "max_issued_age"}, optional)
    if type(fields.get("one_key", False)) is not bool:
        raise PartiesError(f"{where}.one_key is true or false")
    if fields.get("form", "jwt") not in ("jwt", "cwt", "vc"):
        raise PartiesError(
            f"{where}.form is jwt or cwt (or vc, for a jwt_vc_json entry): the form the issuer serves its lists in"
        )
    lists = fields["lists"]
    if not isinstance(lists, list) or not 1 <= len(lists) <= 16 or len(set(map(str, lists))) != len(lists):
        raise PartiesError(f"{where}.lists must name 1 to 16 status lists, each once")
    for uri in lists:
        parts = urlsplit(_https(f"{where}.lists", uri, 2048))
        try:
            parts.port  # noqa: B018 - a port that is not one is said here, not at every fetch
        except ValueError:
            raise PartiesError(f"{where}.lists: a list's port is not a port") from None
        if parts.query or parts.fragment or "@" in parts.netloc or "?" in uri or "#" in uri:
            raise PartiesError(f"{where}.lists: a list is an https URL with no query, fragment or user part")
    signers = fields.get("signers", [name] if name else [])
    if not isinstance(signers, list) or not signers:
        raise PartiesError(f"{where}.signers must name at least one signer (an entry without a name names them)")
    names = frozenset(_name(f"{where}.signers", signer) for signer in signers)
    _key_ids(f"{where}.former", fields.get("former", []), 0)
    if "signer_keys" in fields:
        _key_ids(f"{where}.signer_keys", fields["signer_keys"], 1)
    return tuple(lists), names, _whole(f"{where}.max_issued_age", fields["max_issued_age"], 180, 86400)


KEY_ID = re.compile(r"[0-9a-f]{64}")


def _key_ids(where: str, value: Any, least: int) -> frozenset[str]:
    """A list of keys by the SHA-256 of their SubjectPublicKeyInfo, in lower-case hex (`cv key fingerprint` prints
    it): least to 32 of them, each once."""
    if not isinstance(value, list) or not least <= len(value) <= 32 or len(set(map(str, value))) != len(value):
        raise PartiesError(f"{where} must list {least} to 32 keys, each once")
    if not all(isinstance(held, str) and KEY_ID.fullmatch(held) for held in value):
        raise PartiesError(
            f"{where}: a key is the SHA-256 of its SubjectPublicKeyInfo, 64 lower-case hex digits "
            "(`cv key fingerprint <certificate.pem>` prints it)"
        )
    return frozenset(value)


def _issuer(
    where: str, value: Any, base: Any, authorities: bool, sample: bool = True
) -> tuple[IssuerEntry, list[Path], list[str]]:
    """One issuer entry, the files it names, and the digests of the very bytes read from them. base is the folder
    those files are in, or anything that gives them by name the same way (base / name, then read_bytes()). Without
    sample the entry's sample credential is not read: it was checked when the entry was applied, and is not kept."""
    kind = value.get("format", "dc+sd-jwt") if isinstance(value, dict) else None
    if kind not in FORMATS:
        raise PartiesError(f"{where}.format must be one of: {', '.join(FORMATS)}")
    # An mdoc's issuer is known by its IACA (anchors) and, where the operator records one, the name its document
    # signer carries (optional); an mdoc has no iss, and an entry of one names none. A W3C credential's issuer by its
    # iss, and by the name its certificate carries where that iss is an https URL (_vc_issuer).
    named = {"name", "iss"} if kind == "dc+sd-jwt" else {"iss"} if kind == jwtvc.FORMAT else set()
    base_fields = {"id", "class", "anchors", "types", "eku", "sample", "status"}
    fields = _fields(
        where, value, base_fields | named, {"format", "signer_keys", "country", "country_claim"} | ({"name"} - named)
    )
    entry_id = fields["id"]
    if not isinstance(entry_id, str) or not ID.fullmatch(entry_id):
        raise PartiesError(f"{where}.id must be lowercase letters, digits and -")
    if fields["class"] not in CLASSES:
        raise PartiesError(f"{where}.class must be one of: {', '.join(CLASSES)}")
    country = fields.get("country", "")
    if "country" in fields and (not isinstance(country, str) or not COUNTRY.fullmatch(country)):
        raise PartiesError(f"{where}.country is the issuer's country as two capital letters (ISO 3166-1 alpha-2: PT)")
    if fields["class"] == "pid" and not country:
        raise PartiesError(
            f"{where}.country must say which country's PID provider this is (two capital letters, as PT): a PID "
            "is one Member State's, and without it a provider under this root could sign a PID that says it is "
            "another's"
        )
    if country and kind == jwtvc.FORMAT:
        raise PartiesError(f"{where}.country is for an SD-JWT VC or an mdoc entry")
    any_claim = "country_claim" in fields
    if any_claim and (fields["country_claim"] != "any" or not country):
        raise PartiesError(
            f'{where}.country_claim, where an entry has one, is "any", beside the country its certificates name'
        )
    if any_claim:
        print(
            f"verifier: WARNING: {where} ({entry_id}): country_claim is any: this issuer's credentials are not "
            f"held to showing {country} as their issuing_country. For a test issuer only; a party reads the "
            "verdict's issuer_country, never the claim",
            file=sys.stderr,
            flush=True,
        )
    name = _name(f"{where}.name", fields["name"]) if "name" in fields else ""
    lists, signers, max_issued_age = _status(f"{where}.status", fields["status"], name)
    types = fields["types"]
    if not isinstance(types, list) or not types or len(set(map(str, types))) != len(types):
        raise PartiesError(f"{where}.types must list at least one credential type, each once")
    read_type = {"dc+sd-jwt": _vct, "mso_mdoc": _doctype, jwtvc.FORMAT: _vc_type}[kind]
    granted = frozenset(read_type(f"{where}.types", vct) for vct in types)
    eku = fields["eku"]
    if not isinstance(eku, list) or not all(isinstance(oid, str) and OID.fullmatch(oid) for oid in eku):
        raise PartiesError(f"{where}.eku must be a list of extended key usage OIDs")
    anchors, anchors_path, anchors_raw = _root(f"{where}.anchors", base, fields["anchors"])
    held_status = fields["status"]
    status_root = held_status.get("anchors") if isinstance(held_status, dict) else None
    status_read = _root(f"{where}.status.anchors", base, status_root) if status_root is not None else None
    sample_path = base / _text(f"{where}.sample", fields["sample"], 500)
    sample_raw = b""
    if sample:
        try:
            sample_raw = sample_path.read_bytes()
        except OSError as exc:
            raise PartiesError(f"{where}.sample cannot be read") from exc
        if len(sample_raw) > MAX_FILE:
            raise PartiesError(f"{where}.sample is too large")
    if kind == jwtvc.FORMAT:
        iss = _vc_issuer(where, fields, name)
    else:
        iss = _iss(f"{where}.iss", fields["iss"]) if "iss" in fields else ""
    status_form = str(held_status.get("form", "jwt")) if isinstance(held_status, dict) else "jwt"
    if status_form == "vc" and kind != jwtvc.FORMAT:
        raise PartiesError(f"{where}.status.form vc is a W3C status list credential's, for a jwt_vc_json entry")
    entry = IssuerEntry(
        entry_id,
        anchors,
        name,
        iss,
        granted,
        frozenset(eku),
        fields["class"],
        lists=lists,
        signers=signers,
        max_issued_age=max_issued_age,
        format=kind,
        status_anchors=status_read[0] if status_read is not None else (),
        status_form=status_form,
        one_key=bool(held_status.get("one_key", False)) if isinstance(held_status, dict) else False,
        former=_key_ids(f"{where}.status.former", held_status.get("former", []), 0),
        status_keys=_key_ids(f"{where}.status.signer_keys", held_status.get("signer_keys", []), 1)
        if isinstance(held_status, dict) and "signer_keys" in held_status
        else frozenset(),
        signer_keys=_key_ids(f"{where}.signer_keys", fields["signer_keys"], 1)
        if "signer_keys" in fields
        else frozenset(),
        country=country,
        any_country_claim=any_claim,
    )
    _roles(where, entry)
    _list_keys(where, entry, status_root is not None)
    checker = {"dc+sd-jwt": check_sample, "mso_mdoc": mdoc.check_sample, jwtvc.FORMAT: jwtvc.check_sample}[kind]
    wrong = checker(entry, sample_raw.decode("ascii", "replace"), time.time(), authorities) if sample else None
    if wrong:
        raise PartiesError(f"{where}: {wrong}")
    if sample and kind == "dc+sd-jwt":
        entry = dataclasses.replace(entry, sample_chain=sample_chain(sample_raw.decode("ascii", "replace")))
    if sample and kind == jwtvc.FORMAT:
        entry = dataclasses.replace(entry, sample_chain=jwtvc.sample_chain(sample_raw.decode("ascii", "replace")))
    if sample and kind == "mso_mdoc":
        entry = dataclasses.replace(entry, sample_chain=mdoc.sample_chain(sample_raw.decode("ascii", "replace")))
        # What ISO/IEC 18013-5 Annex B asks of an IACA (Table B.1) and of its document signer (Table B.3), said to
        # the operator and never refused: a foreign issuing authority's certificates may deviate in form, and what
        # trust needs (the path, the CA flags, the signer's key usage and id-mdl-kp-mdlDS) is checked at every answer.
        signer = mdoc.sample_signer(sample_raw.decode("ascii", "replace"))
        problems = annex_b.iaca_problems(anchors[0])
        problems += annex_b.document_signer_problems(signer, anchors[0]) if signer is not None else []
        for problem in problems:
            print(f"verifier: warning: {where}: {problem}", file=sys.stderr, flush=True)
    files, raws = [anchors_path, sample_path], [anchors_raw, sample_raw]
    if status_read is not None:
        files, raws = [*files, status_read[1]], [*raws, status_read[2]]
    return entry, files, [hashlib.sha256(raw).hexdigest() for raw in raws]


def _roles(where: str, entry: IssuerEntry) -> None:
    """The two roles an issuer's certificates play, kept apart: a certificate is taken to sign the entry's
    credentials (its name, under its anchors) or its status lists (one of status.signers, under its list roots),
    never both. The name is the rule: a list signer carries a name of its own, and the entry's own name is never
    among its signers, whatever roots each is under (two roots that look apart can still be linked below them by a
    cross-certificate no load can see). An SD-JWT VC issuer that signs both with one key says so (status.one_key:
    true), and is warned at every load: whoever holds that online key can then issue its credentials. An mdoc entry
    has no one_key: its document signer carries id-mdl-kp-mdlDS, which no list signer may carry
    (status._signs_cards). What holds across entries and parties is names_apart's."""
    if entry.format != "dc+sd-jwt" and entry.one_key:
        raise PartiesError(
            f"{where}.status.one_key is for an SD-JWT VC entry: an mdoc's signer is told by its EKU, and a W3C "
            "credential's list signer carries a name of its own"
        )
    if entry.one_key:
        print(
            f"verifier: WARNING: {where} ({entry.id}): status.one_key is true: the key that signs the issuer's status "
            "lists, online to sign them again every few minutes, can also sign its credentials",
            file=sys.stderr,
            flush=True,
        )
        return
    if entry.name and any(folded(signer) == folded(entry.name) for signer in entry.signers):
        raise PartiesError(
            f"{where} ({entry.id}) cannot tell its status lists' signer from its credentials' signer: status.signers "
            f"holds the entry's own name ({entry.name}, which they default to), and a list signer must carry a name "
            "of its own, whatever its roots. Two things to do: have the issuer give its status-list certificate a "
            "name of its own and name it in status.signers; and put the key of the list certificate it used until "
            "now in status.former (`cv key fingerprint <certificate.pem>` prints it), and have that certificate "
            "revoked: it carries the entry's name, and would otherwise sign credentials. If the issuer really signs "
            "both with one key, say status.one_key: true"
        )


def _list_keys(where: str, entry: IssuerEntry, rooted: bool) -> None:
    """How an issuer known by its DID signs its status lists, which it must say: by a key pinned for them alone
    (status.signer_keys, a list that comes with no certificate), or under a list signer's certificate whose root is
    status.anchors. With neither, a list could never be taken (a key named without a certificate signs no list, and
    the issuer has no certificate of its own), and every query of the entry would sit not ready: refused here. A
    list key is no card key of its own entry, nor a key it once had sign lists (status.former); across the file,
    names_apart. Only such an issuer's lists come with no certificate."""
    did = entry.format == "jwt_vc_json" and entry.iss.startswith("did:")
    if entry.status_keys and not did:
        raise PartiesError(
            f"{where}.status.signer_keys pins keys that sign lists with no certificate: only an issuer known by its "
            "DID (a jwt_vc_json entry whose iss is a did:key or did:jwk) signs them so"
        )
    if did and not entry.status_keys and not rooted:
        raise PartiesError(
            f"{where} ({entry.id}): its status lists could never be taken: an issuer known by its DID has no "
            "certificate, and a key named without one signs no list. Pin the key that signs its lists in "
            "status.signer_keys (`cunho-verifier key fingerprint <did>`), never its card key; or, if its lists come "
            "under a list signer's certificate, name that certificate's root in status.anchors"
        )
    if entry.status_keys and entry.status_form != "vc":
        raise PartiesError(
            f'{where}.status.signer_keys pins keys for W3C status list credentials: it needs status.form "vc" (a '
            "Token Status List, the jwt form, is taken only under a certificate)"
        )
    if entry.status_keys & entry.signer_keys:
        raise PartiesError(
            f"{where}.status.signer_keys holds a card key of the entry (signer_keys): the key that signs lists, online "
            "to sign them again, never signs a credential; the issuer must sign its lists with a key of their own"
        )
    if entry.status_keys & entry.former:
        raise PartiesError(f"{where}.status.signer_keys holds a key of status.former: a former list key signs no list")


def names_apart(parties: dict[str, Party]) -> None:
    """The rules across every entry of every party a node holds, both formats, asked when a file or an applied set
    is taken. Raises PartiesError, naming both entries:

    - no name among any entry's status.signers is the name any entry's credential signer carries (folded), unless
      the entry that names it says one_key and the name is its own (its issuer signs both with one key);
    - no key an entry pins for its credentials (signer_keys) is a key some entry lists in status.former;
    - each sample, where it was read, SD-JWT VC or mdoc, is still its entry's credential once every entry is asked
      (check.issuer_of or mdoc.issuer_of, with everyone), so what an answer would refuse is refused here, with why.

    And it warns, without refusing, where two entries record one issuer (_one_issuer: one name, a key in common)
    and only one of them says one_key: the key that signs the one_key entry's lists is a list key to the node, and
    the other entry refuses the cards it signs (status.ListKeys); the two operators should agree on how the issuer
    signs."""
    entries = [(party.id, entry) for party in parties.values() for entry in party.issuers.values()]
    everyone = [entry for _, entry in entries]
    former = {key: (owner, entry) for owner, entry in entries for key in entry.former}
    for owner, entry in entries:
        for signer in sorted(entry.signers):
            if entry.one_key and folded(signer) == folded(entry.name):
                continue
            for other_owner, other in entries:
                if other is entry or not other.name or folded(signer) != folded(other.name):
                    continue
                raise PartiesError(
                    f"{owner}/{entry.id} names {signer} among its status.signers, the name {other_owner}/{other.id}'s "
                    "credential signer carries: a list signer must carry a name of its own, never the name of an "
                    "entry's credential signer"
                )
        cards = {key: (owner, other) for owner, other in entries for key in other.signer_keys}
        for key in sorted(entry.status_keys & set(cards)):
            was_owner, was = cards[key]
            raise PartiesError(
                f"{owner}/{entry.id} pins in status.signer_keys the key {key}, a card key of {was_owner}/{was.id} "
                "(signer_keys): a list key never signs a credential"
            )
        for key in sorted(entry.status_keys & set(former)):
            was_owner, was = former[key]
            raise PartiesError(
                f"{owner}/{entry.id} pins in status.signer_keys the key {key}, which {was_owner}/{was.id} lists in "
                "status.former: a former list key signs no list"
            )
        for key in sorted(entry.signer_keys & set(former)):
            was_owner, was = former[key]
            raise PartiesError(
                f"{owner}/{entry.id} pins in signer_keys the key {key}, which {was_owner}/{was.id} lists in "
                "status.former: a key that once signed lists signs no credential"
            )
    for owner, entry in entries:
        if not entry.sample_chain:
            continue
        moment, chain = dt.datetime.fromtimestamp(time.time(), dt.UTC), list(entry.sample_chain)
        if entry.format in ("dc+sd-jwt", jwtvc.FORMAT):
            taken = issuer_of(chain, entry.iss, [entry], moment, everyone, entry.format)
        else:
            taken = mdoc.issuer_of(chain, [entry], moment, everyone)
        if taken is None:
            signer = key_id(entry.sample_chain[0])
            raise PartiesError(
                f"{owner}/{entry.id}: its sample's signer is a status-list signer of another entry of the file, now "
                f"or formerly (it carries a name of some entry's status.signers, or its key {signer} is in some "
                "entry's status.former): no credential it signs would be taken"
            )
    said: set[tuple[str, str]] = set()
    for owner, entry in entries:
        for other_owner, other in entries:
            one = entry.one_key and not other.one_key and entry.format == other.format == "dc+sd-jwt"
            if one and _one_issuer(entry, other) and (f"{owner}/{entry.id}", f"{other_owner}/{other.id}") not in said:
                said.add((f"{owner}/{entry.id}", f"{other_owner}/{other.id}"))
                print(
                    f"verifier: warning: {owner}/{entry.id} says status.one_key for {entry.name}, which "
                    f"{other_owner}/{other.id} records with a list signer of its own: {other_owner}/{other.id} "
                    f"refuses the cards signed with the key that signs {owner}/{entry.id}'s lists, once the node "
                    "has verified one of those lists; agree with the issuer on how it signs",
                    file=sys.stderr,
                    flush=True,
                )


def _one_issuer(entry: IssuerEntry, other: IssuerEntry) -> bool:
    """Whether two entries record one issuer: the same name (folded), and a key in common among their roots and the
    certificates of their samples, where read (a root renewed on its key, or one entry pinning the root and the
    other the issuing CA below it, is still the one issuer)."""
    if not entry.name or folded(entry.name) != folded(other.name):
        return False
    mine, theirs = (*entry.anchors, *entry.sample_chain), (*other.anchors, *other.sample_chain)
    return any(same_key(held, kept) for held in mine for kept in theirs)


def _root(where: str, base: Any, value: Any) -> tuple[tuple[x509.Certificate, ...], Any, bytes]:
    """A file of one root: the certificate, the file's path and its bytes."""
    anchors_name = _text(where, value, 500)
    anchors_path = base / anchors_name
    try:
        anchors_raw = anchors_path.read_bytes()
        if len(anchors_raw) > MAX_FILE:
            raise ValueError("too large")
        anchors = tuple(x509.load_pem_x509_certificates(anchors_raw))
        for anchor in anchors:  # parsed whole here: a certificate is otherwise read only when first used
            anchor.public_key(), list(anchor.extensions)
    except Exception as exc:  # noqa: BLE001 - whatever the certificate library says of a file that is not roots
        raise PartiesError(f"{where} does not read as PEM certificates") from exc
    if b"PRIVATE KEY" in anchors_raw:
        raise PartiesError(f"{where} holds a private key: only certificates belong in a file the set keeps")
    # One root, and nothing beside it: a second block after a comment is trusted too, while a viewer such as
    # `openssl x509 -in` shows only the first, and an operator who reads the file would never see it.
    if len(anchors) != 1 or not ONE_PEM.fullmatch(anchors_raw):
        raise PartiesError(
            f"{where} ({anchors_name}) must hold exactly one certificate in PEM and nothing else: "
            f"it holds {len(anchors)}" + (" and other text" if len(anchors) == 1 else "")
        )
    return anchors, anchors_path, anchors_raw


def _vct(where: str, value: Any) -> str:
    """An SD-JWT VC type, compared exactly: an https URL (as _https), or a URN in lower case up to its namespace."""
    if isinstance(value, str) and URN.fullmatch(value):
        return value
    return _https(where, value)


def _vc_type(where: str, value: Any) -> str:
    """A W3C credential type (VC_TYPE), compared exactly."""
    if not isinstance(value, str) or not VC_TYPE.fullmatch(value):
        raise PartiesError(f"{where} must be a W3C credential type (letters, digits, . _ - : / #, a letter first)")
    return value


def _vc_issuer(where: str, fields: dict[str, Any], name: str) -> str:
    """A jwt_vc_json entry's iss: an https URL (check.ISS), its credentials then signed under an x5c carrying the
    entry's name, which it must give; or a did:key or did:jwk (jwtvc.did_public_key, read here, never resolved),
    its credentials then signed by that key with no certificate, which the entry must pin in signer_keys, and which
    names no certificate's name."""
    iss = fields["iss"]
    if isinstance(iss, str) and iss.startswith("did:"):
        key = jwtvc.did_public_key(iss)
        if key is None or "#" in iss or not jwtvc.issuer_key(key):
            raise PartiesError(
                f"{where}.iss: a DID issuer is a did:key or did:jwk of an Ed25519 or P-256 key, read here (no DID URL)"
            )
        if "name" in fields:
            raise PartiesError(f"{where}.name: an issuer known by its DID signs with no certificate to carry a name")
        if jwtvc.key_fingerprint(key) not in (fields.get("signer_keys") or []):
            raise PartiesError(
                f"{where}.signer_keys must pin the key of its iss ({jwtvc.key_fingerprint(key)}): a credential "
                "signed with no certificate is taken only under a key the operator pinned"
            )
        return iss
    if not name:
        raise PartiesError(f"{where} lacks name: an issuer known by an https iss signs under an x5c that carries it")
    return _iss(f"{where}.iss", iss)


def _type_values(where: str, value: Any, kind: str) -> tuple[tuple[str, ...], ...]:
    """A jwt_vc_json query's DCQL meta.type_values: 1 to MAX_TYPE_SETS sets, each of 1 to MAX_TYPE_VALUES W3C types
    and holding the query's type, so whatever set a credential matches it is of the type the entries grant."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_TYPE_SETS:
        raise PartiesError(f"{where} must list 1 to {MAX_TYPE_SETS} sets of types")
    sets = []
    for held in value:
        if not isinstance(held, list) or not 1 <= len(held) <= MAX_TYPE_VALUES or len(set(map(str, held))) != len(held):
            raise PartiesError(f"{where}: a set lists 1 to {MAX_TYPE_VALUES} types, each once")
        made = tuple(_vc_type(where, item) for item in held)
        if kind not in made:
            raise PartiesError(f"{where}: every set holds the query's type ({kind})")
        sets.append(made)
    return tuple(sets)


def _doctype(where: str, value: Any) -> str:
    """An mdoc document type or namespace (DOCTYPE)."""
    if not isinstance(value, str) or not DOCTYPE.fullmatch(value):
        raise PartiesError(f"{where} must be an mdoc document type or namespace (letters, digits, . - _)")
    return value


def _query(
    where: str,
    query_id: str,
    value: Any,
    registered: frozenset[claim_paths.Registered],
    issuers: dict[str, IssuerEntry],
) -> Query:
    kind = value.get("format", "dc+sd-jwt") if isinstance(value, dict) else None
    if kind not in FORMATS:
        raise PartiesError(f"{where}.format must be one of: {', '.join(FORMATS)}")
    held = sorted({entry.format for entry in issuers.values()})
    if kind not in held:  # (said before its fields are read: they are another format's)
        raise PartiesError(
            f"{where}.format must be one of the formats of the party's issuer entries: {', '.join(held)}"
        )
    # An SD-JWT VC is asked by its vct; an mdoc by its doctype and the one namespace its claims are elements of; a
    # W3C credential by its type (and the sets of types the wallet is sent, which hold it).
    asked = {"dc+sd-jwt": {"vct"}, "mso_mdoc": {"doctype"}, jwtvc.FORMAT: {"type"}}[kind]
    optional = {"equal", "dates", "till_display", "format", "value_types", "live_status"}
    optional |= {"namespace"} if kind == "mso_mdoc" else {"type_values"} if kind == jwtvc.FORMAT else set()
    fields = _fields(where, value, {"claims", "issuers", "max_status_age"} | asked, optional)
    if kind == "dc+sd-jwt":
        vct = _vct(f"{where}.vct", fields["vct"])
    elif kind == "mso_mdoc":
        vct = _doctype(f"{where}.doctype", fields["doctype"])
    else:
        vct = _vc_type(f"{where}.type", fields["type"])
    type_values = (
        _type_values(f"{where}.type_values", fields.get("type_values", [[vct]]), vct) if kind == jwtvc.FORMAT else ()
    )
    namespace = _doctype(f"{where}.namespace", fields["namespace"]) if "namespace" in fields else ""
    claims = _paths(f"{where}.claims", fields["claims"], kind, namespace)
    if not claims:
        raise PartiesError(f"{where}.claims is empty")
    equal = _equal(f"{where}.equal", fields.get("equal", {}), kind, namespace)
    dates = _paths(f"{where}.dates", fields.get("dates", []), kind, namespace)
    accepted = fields["issuers"]
    if accepted == "all":
        # Every entry the party holds for this type and format, as the file is now: an issuer added to the party
        # (a country added to the file's issuers of a class the party names) is accepted from the next load.
        accepted = [entry.id for entry in issuers.values() if vct in entry.types and entry.format == kind]
        if not accepted:
            raise PartiesError(f"{where}.issuers is all, and no issuer entry of the party grants this type and format")
    if not isinstance(accepted, list) or not accepted or not all(isinstance(entry, str) for entry in accepted):
        raise PartiesError(
            f'{where}.issuers must name at least one of the party\'s issuer entries, or be "all": every one that '
            "grants this type and format"
        )
    if len(set(accepted)) != len(accepted):
        raise PartiesError(f"{where}.issuers names an entry twice")
    for entry in accepted:
        if entry not in issuers:
            raise PartiesError(f"{where}.issuers names {entry!r}, which is not one of the party's issuer entries")
        if vct not in issuers[entry].types or issuers[entry].format != kind:
            raise PartiesError(f"{where}: the issuer entry {entry!r} does not grant this credential type and format")
    # A PID's claims (a query of a PID type, in either format, or on an entry of class pid) only by typed registered
    # entries: a name written before paths, for another credential, never reaches a PID by its name alone.
    beyond, pid = unregistered(registered, kind, vct, claims, [issuers[entry] for entry in accepted])
    if beyond:
        said = " (a PID's claims are registered typed: {format, type, path})" if pid else ""
        raise PartiesError(f"{where} asks for what the party did not register{said}: {', '.join(sorted(beyond))}")
    ruled = [path for path, _ in equal] + list(dates)
    outside = [claim_paths.label(path) for path in ruled if path not in claims or not claim_paths.plain(path)]
    if outside:
        raise PartiesError(
            f"{where}'s rule names claims it does not ask for, or paths into arrays: {', '.join(sorted(outside))}"
        )
    max_status_age = _whole(f"{where}.max_status_age", fields["max_status_age"], 60, 86400)
    for entry in accepted:
        if max_status_age > issuers[entry].max_issued_age:
            # Not an error: the list then stops being believed by its own age before the query's limit is reached.
            print(
                f"verifier: {where}.max_status_age is above the max_issued_age of the issuer entry {entry!r}, "
                "which decides first",
                file=sys.stderr,
                flush=True,
            )
    shown = _paths(f"{where}.till_display", fields.get("till_display", []), kind, namespace)
    if any(path not in claims or not claim_paths.plain(path) for path in shown):
        raise PartiesError(f"{where}.till_display names claims the query does not ask for, or paths into arrays")
    typed = _value_types(f"{where}.value_types", fields.get("value_types", {}), kind, namespace)
    if any(path not in claims for path, _ in typed):
        raise PartiesError(f"{where}.value_types names claims the query does not ask for")
    live = fields.get("live_status", False)
    if not isinstance(live, bool):
        raise PartiesError(f"{where}.live_status must be true or false")
    return Query(
        query_id, vct, claims, equal, dates, tuple(accepted), max_status_age, shown, kind, namespace, typed, type_values,
        live,
    )


def _value_types(where: str, value: Any, kind: str, namespace: str) -> tuple[tuple[claim_paths.Path, str], ...]:
    """{name: type} or [{"path": [...], "type": ...}], each type one of paths.TYPES (bytes for an mdoc only)."""
    if isinstance(value, dict):
        pairs = list(value.items())
    elif isinstance(value, list) and all(isinstance(item, dict) and set(item) == {"path", "type"} for item in value):
        pairs = [(item["path"], item["type"]) for item in value]
    else:
        raise PartiesError(f"{where} must map claim names to types, or list {{path, type}}")
    made = []
    for path, held in pairs:
        if held not in claim_paths.TYPES or (held == "bytes" and kind != "mso_mdoc"):
            raise PartiesError(f"{where}: a type is one of {', '.join(claim_paths.TYPES)} (bytes for an mdoc only)")
        try:
            made.append((claim_paths.read(path, kind, namespace), str(held)))
        except claim_paths.PathError as exc:
            raise PartiesError(f"{where}: {exc}") from exc
    return tuple(made)


def _paths(where: str, value: Any, kind: str, namespace: str) -> tuple[claim_paths.Path, ...]:
    """A list of claims: each a name (the old form, a one-element path) or a path (paths.read), each once."""
    if not isinstance(value, list):
        raise PartiesError(f"{where} must be a list of claim names or paths")
    try:
        made = tuple(claim_paths.read(item, kind, namespace) for item in value)
    except claim_paths.PathError as exc:
        raise PartiesError(f"{where}: {exc}") from exc
    if len(set(made)) != len(made):
        raise PartiesError(f"{where} names a claim twice")
    return made


def _equal(where: str, value: Any, kind: str, namespace: str) -> tuple[tuple[claim_paths.Path, str | bool | int], ...]:
    """The rule's exact values: {name: value} (the old form) or [{"path": [...], "value": ...}]. Text, true or
    false, or a whole number: a value whose equality is exact (a float's is not)."""
    if isinstance(value, dict):
        pairs = list(value.items())
    elif isinstance(value, list) and all(isinstance(item, dict) and set(item) == {"path", "value"} for item in value):
        pairs = [(item["path"], item["value"]) for item in value]
    else:
        raise PartiesError(f"{where} must map claim names to values, or list {{path, value}}")
    made = []
    for path, held in pairs:
        if not isinstance(held, str | bool | int):
            raise PartiesError(f"{where} must map claim names to text, true, false or a whole number")
        if isinstance(held, str) and (not held.isprintable() or len(held) > 500):
            raise PartiesError(f"{where}: a text value must be printable, and at most 500 characters")
        try:
            made.append((claim_paths.read(path, kind, namespace), held))
        except claim_paths.PathError as exc:
            raise PartiesError(f"{where}: {exc}") from exc
    return tuple(made)


def unregistered(
    registered: frozenset[claim_paths.Registered],
    kind: str,
    vct: str,
    claims: tuple[claim_paths.Path, ...],
    entries: list[IssuerEntry],
) -> tuple[list[str], bool]:
    """The claims of a query its party has not registered, by label, and whether the query is a PID's (a PID type,
    in either format, or an entry of class pid): a PID's claims count only by typed registered entries. The one
    rule, for apply (_query) and for every answer to an open session (app.asked)."""
    pid = claim_paths.is_pid(vct) or any(entry.kind == "pid" for entry in entries)
    beyond = [
        claim_paths.label(path)
        for path in claims
        if not claim_paths.allowed(registered, kind, vct, path, typed_only=pid)
    ]
    return beyond, pid


def typed_known(where: str, registered: frozenset[claim_paths.Registered], issuers: dict[str, IssuerEntry]) -> None:
    """Every typed registered entry names a format and a type one of the party's issuer entries grants: a typo
    registers nothing, and is refused here rather than found at a till."""
    granted = {(entry.format, kind) for entry in issuers.values() for kind in entry.types}
    for fmt, kind, path in sorted(registered, key=repr):
        if fmt and (fmt, kind) not in granted:
            raise PartiesError(
                f"{where} registers {claim_paths.label(path)} of {kind} ({fmt}), which no issuer entry of the party "
                "grants"
            )


def registrations(where: str, value: Any) -> frozenset[claim_paths.Registered]:
    """A party's registered list: names (any format and type, the old form) or {format, type, path} (paths.py)."""
    if not isinstance(value, list):
        raise PartiesError(f"{where} must be a list of claim names or {{format, type, path}}")
    try:
        made = [claim_paths.registered(item) for item in value]
    except claim_paths.PathError as exc:
        raise PartiesError(f"{where}: {exc}") from exc
    for fmt, kind, _ in made:  # a typed entry's type has the form of one of its format
        if fmt == "dc+sd-jwt":
            _vct(f"{where}.type", kind)
        elif fmt == "mso_mdoc":
            _doctype(f"{where}.type", kind)
        elif fmt == jwtvc.FORMAT:
            _vc_type(f"{where}.type", kind)
    if len(set(made)) != len(made):
        raise PartiesError(f"{where} names a claim twice")
    return frozenset(made)


def from_catalogue(where: str, named: str, catalogue: dict[str, IssuerEntry]) -> list[IssuerEntry]:
    """The entries of the file's catalogue (its own issuers, above its parties) that a party names: one by its id,
    or with class:<class> (class:pid) every one the operator recorded as of that class."""
    if named.startswith("class:"):
        kind = named.removeprefix("class:")
        if kind not in CLASSES:
            raise PartiesError(f"{where}: a class is one of: {', '.join(CLASSES)}")
        found = [entry for entry in catalogue.values() if entry.kind == kind]
        if not found:
            raise PartiesError(f"{where}: the file's issuers hold no entry of the class {kind}")
        return found
    if named not in catalogue:
        raise PartiesError(f"{where} names {named!r}, which is not one of the file's issuers")
    return [catalogue[named]]


def _party(
    where: str, value: Any, base: Path, authorities: bool, catalogue: dict[str, IssuerEntry] | None = None
) -> tuple[Party, list[Path], list[str]]:
    """The party, the files its issuer entries name, and the digests of the very bytes read from them. An issuer
    it names from catalogue (from_catalogue) is that entry itself: its files are the file's, not the party's."""
    fields = _fields(
        where,
        value,
        {"id", "name", "purpose", "key_sha256", "issuers", "registered", "queries"},
        {"per_minute", "redirect_uris", "audit_key_sha256", "any_of", "callback"},
    )
    per_minute = fields.get("per_minute")
    if per_minute is not None and (type(per_minute) is not int or not 1 <= per_minute <= 10_000):
        raise PartiesError(f"{where}.per_minute must be a whole number from 1 to 10000")
    party_id = fields["id"]
    if not isinstance(party_id, str) or not ID.fullmatch(party_id):
        raise PartiesError(f"{where}.id must be lowercase letters, digits and -")
    keys = fields["key_sha256"]
    keys = [keys] if isinstance(keys, str) else keys
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and KEY_DIGEST.fullmatch(k) for k in keys):
        raise PartiesError(f"{where}.key_sha256 must be 64 lowercase hex digits, or a list of them")
    no_empty_key(where, "key_sha256", keys)
    registered = registrations(f"{where}.registered", fields["registered"])
    listed = fields["issuers"]
    if not isinstance(listed, list) or not listed:
        raise PartiesError(f"{where}.issuers must list at least one issuer entry")
    issuers: dict[str, IssuerEntry] = {}
    files: list[Path] = []
    read: list[str] = []
    for number, value in enumerate(listed):
        here = f"{where}.issuers[{number}]"
        if isinstance(value, str):
            taken = from_catalogue(here, value, catalogue or {})
            for entry in taken:
                if issuers.get(entry.id) is entry and value.startswith("class:"):
                    continue  # named by its id as well: the class brings it once
                if entry.id in issuers:
                    raise PartiesError(f"{here}: the id {entry.id} is used twice")
                if any(entry.same_issuer(other) for other in issuers.values()):
                    raise PartiesError(f"{here} ({entry.id}) is the same issuer as another entry (name and iss)")
                issuers[entry.id] = entry
            continue
        entry, entry_files, entry_read = _issuer(here, value, base, authorities)
        if entry.id in issuers:
            raise PartiesError(f"{where}.issuers[{number}].id is used twice")
        if any(entry.same_issuer(other) for other in issuers.values()):
            raise PartiesError(f"{where}.issuers[{number}] is the same issuer as another entry (name and iss)")
        issuers[entry.id] = entry
        files += entry_files
        read += entry_read
    typed_known(f"{where}.registered", registered, issuers)
    queries = fields["queries"]
    if not isinstance(queries, dict) or not queries:
        raise PartiesError(f"{where}.queries must name at least one query")
    made = {}
    for query_id, query in queries.items():
        if not ID.fullmatch(query_id):
            raise PartiesError(f"{where}.queries: an id must be lowercase letters, digits and -")
        made[query_id] = _query(f"{where}.queries.{query_id}", query_id, query, registered, issuers)
    callback = callback_url(f"{where}.callback", fields["callback"]) if "callback" in fields else ""
    party = Party(
        party_id,
        _text(f"{where}.name", fields["name"], 80),
        _text(f"{where}.purpose", fields["purpose"]),
        tuple(keys),
        issuers,
        registered,
        made,
        per_minute,
        redirect_uris=redirects(f"{where}.redirect_uris", fields["redirect_uris"]) if "redirect_uris" in fields else (),
        audit_sha256=audit_keys(where, fields["audit_key_sha256"], keys) if "audit_key_sha256" in fields else (),
        any_of=choices(f"{where}.any_of", fields["any_of"], made) if "any_of" in fields else {},
        callback=callback,
    )
    return party, files, read


def not_list_keys(parties: dict[str, Party], remembered: set[str]) -> None:
    """No entry pins for its credentials (signer_keys) a key this node has seen sign a status list (status.ListKeys,
    with or without a certificate), whatever the file says of it now: a list key rotated without status.former, and
    pinned later as a card key, is the role swap the node's memory is there to stop. An entry that says one_key
    (its issuer signs both with one key) aside. PartiesError, naming the entry and the key."""
    for party in parties.values():
        for entry in party.issuers.values():
            for key in sorted(entry.signer_keys & remembered):
                if not entry.one_key:
                    raise PartiesError(
                        f"{party.id}/{entry.id} pins in signer_keys the key {key}, which this node has seen sign a "
                        "status list: a list key signs no credential (put it in status.former if it is an old one, "
                        "and ask the issuer for its card key)"
                    )


def load(path: Path, authorities: bool = True) -> tuple[dict[str, Party], list[Path], tuple[str, ...]]:
    """The parties in the file at path, the files their issuer entries name, and the digests of what was read of the
    file and of each of those, in that order. With authorities, each entry's sample must also name one of its roots
    as an authority key identifier (the verifier sends trusted_authorities). Raises PartiesError."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PartiesError("the parties file cannot be read") from exc
    if len(raw) > MAX_FILE:
        raise PartiesError("the parties file is too large")
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise PartiesError("the parties file is not JSON") from exc
    whole = _fields("the file", document, {"parties"}, {"issuers"})
    listed = whole["parties"]
    if not isinstance(listed, list):
        raise PartiesError("parties must be a list")
    parties: dict[str, Party] = {}
    files: list[Path] = []
    read = [hashlib.sha256(raw).hexdigest()]
    # The file's own issuers (optional): entries written once, which any party names by id or by class. Each is
    # checked here as a party's own is (its sample, its roles), whether or not a party names it yet.
    catalogue: dict[str, IssuerEntry] = {}
    shared = whole.get("issuers", [])
    if not isinstance(shared, list) or len(shared) > MAX_CATALOGUE:
        raise PartiesError(f"issuers must be a list of at most {MAX_CATALOGUE} issuer entries")
    for number, value in enumerate(shared):
        entry, entry_files, entry_read = _issuer(f"issuers[{number}]", value, path.parent, authorities)
        if entry.id in catalogue:
            raise PartiesError(f"issuers[{number}].id is used twice")
        if any(entry.same_issuer(other) for other in catalogue.values()):
            raise PartiesError(f"issuers[{number}] is the same issuer as another entry (name and iss)")
        catalogue[entry.id] = entry
        files += entry_files
        read += entry_read
    for number, value in enumerate(listed):
        party, party_files, party_read = _party(f"parties[{number}]", value, path.parent, authorities, catalogue)
        if party.id in parties:
            raise PartiesError(f"parties[{number}].id is used twice")
        parties[party.id] = party
        files += party_files
        read += party_read
    names_apart(parties)
    return parties, files, tuple(read)


def _digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _stamp(paths: list[Path]) -> tuple[tuple[str, float, int], ...] | None:
    try:
        return tuple((str(p), p.stat().st_mtime, p.stat().st_size) for p in paths)
    except OSError:
        return None


class Parties:
    """The parties file, read again whenever it or a file it names changes."""

    def __init__(self, path: Path, authorities: bool = True) -> None:
        self.path = path
        self.authorities = authorities
        self._parties: dict[str, Party] = {}
        self._files: list[Path] = []
        self._stamp: tuple[tuple[str, float, int], ...] | None = None
        self._error: str | None = None
        self._lock = threading.Lock()
        self._tried = 0.0
        # The keys this node has seen sign status lists (status.ListKeys.seen_keys), once the process holds them:
        # an entry that pins one for its credentials does not load (not_list_keys).
        self._remembered: Any = None
        self.current()  # a file that does not load stops the start
        if self._error:
            raise PartiesError(self._error)

    def current(self) -> dict[str, Party]:
        """The parties as the files now say. Raises PartiesError while the file does not load."""
        with self._lock:
            stamp, now = _stamp([self.path, *self._files]), time.monotonic()
            # While the file does not load, a call tries again (the fix may be in an anchors file it names), but no
            # more than once every RETRY seconds: calls without a key must not each parse the whole file.
            # A file without a stamp (gone, or changed under its last load) is always loaded again.
            unknown = stamp is None or self._stamp is None or stamp != self._stamp
            if (self._error and now - self._tried >= RETRY) or (not self._error and unknown):
                self._tried = now
                try:
                    parties, files, read = load(self.path, self.authorities)
                    if self._remembered is not None:
                        not_list_keys(parties, self._remembered())
                except Exception as exc:  # noqa: BLE001 - whatever stops the load, no party is served meanwhile
                    said = (
                        str(exc)
                        if isinstance(exc, PartiesError)
                        else f"the parties file does not load ({type(exc).__name__})"
                    )
                    self._parties, self._files, self._error, self._stamp = {}, [], said, None
                else:
                    after = _stamp([self.path, *files])
                    # The stamp is kept only if, once it is taken, the files still hold what was loaded: an edit
                    # made during the load would otherwise hide behind the newer stamp, and a party taken out
                    # could keep working. Without a stamp, the next call loads again.
                    same = after is not None and tuple(_digest(f) for f in [self.path, *files]) == read
                    self._parties, self._files, self._error = parties, files, None
                    self._stamp = after if same else None
            if self._error:
                raise PartiesError(self._error)
            return self._parties

    def remember_from(self, remembered: Any) -> None:
        """Have every load from now ask remembered() for the keys this node has seen sign lists, and load again now
        (the file a start loaded is held to them too)."""
        with self._lock:
            self._remembered, self._stamp = remembered, None

    def authenticate(self, party_id: str, key: str, audit: bool = False) -> Party | None:
        """The party whose id and API key these are (with audit, an audit key too), or None: an unknown party and a
        wrong key look alike."""
        party = self.current().get(party_id)
        if party is None:
            _matches(key, NO_PARTY)
            return None
        return party if (party.audits(key) if audit else party.holds(key)) else None
