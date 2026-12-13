"""The applied set: the configuration a pilot verifier runs from, and how it is made.

Configuration is one file `<id>.json` for each party in VERIFIER_PARTIES, with the files it names beside it. Nothing
is read from those files while the verifier runs. The operator's command `cunho-verifier apply` validates every one
of them and either writes a complete new applied set or changes nothing: a typo can never stop or alter a party.

The applied set is one file, `applied.json`, in the data directory: a generation number, the deployment's
environment (`test` or `live`), every party's file with the contents of the PEM files it names, the enrolled tills,
and a MAC over all of it under a key derived from the master secret (custody.py). The process reads only this
file, at a start and when it is told to (SIGHUP), and takes it only if its MAC verifies, its environment is the
process's own, and every party's request-signing key unwraps and matches the leaf of its chain; otherwise it keeps
what it had.

A party's file, beyond what parties.py describes (id, name, purpose, key_sha256, per_minute, registered, issuers,
queries):

    "languages": ["pt"],
    "words": {"pt": {"place": "cantina", "role": "estudante"}},
    "fallback": {"pt": "Sem carteira? Mostre o cartão físico."},
    "support": "+351 ...",
    "privacy_url": "https://www.example.pt/privacidade",
    "notice": {"pt": "A cantina lê a situação de matrícula e a validade do cartão. Nada fica guardado."},
    "opening_hours": {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5], "from": "11:30", "to": "15:00"},
    "rp": {"until": "2027-06-30", "chain": "cantina-access.pem", "key": "cantina-access",
           "client_id_prefix": "x509_hash", "x5c_root": false, "trusted_authorities": true,
           "draft_enc_fields": false}

- The id is the party's host label: its till, request and response endpoints live on `<id>.<VERIFIER_DOMAIN>`.
- name is what a wallet shows as who asks: 1 to 64 printable characters, no comma.
- rp.until is the last date on which sessions are created for the party, ending with that day in the time zone of
  its opening hours. rp.chain is its certificate slot: a PEM file, leaf first, then intermediates, never the root;
  the leaf is within its validity, is not self-signed and carries the party's host name. rp.key names the wrapped
  key in `keys/` that the leaf certifies.
- The four compatibility settings leave their defaults only for a wallet shown to need it. x5c_root is accepted
  only with x509_san_dns, and then rp.root names the PEM file of the root that is sent.
- key_sha256 may be empty for a party that uses only hosted tills; it then has an audit key (audit_key_sha256,
  parties.py), which apply requires of a live party without an API key, so that every customer can pull its record
  of lines and hold its own stop switch.
- notice is what the person at a hosted till is told, in the party's own words and in each of its languages: who
  asks, what is read, what is kept, the alternative. Up to 400 characters. It is optional in the file, and apply
  warns while a party has none: the party owes that information to the person (it is the party that asks).
- A query may name till_display: the claims, among those it asks for, that a hosted till shows when it accepts.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cunho.jose import is_self_signed
from cunho.keyring import Keyring, same
from cunho_verifier.check import IssuerEntry
from cunho_verifier.custody import Custody, CustodyError
from cunho_verifier.parties import (
    ID,
    KEY_DIGEST,
    MAX_FILE,
    PartiesError,
    Party,
    _fields,
    _https,
    _issuer,
    _matches,
    _query,
    _text,
    _whole,
    audit_keys,
    callback_url,
    choices,
    names_apart,
    no_empty_key,
    redirects,
    registrations,
    typed_known,
)

ENVS = ("test", "live")
PREFIXES = ("x509_hash", "x509_san_dns")
LANGUAGES = ("pt", "en")  # the languages the text catalogue has (texts.py)
PROBE = "probe"  # the id of the party the probe presents to; no other party may trust its roots
CLOCK = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
SLOT = "rp-"  # what a party's request-signing key is named by in custody, before the name its file gives it
MAC_PURPOSE = "verifier-applied-set"
FILE = "applied.json"


class AppliedError(Exception):
    """The applied set does not load, or a new one cannot be made, with why."""


@dataclass(frozen=True)
class Pilot:
    """What a party has in a pilot deployment beyond its entry in parties.py."""

    host: str
    languages: tuple[str, ...]
    words: dict[str, dict[str, str]]
    fallback: dict[str, str]
    support: str
    privacy_url: str
    hours: tuple[dict[str, Any], ...]
    tz: str
    until: dt.date
    prefix: str
    x5c_root: bool
    root: x509.Certificate | None
    trusted_authorities: bool
    draft_enc_fields: bool
    chain: tuple[x509.Certificate, ...]
    key: str
    # The key itself, unwrapped, as the running process holds it beside the chain it certifies: a request is signed
    # with the party it was started for, never with a key read from another set a moment later.
    signing: Any = field(default=None, repr=False, compare=False)
    notice: dict[str, str] = field(default_factory=dict)  # what the person at a hosted till is told, by language

    def ends(self) -> float:
        """The moment the last day of sessions ends, in the party's own time zone."""
        return day_ends(self.until, self.tz)


def day_ends(until: dt.date, tz: str) -> float:
    """The moment a party's last day (rp.until) ends, in its own time zone (its opening hours'): the one rule, for
    the process and for `cert request`'s instruction to the offline root."""
    return dt.datetime.combine(until + dt.timedelta(days=1), dt.time(), ZoneInfo(tz)).timestamp()


def party_ends(document: Any) -> float | None:
    """The moment a party file's rp.until ends, as the process computes it (day_ends); None for a file that does not
    say both."""
    try:
        until = dt.date.fromisoformat(str(document["rp"]["until"]))
        _, tz = _hours("opening_hours", document["opening_hours"])
    except (KeyError, TypeError, ValueError, PartiesError):
        return None
    return day_ends(until, tz)


class _Held:
    def __init__(self, name: str, files: dict[str, str]) -> None:
        self.name, self._files = name, files

    def read_bytes(self) -> bytes:
        if self.name not in self._files:
            raise FileNotFoundError(self.name)
        return self._files[self.name].encode()


class Bundle:
    """The files a party's file names, held by name: what parties.py reads from a folder, read from here."""

    def __init__(self, files: dict[str, str]) -> None:
        self.files = files

    def __truediv__(self, name: str) -> _Held:
        return _Held(name, self.files)


def _hours(where: str, value: Any) -> tuple[tuple[dict[str, Any], ...], str]:
    """One weekly window, or a list of them: an IANA time zone, ISO weekdays, and two local times."""
    windows = value if isinstance(value, list) else [value]
    if not windows:
        raise PartiesError(f"{where} must name at least one window")
    made = []
    for window in windows:
        fields = _fields(where, window, {"tz", "days", "from", "to"})
        try:
            ZoneInfo(str(fields["tz"]))
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise PartiesError(f"{where}.tz is not a time zone") from exc
        days = fields["days"]
        if not isinstance(days, list) or not days or not all(type(day) is int and 1 <= day <= 7 for day in days):
            raise PartiesError(f"{where}.days must be weekdays from 1 (Monday) to 7")
        for end in ("from", "to"):
            if not isinstance(fields[end], str) or not CLOCK.fullmatch(fields[end]):
                raise PartiesError(f"{where}.{end} must be a time of day, HH:MM")
        if fields["from"] >= fields["to"]:
            raise PartiesError(f"{where} must end after it begins, on one day (two windows for hours past midnight)")
        made.append(dict(fields))
    return tuple(made), str(made[0]["tz"])


def _texts(where: str, value: Any, languages: tuple[str, ...], inner: tuple[str, ...] | None) -> dict[str, Any]:
    """Plain text of at most 80 characters for each of the party's languages (and, with inner, for each of those
    words in each language)."""
    if not isinstance(value, dict) or set(value) != set(languages):
        raise PartiesError(f"{where} must have an entry for each of the party's languages")
    for language, text in value.items():
        if inner is None:
            _text(f"{where}.{language}", text, 80)
        else:
            _fields(f"{where}.{language}", text, set(inner))
            for word in inner:
                _text(f"{where}.{language}.{word}", text[word], 80)
    return dict(value)


def _certificates(where: str, bundle: Bundle, name: Any) -> tuple[x509.Certificate, ...]:
    try:
        raw = (bundle / _text(where, name, 500)).read_bytes()
        if len(raw) > MAX_FILE:
            raise ValueError("too large")
        if b"PRIVATE KEY" in raw:
            raise PartiesError(f"{where} holds a private key: only certificates belong in a file the set keeps")
        made = tuple(x509.load_pem_x509_certificates(raw))
        for cert in made:
            cert.public_key(), list(cert.extensions)
    except PartiesError:
        raise
    except Exception as exc:  # noqa: BLE001 - whatever the certificate library says of a file that is not PEM
        raise PartiesError(f"{where} does not read as PEM certificates") from exc
    if not made:
        raise PartiesError(f"{where} holds no certificate")
    return made


def read_party(
    document: Any,
    bundle: Bundle,
    *,
    domain: str,
    now: float,
    sample: bool,
    signing_key: ec.EllipticCurvePrivateKey | None = None,
) -> Party:
    """The party a file describes, checked against every rule of the pilot. With sample (at apply), each issuer
    entry's sample credential is read from the bundle and must fit the entry, and the leaf of rp.chain must be
    within its validity; without (the process reading the set), both were checked then: a certificate that runs
    out later stops that party's sessions (it is not ready), never the reading of the set, which would stop every
    party. With signing_key, the key must be the one the leaf of rp.chain certifies. PartiesError says what is
    wrong."""
    where = "the party"
    required = {"id", "name", "purpose", "key_sha256", "registered", "issuers", "queries", "languages", "words"}
    required |= {"fallback", "support", "privacy_url", "opening_hours", "rp"}
    fields = _fields(
        where, document, required, {"per_minute", "notice", "redirect_uris", "audit_key_sha256", "any_of", "callback"}
    )
    party_id = fields["id"]
    if not isinstance(party_id, str) or not ID.fullmatch(party_id) or party_id.endswith("-"):
        raise PartiesError("the party's id must be lowercase letters, digits and -, and not end with -")
    where = f"party {party_id}"
    name = _text(f"{where}.name", fields["name"], 64)
    if "," in name:
        raise PartiesError(f"{where}.name must have no comma: it is the name a wallet shows")
    keys = fields["key_sha256"]
    if not isinstance(keys, list) or not all(isinstance(key, str) and KEY_DIGEST.fullmatch(key) for key in keys):
        raise PartiesError(f"{where}.key_sha256 must be a list of digests of 64 lowercase hex digits")
    if sample:  # (at apply: a set applied before is still read, the empty key matching nothing at any request)
        no_empty_key(where, "key_sha256", keys)
    per_minute = fields.get("per_minute")
    if per_minute is not None:
        _whole(f"{where}.per_minute", per_minute, 1, 10_000)
    languages = fields["languages"]
    if not isinstance(languages, list) or not languages or not all(lang in LANGUAGES for lang in languages):
        raise PartiesError(f"{where}.languages must list at least one of: {', '.join(LANGUAGES)}")
    if len(set(languages)) != len(languages):
        raise PartiesError(f"{where}.languages names a language twice")
    spoken = tuple(languages)
    words = _texts(f"{where}.words", fields["words"], spoken, ("place", "role"))
    fallback = _texts(f"{where}.fallback", fields["fallback"], spoken, None)
    support = _text(f"{where}.support", fields["support"], 80)
    privacy_url = _https(f"{where}.privacy_url", fields["privacy_url"], 200)
    notice: dict[str, str] = {}
    if "notice" in fields:
        told = fields["notice"]
        if not isinstance(told, dict) or set(told) != set(spoken):
            raise PartiesError(f"{where}.notice must have an entry for each of the party's languages")
        notice = {language: _text(f"{where}.notice.{language}", text, 400) for language, text in told.items()}
    hours, tz = _hours(f"{where}.opening_hours", fields["opening_hours"])
    registered = registrations(f"{where}.registered", fields["registered"])

    rp = _fields(f"{where}.rp", fields["rp"], {"until", "chain", "key"}, {
        "client_id_prefix", "x5c_root", "trusted_authorities", "draft_enc_fields", "root",
    })  # fmt: skip
    try:
        dated = isinstance(rp["until"], str) and DATE.fullmatch(rp["until"])
        until = dt.date.fromisoformat(rp["until"]) if dated else None
    except ValueError:
        until = None
    if until is None:
        raise PartiesError(f"{where}.rp.until must be a date, YYYY-MM-DD")
    prefix = rp.get("client_id_prefix", "x509_hash")
    flags = {flag: rp.get(flag, default) for flag, default in (
        ("x5c_root", False), ("trusted_authorities", True), ("draft_enc_fields", False),
    )}  # fmt: skip
    if prefix not in PREFIXES or not all(type(value) is bool for value in flags.values()):
        raise PartiesError(f"{where}.rp: client_id_prefix is x509_hash or x509_san_dns, the other three true or false")
    if flags["x5c_root"] != ("root" in rp) or (flags["x5c_root"] and prefix != "x509_san_dns"):
        raise PartiesError(f"{where}.rp.x5c_root goes only with x509_san_dns, and then rp.root names the root sent")
    roots = _certificates(f"{where}.rp.root", bundle, rp["root"]) if "root" in rp else ()
    if roots and (len(roots) != 1 or not is_self_signed(roots[0])):
        raise PartiesError(f"{where}.rp.root must hold one certificate, the root itself")
    root = roots[0] if roots else None
    key_name = _text(f"{where}.rp.key", rp["key"], 100)
    if not ID.fullmatch(key_name):
        raise PartiesError(f"{where}.rp.key must be lowercase letters, digits and -")

    host = f"{party_id}.{domain}"
    chain = _certificates(f"{where}.rp.chain", bundle, rp["chain"])
    leaf, moment = chain[0], dt.datetime.fromtimestamp(now, dt.UTC)
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        named = host in names.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        named = False
    if any(is_self_signed(cert) for cert in chain):
        raise PartiesError(
            f"{where}.rp.chain holds a self-signed certificate: the leaf first, then intermediates, never the root"
        )
    if not named:
        raise PartiesError(f"{where}.rp.chain: the leaf does not carry the party's host name, {host}")
    if sample and not leaf.not_valid_before_utc <= moment <= leaf.not_valid_after_utc:
        raise PartiesError(f"{where}.rp.chain: the leaf is outside its validity")
    for child, parent in zip(chain, chain[1:], strict=False):
        try:
            child.verify_directly_issued_by(parent)
        except Exception as exc:  # noqa: BLE001
            raise PartiesError(f"{where}.rp.chain is not a chain: each certificate must be issued by the next") from exc
    if root is not None:
        try:
            chain[-1].verify_directly_issued_by(root)
        except Exception as exc:  # noqa: BLE001
            raise PartiesError(f"{where}.rp.root did not issue the last certificate of rp.chain") from exc
    if signing_key is not None:
        leaf_key = leaf.public_key()
        held = signing_key.public_key().public_numbers()
        if not isinstance(leaf_key, ec.EllipticCurvePublicKey) or leaf_key.public_numbers() != held:
            raise PartiesError(f"{where}.rp.key is not the key the leaf of rp.chain certifies")

    listed = fields["issuers"]
    if not isinstance(listed, list) or not listed:
        raise PartiesError(f"{where}.issuers must list at least one issuer entry")
    issuers: dict[str, IssuerEntry] = {}
    for number, value in enumerate(listed):
        entry, _, _ = _issuer(f"{where}.issuers[{number}]", value, bundle, flags["trusted_authorities"], sample)
        if entry.id in issuers:
            raise PartiesError(f"{where}.issuers[{number}].id is used twice")
        if any(entry.same_issuer(other) for other in issuers.values()):
            raise PartiesError(f"{where}.issuers[{number}] is the same issuer as another entry (name and iss)")
        issuers[entry.id] = entry
    typed_known(f"{where}.registered", registered, issuers)
    queries = fields["queries"]
    if not isinstance(queries, dict) or not queries:
        raise PartiesError(f"{where}.queries must name at least one query")
    made = {}
    for query_id, query in queries.items():
        if not ID.fullmatch(query_id):
            raise PartiesError(f"{where}.queries: an id must be lowercase letters, digits and -")
        made[query_id] = _query(f"{where}.queries.{query_id}", query_id, query, registered, issuers)

    pilot = Pilot(
        host, spoken, words, fallback, support, privacy_url, hours, tz, until, prefix, flags["x5c_root"], root,
        flags["trusted_authorities"], flags["draft_enc_fields"], chain, key_name, signing_key, notice,
    )  # fmt: skip
    purpose = _text(f"{where}.purpose", fields["purpose"])
    back = redirects(f"{where}.redirect_uris", fields["redirect_uris"]) if "redirect_uris" in fields else ()
    # At apply (sample) the audit digests are checked whole; a set applied before is read as it was taken.
    audit = audit_keys(where, fields["audit_key_sha256"], keys, strict=sample) if "audit_key_sha256" in fields else ()
    any_of = choices(f"{where}.any_of", fields["any_of"], made) if "any_of" in fields else {}
    callback = callback_url(f"{where}.callback", fields["callback"]) if "callback" in fields else ""
    return Party(
        party_id,
        name,
        purpose,
        tuple(keys),
        issuers,
        registered,
        made,
        per_minute,
        pilot,
        back,
        audit,
        any_of,
        callback,
    )


def named_files(document: Any) -> tuple[list[str], list[str]]:
    """The files a party's file names: those that go into the applied set (roots, the chain, the root sent), and
    the samples, which are read at apply and not kept."""
    kept: list[str] = []
    samples: list[str] = []
    if not isinstance(document, dict):
        return kept, samples
    rp = document.get("rp")
    for name in (rp.get("chain"), rp.get("root")) if isinstance(rp, dict) else ():
        if isinstance(name, str):
            kept.append(name)
    entries = document.get("issuers")
    for entry in entries if isinstance(entries, list) else ():
        if isinstance(entry, dict):
            kept += [entry["anchors"]] if isinstance(entry.get("anchors"), str) else []
            status = entry.get("status")  # the roots of its status lists, where they are not the entry's own
            kept += [status["anchors"]] if isinstance(status, dict) and isinstance(status.get("anchors"), str) else []
            samples += [entry["sample"]] if isinstance(entry.get("sample"), str) else []
    return kept, samples


def canonical(applied: dict[str, Any]) -> str:
    """The set as its MAC covers it: without the MAC, keys sorted, no white space between tokens."""
    body = {name: value for name, value in applied.items() if name != "mac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign(applied: dict[str, Any], keyring: Keyring) -> dict[str, Any]:
    return {**applied, "mac": keyring.mac(MAC_PURPOSE, canonical(applied))}


def stage_set(data: Path, applied: dict[str, Any]) -> Path:
    """The new set, written and synced beside where it belongs; nothing is changed until the caller moves it into
    place (os.replace onto data / FILE). What can fail for want of space fails here."""
    data.mkdir(parents=True, exist_ok=True)
    beside = data / f".{FILE}.{os.getpid()}.{secrets.token_hex(4)}"
    descriptor = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(applied, handle, sort_keys=True, ensure_ascii=False, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        beside.unlink(missing_ok=True)
        raise
    return beside


def sync_folder(folder: Path) -> None:
    """The names in a folder are on disk too, before a command says it is done."""
    descriptor = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_set(data: Path, applied: dict[str, Any]) -> None:
    """The whole new set, or nothing: written beside, synced, then moved into place."""
    beside = stage_set(data, applied)
    try:
        os.replace(beside, data / FILE)
        sync_folder(data)
    finally:
        beside.unlink(missing_ok=True)


def read_set(data: Path, custody: Custody) -> tuple[dict[str, Any], bool]:
    """The applied set, if its MAC verifies; and whether it verified only under the master secret before this one
    (a rotation of the master secret was cut short: the operator runs it again). AppliedError otherwise."""
    try:
        raw = (data / FILE).read_bytes()
        applied = json.loads(raw) if len(raw) <= 64 * MAX_FILE else None
    except (OSError, ValueError, RecursionError) as exc:
        raise AppliedError("there is no applied set that reads: run cunho-verifier init, then apply") from exc
    if not isinstance(applied, dict) or not isinstance(applied.get("mac"), str):
        raise AppliedError("the applied set does not read")
    for name, previous in (("master", False), ("master.prev", True)):
        try:
            keyring = custody.master(name)[1]
        except CustodyError:
            continue
        if same(keyring.mac(MAC_PURPOSE, canonical(applied)), applied["mac"]):
            shape = isinstance(applied.get("generation"), int) and isinstance(applied.get("parties"), dict)
            if not shape or applied.get("env") not in ENVS or not isinstance(applied.get("tills"), list):
                raise AppliedError("the applied set does not read")
            return applied, previous
    raise AppliedError("the applied set's MAC does not verify: it was not written by this deployment's commands")


def fingerprints(roots: list[x509.Certificate]) -> set[bytes]:
    return {hashlib.sha256(root.public_bytes(serialization.Encoding.DER)).digest() for root in roots}


def check_set(parties: dict[str, Party], *, env: str, api_host: str, test_roots: set[bytes], tills: list[Any]) -> None:
    """The rules that hold between parties and across the set. PartiesError says which is broken."""
    hosts = {party.pilot.host for party in parties.values()}
    if api_host in hosts:
        raise PartiesError(f"the API host {api_host} is the host of a party: it must not be a name of that form")
    names_apart(parties)  # a list signer's name is never a credential signer's, across every party of the set
    keys: dict[str, str] = {}
    for party in parties.values():
        if keys.setdefault(party.pilot.key, party.id) != party.id:
            raise PartiesError(
                f"parties {keys[party.pilot.key]} and {party.id} name the same rp.key: each party has a key of its own"
            )
    for party in parties.values():
        for entry in party.issuers.values():
            roots = fingerprints([*entry.anchors, *entry.status_anchors])  # its status lists' roots are trusted too
            inside = roots & test_roots
            if env == "live" and inside:
                raise PartiesError(f"party {party.id}, issuer {entry.id}: a test root is trusted in a live deployment")
            if env == "test" and not roots <= test_roots:
                raise PartiesError(
                    f"party {party.id}, issuer {entry.id}: a test deployment trusts only the roots of "
                    "VERIFIER_TEST_ROOTS"
                )
    probe = parties.get(PROBE)
    if probe is not None:
        own = fingerprints(
            [root for entry in probe.issuers.values() for root in (*entry.anchors, *entry.status_anchors)]
        )
        for party in parties.values():
            trusted = fingerprints(
                [r for entry in party.issuers.values() for r in (*entry.anchors, *entry.status_anchors)]
            )
            if party.id != PROBE and own & trusted:
                raise PartiesError(f"party {party.id} trusts a root of the party probe, which no other party may")
    for till in tills:
        known = isinstance(till, dict) and parties.get(str(till.get("party")))
        if not known or till.get("query") not in known.queries:
            which = till.get("id") if isinstance(till, dict) else "?"
            raise PartiesError(f"till {which} names a party or a query that is no longer there: revoke it first")
        whole = TILL_ID.fullmatch(str(till.get("id"))) and KEY_DIGEST.fullmatch(str(till.get("token_sha256")))
        if not whole or not isinstance(till.get("label"), str):
            raise PartiesError("the applied set holds a till that does not read")
    for unique in ("id", "token_sha256"):
        if len({till[unique] for till in tills}) != len(tills):
            raise PartiesError("the applied set would hold the same till twice")


def parties_of(
    applied: dict[str, Any], custody: Custody | None, *, domain: str, now: float, unusable: set[str] | None = None
) -> tuple[dict[str, Party], dict[str, ec.EllipticCurvePrivateKey]]:
    """Every party of an applied set, as the process serves it, and each one's request-signing key (with custody:
    unwrapped, and checked against the leaf of its chain). Raises PartiesError or CustodyError. With unusable (a
    start), a party whose key is not there or is not the one its certificate names does not stop the others: it is
    held without a key, named in that set, and gets no session until its certificate load is run again."""
    parties: dict[str, Party] = {}
    keys: dict[str, ec.EllipticCurvePrivateKey] = {}
    for party_id, held in applied["parties"].items():
        try:
            document, files = held["file"], Bundle(dict(held["files"]))
            slot = SLOT + str(document["rp"]["key"])
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            # Well authenticated and still not a set of this release: that stops the reading, for every party.
            raise PartiesError(f"the applied set does not read (party {party_id})") from exc
        key = None
        if custody is not None:
            try:
                key = custody.signing_key(slot)
                read_party(document, files, domain=domain, now=now, sample=False, signing_key=key)
                keys[party_id] = key
            except (CustodyError, PartiesError):
                if unusable is None:
                    raise
                key = None
                unusable.add(party_id)
        party = read_party(document, files, domain=domain, now=now, sample=False, signing_key=key)
        if party.id != party_id:
            raise PartiesError(f"the applied set holds party {party.id} under the name {party_id}")
        parties[party_id] = party
    return parties, keys


def roots_of(applied: dict[str, Any]) -> list[str]:
    """Every root a set trusts, a line each, by party and issuer entry: its subject and the SHA-256 of the
    certificate, for the operator to compare with what the issuer said its root is (`openssl x509 -fingerprint
    -sha256`) at every apply."""
    lines = []
    for party_id, held in sorted(applied.get("parties", {}).items()):
        for entry in held["file"].get("issuers", []):
            # The entry's own root (an mdoc entry's is its IACA), and the root its status lists are signed under
            # where it names another (status.anchors).
            status = entry.get("status") if isinstance(entry.get("status"), dict) else {}
            kind = " (IACA)" if entry.get("format") == "mso_mdoc" else ""
            for name, what in ((entry.get("anchors"), kind), (status.get("anchors"), " (status lists)")):
                if name is None:
                    continue
                try:
                    roots = x509.load_pem_x509_certificates(held["files"][name].encode())
                except (KeyError, TypeError, ValueError, AttributeError):
                    continue  # the set was validated whole before: nothing of it is unread here
                for root in roots:
                    digest = hashlib.sha256(root.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
                    pairs = ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
                    subject = root.subject.rfc4514_string()
                    lines.append(f"root {party_id}/{entry['id']}{what}: {subject} sha256 {pairs}")
    return lines


def difference(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """What an apply changes, a line a party: for the operator to read before and after."""
    lines = []
    before, after = old.get("parties", {}), new.get("parties", {})
    for party_id in sorted(set(before) | set(after)):
        if party_id not in before:
            lines.append(f"+ {party_id}: added")
        elif party_id not in after:
            lines.append(f"- {party_id}: removed")
        elif before[party_id] != after[party_id]:
            changed = sorted(
                name
                for name in set(before[party_id]["file"]) | set(after[party_id]["file"])
                if before[party_id]["file"].get(name) != after[party_id]["file"].get(name)
            )
            files = [] if before[party_id]["files"] == after[party_id]["files"] else ["files"]
            lines.append(f"~ {party_id}: {', '.join(changed + files)}")
    return lines or ["no change"]


class Applied:
    """The applied set as the running process holds it: the parties, each one's request-signing key, and the
    generation; swapped whole, or not at all, when the process is told to read it again."""

    def __init__(self, data: Path, custody: Custody, *, env: str, domain: str) -> None:
        self.data, self.custody, self.env, self.domain = data, custody, env, domain
        self.generation = -1
        self.previous_master = False  # the set verified only under the master secret before this one
        # The parties held without a key: at a start, one whose slot key is missing or is not the one its
        # certificate names (a certificate load was cut short) is that party's trouble, not everyone's.
        self.unusable: set[str] = set()
        self._held: tuple[dict[str, Party], dict[str, ec.EllipticCurvePrivateKey]] = ({}, {})
        self.tills: dict[str, dict[str, Any]] = {}  # the enrolled tills, by the hash of each one's device token
        self._lock = threading.Lock()
        self.reload(time_now())

    def reload(self, now: float | None = None) -> None:
        """Read the applied set again and take it, with every key it names, only if all of it holds: the MAC, the
        environment, each party's rules, the rules across its parties (parties.names_apart) and each key against its
        leaf. AppliedError otherwise, and what was held stays as it was (the process raises applied_set_not_taken)."""
        now = time_now() if now is None else now
        with self._lock:  # two reloads at once: the one that read last is the one that stays
            try:
                applied, previous = read_set(self.data, self.custody)
                if applied["env"] != self.env:
                    raise AppliedError(
                        f"the applied set is of a {applied['env']} deployment, this process is {self.env}"
                    )
                if int(applied["generation"]) < self.generation:
                    # An older set, however well authenticated, is not put back: it may name an issuer or an API
                    # key that was taken out since.
                    raise AppliedError("the applied set is older than the one held")
                # A reload takes a set only if every party's key holds: what is served goes on being served. A start
                # has nothing to go on serving, and holds a party without its key apart instead.
                unusable: set[str] | None = set() if self.generation < 0 else None
                held = parties_of(applied, self.custody, domain=self.domain, now=now, unusable=unusable)
                # The rules across entries and parties, as `cv apply` asks them (check_set): a set applied by an
                # earlier release, or written by hand, is not taken without them, and what was held stays.
                names_apart(held[0])
            except (PartiesError, CustodyError) as exc:
                raise AppliedError(str(exc)) from exc
            # One assignment: a request sees the old set with the old keys, or the new set with the new ones.
            tills = tills_of(applied)
            self._held, self.generation, self.previous_master = held, int(applied["generation"]), previous
            self.unusable, self.tills = unusable or set(), tills

    def current(self) -> dict[str, Party]:
        return self._held[0]

    def key(self, party_id: str) -> ec.EllipticCurvePrivateKey:
        return self._held[1][party_id]

    def authenticate(self, party_id: str, key: str, audit: bool = False) -> Party | None:
        """The party whose id and API key these are (with audit, an audit key too), or None: an unknown party and a
        wrong key look alike."""
        party = self.current().get(party_id)
        if party is None:
            _matches(key, ("0" * 64,))
            return None
        return party if (party.audits(key) if audit else party.holds(key)) else None


def party_origin(api_url: str, host: str) -> str:
    """The origin a party is served on: its own host, with the scheme and port the deployment's API URL has (https
    and none, behind the proxy of a real deployment)."""
    parts = urlsplit(api_url)
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


TILL_ID = re.compile(r"[0-9a-f]{16}")
ENROL_SECONDS = 600  # an enrolment code, and the six digits that confirm it, are good for ten minutes
WRONG_CODES = 3  # wrong confirmation codes after which an enrolment is void


def token_hash(token: str) -> str:
    """What is kept of a till's device token, and of an enrolment code: its SHA-256."""
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def tills_of(applied: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The enrolled tills of a set, by the hash of each one's device token."""
    return {str(till["token_sha256"]): dict(till) for till in applied["tills"]}


def time_now() -> float:
    import time

    return time.time()
