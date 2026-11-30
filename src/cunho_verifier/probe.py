"""The probe: `python -m cunho_verifier.probe <command>`, run on the second host, never on the pilot node.

Every minute it does what a customer's till and a holder's wallet do, through the public names: it asks for a code
as an enrolled till of the party `probe`, answers it as a wallet with a valid card and expects `accepted`; asks
again, answers with a revoked card and expects `refused` with the code `revoked` (the probe's till alone is told the
real code; every other till is told `not_accepted`). It also calls the node as its own till (`/till/probe`): it says
whether its revoked card was accepted, and is told the node's alert backlog and whether it stopped by itself. It
then asks every live party's
host whether it is ready. One line is written for each party and minute, and the month's availability is counted
from those lines. It tells the operator, by the same two channels as the node, when the node cannot be reached,
when a check fails, when a party is not ready, when the node's clock and its own differ, and when a TLS
certificate is about to end.

    init              once: the probe's own root, signing certificate, holder key and two cards (one valid, one
                      revoked), the same two as mdocs under a document signer of its own, and the files the node
                      needs for the party `probe`
    init-list-signer  once, for a probe made before its status list had a signer of its own (list.pem)
    init-statement-key  once: the key the second host's statements are signed with (statement.key, 0600), and its
                      public half (statement.pub) for the node's VERIFIER_PROBE_STATEMENT_KEY
    init-mdoc         once, for a probe made before it had mdocs: its document signer and its two mdocs
    sign              sign the probe's status list again (the run does it every ten minutes by itself)
    enrol LINK        open a till's enrolment link as a device does; keeps the token, prints the six digits
    enrol-mdoc LINK   the same for the till enrolled for the query probe-mdoc: with it, each round also presents
                      the valid mdoc (accepted) and the revoked one (refused as revoked)
    run               the loop: one round a minute
    once              one round, printed
    report YYYY-MM    each party's availability in its opening hours for that month

It reads PROBE_DIR (default: the current directory): `probe.json`, and the files `init` and `enrol` made there; and
PROBE_ADMIN_LOGIN_MARK (optional): the mark the second host's login hook writes, root-owned, one line `<32 hex
digits> <UTC seconds>`, whose each new value it passes to the node (an administrator's login on the host that holds
the readable backups is the node's guarded rule admin_login, for `second-host`); and PROBE_MARKS_DIR (optional,
e.g. /var/lib/cunho-marks): the folder of the second host's marks, `admin-login` (where PROBE_ADMIN_LOGIN_MARK is
not set) and one for each of its own lines the customers hear of (HOST_MARKS: log_retention_missing,
second_retention_missing, unit_failed, backup_pin_old, backup_pin_broken, backup_odd_name, backup_pile,
logins_overflow), each new value passed to the node with its rule and moment; and
PROBE_LOGINS_DIR (optional, default `<PROBE_MARKS_DIR>/logins`): the login hook's spool, one root-owned file a
login named `<UTC seconds>-<32 hex>` holding the mark's one line, each passed to the node, oldest first.

    {"api": "https://api.<domain>", "host": "https://probe.<domain>",
     "iss": "https://<where the probe's list is served>/probe", "status_url": "https://.../probe/status.jwt",
     "vct": "https://.../vct/probe/1", "alerts": "alerts.json", "root": "pilot-root.pem",
     "received": "/srv/cunho",
     "parties": [{"id": "cantina", "host": "cantina.<domain>", "opening_hours": {...as in its party file...}}]}

The probe's root signs nothing but the probe's own certificate, and the node lets no other party trust it: a probe
card can never satisfy a customer's query. The status list is a file (`public/status.jwt`) that a public https
host must serve at `status_url`. What the probe covers and what it does not is in docs/VERIFIER.md.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import socket
import ssl
import sys
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from cunho.errors import ConfigError
from cunho.fetch import Fetcher, FetchError
from cunho.jose import b64u, jwk_from_public_key
from cunho.store import SqliteStore
from cunho_verifier import mdoc, wallet
from cunho_verifier.watch import Alerts, Channel, days_left, load_channels, mark_moment, read_mark, sign_statement

PARTY = "probe"
CLAIM = "probe"  # the one claim the probe's cards carry, and its query asks
SIGN_EVERY = 600  # seconds between signings of the probe's list
LIST_TTL = 600
WARM_UP = 420  # seconds after a start in which nothing but "node unreachable" is said
CLOCK_APART = 5  # seconds the node's clock and the probe's may differ
STALE = 180  # seconds between two rounds after which the probe counts as having just started
GAP = 30  # seconds the clock may move beyond the time this host was awake before a round counts as interrupted
SHOUT_EVERY = 600  # seconds between two lines sent straight to the channels when the probe's own store fails
NOT_MEASURING = 900  # seconds past its start without a measured minute before the probe says so of itself
BACKUP_EVERY = 26 * 3600  # seconds after which the newest backup is one that did not come
LOG_COPY_EVERY = 600  # seconds without a word from the node's log copy (it runs every minute) before it is told
TIMEOUT = 5  # seconds one request of a round may take, so that a node that hangs does not swallow the minute
TLS_DAYS = (10, 3)  # the proxy renews its certificates by itself: an alert only when that has failed
POLLS, POLL_EVERY = 20, 0.5  # how long a verdict is waited for
TOKEN_FILE, COOKIE = "till-token", "__Host-till"
# The probe's mdoc: a document type and namespace of its own, presented at a till of its own (enrolled for the probe
# party's query probe-mdoc), so that each round proves the mdoc path too: a valid one accepted, a revoked one refused.
MDOC_TOKEN_FILE, MDOC_QUERY, MDOC_ENTRY = "till-mdoc-token", "probe-mdoc", "probe-mdoc"
PROBE_DOCTYPE = "app.foaap.probe.1"
LOGIN_TOLD = "second-host-login-told"  # the value of the second host's login mark the node last took (earlier release)
# Every login on the second host is its own occurrence on the node (trials-2): the login hook keeps one file a login
# in the spool (PROBE_LOGINS_DIR, else `<PROBE_MARKS_DIR>/logins/<UTC seconds>-<32 hex>`, one line `<32 hex> <UTC
# seconds>`, root's), the probe keeps each value it read until the node took it, and sends them oldest first.
LOGINS_SPOOL = "logins"
LOGINS_PENDING = "second-host-logins-pending.json"  # the values read and not yet taken by the node, as mark lines
LOGINS_TOLD = "second-host-logins-told.json"  # the values the node took (or refused for good), with their moment
LOGINS_TOLD_KEPT = 8 * 86400  # how long a told value is remembered: longer than the spool keeps a file (a week)
LOGINS_PER_CALL = 6  # logins one call carries (the node's SECOND_LOGINS_CALL)
LOGINS_READ = 500  # spool files read in one round at most
# The probe's rules the customers hear of, through the node (guard.PROBE_SIGNALS): evidence or backups may be
# affected (the node's log copy, its backups), or the probe saw the node down.
FOR_CUSTOMERS = ("node_unreachable", "backup_missing", "log_copy_missing")
# The second host's own lines, by the marks its units leave in PROBE_MARKS_DIR (one file a rule): passed to the node
# for the customers too, each new value once (remembered in HOST_MARKS_TOLD once the node answered 200).
HOST_MARKS = (
    "log_retention_missing",
    "second_retention_missing",
    "unit_failed",
    "backup_pin_old",
    "backup_pin_broken",
    "backup_odd_name",
    "backup_pile",
    "logins_overflow",
)
HOST_MARKS_TOLD = "host-marks-told.json"


class ProbeError(Exception):
    """The probe cannot do what it was asked, and says why."""


def _es256(key: ec.EllipticCurvePrivateKey, header: dict[str, Any], payload: dict[str, Any]) -> str:
    signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _load_key(path: Path) -> ec.EllipticCurvePrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), None)
    except (ValueError, TypeError) as exc:
        raise ProbeError(f"{path.name} is not an EC private key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ProbeError(f"{path.name} is not an EC private key")
    return key


def _secret(path: Path, data: bytes) -> None:
    """Write a file only its owner reads, whole or not at all."""
    part = path.with_name(path.name + ".part")
    with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
        os.fchmod(out.fileno(), 0o600)  # also where a file of that name was left behind with another mode
        out.write(data)
    os.replace(part, path)


def _public(path: Path, data: bytes) -> None:
    """Write a file others may read and none but its owner writes (the statement key's public half, which the
    operator's own account copies to the node; the served list), whatever the umask: host-check refuses any other
    file of the probe's folder that others can read, and this one if others can write it (the third trial)."""
    part = path.with_name(path.name + ".part")
    with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644), "wb") as out:
        os.fchmod(out.fileno(), 0o644)
        out.write(data)
    os.replace(part, path)


def _x5c(cert: x509.Certificate) -> list[str]:
    return [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()]


@dataclass(frozen=True)
class Config:
    folder: Path
    api: str
    host: str
    iss: str
    status_url: str
    vct: str
    parties: tuple[dict[str, Any], ...] = ()
    alerts: Path | None = None
    root: Path | None = None  # the pilot root: the probe answers only a request whose certificate chains to it
    received: Path | None = None  # where receive.sh stores what the node sends, when that is this host
    # The mark the second host's login hook writes (PROBE_ADMIN_LOGIN_MARK, root-owned, one line `<32 hex> <UTC
    # seconds>`): each value not told yet goes to the node on the probe's own call, until the node took it.
    login_mark: Path | None = None
    # The folder of the second host's own marks (PROBE_MARKS_DIR, root's): one file a rule of HOST_MARKS, each
    # line `<32 hex> <UTC seconds>`, a new value each time the host sends that line; each new one goes to the node.
    marks_dir: Path | None = None
    # The spool of the second host's logins (PROBE_LOGINS_DIR, else `<PROBE_MARKS_DIR>/logins`, root's, read-only
    # to the probe): one file a login, named `<UTC seconds>-<32 hex>`, one line `<32 hex> <UTC seconds>`, kept a week.
    logins_dir: Path | None = None

    @classmethod
    def read(cls, folder: Path) -> Config:
        try:
            held = json.loads((folder / "probe.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ProbeError("probe.json does not read as JSON") from exc
        if not isinstance(held, dict):
            raise ProbeError("probe.json must be an object")
        for name in ("api", "host", "iss", "status_url", "vct"):
            if not isinstance(held.get(name), str) or urlsplit(held[name]).scheme != "https":
                raise ProbeError(f"probe.json: {name} must be an https URL")
        parties = held.get("parties", [])
        whole = isinstance(parties, list) and all(
            isinstance(party, dict) and isinstance(party.get("id"), str) and isinstance(party.get("host"), str)
            for party in parties
        )
        if not whole:
            raise ProbeError("probe.json: parties must list each live party's id and host")
        for party in parties:
            windows(party)  # read now, so that a wrong one is said at the start and not at the month's end
        named = {
            name: folder / held[name] for name in ("alerts", "root", "received") if isinstance(held.get(name), str)
        }
        if "root" not in named:
            raise ProbeError("probe.json: root must name the pilot root's certificate (a PEM file beside it)")
        return cls(
            folder,
            held["api"].rstrip("/"),
            held["host"].rstrip("/"),
            held["iss"],
            held["status_url"],
            held["vct"],
            tuple(parties),
            named.get("alerts"),
            named.get("root"),
            named.get("received"),
            Path(mark) if (mark := os.environ.get("PROBE_ADMIN_LOGIN_MARK", "").strip())
            else Path(marks) / "admin-login" if (marks := os.environ.get("PROBE_MARKS_DIR", "").strip()) else None,
            Path(marks) if (marks := os.environ.get("PROBE_MARKS_DIR", "").strip()) else None,
            Path(spool) if (spool := os.environ.get("PROBE_LOGINS_DIR", "").strip())
            else Path(marks) / LOGINS_SPOOL if (marks := os.environ.get("PROBE_MARKS_DIR", "").strip()) else None,
        )  # fmt: skip


# What the probe is: its own issuer, with two cards and the list that says which of them is revoked.


def init(config: Config, now: float | None = None) -> dict[str, Any]:
    """The probe's own root and signing certificate, its holder key and its two cards, made once. Returns the
    issuer entry for the party file of the party `probe`; its anchors and sample files are written beside it."""
    folder = config.folder
    if (folder / "root.key").exists():
        raise ProbeError("this probe was already initialised: its root is here")
    moment = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.UTC)
    root_key, signing, holder = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FOAAP probe root (probe only)")])
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FOAAP probe issuer")]))
        .issuer_name(root_name)
        .public_key(signing.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1095))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(config.iss)]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    folder.mkdir(parents=True, exist_ok=True)
    _secret(folder / "root.key", _pem_key(root_key))
    _secret(folder / "signing.key", _pem_key(signing))
    _secret(folder / "holder.key", _pem_key(holder))
    _secret(folder / "signing.pem", leaf.public_bytes(serialization.Encoding.PEM))
    _secret(folder / "probe-root.pem", root.public_bytes(serialization.Encoding.PEM))
    for name, index in (("valid", 0), ("revoked", 1)):
        _secret(folder / f"card-{name}.txt", _card(config, signing, leaf, holder, index, int(moment.timestamp())))
    _secret(folder / "probe-sample.txt", (folder / "card-valid.txt").read_bytes())
    init_list_signer(config, now)
    init_mdoc(config, now)
    sign(config, now)
    return entry(config)


def entry(config: Config) -> dict[str, Any]:
    """The issuer entry of the party probe for its SD-JWT VCs. Its status list is signed by a certificate of its own
    (list.pem, named by the list's URL), which the node takes for the list and never for a card: the two roles stay
    apart, as a party's must (parties._roles). A probe made before it had one (no list.pem) signs both with one key,
    and its entry says so (one_key), until `probe init-list-signer`."""
    own = (config.folder / "list.pem").exists()
    status: dict[str, Any] = {"lists": [config.status_url], "max_issued_age": 1800}
    status |= {"signers": [config.status_url]} if own else {"one_key": True}
    return {
        "id": "probe",
        "class": "eaa",
        "anchors": "probe-root.pem",
        "name": config.iss,
        "iss": config.iss,
        "types": [config.vct],
        "eku": [],
        "sample": "probe-sample.txt",
        "status": status,
    }


STATEMENT_KEY = "statement.key"  # the probe's statement key: the second host's statements are signed with it
STATEMENT_PUBLIC = "statement.pub"  # its public half, in PEM: the node's VERIFIER_PROBE_STATEMENT_KEY


def init_statement_key(config: Config) -> bytes:
    """The probe's statement key (EC P-256), made once: the second host's statements (logins, alerts, a wrong yes,
    the parties it measures) are signed with it, and the node takes them only so signed. The private key stays in
    the probe's folder (STATEMENT_KEY, mode 0600); its public half (STATEMENT_PUBLIC, PEM) goes to the node, as the
    file VERIFIER_PROBE_STATEMENT_KEY names. Returns the public half."""
    folder = config.folder
    if (folder / STATEMENT_KEY).exists():
        raise ProbeError("this probe's statement key was already made")
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    _secret(folder / STATEMENT_KEY, _pem_key(key))
    _public(folder / STATEMENT_PUBLIC, public)
    return public


def init_list_signer(config: Config, now: float | None = None) -> dict[str, Any]:
    """The certificate the probe's status list is signed with, under its root and apart from its cards' signer:
    a key usage for signatures and the list's URL as its name. Made once (by init, or for a probe made before by
    `probe init-list-signer`); returns the probe's SD-JWT entry as it then is."""
    folder = config.folder
    if (folder / "list.key").exists():
        raise ProbeError("this probe's list signer was already made")
    moment = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.UTC)
    root_key = _load_key(folder / "root.key")
    root = x509.load_pem_x509_certificate((folder / "probe-root.pem").read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FOAAP probe status list signer")]))
        .issuer_name(root.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1095))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(config.status_url)]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    _secret(folder / "list.key", _pem_key(key))
    _secret(folder / "list.pem", leaf.public_bytes(serialization.Encoding.PEM))
    return entry(config)


def init_mdoc(config: Config, now: float | None = None) -> dict[str, Any]:
    """The probe's mdoc issuer, made once beside its SD-JWT one (and, for a probe made before, by `probe
    init-mdoc`): a document signer under the probe's root, which is its IACA, and two mdocs bound to the probe's
    holder key, card 2 valid and card 3 revoked on the probe's one status list. Returns the issuer entry of the
    party probe for it."""
    folder = config.folder
    if (folder / "mdoc-signing.key").exists():
        raise ProbeError("this probe's mdoc issuer was already made")
    moment = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.UTC)
    root_key = _load_key(folder / "root.key")
    root = x509.load_pem_x509_certificate((folder / "probe-root.pem").read_bytes())
    signing = ec.generate_private_key(ec.SECP256R1())
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FOAAP probe document signer")]))
        .issuer_name(root.subject)
        .public_key(signing.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1095))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(purpose, critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    holder = _load_key(folder / "holder.key")
    for name, index in (("valid", 2), ("revoked", 3)):
        made = _mdoc_card(config, signing, leaf, holder, index, moment)
        _secret(folder / f"card-mdoc-{name}.txt", made.encode())
    _secret(folder / "mdoc-signing.key", _pem_key(signing))
    _secret(folder / "probe-mdoc-sample.txt", (folder / "card-mdoc-valid.txt").read_bytes())
    return mdoc_entry(config)


def mdoc_entry(config: Config) -> dict[str, Any]:
    """The issuer entry of the party probe for its mdocs: the probe's root as their IACA; its status list, the one
    the SD-JWT cards name, signed by the certificate that carries the probe's iss."""
    return {
        "id": MDOC_ENTRY,
        "class": "eaa",
        "format": mdoc.FORMAT,
        "anchors": "probe-root.pem",
        "types": [PROBE_DOCTYPE],
        "eku": [],
        "sample": "probe-mdoc-sample.txt",
        "status": {"lists": [config.status_url], "signers": [_list_signer_name(config)], "max_issued_age": 1800},
    }


def _mdoc_card(
    config: Config,
    signing: ec.EllipticCurvePrivateKey,
    leaf: x509.Certificate,
    holder: ec.EllipticCurvePrivateKey,
    index: int,
    moment: dt.datetime,
) -> str:
    """One of the probe's mdocs, as an issuer gives it (its IssuerSigned in base64url): one element, probe, in the
    probe's namespace; valid from a day before it was made until its document signer ends."""
    item = mdoc.embed(
        {"digestID": 0, "random": secrets.token_bytes(32), "elementIdentifier": CLAIM, "elementValue": "ok"}
    )
    point = holder.public_key().public_numbers()

    def tdate(at: dt.datetime) -> mdoc.Tag:
        return mdoc.Tag(0, at.strftime("%Y-%m-%dT%H:%M:%SZ"))

    signed = {
        "version": "1.0",
        "digestAlgorithm": "SHA-256",
        "valueDigests": {PROBE_DOCTYPE: {0: hashlib.sha256(item.raw).digest()}},
        "deviceKeyInfo": {"deviceKey": {1: 2, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}},
        "docType": PROBE_DOCTYPE,
        "validityInfo": {
            "signed": tdate(moment - dt.timedelta(days=1)),
            "validFrom": tdate(moment - dt.timedelta(days=1)),
            "validUntil": tdate(leaf.not_valid_after_utc),
        },
        "status": {"status_list": {"idx": index, "uri": config.status_url}},
    }
    payload = mdoc.encode(mdoc.embed(signed))
    protected = mdoc.encode({1: -7})
    r, s = decode_dss_signature(
        signing.sign(mdoc.encode(["Signature1", protected, b"", payload]), ec.ECDSA(hashes.SHA256()))
    )
    der = leaf.public_bytes(serialization.Encoding.DER)
    issuer_auth = [protected, {33: der}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")]
    return b64u(mdoc.encode({"nameSpaces": {PROBE_DOCTYPE: [item]}, "issuerAuth": issuer_auth}))


def _card(
    config: Config,
    signing: ec.EllipticCurvePrivateKey,
    leaf: x509.Certificate,
    holder: ec.EllipticCurvePrivateKey,
    index: int,
    iat: int,
) -> bytes:
    """One of the probe's cards: an SD-JWT VC with one claim, bound to the probe's holder key, with no end date."""
    disclosure = b64u(json.dumps([secrets.token_urlsafe(16), CLAIM, "ok"]).encode())
    payload = {
        "iss": config.iss,
        "vct": config.vct,
        "iat": iat,
        "cnf": {"jwk": jwk_from_public_key(holder.public_key())},
        "status": {"status_list": {"uri": config.status_url, "idx": index}},
        "_sd_alg": "sha-256",
        "_sd": [b64u(hashlib.sha256(disclosure.encode()).digest())],
    }
    token = _es256(signing, {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": _x5c(leaf)}, payload)
    return f"{token}~{disclosure}~".encode()


def _list_signer_name(config: Config) -> str:
    """The name the probe's list signer carries: the list's URL, or, for a probe made before, its iss."""
    return config.status_url if (config.folder / "list.pem").exists() else config.iss


def sign(config: Config, now: float | None = None) -> Path:
    """The probe's status list, signed anew: cards 1 and 3 revoked. Written whole to public/status.jwt, signed by
    the list signer (list.key), or, for a probe made before it had one, by the cards' signer."""
    folder = config.folder
    own = (folder / "list.key").exists()
    signing = _load_key(folder / ("list.key" if own else "signing.key"))
    leaf = x509.load_pem_x509_certificate((folder / ("list.pem" if own else "signing.pem")).read_bytes())
    listed = bytearray(16)
    listed[0] = 0b1010  # one bit a card, lowest first: card 1 (an SD-JWT VC) and card 3 (an mdoc) are revoked
    payload = {
        "sub": config.status_url,
        "iat": int(time.time() if now is None else now),
        "ttl": LIST_TTL,
        "status_list": {"bits": 1, "lst": b64u(zlib.compress(bytes(listed)))},
    }
    token = _es256(signing, {"alg": "ES256", "typ": "statuslist+jwt", "x5c": _x5c(leaf)}, payload)
    public = folder / "public"
    public.mkdir(exist_ok=True)
    os.chmod(public, 0o755)  # the web server reads it, whatever the umask (main sets 077)
    _public(public / "status.jwt", token.encode())
    return public / "status.jwt"


# The probe as a till, and as a wallet.


def enrol(config: Config, http: Any, link: str, token_file: str = TOKEN_FILE) -> str:
    """Open an enrolment link as a device does: post its code once, keep the token (in token_file: the mdoc till's
    is MDOC_TOKEN_FILE), and return the six digits the operator confirms on the node (till confirm)."""
    parts = urlsplit(link.strip())
    if f"{parts.scheme}://{parts.netloc}" != config.host or parts.path != "/till/enrol" or not parts.fragment:
        raise ProbeError(f"this is not an enrolment link of {config.host}")
    answer = http.post(f"{config.host}/till/enrol", json={"code": parts.fragment}, headers={"Origin": config.host})
    if answer.status_code != 200:
        raise ProbeError(f"the link was not taken (HTTP {answer.status_code}): used before, or ten minutes passed")
    cookies = answer.headers.get("set-cookie", "")
    token = next((p.split("=", 1)[1] for p in cookies.split(";") if p.strip().startswith(f"{COOKIE}=")), "")
    if not token:
        raise ProbeError("the node gave no token")
    _secret(config.folder / token_file, token.encode())
    return str(answer.json()["confirm"])


@dataclass(frozen=True)
class Check:
    ok: bool
    why: str = ""
    reached: bool = True  # whether the node answered at all
    got: tuple[Any, Any] | None = None  # the outcome and the code the till was told, where it was told one


def till_signed(config: Config, path: str, body: dict[str, Any], till: dict[str, str]) -> tuple[bytes, dict[str, str]]:
    """The bytes of a call of the probe's till and its headers: every such call is signed by the probe's statement
    key (STATEMENT_KEY) over its host, its path and these very bytes, so that the node gives the probe's own calls
    their places and its codes, and none to whoever holds the till's cookie alone. No key here: sent unsigned (the
    node then counts the call as a stranger's, and the probe says so: probe_statement_unsigned)."""
    raw = json.dumps(body, separators=(",", ":")).encode()
    headers = till | {"Content-Type": "application/json"}
    key_file = config.folder / STATEMENT_KEY
    if key_file.exists():
        host = urlsplit(config.host).hostname or ""
        headers["Probe-Statement"] = sign_statement(_load_key(key_file), host, raw, time.time(), path)
    return raw, headers


def check(
    config: Config,
    http: Any,
    card: str,
    holder: ec.EllipticCurvePrivateKey,
    expect: tuple[str, str | None],
    *,
    roots: list[x509.Certificate],
    sleep: Callable[[float], None] = time.sleep,
    now: float | None = None,
    token_file: str = TOKEN_FILE,
) -> Check:
    """One check: a code from the probe's till (token_file names which: the mdoc till's is MDOC_TOKEN_FILE),
    answered by the simulated wallet with card, and the verdict the till is told, which must be expect (the
    outcome and its code)."""
    try:
        token = (config.folder / token_file).read_text().strip()
    except OSError:
        return Check(False, "the probe has no till yet (enrol)")
    till = {"Origin": config.host, "Cookie": f"{COOKIE}={token}"}

    def post(path: str, body: dict[str, Any]) -> Any:
        """A call of the probe's till, signed by its statement key where it has one (till_signed)."""
        raw, headers = till_signed(config, path, body, till)
        return http.post(f"{config.host}{path}", content=raw, headers=headers)

    try:
        made = post("/till/sessions", {"page": secrets.token_urlsafe(16)})
        if made.status_code != 201:
            return Check(False, f"no code: HTTP {made.status_code}", made.status_code not in (502, 503, 504))
        session = made.json()
        # The code the till got is for the probe's own host: the card goes nowhere else.
        if urlsplit(wallet.read_link(str(session["link"]))[1]).netloc != urlsplit(config.host).netloc:
            return Check(False, "the code is for another host than the probe's")
        outcome = wallet.run(session["link"], card, holder, http, roots=roots, now=now)
        if outcome.status != 200:
            return Check(False, f"the answer was not taken: HTTP {outcome.status}")
        body = {"id": session["id"], "secret": session["secret"]}
        for _ in range(POLLS):
            told = post("/till/poll", body)
            if told.status_code != 200:
                return Check(False, f"the poll was answered HTTP {told.status_code}")
            if told.json().get("state") == "done":
                result = told.json()["result"]
                post("/till/ack", body)
                got = (result.get("outcome"), result.get("code"))
                return Check(got == expect, "" if got == expect else f"expected {expect}, was {got}", True, got)
            sleep(POLL_EVERY)
        return Check(False, "no verdict in time")
    except wallet.WalletError as exc:
        return Check(False, f"the wallet refused the request: {exc}")
    except Exception as exc:  # noqa: BLE001 - a connection that fails, an answer that is not JSON: the check failed
        return Check(False, f"{type(exc).__name__}", False)


def both(first: Check, second: Check) -> Check:
    """Two checks as one: it holds when both hold, says why each did not, and was reached only if both were."""
    why = "; ".join(said for said in (first.why, second.why) if said)
    got = first.got if not first.ok or second.ok else second.got
    return Check(first.ok and second.ok, why, first.reached and second.reached, got)


# The opening hours of a party, and the month's count.


def windows(party: dict[str, Any]) -> list[tuple[ZoneInfo, set[int], dt.time, dt.time]]:
    """The party's weekly windows, as its party file writes them (one, or a list)."""
    held: Any = party.get("opening_hours")
    made = []
    try:
        for window in held if isinstance(held, list) else [held]:
            start, end = (dt.time.fromisoformat(window[name]) for name in ("from", "to"))
            if start >= end:
                raise ValueError("a window ends after it begins, on one day")
            made.append((ZoneInfo(window["tz"]), {int(day) for day in window["days"]}, start, end))
    except (KeyError, TypeError, ValueError) as exc:
        raise ProbeError(f"probe.json: the opening_hours of {party.get('id')} do not read") from exc
    return made


def is_open(party: dict[str, Any], moment: dt.datetime) -> bool:
    for zone, days, start, end in windows(party):
        local = moment.astimezone(zone)
        if local.isoweekday() in days and start <= local.time() < end:
            return True
    return False


def report(config: Config, month: str, now: float | None = None) -> list[str]:
    """Each party's availability in its opening hours for the month: the share of measured minutes in which both
    checks passed and its host said ready. A minute with no line (the second host did not run) is not measured,
    and is never counted as available. A minute the party was suspended by its own switch, the service working
    (`suspended`), is counted apart: never against the service, and not in the share."""
    try:
        first = dt.datetime.strptime(month, "%Y-%m").replace(tzinfo=dt.UTC)
    except ValueError as exc:
        raise ProbeError("the month is written YYYY-MM") from exc
    last = (first + dt.timedelta(days=32)).replace(day=1)
    until = min(last, dt.datetime.fromtimestamp(time.time() if now is None else now, dt.UTC))
    seen: dict[tuple[str, str], str] = {}
    try:
        for line in (config.folder / "minutes.log").read_text().splitlines():
            try:
                entry = json.loads(line)
                key, state = (entry["party"], entry["minute"]), entry["state"]
                # Two lines for one minute (a restart, a round by hand beside the loop): the worse one counts.
                if state in STATES and STATES.index(state) >= STATES.index(seen.get(key, STATES[0])):
                    seen[key] = state
            except (ValueError, KeyError, TypeError):
                continue
    except OSError:
        pass
    lines = []
    for party in config.parties:
        counts = {"available": 0, "unavailable": 0, "not_measured": 0, "suspended": 0}
        moment = first
        while moment < until:
            if is_open(party, moment):
                state = seen.get((party["id"], moment.strftime("%Y-%m-%dT%H:%MZ")), "not_measured")
                counts[state if state in counts else "not_measured"] += 1
            moment += dt.timedelta(minutes=1)
        # The minutes the party suspended itself are apart: neither available nor against the service.
        measured = counts["available"] + counts["unavailable"]
        share = f"{100 * counts['available'] / measured:.2f}%" if measured else "not measured"
        lines.append(
            f"{party['id']} {month}: availability {share} "
            f"({counts['available']} of {measured} measured minutes; {counts['not_measured']} not measured; "
            f"{counts['suspended']} suspended by the party itself)"
        )
    return lines


# The round, once a minute.


def tls_ends(host: str, port: int = 443) -> float:
    """When the TLS certificate the host presents ends."""
    context = ssl.create_default_context()
    with (
        socket.create_connection((host, port), timeout=TIMEOUT) as raw,
        context.wrap_socket(raw, server_hostname=host) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
    if der is None:
        raise ProbeError("no certificate")
    return x509.load_der_x509_certificate(der).not_valid_after_utc.timestamp()


# From the mildest to the worst a minute can be (two lines for one minute: the worse counts). `suspended`: the party
# suspended itself by its own switch (the service working), counted apart and never against the service; above
# available, since sessions were not to be had, and below unavailable, which is the service's.
STATES = ("not_measured", "available", "suspended", "unavailable")


@dataclass
class Probe:
    """The probe as it runs: what it holds between rounds."""

    config: Config
    http: Any
    alerts: Alerts | None = None
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    tls: Callable[[str], float] = tls_ends
    awake: Callable[[], float] = time.monotonic  # time this host was running: it stands still while it sleeps
    began: float = field(default=-1.0)
    warm: bool = False
    signed: float = 0.0
    last: float = -1.0  # when the round before this one ended
    settled: bool = True  # false from the moment the probe's own list is served again until the node has taken it
    unsettled: float = 0.0
    listed: bool = False  # whether the probe's own list was served at the round before
    failing: dict[str, int] = field(default_factory=dict)  # how many rounds in a row each thing has failed
    judged: set[str] = field(default_factory=set)
    shouted: float = float("-inf")
    unmeasured: float | None = None  # since when no minute has been measured, while past its start
    # The parties the node says are suspended by their own switch (its answer to the probe's own call): their minutes
    # are counted apart (`suspended`), never against the service.
    suspended: set[str] = field(default_factory=set)

    def _say(self, rule: str, party: str | None, holds: bool) -> None:
        self.judged.add(f"{rule}|{party or '-'}")
        if self.alerts is None:
            return
        try:
            self.alerts.hold(rule, party, holds, self.clock())
        except Exception as exc:  # noqa: BLE001 - the probe's own store fails (a full disk): said another way
            state = "holds" if holds else "stopped"
            self._shout(f"the probe cannot keep its alerts ({type(exc).__name__}): rule {rule} {state}")

    def _shout(self, line: str) -> None:
        """One line straight to both channels, from memory, for when the probe's own store cannot be written and
        nothing kept there would ever be sent. At most one every ten minutes: it is a cry, not a record."""
        now = self.clock()
        if self.alerts is None or now - self.shouted < SHOUT_EVERY:
            return
        self.shouted = now
        stamp = dt.datetime.fromtimestamp(now, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        for channel in self.alerts.channels:
            with contextlib.suppress(Exception):
                self.alerts._send(channel, channel.render(f"probe: {line} at {stamp}"))  # noqa: SLF001

    def _twice(self, rule: str, party: str | None, failed: bool) -> None:
        """A rule that starts when the thing has failed twice in a row, so that one lost request tells nobody; it
        stops at the first round in which it did not fail."""
        key = f"{rule}|{party or '-'}"
        if key not in self.failing:
            # A probe that was started again while the rule holds goes on from there: it does not say "stop" for
            # something that has not stopped, only to say "start" a minute later.
            self.failing[key] = 2 if self.alerts is not None and key in self.alerts.held() else 0
        self.failing[key] = self.failing[key] + 1 if failed else 0
        self._say(rule, party, self.failing[key] >= 2)

    def _ready(self, origin: str) -> tuple[bool | None, Any]:
        """Whether the host says it is ready (None when it did not answer), and what it said."""
        try:
            answer = self.http.get(f"{origin}/readyz")
        except Exception:  # noqa: BLE001
            return None, {}
        if answer.status_code in (502, 504):
            return None, {}
        try:
            said = answer.json()
            return answer.status_code == 200 and said.get("ready") is True, said
        except (ValueError, AttributeError):
            return False, {}

    def _inside(self, wrong_yes: bool) -> tuple[int | None, bool]:
        """The probe's own call to its party's host, as its enrolled till: it tells the node whether its revoked card
        was accepted, and is told the node's alert backlog and whether the node stopped by itself. (None, False)
        when it could not be asked. It also passes on an administrator's login on this host (second_host_login): a
        value of the hook's mark not told yet, remembered as told (LOGIN_TOLD) only once the node answered 200, so
        a node that cannot be reached loses nothing: it is sent again at each call until then."""
        try:
            token = (self.config.folder / TOKEN_FILE).read_text().strip()
            # The parties it measures: the node says which of those alone suspended themselves.
            told: dict[str, Any] = {"wrong_yes": wrong_yes, "measuring": [str(p["id"]) for p in self.config.parties]}
            # Every login on this host not told yet, oldest first, LOGINS_PER_CALL at most: the rest at the next calls.
            logins = self._logins()[:LOGINS_PER_CALL]
            if logins:
                told["second_host_logins"] = logins
            marks = self._host_marks()
            held = self._for_customers() + [[rule, moment] for rule, (_, moment) in marks.items()]
            if held:
                told["second_host_alerts"] = held
            # The call's statements are the second host's: signed by its statement key over its host, its path and
            # these very bytes (the node takes none without). No key here: sent unsigned, and the probe says so
            # (probe_statement_unsigned).
            raw = json.dumps(told, separators=(",", ":")).encode()
            headers = {"Origin": self.config.host, "Cookie": f"{COOKIE}={token}", "Content-Type": "application/json"}
            key_file = self.config.folder / STATEMENT_KEY
            self._say("probe_statement_unsigned", None, not key_file.exists())
            if key_file.exists():
                host = urlsplit(self.config.host).hostname or ""
                headers["Probe-Statement"] = sign_statement(_load_key(key_file), host, raw, self.clock())
            answer = self.http.post(f"{self.config.host}/till/probe", content=raw, headers=headers)
            said = answer.json() if answer.status_code == 200 else {}
            said = said if isinstance(said, dict) else {}
            self._marks_answered(marks, said.get("second_host_alerts"))
            # Each login's own result in the answer (a node of this release never refuses a signed call for it, so
            # its `stopped` always comes; an unsigned call is told neither that nor the backlog): taken, known or
            # refused, it is told; later, or no answer, it waits.
            self._logins_answered(logins, said.get("second_host_logins") if answer.status_code == 200 else None)
            own = said.get("suspended_parties")
            self.suspended = {str(p) for p in own if isinstance(p, str)} if isinstance(own, list) else set()
            owed = said.get("undelivered")
            return (owed if type(owed) is int else None), said.get("stopped") is True
        except Exception:  # noqa: BLE001 - not asked this minute: nothing is said of it
            self.suspended = set()  # (not known: no minute is counted apart)
            return None, False

    def _for_customers(self) -> list[list[Any]]:
        """The probe's own rules that the customers hear of through the node (FOR_CUSTOMERS: evidence or backups may
        be affected, or the probe saw the node down), those that hold now, each with the moment it started: the
        node signals each start once, so it is sent at every call while it holds."""
        if self.alerts is None:
            return []
        held = []
        with contextlib.suppress(Exception):  # the probe's own store that fails: nothing passed on this minute
            for key, row in self.alerts.store.items("alert"):
                rule = key.rpartition("|")[0]
                since = row.get("since") if isinstance(row, dict) else None
                if rule in FOR_CUSTOMERS and row.get("holds") and isinstance(since, int | float):
                    held.append([rule, int(since)])
        return held[: len(FOR_CUSTOMERS)]

    def _marks_answered(self, marks: dict[str, tuple[str, int]], results: Any) -> None:
        """What the node said of each host mark passed on (its answer's `second_host_alerts`: [rule, start, result]
        for each item sent). A value is remembered as told (HOST_MARKS_TOLD) only where the node took it (`taken`,
        or `known`: taken at an earlier call). One the node will never take (`too_old`: its moment more than seven
        days before the node's clock) is remembered too, with its reason (under `refused`), and raises the probe's
        own host_mark_refused once, for the operator: its line did not reach the customers through the node. Any
        other result (`ahead` of the node's clock, `later`: past the node's hourly bound), or no answer, keeps it,
        and it is sent again at the next call. Ends host_mark_refused at a call that refused nothing."""
        answered: dict[tuple[str, int], str] = {}
        if isinstance(results, list):
            for item in results:
                if isinstance(item, list) and len(item) == 3 and all(isinstance(part, str) for part in item[::2]):
                    if type(item[1]) is int:
                        answered[(item[0], item[1])] = item[2]
        told: dict[str, str] = {}
        refused: dict[str, Any] = {}
        for rule, (value, moment) in marks.items():
            result = answered.get((rule, moment))
            if result in ("taken", "known"):
                told[rule] = value
            elif result == "too_old":
                told[rule] = value
                refused[rule] = {"value": value, "moment": moment, "reason": "too_old: more than seven days old"}
        if told:
            try:
                held = json.loads((self.config.folder / HOST_MARKS_TOLD).read_text())
            except (OSError, ValueError):
                held = {}
            held = held if isinstance(held, dict) else {}
            kept: dict[str, Any] = self._marks_told() | told
            earlier = held.get("refused")
            kept["refused"] = (dict(earlier) if isinstance(earlier, dict) else {}) | refused
            _secret(self.config.folder / HOST_MARKS_TOLD, json.dumps(kept).encode())
        self._say("host_mark_refused", None, bool(refused))

    def _marks_told(self) -> dict[str, str]:
        try:
            held = json.loads((self.config.folder / HOST_MARKS_TOLD).read_text())
        except (OSError, ValueError):
            return {}
        return {rule: value for rule, value in held.items() if isinstance(value, str)} if isinstance(held, dict) else {}

    def _host_marks(self) -> dict[str, tuple[str, int]]:
        """The second host's marks (PROBE_MARKS_DIR) whose value was not told to the node yet: rule -> (value,
        moment). Each read like the login mark (read_mark: a regular file of at most 100 bytes, one line)."""
        if self.config.marks_dir is None:
            return {}
        told, found = self._marks_told(), {}
        for rule in HOST_MARKS:
            path = self.config.marks_dir / rule
            value = read_mark(path, self.clock(), float("inf"))
            moment = mark_moment(path)
            if value is not None and moment is not None and told.get(rule) != value:
                found[rule] = (value, int(moment))
        return found

    def _logins(self) -> list[str]:
        """Every login on this host the node has not been told of, oldest first, as mark lines (`<32 hex> <UTC
        seconds>`): from the spool of the login hook (Config.logins_dir, one file a login) and from
        the single login mark. Each value read is kept at once in the probe's own folder (LOGINS_PENDING) until the
        node took it, so a value the single mark held is never lost when the next login writes over it, and none is
        ever replaced by a newer one."""
        told = self._logins_told()
        pending = self._logins_pending()
        held = {line.split(" ")[0] for line in pending} | set(told)
        found: list[str] = []
        sources: list[Path] = []
        spool = self.config.logins_dir
        if spool is not None and spool.is_dir():
            with contextlib.suppress(OSError):
                # The oldest LOGINS_READ not told yet: a file whose name's value (`<UTC seconds>-<32 hex>`) is told
                # or pending is passed over by its name alone, so newer logins never starve behind old ones.
                names = sorted(
                    path for path in spool.iterdir()
                    if not path.name.startswith(".") and path.name.partition("-")[2] not in held
                )  # fmt: skip
                sources += names[:LOGINS_READ]
        if self.config.login_mark is not None:
            sources.append(self.config.login_mark)
        with contextlib.suppress(OSError):  # (the value an earlier release remembered as told)
            held.add((self.config.folder / LOGIN_TOLD).read_text().strip())
        for path in sources:
            value = read_mark(path, self.clock(), float("inf"))
            moment = mark_moment(path)
            fresh = moment is not None and moment > self.clock() - LOGINS_TOLD_KEPT  # (older: told long since)
            if value is not None and moment is not None and fresh and value not in held:
                found.append(f"{value} {int(moment)}")
                held.add(value)
        if found:
            pending += found
            _secret(self.config.folder / LOGINS_PENDING, json.dumps(pending).encode())
        return sorted(pending, key=lambda line: (int(line.split(" ")[1]), line))

    def _logins_pending(self) -> list[str]:
        try:
            held = json.loads((self.config.folder / LOGINS_PENDING).read_text())
        except (OSError, ValueError):
            return []
        return (
            [line for line in held if isinstance(line, str) and len(line.split(" ")) == 2]
            if isinstance(held, list)
            else []
        )

    def _logins_told(self) -> dict[str, int]:
        try:
            held = json.loads((self.config.folder / LOGINS_TOLD).read_text())
        except (OSError, ValueError):
            return {}
        return (
            {value: moment for value, moment in held.items() if type(moment) is int} if isinstance(held, dict) else {}
        )

    def _logins_answered(self, sent: list[str], results: Any) -> None:
        """What the node said of each login sent: taken, known or refused, it is told (LOGINS_TOLD, kept
        LOGINS_TOLD_KEPT) and leaves the pending list; refused (older than a day: the node out of reach that long)
        is also said by the probe's own rule second_host_login_refused; later, or no answer, it stays, and goes
        again at the next call, before any newer one."""
        answered = {}
        if isinstance(results, list):
            answered = {item[0]: item[1] for item in results if isinstance(item, list) and len(item) == 2}
        done = {line for line in sent if answered.get(line) in ("taken", "known", "refused")}
        refused = any(answered.get(line) == "refused" for line in sent)
        if done:
            now = int(self.clock())
            told = {value: moment for value, moment in self._logins_told().items() if moment > now - LOGINS_TOLD_KEPT}
            told |= {line.split(" ")[0]: int(line.split(" ")[1]) for line in done}
            _secret(self.config.folder / LOGINS_TOLD, json.dumps(told).encode())
            pending = [line for line in self._logins_pending() if line not in done]
            _secret(self.config.folder / LOGINS_PENDING, json.dumps(pending).encode())
        if sent or not self._logins_pending():
            self._say("second_host_login_refused", None, refused)

    def _login(self) -> str | None:
        """The line of the second host's login mark, where it reads (read_mark: a regular file of at most 100 bytes,
        one line) and its value was not told to the node yet; None otherwise."""
        path = self.config.login_mark
        value = read_mark(path, self.clock(), float("inf"))
        moment = mark_moment(path)
        if value is None or moment is None:
            return None
        with contextlib.suppress(OSError):
            if (self.config.folder / LOGIN_TOLD).read_text().strip() == value:
                return None
        return f"{value} {int(moment)}"

    def _own_list(self, now: float) -> bool:
        """Sign the list when it is due, and see that the host that serves it gives this very list."""
        try:
            if now - self.signed >= SIGN_EVERY:
                sign(self.config, now)
                self.signed = now
            mine = (self.config.folder / "public" / "status.jwt").read_text().strip()
            served = self.http.get(self.config.status_url)
            return bool(served.status_code == 200 and served.text.strip() == mine)
        except Exception:  # noqa: BLE001
            return False

    def _node(self) -> tuple[bool, float | None, int | None]:
        """The node itself: whether it answers, how far its clock is from the probe's (by the HTTP date of its
        answer, against the middle of the request), and how many of its own alerts have not reached every channel,
        where its readiness answer still says so (None where it does not: a node tells that to its operator only,
        on its loopback port, and the probe cannot judge it)."""
        try:
            asked = self.clock()
            answer = self.http.get(f"{self.config.api}/readyz")
            middle = (asked + self.clock()) / 2
        except Exception:  # noqa: BLE001
            return False, None, 0
        if answer.status_code in (502, 504):
            return False, None, 0
        apart = None
        with contextlib.suppress(Exception):
            # The header has whole seconds: half a second either way is not a difference.
            apart = max(abs(parsedate_to_datetime(answer.headers["date"]).timestamp() + 0.5 - middle) - 0.5, 0.0)
        owed = None
        with contextlib.suppress(Exception):
            said = answer.json().get("undelivered")
            owed = None if said is None else int(said)
        return True, apart, owed

    def round(self) -> dict[str, Any]:
        """One minute's round. Returns what was found, and writes one line for each live party and each minute
        the round covered."""
        config, now, woke = self.config, self.clock(), self.awake()
        self.judged = set()
        later: list[Callable[[], None]] = []  # what is said only once the round is known to have been a whole one
        if self.began < 0:
            self.began = now
        listed = self._own_list(now)
        # A probe that slept (the second host was off) starts again as a probe that has just started, and one
        # failure before the sleep and one after are not two in a row.
        if self.last >= 0 and now - self.last > STALE:
            self.warm, self.began = False, now
            self.failing.clear()
        # Its own list was not served and now is: the node needs a while to take it, and until the probe party is
        # ready again (or seven minutes pass) the two checks measure nothing. Only they wait: what the probe says
        # of the node and of each party's readiness does not depend on the probe's list.
        if self.last >= 0 and listed and not self.listed:
            self.settled, self.unsettled = False, now  # (each time it returns: the node starts again each time)
        self.listed = listed
        reached, apart, owed = self._node()
        # Said as soon as this round is known to have been a whole one (below): a request that failed only because
        # this host slept in the middle of it is not a node that cannot be reached.
        later.append(partial(self._say, "node_unreachable", None, not reached))
        probe_ready = self._ready(config.host)[0] is True if not (self.warm and self.settled) else True
        if not self.warm and (probe_ready or now - self.began >= WARM_UP):
            self.warm = True
        if not self.settled and (probe_ready or now - self.unsettled >= WARM_UP):
            self.settled = True
        broken = False
        try:
            (config.folder / TOKEN_FILE).read_text()  # (a till token that is missing is the probe's own fault too)
            holder = _load_key(config.folder / "holder.key")
            roots = x509.load_pem_x509_certificates(config.root.read_bytes()) if config.root else []
            cards = {name: (config.folder / f"card-{name}.txt").read_text().strip() for name in ("valid", "revoked")}
            more: dict[str, Any] = {"roots": roots, "sleep": self.sleep, "now": now}
            accept = check(config, self.http, cards["valid"], holder, ("accepted", None), **more)
            # The probe's till alone is told the real code (it is no person's screen): its revoked card must be refused
            # as revoked, so that the status list is proved to work; anything else is a wrong answer.
            refuse = check(config, self.http, cards["revoked"], holder, ("refused", "revoked"), **more)
            refusals = [refuse]
            if (config.folder / MDOC_TOKEN_FILE).exists():
                # The same two checks with the probe's mdocs, at its mdoc till: each of the two holds for both.
                own = {**more, "token_file": MDOC_TOKEN_FILE}
                valid, revoked = (
                    (config.folder / f"card-mdoc-{n}.txt").read_text().strip() for n in ("valid", "revoked")
                )
                accept = both(accept, check(config, self.http, valid, holder, ("accepted", None), **own))
                refusals.append(check(config, self.http, revoked, holder, ("refused", "revoked"), **own))
                refuse = both(refuse, refusals[-1])
            self._say("probe_broken", None, False)
        except (OSError, ValueError, ProbeError) as exc:
            # The probe's own files do not read: said by a rule of its own, and the round goes on.
            self._say("probe_broken", None, True)
            broken = True
            accept = refuse = Check(False, f"the probe's own files do not read ({type(exc).__name__})", False)
            refusals = [refuse]
        # What the node tells its own probe, and the probe alone: its alert backlog, and whether it stopped by itself
        # (guard.py); and what the probe tells the node: that its revoked card was accepted, a wrong yes.
        wrong_yes = any(said.got is not None and said.got[0] == "accepted" for said in refusals)
        inside, stopped = self._inside(wrong_yes)
        owed = inside if inside is not None else owed
        # A minute is measured only when what the checks found is the node's doing and not the probe's own.
        measured = self.warm and listed and self.settled and not broken
        # A probe that is past its start and still measures nothing for a quarter of an hour is no probe: said by a
        # rule of its own, whatever the reason (its list flapping, its own files, the probe party never ready).
        self.unmeasured = None if measured or not self.warm else (self.unmeasured if self.unmeasured else now)
        self._say("probe_not_measuring", None, self.unmeasured is not None and now - self.unmeasured > NOT_MEASURING)
        if self.warm:  # (not judged while starting: a rule that holds is not stopped only to be started again)
            self._say("probe_list_not_served", None, not listed)
        if measured and not stopped:
            # A node that stopped by itself refuses every code: that is the service unavailable, as it was meant to
            # be, and the probe's checks are not said to have failed.
            later.append(lambda: self._twice("probe_accept_failed", None, not accept.ok))
            later.append(lambda: self._twice("probe_refuse_failed", None, not refuse.ok))
        if self.warm and reached:
            if apart is not None:
                later.append(lambda: self._say("clock_differs", None, apart > CLOCK_APART))
            if owed is not None:
                later.append(partial(self._say, "node_alerts_undelivered", None, owed > 0))
        found: dict[str, Any] = {
            "minute": _minute(now),
            "reached": reached,
            "accept": accept.ok,
            "refuse": refuse.ok,
            "why": "; ".join(why for why in (accept.why, refuse.why) if why),
            "measured": measured,
            "stopped": stopped,
            "parties": {},
        }
        entries = []
        for party in config.parties:
            ready = self._ready(f"https://{party['host']}")[0]
            state = "not_measured" if not measured else "unavailable"
            if measured and accept.ok and refuse.ok and ready:
                state = "available"
            elif measured and accept.ok and refuse.ok and not stopped and party["id"] in self.suspended:
                # The party suspended itself (its own switch), and the service works: its minute is counted apart,
                # never against the service. A stop of the service (the operator's or its own) is unavailable.
                state = "suspended"
            found["parties"][party["id"]] = state
            if self.warm:
                later.append(partial(self._twice, "party_not_ready", str(party["id"]), ready is not True))
            entries.append({"party": party["id"], "state": state, "ready": bool(ready)})
        self._dates(now)
        self._backups(now)
        # Was this host running for the whole of the round? If the clock moved further than the time it was awake
        # (it slept, or its clock was stepped), the round saw nothing of what lies in between and its requests may
        # have failed for that alone: nothing of it is counted or said, and the probe starts as one just started.
        ended = self.clock()
        whole = abs((ended - now) - (self.awake() - woke)) <= GAP
        if whole:
            for say in later:
                say()
        else:
            self.warm, self.began = False, ended
            self.failing.clear()
            found["measured"] = False
            found["parties"] = dict.fromkeys(found["parties"], "not_measured")
            entries = [entry | {"state": "not_measured"} for entry in entries]
        # A round that ran into the next minutes (a node that hangs answers nothing for many seconds) is the
        # finding for those minutes too: no minute of an outage goes unwritten because the probe was waiting.
        minutes = [_minute(now)]
        after = now
        while whole and (after := after + 60) <= ended:
            minutes.append(_minute(after))
        # A later minute repeats a bad finding, never a good one: that the service was available was seen in the
        # first minute only, and what nobody probed is not written as available.
        lines = [
            json.dumps(
                {"minute": minute}
                | entry
                | ({"state": "not_measured"} if index and entry["state"] in ("available", "suspended") else {})
                | {"accept": accept.ok, "refuse": refuse.ok}
            )
            for index, minute in enumerate(dict.fromkeys(minutes))
            for entry in entries
        ]
        try:
            if lines:
                with (config.folder / "minutes.log").open("a", encoding="utf-8") as out:
                    out.write("\n".join(lines) + "\n")
            self._say("probe_cannot_write", None, False)
        except OSError:
            self._say("probe_cannot_write", None, True)  # a full disk: said, and the alerts still go out
            self._shout("the probe cannot write its minutes (a full disk?)")
        try:
            self._gone()
            if self.alerts is not None:
                self.alerts.run(now)
        except Exception as exc:  # noqa: BLE001 - the probe's own store: the round is over, and is still returned
            self._shout(f"the probe cannot send from its store ({type(exc).__name__})")
        self.last = self.clock()  # the pause between rounds is what tells a sleep between them
        return found

    def _dates(self, now: float) -> None:
        """The TLS certificate each public name presents: an alert at ten and at three days before it ends. The
        proxy renews them by itself long before, so either alert means that renewal has failed."""
        hosts = [urlsplit(self.config.api).hostname or ""] + [str(party["host"]) for party in self.config.parties]
        for host in dict.fromkeys(hosts + [urlsplit(self.config.host).hostname or ""]):
            try:
                ends = self.tls(host)
            except Exception:  # noqa: BLE001 - not known this minute: the rule is left as it was
                continue
            for days in TLS_DAYS:
                self._say(f"expires_in_{days}_days:tls_certificate:{host}", None, days_left(ends, now) <= days)

    def _backups(self, now: float) -> None:
        """Where the node's backups arrive on this very host: told when the newest is more than 26 hours old, which
        is a daily backup that did not come."""
        if self.config.received is None:
            return
        try:
            newest = max(path.stat().st_mtime for path in (self.config.received / "backups").glob("backup-*.tar.gz"))
        except (OSError, ValueError):
            newest = 0.0
        self._say("backup_missing", None, now - newest > BACKUP_EVERY)
        # The copy of the operator log: the node's timer sends its new lines every minute, or the one word that it
        # ran and had none. Ten minutes of neither is a copy that has stopped, and lines that exist on the node
        # alone. (After this host slept, the mark is as old as the sleep: the next minute's run makes it new.)
        try:
            seen = (self.config.received / "log.seen").stat().st_mtime
        except OSError:
            seen = 0.0
        self._twice("log_copy_missing", None, now - seen > LOG_COPY_EVERY)

    def _gone(self) -> None:
        """A rule about a party or a host that is no longer in probe.json stops: nobody would judge it again."""
        if self.alerts is None:
            return
        parties = {str(party["id"]) for party in self.config.parties}
        hosts = {str(party["host"]) for party in self.config.parties}
        hosts |= {urlsplit(self.config.api).hostname or "", urlsplit(self.config.host).hostname or ""}
        for held in self.alerts.held() - self.judged:
            rule, _, party = held.rpartition("|")
            if rule in ("backup_missing", "log_copy_missing") and self.config.received is None:
                self.alerts.hold(rule, None, False, self.clock())  # nothing is received on this host any more
                continue
            if rule == "party_not_ready" and party not in parties:
                self.alerts.hold(rule, party, False, self.clock())
            elif ":tls_certificate:" in rule and rule.rsplit(":", 1)[1] not in hosts:
                self.alerts.hold(rule, None, False, self.clock())


def _minute(moment: float) -> str:
    return dt.datetime.fromtimestamp(moment, dt.UTC).strftime("%Y-%m-%dT%H:%MZ")


def alerts_of(config: Config) -> Alerts | None:
    """The probe's own alerts, by the same two channels as the node, kept in a store of its own."""
    if config.alerts is None:
        return None
    channels = load_channels(config.alerts)
    hooks = Fetcher({urlsplit(channel.url).hostname or "" for channel in channels})

    def send(channel: Channel, body: bytes) -> bool:
        headers = {"Authorization": f"Bearer {channel.bearer}"} if channel.bearer else {}
        try:
            hooks.deliver(channel.url, body, content_type=channel.content_type, headers=headers, budget=5.0)
        except FetchError:
            return False
        return True

    return Alerts(SqliteStore(config.folder / "probe.db", lambda: time.time()), channels, send, "probe")


def alert_test(alerts: Alerts, now: float | None = None) -> list[tuple[str, bool]]:
    """One line straight to each of the probe's channels, asked by the operator: each channel's host, and whether
    it took the line. Nothing is kept or queued: a channel that did not take it is mended and asked again."""
    stamp = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    took = []
    for channel in alerts.channels:
        try:
            sent = bool(alerts._send(channel, channel.render(f"probe: test_alert at {stamp}")))  # noqa: SLF001
        except Exception:  # noqa: BLE001 - a channel that fails is a channel that did not take it
            sent = False
        took.append((urlsplit(channel.url).hostname or "?", sent))
    return took


def main(argv: list[str] | None = None) -> int:
    # Whatever the caller's umask (a login shell's 002, root's 022): what the probe makes in its folder (its store,
    # its minutes, every key) is its own alone; the few files others may read are written 644 on purpose (_public).
    # host-check refuses a file of the folder open to others (the third trial: probe.db, minutes.log at 644).
    before = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(before)


def _main(argv: list[str] | None = None) -> int:
    import httpx

    args = list(sys.argv[1:] if argv is None else argv)
    folder = Path(os.environ.get("PROBE_DIR", "."))
    try:
        config = Config.read(folder)
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False) as http:
            match args:
                case ["init"]:
                    entry = init(config)
                    print(
                        "Give the node probe-root.pem and probe-sample.txt, and this issuer entry for the party probe:"
                    )
                    print(json.dumps(entry, indent=1))
                    print("and, for its mdocs, probe-mdoc-sample.txt and this entry (query probe-mdoc, its own till):")
                    print(json.dumps(mdoc_entry(config), indent=1))
                    print(f"Serve {folder / 'public' / 'status.jwt'} at {config.status_url}")
                case ["init-list-signer"]:
                    print("The probe's list is now signed by a certificate of its own. The probe's issuer entry:")
                    print(json.dumps(init_list_signer(config), indent=1))
                    print(f"Sign the list again ({folder / 'public' / 'status.jwt'}) and apply the party file")
                    sign(config)
                case ["init-statement-key"]:
                    public = init_statement_key(config)
                    print(f"The probe's statement key is made ({folder / STATEMENT_KEY}, 0600). Put its public half on")
                    print("the node, in the file VERIFIER_PROBE_STATEMENT_KEY names, and restart the verifier:")
                    print(public.decode().strip())
                case ["init-mdoc"]:
                    print("Give the node probe-mdoc-sample.txt, and this issuer entry for the party probe:")
                    print(json.dumps(init_mdoc(config), indent=1))
                    print(f"Sign the list again ({folder / 'public' / 'status.jwt'}): card 3 is the revoked mdoc")
                    sign(config)
                case ["sign"]:
                    print(sign(config))
                case ["enrol", link]:
                    print(f"confirm on the node with these six digits: {enrol(config, http, link)}")
                case ["enrol-mdoc", link]:
                    digits = enrol(config, http, link, MDOC_TOKEN_FILE)
                    print(f"confirm on the node with these six digits: {digits}")
                case ["once"]:
                    print(json.dumps(Probe(config, http, alerts_of(config)).round(), indent=1))
                case ["run"]:
                    if config.alerts is None:
                        raise ProbeError("probe.json: alerts must name the channels file (a probe must tell someone)")
                    probe = Probe(config, http, alerts_of(config))
                    while True:
                        started = time.monotonic()  # (not the wall clock: one set back must not stretch the pause)
                        try:
                            print(json.dumps(probe.round()), flush=True)
                        except Exception as exc:  # noqa: BLE001 - a round that fails is said, and the next one is run
                            print(f"probe: a round failed ({type(exc).__name__}: {exc})", file=sys.stderr, flush=True)
                            probe._shout(f"a round failed ({type(exc).__name__})")  # noqa: SLF001
                        time.sleep(min(max(60 - (time.monotonic() - started), 1), 60))
                case ["report", month]:
                    print("\n".join(report(config, month)))
                case ["alert-test"]:
                    own = alerts_of(config)
                    if own is None or not own.channels:
                        raise ProbeError("probe.json names no channels file, or the file names no channel")
                    took = alert_test(own)
                    for host, sent in took:
                        print(f"{host}: {'took the line test_alert' if sent else 'did NOT take the line'}")
                    if not all(sent for _, sent in took):
                        raise ProbeError("a channel did not take the test line")
                case _:
                    raise ProbeError(
                        "the commands are: init, init-list-signer, init-statement-key, init-mdoc, sign, enrol LINK, "
                        "enrol-mdoc LINK, "
                        "once, run, report YYYY-MM, alert-test"
                    )
    except (ProbeError, ConfigError, OSError) as exc:
        print(f"probe: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
