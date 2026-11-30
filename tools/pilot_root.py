"""The pilot root: the certificate authority under which each party's request-signing certificate is issued.

Its key is never on the node. This script is run on a machine that is kept offline, with the copy of the node key:

    python tools/pilot_root.py make <folder>
        makes the root once: its key (in a file under a passphrase) and its certificate, valid five years

    python tools/pilot_root.py sign <folder> <request.pem> <chain.pem> [--not-after-utc <instant>] [--days N]
        issues a party's certificate from the request `python -m cunho_verifier cert request <party>` printed on
        the node, and writes the chain to load there with `cert load`. It is valid 90 days at most (--days 1 to 90),
        and never past --not-after-utc YYYY-MM-DDTHH:MM:SSZ: the instant the party's rp.until ends in its own time
        zone, which cert request prints in the command to run here. By hand, --not-after YYYY-MM-DD names a day
        that ends in Lisbon

Only the certificate request and the chain travel between the node and this machine, never a party's private key.
A party's certificate has FOAAP's legal name as its organisation, the party's name as its common name (as the
request gives it), the party's host as its one DNS name, a key usage of digital signatures only, is not a CA, names
the root's key as its authority, is valid 90 days (and never past the party's last day, rp.until), and is signed by
the root directly. The script shows what it is about to certify and asks before it signs.
"""

from __future__ import annotations

import datetime as dt
import getpass
import re
import sys
from collections.abc import Callable
from pathlib import Path
from zoneinfo import ZoneInfo

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ORGANISATION = "FOAAP Lda"
HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")  # labels and dots only
ROOT_NAME = "FOAAP Pilot Root"
ROOT_DAYS = 5 * 365
PARTY_DAYS = 90  # the days a party's certificate is valid unless --days says fewer
PARTY_DAYS_MOST = 90  # and never more: the contract promises a party's request certificate lasts at most 90 days
TIME_ZONE = "Europe/Lisbon"  # where --not-after's day ends, as the project's other dates do


class RootError(Exception):
    """Nothing was written, with why."""


def make(folder: Path, passphrase: str, now: dt.datetime | None = None) -> x509.Certificate:
    """The root's key and certificate, made once: refused where either file is already there."""
    key_file, cert_file = folder / "pilot-root.key", folder / "pilot-root.pem"
    if key_file.exists() or cert_file.exists():
        raise RootError("this folder already holds a pilot root: it is made once")
    if len(passphrase) < 20:
        # The key file is protected by this passphrase alone, should the folder ever be copied.
        raise RootError("the passphrase of the root's key must be at least 20 characters: several words")
    now = now or dt.datetime.now(dt.UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
        x509.NameAttribute(NameOID.COMMON_NAME, ROOT_NAME),
    ])  # fmt: skip
    root = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=ROOT_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    folder.mkdir(parents=True, exist_ok=True)
    sealed = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode()),
    )
    key_file.touch(mode=0o600, exist_ok=False)
    key_file.write_bytes(sealed)
    cert_file.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    return root


def sign(
    folder: Path,
    request_pem: bytes,
    passphrase: str,
    confirm: Callable[[str], bool],
    now: dt.datetime | None = None,
    days: int = PARTY_DAYS,
    not_after: dt.date | dt.datetime | None = None,
) -> bytes:
    """The party's certificate for a request from the node, as PEM, valid days (PARTY_DAYS unless said) and never
    past not_after: the exact instant the party's rp.until ends (a datetime: what `cert request` prints, computed in
    the party's own time zone), or, given by hand, a day, which ends in Lisbon; refused when that is less than a day
    away. RootError when the request is not one the node makes, the passphrase is wrong, the dates do not hold, or
    the operator does not confirm what is shown."""
    if not 1 <= days <= PARTY_DAYS_MOST:
        raise RootError(
            f"a party's certificate is valid 1 to {PARTY_DAYS_MOST} days (the contract's most): ask for fewer"
        )
    try:
        roots = x509.load_pem_x509_certificates((folder / "pilot-root.pem").read_bytes())
        if len(roots) != 1:
            raise RootError("this folder's pilot root is not one this script made")
        root = roots[0]
        key = serialization.load_pem_private_key((folder / "pilot-root.key").read_bytes(), passphrase.encode())
    except OSError as exc:
        raise RootError("this folder holds no pilot root: make it first") from exc
    except (ValueError, TypeError) as exc:
        raise RootError("the root's key does not open with this passphrase") from exc
    root_key = root.public_key()
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(root_key, ec.EllipticCurvePublicKey):
        raise RootError("the root's key and its certificate in this folder do not belong together")
    if key.public_key().public_numbers() != root_key.public_numbers():
        raise RootError("the root's key and its certificate in this folder do not belong together")
    try:
        request = x509.load_pem_x509_csr(request_pem)
        names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise RootError("this is not a certificate request from the node") from exc
    hosts = names.get_values_for_type(x509.DNSName)
    common = [str(a.value) for a in request.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    public = request.public_key()
    whole = request.is_signature_valid and len(hosts) == len(list(names)) == 1 and len(common) == 1
    if not whole or not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise RootError("this is not a certificate request from the node: one name, one host, a P-256 key")
    name, host = common[0], hosts[0]
    plain = name.strip() and name.isprintable() and "," not in name and 1 <= len(name) <= 64
    named = HOST.fullmatch(host) is not None and len(host) <= 253
    if not plain or not named:
        raise RootError("the request's name or host is not one a party may have")
    now = now or dt.datetime.now(dt.UTC)
    if now < root.not_valid_before_utc:
        raise RootError("by this machine's clock the root does not exist yet: set the clock")
    until = now + dt.timedelta(days=days)
    if not_after is not None:
        if isinstance(not_after, dt.datetime):  # the exact instant, as the node computed it
            last = not_after.astimezone(dt.UTC)
        else:  # a day given by hand: to its end in Lisbon, as the project's other dates end
            last = dt.datetime.combine(not_after + dt.timedelta(days=1), dt.time(), ZoneInfo(TIME_ZONE))
        if last - now < dt.timedelta(days=1):
            raise RootError(
                f"the party's last day ({not_after}) ends in less than a day: no certificate is issued for it; renew "
                "the party's rp.until first, or let it end"
            )
        until = min(until, last.astimezone(dt.UTC))
    if until > root.not_valid_after_utc:
        raise RootError("the root ends before a certificate issued today would: make the next root first")
    # The name as ASCII shows letters that only look like others; the dates show a clock that is wrong.
    mark = hashes.Hash(hashes.SHA256())
    mark.update(public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    what = f"certify the key of this request for the party {ascii(name)} on the host {ascii(host)}"
    if not confirm(f"{what}, from {now:%Y-%m-%d} until {until:%Y-%m-%d}, key {mark.finalize().hex()[:16]}"):
        raise RootError("not confirmed")
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
        x509.NameAttribute(NameOID.COMMON_NAME, name),
    ])  # fmt: skip
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root.subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    leaf.verify_directly_issued_by(root)
    return leaf.public_bytes(serialization.Encoding.PEM)  # the chain: the leaf alone, never the root


def _options(options: list[str]) -> tuple[int, dt.date | dt.datetime | None]:
    """--days N, and one of --not-after-utc YYYY-MM-DDTHH:MM:SSZ (what `cert request` prints) or --not-after
    YYYY-MM-DD (by hand: the day ends in Lisbon); each at most once."""
    days, rest, seen = PARTY_DAYS, list(options), set()
    not_after: dt.date | dt.datetime | None = None
    usage = "sign takes, after its three files, --days N, and --not-after-utc <instant> or --not-after YYYY-MM-DD"
    while rest:
        name = rest[0]
        if name in seen or len(rest) < 2 or (name.startswith("--not-after") and not_after is not None):
            raise RootError(usage)
        seen.add(name)
        match rest[:2]:
            case ["--days", value] if re.fullmatch(r"[0-9]{1,4}", value):  # (ASCII digits only: "²" is no number)
                days = int(value)
            case ["--not-after", value] if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                try:
                    not_after = dt.date.fromisoformat(value)
                except ValueError as exc:
                    raise RootError(f"--not-after {value} is not a date") from exc
            case ["--not-after-utc", value] if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
                try:
                    not_after = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
                except ValueError as exc:
                    raise RootError(f"--not-after-utc {value} is not a moment") from exc
            case _:
                raise RootError(usage)
        rest = rest[2:]
    return days, not_after


def main(argv: list[str]) -> int:
    try:
        match argv:
            case ["make", folder]:
                first, second = getpass.getpass("A passphrase for the root's key: "), getpass.getpass("Again: ")
                if first != second:
                    raise RootError("the two passphrases differ")
                root = make(Path(folder), first)
                print(f"made {ROOT_NAME}, valid until {root.not_valid_after_utc:%Y-%m-%d}; keep this folder offline")
            case ["sign", folder, request, chain, *options]:
                days, not_after = _options(options)
                if Path(chain).exists():
                    raise RootError(f"{chain} is already there")
                asked = lambda what: input(f"{what}? Type yes to sign: ").strip() == "yes"  # noqa: E731
                passphrase = getpass.getpass("The root's passphrase: ")
                made = sign(Path(folder), Path(request).read_bytes(), passphrase, asked, None, days, not_after)
                Path(chain).write_bytes(made)
                print(f"wrote {chain}: load it on the node with cert load")
            case _:
                raise RootError((__doc__ or "").split("\n\n")[1])
    except (RootError, OSError) as exc:
        print(f"nothing was written: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
