"""The revocation of the certificates issuers sign with: a credential's signing certificate and every certificate
between it and the issuer entry's root, and the same for the certificate a status list is signed with (RFC 5280
§6.3, CRLs only).

A certificate that names a CRL distribution point is judged by that CRL: a CRL its own issuer signed, in force now,
whose scope covers it. A certificate it lists, for whatever reason (a certificateHold too), is revoked: a
presentation signed under it is a hint, as from an issuer not listed, and a status list it signed is not believed.
A certificate that names no distribution point is accepted as before: its revocation is not known here, and taking
its issuer's entry out is the only way to stop it. OCSP is not asked, and a certificate that names only an OCSP
responder is a certificate that names no distribution point.

What a CRL may carry (read_crl, a reader of this module's own: the engine's stricter one stays where the engine uses
it). Extensions it does not know that are not critical are ignored, as RFC 5280 §5.2 says (a Microsoft CA's version
and next publication, an authority information access); one it does not know that is critical refuses the CRL. A
delta CRL is refused, and so is an entry for another issuer's certificate (an indirect CRL). An issuing distribution
point is understood: it must name the URL the CRL was fetched from, or none, cover every reason, and not be an
indirect CRL nor one of attribute certificates; a CRL only of end-entity certificates says nothing of a CA, and one
only of CAs nothing of an end entity (that certificate's revocation is then not known: try_again). A CRL that is
refused for its form holds `revocation_list_unusable:<digest>`, which is not a host that is down.

No CRL is fetched while a response is checked. A distribution point is learned when a chain that is a valid path to
an entry's roots names it (a CA under those roots wrote it into a certificate it signed, so no credential can name
one of its own), kept in the store with the certificate that issues its CRL, and fetched by a refresher that runs
beside the requests, like the status lists (status.py): through the fetcher that connects to public addresses only,
follows no redirect and reads no more than MAX_CRL bytes, within two seconds. A credential whose chain names a
point no CRL is held of yet is try_again (pending: the operator is not alerted for it), never accepted, and the
refresher fetches that CRL within a second or two: the holder's next scan is judged. Each point is fetched again at
the CRL's nextUpdate or after REFRESH_MOST, whichever comes first, and never more often than every REFRESH_LEAST; a
refresh that fails is tried again after 6, 12 and 24 seconds and then every 30.

A point is the URL with the issuer of its CRL, known by its name and its public key: every certificate of one CA
key (a renewal, a re-issue) is one issuer, with one CRL held and one floor. A point takes a CRL of either scope a
certificate that names it allows (point_scope): the CA's complete CRL (no issuing distribution point), or the
partition of this very URL; one of another scope (an issuing distribution point that names no URL) is refused
(`revocation_list_scope`). Nothing pins a point to one of the two. What keeps a revocation from being taken back:
within a scope, the floor, the newest CRL of that scope seen (its CRL number, then its thisUpdate; numbers are never
compared across scopes, RFC 5280 §5.2.3): a partition's at its point, the complete CRL's at its issuer, for every
point of it (one sequence, whatever URL serves it); and across scopes, the thisUpdate, which never goes back at a
point: a CRL issued before the one held there is refused whatever its scope (an older complete CRL in the place of a
newer partition CRL), and one of the other scope issued at the same moment keeps the one held (_judge). They are
kept in rows of their own that no eviction or cache removes, for FLOOR_KEEP after the last refresh, and read and
written in one transaction with the CRL held, so that two processes never put a lower floor back; a CRL below them
is refused (`revocation_list_rolled_back`), until the operator forgets the point (`crl forget`, which wins over a
refresh under way in any process). A revocation counts wherever it is held: a complete CRL of the issuer held at
any of its points that lists a certificate makes it revoked (state).
A CRL is used at most CRL_AGE_MOST after its thisUpdate
(VERIFIER_CRL_AGE_MOST), whatever its nextUpdate says: past it the point is stale (try_again) and
`revocation_list_old` holds. That is the bound against someone on the path to a plain-http CRL host, at any time:
they can keep serving the CRL held, hiding a newer revocation, for up to that long (a refresh of the same CRL
succeeds, so MAX_AGE bounds only a host that is down); and on the first sight of a point they can serve any CRL of
either scope in force and issued within it. Whichever they served, the CA's next CRL (issued after it) is taken.

A CA that signs its CRL with a new key while certificates under the old key are still in use (a key rollover) is
not followed: the point is the URL with the old key, and a CRL the new key signed is not that issuer's
(`revocation_list_unusable`): those cards are try_again until the CA signs that CRL with the old key as well, or
the certificates are re-issued under the new one.

A CRL is used while it is in force (its thisUpdate passed, its nextUpdate not) and was fetched no longer than
MAX_AGE ago: past either, what it says of a revocation still counts, and that a certificate is not revoked counts
no longer (stale, which is try_again). A point that has not refreshed through its three retries holds the alert
`revocation_list_down:<digest>`.

Each point is looked after for the issuer entries (of a party) whose chains named it, PER_ENTRY at most for each:
the points an entry holds are kept, and a new one past its cap is not looked after (its cards are try_again, and
`revocation_points_full:<entry>` holds for its party while they come). So one party's issuer cannot fill what
another's needs; at most MAX_POINTS points are looked after in all, and a new point past that is refused the same
way. A point no chain has named for WANTED_FOR is forgotten.
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import hashlib
import math
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import CRLEntryExtensionOID, ExtensionOID

from cunho.jose import _crl_order, agreed_hash
from cunho.revocation import crl_url
from cunho.store import Store
from cunho_verifier.check import LEEWAY
from cunho_verifier.watch import say

MAX_CRL = 1024 * 1024  # bytes of a CRL as it is fetched
REFRESH_MOST = 3600  # seconds: a CRL is fetched again at its nextUpdate, or after this, whichever comes first
REFRESH_LEAST = 60  # seconds: and never more often than this
MAX_AGE = 86400  # seconds since it was fetched after which a CRL no longer says that a certificate is not revoked
RETRIES = (6, 12, 24)  # seconds after a failed refresh, and then every RETRY_EVERY until one succeeds
RETRY_EVERY = 30
WANTED_FOR = 30 * 86400  # seconds a point is looked after since a chain last named it
SEEN_EVERY = 86400  # seconds between two writes of the time a point was last named, in the store
PER_ENTRY = 16  # distribution points looked after for one issuer entry of one party
CRL_AGE_MOST = 7 * 86400  # seconds after its thisUpdate that a CRL is used at most, whatever its nextUpdate says
FLOOR_KEEP = 400 * 86400  # seconds the newest CRL seen of a point is remembered after the last refresh
MAX_POINTS = 1024  # distribution points looked after in all
LATEST = "latest"  # the floor row of a point's latest thisUpdate, of either scope (a scope is "none" or a digest)
WORKERS = 4
Point = tuple[str, str]  # the distribution point's URL, and the SHA-256 of the certificate that issues its CRL
# The CRL extensions this reader understands; any other that is critical refuses the CRL, any other that is not is
# ignored. A delta CRL indicator refuses it whatever its criticality.
UNDERSTOOD = {
    ExtensionOID.CRL_NUMBER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
    ExtensionOID.ISSUING_DISTRIBUTION_POINT,
    ExtensionOID.AUTHORITY_INFORMATION_ACCESS,
}
UNDERSTOOD_ENTRY = {CRLEntryExtensionOID.CRL_REASON, CRLEntryExtensionOID.INVALIDITY_DATE}


class Unusable(ValueError):
    """A CRL whose form this verifier does not take: the CA's doing, not its host's."""


class Troubled(ValueError):
    """A CRL refused for what it says against what was seen before at its point (what: scope, rolled_back, old)."""

    def __init__(self, what: str, said: str) -> None:
        super().__init__(said)
        self.what = what


def scope_of(crl: x509.CertificateRevocationList) -> str:
    """A CRL's scope: the digest of its issuing distribution point extension, or "none" for a complete CRL. CRL
    numbers are monotonic per scope only (RFC 5280 §5.2.3): they are never compared across two."""
    try:
        point = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return "none"
    return hashlib.sha256(point.public_bytes()).hexdigest()[:32]


def point_scope(crl: x509.CertificateRevocationList) -> bool:
    """Whether the CRL's scope is one a certificate that names this point allows: the CA's complete CRL (no issuing
    distribution point), or the partition of this very URL (its issuing distribution point names it: read_crl
    refuses one that names another). An issuing distribution point that names no URL (a CRL of the CA's
    certificates only, say) is the scope of no point: refused (`revocation_list_scope`). Which of the two scopes a
    certificate needs (end entity or CA) is covers(), at each certificate."""
    try:
        point = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return True
    return point.full_name is not None


def log(line: str, keep: bool = False) -> None:
    say(f"verifier revocation: {line}", keep)


def issuer_key(cert: x509.Certificate) -> str:
    """Who issues a point's CRL: its name and its public key, never one certificate of them. Every certificate of
    one CA's name and key (a renewal, a re-issue) is the same issuer, with one CRL held and one floor."""
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(cert.subject.public_bytes() + b"|" + spki).hexdigest()


def order(crl: x509.CertificateRevocationList) -> tuple[int, float]:
    """How new a CRL is: its CRL number (-1 without one), then its thisUpdate."""
    number, this = _crl_order(crl)
    return number, this.timestamp()


def _url_digest(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:32]


def rule_of(url: str, what: str = "down") -> str:
    """The alert rule about one distribution point: named by a short digest of its URL, never the URL."""
    return f"revocation_list_{what}:{hashlib.sha256(url.encode()).hexdigest()[:8]}"


def read_crl(data: bytes, url: str) -> list[x509.CertificateRevocationList]:
    """The CRLs at url: one DER CRL, or a PEM bundle. Unusable for one that is not a complete CRL of the
    certificates its issuer issued, or that holds what this reader cannot judge (see the module's docstring)."""
    marker = b"-----BEGIN X509 CRL-----"
    try:
        if marker in data:
            crls = [x509.load_pem_x509_crl(marker + part) for part in data.split(marker)[1:]]
        else:
            crls = [x509.load_der_x509_crl(data)]
        for crl in crls:
            for extension in crl.extensions:
                if extension.oid == ExtensionOID.DELTA_CRL_INDICATOR:
                    raise Unusable("a delta CRL")
                if extension.oid == ExtensionOID.ISSUING_DISTRIBUTION_POINT:
                    _scope(extension.value, url)
                elif extension.critical and extension.oid not in UNDERSTOOD:
                    raise Unusable("a critical extension this verifier does not know")
            for entry in crl:
                for extension in entry.extensions:
                    if extension.oid == CRLEntryExtensionOID.CERTIFICATE_ISSUER:
                        raise Unusable("an entry for another issuer's certificate (an indirect CRL)")
                    if extension.critical and extension.oid not in UNDERSTOOD_ENTRY:
                        raise Unusable("an entry with a critical extension this verifier does not know")
            if crl.next_update_utc is None:
                raise Unusable("no nextUpdate")
    except Unusable:
        raise
    except Exception as exc:  # noqa: BLE001 - whatever the library says of bytes that are not a CRL it can read
        raise Unusable("not a CRL that can be read") from exc
    return crls


def _scope(point: x509.IssuingDistributionPoint, url: str) -> None:
    """An issuing distribution point this verifier can use: for the URL fetched (or none named), every reason, the
    issuer's own certificates, and not attribute certificates."""
    if point.only_some_reasons or point.indirect_crl or point.only_contains_attribute_certs:
        raise Unusable("a CRL of some reasons only, an indirect CRL, or one of attribute certificates")
    if point.relative_name is not None:
        raise Unusable("an issuing distribution point named relative to its issuer")
    if point.full_name is not None:
        named = [name.value for name in point.full_name if isinstance(name, x509.UniformResourceIdentifier)]
        if url not in named:
            raise Unusable("a CRL for another distribution point than the one it was fetched from")


def covers(crl: x509.CertificateRevocationList, cert: x509.Certificate) -> bool:
    """Whether the CRL's scope includes cert: a CRL only of end-entity certificates says nothing of a CA, and one
    only of CAs says nothing of an end entity."""
    try:
        point = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return True
    try:
        authority = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        authority = False
    return not ((point.only_contains_user_certs and authority) or (point.only_contains_ca_certs and not authority))


def issued(
    chain: Sequence[x509.Certificate], anchors: Sequence[x509.Certificate]
) -> list[tuple[x509.Certificate, x509.Certificate]] | None:
    """Each certificate of a chain below the roots, with the certificate that issued it: the next one up, and for
    the last the root that signed it. The chain is one that was validated to anchors before; None when no root
    signed its top (it was not)."""
    path = list(chain[:-1]) if len(chain) > 1 and chain[-1] in anchors else list(chain)
    if not path:
        return None
    for anchor in anchors:
        try:
            path[-1].verify_directly_issued_by(anchor)
        except Exception:  # noqa: BLE001 - whatever the library says of two certificates that are not parent and child
            continue
        return list(zip(path, [*path[1:], anchor], strict=True))
    return None


def _signed_by(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    """Whether the CRL is the issuer's own: its name, a key usage that allows CRL signing where it has one, a hash
    cunho agrees with, and a signature that verifies under its key."""
    try:
        if crl.issuer != issuer.subject or not agreed_hash(crl.signature_hash_algorithm):
            return False
        try:
            usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
            if not usage.crl_sign:
                return False
        except x509.ExtensionNotFound:
            pass
        return bool(crl.is_signature_valid(issuer.public_key()))  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001 - a CRL or a key the library cannot process is no CRL of this issuer
        return False


def in_force(crl: x509.CertificateRevocationList, moment: dt.datetime) -> bool:
    """Whether the CRL speaks for moment: its thisUpdate has come and its nextUpdate has not passed, each with
    LEEWAY of clock difference."""
    leeway = dt.timedelta(seconds=LEEWAY)
    ends = crl.next_update_utc
    return ends is not None and crl.last_update_utc - leeway <= moment <= ends + leeway


@dataclass
class _Slot:
    url: str
    issuer: x509.Certificate
    crl: x509.CertificateRevocationList | None = None
    checked: float = 0.0  # when the CRL held was last fetched and found to be its issuer's
    owners: dict[str, float] = field(default_factory=dict)  # each `party|entry` that named it, and when it last did
    written: float = 0.0  # when the owners were last written to the store
    due: float = 0.0
    failed: int = 0
    unusable: bool = False  # the last refresh failed for the CRL's form
    trouble: str = ""  # what the last refresh was refused for, against what was seen before: scope, rolled_back, old
    busy: bool = False
    refreshed: bool = False
    epoch: int = 0  # moved by the operator's `crl forget`: a refresh begun before it keeps nothing

    @property
    def seen(self) -> float:
        return max(self.owners.values(), default=0.0)


class Revocations:
    """The distribution points looked after, the CRL held of each, and the refresher that keeps them. full is told
    the `party|entry` whose PER_ENTRY points are taken when it names another (or every one of whose new points finds
    MAX_POINTS taken)."""

    def __init__(
        self,
        store: Store,
        fetch: Callable[[str], bytes | None],
        full: Callable[[str], None] | None = None,
        age_most: float = CRL_AGE_MOST,
    ) -> None:
        self.store = store
        self.age_most = age_most
        self._fetch = fetch
        self._full = full or (lambda owner: None)
        self._slots: dict[Point, _Slot] = {}
        self._handled: set[str] = set()  # the `crl forget` marks this process has taken
        self._loaded = False
        self._lock = threading.Lock()
        self._running: list[concurrent.futures.Future[None]] = []
        self._pool = concurrent.futures.ThreadPoolExecutor(WORKERS, thread_name_prefix="crl")

    @staticmethod
    def _row(point: Point) -> str:
        return f"{point[1]}|{point[0]}"

    def _load(self, now: float) -> None:
        """The points the store kept from before, each with the CRL held of it, if that CRL still verifies."""
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
        for row, value in self.store.items("crlpoint"):
            try:
                digest, _, url = row.partition("|")
                issuer = x509.load_der_x509_certificate(base64.b64decode(value["issuer"]))
                owners = {str(owner): float(at) for owner, at in dict(value["owners"]).items()}
                if issuer_key(issuer) != digest or not all(math.isfinite(at) for at in owners.values()):
                    raise ValueError("a point that does not read")
            except Exception:  # noqa: BLE001 - a row that does not read is forgotten
                self.store.delete("crlpoint", row)
                continue
            slot = _Slot(url, issuer, owners=owners, written=max(owners.values(), default=0.0))
            held = self.store.get("crl", row)
            if isinstance(held, dict):
                try:
                    crls = [crl for crl in read_crl(base64.b64decode(held["der"]), url) if _signed_by(crl, issuer)]
                    checked = float(held["checked"])
                    if len(crls) == 1 and math.isfinite(checked) and checked <= now + LEEWAY:
                        slot.crl, slot.checked = crls[0], checked
                except Exception:  # noqa: BLE001 - a CRL kept that no longer reads is fetched again
                    pass
            with self._lock:
                self._slots.setdefault((url, digest), slot)

    def _keep(self, point: Point, slot: _Slot) -> None:
        issuer = base64.b64encode(slot.issuer.public_bytes(serialization.Encoding.DER)).decode()
        self.store.put("crlpoint", self._row(point), {"issuer": issuer, "owners": dict(slot.owners)}, WANTED_FOR)

    def _drop(self, point: Point) -> None:
        self.store.delete("crlpoint", self._row(point))
        self.store.delete("crl", self._row(point))

    def _want(self, url: str, issuer: x509.Certificate, now: float, owner: str) -> _Slot | None:
        """The point's slot, for owner: made on first sight, and written to the store. None for a point owner does
        not hold yet when it already holds PER_ENTRY (the points it holds are kept: a card of a new one is try
        again, and the party is told), or when MAX_POINTS are looked after in all."""
        self._load(now)
        point = (url, issuer_key(issuer))
        full = write = False
        with self._lock:
            slot = self._slots.get(point)
            if slot is None or owner not in slot.owners:
                mine = sum(1 for held in self._slots.values() if owner in held.owners)
                if mine >= PER_ENTRY or (slot is None and len(self._slots) >= MAX_POINTS):
                    slot, full = None, True
                elif slot is None:
                    slot = self._slots[point] = _Slot(url, issuer)
            if slot is not None:
                write = owner not in slot.owners or now - slot.written > SEEN_EVERY
                slot.owners[owner] = now
                if write:
                    slot.written = now
        if full:
            log(f"the distribution points of {owner} are at their cap: a new one is not looked after")
            self._full(owner)
        if slot is not None and write:
            self._keep(point, slot)
        return slot

    def state(
        self, chain: Sequence[x509.Certificate], anchors: Sequence[x509.Certificate], now: float, owner: str = "-"
    ) -> str:
        """What is known now of the revocation of a chain that was validated to anchors, for owner (`party|entry`):
        revoked when a CRL held lists one of its certificates; otherwise unavailable when a certificate names a
        point that cannot be read, or that has no CRL held after a refresh, or whose CRL does not cover it; pending
        when a point has not been fetched yet; stale when a CRL held is out of force or too old; and good when every
        certificate that names a point is covered by a CRL in force. Nothing is fetched here."""
        pairs = issued(chain, anchors)
        if pairs is None:
            return "unavailable"
        order = ("good", "stale", "pending", "unavailable")
        worst = "good"
        moment = dt.datetime.fromtimestamp(now, dt.UTC)
        for cert, issuer in pairs:
            try:
                cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
            except x509.ExtensionNotFound:
                continue  # it names no point: accepted as before
            except Exception:  # noqa: BLE001 - an extension that does not parse names no point we can read
                worst = "unavailable"
                continue
            url = crl_url(cert)
            slot = self._want(url, issuer, now, owner) if url is not None else None
            with self._lock:
                crl, checked = (slot.crl, slot.checked) if slot is not None else (None, 0.0)
                tried = slot is None or slot.refreshed or slot.failed > 0
                # A complete CRL of the same issuer held at another point lists it: revoked, whatever this point
                # holds (a partition's first sight served an older one, say). Only CRLs held now count, so a hold
                # the CA lifted stops counting with its next CRL.
                key = issuer_key(issuer)
                elsewhere = any(
                    point[1] == key
                    and held.crl is not None
                    and scope_of(held.crl) == "none"
                    and held.crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
                    for point, held in self._slots.items()
                )
            if elsewhere:
                return "revoked"
            if crl is None:
                here = "unavailable" if tried else "pending"
            elif crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                return "revoked"  # a revocation counts whenever it was published
            elif not covers(crl, cert):
                here = "unavailable"
            elif (
                not in_force(crl, moment)
                or not -LEEWAY <= now - checked <= MAX_AGE
                or now - crl.last_update_utc.timestamp() > self.age_most
            ):
                here = "stale"
            else:
                here = "good"
            worst = max(worst, here, key=order.index)
        return worst

    def refresh_one(self, point: Point, now: float | None = None) -> bool:
        """Fetch the point's CRL and keep it if its issuer signed it, its form is one this verifier reads, it is in
        force, and it is no older than the one held. False is a failed refresh: nothing is replaced."""
        now = time.time() if now is None else now
        with self._lock:
            slot = self._slots.get(point)
            epoch = slot.epoch if slot is not None else 0
        if slot is None:
            return False
        try:
            data = self._fetch(slot.url)
            if data is None:
                raise ValueError("it could not be fetched")
            crls = [crl for crl in read_crl(data, slot.url) if _signed_by(crl, slot.issuer)]
            if len(crls) != 1:
                raise Unusable("it does not hold exactly one CRL its issuer signed")
            fresh = crls[0]
            if not in_force(fresh, dt.datetime.fromtimestamp(now, dt.UTC)):
                raise ValueError("the CRL fetched is not in force")
            if now - fresh.last_update_utc.timestamp() > self.age_most:
                raise Troubled("old", "the CRL fetched was issued longer ago than the verifier takes (CRL_AGE_MOST)")
            if not point_scope(fresh):
                raise Troubled("scope", "a CRL of a scope that is not this point's (a partition with no URL)")
            scope = scope_of(fresh)
            with self._lock:
                held = slot.crl
            # The floors are read and written in one transaction: another process that took a newer CRL of this
            # point (or a complete CRL of this issuer at another point) in between is seen, and its floors are
            # never put back. The operator's `crl forget`, which writes its mark and deletes in one transaction
            # too, wins over a refresh that was under way when it came: nothing of that refresh is kept.
            with self.store.atomic():
                if self._forgotten(slot, epoch):
                    return False
                self._judge(point, fresh, held)
                der = base64.b64encode(fresh.public_bytes(serialization.Encoding.DER)).decode()
                self.store.put("crl", self._row(point), {"der": der, "checked": now}, WANTED_FOR)
                floor = self.floor(point, scope)
                newest = max(order(fresh), floor) if floor is not None else order(fresh)
                self.store.put("crlfloor", self._floor_key(point, scope), {"number": newest[0], "this": newest[1]},
                               FLOOR_KEEP)  # fmt: skip
                this = max(fresh.last_update_utc.timestamp(), self.latest(point) or 0.0)
                self.store.put("crlfloor", self._floor_key(point, LATEST), {"number": -1, "this": this}, FLOOR_KEEP)
        except Exception as exc:  # noqa: BLE001 - whatever the fetch or the CRL is, it is a failed refresh
            said = str(exc) if isinstance(exc, ValueError) and len(str(exc)) < 100 else type(exc).__name__
            log(f"a revocation list was not refreshed ({rule_of(slot.url).partition(':')[2]}): {said}", keep=True)
            with self._lock:
                slot.unusable = isinstance(exc, Unusable)
                slot.trouble = exc.what if isinstance(exc, Troubled) else ""
            return False
        with self._lock:
            if slot.epoch != epoch:  # forgotten in this process meanwhile: the next refresh is a first sight
                return False
            slot.crl, slot.checked, slot.failed, slot.refreshed, slot.unusable = fresh, now, 0, True, False
            slot.trouble = ""
        return True

    def _judge(
        self, point: Point, fresh: x509.CertificateRevocationList, held: x509.CertificateRevocationList | None
    ) -> None:
        """Raise Troubled("rolled_back") for a CRL older than what was taken before, read inside the transaction.
        Within its scope, by the floor (number, then thisUpdate; the complete CRL's is the issuer's, at whatever
        point it was taken). Across the two scopes a point may give (the complete CRL, its partition), no numbers
        compare: a thisUpdate earlier than the latest taken at this point is refused, whatever its scope. A tie
        there (another scope, the same thisUpdate) keeps the one held, unless the new one is newer by number in its
        own scope, and never replaces one that lists a certificate the new one does not."""
        scope = scope_of(fresh)
        floor = self.floor(point, scope)
        if floor is not None and order(fresh) < floor:
            raise Troubled("rolled_back", "the CRL fetched is older than the newest seen of its scope")
        this = fresh.last_update_utc.timestamp()
        latest = max(self.latest(point) or 0.0, held.last_update_utc.timestamp() if held is not None else 0.0)
        if this < latest:
            raise Troubled("rolled_back", "the CRL fetched was issued before the one held here")
        if this == latest and held is not None and scope_of(held) != scope:
            newer = floor is not None and order(fresh)[0] > floor[0]
            listed = {entry.serial_number for entry in fresh}
            if not newer or any(entry.serial_number not in listed for entry in held):
                raise Troubled("rolled_back", "a CRL of the other scope issued at the same moment as the one held")

    def _forgotten(self, slot: _Slot, epoch: int) -> bool:
        """Whether `crl forget` came for this slot's URL since a refresh of it began: the process has dropped it
        since (its epoch moved), or the command's row waits for the next tick."""
        mark = self.store.get("crlforget", rule_of(slot.url).partition(":")[2])
        with self._lock:
            return slot.epoch != epoch or (mark is not None and str(mark) not in self._handled)

    @staticmethod
    def _floor_key(point: Point, scope: str) -> str:
        """The row of a floor. The complete CRL ("none") is one sequence of its issuer's, whatever URL serves it:
        one floor per issuer (name and key), shared by all its points. A partition's, and a point's latest
        thisUpdate, are the point's: its issuer, a digest of its URL (fixed length, so that no prefix of one
        point's rows is another's, whatever a URL holds), and the scope."""
        if scope == "none":
            return f"{point[1]}|complete"
        return f"{point[1]}|{_url_digest(point[0])}|{scope}"

    def floor(self, point: Point, scope: str = "none") -> tuple[int, float] | None:
        """The newest CRL seen of this scope (for the complete CRL, of this issuer at any point; for a partition,
        at this point): kept in a row of its own, which no eviction and no cache removes, for FLOOR_KEEP after the
        last refresh."""
        held = self.store.get("crlfloor", self._floor_key(point, scope))
        try:
            return (int(held["number"]), float(held["this"])) if isinstance(held, dict) else None
        except (KeyError, TypeError, ValueError):
            return None

    def latest(self, point: Point) -> float | None:
        """The latest thisUpdate of a CRL taken at this point, of whichever scope: kept like the floors."""
        floor = self.floor(point, LATEST)
        return floor[1] if floor is not None else None

    def forget(self, digest: str) -> list[str]:
        """The operator's `crl forget <digest>` (after the CA confirmed it started its numbering again): the floors
        and the CRL held of every point whose URL has that digest go from the store, with its issuer's complete-CRL
        floor (one sequence for all its points: a CA that renumbered did so for that too), and the owners of those
        points (`party|entry`) are returned. The running process drops what it held at its next tick."""
        with self.store.atomic():
            rows = [
                (row, value)
                for row, value in self.store.items("crlpoint")
                if rule_of(row.partition("|")[2]).partition(":")[2] == digest
            ]
            if not rows:
                return []
            # The processes' mark, in the same transaction as the deletes: a refresh's own transaction comes
            # before both (and its rows go here) or after both (and it sees the mark and keeps nothing). A new
            # value each time: each process takes each forget once.
            self.store.put("crlforget", digest, secrets.token_hex(8), 86400)
            owners: set[str] = set()
            for row, value in rows:
                owners |= set(dict(value.get("owners", {})).keys()) if isinstance(value, dict) else set()
                self.store.delete("crl", row)  # (an exact key: never a prefix)
                issuer, _, url = row.partition("|")
                for key, _ in self.store.items("crlfloor", f"{issuer}|{_url_digest(url)}|"):
                    self.store.delete("crlfloor", key)
                self.store.delete("crlfloor", f"{issuer}|complete")
        return sorted(owners)

    def troubled(self, what: str) -> dict[str, bool]:
        """For each point, by its rule `revocation_list_<what>:<digest>`, whether its last refresh was refused for
        what (scope, rolled_back)."""
        with self._lock:
            told: dict[str, bool] = {}
            for slot in self._slots.values():
                rule = rule_of(slot.url, what)
                told[rule] = told.get(rule, False) or slot.trouble == what
            return told

    def old(self) -> dict[str, bool]:
        """For each point, by its alert rule, whether its CRL (held, or fetched last) was issued longer ago than
        CRL_AGE_MOST: its CA publishes less often than the verifier takes, or someone serves an old one."""
        now = time.time()
        with self._lock:
            told: dict[str, bool] = {}
            for slot in self._slots.values():
                aged = slot.crl is not None and now - slot.crl.last_update_utc.timestamp() > self.age_most
                rule = rule_of(slot.url, "old")
                told[rule] = told.get(rule, False) or aged or slot.trouble == "old"
            return told

    def _attempt(self, point: Point, slot: _Slot) -> None:
        now = time.time()
        try:
            done = self.refresh_one(point, now)
        except Exception as exc:  # noqa: BLE001 - a store that fails once is tried again
            log(f"a refresh failed ({type(exc).__name__})")
            done = False
        with self._lock:
            if done and slot.crl is not None and slot.crl.next_update_utc is not None:
                until = slot.crl.next_update_utc.timestamp() - now
                slot.due = now + max(REFRESH_LEAST, min(REFRESH_MOST, until))
                slot.failed, slot.refreshed = 0, True
            else:
                slot.due = now + (RETRIES[slot.failed] if slot.failed < len(RETRIES) else RETRY_EVERY)
                slot.failed += 1
            slot.busy = False

    def tick(self, wait: bool = False) -> None:
        """Start the refresh of every point that is due, each on a thread of the pool; forget, for each owner, the
        points it has not named for WANTED_FOR, and a point no owner has. With wait, return once those ended."""
        now = time.time()
        self._load(now)
        started = []
        dropped: list[Point] = []
        # The operator's `crl forget`: each is taken once by each process (several share the store), and its row
        # ends by itself a day later.
        asked = {digest: str(mark) for digest, mark in self.store.items("crlforget")}
        with self._lock:
            forgotten = {digest for digest, mark in asked.items() if mark not in self._handled}
            self._handled = set(asked.values())
            for slot in self._slots.values():
                if rule_of(slot.url).partition(":")[2] in forgotten:
                    slot.crl, slot.refreshed, slot.failed, slot.trouble, slot.due = None, False, 0, "", 0.0
                    slot.epoch += 1
            for point, slot in list(self._slots.items()):
                slot.owners = {owner: at for owner, at in slot.owners.items() if now - at <= WANTED_FOR}
                if not slot.owners:
                    del self._slots[point]
                    dropped.append(point)
            for point, slot in self._slots.items():
                if slot.busy or now < slot.due:
                    continue
                slot.busy = True
                started.append(self._pool.submit(self._attempt, point, slot))
            self._running = [future for future in self._running if not future.done()] + started
        for gone in dropped:
            self._drop(gone)
        if wait:
            concurrent.futures.wait(started)

    def refresh(self) -> None:
        """Every point, fetched now, whatever its schedule (a start, and the tests)."""
        with self._lock:
            running = list(self._running)
        concurrent.futures.wait(running)
        with self._lock:
            for slot in self._slots.values():
                slot.due = 0.0
        self.tick(wait=True)

    def down(self) -> dict[str, bool | None]:
        """For each point, by its alert rule, whether its refresh and every retry after it have failed (a host that
        does not give it); None while that is not known yet since this process started."""
        with self._lock:
            told: dict[str, bool | None] = {}
            for slot in self._slots.values():
                failing = slot.failed > len(RETRIES) and not slot.unusable and not slot.trouble
                state = True if failing else False if slot.refreshed or slot.unusable or slot.trouble else None
                held = told.get(rule_of(slot.url))
                told[rule_of(slot.url)] = state if held is None else bool(held or state)
            return told

    def unusable(self) -> dict[str, bool]:
        """For each point, by its alert rule, whether the CRL it gave last is of a form this verifier does not take."""
        with self._lock:
            told: dict[str, bool] = {}
            for slot in self._slots.values():
                rule = rule_of(slot.url, "unusable")
                told[rule] = told.get(rule, False) or slot.unusable
            return told

    def failing(self, now: float) -> dict[str, bool]:
        """For each owner (`party|entry`), whether one of its points cannot say now that a certificate is not
        revoked: no CRL held after a refresh (unavailable), or the one held out of force, fetched longer than
        MAX_AGE ago, or issued longer than CRL_AGE_MOST ago (stale). Every card under that point is try_again
        meanwhile. A point not fetched yet (pending) is not counted: the refresher fetches it within seconds."""
        moment = dt.datetime.fromtimestamp(now, dt.UTC)
        with self._lock:
            told: dict[str, bool] = {}
            for slot in self._slots.values():
                if slot.crl is None:
                    bad = slot.refreshed or slot.failed > 0
                else:
                    bad = (
                        not in_force(slot.crl, moment)
                        or not -LEEWAY <= now - slot.checked <= MAX_AGE
                        or now - slot.crl.last_update_utc.timestamp() > self.age_most
                    )
                for owner in slot.owners:
                    told[owner] = told.get(owner, False) or bad
            return told

    def points(self, owner: str | None = None) -> list[Point]:
        """The points looked after; with owner, those looked after for it."""
        with self._lock:
            return [point for point, slot in self._slots.items() if owner is None or owner in slot.owners]

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
