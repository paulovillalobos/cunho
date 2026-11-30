"""The revocation of an issuer's own certificates (src/cunho_verifier/crl.py): a card signed with a key whose
certificate its CA revoked, and a status list signed with one, decide nothing. The PKI here is the tests' own, with
CRL distribution points the engine's test PKI does not have; its cards are issued here, as an issuer would, and the
CRLs are served by a function the verifier is given in place of the network."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import secrets
import time
import zlib
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.crl as crl_module
from cunho_verifier.check import IssuerEntry, check_sample
from cunho_verifier.crl import Revocations
from cunho_verifier.parties import Parties, PartiesError
from eudi_probe import jwe
from tests.demo.test_verifier import b64u, es256
from tests.demo.test_verifier_watch import Hooks, channels_file, rules

VCT = "https://foaap.app/vct/student-card/1"
ISS = "https://issuer.test"
LIST = "https://issuer.test/status/1"
CRL = "http://crl.issuer.test/root.crl"  # CRLs are signed: a CA publishes them over plain http as often as not
INTERMEDIATE_CRL = "http://crl.issuer.test/intermediate.crl"
CLAIMS = ["student_status", "institution", "valid_until"]
KEY = "key-of-the-canteen"
CARD = {"student_status": "Ativo", "institution": "Universidade Teste", "valid_until": "2099-07-31"}
Made = tuple[x509.Certificate, ec.EllipticCurvePrivateKey]


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"), x509.NameAttribute(NameOID.COMMON_NAME, common)])


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def point(url: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)])


def authority(
    common: str, parent: Made | None = None, extensions: list[tuple[x509.ExtensionType, bool]] | None = None
) -> Made:
    """A CA: a root, or one under parent."""
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common))
        .issuer_name(parent[0].subject if parent else _name(common))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc() - dt.timedelta(days=1))
        .not_valid_after(now_utc() + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None if parent is None else 0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if parent is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(parent[1].public_key()), critical=False
        )
    for extension, critical in extensions or []:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(parent[1] if parent else key, hashes.SHA256()), key


def signer(
    parent: Made,
    dns: str = "issuer.test",
    *,
    crl: str | None = CRL,
    usage: bool = True,
    eku: list[x509.ObjectIdentifier] | None = None,
    common: str = "Issuer signer",
) -> Made:
    """A signing certificate under parent: a key usage for signatures, the issuer's name, and, unless crl is None,
    the distribution point of its CA's revocation list."""
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common))
        .issuer_name(parent[0].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc() - dt.timedelta(days=1))
        .not_valid_after(now_utc() + dt.timedelta(days=200))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(parent[1].public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    )
    if usage:
        builder = builder.add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True
        )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if crl is not None:
        builder = builder.add_extension(point(crl), critical=False)
    return builder.sign(parent[1], hashes.SHA256()), key


def revocation_list(
    by: Made,
    revoked: list[x509.Certificate] = (),  # type: ignore[assignment]
    number: int = 1,
    this: dt.datetime | None = None,
    after: dt.timedelta = dt.timedelta(days=1),
) -> bytes:
    """A CRL that by signs, listing revoked for key compromise, as DER."""
    this = this or now_utc() - dt.timedelta(minutes=5)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(by[0].subject)
        .last_update(this)
        .next_update(this + after)
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for cert in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(this)
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
            .build()
        )
    return builder.sign(by[1], hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def quiet(root: Made) -> Made:
    """A status list signer that names no distribution point, for the tests about a card's own certificate."""
    return signer(root, "status.issuer.test", crl=None, common="Status signer")


def der64(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


class Card:
    """A student card in a wallet, issued here by whoever holds the signing key: the issuer, or whoever has its
    leaked key."""

    def __init__(self, by: Made, chain: list[x509.Certificate] | None = None, **payload: Any) -> None:
        self.holder = ec.generate_private_key(ec.SECP256R1())
        numbers = self.holder.public_key().public_numbers()
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64u(numbers.x.to_bytes(32, "big")),
            "y": b64u(numbers.y.to_bytes(32, "big")),
        }
        self.disclosures = [
            b64u(json.dumps([secrets.token_urlsafe(16), name, value]).encode()) for name, value in CARD.items()
        ]
        body = {
            "iss": ISS,
            "vct": VCT,
            "iat": int(time.time()) - 10,
            "exp": int(time.time()) + 86400,
            "cnf": {"jwk": jwk},
            "status": {"status_list": {"uri": LIST, "idx": 7}},
            "_sd_alg": "sha-256",
            "_sd": sorted(b64u(hashlib.sha256(d.encode()).digest()) for d in self.disclosures),
        } | payload
        header = {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(cert) for cert in chain or [by[0]]]}
        self.jwt = es256(by[1], header, body)

    def present(self, nonce: str, aud: str) -> str:
        shown = self.jwt + "~" + "".join(f"{d}~" for d in self.disclosures)
        sd_hash = b64u(hashlib.sha256(shown.encode()).digest())
        kb = {"iat": int(time.time()), "aud": aud, "nonce": nonce, "sd_hash": sd_hash}
        return shown + es256(self.holder, {"typ": "kb+jwt", "alg": "ES256"}, kb)


def status_token(by: Made, chain: list[x509.Certificate] | None = None) -> str:
    """The issuer's status list, on which nothing is revoked, good for ten minutes."""
    lst = b64u(zlib.compress(bytes(1 << 10)))
    now = int(time.time())
    payload = {"sub": LIST, "iat": now, "exp": now + 600, "status_list": {"bits": 1, "lst": lst}}
    header = {"typ": "statuslist+jwt", "alg": "ES256", "x5c": [der64(cert) for cert in chain or [by[0]]]}
    return es256(by[1], header, payload)


class Node:
    """The verifier with one party, cantina, whose one issuer entry is this PKI's issuer: what it fetches is what
    lists and crls hold when it asks."""

    def __init__(
        self,
        tmp_path: Path,
        root: Made,
        card_signer: Made,
        list_signer: Made | None = None,
        chain: list[x509.Certificate] | None = None,
        hooks: Hooks | None = None,
    ) -> None:
        conf = tmp_path / "conf"
        conf.mkdir(parents=True, exist_ok=True)
        (conf / "root.pem").write_bytes(root[0].public_bytes(serialization.Encoding.PEM))
        (conf / "sample.txt").write_text(Card(card_signer, chain).jwt + "~")
        entry = {
            "id": "uni",
            "class": "eaa",
            "anchors": "root.pem",
            "name": "issuer.test",
            "iss": ISS,
            "types": [VCT],
            "eku": [],
            "sample": "sample.txt",
            # The list signer names itself apart from the card signer (parties._roles); a node whose card signer
            # signs the lists too says so (one_key).
            "status": {"lists": [LIST], "max_issued_age": 3600}
            | ({"one_key": True} if list_signer is None else {"signers": ["status.issuer.test"]}),
        }
        query = {
            "vct": VCT,
            "claims": CLAIMS,
            "equal": {"student_status": "Ativo"},
            "dates": ["valid_until"],
            "issuers": ["uni"],
            "max_status_age": 600,
        }
        party = {
            "id": "cantina",
            "name": "Cantina (teste)",
            "purpose": "Desconto de estudante",
            "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
            "issuers": [entry],
            "registered": CLAIMS,
            "queries": {"student-card": query},
        }
        (conf / "parties.json").write_text(json.dumps({"parties": [party]}))
        signs_lists = list_signer or card_signer
        held = chain if list_signer is None else None
        self.lists: dict[str, Callable[[], str | None]] = {LIST: lambda: status_token(signs_lists, held)}
        self.crls: dict[str, bytes | None] = {}
        self.asked: list[str] = []

        def fetch_crl(url: str) -> bytes | None:
            self.asked.append(url)
            return self.crls.get(url)

        settings = module.Settings(
            "https://verifier.test",
            tmp_path / "data",
            [],
            VCT,
            {},
            None,
            conf / "parties.json",
            alerts_file=channels_file(tmp_path) if hooks is not None else None,
        )
        self.hooks = hooks
        self.app = module.create_app(
            settings,
            fetch_list=lambda uri: self.lists[uri]() if uri in self.lists else None,
            send_alert=hooks.send if hooks is not None else None,
            fetch_crl=fetch_crl,
        )
        self.client = TestClient(self.app, base_url="https://verifier.test")
        self.refresh()

    def refresh(self) -> None:
        """What the refresher does every second beside a real server: the lists, then the CRLs they and the cards
        named."""
        self.app.state.statuses.refresh()
        self.app.state.revocations.refresh()
        self.app.state.statuses.refresh()

    def run(self, card: Card) -> dict[str, Any]:
        """A session of cantina's, answered with card; what the party reads of it."""
        made = self.client.post(
            "/v1/parties/cantina/requests", json={"query": "student-card"}, headers={"Authorization": f"Bearer {KEY}"}
        )
        assert made.status_code == 201, made.text
        request_uri = parse_qs(urlsplit(made.json()["link"]).query)["request_uri"][0]
        request = json.loads(
            base64.urlsafe_b64decode(self.client.get(urlsplit(request_uri).path).text.split(".")[1] + "==")
        )
        enc = request["client_metadata"]["jwks"]["keys"][0]
        plain = {
            "vp_token": {"card": [card.present(request["nonce"], request["client_id"])]},
            "state": request["state"],
        }
        sealed = jwe.encrypt(json.dumps(plain).encode(), enc, "A128GCM", kid=enc["kid"])
        self.client.post(
            urlsplit(request["response_uri"]).path,
            content=f"response={sealed}",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        read = self.client.get(
            f"/v1/parties/cantina/requests/{made.json()['id']}", headers={"Authorization": f"Bearer {KEY}"}
        )
        return dict(read.json())


def outcome(told: dict[str, Any]) -> str:
    if told.get("state") in ("refused", "try_again"):
        return f"{told['state']}:{told['code']}"
    if told.get("state") == "accepted":
        return "accepted"
    return f"open, unlisted {told.get('unlisted')}"


def test_a_card_minted_with_the_leaked_key_of_a_revoked_certificate_is_not_taken(tmp_path: Path) -> None:
    """The tester's attack (pentest 1, F2): an issuer's signing key leaks, and its CA revokes the certificate at
    once. A card minted with that key is no answer from that issuer: a hint, with the operator told by issuer entry.
    The first card that names the point, before its CRL is held, is try_again and never accepted."""
    root = authority("Test root")
    leaked = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaked, quiet(root), hooks=hooks)
    forged = Card(leaked)
    assert outcome(node.run(forged)) == "try_again:status_unavailable", "the point is learned, not yet fetched"
    node.crls[CRL] = revocation_list(root, [leaked[0]])
    node.refresh()
    assert node.asked == [CRL], "fetched beside the requests, never while a response was checked"
    assert outcome(node.run(forged)) == "open, unlisted 1"
    node.app.state.look()
    assert "start issuer_certificate_revoked:uni cantina" in rules(hooks)
    # The issuer's new certificate, under the same root and the same CRL, signs cards that are accepted.
    renewed = signer(root)
    assert outcome(node.run(Card(renewed))) == "accepted"


def test_a_revoked_intermediate_takes_every_card_under_it_with_it(tmp_path: Path) -> None:
    """The certificates between the signer and the root are asked about too, each by its own issuer's CRL."""
    root = authority("Test root")
    middle = authority("Issuing CA", root, [(point(INTERMEDIATE_CRL), False)])
    leaf = signer(middle, crl=CRL)
    node = Node(tmp_path, root, leaf, quiet(root), chain=[leaf[0], middle[0]])
    node.crls[CRL] = revocation_list(middle)
    node.crls[INTERMEDIATE_CRL] = revocation_list(root)
    node.run(Card(leaf, [leaf[0], middle[0]]))  # (the points are learned)
    node.refresh()
    assert outcome(node.run(Card(leaf, [leaf[0], middle[0]]))) == "accepted"
    node.crls[INTERMEDIATE_CRL] = revocation_list(root, [middle[0]], number=2)
    node.refresh()
    assert outcome(node.run(Card(leaf, [leaf[0], middle[0]]))) == "open, unlisted 1"


def test_a_revocation_list_that_cannot_be_had_or_has_run_out_is_try_again_and_is_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whether a certificate is revoked, when it cannot be told now, is decided as a status list's is: try_again,
    never accepted. A point whose refresh and three retries failed holds revocation_list_down, by a digest of its
    URL; a CRL past its nextUpdate, or fetched longer ago than MAX_AGE, says nothing of a certificate that it does not
    list (stale)."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    card = Card(leaf)
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    revocations: Revocations = node.app.state.revocations
    point_ = revocations.points()[0]
    for _ in range(4):  # the point's host is down: a refresh and its three retries
        revocations.refresh()
    node.app.state.look()
    assert f"start {crl_module.rule_of(CRL)} -" in rules(hooks) and CRL not in " ".join(rules(hooks))
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    node.crls[CRL] = revocation_list(root)
    assert revocations.refresh_one(point_) is True
    assert outcome(node.run(card)) == "accepted"
    node.app.state.look()
    assert f"stop {crl_module.rule_of(CRL)} -" in rules(hooks)
    # Fetched longer ago than MAX_AGE, and nothing newer to be had: stale.
    later = time.time() + crl_module.MAX_AGE + 120
    assert revocations.state([leaf[0]], [root[0]], later) == "stale"
    # Past its nextUpdate: stale too, while a revocation it lists still counts.
    ended = revocation_list(root, [], number=3, this=now_utc() - dt.timedelta(days=2))
    held = revocation_list(
        root, [leaf[0]], number=4, this=now_utc() - dt.timedelta(minutes=1), after=dt.timedelta(hours=2)
    )  # (issued after the one held: a thisUpdate never goes back at a point)
    node.crls[CRL] = ended
    assert revocations.refresh_one(point_) is False, "a CRL out of force is a failed refresh"
    node.crls[CRL] = held
    assert revocations.refresh_one(point_) is True
    assert revocations.state([leaf[0]], [root[0]], time.time() + 3 * 3600) == "revoked"


def test_a_forged_an_older_or_an_extra_revocation_list_is_not_taken(tmp_path: Path) -> None:
    """A CRL is taken only from the certificate's own issuer, signed with its key, alone at its point, and no older
    than the one held (by its CRL number): an older clean list replayed over plain http cannot take a revocation
    back."""
    root = authority("Test root")
    leaf = signer(root)
    node = Node(tmp_path, root, leaf, quiet(root))
    card = Card(leaf)
    node.run(card)
    revocations: Revocations = node.app.state.revocations
    point_ = revocations.points()[0]
    impostor = authority("Test root")  # the same name, another key
    for served in (revocation_list(impostor), b"not a CRL", revocation_list(root) + b"x"):
        node.crls[CRL] = served
        assert revocations.refresh_one(point_) is False
    node.crls[CRL] = revocation_list(root, [leaf[0]], number=5)
    assert revocations.refresh_one(point_) is True
    node.crls[CRL] = revocation_list(root, [], number=4)
    assert revocations.refresh_one(point_) is False, "older than the one held"
    assert outcome(node.run(card)) == "open, unlisted 1"
    # The CRL held, and the point, outlive a restart: they are in the store.
    again = Node(tmp_path, root, leaf, quiet(root))
    assert again.asked == [CRL] and outcome(again.run(card)) == "open, unlisted 1"


def test_a_status_list_signed_under_a_revoked_certificate_decides_nothing(tmp_path: Path) -> None:
    """The certificate a status list is signed with is asked about like a card's: revoked, and the list says
    nothing (status_unavailable); a list fetched after the revocation is not taken at all."""
    root = authority("Test root")
    card_signer = signer(root, crl=None)  # a signing certificate that names no point: accepted as before
    lists = signer(root, "status.issuer.test", common="Status signer")
    node = Node(tmp_path, root, card_signer, list_signer=lists)
    node.crls[CRL] = revocation_list(root)
    node.refresh()
    card = Card(card_signer)
    assert outcome(node.run(card)) == "accepted"
    node.crls[CRL] = revocation_list(root, [lists[0]], number=2)
    node.app.state.revocations.refresh()
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    copy = node.app.state.statuses.copy(("cantina", "uni", LIST))
    node.app.state.statuses.refresh()
    assert node.app.state.statuses.copy(("cantina", "uni", LIST)).digest == copy.digest, "the new token not taken"


def test_a_sample_whose_certificate_names_a_list_that_cannot_be_read_does_not_load(tmp_path: Path) -> None:
    """A distribution point that is no complete CRL at an http or https URL (an LDAP one, or one for some reasons
    only) could never be read: the entry is refused when it is written, not at a till."""
    root = authority("Test root")
    key = ec.generate_private_key(ec.SECP256R1())
    partitioned = x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                [x509.UniformResourceIdentifier(CRL)], None, frozenset({x509.ReasonFlags.key_compromise}), None
            )
        ]
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name("Issuer signer"))
        .issuer_name(root[0].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc() - dt.timedelta(days=1))
        .not_valid_after(now_utc() + dt.timedelta(days=200))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("issuer.test")]), critical=False)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(partitioned, critical=False)
        .sign(root[1], hashes.SHA256())
    )
    entry = IssuerEntry("uni", (root[0],), "issuer.test", ISS, frozenset({VCT}))
    said = check_sample(entry, Card((leaf, key)).jwt + "~", time.time(), False)
    assert said is not None and "revocation list this verifier cannot read" in said
    assert check_sample(entry, Card(signer(root)).jwt + "~", time.time(), False) is None
    with pytest.raises(PartiesError, match="cannot read"):
        node = tmp_path / "conf"
        Node(tmp_path, root, signer(root))  # writes a parties file that loads
        (node / "sample.txt").write_text(Card((leaf, key)).jwt + "~")
        Parties(node / "parties.json")


def shaped(
    by: Made,
    extensions: Sequence[tuple[x509.ExtensionType, bool]] = (),
    revoked: Sequence[x509.Certificate] = (),
    entry: Sequence[tuple[x509.ExtensionType, bool]] = (),
    number: int = 1,
) -> bytes:
    """A CRL by `by` with the extensions a CA gives it, and its entries with theirs (the review's shapes)."""
    this = now_utc() - dt.timedelta(minutes=5)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(by[0].subject)
        .last_update(this)
        .next_update(this + dt.timedelta(days=1))
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    for cert in revoked:
        made = x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(this)
        for extension, critical in entry:
            made = made.add_extension(extension, critical=critical)
        builder = builder.add_revoked_certificate(made.build())
    return builder.sign(by[1], hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def scope(url: str = CRL, **flags: Any) -> x509.IssuingDistributionPoint:
    made: dict[str, Any] = {"only_contains_user_certs": False, "only_contains_ca_certs": False, "indirect_crl": False}
    made |= {"only_contains_attribute_certs": False, "only_some_reasons": None} | flags
    return x509.IssuingDistributionPoint(
        [x509.UniformResourceIdentifier(url)],
        None,
        made["only_contains_user_certs"],
        made["only_contains_ca_certs"],
        made["only_some_reasons"],
        made["indirect_crl"],
        made["only_contains_attribute_certs"],
    )


AD_CS_VERSION = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.311.21.1"), b"\x02\x01\x00")
AD_CS_NEXT = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.311.21.4"), b"\x17\x0d261126000000Z")
AIA = x509.AuthorityInformationAccess(
    [
        x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier("http://ca.test/root.cer")
        )
    ]
)


@pytest.mark.parametrize(
    ("extensions", "taken"),
    [
        ([], True),
        ([(AD_CS_VERSION, False)], True),  # every Microsoft AD CS CRL
        ([(AD_CS_NEXT, False)], True),
        ([(AIA, False)], True),  # RFC 5280 §5.2.7
        ([(scope(), True)], True),  # a full-scope issuing distribution point, as QTSPs publish it
        ([(scope("http://crl.issuer.test/another.crl"), True)], False),  # for another point
        ([(scope(only_some_reasons=frozenset({x509.ReasonFlags.key_compromise})), True)], False),
        ([(scope(indirect_crl=True), True)], False),
        ([(scope(only_contains_attribute_certs=True), True)], False),
        ([(x509.DeltaCRLIndicator(1), True)], False),
        ([(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"\x05\x00"), True)], False),
    ],
)
def test_a_crl_is_read_as_rfc_5280_says_ignoring_what_is_not_critical(
    tmp_path: Path, extensions: list[tuple[x509.ExtensionType, bool]], taken: bool
) -> None:
    """M1: extensions this verifier does not know are ignored when they are not critical, and refuse the CRL when
    they are; an issuing distribution point is taken for a full CRL of this very point, and a delta, partial or
    indirect CRL is refused. A CRL refused for its form holds revocation_list_unusable, not revocation_list_down."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    node.crls[CRL] = shaped(root, extensions)
    card = Card(leaf)
    node.run(card)
    node.refresh()
    assert outcome(node.run(card)) == ("accepted" if taken else "try_again:status_unavailable")
    revocations: Revocations = node.app.state.revocations
    if not taken:
        for _ in range(4):
            revocations.refresh()
        node.app.state.look()
        said = rules(hooks)
        assert f"start {crl_module.rule_of(CRL, 'unusable')} -" in said
        assert f"start {crl_module.rule_of(CRL)} -" not in said, "the CA's form, not its host"


def test_a_crl_whose_scope_is_another_kind_of_certificate_says_nothing_of_this_one(tmp_path: Path) -> None:
    """M1: a CRL only of CAs is not used for a leaf, and one only of end entities not for an intermediate; an entry
    for another issuer's certificate (an indirect CRL) refuses the CRL. (Each case on a node of its own: a point
    keeps the scope it first took, see the scope test below.)"""
    root = authority("Test root")
    middle = authority("Issuing CA", root, [(point(INTERMEDIATE_CRL), False)])
    leaf = signer(middle, crl=CRL)
    card = Card(leaf, [leaf[0], middle[0]])
    user_only = scope(INTERMEDIATE_CRL, only_contains_user_certs=True)
    for name, leaf_scope, middle_scope, said in (
        ("ca-only", scope(only_contains_ca_certs=True), scope(INTERMEDIATE_CRL, only_contains_ca_certs=True), "try"),
        ("user-only", scope(only_contains_user_certs=True), scope(INTERMEDIATE_CRL, only_contains_ca_certs=True), "ok"),
        ("ca-user", scope(only_contains_user_certs=True), user_only, "try"),
    ):
        node = Node(tmp_path / name, root, leaf, quiet(root), chain=[leaf[0], middle[0]])
        node.crls[CRL] = shaped(middle, [(leaf_scope, True)])
        node.crls[INTERMEDIATE_CRL] = shaped(root, [(middle_scope, True)])
        node.run(card)
        node.refresh()
        assert outcome(node.run(card)) == ("accepted" if said == "ok" else "try_again:status_unavailable"), name
    other = x509.CertificateIssuer([x509.DNSName("someone.else")])
    with pytest.raises(crl_module.Unusable):
        crl_module.read_crl(shaped(root, revoked=[middle[0]], entry=[(other, True)]), CRL)


def test_one_issuer_s_points_cannot_take_the_room_of_another_s(tmp_path: Path) -> None:
    """M2 and L2 of the reviews: points are looked after per issuer entry of a party, PER_ENTRY each. The points an
    entry holds are kept, used in any order (no thrashing: nine, or sixteen, in turn are all judged); a new one past
    the cap is refused (its cards are try_again) and the party is told; another entry's new point is taken."""
    told: list[str] = []
    crls: dict[str, bytes] = {}
    revocations = Revocations(_memory(), crls.get, told.append)
    root = authority("Shared root")
    shards = [signer(root, crl=f"http://crl.big.test/shard{i}.crl") for i in range(crl_module.PER_ENTRY + 1)]
    for number in range(crl_module.PER_ENTRY + 1):
        crls[f"http://crl.big.test/shard{number}.crl"] = revocation_list(root)
    now = time.time()
    held = shards[: crl_module.PER_ENTRY]
    for shard in held:
        assert revocations.state([shard[0]], [root[0]], now, "cantina|big") == "pending"
    revocations.refresh()
    for _ in range(3):  # round robin over every point the entry holds: each is judged, every time
        for shard in held:
            assert revocations.state([shard[0]], [root[0]], time.time(), "cantina|big") == "good"
    assert told == []
    extra = shards[-1]
    assert revocations.state([extra[0]], [root[0]], time.time(), "cantina|big") == "unavailable"
    assert told == ["cantina|big"] and len(revocations.points("cantina|big")) == crl_module.PER_ENTRY
    assert all(revocations.state([shard[0]], [root[0]], time.time(), "cantina|big") == "good" for shard in held)
    other_root = authority("Other root")
    small = signer(other_root, crl="http://crl.small.test/ca.crl")
    assert revocations.state([small[0]], [other_root[0]], time.time(), "biblioteca|small") == "pending"
    assert crl_module.PER_ENTRY == 16 and crl_module.MAX_POINTS >= 64 * crl_module.PER_ENTRY
    revocations.close()


def renewed(cert: x509.Certificate, key: ec.EllipticCurvePrivateKey, parent: Made) -> x509.Certificate:
    """The same CA certificate again, renewed: same subject and key, a new serial and validity."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(cert.subject)
        .issuer_name(cert.issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc() - dt.timedelta(hours=1))
        .not_valid_after(now_utc() + dt.timedelta(days=400))
    )
    for extension in cert.extensions:
        builder = builder.add_extension(extension.value, extension.critical)
    return builder.sign(parent[1], hashes.SHA256())


def test_a_replayed_crl_gets_no_fresh_slot_through_a_renewed_intermediate(tmp_path: Path) -> None:
    """H1 of the second review (its t03): the thief of a revoked signing key, on the path to the CA's plain-http CRL
    host, names a renewed certificate of the same intermediate (same name and key) in the x5c, and serves last week's
    CRL. A point is the issuer's name and key, not one certificate of them: the renewed chain shares the slot and
    its floor, and the card stays refused."""
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=INTERMEDIATE_CRL)
    inter2 = renewed(inter[0], inter[1], root)
    week = dt.timedelta(days=7)
    old = revocation_list(inter, [], number=1, this=now_utc() - dt.timedelta(days=3), after=week)
    new = revocation_list(inter, [leaf[0]], number=2, after=week)
    node = Node(tmp_path, root, leaf, quiet(root), chain=[leaf[0], inter[0]])
    node.crls[INTERMEDIATE_CRL] = new
    node.run(Card(leaf, [leaf[0], inter[0]]))
    node.refresh()
    assert outcome(node.run(Card(leaf, [leaf[0], inter[0]]))) == "open, unlisted 1"
    node.crls[INTERMEDIATE_CRL] = old  # someone on the path answers with last week's CRL
    node.refresh()
    for _ in range(2):
        assert outcome(node.run(Card(leaf, [leaf[0], inter2]))) == "open, unlisted 1"
        node.refresh()
    assert len(node.app.state.revocations.points()) == 1


def test_the_floor_outlives_the_slot_and_a_crl_is_used_a_week_at_most(tmp_path: Path) -> None:
    """H1: the newest CRL seen of an issuer at a point is remembered in a row of its own: when the slot and its
    CRL go (forgotten after thirty days unseen, or evicted), an older CRL served afterwards is still refused. And a
    CRL is used at most CRL_AGE_MOST after its thisUpdate, whatever its nextUpdate: past it the point is stale
    (try_again) and revocation_list_old holds."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    card = Card(leaf)
    node.crls[CRL] = revocation_list(root, [leaf[0]], number=5)
    node.run(card)
    node.refresh()
    assert outcome(node.run(card)) == "open, unlisted 1"
    revocations: Revocations = node.app.state.revocations
    for namespace in ("crlpoint", "crl"):  # the slot and its CRL go, as after thirty days unseen
        for key, _ in revocations.store.items(namespace):
            revocations.store.delete(namespace, key)
    again = Node(tmp_path, root, leaf, quiet(root))
    again.crls[CRL] = revocation_list(root, [], number=4)  # the older clean one, replayed
    assert outcome(again.run(card)) == "try_again:status_unavailable"
    again.refresh()
    assert outcome(again.run(card)) == "try_again:status_unavailable", "below the floor: not taken"
    month = dt.timedelta(days=30)
    stale = revocation_list(root, [], number=6, this=now_utc() - dt.timedelta(days=8), after=month)
    again.crls[CRL] = stale  # in force by its nextUpdate, issued eight days ago
    again.refresh()
    assert outcome(again.run(card)) == "try_again:status_unavailable"
    fresh = Node(tmp_path / "fresh", root, leaf, quiet(root), hooks=hooks)
    fresh.crls[CRL] = stale
    fresh.run(card)
    fresh.refresh()
    assert outcome(fresh.run(card)) == "try_again:status_unavailable", "a fresh slot takes no CRL a week old"
    fresh.app.state.look()
    assert f"start {crl_module.rule_of(CRL, 'old')} -" in rules(hooks)
    held = fresh.app.state.revocations.state([leaf[0]], [root[0]], time.time())
    assert held in ("unavailable", "stale")


def _memory() -> Any:
    from cunho.store import MemoryStore

    return MemoryStore(clock=lambda: time.time())


def test_the_points_alert_reaches_the_party_of_the_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crl_module, "PER_ENTRY", 1)
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    node.run(Card(leaf))
    node.run(Card(signer(root, crl="http://crl.issuer.test/second.crl")))
    node.app.state.look()
    assert "start revocation_points_full:uni cantina" in rules(hooks)


def test_the_first_card_of_a_new_point_raises_no_alert(tmp_path: Path) -> None:
    """I5: the first card whose chain names a point not fetched yet is try_again, and the operator is not told:
    the refresher fetches the point at once. A point that cannot be had is told (revocation_list_down)."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    assert outcome(node.run(Card(leaf))) == "try_again:status_unavailable"
    node.app.state.look()
    assert not [rule for rule in rules(hooks) if "verdict_status_unavailable" in rule]
    node.refresh()  # the point's host gives nothing: now it is known not to be had
    assert outcome(node.run(Card(leaf))) == "try_again:status_unavailable"
    node.app.state.look()
    assert "start verdict_status_unavailable cantina" in rules(hooks)


def test_a_pending_point_of_a_status_list_signer_raises_no_alert(tmp_path: Path) -> None:
    """I7 of the fourth review: the status list's signer is renewed under a certificate that names a point not
    fetched yet. The first cards are try_again (status_unavailable), and the operator is not told: the refresher
    fetches it at once. A point of the signer that cannot be had is told, as a card's own is."""
    root = authority("Test root")
    card_signer = signer(root, crl=None)
    hooks = Hooks()
    node = Node(tmp_path, root, card_signer, quiet(root), hooks=hooks)
    card = Card(card_signer)
    assert outcome(node.run(card)) == "accepted"
    renewed = signer(root, "status.issuer.test", crl="http://crl.issuer.test/renewed.crl", common="Status signer")
    node.lists[LIST] = lambda: status_token(renewed)
    node.app.state.statuses.refresh()  # the new token is taken; its signer's point is new, not fetched yet
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    node.app.state.look()
    assert not [rule for rule in rules(hooks) if "verdict_status_unavailable" in rule]
    node.app.state.revocations.refresh()  # the point's host gives nothing: now it is known not to be had
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    node.app.state.look()
    assert "start verdict_status_unavailable cantina" in rules(hooks)


def test_an_entry_whose_point_cannot_say_is_flagged_and_readiness_stays(tmp_path: Path) -> None:
    """I6 of the fourth review: while a point of a party's issuer entry cannot say that a certificate is not revoked
    (its host down past its retries, or its CRL stale), every card of it is try_again: revocation_try_again:<entry>
    holds for the party, and the loopback's readiness names the entry. Readiness itself stays: a point is learned
    from a card's chain, and a stranger with any card of a listed CA could otherwise turn the party's tills off."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    card = Card(leaf)
    assert outcome(node.run(card)) == "try_again:status_unavailable"
    node.app.state.look()
    assert "start revocation_try_again:uni cantina" not in rules(hooks), "not while the point is pending"
    for _ in range(4):
        node.refresh()
    node.app.state.look()
    assert "start revocation_try_again:uni cantina" in rules(hooks)
    told = node.app.state.readiness()
    assert told["revocation_try_again"] == ["cantina|uni"] and told["ready"] is True
    node.crls[CRL] = revocation_list(root)
    node.refresh()
    assert outcome(node.run(card)) == "accepted"
    node.app.state.look()
    assert "stop revocation_try_again:uni cantina" in rules(hooks)
    assert node.app.state.readiness()["revocation_try_again"] == []
    later = time.time() + crl_module.CRL_AGE_MOST + 60  # stale: issued longer ago than the verifier takes
    assert node.app.state.revocations.failing(later) == {"cantina|uni": True}


@pytest.mark.parametrize("reason", [x509.ReasonFlags.superseded, x509.ReasonFlags.certificate_hold, None])
def test_an_old_card_under_a_revoked_certificate_stops_nothing(tmp_path: Path, reason: Any) -> None:
    """H1: a CA revokes an issuer's old signing certificate as a matter of course. Every honest holder of a card
    under it starts issuer_certificate_revoked by presenting it; that is an alert only, so it never stops the
    service, not after hours unconfirmed and not while the operator is away."""
    root = authority("Test root")
    old = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, old, quiet(root), hooks=hooks)
    card = Card(old)
    entry = [(x509.CRLReason(reason), False)] if reason is not None else []
    node.crls[CRL] = shaped(root, revoked=[old[0]], entry=entry)
    node.run(card)
    node.refresh()
    guard = node.app.state.guard
    guard.absence_on(dt.datetime.now(ZoneInfo("Europe/Lisbon")).date() + dt.timedelta(days=3), time.time())
    for _ in range(3):
        assert outcome(node.run(card)) == "open, unlisted 1"
    node.app.state.look()
    assert "start issuer_certificate_revoked:uni cantina" in rules(hooks)
    assert guard.unconfirmed() == [] and guard.stopped() is None
    node.app.state.look(time.time() + 5 * 3600)
    assert guard.stopped() is None


def partition(by: Made, url: str, number: int, this: dt.datetime, revoked: Sequence[x509.Certificate] = ()) -> bytes:
    """A CRL of one partition: an issuing distribution point that names url."""
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(by[0].subject)
        .last_update(this)
        .next_update(this + dt.timedelta(days=7))
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(
            x509.IssuingDistributionPoint(
                [x509.UniformResourceIdentifier(url)], None, False, False, None, False, False
            ),
            critical=True,
        )
    )
    for cert in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(this).build()
        )
    return builder.sign(by[1], hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_a_crl_of_another_scope_cannot_take_a_revocation_back(tmp_path: Path) -> None:
    """M1 of the third review (its c03): a CA partitions its CRLs (each names its URL, numbered 100, 101, ...) and
    also publishes a complete CRL with no issuing distribution point (900, ...). Someone on the path to a partition's
    plain-http URL serves the complete CRL of six days ago, numbered above the partition's. Both scopes are valid at
    that point, and CRL numbers are never compared across them: what refuses it is its thisUpdate, earlier than the
    one held there (revocation_list_rolled_back), and the card stays revoked; the CA's honest partition CRL is taken
    afterwards."""
    url = "http://crl.ca.test/part-7.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    served: dict[str, bytes | None] = {}
    revocations = Revocations(_memory(), served.get)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    now = time.time()
    served[url] = partition(inter, url, 100, now_utc() - dt.timedelta(hours=2))
    revocations.state(chain, anchors, now, "p|e")
    (point_,) = revocations.points()
    assert revocations.refresh_one(point_, now) and revocations.state(chain, anchors, now, "p|e") == "good"
    served[url] = partition(inter, url, 101, now_utc() - dt.timedelta(minutes=5), [leaf[0]])
    assert revocations.refresh_one(point_, now + 60)
    assert revocations.state(chain, anchors, now + 60, "p|e") == "revoked"
    week = dt.timedelta(days=7)
    served[url] = revocation_list(inter, [], 900, now_utc() - dt.timedelta(days=6), after=week)  # complete, no IDP
    assert revocations.refresh_one(point_, now + 120) is False
    assert revocations.state(chain, anchors, now + 120, "p|e") == "revoked"
    assert revocations.troubled("rolled_back") == {crl_module.rule_of(url, "rolled_back"): True}
    assert revocations.down() == {crl_module.rule_of(url): False}, "not a host that is down"
    # A process that starts again holds no CRL in memory: the thisUpdate kept in the store refuses it all the same.
    again = Revocations(revocations.store, served.get)
    again.state(chain, anchors, now + 150, "p|e")
    assert again.refresh_one(point_, now + 150) is False
    assert again.troubled("rolled_back") == {crl_module.rule_of(url, "rolled_back"): True}
    again.close()
    served[url] = partition(inter, url, 102, now_utc(), [leaf[0]])
    assert revocations.refresh_one(point_, now + 180), "the CA's own next partition CRL is taken"
    revocations.close()


def test_crl_forget_wins_over_a_refresh_under_way(tmp_path: Path) -> None:
    """I4 of the fourth review: the operator's `crl forget` comes while a refresh of that point is fetching. The
    refresh keeps nothing (no CRL held, no floor written back from what was forgotten); the next one, after the
    process took the forget, is taken as on a first sight."""
    url = "http://crl.ca.test/ca.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    digest = crl_module.rule_of(url).partition(":")[2]
    store = _memory()
    revocations: Revocations
    forgetting = [False]

    def fetch(asked: str) -> bytes:
        if forgetting[0]:
            forgetting[0] = False
            Revocations(store, fetch).forget(digest)  # the command, from its own process, meanwhile
        return revocation_list(inter, [], 5000)

    revocations = Revocations(store, fetch)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    now = time.time()
    revocations.state(chain, anchors, now, "p|e")
    (point_,) = revocations.points()
    forgetting[0] = True
    assert revocations.refresh_one(point_, now) is False
    assert store.items("crlfloor") == [] and store.items("crl") == []
    assert revocations.state(chain, anchors, now, "p|e") != "good"
    revocations.refresh()  # the next tick takes the forget, then fetches
    assert revocations.state(chain, anchors, time.time(), "p|e") == "good"
    assert revocations.floor(point_) is not None and revocations.floor(point_)[0] == 5000  # type: ignore[index]
    revocations.close()


def test_crl_forget_wins_however_late_in_a_refresh_it_comes(tmp_path: Path) -> None:
    """I6 of the fifth review, and the rest of the name above: the forget is taken by this very process (its tick)
    after a refresh began, and that refresh keeps nothing; and another process takes the forget and the CA's new
    CRL while this one's stale refresh is under way: the stale refresh keeps nothing and takes nothing away of what
    the other wrote."""
    url = "http://crl.ca.test/ca.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    digest = crl_module.rule_of(url).partition(":")[2]
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    store = _memory()
    now = time.time()
    first = Revocations(store, lambda asked: revocation_list(inter, [], 5000))
    first.state(chain, anchors, now, "p|e")
    (point_,) = first.points()
    assert first.refresh_one(point_, now)
    first.close()
    during: list[Callable[[], None]] = []

    def fetch(asked: str) -> bytes:
        while during:
            during.pop()()
        return revocation_list(inter, [], 5000)

    revocations = Revocations(store, fetch)
    revocations.state(chain, anchors, now, "p|e")

    # (a) taken by this process's own tick while the refresh fetched: its epoch moved.
    def own_tick() -> None:
        Revocations(store, fetch).forget(digest)
        revocations.tick()

    during.append(own_tick)
    assert revocations.refresh_one(point_, now + 1) is False
    revocations.refresh()
    # (b) another process takes the forget and the CA's renumbered CRL meanwhile.
    other = Revocations(store, lambda asked: revocation_list(inter, [], 7))

    def elsewhere() -> None:
        other.forget(digest)
        other.state(chain, anchors, now + 2, "p|e")
        other.refresh()

    during.append(elsewhere)
    assert revocations.refresh_one(point_, now + 2) is False, "this one had not taken the forget yet"
    assert revocations.floor(point_) == other.floor(point_) and other.floor(point_)[0] == 7  # type: ignore[index]
    revocations.close()
    other.close()


def test_two_processes_racing_on_a_point_never_put_a_lower_floor_back(tmp_path: Path) -> None:
    """L3 of the fifth review (its c02): two processes over one store refresh one point. B fetches an older CRL n1
    (through someone on the path) and reads the floors; A takes n2, which lists the revoked leaf, at that very
    moment. The floors are read and written in one transaction: A's waits for B's, then sees B's floors and puts
    its newer ones; the floors never go back to n1, and a process that starts afterwards says revoked."""
    import threading

    url = "http://crl.ca.test/ca.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    n1 = revocation_list(inter, [], 10, now_utc() - dt.timedelta(hours=2))
    n2 = revocation_list(inter, [leaf[0]], 11, now_utc() - dt.timedelta(minutes=5))
    store = _memory()
    now = time.time()
    a = Revocations(store, lambda asked: n2)
    b = Revocations(store, lambda asked: n1)
    for each in (a, b):
        each.state(chain, anchors, now, "p|e")
    (point_,) = a.points()
    real_get = store.get
    racing: list[threading.Thread] = []

    def get(ns: str, key: str) -> Any:
        if ns == "crlfloor" and not racing and threading.current_thread() is threading.main_thread():
            racing.append(threading.Thread(target=a.refresh_one, args=(point_, now)))
            racing[0].start()
            racing[0].join(0.3)  # A tries to write now: it waits for B's transaction
        return real_get(ns, key)

    store.get = get
    assert b.refresh_one(point_, now), "B, alone in its transaction, takes n1 (nothing newer was there)"
    racing[0].join()
    assert a.floor(point_) == crl_module.order(x509.load_der_x509_crl(n2))
    c = Revocations(store, lambda asked: n1)  # a process that starts afterwards; the path still serves n1
    c.state(chain, anchors, now + 5, "p|e")
    assert c.state(chain, anchors, now + 5, "p|e") == "revoked"
    assert c.refresh_one(point_, now + 10) is False and c.troubled("rolled_back")
    for each in (a, b, c):
        each.close()


def test_a_complete_crl_is_one_sequence_for_every_point_of_its_issuer(tmp_path: Path) -> None:
    """L4 of the fifth review (its c01 §1): the CA partitions its CRLs and also publishes a complete one. The node
    holds the complete CRL 510 at point A, which lists leaf B (revoked yesterday). A revoked card in partition B, a
    URL never seen here, is presented, and someone on the path to B serves the complete CRL 500 of five days ago.
    Leaf B is revoked at once (the complete CRL held at A lists it), and B refuses 500: the complete CRL's floor is
    the issuer's."""
    part_a, part_b = "http://crl.ca.test/part-7.crl", "http://crl.ca.test/part-8.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf_a, leaf_b = signer(inter, crl=part_a), signer(inter, crl=part_b)
    old = revocation_list(inter, [], 500, now_utc() - dt.timedelta(days=5), after=dt.timedelta(days=8))
    new = revocation_list(inter, [leaf_b[0]], 510, now_utc() - dt.timedelta(minutes=10))
    served = {part_a: new, part_b: old}
    revocations = Revocations(_memory(), served.get)
    anchors, now = [root[0]], time.time()
    a_chain, b_chain = [leaf_a[0], inter[0]], [leaf_b[0], inter[0]]
    revocations.state(a_chain, anchors, now, "p|e")
    (point_a,) = revocations.points()
    assert revocations.refresh_one(point_a, now) and revocations.state(a_chain, anchors, now, "p|e") == "good"
    assert revocations.state(b_chain, anchors, now + 1, "p|e") == "revoked", "before B was ever fetched"
    point_b = next(point for point in revocations.points() if point[0] == part_b)
    assert revocations.refresh_one(point_b, now + 2) is False
    assert revocations.troubled("rolled_back")[crl_module.rule_of(part_b, "rolled_back")] is True
    assert revocations.state(b_chain, anchors, now + 3, "p|e") == "revoked"
    revocations.close()


def test_a_crl_of_the_other_scope_issued_at_the_same_moment_does_not_replace_the_one_held(tmp_path: Path) -> None:
    """I1 of the fifth review: the held partition CRL lists the leaf; a complete CRL with the same thisUpdate that
    does not list it is refused (a tie keeps the one held, and never takes away a certificate it lists)."""
    url = "http://crl.ca.test/part-7.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    moment = now_utc().replace(microsecond=0) - dt.timedelta(minutes=30)
    served = {url: partition(inter, url, 101, moment, [leaf[0]])}
    revocations = Revocations(_memory(), served.get)
    now = time.time()
    revocations.state(chain, anchors, now, "p|e")
    (point_,) = revocations.points()
    assert revocations.refresh_one(point_, now) and revocations.state(chain, anchors, now, "p|e") == "revoked"
    served[url] = revocation_list(inter, [], 900, moment, after=dt.timedelta(days=7))
    assert revocations.refresh_one(point_, now + 60) is False
    assert revocations.state(chain, anchors, now + 60, "p|e") == "revoked"
    revocations.close()


def test_forgetting_a_point_leaves_a_point_whose_url_begins_with_it(tmp_path: Path) -> None:
    """I5 of the fifth review: the floors of a point are found by a fixed-length digest of its URL, never by a
    prefix of the URL itself: forgetting http://crl.ca.test/a.crl leaves the partition floor of a point whose URL
    is that one followed by `|x`."""
    first, second = "http://crl.ca.test/a.crl", "http://crl.ca.test/a.crl|x"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaves = {url: signer(inter, crl=url) for url in (first, second)}
    moment = now_utc() - dt.timedelta(minutes=5)
    served = {url: partition(inter, url, 40, moment) for url in (first, second)}
    revocations = Revocations(_memory(), served.get)
    now = time.time()
    for leaf in leaves.values():
        revocations.state([leaf[0], inter[0]], [root[0]], now, "p|e")
    points = {point[0]: point for point in revocations.points()}
    scope = crl_module.scope_of(x509.load_der_x509_crl(served[second]))
    for point in points.values():
        assert revocations.refresh_one(point, now)
    revocations.forget(crl_module.rule_of(first).partition(":")[2])
    assert revocations.floor(points[second], scope) is not None and revocations.latest(points[second]) is not None
    assert revocations.latest(points[first]) is None
    revocations.close()


def test_a_crl_of_either_scope_is_taken_at_first_sight_and_the_ca_s_next_one_after_it(tmp_path: Path) -> None:
    """L2 of the fourth review (its c01): on the first sight of a partition's point, someone on the path serves the
    CA's complete CRL (no issuing distribution point). Both scopes are valid for a certificate that names that URL,
    and nothing pins the point to the first: the CA's own next partition CRL, issued after it, is taken at the next
    refresh, without `crl forget`. One whose issuing distribution point names no URL is of no point's scope:
    revocation_list_scope."""
    url = "http://crl.ca.test/part1.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    served: dict[str, bytes | None] = {}
    revocations = Revocations(_memory(), served.get)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    now = time.time()
    week = dt.timedelta(days=8)
    served[url] = revocation_list(inter, [], 900, now_utc() - dt.timedelta(minutes=5), after=week)  # complete
    revocations.state(chain, anchors, now, "p|e")
    (point_,) = revocations.points()
    assert revocations.refresh_one(point_, now) and revocations.state(chain, anchors, now, "p|e") == "good"
    served[url] = partition(inter, url, 101, now_utc() + dt.timedelta(minutes=1), [leaf[0]])
    assert revocations.refresh_one(point_, now + 3600), "the CA's own partition CRL, issued after it"
    assert revocations.state(chain, anchors, now + 3600, "p|e") == "revoked"
    assert revocations.troubled("scope") == {crl_module.rule_of(url, "scope"): False}
    nameless = x509.IssuingDistributionPoint(None, None, False, True, None, False, False)  # the CA's certs only
    served[url] = shaped(inter, [(nameless, True)], number=102)
    assert revocations.refresh_one(point_, now + 7200) is False
    assert revocations.troubled("scope") == {crl_module.rule_of(url, "scope"): True}
    assert revocations.state(chain, anchors, now + 7200, "p|e") == "revoked", "what was held stays"
    revocations.close()


def test_a_held_crl_served_again_is_frozen_no_longer_than_crl_age_most(tmp_path: Path) -> None:
    """L1 of the third review (its c01): someone on the path keeps serving the CRL the verifier holds, hiding the CA's
    next one. Every refresh succeeds (MAX_AGE bounds only a host that is down); the limit that bites is
    CRL_AGE_MOST after the held CRL's thisUpdate (or its nextUpdate, if sooner): past it, stale."""
    url = "http://crl.ca.test/ca.crl"
    root = authority("Root")
    inter = authority("Issuing CA", root)
    leaf = signer(inter, crl=url)
    held = revocation_list(inter, [], number=10, this=now_utc() - dt.timedelta(minutes=5), after=dt.timedelta(days=9))
    revocations = Revocations(_memory(), lambda served: held)
    chain, anchors = [leaf[0], inter[0]], [root[0]]
    now = time.time()
    revocations.state(chain, anchors, now, "p|e")
    (point_,) = revocations.points()
    for hours in (0, 25, 6 * 24, 7 * 24 - 1):
        at = now + hours * 3600
        assert revocations.refresh_one(point_, at)
        assert revocations.state(chain, anchors, at, "p|e") == "good", hours
    at = now + 7 * 24 * 3600 + 60
    assert revocations.refresh_one(point_, at) is False
    assert revocations.state(chain, anchors, at, "p|e") == "stale"
    revocations.close()


def test_a_crl_below_the_floor_is_told_as_rolled_back_and_the_operator_can_forget_the_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """L2 of the third review: a CA whose CRL numbering went back (a new CRL signer, a migration) is refused below
    the floor with its own alert, revocation_list_rolled_back, not down; once the CA confirms it, `crl forget
    <digest>` clears that point's floor and held CRL (logged, with a change line to the parties that use it), and
    the CA's CRL is taken as on a first sight."""
    root = authority("Test root")
    leaf = signer(root)
    hooks = Hooks()
    node = Node(tmp_path, root, leaf, quiet(root), hooks=hooks)
    card = Card(leaf)
    node.crls[CRL] = revocation_list(root, number=5000)
    node.run(card)
    node.refresh()
    assert outcome(node.run(card)) == "accepted"
    node.crls[CRL] = revocation_list(root, number=1)
    node.refresh()
    node.app.state.look()
    said = rules(hooks)
    digest = crl_module.rule_of(CRL).partition(":")[2]
    assert (
        f"start revocation_list_rolled_back:{digest} -" in said and f"start revocation_list_down:{digest} -" not in said
    )
    owners = node.app.state.revocations.forget(digest)
    assert owners == ["cantina|uni"]
    node.app.state.revocations.refresh()
    floor = node.app.state.revocations.floor(node.app.state.revocations.points()[0])
    assert floor is not None and floor[0] == 1, "the CA's renumbered CRL is taken as on a first sight"
    assert outcome(node.run(card)) == "accepted"
