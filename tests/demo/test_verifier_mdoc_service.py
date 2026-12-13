"""An mdoc presented to a party through the verifier (src/cunho_verifier/app.py with mdoc.py): the party file's
mdoc entries and queries, the request a wallet is sent for them (DCQL mso_mdoc, OpenID4VP 1.0 B.2), the verdict in
the shape an SD-JWT VC's has, and the answers that end nothing: a DeviceResponse replayed into another session or to
another party, and a credential of the other format than the query asks."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.wallet as wallet
from cunho.jose import b64u, b64u_decode, thumbprint
from cunho.service import Issuer
from cunho_verifier import mdoc
from cunho_verifier.app import Settings, create_app
from cunho_verifier.parties import Parties, PartiesError
from eudi_probe import jwe
from tests.demo.test_verifier import VCT, Issued, b64d, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_mdoc import DOCTYPE, Held
from tests.demo.test_verifier_mdoc_hostile import broken_name
from tests.demo.test_verifier_parties import (
    CLAIMS,
    KEY,
    LIST,
    OTHER_KEY,
    bearer,
    issuer,
    party,
    write_parties,
)
from tests.engine.helpers import ANNEX_B_CRL, ISSUER, Pki, Wallet, certificate, crl, pem
from tests.engine.test_mdoc import IBAN_NS, mdoc_settings

MDOC_CLAIMS = ["iban", "currency"]
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
CRL_URL = "https://issuer.test/iaca.crl"  # ANNEX_B_CRL's point


def mdoc_entry(**overrides: Any) -> dict[str, Any]:
    """The test IACA's entry, as an operator records an mdoc issuer: its roots are the IACA, its status lists are
    signed under the issuer's other root (status.anchors), by the certificate that carries issuer.test."""
    entry = {
        "id": "iaca",
        "class": "eaa",
        "format": "mso_mdoc",
        "anchors": "iaca.pem",
        "types": [DOCTYPE],
        "eku": [],
        "sample": "mdoc-sample.txt",
        "status": {"lists": [LIST], "anchors": "roots.pem", "signers": ["status.issuer.test"], "max_issued_age": 86400},
    }
    return entry | overrides


def mdoc_query(**overrides: Any) -> dict[str, Any]:
    query = {
        "format": "mso_mdoc",
        "doctype": DOCTYPE,
        "namespace": IBAN_NS,
        "claims": MDOC_CLAIMS,
        "issuers": ["iaca"],
        "max_status_age": 600,
    }
    return query | overrides


def bank(party_id: str = "banco", key: str = KEY, **overrides: Any) -> dict[str, Any]:
    """A party that asks for the IBAN as an mdoc, beside the student card as an SD-JWT VC."""
    made = party(party_id, key, registered=[*CLAIMS, *MDOC_CLAIMS])
    made["issuers"] = [*made["issuers"], mdoc_entry()]
    made["queries"] = {**made["queries"], "iban": mdoc_query()}
    return made | overrides


def with_entry(**overrides: Any) -> dict[str, Any]:
    """The bank with its mdoc entry changed."""
    return bank(issuers=[issuer(), mdoc_entry(**overrides)])


@dataclass
class Authority:
    """An issuing authority of the tests' own: its IACA, and a document signer under it that names the IACA's CRL
    (ISO/IEC 18013-5 Table B.3), so the verifier's CRL code judges it as it judges an SD-JWT VC issuer's chain."""

    folder: Path
    iaca: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    signer: x509.Certificate

    def crl(self, revoked: list[x509.Certificate] | None = None) -> bytes:
        return x509.load_pem_x509_crl(crl(self.iaca, self.key, revoked)).public_bytes(serialization.Encoding.DER)


@pytest.fixture
def authority(tmp_path: Path) -> Authority:
    key, signer_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"), x509.NameAttribute(NameOID.COMMON_NAME, "IACA")])
    root = certificate("IACA", key, ca=True, path_length=0, name=name, annex_b=True)
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    signer = certificate(
        "Document Signer", signer_key, (root, key), annex_b=True, extensions=[(purpose, True), (ANNEX_B_CRL, False)]
    )
    folder = tmp_path / "authority"
    folder.mkdir()
    (folder / "iaca.pem").write_bytes(pem(root))
    (folder / "ds.pem").write_bytes(pem(signer) + pem(root))
    (folder / "ds.key").write_bytes(
        signer_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return Authority(folder, root, key, signer)


@pytest.fixture
def held(
    make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki, authority: Authority
) -> Held:
    files = {
        "mdoc_signing_key": authority.folder / "ds.key",
        "mdoc_signing_chain": authority.folder / "ds.pem",
        "mdoc_trust_anchors": authority.folder / "iaca.pem",
    }
    issuer = make_issuer(**mdoc_settings(pki, **files), status_revocation_jitter=0)
    return Held(issuer, wallet_for(issuer))


def conf(folder: Path, pki: Pki, held: Held, *parties: dict[str, Any]) -> Path:
    path = write_parties(folder, pki, *parties)
    (folder / "iaca.pem").write_bytes(held_root(held).read_bytes())
    (folder / "mdoc-sample.txt").write_text(held.credential)
    return path


def held_root(held: Held) -> Path:
    found = held.issuer.settings.mdoc_trust_anchors
    assert found is not None
    return found


class Node:
    """The verifier serving the parties file: status lists read from the issuer under test, CRLs from crls, on the
    issuer's clock; refresh() is what its refresher does every second beside a real server."""

    def __init__(self, tmp_path: Path, parties: Path, held: Held, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(module.time, "time", held.issuer.time)
        self.crls: dict[str, bytes] = {}

        def fetch_list(uri: str) -> str | None:
            got = held.wallet.client.get(uri.removeprefix(ISSUER))
            return got.text if got.status_code == 200 else None

        def fetch_cwt(uri: str) -> bytes | None:
            got = held.wallet.client.get(uri.removeprefix(ISSUER), headers={"Accept": "application/statuslist+cwt"})
            return got.content if got.status_code == 200 else None

        settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, parties)
        self.app = create_app(settings, fetch_list=fetch_list, fetch_crl=self.crls.get, fetch_cwt_list=fetch_cwt)
        self.client = TestClient(self.app)

    def refresh(self) -> None:
        self.app.state.statuses.refresh()
        self.app.state.revocations.refresh()
        self.app.state.statuses.refresh()


@pytest.fixture
def node_for(
    tmp_path: Path, pki: Pki, held: Held, authority: Authority, monkeypatch: pytest.MonkeyPatch
) -> Callable[..., Node]:
    def make(*parties: dict[str, Any], first_crl: bytes | None = None) -> Node:
        node = Node(tmp_path, conf(tmp_path / "conf", pki, held, *(parties or (bank(),))), held, monkeypatch)
        node.crls[CRL_URL] = authority.crl() if first_crl is None else first_crl
        node.refresh()
        # The document signer's CRL distribution point is learned from the first chain that names it (crl.py):
        # that first answer is try_again, and the refresher fetches the point at once.
        made = start(node.client)  # (the party banco is in every file here)
        request = request_of(node.client, made["link"])
        assert post(node.client, request, presented_for(held, request)).status_code == 200
        assert read_verdict(node.client, made)["code"] == "status_unavailable"
        node.refresh()
        return node

    return make


def request_of(client: TestClient, link: str) -> dict[str, Any]:
    request_uri = parse_qs(urlsplit(link).query)["request_uri"][0]
    found: dict[str, Any] = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
    return found


def presented_for(held: Held, request: dict[str, Any], **overrides: Any) -> str:
    """What a wallet presents for request: the items asked, signed by the device over that request's session."""
    enc = request["client_metadata"]["jwks"]["keys"][0]
    kwargs = {
        "client_id": request["client_id"],
        "nonce": request["nonce"],
        "thumbprint": b64u_decode(thumbprint(enc)),
        "response_uri": request["response_uri"],
        "wanted": {IBAN_NS: MDOC_CLAIMS},
        **overrides,
    }
    return held.present(**kwargs)


def post(client: TestClient, request: dict[str, Any], presentation: str) -> Any:
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = {"vp_token": {"card": [presentation]}, "state": request["state"]}
    sealed = jwe.encrypt(json.dumps(plain).encode(), enc, "A128GCM", kid=enc["kid"])
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=FORM)


def start(client: TestClient, party_id: str = "banco", key: str = KEY, query: str = "iban") -> dict[str, Any]:
    started = client.post(f"/v1/parties/{party_id}/requests", json={"query": query}, headers=bearer(key))
    assert started.status_code == 201, started.text
    made: dict[str, Any] = started.json()
    return made


def read_verdict(client: TestClient, made: dict[str, Any], party_id: str = "banco", key: str = KEY) -> Any:
    return client.get(f"/v1/parties/{party_id}/requests/{made['id']}", headers=bearer(key)).json()


def test_an_mdoc_is_asked_by_its_doctype_and_accepted_in_the_shape_of_an_sd_jwt_vc(
    held: Held, node_for: Callable[..., Node], capfd: pytest.CaptureFixture[str]
) -> None:
    client = node_for().client
    made = start(client)
    request = request_of(client, made["link"])
    # OpenID4VP 1.0 B.2.3: the doctype_value, and each claim as [namespace, element].
    [card] = request["dcql_query"]["credentials"]
    assert card["format"] == "mso_mdoc" and card["meta"] == {"doctype_value": DOCTYPE}
    assert [c["path"] for c in card["claims"]] == [[IBAN_NS, name] for name in MDOC_CLAIMS]
    assert card["trusted_authorities"][0]["type"] == "aki"
    formats = request["client_metadata"]["vp_formats_supported"]
    assert formats["mso_mdoc"] == {"issuerauth_alg_values": [-7, -9, -35, -36], "deviceauth_alg_values": [-7, -9]}
    assert request["response_mode"] == "direct_post.jwt"
    assert post(client, request, presented_for(held, request)).status_code == 200
    described = client.get("/v1/parties/banco", headers=bearer(KEY)).json()["queries"]["iban"]
    assert described == {
        "format": "mso_mdoc",
        "doctype": DOCTYPE,
        "namespace": IBAN_NS,
        "claims": [[IBAN_NS, name] for name in MDOC_CLAIMS],
        "equal": {},
        "dates": [],
    }
    assert read_verdict(client, made) == {
        "state": "accepted",
        "claims": {IBAN_NS: {"iban": "PT50000201231234567890154", "currency": "EUR"}},
        "issuer": "iaca",
        "issuer_id": "iaca",
    }
    # The log says what happened, never what was shown.
    said = capfd.readouterr()
    assert "accepted" in said.out + said.err
    assert "PT50000201231234567890154" not in said.out + said.err and "EUR" not in said.out + said.err


def test_a_revoked_mdoc_is_refused_by_its_status_list(held: Held, node_for: Callable[..., Node]) -> None:
    revoked = held.wallet.admin("revocations", {"subject_ref": held.subject_ref, "reason": "user_request"})
    assert revoked.status_code == 200, revoked.text
    held.wallet.clock.now += held.issuer.settings.status_publish_interval
    client = node_for().client
    made = start(client)
    request = request_of(client, made["link"])
    assert post(client, request, presented_for(held, request)).status_code == 200
    said = read_verdict(client, made)
    assert (said["state"], said["code"]) == ("refused", "revoked")


def test_a_document_signer_its_iaca_revoked_signs_nothing(
    held: Held, authority: Authority, node_for: Callable[..., Node]
) -> None:
    """The document signer's chain is judged by the CRL code the SD-JWT VC's is (crl.py): the IACA's CRL lists it,
    and its mdocs are cards from an issuer not listed, and the operator is told by entry."""
    node = node_for()
    node.crls[CRL_URL] = authority.crl([authority.signer])
    node.app.state.revocations.refresh()
    client = node.client
    made = start(client)
    request = request_of(client, made["link"])
    assert post(client, request, presented_for(held, request)).status_code == 400
    assert read_verdict(client, made) == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}


def test_a_crl_not_signed_by_the_iaca_says_nothing(
    held: Held, authority: Authority, node_for: Callable[..., Node]
) -> None:
    """With x5chain holding the document signer alone, its CRL is still checked for its signature. A CRL at the
    document signer's point signed by another key is refused, and its cards are try_again, never accepted."""
    stranger = ec.generate_private_key(ec.SECP256R1())
    forged_crl = x509.load_pem_x509_crl(crl(authority.iaca, stranger)).public_bytes(serialization.Encoding.DER)
    client = node_for(first_crl=forged_crl).client
    made = start(client)
    request = request_of(client, made["link"])
    assert post(client, request, presented_for(held, request)).status_code == 200
    said = read_verdict(client, made)
    assert (said["state"], said["code"]) == ("try_again", "status_unavailable")


def test_a_device_response_replayed_into_another_session_or_party_ends_nothing(
    held: Held, node_for: Callable[..., Node]
) -> None:
    """An answer reused for another session is refused. Each session's transcript is its own nonce, its own
    response_uri and its own encryption key, so a DeviceResponse made for one is a key_binding hint at another, of
    the same party or of another; and the session it was made for takes it once."""
    client = node_for(bank(), bank("loja", OTHER_KEY)).client
    first = start(client)
    first_request = request_of(client, first["link"])
    presentation = presented_for(held, first_request)
    others = []
    for party_id, key in (("banco", KEY), ("loja", OTHER_KEY)):
        other = start(client, party_id, key)
        others.append(request_of(client, other["link"]))
        assert post(client, others[-1], presentation).status_code == 400
        assert read_verdict(client, other, party_id, key) == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 0}
    # Made with another session's nonce, or encrypted to another session's key: refused at the first too.
    assert post(client, first_request, presented_for(held, first_request, nonce=others[0]["nonce"])).status_code == 400
    elsewhere = b64u_decode(thumbprint(others[0]["client_metadata"]["jwks"]["keys"][0]))
    assert post(client, first_request, presented_for(held, first_request, thumbprint=elsewhere)).status_code == 400
    assert post(client, first_request, presentation).status_code == 200
    assert read_verdict(client, first)["state"] == "accepted"
    assert post(client, first_request, presentation).status_code != 200  # the session took its one answer


def test_a_credential_of_the_other_format_than_asked_ends_nothing(
    held: Held,
    issued: Issued,  # noqa: F811
    node_for: Callable[..., Node],
) -> None:
    """The format is never the one the wallet names; it is the query's: an SD-JWT VC where an mdoc is asked, and an
    mdoc where an SD-JWT VC is, are each malformed answers."""
    client = node_for().client
    made = start(client)
    request = request_of(client, made["link"])
    sd_jwt = issued.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
    assert post(client, request, sd_jwt).status_code == 400
    card = start(client, query="student-card")
    card_request = request_of(client, card["link"])
    assert card_request["dcql_query"]["credentials"][0]["format"] == "dc+sd-jwt"
    assert post(client, card_request, presented_for(held, card_request)).status_code == 400
    for session in (made, card):
        assert read_verdict(client, session) == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 0}


def test_an_mdoc_entry_and_query_are_checked_when_the_file_loads(held: Held, pki: Pki, tmp_path: Path) -> None:
    good = conf(tmp_path / "good", pki, held, bank())
    loaded = Parties(good).current()["banco"]
    assert loaded.queries["iban"].format == "mso_mdoc" and loaded.queries["iban"].namespace == IBAN_NS
    assert loaded.issuers["iaca"].list_roots == (pki.issuer_ca,)
    # A PID provider's entry loads, in a live deployment as in any other: the class is the operator's record, and
    # what a party may ask is its registered list.
    with pytest.raises(PartiesError, match="country must say which country's PID provider this is"):
        Parties(conf(tmp_path / "pid-nowhere", pki, held, with_entry(**{"class": "pid"})))
    pid = with_entry(**{"class": "pid", "country": "PT"})
    with pytest.raises(PartiesError, match="a PID's claims are registered typed"):
        Parties(conf(tmp_path / "pid-names", pki, held, pid))
    typed = [{"format": "mso_mdoc", "type": DOCTYPE, "path": [IBAN_NS, name]} for name in MDOC_CLAIMS]
    Parties(conf(tmp_path / "pid", pki, held, pid | {"registered": [*CLAIMS, *typed]}))
    # An SD-JWT VC type may be a URN, as the PID's is; a URN in upper case, or of another scheme, is not.
    urn = bank(issuers=[issuer(types=["urn:eudi:pid:1", VCT]), mdoc_entry()])
    Parties(conf(tmp_path / "urn", pki, held, urn))
    wrong: list[tuple[dict[str, Any], str]] = [
        (
            bank(queries={"iban": mdoc_query(issuers=["universidade"])}),
            "does not grant this credential type and format",
        ),
        (bank(queries={"iban": mdoc_query(doctype="https://foaap.app/vct/student-card/1")}), "document type"),
        (bank(queries={"iban": mdoc_query(vct=DOCTYPE)}), "unknown fields: vct"),
        (bank(queries={"iban": mdoc_query(namespace="")}), "namespace"),
        (bank(queries={"iban": mdoc_query(format="jwt_vc_json")}), "format must be one of"),
        (bank(issuers=[issuer(types=["URN:eudi:pid:1", VCT]), mdoc_entry()]), "https URL"),
        (bank(issuers=[issuer(types=["tag:eudi,pid", VCT]), mdoc_entry()]), "https URL"),
        (with_entry(format="ldp_vc"), "format must be one of"),
        (with_entry(types=["https://foaap.app/vct/student-card/1"]), "document type"),
        (with_entry(sample="sample.txt"), "not an mdoc's IssuerSigned"),
        (with_entry(anchors="roots.pem"), "not the entry's"),
        (with_entry(name="issuer.test"), "not the entry's"),
        (with_entry(types=["org.iso.18013.5.1.mDL"]), "document type the entry grants"),
        (with_entry(status={"lists": [LIST], "max_issued_age": 600}), "signers must name"),
        (with_entry(**{"class": "nothing"}), "class must be one of"),
        (bank(issuers=[issuer(), mdoc_entry(), mdoc_entry(id="again")]), "same issuer"),
        (with_entry(iss="https://issuer.test"), "unknown fields: iss"),  # an mdoc has no iss
    ]
    for number, (value, said) in enumerate(wrong):
        with pytest.raises(PartiesError, match=said):
            Parties(conf(tmp_path / f"wrong-{number}", pki, held, value))


def test_the_simulated_wallet_presents_an_mdoc_and_shares_less(held: Held, node_for: Callable[..., Node]) -> None:
    """python -m cunho_verifier.wallet with an mdoc (its IssuerSigned, as the issuer gave it): it reads the
    mso_mdoc query, presents the items asked for, and with --only fewer of them."""
    client = node_for().client
    now, holder = held.now(), held.holder.private
    made = start(client)
    shown = wallet.run(made["link"], "", holder, client, show=True, now=now, trust_any=True)
    assert (shown.asked.format, shown.asked.vct, shown.asked.namespace) == ("mso_mdoc", (DOCTYPE,), IBAN_NS)
    assert shown.asked.claims == tuple(f"{IBAN_NS}/{name}" for name in MDOC_CLAIMS)
    done = wallet.run(made["link"], held.credential, holder, client, now=now, trust_any=True)
    assert (done.status, read_verdict(client, made)["state"]) == (200, "accepted")
    less = start(client)
    assert (
        wallet.run(less["link"], held.credential, holder, client, now=now, trust_any=True, only=["iban"]).status == 200
    )
    said = read_verdict(client, less)
    assert (said["state"], said["code"]) == ("refused", "claims")
    with pytest.raises(wallet.WalletError, match="not an mdoc"):
        wallet.present("not an mdoc", holder, shown.asked)


def test_a_copied_issuer_signature_raises_no_alert_about_the_issuer(
    held: Held, authority: Authority, node_for: Callable[..., Node], capfd: pytest.CaptureFixture[str]
) -> None:
    """The first attacker's L1, end to end: anyone with the code posts a genuine issuerAuth with the IACA appended to
    x5chain and a device signature of zeros. Before, the party and the operator were told issuer_certificate_ended
    for a healthy entry; now it is a key_binding hint and no alert names the entry. An honest wallet whose issuer
    puts its IACA in x5chain is told as a root carried in the chain (issuer_not_listed, root_in_chain)."""
    client = node_for().client
    capfd.readouterr()
    made = start(client)
    request = request_of(client, made["link"])
    root = authority.iaca.public_bytes(serialization.Encoding.DER)
    parts = mdoc.read(b64u_decode(held.credential))
    parts["issuerAuth"][1][33] = [parts["issuerAuth"][1][33], root]
    with_root = b64u(mdoc.encode(parts))
    honest = presented_for(held, request, credential=with_root)
    response = mdoc.read(b64u_decode(honest))
    response["documents"][0]["deviceSigned"]["deviceAuth"]["deviceSignature"][3] = b"\x00" * 64
    assert post(client, request, b64u(mdoc.encode(response))).status_code == 400
    assert post(client, request, honest).status_code == 400
    said = capfd.readouterr()
    log = said.out + said.err
    assert "hint: key_binding" in log and "hint: issuer_not_listed (root_in_chain)" in log
    assert "issuer_certificate_ended" not in log


def test_f1_a_broken_certificate_is_a_hint_to_the_wallet_never_our_error(
    held: Held, node_for: Callable[..., Node], capfd: pytest.CaptureFixture[str]
) -> None:
    """attack-service.md Finding 1 (f1_proof): 25 sessions, each answered with an mdoc 'issued' by a self-made key
    whose certificate's issuer Name does not parse. Each is a 400 to the wallet, ours stays 0, and no hint_internal
    is raised for the party."""
    client = node_for().client
    capfd.readouterr()
    key = ec.generate_private_key(ec.SECP256R1())
    der = broken_name(key)
    parts = mdoc.read(b64u_decode(held.credential))
    signed = mdoc.encode(["Signature1", parts["issuerAuth"][0], b"", parts["issuerAuth"][2]])
    r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
    parts["issuerAuth"][1] = {33: der}
    parts["issuerAuth"][3] = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    credential = b64u(mdoc.encode(parts))
    for _ in range(25):
        made = start(client)
        request = request_of(client, made["link"])
        assert post(client, request, presented_for(held, request, credential=credential)).status_code == 400
        assert read_verdict(client, made)["ours"] == 0
    said = capfd.readouterr()
    assert "hint_internal" not in said.out + said.err and "hint: internal" not in said.out + said.err
