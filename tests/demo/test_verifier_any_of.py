"""One request, any format (a party's any_of): a wallet answers with the PID as an SD-JWT VC or as an mdoc,
whichever it holds; the answer is held to the query it answers, whole, and the party reads the same claims under
the same names either way."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from cunho.service import Issuer
from cunho_verifier import mdoc, wallet
from cunho_verifier.parties import Parties, PartiesError
from eudi_probe import jwe
from eudi_probe.jose import EcKey
from tests.demo.test_verifier_mdoc_service import CRL_URL, FORM, Authority, Node
from tests.demo.test_verifier_mdoc_vectors import PID_DOCTYPE, PID_MDOC, PID_NS, PID_VCT, issued
from tests.demo.test_verifier_parties import KEY, LIST, bearer, digest, pem
from tests.engine.helpers import ANNEX_B_CRL, ISSUER, PID_CONFIG, Pki, Wallet, certificate
from tests.engine.helpers import pem as cert_pem
from tests.engine.test_mdoc_pid import FULL_PID, pid_settings

SD_CLAIMS = ["family_name", "given_name", "birthdate"]
MDOC_CLAIMS = ["family_name", "given_name", "birth_date"]
NAMES = {
    "family_name": {"pid-sd-jwt": "family_name", "pid-mdoc": "family_name"},
    "given_name": {"pid-sd-jwt": "given_name", "pid-mdoc": [PID_NS, "given_name"]},
    "birthdate": {"pid-sd-jwt": "birthdate", "pid-mdoc": "birth_date"},
}
SAME = {"family_name": "Silva", "given_name": "Ana Maria", "birthdate": "1990-05-17"}


def pid_party(**overrides: Any) -> dict[str, Any]:
    """A bank that identifies a person by the Portuguese PID, in whichever format the person's wallet holds it."""
    typed = [{"format": "dc+sd-jwt", "type": PID_VCT, "path": [claim]} for claim in SD_CLAIMS]
    typed += [{"format": "mso_mdoc", "type": PID_DOCTYPE, "path": [PID_NS, claim]} for claim in MDOC_CLAIMS]
    status = {"lists": [LIST], "signers": ["status.issuer.test"], "max_issued_age": 86400}
    made = {
        "id": "banco",
        "name": "Banco de teste",
        "purpose": "Identificar o cliente",
        "key_sha256": digest(KEY),
        "registered": typed,
        "issuers": [
            {"id": "pid-pt", "class": "pid", "country": "PT", "anchors": "roots.pem", "name": "issuer.test",
             "iss": ISSUER, "types": [PID_VCT], "eku": [], "sample": "pid-sample.txt", "status": status},
            {"id": "pid-pt-mdoc", "class": "pid", "country": "PT", "format": "mso_mdoc", "anchors": "iaca.pem",
             "types": [PID_DOCTYPE], "eku": [], "sample": "pid-mdoc-sample.txt",
             "status": status | {"anchors": "roots.pem"}},
        ],
        "queries": {
            "pid-sd-jwt": {"vct": PID_VCT, "claims": SD_CLAIMS, "issuers": ["pid-pt"], "max_status_age": 600},
            "pid-mdoc": {"format": "mso_mdoc", "doctype": PID_DOCTYPE, "namespace": PID_NS, "claims": MDOC_CLAIMS,
                         "issuers": ["pid-pt-mdoc"], "max_status_age": 600},
        },
        "any_of": {"pid": {"queries": ["pid-sd-jwt", "pid-mdoc"], "claims": NAMES}},
    }  # fmt: skip
    return made | overrides


@pytest.fixture
def authority(tmp_path: Path) -> Authority:
    """A Portuguese issuing authority of the test's own, so that its document signer's CRL can be served."""
    key, signer_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())

    def name(common: str) -> x509.Name:
        return x509.Name(
            [x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"), x509.NameAttribute(NameOID.COMMON_NAME, common)]
        )

    root = certificate("IACA", key, ca=True, path_length=0, name=name("IACA"), annex_b=True)
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    signer = certificate(
        "Document Signer",
        signer_key,
        (root, key),
        annex_b=True,
        name=name("Document Signer"),
        extensions=[(purpose, True), (ANNEX_B_CRL, False)],
    )
    folder = tmp_path / "authority"
    folder.mkdir()
    (folder / "iaca.pem").write_bytes(cert_pem(root))
    (folder / "ds.pem").write_bytes(cert_pem(signer) + cert_pem(root))
    (folder / "ds.key").write_bytes(
        signer_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return Authority(folder, root, key, signer)


class Bank:
    """The verifier serving the bank, the PID provider it reads its lists from, and one person's PID in both
    formats, each on a key of its own."""

    def __init__(
        self, tmp_path: Path, pki: Pki, issuer: Issuer, made: Any, authority: Authority, monkeypatch: Any
    ) -> None:
        self.issuer, self.made = issuer, made
        folder = tmp_path / "conf"
        folder.mkdir()
        (folder / "roots.pem").write_bytes(pem(pki))
        (folder / "iaca.pem").write_bytes((authority.folder / "iaca.pem").read_bytes())
        (folder / "pid-sample.txt").write_text(made[PID_CONFIG][0])
        (folder / "pid-mdoc-sample.txt").write_text(made[PID_MDOC][0])
        self.file = folder / "parties.json"
        self.file.write_text(json.dumps({"parties": [pid_party()]}))
        held = SimpleNamespace(issuer=issuer, wallet=SimpleNamespace(client=made["client"]))
        self.node = Node(tmp_path, self.file, held, monkeypatch)  # type: ignore[arg-type]
        self.node.crls[CRL_URL] = authority.crl()
        self.node.refresh()
        self.client: TestClient = self.node.client

    def start(self, query: str = "pid", status: int = 201) -> dict[str, Any]:
        started = self.client.post("/v1/parties/banco/requests", json={"query": query}, headers=bearer(KEY))
        assert started.status_code == status, started.text
        found: dict[str, Any] = started.json()
        return found

    def request(self, link: str, holds: str | None = None) -> wallet.Asked:
        client_id, request_uri = wallet.read_link(link)
        token = self.client.get(urlsplit(request_uri).path).text
        return wallet.read_request(token, client_id, now=self.issuer.time(), holds=holds)

    def raw(self, link: str) -> dict[str, Any]:
        _, request_uri = wallet.read_link(link)
        body = self.client.get(urlsplit(request_uri).path).text.split(".")[1]
        found: dict[str, Any] = json.loads(wallet.b64u_decode(body))
        return found

    def shown(self, asked: wallet.Asked, config: str) -> str:
        credential, holder = self.made[config]
        return wallet.present(credential, holder.private, asked, now=self.issuer.time())

    def post(self, asked: wallet.Asked, token: dict[str, Any]) -> Any:
        plain = {"vp_token": token, "state": asked.state}
        sealed = jwe.encrypt(json.dumps(plain).encode(), asked.key, "A128GCM", kid=asked.key["kid"])
        return self.client.post(urlsplit(asked.response_uri).path, content=f"response={sealed}", headers=FORM)

    def verdict(self, made: dict[str, Any]) -> dict[str, Any]:
        found: dict[str, Any] = self.client.get(f"/v1/parties/banco/requests/{made['id']}", headers=bearer(KEY)).json()
        return found

    def answer(self, holds: str, config: str, query: str = "pid") -> dict[str, Any]:
        """A wallet that holds the PID in one format answers a request, and the party reads the verdict."""
        made = self.start(query)
        asked = self.request(made["link"], holds)
        assert self.post(asked, {asked.query: [self.shown(asked, config)]}).status_code == 200
        return self.verdict(made)

    def learn_the_crl(self) -> None:
        """The document signer's CRL distribution point is learned from the first chain that names it (crl.py):
        that first answer is try_again, and the refresher then fetches the point."""
        assert self.answer("mso_mdoc", PID_MDOC)["code"] == "status_unavailable"
        self.node.refresh()


@pytest.fixture
def bank(
    make_issuer: Callable[..., Issuer],
    wallet_for: Callable[[Issuer], Wallet],
    pki: Pki,
    authority: Authority,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Bank:
    files = {
        "mdoc_signing_key": authority.folder / "ds.key",
        "mdoc_signing_chain": authority.folder / "ds.pem",
        "mdoc_trust_anchors": authority.folder / "iaca.pem",
    }
    issuer = make_issuer(**pid_settings(pki, **files), status_revocation_jitter=0)
    person = wallet_for(issuer)
    made: dict[str, Any] = dict(issued(person, [PID_MDOC, PID_CONFIG], FULL_PID))
    made["client"] = person.client
    return Bank(tmp_path, pki, issuer, made, authority, monkeypatch)


def test_one_request_offers_the_pid_in_either_format(bank: Bank) -> None:
    made = bank.start()
    request = bank.raw(made["link"])
    first, second = request["dcql_query"]["credentials"]
    assert (first["id"], first["format"], first["meta"]) == ("card1", "dc+sd-jwt", {"vct_values": [PID_VCT]})
    assert (second["id"], second["format"], second["meta"]) == ("card2", "mso_mdoc", {"doctype_value": PID_DOCTYPE})
    assert [claim["path"] for claim in first["claims"]] == [[name] for name in SD_CLAIMS]
    assert [claim["path"] for claim in second["claims"]] == [[PID_NS, name] for name in MDOC_CLAIMS]
    # Any one of them answers the request (OpenID4VP 1.0 §6.2), and each names the roots of its own issuer only.
    assert request["dcql_query"]["credential_sets"] == [{"options": [["card1"], ["card2"]]}]
    assert first["trusted_authorities"] != second["trusted_authorities"]
    # A request for one query is as it always was: one credential named card, and no sets.
    plain = bank.raw(bank.start("pid-sd-jwt")["link"])["dcql_query"]
    assert [card["id"] for card in plain["credentials"]] == ["card"] and "credential_sets" not in plain


def test_either_format_gives_the_party_the_same_answer(bank: Bank) -> None:
    bank.learn_the_crl()
    as_sd_jwt = bank.answer("dc+sd-jwt", PID_CONFIG)
    as_mdoc = bank.answer("mso_mdoc", PID_MDOC)
    for verdict, query, entry in ((as_sd_jwt, "pid-sd-jwt", "pid-pt"), (as_mdoc, "pid-mdoc", "pid-pt-mdoc")):
        assert verdict["state"] == "accepted", verdict
        assert verdict["claims"] == SAME
        assert (verdict["query"], verdict["issuer_id"], verdict["issuer_country"]) == (query, entry, "PT")
    # Asked by its own query, the same credential comes in that query's own shape, with no query named.
    own = bank.answer("mso_mdoc", PID_MDOC, "pid-mdoc")
    assert own["claims"] == {PID_NS: {"family_name": "Silva", "given_name": "Ana Maria", "birth_date": "1990-05-17"}}
    assert "query" not in own


def test_an_answer_is_one_credential_under_the_id_it_was_asked_by(bank: Bank) -> None:
    bank.learn_the_crl()
    wrong: list[Callable[[str, str], dict[str, Any]]] = [
        lambda card, document: {"card1": [card], "card2": [document]},  # both: the wallet has not chosen
        lambda card, document: {"card": [card]},  # the id of a request for one query
        lambda card, document: {"card3": [card]},
        lambda card, document: {"card1": [card, card]},
        lambda card, document: {"card1": card},
        lambda card, document: {},
        lambda card, document: {"card2": [card]},  # an SD-JWT VC where the mdoc was asked
        lambda card, document: {"card1": [document]},  # and an mdoc where the SD-JWT VC was
    ]
    for token in wrong:  # (each in a session of its own: a session takes only so many posts)
        made = bank.start()
        sd_jwt, as_mdoc = bank.request(made["link"], "dc+sd-jwt"), bank.request(made["link"], "mso_mdoc")
        assert (sd_jwt.query, as_mdoc.query) == ("card1", "card2")
        card, document = bank.shown(sd_jwt, PID_CONFIG), bank.shown(as_mdoc, PID_MDOC)
        sent = token(card, document)
        posted = bank.post(sd_jwt, sent)
        assert posted.status_code == 400, (list(sent), posted.text)
        told = bank.verdict(made)
        assert (told["state"], told["hints"]) == ("fetched", 1), "a hint, which ends nothing"
    # And the session still takes the one right answer, once.
    assert bank.post(sd_jwt, {"card1": [card]}).status_code == 200
    assert bank.verdict(made)["state"] == "accepted"
    assert bank.post(as_mdoc, {"card2": [document]}).json() == {"error": "session_over"}


def test_an_answer_is_held_to_the_query_it_answers(bank: Bank, monkeypatch: pytest.MonkeyPatch) -> None:
    """The rule and the issuers of the query answered, and of no other: a rule on the SD-JWT VC's query refuses
    that format and leaves the mdoc's alone."""
    bank.learn_the_crl()
    ruled = pid_party()
    ruled["queries"]["pid-sd-jwt"]["equal"] = {"family_name": "Outro"}
    bank.file.write_text(json.dumps({"parties": [ruled]}))
    refused = bank.answer("dc+sd-jwt", PID_CONFIG)
    assert (refused["state"], refused["code"], refused["query"]) == ("refused", "rule", "pid-sd-jwt")
    assert bank.answer("mso_mdoc", PID_MDOC)["state"] == "accepted"


def test_a_choice_is_over_when_the_party_drops_one_of_the_issuers_it_offered(bank: Bank) -> None:
    """The request a wallet was shown offered both: an issuer taken out while it is open ends it, for an answer in
    the other format too."""
    made = bank.start()
    asked = bank.request(made["link"], "dc+sd-jwt")
    card = bank.shown(asked, PID_CONFIG)
    less = pid_party()
    less["issuers"] = less["issuers"][:1]
    del less["queries"]["pid-mdoc"], less["any_of"]
    less["registered"] = [entry for entry in less["registered"] if entry["format"] == "dc+sd-jwt"]
    bank.file.write_text(json.dumps({"parties": [less]}))
    _, request_uri = wallet.read_link(made["link"])
    assert bank.client.get(urlsplit(request_uri).path).status_code == 404
    late = bank.post(asked, {"card1": [card]})
    assert (late.status_code, late.json()) == (400, {"error": "session_over"})
    assert bank.start("pid", 400) == {"detail": "the party has no such query"}
    assert bank.answer("dc+sd-jwt", PID_CONFIG, "pid-sd-jwt")["state"] == "accepted"


def test_a_choice_is_ready_while_one_of_its_queries_is(bank: Bank) -> None:
    told = bank.client.get("/v1/parties/banco", headers=bearer(KEY)).json()
    assert told["any_of"] == {
        "pid": {"queries": ["pid-sd-jwt", "pid-mdoc"], "claims": ["family_name", "given_name", "birthdate"],
                "ready": True}
    }  # fmt: skip
    assert bank.start("no-such-query", 400) == {"detail": "the party has no such query"}


def test_a_choice_that_is_wrong_does_not_load(bank: Bank, tmp_path: Path) -> None:
    def refused(any_of: Any) -> str:
        bank.file.write_text(json.dumps({"parties": [pid_party(any_of=any_of)]}))
        with pytest.raises(PartiesError) as caught:
            Parties(bank.file).current()
        return str(caught.value)

    both = ["pid-sd-jwt", "pid-mdoc"]
    assert "has the id of one of the party's queries" in refused({"pid-mdoc": {"queries": both}})
    assert "must name 2 to 4 of the party's queries" in refused({"pid": {"queries": ["pid-mdoc"]}})
    assert "must name 2 to 4 of the party's queries" in refused({"pid": {"queries": ["pid-mdoc", "pid-mdoc"]}})
    assert "which is not one of the party's queries" in refused({"pid": {"queries": ["pid-mdoc", "other"]}})
    assert "an id must be lowercase letters" in refused({"PID": {"queries": both}})
    assert "must name at least one choice" in refused({})
    assert "must name a claim for each of" in refused(
        {"pid": {"queries": both, "claims": {"family_name": {"pid-mdoc": "family_name"}}}}
    )
    assert "is not a claim the query 'pid-mdoc' asks for" in refused(
        {"pid": {"queries": both, "claims": {"place": {"pid-sd-jwt": "family_name", "pid-mdoc": "birth_place"}}}}
    )
    assert "a name is letters, digits and _" in refused(
        {"pid": {"queries": both, "claims": {"family name": {"pid-sd-jwt": "family_name", "pid-mdoc": "family_name"}}}}
    )
    # Two queries for one type and format are one query with both their issuers.
    twice = pid_party()
    twice["queries"]["pid-again"] = dict(twice["queries"]["pid-sd-jwt"])
    twice["any_of"] = {"pid": {"queries": ["pid-sd-jwt", "pid-again"]}}
    bank.file.write_text(json.dumps({"parties": [twice]}))
    with pytest.raises(PartiesError, match="two queries for the same credential type and format"):
        Parties(bank.file).current()
    # A choice without names loads, and its verdict's claims are then the answered query's own.
    bank.file.write_text(json.dumps({"parties": [pid_party(any_of={"pid": {"queries": both}})]}))
    assert Parties(bank.file).current()["banco"].any_of["pid"].names == ()


def test_a_wallet_reads_a_choice_or_refuses_what_is_not_one(bank: Bank) -> None:
    made = bank.start()
    assert bank.request(made["link"]).format == "dc+sd-jwt", "with nothing said of what it holds, the first"
    assert bank.request(made["link"], "mso_mdoc").vct == (PID_DOCTYPE,)
    assert isinstance(bank.made[PID_CONFIG][1], EcKey)


def test_all_is_every_issuer_of_the_query_s_own_type_and_format(bank: Bank) -> None:
    """A party that holds the PID's issuers in both formats: each query's "all" takes those of its own format."""
    everyone = pid_party()
    for query in everyone["queries"].values():
        query["issuers"] = "all"
    bank.file.write_text(json.dumps({"parties": [everyone]}))
    queries = Parties(bank.file).current()["banco"].queries
    assert (queries["pid-sd-jwt"].issuers, queries["pid-mdoc"].issuers) == (("pid-pt",), ("pid-pt-mdoc",))
