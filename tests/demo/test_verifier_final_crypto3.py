"""The third attack on the crypto fixes: the status-list signer still
signed credentials, through a cross-certificate below the roots (A) and across entries (B), and two honest layouts
were refused (C). The class is ended in three ways.

1. The name is the rule. A list signer carries a name of its own: no name in any entry's status.signers is the
   name a credential signer of any entry of the file carries (case and a trailing dot aside), unless the entry is
   one that says one_key and the name is its own.
2. The roles are asked of every entry the node holds, every party, both formats: a certificate that is a list
   signer for one signs no credential for any, and one that signs credentials for one signs no list for any.
   one_key exempts only its own issuer.
3. Depth: the key of every certificate below the roots of a list chain the node verified is remembered (across
   refreshes, a rotation and a restart), and a credential whose chain holds one of them is refused, whichever list
   it names; a CA of a list chain is taken in a credential's chain only as the same issuer certified it there."""

from __future__ import annotations

import base64
import dataclasses
import json
import time
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from cunho_verifier import check, mdoc
from cunho_verifier.app import Settings, create_app
from cunho_verifier.check import IssuerEntry
from cunho_verifier.mdoc import Tag, encode
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import CWT_TYPE, StatusError, open_cwt, open_token
from tests.demo.test_verifier import VCT
from tests.demo.test_verifier_final_crypto import CARD, request_for, verdict
from tests.demo.test_verifier_final_crypto import present as presented
from tests.demo.test_verifier_final_crypto2 import (
    LIST2,
    NOT_ISSUERS,
    Made,
    ca,
    card,
    der64,
    entry,
    files,
    jws,
    key,
    leaf,
    now,
    root,
    status_list,
)
from tests.demo.test_verifier_mdoc import DOCTYPE, Held, es256
from tests.demo.test_verifier_mdoc_service import (  # noqa: F401 - authority and held are fixtures
    MDOC_CLAIMS,
    authority,
    held,
    held_root,
    mdoc_entry,
    mdoc_query,
)
from tests.demo.test_verifier_parties import CLAIMS, KEY, LIST, OTHER_KEY, bearer, issuer, party, write_parties
from tests.engine.helpers import ISSUER, Pki, certificate, pem

OWN = "status.issuer.test"  # the list signer's name of its own
Lists = dict[str, tuple[Made, list[x509.Certificate]]]


def serving(data: Path, parties: Path, lists: Lists) -> TestClient:
    """The verifier serving the file; each list is signed when fetched by the signer lists names now, with its x5c.
    The dict may be changed between refreshes, as an issuer rotates its list key."""

    def fetch(uri: str) -> str | None:
        if uri not in lists:
            return None
        signer, chain = lists[uri]
        return status_list(signer, chain, uri)

    settings = Settings("https://verifier.test", data, [], VCT, {}, None, parties, demo_till=True)
    app = create_app(settings, fetch_list=fetch)
    app.state.statuses.refresh()
    return TestClient(app)


def run(client: TestClient, by: Made, chain: list[x509.Certificate], uri: str = LIST, to: str = "cantina") -> Any:
    holder = key()
    made, request = request_for(client, "student-card") if to == "cantina" else other_request(client, to)
    posted = presented(client, request, card(by, chain, holder, uri), [], holder)
    said = verdict(client, made) if to == "cantina" else other_verdict(client, to, made)
    return said if posted.status_code == 200 else (posted.status_code, said)


def other_request(client: TestClient, to: str) -> tuple[dict[str, Any], dict[str, Any]]:
    made = client.post(f"/v1/parties/{to}/requests", json={"query": "student-card"}, headers=bearer(OTHER_KEY)).json()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    request = json.loads(base64.urlsafe_b64decode(client.get(urlsplit(request_uri).path).text.split(".")[1] + "=="))
    return made, request


def other_verdict(client: TestClient, to: str, made: dict[str, Any]) -> Any:
    return client.get(f"/v1/parties/{to}/requests/{made['id']}", headers=bearer(OTHER_KEY)).json()


def state(said: Any) -> Any:
    """A verdict as (state, code), or the refusal of the post itself."""
    if isinstance(said, tuple):
        return said
    return (said["state"], said.get("code"))


ACCEPTED = ("accepted", None)
OVERLAP = ("refused", "disclosure")  # signer_overlap: signed with a key that signs lists
REFUSED = (400, NOT_ISSUERS)


# 1. The name is the rule.


@pytest.mark.parametrize(
    "status",
    [{}, {"signers": ["issuer.test"]}, {"signers": ["issuer.test."]}, {"signers": [OWN, "issuer.test"]}],
    ids=["default", "named", "trailing-dot", "beside-another"],
)
def test_a_list_signer_of_the_entrys_own_name_does_not_load_whatever_its_roots(tmp_path: Path, status: Any) -> None:
    """crypto.md A: roots apart (R and S unrelated) let the list signer keep the entry's name, and a
    cross-certificate below S then made it a card signer. Roots no longer excuse it: the entry's own name among its
    signers loads only with one_key."""
    r, s = root("Card Root"), root("Status Root")
    with pytest.raises(PartiesError, match="a name of its own") as caught:
        Parties(files(tmp_path / "conf", [r[0]], [s[0]], leaf("Cards", r), **status))
    assert "status.one_key" in str(caught.value) and "issuer.test" in str(caught.value)
    Parties(files(tmp_path / "one", [r[0]], [s[0]], leaf("Cards", r), one_key=True, **status))


def test_an_mdoc_entrys_list_signer_may_not_carry_a_credential_signers_name(tmp_path: Path, held: Held) -> None:  # noqa: F811
    """crypto.md B: the mdoc entry's lists were signed under the SD-JWT VC root by a certificate of issuer.test,
    which _roles never asked about. A name in any entry's signers that is the name of any entry's credential signer
    does not load; the message names both entries."""
    path = bank_file(tmp_path / "conf", held, {"signers": ["issuer.test"]})
    with pytest.raises(PartiesError, match="a name of its own") as caught:
        Parties(path)
    assert "cantina/iaca" in str(caught.value) and "cantina/universidade" in str(caught.value)
    # An mdoc entry whose own name is among its signers (they default to it) is refused too.
    named = bank_file(tmp_path / "named", held, {"signers": ["ds.issuer.test"]}, name="ds.issuer.test")
    with pytest.raises(PartiesError, match="a name of its own"):
        Parties(named)


def test_the_name_rule_holds_across_parties(tmp_path: Path) -> None:
    """Entries of two parties can describe the same issuer, and one node serves them all: a name in one party's
    signers that is another party's credential signer's name does not load either."""
    r = root("Issuer Root")
    cards = leaf("Cards", r)
    other = leaf("Other Cards", r, "other.test")
    path = two_parties(
        tmp_path / "conf", r, cards, [issuer(status=status([OWN]))],
        [issuer(id="outro", name="other.test", iss="https://other.test", sample="other.txt",
                status=status(["issuer.test"]))],
        other,
    )  # fmt: skip
    with pytest.raises(PartiesError, match="a name of its own") as caught:
        Parties(path)
    assert "biblioteca/outro" in str(caught.value) and "cantina/universidade" in str(caught.value)


def test_one_key_exempts_its_own_issuer_alone_in_every_party(tmp_path: Path) -> None:
    """Two parties that each record the same issuer with one_key load, and both take its cards; one_key does not
    let one entry's signer take another issuer's name."""
    r = root("Issuer Root")
    cards = leaf("Cards", r)
    one = issuer(status=status(None, one_key=True))
    path = two_parties(tmp_path / "conf", r, cards, [one], [one], None)
    client = serving(tmp_path / "data", path, {LIST: (cards, [cards[0]])})
    assert state(run(client, cards, [cards[0]])) == ACCEPTED
    assert state(run(client, cards, [cards[0]], to="biblioteca")) == ACCEPTED
    other = leaf("Other Cards", r, "other.test")
    mixed = issuer(id="outro", name="other.test", iss="https://other.test", sample="other.txt",
                   status=status(["issuer.test"], one_key=True))  # fmt: skip
    with pytest.raises(PartiesError, match="a name of its own"):
        Parties(two_parties(tmp_path / "mixed", r, cards, [one], [mixed], other))


# 2. Across entries: a list signer of any entry signs no card of any entry, and the reverse.


def test_b_an_mdoc_entrys_list_signer_signs_no_sd_jwt_card(tmp_path: Path, held: Held) -> None:  # noqa: F811
    """crypto.md B end to end, with names that load: the mdoc entry's list signer carries a name of its own
    (lists.issuer.test) and, beside it, issuer.test. For the SD-JWT VC entry alone it was a credential signer, and
    its card was accepted; it is a list signer of an entry the party holds, and signs no card."""
    folder = tmp_path / "conf"
    r = root("Issuer Root")
    cards, sd_lists = leaf("Cards", r), leaf("SD-JWT list signer", r, OWN)
    both = leaf("mdoc list signer", r, ["lists.issuer.test", "issuer.test"])
    path = bank_file(folder, held, {"lists": [LIST2], "signers": ["lists.issuer.test"]}, root_of=r, cards=cards)
    client = serving(tmp_path / "data", path, {LIST: (sd_lists, [sd_lists[0]]), LIST2: (both, [both[0]])})
    assert state(run(client, cards, [cards[0]])) == ACCEPTED
    assert state(run(client, both, [both[0]])) == REFUSED


def test_b_reverse_an_sd_jwt_card_signer_signs_no_mdoc_entrys_list(tmp_path: Path, held: Held) -> None:  # noqa: F811
    """crypto.md B reversed: the SD-JWT VC card signer's certificate, carrying the mdoc entry's signer name too,
    signed the mdoc entry's list, which was taken (only the EKU was asked). Such a certificate plays no role, and a
    file whose sample is one does not load (crypto4: the sample is asked with every entry)."""
    folder = tmp_path / "conf"
    r = root("Issuer Root")
    cards = leaf("Cards", r, ["issuer.test", "lists.issuer.test"])
    path = bank_file(folder, held, {"lists": [LIST2], "signers": ["lists.issuer.test"]}, root_of=r, cards=cards)
    with pytest.raises(PartiesError, match="its sample's signer is a status-list signer of another entry"):
        Parties(path)


def test_b_across_entries_at_function_level_jwt_and_cwt() -> None:
    """The same at function level, the entries made without a load (what a load lets through is not what is
    shown): issuer_of with every entry, and both forms of a list."""
    r, iaca = root("Issuer Root"), root("IACA")
    cards, lists = leaf("Cards", r), leaf("List signer", r, "issuer.test")
    sd = entry([r[0]], [], signers=frozenset({OWN}))
    m = IssuerEntry("iaca", (iaca[0],), "", "", frozenset({DOCTYPE}), format=mdoc.FORMAT, lists=(LIST2,),
                    signers=frozenset({"issuer.test"}), max_issued_age=86400, status_anchors=(r[0],))  # fmt: skip
    assert check.issuer_of([lists[0]], ISSUER, [sd], now()) == sd, "asked of one entry, it passes"
    assert check.issuer_of([lists[0]], ISSUER, [sd], now(), everyone=[sd, m]) is None
    with pytest.raises(StatusError, match="credential signer"):
        open_token(status_list(cards, [cards[0]], LIST2), LIST2, m, time.time(), everyone=[sd, m])
    as_cwt = dataclasses.replace(m, status_form="cwt")
    with pytest.raises(StatusError, match="credential signer"):
        open_cwt(cwt_for(cards, LIST2), LIST2, as_cwt, time.time(), everyone=[sd, as_cwt])
    # An mdoc document signer signs no list of an SD-JWT VC entry either, nor the reverse at an mdoc's answer.
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    ds = leaf("Document signer", r, OWN, extensions=[(purpose, True)])
    wide = entry([r[0]], [], signers=frozenset({OWN}), eku=frozenset({mdoc.MDOC_DS}))
    with pytest.raises(StatusError, match="credential signer"):
        open_token(status_list(ds, [ds[0]]), LIST, wide, time.time(), everyone=[wide])
    m_ds = IssuerEntry("iaca", (r[0],), "", "", frozenset({DOCTYPE}), format=mdoc.FORMAT, lists=(LIST2,),
                       signers=frozenset({"lists.issuer.test"}), max_issued_age=86400)  # fmt: skip
    plain = leaf("List signer", r, OWN)
    assert mdoc.issuer_of([plain[0]], [m_ds], now(), everyone=[m_ds, sd]) is None


def test_b_across_parties_end_to_end(tmp_path: Path) -> None:
    """One node, two parties that record the same issuer: the library's entry takes the certificates of
    lists.issuer.test as its list signers; one of them also carries issuer.test. The canteen's entry alone took it
    as a card signer; it is a list signer on this node, and signs no card for anyone."""
    r = root("Issuer Root")
    cards, lists = leaf("Cards", r), leaf("SD-JWT list signer", r, OWN)
    library = leaf("Library list signer", r, "lists.issuer.test")
    both = leaf("Library list signer 2", r, ["lists.issuer.test", "issuer.test"])
    path = two_parties(
        tmp_path / "conf", r, cards, [issuer(status=status([OWN]))],
        [issuer(status=status(["lists.issuer.test"], lists=[LIST2]))], None,
    )  # fmt: skip
    client = serving(tmp_path / "data", path, {LIST: (lists, [lists[0]]), LIST2: (library, [library[0]])})
    assert state(run(client, cards, [cards[0]])) == ACCEPTED
    assert state(run(client, cards, [cards[0]], LIST2, to="biblioteca")) == ACCEPTED
    assert state(run(client, both, [both[0]])) == REFUSED
    assert state(run(client, both, [both[0]], LIST2, to="biblioteca")) == REFUSED


# 3. Depth: the keys of the list chains the node verified.


class Below:
    """crypto.md A: card root R, status root S, unrelated; under S the status issuing CA J, and a certificate for
    J's key and name that R issued (a cross-certificate a load cannot see). The lists are signed by list signers of
    a name of their own (first, second). The attacker's certificates under J carry that name and the issuer's
    (old, never): a list signer's name, so no card (crypto4); or carry the issuer's name alone on the key of a list
    signer the node saw (former): the memory is what refuses it."""

    def __init__(self) -> None:
        self.r, self.s = root("Card Root"), root("Status Root")
        self.j = ca("Status Issuing CA", self.s)
        self.cross = certificate("Status Issuing CA", self.j[1], self.r, ca=True, annex_b=True)
        self.cards = leaf("Cards", self.r)
        self.first, self.second = leaf("List signer A", self.j, OWN), leaf("List signer B", self.j, OWN)
        self.old = leaf("List signer 1", self.j, [OWN, "issuer.test"])
        self.never = leaf("List signer 3", self.j, [OWN, "issuer.test"])

    def file(self, folder: Path, lists: list[str] | None = None) -> Path:
        return files(folder, [self.r[0]], [self.s[0]], self.cards, lists, signers=[OWN])

    def signed(self, signer: Made) -> tuple[Made, list[x509.Certificate]]:
        return signer, [signer[0], self.j[0]]

    def former(self, signer: Made) -> Made:
        """A certificate of the issuer's name alone on a list signer's key, as J issued it before."""
        return certificate("Former", signer[1], self.j, san=["issuer.test"], annex_b=True), signer[1]


def test_a_a_key_under_a_list_ca_crossed_into_the_card_root_signs_no_card(tmp_path: Path) -> None:
    """A list key that never signed a list the node saw forges a card with x5c [leaf, cross]: its certificate
    carries the list signer's name, and signs no card, whichever list it names."""
    below = Below()
    path = below.file(tmp_path / "conf", [LIST, LIST2])
    client = serving(tmp_path / "data", path, {LIST: below.signed(below.first), LIST2: below.signed(below.second)})
    assert state(run(client, below.cards, [below.cards[0]])) == ACCEPTED
    for uri in (LIST, LIST2):
        assert state(run(client, below.never, [below.never[0], below.cross], uri)) == REFUSED, uri
        assert state(run(client, below.never, [below.never[0], below.cross, below.r[0]], uri)) == REFUSED, uri


def test_a_the_key_of_one_list_signs_no_card_that_names_another(tmp_path: Path) -> None:
    """crypto.md A, two lists: the holder of list 1's key named list 2. Every list key the node verified is
    remembered, not only the one of the list the card names."""
    below = Below()
    path = below.file(tmp_path / "conf", [LIST, LIST2])
    client = serving(tmp_path / "data", path, {LIST: below.signed(below.first), LIST2: below.signed(below.second)})
    for signer in (below.first, below.second):
        former = below.former(signer)
        for uri in (LIST, LIST2):
            assert state(run(client, former, [former[0], below.cross], uri)) == OVERLAP, (signer[0].subject, uri)
    assert state(run(client, below.old, [below.old[0], below.cross])) == REFUSED


def test_a_the_previous_list_key_signs_no_card_after_a_rotation_nor_after_a_restart(tmp_path: Path) -> None:
    """crypto.md A, rotation: the list was signed by the first key, then by the second. The first is remembered
    across the refresh, and across a restart of the node (the store keeps it)."""
    below = Below()
    path = below.file(tmp_path / "conf")
    lists = {LIST: below.signed(below.first)}
    client = serving(tmp_path / "data", path, lists)
    lists[LIST] = below.signed(below.second)
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    copy = client.app.state.statuses.copy(("cantina", "universidade", LIST))  # type: ignore[attr-defined]
    assert copy is not None and copy.chain[0] == below.second[0], "the list is now signed by the second key"
    former = below.former(below.first)
    assert state(run(client, former, [former[0], below.cross])) == OVERLAP
    client.app.state.statuses.close()  # type: ignore[attr-defined]
    again = serving(tmp_path / "data", path, lists)
    assert state(run(again, former, [former[0], below.cross])) == OVERLAP, "remembered across a restart"
    assert state(run(again, below.cards, [below.cards[0]])) == ACCEPTED


def test_a_ca_shared_by_cards_and_lists_still_signs_cards(tmp_path: Path) -> None:
    """The control for depth: one root R, one issuing CA C under it for both the cards and the list signer (a name
    of its own), the lists served with [list leaf, C]. C's key is remembered, and a card whose chain holds C, as R
    certified it (or a renewed certificate of C by R), is the issuer's."""
    r = root("Issuer Root")
    c = ca("Issuing CA", r)
    cards, lists = leaf("Cards", c), leaf("List signer", c, OWN)
    path = files(tmp_path / "conf", [r[0]], None, cards, sample_chain=[cards[0], c[0]], signers=[OWN])
    client = serving(tmp_path / "data", path, {LIST: (lists, [lists[0], c[0]])})
    assert state(run(client, cards, [cards[0], c[0]])) == ACCEPTED
    renewed = certificate("Issuing CA", c[1], r, ca=True, annex_b=True)
    assert state(run(client, cards, [cards[0], renewed])) == ACCEPTED
    assert state(run(client, cards, [cards[0], c[0], r[0]])) == ACCEPTED
    assert state(run(client, lists, [lists[0], c[0]])) in (REFUSED, OVERLAP), "and the list signer signs no card"


# C. The honest layouts, under the name rule.


def test_c_the_honest_layouts_load_with_a_name_of_their_own_and_say_why_otherwise(tmp_path: Path) -> None:
    """crypto.md C: a cards CA pinned for cards with its root pinned for lists, and a renewed root (one name, two
    keys), were refused with "no root apart", once for a reason that was not the case. Roots no longer decide: with
    a name of its own each loads and works; without one each is refused for that, and says so."""
    r = root("Issuer Root")
    cards_ca, status_ca = ca("Cards CA", r), ca("Status CA", r)
    cards, lists = leaf("Cards", cards_ca), leaf("List signer", status_ca, OWN)
    g1, g2 = root("Issuer Root G"), root("Issuer Root G")
    renewed_cards, renewed_lists = leaf("Cards", g1), leaf("List signer", g2, OWN)
    layouts = [
        ("cards-ca", [cards_ca[0]], [r[0]], cards, lists, [lists[0], status_ca[0]]),
        ("renewed", [g1[0]], [g2[0]], renewed_cards, renewed_lists, [renewed_lists[0]]),
    ]
    for name, anchors, status_anchors, signer, list_signer, chain in layouts:
        path = files(tmp_path / name, anchors, status_anchors, signer, signers=[OWN])
        client = serving(tmp_path / f"data-{name}", path, {LIST: (list_signer, chain)})
        assert state(run(client, signer, [signer[0]])) == ACCEPTED, name
        assert state(run(client, list_signer, chain)) == REFUSED, name
        with pytest.raises(PartiesError) as caught:
            Parties(files(tmp_path / f"{name}-same", anchors, status_anchors, signer))
        said = str(caught.value)
        assert "a name of its own" in said and "apart" not in said and "under" not in said, said


def test_the_documented_default_still_works(pki: Pki, tmp_path: Path) -> None:
    """The test PKI's issuer as VERIFIER.md records it: one CA, a list signer with a name of its own."""
    from tests.demo.test_verifier_final_crypto import credential, key_of
    from tests.demo.test_verifier_parties import serving as served

    client = served(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    holder = key()
    jwt, _ = credential(key_of(pki.root / "signing.key"), pki.issuer_leaf, holder, CARD, {})
    made, request = request_for(client, "student-card")
    assert presented(client, request, jwt, [], holder).status_code == 200
    assert verdict(client, made)["state"] == "accepted"


# Files.


def status(signers: list[str] | None, lists: list[str] | None = None, **more: Any) -> dict[str, Any]:
    made: dict[str, Any] = {"lists": lists or [LIST], "max_issued_age": 86400} | more
    return made | ({"signers": signers} if signers is not None else {})


def two_parties(
    folder: Path,
    r: Made,
    cards: Made,
    canteen: list[dict[str, Any]],
    library: list[dict[str, Any]],
    other: Made | None,
) -> Path:
    """A file of two parties, cantina and biblioteca, whose entries are under the one root r; other, when given,
    signs the sample of the entry outro (other.test)."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "roots.pem").write_bytes(pem(r[0]))
    for name, by, iss in (("sample.txt", cards, ISSUER), ("other.txt", other, "https://other.test")):
        if by is not None:
            sample = jws(by[1], {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(by[0])]}, {"iss": iss, "vct": VCT})
            (folder / name).write_text(sample + "~")
    query = party("cantina", KEY)["queries"]["student-card"]
    first = party("cantina", KEY, issuers=canteen, queries={"student-card": query | {"issuers": [canteen[0]["id"]]}})
    second = party("biblioteca", OTHER_KEY, name="Biblioteca (teste)", issuers=library,
                   queries={"student-card": query | {"issuers": [library[0]["id"]]}})  # fmt: skip
    path = folder / "parties.json"
    path.write_text(json.dumps({"parties": [first, second]}))
    return path


def bank_file(
    folder: Path,
    held: Held,  # noqa: F811
    mdoc_status: dict[str, Any],
    root_of: Made | None = None,
    cards: Made | None = None,
    **more: Any,
) -> Path:
    """One party, cantina, with the SD-JWT VC entry universidade (its list signer named status.issuer.test) and the
    mdoc entry iaca, whose lists are signed under the SD-JWT VC root (status.anchors: roots.pem)."""
    r = root_of or root("Issuer Root")
    path = files(folder, [r[0]], None, cards or leaf("Cards", r), signers=[OWN])
    (folder / "iaca.pem").write_bytes(held_root(held).read_bytes())
    (folder / "mdoc-sample.txt").write_text(held.credential)
    conf = json.loads(path.read_text())
    made = conf["parties"][0]
    made["registered"] = [*CLAIMS, *MDOC_CLAIMS]
    held_status = {"lists": [LIST], "anchors": "roots.pem", "max_issued_age": 86400} | mdoc_status
    made["issuers"].append(mdoc_entry(status=held_status, **more))
    made["queries"]["iban"] = mdoc_query()
    path.write_text(json.dumps(conf))
    return path


def cwt_for(by: Made, uri: str) -> bytes:
    """A list in CWT form for uri, signed by by: nothing on it is revoked."""
    der = by[0].public_bytes(serialization.Encoding.DER)
    body = {2: uri, 6: int(time.time()), 65533: {"bits": 1, "lst": zlib.compress(b"\x00")}}
    head = encode({1: -7, 16: CWT_TYPE, 33: der})
    payload = encode(body)
    signature = es256(by[1], encode(["Signature1", head, b"", payload]))
    return encode(Tag(18, [head, {}, payload, signature]))
