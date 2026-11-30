"""The second attack on the crypto fixes, F2 again: the certificate
that signs an issuer's status lists passed as its credentials' signer when status.anchors was a CA under the
entry's own root, by the shape of the x5c the presenter sent. The role of a certificate is now decided by what it
is under, whatever certificates the presenter appends to its chain or leaves out; an entry whose list signer
carries the entry's name does not load, whatever its roots (the third round made the name the rule:
test_verifier_final_crypto3.py); and an mdoc's list signer never carries the document signer's extended key
usage."""

from __future__ import annotations

import base64
import datetime as dt
import json
import time
import zlib
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from cunho.jose import jwk_from_public_key
from cunho_verifier import check, mdoc
from cunho_verifier.check import IssuerEntry
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import StatusError, _signs_cards, open_cwt, open_token
from tests.demo.test_verifier import VCT
from tests.demo.test_verifier_final_crypto import CARD, b64u, jws, present, request_for, verdict
from tests.demo.test_verifier_mdoc_cwt import cwt
from tests.demo.test_verifier_parties import KEY, LIST, issuer, party, serving
from tests.engine.helpers import ISSUER, Pki, certificate, key_pem, pem

LIST2 = f"{ISSUER}/status/2"
Made = tuple[x509.Certificate, ec.EllipticCurvePrivateKey]


def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def root(name: str, signing: ec.EllipticCurvePrivateKey | None = None, **more: Any) -> Made:
    signing = signing or key()
    return certificate(name, signing, ca=True, **more), signing


def ca(name: str, above: Made) -> Made:
    signing = key()
    return certificate(name, signing, above, ca=True, annex_b=True), signing


def leaf(name: str, above: Made, san: str | list[str] = "issuer.test", **more: Any) -> Made:
    signing = key()
    names = [san] if isinstance(san, str) else san
    return certificate(name, signing, above, san=names, annex_b=True, **more), signing


def der64(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def card(by: Made, chain: list[x509.Certificate], holder: ec.EllipticCurvePrivateKey, uri: str = LIST) -> str:
    payload: dict[str, Any] = {"iss": ISSUER, "vct": VCT, "cnf": {"jwk": jwk_from_public_key(holder.public_key())}}
    payload |= {"status": {"status_list": {"idx": 7, "uri": uri}}} | CARD | {"institution": "Universidade Forjada"}
    return jws(by[1], {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(c) for c in chain]}, payload)


def status_list(by: Made, chain: list[x509.Certificate], uri: str = LIST) -> str:
    payload = {"sub": uri, "iat": int(time.time()), "status_list": {"bits": 1, "lst": b64u(zlib.compress(bytes(16)))}}
    return jws(by[1], {"typ": "statuslist+jwt", "alg": "ES256", "x5c": [der64(c) for c in chain]}, payload)


def files(
    folder: Path,
    anchors: list[x509.Certificate],
    status_anchors: list[x509.Certificate] | None,
    cards: Made,
    lists: list[str] | None = None,
    sample_chain: list[x509.Certificate] | None = None,
    **status: Any,
) -> Path:
    """A parties file of one party, cantina, whose one issuer entry has these roots, its status lists under
    status_anchors (none: the entry's own), and a sample card signed by cards."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "roots.pem").write_bytes(b"".join(pem(c) for c in anchors))
    held: dict[str, Any] = {"lists": lists or [LIST], "max_issued_age": 86400} | status
    if status_anchors is not None:
        (folder / "status-root.pem").write_bytes(b"".join(pem(c) for c in status_anchors))
        held["anchors"] = "status-root.pem"
    x5c = [der64(c) for c in sample_chain or [cards[0]]]
    sample = jws(cards[1], {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c}, {"iss": ISSUER, "vct": VCT})
    (folder / "sample.txt").write_text(sample + "~")
    path = folder / "parties.json"
    path.write_text(json.dumps({"parties": [party("cantina", KEY, issuers=[issuer(status=held)])]}))
    return path


def entry(anchors: list[x509.Certificate], status_anchors: list[x509.Certificate], **more: Any) -> IssuerEntry:
    """An SD-JWT VC entry as the attacker's configuration has it, made here without the checks of a load: what is
    shown is what the verifier does at an answer, whatever the file let through."""
    made: dict[str, Any] = {"lists": (LIST,), "signers": frozenset({"issuer.test"}), "max_issued_age": 600}
    made |= {"status_anchors": tuple(status_anchors)} | more
    return IssuerEntry("e", tuple(anchors), "issuer.test", ISSUER, frozenset({VCT}), **made)


def now() -> dt.datetime:
    return dt.datetime.fromtimestamp(time.time(), dt.UTC)


def run(client: TestClient, jwt: str, holder: ec.EllipticCurvePrivateKey) -> tuple[int, Any]:
    made, request = request_for(client, "student-card")
    posted = present(client, request, jwt, [], holder)
    return posted.status_code, verdict(client, made)


NOT_ISSUERS = {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}


# At an answer: the role does not follow the shape of the chain.


def test_a_list_signer_under_a_status_ca_of_the_cards_root_signs_no_card_whatever_its_chain() -> None:
    """crypto.md F2: with status.anchors a status CA I that the card root R issued, [leaf, I] was refused and
    [leaf, I, R] accepted as the issuer's. Every shape of the chain is now refused: the leaf was issued by I."""
    r = root("Card Root")
    i = ca("Status CA", r)
    lists = leaf("List signer", i)
    e = entry([r[0]], [i[0]])
    for chain in ([lists[0], i[0]], [lists[0], i[0], r[0]]):
        assert check.signs_lists(chain, e), len(chain)
        assert check.issuer_of(chain, ISSUER, [e], now()) is None, len(chain)
    assert check.signs_lists([lists[0]], e), "the leaf alone is under the status CA"


def test_a_list_signer_under_a_cross_certified_status_root_signs_no_card() -> None:
    """crypto.md F2, the same without a chain trick: R issued a cross-certificate for the status root S's key, and
    [leaf, cross] was a path to R and none to S. And where S has run out, or the cross-certificate names S
    otherwise: the leaf is still under S by S's key."""
    r = root("Card Root")
    s = root("Status Root")
    cross = certificate("Status Root", s[1], r, ca=True, annex_b=True)
    renamed = certificate("Status Root, crossed", s[1], r, ca=True, annex_b=True)
    lists = leaf("List signer", s)
    e = entry([r[0]], [s[0]])
    assert check.issuer_of([lists[0], cross], ISSUER, [e], now()) is None
    # The same leaf issued by S's key under the name of the renamed cross-certificate: under S by key.
    named = certificate("List signer", lists[1], (renamed, s[1]), san=["issuer.test"], annex_b=True)
    assert check.issuer_of([named, renamed], ISSUER, [e], now()) is None
    old = dt.datetime.fromtimestamp(time.time() - 86400, dt.UTC)
    ended = root("Status Root", s[1], not_before=old - dt.timedelta(days=30), not_after=old)
    assert check.issuer_of([lists[0], cross], ISSUER, [entry([r[0]], [ended[0]])], now()) is None, "dates are no role"


def test_a_card_signer_under_a_cross_certified_cards_root_signs_no_list() -> None:
    """The reverse role: the status root S cross-certified the card root R's key, and the card signer's list
    [card leaf, cross] was a path to S and none to R. The list is refused: the leaf was issued by R."""
    r = root("Card Root")
    s = root("Status Root")
    cross = certificate("Card Root", r[1], s, ca=True, annex_b=True)
    cards = leaf("Cards", r)
    e = entry([r[0]], [s[0]])
    assert _signs_cards([cards[0], cross], e)
    with pytest.raises(StatusError, match="credential signer"):
        open_token(status_list(cards, [cards[0], cross]), LIST, e, time.time())


def test_unrelated_roots_keep_both_roles_working() -> None:
    """Two roots of their own: each signer plays its role. (With one name for both, as this test once had it, the
    list signer's name is the credential signer's and neither signs: the name is the rule, crypto3 and crypto4.)"""
    r = root("Card Root")
    s = root("Status Root")
    cards, lists = leaf("Cards", r), leaf("List signer", s, "status.issuer.test")
    e = entry([r[0]], [s[0]], signers=frozenset({"status.issuer.test"}))
    assert check.issuer_of([cards[0]], ISSUER, [e], now()) == e
    assert check.issuer_of([lists[0]], ISSUER, [e], now()) is None
    assert open_token(status_list(lists, [lists[0]]), LIST, e, time.time()).value(0) == 0
    with pytest.raises(StatusError, match="not under the entry's roots"):
        open_token(status_list(cards, [cards[0]]), LIST, e, time.time())
    one_name = entry([r[0]], [s[0]])
    assert check.issuer_of([cards[0]], ISSUER, [one_name], now()) is None


# At a load: an entry whose two roots are not apart, and whose list signer carries its name, does not load.


def related() -> list[tuple[str, x509.Certificate, x509.Certificate, Made]]:
    """Pairs of a card root and a status root that are not apart, each with a card signer under the card root."""
    r = root("Card Root")
    cards = leaf("Cards", r)
    under = ca("Status CA", r)[0]
    elsewhere = certificate("Another Name", r[1], ca=True)  # R's key under another name
    under_by_key = certificate("Status CA", key(), (elsewhere, r[1]), ca=True, annex_b=True)
    s = root("Status Root")
    r_under_s = certificate("Card Root", r[1], s, ca=True, annex_b=True)
    return [
        ("a status CA the card root issued", r[0], under, cards),
        ("one signed by the card root's key, named apart", r[0], under_by_key, cards),
        ("the card root's key under another name", r[0], elsewhere, cards),
        ("the card root itself", r[0], r[0], cards),
        ("a status root that issued the card root", r_under_s, s[0], cards),
        ("a status root of the card root's name", r[0], root("Card Root")[0], cards),
    ]


@pytest.mark.parametrize("named", [False, True], ids=["signers-default", "signers-named"])
def test_an_entry_whose_status_root_is_not_apart_does_not_load(tmp_path: Path, named: bool) -> None:
    """Refused by the name rule now: the list signer carries the entry's name, whatever its roots."""
    for number, (why, anchor, status_anchor, cards) in enumerate(related()):
        signers: dict[str, Any] = {"signers": ["issuer.test"]} if named else {}
        path = files(tmp_path / f"wrong-{number}", [anchor], [status_anchor], cards, **signers)
        with pytest.raises(PartiesError, match="a list signer must carry a name of its own") as caught:
            Parties(path)
        assert "cannot tell its status lists' signer from its credentials' signer" in str(caught.value), why


def test_an_entry_whose_status_root_is_not_apart_loads_with_a_name_of_its_own_or_one_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The documented ways stay: the list signer has a name of its own (status.signers, not the entry's), or the
    issuer says it signs both with one key (one_key, warned of)."""
    for number, (_, anchor, status_anchor, cards) in enumerate(related()):
        own = files(tmp_path / f"own-{number}", [anchor], [status_anchor], cards, signers=["status.issuer.test"])
        Parties(own)
        one = files(tmp_path / f"one-{number}", [anchor], [status_anchor], cards, one_key=True)
        Parties(one)
    assert "status.one_key is true" in capsys.readouterr().err


def test_roots_apart_load_with_a_name_of_their_own_only(tmp_path: Path) -> None:
    """Two roots of their own, or two sibling CAs of one root pinned each for its role: with one name they no
    longer load (roots apart do not excuse it, crypto3); with a name of its own for the list signer they do."""
    r, s = root("Card Root"), root("Status Root")
    top = root("Top Root")
    cards_ca, status_ca = ca("Cards CA", top), ca("Status CA", top)
    for name, anchors, status_anchors, cards in (
        ("roots", r[0], s[0], leaf("Cards", r)),
        ("siblings", cards_ca[0], status_ca[0], leaf("Cards", cards_ca)),
    ):
        with pytest.raises(PartiesError, match="a name of its own"):
            Parties(files(tmp_path / name, [anchors], [status_anchors], cards))
        Parties(files(tmp_path / f"{name}-own", [anchors], [status_anchors], cards, signers=["status.issuer.test"]))


# End to end: a status CA deeper under the card root than a load can see, the old list key and the second list.


class Deep:
    """A card root R; under it a CA X, and under X the status CA I that the operator pins as status.anchors. A
    load cannot see that I is under R (X is not in the file); the answer must. The issuer has two list signers
    under I, of a name of their own (status.issuer.test, as the entry names them) and of the entry's name beside
    it: the old key (the attacker's, its certificate still valid) and its successor. Such a certificate has both
    names, and signs neither cards nor lists (crypto4: the name is the rule at an answer too); the lists are signed
    by list signers of their own name alone (serving, and serving2 for a second list)."""

    def __init__(self, folder: Path, lists: list[str]) -> None:
        self.root = root("Card Root")
        self.x = ca("Policy CA", self.root)
        self.status_ca = ca("Status CA", self.x)
        self.cards = leaf("Cards", self.root)
        both = ["status.issuer.test", "issuer.test"]
        self.old, self.new = leaf("List signer 1", self.status_ca, both), leaf("List signer 2", self.status_ca, both)
        self.path = files(
            folder, [self.root[0]], [self.status_ca[0]], self.cards, lists, signers=["status.issuer.test"]
        )
        self.serving = leaf("List signer 3", self.status_ca, "status.issuer.test")
        self.serving2 = leaf("List signer 4", self.status_ca, "status.issuer.test")
        (folder / "status.key").write_bytes(key_pem(self.serving[1]))
        (folder / "status.pem").write_bytes(pem(self.serving[0]))

    def chains(self, signer: Made) -> list[list[x509.Certificate]]:
        return [
            [signer[0], self.status_ca[0], self.x[0]],
            [signer[0], self.status_ca[0], self.x[0], self.root[0]],
        ]


def test_the_old_list_key_signs_no_card_after_a_rotation(tmp_path: Path) -> None:
    """crypto.md F2: the list is signed by the current list key; the holder of the previous one (not revoked)
    forged a card the verifier accepted. Its certificate is under the status root: it signs no card."""
    deep = Deep(tmp_path / "conf", [LIST])
    client = serving(tmp_path, deep.path, lists={LIST: deep.serving})
    holder = key()
    code, said = run(client, card(deep.cards, [deep.cards[0]], holder), holder)
    assert (code, said["state"]) == (200, "accepted"), "the honest card, and the honest list, are taken"
    for chain in deep.chains(deep.old):
        code, said = run(client, card(deep.old, chain, holder), holder)
        assert (code, said) == (400, NOT_ISSUERS), len(chain)


def test_the_key_of_one_list_signs_no_card_that_names_another(tmp_path: Path) -> None:
    """crypto.md F2: with two lists signed by two keys, the holder of list 1's key named list 2 in its card, and
    the key comparison (signer_overlap), which looks at the list the card names alone, let it through. No list
    signer signs a card at all, whichever list the card names."""
    deep = Deep(tmp_path / "conf", [LIST, LIST2])
    client = serving(tmp_path, deep.path, lists={LIST: deep.serving, LIST2: deep.serving2})
    holder = key()
    for uri in (LIST, LIST2):
        code, said = run(client, card(deep.cards, [deep.cards[0]], holder, uri), holder)
        assert said["state"] == "accepted", uri
        for chain in deep.chains(deep.old):
            code, said = run(client, card(deep.old, chain, holder, uri), holder)
            assert (code, said) == (400, NOT_ISSUERS), (uri, len(chain))


# mdoc: a list signer never carries the document signer's extended key usage.


def mdoc_entry(iaca: x509.Certificate, status_ca: x509.Certificate) -> IssuerEntry:
    return IssuerEntry(
        "iaca", (iaca,), "", "", frozenset({"org.iso.18013.5.1.mDL"}), frozenset({mdoc.MDOC_DS}),
        format=mdoc.FORMAT, lists=(LIST,), signers=frozenset({"status.issuer.test"}), max_issued_age=86400,
        status_anchors=(status_ca,), status_form="cwt",
    )  # fmt: skip


def test_an_mdoc_list_signer_with_the_document_signers_purpose_signs_no_list(pki: Pki) -> None:
    """The mdoc form of F2 (crypto.md, reasoned there): an entry whose eku allows id-mdl-kp-mdlDS, a list signer
    under a status CA of the IACA that carries it. Its list was refused when its x5chain went up to the status CA
    and taken when it held the leaf alone, and then its key signed mdocs as a document signer. A list signer that
    carries the document signer's purpose is refused, whatever its chain; one that does not signs no mdoc."""
    iaca = root("Test IACA")
    status_ca = ca("Status CA", iaca)
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    both = leaf("List signer", status_ca, "status.issuer.test", extensions=[(purpose, True)])
    e = mdoc_entry(iaca[0], status_ca[0])
    moment = time.time()
    assert mdoc.document_signer(both[0], e), "by its profile it is a document signer"
    for chain in ([both[0]], [both[0], status_ca[0]]):
        assert _signs_cards(chain, e), len(chain)
    with pytest.raises(StatusError, match="credential signer"):
        open_cwt(cwt(pki, moment, key=both[1], leaf=both[0]), LIST, e, moment)
    plain = leaf("List signer", status_ca, "status.issuer.test")
    assert open_cwt(cwt(pki, moment, key=plain[1], leaf=plain[0]), LIST, e, moment).value(1) == 1
    for chain in ([plain[0], status_ca[0]], [plain[0], status_ca[0], iaca[0]]):
        assert mdoc.issuer_of(chain, [e], now()) is None, len(chain)
