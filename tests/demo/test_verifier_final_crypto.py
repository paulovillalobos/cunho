"""The final attack on forged presentations, each finding a test: F1,
an SD-JWT VC's claims that a verdict rests on are never taken from a disclosure; F2, the certificate that signs an
issuer's status lists is never its credentials' signer, nor the reverse, and an entry whose configuration cannot
tell the two apart does not load; F3, the rule that a PID's claims are registered typed holds at every answer to an
open session, as it does when the file loads."""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from cunho.jose import jwk_from_public_key
from cunho_verifier import check
from cunho_verifier.check import IssuerEntry
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import ListKeys, StatusCopy, Statuses, _signs_cards
from eudi_probe import jwe
from tests.demo.test_verifier import VCT
from tests.demo.test_verifier_parties import CLAIMS, KEY, LIST, bearer, issuer, party, serving, write_parties
from tests.engine.helpers import Pki, certificate

CARD = {"student_status": "Ativo", "institution": "Universidade", "valid_until": "2099-07-31"}
PID = "urn:eudi:pid:1"


# What an attacker (or an issuer) sends: SD-JWT VCs signed by keys of the test PKI (after the attacker's pochelp).


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jws(key: ec.EllipticCurvePrivateKey, header: dict[str, Any], payload: dict[str, Any]) -> str:
    signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def key_of(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


def credential(
    key: ec.EllipticCurvePrivateKey,
    leaf: x509.Certificate,
    holder: ec.EllipticCurvePrivateKey,
    plain: dict[str, Any],
    hidden: dict[str, Any],
    vct: str = VCT,
) -> tuple[str, dict[str, str]]:
    disclosures = {n: b64u(json.dumps([b64u(secrets.token_bytes(16)), n, v]).encode()) for n, v in hidden.items()}
    payload: dict[str, Any] = {"iss": "https://issuer.test", "vct": vct}
    payload["cnf"] = {"jwk": jwk_from_public_key(holder.public_key())}
    payload["status"] = {"status_list": {"idx": 7, "uri": LIST}}
    payload |= plain
    if disclosures:
        payload["_sd"] = sorted(b64u(hashlib.sha256(d.encode()).digest()) for d in disclosures.values())
        payload["_sd_alg"] = "sha-256"
    x5c = [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]
    return jws(key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c}, payload), disclosures


def request_for(client: TestClient, query: str) -> tuple[dict[str, Any], dict[str, Any]]:
    made = client.post("/v1/parties/cantina/requests", json={"query": query}, headers=bearer(KEY)).json()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    request = json.loads(base64.urlsafe_b64decode(client.get(urlsplit(request_uri).path).text.split(".")[1] + "=="))
    return made, request


def present(
    client: TestClient, request: dict[str, Any], jwt: str, shown: list[str], holder: ec.EllipticCurvePrivateKey
) -> Any:
    body = jwt + "~" + "".join(f"{d}~" for d in shown)
    kb = {"iat": int(time.time()), "aud": request["client_id"], "nonce": request["nonce"]}
    kb["sd_hash"] = b64u(hashlib.sha256(body.encode()).digest())
    presentation = body + jws(holder, {"typ": "kb+jwt", "alg": "ES256"}, kb)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=form)


def verdict(client: TestClient, made: dict[str, Any]) -> Any:
    return client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()


# F1


@pytest.mark.parametrize(
    "hidden",
    [
        {"exp": 1},
        {"nbf": 4_000_000_000},
        {"iss": "https://issuer.test"},
        {"iat": 1},
        {"status": {"status_list": {"idx": 1, "uri": LIST}}},
        {"vct": VCT},
    ],
    ids=["exp", "nbf", "iss", "iat", "status", "vct"],
)
def test_f1_a_disclosure_of_a_claim_the_verdict_rests_on_is_refused(
    pki: Pki, tmp_path: Path, hidden: dict[str, Any]
) -> None:
    """crypto.md F1: exp (or nbf) in a disclosure was never held to; the card was accepted. A disclosure that names
    a claim an SD-JWT VC never discloses (draft-ietf-oauth-sd-jwt-vc) is now refused, as disclosure."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    holder = ec.generate_private_key(ec.SECP256R1())
    jwt, disclosures = credential(key_of(pki.root / "signing.key"), pki.issuer_leaf, holder, CARD, hidden)
    made, request = request_for(client, "student-card")
    assert present(client, request, jwt, list(disclosures.values()), holder).status_code == 200
    said = verdict(client, made)
    assert (said["state"], said["code"]) == ("refused", "disclosure")


def test_f1_a_withheld_exp_cannot_be_seen_and_the_status_list_still_decides(pki: Pki, tmp_path: Path) -> None:
    """What cannot be told: a disclosure the holder withholds is a digest, and its name is unknown. Such a card reads
    as one without an end, and is then held to its status list (a card without exp is accepted only while its
    status says valid), as VERIFIER.md says."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    holder = ec.generate_private_key(ec.SECP256R1())
    jwt, _ = credential(key_of(pki.root / "signing.key"), pki.issuer_leaf, holder, CARD, {"exp": 1})
    made, request = request_for(client, "student-card")
    assert present(client, request, jwt, [], holder).status_code == 200
    assert verdict(client, made)["state"] == "accepted"


# F2


def test_f2_a_card_signed_with_the_status_list_key_is_not_the_issuers(pki: Pki, tmp_path: Path) -> None:
    """crypto.md F2: the status-list signer's certificate had the credential signer's profile, and a card it signed
    was accepted as the issuer's. The test issuer's list signer now carries a name of its own (status.issuer.test),
    which the entry names in status.signers: a card it signs is no card of the entry."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    status_leaf = x509.load_pem_x509_certificates((pki.root / "status.pem").read_bytes())[0]
    holder = ec.generate_private_key(ec.SECP256R1())
    jwt, _ = credential(key_of(pki.root / "status.key"), status_leaf, holder, CARD, {})
    made, request = request_for(client, "student-card")
    assert present(client, request, jwt, [], holder).status_code == 400
    assert verdict(client, made) == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}


def test_f2_an_entry_that_cannot_tell_the_two_roles_apart_does_not_load(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    same = issuer(status={"lists": [LIST], "max_issued_age": 86400})  # signers default to the entry's own name
    named_alike = issuer(status={"lists": [LIST], "signers": ["issuer.test"], "max_issued_age": 86400})
    for number, entry in enumerate((same, named_alike)):
        with pytest.raises(PartiesError, match="cannot tell its status lists' signer from its credentials' signer"):
            Parties(write_parties(tmp_path / f"wrong-{number}", pki, party("cantina", KEY, issuers=[entry])))
    # An issuer that signs both with one key says so, and is warned at every load.
    one = issuer(status={"lists": [LIST], "one_key": True, "max_issued_age": 86400})
    Parties(write_parties(tmp_path / "one", pki, party("cantina", KEY, issuers=[one])))
    said = capsys.readouterr().err
    assert "WARNING" in said and "status.one_key is true" in said


def test_f2_one_certificate_or_one_key_plays_one_role(pki: Pki) -> None:
    """A certificate taken as the entry's list signer is refused as its credential signer, and the reverse; and one
    key under two certificates (one named for cards, one for lists) is caught at the verdict (signer_overlap),
    unless the entry says the issuer uses one key (one_key)."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = certificate("Root", root_key, ca=True)
    key = ec.generate_private_key(ec.SECP256R1())
    both = certificate("Both", key, (root, root_key), san=["issuer.test", "status.issuer.test"], annex_b=True)
    entry = IssuerEntry(
        "e", (root,), "issuer.test", "https://issuer.test", frozenset({VCT}), lists=(LIST,),
        signers=frozenset({"status.issuer.test"}), max_issued_age=600,
    )  # fmt: skip
    moment = dt.datetime.fromtimestamp(time.time(), dt.UTC)
    assert check.signs_cards([both], entry) and check.signs_lists([both], entry)
    assert check.issuer_of([both], "https://issuer.test", [entry], moment) is None, "a list signer signs no card"
    assert _signs_cards([both], entry), "and a card signer signs no list (open_token, open_cwt)"
    cards = certificate("Cards", key, (root, root_key), san=["issuer.test"], annex_b=True)
    lists = certificate("Lists", key, (root, root_key), san=["status.issuer.test"], annex_b=True)
    assert check.issuer_of([cards], "https://issuer.test", [entry], moment) == entry
    assert check.same_key(cards, lists) and not check.same_key(cards, root)
    copy = StatusCopy("d", int(time.time()), None, None, 1, b"\x00", time.time(), time.time() + 3600, (lists,))
    statuses = Statuses.__new__(Statuses)
    statuses._chains = None  # noqa: SLF001
    statuses.list_keys = ListKeys(None)
    statuses.copy = lambda key, entry=None: copy  # type: ignore[method-assign]
    lookup = Statuses.lookup(statuses, "cantina", 600)
    assert lookup(SimpleNamespace(entry=entry, chain=[cards]), LIST, 0, time.time()) == "signer_overlap"  # type: ignore[arg-type]
    one = dataclasses.replace(entry, one_key=True)
    assert lookup(SimpleNamespace(entry=one, chain=[cards]), LIST, 0, time.time()) == "valid"  # type: ignore[arg-type]


# F3


TYPED = {"format": "dc+sd-jwt", "type": PID, "path": ["family_name"]}


def files(pki: Pki, folder: Path, typed: bool) -> Path:
    queries = dict(party("cantina", KEY)["queries"])
    if typed:
        queries["pid-name"] = {
            "vct": PID, "claims": ["family_name"], "issuers": ["universidade"], "max_status_age": 600,
        }  # fmt: skip
    registered = [*CLAIMS, "family_name", *([TYPED] if typed else [])]
    made = party("cantina", KEY, issuers=[issuer(types=[VCT, PID])], registered=registered, queries=queries)
    return write_parties(folder, pki, made)


def test_f3_an_open_pid_session_ends_when_its_typed_registration_is_withdrawn(pki: Pki, tmp_path: Path) -> None:
    """crypto.md F3: the typed rule was held when the file loaded and not at the answer; a session opened before
    the withdrawal released the PID's family_name through a plain name registered for the student card."""
    path = files(pki, tmp_path / "conf", typed=True)
    client = serving(tmp_path, path)
    _, request = request_for(client, "pid-name")
    # The operator withdraws the typed registration (and the PID query): only the plain name is left registered.
    data = json.loads(path.read_text())
    data["parties"][0]["registered"] = [*CLAIMS, "family_name"]
    del data["parties"][0]["queries"]["pid-name"]
    path.write_text(json.dumps(data))
    os.utime(path, (time.time() + 5, time.time() + 5))
    holder = ec.generate_private_key(ec.SECP256R1())
    signer_key = key_of(pki.root / "signing.key")
    jwt, disclosures = credential(signer_key, pki.issuer_leaf, holder, {}, {"family_name": "Silva"}, vct=PID)
    posted = present(client, request, jwt, [disclosures["family_name"]], holder)
    assert posted.status_code == 400 and posted.json() == {"error": "session_over"}
