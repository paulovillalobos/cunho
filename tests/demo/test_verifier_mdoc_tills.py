"""Two hosted tills of one party in a pilot deployment, one enrolled for an SD-JWT VC query and one for an mdoc
query: each asks for its own credential, each is told its own verdict, and an answer of one format at the other's
till ends nothing."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.cli as cli
from cunho.jose import b64u_decode, thumbprint
from cunho.service import Issuer
from eudi_probe import jwe
from tests.demo.test_verifier import FORM, Issued, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import Node, party_file
from tests.demo.test_verifier_mdoc import DOCTYPE, Held
from tests.demo.test_verifier_parties import LIST
from tests.demo.test_verifier_pilot import CANTINA, a_healthy_node, deployed, fetched, node  # noqa: F401
from tests.demo.test_verifier_till import OWN, PAGE, cookie, poll, present
from tests.engine.helpers import Pki, Wallet, certificate, pem
from tests.engine.test_mdoc import IBAN_NS, mdoc_settings


@pytest.fixture(autouse=True)
def one_clock(monkeypatch: pytest.MonkeyPatch, issued: Issued) -> None:  # noqa: F811
    monkeypatch.setattr(cli.time, "time", issued.issuer.time)


@pytest.fixture
def mdoc_held(
    make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki, tmp_path: Path
) -> Held:
    """An mdoc of the IBAN under an IACA of the test's own, whose document signer names no CRL (the pilot reads
    CRLs at their public address, which a test has none of), issued on the SD-JWT issuer's clock."""
    key, signer_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"), x509.NameAttribute(NameOID.COMMON_NAME, "IACA 2")]
    )
    root = certificate("IACA 2", key, ca=True, path_length=0, name=name, annex_b=True)
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.0.18013.5.1.2")])
    signer = certificate("Document Signer 2", signer_key, (root, key), annex_b=True, extensions=[(purpose, True)])
    folder = tmp_path / "iaca2"
    folder.mkdir()
    (folder / "iaca.pem").write_bytes(pem(root))
    (folder / "ds.pem").write_bytes(pem(signer) + pem(root))
    (folder / "ds.key").write_bytes(
        signer_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    files = {
        "mdoc_signing_key": folder / "ds.key",
        "mdoc_signing_chain": folder / "ds.pem",
        "mdoc_trust_anchors": folder / "iaca.pem",
    }
    issuer = make_issuer(**mdoc_settings(pki, **files), status_revocation_jitter=0)
    return Held(issuer, wallet_for(issuer))


def till_for(node: Node, client: TestClient, query: str, label: str) -> dict[str, str]:  # noqa: F811
    """A till of cantina enrolled and confirmed for query: the headers its page's calls carry."""
    link = node.run("till", "add", "cantina", query, label).strip().splitlines()[-1]
    code = urlsplit(link).fragment
    answer = client.post("/till/enrol", json={"code": code}, headers=OWN)
    assert answer.status_code == 200, answer.text
    token = answer.headers["set-cookie"].split(";")[0].removeprefix(f"{module.TILL_COOKIE}=")
    client.cookies.clear()
    node.run("till", "confirm", code.split(".")[0], answer.json()["confirm"])
    assert client.app.state.reload()  # type: ignore[attr-defined]
    return OWN | cookie(token)


def mdoc_answer(client: TestClient, held: Held, made: dict[str, Any]) -> Any:
    _, request, _ = fetched(client, made)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    presentation = held.present(
        client_id=request["client_id"],
        nonce=request["nonce"],
        thumbprint=b64u_decode(thumbprint(enc)),
        response_uri=request["response_uri"],
        wanted={IBAN_NS: ["iban"]},
    )
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=FORM | CANTINA)


def verdict_of(client: TestClient, till: dict[str, str], made: dict[str, Any]) -> dict[str, Any]:
    for _ in range(3):
        told = poll(client, till, made).json()
        if told.get("state") == "done":
            return dict(told["result"])
    raise AssertionError(told)


def test_two_tills_of_one_party_one_for_an_sd_jwt_vc_and_one_for_an_mdoc(
    issued: Issued,  # noqa: F811
    mdoc_held: Held,
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    root = mdoc_held.issuer.settings.mdoc_trust_anchors
    assert root is not None
    (node.parties / "iaca2.pem").write_bytes(root.read_bytes())
    (node.parties / "mdoc-sample.txt").write_text(mdoc_held.credential)
    roots = Path(node.environ["VERIFIER_TEST_ROOTS"])
    roots.write_bytes(roots.read_bytes() + root.read_bytes())
    cantina = party_file("cantina")
    entry = {
        "id": "iaca2",
        "class": "eaa",
        "format": "mso_mdoc",
        "anchors": "iaca2.pem",
        "types": [DOCTYPE],
        "eku": [],
        "sample": "mdoc-sample.txt",
        "status": {"lists": [LIST], "anchors": "roots.pem", "signers": ["status.issuer.test"], "max_issued_age": 86400},
    }
    query = {
        "format": "mso_mdoc",
        "doctype": DOCTYPE,
        "claims": [[IBAN_NS, "iban"]],
        "till_display": [[IBAN_NS, "iban"]],
        "issuers": ["iaca2"],
        "max_status_age": 600,
    }
    node.write(
        "cantina",
        issuers=[*cantina["issuers"], entry],
        registered=[*cantina["registered"], {"format": "mso_mdoc", "type": DOCTYPE, "path": [IBAN_NS, "iban"]}],
        queries={**cantina["queries"], "iban": query},
    )
    node.run("apply")
    client = deployed(node, pki, tmp_path)
    card_till = till_for(node, client, "student-card", "balcão 1")
    mdoc_till = till_for(node, client, "iban", "balcão 2")

    card_code = client.post("/till/sessions", json={"page": PAGE}, headers=card_till).json()
    mdoc_code = client.post("/till/sessions", json={"page": PAGE}, headers=mdoc_till).json()
    _, card_request, _ = fetched(client, card_code)
    _, mdoc_request, _ = fetched(client, mdoc_code)
    assert card_request["dcql_query"]["credentials"][0]["format"] == "dc+sd-jwt"
    assert mdoc_request["dcql_query"]["credentials"][0]["meta"] == {"doctype_value": DOCTYPE}
    # Each format at the other's till: a hint, and the code stays open.
    assert mdoc_answer(client, mdoc_held, card_code).status_code == 400
    assert present(client, issued, mdoc_code).status_code == 400
    # Each at its own: accepted, and each till is told its own verdict, what its query lets it show.
    assert present(client, issued, card_code).status_code == 200
    assert mdoc_answer(client, mdoc_held, mdoc_code).status_code == 200
    assert verdict_of(client, card_till, card_code)["outcome"] == "accepted"
    shown = verdict_of(client, mdoc_till, mdoc_code)
    assert shown["outcome"] == "accepted" and shown["claims"] == {f"{IBAN_NS}/iban": "PT50000201231234567890154"}
