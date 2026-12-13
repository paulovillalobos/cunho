"""The connect-once API in a pilot deployment (VERIFIER_ENV set, parties applied one by one): a choice of two
formats, "all", an entry's country and a callback work there as in the demo's mode, with the pilot's own rules
kept (a party's host, its own certificate, the handle)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho.jose import b64u_decode, thumbprint
from cunho.service import Issuer  # noqa: F401 - the fixtures' type
from eudi_probe import jwe
from tests.demo.test_verifier import CARD, FORM, VCT, Issued, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node, party_file
from tests.demo.test_verifier_mdoc import DOCTYPE, Held
from tests.demo.test_verifier_mdoc_tills import mdoc_held, one_clock  # noqa: F401 - fixtures
from tests.demo.test_verifier_parties import CLAIMS, KEY, LIST, bearer, crafted
from tests.demo.test_verifier_pilot import API, CANTINA, a_healthy_node, fetched, node  # noqa: F401 - fixtures
from tests.engine.helpers import Pki
from tests.engine.test_mdoc import IBAN_NS

HOOK = "https://backend.cantina.example/verdicts"
IBAN = "PT50000201231234567890154"


def applied(node: Node, held: Held, code: int = 0, **overrides: Any) -> None:  # noqa: F811
    """cantina applied with the student card's issuer and the IBAN's, each of Portugal, both queries taking "all"
    their party holds, one choice of the two, and a callback."""
    root = held.issuer.settings.mdoc_trust_anchors
    assert root is not None
    (node.parties / "iaca2.pem").write_bytes(root.read_bytes())
    (node.parties / "mdoc-sample.txt").write_text(held.credential)
    roots = Path(node.environ["VERIFIER_TEST_ROOTS"])
    roots.write_bytes(roots.read_bytes() + root.read_bytes())
    cantina = party_file("cantina")
    entry = {
        "id": "iaca2",
        "class": "eaa",
        "country": "PT",
        "format": "mso_mdoc",
        "anchors": "iaca2.pem",
        "types": [DOCTYPE],
        "eku": [],
        "sample": "mdoc-sample.txt",
        "status": {"lists": [LIST], "anchors": "roots.pem", "signers": ["status.issuer.test"], "max_issued_age": 86400},
    }
    iban = {"format": "mso_mdoc", "doctype": DOCTYPE, "claims": [[IBAN_NS, "iban"]], "issuers": "all",
            "max_status_age": 600}  # fmt: skip
    card = cantina["queries"]["student-card"] | {"issuers": "all"}
    document: dict[str, Any] = {
        "issuers": [cantina["issuers"][0] | {"country": "PT"}, entry],
        "registered": [*cantina["registered"], {"format": "mso_mdoc", "type": DOCTYPE, "path": [IBAN_NS, "iban"]}],
        "queries": {"student-card": card, "iban": iban},
        "any_of": {
            "either": {
                "queries": ["student-card", "iban"],
                "claims": {"shown": {"student-card": "institution", "iban": [IBAN_NS, "iban"]}},
            }
        },
        "callback": HOOK,
    }
    node.write("cantina", **(document | overrides))
    node.run("apply", code=code)


def deployed(node: Node, pki: Pki, sent: list[tuple[str, bytes]]) -> TestClient:  # noqa: F811
    for name in ("status.key", "status.pem"):
        (node.parties / name).write_bytes((pki.root / name).read_bytes())
    settings = module.Settings(
        f"https://api.{DOMAIN}", node.data, [], VCT, {}, env=node.environ["VERIFIER_ENV"], domain=DOMAIN,
        wrap_key_file=node.k0,
    )  # fmt: skip

    def send(url: str, body: bytes) -> bool:
        sent.append((url, body))
        return True

    app = module.create_app(settings, fetch_list=crafted(node.parties), send_callback=send)
    app.state.statuses.refresh()
    return TestClient(app)


def begin(client: TestClient, query: str) -> dict[str, Any]:
    started = client.post("/v1/parties/cantina/requests", json={"query": query}, headers=bearer(KEY) | API)
    assert started.status_code == 201, started.text
    return dict(started.json())


def answer(client: TestClient, request: dict[str, Any], token: dict[str, Any]) -> Any:
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": token, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=FORM | CANTINA)


def verdict(client: TestClient, made: dict[str, Any]) -> dict[str, Any]:
    headers = bearer(KEY) | {"Request-Handle": made["handle"]} | API
    return dict(client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=headers).json())


def test_a_pilot_party_asks_once_for_either_format_and_is_told_when_the_verdict_is_in(
    issued: Issued,  # noqa: F811
    mdoc_held: Held,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    applied(node, mdoc_held)
    sent: list[tuple[str, bytes]] = []
    client = deployed(node, pki, sent)
    told = client.get("/v1/parties/cantina", headers=bearer(KEY) | API).json()
    assert told["accepts"] == {"student-card": ["universidade"], "iban": ["iaca2"]}, '"all", each of its own format'
    assert told["issuers"] == {
        "universidade": {"class": "eaa", "format": "dc+sd-jwt", "country": "PT"},
        "iaca2": {"class": "eaa", "format": "mso_mdoc", "country": "PT"},
    }
    assert told["any_of"] == {"either": {"queries": ["student-card", "iban"], "claims": ["shown"], "ready": True}}
    assert told["callback"] is True

    # One request, on the party's own host and under its own certificate, offers both.
    made = begin(client, "either")
    _, request, _ = fetched(client, made)
    dcql = request["dcql_query"]
    assert [card["format"] for card in dcql["credentials"]] == ["dc+sd-jwt", "mso_mdoc"]
    assert dcql["credential_sets"] == [{"options": [["card1"], ["card2"]]}]
    assert urlsplit(request["response_uri"]).hostname == f"cantina.{DOMAIN}"
    card = issued.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
    assert answer(client, request, {"card": [card]}).status_code == 400, "the id of a request for one query"
    assert answer(client, request, {"card1": [card]}).status_code == 200
    # The verdict is the handle's alone, as every pilot verdict; it names the query answered and the country.
    assert client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY) | API).status_code == 404
    as_card = verdict(client, made)
    assert as_card["state"] == "accepted" and as_card["claims"] == {"shown": CARD["institution"]}
    assert (as_card["query"], as_card["issuer_id"], as_card["issuer_country"]) == ("student-card", "universidade", "PT")
    callbacks = client.app.state.callbacks  # type: ignore[attr-defined]
    assert callbacks.settled() and len(sent) == 1
    assert sent[0][0] == HOOK
    assert json.loads(sent[0][1]) == {"event": "verdict", "party": "cantina", "id": made["id"]}
    assert made["handle"] not in sent[0][1].decode(), "the handle stays with whoever started the request"

    # The same request answered with the mdoc.
    made = begin(client, "either")
    _, request, _ = fetched(client, made)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    document = mdoc_held.present(
        client_id=request["client_id"],
        nonce=request["nonce"],
        thumbprint=b64u_decode(thumbprint(enc)),
        response_uri=request["response_uri"],
        wanted={IBAN_NS: ["iban"]},
    )
    assert answer(client, request, {"card1": [document]}).status_code == 400, "an mdoc where the SD-JWT VC was asked"
    assert answer(client, request, {"card2": [document]}).status_code == 200
    as_mdoc = verdict(client, made)
    assert as_mdoc["state"] == "accepted" and as_mdoc["claims"] == {"shown": IBAN}
    assert (as_mdoc["query"], as_mdoc["issuer_id"], as_mdoc["issuer_country"]) == ("iban", "iaca2", "PT")
    assert callbacks.settled() and len(sent) == 2

    # A hosted till asks one query: a choice is the API's.
    capsys.readouterr()
    node.run("till", "add", "cantina", "either", "balcão", code=1)
    assert "either" in capsys.readouterr().err


def test_a_pilot_party_s_new_fields_are_checked_when_it_is_applied(
    mdoc_held: Held,  # noqa: F811
    node: Node,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:
    wrong: list[tuple[dict[str, Any], str]] = [
        ({"callback": "http://backend.cantina.example/verdicts"}, "callback"),
        ({"callback": "https://user@backend.cantina.example/verdicts"}, "callback"),
        ({"any_of": {"either": {"queries": ["student-card"]}}}, "must name 2 to 4 of the party's queries"),
        ({"any_of": {"iban": {"queries": ["student-card", "iban"]}}}, "has the id of one of the party's queries"),
    ]
    for overrides, said in wrong:
        capsys.readouterr()
        applied(node, mdoc_held, code=1, **overrides)
        assert said in capsys.readouterr().err, overrides
    applied(node, mdoc_held)
