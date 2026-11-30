"""A session on the same device and one on another (OpenID4VP 1.0, the response code): a party that opens the link
on the phone that holds the wallet gets the verdict only through the browser the wallet sends the person back to,
and a hosted till only ever shows its code to a wallet on another device."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from cunho_verifier.parties import Parties, PartiesError
from eudi_probe import jwe
from tests.demo.test_verifier import CARD, Issued, b64d, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_parties import CLAIMS, KEY, OTHER_KEY, against, bearer, party, serving, write_parties
from tests.engine.helpers import Pki

BACK = "https://cantina.example/login/wallet"  # the party's own page the wallet sends the person back to
SAME = {"query": "student-card", "device": "same", "redirect_uri": BACK}


def started(client: TestClient, body: dict[str, Any], key: str = KEY) -> dict[str, Any]:
    made = client.post("/v1/parties/cantina/requests", json=body, headers=bearer(key))
    assert made.status_code == 201, made.text
    return dict(made.json())


def answered(client: TestClient, card: Issued, made: dict[str, Any]) -> Any:
    """The wallet of whoever opens the link: it fetches the request, answers it with card, and is told where to
    send its holder next."""
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    request = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
    presentation = card.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    path = urlsplit(request["response_uri"]).path
    return client.post(
        path, content=f"response={sealed}", headers={"Content-Type": "application/x-www-form-urlencoded"}
    )


def read(client: TestClient, made: dict[str, Any], code: str | None = None, key: str = KEY) -> Any:
    headers = bearer(key) | ({"Response-Code": code} if code is not None else {})
    return client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=headers)


def test_a_link_sent_to_someone_else_gives_its_sender_nothing(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The tester's attack (pentest 1, F1): an attacker starts a login at the party's site in his own browser, and
    sends the openid4vp link the party got for it to a victim. The victim's wallet answers. On the same device the
    wallet is sent back, with a response code, to the party's page in the victim's browser; the party reads the
    verdict only with that code, so the attacker's browser session, which never sees it, gets nothing."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY, redirect_uris=[BACK]))
    client = serving(tmp_path, path)
    with against(issued, monkeypatch, client):
        attackers = started(client, SAME)
        assert attackers["device"] == "same" and "qr" not in attackers, "a code for another device is not offered"
        victim = Issued(issued.issuer, issued.wallet, {**CARD, "institution": "Victim University"})
        posted = answered(client, victim, attackers)
        assert posted.status_code == 200
        back = posted.json()["redirect_uri"]
        assert back.startswith(BACK + "#response_code=") and set(posted.json()) == {"redirect_uri"}
        code = back.partition("#response_code=")[2]
        assert len(code) == 43
        # The attacker's browser session: the party's backend reads it without the code, and gets nothing at all,
        # as for a request nobody made. A wrong code, another session's code, or one of another form, the same.
        for wrong in (None, "A" * 43, code[:-1] + ("A" if code[-1] != "A" else "B"), "\ud800", code + "x"):
            got = client.get(
                f"/v1/parties/cantina/requests/{attackers['id']}",
                headers=bearer(KEY)
                | ({"Response-Code": wrong.encode("utf-8", "replace").decode("latin-1")} if wrong else {}),
            )
            assert got.status_code == 404, wrong
        assert client.delete(f"/v1/parties/cantina/requests/{attackers['id']}", headers=bearer(KEY)).status_code == 404
        # The victim's browser comes back to the party's page with the code: there, and only there, the verdict.
        verdict = read(client, attackers, code)
        assert verdict.status_code == 200 and verdict.json()["state"] == "accepted"
        assert verdict.json()["claims"]["institution"] == "Victim University"
        assert read(client, attackers, code).json() == verdict.json(), "the same answer at every read"
        assert read(client, attackers, code, OTHER_KEY).status_code == 401
        gone = client.delete(
            f"/v1/parties/cantina/requests/{attackers['id']}", headers=bearer(KEY) | {"Response-Code": code}
        )
        assert gone.status_code == 204 and read(client, attackers, code).status_code == 404


def test_a_same_device_start_names_one_of_the_party_s_own_redirect_uris(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The redirect URI is the party's, as it registered it, exactly: a start that names another, names one for a
    session on another device, or asks for the same device without one, is refused. A party that registered none
    has no same-device sessions."""
    path = write_parties(
        tmp_path / "conf", pki, party("cantina", KEY, redirect_uris=[BACK]), party("biblioteca", OTHER_KEY)
    )
    client = serving(tmp_path, path)
    with against(issued, monkeypatch, client):
        for body in (
            {"query": "student-card", "device": "same"},
            {"query": "student-card", "device": "same", "redirect_uri": "https://evil.example/login"},
            {"query": "student-card", "device": "same", "redirect_uri": BACK + "/"},
            {"query": "student-card", "device": "same", "redirect_uri": BACK.upper()},
            {"query": "student-card", "redirect_uri": BACK},
            {"query": "student-card", "device": "cross", "redirect_uri": BACK},
            {"query": "student-card", "device": "both"},
        ):
            refused = client.post("/v1/parties/cantina/requests", json=body, headers=bearer(KEY))
            assert refused.status_code == 400, body
        library = client.post("/v1/parties/biblioteca/requests", json=SAME, headers=bearer(OTHER_KEY))
        assert library.status_code == 400
        # A session shown as a code on another device is what it was: the wallet is sent nowhere, and the verdict
        # is read with the party's key alone. (What it cannot prevent, a code passed on to someone else, is said in
        # VERIFIER.md.)
        made = started(client, {"query": "student-card"})
        assert made["device"] == "cross" and made["qr"].startswith("<svg")
        posted = answered(client, issued, made)
        assert (posted.status_code, posted.json()) == (200, {})
        assert read(client, made).json()["state"] == "accepted"


@pytest.mark.parametrize(
    "redirect_uris",
    [
        [],
        ["http://cantina.example/back"],
        ["https://cantina.example/back#here"],
        ["https://user@cantina.example/back"],
        ["https://Cantina.example/back"],
        ["https://cantina.example\\@evil.example/back"],
        [BACK, BACK],
        "https://cantina.example/back",
    ],
)
def test_a_party_s_redirect_uris_are_https_urls_with_no_fragment_and_no_user_part(
    pki: Pki, tmp_path: Path, redirect_uris: Any
) -> None:
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY, redirect_uris=redirect_uris))
    with pytest.raises(PartiesError, match="redirect_uris"):
        Parties(path)
