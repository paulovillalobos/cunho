"""The hosted till of a pilot deployment (src/cunho_verifier/app.py, the routes under /till): a device becomes a
till by an enrolment the operator confirms; a till holds one code at a time; its page alone reads the result, with
the secret each code came with; and the result holds only what the query lets a till show."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.cli as cli
from cunho_verifier import applied as sets_module
from cunho_verifier.texts import CODES, RESULTS, TILL, displayed, sentence, till_texts
from eudi_probe import jwe
from tests.demo.test_verifier import FORM, VCT, Issued, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node, party_file
from tests.demo.test_verifier_parties import CLAIMS, KEY, bearer
from tests.demo.test_verifier_pilot import (  # noqa: F401 - the last two are fixtures
    API,
    CANTINA,
    a_healthy_node,
    deployed,
    fetched,
    node,
)
from tests.demo.test_verifier_watch import Hooks, rules
from tests.engine.helpers import Pki

ORIGIN = {"origin": f"https://cantina.{DOMAIN}"}
OWN = CANTINA | ORIGIN  # a call of the party's own page
PAGE, OTHER_PAGE = "A" * 22, "B" * 22


@pytest.fixture(autouse=True)
def one_clock(monkeypatch: pytest.MonkeyPatch, issued: Issued) -> None:  # noqa: F811
    """The commands tell the time as the process does."""
    monkeypatch.setattr(cli.time, "time", issued.issuer.time)


def cookie(token: str) -> dict[str, str]:
    return {"cookie": f"{module.TILL_COOKIE}={token}"}


def opened(node: Node, client: TestClient, label: str = "balcão 1") -> tuple[str, str, str]:  # noqa: F811
    """A device on which the enrolment link was opened: the till id, the device's token and the six digits."""
    link = node.run("till", "add", "cantina", "student-card", label).strip().splitlines()[-1]
    assert link.startswith(f"https://cantina.{DOMAIN}/till/enrol#")
    code = urlsplit(link).fragment
    answer = client.post("/till/enrol", json={"code": code}, headers=OWN)
    assert answer.status_code == 200, answer.text
    set_cookie = answer.headers["set-cookie"]
    token = set_cookie.split(";")[0].removeprefix(f"{module.TILL_COOKIE}=")
    client.cookies.clear()  # every call below says itself which device it is
    return code.split(".")[0], token, answer.json()["confirm"]


def enrolled(node: Node, client: TestClient, label: str = "balcão 1") -> tuple[str, dict[str, str]]:  # noqa: F811
    """A confirmed till: its id, and the headers its page's calls carry."""
    till_id, token, digits = opened(node, client, label)
    assert f"+ till {till_id}" in node.run("till", "confirm", till_id, digits)
    assert client.app.state.reload()  # type: ignore[attr-defined]
    return till_id, OWN | cookie(token)


def code_for(client: TestClient, till: dict[str, str], page: str = PAGE, **more: str) -> dict[str, Any]:
    made = client.post("/till/sessions", json={"page": page} | more, headers=till)
    assert made.status_code == 201, made.text
    return dict(made.json())


def poll(client: TestClient, till: dict[str, str], made: dict[str, Any]) -> Any:
    return client.post("/till/poll", json={"id": made["id"], "secret": made["secret"]}, headers=till)


def present(client: TestClient, card: Issued, made: dict[str, Any], wanted: list[str] = CLAIMS) -> Any:
    _, request, _ = fetched(client, made)
    presentation = card.present(request["nonce"], client_id=request["client_id"], wanted=wanted)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=FORM | CANTINA)


def test_a_device_becomes_a_till_only_when_the_operator_confirms_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client = deployed(node, pki, tmp_path)
    page = client.get("/till/enrol", headers=CANTINA)
    assert page.status_code == 200 and "Registar este dispositivo" in page.text
    assert page.headers["content-security-policy"] == module.PAGE_HEADERS["Content-Security-Policy"]
    assert "<script src=" in page.text and "onclick" not in page.text, "its script is in a file of its own"

    link = node.run("till", "add", "cantina", "student-card", "balcão 1").strip().splitlines()[-1]
    code = urlsplit(link).fragment
    till_id = code.split(".")[0]
    # Only the party's own page may post the code: no origin, another origin, or a sibling host's page, do not.
    for headers in (CANTINA, CANTINA | {"origin": f"https://api.{DOMAIN}"}, OWN | {"sec-fetch-site": "same-site"}):
        assert client.post("/till/enrol", json={"code": code}, headers=headers).status_code == 403
    for wrong in (f"{till_id}.nope", f"{'0' * 16}.{code.split('.')[1]}", "", 7):
        assert client.post("/till/enrol", json={"code": wrong}, headers=OWN).status_code in (400, 404)
    node.run("till", "confirm", till_id, "000000", code=1)
    assert "has not been opened" in capsys.readouterr().err

    answer = client.post("/till/enrol", json={"code": code}, headers=OWN | {"sec-fetch-site": "same-origin"})
    digits = answer.json()["confirm"]
    assert answer.status_code == 200 and len(digits) == 6 and digits.isdigit()
    name, _, attributes = answer.headers["set-cookie"].partition(";")
    token = name.removeprefix("__Host-till=")
    assert name.startswith("__Host-till=") and len(token) == 43
    said = {part.strip().lower() for part in attributes.split(";")}
    assert said == {"httponly", "secure", "samesite=strict", "path=/", "max-age=34560000"}
    client.cookies.clear()
    # Opened first by someone else, the link is of no use to the second, who is told so.
    again = client.post("/till/enrol", json={"code": code}, headers=OWN)
    assert (again.status_code, again.json()) == (409, {"detail": "already_used"})
    assert "set-cookie" not in again.headers

    # The cookie opens nothing yet, and its calls are not those of a stranger.
    till = OWN | cookie(token)
    assert client.post("/till/sessions", json={"page": PAGE}, headers=till).status_code == 401
    assert not client.app.state.sessions.store.items("tillunknown")  # type: ignore[attr-defined]
    wrong = "111111" if digits != "111111" else "222222"
    node.run("till", "confirm", till_id, wrong, code=1)
    assert "2 more tries" in capsys.readouterr().err
    spoken = f"{digits[:3]} {digits[3:]}"  # as the device shows them, and as they are read out
    assert f"+ till {till_id}" in node.run("till", "confirm", till_id, spoken)
    assert [entry["id"] for entry in node.applied()["tills"]] == [till_id]
    assert token not in json.dumps(node.applied()), "the set holds the token's hash"
    assert client.post("/till/sessions", json={"page": PAGE}, headers=till).status_code == 401, "until the set is read"
    assert client.app.state.reload()  # type: ignore[attr-defined]
    assert client.post("/till/sessions", json={"page": PAGE}, headers=till).status_code == 201
    # The page sets the cookie again for an enrolled till, and for nobody else.
    assert "__Host-till=" + token in client.get("/till", headers=CANTINA | cookie(token)).headers["set-cookie"]
    assert "set-cookie" not in client.get("/till", headers=CANTINA | cookie("x" * 43)).headers
    assert "set-cookie" not in client.get("/till", headers=CANTINA).headers

    node.run("till", "revoke", till_id)
    assert client.app.state.reload()  # type: ignore[attr-defined]
    assert client.post("/till/sessions", json={"page": PAGE}, headers=till).status_code == 401
    assert node.applied()["tills"] == []


def test_three_wrong_codes_void_an_enrolment(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client = deployed(node, pki, tmp_path)
    till_id, _, digits = opened(node, client)
    wrong = "111111" if digits != "111111" else "222222"
    node.run("till", "confirm", till_id, wrong, code=1)
    node.run("till", "confirm", till_id, wrong, code=1)
    node.run("till", "confirm", till_id, wrong, code=2)
    assert "void" in capsys.readouterr().err
    node.run("till", "confirm", till_id, digits, code=1)
    assert node.applied()["tills"] == []


def test_a_code_a_card_and_what_the_till_is_told(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """The page asks for a code, a wallet scans and answers it, and the page reads the result with the secret the
    code came with: the outcome and the one claim the query lets a till show. Then the result goes."""
    client = deployed(node, pki, tmp_path)
    till_id, till = enrolled(node, client)
    made = code_for(client, till)
    assert set(made) == {"id", "secret", "link", "qr", "expires_at"} and made["qr"].startswith("<svg")
    assert f"cantina.{DOMAIN}%2Frequest%2F{made['id']}" in made["link"]
    waiting = {"state": "waiting", "hints": 0, "ours": 0, "unlisted": 0}
    assert poll(client, till, made).json() == waiting
    assert present(client, issued, made).status_code == 200
    told = poll(client, till, made)
    assert told.json() == {
        "state": "done",
        "result": {"outcome": "accepted", "claims": {"institution": "Example University (demo)"}},
    }
    assert told.headers["cache-control"] == "no-store"
    assert poll(client, till, made).json() == told.json(), "the same at every read while it lasts"
    # Nobody else reads it: not the party's key, not another secret, not another till, not without the cookie.
    api = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY) | API)
    assert api.status_code == 404
    assert poll(client, till, made | {"secret": "x" * 43}).status_code == 404
    assert poll(client, OWN, made).status_code == 401
    _, other = enrolled(node, client, "balcão 2")
    assert poll(client, other, made).status_code == 404
    mine = {"id": made["id"], "secret": made["secret"]}
    assert client.post("/till/ack", json=mine, headers=other).status_code == 404
    assert client.post("/till/ack", json=mine, headers=till).status_code == 204
    assert poll(client, till, made).status_code == 404
    counted = client.app.state.sessions.usage.of_till("cantina", till_id)  # type: ignore[attr-defined]
    assert {name: n for month in counted.values() for name, n in month.items() if n} == {
        "started": 1,
        "fetched": 1,
        "accepted": 1,
        "collected": 1,
    }

    # A refusal carries its code and no claim of the card.
    made = code_for(client, till)
    assert present(client, issued, made, ["institution"]).status_code == 200
    result = poll(client, till, made).json()["result"]
    assert result["outcome"] == "refused" and result["code"] == "claims" and "claims" not in result


def test_a_till_holds_one_code_at_a_time(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    client = deployed(node, pki, tmp_path)
    _, till = enrolled(node, client)
    first = code_for(client, till)
    # The same page asks again (its reply was lost): the code before is replaced, by this very page.
    second = code_for(client, till)
    assert poll(client, till, first).json()["state"] == "replaced"
    assert poll(client, till, first).json()["by"] == PAGE
    assert fetched_gone(client, first), "a wallet that scanned the replaced code gets nothing"
    # A second window of the same till takes it over, and the first one is told who did.
    third = code_for(client, till, OTHER_PAGE)
    assert poll(client, till, second).json() == {
        "state": "replaced",
        "by": OTHER_PAGE,
        "hints": 0,
        "ours": 0,
        "unlisted": 0,
    }

    # A rotation names the till's current code, and nothing else.
    for unknown in (first["id"], second["id"], "nope"):
        gone = client.post("/till/sessions", json={"page": OTHER_PAGE, "rotate": unknown}, headers=till)
        assert gone.status_code == 404
    assert poll(client, till, third).json()["state"] == "waiting", "and it ended nothing"
    fourth = code_for(client, till, OTHER_PAGE, rotate=third["id"])
    assert poll(client, till, third).json()["state"] == "replaced"
    # A code some wallet has fetched is not rotated away: someone may be using it.
    fetched(client, fourth)
    kept = client.post("/till/sessions", json={"page": OTHER_PAGE, "rotate": fourth["id"]}, headers=till)
    assert (kept.status_code, kept.json()) == (200, {"state": "fetched"})
    assert poll(client, till, fourth).json()["state"] == "fetched"
    assert present(client, issued, fourth).status_code == 200
    assert poll(client, till, fourth).json()["state"] == "done"
    # After its result, the next code; the one with a result is not "replaced".
    fifth = code_for(client, till, OTHER_PAGE)
    assert (
        poll(client, till, fourth).json()["state"] == "done" and poll(client, till, fifth).json()["state"] == "waiting"
    )
    bodies: list[Any] = [{}, {"page": "short"}, {"page": 7}, {"page": PAGE, "rotate": 7}, []]
    for body in bodies:
        assert client.post("/till/sessions", json=body, headers=till).status_code == 400


def fetched_gone(client: TestClient, made: dict[str, Any]) -> bool:
    return client.get(f"/request/{made['id']}", headers=CANTINA).status_code == 404


def test_twelve_codes_a_minute_and_the_one_on_screen_stays(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = deployed(node, pki, tmp_path)
    _, till = enrolled(node, client)
    _, other = enrolled(node, client, "balcão 2")
    last = [code_for(client, till) for _ in range(12)][-1]
    refused = client.post("/till/sessions", json={"page": PAGE}, headers=till)
    assert refused.status_code == 429
    assert poll(client, till, last).json()["state"] == "waiting", "the code on screen was not ended"
    assert code_for(client, other), "another till has its own count"
    later = issued.issuer.time() + 61
    monkeypatch.setattr(module.time, "time", lambda: later)
    assert code_for(client, till)


def test_who_may_call_a_till(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    _, till = enrolled(node, client)
    made = code_for(client, till)
    body = {"id": made["id"], "secret": made["secret"]}
    for path, sent in (("/till/sessions", {"page": PAGE}), ("/till/poll", body), ("/till/ack", body)):
        # Not from another origin, with the cookie or without; not without the cookie; not on another host.
        cross = till | {"origin": "https://evil.example"}
        assert client.post(path, json=sent, headers=cross).status_code == 403
        assert client.post(path, json=sent, headers=till | {"sec-fetch-site": "same-site"}).status_code == 403
        assert client.post(path, json=sent, headers=CANTINA | {"cookie": till["cookie"]}).status_code == 403
        assert client.post(path, json=sent, headers=OWN).status_code == 401
        assert client.post(path, json=sent, headers=till | API).status_code == 404
        assert client.post(path, content=b"[" * 5000, headers=till).status_code in (400, 413)
        assert client.post(path, content=b"[" * 3000, headers=till).status_code == 400
    assert client.get("/till", headers=API).status_code == 404
    assert client.get("/till/till.js", headers=API).status_code == 404
    assert client.get("/till/secrets.txt", headers=CANTINA).status_code == 404
    assert poll(client, till, made).json()["state"] == "waiting", "none of it ended the code"

    # A cookie that is no till's: a revoked device's page, or someone trying tokens. Past five the operator hears.
    client.app.state.look()  # type: ignore[attr-defined]
    stranger = OWN | cookie("s" * 43)
    for _ in range(module.UNKNOWN_TILL_CALLS):
        assert client.post("/till/sessions", json={"page": PAGE}, headers=stranger).status_code == 401
    client.app.state.look()  # type: ignore[attr-defined]
    assert "start till_cookie_unknown cantina" not in rules(hooks)
    for _ in range(20):
        assert client.post("/till/poll", json=body, headers=stranger).status_code == 401
    client.app.state.look()  # type: ignore[attr-defined]
    assert rules(hooks).count("start till_cookie_unknown cantina") == 1
    kept = client.app.state.sessions.store.items("tillunknown")  # type: ignore[attr-defined]
    assert len(kept) == module.UNKNOWN_TILL_CALLS + 1, "a flood of them leaves six rows"

    # While the deployment cannot judge a card, no code is shown.
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)
    refused = client.post("/till/sessions", json={"page": PAGE}, headers=till)
    assert (refused.status_code, refused.json()) == (503, {"detail": "not_ready"})


def test_the_page_is_the_party_s_own_and_carries_no_script_of_its_own(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    # A party whose name tries to be markup, in a page and in the data its script reads.
    # ... and whose address tries to pull the page's own data into itself.
    address = "https://www.example.pt/{{texts}}{{name}}"
    node.write("cantina", name="Cantina <script>alert(1)</script> & Bar", privacy_url=address)
    node.run("apply")
    client = deployed(node, pki, tmp_path)
    page = client.get("/till", headers=CANTINA)
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    for name, value in module.PAGE_HEADERS.items():
        assert page.headers[name] == value
    assert "<script>alert" not in page.text and "</script> &" not in page.text
    assert "Cantina &lt;script&gt;alert(1)&lt;/script&gt; &amp; Bar" in page.text
    assert "Sem carteira? Mostre o cartão físico." in page.text and "+351 220 000 000" in page.text
    assert "Privacidade: https://www.example.pt/{{texts}}{{name}}</p>" in page.text, "a marker in a value is text"
    assert "href=" not in page.text.replace('<link rel="stylesheet" href="/till/till.css">', ""), "no link to leave by"
    assert page.text.count('"lang": "pt-PT"') == 1, "the data is in the page once, where it belongs"
    assert "style=" not in page.text and "onclick" not in page.text
    data = page.text.split('<script id="texts" type="application/json">')[1].split("</script>")[0]
    texts = json.loads(data)
    assert texts["name"] == "Cantina <script>alert(1)</script> & Bar"
    assert texts["unlisted"] == "Esta credencial não é de um emissor aceite neste local (cantina)."
    assert texts["result_accepted"] == "Aceite." and texts["privacy_url"] == address
    for name, kind in module.PAGE_FILES.items():
        got = client.get(f"/till/{name}", headers=CANTINA)
        assert got.status_code == 200 and got.headers["content-type"].startswith(kind)
        assert got.headers["content-security-policy"] == module.PAGE_HEADERS["Content-Security-Policy"]
        assert "innerHTML" not in got.text and "eval(" not in got.text
    # The demo's own pages and calls are not here, and the till is not in the demo.
    assert client.get("/", headers=CANTINA).status_code == 404


def test_the_demo_has_no_hosted_till(pki: Pki, tmp_path: Path) -> None:
    settings = module.Settings("https://verifier.test", tmp_path / "data", [], VCT, {})
    client = TestClient(module.create_app(settings))
    assert client.get("/till").status_code == 404
    assert client.post("/till/sessions", json={"page": PAGE}).status_code == 404
    assert client.post("/till/enrol", json={"code": "x"}).status_code == 404


def test_what_a_till_shows_of_a_claim() -> None:
    assert displayed("Universidade Exemplo") == "Universidade Exemplo"
    assert displayed("a‮b⁦c\x00d\ne‏f") == "abcdef", "no control or direction-changing characters"
    assert displayed("x" * 200) == "x" * 80
    assert displayed(2027) == "2027" and displayed(1.5) == "1.5"
    for other in (True, None, ["a"], {"a": 1}):
        assert displayed(other) == "–"


def test_every_code_has_a_sentence() -> None:
    """Every code a verdict can carry has a sentence in every language, with the party's place in it or without,
    and no sentence is left with a blank. The codes are those the engine can give: read from its source."""
    import re

    import cunho_verifier.check as check
    import cunho_verifier.status as status

    source = Path(check.__file__).read_text() + Path(status.__file__).read_text()
    given = set(re.findall(r'Refused\(\s*"([a-z_]+)"', source)) | set(check.NOT_OURS_TO_REFUSE)
    given |= {"credential_expired", "not_yet_valid", "revoked", "suspended"}
    assert given == set(CODES), "a code the engine gives and the catalogue does not know, or the reverse"
    for language, sentences in RESULTS.items():
        assert set(sentences) == set(CODES) | {"accepted", "other", "not_accepted"}, language
        filled = till_texts(language, "Cantina", "cantina")
        assert all("{" not in line for line in filled.values())
        assert set(TILL[language]) <= set(filled)
        for code in CODES:
            assert sentence(code, language) and "(" not in sentence(code, language), "no place, no brackets"
        assert sentence("rule", language, "bar").endswith("(bar).")
        # Why a card is not accepted for its own state is the holder's business, not the queue's: one sentence
        # for all five, in every language.
        own_state = ("credential_expired", "not_yet_valid", "no_status", "revoked", "suspended")
        assert len({sentence(code, language) for code in own_state}) == 1
        assert sentence(None, language) == sentences["accepted"]
        assert sentence("a code nobody wrote a sentence for", language) == sentences["other"]
    assert sentence("rule", "pt", "bar") == "Esta credencial não cumpre a regra em vigor neste local (bar)."
    assert sentence("revoked", "pt") == sentence("suspended", "pt") and "suspens" not in sentence("suspended", "pt")
    assert sentence("type", "xx") == RESULTS["pt"]["type"], "a language the catalogue lacks falls back to its own"


def test_the_operator_reads_a_party_s_words_when_they_are_applied(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
) -> None:
    """A party's name is what a wallet shows as who asks, and its words go on a screen: an apply that brings new
    ones prints them as a person will read them, and one that changes none of them prints none."""
    node.write("cantina", name="Bar da Faculdade", words={"pt": {"place": "bar", "role": "estudante"}})
    said = node.run("apply")
    assert 'read cantina: a wallet shows this request as coming from "Bar da Faculdade"' in said
    assert 'read cantina [pt]: "Esta credencial não é de um emissor aceite neste local (bar)."' in said
    assert 'read cantina [pt]: "Sem carteira? Mostre o cartão físico."' in said
    assert "Indisponível: use a alternativa · +351 220 000 000" in said
    node.write("cantina", name="Bar da Faculdade", words={"pt": {"place": "bar", "role": "estudante"}}, per_minute=30)
    assert "read cantina" not in node.run("apply")


def test_an_enrolment_is_for_one_party_ten_minutes_and_one_till(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    node.write("biblioteca")
    node.slot("biblioteca", tmp_path)
    client = deployed(node, pki, tmp_path)
    link = node.run("till", "add", "cantina", "student-card", "balcão 1").strip().splitlines()[-1]
    code = urlsplit(link).fragment
    # The code is the canteen's: on the library's host it is no code at all.
    library = {"host": f"biblioteca.{DOMAIN}", "origin": f"https://biblioteca.{DOMAIN}"}
    assert client.post("/till/enrol", json={"code": code}, headers=library).status_code == 404
    # Opened in time, confirmed too late: there is nothing left to confirm.
    till_id, _, digits = opened(node, client, "balcão 2")
    later = issued.issuer.time() + 601
    monkeypatch.setattr(module.time, "time", lambda: later)
    assert client.post("/till/enrol", json={"code": code}, headers=OWN).status_code == 404, "ten minutes passed"
    node.run("till", "confirm", till_id, digits, code=1)
    assert "ten minutes passed" in capsys.readouterr().err
    assert node.applied()["tills"] == []

    # The set never holds one till twice (a confirmation cut short and run again would add it twice).
    from cunho_verifier import applied as sets
    from cunho_verifier.parties import PartiesError

    entry = {"id": "a" * 16, "party": "cantina", "query": "student-card", "label": "x", "token_sha256": "b" * 64}
    held = node.applied()
    parties, _ = sets.parties_of(held, None, domain=DOMAIN, now=later)
    roots = cli.Node.from_env(node.environ).test_roots
    for second in (entry, entry | {"id": "c" * 16}, entry | {"token_sha256": "d" * 64}):
        with pytest.raises(PartiesError, match="same till twice"):
            sets.check_set(parties, env="test", api_host=f"api.{DOMAIN}", test_roots=roots, tills=[entry, second])


def test_a_code_past_its_time_is_told_as_over(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = deployed(node, pki, tmp_path)
    _, till = enrolled(node, client)
    made = code_for(client, till)
    fetched(client, made)
    start = issued.issuer.time()
    monkeypatch.setattr(module.time, "time", lambda: start + module.SESSION_TTL + 10)
    assert poll(client, till, made).json()["state"] == "expired"
    assert fetched_gone(client, made)
    monkeypatch.setattr(module.time, "time", lambda: start + module.SESSION_KEEP + 10)
    assert poll(client, till, made).status_code == 404, "after a long sleep the page is told nothing, and asks anew"
    assert code_for(client, till)


def test_the_page_script_keeps_the_rules_of_the_till() -> None:
    """The rules that live in the page (a lost reply, the rotation, another window, not available, the hint lines,
    the result and its strip) are run in a pretend browser, a second at a time: tests/demo/till_page_harness.js."""
    import shutil
    import subprocess

    node_js = shutil.which("node")
    if node_js is None:
        pytest.skip("node is not installed")
    ran = subprocess.run(
        [node_js, str(Path(__file__).with_name("till_page_harness.js"))], capture_output=True, text=True, timeout=120
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert ran.stdout.count("ok: ") == 11


def test_the_person_at_the_till_is_told_what_is_read(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The party's own notice is shown under the code, as text; apply shows it to the operator when it changes,
    and warns at every run while a party that has a till has none."""
    assert "has no notice" not in node.run("apply"), "a party without a till is not warned"
    client = deployed(node, pki, tmp_path)
    assert '<p id="told"></p>' in client.get("/till", headers=CANTINA).text, "none: an empty place, which is hidden"
    till_id, _, digits = opened(node, client)
    said = node.run("till", "confirm", till_id, digits)
    assert "warning: cantina has no notice for the person at its tills" in said, "said when it gets its first till"
    assert "warning: cantina has no notice for the person at its tills" in node.run("apply")
    told = "A cantina lê a situação de matrícula e a validade do cartão. "
    told += "Nada fica guardado. <b>Alternativa</b>: o cartão físico."
    node.write("cantina", notice={"pt": told})
    said = node.run("apply")
    assert "~ cantina: notice" in said and "warning: cantina has no notice" not in said
    assert f'read cantina [pt]: "{told}"' in said, "the operator reads it as the person will"
    assert "read cantina" not in node.run("apply"), "and only when it changed"
    assert client.app.state.reload()  # type: ignore[attr-defined]
    page = client.get("/till", headers=CANTINA).text
    assert "Nada fica guardado. &lt;b&gt;Alternativa&lt;/b&gt;: o cartão físico.</p>" in page, "shown, and as text"
    assert "<b>" not in page, "nowhere in the page as markup, the data its script reads included"
    wrongs: list[tuple[Any, str]] = [({"pt": "x" * 401}, "400 characters"), ({"en": "x"}, "each of"), ("x", "each of")]
    for wrong, why in wrongs + [({"pt": "two\nlines"}, "printable")]:
        node.write("cantina", notice=wrong)
        node.run("apply", code=1)
        assert why in capsys.readouterr().err


def test_a_departed_party_s_key_is_destroyed_by_name_and_no_other(
    node: Node,  # noqa: F811
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """key forget takes every copy of the key of a party that is gone, and is refused for a key that any party
    still names, however the name is spelled."""
    node.slot("cantina", tmp_path)  # a renewal: the key before it is kept beside the new one
    node.run("cert", "request", "cantina")  # and another request waits
    before = node.custody().names()
    assert before == ["master", "rp-cantina-access", "rp-cantina-access.next", "rp-cantina-access.prev"]
    for name in (
        "cantina-access",
        "Cantina-Access",
        "cantina-access.next",
        "cantina-access.prev",
        "master",
        "../master",
        "",
    ):
        node.run("key", "forget", name, code=1)
        assert node.custody().names() == before, name
    assert "is the key of cantina" in capsys.readouterr().err

    # A party waiting for its first certificate keeps the key its request was made for.
    node.write("biblioteca")
    node.run("cert", "request", "biblioteca")
    assert "left out" in node.run("apply")
    node.run("key", "forget", "biblioteca-access", code=1)
    assert "biblioteca.json names the key" in capsys.readouterr().err
    (node.parties / "biblioteca.json").unlink()
    assert "destroyed" in node.run("key", "forget", "biblioteca-access")

    # The party leaves: its file is taken away. Its key stays until the operator destroys it by name.
    (node.parties / "cantina.json").unlink()
    said = node.run("apply")
    assert "- cantina: removed" in said and "it is kept until you run: key forget cantina-access" in said
    assert node.custody().names() == before, "a file moved by mistake costs no key"
    left = node.data / "keys" / ".rp-cantina-access.staged.1.abcd"  # what a load that was cut short leaves
    left.write_bytes(b"x")
    assert "destroyed" in node.run("key", "forget", "cantina-access")
    assert node.custody().names() == ["master"] and not left.exists(), "the one before, the one waiting, all of it"
    assert "key forget: destroying cantina-access (4 files)" in (node.data / "operator.log").read_text()
    node.run("key", "forget", "cantina-access", code=1)
    assert "no key" in capsys.readouterr().err

    # A key whose name begins like another's reaches nothing of the other: here `cantina` against
    # `cantina-access`, whose interrupted load left two files.
    node.write("cantina")
    node.slot("cantina", tmp_path)
    for name in (".rp-cantina-access.staged.1.abcd", ".rp-cantina-access.next.staged.1.abcd"):
        (node.data / "keys" / name).write_bytes(b"x")
    node.run("key", "forget", "cantina", code=1)
    assert "no key" in capsys.readouterr().err
    assert len(list((node.data / "keys").glob(".rp-cantina-access*"))) == 2
    assert "destroying cantina " not in (node.data / "operator.log").read_text(), "and the log says nothing false"
    # A party file that does not say plainly which key it names stops the command.
    (node.parties / "outra.json").write_text('{"id": "outra", "rp": {"key": ["cantina-access"]}}')
    (node.parties / "cantina.json").unlink()
    node.run("apply", code=1)
    capsys.readouterr()
    (node.parties / "outra.json").write_text('{"id": "outra", "rp": {"key": ["x"]}}')
    node.run("key", "forget", "nothing-here", code=1)
    assert "outra.json does not read" in capsys.readouterr().err
    (node.parties / "outra.json").unlink()
    # Cut short after the destruction and before saying so (the folder could not be synced): run again, it says
    # so, and the log ends with the fact.
    node.run("apply")
    real = sets_module.sync_folder
    monkeypatch.setattr(sets_module, "sync_folder", lambda folder: (_ for _ in ()).throw(OSError("no sync")))
    node.run("key", "forget", "cantina-access", code=2)
    assert "did not finish" in capsys.readouterr().err
    monkeypatch.setattr(sets_module, "sync_folder", real)
    assert "could not say so" in node.run("key", "forget", "cantina-access")
    assert (node.data / "operator.log").read_text().rstrip().endswith("key forget: cantina-access destroyed")
    node.run("key", "forget", "cantina-access", code=1)
    capsys.readouterr()

    # A party that changes to another key: the load of the new certificate names the command for the old one.
    node.write("cantina")
    node.slot("cantina", tmp_path)
    node.write("cantina", rp=dict(party_file("cantina")["rp"]) | {"key": "cantina-two", "chain": "cantina-two.pem"})
    request = node.run("cert", "request", "cantina")
    signed = tmp_path / "two.pem"
    signed.write_text(node.sign_request(request))
    said = node.run("cert", "load", "cantina", str(signed))
    assert "cantina no longer uses the key cantina-access; it is kept until you run: key forget cantina-access" in said
    assert "destroyed" in node.run("key", "forget", "cantina-access")
    (node.parties / "cantina.json").unlink()
    node.run("apply")
    node.run("key", "forget", "cantina-two")

    # A log that cannot be written stops it before anything is destroyed.
    node.write("cantina")
    node.run("cert", "request", "cantina")
    (node.parties / "cantina.json").unlink()
    log = node.data / "operator.log"
    log.chmod(0o400)
    try:
        node.run("key", "forget", "cantina-access", code=1)
    finally:
        log.chmod(0o600)
    assert "nothing was changed" in capsys.readouterr().err and "rp-cantina-access.next" in node.custody().names()


def test_a_party_with_two_languages_is_shown_in_both(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """Each line of the page is said in the party's first language and, under it, in its second: the catalogue's
    lines and the party's own. A campus has students who do not read Portuguese."""
    node.write(
        "cantina",
        languages=["pt", "en"],
        words={"pt": {"place": "cantina", "role": "estudante"}, "en": {"place": "canteen", "role": "student"}},
        fallback={"pt": "Sem carteira? Mostre o cartão físico.", "en": "No wallet? Show the physical card."},
        notice={"pt": "Lemos a situação de matrícula.", "en": "We read your enrolment status."},
    )
    said = node.run("apply")
    assert 'read cantina [en]: "This credential is not from an issuer accepted here (canteen)."' in said
    client = deployed(node, pki, tmp_path)
    page = client.get("/till", headers=CANTINA).text
    assert '<html lang="pt-PT">' in page
    both = "Abra a sua aplicação de carteira e leia este código com ela\n"
    assert both + "Open your wallet app and scan this code with it" in page
    assert "Sem carteira? Mostre o cartão físico.\nNo wallet? Show the physical card.</p>" in page
    assert "Lemos a situação de matrícula.\nWe read your enrolment status.</p>" in page
    data = json.loads(page.split('<script id="texts" type="application/json">')[1].split("</script>")[0])
    assert data["result_accepted"] == "Aceite.\nAccepted." and data["lang"] == "pt-PT"
    assert data["unlisted"].splitlines()[1] == "This credential is not from an issuer accepted here (canteen)."
    # A party that speaks English only.
    node.write(
        "cantina",
        languages=["en"],
        words={"en": {"place": "canteen", "role": "student"}},
        fallback={"en": "No wallet? Show the physical card."},
    )
    node.run("apply")
    assert client.app.state.reload()  # type: ignore[attr-defined]
    page = client.get("/till", headers=CANTINA).text
    assert '<html lang="en">' in page and "Open your wallet app and scan this code with it</p>" in page
    assert "Abra a sua" not in page


def test_the_operator_lists_the_tills_and_the_rules_that_hold(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """till list names every till by id, party, query and place, and every enrolment that waits, and shows no
    token, hash or code; alerts names the rules that hold in the process's own store. Neither writes anything."""
    from cunho.store import SqliteStore
    from cunho_verifier.watch import Alerts

    client = deployed(node, pki, tmp_path)
    assert "0 tills, 0 waiting" in node.run("till", "list")
    first, _ = enrolled(node, client, "balcão 1")
    waiting, token, digits = opened(node, client, "balcão 2")
    link = node.run("till", "add", "cantina", "student-card", "balcão 3").strip().splitlines()[-1]
    unopened = urlsplit(link).fragment.split(".")[0]
    log, applied = (node.data / "operator.log").read_text(), node.applied()
    said = node.run("till", "list")
    assert f"till {first}: cantina/student-card (balcão 1)" in said
    assert f"waiting {waiting}: cantina/student-card (balcão 2): opened on a device, waiting for till confirm" in said
    assert f"waiting {unopened}: cantina/student-card (balcão 3): its link was not opened yet, until 20" in said
    assert "1 tills, 2 waiting; generation" in said
    secret = [token, digits, urlsplit(link).fragment, applied["tills"][0]["token_sha256"]]
    assert not [value for value in secret if value in said], "what makes a device a till is never printed"
    node.run("till", "revoke", first)
    assert "0 tills, 2 waiting" in node.run("till", "list")

    assert "0 rules hold; 0 rules have a message" in node.run("alerts")
    store = SqliteStore(node.data / "requests.db")
    # The counters of a party that is still in the set are not deleted.
    store.put("usage", "cantina|2026-11|accepted", 4, None)
    node.run("counters", "--forget", "cantina", code=1)
    assert store.get("usage", "cantina|2026-11|accepted") == 4
    alerts = Alerts(store, [], lambda channel, body: True, "test")
    alerts.hold("status_list_aging", "cantina", True, 1795000000.0)
    alerts.hold("clock_unsynchronised", None, True, 1794000000.0)
    alerts.hold("till_cookie_unknown", "cantina", True, 1795000100.0)
    alerts.hold("till_cookie_unknown", "cantina", False, 1795000200.0)
    log = (node.data / "operator.log").read_text()
    lines = node.run("alerts").splitlines()
    assert lines[0] == "holds since 2026-11-06T21:20:00Z: clock_unsynchronised"
    assert lines[1] == "holds since 2026-11-18T11:06:40Z: status_list_aging (cantina)"
    assert lines[2].startswith("2 rules hold; ")
    # A rule an event started, whose time is over while no process is there to say so: told as what it is.
    alerts.event("till_cookie_unknown", "cantina", holds=-5.0)
    assert "till_cookie_unknown (cantina) (its time ended 20" in node.run("alerts")
    assert (node.data / "operator.log").read_text() == log


def test_a_till_shows_its_code_to_a_wallet_on_another_device_and_to_nothing_else(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """A hosted till is cross-device only (pentest 1, F1): its page offers no link to open on the till itself, a
    call that asks for a session on the same device is refused, and a wallet that answers its code is sent
    nowhere: no redirect, no response code."""
    client = deployed(node, pki, tmp_path)
    _, till = enrolled(node, client)
    for asked in ({"device": "same"}, {"redirect_uri": "https://cantina.example/back"}, {"device": "both"}):
        refused = client.post("/till/sessions", json={"page": PAGE} | asked, headers=till)
        assert refused.status_code == 400, asked
    made = code_for(client, till, device="cross")
    answered = present(client, issued, made)
    assert (answered.status_code, answered.json()) == (200, {})
    assert poll(client, till, made).json()["result"]["outcome"] == "accepted"
    page = client.get("/till", headers=CANTINA | {"cookie": till["cookie"]}).text
    script = (module.PAGES / "till.js").read_text()
    assert ".link" not in script and "openid4vp" not in page + script, "the code is drawn, never offered as a link"
