"""What pentest 1 found around the core (F3, F4, the informational findings, L2 and I1): the demo till off unless a
deployment asks for it, and as strict about a signer and an issuer identifier as a party's entry wherever it is on;
an anchors file of one root; every part of an SD-JWT read by the strict parser; and nothing outside told more than
whether the verifier is ready, nor which routes it has."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import time
import tracemalloc
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho.errors import ConfigError
from cunho_verifier.check import MAX_LIST, Hint, IssuerEntry, authenticate, inflate, iss_host, read_status
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import StatusError, open_token
from eudi_probe import jwe
from tests.demo.test_verifier import b64u, es256
from tests.demo.test_verifier_applied import Node as PilotNode
from tests.demo.test_verifier_parties import KEY, issuer, party, write_parties
from tests.demo.test_verifier_revocation import (
    ISS,
    LIST,
    VCT,
    Card,
    Made,
    Node,
    authority,
    der64,
    outcome,
    quiet,
    signer,
    status_token,
)
from tests.engine.helpers import Pki


class DemoTill:
    """The demo till, switched on, trusting root; the status list a card names is whatever lists holds for it."""

    def __init__(self, tmp_path: Path, root: Made, **settings: Any) -> None:
        self.lists: dict[str, str] = {}
        self.asked: list[str] = []

        def fetch(uri: str) -> str | None:
            self.asked.append(uri)
            return self.lists.get(uri)

        made = module.Settings("https://verifier.test", tmp_path / "data", [root[0]], VCT, {}, **settings)
        self.app = module.create_app(made, fetch_list=fetch)
        self.client = TestClient(self.app, base_url="https://verifier.test")

    def run(self, card: Card) -> tuple[str, str | None]:
        """A code of the till, answered with card: the outcome (or the state, while there is none) and its code."""
        tx = self.client.post("/tx").json()
        request_uri = parse_qs(urlsplit(tx["link"]).query)["request_uri"][0]
        token = self.client.get(urlsplit(request_uri).path).text
        request = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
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
        told = self.client.get(f"/tx/{tx['id']}").json()
        return told["state"], told.get("code")


def test_the_demo_till_is_off_unless_the_deployment_switches_it_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every non-pilot deployment served the demo till, parties or not (pentest 1, F3). Now none does unless
    VERIFIER_DEMO_TILL says so, and a pilot deployment refuses the setting."""
    off = TestClient(module.create_app(module.Settings("https://verifier.test", tmp_path / "off", [], VCT, {})))
    for method, path in (("GET", "/"), ("POST", "/tx"), ("GET", "/tx/" + "A" * 22), ("GET", "/certs/verifier-ca.pem")):
        answer = off.request(method, path)
        assert (answer.status_code, answer.json()) == (404, {"detail": "not found"}), path
    on = TestClient(
        module.create_app(module.Settings("https://verifier.test", tmp_path / "on", [], VCT, {}, demo_till=True))
    )
    assert on.get("/").status_code == 200 and on.post("/tx").status_code == 200
    anchors = tmp_path / "roots.pem"
    anchors.write_bytes(authority("Root")[0].public_bytes(serialization.Encoding.PEM))
    for name, value in (("VERIFIER_URL", "https://verifier.test"), ("VERIFIER_DATA", str(tmp_path / "env"))):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("VERIFIER_ISSUER_ANCHORS", str(anchors))
    assert module.Settings.from_env().demo_till is False
    monkeypatch.setenv("VERIFIER_DEMO_TILL", "true")
    assert module.Settings.from_env().demo_till is True
    monkeypatch.setenv("VERIFIER_DEMO_TILL", "yes")
    with pytest.raises(ConfigError):
        module.Settings.from_env()
    with pytest.raises(ConfigError, match="no demo till"):
        module.Settings("https://api.x.example", tmp_path / "p", [], VCT, {}, env="test", domain="x.example",
                        wrap_key_file=tmp_path / "k0", demo_till=True)  # fmt: skip
    for name in ("VERIFIER_ALERTS_FILE", "VERIFIER_PILOT_ROOT"):
        monkeypatch.setenv(name, str(tmp_path / name))
    monkeypatch.setenv("VERIFIER_DOMAIN_EXPIRES", "2030-01-01")
    monkeypatch.setenv("VERIFIER_ENV", "test")
    monkeypatch.setenv("VERIFIER_DEMO_TILL", "true")
    with pytest.raises(ConfigError, match="no demo till"):
        module.Settings.from_env()


def test_where_the_demo_till_is_on_it_holds_a_signer_and_an_issuer_identifier_as_a_party_does(
    tmp_path: Path,
) -> None:
    """The tester's battery (pentest 1, F3, a08) against a till that is switched on: a signer with no key usage, or
    an extended key usage of another purpose, and an iss over http, or one urllib and a browser read as two hosts,
    are no issuer's answer; a status list signed by another issuer's certificate under the same CA, one at an
    address that is not public or not https, and one that inflates past the cap, decide nothing."""
    root = authority("Test root")
    good = signer(root, crl=None)
    till = DemoTill(tmp_path, root, demo_till=True)
    till.lists[LIST] = status_token(good)
    assert till.run(Card(good)) == ("accepted", None)
    for card in (
        Card(signer(root, crl=None, usage=False)),
        Card(signer(root, crl=None, eku=[x509.ObjectIdentifier("1.2.3.4")])),
        Card(good, iss="http://issuer.test:8080/x"),
        Card(good, iss="https://evil.example\\@issuer.test"),
        Card(good, iss="https://evil.example@issuer.test"),
        Card(good, iss="https://ISSUER.test"),
    ):
        assert till.run(card) == ("fetched", None)  # a hint: the session stays open
    other = signer(root, "other.test", crl=None, common="Another issuer")
    till.lists[LIST] = status_token(other)
    assert till.run(Card(good)) == ("try_again", "status_unavailable")
    till.lists[LIST] = status_token(quiet(root))  # the issuer's own status signer, with the issuer's name
    assert till.run(Card(good)) == ("accepted", None)
    till.asked.clear()
    assert till.run(Card(good, status={"status_list": {"uri": "http://127.0.0.1:9/x", "idx": 7}})) == (
        "try_again",
        "status_unavailable",
    )
    assert till.asked == [], "a URL that is not https is not even asked for"
    bomb = b64u(zlib.compress(bytes(130 * 1024 * 1024), 9))
    payload = {
        "sub": LIST,
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "status_list": {"bits": 1, "lst": bomb},
    }
    till.lists[LIST] = es256(good[1], {"typ": "statuslist+jwt", "alg": "ES256", "x5c": [der64(good[0])]}, payload)
    tracemalloc.start()
    assert till.run(Card(good)) == ("try_again", "status_unavailable")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 16 * 1024 * 1024, f"{peak} bytes at the peak: the list was inflated past the cap"


def test_the_demo_till_reads_a_list_only_at_a_public_address(tmp_path: Path) -> None:
    """Without a route of the deployment's for its prefix, the list a card names is read through the fetcher that
    connects to public addresses only (no fetch_list is given here: the till's own fetcher is used)."""
    root = authority("Test root")
    good = signer(root, crl=None)
    made = module.Settings("https://verifier.test", tmp_path / "data", [root[0]], VCT, {}, demo_till=True)
    till = DemoTill.__new__(DemoTill)
    till.app = module.create_app(made)
    till.client = TestClient(till.app, base_url="https://verifier.test")
    for uri in ("https://127.0.0.1:9/x", "https://localhost:9/x", "https://169.254.169.254/x", "https://0x7f000001/x"):
        card = Card(good, status={"status_list": {"uri": uri, "idx": 7}})
        assert till.run(card) == ("try_again", "status_unavailable"), uri


def test_a_list_is_inflated_no_further_than_its_cap_wherever_it_is_read(tmp_path: Path) -> None:
    raw = zlib.compress(bytes(MAX_LIST + 1))
    with pytest.raises(ValueError):
        inflate(raw)
    assert inflate(zlib.compress(bytes(MAX_LIST))) == bytes(MAX_LIST)
    with pytest.raises(ValueError):
        inflate(zlib.compress(bytes(100))[:-3])
    root = authority("Test root")
    good = signer(root, crl=None)
    payload = {"sub": LIST, "iat": int(time.time()), "status_list": {"bits": 1, "lst": b64u(raw)}}
    token = es256(good[1], {"typ": "statuslist+jwt", "alg": "ES256", "x5c": [der64(good[0])]}, payload)
    entry = IssuerEntry(
        "uni", (root[0],), "issuer.test", ISS, frozenset({VCT}), signers=frozenset({"status.issuer.test"}),
        max_issued_age=3600, lists=(LIST,),
    )  # fmt: skip
    with pytest.raises(StatusError):
        open_token(token, LIST, entry, time.time())
    assert read_status(token, LIST, 7, good[0], [root[0]], time.time()) == "unknown"


@pytest.mark.parametrize(
    ("iss", "host"),
    [
        ("https://issuer.test", "issuer.test"),
        ("https://issuer.test:8443/course/1", "issuer.test"),
        ("https://xn--bcher-kva.example/a@b", "xn--bcher-kva.example"),
        ("http://issuer.test", None),
        ("https://evil.example\\@issuer.test", None),
        ("https://evil.example@issuer.test", None),
        ("https://user:pass@issuer.test/", None),
        ("https://ISSUER.test", None),
        ("https://issuer.test/?q=1", None),
        ("https://issuer.test/#f", None),
        ("https://issuer.test./x", None),
        ("https://127.0.0.1/x", None),
        ("https://0x7f000001/x", None),
        ("https://issuer.test:99999/x", None),
        ("https://issuer.test /x", None),
        ("https://issuer.test/\tx", None),
        (" https://issuer.test", None),
        ("https://", None),
        (7, None),
    ],
)
def test_an_issuer_identifier_is_one_whose_host_every_reader_reads_alike(iss: Any, host: str | None) -> None:
    assert iss_host(iss) == host


def test_a_party_s_issuer_entry_takes_only_such_an_identifier(pki: Pki, tmp_path: Path) -> None:
    for iss in ("https://evil.example\\@issuer.test", "https://evil.example@issuer.test", "https://issuer.test/?x"):
        path = write_parties(tmp_path / "conf", pki, party("cantina", KEY, issuers=[issuer(iss=iss)]))
        with pytest.raises(PartiesError, match="iss"):
            Parties(path)


def test_an_anchors_file_holds_one_root_and_nothing_else(tmp_path: Path) -> None:
    """The tester's smuggled root (pentest 1, F4, a09): the issuer's root, a comment, and a root of someone
    else's, which `openssl x509 -in` would not show. Such a file does not load, and its message names it; so does
    one with any other text in it, and one with no certificate. One root with white space around it loads."""
    root = authority("Test root")
    good = signer(root, crl=None)
    node = Node(tmp_path, root, good, quiet(root))
    assert outcome(node.run(Card(good))) == "accepted"
    conf = tmp_path / "conf"
    rogue = authority("Rogue root")
    pem = root[0].public_bytes(serialization.Encoding.PEM)
    for content, said in (
        (pem + b"\n# end of the issuer's root\n\n" + rogue[0].public_bytes(serialization.Encoding.PEM), "holds 2"),
        (pem + b"# a comment\n", "holds 1 and other text"),
        (b"subject=CN=Test root\n" + pem, "holds 1 and other text"),
        (pem + pem, "holds 2"),
    ):
        (conf / "root.pem").write_bytes(content)
        with pytest.raises(PartiesError, match=rf"anchors \(root\.pem\) must hold exactly one certificate.*{said}"):
            Parties(conf / "parties.json")
    (conf / "root.pem").write_bytes(b"\n" + pem.replace(b"\n", b"\r\n") + b"\n\n")
    Parties(conf / "parties.json")


def test_apply_shows_every_root_it_takes_with_its_fingerprint(pki: Pki, tmp_path: Path) -> None:
    node = PilotNode(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    out = node.run("apply")
    digest = hashlib.sha256(pki.issuer_ca.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    fingerprint = ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    assert f"root cantina/universidade: {pki.issuer_ca.subject.rfc4514_string()} sha256 {fingerprint}" in out
    assert fingerprint in node.run("apply"), "at every apply, not only when the file changes"


def signed_as(key: ec.EllipticCurvePrivateKey, head: str, text: str) -> str:
    """A JWS of the header part head over the payload text exactly as written, which json.dumps would not write."""
    body = b64u(text.encode())
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def payload_text(jws: str) -> str:
    return base64.urlsafe_b64decode(jws.split(".")[1] + "==").decode()


def test_every_part_of_an_sd_jwt_is_read_by_the_strict_parser(tmp_path: Path) -> None:
    """A member named twice (the first a wrong type, the last the right one), NaN, or a lone surrogate in the
    issuer's payload, and a nonce named twice in the key binding, are no credential: what another reader of the
    same bytes would see is never in doubt (pentest 1, informational, a10). A disclosure that holds a lone
    surrogate, in a claim that is asked for, is a clean refusal, not an error of ours that leaves the session open."""
    root = authority("Test root")
    good = signer(root, crl=None)
    node = Node(tmp_path, root, good, quiet(root))
    base = Card(good)
    head, text = base.jwt.split(".")[0], payload_text(base.jwt)
    for changed in (
        '{"vct":"https://evil.example/other",' + text[1:],
        text[:-1] + ',"extra":NaN}',
        text[:-1] + ',"extra":"\\ud800"}',
    ):
        card = Card(good)
        card.holder, card.disclosures, card.jwt = base.holder, base.disclosures, signed_as(good[1], head, changed)
        assert outcome(node.run(card)) == "open, unlisted 0", changed
    lone = b64u(b'["salt","institution","\\ud800"]')
    card = Card(good)
    body = json.loads(payload_text(card.jwt))
    shown = [d for d in card.disclosures if json.loads(base64.urlsafe_b64decode(d + "==").decode())[1] != "institution"]
    body["_sd"] = sorted(b64u(hashlib.sha256(d.encode()).digest()) for d in [*shown, lone])
    card.disclosures, card.jwt = [*shown, lone], signed_as(good[1], head, json.dumps(body))
    told = node.run(card)
    assert outcome(told) == "refused:disclosure"
    # A key binding with its nonce twice, the first wrong and the last right: no key binding.
    presentation = base.present("n-1", "aud")
    shown_part, kb = presentation.rsplit("~", 1)
    twice = signed_as(base.holder, kb.split(".")[0], '{"nonce":"wrong",' + payload_text(kb)[1:])
    entry = IssuerEntry("uni", (root[0],), "issuer.test", ISS, frozenset({VCT}))
    with pytest.raises(Hint, match="malformed"):
        authenticate(f"{shown_part}~{twice}", nonce="n-1", client_id="aud", entries=[entry], now=time.time())
    authenticate(presentation, nonce="n-1", client_id="aud", entries=[entry], now=time.time())


def test_a_card_with_neither_an_end_nor_a_status_is_refused(tmp_path: Path) -> None:
    """A card must carry exp or a status, so that it can stop being accepted; a status is asked of every card here,
    so one with a status and no exp is accepted as before, and one with neither is refused (no_status)."""
    root = authority("Test root")
    good = signer(root, crl=None)
    node = Node(tmp_path, root, good, quiet(root))
    without_exp = Card(good)
    body = json.loads(base64.urlsafe_b64decode(without_exp.jwt.split(".")[1] + "=="))
    assert "exp" in body
    exp_only = Card(good, status=None)
    assert outcome(node.run(exp_only)) == "refused:no_status"
    no_end = Card(good, exp=None)
    assert outcome(node.run(no_end)) == "accepted"
    neither = Card(good, exp=None, status=None)
    assert outcome(node.run(neither)) == "refused:no_status"


def test_outside_the_verifier_tells_only_whether_it_is_ready(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The alert backlog and the generation of the applied set are the operator's (pentest 1, L2): /readyz says
    whether the verifier is ready, and the loopback port says the rest, with no Server header."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    app = module.create_app(module.Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, path))
    client = TestClient(app)
    assert client.get("/readyz").json() in ({"ready": True}, {"ready": False})
    server = app.state.serve_counters(0)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request("GET", "/ready")
        answer = connection.getresponse()
        told = json.loads(answer.read())
        assert (
            set(told) == {"ready", "undelivered", "stopped", "revocation_try_again"}
            and answer.getheader("server") is None
        )
        connection.request("GET", "/")
        assert connection.getresponse().getheader("server") is None
    finally:
        server.shutdown()
        server.server_close()


def test_a_path_no_route_has_and_a_route_that_refuses_answer_alike(tmp_path: Path) -> None:
    """Nothing outside learns which routes exist (pentest 1, I1): no route, a method a route does not take, and a
    route that refused, are one 404 with one body; and the application names no server."""
    client = TestClient(module.create_app(module.Settings("https://verifier.test", tmp_path / "data", [], VCT, {})))
    answers = [
        client.get("/nothing-here"),
        client.get("/tx"),  # a route for POST only, and the demo till is off
        client.post("/tx"),
        client.request("TRACE", "/readyz"),
        client.put("/v1/parties/cantina/requests"),
        client.get("/certs/verifier-ca.pem"),
    ]
    assert {(a.status_code, a.text) for a in answers} == {(404, '{"detail":"not found"}')}
    assert all("allow" not in a.headers and "server" not in a.headers for a in answers)


def test_a_routed_url_cannot_leave_its_route(monkeypatch: pytest.MonkeyPatch) -> None:
    """I7: a URL under a route of VERIFIER_STATUS_ROUTES that steps up, escapes or carries a query is not fetched
    (the internal host is never asked for it); a plain one is."""
    asked: list[str] = []

    class Client:
        def stream(self, method: str, url: str, **more: Any) -> Any:
            asked.append(url)
            raise module.httpx.ConnectError("nobody there")

    routes = {"https://issuer.test/": "http://issuer:8000/"}
    for uri in (
        "https://issuer.test/../admin",
        "https://issuer.test/a/%2e%2e/b",
        "https://issuer.test/x?y",
        "https://issuer.test/a\\b",
    ):
        assert module.fetch_routed(Client(), routes, uri) is None  # type: ignore[arg-type]
    assert asked == []
    module.fetch_routed(Client(), routes, "https://issuer.test/status/1")  # type: ignore[arg-type]
    assert asked == ["http://issuer:8000/status/1"]
