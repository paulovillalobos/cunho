"""The verifier serving other relying parties (src/cunho_verifier/parties.py): a party's backend starts a request
with its API key, a wallet answers it, and the party alone reads the verdict, for what it registered."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import threading
import time
import zlib
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.parties as parties_module
from cunho_verifier.app import Settings, create_app
from cunho_verifier.check import IssuerEntry, Refused, check_rules, check_sample, issuer_of
from cunho_verifier.parties import Parties, PartiesError
from eudi_probe import jwe
from tests.demo.test_verifier import CARD, VCT, Issued, b64d, es256, issued, post  # noqa: F401 - issued: a fixture
from tests.engine.helpers import ISSUER, START, Pki, certificate

KEY, OTHER_KEY = "key-of-the-canteen", "key-of-the-library"
CLAIMS = ["student_status", "institution", "valid_until"]
LIST = f"{ISSUER}/status/1"  # the test issuer's first status list


def digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def party(party_id: str, key: str, **overrides: Any) -> dict[str, Any]:
    made = {
        "id": party_id,
        "name": "Cantina da Universidade (teste)",
        "purpose": "Desconto de estudante na cantina",
        "key_sha256": digest(key),
        "issuers": [issuer()],
        "registered": CLAIMS,
        "queries": {
            "student-card": {
                "vct": VCT,
                "claims": CLAIMS,
                "equal": {"student_status": "Ativo"},
                "dates": ["valid_until"],
                "issuers": ["universidade"],
                "max_status_age": 600,
            }
        },
    }
    return made | overrides


def issuer(**overrides: Any) -> dict[str, Any]:
    """The issuer entry of the test PKI's issuer, as an operator would record it."""
    entry = {
        "id": "universidade",
        "class": "eaa",
        "anchors": "roots.pem",
        "name": "issuer.test",
        "iss": ISSUER,
        "types": [VCT],
        "eku": [],
        "sample": "sample.txt",
        "status": {"lists": [LIST], "signers": ["status.issuer.test"], "max_issued_age": 86400},
    }
    return entry | overrides


def sample(pki: Pki, iss: str = ISSUER) -> str:
    """One credential of the test PKI's issuer for a made-up holder: what an operator files beside the entry."""
    key = serialization.load_pem_private_key((pki.root / "signing.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    x5c = [base64.b64encode(pki.issuer_leaf.public_bytes(serialization.Encoding.DER)).decode()]
    return es256(key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c}, {"iss": iss, "vct": VCT}) + "~"


def write_parties(folder: Path, pki: Pki, *parties: dict[str, Any]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "roots.pem").write_bytes(pem(pki))
    (folder / "sample.txt").write_text(sample(pki))
    # For serving(): the key and certificate a status list of the test issuer is signed with.
    for name in ("status.key", "status.pem"):
        (folder / name).write_bytes((pki.root / name).read_bytes())
    path = folder / "parties.json"
    path.write_text(json.dumps({"parties": list(parties)}))
    return path


def pem(pki: Pki) -> bytes:
    return pki.issuer_ca.public_bytes(serialization.Encoding.PEM)


@contextlib.contextmanager
def against(card: Issued, monkeypatch: pytest.MonkeyPatch, client: TestClient | None = None) -> Iterator[None]:
    """The verifier reads status lists from the issuer under test, on the issuer's clock; the lists of client's
    verifier are fetched again on that clock, as its refresher would have by then."""

    @contextlib.contextmanager
    def from_issuer(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        got = card.wallet.client.get(url.removeprefix(ISSUER))
        yield SimpleNamespace(status_code=got.status_code, iter_bytes=lambda: iter([got.content]))

    monkeypatch.setattr(module.httpx.Client, "stream", from_issuer)
    monkeypatch.setattr(module.time, "time", card.issuer.time)
    assert card.credential and json.loads(b64d(card.credential.split(".")[1]))["status"]["status_list"]["uri"] == LIST
    if client is not None:
        client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    yield


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def answer(
    client: TestClient, card: Issued, link: str, wanted: list[str] = CLAIMS, status: int = 200
) -> dict[str, Any]:
    """A wallet fetching the request behind link and answering it with card; the request it read. The verifier's
    refresher has run first, as it does every second beside a real server."""
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    request_uri = parse_qs(urlsplit(link).query)["request_uri"][0]
    _, body, _ = client.get(urlsplit(request_uri).path).text.split(".")
    request: dict[str, Any] = json.loads(b64d(body))
    presentation = card.present(request["nonce"], client_id=request["client_id"], wanted=wanted)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    sealed = jwe.encrypt(
        json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode(),
        enc,
        "A128GCM",
        kid=enc["kid"],
    )
    posted = client.post(
        urlsplit(request["response_uri"]).path,
        content=f"response={sealed}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert posted.status_code == status, posted.text
    return request


Signer = tuple[x509.Certificate, ec.EllipticCurvePrivateKey]


def crafted(folder: Path, more: dict[str, Signer] | None = None) -> Callable[[str], str | None]:
    """An issuer's status host for the tests that have no issuer running: it serves, for the first list of the
    test issuer, a token signed there and then by the test PKI's status signer, on which nothing is revoked; and
    for each list in more, one signed by that certificate and key."""
    key = serialization.load_pem_private_key((folder / "status.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    signers = {LIST: (x509.load_pem_x509_certificates((folder / "status.pem").read_bytes())[0], key)} | (more or {})

    def fetch(uri: str) -> str | None:
        if uri not in signers:
            return None
        leaf, signing = signers[uri]
        x5c = [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]
        lst = base64.urlsafe_b64encode(zlib.compress(bytes(1 << 14))).rstrip(b"=").decode()
        payload = {"sub": uri, "iat": int(module.time.time()), "status_list": {"bits": 1, "lst": lst}}
        return es256(signing, {"typ": "statuslist+jwt", "alg": "ES256", "x5c": x5c}, payload)

    return fetch


def serving(
    tmp_path: Path, parties: Path, issuer_runs: bool = False, lists: dict[str, Signer] | None = None
) -> TestClient:
    """The verifier serving the parties file. Its status lists come from crafted(), and are fetched once, as a
    start does, so its queries are ready; with issuer_runs they are read from the issuer under test instead (see
    against), as a deployment's internal route would, and the test says when."""
    routes = {ISSUER: ISSUER} if issuer_runs else {}
    # The demo till is served beside the parties here, as a deployment that says so does (VERIFIER_DEMO_TILL).
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, routes, None, parties, demo_till=True)
    app = create_app(settings, fetch_list=None if issuer_runs else crafted(parties.parent, lists))
    if not issuer_runs:
        app.state.statuses.refresh()
    return TestClient(app)


def test_a_party_alone_reads_its_verdict_until_it_acknowledges_it(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY), party("biblioteca", OTHER_KEY))
    client = serving(tmp_path, path)
    with against(issued, monkeypatch, client):
        started = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY))
        assert started.status_code == 201, started.text
        made = started.json()
        assert made["expires_at"] == int(issued.issuer.time()) + module.SESSION_TTL and made["qr"].startswith("<svg")
        request = answer(client, issued, made["link"])
        # The wallet is told who asks, and asked for the party's query only.
        assert request["client_metadata"]["client_name"] == "Cantina da Universidade (teste)"
        assert [c["path"] for c in request["dcql_query"]["credentials"][0]["claims"]] == [[c] for c in CLAIMS]
        # Neither the public till, nor another party, nor a wrong key reads it.
        assert client.get(f"/tx/{made['id']}").status_code == 404
        assert client.get(f"/v1/parties/biblioteca/requests/{made['id']}", headers=bearer(OTHER_KEY)).status_code == 404
        assert client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(OTHER_KEY)).status_code == 401
        assert client.get(f"/v1/parties/cantina/requests/{made['id']}").status_code == 401
        # What the student showed is sealed in the store: neither the database nor its log holds it in the clear.
        stored = b"".join(f.read_bytes() for f in (tmp_path / "data").glob("requests.db*"))
        assert CARD["student_status"].encode() not in stored  # nor the party's rule: what was asked is sealed too
        assert CARD["institution"].encode() not in stored
        assert CARD["valid_until"].encode() not in stored
        url = f"/v1/parties/cantina/requests/{made['id']}"
        first = client.get(url, headers=bearer(KEY)).json()
        # Who the issuer is comes from the party's own entry, matched by the validated certificate.
        assert first == {
            "state": "accepted",
            "claims": {name: CARD[name] for name in CLAIMS},
            "issuer": ISSUER,
            "issuer_id": "universidade",
        }
        ends = client.app.state.sessions.store.get("issuercert", "cantina|universidade")  # type: ignore[attr-defined]
        assert ends["presented"] == pki.issuer_leaf.not_valid_after_utc.timestamp()
        assert ends["status"] > issued.issuer.time(), "and the end of the certificate that signs its status list"
        # The same answer at every read, until the party says it has it: then it is gone, claims and all.
        assert client.get(url, headers=bearer(KEY)).json() == first
        assert client.delete(url, headers=bearer(OTHER_KEY)).status_code == 401
        assert (
            client.delete(f"/v1/parties/biblioteca/requests/{made['id']}", headers=bearer(OTHER_KEY)).status_code == 404
        )
        assert client.delete(url, headers=bearer(KEY)).status_code == 204
        assert client.get(url, headers=bearer(KEY)).status_code == 404
        assert client.delete(url, headers=bearer(KEY)).status_code == 404
        month = dt.datetime.fromtimestamp(issued.issuer.time(), dt.UTC).strftime("%Y-%m")
        used = client.get("/v1/parties/cantina/usage", headers=bearer(KEY)).json()
        counted = {"started": 1, "fetched": 1, "accepted": 1, "refused": 0, "try_again": 0, "collected": 1}
        assert used == {"months": {month: counted}}
        assert client.get("/v1/parties/biblioteca/usage", headers=bearer(OTHER_KEY)).json() == {"months": {}}


def test_a_party_rule_and_its_roots_refuse(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    # A party whose one issuer is another university's: same name and iss, under roots of its own.
    key = ec.generate_private_key(ec.SECP256R1())
    named = x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.wallet_ca_key.public_key())
    leaf = certificate(
        "Another Signer",
        key,
        (pki.wallet_ca, pki.wallet_ca_key),
        san=["issuer.test"],
        extensions=[(named, False), (SIGNING, True)],
    )
    x5c = [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]
    other_sample = es256(key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c}, {"iss": ISSUER, "vct": VCT})
    (tmp_path / "conf" / "other.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "conf" / "other.txt").write_text(other_sample)
    elsewhere = f"{ISSUER}/status/elsewhere"
    # (Its one certificate signs its cards and its list: an issuer with one key, which its entry says.)
    other = issuer(
        anchors="other.pem", sample="other.txt", status={"lists": [elsewhere], "one_key": True, "max_issued_age": 86400}
    )
    stranger = party("estranho", OTHER_KEY, issuers=[other])
    path.write_text(json.dumps({"parties": [party("cantina", KEY), stranger]}))
    client = serving(tmp_path, path, lists={elsewhere: (leaf, key)})
    inactive = Issued(issued.issuer, issued.wallet, {**CARD, "student_status": "Suspenso"})
    with against(issued, monkeypatch, client):
        made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
        answer(client, inactive, made["link"])
        verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
        assert verdict["state"] == "refused" and verdict["code"] == "rule" and verdict["claim"] == "student_status"
        # A party that trusts other roots does not take a card from an issuer it does not know for an answer: the
        # wallet is told so, the session stays open, and its reader sees one card from an issuer not listed.
        made = client.post(
            "/v1/parties/estranho/requests", json={"query": "student-card"}, headers=bearer(OTHER_KEY)
        ).json()
        answer(client, issued, made["link"], status=400)
        told = client.get(f"/v1/parties/estranho/requests/{made['id']}", headers=bearer(OTHER_KEY)).json()
        assert told == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}
        # A start that names no query of the party's, says more, or is too large is refused, and a body is not
        # read at all without the party's key.
        for body, code in [
            ({"query": "nothing-like-it"}, 400),
            ({"query": "student-card", "more": 1}, 400),
            ({"query": "x" * module.MAX_START}, 413),
        ]:
            assert client.post("/v1/parties/cantina/requests", json=body, headers=bearer(KEY)).status_code == code
        assert client.post("/v1/parties/cantina/requests", content=b"x" * 10**6).status_code == 401
        month = dt.datetime.fromtimestamp(issued.issuer.time(), dt.UTC).strftime("%Y-%m")
        used = client.get("/v1/parties/cantina/usage", headers=bearer(KEY)).json()
        counted = {"started": 1, "fetched": 1, "accepted": 0, "refused": 1, "try_again": 0, "collected": 1}
        assert used == {"months": {month: counted}}


def test_a_party_asks_for_no_more_than_it_registered(pki: Pki, tmp_path: Path) -> None:
    """A query beyond the party's register entry, a rule over a claim it does not ask for, an unknown field, an id
    used twice, or a key that is not a digest: the file does not load, and the verifier does not start."""
    query = party("cantina", KEY)["queries"]["student-card"]
    wrong = [
        party("cantina", KEY, registered=["student_status"]),
        party("cantina", KEY, queries={"student-card": query | {"dates": ["given_name"]}}),
        party("cantina", KEY, website="https://example.test"),
        party("cantina", KEY, key_sha256=KEY),
        party("Cantina", KEY),
        party("cantina", KEY, anchors="roots.pem"),  # roots belong to an issuer entry, never to the party
        party("cantina", KEY, issuers=[issuer(anchors="missing.pem")]),
        party("cantina", KEY, queries={"student-card": query | {"vct": "http://foaap.app/vct"}}),
    ]
    for number, value in enumerate(wrong):
        path = write_parties(tmp_path / f"wrong-{number}", pki, value)
        with pytest.raises(PartiesError):
            Parties(path)
    twice = write_parties(tmp_path / "twice", pki, party("cantina", KEY), party("cantina", OTHER_KEY))
    with pytest.raises(PartiesError, match="used twice"):
        Parties(twice)
    with pytest.raises(PartiesError, match="did not register: given_name"):
        Parties(
            write_parties(
                tmp_path / "beyond",
                pki,
                party("cantina", KEY, queries={"q": query | {"claims": [*CLAIMS, "given_name"]}}),
            )
        )


def test_a_broken_edit_serves_no_party_until_it_is_fixed(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file is read again when it changes. An edit that does not load serves no one (a party taken out must not
    keep working because of a typo), and the fix is taken without a restart, even when it is in an anchors file."""
    monkeypatch.setattr(parties_module, "RETRY", 0)  # each call may try again at once
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    client = serving(tmp_path, path)
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    roots = tmp_path / "conf" / "roots.pem"
    roots.write_bytes(b"not a certificate")
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 503
    roots.write_bytes(pem(pki))
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    path.write_text(json.dumps({"parties": []}))  # the party taken out
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 401
    # A verifier without a parties file serves no parties at all.
    alone = TestClient(create_app(Settings("https://verifier.test", tmp_path / "alone", [], VCT, {})))
    assert alone.post("/v1/parties/cantina/requests", **start).status_code == 404


def test_a_party_has_its_own_limit(pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A party starts PER_PARTY requests a minute, with a burst of as many, whatever address its backend calls
    from. It is a rate and not a total: past it a request is refused, and half a second later one more is taken."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    now = [module.time.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    for _ in range(module.PER_PARTY):
        assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 429
    assert client.post("/tx").status_code == 200  # the till's own requests are not held by it
    now[0] += 60 / module.PER_PARTY
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 429


def test_an_edit_made_while_the_file_loads_is_not_hidden(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The parties file changes between its load and its stamp (the second reviewer): the next call loads it again,
    so a party taken out in that moment stops working at once instead of at the next edit."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    parties = Parties(path)
    path.write_text(json.dumps({"parties": [party("cantina", KEY), party("biblioteca", OTHER_KEY)]}))
    real = parties_module.load

    def edited_meanwhile(where: Path, authorities: bool = True) -> Any:
        loaded = real(where, authorities)
        path.write_text(json.dumps({"parties": []}))  # the edit lands after the read, before the stamp
        return loaded

    monkeypatch.setattr(parties_module, "load", edited_meanwhile)
    assert set(parties.current()) == {"cantina", "biblioteca"}
    monkeypatch.setattr(parties_module, "load", real)
    assert parties.current() == {} and parties.authenticate("cantina", KEY) is None


def test_a_request_nobody_answers_is_gone_in_time(pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A session without a verdict reads as expired once its lifetime is over, and is gone SESSION_KEEP seconds
    after it began, whether or not anyone starts another (the second reviewer)."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    now = [1_800_000_000.0]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
    url = f"/v1/parties/cantina/requests/{made['id']}"
    assert client.get(url, headers=bearer(KEY)).json()["state"] == "waiting"
    now[0] += module.SESSION_TTL + module.GRACE + module.TOLD_EXPIRED + 1
    assert client.get(url, headers=bearer(KEY)).json()["state"] == "expired"
    now[0] += module.SESSION_KEEP
    assert client.get(url, headers=bearer(KEY)).status_code == 404


def test_one_party_cannot_fill_the_till(pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A party holds PARTY_OPEN requests at most, within its rate (the second reviewer); a request that is over
    frees its place, and the till and other parties are not held by it."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY), party("biblioteca", OTHER_KEY))
    client = serving(tmp_path, path)
    monkeypatch.setattr(module, "PARTY_OPEN", 3)
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    held = [client.post("/v1/parties/cantina/requests", **start).json() for _ in range(3)]
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 429
    other = {"json": {"query": "student-card"}, "headers": bearer(OTHER_KEY)}
    assert client.post("/v1/parties/biblioteca/requests", **other).status_code == 201
    assert client.post("/tx").status_code == 200
    # A request that is over frees its place at the next sweep, read or not.
    time_now = module.time.time()
    monkeypatch.setattr(
        module.time, "time", lambda: time_now + module.SESSION_TTL + module.GRACE + module.TOLD_EXPIRED + 1
    )
    assert client.get(f"/v1/parties/cantina/requests/{held[0]['id']}", headers=bearer(KEY)).json()["state"] == "expired"
    client.app.state.sessions.sweep()  # type: ignore[attr-defined]
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201


def test_roots_changed_while_they_load_are_read_again(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An anchors file replaced just after its roots were parsed (the second reviewer): the digest kept is of the
    bytes parsed, so the next call sees the change and reads the file again. The new roots are not the issuer's,
    which its sample shows at once: the file no longer loads, and no party is served under roots nobody checked."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    parties = Parties(path)
    roots = tmp_path / "conf" / "roots.pem"
    other = pki.wallet_ca.public_bytes(serialization.Encoding.PEM)
    path.write_text(json.dumps({"parties": [party("cantina", KEY, name="Cantina nova")]}))
    real = parties_module.x509.load_pem_x509_certificates

    def replaced_after(data: bytes) -> Any:
        parsed = real(data)
        roots.write_bytes(other)  # the new roots land just after the old ones were parsed
        return parsed

    monkeypatch.setattr(parties_module.x509, "load_pem_x509_certificates", replaced_after)
    assert parties.current()["cantina"].issuers["universidade"].anchors == (pki.issuer_ca,)
    monkeypatch.setattr(parties_module.x509, "load_pem_x509_certificates", real)
    monkeypatch.setattr(parties_module, "RETRY", 0)
    with pytest.raises(PartiesError, match="not the entry's"):
        parties.current()
    roots.write_bytes(pem(pki))
    assert parties.current()["cantina"].name == "Cantina nova"


def test_a_verdict_goes_in_time_while_nothing_comes_in(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The verifier sweeps on its own every SWEEP seconds (the second reviewer): a verdict nobody reads is gone from
    the store after VERDICT_KEEP even if no request of any kind comes in meanwhile."""
    monkeypatch.setattr(module, "SWEEP", 0.02)
    monkeypatch.setattr(module, "VERDICT_KEEP", 0.05)
    with serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY))) as client:
        start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
        made = client.post("/v1/parties/cantina/requests", **start).json()
        sessions: module.Sessions = client.app.state.sessions  # type: ignore[attr-defined]
        session = sessions.load(made["id"])
        assert session is not None and sessions.settle(session, {"outcome": "accepted", "claims": {"a": "Ativo"}})
        assert sessions.store.peek("session", made["id"]) is None
        for _ in range(100):  # no request at all: only the sweeper runs
            if sessions.store.peek("verdict", made["id"]) is None:
                break
            threading.Event().wait(0.02)
        assert sessions.store.peek("verdict", made["id"]) is None


# What breaking the verifier on purpose found (2026-11-17), each now a test.


def test_a_rule_matches_true_and_numbers_and_dates_with_a_time() -> None:
    """Rules compared text only, so "over 18" (age_over_18: true) could never pass, and an expiry given as a date
    and time was refused. A rule now matches the claim's JSON type exactly."""
    today = dt.date(2026, 11, 17)
    check_rules({"age_over_18": True, "n": 3}, {"age_over_18": True, "n": 3}, (), today)
    check_rules({"valid_until": "2099-07-31T00:00:00Z"}, {}, ("valid_until",), today)
    wrong: list[tuple[dict[str, Any], dict[str, str | bool | int], tuple[str, ...]]] = [
        ({"age_over_18": True}, {"age_over_18": "true"}, ()),
        ({"age_over_18": 1}, {"age_over_18": True}, ()),
        ({"n": "3"}, {"n": 3}, ()),
        ({"valid_until": "2020-01-01T00:00:00Z"}, {}, ("valid_until",)),
        ({"valid_until": 4102444800}, {}, ("valid_until",)),
    ]
    for claims, equal, dates in wrong:
        with pytest.raises(Refused):
            check_rules(claims, equal, dates, today)


def test_a_rule_value_must_compare_exactly(pki: Pki, tmp_path: Path) -> None:
    query = party("cantina", KEY)["queries"]["student-card"]
    for value in (1.5, None, ["Ativo"]):
        wrong = party("cantina", KEY, queries={"q": query | {"equal": {"student_status": value}}})
        with pytest.raises(PartiesError, match="equal"):
            Parties(write_parties(tmp_path / f"v{value!r}", pki, wrong))


def test_a_file_nested_too_deep_is_a_plain_refusal(tmp_path: Path) -> None:
    path = tmp_path / "parties.json"
    path.write_text("[" * 200_000 + "]" * 200_000)
    with pytest.raises(PartiesError, match="not JSON"):
        Parties(path)


def test_a_party_may_hold_two_keys_while_it_changes_them(pki: Pki, tmp_path: Path) -> None:
    both = party("cantina", KEY, key_sha256=[digest(KEY), digest(OTHER_KEY)])
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, both))
    for key in (KEY, OTHER_KEY):
        assert (
            client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(key)).status_code
            == 201
        )
    for keys in ([], [KEY], "ABC"):
        with pytest.raises(PartiesError, match="key_sha256"):
            Parties(write_parties(tmp_path / f"k{len(keys)}", pki, party("cantina", KEY, key_sha256=keys)))


def test_usage_is_counted_once_and_costs_nothing_to_read(pki: Pki, tmp_path: Path) -> None:
    """The usage call read the whole log under the lock every verdict takes: 284 ms at 300,000 lines, at any rate a
    party liked. Usage is now a count per party and month in the store, shared by every worker and kept across
    restarts."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    client = serving(tmp_path, path)
    usage = client.app.state.sessions.usage  # type: ignore[attr-defined]
    for _ in range(300):
        usage.record("cantina", "accepted", 1_790_000_000)
    usage.record("cantina", "refused", 1_790_000_000)
    began = time.perf_counter()
    for _ in range(20):
        used = client.get("/v1/parties/cantina/usage", headers=bearer(KEY)).json()
    assert (time.perf_counter() - began) / 20 < 0.05
    counted = {"started": 0, "fetched": 0, "accepted": 300, "refused": 1, "try_again": 0}
    assert used == {"months": {"2026-09": counted}}
    # Another worker, or the same one after a restart, reads the same counts.
    again = serving(tmp_path, path).get("/v1/parties/cantina/usage", headers=bearer(KEY)).json()
    assert again == used


def test_the_wallet_is_shown_the_operator_name(pki: Pki, tmp_path: Path) -> None:
    """Every party's request was signed under "Cantina (demo)", which is what a wallet shows as who asks.
    VERIFIER_NAME names the certificate, and a start with a new name makes it anew."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, path, "FOAAP Verificador")
    client = TestClient(create_app(settings, fetch_list=crafted(path.parent)))
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    header = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[0]))
    leaf = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))
    assert leaf.subject == module.leaf_name("FOAAP Verificador")
    for name in ("FOAAP, Lda", "", "x" * 65):
        with pytest.raises(ValueError):
            module.leaf_name(name)


def test_a_status_host_in_an_outage_holds_nobody(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On a real server, 60 answers waiting on a status host in an outage once took every shared thread. Nothing
    waits for that host now. While the verifier holds no copy of a query's list it takes no presentation for that
    query (503 not_ready: the till shows "not available"), at once; and once it holds one, an answer is judged
    from it without asking anybody."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)), issuer_runs=True)
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    held = threading.Event()
    asked: list[str] = []

    @contextlib.contextmanager
    def outage(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        asked.append(url)
        held.wait(10)  # the status host does not answer until the test lets it
        got = issued.wallet.client.get(url.removeprefix(ISSUER))
        yield SimpleNamespace(status_code=got.status_code, iter_bytes=lambda: iter([got.content]))

    monkeypatch.setattr(module.httpx.Client, "stream", outage)
    statuses = client.app.state.statuses  # type: ignore[attr-defined]
    statuses.tick()  # the refresher starts its fetch, which hangs
    began = time.perf_counter()
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    refused = client.post("/v1/parties/cantina/requests", **start)
    assert (refused.status_code, refused.json()) == (503, {"detail": "not_ready"})
    assert client.get("/v1/parties/cantina", headers=bearer(KEY)).json()["ready"] == {"student-card": False}
    assert client.get("/healthz").status_code == 200 and client.post("/tx").status_code == 200
    assert time.perf_counter() - began < 1, "nothing waited for the status host"
    held.set()
    statuses.refresh()
    assert asked and set(asked) == {LIST}, "only the listed list was ever asked for"
    made = client.post("/v1/parties/cantina/requests", **start).json()
    asked.clear()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    request = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    assert post(client, request, {"vp_token": {"card": [presentation]}, "state": request["state"]}).status_code == 200
    verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
    assert verdict["state"] == "accepted" and asked == [], "and never by an answer"


def test_a_status_host_sending_slowly_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []

    @contextlib.contextmanager
    def trickle(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        def chunks() -> Iterator[bytes]:
            while True:
                sent.append(1)
                threading.Event().wait(0.05)
                yield b"x"

        yield SimpleNamespace(status_code=200, iter_bytes=chunks)

    monkeypatch.setattr(module, "STATUS_DEADLINE", 0.3)
    monkeypatch.setattr(module.httpx.Client, "stream", trickle)
    began = time.perf_counter()
    assert module.fetch_status_token(module.httpx.Client(), {}, "https://issuer.test/status/1") is None
    assert time.perf_counter() - began < 1 and len(sent) < 20


def test_a_parties_file_that_is_gone_serves_no_one(pki: Pki, tmp_path: Path) -> None:
    """A missing file stops the start, and one taken away after a load serves no party (the second reviewer)."""
    with pytest.raises(PartiesError, match="cannot be read"):
        Parties(tmp_path / "nowhere.json")
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    parties = Parties(path)
    assert parties.authenticate("cantina", KEY) is not None
    path.unlink()
    with pytest.raises(PartiesError):
        parties.authenticate("cantina", KEY)


def test_a_flood_on_the_public_till_does_not_shut_a_party_out(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every request counted against one budget a minute, so about 150 networks (an IPv6 /64 each is cheap) on the
    public till could refuse every party. The anonymous budget is the till's alone, and a party may be given its own
    rate."""
    busy = party("cantina", KEY, per_minute=3)
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, busy, party("biblioteca", OTHER_KEY)))
    monkeypatch.setattr(module, "MAX_PER_MINUTE", 2)
    assert [client.post("/tx").status_code for _ in range(3)] == [200, 200, 503]
    start = {"json": {"query": "student-card"}}
    assert client.post("/v1/parties/biblioteca/requests", headers=bearer(OTHER_KEY), **start).status_code == 201
    codes = [client.post("/v1/parties/cantina/requests", headers=bearer(KEY), **start).status_code for _ in range(4)]
    assert codes == [201, 201, 201, 429]
    for wrong in (0, "5", 1.5, 10_001):
        with pytest.raises(PartiesError, match="per_minute"):
            Parties(write_parties(tmp_path / f"r{wrong!r}", pki, party("cantina", KEY, per_minute=wrong)))


def test_a_held_write_lock_does_not_hold_the_event_loop(pki: Pki, tmp_path: Path) -> None:
    """Store calls made straight from the async handlers held the event loop while another process held the write
    lock: everything else on the worker waited (the second reviewer). They run in threads now."""
    import sqlite3

    import uvicorn

    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, path, demo_till=True)
    app = create_app(settings, fetch_list=crafted(path.parent))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    try:
        import httpx

        made = httpx.post(base + "/tx").json()
        other = sqlite3.connect(tmp_path / "data" / "requests.db", isolation_level=None)
        other.execute("BEGIN IMMEDIATE")  # another worker holds the write lock
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        pool = concurrent.futures.ThreadPoolExecutor(2)
        waiting = [
            pool.submit(
                httpx.post, base + f"/response/{made['id']}", content="error=access_denied", headers=form, timeout=30
            ),
            pool.submit(
                httpx.post,
                base + "/v1/parties/cantina/requests",
                json={"query": "student-card"},
                headers=bearer(KEY),
                timeout=30,
            ),
        ]
        time.sleep(0.3)
        began = time.perf_counter()
        assert httpx.get(base + "/certs/verifier-ca.pem", timeout=30).status_code == 200
        assert time.perf_counter() - began < 0.5, "the worker serves other calls while the lock is held"
        other.execute("COMMIT")
        assert [future.result().status_code for future in waiting] == [400, 201]
    finally:
        server.should_exit = True
        thread.join(5)


def test_a_backup_of_the_store_says_nothing_of_any_verdict(tmp_path: Path) -> None:
    """A verdict read as accepted or refused outside the seal (the second reviewer): now nothing of it does, and of
    a session only its time, its party and its door."""
    from cunho.store import SqliteStore

    sessions = module.Sessions(SqliteStore(tmp_path / "requests.db"))
    accepted, refused, waiting = (sessions.new("a") for _ in range(3))
    assert sessions.settle(accepted, {"outcome": "accepted", "claims": {"student_status": "Ativo"}})
    assert sessions.settle(refused, {"outcome": "refused", "code": "rule", "claim": "student_status"})
    rows = [sessions.store.peek("verdict", session.id) for session in (accepted, refused)]
    assert all(isinstance(row, dict) and set(row) == {"party", "door", "till", "sealed"} for row in rows)
    stored = b"".join(f.read_bytes() for f in tmp_path.glob("requests.db*"))
    for word in (b"accepted", b"refused", b"rule", b"Ativo", waiting.nonce.encode(), waiting.state.encode()):
        assert word not in stored
    read = sessions.read(refused.id, None)
    assert read is not None and read["verdict"] == {"outcome": "refused", "code": "rule", "claim": "student_status"}


def test_a_request_is_held_to_the_query_it_asked(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A query edited while a request is open does not change what that request's answer is held to (the second
    reviewer); a session whose party is no longer registered for what it asked is over, and reads as expired."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY, registered=[*CLAIMS, "given_name"]))
    client = serving(tmp_path, path)
    with against(issued, monkeypatch, client):
        start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
        kept, dropped = (client.post("/v1/parties/cantina/requests", **start).json() for _ in range(2))
        query = party("cantina", KEY)["queries"]["student-card"] | {"claims": [*CLAIMS, "given_name"]}
        edited = party("cantina", KEY, registered=[*CLAIMS, "given_name"], queries={"student-card": query})
        path.write_text(json.dumps({"parties": [edited]}))
        answer(client, issued, kept["link"])
        assert client.get(f"/v1/parties/cantina/requests/{kept['id']}", headers=bearer(KEY)).json()["state"] == (
            "accepted"
        )
        request_uri = parse_qs(urlsplit(dropped["link"]).query)["request_uri"][0]
        fetched = client.get(urlsplit(request_uri).path).text
        narrowed = party(
            "cantina",
            KEY,
            registered=["student_status"],
            queries={"other": query | {"claims": ["student_status"], "dates": []}},
        )
        path.write_text(json.dumps({"parties": [narrowed]}))
        request = json.loads(b64d(fetched.split(".")[1]))
        presentation = issued.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
        enc = request["client_metadata"]["jwks"]["keys"][0]
        sealed = jwe.encrypt(
            json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode(),
            enc,
            "A128GCM",
            kid=enc["kid"],
        )
        posted = client.post(
            urlsplit(request["response_uri"]).path,
            content=f"response={sealed}",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert (posted.status_code, posted.json()) == (400, {"error": "session_over"})
        told = client.get(f"/v1/parties/cantina/requests/{dropped['id']}", headers=bearer(KEY)).json()
        assert told["state"] == "expired"
        assert client.get(urlsplit(request_uri).path).status_code == 404


def test_a_party_reads_what_it_may_ask(pki: Pki, tmp_path: Path) -> None:
    """A party's own software (the Moodle plugin) lists the queries from here; another party's key reads nothing."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY), party("biblioteca", OTHER_KEY))
    client = serving(tmp_path, path)
    got = client.get("/v1/parties/cantina", headers=bearer(KEY))
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store"
    assert got.json() == {
        "id": "cantina",
        "name": "Cantina da Universidade (teste)",
        "purpose": "Desconto de estudante na cantina",
        "queries": {
            "student-card": {
                "vct": VCT,
                "claims": CLAIMS,
                "equal": {"student_status": "Ativo"},
                "dates": ["valid_until"],
            }
        },
        # Whether a request for each query would be taken now: an issuer of it has its status lists fresh.
        "ready": {"student-card": True},
        # And the issuers of each whose credentials are answered try_again now: none.
        "issuers_waiting": {"student-card": []},
        # The issuers it accepts and what each query takes a credential from; whether it has a callback.
        "issuers": {"universidade": {"class": "eaa", "format": "dc+sd-jwt"}},
        "accepts": {"student-card": ["universidade"]},
        "callback": False,
        # Its choices (any_of): none.
        "any_of": {},
    }
    assert client.get("/v1/parties/cantina", headers=bearer(OTHER_KEY)).status_code == 401
    assert client.get("/v1/parties/cantina").status_code == 401


def test_a_party_request_names_the_party_roots_and_is_signed_once(pki: Pki, tmp_path: Path) -> None:
    """A party's request tells the wallet which roots its cards may come from (the party's own, not the till's), and
    every fetch gets the bytes signed when the request began."""
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, party("cantina", KEY)))
    made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    first = client.get(urlsplit(request_uri).path).text
    assert client.get(urlsplit(request_uri).path).text == first
    request = json.loads(b64d(first.split(".")[1]))
    root_id = x509.SubjectKeyIdentifier.from_public_key(pki.issuer_ca.public_key()).digest
    card = request["dcql_query"]["credentials"][0]
    assert card["trusted_authorities"] == [{"type": "aki", "values": [module.b64u(root_id)]}]
    assert request["state"] != made["id"] and request["client_id"].startswith("x509_hash:")
    assert parse_qs(urlsplit(made["link"]).query)["client_id"] == [request["client_id"]]


# Trust: an issuer is accepted only as one of the party's issuer entries, and only for the types that entry grants.


EKU = "1.3.6.1.4.1.99999.1"  # an extended key usage of some issuer's own
SIGNING = x509.KeyUsage(True, False, False, False, False, False, False, False, False)  # digitalSignature alone


def signer(
    pki: Pki,
    san: Sequence[x509.GeneralName] | None = None,
    extensions: list[tuple[x509.ExtensionType, bool]] | None = None,
    **more: Any,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """A signing certificate under a root of the test PKI whose key the tests hold, with these names."""
    key = ec.generate_private_key(ec.SECP256R1())
    named = x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.wallet_ca_key.public_key())
    held = [(x509.SubjectAlternativeName(san or [x509.DNSName("issuer.test")]), False), *(extensions or [])]
    held += [(named, False)] if more.pop("named", True) else []
    held += [(SIGNING, True)] if more.pop("usage", True) else []
    return certificate("Some Signer", key, (pki.wallet_ca, pki.wallet_ca_key), extensions=held, **more), key


def x5c_of(leaf: x509.Certificate) -> list[str]:
    return [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]


def credential(leaf: x509.Certificate, key: ec.EllipticCurvePrivateKey, iss: str = ISSUER) -> str:
    return es256(key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c_of(leaf)}, {"iss": iss, "vct": VCT}) + "~"


def entry(pki: Pki, **overrides: Any) -> IssuerEntry:
    made = IssuerEntry("universidade", (pki.wallet_ca,), "issuer.test", ISSUER, frozenset({VCT}))
    return dataclasses.replace(made, **overrides)


def test_an_issuer_is_one_of_the_entries_or_nobody(pki: Pki) -> None:
    """A signing certificate is an issuer's only when it chains to that entry's own roots, carries the entry's name
    exactly, and signs credentials with the entry's iss exactly. Chaining to a root on the list is not enough."""
    moment = dt.datetime.fromtimestamp(START, dt.UTC)
    ours = entry(pki)
    leaf, _ = signer(pki)
    assert issuer_of([leaf], ISSUER, [ours], moment) is ours
    # The iss is compared with the entry, exactly: no other path, no other case, no other scheme, nothing missing.
    for iss in (ISSUER + "/", ISSUER + "/other", "https://ISSUER.test", "http://issuer.test", "issuer.test", None, 7):
        assert issuer_of([leaf], iss, [ours], moment) is None
    # The name is the entry's, exactly: not a host under it, not one beside it, not the same letters in a URI.
    for names in (
        [x509.DNSName("sub.issuer.test")],
        [x509.DNSName("other.test")],
        [x509.DNSName("issuer.test.evil.test")],
        [x509.UniformResourceIdentifier("https://issuer.test")],
    ):
        other, _ = signer(pki, san=names)
        assert issuer_of([other], ISSUER, [ours], moment) is None
    by_uri, _ = signer(pki, san=[x509.UniformResourceIdentifier(ISSUER)])
    assert issuer_of([by_uri], ISSUER, [entry(pki, name=ISSUER)], moment) is not None
    # Another issuer under the same root is not this one; nor is this name under roots that are not the entry's.
    assert issuer_of([leaf], ISSUER, [entry(pki, name="another.test")], moment) is None
    assert issuer_of([pki.issuer_leaf], ISSUER, [ours], moment) is None
    assert issuer_of([pki.issuer_leaf], ISSUER, [entry(pki, anchors=(pki.issuer_ca,))], moment) is not None
    # Of several entries, the one the certificate belongs to, whatever its place.
    second = entry(pki, id="outra", name="another.test", iss="https://another.test")
    assert issuer_of([leaf], ISSUER, [second, ours], moment) is ours
    assert issuer_of([leaf], "https://another.test", [second, ours], moment) is None


def test_the_signing_certificate_has_the_profile_of_its_entry(pki: Pki) -> None:
    """An extended key usage only where the entry allows that one; a key usage, for digital signatures and nothing
    that signs certificates; not a CA; within its validity; no critical extension nobody reads. A chain that brings
    its root along is matched against the entry's root, not trusted for bringing it."""
    moment = dt.datetime.fromtimestamp(START, dt.UTC)
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(EKU)])
    with_purpose, _ = signer(pki, extensions=[(purpose, False)])
    assert issuer_of([with_purpose], ISSUER, [entry(pki)], moment) is None, "none allowed: a leaf with any is not it"
    assert issuer_of([with_purpose], ISSUER, [entry(pki, eku=frozenset({EKU}))], moment) is not None
    two = x509.ExtendedKeyUsage([x509.ObjectIdentifier(EKU), x509.ObjectIdentifier("1.3.6.1.4.1.99999.2")])
    with_two, _ = signer(pki, extensions=[(two, False)])
    assert issuer_of([with_two], ISSUER, [entry(pki, eku=frozenset({EKU}))], moment) is None
    plain, _ = signer(pki)
    assert issuer_of([plain], ISSUER, [entry(pki, eku=frozenset({EKU}))], moment) is not None, "one with none is"
    agreement = x509.KeyUsage(False, False, False, False, True, False, False, False, False)
    not_for_signing, _ = signer(pki, extensions=[(agreement, True)], usage=False)
    assert issuer_of([not_for_signing], ISSUER, [entry(pki)], moment) is None
    without_usage, _ = signer(pki, usage=False)
    assert issuer_of([without_usage], ISSUER, [entry(pki)], moment) is None, "a key usage is required, not assumed"
    signs_certificates = x509.KeyUsage(True, False, False, False, False, True, False, False, False)
    also_a_ca, _ = signer(pki, extensions=[(signs_certificates, True)], usage=False)
    assert issuer_of([also_a_ca], ISSUER, [entry(pki)], moment) is None
    a_ca, _ = signer(pki, ca=True, usage=False)
    assert issuer_of([a_ca], ISSUER, [entry(pki)], moment) is None
    # The same letters under the other kind of name are another name.
    as_uri, _ = signer(pki, san=[x509.UniformResourceIdentifier("issuer.test")])
    assert issuer_of([as_uri], ISSUER, [entry(pki)], moment) is None
    as_dns, _ = signer(pki, san=[x509.DNSName(ISSUER)])
    assert issuer_of([as_dns], ISSUER, [entry(pki, name=ISSUER)], moment) is None
    good, _ = signer(pki)
    assert issuer_of([good, pki.wallet_ca], ISSUER, [entry(pki)], moment) is not None
    assert issuer_of([good, pki.issuer_ca], ISSUER, [entry(pki)], moment) is None
    assert issuer_of([good, pki.wallet_ca], ISSUER, [entry(pki, anchors=(pki.issuer_ca,))], moment) is None
    ended, _ = signer(pki, not_after=moment - dt.timedelta(days=1))
    assert issuer_of([ended], ISSUER, [entry(pki)], moment) is None
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.3"), b"\x05\x00")
    with_critical, _ = signer(pki, extensions=[(unknown, True)])
    assert issuer_of([with_critical], ISSUER, [entry(pki)], moment) is None


def test_an_entry_is_shown_right_by_a_sample_of_its_issuer(pki: Pki) -> None:
    """The sample is one real credential of the issuer: an entry that it does not fit would refuse every card at
    the till, so it is found when the entry is written."""
    leaf, key = signer(pki)
    good = credential(leaf, key)
    assert check_sample(entry(pki), good, START, True) is None
    assert check_sample(entry(pki), good + "WyJzYWx0IiwgImEiLCAxXQ~", START, True) is None  # with a disclosure
    wrong = [
        (entry(pki, iss="https://another.test"), good),
        (entry(pki, name="another.test"), good),
        (entry(pki, anchors=(pki.issuer_ca,)), good),
        (entry(pki), credential(leaf, ec.generate_private_key(ec.SECP256R1()))),  # not signed by its certificate
        (entry(pki, types=frozenset({"https://foaap.app/vct/other/1"})), good),  # a type the entry does not grant
        (entry(pki), es256(key, {"typ": "JWT", "alg": "ES256", "x5c": x5c_of(leaf)}, {"iss": ISSUER, "vct": VCT})),
        (entry(pki), es256(key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c_of(leaf) * 5}, {"iss": ISSUER})),
        (entry(pki), "not a credential"),
        (entry(pki), "a.b.c"),
        (entry(pki), ""),
    ]
    for made, sample_text in wrong:
        assert check_sample(made, sample_text, START, True) is not None
    assert check_sample(entry(pki), good, START + 20 * 365 * 86400, True) is not None, "its certificate has ended"
    # A wallet that goes by trusted_authorities finds the issuer by the key identifier of its root: a chain that
    # names none would be offered by no such wallet. Where the verifier sends no such list, it does not matter.
    bare, bare_key = signer(pki, named=False)
    assert "authority key identifier" in str(check_sample(entry(pki), credential(bare, bare_key), START, True))
    assert check_sample(entry(pki), credential(bare, bare_key), START, False) is None


def test_an_issuer_entry_that_is_wrong_does_not_load(pki: Pki, tmp_path: Path) -> None:
    """An entry's class is one the ARF names (the operator's record, never a trust decision); a query names entries
    that exist and grant its type; and every entry comes with a sample that fits it."""
    query = party("cantina", KEY)["queries"]["student-card"]
    for kind in ("eaa", "qeaa", "pub-eaa"):
        Parties(
            write_parties(tmp_path / f"class-{kind}", pki, party("cantina", KEY, issuers=[issuer(**{"class": kind})]))
        )
    # A PID entry loads too, its claims registered typed: a name written before paths does not reach a PID.
    pid = party("cantina", KEY, issuers=[issuer(**{"class": "pid", "country": "PT"})])
    with pytest.raises(PartiesError, match="a PID's claims are registered typed"):
        Parties(write_parties(tmp_path / "class-pid-names", pki, pid))
    typed = [{"format": "dc+sd-jwt", "type": VCT, "path": [name]} for name in CLAIMS]
    Parties(write_parties(tmp_path / "class-pid", pki, pid | {"registered": typed}))
    wrong: list[tuple[dict[str, Any], str]] = [
        (party("cantina", KEY, issuers=[issuer(**{"class": "qualified"})]), "class must be one of"),
        (party("cantina", KEY, issuers=[issuer(**{"class": "EAA"})]), "class must be one of"),
        (party("cantina", KEY, issuers=[]), "at least one issuer entry"),
        (party("cantina", KEY, issuers=[issuer(), issuer()]), "used twice"),
        (party("cantina", KEY, issuers=[issuer(iss="https://Issuer.test")]), "lower case"),
        (party("cantina", KEY, issuers=[issuer(iss="http://issuer.test")]), "https URL"),
        (party("cantina", KEY, issuers=[issuer(iss="https://another.test")]), "not the entry's"),
        (party("cantina", KEY, issuers=[issuer(name="another.test")]), "not the entry's"),
        (party("cantina", KEY, issuers=[issuer(eku=["server auth"])]), "OIDs"),
        (party("cantina", KEY, issuers=[issuer(sample="missing.txt")]), "sample cannot be read"),
        (party("cantina", KEY, issuers=[issuer(types=[])]), "at least one credential type"),
        (party("cantina", KEY, issuers=[issuer(website="https://issuer.test")]), "unknown fields"),
        (party("cantina", KEY, issuers=[issuer(types=["https://foaap.app/vct/other/1"])]), "type the entry grants"),
        (party("cantina", KEY, queries={"q": query | {"vct": "https://foaap.app/vct/other/1"}}), "does not grant"),
        (party("cantina", KEY, queries={"q": query | {"issuers": ["universidade", "universidade"]}}), "twice"),
        (party("cantina", KEY, issuers=[issuer(), issuer(id="outra")]), "same issuer as another entry"),
        (party("cantina", KEY, issuers=[issuer(name="Issuer.test")]), "lower case"),
        (party("cantina", KEY, issuers=[issuer(name="*.issuer.test")]), "no wildcard"),
        (party("cantina", KEY, issuers=[issuer(name="issuer .test")]), "DNS name or a URI"),
        (party("cantina", KEY, issuers=[issuer(types=[VCT, VCT])]), "each once"),
        (party("cantina", KEY, issuers=[issuer(anchors="sample.txt")]), "PEM certificates"),
        (party("cantina", KEY, queries={"q": query | {"issuers": []}}), "at least one"),
        (party("cantina", KEY, queries={"q": query | {"issuers": ["nobody"]}}), "not one of the party's"),
        (party("cantina", KEY, queries={"q": {k: v for k, v in query.items() if k != "issuers"}}), "lacks issuers"),
    ]
    for number, (value, said) in enumerate(wrong):
        with pytest.raises(PartiesError, match=said):
            Parties(write_parties(tmp_path / f"wrong-{number}", pki, value))
    # The sample of an issuer whose chain does not name its root loads only where no trusted_authorities is sent.
    folder = tmp_path / "bare"
    path = write_parties(folder, pki, party("cantina", KEY, issuers=[issuer(anchors="other.pem", sample="bare.txt")]))
    bare, bare_key = signer(pki, named=False)
    (folder / "other.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    (folder / "bare.txt").write_text(credential(bare, bare_key))
    with pytest.raises(PartiesError, match="authority key identifier"):
        Parties(path)
    loaded = Parties(path, authorities=False)
    assert set(loaded.current()) == {"cantina"}
    # The sample is watched like the roots: one that no longer fits stops the file from loading.
    (folder / "bare.txt").write_text("not a credential")
    with pytest.raises(PartiesError, match="not an SD-JWT VC"):
        loaded.current()


def test_whatever_stops_the_load_serves_no_party(pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An error the loader did not foresee (a certificate the library reads only half-way, say) is the same as any
    other: no party is served meanwhile, and the next try waits its turn."""
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    parties = Parties(path)
    assert parties.authenticate("cantina", KEY) is not None
    path.write_text(json.dumps({"parties": [party("cantina", KEY, name="Outra")]}))
    real = parties_module.load

    def broken(where: Path, authorities: bool = True) -> Any:
        raise ValueError("an extension that does not parse")

    monkeypatch.setattr(parties_module, "load", broken)
    for _ in range(2):
        with pytest.raises(PartiesError, match="does not load \\(ValueError\\)"):
            parties.authenticate("cantina", KEY)
    monkeypatch.setattr(parties_module, "load", real)
    monkeypatch.setattr(parties_module, "RETRY", 0)
    assert parties.current()["cantina"].name == "Outra"
    # A query stands for nothing once one of its entries is gone, or no longer grants its type.
    cantina = parties.current()["cantina"]
    query = cantina.queries["student-card"]
    assert cantina.accepted_by(query) == [cantina.issuers["universidade"]]
    other_type = dataclasses.replace(query, vct="https://foaap.app/vct/other/1")
    assert cantina.accepted_by(other_type) is None
    assert cantina.accepted_by(dataclasses.replace(query, issuers=("nobody",))) is None
    assert cantina.accepted_by(dataclasses.replace(query, issuers=())) is None


def test_a_query_takes_cards_only_from_the_entries_it_names(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two entries under the party, and a query that names one: the wallet is told the roots of that one only, a
    card of the issuer the query does not name is not an answer, and an entry taken out while a request is open
    ends that request."""
    folder = tmp_path / "conf"
    other, other_key = signer(pki, san=[x509.DNSName("another.test")])
    elsewhere = issuer(id="outra", anchors="other.pem", name="another.test", iss="https://another.test")
    elsewhere["sample"] = "other.txt"
    elsewhere["status"] = {"lists": ["https://another.test/status/1"], "one_key": True, "max_issued_age": 86400}
    query = party("cantina", KEY)["queries"]["student-card"]
    both = party(
        "cantina",
        KEY,
        issuers=[issuer(), elsewhere],
        queries={
            "student-card": query,
            "only-other": query | {"issuers": ["outra"]},
            "either": query | {"issuers": ["outra", "universidade"]},
        },
    )
    folder.mkdir()
    (folder / "other.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    (folder / "other.txt").write_text(credential(other, other_key, "https://another.test"))
    path = write_parties(folder, pki, both)
    client = serving(tmp_path, path, lists={"https://another.test/status/1": (other, other_key)})

    def roots(*certs: x509.Certificate) -> list[str]:
        return [module.b64u(x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest) for cert in certs]

    with against(issued, monkeypatch, client):
        start = {"headers": bearer(KEY)}
        made = client.post("/v1/parties/cantina/requests", json={"query": "only-other"}, **start).json()
        request = answer(client, issued, made["link"], status=400)
        card = request["dcql_query"]["credentials"][0]
        assert card["trusted_authorities"] == [{"type": "aki", "values": roots(pki.wallet_ca)}]
        told = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
        assert told == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}
        # The same card to a query that names its issuer, alone or beside the other, is accepted.
        made = client.post("/v1/parties/cantina/requests", json={"query": "either"}, **start).json()
        request = answer(client, issued, made["link"])
        values = request["dcql_query"]["credentials"][0]["trusted_authorities"][0]["values"]
        assert values == roots(pki.wallet_ca, pki.issuer_ca)
        verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
        assert (verdict["state"], verdict["issuer_id"]) == ("accepted", "universidade")
        # An entry taken out is an issuer dropped: at once, for requests already open too.
        open_ = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, **start).json()
        request_uri = parse_qs(urlsplit(open_["link"]).query)["request_uri"][0]
        fetched = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
        dropped = party("cantina", KEY, issuers=[elsewhere], queries={"only-other": query | {"issuers": ["outra"]}})
        path.write_text(json.dumps({"parties": [dropped]}))
        assert client.get(urlsplit(request_uri).path).status_code == 404
        late = post(
            client,
            fetched,
            {
                "vp_token": {"card": [issued.present(fetched["nonce"], client_id=fetched["client_id"], wanted=CLAIMS)]},
                "state": fetched["state"],
            },
        )
        assert (late.status_code, late.json()) == (400, {"error": "session_over"})
        told = client.get(f"/v1/parties/cantina/requests/{open_['id']}", headers=bearer(KEY)).json()
        assert told["state"] == "expired"
