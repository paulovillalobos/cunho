"""Issuers written once for every party (the file's own issuers, class:<class> and a query's "all"), and a party's
callback: its backend told that a request has a verdict, and nothing of the verdict."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from cunho_verifier import callback as callback_module
from cunho_verifier import parties as parties_module
from cunho_verifier.app import Settings, create_app
from cunho_verifier.callback import ATTEMPTS, WAITING, Callbacks
from cunho_verifier.parties import Parties, PartiesError
from tests.demo.test_verifier import VCT, Issued, b64d, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_parties import (
    KEY,
    OTHER_KEY,
    against,
    answer,
    bearer,
    credential,
    issuer,
    party,
    pem,
    sample,
    signer,
)
from tests.engine.helpers import ISSUER, Pki

HOOK = "https://backend.cantina.example/cunho/verdicts"


def elsewhere(pki: Pki, folder: Path) -> dict[str, Any]:
    """A second issuer of the same credential, under another root, and its files beside the parties file."""
    other, other_key = signer(pki, san=[x509.DNSName("another.test")])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "other.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    (folder / "other.txt").write_text(credential(other, other_key, "https://another.test"))
    entry = issuer(id="outra", anchors="other.pem", name="another.test", iss="https://another.test")
    entry["sample"] = "other.txt"
    entry["status"] = {"lists": ["https://another.test/status/1"], "one_key": True, "max_issued_age": 86400}
    return entry


def write(folder: Path, pki: Pki, document: dict[str, Any]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "roots.pem").write_bytes(pem(pki))
    (folder / "sample.txt").write_text(sample(pki))
    for name in ("status.key", "status.pem"):
        (folder / name).write_bytes((pki.root / name).read_bytes())
    path = folder / "parties.json"
    path.write_text(json.dumps(document))
    return path


def named(party_id: str, key: str, issuers: list[Any], accepted: Any = "all", **more: Any) -> dict[str, Any]:
    made = party(party_id, key, issuers=issuers, **more)
    made["queries"]["student-card"]["issuers"] = accepted
    return made


def test_an_issuer_is_written_once_and_named_by_id_or_by_class(pki: Pki, tmp_path: Path) -> None:
    folder = tmp_path / "conf"
    document = {
        "issuers": [issuer()],
        "parties": [named("cantina", KEY, ["universidade"]), named("biblioteca", OTHER_KEY, ["class:eaa"])],
    }
    path = write(folder, pki, document)
    held = Parties(path).current()
    one, other = held["cantina"], held["biblioteca"]
    assert one.issuers["universidade"] is other.issuers["universidade"], "the file's entry itself, for both"
    assert one.queries["student-card"].issuers == other.queries["student-card"].issuers == ("universidade",)
    # Another country's issuer added to the file's own: accepted by the party that names the class, from the next
    # load, and not by the party that names one issuer.
    document["issuers"].append(elsewhere(pki, folder))
    path.write_text(json.dumps(document))
    held = Parties(path).current()
    assert held["biblioteca"].queries["student-card"].issuers == ("universidade", "outra")
    assert held["cantina"].queries["student-card"].issuers == ("universidade",)
    assert set(held["cantina"].issuers) == {"universidade"}
    # Named by its id and by its class, it is the party's once; an entry of the party's own stands beside them.
    both = {
        "issuers": [issuer(), elsewhere(pki, tmp_path / "both")],
        "parties": [named("cantina", KEY, ["universidade", "class:eaa"])],
    }
    assert set(Parties(write(tmp_path / "both", pki, both)).current()["cantina"].issuers) == {"universidade", "outra"}
    own = named("cantina", KEY, ["class:eaa"], accepted=["universidade"])
    document = {"issuers": [elsewhere(pki, tmp_path / "own")], "parties": [own]}
    document["parties"][0]["issuers"].append(issuer())
    mixed = Parties(write(tmp_path / "own", pki, document)).current()["cantina"]
    assert (set(mixed.issuers), mixed.queries["student-card"].issuers) == ({"outra", "universidade"}, ("universidade",))


def test_every_file_of_the_file_s_issuers_is_watched(pki: Pki, tmp_path: Path) -> None:
    """The digests a load returns stand beside the files it read, one for one: an edit to a shared entry's root or
    sample is found as a party's own is."""
    folder = tmp_path / "conf"
    document = {"issuers": [issuer(), elsewhere(pki, folder)], "parties": [named("cantina", KEY, ["class:eaa"])]}
    path = write(folder, pki, document)
    _, files, read = parties_module.load(path)
    assert [file.name for file in files] == ["roots.pem", "sample.txt", "other.pem", "other.txt"]
    assert tuple(parties_module._digest(file) for file in [path, *files]) == read


def test_a_file_s_issuers_that_are_wrong_do_not_load(pki: Pki, tmp_path: Path) -> None:
    count = iter(range(100))

    def refused(document: dict[str, Any]) -> str:
        with pytest.raises(PartiesError) as caught:
            Parties(write(tmp_path / f"conf{next(count)}", pki, document)).current()
        return str(caught.value)

    cantina = named("cantina", KEY, ["universidade"])
    assert "names 'biblioteca', which is not one of the file's issuers" in refused(
        {"issuers": [issuer()], "parties": [named("cantina", KEY, ["biblioteca"])]}
    )
    assert "names 'universidade', which is not one of the file's issuers" in refused({"parties": [cantina]})
    assert "hold no entry of the class pid" in refused(
        {"issuers": [issuer()], "parties": [named("cantina", KEY, ["class:pid"])]}
    )
    assert "a class is one of" in refused({"issuers": [issuer()], "parties": [named("cantina", KEY, ["class:all"])]})
    assert "issuers[1].id is used twice" in refused({"issuers": [issuer(), issuer()], "parties": [cantina]})
    assert "the id universidade is used twice" in refused(
        {"issuers": [issuer()], "parties": [named("cantina", KEY, [issuer(), "universidade"])]}
    )
    assert "issuers must be a list" in refused({"issuers": {"universidade": issuer()}, "parties": [cantina]})
    # An entry of the file's own is checked whether or not a party names it: its sample must be its issuer's.
    unnamed = issuer(id="ninguem", iss="https://nobody.test")
    assert "issuers[1]" in refused({"issuers": [issuer(), unnamed], "parties": [cantina]})
    # "all" with nothing to accept is said, and so is anything that is neither a list nor "all".
    other_type = issuer(types=["https://foaap.app/vct/another/1"])
    assert "the sample is not of a credential type the entry grants" in refused(
        {"issuers": [other_type], "parties": [cantina]}
    )
    assert 'or be "all"' in refused(
        {"issuers": [issuer()], "parties": [named("cantina", KEY, ["universidade"], "any")]}
    )


def serving(tmp_path: Path, path: Path, sent: list[tuple[str, bytes]], arrives: bool = True) -> TestClient:
    def send(url: str, body: bytes) -> bool:
        sent.append((url, body))
        return arrives

    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {ISSUER: ISSUER}, None, path)
    return TestClient(create_app(settings, send_callback=send))


def test_a_party_reads_its_issuers_and_what_each_query_accepts(pki: Pki, tmp_path: Path) -> None:
    folder = tmp_path / "conf"
    document = {
        "issuers": [issuer(country="PT"), elsewhere(pki, folder)],
        "parties": [named("cantina", KEY, ["class:eaa"], callback=HOOK)],
    }
    client = serving(tmp_path, write(folder, pki, document), [])
    told = client.get("/v1/parties/cantina", headers=bearer(KEY)).json()
    assert told["issuers"] == {
        "universidade": {"class": "eaa", "format": "dc+sd-jwt", "country": "PT"},
        "outra": {"class": "eaa", "format": "dc+sd-jwt"},
    }
    assert told["accepts"] == {"student-card": ["universidade", "outra"]}
    assert told["callback"] is True, "that it has one, never where"
    assert HOOK not in json.dumps(told)


def test_a_party_s_backend_is_told_that_a_request_has_a_verdict_and_nothing_of_it(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, bytes]] = []
    document = {
        "issuers": [issuer()],
        "parties": [named("cantina", KEY, ["class:eaa"], callback=HOOK), named("biblioteca", OTHER_KEY, ["class:eaa"])],
    }
    client = serving(tmp_path, write(tmp_path / "conf", pki, document), sent)
    callbacks: Callbacks = client.app.state.callbacks  # type: ignore[attr-defined]
    with against(issued, monkeypatch, client):
        start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
        made = client.post("/v1/parties/cantina/requests", **start).json()
        # An answer that is no verdict (a card this session did not ask for by its nonce) tells nobody.
        request = answer(client, issued, made["link"], wanted=[], status=200)
        assert callbacks.settled() and len(sent) == 1
        url, body = sent[0]
        assert url == HOOK
        assert json.loads(body) == {"event": "verdict", "party": "cantina", "id": made["id"]}
        verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
        assert verdict["state"] == "refused" and verdict["code"] == "claims", "refused or accepted, it is a verdict"
        assert request["nonce"] not in body.decode() and "Silva" not in body.decode()
        # An accepted one is told the same way, and holds no claim.
        made = client.post("/v1/parties/cantina/requests", **start).json()
        answer(client, issued, made["link"])
        assert callbacks.settled() and len(sent) == 2
        assert json.loads(sent[1][1]) == {"event": "verdict", "party": "cantina", "id": made["id"]}
        assert not any(value in sent[1][1].decode() for value in ("Ativo", "accepted", "student_status"))
        # A hint ends nothing and tells nobody; a party with no callback is told nothing.
        made = client.post("/v1/parties/cantina/requests", **start).json()
        request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
        fetched = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
        garbled = client.post(
            urlsplit(fetched["response_uri"]).path,
            content="response=not-an-answer",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert garbled.status_code == 400
        other = {"json": {"query": "student-card"}, "headers": bearer(OTHER_KEY)}
        made = client.post("/v1/parties/biblioteca/requests", **other).json()
        answer(client, issued, made["link"])
        assert callbacks.settled() and len(sent) == 2


def test_a_callback_that_is_not_one_https_url_does_not_load(pki: Pki, tmp_path: Path) -> None:
    wrong = ("http://backend.example/hook", "https://backend.example/hook#part", "https://user@backend.example/hook",
             ["https://backend.example/hook"], "", 7, "backend.example/hook")  # fmt: skip
    for number, value in enumerate(wrong):
        document = {"parties": [party("cantina", KEY, callback=value)]}
        with pytest.raises(PartiesError, match="callback"):
            Parties(write(tmp_path / f"conf{number}", pki, document)).current()
    document = {"parties": [party("cantina", KEY, callback=HOOK)]}
    assert Parties(write(tmp_path / "right", pki, document)).current()["cantina"].callback == HOOK


class Clock:
    def __init__(self) -> None:
        self.now, self.slept = 1000.0, []  # type: list[float]

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_a_callback_is_tried_three_times_within_the_minute_and_then_dropped() -> None:
    clock, said, tried = Clock(), [], []  # type: Clock, list[str], list[bytes]
    answers = iter([False, True])

    def send(url: str, body: bytes) -> bool:
        tried.append(body)
        return next(answers, False)

    callbacks = Callbacks(send, said.append, clock.time, clock.sleep)
    due = callback_module._Due(HOOK, "cantina", callback_module.body("cantina", "s-1"), clock.now)
    assert callbacks.deliver(due) and len(tried) == 2 and clock.slept == [2.0] and said == []
    # Never arriving: ATTEMPTS tries, then one line that names the party and nothing else.
    tried.clear()
    assert not callbacks.deliver(due) and len(tried) == ATTEMPTS == 3
    assert said == ["a callback was not delivered [party cantina]"]
    # Past the minute its verdict is kept, nothing is sent at all.
    tried.clear()
    late = callback_module._Due(HOOK, "cantina", b"{}", clock.now - 61)
    assert not callbacks.deliver(late) and tried == []

    # A sender that raises is a failed try, and the thread goes on.
    def broken(url: str, body: bytes) -> bool:
        raise RuntimeError("the network")

    said.clear()
    assert not Callbacks(broken, said.append, clock.time, clock.sleep).deliver(due)
    assert said[-1] == "a callback was not delivered [party cantina]" and len(said) == ATTEMPTS + 1


def test_callbacks_that_wait_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[str] = []
    callbacks = Callbacks(lambda url, body: True, said.append)
    monkeypatch.setattr(Callbacks, "_work", lambda self: None)  # nothing is taken from the queue
    assert all(callbacks.tell(HOOK, "cantina", f"s-{number}") for number in range(WAITING))
    assert not callbacks.tell(HOOK, "cantina", "one-too-many")
    assert said == ["a callback was dropped: too many wait [party cantina]"]
