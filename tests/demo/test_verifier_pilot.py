"""A pilot deployment end to end (src/cunho_verifier/app.py with VERIFIER_ENV set): it runs from the applied set,
serves each party on a host of its own under that party's certificate, and gives a verdict only to whoever holds the
handle its start returned."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho.errors import ConfigError
from eudi_probe import jwe
from tests.demo.test_verifier import CARD, FORM, VCT, Issued, b64d, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_parties import CLAIMS, KEY, bearer, crafted
from tests.demo.test_verifier_watch import Hooks, channels_file, rules
from tests.engine.helpers import Pki

API = {"host": f"api.{DOMAIN}"}
CANTINA = {"host": f"cantina.{DOMAIN}"}


def deployed(node: Node, pki: Pki, tmp_path: Path, hooks: Hooks | None = None, **more: Any) -> TestClient:
    """The pilot process over the node's data directory, its status lists served by the tests' stand-in host."""
    for name in ("status.key", "status.pem"):
        (node.parties / name).write_bytes((pki.root / name).read_bytes())
    settings = module.Settings(
        f"https://api.{DOMAIN}",
        node.data,
        [],
        VCT,
        {},
        env=node.environ["VERIFIER_ENV"],
        domain=DOMAIN,
        wrap_key_file=node.k0,
        alerts_file=channels_file(tmp_path) if hooks else None,
        **more,
    )
    app = module.create_app(settings, fetch_list=crafted(node.parties), send_alert=hooks.send if hooks else None)
    app.state.statuses.refresh()
    return TestClient(app)


@pytest.fixture
def node(pki: Pki, tmp_path: Path) -> Node:
    made = Node(tmp_path, pki)
    made.run("init")
    made.write("cantina")
    made.slot("cantina", tmp_path)
    return made


@pytest.fixture(autouse=True)
def a_healthy_node(monkeypatch: pytest.MonkeyPatch, issued: Issued) -> None:  # noqa: F811
    """The disk has room, the clock is synchronised, and the time is the issuer's, on which the card was issued."""
    from types import SimpleNamespace

    monkeypatch.setattr(module.shutil, "disk_usage", lambda path: SimpleNamespace(total=100, used=50, free=50))
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)
    monkeypatch.setattr(module.time, "time", issued.issuer.time)


def start(client: TestClient, key: str = KEY) -> dict[str, Any]:
    started = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(key) | API)
    assert started.status_code == 201, started.text
    return dict(started.json())


def fetched(client: TestClient, made: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], str]:
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    assert urlsplit(request_uri).hostname == f"cantina.{DOMAIN}"
    got = client.get(urlsplit(request_uri).path, headers=CANTINA)
    assert got.status_code == 200, got.text
    head, body, _ = got.text.split(".")
    return json.loads(b64d(head)), json.loads(b64d(body)), got.text


def answered(client: TestClient, card: Issued, request: dict[str, Any], headers: dict[str, str] = CANTINA) -> Any:
    presentation = card.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    path = urlsplit(request["response_uri"]).path
    return client.post(path, content=f"response={sealed}", headers=FORM | headers)


def test_a_party_on_its_own_host_under_its_own_certificate(
    issued: Issued,  # noqa: F811
    node: Node,
    pki: Pki,
    tmp_path: Path,
) -> None:
    """The request is signed with the party's own key, under the certificate in its slot, and names its own host:
    the wallet is told the hash of that certificate as who asks, gets the certificate without the root above it,
    and answers to the party's host. The verdict is read with the handle, and only with it."""
    client = deployed(node, pki, tmp_path)
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    made = start(client)
    assert set(made) == {"id", "link", "qr", "expires_at", "handle", "device"} and len(made["handle"]) == 43
    assert made["device"] == "cross"
    header, request, signed = fetched(client, made)
    party = client.app.state.applied.current()["cantina"]  # type: ignore[attr-defined]
    leaf = party.pilot.chain[0]
    assert [x509.load_der_x509_certificate(base64.b64decode(cert)) for cert in header["x5c"]] == [leaf]
    assert leaf.issuer == node.root.subject and leaf.subject != leaf.issuer
    hashed = "x509_hash:" + module.b64u(hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).digest())
    assert request["client_id"] == request["iss"] == hashed
    assert parse_qs(urlsplit(made["link"]).query)["client_id"] == [hashed]
    assert request["response_uri"] == f"https://cantina.{DOMAIN}/response/{made['id']}"
    assert request["client_metadata"]["client_name"] == "Cantina da Universidade (teste)"
    head, body, signature = signed.split(".")
    raw = b64d(signature)
    leaf_key = leaf.public_key()
    assert isinstance(leaf_key, ec.EllipticCurvePublicKey)
    leaf_key.verify(
        encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
        f"{head}.{body}".encode(),
        ec.ECDSA(hashes.SHA256()),
    )
    # The session lives on the party's host: nothing of it on the API's host, another party's, or a stranger's.
    path = f"/request/{made['id']}"
    for host in (API, {"host": f"biblioteca.{DOMAIN}"}, {"host": "cantina.elsewhere.example"}, {}):
        assert client.get(path, headers=host).status_code == 404
        wrong = answered(client, issued, request, host)
        assert (wrong.status_code, wrong.json()) == (400, {"error": "session_over"})
    assert answered(client, issued, request).status_code == 200
    url = f"/v1/parties/cantina/requests/{made['id']}"
    handle = {"Request-Handle": made["handle"]}
    other = start(client)
    for headers in (bearer(KEY), bearer(KEY) | {"Request-Handle": other["handle"]}, handle, bearer("wrong") | handle):
        assert client.get(url, headers=headers | API).status_code in (401, 404)
        assert client.delete(url, headers=headers | API).status_code in (401, 404)
    assert client.get(url, headers=bearer(KEY) | handle | CANTINA).status_code == 404, "the API is on its own host"
    verdict = client.get(url, headers=bearer(KEY) | handle | API).json()
    assert verdict == {
        "state": "accepted",
        "claims": {name: CARD[name] for name in CLAIMS},
        "issuer": "https://issuer.test",
        "issuer_id": "universidade",
    }
    stored = b"".join(f.read_bytes() for f in node.data.glob("requests.db*"))
    assert CARD["institution"].encode() not in stored and made["handle"].encode() not in stored
    row = client.app.state.sessions.store.get("verdict", made["id"])  # type: ignore[attr-defined]
    assert set(row) == {"party", "door", "till", "hash", "projection"}, (
        "sealed to the reader: the verifier cannot open it"
    )
    assert client.delete(url, headers=bearer(KEY) | handle | API).status_code == 204
    assert client.get(url, headers=bearer(KEY) | handle | API).status_code == 404
    # What only the demo serves is not here; health and readiness are.
    for method, path in (
        ("GET", "/"),
        ("POST", "/tx"),
        ("GET", f"/tx/{made['id']}"),
        ("GET", "/certs/verifier-ca.pem"),
    ):
        assert client.request(method, path, headers=API).status_code == 404
    assert client.get("/healthz", headers=CANTINA).json() == {"ok": True}
    assert client.get("/readyz", headers=API).json() == {"ready": True}
    told = client.app.state.readiness()  # type: ignore[attr-defined]
    assert told == {"ready": True, "undelivered": 0, "generation": 1, "stopped": False, "revocation_try_again": []}
    assert client.get("/readyz", headers=CANTINA).json() == {"ready": True}
    assert client.get("/readyz", headers={"host": f"biblioteca.{DOMAIN}"}).status_code == 404
    assert (node.data / "keys").is_dir() and not (node.data / "verifier.key").exists(), "no key is made by the process"


def test_the_process_takes_a_new_set_whole_or_keeps_the_one_it_has(
    issued: Issued,  # noqa: F811
    node: Node,
    pki: Pki,
    tmp_path: Path,
) -> None:
    """A command writes a new set and tells the process: the next request is under it. A set that does not hold
    (here: edited by hand) is not taken, the party goes on being served as before, and the operator is told. A
    party past its last day gets no new session."""
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    reload, look = client.app.state.reload, client.app.state.look  # type: ignore[attr-defined]
    node.write("cantina", name="Cantina Nova")
    node.run("apply")
    _, before, _ = fetched(client, start(client))
    assert before["client_metadata"]["client_name"] == "Cantina da Universidade (teste)", "not until it is told"
    assert reload() is True
    _, after, _ = fetched(client, start(client))
    assert after["client_metadata"]["client_name"] == "Cantina Nova"
    assert client.app.state.readiness()["generation"] == 2  # type: ignore[attr-defined]
    good = (node.data / "applied.json").read_text()
    edited = json.loads(good)
    edited["parties"]["cantina"]["file"]["name"] = "Cantina de Outro"
    (node.data / "applied.json").write_text(json.dumps(edited))
    assert reload() is False
    _, still, _ = fetched(client, start(client))
    assert still["client_metadata"]["client_name"] == "Cantina Nova"
    look()
    assert "start applied_set_not_taken -" in rules(hooks)
    (node.data / "applied.json").write_text(good)
    # The party's last day is behind us: the set is taken, and no session is started for it.
    document = node.write("cantina")
    node.write("cantina", rp=document["rp"] | {"until": "2020-01-01"})
    node.run("apply")
    assert reload() is True
    refused = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert (refused.status_code, refused.json()) == (503, {"detail": "not_ready"})
    assert client.get("/readyz", headers=CANTINA).status_code == 503
    assert client.get("/readyz", headers=API).status_code == 200, "the deployment itself is ready"
    assert client.get("/v1/parties/cantina", headers=bearer(KEY) | API).json()["ready"] == {"student-card": False}
    # The dates that can stop a party are told ahead of time.
    node.write("cantina", rp=document["rp"] | {"until": "2026-11-10"})
    node.run("apply")
    reload()
    look()
    assert {
        "start expires_in_30_days:deployment_party_until cantina",
        "start expires_in_14_days:deployment_party_until cantina",
    } <= set(rules(hooks))
    assert not any("slot_certificate" in rule for rule in rules(hooks)), "the certificate has a year left"
    assert not any(rule.startswith("start expires_in_3_days") for rule in rules(hooks)), "six days are left"


def test_a_pilot_deployment_starts_only_on_what_its_own_commands_wrote(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No applied set; a set of another environment; a node key kept inside the data directory; a setting of the
    demo's mode: the process says why and does not start. It makes no key and no set of its own."""
    monkeypatch.setattr(module.time, "time", __import__("time").time)
    empty = Node(tmp_path / "empty", pki)
    with pytest.raises(ConfigError, match="not there"):
        deployed(empty, pki, tmp_path)
    assert not (empty.data / "applied.json").exists() and not (empty.data / "keys").exists()
    empty.run("init")
    client = deployed(empty, pki, tmp_path)
    # The public answer is whether it is ready; the rest is the operator's, on the loopback port.
    assert client.get("/readyz", headers=API).json() == {"ready": True}
    told = client.app.state.readiness()  # type: ignore[attr-defined]
    assert told == {"ready": True, "undelivered": 0, "generation": 0, "stopped": False, "revocation_try_again": []}
    assert (
        client.post("/v1/parties/cantina/requests", json={"query": "q"}, headers=bearer(KEY) | API).status_code == 401
    )
    empty.environ["VERIFIER_ENV"] = "live"
    with pytest.raises(ConfigError, match="is of a test deployment"):
        deployed(empty, pki, tmp_path)
    inside = empty.data / "k0"
    inside.write_bytes(empty.k0.read_bytes())
    inside.chmod(0o600)
    with pytest.raises(ConfigError, match="inside the data directory"):
        module.create_app(
            module.Settings(
                "https://api.x.example", empty.data, [], VCT, {}, env="test", domain=DOMAIN, wrap_key_file=inside
            )
        )
    for wrong in (
        {"env": "staging", "domain": DOMAIN, "wrap_key_file": empty.k0},
        {"env": "test", "wrap_key_file": empty.k0},
        {"env": "test", "domain": DOMAIN},
        {"env": "test", "domain": DOMAIN, "wrap_key_file": empty.k0, "parties_path": tmp_path / "parties.json"},
        {"env": "test", "domain": DOMAIN, "wrap_key_file": empty.k0, "store_url": "postgresql://x"},
    ):
        with pytest.raises(ConfigError):
            module.Settings("https://api.x.example", empty.data, [], VCT, {}, **wrong)
    # The environment of a pilot process.
    for name, value in {
        "VERIFIER_URL": f"https://api.{DOMAIN}",
        "VERIFIER_DATA": str(empty.data),
        "VERIFIER_ENV": "test",
        "VERIFIER_DOMAIN": DOMAIN.upper() + ".",
        "VERIFIER_WRAP_KEY_FILE": str(empty.k0),
        "VERIFIER_DOMAIN_EXPIRES": "2027-05-01",
        "VERIFIER_ALERTS_FILE": str(channels_file(tmp_path)),
        "VERIFIER_PILOT_ROOT": str(tmp_path / "pilot-root.pem"),
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("VERIFIER_ISSUER_ANCHORS", "VERIFIER_PARTIES", "VERIFIER_STORE_URL", "VERIFIER_SECRET_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    made = module.Settings.from_env()
    assert (made.env, made.domain, made.wrap_key_file, made.domain_expires, made.counters_port) == (
        "test",
        DOMAIN,
        empty.k0,
        dt.date(2027, 5, 1),
        9100,
    )
    monkeypatch.setenv("VERIFIER_DOMAIN_EXPIRES", "next May")
    with pytest.raises(ConfigError, match="must be a date"):
        module.Settings.from_env()
    # Someone to tell, and the dates to warn of, are not optional where a party pays.
    monkeypatch.setenv("VERIFIER_DOMAIN_EXPIRES", "2027-05-01")
    for name in ("VERIFIER_ALERTS_FILE", "VERIFIER_PILOT_ROOT", "VERIFIER_DOMAIN_EXPIRES"):
        value = __import__("os").environ[name]
        monkeypatch.delenv(name)
        with pytest.raises(ConfigError, match=name):
            module.Settings.from_env()
        monkeypatch.setenv(name, value)


def test_one_partys_trouble_is_that_partys_alone(
    issued: Issued,  # noqa: F811
    node: Node,
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second party whose certificate has run out since it was applied: the deployment starts, that party is not
    ready and gets no session, and the first party is served as before. A set the process cannot even read is not
    taken, whatever is wrong with it. And the master secret is rotated under a running process."""
    node.write("biblioteca")
    request = node.run("cert", "request", "biblioteca")
    ends = dt.datetime.fromtimestamp(issued.issuer.time(), dt.UTC) - dt.timedelta(days=1)
    monkeypatch.setattr(module.time, "time", lambda: ends.timestamp() - 86400)  # applied while it was still good
    (tmp_path / "b.pem").write_text(node.sign_request(request, not_after=ends))
    node.run("cert", "load", "biblioteca", str(tmp_path / "b.pem"))
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    other = {"host": f"biblioteca.{DOMAIN}"}
    assert client.get("/readyz", headers=API).status_code == 200
    assert client.get("/readyz", headers=CANTINA).json() == {"ready": True}
    assert client.get("/readyz", headers=other).status_code == 503
    late = client.post("/v1/parties/biblioteca/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert (late.status_code, late.json()) == (503, {"detail": "not_ready"})
    made = start(client)
    _, request_object, _ = fetched(client, made)
    assert answered(client, issued, request_object).status_code == 200
    client.app.state.look()  # type: ignore[attr-defined]
    told = [rule for rule in rules(hooks) if "slot_certificate" in rule]
    assert set(told) == {f"start expires_in_{days}_days:deployment_slot_certificate biblioteca" for days in (30, 14, 3)}
    assert len(told) == 3
    # A set that cannot even be read (here: text no JSON writer makes) is not taken, and the operator is told.
    good = (node.data / "applied.json").read_text()
    (node.data / "applied.json").write_text(good.replace('"env"', '"\\ud800env"'))
    assert client.app.state.reload() is False  # type: ignore[attr-defined]
    client.app.state.look()  # type: ignore[attr-defined]
    assert "start applied_set_not_taken -" in rules(hooks)
    (node.data / "applied.json").write_text(good)
    # The master secret is rotated and the process told: sessions are sealed under the new one from then on.
    sessions = client.app.state.sessions  # type: ignore[attr-defined]
    assert sessions.generation == 1
    node.run("key", "rotate", "master")
    assert client.app.state.reload() is True and sessions.generation == 2  # type: ignore[attr-defined]
    handle = {"Request-Handle": made["handle"]}
    url = f"/v1/parties/cantina/requests/{made['id']}"
    assert client.get(url, headers=bearer(KEY) | handle | API).json()["state"] == "accepted", (
        "a verdict is its reader's"
    )
    again = start(client)
    assert client.get(f"/v1/parties/cantina/requests/{again['id']}", headers=bearer(KEY) | API).status_code == 404
    assert sessions.store.get("session", again["id"])["kid"] == 2
    # A pilot root file that does not read is told by a rule of its own, and the other dates are still watched.
    unreadable = tmp_path / "pilot-root.pem"
    unreadable.write_text("not a certificate")
    watched = deployed(node, pki, tmp_path, hooks, pilot_root=unreadable, domain_expires=dt.date(2026, 11, 20))
    hooks.got.clear()
    watched.app.state.look(issued.issuer.time() + module.LOOK_LEASE + 1)  # type: ignore[attr-defined]
    assert {"start pilot_root_unreadable -", "start expires_in_30_days:deployment_domain_registration -"} <= set(
        rules(hooks)
    )


def test_the_process_leaves_its_number_while_it_runs_and_takes_it_away(node: Node, pki: Pki, tmp_path: Path) -> None:
    """The commands tell the process by the number it wrote. It is there while the process serves, a set written
    while it was starting is read before the first request, and the number is gone when the process stops, so that
    no command signals whoever is given it next."""
    client = deployed(node, pki, tmp_path)
    assert not (node.data / "pid").exists()
    node.write("cantina", name="Cantina Nova")
    node.run("apply")  # written after the process read its set, before it began to serve
    with client:
        assert (node.data / "pid").read_text() == str(__import__("os").getpid())
        _, request, _ = fetched(client, start(client))
        assert request["client_metadata"]["client_name"] == "Cantina Nova"
    assert not (node.data / "pid").exists()


def test_a_party_whose_key_is_not_its_certificates_does_not_stop_the_others(
    node: Node, pki: Pki, tmp_path: Path
) -> None:
    """A certificate load was cut short and the node restarted: the key in one party's slot is not the one its
    applied certificate names. The process starts; that party is not ready and gets no session, the operator is
    told which party, and every other party is served. The same load, run again, and a reload, put it right."""
    node.write("biblioteca")
    node.slot("biblioteca", tmp_path)
    request = node.run("cert", "request", "cantina")
    (tmp_path / "renewed.pem").write_text(node.sign_request(request))
    custody = node.custody()
    custody.put("rp-cantina-access.prev", custody.get("rp-cantina-access"))
    custody.put("rp-cantina-access", custody.get("rp-cantina-access.next"))  # the keys moved; the set not written
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    other = {"host": f"biblioteca.{DOMAIN}"}
    assert client.get("/readyz", headers=API).status_code == 200
    assert client.get("/readyz", headers=other).json() == {"ready": True}
    assert client.get("/readyz", headers=CANTINA).status_code == 503
    served = client.post("/v1/parties/biblioteca/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert served.status_code == 201
    refused = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert (refused.status_code, refused.json()) == (503, {"detail": "not_ready"})
    client.app.state.look()  # type: ignore[attr-defined]
    assert [rule for rule in rules(hooks) if "slot_key" in rule] == ["start slot_key_unusable cantina"]
    node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
    assert client.app.state.reload() is True  # type: ignore[attr-defined]
    assert client.get("/readyz", headers=CANTINA).json() == {"ready": True}
    start(client)
    client.app.state.look(module.time.time() + module.LOOK_LEASE + 1)  # type: ignore[attr-defined]
    assert "stop slot_key_unusable cantina" in rules(hooks)


def test_the_operator_has_a_test_line_sent_to_every_channel(
    issued: Issued,  # noqa: F811
    node: Node,
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """alerts test leaves a mark and tells the process, which raises test_alert once: both channels get its start,
    and the mark is gone. With no process there is nothing to send, and the command says so (and the log says it
    was asked)."""
    import os
    import signal

    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    client.app.state.look()  # type: ignore[attr-defined]
    before_lines = len(hooks.got)
    told: list[int] = []
    before = signal.signal(signal.SIGHUP, lambda number, frame: told.append(number))
    try:
        (node.data / "pid").write_text(str(os.getpid()))
        assert "asked" in node.run("alerts", "test")
        assert told == [signal.SIGHUP] and (node.data / "alert-test").exists()
    finally:
        signal.signal(signal.SIGHUP, before)
    assert client.app.state.reload() is True  # type: ignore[attr-defined]
    assert not (node.data / "alert-test").exists()
    client.app.state.look()  # type: ignore[attr-defined]
    new = hooks.got[before_lines:]
    assert sorted(name for name, line in new if "test_alert" in line and "start" in line) == ["one", "two"]
    # It ends by itself a minute later, and both channels hear that too. A reload after that, with no mark, does
    # not start it again: it was asked for once.
    client.app.state.look(time.time() + 61)  # type: ignore[attr-defined]
    assert sorted(name for name, line in hooks.got if "test_alert" in line and "stop" in line) == ["one", "two"]
    assert client.app.state.reload() is True  # type: ignore[attr-defined]
    client.app.state.look(time.time() + 62)  # type: ignore[attr-defined]
    assert len([line for _, line in hooks.got if "test_alert" in line and "start" in line]) == 2
    # A mark that cannot be taken away raises nothing: it would be read as asked again at every reload.
    (node.data / "alert-test").mkdir()
    assert client.app.state.reload() is True  # type: ignore[attr-defined]
    client.app.state.look(time.time() + 63)  # type: ignore[attr-defined]
    assert len([line for _, line in hooks.got if "test_alert" in line and "start" in line]) == 2
    (node.data / "alert-test").rmdir()
    assert "alerts test:" in (node.data / "operator.log").read_text().splitlines()[-1]
    (node.data / "pid").write_text("not a number")
    node.run("alerts", "test", code=2)
    assert "no process is running" in capsys.readouterr().err
    assert not (node.data / "alert-test").exists()
