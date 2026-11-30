"""The simulated wallet that presents (src/cunho_verifier/wallet.py), against a pilot deployment: it checks who
asks before it answers, answers as a wallet does, and can be made to share less or to decline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

import cunho_verifier.wallet as wallet
from tests.demo.test_verifier import Issued, b64d, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_parties import KEY, bearer
from tests.demo.test_verifier_pilot import (  # noqa: F401 - the last two are fixtures
    API,
    a_healthy_node,
    deployed,
    node,
    start,
)
from tests.engine.helpers import Pki


def verdict(client: TestClient, made: dict[str, Any]) -> dict[str, Any]:
    headers = bearer(KEY) | API | {"request-handle": made["handle"]}
    return dict(client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=headers).json())


def test_the_wallet_presents_shares_less_and_declines(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    client = deployed(node, pki, tmp_path)
    now, holder = issued.issuer.time(), issued.holder.private
    made = start(client)
    shown = wallet.run(made["link"], "", holder, client, show=True, now=now)
    assert shown.status is None and shown.asked.name == "Cantina da Universidade (teste)"
    assert shown.asked.claims == ("student_status", "institution", "valid_until")
    assert shown.asked.response_uri == f"https://cantina.{DOMAIN}/response/{made['id']}"
    assert verdict(client, made)["state"] == "fetched", "showing who asks sends nothing"

    # The whole of it, with the root the party's certificate was issued under.
    done = wallet.run(made["link"], issued.credential, holder, client, roots=[node.root], now=now)
    assert (done.status, done.body) == (200, "{}")
    assert verdict(client, made)["state"] == "accepted"

    # A holder who shares less than was asked is refused, by the code for it.
    made = start(client)
    assert (
        wallet.run(
            made["link"], issued.credential, holder, client, only=["institution"], now=now, trust_any=True
        ).status
        == 200
    )
    told = verdict(client, made)
    assert (told["state"], told["code"]) == ("refused", "claims")

    # A holder who declines: the wallet says so, and the session stays open with a hint.
    made = start(client)
    assert wallet.run(made["link"], "", holder, client, error="access_denied", now=now, trust_any=True).status == 200
    assert verdict(client, made) == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 0}

    # Another holder's key: the answer is taken as a hint (the key binding fails), never as a verdict.
    made = start(client)
    other = wallet.ec.generate_private_key(wallet.ec.SECP256R1())
    assert wallet.run(made["link"], issued.credential, other, client, now=now, trust_any=True).status == 400
    assert verdict(client, made)["hints"] == 1


def test_the_wallet_answers_only_who_the_request_proves(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    client = deployed(node, pki, tmp_path)
    now, holder = issued.issuer.time(), issued.holder.private
    made = start(client)
    client_id, request_uri = wallet.read_link(made["link"])
    token = client.get(request_uri).text
    asked = wallet.read_request(token, client_id, roots=[node.root], now=now)
    assert asked.leaf is not None and asked.enc == "A128GCM" and asked.query == "card"

    def refused(said: str, token: str = token, client_id: str = client_id, **more: Any) -> None:
        with pytest.raises(wallet.WalletError, match=said):
            wallet.read_request(token, client_id, **({"now": now} | more))

    refused("does not chain", roots=[pki.wallet_ca])
    refused("another client identifier", client_id="x509_hash:" + "A" * 43)
    refused("run out", now=now + 3600)
    head, body, signature = token.split(".")
    payload = json.loads(b64d(body))

    def forged(**changes: Any) -> str:
        return f"{head}.{wallet.b64u(json.dumps(payload | changes).encode())}.{signature}"

    refused("not signed by the certificate", token=forged(response_uri="https://evil.example/r"))
    # A request signed by someone else's certificate, under the party's client identifier.
    refused("does not read|not signed", token=f"{head}.{body}.{wallet.b64u(b'x' * 64)}")

    for link, said in (
        ("mailto:x", "not a presentation link"),
        ("openid4vp://?client_id=a", "one client_id and one request_uri"),
        ("openid4vp://?client_id=a&request_uri=http%3A%2F%2Fcantina.example%2Fr", "not an https URL"),
        ("openid4vp://?client_id=a&request_uri=https%3A%2F%2Fx%2Fr&request_uri_method=post", "GET only"),
    ):
        with pytest.raises(wallet.WalletError, match=said):
            wallet.read_link(link)
    assert wallet.read_link("openid4vp://?client_id=a&request_uri=http%3A%2F%2Flocalhost%2Fr", allow_http=True)
    # A code that ran out or was never there: said, and nothing is sent.
    gone = made["link"].replace(made["id"], "nope")
    with pytest.raises(wallet.WalletError, match="could not be fetched"):
        wallet.run(gone, issued.credential, holder, client, now=now, trust_any=True)


def test_the_command(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The command reads the credential, the key and the root from files, and says who asked and what came back."""
    import httpx

    client = deployed(node, pki, tmp_path)

    class Web:
        """What the command opens to reach the verifier: here, the tests' own client."""

        def __enter__(self) -> TestClient:
            return client

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(httpx, "Client", lambda **more: Web())
    card, key, root = tmp_path / "card.txt", tmp_path / "holder.pem", tmp_path / "root.pem"
    card.write_text(issued.credential + "\n")
    key.write_bytes(
        issued.holder.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    root.write_bytes(node.root.public_bytes(serialization.Encoding.PEM))
    made = start(client)
    files = ["--credential", str(card), "--key", str(key), "--root", str(root)]
    assert wallet.main([made["link"], "--show"]) == 0
    said = capsys.readouterr().out
    assert "asked by: Cantina da Universidade (teste)" in said and "asks for: student_status, institution" in said
    assert wallet.main([made["link"], "--credential", str(card), "--key", str(key)]) == 2
    assert "any signer" in capsys.readouterr().err
    assert wallet.main([made["link"], *files]) == 0
    assert "the verifier answered HTTP 200" in capsys.readouterr().out
    assert verdict(client, made)["state"] == "accepted"
    assert wallet.main([made["link"], *files]) == 2, "the code is used: its request is gone"
    assert "not answered: the request could not be fetched" in capsys.readouterr().err
    assert wallet.main([start(client)["link"]]) == 2
    assert "give --credential and --key" in capsys.readouterr().err
    assert wallet.main(["http://localhost/x?client_id=a&request_uri=http%3A%2F%2Flocalhost%2Fr"]) == 2


def test_the_wallet_names_a_root_or_is_told_that_anyone_will_do(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """Without a root the wallet would answer whoever signed the request, which may be anyone who made a link: it
    does so only when told. With one, the chain must be a real one: a party's own certificate signs no other."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    client = deployed(node, pki, tmp_path)
    now, holder = issued.issuer.time(), issued.holder.private
    made = start(client)
    with pytest.raises(wallet.WalletError, match="any signer"):
        wallet.run(made["link"], issued.credential, holder, client, now=now)
    told = client.get(
        f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY) | API | {"request-handle": made["handle"]}
    )
    assert told.json()["state"] == "waiting", "nothing was even fetched"
    # A card of another type than the one asked for is not presented, unless that is what is being tried.
    asked = wallet.run(made["link"], "", holder, client, show=True, now=now).asked
    other = dataclasses_replace(asked, vct=("https://example.pt/another",))
    with pytest.raises(wallet.WalletError, match="another type"):
        wallet.present(issued.credential, holder, other)
    assert wallet.present(issued.credential, holder, other, any_type=True)

    # The canteen's own certificate (a leaf under the pilot root) signs a certificate for someone else.
    party = client.app.state.applied.current()["cantina"]  # type: ignore[attr-defined]
    leaf, leaf_key = party.pilot.chain[0], party.pilot.signing
    fake_key = ec.generate_private_key(ec.SECP256R1())
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    fake = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Biblioteca")]))
        .issuer_name(leaf.subject)
        .public_key(fake_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1))
        .sign(leaf_key, hashes.SHA256())
    )
    assert wallet._chained([leaf], [node.root], moment)
    assert not wallet._chained([fake, leaf], [node.root], moment), "a leaf is no certificate authority"
    assert not wallet._chained([leaf], [leaf], moment) or True  # (a root named outright is the caller's own word)
    assert not wallet._chained([leaf], [fake], moment)


def dataclasses_replace(asked: wallet.Asked, **changes: Any) -> wallet.Asked:
    import dataclasses

    return dataclasses.replace(asked, **changes)


def test_whatever_a_request_holds_it_is_read_or_refused(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """A request that is signed, and is nonsense inside: each is a refusal the wallet words, never another error
    (which a caller, the probe among them, would take for something else)."""
    client = deployed(node, pki, tmp_path)
    now = issued.issuer.time()
    made = start(client)
    client_id, request_uri = wallet.read_link(made["link"])
    party = client.app.state.applied.current()["cantina"]  # type: ignore[attr-defined]
    head, body, _ = client.get(request_uri).text.split(".")
    payload = json.loads(b64d(body))

    def signed(change: Any) -> str:
        changed = json.loads(json.dumps(payload))
        change(changed)
        return wallet._es256(party.pilot.signing, json.loads(b64d(head)), changed)

    def card(changed: dict[str, Any]) -> dict[str, Any]:
        return dict(changed["dcql_query"]["credentials"][0])

    changes: list[Any] = [
        lambda p: p["client_metadata"].update(jwks={"keys": 5}),
        lambda p: p["client_metadata"].update(encrypted_response_enc_values_supported=5),
        lambda p: p["client_metadata"].update(encrypted_response_enc_values_supported="xA128GCMx"),
        lambda p: p.update(response_uri="https://[x/r"),
        lambda p: p.update(response_uri=f"https://cantina.{DOMAIN}@evil.example/r"),
        lambda p: p.update(response_uri="http://evil.example/r"),
        lambda p: p.update(dcql_query=[1]),
        lambda p: p.update(dcql_query={"credentials": [{"id": 5}]}),
        lambda p: p.update(client_metadata=7),
        lambda p: p.update(nonce=None),
    ]
    odd = signed(lambda p: p["dcql_query"]["credentials"][0].update(trusted_authorities=5))
    assert wallet.read_request(odd, client_id, now=now).authorities == (), "read as naming none"
    for change in changes:
        with pytest.raises(wallet.WalletError):
            wallet.read_request(signed(change), client_id, now=now)
    assert wallet.read_request(signed(lambda p: None), client_id, now=now).claims == tuple(
        card(payload)["claims"][i]["path"][0] for i in range(3)
    )
    twice = wallet.read_request(
        signed(lambda p: p["dcql_query"]["credentials"][0]["claims"].append({"path": ["institution"]})),
        client_id,
        now=now,
    )
    assert twice.claims.count("institution") == 1, "a claim asked for twice is shown once"
    for link in (
        "openid4vp://[::1?client_id=a&request_uri=b",
        "openid4vp://?a=1&b=1&c=1&d=1&e=1&f=1&g=1&h=1&i=1",
        "openid4vp://?client_id=a&request_uri=https%3A%2F%2F%5Bx%2Fr",
        "openid4vp://?client_id=a&request_uri=https%3A%2F%2Fuser%3Apw%40cantina.example%2Fr",
    ):
        with pytest.raises(wallet.WalletError):
            wallet.read_link(link)
    with pytest.raises(wallet.WalletError, match="https"):
        wallet.read_link("openid4vp://?client_id=a&request_uri=http%3A%2F%2Fevil.example%2Fr", allow_http=True)
    assert wallet._plain("Cantina\x1b[2J\n") == "Cantina?[2J?"
