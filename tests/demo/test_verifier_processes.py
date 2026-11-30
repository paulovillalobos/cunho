"""The verifier as separate processes: real uvicorn servers that share one store. A request started on one process is
fetched, answered and read on others, and survives every process being killed and a new one started. With SQLite
the processes share a host; with Postgres each has a data directory of its own, as hosts would."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization

from cunho.service import Issuer
from cunho_demo.offers import STUDENT_CARD
from eudi_probe import jwe
from tests.demo.test_verifier import CARD, Issued, b64d
from tests.demo.test_verifier_parties import CLAIMS, KEY, bearer, party, write_parties
from tests.engine.helpers import ISSUER, Clock, Pki, Wallet
from tests.engine.test_course_certificate import COURSE, SD_JWT
from tests.engine.test_mdoc import mdoc_settings

ROOT = Path(__file__).resolve().parents[2]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Verifier:
    """One verifier process: python -m uvicorn, as the deployment runs it."""

    def __init__(self, env: dict[str, str], log: Path) -> None:
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        command = [sys.executable, "-m", "uvicorn", "--factory", "cunho_verifier.app:create_app"]
        command += ["--host", "127.0.0.1", "--port", str(self.port), "--no-access-log"]
        self.log = log.open("ab")
        self.process = subprocess.Popen(
            command,
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src"), **env},
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        for _ in range(200):
            if self.process.poll() is not None:
                break
            try:
                if httpx.get(self.base + "/", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise AssertionError(f"the verifier did not start: {log.read_text()[-2000:]}")

    def kill(self) -> None:
        """As a crash or a pulled plug would: no shutdown, nothing written on the way out."""
        self.process.send_signal(signal.SIGKILL)
        self.process.wait(10)
        self.log.close()


@pytest.fixture
def card(
    make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki, clock: Clock
) -> Iterator[Issued]:
    """A student card, from an issuer on the real clock and served over HTTP, so the verifier processes read its
    status list as they would a real issuer's."""
    clock.now = time.time()
    issuer = make_issuer(**mdoc_settings(pki, metadata_dir=COURSE, published_configurations=(SD_JWT, STUDENT_CARD)))
    issued = Issued(issuer, wallet_for(issuer))
    server = uvicorn.Server(
        uvicorn.Config(issued.wallet.client.app, host="127.0.0.1", port=free_port(), log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    issued.status_at = f"http://127.0.0.1:{server.config.port}"  # type: ignore[attr-defined]
    yield issued
    server.should_exit = True
    thread.join(5)


def environment(card: Issued, pki: Pki, tmp_path: Path, data: str, **more: str) -> dict[str, str]:
    roots = tmp_path / "roots.pem"
    roots.write_bytes(pki.issuer_ca.public_bytes(serialization.Encoding.PEM))
    return {
        "VERIFIER_URL": "https://verifier.test",
        "VERIFIER_DATA": str(tmp_path / data),
        "VERIFIER_ISSUER_ANCHORS": str(roots),
        "VERIFIER_STATUS_ROUTES": json.dumps({ISSUER: card.status_at}),  # type: ignore[attr-defined]
        "VERIFIER_PARTIES": str(write_parties(tmp_path / "conf", pki, party("cantina", KEY))),
        "VERIFIER_DEMO_TILL": "true",  # the demo till beside the party: two doors into one store
        **more,
    }


def start(at: Verifier) -> dict[str, Any]:
    made = httpx.post(at.base + "/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY))
    assert made.status_code == 201, made.text
    return dict(made.json())


def fetch(at: Verifier, made: dict[str, Any]) -> dict[str, Any]:
    """The wallet fetching the signed request behind the QR code."""
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    fetched = httpx.get(at.base + urlsplit(request_uri).path)
    assert fetched.status_code == 200, fetched.text
    return dict(json.loads(b64d(fetched.text.split(".")[1])))


def respond(at: Verifier, card: Issued, request: dict[str, Any]) -> None:
    presentation = card.present(request["nonce"], client_id=request["client_id"], wanted=CLAIMS)
    enc = request["client_metadata"]["jwks"]["keys"][0]
    sealed = jwe.encrypt(
        json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode(),
        enc,
        "A128GCM",
        kid=enc["kid"],
    )
    posted = httpx.post(
        at.base + urlsplit(request["response_uri"]).path,
        content=f"response={sealed}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=30,
    )
    assert posted.status_code == 200, posted.text


def verdict(at: Verifier, made: dict[str, Any]) -> dict[str, Any]:
    read = httpx.get(at.base + f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY))
    assert read.status_code == 200, read.text
    return dict(read.json())


def across(card: Issued, one: Verifier, other: Verifier) -> None:
    """A request begun on one process, fetched and read on the other, answered on the first."""
    made = start(one)
    request = fetch(other, made)
    assert verdict(other, made)["state"] == "fetched"
    respond(one, card, request)
    got = verdict(other, made)
    assert got["state"] == "accepted" and got["claims"] == {name: CARD[name] for name in CLAIMS}
    # The verdict is in the store both share: read on either, and gone from both once the party has it.
    assert verdict(one, made) == got
    url = f"/v1/parties/cantina/requests/{made['id']}"
    assert httpx.delete(one.base + url, headers=bearer(KEY)).status_code == 204
    assert httpx.get(other.base + url, headers=bearer(KEY)).status_code == 404


def test_two_processes_share_requests_and_a_restart_loses_none(card: Issued, pki: Pki, tmp_path: Path) -> None:
    env = environment(card, pki, tmp_path, "data")
    one, other = Verifier(env, tmp_path / "one.log"), Verifier(env, tmp_path / "other.log")
    try:
        across(card, one, other)
        across(card, other, one)
        # The till's own requests too: begun on one, read on the other.
        made = httpx.post(one.base + "/tx").json()
        assert httpx.get(other.base + f"/tx/{made['id']}").json()["state"] == "waiting"
        # Every process signs under the same key and CA, made once by whichever started first.
        assert (
            httpx.get(one.base + "/certs/verifier-ca.pem").text == httpx.get(other.base + "/certs/verifier-ca.pem").text
        )
        # Requests open when every process is killed are there for a new one.
        waiting, fetched = start(one), start(other)
        request = fetch(one, fetched)
    finally:
        one.kill()
        other.kill()
    again = Verifier(env, tmp_path / "again.log")
    try:
        respond(again, card, fetch(again, waiting))
        assert verdict(again, waiting)["state"] == "accepted"
        respond(again, card, request)
        assert verdict(again, fetched)["state"] == "accepted"
        used = httpx.get(again.base + "/v1/parties/cantina/usage", headers=bearer(KEY)).json()
        assert sum(month["accepted"] for month in used["months"].values()) == 4
    finally:
        again.kill()


def test_a_crash_between_the_fetch_and_the_answer_loses_nothing(card: Issued, pki: Pki, tmp_path: Path) -> None:
    """A process killed after a wallet fetched the request leaves nothing half-written (there is no step that claims
    a session): it is still open on the process that starts next, and the holder's answer gets its verdict there."""
    env = environment(card, pki, tmp_path, "data")
    one = Verifier(env, tmp_path / "one.log")
    made = start(one)
    request = fetch(one, made)
    one.kill()
    again = Verifier(env, tmp_path / "again.log")
    try:
        assert verdict(again, made)["state"] == "fetched"
        assert request["state"] != made["id"]  # the state is the wallet's own, never the id in the code
        respond(again, card, request)
        assert verdict(again, made)["state"] == "accepted"
    finally:
        again.kill()


def test_processes_on_separate_hosts_share_requests_through_postgres(
    card: Issued, pki: Pki, tmp_path: Path, pg_url: str
) -> None:
    """Each process has a data directory of its own, as on hosts of their own, and the one secret key file."""
    secret = tmp_path / "secret.key"
    secret.write_bytes(os.urandom(32))
    secret.chmod(0o600)
    shared = {"VERIFIER_STORE_URL": pg_url, "VERIFIER_SECRET_KEY_FILE": str(secret)}
    one = Verifier(environment(card, pki, tmp_path, "host-a", **shared), tmp_path / "a.log")
    other = Verifier(environment(card, pki, tmp_path, "host-b", **shared), tmp_path / "b.log")
    try:
        across(card, one, other)
        waiting = start(one)
    finally:
        one.kill()
        other.kill()
    again = Verifier(environment(card, pki, tmp_path, "host-c", **shared), tmp_path / "c.log")
    try:
        respond(again, card, fetch(again, waiting))
        assert verdict(again, waiting)["state"] == "accepted"
    finally:
        again.kill()


def test_postgres_without_a_shared_secret_does_not_start(card: Issued, pki: Pki, tmp_path: Path, pg_url: str) -> None:
    env = environment(card, pki, tmp_path, "data", VERIFIER_STORE_URL=pg_url)
    with pytest.raises(AssertionError, match="VERIFIER_SECRET_KEY_FILE"):
        Verifier(env, tmp_path / "log")
