"""The final attack on the running service: its scripts as tests.

H1: bodies never finished, from a customer key, from a till's cookie, and from an outsider across six sessions, no
longer hold the node: each is counted before its body is read and refused at once past its bound, every body is
read under a deadline, and the node keeps answering other parties, the probe's host and the loopback /ready, with
the number of descriptors the server holds bounded (measured). M1: the owner's emergency stop is never refused. M2:
the probe's cookie alone stops nothing, and is told nothing of other parties. L1: one party's slow endpoint never
delays another's lines. L2: no trailing-slash redirect. L3: a till's verdict is never read through the API."""

from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

import cunho_verifier.app as module
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_guard import DPO, Heard, later, serving
from tests.demo.test_verifier_parties import KEY, bearer, digest
from tests.demo.test_verifier_pilot import API, a_healthy_node, node, start  # noqa: F401 - fixtures
from tests.demo.test_verifier_till import code_for, enrolled
from tests.demo.test_verifier_watch import TWO, channels_file
from tests.engine.helpers import Clock, Pki

OTHER = "key-of-the-library"


def free_port() -> int:
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        return int(held.getsockname()[1])


def descriptors() -> int:
    return len(os.listdir("/dev/fd"))


class Running:
    """The pilot process under a real server (uvicorn, as deployed), on a port of its own, and its loopback
    listener on another."""

    def __init__(self, app: Any) -> None:
        self.port = free_port()
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="critical", lifespan="on")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        began = time.monotonic()
        while not self.server.started and time.monotonic() - began < 20:
            time.sleep(0.05)
        assert self.server.started

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(10)

    def get(self, host: str, path: str, **more: Any) -> httpx.Response:
        return httpx.get(f"http://127.0.0.1:{self.port}{path}", headers={"host": host} | more, timeout=10)

    def post(self, host: str, path: str, body: Any, **more: Any) -> httpx.Response:
        return httpx.post(f"http://127.0.0.1:{self.port}{path}", json=body, headers={"host": host} | more, timeout=10)

    def hold(self, host: str, path: str, count: int, **headers: str) -> list[socket.socket]:
        """`count` requests whose body is announced (4000 bytes) and never sent past its first byte."""
        made = []
        for _ in range(count):
            held = socket.create_connection(("127.0.0.1", self.port))
            lines = [f"POST {path} HTTP/1.1", f"Host: {host}", "Content-Type: application/json",
                     "Content-Length: 4000", *(f"{name}: {value}" for name, value in headers.items())]  # fmt: skip
            held.sendall(("\r\n".join(lines) + "\r\n\r\n{").encode())
            made.append(held)
        return made


def answered(held: list[socket.socket], wait: float = 0.5) -> tuple[int, list[bytes]]:
    """How many of the held requests the server still keeps open, and the first line of each answer given."""
    time.sleep(wait)
    still, lines = 0, []
    for each in held:
        each.setblocking(False)
        try:
            data = each.recv(4096)
            lines.append(data.split(b"\r\n", 1)[0])
        except BlockingIOError:
            still += 1
    return still, lines


def close(held: list[socket.socket]) -> None:
    for each in held:
        each.close()


@pytest.fixture
def running(issued: Issued, node: Node, pki: Pki, tmp_path: Path) -> Any:  # noqa: F811
    """cantina (KEY) and biblioteca (OTHER), under a real server, with a body deadline of one second."""
    node.write("biblioteca", key_sha256=[digest(OTHER)])
    node.slot("biblioteca", tmp_path)
    loopback = free_port()
    client = serving(node, pki, tmp_path, Heard(), body_seconds=1.0, counters_port=loopback)
    made = Running(client.app)
    made.loopback = loopback  # type: ignore[attr-defined]
    made.client = client  # type: ignore[attr-defined]
    yield made
    made.stop()


def still_answering(running: Running) -> None:
    """Another party's API, a party host's readiness and the loopback /ready all answer at once."""
    other = running.post(f"api.{DOMAIN}", "/v1/parties/biblioteca/requests", {"query": "student-card"},
                         authorization=f"Bearer {OTHER}")  # fmt: skip
    assert other.status_code == 201, other.text
    assert running.get(f"cantina.{DOMAIN}", "/readyz").status_code in (200, 503)
    ready = httpx.get(f"http://127.0.0.1:{running.loopback}/ready", timeout=5)  # type: ignore[attr-defined]
    assert ready.status_code in (200, 503) and "undelivered" in ready.text


def test_bodies_never_finished_from_a_customer_key_hold_no_more_than_its_bound(running: Running) -> None:
    """d1: 300 suspensions with cantina's key whose body never comes. The server keeps IN_FLIGHT_KEY of them, and
    refuses the rest at once (429) without reading them; another party, the party hosts and the loopback /ready
    answer meanwhile; after the deadline the held ones end (408) and their descriptors go."""
    before = descriptors()
    held = running.hold(f"api.{DOMAIN}", "/v1/parties/cantina/suspend", 300, Authorization=f"Bearer {KEY}")
    still, lines = answered(held)
    server_side = descriptors() - before - len(held)
    print(f"\nd1: 300 held with a key: the server keeps {still}, its descriptors +{server_side}")
    assert still <= module.IN_FLIGHT_KEY, still
    assert lines and all(b" 429 " in line for line in lines), set(lines)
    assert server_side <= module.IN_FLIGHT_KEY + 8, server_side  # (the measure: the server holds its bound only)
    still_answering(running)
    still, lines = answered(held, 1.5)
    assert still == 0 and any(b" 408 " in line for line in lines), set(lines)
    close(held)
    time.sleep(0.3)
    assert descriptors() - before <= 8


def test_bodies_never_finished_from_a_till_s_cookie_hold_no_more_than_its_bound(
    running: Running,
    node: Node,  # noqa: F811
) -> None:
    """The stolen till cookie: 200 code requests never finished; IN_FLIGHT_TILL held, the rest refused at once."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    cookie = till["cookie"]
    before = descriptors()
    held = running.hold(f"cantina.{DOMAIN}", "/till/sessions", 200, Cookie=cookie, Origin=till["origin"])
    still, _ = answered(held)
    assert still <= module.IN_FLIGHT_TILL, still
    print(f"\ntill: 200 held: the server keeps {still}, its descriptors +{descriptors() - before - len(held)}")
    assert descriptors() - before - len(held) <= module.IN_FLIGHT_TILL + 8
    still_answering(running)
    close(held)


def test_bodies_never_finished_from_an_outsider_across_six_sessions_hold_no_more_than_its_range(
    running: Running,
    node: Node,  # noqa: F811
) -> None:
    """d2: an outsider who reads six codes from till screens posts answers that never finish, 60 to each: at most
    IN_FLIGHT_SESSION per session and IN_FLIGHT_RANGE from its range are held; the rest refused at once."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    ids = [code_for(running.client, till)["id"] for _ in range(6)]  # type: ignore[attr-defined]
    before = descriptors()
    held: list[socket.socket] = []
    for session in ids:
        held += running.hold(f"cantina.{DOMAIN}", f"/response/{session}", 60)
    still, _ = answered(held)
    assert still <= min(module.IN_FLIGHT_RANGE, 6 * module.IN_FLIGHT_SESSION), still
    print(
        f"\nd2: 360 held over six sessions: the server keeps {still}, descriptors +{descriptors() - before - len(held)}"
    )
    assert descriptors() - before - len(held) <= module.IN_FLIGHT_RANGE + 8
    still_answering(running)
    close(held)


def test_the_whole_listener_has_a_bound_and_the_probe_host_a_bound_of_its_own() -> None:
    """The whole public listener is bounded (IN_FLIGHT_MOST, 503 past it) apart from the probe's host, which has a
    bound of its own for the probe's verified till, and a small one for every other call there; /readyz is never
    counted."""

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        return None

    probe_s = "P" * 43  # (a till's token of the one form; the probe's own call also carries its statement)

    def stated(header: str, host: str, path: str) -> tuple[str, str] | None:
        return (header, "-") if header.startswith("n") else None  # (the probe's statement, as Bounded is told it)

    gate = module.Bounded(inner, most=2, probe_host=f"probe.{DOMAIN}", domain=DOMAIN, api_host=f"api.{DOMAIN}",
                          verify=lambda kind, area, value: value == probe_s, stated=stated)  # fmt: skip

    def scope(
        host: str, client: str, path: str = "/till/sessions", cookie: str = "", stated: str = ""
    ) -> dict[str, Any]:
        headers = [(b"host", host.encode())] + ([(b"cookie", cookie.encode())] if cookie else [])
        headers += [(b"probe-statement", stated.encode())] if stated else []
        return {"type": "http", "method": "POST", "path": path, "headers": headers, "client": (client, 1)}

    keys = gate.counted(scope(f"api.{DOMAIN}", "192.0.2.1"))
    assert keys is not None and ("all", 2) in keys
    keys = gate.counted(scope(f"probe.{DOMAIN}", "192.0.2.1", cookie=f"{module.TILL_COOKIE}={probe_s}", stated="n1"))
    assert keys is not None and ("probe", module.IN_FLIGHT_PROBE) in keys and all(key != "all" for key, _ in keys)
    keys = gate.counted(scope(f"probe.{DOMAIN}", "192.0.2.1", cookie=f"{module.TILL_COOKIE}={probe_s}"))
    assert keys is not None and ("probe-others", module.IN_FLIGHT_PROBE_OTHERS) in keys, "the cookie alone"
    keys = gate.counted(scope(f"probe.{DOMAIN}", "192.0.2.1"))
    assert keys is not None and ("probe-others", module.IN_FLIGHT_PROBE_OTHERS) in keys
    assert gate.counted(scope(f"api.{DOMAIN}", "192.0.2.1", path="/readyz") | {"method": "GET"}) == []


def test_a_stolen_key_cannot_take_the_owner_s_emergency_stop(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """M1 (f1): the thief makes twelve suspend and resume cycles and leaves the party resumed. Its next resume is
    refused, the owner can still suspend and block (never refused), and `party switch-reset` clears the counts with
    the state, so the giving back works again for the owner after it."""
    client = serving(node, pki, tmp_path, Heard())
    till_id, _ = enrolled(node, client)
    base, key = "/v1/parties/cantina", bearer(KEY) | API
    for _ in range(module.PARTY_SWITCHES_HOUR):
        assert client.post(f"{base}/suspend", headers=key).status_code == 200
        assert client.post(f"{base}/resume", headers=key).status_code == 200
    assert client.post(f"{base}/suspend", headers=key).json()["suspended"] is True, "the owner's stop"
    assert client.post(f"{base}/tills/{till_id}/block", headers=key).json()["blocked_tills"] == [till_id]
    assert client.post(f"{base}/resume", headers=key).status_code == 429, "the thief cannot give it back"
    node.run("party", "switch-reset", "cantina")
    assert client.post(f"{base}/suspend", headers=key).json()["suspended"] is True
    assert client.post(f"{base}/resume", headers=key).json()["suspended"] is False, "counts cleared"


def test_the_probe_s_cookie_alone_stops_nothing_and_is_told_nothing_of_other_parties(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M2 (g1): with the probe's cookie alone, during an absence: a wrong yes stops nothing (the node did not see
    it), made-up second-host alerts reach the customers marked as the second host's word and stop nothing, and the
    answer names a self-suspended party only when the probe measures it."""
    from tests.demo.test_verifier_probe import Probed

    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    channels_file(tmp_path, [*TWO, DPO])
    assert world.app.state.reload()
    guard = world.app.state.guard
    guard.confirm(everything=True)
    node.run("absence", "on", (time.strftime("%Y-%m-%d", time.gmtime(now[0] + 86400))))
    assert world.client.post("/v1/parties/cantina/suspend", headers=bearer(KEY) | API).status_code == 200
    import cunho_verifier.probe as probe

    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
    url = f"{world.config.host}/till/probe"
    answer = world.web.post(url, json={"wrong_yes": True}, headers=own).json()
    assert "stopped" not in answer and answer["suspended_parties"] == [], "the cookie alone is told nothing"
    made_up = [["node_unreachable", int(now[0])], ["backup_missing", int(now[0])]]
    answer = world.web.post(url, json={"wrong_yes": True, "second_host_alerts": made_up}, headers=own).json()
    assert "undelivered" not in answer and guard.stopped() is None, "the cookie alone stops nothing"
    assert [result for _, _, result in answer["second_host_alerts"]] == ["unsigned", "unsigned"]
    asked = world.web.post(url, json={"measuring": ["cantina"]}, headers=own).json()
    assert asked["suspended_parties"] == [], "the cookie alone is told nothing (N7 of the second attack)"
    assert world.stated({"measuring": ["cantina"]}).json()["suspended_parties"] == ["cantina"], "signed: told"
    store = world.app.state.sessions.store
    lines = [row["line"] for key, row in store.items("notice") if key.startswith("cantina|")]
    assert not any(" signal node_unreachable " in line for line in lines), "a made-up alert reaches nobody"
    assert not any(" signal probe_refuse_failed " in line for line in lines)


def test_one_party_s_slow_endpoint_does_not_delay_another_party_s_lines(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 (f2): biblioteca's endpoint answers just inside its budget (here 0.5 s a line, really waited); six lines
    for every party: cantina's sixth arrives about as soon as with no slow endpoint at all, not after 6 x 0.5 s."""
    node.write("biblioteca", key_sha256=[digest(OTHER)])
    node.slot("biblioteca", tmp_path)
    arrived: dict[str, list[float]] = {"cantina": [], "biblioteca": []}

    class Slow(Heard):
        def send(self, channel: Any, body: bytes) -> bool:
            if channel.party == "biblioteca":
                time.sleep(0.5)
            if channel.party in arrived:
                arrived[channel.party].append(time.monotonic())
            return super().send(channel, body)

    slow = {"url": "https://dpo.biblioteca.example/hook", "party": "biblioteca"}
    client = serving(node, pki, tmp_path, Slow(), alerts_file=channels_file(tmp_path, [*TWO, DPO, slow]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    for _ in range(6):
        node.run("present")
    began = time.monotonic()
    later(client, clock, 1)
    assert len(arrived["cantina"]) >= 6 and arrived["cantina"][-1] - began < 1.0, arrived["cantina"][-1] - began
    assert arrived["biblioteca"][-1] - began >= 2.5  # (the slow one is slow: its own lines only)


def test_a_trailing_slash_is_a_path_no_route_has(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """L2 (a1): `/v1/parties/cantina/state/` answers the same 404 as any unknown path, with no Location."""
    client = serving(node, pki, tmp_path, Heard())
    for path in ("/v1/parties/cantina/state/", "/v1/parties/cantina/lines/?after=1", "/readyz/"):
        answer = client.get(path, headers=bearer(KEY) | API | {"x-forwarded-proto": "https"}, follow_redirects=False)
        assert answer.status_code == 404 and "location" not in answer.headers, (path, answer.status_code)


def test_a_till_s_verdict_is_never_read_through_the_api(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """L3 (a4): with the party's API key and a till code's own secret, the API reads nothing of the till's session
    (404, as an unknown one), nor acknowledges it; the API's own session is read as before."""
    client = serving(node, pki, tmp_path, Heard())
    _, till = enrolled(node, client)
    made = code_for(client, till)
    headers = bearer(KEY) | API | {"request-handle": made["secret"]}
    assert client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=headers).status_code == 404
    assert client.delete(f"/v1/parties/cantina/requests/{made['id']}", headers=headers).status_code == 404
    own = start(client)
    handle = own.get("handle") or own.get("request_handle")
    read = client.get(f"/v1/parties/cantina/requests/{own['id']}", headers=bearer(KEY) | API | (
        {"request-handle": handle} if handle else {}))  # fmt: skip
    assert read.status_code == 200, read.text
