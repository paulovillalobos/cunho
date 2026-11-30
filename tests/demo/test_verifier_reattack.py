"""The second attack on the service: its attacks as tests, each
asserting what must hold now.

N1: two credentials of a kind are refused before anything is counted. N2: a credential that does not verify is
counted on its address range, and one party's sessions never hold more than its share of the listener. N3: the
probe's verified calls have places nobody else can take. N4: held posts on a session leave its wallet's fetch and
the backend's read alone. The listener held full raises listener_full."""

from __future__ import annotations

import resource
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
import uvicorn

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier.guard import CONFIRM_WITHIN
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_final_attack import OTHER, answered, close, free_port
from tests.demo.test_verifier_guard import Heard, serving
from tests.demo.test_verifier_parties import KEY, digest
from tests.demo.test_verifier_pilot import a_healthy_node, node, start  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.demo.test_verifier_till import enrolled
from tests.engine.helpers import Clock, Pki

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
if soft < 8192 <= hard or hard == resource.RLIM_INFINITY:
    resource.setrlimit(resource.RLIMIT_NOFILE, (8192, hard))


class Running:
    """The process under uvicorn with the deployment's flags (proxy headers from 127.0.0.1 as from Caddy)."""

    def __init__(self, app: Any, lifespan: Literal["on", "off"] = "on") -> None:
        self.port = free_port()
        config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="critical", lifespan=lifespan, proxy_headers=True,
            forwarded_allow_ips="127.0.0.1", limit_concurrency=600, timeout_keep_alive=5,
            h11_max_incomplete_event_size=16384, server_header=False, access_log=False,
        )  # fmt: skip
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

    def ask(self, method: str, host: str, path: str, body: Any = None, **more: str) -> httpx.Response:
        return httpx.request(method, f"http://127.0.0.1:{self.port}{path}", json=body,
                             headers={"host": host, "x-forwarded-for": "198.51.100.7"} | more, timeout=10)  # fmt: skip

    def hold(self, host: str, path: str, headers: list[list[tuple[str, str]]]) -> list[socket.socket]:
        """One POST for each list of headers, its body announced (4000 bytes) and never sent past its first byte."""
        made = []
        for each in headers:
            held = socket.create_connection(("127.0.0.1", self.port))
            lines = [f"POST {path} HTTP/1.1", f"Host: {host}", "Content-Type: application/json",
                     "Content-Length: 4000", *(f"{name}: {value}" for name, value in each)]  # fmt: skip
            held.sendall(("\r\n".join(lines) + "\r\n\r\n{").encode())
            made.append(held)
        return made


def codes(lines: list[bytes]) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in lines:
        code = line.split(b" ")[1].decode() if line.count(b" ") else "closed"
        found[code] = found.get(code, 0) + 1
    return found


@pytest.fixture
def running(issued: Issued, node: Node, pki: Pki, tmp_path: Path) -> Any:  # noqa: F811
    node.write("biblioteca", key_sha256=[digest(OTHER)])
    node.slot("biblioteca", tmp_path)
    loopback = free_port()
    client = serving(node, pki, tmp_path, Heard(), counters_port=loopback)
    made = Running(client.app)
    made.loopback = loopback  # type: ignore[attr-defined]
    made.client = client  # type: ignore[attr-defined]
    yield made
    made.stop()


def others_answer(running: Running) -> None:
    """Another party's API, a party host's /readyz and /healthz answer at once."""
    api = running.ask("POST", f"api.{DOMAIN}", "/v1/parties/biblioteca/requests", {"query": "student-card"},
                      authorization=f"Bearer {OTHER}")  # fmt: skip
    assert api.status_code == 201, api.text
    assert running.ask("GET", f"cantina.{DOMAIN}", "/readyz").status_code in (200, 503)
    assert running.ask("GET", f"api.{DOMAIN}", "/healthz").status_code == 200


def test_two_authorization_headers_are_refused_before_anything_is_counted(running: Running) -> None:
    """N1: the key and a made-up second Authorization header, 300 times: each refused at once (400), none held;
    the key alone is held at its own bound; the node answers others meanwhile."""
    two = [[("Authorization", f"Bearer {KEY}"), ("Authorization", f"Bearer {secrets.token_hex(8)}")]] * 300
    held = running.hold(f"api.{DOMAIN}", "/v1/parties/cantina/suspend", two)
    still, lines = answered(held)
    assert still == 0 and codes(lines) == {"400": 300}, codes(lines)
    others_answer(running)
    close(held)
    one = running.hold(f"api.{DOMAIN}", "/v1/parties/cantina/suspend", [[("Authorization", f"Bearer {KEY}")]] * 100)
    still, _ = answered(one)
    assert still <= module.IN_FLIGHT_KEY
    others_answer(running)
    close(one)


def test_two_till_cookies_are_refused_in_one_header_or_in_two(running: Running, node: Node) -> None:  # noqa: F811
    """N1: a made-up till cookie before the real one, in one Cookie header or in two: refused (400), none held."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    name, _, token = till["cookie"].partition("=")
    one = [[("Origin", till["origin"]), ("Cookie", f"{name}={secrets.token_hex(8)}; {name}={token}")]] * 100
    two = [
        [("Origin", till["origin"]), ("Cookie", f"{name}={secrets.token_hex(8)}"), ("Cookie", f"{name}={token}")]
    ] * 100
    held = running.hold(f"cantina.{DOMAIN}", "/till/sessions", one + two)
    still, lines = answered(held)
    assert still == 0 and codes(lines) == {"400": 200}, codes(lines)
    others_answer(running)
    close(held)


def test_a_made_up_credential_is_counted_on_its_range_and_addresses_fill_only_a_party_s_share(running: Running) -> None:
    """N2: a made-up Bearer on /till/enrol is counted as no credential: one address holds at most its enrolment
    bound; sixty addresses, five each, hold at most cantina's share of the listener; the API of another party and
    the health routes answer meanwhile."""
    host, origin = f"cantina.{DOMAIN}", f"https://cantina.{DOMAIN}"

    def made_up(address: str) -> list[tuple[str, str]]:
        return [("Origin", origin), ("X-Forwarded-For", address), ("Authorization", f"Bearer {secrets.token_hex(6)}")]

    made = [made_up("203.0.113.10") for _ in range(150)]
    held = running.hold(host, "/till/enrol", made)
    still, _ = answered(held)
    assert still <= module.IN_FLIGHT_ENROL, still
    close(held)
    many = [made_up(f"203.0.{n}.1") for n in range(60) for _ in range(5)]
    held = running.hold(host, "/till/enrol", many)
    still, _ = answered(held)
    assert still <= module.IN_FLIGHT_SHARE, still
    others_answer(running)
    close(held)


def test_a_customer_s_own_sessions_hold_no_more_than_its_share(running: Running) -> None:
    """N2: a customer's 64 sessions with four unfinished posts each, from one address and no key: at most its
    range's bound are held; from many addresses, at most its party's share; another party answers."""
    ids = [start(running.client)["id"] for _ in range(64)]  # type: ignore[attr-defined]
    held: list[socket.socket] = []
    for number, session in enumerate(ids):
        made = [
            [("X-Forwarded-For", f"203.0.113.{number % 50}"), ("Authorization", f"Bearer {secrets.token_hex(6)}")]
        ] * 4
        held += running.hold(f"cantina.{DOMAIN}", f"/response/{session}", made)
    still, _ = answered(held)
    assert still <= module.IN_FLIGHT_SHARE, still
    others_answer(running)
    close(held)


def test_held_posts_on_a_session_leave_its_wallet_s_fetch_and_the_backend_s_read_alone(running: Running) -> None:
    """N4: four unfinished posts held on a session by a stranger: the wallet still fetches the request object and
    the customer's backend still reads its verdict."""
    made = start(running.client)  # type: ignore[attr-defined]
    path = f"/v1/parties/cantina/requests/{made['id']}"
    held = running.hold(f"cantina.{DOMAIN}", f"/response/{made['id']}", [[("X-Forwarded-For", "203.0.113.50")]] * 4)
    time.sleep(0.3)
    wallet = running.ask("GET", f"cantina.{DOMAIN}", f"/request/{made['id']}")
    backend = running.ask(
        "GET", f"api.{DOMAIN}", path, authorization=f"Bearer {KEY}", **{"request-handle": made["handle"]}
    )
    close(held)
    assert wallet.status_code != 429 and backend.status_code == 200, (wallet.status_code, backend.text)


def test_strangers_on_the_probe_s_host_never_take_the_probe_s_own_places(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N3: two addresses, five unfinished enrolments each, on the probe's host: they hold at most
    IN_FLIGHT_PROBE_OTHERS; the probe's own call and its codes are answered, and its round measures the service."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    served = Running(world.app, lifespan="off")
    try:
        prober = world.probe()
        assert prober.round()["accept"]
        host, origin = f"probe.{DOMAIN}", f"https://probe.{DOMAIN}"
        made = [[("Origin", origin), ("X-Forwarded-For", f"203.0.113.{n}")] for n in (1, 2) for _ in range(5)]
        held = served.hold(host, "/till/enrol", made)
        still, _ = answered(held)
        assert still <= module.IN_FLIGHT_PROBE_OTHERS, still
        token = (world.folder / probe.TOKEN_FILE).read_text().strip()
        own = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
        hold_own = served.hold(
            host, "/till/sessions", [[("Origin", origin), ("Cookie", f"{probe.COOKIE}={token}")]] * 2
        )
        raw, signed = probe.till_signed(world.config, "/till/probe", {"wrong_yes": False}, own)
        call = httpx.post(f"http://127.0.0.1:{served.port}/till/probe", content=raw,
                          headers={"host": host, "x-forwarded-for": "198.51.100.9"} | signed, timeout=10)  # fmt: skip
        close(hold_own)
        assert call.status_code != 503, call.text
        now[0] += 60
        found = prober.round()
        assert found["accept"] and found["refuse"], found
        close(held)
    finally:
        served.stop()


def test_the_listener_held_full_raises_listener_full(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole listener refusing calls over LISTENER_FULL_AFTER seconds of the last FULL_WINDOW is an alert of its
    own (listener_full), which ends once the window holds no such spell (and its hour is over: FULL_HOLD, here
    none)."""
    monkeypatch.setattr(module, "FULL_HOLD", 0.0)
    client = serving(node, pki, tmp_path, Heard())
    gauge = next(m.kwargs["gauge"] for m in client.app.user_middleware if m.cls is module.Bounded)  # type: ignore[attr-defined]
    now = int(time.monotonic())
    gauge["all"] = {now - int(module.LISTENER_FULL_AFTER) - 1: 2, now: 1}
    client.app.state.look()  # type: ignore[attr-defined]
    assert "listener_full|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]
    gauge["all"] = {now - int(module.FULL_WINDOW) - 5: 9}
    client.app.state.look()  # type: ignore[attr-defined]
    assert "listener_full|-" not in client.app.state.alerts.held()  # type: ignore[attr-defined]


# N6 and N7: the second host's statements, signed by the probe's statement key; the till cookie alone takes none.


def world_of(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> tuple[Probed, list[float], dict[str, str], str]:
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    world.app.state.guard.confirm(everything=True)
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
    return world, now, own, f"{world.config.host}/till/probe"


def test_a_backdated_login_is_never_due_the_moment_it_is_taken(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """N6: with the till's cookie alone, a made-up login dated five hours ago is refused (unsigned) and stops
    nothing. Signed, it is taken, and it is not due the moment it is taken: its four hours count from then."""
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    guard = world.app.state.guard
    line = f"{secrets.token_hex(16)} {int(now[0]) - 5 * 3600}"
    answer = world.web.post(url, json={"second_host_logins": [line]}, headers=own).json()
    assert answer["second_host_logins"] == [[line, "unsigned"]]
    world.app.state.look()
    assert guard.stopped() is None and guard.unconfirmed() == []
    assert world.stated({"second_host_logins": [line]}).json()["second_host_logins"] == [[line, "taken"]]
    world.app.state.look()
    assert guard.stopped() is None, "not due the moment it is taken"
    now[0] += CONFIRM_WITHIN + 1
    world.app.state.look()
    assert (guard.stopped() or {}).get("why") == "unconfirmed_alert"


def test_during_an_absence_only_a_signed_login_stops_the_service_by_either_field(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """N6: during an absence a login of now, in the list or in the old single field, with the till's cookie alone:
    refused, the service runs. Signed, it stops the service at once, as designed."""
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    guard = world.app.state.guard
    node.run("absence", "on", time.strftime("%Y-%m-%d", time.gmtime(now[0] + 86400)))
    now[0] += 5
    for field in ("second_host_logins", "second_host_login"):
        line = f"{secrets.token_hex(16)} {int(now[0])}"
        body = {field: [line] if field.endswith("s") else line}
        world.web.post(url, json=body, headers=own)
        world.app.state.look()
        assert guard.stopped() is None, field
    line = f"{secrets.token_hex(16)} {int(now[0])}"
    world.stated({"second_host_login": line})
    world.app.state.look()
    assert (guard.stopped() or {}).get("why") == "absence"


def test_a_call_placed_between_the_probe_s_checks_makes_the_node_witness_nothing(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """N7: an honest round of both formats (accepted, refused, accepted, refused), and the cookie holder's call
    placed as the probe asks for its fourth code: the node witnesses no wrong yes (its count of its probe's verdicts
    is read between two signed statements alone), and nothing stops."""
    from tests.demo.test_verifier_mdoc_probe import with_mdocs

    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    with_mdocs(world, node)
    guard = world.app.state.guard
    guard.confirm(everything=True)
    running = world.probe()
    assert running.round()["refuse"]
    node.run("absence", "on", time.strftime("%Y-%m-%d", time.gmtime(now[0] + 86400)))
    now[0] += 60
    asked = [0]
    real = world.web.post

    def post(target: str, **more: Any) -> Any:
        if target.endswith("/till/sessions"):
            asked[0] += 1
            if asked[0] == 4:
                real(url, json={}, headers=own)
        return real(target, **more)

    world.web.post = post  # type: ignore[method-assign,assignment]
    found = running.round()
    world.web.post = real  # type: ignore[method-assign]
    world.app.state.look()
    assert found["accept"] and found["refuse"]
    assert "probe_refuse_failed" not in [key.split("|")[0] for key, _ in guard.store.items("unconfirmed")]
    assert guard.stopped() is None


def test_measuring_names_only_parties_the_node_holds_and_only_signed(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """N7: `measuring` with the cookie alone is told nothing; signed, only of parties the node holds."""
    node.write("biblioteca", key_sha256=[digest(OTHER)])
    node.slot("biblioteca", tmp_path)
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    other = {"authorization": f"Bearer {OTHER}", "host": f"api.{DOMAIN}"}
    assert world.client.post("/v1/parties/biblioteca/suspend", headers=other).status_code == 200
    names = {"measuring": ["cantina", "biblioteca", "nobody"]}
    assert world.web.post(url, json=names, headers=own).json()["suspended_parties"] == []
    assert world.stated(names).json()["suspended_parties"] == ["biblioteca"]


def test_a_statement_counts_once_is_fresh_and_is_refused_where_no_key_is_set(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """The statement key's own rules: a statement sent twice (its nonce) counts once; one whose moment is more
    than STATEMENT_WINDOW from the node's clock, or signed over other bytes, or by another key, is refused; and a
    node with no VERIFIER_PROBE_STATEMENT_KEY takes none (no fallback to the cookie)."""
    import json as json_

    from cryptography.hazmat.primitives.asymmetric import ec

    from cunho_verifier.watch import STATEMENT_WINDOW, sign_statement

    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    line = f"{secrets.token_hex(16)} {int(now[0])}"
    raw = json_.dumps({"second_host_logins": [line]}).encode()
    key = probe._load_key(world.folder / probe.STATEMENT_KEY)
    headers = own | {"Content-Type": "application/json"}

    def send(header: str, body: bytes = raw) -> str:
        answer = world.web.post(url, content=body, headers=headers | {"Probe-Statement": header}).json()
        return str(answer["second_host_logins"][0][1])

    header = sign_statement(key, f"probe.{DOMAIN}", raw, now[0])
    assert send(header) == "taken"
    assert send(header) == "unsigned", "its nonce counts once"
    other = json_.dumps({"second_host_logins": [f"{secrets.token_hex(16)} {int(now[0])}"]}).encode()
    assert send(sign_statement(key, f"probe.{DOMAIN}", raw, now[0]), other) == "unsigned", "other bytes"
    assert send(sign_statement(key, f"probe.{DOMAIN}", other, now[0] - STATEMENT_WINDOW - 5), other) == "unsigned"
    stranger = ec.generate_private_key(ec.SECP256R1())
    assert send(sign_statement(stranger, f"probe.{DOMAIN}", other, now[0]), other) == "unsigned", "another key"
    assert send("t=1; n=x; s=y", other) == "unsigned", "another form"
    from cunho_verifier.watch import statement_nonce

    # No key set on the node: no statement holds, however well signed.
    assert statement_nonce(None, sign_statement(key, "h", b"x", now[0]), "h", b"x", now[0]) is None


# The lows: N8 (the owner's restore), N9 (a slow party's round), and the spool of logins.


def test_a_thief_s_unblock_cycles_never_spend_the_owner_s_resume_and_the_owner_restores_after_a_quiet_spell(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """N8: twelve block and unblock cycles, then a suspension and a block: the owner's resume is still taken (its
    own count). A thief that also spends the resumptions leaves the party suspended (the safe state); after
    RESTORE_QUIET seconds with no change, the owner restores it from its small reserve."""
    from tests.demo.test_verifier_parties import bearer
    from tests.demo.test_verifier_pilot import API

    client = serving(node, pki, tmp_path, Heard())
    till_id, _ = enrolled(node, client)
    base, key = "/v1/parties/cantina", bearer(KEY) | API
    for _ in range(module.PARTY_SWITCHES_HOUR):
        assert client.post(f"{base}/tills/{till_id}/block", headers=key).status_code == 200
        assert client.post(f"{base}/tills/{till_id}/unblock", headers=key).status_code == 200
    client.post(f"{base}/suspend", headers=key)
    assert client.post(f"{base}/resume", headers=key).json()["suspended"] is False, "its own count"
    for _ in range(module.PARTY_SWITCHES_HOUR - 1):
        client.post(f"{base}/suspend", headers=key)
        client.post(f"{base}/resume", headers=key)
    client.post(f"{base}/suspend", headers=key)
    assert client.post(f"{base}/resume", headers=key).status_code == 429, "spent: the safe state"
    clock.now += module.RESTORE_QUIET + 1
    assert client.post(f"{base}/resume", headers=key).json()["suspended"] is False, "the reserve, after quiet"


def test_resumptions_under_a_race_are_never_one_more_than_the_bound(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """N8: twelve clients suspending and resuming at once: the count of resumptions taken is the bound, never one
    more (the check and the count are one transaction with the change)."""
    import concurrent.futures

    client = serving(node, pki, tmp_path, Heard())
    served = Running(client.app)
    try:
        url, headers = f"http://127.0.0.1:{served.port}/v1/parties/cantina", {"authorization": f"Bearer {KEY}"}

        def worker() -> int:
            took = 0
            with httpx.Client(timeout=10, headers={"host": f"api.{DOMAIN}"}) as http:
                for _ in range(25):
                    http.post(f"{url}/suspend", headers=headers)
                    took += http.post(f"{url}/resume", headers=headers).status_code == 200
            return took

        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            list(pool.map(lambda _: worker(), range(12)))
        store = client.app.state.sessions.store  # type: ignore[attr-defined]
        counted = [int(value) for key, value in store.items("partyswitch") if "|resumed|" in key]
        assert counted and max(counted) <= module.PARTY_SWITCHES_HOUR, counted
    finally:
        served.stop()


def test_a_line_said_into_a_slow_party_s_round_goes_at_the_next_look(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """N9: biblioteca's endpoint takes 0.5 s a line and six lines wait for it; 0.3 s into its round cantina
    suspends itself: cantina's line arrives at the next look, not when biblioteca's round ends."""
    from tests.demo.test_verifier_guard import DPO, later
    from tests.demo.test_verifier_parties import bearer
    from tests.demo.test_verifier_pilot import API
    from tests.demo.test_verifier_watch import TWO, channels_file

    node.write("biblioteca", key_sha256=[digest(OTHER)])
    node.slot("biblioteca", tmp_path)
    arrived: list[tuple[float, str, str]] = []

    class Slow(Heard):
        def send(self, channel: Any, body: bytes) -> bool:
            if channel.party == "biblioteca":
                time.sleep(0.5)
            ok = super().send(channel, body)
            arrived.append((time.monotonic(), channel.party or "-", self.got[-1][1]))
            return ok

    slow = {"url": "https://dpo.biblioteca.example/hook", "party": "biblioteca"}
    client = serving(node, pki, tmp_path, Slow(), alerts_file=channels_file(tmp_path, [*TWO, DPO, slow]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    for _ in range(6):
        node.run("present")
    client.app.state.look()  # type: ignore[attr-defined]
    time.sleep(0.3)
    said = time.monotonic()
    assert client.post("/v1/parties/cantina/suspend", headers=bearer(KEY) | API).status_code == 200
    got = None
    while got is None and time.monotonic() - said < 10:
        client.app.state.look()  # type: ignore[attr-defined]
        time.sleep(0.05)
        got = next((at for at, who, line in arrived if who == "cantina" and "change suspended" in line), None)
    client.app.state.customers_done()  # type: ignore[attr-defined]
    assert got is not None and got - said < 1.0, (got - said) if got else None


def test_the_spool_s_oldest_not_yet_told_are_read_however_many_were_told(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second host's spool holds more than LOGINS_READ files, all told but the newest two: a round reads those
    two (files already told are passed over by name), never only the oldest told ones."""
    import dataclasses
    import json as json_

    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    spool = tmp_path / "spool"
    spool.mkdir()
    moment = int(now[0]) - 3600
    told = {}
    for number in range(probe.LOGINS_READ + 2):
        value = f"{number + 1:032x}"
        (spool / f"{moment + number}-{value}").write_text(f"{value} {moment + number}\n")
        if number < probe.LOGINS_READ:
            told[value] = moment + number
    (world.folder / probe.LOGINS_TOLD).write_text(json_.dumps(told))
    running = world.probe()
    running.config = dataclasses.replace(world.config, logins_dir=spool)
    assert [line.split(" ")[0] for line in running._logins()] == [
        f"{probe.LOGINS_READ + 1:032x}",
        f"{probe.LOGINS_READ + 2:032x}",
    ]
