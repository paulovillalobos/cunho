"""The fifth attack on the service: its attacks as tests, each
asserting what must hold now.

N1: a post that announces more than the verifier takes is refused before any of its body is read; one that sends
more is refused the moment it has; the verifier's limit is below the proxy's, which buffers more than it lets
through; and a post from a caller with no verified credential arrives whole within UNVERIFIED_BODY_SECONDS. N2: a
second attack inside the hour of area_full is told (`again`), and the rule's row says whether the area is full now,
its episodes and the last refusal. N3: a made-up session is a stranger's call, and a method a session's path does
not take is refused before any place is taken."""

from __future__ import annotations

import asyncio
import re
import socket
import time
from pathlib import Path
from typing import Any

import cunho_verifier.app as module
import cunho_verifier.watch as watch
from cunho.store import MemoryStore
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_guard import Heard, later, serving
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_reattack import Running, running  # noqa: F401 - running: a fixture
from tests.demo.test_verifier_round4 import gate_of, idle, started
from tests.engine.helpers import Clock, Pki

API, CANTINA = f"api.{DOMAIN}", f"cantina.{DOMAIN}"
FORM = "application/x-www-form-urlencoded"
ROOT = Path(__file__).resolve().parents[2]


def opened(running: Running, head: list[str], body: bytes, address: str) -> socket.socket:  # noqa: F811
    """A request sent as written: its head's lines (after the Host and X-Forwarded-For), then `body`, and no more."""
    held = socket.create_connection(("127.0.0.1", running.port))
    lines = [*head[:1], f"Host: {CANTINA}", f"X-Forwarded-For: {address}", f"Content-Type: {FORM}", *head[1:]]
    held.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    return held


def answered(held: socket.socket, wait: float = 8.0) -> tuple[bytes, float]:
    """The first line of the answer, and how long it took."""
    began = time.monotonic()
    held.settimeout(wait)
    try:
        first = held.recv(300).split(b"\r\n", 1)[0]
    except TimeoutError:
        first = b"nothing"
    took = time.monotonic() - began
    held.close()
    return first, took


# N1: a body at the limit.


def test_a_post_that_announces_one_byte_past_the_limit_is_refused_before_its_body_is_read(
    running: Running,  # noqa: F811
) -> None:
    """N1: Content-Length one byte past the verifier's limit, and no body (or a body of exactly the proxy's limit,
    as a proxy that buffers "up to 256 KiB" passes it on): 413 at once, not 408 after the deadline."""
    session = started(running)
    held = opened(running, [f"POST /response/{session} HTTP/1.1", f"Content-Length: {module.POST_MOST + 1}"], b"",
                  "203.0.113.9")  # fmt: skip
    first, took = answered(held)
    assert b" 413 " in first and took < 0.5, (first, took)
    proxy = 256 * 1024
    held = opened(running, [f"POST /response/{session} HTTP/1.1", f"Content-Length: {proxy + 1}"], b"r" * proxy,
                  "203.0.113.10")  # fmt: skip
    first, took = answered(held)
    assert b" 413 " in first and took < 0.5, (first, took)


def test_a_chunked_post_past_the_limit_is_refused_once_the_byte_past_it_is_read(
    running: Running,  # noqa: F811
) -> None:
    """N1: a chunked post whose first chunk holds one byte more than the limit, never ended: 413 at once."""
    session = started(running)
    size = module.POST_MOST + 1
    chunk = f"{size:x}\r\n".encode() + b"r" * size + b"\r\n"
    held = opened(running, [f"POST /response/{session} HTTP/1.1", "Transfer-Encoding: chunked"], chunk, "203.0.113.11")
    first, took = answered(held)
    assert b" 413 " in first and took < 1.0, (first, took)


def test_a_stranger_s_post_arrives_whole_within_two_seconds(running: Running) -> None:  # noqa: F811
    """N1: a post with no verified credential whose first bytes come at once and the rest never (announced, or
    chunked and never ended) is answered 408 after UNVERIFIED_BODY_SECONDS, not after the whole body's deadline."""
    session = started(running)
    for head, body in (
        (["Content-Length: 4000"], b"response="),
        (["Transfer-Encoding: chunked"], b"9\r\nresponse=\r\n"),
    ):
        held = opened(running, [f"POST /response/{session} HTTP/1.1", *head], body, "203.0.113.12")
        first, took = answered(held)
        assert b" 408 " in first, (head, first)
        assert module.UNVERIFIED_BODY_SECONDS - 0.2 < took < module.UNVERIFIED_BODY_SECONDS + 0.8, (head, took)
        assert gate_of(running.client.app).held == {}  # type: ignore[attr-defined]


def test_the_verifier_s_limit_is_below_the_proxy_s_which_buffers_more_than_it_takes() -> None:
    """N1: the verifier takes less than either Caddyfile lets through, and each Caddyfile's proxy to the verifier
    buffers strictly more than its body's max_size: a body the proxy passes whole is never one byte short."""
    sizes = {"KiB": 1024, "MiB": 1024 * 1024}

    def size(text: str) -> int:
        found = re.fullmatch(r"([0-9]+)(KiB|MiB)", text)
        assert found, text
        return int(found[1]) * sizes[found[2]]

    for name, proxy in (("deploy/Caddyfile", "reverse_proxy verifier:8000 {"),
                        ("deploy/pilot/Caddyfile", "reverse_proxy 172.31.250.3:8000 {")):  # fmt: skip
        text = (ROOT / name).read_text()
        before, after = text.split(proxy, 1)
        most = size(re.findall(r"max_size (\S+)", before)[-1])
        buffers = size(re.search(r"request_buffers (\S+)", after.split("\n\t\t}", 1)[0])[1])  # type: ignore[index]
        assert module.POST_MOST < most < buffers, (name, module.POST_MOST, most, buffers)


# N2: the hour's hold.


def test_a_second_attack_inside_the_hour_is_told_again_and_the_row_says_what_holds_now(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """N2: an episode starts area_full; one after more than AGAIN_QUIET of quiet is told `again ... more 1`; one
    after a short quiet is not told; over the hour at most six `again`. The rule's row says whether the area is
    full now, the episodes so far and the last refusal."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    client.get("/healthz")  # (the middleware is built at the first call)
    gauge = gate_of(client.app).gauge
    alerts = client.app.state.alerts  # type: ignore[attr-defined]

    def episode() -> None:
        moment = int(time.monotonic())
        gauge["host:cantina"] = {moment - 12: 3, moment: 2}

    def told() -> list[str]:
        return [
            line.split(" ")[0] + line[line.index(" 20") + 21 :] for line in heard.of("one") if " area_full " in line
        ]

    episode()
    later(client, clock, 2)
    assert told() == ["start"], heard.of("one")
    note = alerts.store.get("alert", "area_full|cantina")["note"]
    assert note["full"] is True and note["episodes"] == 1 and abs(note["last"] - clock.now) < 5, note
    gauge["host:cantina"] = {}
    later(client, clock, 2)
    assert alerts.store.get("alert", "area_full|cantina")["note"]["full"] is False
    for _ in range(14):  # (more than ten minutes of quiet)
        later(client, clock, 45)
    episode()
    later(client, clock, 2)
    assert told() == ["start", "again more 1"], told()
    note = alerts.store.get("alert", "area_full|cantina")["note"]
    assert note["full"] is True and note["episodes"] == 2, note
    gauge["host:cantina"] = {}
    for _ in range(3):  # (two minutes of quiet: the same attack, told already)
        later(client, clock, 45)
    episode()
    later(client, clock, 2)
    assert told() == ["start", "again more 1"], told()
    assert alerts.store.get("alert", "area_full|cantina")["note"]["episodes"] == 3
    line = watch.held_note(alerts.store.get("alert", "area_full|cantina"))
    assert line.startswith(" (full now; 3 episodes; the last refusal 20") and line.endswith("Z)"), line
    gauge["host:cantina"] = {}
    for _ in range(60):  # (the rest of the hour and past it: an episode after every eleven minutes of quiet)
        for _ in range(15):
            later(client, clock, 45)
        episode()
        later(client, clock, 2)
        gauge["host:cantina"] = {}
        if any(kind.startswith("stop") for kind in told()):
            break
    kinds = told()
    first_hour = kinds[: kinds.index(next(kind for kind in kinds if kind.startswith("stop")))]
    assert 1 < len([kind for kind in first_hour if kind.startswith("again")]) <= 6, kinds


def test_an_again_message_changes_nothing_of_what_holds() -> None:
    """N2: `again` is sent while the rule holds; a channel told it is still told the rule holds, and a rule that
    does not hold is never told again."""
    sent: list[str] = []

    def send(channel: watch.Channel, body: bytes) -> bool:
        sent.append(body.decode())
        return True

    alerts = watch.Alerts(MemoryStore(), [watch.Channel("https://one.example/x")], send, "verifier.test")
    alerts.again("area_full", "cantina", 1000.0, more=1)
    alerts.run(1000.0)
    assert sent == []
    alerts.hold("area_full", "cantina", True, 1000.0)
    alerts.again("area_full", "cantina", 1700.0, more=1)
    alerts.run(1700.0)
    assert [line.split(" ")[0] for line in sent] == ["start", "again"] and sent[1].endswith(" more 1"), sent
    assert alerts.held() == {"area_full|cantina"}


# N3: made-up sessions and other methods, straight at the server.


def test_a_made_up_session_is_a_stranger_s_call_and_a_live_one_the_wallets() -> None:
    """N3: a fetch or a post on a session that is not live counts in the strangers' part, on no session and on no
    range's posts; a live session's in the wallets' own parts."""
    live = "L" * 22

    def verify(kind: str, area: str, value: str) -> bool:
        return (kind, area, value) == ("live", "cantina", live)

    gate = module.Bounded(idle, domain=DOMAIN, api_host=API, known=lambda: {"cantina"}, verify=verify)

    def keys(path: str, method: str) -> list[str]:
        scope = {"type": "http", "method": method, "path": path, "headers": [(b"host", CANTINA.encode())],
                 "client": ("203.0.113.9", 1)}  # fmt: skip
        return [key for key, _ in gate.counted(scope) or []]

    for path, method in ((f"/request/{'M' * 22}", "GET"), (f"/response/{'M' * 22}", "POST")):
        made = keys(path, method)
        assert "strangers|host:cantina" in made, made
        assert not [key for key in made if key.split("|")[0] in ("fetches", "posts", "fetch", "post", "postrange")]
    assert "fetches|host:cantina" in keys(f"/request/{live}", "GET")
    posted = keys(f"/response/{live}", "POST")
    assert "posts|host:cantina" in posted and f"post|host:cantina|{live}" in posted, posted


def test_a_method_a_session_s_path_does_not_take_is_refused_before_any_place_is_taken() -> None:
    """N3: PUT, HEAD, OPTIONS, DELETE on /response/<id>, POST on /request/<id>, GET on /response/<id>: 405 at
    once, the route never reached and nothing held."""
    reached: list[str] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        reached.append(scope["method"])

    gate = module.Bounded(inner, domain=DOMAIN, api_host=API, known=lambda: {"cantina"})
    statuses: list[int] = []

    async def nothing() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        if message["type"] == "http.response.start":
            statuses.append(message["status"])
            assert gate.held == {}, gate.held

    async def run() -> None:
        for method, path in (("PUT", "/response/"), ("HEAD", "/response/"), ("OPTIONS", "/response/"),
                             ("DELETE", "/request/"), ("POST", "/request/"), ("GET", "/response/"),
                             ("HEAD", "/request/")):  # fmt: skip
            scope = {"type": "http", "method": method, "path": path + "S" * 22,
                     "headers": [(b"host", CANTINA.encode())], "client": ("203.0.113.9", 1)}  # fmt: skip
            await gate(scope, nothing, send)

    asyncio.run(run())
    assert statuses == [405] * 7 and reached == [], (statuses, reached)


def test_made_up_sessions_never_take_the_wallets_fetches(running: Running) -> None:  # noqa: F811
    """N3: twenty GET /request/<made-up> held unanswered from one address leave the wallets' fetch part empty; a
    wallet's fetch on a live session is answered meanwhile."""
    import httpx

    session = started(running)
    gate = gate_of(running.client.app)  # type: ignore[attr-defined]
    seen: list[int] = []
    original = gate.judged

    def judged(scope: Any, held: Any) -> Any:
        made = original(scope, held)
        seen.append(sum(1 for key, _ in made[0] if key.startswith("fetches|")))
        return made

    gate.judged = judged  # type: ignore[method-assign]
    for number in range(20):
        got = httpx.get(f"http://127.0.0.1:{running.port}/request/{'M' * 21}{number % 10}",
                        headers={"host": CANTINA, "x-forwarded-for": "203.0.113.30"}, timeout=10)  # fmt: skip
        assert got.status_code in (404, 429), got.status_code
    assert seen == [0] * 20, seen
    fetched = httpx.get(f"http://127.0.0.1:{running.port}/request/{session}",
                        headers={"host": CANTINA, "x-forwarded-for": "198.51.100.77"}, timeout=10)  # fmt: skip
    assert fetched.status_code == 200 and seen[-1] == 1, (fetched.status_code, seen)
