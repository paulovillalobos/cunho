"""The fourth attack on the service: its attacks as tests, each
asserting what must hold now.

F1: one address holding unfinished posts on a party's live sessions leaves its wallets fetching and posting: posts
are bounded per range, and fetches, posts and other strangers' calls are parts apart. F2: a caller that never
reads its answer is dropped; a made-up party is one area. F3: strangers with no code never keep a device with the
right one out, and the answer does not tell whether an enrolment is pending. F4: every route that takes the probe's
statement takes it once. F5: a session is named by the whole path, on its own party's host; the refusal lines are
bounded hard. F6: area_full and listener_full are told once an hour at most, the later episodes counted."""

from __future__ import annotations

import asyncio
import inspect
import re
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_final_attack import close
from tests.demo.test_verifier_guard import Heard, later, serving
from tests.demo.test_verifier_parties import KEY
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_reattack import Running, running, world_of  # noqa: F401 - running: a fixture
from tests.engine.helpers import Clock, Pki

API, CANTINA, BIBLIO = f"api.{DOMAIN}", f"cantina.{DOMAIN}", f"biblioteca.{DOMAIN}"
FORM = "application/x-www-form-urlencoded"
JSON_ORIGIN = {"Origin": f"https://{CANTINA}", "Content-Type": "application/json"}


def raw(
    running: Running,  # noqa: F811
    path: str,
    address: str,
    host: str = CANTINA,
    body: bytes = b"r",
    more: dict[str, str] | None = None,
    length: int = 4000,
) -> socket.socket:
    """A POST whose body is announced (`length` bytes: 4000 unless said) and never sent past `body`. (An
    enrolment's is announced within its ENROL_MOST: one announced past it is refused at once, 413.)"""
    held = socket.create_connection(("127.0.0.1", running.port))
    lines = [f"POST {path} HTTP/1.1", f"Host: {host}", f"X-Forwarded-For: {address}", f"Content-Length: {length}",
             *(f"{name}: {value}" for name, value in (more or {}).items())]  # fmt: skip
    held.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    return held


def started(running: Running) -> str:  # noqa: F811
    made = running.ask("POST", API, "/v1/parties/cantina/requests", {"query": "student-card"},
                       authorization=f"Bearer {KEY}")  # fmt: skip
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


def wallet(running: Running, session: str) -> tuple[int, int]:  # noqa: F811
    """A wallet from another address: its fetch of the request, and its post (a body that is no answer)."""
    import httpx

    url, headers = f"http://127.0.0.1:{running.port}", {"host": CANTINA, "x-forwarded-for": "198.51.100.77"}
    fetch = httpx.get(f"{url}/request/{session}", headers=headers, timeout=10)
    post = httpx.post(f"{url}/response/{session}", content=b"response=x", headers=headers | {"content-type": FORM},
                      timeout=10)  # fmt: skip
    return fetch.status_code, post.status_code


async def idle(scope: Any, receive: Any, send: Any) -> None:
    return None


def gate_of(app: Any) -> module.Bounded:
    at = app.middleware_stack
    while not isinstance(at, module.Bounded):
        at = at.app
    return at


# F1: a party's wallets.


def test_one_address_holding_posts_on_four_sessions_leaves_every_wallet_fetching_and_posting(
    running: Running,  # noqa: F811
) -> None:
    """F1: one address, four unfinished posts on each of four live sessions of cantina: it holds at most
    IN_FLIGHT_POSTS_RANGE; a wallet on a fifth session fetches (200) and posts (answered, neither 429 nor 503)
    meanwhile, and the wallet of an attacked session fetches."""
    ids = [started(running) for _ in range(4)]
    victim = started(running)
    held = [
        raw(running, f"/response/{each}", "203.0.113.9", more={"Content-Type": FORM}) for each in ids for _ in range(4)
    ]
    try:
        time.sleep(0.4)
        gate = gate_of(running.client.app)  # type: ignore[attr-defined]
        assert gate.held.get("postrange|host:cantina|203.0.113.9/32", 0) <= module.IN_FLIGHT_POSTS_RANGE
        fetch, post = wallet(running, victim)
        assert fetch == 200 and post not in (429, 503), (fetch, post)
        # The attacked session's own wallet still fetches (its posts are shared with whoever read its code: R5).
        assert wallet(running, ids[0])[0] == 200
    finally:
        close(held)


def test_a_post_that_sends_no_byte_is_ended_within_a_second(running: Running) -> None:  # noqa: F811
    """F1: a post that announces a body and sends none of it is answered 408 within FIRST_BYTES_SECONDS (and a
    little), not after the whole body's deadline."""
    session = started(running)
    held = raw(running, f"/response/{session}", "203.0.113.20", body=b"", more={"Content-Type": FORM})
    began = time.monotonic()
    held.settimeout(5)
    first = held.recv(200).split(b"\r\n", 1)[0]
    took = time.monotonic() - began
    held.close()
    assert b" 408 " in first and took < module.FIRST_BYTES_SECONDS + 0.8, (first, took)


def test_fetches_posts_and_other_strangers_are_parts_apart() -> None:
    """F1: on a party's host, the wallets' fetches, their posts and every other unverified call each have a part of
    their own; a range holds at most IN_FLIGHT_POSTS_RANGE posts over all the party's sessions. (The session is
    live: a made-up one is a stranger's, test_verifier_round5.)"""
    gate = module.Bounded(idle, domain=DOMAIN, api_host=API, known=lambda: {"cantina"},
                          verify=lambda kind, area, value: kind == "live")  # fmt: skip

    def scope(path: str, method: str = "POST") -> dict[str, Any]:
        return {"type": "http", "method": method, "path": path, "headers": [(b"host", CANTINA.encode())],
                "client": ("203.0.113.9", 1)}  # fmt: skip

    session = "S" * 22
    post = dict(gate.counted(scope(f"/response/{session}")) or [])
    fetch = dict(gate.counted(scope(f"/request/{session}", "GET")) or [])
    other = dict(gate.counted(scope("/till/enrol")) or [])
    part = min(module.IN_FLIGHT_SHARE, 256 // 5) // module.IN_FLIGHT_PART
    assert post["posts|host:cantina"] == part and "strangers|host:cantina" not in post
    assert post["postrange|host:cantina|203.0.113.9/32"] == module.IN_FLIGHT_POSTS_RANGE
    assert fetch["fetches|host:cantina"] == part and "posts|host:cantina" not in fetch
    assert other["strangers|host:cantina"] == part and other["enrol|203.0.113.9/32"] == 1


# F2: callers that never read, and made-up areas.


def test_a_caller_that_never_takes_its_answer_is_dropped_and_its_place_freed(monkeypatch: pytest.MonkeyPatch) -> None:
    """F2: an answer the caller never takes (the server's send never returns) is given up after SEND_SECONDS: the
    call ends and its places are free."""
    monkeypatch.setattr(module, "SEND_SECONDS", 0.2)

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * 10, "more_body": False})

    gate = module.Bounded(inner, domain=DOMAIN, api_host=API, known=lambda: {"cantina"})

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def never(message: Any) -> None:
        await asyncio.Event().wait()

    scope = {"type": "http", "method": "GET", "path": "/nothing", "headers": [(b"host", CANTINA.encode())],
             "client": ("203.0.113.9", 1)}  # fmt: skip

    async def run() -> float:
        began = time.monotonic()
        await asyncio.wait_for(gate(scope, receive, never), 3)
        return time.monotonic() - began

    took = asyncio.run(run())
    assert took < 1.0 and gate.held == {}, (took, gate.held)


def test_a_made_up_party_is_one_area_and_a_party_s_path_is_an_api_area_only_on_the_api_s_host() -> None:
    """F2, F5: `/v1/parties/<any name>/` is the party's API area only on the API's host and only for a party of
    the set held; every other name is the one area `?`; a party's path sent to another party's host is that host's."""
    gate = module.Bounded(idle, probe_host=f"probe.{DOMAIN}", domain=DOMAIN, api_host=API,
                          known=lambda: {"cantina", "biblioteca", "probe"})  # fmt: skip
    assert gate.area_of(API, "/v1/parties/cantina/state") == "api:cantina"
    assert {gate.area_of(API, f"/v1/parties/zz{n}/x") for n in range(50)} == {"?"}
    assert gate.area_of(CANTINA, "/v1/parties/biblioteca/x") == "host:cantina"
    assert gate.area_of(f"zz.{DOMAIN}", "/till") == "?" and gate.area_of(f"a.b.cantina.{DOMAIN}", "/till") == "?"
    assert gate.area_of(f"probe.{DOMAIN}", "/v1/parties/cantina/requests") == "probe"


# F3: enrolment.


def test_an_unfinished_enrolment_is_answered_alike_whether_or_not_one_is_pending(
    running: Running,  # noqa: F811
    node: Node,  # noqa: F811
) -> None:
    """F3: an unfinished enrolment with nothing pending, and the same with an enrolment pending: the same answer,
    after the same reading (it was 404 at once, and 408 after two seconds)."""

    def unfinished(address: str) -> tuple[bytes, float]:
        held = raw(running, "/till/enrol", address, body=b'{"code": "', more=JSON_ORIGIN, length=400)
        began = time.monotonic()
        held.settimeout(5)
        line = held.recv(200).split(b"\r\n", 1)[0]
        held.close()
        return line, time.monotonic() - began

    none_line, none_took = unfinished("203.0.113.31")
    node.run("till", "add", "cantina", "student-card", "balcão 9")
    one_line, one_took = unfinished("203.0.113.32")
    assert none_line == one_line and b" 408 " in one_line, (none_line, one_line)
    assert abs(none_took - one_took) < 0.5 and none_took >= module.ENROL_BODY_SECONDS - 0.1, (none_took, one_took)


def test_strangers_with_no_code_never_keep_the_device_with_the_right_one_out(
    running: Running,  # noqa: F811
    node: Node,  # noqa: F811
) -> None:
    """F3: two addresses keep unfinished enrolments open, one at a time each (a second from one range is refused):
    the real device, from a third address with the code of the pending enrolment, is enrolled meanwhile."""
    link = node.run("till", "add", "cantina", "student-card", "balcão 9").strip().splitlines()[-1]
    code = urlsplit(link).fragment
    held = [
        raw(running, "/till/enrol", address, body=b"{", more=JSON_ORIGIN, length=400)
        for address in ("203.0.113.41", "203.0.113.42")
    ]
    second = raw(running, "/till/enrol", "203.0.113.41", body=b"{", more={"Origin": f"https://{CANTINA}"}, length=400)
    try:
        time.sleep(0.2)
        second.settimeout(2)
        assert b" 429 " in second.recv(200).split(b"\r\n", 1)[0], "one unfinished enrolment a range"
        device = running.ask("POST", CANTINA, "/till/enrol", {"code": code}, origin=f"https://{CANTINA}",
                             **{"x-forwarded-for": "198.51.100.43"})  # fmt: skip
        assert device.status_code == 200 and re.fullmatch(r"[0-9]{6}", device.json()["confirm"]), device.text
    finally:
        close([*held, second])


# F4: one statement, taken once, on every route that takes one.


def test_every_route_that_takes_a_statement_takes_it_through_the_one_function(tmp_path: Path) -> None:
    """F4: the module verifies a statement for a body in one place (statement_taken, which remembers its nonce),
    and every route that reads the probe's statement calls it."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert source.count("statement_nonce(") == 1
    one = re.search(r"\n    def statement_taken\(.*?\n    def ", source, re.S)
    assert one and "statement_nonce(" in one.group(0) and 'store.add("probenonce"' in one.group(0)
    app = module.create_app(module.Settings("https://api.example", tmp_path, [], "vct", {}))
    walked = 0
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        text = inspect.getsource(endpoint) if endpoint is not None else ""
        if ".statement" in text or "statement_taken" in text:
            walked += 1
            assert "statement_taken" in text and "statement_nonce" not in text, getattr(route, "path", route)
    assert walked >= 2, "the probe's /till/probe and /till/sessions"


def test_one_captured_statement_for_codes_is_taken_once(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F4: one signed /till/sessions call sent fourteen times with the probe's cookie: one is the probe's own code,
    the rest are the cookie's alone; the probe's round right after still measures the service."""
    world, now, own, _ = world_of(issued, node, pki, tmp_path, monkeypatch)
    prober = world.probe()
    assert prober.round()["accept"]
    now[0] += 60
    body, headers = probe.till_signed(world.config, "/till/sessions", {"page": "Q" * 22}, own)
    sent = [world.web.post(f"{world.config.host}/till/sessions", content=body, headers=headers).status_code
            for _ in range(14)]  # fmt: skip
    assert sent[0] == 201, sent
    found = prober.round()
    assert found["accept"] and found["refuse"], found


# F5: the session's path, its host, and the lines.


def test_a_session_is_named_by_the_whole_path_and_counted_on_its_own_host() -> None:
    """F5: a path that merely holds a session's path counts on no session; a session's calls on two hosts are two
    counts, so another host's calls never take this host's places. (Both live sessions of their hosts' parties.)"""
    gate = module.Bounded(idle, domain=DOMAIN, api_host=API, known=lambda: {"cantina", "biblioteca"},
                          verify=lambda kind, area, value: kind == "live")  # fmt: skip

    def keys(host: str, path: str) -> list[str]:
        scope = {"type": "http", "method": "POST", "path": path, "headers": [(b"host", host.encode())],
                 "client": ("203.0.113.9", 1)}  # fmt: skip
        return [key for key, _ in gate.counted(scope) or []]

    session = "S" * 22
    assert not [key for key in keys(BIBLIO, f"/v1/parties/zz/response/{session}") if key.startswith("post|")]
    assert not [key for key in keys(API, f"/x/response/{session}") if key.startswith("post|")]
    ours = [key for key in keys(CANTINA, f"/response/{session}") if key.startswith("post|")]
    theirs = [key for key in keys(BIBLIO, f"/response/{session}") if key.startswith("post|")]
    assert ours and theirs and set(ours).isdisjoint(theirs), (ours, theirs)


def test_the_refusal_lines_are_held_to_known_areas_and_to_their_bound(capsys: pytest.CaptureFixture[str]) -> None:
    """F5: 1500 refusals in 1500 made-up areas leave one line and one entry; GAUGES_MOST is a hard bound however
    many known areas refuse."""
    gate = module.Bounded(idle, domain=DOMAIN, api_host=API, known=lambda: {"cantina"})
    capsys.readouterr()
    for number in range(1500):
        gate.refused("posts|?", gate.area_of(API, f"/v1/parties/zz{number}/response/x"))
    said = capsys.readouterr()
    assert len([line for line in (said.out + said.err).splitlines() if "busy:" in line]) == 1
    assert list(gate.lines) == ["?"] and "?" not in gate.gauge
    many = module.Bounded(idle, domain=DOMAIN, api_host=API)
    for number in range(module.GAUGES_MOST + 300):
        many.refused(f"area|host:p{number}", f"host:p{number}")
    capsys.readouterr()
    assert len(many.lines) <= module.GAUGES_MOST and len(many.gauge) <= module.GAUGES_MOST


# F6: the alerts' brake.


def test_area_full_is_told_once_an_hour_and_the_later_episodes_are_counted(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """F6: cantina's area filled and emptied every 45 seconds for an hour and a half: one start, one stop that
    counts the episodes after the first (`more <n>`), and then a start again; nothing in between."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    client.get("/healthz")  # (the middleware is built at the first call)
    gauge = gate_of(client.app).gauge
    episodes = 0
    for number in range(120):  # (45 s apart: 90 minutes)
        if number % 2 == 0:
            moment = int(time.monotonic())
            gauge["host:cantina"] = {moment - 12: 3, moment: 2}
            episodes += 1
        else:
            gauge["host:cantina"] = {}
        later(client, clock, 45)
    told = [line for line in heard.of("one") if " area_full " in line]
    assert [line.split(" ")[0] for line in told] == ["start", "stop", "start"], told
    counted = re.search(r" more ([0-9]+)$", told[1])
    assert counted and 0 < int(counted[1]) < episodes, told[1]
