"""The third attack on the service: its attacks as tests, each
asserting what must hold now.

R2: a credential has one form and one parse: a till cookie or an Authorization header of another spelling is
refused before anything is counted, and no handler reads a credential but from that parse. R1: strangers never
starve a party: its API path and its host are areas apart, strangers hold a part of each, and an unverified body
has a short deadline. R3: an area held full raises area_full, naming the party, and leaves a line. R4: the probe's
cookie alone neither takes the probe's places nor spends its codes, nor reads the backlog. R8: a statement is never
taken again at the window's edge, and has one spelling. R9: a credential is looked up off the event loop."""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier.watch import P256_ORDER, STATEMENT_WINDOW, sign_statement
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_final_attack import OTHER, answered, close
from tests.demo.test_verifier_parties import KEY
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.demo.test_verifier_reattack import Running, codes, running, world_of  # noqa: F401 - running: a fixture
from tests.demo.test_verifier_till import enrolled
from tests.engine.helpers import Pki

API, CANTINA, PROBE_HOST = f"api.{DOMAIN}", f"cantina.{DOMAIN}", f"probe.{DOMAIN}"


def answers(running: Running, till: dict[str, str]) -> dict[str, int]:  # noqa: F811
    """What the party's own callers get now: its enrolled till, its API, another party's API."""
    page = {"page": secrets.token_urlsafe(16)[:22]}
    return {
        "till": running.ask(
            "POST", CANTINA, "/till/sessions", page, origin=till["origin"], cookie=till["cookie"]
        ).status_code,
        "api": running.ask("GET", API, "/v1/parties/cantina/state", authorization=f"Bearer {KEY}").status_code,
        "other": running.ask(
            "POST", API, "/v1/parties/biblioteca/requests", {"query": "student-card"}, authorization=f"Bearer {OTHER}"
        ).status_code,  # fmt: skip
    }


# R2: one parse, one value.


def test_a_till_cookie_of_another_spelling_is_refused_before_anything_is_counted(
    running: Running,  # noqa: F811
    node: Node,  # noqa: F811
) -> None:
    """R2: the till's cookie quoted, quoted with an octal escape, with a space before `=`, its name in another case,
    after a comma: each refused at once (400), none held; as the service set it, held at the till's own bound; and
    a complete call with the cookie quoted is no till's (it was 201)."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    name, _, token = till["cookie"].partition("=")
    spellings = [
        f'{name}="{token}"',
        f'{name}="\\{ord(token[0]):03o}{token[1:]}"',
        f"{name} ={token}",
        f"{name.lower()}={token}",
        f"other=1, {name}={token}",
        f"{name}={token}%41",
        f"{name}=",
    ]
    for spelling in spellings:
        held = running.hold(CANTINA, "/till/sessions", [[("Origin", till["origin"]), ("Cookie", spelling)]] * 40)
        still, lines = answered(held)
        close(held)
        assert still == 0 and codes(lines) == {"400": 40}, (spelling, codes(lines))
    plain = running.hold(CANTINA, "/till/sessions", [[("Origin", till["origin"]), ("Cookie", till["cookie"])]] * 40)
    still, _ = answered(plain)
    close(plain)
    assert still <= module.IN_FLIGHT_TILL, still
    quoted = running.ask("POST", CANTINA, "/till/sessions", {"page": secrets.token_urlsafe(16)[:22]},
                         origin=till["origin"], cookie=f'{name}="{token}"')  # fmt: skip
    assert quoted.status_code == 400, quoted.text


def test_an_authorization_header_of_another_form_is_refused_before_anything_is_counted(
    running: Running,  # noqa: F811
) -> None:
    """R2: `BEARER` with two spaces, a tab, two values joined, a quoted key, another scheme, the scheme alone: each
    400 at once, none held. The one form, in any case of its scheme, is the key to both sides."""
    for value in (f"BEARER  {KEY}", f"Bearer\t{KEY}", f"Bearer {KEY}, Bearer x", f'Bearer "{KEY}"', "Basic eDp5",
                  "Bearer", f"Bearer {KEY}!"):  # fmt: skip
        held = running.hold(API, "/v1/parties/cantina/suspend", [[("Authorization", value)]] * 30)
        still, lines = answered(held)
        close(held)
        assert still == 0 and set(codes(lines)) <= {"400"}, (value, codes(lines))
    assert running.ask("GET", API, "/v1/parties/cantina/state", authorization=f"bearer {KEY}").status_code == 200


def test_no_handler_reads_a_credential_but_from_the_one_parse() -> None:
    """R2: outside the one parser (credentials), the module reads no cookie, no Authorization header and no
    Probe-Statement header: every handler takes the credential Bounded found (PRESENTED)."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    parser = inspect.getsource(module.credentials)
    assert source.count(parser) == 1
    rest = source.replace(parser, "")
    for pattern in (
        r"\.cookies\b",
        r"headers\.get\(\s*[\"'](authorization|cookie|probe-statement)",
        r"headers\[\s*[\"'](authorization|cookie|probe-statement)",
        r"==\s*[\"'](authorization|cookie|probe-statement)[\"']",
        r"[\"']probe-statement[\"']",
        r"headers\.get\(\s*STATEMENT_HEADER",
    ):
        assert re.search(pattern, rest, re.IGNORECASE) is None, pattern
    assert rest.count("STATEMENT_HEADER") == 1, "named once, where it is imported"
    assert not re.search(r"for name, value in (scope|request)", rest.replace(inspect.getsource(module.Bounded), ""))


# R1: strangers never starve a party.


@pytest.mark.parametrize("addresses", [24, 100])
def test_strangers_unfinished_enrolments_leave_the_party_s_tills_and_api_answering(
    running: Running,  # noqa: F811
    node: Node,  # noqa: F811
    addresses: int,
) -> None:
    """R1: with an enrolment pending (so that /till/enrol reads a body), `addresses` addresses, two unfinished
    enrolments each, on cantina's host: they hold at most the strangers' part; cantina's enrolled till, its API and
    another party's API answer meanwhile; and each held call is ended within the enrolment body's deadline."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    node.run("till", "add", "cantina", "student-card", "balcão 2")
    made = [[("Origin", f"https://{CANTINA}"), ("X-Forwarded-For", f"203.0.{n // 250}.{n % 250 + 1}")]
            for n in range(addresses) for _ in range(2)]  # fmt: skip
    held = running.hold(CANTINA, "/till/enrol", made)
    began = time.monotonic()
    try:
        still, _ = answered(held)
        # (held for the code's second at most, one a range, and only in the strangers' part: since the fourth
        # attack the party's enrolments are taken only by a code that is pending)
        assert still <= min(module.IN_FLIGHT_SHARE, 256 // 5) // module.IN_FLIGHT_PART, still
        assert answers(running, till) == {"till": 201, "api": 200, "other": 201}
        left, _ = answered(held, wait=max(0.0, module.ENROL_BODY_SECONDS + 1.0 - (time.monotonic() - began)))
        assert left == 0, f"{left} still held past the enrolment body's deadline"
    finally:
        close(held)


def bounded_alone(most: int = 256) -> tuple[module.Bounded, asyncio.Event, list[int]]:
    """Bounded around a route that holds every call until released; the cookie `T…` is cantina's till, the key
    KEY cantina's."""
    release = asyncio.Event()

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        await release.wait()

    def verify(kind: str, area: str, value: str) -> bool:
        return (kind, area, value) in (("till", "cantina", "T" * 43), ("key", "cantina", KEY))

    gate = module.Bounded(inner, most=most, domain=DOMAIN, api_host=API, verify=verify, gauge={})
    return gate, release, []


def scope_of(host: str, address: str, path: str = "/till/sessions", **headers: str) -> dict[str, Any]:
    listed = [(b"host", host.encode())] + [(name.encode(), value.encode()) for name, value in headers.items()]
    return {"type": "http", "method": "POST", "path": path, "headers": listed, "client": (address, 1)}


def test_strangers_hold_a_part_of_an_area_and_the_api_is_an_area_apart() -> None:
    """R1: on cantina's host, strangers from many ranges fill their part (a third of the share) and no more: the
    next stranger is refused (503), cantina's verified till is still admitted, and cantina's API path (another
    area) admits its key however full the host is."""
    gate, release, sent = bounded_alone()

    async def nothing() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        if message["type"] == "http.response.start":
            sent.append(message["status"])

    share = min(module.IN_FLIGHT_SHARE, 256 // 5)
    part = share // module.IN_FLIGHT_PART

    async def run() -> None:
        strangers = [asyncio.create_task(gate(scope_of(CANTINA, f"10.0.{n}.1"), nothing, send)) for n in range(part)]
        await asyncio.sleep(0.05)
        assert gate.held.get("strangers|host:cantina") == part
        await gate(scope_of(CANTINA, "10.9.9.9"), nothing, send)
        assert sent == [503], "a stranger past the strangers' part"
        till = asyncio.create_task(gate(scope_of(CANTINA, "10.9.9.9", cookie=f"__Host-till={'T' * 43}"), nothing, send))
        api = asyncio.create_task(
            gate(scope_of(API, "10.9.9.9", "/v1/parties/cantina/state", authorization=f"Bearer {KEY}"), nothing, send)
        )
        await asyncio.sleep(0.05)
        assert gate.held.get("area|host:cantina") == part + 1 and gate.held.get("area|api:cantina") == 1, gate.held
        release.set()
        await asyncio.gather(*strangers, till, api)

    asyncio.run(run())


# R3: an alert that fires, and a line.


def test_refusals_over_ten_seconds_of_the_window_make_an_area_full_however_far_apart() -> None:
    """R3: three refusals six seconds apart (more than the old five-second gap) are one spell: full; two refusals,
    or refusals all within a few seconds, are not; the spell ends FULL_WINDOW seconds after its last refusal."""
    now = 1000.0
    assert module.full({994: 1, 988: 1, 982: 1}, now)
    assert not module.full({994: 1, 982: 1}, now), "two refusals are no spell"
    assert not module.full({999: 40, 997: 40}, now), "not ten seconds of them"
    assert not module.full({994: 1, 988: 1, 982: 1}, now + module.FULL_WINDOW - 5), "the window has moved on"
    assert not module.full(None, now)


def test_an_area_held_full_raises_area_full_naming_the_party_and_leaves_one_line(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3: Bounded's refusals of cantina's host fill its gauge; the look raises area_full for cantina (to the
    operator), and not listener_full; it ends once the window holds no spell (and its hour is over: FULL_HOLD, here
    none). A hundred refusals leave one log line, which names the area and the bound and no address."""
    from tests.demo.test_verifier_guard import Heard, serving

    monkeypatch.setattr(module, "FULL_HOLD", 0.0)

    client = serving(node, pki, tmp_path, Heard())
    gate = next(m for m in client.app.user_middleware if m.cls is module.Bounded)  # type: ignore[attr-defined]
    gauge = gate.kwargs["gauge"]
    now = int(time.monotonic())
    gauge["host:cantina"] = {now - 12: 3, now - 6: 1, now: 2}
    client.app.state.look()  # type: ignore[attr-defined]
    held = client.app.state.alerts.held()  # type: ignore[attr-defined]
    assert "area_full|cantina" in held and "listener_full|-" not in held, held
    gauge["host:cantina"] = {now - int(module.FULL_WINDOW) - 5: 9}
    client.app.state.look()  # type: ignore[attr-defined]
    assert "area_full|cantina" not in client.app.state.alerts.held()  # type: ignore[attr-defined]

    alone, _, _ = bounded_alone()
    capsys.readouterr()
    for number in range(100):
        alone.refused("strangers|host:cantina", "host:cantina")
        alone.refused(f"range|203.0.113.{number}/32", "host:cantina")
    said = capsys.readouterr()
    lines = [line for line in (said.out + said.err).splitlines() if "busy:" in line]
    assert len(lines) == 1 and "host:cantina" in lines[0] and "strangers' part" in lines[0], lines
    assert "203.0.113" not in said.out + said.err
    assert sum(alone.gauge["host:cantina"].values()) == 100, "only the area's own bound fills its gauge"


# R4: the probe's cookie alone.


def test_the_probe_s_cookie_alone_takes_none_of_its_places_and_spends_none_of_its_codes(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4: whoever holds the probe's till cookie alone holds eight unfinished /till/sessions: at most the places of
    others on the probe's host, and the probe's signed /till/probe is answered meanwhile; it then asks for forty
    codes with the cookie: the probe's round right after still measures the service."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    served = Running(world.app, lifespan="off")
    try:
        prober = world.probe()
        assert prober.round()["accept"]
        token = (world.folder / probe.TOKEN_FILE).read_text().strip()
        cookie = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
        thief = served.hold(PROBE_HOST, "/till/sessions", [list(cookie.items())] * 8)
        still, _ = answered(thief)
        assert still <= module.IN_FLIGHT_PROBE_OTHERS, still
        raw, signed = probe.till_signed(world.config, "/till/probe", {"wrong_yes": False}, cookie)
        call = httpx.post(f"http://127.0.0.1:{served.port}/till/probe", content=raw,
                          headers={"host": PROBE_HOST} | signed, timeout=10)  # fmt: skip
        close(thief)
        assert call.status_code == 200 and call.json()["stopped"] is False, call.text
    finally:
        served.stop()
    now[0] += 60
    asked = [
        world.web.post(
            f"{world.config.host}/till/sessions", json={"page": secrets.token_urlsafe(16)[:22]}, headers=cookie
        ).status_code  # fmt: skip
        for _ in range(40)
    ]
    assert asked.count(429) >= 20, asked
    found = prober.round()
    assert found["accept"] and found["refuse"], found


def test_the_probe_s_cookie_alone_reads_nothing_and_has_a_rate_of_its_own(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4: /till/probe with the cookie alone is told neither the backlog nor `stopped`, and past its own rate is
    refused (429); the probe's signed call is still answered in full."""
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    first = world.web.post(url, json={}, headers=own)
    assert first.status_code == 200 and "undelivered" not in first.json() and "stopped" not in first.json()
    statuses = [world.web.post(url, json={}, headers=own).status_code for _ in range(60)]
    assert statuses.count(429) >= 40, statuses
    signed = world.stated({})
    assert signed.status_code == 200 and signed.json()["stopped"] is False and "undelivered" in signed.json()


# R8: the statement's edges and its one spelling.


def test_a_statement_dated_ahead_is_never_taken_again_at_the_window_s_edge(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R8: a statement dated STATEMENT_WINDOW ahead, taken once, replayed at each instant up to and past the last
    one the window could take it: never taken again (it was taken again at exactly twice the window)."""
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    now[0] = float(int(now[0]))
    key = probe._load_key(world.folder / probe.STATEMENT_KEY)
    raw = json.dumps({"second_host_logins": [f"{secrets.token_hex(16)} {int(now[0])}"]}).encode()
    header = sign_statement(key, PROBE_HOST, raw, now[0] + STATEMENT_WINDOW)
    headers = own | {"Content-Type": "application/json", "Probe-Statement": header}

    def result() -> str:
        return str(world.web.post(url, content=raw, headers=headers).json()["second_host_logins"][0][1])

    began = now[0]
    assert result() == "taken"
    for after in (1, 300, 599, 599.999, 600, 600.001, 601):
        now[0] = began + after
        assert result() == "unsigned", after


def test_a_statement_has_one_spelling(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R8: the other s of a valid signature (its upper half), and base64url with other spare bits in its last
    character, are refused; the statement in its one spelling is then still taken."""
    world, now, own, url = world_of(issued, node, pki, tmp_path, monkeypatch)
    key = probe._load_key(world.folder / probe.STATEMENT_KEY)

    def sent(raw: bytes, header: str) -> str:
        answer = world.web.post(url, content=raw, headers=own | {"Content-Type": "application/json",
                                "Probe-Statement": header})  # fmt: skip
        return str(answer.json()["second_host_logins"][0][1])

    raw = json.dumps({"second_host_logins": [f"{secrets.token_hex(16)} {int(now[0])}"]}).encode()
    header = sign_statement(key, PROBE_HOST, raw, now[0])
    head, _, text = header.rpartition("s=")
    signature = base64.urlsafe_b64decode(text + "==")
    s = int.from_bytes(signature[32:], "big")
    assert s <= P256_ORDER // 2, "the probe signs in the lower half"
    upper = signature[:32] + (P256_ORDER - s).to_bytes(32, "big")
    assert sent(raw, head + "s=" + base64.urlsafe_b64encode(upper).decode().rstrip("=")) == "unsigned"
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(text[-1])
    loose = header[:-1] + alphabet[(last & ~0xF) | ((last + 1) & 0xF)]
    assert sent(raw, loose) == "unsigned"
    assert sent(raw, header) == "taken"


# R9: off the event loop.


def test_a_till_s_cookie_is_looked_up_off_the_event_loop(running: Running, node: Node) -> None:  # noqa: F811
    """R9: another thread holds a store transaction for a second while a till calls: the lookup of its cookie
    waits in a worker thread, and /healthz is answered meanwhile (it waited the whole second)."""
    _, till = enrolled(node, running.client)  # type: ignore[attr-defined]
    store = running.client.app.state.guard.store  # type: ignore[attr-defined]
    holding = threading.Event()

    def writer() -> None:
        with store.atomic():
            store.put("round3", "held", 1, 5)
            holding.set()
            time.sleep(1.0)

    job = threading.Thread(target=writer)
    job.start()
    holding.wait(5)
    caller = threading.Thread(
        target=lambda: running.ask(
            "POST", CANTINA, "/till/sessions", {"page": "C" * 22}, origin=till["origin"], cookie=till["cookie"]
        )  # fmt: skip
    )
    caller.start()
    time.sleep(0.1)
    began = time.monotonic()
    with socket.create_connection(("127.0.0.1", running.port), timeout=5) as held:
        held.sendall(f"GET /healthz HTTP/1.1\r\nHost: {API}\r\nConnection: close\r\n\r\n".encode())
        first = held.recv(4096).split(b"\r\n", 1)[0]
    took = time.monotonic() - began
    job.join()
    caller.join()
    assert first.split(b" ")[1] == b"200" and took < 0.5, (first, took)
