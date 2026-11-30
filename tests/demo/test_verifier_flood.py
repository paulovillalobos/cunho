"""What an outsider can make the verifier write (pentest 1, api 1 and 2): nothing a request names reaches the store
before its form is checked, a client that hangs up costs nothing, an error of ours is one short line and one
alert, and the same line said again is counted, not written again; so the process's log, which the container keeps
to 30 MB, cannot be rotated away from outside. The floods are the tester's own, sent as ASGI messages to the
application, as the server in front of it would pass them; what the process writes is measured in bytes."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import cunho_verifier.app as module
from cunho_verifier.watch import Lines
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_parties import KEY, bearer
from tests.demo.test_verifier_pilot import API, CANTINA, a_healthy_node, deployed, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_till import OWN, PAGE, code_for, cookie, enrolled, poll
from tests.demo.test_verifier_watch import Hooks
from tests.engine.helpers import Pki

HOST = f"cantina.{DOMAIN}"
ENROL_HEADERS = {"host": HOST, "origin": f"https://{HOST}", "content-type": "application/json"}


class Sent:
    """One request as the server passes it to the application: its answer, and what the application raised to the
    server (which the server would then write out, traceback and all)."""

    def __init__(self) -> None:
        self.status: int | None = None
        self.body = b""
        self.raised: BaseException | None = None


async def send_one(
    app: Any, method: str, path: str, headers: dict[str, str], body: bytes, *, hang_up: bool = False, address: str
) -> Sent:
    """A request from address; with hang_up, the client announces the whole body, sends part of it and goes."""
    sent = Sent()
    announced = len(body) * (4 if hang_up else 1)
    raw = [(name.lower().encode(), value.encode("latin-1")) for name, value in headers.items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [*raw, (b"content-length", str(announced).encode())],
        "client": (address, 50000),
        "server": ("127.0.0.1", 8000),
    }
    messages = [{"type": "http.request", "body": body, "more_body": hang_up}]
    if hang_up:
        messages.append({"type": "http.disconnect"})

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        await asyncio.sleep(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            sent.status = message["status"]
        elif message["type"] == "http.response.body":
            sent.body += message.get("body", b"")

    try:
        await app(scope, receive, send)
    except BaseException as exc:  # noqa: BLE001 - what reaches the server is what is measured
        sent.raised = exc
    return sent


def flood(app: Any, requests: list[tuple[str, str, dict[str, str], bytes, bool, str]]) -> list[Sent]:
    async def run() -> list[Sent]:
        return [
            await send_one(app, method, path, headers, body, hang_up=hang_up, address=address)
            for method, path, headers, body, hang_up, address in requests
        ]

    return asyncio.run(run())


def addresses(count: int) -> Iterator[str]:
    for number in range(count):
        yield f"10.77.{number // 250}.{number % 250 + 1}"


def test_what_a_request_names_is_checked_for_its_form_before_the_store(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A code, an id, a handle or a secret that is not of the form the verifier makes is unknown, and never
    reaches the store: a lone surrogate (valid JSON, and no text SQLite can take) is a 404 like any other wrong
    code, not an error of ours (the tester's (a) and (c))."""
    client = deployed(node, pki, tmp_path)
    capsys.readouterr()
    lone = '{"code": "\\ud800.x"}'
    assert client.post("/till/enrol", content=lone, headers=OWN | {"content-type": "application/json"}).status_code in (
        400,
        404,
    )
    for code in ("é" * 16 + ".x", "0" * 16 + "." + "A" * 42, "0" * 16 + ".", "x" * 500):
        assert client.post("/till/enrol", json={"code": code}, headers=OWN).status_code == 404
    _, till = enrolled(node, client)
    made = code_for(client, till)
    for named in ({"id": "\ud800", "secret": made["secret"]}, {"id": made["id"], "secret": "\ud800"}):
        body = json.dumps(named)
        for call in ("/till/poll", "/till/ack"):
            answer = client.post(call, content=body, headers=till | {"content-type": "application/json"})
            assert answer.status_code in (400, 404), (call, named)
    assert poll(client, till, made | {"id": "x" * 22 + "="}).status_code == 404
    assert client.post("/till/sessions", json={"page": PAGE, "rotate": "é" * 22}, headers=till).status_code == 404
    # A till cookie not of the one form the service sets is refused before anything is counted (R2 of the third
    # attack: the count and the handler read one value).
    assert client.post("/till/sessions", json={"page": PAGE}, headers=OWN | cookie("!" * 43)).status_code == 400
    latin = ENROL_HEADERS | {"cookie": f"{module.TILL_COOKIE}={'é' * 43}"}  # (sent as latin-1, as a header may be)
    page = json.dumps({"page": PAGE}).encode()
    (strange,) = flood(client.app, [("POST", "/till/sessions", latin, page, False, "10.1.1.1")])
    assert strange.status == 400 and strange.raised is None
    for wrong in ("x" * 22 + "é", "a.b", "a" * 300):
        assert client.get(f"/v1/parties/cantina/requests/{wrong}", headers=bearer(KEY) | API).status_code == 404
        assert client.get(f"/request/{wrong}", headers=CANTINA).status_code == 404
    assert "Traceback" not in capsys.readouterr().err


def test_a_client_that_hangs_up_halfway_is_gone_and_nothing_of_ours_failed(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A body announced and cut short, on the wallet's endpoint of a live session, an enrolment, a till's call and a
    party's start (the tester's (b) and api 2): a quiet 400, nothing raised to the server, no line, no hint, and no
    hint_internal, which is for errors of ours alone."""
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    _, till = enrolled(node, client)
    node.run("till", "add", "cantina", "student-card", "balcão 2")  # (an enrolment pending: /till/enrol reads a body)
    made = code_for(client, till)
    client.get(f"/request/{made['id']}", headers=CANTINA)
    capsys.readouterr()
    requests = [
        (
            "POST",
            f"/response/{made['id']}",
            CANTINA | {"content-type": "application/x-www-form-urlencoded"},
            b"response=abc",
            True,
            "10.55.0.1",
        ),
        ("POST", "/till/enrol", ENROL_HEADERS, b'{"code": "', True, "10.56.0.1"),
        ("POST", "/till/sessions", till | {"content-type": "application/json"}, b'{"page": ', True, "10.56.0.2"),
        ("POST", "/v1/parties/cantina/requests", API | bearer(KEY), b'{"query": ', True, "10.56.0.3"),
    ]
    for sent in flood(client.app, requests * 3):
        assert sent.raised is None and sent.status == 400
    client.app.state.look()  # type: ignore[attr-defined]
    assert capsys.readouterr().err == ""
    assert client.app.state.alerts.held() == set()  # type: ignore[attr-defined]
    assert poll(client, till, made).json() == {"state": "fetched", "hints": 0, "ours": 0, "unlisted": 0}


def test_the_tester_s_floods_write_nothing_to_the_log(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """t05 (an enrolment code with a lone surrogate, 120 from each of 50 addresses: 33 MB of tracebacks before)
    and t13 (6000 enrolments cut short from as many addresses: 28 MB before). Now each is a refusal that writes
    nothing, and the server is given nothing to write either."""
    client = deployed(node, pki, tmp_path)
    capsys.readouterr()
    surrogates = [
        ("POST", "/till/enrol", ENROL_HEADERS, b'{"code": "\\ud800.x"}', False, address)
        for address in addresses(50)
        for _ in range(120)
    ]
    cut_short = [("POST", "/till/enrol", ENROL_HEADERS, b'{"code": "', True, address) for address in addresses(6000)]
    statuses: dict[Any, int] = {}
    for sent in flood(client.app, surrogates + cut_short):
        statuses[sent.raised or sent.status] = statuses.get(sent.raised or sent.status, 0) + 1
    written = capsys.readouterr().err.encode()
    assert set(statuses) <= {400, 404, 429} and len(written) == 0, (statuses, written[:300])


def test_an_error_of_ours_is_one_short_line_one_alert_and_a_fixed_answer(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A crash nobody foresaw, on a path anyone can reach (here the store fails under an enrolment): every request
    gets 500 with the same small body, the server is given no exception to write out, the log gets one line
    however many requests there are, and the operator one alert, internal_error, held while they last."""
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    node.run("till", "add", "cantina", "student-card", "balcão 2")  # (an enrolment pending: /till/enrol reads a body)
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    real = store.get

    def failing(namespace: str, key: str) -> Any:
        if namespace == "enrol":
            raise RuntimeError("the store failed, and its message quotes " + key)
        return real(namespace, key)

    monkeypatch.setattr(store, "get", failing)
    capsys.readouterr()
    code = "0123456789abcdef." + "A" * 43
    body = json.dumps({"code": code}).encode()
    sent = flood(client.app, [("POST", "/till/enrol", ENROL_HEADERS, body, False, a) for a in addresses(3000)])
    assert {s.status for s in sent} == {500} and {s.raised for s in sent} == {None}
    assert {s.body for s in sent} == {b'{"error":"internal_error"}'}
    client.app.state.look()  # type: ignore[attr-defined]
    written = capsys.readouterr().err
    assert len(written.encode()) < 300, written
    assert written.count("\n") == 2 and "RuntimeError at" in written and "AAAA" not in written
    assert "start internal_error -" in [line.split(" api.")[0] for _, line in hooks.got]
    assert "internal_error|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]


def test_a_line_said_again_within_a_minute_is_counted_not_written() -> None:
    """The log's own bound: the first time a line is said it is written, and the same line again within the minute
    only counted; once the minute has passed the count is written in one line. More different lines than are
    counted at once are counted in all."""
    written: list[str] = []
    now = [0.0]
    lines = Lines(written.append, lambda: now[0], window=60, most=3)
    for _ in range(5000):
        lines.say("canteen: hint: malformed")
    assert written == ["canteen: hint: malformed"]
    now[0] = 61
    lines.flush()
    assert written[1:] == ["canteen: hint: malformed (and 4999 times more in the 60 seconds after it)"]
    for number in range(10):
        lines.say(f"line {number}")
    assert written[2:] == ["line 0", "line 1", "line 2"]
    now[0] = 200
    lines.say("line 0")
    assert written[5:] == ["verifier: 7 more lines were counted and not written (too many different lines)", "line 0"]


def test_the_verifier_writes_its_log_through_the_bound(capsys: pytest.CaptureFixture[str]) -> None:
    for _ in range(100):
        module.log("a response could not be taken (RuntimeError at store.py:1)")
    assert capsys.readouterr().err.count("\n") == 1


def test_the_catch_all_lets_a_cancellation_through_and_does_not_answer_twice(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unexpected: a cancellation (the server ending the request) is not an error of ours and goes on as it was; an
    error after the answer has begun writes its one line and sends no second answer."""
    said: list[BaseException] = []

    async def told(exc: BaseException) -> None:
        said.append(exc)

    async def cancelled(scope: Any, receive: Any, send: Any) -> None:
        raise asyncio.CancelledError

    async def half(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RuntimeError("after the answer began")

    async def run(app: Any) -> tuple[list[dict[str, Any]], BaseException | None]:
        sent: list[dict[str, Any]] = []

        async def send(message: Any) -> None:
            sent.append(message)

        async def receive() -> Any:
            return {"type": "http.disconnect"}

        try:
            await module.Unexpected(app, told)({"type": "http"}, receive, send)
        except BaseException as exc:  # noqa: BLE001
            return sent, exc
        return sent, None

    sent, raised = asyncio.run(run(cancelled))
    assert isinstance(raised, asyncio.CancelledError) and sent == [] and said == []
    sent, raised = asyncio.run(run(half))
    assert raised is None and [message["type"] for message in sent] == ["http.response.start"]
    assert len(said) == 1 and isinstance(said[0], RuntimeError)
