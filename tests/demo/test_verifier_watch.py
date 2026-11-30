"""What tells the operator that the verifier needs him (src/cunho_verifier/watch.py and its wiring in app.py):
readiness, the alert rules and their two channels, the failure share, the clock, the watchdog, the counters."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.parties as parties_module
import cunho_verifier.watch as watch
from cunho.errors import ConfigError
from cunho.store import MemoryStore
from cunho_verifier.guard import Limits
from cunho_verifier.watch import Alerts, Channel, Shares, Watchdog, clock_synchronised, load_channels, started
from eudi_probe import jwe
from tests.demo.test_verifier import FORM, VCT, Issued, issued, resigned  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_parties import (
    CLAIMS,
    KEY,
    LIST,
    answer,
    bearer,
    crafted,
    party,
    write_parties,
)
from tests.demo.test_verifier_processes import free_port
from tests.engine.helpers import Pki

TWO = [
    {"url": "https://hooks.one.example/a/secret-in-the-url"},
    {
        "url": "https://alerts.two.example/b",
        "bearer": "bearer-of-two",
        "content_type": "application/json",
        "body": '{"t":"{line}"}',
    },
]


@pytest.fixture(autouse=True)
def a_healthy_node(monkeypatch: pytest.MonkeyPatch) -> None:
    """The machine the tests run on is not the node: its disk is taken to have room and its clock to be
    synchronised, unless a test says otherwise."""
    monkeypatch.setattr(module.shutil, "disk_usage", lambda path: SimpleNamespace(total=100, used=50, free=50))
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)


def channels_file(tmp_path: Path, listed: Any = TWO) -> Path:
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(listed))
    return path


def test_the_two_channels_are_at_different_providers(tmp_path: Path) -> None:
    one, two = load_channels(channels_file(tmp_path))
    assert one == Channel("https://hooks.one.example/a/secret-in-the-url")
    assert one.render("start rule - d t") == b"start rule - d t"
    # In a JSON body the line is written as the content of a JSON string: no line breaks out of the template.
    assert json.loads(two.render('start "rule"\n- d t')) == {"t": 'start "rule"\n- d t'}
    wrong = [
        TWO[:1],
        [*TWO, TWO[0]],
        [TWO[0], {"url": "https://other.one.example/b"}],  # the same provider under another host name
        [TWO[0], {"url": "http://alerts.two.example/b"}],
        [TWO[0], {"url": "https://alerts.two.example/b", "token": "x"}],
        [TWO[0], {"url": "https://alerts.two.example/b", "body": "no line here"}],
        [TWO[0], {"url": "https://alerts.two.example/b", "content_type": "text/html"}],
        [TWO[0], {"url": "https://alerts.two.example/b", "bearer": "a\r\nb"}],
        [TWO[0], {"url": "https://alerts.two.example/b", "bearer": "senha-€"}],  # a header carries ASCII only
        [TWO[0], {"url": "https://hooks.one.example./b"}],  # the same host, with a dot after it
        [TWO[0], {"url": "https://user:secret@alerts.two.example/b"}],
        [TWO[0], {"url": "https://alerts.two.example:99999/b"}],
        [TWO[0], {"url": "https://alerts.two.example/a b"}],
        [TWO[0], {"url": "https://[bad"}],
        [TWO[0], {"url": "https://10.0.0.7/b"}],  # a provider is named, never an address
        [TWO[0], {"url": "https://localhost/b"}],
        [TWO[0], {"url": 7}],
        {"url": "https://alerts.two.example/b"},
    ]
    for listed in wrong:
        with pytest.raises(ConfigError):
            load_channels(channels_file(tmp_path, listed))
    with pytest.raises(ConfigError, match="JSON"):
        load_channels(tmp_path / "nowhere.json")


class Hooks:
    """The two channels as the tests see them: what each received, and whether each answers now."""

    def __init__(self) -> None:
        self.got: list[tuple[str, str]] = []
        self.up = {"one": True, "two": True}

    def send(self, channel: Channel, body: bytes) -> bool:
        name = "one" if "one.example" in channel.url else "two"
        if self.up[name]:
            self.got.append((name, body.decode()))
        return self.up[name]

    def lines(self, name: str = "one") -> list[str]:
        return [line for channel, line in self.got if channel == name]


def alerts_on(store: MemoryStore, hooks: Hooks) -> Alerts:
    plain = [Channel("https://hooks.one.example/a"), Channel("https://alerts.two.example/b")]
    return Alerts(store, plain, hooks.send, "verifier.test")


def test_a_rule_is_sent_once_when_it_starts_and_once_when_it_stops() -> None:
    """To both channels, as one line that names the rule and the party; saying again what is already so sends
    nothing; and a restart neither repeats nor loses an alert, because what holds is in the store."""
    store, hooks = MemoryStore(), Hooks()
    alerts = alerts_on(store, hooks)
    at = 1_800_000_000.0
    alerts.hold("clock_unsynchronised", None, False, at)
    alerts.run(at)
    assert hooks.got == [] and alerts.undelivered() == 0, "a rule that never held says nothing"
    for _ in range(3):
        alerts.hold("sweep_stalled", None, True, at)
        alerts.hold("failure_share_high", "cantina", True, at)
    assert alerts.undelivered() == 2
    alerts.run(at)
    assert (
        sorted(hooks.lines("one"))
        == sorted(hooks.lines("two"))
        == [
            "start failure_share_high cantina verifier.test 2027-01-15T08:00:00Z",
            "start sweep_stalled - verifier.test 2027-01-15T08:00:00Z",
        ]
    )
    assert alerts.undelivered() == 0 and alerts.held() == {"sweep_stalled|-", "failure_share_high|cantina"}
    # Another process, or this one after a restart: it knows what holds, and sends nothing again.
    again = alerts_on(store, hooks)
    again.hold("sweep_stalled", None, True, at + 5)
    again.run(at + 5)
    assert len(hooks.got) == 4
    again.hold("sweep_stalled", None, False, at + 60)
    again.run(at + 60)
    assert hooks.lines("one")[-1] == "stop sweep_stalled - verifier.test 2027-01-15T08:01:00Z"
    assert again.held() == {"failure_share_high|cantina"} and store.get("alert", "sweep_stalled|-") is None


def test_an_alert_that_did_not_arrive_is_tried_again_and_counted() -> None:
    """To the channel it has not reached, and to that one only: at once, then 6, 12 and 24 seconds apart, then
    every minute. A channel that is down holds nothing back from the other; and when it returns it is told where
    things stand, not every change it missed."""
    store, hooks = MemoryStore(), Hooks()
    alerts = alerts_on(store, hooks)
    at = 1_800_000_000.0
    hooks.up["two"] = False
    alerts.hold("disk_low", None, True, at)
    waits, now = [], at
    for _ in range(6):
        alerts.run(now)
        row = store.get("alert", "disk_low|-")
        assert isinstance(row, dict)
        due = row["channels"][alerts._ids[1]]["next"]  # noqa: SLF001 - when the second channel is tried again
        waits.append(round(due - now))
        alerts.run(now + 1)  # not due yet: nothing is sent
        now = due
    assert waits == [6, 12, 24, 60, 60, 60]
    assert hooks.lines("one") == ["start disk_low - verifier.test 2027-01-15T08:00:00Z"], "once to the one that works"
    assert hooks.lines("two") == [] and alerts.undelivered() == 1
    # The rule stops while one channel is still down: the other hears of it at once.
    alerts.hold("disk_low", None, False, now)
    alerts.run(now)
    assert [line.split()[0] for line in hooks.lines("one")] == ["start", "stop"]
    assert hooks.lines("two") == [] and alerts.undelivered() == 2 and alerts.held() == set()
    # The channel that was down comes back: it is told what it missed, in order, each with its own time.
    hooks.up["two"] = True
    alerts.run(now + 60)
    assert hooks.lines("two") == [
        "start disk_low - verifier.test 2027-01-15T08:00:00Z",
        f"stop disk_low - verifier.test {dt.datetime.fromtimestamp(now, dt.UTC):%Y-%m-%dT%H:%M:%SZ}",
    ]
    assert alerts.undelivered() == 0 and store.items("alert") == []
    # A channel that took the message but said it had not (it answered too late): the message is sent again, and
    # the stop that follows reaches it too. It may hear a thing twice; it is never left with a rule that stopped.
    took: list[str] = []

    def says_no(channel: Channel, body: bytes) -> bool:
        took.append(body.decode())
        return False

    def says_yes(channel: Channel, body: bytes) -> bool:
        took.append(body.decode())
        return True

    late = Alerts(store, [Channel("https://hooks.one.example/a")], says_no, "v")
    late.hold("disk_low", None, True, at)
    late.run(at)
    late.hold("disk_low", None, False, at + 3)
    late.run(at + 3)
    assert [line.split()[0] for line in took] == ["start"] and late.undelivered() == 2
    answering = Alerts(store, late.channels, says_yes, "v")
    answering.run(at + 6)
    assert [line.split()[0] for line in took] == ["start", "start", "stop"] and store.items("alert") == []
    # Both channels unreachable while something happens and is over (a restart nobody announced, ten minutes of
    # no way out): nothing is forgotten, and both hear of it when there is a way out again.
    hooks.up = {"one": False, "two": False}
    hooks.got.clear()
    alerts.hold("restart_unannounced", None, True, at)
    alerts.run(at)
    alerts.hold("restart_unannounced", None, False, at + 600)
    alerts.run(at + 600)
    assert hooks.got == [] and alerts.undelivered() == 2
    hooks.up = {"one": True, "two": True}
    alerts.run(at + 700)
    assert (
        [line.split()[0] for line in hooks.lines("one")]
        == ["start", "stop"]
        == [line.split()[0] for line in hooks.lines("two")]
    )
    assert alerts.undelivered() == 0 and store.items("alert") == []
    # A rule that flaps for hours while one channel is down: that channel skips the oldest pairs once it is twenty
    # behind, and is still told in the end what is so.
    hooks.up["two"] = False
    hooks.got.clear()
    for n in range(41):
        alerts.hold("sweep_stalled", None, n % 2 == 0, at + 1000 + n)
        alerts.run(at + 1000 + n)
    row = store.get("alert", "sweep_stalled|-")
    assert isinstance(row, dict) and len(row["queue"]) <= watch.QUEUE_MOST and len(hooks.lines("one")) == 41
    hooks.up["two"] = True
    alerts.run(at + 2000)
    heard = [line.split()[0] for line in hooks.lines("two")]
    assert heard[-1] == "start" and len(heard) % 2 == 1 and len(heard) <= watch.QUEUE_MOST
    assert alerts.undelivered() == 0 and alerts.held() == {"sweep_stalled|-"}
    # Rows somebody damaged stop nothing else, are not an error for whoever asks what is owed, and are forgotten,
    # once: a number that is no number, a queue that is no queue, a channel further on than there are messages, a
    # message without its time, a count below nothing.
    one = alerts._ids[0]  # noqa: SLF001
    damaged = [
        {"holds": True, "queue": "not a list"},
        {"holds": True, "base": float("inf"), "queue": []},
        {"holds": True, "queue": [], "channels": {one: {"done": float("inf")}}},
        {"holds": True, "queue": [{"kind": "start", "at": at}], "channels": {one: {"done": 100}}},
        {"holds": True, "queue": [{"kind": "start"}], "channels": {one: {"done": 0}}},
        {"holds": True, "queue": [{"kind": "start", "at": 1e300}], "channels": {one: {"done": 0, "tries": -10}}},
        {"holds": True, "queue": [{"kind": "start", "at": at}], "until": "soon"},
        {"holds": True, "queue": [{"kind": "restart", "at": at}]},
        ["not", "a", "row"],
    ]
    for number, value in enumerate(damaged):
        store.put("alert", f"aaa-damaged-{number}|-", value, None)
    assert alerts.undelivered() == len(damaged)
    alerts.hold("disk_low", None, True, at + 3000)
    alerts.run(at + 3000)
    assert hooks.lines("one")[-1].startswith("start disk_low") and hooks.lines("two")[-1].startswith("start disk_low")
    assert [key for key, _ in store.items("alert") if "damaged" in key] == [] and alerts.undelivered() == 0
    alerts.event("aaa-damaged-0", None)  # a rule whose row was damaged starts anew like any other
    for rule in ("disk_low", "sweep_stalled", "aaa-damaged-0"):
        alerts.hold(rule, None, False, at + 3100)
    alerts.run(at + 3100)
    assert store.items("alert") == []


def test_the_channels_file_may_change_and_a_wrong_clock_locks_no_channel_out() -> None:
    """A channel's place in the file means nothing: swapped, each still gets what it has not had and nothing
    twice. A channel added while a rule holds is told so, and later that it stopped. And a next try written while
    the clock was a day ahead does not keep a channel waiting a day."""
    store, hooks, at = MemoryStore(), Hooks(), 1_800_000_000.0
    one, two = Channel("https://hooks.one.example/a"), Channel("https://alerts.two.example/b")
    alerts = Alerts(store, [one, two], hooks.send, "verifier.test")
    hooks.up["one"] = False
    alerts.hold("disk_low", None, True, at)
    alerts.run(at)
    alerts.hold("disk_low", None, False, at + 5)
    alerts.run(at + 5)
    assert [line.split()[0] for line in hooks.lines("two")] == ["start", "stop"] and hooks.lines("one") == []
    hooks.up["one"] = True
    swapped = Alerts(store, [two, one], hooks.send, "verifier.test")  # the operator turned the file around
    swapped.run(at + 100)
    assert [line.split()[0] for line in hooks.lines("one")] == ["start", "stop"]
    assert len(hooks.lines("two")) == 2 and swapped.undelivered() == 0 and store.items("alert") == []
    # No channels yet, and a rule starts to hold; then the alerts file is written.
    hooks.got.clear()
    silent = Alerts(store, [], hooks.send, "verifier.test")
    silent.hold("clock_unsynchronised", None, True, at)
    silent.run(at)
    assert silent.undelivered() == 0
    with_channels = Alerts(store, [one, two], hooks.send, "verifier.test")
    assert with_channels.undelivered() == 1
    with_channels.run(at + 50)
    with_channels.run(at + 51)
    assert (
        hooks.lines("one") == hooks.lines("two") == ["start clock_unsynchronised - verifier.test 2027-01-15T08:00:00Z"]
    )
    with_channels.hold("clock_unsynchronised", None, False, at + 60)
    with_channels.run(at + 60)
    assert [line.split()[0] for line in hooks.lines("one")] == ["start", "stop"] and store.items("alert") == []
    # The clock is a day ahead when a delivery fails; then it is put right.
    hooks.got.clear()
    hooks.up["one"] = False
    alerts.hold("clock_unsynchronised", None, True, at + 86400)
    alerts.run(at + 86400)
    hooks.up["one"] = True
    alerts.run(at + 100)
    assert [line.split()[0] for line in hooks.lines("one")] == ["start"], "not kept waiting for a day"
    alerts.hold("clock_unsynchronised", None, False, at + 200)
    alerts.run(at + 200)
    assert store.items("alert") == []

    # Two looks at the same moment (two processes over one store): the alert is sent by one of them only.
    twice, counted = MemoryStore(), Hooks()
    first, second = alerts_on(twice, counted), alerts_on(twice, counted)
    first.hold("disk_low", None, True, at)
    barrier = threading.Barrier(2)

    def look(alerts: Alerts) -> None:
        barrier.wait()
        alerts.run(at)

    threads = [threading.Thread(target=look, args=(each,)) for each in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(counted.lines("one")) == len(counted.lines("two")) == 1

    # A channel that raises is a channel that did not answer.
    def broken(channel: Channel, body: bytes) -> bool:
        raise OSError("no route")

    failing = Alerts(store, [Channel("https://hooks.one.example/a")], broken, "verifier.test")
    failing.hold("disk_low", None, True, at)
    failing.run(at)
    assert failing.undelivered() == 1
    # Without channels an alert is a line in the log, and nothing is owed.
    silent = Alerts(MemoryStore(), [], hooks.send, "verifier.test")
    silent.hold("disk_low", None, True, at)
    silent.run(at)
    assert silent.undelivered() == 0 and silent.held() == {"disk_low|-"}


def test_a_rule_about_an_event_holds_for_ten_minutes_after_the_last(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1_800_000_000.0]
    monkeypatch.setattr(watch.time, "time", lambda: clock[0])
    store, hooks = MemoryStore(), Hooks()
    alerts = alerts_on(store, hooks)
    alerts.event("hint_internal", "cantina")
    alerts.run()
    clock[0] += 500
    alerts.event("hint_internal", "cantina")  # again within the ten minutes: no second start, and it holds on
    alerts.run()
    clock[0] += 599
    alerts.run()
    assert len(hooks.lines()) == 1 and alerts.held() == {"hint_internal|cantina"}
    clock[0] += 2
    alerts.run()
    assert [line.split()[0] for line in hooks.lines()] == ["start", "stop"]
    # A rule a stranger can trigger: once an hour, however often it happens.
    for _ in range(5):
        alerts.event("issuer_not_listed", "cantina", 3600, False)
        clock[0] += 700
        alerts.run()
    assert [line.split()[:2] for line in hooks.lines()][2:] == [["start", "issuer_not_listed"]]
    clock[0] += 200
    alerts.run()
    assert hooks.lines()[-1].startswith("stop issuer_not_listed cantina")


def test_the_failure_share_of_a_party() -> None:
    """Sessions that ended as try again or met an error of ours, among those some wallet fetched, over ten minutes:
    above five in a hundred it is high, but only once twenty were fetched."""
    shares, at = Shares(), 1_800_000_000.0
    for n in range(19):
        shares.note("cantina", "fetched", at + n)
    shares.note("cantina", "try_again", at + 20)
    shares.note("cantina", "first_internal", at + 21)
    shares.note("cantina", "accepted", at + 22)  # not a failure, and not a fetch
    shares.note(None, "fetched", at)
    assert shares.high(at + 30) == {"cantina": False}, "nineteen fetched say nothing yet"
    shares.note("cantina", "fetched", at + 31)
    assert shares.high(at + 32) == {"cantina": True}, "two in twenty"
    for n in range(20):
        shares.note("cantina", "fetched", at + 40 + n)
    assert shares.high(at + 70) == {"cantina": False}, "two in forty"
    assert shares.high(at + 700) == {"cantina": False}, "and after ten minutes it is forgotten"


def test_the_clock_the_watchdog_and_the_kind_of_start(tmp_path: Path) -> None:
    note = tmp_path / "clock"
    assert clock_synchronised(note) is False, "no note: not known to be synchronised"
    note.write_text("synchronised\n")
    assert clock_synchronised(note) is True
    assert clock_synchronised(note, time.time() + watch.CLOCK_FILE_AGE + 5) is False, "a note nobody refreshes"
    note.write_text("unsynchronised\n")
    assert clock_synchronised(note) is False
    if not sys.platform.startswith("linux"):
        assert clock_synchronised() is None, "where the kernel cannot be asked, the deployment names a note"
    else:
        assert clock_synchronised() in (True, False, None)
    # The watchdog: while the loop beats nothing happens; once it stands still, a mark is left and the process ended.
    ended: list[bool] = []
    watchdog = Watchdog(tmp_path, lambda: ended.append(True), limit=0.05)
    watchdog.beat()
    assert watchdog.check() is False and not watchdog.mark.exists()
    time.sleep(0.08)
    # Seen standing once, it is looked at again before anything is ended: a process that was frozen whole (a paused
    # container) may wake its watchdog before its loop.
    assert watchdog.check() is False and ended == []
    watchdog.beat()
    assert watchdog.check() is False
    time.sleep(0.08)
    assert watchdog.check() is False and watchdog.check() is True
    assert ended == [True] and watchdog.mark.exists()
    # The next start is told from a deploy by the marks, which are taken away.
    assert started(tmp_path) == "restart_by_watchdog" and not watchdog.mark.exists()
    assert started(tmp_path) == "restart_unannounced"
    (tmp_path / "watchdog").write_text("")
    assert started(tmp_path, announced=True) is None and os.listdir(tmp_path) == ["clock"]


def app_with(tmp_path: Path, pki: Pki, hooks: Hooks, value: dict[str, Any] | None = None, **more: Any) -> TestClient:
    path = write_parties(tmp_path / "conf", pki, value or party("cantina", KEY))
    settings = module.Settings(
        "https://verifier.test", tmp_path / "data", [], VCT, {}, None, path, alerts_file=channels_file(tmp_path), **more
    )
    app = module.create_app(settings, fetch_list=crafted(path.parent), send_alert=hooks.send)
    app.state.statuses.refresh()
    return TestClient(app)


def rules(hooks: Hooks) -> list[str]:
    return [" ".join(line.split()[:3]) for line in hooks.lines()]


def test_health_readiness_and_a_clock_that_is_not_synchronised(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The deployment is ready while its parties file loads and its clock is synchronised. While it is not, no
    party's request is started, and the operator is told once."""
    monkeypatch.setattr(module, "clock_synchronised", clock_synchronised)  # the real one, from the note
    hooks, note = Hooks(), tmp_path / "clock"
    note.write_text("synchronised")
    client = app_with(tmp_path, pki, hooks, clock_file=note, demo_till=True)
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    assert client.get("/healthz").json() == {"ok": True}
    assert client.get("/readyz").json() == {"ready": True}
    told = client.app.state.readiness()  # type: ignore[attr-defined]
    assert told == {"ready": True, "undelivered": 0, "stopped": False, "revocation_try_again": []}
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    note.write_text("unsynchronised")
    hooks.up["two"] = False
    client.app.state.look()  # type: ignore[attr-defined]
    client.app.state.look()  # type: ignore[attr-defined]
    not_ready = client.get("/readyz")
    assert (not_ready.status_code, not_ready.json()) == (503, {"ready": False})
    assert client.app.state.readiness() == {  # type: ignore[attr-defined]
        "ready": False,
        "undelivered": 1,
        "stopped": False,
        "revocation_try_again": [],
    }
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 503
    assert client.get("/v1/parties/cantina", headers=bearer(KEY)).json()["ready"] == {"student-card": False}
    assert client.get("/healthz").status_code == 200 and client.post("/tx").status_code == 200
    assert rules(hooks) == ["start clock_unsynchronised -"]
    note.write_text("synchronised")
    hooks.up["two"] = True
    client.app.state.look(time.time() + 13)  # type: ignore[attr-defined]
    assert rules(hooks) == ["start clock_unsynchronised -", "stop clock_unsynchronised -"]
    # The second channel was down for the start: it is told the start and the stop, in that order, each inside
    # its JSON template.
    assert [json.loads(body)["t"].split()[0] for body in hooks.lines("two")] == ["start", "stop"]
    assert client.get("/readyz").json() == {"ready": True}
    assert client.app.state.readiness() == {  # type: ignore[attr-defined]
        "ready": True,
        "undelivered": 0,
        "stopped": False,
        "revocation_try_again": [],
    }
    # The channels' secrets are not in the store, and an alert line names no person and no address.
    stored = b"".join(f.read_bytes() for f in (tmp_path / "data").glob("requests.db*"))
    assert b"secret-in-the-url" not in stored and b"bearer-of-two" not in stored


def test_what_the_verifier_tells_of_its_own_trouble(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An error of ours, a card it cannot check, an issuer that is not listed (once an hour, because anyone can
    cause it), a sweeper that stands still, a parties file that stops loading, a full disk."""
    hooks, began = Hooks(), time.time()
    # (Its operator is present throughout: the test's clock jumps three weeks, past the sign-of-life rule.)
    client = app_with(tmp_path, pki, hooks, limits=Limits(life_within=10**8))
    look = client.app.state.look  # type: ignore[attr-defined]
    url = "/v1/parties/cantina/requests"

    def presented(card: Issued, status: int = 200) -> None:
        made = client.post(url, json={"query": "student-card"}, headers=bearer(KEY)).json()
        answer(client, card, made["link"], status=status)

    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    monkeypatch.setattr(watch.time, "time", issued.issuer.time)
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    presented(issued)
    look()
    assert rules(hooks) == [], "an accepted card is nobody's trouble"
    real = module.judge
    monkeypatch.setattr(module, "judge", lambda *args, **kwargs: 1 / 0)
    presented(issued, status=503)
    monkeypatch.setattr(module, "judge", real)
    moved = Issued(issued.issuer, issued.wallet)
    resigned(moved, pki, lambda header, payload: payload["status"]["status_list"].update(uri=LIST + "9"))
    presented(moved)
    stranger = Issued(issued.issuer, issued.wallet)
    resigned(stranger, pki, lambda header, payload: payload.update(iss="https://another.test"))
    for _ in range(3):
        presented(stranger, status=400)
    look()
    assert sorted(rules(hooks)) == [
        "start hint_internal cantina",
        "start issuer_not_listed cantina",
        "start verdict_status_unmapped cantina",
    ]
    # A sweeper that has not completed for thirty seconds (it last did when the verifier started), and a disk
    # nearly full.
    monkeypatch.setattr(module.shutil, "disk_usage", lambda path: SimpleNamespace(total=100, used=90, free=10))
    look(began + module.SWEEP_STALLED + 5)
    assert {"start sweep_stalled -", "start disk_low -"} <= set(rules(hooks))
    # A parties file that stops loading: told, and the deployment is not ready until it loads again.
    monkeypatch.setattr(parties_module, "RETRY", 0)
    path = tmp_path / "conf" / "parties.json"
    good = path.read_text()
    path.write_text("{")
    look()
    assert "start configuration_not_loading -" in rules(hooks)
    assert client.get("/readyz").status_code == 503
    path.write_text(good)
    look()
    assert "stop configuration_not_loading -" in rules(hooks)
    assert client.get("/readyz").status_code == 200
    for line in hooks.lines():
        assert len(line.split()) == 5 and line.split()[3] == "verifier.test" and "\n" not in line


def test_an_issuer_whose_certificate_ran_out_is_told_at_once_and_ahead_of_time(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Thirty, fourteen and three days before the roots a party trusts, or the certificates its issuer was last
    seen to sign with, end, the operator is told, per issuer entry; and when a card comes from a listed issuer
    whose certificate has already run out, he is told at once, because every holder of that issuer is being
    turned away with nothing on the till but a hint."""
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)
    look = client.app.state.look  # type: ignore[attr-defined]
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    monkeypatch.setattr(watch.time, "time", issued.issuer.time)
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
    answer(client, issued, made["link"])
    look()
    assert rules(hooks) == []
    ends = pki.issuer_leaf.not_valid_after_utc.timestamp()
    look(ends - 20 * 86400)
    board = sorted(rule for rule in rules(hooks) if "expires_in" in rule)
    assert board == [
        "start expires_in_30_days:issuer_presented_certificate:universidade cantina",
        "start expires_in_30_days:issuer_root:universidade cantina",
        "start expires_in_30_days:issuer_status_certificate:universidade cantina",
    ]
    look(ends - 2 * 86400)
    assert len([rule for rule in rules(hooks) if "expires_in" in rule]) == 9, "then at fourteen and at three days"
    # The certificates are renewed (here: time goes back): each rule stops.
    hooks.got.clear()
    look(issued.issuer.time() + 86400)
    assert len([rule for rule in rules(hooks) if rule.startswith("stop expires_in")]) == 9
    # A card whose issuer's certificate has run out: a hint at the till, and an alert of its own, per entry.
    hooks.got.clear()
    later = ends + 86400
    monkeypatch.setattr(module.time, "time", lambda: later)
    monkeypatch.setattr(watch.time, "time", lambda: later)
    sessions = client.app.state.sessions  # type: ignore[attr-defined]
    asks = {
        "id": "student-card",
        "vct": VCT,
        "claims": CLAIMS,
        "equal": {},
        "dates": [],
        "issuers": ["universidade"],
        "max_status_age": 600,
    }
    # The session is made here, as the start call makes one: that call itself takes no request at such a time,
    # because the certificate that signs the status list has run out with the rest of the test PKI.
    session = sessions.new("party:cantina", 10, "cantina", "student-card", asks, "x509_hash:test", lambda made: "r")
    presentation = issued.present(session.nonce, client_id="x509_hash:test", wanted=CLAIMS, at=later)
    enc = module.jwk_from_public_key(session.key.public_key()) | {"use": "enc", "alg": "ECDH-ES", "kid": session.kid}
    answer_ = json.dumps({"vp_token": {"card": [presentation]}, "state": session.state}).encode()
    sealed = jwe.encrypt(answer_, enc, "A128GCM", kid=session.kid)
    posted = client.post(f"/response/{session.id}", content=f"response={sealed}", headers=FORM)
    assert posted.status_code == 400
    look(later)
    assert "start issuer_certificate_ended:universidade cantina" in rules(hooks)
    assert "start issuer_not_listed cantina" not in rules(hooks)


def test_a_status_list_that_stops_refreshing_is_told_once_and_when_it_is_back(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)
    statuses, look = client.app.state.statuses, client.app.state.look  # type: ignore[attr-defined]
    up = statuses._fetch  # noqa: SLF001
    clock = [time.time()]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    monkeypatch.setattr(watch.time, "time", lambda: clock[0])
    statuses._fetch = lambda uri: None  # noqa: SLF001 - the issuer's host goes down
    for _ in range(6):
        slot = next(iter(statuses._slots.values()))  # noqa: SLF001
        clock[0] = max(slot.due, clock[0]) + 0.01
        statuses.tick(wait=True)
    look()
    down = [rule for rule in rules(hooks) if "status_list_down" in rule]
    assert len(down) == 1 and down[0].startswith("start status_list_down:universidade:") and LIST not in down[0]
    statuses._fetch = up  # noqa: SLF001
    statuses.refresh()
    look()
    assert [rule.split(":")[0] for rule in rules(hooks) if "status_list_down" in rule] == [
        "start status_list_down",
        "stop status_list_down",
    ]
    # A copy that has passed five sixths of the age its entry allows: its issuer has stopped publishing.
    clock[0] += 86400 * 5 / 6 + 5
    look()
    assert any(rule.startswith("start status_list_old:universidade:") for rule in rules(hooks))
    statuses.refresh()
    look()
    assert any(rule.startswith("stop status_list_old:universidade:") for rule in rules(hooks))


def test_a_start_nobody_announced_is_told_and_the_counters_are_read_on_loopback(pki: Pki, tmp_path: Path) -> None:
    hooks = Hooks()
    port = free_port()
    mark = tmp_path / "marks" / "deploy"  # the host's folder, which the process reads and never writes
    mark.parent.mkdir()
    with app_with(tmp_path, pki, hooks, counters_port=port, deploy_mark=mark) as client:
        client.app.state.look()  # type: ignore[attr-defined]
        assert rules(hooks) == ["start restart_unannounced -"]
        start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
        assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
        month = dt.datetime.now(dt.UTC).strftime("%Y-%m")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as got:  # noqa: S310
            assert got.read().decode() == f"cantina {month} started 1\n"
        # A second process of the same deployment starts a moment later: it is the same start, told once.
        with app_with(tmp_path, pki, hooks, deploy_mark=mark):
            client.app.state.look()  # type: ignore[attr-defined]
            assert rules(hooks) == ["start restart_unannounced -"]
    # The operator restarts it at once, by his procedure, whose mark on the host is new and of this moment: the
    # start is announced, and the mark stays where it is (the process cannot delete it).
    mark.write_text(f"{'a' * 32} {int(time.time())}\n")
    hooks.got.clear()
    with app_with(tmp_path, pki, hooks, deploy_mark=mark) as client:
        client.app.state.look(time.time() + 601)  # type: ignore[attr-defined]
        assert [rule for rule in rules(hooks) if rule.startswith("start restart")] == [], "a deploy is announced"
        assert "stop restart_unannounced -" in rules(hooks), "ten minutes after the start nobody announced"
        assert mark.exists()
        client.app.state.sessions.store.delete("started", "last")  # type: ignore[attr-defined]  # a while passes
    # The same mark again is no announcement: a value counts once.
    hooks.got.clear()
    with app_with(tmp_path, pki, hooks, deploy_mark=mark) as client:
        client.app.state.look()  # type: ignore[attr-defined]
        assert "start restart_unannounced -" in rules(hooks)
        client.app.state.sessions.store.delete("started", "last")  # type: ignore[attr-defined]
    hooks.got.clear()
    (tmp_path / "data" / "watchdog").write_text("")
    with app_with(tmp_path, pki, hooks, deploy_mark=mark) as client:
        client.app.state.look(time.time() + 700)  # type: ignore[attr-defined]
        assert "start restart_by_watchdog -" in rules(hooks)


def test_alerts_are_posted_through_the_fetcher_to_the_two_channels_only(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a sender of the caller's own, an alert goes out by cunho's fetcher: to the hosts of the two channels
    and no other, with the channel's bearer and type, within the budget; a refusal is a message still owed."""
    made: list[Any] = []
    sent: list[tuple[str, bytes, str, dict[str, str], float]] = []
    refuse = [False]

    class Fake:
        def __init__(self, allowed: Any) -> None:
            made.append(allowed)

        def get(self, url: str, **more: Any) -> bytes:
            raise module.FetchError("no status host in this test")

        def deliver(self, url: str, body: bytes, *, content_type: str, headers: dict[str, str], budget: float) -> None:
            if refuse[0]:
                raise module.FetchError("the server did not accept the delivery")
            sent.append((url, body, content_type, headers, budget))

    monkeypatch.setattr(module, "Fetcher", Fake)
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY))
    settings = module.Settings(
        "https://verifier.test", tmp_path / "data", [], VCT, {}, None, path, alerts_file=channels_file(tmp_path)
    )
    app = module.create_app(settings, fetch_list=crafted(path.parent))
    assert made == [None, {"hooks.one.example", "alerts.two.example"}]
    alerts = app.state.alerts
    refuse[0] = True
    alerts.hold("disk_low", None, True, 1_800_000_000.0)
    alerts.run(1_800_000_000.0)
    assert sent == [] and alerts.undelivered() == 1
    refuse[0] = False
    alerts.run(1_800_000_006.0)
    line = "start disk_low - verifier.test 2027-01-15T08:00:00Z"
    assert sent == [
        ("https://hooks.one.example/a/secret-in-the-url", line.encode(), "text/plain", {}, module.ALERT_BUDGET),
        (
            "https://alerts.two.example/b",
            json.dumps({"t": line}, separators=(",", ":")).encode(),
            "application/json",
            {"Authorization": "Bearer bearer-of-two"},
            module.ALERT_BUDGET,
        ),
    ]
    assert alerts.undelivered() == 0
    app.state.statuses.close()


def test_one_process_judges_the_rules_and_a_restart_forgets_none(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two processes over one store do not start and stop a rule against each other: one holds the look, and the
    other takes it when the first stops looking. A rule one process started (a list that was down, a party whose
    sessions were failing) is stopped by the next one when it is no longer so, though that one never saw it start."""
    hooks = Hooks()
    first = app_with(tmp_path, pki, hooks)
    now = time.time()
    statuses = first.app.state.statuses  # type: ignore[attr-defined]
    statuses._fetch = lambda uri: None  # noqa: SLF001 - this process sees the issuer's host down
    clock = [now]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    for _ in range(6):
        slot = next(iter(statuses._slots.values()))  # noqa: SLF001
        clock[0] = max(slot.due, clock[0]) + 0.01
        statuses.tick(wait=True)
    note = first.app.state.sessions.usage.note  # type: ignore[attr-defined]
    for n in range(20):
        note("cantina", "fetched", clock[0] + n / 100)
    for n in range(2):
        note("cantina", "try_again", clock[0] + n / 100)

    def told() -> list[str]:
        # (No sweeper runs in these apps, which nobody started as a server: that rule is not this test's.)
        return [rule.split(":")[0] for rule in rules(hooks) if "sweep_stalled" not in rule]

    first.app.state.look()  # type: ignore[attr-defined]
    started_ = sorted(told())
    assert started_ == ["start failure_share_high cantina", "start status_list_down"]
    # Another process, started later, sees the list answer and has seen no session fail. While the first still
    # looks, it leaves the rules alone.
    second = app_with(tmp_path, pki, hooks)
    second.app.state.look()  # type: ignore[attr-defined]
    assert len(told()) == 2
    # The first stops (it was restarted): the second takes the look, and says what is so now.
    clock[0] += module.LOOK_LEASE + 1
    second.app.state.look()  # type: ignore[attr-defined]
    # It has fetched the list itself, so it knows the list is up. Of the party's sessions it has seen none yet:
    # that says nothing so soon after its own start, and the rule stands until it has watched a whole window.
    assert told()[2:] == ["stop status_list_down"]
    clock[0] += watch.SHARE_WINDOW
    second.app.state.look()  # type: ignore[attr-defined]
    assert told()[3:] == ["stop failure_share_high cantina"]
    # And the first, still alive after all, does not start them again while the second looks.
    first.app.state.look()  # type: ignore[attr-defined]
    assert len(told()) == 4
    for client in (first, second):
        client.app.state.statuses.close()  # type: ignore[attr-defined]


def test_a_rule_that_cannot_be_judged_stops_no_other(pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)

    def unreadable(path: Any) -> Any:
        raise OSError("the data directory cannot be read")

    monkeypatch.setattr(module.shutil, "disk_usage", unreadable)
    monkeypatch.setattr(parties_module, "RETRY", 0)
    (tmp_path / "conf" / "parties.json").write_text("{")
    client.app.state.alerts.hold("disk_low", None, True)  # type: ignore[attr-defined]  # held from before
    client.app.state.look()  # type: ignore[attr-defined]
    assert sorted(rules(hooks)) == ["start configuration_not_loading -", "start disk_low -"], "judged, and sent"


def test_a_query_is_ready_for_a_minute_after_its_list_was_fresh(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A list that stops being fresh keeps its queries ready for a minute, in which an answer ends as try again;
    after it no presentation is taken."""
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)
    clock = [time.time()]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    start = {"json": {"query": "student-card"}, "headers": bearer(KEY)}
    statuses = client.app.state.statuses  # type: ignore[attr-defined]
    statuses.refresh()
    statuses._fetch = lambda uri: None  # noqa: SLF001 - the issuer's host goes down
    clock[0] += 600 + 59  # the query's max_status_age, and not yet the minute
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 201
    clock[0] += 2
    assert client.post("/v1/parties/cantina/requests", **start).status_code == 503


def test_a_rule_nobody_could_judge_just_now_is_left_as_it_was(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A list that grows old is told once. If, at one look, the lists cannot be asked about (the store is busy,
    say), the rule is neither stopped nor started again: it was not judged, so it stands."""
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)
    statuses, look = client.app.state.statuses, client.app.state.look  # type: ignore[attr-defined]
    clock = [time.time()]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    clock[0] += 86400 * 5 / 6 + 5
    look()
    old = [rule for rule in rules(hooks) if "status_list_old:" in rule]
    assert len(old) == 1 and old[0].startswith("start")
    aging = statuses.aging
    monkeypatch.setattr(statuses, "aging", lambda now: 1 / 0)
    look()
    monkeypatch.setattr(statuses, "aging", aging)
    look()
    assert [rule for rule in rules(hooks) if "status_list_old:" in rule] == old, "no stop, and no second start"
    # The list is taken out of the parties file: now the rule was judged (there is nothing to judge), and stops.
    statuses._slots.clear()  # noqa: SLF001
    look()
    assert [rule.split(":")[0] for rule in rules(hooks) if "status_list_old:" in rule] == [
        "start status_list_old",
        "stop status_list_old",
    ]


def test_the_look_is_not_lost_to_a_holder_whose_clock_was_wrong(pki: Pki, tmp_path: Path) -> None:
    hooks = Hooks()
    client = app_with(tmp_path, pki, hooks)
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    alerts = client.app.state.alerts  # type: ignore[attr-defined]
    now = time.time()
    for lease in ({"by": "another", "until": now + 3600}, {"by": "another", "until": "soon"}, "not a lease"):
        store.put("alertlook", "holder", lease, None)
        alerts.hold("disk_low", None, True, now)
        client.app.state.look()  # type: ignore[attr-defined]
        assert hooks.lines()[-1].startswith("stop disk_low"), "this process looked: the disk has room"
    # A holder with a lease that can be: its look is left to it.
    store.put("alertlook", "holder", {"by": "another", "until": time.time() + module.LOOK_LEASE - 1}, None)
    alerts.hold("disk_low", None, True, now)
    sent = len(hooks.got)
    client.app.state.look()  # type: ignore[attr-defined]
    assert len(hooks.got) == sent and alerts.held() == {"disk_low|-"}


def test_two_processes_over_one_database_send_an_alert_once(tmp_path: Path) -> None:
    """Two connections to one SQLite file, as two processes hold: each claims a message in a transaction before
    sending it, so of two that look at the same moment one sends."""
    from cunho.store import SqliteStore

    hooks, at = Hooks(), 1_800_000_000.0
    plain = [Channel("https://hooks.one.example/a"), Channel("https://alerts.two.example/b")]
    both = [Alerts(SqliteStore(tmp_path / "requests.db"), plain, hooks.send, "verifier.test") for _ in range(2)]
    for round_ in range(5):
        both[0].hold("disk_low", None, round_ % 2 == 0, at + round_)
        barrier = threading.Barrier(2)

        def look(alerts: Alerts, moment: float = at + round_, gate: threading.Barrier = barrier) -> None:
            gate.wait()
            alerts.run(moment)

        threads = [threading.Thread(target=look, args=(each,)) for each in both]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert [line.split()[0] for line in hooks.lines("one")] == ["start", "stop", "start", "stop", "start"]
    assert hooks.lines("one") == hooks.lines("two") and both[1].undelivered() == 0


def test_a_restart_in_the_middle_of_an_outage_says_nothing_new(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A list is down and the operator was told. The process restarts while the issuer's host is still down: it
    does not say the list is back (it does not know yet), nor that it is down a second time."""
    hooks = Hooks()
    first = app_with(tmp_path, pki, hooks)
    clock = [time.time()]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    statuses = first.app.state.statuses  # type: ignore[attr-defined]
    statuses._fetch = lambda uri: None  # noqa: SLF001
    for _ in range(6):
        slot = next(iter(statuses._slots.values()))  # noqa: SLF001
        clock[0] = max(slot.due, clock[0]) + 0.01
        statuses.tick(wait=True)
    first.app.state.look()  # type: ignore[attr-defined]
    down = [rule for rule in rules(hooks) if "status_list_down" in rule]
    assert len(down) == 1 and down[0].startswith("start")
    clock[0] += module.LOOK_LEASE + 1
    path = tmp_path / "conf" / "parties.json"
    settings = module.Settings(
        "https://verifier.test", tmp_path / "data", [], VCT, {}, None, path, alerts_file=channels_file(tmp_path)
    )
    again = module.create_app(settings, fetch_list=lambda uri: None, send_alert=hooks.send)
    for _ in range(6):
        again.state.statuses.tick(wait=True)
        again.state.look()
        slot = next(iter(again.state.statuses._slots.values()))  # noqa: SLF001
        clock[0] = max(slot.due, clock[0]) + 0.01
    assert [rule for rule in rules(hooks) if "status_list_down" in rule] == down, "no stop, and no second start"
    again.state.statuses._fetch = crafted(path.parent)  # noqa: SLF001 - the host answers again
    again.state.statuses.refresh()
    again.state.look()
    assert [rule.split(":")[0] for rule in rules(hooks) if "status_list_down" in rule] == [
        "start status_list_down",
        "stop status_list_down",
    ]
    for made in (statuses, again.state.statuses):
        made.close()


def test_whatever_happens_every_channel_ends_up_knowing_what_is_so() -> None:
    """Three hundred made-up histories of one rule: it starts and stops at random, each channel is up, down, or
    takes a message and says it did not, and looks come at random moments. Once both channels answer again and
    the looks have caught up: nothing is owed; each channel heard starts and stops in turn (a line may come twice,
    never out of order); and the last thing each heard is what is so, or, of a rule that does not hold, nothing
    at all if it never heard of it."""
    import random

    for seed in range(300):
        rng = random.Random(seed)
        store, at = MemoryStore(), 1_800_000_000.0
        heard: dict[str, list[str]] = {"one": [], "two": []}
        mood = {"one": "up", "two": "up"}

        def send(channel: Channel, body: bytes, heard: Any = heard, mood: Any = mood) -> bool:
            name = "one" if "one.example" in channel.url else "two"
            if mood[name] == "down":
                return False
            heard[name].append(body.decode().split()[0])
            return mood[name] == "up"  # "late": it took the message and said it had not

        plain = [Channel("https://hooks.one.example/a"), Channel("https://alerts.two.example/b")]
        alerts = Alerts(store, plain, send, "verifier.test")
        holds, now = False, at
        for _ in range(rng.randint(1, 60)):
            now += rng.choice((0.5, 2, 7, 30, 70))
            step = rng.random()
            if step < 0.35:
                holds = not holds
                alerts.hold("rule", None, holds, now)
            elif step < 0.6:
                mood[rng.choice(("one", "two"))] = rng.choice(("up", "down", "late"))
            else:
                alerts.run(now)
        mood.update(one="up", two="up")
        for _ in range(60):
            now += 61
            alerts.run(now)
        assert alerts.undelivered() == 0, seed
        assert alerts.held() == ({"rule|-"} if holds else set()), seed
        for name, lines in heard.items():
            collapsed = [line for n, line in enumerate(lines) if n == 0 or lines[n - 1] != line]
            assert collapsed[:1] in ([], ["start"]), (seed, name, lines)
            assert all(a != b for a, b in zip(collapsed, collapsed[1:], strict=False)), (seed, name, lines)
            assert (collapsed[-1:] == ["start"]) is holds, (seed, name, lines)
