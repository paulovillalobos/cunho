"""The probe (src/cunho_verifier/probe.py) against a pilot deployment that has the party `probe`: its own cards and
status list, its till, the round of each minute, what it tells the operator, and the month's availability."""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.probe as probe
import cunho_verifier.wallet as wallet
from cunho.store import MemoryStore
from cunho_verifier.watch import Alerts, load_channels
from tests.demo.test_verifier import VCT, Issued, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_parties import crafted
from tests.demo.test_verifier_pilot import (  # noqa: F401 - the last two are fixtures
    a_healthy_node,
    node,
    start,
)
from tests.demo.test_verifier_watch import Hooks, channels_file, rules
from tests.engine.helpers import Pki

ISS = "https://lists.probe.example/probe"
STATUS = "https://lists.probe.example/probe/status.jwt"
PROBE_VCT = "https://foaap.app/vct/probe/1"
HOURS = {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5], "from": "11:30", "to": "15:00"}


class Web:
    """The network as the probe sees it: the deployment under test, and the host that serves the probe's list."""

    def __init__(self, client: TestClient, folder: Path) -> None:
        self.client, self.folder = client, folder
        self.list_up, self.node_up = True, True
        self.slow: Any = None  # called at every request of a node that is slow to answer
        self.down_takes, self.down_sleeps = 0.0, False  # how long a request to a node that is down takes
        self.jump = 0.0  # the host's clock is stepped by this much at the next request (once)
        self.world: Any = None

    def get(self, url: str, **more: Any) -> Any:
        if url == STATUS:
            if not self.list_up:
                raise OSError("the list's host does not answer")
            return type("Served", (), {"status_code": 200, "text": (self.folder / "public" / "status.jwt").read_text()})
        self._clock()
        if not self.node_up:
            raise OSError("the node does not answer")
        if self.slow:
            self.slow()
        return self.client.get(url, **more)

    def _clock(self) -> None:
        """What a request does to the host's clocks in these tests: a step of the wall clock alone, or the time a
        request to a dead node takes (awake, or asleep: then only the wall clock moves)."""
        moved = self.jump + (self.down_takes if not self.node_up else 0.0)
        if self.jump or (self.down_sleeps and not self.node_up):
            self.world.slept += self.jump + (self.down_takes if self.down_sleeps and not self.node_up else 0.0)
        self.jump = 0.0
        if moved:
            self.world.move(moved)
            self.down_takes = 0.0 if self.down_sleeps else self.down_takes

    def post(self, url: str, **more: Any) -> Any:
        self._clock()
        if not self.node_up:
            raise OSError("the node does not answer")
        return self.client.post(url, **more)


class Probed:
    """A pilot deployment with the party `probe`, and the probe's own folder on the second host."""

    def __init__(self, node: Node, pki: Pki, tmp_path: Path, now: float) -> None:  # noqa: F811
        self.folder = tmp_path / "second-host"
        self.folder.mkdir()
        document = {
            "api": f"https://api.{DOMAIN}",
            "host": f"https://probe.{DOMAIN}",
            "iss": ISS,
            "status_url": STATUS,
            "vct": PROBE_VCT,
            "root": "pilot-root.pem",
            "parties": [{"id": "cantina", "host": f"cantina.{DOMAIN}", "opening_hours": HOURS}],
        }
        (self.folder / "pilot-root.pem").write_bytes(node.root.public_bytes(serialization.Encoding.PEM))
        (self.folder / "probe.json").write_text(json.dumps(document))
        self.config = probe.Config.read(self.folder)
        entry = probe.init(self.config, now)
        probe.init_statement_key(self.config)  # (its public half goes to the node: VERIFIER_PROBE_STATEMENT_KEY)
        # What the operator carries to the node: the probe's root and one sample card, and the party's file.
        for name in ("probe-root.pem", "probe-sample.txt"):
            (node.parties / name).write_bytes((self.folder / name).read_bytes())
        roots = Path(node.environ["VERIFIER_TEST_ROOTS"])
        roots.write_bytes(roots.read_bytes() + (self.folder / "probe-root.pem").read_bytes())
        query = {"vct": PROBE_VCT, "claims": ["probe"], "issuers": ["probe"], "max_status_age": 600}
        node.write("probe", name="Probe", issuers=[entry], registered=["probe"], queries={"probe": query})
        node.slot("probe", tmp_path)
        for name in ("status.key", "status.pem"):
            (node.parties / name).write_bytes((pki.root / name).read_bytes())
        others = crafted(node.parties)

        def fetch(uri: str) -> str | None:
            return (self.folder / "public" / "status.jwt").read_text() if uri == STATUS else others(uri)

        settings = module.Settings(
            f"https://api.{DOMAIN}",
            node.data,
            [],
            VCT,
            {},
            env="test",
            domain=DOMAIN,
            wrap_key_file=node.k0,
            alerts_file=channels_file(tmp_path),
            probe_statement_key=self.folder / probe.STATEMENT_PUBLIC,
        )
        self.node_hooks = Hooks()  # what the node itself tells the operator
        self.app = module.create_app(settings, fetch_list=fetch, send_alert=self.node_hooks.send)
        self.client = TestClient(self.app)
        self.web = Web(self.client, self.folder)
        self.web.world = self
        self.now: list[float] = [now]  # the test's clock, where the test hands it over (move)
        link = node.run("till", "add", "probe", "probe", "probe").strip().splitlines()[-1]
        digits = probe.enrol(self.config, self.web, link)
        self.client.cookies.clear()
        node.run("till", "confirm", link.split("#")[1].split(".")[0], digits)
        assert self.app.state.reload()
        self.app.state.statuses.refresh()
        self.slept = 0.0
        self.hooks = Hooks()
        channels = load_channels(channels_file(tmp_path))
        self.alerts = Alerts(MemoryStore(clock=lambda: module.time.time()), channels, self.hooks.send, "probe")

    def move(self, seconds: float) -> None:
        self.now[0] += seconds

    def stated(self, body: dict[str, Any], signed: bool = True, cookie: bool = True) -> Any:
        """A call of the probe's till to /till/probe with this body, signed by the probe's statement key (as the
        probe signs it) unless said, with the till's cookie unless said."""
        import json as json_

        from cunho_verifier.watch import sign_statement

        raw = json_.dumps(body).encode()
        token = (self.folder / probe.TOKEN_FILE).read_text().strip()
        headers = {"Origin": self.config.host, "Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = f"{probe.COOKIE}={token}"
        if signed:
            key = probe._load_key(self.folder / probe.STATEMENT_KEY)
            headers["Probe-Statement"] = sign_statement(key, f"probe.{DOMAIN}", raw, module.time.time())
        return self.web.post(f"{self.config.host}/till/probe", content=raw, headers=headers)

    def probe(self, **more: Any) -> probe.Probe:
        made = probe.Probe(self.config, self.web, self.alerts, clock=lambda: module.time.time(), sleep=lambda s: None)
        made.tls = more.get("tls", lambda host: module.time.time() + 60 * 86400)
        made.awake = lambda: module.time.time() - self.slept  # the host's running time: the clock less its sleep
        return made


def told(world: Probed) -> list[str]:
    """What the probe told the operator, apart from the one rule about the node's own alerts: in these tests the
    node's alerts go nowhere, which the probe rightly reports, and which has a test of its own."""
    return [rule for rule in rules(world.hooks) if "node_alerts_undelivered" not in rule]


def test_a_round_accepts_the_valid_card_refuses_the_revoked_one_and_asks_each_party(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    token = (world.folder / probe.TOKEN_FILE).read_text()
    assert len(token) == 43 and (world.folder / probe.TOKEN_FILE).stat().st_mode & 0o777 == 0o600
    for secret in ("root.key", "signing.key", "holder.key", "card-valid.txt", "card-revoked.txt"):
        assert (world.folder / secret).stat().st_mode & 0o777 == 0o600

    running = world.probe()
    found = running.round()
    assert found["accept"] and found["refuse"] and found["reached"] and found["measured"], found
    assert found["parties"] == {"cantina": "available"}
    line = json.loads((world.folder / "minutes.log").read_text().splitlines()[-1])
    assert line == {
        "minute": found["minute"],
        "party": "cantina",
        "state": "available",
        "accept": True,
        "refuse": True,
        "ready": True,
    }
    assert told(world) == [], "nothing to tell"
    counted = world.app.state.sessions.usage.months("probe")
    assert {name: n for month in counted.values() for name, n in month.items() if n} == {
        "started": 2,
        "fetched": 2,
        "accepted": 1,
        "refused": 1,
        "collected": 2,
    }, "the probe's sessions are counted under its own party, apart from every customer's"

    # The node, for its part, expects the probe every minute: three minutes without it, and it says so.
    world.app.state.look()
    assert "start no_probe_session -" not in rules(world.node_hooks)
    now[0] += module.NO_PROBE + 1
    world.app.state.look()
    assert rules(world.node_hooks).count("start no_probe_session -") == 1
    world.app.state.statuses.refresh()
    assert running.round()["accept"]
    world.app.state.look()
    assert rules(world.node_hooks).count("stop no_probe_session -") == 1

    # A probe card is no customer's card: at the canteen its issuer is not one the query lists.
    made = start(world.client)
    holder = probe._load_key(world.folder / "holder.key")
    card = (world.folder / "card-valid.txt").read_text()
    # (And the probe's wallet answers only a request signed under the pilot root it was given.)
    wrong = probe.check(world.config, world.web, card, holder, ("accepted", None), roots=[pki.wallet_ca], now=now[0])
    assert not wrong.ok and "does not chain" in wrong.why
    with pytest.raises(wallet.WalletError, match="another type"):
        wallet.run(made["link"], card, holder, world.client, roots=[node.root], now=now[0])
    answered = wallet.run(made["link"], card, holder, world.client, roots=[node.root], now=now[0], any_type=True)
    assert answered.status == 400, "a hint, never a verdict"

    # The clock of the node stops being trusted: no code, and the party's host says not ready. One such minute
    # tells nobody (a lost request does as much); the second in a row does.
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)
    now[0] += 60
    found = running.round()
    assert (found["accept"], found["refuse"], found["parties"]) == (False, False, {"cantina": "unavailable"})
    assert "no code: HTTP 503" in found["why"] and told(world) == []
    now[0] += 60
    assert running.round()["parties"] == {"cantina": "unavailable"}
    assert sorted(told(world)) == [
        "start party_not_ready cantina",
        "start probe_accept_failed -",
        "start probe_refuse_failed -",
    ]
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)
    now[0] += 60
    assert running.round()["parties"] == {"cantina": "available"}
    assert sorted(told(world)[3:]) == [
        "stop party_not_ready cantina",
        "stop probe_accept_failed -",
        "stop probe_refuse_failed -",
    ]

    # The host that serves the probe's own list does not answer: the minute is not measured, nobody is told that
    # the node failed, and the operator is told what did.
    world.web.list_up = False
    now[0] += 60
    found = running.round()
    assert found["parties"] == {"cantina": "not_measured"}
    assert told(world)[6:] == ["start probe_list_not_served -"]
    world.web.list_up = True
    now[0] += 60
    assert running.round()["parties"] == {"cantina": "available"}
    assert told(world)[7:] == ["stop probe_list_not_served -"]

    # The node does not answer at all: said at once, never held back.
    world.web.node_up = False
    now[0] += 60
    found = running.round()
    assert not found["reached"] and found["parties"] == {"cantina": "unavailable"}
    assert "start node_unreachable -" in told(world)
    world.web.node_up = True

    # A node that hangs: the round runs into the next minutes, and each of them is written, as it was found,
    # however long the waiting took.
    def written_by(slowness: float, asleep: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        def slow() -> None:
            now[0] += slowness
            world.slept += slowness if asleep else 0

        world.web.slow = slow
        now[0] += 60
        before = len((world.folder / "minutes.log").read_text().splitlines())
        began = now[0]
        found = running.round()
        world.web.slow = None
        lines = (world.folder / "minutes.log").read_text().splitlines()[before:]
        assert json.loads(lines[0])["minute"] == probe._minute(began)
        return found, [json.loads(line) for line in lines]

    _, written = written_by(15)
    assert 2 <= len(written) <= 4 and len({line["minute"] for line in written}) == len(written)
    # What was seen is the first minute's: a later minute that nobody probed is never written as available.
    assert [line["state"] for line in written] == ["available"] + ["not_measured"] * (len(written) - 1)
    world.app.state.statuses.refresh()
    _, written = written_by(90)
    assert len(written) >= 4, "a round of more than three minutes of waiting is still written minute by minute"
    # A node that does not answer for minutes: the bad finding is repeated for each of them.
    world.web.node_up = False
    world.web.down_takes = 40.0
    now[0] += 60
    before = len((world.folder / "minutes.log").read_text().splitlines())
    running.round()
    world.web.node_up, world.web.down_takes = True, 0.0
    outage = [json.loads(line) for line in (world.folder / "minutes.log").read_text().splitlines()[before:]]
    assert len(outage) >= 3 and {line["state"] for line in outage} == {"unavailable"}
    now[0] += 60
    world.app.state.statuses.refresh()
    running.round()
    now[0] += 60
    world.app.state.statuses.refresh()
    assert running.round()["parties"] == {"cantina": "available"}

    # This host slept inside a round (a laptop's lid; a clock that was stepped): the round saw nothing of the
    # hour in between, and what failed in it failed for that alone. One line, not measured; nothing is said; and
    # the probe goes on as one that has just started.
    heard = len(rules(world.hooks))
    world.app.state.statuses.refresh()
    found, written = written_by(900, asleep=True)
    assert [line["state"] for line in written] == ["not_measured"] and found["parties"] == {"cantina": "not_measured"}
    assert not running.warm and running.failing == {} and found["measured"] is False
    # The same when every request of that round failed because of the sleep, with one failure already counted
    # before it: nothing is said, not even that the node cannot be reached.
    for _ in range(3):
        now[0] += 60
        world.app.state.statuses.refresh()
        running.round()
    assert running.warm
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)
    now[0] += 60
    running.round()  # one failure, counted
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)
    assert running.failing["probe_accept_failed|-"] == 1 and running.failing["party_not_ready|cantina"] == 1
    said_before = list(rules(world.hooks))
    world.web.node_up = False
    world.web.down_takes, world.web.down_sleeps = 900.0, True
    now[0] += 60
    found = running.round()
    world.web.node_up, world.web.down_takes, world.web.down_sleeps = True, 0.0, False
    assert found["measured"] is False and rules(world.hooks) == said_before, "a lid closed at the wrong second"
    # A clock set back, or stepped by more than half a minute, inside a round: the same. A small step is nothing.
    for step, whole in ((31.0, False), (29.0, True), (-3600.0, False)):
        for _ in range(8):
            now[0] += 60
            world.app.state.statuses.refresh()
            running.round()
        assert running.warm, step
        world.web.jump = step
        now[0] += 60
        world.app.state.statuses.refresh()
        assert running.round()["measured"] is whole, step
        assert running.warm is whole
    now[0] += 3600  # (the clock is put right again, and everything settles)
    for _ in range(9):
        now[0] += 60
        world.app.state.statuses.refresh()
        found = running.round()
    assert found["parties"] == {"cantina": "available"}
    assert [rule for rule in rules(world.hooks)[heard:] if "failed" in rule or "not_ready" in rule] == []
    assert world.app.state.sessions.store.get("probe", "seen") == now[0], "where every process of the node reads it"

    # The node's clock nine seconds off, and alerts of its own that reached no channel: both said, at once.
    # (The backlog is told to the probe on its own till's call, _inside, and not on the public readiness answer.)
    real, inside = running._node, running._inside
    running._node, running._inside = (lambda: (True, 9.0, None)), (lambda wrong_yes: (2, False))
    now[0] += 60
    running.round()
    assert "start clock_differs -" in rules(world.hooks) and "start node_alerts_undelivered -" in rules(world.hooks)
    running._node, running._inside = (lambda: (True, 4.0, None)), (lambda wrong_yes: (0, False))
    now[0] += 60
    running.round()
    assert "stop clock_differs -" in rules(world.hooks) and "stop node_alerts_undelivered -" in rules(world.hooks)
    running._node, running._inside = real, inside

    # The list is signed again every ten minutes, and the node takes the new one. (After a gap that long the
    # probe is as one that has just started, and waits for the probe party to be ready.)
    before_list = (world.folder / "public" / "status.jwt").read_text()
    now[0] += 600
    world.app.state.statuses.refresh()
    assert running.round()["parties"] == {"cantina": "available"}
    assert (world.folder / "public" / "status.jwt").read_text() != before_list

    # The probe is started again while its rules hold, in an outage that goes on: once it is past its start it
    # goes on from what holds, and says "stop" for nothing, nor "start" a second time.
    starts = told(world).count("start party_not_ready cantina")
    assert told(world).count("stop party_not_ready cantina") == starts, "nothing holds before this"
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)
    for _ in range(2):
        now[0] += 60
        running.round()
    assert told(world).count("start party_not_ready cantina") == starts + 1
    assert "start probe_accept_failed -" in told(world)[-3:]
    said = told(world)
    running = world.probe()
    for minute in range(10):
        now[0] += 60
        found = running.round()
        assert found["parties"] == {"cantina": "not_measured" if minute < 7 else "unavailable"}, minute
    assert running.warm and running.failing["probe_accept_failed|-"] >= 3
    assert told(world) == said, "no stop, and no second start"

    # The probe's own list is not served while the node is not ready, and the probe is started again: that rule
    # is not stopped either. Then the list flaps: the checks wait for it each time it returns (those minutes are
    # not the node's), and what the probe says of each party's readiness goes on all the same.
    world.web.list_up = False
    now[0] += 60
    running.round()
    assert told(world)[len(said) :] == ["start probe_list_not_served -"]
    again = world.probe()
    now[0] += 60
    again.round()
    assert told(world)[len(said) :] == ["start probe_list_not_served -"]
    flapping, own = world.probe(), Hooks()
    flapping.alerts = Alerts(MemoryStore(clock=lambda: module.time.time()), world.alerts.channels, own.send, "x")
    flapping.warm = True
    for minute in range(1, 13):  # down, up, down, up, ...
        world.web.list_up = minute % 2 == 0
        now[0] += 60
        assert flapping.round()["parties"] == {"cantina": "not_measured"}, "served or not, the node has not taken it"
        assert flapping.settled is False or not world.web.list_up
    assert "start party_not_ready cantina" in rules(own), "a flapping list host silences nothing"
    assert not [rule for rule in rules(own) if "probe_accept" in rule], "and the node is not blamed for the list"
    # Served for a minute, gone for six, served again: the seven minutes count from this return, not the first.
    late = world.probe()
    late.alerts, late.warm = None, True
    for up in (False, True, False, False, False, False, False, False, True):
        world.web.list_up = up
        now[0] += 60
        found = late.round()
    assert found["parties"] == {"cantina": "not_measured"} and not late.settled
    world.web.list_up = True
    for _ in range(8):  # served for seven minutes on end: the checks count again, whatever they find
        now[0] += 60
        found = flapping.round()
    assert flapping.settled and found["parties"] == {"cantina": "unavailable"}

    # The probe's till token is gone, or its key is damaged: the probe's own fault, said by a rule of its own,
    # and no minute of it is written as the node's.
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)
    world.app.state.statuses.refresh()
    token = (world.folder / probe.TOKEN_FILE).read_text()
    for damage in ("token", "key"):
        if damage == "token":
            (world.folder / probe.TOKEN_FILE).unlink()
        else:
            (world.folder / probe.TOKEN_FILE).write_text(token)
            (world.folder / "holder.key").write_text("not a key")
        now[0] += 60
        found = running.round()
        assert found["why"].startswith("the probe's own files do not read") and not found["measured"], damage
        assert found["parties"] == {"cantina": "not_measured"}
    assert "start probe_broken -" in told(world)

    # A party taken out of probe.json: what was said of it stops, since nobody would judge it again.
    running.config = dataclasses.replace(running.config, parties=())
    now[0] += 60
    running.round()
    assert told(world).count("stop party_not_ready cantina") == told(world).count("start party_not_ready cantina")

    # The disk is full: the minute cannot be written, which is said, and the alerts still go out.
    (world.folder / "minutes.log").unlink()
    (world.folder / "minutes.log").mkdir()
    running.config = dataclasses.replace(running.config, parties=world.config.parties)
    now[0] += 60
    running.round()
    assert "start probe_cannot_write -" in told(world)


def test_a_probe_that_just_started_says_nothing_but_that_the_node_is_unreachable(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)  # the node is not ready
    running = world.probe()
    found = running.round()
    assert found["parties"] == {"cantina": "not_measured"} and told(world) == []
    world.web.node_up = False
    now[0] += 60
    running.round()
    assert told(world) == ["start node_unreachable -"], "that one is never held back"
    world.web.node_up = True
    for _ in range(5):
        now[0] += 60
        assert running.round()["parties"] == {"cantina": "not_measured"}
    now[0] += 60
    found = running.round()
    assert found["parties"] == {"cantina": "unavailable"}, "after seven minutes it counts, ready or not"
    now[0] += 60
    running.round()
    assert "start probe_accept_failed -" in told(world)
    # The second host slept: on waking it is a probe that has just started, and blames nobody for its own gap.
    said = len(told(world))
    now[0] += 3600
    assert running.round()["parties"] == {"cantina": "not_measured"} and not running.warm

    # A TLS certificate with two days left: both of its alerts, for that name. And a backup that did not come.
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: True)
    received = tmp_path / "received"
    (received / "backups").mkdir(parents=True)
    ending = world.probe(tls=lambda host: now[0] + (2 if host.startswith("cantina") else 60) * 86400)
    ending.config = dataclasses.replace(ending.config, received=received)
    ending.warm = True
    ending.round()
    heard = told(world)[said:]
    assert sorted(rule for rule in heard if "tls" in rule) == [
        f"start expires_in_10_days:tls_certificate:cantina.{DOMAIN} -",
        f"start expires_in_3_days:tls_certificate:cantina.{DOMAIN} -",
    ]
    assert "start backup_missing -" in heard
    assert "start log_copy_missing -" not in heard, "one round without the log copy's mark tells nobody"
    (received / "backups" / "backup-2026-11-24T032000Z.tar.gz").write_bytes(b"an archive")
    os.utime(received / "backups" / "backup-2026-11-24T032000Z.tar.gz", (now[0], now[0]))
    now[0] += 60
    ending.round()
    assert "stop backup_missing -" in told(world)
    # The node's copy of the operator log: no word from it for ten minutes is told, and its next run ends that.
    assert "start log_copy_missing -" in told(world), "the second round without it"
    (received / "log.seen").write_bytes(b"")
    os.utime(received / "log.seen", (now[0], now[0]))
    now[0] += 60
    ending.round()
    assert told(world)[-1] == "stop log_copy_missing -"
    now[0] += probe.LOG_COPY_EVERY - 60
    ending.round()
    assert told(world)[-1] == "stop log_copy_missing -", "ten minutes old exactly is not yet late"
    now[0] += 60
    ending.round()
    now[0] += 60
    ending.round()
    assert told(world)[-1] == "start log_copy_missing -"
    # Nothing is received on this host any more (probe.json no longer says where): the rule stops, not holds for ever.
    ending.config = dataclasses.replace(ending.config, received=None)
    now[0] += 60
    ending.round()
    assert told(world)[-1] == "stop log_copy_missing -"


def test_a_probe_whose_own_store_fails_still_cries_out_and_one_that_measures_nothing_says_so(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    running = world.probe()
    assert running.round()["measured"]

    # Its list is not served for a quarter of an hour: it measures nothing, and says that of itself.
    world.web.list_up = False
    for _ in range(17):
        now[0] += 60
        assert running.round()["parties"] == {"cantina": "not_measured"}
    assert rules(world.hooks).count("start probe_not_measuring -") == 1
    world.web.list_up = True
    for _ in range(2):  # (the probe signs its list anew; the node takes it; the next round measures)
        now[0] += 60
        running.round()
        world.app.state.statuses.refresh()
    assert "stop probe_not_measuring -" in rules(world.hooks)

    # The disk it writes to is full: its alert store raises at every write. Nothing kept there can be sent, so one
    # line goes straight to both channels, and no more than one in ten minutes.
    def full(*args: Any, **more: Any) -> None:
        raise RuntimeError("database or disk is full")

    monkeypatch.setattr(world.alerts, "hold", full)
    monkeypatch.setattr(world.alerts, "run", full)
    heard = len(world.hooks.got)
    for _ in range(3):
        now[0] += 60
        assert running.round()["minute"], "the round is still made and returned"
    cries = [body for _, body in world.hooks.got[heard:]]
    assert len(cries) == 2 and all("probe: the probe cannot keep its alerts (RuntimeError)" in body for body in cries)
    now[0] += probe.SHOUT_EVERY
    running.round()
    assert len(world.hooks.got) == heard + 4


def test_the_node_s_clock_and_its_own_undelivered_alerts(tmp_path: Path) -> None:
    """The probe reads two things from the node's readiness answer: its HTTP date, against the middle of the
    request, and the count of alerts the node could not deliver, which nobody else would hear of."""
    now = [1_800_000_000.0]

    class Answer:
        status_code = 200

        def __init__(self, date: float, owed: int | None) -> None:
            self.headers = {"date": format_datetime(dt.datetime.fromtimestamp(date, dt.UTC), usegmt=True)}
            self.owed = owed

        def json(self) -> dict[str, Any]:
            return {"ready": True} | ({"undelivered": self.owed} if self.owed is not None else {})

    class Node_:
        said = Answer(now[0], 0)

        def get(self, url: str, **more: Any) -> Any:
            now[0] += 2  # a slow answer is not a clock that differs
            return self.said

    config = probe.Config(tmp_path, "https://api.example.pt", "https://probe.example.pt", ISS, STATUS, PROBE_VCT)
    running = probe.Probe(config, Node_(), clock=lambda: now[0])
    Node_.said = Answer(now[0] + 1, 0)
    assert running._node() == (True, 0.0, 0)
    Node_.said = Answer(now[0] + 1 + 9, 3)
    reached, apart, owed = running._node()
    assert reached and apart is not None and 8 < apart < 10 and owed == 3
    Node_.said = type("Bad", (), {"status_code": 502, "headers": {}})()
    assert running._node() == (False, None, 0)
    # The public readiness answer no longer carries the backlog (pentest 1, L2): the probe is told it on its own
    # till's call (_inside), and nobody else is.
    Node_.said = Answer(now[0] + 1, None)
    assert running._node()[2] is None


def test_the_month_s_availability_counts_only_opening_hours_and_only_what_was_measured(tmp_path: Path) -> None:
    document = {
        "api": "https://api.example.pt",
        "host": "https://probe.example.pt",
        "iss": ISS,
        "status_url": STATUS,
        "vct": PROBE_VCT,
        "root": "pilot-root.pem",
        "parties": [{"id": "cantina", "host": "cantina.example.pt", "opening_hours": HOURS}],
    }
    (tmp_path / "probe.json").write_text(json.dumps(document))
    config = probe.Config.read(tmp_path)
    # Monday 2 November 2026, Lisbon on UTC: open 11:30 to 15:00, which is 210 minutes.
    lines = []
    for minute in range(11 * 60, 16 * 60):
        stamp = f"2026-11-02T{minute // 60:02d}:{minute % 60:02d}Z"
        state = "unavailable" if minute < 11 * 60 + 40 else "not_measured" if minute < 12 * 60 else "available"
        lines.append(json.dumps({"minute": stamp, "party": "cantina", "state": state}))
    lines += ["not json", json.dumps({"minute": "2026-11-01T12:00Z", "party": "cantina", "state": "available"})]
    (tmp_path / "minutes.log").write_text("\n".join(lines) + "\n")
    end_of_monday = 1_793_750_400 - 2 * 86400 + 86400  # 2026-11-03T00:00:00Z
    said = probe.report(config, "2026-11", now=end_of_monday)
    # 10 minutes unavailable, 20 not measured, 180 available; Sunday's line and the hour after closing do not count.
    assert said == [
        "cantina 2026-11: availability 94.74% (180 of 190 measured minutes; 20 not measured; 0 suspended by the "
        "party itself)"
    ]
    # A day on which the second host wrote nothing at all is not measured, never available.
    said = probe.report(config, "2026-11", now=end_of_monday + 86400)
    assert said == [
        "cantina 2026-11: availability 94.74% (180 of 190 measured minutes; 230 not measured; 0 suspended by the "
        "party itself)"
    ]
    # Two lines for one minute (a restart): the worse one counts, whichever came last.
    with (tmp_path / "minutes.log").open("a") as out:
        out.write(json.dumps({"minute": "2026-11-02T12:30Z", "party": "cantina", "state": "unavailable"}) + "\n")
        out.write(json.dumps({"minute": "2026-11-02T12:30Z", "party": "cantina", "state": "not_measured"}) + "\n")
    said = probe.report(config, "2026-11", now=end_of_monday)
    assert said == [
        "cantina 2026-11: availability 94.21% (179 of 190 measured minutes; 20 not measured; 0 suspended by the "
        "party itself)"
    ]
    # (B) of the eighteenth task: minutes the party suspended itself (its own switch, the service working) are apart:
    # neither available nor against the service. A minute that is also unavailable counts as unavailable.
    with (tmp_path / "minutes.log").open("a") as out:
        for minute in range(13 * 60, 13 * 60 + 30):
            stamp = f"2026-11-02T{minute // 60:02d}:{minute % 60:02d}Z"
            out.write(json.dumps({"minute": stamp, "party": "cantina", "state": "suspended"}) + "\n")
        out.write(json.dumps({"minute": "2026-11-02T13:00Z", "party": "cantina", "state": "unavailable"}) + "\n")
    said = probe.report(config, "2026-11", now=end_of_monday)
    assert said == [
        "cantina 2026-11: availability 92.55% (149 of 161 measured minutes; 20 not measured; 29 suspended by the "
        "party itself)"
    ]
    with pytest.raises(probe.ProbeError, match="YYYY-MM"):
        probe.report(config, "November")
    (tmp_path / "probe.json").write_text(json.dumps(document | {"api": "http://api.example.pt"}))
    with pytest.raises(probe.ProbeError, match="https"):
        probe.Config.read(tmp_path)
    night = {"id": "x", "host": "x.example.pt", "opening_hours": HOURS | {"from": "22:00", "to": "02:00"}}
    (tmp_path / "probe.json").write_text(json.dumps(document | {"parties": [night]}))
    with pytest.raises(probe.ProbeError, match="opening_hours"):
        probe.Config.read(tmp_path)
    (tmp_path / "probe.json").write_text(json.dumps({k: v for k, v in document.items() if k != "root"}))
    with pytest.raises(probe.ProbeError, match="root"):
        probe.Config.read(tmp_path)
    broken = {"id": "x", "host": "x.example.pt", "opening_hours": {"tz": "Mars/Phobos"}}
    (tmp_path / "probe.json").write_text(json.dumps(document | {"parties": [broken]}))
    with pytest.raises(probe.ProbeError, match="opening_hours"):
        probe.Config.read(tmp_path)


def test_the_probe_s_own_channels_are_tried_with_one_line_each() -> None:
    """alert-test sends one line to each of the probe's channels and says which took it; nothing is kept for a
    channel that did not."""
    from cunho.store import MemoryStore
    from tests.demo.test_verifier_watch import alerts_on

    hooks = Hooks()
    alerts = alerts_on(MemoryStore(), hooks)
    assert probe.alert_test(alerts, 1795000000.0) == [("hooks.one.example", True), ("alerts.two.example", True)]
    assert [line for _, line in hooks.got] and all("probe: test_alert at 2026-11-18T" in line for _, line in hooks.got)
    hooks.up["two"] = False
    assert probe.alert_test(alerts, 1795000000.0) == [("hooks.one.example", True), ("alerts.two.example", False)]
    assert alerts.undelivered() == 0 and alerts.held() == set()
