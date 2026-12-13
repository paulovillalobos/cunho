"""The automatic stop (src/cunho_verifier/guard.py): the service is run by one person, and protects itself when that
person does not react. A guarded start line not confirmed within four hours, four days without a sign of life, or
any guarded start line while the operator is away, stop it by itself; only the operator starts it again, once the
operator log says why it stopped. The time is the tests' own clock (the engine's), moved by hand."""

from __future__ import annotations

import datetime as dt
import json
import os
import random
import re
import secrets
import time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier import guard as guard_module
from cunho_verifier.guard import CONFIRM_WITHIN, LIFE_WITHIN, Guard, Limits
from cunho_verifier.texts import NOT_ACCEPTED, RESULTS, TILL
from cunho_verifier.watch import Channel, Lines, load_channels, load_customers
from tests.demo.test_verifier import CARD, VCT, Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.demo.test_verifier_parties import KEY, bearer, crafted
from tests.demo.test_verifier_pilot import API, CANTINA, a_healthy_node, fetched, node, start  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.demo.test_verifier_till import OWN, PAGE, code_for, cookie, enrolled, poll, present
from tests.demo.test_verifier_watch import TWO, channels_file
from tests.engine.helpers import Clock, Pki

DPO = {"url": "https://dpo.cantina.example/hook", "party": "cantina"}  # the customer channel of the party cantina
LINE = re.compile(
    r"(service_stopped|service_resumed) (unconfirmed_alert|no_sign_of_life|absence) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
)
CHANGE = re.compile(r"change [a-z_]+ cantina \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
SIGNAL = re.compile(r"signal [a-z_]+ \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


NUMBERED = re.compile(r"#([0-9]+) ([0-9a-f]{16}) (.*)")  # a customer line's number and chain (guard.numbered)


def plain(line: str) -> str:
    """A customer line without its number and chain (the tests of what a line says)."""
    found = NUMBERED.fullmatch(line)
    return found[3] if found else line


class Heard:
    """What each channel took: the operator's two by name, a customer channel by its party (without the number and
    chain every customer line carries: `raw` keeps them, as sent)."""

    def __init__(self) -> None:
        self.got: list[tuple[str, str]] = []
        self.raw: list[tuple[str, str]] = []

    def send(self, channel: Channel, body: bytes) -> bool:
        who = channel.party or ("one" if "one.example" in channel.url else "two")
        line = body.decode()
        line = json.loads(line)["t"] if line.startswith("{") else line
        self.raw.append((who, line))
        self.got.append((who, plain(line)))
        return True

    def of(self, who: str) -> list[str]:
        return [line for name, line in self.got if name == who]


def serving(node: Node, pki: Pki, tmp_path: Path, heard: Heard | None = None, **more: Any) -> TestClient:  # noqa: F811
    """The pilot process over the node's data directory, its alert file with the two channels and cantina's own."""
    for name in ("status.key", "status.pem"):
        (node.parties / name).write_bytes((pki.root / name).read_bytes())
    settings = module.Settings(
        f"https://api.{DOMAIN}",
        node.data,
        [],
        VCT,
        {},
        env=node.environ["VERIFIER_ENV"],
        domain=DOMAIN,
        wrap_key_file=node.k0,
        alerts_file=more.pop("alerts_file", None) or channels_file(tmp_path, [*TWO, DPO]),
        **more,
    )
    app = module.create_app(settings, fetch_list=crafted(node.parties), send_alert=(heard or Heard()).send)
    app.state.statuses.refresh()
    return TestClient(app)


def later(client: TestClient, clock: Clock, seconds: float) -> None:
    """Time passes; the refresher has kept the lists, as it does beside a real server; the process looks."""
    clock.now += seconds
    client.app.state.statuses.refresh()  # type: ignore[attr-defined]
    client.app.state.look()  # type: ignore[attr-defined]
    client.app.state.customers_done()  # type: ignore[attr-defined]  # (the customer lines' own worker)


def stopped(client: TestClient) -> dict[str, Any] | None:
    held = client.app.state.guard.stopped()  # type: ignore[attr-defined]
    return None if held is None else {name: value for name, value in held.items() if name not in ("id", "waited")}


def lisbon(moment: float, days: int = 0) -> str:
    return (dt.datetime.fromtimestamp(moment, ZoneInfo("Europe/Lisbon")).date() + dt.timedelta(days=days)).isoformat()


def test_a_guarded_start_line_unconfirmed_for_four_hours_stops_the_service(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A (and D, E): a start line of restart_unannounced that nobody confirms; at 4 h less a second nothing, at 4 h
    the service stops. A new session is refused at the API and at a till with service_stopped, the till says it is
    not available (the cashier uses the card), a session already open finishes, and the stop is told in one line
    to the operator's channels and to the party's own."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    _, till = enrolled(node, client)
    client.app.state.alerts.event("restart_unannounced")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN - 1)
    assert stopped(client) is None
    made = start(client)  # a session started just before the stop
    on_screen = code_for(client, till)
    later(client, clock, 1)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    refused = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert (refused.status_code, refused.json()) == (503, {"detail": "service_stopped"})
    at_till = client.post("/till/sessions", json={"page": PAGE}, headers=till)
    assert (at_till.status_code, at_till.json()) == (503, {"detail": "service_stopped"})
    # The till says so with its sentence for "not available": the page has it, and its script takes this answer
    # as the verifier's own and shows it.
    assert TILL["pt"]["not_available"] == "Indisponível: use a alternativa"
    assert TILL["pt"]["not_available"] in client.get("/till", headers=CANTINA | {"cookie": till["cookie"]}).text
    assert "said.detail === 'service_stopped'" in (module.PAGES / "till.js").read_text()
    # What was open finishes: the session at the API, and the code on the till's screen.
    _, request, _ = fetched(client, made)
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    from eudi_probe import jwe

    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    path = urlsplit_path(request["response_uri"])
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert client.post(path, content=f"response={sealed}", headers=form | CANTINA).status_code == 200
    handle = {"Request-Handle": made["handle"]}
    verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY) | API | handle)
    assert verdict.json()["state"] == "accepted"
    assert present(client, issued, on_screen).status_code == 200
    assert poll(client, till, on_screen).json()["result"]["outcome"] == "accepted"
    # Told once, everywhere it is owed; the party's channel hears that line and no alert.
    client.app.state.look()  # type: ignore[attr-defined]
    for who in ("one", "two", "cantina"):
        lines = [line for line in heard.of(who) if line.startswith("service_")]
        assert lines == [f"service_stopped unconfirmed_alert {guard_module.stamp(stopped(client)['at'])}"], who  # type: ignore[index]
    own = [
        line
        for line in heard.of("cantina")
        if not LINE.fullmatch(line) and not CHANGE.fullmatch(line) and not SIGNAL.fullmatch(line)
    ]
    assert own == [], "only its own lines: the stop, its signals, and the commands that changed it (its setup here)"
    assert [line.split()[1] for line in heard.of("cantina") if SIGNAL.fullmatch(line)] == ["restart_unannounced"]
    assert any("restart_unannounced" in line for line in heard.of("one"))


def urlsplit_path(url: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(url).path


def test_a_start_line_confirmed_in_time_stops_nothing(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A: confirmed at 3 h 59, the line stops nothing at 4 h or after; `alerts` shows what waits and when it would
    stop the service, and the confirmation is in the operator log."""
    client = serving(node, pki, tmp_path)
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    later(client, clock, 60)
    said = node.run("alerts")
    assert "to confirm: applied_set_not_taken - since" in said
    assert "unconfirmed, the service stops " in said
    later(client, clock, CONFIRM_WITHIN - 120)
    assert "1 start lines confirmed" in node.run("alerts", "confirm")
    later(client, clock, 3600)
    assert stopped(client) is None and "to confirm" not in node.run("alerts")
    assert (
        "alerts confirm: 1 start lines confirmed (applied_set_not_taken -" in (node.data / "operator.log").read_text()
    )


def test_two_days_without_a_sign_of_life_stop_the_service(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """B: a node counts from its init; `present` at 47 h moves the deadline; 48 h after the last one it stops.
    `alerts` says when the last sign of life was and when the stop would come."""
    client = serving(node, pki, tmp_path)
    initialised = clock.now
    later(client, clock, LIFE_WITHIN - 3600)
    assert stopped(client) is None
    node.run("present")
    said = node.run("alerts")
    assert f"last sign of life {guard_module.stamp(clock.now)}" in said
    assert f"the service stops at {guard_module.stamp(clock.now + LIFE_WITHIN)}" in said
    later(client, clock, LIFE_WITHIN - 1)
    assert stopped(client) is None and clock.now - initialised > LIFE_WITHIN
    later(client, clock, 1)
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]


def test_while_away_a_guarded_start_line_stops_the_service_at_once(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """C: an absence until the end of a day (Lisbon) suspends the sign-of-life rule, which counts again from its
    end; any guarded start line stops the service at once meanwhile. An absence of more than 3 days (the default
    of VERIFIER_ABSENCE_MOST), or of a day that is over, is refused."""
    client = serving(node, pki, tmp_path)
    node.run("absence", "on", lisbon(clock.now, 4), code=1)
    node.run("absence", "on", lisbon(clock.now, -1), code=1)
    node.run("absence", "on", "2026-13-01", code=1)
    node.run("absence", "off", code=1)
    assert "away until" in node.run("absence", "on", lisbon(clock.now, 3))
    later(client, clock, LIFE_WITHIN + 3600)  # past the sign of life, while away
    assert stopped(client) is None
    assert "a guarded start line stops the service at once" in node.run("alerts")
    client.app.state.alerts.event("restart_unannounced")  # type: ignore[attr-defined]
    later(client, clock, 1)
    assert stopped(client)["why"] == "absence"  # type: ignore[index]
    # Back: the operator writes the cause, resumes (which takes a sign of life), and ends the absence; the sign of
    # life counts from then.
    node.run("alerts")  # what waits is read first: resume confirms only what a command showed
    node.run("log", "note", "a restart while I was away: the provider's maintenance")
    node.run("resume")
    node.run("absence", "off")
    later(client, clock, LIFE_WITHIN - 10)
    assert stopped(client) is None
    later(client, clock, 10)
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]


def test_a_stop_survives_a_restart_and_only_resume_after_a_note_ends_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """D, G and E: a restarted process is as stopped as the one before; `resume` is refused until the operator log
    holds a note written after the stop; it then starts the service again, takes a sign of life, and tells every
    channel and the party's own, once."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    node.run("log", "note", "a note from before")
    client.app.state.alerts.event("restart_unannounced")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    at = stopped(client)["at"]  # type: ignore[index]
    again = serving(node, pki, tmp_path, heard)
    later(again, clock, 60)
    assert stopped(again) is not None
    assert again.post(
        "/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API
    ).json() == {"detail": "service_stopped"}
    assert "STOPPED since" in node.run("alerts")
    node.run("resume", code=1)
    node.run("log", "note", "the restart was the provider's maintenance; checked the host")
    said = node.run("resume")
    assert "started again" in said and stopped(again) is None
    later(again, clock, 60)
    assert again.app.state.guard.store.get("guard", "life") >= at  # type: ignore[attr-defined]
    start(again)
    for who in ("one", "two", "cantina"):
        lines = [line for line in heard.of(who) if line.startswith("service_")]
        assert [line.split()[:2] for line in lines] == [
            ["service_stopped", "unconfirmed_alert"],
            ["service_resumed", "unconfirmed_alert"],
        ], who
    log = (node.data / "operator.log").read_text()
    assert "resume: the service is started again after unconfirmed_alert" in log
    node.run("resume", code=1)  # not stopped


def test_a_party_s_own_channel_hears_only_its_lines(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """E and F: the customer channel of cantina hears that the service stopped and started again, and one line for
    each command that changed cantina (the command, the party, the time); no alert, and nothing of another party.
    The operator's two channels hear no change line."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    customers = load_customers(channels_file(tmp_path, [*TWO, DPO]))
    assert list(customers) == ["cantina"] and len(load_channels(channels_file(tmp_path, [*TWO, DPO]))) == 2
    client.app.state.alerts.event("till_cookie_unknown", "cantina")  # type: ignore[attr-defined]
    till_id, _ = enrolled(node, client)
    node.run("till", "revoke", till_id)
    node.write("cantina", name="Cantina Nova")
    node.run("apply")
    later(client, clock, 1)
    signals = [line for line in heard.of("cantina") if line.startswith("signal ")]
    assert [line.split()[:2] for line in signals] == [["signal", "till_cookie_unknown"]]  # its own, and once
    changes = [line for line in heard.of("cantina") if not line.startswith("signal ")]
    got = changes[2:]  # (after the cert request and cert load of its setup)
    assert [line.split()[:3] for line in changes[:2]] == [
        ["change", "cert_request", "cantina"],
        ["change", "cert_load", "cantina"],
    ]
    assert [line.split()[:3] for line in got] == [
        ["change", "till_add", "cantina"],
        ["change", "till_confirm", "cantina"],
        ["change", "till_revoke", "cantina"],
        ["change", "apply", "cantina"],
    ]
    assert all(CHANGE.fullmatch(line) for line in got) and all(SIGNAL.fullmatch(line) for line in signals)
    assert not [line for line in heard.of("one") + heard.of("two") if line.startswith("change")]
    assert any("till_cookie_unknown" in line for line in heard.of("one"))


def test_an_unauthenticated_flood_does_not_stop_the_service(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The rules anyone on the internet can start (made-up till cookies, an error of ours on an enrolment, cards of
    an issuer nobody lists) are alerts only: held for hours unconfirmed, they stop nothing."""
    client = serving(node, pki, tmp_path)
    node.run("till", "add", "cantina", "student-card", "balcão 2")  # (an enrolment pending: /till/enrol reads a body)
    for _ in range(10):
        client.post("/till/sessions", json={"page": PAGE}, headers=OWN | cookie(secrets.token_urlsafe(32)))
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    real = store.get
    monkeypatch.setattr(
        store, "get", lambda ns, key: (_ for _ in ()).throw(RuntimeError("x")) if ns == "enrol" else real(ns, key)
    )
    for _ in range(5):
        client.post("/till/enrol", json={"code": "0123456789abcdef." + "A" * 43}, headers=OWN)
    monkeypatch.setattr(store, "get", real)
    client.app.state.look()  # type: ignore[attr-defined]
    held = client.app.state.alerts.held()  # type: ignore[attr-defined]
    assert {"till_cookie_unknown|cantina", "internal_error|-"} <= held
    later(client, clock, CONFIRM_WITHIN * 3)
    assert stopped(client) is None and client.app.state.guard.unconfirmed() == []  # type: ignore[attr-defined]
    assert set(guard_module.ALERT_ONLY) >= {"till_cookie_unknown", "internal_error", "issuer_not_listed"}
    assert not any(guard_module.guarded(rule) for rule in guard_module.ALERT_ONLY)


def test_an_administrator_s_login_on_the_host_waits_for_confirmation_and_is_not_sent_again(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A and I6: the host's hook writes /run/marks/admin-login (here a file of the test's): a value not seen before
    starts admin_login for the automatic stop, once, however old its moment (the process may have been down), and
    nothing goes to the channels from the process (the hook told them). A malformed line or a value seen before
    counts for nothing."""
    heard = Heard()
    mark = tmp_path / "marks" / "admin-login"
    mark.parent.mkdir()
    client = serving(node, pki, tmp_path, heard, admin_login_mark=mark)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    for written in (f"{'B' * 32} {int(clock.now)}", "junk", "x" * 200):
        mark.write_text(written)
        later(client, clock, 1)
        assert guard.unconfirmed() == [], written
    mark.write_text(f"{'c' * 32} {int(clock.now) - 7200}\n")  # a login two hours before this look
    later(client, clock, 1)
    later(client, clock, 1)
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["admin_login"]
    assert not any("admin_login" in line for who, line in heard.got if who != "cantina"), "the hook told them"
    assert [line.split()[:2] for line in heard.of("cantina") if "admin_login" in line] == [["signal", "admin_login"]]
    node.run("alerts")  # read, then confirmed
    node.run("alerts", "confirm")
    later(client, clock, 1)
    assert guard.unconfirmed() == [], "the same mark counts once"
    later(client, clock, CONFIRM_WITHIN)
    assert stopped(client) is None


def test_every_command_says_what_it_did_and_exits_two_when_it_could_not(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """H: each command writes its line in the operator log; one that changed something and could not write it
    exits 2 and says what is so."""
    node.run("present")
    node.run("absence", "on", lisbon(time.time(), 3))
    node.run("absence", "off")
    node.run("alerts", "confirm")
    log = (node.data / "operator.log").read_text()
    for said in ("present: a sign of life", "absence on: away until", "absence off: back", "alerts confirm: 0"):
        assert said in log
    (node.data / "operator.log").chmod(0o400)
    try:
        node.run("present", code=2)
    finally:
        (node.data / "operator.log").chmod(0o600)


def test_the_till_and_the_log_do_not_say_why_a_card_was_not_taken(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """I: a refusal for the card's own state or for a party's rule is one code in the log and on the till's
    screen (not_accepted, with the one neutral sentence); the party's own software is told the code."""
    client = serving(node, pki, tmp_path)
    _, till = enrolled(node, client)
    inactive = Issued(issued.issuer, issued.wallet, {**CARD, "student_status": "Suspenso"})
    made = code_for(client, till)
    capsys.readouterr()
    present(client, inactive, made)
    assert poll(client, till, made).json()["result"] == {"outcome": "refused", "code": "not_accepted"}
    said = capsys.readouterr().err
    assert "refused: not_accepted" in said and "rule" not in said
    for language in RESULTS:
        assert RESULTS[language]["not_accepted"] == NOT_ACCEPTED[language]
    assert module.NOT_ACCEPTED_CODES == {
        "credential_expired",
        "not_yet_valid",
        "no_status",
        "revoked",
        "suspended",
        "rule",
        "issuer_country",
    }
    api = start(client)
    _, request, _ = fetched(client, api)
    from eudi_probe import jwe

    presentation = inactive.present(request["nonce"], client_id=request["client_id"])
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    client.post(urlsplit_path(request["response_uri"]), content=f"response={sealed}", headers=form | CANTINA)
    handle = {"Request-Handle": api["handle"]}
    told = client.get(f"/v1/parties/cantina/requests/{api['id']}", headers=bearer(KEY) | API | handle).json()
    assert (told["code"], told["claim"]) == ("rule", "student_status")


def test_the_probe_is_told_the_backlog_and_the_stop_and_tells_a_wrong_yes(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """J and D: on its own till's call the probe is told the node's alert backlog and whether it stopped; a stopped
    node is a minute unavailable, not a failure of the probe's checks; and a revoked card accepted is told to the
    node, where it waits for the operator's confirmation like any guarded start line, without a second line."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    running = world.probe()
    found = running.round()
    assert found["accept"] and found["refuse"] and found["stopped"] is False
    # I2: the probe's till alone is told the real code, so the probe proves a revoked card is refused as revoked.
    holder = probe._load_key(world.folder / "holder.key")
    revoked = (world.folder / "card-revoked.txt").read_text().strip()
    check = probe.check(world.config, world.web, revoked, holder, ("refused", "revoked"), roots=[node.root], now=now[0])
    assert check.ok and check.got == ("refused", "revoked")
    # I1: the probe is ours: no customer line is ever left for it (its till was added and confirmed above).
    assert not [key for key, _ in world.app.state.sessions.store.items("notice") if key.startswith("probe|")]
    owed, halted = running._inside(False)
    assert owed == world.app.state.alerts.undelivered() and halted is False
    guard = world.app.state.guard
    assert guard.unconfirmed() == []
    # A revoked card accepted: the node accepts a second card of the probe's in the round (here the valid one again,
    # as a node that took the revoked card for valid would), and the probe says so on its call. The node is the
    # witness (M2 of the final attack): it saw two accepted and none refused.
    real = probe.check
    valid = (world.folder / "card-valid.txt").read_text().strip()

    def accepting(*args: Any, **more: Any) -> probe.Check:
        if args[4] == ("refused", "revoked"):
            real(args[0], args[1], valid, args[3], ("accepted", None), **more)
            return probe.Check(False, "accepted", True, ("accepted", None))
        return real(*args, **more)

    monkeypatch.setattr(probe, "check", accepting)
    now[0] += 60
    world.app.state.statuses.refresh()
    running.round()
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["probe_refuse_failed"]
    assert not any("probe_refuse_failed" in line for line in world.node_hooks.lines())
    monkeypatch.setattr(probe, "check", real)
    # The node stops: the probe counts its minutes as unavailable, and says nothing of its checks.
    guard.confirm(everything=True)
    guard.stop(now[0], "absence", ["-"])
    for _ in range(3):
        now[0] += 60
        world.app.state.statuses.refresh()
        found = running.round()
    assert found["stopped"] is True and found["parties"] == {"cantina": "unavailable"}
    assert not [rule for rule in running.alerts.held() if "probe_accept" in rule or "probe_refuse" in rule]  # type: ignore[union-attr]
    # Another party's till has no such call.
    client = TestClient(world.app)
    _, till = enrolled(node, client)
    assert client.post("/till/probe", json={}, headers=till).status_code == 404


def test_a_login_on_the_second_host_is_guarded_through_the_probe(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Point 2 of the tenth task: the second host's login hook writes its mark; the probe passes each new value on
    its own till's call, remembers it only once the node answered 200, and tries again at each call until then
    (a node that cannot be reached loses nothing). The node notes admin_login for `second-host`, once per value
    (a replay counts for nothing), without a line to the operator's channels; only the probe's own till can deliver
    it. Unconfirmed, it stops the service four hours later; during an absence, at once."""
    import dataclasses

    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    mark = tmp_path / "second-host-marks" / "admin-login"
    mark.parent.mkdir()
    running = world.probe()
    running.config = dataclasses.replace(world.config, login_mark=mark)
    guard = world.app.state.guard
    running.round()
    guard.confirm(everything=True)  # (what the probe's own setup left)
    mark.write_text(mark_line("e", now[0]))
    world.web.node_up = False
    now[0] += 60
    running.round()
    assert not (world.folder / probe.LOGINS_TOLD).exists(), "not told: kept for the next call"
    assert json.loads((world.folder / probe.LOGINS_PENDING).read_text()) == [mark_line("e", now[0] - 60).strip()]
    world.web.node_up = True
    now[0] += 60
    world.app.state.statuses.refresh()
    running.round()
    # Its four hours count from when the node took it (N6 of the second attack); its own moment, two minutes before,
    # orders and labels it.
    assert guard.unconfirmed() == [("admin_login", "second-host", now[0])]
    assert [row.get("at") for _, row in guard.store.items("unconfirmed")] == [float(int(now[0] - 120))]
    assert "e" * 32 in json.loads((world.folder / probe.LOGINS_TOLD).read_text())
    assert json.loads((world.folder / probe.LOGINS_PENDING).read_text()) == []
    assert not any("admin_login" in line for line in world.node_hooks.lines()), "the hook told the channels"
    assert "to confirm: admin_login second-host since" in node.run("alerts")
    # Told again (its memory lost), and replayed: one occurrence all the same.
    (world.folder / probe.LOGINS_TOLD).unlink()
    running._inside(False)
    running._inside(False)
    assert len(guard.unconfirmed()) == 1
    # Only the probe's own till delivers it; a line of another form is refused.
    client = TestClient(world.app)
    _, till = enrolled(node, client)
    login = {"wrong_yes": False, "second_host_login": f"{'f' * 32} {int(now[0])}"}
    assert client.post("/till/probe", json=login, headers=till).status_code == 404
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": f"https://probe.{DOMAIN}", "Cookie": f"{probe.COOKIE}={token}"}
    junk = {"wrong_yes": False, "second_host_login": "f" * 32}
    assert world.web.post(f"https://probe.{DOMAIN}/till/probe", json=junk, headers=own).status_code == 400
    assert len(guard.unconfirmed()) == 1
    # Unconfirmed: the stop four hours later.
    now[0] += CONFIRM_WITHIN
    world.app.state.look()
    assert guard.stopped()["why"] == "unconfirmed_alert"
    node.run("alerts")
    node.run("log", "note", "the second login was mine, for the restore drill")
    node.run("resume")
    # During an absence: at once.
    node.run("absence", "on", lisbon(now[0], 1))
    mark.write_text(mark_line("1", now[0]))
    now[0] += 60
    world.app.state.statuses.refresh()
    running.round()
    world.app.state.look()
    assert guard.stopped()["why"] == "absence"


def test_signal_lines_reach_the_parties_once_an_hour_and_go_on_during_an_absence(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """Point 1 of the tenth task: each rule of SIGNALS gives the parties `signal <rule> <UTC time>` when it starts,
    whether or not the operator reads his channels: one about a party to that party alone (without its entry's
    name), one about the node to every party; at most one an hour for each rule and party, however often it starts
    (here a flood of made-up cookies); during an absence too. The probe gets none; an alert-only rule that is not
    in the list gives none."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    alerts = client.app.state.alerts  # type: ignore[attr-defined]
    assert guard_module.SIGNALS == (
        *guard_module.GUARDED,
        "admin_login_second_host",
        "till_cookie_unknown",
        "guard_failed",
        "internal_error",
        "issuer_certificate_revoked",
        "node_unreachable",
        "backup_missing",
        "log_copy_missing",
        "log_retention_missing",
        "second_retention_missing",
        "unit_failed",
        "backup_pin_old",
        "backup_pin_broken",
        "backup_odd_name",
        "backup_pile",
        "logins_overflow",
    )
    # I4 of review 9: a login on each host, in the same hour: each its own line, which says which host. And point
    # 2 of the fourteenth task: a guarded rule is never grouped: every occurrence is a line of its own.
    guard = client.app.state.guard  # type: ignore[attr-defined]
    for _ in range(3):
        guard.noted("admin_login", None, clock.now)
        clock.now += 1
    guard.noted("admin_login", guard_module.SECOND_HOST, clock.now)
    guard.noted("restart_unannounced", None, clock.now)
    guard.noted("restart_unannounced", None, clock.now + 1)
    later(client, clock, 1)
    hosts = [line.split()[1] for line in heard.of("cantina") if line.startswith("signal ")]
    assert hosts == ["admin_login"] * 3 + ["admin_login_second_host"] + ["restart_unannounced"] * 2
    guard.confirm(everything=True)
    heard.got.clear()

    def signals() -> list[str]:
        return [line for line in heard.of("cantina") if line.startswith("signal ")]

    for _ in range(5):
        alerts.event("till_cookie_unknown", "cantina", holds=1)
        clock.now += 2
    alerts.event("issuer_certificate_revoked:uni", "cantina")
    alerts.event("sessions_flooded", "cantina")  # alert-only and not a signal
    later(client, clock, 1)
    assert [line.split()[1] for line in signals()] == ["till_cookie_unknown", "issuer_certificate_revoked"]
    assert all(SIGNAL.fullmatch(line) and "uni" not in line for line in signals())
    clock.now += 3600
    alerts.event("till_cookie_unknown", "cantina", holds=1)
    later(client, clock, 1)
    assert [line.split()[1] for line in signals()].count("till_cookie_unknown") == 2, "again after an hour"
    node.run("absence", "on", lisbon(clock.now, 1))
    client.app.state.guard.noted("applied_set_not_taken", None, clock.now)  # type: ignore[attr-defined]
    later(client, clock, 1)
    assert signals()[-1].startswith("signal applied_set_not_taken ")
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    assert not [key for key, _ in store.items("notice") if key.startswith("probe|")]


def test_a_signal_of_one_party_never_reaches_another(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of review 7 (its A1): six made-up cookies on probe.<domain> start till_cookie_unknown for the probe's
    party, which anyone can do: it goes to nobody (the probe is ours), never to every party; nor does one of a
    party no longer in the set. A rule of the node still goes to every party."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    alerts = client.app.state.alerts  # type: ignore[attr-defined]
    alerts.event("till_cookie_unknown", "probe", holds=1)
    alerts.event("till_cookie_unknown", "biblioteca", holds=1)  # (not in the set)
    later(client, clock, 1)
    assert [line for line in heard.of("cantina") if line.startswith("signal ")] == []
    alerts.event("internal_error")
    later(client, clock, 1)
    assert [line.split()[1] for line in heard.of("cantina") if line.startswith("signal ")] == ["internal_error"]


def test_a_change_of_the_settings_is_told_after_a_year_s_closing_and_a_note_cannot_hide_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2 of review 7 (its A2 and A3): after the year's closing moved operator.log aside, a start with other
    settings is still told (`change settings`), and the new log's first line of the process is its settings line;
    a `log note` that holds a settings-like text is never read as the last settings."""
    heard = Heard()
    with serving(node, pki, tmp_path, heard):
        pass
    log = node.data / "operator.log"
    log.rename(node.data / "operator-2026.log")  # the year's closing
    clock.now += 60
    with serving(node, pki, tmp_path, heard, limits=Limits(4 * 3600, 30 * 86400, 3)) as client:
        later(client, clock, 1)
    changes = [line for line in heard.of("cantina") if line.startswith("change settings")]
    assert len(changes) == 1, "A2: told after the closing"
    assert re.fullmatch(r"\S+ settings: confirm_within=14400 life_within=2592000 .*", log.read_text().splitlines()[0])
    # A3: a note that looks like the next values does not hide them.
    first = guard_module.last_settings(log)
    wanted = re.sub(r"life_within=\d+", "life_within=86400", first or "")
    node.run("log", "note", f"routine settings: {wanted}")
    clock.now += 60
    with serving(node, pki, tmp_path, heard, limits=Limits(4 * 3600, 86400, 3)) as client:
        later(client, clock, 1)
    assert len([line for line in heard.of("cantina") if line.startswith("change settings")]) == 2, "A3"
    assert guard_module.last_settings(log) == wanted
    # And the same settings after a closing are written again to the new log, and told to nobody.
    log.rename(node.data / "operator-2027.log")
    clock.now += 60
    with serving(node, pki, tmp_path, heard, limits=Limits(4 * 3600, 86400, 3)) as client:
        later(client, clock, 1)
    assert guard_module.last_settings(log) == wanted
    assert len([line for line in heard.of("cantina") if line.startswith("change settings")]) == 2


def test_a_restored_mark_that_does_not_read_stops_the_service_all_the_same(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L3 of review 7 (its A4): a file at the restored mark's place that does not read as a mark (too long, a
    directory) stops the service with the reason `restored`: only an absent file means "not restored"."""
    mark = tmp_path / "marks" / "restored"
    mark.parent.mkdir()
    with serving(node, pki, tmp_path, restored_mark=mark) as client:
        assert stopped(client) is None, "no file: not restored"
    mark.write_text(mark_line("d", clock.now).rstrip("\n") + " " + "x" * 120 + "\n")
    clock.now += 60
    with serving(node, pki, tmp_path, restored_mark=mark) as client:
        assert stopped(client) == {"at": clock.now, "why": "restored"}
        node.run("alerts")
        node.run("log", "note", "a restore mark written badly: the restore was mine")
        node.run("resume")
    mark.unlink()
    mark.mkdir()
    clock.now += 60
    with serving(node, pki, tmp_path, restored_mark=mark) as client:
        assert stopped(client) == {"at": clock.now, "why": "restored"}


def test_second_host_logins_must_be_recent_and_few(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L4 of review 7 (its A5): the moment of a second host login is of the last eight days and not ahead of the clock
    (refused otherwise); at most SECOND_LOGINS_MINUTE new values are taken a minute (later past that, for the probe
    to send again: never dropped); the rows end with their two days. Since finding 8 of the first installation,
    each is the login's own result in a 200 answer, which always says whether the service is stopped. (Sent one a
    call here, as a probe of an earlier release does: its result also as `second_host_login`.)"""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": f"https://probe.{DOMAIN}", "Cookie": f"{probe.COOKIE}={token}"}
    url = f"https://probe.{DOMAIN}/till/probe"

    def send(value: str, moment: float) -> str:
        body = {"wrong_yes": False, "second_host_login": f"{value} {int(moment)}"}
        answer = world.stated(body)  # (signed by the probe's statement key)
        assert answer.status_code == 200 and answer.json()["stopped"] is False, answer.text
        return str(answer.json()["second_host_login"])

    assert (
        world.web.post(url, json={"second_host_login": f"{'c' * 32} {int(now[0])}"}, headers=own).json()[
            "second_host_login"
        ]
        == "unsigned"
    ), "the till's cookie alone: no statement is taken"
    assert send("a" * 32, now[0] - 9 * 86400) == "refused"
    assert send("a" * 32, now[0] + 3600) == "refused"
    now[0] = (int(now[0] // 60) + 1) * 60  # (the start of a minute)
    results = [send(f"{number:032x}", now[0]) for number in range(module.SECOND_LOGINS_MINUTE + 2)]
    assert results == ["taken"] * module.SECOND_LOGINS_MINUTE + ["later", "later"]
    assert send(f"{0:032x}", now[0]) == "known", "one taken already is a replay: nothing new"
    store = world.app.state.sessions.store
    assert len(store.items("secondlogin")) == module.SECOND_LOGINS_MINUTE
    now[0] += 60
    assert send(f"{module.SECOND_LOGINS_MINUTE:032x}", now[0] - 60) == "taken", "the next minute takes it"
    now[0] += module.SECOND_LOGIN_KEEP + 1
    assert store.items("secondlogin") == []


def test_a_line_for_every_party_waits_while_the_set_does_not_read(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L5 of review 7: a `present` line for every party is kept while the set of parties does not read, and given
    to each party once it does: never dropped without a word."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    applied = client.app.state.applied  # type: ignore[attr-defined]
    real = applied.current

    def broken() -> Any:
        raise module.PartiesError("the set does not read just now")

    applied.current = broken
    node.run("present")
    clock.now += 1
    client.app.state.look()  # type: ignore[attr-defined]
    client.app.state.customers_done()  # type: ignore[attr-defined]
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    assert [key for key, _ in store.items("notice") if key.startswith("*|")], "kept"
    applied.current = real
    later(client, clock, 1)  # one round: the line for every party is made one per party, and sent, in it
    assert [line.split()[0] for line in heard.of("cantina")].count("present") == 1


def test_present_and_alerts_say_when_the_next_stop_comes_in_lisbon(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """M1 of review 7: two days are shorter than a weekend; `present` and `alerts` print the next stop with its
    day and time in Lisbon, and VERIFIER.md says what a weekend needs."""
    serving(node, pki, tmp_path)
    said = node.run("present")
    ends = clock.now + LIFE_WITHIN
    local = dt.datetime.fromtimestamp(ends, ZoneInfo("Europe/Lisbon"))
    assert f"the service stops at {guard_module.stamp(ends)} ({local:%A %Y-%m-%d %H:%M} in Lisbon)" in said
    assert f"({local:%A %Y-%m-%d %H:%M} in Lisbon)" in node.run("alerts")
    docs = (Path(module.__file__).parents[2] / "docs" / "VERIFIER.md").read_text()
    assert "a `present` on Friday morning\n  means a stop on Sunday morning" in docs


def test_a_change_of_a_party_s_channel_is_told_at_the_former_and_the_new(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """(A) of the eleventh task: the first reading of a party's channels says nothing; a change says `change channel
    <party> <UTC time>` at the former address, although it is no longer in the alerts file, and at the new one, and
    the operator log says so; a removal says it at the former address alone. No address is kept in the clear, nor
    written in a line or the log."""

    class ByAddress(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            self.raw.append((channel.url, body.decode()))
            self.got.append((channel.url, plain(body.decode())))
            return True

    heard = ByAddress()
    client = serving(node, pki, tmp_path, heard)
    reload = client.app.state.reload  # type: ignore[attr-defined]
    assert reload()
    later(client, clock, 1)

    def told(url: str) -> list[str]:
        return [line for line in heard.of(url) if line.startswith("change channel")]

    assert told(DPO["url"]) == [], "the first reading says nothing"
    # L1 of review 8: the yearly rotation of the master secret seals the former destinations again.
    node.run("key", "rotate", "master")
    assert reload()
    moved = {"url": "https://dpo-new.cantina.example/hook", "party": "cantina"}
    channels_file(tmp_path, [*TWO, moved])
    assert reload()
    later(client, clock, 1)
    later(client, clock, 1)
    assert [line.split()[:3] for line in told(DPO["url"])] == [["change", "channel", "cantina"]], "the former"
    assert [line.split()[:3] for line in told(moved["url"])] == [["change", "channel", "cantina"]], "the new"
    assert all(
        re.fullmatch(r"change channel cantina \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", line) for line in told(moved["url"])
    )
    log = (node.data / "operator.log").read_text()
    assert "change channel: the customer channels of cantina changed" in log and "dpo" not in log
    channels_file(tmp_path, TWO)  # the party's last channel removed
    assert reload()
    later(client, clock, 1)
    later(client, clock, 1)
    assert len(told(moved["url"])) == 2, "the former (the last one) hears of its removal"
    stored = b"".join(path.read_bytes() for path in node.data.glob("requests.db*"))
    assert b"dpo-new.cantina.example" not in stored and b"dpo.cantina.example" not in stored


def test_a_former_channel_is_still_reached_after_rotations_made_while_the_process_was_stopped(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """N2 of review 9: the master secret is rotated twice while no process runs (the command seals the channel
    destinations again itself); the next process starts under the newest secret, the party's channel changes, and
    the former address still hears `change channel`."""

    class ByAddress(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            self.raw.append((channel.url, body.decode()))
            self.got.append((channel.url, plain(body.decode())))
            return True

    heard = ByAddress()
    first = serving(node, pki, tmp_path, heard)
    assert first.app.state.reload()  # type: ignore[attr-defined]  # (the first reading: kept, nothing said)
    del first  # the process stops
    node.run("key", "rotate", "master")
    node.run("key", "rotate", "master")
    log = (node.data / "operator.log").read_text()
    assert log.count("; 1 sealed channel destinations sealed again under it") == 2
    moved = {"url": "https://dpo-new.cantina.example/hook", "party": "cantina"}
    channels_file(tmp_path, [*TWO, moved])
    client = serving(node, pki, tmp_path, heard)  # (it writes the alerts file it is given: here the moved one)
    channels_file(tmp_path, [*TWO, moved])
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    told = [line for line in heard.of(DPO["url"]) if line.startswith("change channel cantina ")]
    assert len(told) == 1, "the former address hears it, two rotations later"


def test_the_operator_stops_the_service_himself_after_a_note(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """(B) of the eleventh task: `stop` needs a note of its cause first, stops the service as the automatic stop
    does with the reason `operator` (its line to every channel and every party's), survives a restart, and only
    `resume` after a note written after its line ends it. `absence on` beyond the maximum says to use it."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    capsys.readouterr()
    node.run("absence", "on", lisbon(clock.now, 10), code=1)
    assert "stop the service yourself (stop)" in capsys.readouterr().err
    node.run("stop", code=1)
    assert "write the cause of the stop first with log note" in capsys.readouterr().err
    node.run("log", "note", "an old note, of another matter")
    clock.now += 86400 + 60
    node.run("stop", code=1)  # (I7 of review 9: a note older than a day does not stand for this stop's cause)
    node.run("log", "note", "two weeks away, nobody to look after it")
    assert "stopped (stop#" in node.run("stop")
    assert stopped(client) == {"at": clock.now, "why": "operator"}
    later(client, clock, 1)
    assert any(line.startswith("service_stopped operator ") for line in heard.of("cantina"))
    assert any(line.startswith("service_stopped operator ") for line in heard.of("one"))
    node.run("stop", code=1)  # stopped already
    with serving(node, pki, tmp_path, heard) as restarted:
        assert stopped(restarted)["why"] == "operator"  # type: ignore[index]
        refused = restarted.post(
            "/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API
        )
        assert (refused.status_code, refused.json()) == (503, {"detail": "service_stopped"})
    node.run("resume", code=1)  # the note was before the stop's line
    node.run("alerts")
    node.run("log", "note", "back")
    assert "started again" in node.run("resume")
    assert stopped(client) is None


def test_the_parties_hear_each_present_confirm_and_absence(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """(a) of the tenth task: every party's channel hears `present <UTC time>`, `confirm <n> <UTC time>`, `absence on
    <last day> <UTC time>` and `absence off <UTC time>` (also when an absence ends by itself), so that the
    customer's own staff audit the automatic stop."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    node.run("present")
    client.app.state.guard.noted("applied_set_not_taken", None, clock.now)  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    day = lisbon(clock.now, 1)
    node.run("absence", "on", day)
    node.run("absence", "off")
    node.run("absence", "on", lisbon(clock.now))
    later(client, clock, 86400 + 60)  # the day is over: the absence ends by itself
    later(client, clock, 1)
    audit = [line for line in heard.of("cantina") if not line.startswith(("signal ", "change "))]
    # L2 of review 8: to the minute, and `absence on` without its date (the contract's notice gives the dates).
    minute = r"\d{4}-\d\d-\d\dT\d\d:\d\dZ"
    patterns = (
        rf"present {minute}",
        rf"confirm 1 {minute}",
        rf"absence on {minute}",
        rf"absence off {minute}",
        rf"absence on {minute}",
        rf"absence off {minute}",
    )
    assert len(audit) == len(patterns) and all(re.fullmatch(p, line) for p, line in zip(patterns, audit, strict=True))


def test_a_change_of_the_settings_is_logged_and_told_to_the_parties(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """(d) of the tenth task: the settings that decide the stop are written to the operator log at the first start
    and whenever a start finds them changed, which also goes to every party as `change settings <UTC time>`; the same
    settings again say nothing; `alerts` prints the values in force."""
    heard = Heard()
    with serving(node, pki, tmp_path, heard):
        pass
    log = node.data / "operator.log"
    assert log.read_text().count("settings: confirm_within=14400 life_within=172800 absence_most=3 crl_age_most=") == 1
    with serving(node, pki, tmp_path, heard):
        pass
    assert log.read_text().count(" settings: ") == 1, "the same settings again say nothing"
    clock.now += 60
    with serving(node, pki, tmp_path, heard, limits=Limits(4 * 3600, 96 * 3600, 3)) as client:
        later(client, clock, 1)
    assert log.read_text().count(" settings: ") == 2 and "life_within=345600" in log.read_text()
    assert [line.split()[:2] for line in heard.of("cantina") if line.startswith("change settings")] == [
        ["change", "settings"]
    ]
    assert "settings in force (as the process last started" in node.run("alerts")
    assert "life_within=345600" in node.run("alerts")


def test_the_limits_are_settings_and_each_rule_stops_or_does_not_as_its_list_says() -> None:
    """The limits come from the settings, and what the two lists say is what happens: a start line of each guarded
    rule stops the service when it is not confirmed in time; one of each alert-only rule never does."""
    from cunho.store import MemoryStore

    assert Limits.from_env({}) == Limits(4 * 3600, 48 * 3600, 3)
    assert Limits.from_env({"VERIFIER_CONFIRM_WITHIN": "600", "VERIFIER_LIFE_WITHIN": "3600"}) == Limits(600, 3600)
    for wrong in ("0", "59", "x", "-5", str(32 * 86400)):
        with pytest.raises(module.ConfigError):
            Limits.from_env({"VERIFIER_CONFIRM_WITHIN": wrong})
    now = time.time()
    for rule in (*guard_module.GUARDED, *guard_module.ALERT_ONLY, "issuer_certificate_revoked:uni"):
        guard = Guard(MemoryStore(lambda: time.time()))
        guard.present(now)
        guard.started(rule, None, now)
        guard.noted(rule, None, now)
        stops = guard.due(now + CONFIRM_WITHIN)
        assert (stops == "unconfirmed_alert") is (rule in guard_module.GUARDED), rule


def test_a_host_mark_is_one_line_of_a_moment_near_now_in_a_regular_file(tmp_path: Path) -> None:
    """The host's marks (the deploy procedure's, an administrator's login): read, never written or deleted; only a
    regular file of at most 100 bytes holding `<32 hex digits> <UTC seconds>`, of a moment within the window."""
    from cunho_verifier.watch import read_mark

    now = 1_800_000_000.0
    mark = tmp_path / "deploy"
    assert read_mark(mark, now, 15) is None and read_mark(None, now, 15) is None
    mark.write_text(f"{'a' * 32} {int(now) - 10}\n")
    assert read_mark(mark, now, 15) == "a" * 32 and mark.exists()
    for written in (
        f"{'a' * 32} {int(now) - 20}",  # outside the window
        f"{'A' * 32} {int(now)}",  # not lower-case hex
        f"{'a' * 31} {int(now)}",
        f"{'a' * 32} {int(now)}\n\n",
        f"{'a' * 32}  {int(now)}",
        f"{'a' * 32} {int(now)} " + "x" * 80,  # longer than a mark
    ):
        mark.write_text(written)
        assert read_mark(mark, now, 15) is None, written
    target = tmp_path / "elsewhere"
    target.write_text(f"{'a' * 32} {int(now)}")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert read_mark(link, now, 15) is None, "a link is not a regular file"
    assert read_mark(tmp_path, now, 15) is None


def mark_line(value: str, moment: float) -> str:
    return f"{value * 32} {int(moment)}\n"


def test_a_host_restart_is_told_and_a_process_restart_alone_is_guarded(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L4 and L1 of the reviews: a start that finds a boot mark of the host with an unseen value, a recent moment and
    a host uptime that agrees with it is host_restarted (an alert only: the provider's maintenance does not stop the
    service, not even during an absence); one that finds a new deploy mark (up to 120 seconds old: the old container
    may take its time to stop) is announced; one that finds neither is restart_unannounced, which is guarded. A hand
    that deletes the store's row of the boot mark does not make an old mark count again: the uptime says no."""
    marks = tmp_path / "marks"
    marks.mkdir()
    boot, deploy = marks / "host-boot", marks / "deploy"
    up = [30.0]  # the kernel's uptime: the host booted half a minute ago

    def started_with() -> TestClient:
        return serving(node, pki, tmp_path, host_boot_mark=boot, deploy_mark=deploy, uptime=lambda: up[0])

    node.run("absence", "on", lisbon(clock.now, 3))
    boot.write_text(mark_line("a", clock.now - 20))
    with started_with() as client:
        client.app.state.look()  # type: ignore[attr-defined]
        held, guard = client.app.state.alerts.held(), client.app.state.guard  # type: ignore[attr-defined]
        assert "host_restarted|-" in held and "restart_unannounced|-" not in held
        assert guard.unconfirmed() == [] and guard.stopped() is None
        store = client.app.state.sessions.store  # type: ignore[attr-defined]
    clock.now += 60  # a while passes: past the start window, the next start is a start of its own
    up[0] += 60
    deploy.write_text(mark_line("b", clock.now - 100))  # written, then the old container took 100 s to stop
    with started_with() as client:
        assert client.app.state.guard.unconfirmed() == []  # type: ignore[attr-defined]
    clock.now += 3600
    up[0] += 3600
    store.delete("marks", "boot")  # a hand inside the container, before it ends the process
    with started_with() as client:  # an old boot (the uptime says so), the same deploy mark: neither is new
        client.app.state.look()  # type: ignore[attr-defined]
        guard = client.app.state.guard  # type: ignore[attr-defined]
        assert "host_restarted|-" not in {held for held in client.app.state.alerts.held() if held.startswith("host")}  # type: ignore[attr-defined]
        assert [rule for rule, _, _ in guard.unconfirmed()] == ["restart_unannounced"]
        assert guard.stopped()["why"] == "absence"
    # Where the uptime cannot be read, no mark makes a start the host's.
    node.run("log", "note", "the restart was mine")
    node.run("resume", code=1)  # it shows the restart first: no command had
    node.run("resume")
    clock.now += 60
    boot.write_text(mark_line("c", clock.now))
    with serving(node, pki, tmp_path, host_boot_mark=boot, deploy_mark=deploy, uptime=lambda: None) as client:
        assert "host_restarted|-" not in client.app.state.alerts.held()  # type: ignore[attr-defined]


def test_a_planted_watchdog_note_does_not_hide_a_restart_in_a_pilot(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2: in a pilot the watchdog's note is the host's mark (VERIFIER_WATCHDOG_MARK), written by root when the
    container ends with code 70. A `watchdog` file planted in the data folder counts for nothing: the start stays
    restart_unannounced, guarded. The host's mark, new and of the last WATCHDOG_WITHIN seconds, makes it
    restart_by_watchdog; the same value again, or an old one, does not."""
    mark = tmp_path / "marks" / "watchdog"
    mark.parent.mkdir()

    def kind() -> tuple[set[str], list[str]]:
        with serving(node, pki, tmp_path, watchdog_mark=mark) as client:
            client.app.state.look()  # type: ignore[attr-defined]
            held = {rule.split("|")[0] for rule in client.app.state.alerts.held()}  # type: ignore[attr-defined]
            waiting = [rule for rule, _, _ in client.app.state.guard.confirm(everything=True)[0]]  # type: ignore[attr-defined]
        clock.now += module.START_WINDOW + 1  # the next start is one of its own
        return held, waiting

    (node.data / "watchdog").write_text("")  # planted by a hand inside the container
    held, waiting = kind()
    assert "restart_unannounced" in held and "restart_by_watchdog" not in held and waiting == ["restart_unannounced"]
    mark.write_text(mark_line("d", clock.now - 20))  # the host's own, seconds after the exit
    held, waiting = kind()
    assert "restart_by_watchdog" in held and waiting == []
    held, waiting = kind()  # the same value again: a restart nobody announced
    assert "restart_unannounced" in held and waiting == ["restart_unannounced"]
    mark.write_text(mark_line("e", clock.now - module.WATCHDOG_WITHIN - 1))  # too old
    held, waiting = kind()
    assert waiting == ["restart_unannounced"]
    assert module.WATCHDOG_WITHIN == 300


def test_a_restored_node_starts_stopped_as_the_documentation_says(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """(b) of the tenth task: what a backup holds (the applied set, the keys, the operator log) holds no stop and no
    occurrence. The restore writes its mark; a start that finds an unseen value there stops the service before it
    serves (`restored`, its line to every channel), and only a note and resume start it. The same mark at the next
    start counts for nothing; a start without the mark (no restore) is not stopped by it."""
    heard = Heard()
    mark = tmp_path / "marks" / "restored"
    mark.parent.mkdir()
    client = serving(node, pki, tmp_path, heard)
    client.app.state.alerts.event("restart_unannounced")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    assert stopped(client) is not None
    for name in ("requests.db", "requests.db-wal", "requests.db-shm"):
        (node.data / name).unlink(missing_ok=True)  # the restore: everything but the store of sessions
    mark.write_text(mark_line("d", clock.now))
    clock.now += 60
    with serving(node, pki, tmp_path, heard, restored_mark=mark) as restored:
        assert stopped(restored) == {"at": clock.now, "why": "restored"}
        refused = restored.post(
            "/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API
        )
        assert (refused.status_code, refused.json()) == (503, {"detail": "service_stopped"})
        restored.app.state.look()  # type: ignore[attr-defined]
        restored.app.state.customers_done()  # type: ignore[attr-defined]
        assert any(line.startswith("service_stopped restored ") for line in heard.of("cantina"))
        node.run("alerts")
        node.run("log", "note", "restored from the backup of last night, after a disk failure")
        assert "started again" in node.run("resume")
    clock.now += 60
    with serving(node, pki, tmp_path, heard, restored_mark=mark) as again:
        assert stopped(again) is None, "the same mark counts once"
    said = (Path(module.__file__).parents[2] / "docs" / "VERIFIER.md").read_text()
    assert "A restored node starts stopped" in said


def test_resume_confirms_only_what_waited_when_the_service_stopped(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1: a start line noted after the stop (someone logs in on the host while the operator reads the cause) is not
    confirmed by resume: resume prints it as still waiting, and `alerts` shows it."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    client.app.state.alerts.event("restart_unannounced")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    assert stopped(client) is not None
    node.run("alerts")  # the operator reads what waits
    clock.now += 600
    guard.noted("admin_login", None, clock.now)
    node.run("log", "note", "a restart by the provider")
    said = node.run("resume")
    assert "confirmed: restart_unannounced -" in said and "STILL WAITING (noted after the stop): admin_login" in said
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["admin_login"]
    assert "to confirm: admin_login" in node.run("alerts")
    log = (node.data / "operator.log").read_text()
    assert "start lines confirmed: restart_unannounced -" in log
    assert "confirmed: admin_login - since" in node.run("alerts", "confirm")


def test_an_absence_of_3_calendar_days_is_taken_across_the_change_of_the_clocks() -> None:
    """I4 and e: counted in calendar days in Lisbon, the longest one VERIFIER_ABSENCE_MOST says (3 unless said;
    the installation record may say up to 366); the sign of life is two days unless said."""
    from cunho.store import MemoryStore

    assert (guard_module.LIFE_WITHIN, guard_module.MAX_ABSENCE_DAYS) == (48 * 3600, 3)
    lisbon_tz = ZoneInfo("Europe/Lisbon")
    guard = Guard(MemoryStore(lambda: time.time()))
    autumn = dt.datetime(2026, 10, 23, 0, 0, 30, tzinfo=lisbon_tz).timestamp()
    guard.absence_on(dt.date(2026, 10, 26), autumn)  # 3 days, across the end of summer time (25 October)
    with pytest.raises(ValueError, match="at most 3 days"):
        guard.absence_on(dt.date(2026, 10, 27), autumn)
    spring = dt.datetime(2027, 3, 26, 0, 0, 30, tzinfo=lisbon_tz).timestamp()
    guard.absence_on(dt.date(2027, 3, 29), spring)  # across the start of summer time (28 March)
    autumn = dt.datetime(2026, 10, 1, 0, 0, 30, tzinfo=lisbon_tz).timestamp()
    long = Guard(MemoryStore(lambda: time.time()), Limits.from_env({"VERIFIER_ABSENCE_MOST": "31"}))
    long.absence_on(dt.date(2026, 11, 1), autumn)
    short = Guard(MemoryStore(lambda: time.time()), Limits.from_env({"VERIFIER_ABSENCE_MOST": "5"}))
    with pytest.raises(ValueError, match="at most 5 days"):
        short.absence_on(dt.date(2026, 10, 7), autumn)
    short.absence_on(dt.date(2026, 10, 6), autumn)
    for wrong in ("0", "367", "x"):
        with pytest.raises(module.ConfigError):
            Limits.from_env({"VERIFIER_ABSENCE_MOST": wrong})


def test_a_line_no_customer_channel_takes_is_dropped_after_seven_days_and_said(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I2 and b: a line waits for its channel, keeping its own time; after NOTICE_KEEP (seven days) it is dropped
    with one line in the operator log and the alert customer_line_dropped for the party, never silently."""

    class Refusing(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            return channel.party is None and super().send(channel, body)

    client = serving(node, pki, tmp_path, Refusing())
    node.run("till", "add", "cantina", "student-card", "balcão 9")
    later(client, clock, 60)
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    waiting = [key for key, _ in store.items("notice") if key.startswith("cantina|")]
    assert waiting, "it waits for the channel"
    later(client, clock, guard_module.NOTICE_KEEP - 120)
    still = [key for key, _ in store.items("notice") if key.startswith("cantina|")]
    assert set(waiting) <= set(still), "its time is its own, however often it is tried"
    later(client, clock, 180)
    assert not set(waiting) & {key for key, _ in store.items("notice")}
    log = (node.data / "operator.log").read_text()
    assert log.count("dropped: a line for the customer channel of cantina was not taken in 7 days") == len(waiting)
    assert "customer_line_dropped|cantina" in client.app.state.alerts.held()  # type: ignore[attr-defined]


def test_the_stop_and_an_absence_that_ends_by_itself_are_in_the_operator_log(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """c: the process writes what it did by itself in the operator log: the stop with its reason and time, and the
    end of an absence whose day is over."""
    client = serving(node, pki, tmp_path)
    node.run("absence", "on", lisbon(clock.now))
    later(client, clock, 86400 + 60)
    log = (node.data / "operator.log").read_text()
    assert log.count("absence over: the absence until the end of") == 1
    later(client, clock, 60)
    assert (node.data / "operator.log").read_text().count("absence over") == 1, "said once"
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    stop = f"{guard_module.stamp(clock.now)} stop#1: the service stopped by itself (unconfirmed_alert)"
    assert stop in (node.data / "operator.log").read_text()


def test_present_shows_every_alert_start_since_the_last_sign_of_life(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """d: guarded or not, every start since the previous `present` is shown, and the log says how many."""
    client = serving(node, pki, tmp_path)
    node.run("present")
    clock.now += 60
    client.app.state.alerts.event("till_cookie_unknown", "cantina")  # type: ignore[attr-defined]
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    said = node.run("present")
    assert "since the last sign of life: start till_cookie_unknown cantina" in said
    assert "since the last sign of life: start applied_set_not_taken -" in said
    assert "present: a sign of life; 2 alert starts shown" in (node.data / "operator.log").read_text()
    clock.now += 60
    assert "since the last sign of life" not in node.run("present")


def test_a_party_s_customer_channel_can_be_tested_and_a_live_party_must_have_one(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a, b and I6 of the third review: `alerts test <party>` has the running process send `test <party> <time>` to
    the party's channels, after reading the alerts file again (the signal the commands send), and says whether
    each took it (exit 2 when one did not): a test that passes means the process itself delivers to that channel.
    The signal is the real one (the command reads the process's pid file and sends SIGHUP; here, where the server
    runs off the main thread, the test's own handler starts reload() on a thread, as the process's does). A live
    deployment's apply refuses a party with no customer channel, by name."""
    import signal
    import threading

    import cunho_verifier.cli as cli

    answer = [True]

    class Answering(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            super().send(channel, body)
            return answer[0] if channel.party else True

    heard = Answering()
    with serving(node, pki, tmp_path, heard) as client:
        assert (node.data / "pid").read_text() == str(os.getpid())
        signals: list[int] = []

        def handler(number: int, frame: Any) -> None:
            signals.append(number)
            threading.Thread(target=client.app.state.reload).start()  # type: ignore[attr-defined]

        before = signal.signal(signal.SIGHUP, handler)
        try:
            moved = {"url": "https://dpo-new.cantina.example/hook", "party": "cantina"}
            path = channels_file(tmp_path, [*TWO, moved])  # the party's channel changed while the process runs
            node.environ["VERIFIER_ALERTS_FILE"] = str(path)
            said = node.run("alerts", "test", "cantina")
            assert "dpo-new.cantina.example: taken" in said and signals == [signal.SIGHUP]
            assert [line for who, line in heard.got if who == "cantina"][-1].startswith("test cantina ")
            answer[0] = False
            node.run("alerts", "test", "cantina", code=2)
            node.run("alerts", "test", "biblioteca", code=1)
        finally:
            signal.signal(signal.SIGHUP, before)
    assert (
        "alerts test cantina: 1 of 1 customer channels took the test line" in (node.data / "operator.log").read_text()
    )
    from types import SimpleNamespace

    live = SimpleNamespace(env="live", parties=node.parties)
    monkeypatch.setattr(cli, "_current", lambda held: ({}, False))  # (the applied set's own checks are apply's)
    cli.customers_for_live(live, {"VERIFIER_ALERTS_FILE": str(channels_file(tmp_path, [*TWO, DPO]))})  # type: ignore[arg-type]
    with pytest.raises(cli.CommandError, match="no customer channel in the alerts file for: cantina"):
        cli.customers_for_live(live, {"VERIFIER_ALERTS_FILE": str(channels_file(tmp_path, TWO))})  # type: ignore[arg-type]
    cli.customers_for_live(SimpleNamespace(env="test", parties=node.parties), {})  # type: ignore[arg-type]


def test_nothing_from_outside_starts_a_guarded_rule(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """H1, for every guarded rule: what anyone without the operator's, the host's or the probe's means can send
    (every route, with junk, made-up cookies and keys, the probe's own call without its till) starts none of them;
    each is started only by its own source, tested above: a start of the process (restart_unannounced), the host's
    mark (admin_login), the probe's till (probe_refuse_failed), and a reload the commands signal
    (applied_set_not_taken, below)."""
    client = serving(node, pki, tmp_path)
    junk = cookie(secrets.token_urlsafe(32))
    applied = client.app.state.applied  # type: ignore[attr-defined]
    reloads: list[bool] = []
    real_reload = applied.reload

    def counting(*args: Any, **more: Any) -> Any:
        reloads.append(True)
        return real_reload(*args, **more)

    applied.reload = counting
    for method, path, headers, body in (
        ("POST", "/till/probe", OWN, {"wrong_yes": True}),
        ("POST", "/till/probe", OWN | junk, {"wrong_yes": True}),
        ("POST", "/till/probe", CANTINA | junk, {"wrong_yes": True}),
        ("POST", "/till/sessions", OWN | junk, {"page": PAGE}),
        ("POST", "/till/enrol", OWN, {"code": "0" * 16 + "." + "A" * 43}),
        ("POST", "/v1/parties/cantina/requests", API | bearer("wrong"), {"query": "student-card"}),
        ("GET", "/request/" + "A" * 22, CANTINA, None),
        ("POST", "/response/" + "A" * 22, CANTINA, None),
        ("GET", "/readyz", API, None),
    ):
        client.request(method, path, headers=headers, json=body)
    # Beyond that list: every route the app has, with each of its methods, its path parameters made up, on each of
    # the hosts, with junk bodies and cookies; and made-up paths.
    rng = random.Random(7)
    bodies: list[Any] = [None, {}, {"wrong_yes": True}, {"page": PAGE}, {"query": "student-card"}, [1, 2], "x" * 300]
    hosts = [API, CANTINA, OWN, {"host": "unknown.example"}]
    for route in client.app.routes:  # type: ignore[attr-defined]
        path = getattr(route, "path", "")
        for method in sorted(getattr(route, "methods", None) or {"GET"}):
            for host in hosts:
                filled = re.sub(r"\{[^}]+\}", lambda _: secrets.token_urlsafe(rng.choice((4, 16, 22))), path)
                junk = cookie(secrets.token_urlsafe(32)) if rng.random() < 0.5 else {}
                client.request(method, filled, headers=host | junk, json=rng.choice(bodies))
    for _ in range(200):
        made = "/" + "/".join(secrets.token_urlsafe(rng.randint(1, 12)) for _ in range(rng.randint(1, 4)))
        client.request(rng.choice(("GET", "POST", "PUT", "DELETE")), made, headers=rng.choice(hosts))
    client.app.state.look()  # type: ignore[attr-defined]
    assert client.app.state.guard.unconfirmed() == []  # type: ignore[attr-defined]
    # applied_set_not_taken: only from a reading of the set (a start, the commands' signal), which no route makes.
    assert reloads == []
    (node.data / "applied.json").write_text((node.data / "applied.json").read_text().replace("Cantina", "Kantina"))
    assert client.app.state.reload() is False  # type: ignore[attr-defined]
    assert [rule for rule, _, _ in client.app.state.guard.unconfirmed()] == ["applied_set_not_taken"]  # type: ignore[attr-defined]


def test_the_demo_till_stops_with_the_service(tmp_path: Path) -> None:
    """I6: a stopped service starts no session at the demo till either."""
    client = TestClient(
        module.create_app(module.Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True))
    )
    assert client.post("/tx").status_code == 200
    client.app.state.guard.stop(time.time(), "absence", ["-"])  # type: ignore[attr-defined]
    assert client.post("/tx").json() == {"detail": "service_stopped"}


def test_every_occurrence_of_a_guarded_event_is_a_record_of_its_own() -> None:
    """M1 (the reviewer's s01), and L1 of the fourth review: an unannounced restart every nine minutes keeps its
    alert on all the time, and so never starts it again; each occurrence is still the guard's, and a record of its
    own, never merged into one that waits. The alert's own start line and the caller's note of the same occurrence
    are one record. After the operator confirms what he was shown, each later occurrence waits from its own moment,
    and stops the service four hours later, and at once while the operator is away."""
    from cunho.store import MemoryStore
    from cunho_verifier.watch import Alerts

    now = [time.time()]
    store = MemoryStore(lambda: now[0])
    guard = Guard(store)
    guard.present(now[0])
    alerts = Alerts(store, [], lambda channel, body: True, "node", guard.started)
    for rule in ("restart_unannounced", "applied_set_not_taken"):
        guard.noted(rule, None, now[0])  # (what occurred() does at each occurrence: the note, then the alert)
        with guard.recorded():
            alerts.event(rule)
    assert sorted(rule for rule, _, _ in guard.unconfirmed()) == ["applied_set_not_taken", "restart_unannounced"]
    now[0] += 120
    guard.confirm(everything=True)
    moments = []
    for _ in range(3):
        now[0] += 540
        moments.append(now[0])
        guard.noted("restart_unannounced", None, now[0])
        with guard.recorded():
            alerts.event("restart_unannounced")  # the alert is on all along: no new start line
    assert guard.unconfirmed() == [("restart_unannounced", "-", at) for at in moments], "three, each its own"
    assert len(guard.starts_since(moments[0] - 1)) == 3, "and present lists each"
    assert guard.due(moments[0] + CONFIRM_WITHIN) == "unconfirmed_alert"
    guard.absence_on(dt.date.today() + dt.timedelta(days=2), now[0])
    assert guard.due(now[0]) == "absence"


def test_a_second_login_after_the_first_was_shown_is_not_confirmed_with_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of the fourth review (its t01): the operator's own login is shown by `alerts`; ten minutes later another
    login (an intruder's). `alerts confirm` confirms the first only, and says the second is not confirmed; `present`
    lists both; unconfirmed, the second stops the service four hours after its own moment."""
    mark = tmp_path / "marks" / "admin-login"
    mark.parent.mkdir()
    client = serving(node, pki, tmp_path, Heard(), admin_login_mark=mark)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")  # the start's own restart_unannounced, read and confirmed
    first = clock.now
    mark.write_text(f"{'a' * 32} {int(first)}\n")  # the operator's own login
    later(client, clock, 1)
    assert "to confirm: admin_login - since" in node.run("alerts")
    clock.now += 600
    second = clock.now
    mark.write_text(f"{'b' * 32} {int(second)}\n")  # another login
    later(client, clock, 1)
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["admin_login", "admin_login"]
    said = node.run("alerts", "confirm")
    assert f"confirmed: admin_login - since {guard_module.stamp(first + 1)}" in said
    assert f"NOT confirmed (noted after the last alerts): admin_login - since {guard_module.stamp(second + 1)}" in said
    assert guard.unconfirmed() == [("admin_login", "-", second + 1)]
    assert node.run("present").count("since the last sign of life: start admin_login -") == 2
    later(client, clock, CONFIRM_WITHIN - 2)
    assert stopped(client) is None
    later(client, clock, 2)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}


def test_a_login_after_the_stop_is_not_confirmed_by_resume(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of the fourth review (its t02): a login that nobody confirms stops the service; an hour later, another
    login, of the same rule. `resume` confirms the occurrence the stop was about, and not the one after it: that one
    still waits, from its own moment, and stops the service again four hours after it."""
    mark = tmp_path / "marks" / "admin-login"
    mark.parent.mkdir()
    client = serving(node, pki, tmp_path, Heard(), admin_login_mark=mark)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    mark.write_text(f"{'a' * 32} {int(clock.now)}\n")
    later(client, clock, 1)
    first = clock.now
    later(client, clock, CONFIRM_WITHIN)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    node.run("alerts")  # the operator reads the stop's own occurrence
    clock.now += 3600
    mark.write_text(f"{'b' * 32} {int(clock.now)}\n")  # a login one hour after the stop
    later(client, clock, 1)
    second = clock.now
    node.run("log", "note", "I was away; the first login was mine")
    said = node.run("resume")
    assert f"confirmed: admin_login - since {guard_module.stamp(first)}" in said
    assert f"STILL WAITING (noted after the stop): admin_login - since {guard_module.stamp(second)}" in said
    assert guard.unconfirmed() == [("admin_login", "-", second)]
    later(client, clock, CONFIRM_WITHIN - 2)
    assert stopped(client) is None
    later(client, clock, 2)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    # resume recorded what it printed: `alerts confirm` now confirms exactly that one.
    node.run("log", "note", "the second login was the provider's support, by ticket")
    node.run("resume")
    assert guard.unconfirmed() == []


def test_a_clock_that_jumps_ahead_and_back_neither_strands_nor_puts_off_a_stop(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M2: while the clock is not known to be synchronised the guard judges nothing; a stop written with a clock
    ahead is resumed by the order of the operator log, not by its times; and a sign of life written with a clock
    ahead counts from the moment the clock is right again, so the next stop is never further than LIFE_WITHIN."""
    synchronised = [True]
    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: synchronised[0])
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    real = clock.now
    clock.now = real + 365 * 86400  # a bad time source: a year ahead, and not synchronised
    synchronised[0] = False
    later(client, clock, 0)
    assert stopped(client) is None, "nothing judged while the clock is not known"
    synchronised[0] = True
    later(client, clock, 0)  # synchronised to the wrong time, for one look
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]
    clock.now = real + 60  # put right
    node.run("resume", code=1)  # no note after the stop line yet
    node.run("log", "note", "the time source was wrong for a minute; fixed")
    assert "started again" in node.run("resume")
    # A present written while the clock is ahead:
    clock.now = real + 30 * 86400
    node.run("present")
    clock.now = real + 120
    later(client, clock, 0)
    assert guard.life_ends(clock.now) <= clock.now + LIFE_WITHIN + 1
    later(client, clock, LIFE_WITHIN + 1)
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]


def test_a_live_party_without_a_customer_channel_is_refused_by_cert_load_too(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L3: the one check (customers_for_live) runs for every command that writes a set from the party files: apply
    and cert load."""
    import cunho_verifier.cli as cli

    asked: list[str] = []

    def refuse(held: Any, environ: Any) -> None:
        asked.append("checked")
        raise cli.CommandError("checked: no customer channel")

    monkeypatch.setattr(cli, "customers_for_live", refuse)
    node.run("apply", code=1)
    node.run("cert", "load", "cantina", str(tmp_path / "any.pem"), code=1)
    assert asked == ["checked", "checked"]


def test_lines_that_matter_are_never_left_out_for_the_cap() -> None:
    """I3: past the cap on different lines a line is only counted, unless it is one that matters (the alert rules',
    the automatic stop's, an error of ours): those are written, and still counted when they repeat."""
    written: list[str] = []
    lines = Lines(written.append, lambda: 0.0, window=60, most=2)
    for number in range(5):
        lines.say(f"accepted in {number} ms")
    lines.say("verifier: alert: start restart_unannounced -", keep=True)
    lines.say("verifier: alert: start restart_unannounced -", keep=True)
    assert written == ["accepted in 0 ms", "accepted in 1 ms", "verifier: alert: start restart_unannounced -"]


def test_a_slow_customer_endpoint_does_not_hold_the_look(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I4: a party's channel that takes its time is served on a worker of its own: the look, which judges the
    rules and the stop and sends the operator's lines, goes on at once; a channel that failed waits before it is
    tried again."""
    import threading

    release = threading.Event()

    class Slow(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            if channel.party is not None:
                release.wait(5)
                return False
            return super().send(channel, body)

    client = serving(node, pki, tmp_path, Slow())
    node.run("till", "add", "cantina", "student-card", "balcão 7")
    began = time.monotonic()
    client.app.state.look()  # type: ignore[attr-defined]
    client.app.state.look()  # type: ignore[attr-defined]
    assert time.monotonic() - began < 2, "the look did not wait for the customer's endpoint"
    release.set()
    client.app.state.customers_done()  # type: ignore[attr-defined]


def test_the_crl_refresh_goes_on_when_the_status_lists_fail(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """I5: a status-list refresh that fails does not hold the CRL refresh back (the refresher's loop, running)."""
    import threading

    ticked = threading.Event()
    with serving(node, pki, tmp_path) as client:
        client.app.state.statuses.tick = lambda *args, **more: 1 / 0  # type: ignore[attr-defined]
        client.app.state.revocations.tick = lambda *args, **more: ticked.set()  # type: ignore[attr-defined]
        assert ticked.wait(5)


def test_every_occurrence_waits_again_through_the_real_wiring(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I1 of the third review (its t01): three unannounced starts nine minutes apart (the alert on all along), the
    first confirmed: the second waits again, and the third beside it (each a record of its own). Two readings of a
    set that does not take, the first confirmed: the second waits again. Unconfirmed, the service stops four hours
    later."""
    for number in range(3):
        with serving(node, pki, tmp_path) as client:
            client.app.state.look()  # type: ignore[attr-defined]
            guard = client.app.state.guard  # type: ignore[attr-defined]
            waiting = [rule for rule, _, _ in guard.unconfirmed()]
            assert waiting == ["restart_unannounced"] * max(1, number), number
            if number == 0:
                node.run("alerts")
                node.run("alerts", "confirm")
        clock.now += 540
    with serving(node, pki, tmp_path) as client:
        guard = client.app.state.guard  # type: ignore[attr-defined]
        node.run("alerts")
        node.run("alerts", "confirm")
        (node.data / "applied.json").write_text("{broken")  # a set the process cannot take
        for number in range(2):
            client.app.state.reload()  # type: ignore[attr-defined]
            assert [rule for rule, _, _ in guard.unconfirmed()] == ["applied_set_not_taken"], number
            if number == 0:
                node.run("alerts")
                node.run("alerts", "confirm")
            clock.now += 60
        later(client, clock, CONFIRM_WITHIN)
        assert stopped(client)["why"] == "unconfirmed_alert"  # type: ignore[index]


def test_alerts_confirm_confirms_only_what_the_operator_was_shown(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I5: a line noted after the last `alerts` (or `present`) output was never read: `alerts confirm` lists it as
    not confirmed, and it still waits."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    guard.noted("applied_set_not_taken", None, clock.now)
    assert "to confirm: applied_set_not_taken" in node.run("alerts")
    clock.now += 30
    guard.noted("admin_login", None, clock.now)  # between the operator's `alerts` and his `alerts confirm`
    said = node.run("alerts", "confirm")
    assert "confirmed: applied_set_not_taken -" in said
    assert "NOT confirmed (noted after the last alerts): admin_login -" in said
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["admin_login"]
    assert "0 start lines confirmed" in node.run("alerts", "confirm"), "nothing shown since"
    assert "to confirm: admin_login" in node.run("present")
    assert "confirmed: admin_login" in node.run("alerts", "confirm")


def test_an_absence_is_refused_while_a_start_line_waits(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I4: away with a line that waits would stop the service at the next look: `absence on` refuses and says to
    confirm first."""
    client = serving(node, pki, tmp_path)
    client.app.state.guard.noted("admin_login", None, clock.now)  # type: ignore[attr-defined]
    node.run("absence", "on", lisbon(clock.now, 3), code=1)
    later(client, clock, 1)
    assert stopped(client) is None
    node.run("alerts")
    node.run("alerts", "confirm")
    assert "away until" in node.run("absence", "on", lisbon(clock.now, 3))


def test_resume_needs_a_note_after_this_very_stop(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L3 of the third review: each stop has an id in its line (`stop#<id>`); resume needs a note after that line.
    A note written for an earlier stop does not do, also when this stop's line could not be written: then resume
    says so, and needs a note after the stop's moment, read from the end of the log and never past the last
    resume."""
    client = serving(node, pki, tmp_path)
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    client.app.state.guard.noted("applied_set_not_taken", None, clock.now)  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    assert "stop#1: the service stopped by itself" in (node.data / "operator.log").read_text()
    node.run("alerts")  # read what waits first
    node.run("log", "note", "the first stop: a set written by hand")
    node.run("resume")
    clock.now += 60
    guard = client.app.state.guard  # type: ignore[attr-defined]
    guard.stop(clock.now, "no_sign_of_life", ["-"])  # a stop whose line was not written (a full disk)
    node.run("resume", code=1)
    assert "is not in the operator log" in node.run("resume", code=1)
    clock.now += 60
    node.run("log", "note", "the second stop: I was ill")
    assert "started again" in node.run("resume")


def test_a_crl_point_is_forgotten_by_the_operator_and_its_parties_hear_of_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """L2 of the third review: `crl forget <digest>` clears the floors and the CRL held of a point (after its CA
    confirmed it renumbered), writes its line, and tells the parties that use it; an unknown digest changes
    nothing."""
    from cunho.store import SqliteStore
    from cunho_verifier.crl import Revocations, rule_of
    from tests.demo.test_verifier_revocation import CRL, authority, revocation_list, signer

    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    root = authority("Test root")
    leaf = signer(root)
    this = dt.datetime.fromtimestamp(time.time(), dt.UTC) - dt.timedelta(minutes=5)  # on the node's own clock
    revocations = Revocations(store, lambda url: revocation_list(root, number=9, this=this))
    revocations.state([leaf[0]], [root[0]], time.time(), "cantina|universidade")
    revocations.refresh()
    (point,) = revocations.points()
    assert revocations.floor(point) is not None
    digest = rule_of(CRL).partition(":")[2]
    node.run("crl", "forget", "00000000", code=1)
    said = node.run("crl", "forget", digest)
    assert f"forgotten: the point {digest}, used by cantina|universidade" in said
    assert revocations.floor(point) is None and store.get("crl", f"{point[1]}|{point[0]}") is None
    assert f"crl forget: the floor and the CRL held of the point {digest}" in (node.data / "operator.log").read_text()
    # (a command's line waits for the process to number it: `+cantina|…`, guard.LATER)
    lines = [plain(row["line"]) for key, row in store.items("notice") if key.startswith("+cantina|")]
    assert any(line.startswith("change crl_forget cantina ") for line in lines)
    revocations.close()


def test_a_start_whose_kind_cannot_be_told_is_taken_as_unannounced(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """I1 of the fourth review, and I2 of the fifth: where the store cannot tell the kind of a start (here it says
    it is locked, as SQLite does past its busy wait), it is asked again; one that fails every time is taken as
    restart_unannounced and waits for the operator (fail closed). One that fails once and then reads is what it
    is: here, announced by its deploy mark. And where the start's own occurrence cannot be noted after the tries,
    the service stops (unconfirmed_alert), with guard_failed: no restart goes unconfirmed."""
    import sqlite3

    monkeypatch.setattr(module, "START_PAUSE", 0.0)
    marks = tmp_path / "marks"
    marks.mkdir()
    deploy = marks / "deploy"
    deploy.write_text(mark_line("a", clock.now))

    def locked_store(client: TestClient, times: int) -> list[int]:
        store, failures = client.app.state.sessions.store, [0]  # type: ignore[attr-defined]
        real = store.get

        def get(ns: str, key: str) -> Any:
            if ns == "started" and failures[0] < times:
                failures[0] += 1
                raise sqlite3.OperationalError("database is locked")
            return real(ns, key)

        store.get = get
        return failures

    client = serving(node, pki, tmp_path, deploy_mark=deploy)
    failures = locked_store(client, 99)
    with client:
        guard = client.app.state.guard  # type: ignore[attr-defined]
        assert failures[0] == module.START_TRIES
        assert [rule for rule, _, _ in guard.unconfirmed()] == ["restart_unannounced"]
        assert "restart_unannounced|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    clock.now += 60
    deploy.write_text(mark_line("b", clock.now))
    client = serving(node, pki, tmp_path, deploy_mark=deploy)
    failures = locked_store(client, 1)
    with client:
        assert failures[0] == 1 and client.app.state.guard.unconfirmed() == []  # type: ignore[attr-defined]
    # The occurrence itself cannot be written: fail closed.
    clock.now += 60
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]

    def refuse(rule: str, party: str | None, now: float) -> None:
        raise sqlite3.OperationalError("database is locked")

    guard.noted = refuse
    with client:
        assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
        log = (node.data / "operator.log").read_text()
        assert "because the guard could not judge (the start (restart_unannounced) could not be noted)" in log
        refused = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
        assert (refused.status_code, refused.json()) == (503, {"detail": "service_stopped"})


def test_a_failure_in_the_customer_worker_is_said_and_drops_still_happen(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """I2 of the fourth review: an error in the customer channels' worker (here the store refuses to keep a line
    that waits) is logged once, with its type and place, and raises internal_error; every other line is still
    tried, and a line whose seven days are over is still dropped and said."""

    class Refusing(Heard):
        def send(self, channel: Channel, body: bytes) -> bool:
            return channel.party is None and super().send(channel, body)

    client = serving(node, pki, tmp_path, Refusing())
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    real_put = store.put

    def put(ns: str, key: str, value: Any, ttl: float | None) -> None:
        if ns == "notice" and key.startswith("cantina|") and isinstance(value, dict) and "sent" in value:
            raise RuntimeError("the store refuses")
        real_put(ns, key, value, ttl)

    store.put = put
    node.run("till", "add", "cantina", "student-card", "balcão 9")
    node.run("till", "add", "cantina", "student-card", "balcão 10")
    waiting = [key for key, _ in store.items("notice") if key.startswith("+cantina|")]  # (numbered by the process)
    assert len(waiting) >= 2
    later(client, clock, 60)
    later(client, clock, 60)
    err = capsys.readouterr().err
    assert err.count("the customer channels' worker failed (RuntimeError at test_verifier_guard.py") == 1
    assert "internal_error|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]
    later(client, clock, guard_module.NOTICE_KEEP)
    assert not set(waiting) & {key for key, _ in store.items("notice")}, "dropped in their time all the same"
    log = (node.data / "operator.log").read_text()
    # (and the signal of internal_error, which the worker's failure raised, waits and is dropped the same way)
    signals = len(re.findall(r"was not taken in 7 days: #[0-9]+ [0-9a-f]{16} signal internal_error", log))
    dropped = log.count("dropped: a line for the customer channel of cantina was not taken in 7 days")
    assert signals == 1 and dropped == len(waiting) + signals


def test_overlapping_reloads_wait_for_each_other(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """I3 of the fourth review: each SIGHUP starts reload() on a thread of its own; two that overlap run one after
    the other, so the customer channels are never replaced while another reads them, and both take the set."""
    import threading

    client = serving(node, pki, tmp_path)
    inside, most = [0], [0]
    real = module.load_customers

    def slow(path: Path) -> Any:
        inside[0] += 1
        most[0] = max(most[0], inside[0])
        time.sleep(0.05)
        inside[0] -= 1
        return real(path)

    monkeypatch.setattr(module, "load_customers", slow)
    results: list[bool] = []
    threads = [
        threading.Thread(target=lambda: results.append(client.app.state.reload()))  # type: ignore[attr-defined]
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [True] * 4 and most[0] == 1


def test_a_stop_s_id_is_above_any_in_the_operator_log_after_a_restore(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I5 of the fourth review: requests.db is not in the backup, so after a restore the store's stop numbers start
    again while the operator log (restored) holds older stops and their notes. The first stop's id is above any in
    the log, and a note written after an older stop never lets `resume` start the service."""
    log = node.data / "operator.log"
    with log.open("a") as written:
        written.write("2026-10-01T10:00:00Z stop#7: the service stopped by itself (absence)\n")
        written.write("2026-10-01T11:00:00Z note: an older stop's cause\n")
    client = serving(node, pki, tmp_path)
    node.run("alerts")
    node.run("alerts", "confirm")
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    assert client.app.state.guard.stopped()["id"] == 8  # type: ignore[attr-defined]
    assert "stop#8: the service stopped by itself (unconfirmed_alert)" in log.read_text()
    # The stop's line could not be written (a full disk, say): the log has none of stop#8, and the note after the
    # older stop does not count.
    log.write_text(log.read_text().replace("stop#8:", "lost:"))
    node.run("resume", code=1)


def test_a_test_deployment_s_party_without_a_customer_channel_gathers_no_lines(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I8 of the fourth review: in a test deployment a party the alerts file gives no customer channel is told
    nothing: no change line, no service_stopped line waits for it, and none is dropped (or alerted) seven days
    later. (A live deployment's party always has one: apply refuses it otherwise.)"""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard, alerts_file=channels_file(tmp_path, TWO))
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    node.run("till", "add", "cantina", "student-card", "balcão 9")
    later(client, clock, 60)
    assert [key for key, _ in store.items("notice") if key.startswith("cantina|")] == []
    client.app.state.alerts.event("applied_set_not_taken")  # type: ignore[attr-defined]
    later(client, clock, CONFIRM_WITHIN)
    assert stopped(client)["why"] == "unconfirmed_alert"  # type: ignore[index]
    assert any(LINE.fullmatch(line) for line in heard.of("one")), "the operator is told"
    assert [key for key, _ in store.items("notice") if key.startswith("cantina|")] == []
    later(client, clock, guard_module.NOTICE_KEEP + 60)
    assert "customer_line_dropped|cantina" not in client.app.state.alerts.held()  # type: ignore[attr-defined]
    assert "dropped: a line for the customer channel" not in (node.data / "operator.log").read_text()


def test_a_row_of_an_earlier_layout_still_stops_the_service_and_can_be_confirmed(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of the fifth review: a waiting row keyed as an earlier layout did (`<rule>|<party>`) is read for what it
    says: it stops the service CONFIRM_WITHIN after its moment, and every command reads it; `alerts confirm` takes it
    away."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    guard.store.put("unconfirmed", "admin_login|-", {"rule": "admin_login", "since": clock.now}, None)
    for command in (["present"], ["alerts"]):
        assert "to confirm: admin_login - since" in node.run(*command)
    node.run("absence", "on", lisbon(clock.now, 2), code=1)  # refused while one waits, by name, not ValueError
    later(client, clock, CONFIRM_WITHIN - 1)
    assert stopped(client) is None
    later(client, clock, 1)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    assert "confirmed: admin_login - since" in node.run("alerts", "confirm")
    node.run("log", "note", "an old row of this morning's layout")
    node.run("resume")
    assert guard.unconfirmed() == []


def test_a_row_that_does_not_read_stops_the_service_at_once_and_alerts_shows_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of the fifth review: garbage in the guard's waiting rows (a key of no known form, a value that is no
    record) is an occurrence due now: the service stops at the next look, `alerts` shows the row as one that does
    not read, `alerts confirm` takes it away, and no command exits with a bare ValueError."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    guard.store.put("unconfirmed", "\x00||x|y|z", "garbage", None)
    guard.store.put("unconfirmed", "admin_login|-|1", ["no", "record"], None)
    guard.store.put("alertstart", "not-a-moment|x", True, None)
    guard.store.put("stopnumber", "next", "not a number", None)
    later(client, clock, 1)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    said = node.run("alerts")
    assert said.count("a row of the guard that does not read") == 2
    assert node.run("present").count("a row of the guard that does not read") == 2
    node.run("alerts")
    confirmed = node.run("alerts", "confirm")
    assert "2 start lines confirmed" in confirmed
    node.run("log", "note", "garbage in the store, taken away")
    node.run("resume")
    assert guard.unconfirmed() == [] and stopped(client) is None


def test_a_guard_that_cannot_judge_fails_closed(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of the fifth review: if judging raises, whatever the reason, the kept alert guard_failed holds at once,
    and after GUARD_FAILURES_MOST looks in a row the service stops (unconfirmed_alert). Where even the stop cannot
    be written, this process holds it: no new session is started until it can, and then it is kept in the store."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    real_due, real_stop = guard.due, guard.stop

    def broken(now: float) -> str | None:
        raise RuntimeError("the guard cannot read")

    guard.due = broken
    later(client, clock, 1)
    assert "guard_failed|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]
    assert stopped(client) is None
    for _ in range(module.GUARD_FAILURES_MOST - 1):
        later(client, clock, 1)
    assert stopped(client) == {"at": clock.now, "why": "unconfirmed_alert"}
    assert "because the guard could not judge" in (node.data / "operator.log").read_text()
    guard.due = real_due
    node.run("log", "note", "the guard could not read its store; fixed")
    node.run("resume")
    later(client, clock, 1)
    assert stopped(client) is None and "guard_failed|-" not in client.app.state.alerts.held()  # type: ignore[attr-defined]
    # Neither judging nor the stop can be written: this process refuses every new session meanwhile.
    guard.due = broken

    def unwritable(*args: Any, **more: Any) -> bool:
        raise RuntimeError("the store refuses")

    guard.stop = unwritable
    for _ in range(module.GUARD_FAILURES_MOST):
        later(client, clock, 1)
    assert stopped(client) is None
    refused = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert (refused.status_code, refused.json()) == (503, {"detail": "service_stopped"})
    assert client.app.state.readiness()["stopped"] is True  # type: ignore[attr-defined]
    guard.due, guard.stop = real_due, real_stop
    later(client, clock, 1)
    assert stopped(client)["why"] == "unconfirmed_alert"  # type: ignore[index]


def test_resume_refuses_while_what_waited_at_the_stop_was_never_shown(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2 of the fifth review, and the ninth task: the service stops for want of a sign of life; a login was noted
    two minutes before. The operator writes "I forgot present" and resumes, without `alerts`. resume refuses (exit
    1): the service stays stopped, nothing is confirmed, no line goes to any channel; it prints the login (which
    shows it). The next resume, after the same one note, confirms it and starts the service: one service_stopped
    and one service_resumed reach the party's channel, never a stop and resume in between."""
    mark = tmp_path / "marks" / "admin-login"
    mark.parent.mkdir()
    heard = Heard()
    client = serving(node, pki, tmp_path, heard, admin_login_mark=mark)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    node.run("alerts")
    node.run("alerts", "confirm")
    node.run("present")
    later(client, clock, LIFE_WITHIN - 120)
    mark.write_text(mark_line("c", clock.now))
    later(client, clock, 1)
    login = clock.now
    later(client, clock, 119)
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]
    node.run("log", "note", "I forgot present")
    said = node.run("resume", code=1)
    assert "not read yet: admin_login - since" in said
    assert stopped(client)["why"] == "no_sign_of_life"  # type: ignore[index]
    assert guard.unconfirmed() == [("admin_login", "-", login)]
    assert "resume:" not in (node.data / "operator.log").read_text()
    later(client, clock, 1)
    assert not [line for line in heard.of("cantina") if line.startswith("service_resumed")]
    said = node.run("resume")  # the same note is enough
    assert f"confirmed: admin_login - since {guard_module.stamp(login)}" in said
    assert guard.unconfirmed() == [] and stopped(client) is None
    later(client, clock, 1)
    lines = [line.split()[0] for line in heard.of("cantina") if line.startswith("service_")]
    assert lines == ["service_stopped", "service_resumed"]


def test_alerts_confirm_with_its_code_confirms_what_that_terminal_was_shown(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I3 of the fifth review: terminal 1 runs `alerts` (it shows A, with a code); a login is noted; terminal 2 runs
    `alerts` (A and the login). `alerts confirm <code of terminal 1>` confirms A only: the login waits. A code no
    `alerts` gave is refused."""
    client = serving(node, pki, tmp_path)
    guard = client.app.state.guard  # type: ignore[attr-defined]
    guard.noted("applied_set_not_taken", None, clock.now)
    first = node.run("alerts")
    code = re.search(r"alerts confirm ([0-9a-f]{8})", first)[1]  # type: ignore[index]
    clock.now += 60
    guard.noted("admin_login", None, clock.now)
    assert "admin_login" in node.run("alerts")
    said = node.run("alerts", "confirm", code)
    assert "confirmed: applied_set_not_taken" in said and "NOT confirmed" in said
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["admin_login"]
    node.run("alerts", "confirm", "0badc0de", code=1)
    node.run("alerts", "confirm", "x", code=1)


def test_the_occurrences_that_wait_are_bounded_and_none_past_the_bound_is_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """I4 of the fifth review: at most OCCURRENCES_MOST occurrences wait; past it, one row occurrences_not_kept
    stands for all those not kept, and a new one is written once the operator was shown it: confirming what he was
    shown never confirms an occurrence he was not."""
    from cunho.store import MemoryStore

    monkeypatch.setattr(guard_module, "OCCURRENCES_MOST", 3)
    now = time.time()
    guard = Guard(MemoryStore(lambda: now))
    for number in range(5):
        guard.noted("restart_unannounced", None, now + number)
    rules = [rule for rule, _, _ in guard.unconfirmed()]
    assert rules == ["restart_unannounced"] * 3 + [guard_module.OVERFLOW]
    _, shown = guard.shown()
    guard.noted("restart_unannounced", None, now + 10)  # past the bound, after the operator read the first row
    confirmed, left = guard.confirm()
    assert len(confirmed) == 4 and [rule for rule, _, _ in left] == [guard_module.OVERFLOW]
