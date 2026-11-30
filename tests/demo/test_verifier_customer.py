"""What a party can see and do without the operator (the fourteenth task): its lines are numbered and chained, so it
sees a missing, reordered or invented one; the second host's own alerts reach it through the node; and it holds a
stop switch of its own (suspend, resume, block a till), with its API key."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier import guard as guard_module
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import Node
from tests.demo.test_verifier_guard import DPO, Heard, later, serving, stopped
from tests.demo.test_verifier_parties import KEY, bearer, digest
from tests.demo.test_verifier_pilot import API, a_healthy_node, node, start  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.demo.test_verifier_till import PAGE, enrolled
from tests.demo.test_verifier_watch import TWO, channels_file
from tests.engine.helpers import Clock, Pki


def documented() -> dict[str, Any]:
    """The reference check exactly as VERIFIER.md gives it to the customers (the code block itself, run): `check`
    over the pulled record, and `differences` between the record and what the channel received."""
    docs = (Path(module.__file__).parents[2] / "docs" / "VERIFIER.md").read_text()
    block = re.search(r"```python\n(import hashlib, re\nLINE = .*?def check\(record, last=None, .*?)```", docs, re.S)
    assert block is not None, "VERIFIER.md gives the reference check"
    namespace: dict[str, Any] = {}
    exec(block[1], namespace)  # noqa: S102 - our own documentation's code, as the customer runs it
    return namespace


check = documented()["check"]
differences = documented()["differences"]
LINES = "/v1/parties/cantina/lines"


def pulled(client: Any, after: int = 0, key: str = KEY) -> list[str]:
    """The party's whole record from `after` on, page by page, as a customer pulls it: the lines as numbered."""
    lines: list[str] = []
    while True:
        page = client.get(f"{LINES}?after={after}&limit=7", headers=bearer(key) | API)
        assert page.status_code == 200, page.text
        lines += [line["line"] for line in page.json()["lines"]]
        if not page.json()["more"]:
            return lines
        after = page.json()["next_after"]  # (as VERIFIER.md says: it always advances, across any gap)


def test_the_documented_check_over_a_record_finds_nothing_in_order_and_names_what_is_wrong() -> None:
    """The check of VERIFIER.md itself, over lines made as the node makes them (guard.numbered, whose record is what
    the party pulls): in order it finds nothing, whether the record starts at #1 (the first line ever) or later (the
    older ones past their time); across two pulls (`last`) too. A number missing from a record, a line changed, a
    `#1` with the zero chain that is not `service_stopped restored` are each named; a restore (`#1 … service_stopped
    restored` after earlier lines) is said as such; a line of another form is reported, not a crash."""
    from cunho.store import MemoryStore

    store = MemoryStore()
    lines = [guard_module.numbered(store, "p", f"present 2026-11-04T00:0{n}Z") for n in range(6)]
    assert store.items("custlines", "p|")[0][1]["line"] == lines[0], "each numbered line is in the party's record"
    assert check(lines) == [] and check(lines[2:]) == []
    assert check(lines[3:], last=lines[2]) == []
    assert check(lines[:2] + lines[3:]) == ["#4: after #2, not the next number"]
    changed = [*lines[:3], lines[3].replace("00:03", "00:04"), *lines[4:]]
    assert check(changed) == ["#5: its chain is not over #4"]
    restart = "#1 0000000000000000 service_resumed operator 2026-11-04T00:09:00Z"
    assert check([*lines, restart]) == ["#1: a restart that is not service_stopped restored"]
    assert check([*lines, "hello"]) == ["not a numbered line: 'hello'"]
    fresh = MemoryStore()
    restored = [guard_module.numbered(fresh, "p", "service_stopped restored 2026-11-05T00:00:00Z"),
                guard_module.numbered(fresh, "p", "present 2026-11-05T00:01Z")]  # fmt: skip
    assert check(restored, last=lines[-1]) == ["#1: the store began anew (a restore)"]


def test_a_line_forged_on_the_channel_never_enters_the_record_and_the_difference_names_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of review 12: someone who knows only the channel's address posts `#<last+2> <any chain> service_resumed
    operator …` to it. The check over the pulled record is clean (the record is the node's, over TLS, with the
    party's key: the forged line is not in it), and `differences` names the forged line, not the genuine ones: the
    customer trusts the record and reports the difference."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    for _ in range(3):
        node.run("present")
    later(client, clock, 1)
    received = [line for who, line in heard.raw if who == "cantina"]
    last = int(received[-1].split()[0][1:])
    forged = f"#{last + 2} 0123456789abcdef service_resumed operator 2026-11-04T00:09:00Z"
    node.run("present")
    node.run("present")
    later(client, clock, 1)
    received = [line for who, line in heard.raw if who == "cantina"]
    with_forged = [*received[:-2], forged, *received[-2:]]
    record = pulled(client)
    assert record == received, "the record holds every line the channel got, in number order"
    assert forged not in record and check(record) == []
    assert differences(record, with_forged) == [f"received, not in the record: {forged[:60]!r}"]


def test_a_party_s_lines_are_numbered_and_chained_and_a_dropped_one_leaves_a_gap(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """Point 1: every line to a party's channel is `#<n> <chain> <line>`: n from 1 and never again, the chain over
    the line before it as sent. Lines given to every party (`*`) are numbered when they are given to each. A line
    no channel took is dropped from the push after seven days, and stays in the record (`push: dropped`, the channel
    named, not taken): the record pulled is complete and the check over it finds nothing, while the channel's own
    lines miss one, a push that failed."""
    down = [False]

    class Flaky(Heard):
        def send(self, channel: Any, body: bytes) -> bool:
            return not (down[0] and channel.party) and super().send(channel, body)

    heard = Flaky()
    client = serving(node, pki, tmp_path, heard)
    node.run("present")  # a line for every party
    client.app.state.guard.noted("admin_login", None, clock.now)  # type: ignore[attr-defined]
    later(client, clock, 1)
    raw = [line for who, line in heard.raw if who == "cantina"]
    assert [int(line.split()[0][1:]) for line in raw] == list(range(1, len(raw) + 1))
    assert raw[0].split()[1] == guard_module.CHAIN_START
    assert check(raw) == []
    # A line the channel does not take, for seven days: dropped from the push, its number not given again.
    down[0] = True
    node.run("present")
    later(client, clock, 1)  # numbered by the process: its seven days of sending count from now
    later(client, clock, guard_module.NOTICE_KEEP + 60)
    down[0] = False
    node.run("present")
    later(client, clock, 301)  # (past the pause a channel that failed is given before it is tried again)
    raw = [line for who, line in heard.raw if who == "cantina"]
    record = pulled(client)
    assert check(record) == [] and len(record) == len(raw) + 1 and differences(record, raw) == []
    page = client.get(LINES, headers=bearer(KEY) | API).json()
    missed = [line for line in page["lines"] if line["line"] not in raw]
    assert len(missed) == 1 and missed[0]["push"] == "dropped"
    assert missed[0]["channels"] == [{"host": "dpo.cantina.example", "taken": None, "former": False}], missed
    assert all(line["push"] == "taken" and line["channels"][0]["taken"] for line in page["lines"] if line not in missed)
    log = (node.data / "operator.log").read_text()
    assert f"was not taken in 7 days: {missed[0]['line']}" in log, "no channel took it: said so (I2)"


def test_the_numbers_go_on_after_a_restart_and_start_anew_only_with_the_store(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """The number is in the store: a restart goes on from it. A store that began anew (a restore: requests.db is in
    no backup) starts again at #1 with the chain of sixteen zeros, which the customer reads as such, beside the
    `service_stopped restored` line."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    node.run("present")
    later(client, clock, 1)
    client = serving(node, pki, tmp_path, heard)
    node.run("present")
    later(client, clock, 1)
    numbers = [int(line.split()[0][1:]) for who, line in heard.raw if who == "cantina"]
    assert numbers == list(range(1, len(numbers) + 1)) and len(numbers) >= 2
    for name in ("requests.db", "requests.db-wal", "requests.db-shm"):
        (node.data / name).unlink(missing_ok=True)
    client = serving(node, pki, tmp_path, heard)
    node.run("present")
    later(client, clock, 1)
    last = [line for who, line in heard.raw if who == "cantina"][-1]
    assert last.startswith(f"#1 {guard_module.CHAIN_START} present ")


def test_the_second_host_s_own_alerts_reach_every_party_through_the_node(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Point 3: the probe passes the rules of its own that hold and mean evidence or backups may be affected (or
    that it saw the node down), each with its start; the node signals each start once to every party, not again
    while it holds, and a list of another form is refused. Only the probe's own till can say it."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    channels_file(tmp_path, [*TWO, DPO])  # cantina has its own channel
    assert world.app.state.reload()
    running = world.probe()
    running.alerts.hold("backup_missing", None, True, now[0] - 600)  # type: ignore[union-attr]
    running.alerts.hold("probe_broken", None, True, now[0] - 600)  # type: ignore[union-attr]  # (not passed on)
    assert running._for_customers() == [["backup_missing", int(now[0] - 600)]]
    for _ in range(3):  # sent at every call while it holds; signalled once
        running._inside(False)
        now[0] += 60
    store = world.app.state.sessions.store
    lines = [row["line"] for key, row in store.items("notice") if key.startswith("cantina|")]
    said = r"#\d+ [0-9a-f]{16} signal backup_missing second_host \S+"  # (the second host's word, marked as such)
    assert len([line for line in lines if re.fullmatch(said, line)]) == 1
    assert not [line for line in lines if "probe_broken" in line]
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    for wrong in ([["sessions_flooded", int(now[0])]], [["backup_missing"]], "backup_missing", [[1, 2]] * 9):
        answer = running.http.post(
            f"{world.config.host}/till/probe",
            json={"wrong_yes": False, "second_host_alerts": wrong},
            headers={"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"},
        )
        assert answer.status_code == 400, wrong


def test_the_second_host_s_own_lines_reach_every_party_through_its_marks(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The host side of point 3: the second host leaves a mark for each of its own lines (unit_failed, the log and
    archive retention) in its marks folder; the probe reads the folder (PROBE_MARKS_DIR), passes each new value with
    its rule and moment, remembers it once the node answered 200 (a node out of reach loses nothing), and the node
    signals it to every party. The same value again says nothing; a new one says it again. The admin-login mark is
    read from the same folder where PROBE_ADMIN_LOGIN_MARK is not set."""
    import dataclasses

    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    channels_file(tmp_path, [*TWO, DPO])
    assert world.app.state.reload()
    marks = tmp_path / "second-host-marks"
    marks.mkdir()
    monkeypatch.setenv("PROBE_MARKS_DIR", str(marks))
    monkeypatch.delenv("PROBE_ADMIN_LOGIN_MARK", raising=False)
    config = probe.Config.read(world.folder)
    assert config.marks_dir == marks and config.login_mark == marks / "admin-login"
    running = world.probe()
    running.config = dataclasses.replace(world.config, marks_dir=marks)
    (marks / "unit_failed").write_text(f"{'a' * 32} {int(now[0]) - 60}\n")
    (marks / "log_retention_missing").write_text("garbage\n")  # (does not read: passed over)
    store = world.app.state.sessions.store

    def signals() -> list[str]:
        lines = [row["line"] for key, row in store.items("notice") if key.startswith("cantina|")]
        return [line.split()[3] for line in lines if line.split()[2:3] == ["signal"]]

    world.web.node_up = False
    running._inside(False)
    assert not (world.folder / probe.HOST_MARKS_TOLD).exists(), "not told: kept for the next call"
    world.web.node_up = True
    running._inside(False)
    running._inside(False)
    assert signals() == ["unit_failed"]
    now[0] += 3600 + 60
    (marks / "unit_failed").write_text(f"{'b' * 32} {int(now[0])}\n")
    running._inside(False)
    assert signals() == ["unit_failed", "unit_failed"]
    # L2 of review 12: the node answers each value's own result, and the probe remembers only what it took. A value
    # ahead of the node's clock is not taken now: not remembered, sent again. One the node will never take (more
    # than seven days old) is remembered with its reason, and the probe says host_mark_refused once, to the operator.
    (marks / "second_retention_missing").write_text(f"{'c' * 32} {int(now[0]) + 3600}\n")
    running._inside(False)
    assert "second_retention_missing" not in json.loads((world.folder / probe.HOST_MARKS_TOLD).read_text())
    (marks / "log_retention_missing").write_text(f"{'d' * 32} {int(now[0]) - 8 * 86400}\n")
    running._inside(False)
    told = json.loads((world.folder / probe.HOST_MARKS_TOLD).read_text())
    assert told["log_retention_missing"] == "d" * 32
    assert told["refused"]["log_retention_missing"]["reason"].startswith("too_old")
    assert "host_mark_refused|-" in running.alerts.held()  # type: ignore[union-attr]
    running._inside(False)
    assert "host_mark_refused|-" not in running.alerts.held()  # type: ignore[union-attr]  # (said once)
    assert signals() == ["unit_failed", "unit_failed"], "neither reached the parties"
    now[0] += 3600 + 60  # the node's clock reaches the value that was ahead: taken now
    running._inside(False)
    assert signals() == ["unit_failed", "unit_failed", "second_retention_missing"]


def test_the_second_host_s_backup_and_login_marks_reach_every_party(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second host's five lines about its backups and its login spool (backup_pin_old, backup_pin_broken,
    backup_odd_name, backup_pile, logins_overflow) leave a mark in the same form as unit_failed's: the probe passes
    each new value, and the node signals each to every party, as a plain signal (none is a guarded rule)."""
    import dataclasses

    from cunho_verifier import guard as guard_module

    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    channels_file(tmp_path, [*TWO, DPO])
    assert world.app.state.reload()
    marks = tmp_path / "second-host-marks"
    marks.mkdir()
    monkeypatch.setenv("PROBE_MARKS_DIR", str(marks))
    monkeypatch.delenv("PROBE_ADMIN_LOGIN_MARK", raising=False)
    running = world.probe()
    running.config = dataclasses.replace(world.config, marks_dir=marks)
    five = ("backup_pin_old", "backup_pin_broken", "backup_odd_name", "backup_pile", "logins_overflow")
    assert set(five) <= set(probe.HOST_MARKS) and set(five) <= set(guard_module.PROBE_SIGNALS)
    assert not any(guard_module.guarded(rule) for rule in five)
    for number, rule in enumerate(five):
        (marks / rule).write_text(f"{str(number) * 32} {int(now[0]) - 60}\n")
    store = world.app.state.sessions.store

    def signals() -> list[str]:
        lines = [row["line"] for key, row in store.items("notice") if key.startswith("cantina|")]
        return [line.split()[3] for line in lines if line.split()[2:3] == ["signal"]]

    running._inside(False)
    assert sorted(signals()) == sorted(five)
    told = json.loads((world.folder / probe.HOST_MARKS_TOLD).read_text())
    assert all(told[rule] == str(number) * 32 for number, rule in enumerate(five))


def test_a_party_holds_a_stop_switch_of_its_own(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """Point 4: with its own API key a party suspends itself (no new session for it or its tills, the till saying it
    is not available), resumes, blocks one of its tills (answered as a revoked one; `till list` shows it) and
    unblocks it, and reads its state with the last number sent to its channel. Each change is one line to its
    channel and to the operator's, and one in the operator log; a change that changes nothing says nothing; it is
    kept through a restart; another key is 404; and past PARTY_SWITCHES_HOUR changes an hour, 429."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    till_id, till = enrolled(node, client)
    base = "/v1/parties/cantina"
    mine = bearer(KEY) | API
    assert client.post(f"{base}/suspend", headers=bearer("another-key") | API).status_code == 404
    assert client.post(f"{base}/suspend", json={"reason": "a whim"}, headers=mine).status_code == 400
    said = client.post(f"{base}/suspend", json={"reason": "incident"}, headers=mine)
    assert said.status_code == 200 and said.json()["suspended"] is True and said.json()["reason"] == "incident"
    assert client.post(f"{base}/suspend", headers=mine).status_code == 200  # already: nothing more is said
    refused = client.post(f"{base}/requests", json={"query": "student-card"}, headers=mine)
    assert (refused.status_code, refused.json()) == (503, {"detail": "party_suspended"})
    at_till = client.post("/till/sessions", json={"page": PAGE}, headers=till)
    assert (at_till.status_code, at_till.json()) == (503, {"detail": "service_stopped"})
    restarted = serving(node, pki, tmp_path, heard)  # kept through a restart
    assert restarted.get(f"{base}/state", headers=mine).json()["suspended"] is True
    assert client.post(f"{base}/resume", headers=mine).json()["suspended"] is False
    assert start(client)
    assert client.post(f"{base}/tills/{till_id}/block", headers=mine).json()["blocked_tills"] == [till_id]
    blocked = client.post("/till/sessions", json={"page": PAGE}, headers=till)
    assert (blocked.status_code, blocked.json()) == (401, {"detail": "not_enrolled"})
    assert "BLOCKED by its party since" in node.run("till", "list")
    assert client.post(f"{base}/tills/{'f' * 16}/block", headers=mine).status_code == 404
    assert client.post(f"{base}/tills/{till_id}/unblock", headers=mine).json()["blocked_tills"] == []
    assert client.post("/till/sessions", json={"page": PAGE}, headers=till).status_code == 201
    later(client, clock, 1)
    changes = [line.split()[:3] for line in heard.of("cantina") if line.startswith("change ") and "cantina" in line]
    wanted = [["change", what, "cantina"] for what in ("suspended", "resumed", "till_blocked", "till_unblocked")]
    assert [change for change in changes if change[1] in {w[1] for w in wanted}] == wanted
    assert [line.split()[1] for line in heard.of("one") if line.startswith("change ")] == [w[1] for w in wanted]
    log = (node.data / "operator.log").read_text()
    assert log.count("party cantina: ") == 4
    state = client.get(f"{base}/state", headers=mine).json()
    numbers = [int(line.split()[0][1:]) for who, line in heard.raw if who == "cantina"]
    assert state["last_sequence"] == max(numbers)
    named = f"party cantina: till_blocked {till_id} (by its own API key {digest(KEY)[:8]})"
    assert named in log, "the log names the till, and the key by its digest's first 8 hex digits"
    # M1 of the final attack: the protective direction (suspend, block) is never refused; the giving back (resume,
    # unblock) is limited, PARTY_SWITCHES_HOUR an hour, past which the party stays as it is: the safe state. Only a
    # change counts, never a call that changes nothing.
    for _ in range(20):
        assert client.post(f"{base}/resume", headers=mine).status_code == 200  # nothing to resume: counts nothing
    for _ in range(module.PARTY_SWITCHES_HOUR - 1):  # (one resumption and one unblock made above: each its count)
        assert client.post(f"{base}/suspend", headers=mine).status_code == 200
        assert client.post(f"{base}/resume", headers=mine).status_code == 200
        assert client.post(f"{base}/tills/{till_id}/block", headers=mine).status_code == 200
        assert client.post(f"{base}/tills/{till_id}/unblock", headers=mine).status_code == 200
    assert client.post(f"{base}/suspend", headers=mine).json()["suspended"] is True, "never refused"
    assert client.post(f"{base}/tills/{till_id}/block", headers=mine).json()["blocked_tills"] == [till_id]
    assert client.post(f"{base}/resume", headers=mine).status_code == 429
    assert client.post(f"{base}/tills/{till_id}/unblock", headers=mine).status_code == 429
    assert client.get(f"{base}/state", headers=mine).json()["suspended"] is True, "the safe state holds"
    assert stopped(client) is None


def test_the_operator_resets_a_party_s_switch_after_its_key_was_stolen(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2 of review 10: whoever holds a party's stolen key suspends it and blocks its till; the operator's `party
    switch-reset <party>` ends both at once, logged, with a line to the party and to his own channels, and tells him
    to replace the key. A blocked till's own page does not refresh its cookie (L3): it is a revoked one, as it sees."""
    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    till_id, till = enrolled(node, client)
    base, mine = "/v1/parties/cantina", bearer(KEY) | API
    client.post(f"{base}/suspend", headers=mine)
    client.post(f"{base}/tills/{till_id}/block", headers=mine)
    assert "set-cookie" not in client.get("/till", headers=till).headers
    said = node.run("party", "switch-reset", "cantina")
    assert "replace it now" in said
    state = client.get(f"{base}/state", headers=mine).json()
    assert state["suspended"] is False and state["blocked_tills"] == []
    assert (
        f"party switch-reset: cantina; suspension ended, 1 till blocks ended ({till_id})"
        in (node.data / "operator.log").read_text()
    )
    later(client, clock, 1)
    assert any(line.startswith("change switch_reset cantina ") for line in heard.of("cantina"))
    assert any(line.startswith("change switch_reset cantina ") for line in heard.of("one"))
    node.run("party", "switch-reset", "nobody", code=1)


def test_a_channel_that_comes_back_within_a_round_still_gets_its_lines_in_number_order(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """M1 of review 11 (its two-channel, slow-send case): channel A fails once (paused six seconds); three lines are
    queued; the round starts 1.5 s before A's pause ends, and each send to the party's other channel B takes its
    whole two seconds. A still gets every line in number order (none before an earlier one), and B is not held up by
    A; the check over A's lines finds nothing amiss. (What the push does when it can; the promise is the record's.)"""
    second = {"url": "https://b.cantina.example/hook", "party": "cantina"}
    state = {"a_down": True, "slow_b": False}

    class Two(Heard):
        def send(self, channel: Any, body: bytes) -> bool:
            if channel.party and "dpo." in channel.url:
                if state["a_down"]:
                    return False
                self.raw.append(("A", body.decode()))
                return True
            if channel.party and "b.cantina" in channel.url:
                if state["slow_b"]:
                    clock.now += 2.0  # a delivery that takes its whole budget (CUSTOMER_BUDGET)
                self.raw.append(("B", body.decode()))
                return True
            return super().send(channel, body)

    heard = Two()
    client = serving(node, pki, tmp_path, heard, alerts_file=channels_file(tmp_path, [*TWO, DPO, second]))
    node.run("present")
    later(client, clock, 1)  # A fails: paused six seconds
    state["a_down"] = False
    for _ in range(3):
        node.run("present")
    state["slow_b"] = True
    later(client, clock, 4.5)  # the round starts 1.5 s before A's pause ends
    state["slow_b"] = False
    later(client, clock, 400)
    for who in ("A", "B"):
        numbers = [int(line.split()[0][1:]) for name, line in heard.raw if name == who]
        assert numbers == sorted(numbers) and len(numbers) == len(set(numbers)), (who, numbers)
    a_lines = [line for name, line in heard.raw if name == "A"]
    assert check(a_lines) == []


def test_the_record_is_served_to_its_own_party_alone_in_bounded_pages(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """Point 1: GET /v1/parties/<party>/lines with the party's key: its shape (first_sequence, last_sequence,
    kept_days, lines with sequence, chain, text, line, queued, push, channels; more); pages from `after`, `limit`
    lines at most; another party's key or none: 404; a `limit` past LINES_PAGE_MOST, zero, not a number or given
    twice: 400; past LINES_READS_HOUR pages an hour: 429. A line older than the period kept is gone from the record,
    and the page starts at the first one kept."""
    client = serving(node, pki, tmp_path, Heard())
    for _ in range(5):
        node.run("present")
    later(client, clock, 1)
    mine = bearer(KEY) | API
    page = client.get(f"{LINES}?after=2&limit=2", headers=mine)
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    body = page.json()
    assert set(body) == {
        "party", "record", "first_sequence", "last_sequence", "kept_days", "lines", "next_after", "more"
    }  # fmt: skip
    assert re.fullmatch(r"[0-9a-f]{32}", body["record"]) and body["next_after"] == 4
    assert client.get("/v1/parties/cantina/state", headers=bearer(KEY) | API).json()["record"] == body["record"]
    assert (body["party"], body["first_sequence"], body["kept_days"], body["more"]) == ("cantina", 1, 35, True)
    assert [line["sequence"] for line in body["lines"]] == [3, 4]
    line = body["lines"][0]
    assert set(line) == {"sequence", "chain", "text", "line", "queued", "push", "channels"}
    assert line["line"] == f"#3 {line['chain']} {line['text']}" and line["text"].startswith("present ")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", line["queued"])
    assert client.get(LINES, headers=bearer("another-key") | API).status_code == 404
    assert client.get(LINES, headers=API).status_code == 404
    for wrong in ("limit=100000000", "limit=0", "limit=x", "after=-1", "limit=1&limit=2", "after=１"):
        assert client.get(f"{LINES}?{wrong}", headers=mine).status_code == 400, wrong
    assert len(pulled(client)) == body["last_sequence"]
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    store.delete("custlines", f"cantina|{1:012d}")  # (past its time)
    store.delete("custlines", f"cantina|{2:012d}")
    page = client.get(LINES, headers=mine).json()
    assert page["first_sequence"] == 3 and page["lines"][0]["sequence"] == 3
    for _ in range(module.LINES_READS_HOUR):
        client.get(LINES, headers=mine)
    assert client.get(LINES, headers=mine).status_code == 429


def test_lines_kept_days_is_a_bounded_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    """VERIFIER_LINES_KEPT_DAYS: 35 unless said; from 8 (longer than the seven days of the push) to 400."""
    monkeypatch.delenv("VERIFIER_LINES_KEPT_DAYS", raising=False)
    assert module.lines_kept_days() == 35
    monkeypatch.setenv("VERIFIER_LINES_KEPT_DAYS", "90")
    assert module.lines_kept_days() == 90
    for wrong in ("7", "401", "x", "-1", "３５"):
        monkeypatch.setenv("VERIFIER_LINES_KEPT_DAYS", wrong)
        with pytest.raises(module.ConfigError):
            module.lines_kept_days()


def test_a_restore_that_revokes_a_till_again_still_starts_the_record_with_service_stopped_restored(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """M2 of review 12, in the restore's own order: the store goes (requests.db is in no backup), the archive's set
    still holds a till revoked after it, and `till revoke-again` runs before the process's first start. Its line
    waits, unnumbered, for the process: the restored store's #1 is `service_stopped restored`, the revoke-again line
    after it, chained. The check over the record says the restore, and nothing else."""
    from tests.demo.test_verifier_revoke_again import _restore

    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    till_id, _ = enrolled(node, client)
    tills = list(node.applied()["tills"])
    node.run("present")
    later(client, clock, 1)
    before = pulled(client)
    node.run("till", "revoke", till_id)
    for name in ("requests.db", "requests.db-wal", "requests.db-shm"):
        (node.data / name).unlink(missing_ok=True)  # the restore: everything but the store of sessions
    _restore(node, tills)
    node.run("till", "revoke-again")  # before the first start
    assert till_id not in [till["id"] for till in node.applied()["tills"]]
    mark = tmp_path / "marks" / "restored"
    mark.parent.mkdir()
    from tests.demo.test_verifier_guard import mark_line

    mark.write_text(mark_line("d", clock.now))
    clock.now += 60
    with serving(node, pki, tmp_path, heard, restored_mark=mark) as restored:
        assert stopped(restored) == {"at": clock.now, "why": "restored"}
        later(restored, clock, 1)
        record = pulled(restored)
    assert record[0].startswith(f"#1 {guard_module.CHAIN_START} service_stopped restored ")
    assert [line for line in record if " change till_revoke cantina " in line], record  # (after #1, chained)
    assert check(record, last=before[-1]) == ["#1: the store began anew (a restore)"]
    got = [line for who, line in heard.raw if who == "cantina"]
    assert got[-len(record) :] == record, "the channel got them in the same order"


def test_alerts_test_says_a_channel_it_did_not_try_apart_from_one_that_did_not_take_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2 of review 11: the test line waits its turn; a channel paused after a failure is not tried now, and the
    answer says so (NOT TRIED, with when it is tried next), never "NOT taken"."""
    down = [True]

    class Failing(Heard):
        def send(self, channel: Any, body: bytes) -> bool:
            return not (down[0] and channel.party) and super().send(channel, body)

    heard = Failing()
    client = serving(node, pki, tmp_path, heard)
    node.run("present")
    later(client, clock, 1)  # the party's channel failed: paused
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    store.put("customertest", "cantina", {"asked": clock.now}, 300)
    assert client.app.state.reload()  # type: ignore[attr-defined]  # (what the command's signal does)
    client.app.state.customers_done()  # type: ignore[attr-defined]
    answer = store.get("customertest", "cantina")
    assert answer["taken"] == [False] and isinstance(answer["waiting"][0], int | float), answer


def test_a_more_line_survives_a_crash_loop_and_is_said_at_the_next_start(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L3 of review 11: the hour's count is kept until it is said (no short life), and a start says the `more` line
    of an hour that passed while no process looked."""
    client = serving(node, pki, tmp_path, Heard())
    guard = client.app.state.guard  # type: ignore[attr-defined]
    hour = (int(clock.now // 3600) + 1) * 3600
    clock.now = hour + 10
    for _ in range(25):
        guard.noted("restart_unannounced", None, clock.now)
    clock.now = hour + 5 * 3600  # hours later, no look in between (a crash loop that never looked)
    heard = Heard()
    with serving(node, pki, tmp_path, heard) as restarted:
        store = restarted.app.state.sessions.store  # type: ignore[attr-defined]
        lines = [plain_of(row["line"]) for key, row in store.items("notice") if key.startswith("cantina|")]
        lines += [line for who, line in heard.got if who == "cantina"]
        assert f"signal restart_unannounced more 5 {guard_module.stamp(hour + 3600)}" in lines


def plain_of(line: str) -> str:
    found = re.fullmatch(r"#[0-9]+ [0-9a-f]{16} (.*)", line)
    return found[1] if found else line


def test_a_destination_sealed_the_earlier_way_still_opens_and_key_reseal_converts_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L4 of review 11: a party's last channels sealed as be40ce4 sealed them (the session rows' seal) still open, so
    a change of its channel reaches the former address; and `key reseal` writes such a row again in this form."""
    import dataclasses
    import json

    from cunho_verifier.watch import CHANNELS_SEAL, Channel, open_channels

    heard = Heard()
    client = serving(node, pki, tmp_path, heard)
    sessions = client.app.state.sessions  # type: ignore[attr-defined]
    store = sessions.store
    entries = [dataclasses.asdict(Channel(DPO["url"], party="cantina"))]
    old = sessions._sealed("channels:cantina", "channel", json.dumps(entries).encode())  # (as be40ce4 wrote it)
    store.put("channelstate", "cantina", {"digest": "an earlier one", "sealed": old}, None)
    keyring = node.custody().master()[1]
    assert open_channels([keyring], "cantina", old) == [Channel(DPO["url"], party="cantina")]
    assert "1 sealed channel destinations sealed again" in node.run("key", "reseal")
    new = store.get("channelstate", "cantina")["sealed"]
    assert new != old and open_channels([keyring], "cantina", new) is not None
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.urlsafe_b64decode(new + "=" * (-len(new) % 4))
    assert AESGCM(keyring.derive(CHANNELS_SEAL)).decrypt(raw[:12], raw[12:], b"cantina")


def test_a_flood_of_guarded_occurrences_is_capped_and_the_rest_counted(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M1 of review 10 (its flood), and M2 of the final attack: 200 `wrong_yes` calls from the probe's till in 100
    seconds are no occurrence at all (the probe's bare word: an alert to the operator); the node's own witness (its
    probe's revoked card accepted) is one occurrence a minute, however often the probe calls. And a guarded rule's
    lines to a party are each their own up to
    VERIFIER_GUARDED_SIGNALS_HOUR (20) an hour; past it, one `signal <rule> more <n> <UTC time>` at the end of the
    hour (here a crash loop of 35 restarts in an hour: 20 lines, then `more 15`)."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    channels_file(tmp_path, [*TWO, DPO])
    assert world.app.state.reload()
    guard = world.app.state.guard
    guard.confirm(everything=True)
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
    now[0] = (int(now[0] // 60) + 1) * 60  # (the start of a minute)
    for number in range(200):
        signed = number % 2 == 0  # (the probe's signed statement, and the cookie's word alone)
        # (the cookie's calls alone have a rate of their own, PROBE_UNSIGNED_CALLS: past it, 429)
        assert world.stated({"wrong_yes": True}, signed=signed).status_code in ((200,) if signed else (200, 429))
        assert world.web.post(f"{world.config.host}/till/probe", json={"wrong_yes": True}, headers=own).status_code
        now[0] += 0.5
    # M2 of the final attack: the probe's word, signed or not, is no guarded occurrence: the node did not see its
    # revoked card accepted. Nothing waits, and no line goes to the customers. Signed, the operator is told
    # (probe_says_wrong_yes); the cookie's word alone is a statement refused (probe_statement_refused).
    assert [rule for rule, _, _ in guard.unconfirmed()] == []
    held = world.app.state.alerts.held()
    assert "probe_says_wrong_yes|-" in held and "probe_statement_refused|-" in held, held
    store = world.app.state.sessions.store

    def signals() -> list[str]:
        lines = [row["line"] for key, row in store.items("notice") if key.startswith("cantina|")]
        return [line.split(" ", 2)[2] for line in lines if line.split()[2:3] == ["signal"]]

    assert not [line for line in signals() if line.startswith("signal probe_refuse_failed ")]
    for _ in range(3):  # the node's own witness, three minutes running: one occurrence a minute
        for name in ("accepted", "accepted"):
            store.incr("usage", f"probe|{guard_module.stamp(now[0])[:7]}|{name}", None)
        for _ in range(4):  # (four signed calls within the minute: one occurrence)
            world.stated({"wrong_yes": False})
            now[0] += 1
        now[0] = (int(now[0] // 60) + 1) * 60
    assert [rule for rule, _, _ in guard.unconfirmed()] == ["probe_refuse_failed"] * 3
    assert len([line for line in signals() if line.startswith("signal probe_refuse_failed ")]) == 3
    hour = (int(now[0] // 3600) + 1) * 3600
    now[0] = hour + 10
    for _ in range(35):
        guard.noted("restart_unannounced", None, now[0])
        now[0] += 60
    restarts = [line for line in signals() if line.startswith("signal restart_unannounced")]
    assert len(restarts) == module.Limits().guarded_signals_hour == 20
    now[0] = hour + 3600 + 5
    world.app.state.look()
    more = [line for line in signals() if line.startswith("signal restart_unannounced more")]
    assert more == [f"signal restart_unannounced more 15 {guard_module.stamp(hour + 3600)}"]


def test_key_rotate_master_that_cannot_reseal_is_logged_and_told_and_key_reseal_finishes_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L5 of review 10: where the channel destinations cannot be sealed again, the rotation is still logged, the
    parties told and the process told, and the command says (exit 2) not to rotate again but to run `key reseal`,
    which seals them again and may be run any number of times."""
    import cunho_verifier.cli as cli

    client = serving(node, pki, tmp_path, Heard())
    assert client.app.state.reload()  # type: ignore[attr-defined]  # (cantina's channel kept, sealed)
    real = cli._reseal_channels

    def busy(held: Any) -> int:
        raise RuntimeError("the store is busy")

    monkeypatch.setattr(cli, "_reseal_channels", busy)
    capsys.readouterr()
    node.run("key", "rotate", "master", code=2)
    assert "do NOT rotate again; run key reseal" in capsys.readouterr().err
    log = (node.data / "operator.log").read_text()
    assert "key rotate master: generation 2; the applied set is authenticated under it; the channel destinations" in log
    monkeypatch.setattr(cli, "_reseal_channels", real)
    assert "1 sealed channel destinations sealed again" in node.run("key", "reseal")
    assert "1 sealed channel destinations sealed again" in node.run("key", "reseal")


def test_verifier_md_tells_the_operator_to_stop_the_service_not_the_container_in_an_incident() -> None:
    """Point 5 (what it proves: the documentation's words): VERIFIER.md tells the operator to stop the service during
    an incident, never the container, and names no command that stops the container or its unit."""
    docs = (Path(module.__file__).parents[2] / "docs" / "VERIFIER.md").read_text()
    assert "during an incident" in docs and "never the container" in docs
    assert not re.search(r"docker (compose )?stop|systemctl stop cunho", docs)


# M1 of review 12: the former-address copy, and delivery state kept by party and channel entry (its proofs, as tests).

SECOND = {"url": "https://b.cantina.example/hook", "party": "cantina"}


class ByAddress(Heard):
    """A customer endpoint that may refuse (by its entry), each line it took kept with its URL."""

    def __init__(self, refuse: Any = lambda channel: False) -> None:
        super().__init__()
        self.refuse = refuse

    def send(self, channel: Any, body: bytes) -> bool:
        if channel.party and self.refuse(channel):
            return False
        if channel.party:
            text = body.decode()
            self.raw.append((channel.url, json.loads(text)["t"] if text.startswith("{") else text))
            return True
        return super().send(channel, body)

    def at(self, url: str) -> list[str]:
        return [line for who, line in self.raw if who == url]


def test_a_channel_kept_beside_an_added_one_gets_the_change_line_once(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """The party adds a second channel and keeps the first: the first is not a former address (its URL is still
    the party's), so it gets `change channel` once, from its current entry; no copy for former addresses is made;
    the check over what it got finds nothing."""
    heard = ByAddress()
    client = serving(node, pki, tmp_path, heard, alerts_file=channels_file(tmp_path, [*TWO, DPO]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    node.run("present")
    later(client, clock, 1)
    channels_file(tmp_path, [*TWO, DPO, SECOND])
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    later(client, clock, 1)
    got = heard.at(DPO["url"])
    assert len([line for line in got if " change channel " in line]) == 1, got
    assert len(got) == len(set(got)) and check(got) == []
    assert any(" change channel " in line for line in heard.at(SECOND["url"]))
    assert "told at the current ones and 0 former addresses" in (node.data / "operator.log").read_text()


def test_a_kept_channel_that_owes_a_line_gets_its_numbers_increasing_when_a_channel_is_added(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """The kept channel failed a line (it owes it, its pause over), then a channel is added: no copy for a former
    address overtakes the line it owes; the numbers it receives go up, each once."""
    down = [False]
    heard = ByAddress(refuse=lambda channel: down[0] and channel.url == DPO["url"])
    client = serving(node, pki, tmp_path, heard, alerts_file=channels_file(tmp_path, [*TWO, DPO]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    down[0] = True
    node.run("present")
    later(client, clock, 1)  # DPO fails this line: paused six seconds
    down[0] = False
    clock.now += 10  # its pause is over
    channels_file(tmp_path, [*TWO, DPO, SECOND])
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    later(client, clock, 1)
    numbers = [int(line.split()[0][1:]) for line in heard.at(DPO["url"])]
    assert numbers == sorted(set(numbers)), numbers
    assert check(heard.at(DPO["url"])) == []


def test_a_token_rotated_on_the_same_url_is_a_new_entry_that_gets_the_next_line_at_once(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """The party rotates its bearer token and keeps the URL; its endpoint refuses the old token from that moment.
    The new token is a new entry: it starts clean (no pause of the old one), the old one is owed nothing more (the
    operator log says so), no former copy goes to the old token, and the next line reaches the new token in the
    same round; nothing waits seven days."""
    old = dict(DPO, bearer="old-token")
    new = dict(DPO, bearer="new-token")
    rotated = [False]
    heard = ByAddress(refuse=lambda channel: channel.bearer == "old-token" and rotated[0])
    client = serving(node, pki, tmp_path, heard, alerts_file=channels_file(tmp_path, [*TWO, old]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    node.run("present")
    later(client, clock, 1)
    before = len(heard.at(DPO["url"]))
    rotated[0] = True
    node.run("present")
    later(client, clock, 1)  # the old token is refused: that entry is paused
    channels_file(tmp_path, [*TWO, new])
    assert client.app.state.reload()  # type: ignore[attr-defined]
    node.run("present")
    later(client, clock, 1)
    got = heard.at(DPO["url"])[before:]
    assert [line.split()[2] for line in got] == ["present", "change", "present"], got
    numbers = [int(line.split()[0][1:]) for line in got]
    assert numbers == sorted(numbers)
    log = (node.data / "operator.log").read_text()
    assert "1 removed entries are owed nothing more" in log and "0 former addresses" in log
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    assert not [key for key, _ in store.items("notice") if key.startswith("@")], "no copy for the old token"
    assert check(pulled(client)) == []


# Review 13: the record's order, its ends, its pages, and a restore.


def page_of(client: Any, query: str = "") -> dict[str, Any]:
    answer = client.get(f"{LINES}?{query}", headers=bearer(KEY) | API)
    assert answer.status_code == 200, answer.text
    return dict(answer.json())


def texts(client: Any) -> list[str]:
    return [line["text"] for line in page_of(client, "limit=1000")["lines"]]


def test_the_record_s_order_is_the_order_the_commands_said_their_lines(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L1 of review 13: `cv stop`, then `cv present` thirty seconds later, before the process looks: the record says
    the stop first, then the present (each waits for the process; numbered in the order they were said). And a line
    the process numbers itself (a signal) comes after the lines that waited before it."""
    client = serving(node, pki, tmp_path, Heard())
    node.run("present")
    later(client, clock, 1)
    node.run("log", "note", "maintenance")
    node.run("stop")
    clock.now += 30
    node.run("present")
    client.app.state.guard.noted("admin_login", None, clock.now)  # type: ignore[attr-defined]  # (direct)
    later(client, clock, 1)
    said = [text.split()[0] for text in texts(client)]
    stop = said.index("service_stopped", 2)
    assert said[stop : stop + 3] == ["service_stopped", "present", "signal"], said
    assert check(pulled(client)) == []


def test_a_command_s_line_left_while_the_process_is_down_for_weeks_is_numbered_at_its_next_start(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L2 of review 13: a line a command leaves while no process runs never expires unnumbered: fifteen days later,
    the next start numbers it, before the lines of that start."""
    client = serving(node, pki, tmp_path, Heard())
    node.run("present")
    later(client, clock, 1)
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    before = len(texts(client))
    guard_module.changed(store, "till_revoke", ["cantina"], clock.now)  # (a command, while the process is down)
    clock.now += 15 * 86400
    assert [key for key, _ in store.items("notice") if key.startswith("+cantina|")], "it still waits"
    with serving(node, pki, tmp_path, Heard()) as again:
        lines = texts(again)
    assert lines[before].startswith("change till_revoke cantina "), lines[before:]  # first, before the start's own


def test_a_line_numbered_late_ends_in_its_number_s_turn_and_the_first_kept_is_found_by_its_key(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L3 of review 13: a command's line numbered three days after it was said ends with the period counted from
    its numbering, never before the lines numbered before it, and a push never moves its end: at any moment the
    kept lines are one run from first_sequence to last_sequence, and the check over them finds nothing."""
    client = serving(node, pki, tmp_path, Heard())
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    for _ in range(3):
        node.run("present")
    later(client, clock, 1)
    guard_module.changed(store, "till_confirm", ["cantina"], clock.now)
    clock.now += 3 * 86400
    later(client, clock, 1)
    for _ in range(3):
        node.run("present")
    later(client, clock, 1)
    late = next(line for line in page_of(client)["lines"] if line["text"].startswith("change till_confirm"))
    assert late["queued"] < guard_module.stamp(clock.now - 86400), "queued: when the command said it"
    start = clock.now
    for hours in range(0, 24 * 40, 6):
        clock.now = start + hours * 3600
        page = page_of(client, "limit=1000")
        numbers = [line["sequence"] for line in page["lines"]]
        if numbers:
            assert numbers == list(range(numbers[0], page["last_sequence"] + 1)), (hours, numbers)
            assert page["first_sequence"] == numbers[0]
            assert check([line["line"] for line in page["lines"]]) == []


def test_a_shorter_period_applies_at_the_next_start_to_the_lines_kept_already(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A-L3 of review 14: VERIFIER_LINES_KEPT_DAYS lowered from 90 to 10 deletes nothing at the start that reads it:
    every party is told (`change settings`), the operator log says how many lines of which parties would go, and the
    period in force stays 90 days. `lines shorten` without a note since then is refused; with one, it applies the
    ten days to the rows kept: those older go, the rest end ten days after their numbering; the log counts the rows
    set again and the rows deleted apart."""
    with serving(node, pki, tmp_path, Heard(), lines_kept_days=90) as client:  # (its start: the period is kept)
        node.run("present")
        later(client, clock, 1)
        clock.now += 20 * 86400
        node.run("present")
        later(client, clock, 1)
        before = page_of(client)["lines"]
        assert len(before) >= 2
    with serving(node, pki, tmp_path, Heard(), lines_kept_days=10) as again:
        later(again, clock, 1)
        again.app.state.rekeep_done()  # type: ignore[attr-defined]
        page = page_of(again)
        assert page["kept_days"] == 90 and [line["line"] for line in page["lines"]][: len(before)] == [
            line["line"] for line in before
        ], "nothing deleted by the start"
        told = [line["text"] for line in page["lines"][len(before) :]]
        assert any(text.startswith("change settings ") for text in told), told  # every party is told
        log = (node.data / "operator.log").read_text()
        old = sum(1 for line in before if line["queued"] < guard_module.stamp(clock.now - 10 * 86400))
        assert f"asks 10 days, shorter than the 90 in force: {old} lines would go (cantina {old})" in log
        node.run("lines", "shorten", code=1)
        node.run("log", "note", "the contract's record period is ten days from now on")
        said = node.run("lines", "shorten")
        assert f"{old} rows deleted (cantina {old})" in said and "rows set again" in said
        page = page_of(again)
        assert page["kept_days"] == 10
        assert all(line["queued"] >= guard_module.stamp(clock.now - 10 * 86400) for line in page["lines"]), page
        assert check([line["line"] for line in page["lines"]]) == []
        clock.now += 10 * 86400 + 60
        assert page_of(again)["lines"] == []
        node.run("lines", "shorten", code=1)  # nothing waits any more


def test_a_longer_period_cut_short_is_finished_at_the_next_start_and_leaves_no_hole(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A-L2 of review 14: ten lines kept at 10 days; a start with 90 days begins applying it (its mark kept first)
    and stops after three rows; the period in force is not yet the new one. The next start (or its first look)
    finishes it in the background: every row ends 90 days after its numbering, and eleven days later the record is
    whole, one run with no hole, which the check passes."""
    with serving(node, pki, tmp_path, Heard(), lines_kept_days=10) as client:
        for _ in range(10):
            node.run("present")
        later(client, clock, 1)
        store = client.app.state.sessions.store  # type: ignore[attr-defined]
    guard_module.rekeep_begin(store, 90 * 86400.0, clock.now)  # (what the start with 90 days does first)
    assert guard_module.rekeep_step(store, clock.now, most=3) is None  # three rows, then the start dies
    assert store.get("guard", "lineskept") == 10 * 86400, "not in force before the last row"
    with serving(node, pki, tmp_path, Heard(), lines_kept_days=90) as again:
        later(again, clock, 1)
        again.app.state.rekeep_done()  # type: ignore[attr-defined]
        assert store.get("guard", "rekeeping") is None and store.get("guard", "lineskept") == 90 * 86400
        clock.now += 11 * 86400
        page = page_of(again, "limit=1000")
        numbers = [line["sequence"] for line in page["lines"]]
        assert numbers == list(range(1, page["last_sequence"] + 1)), numbers
        assert check([line["line"] for line in page["lines"]]) == []
    log = (node.data / "operator.log").read_text()
    assert re.search(r"lines kept: 90 days in force: \d+ rows set again, 0 rows deleted \(none\)", log), log


def test_a_gap_wider_than_a_page_is_passed_by_next_after(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L4 of review 13: three numbers missing (deleted, as an operator could) and pages of one line: every page
    carries `next_after`, the pull following it advances past the gap, and the check names the gap."""
    client = serving(node, pki, tmp_path, Heard())
    store = client.app.state.sessions.store  # type: ignore[attr-defined]
    for _ in range(8):
        node.run("present")
    later(client, clock, 1)
    for number in (3, 4, 5):
        store.delete("custlines", f"cantina|{number:012d}")
    page = page_of(client, "after=2&limit=1")
    assert [line["sequence"] for line in page["lines"]] == [6] and page["next_after"] == 6
    record = documented()["pull"](lambda after: page_of(client, f"after={after}&limit=1"))[1]
    assert [int(line.split()[0][1:]) for line in record][:3] == [1, 2, 6]
    assert check(record) == ["#6: after #2, not the next number"]


def test_a_new_record_id_says_a_restore_even_when_the_new_numbers_passed_the_old(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """L6 of review 13: the store goes (a restore) and the new numbers pass the customer's last before it pulls. The
    record id it holds is not the new one: the check says a restore, not a broken chain, and the customer pulls the
    new record from 0."""
    client = serving(node, pki, tmp_path, Heard())
    for _ in range(3):
        node.run("present")
    later(client, clock, 1)
    pull = documented()["pull"]
    old_id, old = pull(lambda after: page_of(client, f"after={after}"))
    for name in ("requests.db", "requests.db-wal", "requests.db-shm"):
        (node.data / name).unlink(missing_ok=True)
    client = serving(node, pki, tmp_path, Heard())
    for _ in range(8):
        node.run("present")
    later(client, clock, 1)
    assert page_of(client)["last_sequence"] > len(old)
    # A-L5 of review 14: pulled from the old `after` without the id held, the check says the record was not pulled
    # from its #1; the documented pull, given the id held, starts again from 0 by itself, and the new record is
    # checked from its first line, the restored one.
    new_id, partial = pull(lambda after: page_of(client, f"after={after}"), len(old))
    assert new_id != old_id
    assert check(partial, last=old[-1], record_id=new_id, last_id=old_id)[0].startswith("a new record not pulled")
    asked: list[int] = []

    def get(after: int) -> dict[str, Any]:
        asked.append(after)
        return page_of(client, f"after={after}")

    new_id, fresh = pull(get, len(old), old_id)
    assert asked[:2] == [len(old), 0] and fresh[0].startswith(f"#1 {guard_module.CHAIN_START} ")
    assert check(fresh, last=old[-1], record_id=new_id, last_id=old_id) == [
        "a new record (a restore): checked from its first line"
    ]
    _, again = pull(get, int(fresh[-1].split()[0][1:]), new_id)  # (the same id: no new start)
    assert again == [] and asked[-1] == int(fresh[-1].split()[0][1:])


def test_a_party_without_a_channel_has_every_line_in_its_record(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I3 and I5 of review 13: in a test deployment a party the alerts file gives no channel still has every line
    in its record (a command's, one for every party, the process's own), each `push: no_channel`; and the `change
    channel` line that leaves a party no channel is `no_channel` too, not `waiting`."""
    client = serving(node, pki, tmp_path, Heard(), alerts_file=channels_file(tmp_path, [*TWO, DPO]))
    assert client.app.state.reload()  # type: ignore[attr-defined]
    channels_file(tmp_path, TWO)  # its last channel removed
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    node.run("present")
    node.run("till", "add", "cantina", "student-card", "balcão 9")
    client.app.state.guard.noted("admin_login", None, clock.now)  # type: ignore[attr-defined]
    later(client, clock, 1)
    lines = page_of(client)["lines"]
    after = [line for line in lines if line["text"].startswith("change channel")]
    assert after and after[-1]["push"] == "no_channel"
    kinds = {line["text"].split()[0] for line in lines[lines.index(after[-1]) + 1 :]}
    assert {"present", "change", "signal"} <= kinds, lines
    assert all(line["push"] == "no_channel" for line in lines[lines.index(after[-1]) :])


# (A) of the eighteenth task: the audit key.

AUDIT, OTHER_AUDIT = "audit-key-of-the-canteen", "audit-key-of-the-library"


def test_the_audit_key_opens_the_switch_the_state_and_the_record_and_nothing_else(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """A party's audit key (audit_key_sha256) is taken by its switch (suspend, resume, block, unblock), its state and
    its record of lines, and by nothing else: a start, a verdict and the usage answer it as they answer no key.
    Another party's audit key is 404 on the party's own endpoints. The API key still works on all of them. apply
    says which parties have an audit key; switch-reset says which key changed the switch, to be replaced."""
    from tests.demo.test_verifier_parties import digest

    node.write("biblioteca", audit_key_sha256=[digest(OTHER_AUDIT)])
    node.slot("biblioteca", tmp_path)
    node.write("cantina", audit_key_sha256=[digest(AUDIT)])
    assert "audit keys: biblioteca, cantina" in node.run("apply")
    client = serving(node, pki, tmp_path, Heard())
    till_id, _ = enrolled(node, client)
    base = "/v1/parties/cantina"
    audit, none, other = bearer(AUDIT) | API, API, bearer(OTHER_AUDIT) | API
    assert client.get(f"{base}/state", headers=audit).status_code == 200
    assert client.get(f"{base}/lines", headers=audit).status_code == 200
    assert client.post(f"{base}/suspend", headers=audit).json()["suspended"] is True
    assert client.post(f"{base}/resume", headers=audit).json()["suspended"] is False
    assert client.post(f"{base}/tills/{till_id}/block", headers=audit).json()["blocked_tills"] == [till_id]
    assert client.post(f"{base}/tills/{till_id}/unblock", headers=audit).json()["blocked_tills"] == []
    for method, path, body in (
        ("post", f"{base}/requests", {"query": "student-card"}),
        ("get", f"{base}/requests/{'a' * 32}", None),
        ("delete", f"{base}/requests/{'a' * 32}", None),
        ("get", f"{base}/usage", None),
    ):
        by_audit = client.request(method.upper(), path, headers=audit, json=body)
        by_none = client.request(method.upper(), path, headers=none, json=body)
        assert (by_audit.status_code, by_audit.json()) == (by_none.status_code, by_none.json()), path
        assert by_audit.status_code in (401, 404), path
    for path in ("state", "lines"):
        assert client.get(f"{base}/{path}", headers=other).status_code == 404
    assert client.post(f"{base}/suspend", headers=other).status_code == 404
    assert client.get(f"{base}/state", headers=bearer(KEY) | API).status_code == 200  # (the API key too)
    assert start(client)
    log = (node.data / "operator.log").read_text()
    assert f"party cantina: till_blocked {till_id} (by its audit key {digest(AUDIT)[:8]})" in log
    said = node.run("party", "switch-reset", "cantina")
    assert f"its audit key {digest(AUDIT)[:8]} changed the switch: replace it now" in said
    assert "audit_key_sha256" in said


def test_a_live_party_with_only_an_audit_key_is_applied_and_one_with_neither_is_refused(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A live till-only party (no API key) is applied with an audit key, so that it can pull its record; without
    either key, apply (and cert load, which writes the set as apply does) refuses it, naming it."""
    from tests.demo.test_verifier_applied import Node as Commands
    from tests.demo.test_verifier_parties import digest

    live = Commands(tmp_path / "live", pki, env="live")
    (tmp_path / "live-alerts.json").write_text(json.dumps([*TWO, DPO]))
    live.environ["VERIFIER_ALERTS_FILE"] = str(tmp_path / "live-alerts.json")
    live.run("init")
    live.write("cantina", key_sha256=[])
    request = live.run("cert", "request", "cantina")
    (tmp_path / "live.pem").write_text(live.sign_request(request))
    capsys.readouterr()
    live.run("cert", "load", "cantina", str(tmp_path / "live.pem"), code=1)
    assert "no API key and no audit key for: cantina" in capsys.readouterr().err
    live.write("cantina", key_sha256=[], audit_key_sha256=[digest(AUDIT)])
    live.run("cert", "load", "cantina", str(tmp_path / "live.pem"))
    assert "audit keys: cantina" in live.run("apply")
    live.write("cantina", key_sha256=[])
    live.run("apply", code=1)
    assert "no API key and no audit key for: cantina" in capsys.readouterr().err


def test_the_probe_counts_a_party_s_own_suspension_apart_and_a_stop_of_the_service_against_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(B) of the eighteenth task: the node tells its probe which parties suspended themselves (its own call's
    answer); the probe writes those minutes `suspended`, counted apart in the month and never against the service.
    A stop of the service (the operator's) still writes `unavailable`, suspended party or not."""
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    running = world.probe()
    assert running.round()["parties"] == {"cantina": "available"}
    mine = bearer(KEY) | API
    assert world.client.post("/v1/parties/cantina/suspend", headers=mine).json()["suspended"] is True
    now[0] += 60
    assert running.round()["parties"] == {"cantina": "suspended"}
    assert running.suspended == {"cantina"}
    node.run("log", "note", "maintenance")
    node.run("stop")
    now[0] += 60
    assert running.round()["parties"] == {"cantina": "unavailable"}
    month = guard_module.stamp(now[0])[:7]
    (said,) = probe.report(world.config, month, now=now[0] + 60)
    assert "suspended by the party itself" in said


# Review 14.

EMPTY = digest("")


def planted(node: Node, **fields: Any) -> None:  # noqa: F811 - (a node of the commands, not the fixture)
    """A set applied before these checks existed, with these fields in cantina's file (written as a set is, under
    the node's master secret: what apply would now refuse, the process still reads)."""
    from cunho_verifier import applied as sets

    held = node.applied()
    cantina = dict(held["parties"]["cantina"])
    cantina["file"] = dict(cantina["file"]) | fields
    _, ring = node.custody().master()
    sets.write_set(node.data, sets.sign(held | {"parties": held["parties"] | {"cantina": cantina}}, ring))


def test_the_empty_key_s_digest_is_refused_at_apply_and_no_key_is_never_a_key(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A-L1 of review 14: the digest of the empty string (what hashing an unset variable gives) is refused at apply,
    as an API key or as an audit key, with what it is; and a request with no Authorization header, or `Bearer ` with
    nothing after it, gets the answer of no key on every endpoint, whatever the party file holds (a set applied
    before, holding that digest in both lists)."""
    for field in ("key_sha256", "audit_key_sha256"):
        node.write("cantina", **{field: [EMPTY]})
        capsys.readouterr()
        node.run("apply", code=1)
        assert "the digest of an empty key (e3b0c442…)" in capsys.readouterr().err, field
    node.write("cantina", key_sha256=[digest(KEY)], audit_key_sha256=[digest(KEY)])
    node.run("apply", code=1)
    assert "is both in key_sha256 and in audit_key_sha256" in capsys.readouterr().err
    planted(node, key_sha256=[EMPTY, digest(KEY)], audit_key_sha256=[EMPTY])
    client = serving(node, pki, tmp_path, Heard())
    base = "/v1/parties/cantina"
    for headers in (API, {"Authorization": "Bearer "} | API, {"Authorization": "Bearer    "} | API):
        for method, path in (
            ("POST", f"{base}/requests"), ("GET", f"{base}/requests/{'a' * 32}"), ("GET", f"{base}/usage"),
            ("GET", base),
        ):  # fmt: skip
            answer = client.request(method, path, headers=headers, json={"query": "student-card"})
            # (an Authorization header with no key is not of the one form: refused before anything is counted)
            assert answer.status_code == (400 if "Authorization" in headers else 401), (method, path, headers)
        for method, path in (
            ("GET", f"{base}/state"), ("GET", f"{base}/lines"), ("POST", f"{base}/suspend"), ("POST", f"{base}/resume"),
        ):  # fmt: skip
            wanted = 400 if "Authorization" in headers else 404
            assert client.request(method, path, headers=headers).status_code == wanted, (method, path, headers)
    assert client.get(f"{base}/state", headers=bearer(KEY) | API).json()["suspended"] is False


def test_each_kind_of_key_has_its_own_budget_so_the_audit_key_never_locks_out_the_api_key(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """A-L4 of review 14: the audit key's holder uses up its twelve suspensions an hour; the API key's holder can
    still suspend (its own budget), and the reverse; the readings of the state are counted apart too."""
    node.write("cantina", audit_key_sha256=[digest(AUDIT)])
    node.run("apply")
    client = serving(node, pki, tmp_path, Heard())
    base, audit, mine = "/v1/parties/cantina", bearer(AUDIT) | API, bearer(KEY) | API
    for _ in range(module.PARTY_SWITCHES_HOUR):
        assert client.post(f"{base}/suspend", headers=audit).status_code == 200
        assert client.post(f"{base}/resume", headers=audit).status_code == 200
    assert client.post(f"{base}/suspend", headers=audit).status_code == 200, "a suspension is never refused"
    assert client.post(f"{base}/resume", headers=audit).status_code == 429, "the audit key's resumptions are spent"
    assert client.post(f"{base}/resume", headers=mine).json()["suspended"] is False, "the API key's are its own"
    assert client.post(f"{base}/suspend", headers=mine).json()["suspended"] is True, "the API key's stop still works"
    for _ in range(module.PARTY_READS_HOUR):
        client.get(f"{base}/state", headers=audit)
    assert client.get(f"{base}/state", headers=audit).status_code == 429
    assert client.get(f"{base}/state", headers=mine).status_code == 200


def test_a_line_for_every_party_goes_only_to_the_parties_of_the_set_when_it_was_said(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
) -> None:
    """I1 of review 14: `present` is said while the set holds cantina alone; a party applied before the process
    numbers that line never gets it in its record; cantina does."""
    client = serving(node, pki, tmp_path, Heard())
    later(client, clock, 1)
    node.run("present")
    node.write("biblioteca")
    node.slot("biblioteca", tmp_path)
    assert client.app.state.reload()  # type: ignore[attr-defined]
    later(client, clock, 1)
    cantina = texts(client)
    biblioteca = client.get("/v1/parties/biblioteca/lines", headers=bearer(KEY) | API).json()["lines"]
    assert any(text.startswith("present ") for text in cantina)
    assert not [line for line in biblioteca if line["text"].startswith("present ")], biblioteca


def test_a_live_party_applied_before_without_any_key_is_told_from_the_first_look(
    pki: Pki,
    tmp_path: Path,
    issued: Issued,  # noqa: F811
    clock: Clock,
) -> None:
    """I4 of review 14: a live party applied before apply refused a party with neither key (here a set written as
    it was then): from the process's first look, the alert party_without_key names it, until a key is applied."""
    from tests.demo.test_verifier_applied import Node as Commands

    live = Commands(tmp_path / "live", pki, env="live")
    alerts = tmp_path / "live-alerts.json"
    alerts.write_text(json.dumps([*TWO, DPO]))
    live.environ["VERIFIER_ALERTS_FILE"] = str(alerts)
    live.run("init")
    live.write("cantina")
    request = live.run("cert", "request", "cantina")
    (tmp_path / "live.pem").write_text(live.sign_request(request))
    live.run("cert", "load", "cantina", str(tmp_path / "live.pem"))
    planted(live, key_sha256=[])
    heard = Heard()
    client = serving(live, pki, tmp_path, heard, alerts_file=alerts)
    later(client, clock, 1)
    assert any(line.startswith("start party_without_key cantina") for line in heard.of("one")), heard.of("one")
