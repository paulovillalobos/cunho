"""Finding 1 of the second real installation (trials-2): about ten logins on the second host collapsed into one
guarded line. Every login is now its own occurrence, in order, none lost nor replaced by a newer one: the login
hook keeps one file a login in its spool (PROBE_LOGINS_DIR, else `<PROBE_MARKS_DIR>/logins`), the probe keeps each
value it read until the node took it and sends them oldest first, SECOND_LOGINS_CALL a call, and the node takes
each as its own occurrence with the login's own moment."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier.guard import Guard
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import Node
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.engine.helpers import Clock, Pki


def world_of(node: Node, pki: Pki, tmp_path: Path, issued: Issued, monkeypatch: pytest.MonkeyPatch) -> Probed:  # noqa: F811
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    return world


def logins_of(guard: Guard) -> list[float]:
    """The own moments (`at`) of the second host's logins that wait, in the order the guard keeps them."""
    rows = sorted(guard.store.items("unconfirmed"))
    return [row["at"] for key, row in rows if key.startswith("admin_login|second-host|") and "at" in row]


def test_ten_logins_in_a_few_minutes_are_ten_occurrences_in_order(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ten logins, twenty seconds apart, each a file of the spool, while the node cannot be reached: none is told,
    each is kept. Once it answers, two calls (six a call) tell them all: ten occurrences of admin_login for
    second-host, each with its login's own moment, in order. Told again, they count for nothing."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    spool = tmp_path / "second-host-marks" / "logins"
    spool.mkdir(parents=True)
    monkeypatch.setenv("PROBE_MARKS_DIR", str(spool.parent))
    monkeypatch.delenv("PROBE_LOGINS_DIR", raising=False)
    assert probe.Config.read(world.folder).logins_dir == spool, "beside the marks unless said"
    running = world.probe()
    running.config = dataclasses.replace(world.config, logins_dir=spool)
    guard = world.app.state.guard
    begun = int(world.now[0]) - 300
    moments = [begun + 20 * number for number in range(10)]
    for number, moment in enumerate(moments):
        value = f"{number + 1:032x}"
        (spool / f"{moment}-{value}").write_text(f"{value} {moment}\n")
    world.web.node_up = False
    running._inside(False)
    assert len(json.loads((world.folder / probe.LOGINS_PENDING).read_text())) == 10
    assert logins_of(guard) == []
    world.web.node_up = True
    running._inside(False)
    assert logins_of(guard) == [float(moment) for moment in moments[: probe.LOGINS_PER_CALL]]
    running._inside(False)
    assert logins_of(guard) == [float(moment) for moment in moments], "ten occurrences, in order"
    assert json.loads((world.folder / probe.LOGINS_PENDING).read_text()) == []
    (world.folder / probe.LOGINS_TOLD).unlink()  # (the probe's memory lost: the spool read again)
    running._inside(False)
    running._inside(False)
    assert len(logins_of(guard)) == 10, "a value taken before counts for nothing"


def test_a_login_the_single_mark_held_is_never_lost_when_the_next_one_writes_over_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Until the spool exists, the single mark: a value the probe has read is kept until the node took it, so a
    login written over by the next one, while the node cannot be reached, still becomes its own occurrence."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    mark = tmp_path / "admin-login"
    running = world.probe()
    running.config = dataclasses.replace(world.config, login_mark=mark, logins_dir=None)
    guard = world.app.state.guard
    first, second = int(world.now[0]) - 120, int(world.now[0]) - 60
    world.web.node_up = False
    mark.write_text(f"{'a' * 32} {first}\n")
    running._inside(False)
    mark.write_text(f"{'b' * 32} {second}\n")  # the next login writes over it
    running._inside(False)
    world.web.node_up = True
    running._inside(False)
    assert logins_of(guard) == [float(first), float(second)]


def test_a_login_older_than_an_absence_s_start_waits_its_four_hours_and_does_not_stop_at_once(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login made before the operator's absence began, told after it began (the node was out of reach): it does
    not stop the service as though it happened during the absence. It waits as any other occurrence, its four hours
    (VERIFIER_CONFIRM_WITHIN) counted from when the node took it, and stops the service then (unconfirmed_alert) if
    no one confirmed it. A login made during the absence stops the service at once (absence)."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    guard = world.app.state.guard
    guard.confirm(everything=True)
    now = world.now
    before = now[0] - 600
    import datetime as dt

    guard.absence_on(dt.date.fromtimestamp(now[0] + 86400), now[0])
    guard.noted("admin_login", "second-host", now[0], signal=False, at=before)  # told late, made before
    assert guard.due(now[0]) is None, "not as though it happened during the absence"
    window = guard.limits.confirm_within
    assert guard.due(before + window + 1) is None, "not from its own moment"
    assert guard.due(now[0] + window - 1) is None
    assert guard.due(now[0] + window + 1) == "unconfirmed_alert", "its four hours, from when the node took it"
    guard.noted("admin_login", "second-host", now[0] + 60, signal=False, at=now[0] + 30)  # made during it
    assert guard.due(now[0] + 60) == "absence"


def test_a_login_s_answer_is_its_own_and_the_node_takes_a_bounded_number_a_call(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The node's bound is on a call (SECOND_LOGINS_CALL lines at most: 400 past it) and on a minute (`later`,
    never dropped), never an hour's cap; each line has its own result, in the order of its moment."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    token = (world.folder / probe.TOKEN_FILE).read_text().strip()
    own = {"Origin": world.config.host, "Cookie": f"{probe.COOKIE}={token}"}
    url = f"{world.config.host}/till/probe"
    now = int(world.now[0])
    lines = [f"{number + 1:032x} {now - 60 + number}" for number in range(module.SECOND_LOGINS_CALL)]

    def post(body: dict[str, Any]) -> Any:
        return world.stated({"wrong_yes": False} | body)

    unsigned = world.web.post(url, json={"second_host_logins": lines}, headers=own).json()["second_host_logins"]
    assert unsigned == [[line, "unsigned"] for line in lines], "the till's cookie alone: none taken"

    answer = post({"second_host_logins": list(reversed(lines))})
    assert answer.status_code == 200
    assert answer.json()["second_host_logins"] == [[line, "taken"] for line in lines], "oldest first"
    assert post({"second_host_logins": [*lines, lines[0]]}).status_code == 400
    again = post({"second_host_logins": lines}).json()["second_host_logins"]
    assert again == [[line, "known"] for line in lines]


def test_the_clock_is_not_told_unsynchronised_in_the_grace_after_a_boot_of_the_host(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 2 of the second installation: at every boot the kernel's clock is not yet synchronised for some
    seconds. A start the host's boot mark says is the host's (host_restarted) tells no clock_unsynchronised for
    VERIFIER_BOOT_CLOCK_GRACE seconds (here half a second); the guard is not judged meanwhile, as with any clock not
    known to be synchronised, and nothing is noted; after the grace the rule is told as before. A start that is
    not a boot has no grace."""
    import time

    from tests.demo.test_verifier_guard import mark_line, serving

    monkeypatch.setattr(module, "clock_synchronised", lambda note=None: False)
    marks = tmp_path / "marks"
    marks.mkdir()
    boot = marks / "host-boot"
    boot.write_text(mark_line("a", clock.now - 20))
    with serving(node, pki, tmp_path, host_boot_mark=boot, uptime=lambda: 30.0, boot_clock_grace=0.5) as client:
        client.app.state.look()  # type: ignore[attr-defined]
        held = client.app.state.alerts.held()  # type: ignore[attr-defined]
        assert "host_restarted|-" in held and "clock_unsynchronised|-" not in held
        assert client.app.state.guard.unconfirmed() == []  # type: ignore[attr-defined]
        time.sleep(0.6)
        client.app.state.look()  # type: ignore[attr-defined]
        assert "clock_unsynchronised|-" in client.app.state.alerts.held()  # type: ignore[attr-defined]
    clock.now += 600
    with serving(node, pki, tmp_path, host_boot_mark=boot, uptime=lambda: 630.0, boot_clock_grace=60) as again:
        again.app.state.look()  # type: ignore[attr-defined]
        assert "clock_unsynchronised|-" in again.app.state.alerts.held(), "no boot: no grace"  # type: ignore[attr-defined]
