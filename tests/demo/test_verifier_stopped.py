"""Finding 8 of the first real installation (trials-1): while the service is stopped, for whatever reason, the node
answers its probe `"stopped": true`, and the probe's round says so: the minute is unavailable, and the probe's own
checks are not judged meanwhile (their failure is the stop's, not a fault of its own)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import Node
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.engine.helpers import Pki

REASONS = ("unconfirmed_alert", "no_sign_of_life", "absence", "restored", "operator")


def world_of(node: Node, pki: Pki, tmp_path: Path, issued: Issued, monkeypatch: pytest.MonkeyPatch) -> Probed:  # noqa: F811
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    return world


@pytest.mark.parametrize("reason", REASONS)
def test_a_stop_of_any_reason_is_told_to_the_probe_and_its_minute_is_unavailable(
    reason: str,
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """For each reason the guard stops the service for: a round before says available; the stop; the probe's round
    says stopped, the party's minute is unavailable, and neither of the probe's checks is said to have failed."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    running = world.probe()
    assert running.round()["parties"] == {"cantina": "available"}
    guard = world.app.state.guard
    assert guard.stop(world.now[0], reason, ["-"])
    world.now[0] += 60
    found = running.round()
    assert found["stopped"] is True, found
    assert found["parties"] == {"cantina": "unavailable"}
    world.now[0] += 60
    assert running.round()["stopped"] is True
    held = world.alerts.held()
    assert "probe_accept_failed|-" not in held and "probe_refuse_failed|-" not in held, held


def test_the_guard_s_own_fail_closed_stop_is_told_to_the_probe(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The guard_failed path: the process holds the stop itself where the store would not take it (fail_closed);
    the probe is told stopped all the same."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    running = world.probe()
    assert running.round()["stopped"] is False
    guard = world.app.state.guard

    def refuses(*args: Any, **kwargs: Any) -> bool:
        raise RuntimeError("the store refuses")

    monkeypatch.setattr(guard, "stop", refuses)
    world.app.state.fail_closed(world.now[0], "a test")
    world.now[0] += 60
    found = running.round()
    assert found["stopped"] is True and found["parties"] == {"cantina": "unavailable"}, found


def test_a_stop_is_told_even_when_the_probe_s_call_carries_a_value_the_node_refuses(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The cause of finding 8: the probe's call carried a second-host login the node refused (400: older than a
    day; 429: past the hour's bound), and a refused call lost its whole answer, `stopped` with it. The answer of a
    call that is refused still says whether the service is stopped, and the probe reads it."""
    world = world_of(node, pki, tmp_path, issued, monkeypatch)
    marks = tmp_path / "marks"
    marks.mkdir()
    import dataclasses

    running = world.probe()
    running.config = dataclasses.replace(running.config, login_mark=marks / "admin-login")
    (marks / "admin-login").write_text(f"{'a' * 32} {int(world.now[0]) + 3600}\n")  # ahead of the node's clock: refused
    assert world.app.state.guard.stop(world.now[0], "unconfirmed_alert", ["-"])
    world.now[0] += 60
    found = running.round()
    assert found["stopped"] is True and found["parties"] == {"cantina": "unavailable"}, found
    # The refused login is remembered as refused for good, and said by the probe's own rule.
    assert "a" * 32 in json.loads((world.folder / probe.LOGINS_TOLD).read_text())
    assert "second_host_login_refused|-" in world.alerts.held()


def test_alerts_waits_for_the_process_to_read_a_login_mark_it_has_not_read(
    node: Node,  # noqa: F811
    tmp_path: Path,
) -> None:
    """Finding 18: an administrator logs in and runs `alerts` at once. The mark holds a value the process has not
    read yet: `alerts` waits (half a second at a time, LOGIN_WAIT at most) until the process has read it, so that
    the login is listed in the same session; a value already read is no wait; a process that does not read it in
    time is said, and `alerts` goes on."""
    import io
    import time

    import cunho_verifier.cli as cli
    from cunho.store import SqliteStore

    mark = tmp_path / "admin-login"
    mark.write_text(f"{'b' * 32} {int(time.time())}\n")
    environ = node.environ | {"VERIFIER_ADMIN_LOGIN_MARK": str(mark)}
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    naps: list[float] = []

    def the_process_reads_it_at_the_third_nap(seconds: float) -> None:
        naps.append(seconds)
        if len(naps) == 3:
            store.put("marks", "admin_login", "b" * 32, None)  # (what the process's look does)

    out = io.StringIO()
    cli._login_read(cli.Node.from_env(environ), environ, out, the_process_reads_it_at_the_third_nap)
    assert naps == [0.5, 0.5, 0.5] and "waiting for it (up to 15 s)" in out.getvalue()
    out = io.StringIO()
    cli._login_read(cli.Node.from_env(environ), environ, out, naps.append)
    assert out.getvalue() == "" and len(naps) == 3, "read already: no wait"
    mark.write_text(f"{'c' * 32} {int(time.time())}\n")
    out = io.StringIO()
    cli._login_read(cli.Node.from_env(environ), environ, out, naps.append)
    assert len(naps) == 3 + 30 and "has not read the login yet" in out.getvalue()
    assert "rules hold" in node.run("alerts")  # (no mark where it is looked for: at once)


def test_cert_request_out_writes_the_request_alone_and_says_the_hint(
    node: Node,  # noqa: F811
    tmp_path: Path,
) -> None:
    """Finding 23: `cert request <party> --out <file>` writes only the request to the file (pilot_root.py reads it
    as it is) and prints the offline signing hint on the terminal; without --out, both go out as before."""
    from cryptography import x509

    target = tmp_path / "cantina-request.pem"
    said = node.run("cert", "request", "cantina", "--out", str(target))
    text = target.read_text()
    assert text.startswith("-----BEGIN CERTIFICATE REQUEST-----") and text.rstrip().endswith("-----")
    assert "offline" not in text and x509.load_pem_x509_csr(text.encode())
    assert "-----BEGIN" not in said and f"pilot_root.py sign <root folder> {target.name} <chain.pem>" in said
    node.run("cert", "request", "cantina", "--new", "--out", str(tmp_path / "missing" / "x.pem"), code=1)
    again = node.run("cert", "request", "cantina", "--new")
    assert again.startswith("-----BEGIN CERTIFICATE REQUEST-----") and "# offline: python tools/pilot_root.py" in again
