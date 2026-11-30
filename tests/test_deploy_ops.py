"""What the contract pack promises of a pilot run by one person (deploy/pilot): every SSH login told to the alert
channels, the technical logs kept 31 days and no longer with nobody logged in, the daily run of that seen from the
second host, security updates on, and the deploy mark prepared outside the container's reach. The scripts run here
with stand-in commands, as in tests/test_deploy_pilot.py."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests.test_deploy_pilot import (
    CHANNELS,
    ME,
    PILOT,
    ROOT,
    host,
    host_files,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    stand_ins,
)


def alert_line() -> ModuleType:
    spec = importlib.util.spec_from_file_location("alert_line_under_test", PILOT / "alert-line.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- 2. admin_login ---------------------------------------------------------------------------------------------


def test_the_alert_line_goes_to_both_channels_in_the_verifier_s_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: E501
    sender = alert_line()
    sent: list[tuple[str, bytes, dict[str, str], float]] = []

    class Answer:
        status = 204

        def __enter__(self) -> Answer:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

    def opened(request: urllib.request.Request, timeout: float) -> Answer:
        sent.append((request.full_url, request.data or b"", dict(request.header_items()), timeout))  # type: ignore[arg-type]
        return Answer()

    monkeypatch.setattr(sender.OPENER, "open", opened)
    channels = tmp_path / "channels.json"
    channels.write_text(
        json.dumps([CHANNELS[0], CHANNELS[1] | {"content_type": "application/json", "body": '{"t":"{line}"}'}])
    )  # noqa: E501
    assert sender.main([str(channels), 'node: admin_login at 2026-11-25T10:00:00Z "x"']) == 0
    assert [entry[0] for entry in sent] == ["https://hooks.one.example/x", "https://ntfy.two.example/y"]
    assert sent[0][1] == b'node: admin_login at 2026-11-25T10:00:00Z "x"'
    assert sent[1][1] == b'{"t":"node: admin_login at 2026-11-25T10:00:00Z \\"x\\""}', "no line breaks out of JSON"
    assert sent[1][2]["Authorization"] == "Bearer t" and "Authorization" not in sent[0][2]
    assert all(entry[3] == sender.TIMEOUT == 5 for entry in sent), "each channel within a bounded time"
    # A channel that is down: the other still gets it, and the exit says one did not.
    monkeypatch.setattr(sender.OPENER, "open", lambda request, timeout: (_ for _ in ()).throw(OSError("down")))
    assert sender.main([str(channels), "node: admin_login at 2026-11-25T10:00:00Z"]) == 1
    for wrong in (
        [CHANNELS[0]],
        [CHANNELS[0], {"url": "https://other.one.example/z"}],
        [CHANNELS[0], {"url": "http://ntfy.two.example/y"}],
        [CHANNELS[0], {"url": "https://203.0.113.9/y"}],
        [CHANNELS[0], {"url": "https://ntfy.two.example/y", "body": "no line"}],
    ):
        channels.write_text(json.dumps(wrong))
        assert sender.main(["--check", str(channels)]) == 1, wrong
    assert sender.main([str(channels), "two\nlines"]) == 2


def login_hook(tmp_path: Path, delay: int) -> tuple[Path, Path]:
    """The hook as installed, its paths moved into tmp_path, with a sender that records what it was given and then
    hangs for delay seconds, as a channel that does not answer would."""
    etc, lib = tmp_path / "etc" / "cunho", tmp_path / "lib"
    etc.mkdir(parents=True)
    lib.mkdir()
    (etc / "host-role").write_text("node\n")
    (etc / "login-alerts.json").write_text(json.dumps(CHANNELS))
    record = tmp_path / "sent"
    (lib / "alert-line.py").write_text(
        f"import sys, time\nopen({str(record)!r}, 'w').write(repr(sys.argv[1:]))\ntime.sleep({delay})\n"
    )
    return installed_hook(tmp_path, etc, lib), record


def installed_hook(tmp_path: Path, etc: Path, lib: Path) -> Path:
    """login-alert.py as installed, with its three folders moved into tmp_path; run it with HOOK + [path]."""
    text = (PILOT / "login-alert.py").read_text()
    text = text.replace('ETC = "/etc/cunho"', f'ETC = "{etc}"').replace(
        'LIB = "/usr/local/lib/cunho"', f'LIB = "{lib}"'
    )
    text = text.replace('SPOOL = "/var/spool/cunho-alerts"', f'SPOOL = "{tmp_path / "spool"}"')
    hook = tmp_path / "cunho-login-alert"
    hook.write_text(text)
    hook.chmod(0o755)
    return hook


# The hook is run as PAM runs it: the file itself, through its own first line, by the kernel (on Linux everything
# after the interpreter's path is ONE argument: review-ops-2 N-H1 found `-I -S` refused there).
HOOK: list[str] = []


def test_a_login_is_told_at_once_with_the_role_and_time_and_no_address_or_name(tmp_path: Path) -> None:
    """The line carries the host's role and the time, never PAM's account name or remote address; and the login is
    not held up by a channel that hangs."""
    hook, record = login_hook(tmp_path, delay=30)
    env = {"PATH": os.environ["PATH"], "PAM_TYPE": "open_session", "PAM_USER": "paulo", "PAM_RHOST": "203.0.113.9",
           "PAM_SERVICE": "sshd", "PAM_TTY": "ssh"}  # fmt: skip
    began = time.monotonic()
    assert subprocess.run([*HOOK, str(hook)], env=env, timeout=10).returncode == 0
    assert time.monotonic() - began < 3, "the login went on at once"
    for _ in range(50):
        if record.exists() and record.read_text():
            break
        time.sleep(0.1)
    args = eval(record.read_text())  # noqa: S307 - the repr the stand-in wrote
    assert args[0] == "--spool" and args[2].endswith("etc/cunho/login-alerts.json")
    assert re.fullmatch(r"node: admin_login at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", args[3])
    assert "paulo" not in args[3] and "203.0.113.9" not in args[3]
    record.unlink()
    assert subprocess.run([*HOOK, str(hook)], env=env | {"PAM_TYPE": "close_session"}, timeout=10).returncode == 0
    time.sleep(0.5)
    assert not record.exists(), "a session's end is not told"
    hostile = env | {"PAM_TYPE": "open_session"}
    (tmp_path / "etc" / "cunho" / "host-role").write_text("node; rm -rf /\n")
    assert subprocess.run([*HOOK, str(hook)], env=hostile, timeout=10).returncode == 0
    for _ in range(50):
        if record.exists() and record.read_text():
            break
        time.sleep(0.1)
    assert eval(record.read_text())[3].startswith("unknown-host: admin_login at ")  # noqa: S307


def test_the_host_check_wants_the_login_hook_and_security_updates_on_both_hosts(tmp_path: Path) -> None:
    files = host_files(tmp_path)
    assert host(tmp_path, files=files).returncode == 0
    etc = Path(files["HOST_CHECK_ETC"])
    (etc / "pam.d" / "sshd").write_text(
        "@include common-session\n# session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert\n"
    )  # noqa: E501
    assert "cunho-login-alert" in host(tmp_path, files=files).stdout.split("DOES NOT")[1]
    files = host_files(tmp_path)
    (etc / "cunho" / "login-alerts.json").chmod(0o644)
    assert "login-alerts.json is missing, not root's 600" in host(tmp_path, files=files).stdout
    files = host_files(tmp_path)
    (Path(files["HOST_CHECK_LIB"]) / "alert-line.py").chmod(0o666)
    assert "not root's alone" in host(tmp_path, files=files).stdout
    files = host_files(tmp_path)
    assert "host-role does not say second-host" in host(tmp_path, "second-host", files=files).stdout
    no_updates = {"apt-config": """printf 'APT::Periodic::Unattended-Upgrade "0";\\n'"""}
    said = host(tmp_path, files=host_files(tmp_path), **no_updates).stdout
    assert "Unattended-Upgrade is not 1" in said.split("DOES NOT")[1]
    assert host(tmp_path, files=host_files(tmp_path), **{"unattended-upgrade": "exit 1"}).returncode == 0  # (present)
    # No stand-in: and the host's own unattended-upgrade, if this machine has one, is not on the test's PATH.
    bad = host(tmp_path, files=host_files(tmp_path), **{"unattended-upgrade": None})
    assert "unattended-upgrades is not installed" in bad.stdout
    # The second host: the same login and update checks, and no Docker, egress or journal ones.
    second = host_files(tmp_path, "second-host")
    os.remove(Path(second["HOST_CHECK_ETC"]) / "docker" / "daemon.json")
    passed = host(tmp_path, "second-host", files=second, iptables="exit 1")
    assert passed.returncode == 0, passed.stdout
    assert "login: host-role is second-host" in passed.stdout and "egress" not in passed.stdout


# --- 3. log retention --------------------------------------------------------------------------------------------


def retention(tmp_path: Path, days: str = "31") -> tuple[dict[str, str], Path, Path]:
    data, kept = tmp_path / "pilot" / "data", tmp_path / "pilot" / "kept-logs"
    data.mkdir(parents=True)
    kept.mkdir()
    (data / "operator.log").write_text("2026-11-01T10:00:00Z init\n")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "journalctl").write_text(
        '#!/usr/bin/env bash\nprintf "journalctl %s\\n" "$*" >> "$STUB_LOG"\n'
        '[[ "$*" == *short-iso* ]] && echo "2026-10-27T03:00:00+0000 node sshd[1]: something"\nexit 0\n'
    )
    (bin_ / "journalctl").chmod(0o755)
    (bin_ / "wtmpdb").write_text('#!/usr/bin/env bash\nprintf "wtmpdb %s\\n" "$*" >> "$STUB_LOG"\n')
    (bin_ / "wtmpdb").chmod(0o755)
    # The host's /var/log, /var/lib and the rest, as the script reaches them: the test's own (never the real ones).
    root = tmp_path / "root"
    (root / "var" / "log").mkdir(parents=True)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}", "CUNHO_DATA": str(data), "CUNHO_LOG_DAYS": days,
           "STUB_LOG": str(tmp_path / "stub.log"), "CUNHO_TEST_ROOT": str(root)}  # fmt: skip
    return env, data, kept


def test_the_daily_retention_leaves_no_line_older_than_the_setting_and_writes_one_line(tmp_path: Path) -> None:
    env, data, kept = retention(tmp_path)
    old, new = kept / "20261001T000000Z-pilot-verifier.log", kept / "20261120T000000Z-pilot-verifier.log"
    old.write_text("old")
    new.write_text("new")
    os.utime(old, (time.time() - 40 * 86400, time.time() - 40 * 86400))
    os.utime(new, (time.time() - 5 * 86400, time.time() - 5 * 86400))
    ran = subprocess.run([str(PILOT / "log-retention.sh")], env=env, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    asked = (tmp_path / "stub.log").read_text()
    assert "journalctl --rotate" in asked and "journalctl --vacuum-time=29d" in asked, "31 - 2: daily files, daily run"
    assert not old.exists() and new.exists()
    line = (data / "operator.log").read_text().splitlines()[-1]
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z log-retention: technical logs older than 31 days removed "
        r"\(1 kept-logs files\); the oldest line kept is from 2026-10-27T03:00:00\+0000; rollback copies past 31 days: "
        r"0 removed; closed years' logs: CUNHO_CLOSED_LOG_DAYS not set, none removed; fetched folders past 7 days: 0 "
        r"removed",
        line,
    ), line
    # The one setting: another number of days is used everywhere.
    env10, _, _ = retention(tmp_path / "ten", "10")
    subprocess.run([str(PILOT / "log-retention.sh")], env=env10, check=True, capture_output=True)
    assert "--vacuum-time=8d" in (tmp_path / "ten" / "stub.log").read_text()
    assert subprocess.run([str(PILOT / "log-retention.sh")], env=env | {"CUNHO_LOG_DAYS": "x"}).returncode == 1
    # The operator log is the container's: a link planted there is not written through.
    target = tmp_path / "target"
    target.write_text("root's\n")
    (data / "operator.log").unlink()
    (data / "operator.log").symlink_to(target)
    refused = subprocess.run([str(PILOT / "log-retention.sh")], env=env, capture_output=True, text=True)
    assert refused.returncode == 1 and target.read_text() == "root's\n"


def watch(tmp_path: Path) -> tuple[list[str], Path, Path, Path]:
    received, state, lib = tmp_path / "received", tmp_path / "state", tmp_path / "lib"
    for folder in (received, lib):
        folder.mkdir(parents=True, exist_ok=True)
    (lib / "hostfiles.py").write_bytes((PILOT / "hostfiles.py").read_bytes())
    record = tmp_path / "alerts"
    (lib / "alert-line.py").write_text(f"import sys\nopen({str(record)!r}, 'a').write(sys.argv[2] + '\\n')\n")
    command = [str(PILOT / "retention-watch.sh"), str(received), str(state)]
    return command, received, state, record


def stamp(seconds_ago: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds_ago))


def test_the_second_host_alerts_when_no_retention_run_has_arrived_for_48_hours(tmp_path: Path) -> None:
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))  # this host's own retention: it runs
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json")}
    # (Since the re-attack's L1 the node's run is seen by its `retained` request, the age of retention.seen, never
    #  by a line of the log copy.)
    log, seen = received / "operator.log", received / "retention.seen"
    (state / "first-run").write_text(str(int(time.time()) - 49 * 3600))
    seen.touch()
    os.utime(seen, (time.time() - 3600, time.time() - 3600))
    subprocess.run(command, env=env, check=True)
    assert not record.exists(), "a run an hour ago"
    os.utime(seen, (time.time() - 49 * 3600, time.time() - 49 * 3600))
    subprocess.run(command, env=env, check=True)
    lines = record.read_text().splitlines()
    assert len(lines) == 1 and re.fullmatch(r"second-host: log_retention_missing at \S+Z", lines[0])
    subprocess.run(command, env=env, check=True)
    assert len(record.read_text().splitlines()) == 1, "once a day while it lasts, not every hour"
    (state / "alerted.log_retention_missing").write_text(str(int(time.time()) - 25 * 3600))
    subprocess.run(command, env=env, check=True)
    assert len(record.read_text().splitlines()) == 2
    # A line of the log copy counts for nothing, a real-looking one included: with no `retained`, the watch counts
    # from its own first run.
    log.write_text(f"{stamp(60)} log-retention: technical logs older than 31 days removed\n")
    seen.unlink()
    (state / "alerted.log_retention_missing").unlink()
    (state / "first-run").write_text(str(int(time.time()) - 49 * 3600))
    subprocess.run(command, env=env, check=True)
    assert len(record.read_text().splitlines()) == 3
    # Before the first line ever came: 48 hours from the watch's first run.
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    command, received, state, record = watch(fresh)
    env["CUNHO_LIB"] = str(fresh / "lib")
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))
    subprocess.run(command, env=env, check=True)
    assert not record.exists()
    (state / "first-run").write_text(str(int(time.time()) - 49 * 3600))
    subprocess.run(command, env=env, check=True)
    assert record.exists()


def test_the_journal_settings_are_in_the_files_text() -> None:
    compose = (PILOT / "compose.yaml").read_text()
    logging = re.search(r"^x-logging: &logging\n((?:  .*\n)+)", compose, re.M)
    assert logging and "driver: journald" in logging.group(1) and "json-file" not in logging.group(1)
    journald = (PILOT / "journald.conf").read_text()
    for setting in ("Storage=persistent", "SystemMaxUse=2G", "MaxFileSec=1day", "MaxRetentionSec=31day"):
        assert f"\n{setting}\n" in journald, setting
    assert "CUNHO_LOG_DAYS=31" in (PILOT / "timers.env.example").read_text()
    common = (PILOT / "common.sh").read_text()
    assert "s/^MaxRetentionSec=31day$/MaxRetentionSec=${days}day/" in common
    assert "systemctl enable --now cunho-log-retention.timer" in common
    assert "OnCalendar=*-*-* 02:40:00 UTC" in (PILOT / "cunho-log-retention.timer").read_text()
    assert json.loads((PILOT / "daemon.json").read_text())["log-driver"] == "journald"
    deploy = (PILOT / "deploy.sh").read_text()
    assert "compose logs --no-color --timestamps" not in deploy, "keep_log copies nothing any more"
    for both in ("install.sh", "restore.sh"):
        text = (PILOT / both).read_text()
        assert 'install_login_alert "$here" node' in text and 'install_journal "$here"' in text, both


# --- 6. the deploy mark, prepared outside the container's reach ----------------------------------------------------


def test_the_deploy_mark_is_also_written_where_the_container_can_only_read(tmp_path: Path) -> None:
    node = tmp_path / "node"
    (node / "data").mkdir(parents=True)
    env = stand_ins(tmp_path, node)
    for _ in range(2):
        subprocess.run(
            ["bash", "-c", f'set -euo pipefail; . "{PILOT / "common.sh"}"; mark_deploy'], env=env, check=True
        )  # noqa: E501
    mark = (node / "marks" / "deploy").read_text()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", mark) and abs(int(mark.split()[1]) - time.time()) < 60
    assert oct((node / "marks").stat().st_mode & 0o777) == "0o755" and (node / "marks" / "deploy").stat().st_uid == ME
    assert "- ./marks:/run/marks:ro" in (PILOT / "compose.yaml").read_text()


# --- 5. the operator's side, in the guide --------------------------------------------------------------------------


def test_the_guide_has_the_one_person_operator_s_side_text() -> None:
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    for command in ("cv alerts confirm", "cv present", "cv absence on <YYYY-MM-DD>", "cv absence off", "cv resume"):
        assert command in guide, command
    for line in ("service_stopped", "service_resumed", "admin_login", "log_retention_missing", "Paragem automática"):
        assert line in guide, line
    lowered = guide.lower()
    for gone in ("second person", "sealed credential", "stop-only", "take k0 off"):
        assert gone not in lowered, gone
    assert "once a month, announced a day ahead and outside every party's opening hours: `deploy restart`" not in guide
    assert "pip-audit" in guide and "unattended-upgrades" in guide
    assert sys.executable  # (the tests above run the hosts' scripts with this interpreter's stand-ins)
