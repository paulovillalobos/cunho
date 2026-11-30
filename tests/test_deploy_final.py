"""The final attack on the hosts, backups and releases: each
finding held here where a test can prove it without root."""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import subprocess
import tarfile
import time
from pathlib import Path

from tests.test_deploy_ops import alert_line, watch
from tests.test_deploy_pilot import (
    CHANNELS,
    PILOT,
    ROOT,
    host,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    run,
    vouch,
)

GUIDE = ROOT / "docs" / "VERIFIER-OPERATIONS.md"


def aged(path: Path, days: float) -> None:
    when = time.time() - days * 86400
    os.utime(path, (when, when))


def test_a_junk_archive_neither_stands_for_a_backup_nor_lets_the_real_ones_go(tmp_path: Path) -> None:
    """M2, the reviewer's run: three real archives with seals, 40, 35 and 31 days old, and one junk archive with no
    seal, one day old. backups-expire deleted the six real files and left the junk alone. Now only an archive with a
    well-formed seal that the node's own log says it sent is a backup: the junk is named (backup_unknown), the real
    ones are the newest there is, more than two days old, so nothing is deleted and the run fails."""
    received = tmp_path / "recv"
    backups = received / "backups"
    backups.mkdir(parents=True)
    real = [f"backup-2026-10-{day}T032000Z.tar.gz" for day in ("16", "21", "25")]
    for name, days in zip(real, (40, 35, 31), strict=True):
        (backups / name).write_text(f"archive {name}")
        aged(backups / name, days)
    vouch(received)
    junk = backups / "backup-2026-11-25T000000Z.tar.gz"
    junk.write_text("junk")
    aged(junk, 1)
    # (No pin, as on a new second host: nothing is deleted whatever else holds. The pin's own tests, which decide
    #  what goes since the re-attack, are in test_deploy_reattack.py.)
    ran = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], {"PATH": os.environ["PATH"]})
    assert "backup_pin_missing" in ran.stderr and f"backup_unknown: {junk.name}" in ran.stderr
    assert all((backups / name).exists() and (backups / f"{name}.seal").exists() for name in real)
    # A junk archive with a well-formed seal of its own, but no line of the node's log: the same.
    (backups / f"{junk.name}.seal").write_text(f"cunho-backup-seal 1 2026-11-25T000000Z {'a' * 64} {'b' * 64}\n")
    aged(backups / f"{junk.name}.seal", 1)
    again = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], {"PATH": os.environ["PATH"]})
    assert f"backup_unknown: {junk.name}" in again.stderr and len(list(backups.iterdir())) == 8
    # A seal whose digest is not the one the node's log names: not vouched for either.
    vouch(received, junk.name)
    (backups / f"{junk.name}.seal").write_text(f"cunho-backup-seal 1 2026-11-25T000000Z {'c' * 64} {'b' * 64}\n")
    aged(backups / f"{junk.name}.seal", 1)
    third = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], {"PATH": os.environ["PATH"]})
    assert f"backup_unknown: {junk.name}" in third.stderr
    # The daily run says it, for information only since the third attack's P1 (the timer key writes seals and log
    # lines too): it passes, and deletes nothing for it.
    settings = tmp_path / "retention.env"
    settings.write_text("BACKUP_DAYS=30\n")
    settings.chmod(0o644)
    env = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(settings), "RETENTION_STATE": str(tmp_path / "s"),
           "FETCH_MADE": str(tmp_path / "made")}  # fmt: skip
    daily = run([str(PILOT / "second-retention.sh"), str(received)], env)
    assert "backup_unknown" in daily.stdout and all((backups / name).exists() for name in real)


def test_the_node_writes_in_its_log_each_archive_it_sent(tmp_path: Path) -> None:
    """M2: the node's own word, carried by the log copy, is what the second host counts a backup by."""
    second, _, old, _ = made_backup(tmp_path)
    sent = re.findall(r"backup: sent (backup-\S+\.tar\.gz) sha256 ([0-9a-f]{64})$",
                      (old / "data" / "operator.log").read_text(), re.M)  # fmt: skip
    assert sent, "a line for the archive sent"
    for name, digest in sent:
        assert (second / "backups" / name).exists()
        assert f" {digest} " in (second / "backups" / f"{name}.seal").read_text()


def test_a_line_dated_in_the_future_does_not_silence_the_retention_watch(tmp_path: Path) -> None:
    """L1: one line `2099-01-01T00:00:00Z log-retention: x` in the append-only copy made the watch take 2099 as the
    last run, for ever. Since the re-attack no line of the copy counts at all (test_deploy_reattack.py): only the
    node's own `retained`, by the age of retention.seen, and a time ahead of this host's clock does not count."""
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))
    (state / "first-run").write_text(str(int(time.time() - 49 * 3600)))
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "CUNHO_TEST_ROOT": str(tmp_path / "root")}  # fmt: skip
    (received / "operator.log").write_text("2099-01-01T00:00:00Z log-retention: x\n")
    (received / "retention.seen").touch()
    os.utime(received / "retention.seen", (4070908800, 4070908800))  # 2099
    subprocess.run(command, env=env, check=True)
    assert "second-host: log_retention_missing at " in record.read_text(), "the planted line counts for nothing"


def test_a_dead_channel_never_holds_up_the_healthy_one_in_the_spool(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]  # noqa: E501
    """L6: the retry went through the spool in time order, five seconds a try, and the run was killed at thirty: with
    six lines for a channel that times out ahead of them, the healthy channel's lines were never reached. Now a
    channel that fails is not tried again in the run, and each channel has its turn."""
    sender = alert_line()
    channels = tmp_path / "channels.json"
    channels.write_text(json.dumps(CHANNELS))
    spool = tmp_path / "spool"
    spool.mkdir(mode=0o700)
    for number in range(10):  # ten lines the dead channel (1) missed, older than the healthy one's
        (spool / f"{time.time() - 100 + number:017.6f}-1-1").write_text(
            f"node: unit_failed x at 2026-11-25T10:00:0{number}Z"
        )
    for number in range(3):  # three lines the healthy channel (0) missed, after them
        (spool / f"{time.time() - 50 + number:017.6f}-0-1").write_text(
            f"node: admin_login at 2026-11-25T10:01:0{number}Z"
        )
    tried: list[str] = []
    answer = type("Answer", (), {"status": 204, "__enter__": lambda self: self, "__exit__": lambda *a: None})

    def open_(request: object, timeout: float) -> object:
        tried.append(request.full_url)  # type: ignore[attr-defined]
        if "two.example" in request.full_url:  # type: ignore[attr-defined]
            raise OSError("times out")
        return answer()

    monkeypatch.setattr(sender.OPENER, "open", open_)
    assert sender.main(["--retry", str(spool), str(channels)]) == 1
    assert sorted(path.name.split("-")[1] for path in spool.iterdir()) == ["1"] * 10, "the healthy channel's three went"
    assert sum("two.example" in url for url in tried) == 1, "the dead channel tried once in the run"


def test_an_archive_tar_and_python_read_differently_is_refused_before_anything_is_unpacked(tmp_path: Path) -> None:
    """L4: Python's tarfile stops at a damaged header and passed the archive; tar skips it and reads on, and
    backup-check then unpacked, as root, a link and a device placed after it. Now restore and backup-check share one
    check, which refuses an archive tar does not read without a word, or one the two readers see differently."""
    good = io.BytesIO()
    with tarfile.open(fileobj=good, mode="w") as archive:
        for name in ("backup/counters.json", "backup/data/applied.json", "backup/data/keys/master"):
            info = tarfile.TarInfo(name)
            info.size = 2
            archive.addfile(info, io.BytesIO(b"{}"))
    body = good.getvalue().rstrip(b"\0")
    body += b"\0" * (-len(body) % 512)
    tail = io.BytesIO()
    with tarfile.open(fileobj=tail, mode="w") as archive:
        link = tarfile.TarInfo("backup/data/evil")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc"
        archive.addfile(link)
    evil = tmp_path / "evil.tar.gz"
    evil.write_bytes(gzip.compress(body + b"\x7f" * 512 + tail.getvalue()))
    names = [member.name for member in tarfile.open(evil, "r:gz")]
    assert "backup/data/evil" not in names, "Python stops at the damaged header (what the attack relied on)"
    script = f'PILOT_DIR="{tmp_path}"; . "{PILOT / "common.sh"}"; archive_members_checked "$1"; echo passed'
    ran = subprocess.run(["bash", "-c", script, "_", str(evil)], capture_output=True, text=True)
    assert ran.returncode == 1 and "passed" not in ran.stdout, ran.stdout
    assert (
        "does not read whole" in ran.stderr or "read different members" in ran.stderr or "neither a file" in ran.stderr
    )
    clean = tmp_path / "clean.tar.gz"
    clean.write_bytes(gzip.compress(good.getvalue()))
    assert subprocess.run(["bash", "-c", script, "_", str(clean)], capture_output=True, text=True).stdout == "passed\n"
    assert 'archive_members_checked "$archive"' in (PILOT / "deploy.sh").read_text()


# --- The second trial ---------------------------------------------------


def test_a_rehearsal_s_install_enables_every_unit_host_check_then_asks_of_it(tmp_path: Path) -> None:
    """Trial 2, finding 0 (blocked go-live): common.sh enabled cunho-boot-mark for `node` alone, while host-check.sh
    checks a rehearsal as a node: `restore.sh --rehearsal` could never pass its step 1 on a fresh machine."""
    from tests.test_deploy_review2 import node_for_deploy
    from tests.test_deploy_review4 import released

    env, _ = node_for_deploy(tmp_path)
    root = Path(env["PILOT_HOST_ROOT"])
    (root / "etc" / "cunho").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "cunho" / "login-alerts.json").write_text(json.dumps(CHANNELS))
    here = released(env)
    for role in ("node", "rehearsal"):
        log = tmp_path / "stub.log"
        log.write_text("")
        folders = (
            'mkdir -p "$PILOT_HOST_ROOT"/usr/local/{bin,sbin,lib/cunho} "$PILOT_HOST_ROOT"/etc/{systemd/system,pam.d}'
        )
        run(
            ["bash", "-c", f'set -euo pipefail; . "{here}/common.sh"; {folders}; install_login_alert "{here}" {role}'],
            env,
        )
        enabled = set(" ".join(re.findall(r"^systemctl enable (?:--now )?(.+)$", log.read_text(), re.M)).split())
        assert {"cunho-boot-mark.service", "cunho-alert-retry.timer"} <= enabled, (role, enabled)
        # host-check.sh of that role, on a host where exactly those units (and the system's upgrade timer) are
        # enabled: nothing it asks enabled is missing.
        units = " ".join(sorted(enabled | {"apt-daily-upgrade.timer"}))
        systemctl = (
            f'if [[ "$1" == is-enabled ]]; then [[ " {units} " == *" $2 "* ]] && echo enabled || echo masked; '
            "exit 0; fi; [[ $1 == is-active ]] && exit 3; exit 0"
        )
        (tmp_path / f"check-{role}").mkdir()
        checked = host(tmp_path / f"check-{role}", role, systemctl=systemctl)
        assert "is not enabled" not in checked.stdout, (role, checked.stdout)


def test_a_bare_host_name_in_cunho_second_is_refused_and_host_check_tries_the_receiver(tmp_path: Path) -> None:
    """Trial 2, finding 5 (real damage): the guide said to set CUNHO_SECOND to `cunho-recv@<second host>`, which runs
    nothing; every backup and log copy then failed. The scripts refuse it by name, and host-check.sh on the node runs
    the setting with `hello`, which the receiver must answer."""
    env = {"PATH": os.environ["PATH"], "CUNHO_SECOND": "cunho-recv@second.test", "CUNHO_DATA": str(tmp_path)}
    env |= {"CUNHO_PARTIES": str(tmp_path), "CUNHO_NEVER": str(tmp_path / "k0"), "CUNHO_SEAL": "x", "CUNHO_CHECK": "x"}
    for script in ("backup.sh", "log-copy.sh"):
        refused = run([str(PILOT / script)], env, 1)
        assert "CUNHO_SECOND does not start with a command" in refused.stderr, (script, refused.stderr)
    common = (PILOT / "common.sh").read_text()
    assert 'command -v -- "${second%% *}"' in common and "does not start with a command" in common
    # host-check.sh: not set yet (or still second.example) is said and passes; a bare name fails; a receiver that
    # answers holds; one that answers something else fails.
    files = __import__("tests.test_deploy_pilot", fromlist=["host_files"]).host_files(tmp_path)
    timers = Path(files["HOST_CHECK_ETC"]) / "cunho" / "timers.env"
    assert "CUNHO_SECOND not set yet" in host(tmp_path, files=files).stdout
    receiver = tmp_path / "receiver"
    # The third trial: before install.sh step 8 pins the second host's key, the receiver is not tried (it could not
    # answer yet); once the key is pinned, it is.
    receiver.write_text("#!/usr/bin/env bash\necho Permission denied\n")
    receiver.chmod(0o755)
    timers.write_text(f"CUNHO_SECOND={receiver} -o StrictHostKeyChecking=yes\n")
    unpinned = host(tmp_path, files=files).stdout
    assert "the second host's key not pinned yet (install.sh step 8 asks for it): the receiver is not tried" in unpinned
    (Path(files["HOST_CHECK_ETC"]) / "cunho" / "second_known_hosts").write_text("second.test ssh-ed25519 AAAA\n")
    for value, said in (
        ("cunho-recv@second.test", "second: CUNHO_SECOND in"),
        (f"{receiver} -o StrictHostKeyChecking=yes", "did not reach the receiver"),
    ):
        receiver.write_text("#!/usr/bin/env bash\necho Permission denied\n")
        receiver.chmod(0o755)
        timers.write_text(f"CUNHO_SECOND={value}\n")
        checked = host(tmp_path, files=files)
        assert said in checked.stdout and checked.returncode == 1, checked.stdout
    receiver.write_text(
        '#!/usr/bin/env bash\n[[ "$*" == *hello ]] && echo "this key appends to the log copy or stores a backup"\n'
    )
    good = host(tmp_path, files=files)
    assert "the second host's receiver answers" in good.stdout and good.returncode == 0, good.stdout
    assert "a rehearsal reaches no second host" in host(tmp_path, "rehearsal", files=files).stdout


def stub_tools(tmp_path: Path, log: Path, *names: str) -> str:
    """A PATH whose `names` only write their call to `log` (and lsattr says no attribute): no real chattr runs."""
    bin_ = tmp_path / "stubs"
    bin_.mkdir(exist_ok=True)
    for name in names:
        body = 'echo "---------------------- $2"' if name == "lsattr" else ""
        (bin_ / name).write_text(f'#!/usr/bin/env bash\nprintf "{name} %s\\n" "$*" >> "{log}"\n{body}\n')
        (bin_ / name).chmod(0o755)
    return f"{bin_}{os.pathsep}{os.environ['PATH']}"


def test_the_immutable_job_puts_the_log_s_attribute_back_only_under_the_receiver_s_lock(tmp_path: Path) -> None:
    """Trial 2, finding 2: cunho-immutable.sh put `a` back on operator.log between year-close's `chattr -a` and its
    move, without the receiver's lock, and the closing failed. Now it takes receive-log.lock (opened with no link
    followed) before it looks at the log."""
    received = tmp_path / "received"
    (received / "backups").mkdir(parents=True)
    (received / "operator.log").write_text("x\n")
    (received / "backups" / "backup-2026-01-01T000000Z.tar.gz").write_bytes(b"a")
    log = tmp_path / "calls.log"
    env = {"PATH": stub_tools(tmp_path, log, "flock", "lsattr", "chattr")}
    run([str(PILOT / "cunho-immutable.sh"), str(received)], env)
    calls = log.read_text().splitlines()
    assert calls[0] == "flock -w 300 9", calls
    assert calls.index(f"chattr -f +a {received}/operator.log") > 0
    lock = received / "receive-log.lock"
    assert lock.is_file() and lock.stat().st_mode & 0o777 == 0o600
    # A link in the lock's place is refused, never followed: nothing is touched.
    lock.unlink()
    target = tmp_path / "elsewhere"
    lock.symlink_to(target)
    log.write_text("")
    refused = run([str(PILOT / "cunho-immutable.sh"), str(received)], env, 1)
    assert "could not be opened without following a link" in refused.stderr
    assert not target.exists() and log.read_text() == ""
    # A lock that is not free in five minutes: the log is not looked at, the archives are, and the run fails.
    lock.unlink()
    (tmp_path / "stubs" / "flock").write_text(f'#!/usr/bin/env bash\nprintf "flock %s\\n" "$*" >> "{log}"\nexit 1\n')
    busy = run([str(PILOT / "cunho-immutable.sh"), str(received)], env, 1)
    assert "was not free in 5 minutes" in busy.stderr
    assert "+a" not in log.read_text() and "chattr -f +i" in log.read_text()


def test_year_close_opens_the_receiver_s_lock_with_no_link_followed(tmp_path: Path) -> None:
    """L2: year-close.sh ran `exec 9>>receive-log.lock` as root in the receiving account's folder, which follows a
    link planted between its check and the open."""
    received = tmp_path / "received"
    received.mkdir()
    (received / "operator.log").write_text("x\n")
    target = tmp_path / "elsewhere"
    (received / "receive-log.lock").symlink_to(target)
    log = tmp_path / "calls.log"
    env = {"PATH": stub_tools(tmp_path, log, "flock", "lsattr", "chattr")}
    refused = run([str(PILOT / "year-close.sh"), "2004", str(received)], env, 1)
    assert "not a regular file" in refused.stderr or "without following a link" in refused.stderr
    assert not target.exists() and (received / "operator.log").exists()
    text = (PILOT / "year-close.sh").read_text()
    assert "O_NOFOLLOW" in text and "exec 9>>" not in text
    (received / "receive-log.lock").unlink()
    closed = run([str(PILOT / "year-close.sh"), "2004", str(received)], env)
    assert "closed:" in closed.stdout and (received / "operator-2004.log").exists()
    assert log.read_text().splitlines()[0].startswith("flock -w 300 9")


def test_a_year_close_stops_itself_right_after_the_move_when_the_row_asks(tmp_path: Path) -> None:
    """Trial 2, finding 9: a Ctrl-C "as soon as it prints moved aside" lands after the node's side has ended. The
    row now sets CUNHO_YEAR_CLOSE_STOP=moved, which stops it right after the move; the copy is then held, and the
    same command (without it) goes on."""
    from tests.test_deploy_review4 import LAST_YEAR, node_env, released

    env, node = node_env(tmp_path)
    state = Path(env["PILOT_HOST_ROOT"]) / "var" / "lib" / "cunho-timers"
    state.mkdir(parents=True, exist_ok=True)
    log = node / "data" / "operator.log"
    (state / "log.offset").write_text(f"{len(log.read_bytes())} x\n")
    close = [str(released(env) / "deploy.sh"), "year-close", LAST_YEAR]
    stopped = run(close, env | {"CUNHO_YEAR_CLOSE_STOP": "moved"}, 1)
    assert "moved aside:" in stopped.stdout and "stopped after the move" in stopped.stdout
    assert (node / "data" / f"operator-{LAST_YEAR}.log").exists() and (state / "log-copy.hold").exists()
    assert "there already" not in run(close, env, 3).stderr


def test_the_timers_go_only_to_a_second_host_whose_key_is_pinned_and_by_a_whole_command(tmp_path: Path) -> None:
    """M1: install.sh refuses a CUNHO_SECOND without `-o StrictHostKeyChecking=yes` (a key taken on first use would
    receive every backup), and (trial 2, finding 5) one that is a bare `cunho-recv@<host>`."""
    from tests.test_deploy_review2 import node_for_deploy
    from tests.test_deploy_review4 import released

    env, _ = node_for_deploy(tmp_path)
    here = released(env)
    timers = Path(env["PILOT_HOST_ROOT"]) / "etc" / "cunho" / "timers.env"
    timers.parent.mkdir(parents=True, exist_ok=True)
    example = (PILOT / "timers.env.example").read_text().replace("second.example", "second.test")
    example = example.replace("/srv/pilot", str(Path(env["PILOT_DIR"]))) if "PILOT_DIR" in env else example
    folders = (
        'mkdir -p "$PILOT_HOST_ROOT"/usr/local/{bin,sbin,lib/cunho} "$PILOT_HOST_ROOT"/etc/{systemd/system,logrotate.d}'
    )
    install = ["bash", "-c", f'set -euo pipefail; . "{here}/common.sh"; {folders}; install_timers "{here}"']
    # (The line is judged by `ssh -G`: here the stand-in ssh, which prints no configuration; the real ssh -G is
    #  test_the_second_host_s_line_is_judged_by_what_ssh_will_do, in test_deploy_reattack.py.)
    stub = next(Path(folder) / "ssh" for folder in env["PATH"].split(":") if (Path(folder) / "ssh").exists())
    judged = env | {"CUNHO_SSH_LINE_CHECK": "1", "CUNHO_SSH_BIN": str(stub)}
    for line, said in (
        ("CUNHO_SECOND=cunho-recv@second.test", "does not start with a command"),
        (
            "CUNHO_SECOND=ssh -i /etc/cunho/timer_key -o BatchMode=yes cunho-recv@second.test",
            "does not pin the second host's key",
        ),
    ):
        timers.write_text(re.sub(r"(?m)^CUNHO_SECOND=.*$", line, example))
        refused = run(install, judged, 1)
        assert said in refused.stderr, (line, refused.stderr)


def test_a_fetched_archive_keeps_the_time_it_arrived_on_the_second_host(tmp_path: Path) -> None:
    """M3: `fetch.sh get` gave every file the moment of the fetch, so restore's `--not-after` (which now also
    refuses an archive that arrived after the bound) had no arrival to judge by."""
    import shutil

    from tests.test_deploy_review4 import get, packed

    second, _, _, _ = made_backup(tmp_path)
    real = next((second / "backups").glob("backup-*.tar.gz"))
    arrived = int(time.time()) - 5 * 86400
    for path in (real, Path(f"{real}.seal")):
        os.utime(path, (arrived, arrived))
    tar, digest = packed(tmp_path, second)
    carried = tmp_path / "fetch.tar"
    shutil.copy(tar, carried)
    get(carried, digest, tmp_path / "fetched")
    for name in (real.name, f"{real.name}.seal"):
        assert int((tmp_path / "fetched" / name).stat().st_mtime) == arrived, name


# --- The service's H1, its deployment side ---------------------------


def test_the_node_bounds_slow_and_many_clients_before_the_verifier_and_in_front_of_it() -> None:
    """H1: one key, one till cookie, or an outsider reading till screens held every descriptor of the verifier
    with bodies never finished; uvicorn ran with no --limit-concurrency and Docker's default 1024 descriptors."""
    compose = (PILOT / "compose.yaml").read_text()
    verifier = compose.split("  pilot-verifier:\n", 1)[1].split("\n  pilot-proxy:\n", 1)[0]
    proxy = compose.split("\n  pilot-proxy:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    command = re.findall(r"^      - (.+)$", verifier.split("    command:\n", 1)[1].split("    env_file:", 1)[0], re.M)
    pairs = dict(zip(command, [*command[1:], ""], strict=True))
    assert pairs["--limit-concurrency"] == '"600"' and pairs["--timeout-keep-alive"] == '"5"'
    assert pairs["--h11-max-incomplete-event-size"] == '"16384"'
    assert "--proxy-headers" in command and pairs["--forwarded-allow-ips"] == '"172.31.250.2"'
    assert "ipv4_address: 172.31.250.2" in proxy, "the one address forwarded headers are believed from"
    assert re.search(r"ulimits:\n      core: 0\n      nofile:\n        soft: 4096\n        hard: 4096\n", verifier)
    assert re.search(r"ulimits:\n      nofile:\n        soft: 8192\n        hard: 8192\n", proxy)
    caddy = (PILOT / "Caddyfile").read_text()
    for line in ("read_header 5s", "read_body 10s", "write 30s", "idle 30s", "max_header_size 16KiB"):
        assert re.search(rf"^\t+{line}$", caddy, re.M), line
    to_verifier = caddy.split("(to_verifier) {", 1)[1].split("\n}\n", 1)[0]
    assert to_verifier.index("max_size 256KiB") < to_verifier.index("reverse_proxy 172.31.250.3:8000")
    # Fourth attack F1, F2: the whole body before the verifier is called, the whole answer taken from it at once.
    proxy_block = to_verifier.split("reverse_proxy 172.31.250.3:8000 {", 1)[1].split("\n\t\t}", 1)[0]
    # Fifth attack N1: the buffer larger than max_size, never the same.
    assert re.search(r"^\t+request_buffers 320KiB$", proxy_block, re.M)
    assert re.search(r"^\t+response_buffers 1MiB$", proxy_block, re.M)
    example = (PILOT / "pilot.env.example").read_text()
    assert "#VERIFIER_BODY_SECONDS=5\n" in example and "#VERIFIER_IN_FLIGHT_MOST=256\n" in example
    guide = GUIDE.read_text()
    for said in ("`VERIFIER_IN_FLIGHT_MOST`", "`VERIFIER_BODY_SECONDS`", "`probe_says_wrong_yes`",
                 "A slow-body flood from one address", "signal <rule> second_host <time>", "switch-reset"):  # fmt: skip
        assert said in guide, said


def test_every_login_to_the_second_host_leaves_a_file_of_its_own_beside_the_single_mark(tmp_path: Path) -> None:
    """New (coordinator, after the final attack): the single admin-login mark keeps the newest login only, so two
    logins within a probe round reached the node as one. On the second host each login also leaves its own small
    root-owned file, <marks>/logins/<seconds>-<value>, the mark's one line, 644 (read-only to the probe); the node
    keeps no such folder; root's daily retention removes them after a week."""
    from tests.test_deploy_marks import HOOK, node_hook

    hook, marks, etc = node_hook(tmp_path, "second-host")
    env = {"PATH": os.environ["PATH"], "PAM_TYPE": "open_session", "PAM_USER": "paulo"}
    for _ in range(3):
        subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    logins = sorted((marks / "logins").iterdir())
    assert len(logins) == 3 and oct((marks / "logins").stat().st_mode & 0o777) == "0o755"
    for path in logins:
        value, moment = path.read_text().split()
        assert path.name == f"{moment}-{value}" and re.fullmatch(r"[0-9a-f]{32}", value)
        assert oct(path.stat().st_mode & 0o777) == "0o644"
    assert (marks / "admin-login").read_text().split()[0] in {path.read_text().split()[0] for path in logins}
    # The node: the single mark alone.
    hook, node_marks, _ = node_hook(tmp_path / "node")
    subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    assert sorted(path.name for path in node_marks.iterdir()) == ["admin-login"]
    # A week later, the daily retention removes them (and keeps a newer one).
    # (Under a test root, as the host has them: /etc/cunho/login-mark-dir naming /marks.)
    root = tmp_path / "root"
    (root / "etc" / "cunho").mkdir(parents=True)
    (root / "etc" / "cunho" / "login-mark-dir").write_text("/marks\n")
    kept = root / "marks" / "logins"
    kept.mkdir(parents=True)
    for path in logins:
        (kept / path.name).write_text(path.read_text())
    aged(kept / logins[0].name, 8)
    (root / "srv" / "cunho" / "backups").mkdir(parents=True)
    ran = run([str(PILOT / "second-retention.sh")], {"PATH": os.environ["PATH"], "CUNHO_TEST_ROOT": str(root)})
    assert "login marks older than 7 days: 1 removed" in ran.stdout, ran.stdout
    assert sorted(path.name for path in kept.iterdir()) == [path.name for path in logins[1:]]


def test_host_check_on_the_second_host_checks_what_the_guide_says_of_it(tmp_path: Path) -> None:
    """L8: host-check second-host left unchecked the receiver's key line, its file's mode, the timers, the scripts,
    the probe's folder, its Python, the Caddyfile and the journal; each now holds, and each wrong one is said."""
    from tests.test_deploy_pilot import host_files

    def checked(change: object = None) -> str:
        place = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
        place.mkdir()
        files = host_files(place, "second-host")
        if callable(change):
            change(files)
        return host(place, "second-host", files=files).stdout

    good = checked()
    for said in ("receiver:", "probe:", "caddy:", "journal:", "units:", "scripts:", "each login also leaves"):
        assert any(said in line and line.startswith("holds") for line in good.splitlines()), (said, good)
    etc = lambda files: Path(files["HOST_CHECK_ETC"])  # noqa: E731
    keys = lambda files: etc(files) / "ssh" / "authorized_keys" / "cunho-recv"  # noqa: E731
    cases = [
        (lambda f: keys(f).write_text("ssh-ed25519 AAAAC3Nza timers\n"), "receiver:"),
        (lambda f: keys(f).chmod(0o666), "receiver:"),
        (lambda f: (Path(f["HOST_CHECK_SRV"]) / "cunho-probe").chmod(0o755), "probe:"),
        (lambda f: (Path(f["HOST_CHECK_SRV"]) / "cunho-probe" / "probe.json").chmod(0o644), "probe:"),
        (lambda f: (Path(f["HOST_CHECK_OPT"]) / "cunho-probe-venv" / "bin" / "python").unlink(), "probe:"),
        (lambda f: (etc(f) / "caddy" / "Caddyfile").write_text("example.org {\n\tfile_server\n}\n"), "caddy:"),
        (lambda f: (etc(f) / "systemd" / "journald.conf.d" / "60-cunho.conf").write_text("[Journal]\n"), "journal:"),
        (lambda f: (Path(f["HOST_CHECK_BIN"]) / "cunho-receive").chmod(0o777), "scripts:"),
    ]
    for change, said in cases:
        out = checked(change)
        assert any(said in line and "DOES NOT" in line for line in out.splitlines()), (said, out)
