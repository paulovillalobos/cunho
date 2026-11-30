"""The third attack on the hosts: its seven lows, N1 again, P1, P2,
P3, S1, R1 and K1, each held here where a test can prove it without root, and the guide's rows for them."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from tests.test_deploy_ops import watch
from tests.test_deploy_pilot import (
    PILOT,
    ROOT,
    host,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    run,
)
from tests.test_deploy_reattack import aged, daily, log_line, moment, p256_pem, receive, sent

GUIDE = ROOT / "docs" / "VERIFIER-OPERATIONS.md"
DAY = 86400
PINNED_FILE = "/etc/cunho/second_known_hosts"


def example_line(host_name: str = "second.test") -> str:
    line = next(
        line for line in (PILOT / "timers.env.example").read_text().splitlines() if line.startswith("CUNHO_SECOND=")
    )
    return line.removeprefix("CUNHO_SECOND=").replace("second.example", host_name)


def ssh_line(tmp_path: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """ssh-line.py with this machine's own /usr/bin/ssh (ssh -G prints a configuration, connects to nothing), and a
    HOME of the test's own."""
    given = env or {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    return subprocess.run(["python3", "-I", str(PILOT / "ssh-line.py"), *args], env=given,
                          capture_output=True, text=True, timeout=60, cwd=tmp_path)  # fmt: skip


def check_word(name: str, digest: str) -> str:
    return "checked-" + hashlib.sha256(f"cunho backup-check {name} {digest}".encode()).hexdigest()[:16]


def pin_right(tmp_path: Path, received: Path, name: str, code: int = 0) -> subprocess.CompletedProcess[str]:
    digest = hashlib.sha256((received / "backups" / name).read_bytes()).hexdigest()
    env = {"PATH": os.environ["PATH"], "BACKUP_PIN": str(tmp_path / "backup-pin")}
    return run([str(PILOT / "backup-pin.sh"), name, digest, check_word(name, digest), str(received)], env, code)


# --- N1 again: the line judged as the shell will cut it, and run by the very words judged ------------------------


def test_a_line_the_shell_cuts_otherwise_or_that_reads_a_file_is_refused(tmp_path: Path) -> None:
    """N1 (the third attack): a form feed cut the line in Python and not in bash; -F bundled after another flag
    passed; a -F file with `Match exec` said one thing to the check and another to the run; a control socket, -S, a
    global known_hosts file, -W passed. Now only `ssh -F none`, options each a word of its own from an allow-list,
    and the destination, in a small set of characters; ssh -G only confirms."""
    held = ssh_line(tmp_path, PINNED_FILE, example_line())
    assert held.returncode == 0 and f"pinned: cunho-recv@second.test under {PINNED_FILE}" in held.stdout, held.stderr
    config = tmp_path / "cfg-env"
    config.write_text(
        'Match exec "test -n \\"$CUNHO_SECOND\\""\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n'
    )
    good = example_line()
    rest = good.removeprefix("ssh -F none ")
    for line, said in (
        (good.replace("-F none -i", "-E\f -o StrictHostKeyChecking=no -i"), "'\\x0c'"),
        (good.replace(" -i ", "\t-i "), "'\\t'"),
        (good.replace("second.test", "second.test "), "'\\xa0'"),
        (good.replace("-o BatchMode=yes", "-o 'BatchMode=yes'"), '"\'"'),
        (f"ssh -4F {config} {rest}", "not `ssh -F none`"),
        (f"ssh -F {config} {rest}", "not `ssh -F none`"),
        (f"ssh {rest}", "not `ssh -F none`"),
        (good.replace("-F none", "-F none -F /tmp/c"), "-F"),
        (good.replace(" cunho-recv@", " -o ControlPath=/tmp/anyones.sock cunho-recv@"), "ControlPath"),
        (good.replace(" cunho-recv@", " -S /tmp/anyones.sock cunho-recv@"), "'-S'"),
        (good.replace("GlobalKnownHostsFile=/dev/null", "GlobalKnownHostsFile=/tmp/anyone"), "globalknownhostsfile"),
        (good.replace(" -o GlobalKnownHostsFile=/dev/null", ""), "globalknownhostsfile"),
        (good.replace(" cunho-recv@", " -W other:22 cunho-recv@"), "'-W'"),
        (good.replace(" cunho-recv@", " -N cunho-recv@"), "'-N'"),
        (good.replace(" cunho-recv@", " -J jump@evil.test cunho-recv@"), "'-J'"),
        (good.replace("-o BatchMode=yes", "-oBatchMode=yes"), "'-oBatchMode=yes'"),
        (good.replace("-o BatchMode=yes", "-o BatchMode=yes -o BatchMode=no"), "twice"),
        (good.replace(" cunho-recv@", " -o RemoteCommand=x cunho-recv@"), "RemoteCommand"),
        (good.replace(" cunho-recv@", " -o Include=/tmp/x cunho-recv@"), "Include"),
        (good.replace("StrictHostKeyChecking=yes", "StrictHostKeyChecking=no"), "stricthostkeychecking"),
        (good.replace(" cunho-recv@second.test", " cunho-recv@second.test extra"), "stands before"),
        ("env " + good, "first word"),
    ):
        refused = ssh_line(tmp_path, PINNED_FILE, line)
        assert refused.returncode == 1 and "does not pin" in refused.stderr and said in refused.stderr, (
            line,
            refused.stderr,
        )
    assert not (tmp_path / "-o").exists(), "no ssh -G of a line that was not judged first (a file named -o)"


def test_the_words_judged_are_the_words_run(tmp_path: Path) -> None:
    """`ssh-line.py --run` judges the line with the very request, then runs exactly those words: no shell cuts the
    line between the check and the run. A line refused runs nothing."""
    stand_in = tmp_path / "bin" / "ssh"
    stand_in.parent.mkdir()
    ran = tmp_path / "ran"
    stand_in.write_text(
        "#!/bin/bash\n"
        'if [[ "$1" == -G ]]; then exec /usr/bin/ssh "$@"; fi\n'
        f'printf "%s\\n" "$@" > "{ran}"; cat > "{ran}.stdin"\n'
    )
    stand_in.chmod(0o755)
    env = {"PATH": f"{stand_in.parent}:/usr/bin:/bin", "HOME": str(tmp_path), "CUNHO_SSH_BIN": str(stand_in)}
    proc = subprocess.run(["python3", "-I", str(PILOT / "ssh-line.py"), "--run", PINNED_FILE, example_line(),
                           "backup 2026-11-30T000000Z " + "a" * 64], env=env, input="the archive", capture_output=True,
                          text=True, timeout=60)  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    words = ran.read_text().splitlines()
    assert words == [*example_line().split(" ")[1:], "backup 2026-11-30T000000Z " + "a" * 64]
    assert (tmp_path / "ran.stdin").read_text() == "the archive"
    ran.unlink()
    refused = subprocess.run(["python3", "-I", str(PILOT / "ssh-line.py"), "--run", PINNED_FILE,
                              example_line().replace("-F none", "-F /tmp/c"), "seen"], env=env, capture_output=True,
                             text=True, timeout=60)  # fmt: skip
    assert refused.returncode == 1 and "nothing was sent" in refused.stderr and not ran.exists()


def test_every_use_of_the_line_goes_through_the_one_helper(tmp_path: Path) -> None:
    """Every script that uses CUNHO_SECOND judges it and runs it through common.sh's second_judged and second_run:
    no line of deploy/pilot runs `${CUNHO_SECOND}` or `$second` itself (log-retention.sh did, and judged nothing)."""
    run_itself = re.compile(r"(^|[;&|({]\s*|\$\(\s*|\b(then|do|else)\s+)\$\{?(CUNHO_SECOND|second)\b")
    users = []
    for script in sorted(PILOT.glob("*.sh")):
        code = [line for line in script.read_text().splitlines() if not line.lstrip().startswith("#")]
        for line in code:
            assert not run_itself.search(line), (script.name, line)
        named = re.compile(r"\$\{?(CUNHO_SECOND|second)\b")
        if any(named.search(line) for line in code) and script.name != "common.sh":
            users.append(script.name)
            text = "\n".join(code)
            assert "second_run " in text, script.name
            assert "common.sh" in text, script.name
    assert sorted(users) == ["backup.sh", "host-check.sh", "log-copy.sh", "log-retention.sh"], users
    common = (PILOT / "common.sh").read_text()
    assert 'python3 -I "$PILOT_HERE/ssh-line.py" --run "$SECOND_KNOWN_HOSTS"' in common
    for name in ("common.sh", "ssh-line.py", "printable.py"):
        assert f'"$here/{name}" $HOST_ROOT/usr/local/lib/cunho/{name}' in common, name
        assert f"$HOST_ROOT/usr/local/lib/cunho/{name}" in common.split("HOST_FILES=(")[1].split(")")[0], name


def test_a_release_brings_the_earlier_example_line_to_this_one(tmp_path: Path) -> None:
    """The earlier example's line, its host changed, is rewritten to this release's, the host kept; any other line
    is left as it is (and judged)."""
    root = tmp_path / "host"
    (root / "etc" / "cunho").mkdir(parents=True)
    timers = root / "etc" / "cunho" / "timers.env"
    before = (
        "ssh -i /etc/cunho/timer_key -o BatchMode=yes -o StrictHostKeyChecking=yes -o "
        "UserKnownHostsFile=/etc/cunho/second_known_hosts -o UpdateHostKeys=no -o ConnectTimeout=10 -o "
        "ServerAliveInterval=10 -o ServerAliveCountMax=3 cunho-recv@backup.example.org"
    )
    timers.write_text(f"CUNHO_UID=10001\nCUNHO_SECOND={before}\nCUNHO_LOG_DAYS=31\n")
    mend = ["bash", "-c", f'. "{PILOT / "common.sh"}"; mend_second_line "{PILOT}"']
    env = {"PATH": os.environ["PATH"], "PILOT_HOST_ROOT": str(root)}
    said = run(mend, env)
    assert "backup.example.org kept" in said.stdout
    assert (
        timers.read_text() == f"CUNHO_UID=10001\nCUNHO_SECOND={example_line('backup.example.org')}\nCUNHO_LOG_DAYS=31\n"
    )
    assert ssh_line(tmp_path, PINNED_FILE, example_line("backup.example.org")).returncode == 0
    other = f"CUNHO_SECOND={before.replace('UpdateHostKeys=no', 'UpdateHostKeys=yes')}\n"
    timers.write_text(other)
    assert "kept" not in run(mend, env).stdout and timers.read_text() == other
    common = (PILOT / "common.sh").read_text()
    assert common.count('mend_second_line "$here"') == 2  # (install_timers and install_host_files)


# --- P1: backup_unknown for information only, never of the pinned archive or before it -----------------------------


def test_the_timer_key_cannot_turn_the_vouching_round(tmp_path: Path) -> None:
    """P1: only the last 64 MiB of the log copy were read for `backup: sent` lines; the timer key may append 256 MiB,
    so the real lines went out of the window and the REAL archives (the pinned one among them) were named
    backup_unknown, the run failed, and the guide said to delete them by hand. Now the whole copy is read, the
    pinned archive and those before it are never named, and backup_unknown fails nothing."""
    received = tmp_path / "recv"
    received.mkdir()
    real = [sent(received, days, f"real archive {days}".encode() * 300) for days in (10, 5, 1)]
    junk = os.urandom(5000)
    stamp = moment(20)
    digest = hashlib.sha256(junk).hexdigest()
    assert receive(received, f"backup {stamp} {digest} {'0' * 64}", junk).returncode == 0
    for path in received.glob(f"backups/backup-{stamp}*"):
        aged(path, 20)
    assert "pinned: " + real[0] in pin_right(tmp_path, received, real[0]).stdout
    # The real lines pushed 65 MiB back (the copy written here at once: the receiver takes 1 MiB a request).
    with (received / "operator.log").open("a") as log:
        log.write(("x" * 1023 + "\n") * (65 * 1024))
    log_line(received, f"2026-01-01T00:00:00Z backup: sent backup-{stamp}.tar.gz sha256 {digest}")
    ran = daily(tmp_path, received)
    said = ran.stdout + ran.stderr
    assert "backup_unknown" not in said, said
    # An archive after the pin with no line of the node's: named, for information only; the run passes.
    stray = received / "backups" / f"backup-{moment(0.5)}.tar.gz"
    stray.write_bytes(b"no line sends it")
    aged(stray, 0.5)
    ran = daily(tmp_path, received)
    named = next(line for line in (ran.stdout + ran.stderr).splitlines() if line.startswith("backup_unknown: "))
    assert stray.name in named and "for information only" in named and not any(name in named for name in real)
    assert all((received / "backups" / name).exists() for name in real)
    # The guide: nothing is ever deleted by hand on its say; the only path to deleting is a new pin.
    guide = GUIDE.read_text()
    assert "delete it by hand as root (`chattr -i`, then `rm`) once you know where" not in guide
    assert (
        "**nothing is ever\n  deleted by hand on its say**" in guide
        and "the only path to deleting anything is a new pin" in guide
    )


# --- P2: the day's quota, the newest archive that verifies, the pin only from backup-check ------------------------


def test_junk_of_a_few_bytes_never_uses_up_the_day_of_the_real_backup(tmp_path: Path) -> None:
    """P2: 160 one-byte archives used up the day's quota and the real backup was refused. Small archives are counted
    by number, those of real size by their bytes: past the small ones' cap a real one is still taken."""
    received = tmp_path / "recv"
    received.mkdir()

    def send(body: bytes, minute: int, **more: str) -> subprocess.CompletedProcess[bytes]:
        stamp = time.strftime("%Y-%m-%dT%H", time.gmtime(time.time() - 3600)) + f"{minute:02d}00Z"
        env = {"PATH": os.environ["PATH"], "CUNHO_RECEIVE_FREE_MB": "0", "CUNHO_RECEIVE_MAX_PER_DAY": "5",
               "SSH_ORIGINAL_COMMAND": f"backup {stamp} {hashlib.sha256(body).hexdigest()}", **more}  # fmt: skip
        return subprocess.run([str(PILOT / "receive.sh"), str(received)], env=env, input=body, capture_output=True)

    for minute in range(5):
        assert send(b"j", minute).returncode == 0
    refused = send(b"k", 10)
    assert refused.returncode == 1 and b"small backups (under 4 KiB)" in refused.stderr
    assert b"an archive of real size is still taken" in refused.stderr
    assert send(os.urandom(5000), 11).returncode == 0, "the real one is taken past the junk"
    # Archives of real size are bounded by their bytes in the day.
    big = send(os.urandom(700 * 1024), 12, CUNHO_RECEIVE_MAX_DAY_MB="1")
    assert big.returncode == 0
    over = send(os.urandom(700 * 1024), 13, CUNHO_RECEIVE_MAX_DAY_MB="1")
    assert over.returncode == 1 and b"MiB of backups arrived in the last 24 hours" in over.stderr
    # And the files a disk can hold: a floor of inodes.
    none_left = send(os.urandom(5000), 14, CUNHO_RECEIVE_FREE_INODES=str(10**18))
    assert none_left.returncode == 1 and b"inodes" in none_left.stderr


def test_pack_newest_takes_the_ten_newest_and_backup_check_walks_them(tmp_path: Path) -> None:
    """P2: `pack --newest` took the newest by arrival, the junk; backup-check took a folder's archive by name. The
    pack now carries the ten newest (or <n>), and backup-check walks them newest first to the first whose seal
    verifies under the node key, naming every one it passed over."""
    from tests.test_deploy_review4 import get, packed

    second, _, _, _ = made_backup(tmp_path)
    backups = second / "backups"
    real = next(backups.glob("backup-*.tar.gz"))
    for number in range(12):
        name = backups / f"backup-2026-11-2{number % 10}T0{number // 10}0000Z.tar.gz"
        name.write_bytes(os.urandom(100))
        os.utime(name, (time.time() + number, time.time() + number))
    tar, digest = packed(tmp_path, second, "--newest", "--no-log")
    folder = tmp_path / "ten"
    get(tar, digest, folder)
    assert len(list(folder.glob("*.tar.gz"))) == 10 and real.name not in [p.name for p in folder.iterdir()]
    (tmp_path / "home" / "fetch.tar").unlink(missing_ok=True)
    tar, digest = packed(tmp_path, second, "--newest", "13", "--no-log")
    folder = tmp_path / "all"
    get(tar, digest, folder)
    assert len(list(folder.glob("*.tar.gz"))) == 13 and (folder / real.name).exists()
    deploy = (PILOT / "deploy.sh").read_text()
    walk = deploy[deploy.index("\nbackup-check)\n") : deploy.index("\nlogs)\n")]
    assert "sort | tail -n 1" not in walk and "reverse=True" in walk and "passed over" in walk
    assert "newer archive(s) here do NOT verify under this node's key" in walk


def test_backup_check_passes_over_the_junk_and_names_it(tmp_path: Path) -> None:
    """The walk itself, with the docker stand-in running the real `backup verify`: a junk archive that arrived after
    the real one, with a seal of its own and a name ten minutes ahead, is passed over and named; the real one's
    seal verifies."""
    from tests.test_deploy_review2 import node_for_deploy
    from tests.test_deploy_review4 import released

    second, k0, _, _ = made_backup(tmp_path / "made")
    env, node = node_for_deploy(tmp_path / "node")
    (node / "secrets" / "k0").write_bytes(k0)
    folder = tmp_path / "check"
    folder.mkdir()
    real = next((second / "backups").glob("backup-*.tar.gz"))
    for path in (real, Path(f"{real}.seal")):
        shutil.copy2(path, folder / path.name)
    junk = os.urandom(5000)
    ahead = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(time.time() + 600))
    junk_name = folder / f"backup-{ahead}.tar.gz"
    junk_name.write_bytes(junk)
    (folder / f"{junk_name.name}.seal").write_text(
        f"cunho-backup-seal 1 {ahead} {hashlib.sha256(junk).hexdigest()} {'0' * 64}\n"
    )
    checked = subprocess.run([str(released(env) / "deploy.sh"), "backup-check", str(folder)], env=env,
                             capture_output=True, text=True, timeout=300)  # fmt: skip
    out = checked.stdout + checked.stderr
    assert "WARNING: 1 newer archive(s) here do NOT verify under this node's key" in out, out
    assert junk_name.name in out and f"{real.name}: " in out and "Junk is arriving through" in out
    alone = tmp_path / "junk-alone"
    alone.mkdir()
    for path in (junk_name, Path(f"{junk_name}.seal")):
        shutil.copy2(path, alone / path.name)
    nothing = subprocess.run([str(released(env) / "deploy.sh"), "backup-check", str(alone)], env=env,
                             capture_output=True, text=True, timeout=300)  # fmt: skip
    assert nothing.returncode == 1 and "verifies under this node's key (1 tried): pin nothing" in nothing.stderr


def test_the_pin_takes_only_backup_check_s_line(tmp_path: Path) -> None:
    """P2: a pin typed from ls and sha256sum on the second host pinned the junk. backup-pin.sh now takes a third word
    that backup-check prints with the two others, and refuses without it, saying where the line comes from."""
    received = tmp_path / "recv"
    received.mkdir()
    name = sent(received, 1, b"real archive")
    digest = hashlib.sha256((received / "backups" / name).read_bytes()).hexdigest()
    env = {"PATH": os.environ["PATH"], "BACKUP_PIN": str(tmp_path / "backup-pin")}
    for words in ([name, digest, str(received)], [name, digest, "checked-0000000000000000", str(received)]):
        refused = run([str(PILOT / "backup-pin.sh"), *words], env, 1)
        assert not (tmp_path / "backup-pin").exists()
        assert "never from ls or sha256sum" in refused.stderr and "nothing was pinned" in refused.stderr
    assert "never from ls or sha256sum" in run([str(PILOT / "backup-pin.sh"), name], env, 2).stderr
    assert f"pinned: {name}" in pin_right(tmp_path, received, name).stdout
    deploy = (PILOT / "deploy.sh").read_text()
    assert "printf 'cunho backup-check %s %s'" in deploy and "cunho-backup-pin $(basename" in deploy
    guide = GUIDE.read_text()
    assert "**Junk is arriving through the timer key.**" in guide and "Never pin from `ls` or\n   `sha256sum`" in guide


# --- P3, S1: the marks reach the operator by name --------------------------------------------------------------------


def test_the_pile_the_odd_name_and_the_login_overflow_are_told_by_name(tmp_path: Path) -> None:
    """P3, S1: backup_pile, backup_odd_name and the hook's logins-overflow reached nobody by their name (the overflow
    mark was read by nobody at all). The daily retention leaves what it found for the watch, which tells each on
    the two channels and leaves the probe a mark of that rule; the overflow once for each new value."""
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))
    (received / "retention.seen").touch()
    marks = tmp_path / "marks"
    marks.mkdir()
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "BACKUP_PIN": str(tmp_path / "backup-pin"), "CUNHO_MARKS": str(marks)}  # fmt: skip
    # The daily retention finds an odd name (the N3 case) and leaves it for the watch.
    (received / "backups").mkdir()
    name = sent(received, 1, b"real archive")
    pin_right(tmp_path, received, name)
    odd = received / "backups" / "backup-x\nodd"
    odd.write_text("x")
    retention = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(tmp_path / "retention.env"),
                 "RETENTION_STATE": str(state), "FETCH_MADE": str(tmp_path / "made"),
                 "BACKUP_PIN": str(tmp_path / "backup-pin")}  # fmt: skip
    (tmp_path / "retention.env").write_text("BACKUP_DAYS=30\n")
    (tmp_path / "retention.env").chmod(0o644)
    run([str(PILOT / "second-retention.sh"), str(received)], retention, 1)
    assert (state / "found.backup_odd_name").exists() and not (state / "found.backup_pile").exists()
    (state / "found.backup_pile").write_text(str(int(time.time())))  # (as a run past 1000 archives leaves it)
    (marks / "logins-overflow").write_text(f"{'a' * 32} {int(time.time())}\n")
    subprocess.run(command, env=env, check=True, capture_output=True)
    told = record.read_text()
    for rule in ("backup_odd_name", "backup_pile", "logins_overflow"):
        assert f"second-host: {rule} at " in told, (rule, told)
        assert (marks / rule).exists(), rule
    record.unlink()
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert not record.exists(), "within 24 hours, and the same overflow: nothing again"
    (marks / "logins-overflow").write_text(f"{'b' * 32} {int(time.time())}\n")
    odd.unlink()
    run([str(PILOT / "second-retention.sh"), str(received)], retention)
    assert not (state / "found.backup_odd_name").exists()
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert record.read_text().count("logins_overflow") == 1 and "backup_odd_name" not in record.read_text()
    # The guide names each in the hosts' table.
    guide = GUIDE.read_text()
    hosts = guide[guide.index("### Sent by the hosts themselves") : guide.index("## 6. Runbooks")]
    for rule in ("backup_pin_old", "backup_pin_broken", "backup_odd_name", "backup_pile", "logins_overflow"):
        assert f"| `second-host: {rule} at <UTC time>` |" in hosts, rule


# --- R1: the receiver older than the node ----------------------------------------------------------------------------


def test_a_receiver_of_the_release_before_fails_the_log_retention_once_softly(tmp_path: Path) -> None:
    """R1: the node first, the second host later: the old receiver refused `retained`, and the node's daily log
    retention failed (unit_failed). Now that refusal is passed over for one run, said, and the next run fails; the
    guide says the second host first."""
    root, data = tmp_path / "root", tmp_path / "pilot" / "data"
    for folder in (root / "var/log", root / "var/lib/cunho-timers", data, tmp_path / "bin"):
        folder.mkdir(parents=True)
    (data / "operator.log").write_text("")
    for name in ("journalctl", "wtmpdb"):
        (tmp_path / "bin" / name).write_text("#!/usr/bin/env bash\nexit 0\n")
        (tmp_path / "bin" / name).chmod(0o755)
    receiver = tmp_path / "receiver"
    refusal = "this key appends to the log copy or stores a backup, and nothing else"
    receiver.write_text(f'#!/usr/bin/env bash\necho "{refusal}" >&2\nexit 1\n')
    receiver.chmod(0o755)
    env = {"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}", "CUNHO_TEST_ROOT": str(root),
           "CUNHO_DATA": str(data), "CUNHO_SECOND": str(receiver), "HOME": str(tmp_path)}  # fmt: skip
    first = run([str(PILOT / "log-retention.sh")], env)
    assert "of an earlier release" in first.stderr and (root / "var/lib/cunho-timers/retained.older").exists()
    second = run([str(PILOT / "log-retention.sh")], env, 1)
    assert "the second host was not told" in second.stderr
    receiver.write_text("#!/usr/bin/env bash\nexit 0\n")
    run([str(PILOT / "log-retention.sh")], env)
    assert not (root / "var/lib/cunho-timers/retained.older").exists()
    receiver.write_text("#!/usr/bin/env bash\necho 'Connection refused' >&2\nexit 255\n")
    assert "Connection refused" in run([str(PILOT / "log-retention.sh")], env, 1).stderr
    assert "the second host FIRST" in GUIDE.read_text()


# --- K1: WHICH statement key is in place --------------------------------------------------------------------------


def test_the_statement_key_in_place_is_the_offline_record_s(tmp_path: Path) -> None:
    """K1: host-check, install and restore checked only that the file is root's P-256 key: a key left from before
    passed. The operator writes the record's sha256 into /etc/cunho/probe-statement.sha256 by his own hands; the
    checks compare, and host-check prints the digest. The folder's owner is set, not taken."""
    from tests.test_deploy_pilot import host_files

    pilot, hostroot = tmp_path / "pilot", tmp_path / "hostroot"
    (pilot / "parties").mkdir(parents=True)
    (pilot / "public-keys").mkdir()
    (hostroot / "etc" / "cunho").mkdir(parents=True)
    (pilot / "parties" / "probe.json").write_text("{}")
    pub = pilot / "public-keys" / "probe-statement.pub"
    pub.write_bytes(p256_pem())
    pub.chmod(0o644)
    digest = hashlib.sha256(pub.read_bytes()).hexdigest()
    stop = ["bash", "-c", f'. "{PILOT / "common.sh"}"; check_probe_statement_key']
    env = {"PATH": os.environ["PATH"], "PILOT_DIR": str(pilot), "PILOT_HOST_ROOT": str(hostroot)}
    missing = run(stop, env, 3)
    assert "OFFLINE RECORD" in missing.stderr and "probe-statement.sha256" in missing.stderr
    kept = hostroot / "etc" / "cunho" / "probe-statement.sha256"
    kept.write_text("0" * 64 + "\n")
    kept.chmod(0o644)
    wrong = run(stop, env, 3)
    assert "is NOT the one of your offline record" in wrong.stderr and digest in wrong.stderr
    kept.write_text(digest + "\n")
    assert digest in run(stop, env).stdout
    kept.chmod(0o666)
    assert "root's own one line" in run(stop, env, 3).stderr
    kept.chmod(0o644)
    # host-check on the node: the digest printed; another key fails.
    compose = (PILOT / "compose.yaml").read_text()
    (pilot / "compose.yaml").write_text(compose)

    def checked(name: str) -> str:
        place = tmp_path / name
        place.mkdir()
        files = host_files(place) | {"HOST_CHECK_DATA": str(pilot)}
        sums = Path(files["HOST_CHECK_ETC"]) / "cunho" / "probe-statement.sha256"
        if name != "no-record":
            shutil.copy(kept, sums)
            sums.chmod(0o644)
        return "\n".join(line for line in host(place, files=files).stdout.splitlines() if "statements:" in line)

    good = checked("good")
    assert "DOES NOT" not in good and f"sha256 {digest}" in good, good
    assert "DOES NOT" in checked("no-record")
    pub.write_bytes(p256_pem())
    other = checked("other")
    assert "DOES NOT" in other and "NOT the offline record" in other, other
    for script in ("install.sh", "restore.sh"):
        assert 'chown root:root "$PILOT_DIR/public-keys"' in (PILOT / script).read_text(), script
    guide = GUIDE.read_text()
    assert "install -d -o root -g root -m 755 /srv/pilot/public-keys" in guide
    assert "> /etc/cunho/probe-statement.sha256" in guide


# --- The guide: the application's new rows, and the eight to try on the real servers --------------------------------


def test_the_guide_names_area_full_and_the_eight_to_try(tmp_path: Path) -> None:
    guide = GUIDE.read_text()
    node = guide[guide.index("### Sent by the node") : guide.index("### Sent by the probe")]
    rows = [line for line in node.splitlines() if line.startswith("| `")]
    names = [line.split("`")[1] for line in rows]
    assert "listener_full" in names and names.index("area_full") == names.index("listener_full") + 1
    trials = guide[guide.index("**Eight more checks, to try on the real servers**") :]
    table = trials[trials.index("| What |") :]
    table = table[: table.index("\n\n")]
    lines = [line for line in table.splitlines()[2:] if line.startswith("| ")]
    # The third trial ran all eight on the real servers: each row now carries its verdict.
    assert len(lines) == 8 and all(line.rstrip().split("|")[-2].strip() for line in lines), lines
