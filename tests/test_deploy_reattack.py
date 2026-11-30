"""The second attack on the hosts: M2 again, and the lows
N1 to N6, L1 and L8, each held here where a test can prove it without root."""

from __future__ import annotations

import hashlib
import json
import os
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

GUIDE = ROOT / "docs" / "VERIFIER-OPERATIONS.md"
DAY = 86400


def aged(path: Path, days: float) -> None:
    when = time.time() - days * DAY
    os.utime(path, (when, when))


def moment(days_ago: float) -> str:
    return time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(time.time() - days_ago * DAY))


def receive(received: Path, request: str, given: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    """One request through receive.sh, as sshd runs the forced command for the node's timer key."""
    env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": request, "CUNHO_RECEIVE_FREE_MB": "0"}
    return subprocess.run([str(PILOT / "receive.sh"), str(received)], env=env, input=given, capture_output=True)


def log_line(received: Path, line: str) -> None:
    data = (line + "\n").encode()
    assert receive(received, f"log {len(data)}", data).returncode == 0


def sent(received: Path, days_ago: float, body: bytes) -> str:
    """An archive as the node sends it: through the receiver with its seal, then the node's own `backup: sent` line,
    then aged as it would be by now (archive and seal)."""
    stamp = moment(days_ago)
    digest = hashlib.sha256(body).hexdigest()
    assert receive(received, f"backup {stamp} {digest} {'b' * 64}", body).returncode == 0
    name = f"backup-{stamp}.tar.gz"
    log_line(received, f"2026-01-01T00:00:00Z backup: sent {name} sha256 {digest}")
    for path in (received / "backups" / name, received / "backups" / f"{name}.seal"):
        aged(path, days_ago)
    return name


def pin(tmp_path: Path, received: Path, name: str, code: int = 0) -> subprocess.CompletedProcess[str]:
    """The pin as backup-check's line gives it (the third word since the third attack's P2)."""
    digest = hashlib.sha256((received / "backups" / name).read_bytes()).hexdigest()
    word = "checked-" + hashlib.sha256(f"cunho backup-check {name} {digest}".encode()).hexdigest()[:16]
    env = {"PATH": os.environ["PATH"], "BACKUP_PIN": str(tmp_path / "backup-pin")}
    return run([str(PILOT / "backup-pin.sh"), name, digest, word, str(received)], env, code)


def daily(tmp_path: Path, received: Path, code: int = 0) -> subprocess.CompletedProcess[str]:
    settings = tmp_path / "retention.env"
    settings.write_text("BACKUP_DAYS=30\n")
    settings.chmod(0o644)
    env = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(settings), "RETENTION_STATE": str(tmp_path / "s"),
           "FETCH_MADE": str(tmp_path / "made"), "BACKUP_PIN": str(tmp_path / "backup-pin")}  # fmt: skip
    return run([str(PILOT / "second-retention.sh"), str(received)], env, code)


def three_real(tmp_path: Path) -> tuple[Path, list[str]]:
    received = tmp_path / "recv"
    received.mkdir()
    names = [sent(received, days, f"real archive {days}".encode()) for days in (40, 35, 31)]
    return received, names


def test_the_timer_key_alone_can_never_make_the_second_host_delete_the_pinned_archive(tmp_path: Path) -> None:
    """M2 again (the reviewer's forge): with the timer key alone, `backup <now> <sha256 of junk> <any mac>` stores a
    junk archive with a well-formed seal, and `log <n>` its `backup: sent` line; the retention then took the junk for
    the newest backup and deleted every real one. Now the operator's pin decides, which no request writes: the pinned
    archive and everything after it stay, the forge included; only what arrived before the pin ages out."""
    received, names = three_real(tmp_path)
    pinned = names[-1]
    assert "pinned: " + pinned in pin(tmp_path, received, pinned).stdout
    # The attacker: two requests with the timer key, nothing else.
    junk = os.urandom(2000)
    stamp = moment(1 / 24)
    digest = hashlib.sha256(junk).hexdigest()
    assert receive(received, f"backup {stamp} {digest} {'0' * 64}", junk).returncode == 0
    log_line(
        received,
        f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} backup: sent backup-{stamp}.tar.gz sha256 {digest}",
    )
    ran = daily(tmp_path, received)
    left = sorted(path.name for path in (received / "backups").iterdir())
    assert pinned in left and f"{pinned}.seal" in left, left
    assert f"pinned: {pinned}" in ran.stdout and f"backup-{stamp}.tar.gz" in left
    assert names[0] not in left and names[1] not in left, "what arrived before the pin, past 30 days, goes"
    # No request of the receiver touches the pin, nor can name it.
    for request in ("pin", f"pin {pinned} {digest}", "backup-pin", "retained x"):
        assert receive(received, request).returncode == 1, request
    assert "backup-pin" not in "".join(
        line for line in (PILOT / "receive.sh").read_text().splitlines() if not line.lstrip().startswith("#")
    )


def test_without_a_pin_that_holds_nothing_is_deleted(tmp_path: Path) -> None:
    """First installation: no pin yet, nothing deleted (not a failure: the watch tells it). A pinned archive gone or
    changed: nothing deleted, and the run fails (unit_failed). A pin that is not root's own: the same."""
    received, names = three_real(tmp_path)
    sent(received, 0.5, b"yesterday's")  # (backups arrive: not stopped)
    first = daily(tmp_path, received)
    assert "backup_pin_missing" in first.stdout + first.stderr
    assert len(list((received / "backups").iterdir())) == 8
    pin(tmp_path, received, names[-1])
    pinned = received / "backups" / names[-1]
    pinned.chmod(0o600)
    pinned.write_bytes(b"changed")
    aged(pinned, 31)
    broken = daily(tmp_path, received, 1)
    assert "backup_pin_broken" in broken.stderr and len(list((received / "backups").iterdir())) == 8
    pinned.unlink()
    gone = daily(tmp_path, received, 1)
    assert "backup_pin_broken" in gone.stderr and len(list((received / "backups").iterdir())) == 7
    # The pin itself: refused for a sha256 that is not the file's, and for a link.
    other = received / "backups" / names[1]
    zeros = "checked-" + hashlib.sha256(f"cunho backup-check {names[1]} {'0' * 64}".encode()).hexdigest()[:16]
    refused = run([str(PILOT / "backup-pin.sh"), names[1], "0" * 64, zeros, str(received)],
                  {"PATH": os.environ["PATH"], "BACKUP_PIN": str(tmp_path / "p2")}, 1)  # fmt: skip
    assert "nothing was pinned" in refused.stderr and not (tmp_path / "p2").exists()
    link = received / "backups" / "backup-2026-01-01T000000Z.tar.gz"
    link.symlink_to(other)
    digest = hashlib.sha256(other.read_bytes()).hexdigest()
    word = "checked-" + hashlib.sha256(f"cunho backup-check {link.name} {digest}".encode()).hexdigest()[:16]
    linked = run([str(PILOT / "backup-pin.sh"), link.name, digest, word, str(received)],
                 {"PATH": os.environ["PATH"], "BACKUP_PIN": str(tmp_path / "p3")}, 1)  # fmt: skip
    assert "without following a link" in linked.stderr and not (tmp_path / "p3").exists()


def test_a_name_with_a_line_end_is_never_passed_to_deletion(tmp_path: Path) -> None:
    """N3: a file named `backup-x<LF><now> backup-<a vouched name>.tar.gz` became two lines of the list, and the run
    deleted every archive, the newest too. Names now never pass through a line: one outside the archive pattern is
    named (backup_odd_name), never deleted, and the run fails."""
    received, names = three_real(tmp_path)
    pin(tmp_path, received, names[-1])
    odd = received / "backups" / f"backup-x\n{int(time.time())} {names[-1]}"
    odd.write_text("x")
    ran = daily(tmp_path, received, 1)
    assert "backup_odd_name: 'backup-x\\n" in ran.stderr
    assert odd.exists() and (received / "backups" / names[-1]).exists()


def test_an_archive_younger_than_the_grace_is_not_called_unknown(tmp_path: Path) -> None:
    """N4: a real archive that arrived just before the daily run, its `backup: sent` line not yet carried, was
    backup_unknown and failed the run (unit_failed, to the customers too). Younger than six hours, it is not judged."""
    received, names = three_real(tmp_path)
    pin(tmp_path, received, names[-1])
    young = received / "backups" / f"backup-{moment(0.01)}.tar.gz"
    young.write_bytes(b"just arrived")
    ran = daily(tmp_path, received)
    assert "backup_unknown" not in ran.stderr
    aged(young, 0.5)
    late = daily(tmp_path, received)  # (for information only since the third attack's P1: the run passes)
    assert f"backup_unknown: {young.name}" in late.stdout + late.stderr


def test_the_watch_tells_a_pin_too_old_or_broken(tmp_path: Path) -> None:
    """The pin's own alerts: none for ten days (BACKUP_PIN_DAYS) after the first run or the last pin; then
    backup_pin_old. A pinned archive gone or changed: backup_pin_broken at once."""
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))
    (received / "retention.seen").touch()
    (state / "first-run").write_text(str(int(time.time() - 11 * DAY)))
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "BACKUP_PIN": str(tmp_path / "backup-pin")}  # fmt: skip
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert "second-host: backup_pin_old at " in record.read_text()
    record.unlink()
    (received / "backups").mkdir()
    archive = received / "backups" / "backup-2026-11-01T000000Z.tar.gz"
    archive.write_bytes(b"verified")
    pin(tmp_path, tmp_path / "received", archive.name)
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert not record.exists(), "a fresh pin of a present archive: nothing to tell"
    archive.write_bytes(b"changed")
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert "second-host: backup_pin_broken at " in record.read_text()


def test_a_planted_log_line_dated_today_no_longer_mutes_log_retention_missing(tmp_path: Path) -> None:
    """L1 again: a `log-retention:` line dated today, which the container (or the timer key) can write every day,
    kept log_retention_missing quiet. The watch now counts only the node's own `retained` request, which root's
    log-retention.sh sends with the timer key; the container has no way to send it."""
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "second-retention.last").write_text(str(int(time.time())))
    (state / "first-run").write_text(str(int(time.time() - 49 * 3600)))
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (received / "operator.log").write_text(f"{now} log-retention: technical logs older than 31 days removed\n")
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "BACKUP_PIN": str(tmp_path / "backup-pin")}  # fmt: skip
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert "second-host: log_retention_missing at " in record.read_text()
    record.unlink()
    (state / "alerted.log_retention_missing").unlink()
    assert receive(received, "retained").returncode == 0
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert not record.exists() or "log_retention_missing" not in record.read_text()
    retention = (PILOT / "log-retention.sh").read_text()
    assert 'second_run "$CUNHO_SECOND" retained' in retention


def test_a_key_line_from_anywhere_is_refused(tmp_path: Path) -> None:
    """L8: `from="*"` and `from="<node>,*"` passed host-check's pattern."""
    from tests.test_deploy_pilot import host_files

    for value in ("*", "192.0.2.10,*", "192.0.2.*", "!192.0.2.11"):
        place = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
        place.mkdir()
        files = host_files(place, "second-host")
        keys = Path(files["HOST_CHECK_ETC"]) / "ssh" / "authorized_keys" / "cunho-recv"
        keys.write_text(
            f'from="{value}",restrict,command="/usr/local/bin/cunho-receive /srv/cunho" ssh-ed25519 AAAAC3Nza timers\n'
        )
        out = host(place, "second-host", files=files).stdout
        assert any("receiver:" in line and "DOES NOT" in line for line in out.splitlines()), (value, out)


def ssh_line(tmp_path: Path, line: str) -> subprocess.CompletedProcess[str]:
    """ssh-line.py with this machine's own /usr/bin/ssh (ssh -G prints a configuration, connects to nothing), and a
    HOME of the test's own (no user's ~/.ssh/config)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    return subprocess.run(["python3", "-I", str(PILOT / "ssh-line.py"), "/etc/cunho/second_known_hosts", line],
                          env=env, capture_output=True, text=True, timeout=60)  # fmt: skip


def test_the_second_host_s_line_is_judged_by_what_ssh_will_do(tmp_path: Path) -> None:
    """N1: install's check looked at the words: `env ssh ...`, a full path, a weaker value first (ssh takes the first),
    another known_hosts file, a KnownHostsCommand, a -F file all passed. Now `ssh -G` of the line's own arguments
    decides, and only timers.env.example's line holds."""
    example = next(
        line for line in (PILOT / "timers.env.example").read_text().splitlines() if line.startswith("CUNHO_SECOND=")
    )
    good = example.removeprefix("CUNHO_SECOND=").replace("second.example", "second.test")
    held = ssh_line(tmp_path, good)
    assert held.returncode == 0 and "pinned: cunho-recv@second.test under /etc/cunho/second_known_hosts" in held.stdout
    base = "-i /etc/cunho/timer_key -o BatchMode=yes"
    pinned = "-o UserKnownHostsFile=/etc/cunho/second_known_hosts"
    for line in (
        f"ssh {base} -o StrictHostKeyChecking=yes cunho-recv@second.test",  # the user's own known_hosts
        f"/opt/ssh {base} -o StrictHostKeyChecking=yes {pinned} cunho-recv@second.test",
        f"env ssh {base} -o StrictHostKeyChecking=no {pinned} cunho-recv@second.test",
        f"ssh -o StrictHostKeyChecking=no {base} -o StrictHostKeyChecking=yes {pinned} cunho-recv@second.test",
        f"ssh {base} -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/anyone cunho-recv@second.test",
        f"ssh {base} -o StrictHostKeyChecking=yes {pinned} -o KnownHostsCommand=/tmp/anykey cunho-recv@second.test",
        f"ssh -F /tmp/config {base} -o StrictHostKeyChecking=yes {pinned} cunho-recv@second.test",
        f"ssh {base} -o StrictHostKeyChecking=yes {pinned} -o ProxyCommand=nc\\ x cunho-recv@second.test",
        f"ssh {base} -o StrictHostKeyChecking=yes {pinned} -J jump@else cunho-recv@second.test",
        f"ssh -o StrictHostKeyChecking=yes {pinned} cunho-recv@second.test",  # no BatchMode
    ):
        refused = ssh_line(tmp_path, line)
        assert refused.returncode == 1 and "does not pin" in refused.stderr, (line, refused.stdout, refused.stderr)
    # The same check at every run of the two timers and of host-check, not at install alone.
    for script in ("backup.sh", "log-copy.sh", "host-check.sh"):
        assert "ssh-line.py" in (PILOT / script).read_text(), script


def test_an_unsealed_archive_is_held_to_the_arrival_bound_and_pack_takes_restore_s_form(tmp_path: Path) -> None:
    """N5: `--unsealed` skipped `--not-after`; the pack's `--not-after` took find's date form, the restore's another."""
    from tests.test_deploy_pilot import released, restore_env

    second, k0, _, _ = made_backup(tmp_path)
    for seal in (second / "backups").glob("*.seal"):
        seal.unlink()
    archive = next((second / "backups").glob("backup-*.tar.gz"))
    env, _ = restore_env(tmp_path, k0)
    late = run([str(released(env) / "restore.sh"), "--unsealed", "--not-after", moment(2), str(archive), "v1"], env, 1)
    assert "after --not-after" in late.stderr
    # The pack: restore's form, YYYY-MM-DDTHHMMSSZ; another form refused.
    home = tmp_path / "home"
    home.mkdir()
    penv = {"PATH": os.environ["PATH"], "FETCH_HOME": str(home), "FETCH_FREE_FLOOR": "0"}
    refused = run([str(PILOT / "fetch.sh"), "pack", "me", "--not-after", "2026-11-20 08:00", str(second)], penv, 2)
    assert "YYYY-MM-DDTHHMMSSZ" in refused.stderr
    before = run([str(PILOT / "fetch.sh"), "pack", "me", "--not-after", moment(2), str(second)], penv, 1)
    assert "no archive arrived at or before" in before.stderr
    after = run([str(PILOT / "fetch.sh"), "pack", "me", "--not-after", moment(-0.01), str(second)], penv)
    assert "sha256 " in after.stdout
    # Runbook 4 sets the archive's WHOLE party folder aside, and checks the repository's files by their sums.
    guide = GUIDE.read_text()
    assert "mv /srv/pilot/parties /root/parties.from-archive" in guide and "sha256sum -c /root/parties.sha256" in guide


def test_the_login_spool_never_stops_at_its_cap(tmp_path: Path) -> None:
    """N6, the hook's side: at 5000 files the hook stopped writing, silently. Now the oldest go, the new login has its
    own file, and the mark logins-overflow says it happened."""
    from tests.test_deploy_marks import HOOK, node_hook

    hook, marks, _ = node_hook(tmp_path, "second-host")
    text = hook.read_text().replace("LOGINS_MOST = 5000", "LOGINS_MOST = 5")
    hook.write_text(text)
    env = {"PATH": os.environ["PATH"], "PAM_TYPE": "open_session", "PAM_USER": "paulo"}
    (marks / "logins").mkdir()
    (marks / "logins").chmod(0o755)
    for second in range(5):
        (marks / "logins" / f"{1700000000 + second}-{'a' * 32}").write_text(f"{'a' * 32} {1700000000 + second}\n")
    subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    names = sorted(path.name for path in (marks / "logins").iterdir())
    assert len(names) == 5 and f"1700000000-{'a' * 32}" not in names, names
    assert names[-1].startswith(str(int(time.time()))[:6]) and (marks / "logins-overflow").exists()
    assert json.dumps(names)  # (names stay plain: the probe reads them)


# --- The second host's statements, signed (the probe's statement key) ----------------------------------------------


def p256_pem() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def test_the_node_carries_the_probe_s_statement_key_and_host_check_holds_it_to_that(tmp_path: Path) -> None:
    """(2), (3): the stack names VERIFIER_PROBE_STATEMENT_KEY and mounts root's public-keys folder read-only; once the
    party probe exists, host-check on the node fails without root's P-256 public key there, and install/restore
    stop for it (YOUR TURN) before the start."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from tests.test_deploy_pilot import host_files

    compose = (PILOT / "compose.yaml").read_text()
    assert "      VERIFIER_PROBE_STATEMENT_KEY: /run/public-keys/probe-statement.pub\n" in compose
    assert "      - ./public-keys:/run/public-keys:ro\n" in compose
    assert "VERIFIER_PROBE_STATEMENT_KEY" in (PILOT / "pilot.env.example").read_text()
    pilot = tmp_path / "pilot"
    (pilot / "parties").mkdir(parents=True)
    (pilot / "public-keys").mkdir()
    (pilot / "compose.yaml").write_text(compose)

    record = ""

    def checked(name: str) -> str:
        place = tmp_path / name
        place.mkdir()
        files = host_files(place) | {"HOST_CHECK_DATA": str(pilot)}
        if record:
            (Path(files["HOST_CHECK_ETC"]) / "cunho" / "probe-statement.sha256").write_text(record)
            (Path(files["HOST_CHECK_ETC"]) / "cunho" / "probe-statement.sha256").chmod(0o644)
        return "\n".join(line for line in host(place, files=files).stdout.splitlines() if "statements:" in line)

    assert "no party probe yet" in checked("before")
    (pilot / "parties" / "probe.json").write_text("{}")
    assert "DOES NOT" in checked("missing")
    pub = pilot / "public-keys" / "probe-statement.pub"
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    pub.write_bytes(other.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    pub.chmod(0o644)
    assert "not an EC P-256 public key" in checked("rsa")
    pub.write_bytes(p256_pem())
    pub.chmod(0o666)
    assert "alone" in checked("loose")
    # (Which key: the digest the operator wrote from the offline record, the third attack's K1.)
    record = hashlib.sha256(pub.read_bytes()).hexdigest() + "\n"
    pub.chmod(0o644)
    said = checked("good")
    assert "DOES NOT" not in said and "root's P-256 public key" in said
    (pilot / "compose.yaml").write_text(compose.replace("VERIFIER_PROBE_STATEMENT_KEY", "VERIFIER_X"))
    assert "does not set VERIFIER_PROBE_STATEMENT_KEY" in checked("unset")
    # install.sh and restore.sh stop for it before the start (common.sh check_probe_statement_key).
    pub.unlink()
    stop = ["bash", "-c", f'. "{PILOT / "common.sh"}"; check_probe_statement_key']
    hostroot = tmp_path / "hostroot"
    (hostroot / "etc" / "cunho").mkdir(parents=True)
    stopping = {"PATH": os.environ["PATH"], "PILOT_DIR": str(pilot), "PILOT_HOST_ROOT": str(hostroot)}
    stopped = run(stop, stopping, 3)
    assert (
        "statement.pub" in stopped.stdout + stopped.stderr
        and "Never through the receiver" in stopped.stdout + stopped.stderr
    )
    pub.write_bytes(p256_pem())
    pub.chmod(0o644)
    (hostroot / "etc" / "cunho" / "probe-statement.sha256").write_text(hashlib.sha256(pub.read_bytes()).hexdigest())
    (hostroot / "etc" / "cunho" / "probe-statement.sha256").chmod(0o644)
    run(stop, stopping)
    for script in ("install.sh", "restore.sh"):
        assert "check_probe_statement_key" in (PILOT / script).read_text(), script
    # (6) The private half is never on the node, so in no backup; the public half is outside the data, in none either.
    assert "statement" not in (PILOT / "backup.sh").read_text()


def test_the_second_host_holds_the_probe_s_statement_key_its_own(tmp_path: Path) -> None:
    """(3): host-check second-host fails when statement.key is missing or not 600 (once probe.json is written)."""
    from tests.test_deploy_pilot import host_files

    for name, change in (("good", None), ("loose", 0o644), ("missing", -1)):
        place = tmp_path / name
        place.mkdir()
        files = host_files(place, "second-host")
        key = Path(files["HOST_CHECK_SRV"]) / "cunho-probe" / "statement.key"
        if change == -1:
            key.unlink()
        elif change is not None:
            key.chmod(change)
        out = host(place, "second-host", files=files).stdout
        lines = [line for line in out.splitlines() if "statement key" in line or "statement.key" in line]
        assert lines and (("DOES NOT" in lines[0]) == (name != "good")), (name, out)
