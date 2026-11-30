"""The host timers of a pilot node (deploy/pilot): the copy of the operator log and the daily backup to the second
host, and the one command the second host lets the node's key run."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

from tests.test_deploy_pilot import no_real_system  # noqa: F401  (autouse: no test reaches the real system)

PILOT = Path(__file__).resolve().parents[2] / "deploy" / "pilot"


@pytest.fixture
def hosts(tmp_path: Path) -> dict[str, str]:
    """A node's host and a second host in two folders; "ssh" is a script that runs the second host's receiver as
    the forced command of the node's key would."""
    node, second = tmp_path / "node", tmp_path / "second"
    (node / "data" / "keys").mkdir(parents=True)
    (node / "parties").mkdir()
    second.mkdir()
    ssh = tmp_path / "ssh"
    # (The receiver's free-space floor is the second host's disk; here it is this machine's, not judged by a test.)
    ssh.write_text(
        "#!/usr/bin/env bash\n"
        f'SSH_ORIGINAL_COMMAND="$*" CUNHO_RECEIVE_FREE_MB=0 exec "{PILOT / "receive.sh"}" "{second}"\n'
    )
    ssh.chmod(ssh.stat().st_mode | stat.S_IXUSR)
    return {
        "PATH": os.environ["PATH"],
        "CUNHO_DATA": str(node / "data"),
        "CUNHO_PARTIES": str(node / "parties"),
        "CUNHO_STATE": str(node / "state"),
        "CUNHO_SECOND": str(ssh),
        "SECOND": str(second),
    }


def run(script: str, env: dict[str, str], code: int = 0) -> subprocess.CompletedProcess[str]:
    ran = subprocess.run([str(PILOT / script)], env=env, capture_output=True, text=True, timeout=60)
    assert ran.returncode == code, ran.stderr
    return ran


def test_the_log_copy_sends_each_whole_line_once(hosts: dict[str, str]) -> None:
    log, copy = Path(hosts["CUNHO_DATA"]) / "operator.log", Path(hosts["SECOND"]) / "operator.log"
    seen = Path(hosts["SECOND"]) / "log.seen"
    # No log and no applied set: the setting names a folder that is no verifier's, and that is a failure, never
    # told to the second host as a copy that runs.
    assert "names no data directory" in run("log-copy.sh", hosts, code=1).stderr and not seen.exists()
    assert "names no data directory" in run("log-copy.sh", hosts | {"CUNHO_DATA": "/nowhere"}, code=1).stderr
    (Path(hosts["CUNHO_DATA"]) / "applied.json").write_text("{}")
    run("log-copy.sh", hosts)  # no log yet: nothing to send, but the second host hears that the copy runs
    assert not copy.exists() and seen.exists()
    log.write_text("2026-11-24T10:00:00Z init\n2026-11-24T10:01:00Z apply: generation 1\n")
    run("log-copy.sh", hosts)
    assert copy.read_text() == log.read_text()
    os.utime(seen, (1, 1))
    run("log-copy.sh", hosts)
    assert copy.read_text() == log.read_text(), "nothing new, nothing sent"
    assert seen.stat().st_mtime > 1 and seen.read_bytes() == b"", "but the mark of the last run is new again"
    with log.open("a") as out:
        out.write("2026-11-24T10:02:00Z till add\n2026-11-24T10:03:00Z a line still being wr")
    run("log-copy.sh", hosts)
    assert copy.read_text().splitlines()[-1] == "2026-11-24T10:02:00Z till add", "only whole lines"
    with log.open("a") as out:
        out.write("itten\n")
    run("log-copy.sh", hosts)
    assert copy.read_text() == log.read_text()
    # The second host does not answer: the run fails, the mark stays, and the next run sends those lines.
    with log.open("a") as out:
        out.write("2026-11-24T10:04:00Z till revoke\n")
    os.utime(seen, (1, 1))
    run("log-copy.sh", hosts | {"CUNHO_SECOND": "false"}, code=1)
    assert "till revoke" not in copy.read_text() and seen.stat().st_mtime == 1, "a copy that fails leaves the mark old"
    run("log-copy.sh", hosts)
    assert seen.stat().st_mtime > 1, "lines that arrived mark it too"
    assert copy.read_text() == log.read_text() and copy.read_text().count("till revoke") == 1
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600

    # A backlog larger than one run sends (the second host was away for long): it follows in the next runs.
    with log.open("a") as out:
        for number in range(40_000):
            out.write(f"2026-11-24T11:00:00Z a line of the backlog, number {number:06d}, padded to some length\n")
    assert log.stat().st_size > 3_000_000
    for _ in range(5):
        run("log-copy.sh", hosts)
    assert copy.read_bytes() == log.read_bytes()
    # A megabyte without a line end is no log line: the copy cannot pass it, and says so instead of going quiet.
    with log.open("a") as out:
        out.write("x" * 1_100_000)
    assert "longer than a megabyte" in run("log-copy.sh", hosts, code=1).stderr


def test_the_backup_holds_what_a_restore_needs_and_never_the_node_key(hosts: dict[str, str], tmp_path: Path) -> None:
    data, parties = Path(hosts["CUNHO_DATA"]), Path(hosts["CUNHO_PARTIES"])
    (data / "applied.json").write_text('{"generation": 3}')
    (data / "keys" / "master").write_text("wrapped")
    (data / "operator.log").write_text("a line\n")
    (data / "requests.db").write_text("sessions and verdicts")
    (parties / "cantina.json").write_text("{}")
    (parties / "alertsys.json").write_text("{}")  # a party whose id looks like something else
    (parties / "roots.pem").write_text("PEM")
    secrets = tmp_path / "node" / "secrets"
    secrets.mkdir()
    (secrets / "node.key").write_bytes(os.urandom(32))  # the node key, under a name nobody could guess
    (secrets / "node.key").chmod(0o600)
    (secrets / "webhooks.json").write_text('[{"url": "https://hooks.example/secret-token"}]')
    (secrets / "pilot-root.pem").write_text("the pilot root")
    compose = tmp_path / "node" / "compose.yaml"
    compose.write_text("services: {}")
    env = hosts | {
        "CUNHO_CONFIG": f"{secrets / 'pilot-root.pem'} {compose}",
        "CUNHO_NEVER": f"{secrets / 'node.key'} {secrets / 'webhooks.json'}",
        "CUNHO_EXPORT": 'echo {"cantina|2026-11|started":4}',
        # The seal, made by this repository's command line under the node key (in the container on a node).
        "CUNHO_SEAL": f"env VERIFIER_WRAP_KEY_FILE={secrets / 'node.key'} PYTHONPATH={PILOT.parents[1] / 'src'} "
        f"{sys.executable} -m cunho_verifier backup seal",
        # The check of the sealed archive as a restore makes it (from the image, on a node).
        "CUNHO_CHECK": f"env VERIFIER_WRAP_KEY_FILE={secrets / 'node.key'} PYTHONPATH={PILOT.parents[1] / 'src'} "
        f"{sys.executable} -m cunho_verifier backup verify",
    }
    backups = Path(hosts["SECOND"]) / "backups"
    # Without the seal command no backup is made: a restore would refuse an unsealed one.
    unsealed = run("backup.sh", {k: v for k, v in env.items() if k != "CUNHO_SEAL"}, code=1)
    assert "no backup is made without a seal" in unsealed.stderr and not backups.exists()
    run("backup.sh", env)
    stored = list(backups.glob("backup-*.tar.gz"))
    assert len(stored) == 1 and stat.S_IMODE(stored[0].stat().st_mode) == 0o600
    assert Path(f"{stored[0]}.seal").read_text().startswith("cunho-backup-seal 1 "), "the seal is kept beside it"
    assert stored[0].name[len("backup-") :].count("T") == 1, "named by its moment, not its day"
    with tarfile.open(fileobj=io.BytesIO(stored[0].read_bytes())) as archive:
        names = sorted(member.name for member in archive.getmembers() if member.isfile())
        counters = archive.extractfile("backup/counters.json")
        assert counters is not None and b"started" in counters.read()
    assert names == [
        "backup/config/compose.yaml",
        "backup/config/pilot-root.pem",
        "backup/counters.json",
        "backup/data/applied.json",
        "backup/data/keys/master",
        "backup/data/operator.log",
        "backup/parties/alertsys.json",
        "backup/parties/cantina.json",
        "backup/parties/roots.pem",
    ], "and not the store of sessions and verdicts"
    # A second backup the same day (after a key rotation, a certificate load, a till) is stored beside the first.
    time.sleep(1.1)
    run("backup.sh", env)
    assert len(list(backups.glob("backup-*.tar.gz"))) == 2

    # The whole secrets folder named by mistake: the node key would be in it, under whatever name. Nothing is sent.
    wrong = run("backup.sh", env | {"CUNHO_CONFIG": f"{secrets} {compose}"}, code=1)
    assert "would hold a copy of" in wrong.stderr and "node.key" in wrong.stderr
    # ... and a copy of it under another name, in a folder that is backed up anyway.
    (parties / "notes.txt").write_bytes((secrets / "node.key").read_bytes())
    assert "would hold a copy of" in run("backup.sh", env, code=1).stderr
    (parties / "notes.txt").unlink()
    # Without the list of what must never leave, no backup is made at all.
    assert (
        "must never be in a backup"
        in run("backup.sh", {k: v for k, v in env.items() if k != "CUNHO_NEVER"}, code=1).stderr
    )
    # Counters that are an error message, or nothing; two settings of one name; a wildcard, which is no name.
    for export in ("echo Error: no such container", "true"):
        assert "not exported" in run("backup.sh", env | {"CUNHO_EXPORT": export}, code=1).stderr
    twice = env | {"CUNHO_CONFIG": f"{compose} {compose}"}
    assert "two things called compose.yaml" in run("backup.sh", twice, code=1).stderr
    run("backup.sh", env | {"CUNHO_CONFIG": f"{secrets}/*"}, code=1)
    assert len(list(backups.glob("backup-*.tar.gz"))) == 2, "none of those sent anything"


def test_the_node_s_key_appends_and_stores_and_does_nothing_else(tmp_path: Path) -> None:
    second = tmp_path / "second"

    def ask(request: str, sent: bytes = b"x\n") -> subprocess.CompletedProcess[bytes]:
        env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": request, "CUNHO_RECEIVE_FREE_MB": "0"}
        return subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=sent, capture_output=True)

    archive = b"an archive"
    digest = hashlib.sha256(archive).hexdigest()
    assert ask("log 2").returncode == 0
    assert ask(f"backup 2026-11-24T032000Z {digest}", archive).returncode == 0
    for other in (
        "",
        "log",
        "cat operator.log",
        "log 2; rm -rf /",
        "log 2 extra",
        "log -1",
        "log 0",
        "log 08",
        "seen 1",
        "seen; id",
        " seen",
        "backup",
        "backup 2026-11-24",
        f"backup ../../etc/passwd {digest}",
        f"backup 2026-11-24T032000Z {digest}; id",
        f"backup 2026-11-24T032000Z.tar.gz {digest}",
        "scp -t .",
        "rsync --server .",
    ):
        refused = ask(other)
        assert refused.returncode == 1 and b"nothing else" in refused.stderr, other
    # A connection cut half way: fewer bytes than were announced, or an archive that is not the one announced.
    assert b"nothing was appended" in ask("log 10", b"half a li").stderr
    cut = ask(f"backup 2026-11-24T032100Z {digest}", archive[:4])
    assert cut.returncode == 1 and b"nothing was stored" in cut.stderr
    # The same moment twice: the one that is here stays.
    again = ask(f"backup 2026-11-24T032000Z {hashlib.sha256(b'another').hexdigest()}", b"another")
    assert again.returncode == 1 and b"already here" in again.stderr
    assert sorted(path.name for path in (second / "backups").iterdir()) == ["backup-2026-11-24T032000Z.tar.gz"]
    assert (second / "operator.log").read_bytes() == b"x\n"
    assert (second / "backups" / "backup-2026-11-24T032000Z.tar.gz").read_bytes() == archive
    assert not [path for path in second.rglob(".*")], "and no half-written file is left behind"
    # The one word of a log copy that had nothing new: the mark's age, and nothing of what is sent with it.
    os.utime(second / "log.seen", (1, 1))
    assert ask("seen", b"whatever is sent").returncode == 0
    assert (second / "log.seen").stat().st_mtime > 1 and (second / "log.seen").read_bytes() == b""
    assert (second / "operator.log").read_bytes() == b"x\n"
