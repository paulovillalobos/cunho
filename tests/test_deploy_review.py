"""What the independent review of the ops fixes found, held: each test
names the finding it closes. The scripts run here with stand-in commands, as in tests/test_deploy_pilot.py; the
release-key test runs the real gpg when it is on this machine, and is skipped when it is not."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

from cunho_verifier import cli
from tests.test_deploy_ops import HOOK, alert_line, installed_hook
from tests.test_deploy_pilot import (
    CHANNELS,
    PILOT,
    ROOT,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    released,
    restore_env,
    run,
)


def hook_with_recorder(tmp_path: Path, role: str = "second-host", quiet: str = "cunho-recv\n") -> tuple[Path, Path]:
    etc, lib = tmp_path / "etc" / "cunho", tmp_path / "lib"
    etc.mkdir(parents=True)
    lib.mkdir()
    (etc / "host-role").write_text(f"{role}\n")
    (etc / "login-alerts.json").write_text(json.dumps(CHANNELS))
    (etc / "login-quiet").write_text(quiet)
    record = tmp_path / "sent"
    (lib / "alert-line.py").write_text(
        f"import os, sys\nopen({str(record)!r}, 'w').write(repr((sys.argv[1:], dict(os.environ))))\n"
    )
    return installed_hook(tmp_path, etc, lib), record


def recorded(record: Path) -> tuple[list[str], dict[str, str]] | None:
    for _ in range(50):
        if record.exists() and record.read_text():
            found: tuple[list[str], dict[str, str]] = eval(record.read_text())  # noqa: S307 - the stand-in's repr
            return found
        time.sleep(0.1)
    return None


# --- H-1, L-1, and the spool -------------------------------------------------------------------------------------


def test_the_receiving_account_s_sessions_are_never_told(tmp_path: Path) -> None:
    """H-1: the node's timers log in as cunho-recv every minute; those sessions are not admin_login lines. Any other
    account's are, and the account name is still never in the line."""
    hook, record = hook_with_recorder(tmp_path)
    timer = {"PATH": "/usr/bin:/bin", "PAM_TYPE": "open_session", "PAM_USER": "cunho-recv", "PAM_SERVICE": "sshd"}
    subprocess.run([*HOOK, str(hook)], env=timer, timeout=10, check=True)
    time.sleep(0.5)
    assert not record.exists(), "a timer's session is not told"
    subprocess.run([*HOOK, str(hook)], env=timer | {"PAM_USER": "paulo"}, timeout=10, check=True)
    said = recorded(record)
    assert said and said[0][3].startswith("second-host: admin_login at ") and "paulo" not in said[0][3]
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert "session [success=1 default=ignore] pam_succeed_if.so quiet user = cunho-recv" in guide
    assert "echo cunho-recv > /etc/cunho/login-quiet" in guide


def test_the_hook_takes_nothing_from_the_environment_pam_hands_it(tmp_path: Path) -> None:
    """L-1: BASH_ENV ran as root before the shell hook; PATH, LD_PRELOAD and https_proxy reached what it ran."""
    hook, record = hook_with_recorder(tmp_path, role="node", quiet="")
    trap = tmp_path / "trap.sh"
    ran = tmp_path / "trap-ran"
    trap.write_text(f"touch {ran}\n")
    poisoned = {
        "PATH": str(tmp_path / "nowhere"),
        "PAM_TYPE": "open_session",
        "BASH_ENV": str(trap),
        "ENV": str(trap),
        "LD_PRELOAD": "/nowhere/evil.so",
        "PYTHONPATH": str(tmp_path / "evil"),
        "PYTHONSTARTUP": str(trap),
        "https_proxy": "http://203.0.113.9:3128",
    }
    subprocess.run([*HOOK, str(hook)], env=poisoned, timeout=10, check=True)
    said = recorded(record)
    assert said is not None and not ran.exists()
    assert said[1].get("PATH") == "/usr/bin:/bin"
    assert not {"BASH_ENV", "ENV", "LD_PRELOAD", "PYTHONPATH", "https_proxy", "PAM_USER"} & said[1].keys()
    # The hook's own first line, run by the kernel as it runs the hook: Python isolated and without site.
    probe = tmp_path / "flags"
    first = (PILOT / "login-alert.py").read_text().splitlines()[0]
    probe.write_text(first + "\nimport sys\nprint(sys.flags.isolated, sys.flags.no_site)\n")
    probe.chmod(0o755)
    assert subprocess.run([str(probe)], capture_output=True, text=True, check=True).stdout == "1 1\n"
    # The sender's opener has no proxy handler at all (an empty ProxyHandler takes the default one's place), so no
    # https_proxy of the environment is ever used, even when it is set while the module loads.
    os.environ["https_proxy"] = "http://203.0.113.9:3128"
    try:
        sender = alert_line()
    finally:
        del os.environ["https_proxy"]
    assert not any(isinstance(handler, sender.urllib.request.ProxyHandler) for handler in sender.OPENER.handlers)


def test_a_line_a_channel_did_not_take_is_kept_and_sent_again_for_seven_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The coordinator's point 4: a login line is not lost when a channel is down."""
    sender = alert_line()
    channels = tmp_path / "channels.json"
    channels.write_text(json.dumps(CHANNELS))
    spool = tmp_path / "spool"
    taken: list[str] = []

    def second_down(request: object, timeout: float) -> object:
        if "two.example" in request.full_url:  # type: ignore[attr-defined]
            raise OSError("down")
        taken.append(request.full_url)  # type: ignore[attr-defined]
        return type("Answer", (), {"status": 204, "__enter__": lambda self: self, "__exit__": lambda *a: None})()

    monkeypatch.setattr(sender.OPENER, "open", second_down)
    assert sender.main(["--spool", str(spool), str(channels), "node: admin_login at 2026-11-25T10:00:00Z"]) == 1
    kept = sorted(spool.iterdir())
    assert [path.name.split("-")[1] for path in kept] == ["1"], "only the channel that missed it"
    assert kept[0].read_text() == "node: admin_login at 2026-11-25T10:00:00Z"
    assert oct(spool.stat().st_mode & 0o777) == "0o700"
    old = spool / f"{time.time() - 8 * 86400:017.6f}-0-1"
    old.write_text("node: admin_login at 2026-11-17T10:00:00Z")
    assert sender.main(["--retry", str(spool), str(channels)]) == 1, "still down"
    assert not old.exists(), "older than seven days: dropped"
    answer = type("Answer", (), {"status": 204, "__enter__": lambda self: self, "__exit__": lambda *a: None})
    monkeypatch.setattr(sender.OPENER, "open", lambda request, timeout: answer())
    assert sender.main(["--retry", str(spool), str(channels)]) == 0 and not any(spool.iterdir())
    monkeypatch.setattr(sender, "SPOOL_MOST", 3)
    monkeypatch.setattr(sender.OPENER, "open", lambda request, timeout: (_ for _ in ()).throw(OSError("down")))
    for number in range(5):
        sender.main(["--spool", str(spool), str(channels), f"node: admin_login at 2026-11-25T10:00:0{number}Z"])
    assert len(list(spool.iterdir())) <= 3, "bounded"
    retry = (PILOT / "cunho-alert-retry.service").read_text()
    assert "--retry /var/spool/cunho-alerts /etc/cunho/login-alerts.json" in retry
    assert "OnUnitActiveSec=5min" in (PILOT / "cunho-alert-retry.timer").read_text()


def test_a_failed_unit_is_told_by_the_host_itself(tmp_path: Path) -> None:
    """M-4 and review L-5: a refused backup, a failed retention or chattr run was a line in the journal only. The real
    script and the real sender: the channels are names that do not resolve, so the line lands in the spool."""
    root = tmp_path / "root"  # (the script's every path, under the test's own root: never the real system's)
    spool = root / "var/spool/cunho-alerts"
    (root / "etc/cunho").mkdir(parents=True)
    (root / "usr/local/lib/cunho").mkdir(parents=True)
    shutil.copy(PILOT / "alert-line.py", root / "usr/local/lib/cunho/alert-line.py")
    channels = root / "etc/cunho/login-alerts.json"
    channels.write_text(json.dumps([{"url": "https://hooks.one.invalid/x"}, {"url": "https://ntfy.two.invalid/y"}]))
    (root / "etc/cunho/host-role").write_text("node\n")
    script = PILOT / "unit-failed.sh"
    env = {"PATH": os.environ["PATH"], "CUNHO_TEST_ROOT": str(root)}
    subprocess.run([str(script), "cunho-backup.service"], capture_output=True, timeout=60, env=env)
    kept = sorted(spool.iterdir())
    assert len(kept) == 2, "one for each channel that did not take it"
    assert re.fullmatch(r"node: unit_failed cunho-backup.service at \S+Z", kept[0].read_text())
    assert subprocess.run([str(script), "evil; rm -rf /"], env=env).returncode == 2
    # The second host also leaves the probe its mark, in the marks folder login-mark-dir names (under the root).
    (root / "etc/cunho/host-role").write_text("second-host\n")
    (root / "etc/cunho/login-mark-dir").write_text("/var/lib/cunho-marks\n")
    (root / "var/lib/cunho-marks").mkdir(parents=True)
    subprocess.run([str(script), "cunho-immutable.service"], capture_output=True, timeout=60, env=env)
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (root / "var/lib/cunho-marks/unit_failed").read_text())
    for unit in ("cunho-backup.service", "cunho-log-retention.service", "cunho-immutable.service",
                 "cunho-retention-watch.service"):  # fmt: skip
        assert "OnFailure=cunho-failed@%n.service" in (PILOT / unit).read_text(), unit  # (systemd: 7.2)


# --- M-1, M-2: the receiver --------------------------------------------------------------------------------------


def test_requests_sent_together_cannot_pass_the_caps_that_one_at_a_time_cannot(tmp_path: Path) -> None:
    """M-1: ten requests at once, under a per-day cap of 2, were all stored."""
    second = tmp_path / "second"
    started = []
    for number in range(8):
        content = f"archive {number}".encode()
        env = {"PATH": os.environ["PATH"], "CUNHO_RECEIVE_MAX_PER_DAY": "2", "CUNHO_RECEIVE_FREE_MB": "0",
               "SSH_ORIGINAL_COMMAND": f"backup 2026-11-24T03{number:02d}00Z {hashlib.sha256(content).hexdigest()}"}  # fmt: skip  # noqa: E501
        started.append((subprocess.Popen([str(PILOT / "receive.sh"), str(second)], env=env,
                                         stdin=subprocess.PIPE, stderr=subprocess.PIPE), content))  # fmt: skip
    time.sleep(1.0)  # all of them past their start, waiting on the lock or for their bytes
    for process, content in started:  # every one's bytes at once, then the end of each
        assert process.stdin is not None
        process.stdin.write(content)
        process.stdin.close()
    for process, _ in started:
        process.wait(timeout=60)
    stored = list((second / "backups").glob("backup-*.tar.gz"))
    assert len(stored) == 2, [p.name for p in stored]
    assert sum(1 for process, _ in started if process.returncode == 0) == 2
    assert not list((second / "backups").glob(".part.*"))


def test_the_receiver_refuses_a_backups_folder_the_probe_s_group_cannot_read(tmp_path: Path) -> None:
    """M-2: on Linux a new folder takes the creator's group unless its parent is setgid; the probe then could not list
    the archives, and backup_missing never stopped. The guide makes /srv/cunho setgid; the receiver checks."""
    others = [group for group in os.getgroups() if group != os.stat(tmp_path).st_gid]
    if not others:
        pytest.skip("this user is in one group only")
    second = tmp_path / "second"
    (second / "backups").mkdir(parents=True)
    os.chown(second / "backups", -1, others[0])
    env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": "seen"}
    refused = subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, capture_output=True, text=True)
    assert refused.returncode == 1 and "is not of the group of" in refused.stderr
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert "install -d -o cunho-recv -g cunho-probe -m 2750 /srv/cunho" in guide


# --- M-3: the release key ----------------------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg is not on this machine")
def test_only_an_annotated_tag_signed_by_the_pinned_key_is_built(tmp_path: Path) -> None:
    """M-3: any key of root's keyring passed, and a tag named like the object id of a signed tag verified that tag
    while another commit was built. Real git and real gpg, in a keyring of their own."""
    home = Path(tempfile.mkdtemp(prefix="g", dir="/tmp"))  # (a short path: gpg-agent's socket must fit)
    try:
        env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(home), "HOME": str(tmp_path)}
        home.chmod(0o700)

        def gpg(*args: str) -> str:
            return subprocess.run(["gpg", "--batch", "--quiet", *args], env=env, capture_output=True, text=True,
                                  check=True).stdout  # fmt: skip

        fingerprints = []
        for who in ("Release <release@pilot.test>", "Other <other@pilot.test>"):
            gpg("--passphrase", "", "--quick-gen-key", who, "ed25519", "sign", "never")
            listed = gpg("--with-colons", "--fingerprint", who.split("<")[1].rstrip(">"))
            fingerprints.append(next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:")))
        release, other = fingerprints
        src = tmp_path / "src"
        src.mkdir()
        git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "gpg.program=gpg"]

        def commit(message: str) -> str:
            (src / "file").write_text(message)
            subprocess.run([*git, "add", "file"], env=env, check=True)
            subprocess.run([*git, "commit", "-q", "--no-gpg-sign", "-m", message], env=env, check=True)
            return subprocess.run([*git, "rev-parse", "HEAD"], env=env, capture_output=True, text=True).stdout.strip()

        subprocess.run(["git", "init", "-q", str(src)], env=env, check=True)
        good = commit("good")
        subprocess.run([*git, "-c", f"user.signingkey={release}", "tag", "-s", "-m", "v1", "v1"], env=env, check=True)
        object_id = subprocess.run([*git, "rev-parse", "v1"], env=env, capture_output=True, text=True).stdout.strip()
        evil = commit("evil")
        subprocess.run([*git, "-c", f"user.signingkey={other}", "tag", "-s", "-m", "v2", "v2"], env=env, check=True)
        subprocess.run([*git, "tag", "v3"], env=env, check=True)  # lightweight
        subprocess.run([*git, "tag", object_id, evil], env=env, check=True)  # a name that reads as v1's object id
        pinned = tmp_path / "release-key.fpr"
        pinned.write_text(release + "\n")
        env |= {"PILOT_SRC": str(src), "PILOT_RELEASE_FPR": str(pinned), "PILOT_DIR": str(tmp_path / "node")}

        def verify(tag: str) -> subprocess.CompletedProcess[str]:
            script = f'set -euo pipefail; . "{PILOT / "common.sh"}"; verify_release_tag {tag}'
            return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

        passed = verify("v1")
        assert passed.returncode == 0 and passed.stdout.strip() == good, passed.stderr
        assert "not by the release key" in verify("v2").stderr
        assert "not an annotated tag" in verify("v3").stderr
        assert "reads as an object id" in verify(object_id).stderr
        pinned.write_text(other + "\n")
        assert "not by the release key" in verify("v1").stderr, "only the pinned key, not any key of the keyring"
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


# --- M-4, M-5 ----------------------------------------------------------------------------------------------------


def test_the_debounce_units_and_the_daily_cap_are_in_the_files_text(tmp_path: Path) -> None:
    """M-4 and I-4: a backup at every set write met the cap of six a day; a write during a backup started none."""
    assert "Unit=cunho-backup-soon.service" in (PILOT / "cunho-backup.path").read_text()
    soon = (PILOT / "cunho-backup-soon.service").read_text()
    assert "Type=oneshot" in soon and "ExecStart=/bin/sleep 600" in soon
    assert "max_per_day=${CUNHO_RECEIVE_MAX_PER_DAY:-160}" in (PILOT / "receive.sh").read_text()
    assert "cunho-backup-soon.service" in (PILOT / "common.sh").read_text()


def test_junk_archives_under_the_newest_names_hide_nothing_and_the_refusal_does_not_point_at_unsealed(
    tmp_path: Path,
) -> None:
    """M-5: three planted archives with seals under the newest names; the real one older. Every archive is tried, and
    when all that have seals are refused, the message says they may be planted, not to use --unsealed."""
    second, k0, _, _ = made_backup(tmp_path)
    backups = second / "backups"
    real = next(backups.glob("backup-*.tar.gz"))
    from cunho_verifier.custody import Custody

    other = Custody(tmp_path, os.urandom(32)).backup_seal_key()
    for minute in range(3):
        stamp = f"2026-12-31T23{minute:02d}00Z"
        junk = backups / f"backup-{stamp}.tar.gz"
        junk.write_bytes(os.urandom(64))
        Path(f"{junk}.seal").write_text(cli.seal_of(other, stamp, hashlib.sha256(junk.read_bytes()).hexdigest()) + "\n")
    env, node = restore_env(tmp_path, k0)
    taken = run([str(released(env) / "restore.sh"), str(backups), "v1"], env, 3)
    assert f"{real.name}: sealed by this node's key" in taken.stdout
    assert taken.stdout.count("REFUSED") == 3
    only_junk = tmp_path / "junk"
    only_junk.mkdir()
    for path in backups.glob("backup-2026-12-31*"):
        shutil.copy(path, only_junk / path.name)
    env2, _ = restore_env(tmp_path / "again", k0)
    refused = run([str(released(env2) / "restore.sh"), str(only_junk), "v1"], env2, 1)
    assert "none of the 3 archives" in refused.stderr and "may have been planted" in refused.stderr
    assert "--unsealed" not in refused.stderr
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert "find /srv/cunho/backups -name 'backup-*' -mtime -8" in guide and "ls /srv/cunho/backups | tail" not in guide


# --- M-6, M-7 ----------------------------------------------------------------------------------------------------


def test_the_journal_is_the_only_log_and_a_flood_is_bounded(tmp_path: Path) -> None:
    journald = (PILOT / "journald.conf").read_text()
    for setting in ("ForwardToSyslog=no", "ForwardToWall=no", "RateLimitIntervalSec=30s", "RateLimitBurst=1000"):
        assert f"\n{setting}\n" in journald, setting
    rotate = (PILOT / "logrotate-wtmp").read_text()
    assert "\n    su root utmp\n" in rotate, (
        "trial 1, finding 13: the file works read alone (/var/log is root:syslog 775)"
    )
    assert "daily" in rotate and "rotate 30" in rotate and "maxage 30" in rotate
    # The daily run also takes what a syslog daemon left in /var/log (not the journal's own files).
    var_log = tmp_path / "var-log"
    (var_log / "journal").mkdir(parents=True)
    old = [var_log / "syslog.2.gz", var_log / "auth.log.1", var_log / "wtmp.31"]
    keep = [var_log / "journal" / "system.journal", var_log / "syslog.1"]
    for path in old + keep:
        path.write_text("x")
    for path in old + [keep[0]]:
        os.utime(path, (time.time() - 40 * 86400,) * 2)
    data = tmp_path / "data"
    data.mkdir()
    (data / "operator.log").write_text("")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name in ("journalctl", "wtmpdb"):
        (bin_ / name).write_text("#!/usr/bin/env bash\nexit 0\n")
        (bin_ / name).chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}", "CUNHO_DATA": str(data), "CUNHO_VAR_LOG": str(var_log),
           "CUNHO_TEST_ROOT": str(tmp_path / "root")}  # fmt: skip
    subprocess.run([str(PILOT / "log-retention.sh")], env=env, check=True, capture_output=True)
    assert [path.name for path in old if path.exists()] == [] and all(path.exists() for path in keep)


def test_the_compose_file_names_both_bridges_text() -> None:
    """M-7: the rules matched the verifier's subnet only; the proxy left from pilot-edge."""
    compose = (PILOT / "compose.yaml").read_text()
    assert "com.docker.network.bridge.name: br-pilot-edge" in compose
    assert "com.docker.network.bridge.name: br-pilot-in" in compose
    assert len("br-pilot-edge") <= 15, "an interface name has at most 15 characters"


# --- L-2, L-3, L-7, I-1 ------------------------------------------------------------------------------------------


def test_the_log_copy_takes_its_digests_and_its_lines_from_one_read(tmp_path: Path) -> None:
    """L-2: the digest stored was taken after the send, from the file as it then was."""
    data = tmp_path / "data"
    data.mkdir()
    log = data / "operator.log"
    log.write_bytes(b"line one\nline two\nhalf a li")
    out = tmp_path / "out"
    said = subprocess.run(
        ["python3", "-I", str(PILOT / "hostfiles.py"), "chunk", "--in", str(data), "operator.log", "9", "100", str(out)],  # noqa: E501
        capture_output=True, text=True, check=True,
    ).stdout.split()  # fmt: skip
    assert said == [hashlib.sha256(b"line one\n").hexdigest(), hashlib.sha256(b"line one\nline two\n").hexdigest(),
                    "9", "18", "27"]  # fmt: skip
    assert out.read_bytes() == b"line two\n"
    out.unlink()
    short = subprocess.run(
        ["python3", "-I", str(PILOT / "hostfiles.py"), "chunk", "--in", str(data), "operator.log", "99", "100", str(out)],  # noqa: E501
        capture_output=True, text=True, check=True,
    ).stdout.split()  # fmt: skip
    assert short[0] == "short" and short[2] == "0"
    copy = (PILOT / "log-copy.sh").read_text()
    assert "hf chunk operator.log" in copy and "hf digest" not in copy
    assert 'printf \'%s %s\\n\' "$((sent + whole))" "$after" > "$mark.new"' in copy


def test_an_archive_holds_exactly_the_names_a_backup_has(tmp_path: Path) -> None:
    """L-3: any name under data/ was taken (requests.db, watchdog, pid), and party sub-folders."""
    environ = {"VERIFIER_WRAP_KEY_FILE": str(tmp_path / "k0")}
    (tmp_path / "k0").write_bytes(os.urandom(32))
    (tmp_path / "k0").chmod(0o600)
    for name in ("backup/data/requests.db", "backup/data/watchdog", "backup/data/pid", "backup/parties/sub/x.json",
                 "backup/data/keys/sub/master"):  # fmt: skip
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        raw = archive.getvalue()
        out = io.StringIO()
        assert cli.main(["backup", "seal", "2026-11-25T032000Z", hashlib.sha256(raw).hexdigest()], out, environ) == 0
        assert cli.main(["backup", "verify", out.getvalue().strip()], io.StringIO(), environ, io.BytesIO(raw)) == 1, (
            name
        )
    restore = (PILOT / "restore.sh").read_text()
    common = (PILOT / "common.sh").read_text()  # (the check is common.sh's: restore and backup-check share it)
    assert "/data(/applied\\.json|/operator\\.log|/keys(/[A-Za-z0-9][A-Za-z0-9._-]*)?)?" in common
    assert 'archive_members_checked "$copy"' in restore
    assert "unsealed-parties-looked-at" in restore and "revocations-looked-at" in restore


def test_a_pack_has_a_bound_on_entries_and_depth(tmp_path: Path) -> None:
    """I-1: 20,000 empty files made 10 MB of headers; a 1,200-deep tree failed by recursion."""
    data = tmp_path / "data"
    deep = data / "keys"
    for level in range(20):
        deep = deep / f"d{level}"
    deep.mkdir(parents=True)
    said = subprocess.run(["python3", "-I", str(PILOT / "hostfiles.py"), "pack", "--in", str(data), "k=keys"],
                          capture_output=True)  # fmt: skip
    assert said.returncode == 1 and b"levels" in said.stderr


# --- New from the application side: the boot mark; and the small ones ---------------------------------------------


def test_each_boot_leaves_a_new_boot_mark_before_docker(tmp_path: Path) -> None:
    marks = tmp_path / "marks"
    marks.mkdir()
    subprocess.run([str(PILOT / "boot-mark.sh"), str(marks)], check=True)
    first = (marks / "host-boot").read_text()
    subprocess.run([str(PILOT / "boot-mark.sh"), str(marks)], check=True)
    second = (marks / "host-boot").read_text()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", first) and first.split()[0] != second.split()[0]
    assert sorted(path.name for path in marks.iterdir()) == ["host-boot"]
    (tmp_path / "link").symlink_to(marks)
    assert subprocess.run([str(PILOT / "boot-mark.sh"), str(tmp_path / "link")], capture_output=True).returncode == 1
    unit = (PILOT / "cunho-boot-mark.service").read_text()
    assert "Before=docker.service" in unit and "ExecStart=/usr/local/sbin/cunho-boot-mark /srv/pilot/marks" in unit
    assert "VERIFIER_HOST_BOOT_MARK: /run/marks/host-boot" in (PILOT / "compose.yaml").read_text()


def test_the_small_ones_are_in_the_scripts_text() -> None:
    deploy = (PILOT / "deploy.sh").read_text()
    # L-4: the API host's readiness body is filtered like every other line of status.
    assert """$(ready_of "$(api_host)" 2>&1 | printable || true)""" in deploy
    # I-5: the monthly check runs in a container of its own, not in the running one.
    verify = deploy[deploy.index("backup-verify)") : deploy.index(";;", deploy.index("backup-verify)"))]
    assert "docker run --rm -i --label" in verify and "--network none --read-only" in verify
    assert "\n  verifier backup verify" not in verify
    # I-6: a rollback that is not ready points at put-back.
    assert 'say "  $0 put-back $old' in deploy
    # L-8: the restore asks for a synchronised clock and checks the tag before it takes a file from it.
    restore = (PILOT / "restore.sh").read_text()
    assert "need_synced_clock" in restore
    assert restore.index('verify_release_tag "$tag"') < restore.index("from_tag compose.yaml")
    # I-3: the immutable attributes are set on what find -type f found, never through a link.
    assert 'find "$dir" -maxdepth 1 -type f -name operator.log' in (PILOT / "cunho-immutable.sh").read_text()
    # L-5: the old deploy mark in the data folder is gone.
    assert "data/deploy" not in (PILOT / "common.sh").read_text()


def test_a_watchdog_exit_is_noted_in_root_s_marks_folder(tmp_path: Path) -> None:
    """The coordinator's point 4: the watchdog's note was a file the process itself writes."""
    marks, bin_ = tmp_path / "marks", tmp_path / "bin"
    marks.mkdir()
    bin_.mkdir()
    (bin_ / "docker").write_text('#!/usr/bin/env bash\necho "$*" > "$STUB_ARGS"\nprintf "0\\n137\\n70\\n"\n')
    (bin_ / "docker").chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}", "STUB_ARGS": str(tmp_path / "args")}
    said = subprocess.run([str(PILOT / "watchdog-mark.sh"), str(marks)], env=env, capture_output=True, text=True)
    assert said.returncode == 0 and said.stdout.count("exit 70") == 1
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (marks / "watchdog").read_text())
    assert sorted(path.name for path in marks.iterdir()) == ["watchdog"]
    asked = (tmp_path / "args").read_text()
    assert "--filter event=die" in asked and "label=com.docker.compose.service=pilot-verifier" in asked
    assert "Restart=always" in (PILOT / "cunho-watchdog-mark.service").read_text()
