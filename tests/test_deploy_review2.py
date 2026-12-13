"""What the second review of the ops fixes found, held by behaviour.

Every test here runs on Linux as it runs on a Mac: scripts are run as files, through their own first line, by the
kernel (never `bash script` or `python -I -S hook`); nothing depends on BSD behaviour. What needs root, systemd, PAM,
iptables or chattr is not run here: each such check is a row of docs/VERIFIER-OPERATIONS.md section 7.2 instead."""

from __future__ import annotations

import calendar
import fcntl
import importlib.util
import io
import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from tests.test_deploy_ops import installed_hook
from tests.test_deploy_pilot import (
    CHANNELS,
    PILOT,
    host,
    host_files,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    node_environ,
    node_with_secrets,
    released,
    restore_env,
    run,
    stand_ins,
    tag_repo,
)

# --- N-H1: the hook, as the kernel runs it, and host-check running it -------------------------------------------


def test_the_hook_s_dry_run_reads_everything_and_sends_nothing(tmp_path: Path) -> None:
    etc, lib = tmp_path / "etc" / "cunho", tmp_path / "lib"
    marks = tmp_path / "marks"
    for folder in (etc, lib, marks):
        folder.mkdir(parents=True)
    (etc / "host-role").write_text("node\n")
    (etc / "login-alerts.json").write_text(json.dumps(CHANNELS))
    (etc / "login-mark-dir").write_text(f"{marks}\n")
    (lib / "alert-line.py").write_bytes((PILOT / "alert-line.py").read_bytes())
    hook = installed_hook(tmp_path, etc, lib)
    said = subprocess.run([str(hook), "--dry-run"], env={}, capture_output=True, text=True, timeout=30)
    assert said.returncode == 0, said.stderr
    assert re.search(r"^would send: node: admin_login at \S+Z$", said.stdout, re.M)
    assert "channels: two, at different providers" in said.stdout and f"mark: {marks}/admin-login" in said.stdout
    assert not any(marks.iterdir()) and not (tmp_path / "spool").exists(), "no mark, nothing sent or kept"
    (etc / "login-alerts.json").write_text("[]")
    broken = subprocess.run([str(hook), "--dry-run"], env={}, capture_output=True, text=True, timeout=30)
    assert broken.returncode == 1 and "channels: NOT usable" in broken.stdout


def test_host_check_runs_the_hook_and_fails_when_it_cannot_run(tmp_path: Path) -> None:
    """N-H1: host-check looked at the PAM line and the file modes, never at whether the hook runs."""
    files = host_files(tmp_path)
    good = host(tmp_path, files=files)
    assert good.returncode == 0 and "login: the hook runs, and would send 'node: admin_login at ...'" in good.stdout
    hook = Path(files["HOST_CHECK_SBIN"]) / "cunho-login-alert"
    hook.write_text("#!/usr/bin/python3 -Q nonsense\n" + hook.read_text().split("\n", 1)[1])
    bad = host(tmp_path, files=files)
    assert bad.returncode == 1 and "the hook does not run as PAM would run it" in bad.stdout


# --- N-H2: no root script runs from anything but the verified tag -----------------------------------------------


def node_for_deploy(tmp_path: Path) -> tuple[dict[str, str], Path]:
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    from cunho_verifier import cli

    assert cli.main(["init"], io.StringIO(), node_environ(node)) == 0
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    (node / "release").write_text("current=v1\nprevious=\n")
    return stand_ins(tmp_path, node) | {"PILOT_SRC": str(tag_repo(tmp_path))}, node


def test_root_scripts_refuse_a_tree_that_is_not_exactly_the_verified_tag(tmp_path: Path) -> None:
    env, _ = node_for_deploy(tmp_path)
    restart = [str(released(env) / "deploy.sh"), "restart"]
    run(restart, env)
    assert "the deploy mark is there as it starts" in (tmp_path / "stub.log").read_text()
    # A file the tag does not have, in the clone: nothing runs.
    (released(env) / "extra.sh").write_text("echo planted\n")
    assert "has changes or files the tag v1 does not have" in run(restart, env, 1).stderr
    (released(env) / "extra.sh").unlink()
    # A changed script.
    with (released(env) / "common.sh").open("a") as script:
        script.write("# changed\n")
    assert "has changes" in run(restart, env, 1).stderr
    subprocess.run(["git", "-C", env["PILOT_SRC"], "checkout", "-q", "--", "."], check=True)
    # The same scripts run from anywhere but the verified clone (this repository's own working tree).
    assert "not from the verified clone" in run([str(PILOT / "deploy.sh"), "restart"], env, 1).stderr
    # HEAD moved off the tag.
    git = ["git", "-C", env["PILOT_SRC"], "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "after the tag"], check=True)
    assert "is not the verified tag v1" in run(restart, env, 1).stderr
    # A tag the pinned key did not sign.
    subprocess.run([*git, "checkout", "-q", "--detach", "v1"], check=True)
    assert "not by the release key" in run(restart, env | {"STUB_SIGNER": "F" * 40}, 1).stderr


def test_a_release_installs_the_host_side_from_the_verified_tree_and_says_what_changed(tmp_path: Path) -> None:
    """N-M3: a fixed host script never reached an installed node by the documented release."""
    env, node = node_for_deploy(tmp_path)
    (node / "release").write_text("current=v0\nprevious=\n")
    first = run([str(released(env) / "deploy.sh"), "release", "v1"], env)
    hook = Path(env["PILOT_HOST_ROOT"]) / "usr" / "local" / "sbin" / "cunho-login-alert"
    assert "host files changed:" in first.stdout and str(hook) in first.stdout
    assert hook.read_bytes() == (released(env) / "login-alert.py").read_bytes()
    assert os.access(hook, os.X_OK)
    again = run([str(released(env) / "deploy.sh"), "host"], env)
    assert "host files: none changed" in again.stdout
    # Trial 1, finding 2: Ubuntu 24.04's own pam_env line takes the user's environment; the install takes that option
    # out (once: the second run changes nothing), keeping the rest of the line and the file.
    pam = Path(env["PILOT_HOST_ROOT"]) / "etc" / "pam.d" / "sshd"
    stock = "session    required     pam_env.so user_readenv=1 envfile=/etc/default/locale\n"
    pam.write_text("@include common-auth\n" + stock + pam.read_text())
    mended = run([str(released(env) / "deploy.sh"), "host"], env)
    assert "user_readenv=1 taken out" in mended.stdout
    text = pam.read_text()
    assert "session    required     pam_env.so envfile=/etc/default/locale\n" in text and "user_readenv" not in text
    assert text.count("cunho-login-alert") == 1 and not list(pam.parent.glob("sshd.*"))
    assert "user_readenv" not in run([str(released(env) / "deploy.sh"), "host"], env).stdout


# --- N-M1: no backup a restore would refuse -----------------------------------------------------------------------


def test_a_backup_a_restore_would_refuse_is_never_sent(tmp_path: Path) -> None:
    second, _, old, env = made_backup(tmp_path)
    before = sorted((second / "backups").glob("backup-*.tar.gz"))
    for planted in (".cantina.json.swp", "cantina.json~"):
        (old / "parties" / planted).write_text("x")
        refused = run([str(PILOT / "backup.sh")], env, 1)
        assert repr(planted) in refused.stderr and "not a name a restore takes" in refused.stderr
        (old / "parties" / planted).unlink()
    (old / "parties" / "acme").mkdir()
    (old / "parties" / "acme" / "root.pem").write_text("PEM")
    assert "a folder inside a folder" in run([str(PILOT / "backup.sh")], env, 1).stderr
    (old / "parties" / "acme" / "root.pem").unlink()
    (old / "parties" / "acme").rmdir()
    # A seal the check refuses (as a container that was taken over could make): nothing goes.
    time.sleep(1.1)
    forger = tmp_path / "forged-seal"
    forger.write_text(f'#!/usr/bin/env bash\nprintf \'cunho-backup-seal 1 %s %s {"0" * 64}\\n\' "$1" "$2"\n')
    forger.chmod(0o755)
    bad_seal = env | {"CUNHO_SEAL": str(forger)}
    assert "a restore would refuse this archive" in run([str(PILOT / "backup.sh")], bad_seal, 1).stderr
    assert sorted((second / "backups").glob("backup-*.tar.gz")) == before


# --- N-M2: restore --not-after ------------------------------------------------------------------------------------


def test_a_restore_after_a_compromise_takes_nothing_sealed_after_the_moment_given(tmp_path: Path) -> None:
    second, k0, _, env = made_backup(tmp_path)
    first = next((second / "backups").glob("backup-*.tar.gz"))
    time.sleep(1.1)
    run([str(PILOT / "backup.sh")], env)
    later = max((second / "backups").glob("backup-*.tar.gz"))
    assert later != first
    moment = first.name[len("backup-") : -len(".tar.gz")]
    # (Its arrival on the second host, which fetch.sh get keeps as the file's time: the very second it was sealed.)
    arrived = calendar.timegm(time.strptime(moment, "%Y-%m-%dT%H%M%SZ"))
    os.utime(first, (arrived, arrived))
    renv, _ = restore_env(tmp_path, k0)
    taken = run([str(released(renv) / "restore.sh"), "--not-after", moment, str(second / "backups"), "v1"], renv, 3)
    assert f"{later.name}: sealed at" in taken.stdout and "after --not-after" in taken.stdout
    assert f"the archive: {first.name}" in taken.stdout
    # Final attack M3: the seal's moment is the sender's to choose; an archive that ARRIVED after the bound is not
    # taken, whatever moment its seal says.
    os.utime(first, (arrived + 3600, arrived + 3600))
    renv, _ = restore_env(tmp_path / "again", k0)  # (a new node, the same archives)
    late = run([str(released(renv) / "restore.sh"), "--not-after", moment, str(second / "backups"), "v1"], renv, 1)
    assert f"{first.name}: arrived on the second host at" in late.stdout and "after --not-after" in late.stdout
    assert (
        "--not-after takes a moment"
        in run(
            [str(released(renv) / "restore.sh"), "--not-after", "yesterday", str(second / "backups"), "v1"], renv, 1
        ).stderr
    )


# --- N-L2: the receiver's lock is waited for, not for ever --------------------------------------------------------


def test_a_request_that_holds_the_lock_does_not_hold_every_later_one(tmp_path: Path) -> None:
    second = tmp_path / "second"
    (second / "backups").mkdir(parents=True)
    with (second / "receive-backup.lock").open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        env = {"PATH": os.environ["PATH"], "CUNHO_RECEIVE_LOCK_WAIT": "1",
               "SSH_ORIGINAL_COMMAND": f"backup 2026-11-24T030000Z {'0' * 64}"}  # fmt: skip
        began = time.monotonic()
        refused = subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=b"x", capture_output=True)
        assert refused.returncode == 1 and b"has held receive-backup.lock" in refused.stderr
        assert time.monotonic() - began < 30


# --- N-L4, N-L8 ---------------------------------------------------------------------------------------------------


def test_the_daily_run_empties_the_login_records_the_distribution_keeps(tmp_path: Path) -> None:
    data, var_log, bin_ = tmp_path / "data", tmp_path / "var-log", tmp_path / "bin"
    for folder in (data, var_log, bin_):
        folder.mkdir()
    (data / "operator.log").write_text("")
    (var_log / "lastlog").write_bytes(b"\0" * 292 + b"203.0.113.9")
    lastlog2 = tmp_path / "lastlog2.db"
    lastlog2.write_bytes(b"SQLite format 3\0")
    asked = tmp_path / "asked"
    for name, body in (("journalctl", "exit 0"), ("wtmpdb", f'echo "$*" >> {asked}')):
        (bin_ / name).write_text(f"#!/usr/bin/env bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}", "CUNHO_DATA": str(data), "CUNHO_VAR_LOG": str(var_log),
           "CUNHO_LASTLOG2": str(lastlog2)}  # fmt: skip
    subprocess.run([str(PILOT / "log-retention.sh")], env=env, check=True, capture_output=True)
    assert (var_log / "lastlog").read_bytes() == b"" and not lastlog2.exists()
    assert asked.read_text().strip() == "rotate -d 30"


def test_a_tail_of_a_file_that_grows_while_it_is_read_is_no_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    capsysbinary: pytest.CaptureFixture[bytes]) -> None:  # fmt: skip  # noqa: E501
    """N-L8: the tail read to the end under a limit of COUNT bytes, so a line appended meanwhile made it fail."""
    spec = importlib.util.spec_from_file_location("hostfiles_under_test", PILOT / "hostfiles.py")
    assert spec is not None and spec.loader is not None
    hostfiles = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hostfiles)
    folder = tmp_path / "copy"
    folder.mkdir()
    log = folder / "operator.log"
    log.write_bytes(b"a" * 100 + b"\n" + b"b" * 50 + b"\n")
    real_read = os.read
    grew: list[int] = []

    def growing(fd: int, size: int) -> bytes:
        if not grew:
            with log.open("ab") as more:
                more.write(b"c" * 200 + b"\n")
            grew.append(True)
        return real_read(fd, size)

    monkeypatch.setattr(hostfiles.os, "read", growing)
    assert hostfiles.main(["tail", "--in", str(folder), "operator.log", "60"]) == 0
    assert capsysbinary.readouterr().out == b"a" * 8 + b"\n" + b"b" * 50 + b"\n"


# --- N-L6, N-L7, N-L3 ---------------------------------------------------------------------------------------------


def test_what_the_container_says_reaches_the_terminal_without_control_characters(tmp_path: Path) -> None:
    env, _ = node_for_deploy(tmp_path)
    said = run([str(released(env) / "deploy.sh"), "restart"], env | {"STUB_READY": "200 {\x1b[2K\x1b[1A}"})
    assert "\x1b" not in said.stdout and "ready: 200 {?[2K?[1A}" in said.stdout


def test_egress_puts_every_rule_in_place_and_host_check_wants_the_jump_first(tmp_path: Path) -> None:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("iptables", "ip6tables"):
        (bin_ / tool).write_text(
            f'#!/usr/bin/env bash\n[[ "$1" == -C ]] && exit 1\necho "{tool} $*" >> {tmp_path / "rules"}\n'
        )
        (bin_ / tool).chmod(0o755)
    subprocess.run([str(PILOT / "egress.sh")], env={"PATH": f"{bin_}:{os.environ['PATH']}"}, check=True,
                   capture_output=True)  # fmt: skip
    rules = (tmp_path / "rules").read_text()
    for wanted in ("iptables -I DOCKER-USER 1 -i br-pilot+ -d 169.254.0.0/16 -j DROP",
                   "ip6tables -I DOCKER-USER 1 -i br-pilot+ -d fd20:ce::254/128 -j DROP",
                   "ip6tables -I DOCKER-USER 1 -i br-pilot+ -d fd00:ec2::254/128 -j DROP",
                   "iptables -I INPUT 1 -i br-pilot+ -m conntrack --ctstate NEW -j DROP"):  # fmt: skip
        assert wanted in rules, wanted
    unit = (PILOT / "cunho-egress.service").read_text()
    assert "Before=docker.service" in unit and "After=docker.service" not in unit
    late = 'case "$1 $2" in "-S FORWARD") printf -- "-P FORWARD DROP\\n-A FORWARD -j DOCKER-FORWARD\\n-A FORWARD -j DOCKER-USER\\n";; esac; exit 0'  # noqa: E501
    said = host(tmp_path, files=host_files(tmp_path), iptables=late).stdout
    assert "iptables's FORWARD does not jump to DOCKER-USER first" in said


def test_the_second_host_wants_the_receiving_account_locked_in_by_sshd(tmp_path: Path) -> None:
    said = host(tmp_path, "second-host", files=host_files(tmp_path, "second-host"),
                sshd="echo passwordauthentication no; echo kbdinteractiveauthentication no; echo usepam yes").stdout  # fmt: skip  # noqa: E501
    assert "sshd's Match User cunho-recv block lacks" in said and "forcecommand" in said


# --- The application side: the deploy mark, written between stop and start ------------------------------------------


def test_the_deploy_mark_is_written_after_the_old_container_stopped_and_right_before_the_new_one_starts(
    tmp_path: Path,
) -> None:
    env, _ = node_for_deploy(tmp_path)
    run([str(released(env) / "deploy.sh"), "restart"], env)
    log = (tmp_path / "stub.log").read_text()
    assert (
        log.index("compose -f") < log.index(" stop pilot-verifier") < log.index("the deploy mark is there as it starts")
    )
