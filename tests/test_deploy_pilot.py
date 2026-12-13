"""The pilot node's scripts (deploy/pilot), run here with stand-in commands for docker, id, chown, systemctl and the
rest, and held to what the pentest of the deployment scripts found.

Each test names the finding it closes. The stand-ins log what they were asked; `docker ... python -m cunho_verifier`
runs the real command line of this repository, so a seal is made and checked as on the node."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cunho_verifier import applied as sets
from cunho_verifier import cli
from cunho_verifier.custody import Custody
from tests.engine.helpers import certificate

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "deploy" / "pilot"
ME = os.getuid()

# --- No test reads or changes the real system ------------------------------------------------------------------------
#
# The scripts under test are the node's and the second host's, which delete, rotate and read system paths as root.
# Run as a user they take every such path under CUNHO_TEST_ROOT (or /nonexistent-cunho); and every test of this file
# and of the deploy tests that import `no_real_system` runs with a guard first on PATH:
# - the system's own commands (journalctl, systemctl, apt, dpkg, sshd, iptables, wtmpdb, docker, ssh, ...) are not
#   run: a test gives its own stand-in, first on PATH, or the call is a violation;
# - find, rm, mv, cp, chmod, mkdir, touch, ln and the rest that change files refuse any path outside the temporary
#   folders and this repository (and /nonexistent-cunho, where a user's run of a script points), and say so;
# - each violation is written down, and the test that caused it fails, whatever the script did with the refusal.
# What the guard does NOT see: the shell's own redirections (`> file`, `: > file`, `cat > file`), and the writes of
# Python (hostfiles.py, login-alert.py, alert-line.py) or of any program that opens files itself. For those, the
# second line of defence is in the scripts: run as a user, each refuses before it touches anything when one of its
# paths is a real system one (/etc, /usr, /srv, /run, /proc, /boot, /root, /var/log, /var/lib, /var/spool,
# /var/cache: `real_refused`), and login-alert.py moves its real folders under /nonexistent-cunho.
# The suite refuses to run as root: a script under test, run as root, ignores the test's folders and acts on the real
# host (the root-only behaviours are the trials of docs/VERIFIER-OPERATIONS.md 7.2, on a rehearsal host, not tests).

FORBIDDEN = (
    "journalctl", "systemctl", "apt", "apt-get", "apt-config", "dpkg", "dpkg-query", "dpkg-reconfigure",
    "unattended-upgrade", "unattended-upgrades", "wtmpdb", "lastlog2", "sshd", "ss", "sysctl", "swapon", "swapoff",
    "iptables", "ip6tables", "iptables-save", "ip6tables-save", "nft", "ufw", "runuser", "su",
    "sudo", "logrotate", "docker", "timedatectl", "hostnamectl", "loginctl", "ssh", "scp", "sftp", "useradd",
    "usermod", "userdel", "groupadd", "chpasswd", "passwd", "mount", "umount", "crontab", "reboot", "shutdown",
    "setfacl", "visudo", "update-grub", "needrestart",
)  # fmt: skip
GUARDED = ("find", "rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "mkdir", "touch", "ln", "install",
           "truncate", "shred", "tee", "tar", "chattr", "lsattr", "sed", "dd")  # fmt: skip
# One guarded command. Each absolute argument, also attached to an option (-C/x, -t/x, -o/x, --target=/x, of=/x):
# refused when it climbs (..), when it is outside the test folders, when its folder resolves (links followed)
# outside them, and, for a command that writes through a link (cp, tee, chmod, ...), when the link points outside.
# sed is judged only with -i (its script may start with a slash), and only on files that exist.
WRAPPER = r"""#!/bin/bash
bad=""
ok() { case "$1" in @PATTERN@) return 0 ;; esac; return 1; }
judge() {
  local p="$1" d t
  case "$p/" in */../*) bad="$bad $p(climbs)"; return ;; esac
  ok "$p" || { bad="$bad $p"; return; }
  d="$(cd -P -- "$(dirname -- "$p")" 2>/dev/null && pwd -P)" || return 0
  [[ "$d" == / ]] || ok "$d" || { bad="$bad $p(in $d)"; return; }
  if [[ @FOLLOWS@ == yes && -L "$p" ]]; then
    t="$(readlink -- "$p")"
    [[ "$t" == /* ]] || t="$d/$t"
    case "$t/" in */../*) bad="$bad $p(->$t)"; return ;; esac
    ok "$t" || bad="$bad $p(->$t)"
  fi
}
ok "$PWD" || bad=" (in $PWD)"
writes=yes
if [[ @NAME@ == sed ]]; then
  writes=no
  for a in "$@"; do case "$a" in -i* | --in-place*) writes=yes ;; esac; done
fi
for a in "$@"; do
  p="$a"
  case "$p" in
    --*=*) p="${p#*=}" ;;
    if=* | of=*) p="${p#*=}" ;;
    -[A-Za-z]/*) p="${p#-?}" ;;
  esac
  case "$p" in
    /*)
      if [[ @NAME@ != sed ]]; then judge "$p"; elif [[ $writes == yes && -e "$p" ]]; then judge "$p"; fi ;;
  esac
done
if [[ -n "$bad" ]]; then
  printf "%s %s\n" @NAME@ "$bad" >> "@RECORD@"
  echo "@NAME@: refused under test, a path outside the test folders:$bad" >&2
  exit 97
fi
exec "@REAL@" "$@"
"""
_GUARD: dict[str, Path] = {}


def _guard(basetemp: Path) -> tuple[Path, Path]:
    """The guard folder (made once per run) and its record of violations."""
    if "bin" not in _GUARD:
        import tempfile

        folder = Path(tempfile.mkdtemp(prefix="cunho-guard-")).resolve()
        bin_, forbid, record = folder / "bin", folder / "forbidden", folder / "violations"
        bin_.mkdir()
        forbid.mkdir()
        record.touch()
        allowed: set[str] = {"/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/dev", str(ROOT),
                             "/nonexistent-cunho", str(folder)}  # fmt: skip
        for place in (tempfile.gettempdir(), str(basetemp), str(basetemp.parent)):
            allowed |= {place, os.path.realpath(place)}
        pattern = "|".join(f'"{place}"|"{place}"/*' for place in sorted(allowed))
        rest = os.environ.get("PATH", "")
        for name in GUARDED:
            real = shutil.which(name, path=rest)
            if real is None:
                continue
            follows = "yes" if name not in ("rm", "rmdir", "mv", "ln", "find", "tar", "lsattr") else "no"
            text = (
                WRAPPER.replace("@PATTERN@", pattern)
                .replace("@NAME@", name)
                .replace("@FOLLOWS@", follows)
                .replace("@RECORD@", str(record))
                .replace("@REAL@", real)
            )
            (bin_ / name).write_text(text)
            (bin_ / name).chmod(0o755)
        for name in FORBIDDEN:
            (forbid / name).write_text(
                "#!/bin/bash\n"
                f'printf "%s %s\\n" {name} "the real one, asked: $*" >> "{record}"\n'
                f'echo "{name}: the real system command is not run under test (give the test a stand-in)" >&2\n'
                "exit 97\n"
            )
            (forbid / name).chmod(0o755)
        _GUARD["bin"], _GUARD["forbidden"], _GUARD["record"] = bin_, forbid, record
    return _GUARD["bin"], _GUARD["record"]


@pytest.fixture(autouse=True)
def no_real_system(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every deploy test: never as root, the guard first on PATH, and no violation recorded by the end."""
    if os.geteuid() == 0:
        pytest.exit(
            "the deploy tests do not run as root: run as root, the scripts under test act on the real host's paths "
            "(the root-only behaviours are trials on a rehearsal host, docs/VERIFIER-OPERATIONS.md 7.2)",
            returncode=4,
        )
    bin_, record = _guard(tmp_path_factory.getbasetemp())
    path = os.pathsep.join((str(bin_), str(_GUARD["forbidden"]), os.environ.get("PATH", "")))
    monkeypatch.setenv("PATH", path)
    record.write_text("")
    yield
    said = record.read_text()
    assert said == "", f"a test reached the real system (tests/test_deploy_pilot.py, no_real_system):\n{said}"


def vouch(received: Path, *names: str) -> None:
    """What the node does for each archive it sends, as the second host sees it: a well-formed seal file beside the
    archive (its own moment and the archive's sha256), and the node's log line, carried by the log copy, `backup: sent
    <name> sha256 <digest>`. Every archive of received/backups, or the names given; each file keeps its time."""
    backups = received / "backups"
    chosen = names or tuple(p.name for p in sorted(backups.glob("backup-*.tar.gz")))
    lines = []
    for name in chosen:
        archive = backups / name
        moment = name.removeprefix("backup-").removesuffix(".tar.gz")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        seal = backups / f"{name}.seal"
        when = (seal if seal.exists() else archive).stat().st_mtime
        seal.write_text(f"cunho-backup-seal 1 {moment} {digest} {'0' * 64}\n")
        os.utime(seal, (when, when))
        lines.append(f"2026-01-01T00:00:00Z backup: sent {name} sha256 {digest}\n")
    with (received / "operator.log").open("a") as log:
        log.writelines(lines)


def pinned(received: Path, pin: Path, name: str | None = None) -> dict[str, str]:
    """The operator's pin (backup-pin.sh's one line) of the named archive, or of the newest by arrival, written at
    `pin`, this user's own, 644; and the environment that names it to the second host's scripts."""
    backups = received / "backups"
    chosen = name or max(backups.glob("backup-*.tar.gz"), key=lambda p: p.stat().st_mtime).name
    digest = hashlib.sha256((backups / chosen).read_bytes()).hexdigest()
    pin.parent.mkdir(parents=True, exist_ok=True)
    pin.write_text(f"cunho-backup-pin 1 {chosen} {digest} {int(time.time())}\n")
    pin.chmod(0o644)
    return {"BACKUP_PIN": str(pin)}


def safe_path(tmp_path: Path) -> str:
    """A PATH of the plain tools alone, after the guard: none of the system's own commands (sshd, systemctl, apt,
    unattended-upgrade, ...) is found unless the test gives its stand-in. For host-check.sh, which asks whether
    a command is installed."""
    tools = tmp_path / "plain-tools"
    if not tools.exists():
        tools.mkdir()
        for name in ("bash", "sh", "env", "cat", "grep", "egrep", "sed", "awk", "tr", "head", "tail", "cut", "sort",
                     "uniq", "wc", "xargs", "stat", "date", "od", "basename", "dirname", "readlink", "realpath",
                     "test", "true", "false", "sleep", "id", "comm", "diff", "cmp", "ls", "printf", "expr", "seq",
                     "mktemp", "tac", "paste", "jq", "echo", "getconf", "nl", "fold"):  # fmt: skip
            real = shutil.which(name, path="/usr/bin:/bin")
            if real is not None:
                (tools / name).symlink_to(real)
    return f"{_GUARD['bin']}{os.pathsep}{tools}"


def test_the_guard_refuses_a_real_path_and_a_real_system_command_and_writes_each_down(tmp_path: Path) -> None:
    """Sixteenth task: log-retention.sh under test ran find on the real /var/log (as root it would have deleted
    there). The guard every deploy test runs under: a path outside the test folders is refused and written down,
    and so is a system command the test gave no stand-in for; the test that did it fails (no_real_system)."""
    record = _GUARD["record"]
    inside = tmp_path / "inside"
    ran = subprocess.run(
        ["bash", "-c", f'mkdir -p "{inside}" && touch "{inside}/x" && find "{inside}" -type f && rm "{inside}/x"; '
         'find /etc -maxdepth 0; echo "find $?"; rm -f /etc/cunho-not-there; echo "rm $?"; '
         'mkdir -p --mode=700 /var/lib/cunho-not-there; echo "mkdir $?"; journalctl --rotate; echo "journalctl $?"; '
         "cd / && touch relative-name; echo \"touch $?\""],
        capture_output=True, text=True,
    )  # fmt: skip
    said = record.read_text()
    record.write_text("")  # (written down as it should be: this test does not fail for them)
    assert f"{inside}/x" in ran.stdout, "inside the test's folder, as usual"
    for refused in ("find 97", "rm 97", "mkdir 97", "journalctl 97", "touch 97"):
        assert refused in ran.stdout, (refused, ran.stdout, ran.stderr)
    for line in ("find  /etc", "rm  /etc/cunho-not-there", "mkdir  /var/lib/cunho-not-there", "journalctl the real one",
                 "touch  (in /)"):  # fmt: skip
        assert line in said, (line, said)
    assert not Path("/var/lib/cunho-not-there").exists()
    # Review 12 L6: a climb out of a test folder, an attached option, a folder that is a link outward, a link written
    # through, sed -i and dd: each refused too. (Nothing outside is touched: each is refused before it runs.)
    (tmp_path / "out").symlink_to("/etc")
    (tmp_path / "hosts").symlink_to("/etc/hosts")
    ran = subprocess.run(
        ["bash", "-c",
         f'touch "{tmp_path}/../../../../../../../etc/cunho-not-there"; echo "climb $?"; '
         'tar -C/etc -cf /dev/null hosts; echo "attached $?"; '
         f'touch "{tmp_path}/out/cunho-not-there"; echo "through-folder $?"; '
         f'chmod 600 "{tmp_path}/hosts"; echo "through-link $?"; '
         f'sed -i.bak "s/x/y/" "{tmp_path}/hosts"; echo "sed $?"; '
         'dd if=/dev/null of=/etc/cunho-not-there 2>/dev/null; echo "dd $?"; '
         f'printf "x\\n" > "{tmp_path}/plain"; sed -n "/^x/p" "{tmp_path}/plain" >/dev/null; echo "sed-read $?"'],
        capture_output=True, text=True,
    )  # fmt: skip
    said = record.read_text()
    record.write_text("")
    for refused in ("climb 97", "attached 97", "through-folder 97", "through-link 97", "sed 97", "dd 97"):
        assert refused in ran.stdout, (refused, ran.stdout, ran.stderr, said)
    assert "sed-read 97" not in ran.stdout, "sed without -i writes nothing: a read is not judged"
    assert not Path("/etc/cunho-not-there").exists()


def test_a_user_s_run_of_each_host_script_with_nothing_redirected_stops_before_any_real_path(tmp_path: Path) -> None:
    """Sixteenth task: every root path of the node's and the second host's scripts (/var/log, /var/lib, /etc/cunho,
    /srv/..., the journal) comes from one place; run as a user with nothing redirected, it is under
    /nonexistent-cunho, never the real one, and most scripts stop at their first folder there (review 12 L6: this
    test proves only that; the next one runs each to its end). The guard writes down any path outside the test
    folders, and no_real_system fails the test."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name in ("journalctl", "wtmpdb", "systemctl", "iptables", "ip6tables", "docker"):
        (bin_ / name).write_text("#!/usr/bin/env bash\nexit 0\n")
        (bin_ / name).chmod(0o755)
    received, data = tmp_path / "received", tmp_path / "pilot" / "data"
    for folder in (received / "backups", data, tmp_path / "marks"):
        folder.mkdir(parents=True)
    (data / "operator.log").write_text("")
    env = {"PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}
    runs: list[tuple[list[str], dict[str, str]]] = [
        ([str(PILOT / "log-retention.sh")], {"CUNHO_DATA": str(data)}),
        ([str(PILOT / "retention-watch.sh"), str(received)], {}),
        ([str(PILOT / "second-retention.sh"), str(received)], {}),
        ([str(PILOT / "second-retention.sh")], {}),
        ([str(PILOT / "backups-expire.sh"), "30"], {}),
        ([str(PILOT / "backups-expire.sh"), "30", "--delete"], {}),
        ([str(PILOT / "year-close.sh"), "2025"], {}),
        ([str(PILOT / "cunho-immutable.sh"), str(received)], {}),
        ([str(PILOT / "unit-failed.sh"), "cunho-backup.service"], {}),
        ([str(PILOT / "boot-mark.sh"), str(tmp_path / "marks")], {}),
        ([str(PILOT / "watchdog-mark.sh"), str(tmp_path / "marks")], {}),
        ([str(PILOT / "egress.sh")], {}),
        ([str(PILOT / "receive.sh"), str(received)], {"SSH_ORIGINAL_COMMAND": "hello", "CUNHO_RECEIVE_FREE_MB": "0"}),
        ([sys.executable, "-I", str(PILOT / "login-alert.py")],
         {"PAM_TYPE": "open_session", "PAM_USER": "someone", "PAM_RHOST": "192.0.2.1"}),
    ]  # fmt: skip
    for command, more in runs:
        subprocess.run(command, env=env | more, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    checked = subprocess.run([str(PILOT / "host-check.sh")], env={"PATH": f"{bin_}:{safe_path(tmp_path)}"},
                             capture_output=True, text=True, timeout=60)  # fmt: skip
    assert "DOES NOT" in checked.stdout, "nothing of the real host was read: so nothing holds"
    assert _GUARD["record"].read_text() == ""
    assert not Path("/nonexistent-cunho").exists()


def test_each_host_script_run_to_its_end_under_a_test_root_changes_only_what_is_under_it(tmp_path: Path) -> None:
    """Review 12 L6: with CUNHO_TEST_ROOT naming an empty tree (its folders made as install.sh makes them), each
    daily script runs to its end (exit 0, its marks, state and lines written), and every file created or changed is
    under that tree or the folders the test gave it as arguments: nothing beside, nothing on the real system."""
    root, home, received, pilot = tmp_path / "root", tmp_path / "home", tmp_path / "received", tmp_path / "pilot"
    bin_ = tmp_path / "bin"
    for folder in (bin_, home, received / "backups", pilot / "data", root / "var/log", root / "var/lib/cunho-timers",
                   root / "var/lib/cunho-marks", root / "var/lib/cunho-fetch", root / "usr/local/lib/cunho",
                   root / "etc/cunho"):  # fmt: skip
        folder.mkdir(parents=True)
    for name in ("journalctl", "wtmpdb"):
        (bin_ / name).write_text("#!/usr/bin/env bash\nexit 0\n")
        (bin_ / name).chmod(0o755)
    told = tmp_path / "told"
    lib = root / "usr/local/lib/cunho"
    (lib / "hostfiles.py").write_bytes((PILOT / "hostfiles.py").read_bytes())
    (lib / "alert-line.py").write_text(f"import sys\nopen({str(told)!r}, 'a').write(sys.argv[-1] + '\\n')\n")
    (root / "etc/cunho/login-alerts.json").write_text("[]")
    (root / "etc/cunho/login-mark-dir").write_text("/var/lib/cunho-marks\n")
    (root / "etc/cunho/host-role").write_text("second-host\n")
    settings = root / "etc/cunho/retention.env"
    settings.write_text("BACKUP_DAYS=30\nCLOSED_LOG_DAYS=400\nFETCH_DAYS=1\nBACKUP_KEEP=1\n")
    settings.chmod(0o644)
    old = time.time() - 40 * 86400
    (root / "var/log/syslog.2.gz").write_text("old")
    os.utime(root / "var/log/syslog.2.gz", (old, old))
    fetched = tmp_path / "fetched-long-ago"
    fetched.mkdir()
    (root / "var/lib/cunho-timers/fetched").write_text(f"{int(old)} {fetched}\n")
    (pilot / "data" / "operator.log").write_text("")
    for stamp_, when in (("2026-01-01T000000Z", old), ("2026-11-25T000000Z", time.time())):
        for suffix in (".tar.gz", ".tar.gz.seal"):
            archive = received / "backups" / f"backup-{stamp_}{suffix}"
            archive.write_text("x")
            os.utime(archive, (when, when))
    (received / "operator.log").write_text("")
    (received / "retention.seen").touch()  # the node's last `retained`, long ago: log_retention_missing
    os.utime(received / "retention.seen", (old, old))
    vouch(received)
    # The operator's pin of the newest archive (root's file under the test root): only what came before it goes.
    newest = received / "backups" / "backup-2026-11-25T000000Z.tar.gz"
    pinned = f"cunho-backup-pin 1 {newest.name} {hashlib.sha256(newest.read_bytes()).hexdigest()} {int(time.time())}\n"
    (root / "etc/cunho/backup-pin").write_text(pinned)
    (root / "etc/cunho/backup-pin").chmod(0o644)
    tar = home / "fetch.tar"
    tar.write_text("x")
    who = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
    (root / "var/lib/cunho-fetch/made").write_text(f"{int(old)} {who} {tar}\n")

    def files() -> dict[Path, tuple[int, int]]:
        return {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in tmp_path.rglob("*") if p.is_file()}

    before = files()
    env = {"PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "HOME": str(home), "CUNHO_TEST_ROOT": str(root)}
    for command, more in (
        ([str(PILOT / "log-retention.sh")], {"CUNHO_DATA": str(pilot / "data")}),
        ([str(PILOT / "retention-watch.sh"), str(received)], {}),
        ([str(PILOT / "second-retention.sh"), str(received)], {}),
        ([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], {}),
        ([str(PILOT / "unit-failed.sh"), "cunho-second-retention.service"], {}),
    ):
        ran = subprocess.run(command, env=env | more, capture_output=True, text=True, timeout=60)
        assert ran.returncode == 0, (command, ran.stdout, ran.stderr)
    after = files()
    changed = {p for p in after if before.get(p) != after[p]}
    allowed = (root, received, pilot)
    assert changed and all(any(p.is_relative_to(a) for a in allowed) or p == told for p in changed), changed
    # Each reached its end: what each writes last is there, under the test's root.
    assert not (root / "var/log/syslog.2.gz").exists() and not fetched.exists()
    assert "log-retention:" in (pilot / "data" / "operator.log").read_text()
    assert (root / "var/lib/cunho-marks/log_retention_missing").exists() and (
        root / "var/lib/cunho-marks/unit_failed"
    ).exists()
    assert (root / "var/lib/cunho-retention-watch/second-retention.last").exists()
    assert sorted(p.name for p in (received / "backups").iterdir()) == [
        "backup-2026-11-25T000000Z.tar.gz", "backup-2026-11-25T000000Z.tar.gz.seal"]  # fmt: skip
    assert not tar.exists() and (root / "var/lib/cunho-fetch/made").read_text() == ""
    assert "second-host: unit_failed cunho-second-retention.service" in told.read_text()
    assert not Path("/nonexistent-cunho").exists()


DOCKER = r"""#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$STUB_LOG"
# A command a test makes fail (STUB_FAIL_ON: a piece of its words).
if [[ -n "${STUB_FAIL_ON:-}" && "$*" == *"$STUB_FAIL_ON"* ]]; then echo "failed on purpose" >&2; exit 1; fi
# As the real client does: `compose exec` and `compose run` forward this process's stdin to the container (-i is
# their default), so whatever a script did not close is read here, the lines meant for a loop's next turn included.
# (Kept for what the command itself reads: a log copy given as "-", a sealed archive.)
case " $* " in
  *" compose "*" exec "* | *" compose "*" run "*)
    if [[ " $* " != *" - "* && "$*" != *"--import-backup"* && "$*" != *"backup verify"* ]]; then cat > /dev/null; fi ;;
esac
args=("$@")
for (( i = 0; i < ${#args[@]}; i++ )); do
  if [[ "${args[i]}" == cunho_verifier ]]; then
    printf '   ran: %s\n' "${args[*]:i+1}" >> "$STUB_LOG"
    exec env VERIFIER_DATA="$PILOT_DIR/data" VERIFIER_PARTIES="$PILOT_DIR/parties" \
      VERIFIER_WRAP_KEY_FILE="$PILOT_DIR/secrets/k0" VERIFIER_PILOT_ROOT="$PILOT_DIR/secrets/pilot-root.pem" \
      VERIFIER_TEST_ROOTS="$PILOT_DIR/secrets/test-roots.pem" VERIFIER_ENV=live VERIFIER_DOMAIN=node.test \
      VERIFIER_URL=https://api.node.test PYTHONPATH="$STUB_SRC" "$STUB_PY" -m cunho_verifier "${args[@]:i+1}"
  fi
done
case "$*" in
  "compose version") exit 0 ;;
  *"image inspect"*) exit "${STUB_IMAGE_MISSING:-0}" ;;
  *"info --format"*) echo "$STUB_ROOT" ;;
  *"caddy adapt"*) cat "$STUB_ADAPTED" ;;
  *"config --images"*) echo "caddy:2.11.9@sha256:0c22" ;;
  *"python -c"*) printf '%s\n' "${STUB_READY:-200 {\"ready\": true, \"generation\": 1}}" ;;
  *" stop "*) rm -f "$PILOT_DIR/marks/deploy" ;;
  *" up "*) [[ -f "$PILOT_DIR/marks/deploy" ]] && echo "   the deploy mark is there as it starts" >> "$STUB_LOG"
            exit "${STUB_UP_FAILS:-0}" ;;
  *"build "*) exit "${STUB_BUILD_FAILS:-0}" ;;
esac
exit 0
"""


RELEASE_FPR = "0123456789ABCDEF0123456789ABCDEF01234567"


def stand_ins(tmp_path: Path, node: Path) -> dict[str, str]:
    """A folder of stand-in commands, first on PATH, and the environment the scripts run in."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    scripts = {
        "docker": DOCKER,
        "id": "#!/usr/bin/env bash\necho 0\n",
        "chown": '#!/usr/bin/env bash\nprintf "chown %s\\n" "$*" >> "$STUB_LOG"\n',
        "curl": "#!/usr/bin/env bash\necho 200\n",
        # The free space build_image asks for, whatever this machine has (a test's build is a stand-in's).
        "df": (
            "#!/usr/bin/env bash\n"
            'printf "Filesystem 1024-blocks Used Available Capacity Mounted\\nx 100000000 1 99999999 1%% /\\n"\n'
        ),
    }
    # The commands host-check.sh asks (a release and install.sh run it): the stand-ins of a host where all holds,
    # never this machine's own sshd, sysctl or apt.
    for name in ("sshd", "swapon", "sysctl", "ss", "apt-get", "apt-config", "unattended-upgrade", "findmnt"):
        scripts[name] = f"#!/usr/bin/env bash\n{HOST_OK[name]}\n"
    for name in ("systemctl", "iptables", "ip6tables", "ssh-keygen", "ssh", "gpg", "journalctl", "wtmpdb"):
        scripts[name] = f'#!/usr/bin/env bash\nprintf "{name} %s\\n" "$*" >> "$STUB_LOG"\n'
    # As systemd does: a oneshot that runs is `activating`, which is-active does not count as active. A file
    # $STUB_ROOT/state-<unit> holding N makes `show -p ActiveState` say activating N more times (a backup running).
    scripts["systemctl"] += (
        'if [[ "$1 $2 $3" == "show -p ActiveState" ]]; then\n'
        '  unit="${@: -1}"; f="$STUB_ROOT/state-$unit"\n'
        '  if [[ -f "$f" ]] && (( $(cat "$f") > 0 )); then\n'
        '    echo $(( $(cat "$f") - 1 )) > "$f"; echo activating; exit 0\n'
        "  fi\n"
        '  [[ " ${STUB_ACTIVE-cunho-backup.timer cunho-backup.path cunho-log-copy.timer} " == *" $unit "* ]] '
        "&& echo active || echo inactive; exit 0\n"
        "fi\n"
    )
    # systemctl is-active: the units named in STUB_ACTIVE run (by default the timers and the path unit), no other.
    scripts["systemctl"] += (
        'if [[ "$1" == is-active ]]; then\n'
        '  running=" ${STUB_ACTIVE-cunho-backup.timer cunho-backup.path cunho-log-copy.timer} "\n'
        '  [[ "$running" == *" ${@: -1} "* ]] || exit 3\n'
        "fi\n"
    )
    # git as it is, but for verify-tag, which says the tag is signed by the stand-in release key (STUB_SIGNER). The
    # real check with gpg is test_deploy_ops.py::test_only_an_annotated_tag_signed_by_the_pinned_key_is_built.
    real_git = subprocess.run(["which", "git"], capture_output=True, text=True, check=True).stdout.strip()
    scripts["git"] = (
        "#!/usr/bin/env bash\n"
        'for word in "$@"; do if [[ "$word" == verify-tag ]]; then\n'
        '  printf "[GNUPG:] VALIDSIG X 2026-01-01 0 0 4 0 22 10 00 %s\\n" "${STUB_SIGNER:-}" >&2; exit 0; fi; done\n'
        f'exec "{real_git}" "$@"\n'
    )
    for name, text in scripts.items():
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    (tmp_path / "release-key.fpr").write_text(RELEASE_FPR + "\n")
    # The host's own files (/usr/local, /etc/systemd, /etc/cunho...) go under a folder of the test's.
    host_root = tmp_path / "host"
    (host_root / "etc" / "pam.d").mkdir(parents=True, exist_ok=True)
    (host_root / "etc" / "pam.d" / "sshd").touch()
    return {
        "PILOT_HOST_ROOT": str(host_root),
        "PILOT_RELEASE_FPR": str(tmp_path / "release-key.fpr"),
        "STUB_SIGNER": RELEASE_FPR,
        "PATH": f"{bin_}:{os.environ['PATH']}",
        "PILOT_DIR": str(node),
        "PILOT_OWNER_UID": str(ME),
        "STUB_LOG": str(tmp_path / "stub.log"),
        "STUB_SRC": str(ROOT / "src"),
        "STUB_PY": sys.executable,
        "STUB_ROOT": str(tmp_path),
        "HOME": str(tmp_path),
    }


def run(command: list[str], env: dict[str, str], code: int = 0, given: bytes = b"") -> subprocess.CompletedProcess[str]:
    ran = subprocess.run(command, env=env, input=given.decode(), capture_output=True, text=True, timeout=120)
    assert ran.returncode == code, (command, ran.stdout, ran.stderr)
    return ran


def pem(cert: object) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)  # type: ignore[attr-defined]


def node_with_secrets(folder: Path, k0: bytes) -> Path:
    for name in ("data", "parties", "secrets"):
        (folder / name).mkdir(parents=True, exist_ok=True)
    (folder / "secrets" / "k0").write_bytes(k0)
    (folder / "secrets" / "k0").chmod(0o600)
    (folder / "secrets" / "alerts.json").write_text(json.dumps(CHANNELS))
    root = certificate("FOAAP Pilot Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    other = certificate("FOAAP Test Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    (folder / "secrets" / "pilot-root.pem").write_bytes(pem(root))
    (folder / "secrets" / "test-roots.pem").write_bytes(pem(other))
    return folder


def node_environ(folder: Path) -> dict[str, str]:
    return {
        "VERIFIER_DATA": str(folder / "data"),
        "VERIFIER_PARTIES": str(folder / "parties"),
        "VERIFIER_WRAP_KEY_FILE": str(folder / "secrets" / "k0"),
        "VERIFIER_PILOT_ROOT": str(folder / "secrets" / "pilot-root.pem"),
        "VERIFIER_TEST_ROOTS": str(folder / "secrets" / "test-roots.pem"),
        "VERIFIER_ENV": "live",
        "VERIFIER_DOMAIN": "node.test",
        "VERIFIER_URL": "https://api.node.test",
    }


def second_host(tmp_path: Path) -> tuple[Path, Path]:
    second = tmp_path / "second"
    second.mkdir(exist_ok=True)
    ssh = tmp_path / "ssh-to-second"
    # (The receiver's free-space floor is the second host's disk: here, this machine's, which a test does not judge.)
    ssh.write_text(
        "#!/usr/bin/env bash\n"
        f'SSH_ORIGINAL_COMMAND="$*" CUNHO_RECEIVE_FREE_MB="${{CUNHO_RECEIVE_FREE_MB:-0}}" '
        f'exec bash "{PILOT / "receive.sh"}" "{second}"\n'
    )
    ssh.chmod(0o755)
    return second, ssh


def released(env: dict[str, str]) -> Path:
    """deploy/pilot of the clone the scripts run from (PILOT_SRC, at its verified tag)."""
    return Path(env["PILOT_SRC"]) / "deploy" / "pilot"


def tag_repo(tmp_path: Path, *, with_pilot_dockerfile: bool = True) -> Path:
    """A clone with one tag, v1, whose deploy/pilot holds the files a restore takes from the tag."""
    src = tmp_path / "src"
    # The whole of deploy/pilot, modes kept: the tests run install.sh, restore.sh and deploy.sh from this clone, at
    # its tag, with nothing changed, as the node runs them (require_verified_tree refuses any other tree).
    shutil.copytree(PILOT, src / "deploy" / "pilot", ignore=shutil.ignore_patterns("__pycache__", ".DS_Store"))
    (src / "deploy" / "pilot" / "Dockerfile").unlink()
    if with_pilot_dockerfile:
        (src / "deploy" / "pilot" / "Dockerfile").write_text("FROM scratch\n")
    git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "v1"], check=True)
    subprocess.run([*git, "tag", "-a", "-m", "v1", "--no-sign", "v1"], check=True)
    return src


# --- C1: the seal, made by backup.sh, kept by the receiver, checked by restore.sh -------------------------------


def made_backup(tmp_path: Path) -> tuple[Path, bytes, Path, dict[str, str]]:
    """An old node with a set of two tills, one of which the second host's log copy says was revoked after the
    archive; its backup, sealed, on the second host."""
    k0 = os.urandom(32)
    old = node_with_secrets(tmp_path / "old", k0)
    environ = node_environ(old)
    assert cli.main(["init"], io.StringIO(), environ) == 0
    custody = Custody.open(old / "data", old / "secrets" / "k0")
    applied, _ = sets.read_set(old / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": f"till {n}"} for n in (1, 2)]
    sets.write_set(old / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    (old / "parties" / "cantina.json").write_text("{}")
    second, ssh = second_host(tmp_path)
    seal = f"env {' '.join(f'{k}={v}' for k, v in environ.items())} PYTHONPATH={ROOT / 'src'} {sys.executable} -m cunho_verifier backup seal"  # noqa: E501
    env = {
        "PATH": os.environ["PATH"],
        "CUNHO_DATA": str(old / "data"),
        "CUNHO_PARTIES": str(old / "parties"),
        "CUNHO_NEVER": str(old / "secrets" / "k0"),
        "CUNHO_CONFIG": str(old / "secrets" / "pilot-root.pem"),
        "CUNHO_EXPORT": 'echo {"cantina|2026-11|accepted":7}',
        "CUNHO_SEAL": seal,
        "CUNHO_CHECK": seal.replace("backup seal", "backup verify"),
        "CUNHO_SECOND": str(ssh),
    }
    sent = run([str(PILOT / "backup.sh")], env)
    assert "sealed" in sent.stdout
    return second, k0, old, env


def test_a_backup_goes_with_its_seal_and_the_receiver_keeps_it_beside(tmp_path: Path) -> None:
    second, k0, old, env = made_backup(tmp_path)
    archives = sorted((second / "backups").glob("backup-*.tar.gz"))
    assert len(archives) == 1
    seal = Path(f"{archives[0]}.seal").read_text().split()
    assert seal[:2] == ["cunho-backup-seal", "1"] and seal[3] == hashlib.sha256(archives[0].read_bytes()).hexdigest()
    assert archives[0].name == f"backup-{seal[2]}.tar.gz"
    out = io.StringIO()
    environ = {"VERIFIER_WRAP_KEY_FILE": env["CUNHO_NEVER"]}
    assert cli.main(["backup", "verify", " ".join(seal)], out, environ, io.BytesIO(archives[0].read_bytes())) == 0
    # Without CUNHO_SEAL nothing is made at all.
    unsealed = run([str(PILOT / "backup.sh")], {k: v for k, v in env.items() if k != "CUNHO_SEAL"}, 1)
    assert "no backup is made without a seal" in unsealed.stderr
    # A seal command that answers something else: nothing is sent.
    time.sleep(1.1)
    assert "not this archive's" in run([str(PILOT / "backup.sh")], env | {"CUNHO_SEAL": "echo"}, 1).stderr
    assert len(list((second / "backups").glob("backup-*.tar.gz"))) == 1


def restore_env(tmp_path: Path, k0: bytes) -> tuple[dict[str, str], Path]:
    node = node_with_secrets(tmp_path / "new", k0)
    (node / "data").rmdir()
    (node / "parties").rmdir()
    (node / "Caddyfile").write_text("api.node.test {\n}\nprobe.node.test {\n}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\nVERIFIER_DOMAIN=node.test\n")
    env = stand_ins(tmp_path, node) | {"PILOT_SRC": str(tag_repo(tmp_path))}
    # Step 1 (host-check.sh and the firewall) is the host's own, tested by itself below.
    (node / "restore" / "done").mkdir(parents=True)
    (node / "restore" / "done" / "1-host").touch()
    return env, node


def test_a_restore_takes_the_newest_archive_whose_seal_verifies_and_nothing_of_the_archive_runs(tmp_path: Path) -> None:
    """C1, M1, M5, M6. A forged archive named for the year 9999, one with a seal of another node key, and one whose
    bytes were changed after it was sealed lie beside the real one: only the real one is taken. The compose file is
    the tag's, the archive's config folder is never unpacked, the counters come from the sealed archive, and the
    till revoked after the archive (in the second host's log copy) is revoked again."""
    second, k0, old, _ = made_backup(tmp_path)
    backups = second / "backups"
    real = next(backups.glob("backup-*.tar.gz"))
    evil = io.BytesIO()
    with tarfile.open(fileobj=evil, mode="w:gz") as archive:
        for name, content in (("backup/config/compose.yaml", b"services: {evil: {privileged: true}}"),):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    (backups / "backup-9999-99-99T999999Z.tar.gz").write_bytes(evil.getvalue())
    other_key = Custody(tmp_path, os.urandom(32)).backup_seal_key()
    forged = backups / "backup-2099-01-01T000000Z.tar.gz"
    forged.write_bytes(evil.getvalue())
    Path(f"{forged}.seal").write_text(
        cli.seal_of(other_key, "2099-01-01T000000Z", hashlib.sha256(evil.getvalue()).hexdigest()) + "\n"
    )
    changed = backups / "backup-2026-01-01T000000Z.tar.gz"
    changed.write_bytes(real.read_bytes() + b"\0")
    Path(f"{changed}.seal").write_text(Path(f"{real}.seal").read_text())
    env, node = restore_env(tmp_path, k0)
    restore = [str(released(env) / "restore.sh"), str(backups), "v1"]
    first = run(restore, env, 3)
    assert "YOUR TURN" in first.stderr and "operator.log.second" in first.stderr
    said = first.stdout
    assert "backup-9999-99-99T999999Z.tar.gz: no seal beside it" in said
    assert "backup-2099-01-01T000000Z.tar.gz: REFUSED" in said and "not made under this node key" in said
    assert "backup-2026-01-01T000000Z.tar.gz: REFUSED" in said
    assert f"{real.name}: sealed by this node's key" in said
    assert (node / "compose.yaml").read_bytes() == (PILOT / "compose.yaml").read_bytes(), "the tag's compose file"
    assert not (node / "restore" / "backup" / "config").exists(), "the archive's configuration is never unpacked"
    assert (node / "release").read_text() == "current=v1\nprevious=\n", "the release is the tag, not the archive's"
    applied = json.loads((node / "data" / "applied.json").read_text())
    assert [till["id"] for till in applied["tills"]] == [f"{1:016x}", f"{2:016x}"]
    assert not (node / "data.restoring").exists() and not (node / "parties.restoring").exists()
    from cunho.store import SqliteStore

    assert SqliteStore(node / "data" / "requests.db").get("usage", "cantina|2026-11|accepted") == 7
    assert "counters --import-backup" in (tmp_path / "stub.log").read_text()
    # The second host's copy of the log: one till was revoked after the archive was made.
    copy = (old / "data" / "operator.log").read_text() + f"2026-11-25T09:00:00Z till revoke: {2:016x}; generation 3\n"
    (node / "restore" / "operator.log.second").write_text(copy)
    (node / "restore" / "done" / "10-timers").touch()  # (it installs into /usr/local; install.sh's own)
    looked = run(restore, env, 3)
    assert f"ONLY the copy: {2:016x} cantina/q (till 2)" in looked.stderr, "a till only the copy revokes is shown first"
    (node / "restore" / "revocations-looked-at").touch()
    second_run = run(restore, env, 3)
    assert "point DNS at this node" in second_run.stderr
    applied = json.loads((node / "data" / "applied.json").read_text())
    assert [till["id"] for till in applied["tills"]] == [f"{1:016x}"], "the till revoked since is not a till"
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (node / "marks" / "deploy").read_text()), "the start was announced"
    # The same restore with another source: refused.
    other = run([str(released(env) / "restore.sh"), str(real), "v1"], env, 1)
    assert "begun with other arguments" in other.stderr


def test_a_restore_refuses_every_archive_when_none_is_sealed_and_takes_one_only_when_told(tmp_path: Path) -> None:
    """A backup made before seals existed: refused by default; taken with --unsealed, which names one archive and
    says a WARNING, and still refuses a link inside it."""
    second, k0, _, env = made_backup(tmp_path)
    for seal in (second / "backups").glob("*.seal"):
        seal.unlink()
    renv, node = restore_env(tmp_path, k0)
    refused = run([str(released(renv) / "restore.sh"), str(second / "backups"), "v1"], renv, 1)
    assert "has a seal beside it" in refused.stderr and "--unsealed" in refused.stderr
    assert not (node / "data").exists() and not (node / "restore" / "backup").exists(), "nothing was unpacked"
    assert (
        "--unsealed names one archive"
        in run([str(released(renv) / "restore.sh"), "--unsealed", str(second / "backups"), "v1"], renv, 1).stderr
    )


def test_an_unsealed_archive_stops_with_its_party_files_named_and_goes_on_once_they_were_compared(
    tmp_path: Path,
) -> None:
    """Review 11 M2: a comment line inside the backslash-continued message ended the command there, so the stop came
    without the party files and without the line that says how to go on."""
    second, k0, _, _ = made_backup(tmp_path)
    for seal in (second / "backups").glob("*.seal"):
        seal.unlink()
    archive = next((second / "backups").glob("backup-*.tar.gz"))
    env, node = restore_env(tmp_path, k0)
    stopped = run([str(released(env) / "restore.sh"), "--unsealed", str(archive), "v1"], env, 3)
    assert "the archive is UNSEALED: compare its party files" in stopped.stderr
    parties = sorted(p.relative_to(node / "restore" / "backup").as_posix()
                     for p in (node / "restore" / "backup" / "parties").rglob("*") if p.is_file())  # fmt: skip
    assert parties and all(name in stopped.stderr for name in parties), stopped.stderr
    looked = node / "restore" / "unsealed-parties-looked-at"
    assert f"When they are the same:   touch {looked}" in stopped.stderr.replace(str(node.resolve()), str(node))
    looked.touch()
    command = [str(released(env) / "restore.sh"), "--unsealed", str(archive), "v1"]
    again = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
    assert "the archive is UNSEALED: compare" not in again.stderr and "6-data" in (node / "restore.record").read_text()
    # Final attack L12: an unsealed archive's age is unknown: it stops for the age and log-copy comparison too.
    assert "sealed at an unknown moment (UNSEALED)" in again.stderr + again.stdout, again.stderr
    assert "archive-age-looked-at" in again.stderr


def test_no_comment_line_sits_inside_a_continued_command_of_a_deploy_script() -> None:
    """Review 11 M2: bash ends a command at a comment line, even after a backslash: the rest of the arguments became a
    command of their own. Nor may a backslash be followed by spaces (no continuation at all)."""
    found = []
    for script in sorted((ROOT / "deploy").rglob("*.sh")):
        lines = script.read_text().split("\n")
        for number, line in enumerate(lines, 1):
            if re.search(r"\\[ \t]+$", line):
                found.append(f"{script.name}:{number}: a backslash followed by spaces")
            continued = len(line) - len(line.rstrip("\\"))
            if continued % 2 == 1 and number < len(lines) and lines[number].lstrip().startswith("#"):
                found.append(f"{script.name}:{number + 1}: a comment line after a continued line")
    assert found == []


def test_an_unsealed_archive_with_a_link_inside_is_refused_before_anything_is_unpacked(tmp_path: Path) -> None:
    """The pentest's archive held backup/data/applied.json as a link to the new node's root key."""
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, content in (("backup/data/keys/master", b"w"), ("backup/counters.json", b"{}")):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        link = tarfile.TarInfo("backup/data/applied.json")
        link.type, link.linkname = tarfile.SYMTYPE, "/root/.ssh/id_ed25519"
        tar.addfile(link)
    path = tmp_path / "backup-2026-11-25T032000Z.tar.gz"
    path.write_bytes(archive.getvalue())
    env, node = restore_env(tmp_path, os.urandom(32))
    refused = run([str(released(env) / "restore.sh"), "--unsealed", str(path), "v1"], env, 1)
    assert "neither a file nor a folder" in refused.stderr
    assert "WARNING" in (node / "restore.record").read_text()
    assert not (node / "restore" / "backup").exists() and not (node / "data").exists()


def test_a_restore_cut_short_in_its_data_step_starts_that_step_again(tmp_path: Path) -> None:
    """M5: a copy that failed half way (a full disk) left data/ half made, and the next run said "already holds a
    deployment ... Nothing was touched". Now the data is made beside, and renamed into place as the last act."""
    second, k0, _, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    failing = Path(env["PATH"].split(":")[0]) / "chown"
    failing.write_text(
        '#!/usr/bin/env bash\ncase "$*" in *-R*) echo "chown: No space left on device" >&2; exit 1;; esac\n'
    )
    cut = run([str(released(env) / "restore.sh"), str(second / "backups"), "v1"], env, 1)
    assert "STOPPED by an error" in cut.stderr and "in step 6-data" in cut.stderr
    assert "\\\n" not in cut.stderr and "and run the same command again" in cut.stderr
    assert not (node / "data").exists(), "nothing half made where the data goes"
    failing.write_text("#!/usr/bin/env bash\n")
    again = run([str(released(env) / "restore.sh"), str(second / "backups"), "v1"], env, 3)
    assert "operator.log.second" in again.stderr
    assert (node / "data" / "applied.json").is_file() and not (node / "data.restoring").exists()


def test_the_receiver_refuses_a_moment_ahead_of_its_clock_and_keeps_the_seal(tmp_path: Path) -> None:
    """C1 (c): the stamp 9999-99-99T999999Z was accepted and sorted as the newest."""
    second = tmp_path / "second"

    def ask(request: str, sent: bytes, **more: str) -> subprocess.CompletedProcess[bytes]:
        env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": request, "CUNHO_RECEIVE_FREE_MB": "0", **more}
        return subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=sent, capture_output=True)

    archive = b"an archive"
    digest = hashlib.sha256(archive).hexdigest()
    mac = "ab" * 32
    soon = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(time.time() + 120))
    later = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(time.time() + 3600))
    for impossible in ("9999-99-99T999999Z", "2026-13-01T000000Z", "2026-11-32T000000Z", "2026-11-25T250000Z"):
        assert b"nothing else" in ask(f"backup {impossible} {digest}", archive).stderr
    assert b"ahead of this host's clock" in ask(f"backup {later} {digest} {mac}", archive).stderr
    assert ask(f"backup {soon} {digest} {mac}", archive).returncode == 0
    assert (
        second / "backups" / f"backup-{soon}.tar.gz.seal"
    ).read_text() == f"cunho-backup-seal 1 {soon} {digest} {mac}\n"
    assert stat.S_IMODE((second / "backups").stat().st_mode) in (0o750, 0o2750), "the probe's group reads the dates"
    assert b"nothing else" in ask(f"backup 2026-11-24T032000Z {digest} {mac[:-1]}", archive).stderr


def test_the_receiver_holds_a_quota_and_removes_what_a_killed_connection_left(tmp_path: Path) -> None:
    """M2: any number of requests, under any number of stamps, filled the disk the probe writes to; a connection
    killed hard left a .part file of up to 512 MiB."""
    second = tmp_path / "second"
    (second / "backups").mkdir(parents=True)

    def ask(request: str, sent: bytes, **more: str) -> subprocess.CompletedProcess[bytes]:
        env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": request, "CUNHO_RECEIVE_FREE_MB": "0", **more}
        return subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=sent, capture_output=True)

    stale = second / "backups" / ".part.abcdef"
    stale.write_bytes(b"half")
    os.utime(stale, (time.time() - 7200, time.time() - 7200))
    fresh = second / "backups" / ".part.ghijkl"
    fresh.write_bytes(b"being written")
    for minute in range(3):
        content = f"archive {minute}".encode()
        stamp = f"2026-11-24T03{minute:02d}00Z"
        assert (
            ask(
                f"backup {stamp} {hashlib.sha256(content).hexdigest()}", content, CUNHO_RECEIVE_MAX_PER_DAY="3"
            ).returncode
            == 0
        )
    # Under the lock of its kind no other request can be writing a part: what is there is a killed one's, whatever
    # its age, and goes (review I-2: an hour's age took a slow transfer's part from under it).
    assert not stale.exists() and not fresh.exists()
    content = b"one more"
    over = ask(
        f"backup 2026-11-24T040000Z {hashlib.sha256(content).hexdigest()}", content, CUNHO_RECEIVE_MAX_PER_DAY="3"
    )
    assert over.returncode == 1 and b"in the last 24 hours" in over.stderr
    full = ask(
        f"backup 2026-11-24T040000Z {hashlib.sha256(content).hexdigest()}", content, CUNHO_RECEIVE_MAX_BACKUPS_MB="1"
    )
    assert full.returncode == 1 and b"at their limit" in full.stderr
    floor = ask(
        f"backup 2026-11-24T040000Z {hashlib.sha256(content).hexdigest()}", content, CUNHO_RECEIVE_FREE_MB="999999999"
    )
    assert floor.returncode == 1 and b"nearly full" in floor.stderr
    assert ask("log 2", b"x\n", CUNHO_RECEIVE_FREE_MB="999999999").returncode == 1
    assert ask("log 2", b"x\n", CUNHO_RECEIVE_MAX_LOG_MB="0").returncode == 1
    assert not (second / "operator.log").exists()


@pytest.mark.parametrize(
    "line",
    [
        b"\x1b[1A\x1b[2Kerased\n",
        b"no line end",
        b"a\rb\n",
        b"\xc2\x9b2K\n",
        b"\xff\xfe\n",
        b"bell\x07\n",
        # (final attack L5: format characters and separators, as printable.py replaces them)
        "till ‮till-abc‬\n".encode(),
        "zero​width\n".encode(),
        "a b\n".encode(),
    ],  # fmt: skip
)
def test_the_log_copy_takes_whole_lines_of_printable_text_only(tmp_path: Path, line: bytes) -> None:
    """L4: an escape sequence appended to the copy could erase, on the operator's terminal, the line above it."""
    second = tmp_path / "second"
    env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": f"log {len(line)}"}
    refused = subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=line, capture_output=True)
    assert refused.returncode == 1 and b"printable text" in refused.stderr
    good = "2026-11-25T10:00:00Z note: café, à tarde\ttab\n".encode()
    env["SSH_ORIGINAL_COMMAND"] = f"log {len(good)}"
    assert subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=good).returncode == 0


def test_a_live_client_that_sends_nothing_is_ended_and_the_lock_is_free_again(tmp_path: Path) -> None:
    """Trial 1, finding 9: sshd's ClientAlive ends a dead client only; a live one that sent nothing held the log's lock
    for 400 s (the bound was fifteen minutes). Now a silence of CUNHO_RECEIVE_IDLE seconds ends the request."""
    second = tmp_path / "second"
    line = b"2026-11-25T10:00:00Z note: x\n"
    env = {"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": f"log {len(line)}", "CUNHO_RECEIVE_IDLE": "1"}
    silent = subprocess.Popen([str(PILOT / "receive.sh"), str(second)], env=env, stdin=subprocess.PIPE,
                              stderr=subprocess.PIPE)  # fmt: skip
    started = time.monotonic()
    try:
        assert silent.wait(timeout=20) == 1, "ended by the silence, nothing appended"
    finally:
        silent.kill()
        assert silent.stdin is not None
        silent.stdin.close()
    assert time.monotonic() - started < 15
    assert not (second / "operator.log").exists() or line not in (second / "operator.log").read_bytes()
    took = subprocess.run([str(PILOT / "receive.sh"), str(second)], env=env, input=line, timeout=30)
    assert took.returncode == 0 and (second / "operator.log").read_bytes().endswith(line), "the lock is free again"
    # A slow sender that keeps sending is not cut by the idle limit.
    slow = subprocess.Popen([str(PILOT / "receive.sh"), str(second)], env=env, stdin=subprocess.PIPE)
    assert slow.stdin is not None
    for piece in (line[:10], line[10:]):
        slow.stdin.write(piece)
        slow.stdin.flush()
        time.sleep(0.5)
    slow.stdin.close()
    assert slow.wait(timeout=20) == 0


# --- H1: nothing in the container's folders is followed by root --------------------------------------------------


def test_the_backup_follows_no_link_the_container_planted(tmp_path: Path) -> None:
    """H1: data/applied.json -> /etc/shadow and data/operator.log -> the timer key went into the archive; a link to
    /dev/urandom filled the host's disk."""
    _, _, old, env = made_backup(tmp_path)
    host = tmp_path / "host"
    host.mkdir()
    (host / "shadow").write_text("root:$6$hash:20000::\n")
    log = old / "data" / "operator.log"
    log.unlink()
    log.symlink_to(host / "shadow")
    refused = run([str(PILOT / "backup.sh")], env, 1)
    assert "is a link" in refused.stderr and "nothing was sent" in refused.stderr
    log.unlink()
    os.mkfifo(log)
    assert "not a regular file" in run([str(PILOT / "backup.sh")], env, 1).stderr
    log.unlink()
    keys = old / "data" / "keys"
    (keys / "stolen").symlink_to(host / "shadow")
    assert "is a link" in run([str(PILOT / "backup.sh")], env, 1).stderr
    (keys / "stolen").unlink()
    (old / "parties" / "x.pem").symlink_to(host / "shadow")
    assert "party folder" in run([str(PILOT / "backup.sh")], env, 1).stderr
    (old / "parties" / "x.pem").unlink()
    # Another owner than the folder's: refused (on the node, root's own file planted by nobody else).
    assert "not to" in run([str(PILOT / "backup.sh")], env | {"CUNHO_UID": str(ME + 1)}, 1).stderr
    time.sleep(1.1)
    run([str(PILOT / "backup.sh")], env)


def test_the_log_copy_follows_no_link_and_tells_a_rewritten_log(tmp_path: Path) -> None:
    """H1 (log-copy.sh read a planted link as root every minute) and L6 (a log rewritten in place, of equal length,
    was spliced into the copy without a word)."""
    data, state = tmp_path / "data", tmp_path / "state"
    data.mkdir()
    (data / "applied.json").write_text("{}")
    second, ssh = second_host(tmp_path)
    env = {"PATH": os.environ["PATH"], "CUNHO_DATA": str(data), "CUNHO_STATE": str(state), "CUNHO_SECOND": str(ssh)}
    log = data / "operator.log"
    log.write_text("2026-11-25T10:00:00Z init\n2026-11-25T10:01:00Z till revoke: 0000000000000001; generation 2\n")
    run([str(PILOT / "log-copy.sh")], env)
    assert (second / "operator.log").read_text() == log.read_text()
    # Rewritten in place, same length: the revocation is hidden on the node. The copy says so, and starts again.
    log.write_text("2026-11-25T10:00:00Z init\n2026-11-25T10:01:00Z note: nothing happened here at all, really\n")
    run([str(PILOT / "log-copy.sh")], env)
    copy = (second / "operator.log").read_text()
    assert "till revoke: 0000000000000001" in copy, "what was copied stays"
    assert "log-copy: the operator log on the node is not the one copied so far" in copy
    assert copy.endswith(log.read_text())
    # A link planted in its place: never read.
    (tmp_path / "secret").write_text("root:$6$secret\n")
    log.unlink()
    log.symlink_to(tmp_path / "secret")
    refused = run([str(PILOT / "log-copy.sh")], env, 1)
    assert "not a regular file of the verifier's" in refused.stderr
    assert "secret" not in (second / "operator.log").read_text()


def test_the_deploy_mark_replaces_a_planted_link_and_never_writes_through_it(tmp_path: Path) -> None:
    """H1: `: > data/deploy; chown 10001 data/deploy` as root emptied and gave away whatever the link named."""
    node = tmp_path / "node"
    (node / "data").mkdir(parents=True)
    target = tmp_path / "k0"
    target.write_bytes(b"k" * 32)
    (node / "data" / "deploy").symlink_to(target)
    env = stand_ins(tmp_path, node)
    run(["bash", "-c", f'set -euo pipefail; . "{PILOT / "common.sh"}"; mark_deploy'], env)
    assert target.read_bytes() == b"k" * 32
    # The mark is root's own, in root's folder (the process reads it at /run/marks/deploy): nothing is written in
    # the container's data folder any more, so a link planted there is neither followed nor touched.
    assert (node / "data" / "deploy").is_symlink()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (node / "marks" / "deploy").read_text())
    assert "chown" not in (tmp_path / "stub.log").read_text() if (tmp_path / "stub.log").exists() else True


def test_put_back_replaces_a_link_and_revokes_again_and_the_rollback_copy_is_made_anew(tmp_path: Path) -> None:
    """H1 (the printed rollback commands wrote through data/applied.json as root) and M1 (the rollback copy was made
    only once per tag, and putting it back brought back every till revoked since)."""
    k0 = os.urandom(32)
    node = node_with_secrets(tmp_path / "node", k0)
    environ = node_environ(node)
    assert cli.main(["init"], io.StringIO(), environ) == 0
    custody = Custody.open(node / "data", node / "secrets" / "k0")
    applied, _ = sets.read_set(node / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": "x"} for n in (1, 2)]
    sets.write_set(node / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    env = stand_ins(tmp_path, node) | {"PILOT_SRC": str(tag_repo(tmp_path))}
    (node / "release").write_text("current=v0\nprevious=\n")
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)
    kept = node / "rollback" / "applied.json.before-v1"
    assert json.loads(kept.read_text())["generation"] == 2
    # A till is revoked; a second release of the same tag keeps the newer set, not the first copy.
    assert cli.main(["till", "revoke", f"{2:016x}"], io.StringIO(), environ) == 0
    (node / "release").write_text("current=v0\nprevious=\n")
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)
    assert json.loads(kept.read_text())["generation"] == 3, "made anew at every release"
    # An older copy is put back (say one made before the revocation): the till revoked since is revoked again.
    kept.write_text(json.dumps(sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1])))
    target = tmp_path / "passwd"
    target.write_text("root:x:0:0\n")
    (node / "data" / "applied.json").unlink()
    (node / "data" / "applied.json").symlink_to(target)
    put = run([str(released(env) / "deploy.sh"), "put-back", "v1"], env)
    assert target.read_text() == "root:x:0:0\n" and not (node / "data" / "applied.json").is_symlink()
    assert f"- till {2:016x} (revoked before)" in put.stdout
    assert [till["id"] for till in json.loads((node / "data" / "applied.json").read_text())["tills"]] == [f"{1:016x}"]
    # The rollback copy is read through no link either.
    (node / "data" / "applied.json").unlink()
    (node / "data" / "applied.json").symlink_to(target)
    (node / "release").write_text("current=v0\nprevious=\n")
    refused = run([str(released(env) / "deploy.sh"), "release", "v1"], env, 1)
    assert "could not be kept for a rollback" in refused.stderr


# --- L1, L2, L3, L8 ---------------------------------------------------------------------------------------------


def test_an_image_is_built_only_from_a_signed_tag_with_the_pilot_recipe_and_a_whole_export(tmp_path: Path) -> None:
    node = tmp_path / "node"
    node.mkdir()
    env = stand_ins(tmp_path, node) | {"STUB_IMAGE_MISSING": "1", "PILOT_SRC": str(tag_repo(tmp_path))}
    build = ["bash", "-c", f'set -euo pipefail; . "{PILOT / "common.sh"}"; build_image v1']
    other = run(build, env | {"STUB_SIGNER": "F" * 40}, 1)
    assert "not by the release key" in other.stderr and "docker build" not in (tmp_path / "stub.log").read_text()
    built = run(build, env)
    assert "its commit is" in built.stdout and "-f " in (tmp_path / "stub.log").read_text()
    assert "deploy/pilot/Dockerfile" in (tmp_path / "stub.log").read_text()
    # L1: a tag without the pilot's recipe is not built from the demo's.
    old = tmp_path / "old"
    old.mkdir()
    env_old = env | {"PILOT_SRC": str(tag_repo(old, with_pilot_dockerfile=False))}
    assert "has no deploy/pilot/Dockerfile" in run(build, env_old, 1).stderr
    # L1: an export that does not unpack whole stops the build (a tar that fails).
    tar = Path(env["PATH"].split(":")[0]) / "tar"
    tar.write_text("#!/usr/bin/env bash\ncat > /dev/null\nexit 2\n")
    tar.chmod(0o755)
    assert "did not unpack whole" in run(build, env, 1).stderr


@pytest.mark.parametrize(
    ("adapted", "said"),
    [
        (
            {
                "apps": {
                    "http": {
                        "servers": {"s": {"strict_sni_host": True, "routes": [{"match": [{"host": ["api.x", "*.x"]}]}]}}
                    }
                }
            },
            "wildcard",
        ),
        (
            {"apps": {"http": {"servers": {"s": {"strict_sni_host": True}}}, "tls": {"automation": {"on_demand": {}}}}},
            "on-demand",
        ),
        ({"apps": {"http": {"servers": {"s": {"routes": []}}}}}, "strict_sni_host"),
        (
            {
                "apps": {
                    "http": {
                        "servers": {"s": {"strict_sni_host": True, "routes": [{"handle": [{"handler": "headers"}]}]}}
                    }
                }
            },  # noqa: E501
            "Server and Via",
        ),
    ],
)
def test_the_caddyfile_check_reads_what_caddy_makes_of_it(
    tmp_path: Path, adapted: dict[str, object], said: str
) -> None:
    """L3: `api.pilot.example, *.pilot.example {` and `https://*.pilot.example {` passed the line check."""
    node = tmp_path / "node"
    node.mkdir()
    (node / "Caddyfile").write_text("api.x {\n}\n")
    (tmp_path / "adapted.json").write_text(json.dumps(adapted))
    env = stand_ins(tmp_path, node) | {"STUB_ADAPTED": str(tmp_path / "adapted.json")}
    check = ["bash", "-c", f'set -euo pipefail; . "{PILOT / "common.sh"}"; check_caddyfile']
    assert said in run(check, env, 1).stdout
    takes_away: dict[str, object] = {"handler": "headers", "response": {"delete": ["Server", "Via"], "deferred": True}}
    route = {"match": [{"host": ["api.x"]}], "handle": [takes_away]}
    second = 10**9
    timeouts = {"read_header_timeout": 5 * second, "read_timeout": 10 * second, "write_timeout": 30 * second}
    timeouts["idle_timeout"] = 30 * second
    good = {"apps": {"http": {"servers": {"s": {"strict_sni_host": True, "routes": [route]} | timeouts}}}}
    (tmp_path / "adapted.json").write_text(json.dumps(good))
    run(check, env)
    # Final attack H1: each server's timeouts, and a body limit before every reverse_proxy.
    handlers: list[dict[str, object]] = [takes_away, {"handler": "reverse_proxy", "upstreams": [{"dial": "x:1"}]}]
    proxied = dict(route, handle=handlers)
    for server, wrong in (
        ({"strict_sni_host": True, "routes": [route]} | timeouts | {"read_timeout": 30 * second}, "read of at most 10"),
        ({"strict_sni_host": True, "routes": [route], "read_header_timeout": 5 * second}, "idle of at most"),
        ({"strict_sni_host": True, "routes": [proxied]} | timeouts, "request_body max_size"),
    ):
        (tmp_path / "adapted.json").write_text(json.dumps({"apps": {"http": {"servers": {"s": server}}}}))
        assert wrong in run(check, env, 1).stdout, wrong
    bounded = dict(proxied, handle=[{"handler": "request_body", "max_size": 262144}, *handlers])
    server = {"strict_sni_host": True, "routes": [bounded]} | timeouts
    (tmp_path / "adapted.json").write_text(json.dumps({"apps": {"http": {"servers": {"s": server}}}}))
    assert "request_buffers" in run(check, env, 1).stdout, "the whole body before the verifier (fourth attack F1)"
    # Fifth attack N1: a buffer of exactly max_size passes a body that fills it on with the rest still to come.
    buffered = {"handler": "reverse_proxy", "upstreams": [{"dial": "x:1"}], "request_buffers": 262144,
                "response_buffers": 1048576}  # fmt: skip
    bounded = dict(proxied, handle=[{"handler": "request_body", "max_size": 262144}, takes_away, buffered])
    server = {"strict_sni_host": True, "routes": [bounded]} | timeouts
    (tmp_path / "adapted.json").write_text(json.dumps({"apps": {"http": {"servers": {"s": server}}}}))
    assert "request_buffers larger than request_body max_size" in run(check, env, 1).stdout
    buffered["request_buffers"] = 327680
    del buffered["response_buffers"]
    (tmp_path / "adapted.json").write_text(json.dumps({"apps": {"http": {"servers": {"s": server}}}}))
    assert "response_buffers" in run(check, env, 1).stdout, "the whole answer taken from the verifier (F2)"
    buffered["response_buffers"] = 1048576
    (tmp_path / "adapted.json").write_text(json.dumps({"apps": {"http": {"servers": {"s": server}}}}))
    run(check, env)
    (node / "Caddyfile").write_text("api.x {\n}\n")
    (node / "Caddyfile").write_text("api.x, *.x {\n}\n")
    assert "wildcard" in run(check, env, 1).stderr


def test_the_pilot_caddyfile_holds_the_host_to_the_tls_name_and_answers_any_other_name_421_text() -> None:
    """live.md L3: a Host with a trailing dot got an empty 200 without the headers, and the API host answered on a
    party's TLS connection. live.md L1: no static file is served by a Python http.server."""
    text = (PILOT / "Caddyfile").read_text()
    lines = [line.split("#")[0].rstrip() for line in text.splitlines()]
    said = "\n".join(line for line in lines if line.strip())
    assert "\t\tstrict_sni_host on" in said
    catch_all = said[said.index("https:// {") :]
    assert "import headers" in catch_all and "respond 421" in catch_all and "handle_errors" in catch_all
    sites = [line for line in lines if line.endswith("{") and not line.startswith(("\t", " ", "(", "{"))]
    assert sites[-1] == "https:// {", "the catch-all is the last block"
    assert "http.server" not in said and "file_server" not in said and "reverse_proxy 172.31.250.3:8000" in said
    # The third task: nothing names the server software (the proxy's Server and Via, the verifier's Server).
    deferred = said[said.index("\theader {\n\t\tStrict-Transport-Security", said.index("(headers)") + 20) :]
    assert "\t\t-Server\n\t\t-Via\n\t\tdefer\n" in deferred
    assert "\t\t\theader_down -Server\n\t\t\theader_down -Via\n" in said


def test_a_release_that_fails_part_way_says_what_is_so_and_how_to_go_back(tmp_path: Path) -> None:
    """L8: a failing `compose up` ended the release with Docker's message alone."""
    k0 = os.urandom(32)
    node = node_with_secrets(tmp_path / "node", k0)
    assert cli.main(["init"], io.StringIO(), node_environ(node)) == 0
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    (node / "release").write_text("current=v0\nprevious=\n")
    env = stand_ins(tmp_path, node) | {"PILOT_SRC": str(tag_repo(tmp_path)), "STUB_UP_FAILS": "1"}
    failed = run([str(released(env) / "deploy.sh"), "release", "v1"], env, 1)
    assert "STOPPED by an error" in failed.stderr and "current=v1 previous=v0" in failed.stderr
    assert "deploy.sh rollback" in failed.stderr
    assert "\\\n" not in failed.stderr and ", and the verifier " in failed.stderr  # (trial 1, finding 24)


# --- The host's own checks, the units and the files around them ----------------------------------------------


# iptables as Docker and egress.sh leave it: -C finds every rule; -S shows the jump first in FORWARD, and the drops
# before Docker's RETURN in DOCKER-USER.
TABLES = (
    'case "$1 $2" in "-S FORWARD") printf -- "-P FORWARD DROP\\n-A FORWARD -j DOCKER-USER\\n-A FORWARD -j DOCKER-FORWARD\\n";; '  # noqa: E501
    '"-S DOCKER-USER") printf -- "-N DOCKER-USER\\n-A DOCKER-USER -i br-pilot+ -d 169.254.0.0/16 -j DROP\\n-A DOCKER-USER -j RETURN\\n";; '  # noqa: E501
    "esac; exit 0"
)
HOST_OK = {
    # (For `sshd -T -C user=cunho-recv,...` the Match block's settings too: the second host's.)
    "sshd": "echo passwordauthentication no; echo kbdinteractiveauthentication no; echo permitrootlogin prohibit-password; echo usepam yes; "  # noqa: E501
    '[[ "$2" == -C ]] && printf "forcecommand /usr/local/bin/cunho-receive /srv/cunho\\npermittty no\\nallowtcpforwarding no\\nx11forwarding no\\nauthorizedkeysfile /etc/ssh/authorized_keys/%%u\\nclientaliveinterval 30\\nclientalivecountmax 4\\n"; true',  # noqa: E501
    "swapon": "true",
    # (the data folder a file system of its own: findmnt names it as the mount it is on)
    "findmnt": 'echo "${@: -1}"',
    "sysctl": 'case "$2" in kernel.core_pattern) echo "|/bin/false";; kernel.yama.ptrace_scope) echo 2;; esac',
    "systemctl": 'case "$1 $2" in "is-enabled apt-daily-upgrade.timer"|"is-enabled cunho-alert-retry.timer"|"is-enabled cunho-boot-mark.service"|"is-enabled cunho-second-retention.timer"|"is-enabled cunho-immutable.timer"|"is-enabled cunho-retention-watch.timer"|"is-enabled cunho-probe.service") echo enabled;; is-enabled*) echo masked;; is-active*) exit 3;; esac',  # noqa: E501
    "unattended-upgrade": "exit 0",
    # apt's simulation of an upgrade: nothing held back, nothing of Docker's waiting.
    "apt-get": "echo 'Reading package lists...'; echo '0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.'",
    "apt-config": """printf 'APT::Periodic::Unattended-Upgrade "1";\\nUnattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";\\n'""",  # noqa: E501
    "ss": 'case "$2" in -t) printf "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\\nLISTEN 0 4096 [::]:443 [::]:*\\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\\n";; -u) printf "UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\\n";; esac',  # noqa: E501
    "iptables": TABLES,
    "ip6tables": TABLES,
}


PAM_LINE = "session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert\n"
CHANNELS = [{"url": "https://hooks.one.example/x"}, {"url": "https://ntfy.two.example/y", "bearer": "t"}]


def host_files(tmp_path: Path, role: str = "node") -> dict[str, str]:
    """A host's /etc, /usr/local/sbin and /usr/local/lib/cunho as host-check.sh reads them, in tmp_path; this test's
    user stands for root."""
    etc, sbin, lib = tmp_path / "etc", tmp_path / "sbin", tmp_path / "lib"
    for folder in (etc / "docker", etc / "pam.d", etc / "cunho", etc / "systemd" / "journald.conf.d", sbin, lib):
        folder.mkdir(parents=True, exist_ok=True)
    daemon = {"no-new-privileges": True, "live-restore": True, "icc": False, "log-driver": "journald"}
    (etc / "docker" / "daemon.json").write_text(json.dumps(daemon))
    (etc / "pam.d" / "sshd").write_text("@include common-session\n" + PAM_LINE)
    (etc / "cunho" / "host-role").write_text(f"{role}\n")
    (tmp_path / "marks").mkdir(exist_ok=True)
    # As install.sh and section 2 make it: 755, whatever the umask of the user running the tests (Ubuntu's is 002 for
    # a user with a group of its own, which made this folder group-writable, and host-check rightly refused it).
    (tmp_path / "marks").chmod(0o755)
    (tmp_path / "marks" / "logins").mkdir(exist_ok=True)  # each login's own mark (the second host's, section 2)
    (tmp_path / "marks" / "logins").chmod(0o755)
    (etc / "cunho" / "login-mark-dir").write_text(f"{tmp_path / 'marks'}\n")
    (etc / "cunho" / "login-alerts.json").write_text(json.dumps(CHANNELS))
    (etc / "cunho" / "login-alerts.json").chmod(0o600)
    (etc / "systemd" / "journald.conf.d" / "60-cunho.conf").write_text((PILOT / "journald.conf").read_text())
    hook = (PILOT / "login-alert.py").read_text().replace('ETC = "/etc/cunho"', f'ETC = "{etc / "cunho"}"')
    (sbin / "cunho-login-alert").write_text(hook.replace('LIB = "/usr/local/lib/cunho"', f'LIB = "{lib}"'))
    for name in ("wtmp", "btmp"):
        (etc / "logrotate.d").mkdir(exist_ok=True)
        (etc / "logrotate.d" / f"cunho-{name}").write_text((PILOT / "logrotate-wtmp").read_text().replace("FILE", name))
    (etc / "cunho" / "login-quiet").write_text("cunho-recv\n" if role == "second-host" else "")
    (etc / "cunho" / "retention.env").write_text("BACKUP_DAYS=90\nFETCH_DAYS=1\n")
    (etc / "cunho" / "retention.env").chmod(0o644)
    bin_, srv, opt = tmp_path / "usrbin", tmp_path / "srv", tmp_path / "opt"
    if role == "second-host":
        (etc / "pam.d" / "sshd").write_text(
            "@include common-session\nsession [success=1 default=ignore] pam_succeed_if.so quiet user = cunho-recv\n"
            + PAM_LINE
        )
        # What section 2 makes and host-check second-host now looks at (final attack L8).
        bin_.mkdir(exist_ok=True)
        on_bin = ("cunho-receive", "cunho-immutable")
        on_sbin: tuple[str, ...] = ("cunho-retention-watch", "cunho-unit-failed", "cunho-fetch")
        on_sbin += ("cunho-backups-expire", "cunho-year-close", "cunho-second-retention", "cunho-backup-pin")
        for folder, names in ((bin_, on_bin), (sbin, on_sbin)):
            for name in names:
                (folder / name).write_text("#!/bin/sh\n")
                (folder / name).chmod(0o755)
        (lib / "hostfiles.py").write_text("")
        (lib / "hostfiles.py").chmod(0o644)
        (etc / "ssh" / "authorized_keys").mkdir(parents=True, exist_ok=True)
        forced = 'from="192.0.2.10",restrict,command="/usr/local/bin/cunho-receive /srv/cunho"'
        (etc / "ssh" / "authorized_keys" / "cunho-recv").write_text(f"{forced} ssh-ed25519 AAAAC3Nza timers\n")
        (etc / "ssh" / "authorized_keys" / "cunho-recv").chmod(0o644)
        (srv / "cunho-probe").mkdir(parents=True, exist_ok=True)
        (srv / "cunho-probe").chmod(0o711)
        (srv / "cunho-probe" / "probe.json").write_text("{}")
        (srv / "cunho-probe" / "probe.json").chmod(0o600)
        (srv / "cunho-probe" / "statement.key").write_text("key")  # (probe init-statement-key: 4.2 step 1)
        (srv / "cunho-probe" / "statement.key").chmod(0o600)
        (srv / "cunho-probe" / "statement.pub").write_text("public")
        (srv / "cunho-probe" / "statement.pub").chmod(0o644)
        (opt / "cunho-probe-venv" / "bin").mkdir(parents=True, exist_ok=True)
        (opt / "cunho-probe-venv" / "bin" / "python").write_text("#!/bin/sh\n")
        (opt / "cunho-probe-venv" / "bin" / "python").chmod(0o755)
        (etc / "caddy").mkdir(exist_ok=True)
        (etc / "caddy" / "Caddyfile").write_text(SECOND_HOST_CADDYFILE)
    (sbin / "cunho-login-alert").chmod(0o755)
    (lib / "alert-line.py").write_bytes((PILOT / "alert-line.py").read_bytes())
    (lib / "alert-line.py").chmod(0o644)
    return {"HOST_CHECK_ETC": str(etc), "HOST_CHECK_SBIN": str(sbin), "HOST_CHECK_LIB": str(lib),
            "HOST_CHECK_ROOT_UID": str(ME), "HOST_CHECK_BIN": str(bin_), "HOST_CHECK_SRV": str(srv),
            "HOST_CHECK_OPT": str(opt)}  # fmt: skip


def second_host_caddyfile() -> str:
    """The second host's /etc/caddy/Caddyfile as section 2 of docs/VERIFIER-OPERATIONS.md gives it (its block, read
    there)."""
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    section = guide[guide.index("**A host that serves a static file**") :]
    block = section[section.index("```\n") + 4 :]
    return block[: block.index("```")]


SECOND_HOST_CADDYFILE = second_host_caddyfile()


def host(
    tmp_path: Path, *args: str, files: dict[str, str] | None = None, **changes: Any
) -> subprocess.CompletedProcess[str]:  # noqa: E501
    """host-check.sh with HOST_OK's stand-ins, each changed as `changes` says (None: that command is not there)."""
    bin_ = tmp_path / "hostbin"
    bin_.mkdir(exist_ok=True)
    for name, body in (HOST_OK | changes).items():
        if body is None:
            (bin_ / name).unlink(missing_ok=True)
            continue
        (bin_ / name).write_text(f"#!/usr/bin/env bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    (bin_ / "python3").write_text(f'#!/usr/bin/env bash\nexec "{sys.executable}" "$@"\n')
    (bin_ / "python3").chmod(0o755)
    # Every fact it reads is the test's: its /etc, /proc, /usr/local here, and on PATH the stand-ins and the plain
    # tools alone (not the host's sshd, systemctl, apt or unattended-upgrade, which are what it asks about).
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    (proc / "swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n")
    env = {"PATH": f"{bin_}:{safe_path(tmp_path)}", "HOST_CHECK_PROC": str(proc)}
    env |= files if files is not None else host_files(tmp_path)
    return subprocess.run([str(PILOT / "host-check.sh"), *args], env=env, capture_output=True, text=True)


def test_the_host_check_holds_the_first_install_to_what_it_says(tmp_path: Path) -> None:
    """Claims 1-3 and M4: keys-only SSH, no swap, no core files, ptrace, ports, the egress rules and Docker's
    settings were words in the installation record; now each is checked, and the install stops until each holds."""
    good = host(tmp_path)
    assert good.returncode == 0, good.stdout
    assert "DOES NOT" not in good.stdout
    for change, said in (
        ({"sshd": "echo passwordauthentication yes; echo kbdinteractiveauthentication no"}, "PasswordAuthentication"),
        ({"swapon": "echo /swapfile file 2G 0B -2"}, "swap is on"),
        (
            {"sysctl": 'case "$2" in kernel.core_pattern) echo core;; kernel.yama.ptrace_scope) echo 2;; esac'},
            "core_pattern",
        ),
        (
            {
                "sysctl": 'case "$2" in kernel.core_pattern) echo "|/bin/false";; kernel.yama.ptrace_scope) echo 1;; esac'  # noqa: E501
            },
            "ptrace_scope",
        ),
        (
            {"ss": 'case "$2" in -t) printf "LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:*\\n";; esac'},
            "TCP also listens on 5432",
        ),
        ({"iptables": "exit 1"}, "169.254.0.0/16"),
        ({"ip6tables": 'for w in "$@"; do [[ "$w" == fd00:ec2::254/128 ]] && exit 1; done; exit 0'}, "fd00:ec2::254"),
        ({"systemctl": 'case "$1" in is-enabled) echo enabled;; is-active) exit 3;; esac'}, "systemd-coredump"),
    ):
        bad = host(tmp_path, **change)  # type: ignore[arg-type]  # (commands' names, never "files")
        assert bad.returncode == 1 and said in bad.stdout, (change, bad.stdout)


def test_the_units_and_the_install_hold_what_the_guide_says_text() -> None:
    """M1 (a backup at once after every change of the set), M3 (the probe under its own account, sandboxed; chattr
    on the second host), M4 (the firewall rules at every boot), H1 (the timer units sandboxed), L5 (the verifier's
    /tmp runs nothing; the proxy has a pid limit; alone_on_host at every release)."""
    path = (PILOT / "cunho-backup.path").read_text()
    assert "PathChanged=/srv/pilot/data/applied.json" in path and "Unit=cunho-backup-soon.service" in path
    soon = (PILOT / "cunho-backup-soon.service").read_text()
    assert "ExecStart=/bin/sleep 600" in soon and "systemctl start --no-block cunho-backup.service" in soon
    common = (PILOT / "common.sh").read_text()
    assert (
        "cunho-backup.path" in common
        and "systemctl enable --now cunho-log-copy.timer cunho-backup.timer cunho-backup.path" in common
    )
    assert "CUNHO_SEAL" in common and 'from=\\"<this node' in common
    for unit in ("cunho-backup.service", "cunho-log-copy.service"):
        text = (PILOT / unit).read_text()
        assert "NoNewPrivileges=yes" in text and "PrivateTmp=yes" in text and "ProtectSystem=full" in text, unit
    probe = (PILOT / "cunho-probe.service").read_text()
    assert (
        "User=cunho-probe" in probe and "ProtectSystem=strict" in probe and "ReadWritePaths=/srv/cunho-probe" in probe
    )
    assert "ReadOnlyPaths=/srv/cunho" in probe
    immutable = (PILOT / "cunho-immutable.sh").read_text()
    assert "chattr +a" in immutable and "chattr +i" in immutable
    assert "ExecStart=/usr/local/sbin/cunho-egress" in (PILOT / "cunho-egress.service").read_text()
    egress = (PILOT / "egress.sh").read_text()
    # M-7 (review): by bridge and destination, both networks of the stack, the proxy's included, in both families.
    for rule in (
        'rule iptables DOCKER-USER -i "$BRIDGES" -d 169.254.0.0/16 -j DROP',
        'rule iptables INPUT -i "$BRIDGES" -m conntrack --ctstate NEW -j DROP',
        'rule ip6tables DOCKER-USER -i "$BRIDGES" -d fe80::/10 -j DROP',
        'rule ip6tables INPUT -i "$BRIDGES" -m conntrack --ctstate NEW -j DROP',
    ):
        assert rule in egress, rule
    assert 'BRIDGES="${PILOT_BRIDGES:-br-pilot+}"' in egress
    compose = (PILOT / "compose.yaml").read_text()
    assert 'tmpfs: ["/tmp:noexec,nosuid,nodev,size=64m"]' in compose and "pids_limit: 128" in compose
    deploy = (PILOT / "deploy.sh").read_text()
    assert "alone_on_host  # checked at every release" in deploy
    install = (PILOT / "install.sh").read_text()
    assert 'bash "$here/host-check.sh"' in install and "install_egress" in install and "check_caddyfile" in install
    restore = (PILOT / "restore.sh").read_text()
    assert 'bash "$here/host-check.sh"' in restore and "check_caddyfile" in restore
    timers = (PILOT / "timers.env.example").read_text()
    assert (
        "CUNHO_SEAL=docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -m cunho_verifier backup seal"  # noqa: E501
        in timers
    )
    daemon = json.loads((PILOT / "daemon.json").read_text())
    assert daemon["no-new-privileges"] is True and daemon["icc"] is False and daemon["live-restore"] is True


# --- hostfiles.py by itself -------------------------------------------------------------------------------------


def hostfiles(*args: str, code: int = 0) -> subprocess.CompletedProcess[bytes]:
    ran = subprocess.run(["python3", "-I", str(PILOT / "hostfiles.py"), *args], capture_output=True)
    assert ran.returncode == code, ran.stderr
    return ran


def test_hostfiles_reads_through_no_link_at_any_depth_and_caps_what_it_reads(tmp_path: Path) -> None:
    data = tmp_path / "data"
    (data / "keys").mkdir(parents=True)
    (data / "applied.json").write_text("{}")
    (data / "keys" / "master").write_bytes(b"wrapped")
    (tmp_path / "secret").write_text("secret")
    packed = hostfiles("pack", "--in", str(data), "b/applied.json=applied.json", "b/keys=keys", "b/log=operator.log?")
    with tarfile.open(fileobj=io.BytesIO(packed.stdout)) as tar:
        assert {m.name: m.type for m in tar.getmembers()} == {
            "b": tarfile.DIRTYPE, "b/applied.json": tarfile.REGTYPE, "b/keys": tarfile.DIRTYPE, "b/keys/master": tarfile.REGTYPE,  # noqa: E501
        }  # fmt: skip
    hostfiles("pack", "--in", str(data), "b/log=operator.log", code=1)
    (data / "keys" / "deep").mkdir()
    (data / "keys" / "deep" / "x").symlink_to(tmp_path / "secret")
    assert b"is a link" in hostfiles("pack", "--in", str(data), "b/keys=keys", code=1).stderr
    (data / "keys" / "deep" / "x").unlink()
    (data / "keys" / "deep").rmdir()
    (data / "elsewhere").symlink_to(tmp_path)
    assert b"is a link" in hostfiles("size", "--in", str(data), "elsewhere/secret", code=1).stderr
    assert b"climbs out" in hostfiles("size", "--in", str(data), "../secret", code=1).stderr
    assert (
        b"more than"
        in hostfiles("copy", "--in", str(data), "--max-file", "1", "applied.json", str(tmp_path / "c"), code=1).stderr
    )
    assert hostfiles("read", "--in", str(data), "applied.json", "1", "5").stdout == b"}"
    assert (
        hostfiles("digest", "--in", str(data), "applied.json", "1").stdout.strip()
        == hashlib.sha256(b"{").hexdigest().encode()
    )
    assert (
        b"belongs to uid" in hostfiles("size", "--in", str(data), "--uid", str(ME + 1), "applied.json", code=1).stderr
    )
    big = data / "big"
    big.write_bytes(b"x" * 100)
    assert (
        b"or 150 bytes"
        in hostfiles("pack", "--in", str(data), "--max-total", "150", "a=big", "b=applied.json", "c=big", code=1).stderr
    )


def test_hostfiles_places_by_rename_and_never_writes_through_a_link(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    target = tmp_path / "passwd"
    target.write_text("root:x:0:0\n")
    (data / "applied.json").symlink_to(target)
    source = tmp_path / "kept.json"
    source.write_text('{"generation": 1}')
    hostfiles("place", "--in", str(data), str(source), "applied.json")
    assert target.read_text() == "root:x:0:0\n"
    assert (data / "applied.json").read_text() == '{"generation": 1}' and not (data / "applied.json").is_symlink()
    assert stat.S_IMODE((data / "applied.json").stat().st_mode) == 0o600
    (data / "folder").mkdir()
    assert b"is a folder" in hostfiles("mark", "--in", str(data), "folder", code=1).stderr
    hostfiles("copy", "--in", str(data), "applied.json", str(tmp_path / "copy"))
    assert b"File exists" in hostfiles("copy", "--in", str(data), "applied.json", str(tmp_path / "copy"), code=1).stderr


def test_a_backup_is_said_to_be_plaintext_but_for_the_wrapped_keys_text() -> None:
    """M6: the guide said a backup alone gives a thief nothing usable."""
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert "gives a thief nothing usable" not in guide
    assert "in the clear" in (PILOT / "backup.sh").read_text()
