#!/usr/bin/python3 -IS
"""Every SSH login to this host, told at once to the two alert channels: one line, `<role>: admin_login at <UTC
time>`, where the role is `node` (the pilot node) or `second-host`. No network address and no account name are in
it: the operator knows who logged in, and the channels are not a register of addresses.

Installed as /usr/local/sbin/cunho-login-alert (root, 755) and run by PAM when an SSH session opens, from the line
`session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert` in /etc/pam.d/sshd. `optional`: whatever
happens here, the login goes on.

- Python with -IS (one word: Linux hands the interpreter everything after its path as ONE argument, and `-I -S`
  would be read as -I and an unknown option ` `), and nothing taken from the environment PAM hands it but PAM_TYPE
  and PAM_USER: no BASH_ENV, no
  PATH, no LD_PRELOAD, no proxy setting reaches what it runs (the sender gets PATH=/usr/bin:/bin and nothing else).
- PAM_USER is read only to be compared with the accounts root named in /etc/cunho/login-quiet (one per line: the
  second host's receiving account, whose forced-command sessions come every minute from the node's timers). It is
  never written anywhere.
- On both hosts a login also leaves a mark: one line `<32 random hex digits> <UTC seconds>`, a new value each
  time, in root's marks folder (named in /etc/cunho/login-mark-dir), written beside and renamed over `admin-login`,
  root's, mode 644. On the node the verifier reads it read-only at /run/marks/admin-login
  (VERIFIER_ADMIN_LOGIN_MARK) for its automatic stop; on the second host the probe (as cunho-probe, which can read it
  and not write it) reads it in PROBE_MARKS_DIR (/var/lib/cunho-marks/admin-login). Neither sends a line of
  its own: this hook's line is the one. The quiet accounts' sessions (the node's timers) write no mark.
- The sending is handed to a process of its own, in a session of its own, and this program ends at once: a channel
  that is down never delays or blocks a login. The sender gives up after its own time limit, and leaves the line in
  root's spool (/var/spool/cunho-alerts), which cunho-alert-retry.timer sends again for up to seven days.
- `cunho-login-alert --dry-run` (host-check.sh runs it, through its own first line, as Linux does): it reads what a
  login would read, checks the channels file with the sender, prints the line it would send, and sends nothing and
  writes no mark. PAM never passes it an argument.
"""

import os
import secrets
import subprocess
import sys
import time

ETC = "/etc/cunho"
LIB = "/usr/local/lib/cunho"
SPOOL = "/var/spool/cunho-alerts"
# PAM runs this as root. Run as a user (a test, whose copy names its own folders above), never the real system's.
if os.geteuid() != 0:
    real = ("/etc/cunho", "/usr/local/lib/cunho", "/var/spool/cunho-alerts")
    ETC, LIB, SPOOL = (f"/nonexistent-cunho{path}" if path in real else path for path in (ETC, LIB, SPOOL))
ROLES = ("node", "second-host", "rehearsal")  # rehearsal: a scratch machine of restore.sh --rehearsal


def first_line(path: str, most: int = 200) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(most).decode("ascii", "replace").split("\n")[0].strip()
    except OSError:
        return ""


def quiet(user: str) -> bool:
    try:
        with open(f"{ETC}/login-quiet", "rb") as handle:
            names = handle.read(4096).decode("ascii", "replace").split()
    except OSError:
        return False
    return bool(user) and user in names


LOGINS_MOST = 5000  # each login's own marks kept at most (second-retention.sh removes them after a week)


def mark(folder: str, each: bool = False) -> None:
    """The admin-login mark, whole or not at all, in root's folder (never through a link). With `each` (the second
    host), the same line also in a file of its own for this login, <folder>/logins/<UTC seconds>-<value>, root's,
    644: the single mark keeps only the newest login, and the probe passes every one of these on to the node, so
    that each login reaches it as its own event. Removed by root after a week (second-retention.sh)."""
    if not folder.startswith("/") or os.path.islink(folder) or not os.path.isdir(folder):
        return
    value, now = secrets.token_hex(16), int(time.time())
    if each:
        logins = os.path.join(folder, "logins")
        try:
            os.mkdir(logins, 0o755)
        except OSError:
            pass
        try:
            if not os.path.islink(logins) and os.path.isdir(logins):
                # Never a silent stop at the cap (the re-attack's N6): past it the OLDEST files go, so this login
                # always has its own, and the mark logins-overflow (the admin-login mark's form) says it happened.
                present = sorted(name for name in os.listdir(logins) if not name.startswith("."))
                if len(present) >= LOGINS_MOST:
                    for old in present[: len(present) - LOGINS_MOST + 1]:
                        try:
                            os.unlink(os.path.join(logins, old))
                        except OSError:
                            pass
                    overflow = os.path.join(folder, f".logins-overflow.{os.getpid()}")
                    try:
                        flag = os.open(overflow, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                        os.fchmod(flag, 0o644)
                        with os.fdopen(flag, "w") as handle:
                            handle.write(f"{secrets.token_hex(16)} {now}\n")
                        os.replace(overflow, os.path.join(folder, "logins-overflow"))
                    except OSError:
                        pass
                # Whole or not at all: written beside as .<name>.tmp (the probe skips a name with a dot), renamed.
                name = f"{now}-{value}"
                temporary = os.path.join(logins, f".{name}.tmp")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                own = os.open(temporary, flags, 0o644)
                try:
                    os.fchmod(own, 0o644)  # (whatever the umask PAM runs this under)
                    with os.fdopen(own, "w") as handle:
                        handle.write(f"{value} {now}\n")
                    os.rename(temporary, os.path.join(logins, name))
                except OSError:
                    try:
                        os.unlink(temporary)
                    except OSError:
                        pass
        except OSError:
            pass
    beside = os.path.join(folder, f".admin-login.{os.getpid()}")
    try:
        descriptor = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(f"{value} {now}\n")
        os.chmod(beside, 0o644)
        os.replace(beside, os.path.join(folder, "admin-login"))
    except OSError:
        try:
            os.unlink(beside)
        except OSError:
            pass


def main(argv: list[str]) -> int:
    dry = argv == ["--dry-run"]
    if not dry and (os.environ.get("PAM_TYPE") != "open_session" or quiet(os.environ.get("PAM_USER", ""))):
        return 0
    role = first_line(f"{ETC}/host-role", 32)
    role = role if role in ROLES else "unknown-host"
    line = f"{role}: admin_login at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
    if dry:
        checked = subprocess.run(
            [sys.executable, "-I", "-S", f"{LIB}/alert-line.py", "--check", f"{ETC}/login-alerts.json"],
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
        )
        marks = first_line(f"{ETC}/login-mark-dir")
        print(f"would send: {line}")
        print(f"channels: {'two, at different providers' if checked.returncode == 0 else 'NOT usable'}")
        usable = marks.startswith("/") and os.path.isdir(marks) and not os.path.islink(marks)
        print(f"mark: {os.path.join(marks, 'admin-login') if usable else 'NO marks folder'}")
        return 0 if checked.returncode == 0 and usable else 1
    mark(first_line(f"{ETC}/login-mark-dir"), each=role == "second-host")
    sender = [sys.executable, "-I", "-S", f"{LIB}/alert-line.py", "--spool", SPOOL, f"{ETC}/login-alerts.json", line]
    try:
        subprocess.Popen(
            sender,
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:  # noqa: BLE001 - a login is never refused because of this (a dry run says it failed)
        sys.exit(1 if sys.argv[1:] == ["--dry-run"] else 0)
