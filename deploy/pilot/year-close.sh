#!/usr/bin/env bash
# On the second host, as root, on 1 January: the second host's side of closing the operator log of a year
# (docs/VERIFIER-OPERATIONS.md, section 7). Run it when the node's `deploy.sh year-close <year>` says so: the node has sent its
# last lines and holds its copy until this is done. Installed as /usr/local/sbin/cunho-year-close.
#
#   year-close.sh <year> [<received folder, /srv/cunho>]
#
# It takes the append-only attribute off the copy, moves it aside as operator-<year>.log, and makes that file
# immutable: the node's next lines start a new copy. (Where the file system has no such attributes, it says so and
# goes on: the forced command is then the only guard, as section 2 says.) The retention watch counts its 48 hours
# from this moment until the node's next daily line arrives (retention-watch.sh reads the closed file's time).
set -euo pipefail

year="${1:-}"
received="${2:-/srv/cunho}"
# (A user's run, a test, never the real folder by default: under /nonexistent-cunho unless the test names its own.)
[[ $EUID -eq 0 || -n "${2:-}" ]] || received="/nonexistent-cunho/srv/cunho"
[[ "$year" =~ ^20[0-9]{2}$ && $# -le 2 ]] || { echo "usage: year-close.sh <year> [<received folder>]" >&2; exit 2; }
copy="$received/operator.log"
closed="$received/operator-$year.log"
# (The second line of defence, besides the tests' guard: run as a user, only ever a test, each path, once resolved
# (links, //, ..), must be under CUNHO_TEST_ROOT (itself neither / nor a system folder), a temporary folder, or
# /nonexistent-cunho. Anything else stops the run before anything is touched. The same check in each host script.)
REAL_CHECK='import os, sys
real = os.path.realpath
system = {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/mnt", "/opt", "/private", "/proc", "/root", "/run",
          "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/Users", "/Volumes", "/private/tmp", "/private/var",
          "/var/folders", "/private/var/folders", "/var/lib", "/var/log", "/var/tmp", "/var/backups"}
system |= {real(s) for s in system}
temps = {real(t) for t in ("/tmp", "/var/tmp", "/var/folders", os.environ.get("TMPDIR") or "/tmp")}
allowed = ["/nonexistent-cunho"] + sorted(temps)
if sys.argv[1]:
    root = real(sys.argv[1])
    if root in system or root in temps:
        sys.exit("CUNHO_TEST_ROOT=%s is / or a system folder: refused, nothing was touched" % sys.argv[1])
    allowed.append(root)
for path in sys.argv[2:]:
    full = real(path) if path else ""
    if path and not any(full == a or full.startswith(a.rstrip("/") + "/") for a in allowed):
        sys.exit("run as a user (a test), only the test root and the temporary folders are touched, not %s (%s)"
                 % (path, full))'
if [[ $EUID -ne 0 ]]; then python3 -I -c "$REAL_CHECK" "${CUNHO_TEST_ROOT:-}" "$received" || exit 1; fi
[[ ! -e "$closed" && ! -L "$closed" ]] || { echo "$closed is there already: the year $year is closed" >&2; exit 1; }
[[ -f "$copy" && ! -L "$copy" ]] || { echo "$copy is not a regular file: nothing was moved" >&2; exit 1; }

attribute() {  # +a, -a, +i ... on one file; says so when this file system has none
  if ! command -v chattr >/dev/null 2>&1; then
    echo "  (no chattr on this host: $2 has no attribute $1)"
  elif ! chattr "$1" "$2" 2>/dev/null; then
    echo "  (chattr $1 $2 failed: this file system may have no such attribute; the forced command is the guard)"
  fi
}

# One append at a time, as the receiver holds it: none can be half way through while the file moves.
lockfile="$received/receive-log.lock"
[[ ! -e "$lockfile" || ( -f "$lockfile" && ! -L "$lockfile" ) ]] || { echo "$lockfile is not a regular file" >&2; exit 1; }
# The folder is the receiving account's: whatever runs as that account could put a link at that name between a check
# and an open. So the lock is opened by Python with O_NOFOLLOW (a link there is refused, never followed), made if it
# is not there as the receiver would have made it (600, then given to the folder's owner through the open file:
# fchown, never chown of a name), checked to be a regular file, and handed to this script as its file 9: the script
# runs again with it (CUNHO_YEAR_LOCK_HELD).
if [[ -z "${CUNHO_YEAR_LOCK_HELD:-}" ]]; then
  exec python3 -I -c 'import os, stat, sys
lock, folder, script = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    fd = os.open(lock, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
except OSError as exc:
    sys.exit("%s could not be opened without following a link: %s" % (lock, exc.strerror))
held = os.fstat(fd)
if not stat.S_ISREG(held.st_mode):
    sys.exit("%s is not a regular file" % lock)
owner = os.stat(folder, follow_symlinks=False).st_uid
if held.st_uid != owner:
    os.fchown(fd, owner, -1)
os.dup2(fd, 9)
os.set_inheritable(9, True)
os.execve("/bin/bash", ["/bin/bash", script, *sys.argv[4:]], dict(os.environ, CUNHO_YEAR_LOCK_HELD="1"))' \
    "$lockfile" "$received" "$0" "$@"
fi
if command -v flock >/dev/null 2>&1; then flock -w 300 9 || { echo "the receiver's lock was not free in 5 minutes" >&2; exit 1; }; fi
attribute -a "$copy"
# Never over a file that is there: a link of the same name, made between the check and the move, is not replaced.
python3 -I -c 'import os, sys; os.link(sys.argv[1], sys.argv[2], follow_symlinks=False); os.unlink(sys.argv[1])' \
  "$copy" "$closed"
attribute +i "$closed"
echo "closed: $closed ($(wc -c < "$closed" | tr -d ' ') bytes); the node's next lines start a new $copy"
