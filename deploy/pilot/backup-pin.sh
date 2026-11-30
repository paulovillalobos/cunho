#!/usr/bin/env bash
# On the second host, as root, by the operator's own login (`sudo cunho-backup-pin ...`), never by the node's timer
# key: the pin of the newest archive whose seal the operator verified with the node key (deploy.sh backup-check,
# section 7 and step 9 of the first install). Installed as /usr/local/sbin/cunho-backup-pin.
#
#   backup-pin.sh <backup-<moment>.tar.gz> <its sha256> <checked-...> [<received folder, /srv/cunho>]
#   backup-pin.sh --show [<received folder>]
#
# The three words come ONLY from the line `deploy backup-check` printed on the node after the archive's seal
# verified under the node key and its keys and applied set opened: never from `ls` and `sha256sum` here. Junk the
# node's timer key sent has a digest too, and a pin typed from what is on this host would pin it (the third
# attack's P2). The third word, `checked-<16 hex>`, is what backup-check prints with the two others (the first 16
# hex digits of the sha256 of `cunho backup-check <name> <sha256>`): without it nothing is pinned, and the refusal
# says where the line comes from. (It is no secret: it keeps a hand from pinning what it did not check, not an
# intruder who holds the node key, runbook 4's case.)
#
# It writes /etc/cunho/backup-pin (root's, 644: the receiving account cannot write it, and receive.sh has no request
# that touches it), one line:
#
#   cunho-backup-pin 1 <archive name> <its sha256> <UTC seconds of the pin>
#
# only when that archive is in <received>/backups, a regular file (no link followed), whose sha256 is the one given
# (the one backup-check printed). The second host's daily retention (second-retention.sh, backups-expire.sh) never
# deletes the pinned archive nor anything that arrived after it, and deletes nothing at all without a pin that holds;
# the retention watch tells a pin older than BACKUP_PIN_DAYS (10) and a pinned archive that is gone or changed.
set -euo pipefail
umask 022

T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
pin="$T/etc/cunho/backup-pin"
[[ $EUID -eq 0 ]] || pin="${BACKUP_PIN:-$pin}"
usage() {
  echo "usage: backup-pin.sh <backup-<moment>.tar.gz> <its sha256> <checked-...> [<received folder>] | --show [<received folder>]" >&2
  echo "  (the three words exactly as deploy backup-check printed them on the node, never from ls or sha256sum here)" >&2
  exit 2
}

if [[ "${1:-}" == --show ]]; then
  [[ $# -le 2 ]] || usage
  if [[ -f "$pin" && ! -L "$pin" ]]; then head -c 300 "$pin"; else echo "no pin: $pin is not there" >&2; exit 1; fi
  exit 0
fi
name="${1:-}" digest="${2:-}" word="${3:-}"
[[ "$name" =~ ^backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz$ && "$digest" =~ ^[0-9a-f]{64}$ && $# -le 4 ]] || usage
expected="checked-$(printf 'cunho backup-check %s %s' "$name" "$digest" | python3 -I -c 'import hashlib, sys
print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])')"
if [[ "$word" != "$expected" ]]; then
  echo "nothing was pinned: the third word is not the one deploy backup-check printed for this archive and sha256." >&2
  echo "Pin only from backup-check's own line (section 7: run deploy backup-check on the node, then copy its line)," >&2
  echo "never from ls or sha256sum on this host: junk sent with the timer key has a digest too." >&2
  exit 1
fi
received="${4:-/srv/cunho}"
[[ $EUID -eq 0 || -n "${4:-}" ]] || received="/nonexistent-cunho/srv/cunho"
if [[ $EUID -ne 0 ]]; then
  python3 -I -c 'import os, sys
real = os.path.realpath
system = {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/mnt", "/opt", "/private", "/proc", "/root", "/run",
          "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/Users", "/Volumes", "/private/tmp", "/private/var",
          "/var/folders", "/private/var/folders", "/var/lib", "/var/log", "/var/tmp", "/var/backups"}
system |= {real(s) for s in system}
for path in sys.argv[1:]:
    if real(path) in system:
        sys.exit("run as a user (a test), %s is / or a system folder: refused, nothing was touched" % path)' \
    "$received" "$(dirname "$pin")" || exit 1
fi
mkdir -p "$(dirname "$pin")"
# The archive read with no link followed, at most 600 MiB, hashed; the pin written beside and renamed over, whole.
python3 -I - "$received/backups" "$name" "$digest" "$pin" <<'PY'
import hashlib, os, stat, sys, time
folder, name, digest, pin = sys.argv[1:]
try:
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
except OSError as exc:
    sys.exit(f"{folder}/{name} could not be opened without following a link: {exc.strerror}: nothing was pinned")
with os.fdopen(fd, "rb") as handle:
    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        sys.exit(f"{name} is not a regular file: nothing was pinned")
    hashed, left = hashlib.sha256(), 600 << 20
    while chunk := handle.read(1 << 20):
        left -= len(chunk)
        if left < 0:
            sys.exit(f"{name} is larger than any backup: nothing was pinned")
        hashed.update(chunk)
if hashed.hexdigest() != digest:
    sys.exit(f"{name} here is not the archive whose sha256 was given ({hashed.hexdigest()}): nothing was pinned")
beside = f"{pin}.{os.getpid()}"
out = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
with os.fdopen(out, "w") as handle:
    os.fchmod(handle.fileno(), 0o644)
    handle.write(f"cunho-backup-pin 1 {name} {digest} {int(time.time())}\n")
os.replace(beside, pin)
print(f"pinned: {name} (sha256 {digest}); the retention keeps it and everything that arrived after it")
PY
