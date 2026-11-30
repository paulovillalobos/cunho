#!/usr/bin/env bash
# On the second host, as root, monthly (docs/VERIFIER-OPERATIONS.md, section 7): the archives past their retention, deleted.
# Installed as /usr/local/sbin/cunho-backups-expire.
#
#   backups-expire.sh <days> [--keep <n>] [--delete] [<received folder, /srv/cunho>]
#
# What decides is the operator's pin (backup-pin.sh: /etc/cunho/backup-pin, root's), the newest archive whose seal
# the operator verified with the node key: nothing the node's timer key can send writes it. Without --delete it lists
# what it would delete: each backup-*.tar.gz and .seal that arrived (its time on this host, which the receiver set
# and chattr +i keeps) more than <days> days ago AND before the pinned archive. The pinned archive and everything that
# arrived after it are kept, whatever their age (past 1000 archives or 16 GiB of them: backup_pile, told, nothing
# deleted for it). Without a pin, or with a pinned archive that is gone or whose sha256 changed, nothing is deleted
# (backup_pin_missing, backup_pin_broken). Nor when no archive arrived in the last 2 days, or one is dated in the
# future. A name outside the archive pattern is named (backup_odd_name), never deleted here. An archive that arrived
# after the pinned one without a well-formed seal or the node's `backup: sent` line (the whole log copy read) is
# named too, for information only (backup_unknown): it decides nothing, fails nothing, and nothing is ever deleted
# by hand on its say: the timer key writes seals and lines as well (the third attack's P1). The pinned archive, and
# every archive that arrived before it, are never named so; the only path to deleting anything is a new pin. With --delete it deletes them
# one by one, each with its immutable attribute taken off just before (chattr -i, then rm, file by file: the
# attribute is never left off a file that stays), and checks that each is gone; it ends with 1 if any is still
# there, and when something keeps it from deleting at all. (--keep is no longer used: the pin is what is kept.)
set -euo pipefail

usage() { echo "usage: backups-expire.sh <days> [--keep <n>] [--delete] [<received folder>]" >&2; exit 2; }
days="${1:-}"
[[ "$days" =~ ^[1-9][0-9]{0,4}$ ]] || usage
shift
delete=no keep=1
while (( $# > 0 )); do
  case "$1" in
    --delete) delete=yes; shift ;;
    --keep) [[ "${2:-}" =~ ^[1-9][0-9]{0,4}$ ]] || usage; keep="$2"; shift 2 ;;
    *) break ;;
  esac
done
received="${1:-/srv/cunho}"
# (A user's run, a test, never the real folder by default: under /nonexistent-cunho unless the test names its own.)
[[ $EUID -eq 0 || -n "${1:-}" ]] || received="/nonexistent-cunho/srv/cunho"
[[ $# -le 1 ]] || usage
backups="$received/backups"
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
[[ -d "$backups" && ! -L "$backups" ]] || { echo "$backups is not a folder" >&2; exit 1; }

# The pin of the newest archive the operator verified (backup-pin.sh: root's file, which nothing the node's timer
# key sends can write). Without a pin that holds, nothing is deleted (the re-attack's M2: a seal and a log line are
# both the timer key's to write, so they can mark an archive, never decide what goes).
T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
pin="$T/etc/cunho/backup-pin"
[[ $EUID -eq 0 ]] || pin="${BACKUP_PIN:-$pin}"
if [[ $EUID -ne 0 ]]; then python3 -I -c "$REAL_CHECK" "${CUNHO_TEST_ROOT:-}" "$pin" || exit 1; fi
listed="$(mktemp)"
trap 'rm -f "$listed"' EXIT
now="$(date -u +%s)"
# What may go, chosen in Python from the folder's own entries (no link followed, no name passed through a line:
# a name with a line end in it, or any name outside the archive pattern, is named and never deleted: the
# re-attack's N3), written NUL-separated for the loop below. Exit 3: nothing may be deleted now (said why).
rc=0
python3 -I - "$received" "$backups" "$days" "$now" "$pin" "$delete" "$listed" "${0##*/}${1:+ --delete $received}" <<'PY' || rc=$?
import hashlib, os, re, stat, sys
received, backups, days, now, pin, delete, listed, me = sys.argv[1:]
days, now = int(days), int(now)
GRACE = 6 * 3600           # an archive younger than this is neither counted nor named: its log line may still come
PILE_COUNT, PILE_BYTES = 1000, 16 << 30  # newer than the pin: kept all, and told past these
MOMENT = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z"
ARCHIVE = re.compile(rf"backup-({MOMENT})\.tar\.gz")
SEAL = re.compile(rf"backup-({MOMENT})\.tar\.gz\.seal")
SENT = re.compile(rb"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z backup: sent backup-(" + MOMENT.encode()
                  + rb")\.tar\.gz sha256 ([0-9a-f]{64})$", re.M)
SEALED = re.compile(rb"cunho-backup-seal 1 (" + MOMENT.encode() + rb") ([0-9a-f]{64}) [0-9a-f]{64}\n?")
PINNED = re.compile(rb"cunho-backup-pin 1 (backup-" + MOMENT.encode() + rb"\.tar\.gz) ([0-9a-f]{64}) ([0-9]{1,12})\n")
say = lambda line: print(line, flush=True)
tell = lambda line: print(line, file=sys.stderr, flush=True)
def opened(folder, name):
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
def head(folder, name, most):
    try:
        fd = opened(folder, name)
    except OSError:
        return b""
    with os.fdopen(fd, "rb") as handle:
        return handle.read(most)
def sent_lines(folder, name):
    """Every `backup: sent` line of a log copy, the whole file read as a stream (never a tail the timer key can push
    real lines out of: the third attack's P1)."""
    found = set()
    try:
        fd = opened(folder, name)
    except OSError:
        return found
    with os.fdopen(fd, "rb") as handle:
        for line in handle:
            if b" backup: sent " in line:
                found |= {(m[1], m[2]) for m in SENT.finditer(line.rstrip(b"\n"))}
    return found
try:
    entries = list(os.scandir(backups))
except OSError as exc:
    sys.exit(f"{backups} could not be read ({exc.strerror}): nothing was deleted")
files, odd, future = {}, [], []
for entry in entries:
    name = entry.name
    if name.startswith((".part.", ".seal.")):
        continue  # (what the receiver writes before its link: its own to remove)
    if not (ARCHIVE.fullmatch(name) or SEAL.fullmatch(name)):
        odd.append(name)
        continue
    try:
        info = entry.stat(follow_symlinks=False)
    except OSError:
        sys.exit(f"{name}: its time does not read: nothing was deleted")
    if not stat.S_ISREG(info.st_mode):
        odd.append(name)
        continue
    if info.st_mtime > now + 600:
        future.append(name)  # a clock fault, or a hand's touch: neither the newest nor deleted
        continue
    files[name] = (int(info.st_mtime), info.st_size)
if odd:
    tell("backup_odd_name: " + " ".join(ascii(name) for name in sorted(odd))
         + " (not an archive's name, or not a regular file: never deleted, never counted; look at it)")
blocked = []
if future:
    tell("arrived in the future by this host's clock (timedatectl; the probe's clock_differs): " + " ".join(sorted(future)))
    blocked.append("a clock that is wrong cannot judge any age")
archives = {name: at for name, (at, _) in files.items() if ARCHIVE.fullmatch(name)}
if archives and now - max(archives.values()) > 2 * 86400:
    newest = max(archives.values())
    blocked.append(f"no archive arrived in the last 2 days (the newest {(now - newest) // 86400} days ago): the node's "
                   "backups may have stopped (backup_missing)")
# The pin: root's own file, a regular file of root (as a test runs it, of this user), writable by nobody else.
pinned = None
try:
    fd = os.open(pin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    tell(f"backup_pin_missing: no archive is pinned ({pin}): the operator's backup-check pins the archive it verified "
         "(docs/VERIFIER-OPERATIONS.md, section 7); until then nothing is deleted")
    # (Not a failure of the run: a new second host has none until the first backup-check; the retention watch tells
    # a pin missing for BACKUP_PIN_DAYS.)
except OSError as exc:
    tell(f"backup_pin_broken: {pin} could not be read without following a link ({exc.strerror})")
    blocked.append("the pin does not read")
else:
    with os.fdopen(fd, "rb") as handle:
        info, text = os.fstat(handle.fileno()), handle.read(300)
    matched = PINNED.fullmatch(text)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or matched is None:
        tell(f"backup_pin_broken: {pin} is not root's own, or not a pin's one line")
        blocked.append("the pin is not root's own")
    else:
        name, digest = matched[1].decode(), matched[2].decode()
        hashed = hashlib.sha256()
        try:
            with os.fdopen(opened(backups, name), "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise OSError(0, "not a regular file")
                while chunk := handle.read(1 << 20):
                    hashed.update(chunk)
        except OSError as exc:
            tell(f"backup_pin_broken: the pinned archive {name} is not here ({exc.strerror}): look at it at once")
            blocked.append("the pinned archive is gone")
        else:
            if hashed.hexdigest() != digest or name not in files:
                tell(f"backup_pin_broken: the pinned archive {name} is not the one pinned (sha256 changed): look at it")
                blocked.append("the pinned archive changed")
            else:
                pinned = (name, files[name][0])
expired = []
if pinned is not None:
    name, arrived = pinned
    keep = {name, name + ".seal"}
    after = [other for other, (at, _) in files.items() if at >= arrived and other not in keep]
    later = [other for other in after if ARCHIVE.fullmatch(other)]
    held = sum(files[other][1] for other in after)
    if len(later) > PILE_COUNT or held > PILE_BYTES:
        tell(f"backup_pile: {len(later)} archives ({held >> 20} MiB) arrived after the pinned {name}, all kept: pin a "
             "newer verified archive (backup-check), or look at what arrives")
    expired = sorted(other for other, (at, _) in files.items()
                     if other not in keep and at < arrived and now - at >= days * 86400)
    say(f"pinned: {name} (it and the {len(after)} files that arrived after it are kept, whatever their age)")
# For information only: an archive is "vouched" when its seal is well formed and the node's log copy has its
# `backup: sent` line. Anyone with the timer key can write both, and push lines out of any window: so this only
# names (backup_unknown), and decides and fails nothing. Never the pinned archive nor one that arrived before it
# (what the pin's own check covered, and what the retention alone decides by age); without a pin, all of them. An
# archive younger than GRACE is not judged yet (its line may be a minute behind: the re-attack's N4).
sent = set()
for name in sorted(os.listdir(received)):
    if name == "operator.log" or re.fullmatch(r"operator-[0-9]{4}\.log", name):
        sent |= sent_lines(received, name)
covered = pinned[1] if pinned is not None else None
unknown = []
for name, at in sorted(archives.items()):
    if now - at < GRACE or (covered is not None and at <= covered) or (pinned is not None and name == pinned[0]):
        continue
    sealed = SEALED.fullmatch(head(backups, name + ".seal", 400))
    if not (sealed and sealed[1].decode() == ARCHIVE.fullmatch(name)[1] and (sealed[1], sealed[2]) in sent):
        unknown.append(name)
if unknown:
    tell("backup_unknown: " + " ".join(unknown[:50]) + (f" and {len(unknown) - 50} more" if len(unknown) > 50 else "")
         + " (for information only: no well-formed seal, or no line of the node's log sends it; nothing is decided"
         " by it, and nothing is ever deleted by hand on its say: fetch it and run deploy backup-check, section 7)")
with open(listed, "wb") as out:
    for other in expired:
        out.write(os.fsencode(os.path.join(backups, other)) + b"\0")
if not expired:
    say(f"no archive older than the pinned one arrived more than {days} days ago" if pinned
        else "nothing is deleted without a pin")
elif delete != "yes":
    say(f"would delete ({len(expired)} files, arrived more than {days} days ago and before the pinned archive):")
    for other in expired:
        say(f"  {other}")
    if not blocked:
        name, _, folder = me.partition(" --delete ")
        say(f"to delete them:   {name} {days} --delete" + (f" {folder}" if folder else ""))
if blocked:
    tell(("NOTHING was deleted" if delete == "yes" else "NOT now") + ": " + "; ".join(blocked))
    sys.exit(3)
sys.exit(0)
PY
(( rc == 0 || rc == 3 )) || { echo "nothing was deleted (the line above says why)" >&2; exit 1; }
if [[ "$delete" != yes ]]; then exit 0; fi
(( rc == 0 )) || exit 1
expired=()
while IFS= read -r -d '' file; do expired+=("$file"); done < "$listed"
(( ${#expired[@]} > 0 )) || exit 0
left=0
for file in "${expired[@]}"; do
  if command -v chattr >/dev/null 2>&1; then
    chattr -f -i "$file" 2>/dev/null || true  # (a file system without the attribute: nothing to take off)
  fi
  # (|| true: what rm could not remove is found on the next line, said, and the run fails.)
  rm -f -- "$file" 2>/dev/null || true
  if [[ -e "$file" ]]; then
    echo "NOT deleted: $file (chattr -i, then rm, failed)" >&2
    left=$((left + 1))
  else
    echo "deleted: ${file##*/}"
  fi
done
(( left == 0 )) || { echo "$left of ${#expired[@]} files are still there" >&2; exit 1; }
echo "deleted ${#expired[@]} files; the pinned archive, those after it and those within $days days stay"
