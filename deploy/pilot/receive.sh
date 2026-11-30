#!/usr/bin/env bash
# On the second host: the only command the pilot node's timer key may run.
#
# In /etc/ssh/authorized_keys/cunho-recv (root's; sshd_config: Match User cunho-recv), one line for the
# node's timer key, which only the node's own address may use:
#   from="<the node's address>",restrict,command="/usr/local/bin/cunho-receive /srv/cunho" ssh-ed25519 AAAA...
#
# Whatever the node asks for arrives in SSH_ORIGINAL_COMMAND and is never run. These requests are known:
#   log BYTES                        append exactly BYTES bytes to <dir>/operator.log (the copy of the operator log):
#                                    whole lines of printable UTF-8 (tabs too), ending in a line end, and nothing
#                                    that a terminal would take as a command
#   backup MOMENT SHA256 [MAC]       store what is sent as <dir>/backups/backup-<moment>.tar.gz, if that is its
#                                    digest, and the seal the node made (MAC) beside it as backup-<moment>.tar.gz.seal.
#                                    MOMENT is YYYY-MM-DDTHHMMSSZ, a moment that exists, and not more than ten
#                                    minutes ahead of this host's clock. (This host cannot check the seal: it has no
#                                    node key. A restore checks it, and refuses an archive without one unless told.)
#   seen                             the node's log copy ran and had nothing new: only the moment is kept, as the
#                                    age of <dir>/log.seen (a log request that succeeds marks it too)
#   retained                         the node's daily log retention ran: only the moment is kept, as the age of
#                                    <dir>/retention.seen (the second host's retention watch counts from it)
# No request reads or touches the operator's pin of a verified archive (/etc/cunho/backup-pin, root's): nothing
# this key sends can make the second host's retention delete a good archive (second-retention.sh).
# Nothing is appended or stored unless all of it arrived: a connection cut half way leaves no trace (a connection
# killed hard leaves a half-written file, which the next request of its kind removes). Nothing here reads, lists or
# replaces a file, and it removes none but those half-written ones: a node that is taken over can add to the copy,
# and cannot change or fetch what is already there. What one request may send is capped, and so is what all of them
# together may hold, how many backups a day may bring, and how full the disk may get, so that a stolen key cannot
# fill the disk the probe writes to:
#   CUNHO_RECEIVE_MAX_BACKUPS_MB  all backups together (default 20480)
#   CUNHO_RECEIVE_MAX_PER_DAY     backups SMALLER than CUNHO_RECEIVE_SMALL_KB that arrived in the last 24 hours
#                                 (default 160: the node sends one a day, and one at most every ten minutes after
#                                 writes of its applied set, 144 a day, plus the ones a backup that saw a write
#                                 while it ran starts, and a margin)
#   CUNHO_RECEIVE_SMALL_KB        the size below which an archive is counted as small (default 4: a real archive
#                                 holds the compose file, the proxy configuration, the environment file, the pilot
#                                 root and the applied set, and is larger compressed)
#   CUNHO_RECEIVE_MAX_DAY_MB      what the archives of at least that size that arrived in the last 24 hours may hold
#                                 together (default 2048). So junk sent with a stolen timer key never shuts the real
#                                 backup out cheaply (the third attack's P2): 160 one-byte archives no longer use up
#                                 the day; to keep a real archive out takes 2 GiB a day, which the cap of all
#                                 backups makes loud within days
#   CUNHO_RECEIVE_FREE_INODES     the files that must still be possible on the disk (default 100000)
#   CUNHO_RECEIVE_MAX_LOG_MB      the copy of the operator log (default 256)
#   CUNHO_RECEIVE_FREE_MB         what must stay free on the disk (default 1024)
# (The defaults always apply on the second host: the account's ForceCommand is exactly the receiver and the folder,
# as host-check.sh second-host checks it, and a key's own command= is overridden by a ForceCommand, so a setting
# there would never take. Other limits are a change of these defaults, in a release. Tests set them as a user.)
# A refusal ends the node's backup with an error, which the node tells its alert channels (cunho-failed@.service).
#
# One request of each kind at a time: a backup holds the lock receive-backup.lock from its checks to its last
# link, and a log append receive-log.lock, so that requests sent together cannot each pass the limits that only
# all of them together break.
set -euo pipefail
umask 077

dir="${1:?the directory to receive into}"
request="${SSH_ORIGINAL_COMMAND:-}"
max_log=$((1024 * 1024))
max_backup=$((512 * 1024 * 1024))
max_backups_kb=$(( ${CUNHO_RECEIVE_MAX_BACKUPS_MB:-20480} * 1024 ))
max_per_day=${CUNHO_RECEIVE_MAX_PER_DAY:-160}
max_log_total=$(( ${CUNHO_RECEIVE_MAX_LOG_MB:-256} * 1024 * 1024 ))
free_kb=$(( ${CUNHO_RECEIVE_FREE_MB:-1024} * 1024 ))
small_bytes=$(( ${CUNHO_RECEIVE_SMALL_KB:-4} * 1024 ))
max_day_bytes=$(( ${CUNHO_RECEIVE_MAX_DAY_MB:-2048} * 1024 * 1024 ))
free_inodes=${CUNHO_RECEIVE_FREE_INODES:-100000}
mkdir -p "$dir/backups"
# Its mode is set each time, not only when it is made: the probe's account reads the dates of the archives through
# the group (2750, the group of /srv/cunho, which is setgid: docs/VERIFIER-OPERATIONS.md); the archives themselves stay
# readable by this account alone (600). A folder of another group than its parent's is one the probe cannot read,
# and its backup_missing would never stop: refused, said.
chmod 750 "$dir/backups"  # (2750 where root made it so and the kernel keeps it)
group_of() { stat -c %g "$1" 2>/dev/null || stat -f %g "$1"; }
if [[ "$(group_of "$dir/backups")" != "$(group_of "$dir")" ]]; then
  echo "$dir/backups is not of the group of $dir (the probe's): make $dir setgid, chgrp the folder; nothing was received" >&2
  exit 1
fi

# The lock of one kind of request, held until this ends: flock where it is, else Python's, on the same open file
# (the lock stays with the file this shell keeps open).
# Waited for five minutes at most: a request that hangs (a connection that stalled half way) never holds every later
# one for ever. (sshd ends a dead connection of this account by its own ClientAlive settings: docs/VERIFIER-OPERATIONS.md.)
LOCK_WAIT=${CUNHO_RECEIVE_LOCK_WAIT:-300}
lock() {
  exec 8>> "$dir/$1"
  if command -v flock >/dev/null 2>&1; then
    flock -w "$LOCK_WAIT" 8 || { echo "another request has held $1 for $LOCK_WAIT seconds: nothing was received" >&2; exit 1; }
  else
    python3 -c '
import fcntl, sys, time
end = time.monotonic() + float(sys.argv[1])
while True:
    try:
        fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except OSError:
        if time.monotonic() > end:
            sys.exit(1)
        time.sleep(0.2)
' "$LOCK_WAIT" || { echo "another request has held $1 for $LOCK_WAIT seconds: nothing was received" >&2; exit 1; }
  fi
}
# What one request sends must arrive within a bound too: at most <most> bytes, all of it within
# CUNHO_RECEIVE_READ_WAIT seconds (900), and never a silence of more than CUNHO_RECEIVE_IDLE seconds (60) between two
# pieces. sshd's ClientAlive ends only a connection whose client is dead (about two minutes); a live client that
# sends nothing would hold the lock for the whole bound: the idle limit ends it here, the lock released.
bounded_read() {  # most: stdin -> stdout; ends 1 on a silence or past the bound, with what came so far written
  python3 -I -c 'import os, select, sys, time
most, idle, wait = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
start, left, out = time.monotonic(), most, sys.stdout.buffer
while left > 0:
    spent = time.monotonic() - start
    if spent >= wait:
        sys.exit(1)
    if not select.select([0], [], [], min(idle, wait - spent))[0]:
        sys.exit(1)
    piece = os.read(0, min(1 << 16, left))
    if not piece:
        break
    out.write(piece)
    left -= len(piece)
out.flush()' "$1" "${CUNHO_RECEIVE_IDLE:-60}" "${CUNHO_RECEIVE_READ_WAIT:-900}"
}
# What a connection killed hard left half written: removed under the lock of its kind, when no request of that
# kind can be writing it.
# (|| true: removing a killed request's half-written files is a courtesy; caps are checked after.)
leftovers() { find "$1" -maxdepth 1 -type f \( -name "$2" \) -exec rm -f {} + 2>/dev/null || true; }

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
free_here() { df -Pk "$dir" | awk 'NR == 2 { print $4 }'; }
# The moment a number of seconds from now, as a stamp (GNU date, or the BSD one).
stamp_at() { date -u -d "@$1" +%FT%H%M%SZ 2>/dev/null || date -u -r "$1" +%FT%H%M%SZ; }
room() {  # bytes about to arrive: refused when the disk would be left with less than the floor
  local free
  free="$(free_here)"
  [[ "$free" =~ ^[0-9]+$ ]] || { echo "the free space here could not be read: nothing was received" >&2; exit 1; }
  (( free - $1 / 1024 >= free_kb )) || { echo "this disk is nearly full: nothing was received" >&2; exit 1; }
  # And files: archives of a few kilobytes could use up the disk's inodes long before its bytes.
  python3 -I -c 'import os, sys; sys.exit(os.statvfs(sys.argv[1]).f_favail < int(sys.argv[2]))' "$dir" "$free_inodes" \
    || { echo "this disk has nearly no room for more files (inodes): nothing was received" >&2; exit 1; }
}
# The day's archives (arrived in the last 24 hours, regular files): how many are small, and what the others hold.
day_of() {
  python3 -I -c 'import os, re, stat, sys, time
folder, small = sys.argv[1], int(sys.argv[2])
count, held, since = 0, 0, time.time() - 86400
for entry in os.scandir(folder):
    if not re.fullmatch(r"backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz", entry.name):
        continue
    info = entry.stat(follow_symlinks=False)
    if stat.S_ISREG(info.st_mode) and info.st_mtime > since:
        if info.st_size < small:
            count += 1
        else:
            held += info.st_size
print(count, held)' "$dir/backups" "$small_bytes"
}

if [[ "$request" =~ ^log\ ([1-9][0-9]{0,6})$ ]]; then
  bytes="${BASH_REMATCH[1]}"
  lock receive-log.lock
  leftovers "$dir" '.log.*'
  room "$bytes"
  copy_size=0
  [[ -f "$dir/operator.log" ]] && copy_size="$(wc -c < "$dir/operator.log" | tr -d ' ')"
  (( copy_size + bytes <= max_log_total )) || { echo "the copy of the operator log is at its limit: nothing was appended" >&2; exit 1; }
  part="$(mktemp "$dir/.log.XXXXXX")"
  trap 'rm -f "$part"' EXIT
  # (|| true: what arrived is measured on the next lines, and anything but the size announced is refused.)
  bounded_read "$((max_log + 1))" > "$part" || true
  got="$(wc -c < "$part" | tr -d ' ')"
  if (( bytes > max_log || got != bytes )); then
    echo "not all of it arrived, or too much: nothing was appended" >&2
    exit 1
  fi
  # Whole lines of text, and nothing a terminal acts on: an operator reads this copy to compare it with the node's.
  if [[ "$(tail -c 1 "$part" | od -An -tx1 | tr -d ' \n')" != "0a" ]] \
    || [[ "$(LC_ALL=C tr -d '\011\012\040-\176\200-\377' < "$part" | wc -c | tr -d ' ')" != "0" ]] \
    || ! iconv -f UTF-8 -t UTF-8 < "$part" > /dev/null 2>&1 \
    || LC_ALL=C grep -q $'\xc2[\x80-\x9f]' "$part" \
    || ! python3 -I -c 'import sys, unicodedata
# What printable.py replaces, refused here: format characters (direction overrides, zero-width), the line and
# paragraph separators, surrogates, private and unassigned code points; a line that shows other than it is.
text = open(sys.argv[1], encoding="utf-8").read()
sys.exit(any(c not in "\t\n" and unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") for c in text))' \
      "$part"; then
    echo "that is not whole lines of printable text: nothing was appended" >&2
    exit 1
  fi
  cat "$part" >> "$dir/operator.log"
  : >> "$dir/log.seen"; touch "$dir/log.seen"
elif [[ "$request" == "seen" ]]; then
  : >> "$dir/log.seen"; touch "$dir/log.seen"
elif [[ "$request" == "retained" ]]; then
  # The node's daily log retention ran (log-retention.sh, as root with this key): only the moment it arrived is
  # kept, as the age of <dir>/retention.seen, which retention-watch.sh counts from (never a line of the log copy).
  : >> "$dir/retention.seen"; touch "$dir/retention.seen"
elif [[ "$request" =~ ^backup\ ([0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z)\ ([0-9a-f]{64})(\ ([0-9a-f]{64}))?$ ]]; then
  stamp="${BASH_REMATCH[1]}"
  digest="${BASH_REMATCH[5]}"
  mac="${BASH_REMATCH[7]}"
  target="$dir/backups/backup-$stamp.tar.gz"
  # A day that exists (the pattern above lets 2026-02-31 through): asked of the calendar.
  python3 -I -c 'import datetime, sys; datetime.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H%M%SZ")' "$stamp" 2>/dev/null \
    || { echo "that moment is not a day of the calendar: nothing was stored" >&2; exit 1; }
  # A moment ahead of this clock would be taken for the newest backup, and would take the name of a real one to come.
  limit="$(stamp_at $(( $(date -u +%s) + 600 )))"
  [[ ! "$stamp" > "$limit" ]] || { echo "that moment is ahead of this host's clock: nothing was stored" >&2; exit 1; }
  lock receive-backup.lock
  leftovers "$dir/backups" '.part.*'
  leftovers "$dir/backups" '.seal.*'
  [[ -e "$target" ]] && { echo "a backup of that moment is already here" >&2; exit 1; }
  held_kb="$(du -sk "$dir/backups" | cut -f1)"
  (( held_kb + max_backup / 1024 <= max_backups_kb )) \
    || { echo "the backups here are at their limit ($(( max_backups_kb / 1024 )) MB): nothing was stored" >&2; exit 1; }
  # The day's quota (the third attack's P2): small archives by their number, the others by their bytes; refused
  # here only when neither kind could be taken, and judged again once the size of what arrived is known.
  read -r small_today held_today <<< "$(day_of)"
  [[ "$small_today" =~ ^[0-9]+$ && "$held_today" =~ ^[0-9]+$ ]] \
    || { echo "the day's backups could not be counted: nothing was stored" >&2; exit 1; }
  (( small_today < max_per_day || held_today + small_bytes <= max_day_bytes )) \
    || { echo "$small_today small backups and $(( held_today >> 20 )) MiB of others arrived in the last 24 hours, the most there may be: nothing was stored" >&2; exit 1; }
  room "$max_backup"
  part="$(mktemp "$dir/backups/.part.XXXXXX")"
  trap 'rm -f "$part" "${sealpart:-}"' EXIT
  # (|| true: as above: the size and the digest decide.)
  bounded_read "$((max_backup + 1))" > "$part" || true
  if [[ "$(sum "$part")" != "$digest" ]]; then
    echo "what arrived is not the archive that was announced: nothing was stored" >&2
    exit 1
  fi
  got="$(wc -c < "$part" | tr -d ' ')"
  if (( got < small_bytes )); then
    (( small_today < max_per_day )) \
      || { echo "$small_today small backups (under $(( small_bytes >> 10 )) KiB) arrived in the last 24 hours, the most there may be: nothing was stored (an archive of real size is still taken)" >&2; exit 1; }
  else
    (( held_today + got <= max_day_bytes )) \
      || { echo "$(( held_today >> 20 )) MiB of backups arrived in the last 24 hours, the most there may be: nothing was stored" >&2; exit 1; }
  fi
  # Never replaced: an archive of that very moment that is already here stays (asked again: two may have raced).
  [[ -e "$target" || -e "$target.seal" ]] && { echo "a backup of that moment is already here" >&2; exit 1; }
  if [[ -n "$mac" ]]; then
    sealpart="$(mktemp "$dir/backups/.seal.XXXXXX")"
    printf 'cunho-backup-seal 1 %s %s %s\n' "$stamp" "$digest" "$mac" > "$sealpart"
    ln "$sealpart" "$target.seal"
  fi
  ln "$part" "$target"
else
  echo "this key appends to the log copy or stores a backup, and nothing else" >&2
  exit 1
fi
