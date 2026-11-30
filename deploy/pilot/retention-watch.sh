#!/usr/bin/env bash
# On the second host, as root, every hour (cunho-retention-watch.timer): the node's daily log retention must be
# seen to run. Its run ends by telling the receiver `retained` with root's timer key (the receiver keeps the moment
# it arrived as the age of /srv/cunho/retention.seen; the line it writes in the operator log is not counted: the
# verifier's container writes that log too). When that moment is more than 48 hours old (or,
# before the first one ever came, 48 hours after this watch first ran), it sends one line to the two alert channels,
# and again every 24 hours while that lasts:
#
#   second-host: log_retention_missing at <UTC time>
#
# It watches this host's own daily retention the same way (second-retention.sh writes the moment of each run):
#   second-host: second_retention_missing at <UTC time>
# and the operator's pin (backup_pin_old, backup_pin_broken), what the daily retention found (backup_odd_name,
# backup_pile) and the login hook's overflow (logins_overflow), each said below; and for each line it sends, it leaves the probe a mark of that rule (/var/lib/cunho-marks/<rule>), which the
# probe passes on to the node for the customers.
#
# It reads the log copy through hostfiles.py (no link followed, as the receiving account, the last 4 MiB only) and
# sends with alert-line.py and root's own channels file (/etc/cunho/login-alerts.json), as the login alert does: it
# depends on neither the node nor the probe. Installed as /usr/local/sbin/cunho-retention-watch.
#
#   retention-watch.sh <received folder> [<state folder>]
set -euo pipefail

received="${1:?the folder the receiver writes into (/srv/cunho)}"
state="${2:-}"
# (CUNHO_LIB and CUNHO_CHANNELS are the tests' own: root ignores them.)
if [[ $EUID -eq 0 ]]; then unset CUNHO_LIB CUNHO_CHANNELS; fi
# Where the host's own paths are: / for root. Run as a user (a test, never the node), every one of them is under
# CUNHO_TEST_ROOT, or under /nonexistent-cunho when that is not set: a user's run never reads or changes a path
# of the real system.
T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
state="${state:-$T/var/lib/cunho-retention-watch}"
lib="${CUNHO_LIB:-$T/usr/local/lib/cunho}"
channels="${CUNHO_CHANNELS:-$T/etc/cunho/login-alerts.json}"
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
real_refused() {
  [[ $EUID -eq 0 ]] && return 0
  python3 -I -c "$REAL_CHECK" "${CUNHO_TEST_ROOT:-}" "$@" || exit 1
}
real_refused "$received" "$state" "$lib" "$channels"
LIMIT=$((48 * 3600))
AGAIN=$((24 * 3600))
mkdir -p "$state"
now="$(date -u +%s)"
[[ -f "$state/first-run" ]] || echo "$now" > "$state/first-run"
epoch() { date -u -d "$1" +%s 2>/dev/null || date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s; }

since="$(cat "$state/first-run")"
# A year's closing moves the copy aside (operator-<year>.log, made immutable then, and never changed after): until
# the node's next run writes its line into the new copy, the 48 hours count from that closing, not from the first
# run months ago. (The copy itself changes at every append, so its own time would hide a missing line for ever.)
for closed in "$received"/operator-[0-9][0-9][0-9][0-9].log; do
  [[ -f "$closed" && ! -L "$closed" ]] || continue
  changed="$(stat -c %Z "$closed" 2>/dev/null || stat -f %c "$closed")"
  if (( changed > since )); then since="$changed"; fi
done
# The node's retention is seen by the moment its own word arrived here: its `retained` request (log-retention.sh,
# with root's timer key, after a run that removed all it had to), which the receiver keeps as the age of
# retention.seen, this host's own clock. Never by a `log-retention:` line of the log copy: the verifier's container
# writes the operator log too, and a line it dated today, planted every day, kept this quiet (the re-attack's L1).
# A time ahead of this clock by more than ten minutes is a hand's touch or a clock fault: it does not count.
seen="$received/retention.seen"
if [[ -f "$seen" && ! -L "$seen" ]]; then
  at="$(stat -c %Y "$seen" 2>/dev/null || stat -f %m "$seen")"
  if [[ "$at" =~ ^[0-9]+$ ]] && (( at <= now + 600 )); then since="$at"; fi
fi
# The mark the probe reads for each rule this host tells (root's folder of login-mark-dir, the admin-login mark's
# form: `<32 hex digits> <UTC seconds>`, a new value each time), so the node tells the customers too.
# (|| true: no marks folder: the line is still sent, only the probe's mark is not left.)
marks="$(head -n 1 "$T/etc/cunho/login-mark-dir" 2>/dev/null || true)"
if [[ "$marks" == /* ]]; then marks="$T$marks"; else marks=""; fi
[[ $EUID -eq 0 ]] || marks="${CUNHO_MARKS:-$marks}"
real_refused "$marks"
host_mark() {  # rule
  [[ "$marks" == /* && -d "$marks" && ! -L "$marks" ]] || return 0
  printf '%s %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" "$(date -u +%s)" > "$marks/.$1.new" \
    && chmod 644 "$marks/.$1.new" && mv -f "$marks/.$1.new" "$marks/$1"
}
# One rule: missing when nothing was seen for LIMIT seconds since `since`; told once, again every AGAIN seconds.
watch_rule() {  # rule, since (epoch), [limit in seconds, LIMIT unless given]
  local rule="$1" since="$2" limit="${3:-$LIMIT}" line
  if (( now - since <= limit )); then
    rm -f "$state/alerted.$rule"
    return 0
  fi
  if [[ -f "$state/alerted.$rule" ]] && (( now - $(cat "$state/alerted.$rule") < AGAIN )); then
    return 0
  fi
  line="second-host: $rule at $(date -u +%FT%TZ)"
  echo "$line"
  # The mark and the line are each left whatever became of the other: the mark is written before the line is sent
  # (a line not sent is tried again at the next run, the mark with it), and a mark that could not be written does
  # not stop the line (said in the journal).
  host_mark "$rule" || echo "the probe's mark $rule could not be written" >&2
  if python3 -I "$lib/alert-line.py" "$channels" "$line"; then
    echo "$now" > "$state/alerted.$rule"
  fi
}
# (The marker of an earlier release, before the rules each had their own.)
[[ ! -f "$state/alerted" ]] || mv -f "$state/alerted" "$state/alerted.log_retention_missing"
watch_rule log_retention_missing "$since"
# This host's own daily retention (second-retention.sh), seen by the moment of its last run.
# Before its first run the count starts at the moment this watch first saw it missing (written there, as first-run
# is): on a second host upgraded to the daily retention, its first run is due within a day, not since first-run.
[[ -e "$state/second-retention.last" || -L "$state/second-retention.last" ]] \
  || printf '%s\n' "$now" > "$state/second-retention.last"
second_since="$(cat "$state/second-retention.last" 2>/dev/null || echo "$now")"
[[ "$second_since" =~ ^[0-9]+$ ]] || second_since="$(cat "$state/first-run")"
watch_rule second_retention_missing "$second_since"
# The operator's pin of a verified archive (backup-pin.sh), which alone lets the daily retention delete anything:
#   second-host: backup_pin_old at <UTC time>      no pin newer than BACKUP_PIN_DAYS (10: the weekly backup-check of
#                                                  section 7 pins one; before the first pin, from this watch's first
#                                                  run): nothing old is being deleted, and no recent archive was
#                                                  checked against the node key
#   second-host: backup_pin_broken at <UTC time>   the pinned archive is gone, or its sha256 is not the pinned one:
#                                                  at once (and again every 24 hours while it lasts)
pin="$T/etc/cunho/backup-pin"
[[ $EUID -eq 0 ]] || pin="${BACKUP_PIN:-$pin}"
real_refused "$pin"
pin_days=10
pin_said="$(python3 -I - "$pin" "$received/backups" <<'PY' || true
import hashlib, os, re, stat, sys
pin, backups = sys.argv[1:]
try:
    fd = os.open(pin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    print("missing")
    sys.exit(0)
except OSError:
    print("broken")
    sys.exit(0)
with os.fdopen(fd, "rb") as handle:
    info, text = os.fstat(handle.fileno()), handle.read(300)
found = re.fullmatch(rb"cunho-backup-pin 1 (backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz) ([0-9a-f]{64}) ([0-9]{1,12})\n", text)
if found is None or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
    print("broken")
    sys.exit(0)
try:
    directory = os.open(backups, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    archive = os.open(found[1].decode(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
except OSError:
    print("broken")
    sys.exit(0)
hashed = hashlib.sha256()
with os.fdopen(archive, "rb") as handle:
    while chunk := handle.read(1 << 20):
        hashed.update(chunk)
print(f"ok {int(found[3])}" if hashed.hexdigest() == found[2].decode() else "broken")
PY
)"
case "$pin_said" in
  "ok "*)
    watch_rule backup_pin_broken "$now" 0
    watch_rule backup_pin_old "${pin_said#ok }" $((pin_days * 86400)) ;;
  missing)
    watch_rule backup_pin_broken "$now" 0
    watch_rule backup_pin_old "$(cat "$state/first-run")" $((pin_days * 86400)) ;;
  *)
    watch_rule backup_pin_broken $((now - 1)) 0 ;;
esac
# What the daily retention found and left for this watch to tell by name (second-retention.sh: state/found.<rule>,
# there while it lasts; that run fails too, unit_failed), at once and again every 24 hours while it lasts:
#   second-host: backup_odd_name at <UTC time>     a name in backups/ that is not an archive's, or not a regular
#                                                  file: never deleted, never counted; look at it
#   second-host: backup_pile at <UTC time>         more than 1000 archives, or 16 GiB, arrived after the pinned one:
#                                                  all kept; pin a newer verified archive (backup-check), or look
#                                                  at what arrives through the timer key
for rule in backup_odd_name backup_pile; do
  if [[ -f "$state/found.$rule" && ! -L "$state/found.$rule" ]]; then
    watch_rule "$rule" $((now - 1)) 0
  else
    watch_rule "$rule" "$now" 0
  fi
done
# The login hook's own mark that it dropped the oldest login files at its cap (login-alert.py: <marks>/logins-
# overflow, a new value each time): told once for each new value (the third attack's S1: it was read by nobody).
#   second-host: logins_overflow at <UTC time>     more than 5000 logins' files were waiting: the oldest were
#                                                  removed before the probe read them
if [[ "$marks" == /* && -f "$marks/logins-overflow" && ! -L "$marks/logins-overflow" ]]; then
  overflow="$(head -c 100 "$marks/logins-overflow" | head -n 1 | cut -d' ' -f1)"
  if [[ "$overflow" =~ ^[0-9a-f]{32}$ && "$overflow" != "$(cat "$state/told.logins_overflow" 2>/dev/null || true)" ]]; then
    rm -f "$state/alerted.logins_overflow"
    watch_rule logins_overflow $((now - 1)) 0
    [[ ! -f "$state/alerted.logins_overflow" ]] || printf '%s\n' "$overflow" > "$state/told.logins_overflow"
  fi
fi
