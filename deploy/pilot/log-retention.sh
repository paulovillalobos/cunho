#!/usr/bin/env bash
# On the pilot node's host, once a day (cunho-log-retention.timer), with nobody logged in: no line of the technical
# logs older than CUNHO_LOG_DAYS days (31 by default, set in /etc/cunho/timers.env) is left on the node.
#
# - The journal, which holds the verifier's and the proxy's lines (compose.yaml: the journald log driver), and every
#   other line of this dedicated host: rotated now, then every journal file whose newest line is older than
#   CUNHO_LOG_DAYS - 2 days is removed. Files are of one day at most (journald.conf, MaxFileSec) and this runs once
#   a day, so the oldest line left is at most CUNHO_LOG_DAYS days old at any moment. journald's own
#   MaxRetentionSec says the same, as a second guard.
# - /srv/pilot/kept-logs, where releases before the journal kept a replaced container's lines: every file older than
#   that is removed; so is every rotated file of /var/log (what a syslog daemon left before it was removed).
# - The login records (wtmp, btmp) are rotated daily by logrotate and kept CUNHO_LOG_DAYS - 1 days (logrotate-wtmp).
#
# - What a retention period bounds besides the logs (docs/VERIFIER-OPERATIONS.md, "What is deleted, and when"):
#   the kept rollback copies (/srv/pilot/rollback, every till's token hash) older than CUNHO_ROLLBACK_DAYS (31);
#   the closed years' operator logs (data/operator-<year>.log) once CUNHO_CLOSED_LOG_DAYS days have passed since the
#   end of their year (not set: none removed, and the line says so); the folders fetch.sh get made, older than
#   CUNHO_FETCH_DAYS (7), unless a restore that has not ended was begun from one; a restore's work folder (the
#   unpacked archive) CUNHO_FETCH_DAYS after the restore completed.
#
# Each run writes one line to the operator log (through hostfiles.py, as the verifier's user, through no link):
#   <UTC time> log-retention: technical logs older than 31 days removed; the oldest line kept is from <date>
# The log copy sends it to the second host, where retention-watch.sh alerts when none has come for 48 hours.
set -euo pipefail

# (CUNHO_VAR_LOG and CUNHO_LASTLOG2 are the tests' own: root ignores them.)
if [[ $EUID -eq 0 ]]; then unset CUNHO_VAR_LOG CUNHO_LASTLOG2; fi
# Where the host's own paths are: / for root. Run as a user (a test, never the node), every one of them is under
# CUNHO_TEST_ROOT, or under /nonexistent-cunho when that is not set: a user's run never reads or changes a path
# of the real system.
T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
days="${CUNHO_LOG_DAYS:-31}"
[[ "$days" =~ ^[0-9]{1,5}$ ]] && (( days >= 3 )) || { echo "CUNHO_LOG_DAYS must be a whole number of days, 3 or more" >&2; exit 1; }
# Every other period a whole number of days of 1 or more (0 would delete a fetched folder before its restore, and
# `find -mtime +-1` is refused): any other value stops the run before anything is deleted, said.
number() {  # NAME VALUE
  [[ "$2" =~ ^[1-9][0-9]{0,4}$ ]] \
    || { echo "$1=$2 is not a whole number of days, 1 or more (timers.env): nothing was deleted" >&2; exit 1; }
  printf '%s\n' "$2"
}
rollback_days="$(number CUNHO_ROLLBACK_DAYS "${CUNHO_ROLLBACK_DAYS:-31}")"
fetch_days="$(number CUNHO_FETCH_DAYS "${CUNHO_FETCH_DAYS:-7}")"
closed_days=""  # (not set: not applied, and the line says "not set")
[[ -z "${CUNHO_CLOSED_LOG_DAYS:-}" ]] || closed_days="$(number CUNHO_CLOSED_LOG_DAYS "$CUNHO_CLOSED_LOG_DAYS")"
data="${CUNHO_DATA:?}"
kept="${CUNHO_KEPT_LOGS:-$(dirname "$data")/kept-logs}"
hostfiles="$(dirname "${BASH_SOURCE[0]}")/hostfiles.py"
[[ -f "$hostfiles" ]] || hostfiles=/usr/local/lib/cunho/hostfiles.py
# How the second host is told (second_run: CUNHO_SECOND judged, the words judged run), from common.sh.
common="$(dirname "${BASH_SOURCE[0]}")/common.sh"
[[ -f "$common" ]] || common=/usr/local/lib/cunho/common.sh
[[ $EUID -eq 0 || -f "$(dirname "${BASH_SOURCE[0]}")/common.sh" ]] || common=/nonexistent-cunho/common.sh
# shellcheck source=deploy/pilot/common.sh
. "$common"
owner=()
[[ -n "${CUNHO_UID:-}" ]] && owner=(--uid "$CUNHO_UID")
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
real_refused "${CUNHO_VAR_LOG:-$T/var/log}" "${CUNHO_LASTLOG2:-$T/var/lib/lastlog/lastlog2.db}" \
  "${CUNHO_STATE:-$T/var/lib/cunho-timers}" "$data" "$kept"

journalctl --rotate >/dev/null
journalctl --vacuum-time="$((days - 2))d" >/dev/null
removed=0
if [[ -d "$kept" && ! -L "$kept" ]]; then
  removed="$(find "$kept" -maxdepth 1 -type f -mtime +"$((days - 2))" -print -delete | wc -l | tr -d ' ')"
fi
# What a syslog daemon or logrotate left before the node was given to the journal alone (the rotated files of
# /var/log; the journal's own files are *.journal, not taken here): gone at the same age.
failed=()
find "${CUNHO_VAR_LOG:-$T/var/log}" -xdev -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*.[0-9][0-9]' -o -name '*.old' \) \
  -mtime +"$((days - 2))" -delete || failed+=("old rotated files of /var/log")
# The login records where the distribution keeps them besides wtmp/btmp (rotated by logrotate-wtmp): wtmpdb (Debian
# 13, recent Ubuntu) is rotated to the same age; lastlog and lastlog2 keep each account's last login with its address,
# for ever: they are emptied once a day (`last` and the journal keep what runbook 4 needs, for the retention).
if command -v wtmpdb >/dev/null 2>&1; then
  wtmpdb rotate -d "$((days - 1))" >/dev/null 2>&1 || echo "wtmpdb rotate failed" >&2
fi
lastlog="${CUNHO_VAR_LOG:-$T/var/log}/lastlog"
if [[ -f "$lastlog" && ! -L "$lastlog" && -s "$lastlog" ]]; then
  : > "$lastlog"  # a sparse file of fixed records: empty is what a fresh host has
fi
lastlog2="${CUNHO_LASTLOG2:-$T/var/lib/lastlog/lastlog2.db}"
if [[ -f "$lastlog2" && ! -L "$lastlog2" ]]; then
  rm -f "$lastlog2"  # a database pam_lastlog2 makes again at the next login
fi
pilot="$(dirname "$data")"
state="${CUNHO_STATE:-$T/var/lib/cunho-timers}"
now="$(date -u +%s)"
rolled=0
if [[ -d "$pilot/rollback" && ! -L "$pilot/rollback" ]]; then
  rolled="$(find "$pilot/rollback" -maxdepth 1 -type f -name 'applied.json.before-*' -mtime +"$((rollback_days - 1))" \
    -print -delete | wc -l | tr -d ' ')"
fi
closed=0 closed_said="CUNHO_CLOSED_LOG_DAYS not set, none removed"
if [[ -n "$closed_days" ]]; then
  # (A name in the container's folder, found by find -type f, removed by name: unlinking never follows a link.)
  while IFS= read -r -d '' file; do
    year="${file##*/operator-}" year="${year%.log}"
    [[ "$year" =~ ^20[0-9]{2}$ ]] || { closed_odd="${closed_odd:-} $(basename "$file")"; continue; }  # (passed over, said)
    end="$(python3 -I -c 'import datetime, sys
print(int(datetime.datetime(int(sys.argv[1]) + 1, 1, 1, tzinfo=datetime.timezone.utc).timestamp()))' "$year")"
    if (( now > end + closed_days * 86400 )); then rm -f -- "$file"; closed=$((closed + 1)); fi
  done < <(find "$data" -maxdepth 1 -type f -name 'operator-[0-9][0-9][0-9][0-9].log' -print0)
  closed_said="$closed past $closed_days days removed${closed_odd:+ (not named for a year, passed over:$closed_odd)}"
fi
fetched=0
if [[ -f "$state/fetched" && ! -L "$state/fetched" ]]; then
  # A restore that has not ended keeps the folder it was begun from.
  busy=""
  if [[ -f "$pilot/restore/began-with" && ! -e "$pilot/restore/done/complete" ]]; then
    busy="$(head -n 1 "$pilot/restore/source-folder" 2>/dev/null || cut -d' ' -f1 "$pilot/restore/began-with")"
  fi
  : > "$state/fetched.keep"
  while read -r at folder; do
    [[ "$at" =~ ^[0-9]+$ && "$folder" == /* ]] || continue
    if (( now - at > fetch_days * 86400 )) && [[ "$folder" != "$busy" ]]; then
      real_refused "$folder"
      rm -rf -- "$folder" || true  # (checked on the next line: what is still there is kept in the list, and said)
      if [[ -e "$folder" ]]; then
        printf '%s %s\n' "$at" "$folder" >> "$state/fetched.keep"
        failed+=("$folder")
      else
        fetched=$((fetched + 1))
      fi
    else
      printf '%s %s\n' "$at" "$folder" >> "$state/fetched.keep"
    fi
  done < "$state/fetched"
  mv -f "$state/fetched.keep" "$state/fetched"
fi
if [[ -e "$pilot/restore/done/complete" ]] \
  && [[ -n "$(find "$pilot/restore/done/complete" -mtime +"$((fetch_days - 1))" -print 2>/dev/null)" ]]; then
  rm -rf -- "$pilot/restore"
  fetched=$((fetched + 1))
fi
# (|| true: the oldest line's date is said, or "none".)
oldest="$(journalctl -q -o short-iso --no-pager 2>/dev/null | head -n 1 | cut -d' ' -f1 || true)"
[[ "$oldest" =~ ^[0-9T:+.-]+$ ]] || oldest="none"
line="$(date -u +%FT%TZ) log-retention: technical logs older than $days days removed ($removed kept-logs files); the oldest line kept is from ${oldest}; rollback copies past $rollback_days days: $rolled removed; closed years' logs: $closed_said; fetched folders past $fetch_days days: $fetched removed"
(( ${#failed[@]} == 0 )) || line="$line; NOT removed: $(printf '%s, ' "${failed[@]}" | sed 's/, $//')"
python3 -I "$hostfiles" append --in "$data" "${owner[@]+"${owner[@]}"}" operator.log "$line" \
  || { echo "the retention ran, but its line could not be written to the operator log" >&2; exit 1; }
echo "$line"
# A deletion that failed fails the run (unit_failed), its line written all the same.
(( ${#failed[@]} == 0 )) || exit 1
# And the node's own word that its retention ran, sent with root's timer key straight to the second host's receiver
# (`retained`, which keeps only the moment it arrived): the second host's watch counts from that, never from a
# line of the operator log, which the verifier's container writes too (the re-attack's L1: a line dated today,
# planted every day, kept log_retention_missing quiet). Not sent: the run fails, and the watch tells it in 48 hours.
# The line is judged, and the request goes by the very words judged (common.sh second_run, ssh-line.py), as for the
# backup and the log copy (the third attack's N1: this was the one use of the line that judged nothing).
# A receiver of the release before, which does not know `retained` yet (the third attack's R1: the node updated
# first), answers that the key does nothing else: that is said and passed over for ONE run (the mark
# retained.older), and the run after it fails if the second host is still not updated.
if [[ -n "${CUNHO_SECOND:-}" && "${CUNHO_SECOND}" != *second.example* ]]; then
  if told="$(second_run "$CUNHO_SECOND" retained < /dev/null 2>&1)"; then
    rm -f "$state/retained.older"
  elif [[ "$told" == *"appends to the log copy or stores a backup, and nothing else"* && ! -e "$state/retained.older" ]]; then
    mkdir -p "$state"
    date -u +%s > "$state/retained.older"
    echo "the second host's receiver is of an earlier release (it does not know \`retained\`): passed over this once;" \
      "update it now (docs/VERIFIER-OPERATIONS.md 4.8: the second host first): the next run fails if it is not" >&2
  else
    printf '%s\n' "$told" | printable | tail -n 3 >&2
    echo "the retention ran, but the second host was not told (the line above says why)" >&2
    exit 1
  fi
fi
