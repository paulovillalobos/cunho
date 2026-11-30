#!/usr/bin/env bash
# On the second host, as root, every day at 03:10 UTC (cunho-second-retention.timer): what a retention period
# bounds there is deleted by itself, never left to a monthly hand. Installed as /usr/local/sbin/cunho-second-retention.
#
#   second-retention.sh [<received folder, /srv/cunho>]
#
# Its periods are root's, in /etc/cunho/retention.env (root's, not writable by another), one per line:
#   BACKUP_DAYS=<n>        archives and seals that arrived more than <n> days ago and before the archive the operator
#                          pinned (backup-pin.sh; backups-expire.sh, file by file, the immutable attribute taken off
#                          each just before); without a pin that holds, none
#   CLOSED_LOG_DAYS=<n>    a closed year's copy of the operator log (operator-<year>.log) once <n> days have passed
#                          since the end of that year (immutable: taken off, then removed)
#   FETCH_DAYS=<n>         a fetch.tar that cunho-fetch pack made and nobody cleaned (1 unless said)
#   BACKUP_KEEP=<n>        read and checked for an older file's sake, no longer used: the pinned archive and all after
#                          it are what is kept; and when no archive arrived in the last 2 days, none is deleted and
#                          the run fails
# Each a whole number of 1 or more: any other value (0 included) deletes nothing and fails the run.
# A period that is not set is not applied, and the run says so in its line: the contract's table says which are.
#
# Each run writes its line to the journal and the moment it ran to /var/lib/cunho-retention-watch/second-retention
# .last; retention-watch.sh (hourly) alerts `second-host: second_retention_missing` when no run was seen for 48
# hours. A run that fails is told by cunho-failed@ (unit_failed).
set -euo pipefail

received="${1:-/srv/cunho}"
# Where the host's own paths are: / for root. Run as a user (a test, never the node), every one of them is under
# CUNHO_TEST_ROOT, or under /nonexistent-cunho when that is not set: a user's run never reads or changes a path
# of the real system.
T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
[[ -n "${1:-}" ]] || received="$T/srv/cunho"
settings="$T/etc/cunho/retention.env"
state="$T/var/lib/cunho-retention-watch"
made="$T/var/lib/cunho-fetch/made"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
expire="$here/backups-expire.sh"
[[ -f "$expire" ]] || expire=/usr/local/sbin/cunho-backups-expire
# (A test, never root, names its own files.)
if [[ $EUID -ne 0 ]]; then
  settings="${RETENTION_SETTINGS:-$settings}" state="${RETENTION_STATE:-$state}" made="${FETCH_MADE:-$made}"
fi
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
real_refused "$received" "$settings" "$state" "$made"
# The settings file is taken only if it is root's own: a regular file, not a link, owned by root (as a test runs
# it: by this user), writable by nobody else. Otherwise nothing of it is applied, and the run fails (unit_failed).
if [[ -e "$settings" || -L "$settings" ]]; then
  owner="$(stat -c %u "$settings" 2>/dev/null || stat -f %u "$settings")"
  mode="$(stat -c %a "$settings" 2>/dev/null || stat -f %Lp "$settings")"
  if [[ ! -f "$settings" || -L "$settings" || "$owner" != "$EUID" ]] || (( (8#$mode & 8#022) != 0 )); then
    echo "$settings is not root's own (owner, mode 644 at most, not a link): none of its periods is applied" >&2
    exit 1
  fi
fi
setting() {  # NAME: its value in root's settings file, a whole number of days of 1 or more; nothing when not set
  local value
  [[ -f "$settings" ]] || return 0
  value="$(sed -n "s/^$1=//p" "$settings" | tail -n 1)"
  [[ -z "$value" ]] && return 0
  [[ "$value" =~ ^[1-9][0-9]{0,4}$ ]] \
    || { echo "$1=$value in $settings is not a whole number of days, 1 or more: nothing was deleted" >&2; exit 1; }
  printf '%s\n' "$value"
}
now="$(date -u +%s)"
said=()

backup_days="$(setting BACKUP_DAYS)"
keep_newest="$(setting BACKUP_KEEP)"
keep_newest="${keep_newest:-1}"
closed_days="$(setting CLOSED_LOG_DAYS)"
fetch_days="$(setting FETCH_DAYS)"
# A closed year's copy is the only record of the revocations made after an archive of that year: it is never kept
# shorter than the archives.
if [[ -n "$backup_days" && -n "$closed_days" ]] && (( closed_days < backup_days )); then
  echo "CLOSED_LOG_DAYS=$closed_days is shorter than BACKUP_DAYS=$backup_days: an archive would outlive the copy of" \
    "its year's log, which a restore needs: nothing was deleted" >&2
  exit 1
fi
if [[ -n "$backup_days" ]]; then
  # The whole output first, then its exit: a failed deletion, a missing folder or a refused period fails the run (no
  # stamp, unit_failed), never a count of what was removed. The newest BACKUP_KEEP archives (1 unless set) are never
  # deleted, and when no archive arrived in the last 2 days nothing is: the run fails (stopped backups, said).
  # The other steps still run after a failure here (stopped backups must not keep a fetch.tar or a closed year's copy
  # past its period): the run fails at its end, with this reason, and is not counted as done.
  if ! out="$("$expire" "$backup_days" --keep "$keep_newest" --delete "$received" 2>&1)"; then
    printf '%s\n' "$out" >&2
    archives_failed=yes
    said+=("archives: FAILED (above)")
  else
    gone="$(grep -c '^deleted: ' <<< "$out" || true)"  # (|| true: grep -c says 0 and exits 1 when none was removed)
    said+=("archives and seals older than $backup_days days and than the pinned archive: $gone removed")
  fi
  # What decides is the operator's pin (backup-pin.sh): the pinned archive and all that arrived after it stay.
  # Without a pin nothing is deleted (not a failure: the retention watch tells a pin missing for BACKUP_PIN_DAYS).
  pinned_line="$(grep -m 1 -E '^(pinned: |backup_pin_missing: )' <<< "$out" || true)"
  [[ -z "$pinned_line" ]] || said+=("$(printf '%s' "$pinned_line" | cut -c1-200)")
  # A name outside the archive pattern, a pinned archive gone or changed, or a pile of archives after the pin
  # (backups-expire.sh says which): the run fails (unit_failed) until it is looked at; none of it is ever deleted
  # here. backup_odd_name and backup_pile are also left for the retention watch, which tells each by its name
  # (state/found.<rule>, there while it lasts). backup_unknown is for information only (the third attack's P1:
  # the timer key writes seals and log lines too): said in the line, never a failure, never a reason to delete.
  if grep -qE '^backup_(odd_name|pin_broken|pile): ' <<< "$out"; then
    printf '%s\n' "$(grep -E '^backup_(odd_name|pin_broken|pile): ' <<< "$out")" >&2
    unknown_failed=yes
    said+=("$(grep -E '^backup_(odd_name|pin_broken|pile): ' <<< "$out" | head -n 1 | cut -c1-300)")
  fi
  if grep -qE '^backup_unknown: ' <<< "$out"; then
    grep -E '^backup_unknown: ' <<< "$out"  # (whole, in the journal: for information only)
    said+=("$(grep -E '^backup_unknown: ' <<< "$out" | head -n 1 | cut -c1-300)")
  fi
  mkdir -p "$state"
  for rule in backup_odd_name backup_pile; do
    if grep -qE "^$rule: " <<< "$out"; then
      [[ -f "$state/found.$rule" ]] || printf '%s\n' "$now" > "$state/found.$rule"
    else
      rm -f "$state/found.$rule"
    fi
  done
else
  said+=("archives: BACKUP_DAYS not set, none removed")
fi

closed_left=0
if [[ -n "$closed_days" ]]; then
  gone=0
  # (find's list first, its exit checked: a folder that does not read is a failure, never "none past its days".)
  listed="$(mktemp)"
  trap 'rm -f "$listed"' EXIT
  find "$received" -maxdepth 1 -type f -name 'operator-[0-9][0-9][0-9][0-9].log' -print0 > "$listed" \
    || { closed_left=$((closed_left + 1)); echo "$received could not be read (find failed)" >&2; }
  # A closed year's copy is what a restore of an archive of that year (or of an earlier one) needs: it holds the
  # revocations made after the archive. It is never deleted while such an archive is still here, whatever its days.
  # The oldest archive's arrival (after the archives' own retention above); none: nothing holds a copy back.
  oldest="$(python3 -I -c 'import glob, os, sys
times = [os.stat(path).st_mtime for path in glob.glob(os.path.join(sys.argv[1], "backups", "backup-*.tar.gz"))]
print(int(min(times)) if times else "")' "$received")" \
    || { oldest=0; closed_left=$((closed_left + 1)); echo "$received/backups could not be read: no closed copy is deleted" >&2; }
  while IFS= read -r -d '' file; do
    year="${file##*/operator-}" year="${year%.log}"
    if [[ ! "$year" =~ ^20[0-9]{2}$ ]]; then
      said+=("$(basename "$file") is no year's name: passed over")
      continue
    fi
    end="$(python3 -I -c 'import datetime, sys
print(int(datetime.datetime(int(sys.argv[1]) + 1, 1, 1, tzinfo=datetime.timezone.utc).timestamp()))' "$year")"
    if (( now > end + closed_days * 86400 )) && [[ -n "$oldest" ]] && (( oldest < end )); then
      said+=("$(basename "$file") kept: an archive that arrived in $year or before is still here")
    elif (( now > end + closed_days * 86400 )); then
      # (|| true: a file system without the attribute has none to take off; the rm below is what is checked.)
      command -v chattr >/dev/null 2>&1 && { chattr -f -i "$file" 2>/dev/null || true; }
      rm -f -- "$file" || true  # (judged on the next line)
      if [[ -e "$file" ]]; then
        echo "NOT removed: $file" >&2
        closed_left=$((closed_left + 1))
      else
        gone=$((gone + 1))
      fi
    fi
  done < "$listed"
  said+=("closed years' log copies past $closed_days days: $gone removed")
else
  said+=("closed years' log copies: CLOSED_LOG_DAYS not set, none removed")
fi

fetch_days="${fetch_days:-1}"
gone=0 left=0
if [[ -f "$made" && ! -L "$made" ]]; then
  keep="$made.keep"
  : > "$keep"
  while read -r at you path; do
    [[ "$at" =~ ^[0-9]+$ && "$you" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$path" == /*/fetch.tar ]] || continue
    if (( now - at > fetch_days * 86400 )); then
      real_refused "$path"
      # As the account it belongs to, never root writing in a home. (|| true: judged on the next line by whether the
      # file is still there.) An account that no longer exists: root unlinks the name alone (rm follows no link).
      if [[ $EUID -eq 0 ]]; then
        if id -u "$you" >/dev/null 2>&1; then runuser -u "$you" -- rm -f -- "$path" || true; else rm -f -- "$path"; fi
      else
        rm -f -- "$path" || true
      fi
      if [[ -e "$path" ]]; then
        printf '%s %s %s\n' "$at" "$you" "$path" >> "$keep"
        left=$((left + 1))
      else
        gone=$((gone + 1))
      fi
    else
      printf '%s %s %s\n' "$at" "$you" "$path" >> "$keep"
    fi
  done < "$made"
  mv -f "$keep" "$made"
fi
said+=("fetch.tar left more than $fetch_days days: $gone removed")

# Each login's own mark (login-alert.py: one root-owned file per login in <marks>/logins, which the probe reads and
# passes on one by one) is removed after a week: the node takes a login of the last day only, and the single
# admin-login mark stays. The folder is root's (755): no link can be planted in it; find follows none.
logins="$(head -n 1 "$T/etc/cunho/login-mark-dir" 2>/dev/null || true)"
login_gone=0
if [[ "$logins" == /* && -d "$T$logins/logins" && ! -L "$T$logins/logins" && ! -L "$T$logins" ]]; then
  real_refused "$T$logins/logins"
  login_gone="$(find "$T$logins/logins" -maxdepth 1 -type f -name '[0-9]*-[0-9a-f]*' -mtime +7 -print -delete | wc -l | tr -d ' ')"
fi
said+=("login marks older than 7 days: $login_gone removed")

# Every step ran, whatever failed in another: the line says what each did, then a failure fails the run at its end.
line="$(date -u +%FT%TZ) second-retention: $(IFS=';'; printf '%s' "${said[*]}" | sed 's/;/; /g')"
fails=()
[[ -z "${archives_failed:-}" ]] || fails+=("the archives' retention FAILED (above)")
[[ -z "${unknown_failed:-}" ]] \
  || fails+=("the archives need a look (backup_odd_name, backup_pin_broken or backup_pile above): docs/VERIFIER-OPERATIONS.md section 7")
(( closed_left == 0 )) || fails+=("$closed_left closed year's log copies could not be removed (above)")
(( left == 0 )) || fails+=("$left fetch.tar could not be removed (kept in $made)")
if (( ${#fails[@]} > 0 )); then
  echo "$line"
  printf '%s\n' "${fails[@]}" >&2
  echo "this run is not counted as done" >&2
  exit 1
fi
# Only now, every step done: the moment the retention watch counts from.
mkdir -p "$state"
printf '%s\n' "$now" > "$state/second-retention.last"
echo "$line"
