#!/usr/bin/env bash
# On the pilot node's host, every minute (cunho-log-copy.timer): send the lines the operator log gained since the
# last run to the second host, which appends them to its copy. The verifier's container cannot do this itself: it
# is read-only and has no SSH client.
#
#   CUNHO_DATA     the verifier's data directory on the host (the volume), where operator.log is
#   CUNHO_STATE    a directory of the host for this script's own mark (default /var/lib/cunho-timers)
#   CUNHO_SECOND   how the second host is reached: "ssh -i /etc/cunho/timer_key -o BatchMode=yes cunho@second"
#
# Only whole lines are sent, the second host appends them only if all of them arrived, and the mark moves only
# when it said so: a run that fails sends the same lines again next minute, and nothing is skipped or half sent.
# A run with nothing new to send says only "seen", so that the second host knows the copy still runs: its probe
# tells the operator when neither lines nor that word have come for ten minutes (log_copy_missing).
# (At most a megabyte goes in one run; a longer backlog follows in the next ones.)
#
# The log lies in the container's data directory: it is never opened by name here, as root. hostfiles.py (beside
# this script, or /usr/local/lib/cunho/hostfiles.py) reads it without following a link, as the folder's owner, and
# only if it is a regular file of that owner: a link planted in its place stops the copy, and is said.
#
# A log that is no longer the one copied so far (shorter than what was sent, or whose first bytes are not the ones
# sent: rewritten in place, replaced, restored) is told to the second host as a line of its own before its copy
# starts again from its first line. (The node's log is the container's to write: what this sees is that it changed,
# not who changed it. The yearly closing of the log removes the mark first, and is not told.)
set -euo pipefail

log="${CUNHO_DATA:?}/operator.log"
# CUNHO_SECOND is the whole command that reaches the receiver (timers.env.example), never a bare host name.
read -r second_first _ <<< "${CUNHO_SECOND:?name how the second host is reached (timers.env.example)}" || true
command -v -- "$second_first" >/dev/null 2>&1 \
  || { echo "CUNHO_SECOND does not start with a command (it starts with '$(printf '%s' "$second_first" | LC_ALL=C tr -c '[:print:]' '?')'): it is the whole ssh command of timers.env.example, with only the host at its end changed. Nothing was sent" >&2; exit 1; }
# And it pins the second host's key, judged at every run, and every request goes by the very words judged
# (common.sh second_judged and second_run, ssh-line.py).
common="$(dirname "${BASH_SOURCE[0]}")/common.sh"
[[ -f "$common" ]] || common=/usr/local/lib/cunho/common.sh
[[ $EUID -eq 0 || -f "$(dirname "${BASH_SOURCE[0]}")/common.sh" ]] || common=/nonexistent-cunho/common.sh
# shellcheck source=deploy/pilot/common.sh
. "$common"
second_judged "$CUNHO_SECOND" >/dev/null \
  || { echo "nothing was sent: CUNHO_SECOND must be timers.env.example's line (the line above says why)" >&2; exit 1; }
state="${CUNHO_STATE:-/var/lib/cunho-timers}"
# (A user's run, a test, never the real folders by default: under /nonexistent-cunho unless the test names its own.)
[[ $EUID -eq 0 || -n "${CUNHO_STATE:-}" ]] || state="/nonexistent-cunho/var/lib/cunho-timers"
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
if [[ $EUID -ne 0 ]]; then python3 -I -c "$REAL_CHECK" "${CUNHO_TEST_ROOT:-}" "$state" || exit 1; fi  # (what it writes; the log is only read)
mkdir -p "$state"
mark="$state/log.offset"
# Held by the yearly closing (deploy.sh year-close) from its last copy until the second host has closed its file:
# nothing is sent and the mark does not move, whoever started this run.
if [[ -f "$state/log-copy.hold" ]]; then
  echo "held by the yearly closing of $(head -c 8 "$state/log-copy.hold"): nothing sent"
  exit 0
fi
hostfiles="$(dirname "${BASH_SOURCE[0]}")/hostfiles.py"
[[ -f "$hostfiles" ]] || hostfiles=/usr/local/lib/cunho/hostfiles.py
[[ $EUID -eq 0 || -f "$(dirname "${BASH_SOURCE[0]}")/hostfiles.py" ]] || hostfiles=/nonexistent-cunho/hostfiles.py
owner=()
[[ -n "${CUNHO_UID:-}" ]] && owner=(--uid "$CUNHO_UID")
hf() { python3 -I "$hostfiles" "$1" --in "$CUNHO_DATA" --max-file $((1 << 40)) "${owner[@]+"${owner[@]}"}" "${@:2}"; }
if [[ ! -e "$log" && ! -L "$log" ]]; then
  # No log: a node before its first command, which has an applied set or soon will. Anything else is a setting
  # that names the wrong folder, and must not be told to the second host as a copy that runs.
  [[ -f "$CUNHO_DATA/applied.json" ]] || { echo "CUNHO_DATA names no data directory of a verifier" >&2; exit 1; }
  second_run "$CUNHO_SECOND" seen
  exit 0
fi

# One run at a time: a run by hand beside the timer's would send the same lines twice.
if command -v flock >/dev/null 2>&1; then
  exec 9> "$state/log.lock"
  flock -n 9 || exit 0
fi

sent=0
# The mark: one line, `<bytes sent> <sha256 of those bytes>`, replaced whole (written beside, renamed), so the two
# can never disagree after a run that stopped half way. (A mark of an earlier release holds the offset alone, its
# digest in log.offset.sha256: taken once, then written in the one form.)
digest_sent=""
if [[ -f "$mark" ]]; then
  # (|| true: a mark without a line end reads all the same, and is checked as numbers below.)
  read -r sent digest_sent < "$mark" || true
  if [[ -z "$digest_sent" && -f "$mark.sha256" ]]; then digest_sent="$(cat "$mark.sha256")"; fi
fi
[[ "$sent" =~ ^[0-9]+$ ]] || sent=0
part="$state/.lines.$$"
trap 'rm -f "$part"' EXIT
# One read of the log, through one open file: the digest of what was sent, the whole lines after it (into $part), and
# the digest of both, all from the same bytes (a log swapped in while this runs cannot pass for the one copied).
take() {  # sets: before after whole got size
  local said
  rm -f "$part"
  said="$(hf chunk operator.log "$1" 1000000 "$part")" \
    || { echo "the operator log is not a regular file of the verifier's: not copied" >&2; exit 1; }
  read -r before after whole got size <<< "$said"
  [[ "$whole" =~ ^[0-9]+$ && "$got" =~ ^[0-9]+$ && "$size" =~ ^[0-9]+$ ]] \
    || { echo "the operator log could not be read" >&2; exit 1; }
}
take "$sent"
# A log shorter than what was sent, or whose first bytes are not those sent, is another log: said, and its copy
# goes on from its start.
other=""
if [[ "$before" == "short" ]]; then
  other="it is shorter than the $sent bytes copied"
elif (( sent > 0 )) && [[ -n "$digest_sent" ]] && [[ "$before" != "$digest_sent" ]]; then
  other="its first $sent bytes are not the ones copied"
fi
if [[ -n "$other" ]]; then
  printf '%s log-copy: the operator log on the node is not the one copied so far (%s): rewritten, replaced or restored; its copy starts again from its first line\n' \
    "$(date -u +%FT%TZ)" "$other" > "$state/.notice"
  second_run "$CUNHO_SECOND" "log $(wc -c < "$state/.notice" | tr -d ' ')" < "$state/.notice"
  rm -f "$state/.notice" "$mark.sha256"
  sent=0
  echo "0 " > "$mark.new" && mv "$mark.new" "$mark"
  take 0
fi
(( got == 0 )) && { second_run "$CUNHO_SECOND" seen; exit 0; }
if (( whole == 0 )); then
  # No whole line yet. If that is a megabyte without a line end, it is not a log line, and the copy stops here
  # for good unless someone looks: said, as a failure.
  (( got < 1000000 )) && { second_run "$CUNHO_SECOND" seen; exit 0; }
  echo "the operator log holds a line longer than a megabyte: the copy cannot go past it" >&2
  exit 1
fi
second_run "$CUNHO_SECOND" "log $whole" < "$part"
# What was copied, by its digest (from the very bytes sent): the next run tells a log whose first bytes changed.
printf '%s %s\n' "$((sent + whole))" "$after" > "$mark.new"
mv "$mark.new" "$mark"
rm -f "$mark.sha256"
