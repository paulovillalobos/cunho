#!/usr/bin/env bash
# On the pilot node's host: one archive to the second host. Once a day by cunho-backup.timer; at once, by
# cunho-backup.path, each time the applied set is written (`till confirm`, `till revoke`, `apply`, `cert load`,
# `key rotate master`); and by hand after `key rotate k0` and `key forget`, which do not write the set (each archive
# has its own moment in its name, and none replaces another).
#
# In it: the applied set (which holds the tills), the wrapped keys, the party files, the pilot root and the test
# roots (certificates, no keys), the usage counters, the operator log, and the node's proxy configuration, compose
# file and environment file. Never in it: the node key K0, the alert tokens, the store of sessions and verdicts.
# The wrapped keys are useless without K0, of which the owner holds one offline copy; a restore needs both.
#
#   CUNHO_DATA      the verifier's data directory on the host (the volume)
#   CUNHO_PARTIES   the directory of party files
#   CUNHO_CONFIG    files and directories of the host to take as they are, separated by spaces (no spaces or
#                   wildcards in a name): the pilot root, the test roots, the proxy configuration, the compose
#                   file, the environment file
#   CUNHO_NEVER     the files that must never leave the node, whatever they are called, separated by spaces: the
#                   node key, the alert tokens file and, only while a rotation is under way and it exists, the next
#                   node key. The run stops if the archive would hold an exact copy of any of them, if one of
#                   them is not a file here (a mistyped name would otherwise guard nothing), or if this is not set.
#   CUNHO_EXPORT    the command that prints the counters: "docker compose -f /srv/pilot/compose.yaml exec -T
#                   verifier python -m cunho_verifier counters --export"
#   CUNHO_SECOND    how the second host is reached: "ssh -i /etc/cunho/timer_key -o BatchMode=yes cunho@second"
#   CUNHO_SEAL      the command that seals an archive under the node key (it is given the moment and the sha256):
#                   "docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -m cunho_verifier
#                   backup seal". The seal goes with the archive, and a restore checks it with the offline copy of
#                   K0 before it unpacks anything. Without it no backup is made at all (and install.sh refuses
#                   timers without it).
#   CUNHO_CHECK     the command that checks the sealed archive as a restore will, given the seal line and the archive
#                   on standard input, run from the IMAGE and never in the running container (timers.env.example:
#                   "docker run --rm -i --network none --read-only ... cunho-verifier-pilot:current python -m
#                   cunho_verifier backup verify"). An archive a restore would refuse is not sent: the run fails, and
#                   the node tells its channels (unit_failed). Without it no backup is made.
#   CUNHO_AGAIN     what starts one more backup when the applied set changed while this one ran (timers.env.example:
#                   "systemctl start --no-block cunho-backup-soon.service")
#   CUNHO_UID       the uid that must own every file read from the data and party folders (default: whoever owns
#                   each folder; root never)
#
# The data and party folders belong to the verifier's container. Nothing in them is opened by name here: they are
# read by hostfiles.py (beside this script, or /usr/local/lib/cunho/hostfiles.py), which follows no link, takes
# regular files of the folder's owner only, reads them as that owner, and caps their size. A link, a device or a
# pipe planted there stops the backup, and is said.
#
# What this archive is: a compressed tar in the clear. Only the wrapped keys in it are encrypted (under K0). The
# customer list, the party host names, every till's id, place and token hash, the counters and the operator log with
# every note written into it can be read by whoever holds the archive. Its seal makes it tamper-evident, not secret.
set -euo pipefail
set -f  # a name is a name: no wildcard in a setting is expanded
umask 077

data="${CUNHO_DATA:?}"
parties="${CUNHO_PARTIES:?}"
: "${CUNHO_NEVER:?name the files that must never be in a backup (the node key, the alert tokens)}"
# An unsealed backup is one a restore refuses: none is made.
: "${CUNHO_SEAL:?name the command that seals the archive (timers.env.example): no backup is made without a seal}"
: "${CUNHO_CHECK:?name the command that checks the sealed archive (timers.env.example): no backup is made unchecked}"
# CUNHO_SECOND is the whole command that reaches the receiver (timers.env.example: "ssh -i ... cunho-recv@<host>"),
# never a bare host name: a value whose first word runs nothing is said here, before an archive is made.
read -r second_first _ <<< "${CUNHO_SECOND:?name how the second host is reached (timers.env.example)}" || true
command -v -- "$second_first" >/dev/null 2>&1 \
  || { echo "CUNHO_SECOND does not start with a command (it starts with '$(printf '%s' "$second_first" | LC_ALL=C tr -c '[:print:]' '?')'): it is the whole ssh command of timers.env.example, with only the host at its end changed. Nothing was made" >&2; exit 1; }
# And it pins the second host's key, judged at every run (common.sh second_judged, ssh-line.py), and the archive
# goes by the very words judged (second_run): a line edited after the install is looked at again.
common="$(dirname "${BASH_SOURCE[0]}")/common.sh"
[[ -f "$common" ]] || common=/usr/local/lib/cunho/common.sh
[[ $EUID -eq 0 || -f "$(dirname "${BASH_SOURCE[0]}")/common.sh" ]] || common=/nonexistent-cunho/common.sh
# shellcheck source=deploy/pilot/common.sh
. "$common"
second_judged "$CUNHO_SECOND" >/dev/null \
  || { echo "nothing was made: CUNHO_SECOND must be timers.env.example's line (the line above says why)" >&2; exit 1; }
hostfiles="$(dirname "${BASH_SOURCE[0]}")/hostfiles.py"
[[ -f "$hostfiles" ]] || hostfiles=/usr/local/lib/cunho/hostfiles.py
[[ $EUID -eq 0 || -f "$(dirname "${BASH_SOURCE[0]}")/hostfiles.py" ]] || hostfiles=/nonexistent-cunho/hostfiles.py
owner=()
[[ -n "${CUNHO_UID:-}" ]] && owner=(--uid "$CUNHO_UID")
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/backup/config"

# The applied set as it is before anything is packed: compared at the end, so that a write made while this ran (a
# till revoked between the pack and the send) gets a backup of its own (CUNHO_AGAIN).
# (|| true: a set that does not read gives no digest; the pack below then fails on it, said.)
set_digest() { python3 -I "$hostfiles" digest --in "$data" "${owner[@]+"${owner[@]}"}" applied.json $((1 << 30)) 2>/dev/null || true; }
set_before="$(set_digest)"

# The container's folders, through hostfiles.py: written by it as a tar of files and folders, and unpacked here.
python3 -I "$hostfiles" pack --in "$data" "${owner[@]+"${owner[@]}"}" backup/data/applied.json=applied.json \
  --flat backup/data/keys=keys 'backup/data/operator.log=operator.log?' > "$work/data.tar" \
  || { echo "the data directory could not be read as it must be: nothing was sent" >&2; exit 1; }
# Files of one level, under the names a restore takes ([A-Za-z0-9][A-Za-z0-9._-]*): an editor's swap file, a
# sub-folder or a name a restore refuses stops the backup here, named, instead of making archives no restore takes.
python3 -I "$hostfiles" pack --in "$parties" "${owner[@]+"${owner[@]}"}" --flat backup/parties=. > "$work/parties.tar" \
  || { echo "the party folder could not be read as it must be (the line above names what): nothing was sent" >&2; exit 1; }
tar -x -C "$work" -f "$work/data.tar"
tar -x -C "$work" -f "$work/parties.tar"
rm -f "$work/data.tar" "$work/parties.tar"
for item in ${CUNHO_CONFIG:-}; do
  name="$(basename "$item")"
  [[ -e "$work/backup/config/$name" ]] && { echo "CUNHO_CONFIG names two things called $name" >&2; exit 1; }
  cp -RP "$item" "$work/backup/config/"  # (root's own files; a link among them is copied as a link, and refused below)
done
${CUNHO_EXPORT:?} | head -c $((16 * 1024 * 1024)) > "$work/backup/counters.json"
# The counters are one JSON object: an error message from the container is not a backup of them.
first="$(head -c 1 "$work/backup/counters.json")"
last="$(tail -c 2 "$work/backup/counters.json" | tr -d '\n')"
[[ "$first" == "{" && "$last" == "}" ]] || { echo "the counters were not exported" >&2; exit 1; }

# What a configuration folder may hold beside what was meant: stores and process files.
find "$work/backup/config" \( -name '*.db' -o -name '*.db-*' -o -name 'pid' \) -exec rm -rf {} +
# Files and folders, and nothing else: a restore refuses an archive that holds a link or a device.
if [[ -n "$(find "$work/backup" ! -type f ! -type d -print -quit)" ]]; then
  echo "the backup would hold something that is neither a file nor a folder ($(find "$work/backup" ! -type f \
! -type d -print -quit)): nothing was sent" >&2
  exit 1
fi
# What must never leave the node, by its content and not by its name.
for secret in $CUNHO_NEVER; do
  [[ -f "$secret" ]] || { echo "CUNHO_NEVER names $secret, which is not a file here" >&2; exit 1; }
  while IFS= read -r -d '' held; do
    if cmp -s "$secret" "$held"; then
      echo "the backup would hold a copy of $secret: nothing was sent" >&2
      exit 1
    fi
  done < <(find "$work/backup" -type f -print0)
done

# (COPYFILE_DISABLE: a Mac's tar adds no files of its own; it means nothing elsewhere.)
COPYFILE_DISABLE=1 tar -C "$work" -czf "$work/backup.tar.gz" backup
if command -v sha256sum >/dev/null 2>&1; then digest="$(sha256sum "$work/backup.tar.gz" | cut -d' ' -f1)"
else digest="$(shasum -a 256 "$work/backup.tar.gz" | cut -d' ' -f1)"; fi
stamp="$(date -u +%FT%H%M%SZ)"
seal="$(${CUNHO_SEAL} "$stamp" "$digest" | head -c 400)" || { echo "the archive could not be sealed: nothing was sent" >&2; exit 1; }
[[ "$seal" =~ ^cunho-backup-seal\ 1\ ${stamp}\ ${digest}\ ([0-9a-f]{64})$ ]] \
  || { echo "the seal that came back is not this archive's: nothing was sent" >&2; exit 1; }
# Checked as a restore checks it, from the image, before it goes: what a restore would refuse is never sent.
checked="$(${CUNHO_CHECK} "$seal" < "$work/backup.tar.gz" 2>&1)" \
  || { echo "a restore would refuse this archive ($(printf '%s' "$checked" | tail -n 1 | LC_ALL=C tr -c '[:print:]' '?')): nothing was sent" >&2; exit 1; }
# The archive goes with its seal: the second host keeps both, the seal beside the archive.
second_run "$CUNHO_SECOND" "backup $stamp $digest ${BASH_REMATCH[1]}" < "$work/backup.tar.gz"
echo "sent backup-$stamp.tar.gz, sealed"
# The node's own word that it sent this archive, in its operator log (the log copy carries it to the second host,
# where only an archive so named, with this digest, counts as a backup: backups-expire.sh). A line that cannot be
# written fails the run: the archive is there, but counts for nothing until a later backup's line arrives.
python3 -I "$hostfiles" append --in "$data" "${owner[@]+"${owner[@]}"}" operator.log \
  "$(date -u +%FT%TZ) backup: sent backup-$stamp.tar.gz sha256 $digest" \
  || { echo "sent, but its line could not be written to the operator log: the second host will not count it" >&2; exit 1; }
if [[ "$(set_digest)" != "$set_before" ]]; then
  echo "the applied set changed while this backup ran: one more follows"
  if [[ -n "${CUNHO_AGAIN:-}" ]]; then
    ${CUNHO_AGAIN} || { echo "CUNHO_AGAIN failed: the change waits for the next write or the daily backup" >&2; exit 1; }
  else
    echo "CUNHO_AGAIN is not set: the change waits for the next write or the daily backup" >&2
  fi
fi
