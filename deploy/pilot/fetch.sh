#!/usr/bin/env bash
# The archives (and the log copy) brought from the second host to a node through the OPERATOR'S OWN MACHINE, as one
# file whose sha256 the second host prints and the node checks (docs/VERIFIER-OPERATIONS.md, runbook 5 step 3; 4.5; the
# monthly check; runbook 4). The node never holds a credential for any account of the second host but the timer
# key (which runs the receiver alone), and no agent is forwarded: the operator, who holds both logins, copies the
# file (`scp -3`, or two scp). Never a stream through `ssh -t`: a pty turns every line end of a binary stream into
# two bytes, and every archive arrives changed.
#
# On the second host, as root (installed there as /usr/local/sbin/cunho-fetch):
#   fetch.sh pack <you> [--days <n> | --not-after YYYY-MM-DDTHHMMSSZ | --newest [<n>]] [--no-log] [<received folder, /srv/cunho>]
#       makes ~<you>/fetch.tar, owned by <you>, mode 600: the archives with their seals (those that arrived in the
#       last <n> days, 8 by default; or those that arrived before <date>, for runbook 4; or the <n> newest of all,
#       10 unless said: this host cannot check a seal, and junk sent with the timer key arrives after the real ones,
#       so the node's backup-check walks them newest first to the first that verifies, naming those passed over), and
#       the log copy (operator.log, and the closed years' operator-<year>.log) unless --no-log; prints its sha256.
#       It checks the free space first, and streams: what root reads in the receiver's folder it reads through
#       hostfiles.py (no link followed, as the receiving account), and what it writes in <you>'s home it writes as
#       <you>, with no copy in between.
#   fetch.sh clean <you>
#       removes ~<you>/fetch.tar once the node has taken it (or when it is not wanted).
#
# On the node, as root (from the verified clone, /srv/pilot/src/deploy/pilot/fetch.sh):
#   fetch.sh get --local <file> <sha256> <new folder>
#       the file the operator copied here, checked against the sha256 the second host printed (typed by the
#       operator from what he read there), then read whole by Python's tarfile before anything is written: regular
#       files only, each under a name a fetch has, once; then written into <new folder> (made, mode 700). The file
#       is removed at the end, refused or not.
set -euo pipefail
umask 077

usage() {
  echo "usage: fetch.sh pack <you> [--days <n> | --not-after YYYY-MM-DDTHHMMSSZ | --newest [<n>]] [--no-log] [<received folder>]" >&2
  echo "       fetch.sh clean <you>" >&2
  echo "       fetch.sh get --local <file> <sha256 printed by pack> <new folder>" >&2
  exit 2
}
printable() { LC_ALL=C tr -c '[:print:]\n\t' '?'; }
# The room left free on a disk after a fetch (1 GiB; a test, never root, names less: its machine's disk is its own).
FLOOR=$((1 << 30))
if [[ $EUID -ne 0 && "${FETCH_FREE_FLOOR:-}" =~ ^[0-9]+$ ]]; then FLOOR="$FETCH_FREE_FLOOR"; fi
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# Where hostfiles.py is: beside this script in the clone, or where the second host installed it.
hostfiles="$here/hostfiles.py"
[[ -f "$hostfiles" ]] || hostfiles=/usr/local/lib/cunho/hostfiles.py
# The names a fetch holds, and nothing else.
NAMES='^(backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz(\.seal)?|operator(-[0-9]{4})?\.log)$'

home_of() {  # <you>'s home: the account's own (a test, never root, names one with FETCH_HOME)
  if [[ $EUID -ne 0 && -n "${FETCH_HOME:-}" ]]; then printf '%s\n' "$FETCH_HOME"; return; fi
  python3 -I -c 'import pwd, sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "$1" \
    || { echo "there is no account $1 on this host" >&2; exit 1; }
}
as_you() {  # a command run as <you> (root writes nothing into an account's home itself)
  local you="$1"
  shift
  if [[ $EUID -eq 0 ]]; then runuser -u "$you" -- "$@"; else "$@"; fi
}

command="${1:-}"
case "$command" in
pack)
  you="${2:-}"
  [[ "$you" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || usage
  shift 2
  select=(-mtime -8) what="arrived in the last 8 days" newest=0 log=yes
  while [[ "${1:-}" == --* ]]; do
    case "$1" in
      --days) [[ "${2:-}" =~ ^[0-9]{1,5}$ ]] || usage; select=(-mtime "-$2") what="arrived in the last $2 days"; shift 2 ;;
      # (The form restore.sh --not-after takes, YYYY-MM-DDTHHMMSSZ, UTC: the same moment given to both. It becomes a
      #  file of that time, which find compares with: no date parsing of find's own, GNU or BSD.)
      --not-after)
        [[ "${2:-}" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]] \
          || { echo "--not-after takes a moment as restore.sh does, YYYY-MM-DDTHHMMSSZ (UTC): not '${2:-}'" >&2; exit 2; }
        not_after_t="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}${BASH_REMATCH[5]}.${BASH_REMATCH[6]}"
        select=() what="arrived at or before $2"; shift 2 ;;
      --newest)
        newest=10
        if [[ "${2:-}" =~ ^[1-9][0-9]{0,3}$ ]]; then newest="$2"; shift; fi
        what="the $newest newest of all" select=(); shift ;;
      --no-log) log=no; shift ;;
      *) usage ;;
    esac
  done
  received="${1:-/srv/cunho}"
  # (A user's run, a test, never the real folder by default: under /nonexistent-cunho unless the test names its own.)
  [[ $EUID -eq 0 || -n "${1:-}" ]] || received="/nonexistent-cunho/srv/cunho"
  [[ $# -le 1 ]] || usage
  home="$(home_of "$you")"
  [[ -d "$received/backups" && ! -L "$received/backups" ]] || { echo "$received/backups is not a folder" >&2; exit 1; }
  [[ ! -e "$home/fetch.tar" && ! -L "$home/fetch.tar" ]] \
    || { echo "$home/fetch.tar is there already: fetch.sh get it, or fetch.sh clean $you" >&2; exit 1; }
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  if [[ -n "${not_after_t:-}" ]]; then
    TZ=UTC0 touch -t "$not_after_t" "$work/not-after" || { echo "that moment is not one touch takes" >&2; exit 2; }
    select=(! -newer "$work/not-after")
  fi
  # The archives by their arrival on this host (find -type f: never a link), each with its seal; --newest takes the
  # <n> newest of all, however old (when backups have stopped is when the check matters).
  archives=()
  while IFS= read -r -d '' file; do archives+=("${file##*/}"); done \
    < <(find "$received/backups" -maxdepth 1 -type f -name 'backup-*.tar.gz' ${select[@]+"${select[@]}"} -print0 | sort -z)
  (( ${#archives[@]} > 0 )) || { echo "no archive $what in $received/backups" >&2; exit 1; }
  if (( newest > 0 )); then
    (cd "$received/backups" && ls -1t -- "${archives[@]}") > "$work/by-age"
    archives=()
    while IFS= read -r name; do archives+=("$name"); done < <(head -n "$newest" "$work/by-age")
  fi
  items=() size=0
  size_of() { stat -c %s "$1" 2>/dev/null || stat -f %z "$1"; }
  for name in "${archives[@]}"; do
    for file in "$name" "$name.seal"; do
      [[ -f "$received/backups/$file" && ! -L "$received/backups/$file" ]] || continue
      items+=("$file=backups/$file")
      size=$(( size + $(size_of "$received/backups/$file") ))
    done
  done
  if [[ "$log" == yes ]]; then
    while IFS= read -r -d '' file; do
      items+=("${file##*/}=${file##*/}")
      size=$(( size + $(size_of "$file") ))
    done < <(find "$received" -maxdepth 1 -type f \( -name operator.log -o -name 'operator-[0-9][0-9][0-9][0-9].log' \) \
      -print0 | sort -z)
  fi
  # Room for the one file, and the receiver's own floor (1 GiB) left free: a fetch during an incident must not stop
  # the backups arriving.
  free_kb="$(df -Pk "$home" | awk 'NR == 2 { print $4 }')"
  [[ "$free_kb" =~ ^[0-9]+$ ]] && (( free_kb * 1024 > size + FLOOR + (1 << 20) * ${#items[@]} )) \
    || { echo "$home has not room for $(( size >> 20 )) MiB and the 1 GiB the receiver keeps free: nothing was made" >&2; exit 1; }
  # One stream: hostfiles.py packs as the receiving account, its sha256 is taken on the way, and <you> writes it.
  if ! python3 -I "$hostfiles" pack --in "$received" --max-file $((600 << 20)) --max-total $((1 << 40)) "${items[@]}" \
    | python3 -I -c '
import hashlib, os, sys
digest = hashlib.sha256()
while chunk := sys.stdin.buffer.read(1 << 20):
    digest.update(chunk)
    sys.stdout.buffer.write(chunk)
sys.stdout.flush()
os.write(3, (digest.hexdigest() + "\n").encode())' 3> "$work/sum" \
    | as_you "$you" sh -c 'umask 077; cat > "$1"' sh "$home/fetch.tar"; then
    as_you "$you" rm -f -- "$home/fetch.tar"
    echo "the fetch could not be made (the lines above say why): nothing was left in $home" >&2
    exit 1
  fi
  with="with the log copy"
  [[ "$log" == yes ]] || with="no log copy"
  echo "$home/fetch.tar: ${#items[@]} files ($what, $with), $(( size >> 10 )) KiB"
  # Written down, so that the daily retention (second-retention.sh) removes it if nobody cleans it.
  made=/var/lib/cunho-fetch/made
  [[ $EUID -eq 0 ]] || made="${FETCH_MADE:-}"
  if [[ -n "$made" ]]; then
    mkdir -p "$(dirname "$made")"
    printf '%s %s %s\n' "$(date -u +%s)" "$you" "$home/fetch.tar" >> "$made"
  fi
  echo "sha256 $(cat "$work/sum")"
  echo "copy it through your own machine, and give the node that sha256 (docs/VERIFIER-OPERATIONS.md, runbook 5 step 3):"
  echo "  scp -3 $you@<this host>:fetch.tar root@<node>:/root/fetch.tar"
  echo "  (on the node)  /srv/pilot/src/deploy/pilot/fetch.sh get --local /root/fetch.tar $(cat "$work/sum") <new folder>"
  echo "  (here, after)  cunho-fetch clean $you"
  ;;
clean)
  you="${2:-}"
  [[ "$you" =~ ^[a-z_][a-z0-9_-]{0,31}$ && $# -eq 2 ]] || usage
  home="$(home_of "$you")"
  as_you "$you" rm -f -- "$home/fetch.tar"
  echo "removed $home/fetch.tar"
  ;;
get)
  [[ "${2:-}" == --local && $# -eq 5 ]] || usage
  given="$3" wanted="$4" folder="$5"
  # On the node, as root, from the verified clone only (/srv/pilot/src): its HEAD a tag, nothing changed or added.
  # (deploy.sh checks the tag's signature on every command; this script reads what it unpacks itself, and asks only
  # that the tree it runs from is the one the last check passed.)
  if [[ $EUID -eq 0 ]]; then
    top="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
    git -C "$top" describe --tags --exact-match HEAD >/dev/null 2>&1 \
      && [[ -z "$(git -C "$top" status --porcelain --untracked-files=all 2>/dev/null)" ]] \
      || { echo "fetch.sh get runs from the verified clone, unchanged (deploy verify): not from $top" >&2; exit 1; }
  fi
  [[ -f "$given" && ! -L "$given" ]] || { echo "$given is not a regular file here" >&2; exit 1; }
  # The copied file goes at the end, taken or refused (a mistyped sha256 or folder included): a full copy of the
  # archives is not left in /root. Copy it again for another try.
  trap 'if [[ -e "$given" ]]; then rm -f -- "$given"; echo "removed $given here" >&2; fi' EXIT
  [[ "$wanted" =~ ^[0-9a-f]{64}$ ]] || { echo "the sha256 is 64 hex digits, as pack printed it" >&2; exit 2; }
  [[ ! -e "$folder" && ! -L "$folder" ]] || { echo "$folder is there already: name a new folder" >&2; exit 1; }
  ours="$(sum "$given" | cut -d' ' -f1)"
  if [[ "$ours" != "$wanted" ]]; then
    echo "the file changed on the way (the second host printed $wanted, here it is $ours): nothing was unpacked." >&2
    echo "Pack and copy again; never through ssh -t." >&2
    exit 1
  fi
  mkdir -m 700 "$folder"
  # Read whole by tarfile before one byte is written: every member a regular file, under a name a fetch has, once.
  # (No listing piped into an early-exiting grep: a check is never hidden by a stage killed half way.)
  if ! said="$(python3 -I - "$given" "$folder" "$NAMES" "$FLOOR" <<'PY' 2>&1
import os, re, shutil, sys, tarfile
given, folder, names = sys.argv[1], sys.argv[2], re.compile(sys.argv[3])
# What one member may hold (as the receiver caps them: an archive 512 MiB, a log copy 256 MiB a year, a seal one
# line), all of them together, and the room that stays free on this disk after them (the data of the node, its
# journal and Docker are on it).
CAPS = ((".tar.gz", 512 << 20), (".seal", 400), (".log", 256 << 20))
TOTAL, FLOOR = 8 << 30, int(sys.argv[4])
with tarfile.open(given, mode="r:") as archive:
    members = archive.getmembers()
    seen, total = set(), 0
    for member in members:
        shown = member.name.encode("unicode_escape").decode("ascii")[:120]
        # A plain file only: never a GNU sparse member, whose holes would be written out as zeros (a small tar that
        # fills the disk), nor any other kind tarfile counts as a file.
        if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None:
            sys.exit(f"fetch.tar holds {shown!r}, which is not a plain regular file: refused, nothing was written")
        cap = next((most for end, most in CAPS if member.name.endswith(end)), 0)
        if member.size > cap:
            sys.exit(f"fetch.tar holds {shown!r} of {member.size} bytes, more than such a file can be: refused")
        total += member.size
        if not names.fullmatch(member.name) or member.name in seen:
            sys.exit(f"fetch.tar holds a name a fetch never has, or one twice ({shown!r}): refused, nothing was written")
        seen.add(member.name)
    if not any(name.endswith(".tar.gz") for name in seen):
        sys.exit("fetch.tar holds no archive: refused")
    if total > TOTAL:
        sys.exit(f"fetch.tar would unpack to {total >> 20} MiB, more than a fetch can be: refused")
    free = shutil.disk_usage(folder).free
    if free < total + FLOOR:
        sys.exit(f"{folder}: {free >> 20} MiB free, not enough for {total >> 20} MiB and {FLOOR >> 20} MiB left free: refused")
    for member in members:
        source = archive.extractfile(member)
        out = os.open(os.path.join(folder, member.name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, "wb") as target:
            while chunk := source.read(1 << 20):
                target.write(chunk)
            # Its arrival on the second host, as the pack carries it: the one moment there the sender did not choose
            # (restore.sh --not-after judges by it). Flushed first: a write left in the buffer, made at the close,
            # would move the time to now again.
            target.flush()
            os.utime(target.fileno(), (member.mtime, member.mtime))
        print(member.name)
PY
)"; then
    printf '%s\n' "$said" | printable >&2
    rm -rf -- "$folder"
    exit 1
  fi
  # Written down, so that the node's daily retention (log-retention.sh) removes the folder after its days.
  fetched=/var/lib/cunho-timers/fetched
  [[ $EUID -eq 0 ]] || fetched="${FETCH_STATE:-}"
  if [[ -n "$fetched" ]]; then
    mkdir -p "$(dirname "$fetched")"
    printf '%s %s\n' "$(date -u +%s)" "$(cd "$folder" && pwd -P)" >> "$fetched"
  fi
  echo "$folder: the sha256 the second host printed, and:"
  printf '%s\n' "$said" | printable | sed 's/^/  /'
  rm -f -- "$given"
  echo "removed $given here; on the second host, as root:   cunho-fetch clean <you>"
  ;;
*)
  usage
  ;;
esac
