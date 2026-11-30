#!/usr/bin/env bash
# Restore the pilot verifier onto a fresh node, from one backup archive and the offline copy of the node key.
# Run as root on the NEW node, from the clone of the repository there:
#
#   /srv/pilot/src/deploy/pilot/restore.sh [--unsealed] <backups folder, or one archive> [<release tag>]
#
# The archives are those backup.sh sent to the second host, each with its seal beside it (backup-<moment>.tar.gz
# and backup-<moment>.tar.gz.seal). Fetch them from there as root of the second host (the node's timer key can only
# add to it, and the archives are readable by the receiving account alone): the newest few, with their seals, into
# one folder of this node. The script takes the newest archive whose seal verifies under the node key, by the
# moment the seal names, never by a file name. The tag is the release that ran: without it, the tag the clone in
# /srv/pilot/src has checked out. Nothing of the archive decides what runs: compose.yaml, the Caddyfile and
# pilot.env templates, and the release come from that tag; the node's own Caddyfile and pilot.env from the private
# repository of its configuration; from the archive only data is taken, and only files and folders.
#
# A backup made before backups were sealed has no seal. It is taken only with --unsealed, which names one archive,
# says a WARNING, and still refuses links, devices and names a backup never has: whoever could write to the second
# host could have written it.
#
# The steps are those of the written restore procedure. Before this script: rent the node, install Docker with
# its compose plugin, git and python3, and clone the repository to /srv/pilot/src at the tag. Then, here:
#   1  the host: host-check.sh, and the firewall rules of egress.sh (YOUR TURN if anything does not hold)
#   2  the stack's files from the tag: compose.yaml, and the Caddyfile and pilot.env (YOUR TURN: this node's own,
#      from the private repository of its configuration)
#   3  the node key, the alert tokens, the pilot root and the test roots: YOUR TURN (the offline copy of K0)
#   4  build the image at the tag
#   5  the archive: its seal verified under the node key in place, before anything of it is unpacked; then its
#      members checked (files and folders only) and its data unpacked into the work folder
#   6  put back the data: the applied set (with every till), the wrapped keys, the operator log, the party files
#      (made beside, as data.restoring and parties.restoring, and renamed into place as the step's last act)
#   7  import the usage counters, from the sealed archive (`counters --import-backup`)
#   8  revoke again every till the operator log says was revoked: the second host's copy holds the revocations
#      made after the archive (YOUR TURN: fetch it)
#   9  write the restored mark (the process then starts STOPPED, reason `restored`, until `cv resume`), start the
#      verifier, announced by the deploy mark, and wait until it says it is ready
#  10  the timers and their SSH key: YOUR TURN (add the new key on the second host)
#  11  DNS: YOUR TURN (point every name at this node)
#  12  check the Caddyfile, start the proxy and wait for its certificates
#  13  one probe round on the second host: YOUR TURN
#
# A REHEARSAL (--rehearsal, on a scratch node, from a fetch.tar of the production archives) is safe by construction:
# it does steps 1 to 9 as a restore does, then refuses the production-only ones and says what it skipped: no timer
# key, so nothing is ever sent to the second host (10); no DNS and no proxy, so nothing asks for a certificate of a
# production name (11, 12); each name's readiness is asked inside the container instead, never through public DNS;
# no probe round (13). It ends with step 14: once the times are kept off this machine, it stops the stack and
# destroys the rehearsal's K0 copy, data, party files and work folder, and says to delete the machine at the
# provider (its disk held K0, the master secret and every party's key).
#
# The time of each step is printed and added to /srv/pilot/restore.record, so that a rehearsal leaves its times
# behind. Run again after each "YOUR TURN", with the same arguments: a step that is done is not done twice, and a
# step that was cut short (a full disk) starts again from its beginning, after removing what it had begun. Nothing
# that exists is overwritten: the script stops if this node already holds a deployment.
set -euo pipefail
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/pilot/common.sh
. "$here/common.sh"

unsealed=no not_after="" rehearsal=no
usage="usage: restore.sh [--rehearsal] [--unsealed] [--not-after YYYY-MM-DDTHHMMSSZ] [--log-copy-as-is] <backups folder, or one archive> [<release tag>]"
log_copy_as_is=no
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --unsealed) unsealed=yes; shift ;;
    # After a compromise: no archive whose seal names a later moment is taken (the intruder held K0, and could seal
    # an archive of its own state under any moment before now). Runbook 4 gives the moment the compromise may have
    # begun, and fetches by arrival on the second host too.
    --not-after) not_after="${2:-}"; shift 2 || die "$usage" ;;
    # The second host's log copy taken as it is, even empty or without the archive's last line (step 8): said once,
    # on purpose, when the copy is known to be all there is.
    --log-copy-as-is) log_copy_as_is=yes; shift ;;
    # A rehearsal on a scratch node: never the production-only steps (see the head of this file).
    --rehearsal) rehearsal=yes; shift ;;
    *) die "$usage" ;;
  esac
done
[[ -z "$not_after" || "$not_after" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$ ]] \
  || die "--not-after takes a moment as the seals write it, YYYY-MM-DDTHHMMSSZ (UTC): not '$not_after'"
source_given="${1:-}"
tag="${2:-}"
[[ -n "$source_given" && $# -le 2 ]] || die "$usage"
need_root
need_tools docker git gpg tar curl systemctl ssh-keygen ssh sed awk install cmp python3 iptables
[[ -e "$source_given" ]] || die "$source_given is not here"
if [[ "$unsealed" == yes && ! -f "$source_given" ]]; then
  die "--unsealed names one archive, not a folder: an unsealed archive is never chosen among others"
fi

work="$PILOT_DIR/restore"
record="$PILOT_DIR/restore.record"
REHEARSAL_FLAG="$HOST_ROOT/etc/cunho/rehearsal"

# A rehearsal runs on a scratch machine only. Before it changes anything (the first time it runs here), it looks
# for a node: a deployment in the data folder, the role file saying node, the timers' key, a container of the
# stack, or a name of the Caddyfile that resolves to an address of this machine. Any one of them: it refuses.
if [[ "$rehearsal" == yes && ! -f "$work/began-with" ]]; then
  found=()
  [[ -e "$PILOT_DIR/data/applied.json" || -e "$PILOT_DIR/data/keys" ]] && found+=("a deployment in $PILOT_DIR/data")
  [[ "$(head -c 32 "$HOST_ROOT/etc/cunho/host-role" 2>/dev/null | tr -d '\n')" == node ]] \
    && found+=("$HOST_ROOT/etc/cunho/host-role says node")
  [[ "$(head -c 32 "$HOST_ROOT/etc/cunho/host-role" 2>/dev/null | tr -d '\n')" == second-host ]] \
    && found+=("$HOST_ROOT/etc/cunho/host-role says second-host")
  [[ -d "$HOST_ROOT/srv/cunho/backups" ]] && found+=("a second host's backups folder $HOST_ROOT/srv/cunho/backups")
  [[ -e "$TIMER_KEY" ]] && found+=("the timers' key $TIMER_KEY")
  # (Docker that cannot be asked counts as a finding: the guard never passes for want of an answer.)
  if containers="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null)"; then
    [[ -z "$containers" ]] || found+=("a container of the stack $PROJECT")
  else
    found+=("docker ps did not answer")
  fi
  if [[ -f "$PILOT_DIR/Caddyfile" ]]; then
    here_names="$(sed -n 's/^\([a-z0-9][a-z0-9.-]*\)[[:space:]]*{[[:space:]]*$/\1/p' "$PILOT_DIR/Caddyfile" | python3 -I -c '
import socket, sys
for name in sys.stdin.read().split():
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(name, None)}
    except OSError:
        continue
    for address in addresses:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.bind((address, 0))  # binds only to an address of this machine
            print(name)
            break
        except OSError:
            pass' 2>/dev/null)" || found+=("the names of the Caddyfile could not be looked at")
    [[ -z "$here_names" ]] || found+=("names that resolve to this machine: $(tr '\n' ' ' <<< "$here_names")")
  fi
  if (( ${#found[@]} > 0 )); then
    die "this machine looks like a node ($(printf '%s; ' "${found[@]}")): a rehearsal runs on a scratch machine \
only, and nothing was changed here"
  fi
fi
# And the other way: a real restore never runs on a machine a rehearsal has made a scratch one.
if [[ "$rehearsal" != yes && -e "$REHEARSAL_FLAG" ]]; then
  die "$REHEARSAL_FLAG is here: this machine is a rehearsal's scratch machine (its stack forwards nothing). A real \
restore goes onto a node of its own; to end the rehearsal: restore.sh --rehearsal <the same arguments>"
fi
mkdir -p "$PILOT_DIR" "$work/done"
chmod 700 "$work"

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
stamp() { printf '%s  %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$record"; }
# The second host's log copy, when fetch.sh brought it with the archives (operator.log, and the closed years'
# operator-<year>.log, oldest first: an archive made before a 1 January closing has its lines in the closed file),
# put together as the restore's one copy, operator.log.second. (The whole fetch was checked by fetch.sh get against
# the sha256 the second host printed.)
take_fetched_log() {
  local folder="$source_given" file parts=()
  [[ -d "$folder" && ! -f "$work/operator.log.second" ]] || return 0
  for file in "$folder"/operator-[0-9][0-9][0-9][0-9].log "$folder/operator.log"; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    parts+=("$file")
  done
  (( ${#parts[@]} > 0 )) || return 0
  cat "${parts[@]}" > "$work/operator.log.second.new"
  mv "$work/operator.log.second.new" "$work/operator.log.second"
  stamp "       the log copy: $(printf '%s ' "${parts[@]##*/}")from $folder"
}
finished() { [[ -e "$work/done/$1" ]]; }
step=""
finish() {  # the step's name, and the moment it began (seconds on this script's own clock)
  : > "$work/done/$1"
  stamp "done   $1 (+$(( SECONDS - $2 ))s)"
  step=""
}
# A command that fails inside a step (a full disk, Docker) ends the script with this, not with its own message
# alone: which step, and that running the same command again goes on from there.
stopped() {
  printf '\nSTOPPED by an error (exit %s) in step %s of restore.sh. Mend what the lines above say, and run the '"\
"'same command again: the steps done are not done again, and this one starts again from its beginning.\n' \
    "$1" "${step:-between two steps}" >&2
}
trap 'code=$?; [[ $code -eq 0 || $code -eq 3 || -n "${DIED:-}" ]] || stopped "$code"' EXIT

# One restore, one source and one release: a second archive in the same work folder would mix two moments.
# (|| true: no tag found dies on the next line, said.)
[[ -n "$tag" ]] || tag="$(git -C "$PILOT_SRC" describe --tags --exact-match HEAD 2>/dev/null || true)"
[[ -n "$tag" ]] || die "which release ran? Give its tag as the second argument, or check the tag out in $PILOT_SRC"
[[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "a release tag is letters, digits, dots, - and _: not '$tag'"
# Nothing of this tree runs further, as root, unless it is the release key's tag, checked out whole.
need_release_key
require_verified_tree "$tag"
began_with="$(cd "$(dirname "$source_given")" && pwd)/$(basename "$source_given") $tag $unsealed ${not_after:-any} rehearsal=$rehearsal"
if [[ -f "$work/began-with" ]]; then
  [[ "$(cat "$work/began-with")" == "$began_with" ]] \
    || die "$work was begun with other arguments ($(cat "$work/began-with")): finish that restore, or move $work away first"
else
  alone_on_host
  printf '%s\n' "$began_with" > "$work/began-with"
  # The folder the source lies in, as the file system has it (no link in its path): the node's daily retention
  # keeps a fetched folder while a restore begun from it, or from an archive in it, has not ended.
  if [[ -d "$source_given" ]]; then (cd "$source_given" && pwd -P); else (cd "$(dirname "$source_given")" && pwd -P); fi \
    > "$work/source-folder"
  date -u +%s > "$work/began"
  stamp "restore begun on $(hostname) from $source_given, release $tag"
fi
COMPOSE_TAG="refs/tags/$tag"

# The seal of one archive verified under the node key in place, in a container of the image built from the tag,
# with no network, nothing writable, and the node key alone: it prints "sealed <moment> sha256 <digest>".
seal_of() {  # the seal file's one line, or nothing when it is not one
  local file="$1.seal"
  [[ -f "$file" && ! -L "$file" ]] || return 0
  # (|| true: no seal line is no seal: the archive is not taken, said by the caller.)
  head -c 300 "$file" | head -n 1 | grep -E '^cunho-backup-seal 1 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z [0-9a-f]{64} [0-9a-f]{64}$' || true
}
verify_seal() {  # archive, seal line
  docker run --rm -i --label "com.docker.compose.project=$PROJECT" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -e VERIFIER_WRAP_KEY_FILE=/run/keys/k0 -v "$PILOT_DIR/secrets:/run/keys:ro" "$IMAGE:$tag" \
    python -m cunho_verifier backup verify "$2" < "$1"
}

# A rehearsal never reaches production's customers or channels: its alerts file holds no customer channel and only
# channels made for it (never production's webhooks), and root's copy of the channels likewise. What the operator
# wrote is checked for the first (a `party` entry); the second only he can know, and he is told so.
rehearsal_channels() {
  local file
  for file in "$PILOT_DIR/secrets/alerts.json" "$LOGIN_CHANNELS"; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    if ! python3 -I -c 'import json, sys
listed = json.load(open(sys.argv[1]))
sys.exit(0 if isinstance(listed, list) and not any(isinstance(c, dict) and "party" in c for c in listed) else 1)' "$file"; then
      operator "$file holds a customer's channel (a \"party\" entry): a rehearsal never does. Write in its place a" \
        "scratch file: two channels made for the rehearsal (never production's webhooks, never a customer's):" \
        '    [{"url": "https://<a scratch hook>/<path>"}, {"url": "https://<another provider>/<path>"}]'
    fi
  done
  if [[ ! -e "$work/channels-are-scratch" ]]; then
    operator "a rehearsal sends nothing to production's channels. Check that both $PILOT_DIR/secrets/alerts.json" \
      "and $LOGIN_CHANNELS name channels made for the rehearsal, not production's webhooks; then:" \
      "    touch $work/channels-are-scratch" \
      "(The stack's egress is closed before its start as well: what the process would send goes nowhere.)"
  fi
}
# The rehearsal's stack reaches nothing outside this machine: every packet its networks forward is dropped (the
# readiness of each name is asked inside the container, which needs no network). At every run of this script, and
# at every boot while the rehearsal exists: /etc/cunho/rehearsal makes egress.sh (cunho-egress.service, before
# Docker) put the same drop in place, so a reboot of the scratch machine never starts the verifier with open egress.
# The bridges' pattern as egress.sh takes it (root's own /etc/cunho/bridges, else br-pilot+).
rehearsal_bridges() {
  if [[ $EUID -eq 0 ]]; then root_setting /etc/cunho/bridges br-pilot+; else printf '%s\n' "${PILOT_BRIDGES:-br-pilot+}"; fi
}
close_rehearsal_egress() {
  local tool bridges
  bridges="$(rehearsal_bridges)"
  install -d -m 700 "$(dirname "$REHEARSAL_FLAG")"
  printf 'rehearsal: the stack forwards nothing (restore.sh --rehearsal)\n' > "$REHEARSAL_FLAG"
  chmod 644 "$REHEARSAL_FLAG"
  for tool in iptables ip6tables; do
    # (|| true: the chain exists already; the rule below is what is checked.)
    "$tool" -N DOCKER-USER 2>/dev/null || true
    "$tool" -C DOCKER-USER -i "$bridges" -j DROP 2>/dev/null || "$tool" -I DOCKER-USER 1 -i "$bridges" -j DROP \
      || die "the rehearsal's egress could not be closed ($tool): nothing was started"
  done
  stamp "       egress closed: the rehearsal's networks reach nothing outside this machine"
}

if [[ "$rehearsal" == yes ]]; then
  close_rehearsal_egress  # (every run: whatever happened to the rules since, they are in place before any step)
fi

# --- 1. The host ----------------------------------------------------------------------------------------------
if ! finished 1-host; then
  began=$SECONDS step=1-host
  stamp "start  1-host"
  need_synced_clock
  install_egress "$here"
  install_journal "$here"
  if [[ "$rehearsal" == yes ]]; then
    # The scratch machine's own lines say `rehearsal:`, never `node:` (they are not the production node's logins).
    install_login_alert "$here" rehearsal
    bash "$here/host-check.sh" rehearsal || operator "mend what host-check.sh says DOES NOT hold above \
(docs/VERIFIER-OPERATIONS.md, section 3, step 1), and write its output into the rehearsal's record."
  else
    install_login_alert "$here" node
  fi
  [[ "$rehearsal" == yes ]] || bash "$here/host-check.sh" || operator "mend what host-check.sh says DOES NOT hold above (docs/VERIFIER-OPERATIONS.md, \
section 3, step 1), and write its output into the restore record."
  finish 1-host "$began"
fi

# --- 2. The stack's files, from the tag -----------------------------------------------------------------------
if ! finished 2-files; then
  began=$SECONDS step=2-files
  stamp "start  2-files"
  # The tag is the release key's before anything is taken from it (compose.yaml, the templates).
  need_release_key
  commit="$(verify_release_tag "$tag")" || { DIED=1; exit 1; }
  stamp "       the tag $tag is signed by the release key; its commit is $commit"
  mkdir -p "$PILOT_DIR/secrets" "$PILOT_DIR/rollback" "$PILOT_DIR/marks" "$PILOT_DIR/public-keys"
  chmod 755 "$PILOT_DIR/marks" "$PILOT_DIR/public-keys"
  chown root:root "$PILOT_DIR/public-keys"  # (root's, whoever made it first: the third attack's K1)
  from_tag() {  # a file of deploy/pilot at the tag, to its place, unless it is there already
    local name="$1" to="$2" mode="$3" must_match="$4"
    git -C "$PILOT_SRC" show "$COMPOSE_TAG:deploy/pilot/$name" > "$work/from-tag" \
      || die "the tag $tag has no deploy/pilot/$name"
    if [[ -f "$to" ]]; then
      if [[ "$must_match" == yes ]] && ! cmp -s "$work/from-tag" "$to"; then
        die "$to is already here and is not the one of the tag $tag: move it away first"
      fi
      return 0
    fi
    install -m "$mode" "$work/from-tag" "$to"
  }
  from_tag compose.yaml "$COMPOSE_FILE" 644 yes
  from_tag Caddyfile "$PILOT_DIR/Caddyfile" 644 no
  from_tag pilot.env.example "$PILOT_DIR/pilot.env" 640 no
  rm -f "$work/from-tag"
  if grep -q 'pilot\.example' "$PILOT_DIR/pilot.env" "$PILOT_DIR/Caddyfile"; then
    operator "put this node's own Caddyfile and pilot.env in place of the tag's templates, from the private" \
      "repository of this node's configuration (never from the archive):" \
      "    $PILOT_DIR/Caddyfile    one site block for the API host, the probe and each party" \
      "    $PILOT_DIR/pilot.env    VERIFIER_URL, VERIFIER_DOMAIN, VERIFIER_DOMAIN_EXPIRES"
  fi
  host="$(api_host)"
  [[ -n "$host" ]] || die "VERIFIER_URL is not set in $PILOT_DIR/pilot.env"
  grep -Eq "^${host//./\\.}[[:space:]]*\\{" "$PILOT_DIR/Caddyfile" \
    || die "the Caddyfile has no site block for the API host $host (the host of VERIFIER_URL)"
  finish 2-files "$began"
fi

# --- 3. The node key, the alert tokens, the two roots: the operator's -----------------------------------------
if ! finished 3-secrets; then
  began=$SECONDS step=3-secrets
  [[ -e "$work/asked-3" ]] || { stamp "start  3-secrets (waiting for the operator: the node key, the alert tokens)"; : > "$work/asked-3"; }
  check_secrets
  [[ "$rehearsal" != yes ]] || rehearsal_channels
  finish 3-secrets "$began"
fi

# --- 4. The image at the tag ----------------------------------------------------------------------------------
if ! finished 4-image; then
  began=$SECONDS step=4-image
  stamp "start  4-image"
  build_image "$tag"
  docker tag "$IMAGE:$tag" "$IMAGE:current"
  write_release "$(verified_name "$tag")" ""  # the name its signed object carries
  finish 4-image "$began"
fi

# --- 5. The archive: its seal first, then its members, then its data --------------------------------------------
copy="$work/archive.tar.gz"
if ! finished 5-archive; then
  began=$SECONDS step=5-archive
  stamp "start  5-archive"
  rm -rf "$work/backup" "$copy" "$work/archive.seal"
  if [[ "$unsealed" == yes ]]; then
    chosen="$source_given" seal=""
    # The arrival bound holds here too (the re-attack's N5): an unsealed archive that arrived after --not-after is
    # not taken, as a sealed one is not.
    if [[ -n "$not_after" ]]; then
      arrived="$(python3 -I -c 'import datetime, os, sys
print(datetime.datetime.fromtimestamp(os.stat(sys.argv[1]).st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ"))' "$chosen")"
      [[ ! "$arrived" > "$not_after" ]] \
        || die "$(basename "$chosen" | printable) arrived on the second host at $arrived, after --not-after $not_after: not taken"
    fi
    stamp "       WARNING: $(basename "$chosen") is taken UNSEALED (--unsealed): nothing shows that it is this node's"
  else
    # Every archive of the folder (or the one named) whose seal verifies; the newest by the moment it sealed.
    if [[ -d "$source_given" ]]; then
      candidates=("$source_given"/backup-*.tar.gz)
    else
      candidates=("$source_given")
    fi
    # Every one is tried, whatever its name: an archive's name is the moment its sender chose, and junk archives
    # placed under the newest names do not hide the real ones.
    chosen="" newest="" seal="" tried=0 sealed=0
    for candidate in "${candidates[@]}"; do
      [[ -f "$candidate" && ! -L "$candidate" ]] || continue
      # A name is the sender's to choose: one that is not a backup's is never taken, and never printed as it is.
      if [[ -d "$source_given" && ! "$(basename "$candidate")" =~ ^backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz$ ]]; then
        say "  a file whose name is not a backup's: $(basename "$candidate" | printable | tr '\n' '?'): not taken"
        continue
      fi
      tried=$((tried + 1))
      line="$(seal_of "$candidate")"
      if [[ -z "$line" ]]; then
        say "  $(basename "$candidate"): no seal beside it: not taken"
        continue
      fi
      sealed=$((sealed + 1))
      claimed="$(cut -d' ' -f3 <<< "$line")"
      if [[ -n "$not_after" && "$claimed" > "$not_after" ]]; then
        say "  $(basename "$candidate"): sealed at $claimed, after --not-after $not_after: not taken"
        continue
      fi
      # The moment inside the seal is the sender's to choose (whoever held K0 could seal "before" anything); the
      # moment it ARRIVED on the second host is not: fetch.sh get keeps it as the file's time. An archive that
      # arrived after the bound is not taken, whatever its seal says. (A folder copied any other way has the time of
      # the copy: every archive of it is then after the bound, and none is taken: fetch with fetch.sh.)
      if [[ -n "$not_after" ]]; then
        arrived="$(python3 -I -c 'import datetime, os, sys
print(datetime.datetime.fromtimestamp(os.stat(sys.argv[1]).st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ"))' "$candidate")"
        if [[ "$arrived" > "$not_after" ]]; then
          say "  $(basename "$candidate"): arrived on the second host at $arrived, after --not-after $not_after: not taken"
          continue
        fi
      fi
      if said="$(verify_seal "$candidate" "$line" 2>&1)" && [[ "$said" =~ ^sealed\ ([0-9TZ-]+)\ sha256\ ([0-9a-f]{64})$ ]]; then
        moment="${BASH_REMATCH[1]}"
        [[ "${BASH_REMATCH[2]}" == "$(sum "$candidate")" ]] || { say "  $(basename "$candidate"): changed while it was read"; continue; }
        say "  $(basename "$candidate"): sealed by this node's key at $moment"
        if [[ -z "$newest" || "$moment" > "$newest" ]]; then
          chosen="$candidate" newest="$moment" seal="$line"
        fi
      else
        say "  $(basename "$candidate"): REFUSED: $(printf '%s' "$said" | tail -n 1 | printable | tr '\n\t' '  ')"
      fi
    done
    if [[ -z "$chosen" ]]; then
      if (( sealed > 0 )); then
        die "none of the $tried archives of $source_given ($sealed with a seal) verifies under the node key in \
$PILOT_DIR/secrets/k0: nothing was unpacked. FIRST: were they fetched with fetch.sh get, which checks the sha256 \
the second host printed (runbook 5 step 3)? A copy made any other way (a stream through ssh -t: a pty changes every \
archive) is not to be judged here. If they were, those seals may have been planted with the timer key: fetch every \
archive of the last days (docs/VERIFIER-OPERATIONS.md, runbook 5, step 3), older ones too, and run this again. Only if that \
fails too: the offline copy of K0 is not the one they were made under (before a rotation of K0: the older copy)"
      fi
      die "none of the $tried archives of $source_given has a seal beside it: nothing was unpacked. Fetch the .seal \
files with the archives. Archives made before backups were sealed have none: restore.sh --unsealed <one archive>, \
knowing that nothing shows it is this node's"
    fi
  fi
  # The chosen archive, copied into the work folder and checked again there: what is unpacked is what was checked.
  cp "$chosen" "$copy"
  if [[ -n "$seal" ]]; then
    verify_seal "$copy" "$seal" > /dev/null || die "the copy of $(basename "$chosen") does not verify: nothing was unpacked"
    printf '%s\n' "$seal" > "$work/archive.seal"
  fi
  # One restore, one archive: a second one in the same work folder would mix two moments.
  digest="$(sum "$copy")"
  if [[ -f "$work/archive.sha256" ]]; then
    [[ "$(cat "$work/archive.sha256")" == "$digest" ]] \
      || die "$work was begun with another archive: finish that restore, or move $work away first"
  else
    printf '%s\n' "$digest" > "$work/archive.sha256"
  fi
  stamp "       the archive: $(basename "$chosen") sha256 $digest${newest:+, sealed at $newest}"
  # Its members, by type and by name, before anything is unpacked: files and folders, under the names a backup has.
  # (The seal's own check does the same in Python; this is tar's view of the same bytes.)
  archive_members_checked "$copy"  # (common.sh: tar and Python agree, files and folders only, backup.sh's names)
  # Only the data. Its config folder is never unpacked: what runs comes from the tag and the private repository.
  tar -xzf "$copy" -C "$work" --no-same-owner --no-same-permissions --exclude 'backup/config' --exclude 'backup/config/*'
  if [[ -n "$(find "$work/backup" ! -type f ! -type d -print -quit)" ]]; then
    die "the archive unpacked into something that is neither a file nor a folder: refused"
  fi
  finish 5-archive "$began"
fi
backup="$work/backup"
# (|| true: an unsealed archive, taken with --unsealed, has no seal file.)
seal="$(cat "$work/archive.seal" 2>/dev/null || true)"

# --- 6. The data ----------------------------------------------------------------------------------------------
if ! finished 6-data; then
  began=$SECONDS step=6-data
  stamp "start  6-data"
  # An unsealed archive's party files are taken only after the operator compared them with the private repository:
  # the next `cv apply` would take whatever they say.
  if [[ "$unsealed" == yes && ! -e "$work/unsealed-parties-looked-at" ]]; then
    # (|| true in the list below: display only, in a message that stops for the operator.)
    operator "the archive is UNSEALED: compare its party files with the private repository of this node's" \
      "configuration before they are put back (diff -r $work/backup/parties <your copy of the party files>):" \
      "$( (cd "$work/backup" 2>/dev/null && find parties -type f | sort | printable) || true)" \
      "When they are the same:   touch $work/unsealed-parties-looked-at"
  fi
  # How old the archive is, and whether the log copy knows of a later applied set. A second host that cannot be
  # trusted can withhold the newer archives and serve an older real one, whose seal verifies; a till revoked after
  # it would then be a till again unless the log copy names it (and root there can strip lines from the copy).
  # So the archive's age is said, and the restore stops for the operator when it is more than 26 hours old (the
  # daily backup and the ten-minute one after each change make a newer one), or when the log copy names a
  # generation of the applied set later than the archive's.
  take_fetched_log
  # An unsealed archive (--unsealed) has no moment anyone vouches for: its age is unknown, so it always stops here
  # with the same comparison against the log copy's newest generation, and goes on only once looked at.
  if [[ ! -e "$work/archive-age-looked-at" ]]; then
    if [[ -n "$seal" ]]; then
      moment="$(cut -d' ' -f3 <<< "$seal")"
      age_hours="$(python3 -I -c 'import datetime, sys
m = datetime.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
print(int((datetime.datetime.now(datetime.timezone.utc) - m).total_seconds() // 3600))' "$moment")"
    else
      moment="an unknown moment (UNSEALED)" age_hours=99999
    fi
    generation="$(python3 -I -c 'import json, sys; print(int(json.load(open(sys.argv[1]))["generation"]))' \
      "$backup/data/applied.json" 2>/dev/null || echo 0)"
    later=0 later_line=""
    if [[ -f "$work/operator.log.second" ]]; then
      # Only from the node's own lines that write a set (highest_generation): a note never gives one.
      said="$(highest_generation "$work/operator.log.second")"
      later="${said%%$'\t'*}" later_line="${said#*$'\t'}"
    fi
    stamp "       the archive was sealed at $moment, $age_hours hours ago; its applied set is generation $generation"
    if (( age_hours > 26 )) || (( ${later:-0} > generation )); then
      operator "the archive taken is the newest whose seal verifies, and it is $age_hours hours old (sealed at $moment);" \
        "its applied set is generation $generation, and the log copy names generation ${later:-none} as the newest:" \
        "    $(printf '%s' "${later_line:-no such line}" | printable | cut -c1-200)" \
        "A newer archive should exist (a backup follows each change within ten minutes, and one runs daily): the" \
        "second host may be withholding it (runbook 4, 'The second host'), or the backups had stopped. Compare with" \
        "your own record: the last changes you made, and the change lines your customers' channels received." \
        "If this archive is the one to take:   touch $work/archive-age-looked-at"
    fi
  fi
  data_staged="$PILOT_DIR/data.restoring" parties_staged="$PILOT_DIR/parties.restoring"
  if [[ ! -e "$work/6-data-moved" ]]; then
    # A fresh node has neither. A node that has them holds a deployment, and a restore over it would destroy it.
    if [[ -e "$PILOT_DIR/data/applied.json" || -e "$PILOT_DIR/data/keys" || -e "$PILOT_DIR/data/requests.db" ]]; then
      die "$PILOT_DIR/data already holds a deployment: a restore goes onto a fresh node. Nothing was touched"
    fi
    if compgen -G "$PILOT_DIR/parties/*" >/dev/null; then
      die "$PILOT_DIR/parties is not empty: a restore goes onto a fresh node. Nothing was touched"
    fi
    if [[ -d "$PILOT_DIR/data" ]] && compgen -G "$PILOT_DIR/data/*" >/dev/null; then
      die "$PILOT_DIR/data holds files but no deployment: move them away first. Nothing was touched"
    fi
    # Beside the place, never in it: what a run cut short left here is this restore's own (the work folder is
    # bound to one archive), and is made again whole.
    rm -rf "$data_staged" "$parties_staged"
    mkdir -p "$data_staged" "$parties_staged"
    cp -RP "$backup/data/." "$data_staged/"
    if [[ -d "$backup/parties" ]]; then cp -RP "$backup/parties/." "$parties_staged/"; fi
    chown -R -h "$RUN_UID:$RUN_UID" "$data_staged" "$parties_staged"
    chmod 700 "$data_staged" "$data_staged/keys"
    chmod 750 "$parties_staged"
    find "$data_staged" -type f -exec chmod 600 {} +
    find "$parties_staged" -type f -exec chmod 640 {} +
    # The step's last acts: two renames.
    if [[ -d "$PILOT_DIR/data" ]]; then rmdir "$PILOT_DIR/data"; fi
    mv "$data_staged" "$PILOT_DIR/data"
    : > "$work/6-data-moved"
  fi
  if [[ -d "$parties_staged" ]]; then
    if [[ -d "$PILOT_DIR/parties" ]]; then rmdir "$PILOT_DIR/parties"; fi
    mv "$parties_staged" "$PILOT_DIR/parties"
  fi
  finish 6-data "$began"
fi

# --- 7. The usage counters ------------------------------------------------------------------------------------
if ! finished 7-counters; then
  began=$SECONDS step=7-counters
  stamp "start  7-counters"
  running && die "the verifier already runs: the counters are imported before its first start"
  if [[ -n "$seal" ]]; then
    # Read out of the archive itself, by the verifier, which checks the seal again before it takes one counter.
    filtered compose run --rm -T --no-deps "$SERVICE" python -m cunho_verifier counters --import-backup "$seal" < "$copy" \
      || die "the counters were not imported (the line above says why)"
  else
    stamp "       WARNING: the counters of an unsealed archive are taken as they are"
    chown "$RUN_UID:$RUN_UID" "$backup/counters.json"
    filtered compose run --rm -T --no-deps -v "$backup/counters.json:/restore/counters.json:ro" "$SERVICE" \
      python -m cunho_verifier counters --import /restore/counters.json < /dev/null \
      || die "the counters were not imported (the line above says why)"
  fi
  finish 7-counters "$began"
fi

# --- 8. The tills revoked since the archive -------------------------------------------------------------------
# The archive holds the set of its own moment: a till revoked after it (a stolen device) would be a till again.
# The second host's copy of the operator log has every revocation, those after the archive included.
if ! finished 8-revocations; then
  began=$SECONDS step=8-revocations
  take_fetched_log
  if [[ ! -f "$work/operator.log.second" && ! -e "$work/no-log-copy" ]]; then
    [[ -e "$work/asked-8" ]] || { stamp "start  8-revocations (waiting for the operator: the log copy)"; : > "$work/asked-8"; }
    operator "the second host's copy of the operator log is not in $source_given: it holds the tills revoked after" \
      "the archive. Fetch the archives again WITH it (fetch.sh pack, without --no-log; docs/VERIFIER-OPERATIONS.md runbook 5" \
      "step 3) into a new folder, and copy its operator*.log files into $source_given" \
      "(or put a copy fetched otherwise, its digest compared, as $work/operator.log.second)." \
      "If the second host is lost too:   touch $work/no-log-copy   and revoke by hand (cv till revoke) every" \
      "till you know was revoked after the archive's moment."
  fi
  if [[ -f "$work/operator.log.second" && "$log_copy_as_is" != yes ]]; then
    # A copy that is empty, or that lacks the archive's own last line (every line of the node's log is copied, so a
    # whole copy always holds it), is a fetch that failed (a sudo that wanted a terminal, a cut connection): the
    # revocations after the archive would be lost without a word.
    # (Read from the unpacked archive, which stays in $work until the end: the node's own log has gained the
    # restore's lines since, the counters' import among them.)
    # (|| true: an archive with no log gives no line, said in the message below.)
    last="$(tail -c 4096 "$backup/data/operator.log" 2>/dev/null | tail -n 1 || true)"
    if [[ ! -s "$work/operator.log.second" ]] || { [[ -n "$last" ]] && ! grep -qxF -- "$last" "$work/operator.log.second"; }; then
      operator "the copy in $work/operator.log.second is empty, or lacks the archive's last operator-log line:" \
        "    $(printf '%s' "${last:-<the archive log is empty>}" | printable | tr '\n' ' ')" \
        "Fetch it again (fetch.sh, runbook 5 step 3). In January, the closed year's file (operator-<year>.log on" \
        "the second host) holds the archive's last line: fetch.sh brings it too. Only if that copy is truly all there is:" \
        "    restore.sh --log-copy-as-is <the same arguments>"
    fi
  fi
  if [[ -f "$work/operator.log.second" ]]; then
    # Whoever could append to the copy (the timer key, the old node's container) could name a till in it: the tills
    # only the copy revokes are shown first, and revoked after the operator has looked at them.
    listed="$(compose run --rm -T --no-deps "$SERVICE" python -m cunho_verifier till revoke-again --list - \
      < "$work/operator.log.second" 2> >(printable >&2))" || die "the copy of the operator log could not be read (the line above says why)"
    # (|| true: grep finding no such till exits 1; none is what most restores have.)
    only="$(grep '^ONLY the copy: ' <<< "$listed" | printable || true)"
    if [[ -n "$only" && ! -e "$work/revocations-looked-at" ]]; then
      operator "these tills are revoked by lines of the second host's copy alone (none in the archive's own log):" \
        "$only" \
        "Compare them with your own records of revocations made after the archive. They will be revoked: a line" \
        "planted there can end a till, never bring one back. When you have looked:   touch $work/revocations-looked-at"
    fi
    # The set it writes takes a generation above the highest the copy names in the node's own set-writing lines
    # (highest_generation: never a note), so the next restore of this node does not stop on "a later generation"
    # for nothing. `till revoke-again` refuses an --above more than 100000 (GENERATION_STEP) above the set's own
    # generation: such a line in the copy is likely planted (the timer key, or root on the second host), and the
    # restore stops for the operator, who looks at those lines and writes the value to use into $work/above (never
    # by editing the copy).
    said="$(highest_generation "$work/operator.log.second")"
    highest="${said%%$'\t'*}"
    [[ -z "$said" ]] || stamp "       the copy's highest generation: ${highest} ($(printf '%s' "${said#*$'\t'}" | printable | cut -c1-160))"
    set_generation="$(python3 -I -c 'import json, sys; print(int(json.load(open(sys.argv[1]))["generation"]))' \
      "$backup/data/applied.json" 2>/dev/null || echo 0)"
    bound=$(( set_generation + 100000 ))
    if [[ -f "$work/above" ]]; then
      highest="$(tr -d ' \n' < "$work/above")"
      [[ "$highest" =~ ^[0-9]{1,18}$ ]] && (( highest <= bound )) \
        || die "$work/above must hold one number, at most $bound (the set's generation $set_generation + 100000)"
      stamp "       --above $highest, as the operator wrote in $work/above"
    elif [[ -n "$highest" ]] && (( highest > bound )); then
      operator "the log copy names a generation far above the archive's ($set_generation; at most $bound is taken)" \
        "in these lines of the node's own form, which a planted line would look like (the timer key, or root on the" \
        "second host, can append to the copy):" \
        "$(highest_generation "$work/operator.log.second" "$bound" | cut -f2 | printable | cut -c1-200 | head -n 20)" \
        "Compare them with your own record of the changes you made. Then write the generation to go above, a number" \
        "no larger than $bound (the highest of the lines you recognise, or $set_generation), into $work/above:" \
        "    echo <number> > $work/above      (never edit the copy itself)"
    fi
    filtered compose run --rm -T --no-deps "$SERVICE" python -m cunho_verifier till revoke-again --above "${highest:-0}" - \
      < "$work/operator.log.second" \
      || die "the tills revoked since the archive could not be revoked again (the line above says why)"
  else
    filtered compose run --rm -T --no-deps "$SERVICE" python -m cunho_verifier till revoke-again < /dev/null \
      || die "the tills revoked before the archive could not be revoked again (the line above says why)"
  fi
  finish 8-revocations "$began"
fi

# --- 9. The verifier ------------------------------------------------------------------------------------------
if ! finished 9-start; then
  began=$SECONDS step=9-start
  stamp "start  9-start"
  if [[ "$rehearsal" == yes ]]; then
    rehearsal_channels
  else
    # The probe's statement key's public half is in no backup (it lives outside the data, root's): a restored
    # node gets it again from the second host by the operator's hands (a rehearsal takes no statement of it).
    check_probe_statement_key
  fi
  # The process starts STOPPED, reason `restored` (the automatic stop's state is in no backup): the operator reads
  # `cv alerts`, writes why with `cv log note`, and starts it with `cv resume`.
  # Once per restore (a rerun of this step, after a start that was slow to say it was ready, writes none: a second
  # value would stop the service again at its next start, after the operator had resumed it).
  if [[ ! -e "$work/restored-mark-written" ]]; then
    write_mark restored
    : > "$work/restored-mark-written"
  fi
  mark_deploy  # this start is the operator's own doing
  compose up -d --no-deps "$SERVICE"
  wait_ready || die "the verifier did not become ready. 'does not unwrap under this wrap key' in the lines \
above means $PILOT_DIR/secrets/k0 is not the key this backup was made under"
  finish 9-start "$began"
fi

skipped() { stamp "       SKIPPED (rehearsal): $*"; }

# --- 10. The timers and their key -----------------------------------------------------------------------------
if [[ "$rehearsal" == yes ]] && ! finished 10-timers; then
  skipped "10-timers: no timer key, so this node never sends a backup or a log line to the second host"
  : > "$work/done/10-timers"
fi
if ! finished 10-timers; then
  began=$SECONDS step=10-timers
  [[ -e "$work/asked-10" ]] || { stamp "start  10-timers (the new SSH key must be added on the second host)"; : > "$work/asked-10"; }
  install_timers "$here"
  finish 10-timers "$began"
fi

# --- 11. DNS: the operator's ----------------------------------------------------------------------------------
# The names that need a DNS record and a certificate: the site blocks of the Caddyfile, one name each.
names=()
while IFS= read -r name; do
  names+=("$name")
done < <(sed -n 's/^\([a-z0-9][a-z0-9.-]*\)[[:space:]]*{[[:space:]]*$/\1/p' "$PILOT_DIR/Caddyfile")
(( ${#names[@]} > 0 )) || die "$PILOT_DIR/Caddyfile has no site block"
if [[ "$rehearsal" == yes ]] && ! finished 11-dns; then
  skipped "11-dns: the production names stay where they are"
  : > "$work/done/11-dns"
fi
if [[ "$rehearsal" == yes ]] && ! finished 12-proxy; then
  # Each name asked inside the container, by its Host header: no public DNS, no proxy, no certificate asked for.
  began=$SECONDS step=12-proxy
  for name in "${names[@]}"; do
    # (|| true: a rehearsal records what each name answered, ready or not.)
    said="$(ready_of "$name" 2>&1 | printable || true)"
    stamp "       $name, asked inside the container: $said"
  done
  skipped "12-proxy: no proxy and no certificate (TLS is not rehearsed)"
  finish 12-proxy "$began"
fi
if [[ "$rehearsal" == yes ]] && ! finished 13-probe; then
  skipped "13-probe: the probe reaches the production names only"
  : > "$work/done/13-probe"
fi
if ! finished 11-dns; then
  began=$SECONDS step=11-dns
  if [[ ! -e "$work/dns-points-here" ]]; then
    [[ -e "$work/asked-11" ]] || { stamp "start  11-dns (waiting for the operator)"; : > "$work/asked-11"; }
    operator "point DNS at this node (the records have a lifetime of 300 seconds). The names:" \
      "${names[*]}" \
      "When   dig +short <name>   shows this node's address for each of them, note it:" \
      "    touch $work/dns-points-here"
  fi
  finish 11-dns "$began"
fi

# --- 12. The proxy and its certificates -----------------------------------------------------------------------
if ! finished 12-proxy; then
  began=$SECONDS step=12-proxy
  stamp "start  12-proxy"
  check_caddyfile  # no wildcard name, no on-demand TLS, the Host held to the TLS name: before the proxy starts
  compose up -d
  # The proxy's certificates were in no backup: it obtains new ones now, one for each name.
  for name in "${names[@]}"; do
    code=000
    for (( try = 1; try <= 60; try++ )); do
      # (|| true: a failed request is code 000, tried again, and dies after five minutes, said.)
      code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "https://$name/healthz" || true)"
      [[ "$code" == "200" ]] && break
      sleep 5
    done
    [[ "$code" == "200" ]] || die "https://$name/healthz did not answer 200 within five minutes (last: $code). \
Is its DNS record here, and has it a site block in $PILOT_DIR/Caddyfile? Then run this again"
    stamp "       $name answers over TLS"
  done
  finish 12-proxy "$began"
fi

# --- 13. One probe round: the operator's, on the second host --------------------------------------------------
if ! finished 13-probe; then
  began=$SECONDS step=13-probe
  if [[ ! -e "$work/probe-round-passed" ]]; then
    [[ -e "$work/asked-13" ]] || { stamp "start  13-probe (waiting for the operator)"; : > "$work/asked-13"; }
    # The restored node came up STOPPED (reason restored: step 9): until it is resumed, every till and the probe
    # are answered 503. So the operator reads what holds, writes why, and resumes first; then the probe round.
    operator "the restored node is STOPPED (reason restored) until you resume it. First, on this node:" \
      "    cv alerts                          (what holds and what waits: read it)" \
      "    cv log note \"restored from <the archive> on <date>: <why>\"" \
      "    cv resume                          (service_resumed goes to every channel)" \
      "Then run one probe round on the SECOND host, as root (the probe's user, its folder, its environment):" \
      "    sudo -u cunho-probe PYTHONPATH=/srv/cunho-src/src PROBE_DIR=/srv/cunho-probe \\" \
      "      /opt/cunho-probe-venv/bin/python -m cunho_verifier.probe once" \
      "It must print \"accept\": true and \"refuse\": true, and \"available\" for every party. (A probe that" \
      "runs as a service does the same every minute: its last lines say the same; before the resume they say" \
      "\"stopped\": true and every check fails on HTTP 503.) Then note it here:" \
      "    touch $work/probe-round-passed"
  fi
  finish 13-probe "$began"
fi

if ! finished complete; then
  total=$(( $(date -u +%s) - $(cat "$work/began") ))
  : > "$work/done/complete"
  stamp "restore complete: $(( total / 60 )) minutes from the first step to the probe round"
fi
# --- 14. A rehearsal's end: what the rehearsal put on this machine is removed ----------------------------------
# Only what this rehearsal made or was given for it, each named here, never a folder as a whole that it did not
# make: the data and party folders (step 6 refused a machine that had them), the work folder, the secrets folder and
# this machine's own settings and channels, the marks; of the fetched folder, only the names fetch.sh writes.
if [[ "$rehearsal" == yes ]]; then
  if [[ ! -e "$work/record-kept" ]]; then
    operator "the rehearsal is done. Keep its times OFF this machine first (they go with the contract papers):" \
      "    scp root@<this node>:$record <your machine>      (from your own machine)" \
      "then:   touch $work/record-kept   and run the same command again: it stops the stack and removes what the" \
      "rehearsal put here (K0, the data, the party files, the channels, the fetched archives, the journal)."
  fi
  step=14-end
  compose down --remove-orphans >/dev/null 2>&1 || say "LEFT: the stack could not be stopped (docker compose down)"
  # (|| true: a rule already gone is the wanted state; the machine is deleted after this anyway.)
  for tool in iptables ip6tables; do "$tool" -D DOCKER-USER -i "$(rehearsal_bridges)" -j DROP 2>/dev/null || true; done
  rm -f "$REHEARSAL_FLAG"
  rm -rf -- "$PILOT_DIR/data" "$PILOT_DIR/parties" "$PILOT_DIR/rollback" "$PILOT_DIR/data.restoring" \
    "$PILOT_DIR/parties.restoring" "$PILOT_DIR/secrets" "$PILOT_DIR/marks"
  # (compose.yaml and release too, the second trial's finding 15: they name this rehearsal's stack and its tag.)
  rm -f -- "$PILOT_DIR/pilot.env" "$PILOT_DIR/Caddyfile" "$PILOT_DIR/compose.yaml" "$PILOT_DIR/release" \
    "$LOGIN_CHANNELS" "$record"
  if [[ -d "$source_given" ]]; then
    find "$source_given" -maxdepth 1 -type f \( -name 'backup-*.tar.gz' -o -name 'backup-*.tar.gz.seal' \
      -o -name 'operator.log' -o -name 'operator-[0-9][0-9][0-9][0-9].log' \) -delete
    rmdir -- "$source_given" 2>/dev/null \
      || say "LEFT: $source_given holds files the fetch did not write; they were not touched"
  elif [[ -f "$source_given" ]]; then
    rm -f -- "$source_given" "$source_given.seal"
  fi
  rm -rf -- "$work"
  # The containers' lines (the restored set's names, the parties' hosts) are in this machine's journal.
  if command -v journalctl >/dev/null 2>&1; then
    journalctl --rotate >/dev/null 2>&1 || true  # (the vacuum below is what is checked, and said)
    journalctl --vacuum-time=1s >/dev/null 2>&1 || say "LEFT: the journal could not be emptied (journalctl --vacuum-time=1s)"
  fi
  say ""
  say "REHEARSAL ENDED: the stack is stopped; K0, the data, the party files, the alert channels, pilot.env, the"
  say "Caddyfile, compose.yaml, the release file, the marks, the fetched archives and the journal are removed. LEFT on this machine: the clone"
  say "($PILOT_SRC), the image ($IMAGE), the host's own scripts and /etc/cunho (no secret). A file system keeps what"
  say "was removed until it is written over, and a provider's snapshot keeps it longer: DELETE THIS MACHINE AT THE"
  say "PROVIDER NOW (its disk held K0, the master secret and every party's key), and write in the record that you"
  say "did. The second host was not touched; the production node's key line there is as it was."
  exit 0
fi

say ""
say "Still to do, by hand (docs/VERIFIER-OPERATIONS.md, runbook 5):"
say "  the service is STOPPED, reason restored (the automatic stop's state is in no backup): read what holds,"
say "  write why, and start it:"
say "  cv alerts                                  what holds, with a code"
say "  cv log note \"restored from <archive> on <date>: <why>\"   the restore, in the operator log"
say "  cv resume                                  the service starts; its line goes to every channel"
say "  systemctl start cunho-backup.service      the first backup of this node, at once"
say "  rm -rf $work                              the unpacked archive (it holds a copy of the wrapped keys)"
say "  rm -rf $source_given (and its seals)      the archives fetched from the second host, which stay there"
say "  tell the customer; the usage counters since the archive's moment are lost, and that day is not billed"
say "The times of this restore are in $record."
