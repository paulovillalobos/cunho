#!/usr/bin/env bash
# A release on the pilot node, and the other restarts the operator makes on purpose. Run as root on the node,
# outside the opening hours of every live party, announced a day ahead (a security fix that cannot wait is the one
# exception: it is written into the operator log and reported to the party the same day).
#
#   deploy.sh release <tag>   build the image at the tag, keep the one that runs for a rollback, write the deploy
#                             mark, start the new one, wait until it says it is ready, print what changed
#   deploy.sh rollback        the same, back to the release that ran before (its image was kept)
#   deploy.sh restart         start the verifier anew on the release that runs, in a new container (after the
#                             node key files were swapped, or after pilot.env was changed: it is read again)
#   deploy.sh proxy           check the Caddyfile and restart the proxy (after a site block was added or removed)
#   deploy.sh status          what runs, which release, and what each host says of its readiness
#   deploy.sh put-back <tag>  put back the applied set kept before the release <tag> (when the release before cannot
#                             read the set the newer one wrote), then revoke again every till the operator log says
#                             was revoked since, and restart
#   deploy.sh host            install the host's own scripts and units again from the verified tree of the release
#                             that runs, say which changed, and run host-check.sh (a release does this too)
#   deploy.sh backup-verify <archive>   whether a backup fetched from the second host (its .seal beside it) is
#                             sealed under this node's key, and of which moment
#   deploy.sh backup-check <archive | folder>   that, and every key of it opened and its applied set verified (the
#                             weekly check; after key rotate k0); of a folder, its newest archive whose seal
#                             verifies, every newer one passed over named; ends with the line that pins it
#   deploy.sh verify          whether the clone is exactly the verified tag of the release that runs
#   deploy.sh bootstrap-digest <tag>   the sha256 of bootstrap.sh at a tag, for the offline record (not as root)
#   deploy.sh logs [...]      the containers' lines (docker compose logs), through the filter
#   deploy.sh oplog [<n> | all] [file]   the node's operator log, read as the verifier's user, through the filter
#   deploy.sh docker-update [apply]   Docker Engine, containerd and runc: what waits; applied in an announced window
#   deploy.sh year-close <year>   the operator log of the year closed (1 January), with the second host's side
#
# Every start it causes is announced to the process by root's mark /srv/pilot/marks/deploy (read-only in the
# container), so that it is not alerted as restart_unannounced. Sessions, verdicts and the last verified status lists are in the store and outlive it.
#
# How to roll back: `deploy.sh rollback`. It takes minutes, because the image of the release before is still on
# the node. The applied set as it was before each release is kept in /srv/pilot/rollback: it is put back by hand,
# and only if the older release cannot read the set the newer one wrote (`deploy.sh put-back`).
#
# A command that fails part way (Docker refuses to start the new container, a full disk) does not end with Docker's
# message alone: what the release file says, whether the verifier runs, and how to go back are printed.
set -euo pipefail
umask 022

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/pilot/common.sh
. "$here/common.sh"

stopped() {
  local state="is NOT running"
  running 2>/dev/null && state="runs"
  # (Each format is pieces joined by the shell: a backslash at a line end inside single quotes would be printed.)
  printf '\nSTOPPED by an error (deploy.sh %s ended with %s). What is so now: %s says current=%s previous=%s, '"\
"'and the verifier %s.\n' "${command_word:-}" "$1" "$PILOT_DIR/release" "$(release_value current)" \
    "$(release_value previous)" "$state" >&2
  case "${command_word:-}" in
    release)
      if [[ -n "${tag:-}" && "$(release_value current)" == "$tag" ]]; then
        printf 'The release file names %s already: to go back to the release that ran before:   %s rollback\n' \
          "$tag" "$0" >&2
      else
        # Stopped before the switch (the build, the host files): nothing to roll back. The clone is on the new tag
        # and the host files may be half its own: both go back to the release that runs.
        printf 'Nothing was switched: %s still runs, and there is nothing to roll back. The clone is on %s, and the '"\
"'host'"'"'s scripts and units may be partly its. To put both back on the release that runs:\n  git -C %s -c '"\
"'advice.detachedHead=false checkout --detach refs/tags/%s\n  %s/deploy/pilot/deploy.sh host\nthen mend what the '"\
"'lines above say, and release again (section 4.8).\n' "$(release_value current)" "${tag:-the new tag}" "$PILOT_SRC" \
          "$(release_value current)" "$PILOT_SRC" >&2
      fi
      ;;
    rollback) printf 'The image of the release before may be missing: docker image ls %s\n' "$IMAGE" >&2 ;;
    *) printf 'Read the lines above, mend, and run the same command again.\n' >&2 ;;
  esac
}
command_word="${1:-}"
# On exit: a command that failed without saying why (set -e), and not die (which says) nor operator (exit 3).
# CLEANUP: a folder of this run's own to remove on any exit (backup-check's unpacked data: wrapped keys, token hashes).
# RESUME: what to start again on any exit (docker-update holds the backup timers for its window); BACKUP_AFTER: a
# backup to start on any exit (docker-update stopped one that waited its ten minutes).
# The timers and the path unit have no OnFailure= of their own: each held unit is started again, then its state is
# read, and one that is not active is said with the command that starts it, and the exit is not 0. (The backup
# started after is a oneshot with OnFailure=: a run that fails is told by cunho-failed@; one that cannot even be
# queued is said here.)
resume_held() {
  local unit left=""
  if [[ -n "${BACKUP_AFTER:-}" ]]; then
    systemctl start --no-block cunho-backup.service >/dev/null 2>&1 || left="$left cunho-backup.service"
  fi
  for unit in ${RESUME:-}; do
    systemctl start "$unit" >/dev/null 2>&1 || true  # (judged on the next line, by the state it is in)
    systemctl is-active --quiet "$unit" || left="$left $unit"
  done
  [[ -n "$left" ]] || return 0
  printf 'NOT started again:%s. Start them now: systemctl start%s   (then: systemctl list-timers cunho-*)\n' \
    "$left" "$left" >&2
  return 1
}
trap 'code=$?; [[ -z "${CLEANUP:-}" ]] || rm -rf -- "$CLEANUP"; held=0; resume_held || held=1;
  [[ $code -eq 0 || $code -eq 3 || -n "${DIED:-}" ]] || stopped "$code"; (( code != 0 || held == 0 )) || exit 1' EXIT

generation() {  # of the applied set the process holds, from the operator's readiness (loopback); "?" if not said
  local answer
  # (|| true: no answer gives "?", which is printed as such.)
  answer="$(operator_ready 2>/dev/null || true)"
  if [[ "$answer" =~ \"generation\":\ ?([0-9]+) ]]; then printf '%s\n' "${BASH_REMATCH[1]}"; else printf '?\n'; fi
}

# What a container wrote, before it is replaced. With the journald log driver (compose.yaml) its lines are in the
# host's journal, which outlives the container and keeps them for CUNHO_LOG_DAYS days (log-retention.sh): nothing
# is copied any more, and this only says where they are. What releases before the journal copied into kept-logs is
# removed by the daily retention once it is older than that. Always called as `keep_log ... || ...`, so it never
# stops a release half way.
keep_log() {
  local service="$1" name
  name="$(compose ps -aq "$service" 2>/dev/null | head -n 1)"
  [[ -n "$name" ]] || return 0  # no container yet: nothing was written
  say "what $service wrote until now stays in the journal: journalctl CONTAINER_TAG=$PROJECT-$service-1 (for \
CUNHO_LOG_DAYS days)"
}

recreate() {  # the verifier alone, from the image now named current; the proxy is not touched
  keep_log "$SERVICE" || say "WARNING: what $SERVICE wrote until now could NOT be kept: it goes with its container"
  # Stop, mark, start: the process takes a deploy mark as announcing its start for 120 seconds, so the mark is
  # written once the old container has stopped (however slowly) and immediately before the new one starts.
  compose stop "$SERVICE"
  mark_deploy
  compose up -d --no-deps --force-recreate "$SERVICE"
}

to_release() {  # new tag, the tag that runs now, and the word for what this is
  local new="$1" old="$2" what="$3" before after
  before="$(generation)"
  # Beside the data, not in it: what the set was before this release, should the release change its form. Made
  # anew at every release (a copy kept from an earlier release of the same tag would bring back every till revoked
  # since), read from the container's folder by hostfiles.py: no link followed, a regular file of the container's
  # user only.
  mkdir -p "$PILOT_DIR/rollback"
  chmod 700 "$PILOT_DIR/rollback"
  rm -f "$PILOT_DIR/rollback/applied.json.new"
  python3 -I "$HOSTFILES" copy --in "$PILOT_DIR/data" --uid "$OWNER_UID" applied.json \
    "$PILOT_DIR/rollback/applied.json.new" \
    || die "the applied set could not be kept for a rollback (the line above says why): nothing was changed"
  mv "$PILOT_DIR/rollback/applied.json.new" "$PILOT_DIR/rollback/applied.json.before-$new"
  # Each copy holds every till's token hash: the three newest are kept (a rollback goes one release back), no more.
  find "$PILOT_DIR/rollback" -maxdepth 1 -type f -name 'applied.json.before-*' -exec ls -1t {} + 2>/dev/null \
    | tail -n +4 | while IFS= read -r old_copy; do rm -f -- "$old_copy"; done
  # The release file first, then the image named current: a failure between the two leaves the release file naming
  # the new tag, and the trap then says rollback, which names current again (never "nothing was switched" while
  # current is already the new image).
  write_release "$(verified_name "$new")" "$old"  # the name its signed object carries
  docker tag "$IMAGE:$new" "$IMAGE:current"
  recreate
  if ! wait_ready; then
    say ""
    if [[ "$what" == "rollback" ]]; then
      say "The rollback to $new is NOT ready. If it cannot read the applied set the newer release wrote:"
      say "  $0 put-back $old      (the set kept before $old, then the tills revoked since are revoked again)"
    else
      say "The $what to $new is NOT ready. The release before is $old; to go back to it:   deploy.sh rollback"
    fi
    DIED=1
    exit 1
  fi
  after="$(generation)"
  say ""
  say "What changed ($what):"
  say "  release        ${old:-none} -> $new"
  say "  image          $(docker image inspect --format '{{.Id}}' "$IMAGE:$new")"
  say "  applied set    generation $before -> $after (a release changes no party and no till)"
  if [[ -n "$old" ]] && git -C "$PILOT_SRC" rev-parse -q --verify "refs/tags/$old^{commit}" >/dev/null; then
    say "  commits        $(git -C "$PILOT_SRC" rev-list --count "refs/tags/$old..refs/tags/$new") \
forward, $(git -C "$PILOT_SRC" rev-list --count "refs/tags/$new..refs/tags/$old") back; the newest forward:"
    git -C "$PILOT_SRC" log --no-decorate --oneline -n 20 "refs/tags/$old..refs/tags/$new" | sed 's/^/    /'
  fi
  # The node's own copies of the stack's files are never replaced by a release: said when the tag's differ.
  if ! git -C "$PILOT_SRC" show "refs/tags/$new:deploy/pilot/compose.yaml" 2>/dev/null | cmp -s - "$COMPOSE_FILE"; then
    say "  note           $COMPOSE_FILE is not the tag's deploy/pilot/compose.yaml: compare them by hand"
  fi
  say "  kept           the image $IMAGE:${old:-none}, and rollback/applied.json.before-$new"
}

case "${1:-}" in
release)
  tag="${2:-}"
  [[ -n "$tag" && $# -eq 2 ]] || die "usage: deploy.sh release <tag>"
  need_root
  need_tools docker git gpg
  [[ -f "$COMPOSE_FILE" && -f "$PILOT_DIR/data/applied.json" ]] \
    || die "this node is not installed (install.sh), or its data is not restored (restore.sh)"
  need_tools python3
  # This very tree must be the new tag, verified (the bootstrap of section 4.8 checked it out).
  need_release_key
  require_verified_tree "$tag"
  alone_on_host  # checked at every release too, not only at the install
  old="$(release_value current)"
  [[ "$tag" != "$old" ]] || die "$tag is the release that runs already (to restart it: deploy.sh restart)"
  build_image "$tag"
  # The host's own scripts and units come with the release, from this verified tree; it says which changed.
  install_host_files "$here"
  to_release "$tag" "$old" "release"
  ;;
rollback)
  [[ $# -eq 1 ]] || die "usage: deploy.sh rollback"
  need_root
  need_tools docker git gpg
  require_verified_tree "$(release_value current)"
  now="$(release_value current)"
  back="$(release_value previous)"
  [[ -n "$back" ]] || die "$PILOT_DIR/release names no release before this one: there is nothing to go back to"
  # The clone goes back with the release: the older tag, verified the same way (key, its own name), checked out, so
  # that every later command (put-back, restart, proxy, host) runs from the tree of the release that runs. (This
  # script and common.sh are already read: git puts new files in place, it does not write into the ones open here.)
  verify_release_tag "$back" > /dev/null || { DIED=1; exit 1; }
  git -C "$PILOT_SRC" -c advice.detachedHead=false checkout -q --detach "refs/tags/$back" \
    || die "the clone could not be put on $back: git -C $PILOT_SRC checkout --detach refs/tags/$back"
  say "the clone $PILOT_SRC is now on $back (verified), the release that runs from here on"
  build_image "$back"  # it is here already unless someone removed it; then it is built again from its tag
  to_release "$back" "$now" "rollback"
  say ""
  say "If the older release does not start because it cannot read the applied set the newer one wrote:"
  say "  $PILOT_SRC/deploy/pilot/deploy.sh put-back $now      (from the clone, now on $back)"
  say "That brings back the parties and tills of that moment: a till enrolled since must be enrolled again, and"
  say "every till revoked since is revoked again from the operator log before the restart."
  say ""
  say "The host's own scripts and units are still those of $now. To put $back's in place (they run with its image):"
  say "  $PILOT_SRC/deploy/pilot/deploy.sh host"
  ;;
put-back)
  tag="${2:-}"
  [[ -n "$tag" && $# -eq 2 ]] || die "usage: deploy.sh put-back <the tag whose kept set is put back>"
  [[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "a release tag is letters, digits, dots, - and _: not '$tag'"
  need_root
  need_tools docker python3
  require_verified_tree "$(release_value current)"
  kept="$PILOT_DIR/rollback/applied.json.before-$tag"
  [[ -f "$kept" && ! -L "$kept" ]] || die "$kept is not here"
  # The generation of the set in place, read before it is replaced: the set written after the put-back takes a
  # generation above it, so the numbers never go back. Of the set in place when it reads as one, else of the node's
  # own set-writing lines in its log (highest_generation: a note never gives one).
  # (|| true: a set that does not read leaves this empty; the log's own lines are taken then, below.)
  before_generation="$(python3 -I "$HOSTFILES" tail --in "$PILOT_DIR/data" --uid "$OWNER_UID" applied.json $((64 << 20)) \
    2>/dev/null | python3 -I -c 'import json, sys; print(int(json.load(sys.stdin)["generation"]))' 2>/dev/null || true)"
  if [[ ! "$before_generation" =~ ^[0-9]{1,18}$ ]]; then
    # (The closed years' files too: after a 1 January closing the current log may hold no set-writing line yet.)
    # (|| true: a file that does not read gives no line; with none at all, the generation is 0, the lowest floor.)
    said="$(for file in $(cd "$PILOT_DIR/data" && find . -maxdepth 1 -type f -name 'operator-[0-9][0-9][0-9][0-9].log' \
        | sed 's#^\./##' | sort) operator.log; do
      python3 -I "$HOSTFILES" tail --in "$PILOT_DIR/data" --uid "$OWNER_UID" --max-file $((1 << 40)) "$file" \
        $((64 << 20)) 2>/dev/null || true
    done | highest_generation - || true)"
    before_generation="${said%%$'\t'*}"
    [[ "$before_generation" =~ ^[0-9]{1,18}$ ]] || before_generation=0
  fi
  # The service stopped first: the kept set is never served, not for a second, before the tills revoked since are
  # revoked again in it (an older release restarting in a loop would take it at once). The set in place is kept
  # aside first: if anything fails after the kept one is placed, it goes back, and the newer set is what a restart
  # serves, never the older one without its revocations.
  newer="$PILOT_DIR/rollback/applied.json.put-back-from"
  rm -f "$newer"
  if ! python3 -I "$HOSTFILES" copy --in "$PILOT_DIR/data" --uid "$OWNER_UID" applied.json "$newer"; then
    # (A set in place that does not read as the container's own file, a link planted there say, is nothing to keep.)
    say "the set in place does not read as the verifier's own file (the line above): it is not kept aside"
    newer=""
  fi
  compose stop "$SERVICE"
  python3 -I "$HOSTFILES" place --in "$PILOT_DIR/data" --uid "$OWNER_UID" "$kept" applied.json \
    || die "the kept set could not be put back (the line above says why): nothing was changed; deploy.sh restart"
  say "put back: the applied set kept before $tag"
  # The kept set is of its own moment: a till revoked since would be a till again. The operator log says which (the
  # closed years' files too), and the set it writes is of a generation above the one replaced. (No container runs:
  # verifier runs it in one made for it.)
  if ! verifier till revoke-again --above "$before_generation"; then
    if [[ -n "$newer" ]] && python3 -I "$HOSTFILES" place --in "$PILOT_DIR/data" --uid "$OWNER_UID" "$newer" applied.json; then
      die "the tills revoked since could not be revoked again in the kept set (the lines above): the set that was in \
place is back, and the verifier is STOPPED. deploy.sh restart serves that newer set again; mend what the lines \
above say before another put-back"
    fi
    die "the tills revoked since could not be revoked again, and the set that was in place could not be put back: \
the verifier is STOPPED and must stay so (deploy.sh restart would serve the older set without the revocations). \
${newer:+Put back $newer (hostfiles.py place), then deploy.sh restart; }mend what the lines above say first"
  fi
  [[ -z "$newer" ]] || rm -f "$newer"
  recreate
  wait_ready || exit 1
  ;;
host)
  [[ $# -eq 1 ]] || die "usage: deploy.sh host"
  need_root
  need_tools git python3 systemctl iptables
  require_verified_tree "$(release_value current)"
  install_host_files "$here"
  ;;
backup-verify)
  archive="${2:-}"
  [[ -n "$archive" && $# -eq 2 ]] || die "usage: deploy.sh backup-verify <backup archive, its .seal beside it>"
  need_tools docker git gpg
  require_verified_tree "$(release_value current)"
  [[ -f "$archive" && -f "$archive.seal" ]] || die "$archive, or $archive.seal beside it, is not here"
  seal="$(head -c 300 "$archive.seal" | head -n 1)"
  current="$(release_value current)"
  [[ -n "$current" ]] || die "$PILOT_DIR/release names no release"
  # In a container of its own, from the image of the release that runs, with no network, nothing writable and the
  # node key alone, as restore.sh checks a seal: never in the running container, which this check is about.
  filtered docker run --rm -i --label "com.docker.compose.project=$PROJECT" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true -e VERIFIER_WRAP_KEY_FILE=/run/keys/k0 -v "$PILOT_DIR/secrets:/run/keys:ro" \
    "$IMAGE:$current" python -m cunho_verifier backup verify "$seal" < "$archive"
  ;;
restart)
  [[ $# -eq 1 ]] || die "usage: deploy.sh restart"
  need_root
  need_tools docker
  require_verified_tree "$(release_value current)"
  [[ -f "$PILOT_DIR/data/applied.json" ]] || die "this node has no applied set: install.sh or restore.sh comes first"
  recreate
  wait_ready || exit 1
  ;;
proxy)
  [[ $# -eq 1 ]] || die "usage: deploy.sh proxy"
  need_root
  need_tools docker
  need_tools python3
  require_verified_tree "$(release_value current)"
  # Read by the very Caddy that will run it, with no network and nothing to write to, and its JSON looked at: a
  # file that does not read, or that has a wildcard name or on-demand TLS, stops here, and the running proxy is
  # left alone.
  check_caddyfile
  keep_log "$PROXY" || say "WARNING: what $PROXY wrote until now could NOT be kept: it goes with its container"
  compose up -d --no-deps --force-recreate "$PROXY"
  say "the proxy was restarted. A new name gets its certificate within about a minute; then:"
  say "  curl -sS https://<that name>/readyz"
  ;;
bootstrap-digest)
  # The sha256 of bootstrap.sh at a tag, to keep in the offline record beside the release key's fingerprint. Run on
  # the machine where the tag is signed, from your own working copy (no root, no node): the guide never carries
  # this digest, since the guide comes from the repository the digest is there to check.
  #   deploy/pilot/deploy.sh bootstrap-digest <tag>
  tag="${2:-}"
  [[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && $# -eq 2 ]] || die "usage: deploy.sh bootstrap-digest <tag>"
  top="$(git -C "$here" rev-parse --show-toplevel)" || die "this is not run from a clone"
  digest="$(git -C "$top" show "refs/tags/$tag:deploy/pilot/bootstrap.sh" | python3 -I -c 'import hashlib, sys
print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')" || die "refs/tags/$tag has no deploy/pilot/bootstrap.sh"
  say "bootstrap.sh of $tag: sha256 $digest"
  say "write it in the offline record, beside the release key's fingerprint, if it is not the one there already"
  ;;
verify)
  # Whether the clone is exactly the verified tag of the release that runs (what every other command checks first).
  [[ $# -eq 1 ]] || die "usage: deploy.sh verify"
  need_tools git gpg
  require_verified_tree "$(release_value current)"
  say "verified: $PILOT_SRC is the release that runs, $(release_value current), unchanged"
  ;;
backup-check)
  # The weekly check, and the one after a rotation of K0 (4.5): the seal, under this node's key, and then every key
  # of the archive opened and its applied set verified, in a container of its own with no network and an empty
  # scratch data folder (never the running one). Takes an archive, or a folder fetch.sh filled (its newest archive
  # whose seal verifies, those passed over named).
  given="${2:-}"
  [[ -n "$given" && $# -eq 2 ]] || die "usage: deploy.sh backup-check <archive, or the folder fetch.sh get filled>"
  need_root
  need_tools docker tar git gpg
  require_verified_tree "$(release_value current)"
  current="$(release_value current)"
  [[ -n "$current" ]] || die "$PILOT_DIR/release names no release"
  # The seal of one archive, under this node's key, from the image (said: its words, or why not).
  seal_verified() {  # archive
    local seal
    [[ -f "$1" && ! -L "$1" && -f "$1.seal" && ! -L "$1.seal" ]] || { said="it, or its .seal beside it, is not here"; return 1; }
    seal="$(head -c 300 "$1.seal" | head -n 1)"
    said="$(filtered docker run --rm -i --label "com.docker.compose.project=$PROJECT" --network none --read-only \
      --cap-drop ALL --security-opt no-new-privileges:true -e VERIFIER_WRAP_KEY_FILE=/run/keys/k0 \
      -v "$PILOT_DIR/secrets:/run/keys:ro" "$IMAGE:$current" \
      python -m cunho_verifier backup verify "$seal" < "$1")"
  }
  passed=()
  if [[ -d "$given" ]]; then
    # A folder (fetch.sh pack --newest: the ten newest; --days): its archives by arrival (the time fetch.sh get
    # kept from the second host), newest first, to the first whose seal verifies under this node's key. Each one
    # passed over is named: it did not come from this node (the third attack's P2: junk sent with the timer key
    # arrives after the real ones, and may be named ahead of them).
    archive=""
    while IFS= read -r candidate; do
      if seal_verified "$candidate"; then archive="$candidate"; break; fi
      passed+=("$(basename "$candidate" | printable): $(printf '%s' "$said" | tail -n 1 | head -c 120)")
    done < <(python3 -I -c 'import os, re, sys
names = [e for e in os.scandir(sys.argv[1]) if re.fullmatch(r"backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.tar\.gz", e.name)
         and e.is_file(follow_symlinks=False)]
for entry in sorted(names, key=lambda e: (e.stat(follow_symlinks=False).st_mtime, e.name), reverse=True):
    print(entry.path)' "$given")
    if (( ${#passed[@]} > 0 )); then
      say "WARNING: ${#passed[@]} newer archive(s) here do NOT verify under this node's key, passed over:"
      printf '  %s\n' "${passed[@]}"
      say "They did not come from this node: the timer key is in other hands. Runbook \"Junk is arriving through"
      say "the timer key\" (section 7): never pin one of them, never delete by hand on their say."
    fi
    [[ -n "$archive" ]] || die "no archive in $given verifies under this node's key (${#passed[@]} tried): pin nothing; section 7, \"Junk is arriving through the timer key\""
  else
    archive="$given"
    seal_verified "$archive" || die "$(basename "$archive" | printable): $said"
  fi
  shown="$(basename "$archive" | printable)"
  say "$shown: $said"
  # The same whole-archive check as a restore's, before root unpacks one byte of it (tar and Python agreeing).
  archive_members_checked "$archive"
  check="$(mktemp -d)"
  CLEANUP="$check"  # removed on any exit, an interrupted one too
  tar -xzf "$archive" -C "$check" --no-same-owner --no-same-permissions backup/data \
    || die "the data of $shown could not be unpacked"
  chown -R "$RUN_UID" "$check"
  if filtered docker run --rm --label "com.docker.compose.project=$PROJECT" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --env-file "$PILOT_DIR/pilot.env" -e VERIFIER_ENV=live \
    --tmpfs "/data:uid=$RUN_UID,gid=$RUN_UID,mode=0700" \
    -v "$PILOT_DIR/parties:/parties:ro" -v "$PILOT_DIR/secrets:/run/keys:ro" -v "$check:/check:ro" \
    "$IMAGE:$current" python -m cunho_verifier backup check /check/backup/data; then
    say "backup-check: the seal verifies, every key opens, the applied set verifies"
    # The pin the second host's retention goes by (backup-pin.sh): written there by YOUR login, never by this node
    # (it holds no credential for it), with the sha256 of the archive verified here.
    if command -v sha256sum >/dev/null 2>&1; then digest="$(sha256sum "$archive" | cut -d' ' -f1)"
    else digest="$(shasum -a 256 "$archive" | cut -d' ' -f1)"; fi
    # (The third word binds the line to this check: backup-pin.sh refuses a pin typed from ls and sha256sum.)
    word="checked-$(printf 'cunho backup-check %s %s' "$(basename "$archive")" "$digest" | python3 -I -c 'import hashlib, sys
print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])')"
    say "Now pin it on the second host, from your own machine (section 7: the retention keeps it and all after it),"
    say "with this line as it is (never one made from ls or sha256sum on the second host):"
    say "  ssh <you>@<second host> sudo /usr/local/sbin/cunho-backup-pin $(basename "$archive" | printable) $digest $word"
  else
    die "$shown: its keys or its applied set do NOT open under the K0 in place (the lines above)"
  fi
  ;;
logs)
  # The container's lines, through the one filter (an escape sequence in a log line never reaches the terminal):
  #   deploy.sh logs [docker compose logs options] [service]     e.g.  deploy.sh logs --since 1h pilot-verifier
  shift
  need_tools docker git gpg
  require_verified_tree "$(release_value current)"
  compose logs --no-color "$@" 2>&1 | printable
  exit "${PIPESTATUS[0]}"
  ;;
oplog)
  # The node's operator log, read as the container's user through hostfiles.py (no link followed, never a FIFO
  # read by name as root), through the filter: the last <n> lines (40), or all of it; of a closed year's file too.
  #   deploy.sh oplog [<n> | all] [operator-<year>.log]
  count="${2:-40}"
  file="${3:-operator.log}"
  [[ "$count" =~ ^([0-9]{1,7}|all)$ && "$file" =~ ^operator(-[0-9]{4})?\.log$ && $# -le 3 ]] \
    || die "usage: deploy.sh oplog [<n> | all] [operator.log | operator-<year>.log]"
  need_tools python3 git gpg
  require_verified_tree "$(release_value current)"
  size="$(python3 -I "$HOSTFILES" size --in "$PILOT_DIR/data" --uid "$OWNER_UID" --max-file $((1 << 40)) "$file")" \
    || die "$PILOT_DIR/data/$file could not be read as the verifier's own file (the line above says why)"
  if [[ "$count" == all ]]; then
    python3 -I "$HOSTFILES" tail --in "$PILOT_DIR/data" --uid "$OWNER_UID" "$file" "$size" | printable
  else
    python3 -I "$HOSTFILES" tail --in "$PILOT_DIR/data" --uid "$OWNER_UID" "$file" "$size" | tail -n "$count" | printable
  fi
  ;;
docker-update)
  # Docker Engine, containerd and runc come from Docker's own repository, which the automatic updates do not take
  # (unattended-upgrades allows the distribution's origins only): monthly, and at once for a container-escape fix,
  # in an announced window. Without `apply` it shows what waits; with it: the verifier stopped, the packages
  # upgraded (dockerd and containerd restart; live-restore keeps the proxy), the deploy mark written, the verifier
  # started (an announced start, not restart_unannounced), the firewall rules put back and checked, /readyz.
  #   deploy.sh docker-update [apply]
  [[ $# -le 2 && "${2:-show}" =~ ^(show|apply)$ ]] || die "usage: deploy.sh docker-update [apply]"
  need_root
  need_tools apt-get docker
  packages=(docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin docker-ce-rootless-extras)
  apt-get update -qq || die "apt-get update failed: nothing was changed"
  pending="$(apt-get -s -o Debug::NoLocking=1 install --only-upgrade "${packages[@]}" 2>/dev/null \
    | sed -nE 's/^Inst ([^ ]+) \[([^]]+)\] \(([^ ]+).*/\1 \2 -> \3/p')"
  if [[ -z "$pending" ]]; then
    say "docker-update: Docker Engine, containerd and runc are current"
    exit 0
  fi
  say "waiting:"
  printf '%s\n' "$pending" | sed 's/^/  /'
  if [[ "${2:-show}" != apply ]]; then
    say "apply them in the announced monthly window:   deploy.sh docker-update apply"
    exit 0
  fi
  require_verified_tree "$(release_value current)"
  # Everything that can fail for an ordinary reason (a mirror, the dpkg lock that apt's own daily run holds) fails
  # before anything is stopped: the packages are downloaded first, waiting up to ten minutes for the lock.
  apt=(env DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confold)
  "${apt[@]}" install --download-only --only-upgrade "${packages[@]}" \
    || die "the packages could not be downloaded (or dpkg's lock stayed held): nothing was stopped or changed"
  # The backups and the log copy held for the window: those that run now are stopped, and only those are started
  # again on any exit (a year-close that holds the copy keeps holding it). A backup waiting its ten minutes is
  # stopped too, and one that runs is let finish first.
  RESUME=""
  for unit in cunho-backup.timer cunho-backup.path cunho-log-copy.timer; do
    if systemctl is-active --quiet "$unit"; then
      systemctl stop "$unit"
      RESUME="$RESUME $unit"
    fi
  done
  # A oneshot that runs is `activating` (is-active says no for it): its state is read as systemd shows it. A backup
  # that waited its ten minutes is stopped now and started again at the end (BACKUP_AFTER), when the verifier is back.
  # (|| true: a systemctl that does not answer gives no state, read as not running: the verifier is then stopped
  # without waiting, and a backup that did run fails against it and is told by its OnFailure= (cunho-failed@).)
  state_of() { systemctl show -p ActiveState --value "$1" 2>/dev/null || true; }
  if [[ "$(state_of cunho-backup-soon.service)" =~ ^(activating|active)$ ]]; then BACKUP_AFTER=yes; fi
  # (|| true: a unit not loaded has nothing to stop; one that waited is started again by BACKUP_AFTER. A stop
  # that fails otherwise leaves the wait running: its backup, against a stopped verifier, fails and is told by
  # OnFailure=, and the next write or the daily one makes it.)
  systemctl stop cunho-backup-soon.service >/dev/null 2>&1 || true
  for (( try = 1; try <= 120; try++ )); do
    [[ "$(state_of cunho-backup.service)" =~ ^(activating|active|deactivating|reloading)$ ]] || break
    sleep "${DEPLOY_WAIT_STEP:-5}"
  done
  [[ ! "$(state_of cunho-backup.service)" =~ ^(activating|active|deactivating|reloading)$ ]] \
    || die "a backup has run for ten minutes and is not done: the verifier was not stopped, and the timers held are \
started again now; try again later"
  compose stop "$SERVICE"
  if ! "${apt[@]}" install --only-upgrade "${packages[@]}"; then
    say "the upgrade FAILED (the lines above): starting the verifier again on what is installed"
    # Docker may have restarted in the failed upgrade, which empties its chains: the egress rules are put back
    # first, and without them the verifier is not started.
    "$HOST_ROOT/usr/local/sbin/cunho-egress" || die "the upgrade failed, and the firewall rules could not be put \
back: the verifier is NOT started. Mend: dpkg --configure -a; apt-get -f install; systemctl restart docker; \
cunho-egress; then deploy.sh restart"
    mark_deploy
    compose up -d --no-deps "$SERVICE" || true
    if wait_ready; then
      die "the upgrade failed, and the verifier runs again on the packages that were there. Mend: dpkg --configure -a; \
apt-get -f install; then deploy.sh docker-update apply again"
    fi
    die "the upgrade failed, and the verifier does NOT run: dpkg --configure -a; apt-get -f install; systemctl restart \
docker; then deploy.sh restart"
  fi
  "$HOST_ROOT/usr/local/sbin/cunho-egress" || die "the firewall rules could not be put back after Docker's restart"
  mark_deploy
  compose up -d --no-deps "$SERVICE"
  wait_ready || exit 1
  say "docker-update: done; now   bash $PILOT_SRC/deploy/pilot/host-check.sh   (Docker's chains are checked again)"
  ;;
year-close)
  # The operator log of a year, closed on 1 January outside opening hours (section 7): the node's side, then, after
  # the second host's side (year-close.sh there), the end. Each step leaves its mark in the timers' state folder and
  # is not done twice: a run cut short anywhere is run again as it is, and goes on from where it stopped.
  #   deploy.sh year-close <year> [--year-anyway]     (the year closed is the one that just ended)
  year="${2:-}"
  [[ "$year" =~ ^20[0-9]{2}$ && ( $# -eq 2 || ( $# -eq 3 && "${3:-}" == --year-anyway ) ) ]] \
    || die "usage: deploy.sh year-close <year> [--year-anyway]"
  if [[ "$year" != "$(( $(date -u +%Y) - 1 ))" && "${3:-}" != --year-anyway ]]; then
    die "$year is not the year that ended ($(( $(date -u +%Y) - 1 ))): a closing names the year it closes (to close another: --year-anyway)"
  fi
  need_root
  need_tools python3 systemctl
  require_verified_tree "$(release_value current)"
  state="$HOST_ROOT/var/lib/cunho-timers"
  mkdir -p "$state"
  step() { [[ -e "$state/year-$year.$1" ]]; }
  [[ ! -e "$state/year-$year.done" ]] || die "the operator log of $year is closed already"
  # The copy is held from its last run to the end by a file log-copy.sh honours (log-copy.hold): a run started by
  # anything (the timer after a reboot, docker-update starting the timers again) sends nothing and moves no mark,
  # until the second host has closed its file. The timer is stopped as well.
  systemctl stop cunho-log-copy.timer
  if ! step copied; then
    # 1. The copy brought up to date, and what it sent written down at once: the carry (step 3) goes from there.
    if ! systemctl start cunho-log-copy.service; then
      systemctl start cunho-log-copy.timer
      die "the last copy of the log failed (journalctl -u cunho-log-copy.service): nothing was closed; the copy runs again"
    fi
    printf '%s\n' "$year" > "$state/log-copy.hold"
    sent="$(cut -d' ' -f1 "$state/log.offset" 2>/dev/null || echo 0)"
    [[ "$sent" =~ ^[0-9]+$ ]] || sent=0
    printf '%s\n' "$sent" > "$state/year-$year.sent"
    : > "$state/year-$year.copied"
  fi
  printf '%s\n' "$year" > "$state/log-copy.hold"
  if ! step renamed; then
    # 2. The log moved aside, as the container's user, by rename (the process opens it for each line). A rename that
    # was done before a run was cut short is found as done.
    if ! python3 -I "$HOSTFILES" size --in "$PILOT_DIR/data" --uid "$OWNER_UID" --max-file $((1 << 40)) \
      "operator-$year.log" >/dev/null 2>&1; then
      python3 -I "$HOSTFILES" rename --in "$PILOT_DIR/data" --uid "$OWNER_UID" operator.log "operator-$year.log" \
        || die "the log could not be moved aside (the line above says why); run the same command again"
    fi
    : > "$state/year-$year.renamed"
    say "moved aside: $PILOT_DIR/data/operator-$year.log (the process starts a new operator.log at its next line)"
    # For 7.2 "A year-close cut short" alone: a Ctrl-C after this line lands after the node's side has ended (the
    # second trial's finding 9), so the row stops it here, exactly, with CUNHO_YEAR_CLOSE_STOP=moved.
    if [[ "${CUNHO_YEAR_CLOSE_STOP:-}" == moved ]]; then
      say "stopped after the move, as CUNHO_YEAR_CLOSE_STOP=moved asks: run the same command again (without it)"
      exit 1
    fi
  fi
  if ! step carried; then
    # 3. The lines written between the last copy and the move are in the closed file only: each noted again in the
    # new log, read first into a list (a command run per line never reads the lines meant for the next).
    sent="$(cat "$state/year-$year.sent" 2>/dev/null || echo 0)"
    [[ "$sent" =~ ^[0-9]+$ ]] || die "$state/year-$year.sent does not hold what the last copy sent"
    size="$(python3 -I "$HOSTFILES" size --in "$PILOT_DIR/data" --uid "$OWNER_UID" --max-file $((1 << 40)) "operator-$year.log")"
    carried=0
    if (( size > sent )); then
      python3 -I "$HOSTFILES" tail --in "$PILOT_DIR/data" --uid "$OWNER_UID" "operator-$year.log" $((size - sent)) \
        | printable > "$state/year-$year.after"
      after=()
      while IFS= read -r line; do after+=("$line"); done < "$state/year-$year.after"
      for line in "${after[@]+"${after[@]}"}"; do
        [[ -n "$line" ]] || continue
        verifier log note "carried over from the log of $year: ${line:0:400}" < /dev/null > /dev/null \
          || die "a line could not be carried over (run the same command again: the carried ones are noted again)"
        carried=$((carried + 1))
      done
      rm -f "$state/year-$year.after"
    fi
    say "carried over into the new log: $carried lines written after the last copy"
    : > "$state/year-$year.carried"
  fi
  if ! step reset; then
    # 4. The copy's mark: the next copy starts at the new file's first line.
    rm -f "$state/log.offset" "$state/log.offset.sha256"
    : > "$state/year-$year.reset"
    say "the node's operator log of $year is closed: $PILOT_DIR/data/operator-$year.log"
  fi
  if [[ ! -e "$state/year-$year.second" ]]; then
    operator "close the copy on the second host, as root there:" \
      "    /usr/local/sbin/cunho-year-close $year" \
      "and when it has said 'closed':   touch $state/year-$year.second"
  fi
  verifier log note "operator log of $year closed" < /dev/null
  rm -f "$state/log-copy.hold"
  systemctl start cunho-log-copy.timer
  : > "$state/year-$year.done"
  rm -f "$state/year-$year."{copied,sent,renamed,carried,reset,second}
  say "year-close $year: done; the copy runs again, from the new file's first line"
  ;;
status)
  [[ $# -eq 1 ]] || die "usage: deploy.sh status"
  need_tools docker git gpg
  require_verified_tree "$(release_value current)"
  say "release: current=$(release_value current) previous=$(release_value previous)"
  compose ps
  if running; then
    # (|| true in status: display only; a host that does not answer says so in the text itself.)
    say "API host $(api_host): $(ready_of "$(api_host)" 2>&1 | printable || true)"
    say "for the operator (alerts owed, generation): $(operator_ready 2>&1 | printable || true)"
    domain="$(env_value VERIFIER_DOMAIN)"
    # File names and log lines are the container's to write: what does not print is shown as ?, never sent to the
    # terminal as it is (an escape sequence could erase the line above it).
    for file in "$PILOT_DIR"/parties/*.json; do
      [[ -e "$file" || -L "$file" ]] || continue
      party="$(basename "$file" .json)"
      if [[ ! "$party" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then
        say "a file in parties is no party's: $(printf '%s' "$party" | printable | tr '\n\t' '  ')"
        continue
      fi
      say "party $party.$domain: $(ready_of "$party.$domain" 2>&1 | printable || true)"
    done
    say "alert lines of the last 24 hours, in the process's log (the newest last):"
    compose logs --no-color --since 24h "$SERVICE" 2>/dev/null | grep 'verifier: alert:' | tail -n 20 \
      | printable || true
  else
    say "the verifier is NOT running"
  fi
  df -h "$PILOT_DIR/data" | sed 's/^/disk: /'
  ;;
*)
  die "usage: deploy.sh release <tag> | rollback | restart | proxy | status | put-back <tag> | host | backup-verify <archive> \
| verify | bootstrap-digest <tag> | backup-check <archive or folder> | logs [...] | oplog [<n> | all] [file] | docker-update [apply] | year-close <year>   \
(the head of this file says what each does)"
  ;;
esac
