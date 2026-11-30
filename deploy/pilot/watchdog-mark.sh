#!/usr/bin/env bash
# On the pilot node, as root, for as long as Docker runs (cunho-watchdog-mark.service): when the verifier's container
# ends with exit code 70 (its watchdog ended a process whose event loop stood still), one line
# `<32 random hex digits> <UTC seconds>` is written to root's marks folder as `watchdog`, beside and renamed over. The
# process reads it read-only at /run/marks/watchdog, out of its own reach, to tell the start that follows as
# restart_by_watchdog. Installed as /usr/local/sbin/cunho-watchdog-mark.
#
#   watchdog-mark.sh <marks folder> [<compose service>]
set -euo pipefail
marks="${1:?the marks folder (/srv/pilot/marks)}"
service="${2:-pilot-verifier}"
[[ "$marks" == /* && -d "$marks" && ! -L "$marks" ]] || { echo "$marks is not root's marks folder" >&2; exit 1; }
umask 022
docker events --filter event=die --filter "label=com.docker.compose.service=$service" \
  --format '{{.Actor.Attributes.exitCode}}' | while IFS= read -r code; do
  if [[ "$code" == "70" ]]; then
    printf '%s %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" "$(date -u +%s)" > "$marks/.watchdog.$$"
    mv -f "$marks/.watchdog.$$" "$marks/watchdog"
    echo "the verifier's watchdog ended it (exit 70): $marks/watchdog written"
  fi
done
