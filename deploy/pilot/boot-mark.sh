#!/usr/bin/env bash
# At every boot of the pilot node, before Docker starts the stack (cunho-boot-mark.service): one line
# `<32 random hex digits> <UTC seconds>`, a new value each boot, in root's marks folder as host-boot, written beside
# and renamed over. The verifier reads it read-only at /run/marks/host-boot (VERIFIER_HOST_BOOT_MARK): a start that
# finds a value it has not seen is a start after a reboot (the provider's maintenance, a security update), told as
# host_restarted, an alert only; a start of the process alone, without the deploy mark, stays restart_unannounced.
# Installed as /usr/local/sbin/cunho-boot-mark.
#
#   boot-mark.sh <marks folder>
set -euo pipefail
marks="${1:?the marks folder (/srv/pilot/marks)}"
[[ "$marks" == /* && -d "$marks" && ! -L "$marks" ]] || { echo "$marks is not root's marks folder" >&2; exit 1; }
umask 022
printf '%s %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" "$(date -u +%s)" > "$marks/.host-boot.$$"
mv -f "$marks/.host-boot.$$" "$marks/host-boot"
