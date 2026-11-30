#!/usr/bin/env bash
# A unit of the pilot that failed is told to the two alert channels, from the host itself: one line
# `<role>: unit_failed <unit> at <UTC time>`. Run by cunho-failed@.service, which the pilot's units name in their
# OnFailure= (the backup and the log retention on the node; the immutable attributes and the retention watch on the
# second host. Not the log copy: it runs every minute, and the probe tells a copy that stopped, log_copy_missing): a failure is never only a line in the journal. Installed as
# /usr/local/sbin/cunho-unit-failed. The line is kept in the spool until each channel took it.
set -u
unit="${1:-}"
[[ "$unit" =~ ^[A-Za-z0-9@._-]{1,80}$ ]] || exit 2
# Every path below is under T: empty as root (the real host); as a user (a test) the test's own folder
# CUNHO_TEST_ROOT, or /nonexistent-cunho, so a test never reads or writes the real system.
T=""
[[ $EUID -eq 0 ]] || T="${CUNHO_TEST_ROOT:-/nonexistent-cunho}"
# (As a user, the test root is checked as the other host scripts check theirs: resolved (links, //, ..), it is
# neither / nor a system folder; otherwise nothing is read or sent.)
if [[ $EUID -ne 0 && -n "${CUNHO_TEST_ROOT:-}" ]]; then
  python3 -I -c 'import os, sys
real = os.path.realpath
system = {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/mnt", "/opt", "/private", "/proc", "/root", "/run",
          "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/Users", "/Volumes", "/private/tmp", "/private/var",
          "/var/folders", "/private/var/folders", "/var/lib", "/var/log", "/var/tmp", "/var/backups"}
system |= {real(s) for s in system} | {real(os.environ.get("TMPDIR") or "/tmp")}
if real(sys.argv[1]) in system:
    sys.exit("CUNHO_TEST_ROOT=%s is / or a system folder: refused, nothing was touched" % sys.argv[1])' \
    "$CUNHO_TEST_ROOT" || exit 1
fi
role="$(head -c 32 "$T/etc/cunho/host-role" 2>/dev/null | tr -d '\n')"
[[ "$role" == "node" || "$role" == "second-host" || "$role" == "rehearsal" ]] || role="unknown-host"  # (as the login hook)
# On the second host, the probe also learns of it (a mark of the admin-login mark's form, root's folder of
# login-mark-dir: /var/lib/cunho-marks/unit_failed), and passes it on to the node for the customers.
if [[ "$role" == "second-host" ]]; then
  # (|| true: no marks folder: the line is still sent below.)
  marks="$(head -n 1 "$T/etc/cunho/login-mark-dir" 2>/dev/null || true)"
  if [[ "$marks" == /* ]]; then marks="$T$marks"; else marks=""; fi
  if [[ -n "$marks" && -d "$marks" && ! -L "$marks" ]]; then
    printf '%s %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" "$(date -u +%s)" > "$marks/.unit_failed.new" \
      && chmod 644 "$marks/.unit_failed.new" && mv -f "$marks/.unit_failed.new" "$marks/unit_failed"
  fi
fi
exec /usr/bin/python3 -I -S "$T/usr/local/lib/cunho/alert-line.py" --spool "$T/var/spool/cunho-alerts" \
  "$T/etc/cunho/login-alerts.json" "$role: unit_failed $unit at $(date -u +%FT%TZ)"
