#!/usr/bin/env bash
# On the second host, as root, every five minutes (cunho-immutable.timer): what was received is made unchangeable
# where the file system allows it. The copy of the operator log gets the append-only attribute (chattr +a: it can
# grow and nothing else, whoever asks, the receiving account included); each archive and its seal get the immutable
# one (chattr +i: no one changes, renames or deletes it until root takes the attribute away). The receiving account
# cannot set either: only root can (CAP_LINUX_IMMUTABLE).
#
#   cunho-immutable.sh /srv/cunho
#
# On a file system without these attributes (chattr fails), it says so and ends with 1, every run: the claim of
# docs/VERIFIER-OPERATIONS.md then rests on the forced command alone. To delete archives past their retention, or to close a
# year of the log, root first takes the attribute away: chattr -i <file> / chattr -a operator.log.
set -euo pipefail

dir="${1:?the directory the receiver writes into}"
# The log's attribute is put back only under the receiver's log lock (receive-log.lock), which the yearly closing
# holds from the moment it takes `a` off the copy until it has moved it aside: without the lock this run could put
# `a` back between the two, and the closing's move failed (the second trial's finding 2). The lock lies in the
# receiving account's own folder: it is opened as year-close.sh opens it, by Python with O_NOFOLLOW (a link there is
# refused, never followed), made as the receiver would make it (600, given to the folder's owner through the open
# file), checked to be a regular file, and handed to this script as its file 9.
if [[ -z "${CUNHO_IMMUTABLE_LOCK_HELD:-}" ]]; then
  exec python3 -I -c 'import os, stat, sys
lock, folder, script = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    fd = os.open(lock, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
except OSError as exc:
    sys.exit("%s could not be opened without following a link: %s" % (lock, exc.strerror))
held = os.fstat(fd)
if not stat.S_ISREG(held.st_mode):
    sys.exit("%s is not a regular file" % lock)
owner = os.stat(folder, follow_symlinks=False).st_uid
if held.st_uid != owner:
    os.fchown(fd, owner, -1)
os.dup2(fd, 9)
os.set_inheritable(9, True)
os.execve("/bin/bash", ["/bin/bash", script, *sys.argv[4:]], dict(os.environ, CUNHO_IMMUTABLE_LOCK_HELD="1"))' \
    "$dir/receive-log.lock" "$dir" "$0" "$@"
fi
failed=0
if command -v flock >/dev/null 2>&1; then
  flock -w 300 9 || { echo "the receiver's log lock was not free in 5 minutes: the log's attribute was not looked at" >&2; failed=1; }
fi
# Found by find -type f, never by a test that follows a link the receiving account could plant in its own folder.
if (( failed == 0 )); then
  while IFS= read -r -d '' file; do
    if ! lsattr -d "$file" 2>/dev/null | cut -d' ' -f1 | grep -q a; then
      chattr -f +a "$file" || { echo "chattr +a failed on $file" >&2; failed=1; }
    fi
  done < <(find "$dir" -maxdepth 1 -type f -name operator.log -print0)
fi
exec 9>&-  # (the lock released: the archives below are not the log's)
while IFS= read -r -d '' file; do
  if ! lsattr -d "$file" 2>/dev/null | cut -d' ' -f1 | grep -q i; then
    chattr -f +i "$file" || { echo "chattr +i failed on $file" >&2; failed=1; }
  fi
done < <(find "$dir/backups" -maxdepth 1 -type f \( -name 'backup-*.tar.gz' -o -name 'backup-*.tar.gz.seal' \) -print0)
exit "$failed"
