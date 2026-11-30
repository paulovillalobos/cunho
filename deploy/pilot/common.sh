#!/usr/bin/env bash
# What install.sh, deploy.sh and restore.sh share. Read by them (source), never run by itself.
#
# The node's layout (docs/VERIFIER-OPERATIONS.md):
#   /srv/pilot/compose.yaml, Caddyfile, pilot.env   the stack, as installed from deploy/pilot
#   /srv/pilot/release                              which tag runs (current=) and which ran before (previous=)
#   /srv/pilot/src                                  a clone of the repository; images are built from its tags
#   /srv/pilot/data                                 the verifier's data directory
#   /srv/pilot/parties                              the party files
#   /srv/pilot/secrets                              the node key, the alert tokens, the pilot root, the test roots
#   /srv/pilot/rollback                             the applied set as it was before each release

# A setting root takes from a file of root's alone (owned by root, writable by nobody else, not a link), or its
# default: never from root's environment.
root_setting() {  # file, default
  local value=""
  if [[ -f "$1" && ! -L "$1" && "$(stat -c %u "$1" 2>/dev/null || stat -f %u "$1")" == 0 ]] \
    && (( (8#$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1") & 8#022) == 0 )); then
    value="$(head -n 1 "$1" | tr -d '\r')"
  fi
  printf '%s\n' "${value:-$2}"
}
# shellcheck disable=SC2034  # some of these names are used only by the scripts that read this file
if [[ $EUID -eq 0 ]]; then
  # As root: the layout of the node, from root's own files when they exist, else the fixed paths.
  PILOT_DIR="$(root_setting /etc/cunho/pilot-dir /srv/pilot)"
  PILOT_SRC="$(root_setting /etc/cunho/pilot-src "$PILOT_DIR/src")"
else
  PILOT_DIR="${PILOT_DIR:-/nonexistent-cunho/srv/pilot}"  # (a user's run: a test names its own; never the real one)
  PILOT_SRC="${PILOT_SRC:-$PILOT_DIR/src}"
fi
COMPOSE_FILE="$PILOT_DIR/compose.yaml"
SERVICE=pilot-verifier
PROXY=pilot-proxy
PROJECT=cunho-pilot
IMAGE=cunho-verifier-pilot
RUN_UID=10001  # the user the image runs as (deploy/pilot/Dockerfile)
# Settings that only tests give (they run as a user, never as root): root ignores them, so that no variable of
# root's environment alone (one left in /etc/environment, say) moves what a root script trusts: the pinned key's
# file, where the host's files go, who owns the container's folders.
if [[ $EUID -eq 0 ]]; then
  unset PILOT_HOST_ROOT PILOT_RELEASE_FPR PILOT_OWNER_UID PILOT_BRIDGES CUNHO_RECV_ACCOUNT
fi
# Who must own what root reads from, or writes into, the container's folders: the image's user.
OWNER_UID="${PILOT_OWNER_UID:-$RUN_UID}"
PILOT_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
HOSTFILES="$PILOT_HERE/hostfiles.py"
# Where the host's own files go: / on a node (a test names a folder of its own).
# (As a user, a test: under the test's own folder, or under /nonexistent-cunho, never the real system's.)
HOST_ROOT="${PILOT_HOST_ROOT:-}"
[[ $EUID -eq 0 || -n "$HOST_ROOT" ]] || HOST_ROOT=/nonexistent-cunho
TIMERS_ENV="$HOST_ROOT/etc/cunho/timers.env"
TIMER_KEY="$HOST_ROOT/etc/cunho/timer_key"
# The one file the timers take the second host's key from, as CUNHO_SECOND names it (its UserKnownHostsFile): the
# path ssh uses, the same for a test (which never connects).
SECOND_KNOWN_HOSTS=/etc/cunho/second_known_hosts
# The one way any script uses CUNHO_SECOND (install.sh, backup.sh, log-copy.sh, log-retention.sh, host-check.sh;
# the timers' scripts read this file from /usr/local/lib/cunho): judged by ssh-line.py, and run by it, which runs
# exactly the words it judged, with the request and in the environment ssh -G was given (the third attack's N1: a
# line the shell cut otherwise than the check did). A test, as a user, has its line judged only when it asks
# (CUNHO_SSH_LINE_CHECK); otherwise its stand-in receiver is run as bash cuts the line.
second_judged() {  # line: 0 when it pins the second host's key (its `pinned:` line on standard output)
  [[ $EUID -eq 0 || -n "${CUNHO_SSH_LINE_CHECK:-}" ]] || return 0
  python3 -I "$PILOT_HERE/ssh-line.py" "$SECOND_KNOWN_HOSTS" "$1"
}
second_run() {  # line, request words: the receiver's answer and exit status, or 1 when the line does not pin
  local line="$1"
  shift
  if [[ $EUID -eq 0 || -n "${CUNHO_SSH_LINE_CHECK:-}" ]]; then
    python3 -I "$PILOT_HERE/ssh-line.py" --run "$SECOND_KNOWN_HOSTS" "$line" "$@"
  else
    # shellcheck disable=SC2086  # (a test's stand-in receiver: the line cut into its words)
    $line "$@"
  fi
}
READY_TRIES=60  # times two seconds: how long a start may take to say it is ready

say() { printf '%s\n' "$*"; }
die() { DIED=1; printf 'STOPPED: %s\n' "$*" >&2; exit 1; }  # (DIED: the scripts' own exit traps say no more)
# Something only the operator can do: said, and the script ends (3). Run again, it goes on from there.
operator() {
  printf '\nYOUR TURN: %s\n' "$1" >&2
  shift
  for line in "$@"; do printf '    %s\n' "$line" >&2; done
  printf 'Then run the same command again.\n' >&2
  exit 3
}

need_root() { [[ "$(id -u)" -eq 0 ]] || die "run this as root on the pilot node"; }

need_tools() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed on this host"
  done
  docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed on this host"
}

compose() { docker compose -f "$COMPOSE_FILE" "$@"; }

running() { [[ -n "$(compose ps -q --status running "$SERVICE" 2>/dev/null)" ]]; }

# What the container writes (its log lines, its answers, what a command of the verifier prints from the store and the
# party files) reaches the operator's terminal through this one filter: what does not print, an escape sequence among
# it, is shown as `?` (tabs and line ends pass). An escape sequence could otherwise rewrite or hide what the operator
# reads at the moment of deciding, or, in some terminals, write the clipboard.
# What a container or the operator log says, for the terminal: printable UTF-8 passes (the party's accented words),
# every control, escape and format character becomes ? (printable.py; tr where Python cannot run).
printable() {
  if command -v python3 >/dev/null 2>&1; then python3 -I "$PILOT_HERE/printable.py"; else LC_ALL=C tr -c '[:print:]\n\t' '?'; fi
}
# A command whose output is the container's (or another host's): its output through the filter, its own exit status.
filtered() { "$@" 2>&1 | printable; return "${PIPESTATUS[0]}"; }

# A backup archive's members, checked before anything of it is unpacked (restore.sh, deploy.sh backup-check): tar
# reads it whole without a word (a damaged header that tar skips, and reads on after, is refused), Python's tarfile
# reads exactly the same members (it stops at a header tar skips: two readers that differ are refused, never a
# guess at which is right), each a file or a folder (no link of either kind, no device, no pipe), under the names
# backup.sh makes and no other, and the parts a whole backup has. Dies otherwise, naming why.
archive_members_checked() {  # archive
  local archive="$1" listing names ours errors line
  errors="$(mktemp)"
  listing="$(tar -tvzf "$archive" 2>"$errors")" && [[ ! -s "$errors" ]] \
    || { rm -f "$errors"; die "$(basename "$archive") does not read whole as a compressed tar archive"; }
  rm -f "$errors"
  while IFS= read -r line; do
    case "$line" in
      h* | -*" link to "*) die "the archive holds a hard link: refused ($(printable <<< "$line"))" ;;  # (GNU tar lists one as h..., bsdtar as -... link to)
      -* | d*) ;;
      *) die "the archive holds something that is neither a file nor a folder: refused ($(printable <<< "$line"))" ;;
    esac
  done <<< "$listing"
  names="$(tar -tzf "$archive" | sed 's#/$##')"
  ours="$(python3 -I -c 'import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as archive:
    for member in archive:
        print(member.name.rstrip("/"))' "$archive")" || die "$(basename "$archive") does not read with Python tarfile"
  [[ "$names" == "$ours" ]] || die "tar and Python read different members in $(basename "$archive"): refused"
  # Exactly the names backup.sh makes: the counters, the applied set, the operator log, the wrapped keys, the party
  # files (one level), the config folder (never unpacked). requests.db, pid, watchdog or a party sub-folder are not.
  if grep -Evq '^backup(/counters\.json|/data(/applied\.json|/operator\.log|/keys(/[A-Za-z0-9][A-Za-z0-9._-]*)?)?|/parties(/[A-Za-z0-9][A-Za-z0-9._-]*)?|/config(/[^/]+)*)?$' <<< "$names"; then
    die "the archive holds names a backup never has: it is not one of backup.sh's"
  fi
  if grep -Eq '(^|/)\.\.?(/|$)' <<< "$names"; then
    die "the archive holds a name with '..' in it: it is not one of backup.sh's"
  fi
  for line in backup/data/applied.json backup/data/keys/master backup/counters.json; do
    grep -qxF "$line" <<< "$names" || die "the archive has no $line: it is not a whole backup"
  done
}

# One operator command of the verifier, in its container: in the running one, or, while none runs (before the
# first start, during a restore), in one made for the command and removed after it. Its output, filtered; its exit
# status, the command's. Its standard input is closed: docker's client forwards its own stdin to the container by
# default, and a call in a loop that reads lines would otherwise swallow the lines meant for the next.
verifier() {
  if running; then
    compose exec -T "$SERVICE" python -m cunho_verifier "$@" < /dev/null 2>&1 | printable
  else
    compose run --rm -T --no-deps "$SERVICE" python -m cunho_verifier "$@" < /dev/null 2>&1 | printable
  fi
  return "${PIPESTATUS[0]}"
}

# The value of one setting of pilot.env (the last line that sets it); nothing when it is not set.
env_value() { sed -n "s/^$1=//p" "$PILOT_DIR/pilot.env" | tail -n 1; }

api_host() {
  local url host
  url="$(env_value VERIFIER_URL)"
  host="${url#*://}"
  host="${host%%/*}"
  printf '%s\n' "${host%%:*}"
}

release_value() {
  if [[ -f "$PILOT_DIR/release" ]]; then sed -n "s/^$1=//p" "$PILOT_DIR/release" | tail -n 1; fi
}

write_release() {  # current, previous (the names their signed tag objects carry, never a ref's)
  printf 'current=%s\nprevious=%s\n' "$1" "$2" > "$PILOT_DIR/release.new"
  mv "$PILOT_DIR/release.new" "$PILOT_DIR/release"
}

# The verifier is not ready while the clock is not synchronised, and a restore picks the newest archive by the moment
# its seal names, refusing one ahead of this clock: the node runs a time-sync client, and it says it is synchronised.
need_synced_clock() {
  if command -v timedatectl >/dev/null 2>&1; then
    # (|| true: no answer is not "yes": the operator is stopped, never let through.)
    if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" != "yes" ]]; then
      operator "synchronise this host's clock (timedatectl says it is not): enable a time-sync client," \
        "for example   timedatectl set-ntp true   and wait until   timedatectl   says 'synchronized: yes'."
    fi
  else
    say "   timedatectl is not here: check yourself that a time-sync client runs"
  fi
}

# This host runs the pilot and nothing else: a container of any other stack is a reason to stop.
alone_on_host() {
  local others
  others="$(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' \
    | awk -v project="$PROJECT" '$2 != project { print $1 }')"
  [[ -z "$others" ]] || die "this host runs other containers ($(printf '%s' "$others" | tr '\n' ' ')): \
the pilot node shares nothing with any other stack"
}

# The release key's fingerprint, pinned at the first install (root's file: 40 hex digits, the primary key's).
RELEASE_FPR_FILE="${PILOT_RELEASE_FPR:-$HOST_ROOT/etc/cunho/release-key.fpr}"

# The release key's fingerprint, asked of the operator once: the one key whose tags this node builds.
need_release_key() {
  [[ -f "$RELEASE_FPR_FILE" ]] && return 0
  operator "pin the release key: import its public half and write its fingerprint, as root:" \
    "    gpg --import <the release key's public half>" \
    "    gpg --with-colons --fingerprint <its id> | awk -F: '\$1 == \"fpr\" { print \$10; exit }' > $RELEASE_FPR_FILE" \
    "    chmod 644 $RELEASE_FPR_FILE      (compare the 40 hex digits with the ones you hold offline)"
}

# Whether a release tag is one to build and run: an annotated tag (never a lightweight one), under a name that
# cannot be read as an object id, signed by exactly the pinned release key (gpg's VALIDSIG names the primary key's
# fingerprint; another key in root's keyring, trusted or not, does not pass). Prints the tag's commit.
# The name a tag object carries in its own `tag` header (what was signed), whatever ref it is reached by.
verified_name() {
  local object
  # (|| true: no object gives no name, which never equals the tag asked for: refused.)
  object="$(git -C "$PILOT_SRC" cat-file tag "refs/tags/$1" 2>/dev/null || true)"
  sed -n '1,/^$/s/^tag //p' <<< "$object" | sed -n 1p
}

verify_release_tag() {
  local tag="$1" pinned said signer named
  [[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "a release tag is letters, digits, dots, - and _: not '$tag'"
  [[ ! "$tag" =~ ^[0-9a-fA-F]{7,64}$ ]] || die "the tag $tag reads as an object id: a release tag never looks like one"
  [[ -f "$RELEASE_FPR_FILE" && ! -L "$RELEASE_FPR_FILE" ]] \
    || die "$RELEASE_FPR_FILE is not here: write the release key's fingerprint there (docs/VERIFIER-OPERATIONS.md, section 3)"
  pinned="$(tr -d ' \n' < "$RELEASE_FPR_FILE" | tr 'a-f' 'A-F')"
  [[ "$pinned" =~ ^[0-9A-F]{40}([0-9A-F]{24})?$ ]] || die "$RELEASE_FPR_FILE does not hold one key fingerprint"
  [[ "$(git -C "$PILOT_SRC" cat-file -t "refs/tags/$tag" 2>/dev/null)" == "tag" ]] \
    || die "refs/tags/$tag is not an annotated tag (or is not in $PILOT_SRC: git fetch --tags): nothing is built"
  # The signed object's own name, not the ref's: whoever serves the repository can point refs/tags/<newer> at the
  # signed object of an older release (a downgrade, signature and all). The name is inside what was signed.
  named="$(verified_name "$tag")"
  [[ "$named" == "$tag" ]] \
    || die "refs/tags/$tag is the signed tag '$named': a signed tag under another name is refused (a downgrade)"
  said="$(git -C "$PILOT_SRC" verify-tag --raw "refs/tags/$tag" 2>&1)" \
    || die "the tag $tag carries no good signature: nothing is built (git -C $PILOT_SRC verify-tag $tag says why)"
  signer="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $NF }' <<< "$said" | tr 'a-f' 'A-F' | sort -u)"
  [[ "$signer" == "$pinned" ]] \
    || die "the tag $tag is signed by ${signer:-no key}, not by the release key $pinned: nothing is built"
  git -C "$PILOT_SRC" rev-parse -q --verify "refs/tags/$tag^{commit}"
}

# Root runs no code that the release key did not sign. The scripts must run from the clone in /srv/pilot/src, whose
# HEAD is exactly the commit of a release tag that verify_release_tag accepts, with nothing changed and nothing added
# in its working tree. (The check is in the tree it guards, so it guards against a mistake, not against a tree that
# was already replaced: what guards against that is the bootstrap the operator types BEFORE the checkout, with git
# and gpg alone, docs/VERIFIER-OPERATIONS.md section 3 step 3. Host files are installed from this same tree, never another.)
require_verified_tree() {
  local tag="$1" top clone commit head
  [[ -n "$tag" ]] || die "which release runs? $PILOT_DIR/release names none"
  top="$(cd "$PILOT_HERE/../.." && pwd -P)"
  clone="$(cd "$PILOT_SRC" 2>/dev/null && pwd -P)" || die "the clone $PILOT_SRC is not there"
  [[ "$top" == "$clone" ]] || die "this script runs from $top, not from the verified clone $PILOT_SRC: run it from there"
  commit="$(verify_release_tag "$tag")" || { DIED=1; exit 1; }
  head="$(git -C "$PILOT_SRC" rev-parse HEAD)"
  [[ "$head" == "$commit" ]] || die "the clone's HEAD ($head) is not the verified tag $tag ($commit): \
git -C $PILOT_SRC checkout --detach refs/tags/$tag, after the bootstrap of docs/VERIFIER-OPERATIONS.md section 3 step 3"
  [[ -z "$(git -C "$PILOT_SRC" status --porcelain --untracked-files=all)" ]] \
    || die "the clone $PILOT_SRC has changes or files the tag $tag does not have (git status): nothing is run"
}

# The image of one release tag, built from a clean export of that tag (never from the working files), unless it
# is here already (an image is only ever built here, from a tag that passed verify_release_tag). Its commit is
# printed, to compare with the release notes. Each step that fails stops the build, said: never `( ... ) || die`,
# inside which bash ignores set -e and a broken export went on to be built.
build_image() {
  local tag="$1" root free work commit
  [[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "a release tag is letters, digits, dots, - and _: not '$tag'"
  if docker image inspect "$IMAGE:$tag" >/dev/null 2>&1; then
    say "the image $IMAGE:$tag is here already (built on this node from the signed tag)"
    return 0
  fi
  commit="$(verify_release_tag "$tag")" || { DIED=1; exit 1; }
  say "the tag $tag is signed by the release key; its commit is $commit (compare it with the release notes)"
  # A build on a full disk leaves Docker's own files half written: three gibibytes free, or no build.
  root="$(docker info --format '{{.DockerRootDir}}')"
  free="$(df -Pk "$root" | awk 'NR == 2 { print $4 }')"
  [[ "$free" =~ ^[0-9]+$ ]] || die "the free space of $root could not be read"
  (( free >= 3 * 1024 * 1024 )) || die "less than 3 GiB free on $root: make room before building"
  work="$(mktemp -d)"
  if ! git -C "$PILOT_SRC" archive --format=tar "refs/tags/$tag" | tar -x -C "$work"; then
    rm -rf "$work"
    die "the export of $tag did not unpack whole (a full /tmp?): nothing was built"
  fi
  # A release cut before the pilot had an image of its own has no recipe here, and is not built: the demo's image,
  # with its development PKI and its unpinned packages, never runs on this node.
  if [[ ! -f "$work/deploy/pilot/Dockerfile" ]]; then
    rm -rf "$work"
    die "$tag has no deploy/pilot/Dockerfile: it is older than the pilot's own image, and is not built on this node"
  fi
  if ! docker build --pull=false -f "$work/deploy/pilot/Dockerfile" -t "$IMAGE:$tag" "$work"; then
    rm -rf "$work"
    die "the image of $tag was not built"
  fi
  rm -rf "$work"
  say "built $IMAGE:$tag"
}

# The mark that tells the process its next start is the operator's own doing (a deploy, a restore, a restart):
# without it the start is alerted as restart_unannounced. It lies in /srv/pilot/marks/deploy, root's folder, which
# compose.yaml mounts read-only at /run/marks (VERIFIER_DEPLOY_MARK): one line `<32 hex digits> <UTC seconds>`, a new
# random value each time, written beside and renamed over. The process takes a start as announced when the value is
# one it has not seen and the moment is recent; it cannot remove the file, and code that runs as its user cannot
# write it. (What code in the container can still do to how its own restart is classed: docs/VERIFIER-OPERATIONS.md, Gaps 12.)
MARKS_DIR="$PILOT_DIR/marks"
# The highest generation of the applied set an operator log names, taken only from the node's own lines that write
# a set, each matched whole from the line's start (`<moment> till revoke: <id>; generation N`, `till revoke-again`,
# `till confirm`, `apply: generation N:`, `cert load: <party> has a new certificate; generation N:`): a note, a carried
# line, or any other text never gives one, whatever it ends with. Lines over 4096 bytes are passed over. Prints
# `<generation>\t<the line>`, or nothing. With a bound as the second argument, prints instead every such line whose
# generation is above it (`<generation>\t<the line>`, one per line).
highest_generation() {  # a file (or - for standard input) [, a bound]
  python3 -I -c '
import re, sys
# (The form the application engineer gave, app-fixes.md, Twelfth task; a number of more than 18 digits is written
# by no node, and is passed over, so that bash arithmetic on it stays sound.)
FORMS = [re.compile(r"\S+ (?:apply: generation ([0-9]{1,18}): .*|cert load: \S+ has a new certificate; generation "
                    r"([0-9]{1,18}): .*|(?:till confirm|till revoke|till revoke-again): .*; generation ([0-9]{1,18}))")]
handle = sys.stdin.buffer if sys.argv[1] == "-" else open(sys.argv[1], "rb")
bound = int(sys.argv[2]) if len(sys.argv) > 2 else None
best, said = -1, ""
while raw := handle.readline(4097):
    if len(raw) > 4096 and not raw.endswith(b"\n"):
        while (rest := handle.readline(4096)) and not rest.endswith(b"\n"):
            pass
        continue
    line = raw.decode("utf-8", "replace").rstrip("\r\n")
    for form in FORMS:
        if (found := form.fullmatch(line)):
            number = int(next(g for g in found.groups() if g))
            if bound is not None and number > bound:
                print(f"{number}\t{line}")
            if number > best:
                best, said = number, line
if bound is None and best >= 0:
    print(f"{best}\t{said}")
' "$@"
}

write_mark() {  # one of root's marks: `<32 hex> <UTC seconds>`, a new value, written beside and renamed over
  [[ "$1" =~ ^[a-z-]+$ ]] || die "a mark's name is letters and -: not '$1'"
  [[ ! -L "$MARKS_DIR" ]] || die "$MARKS_DIR is a link"
  ( umask 022; mkdir -p "$MARKS_DIR" )
  chmod 755 "$MARKS_DIR"
  printf '%s %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" "$(date -u +%s)" > "$MARKS_DIR/$1.new"
  chmod 644 "$MARKS_DIR/$1.new"
  mv -f "$MARKS_DIR/$1.new" "$MARKS_DIR/$1"
}
mark_deploy() { write_mark deploy; }
# The restore's own mark (/srv/pilot/marks/restored, read-only in the container at /run/marks/restored,
# VERIFIER_RESTORED_MARK): a start that finds a value it has not seen starts STOPPED, reason `restored`.

# The Caddyfile, read by the very Caddy that will run it, with no network and nothing to write to, and its JSON
# looked at: no name with a wildcard in any site's host matcher, no on-demand TLS anywhere, and the Host held to
# the TLS name (strict_sni_host). Called before every start of the proxy: install, restore, deploy proxy.
check_caddyfile() {
  local image adapted
  # (|| true: no image found dies on the next line, said.)
  image="$(compose config --images | grep '^caddy' | head -n 1 || true)"
  [[ -n "$image" ]] || die "the compose file names no caddy image"
  adapted="$(docker run --rm --network none --read-only --cap-drop ALL \
    -v "$PILOT_DIR/Caddyfile:/etc/caddy/Caddyfile:ro" "$image" \
    caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile 2>/dev/null)" \
    || die "the Caddyfile does not read: the proxy was not touched"
  printf '%s' "$adapted" | python3 -I -c '
import json, sys
config = json.load(sys.stdin)
wrong = []
def look(node, key=""):
    if isinstance(node, dict):
        for name, value in node.items():
            if name == "on_demand":
                wrong.append("on-demand TLS")
            look(value, name)
    elif isinstance(node, list):
        for value in node:
            if key == "host" and isinstance(value, str) and "*" in value:
                wrong.append("the wildcard name " + value)
            look(value, key)
look(config)
deleted = set()
def deletes(node):
    if isinstance(node, dict):
        if isinstance(node.get("delete"), list):
            deleted.update(str(name).lower() for name in node["delete"])
        for value in node.values():
            deletes(value)
    elif isinstance(node, list):
        for value in node:
            deletes(value)
deletes(config)
if not {"server", "via"} <= deleted:
    wrong.append("no header handler that takes Server and Via away")
servers = config.get("apps", {}).get("http", {}).get("servers", {})
if not servers or not all(server.get("strict_sni_host") is True for server in servers.values()):
    wrong.append("a server without strict_sni_host")
# A slow client is cut (final attack, service.md H1): headers within 5 s, the whole request within 10 s, a bound on
# the answer and on an idle connection (Caddy writes each as nanoseconds), and no body past the verifier own limit.
SECOND = 10**9
bounds = {"read_header_timeout": 5 * SECOND, "read_timeout": 10 * SECOND, "write_timeout": 60 * SECOND,
          "idle_timeout": 120 * SECOND}
for name, most in bounds.items():
    if not servers or not all(isinstance(server.get(name), int) and 0 < server[name] <= most for server in servers.values()):
        wrong.append("a server without %s of at most %d s" % (name.replace("_timeout", ""), most // SECOND))
sizes = []
def bodies(node):
    if isinstance(node, dict):
        if node.get("handler") == "request_body":
            sizes.append(node.get("max_size"))
        for value in node.values():
            bodies(value)
    elif isinstance(node, list):
        for value in node:
            bodies(value)
bodies(config)
proxies = json.dumps(config).count("\"handler\": \"reverse_proxy\"")
if len(sizes) < proxies or not all(isinstance(size, int) and 0 < size <= 256 * 1024 for size in sizes):
    wrong.append("a site without request_body max_size of at most 256KiB before its reverse_proxy")
# The whole body is taken before the verifier is called, and the whole answer from it (fourth attack, F1 and F2).
def proxied(node):
    if isinstance(node, dict):
        if node.get("handler") == "reverse_proxy":
            yield node
        for value in node.values():
            yield from proxied(value)
    elif isinstance(node, list):
        for value in node:
            yield from proxied(value)
# The buffer is strictly larger than every body max_size (fifth attack, N1): a body that fills a buffer of exactly
# its size is passed on with the rest still to come, and a client that then sends nothing holds the verifier.
largest = max([size for size in sizes if isinstance(size, int)], default=256 * 1024)
for handler in proxied(config):
    if not isinstance(handler.get("request_buffers"), int) or handler["request_buffers"] <= largest:
        wrong.append("a reverse_proxy without request_buffers larger than request_body max_size (the whole body "
                     "before the verifier)")
    if not isinstance(handler.get("response_buffers"), int) or handler["response_buffers"] <= 0:
        wrong.append("a reverse_proxy without response_buffers (the whole answer taken from the verifier)")
if wrong:
    print("; ".join(sorted(set(wrong))))
    sys.exit(1)
' || die "the Caddyfile has what is not allowed on this node (above): the proxy was not touched"
  # (Read whole first: a grep -q at the end of a pipe that stops early would let the stage before it die of SIGPIPE,
  # and pipefail would then take the pipe's failure for "not found".)
  local uncommented
  # (|| true: grep -v finding no line exits 1; an empty file has nothing to refuse.)
  uncommented="$(grep -v '^[[:space:]]*#' "$PILOT_DIR/Caddyfile" || true)"
  if grep -Eq 'on_demand|\*\.' <<< "$uncommented"; then
    die "the Caddyfile has on-demand TLS or a wildcard name: neither is allowed on this node"
  fi
}

# What /readyz says for one host name, asked inside the container (so it does not depend on DNS or the proxy).
# Prints the status and the body; 0 when ready, 1 when it answered not ready, 2 when nothing answered.
ready_of() {
  compose exec -T "$SERVICE" python -c '
import sys, urllib.error, urllib.request
request = urllib.request.Request("http://127.0.0.1:8000/readyz", headers={"Host": sys.argv[1]})
try:
    with urllib.request.urlopen(request, timeout=5) as answer:
        print(answer.status, answer.read().decode())
except urllib.error.HTTPError as answer:
    print(answer.code, answer.read().decode())
    sys.exit(1)
except OSError as exc:
    print("no answer:", type(exc).__name__)
    sys.exit(2)
' "$1" < /dev/null
}

# What only the operator is told: readiness with the alert messages still owed and the applied set's generation,
# from the counters' listener on the container's own loopback (GET /ready on VERIFIER_COUNTERS_PORT). The public
# /readyz answers {"ready": ...} and nothing more.
operator_ready() {
  compose exec -T "$SERVICE" python -c '
import os, sys, urllib.request
port = os.environ.get("VERIFIER_COUNTERS_PORT", "9100")
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/ready", timeout=5) as answer:
        print(answer.read().decode())
except OSError as exc:
    print("no answer:", type(exc).__name__)
    sys.exit(2)
' < /dev/null
}

# Wait until the deployment says it is ready on the API host; the last answer is printed either way.
wait_ready() {
  local host try answer=""
  host="$(api_host)"
  [[ -n "$host" ]] || die "VERIFIER_URL is not set in $PILOT_DIR/pilot.env"
  for (( try = 1; try <= READY_TRIES; try++ )); do
    if answer="$(ready_of "$host" 2>/dev/null)"; then
      say "ready: $(printf '%s' "$answer" | printable)"
      return 0
    fi
    sleep 2
  done
  # The container's words reach the terminal with what does not print shown as ? (an escape sequence could rewrite
  # what the operator reads at the moment of deciding).
  say "not ready after $(( READY_TRIES * 2 )) seconds: $(printf '%s' "${answer:-no answer}" | printable)"
  say "the last lines of its log:"
  # (|| true: display only, after a failure that is already said.)
  compose logs --no-color --tail 30 "$SERVICE" 2>&1 | printable || true
  return 1
}

# The public half of the probe's statement key (probe init-statement-key on the second host): the node takes a
# statement of the second host (its logins, its alerts, a wrong yes) only when signed by it. Root's file, 644, in
# root's folder /srv/pilot/public-keys, mounted read-only (compose.yaml: VERIFIER_PROBE_STATEMENT_KEY). It is
# public, but it comes by the operator's own hands, never through the receiver. Needed once the party probe exists.
# WHICH key it is (the third attack's K1: a file left from before, on a node restored in place or a scratch node
# reused, passed as any P-256 key): its sha256 is in the offline record (4.2 step 1), and the operator writes that
# digest by his own hands into /etc/cunho/probe-statement.sha256 (root's, 644, one line); install, restore and
# host-check compare the two.
PROBE_STATEMENT_SUM="$HOST_ROOT/etc/cunho/probe-statement.sha256"
PROBE_STATEMENT_PUB_CHECK='import base64, binascii, hashlib, os, re, stat, sys
path = sys.argv[1]
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError as exc:
    sys.exit("%s is not there, or is a link (%s)" % (path, exc.strerror))
with os.fdopen(fd, "rb") as handle:
    info, text = os.fstat(handle.fileno()), handle.read(4096)
if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
    sys.exit("%s is not root%ss own (a regular file, root, writable by root alone)" % (path, chr(39)))
lines = text.decode("ascii", "replace").strip().splitlines()
try:
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError
    der = base64.b64decode("".join(lines[1:-1]), validate=True)
except (IndexError, ValueError, binascii.Error):
    sys.exit("%s is not a public key in PEM" % path)
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
if len(der) != 91 or not der.startswith(P256):
    sys.exit("%s is not an EC P-256 public key (the probe statement key is)" % path)
digest = hashlib.sha256(text).hexdigest()
if len(sys.argv) > 2:
    try:
        fd = os.open(sys.argv[2], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info, kept = os.fstat(handle.fileno()), handle.read(200)
    except OSError:
        print("%s is not there (or is a link)" % sys.argv[2])
        sys.exit(4)
    found = re.fullmatch(rb"([0-9a-f]{64})\n?", kept)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or found is None:
        print("%s is not root%ss own one line of 64 hex digits" % (sys.argv[2], chr(39)))
        sys.exit(4)
    if found[1].decode() != digest:
        print("%s has sha256 %s, not %s (the offline record%ss, in %s)" % (path, digest, found[1].decode(), chr(39), sys.argv[2]))
        sys.exit(5)
print("sha256 " + digest)'
check_probe_statement_key() {
  local pub="$PILOT_DIR/public-keys/probe-statement.pub" said rc=0
  [[ -f "$PILOT_DIR/parties/probe.json" ]] || return 0  # (before 4.2 there is no probe to state anything)
  said="$(python3 -I -c "$PROBE_STATEMENT_PUB_CHECK" "$pub" "$PROBE_STATEMENT_SUM" 2>&1)" || rc=$?
  (( rc == 0 )) && { say "   the probe's statement key in place is the offline record's ($(printf '%s' "$said" | printable))"; return 0; }
  if (( rc == 4 )); then
    operator "write the sha256 of the probe's statement key, from your OFFLINE RECORD (4.2 step 1), by your own hands," \
      "into $PROBE_STATEMENT_SUM ($(printf '%s' "$said" | printable)): as root, here," \
      "    printf '%s\\n' <the 64 hex digits of the record> > $PROBE_STATEMENT_SUM && chmod 644 $PROBE_STATEMENT_SUM" \
      "Never copied from this node's own file: it says WHICH key is the right one, whatever is in public-keys."
  fi
  if (( rc == 5 )); then
    operator "the probe's statement key in place is NOT the one of your offline record ($(printf '%s' "$said" | printable))." \
      "A file left from before, or another key: carry statement.pub again from the second host (below), compare its" \
      "sha256 with the record on both ends, and put it in place:" \
      "    on your machine   scp <you>@<second host>:/srv/cunho-probe/statement.pub .   then   sha256sum statement.pub" \
      "    here, as root     install -o root -g root -m 644 <that file> $pub"
  fi
  operator "put the probe's statement key, its PUBLIC half, on this node ($(printf '%s' "$said" | printable)):" \
    "on the second host it is /srv/cunho-probe/statement.pub (probe init-statement-key made it, docs/VERIFIER-OPERATIONS.md" \
    "4.2 step 1). Carry it by your own hands: on your machine   scp <you>@<second host>:/srv/cunho-probe/statement.pub ." \
    "then compare   sha256sum statement.pub   with what the second host prints for it, and here, as root:" \
    "    install -d -o root -g root -m 755 $PILOT_DIR/public-keys" \
    "    install -o root -g root -m 644 <that file> $pub" \
    "and write its sha256, from your offline record, into $PROBE_STATEMENT_SUM (the next run says how)." \
    "Never through the receiver. Without it the node takes no statement of the second host (probe_statement_refused)."
}

# The four files of /srv/pilot/secrets. Two of them only the operator can put there.
check_secrets() {
  local dir="$PILOT_DIR/secrets" size name
  [[ -d "$dir" ]] || die "$dir is not there"
  chown "$RUN_UID:$RUN_UID" "$dir"
  chmod 700 "$dir"
  if [[ ! -f "$dir/k0" ]]; then
    operator "put the node key in place: $dir/k0, exactly 32 random bytes." \
      "A first install makes it here:   ( umask 077; head -c 32 /dev/urandom > $dir/k0 )" \
      "A restore copies the offline copy there, over SSH, and nowhere else: only over a connection whose host key" \
      "you pinned from this new node's provider console (runbook 5 step 1: StrictHostKeyChecking=yes), never one" \
      "taken on first use." \
      "It is never typed on a command line, never mailed, and never put in the data directory or a backup."
  fi
  size="$(wc -c < "$dir/k0" | tr -d ' ')"
  [[ "$size" == "32" ]] || die "$dir/k0 holds $size bytes: the node key is exactly 32"
  if [[ ! -f "$dir/alerts.json" ]]; then
    operator "write the two alert channels into $dir/alerts.json (with an editor, on this node):" \
      '[{"url": "https://<first provider>/<secret path>"},' \
      ' {"url": "https://<second provider>/...", "bearer": "<token>"}]' \
      "Exactly two, at different providers. If the tokens were lost, make new ones at the two providers."
  fi
  for name in k0 alerts.json; do
    chown "$RUN_UID:$RUN_UID" "$dir/$name"
    chmod 600 "$dir/$name"
  done
  for name in pilot-root.pem test-roots.pem; do
    if [[ ! -f "$dir/$name" ]]; then
      operator "put $name in $dir (certificates only)." \
        "pilot-root.pem is the pilot root's certificate, from the offline machine (never pilot-root.key)." \
        "test-roots.pem holds FOAAP's test roots: a live deployment refuses an issuer that chains to one."
    fi
    grep -q 'BEGIN CERTIFICATE' "$dir/$name" || die "$dir/$name holds no certificate"
    if grep -q 'PRIVATE KEY' "$dir/$name"; then
      die "$dir/$name holds a PRIVATE KEY: take it off this node now; only certificates belong here"
    fi
    chown "$RUN_UID:$RUN_UID" "$dir/$name"
    chmod 644 "$dir/$name"
  done
}

# Every SSH login to this host told to the two alert channels (login-alert.py), from root's own copy of the
# channels: the container's alerts.json is copied once into /etc/cunho/login-alerts.json (root, 600), which the
# container cannot read or change. If the verifier's file is not there yet, the operator writes the root copy.
LOGIN_CHANNELS="$HOST_ROOT/etc/cunho/login-alerts.json"
install_login_alert() {
  local here="$1" role="$2" alerts="$PILOT_DIR/secrets/alerts.json"
  install -d -m 755 $HOST_ROOT/usr/local/lib/cunho
  install -m 644 "$here/alert-line.py" $HOST_ROOT/usr/local/lib/cunho/alert-line.py
  install -m 755 "$here/login-alert.py" $HOST_ROOT/usr/local/sbin/cunho-login-alert
  install -m 755 "$here/unit-failed.sh" $HOST_ROOT/usr/local/sbin/cunho-unit-failed
  install -m 644 "$here/cunho-failed@.service" "$here/cunho-alert-retry.service" "$here/cunho-alert-retry.timer" \
    $HOST_ROOT/etc/systemd/system/
  install -d -m 700 $HOST_ROOT/var/spool/cunho-alerts
  install -d -m 700 $HOST_ROOT/etc/cunho
  printf '%s\n' "$role" > $HOST_ROOT/etc/cunho/host-role
  chmod 644 $HOST_ROOT/etc/cunho/host-role
  # Where the hook leaves the admin-login mark for the verifier (the node only; the folder of the deploy mark).
  if [[ "$role" == "node" || "$role" == "rehearsal" ]]; then
    [[ ! -L "$MARKS_DIR" ]] || die "$MARKS_DIR is a link"
    ( umask 022; mkdir -p "$MARKS_DIR" )
    chown root:root "$MARKS_DIR"
    chmod 755 "$MARKS_DIR"
    printf '%s\n' "$MARKS_DIR" > $HOST_ROOT/etc/cunho/login-mark-dir
    chmod 644 $HOST_ROOT/etc/cunho/login-mark-dir
    # The boot mark, before Docker starts the stack at each boot (host_restarted, not restart_unannounced).
    install -m 755 "$here/boot-mark.sh" $HOST_ROOT/usr/local/sbin/cunho-boot-mark
    install -m 755 "$here/watchdog-mark.sh" $HOST_ROOT/usr/local/sbin/cunho-watchdog-mark
    for unit in cunho-boot-mark.service cunho-watchdog-mark.service; do
      sed -e "s#/srv/pilot#$PILOT_DIR#g" "$here/$unit" > "$HOST_ROOT/etc/systemd/system/$unit"
      chmod 644 "$HOST_ROOT/etc/systemd/system/$unit"
    done
  fi
  : >> $HOST_ROOT/etc/cunho/login-quiet  # accounts whose sessions are not told (none on the node)
  chmod 644 $HOST_ROOT/etc/cunho/login-quiet
  # Ubuntu 24.04's own /etc/pam.d/sshd has `session required pam_env.so user_readenv=1 envfile=/etc/default/locale`:
  # pam_env would then read ~/.pam_environment, an environment the account itself writes, into every session the
  # hook runs in (host-check refuses it). The option is taken out, the line kept; done again at each install and
  # release, nothing changed when it is already out. (An edit of a conffile, like the hook's own lines below: a new
  # openssh-server package then asks, and unattended-upgrades keeps the edited file.)
  if grep -Eq '^[[:space:]]*session[[:space:]]+[^#]*pam_env\.so[^#]*[[:space:]]user_readenv=1' "$HOST_ROOT/etc/pam.d/sshd"; then
    sed -i.cunho-before -E \
      's/^([[:space:]]*session[[:space:]]+[^#]*pam_env\.so[^#]*)[[:space:]]user_readenv=1([[:space:]]|$)/\1\2/' \
      "$HOST_ROOT/etc/pam.d/sshd"
    rm -f "$HOST_ROOT/etc/pam.d/sshd.cunho-before"  # (the suffix form is the one GNU and BSD sed both take)
    say "   /etc/pam.d/sshd: pam_env no longer reads the user's environment (user_readenv=1 taken out)"
  fi
  if ! grep -Eq '^[[:space:]]*session[[:space:]].*pam_exec\.so.*/usr/local/sbin/cunho-login-alert' "$HOST_ROOT/etc/pam.d/sshd"; then
    printf '\n# Every SSH login told to the alert channels, without delaying it (deploy/pilot/login-alert.py).\n%s\n' \
      'session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert' >> "$HOST_ROOT/etc/pam.d/sshd"
  fi
  if [[ ! -f "$LOGIN_CHANNELS" ]]; then
    # Copied only from an alerts.json of exactly your two channels, checked first: one with a customer's channel in
    # it is never copied (the hosts' own lines are yours alone).
    if [[ -f "$alerts" && ! -L "$alerts" ]] && python3 -I $HOST_ROOT/usr/local/lib/cunho/alert-line.py --check "$alerts" >/dev/null 2>&1; then
      install -m 600 "$alerts" "$LOGIN_CHANNELS"
    else
      operator "write the two alert channels into $LOGIN_CHANNELS (root, mode 600), as alerts.json has them:" \
        '[{"url": "https://<first provider>/<secret path>"},' \
        ' {"url": "https://<second provider>/...", "bearer": "<token>"}]' \
        "Every SSH login to this host is told there. (When the alert tokens change: here too.)"
    fi
  fi
  chown root:root "$LOGIN_CHANNELS"
  chmod 600 "$LOGIN_CHANNELS"
  python3 -I $HOST_ROOT/usr/local/lib/cunho/alert-line.py --check "$LOGIN_CHANNELS" \
    || die "$LOGIN_CHANNELS does not hold two channels at different providers (the line above says why)"
  systemctl daemon-reload
  systemctl enable --now cunho-alert-retry.timer
  # (rehearsal too: host-check.sh checks a rehearsal as a node, boot mark included; the second trial's finding 0.)
  if [[ "$role" == "node" || "$role" == "rehearsal" ]]; then
    systemctl enable cunho-boot-mark.service
    systemctl enable --now cunho-watchdog-mark.service
    [[ -f "$MARKS_DIR/host-boot" ]] || $HOST_ROOT/usr/local/sbin/cunho-boot-mark "$MARKS_DIR"
  fi
}

# The journal's retention (journald.conf, with the days of CUNHO_LOG_DAYS: the timers' settings once they exist,
# the example's until then), at the first step of install.sh and restore.sh, and again with the timers.
install_journal() {
  local here="$1" days settings="$TIMERS_ENV"
  [[ -f "$settings" ]] || settings="$here/timers.env.example"
  days="$(sed -n 's/^CUNHO_LOG_DAYS=//p' "$settings" | tail -n 1)"
  [[ "$days" =~ ^[0-9]+$ ]] && (( days >= 3 )) \
    || die "CUNHO_LOG_DAYS in $settings must be a number of days, 3 or more (deploy/pilot/timers.env.example: 31)"
  install -d -m 755 $HOST_ROOT/etc/systemd/journald.conf.d
  sed -e "s/^MaxRetentionSec=31day$/MaxRetentionSec=${days}day/" "$here/journald.conf" \
    > $HOST_ROOT/etc/systemd/journald.conf.d/60-cunho.conf
  chmod 644 $HOST_ROOT/etc/systemd/journald.conf.d/60-cunho.conf
  # The login records rotated daily and kept as long as the journal, no longer. In files of the pilot's own name: the
  # distribution's /etc/logrotate.d/wtmp and btmp are dpkg conffiles, and an edited conffile holds its package back
  # from the automatic updates (a "conffile prompt"); they are diverted aside instead (dpkg-divert, to a name
  # logrotate skips, .disabled), so a new logrotate package writes its copy there, unread, and asks nothing.
  for file in wtmp btmp; do
    if [[ -z "$HOST_ROOT" ]] && command -v dpkg-divert >/dev/null 2>&1; then
      dpkg-divert --quiet --local --rename --divert "/etc/logrotate.d/$file.disabled" --add "/etc/logrotate.d/$file" \
        || die "/etc/logrotate.d/$file could not be diverted aside (dpkg-divert)"
    fi
    sed -e "s#/var/log/FILE#/var/log/$file#" -e "s/rotate 30/rotate $((days - 1))/" -e "s/maxage 30/maxage $((days - 1))/" \
      "$here/logrotate-wtmp" > "$HOST_ROOT/etc/logrotate.d/cunho-$file"
    chmod 644 "$HOST_ROOT/etc/logrotate.d/cunho-$file"
  done
  systemctl restart systemd-journald
}

# How the timers' scripts judge CUNHO_SECOND and run only the words judged (second_judged, second_run): this file,
# ssh-line.py and printable.py, in /usr/local/lib/cunho, root's.
install_second_line() {
  local here="$1"
  install -d -m 755 $HOST_ROOT/usr/local/lib/cunho
  install -m 644 "$here/common.sh" $HOST_ROOT/usr/local/lib/cunho/common.sh
  install -m 644 "$here/ssh-line.py" $HOST_ROOT/usr/local/lib/cunho/ssh-line.py
  install -m 644 "$here/printable.py" $HOST_ROOT/usr/local/lib/cunho/printable.py
}
# The line of the release before (timers.env.example then), with only its host changed, is brought to this
# release's: `-F none` first and `-o GlobalKnownHostsFile=/dev/null` (the third attack's N1), the host kept. Any
# other line is left as it is, and judged (it is then the operator's to mend: section 4.8).
SECOND_LINE_BEFORE='ssh -i /etc/cunho/timer_key -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/cunho/second_known_hosts -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 cunho-recv@'
mend_second_line() {
  local here="$1" line host new
  [[ -f "$TIMERS_ENV" && ! -L "$TIMERS_ENV" ]] || return 0
  line="$(sed -n 's/^CUNHO_SECOND=//p' "$TIMERS_ENV" | tail -n 1)"
  [[ "$line" == "$SECOND_LINE_BEFORE"* ]] || return 0
  host="${line#"$SECOND_LINE_BEFORE"}"
  [[ "$host" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] || return 0
  new="$(sed -n 's/^CUNHO_SECOND=//p' "$here/timers.env.example" | tail -n 1)"
  new="${new%second.example}$host"
  awk -v new="CUNHO_SECOND=$new" '/^CUNHO_SECOND=/ { print new; next } { print }' "$TIMERS_ENV" > "$TIMERS_ENV.new"
  chmod 600 "$TIMERS_ENV.new"
  mv -f "$TIMERS_ENV.new" "$TIMERS_ENV"
  say "   CUNHO_SECOND in $TIMERS_ENV: brought to this release's line (-F none, no global known_hosts file), $host kept"
}

# The daily run that applies the retention (log-retention.sh), with the timers' settings.
install_log_retention() {
  local here="$1"
  install_journal "$here"
  install_second_line "$here"
  install -m 755 "$here/log-retention.sh" $HOST_ROOT/usr/local/bin/cunho-log-retention
  install -m 644 "$here/cunho-log-retention.service" "$here/cunho-log-retention.timer" $HOST_ROOT/etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now cunho-log-retention.timer
}

# The firewall rules of egress.sh, now and at every boot.
install_egress() {
  local here="$1"
  install -m 755 "$here/egress.sh" $HOST_ROOT/usr/local/sbin/cunho-egress
  install -m 644 "$here/cunho-egress.service" $HOST_ROOT/etc/systemd/system/
  systemctl daemon-reload
  systemctl enable cunho-egress.service >/dev/null 2>&1 || die "cunho-egress.service could not be enabled"
  $HOST_ROOT/usr/local/sbin/cunho-egress || die "the firewall rules of egress.sh could not be put in place"
}

# The two host timers (the copy of the operator log, the daily backup), their settings and their SSH key. It stops
# for what only the operator can do: name the second host, and add the key there.
# The timers' scripts and units, from the verified tree.
install_timer_files() {
  local here="$1"
  install -m 755 "$here/backup.sh" $HOST_ROOT/usr/local/bin/cunho-backup
  install -m 755 "$here/log-copy.sh" $HOST_ROOT/usr/local/bin/cunho-log-copy
  # What the two scripts read the container's folders with (no link followed, as the container's user).
  install -d -m 755 $HOST_ROOT/usr/local/lib/cunho
  install -m 644 "$here/hostfiles.py" $HOST_ROOT/usr/local/lib/cunho/hostfiles.py
  install_second_line "$here"
  install -m 644 "$here/cunho-backup.service" "$here/cunho-backup.timer" \
    "$here/cunho-log-copy.service" "$here/cunho-log-copy.timer" $HOST_ROOT/etc/systemd/system/
  # A backup soon after the applied set is written (a till confirmed or revoked, a party applied or loaded).
  sed -e "s#/srv/pilot#$PILOT_DIR#g" "$here/cunho-backup.path" > $HOST_ROOT/etc/systemd/system/cunho-backup.path
  chmod 644 $HOST_ROOT/etc/systemd/system/cunho-backup.path
  install -m 644 "$here/cunho-backup-soon.service" $HOST_ROOT/etc/systemd/system/
  rm -f $HOST_ROOT/etc/systemd/system/cunho-backup-soon.timer  # (the timer of an earlier release)
}

# Every file the release puts on the host, from the verified tree, and which of them changed (deploy.sh host, and
# every release): a fix of a host script reaches an installed node by the documented release, not by hand.
HOST_FILES=($HOST_ROOT/usr/local/bin/cunho-backup $HOST_ROOT/usr/local/bin/cunho-log-copy $HOST_ROOT/usr/local/bin/cunho-log-retention
  $HOST_ROOT/usr/local/lib/cunho/hostfiles.py $HOST_ROOT/usr/local/lib/cunho/ssh-line.py
  $HOST_ROOT/usr/local/lib/cunho/common.sh $HOST_ROOT/usr/local/lib/cunho/printable.py
  $HOST_ROOT/usr/local/lib/cunho/alert-line.py $HOST_ROOT/usr/local/sbin/cunho-login-alert
  $HOST_ROOT/usr/local/sbin/cunho-unit-failed $HOST_ROOT/usr/local/sbin/cunho-egress $HOST_ROOT/usr/local/sbin/cunho-boot-mark
  $HOST_ROOT/usr/local/sbin/cunho-watchdog-mark $HOST_ROOT/etc/systemd/journald.conf.d/60-cunho.conf $HOST_ROOT/etc/logrotate.d/cunho-wtmp
  $HOST_ROOT/etc/logrotate.d/cunho-btmp $HOST_ROOT/etc/systemd/system/cunho-backup.service $HOST_ROOT/etc/systemd/system/cunho-backup.timer
  $HOST_ROOT/etc/systemd/system/cunho-backup.path $HOST_ROOT/etc/systemd/system/cunho-backup-soon.service
  $HOST_ROOT/etc/systemd/system/cunho-log-copy.service $HOST_ROOT/etc/systemd/system/cunho-log-copy.timer
  $HOST_ROOT/etc/systemd/system/cunho-log-retention.service $HOST_ROOT/etc/systemd/system/cunho-log-retention.timer
  $HOST_ROOT/etc/systemd/system/cunho-egress.service $HOST_ROOT/etc/systemd/system/cunho-failed@.service
  $HOST_ROOT/etc/systemd/system/cunho-alert-retry.service $HOST_ROOT/etc/systemd/system/cunho-alert-retry.timer
  $HOST_ROOT/etc/systemd/system/cunho-boot-mark.service $HOST_ROOT/etc/systemd/system/cunho-watchdog-mark.service)
digests_of_host_files() {
  local file
  for file in "${HOST_FILES[@]}"; do
    if [[ -f "$file" ]]; then printf '%s %s\n' "$(cksum < "$file" | tr ' ' '-')" "$file"; else printf 'absent %s\n' "$file"; fi
  done
}
install_host_files() {
  local here="$1" before after
  mkdir -p "$HOST_ROOT/usr/local/bin" "$HOST_ROOT/usr/local/sbin" "$HOST_ROOT/etc/systemd/system" \
    "$HOST_ROOT/etc/logrotate.d"
  before="$(digests_of_host_files)"
  install_egress "$here"
  install_login_alert "$here" node
  install_timer_files "$here"
  install_log_retention "$here"
  mend_second_line "$here"
  systemctl daemon-reload
  # Units a release adds are enabled; a long-running one, and the path unit, run the new files from now on.
  # (A unit that cannot be enabled is a host side that does not run: said, and the release stops there.)
  systemctl enable cunho-egress.service cunho-boot-mark.service >/dev/null \
    || die "cunho-egress.service or cunho-boot-mark.service could not be enabled (systemctl says why above)"
  systemctl enable --now cunho-watchdog-mark.service cunho-alert-retry.timer cunho-log-retention.timer \
    cunho-backup.path >/dev/null || die "a unit of the host side could not be enabled and started (systemctl, above)"
  systemctl try-restart cunho-watchdog-mark.service cunho-backup.path >/dev/null \
    || die "cunho-watchdog-mark.service or cunho-backup.path could not be restarted with the new files"
  after="$(digests_of_host_files)"
  if [[ "$before" == "$after" ]]; then
    say "host files: none changed"
  else
    say "host files changed:"
    # (|| true: diff exits 1 when the two differ, which is what is shown here.)
    { diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") || true; } | sed -n 's/^> [^ ]* /  /p'
  fi
  bash "$here/host-check.sh" || say "WARNING: host-check.sh says DOES NOT above: mend it (docs/VERIFIER-OPERATIONS.md, section 3)"
}

install_timers() {
  local here="$1" second answer
  install_timer_files "$here"
  mkdir -p $HOST_ROOT/etc/cunho $HOST_ROOT/var/lib/cunho-timers
  chmod 700 $HOST_ROOT/etc/cunho
  if [[ ! -f "$TIMERS_ENV" ]]; then
    # From the example, with this node's folder and this stack's service name.
    sed -e "s#/srv/pilot#$PILOT_DIR#g" \
        -e "s#exec -T pilot-verifier python#exec -T $SERVICE python#" \
        "$here/timers.env.example" > "$TIMERS_ENV"
    chmod 600 "$TIMERS_ENV"
  fi
  grep -q "exec -T $SERVICE " "$TIMERS_ENV" \
    || die "CUNHO_EXPORT in $TIMERS_ENV does not name the service $SERVICE: the backup would export no counters"
  # Settings files made before backups were sealed have no CUNHO_SEAL: their backups would go unsealed.
  grep -Eq "^CUNHO_SEAL=.*exec -T $SERVICE python -m cunho_verifier backup seal\$" "$TIMERS_ENV" \
    || die "CUNHO_SEAL in $TIMERS_ENV is not set as in deploy/pilot/timers.env.example: the backups would go \
unsealed, and a restore would refuse them. Add that line (with this stack's service, $SERVICE)"
  # (With the project's label: alone_on_host, at a release during a backup, does not count its container.)
  grep -Eq "^CUNHO_CHECK=docker run .*--label com.docker.compose.project=$PROJECT .* python -m cunho_verifier backup verify\$" "$TIMERS_ENV" \
    || die "CUNHO_CHECK in $TIMERS_ENV is not set as in deploy/pilot/timers.env.example (with --label \
com.docker.compose.project=$PROJECT): no backup would be made"
  install_log_retention "$here"
  if [[ ! -f "$TIMER_KEY" ]]; then
    ssh-keygen -q -t ed25519 -N "" -C cunho-pilot-timer -f "$TIMER_KEY"
  fi
  systemctl daemon-reload
  if grep -q 'second\.example' "$TIMERS_ENV"; then
    operator "name the second host in CUNHO_SECOND, in $TIMERS_ENV: change only second.example, at the end of the" \
      "line; the rest of the line is the ssh command that reaches it, and stays as it is."
  fi
  mend_second_line "$here"
  second="$(sed -n 's/^CUNHO_SECOND=//p' "$TIMERS_ENV" | tail -n 1)"
  # The backups (wrapped keys, every till's token hash) go over this connection: only to a host whose key is in
  # /etc/cunho/second_known_hosts, written from the offline record, never one taken on first use (section 3 step
  # 0). The whole ssh command, never a bare `cunho-recv@<host>` (the second trial's finding 5), judged by what ssh
  # will do with it (`ssh -G`, ssh-line.py: the re-attack's N1), then run by the very words judged (second_run).
  command -v -- "${second%% *}" >/dev/null 2>&1 \
    || die "CUNHO_SECOND in $TIMERS_ENV does not start with a command: it is the whole ssh command of timers.env.example, with only the host at its end changed"
  second_judged "$second" \
    || die "CUNHO_SECOND in $TIMERS_ENV is not timers.env.example's line (the line above says what does not hold): the backups go only to a host whose key is pinned"
  # A request the second host's receiver does not know: it stores nothing and says what the key may do. That
  # sentence, and nothing else, shows that the key is in place there with its forced command.
  # (|| true: the answer is judged on the next line; any other answer stops for the operator.)
  answer="$(second_run "$second" hello < /dev/null 2>&1 || true)"
  if [[ "$answer" != *"appends to the log copy or stores a backup"* ]]; then
    operator "let this node's timer key append to the second host. On the second host, in the receiving" \
      "account's key file, /etc/ssh/authorized_keys/cunho-recv (root's), one line, with this node's address in from=" \
      "(deploy/pilot/receive.sh is installed there as /usr/local/bin/cunho-receive):" \
      "from=\"<this node's address>\",restrict,command=\"/usr/local/bin/cunho-receive /srv/cunho\" $(cat "$TIMER_KEY.pub")" \
      "A line of an earlier node's key is removed at the same time: it would work from anywhere until then." \
      "(A REHEARSAL or a scratch node never does this on the production second host: restore.sh --rehearsal" \
      "skips this step, and a scratch node's CUNHO_SECOND names a scratch second host, or none.)" \
      "And here, as root, accept the second host's own key once: the key compared is the key kept, its" \
      "fingerprint the one your offline record holds from the second host's provider console (section 3 step 0)," \
      "    ssh-keyscan -t ed25519 <second host> > /root/second.key && ssh-keygen -lf /root/second.key" \
      "    (the fingerprint in your offline record, from the console? only then:)" \
      "    install -m 644 /root/second.key /etc/cunho/second_known_hosts && rm /root/second.key" \
      "    (the one file CUNHO_SECOND takes the second host's key from: UserKnownHostsFile in timers.env.example)" \
      "(What the second host answered just now: $(printf '%s' "${answer:-nothing}" | printable | tr '\n' ' '))"
  fi
  # The receiver there must be this release's: an older one refuses the word a log copy with nothing new sends,
  # and the copy would then fail every minute.
  if ! second_run "$second" seen < /dev/null > /dev/null 2>&1; then
    operator "update the receiver on the second host: install this release's deploy/pilot/receive.sh there as" \
      "/usr/local/bin/cunho-receive (the one in place does not know the request \"seen\")."
  fi
  systemctl enable --now cunho-log-copy.timer cunho-backup.timer cunho-backup.path
  say "the timers run: the operator log is copied every minute, the backup goes once a day and each time the"
  say "applied set is written"
}
