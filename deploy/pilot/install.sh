#!/usr/bin/env bash
# The first install of the pilot verifier on a fresh node. Run by the operator, as root, from the clone of the
# repository on the node:
#
#   /srv/pilot/src/deploy/pilot/install.sh <release tag>
#
# It can be run again at any time: each step looks first at what is already so, and does only what is missing.
# Where only the operator can go on (the node key, the alert tokens, the offline copy, the second host), it says
# "YOUR TURN", what to do, and ends; run it again afterwards. It asks for no secret and takes none as an argument.
#
# What it does not do: rent the node, install Docker, point DNS, write a party's file, sign a certificate.
# Those are in docs/VERIFIER-OPERATIONS.md, "First install" and "Onboarding a party".
set -euo pipefail
umask 022

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/pilot/common.sh
. "$here/common.sh"

tag="${1:-}"
[[ -n "$tag" && $# -eq 1 ]] || die "usage: install.sh <release tag>"

say "1. The host"
need_root
need_tools docker git gpg systemctl ssh-keygen ssh sed awk install python3 iptables
# Nothing of this tree runs further, as root, unless it is the release key's tag, checked out whole.
need_release_key
require_verified_tree "$tag"
alone_on_host
install_egress "$here"
install_journal "$here"
install_login_alert "$here" node
# What step 1 of the first install asks of the host (keys-only SSH, no swap, no core files, ptrace, ports, the
# egress rules, Docker's settings): checked, not taken on trust.
bash "$here/host-check.sh" || operator "mend what host-check.sh says DOES NOT hold above (docs/VERIFIER-OPERATIONS.md, \
section 3, step 1), and write its output into the installation record."
# The verifier is not ready while the clock is not synchronised: the node runs a time-sync client.
need_synced_clock

say "2. The folders of $PILOT_DIR"
mkdir -p "$PILOT_DIR" "$PILOT_DIR/data" "$PILOT_DIR/parties" "$PILOT_DIR/secrets" "$PILOT_DIR/rollback" "$PILOT_DIR/marks" \
  "$PILOT_DIR/public-keys"
chmod 755 "$PILOT_DIR/marks" "$PILOT_DIR/public-keys"  # (public-keys: root's, the probe's statement key's public half)
chown root:root "$PILOT_DIR/public-keys"  # (its owner set, not taken from whoever made it first: the third attack's K1)
chown "$RUN_UID:$RUN_UID" "$PILOT_DIR/data" "$PILOT_DIR/parties" "$PILOT_DIR/secrets"
chmod 700 "$PILOT_DIR/data" "$PILOT_DIR/secrets" "$PILOT_DIR/rollback"
chmod 750 "$PILOT_DIR/parties"

say "3. The stack's three files"
for name in compose.yaml Caddyfile; do
  if [[ ! -f "$PILOT_DIR/$name" ]]; then
    install -m 644 "$here/$name" "$PILOT_DIR/$name"
    say "   installed $PILOT_DIR/$name"
  fi
done
if [[ ! -f "$PILOT_DIR/pilot.env" ]]; then
  install -m 640 "$here/pilot.env.example" "$PILOT_DIR/pilot.env"
  say "   installed $PILOT_DIR/pilot.env from the example"
fi
if grep -q 'pilot\.example' "$PILOT_DIR/pilot.env" "$PILOT_DIR/Caddyfile"; then
  operator "put this node's own names in place of every name ending in pilot.example:" \
    "$PILOT_DIR/pilot.env    VERIFIER_URL, VERIFIER_DOMAIN, and the real date in VERIFIER_DOMAIN_EXPIRES" \
    "$PILOT_DIR/Caddyfile    the API host, the probe's host, one block for each party" \
    "The DNS record of each name must point at this node before the proxy can get its certificate."
fi
host="$(api_host)"
[[ -n "$host" ]] || die "VERIFIER_URL is not set in $PILOT_DIR/pilot.env"
grep -Eq "^${host//./\\.}[[:space:]]*\\{" "$PILOT_DIR/Caddyfile" \
  || die "the Caddyfile has no site block for the API host $host (the host of VERIFIER_URL)"
[[ -n "$(env_value VERIFIER_DOMAIN)" ]] || die "VERIFIER_DOMAIN is not set in $PILOT_DIR/pilot.env"
[[ "$(env_value VERIFIER_DOMAIN_EXPIRES)" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] \
  || die "VERIFIER_DOMAIN_EXPIRES in $PILOT_DIR/pilot.env must be a date, YYYY-MM-DD"

say "4. The secrets of $PILOT_DIR/secrets"
check_secrets

say "5. The image of $tag"
[[ -d "$PILOT_SRC/.git" || -f "$PILOT_SRC/.git" ]] \
  || operator "clone the repository to $PILOT_SRC, with the tag $tag in it."
need_release_key
build_image "$tag"
current="$(release_value current)"
if [[ -z "$current" ]]; then
  docker tag "$IMAGE:$tag" "$IMAGE:current"
  write_release "$(verified_name "$tag")" ""  # the name its signed object carries
  current="$tag"
elif [[ "$current" != "$tag" ]]; then
  die "this node already runs the release $current: a new release is deploy.sh's, not install.sh's"
fi

say "6. The data directory"
has_set=no
has_keys=no
[[ -f "$PILOT_DIR/data/applied.json" ]] && has_set=yes
[[ -d "$PILOT_DIR/data/keys" ]] && has_keys=yes
if [[ "$has_set$has_keys" == "nono" ]]; then
  # Once, on the empty data directory: the master secret, wrapped under the node key, and an empty applied set.
  verifier init
elif [[ "$has_set$has_keys" == "yesyes" ]]; then
  say "   already initialised"
else
  die "$PILOT_DIR/data holds an applied set without keys, or keys without a set: this is not a fresh node. \
Nothing was touched; if this is a restore, use restore.sh"
fi
if [[ ! -f "$PILOT_DIR/k0-offline-copy.noted" ]]; then
  operator "make the one offline copy of the node key now, before any party exists. Without it no backup" \
    "can ever be restored. Copy $PILOT_DIR/secrets/k0 over SSH to your own machine, ONLY over a connection" \
    "whose host key you pinned from this node's provider console (section 3 step 0: StrictHostKeyChecking=yes)," \
    "straight onto a removable" \
    "medium (never its own disk), compare   sha256sum $PILOT_DIR/secrets/k0   with the copy's, unplug the" \
    "medium, and keep it with the pilot root's key; write the medium and the date in the installation record." \
    "When that is done, note it:   date -u +%F > $PILOT_DIR/k0-offline-copy.noted"
fi
if compgen -G "$PILOT_DIR/parties/*.json" >/dev/null; then
  say "   applying the party files that are here"
  verifier apply
fi

say "7. The start"
check_probe_statement_key  # (once the party probe exists: 4.2)
if running; then
  say "   the verifier runs already"
else
  check_caddyfile
  mark_deploy  # the first start is the operator's own doing, not a crash
  compose up -d
fi
wait_ready || die "the verifier did not become ready: read the lines above, mend, and run this again"

say "8. The timers to the second host"
install_timers "$here"

say ""
say "Installed: release $current, deployment ready."
say "Next, in docs/VERIFIER-OPERATIONS.md: the first backup (systemctl start cunho-backup.service), the party probe,"
say "then each party. From outside, once DNS points here:   curl -sS https://$host/readyz"
