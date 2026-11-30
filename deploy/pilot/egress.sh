#!/usr/bin/env bash
# The host's firewall rules for the stack's two networks (compose.yaml: pilot-inside, bridge br-pilot-in, the
# verifier's and the proxy's; pilot-edge, bridge br-pilot-edge, the proxy's, with IPv6), which compose cannot express.
# The verifier must reach the issuers' status hosts and the two alert webhooks, and the proxy the certificate
# authorities, so neither network is internal; but no container of the stack ever needs the link-local range, where
# the provider's metadata address is (169.254.169.254, which can hand out the provider's credentials; in IPv6
# fe80::/10, fd00:ec2::254 (AWS) and fd20:ce::254 (GCP)), nor a new connection to this host itself. The rules match by destination and by
# bridge, whatever the source address: the proxy's packets leave from pilot-edge's addresses, and are caught too.
# Run as root by install.sh and restore.sh, and at every boot after Docker by cunho-egress.service; each rule is
# added once (-C first). host-check.sh checks each of them.
#
# Docker's own DNS answers inside each container, but forwards to the host's upstream resolvers through the bridge:
# a provider resolver in the link-local range (AWS 169.254.169.253) is dropped too; then name another resolver in
# daemon.json "dns" (docs/VERIFIER-OPERATIONS.md 7.2, "IPv6 and DNS").
set -euo pipefail

# The bridges' name pattern: as root, from root's own /etc/cunho/bridges if there is one (never from the environment).
if [[ $EUID -eq 0 ]]; then
  BRIDGES="br-pilot+"
  if [[ -f /etc/cunho/bridges && ! -L /etc/cunho/bridges && "$(stat -c %u /etc/cunho/bridges)" == 0 ]] \
    && (( (8#$(stat -c %a /etc/cunho/bridges) & 8#022) == 0 )); then
    BRIDGES="$(head -n 1 /etc/cunho/bridges)"
  fi
else
  BRIDGES="${PILOT_BRIDGES:-br-pilot+}"
fi
[[ "$BRIDGES" =~ ^[A-Za-z0-9_.+-]{1,15}$ ]] || { echo "the bridges' pattern '$BRIDGES' is not an interface name" >&2; exit 1; }
rule() {
  local tool="$1" chain="$2"
  shift 2
  "$tool" -C "$chain" "$@" 2>/dev/null || "$tool" -I "$chain" 1 "$@"
}
for tool in iptables ip6tables; do
  "$tool" -N DOCKER-USER 2>/dev/null || true  # Docker makes it at its start; made here if this runs first
done
rule iptables DOCKER-USER -i "$BRIDGES" -d 169.254.0.0/16 -j DROP
rule iptables INPUT -i "$BRIDGES" -m conntrack --ctstate NEW -j DROP
rule ip6tables DOCKER-USER -i "$BRIDGES" -d fe80::/10 -j DROP
rule ip6tables DOCKER-USER -i "$BRIDGES" -d fd00:ec2::254/128 -j DROP
rule ip6tables DOCKER-USER -i "$BRIDGES" -d fd20:ce::254/128 -j DROP
rule ip6tables INPUT -i "$BRIDGES" -m conntrack --ctstate NEW -j DROP
echo "egress: the stack's bridges ($BRIDGES) reach neither the link-local range nor this host"
# A scratch machine of restore.sh --rehearsal (/etc/cunho/rehearsal, root's): its stack forwards nothing at all, from
# boot on, until the rehearsal's end removes the file.
flag=/etc/cunho/rehearsal
[[ $EUID -eq 0 ]] || flag="${PILOT_HOST_ROOT:-/nonexistent-cunho}/etc/cunho/rehearsal"  # (a user's run: a test's own)
if [[ -f "$flag" && ! -L "$flag" ]]; then
  for tool in iptables ip6tables; do
    rule "$tool" DOCKER-USER -i "$BRIDGES" -j DROP
  done
  echo "egress: a rehearsal: the stack's bridges forward nothing"
fi
