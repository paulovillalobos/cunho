#!/usr/bin/env bash
# The code of a release, verified before any of it runs: the one script root runs from a clone before the clone is
# trusted. So it is not run from the clone as it stands: it is taken out of the clone's object store as a file, its
# sha256 compared with the one the operator keeps in the offline record beside the release key's fingerprint (never
# with a page the repository's host serves: the guide is a file of the very repository this checks), and then run:
#
#   git -C <clone> show "refs/tags/<tag>:deploy/pilot/bootstrap.sh" > /root/bootstrap.sh
#   sha256sum /root/bootstrap.sh            # must equal the digest in your offline record
#   bash /root/bootstrap.sh <clone> <tag> [fetch]
#
# (A release that changes this file has its new digest written into the record, from the signing machine:
# deploy/pilot/deploy.sh bootstrap-digest <tag>. Later releases on a node use the copy of the verified running tree.)
#
# After the checkout it refuses a tree with changes or files of its own (a checkout carries local changes along: a
# fresh `clone --no-checkout` has none). It uses git and gpg alone, and reads nothing else of the clone: with `fetch`, the tags are fetched first (git never
# replaces a local tag by a fetched one of the same name); then the tag must be an annotated tag object, its own
# `tag` header must be the name asked for (an older signed tag under a newer name is a downgrade), its signature must
# be good and made by the key whose fingerprint is pinned in /etc/cunho/release-key.fpr (VALIDSIG, the primary key's
# fingerprint), and only then is the clone checked out on it, detached. It prints the commit, to compare with the one
# tagged. Anything else stops it, and nothing of the clone is checked out.
set -euo pipefail

clone="${1:-}" tag="${2:-}" fetch="${3:-}"
[[ -n "$clone" && "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ( -z "$fetch" || "$fetch" == fetch ) && $# -le 3 ]] \
  || { echo "usage: bootstrap.sh <clone> <tag> [fetch]" >&2; exit 2; }
[[ ! "$tag" =~ ^[0-9a-f]{7,64}$ ]] || { echo "$tag reads as an object id: a release tag never does" >&2; exit 1; }
pinned=/etc/cunho/release-key.fpr
# (A test, never root, names another file.)
if [[ $EUID -ne 0 ]]; then pinned="${BOOTSTRAP_FPR:-/nonexistent-cunho$pinned}"; fi
[[ -f "$pinned" && ! -L "$pinned" ]] || { echo "$pinned is not here, or is a link (section 3 step 1)" >&2; exit 1; }
if [[ $EUID -eq 0 ]]; then
  [[ "$(stat -c %u "$pinned")" == 0 && $(( 8#$(stat -c %a "$pinned") & 8#022 )) -eq 0 ]] \
    || { echo "$pinned is not root's alone: refused" >&2; exit 1; }
fi
fpr="$(tr -d ' \n' < "$pinned" | tr 'a-f' 'A-F')"
[[ "$fpr" =~ ^[0-9A-F]{40}([0-9A-F]{24})?$ ]] \
  || { echo "$pinned holds no key fingerprint (40 hex digits, or 64 for a v5 key)" >&2; exit 1; }
git=(git -C "$clone" -c core.hooksPath=/dev/null -c advice.detachedHead=false)
clean() {  # nothing changed and nothing added in the working tree (a checkout carries local changes along)
  [[ -z "$("${git[@]}" status --porcelain --untracked-files=all 2>&1)" ]] \
    || { echo "the clone $clone has changes or files of its own (git status): refused, $1" >&2; exit 1; }
}
if [[ "$fetch" == fetch ]]; then
  # The one tag asked, taken as the repository holds it now, over any local tag of that name (+): a tag planted early
  # under a coming release's name (a lightweight one, or another signed one) never blocks the real one, and what was
  # fetched is checked right below like any other. No other tag is fetched or touched.
  "${git[@]}" fetch --quiet origin "+refs/tags/$tag:refs/tags/$tag" \
    || { echo "git fetch of refs/tags/$tag failed (above): nothing was checked out" >&2; exit 1; }
fi
[[ "$("${git[@]}" cat-file -t "refs/tags/$tag" 2>/dev/null)" == tag ]] \
  || { echo "refs/tags/$tag is not an annotated tag: refused" >&2; exit 1; }
# (Each output read whole, then looked at: no pipe whose early exit could end this script without a word.)
# (|| true: no object gives no name, which never equals the tag: refused below.)
object="$("${git[@]}" cat-file tag "refs/tags/$tag" 2>/dev/null || true)"
named="$(sed -n '1,/^$/s/^tag //p' <<< "$object" | sed -n 1p)"
[[ "$named" == "$tag" ]] \
  || { echo "refs/tags/$tag is the signed tag '$named': a signed tag under another name is refused (a downgrade)" >&2; exit 1; }
# git's own verdict too (it exits 0 only for a good signature by a key that is neither expired nor revoked): GnuPG
# writes VALIDSIG for any signature that is cryptographically right, a revoked or expired key's included.
verified=yes
said="$("${git[@]}" verify-tag --raw "refs/tags/$tag" 2>&1)" || verified=no
if [[ "$verified" != yes ]] || grep -Eq '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG|BADSIG)( |$)' <<< "$said"; then
  echo "refs/tags/$tag has no good signature by a key in force (git verify-tag $( [[ $verified == yes ]] && echo passed || echo failed );" \
    "$(grep -Eo '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG|BADSIG)' <<< "$said" | sed 's/^\[GNUPG:\] //' | tr '\n' ' ')): refused" >&2
  exit 1
fi
signer="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $NF }' <<< "$said" | tr 'a-f' 'A-F' | sort -u)"
[[ "$signer" == "$fpr" ]] \
  || { echo "refs/tags/$tag is not signed by the release key $fpr (it is: ${signer:-no good signature}): refused" >&2; exit 1; }
"${git[@]}" checkout --quiet --detach "refs/tags/$tag"
clean "after the checkout: do not run anything from it"
echo "verified: $tag, signed by $fpr; the clone $clone is on commit $("${git[@]}" rev-parse HEAD)"
