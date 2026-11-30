#!/usr/bin/env bash
# On the second host, as root: the probe's own Python environment, made (again, whole) from the verified tree.
#
#   bash /srv/cunho-src/deploy/pilot/probe-env.sh [<verified clone, /srv/cunho-src>] [<environment, /opt/cunho-probe-venv>]
#
# The distribution's packages cannot run the probe (Ubuntu 24.04: no httpx nor cbor2, and cryptography 41, where the
# code needs 43 or later). The environment takes exactly what deploy/requirements.txt names, the lock the image is
# built from: every package at one version, every file checked against its hash, built wheels only (nothing is built
# or run from a source archive), no package the lock does not name. The lock is made for Python 3.13 (the image's);
# it holds the hash of every file of each pinned release, so on Ubuntu 24.04's Python 3.12 pip takes the 3.12 wheels
# of the same versions, each checked by its hash; a release with no 3.12 wheel stops here, and nothing is ever
# installed unpinned. (First run for real on 2026-11-25: Ubuntu 24.04.5, Python 3.12.3.)
#
# The environment is outside the verified tree: section 4.8 runs this script again after each release, so that it
# always holds what the lock of the running release names. The one before is kept aside until the new one imports
# the probe, and put back if anything fails. Needs `apt-get install -y python3-venv` once (section 2).
set -euo pipefail

src="${1:-/srv/cunho-src}"
venv="${2:-/opt/cunho-probe-venv}"
lock="$src/deploy/requirements.txt"
[[ -f "$lock" && ! -L "$lock" ]] || { echo "$lock is not here: is $src the verified clone (bootstrap.sh)?" >&2; exit 1; }
[[ "$venv" == /* && "$venv" != / ]] || { echo "the environment's folder is an absolute path: not '$venv'" >&2; exit 2; }
python3 -c 'import ensurepip, venv' 2>/dev/null \
  || { echo "python3 cannot make an environment here: apt-get install -y python3-venv, then run this again" >&2; exit 1; }

old="$venv.before"
rm -rf -- "$old"
[[ ! -e "$venv" ]] || mv -- "$venv" "$old"
put_back() {
  rm -rf -- "$venv"
  [[ ! -e "$old" ]] || mv -- "$old" "$venv"
  echo "the probe's environment was NOT made (the lines above): the one before, if any, is back in place" >&2
  exit 1
}
python3 -m venv "$venv" || put_back
"$venv/bin/python" -m pip install --quiet --no-cache-dir --disable-pip-version-check --require-hashes \
  --only-binary :all: --no-deps -r "$lock" || put_back
# What the probe imports, from this environment and the verified tree, as its unit runs it.
env -i PYTHONPATH="$src/src" "$venv/bin/python" -c 'import cryptography, httpx, cbor2, cunho_verifier.probe' \
  || put_back
rm -rf -- "$old"
chmod -R go-w "$venv"
echo "the probe's environment: $venv, from $lock (Python $("$venv/bin/python" -c 'import platform; print(platform.python_version())'))"
echo "then:   systemctl restart cunho-probe"
