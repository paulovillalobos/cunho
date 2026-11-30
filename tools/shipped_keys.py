"""Build the list of keys that ship in the repository, for the verifier to refuse (src/cunho_verifier/custody.py).

Every tracked file is read for what could be a key: PEM private keys, and every quoted string that is 32 bytes in
base64url or in hex (a JWK's private value, a test vector's scalar, a secret written out). Each PEM key is listed
by the SHA-256 of its public key; each 32-byte value both as a secret (the SHA-256 of the bytes) and as a P-256
private value (the SHA-256 of the public key it gives). Listing a value that is no key costs nothing: it only
means that value is refused too. Run at a release, and whenever a test or demo file gains a key:

    python tools/shipped_keys.py            # writes src/cunho_verifier/shipped_keys.txt
    python tools/shipped_keys.py --check    # fails when the file is not what a fresh scan gives
"""

from __future__ import annotations

import base64
import hashlib
import re
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / "src" / "cunho_verifier" / "shipped_keys.txt"
BLOCK = re.compile(rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.*?-----END \1PRIVATE KEY-----", re.DOTALL)
QUOTED = re.compile(rb"""["']([A-Za-z0-9_-]{43}|[0-9a-fA-F]{64})["']""")
HEADER = (
    "# Keys that ship in this repository (tools/shipped_keys.py): the SHA-256 of a public key or of a secret, and\n"
    "# the file it is in. A deployment whose key is listed here runs on a key the whole world has.\n"
)


def _public(key: object) -> str:
    public = key.public_key().public_bytes(  # type: ignore[attr-defined]
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(public).hexdigest()


def digests(content: bytes) -> set[str]:
    """What the keys in one file's content are known by."""
    found: set[str] = set()
    for block in BLOCK.finditer(content.replace(b"\\n", b"\n")):
        try:
            found.add(_public(serialization.load_pem_private_key(block.group(0), password=None)))
        except (ValueError, TypeError):
            continue  # a fragment in a test of malformed input, or a key under a password: not a key anyone has
    for quoted in QUOTED.finditer(content):
        text = quoted.group(1).decode()
        try:
            raw = bytes.fromhex(text) if len(text) == 64 else base64.urlsafe_b64decode(text + "=")
        except ValueError:
            continue
        found.add(hashlib.sha256(raw).hexdigest())
        try:
            found.add(_public(ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())))
        except ValueError:
            pass  # not a private value of the curve
    return found


def scan() -> str:
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    found: dict[str, str] = {}
    for name in sorted(tracked.decode().split("\0")):
        path = ROOT / name
        if not name or not path.is_file() or path == LIST:
            continue
        for digest in digests(path.read_bytes()):
            found.setdefault(digest, name)
    return HEADER + "".join(f"{digest} {name}\n" for digest, name in sorted(found.items()))


if __name__ == "__main__":
    fresh = scan()
    if "--check" in sys.argv:
        if not LIST.exists() or LIST.read_text() != fresh:
            sys.exit("src/cunho_verifier/shipped_keys.txt is not current: run tools/shipped_keys.py")
    else:
        LIST.write_text(fresh)
