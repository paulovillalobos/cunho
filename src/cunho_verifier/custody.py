"""Where the verifier's long-lived keys live: wrapped, in its data directory, under a node key that is not there.

K0, the node wrapping key, is 32 random bytes in a file outside the data directory and outside every backup. It is
read once, at a start, and kept only in memory. Under it (AES-256-GCM, the file's name as associated data), in
`keys/` of the data directory and in the backup:

- the master secret, made once by `cunho-verifier init`, from which the key that seals the rows of the store and the
  key that authenticates the applied set are derived (cunho.keyring);
- one request-signing key for each party (its certificate slot).

So the data directory, the database or a backup alone yields nothing usable; root on the running node yields
everything. There is no key service on the request path: the keys are unwrapped at a start and at each reload.

Rotation of K0 writes every key again under the next K0 beside the old file (`<name>.newk0`) and changes nothing
else; the operator then swaps the two K0 files and restarts. At a start each key is read from whichever of its two
files unwraps under the K0 given, and the other is removed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cunho.errors import ConfigError
from cunho.keyring import Keyring

K0_BYTES = 32
MASTER = "master"
NEXT_K0 = ".newk0"
SHIPPED = Path(__file__).with_name("shipped_keys.txt")
# The label of the one key a backup is sealed with. It is derived from K0 and is never K0 itself: what seals a backup
# cannot unwrap anything, and a seal tells nothing of K0.
BACKUP_SEAL_LABEL = b"cunho-verifier: the key that seals a backup archive, version 1"


def backup_seal_key(k0: bytes) -> bytes:
    """The key that seals a backup archive: HMAC-SHA-256 of a fixed label under K0. Whoever holds the offline copy of
    K0 can check a seal before anything of the archive is unpacked, on a node that has no data directory yet."""
    if len(k0) != K0_BYTES:
        raise ConfigError(f"a wrap key is exactly {K0_BYTES} bytes")
    return hmac.new(k0, BACKUP_SEAL_LABEL, hashlib.sha256).digest()


class CustodyError(Exception):
    """A key that is not there, does not unwrap, or may not be used."""


def read_k0(path: Path, data: Path) -> bytes:
    """K0 from its file: exactly 32 bytes, readable by its owner alone, and not kept inside the data directory
    (compared as resolved paths, so the check also holds on a node with one disk). ConfigError says what is wrong."""
    try:
        resolved, inside = path.resolve(strict=True), data.resolve()
    except OSError as exc:
        raise ConfigError("the wrap key file does not exist") from exc
    if resolved == inside or inside in resolved.parents:
        raise ConfigError("the wrap key file lies inside the data directory: it must be kept apart from it")
    try:
        if not resolved.is_file() or resolved.stat().st_mode & 0o077:
            raise ConfigError("the wrap key file must be a file that group and others cannot read (chmod 600)")
        k0 = resolved.read_bytes()
    except OSError as exc:
        raise ConfigError("the wrap key file cannot be read") from exc
    if len(k0) != K0_BYTES:
        raise ConfigError(f"the wrap key file must hold exactly {K0_BYTES} bytes")
    if digest_of(k0) in shipped_digests():
        raise ConfigError("the wrap key is one that ships with the code: it must never be used")
    return k0


def shipped_digests() -> frozenset[str]:
    """The digests of every key that ships in the repository's tests and demo files, built at release
    (tools/shipped_keys.py): a deployment that runs on one of them runs on a key the whole world has."""
    try:
        lines = SHIPPED.read_text(encoding="ascii").splitlines()
    except (OSError, ValueError) as exc:
        # Without the list nothing would be refused, and nobody would know: that is not a way to run.
        raise ConfigError("the list of keys that ship with the code cannot be read") from exc
    return frozenset(line.split()[0].lower() for line in lines if line.strip() and not line.startswith("#"))


def digest_of(key: ec.EllipticCurvePrivateKey | bytes) -> str:
    """What a key is known by in the list of shipped keys: the SHA-256 of a secret, or of a key pair's public key."""
    if isinstance(key, bytes):
        return hashlib.sha256(key).hexdigest()
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(public).hexdigest()


class Custody:
    """The wrapped keys of one data directory, under the K0 given (and, during a rotation, the next K0 too)."""

    def __init__(self, data: Path, k0: bytes, next_k0: bytes | None = None) -> None:
        if len(k0) != K0_BYTES or (next_k0 is not None and len(next_k0) != K0_BYTES):
            raise ConfigError(f"a wrap key is exactly {K0_BYTES} bytes")
        self.folder = data / "keys"
        self._k0, self._next = k0, next_k0
        self._shipped = shipped_digests()

    @classmethod
    def open(cls, data: Path, wrap_key_file: Path, next_file: Path | None = None) -> Custody:
        """The custody of data, with K0 read from its file and checked (read_k0)."""
        return cls(data, read_k0(wrap_key_file, data), read_k0(next_file, data) if next_file else None)

    def backup_seal_key(self) -> bytes:
        """The key that seals this node's backups (backup_seal_key of the K0 in use)."""
        return backup_seal_key(self._k0)

    def beside(self, data: Path) -> Custody:
        """The custody of another data directory (a backup that was unpacked), under the same wrap keys."""
        return Custody(data, self._k0, self._next)

    @staticmethod
    def _named(name: object) -> bool:
        """Whether name can be a key's: printable ASCII, a plain file name, not hidden, not a rotation's copy."""
        plain = isinstance(name, str) and name.isascii() and name.isprintable() and name == Path(name).name
        return bool(plain and name and not str(name).startswith(".") and not str(name).endswith(NEXT_K0))

    def _path(self, name: str, suffix: str = "") -> Path:
        if not self._named(name):
            raise CustodyError("a key is named by a plain file name")
        return self.folder / f"{name}{suffix}"

    @staticmethod
    def _seal(k0: bytes, name: str, secret: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(k0).encrypt(nonce, secret, name.encode())

    @staticmethod
    def _open(k0: bytes, name: str, blob: bytes) -> bytes:
        return AESGCM(k0).decrypt(blob[:12], blob[12:], name.encode())

    @staticmethod
    def _write(path: Path, blob: bytes) -> None:
        """Owner-only from the first byte, and whole or not at all: written beside, synced, then moved into place."""
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        beside = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
        descriptor = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(beside, path)
            folder = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)  # the new name too is on disk before the command says it is done
            finally:
                os.close(folder)
        finally:
            beside.unlink(missing_ok=True)

    def rotating(self) -> bool:
        """Whether a rotation of K0 is under way: some key already has a copy under the next K0."""
        return any(self._copies())

    def _copies(self) -> list[Path]:
        """The copies a rotation has written under the next K0: files of keys, not whatever else lies there."""
        if not self.folder.is_dir():
            return []
        found = [path for path in self.folder.glob(f"*{NEXT_K0}") if path.is_file()]
        return [path for path in found if self._named(path.name.removesuffix(NEXT_K0))]

    def has(self, name: str) -> bool:
        return self._path(name).exists() or self._path(name, NEXT_K0).exists()

    def names(self) -> list[str]:
        """Every key held, by name."""
        if not self.folder.is_dir():
            return []
        held = {path.name.removesuffix(NEXT_K0) for path in self.folder.iterdir() if path.is_file()}
        return sorted(name for name in held if self._named(name))

    def put(self, name: str, secret: bytes) -> None:
        """Wrap secret as the key name. While a rotation of K0 is under way it is written under both K0s, so that
        the restart which ends the rotation finds it."""
        plain = self._path(name)
        if self.rotating():
            if self._next is None:
                raise CustodyError("a rotation of the wrap key is under way: the next wrap key file must be named too")
            self._same_rotation()
            # The copy under the next K0 first: cut short after it, the running process still sees the old value
            # and the command, run again, completes; the other order would let the old value win after the swap.
            self._write(self._path(name, NEXT_K0), self._seal(self._next, name, secret))
        self._write(plain, self._seal(self._k0, name, secret))

    def stage(self, name: str, secret: bytes) -> list[tuple[Path, Path]]:
        """Write secret as the key name, wrapped, beside where it belongs, and change nothing yet: each pair is the
        file written and the file it becomes when the caller renames it (os.replace). Everything that needs disk
        space is done here; what is left to do cannot fail for want of it, and undoing it is removing the files.
        While a rotation of K0 is under way there are two pairs, the copy under the next K0 first."""
        plain = self._path(name)
        pairs = []
        if self.rotating():
            if self._next is None:
                raise CustodyError("a rotation of the wrap key is under way: the next wrap key file must be named too")
            self._same_rotation()
            pairs.append((self._seal(self._next, name, secret), self._path(name, NEXT_K0)))
        pairs.append((self._seal(self._k0, name, secret), plain))
        staged = []
        try:
            for blob, final in pairs:
                beside = final.with_name(f".{final.name}.staged.{os.getpid()}.{secrets.token_hex(4)}")
                self._write(beside, blob)
                staged.append((beside, final))
        except BaseException:
            for beside, _ in staged:
                beside.unlink(missing_ok=True)
            raise
        return staged

    def _same_rotation(self) -> None:
        """The next K0 given must be the one the rotation under way wrote its copies under."""
        assert self._next is not None
        for path in self._copies():
            try:
                self._open(self._next, path.name.removesuffix(NEXT_K0), path.read_bytes())
            except (OSError, InvalidTag, ValueError) as exc:
                raise CustodyError("the next wrap key file is not the one this rotation was begun with") from exc
            return

    def get(self, name: str) -> bytes:
        """The key name, unwrapped: from whichever of its two files opens under the K0 given. CustodyError when
        neither does, or when the key is one that ships in the repository."""
        for suffix in ("", NEXT_K0):
            path = self._path(name, suffix)
            try:
                secret = self._open(self._k0, name, path.read_bytes())
            except (OSError, InvalidTag, ValueError):
                continue
            if digest_of(secret) in self._shipped:
                raise CustodyError(f"the key {name} is one that ships with the code: it must never be used")
            return secret
        raise CustodyError(f"the key {name} is not there, or does not unwrap under this wrap key")

    def settle(self) -> None:
        """What a start does after the K0 files were swapped: each key whose plain file no longer unwraps under the
        K0 given, and whose copy does, is moved to its plain name. A key that unwraps under neither is left as it
        is; so are the copies of a rotation that has not been completed yet."""
        for name in self.names():
            plain, other = self._path(name), self._path(name, NEXT_K0)
            if not other.exists():
                continue
            try:
                self._open(self._k0, name, plain.read_bytes())
            except (OSError, InvalidTag, ValueError):
                try:
                    self._open(self._k0, name, other.read_bytes())
                except (OSError, InvalidTag, ValueError):
                    continue
                os.replace(other, plain)
            # Where the plain file opens, the copy is of a rotation still under way (this start came before the
            # operator swapped the K0 files): it is left, or that swap would find no key at all.

    def rename(self, old: str, new: str) -> None:
        """Move a key to another name, wrapped anew (the name is part of what authenticates the file)."""
        self.put(new, self.get(old))
        self.remove(old)

    def remove(self, name: str) -> None:
        for suffix in ("", NEXT_K0):
            self._path(name, suffix).unlink(missing_ok=True)

    def rotate_k0(self) -> int:
        """Write every key again under the next K0, beside its file; how many were written. Nothing the running
        process reads is changed: the operator swaps the K0 files and restarts."""
        if self._next is None:
            raise CustodyError("the next wrap key file is not named")
        # Every key is unwrapped, from its plain file and under the K0 in use, before anything is written: a key
        # that does not open stops the rotation whole, and a copy made by a rotation before is never read as the
        # truth (run again after the files were swapped, this would otherwise write the keys back under the old K0).
        held = {}
        for name in self.names():
            try:
                held[name] = self._open(self._k0, name, self._path(name).read_bytes())
            except (OSError, InvalidTag, ValueError) as exc:
                raise CustodyError(
                    f"the key {name} does not unwrap under the wrap key in use: nothing was written"
                ) from exc
        for name, secret in held.items():
            self._write(self._path(name, NEXT_K0), self._seal(self._next, name, secret))
        return len(held)

    # The master secret: its generation number and 32 random bytes.

    def make_master(self) -> int:
        """A new master secret, of the generation after the one held (1 for the first), which is kept as
        master.prev; the new generation."""
        generation = 1
        if self.has(MASTER):
            generation = self.master()[0] + 1
            self.put(f"{MASTER}.prev", self.get(MASTER))
        self.put(MASTER, generation.to_bytes(4, "big") + secrets.token_bytes(32))
        return generation

    def master(self, name: str = MASTER) -> tuple[int, Keyring]:
        """The master secret's generation, and the keyring every other symmetric key is derived from."""
        blob = self.get(name)
        if len(blob) != 36:
            raise CustodyError("the master secret does not read")
        if digest_of(blob[4:]) in self._shipped:
            raise CustodyError("the master secret is one that ships with the code: it must never be used")
        return int.from_bytes(blob[:4], "big"), Keyring(blob[4:])

    # Request-signing keys: P-256, kept as the 32 bytes of the private value.

    def make_signing_key(self, name: str) -> ec.EllipticCurvePrivateKey:
        key = ec.generate_private_key(ec.SECP256R1())
        self.put(name, key.private_numbers().private_value.to_bytes(32, "big"))
        return key

    def signing_key(self, name: str) -> ec.EllipticCurvePrivateKey:
        secret = self.get(name)
        if len(secret) != 32:
            raise CustodyError(f"the key {name} is not a signing key")
        try:
            key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
        except ValueError as exc:
            raise CustodyError(f"the key {name} is not a signing key") from exc
        if digest_of(key) in self._shipped:
            raise CustodyError(f"the key {name} is one that ships with the code: it must never be used")
        return key
