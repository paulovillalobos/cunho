"""What the root scripts of a pilot node's host read from, and write into, the folders the verifier's container owns.

The container's user (uid 10001) owns /srv/pilot/data and /srv/pilot/parties, read-write. Whatever lies there may
have been put there by that user, a link to /etc/shadow or to the node key, a device, a pipe that never ends. A
root script that opens such a path by name follows it (the pentest of the deployment scripts, H1). So no root
script of deploy/pilot opens a path inside those folders by name; each asks this, which:

- opens every part of the path with O_NOFOLLOW, from a folder given by root (so no link is ever followed, at any
  depth), and checks what it opened (a regular file, owned by the folder's owner: not a link, not a device, not a
  pipe, not a file of root's), before it reads one byte;
- reads, and writes, as the owner of that folder (the container's user) once root has opened what root alone may
  open (the output): a link that is swapped in between the check and the read reaches only what that user could
  read anyway;
- caps what it reads: a file, and all of a pack, has a size it may not pass.

Run by root's scripts as `python3 -I hostfiles.py <command> --in <folder> ...`; plain Python 3, nothing installed.

    pack  NAME=PATH[?] ...       an uncompressed tar of those files and folders on standard output, each under NAME
                                 (a folder: every file in it, at every depth; "?" after PATH: absent is fine)
    size  PATH                   the size of one file
    read  PATH OFFSET COUNT      COUNT bytes of one file from OFFSET (fewer at its end), on standard output
    digest PATH COUNT            the sha256 of the first COUNT bytes of one file
    copy  PATH DEST              one file to DEST, a new file root makes (it must not exist)
    place SOURCE PATH            root's file SOURCE into the folder as PATH: written beside, then renamed over PATH
                                 (a link at PATH is replaced, never followed), owned by the folder's owner, mode 600
    mark  PATH                   an empty file PATH in the folder (what was at PATH, a link included, is removed)
    tail  PATH COUNT             the last COUNT bytes of one file, on standard output
    chunk PATH SENT COUNT OUT    for the log copy: from one open file, the digest of its first SENT bytes, the whole
                                 lines of the COUNT bytes after them (into OUT, a new file root makes), and the digest
                                 of both together
    append PATH LINE             one line of printable text at the end of one file (made if absent, never a link)
    rename PATH NEW              one regular file of the folder's owner renamed to NEW, in the same folder (NEW must
                                 not exist: nothing is replaced)

The owner is the folder's own owner (--uid names it, and then must be it). Root as the owner is refused: a folder of
root's is not the container's, and a root script would then act as root after all.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import os
import re
import stat
import sys
import tarfile
import time

MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024  # what the second host's receiver stores of one backup
MAX_ENTRIES = 10000  # files and folders one pack may hold
MAX_DEPTH = 16  # folders one inside another
CHUNK = 1 << 20


class Refused(Exception):
    """A path that is not what it must be: said, and nothing is read through it."""


def open_folder(path: str, uid: int | None) -> tuple[int, int, int]:
    """The folder root names, its owner and group. Root's own path to it may hold links (it is root's to choose); what
    lies inside it is walked without them."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    info = os.fstat(fd)
    if uid is not None and info.st_uid != uid:
        raise Refused(f"{path} belongs to uid {info.st_uid}, not to {uid}")
    if info.st_uid == 0 and os.geteuid() == 0:
        raise Refused(f"{path} belongs to root: it is not the container's folder")
    return fd, info.st_uid, info.st_gid


def parts_of(relative: str) -> list[str]:
    parts = [part for part in relative.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise Refused(f"{relative}: a path inside the folder never climbs out of it")
    return parts


def walk(top: int, relative: str, *, folder: bool = False) -> int:
    """Open relative under the folder top, every part of it without following a link."""
    parts, fd = parts_of(relative), os.dup(top)
    try:
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if not last or folder:
                flags |= os.O_DIRECTORY
            try:
                opened = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):  # a link (FreeBSD says EMLINK), a file
                    raise Refused(f"{relative}: {part} is a link or not a folder: refused") from exc
                raise
            os.close(fd)
            fd = opened
        return fd
    except BaseException:
        os.close(fd)
        raise


def checked(fd: int, name: str, owner: int, limit: int) -> os.stat_result:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{name} is not a regular file (a link, a device, a pipe): refused")
    if info.st_uid != owner:
        raise Refused(f"{name} belongs to uid {info.st_uid}, not to the folder's owner {owner}: refused")
    if info.st_size > limit:
        raise Refused(f"{name} holds {info.st_size} bytes, more than the {limit} it may")
    return info


def as_owner(owner: int, group: int) -> None:
    """From here on, the folder's owner: what root alone may open is open already."""
    if os.geteuid() == 0:
        os.setgroups([])
        os.setresgid(group, group, group)
        os.setresuid(owner, owner, owner)


def read_all(fd: int, limit: int, name: str) -> bytes:
    chunks, size = [], 0
    while chunk := os.read(fd, CHUNK):
        size += len(chunk)
        if size > limit:
            raise Refused(f"{name} grew past the {limit} bytes it may hold while it was read")
        chunks.append(chunk)
    return b"".join(chunks)


class _Exact:
    """The first `size` bytes of an open file, read as tarfile asks for them; fewer is an error, more is not read."""

    def __init__(self, fd: int, size: int, name: str) -> None:
        self.fd, self.left, self.name = fd, size, name
        os.lseek(fd, 0, os.SEEK_SET)

    def read(self, count: int = -1) -> bytes:
        want = self.left if count < 0 else min(count, self.left)
        piece = os.read(self.fd, want) if want > 0 else b""
        if want > 0 and not piece:
            raise Refused(f"{self.name} shrank while it was read")
        self.left -= len(piece)
        return piece


FLAT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")  # the names a restore takes in a flat folder (restore.sh)


def pack(top: int, owner: int, items: list[str], max_file: int, max_total: int, flat: bool = False) -> None:
    out = tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT)
    total, entries = 0, 0

    def add_folder(name: str) -> None:
        count(name)
        info = tarfile.TarInfo(name)
        info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o700, int(time.time())
        out.addfile(info)

    def count(name: str) -> None:
        """Every entry costs its header too, and there are at most MAX_ENTRIES of them, MAX_DEPTH deep."""
        nonlocal total, entries
        entries, total = entries + 1, total + 1024
        if entries > MAX_ENTRIES or name.count("/") > MAX_DEPTH or total > max_total:
            raise Refused(f"what was asked for holds more than {MAX_ENTRIES} entries, {MAX_DEPTH} levels or {max_total} bytes")  # noqa: E501

    def add(fd: int, name: str, shown: str, depth: int = 0) -> None:
        nonlocal total
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            if flat and depth > 0:
                raise Refused(f"{shown} is a folder inside a folder that holds files only: a restore refuses it")
            add_folder(name)
            for entry in sorted(os.listdir(fd)):
                if flat and not FLAT_NAME.fullmatch(entry):
                    raise Refused(f"{shown}/{entry!r} is not a name a restore takes ([A-Za-z0-9][A-Za-z0-9._-]*)")
                kind = os.stat(entry, dir_fd=fd, follow_symlinks=False).st_mode
                child = walk(fd, entry, folder=stat.S_ISDIR(kind))
                try:
                    add(child, f"{name}/{entry}", f"{shown}/{entry}", depth + 1)
                finally:
                    os.close(child)
            return
        checked(fd, shown, owner, max_file)
        count(name)
        total += info.st_size
        if total > max_total:
            raise Refused(f"what was asked for holds more than {max_total} bytes")
        member = tarfile.TarInfo(name)
        member.size, member.mode, member.mtime = info.st_size, 0o600, int(info.st_mtime)
        # Streamed, never held whole: exactly the size checked; a file that shrank meanwhile ends the pack.
        out.addfile(member, _Exact(fd, info.st_size, shown))

    made: set[str] = set()
    for item in items:
        name, _, path = item.partition("=")
        optional = path.endswith("?")
        path = path.removesuffix("?")
        if not name or not path or ".." in name.split("/"):
            raise Refused(f"{item}: NAME=PATH")
        for index in range(1, name.count("/") + 1):  # the folders above NAME, once each
            above = "/".join(name.split("/")[:index])
            if above not in made:
                add_folder(above)
                made.add(above)
        try:
            fd = walk(top, path, folder=is_folder(top, path))
        except FileNotFoundError:
            if optional:
                continue
            raise Refused(f"{path} is not there") from None
        try:
            add(fd, name, path)
        finally:
            os.close(fd)
    out.close()


def is_folder(top: int, relative: str) -> bool:
    """Whether relative is a folder, asked without following a link (a link is not a folder)."""
    parts = parts_of(relative)
    if not parts:
        return True
    parent = walk(top, "/".join(parts[:-1]), folder=True) if parts[:-1] else os.dup(top)
    try:
        return stat.S_ISDIR(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False).st_mode)
    except FileNotFoundError:
        return False
    finally:
        os.close(parent)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hostfiles.py")
    parser.add_argument(
        "command",
        choices=["pack", "size", "read", "tail", "digest", "chunk", "copy", "place", "mark", "append", "rename"],
    )
    parser.add_argument("--in", dest="folder", required=True)
    parser.add_argument("--uid", type=int)
    parser.add_argument("--max-file", type=int, default=MAX_FILE)
    parser.add_argument("--max-total", type=int, default=MAX_TOTAL)
    parser.add_argument("--flat", action="store_true", help="pack: folders of files only, under a restore's names")
    parser.add_argument("args", nargs="*")
    given = parser.parse_intermixed_args(argv)
    args = given.args
    try:
        top, owner, group = open_folder(given.folder, given.uid)
        # (No match statement: the node's own python3 may be 3.9.)
        wanted = {"pack": -1, "size": 1, "read": 3, "tail": 2, "digest": 2, "copy": 2, "place": 2, "mark": 1,
                  "append": 2, "chunk": 4, "rename": 2}[given.command]  # fmt: skip
        if (wanted == -1 and not args) or (wanted != -1 and len(args) != wanted):
            parser.error(f"{given.command}: wrong arguments")
        command = given.command
        if command in ("copy", "place", "chunk"):
            # What root alone may open, opened as root: the new file of root's, or root's own source.
            if command == "chunk":
                out = os.open(args[3], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            elif command == "copy":
                out = os.open(args[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            else:
                source = os.open(args[0], os.O_RDONLY | os.O_NOFOLLOW)
                if not stat.S_ISREG(os.fstat(source).st_mode):
                    raise Refused(f"{args[0]} is not a regular file")
                content = read_all(source, given.max_file, args[0])
        as_owner(owner, group)
        if command == "pack":
            pack(top, owner, args, given.max_file, given.max_total, given.flat)
        elif command in ("place", "mark"):
            place(top, args[-1], content if command == "place" else b"")
        elif command == "append":
            append(top, args[0], owner, args[1])
        elif command == "rename":
            rename(top, args[0], owner, args[1])
        elif command == "chunk":
            log_chunk(top, args[0], owner, int(args[1]), int(args[2]), out)
        elif command == "tail":
            fd = walk(top, args[0])
            info = checked(fd, args[0], owner, 1 << 40)
            # Exactly COUNT bytes from where the end was when asked: a file that grows meanwhile is not an error.
            os.lseek(fd, max(0, info.st_size - int(args[1])), os.SEEK_SET)
            left = min(int(args[1]), info.st_size)
            while left > 0 and (piece := os.read(fd, min(left, CHUNK))):
                sys.stdout.buffer.write(piece)
                left -= len(piece)
        else:
            path = args[0]
            fd = walk(top, path)
            info = checked(fd, path, owner, given.max_file)
            if command == "size":
                print(info.st_size)
            elif command == "copy":
                left = info.st_size  # streamed: exactly the size checked, never held whole
                while left > 0 and (chunk := os.read(fd, min(left, CHUNK))):
                    os.write(out, chunk)
                    left -= len(chunk)
                os.fsync(out)
            else:
                os.lseek(fd, int(args[1]) if command == "read" else 0, os.SEEK_SET)
                left, sha = int(args[-1]), hashlib.sha256()
                while left > 0 and (chunk := os.read(fd, min(left, CHUNK))):
                    if command == "read":
                        sys.stdout.buffer.write(chunk)
                    sha.update(chunk)
                    left -= len(chunk)
                if command == "digest":
                    print(sha.hexdigest())
    except Refused as exc:
        print(f"hostfiles: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"hostfiles: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


def log_chunk(top: int, relative: str, owner: int, sent: int, count: int, out: int) -> None:
    """For the log copy, from ONE open file: the sha256 of its first `sent` bytes, the whole lines among the `count`
    bytes after them (written to out), and the sha256 of the first `sent` bytes and those lines together. Printed:
    `<digest of what was sent> <digest after these lines> <bytes of whole lines> <bytes read> <size>`. A file that was
    swapped between two runs shows in the first digest; one swapped during this run cannot be: both digests and the
    lines come from the same bytes."""
    fd = walk(top, relative)
    info = checked(fd, relative, owner, 1 << 40)
    sha, left = hashlib.sha256(), sent
    while left > 0 and (piece := os.read(fd, min(left, CHUNK))):
        sha.update(piece)
        left -= len(piece)
    before = sha.hexdigest() if left == 0 else "short"
    pieces, wanted = [], count if left == 0 else 0
    while wanted > 0 and (piece := os.read(fd, min(wanted, CHUNK))):
        pieces.append(piece)
        wanted -= len(piece)
    taken = b"".join(pieces)
    whole = taken[: taken.rfind(b"\n") + 1]
    os.write(out, whole)
    os.fsync(out)
    sha.update(whole)
    print(before, sha.hexdigest(), len(whole), len(taken), info.st_size)


def append(top: int, relative: str, owner: int, line: str) -> None:
    """One line at the end of a file of the folder (made if it is not there), opened without following a link, and
    only if it is a regular file of the folder's owner. The line is one line of printable text."""
    if not line or "\n" in line or not line.isprintable() or len(line) > 1000:
        raise Refused("an appended line is one line of printable text")
    parts = parts_of(relative)
    if not parts:
        raise Refused("append names a file")
    parent = walk(top, "/".join(parts[:-1]), folder=True) if parts[:-1] else os.dup(top)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(parts[-1], flags, 0o600, dir_fd=parent)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise Refused(f"{relative} is a link: refused") from exc
            raise
        try:
            checked(fd, relative, owner, 1 << 40)
            os.write(fd, (line + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def rename(top: int, relative: str, owner: int, new: str) -> None:
    """One regular file of the owner's renamed within its own folder; the new name must be free (a link or a file
    there is refused, never replaced). The rename is the folder's: what the old name was opened as is checked
    first, and the name is renamed only if it is still that very file."""
    parts, new_parts = parts_of(relative), parts_of(new)
    if not parts or len(new_parts) != 1:
        raise Refused("rename names a file and a new name in the same folder")
    parent = walk(top, "/".join(parts[:-1]), folder=True) if parts[:-1] else os.dup(top)
    try:
        fd = walk(parent, parts[-1])
        try:
            info = checked(fd, relative, owner, 1 << 40)
        finally:
            os.close(fd)
        try:
            os.stat(new_parts[0], dir_fd=parent, follow_symlinks=False)
            raise Refused(f"{new} is there already: nothing is replaced")
        except FileNotFoundError:
            pass
        now = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
            raise Refused(f"{relative} changed while it was checked: refused")
        os.link(parts[-1], new_parts[0], src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.unlink(parts[-1], dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)


def place(top: int, relative: str, content: bytes) -> None:
    """Write content as relative: beside it under a new name (O_EXCL), synced, then renamed over it. A link that stood
    at relative is replaced by the rename, never written through; a folder there is refused."""
    parts = parts_of(relative)
    if not parts:
        raise Refused("place and mark name a file")
    parent = walk(top, "/".join(parts[:-1]), folder=True) if parts[:-1] else os.dup(top)
    try:
        name = parts[-1]
        with_name = f".{name}.{os.getpid()}.new"
        try:
            if stat.S_ISDIR(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                raise Refused(f"{relative} is a folder")
        except FileNotFoundError:
            pass
        out = os.open(with_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            os.write(out, content)
            os.fsync(out)
        finally:
            os.close(out)
        os.rename(with_name, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
