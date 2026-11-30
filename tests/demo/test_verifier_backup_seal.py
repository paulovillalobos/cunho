"""The seal of a backup archive (src/cunho_verifier/cli.py, `backup seal`, `backup verify`, `counters --import-backup`)
and the till revocations a restore or a rollback must not undo (`till revoke-again`).

The pentest of the deployment scripts (C1, M1, M6) found that nothing tied an
archive to the node: the second host stored whatever matched the digest its sender announced, and a restore took the
archive's own files, links included. A seal is made on the node under a key derived from K0, and checked with the
offline copy of K0 before anything of the archive is unpacked."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import tarfile
import time
from pathlib import Path

import pytest

from cunho_verifier import applied as sets
from cunho_verifier import cli
from cunho_verifier.custody import BACKUP_SEAL_LABEL, backup_seal_key
from tests.demo.test_verifier_applied import Node
from tests.engine.helpers import Pki
from tests.test_deploy_pilot import no_real_system  # noqa: F401  (autouse: no test reaches the real system)


def archive_of(members: dict[str, bytes | None], links: dict[str, tuple[bytes, str]] | None = None) -> bytes:
    """A compressed tar archive: a name with bytes is a file, with None a folder; links are (type, target)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        for name, (kind, target) in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            archive.addfile(info)
    return out.getvalue()


WHOLE = {
    "backup": None,
    "backup/data": None,
    "backup/data/applied.json": b"{}",
    "backup/data/keys": None,
    "backup/data/keys/master": b"wrapped",
    "backup/parties": None,
    "backup/parties/cantina.json": b"{}",
    "backup/config": None,
    "backup/config/compose.yaml": b"services: {}",
    "backup/counters.json": b'{"cantina|2026-11|accepted": 3}',
}


def k0_at(folder: Path, k0: bytes | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "k0"
    path.write_bytes(k0 or os.urandom(32))
    path.chmod(0o600)
    return path


def stamp_at(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(moment))


def call(args: list[str], environ: dict[str, str], given: bytes = b"") -> tuple[int, str]:
    out = io.StringIO()
    return cli.main(args, out, environ, io.BytesIO(given)), out.getvalue()


def seal(environ: dict[str, str], archive: bytes, stamp: str | None = None) -> str:
    code, said = call(["backup", "seal", stamp or stamp_at(time.time()), hashlib.sha256(archive).hexdigest()], environ)
    assert code == 0, said
    return said.strip()


def test_a_backup_is_sealed_under_a_key_derived_from_the_node_key_and_checked_before_any_data_exists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the node key file is needed: no data directory, no party, no pilot root. The key that seals is not K0,
    and a seal made under another K0 does not verify."""
    k0 = os.urandom(32)
    environ = {"VERIFIER_WRAP_KEY_FILE": str(k0_at(tmp_path / "secrets", k0)), "VERIFIER_DATA": str(tmp_path / "no")}
    archive = archive_of(WHOLE)
    line = seal(environ, archive, "2026-11-25T032000Z")
    word, version, stamp, digest, mac = line.split(" ")
    assert (word, version, stamp, digest) == (
        "cunho-backup-seal",
        "1",
        "2026-11-25T032000Z",
        hashlib.sha256(archive).hexdigest(),
    )
    key = hmac.new(k0, BACKUP_SEAL_LABEL, hashlib.sha256).digest()
    assert key == backup_seal_key(k0) and key != k0
    assert mac == hmac.new(key, f"{word} {version} {stamp} {digest}".encode(), hashlib.sha256).hexdigest()
    assert call(["backup", "verify", line], environ, archive) == (0, f"sealed {stamp} sha256 {digest}\n")
    assert not (tmp_path / "no").exists(), "nothing was made where a data directory would be"

    # Under another node key: refused, and said so.
    other = {"VERIFIER_WRAP_KEY_FILE": str(k0_at(tmp_path / "other"))}
    assert call(["backup", "verify", line], other, archive)[0] == 1
    assert "not made under this node key" in capsys.readouterr().err
    # The same seal on other bytes; a seal whose moment was changed; one that is no seal.
    assert call(["backup", "verify", line], environ, archive_of(WHOLE | {"backup/counters.json": b"{}"}))[0] == 1
    assert "sha256 differs" in capsys.readouterr().err
    moved = line.replace("2026-11-25T032000Z", "2026-11-25T032100Z")
    assert call(["backup", "verify", moved], environ, archive)[0] == 1
    assert "not made under this node key" in capsys.readouterr().err
    for wrong in ("", "cunho-backup-seal 1", line + " more", line.upper()):
        assert call(["backup", "verify", wrong], environ, archive)[0] == 1
    assert "not the seal of a backup" in capsys.readouterr().err
    # No node key, or a node key that may not be used: nothing is sealed.
    assert call(["backup", "seal", stamp, digest], {})[0] == 1
    loose = k0_at(tmp_path / "loose")
    loose.chmod(0o644)
    assert call(["backup", "seal", stamp, digest], {"VERIFIER_WRAP_KEY_FILE": str(loose)})[0] == 1


def test_a_moment_ahead_of_the_clock_or_that_does_not_exist_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The pentest's archive was named 9999-99-99T999999Z and came out as the newest. A node never seals a moment
    that does not exist, and a seal whose moment is ahead of the reader's clock by more than ten minutes is refused
    even when it verifies (a node whose clock ran ahead made it; it would be taken over every real one)."""
    environ = {"VERIFIER_WRAP_KEY_FILE": str(k0_at(tmp_path / "secrets"))}
    archive = archive_of(WHOLE)
    for impossible in ("9999-99-99T999999Z", "2026-02-30T032000Z", "2026-11-25T246000Z", "2026-11-25"):
        assert call(["backup", "seal", impossible, hashlib.sha256(archive).hexdigest()], environ)[0] == 1
    assert "not a moment" in capsys.readouterr().err
    soon = seal(environ, archive, stamp_at(time.time() + 300))
    assert call(["backup", "verify", soon], environ, archive)[0] == 0, "two clocks a few minutes apart"
    later = seal(environ, archive, stamp_at(time.time() + 3600))
    assert call(["backup", "verify", later], environ, archive)[0] == 1
    assert "ahead of this clock" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("members", "links", "said"),
    [
        ({}, {"backup/data/applied.json": (tarfile.SYMTYPE, "/root/.ssh/id_ed25519")}, "neither a file nor a folder"),
        ({}, {"backup/data/operator.log": (tarfile.LNKTYPE, "backup/data/keys/master")}, "neither a file nor a folder"),
        ({}, {"backup/parties/tty": (tarfile.CHRTYPE, "")}, "neither a file nor a folder"),
        ({}, {"backup/parties/fifo": (tarfile.FIFOTYPE, "")}, "neither a file nor a folder"),
        ({"backup/../../etc/cron.d/x": b"* * * * * root id"}, {}, "never has"),
        ({"/etc/passwd": b"root::0:0"}, {}, "never has"),
        ({"backup/run.sh": b"id"}, {}, "never has"),
        ({"other/data/applied.json": b"{}"}, {}, "never has"),
        ({"backup/parties/a\x1b[2Kb": b"{}"}, {}, "never has"),
    ],
)
def test_an_archive_that_holds_a_link_a_device_or_a_strange_name_is_refused_even_when_sealed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    members: dict[str, bytes | None],
    links: dict[str, tuple[bytes, str]],
    said: str,
) -> None:
    """The node seals what backup.sh packed; a node that was taken over could seal anything. A restore takes from an
    archive files and folders only, by the names a backup has: the check is the seal's own, before tar is run."""
    environ = {"VERIFIER_WRAP_KEY_FILE": str(k0_at(tmp_path / "secrets"))}
    archive = archive_of(WHOLE | members, links)
    assert call(["backup", "verify", seal(environ, archive)], environ, archive)[0] == 1
    assert said in capsys.readouterr().err


def test_what_is_not_a_compressed_archive_or_is_too_large_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    environ = {"VERIFIER_WRAP_KEY_FILE": str(k0_at(tmp_path / "secrets"))}
    junk = b"an archive"
    assert call(["backup", "verify", seal(environ, junk)], environ, junk)[0] == 1
    assert "does not read as a compressed tar archive" in capsys.readouterr().err
    archive = archive_of(WHOLE)
    monkeypatch.setattr(cli, "MAX_ARCHIVE", 100)
    assert call(["backup", "verify", seal(environ, archive)], environ, archive)[0] == 1
    assert "larger than a backup archive" in capsys.readouterr().err


def test_the_counters_of_a_restore_are_taken_from_the_sealed_archive_alone(
    tmp_path: Path, pki: Pki, capsys: pytest.CaptureFixture[str]
) -> None:
    """counters --import took any well-formed JSON: billing figures could be forged in a backup. --import-backup
    reads them out of the archive whose seal it checks first, under the node key in place."""
    node = Node(tmp_path / "node", pki)
    node.run("init")
    environ = node.environ
    archive = archive_of(WHOLE)
    line = seal(environ, archive)
    forged = archive_of(WHOLE | {"backup/counters.json": b'{"cantina|2026-11|accepted": 999999}'})
    assert call(["counters", "--import-backup", line], environ, forged)[0] == 1
    assert "sha256 differs" in capsys.readouterr().err
    sealed = seal(environ, forged)
    changed = sealed[:-1] + ("1" if sealed.endswith("0") else "0")  # the MAC's last digit, always another one
    assert call(["counters", "--import-backup", changed], environ, forged)[0] == 1
    none = archive_of({k: v for k, v in WHOLE.items() if k != "backup/counters.json"})
    assert call(["counters", "--import-backup", seal(environ, none)], environ, none)[0] == 1
    assert "holds no backup/counters.json" in capsys.readouterr().err
    from cunho.store import SqliteStore

    assert not SqliteStore(node.data / "requests.db").items("usage"), "nothing was imported"
    assert call(["counters", "--import-backup", line], environ, archive) == (0, "imported 1 counters\n")
    assert SqliteStore(node.data / "requests.db").get("usage", "cantina|2026-11|accepted") == 3
    assert "counters --import: 1 counters" in (node.data / "operator.log").read_text()


def test_a_till_revoked_after_the_archive_or_the_rollback_copy_is_revoked_again(
    tmp_path: Path, pki: Pki, capsys: pytest.CaptureFixture[str]
) -> None:
    """A restore puts back the set of the archive's moment, and a rollback copy the set of its own: a till revoked
    since (a stolen device) would work again. The operator log is the source: the node's own, and the copy the
    second host holds, which has the lines written after the archive."""
    node = Node(tmp_path / "node", pki)
    node.run("init")
    old = node.applied()
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": f"till {n}"} for n in (1, 2, 3)]
    _, ring = node.custody().master()
    sets.write_set(node.data, sets.sign(dict(old) | {"generation": 5, "tills": tills}, ring))
    # Nothing was revoked: nothing changes, and the log has no new line.
    before = (node.data / "operator.log").read_text()
    assert "no till of the applied set was revoked before" in node.run("till", "revoke-again")
    assert (node.data / "operator.log").read_text() == before and node.applied()["generation"] == 5
    # The node's own log says one was revoked; the second host's copy says another was, after the archive.
    with (node.data / "operator.log").open("a") as log:
        log.write(f"2026-11-20T10:00:00Z till revoke: {1:016x}; generation 3\n")
        log.write(f"2026-11-20T10:00:01Z note: till revoke: {3:016x}; generation 9 (a note is no revocation)\n")
    copy = tmp_path / "operator.log.second"
    copy.write_text(before + f"2026-11-24T09:00:00Z till revoke: {2:016x}; generation 7\n")
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "-"], out, node.environ, io.BytesIO(copy.read_bytes())) == 0
    assert f"- till {1:016x} (revoked before)" in out.getvalue() and f"- till {2:016x}" in out.getvalue()
    assert [till["id"] for till in node.applied()["tills"]] == [f"{3:016x}"]
    assert node.applied()["generation"] == 6
    assert f"till revoke-again: {1:016x}, {2:016x}; generation 6" in (node.data / "operator.log").read_text()
    # Run again: nothing left to do.
    assert "no till of the applied set was revoked before" in node.run("till", "revoke-again", str(copy))
    assert json.loads((node.data / "applied.json").read_text())["generation"] == 6


def test_a_copy_s_revocation_counts_only_after_the_set_s_own_generation_and_can_be_listed_first(
    tmp_path: Path, pki: Pki
) -> None:
    """Review L-7: whoever can append to the second host's copy (the timer key, the old node's container) could name
    any till there. A line of a generation the set already has was never written by the node; and `--list` shows,
    changing nothing, which tills only the copy revokes, for the operator to look at before the restore does it."""
    node = Node(tmp_path / "node", pki)
    node.run("init")
    old = node.applied()
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": f"till {n}"} for n in (1, 2, 3)]
    _, ring = node.custody().master()
    sets.write_set(node.data, sets.sign(dict(old) | {"generation": 5, "tills": tills}, ring))
    with (node.data / "operator.log").open("a") as log:
        log.write(f"2026-11-20T10:00:00Z till revoke: {1:016x}; generation 3\n")
    copy = (
        f"2026-11-20T10:00:00Z till revoke: {2:016x}; generation 4\n"  # before the set's own: planted
        f"2026-11-24T09:00:00Z till revoke: {3:016x}; generation 6\n"  # after it: taken
    ).encode()
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "--list", "-"], out, node.environ, io.BytesIO(copy)) == 0
    assert out.getvalue().splitlines() == [
        f"the node's log: {1:016x} cantina/q (till 1)",
        f"ONLY the copy: {3:016x} cantina/q (till 3)",
    ]
    assert node.applied()["generation"] == 5, "--list changes nothing"
    assert cli.main(["till", "revoke-again", "-"], io.StringIO(), node.environ, io.BytesIO(copy)) == 0
    assert [till["id"] for till in node.applied()["tills"]] == [f"{2:016x}"]
