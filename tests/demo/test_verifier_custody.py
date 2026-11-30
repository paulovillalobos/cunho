"""Where the verifier's keys live (src/cunho_verifier/custody.py): wrapped under a node key that is kept apart from
the data directory, so that the directory, the database or a backup alone yields nothing usable."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import cunho_verifier.custody as custody_module
from cunho.errors import ConfigError
from cunho_verifier.custody import Custody, CustodyError, digest_of, read_k0
from tests.demo.test_verifier import b64d, b64u

ROOT = Path(__file__).resolve().parents[2]


def k0_file(folder: Path, name: str = "k0", content: bytes | None = None, mode: int = 0o600) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(os.urandom(32) if content is None else content)
    path.chmod(mode)
    return path


def test_the_node_key_is_kept_apart_and_private(tmp_path: Path) -> None:
    """Exactly 32 bytes, readable by its owner alone, and never inside the data directory, however it is named
    there: the check is on where the file really is."""
    data = tmp_path / "data"
    data.mkdir()
    good = k0_file(tmp_path / "secrets")
    assert len(read_k0(good, data)) == 32
    wrong = [
        (tmp_path / "secrets" / "nowhere", "does not exist"),
        (k0_file(data, "k0"), "inside the data directory"),
        (k0_file(data / "keys" / "deep", "k0"), "inside the data directory"),
        (k0_file(tmp_path / "secrets", "open", mode=0o644), "group and others cannot read"),
        (k0_file(tmp_path / "secrets", "unreadable", mode=0o000), "cannot be read"),
        (tmp_path / "secrets", "must be a file"),
        (k0_file(tmp_path / "secrets", "short", content=b"x" * 31), "exactly 32 bytes"),
        (k0_file(tmp_path / "secrets", "long", content=b"x" * 33), "exactly 32 bytes"),
    ]
    for path, said in wrong:
        with pytest.raises(ConfigError, match=said):
            read_k0(path, data)
    link = tmp_path / "secrets" / "link"
    link.symlink_to(data / "k0")
    with pytest.raises(ConfigError, match="inside the data directory"):
        read_k0(link, data)
    with pytest.raises(ConfigError, match="inside the data directory"):
        Custody.open(data, data / "k0")
    (tmp_path / "secrets" / "unreadable").chmod(0o600)  # so that the test's own folder can be cleared


def test_a_key_is_wrapped_under_the_node_key_and_its_own_name(tmp_path: Path) -> None:
    """What is on disk is not the key; it opens only under the same node key and the same name; and it is written
    owner-only, whole or not at all."""
    data, k0 = tmp_path / "data", os.urandom(32)
    custody = Custody(data, k0)
    secret = os.urandom(32)
    custody.put("cantina-access", secret)
    stored = (data / "keys" / "cantina-access").read_bytes()
    assert secret not in stored and len(stored) == 12 + 32 + 16
    assert (data / "keys" / "cantina-access").stat().st_mode & 0o777 == 0o600
    assert (data / "keys").stat().st_mode & 0o777 == 0o700
    assert custody.get("cantina-access") == secret and custody.names() == ["cantina-access"]
    assert [path.name for path in (data / "keys").iterdir()] == ["cantina-access"], "nothing left beside it"
    with pytest.raises(CustodyError, match="does not unwrap"):
        Custody(data, os.urandom(32)).get("cantina-access")
    # A wrapped key copied over another's file does not open as that other key.
    custody.put("biblioteca-access", os.urandom(32))
    (data / "keys" / "biblioteca-access").write_bytes(stored)
    with pytest.raises(CustodyError, match="does not unwrap"):
        custody.get("biblioteca-access")
    with pytest.raises(CustodyError, match="not there"):
        custody.get("nobody")
    for name in ("", "../k0", "a/b", ".hidden", "x.newk0"):
        with pytest.raises(CustodyError, match="plain file name"):
            custody.put(name, secret)
    custody.rename("cantina-access", "cantina-access.prev")
    assert custody.get("cantina-access.prev") == secret and not custody.has("cantina-access")
    with pytest.raises(ConfigError):
        Custody(data, b"short")


def test_the_master_secret_and_the_signing_keys(tmp_path: Path) -> None:
    custody = Custody(tmp_path / "data", os.urandom(32))
    with pytest.raises(CustodyError):
        custody.master()
    assert custody.make_master() == 1
    generation, keyring = custody.master()
    assert generation == 1 and len(keyring.derive("rows")) == 32
    # A new master secret is the next generation, and the one before it is kept for the set it authenticated.
    assert custody.make_master() == 2
    assert custody.master()[0] == 2 and custody.master("master.prev")[0] == 1
    assert custody.master("master.prev")[1].derive("rows") == keyring.derive("rows")
    assert custody.master()[1].derive("rows") != keyring.derive("rows")
    made = custody.make_signing_key("cantina-access")
    held = custody.signing_key("cantina-access")
    assert held.private_numbers() == made.private_numbers()
    with pytest.raises(CustodyError, match="not a signing key"):
        custody.signing_key("master")
    # Above the curve's order, so no P-256 key. (Thirty-two zero bytes would do too, but a fixture of the engine
    # ships them, and a shipped value is refused for that first.)
    custody.put("zero", b"\xff" * 32)
    with pytest.raises(CustodyError, match="not a signing key"):
        custody.signing_key("zero")


def test_the_node_key_is_rotated_without_a_moment_without_keys(tmp_path: Path) -> None:
    """The rotation writes every key again under the next node key, beside the old file, and changes nothing the
    running process reads. A key made meanwhile is written under both. The start after the operator swapped the
    two files finds every key, and tidies up."""
    data, old, new = tmp_path / "data", os.urandom(32), os.urandom(32)
    before = Custody(data, old)
    before.make_master()
    before.make_signing_key("cantina-access")
    with pytest.raises(CustodyError, match="not named"):
        before.rotate_k0()
    rotating = Custody(data, old, new)
    assert rotating.rotate_k0() == 2 and rotating.rotating()
    assert sorted(path.name for path in (data / "keys").iterdir()) == [
        "cantina-access",
        "cantina-access.newk0",
        "master",
        "master.newk0",
    ]
    assert before.master()[0] == 1, "the running process still reads its keys"
    # A command that writes a key during the rotation must know the next node key: it writes under both.
    with pytest.raises(CustodyError, match="rotation of the wrap key is under way"):
        before.put("biblioteca-access", os.urandom(32))
    secret = os.urandom(32)
    rotating.put("biblioteca-access", secret)
    after = Custody(data, new)
    assert after.get("biblioteca-access") == secret and after.master()[0] == 1
    assert (
        after.signing_key("cantina-access").private_numbers() == before.signing_key("cantina-access").private_numbers()
    )
    after.settle()
    assert sorted(path.name for path in (data / "keys").iterdir()) == ["biblioteca-access", "cantina-access", "master"]
    assert after.get("biblioteca-access") == secret and not after.rotating()
    with pytest.raises(CustodyError):
        Custody(data, old).get("master")


def test_a_rotation_of_the_node_key_survives_the_operators_slips(tmp_path: Path) -> None:
    """Run again after the files were swapped; given a next node key that is not the one the rotation began with;
    cut short between the two writes of a key; a stray entry in the keys directory: in each case no key is lost,
    and an older copy of a key never comes back as the truth."""
    data, old, new = tmp_path / "data", os.urandom(32), os.urandom(32)
    Custody(data, old).make_master()
    Custody(data, old).make_signing_key("cantina-access")
    Custody(data, old, new).rotate_k0()
    # The operator swapped the files, and runs the command once more, naming the old key as the next one. The
    # running keys are still wrapped under the old key in their plain files: nothing opens under the new one there,
    # and nothing is written.
    with pytest.raises(CustodyError, match="nothing was written"):
        Custody(data, new, old).rotate_k0()
    assert Custody(data, new).master()[0] == 1, "the copies under the new key are untouched"
    # A key written during the rotation with a next key that is not the rotation's own.
    with pytest.raises(CustodyError, match="not the one this rotation was begun with"):
        Custody(data, old, os.urandom(32)).put("late", os.urandom(32))
    with pytest.raises(CustodyError, match="not the one this rotation was begun with"):
        Custody(data, old, os.urandom(32)).make_master()
    assert not Custody(data, old).has("late") and Custody(data, old).master()[0] == 1
    # Cut short between the two writes of a new value: the copy under the next key is written first, so the
    # running process still has the old value, and after the swap the new one is what is found.
    during = Custody(data, old, new)
    first = os.urandom(32)
    during.put("late", first)
    second = os.urandom(32)
    real = Custody._write
    writes: list[Path] = []

    def cut_after_one(path: Path, blob: bytes) -> None:
        if writes:
            raise OSError("the power went")
        writes.append(path)
        real(path, blob)

    during._write = cut_after_one  # type: ignore[method-assign]
    with pytest.raises(OSError, match="the power went"):
        during.put("late", second)
    assert writes[0].name == "late.newk0"
    assert Custody(data, old).get("late") == first, "the running process sees the command as not done"
    assert Custody(data, new).get("late") == second, "and after the swap the newer value is the one found"
    # A start before the operator swapped the files (a crash, the watchdog) leaves the rotation's copies: the swap
    # that follows still finds every key.
    under_old = Custody(data, old)
    under_old.settle()
    assert under_old.rotating() and Custody(data, new).master()[0] == 1
    # A key staged during the rotation (as a certificate load stages it) is two files to move, the copy first.
    staged = Custody(data, old, new).stage("staged-key", os.urandom(32))
    assert [final.name for _, final in staged] == ["staged-key.newk0", "staged-key"]
    assert not under_old.has("staged-key"), "nothing is changed until they are moved"
    for written, final in staged:
        os.replace(written, final)
    assert Custody(data, old).get("staged-key") == Custody(data, new).get("staged-key")
    Custody(data, old).remove("staged-key")
    # What does not belong in the keys directory stops neither a rotation nor a start.
    (data / "keys" / "a-folder").mkdir()
    (data / "keys" / "stray.newk0.newk0").write_bytes(b"x")
    (data / "keys" / ".hidden").write_bytes(b"x")
    after = Custody(data, new)
    assert after.names() == ["cantina-access", "late", "master"]
    after.settle()
    assert sorted(path.name for path in (data / "keys").iterdir() if path.is_file() and "stray" not in path.name) == [
        ".hidden",
        "cantina-access",
        "late",
        "master",
    ]
    assert after.master()[0] == 1 and after.get("late") == second and not after.has("nobody")
    for name in ("with\x00nul", "caf\u00e9", "line\nbreak"):
        with pytest.raises(CustodyError, match="plain file name"):
            after.put(name, os.urandom(32))


def test_a_key_that_ships_with_the_code_is_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The list of shipped keys is built at release from every tracked file, is current, and holds the private
    keys that are written out in the tests, in whatever form: PEM, a JWK's private value, hex. A deployment whose
    signing key, master secret or node key is on it does not get that key; and without the list it does not run."""
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import shipped_keys
    finally:
        sys.path.pop(0)
    check = subprocess.run([sys.executable, "tools/shipped_keys.py", "--check"], cwd=ROOT, capture_output=True)
    assert check.returncode == 0, check.stderr.decode()
    listed = custody_module.shipped_digests()
    # The key of RFC 7518 Appendix C, which a test of the key derivation writes out as a JWK's private value.
    alice = ec.derive_private_key(
        int.from_bytes(b64d("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo"), "big"), ec.SECP256R1()
    )
    assert digest_of(alice) in listed
    shipped = ec.generate_private_key(ec.SECP256R1())
    pem = shipped.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    scalar = shipped.private_numbers().private_value.to_bytes(32, "big")
    secret = os.urandom(32)
    in_source = b'KEY = "' + pem.replace(b"\n", b"\\n") + b'"\nd = "' + b64u(scalar).encode() + b'"\n'
    assert shipped_keys.digests(pem) == {digest_of(shipped)}
    assert digest_of(shipped) in shipped_keys.digests(in_source)
    assert {digest_of(secret), digest_of(scalar)} <= shipped_keys.digests(
        b"x = '" + secret.hex().encode() + b"'\n" + b'y = "' + scalar.hex().upper().encode() + b'"'
    )
    held = tmp_path / "shipped.txt"
    held.write_text(
        f"# a comment\n{digest_of(shipped).upper()} tests/some.key\n{digest_of(secret)} tests/some.secret\n"
    )
    monkeypatch.setattr(custody_module, "SHIPPED", held)
    assert custody_module.shipped_digests() == {digest_of(shipped), digest_of(secret)}
    custody = Custody(tmp_path / "data", os.urandom(32))
    custody.put("cantina-access", scalar)
    with pytest.raises(CustodyError, match="ships with the code"):
        custody.signing_key("cantina-access")
    custody.put("master", (1).to_bytes(4, "big") + secret)
    with pytest.raises(CustodyError, match="ships with the code"):
        custody.master()
    custody.make_signing_key("biblioteca-access")
    assert custody.signing_key("biblioteca-access") is not None
    with pytest.raises(ConfigError, match="ships with the code"):
        read_k0(k0_file(tmp_path / "secrets", content=secret), tmp_path / "data")
    # No list, or one that does not read: nothing would be refused, so nothing runs.
    monkeypatch.setattr(custody_module, "SHIPPED", tmp_path / "nowhere.txt")
    with pytest.raises(ConfigError, match="cannot be read"):
        Custody(tmp_path / "data", os.urandom(32))
    held.write_bytes("caf\u00e9".encode())
    monkeypatch.setattr(custody_module, "SHIPPED", held)
    with pytest.raises(ConfigError, match="cannot be read"):
        custody_module.shipped_digests()


def test_a_projection_opens_only_for_its_reader_and_its_session() -> None:
    """A verdict sealed to the key derived from a reader's secret and the session's id: the same secret for another
    session, another secret, a changed ciphertext, or the verifier without the secret, open nothing."""
    from cunho_verifier import projection

    secret, other = projection.new_secret(), projection.new_secret()
    public, kept = projection.reader(secret, "session-1")
    assert len(projection._raw(secret)) == 32 and len(projection._raw(public)) == 32  # noqa: SLF001
    assert projection.is_reader(secret, kept) and not projection.is_reader(other, kept)
    # What the session keeps is the SHA-256 of the secret's 32 bytes; and only the secret as it was given is the
    # reader's: not the same bytes written another way, not text that is no secret, not something that is no text.
    import hashlib

    assert kept == hashlib.sha256(b64d(secret)).hexdigest()
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(secret[-1])
    twin = secret[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last ^ 1]
    assert b64d(twin) == b64d(secret) and twin != secret, "the last character carries two bits nobody reads"
    for junk in (twin, secret + "=", secret + "\n", " " + secret, "", "short", "\ud800" * 43, None, 7, b"bytes"):
        assert projection.is_reader(junk, kept) is False  # type: ignore[arg-type]
    assert projection.reader(secret, "session-2")[0] != public, "a key of its own for every session"
    sealed = projection.seal(public, "session-1", b'{"outcome": "accepted"}')
    assert b"accepted" not in projection._raw(sealed)  # noqa: SLF001
    assert projection.unseal(secret, "session-1", sealed) == b'{"outcome": "accepted"}'
    assert projection.seal(public, "session-1", b"x") != projection.seal(public, "session-1", b"x")
    for wrong in (
        lambda: projection.unseal(other, "session-1", sealed),
        lambda: projection.unseal(secret, "session-2", sealed),
        lambda: projection.unseal(secret, "session-1", sealed[:-4] + "AAAA"),
        lambda: projection.unseal(secret, "session-1", "not base64 !"),
        lambda: projection.unseal("short", "session-1", sealed),
        lambda: projection.unseal("", "session-1", sealed),
        # Sealed for session 2 under the key of session 1 (as a store would hold it if rows were swapped).
        lambda: projection.unseal(secret, "session-1", projection.seal(public, "session-2", b"x")),
    ):
        with pytest.raises(projection.ProjectionError):
            wrong()


def test_a_session_with_a_reader_tells_nobody_else_anything(tmp_path: Path) -> None:
    """The session is read with the capability secret given once to whoever started it, and with nothing else:
    not its id, not the party's own key without it. Its verdict is in the store sealed to the reader, so that
    neither the database nor the verifier's own seal key opens it; the secret itself is nowhere in the store."""
    import cunho_verifier.app as module
    from cunho.keyring import Keyring
    from cunho.store import SqliteStore

    keyring = Keyring.ephemeral()
    sessions = module.Sessions(SqliteStore(tmp_path / "requests.db"), keyring, generation=3)
    session = sessions.new("party:cantina", 10, "cantina", door="api", reader=True)
    plain = sessions.new("party:cantina", 10, "cantina", door="api")
    assert len(session.secret) == 43 and plain.secret == "" and plain.reader == ""
    assert session.secret not in repr(session), "a session that is printed does not show its reader's secret"
    seen: list[str] = []

    def sign(made: Any) -> str:
        seen.append(made.secret)
        return "r"

    signed = sessions.new("party:cantina", 10, "cantina", sign=sign, reader=True)
    assert seen == [""] and signed.secret and signed.request == "r", "nor does the signing of its request see it"
    stored = b"".join(f.read_bytes() for f in tmp_path.glob("requests.db*"))
    assert session.secret.encode() not in stored and session.reader.encode() not in stored
    waiting = {"state": "waiting", "hints": 0, "ours": 0, "unlisted": 0}
    assert sessions.read(session.id, "cantina", session.secret) == waiting
    other = sessions.new("party:cantina", 10, "cantina", door="api", reader=True)
    for secret in (None, "", other.secret, session.reader, session.reader_hash):
        assert sessions.read(session.id, "cantina", secret) is None
    assert sessions.read(session.id, "biblioteca", session.secret) is None
    loaded = sessions.load(session.id)
    assert loaded is not None and loaded.secret == "" and loaded.reader == session.reader
    verdict = {"outcome": "accepted", "claims": {"student_status": "Ativo"}, "issuer": "https://issuer.test"}
    assert sessions.settle(loaded, verdict) is True
    row = sessions.store.get("verdict", session.id)
    assert isinstance(row, dict) and set(row) == {"party", "door", "till", "hash", "projection"}
    stored = b"".join(f.read_bytes() for f in tmp_path.glob("requests.db*"))
    # (That one of the party's sessions was accepted is in its usage count; what was shown, and by which
    # session, is not.)
    assert b"Ativo" not in stored and b"issuer.test" not in stored and session.secret.encode() not in stored
    for secret in (None, other.secret):
        assert sessions.read(session.id, "cantina", secret) is None
        assert sessions.acknowledge(session.id, "cantina", secret) is False
    # Another process over the same store, with the same seal key, reads it with the secret and only with it.
    elsewhere = module.Sessions(SqliteStore(tmp_path / "requests.db"), keyring, generation=3)
    assert elsewhere.read(session.id, "cantina", session.secret) == {"state": "done", "verdict": verdict}
    assert elsewhere.read(session.id, "cantina") is None
    assert elsewhere.acknowledge(session.id, "cantina", session.secret) is True
    assert sessions.read(session.id, "cantina", session.secret) is None
    # A session without a reader of its own reads as before, and its verdict is sealed under the row seal key.
    assert sessions.settle(plain, {"outcome": "refused", "code": "rule"}) is True
    assert sessions.read(plain.id, "cantina") == {"state": "done", "verdict": {"outcome": "refused", "code": "rule"}}


def test_a_sealed_row_opens_only_where_it_was_written(tmp_path: Path) -> None:
    """What is sealed in a row is bound to that row's id and to its clear fields (time, party, door, key id): moved
    into another row, or beside another party, or read under another generation of the seal key, it does not open."""
    import cunho_verifier.app as module
    from cunho.keyring import Keyring

    keyring = Keyring.ephemeral()
    sessions = module.Sessions(None, keyring, generation=1)
    first = sessions.new("a", party="cantina", door="api")
    second = sessions.new("a", party="cantina", door="api")
    one, two = (sessions.store.get("session", session.id) for session in (first, second))
    assert isinstance(one, dict) and isinstance(two, dict) and one["kid"] == 1
    changes = [
        one | {"sealed": two["sealed"]},
        one | {"party": "biblioteca"},
        one | {"door": "till"},
        one | {"created": one["created"] + 1},
        one | {"kid": 2},
        {name: value for name, value in one.items() if name != "kid"},
    ]
    for changed in changes:
        sessions.store.put("session", first.id, changed, 600)
        assert sessions.load(first.id) is None
    sessions.store.put("session", first.id, one, 600)
    assert sessions.load(first.id) is not None
    # The same rows under the seal key of another master secret.
    assert module.Sessions(sessions.store, Keyring.ephemeral(), generation=1).load(first.id) is None
    # And under the same seal key said to be of another generation: a row names the generation it was sealed in.
    assert module.Sessions(sessions.store, keyring, generation=2).load(first.id) is None
    assert module.Sessions(sessions.store, keyring, generation=1).load(first.id) is not None
    # A verdict moved to another session's row, or beside another party.
    sessions.settle(first, {"outcome": "accepted", "claims": {}})
    sessions.settle(second, {"outcome": "refused", "code": "rule"})
    a, b = sessions.store.get("verdict", first.id), sessions.store.get("verdict", second.id)
    assert isinstance(a, dict) and isinstance(b, dict)
    sessions.store.put("verdict", first.id, a | {"sealed": b["sealed"]}, 60)
    assert sessions.read(first.id, "cantina") is None
    sessions.store.put("verdict", first.id, a | {"party": "biblioteca"}, 60)
    assert sessions.read(first.id, "biblioteca") is None
