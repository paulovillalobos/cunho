"""The fourth review of the deployment scripts (review-ops-4.md): the procedures the guide had the operator type are
scripts now, run here as the node and the second host run them (through their shebang, as a user, not root; on
Linux and on a Mac). M1 (Docker's packages), L1 (the yearly closing), L2 (the monthly deletion), L3, L4, L5 (the
fetch), L6, L7, L9, L10, I1, I2, I7, I8; and the guide's own shell blocks."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

from cunho_verifier import applied as sets
from cunho_verifier import cli
from cunho_verifier.custody import Custody
from tests.test_deploy_ops import retention, stamp, watch
from tests.test_deploy_pilot import (
    PILOT,
    ROOT,
    host,
    host_files,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    node_environ,
    node_with_secrets,
    pinned,
    released,
    restore_env,
    run,
    second_host,
    stand_ins,
    tag_repo,
    vouch,
)

GUIDE = ROOT / "docs" / "VERIFIER-OPERATIONS.md"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def node_env(tmp_path: Path, **more: str) -> tuple[dict[str, str], Path]:
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    assert cli.main(["init"], io.StringIO(), node_environ(node)) == 0
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    (node / "release").write_text("current=v1\nprevious=\n")
    return stand_ins(tmp_path, node) | {"PILOT_SRC": str(tag_repo(tmp_path))} | more, node


# --- The bootstrap: one script, its digest in the operator's offline record (never in the guide) ------------------


def test_the_digest_to_record_comes_from_the_signed_tag_never_from_the_guide(tmp_path: Path) -> None:
    """M2 (fifth review): a digest printed in the guide is read from the repository it is there to check."""
    src = tag_repo(tmp_path)
    said = run([str(src / "deploy" / "pilot" / "deploy.sh"), "bootstrap-digest", "v1"],
               {"PATH": os.environ["PATH"], "HOME": str(tmp_path)})  # fmt: skip
    assert f"bootstrap.sh of v1: sha256 {sha256(PILOT / 'bootstrap.sh')}" in said.stdout
    assert "offline record" in said.stdout
    guide = GUIDE.read_text()
    assert not re.search(r"bootstrap[^\n]*[0-9a-f]{64}", guide), "no digest of bootstrap.sh in the guide"
    assert guide.count("must equal the digest in your offline record") >= 2  # the node, the second host
    assert "deploy/pilot/deploy.sh bootstrap-digest <tag>" in guide and guide.count("bash /root/bootstrap.sh ") >= 3


def test_the_bootstrap_checks_kind_name_and_key_with_real_gpg(tmp_path: Path) -> None:
    home = Path(tempfile.mkdtemp(prefix="g", dir="/tmp"))  # (a short path: gpg-agent's socket must fit)
    try:
        env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(home), "HOME": str(tmp_path)}
        home.chmod(0o700)

        def gpg(*args: str) -> str:
            return subprocess.run(["gpg", "--batch", "--quiet", *args], env=env, capture_output=True, text=True,
                                  check=True).stdout  # fmt: skip

        fingerprints = []
        for who in ("Release <release@pilot.test>", "Other <other@pilot.test>"):
            gpg("--passphrase", "", "--quick-gen-key", who, "ed25519", "sign", "never")
            listed = gpg("--with-colons", "--fingerprint", who.split("<")[1].rstrip(">"))
            fingerprints.append(next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:")))
        release, other = fingerprints
        origin = tmp_path / "origin"
        git = ["git", "-C", str(origin), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "gpg.program=gpg"]
        subprocess.run(["git", "init", "-q", str(origin)], env=env, check=True)
        # A third key, gone from the keyring once it signed: a signature nobody here can check.
        gpg("--passphrase", "", "--quick-gen-key", "Gone <gone@pilot.test>", "ed25519", "sign", "never")
        listed = gpg("--with-colons", "--fingerprint", "gone@pilot.test")
        gone = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
        for name, key in (("v1", release), ("v2", release), ("v3", other), ("v5", gone)):
            (origin / "file").write_text(name)
            subprocess.run([*git, "add", "file"], env=env, check=True)
            subprocess.run([*git, "commit", "-q", "--no-gpg-sign", "-m", name], env=env, check=True)
            subprocess.run([*git, "-c", f"user.signingkey={key}", "tag", "-s", "-m", name, name], env=env, check=True)
        subprocess.run([*git, "tag", "v4"], env=env, check=True)  # lightweight
        gpg("--yes", "--delete-secret-and-public-keys", gone)
        clone = tmp_path / "clone"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(origin), str(clone)], env=env, check=True)
        pinned = tmp_path / "release-key.fpr"
        pinned.write_text(release.lower() + "\n")
        env["BOOTSTRAP_FPR"] = str(pinned)

        def boot(tag: str, *more: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([str(PILOT / "bootstrap.sh"), str(clone), tag, *more], env=env,
                                  capture_output=True, text=True)  # fmt: skip

        good = boot("v1")
        assert good.returncode == 0 and "verified: v1" in good.stdout, good.stderr
        assert (clone / "file").read_text() == "v1"
        assert "not signed by the release key" in boot("v3").stderr
        assert "not an annotated tag" in boot("v4").stderr
        unknown = boot("v5")  # (git verify-tag fails: said, not a silent end)
        assert unknown.returncode == 1 and "no good signature by a key in force" in unknown.stderr
        # A file of its own in the tree: refused after the checkout, never "verified".
        (clone / "planted.sh").write_text("echo planted\n")
        dirty = boot("v1")
        assert dirty.returncode == 1 and "changes or files of its own" in dirty.stderr
        assert "verified" not in dirty.stdout
        (clone / "planted.sh").unlink()
        v1_object = subprocess.run(["git", "-C", str(clone), "rev-parse", "refs/tags/v1"], env=env,
                                   capture_output=True, text=True).stdout.strip()  # fmt: skip
        subprocess.run(["git", "-C", str(clone), "update-ref", "refs/tags/v2", v1_object], env=env, check=True)
        refused = boot("v2")
        assert refused.returncode == 1 and "is the signed tag 'v1'" in refused.stderr
        assert (clone / "file").read_text() == "v1", "nothing checked out on a refusal"
        # Final attack L10: a fetch takes the asked tag as the repository holds it, over a local one of that name (a
        # tag planted early never blocks the real release), and checks it as any other: the real v2 is verified.
        fetched = boot("v2", "fetch")
        assert fetched.returncode == 0 and "verified: v2" in fetched.stdout, fetched.stderr
        assert (clone / "file").read_text() == "v2"
        # A repository that serves another key's tag under the name: fetched, and refused by its signature.
        subprocess.run(["git", "-C", str(origin), "tag", "-d", "v3"], env=env, check=True, capture_output=True)
        subprocess.run([*git, "-c", f"user.signingkey={other}", "tag", "-s", "-m", "v6", "v6"], env=env, check=True)
        assert "not signed by the release key" in boot("v6", "fetch").stderr
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


# --- L4, I3: a release that fails before the switch; the rollback names `deploy host` -----------------------------


def test_a_release_that_fails_before_the_switch_says_there_is_nothing_to_roll_back(tmp_path: Path) -> None:
    env, node = node_env(tmp_path)
    (node / "release").write_text("current=v0\nprevious=\n")
    # The host files cannot be installed (a read-only /etc/systemd/system stands for any failure there).
    systemd = Path(env["PILOT_HOST_ROOT"]) / "etc" / "systemd"
    systemd.mkdir(parents=True)
    (systemd / "system").write_text("not a folder")
    failed = run([str(released(env) / "deploy.sh"), "release", "v1"], env, 1)
    assert "Nothing was switched: v0 still runs, and there is nothing to roll back" in failed.stderr
    assert "deploy.sh rollback" not in failed.stderr and "deploy/pilot/deploy.sh host" in failed.stderr
    assert "checkout --detach refs/tags/v0" in failed.stderr
    # Trial 1, finding 24: no backslash and line end printed in the middle of a sentence or a command.
    assert "\\\n" not in failed.stderr and "and the host's scripts" in failed.stderr
    assert "-c advice.detachedHead=false checkout" in failed.stderr
    assert (node / "release").read_text() == "current=v0\nprevious=\n"


# --- L5: the fetch, one file, digests on both sides, nothing left behind --------------------------------------------


def packed(tmp_path: Path, second: Path, *more: str, df: str | None = None) -> tuple[Path, str]:
    """fetch.sh pack on the second host (as a user: FETCH_HOME stands for the account's home); the file, and the
    sha256 it printed."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {"PATH": os.environ["PATH"], "FETCH_HOME": str(home), "FETCH_FREE_FLOOR": "0"}
    if df is not None:
        bin_ = tmp_path / "dfbin"
        bin_.mkdir(exist_ok=True)
        (bin_ / "df").write_text(f"#!/usr/bin/env bash\n{df}\n")
        (bin_ / "df").chmod(0o755)
        env["PATH"] = f"{bin_}:{env['PATH']}"
        return home, run([str(PILOT / "fetch.sh"), "pack", "operator", *more, str(second)], env, 1).stderr
    said = run([str(PILOT / "fetch.sh"), "pack", "operator", *more, str(second)], env).stdout
    digest = re.search(r"^sha256 ([0-9a-f]{64})$", said, re.M)
    assert digest, said
    return home / "fetch.tar", digest.group(1)


def get(given: Path, digest: str, folder: Path, code: int = 0) -> subprocess.CompletedProcess[str]:
    return run([str(PILOT / "fetch.sh"), "get", "--local", str(given), digest, str(folder)],
               {"PATH": os.environ["PATH"], "FETCH_FREE_FLOOR": "0"}, code)  # fmt: skip


def test_the_fetch_goes_through_the_operator_and_brings_archives_seals_and_log(tmp_path: Path) -> None:
    """M1 (fifth review): the node never logs in to the second host; the operator carries one file and its sha256."""
    second, k0, old, _ = made_backup(tmp_path)
    (second / "operator.log").write_text((old / "data" / "operator.log").read_text())
    (second / "operator-2025.log").write_text("2025-12-31T23:00:00Z note: the year before\n")
    tar, digest = packed(tmp_path, second)
    assert sha256(tar) == digest and (tar.stat().st_mode & 0o777) == 0o600
    script = (PILOT / "fetch.sh").read_text()
    assert "ssh -T" not in script and "scp -q" not in script, "the node runs no ssh client to the second host"
    folder = tmp_path / "backups"
    carried = tmp_path / "fetch.tar"  # what the operator's scp -3 put on the node
    shutil.copy(tar, carried)
    got = get(carried, digest, folder)
    assert not carried.exists(), "the copy is removed once taken"
    real = next((second / "backups").glob("backup-*.tar.gz"))
    names = sorted(path.name for path in folder.iterdir())
    assert names == sorted([real.name, f"{real.name}.seal", "operator.log", "operator-2025.log"]), got.stdout
    assert (folder / real.name).read_bytes() == real.read_bytes()
    # The restore takes the log copy from the folder, the closed year first.
    env_restore, node = restore_env(tmp_path, k0)
    (node / "restore" / "done" / "10-timers").touch()  # (it installs into /usr/local; install.sh's own)
    first = run([str(released(env_restore) / "restore.sh"), str(folder), "v1"], env_restore, 3)
    assert "the log copy: operator-2025.log operator.log from" in first.stdout
    copy = (node / "restore" / "operator.log.second").read_text()
    assert copy.startswith("2025-12-31T23:00:00Z note: the year before\n") and copy.endswith(
        (old / "data" / "operator.log").read_text()
    )
    # A digest that is not the file's: refused, nothing unpacked, the copy removed all the same.
    shutil.copy(tar, carried)
    refused = get(carried, "0" * 64, tmp_path / "other", 1)
    assert "changed on the way" in refused.stderr and not (tmp_path / "other").exists() and not carried.exists()
    # Trial 1, finding 30: a mistyped sha256, or a folder already there, removes the copy too.
    for wanted, place, said, code in (("abc", tmp_path / "x1", "64 hex digits", 2),
                                      (digest, folder, "is there already", 1)):  # fmt: skip
        shutil.copy(tar, carried)
        mistyped = run([str(PILOT / "fetch.sh"), "get", "--local", str(carried), wanted, str(place)],
                       {"PATH": os.environ["PATH"], "FETCH_FREE_FLOOR": "0"}, code)  # fmt: skip
        assert said in mistyped.stderr and "removed" in mistyped.stderr and not carried.exists(), mistyped.stderr


def test_pack_takes_the_newest_of_all_and_checks_the_room_first(tmp_path: Path) -> None:
    """L5, L6: --newest saw the last 8 days only (and then took a seal); a pack could fill the second host."""
    second, _, _, _ = made_backup(tmp_path)
    real = next((second / "backups").glob("backup-*.tar.gz"))
    for path in (real, Path(f"{real}.seal")):
        os.utime(path, (time.time() - 40 * 86400,) * 2)
    tar, digest = packed(tmp_path, second, "--newest", "--no-log")
    folder = tmp_path / "newest"
    get(tar, digest, folder)
    assert sorted(path.name for path in folder.iterdir()) == sorted([real.name, f"{real.name}.seal"])
    _, said = packed(tmp_path, second, "--newest", df="printf 'Filesystem 1024-blocks Used Available\\nx 100 99 1\\n'")
    assert "has not room" in said and not (tmp_path / "home" / "fetch.tar").exists()


def evil_tar(path: Path, first: tarfile.TarInfo, first_body: bytes = b"", pad: int = 0) -> None:
    """The second host's root's fetch.tar: one bad member first, then (pad) many good ones, the kind that made an
    early-exiting grep kill the listing with SIGPIPE, and pipefail take that for 'nothing found'."""
    with tarfile.open(path, "w") as archive:
        archive.addfile(first, io.BytesIO(first_body) if first.isreg() else None)
        for _ in range(pad):
            info = tarfile.TarInfo("operator.log")
            archive.addfile(info, io.BytesIO(b""))
        good = tarfile.TarInfo("backup-2026-01-01T000000Z.tar.gz")
        archive.addfile(good, io.BytesIO(b""))


def test_a_fetch_holding_a_link_a_device_an_escape_or_a_name_twice_is_refused_whole(tmp_path: Path) -> None:
    """L1 (fifth review, PROVEN with bsdtar): a symlink or an escape-sequence name first, then 100 000 members,
    passed both piped checks. Read whole by tarfile now, before one byte is written."""
    link = tarfile.TarInfo("backup-2026-01-02T000000Z.tar.gz")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
    hard = tarfile.TarInfo("backup-2026-01-03T000000Z.tar.gz")
    hard.type, hard.linkname = tarfile.LNKTYPE, "operator.log"
    fifo = tarfile.TarInfo("operator.log")
    fifo.type = tarfile.FIFOTYPE
    escape = tarfile.TarInfo("operator.log\x1b]52;c;cm0gLXJmIC8=\x07")
    escape.size = 1
    for case, (first, body) in enumerate(((link, b""), (hard, b""), (fifo, b""), (escape, b"x"))):
        given = tmp_path / f"evil{case}.tar"
        evil_tar(given, first, body, pad=100_000 if case in (0, 3) else 0)
        folder = tmp_path / f"out{case}"
        refused = get(given, sha256(given), folder, 1)
        assert "refused" in refused.stderr, (case, refused.stderr)
        assert "\x1b" not in refused.stderr and "\x07" not in refused.stderr
        assert not folder.exists() and not given.exists(), "nothing written; the copy removed"
    # The same good name twice: the second would replace what was checked.
    twice = tmp_path / "twice.tar"
    with tarfile.open(twice, "w") as archive:
        for body in (b"a", b"b"):
            info = tarfile.TarInfo("backup-2026-01-01T000000Z.tar.gz")
            info.size = 1
            archive.addfile(info, io.BytesIO(body))
    assert "twice" in get(twice, sha256(twice), tmp_path / "out-twice", 1).stderr


# --- L2: the monthly deletion -----------------------------------------------------------------------------------


def test_the_monthly_deletion_deletes_what_is_past_its_days_and_nothing_else(tmp_path: Path) -> None:
    backups = tmp_path / "received" / "backups"
    backups.mkdir(parents=True)
    old_time = time.time() - 400 * 86400
    names = {}
    for name, age in (("backup-2025-01-01T000000Z.tar.gz", old_time), ("backup-2026-11-24T000000Z.tar.gz", None)):
        for file in (name, f"{name}.seal"):
            (backups / file).write_text("x")
            if age:
                os.utime(backups / file, (age, age))
            names[file] = age
    (backups / "notes.txt").write_text("x")
    os.utime(backups / "notes.txt", (old_time, old_time))
    vouch(tmp_path / "received")
    # (Since the re-attack's M2 nothing goes without the operator's pin: here of the newest archive.)
    env = {"PATH": os.environ["PATH"]} | pinned(tmp_path / "received", tmp_path / "backup-pin")
    script = [str(PILOT / "backups-expire.sh"), "365"]
    listed = run([*script, str(tmp_path / "received")], env)
    assert "would delete (2 files" in listed.stdout and "backup-2025-01-01T000000Z.tar.gz.seal" in listed.stdout
    assert len(list(backups.iterdir())) == 5, "a listing deletes nothing"
    # A file that cannot be deleted is said, and the run fails (a folder it may not write stands for chattr +i).
    backups.chmod(0o500)
    try:
        stuck = run([*script, "--delete", str(tmp_path / "received")], env, 1)
        assert "NOT deleted" in stuck.stderr and "2 of 2 files are still there" in stuck.stderr
    finally:
        backups.chmod(0o700)
    done = run([*script, "--delete", str(tmp_path / "received")], env)
    assert "deleted 2 files" in done.stdout
    assert sorted(path.name for path in backups.iterdir()) == [
        "backup-2026-11-24T000000Z.tar.gz", "backup-2026-11-24T000000Z.tar.gz.seal", "notes.txt"]  # fmt: skip
    guide = GUIDE.read_text()
    assert "-exec chattr -i {} +" not in guide and "cunho-backups-expire <days> --delete" in guide


# --- L1, L3: the yearly closing, both sides --------------------------------------------------------------------


LAST_YEAR = str(int(time.strftime("%Y", time.gmtime())) - 1)


def test_the_yearly_closing_runs_on_both_hosts_and_loses_no_line(tmp_path: Path) -> None:
    """L1 (fourth), L2 and L3 (fifth review): the docker stand-in reads its stdin as the real client does, so a loop
    that let `verifier` read the lines meant for its next turn would carry one line of three."""
    env, node = node_env(tmp_path)
    state = Path(env["PILOT_HOST_ROOT"]) / "var" / "lib" / "cunho-timers"
    state.mkdir(parents=True)
    log = node / "data" / "operator.log"
    copied = log.read_text()
    # The last copy sent what was there; three lines came after it, before the move.
    (state / "log.offset").write_text(f"{len(copied.encode())} {hashlib.sha256(copied.encode()).hexdigest()}\n")
    after = [f"{LAST_YEAR}-12-31T23:59:5{n}Z till revoke: 000000000000000{n}; generation {9 + n}" for n in (1, 2, 3)]
    with log.open("a") as file:
        file.write("".join(f"{line}\n" for line in after))
    close = [str(released(env) / "deploy.sh"), "year-close", LAST_YEAR]
    assert "is not the year that ended" in run([*close[:-1], "2099"], env, 1).stderr
    first = run(close, env, 3)
    assert f"/usr/local/sbin/cunho-year-close {LAST_YEAR}" in first.stderr
    assert "carried over into the new log: 3 lines" in first.stdout
    assert (node / "data" / f"operator-{LAST_YEAR}.log").exists() and not (state / "log.offset").exists()
    new = log.read_text()
    for line in after:
        assert f"carried over from the log of {LAST_YEAR}: {line}" in new, new
    calls = (tmp_path / "stub.log").read_text()
    assert calls.index("systemctl stop cunho-log-copy.timer") < calls.index("systemctl start cunho-log-copy.service")
    assert "systemctl start cunho-log-copy.timer" not in calls, "the copy waits for the second host"
    # Run again before the second host has closed: nothing is done twice (no line carried again).
    run(close, env, 3)
    assert log.read_text() == new
    # The second host's side.
    received = tmp_path / "received"
    received.mkdir()
    (received / "operator.log").write_text(copied)
    closed = run([str(PILOT / "year-close.sh"), LAST_YEAR, str(received)], {"PATH": os.environ["PATH"]})
    assert "closed:" in closed.stdout and (received / f"operator-{LAST_YEAR}.log").read_text() == copied
    assert not (received / "operator.log").exists()
    # Trial 1, finding 28: the receiver's lock, made here where there was none, is the folder owner's and 600.
    made = (received / "receive-log.lock").stat()
    assert made.st_uid == received.stat().st_uid and (made.st_mode & 0o777) == 0o600
    assert "there already" in run([str(PILOT / "year-close.sh"), LAST_YEAR, str(received)],
                                  {"PATH": os.environ["PATH"]}, 1).stderr  # fmt: skip
    (state / f"year-{LAST_YEAR}.second").touch()
    done = run(close, env)
    assert f"year-close {LAST_YEAR}: done" in done.stdout and f"operator log of {LAST_YEAR} closed" in log.read_text()
    assert "systemctl start cunho-log-copy.timer" in (tmp_path / "stub.log").read_text()
    assert "closed already" in run(close, env, 1).stderr
    guide = GUIDE.read_text()
    assert "$(cat /var/lib/cunho-timers/log.offset)" not in guide and "deploy year-close <year>" in guide


def test_a_year_close_cut_short_after_the_rename_goes_on(tmp_path: Path) -> None:
    """L3 (fifth review): a run that failed after the rename stopped at "there already" for ever."""
    env, node = node_env(tmp_path)
    state = Path(env["PILOT_HOST_ROOT"]) / "var" / "lib" / "cunho-timers"
    state.mkdir(parents=True)
    log = node / "data" / "operator.log"
    (state / "log.offset").write_text(f"{len(log.read_bytes())} x\n")
    # As a run cut short leaves it: copied, the log moved, nothing marked after that.
    (state / f"year-{LAST_YEAR}.copied").touch()
    log.rename(node / "data" / f"operator-{LAST_YEAR}.log")
    again = run([str(released(env) / "deploy.sh"), "year-close", LAST_YEAR], env, 3)
    assert "there already" not in again.stderr and f"cunho-year-close {LAST_YEAR}" in again.stderr
    assert (state / f"year-{LAST_YEAR}.renamed").exists() and (state / f"year-{LAST_YEAR}.reset").exists()


def test_a_revocation_of_a_closed_year_stays_one_after_a_put_back(tmp_path: Path) -> None:
    """M3 and L10 (fifth review): a till revoked in December, the year closed, a set kept before that put back: the
    till worked again, and the generation went back."""
    env, node = node_env(tmp_path)
    (node / "release").write_text("current=v0\nprevious=\n")
    environ = node_environ(node)
    custody = Custody.open(node / "data", node / "secrets" / "k0")
    applied, _ = sets.read_set(node / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": "x"} for n in (1, 2)]
    sets.write_set(node / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)  # keeps the set with both tills
    assert cli.main(["till", "revoke", f"{2:016x}"], io.StringIO(), environ) == 0
    state = Path(env["PILOT_HOST_ROOT"]) / "var" / "lib" / "cunho-timers"
    state.mkdir(parents=True, exist_ok=True)
    log = node / "data" / "operator.log"
    (state / "log.offset").write_text(f"{len(log.read_bytes())} x\n")  # copied whole: nothing carried
    close = [str(released(env) / "deploy.sh"), "year-close", LAST_YEAR]
    run(close, env, 3)
    (state / f"year-{LAST_YEAR}.second").touch()
    run(close, env)
    assert "till revoke" not in log.read_text(), "the revocation is in the closed file only"
    before = json.loads((node / "data" / "applied.json").read_text())["generation"]
    put = run([str(released(env) / "deploy.sh"), "put-back", "v1"], env)
    assert f"- till {2:016x} (revoked before)" in put.stdout
    applied_now = json.loads((node / "data" / "applied.json").read_text())
    assert [till["id"] for till in applied_now["tills"]] == [f"{1:016x}"], "the till stays revoked"
    assert applied_now["generation"] > before, "the generation never goes back"


def test_revoke_again_reads_carried_lines_and_raises_the_generation_when_asked(tmp_path: Path) -> None:
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    environ = node_environ(node)
    assert cli.main(["init"], io.StringIO(), environ) == 0
    custody = Custody.open(node / "data", node / "secrets" / "k0")
    applied, _ = sets.read_set(node / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": "x"} for n in (1, 2)]
    sets.write_set(node / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    with (node / "data" / "operator.log").open("a") as file:
        file.write(f"2026-01-01T00:00:00Z note: carried over from the log of 2025: 2025-12-31T23:00:00Z till revoke: "
                   f"{1:016x}; generation 9\n")  # fmt: skip
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "--above", "20"], out, environ) == 0
    applied_now = json.loads((node / "data" / "applied.json").read_text())
    assert [till["id"] for till in applied_now["tills"]] == [f"{2:016x}"] and applied_now["generation"] == 21
    # Nothing to revoke, and the generation asked for is passed already: nothing written.
    assert cli.main(["till", "revoke-again", "--above", "5"], io.StringIO(), environ) == 0
    assert json.loads((node / "data" / "applied.json").read_text())["generation"] == 21
    assert cli.main(["till", "revoke-again", "--above", "30"], io.StringIO(), environ) == 0
    assert json.loads((node / "data" / "applied.json").read_text())["generation"] == 31


def test_a_seal_replayed_beside_other_bytes_is_refused_before_they_are_read(tmp_path: Path) -> None:
    """I6 (fifth review): the archive was decompressed before its digest was compared (a gzip bomb cost CPU)."""
    key = os.urandom(32)
    stamp_ = "2026-01-01T000000Z"
    seal = cli.seal_of(key, stamp_, hashlib.sha256(b"the real archive").hexdigest())
    bomb = io.BytesIO(b"\x1f\x8b\x08\x00" + os.urandom(64))
    try:
        cli.read_sealed(bomb, seal, key, time.time())
    except cli.CommandError as exc:
        assert "sha256 differs" in str(exc)
    else:
        raise AssertionError("taken")


def test_the_retention_watch_counts_from_the_yearly_closing(tmp_path: Path) -> None:
    """L3: after the closing the new copy has no log-retention line yet, and the watch counted from its first run."""
    command, received, state, record = watch(tmp_path)
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json")}
    state.mkdir()
    (state / "first-run").write_text(str(int(time.time()) - 200 * 86400))
    (state / "second-retention.last").write_text(str(int(time.time())))  # this host's own retention runs
    (received / "operator-2026.log").write_text(f"{stamp(3600)} log-retention: technical logs older than 31 days\n")
    (received / "operator.log").write_text(f"{stamp(60)} note: operator log of 2026 closed\n")
    told = lambda: record.read_text() if record.exists() else ""  # noqa: E731  (backup_pin_old comes too: no pin)
    subprocess.run(command, env=env, check=True)
    assert "log_retention_missing" not in told(), "the closing was minutes ago"
    (received / "operator-2026.log").unlink()
    subprocess.run(command, env=env, check=True)
    assert "log_retention_missing" in told(), "without a closing, the first run months ago counts"


# --- M1, L7: what the updates do not do, said by host-check; docker-update ------------------------------------------


def test_host_check_says_what_the_automatic_updates_leave(tmp_path: Path) -> None:
    good = host(tmp_path)
    assert good.returncode == 0 and "holds      updates: Docker Engine, containerd and runc are current" in good.stdout
    docker = host(
        tmp_path, files=None, **{"apt-get": "echo 'Inst docker-ce [5:27.0.1-1] (5:27.0.3-1 Docker CE:noble [amd64])'"}
    )
    assert docker.returncode == 1 and "Docker's packages wait: docker-ce 5:27.0.3-1" in docker.stdout
    kept = host(
        tmp_path,
        files=None,
        **{"apt-get": "printf 'The following packages have been kept back:\\n  openssh-server\\n'"},
    )
    assert kept.returncode == 1 and "held back: openssh-server" in kept.stdout
    prompt = host(
        tmp_path,
        files=None,
        **{"unattended-upgrade": "echo 'openssh-server has conffile prompt and needs to be upgraded manually'"},
    )  # noqa: E501
    assert prompt.returncode == 1 and "conffile prompt" in prompt.stdout
    # Trial 1, finding 1: unattended-upgrades 2.9.1 prints its (empty) list on every dry run; empty is none.
    empty = host(
        tmp_path, files=None, **{"unattended-upgrade": "echo 'Packages blacklist due to conffile prompts: []'"}
    )
    assert empty.returncode == 0 and "holds      updates: no package waits on a conffile prompt" in empty.stdout
    named = host(
        tmp_path,
        files=None,
        **{"unattended-upgrade": "echo \"Packages blacklist due to conffile prompts: ['openssh-server']\""},
    )
    assert named.returncode == 1 and "openssh-server" in named.stdout
    second = host(tmp_path, "second-host", files=None, **{
        "apt-get": "echo 'Inst docker-ce [5:27.0.1-1] (5:27.0.3-1 Docker CE:noble [amd64])'"})  # fmt: skip
    assert "Docker's packages" not in second.stdout, "the second host runs no Docker"


def test_docker_update_shows_then_applies_in_an_announced_restart(tmp_path: Path) -> None:
    env, node = node_env(tmp_path)
    bin_ = Path(env["PATH"].split(":")[0])
    (bin_ / "apt-get").write_text(
        '#!/usr/bin/env bash\nprintf "apt-get %s\\n" "$*" >> "$STUB_LOG"\n'
        'if [[ "$1" == -s ]]; then echo "Inst containerd.io [1.7.20-1] (1.7.22-1 Docker CE:noble [amd64])"; fi\n'
    )
    (bin_ / "apt-get").chmod(0o755)
    egress = Path(env["PILOT_HOST_ROOT"]) / "usr" / "local" / "sbin" / "cunho-egress"
    egress.parent.mkdir(parents=True)
    egress.write_text('#!/usr/bin/env bash\necho "egress put back" >> "$STUB_LOG"\n')
    egress.chmod(0o755)
    shown = run([str(released(env) / "deploy.sh"), "docker-update"], env)
    assert "containerd.io 1.7.20-1 -> 1.7.22-1" in shown.stdout and "docker-update apply" in shown.stdout
    assert "install -y" not in (tmp_path / "stub.log").read_text()
    applied = run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env)
    assert "docker-update: done" in applied.stdout
    calls = (tmp_path / "stub.log").read_text()
    order = [calls.index(word) for word in ("--download-only", "systemctl stop cunho-backup.timer",
                                            " stop pilot-verifier", "force-confold install --only-upgrade",
                                            "egress put back",
                                            "the deploy mark is there as it starts")]  # fmt: skip
    assert order == sorted(order), calls
    for unit in ("cunho-backup.timer", "cunho-backup.path", "cunho-log-copy.timer"):
        assert f"systemctl start {unit}\n" in calls, "the timers again"
        assert calls.index(f"systemctl start {unit}\n") < calls.rindex(f"systemctl is-active --quiet {unit}"), "read"


def test_docker_update_waits_for_a_running_backup_and_starts_the_one_it_cancelled(tmp_path: Path) -> None:
    """L7 (review 7): a oneshot that runs is `activating`, which is-active does not count, so the wait broke at once;
    and the backup waiting its ten minutes was cancelled for good. The stand-in answers as systemd does."""
    env, node = node_env(tmp_path, DEPLOY_WAIT_STEP="0")
    bin_ = Path(env["PATH"].split(":")[0])
    (bin_ / "apt-get").write_text(
        '#!/usr/bin/env bash\nprintf "apt-get %s\\n" "$*" >> "$STUB_LOG"\n'
        'if [[ "$1" == -s ]]; then echo "Inst containerd.io [1.7.20-1] (1.7.22-1 Docker CE:noble [amd64])"; fi\n'
    )
    (bin_ / "apt-get").chmod(0o755)
    egress = Path(env["PILOT_HOST_ROOT"]) / "usr" / "local" / "sbin" / "cunho-egress"
    egress.parent.mkdir(parents=True)
    egress.write_text("#!/usr/bin/env bash\n")
    egress.chmod(0o755)
    (tmp_path / "state-cunho-backup.service").write_text("3")  # a backup runs for three more looks
    (tmp_path / "state-cunho-backup-soon.service").write_text("1")  # one waits its ten minutes
    run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env)
    calls = (tmp_path / "stub.log").read_text()
    looks = calls.count("systemctl show -p ActiveState --value cunho-backup.service")
    assert looks >= 4, calls
    last_look = calls.rindex("systemctl show -p ActiveState --value cunho-backup.service")
    assert last_look < calls.index(" stop pilot-verifier"), "the verifier is stopped only after the backup ended"
    started_again = calls.index("systemctl start --no-block cunho-backup.service")
    assert calls.index("the deploy mark is there as it starts") < started_again


def test_docker_update_that_cannot_download_stops_nothing_and_one_that_fails_starts_the_verifier_again(
    tmp_path: Path,
) -> None:
    """L4 (fifth review): the verifier was stopped before apt could fail for ordinary reasons (the dpkg lock)."""
    env, node = node_env(tmp_path)
    bin_ = Path(env["PATH"].split(":")[0])
    egress = Path(env["PILOT_HOST_ROOT"]) / "usr" / "local" / "sbin" / "cunho-egress"
    egress.parent.mkdir(parents=True)
    egress.write_text("#!/usr/bin/env bash\n")
    egress.chmod(0o755)

    def apt(fail_on: str) -> None:
        (bin_ / "apt-get").write_text(
            '#!/usr/bin/env bash\nprintf "apt-get %s\\n" "$*" >> "$STUB_LOG"\n'
            'if [[ "$1" == -s ]]; then\n'
            '  echo "Inst containerd.io [1.7.20-1] (1.7.22-1 Docker CE:noble [amd64])"; exit 0\nfi\n'
            'case " $* " in *" --download-only "*) [[ ' + repr(fail_on) + " == download ]] && exit 100;; "
            '*" --only-upgrade "*) [[ ' + repr(fail_on) + " == install ]] && exit 100;; esac; exit 0\n"
        )
        (bin_ / "apt-get").chmod(0o755)

    apt("download")  # the lock held for ten minutes, or a mirror that does not answer
    refused = run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env, 1)
    assert "nothing was stopped or changed" in refused.stderr
    assert " stop pilot-verifier" not in (tmp_path / "stub.log").read_text()
    apt("install")  # downloaded, then the install itself fails
    (tmp_path / "stub.log").write_text("")
    apt_failed = run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env, 1)
    assert "the verifier runs again on the packages that were there" in apt_failed.stderr
    calls = (tmp_path / "stub.log").read_text()
    assert calls.index(" stop pilot-verifier") < calls.index("the deploy mark is there as it starts")
    assert all(f"systemctl start {unit}\n" in calls for unit in ("cunho-backup.timer", "cunho-log-copy.timer"))
    # Review 11 L5: the egress rules are put back before the verifier starts again; when they cannot be, it does not.
    egress.write_text("#!/usr/bin/env bash\nexit 1\n")
    (tmp_path / "stub.log").write_text("")
    no_rules = run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env, 1)
    assert "the firewall rules could not be put back: the verifier is NOT started" in no_rules.stderr
    assert " up -d" not in (tmp_path / "stub.log").read_text()
    egress.write_text("#!/usr/bin/env bash\n")


def test_docker_update_says_a_held_timer_that_did_not_start_again(tmp_path: Path) -> None:
    """Review 11 L5: the timers and the path unit have no OnFailure= of their own; started again in the exit, a unit
    that did not come back was said nowhere. Now its state is read, it is named with the command, and the exit is 1."""
    env, node = node_env(tmp_path, DEPLOY_WAIT_STEP="0")
    bin_ = Path(env["PATH"].split(":")[0])
    (bin_ / "apt-get").write_text(
        '#!/usr/bin/env bash\nif [[ "$1" == -s ]]; then echo "Inst containerd.io [1.7.20-1] (1.7.22-1 Docker CE:noble '
        '[amd64])"; fi\n'
    )
    (bin_ / "apt-get").chmod(0o755)
    egress = Path(env["PILOT_HOST_ROOT"]) / "usr" / "local" / "sbin" / "cunho-egress"
    egress.parent.mkdir(parents=True)
    egress.write_text("#!/usr/bin/env bash\n")
    egress.chmod(0o755)
    # The stand-in: these run before; after the update, only the path unit and the copy are active (the timer is not).
    marker = tmp_path / "stopped-once"
    systemctl = (
        (bin_ / "systemctl")
        .read_text()
        .replace(
            "#!/usr/bin/env bash\n",
            "#!/usr/bin/env bash\n"
            f'[[ "$1 $2" == "stop cunho-backup.timer" ]] && touch "{marker}"\n'
            f'if [[ "$1 $2 $3" == "is-active --quiet cunho-backup.timer" && -e "{marker}" ]]; then exit 3; fi\n',
            1,
        )
    )
    (bin_ / "systemctl").write_text(systemctl)
    held = run([str(released(env) / "deploy.sh"), "docker-update", "apply"], env, 1)
    assert "docker-update: done" in held.stdout
    assert "NOT started again: cunho-backup.timer. Start them now: systemctl start cunho-backup.timer" in held.stderr
    assert "STOPPED" not in held.stderr, "the update itself was done: only the timer is said"


# --- L9, I7: the containers' words and the operator log, through the filter ---------------------------------------


def test_logs_and_the_operator_log_reach_the_terminal_filtered(tmp_path: Path) -> None:
    env, node = node_env(tmp_path)
    with (node / "data" / "operator.log").open("a") as file:
        file.write("2026-11-25T10:00:00Z note: \x1b]52;c;cm0gLXJmIC8=\x07 hello\n")
    said = run([str(released(env) / "deploy.sh"), "oplog", "1"], env)
    assert "\x1b" not in said.stdout and "\x07" not in said.stdout and said.stdout.count("\n") == 1
    assert "?]52;c;cm0gLXJmIC8=? hello" in said.stdout
    (node / "data" / "operator.log").rename(node / "data" / "real.log")
    (node / "data" / "operator.log").symlink_to(node / "secrets" / "k0")
    assert "link" in run([str(released(env) / "deploy.sh"), "oplog", "all"], env, 1).stderr
    bin_ = Path(env["PATH"].split(":")[0])
    docker = (bin_ / "docker").read_text()
    (bin_ / "docker").write_text(
        docker.replace('case "$*" in', 'case "$*" in\n  *" logs "*) printf "a \\033[2Kline\\n"; exit 0 ;;', 1)
    )  # noqa: E501
    logs = run([str(released(env) / "deploy.sh"), "logs", "--tail", "5", "pilot-verifier"], env)
    assert logs.stdout == "a ?[2Kline\n"
    guide = GUIDE.read_text()
    assert "docker compose -f /srv/pilot/compose.yaml logs" not in guide
    assert not re.search(r"(tail|cat|grep)[^`\n]*/srv/pilot/data/operator\.log", guide)


# --- L10, I2: the restore says how old the archive is, and stops for an old one -----------------------------------


def test_a_restore_stops_for_an_archive_older_than_the_log_copy_knows(tmp_path: Path) -> None:
    second, k0, old, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    # The log copy names a later set than the archive's (generation 2): a newer archive was withheld, or none made.
    (node / "restore" / "operator.log.second").write_text(
        (old / "data" / "operator.log").read_text()
        + "2026-11-25T09:00:00Z till revoke: 0000000000000002; generation 3\n"
    )
    restore = [str(released(env) / "restore.sh"), str(second / "backups"), "v1"]
    stopped = run(restore, env, 3)
    assert "hours ago; its applied set is generation 2" in stopped.stdout
    assert "the log copy names generation 3" in stopped.stderr and "withholding" in stopped.stderr
    assert not (node / "data" / "applied.json").exists(), "nothing put in place"
    (node / "restore" / "archive-age-looked-at").touch()
    assert "archive-age-looked-at" not in run(restore, env, 3).stderr


# --- I1, I8, L6 ------------------------------------------------------------------------------------------------


def test_root_settings_come_from_root_s_files_only(tmp_path: Path) -> None:
    """I1: as root, the layout and the bridges come from root's own files, never the environment. Here, as a user:
    a file that is not root's is not taken, whatever it says."""
    mine = tmp_path / "pilot-dir"
    mine.write_text("/tmp/elsewhere\n")
    said = subprocess.run(
        ["bash", "-c", f'. "{PILOT / "common.sh"}"; root_setting "{mine}" /srv/pilot; root_setting /nonexistent /x'],
        capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
    ).stdout.split()  # fmt: skip
    assert said == ["/srv/pilot", "/x"]
    common, egress = (PILOT / "common.sh").read_text(), (PILOT / "egress.sh").read_text()
    assert 'PILOT_DIR="$(root_setting /etc/cunho/pilot-dir /srv/pilot)"' in common
    assert "unset PILOT_HOST_ROOT PILOT_RELEASE_FPR PILOT_OWNER_UID PILOT_BRIDGES CUNHO_RECV_ACCOUNT" in common
    assert 'BRIDGES="br-pilot+"' in egress and "/etc/cunho/bridges" in egress


def test_the_receiver_takes_only_a_day_of_the_calendar(tmp_path: Path) -> None:
    received = tmp_path / "received"
    body = b"archive"
    env = {
        "PATH": os.environ["PATH"],
        "SSH_ORIGINAL_COMMAND": f"backup 2026-02-31T000000Z {hashlib.sha256(body).hexdigest()}",
    }  # noqa: E501
    refused = subprocess.run([str(PILOT / "receive.sh"), str(received)], env=env, input=body, capture_output=True)
    assert refused.returncode == 1 and b"not a day of the calendar" in refused.stderr
    receive = (PILOT / "receive.sh").read_text()
    assert "max_per_day=${CUNHO_RECEIVE_MAX_PER_DAY:-160}" in receive and "160 backups in 24" in GUIDE.read_text()


def test_hostfiles_renames_a_file_of_the_owner_and_replaces_nothing(tmp_path: Path) -> None:
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "operator.log").write_text("a\n")
    rename = ["python3", "-I", str(PILOT / "hostfiles.py"), "rename", "--in", str(folder)]
    (folder / "taken.log").symlink_to(tmp_path / "elsewhere")
    assert subprocess.run([*rename, "operator.log", "taken.log"], capture_output=True).returncode == 1
    assert (folder / "operator.log").exists() and not (tmp_path / "elsewhere").exists()
    assert subprocess.run([*rename, "operator.log", "operator-2026.log"], capture_output=True).returncode == 0
    assert (folder / "operator-2026.log").read_text() == "a\n" and not (folder / "operator.log").exists()
    (folder / "operator.log").symlink_to(folder / "operator-2026.log")
    linked = subprocess.run([*rename, "operator.log", "x.log"], capture_output=True, text=True)
    assert linked.returncode == 1 and "link" in linked.stderr


# --- The guide's own shell blocks --------------------------------------------------------------------------------


def test_every_shell_block_of_the_guide_parses() -> None:
    """What the guide has the operator type at least parses as bash (the third review's L1 lived in a typed line)."""
    guide = GUIDE.read_text()
    blocks = re.findall(r"^( *)```bash\n(.*?)^\1```", guide, re.M | re.S)
    assert len(blocks) > 20
    for indent, block in blocks:
        text = "\n".join(line[len(indent) :] for line in block.splitlines())
        # Placeholders the operator fills in are words here, not redirections.
        text = re.sub(r"<[^<>\n]*>", "PLACEHOLDER", text)
        parsed = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True)
        assert parsed.returncode == 0, (text, parsed.stderr)


# --- The sixth review (review-ops-6.md) ------------------------------------------------------------------------


def sparse_tar(path: Path, real: int) -> None:
    """The reviewer's tar: one GNU sparse member under a fetch name, 512 bytes stored, `real` bytes when unpacked."""
    info = tarfile.TarInfo("backup-2026-01-01T000000Z.tar.gz")
    info.type, info.size, info.mode, info.mtime = tarfile.GNUTYPE_SPARSE, 512, 0o600, 0
    buf = bytearray(info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape"))

    def num(value: int, width: int) -> bytes:
        return f"{value:0{width - 1}o}".encode("ascii") + b"\0"

    buf[386:398] = num(real - 512, 12)
    buf[398:410] = num(512, 12)
    buf[482] = 0
    buf[483:495] = num(real, 12)
    buf[148:156] = b"        "
    buf[148:156] = f"{sum(buf[:512]):06o}".encode() + b"\0 "
    path.write_bytes(bytes(buf[:512]) + b"x" * 512 + b"\0" * 1024)


def test_a_fetch_whose_members_would_unpack_larger_than_they_may_is_refused(tmp_path: Path) -> None:
    """L2 (sixth review, PROVEN there): a 2 KiB fetch.tar with one sparse member wrote 50 MiB. Now: plain regular
    files only, each under its kind's cap, the total capped, and room left on the disk."""
    sparse = tmp_path / "sparse.tar"
    sparse_tar(sparse, 50 << 20)
    refused = get(sparse, sha256(sparse), tmp_path / "out-sparse", 1)
    assert "not a plain regular file" in refused.stderr and not (tmp_path / "out-sparse").exists()
    big_seal = tmp_path / "seal.tar"
    with tarfile.open(big_seal, "w") as archive:
        for name, size in (("backup-2026-01-01T000000Z.tar.gz", 10), ("backup-2026-01-01T000000Z.tar.gz.seal", 4096)):
            info = tarfile.TarInfo(name)
            info.size = size
            archive.addfile(info, io.BytesIO(b"x" * size))
    assert "more than such a file can be" in get(big_seal, sha256(big_seal), tmp_path / "out-seal", 1).stderr
    sums = tmp_path / "sums.tar"
    evil_tar(sums, tarfile.TarInfo("SHA256SUMS"))
    assert "a name a fetch never has" in get(sums, sha256(sums), tmp_path / "out-sums", 1).stderr


def test_revoke_again_streams_a_log_copy_of_any_size(tmp_path: Path) -> None:
    """L3 (sixth review, PROVEN there): a copy over 64 MiB stopped restore step 8; a taken-over node gets there in an
    hour."""
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    environ = node_environ(node)
    assert cli.main(["init"], io.StringIO(), environ) == 0
    custody = Custody.open(node / "data", node / "secrets" / "k0")
    applied, _ = sets.read_set(node / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": "x"} for n in (1, 2)]
    sets.write_set(node / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    copy = tmp_path / "copy.log"
    with copy.open("w") as file:
        junk = "2026-11-25T10:00:00Z note: " + "x" * 1000 + "\n"
        for _ in range(70_000):  # about 70 MiB
            file.write(junk)
        file.write(f"2026-11-25T11:00:00Z till revoke: {2:016x}; generation 3\n")
    assert copy.stat().st_size > 64 << 20
    assert cli.main(["till", "revoke-again", str(copy)], io.StringIO(), environ) == 0
    assert [t["id"] for t in json.loads((node / "data" / "applied.json").read_text())["tills"]] == [f"{1:016x}"]


def test_a_year_close_carries_from_what_was_sent_at_its_own_copy_not_from_a_later_mark(tmp_path: Path) -> None:
    """L4 (sixth review, PROVEN there): a log copy run between the rename and the carry (a reboot starts the timer)
    moved the mark, and the carry then took the whole year again."""
    env, node = node_env(tmp_path)
    state = Path(env["PILOT_HOST_ROOT"]) / "var" / "lib" / "cunho-timers"
    state.mkdir(parents=True)
    log = node / "data" / "operator.log"
    sent = len(log.read_bytes())
    with log.open("a") as file:
        file.write(f"{LAST_YEAR}-12-31T23:59:59Z till revoke: 0000000000000009; generation 12\n")
    # The run that was cut short: it copied (and wrote down what was sent), and moved the log.
    (state / f"year-{LAST_YEAR}.copied").touch()
    (state / f"year-{LAST_YEAR}.sent").write_text(f"{sent}\n")
    log.rename(node / "data" / f"operator-{LAST_YEAR}.log")
    # Then a copy ran on the new, empty file: its mark is now 0.
    (state / "log.offset").write_text("0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n")
    again = run([str(released(env) / "deploy.sh"), "year-close", LAST_YEAR], env, 3)
    assert "carried over into the new log: 1 lines" in again.stdout
    carried = [line for line in log.read_text().splitlines() if "carried over" in line]
    assert len(carried) == 1 and "0000000000000009" in carried[0]
    # L8 (review 7): the copy is held by a file log-copy.sh honours, not by a mask (which does not mask a unit of
    # /etc/systemd/system): a copy run now sends nothing and moves no mark.
    assert (state / "log-copy.hold").exists()
    second, ssh = second_host(tmp_path)
    copy_env = {"PATH": os.environ["PATH"], "CUNHO_DATA": str(node / "data"), "CUNHO_STATE": str(state),
                "CUNHO_SECOND": str(ssh)}  # fmt: skip
    mark = (state / "log.offset").read_text() if (state / "log.offset").exists() else None
    held = run([str(PILOT / "log-copy.sh")], copy_env)
    assert "held by the yearly closing" in held.stdout and not (second / "operator.log").exists()
    assert not (second / "log.seen").exists(), "not even `seen`: the probe's log_copy_missing tells a hold left behind"
    assert ((state / "log.offset").read_text() if (state / "log.offset").exists() else None) == mark


def test_the_bootstrap_refuses_a_key_gpg_says_is_revoked_or_expired(tmp_path: Path) -> None:
    """L1 (sixth review): GnuPG writes VALIDSIG for a revoked or expired key's good signature too; git then exits 1,
    and bootstrap.sh took the VALIDSIG alone. With gpg's documented status lines (doc/DETAILS)."""
    src = tag_repo(tmp_path)
    pinned = tmp_path / "release-key.fpr"
    pinned.write_text("0123456789ABCDEF0123456789ABCDEF01234567\n")
    bin_ = tmp_path / "gitbin"
    bin_.mkdir()
    real_git = shutil.which("git")
    for status, code in (("REVKEYSIG", 1), ("EXPKEYSIG", 1), ("GOODSIG", 0)):
        (bin_ / "git").write_text(
            "#!/usr/bin/env bash\n"
            'for word in "$@"; do if [[ "$word" == verify-tag ]]; then\n'
            f'  printf "[GNUPG:] {status} 89ABCDEF01234567 Release\\n" >&2\n'
            '  printf "[GNUPG:] VALIDSIG X 2026-01-01 0 0 4 0 22 10 00 %s\\n" '
            "0123456789ABCDEF0123456789ABCDEF01234567 >&2\n"
            f"  exit {code}; fi; done\n"
            f'exec "{real_git}" "$@"\n'
        )
        (bin_ / "git").chmod(0o755)
        env = {"PATH": f"{bin_}:{os.environ['PATH']}", "BOOTSTRAP_FPR": str(pinned), "HOME": str(tmp_path)}
        said = subprocess.run([str(PILOT / "bootstrap.sh"), str(src), "v1"], env=env, capture_output=True, text=True)
        if status == "GOODSIG":
            assert said.returncode == 0 and "verified: v1" in said.stdout, said.stderr
        else:
            assert said.returncode == 1 and "no good signature by a key in force" in said.stderr, (status, said)
            assert status in said.stderr and "verified" not in said.stdout


def test_the_bootstrap_refuses_a_really_expired_release_key(tmp_path: Path) -> None:
    if shutil.which("gpg") is None:
        pytest.skip("no gpg here")
    home = Path(tempfile.mkdtemp(prefix="g", dir="/tmp"))
    try:
        env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(home), "HOME": str(tmp_path)}
        home.chmod(0o700)

        def gpg(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["gpg", "--batch", "--quiet", *args], env=env, capture_output=True, text=True)

        gpg("--passphrase", "", "--quick-gen-key", "Release <release@pilot.test>", "ed25519", "sign", "never")
        listed = gpg("--with-colons", "--fingerprint", "release@pilot.test").stdout
        release = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
        origin = tmp_path / "origin"
        git = ["git", "-C", str(origin), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "gpg.program=gpg"]
        subprocess.run(["git", "init", "-q", str(origin)], env=env, check=True)
        (origin / "file").write_text("v1")
        subprocess.run([*git, "add", "file"], env=env, check=True)
        subprocess.run([*git, "commit", "-q", "--no-gpg-sign", "-m", "v1"], env=env, check=True)
        subprocess.run([*git, "-c", f"user.signingkey={release}", "tag", "-s", "-m", "v1", "v1"], env=env, check=True)
        if gpg("--quick-set-expire", release, "seconds=1").returncode != 0:
            pytest.skip("this gpg cannot set an expiry of seconds")
        time.sleep(2.5)
        clone = tmp_path / "clone"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(origin), str(clone)], env=env, check=True)
        pinned = tmp_path / "release-key.fpr"
        pinned.write_text(release + "\n")
        said = subprocess.run([str(PILOT / "bootstrap.sh"), str(clone), "v1"], env=env | {"BOOTSTRAP_FPR": str(pinned)},
                              capture_output=True, text=True)  # fmt: skip
        assert said.returncode == 1 and "no good signature by a key in force" in said.stderr, said
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


def test_a_rehearsal_restores_touches_nothing_of_production_and_destroys_itself(tmp_path: Path) -> None:
    """M1 (sixth review), M3, L10, L11 (review 7): the rehearsal pointed a second live copy of production at the
    production second host and at production's channels, and nothing ended it."""
    second, k0, _, _ = made_backup(tmp_path)
    tar, digest = packed(tmp_path, second, "--no-log")
    folder = tmp_path / "rehearsal-backups"
    get(tar, digest, folder)
    (folder / "notes.txt").write_text("the operator's own file: never removed by the rehearsal\n")
    env, node = restore_env(tmp_path, k0)
    (node / "restore" / "no-log-copy").touch()
    rehearse = [str(released(env) / "restore.sh"), "--rehearsal", str(folder), "v1"]
    # Production's alerts file, with a customer's channel: refused before anything is started.
    channels = json.loads((node / "secrets" / "alerts.json").read_text())
    (node / "secrets" / "alerts.json").write_text(
        json.dumps([*channels, {"party": "cantina", "url": "https://c.example/x"}])
    )
    refused = run(rehearse, env, 3)
    assert "holds a customer's channel" in refused.stderr and not (node / "data").exists()
    (node / "secrets" / "alerts.json").write_text(json.dumps(channels))
    assert "channels-are-scratch" in run(rehearse, env, 3).stderr, "the operator says the two are scratch ones"
    (node / "restore" / "channels-are-scratch").touch()
    first = run(rehearse, env, 3)
    said = first.stdout
    for skipped in ("10-timers", "11-dns", "12-proxy", "13-probe"):
        assert f"SKIPPED (rehearsal): {skipped}" in said, skipped
    assert "asked inside the container" in said and "Keep its times OFF this machine first" in first.stderr
    calls = (tmp_path / "stub.log").read_text()
    assert "ssh-keygen" not in calls and "ssh " not in calls, "nothing toward the second host"
    # (The iptables stand-in finds every rule it is asked about: -C is the call that puts it there when absent.)
    closed = re.search(r"\niptables -[CI] DOCKER-USER (1 )?-i br-pilot\+ -j DROP\n", calls)
    assert closed and closed.start() < calls.index(" up -d --no-deps pilot-verifier"), "egress closed before the start"
    assert re.search(r"\nip6tables -[CI] DOCKER-USER (1 )?-i br-pilot\+ -j DROP\n", calls)
    assert "egress closed: the rehearsal's networks reach nothing" in said
    restored = (node / "marks" / "restored").read_text()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", restored), "the restored mark"
    # Step 9 run again (a start that was slow to say ready): no second restored mark.
    (node / "restore" / "done" / "9-start").unlink()
    run(rehearse, env, 3)
    assert (node / "marks" / "restored").read_text() == restored
    assert len(list((second / "backups").glob("backup-*"))) == 2, "the second host's folder is as it was"
    # The same work folder without --rehearsal: refused (a rehearsal never turns into a restore).
    assert "rehearsal's scratch machine" in run([str(released(env) / "restore.sh"), str(folder), "v1"], env, 1).stderr
    (node / "restore" / "record-kept").touch()
    ended = run(rehearse, env)
    assert "DELETE THIS MACHINE AT THE" in ended.stdout and "LEFT:" in ended.stdout
    # (compose.yaml and release too: trial 2, finding 15.)
    for gone in ("secrets", "data", "parties", "pilot.env", "Caddyfile", "marks", "restore", "compose.yaml", "release"):
        assert not (node / gone).exists(), gone
    # Of the fetched folder only the fetch's own files went: the operator's own file, and so the folder, stay.
    assert sorted(path.name for path in folder.iterdir()) == ["notes.txt"]
    guide = GUIDE.read_text()
    assert "restore.sh --rehearsal" in guide and "never the production second host" in guide


def test_revoke_again_takes_no_line_with_an_impossible_generation_and_says_so(tmp_path: Path) -> None:
    """L11 (review 7): a planted 5000-digit generation stopped `till revoke-again` with a traceback."""
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    environ = node_environ(node)
    assert cli.main(["init"], io.StringIO(), environ) == 0
    copy = tmp_path / "copy.log"
    copy.write_text(
        f"2026-11-25T11:00:00Z till revoke: {7:016x}; generation {'9' * 200}\n"
        f"2026-11-25T11:00:01Z till revoke: {8:016x}; generation {'9' * 5000}\n"  # longer than a line may be
        + "x" * 100_000
        + "\n"  # one line of 100 kB: passed over without being held
    )
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "--above", "3", str(copy)], out, environ) == 0
    assert "name a generation more than 100000 above the set's" in out.getvalue()
    assert "2 line(s) of the copy are longer than 4096 bytes: not taken" in out.getvalue()
    assert cli.main(["till", "revoke-again", "--above", "9" * 13, str(copy)], io.StringIO(), environ) != 0


def test_the_rehearsal_machine_says_rehearsal_and_is_checked_as_a_node(tmp_path: Path) -> None:
    files = host_files(tmp_path, "rehearsal")
    said = host(tmp_path, "rehearsal", files=files)
    assert said.returncode == 0, said.stdout
    assert "would send 'rehearsal: admin_login at ...'" in said.stdout


def test_the_guide_says_what_the_customers_see_and_that_the_daily_habit_is_typed_text() -> None:
    guide = GUIDE.read_text()
    assert "cv present && cv alerts confirm" not in guide and "cv present; cv alerts confirm" not in guide
    assert "cv alerts confirm <code>" in guide and "forbidden by the contract" in guide
    assert "signal <rule> <time>" in guide and "change settings" in guide
    assert "48 hours" in guide and "90 days" in guide and "VERIFIER_ABSENCE_MOST" in guide
    assert "comes up running" not in guide and "cv resume" in guide


# --- Review 8 (review-8.md) ---------------------------------------------------------------------------------------


def test_a_generation_is_taken_only_from_the_node_s_own_lines(tmp_path: Path) -> None:
    """B1 (review 8, the reviewer's b01): a planted line ending in `; generation 999999999999` (a note, any text) drove
    restore step 8's --above, and from there every later revocation was unreadable."""
    copy = tmp_path / "copy.log"
    copy.write_text(
        "2026-11-24T09:00:00Z note: x; generation 999999999999\n"
        "2026-11-24T09:00:01Z note: carried over from the log of 2025: 2025-12-31T23:00:00Z till revoke: "
        "0000000000000001; generation 888888888888\n"
        "2026-11-24T09:00:05Z garbage till revoke: 0000000000000002; generation 777777777777\n"
        "2026-11-24T09:00:02Z till revoke: 0000000000000003; generation 6\n"
        "2026-11-24T09:00:03Z till confirm: 0000000000000004 is a till of cantina/q (till 4); generation 7\n"
        "2026-11-24T09:00:04Z apply: generation 5: - cantina: changed\n"
    )
    said = subprocess.run(["bash", "-c", f'. "{PILOT / "common.sh"}"; highest_generation "{copy}"'],
                          capture_output=True, text=True, env={"PATH": os.environ["PATH"]}).stdout  # fmt: skip
    assert said.startswith("7\t2026-11-24T09:00:03Z till confirm: 0000000000000004"), said
    for script in ("restore.sh", "deploy.sh"):
        assert "; generation [0-9]{1,12}$'" not in (PILOT / script).read_text(), script


def test_a_put_back_that_cannot_revoke_again_puts_the_newer_set_back(tmp_path: Path) -> None:
    """B1 (review 8): put-back stopped half way with the kept, unrevoked set in place, which a restart then served."""
    env, node = node_env(tmp_path)
    (node / "release").write_text("current=v0\nprevious=\n")
    custody = Custody.open(node / "data", node / "secrets" / "k0")
    applied, _ = sets.read_set(node / "data", custody)
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": "x"} for n in (1, 2)]
    sets.write_set(node / "data", sets.sign(dict(applied) | {"generation": 2, "tills": tills}, custody.master()[1]))
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)  # keeps the set with both tills
    assert cli.main(["till", "revoke", f"{2:016x}"], io.StringIO(), node_environ(node)) == 0
    newer = (node / "data" / "applied.json").read_bytes()
    failed = run([str(released(env) / "deploy.sh"), "put-back", "v1"], env | {"STUB_FAIL_ON": "till revoke-again"}, 1)
    assert "the set that was in place is back, and the verifier is STOPPED" in failed.stderr
    assert (node / "data" / "applied.json").read_bytes() == newer, "never the older set without its revocations"
    calls = (tmp_path / "stub.log").read_text()
    assert " stop pilot-verifier" in calls and calls.count(" up -d") == 1, "only the release started it"


def test_a_rehearsal_refuses_a_machine_that_looks_like_a_node_and_changes_nothing(tmp_path: Path) -> None:
    """L3 (review 8): --rehearsal on the production node rewrote its role file and asked to replace its alerts file
    before step 6 refused."""
    second, k0, _, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    (node / "data").mkdir()
    (node / "data" / "applied.json").write_text("{}")
    role = Path(env["PILOT_HOST_ROOT"]) / "etc" / "cunho" / "host-role"
    role.parent.mkdir(parents=True, exist_ok=True)
    role.write_text("node\n")
    refused = run([str(released(env) / "restore.sh"), "--rehearsal", str(second / "backups"), "v1"], env, 1)
    assert "this machine looks like a node" in refused.stderr and "host-role says node" in refused.stderr
    assert role.read_text() == "node\n" and not (node / "restore" / "began-with").exists()
    assert not (Path(env["PILOT_HOST_ROOT"]) / "etc" / "cunho" / "rehearsal").exists()
    assert "iptables" not in (tmp_path / "stub.log").read_text() if (tmp_path / "stub.log").exists() else True


def test_the_rehearsal_s_drop_is_put_back_at_every_boot_while_it_exists(tmp_path: Path) -> None:
    """L4 (review 8): the drop was a runtime rule; a reboot of the scratch machine started the verifier open."""
    second, k0, _, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    run([str(released(env) / "restore.sh"), "--rehearsal", str(second / "backups"), "v1"], env, 3)
    flag = Path(env["PILOT_HOST_ROOT"]) / "etc" / "cunho" / "rehearsal"
    assert flag.exists()
    booted = run([str(PILOT / "egress.sh")], env)
    assert "a rehearsal: the stack's bridges forward nothing" in booted.stdout
    flag.unlink()
    assert "a rehearsal" not in run([str(PILOT / "egress.sh")], env).stdout


# --- Review 9 (review-9.md) ---------------------------------------------------------------------------------------


def test_a_far_generation_in_the_copy_stops_for_the_operator_who_writes_the_value(tmp_path: Path) -> None:
    """N1 (review 9): one planted line of the node's own form above the bound made step 8 a dead end."""
    second, k0, old, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    (node / "restore" / "done" / "10-timers").touch()  # (it installs into /usr/local; install.sh's own)
    (node / "restore" / "operator.log.second").write_text(
        (old / "data" / "operator.log").read_text() + "2026-11-25T09:00:00Z apply: generation 999999999: x\n"
    )
    restore = [str(released(env) / "restore.sh"), str(second / "backups"), "v1"]
    run(restore, env, 3)  # the archive's age and generation, first
    (node / "restore" / "archive-age-looked-at").touch()
    stopped = run(restore, env, 3)
    assert "far above the archive's" in stopped.stderr and "apply: generation 999999999: x" in stopped.stderr
    assert "/restore/above" in stopped.stderr and "never edit the copy itself" in stopped.stderr
    (node / "restore" / "above").write_text("999999999\n")
    assert "must hold one number, at most" in run(restore, env, 1).stderr
    (node / "restore" / "above").write_text("2\n")
    went_on = run(restore, env, 3)
    assert "--above 2, as the operator wrote" in went_on.stdout and "point DNS" in went_on.stderr


def test_the_rehearsal_guard_refuses_a_second_host_and_a_restore_refuses_a_scratch_machine(tmp_path: Path) -> None:
    """I2 (review 9)."""
    second, k0, _, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    root = Path(env["PILOT_HOST_ROOT"])
    (root / "etc" / "cunho").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "cunho" / "host-role").write_text("second-host\n")
    (root / "srv" / "cunho" / "backups").mkdir(parents=True)
    refused = run([str(released(env) / "restore.sh"), "--rehearsal", str(second / "backups"), "v1"], env, 1)
    assert "says second-host" in refused.stderr and "backups folder" in refused.stderr
    (root / "etc" / "cunho" / "rehearsal").write_text("rehearsal\n")
    real = run([str(released(env) / "restore.sh"), str(second / "backups"), "v1"], env, 1)
    assert "rehearsal's scratch machine" in real.stderr


def test_the_rehearsal_drop_uses_the_bridges_egress_uses(tmp_path: Path) -> None:
    """I3 (review 9): the drop named br-pilot+ whatever /etc/cunho/bridges said."""
    second, k0, _, _ = made_backup(tmp_path)
    env, _ = restore_env(tmp_path, k0)
    rehearse = [str(released(env) / "restore.sh"), "--rehearsal", str(second / "backups"), "v1"]
    run(rehearse, env | {"PILOT_BRIDGES": "br-mine+"}, 3)
    calls = (tmp_path / "stub.log").read_text()
    assert "DOCKER-USER -i br-mine+ -j DROP" in calls and "-i br-pilot+ -j DROP" not in calls


def test_put_back_takes_the_closed_years_generations_when_the_set_does_not_read(tmp_path: Path) -> None:
    """I6 (review 9): after a closing, the fallback read the current log only."""
    env, node = node_env(tmp_path)
    (node / "release").write_text("current=v0\nprevious=\n")
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)
    (node / "data" / "operator-2025.log").write_text("2025-12-31T10:00:00Z apply: generation 50: x\n")
    (node / "data" / "applied.json").unlink()
    (node / "data" / "applied.json").symlink_to(tmp_path / "nowhere")
    run([str(released(env) / "deploy.sh"), "put-back", "v1"], env)
    assert json.loads((node / "data" / "applied.json").read_text())["generation"] == 51


# --- The thirteenth task: every deletion a retention period depends on is daily, or said not to be -----------------


def test_the_node_s_daily_run_removes_what_its_periods_bound_and_says_so(tmp_path: Path) -> None:
    env, data, _ = retention(tmp_path)
    pilot, state = data.parent, tmp_path / "state"
    state.mkdir()
    old_time = time.time() - 40 * 86400
    (pilot / "rollback").mkdir()
    for name, when in (("applied.json.before-v1", old_time), ("applied.json.before-v2", time.time())):
        (pilot / "rollback" / name).write_text("{}")
        os.utime(pilot / "rollback" / name, (when, when))
    (data / "operator-2020.log").write_text("x\n")
    (data / f"operator-{LAST_YEAR}.log").write_text("x\n")
    fetched_old, fetched_new, busy = tmp_path / "old-fetch", tmp_path / "new-fetch", tmp_path / "busy-fetch"
    for folder in (fetched_old, fetched_new, busy):
        folder.mkdir()
    (state / "fetched").write_text(
        f"{int(old_time)} {fetched_old}\n{int(time.time())} {fetched_new}\n{int(old_time)} {busy}\n"
    )
    (pilot / "restore").mkdir()
    (pilot / "restore" / "began-with").write_text(f"{busy} v1 no any rehearsal=no\n")  # a restore not ended
    env |= {"CUNHO_STATE": str(state), "CUNHO_CLOSED_LOG_DAYS": "365"}
    ran = subprocess.run([str(PILOT / "log-retention.sh")], env=env, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    assert sorted(p.name for p in (pilot / "rollback").iterdir()) == ["applied.json.before-v2"]
    assert not (data / "operator-2020.log").exists() and (data / f"operator-{LAST_YEAR}.log").exists()
    assert not fetched_old.exists() and fetched_new.exists() and busy.exists(), "a restore's own folder is kept"
    line = (data / "operator.log").read_text().splitlines()[-1]
    assert "rollback copies past 31 days: 1 removed" in line and "1 past 365 days removed" in line
    assert "fetched folders past 7 days: 1 removed" in line
    # A finished restore's work folder goes after its days.
    (pilot / "restore" / "done").mkdir()
    (pilot / "restore" / "done" / "complete").touch()
    os.utime(pilot / "restore" / "done" / "complete", (old_time, old_time))
    subprocess.run([str(PILOT / "log-retention.sh")], env=env, check=True, capture_output=True)
    assert not (pilot / "restore").exists() and not busy.exists()


def test_the_second_host_s_daily_run_removes_archives_closed_copies_and_fetches_left(tmp_path: Path) -> None:
    received = tmp_path / "received"
    backups = received / "backups"
    backups.mkdir(parents=True)
    old_time = time.time() - 100 * 86400
    for name, when in (("backup-2026-01-01T000000Z.tar.gz", old_time), ("backup-2026-11-24T000000Z.tar.gz", None)):
        for file in (name, f"{name}.seal"):
            (backups / file).write_text("x")
            if when:
                os.utime(backups / file, (when, when))
    (received / "operator-2020.log").write_text("x\n")
    (received / "operator.log").write_text("x\n")
    vouch(received)
    home = tmp_path / "home"
    home.mkdir()
    (home / "fetch.tar").write_text("x")
    settings, state, made = tmp_path / "retention.env", tmp_path / "state", tmp_path / "made"
    settings.write_text("BACKUP_DAYS=90\nCLOSED_LOG_DAYS=365\nFETCH_DAYS=1\n")
    settings.chmod(0o644)
    made.write_text(f"{int(old_time)} operator {home / 'fetch.tar'}\n")
    env = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(settings), "RETENTION_STATE": str(state),
           "FETCH_MADE": str(made)} | pinned(received, tmp_path / "backup-pin")  # fmt: skip
    ran = run([str(PILOT / "second-retention.sh"), str(received)], env)
    assert sorted(p.name for p in backups.iterdir()) == [
        "backup-2026-11-24T000000Z.tar.gz", "backup-2026-11-24T000000Z.tar.gz.seal"]  # fmt: skip
    assert not (received / "operator-2020.log").exists() and (received / "operator.log").exists()
    assert not (home / "fetch.tar").exists() and made.read_text() == ""
    assert "archives and seals older than 90 days and than the pinned archive: 2 removed" in ran.stdout
    assert int((state / "second-retention.last").read_text()) > time.time() - 60
    # A period not set is not applied, and the line says so.
    settings.write_text("FETCH_DAYS=1\n")
    assert "BACKUP_DAYS not set, none removed" in run([str(PILOT / "second-retention.sh"), str(received)], env).stdout


def test_a_missed_second_host_retention_is_alerted_and_the_probe_gets_a_mark(tmp_path: Path) -> None:
    command, received, state, record = watch(tmp_path)
    marks = tmp_path / "marks"
    marks.mkdir()
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "CUNHO_MARKS": str(marks)}  # fmt: skip
    state.mkdir()
    (state / "first-run").write_text(str(int(time.time()) - 3 * 86400))
    (received / "retention.seen").touch()  # the node's `retained` of an hour ago
    os.utime(received / "retention.seen", (time.time() - 3600, time.time() - 3600))
    (state / "second-retention.last").write_text(str(int(time.time()) - 49 * 3600))
    subprocess.run(command, env=env, check=True)
    lines = record.read_text().splitlines()
    assert len(lines) == 1 and lines[0].startswith("second-host: second_retention_missing at ")
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (marks / "second_retention_missing").read_text())
    assert not (marks / "log_retention_missing").exists()
    assert "/var/lib/cunho-marks/unit_failed" in (PILOT / "unit-failed.sh").read_text()  # (its marks: text)


def test_a_node_retention_that_fails_every_day_is_missing_for_the_watch_and_reaches_the_probe(tmp_path: Path) -> None:
    """Review 11 I2: a run that failed wrote its line ("NOT removed: ...") and the watch counted it as a run, so a
    failure repeated every day never reached the customers. I3: a marks folder that cannot be written stops neither
    the line nor the run."""
    command, received, state, record = watch(tmp_path)
    marks = tmp_path / "marks"
    marks.mkdir()
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "CUNHO_MARKS": str(marks), "CUNHO_TEST_ROOT": str(tmp_path / "root")}  # fmt: skip
    state.mkdir()
    (state / "first-run").write_text(str(int(time.time()) - 5 * 86400))
    (state / "second-retention.last").write_text(str(int(time.time())))
    failed = "log-retention: technical logs older than 31 days removed (0 kept-logs files); NOT removed: /x"
    # (A failed run writes its line and sends no `retained`: log-retention.sh exits before it. The lines of the copy
    #  count for nothing since the re-attack's L1; the last `retained` came four days ago.)
    (received / "operator.log").write_text("".join(f"{stamp(days * 86400 - 60)} {failed}\n" for days in (3, 2, 1)))
    seen = received / "retention.seen"
    seen.touch()
    os.utime(seen, (time.time() - 4 * 86400, time.time() - 4 * 86400))
    assert "exit 1\n# And the node's own word" in (PILOT / "log-retention.sh").read_text()
    subprocess.run(command, env=env, check=True)
    lines = [line for line in record.read_text().splitlines() if "backup_pin" not in line]
    assert len(lines) == 1 and lines[0].startswith("second-host: log_retention_missing at "), lines
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", (marks / "log_retention_missing").read_text())
    # A run that succeeds again ends it.
    seen.touch()
    (state / "alerted.log_retention_missing").unlink()
    subprocess.run(command, env=env, check=True)
    assert len([line for line in record.read_text().splitlines() if "log_retention" in line]) == 1
    # I3: the marks folder there but not writable: the line is still sent, and the run says what it could not do.
    os.utime(seen, (time.time() - 3 * 86400, time.time() - 3 * 86400))
    marks.chmod(0o555)
    try:
        ran = subprocess.run(command, env=env, capture_output=True, text=True)
    finally:
        marks.chmod(0o755)
    assert ran.returncode == 0, ran.stderr
    assert "the probe's mark log_retention_missing could not be written" in ran.stderr
    assert len(record.read_text().splitlines()) == 2, "the line was sent all the same"


def test_fetches_are_written_down_for_the_daily_runs(tmp_path: Path) -> None:
    second, _, _, _ = made_backup(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    made, fetched = tmp_path / "made", tmp_path / "fetched"
    env = {"PATH": os.environ["PATH"], "FETCH_HOME": str(home), "FETCH_FREE_FLOOR": "0", "FETCH_MADE": str(made)}
    said = run([str(PILOT / "fetch.sh"), "pack", "operator", "--no-log", str(second)], env).stdout
    assert f"operator {home / 'fetch.tar'}" in made.read_text()
    digest = re.search(r"^sha256 ([0-9a-f]{64})$", said, re.M).group(1)  # type: ignore[union-attr]
    folder = tmp_path / "got"
    run([str(PILOT / "fetch.sh"), "get", "--local", str(home / "fetch.tar"), digest, str(folder)],
        {"PATH": os.environ["PATH"], "FETCH_FREE_FLOOR": "0", "FETCH_STATE": str(fetched)})  # fmt: skip
    assert str(folder.resolve()) in fetched.read_text()


def test_the_retention_table_and_the_incident_stops_text() -> None:
    """The table the contract quotes, and every stop of the verifier during an incident goes through cv stop first."""
    guide = GUIDE.read_text()
    table = guide[guide.index("**What is deleted, and when.**") :]
    for row in ("Archives and seals on the second host", "Kept rollback copies", "Closed years' operator logs",
                "A departed customer's counters", "**not automatic**", "Worst-case age"):  # fmt: skip
        assert row in table, row
    # A stop of a container, or of Docker, in a numbered step of the guide is preceded IN THAT STEP by a `cv stop`
    # command line (not by the words anywhere earlier); lines continued with a backslash are read as one.
    joined = re.sub(r"\\\n\s*", " ", guide)
    stops = re.compile(r"docker(?:-compose| compose)?[^\n`]*\b(?:stop|down)\b|systemctl stop docker")
    for step in re.split(r"\n(?=\s*\d+\. )", joined):
        for found in stops.finditer(step):
            assert re.search(r"(^|\n)\s*cv stop\b", step[: found.start()]), step[:200]


# --- Review 10 (review-10.md) ------------------------------------------------------------------------------------


def second_host_files(tmp_path: Path, settings_text: str) -> tuple[Path, dict[str, str], Path]:
    received = tmp_path / "received"
    (received / "backups").mkdir(parents=True)
    old = time.time() - 100 * 86400
    for file in ("backup-2026-01-01T000000Z.tar.gz", "backup-2026-01-01T000000Z.tar.gz.seal"):
        (received / "backups" / file).write_text("x")
        os.utime(received / "backups" / file, (old, old))
    for file in (
        "backup-2026-11-25T000000Z.tar.gz",
        "backup-2026-11-25T000000Z.tar.gz.seal",
    ):  # today's: backups arrive
        (received / "backups" / file).write_text("x")
    vouch(received)  # (each archive the node's own log says it sent, with a well-formed seal)
    settings, state = tmp_path / "retention.env", tmp_path / "state"
    settings.write_text(settings_text)
    settings.chmod(0o644)
    env = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(settings), "RETENTION_STATE": str(state),
           "FETCH_MADE": str(tmp_path / "made")}  # fmt: skip
    # The operator's pin, of today's archive (the re-attack's M2: nothing goes without it).
    env |= pinned(received, tmp_path / "backup-pin", "backup-2026-11-25T000000Z.tar.gz")
    return received, env, state


def test_a_retention_run_that_could_not_delete_fails_and_is_not_counted(tmp_path: Path) -> None:
    """M2 (review 10, the reviewer's three runs): each printed "0 removed", renewed the stamp and exited 0."""
    received, env, state = second_host_files(tmp_path / "zero", "BACKUP_DAYS=0\n")
    zero = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    assert "not a whole number of days, 1 or more" in zero.stderr and not (state / "second-retention.last").exists()
    received, env, state = second_host_files(tmp_path / "missing", "BACKUP_DAYS=90\n")
    shutil.rmtree(received / "backups")
    missing = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    assert "FAILED" in missing.stderr and not (state / "second-retention.last").exists()
    received, env, state = second_host_files(tmp_path / "stuck", "BACKUP_DAYS=90\n")
    (received / "backups").chmod(0o500)
    try:
        stuck = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    finally:
        (received / "backups").chmod(0o700)
    assert "NOT deleted" in stuck.stderr and "FAILED" in stuck.stderr
    assert (received / "backups" / "backup-2026-01-01T000000Z.tar.gz").exists()
    assert not (state / "second-retention.last").exists(), "the stamp is renewed only after a whole run"
    done = run([str(PILOT / "second-retention.sh"), str(received)], env)
    assert "2 removed" in done.stdout and (state / "second-retention.last").exists()


def test_the_second_host_s_settings_are_root_s_own_and_its_periods_agree(tmp_path: Path) -> None:
    """L8, L9, I1 (review 10)."""
    received, env, state = second_host_files(tmp_path / "short", "BACKUP_DAYS=90\nCLOSED_LOG_DAYS=30\n")
    assert "shorter than BACKUP_DAYS" in run([str(PILOT / "second-retention.sh"), str(received)], env, 1).stderr
    received, env, state = second_host_files(tmp_path / "loose", "BACKUP_DAYS=1\n")
    Path(env["RETENTION_SETTINGS"]).chmod(0o664)
    loose = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    assert "is not root's own" in loose.stderr and len(list((received / "backups").iterdir())) == 4
    received, env, state = second_host_files(tmp_path / "odd", "BACKUP_DAYS=90\nCLOSED_LOG_DAYS=365\n")
    (received / "operator-9999.log").write_text("x\n")
    odd = run([str(PILOT / "second-retention.sh"), str(received)], env)
    assert "operator-9999.log is no year's name: passed over" in odd.stdout
    assert (received / "operator-9999.log").exists()
    for change, said in (("BACKUP_DAYS=0\n", "not a whole number of days"),
                         ("BACKUP_DAYS=90\nCLOSED_LOG_DAYS=30\n", "shorter than BACKUP_DAYS")):  # fmt: skip
        files = host_files(tmp_path / f"hc{len(said)}", "second-host")
        (Path(files["HOST_CHECK_ETC"]) / "cunho" / "retention.env").write_text(change)
        checked = host(tmp_path / f"hc{len(said)}", "second-host", files=files)
        assert checked.returncode == 1 and said in checked.stdout, checked.stdout


def test_the_newest_archives_stay_and_stopped_backups_delete_nothing(tmp_path: Path) -> None:
    """Review 12 L3 and I3: a timer deleted every archive past BACKUP_DAYS whatever came after, so backups that stopped
    emptied the folder BACKUP_DAYS later; and a find that failed read as "no archive"."""
    received, env, state = second_host_files(tmp_path / "stopped", "BACKUP_DAYS=30\n")
    backups = received / "backups"
    for file in ("backup-2026-11-25T000000Z.tar.gz", "backup-2026-11-25T000000Z.tar.gz.seal"):
        (backups / file).unlink()  # nothing since the old archive: backups stopped
    stopped = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    assert "no archive arrived in the last 2 days" in stopped.stderr and "NOTHING was deleted" in stopped.stderr
    assert len(list(backups.iterdir())) == 2 and not (state / "second-retention.last").exists()
    listed = run([str(PILOT / "backups-expire.sh"), "30", str(received)], env)
    assert "nothing is deleted without a pin" in listed.stdout and "backup_pin_broken" in listed.stderr
    # Three old archives, none recent: the run still refuses.
    week = time.time() - 3 * 86400
    for name, when in (("backup-2026-02-01T000000Z.tar.gz", week - 86400), ("backup-2026-03-01T000000Z.tar.gz", week)):
        for file in (name, f"{name}.seal"):
            (backups / file).write_text("x")
            os.utime(backups / file, (when - 40 * 86400, when - 40 * 86400))
    vouch(received, "backup-2026-02-01T000000Z.tar.gz", "backup-2026-03-01T000000Z.tar.gz")
    refused = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], env, 1)
    assert "NOTHING was deleted" in refused.stderr and len(list(backups.iterdir())) == 6
    # An archive arrives again and is pinned: what arrived before it, past 30 days, goes (--keep no longer counts).
    fresh = backups / "backup-2026-11-25T010000Z.tar.gz"
    fresh.write_text("fresh")
    vouch(received, fresh.name)
    env |= pinned(received, Path(env["BACKUP_PIN"]), fresh.name)
    done = run([str(PILOT / "backups-expire.sh"), "30", "--keep", "2", "--delete", str(received)], env)
    assert sorted(p.name for p in backups.iterdir()) == [fresh.name, f"{fresh.name}.seal"]
    assert "deleted 6 files" in done.stdout
    for bad in ("0", "x"):
        assert run([str(PILOT / "backups-expire.sh"), "30", "--keep", bad, str(received)], env, 2)
    # I3: a find that fails is a failure.
    backups.chmod(0o000)
    try:
        unread = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], env, 1)
    finally:
        backups.chmod(0o700)
    assert "could not be read (" in unread.stderr and "nothing was deleted" in unread.stderr


def test_every_retention_period_is_one_or_more_on_both_hosts_and_host_check_agrees(tmp_path: Path) -> None:
    """Review 12 L5: CUNHO_ROLLBACK_DAYS=0 made the node's run abort before its line every day (find -mtime +-1),
    CUNHO_FETCH_DAYS=0 removed a fetched folder before its restore; 0 is refused everywhere, before any deletion."""
    for name in ("CUNHO_ROLLBACK_DAYS", "CUNHO_FETCH_DAYS", "CUNHO_CLOSED_LOG_DAYS"):
        env, data, kept = retention(tmp_path / name)
        refused = subprocess.run([str(PILOT / "log-retention.sh")], env=env | {name: "0"}, capture_output=True,
                                 text=True)  # fmt: skip
        assert refused.returncode == 1 and f"{name}=0 is not a whole number of days, 1 or more" in refused.stderr
        assert not (tmp_path / name / "stub.log").exists(), "refused before the journal was touched"
    for text, said in (("CUNHO_LOG_DAYS=2\n", "CUNHO_LOG_DAYS=2"), ("CUNHO_FETCH_DAYS=0\n", "CUNHO_FETCH_DAYS=0")):
        files = host_files(tmp_path / f"node{len(text)}")
        (Path(files["HOST_CHECK_ETC"]) / "cunho" / "timers.env").write_text(text)
        checked = host(tmp_path / f"node{len(text)}", files=files)
        assert checked.returncode == 1 and said in checked.stdout, checked.stdout
    for text, said in (
        ("BACKUP_DAYS=90\nFETCH_DAYS=0\n", "FETCH_DAYS in"),
        ("BACKUP_DAYS=90\nBACKUP_KEEP=0\n", "BACKUP_KEEP in"),
    ):
        files = host_files(tmp_path / f"second{len(said)}", "second-host")
        (Path(files["HOST_CHECK_ETC"]) / "cunho" / "retention.env").write_text(text)
        checked = host(tmp_path / f"second{len(said)}", "second-host", files=files)
        assert checked.returncode == 1 and said in checked.stdout, checked.stdout
        received, env, state = second_host_files(tmp_path / f"run{len(said)}", text)
        assert "not a whole number of days, 1 or more" in run([str(PILOT / "second-retention.sh"), str(received)],
                                                               env, 1).stderr  # fmt: skip
    # A fetch.tar that cannot be removed no longer stops the run before its list is written again: the line stays, the
    # run fails, and the next run tries again.
    received, env, state = second_host_files(tmp_path / "stuck", "BACKUP_DAYS=90\n")
    home = tmp_path / "stuck" / "home"
    home.mkdir()
    (home / "fetch.tar").write_text("x")
    who = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
    line = f"{int(time.time()) - 5 * 86400} {who} {home / 'fetch.tar'}\n"
    Path(env["FETCH_MADE"]).write_text(line)
    home.chmod(0o500)
    try:
        stuck = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    finally:
        home.chmod(0o700)
    assert "could not be removed" in stuck.stderr and Path(env["FETCH_MADE"]).read_text() == line
    assert not Path(env["FETCH_MADE"] + ".keep").exists()
    assert "1 removed" in run([str(PILOT / "second-retention.sh"), str(received)], env).stdout


def test_stopped_backups_stop_no_other_deletion_and_a_future_archive_is_no_newest(tmp_path: Path) -> None:
    """Review 13 L5: when no archive arrived in two days, the run left before the closed years' copies and fetch.tar.
    I2: an archive dated ahead by a wrong clock was the newest, and hid the stopped backups."""
    received, env, state = second_host_files(
        tmp_path / "stopped", "BACKUP_DAYS=30\nCLOSED_LOG_DAYS=365\nFETCH_DAYS=1\n"
    )
    for file in ("backup-2026-11-25T000000Z.tar.gz", "backup-2026-11-25T000000Z.tar.gz.seal"):
        (received / "backups" / file).unlink()
    (received / "operator-2020.log").write_text("x\n")
    home = tmp_path / "stopped" / "home"
    home.mkdir()
    (home / "fetch.tar").write_text("x")
    who = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
    Path(env["FETCH_MADE"]).write_text(f"{int(time.time()) - 5 * 86400} {who} {home / 'fetch.tar'}\n")
    stopped = run([str(PILOT / "second-retention.sh"), str(received)], env, 1)
    assert "NOTHING was deleted" in stopped.stderr and "the archives' retention FAILED" in stopped.stderr
    assert not (received / "operator-2020.log").exists() and not (home / "fetch.tar").exists(), "the others ran"
    assert "closed years' log copies past 365 days: 1 removed" in stopped.stdout
    assert len(list((received / "backups").iterdir())) == 2 and not (state / "second-retention.last").exists()
    # I2: an archive a wrong clock put a day ahead: not the newest, nothing deleted, said.
    ahead = received / "backups" / "backup-2027-01-01T000000Z.tar.gz"
    ahead.write_text("x")
    os.utime(ahead, (time.time() + 86400, time.time() + 86400))
    vouch(received, ahead.name)
    os.utime(received / "backups" / f"{ahead.name}.seal", (time.time() + 86400, time.time() + 86400))
    future = run([str(PILOT / "backups-expire.sh"), "30", "--delete", str(received)], env, 1)
    assert "arrived in the future by this host's clock" in future.stderr and ahead.name in future.stderr
    assert "NOTHING was deleted" in future.stderr and len(list((received / "backups").iterdir())) == 4
    listed = run([str(PILOT / "backups-expire.sh"), "30", str(received)], env)
    assert "no archive arrived in the last 2 days" in listed.stderr, "the old archive is the newest that counts"


def test_a_user_s_run_takes_only_the_test_root_and_the_temporary_folders(tmp_path: Path) -> None:
    """Review 13 L7: the refusal was a string match: `//etc` and CUNHO_TEST_ROOT=/ passed it, and /home, /opt, /mnt
    were not in its list. Now each path is resolved (links, //, ..) and must be under an allowed place."""
    received, env, state = second_host_files(tmp_path / "r", "BACKUP_DAYS=30\n")
    link = tmp_path / "to-etc"
    link.symlink_to("/etc")
    for root, said in (("/", "is / or a system folder"), ("//", "is / or a system folder"),
                       ("/home", "is / or a system folder"), (str(link), "is / or a system folder")):  # fmt: skip
        refused = run([str(PILOT / "second-retention.sh"), str(received)], env | {"CUNHO_TEST_ROOT": root}, 1)
        assert said in refused.stderr, (root, refused.stderr)
    for folder in ("//etc/cunho", "/home/someone", "/opt/x", "/mnt/x", f"{tmp_path}/to-etc/cunho"):
        refused = run([str(PILOT / "backups-expire.sh"), "30", folder], env, 1)
        assert "only the test root and the temporary folders are touched" in refused.stderr, (folder, refused.stderr)
        watched = subprocess.run([str(PILOT / "retention-watch.sh"), folder, str(tmp_path / "state")], env=env,
                                 capture_output=True, text=True)  # fmt: skip
        assert watched.returncode == 1 and "only the test root" in watched.stderr, (folder, watched.stderr)
    assert run([str(PILOT / "unit-failed.sh"), "x.service"], env | {"CUNHO_TEST_ROOT": "/"}, 1)
    # I4: host-check takes a value as systemd does, quotes and all.
    files = host_files(tmp_path / "quoted")
    (Path(files["HOST_CHECK_ETC"]) / "cunho" / "timers.env").write_text(
        "CUNHO_LOG_DAYS=\"31\"\nCUNHO_FETCH_DAYS='7'\nCUNHO_ROLLBACK_DAYS=31  \n"
    )
    checked = host(tmp_path / "quoted", files=files)
    assert "holds      retention: the node's periods in timers.env" in checked.stdout, checked.stdout
    # Review 14 I6: spaces around the name and the = (systemd 255 takes them), and a 0 found so written.
    (Path(files["HOST_CHECK_ETC"]) / "cunho" / "timers.env").write_text("  CUNHO_LOG_DAYS = 31\nCUNHO_FETCH_DAYS = 0\n")
    spaced = host(tmp_path / "quoted", files=files)
    assert spaced.returncode == 1 and "CUNHO_FETCH_DAYS=0" in spaced.stdout, spaced.stdout


def test_the_first_sight_of_a_missing_retention_stamp_starts_its_count(tmp_path: Path) -> None:
    """Review 12 L4: on a second host upgraded to the daily retention, the count ran from first-run, months old, and
    every customer got second_retention_missing within the hour, for a retention never yet due."""
    command, received, state, record = watch(tmp_path)
    state.mkdir()
    (state / "first-run").write_text(str(int(time.time()) - 90 * 86400))
    (received / "retention.seen").touch()  # the node's `retained` came: its retention runs
    env = {"PATH": os.environ["PATH"], "CUNHO_LIB": str(tmp_path / "lib"), "CUNHO_CHANNELS": str(tmp_path / "c.json"),
           "CUNHO_TEST_ROOT": str(tmp_path / "root")}  # fmt: skip
    subprocess.run(command, env=env, check=True)
    told = record.read_text() if record.exists() else ""
    assert "retention_missing" not in told, "no alert at the upgrade (backup_pin_old aside: no pin yet)"
    assert int((state / "second-retention.last").read_text()) > time.time() - 60
    (state / "second-retention.last").write_text(str(int(time.time()) - 49 * 3600))
    subprocess.run(command, env=env, check=True)
    assert "second_retention_missing" in record.read_text(), "48 hours after the first sight: told"


def test_a_paused_restore_of_one_archive_keeps_its_fetched_folder(tmp_path: Path) -> None:
    """L7 (review 10): the guard compared the folder with the source as given (one archive, or a path with a link)."""
    second, k0, _, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    folder = tmp_path / "fetched"
    shutil.copytree(second / "backups", folder)
    archive = next(folder.glob("backup-*.tar.gz"))
    run([str(released(env) / "restore.sh"), str(archive), "v1"], env, 3)  # paused at a YOUR TURN
    assert (node / "restore" / "source-folder").read_text().strip() == str(folder.resolve())
    state = tmp_path / "timer-state"
    state.mkdir()
    other = tmp_path / "other-fetch"
    other.mkdir()
    (state / "fetched").write_text(
        f"{int(time.time()) - 40 * 86400} {folder.resolve()}\n{int(time.time()) - 40 * 86400} {other.resolve()}\n"
    )
    renv, data, _ = retention(tmp_path / "ret")
    data.rename(tmp_path / "ret" / "unused")
    renv |= {"CUNHO_DATA": str(node / "data"), "CUNHO_STATE": str(state), "CUNHO_UID": str(os.getuid())}
    subprocess.run([str(PILOT / "log-retention.sh")], env=renv, capture_output=True, text=True)
    assert not other.exists(), "the run reached the fetched folders"
    assert folder.exists(), "kept while the restore begun from an archive in it has not ended"
