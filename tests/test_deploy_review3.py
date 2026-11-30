"""The third review of the deployment scripts (review-ops-3.md): M1, M2, L1, L2, L4, L5, L7, I5, I6, I8, I9.

Run as the scripts run on the node: each through its shebang, from a tagged clone, with real git (and real gpg for
the signed-tag case). Linux or a Mac, not root."""

from __future__ import annotations

import io
import os
import pty
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cunho_verifier import cli
from tests.test_deploy_pilot import (
    PILOT,
    ROOT,
    made_backup,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    node_environ,
    node_with_secrets,
    released,
    restore_env,
    run,
    second_host,
    stand_ins,
    tag_repo,
)

GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]


# --- M1: the signed tag's own name -------------------------------------------------------------------------------


def test_an_older_signed_tag_under_a_newer_name_is_refused_with_real_gpg(tmp_path: Path) -> None:
    """M1: refs/tags/v2 repointed at v1's signed tag object passed the signature and fingerprint checks: a
    downgrade to an older, signed release. Real git and real gpg, in a keyring of their own."""
    home = Path(tempfile.mkdtemp(prefix="g", dir="/tmp"))  # (a short path: gpg-agent's socket must fit)
    try:
        env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(home), "HOME": str(tmp_path)}
        home.chmod(0o700)

        def gpg(*args: str) -> str:
            return subprocess.run(["gpg", "--batch", "--quiet", *args], env=env, capture_output=True, text=True,
                                  check=True).stdout  # fmt: skip

        gpg("--passphrase", "", "--quick-gen-key", "Release <release@pilot.test>", "ed25519", "sign", "never")
        listed = gpg("--with-colons", "--fingerprint", "release@pilot.test")
        release = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
        src = tmp_path / "src"
        git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "gpg.program=gpg"]
        subprocess.run(["git", "init", "-q", str(src)], env=env, check=True)

        def commit_and_tag(name: str) -> str:
            (src / "file").write_text(name)
            subprocess.run([*git, "add", "file"], env=env, check=True)
            subprocess.run([*git, "commit", "-q", "--no-gpg-sign", "-m", name], env=env, check=True)
            subprocess.run([*git, "-c", f"user.signingkey={release}", "tag", "-s", "-m", name, name], env=env,
                           check=True)  # fmt: skip
            return subprocess.run([*git, "rev-parse", f"{name}^{{commit}}"], env=env, capture_output=True,
                                  text=True).stdout.strip()  # fmt: skip

        old = commit_and_tag("v1")
        new = commit_and_tag("v2")
        pinned = tmp_path / "release-key.fpr"
        pinned.write_text(release + "\n")
        env |= {"PILOT_SRC": str(src), "PILOT_RELEASE_FPR": str(pinned), "PILOT_DIR": str(tmp_path / "node")}

        def verify(tag: str) -> subprocess.CompletedProcess[str]:
            script = f'set -euo pipefail; . "{PILOT / "common.sh"}"; verify_release_tag {tag}'
            return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

        assert verify("v2").stdout.strip() == new and verify("v1").stdout.strip() == old
        # The mirror (or anyone who can write to the clone's refs) points v2 at v1's signed object.
        v1_object = subprocess.run([*git, "rev-parse", "refs/tags/v1"], env=env, capture_output=True,
                                   text=True).stdout.strip()  # fmt: skip
        subprocess.run([*git, "update-ref", "refs/tags/v2", v1_object], env=env, check=True)
        assert subprocess.run([*git, "verify-tag", "v2"], env=env, capture_output=True).returncode == 0, (
            "git itself verifies it: the signature is good, only the name is not"
        )
        refused = verify("v2")
        assert refused.returncode != 0 and "is the signed tag 'v1'" in refused.stderr and "downgrade" in refused.stderr
        # The typed bootstrap's own line catches it too.
        typed = subprocess.run(
            ["bash", "-c", f"git -C {src} cat-file tag refs/tags/v2 | sed -n '1,/^$/s/^tag //p'"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        assert typed == "v1"
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


def test_every_typed_bootstrap_checks_the_tag_s_own_name_and_the_release_file_takes_it_from_the_object(
    tmp_path: Path,
) -> None:
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    # Section 3 step 3 (the node), 4.8 (a release), the second host's own bootstrap: bootstrap.sh, which checks the
    # name (test_deploy_review4.py runs it with real gpg).
    assert guide.count("bash /root/bootstrap.sh ") >= 3
    assert "named=" in (PILOT / "bootstrap.sh").read_text()
    for script in ("deploy.sh", "install.sh", "restore.sh"):
        assert 'write_release "$(verified_name' in (PILOT / script).read_text(), script
    # With the stand-in verify-tag (it signs whatever it is asked): a v2 that is v1's object is still refused.
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    assert cli.main(["init"], io.StringIO(), node_environ(node)) == 0
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    (node / "release").write_text("current=v0\nprevious=\n")
    src = tag_repo(tmp_path)
    env = stand_ins(tmp_path, node) | {"PILOT_SRC": str(src)}
    v1_object = subprocess.run(["git", "-C", str(src), "rev-parse", "refs/tags/v1"], capture_output=True, text=True,
                               check=True).stdout.strip()  # fmt: skip
    subprocess.run(["git", "-C", str(src), "update-ref", "refs/tags/v2", v1_object], check=True)
    refused = run([str(released(env) / "deploy.sh"), "release", "v2"], env, 1)
    assert "is the signed tag 'v1'" in refused.stderr
    assert (node / "release").read_text() == "current=v0\nprevious=\n"


# --- M2: an archive through a pty ---------------------------------------------------------------------------------


def through_a_pty(data: bytes) -> bytes:
    """What `ssh -t ... cat` hands over: the bytes written to a terminal, as its master side reads them."""
    master, slave = pty.openpty()
    source = tempfile.NamedTemporaryFile(delete=False)
    source.write(data)
    source.close()
    try:
        writer = subprocess.Popen(["cat", source.name], stdout=slave, stdin=subprocess.DEVNULL)
        os.close(slave)
        out = bytearray()
        while True:
            try:
                piece = os.read(master, 65536)
            except OSError:  # (Linux: EIO once the writer has closed its side)
                break
            if not piece:
                break
            out += piece
        writer.wait()
        return bytes(out)
    finally:
        os.close(master)
        os.unlink(source.name)


def test_an_archive_fetched_through_a_pty_is_refused_and_the_refusal_points_at_the_fetch(tmp_path: Path) -> None:
    """M2 (third review): runbook 5's `ssh -t ... tar -cf -` turned every line end into two bytes; every seal then
    failed, and the refusal said the archives may have been planted. The fetch is fetch.sh now (its sha256 checked
    on the node: test_deploy_review4.py); a copy made otherwise is refused here, and the refusal says to look at the
    fetch first. (SHA256SUMS, which no procedure makes any more, is not read: the sixth review's I1.)"""
    second, k0, _, _ = made_backup(tmp_path)
    real = next((second / "backups").glob("backup-*.tar.gz"))
    fetched = tmp_path / "fetched"
    fetched.mkdir()
    mangled = through_a_pty(real.read_bytes())
    assert mangled != real.read_bytes(), "a pty changes a binary stream (ONLCR)"
    (fetched / real.name).write_bytes(mangled)
    shutil.copy(f"{real}.seal", fetched / f"{real.name}.seal")
    (fetched / "SHA256SUMS").write_text(f"{'0' * 64}  ./{real.name}\n")  # planted by the second host: ignored
    env, node = restore_env(tmp_path, k0)
    refused = run([str(released(env) / "restore.sh"), str(fetched), "v1"], env, 1)
    assert "FIRST: were they fetched with fetch.sh get" in refused.stderr
    assert not (node / "data").exists(), "nothing was unpacked"
    # Fetched as the runbook says (a file, byte for byte): taken, whatever a SHA256SUMS beside it says.
    (fetched / real.name).write_bytes(real.read_bytes())
    env3, _ = restore_env(tmp_path / "third", k0)
    taken = run([str(released(env3) / "restore.sh"), str(fetched), "v1"], env3, 3)
    assert f"{real.name}: sealed by this node's key" in taken.stdout
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert "cunho-fetch pack <you>" in guide and "fetch.sh get --local /root/fetch.tar" in guide
    assert "SHA256SUMS" not in guide and "SHA256SUMS" not in (PILOT / "restore.sh").read_text()
    assert "O_EXCL | os.O_NOFOLLOW, 0o600" in (PILOT / "fetch.sh").read_text()  # (written by tarfile, mode 600)


# --- L1, I9: release, rollback, put-back, from the clone --------------------------------------------------------


def test_release_rollback_and_put_back_run_from_the_clone_on_the_rolled_back_tag(tmp_path: Path) -> None:
    """L1: after a rollback the clone stayed on the newer tag, so put-back (the next step it printed), restart,
    proxy and host all refused. I9: the rollback copies piled up, each with every till's token hash."""
    node = node_with_secrets(tmp_path / "node", os.urandom(32))
    assert cli.main(["init"], io.StringIO(), node_environ(node)) == 0
    (node / "compose.yaml").write_text("services: {}\n")
    (node / "pilot.env").write_text("VERIFIER_URL=https://api.node.test\n")
    (node / "release").write_text("current=v0\nprevious=\n")
    src = tag_repo(tmp_path)
    git = ["git", "-C", str(src), *GIT_ID]
    # v2's deploy.sh is not v1's: the rollback starts from v2's and checks the clone out on v1 while it runs.
    script = src / "deploy" / "pilot" / "deploy.sh"
    script.write_text(script.read_text().replace("umask 022\n", 'umask 022\necho "this is the deploy.sh of v2"\n', 1))
    subprocess.run([*git, "commit", "-q", "-am", "v2"], check=True)
    subprocess.run([*git, "tag", "-a", "-m", "v2", "--no-sign", "v2"], check=True)
    subprocess.run([*git, "checkout", "-q", "--detach", "v1"], check=True)
    env = stand_ins(tmp_path, node) | {"PILOT_SRC": str(src)}
    # Old copies of earlier releases: only the three newest stay.
    (node / "rollback").mkdir(mode=0o700)
    for n, name in enumerate(("v-3", "v-2", "v-1", "v0")):
        (node / "rollback" / f"applied.json.before-{name}").write_text("{}")
        os.utime(node / "rollback" / f"applied.json.before-{name}", (1_700_000_000 + n, 1_700_000_000 + n))
    run([str(released(env) / "deploy.sh"), "release", "v1"], env)
    subprocess.run([*git, "checkout", "-q", "--detach", "v2"], check=True)  # the bootstrap of 4.8
    run([str(released(env) / "deploy.sh"), "release", "v2"], env)
    assert (node / "release").read_text() == "current=v2\nprevious=v1\n"
    kept = sorted(path.name for path in (node / "rollback").iterdir())
    assert kept == ["applied.json.before-v0", "applied.json.before-v1", "applied.json.before-v2"], kept
    rolled = run([str(released(env) / "deploy.sh"), "rollback"], env)
    assert rolled.stdout.count("this is the deploy.sh of v2") == 1, "v2's script ran the rollback, to its end"
    assert f"the clone {src} is now on v1 (verified)" in rolled.stdout and "What changed (rollback)" in rolled.stdout
    assert f"{src}/deploy/pilot/deploy.sh host" in rolled.stdout, "it says the host files are still v2's"
    assert f"{src}/deploy/pilot/deploy.sh put-back v2" in rolled.stdout
    head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout
    assert head == subprocess.run([*git, "rev-parse", "v1^{commit}"], capture_output=True, text=True).stdout
    assert (node / "release").read_text() == "current=v1\nprevious=v2\n"
    # The next commands it names run, from the clone as it now is.
    put = run([str(released(env) / "deploy.sh"), "put-back", "v2"], env)
    assert "put back: the applied set kept before v2" in put.stdout
    assert "this is the deploy.sh of v2" not in put.stdout, "put-back runs v1's script"
    run([str(released(env) / "deploy.sh"), "restart"], env)
    # A rollback whose older tag does not verify leaves the clone, the image and the release as they were.
    run([str(released(env) / "deploy.sh"), "release", "v2"], env, 1)  # (the clone is on v1: refused, nothing moves)
    subprocess.run([*git, "checkout", "-q", "--detach", "v2"], check=True)
    run([str(released(env) / "deploy.sh"), "release", "v2"], env)
    refused = run([str(released(env) / "deploy.sh"), "rollback"], env | {"STUB_SIGNER": "F" * 40}, 1)
    assert "not by the release key" in refused.stderr
    assert (node / "release").read_text() == "current=v2\nprevious=v1\n"


# --- L2: a set write during a backup ---------------------------------------------------------------------------


def test_a_set_write_while_a_backup_runs_starts_one_more(tmp_path: Path) -> None:
    """L2: the path unit does not watch while the backup it queued runs, so a write then had no backup of its own.
    backup.sh compares the set before it packed with the set at its end, and starts one more wait (CUNHO_AGAIN)."""
    second, _, old, env = made_backup(tmp_path)
    again = tmp_path / "again"
    starts = tmp_path / "starts"
    again.write_text(f'#!/usr/bin/env bash\necho started >> "{starts}"\n')
    again.chmod(0o755)
    env = env | {"CUNHO_AGAIN": str(again)}
    time.sleep(1.1)
    quiet = run([str(PILOT / "backup.sh")], env)
    assert not starts.exists() and "one more follows" not in quiet.stdout, "no write, no second backup"
    # A till revoked while the backup runs (here: while the counters are exported, after the set was packed).
    export = tmp_path / "export"
    export.write_text(
        "#!/usr/bin/env bash\n"
        f'printf " " >> "{old / "data" / "applied.json"}"\n'
        "echo '{\"cantina|2026-11|accepted\":7}'\n"
    )
    export.chmod(0o755)
    time.sleep(1.1)
    written = run([str(PILOT / "backup.sh")], env | {"CUNHO_EXPORT": str(export)})
    assert "one more follows" in written.stdout and starts.read_text() == "started\n"
    time.sleep(1.1)
    unset = run([str(PILOT / "backup.sh")], {k: v for k, v in env.items() if k != "CUNHO_AGAIN"} | {
        "CUNHO_EXPORT": str(export)})  # fmt: skip
    assert "CUNHO_AGAIN is not set" in unset.stderr
    assert (
        "CUNHO_AGAIN=systemctl start --no-block cunho-backup-soon.service" in (PILOT / "timers.env.example").read_text()
    )
    soon = (PILOT / "cunho-backup-soon.service").read_text()
    assert "Type=oneshot" in soon and "ExecStartPost=/bin/systemctl start --no-block cunho-backup.service" in soon
    assert len(list((second / "backups").glob("backup-*.tar.gz"))) == 4


# --- L4: an empty or cut log copy ------------------------------------------------------------------------------


def test_a_restore_refuses_an_empty_or_cut_log_copy_unless_told(tmp_path: Path) -> None:
    """L4: a copy fetched by a sudo that wanted a terminal is empty; a cut connection leaves it short. Either lost
    every revocation after the archive without a word."""
    second, k0, old, _ = made_backup(tmp_path)
    env, node = restore_env(tmp_path, k0)
    restore = [str(released(env) / "restore.sh"), str(second / "backups"), "v1"]
    assert "operator.log.second" in run(restore, env, 3).stderr
    (node / "restore" / "done" / "10-timers").touch()
    copy = node / "restore" / "operator.log.second"
    copy.write_text("")
    empty = run(restore, env, 3)
    assert "is empty, or lacks the archive's last operator-log line" in empty.stderr
    assert "--log-copy-as-is" in empty.stderr
    lines = (old / "data" / "operator.log").read_text().splitlines(keepends=True)
    # (The node's line that it sent the archive is written after the archive was made: not in it.)
    lines = [line for line in lines if " backup: sent backup-" not in line]
    copy.write_text("2026-11-24T08:00:00Z note: a line, and not the archive's last\n")
    cut = run(restore, env, 3)
    assert "lacks the archive's last operator-log line" in cut.stderr and lines[-1].strip()[:40] in cut.stderr
    # Told, with the same arguments otherwise: it goes on (the flag is not part of what the restore began with).
    told = run([str(released(env) / "restore.sh"), "--log-copy-as-is", str(second / "backups"), "v1"], env, 3)
    assert "lacks the archive's last" not in told.stderr and "begun with other arguments" not in told.stderr
    # A whole copy needs no flag.
    copy.write_text("".join(lines) + "2026-11-25T09:00:00Z note: after the archive\n")
    whole = run(restore, env, 3)
    assert "lacks the archive's last" not in whole.stderr


# --- L5: one filter for what the container writes ---------------------------------------------------------------


def test_what_a_verifier_command_prints_is_filtered_and_its_status_kept(tmp_path: Path) -> None:
    """L5: one filter (printable) for every place the container's text reaches the terminal, the status kept."""
    script = (
        f'set -euo pipefail; PILOT_DIR="{tmp_path}"; . "{PILOT / "common.sh"}"\n'
        "compose() { printf 'party \\033[2K\\033]0;title\\007name\\n' >&2; printf 'ok \\233J\\n'; return 4; }\n"
        "running() { return 0; }\n"
        'verifier status && code=0 || code=$?; echo "code=$code"\n'
        'filtered compose x && code=0 || code=$?; echo "code=$code"\n'
    )
    said = subprocess.run(["bash", "-c", script], capture_output=True, env={"PATH": os.environ["PATH"]})
    assert b"\x1b" not in said.stdout and b"\x07" not in said.stdout and b"\x9b" not in said.stdout
    assert said.stdout.count(b"code=4") == 2 and b"party ?[2K?]0;title?name" in said.stdout
    for script_name in ("deploy.sh", "restore.sh"):
        text = (PILOT / script_name).read_text()
        for number, line in enumerate(text.splitlines(), 1):
            if ("compose run" in line or "compose exec" in line or "cunho_verifier backup verify" in line) and (
                not line.lstrip().startswith("#")
            ):
                context = "\n".join(text.splitlines()[number - 5 : number + 1])
                assert "filtered" in context or "printable" in context or "verify_seal" in context, (script_name, line)
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert """| python3 -I /srv/pilot/src/deploy/pilot/printable.py; return "${PIPESTATUS[0]}"; }""" in guide


def test_the_filter_lets_the_party_s_words_through_and_stops_every_control(tmp_path: Path) -> None:
    """Trial 1, finding 14: the filter was a byte filter (tr in the C locale): every letter of the party's
    Portuguese words reached the terminal as ??, and the operator could not read them as the till shows them."""
    words = "Este cartão não é de um emissor aceite: peça ajuda no balcão. Ç Ã É\tfim\n"
    nasty = "a\x1b[2Kb\x07c\u009b2Jd‮evil​e\r\n".encode() + b"\xff\xfe raw\n" + b"\x9bJ\n"
    ran = subprocess.run([sys.executable, "-I", str(PILOT / "printable.py")], input=words.encode() + nasty,
                         capture_output=True, check=True)  # fmt: skip
    out = ran.stdout.decode("utf-8")
    assert out.startswith(words), out
    rest = out[len(words) :]
    assert rest == "a?[2Kb?c?2Jd?evil?e?\n?? raw\n?J\n", repr(rest)
    # The same through common.sh's printable (what deploy logs, oplog and status use) and through the guide's cv().
    script = f'PILOT_DIR="{tmp_path}"; . "{PILOT / "common.sh"}"; printf "%s" "$1" | printable'
    said = subprocess.run(["bash", "-c", script, "_", words], capture_output=True, text=True, check=True)
    assert said.stdout == words


# --- L7: the log copy's one mark ---------------------------------------------------------------------------------


def test_the_log_copy_keeps_one_mark_and_takes_an_old_one_once(tmp_path: Path) -> None:
    """L7: the digest was written before the offset; a stop between them made a false 'rewritten' notice and sent
    the whole log again. One mark, `<sent> <digest>`, replaced whole; a mark of the release before is taken."""
    data, state = tmp_path / "data", tmp_path / "state"
    data.mkdir()
    second, ssh = second_host(tmp_path)
    env = {"PATH": os.environ["PATH"], "CUNHO_DATA": str(data), "CUNHO_STATE": str(state), "CUNHO_SECOND": str(ssh)}
    log = data / "operator.log"
    first = "2026-11-25T10:00:00Z init\n"
    log.write_text(first)
    run([str(PILOT / "log-copy.sh")], env)
    sent, digest = (state / "log.offset").read_text().split()
    assert int(sent) == len(first) and len(digest) == 64 and not (state / "log.offset.sha256").exists()
    # The two files of the release before: the offset alone, its digest beside.
    (state / "log.offset").write_text(f"{sent}\n")
    (state / "log.offset.sha256").write_text(f"{digest}\n")
    log.write_text(first + "2026-11-25T10:01:00Z note: one more\n")
    run([str(PILOT / "log-copy.sh")], env)
    copy = (second / "operator.log").read_text()
    assert copy == log.read_text(), "only the new line was sent, and no 'rewritten' notice"
    assert not (state / "log.offset.sha256").exists() and len((state / "log.offset").read_text().split()) == 2


# --- I5, I6, I8 --------------------------------------------------------------------------------------------------


def test_the_small_ones_of_the_third_review_text() -> None:
    common = (PILOT / "common.sh").read_text()
    # I5: the backup's own check container carries the project's label, so alone_on_host does not count it.
    assert "--label com.docker.compose.project=cunho-pilot" in (PILOT / "timers.env.example").read_text()
    assert "--label com.docker.compose.project=$PROJECT" in common  # (install's check of CUNHO_CHECK)
    # I6: a release restarts the long-running unit and the path unit it reinstalls, and enables new units.
    assert "systemctl try-restart cunho-watchdog-mark.service cunho-backup.path" in common
    # I8: as root, no environment variable alone changes what a root script trusts.
    assert "if [[ $EUID -eq 0 ]]; then\n  unset PILOT_HOST_ROOT PILOT_RELEASE_FPR PILOT_OWNER_UID" in common
    assert "if [[ $EUID -eq 0 ]]; then" in (PILOT / "host-check.sh").read_text()
    retention, watch = (PILOT / "log-retention.sh").read_text(), (PILOT / "retention-watch.sh").read_text()
    assert "if [[ $EUID -eq 0 ]]; then unset CUNHO_VAR_LOG CUNHO_LASTLOG2; fi" in retention
    assert "if [[ $EUID -eq 0 ]]; then unset CUNHO_LIB CUNHO_CHANNELS; fi" in watch
    # I1, I3: the comments say what is so.
    assert "is not something an intruder in the container can" not in common
    assert "not touched by these rules" not in (PILOT / "egress.sh").read_text()
