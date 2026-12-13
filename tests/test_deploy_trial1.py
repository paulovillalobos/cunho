"""The first real installation (2026-11-25): what an operator following
docs/VERIFIER-OPERATIONS.md literally on two fresh Ubuntu 24.04 machines found, each held here where a test can prove it
without root. (The rest is in the tests of the scripts concerned, each marked "Trial 1, finding <n>".)"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from tests.test_deploy_pilot import (
    PILOT,
    ROOT,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
    pinned,
    vouch,
)

GUIDE = ROOT / "docs" / "VERIFIER-OPERATIONS.md"
FAKE_PYTHON = """#!/bin/bash
# A stand-in for python3 and for the environment's own python: no network, no real environment.
case "$*" in
  *"import ensurepip, venv"*) exit "${STUB_NO_VENV:-0}" ;;
  "-m venv "*) mkdir -p "$3/bin" && cp "$0" "$3/bin/python" && echo made > "$3/made"; exit 0 ;;
  *"pip install"*) echo "pip $*" >> "$STUB_LOG"; exit "${STUB_PIP:-0}" ;;
  *"import cryptography, httpx, cbor2, cunho_verifier.probe"*) [[ ! -e "$PYTHONPATH/../no-import" ]]; exit $? ;;
  *platform*) echo 3.12.3 ;;
esac
"""


def probe_env(tmp_path: Path, **stub: str) -> subprocess.CompletedProcess[str]:
    src, bin_ = tmp_path / "src", tmp_path / "bin"
    (src / "deploy").mkdir(parents=True, exist_ok=True)
    (src / "src").mkdir(exist_ok=True)
    (src / "deploy" / "requirements.txt").write_text("httpx==0.28.1 --hash=sha256:" + "0" * 64 + "\n")
    bin_.mkdir(exist_ok=True)
    (bin_ / "python3").write_text(FAKE_PYTHON)
    (bin_ / "python3").chmod(0o755)
    env = {"PATH": f"{bin_}:{os.environ['PATH']}", "STUB_LOG": str(tmp_path / "stub.log")} | stub
    return subprocess.run([str(PILOT / "probe-env.sh"), str(src), str(tmp_path / "venv")], env=env,
                          capture_output=True, text=True)  # fmt: skip


def test_the_probe_runs_in_an_environment_made_from_the_hash_pinned_lock(tmp_path: Path) -> None:
    """Finding 3: Ubuntu's own packages cannot run the probe (httpx and cbor2 missing; cryptography 41, the code needs
    43): an environment from deploy/requirements.txt, hashes required, built wheels only, never unpinned; the unit
    and section 1's shorthand use it; a failed remake leaves the one before in place."""
    made = probe_env(tmp_path)
    assert made.returncode == 0, made.stderr
    asked = (tmp_path / "stub.log").read_text()
    assert "--require-hashes" in asked and "--only-binary :all:" in asked and "--no-deps" in asked
    assert f"-r {tmp_path / 'src' / 'deploy' / 'requirements.txt'}" in asked
    assert (tmp_path / "venv" / "bin" / "python").exists() and not (tmp_path / "venv.before").exists()
    # A remake that fails (a hash that does not match, no network): the environment before is put back.
    (tmp_path / "venv" / "made").write_text("the one before\n")
    for stub in ({"STUB_PIP": "1"}, {}):
        if not stub:  # (the import is checked with a clean environment: the stand-in reads a file instead)
            (tmp_path / "src" / "no-import").touch()
        failed = probe_env(tmp_path, **stub)
        assert failed.returncode == 1 and "is back in place" in failed.stderr, failed.stderr
        assert (tmp_path / "venv" / "made").read_text() == "the one before\n"
    assert "apt-get install -y python3-venv" in probe_env(tmp_path, STUB_NO_VENV="1").stderr
    unit = (PILOT / "cunho-probe.service").read_text()
    assert "ExecStart=/opt/cunho-probe-venv/bin/python -m cunho_verifier.probe run" in unit
    assert "Environment=PYTHONPATH=/srv/cunho-src/src" in unit
    guide = GUIDE.read_text()
    shorthand = (
        "probe() { PYTHONPATH=/srv/cunho-src/src PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python "
        '-m cunho_verifier.probe "$@"; }'
    )
    assert shorthand in guide  # (finding 4: the shorthand had no PYTHONPATH)
    assert re.search(r"apt-get install -y [^\n]*python3-venv", guide)
    assert guide.count("bash /srv/cunho-src/deploy/pilot/probe-env.sh") + guide.count("bash probe-env.sh") >= 2
    # Nowhere a probe command without the code's path or with the distribution's Python.
    for text in (guide, (PILOT / "restore.sh").read_text()):
        lines = text.splitlines()
        for number, line in enumerate(lines):
            if "-m cunho_verifier.probe" in line:
                command = " ".join(lines[max(0, number - 1) : number + 1])  # (a command continued over two lines)
                assert "/opt/cunho-probe-venv/bin/python" in command and "PYTHONPATH=/srv/cunho-src/src" in command, (
                    line
                )


def test_the_restore_s_probe_round_comes_after_the_resume_in_the_script_and_in_the_guide() -> None:
    """Finding 6b: step 13 asked for an accepting probe round while the restored node was still stopped (reason
    restored), and runbook 5 put the resume after it; the printed command also lacked the probe's code path."""
    restore = (PILOT / "restore.sh").read_text()
    step = restore[restore.index("# --- 13. One probe round") : restore.index("if ! finished complete")]
    assert step.index("cv resume") < step.index("-m cunho_verifier.probe once")
    assert step.index("cv log note") < step.index("cv resume") and "cv alerts" in step
    guide = GUIDE.read_text()
    runbook = guide[guide.index("### Runbook 5") : guide.index("**What a restore loses")]
    last_stop = runbook[runbook.index("stops for the\n   last time") :]
    assert last_stop.index("`cv resume`") < last_stop.index("-m cunho_verifier.probe once")


def test_the_backup_check_gives_the_image_s_user_its_own_data_folder(tmp_path: Path) -> None:
    """Finding 7: the check container's /data was a root-owned 755 tmpfs; the image's user (10001) could not write its
    lock, and every good backup was reported as not opening under K0. Finding 26: the image's group was the first
    free system group, 999, which is systemd-journal on the host."""
    deploy = (PILOT / "deploy.sh").read_text()
    common = (PILOT / "common.sh").read_text()
    dockerfile = (PILOT / "Dockerfile").read_text()
    assert '--tmpfs "/data:uid=$RUN_UID,gid=$RUN_UID,mode=0700"' in deploy and "--tmpfs /data " not in deploy
    uid = re.search(r"^RUN_UID=(\d+)", common, re.M)
    assert uid and f"useradd --system --uid {uid[1]} --gid {uid[1]}" in dockerfile
    assert f"groupadd --system --gid {uid[1]} cunho" in dockerfile


def test_a_closed_year_s_copy_stays_while_an_archive_of_that_year_is_kept(tmp_path: Path) -> None:
    """Review 14 D-L1: a closed year's log copy holds the revocations made after that year's archives; it was deleted
    by its days alone, while an archive of that year (kept as one of the newest) still needed it for a restore."""
    received = tmp_path / "received"
    (received / "backups").mkdir(parents=True)
    old = time.mktime((2020, 6, 1, 12, 0, 0, 0, 0, -1))
    for name, when in (("backup-2020-06-01T120000Z.tar.gz", old), ("backup-2026-11-25T000000Z.tar.gz", time.time())):
        (received / "backups" / name).write_text("x")
        os.utime(received / "backups" / name, (when, when))
    (received / "operator-2020.log").write_text("x\n")
    (received / "operator-2019.log").write_text("x\n")
    os.utime(received / "operator-2019.log", (old, old))
    vouch(received)
    settings = tmp_path / "retention.env"
    settings.write_text("BACKUP_DAYS=30\nCLOSED_LOG_DAYS=30\nBACKUP_KEEP=2\n")
    settings.chmod(0o644)
    env = {"PATH": os.environ["PATH"], "RETENTION_SETTINGS": str(settings), "RETENTION_STATE": str(tmp_path / "s"),
           "FETCH_MADE": str(tmp_path / "made")}  # fmt: skip
    ran = subprocess.run([str(PILOT / "second-retention.sh"), str(received)], env=env, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    assert (received / "operator-2020.log").exists(), "an archive of 2020 still needs it"
    assert not (received / "operator-2019.log").exists(), "no archive of 2019 or before is left: past its days, gone"
    assert "operator-2020.log kept: an archive that arrived in 2020 or before is still here" in ran.stdout
    # Once the archive of 2020 is gone, the copy past its days goes.
    (received / "backups" / "backup-2020-06-01T120000Z.tar.gz").unlink()
    again = subprocess.run([str(PILOT / "second-retention.sh"), str(received)], env=env, capture_output=True, text=True)
    assert again.returncode == 0 and not (received / "operator-2020.log").exists(), again.stderr
    assert "closed years' log copies past 30 days: 1 removed" in again.stdout


def test_the_monthly_deletion_names_itself_as_installed(tmp_path: Path) -> None:
    """Finding 25: it told the operator to run `backups-expire.sh 365 --delete`, a name not installed there."""
    received = tmp_path / "received"
    (received / "backups").mkdir(parents=True)
    old = time.time() - 400 * 86400
    for name, when in (("backup-2000-01-01T000000Z.tar.gz", old), ("backup-2026-11-25T000000Z.tar.gz", time.time())):
        (received / "backups" / name).write_text("x")
        os.utime(received / "backups" / name, (when, when))
    vouch(received)
    installed = tmp_path / "sbin" / "cunho-backups-expire"
    installed.parent.mkdir()
    installed.symlink_to(PILOT / "backups-expire.sh")
    said = subprocess.run([str(installed), "365", str(received)], capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"]} | pinned(received, tmp_path / "pin"))  # fmt: skip
    assert said.returncode == 0 and f"to delete them:   cunho-backups-expire 365 --delete {received}" in said.stdout


def test_section_2_makes_everything_the_procedures_use_and_4_8_installs_it_again() -> None:
    """Findings 3, 5, 6, 16, 27 (and the improvisations of the record): the second host's block of section 2 updates
    the package lists, makes the operator's own account (fetch.sh pack <you> and the copies use it), the probe's
    folder 711 so that Caddy reaches public/, the probe's environment, and Caddy with h1 and h2 only; every file it
    installs from the verified tree is installed again at a release (4.8)."""
    guide = GUIDE.read_text()
    section2 = guide[guide.index("### The second host") : guide.index("### Which secret lives where")]
    for needed in ("apt-get update", "apt-get install -y git python3-venv caddy unattended-upgrades",
                   "adduser --disabled-password --gecos '' <you>", "/etc/sudoers.d/90-<you>",
                   "install -d -o cunho-probe -g cunho-probe -m 711 /srv/cunho-probe",
                   "bash /srv/cunho-src/deploy/pilot/probe-env.sh", "protocols h1 h2", "user_readenv=1",
                   "rm -f /var/log/syslog*", "systemctl reload caddy"):  # fmt: skip
        assert needed in section2, needed
    assert "-m 700 /srv/cunho-probe" not in guide
    block = guide[
        guide.index(
            "**The second host and the probe go with the node, the second host FIRST, then the node at once.**"
        ) :
    ]
    block = block[: block.index("```\n\n")]
    installed = set(re.findall(r"install -m [0-7]+ ([^\n]*?)(?: /usr/local| /etc/systemd)", section2))
    names = {word for group in installed for word in group.split() if "." in word or word.endswith("@.service")}
    names -= {"retention.env.example"}
    assert names, installed
    for name in sorted(names):
        assert name in block, f"4.8 does not install {name} again"


def test_the_probe_s_party_file_in_4_2_has_every_field_a_party_file_needs() -> None:
    """Finding 15: 4.2 named the id, the issuer entry and the query; `cert load probe` refused the file for want of
    privacy_url, and nine more fields were needed. The example now has every field read_party requires."""
    guide = GUIDE.read_text()
    section = guide[guide.index("### 4.2 The party `probe`") : guide.index("### 4.3")]
    example = section[section.index("```json\n") + 8 :]
    example = example[: example.index("```")]
    example = re.sub(r'<the (mdoc )?issuer entry probe init printed, its id "probe(-mdoc)?">', "{}", example)
    document = json.loads(re.sub(r"<[^>]*>", "x", example))
    required = read_party_required()
    assert {"privacy_url", "opening_hours", "rp", "words", "fallback"} <= required
    assert required <= set(document), required - set(document)
    assert document["id"] == "probe" and document["key_sha256"] == []
    assert set(document["rp"]) >= {"until", "chain", "key"}
    # Twenty-third task: the probe's mdoc query, from the start.
    assert document["queries"]["probe-mdoc"] == {
        "format": "mso_mdoc", "doctype": "app.foaap.probe.1", "namespace": "app.foaap.probe.1", "claims": ["probe"],
        "issuers": ["probe-mdoc"], "max_status_age": 600}  # fmt: skip


def read_party_required() -> set[str]:
    """The fields applied.py's read_party requires of every party file, read from its source."""
    source = (ROOT / "src" / "cunho_verifier" / "applied.py").read_text()
    body = source[source.index("def read_party(") :]
    required: set[str] = set()
    for found in re.findall(r"required \|?= \{([^}]*)\}", body[: body.index("fields = _fields(")]):
        required |= set(re.findall(r'"([a-z_0-9]+)"', found))
    return required


def test_the_two_example_party_files_of_4_1_are_whole_and_of_the_forms_verifier_md_names() -> None:
    """Twenty-third task: a customer asking for the EUDI PID in both formats, and one asking for an mDL. Each example
    has every field a party file needs; an mdoc entry has an IACA, document types, a status form and no iss; an
    mdoc query names its format, doctype and namespace; every claim asked is registered, typed."""
    guide = GUIDE.read_text()
    section = guide[guide.index("**Its issuers, of either format") : guide.index("**What `cv apply` prints for it**")]
    examples = [json.loads(re.sub(r"<[^>]*>", "x", block.split("```")[0])) for block in section.split("```json\n")[1:]]
    assert [document["id"] for document in examples] == ["banco", "rentacar"]
    required = read_party_required()
    for document in examples:
        assert required <= set(document), (document["id"], required - set(document))
        for entry in document["issuers"]:
            if entry.get("format") == "mso_mdoc":
                assert "iss" not in entry and entry["anchors"].endswith(".pem") and entry["types"]
                assert entry["status"]["form"] == "cwt" and entry["status"]["signers"]
        registered = {(r["format"], r["type"], tuple(r["path"])) for r in document["registered"]}
        for query in document["queries"].values():
            if query.get("format") == "mso_mdoc":
                assert "vct" not in query and query["namespace"]
                asked: set[tuple[Any, ...]] = {
                    ("mso_mdoc", query["doctype"], (query["namespace"], claim)) for claim in query["claims"]
                }
            else:
                asked = {("dc+sd-jwt", query["vct"], (claim,)) for claim in query["claims"]}
            assert asked <= registered, asked - registered
            assert all(len(text) <= 80 for text in document["fallback"].values())
    assert examples[0]["issuers"][0]["class"] == examples[0]["issuers"][1]["class"] == "pid"


def test_the_guide_writes_a_request_with_out_inside_the_container_s_parties_folder() -> None:
    """Finding 23 (twenty-second task): `cv cert request <party> > file` put the signing hint into the request file;
    `--out` writes the request alone. The path is the container's: /parties, the host's /srv/pilot/parties."""
    guide = GUIDE.read_text()
    assert not re.search(r"cert request <party>[^\n`]* > ", guide)
    assert guide.count("cv cert request <party> --out /parties/<party>-request.pem") == 2
    assert "/root/<party>-request.pem" not in guide
    compose = (PILOT / "compose.yaml").read_text()
    assert "- ./parties:/parties\n" in compose and "- ./marks:/run/marks:ro" in compose  # (cv alerts reads the mark)
