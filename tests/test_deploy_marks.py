"""The marks root writes for the pilot verifier to read (deploy/pilot): a start the operator announced, and an SSH
login to the node, which the process counts as an alert for its automatic stop; and what the stacks no longer say
about the software they run."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

from tests.test_deploy_ops import HOOK, installed_hook
from tests.test_deploy_pilot import (
    CHANNELS,
    PILOT,
    ROOT,
    no_real_system,  # noqa: F401  (autouse: no test reaches the real system)
)


def node_hook(tmp_path: Path, role: str = "node") -> tuple[Path, Path, Path]:
    etc, lib, marks = tmp_path / "etc" / "cunho", tmp_path / "lib", tmp_path / "marks"
    for folder in (etc, lib, marks):
        folder.mkdir(parents=True)
    (etc / "host-role").write_text(f"{role}\n")
    (etc / "login-alerts.json").write_text(json.dumps(CHANNELS))
    (etc / "login-mark-dir").write_text(f"{marks}\n")
    (lib / "alert-line.py").write_text("import time\ntime.sleep(30)\n")  # a channel that never answers
    return installed_hook(tmp_path, etc, lib), marks, etc


def test_a_login_to_the_node_leaves_the_admin_login_mark_whole_and_nothing_else(tmp_path: Path) -> None:
    hook, marks, etc = node_hook(tmp_path)
    env = {"PATH": os.environ["PATH"], "PAM_TYPE": "open_session", "PAM_USER": "paulo", "PAM_RHOST": "203.0.113.9"}
    began = time.monotonic()
    assert subprocess.run([*HOOK, str(hook)], env=env, timeout=10).returncode == 0
    assert time.monotonic() - began < 3
    first = (marks / "admin-login").read_text()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", first) and abs(int(first.split()[1]) - time.time()) < 60
    assert "paulo" not in first and "203.0.113.9" not in first
    assert oct((marks / "admin-login").stat().st_mode & 0o777) == "0o644"
    assert sorted(path.name for path in marks.iterdir()) == ["admin-login"], "written beside, renamed: nothing left"
    subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    second = (marks / "admin-login").read_text()
    assert second.split()[0] != first.split()[0], "each login a new value"
    # The end of a session leaves no mark; a link where the folder should be is not followed.
    (marks / "admin-login").unlink()
    subprocess.run([*HOOK, str(hook)], env=env | {"PAM_TYPE": "close_session"}, timeout=10, check=True)
    assert not (marks / "admin-login").exists()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "link").symlink_to(elsewhere)
    (etc / "login-mark-dir").write_text(f"{tmp_path / 'link'}\n")
    subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    assert not any(elsewhere.iterdir())


def test_a_login_to_the_second_host_leaves_the_mark_the_probe_reads_and_a_quiet_one_none(tmp_path: Path) -> None:
    """The ninth task: the probe counts a login to the second host as the verifier counts one to the node. Root's
    file, 644 (the probe, as cunho-probe, reads it and cannot write it), a new value each time; the receiving
    account's sessions (the node's timers, every minute) write none."""
    hook, marks, etc = node_hook(tmp_path, "second-host")
    (etc / "login-quiet").write_text("cunho-recv\n")
    env = {"PATH": os.environ["PATH"], "PAM_TYPE": "open_session", "PAM_USER": "cunho-recv"}
    subprocess.run([*HOOK, str(hook)], env=env, timeout=10, check=True)
    assert not any(marks.iterdir()), "the timers' sessions leave no mark"
    subprocess.run([*HOOK, str(hook)], env=env | {"PAM_USER": "paulo"}, timeout=10, check=True)
    first = (marks / "admin-login").read_text()
    assert re.fullmatch(r"[0-9a-f]{32} \d+\n", first)
    assert oct((marks / "admin-login").stat().st_mode & 0o777) == "0o644"
    subprocess.run([*HOOK, str(hook)], env=env | {"PAM_USER": "paulo"}, timeout=10, check=True)
    assert (marks / "admin-login").read_text().split()[0] != first.split()[0]
    unit = (PILOT / "cunho-probe.service").read_text()
    assert "Environment=PROBE_MARKS_DIR=/var/lib/cunho-marks" in unit
    assert "ReadOnlyPaths=/srv/cunho -/var/lib/cunho-marks" in unit
    assert (
        "install -d -m 755 /var/lib/cunho-marks && echo /var/lib/cunho-marks > /etc/cunho/login-mark-dir"
        in (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    )


def test_the_compose_files_name_the_marks_and_hide_the_server_text() -> None:
    pilot = (PILOT / "compose.yaml").read_text()
    assert "      VERIFIER_DEPLOY_MARK: /run/marks/deploy\n" in pilot
    assert "      VERIFIER_ADMIN_LOGIN_MARK: /run/marks/admin-login\n" in pilot
    assert "      - ./marks:/run/marks:ro\n" in pilot and "      - --no-server-header\n" in pilot
    assert "VERIFIER_DEMO_TILL" not in pilot, "a pilot refuses the demo till"
    demo = (ROOT / "deploy" / "compose.yaml").read_text()
    starts = re.findall(r"uvicorn", demo)
    assert len(starts) == demo.count("--no-server-header") == 4, "every uvicorn the demo starts"
    verifier = demo[demo.index("\n  verifier:\n") : demo.index("\n  caddy:\n")]
    assert '      VERIFIER_DEMO_TILL: "true"\n' in verifier
    common = (PILOT / "common.sh").read_text()
    assert "/etc/cunho/login-mark-dir" in common and "no header handler that takes Server and Via away" in common


def test_the_guide_and_deploy_read_readiness_from_the_loopback_text() -> None:
    """Public /readyz answers {"ready": ...} alone: nothing in the scripts or the guide reads the old fields there."""
    guide = (ROOT / "docs" / "VERIFIER-OPERATIONS.md").read_text()
    assert '"undelivered": 0, "generation"' not in guide and "ready true, undelivered 0" not in guide
    deploy = (PILOT / "deploy.sh").read_text()
    generation = deploy[deploy.index("generation() {") : deploy.index("}", deploy.index("generation() {"))]
    assert "operator_ready" in generation and "ready_of" not in generation
    assert "/ready" in (PILOT / "common.sh").read_text().split("operator_ready() {")[1].split("\n}\n")[0]
    for said in ("cv alerts confirm", "admin_login", "/run/marks/admin-login", "at once"):
        assert said in guide, said
