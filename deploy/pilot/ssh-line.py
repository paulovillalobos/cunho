"""Whether the node's CUNHO_SECOND line (timers.env) reaches the second host only under the key pinned for it; and,
with `--run`, that very command run, the words judged being the words run. Installed as
/usr/local/lib/cunho/ssh-line.py; every use of the line goes through common.sh's second_judged and second_run, which
call this (install.sh, backup.sh, log-copy.sh, log-retention.sh, host-check.sh).

    python3 -I ssh-line.py <the pinned known_hosts file> <the CUNHO_SECOND line>
    python3 -I ssh-line.py --run <the pinned known_hosts file> <the CUNHO_SECOND line> <request>...

The line is no longer judged as free text that a shell may split otherwise (the third attack's N1: a form feed cut
the line here and not in bash, an option bundled after another passed, a -F file with `Match exec` said one thing
to the check and another to the run). It holds (exit 0, one line `pinned: <user@host> under <file>`) only when:
- every character is one of a small set: letters, digits, the space, and `. _ / = @ : , + -` (no tab, no line end,
  no form feed, no other control or non-ASCII character, no quote, backslash, `$`, `~`, `%` or wildcard), so the
  words are the line cut at its spaces, as bash cuts an unquoted ${CUNHO_SECOND}, and nothing in them expands;
- its first word is `ssh` or `/usr/bin/ssh`, resolving to /usr/bin/ssh (as root; a test names its own ssh in
  CUNHO_SSH_BIN), and the next two are `-F none`: ssh reads no configuration file at all, neither root's
  ~/.ssh/config nor /etc/ssh/ssh_config and what it includes, so no Match, Include or Host block of any file can
  change what is judged here (-F none, not a file of the pilot's own: there is then no file whose owner, mode and
  content must be checked too, and OpenSSH has taken `-F none` for years, Ubuntu 24.04's 9.6 included);
- then each option is a word of its own, followed by its value as the next word: -i <full path>, -p <port>, or
  -o <Name>=<value> for a Name of OPTIONS, each at most once; any other word that starts with `-` (a bundled -4F,
  -oName=value, -S, -J, -W, -N, -E, -f, -M, another -F) is refused; and the last word, the only one that is not an
  option or its value, is the destination <user>@<host>;
- `ssh -G` of exactly those words (with the request, and in the environment, of the run, for `--run`) then
  confirms: stricthostkeychecking yes, batchmode yes, userknownhostsfile exactly the pinned file,
  globalknownhostsfile /dev/null or the pinned file (never /etc/ssh/ssh_known_hosts, whose keys would be taken
  too), no knownhostscommand, proxycommand, proxyjump or hostkeyalias, no control socket (controlpath none,
  controlmaster no), updatehostkeys, verifyhostkeydns, permitlocalcommand and forwardagent no, no localcommand or
  remotecommand, a plain session.
Otherwise it says which of them does not hold, and ends with 1 (and `--run` runs nothing).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

SSH = "/usr/bin/ssh"
ALLOWED = re.compile(r"[A-Za-z0-9 ._/=@:,+-]+")
# The options a line may set with -o (timers.env.example's, and the port): any other is refused by its name.
OPTIONS = {
    name.lower(): name
    for name in (
        "BatchMode",
        "StrictHostKeyChecking",
        "UserKnownHostsFile",
        "GlobalKnownHostsFile",
        "UpdateHostKeys",
        "ConnectTimeout",
        "ServerAliveInterval",
        "ServerAliveCountMax",
        "IdentitiesOnly",
        "Port",
    )
}
DESTINATION = re.compile(r"[A-Za-z0-9._-]{1,32}@[A-Za-z0-9.:-]{1,253}")
REQUEST = re.compile(r"[A-Za-z0-9._:][A-Za-z0-9 ._:-]{0,300}")


def words_of(line: str) -> tuple[list[str], str | None]:
    """The line's words as bash will cut them, or what refuses it."""
    for character in line:
        if not ALLOWED.fullmatch(character):
            return [], (
                f"it holds the character {character!r}: only letters, digits, the space and . _ / = @ : , + - are "
                "taken (no tab, line end, form feed, quote, backslash, $, ~, % or wildcard)"
            )
    return [word for word in line.split(" ") if word], None


def grammar(words: list[str]) -> str | None:
    """None when the words are `ssh -F none`, options each a word of its own with its value, and the destination."""
    if not words:
        return "the line is empty"
    if words[0] not in ("ssh", SSH):
        return f"its first word is {words[0]!r}: only ssh (or {SSH}) is taken, never another command around it"
    if words[1:3] != ["-F", "none"]:
        return "its first words are not `ssh -F none` (no configuration file is read: timers.env.example's line)"
    seen: set[str] = set()
    rest = words[3:]
    while len(rest) > 1:
        flag, value = rest[0], rest[1]
        if flag == "-i":
            if not re.fullmatch(r"/[A-Za-z0-9._/-]{1,200}", value):
                return f"-i {value!r} is not a key file named by its full path"
            name = "-i"
        elif flag == "-p":
            if not re.fullmatch(r"[1-9][0-9]{0,4}", value):
                return f"-p {value!r} is not a port"
            name = "port"
        elif flag == "-o":
            option, equals, setting = value.partition("=")
            if option.lower() not in OPTIONS or not equals or not setting:
                return f"-o {value!r}: only {', '.join(sorted(OPTIONS.values()))}, each as -o <Name>=<value>"
            name = option.lower()
        elif flag.startswith("-"):
            return f"the option {flag!r} is refused: only -F none, -i, -p and -o, each a word of its own"
        else:
            return f"{flag!r} stands before the destination: only options and their values do"
        if name in seen:
            return f"{name} is given twice (ssh takes the first: one value only)"
        seen.add(name)
        rest = rest[2:]
    if len(rest) != 1 or not DESTINATION.fullmatch(rest[0]):
        return "the line does not end with the destination <user>@<host> alone"
    return None


def judge(pinned: str, line: str, request: list[str] | None = None) -> str | None:
    """None when the line pins; else what does not hold."""
    words, wrong = words_of(line)
    if wrong is None:
        wrong = grammar(words)
    if wrong is not None:
        return wrong
    expected = SSH if os.geteuid() == 0 else os.environ.get("CUNHO_SSH_BIN", SSH)
    found = shutil.which("ssh") if words[0] == "ssh" else words[0]
    if found is None or os.path.realpath(found) != os.path.realpath(expected):
        return f"ssh resolves to {found!r}, not {expected}"
    for word in request or []:
        if not REQUEST.fullmatch(word):
            return f"the request {word[:40]!r} is not one of the receiver's words"
    try:
        said = subprocess.run(
            [expected, "-G", *words[1:], *(request or [])],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"ssh -G could not run ({exc})"
    if said.returncode != 0:
        return "ssh -G refused the line: " + (said.stderr.strip().splitlines() or ["(no word)"])[-1][:200]
    config: dict[str, str] = {}
    for row in said.stdout.splitlines():
        name, _, value = row.partition(" ")
        config.setdefault(name.lower(), value.strip())
    wrong_ones = []
    if config.get("stricthostkeychecking") not in ("yes", "true"):
        wrong_ones.append(f"stricthostkeychecking is {config.get('stricthostkeychecking')!r}, not yes")
    if config.get("batchmode") not in ("yes", "true"):
        wrong_ones.append("batchmode is not yes")
    if config.get("userknownhostsfile") != pinned:
        wrong_ones.append(f"userknownhostsfile is {config.get('userknownhostsfile')!r}, not exactly {pinned}")
    if config.get("globalknownhostsfile") not in ("/dev/null", pinned):
        wrong_ones.append(
            f"globalknownhostsfile is {config.get('globalknownhostsfile')!r}, not /dev/null (or exactly {pinned})"
        )
    for name in ("knownhostscommand", "proxycommand", "proxyjump", "hostkeyalias", "controlpath", "localcommand"):
        if config.get(name, "none") not in ("none", ""):
            wrong_ones.append(f"{name} is set ({config[name][:80]!r})")
    if config.get("remotecommand", "none") not in ("none", ""):
        wrong_ones.append("remotecommand is set")
    for name in ("updatehostkeys", "verifyhostkeydns", "permitlocalcommand", "controlmaster", "forwardagent"):
        if config.get(name, "no") not in ("no", "false"):
            wrong_ones.append(f"{name} is {config[name]!r}, not no")
    for name, plain in (("sessiontype", "default"), ("stdinnull", "no"), ("forkafterauthentication", "no")):
        if config.get(name, plain) != plain:
            wrong_ones.append(f"{name} is {config[name]!r}, not {plain}")
    if wrong_ones:
        return "; ".join(wrong_ones)
    return None


def main(argv: list[str]) -> int:
    run = bool(argv) and argv[0] == "--run"
    if run:
        argv = argv[1:]
    if len(argv) < 2 or (not run and len(argv) != 2) or (run and len(argv) < 3):
        print(
            "usage: ssh-line.py <the pinned known_hosts file> <the CUNHO_SECOND line>\n"
            "       ssh-line.py --run <the pinned known_hosts file> <the CUNHO_SECOND line> <request>...",
            file=sys.stderr,
        )
        return 2
    pinned, line, request = argv[0], argv[1], argv[2:]
    if not pinned.startswith("/"):
        print("the pinned known_hosts file must be named by its full path", file=sys.stderr)
        return 2
    wrong = judge(pinned, line, request if run else None)
    if wrong is not None:
        print(f"CUNHO_SECOND does not pin the second host's key: {wrong}" + (": nothing was sent" if run else ""),
              file=sys.stderr)  # fmt: skip
        return 1
    words = [word for word in line.split(" ") if word]
    if run:
        # The very words judged, with the very request and environment ssh -G was given: nothing in between.
        ssh = SSH if os.geteuid() == 0 else os.environ.get("CUNHO_SSH_BIN", SSH)
        os.execv(ssh, [ssh, *words[1:], *request])
    print(f"pinned: {words[-1]} under {pinned}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
