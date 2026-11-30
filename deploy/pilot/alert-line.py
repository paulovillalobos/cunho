"""One alert line to the two alert channels, from a host script: the login hook (login-alert.sh), the daily log
retention's watcher on the second host (retention-watch.sh). Plain Python 3.9+, nothing installed: the hosts do
not run the verifier's code, and these lines must not depend on the verifier's container being up.

    python3 -I alert-line.py <channels file> <line>
    python3 -I alert-line.py --check <channels file>     (only whether the file holds two channels as it must)
    python3 -I alert-line.py --spool <dir> <channels file> <line>   (a line a channel did not take is kept there)
    python3 -I alert-line.py --retry <dir> <channels file>   (send again what is kept; cunho-alert-retry.timer)

The channels file has the form of the verifier's VERIFIER_ALERTS_FILE and of the probe's alerts.json (see
src/cunho_verifier/watch.py, load_channels and Channel): exactly two channels at different providers, each
{"url": "https://...", "bearer"?: "...", "content_type"?: "text/plain" | "application/json", "body"?: "...{line}..."}.
On a host it is root's own copy, /etc/cunho/login-alerts.json (mode 600): the container cannot read or change it.

The line goes to each channel once, with at most TIMEOUT seconds for each and LIMIT for the whole run, no redirect
followed and no proxy taken from the environment. With --spool, a line is kept (one file a line and a channel,
root's, at most SPOOL_MOST) until its channel has taken it, and --retry sends it again, for SPOOL_DAYS days; without
--spool, a channel that is down misses the line, and the exit status (1) says that one did. The line is the one
the caller gives; the callers give no network address and no account name.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

TIMEOUT = 5


class Refused(Exception):
    pass


def channels_of(text: str) -> list[dict[str, Any]]:
    """The two channels, checked as the verifier checks them (watch.load_channels)."""
    try:
        listed = json.loads(text)
    except ValueError as exc:
        raise Refused("the channels file does not read as JSON") from exc
    if not isinstance(listed, list) or len(listed) != 2 or not all(isinstance(item, dict) for item in listed):
        raise Refused("the channels file must list exactly two channels")
    sites = []
    for item in listed:
        url, kind, body = item.get("url"), item.get("content_type", "text/plain"), item.get("body", "{line}")
        parts = urlsplit(url) if isinstance(url, str) else None
        host = (parts.hostname or "").rstrip(".") if parts else ""
        literal = host.replace(".", "").isdigit() or ":" in host
        if set(item) - {"url", "bearer", "content_type", "body"} or not parts or parts.scheme != "https" or literal \
                or "." not in host:  # fmt: skip
            raise Refused("a channel needs an https url on a host name, and may have a bearer, a content_type, a body")
        if kind not in ("text/plain", "application/json") or not isinstance(body, str) or "{line}" not in body:
            raise Refused("a channel's content_type is text/plain or application/json, and its body has {line}")
        bearer = item.get("bearer")
        if bearer is not None and (not isinstance(bearer, str) or not bearer or not bearer.isascii()
                                   or not bearer.isprintable()):  # fmt: skip
            raise Refused("a channel's bearer must be printable ASCII")
        sites.append(".".join(host.split(".")[-2:]))
    if sites[0] == sites[1]:
        raise Refused("the two channels must be at different providers")
    return listed


def render(channel: dict[str, Any], line: str) -> bytes:
    """The body, as watch.Channel.render makes it: the line as a JSON string's content where the type is JSON."""
    kind = channel.get("content_type", "text/plain")
    text = json.dumps(line)[1:-1] if kind == "application/json" else line
    return str(channel.get("body", "{line}")).replace("{line}", text).encode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


# No proxy from the environment (https_proxy and the like), and no redirect: the line goes to the channel named.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
LIMIT = 30  # seconds the whole run may take, whatever the channels do
SPOOL_DAYS = 7  # how long a line that a channel did not take is tried again
SPOOL_MOST = 500  # lines the spool holds at most; past that, the oldest are dropped first


def spool(folder: str, index: int, line: str) -> None:
    """Keep a line a channel did not take, for --retry: one file a line and a channel, root's, mode 600."""
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        held = sorted(name for name in os.listdir(folder) if not name.startswith("."))
        for name in held[: max(0, len(held) - SPOOL_MOST + 1)]:
            os.unlink(os.path.join(folder, name))
        name = f"{time.time():017.6f}-{index}-{os.getpid()}"
        descriptor = os.open(os.path.join(folder, f".{name}"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)  # noqa: E501
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(line)
        os.replace(os.path.join(folder, f".{name}"), os.path.join(folder, name))
    except OSError:
        pass


def unspool(folder: str, index: int, line: str) -> None:
    """Take away this run's own copy of a line a channel has now taken."""
    try:
        for name in os.listdir(folder):
            if name.endswith(f"-{index}-{os.getpid()}"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    if handle.read(400) == line:
                        os.unlink(os.path.join(folder, name))
    except OSError:
        pass


def retry(folder: str, channels: list[dict[str, Any]]) -> int:
    """Send again what the spool holds, each line to the channel that did not take it; drop what is older than
    SPOOL_DAYS. 0 when nothing is left. Each channel in turn, oldest line first: a channel that fails once is not
    tried again in this run (its lines wait for the next), so a dead channel never uses up the run's time while the
    other, healthy one waits behind it; and no send starts past the run's deadline (the alarm is the last guard)."""
    try:
        names = sorted(name for name in os.listdir(folder) if not name.startswith("."))
    except OSError:
        return 0
    deadline = time.monotonic() + LIMIT - TIMEOUT - 1
    failed: set[int] = set()
    by_channel: dict[int, list[str]] = {}
    for name in names:
        try:
            by_channel.setdefault(int(name.split("-")[1]), []).append(name)
        except (ValueError, IndexError):
            continue
    ordered = [name for index in sorted(by_channel) for name in by_channel[index]]
    left = 0
    for name in ordered:
        path = os.path.join(folder, name)
        try:
            stamp, index = float(name.split("-")[0]), int(name.split("-")[1])
            if time.time() - stamp > SPOOL_DAYS * 86400 or not 0 <= index < len(channels):
                os.unlink(path)
                continue
            with open(path, encoding="utf-8") as handle:
                line = handle.read(400)
        except (OSError, ValueError, IndexError):
            continue
        if index in failed or time.monotonic() > deadline:
            left += 1
            continue
        if send(channels[index], line):
            os.unlink(path)
        else:
            failed.add(index)
            left += 1
    return 1 if left else 0


def send(channel: dict[str, Any], line: str) -> bool:
    headers = {"Content-Type": channel.get("content_type", "text/plain")}
    if channel.get("bearer"):
        headers["Authorization"] = f"Bearer {channel['bearer']}"
    request = urllib.request.Request(channel["url"], data=render(channel, line), headers=headers, method="POST")
    try:
        with OPENER.open(request, timeout=TIMEOUT) as answer:
            return 200 <= answer.status < 300
    except (urllib.error.URLError, OSError, ValueError):
        return False


def main(argv: list[str]) -> int:
    folder = None
    if argv[:1] == ["--spool"] and len(argv) >= 2:
        folder, argv = argv[1], argv[2:]
    if argv[:1] == ["--retry"] and len(argv) == 3:
        try:
            with open(argv[2], encoding="utf-8") as handle:
                return retry(argv[1], channels_of(handle.read()))
        except (OSError, Refused) as exc:
            print(f"alert-line: {exc}", file=sys.stderr)
            return 2
    if len(argv) != 2:
        print(
            "usage: alert-line.py [--spool DIR] <channels file> <line> | --retry DIR <channels file> | --check <file>",
            file=sys.stderr,
        )
        return 2
    if argv[0] == "--check":  # whether the file holds two channels as it must (host-check.sh); nothing is sent
        try:
            with open(argv[1], encoding="utf-8") as handle:
                channels_of(handle.read())
        except (OSError, Refused) as exc:
            print(f"alert-line: {exc}", file=sys.stderr)
            return 1
        return 0
    path, line = argv
    if not line or "\n" in line or not line.isprintable() or len(line) > 300:
        print("alert-line: a line is one line of printable text", file=sys.stderr)
        return 2
    try:
        with open(path, encoding="utf-8") as handle:
            channels = channels_of(handle.read())
    except (OSError, Refused) as exc:
        print(f"alert-line: {exc}", file=sys.stderr)
        return 2
    took = []
    for index, channel in enumerate(channels):
        if folder is not None:  # kept first, taken away once sent: a run ended by its time limit loses nothing
            spool(folder, index, line)
        sent = send(channel, line)
        if sent and folder is not None:
            unspool(folder, index, line)
        took.append(sent)
        print(f"{urlsplit(channel['url']).hostname}: {'took the line' if sent else 'did NOT take the line'}")
    return 0 if all(took) else 1


if __name__ == "__main__":
    signal.alarm(LIMIT)  # bounded, whatever a channel does (the default action of SIGALRM ends the process)
    sys.exit(main(sys.argv[1:]))
