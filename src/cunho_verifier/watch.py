"""What tells the operator that the verifier needs him: alert rules and the two channels they are sent by, the
clock's state, and the watchdog that ends a process whose event loop no longer runs.

A rule either holds or it does not. It is sent once when it starts to hold and once when it stops, to both channels.
A rule about an event (an error of ours, a restart) holds for ten minutes after the last such event. Whether each
rule holds, and which of its two messages reached which channel, is kept in the store, so a restart neither repeats
nor loses an alert; a message that did not arrive is tried again at once after 6, 12 and 24 seconds and then every
minute. The alert line is one line of text: `<start|stop> <rule> <party or -> <deployment> <UTC time>`. It names a
rule and a party, never a person, a claim or an address.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import ctypes.util
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cunho.errors import ConfigError
from cunho.fetch import FetchError, target
from cunho.keyring import Keyring
from cunho.store import Store

EVENT_HOLDS = 600  # seconds a rule about an event holds after the last such event
TEST_ALERT_HOLDS = 60  # seconds the operator's test line holds: its end reaches the channels too
RETRIES = (6, 12, 24)  # seconds after a delivery that failed, and then every AGAIN
AGAIN = 60
QUEUE_MOST = 20  # messages of one rule a channel may be behind before the oldest pairs are skipped
WATCHDOG_LIMIT = 30  # seconds the event loop may stand still
CLOCK_FILE_AGE = 90  # seconds after which the host's note of the clock's state no longer counts
SHARE_WINDOW = 600  # seconds the failure share is taken over
SHARE_LIMIT = 0.05
SHARE_LEAST = 20  # fetched sessions below which a share says nothing
DISK_LEAST = 0.15
BOARD_DAYS = (30, 14, 3)
REPEAT_WINDOW = 60.0  # seconds during which a line said again is counted, not written again
REPEAT_LINES = 1024  # different lines counted at once; past it, further new ones are only counted in all


class Lines:
    """The process's log, written so that nobody outside can flood it. A line is written the first time it is
    said; the same line said again within REPEAT_WINDOW seconds is counted, not written, and once the window has
    passed the count is written in one line of its own. The lines carry fixed words, field names, exception types
    and places, never what a request carried, so there are few different ones: a flood of requests that each make
    the same line writes two lines a minute, and the host's journal that keeps the container's log (2 GiB at most,
    rate-limited) cannot be rotated away from outside. Should more than REPEAT_LINES different lines come within a
    window, the others are counted in all."""

    def __init__(
        self,
        write: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        window: float = REPEAT_WINDOW,
        most: int = REPEAT_LINES,
    ) -> None:
        self._write = write or (lambda line: print(line, file=sys.stderr, flush=True))
        self._clock = clock
        self._window = window
        self._most = most
        self._seen: dict[str, list[float]] = {}  # line: [when it was written, how often it came again since]
        self._dropped: list[float] = [0.0, 0.0]  # since when, how many lines were counted in all
        self._lock = threading.Lock()

    def say(self, line: str, keep: bool = False) -> None:
        """Write line, or count it: the same line again within the window is counted. A line said with keep (the
        alert rules', the automatic stop's, an error of ours) is never left unwritten for the cap on different
        lines, only counted when it repeats itself."""
        with self._lock:
            now = self._clock()
            out = self._due(now)
            held = self._seen.get(line)
            if held is not None:
                held[1] += 1
            elif len(self._seen) >= self._most and not keep:
                if not self._dropped[1]:
                    self._dropped[0] = now
                self._dropped[1] += 1
            else:
                self._seen[line] = [now, 0]
                out.append(line)
            for written in out:
                self._write(written)

    def forget(self) -> None:
        """Start again as at the process's start, counts unwritten (the tests: each starts with a log of its own)."""
        with self._lock:
            self._seen.clear()
            self._dropped[:] = [0.0, 0.0]

    def flush(self) -> None:
        """Write the counts whose window has passed: the sweeper asks every few seconds, so a flood that stopped
        is told without waiting for the next line."""
        with self._lock:
            for written in self._due(self._clock()):
                self._write(written)

    def _due(self, now: float) -> list[str]:
        out = []
        for line, (at, again) in list(self._seen.items()):
            if not 0 <= now - at < self._window:
                del self._seen[line]
                if again:
                    out.append(f"{line} (and {int(again)} times more in the {int(self._window)} seconds after it)")
        since, many = self._dropped
        if many and not 0 <= now - since < self._window:
            out.append(f"verifier: {int(many)} more lines were counted and not written (too many different lines)")
            self._dropped[:] = [0.0, 0.0]
        return out


LINES = Lines()


def say(line: str, keep: bool = False) -> None:
    """One line on the process's log, through LINES: never the same one twice a minute; with keep, never left out for
    the cap on different lines."""
    LINES.say(line, keep)


def log(line: str, keep: bool = False) -> None:
    say(f"verifier: {line}", keep)


@dataclass(frozen=True)
class Channel:
    """One place alerts are posted to: an ordinary webhook, which may carry its secret in the URL or in a bearer."""

    url: str
    bearer: str | None = None
    content_type: str = "text/plain"
    body: str = "{line}"
    # A party's own channel (its customer channel): it is told only that the service stopped or was started again,
    # and the operator's commands that changed that party; never an alert. None for the operator's two.
    party: str | None = None

    def render(self, line: str) -> bytes:
        """The body for line: the template with {line} filled in, as a JSON string's content where the type is
        JSON, so no line can break out of the template."""
        text = json.dumps(line)[1:-1] if self.content_type == "application/json" else line
        return self.body.replace("{line}", text).encode()


def _site(host: str) -> str:
    return ".".join(host.split(".")[-2:])


PARTY_CHANNEL = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def load_channels(path: Path) -> list[Channel]:
    """The two alert channels of VERIFIER_ALERTS_FILE: exactly two https URLs the fetcher can post to, on host
    names that differ in their last two labels, so one provider's outage does not silence both. (Two providers
    under one public suffix of two labels, as a.co.uk and b.co.uk, read as one: the operator then picks another.)
    The file may also list customer channels, each with the `party` it is bound to (load_customers): they are not
    among the two. ConfigError says what is wrong."""
    return [channel for channel in _channels(path) if channel.party is None]


CHANNELS_SEAL = "verifier-channels"  # the keyring's purpose the sealed channel destinations are under


def seal_channels(keyring: Keyring, party: str, entries: list[dict[str, Any]]) -> str:
    """A party's channel entries sealed under the keyring (its own purpose), bound to the party: kept in the store
    for a line to reach them once they are gone from the alerts file, never in the clear (they may hold a secret)."""
    nonce = os.urandom(12)
    sealed = AESGCM(keyring.derive(CHANNELS_SEAL)).encrypt(nonce, json.dumps(entries).encode(), party.encode())
    return base64.urlsafe_b64encode(nonce + sealed).decode()


def open_channels(keyrings: list[Keyring], party: str, sealed: Any) -> list[Channel] | None:
    """The entries sealed by seal_channels, opened under the first of keyrings that opens them (the master secret
    in use, then the one before: a rotation made while the process was stopped, or not yet seen by it, loses
    nothing); None where none does. A row of the earlier form (be40ce4: the session rows' seal, `verifier-requests`,
    bound to `channels:<party>/channel|null`) opens too: `key reseal` writes it again in this form."""
    text = str(sealed)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    earlier = f"channels:{party}/channel|null".encode()
    for purpose, bound in ((CHANNELS_SEAL, party.encode()), ("verifier-requests", earlier)):
        for keyring in keyrings:
            try:
                entries = json.loads(AESGCM(keyring.derive(purpose)).decrypt(raw[:12], raw[12:], bound))
                return [Channel(**entry) for entry in entries]
            except Exception:  # noqa: BLE001 - another key, or a row that does not read
                continue
    return None


def load_customers(path: Path) -> dict[str, list[Channel]]:
    """The customer channels of VERIFIER_ALERTS_FILE, by party: entries that name a `party`. A party may have none,
    one or several; such a channel hears only service_stopped, service_resumed and the changes made to its party
    (guard.py)."""
    customers: dict[str, list[Channel]] = {}
    for channel in _channels(path):
        if channel.party is not None:
            customers.setdefault(channel.party, []).append(channel)
    return customers


def _channels(path: Path) -> list[Channel]:
    try:
        listed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError("VERIFIER_ALERTS_FILE does not read as JSON") from exc
    if not isinstance(listed, list) or not all(isinstance(item, dict) for item in listed):
        raise ConfigError("VERIFIER_ALERTS_FILE must list exactly two channels")
    if len([item for item in listed if "party" not in item]) != 2 or len(listed) > 2 + 64:
        raise ConfigError("VERIFIER_ALERTS_FILE must list exactly two channels")
    channels, hosts = [], []
    for item in listed:
        party = item.get("party")
        if "party" in item and (not isinstance(party, str) or not PARTY_CHANNEL.fullmatch(party)):
            raise ConfigError("a customer channel's party is a party's id")
        unknown = set(item) - {"url", "bearer", "content_type", "body", "party"}
        url, kind, body = item.get("url"), item.get("content_type", "text/plain"), item.get("body", "{line}")
        try:
            where = target(url)
        except (FetchError, ValueError, TypeError) as exc:
            raise ConfigError("an alert channel needs a url the verifier can post to") from exc
        host = where.host.rstrip(".")
        literal = host.replace(".", "").isdigit() or ":" in host
        if unknown or where.scheme != "https" or literal or "." not in host:
            raise ConfigError(
                "an alert channel needs an https url on a host name, and may have a bearer, a content_type and a body"
            )
        if kind not in ("text/plain", "application/json") or not isinstance(body, str) or "{line}" not in body:
            raise ConfigError("an alert channel's content_type is text/plain or application/json, its body has {line}")
        bearer = item.get("bearer")
        if bearer is not None and (
            not isinstance(bearer, str) or not bearer or not bearer.isascii() or not bearer.isprintable()
        ):
            raise ConfigError("an alert channel's bearer must be printable ASCII")
        channels.append(Channel(url, bearer, kind, body, party))
        if party is None:
            hosts.append(host)
    if _site(hosts[0]) == _site(hosts[1]):
        raise ConfigError("the two alert channels must be at different providers")
    return channels


def _finite(value: Any) -> float:
    number = float(value)
    if isinstance(value, bool) or not math.isfinite(number):
        raise ValueError("not a finite number")
    return number


class Alerts:
    """The rules that hold, in the store, and the delivery of their starts and stops to every channel.

    A row per rule and party holds whether the rule holds and since when, the messages not yet delivered everywhere
    (in order), and for each channel (by a digest of its URL, so the order of the channels file does not matter)
    how far it has got, what it was last told, and when it is tried next. Every change of a row is one transaction
    that reads it first, so two threads, or two processes over one store, lose no change. Each channel is served by
    itself, every message in order, until the channel has taken it: one that is down holds nothing back from the
    other, and when it returns it is told what it missed, with the time of each. A message whose delivery failed is
    sent again, so a channel may hear one twice (it answered too late, say) but never misses one, and is never
    left believing a rule holds that has stopped. A row that does not read is forgotten, once, with a line in the
    log: the rules that are judged at every look are then started anew."""

    def __init__(
        self,
        store: Store,
        channels: list[Channel],
        send: Callable[[Channel, bytes], bool],
        deployment: str,
        on_start: Callable[[str, str | None, float], None] | None = None,
    ) -> None:
        self.store = store
        # Told of every start of a rule, in the same transaction as the start itself (guard.py: the starts that
        # the operator must confirm).
        self._on_start = on_start or (lambda rule, party, now: None)
        self.channels = channels
        self._ids = [hashlib.sha256(channel.url.encode()).hexdigest()[:16] for channel in channels]
        self._send = send
        self.deployment = deployment
        self._lock = threading.Lock()

    @staticmethod
    def _key(rule: str, party: str | None) -> str:
        return f"{rule}|{party or '-'}"

    def _row(self, key: str) -> dict[str, Any]:
        """The rule's row as it is now, checked whole, with one state for each channel there is now. A channel the
        row does not know (it was added since) owes nothing that is queued: it is told the rule holds, if it does,
        and what follows. ValueError when the row does not read."""
        stored = self.store.get("alert", key)
        if stored is not None and not isinstance(stored, dict):
            raise ValueError("not a row")
        row = dict(stored or {})
        base = int(_finite(row.get("base", 0)))
        queue = [dict(message) for message in row.get("queue", [])]
        for message in queue:
            if message.get("kind") not in ("start", "stop", "again"):
                raise ValueError("a message that is neither a start, a stop nor an again")
            _finite(message["at"])
        end = base + len(queue)
        if base < 0 or len(queue) > 4 * QUEUE_MOST:
            raise ValueError("a queue that cannot be")
        known = row.get("channels", {})
        if not isinstance(known, dict):
            raise ValueError("channels that do not read")
        states = []
        for channel in self._ids:
            state = dict(known.get(channel) or {"done": end})
            done, tries = int(_finite(state.get("done", end))), int(_finite(state.get("tries", 0)))
            told = state.get("told")
            if not base <= done <= end or tries < 0 or told not in (None, "start", "stop"):
                raise ValueError("a channel's state that cannot be")
            states.append({"done": done, "tries": tries, "next": _finite(state.get("next", 0.0)), "told": told})
        since, until = row.get("since"), row.get("until")
        note = row.get("note")
        if note is not None and not isinstance(note, dict):
            raise ValueError("a note that does not read")
        return {
            "holds": bool(row.get("holds")),
            "since": None if since is None else _finite(since),
            "until": None if until is None else _finite(until),
            "base": base,  # how many messages were dropped from the front of the queue, delivered everywhere
            "queue": queue,
            "states": states,
            "note": note,  # what `alerts` lists beside a rule that holds (held_note), if anything
        }

    def _fresh(self, key: str) -> dict[str, Any]:
        """The row, or an empty one in the place of a row that does not read, which is forgotten."""
        try:
            return self._row(key)
        except Exception:  # noqa: BLE001 - whatever a damaged row makes the reading raise
            log("an alert rule's row did not read and is forgotten")
            self.store.delete("alert", key)
            return self._row(key)

    def _keep(self, key: str, row: dict[str, Any]) -> None:
        """Write the row back, without the messages every channel has had; a rule that does not hold and owes
        nothing is forgotten. A channel that has fallen QUEUE_MOST messages behind (a rule that flaps for hours
        while the channel is down) skips the oldest two at a time: a start and its stop, or the reverse, so that
        what it is told in the end is still what is so."""
        end = row["base"] + len(row["queue"])
        kinds = [message["kind"] for message in row["queue"]]

        def skipped(at: int) -> int:
            """Past one `again` (it changes nothing of what holds), or past a start and its stop (or the reverse)
            with the agains between them."""
            index = at - row["base"]
            if kinds[index] == "again":
                return at + 1
            index += 1
            while index < len(kinds) and kinds[index] == "again":
                index += 1
            return min(row["base"] + index + 1, end - 1)

        for state in row["states"]:
            while end - state["done"] > QUEUE_MOST:
                state["done"] = skipped(state["done"])
        reached = min((state["done"] for state in row["states"]), default=end)
        drop = max(0, min(reached, end) - row["base"])
        row["queue"], row["base"] = row["queue"][drop:], row["base"] + drop
        owes = any(row["holds"] and state["told"] != "start" for state in row["states"])
        if not row["holds"] and not row["queue"]:
            self.store.delete("alert", key)
            return
        kept = {name: row[name] for name in ("holds", "since", "until", "base", "queue")}
        if row.get("note") is not None:
            kept["note"] = row["note"]
        kept["channels"] = dict(zip(self._ids, row["states"], strict=True))
        kept["owes"] = owes  # a channel that was never told this rule holds (it was added since)
        self.store.put("alert", key, kept, None)

    def _turn(self, key: str, row: dict[str, Any], holds: bool, now: float, more: int = 0) -> None:
        row["holds"] = holds
        row["since"] = now if holds else row["since"]
        row["until"] = None if not holds else row["until"]
        row["note"] = row.get("note") if holds else None
        row["queue"].append({"kind": "start" if holds else "stop", "at": now} | ({"more": int(more)} if more else {}))
        rule, _, party = key.rpartition("|")
        log(f"alert: {'start' if holds else 'stop'} {rule} {party}", keep=True)
        if holds:
            self._on_start(rule, None if party == "-" else party, now)

    def hold(
        self, rule: str, party: str | None = None, holds: bool = True, now: float | None = None, more: int = 0
    ) -> None:
        """The rule holds, or no longer does. Saying again what is already so changes nothing, and costs a read.
        `more`: how many further episodes the rule's message counts (its line ends `more <n>`)."""
        now = time.time() if now is None else now
        key = self._key(rule, party)
        held = self.store.get("alert", key)
        if isinstance(held, dict) and held.get("holds") is holds:
            return
        if held is None and not holds:
            return
        with self._lock, self.store.atomic():
            row = self._fresh(key)
            if row["holds"] != holds:
                self._turn(key, row, holds, now, more)
                self._keep(key, row)

    def again(self, rule: str, party: str | None, now: float, more: int = 0) -> None:
        """A new episode of a rule that holds still (area_full and listener_full inside their hour: N2 of the fifth
        attack, the hour's hold hid a second attack): one message `again`, its line ending `more <n>` where given.
        It changes nothing of what holds; a rule that does not hold is not told again."""
        key = self._key(rule, party)
        with self._lock, self.store.atomic():
            row = self._fresh(key)
            if not row["holds"]:
                return
            row["queue"].append({"kind": "again", "at": now} | ({"more": int(more)} if more else {}))
            log(f"alert: again {rule} {party or '-'}", keep=True)
            self._keep(key, row)

    def note(self, rule: str, party: str | None, said: dict[str, Any]) -> None:
        """What `alerts` lists beside a rule that holds (held_note): for area_full and listener_full, whether the
        area is full now, its episodes and the last refusal. Kept on the rule's row while it holds; a rule that does
        not hold keeps none."""
        key = self._key(rule, party)
        held = self.store.get("alert", key)
        if not isinstance(held, dict) or not held.get("holds") or held.get("note") == said:
            return
        with self._lock, self.store.atomic():
            row = self._fresh(key)
            if row["holds"]:
                row["note"] = dict(said)
                self._keep(key, row)

    def event(self, rule: str, party: str | None = None, holds: float = EVENT_HOLDS, extend: bool = True) -> None:
        """Something the rule is about just happened: it holds until `holds` seconds after the last such event, or,
        without extend, after the first (a rule a stranger can trigger is then sent at most once in that time)."""
        now = time.time()
        key = self._key(rule, party)
        with self._lock, self.store.atomic():
            row = self._fresh(key)
            if not row["holds"]:
                self._turn(key, row, True, now)
            if extend or not row["until"]:
                row["until"] = now + holds
            self._keep(key, row)

    def held(self) -> set[str]:
        """The rules that hold now, as `rule|party`."""
        return {key for key, row in self.store.items("alert") if isinstance(row, dict) and row.get("holds")}

    def undelivered(self) -> int:
        """How many messages have not reached every channel yet; a row that does not read counts as one."""
        owed = 0
        for key, _ in self.store.items("alert"):
            try:
                row = self._row(key)
            except Exception:  # noqa: BLE001
                owed += 1
                continue
            end = row["base"] + len(row["queue"])
            messages = end - min((state["done"] for state in row["states"]), default=end)
            # A channel added since the rule started is owed one line: that the rule holds.
            untold = row["holds"] and any(state["told"] != "start" for state in row["states"])
            owed += messages or int(untold)
        return owed

    def run(self, now: float | None = None, go_on: Callable[[], bool] | None = None) -> None:
        """End the event rules whose time is over, and send what is due. A row that cannot be read or served is
        forgotten and stops nothing else; a channel that fails once is left alone for the rest of this run, so it
        costs one wait, not one a message. go_on is asked before each rule that has something due, and before
        each message: a look that has lost its turn to another process stops there. With now, that moment is the
        clock of the whole run (the tests); without, the clock is read at each step, so a run that takes long does
        not write times that have already passed."""
        clock: Callable[[], float] = time.time if now is None else (lambda: now)
        allowed = go_on or (lambda: True)
        down: set[int] = set()
        for key, held in self.store.items("alert"):
            try:
                if not self._due(held, clock()):
                    continue
                if not allowed():
                    return
                self._expire(key, clock())
                for index, channel in enumerate(self.channels):
                    if index not in down and not self._serve(key, index, channel, clock, allowed):
                        down.add(index)
            except Exception as exc:  # noqa: BLE001 - one damaged row must not silence the others
                log(f"an alert rule's row could not be handled and is forgotten ({type(exc).__name__})")
                with contextlib.suppress(Exception):
                    self.store.delete("alert", key)

    def _due(self, held: Any, now: float) -> bool:
        """Whether anything is to be done for the row as it was read: it has run out, it owes a message, or it
        holds and some channel was never told so. A row that does not read is due, so that it is looked at."""
        try:
            until, queue = held.get("until"), held.get("queue", [])
            known = held.get("channels", {})
            behind = set(known) != set(self._ids) or any(
                int(state["done"]) < int(held.get("base", 0)) + len(queue) for state in known.values()
            )
            expired = bool(held.get("holds")) and until is not None and now > float(until)
            return (
                bool(queue and behind)
                or expired
                or bool(held.get("owes"))
                or (bool(held.get("holds")) and set(known) != set(self._ids))
            )
        except Exception:  # noqa: BLE001
            return True

    def _expire(self, key: str, now: float) -> None:
        with self._lock, self.store.atomic():
            row = self._row(key)
            until = row["until"]
            if row["holds"] and until is not None and now > until:
                self._turn(key, row, False, now)
                self._keep(key, row)

    def _serve(
        self, key: str, index: int, channel: Channel, clock: Callable[[], float], allowed: Callable[[], bool]
    ) -> bool:
        """Send one channel what it has not had of one rule, oldest first; false when the channel did not take a
        message. Each message is claimed in a transaction, with its next try already written, before it is sent,
        so another look at the same moment does not send it too; it counts as had only once the channel took it.
        A channel that owes nothing but was never told that the rule holds (it was added to the channels file
        since) is told so, with the time the rule started. A next try written further ahead than a try can be (the
        clock was wrong when it was written) is taken as passed."""
        rule, _, party = key.rpartition("|")
        for _ in range(QUEUE_MOST + 2):
            if not allowed():
                return True
            with self._lock, self.store.atomic():
                row = self._row(key)
                state, now = row["states"][index], clock()
                at = state["done"]
                pending = at < row["base"] + len(row["queue"])
                if not pending and not (row["holds"] and state["told"] != "start"):
                    return True
                if now < state["next"] <= now + AGAIN:
                    return True
                message = row["queue"][at - row["base"]] if pending else {"kind": "start", "at": row["since"] or now}
                tries = state["tries"]
                state["tries"] = tries + 1
                state["next"] = now + (RETRIES[tries] if tries < len(RETRIES) else AGAIN)
                self._keep(key, row)
            stamp = dt.datetime.fromtimestamp(float(message["at"]), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            counted = f" more {int(message['more'])}" if message.get("more") else ""
            if not self._deliver(channel, f"{message['kind']} {rule} {party} {self.deployment} {stamp}{counted}"):
                return False
            with self._lock, self.store.atomic():
                row = self._row(key)
                state = row["states"][index]
                if pending and state["done"] == at:  # not moved on by anyone else meanwhile
                    state["done"] = at + 1
                told = "start" if message["kind"] == "again" else message["kind"]  # (an again: it holds still)
                state["told"], state["tries"], state["next"] = told, 0, 0.0
                self._keep(key, row)
        return True

    def _deliver(self, channel: Channel, line: str) -> bool:
        try:
            return bool(self._send(channel, channel.render(line)))
        except Exception as exc:  # noqa: BLE001 - a channel that fails is tried again
            log(f"an alert was not delivered ({type(exc).__name__})")
            return False


def held_note(row: Any) -> str:
    """What `alerts` says beside a rule that holds, from its row's note (Alerts.note), or nothing: for area_full and
    listener_full, held an hour from their first episode, whether the area is full now, the episodes so far and the
    time of the last refusal (N2 of the fifth attack: the same line stood for a full area and one full an hour ago)."""
    note = row.get("note") if isinstance(row, dict) else None
    if not isinstance(note, dict):
        return ""
    try:
        last = dt.datetime.fromtimestamp(float(note["last"]), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        episodes = int(note["episodes"])
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return ""
    now = "full now" if note.get("full") else "not full now"
    return f" ({now}; {episodes} episode{'s' * (episodes != 1)}; the last refusal {last})"


class Shares:
    """The failure share of each party over the last ten minutes, from what happens to its sessions: those that
    ended as try again or met an error of ours, among those some wallet fetched. Kept in memory: after a restart it
    starts empty, and says nothing until twenty sessions were fetched. It errs on the side of telling: a session
    that met an error of ours counts even if its holder then tried again and got a verdict."""

    def __init__(self) -> None:
        self._seen: dict[str, deque[tuple[float, bool]]] = {}
        self._lock = threading.Lock()

    def note(self, party: str | None, counter: str, now: float) -> None:
        if party is None or counter not in ("fetched", "try_again", "first_internal"):
            return
        with self._lock:
            self._seen.setdefault(party, deque()).append((now, counter != "fetched"))

    def high(self, now: float) -> dict[str, bool]:
        """For each party seen, whether its share is above the limit now."""
        told = {}
        with self._lock:
            for party, seen in self._seen.items():
                while seen and seen[0][0] < now - SHARE_WINDOW:
                    seen.popleft()
                fetched = sum(1 for _, failed in seen if not failed)
                failed = len(seen) - fetched
                told[party] = fetched >= SHARE_LEAST and failed / fetched > SHARE_LIMIT
        return told


class _Timex(ctypes.Structure):
    """struct timex of adjtimex(2), as far as its status word; the rest is padding the kernel fills."""

    _fields_ = [  # noqa: RUF012 - ctypes reads the class attribute
        ("modes", ctypes.c_uint),
        ("offset", ctypes.c_long),
        ("freq", ctypes.c_long),
        ("maxerror", ctypes.c_long),
        ("esterror", ctypes.c_long),
        ("status", ctypes.c_int),
        ("rest", ctypes.c_byte * 256),
    ]


STA_UNSYNC = 0x0040
TIME_ERROR = 5


_libc: Any = None
_asked: tuple[float, bool | None] | None = None


def _kernel_clock() -> bool | None:
    """What the kernel says of its clock (adjtimex), asked at most once a second; None where it cannot be asked."""
    global _libc, _asked  # noqa: PLW0603 - the library is loaded once, and the answer kept for a second
    if _asked is not None and time.monotonic() - _asked[0] < 1:
        return _asked[1]
    told: bool | None = None
    if sys.platform.startswith("linux"):
        try:
            _libc = _libc or ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            timex = _Timex()
            state = _libc.adjtimex(ctypes.byref(timex))
            told = None if state < 0 else state != TIME_ERROR and not timex.status & STA_UNSYNC
        except (OSError, AttributeError):
            told = None
    _asked = (time.monotonic(), told)
    return told


def clock_synchronised(note: Path | None = None, now: float | None = None) -> bool | None:
    """Whether the clock is synchronised: from the note a timer on the host writes of its time-sync client's state
    (a file that says `synchronised`, written no more than CLOCK_FILE_AGE seconds before or after now), where one is
    named; otherwise from the kernel (adjtimex). None where neither can be asked (not Linux, or the call is not
    allowed in the container): the deployment then names the note."""
    if note is not None:
        now = time.time() if now is None else now
        try:
            fresh = -CLOCK_FILE_AGE <= now - note.stat().st_mtime <= CLOCK_FILE_AGE
            return fresh and note.read_text(encoding="ascii", errors="replace").strip() == "synchronised"
        except OSError:
            return False
    return _kernel_clock()


class Watchdog:
    """Ends the process when its event loop has not run for WATCHDOG_LIMIT seconds; the container's restart policy
    starts it again. It first leaves a mark in the data directory, so that start is told from a deploy."""

    def __init__(self, data: Path, end: Callable[[], None] | None = None, limit: float = WATCHDOG_LIMIT) -> None:
        self.mark = data / "watchdog"
        self._end = end or (lambda: os._exit(70))
        self._limit = limit
        self._beat = time.monotonic()
        self._stale = 0
        self._stop = threading.Event()

    def beat(self) -> None:
        """Called from the event loop, every second, while it runs."""
        self._beat = time.monotonic()

    def check(self) -> bool:
        """Whether the loop stands still for too long; if so, the mark is left and the process ended."""
        if time.monotonic() - self._beat <= self._limit:
            self._stale = 0
            return False
        self._stale += 1
        if self._stale < 2:
            # Seen once: after a pause of the whole process (a frozen container) this thread may run before the
            # loop does. Only a loop that is still standing at the next look, a second later, is ended.
            return False
        try:
            self.mark.write_text(dt.datetime.now(dt.UTC).isoformat())
        except OSError:
            pass
        log("the event loop stands still: ending the process")
        self._end()
        return True

    def start(self) -> None:
        def watch() -> None:
            while not self._stop.wait(1):
                if self.check():
                    return

        self.beat()
        threading.Thread(target=watch, name="watchdog", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()


MARK = re.compile(r"([0-9a-f]{32}) ([0-9]{1,12})")
MARK_MOST = 100  # bytes a host's mark may have


# A statement of the second host (its logins, its alerts, a wrong yes, the parties it measures), told by its probe:
# signed by the probe's statement key (ES256), which lives on the second host alone, over the call's host and path
# and the SHA-256 of the exact bytes of its body, with a moment and a nonce; the node holds the public key
# (VERIFIER_PROBE_STATEMENT_KEY). Every call of the probe's tills is signed so (its codes, polls and acknowledgements
# too): a signature that holds over the headers alone tells the node's bounds the probe's own calls from those of
# whoever holds its cookie, before any body is read. One form, one header: `Probe-Statement: t=<UTC seconds, 10
# digits>; n=<32 hex>; d=<the body's SHA-256, base64url>; s=<the signature, r and s, 64 bytes, base64url>`, each value
# in its one canonical spelling, s in its lower half.
STATEMENT_HEADER = "probe-statement"
STATEMENT = re.compile(r"t=([0-9]{10}); n=([0-9a-f]{32}); d=([A-Za-z0-9_-]{43}); s=([A-Za-z0-9_-]{86})")
STATEMENT_WINDOW = 300  # seconds a statement's moment may be from the node's clock, either way
# How long a nonce is remembered: past the last instant the window could still take its statement (a moment
# STATEMENT_WINDOW ahead, taken until STATEMENT_WINDOW after it), and a margin, so no replay is ever taken at the edge.
STATEMENT_KEEP = 2 * STATEMENT_WINDOW + 60
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def body_digest(body: bytes) -> str:
    """The body's SHA-256 as a statement names it: base64url, without padding."""
    return base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")


def statement_bytes(moment: str, nonce: str, host: str, path: str, digest: str) -> bytes:
    """What a statement signs: its form's name, its moment, its nonce, the host and path it is told to, and the
    digest of the body."""
    parts = ["cunho-probe-statement/2", moment, nonce, host, path, digest]
    return "\n".join(parts).encode()


def sign_statement(key: Any, host: str, body: bytes, now: float, path: str = "/till/probe") -> str:
    """The Probe-Statement header's value for a call with this body to this host and path (key: the probe's EC
    P-256). The signature's s is taken in its lower half, the one form the node takes."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    moment, nonce, digest = f"{int(now):010d}", os.urandom(16).hex(), body_digest(body)
    signed = key.sign(statement_bytes(moment, nonce, host, path, digest), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(signed)
    s = min(s, P256_ORDER - s)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"t={moment}; n={nonce}; d={digest}; s={base64.urlsafe_b64encode(raw).decode().rstrip('=')}"


def _canonical(text: str) -> bytes | None:
    """The bytes of a base64url value without padding, only where text is their one spelling (the spare bits of its
    last character zero): another spelling of the same bytes is no value."""
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    return raw if base64.urlsafe_b64encode(raw).decode().rstrip("=") == text else None


def statement_holds(public: Any, header: str | None, host: str, path: str, now: float) -> tuple[str, str] | None:
    """The nonce and the body digest of a statement whose signature holds over its headers: of the one form exactly,
    its moment within STATEMENT_WINDOW of now, its signature the key's (r and s in range, s in its lower half) over
    this host and path; None for anything else, and always None where no key is set: no fallback to anything else.
    The body is not read here: whoever takes the statement checks that the body is the one it names
    (statement_nonce)."""
    if public is None or header is None:
        return None
    found = STATEMENT.fullmatch(header)
    if found is None or abs(now - int(found[1])) > STATEMENT_WINDOW:
        return None
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    raw, digest = _canonical(found[4]), _canonical(found[3])
    if raw is None or digest is None or len(raw) != 64 or len(digest) != 32:
        return None
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    if not (0 < r < P256_ORDER and 0 < s <= P256_ORDER // 2):
        return None
    signed = statement_bytes(found[1], found[2], host, path, found[3])
    try:
        public.verify(encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        return None
    return found[2], found[3]


def statement_nonce(
    public: Any, header: str | None, host: str, body: bytes, now: float, path: str = "/till/probe"
) -> str | None:
    """The nonce of a statement that holds (statement_holds) for this very body; None for anything else (no header,
    another form, another key, other bytes, a moment out of the window). The caller remembers the nonce for
    STATEMENT_KEEP, so a statement counts once."""
    held = statement_holds(public, header, host, path, now)
    if held is None or not hmac.compare_digest(held[1], body_digest(body)):
        return None
    return held[0]


def read_mark(path: Path | None, now: float, within: float) -> str | None:
    """The value of a mark the host wrote (in a folder the process can read and never write: the deploy
    procedure's, and the hook of an administrator's login): a regular file of at most MARK_MOST bytes that holds
    one line, `<32 hex digits> <UTC seconds>`, of a moment no further than within from now. None for anything
    else, and for a mark that is not there. The caller keeps the values it has taken, so that one mark counts
    once: the file is never deleted, and an old one says nothing."""
    if path is None:
        return None
    try:
        held = os.lstat(path)
        if not stat.S_ISREG(held.st_mode) or held.st_size > MARK_MOST:
            return None
        with path.open("rb") as handle:
            raw = handle.read(MARK_MOST + 1)
    except OSError:
        return None
    text = raw.decode("ascii", "replace")
    found = MARK.fullmatch(text[:-1] if text.endswith("\n") else text)
    if found is None or abs(now - int(found.group(2))) > within:
        return None
    return found.group(1)


def mark_moment(path: Path | None) -> float | None:
    """The moment a mark that reads (read_mark) says, whatever its age; None otherwise."""
    if read_mark(path, 0.0, float("inf")) is None or path is None:
        return None
    try:
        return float(path.read_text(encoding="ascii").split()[1])
    except (OSError, ValueError, IndexError):
        return None


def host_uptime() -> float | None:
    """Seconds since the host booted, from the kernel the container shares (/proc/uptime), which nobody inside the
    container can change; None where it cannot be read."""
    try:
        return float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def started(data: Path, announced: bool = False, booted: bool = False, watchdog_mark: bool | None = None) -> str | None:
    """What kind of start this is: None when the operator's deploy, restore or restart procedure announced it (a
    new deploy mark, read by the caller); otherwise the rule to alert under: the host itself was started again (a
    new boot mark, read by the caller: host_restarted), the watchdog ended the process before (its mark in the data
    directory, which is taken away; or, with watchdog_mark, the host's mark of it, read by the caller, and the file in
    the data directory then counts for nothing), or it stopped for a reason nobody announced (restart_unannounced)."""
    watchdog = data / "watchdog"
    by_watchdog = watchdog.exists() if watchdog_mark is None else watchdog_mark
    try:
        watchdog.unlink(missing_ok=True)
    except OSError:
        log(f"the mark {watchdog.name} could not be taken away")
    if announced:
        return None
    if booted:
        return "host_restarted"
    return "restart_by_watchdog" if by_watchdog else "restart_unannounced"


def days_left(ends: float, now: float) -> float:
    return (ends - now) / 86400
