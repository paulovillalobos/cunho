"""The verifier's budgets: token buckets, held in this process's memory, full after a restart.

A budget is a rate with a burst, not a total: a flood is refused while it lasts and then the door works again.
There are four kinds, and none can be spent by someone it does not belong to:

- a hosted till's new codes, and a party's new sessions over both of its doors;
- one session's fetches of its request object, and one session's posted responses;
- anonymous requests that name no live session, by the network range they come from.

A request on a live session is never counted by network range: a campus puts every student behind one address.
The ranges themselves are not kept: a bucket's key is a keyed hash of the range, under a key made new every day
and held only here.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import threading
import time
from collections.abc import Callable

Clock = Callable[[], float]

# (a second's worth of tokens, the most a bucket holds)
TILL_CODES = (12 / 60, 12.0)  # an idle till uses one a minute; a queue at full speed, one per result shown 5 s
FETCHES = (4.0, 12.0)  # of one session's request object: a wallet needs one to three
POSTS = (2.0, 8.0)  # of responses to one session: a wallet needs one
ANONYMOUS = (60 / 60, 120.0)  # requests of one network range that name no live session
FLOODED_AT = 20  # times a session answers 429 before it is ended early


def party_sessions(per_minute: int) -> tuple[float, float]:
    """A party's own number of new sessions a minute, with a burst of the same number."""
    return per_minute / 60, float(per_minute)


class Buckets:
    """Token buckets by key. A key nobody has used is a full bucket, so a bucket that has filled up again is
    forgotten; `most` bounds how many are remembered at once, and a key that would go past it is refused, which
    only a flood from very many keys at once can cause."""

    def __init__(self, clock: Clock = time.time, most: int = 100_000) -> None:
        self._clock, self._most = clock, most
        self._held: dict[str, tuple[float, float, float, float]] = {}  # key: tokens, as of, per second, burst
        self._lock = threading.Lock()
        self._forgot = float("-inf")

    def _tokens(self, key: str, rate: float, burst: float, now: float) -> float:
        held = self._held.get(key)
        if held is None:
            return burst
        tokens, at, _, _ = held
        if at > now:
            # The clock was set back: nothing is added for the time that was not, and the bucket fills from now
            # on, not from a moment that is now in the future.
            self._held[key] = (tokens, now, held[2], held[3])
            return tokens
        return min(burst, tokens + (now - at) * rate)

    def take(self, *wanted: tuple[str, tuple[float, float]]) -> bool:
        """One token from each of the buckets named, or from none of them: false when any is empty."""
        now = self._clock()
        with self._lock:
            have = [(key, self._tokens(key, rate, burst, now), rate, burst) for key, (rate, burst) in wanted]
            if any(tokens < 1 for _, tokens, _, _ in have):
                return False
            new = [key for key, _, _, _ in have if key not in self._held]
            if len(self._held) + len(new) > self._most:
                if now - self._forgot >= 1 or now < self._forgot:  # a look through all of them, once a second at most
                    self._forget(now)
                    self._forgot = now
                if len(self._held) + len(new) > self._most:
                    return False
            for key, tokens, rate, burst in have:
                self._held[key] = (tokens - 1, now, rate, burst)
            return True

    def give(self, *keys: str) -> None:
        """One token back to each bucket named: what was taken for something that then was not made."""
        with self._lock:
            for key in keys:
                held = self._held.get(key)
                if held is not None:
                    self._held[key] = (min(held[3], held[0] + 1), held[1], held[2], held[3])

    def _forget(self, now: float) -> None:
        """Drop every bucket that is full again: it is as good as one never used."""
        full = [
            key for key, (tokens, at, rate, burst) in self._held.items() if tokens + max(now - at, 0.0) * rate >= burst
        ]
        for key in full:
            del self._held[key]

    def __len__(self) -> int:
        return len(self._held)


def network_range(host: str | None) -> str:
    """The network a client is counted by: one IPv4 address, or one IPv6 /48 (what one site is given)."""
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(ipaddress.ip_network(f"{address}/{32 if address.version == 4 else 48}", strict=False))


class Ranges:
    """The key a network range is counted under: a keyed hash, under a key made new every day and held only in
    memory, so no address is kept and yesterday's keys say nothing about today's."""

    def __init__(self, clock: Clock = time.time) -> None:
        self._clock = clock
        self._day, self._key = -1, b""
        self._lock = threading.Lock()

    def key(self, host: str | None) -> str:
        day = int(self._clock() // 86400)
        with self._lock:
            if day != self._day:
                self._day, self._key = day, secrets.token_bytes(32)
            digest = hmac.new(self._key, network_range(host).encode(), hashlib.sha256).hexdigest()
        return f"range:{digest[:32]}"


class Strikes:
    """How many times each session has answered 429. At FLOODED_AT the caller ends the session early: whoever
    floods it must read the next code from the screen again. A count is kept only as long as its session's marks."""

    def __init__(self, clock: Clock = time.time, keep: float = 300.0) -> None:
        self._clock, self._keep = clock, keep
        self._held: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def strike(self, session_id: str) -> bool:
        """One more 429 for the session; true from the one that reaches FLOODED_AT on (the caller ends the session
        once: if that fails, the next refusal tries again)."""
        now = self._clock()
        with self._lock:
            if len(self._held) > 10_000:
                self._held = {key: held for key, held in self._held.items() if now - held[1] < self._keep}
            count, since = self._held.get(session_id, (0, now))
            self._held[session_id] = (count + 1, since)
            return count + 1 >= FLOODED_AT
