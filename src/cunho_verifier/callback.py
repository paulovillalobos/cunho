"""Telling a party's backend that a request of its own has a verdict (a party's callback).

What is posted names the request and nothing of its verdict: {"event": "verdict", "party": "<id>", "id": "<the
request's id>"}. The verdict is read as ever, with the party's key (and, where the session has them, its handle
or its response code), so the URL needs no secret and whoever posts there in the verifier's name gains nothing: a
party that reads a request it was told of and finds none has lost one call.

A callback is a convenience, never the delivery. It is sent from a thread of its own, after the verdict is
written and the wallet answered, at most ATTEMPTS times within the minute the verdict is kept, and then dropped:
a party whose backend is down reads its verdicts by asking, as a party without a callback does. The queue is
bounded: past WAITING, a callback is dropped at once, and the log says so.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

ATTEMPTS = 3
WAITS = (0.0, 2.0, 8.0)  # seconds before each attempt
WAITING = 1000  # callbacks that may wait at once
WITHIN = 60.0  # seconds from the verdict after which no attempt is made: the verdict itself is gone by then


def body(party: str, session_id: str) -> bytes:
    """What a callback carries: the event, the party and the request's id, and nothing else."""
    return json.dumps({"event": "verdict", "party": party, "id": session_id}).encode()


@dataclass(frozen=True)
class _Due:
    url: str
    party: str
    body: bytes
    since: float


class Callbacks:
    """The callbacks waiting to be sent, and the one thread that sends them. send posts a body to a URL and says
    whether it arrived (any 2xx); it never raises."""

    def __init__(
        self,
        send: Callable[[str, bytes], bool],
        log: Callable[[str], None],
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._send, self._log, self._clock, self._sleep = send, log, clock, sleep
        self._waiting: queue.Queue[_Due] = queue.Queue(WAITING)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def tell(self, url: str, party: str, session_id: str) -> bool:
        """Have the party's backend told that this request has a verdict; False when too many already wait."""
        try:
            self._waiting.put_nowait(_Due(url, party, body(party, session_id), self._clock()))
        except queue.Full:
            self._log(f"a callback was dropped: too many wait [party {party}]")
            return False
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._work, name="callbacks", daemon=True)
                self._thread.start()
        return True

    def deliver(self, due: _Due) -> bool:
        """One callback, tried ATTEMPTS times at most and only while its verdict is still kept."""
        for wait in WAITS[:ATTEMPTS]:
            if wait:
                self._sleep(wait)
            if self._clock() - due.since > WITHIN:
                break
            try:
                if self._send(due.url, due.body):
                    return True
            except Exception as exc:  # noqa: BLE001 - whatever a sender does, the thread goes on
                self._log(f"a callback's sender failed ({type(exc).__name__}) [party {due.party}]")
        self._log(f"a callback was not delivered [party {due.party}]")
        return False

    def _work(self) -> None:
        while True:
            try:
                due = self._waiting.get(timeout=30)
            except queue.Empty:
                return  # the next callback starts a thread again
            try:
                self.deliver(due)
            finally:
                self._waiting.task_done()

    def settled(self, within: float = 5.0) -> bool:
        """Whether every callback handed in has been sent or dropped, waiting up to within seconds (the tests)."""
        until = time.monotonic() + within
        while self._waiting.unfinished_tasks and time.monotonic() < until:
            time.sleep(0.01)
        return not self._waiting.unfinished_tasks
