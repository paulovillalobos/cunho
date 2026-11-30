"""The automatic stop: the service protects itself when its one operator does not react.

The service is run by one person with no deputy. Three things stop it by itself, and only that person starts it
again (`resume`, after writing the cause in the operator log with `log note`):

- unconfirmed_alert: a start line of a rule in GUARDED (someone may be inside, or the service may be saying a wrong
  yes) that the operator has not confirmed (`alerts confirm`) within CONFIRM_WITHIN;
- no_sign_of_life: no `present` for LIFE_WITHIN (a node counts from `init`, or from its first start);
- absence: while the operator has said he is away (`absence on <day>`), any start line of a rule in GUARDED stops
  the service at once; the sign-of-life rule is suspended for that time, and counts again from its end;
- restored: the node was restored from a backup (the restore's mark, unseen): what the guard held and the backup
  did not is gone, so the restored node starts stopped, and the operator starts it with a note and `resume`.

And the operator stops it himself (`stop`, after a `log note` of its cause): the reason `operator`, for an absence
longer than VERIFIER_ABSENCE_MOST, or whatever else; the same stop, ended the same way.

Stopped means: no new session is started for any party (the API and the tills are refused with
`service_stopped`), and every till says it is not available; sessions already open finish; nothing else changes.
The state is in the store, so a restart does not start the service again.

The lines it sends, to the operator's two channels and to each party's customer channel, and nothing else to the
latter (one line each, in fixed words, with no personal data):

    service_stopped <reason> <UTC time>
    service_resumed <reason> <UTC time>
    change <command> <party> <UTC time>          (customer channels only: an operator command that changed the party)
    signal <rule> <UTC time>                     (customer channels only: a rule of SIGNALS started; see there)

They wait in the store (namespace `notice`) until every channel they are for has taken them; the process sends
them, the commands only write them.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import math
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from cunho.errors import ConfigError
from cunho.store import Store
from cunho_verifier.check import LEEWAY

CONFIRM_WITHIN = 4 * 3600  # seconds within which a start line of a rule in GUARDED must be confirmed
LIFE_WITHIN = 48 * 3600  # seconds within which the operator gives a sign of life (the contract says two days)
MAX_ABSENCE_DAYS = 3  # what the contract states; VERIFIER_ABSENCE_MOST may say other
TIME_ZONE = "Europe/Lisbon"  # where a day of absence ends, like the other dates of the project
NOTICE_KEEP = 7 * 86400  # seconds a line waits for a channel that does not take it; then it is dropped, and said
STARTS_KEPT = 32 * 86400  # seconds every alert start is kept, for `present` to show the ones since the last
ADMIN_LOGIN = "admin_login"  # the rule an administrator's login on the host starts (the host's own hook says it)
PROBE_WRONG_YES = "probe_refuse_failed"  # the probe was told "accepted" for its revoked card
REASONS = ("unconfirmed_alert", "no_sign_of_life", "absence", "restored", "operator")
OPERATOR = "-"  # the audience of the operator's two channels; a party's id is its customer channels'
EVERY_PARTY = "*"  # a line for every party the process holds (the probe aside): it gives one to each
UNREADABLE = "unreadable_row"  # what a waiting row that does not read is shown as: due at once (_waiting)
OVERFLOW = "occurrences_not_kept"  # the row that stands for occurrences past OCCURRENCES_MOST (noted)
OCCURRENCES_MOST = 1000  # occurrences that wait at most; past it, one OVERFLOW row waits for every one not kept
SHOWN_KEPT = 86400  # seconds the set a command showed is kept under its code, for `alerts confirm <code>`
RULE_FORM = re.compile(r"[a-z][a-z0-9_]{0,63}(:[A-Za-z0-9_.-]{1,64})?")
PARTY_FORM = re.compile(r"-|[a-z0-9][a-z0-9-]{0,62}")

# The rules whose start lines stop the service unless they are confirmed: each means that someone may be inside,
# or that the service may be saying a wrong yes, and only the operator, the host or the probe can start one. No
# request from the internet can (each is proved by a test in tests/demo/test_verifier_guard.py).
GUARDED = (
    "restart_unannounced",  # the process started with no deploy mark and no new boot of the host: a crash, a hand
    ADMIN_LOGIN,  # an administrator logged in on the host (the host's root-owned mark)
    PROBE_WRONG_YES,  # the probe's revoked card was accepted (the probe's own enrolled till says so)
    "applied_set_not_taken",  # an applied set the process could not take, at a start or a reload (a command's signal)
)
# The rules of that kind that stay alerts only, with why: someone other than the operator, the host or the probe
# can start them (most from the internet), so a stop on them would let them stop the service every night.
ALERT_ONLY = {
    "till_cookie_unknown": "six requests with made-up cookies on a party's host start it",
    "internal_error": "any request that finds an error of ours starts it; it never gives a yes",
    "hint_internal": "anyone who reads a code can post to its session",
    "sessions_flooded": "anyone who reads codes can flood their sessions",
    "issuer_not_listed": "anyone who reads a code can present any card",
    "issuer_certificate_revoked": "any holder of an old card under a certificate its CA revoked (superseded, on hold"
    " or compromised) starts it by presenting it; the card is refused, so there is no wrong yes",
    "restart_by_watchdog": "the watchdog's own restart: a process held by a load from outside, never a hand",
    "host_restarted": "the host was restarted (its boot mark is new): the provider's maintenance, an update",
    "customer_line_dropped": "a line no customer channel took in seven days (the party's own channel is down)",
    "notice_dropped": "a line neither of the operator's channels took in seven days",
    "probe_round_unjudged": "a presentation of the probe's ended in an error of ours or with no verdict (a full disk,"
    " a store that fails): the round is not judged at all, so it says no wrong yes, and the next whole round judges",
}


# The rules a party's customer channel hears of the moment they start, whether or not the operator reads his own
# channels: each may be the start of a security event (someone inside, a wrong yes, a till's cookie guessed at, an
# error of ours, a card under a revoked certificate). One line `signal <rule> <UTC time>`, with no personal data,
# no address and no other party's entry: a rule about one party to that party, one about the node to every party;
# a guarded rule's every occurrence (UNGROUPED); any other at most once a SIGNAL_EVERY for each rule and party,
# however often it starts (an outsider can start some of them). A signal line is not a finding that a breach
# happened: it says that the thing the rule is about began.
# The second host's own rules the probe passes to the node (/till/probe): evidence or backups may be affected, or
# the probe saw the node down. Signalled to every party, an hour apart at most, as rules nobody inside starts.
PROBE_SIGNALS = (
    "node_unreachable",
    "backup_missing",
    "log_copy_missing",
    # The second host's own lines, by its marks (the probe's PROBE_MARKS_DIR).
    "log_retention_missing",
    "second_retention_missing",
    "unit_failed",
    "backup_pin_old",
    "backup_pin_broken",
    "backup_odd_name",
    "backup_pile",
    "logins_overflow",
)
SIGNALS = (
    *GUARDED,
    "admin_login_second_host",  # admin_login of the party second-host: said as such
    "till_cookie_unknown",
    "guard_failed",
    "internal_error",
    "issuer_certificate_revoked",
    *PROBE_SIGNALS,
)
SIGNAL_EVERY = 3600  # seconds between two signal lines of one rule to one party (the rules outsiders can start)
UNGROUPED = (*GUARDED, "admin_login_second_host")  # every occurrence its own signal line, up to the hour's cap
GUARDED_SIGNALS_HOUR = 20  # lines of one guarded rule to one party in an hour; past it, one `more` line ends the hour
SECOND_HOST = "second-host"  # the party name an administrator's login on the second host is noted under


def guarded(rule: str) -> bool:
    return any(rule == name or (name.endswith(":") and rule.startswith(name)) for name in GUARDED)


@dataclass(frozen=True)
class Limits:
    """How long the operator has: to confirm a start line, and between two signs of life; and how many days ahead
    an absence may end at most."""

    confirm_within: float = CONFIRM_WITHIN
    life_within: float = LIFE_WITHIN
    absence_most: int = MAX_ABSENCE_DAYS
    # How many lines of one guarded rule a party is told one by one in an hour (VERIFIER_GUARDED_SIGNALS_HOUR); past
    # it, one `signal <rule> more <n> <UTC time>` at the end of the hour says how many more there were.
    guarded_signals_hour: int = GUARDED_SIGNALS_HOUR

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Limits:
        """VERIFIER_CONFIRM_WITHIN and VERIFIER_LIFE_WITHIN, in seconds, and VERIFIER_ABSENCE_MOST, in days, where the
        installation record names others (and the tests); otherwise four hours, two days and 3 days."""
        env = os.environ if environ is None else environ
        most = env.get("VERIFIER_ABSENCE_MOST", "").strip()
        if most and (not most.isdigit() or not 1 <= int(most) <= 366):
            raise ConfigError("VERIFIER_ABSENCE_MOST must be a whole number of days from 1 to 366")

        def seconds(name: str, default: float) -> float:
            value = env.get(name, "").strip()
            if not value:
                return default
            if not value.isdigit() or not 60 <= int(value) <= 31 * 86400:
                raise ConfigError(f"{name} must be a whole number of seconds from 60 to {31 * 86400}")
            return float(value)

        cap = env.get("VERIFIER_GUARDED_SIGNALS_HOUR", "").strip()
        if cap and (not re.fullmatch(r"[0-9]{1,4}", cap) or not 1 <= int(cap) <= 1000):
            raise ConfigError("VERIFIER_GUARDED_SIGNALS_HOUR must be a whole number from 1 to 1000")
        return cls(
            seconds("VERIFIER_CONFIRM_WITHIN", CONFIRM_WITHIN),
            seconds("VERIFIER_LIFE_WITHIN", LIFE_WITHIN),
            int(most) if most else MAX_ABSENCE_DAYS,
            int(cap) if cap else GUARDED_SIGNALS_HOUR,
        )


def stamp(moment: float) -> str:
    return dt.datetime.fromtimestamp(moment, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def minute(moment: float) -> str:
    """A moment to the minute (UTC): the operator's own activity, told to the parties, no closer than the audit
    needs."""
    return dt.datetime.fromtimestamp(moment, dt.UTC).strftime("%Y-%m-%dT%H:%MZ")


def in_lisbon(moment: float) -> str:
    """A moment as the operator reads it: its UTC stamp, and the day of the week and the time in Lisbon."""
    local = dt.datetime.fromtimestamp(moment, ZoneInfo(TIME_ZONE))
    return f"{stamp(moment)} ({local:%A %Y-%m-%d %H:%M} in Lisbon)"


def day_ends(day: dt.date) -> float:
    """The moment the day ends in Lisbon."""
    return dt.datetime.combine(day + dt.timedelta(days=1), dt.time(), ZoneInfo(TIME_ZONE)).timestamp()


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return float(value)


def _float(text: str) -> float | None:
    try:
        return float(text)
    except ValueError:
        return None


def read_occurrence(key: str, row: Any) -> tuple[str, str, float]:
    """An `unconfirmed` row as (rule, party, moment). Its key is `<rule>|<party>|<moment>` (an earlier layout had
    `<rule>|<party>`), its value {"rule", "since"}. A row whose key names no rule of a known form, or whose value
    holds no moment, is (UNREADABLE, -, 0.0): due at once."""
    parts = key.split("|")
    rule, party = parts[0], parts[1] if len(parts) > 1 else OPERATOR
    since = _number(row.get("since")) if isinstance(row, dict) else None
    if since is None or not RULE_FORM.fullmatch(rule):
        return UNREADABLE, OPERATOR, 0.0
    return rule, party if PARTY_FORM.fullmatch(party) else OPERATOR, since


class Guard:
    """The state of the automatic stop, in the store the process and the commands share (namespace `guard`, and
    `unconfirmed` for the occurrences of guarded rules that wait for the operator, one row each, keyed
    `<rule>|<party>|<moment>`; `alertstart` for every start, which `present` shows)."""

    def __init__(self, store: Store, limits: Limits | None = None, command: bool = False) -> None:
        self.store = store
        self.limits = limits or Limits()
        # A command's guard (cv stop, cv resume): its lines to the parties are numbered by the process (LATER).
        self.command = command
        self._local = threading.local()
        # Told of each occurrence a guarded rule noted (the process's signal lines to the parties); the commands,
        # which note none, leave it as it is.
        self.signal: Callable[[str, str | None, float], None] = lambda rule, party, now: None

    # The start lines that wait.

    def started(self, rule: str, party: str | None, now: float) -> None:
        """A start line of an alert rule (the hook of watch.Alerts): kept for `present` to show (STARTS_KEPT), and,
        for a rule of GUARDED, noted as an occurrence. Where the caller has noted the occurrence itself (occurred),
        the alert's start line is that same occurrence, and is not recorded twice."""
        if not guarded(rule):
            self.store.put("alertstart", f"{now:017.6f}|{rule}|{party or '-'}|0", True, STARTS_KEPT)
        elif not getattr(self._local, "recorded", False):
            self.noted(rule, party, now)

    @contextlib.contextmanager
    def recorded(self) -> Iterator[None]:
        """While the caller tells the alert rules of an occurrence it has already noted (on this thread)."""
        self._local.recorded = True
        try:
            yield
        finally:
            self._local.recorded = False

    def noted(self, rule: str, party: str | None, now: float, signal: bool = True, at: float | None = None) -> None:
        """An occurrence of a guarded rule, told by whoever sees it, at every occurrence and whether or not the
        alert rule was already on (an event rule that keeps recurring is on all the time). Each occurrence is a
        record of its own (rule, party, moment), never merged into one that already waits: it is kept for
        `present`, and it waits for the operator's confirmation from its own moment, whatever else waits. Only
        the operator, the host and the probe can bring one about (GUARDED), so their number is theirs. They are
        bounded all the same (OCCURRENCES_MOST): past it, an occurrence is not kept by itself, and one OVERFLOW row
        that has not been shown waits for all of those (with the moment of the first), so the operator is never
        shown less than there is: confirming what he was shown leaves it waiting.

        `at` is the moment the occurrence itself happened, where it was told later (a login on the second host,
        passed on by the probe): it orders and labels the occurrence (its key, its row's `at`), and is what an
        absence's start is judged against (due); the wait for the operator's confirmation counts from `now`, when the
        node took it (its row's `since`): a line dated hours back is never due the moment it is taken (N6 of the
        second attack)."""
        if not guarded(rule):
            return
        moment = now if at is None else at
        with self.store.atomic():
            waiting = self.store.items("unconfirmed")
            if len(waiting) >= OCCURRENCES_MOST:
                shown = self.ever_shown()
                if not any(key.startswith(f"{OVERFLOW}|") and key not in shown for key, _ in waiting):
                    self.store.put("unconfirmed", f"{OVERFLOW}|-|{now:.6f}", {"rule": OVERFLOW, "since": now}, None)
            else:
                key, again = f"{rule}|{party or '-'}|{moment:.6f}", 0
                while self.store.get("unconfirmed", key) is not None:  # two in one microsecond: both are kept
                    again += 1
                    key = f"{rule}|{party or '-'}|{moment:.6f}+{again}"
                row = {"rule": rule, "since": now} | ({"at": moment} if at is not None else {})
                self.store.put("unconfirmed", key, row, None)
                self.store.put("alertstart", f"{moment:017.6f}|{rule}|{party or '-'}|{again}", True, STARTS_KEPT)
        # Out of this write transaction: the signal reads the parties' set. A caller inside a transaction of its own
        # says signal=False, and signals once that transaction is over.
        if signal:
            self.signal(rule, party, now)

    def starts_since(self, moment: float) -> list[tuple[str, str, float]]:
        """Every alert start after moment (rule, party, time), oldest first. (Their own namespace, `alertstart`:
        `starts` is the sessions' own, per client.) A row that does not read is passed over: these are what was
        shown, the guard's own rows are in `unconfirmed`."""
        held = []
        for key, _ in self.store.items("alertstart"):
            parts = key.split("|")
            at = _number(_float(parts[0]))
            if at is not None and len(parts) >= 3 and at > moment:
                held.append((parts[1], parts[2], at))
        return held

    def last_life(self) -> float | None:
        return _number(self.store.get("guard", "life"))

    def _waiting(self) -> list[tuple[str, tuple[str, str, float]]]:
        """Each occurrence that waits, by its key: its rule, its party (or -) and its moment, oldest first. Read
        whatever the row's form: a key of an earlier layout (`<rule>|<party>`) is read for what it says, and a row
        that does not read at all (a key or a value of no known form) is an occurrence of UNREADABLE, due now. No
        row can make the guard raise, and so none can turn it off: it fails closed, and `alerts` shows the row
        for the operator to confirm away."""
        held = []
        for key, row in self.store.items("unconfirmed"):
            held.append((key, read_occurrence(key, row)))
        return sorted(held, key=lambda item: (item[1][2], item[0]))

    def unconfirmed(self) -> list[tuple[str, str, float]]:
        """Each occurrence that waits: its rule, its party (or -) and its moment, oldest first."""
        return [line for _, line in self._waiting()]

    def shown(self) -> tuple[str, list[tuple[str, str, float]]]:
        """The occurrences that wait, as a command prints them to the operator (`alerts`, `present`): exactly those
        it returns, by their keys, are recorded twice. Under a code of their own (returned with them, printed by the
        command, kept SHOWN_KEPT): `alerts confirm <code>` confirms that set and nothing else, whatever another
        terminal was shown since. And as the node's last shown set, which `alerts confirm` without a code
        confirms. One noted a moment later is neither printed nor recorded."""
        code = secrets.token_hex(4)
        with self.store.atomic():
            held = self._waiting()
            keys = [key for key, _ in held]
            self.store.put("guard", "shown", keys, None)
            self.store.put("shown", code, keys, SHOWN_KEPT)
        return code, [line for _, line in held]

    def ever_shown(self) -> set[str]:
        """Every occurrence some command printed and that may still wait: the node's last shown set and every set a
        code still names."""
        seen = self.store.get("guard", "shown")
        keys = {key for key in seen if isinstance(key, str)} if isinstance(seen, list) else set()
        for _, held in self.store.items("shown"):
            keys |= {key for key in held if isinstance(key, str)} if isinstance(held, list) else set()
        return keys

    def confirm(
        self, everything: bool = False, code: str | None = None
    ) -> tuple[list[tuple[str, str, float]], list[tuple[str, str, float]]]:
        """The operator has read the occurrences shown to him: those wait no more. With code, the set the command
        that printed it was shown (ValueError for a code no command gave, or one older than SHOWN_KEPT); without, the
        node's last shown set (whichever terminal showed it). Returned: the occurrences confirmed, and those that
        still wait because they were not in that set (noted after it), each from its own moment, whether or not
        another of its rule and party was confirmed. With everything, every occurrence that waits (the tests, and
        the code that already printed them)."""
        with self.store.atomic():
            seen = self.store.get("shown", code) if code is not None else self.store.get("guard", "shown")
            if code is not None and not isinstance(seen, list):
                raise ValueError(f"no `alerts` gave the code {code} in the last day: run alerts, read it, confirm")
            keys = set(seen) if isinstance(seen, list) else set()
            confirmed, left = [], []
            for key, line in self._waiting():
                if everything or key in keys:
                    self.store.delete("unconfirmed", key)
                    confirmed.append(line)
                else:
                    left.append(line)
            self.store.delete("guard", "shown")
            if code is not None:
                self.store.delete("shown", code)
        return confirmed, left

    # The sign of life, and the absence.

    def life(self, now: float) -> float:
        """The last sign of life; a node that has none counts from now (its init, or its first start). One written
        while the clock was ahead counts from now: no stored moment is later than now."""
        with self.store.atomic():
            held = _number(self.store.get("guard", "life"))
            if held is None or held > now + LEEWAY:
                self.store.put("guard", "life", now, None)
                return now
            return held

    def present(self, now: float) -> None:
        self.store.put("guard", "life", now, None)

    def absence(self, now: float) -> dict[str, Any] | None:
        """The absence the operator said, while it lasts."""
        held = self.store.get("guard", "absence")
        if not isinstance(held, dict):
            return None
        until = _number(held.get("until"))
        return dict(held) if until is not None and now < until else None

    def absence_on(self, day: dt.date, now: float) -> float:
        """Away until the end of day (Lisbon); ValueError for a day that has passed or is more than
        MAX_ABSENCE_DAYS away."""
        until = day_ends(day)
        if until <= now:
            raise ValueError("that day is over")
        # Counted in calendar days in Lisbon, whatever the clock changes in between.
        most = self.limits.absence_most
        if day > dt.datetime.fromtimestamp(now, ZoneInfo(TIME_ZONE)).date() + dt.timedelta(days=most):
            raise ValueError(
                f"an absence is at most {most} days: for a longer one, write its cause with log note and stop the "
                "service yourself (stop); resume when you are back"
            )
        self.store.put("guard", "absence", {"day": day.isoformat(), "until": until, "since": now}, None)
        return until

    def absence_off(self, now: float) -> bool:
        """The absence ends now; false when none was on."""
        held = self.absence(now)
        if held is None:
            return False
        self.store.put("guard", "absence", held | {"until": now, "told": True}, None)
        return True

    def absence_over(self, now: float) -> dict[str, Any] | None:
        """An absence that has ended by itself (its day is over) and that has not been said yet: returned once."""
        with self.store.atomic():
            held = self.store.get("guard", "absence")
            if not isinstance(held, dict) or held.get("told"):
                return None
            until = _number(held.get("until"))
            if until is None or now < until:
                return None
            self.store.put("guard", "absence", dict(held) | {"told": True}, None)
            return dict(held)

    def life_ends(self, now: float) -> float | None:
        """When the sign-of-life rule stops the service: LIFE_WITHIN after the later of the last sign of life and
        the end of the last absence; None while an absence is on (the rule is suspended)."""
        if self.absence(now) is not None:
            return None
        held = self.store.get("guard", "absence")
        ended = _number(held.get("until")) if isinstance(held, dict) else None
        return max(self.life(now), min(ended or 0.0, now)) + self.limits.life_within

    # The stop.

    def stopped(self) -> dict[str, Any] | None:
        held = self.store.get("guard", "stopped")
        return dict(held) if isinstance(held, dict) else None

    def due(self, now: float) -> str | None:
        """Why the service is to stop now, or None. A start line stored with a moment later than now (the clock was
        ahead) is taken as of now: a clock set back puts no stop off."""
        with self.store.atomic():
            for key, row in self.store.items("unconfirmed"):
                since = _number(row.get("since")) if isinstance(row, dict) else None
                if since is not None and since > now + LEEWAY:
                    self.store.put("unconfirmed", key, dict(row) | {"since": now}, None)
        waiting = self.unconfirmed()
        away = self.absence(now)
        if waiting and away is not None:
            # An occurrence that happened before the absence began (its own moment, `at`: a login told late) does
            # not stop the service as if it happened during it: it waits as any other, its four hours
            # (confirm_within) from when the node took it (below). One of the absence itself, or with no moment of
            # its own (noted as it happened), stops it at once.
            began = _number(away.get("since"))
            moments = [
                _number(row.get("at")) if isinstance(row, dict) and _number(row.get("at")) is not None else None
                for _, row in self.store.items("unconfirmed")
            ]
            if began is None or any(at is None or at >= began for at in moments):
                return "absence"
        if any(now - since >= self.limits.confirm_within for _, _, since in waiting):
            return "unconfirmed_alert"
        ends = self.life_ends(now)
        if ends is not None and now >= ends:
            return "no_sign_of_life"
        return None

    def stop(self, now: float, reason: str, audiences: list[str], above: int = 0) -> bool:
        """Stop the service, once, and leave its line for every audience; false when it was stopped already. Each
        stop has an id of its own (`stop#<id>` in the operator log), which `resume` looks for: above the last of the
        store and above `above` (the highest the operator log holds), so that a store that started again (a restore:
        requests.db is not in the backup) never gives an id an older line of the log already has. The occurrences
        that wait at that moment are kept with it, by their keys: those are what the stop is about."""
        with self.store.atomic():
            if self.stopped() is not None:
                return False
            try:
                number = self.store.incr("stopnumber", "next", None)
            except (TypeError, ValueError):  # a counter that does not read: the log's numbers decide
                number = 0
            if number <= above:
                number = above + 1
                self.store.put("stopnumber", "next", number, None)
            waited = [key for key, _ in self._waiting()]
            self.store.put("guard", "stopped", {"at": now, "why": reason, "id": number, "waited": waited}, None)
            said = later(audiences) if self.command else audiences
            tell(self.store, said, f"service_stopped {reason} {stamp(now)}", now)
        return True

    def resume(self, now: float, audiences: list[str]) -> dict[str, Any]:
        """Start it again: the stop goes, a sign of life is taken, and the line is left for every audience. The
        occurrences that waited when it stopped (kept with the stop, by their keys) AND that a command showed the
        operator before (`alerts`, `present`, an earlier `resume`: ever_shown) are what he wrote the cause of: they
        are confirmed with it (returned as `confirmed`). While one that waited then was never shown, nothing is
        done: the service stays stopped, nothing is confirmed and no line is left; those occurrences are recorded
        as shown (under a code of their own) and returned as `refused`, for the command to print and to ask for
        `resume` again, which then confirms them with the rest. So no stop and resume follow each other on the
        parties' channels for an occurrence the operator had not read. One noted after the stop (even of a rule and
        party that waited then) stays waiting (`waiting`), from its own moment, recorded as shown as `resume`
        prints it, under a code of its own (`code`)."""
        code = secrets.token_hex(4)
        with self.store.atomic():
            held = self.stopped()
            if held is None:
                raise ValueError("the service is not stopped")
            at = _number(held.get("at")) or now
            listed = held.get("waited")
            ever = self.ever_shown()
            confirmed: list[tuple[str, tuple[str, str, float]]] = []
            unshown: list[tuple[str, tuple[str, str, float]]] = []
            waiting: list[tuple[str, str, float]] = []
            left: list[str] = []
            for key, line in self._waiting():
                # A stop kept before its occurrences were (an older store): those that waited by its moment.
                waited = key in listed if isinstance(listed, list) else line[2] <= at
                if waited:
                    (confirmed if key in ever else unshown).append((key, line))
                else:
                    waiting.append(line)
                    left.append(key)
            if unshown:
                self.store.put("shown", code, [key for key, _ in unshown], SHOWN_KEPT)
                return {"refused": [line for _, line in unshown], "code": code}
            for key, _ in confirmed:
                self.store.delete("unconfirmed", key)
            self.store.put("guard", "shown", left, None)
            self.store.put("shown", code, left, SHOWN_KEPT)
            self.store.delete("guard", "stopped")
            self.present(now)
            said = later(audiences) if self.command else audiences
            tell(self.store, said, f"service_resumed {held.get('why')} {stamp(now)}", now)
        return {key: value for key, value in held.items() if key != "waited"} | {
            "confirmed": [line for _, line in confirmed],
            "refused": [],
            "waiting": waiting,
            "code": code,
        }


def operator_line(data: Path, line: str, now: float) -> None:
    """One line in the operator log, as the commands write theirs, from the process: what it did by itself."""
    with (data / "operator.log").open("a", encoding="utf-8") as log:
        log.write(f"{stamp(now)} {line}\n")
        log.flush()
        os.fsync(log.fileno())


STOP_LINE = re.compile(r"\S+ stop#([0-9]{1,12}): .*")
SETTINGS_LINE = re.compile(r"\S+ settings: (confirm_within=\d{1,12} life_within=\d{1,12} absence_most=\d{1,4} "
                           r"crl_age_most=\d{1,12})")  # fmt: skip
LINE_MOST = 4096  # bytes of one line of the operator log that are read; the rest of a longer line is passed over


def log_lines(path: Path, most: int = LINE_MOST) -> Iterator[str]:
    """The lines of a log, each read with a bound (most bytes; a longer line is passed over to its end without
    being held), from a regular file only, opened without following a link. Nothing for a file that does not read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return
        while raw := handle.readline(most + 1):
            if len(raw) > most and not raw.endswith(b"\n"):
                while (rest := handle.readline(most)) and not rest.endswith(b"\n"):
                    pass
                continue
            yield raw.decode("utf-8", "replace").rstrip("\n")


def highest_stop(data: Path) -> int:
    """The highest stop id the operator log holds (0 for none, or a log that does not read): a stop's id is above
    it, whatever the store says. Only a line of the process's own form counts (`<stamp> stop#<id>: …`)."""
    return max((int(found[1]) for line in log_lines(data / "operator.log") if (found := STOP_LINE.fullmatch(line))),
               default=0)  # fmt: skip


def last_settings(path: Path) -> str | None:
    """The values of the last `settings:` line of a log (the process's own form only), or None."""
    last = None
    for line in log_lines(path):
        if found := SETTINGS_LINE.fullmatch(line):
            last = found[1]
    return last


CHAIN_START = "0" * 16  # the chain value of a party's first line: a store that began anew (its first, or a restore)
# A party's lines that a command leaves (`+<party>`): numbered by the process, when it sends them, and never by the
# command. So a store's first number is the process's: after a restore, `#1` is its `service_stopped restored`,
# whatever a command of the restore (`till revoke-again`) said before the process first started.
LATER = "+"
LINES_KEPT_DAYS = 35  # how long the record of a party's lines is kept (VERIFIER_LINES_KEPT_DAYS)
LINES_KEPT_RANGE = (8, 400)  # in days: longer than the seven days a line is pushed, and bounded
RECORD_MOST = 50000  # lines of one party the record holds at most: the oldest goes when a line is added past it


def _period(held: Any) -> float | None:
    low, high = LINES_KEPT_RANGE
    return float(held) if isinstance(held, int | float) and low * 86400 <= held <= high * 86400 else None


def lines_kept(store: Store) -> float:
    """How long a party's line stays in its record, in seconds: the period in force (row `guard/lineskept`), or,
    while a change of it is being applied to the rows kept (`guard/rekeeping`), the new one, so that a line
    numbered meanwhile already ends as the rows rewritten before it; LINES_KEPT_DAYS for a store that has none."""
    changing = store.get("guard", "rekeeping")
    period = _period(changing.get("period")) if isinstance(changing, dict) else None
    return period or _period(store.get("guard", "lineskept")) or LINES_KEPT_DAYS * 86400.0


RESTORED_LINE = "service_stopped restored "  # a restored store's first line to each party: numbered before all else


def record_id(store: Store) -> str:
    """The id of this store's record of lines: random, made once when the store begins (its first line, or its
    first reading), never again. A party that sees another id than the one it holds sees a store that began anew (a
    restore: requests.db is in no backup), not a broken chain. Read without a write lock; made under one, once."""
    held = store.get("guard", "recordid")
    if isinstance(held, str) and len(held) == 32:
        return held
    with store.atomic():
        held = store.get("guard", "recordid")
        if isinstance(held, str) and len(held) == 32:
            return held
        made = secrets.token_hex(16)
        store.put("guard", "recordid", made, None)
        return made


REKEEP_BATCH = 1000  # record rows rewritten in one transaction when the period changes


def rekeep_begin(store: Store, period: float, now: float) -> None:
    """A change of the record's period, to be applied to the rows kept: recorded first (`guard/rekeeping`, with
    where it has got to), so that whatever stops it midway, the next start (or the next look) finishes it; the
    period in force (`guard/lineskept`) is set only once the last row is rewritten (rekeep_step)."""
    store.put("guard", "rekeeping", {"period": period, "after": "", "rewritten": 0, "deleted": {}, "began": now}, None)


def rekeep_step(store: Store, now: float, most: int = REKEEP_BATCH) -> dict[str, Any] | None:
    """One batch of the change of period (rekeep_begin), in one transaction: up to `most` rows, in key order, each
    ending at its numbering moment plus the new period (a row past it goes). Where it has got to is kept in the same
    transaction. None while there is more; the finished change (its counts: `rewritten`, and `deleted` by party)
    once the last row is done, the new period then in force; an empty dict when no change is being applied."""
    with store.atomic():
        held = store.get("guard", "rekeeping")
        period = _period(held.get("period")) if isinstance(held, dict) else None
        if not isinstance(held, dict) or period is None:
            store.delete("guard", "rekeeping")
            return {}
        batch = store.scan("custlines", str(held.get("after", "")), most)
        if not batch:
            store.put("guard", "lineskept", period, None)
            store.delete("guard", "rekeeping")
            return dict(held)
        rewritten, deleted = int(held.get("rewritten", 0)), dict(held.get("deleted") or {})
        for key, row in batch:
            at = row.get("at") if isinstance(row, dict) else None
            if not isinstance(at, int | float):
                continue
            until = at + period
            if until <= now:
                store.delete("custlines", key)
                party = key.rpartition("|")[0]
                deleted[party] = int(deleted.get(party, 0)) + 1
            else:
                store.put("custlines", key, dict(row) | {"until": until}, until - now)
                rewritten += 1
        store.put("guard", "rekeeping", dict(held) | {"after": batch[-1][0], "rewritten": rewritten,
                                                       "deleted": deleted}, None)  # fmt: skip
    return None


def would_go(store: Store, period: float, now: float) -> dict[str, int]:
    """How many lines of each party a period of `period` seconds would take out of the record now (read only)."""
    gone: dict[str, int] = {}
    after = ""
    while batch := store.scan("custlines", after, REKEEP_BATCH):
        for key, row in batch:
            at = row.get("at") if isinstance(row, dict) else None
            if isinstance(at, int | float) and at + period <= now:
                party = key.rpartition("|")[0]
                gone[party] = gone.get(party, 0) + 1
        after = batch[-1][0]
    return gone


def numbered(store: Store, party: str, line: str, now: float | None = None) -> str:
    """The line as a party's customer channel gets it: `#<n> <chain> <line>`, n the party's next number (from 1,
    never repeated, never going back: kept in the store, one transaction with the reading), and chain the first 16
    hex of SHA-256 over the previous line of that party as numbered (CHAIN_START for its first). The number is given
    when the line is left for the channel, so a line dropped later leaves its gap: nothing is numbered again.

    In the same transaction the line goes into the party's record (namespace `custlines`, `<party>|<n:012d>`: the
    line as numbered, the moment it was numbered (`at`), the moment it was made (`queued`: a command's line may wait
    for the process), and its end, `until` = at + lines_kept(), fixed now and never moved by a push: rows end in
    number order, so the record has no hole but at its start), RECORD_MOST lines at most. The record is what the
    party pulls (GET /v1/parties/<party>/lines): every line it was given, delivered or not."""
    moment = time.time()
    queued = moment if now is None else now
    with store.atomic():
        record_id(store)
        held = store.get("custseq", party)
        number = int(held["n"]) if isinstance(held, dict) and isinstance(held.get("n"), int) else 0
        last = held.get("last") if isinstance(held, dict) and isinstance(held.get("last"), str) else None
        chain = hashlib.sha256(last.encode()).hexdigest()[:16] if last is not None else CHAIN_START
        said = f"#{number + 1} {chain} {line}"
        store.put("custseq", party, {"n": number + 1, "last": said}, None)
        kept = lines_kept(store)
        row = {"line": said, "at": moment, "queued": queued, "until": moment + kept}
        store.put("custlines", f"{party}|{number + 1:012d}", row, kept)
        if number + 1 > RECORD_MOST:
            store.delete("custlines", f"{party}|{number + 1 - RECORD_MOST:012d}")
    return said


def caught_up(store: Store, party: str) -> int:
    """Number a party's lines that wait for the process (a command's, `+<party>`, and those for every party, `*`,
    not yet numbered for it), in the order they were left (their place in `noticenumber`), each becoming a line of
    the party's like any other. Called before the process numbers a line of its own for the party (tell), when it
    sends a waiting row, and at its start: so the record's order is the order things were said, whoever said them,
    however long the process was down. A `*` row keeps the parties it was numbered for (`done`) until the process
    has numbered it for every party of the set. How many were numbered."""
    count = 0
    with store.atomic():
        rows = [(key, row) for key, row in store.items("notice", f"{LATER}{party}|")]
        rows += [
            (key, row)
            for key, row in store.items("notice", f"{EVERY_PARTY}|")
            if not (isinstance(row, dict) and party in (row.get("done") or []))
            # (a line for every party goes to the parties of the set when it was said, where it says them)
            and not (isinstance(row, dict) and isinstance(row.get("for"), list) and party not in row["for"])
        ]
        for key, row in sorted(rows, key=lambda held: held[0].rpartition("|")[2]):
            line = row.get("line") if isinstance(row, dict) else None
            at = row.get("at") if isinstance(row, dict) else None
            if isinstance(line, str):
                _left(store, party, line, time.time(), at if isinstance(at, int | float) else None)
                count += 1
            if key.startswith(LATER) or not isinstance(row, dict):
                store.delete("notice", key)
            else:
                done = [*(row.get("done") or []), party]
                store.put("notice", key, dict(row) | {"done": done}, None)
    return count


def _left(store: Store, party: str, line: str, now: float, queued: float | None = None) -> None:
    """A party's line numbered (numbered: made at `queued`, now unless said) and put in its place in the order of
    sending, its seven days counted from now, in one transaction."""
    with store.atomic():
        said = numbered(store, party, line, now if queued is None else queued)
        number = store.incr("noticenumber", "next", None)
        store.put("notice", f"{party}|{number:012d}", {"line": said, "at": now}, 2 * NOTICE_KEEP)


def last_number(store: Store, party: str) -> int:
    """The last number given to a party's line (0 for none)."""
    held = store.get("custseq", party)
    return int(held["n"]) if isinstance(held, dict) and isinstance(held.get("n"), int) else 0


def tell(store: Store, audiences: list[str], line: str, now: float, parties: list[str] | None = None) -> None:
    """Leave a line for each audience (OPERATOR, a party's id, EVERY_PARTY, `+<party>` for a party's line that the
    process numbers when it sends it (LATER: a command's), or `@<party>` for a party's former channels with its line
    numbered already), in the order it is said; the process sends it. A party's line is numbered and chained here
    (numbered), after the lines that wait for the process to number them for that party (caught_up), so that the
    record's order is the order they were said; but for the restored line, which is a restored store's first. A line
    for every party is kept with the parties of the set when it was said (`parties`, as `for`): it goes to those
    only, never to a party applied after it."""
    for audience in dict.fromkeys(audiences):
        # The party's number and the line's place in the order it is sent are given in one transaction: two writers
        # (two threads of the process, a command and the process) can never put a later number before an earlier.
        with store.atomic():
            if audience in (OPERATOR, EVERY_PARTY) or audience.startswith(("@", LATER)):
                number = store.incr("noticenumber", "next", None)  # the order they are said in, across processes
                # The sender drops a line at NOTICE_KEEP itself, and says so; the store keeps it twice that. A line
                # that waits for the process to number it (`+`, `*`) never ends unnumbered: the process numbers it at
                # its next start, however late, and only then its seven days of sending begin to count.
                waits = audience == EVERY_PARTY or audience.startswith(LATER)
                ttl = None if waits else 2 * NOTICE_KEEP
                row: dict[str, Any] = {"line": line, "at": now}
                if audience == EVERY_PARTY and parties is not None:
                    row["for"] = sorted(set(parties))
                store.put("notice", f"{audience}|{number:012d}", row, ttl)
                continue
            if not line.startswith(RESTORED_LINE):
                caught_up(store, audience)
            _left(store, audience, line, now)


def changed(store: Store, command: str, parties: list[str], now: float) -> None:
    """An operator command that changed these parties: one line for each party's customer channel, numbered by the
    process when it sends it (LATER)."""
    for party in dict.fromkeys(parties):
        tell(store, [LATER + party], f"change {command} {party} {stamp(now)}", now)


def later(audiences: list[str]) -> list[str]:
    """A command's audiences: each party's line left for the process to number (LATER), the others as they are."""
    return [a if a in (OPERATOR, EVERY_PARTY) or a.startswith(("@", LATER)) else LATER + a for a in audiences]
