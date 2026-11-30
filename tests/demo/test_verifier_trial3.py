"""The third trial installation's findings that are the node's own code.

15: with the data disk full, the probe's round had its valid cards accepted and its revoked ones answered 500 (the
store's commit failed); at the probe's next signed call the node saw more accepted than refused and took it for its
revoked card accepted, the guarded probe_refuse_failed, which stops the service. Now a round is judged only when every
presentation of the probe's ended in a verdict (accepted or refused); one that ended in an error, or with no verdict,
leaves the round not judged, and the operator is told so (probe_round_unjudged), never a wrong yes nor a wrong no."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho_verifier import guard as guard_module
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_applied import Node
from tests.demo.test_verifier_pilot import a_healthy_node, node  # noqa: F401 - fixtures
from tests.demo.test_verifier_probe import Probed
from tests.engine.helpers import Pki

UNJUDGED = "probe_round_unjudged|-"


class Round:
    """The probe's world, with its checks one by one: a card presented at the probe's till as the probe presents it
    (signed), and the probe's signed call to the node that ends a round."""

    def __init__(self, issued: Issued, node: Node, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
        self.now = [issued.issuer.time()]
        monkeypatch.setattr(module.time, "time", lambda: self.now[0])
        self.world = Probed(node, pki, tmp_path, self.now[0])
        self.world.now = self.now
        self.root = node.root
        self.guard = self.world.app.state.guard
        self.guard.confirm(everything=True)
        self.store = self.world.app.state.sessions.store
        self.holder = probe._load_key(self.world.folder / "holder.key")
        self.cards = {
            name: (self.world.folder / f"card-{name}.txt").read_text().strip() for name in ("valid", "revoked")
        }
        self.full = [False]  # the data disk is full: every transaction's commit fails
        real = self.store.atomic

        @contextlib.contextmanager
        def atomic() -> Iterator[None]:
            with real():
                yield
                if self.full[0]:
                    raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(self.store, "atomic", atomic)
        assert self.called().status_code == 200  # (the first signed call: the round starts from here)
        self.next_minute()

    def next_minute(self) -> None:
        self.now[0] = (int(self.now[0] // 60) + 1) * 60 + 1
        self.world.app.state.statuses.refresh()

    def present(self, card: str, expect: tuple[str, str | None] = ("accepted", None)) -> probe.Check:
        return probe.check(
            self.world.config, self.world.web, self.cards[card], self.holder, expect, roots=[self.root], now=self.now[0]
        )

    def called(self) -> Any:
        return self.world.stated({"wrong_yes": False})

    def wrong_yes(self) -> list[str]:
        return [rule for rule, _, _ in self.guard.unconfirmed() if rule == guard_module.PROBE_WRONG_YES]

    def held(self) -> set[str]:
        held: set[str] = self.world.app.state.alerts.held()
        return held


@pytest.fixture
def round_(issued: Issued, node: Node, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Round:  # noqa: F811
    return Round(issued, node, pki, tmp_path, monkeypatch)


def test_a_round_whose_refusals_failed_in_the_store_is_not_judged_and_is_told(round_: Round) -> None:
    """Finding 15 as it happened: two valid cards accepted, two revoked ones answered 500 (the commit failed on a
    full disk). No wrong yes is witnessed; the operator is told that the round was not judged."""
    for _ in range(2):
        assert round_.present("valid").ok
    round_.full[0] = True
    for _ in range(2):
        failed = round_.present("revoked", ("refused", "revoked"))
        assert not failed.ok and failed.why == "no code: HTTP 500", failed
    round_.full[0] = False
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == []
    assert UNJUDGED in round_.held()
    # The next round, whole and right, is judged again, and finds nothing.
    round_.next_minute()
    for card, expect in (("valid", ("accepted", None)), ("revoked", ("refused", "revoked"))) * 2:
        assert round_.present(card, expect).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == []


def test_a_round_whose_verdict_could_not_be_written_is_not_judged(
    round_: Round, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same with the failure at the verdict's write (the wallet is answered 503 try_again): the session was
    started and ended with no verdict, and the error is counted in the process, whatever the store does."""
    sessions = round_.world.app.state.sessions
    real = sessions.settle

    def failing(*args: Any, **more: Any) -> bool:
        raise sqlite3.OperationalError("database or disk is full")

    for _ in range(2):
        assert round_.present("valid").ok
    monkeypatch.setattr(sessions, "settle", failing)
    for _ in range(2):
        assert round_.present("revoked", ("refused", "revoked")).why == "the answer was not taken: HTTP 503"
    monkeypatch.setattr(sessions, "settle", real)
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == []
    assert UNJUDGED in round_.held()


def test_a_round_with_an_error_is_not_judged_even_with_a_revoked_card_accepted_and_the_next_whole_one_is(
    round_: Round,
) -> None:
    """The price of the rule: a round with one presentation in error and a revoked card accepted is not judged (the
    operator is told it was not, and the probe's own word is told as such); the next whole round judges, and a
    wrong yes there is the guarded rule, as before."""
    assert round_.present("valid").ok
    assert not round_.present("valid", ("refused", "revoked")).ok  # (a node that takes the revoked card for valid)
    round_.full[0] = True
    assert not round_.present("revoked", ("refused", "revoked")).ok
    round_.full[0] = False
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == [] and UNJUDGED in round_.held()
    round_.next_minute()
    assert round_.present("valid").ok
    assert not round_.present("valid", ("refused", "revoked")).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == [guard_module.PROBE_WRONG_YES]


def test_a_whole_round_with_a_revoked_card_accepted_is_still_the_guarded_rule(round_: Round) -> None:
    for _ in range(2):
        assert round_.present("valid").ok
        assert not round_.present("valid", ("refused", "revoked")).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == [guard_module.PROBE_WRONG_YES]
    assert UNJUDGED not in round_.held()


def test_a_whole_round_as_it_should_be_says_nothing(round_: Round) -> None:
    for _ in range(2):
        assert round_.present("valid").ok
        assert round_.present("revoked", ("refused", "revoked")).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == []
    assert UNJUDGED not in round_.held()


def test_a_round_whose_valid_card_failed_is_not_judged_either(round_: Round) -> None:
    """The wrong-no side: the node witnesses no wrong no of its own (a valid card refused is the probe's own
    probe_accept_failed, which stops nothing); a round whose valid cards failed in the store is not judged, and the
    revoked ones refused in it are never counted against a later round."""
    round_.full[0] = True
    for _ in range(2):
        assert not round_.present("valid").ok
    round_.full[0] = False
    for _ in range(2):
        assert round_.present("revoked", ("refused", "revoked")).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == [] and UNJUDGED in round_.held()
    round_.next_minute()
    for _ in range(2):
        assert round_.present("valid").ok
        assert round_.present("revoked", ("refused", "revoked")).ok
    assert round_.called().status_code == 200
    assert round_.wrong_yes() == []


def test_the_round_not_judged_is_an_alert_only() -> None:
    assert "probe_round_unjudged" in guard_module.ALERT_ONLY
    assert not guard_module.guarded("probe_round_unjudged")
