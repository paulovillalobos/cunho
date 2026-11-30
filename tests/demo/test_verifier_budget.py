"""The verifier's budgets (src/cunho_verifier/budget.py): token buckets with a burst, keys that keep no address,
and the count after which a flooded session is ended."""

from __future__ import annotations

from cunho_verifier.budget import (
    ANONYMOUS,
    FETCHES,
    FLOODED_AT,
    TILL_CODES,
    Buckets,
    Ranges,
    Strikes,
    network_range,
    party_sessions,
)


class Watch:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def test_a_bucket_is_a_rate_with_a_burst_not_a_total() -> None:
    watch = Watch()
    buckets = Buckets(watch)
    assert [buckets.take(("s", FETCHES)) for _ in range(13)] == [True] * 12 + [False], "the burst, then none"
    watch.now += 0.25
    assert buckets.take(("s", FETCHES)) and not buckets.take(("s", FETCHES)), "four a second come back"
    watch.now += 3600
    assert [buckets.take(("s", FETCHES)) for _ in range(13)] == [True] * 12 + [False], "never more than the burst"
    watch.now -= 7200  # a clock set back gives nothing and takes nothing ...
    assert not buckets.take(("s", FETCHES))
    watch.now += 0.25  # ... and the bucket fills again from there, not from a moment now in the future
    assert buckets.take(("s", FETCHES))
    buckets.give("s", "a key nobody holds")
    assert buckets.take(("s", FETCHES)) and not buckets.take(("s", FETCHES)), "what was given back, and no more"
    assert buckets.take(("another", FETCHES)), "each key has its own"


def test_a_till_and_its_party_are_taken_from_together_or_not_at_all() -> None:
    watch = Watch()
    buckets = Buckets(watch)
    party = ("party:cantina", party_sessions(3))
    for _ in range(3):
        assert buckets.take(("till:a", TILL_CODES), party)
    # The party's budget is spent: the till is refused, and its own budget is not charged for the refusal.
    assert not buckets.take(("till:a", TILL_CODES), party)
    watch.now += 20  # one of the party's three a minute is back
    assert buckets.take(("till:a", TILL_CODES), party)
    watch.now += 60
    left = sum(buckets.take(("till:a", TILL_CODES)) for _ in range(20))
    assert left == 12, "4 were taken, 80 seconds gave back 16: full at twelve; the refusal took none"
    assert party_sessions(120) == (2.0, 120.0)


def test_only_what_is_in_use_is_remembered() -> None:
    watch = Watch()
    buckets = Buckets(watch, most=100)
    for index in range(100):
        assert buckets.take((f"range:{index}", ANONYMOUS))
    assert len(buckets) == 100
    assert not buckets.take(("range:new", ANONYMOUS)), "full of buckets in use: one more key is refused"
    assert buckets.take(("range:5", ANONYMOUS)), "a key already held is served"
    watch.now += 1  # those that took one are full again, and are forgotten when room is needed
    assert buckets.take(("range:new", ANONYMOUS))
    assert len(buckets) == 2, "range:5 took two and a second gave back one: it is kept; the others were forgotten"


def test_a_range_is_one_address_or_one_site_and_no_address_is_kept() -> None:
    assert network_range("192.0.2.7") == "192.0.2.7/32"
    assert network_range("::ffff:192.0.2.7") == "192.0.2.7/32"
    assert network_range("2001:db8:aa:1::1") == network_range("2001:db8:aa:ffff::2") == "2001:db8:aa::/48"
    assert network_range("2001:db8:ab::1") != network_range("2001:db8:aa::1")
    assert network_range(None) == network_range("not an address") == "unknown"
    watch = Watch()
    ranges = Ranges(watch)
    key = ranges.key("192.0.2.7")
    assert key == ranges.key("192.0.2.7") != ranges.key("192.0.2.8")
    assert key.startswith("range:") and "192" not in key and len(key) == 38
    assert ranges.key("2001:db8:aa:1::1") == ranges.key("2001:db8:aa:2::9")
    watch.now += 86400
    assert ranges.key("192.0.2.7") != key, "another day, another key"
    assert Ranges(watch).key("192.0.2.7") != ranges.key("192.0.2.7"), "and never the same in two processes"


def test_a_session_is_ended_at_its_twentieth_refusal_once() -> None:
    strikes = Strikes()
    said = [strikes.strike("s") for _ in range(FLOODED_AT + 5)]
    assert said == [False] * (FLOODED_AT - 1) + [True] * 6, "from the twentieth on, until its caller has ended it"
    assert not strikes.strike("other")


# The budgets at the doors of a pilot deployment.

from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

import cunho_verifier.app as module  # noqa: E402
from tests.demo.test_verifier import FORM, Issued, issued  # noqa: E402, F401 - issued is a fixture
from tests.demo.test_verifier_applied import Node  # noqa: E402
from tests.demo.test_verifier_parties import KEY, bearer  # noqa: E402
from tests.demo.test_verifier_pilot import (  # noqa: E402, F401 - the last two are fixtures
    API,
    CANTINA,
    a_healthy_node,
    deployed,
    node,
    start,
)
from tests.demo.test_verifier_till import OWN, code_for, cookie, enrolled, poll, present  # noqa: E402
from tests.demo.test_verifier_watch import Hooks, rules  # noqa: E402
from tests.engine.helpers import Pki  # noqa: E402


def clock(issued: Issued, monkeypatch: pytest.MonkeyPatch) -> list[float]:  # noqa: F811
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    return now


def test_a_session_is_fetched_and_posted_at_a_rate_and_a_flood_ends_it(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hooks = Hooks()
    client = deployed(node, pki, tmp_path, hooks)
    now = clock(issued, monkeypatch)
    till_id, till = enrolled(node, client)
    made = code_for(client, till)
    path = f"/request/{made['id']}"
    assert [client.get(path, headers=CANTINA).status_code for _ in range(13)] == [200] * 12 + [429]
    over = client.get(path, headers=CANTINA)
    assert (over.status_code, over.json()) == (429, {"error": "too_many_requests"})
    now[0] += 0.25
    assert client.get(path, headers=CANTINA).status_code == 200, "four a second come back"
    assert poll(client, till, made).json()["state"] == "fetched", "and the refusals changed nothing"

    # Posts: eight at once, then two a second. A real answer in between is still taken.
    wrong = {"content": "response=nonsense", "headers": FORM | CANTINA}
    response = f"/response/{made['id']}"
    assert [client.post(response, **wrong).status_code for _ in range(9)] == [400] * 8 + [429]
    assert poll(client, till, made).json()["hints"] == 8, "a refused post is not even a hint"
    now[0] += 0.5
    assert present(client, issued, made).status_code == 200
    assert poll(client, till, made).json()["state"] == "done"

    # A session that has refused twenty times is ended early, and its till shows a new code.
    def flood() -> dict[str, object]:
        now[0] += 5  # (the till's own budget: one code every five seconds)
        victim = code_for(client, till)
        for _ in range(8):
            client.post(f"/response/{victim['id']}", **wrong)
        for _ in range(FLOODED_AT - 1):
            assert client.post(f"/response/{victim['id']}", **wrong).status_code == 429
            assert poll(client, till, victim).json()["state"] == "waiting"
        assert client.post(f"/response/{victim['id']}", **wrong).status_code == 429
        assert poll(client, till, victim).json()["state"] == "expired"
        assert client.get(f"/request/{victim['id']}", headers=CANTINA).status_code == 404
        return victim

    flood()
    assert code_for(client, till), "the next code works: a flood is refused while it lasts, and no longer"
    client.app.state.sessions.sweep()  # type: ignore[attr-defined]
    counted = client.app.state.sessions.usage.of_till("cantina", till_id)  # type: ignore[attr-defined]
    assert sum(month.get("flooded", 0) for month in counted.values()) == 1
    # More than three of them in ten minutes, and the operator is told once.
    for _ in range(2):
        flood()
    client.app.state.look()  # type: ignore[attr-defined]
    assert "start sessions_flooded cantina" not in rules(hooks)
    flood()
    client.app.state.look()  # type: ignore[attr-defined]
    assert rules(hooks).count("start sessions_flooded cantina") == 1


def test_a_party_s_rate_is_over_both_of_its_doors_and_a_till_s_is_its_own(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node.write("cantina", per_minute=14)
    node.run("apply")
    client = deployed(node, pki, tmp_path)
    now = clock(issued, monkeypatch)
    _, till = enrolled(node, client)
    _, other = enrolled(node, client, "balcão 2")
    # Twelve codes at once for one till; then one every five seconds, not none for a minute.
    for _ in range(12):
        code_for(client, till)
    assert client.post("/till/sessions", json={"page": "A" * 22}, headers=till).status_code == 429
    now[0] += 5
    code_for(client, till)
    assert client.post("/till/sessions", json={"page": "A" * 22}, headers=till).status_code == 429
    # The party's fourteen a minute are over both doors: thirteen went through the till, one is left.
    now[0] -= 0  # (five seconds gave the party back one and a bit: two are left, less a bit)
    assert start(client)["id"]
    assert start(client)["id"]
    api = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY) | API)
    assert api.status_code == 429
    refused = client.post("/till/sessions", json={"page": "A" * 22}, headers=other)
    assert refused.status_code == 429, "the other till has its twelve, and the party has none left"
    now[0] += 60 / 14 + 0.01
    code_for(client, other)
    # That refusal took nothing from the other till's own twelve.
    now[0] += 60
    assert [client.post("/till/sessions", json={"page": "A" * 22}, headers=other).status_code for _ in range(12)] == (
        [201] * 12
    )


def test_strangers_are_counted_by_where_they_come_from_and_a_live_session_never_is(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = deployed(node, pki, tmp_path)
    now = clock(issued, monkeypatch)
    _, till = enrolled(node, client)
    made = code_for(client, till)
    # One network asks for codes that are not there: a hundred and twenty are answered, then none.
    said = [client.get("/request/nope", headers=CANTINA).status_code for _ in range(125)]
    assert said.count(404) > 100 and said[-1] == 429
    for refused in (
        client.get("/request/nope", headers=CANTINA),
        client.post("/response/nope", content="response=x", headers=FORM | CANTINA),
        client.post("/till/sessions", json={"page": "A" * 22}, headers=OWN),
        client.post("/till/poll", json={"id": "x", "secret": "y"}, headers=OWN | cookie("s" * 43)),
        client.post("/till/enrol", json={"code": "x"}, headers=OWN),
        client.get("/till", headers=CANTINA),
        client.get("/till/till.js", headers=CANTINA),
        client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer("wrong") | API),
    ):
        assert refused.status_code == 429
    # From the very same address: a live session is fetched and answered, the till works, and so does the party.
    assert client.get(f"/request/{made['id']}", headers=CANTINA).status_code == 200
    assert present(client, issued, made).status_code == 200
    assert poll(client, till, made).json()["state"] == "done"
    assert code_for(client, till) and start(client)["id"]
    # The till's device is restarted behind that address: its page and its files load, by its cookie.
    mine = CANTINA | {"cookie": till["cookie"]}
    assert [client.get(path, headers=mine).status_code for path in ("/till", "/till/till.js", "/till/till.css")] == (
        [200] * 3
    )
    assert client.get("/readyz", headers=CANTINA).status_code == 200
    now[0] += 3
    assert [client.get("/request/nope", headers=CANTINA).status_code for _ in range(4)] == [404, 404, 404, 429]
