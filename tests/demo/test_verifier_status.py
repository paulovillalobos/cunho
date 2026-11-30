"""The verifier's status lists (src/cunho_verifier/status.py): which token is believed, what a credential's status
reads as from the copy held, and how the copies are kept while an issuer's host comes and goes."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

import cunho_verifier.app as module
import cunho_verifier.status as status_module
from cunho.store import MemoryStore, SqliteStore
from cunho_verifier.check import IssuerEntry, Presented
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import StatusError, Statuses, Wanted, open_token
from cunho_verifier.watch import LINES
from tests.demo.test_verifier import CARD, VCT, Issued, b64u, es256, issued, resigned  # noqa: F401 - issued: fixture
from tests.demo.test_verifier_parties import (
    KEY,
    LIST,
    against,
    answer,
    bearer,
    entry,
    issuer,
    party,
    serving,
    signer,
    write_parties,
    x5c_of,
)
from tests.engine.helpers import ADMIN_TOKEN, ISSUER, START, Clock, Pki

NOW = float(START)


def listed(pki: Pki, **overrides: Any) -> IssuerEntry:
    """An issuer entry with one status list, signed under the issuer's own name."""
    made = entry(pki, lists=(LIST,), signers=frozenset({"status.issuer.test"}), max_issued_age=600)
    return dataclasses.replace(made, **overrides)


def token(
    leaf: x509.Certificate,
    key: ec.EllipticCurvePrivateKey,
    data: bytes = bytes(16),
    bits: int = 1,
    header: dict[str, Any] | None = None,
    **claims: Any,
) -> str:
    """A status list token for LIST, as an issuer signs one; a claim given as None is left out."""
    payload = {"sub": LIST, "iat": int(NOW), "status_list": {"bits": bits, "lst": b64u(zlib.compress(data))}} | claims
    head = {"typ": "statuslist+jwt", "alg": "ES256", "x5c": x5c_of(leaf)} | (header or {})
    return es256(key, head, {name: value for name, value in payload.items() if value is not None})


def refused(call: Any) -> str:
    with pytest.raises(StatusError) as said:
        call()
    return str(said.value)


def test_which_status_token_is_believed(pki: Pki) -> None:
    """A statuslist+jwt for this very list, signed with ES256 by a certificate under the entry's own roots that
    carries one of the entry's signer names, whose list decompresses within the cap. Anything else is not a copy."""
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours = listed(pki)
    good = open_token(token(leaf, key, ttl=300, exp=int(NOW) + 3600), LIST, ours, NOW)
    assert (good.iat, good.exp, good.ttl, good.bits, good.checked) == (int(NOW), int(NOW) + 3600, 300, 1, NOW)
    assert good.ends == leaf.not_valid_after_utc.timestamp()
    # exp is recommended, not required: without it the entry's max_issued_age alone bounds the token.
    bare = open_token(token(leaf, key), LIST, ours, NOW)
    assert bare.exp is None and bare.ttl is None and bare.usable(ours, NOW + 600)
    assert not bare.usable(ours, NOW + 601), "older by its iat than the entry allows"
    assert not good.usable(dataclasses.replace(ours, max_issued_age=86400), NOW + 3661), "past its own exp"
    assert not open_token(token(leaf, key, iat=int(NOW) + 61), LIST, ours, NOW).usable(ours, NOW), "from the future"
    wrong = {
        "for another list": lambda: open_token(token(leaf, key, sub=LIST + "0"), LIST, ours, NOW),
        "not a statuslist": lambda: open_token(token(leaf, key, header={"typ": "JWT"}), LIST, ours, NOW),
        "signed with ES256": lambda: open_token(token(leaf, key, header={"alg": "ES384"}), LIST, ours, NOW),
        "no x5c": lambda: open_token(token(leaf, key, header={"x5c": "none"}), LIST, ours, NOW),
        "does not verify": lambda: open_token(token(leaf, ec.generate_private_key(ec.SECP256R1())), LIST, ours, NOW),
        "no iat": lambda: open_token(token(leaf, key, iat=None), LIST, ours, NOW),
        "not a time": lambda: open_token(token(leaf, key, exp="tomorrow"), LIST, ours, NOW),
        "no readable status_list": lambda: open_token(token(leaf, key, bits=3), LIST, ours, NOW),
        "not a status token": lambda: open_token("a.b", LIST, ours, NOW),
    }
    for said, call in wrong.items():
        assert said in refused(call)
    # A list is believed only from a signer the entry names: not from another subscriber of the same CA, not from
    # a certificate under other roots, and not from one whose time has run out.
    other, other_key = signer(pki, san=[x509.DNSName("another.test")])
    assert "not one the entry names" in refused(lambda: open_token(token(other, other_key), LIST, ours, NOW))
    named = listed(pki, signers=frozenset({"another.test"}))
    assert open_token(token(other, other_key), LIST, named, NOW).bits == 1
    elsewhere = listed(pki, anchors=(pki.issuer_ca,))
    assert "not under the entry's roots" in refused(lambda: open_token(token(leaf, key), LIST, elsewhere, NOW))
    assert "not under the entry's roots" in refused(
        lambda: open_token(token(leaf, key), LIST, ours, NOW + 20 * 365 * 86400)
    )
    # The list is decompressed no further than the cap, however small it travels.
    bomb = token(leaf, key, data=bytes(status_module.MAX_LIST + 1))
    assert len(bomb) < 4096 and "larger than the cap" in refused(lambda: open_token(bomb, LIST, ours, NOW))
    assert len(open_token(token(leaf, key, data=bytes(status_module.MAX_LIST)), LIST, ours, NOW).data) == 1 << 20
    garbage = token(leaf, key).split(".")
    payload = {"sub": LIST, "iat": int(NOW), "status_list": {"bits": 1, "lst": "AAAA"}}
    broken = es256(key, json.loads(module.b64u_decode(garbage[0])), payload)
    assert "does not decompress" in refused(lambda: open_token(broken, LIST, ours, NOW))
    huge = "a" * (status_module.MAX_TOKEN + 1)
    assert "not a status token" in refused(lambda: open_token(huge, LIST, ours, NOW))


class Host:
    """An issuer's status host, as the refresher sees it: what it serves now, and how often it was asked."""

    def __init__(self) -> None:
        self.serves: str | None = None
        self.asked: list[str] = []

    def fetch(self, uri: str) -> str | None:
        self.asked.append(uri)
        return self.serves


def presented(ours: IssuerEntry) -> Presented:
    return Presented({}, [], [], ours)


def test_a_status_is_read_from_the_copy_held(
    pki: Pki, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid, revoked or suspended as the list says; and try again, never accepted and never revoked, when the list
    is not one of the issuer's listed ones, when no usable copy is held, or when the copy was checked too long ago."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours, host = listed(pki), Host()
    statuses = Statuses(MemoryStore(), host.fetch, lambda: {("cantina", ours.id, LIST): Wanted(ours, 120)})
    lookup = statuses.lookup("cantina", 120)
    card = presented(ours)
    assert lookup(card, LIST, 0, NOW) == "status_unavailable", "no copy yet"
    # Two bits a credential: 0 valid, 1 revoked, 2 suspended, 3 nothing we know.
    host.serves = token(leaf, key, data=bytes([0b11_10_01_00]) + bytes(15), bits=2)
    statuses.refresh()
    assert [lookup(card, LIST, index, NOW) for index in range(4)] == [
        "valid",
        "revoked",
        "suspended",
        "status_unavailable",
    ]
    assert lookup(card, LIST, 64, NOW) == lookup(card, LIST, -1, NOW) == "status_unavailable", "beyond the list"
    # The URI is compared as the exact string: no prefix, no normalisation, and nothing is fetched for it.
    asked = list(host.asked)
    capsys.readouterr()
    for uri in (LIST + "0", LIST + "/", LIST.upper(), "https://elsewhere.test/status/1"):
        assert lookup(card, uri, 0, NOW) == "status_unmapped"
    assert host.asked == asked == [LIST]
    # The operator learns the list's URI from the log: once an hour for each, cut and made printable, and never
    # more than 64 different ones, whatever cards are shown.
    said = [line for line in capsys.readouterr().err.splitlines() if "status_unmapped" in line]
    assert len(said) == 4 and said[0].endswith(f"names a list the party's file does not: {LIST}0")
    assert lookup(card, LIST + "0", 0, NOW + 3599) == "status_unmapped" and "unmapped" not in capsys.readouterr().err
    LINES.forget()  # (an hour passes on the test's clock; the log counts repeats over the process's own minute)
    assert lookup(card, LIST + "0", 0, NOW + 3600) == "status_unmapped" and LIST + "0" in capsys.readouterr().err
    assert lookup(card, "https://x.test/\n forged line " + "a" * 5000, 0, NOW + 3600) == "status_unmapped"
    long = capsys.readouterr().err
    assert long.count("\n") == 1 and "https://x.test/? forged line" in long and len(long) < 2300
    for number in range(200):
        lookup(card, f"https://many.test/{number}", 0, NOW + 3600)
    assert capsys.readouterr().err.count("status_unmapped") == 62, "64 remembered in all, and no line beyond them"
    # Checked longer ago than the query allows: stale, whatever the list says, the revoked one included.
    assert lookup(card, LIST, 1, NOW + 120) == "revoked"
    assert lookup(card, LIST, 0, NOW + 121) == lookup(card, LIST, 1, NOW + 121) == "status_stale"
    assert statuses.lookup("cantina", 600)(card, LIST, 0, NOW + 121) == "valid", "another query may allow more"
    # Older by its own iat than the entry allows: not usable at all, which is said before stale.
    assert statuses.lookup("cantina", 86400)(card, LIST, 0, NOW + 601) == "status_unavailable"
    # Another party's copy, or another entry's, is not this one's.
    assert statuses.lookup("biblioteca", 120)(card, LIST, 0, NOW) == "status_unavailable"
    assert lookup(presented(dataclasses.replace(ours, id="outra")), LIST, 0, NOW) == "status_unavailable"
    statuses.close()


def test_a_failed_refresh_changes_nothing_and_an_older_token_is_one(
    pki: Pki, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """While the issuer's host is down, or serves something that is not believed, or serves an older token than the
    one held (a host rolled back, or someone replaying), the copy held stays and the time it was checked does not
    move. Retries come 6, 12 and 24 seconds after, then every 30, and the regular schedule is not moved by them."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours, host, store = listed(pki), Host(), MemoryStore()
    slot_key = ("cantina", ours.id, LIST)
    statuses = Statuses(store, host.fetch, lambda: {slot_key: Wanted(ours, 600)})
    host.serves = token(leaf, key, iat=int(NOW) - 10)
    statuses.tick(wait=True)
    first = statuses.copy(slot_key)
    assert first is not None and first.checked == NOW and len(host.asked) == 1
    assert Statuses.interval(Wanted(ours, 600), first) == 200, "a third of the entry's max_issued_age"
    statuses.tick(wait=True)
    assert len(host.asked) == 1, "not due again yet"
    newer = token(leaf, key, iat=int(NOW) + 100)
    for serves in (None, "not a token", token(leaf, key, iat=int(NOW) - 20), token(leaf, key, sub=LIST + "0"), newer):
        clock[0] += 200 if serves is None else 0
        waits = []
        host.serves = serves
        for _ in range(5 if serves is None else 1):
            before = len(host.asked)
            statuses.tick(wait=True)
            assert len(host.asked) == before + 1
            due = statuses._slots[slot_key].due  # noqa: SLF001 - when the refresher will try again
            waits.append(round(due - clock[0]))
            if serves is None:
                clock[0] = due
        if serves is None:
            assert waits == [6, 12, 24, 30, 30]
            assert "has not refreshed after 3 retries" in capsys.readouterr().err
        held = statuses.copy(slot_key)
        assert held is not None
        if serves is newer:
            assert (held.iat, held.checked) == (int(NOW) + 100, clock[0])
        else:
            assert held == first, "nothing replaced, and the checked time not advanced"
            clock[0] = statuses._slots[slot_key].due  # noqa: SLF001
    # The copy is in the store too, and the end of the signer's certificate for the operator.
    kept = store.get("status", f"cantina|{ours.id}|{LIST}")
    assert isinstance(kept, dict) and kept["token"] == newer and kept["verified"] == clock[0]
    assert store.get("issuercert", f"cantina|{ours.id}") == {"status": leaf.not_valid_after_utc.timestamp()}
    statuses.close()


def test_the_refresh_interval_follows_the_list_the_query_and_the_entry(pki: Pki) -> None:
    """The two worked examples: an issuer that signs every minute and sends no ttl, and one that signs every five
    minutes and says so; a list is never fetched more often than every half minute, whatever it or a query says."""
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    every_minute = listed(pki, max_issued_age=180)
    no_ttl = open_token(token(leaf, key), LIST, every_minute, NOW)
    assert Statuses.interval(Wanted(every_minute, 600), no_ttl) == 60
    every_five = listed(pki, max_issued_age=900)
    with_ttl = open_token(token(leaf, key, ttl=300), LIST, every_five, NOW)
    assert Statuses.interval(Wanted(every_five, 600), with_ttl) == 300
    hurried = open_token(token(leaf, key, ttl=1), LIST, every_five, NOW)
    assert Statuses.interval(Wanted(every_five, 600), hurried) == 30
    assert Statuses.interval(Wanted(every_five, 60), None) == 30
    assert Statuses.interval(Wanted(listed(pki, max_issued_age=86400), 86400), None) == 300


def test_a_restart_does_not_depend_on_the_issuers_host(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last verified token of each list is in the store: a verifier started while the issuer's host is down
    reads statuses from it, under the same rules, with the time it was really checked. A list no entry names any
    more is forgotten, there too. A status URI may be as long as 2048 characters."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    long_list = f"{ISSUER}/status/" + "a" * (2048 - len(ISSUER) - 8)
    assert len(long_list) == 2048
    ours = listed(pki, lists=(LIST, long_list))
    wanted = {("cantina", ours.id, uri): Wanted(ours, 300) for uri in ours.lists}
    store = SqliteStore(tmp_path / "requests.db")
    up = Host()
    before = Statuses(store, lambda uri: token(leaf, key, data=b"\x02", sub=uri), lambda: wanted)
    before.refresh()
    before.close()
    clock[0] += 100
    after = Statuses(store, up.fetch, lambda: wanted)  # the host is down: every fetch fails
    after.tick(wait=True)
    assert sorted(up.asked) == sorted(ours.lists)
    for uri in ours.lists:
        held = after.copy(("cantina", ours.id, uri))
        assert held is not None and held.checked == NOW, "checked when it was, not when it was loaded"
    assert after.lookup("cantina", 300)(presented(ours), long_list, 1, clock[0]) == "revoked"
    assert after.lookup("cantina", 99)(presented(ours), long_list, 1, clock[0]) == "status_stale"
    # A copy that is no longer believed at the load is not used: here, the entry now names another signer.
    renamed = dataclasses.replace(ours, signers=frozenset({"another.test"}))
    distrusting = Statuses(store, up.fetch, lambda: {key_: Wanted(renamed, 300) for key_ in wanted})
    distrusting.tick(wait=True)
    assert distrusting.copy(("cantina", ours.id, LIST)) is None
    # The long list leaves the entry: its copy leaves the memory and the store.
    del wanted[("cantina", ours.id, long_list)]
    after.tick(wait=True)
    assert after.copy(("cantina", ours.id, long_list)) is None
    assert store.get("status", f"cantina|{ours.id}|{long_list}") is None
    assert store.get("status", f"cantina|{ours.id}|{LIST}") is not None
    for statuses in (after, distrusting):
        statuses.close()


def test_a_party_card_is_judged_by_the_refreshed_list(
    issued: Issued,  # noqa: F811
    pki: Pki,
    clock: Clock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End to end with the issuer under test: accepted while its list says valid; still accepted from the copy
    held while its host is down; try again once that copy is older than the query allows; refused as revoked once
    the issuer publishes the revocation; and a card on a list the entry does not name cannot be checked."""
    quick = party("cantina", KEY)
    quick["queries"]["student-card"]["max_status_age"] = 60
    path = write_parties(tmp_path / "conf", pki, quick)
    client = serving(tmp_path, path, issuer_runs=True)
    url = "/v1/parties/cantina/requests"

    def verdict(card: Issued = issued) -> dict[str, Any]:
        client.app.state.statuses.refresh()  # type: ignore[attr-defined]
        started = client.post(url, json={"query": "student-card"}, headers=bearer(KEY))
        assert started.status_code == 201, started.text
        made = started.json()
        answer(client, card, made["link"])
        return dict(client.get(f"{url}/{made['id']}", headers=bearer(KEY)).json())

    with against(issued, monkeypatch):
        assert verdict()["state"] == "accepted"
        up = module.httpx.Client.stream

        @contextlib.contextmanager
        def down(self: Any, method: str, url: str, **kwargs: Any) -> Any:
            yield SimpleNamespace(status_code=503, iter_bytes=lambda: iter([b""]))

        monkeypatch.setattr(module.httpx.Client, "stream", down)
        clock.now += 30
        assert verdict()["state"] == "accepted", "from the copy held"
        clock.now += 31
        stale = verdict()
        assert (stale["state"], stale["code"]) == ("try_again", "status_stale") and "claims" not in stale
        monkeypatch.setattr(module.httpx.Client, "stream", up)
        assert verdict()["state"] == "accepted", "the host is back"
        revoked = issued.wallet.client.post(
            "/admin/revocations",
            json={"subject_ref": issued.subject_ref, "reason": "administrative"},
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        )
        assert revoked.status_code == 200, revoked.text
        clock.now += 3600  # past the next publication of the status list
        issued.issuer.status.publish()
        gone = verdict()
        assert (gone["state"], gone["code"]) == ("refused", "revoked")
        # A card on a list the entry does not name (the issuer started a new one) cannot be checked here until an
        # operator adds that list: try again, and nothing is fetched for it.
        moved = Issued(issued.issuer, issued.wallet)
        resigned(moved, pki, lambda header, payload: payload["status"]["status_list"].update(uri=LIST + "9"))
        unmapped = verdict(moved)
        assert (unmapped["state"], unmapped["code"]) == ("try_again", "status_unmapped")
        # While the host is down for longer than a list stays fresh, and a minute more, no presentation is taken.
        monkeypatch.setattr(module.httpx.Client, "stream", down)
        clock.now += 60 + status_module.NOT_READY_AFTER + 1
        client.app.state.statuses.refresh()  # type: ignore[attr-defined]
        not_ready = client.post(url, json={"query": "student-card"}, headers=bearer(KEY))
        assert (not_ready.status_code, not_ready.json()) == (503, {"detail": "not_ready"})
        month = next(iter(client.get(f"{url[:-9]}/usage", headers=bearer(KEY)).json()["months"].values()))
        assert (month["accepted"], month["refused"], month["try_again"]) == (3, 1, 2)
        assert month["started"] == 6, "the request that was not taken was not started"
        assert CARD["institution"] not in json.dumps(unmapped)


def test_status_lists_that_are_wrong_do_not_load(pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    query = party("cantina", KEY)["queries"]["student-card"]
    good = {"lists": [LIST], "signers": ["status.issuer.test"], "max_issued_age": 600}
    wrong: list[tuple[dict[str, Any], str]] = [
        (party("cantina", KEY, issuers=[{k: v for k, v in issuer().items() if k != "status"}]), "lacks status"),
        (party("cantina", KEY, issuers=[issuer(status={})]), "lacks lists, max_issued_age"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": []})]), "1 to 16 status lists"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": [LIST] * 2})]), "each once"),
        (
            party("cantina", KEY, issuers=[issuer(status=good | {"lists": [f"{LIST}{n}" for n in range(17)]})]),
            "1 to 16",
        ),
        (
            party("cantina", KEY, issuers=[issuer(status=good | {"lists": ["http://issuer.test/status/1"]})]),
            "https URL",
        ),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": [LIST + "?a=1"]})]), "no query"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": [LIST + "#a"]})]), "no query"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": ["https://u@issuer.test/s"]})]), "user part"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": [LIST + "a" * (2049 - len(LIST))]})]), "2048"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"lists": ["https://issuer.test:99999/s"]})]), "port"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"max_issued_age": 179})]), "from 180 to 86400"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"max_issued_age": 86401})]), "from 180 to 86400"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"max_issued_age": "600"})]), "whole number"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"signers": []})]), "at least one signer"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"signers": ["*.issuer.test"]})]), "no wildcard"),
        (party("cantina", KEY, issuers=[issuer(status=good | {"ttl": 60})]), "unknown fields"),
        (party("cantina", KEY, queries={"q": query | {"max_status_age": 59}}), "from 60 to 86400"),
        (party("cantina", KEY, queries={"q": query | {"max_status_age": 86401}}), "from 60 to 86400"),
        (party("cantina", KEY, queries={"q": {k: v for k, v in query.items() if k != "max_status_age"}}), "lacks max"),
    ]
    for number, (value, said) in enumerate(wrong):
        with pytest.raises(PartiesError, match=said):
            Parties(write_parties(tmp_path / f"wrong-{number}", pki, value))
    # A query that tolerates more than its issuer's lists ever live loads, and the operator is told which decides.
    capsys.readouterr()
    loose = party("cantina", KEY, issuers=[issuer(status=good)], queries={"q": query | {"max_status_age": 601}})
    loaded = Parties(write_parties(tmp_path / "loose", pki, loose)).current()["cantina"]
    assert "above the max_issued_age" in capsys.readouterr().err
    assert loaded.issuers["universidade"].signers == {"status.issuer.test"}, "the list signer, named apart"
    longest = LIST + "a" * (2048 - len(LIST))
    long = Parties(
        write_parties(
            tmp_path / "long", pki, party("cantina", KEY, issuers=[issuer(status=good | {"lists": [longest]})])
        )
    ).current()
    assert long["cantina"].issuers["universidade"].lists == (longest,), "a list URI may be 2048 characters long"
    named = issuer(status=good | {"signers": ["status.issuer.test", "https://issuer.test/status"]})
    held = Parties(write_parties(tmp_path / "named", pki, party("cantina", KEY, issuers=[named]))).current()
    assert held["cantina"].issuers["universidade"].signers == {"status.issuer.test", "https://issuer.test/status"}


def test_a_copy_is_never_used_under_an_entry_it_was_not_verified_under(
    pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator changes who may sign an issuer's lists (or its roots) because the old signer is no longer
    trusted. The copy that signer signed is dropped at once, though the entry keeps its id and every new fetch
    fails: it does not go on deciding until it grows old."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours, host, store = listed(pki), Host(), MemoryStore()
    wanted = {("cantina", ours.id, LIST): Wanted(ours, 600)}
    statuses = Statuses(store, host.fetch, lambda: wanted)
    host.serves = token(leaf, key)
    statuses.refresh()
    assert statuses.lookup("cantina", 600)(presented(ours), LIST, 0, NOW) == "valid"
    for changed in (
        dataclasses.replace(ours, signers=frozenset({"another.test"})),
        dataclasses.replace(ours, anchors=(pki.issuer_ca,)),
    ):
        # Even before the refresher looks again, a session held to the new entry is not answered from the old copy.
        assert statuses.lookup("cantina", 600)(presented(changed), LIST, 0, NOW) == "status_unavailable"
        wanted[("cantina", ours.id, LIST)] = Wanted(changed, 600)
        asked = len(host.asked)
        statuses.tick(wait=True)
        assert len(host.asked) == asked + 1, "fetched at once under the new entry"
        assert statuses.copy(("cantina", ours.id, LIST)) is None
        assert statuses.lookup("cantina", 600)(presented(changed), LIST, 0, NOW) == "status_unavailable"
    # Back to the entry it was verified under: the copy in the store is believed again, with the time it was checked.
    wanted[("cantina", ours.id, LIST)] = Wanted(ours, 600)
    host.serves = None
    clock[0] += 50
    statuses.tick(wait=True)
    held = statuses.copy(("cantina", ours.id, LIST), ours)
    assert held is not None and held.checked == NOW
    statuses.close()


def test_what_the_refresher_keeps_and_when_it_comes_back(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    """A token with the same iat replaces the copy and moves its checked time (only that time is written again,
    not the whole list); one already past its exp, or from the future, is a failed refresh; a token that asks to
    be fetched sooner is, from that very fetch; a retry that succeeds does not move the regular schedule; and a
    store that fails when a list is first seen is asked again."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours, host, store = listed(pki), Host(), MemoryStore()
    slot_key = ("cantina", ours.id, LIST)
    statuses = Statuses(store, host.fetch, lambda: {slot_key: Wanted(ours, 600)})
    same = token(leaf, key, ttl=40)
    host.serves = same
    statuses.tick(wait=True)
    slot = statuses._slots[slot_key]  # noqa: SLF001
    assert slot.due == NOW + 40, "the ttl of the token just fetched, not of the one before it"
    clock[0] += 40
    statuses.tick(wait=True)
    held = statuses.copy(slot_key)
    assert held is not None and held.checked == NOW + 40
    assert store.get("status", "|".join(slot_key))["verified"] == NOW  # type: ignore[index]
    assert store.get("statusat", "|".join(slot_key)) == NOW + 40, "the list itself was not written again"
    for unusable in (token(leaf, key, exp=int(clock[0]) - 61), token(leaf, key, iat=int(clock[0]) + 61)):
        host.serves = unusable
        slot.due = 0
        statuses.tick(wait=True)
        assert statuses.copy(slot_key) == held
    # A retry that succeeds: the next regular refresh is when it was going to be.
    slot.due, slot.failed = 0, 0
    clock[0] = slot.schedule = clock[0] + 100
    host.serves = None
    statuses.tick(wait=True)
    regular = slot.schedule
    assert regular == clock[0] + 40 and slot.due == clock[0] + 6  # 40: the ttl of the copy held
    clock[0] += 6
    host.serves = token(leaf, key, iat=int(clock[0]))
    statuses.tick(wait=True)
    assert slot.due == slot.schedule == regular
    # The stored copy and its later checked time are read together by a verifier that starts afterwards; a time
    # that cannot be (ahead of the clock) is not believed.
    again = Statuses(store, lambda uri: None, lambda: {slot_key: Wanted(ours, 600)})
    again.tick(wait=True)
    kept = again.copy(slot_key)
    assert kept is not None and kept.checked == clock[0]
    store.put("statusat", "|".join(slot_key), clock[0] + 3600, None)
    ahead = Statuses(store, lambda uri: None, lambda: {slot_key: Wanted(ours, 600)})
    ahead.tick(wait=True)
    assert ahead.copy(slot_key) is None
    # A copy checked at a time ahead of the clock (the clock was set back) is not known to be fresh.
    again._slots[slot_key].copy = dataclasses.replace(kept, checked=clock[0] + 500)  # noqa: SLF001
    assert again.lookup("cantina", 600)(presented(ours), LIST, 0, clock[0]) == "status_stale"

    class Failing(MemoryStore):
        fails = 1

        def get(self, ns: str, key: str) -> Any:
            if ns == "status" and self.fails:
                self.fails -= 1
                raise OSError("database is locked")
            return super().get(ns, key)

    shaky = Failing()
    shaky.put("status", "|".join(slot_key), store.get("status", "|".join(slot_key)), None)
    late = Statuses(shaky, lambda uri: None, lambda: {slot_key: Wanted(ours, 600)})
    with pytest.raises(OSError, match="locked"):
        late.tick(wait=True)
    late.tick(wait=True)
    assert late.copy(slot_key) is not None, "the copy the store kept is found once the store answers"
    for made in (statuses, again, ahead, late):
        made.close()


def test_lists_of_every_width_and_rows_of_lists_nobody_names(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(status_module.time, "time", lambda: NOW)
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours = listed(pki)
    for bits, data, values in (
        (1, bytes([0b0000_0110]), [0, 1, 1, 0]),
        (2, bytes([0b10_01_00_01]), [1, 0, 1, 2]),
        (4, bytes([0x21, 0x10]), [1, 2, 0, 1]),
        (8, bytes([0, 1, 2, 3]), [0, 1, 2, 3]),
    ):
        held = open_token(token(leaf, key, data=data, bits=bits), LIST, ours, NOW)
        assert [held.value(index) for index in range(4)] == values
        assert held.value(8 * len(data) // bits) is None and held.value(-1) is None and held.value(2**70) is None
    cut = token(leaf, key).split(".")
    payload = json.loads(module.b64u_decode(cut[1]))
    payload["status_list"]["lst"] = b64u(zlib.compress(bytes(4096))[:-4])
    truncated = es256(key, json.loads(module.b64u_decode(cut[0])), payload)
    assert "cut short" in refused(lambda: open_token(truncated, LIST, ours, NOW))
    # A row the store kept for a list that no entry names (taken out while the verifier was down, say) goes at the
    # first look; so does one a refresh writes for a list that left its entry while that refresh was under way.
    store = MemoryStore()
    store.put("status", f"cantina|{ours.id}|{LIST}0", {"token": "x", "verified": NOW}, None)
    store.put("statusat", f"cantina|{ours.id}|{LIST}0", NOW, None)
    wanted = {("cantina", ours.id, LIST): Wanted(ours, 600)}

    def leaves_meanwhile(uri: str) -> str:
        wanted.clear()
        statuses.tick()
        return token(leaf, key)

    statuses = Statuses(store, leaves_meanwhile, lambda: dict(wanted))
    statuses.tick(wait=True)
    assert store.items("status") == store.items("statusat") == []
    assert statuses.copy(("cantina", ours.id, LIST)) is None
    statuses.close()


def test_which_lists_are_fetched_and_how(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every list of an entry some query names, each with the strictest age any of those queries asks; nothing of an
    entry no query names. Without a route, a list is read at its own URL through cunho's hardened fetcher: that
    type only, no more than the cap, within the deadline; what the fetcher refuses is a failed refresh."""
    calls: list[tuple[str, Any, int, float]] = []
    serves: list[Any] = [module.FetchError("the host resolves to an address that is not public")]

    class Fake:
        def __init__(self, allowed: Any) -> None:
            pass  # one for the status lists (any public host), one for the alert channels (their hosts alone)

        def get(self, url: str, *, types: Any, max_bytes: int, budget: float) -> bytes:
            calls.append((url, set(types), max_bytes, budget))
            if isinstance(serves[0], Exception):
                raise serves[0]
            return bytes(serves[0])

    monkeypatch.setattr(module, "Fetcher", Fake)
    query = party("cantina", KEY)["queries"]["student-card"]
    unused = issuer(id="sem-uso", name="unused.test", iss="https://unused.test", sample="other.txt")
    unused["status"] = {
        "lists": ["https://unused.test/status/1"],
        "signers": ["status.unused.test"],
        "max_issued_age": 600,
    }
    folder = tmp_path / "conf"
    folder.mkdir()
    leaf, key = signer(pki, san=[x509.DNSName("unused.test")])
    (folder / "other.pem").write_bytes(pki.wallet_ca.public_bytes(module.serialization.Encoding.PEM))
    (folder / "other.txt").write_text(
        es256(
            key, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c_of(leaf)}, {"iss": "https://unused.test", "vct": VCT}
        )
    )
    unused["anchors"] = "other.pem"
    both = party(
        "cantina",
        KEY,
        issuers=[issuer(), unused],
        queries={"slow": query | {"max_status_age": 3600}, "quick": query | {"max_status_age": 90}},
    )
    settings = module.Settings(
        "https://verifier.test", tmp_path / "data", [], VCT, {}, None, write_parties(folder, pki, both)
    )
    app = module.create_app(settings)
    statuses = app.state.statuses
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    statuses.refresh()
    assert calls == [(LIST, {"application/statuslist+jwt"}, status_module.MAX_TOKEN, module.STATUS_DEADLINE)]
    wanted = statuses._wanted()  # noqa: SLF001
    assert {key_: want.max_status_age for key_, want in wanted.items()} == {("cantina", "universidade", LIST): 90}
    assert statuses.copy(("cantina", "universidade", LIST)) is None
    for served, believed in ((issued.fetch_status(LIST), True), ("não é ASCII".encode(), False)):
        assert served is not None
        serves[0] = served.encode() if isinstance(served, str) else served
        statuses.refresh()
        assert believed or statuses.copy(("cantina", "universidade", LIST)) is not None
    assert statuses.copy(("cantina", "universidade", LIST)) is not None, "what is not a token replaces nothing"
    statuses.close()


def test_a_start_gives_the_copy_the_store_kept_no_minute_of_grace(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    """A process that fetched a list keeps its queries ready for a minute after the copy stops being fresh. One
    that has just started, and holds only what the store kept, takes presentations only while that copy is fresh
    itself: at a start a query is not ready until its lists are fresh. A copy dated ahead of the clock is no copy."""
    clock = [NOW]
    monkeypatch.setattr(status_module.time, "time", lambda: clock[0])
    leaf, key = signer(pki, san=[x509.DNSName("status.issuer.test")])  # the list signer, named apart
    ours, store = listed(pki, max_issued_age=86400), MemoryStore()
    slot_key = ("cantina", ours.id, LIST)
    running = Statuses(store, lambda uri: token(leaf, key), lambda: {slot_key: Wanted(ours, 600)})
    running.refresh()
    assert running.fresh_until(slot_key, ours, 600, NOW) == NOW + 600 + status_module.NOT_READY_AFTER
    assert running.fresh_until(slot_key, ours, 90, NOW) == NOW + 90 + status_module.NOT_READY_AFTER
    restarted = Statuses(store, lambda uri: None, lambda: {slot_key: Wanted(ours, 600)})
    restarted.tick(wait=True)
    assert restarted.copy(slot_key) is not None
    assert restarted.fresh_until(slot_key, ours, 600, NOW) == NOW + 600, "no grace until it has fetched the list"
    assert restarted.fresh_until(slot_key, dataclasses.replace(ours, id="outra"), 600, NOW) is None
    assert restarted.fresh_until(("cantina", ours.id, LIST + "0"), ours, 600, NOW) is None
    assert running.fresh_until(slot_key, ours, 600, NOW - 120) is None, "the clock was set back"
    # Whether the list is down is not known of a process that has neither fetched it nor run out of retries.
    assert running.down() == {slot_key: False} and restarted.down() == {slot_key: None}
    for _ in range(4):
        clock[0] = restarted._slots[slot_key].due + 0.01  # noqa: SLF001
        restarted.tick(wait=True)
    assert restarted.down() == {slot_key: True}, "its scheduled refresh and three retries have failed"
    for made in (running, restarted):
        made.close()
