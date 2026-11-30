"""The fifth attack on the two-signer rules: a key remembered while
its entry said one_key kept its exemption for every other entry once one_key was gone (X1); keys carried over from
the release before were forgotten at a restart, and refused a one_key entry's honest cards (X3); one key in a fresh
list certificate per token filled an entry's place (X4), and a key was forgotten with the short certificate it was
seen in (X5); a list signer's name was folded at a load and matched exactly at an answer (X7); the warning about
two records of one issuer asked for the same anchors file (X2); a former key that matches nothing was silent (X6);
and an mdoc sample was not asked again with every entry of the file.

- The one_key exemption is never stored: at every answer, a remembered list key signs a card only for an entry that
  says one_key now and whose list signer it is now (by its names). Every other entry refuses it.
- The release before's memory is not read: no node runs it. Its rows are deleted at a start.
- The node remembers keys, not certificates: one row per key and entry, kept until the latest notAfter of any
  certificate it saw the key in (a list chain, or a credential's chain that verified) and KEPT_AFTER beyond."""

from __future__ import annotations

import datetime as dt
import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from cunho.jose import b64u
from cunho.store import SqliteStore
from cunho_verifier import check, mdoc, parties
from cunho_verifier import status as status_module
from cunho_verifier.check import key_id
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import ListKeys
from tests.demo.test_verifier_applied import Node as PilotNode
from tests.demo.test_verifier_applied import party_file
from tests.demo.test_verifier_final_crypto2 import LIST2, entry, files, key, leaf, now, root
from tests.demo.test_verifier_final_crypto3 import (
    ACCEPTED,
    OVERLAP,
    OWN,
    REFUSED,
    bank_file,
    run,
    serving,
    state,
    status,
    two_parties,
)
from tests.demo.test_verifier_final_crypto4 import Issuer
from tests.demo.test_verifier_mdoc import Held
from tests.demo.test_verifier_mdoc_service import authority, held  # noqa: F401 - fixtures
from tests.demo.test_verifier_parties import KEY, LIST, issuer, party
from tests.engine.helpers import ISSUER, Pki, certificate, pem

N = "issuer.test"


def refresh(client: Any) -> None:
    client.app.state.statuses.refresh()


# X1. The one_key exemption, asked of the entries as they are now.


def test_x1_a_one_key_periods_key_signs_no_card_for_another_party_after_one_key_is_gone(tmp_path: Path) -> None:
    """crypto.md X1: the node saw the former certificate (the issuer's own name, a key of its own) sign the
    canteen's lists while its entry said one_key. Then one_key was taken out, status.former forgotten, and a library
    recorded the same issuer the careful way. The library took the former key's cards, before and after a restart."""
    issuer_ = Issuer()
    folder = tmp_path / "conf"
    served: dict[str, Any] = {LIST: (issuer_.former, [issuer_.former[0]]), LIST2: (issuer_.lists, [issuer_.lists[0]])}
    path = files(folder, [issuer_.r[0]], None, issuer_.cards, one_key=True)
    client = serving(tmp_path / "data", path, served)
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == ACCEPTED, "one_key: by the operator's record"
    time.sleep(0.05)
    careful = [issuer(status=status([OWN]))]
    two_parties(folder, issuer_.r, issuer_.cards, careful, [issuer(status=status([OWN], lists=[LIST2]))], None)
    served[LIST] = (issuer_.lists, [issuer_.lists[0]])
    refresh(client)
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == OVERLAP
    assert state(run(client, issuer_.former, [issuer_.former[0]], LIST2, to="biblioteca")) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]], LIST2, to="biblioteca")) == ACCEPTED
    again = serving(tmp_path / "data", path, served)
    assert state(run(again, issuer_.former, [issuer_.former[0]], LIST2, to="biblioteca")) == OVERLAP


def test_x1_the_same_entry_under_a_new_id_refuses_the_key(tmp_path: Path) -> None:
    issuer_ = Issuer()
    folder = tmp_path / "conf"
    served: dict[str, Any] = {LIST: (issuer_.former, [issuer_.former[0]])}
    path = files(folder, [issuer_.r[0]], None, issuer_.cards, one_key=True)
    client = serving(tmp_path / "data", path, served)
    time.sleep(0.05)
    made = issuer(id="universidade-2", status=status([OWN]))
    query = party("cantina", KEY)["queries"]["student-card"] | {"issuers": ["universidade-2"]}
    path.write_text(json.dumps({"parties": [party("cantina", KEY, issuers=[made], queries={"student-card": query})]}))
    served[LIST] = (issuer_.lists, [issuer_.lists[0]])
    refresh(client)
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED


def test_x1_function_level_the_exemption_follows_the_entry_asking_now() -> None:
    issuer_ = Issuer()
    one = entry([issuer_.r[0]], [], one_key=True)
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    memory = ListKeys(None)
    moment = time.time()
    memory.remember([issuer_.former[0]], one, moment, "cantina|universidade")
    assert not memory.overlap([issuer_.former[0]], moment, one), "one_key now, and its list signer now"
    assert memory.overlap([issuer_.former[0]], moment, careful), "the same entry once one_key is out"
    assert memory.overlap([issuer_.former[0]], moment), "no entry"
    # A one_key entry whose list signer by name the key is not: its lists' names are another's.
    other = entry([issuer_.r[0]], [], one_key=True, signers=frozenset({"issuer.test", OWN}))
    memory.remember([issuer_.lists[0]], other, moment, "biblioteca|universidade")
    assert memory.overlap([issuer_.lists[0]], moment, one)


def test_x1_a_stored_own_mark_is_ignored(tmp_path: Path) -> None:
    """A row an earlier release wrote, with its own mark: read as a key, the mark left out."""
    issuer_ = Issuer()
    store = SqliteStore(tmp_path / "requests.db", lambda: time.time())
    cert = issuer_.former[0]
    until = cert.not_valid_after_utc.timestamp() + status_module.KEPT_AFTER
    row = {"owner": "cantina|universidade", "cert": b64u(cert.public_bytes(Encoding.DER)), "until": until, "own": True}
    store.put("listkeys", f"cantina|universidade|{cert.fingerprint(hashes.SHA256()).hex()}", row, 86400)
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    memory = ListKeys(store)
    assert memory.overlap([cert], time.time(), careful)
    assert [name for name, _ in store.items("listkeys")] == [f"cantina|universidade|{key_id(cert)}"]
    assert memory.overlap([cert], time.time(), entry([issuer_.r[0]], [], one_key=True)) is False


def test_another_partys_one_key_key_signs_no_card_of_this_party(tmp_path: Path, capsys: Any) -> None:
    """The library says one_key, and its lists are signed by the issuer's card signer; the canteen records the
    roles apart. The card signer's key signs lists the node verified: the canteen refuses its cards (the load warns
    the two records apart), the library takes them."""
    issuer_ = Issuer()
    path = two_parties(
        tmp_path / "conf", issuer_.r, issuer_.cards, [issuer(status=status([OWN]))],
        [issuer(status=status(None, one_key=True, lists=[LIST2]))], None,
    )  # fmt: skip
    served = {LIST: (issuer_.lists, [issuer_.lists[0]]), LIST2: (issuer_.cards, [issuer_.cards[0]])}
    client = serving(tmp_path / "data", path, served)
    assert "refuses the cards" in capsys.readouterr().err
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]], LIST2, to="biblioteca")) == ACCEPTED
    assert state(run(client, issuer_.lists, [issuer_.lists[0]])) == REFUSED


# X3. The release before's memory.


def old_row(cert: x509.Certificate, parent: x509.Certificate, one_key: bool) -> dict[str, Any]:
    """A row as the release before wrote it (namespace listkey)."""
    return {
        "cert": b64u(cert.public_bytes(Encoding.DER)),
        "parent": b64u(parent.public_bytes(Encoding.DER)),
        "leaf": True,
        "format": "dc+sd-jwt",
        "name": N,
        "iss": ISSUER,
        "one_key": one_key,
        "seen": time.time(),
    }


def seed(data: Path, cert: x509.Certificate, parent: x509.Certificate, one_key: bool) -> SqliteStore:
    data.mkdir(parents=True, exist_ok=True)
    store = SqliteStore(data / "requests.db", lambda: time.time())
    store.put("listkey", f"{cert.fingerprint(hashes.SHA256()).hex()}|0123", old_row(cert, parent, one_key), 86400)
    return store


def test_x3_the_release_befores_rows_are_not_read_and_are_deleted(tmp_path: Path) -> None:
    """No node runs the release before: nothing is carried over (X3b), and so nothing refuses a one_key entry's
    honest cards (X3a). Its rows go at the start."""
    issuer_ = Issuer()
    store = seed(tmp_path / "data", issuer_.cards[0], issuer_.r[0], True)
    path = files(tmp_path / "conf", [issuer_.r[0]], None, issuer_.cards, one_key=True)
    client = serving(tmp_path / "data", path, {LIST: (issuer_.cards, [issuer_.cards[0]])})
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED
    assert store.items("listkey") == []
    seed(tmp_path / "other", issuer_.former[0], issuer_.r[0], False)
    memory = ListKeys(SqliteStore(tmp_path / "other" / "requests.db", lambda: time.time()))
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    assert not memory.overlap([issuer_.former[0]], time.time(), careful)


# X4 and X5. Keys, not certificates.


def short(k: Any, r: Any, hours: float, name: str = OWN) -> x509.Certificate:
    moment = dt.datetime.now(dt.UTC)
    return certificate(
        "List signer", k, r, san=[name], annex_b=True,
        not_before=moment - dt.timedelta(minutes=5), not_after=moment + dt.timedelta(hours=hours),
    )  # fmt: skip


def test_x4_one_key_in_a_fresh_certificate_per_token_fills_one_row() -> None:
    issuer_ = Issuer()
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    memory = ListKeys(None)
    k = key()
    for _ in range(status_module.PER_ENTRY + 6):
        memory.remember([short(k, issuer_.r, 1)], careful, time.time(), "cantina|universidade")
    assert len(memory._seen["cantina|universidade"]) == 1


def test_x4_end_to_end_lists_keep_being_taken(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(status_module, "PER_ENTRY", 3)
    issuer_ = Issuer()
    path = files(tmp_path / "conf", [issuer_.r[0]], None, issuer_.cards, signers=[OWN])
    k = key()
    first = short(k, issuer_.r, 1)
    served: dict[str, Any] = {LIST: ((first, k), [first])}
    client = serving(tmp_path / "data", path, served)
    statuses, alerts = client.app.state.statuses, client.app.state.alerts  # type: ignore[attr-defined]
    for _ in range(6):
        made = short(k, issuer_.r, 1)
        served[LIST] = ((made, k), [made])
        refresh(client)
        assert statuses.copy(("cantina", "universidade", LIST)).chain[0] == made
    assert not [rule for rule in alerts.held() if rule.startswith("status_list_keys_full")]
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED


def test_x5_a_key_is_kept_as_long_as_its_longest_certificate_seen() -> None:
    """The key seen signing lists in a 30-day certificate; its 10-year certificate of the issuer's name, presented
    in a credential's chain that verified, keeps it remembered past the 30 days. A later list certificate of the
    same key with a longer life does the same."""
    issuer_ = Issuer()
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    k = key()
    seen = short(k, issuer_.r, 30 * 24)
    long = certificate("List signer, before the name rule", k, issuer_.r, san=[N], annex_b=True)
    memory = ListKeys(None)
    moment = time.time()
    memory.remember([seen], careful, moment, "cantina|universidade")
    assert memory.overlap([long], moment, careful)
    assert memory.overlap([long], moment + 37 * 86400, careful)
    k2 = key()
    memory.remember([short(k2, issuer_.r, 1)], careful, moment, "cantina|universidade")
    memory.remember([short(k2, issuer_.r, 24 * 90)], careful, moment, "cantina|universidade")
    assert memory.overlap([short(k2, issuer_.r, 1, N)], moment + 60 * 86400, careful)


def test_x5_a_key_kept_longer_is_kept_across_a_restart(tmp_path: Path) -> None:
    issuer_ = Issuer()
    careful = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    k = key()
    store = SqliteStore(tmp_path / "requests.db", lambda: time.time())
    memory = ListKeys(store)
    moment = time.time()
    memory.remember([short(k, issuer_.r, 1)], careful, moment, "cantina|universidade")
    long = certificate("Long", k, issuer_.r, san=[N], annex_b=True)
    assert memory.overlap([long], moment, careful)
    assert ListKeys(store).overlap([long], moment + 30 * 86400, careful)


# X7. One folding of names.


def test_x7_a_list_signers_name_is_folded_at_an_answer_as_at_a_load() -> None:
    assert parties.folded is check.folded
    r = root("Issuer Root")
    careful = entry([r[0]], [], signers=frozenset({OWN}))
    uri_entry = entry([r[0]], [], signers=frozenset({"https://status.issuer.test"}))
    for names in (["STATUS.ISSUER.TEST", N], [OWN + ".", N]):
        made = leaf("Cards of two names", r, names)
        assert check.issuer_of([made[0]], ISSUER, [careful], now(), [careful]) is None, names
    uri = x509.UniformResourceIdentifier("https://STATUS.issuer.test")
    made_cert = certificate(
        "Cards", (k := key()), r, annex_b=True,
        extensions=[(x509.SubjectAlternativeName([uri, x509.DNSName(N)]), False)],
    )  # fmt: skip
    assert check.issuer_of([made_cert], ISSUER, [uri_entry], now(), [uri_entry]) is None
    assert k is not None
    plain = leaf("Cards", r)
    assert check.issuer_of([plain[0]], ISSUER, [careful], now(), [careful]) == careful


# X2. Two records of one issuer, by name and key.


def test_x2_the_warning_holds_for_a_renewed_root(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r = root("Issuer Root")
    cards = leaf("Cards", r)
    renewed = certificate("Issuer Root", r[1], ca=True, not_after=dt.datetime.now(dt.UTC) + dt.timedelta(days=5000))
    folder = tmp_path / "renewed"
    library = [issuer(anchors="roots2.pem", status=status(None, one_key=True, lists=[LIST2]))]
    path = two_parties(folder, r, cards, [issuer(status=status([OWN]))], library, None)
    (folder / "roots2.pem").write_bytes(pem(renewed))
    capsys.readouterr()
    Parties(path)
    said = capsys.readouterr().err
    assert "biblioteca/universidade says status.one_key" in said and "cantina/universidade" in said
    assert "agree with the issuer" in said
    other = root("Another Root")
    folder = tmp_path / "apart"
    path = two_parties(folder, r, cards, [issuer(status=status([OWN]))], library, None)
    (folder / "roots2.pem").write_bytes(pem(other[0]))
    capsys.readouterr()
    with pytest.raises(PartiesError):  # the library's sample is not under its root
        Parties(path)
    assert "says status.one_key for" not in capsys.readouterr().err


# X6. A former key the node never saw.


def test_x6_apply_says_when_a_former_key_matches_none_the_node_saw(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    node = PilotNode(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    r = root("Issuer Root")
    seen, unseen = leaf("Seen", r, OWN), leaf("Unseen", r, OWN)
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    careful = entry([r[0]], [], signers=frozenset({OWN}))
    ListKeys(store).remember([seen[0]], careful, time.time(), "cantina|universidade")
    document = party_file("cantina")
    document["issuers"][0]["status"]["former"] = [key_id(seen[0]), key_id(unseen[0])]
    (node.parties / "cantina.json").write_text(json.dumps(document))
    said = node.run("apply", capsys=capsys)
    notes = [line for line in said.splitlines() if "status.former" in line]
    assert len(notes) == 1 and key_id(unseen[0]) in notes[0] and "key fingerprint" in notes[0], said


# mdoc samples, asked again with every entry of the file.


def test_an_mdoc_sample_is_asked_with_every_entry_of_the_file(tmp_path: Path, held: Held) -> None:  # noqa: F811
    signer = mdoc.sample_signer(held.credential)
    assert signer is not None
    path = bank_file(tmp_path / "plain", held, {"lists": [LIST2], "signers": ["lists.issuer.test"]})
    Parties(path)
    path = bank_file(tmp_path / "conf", held, {"lists": [LIST2], "signers": ["lists.issuer.test"]})
    conf = json.loads(path.read_text())
    conf["parties"][0]["issuers"][0]["status"]["former"] = [key_id(signer)]
    path.write_text(json.dumps(conf))
    with pytest.raises(PartiesError, match="cantina/iaca: its sample's signer is a status-list signer"):
        Parties(path)
