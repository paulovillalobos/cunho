"""The fourth attack on the role fix: a former list certificate of
the issuer's own name signed cards (N1), another issuer could push a key out of the node's memory (N2), two
cross-certificate shapes (N3, N4), and three honest layouts that loaded and then failed at an answer (H1, H1b, H2).

- status.former names the keys that once signed an issuer's lists: none of them signs a card, on any node, ever;
  signer_keys pins the only keys that sign an entry's cards.
- A certificate's role is told by its names at every answer: one that carries a name some entry's status.signers
  names signs no card, one that carries a credential signer's name signs no list, whatever it is under.
- The node remembers list signers for each entry apart, until their certificates run out; an entry that would
  pass its bound has its list refused and the operator told, and nothing is forgotten.
- one_key in one entry never changes how another entry is judged; what would fail at an answer fails at a load,
  and an applied set is taken by a process only with the rules across its parties."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import cunho_verifier.applied as sets
from cunho_verifier import cli
from cunho_verifier import status as status_module
from cunho_verifier.applied import Applied, AppliedError
from cunho_verifier.check import key_id
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import KeysFull, ListKeys, StatusError, open_token
from tests.demo.test_verifier import VCT
from tests.demo.test_verifier_applied import DOMAIN
from tests.demo.test_verifier_applied import Node as PilotNode
from tests.demo.test_verifier_final_crypto2 import (
    LIST2,
    ca,
    der64,
    entry,
    files,
    jws,
    leaf,
    root,
    status_list,
)
from tests.demo.test_verifier_final_crypto3 import (
    ACCEPTED,
    OVERLAP,
    OWN,
    REFUSED,
    run,
    serving,
    state,
    status,
    two_parties,
)
from tests.demo.test_verifier_parties import LIST, OTHER_KEY, digest, issuer
from tests.engine.helpers import ISSUER, Pki, certificate, pem


def refresh(client: Any) -> None:
    client.app.state.statuses.refresh()


class Issuer:
    """One root R; the card signer; the list signer of a name of its own; and the former list certificate, of the
    issuer's own name and its own key, made before the name rule (still valid, not revoked)."""

    def __init__(self) -> None:
        self.r = root("Issuer Root")
        self.cards = leaf("Cards", self.r)
        self.lists = leaf("List signer", self.r, OWN)
        self.former = leaf("List signer, as before the name rule", self.r, "issuer.test")

    def file(self, folder: Path, **more: Any) -> Path:
        return files(folder, [self.r[0]], None, self.cards, signers=[OWN], **more)


# N1. The former list certificate.


def test_n1_a_key_in_status_former_signs_no_card_on_a_fresh_node(tmp_path: Path) -> None:
    """crypto.md N1: a fresh node took the former list certificate (the issuer's name, under its root) for a card
    signer. Named in status.former, its key signs no card. Without it, it does: what the verifier cannot know."""
    issuer_ = Issuer()
    listed = issuer_.file(tmp_path / "former", former=[key_id(issuer_.former[0])])
    client = serving(tmp_path / "data", listed, {LIST: (issuer_.lists, [issuer_.lists[0]])})
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == REFUSED
    # The same key under any other certificate, of any name: the key is what is listed.
    again = certificate("Again", issuer_.former[1], issuer_.r, san=["issuer.test"], annex_b=True)
    assert state(run(client, (again, issuer_.former[1]), [again])) == REFUSED
    unlisted = issuer_.file(tmp_path / "unlisted")
    client = serving(tmp_path / "data-unlisted", unlisted, {LIST: (issuer_.lists, [issuer_.lists[0]])})
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == ACCEPTED, "what the verifier cannot know"


def test_n1_a_former_key_listed_by_another_partys_entry_signs_no_card_for_anyone(tmp_path: Path) -> None:
    issuer_ = Issuer()
    path = two_parties(
        tmp_path / "conf", issuer_.r, issuer_.cards, [issuer(status=status([OWN]))],
        [issuer(status=status([OWN], lists=[LIST2], former=[key_id(issuer_.former[0])]))], None,
    )  # fmt: skip
    signed = (issuer_.lists, [issuer_.lists[0]])
    client = serving(tmp_path / "data", path, {LIST: signed, LIST2: signed})
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == REFUSED
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED


def test_n1_a_former_key_signs_a_list_only_in_a_current_signers_certificate() -> None:
    """A key in status.former signs no list in its old certificate (it carries no name of status.signers); the
    issuer that kept the key and had it certified again under the list signer's own name goes on signing lists."""
    issuer_ = Issuer()
    e = entry([issuer_.r[0]], [], signers=frozenset({OWN}), former=frozenset({key_id(issuer_.former[0])}))
    with pytest.raises(StatusError):
        open_token(status_list(issuer_.former, [issuer_.former[0]]), LIST, e, time.time(), everyone=[e])
    renamed = certificate("List signer, renamed", issuer_.former[1], issuer_.r, san=[OWN], annex_b=True)
    copy = open_token(status_list((renamed, issuer_.former[1]), [renamed]), LIST, e, time.time(), everyone=[e])
    assert copy.value(0) == 0


def test_n1_the_load_message_says_both_things_to_do(tmp_path: Path) -> None:
    issuer_ = Issuer()
    with pytest.raises(PartiesError) as caught:
        Parties(files(tmp_path / "conf", [issuer_.r[0]], None, issuer_.cards))
    said = str(caught.value)
    for part in ("a name of its own", "status.former", "cv key fingerprint", "revoked", "status.one_key"):
        assert part in said, part


def test_keys_are_written_as_their_spki_digest_and_the_cli_prints_it(tmp_path: Path) -> None:
    issuer_ = Issuer()
    wrongs = (["not hex"], [key_id(issuer_.former[0]).upper()], [key_id(issuer_.former[0])] * 2, "x")
    for number, wrong in enumerate(wrongs):
        with pytest.raises(PartiesError, match="key"):
            Parties(issuer_.file(tmp_path / f"wrong-{number}", former=wrong))
    path = tmp_path / "former.pem"
    path.write_bytes(pem(issuer_.former[0]) + pem(issuer_.lists[0]))
    out = io.StringIO()
    assert cli.main(["key", "fingerprint", str(path)], out, {}) == 0
    lines = out.getvalue().splitlines()
    assert [line.split()[0] for line in lines] == [key_id(issuer_.former[0]), key_id(issuer_.lists[0])]
    assert "until" in lines[0]


def test_signer_keys_pin_the_only_keys_that_sign_an_entrys_cards(tmp_path: Path) -> None:
    """The strongest setting, for an issuer whose PKI history is unknown: any other key of the right name and
    root signs nothing for the entry."""
    issuer_ = Issuer()
    pinned = issuer_.file(tmp_path / "pinned")
    data = json.loads(pinned.read_text())
    data["parties"][0]["issuers"][0]["signer_keys"] = [key_id(issuer_.cards[0])]
    pinned.write_text(json.dumps(data))
    client = serving(tmp_path / "data", pinned, {LIST: (issuer_.lists, [issuer_.lists[0]])})
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED
    other = leaf("Another card signer", issuer_.r)
    assert state(run(client, other, [other[0]])) == REFUSED
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == REFUSED
    # A sample whose key is not pinned, and a pinned key that some entry lists as former, do not load.
    data["parties"][0]["issuers"][0]["signer_keys"] = [key_id(other[0])]
    pinned.write_text(json.dumps(data))
    with pytest.raises(PartiesError, match="not among the entry's signer_keys"):
        Parties(pinned)
    data["parties"][0]["issuers"][0]["signer_keys"] = [key_id(issuer_.cards[0])]
    data["parties"][0]["issuers"][0]["status"]["former"] = [key_id(issuer_.cards[0])]
    pinned.write_text(json.dumps(data))
    with pytest.raises(PartiesError, match="former"):
        Parties(pinned)


# N2. The memory, for each entry apart, until the certificates run out.


def test_n2_another_issuer_fills_only_its_own_place_and_is_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """crypto.md N2: another issuer's lists, with a new signer at each fetch, pushed the first issuer's former key
    out of the node's one memory. Each entry has a place of its own now; one that would pass its bound has its list
    refused, the operator told (status_list_keys_full), and nothing forgotten."""
    monkeypatch.setattr(status_module, "PER_ENTRY", 3)
    issuer_ = Issuer()
    m = root("Other Issuer Root")
    other_cards = leaf("Other Cards", m, "other.test")
    other_list = "https://other.test/status/1"
    folder = tmp_path / "conf"
    folder.mkdir(parents=True)
    (folder / "other-root.pem").write_bytes(pem(m[0]))
    path = two_parties(
        folder, issuer_.r, issuer_.cards, [issuer(status=status([OWN]))],
        [issuer(id="outro", name="other.test", iss="https://other.test", sample="other.txt",
                anchors="other-root.pem", status=status(["status.other.test"], lists=[other_list]))],
        other_cards,
    )  # fmt: skip
    # The issuer's list was signed with key k1 (a name of its own); since, with k2. Its former certificate of the
    # issuer's own name is on k1, and is not listed in status.former: the memory is what stands.
    k1 = issuer_.lists
    k2 = leaf("List signer 2", issuer_.r, OWN)
    former_k1 = certificate("Former, on k1", k1[1], issuer_.r, san=["issuer.test"], annex_b=True)
    rotating = leaf("Other list signer", m, "status.other.test")
    served: dict[str, Any] = {LIST: (k1, [k1[0]]), other_list: (rotating, [rotating[0]])}
    client = serving(tmp_path / "data", path, served)
    served[LIST] = (k2, [k2[0]])
    for _ in range(6):
        made = leaf("Other list signer", m, "status.other.test")
        served[other_list] = (made, [made[0]])
        refresh(client)
    statuses, alerts = client.app.state.statuses, client.app.state.alerts  # type: ignore[attr-defined]
    assert state(run(client, (former_k1, k1[1]), [former_k1])) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED
    assert any(rule.startswith("status_list_keys_full:outro:") for rule in alerts.held())
    held = statuses.copy(("biblioteca", "outro", other_list))
    assert held is not None and held.chain[0] != served[other_list][0][0], "the list past the bound is not taken"


def test_n2_a_key_is_kept_until_its_certificate_runs_out() -> None:
    issuer_ = Issuer()
    e = entry([issuer_.r[0]], [], signers=frozenset({OWN}))
    memory = ListKeys(None)
    now = time.time()
    memory.remember([issuer_.lists[0]], e, now, "cantina|universidade")
    again = certificate("Again", issuer_.lists[1], issuer_.r, san=["issuer.test"], annex_b=True)
    assert memory.overlap([again], now + 400 * 86400), "kept long past 90 days"
    ends = issuer_.lists[0].not_valid_after_utc.timestamp()
    assert not memory.overlap([again], ends + status_module.KEPT_AFTER + 1)
    # The bound of one place: full of valid certificates, it refuses to learn; run-out ones make room.
    for _ in range(status_module.PER_ENTRY - 1):
        memory.remember([leaf("Next", issuer_.r, OWN)[0]], e, now, "cantina|universidade")
    with pytest.raises(KeysFull):
        memory.remember([leaf("One more", issuer_.r, OWN)[0]], e, now, "cantina|universidade")
    memory.remember([leaf("Elsewhere", issuer_.r, OWN)[0]], e, now, "biblioteca|universidade")
    memory.remember([leaf("Later", issuer_.r, OWN)[0]], e, ends + status_module.KEPT_AFTER + 1, "cantina|universidade")


def test_n1_a_node_that_lived_through_the_migration_refuses_the_one_key_periods_key(tmp_path: Path) -> None:
    """crypto.md N1, the migration on one node: the entry said one_key, and its lists were signed by the
    certificate of the issuer's own name; then the issuer named a list signer of its own and the operator took
    one_key out (and, here, forgot status.former). The node remembers the key until its certificate runs out."""
    issuer_ = Issuer()
    served: dict[str, Any] = {LIST: (issuer_.former, [issuer_.former[0]])}
    folder = tmp_path / "conf"
    path = files(folder, [issuer_.r[0]], None, issuer_.cards, one_key=True)
    client = serving(tmp_path / "data", path, served)
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == ACCEPTED, "one_key: by the operator's record"
    time.sleep(0.05)
    files(folder, [issuer_.r[0]], None, issuer_.cards, signers=[OWN])
    served[LIST] = (issuer_.lists, [issuer_.lists[0]])
    refresh(client)
    assert state(run(client, issuer_.former, [issuer_.former[0]])) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == ACCEPTED


def test_another_partys_one_key_lists_and_this_partys_verdicts(tmp_path: Path) -> None:
    """The library says one_key and its lists are signed by the issuer's card signer; the canteen records the
    roles apart. The card signer's key is the library's list key: since the fifth round (X1) the canteen refuses
    its cards, and the load warns the two records apart (test_verifier_final_crypto5)."""
    issuer_ = Issuer()
    path = two_parties(
        tmp_path / "conf", issuer_.r, issuer_.cards, [issuer(status=status([OWN]))],
        [issuer(status=status(None, one_key=True, lists=[LIST2]))], None,
    )  # fmt: skip
    served = {LIST: (issuer_.lists, [issuer_.lists[0]]), LIST2: (issuer_.cards, [issuer_.cards[0]])}
    client = serving(tmp_path / "data", path, served)
    assert state(run(client, issuer_.cards, [issuer_.cards[0]])) == OVERLAP
    assert state(run(client, issuer_.cards, [issuer_.cards[0]], LIST2, to="biblioteca")) == ACCEPTED
    assert state(run(client, issuer_.lists, [issuer_.lists[0]])) == REFUSED


# N3 and N4. A certificate of two names plays no role at all.


def test_n3_a_list_signer_of_two_names_signs_no_card_on_a_node_that_never_saw_its_ca(tmp_path: Path) -> None:
    """crypto.md N3: a list certificate of the list signer's name and the issuer's, under a status CA J the node
    never saw, sent with a cross-certificate of J under the card root. It carries a list signer's name: no card."""
    r, s = root("Card Root"), root("Status Root")
    j, j2 = ca("Status Issuing CA", s), ca("Status Issuing CA G2", s)
    cross = certificate("Status Issuing CA", j[1], r, ca=True, annex_b=True)
    cards = leaf("Cards", r)
    old = leaf("List signer 1", j, [OWN, "issuer.test"])
    current = leaf("List signer G2", j2, OWN)
    path = files(tmp_path / "conf", [r[0]], [s[0]], cards, signers=[OWN])
    client = serving(tmp_path / "data", path, {LIST: (current, [current[0], j2[0]])})
    assert state(run(client, cards, [cards[0]])) == ACCEPTED
    assert state(run(client, old, [old[0], cross])) == REFUSED


def test_n4_a_card_signer_of_two_names_signs_no_list_and_poisons_nothing(tmp_path: Path) -> None:
    """crypto.md N4: a card signer that also carried the list signer's name signed a list through a
    cross-certificate of its CA under the status root; the list was taken, and the node then refused the issuer's
    honest cards. A certificate of a credential signer's name signs no list, whatever its chain."""
    r, s = root("Card Root"), root("Status Root")
    c = ca("Issuing CA", r)
    cross = certificate("Issuing CA", c[1], s, ca=True, annex_b=True)
    both = leaf("Cards", c, ["issuer.test", OWN])
    plain = leaf("Cards 2", c)
    lists = leaf("List signer", s, OWN)
    path = files(tmp_path / "conf", [r[0]], [s[0]], plain, sample_chain=[plain[0], c[0]], signers=[OWN])
    served: dict[str, Any] = {LIST: (lists, [lists[0]])}
    client = serving(tmp_path / "data", path, served)
    e = next(iter(Parties(path).current()["cantina"].issuers.values()))
    for chain in ([both[0], cross], [both[0], cross, s[0]]):
        with pytest.raises(StatusError, match="credential signer"):
            open_token(status_list(both, chain), LIST, e, time.time(), everyone=[e])
    served[LIST] = (both, [both[0], cross])
    refresh(client)
    held = client.app.state.statuses.copy(("cantina", "universidade", LIST))  # type: ignore[attr-defined]
    assert held is not None and held.chain[0] == lists[0], "the forged list was not taken"
    assert state(run(client, plain, [plain[0], c[0]])) == ACCEPTED, "and the honest cards are not refused"
    assert state(run(client, both, [both[0], c[0]])) == REFUSED


# H. Honest layouts: they load, and they work; or they are told at the load.


def test_h1_two_one_key_entries_of_one_host_and_two_iss_both_work(tmp_path: Path) -> None:
    """crypto.md H1: one issuer host, two credential services (two iss), one key for everything; each one_key
    entry took the other's signer for a foreign one, and neither party was ever ready."""
    r = root("Issuer Root")
    cards = leaf("Cards", r)
    folder = tmp_path / "conf"
    folder.mkdir(parents=True)
    one = issuer(status=status(None, one_key=True))
    two = issuer(iss=ISSUER + "/b", sample="b.txt", status=status(None, one_key=True, lists=[LIST2]))
    header = {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(cards[0])]}
    (folder / "b.txt").write_text(jws(cards[1], header, {"iss": ISSUER + "/b", "vct": VCT}) + "~")
    path = two_parties(folder, r, cards, [one], [two], None)
    client = serving(tmp_path / "data", path, {LIST: (cards, [cards[0]]), LIST2: (cards, [cards[0]])})
    statuses = client.app.state.statuses  # type: ignore[attr-defined]
    assert statuses.copy(("cantina", "universidade", LIST)) is not None
    assert statuses.copy(("biblioteca", "universidade", LIST2)) is not None
    assert state(run(client, cards, [cards[0]])) == ACCEPTED


def test_h1b_one_key_in_one_party_never_changes_how_another_partys_entry_is_judged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """crypto.md H1b: the library says one_key and lists the issuer's name beside the list signer's; the canteen
    records the roles apart. The canteen's honest cards were refused. Each entry is judged by its own record now,
    and the load warns that the two disagree."""
    r = root("Issuer Root")
    cards, lists = leaf("Cards", r), leaf("List signer", r, OWN)
    careful = issuer(status=status([OWN]))
    lax = issuer(status=status(["issuer.test", OWN], one_key=True, lists=[LIST2]))
    path = two_parties(tmp_path / "conf", r, cards, [careful], [lax], None)
    client = serving(tmp_path / "data", path, {LIST: (lists, [lists[0]]), LIST2: (lists, [lists[0]])})
    said = capsys.readouterr().err
    assert "biblioteca/universidade says status.one_key" in said and "cantina/universidade" in said
    assert state(run(client, cards, [cards[0]])) == ACCEPTED
    assert state(run(client, cards, [cards[0]], LIST2, to="biblioteca")) == ACCEPTED
    # The careful party's own rule stands: its list signer signs no card of its.
    assert state(run(client, lists, [lists[0]])) == REFUSED


def test_h2_one_issuing_ca_certified_under_two_roots_works(tmp_path: Path) -> None:
    """crypto.md H2: cards under R, lists under a newer root S, one issuing CA whose key both certified, the list
    signer of a name of its own. Every honest card was refused once a list came with the CA as S certified it."""
    r, s = root("Root G1"), root("Root G2")
    c = ca("Issuing CA", r)
    c_s = certificate("Issuing CA", c[1], s, ca=True, annex_b=True)
    cards, lists = leaf("Cards", c), leaf("List signer", c, OWN)
    path = files(tmp_path / "conf", [r[0]], [s[0]], cards, sample_chain=[cards[0], c[0]], signers=[OWN])
    client = serving(tmp_path / "data", path, {LIST: (lists, [lists[0], c_s])})
    assert state(run(client, cards, [cards[0], c[0]])) == ACCEPTED
    assert state(run(client, lists, [lists[0], c[0]])) == REFUSED


def test_a_sample_is_asked_with_every_entry_of_the_file(tmp_path: Path) -> None:
    """What an answer would refuse is refused at the load, with why: the canteen's card signer also carries the
    name the library's entry gives its list signer."""
    r = root("Issuer Root")
    cards = leaf("Cards", r, ["issuer.test", "lists.issuer.test"])
    plain = leaf("Cards 2", r)
    folder = tmp_path / "conf"
    path = two_parties(
        folder, r, cards, [issuer(status=status([OWN]))],
        [issuer(sample="plain.txt", status=status(["lists.issuer.test"], lists=[LIST2]))], None,
    )  # fmt: skip
    header = {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(plain[0])]}
    (folder / "plain.txt").write_text(jws(plain[1], header, {"iss": ISSUER, "vct": VCT}) + "~")
    with pytest.raises(PartiesError, match="its sample's signer is a status-list signer of another entry"):
        Parties(path)


def test_a_process_takes_an_applied_set_only_with_the_rules_across_its_parties(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A set that `cv apply` would refuse today (written by an earlier release, here by a command whose
    cross-party check is taken out) is not taken by the process: the set held stays."""
    node = PilotNode(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    held = running.current()
    # The library records the test issuer's list signer (status.issuer.test) as a card signer.
    signing = serialization.load_pem_private_key((pki.root / "status.key").read_bytes(), password=None)
    assert isinstance(signing, ec.EllipticCurvePrivateKey)
    status_leaf = x509.load_pem_x509_certificates((pki.root / "status.pem").read_bytes())[0]
    sample = jws(
        signing, {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": [der64(status_leaf)]}, {"iss": ISSUER, "vct": VCT}
    )
    (node.parties / "status-sample.txt").write_text(sample + "~")
    named = issuer(name="status.issuer.test", sample="status-sample.txt", status=status(["lists.issuer.test"]))
    node.write("biblioteca", issuers=[named], key_sha256=[digest(OTHER_KEY)])
    monkeypatch.setattr(sets, "check_set", lambda *args, **kwargs: None)
    node.slot("biblioteca", tmp_path)
    with pytest.raises(AppliedError, match="a list signer must carry a name of its own"):
        running.reload()
    assert running.current() is held
