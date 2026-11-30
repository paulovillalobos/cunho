"""What the interop run with walt.id's Community Stack (issuer-api and wallet-api 1.2.0) found refused wrongly,
with walt.id's own credentials and lists (tests/demo/waltid, real
output, no secret in them): a did:key of the jwk_jcs-pub multicodec, as issuer and as holder, read in its one
spelling; and a DID issuer's status lists signed by a key the operator pins for lists alone (status.signer_keys),
which never signs a credential."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho.jose import b64u_decode
from cunho_verifier import jwtvc, status
from cunho_verifier.app import Settings, create_app
from cunho_verifier.check import IssuerEntry
from cunho_verifier.parties import Parties, PartiesError
from tests.demo import test_verifier_jwtvc as base
from tests.demo import vc_jwt
from tests.demo.test_verifier_jwtvc import (
    LIST,
    NAME,
    PARTY,
    SIZE,
    SUSPENDED,
    TYPE,
    VCT,
    Node,
    World,
    entry,
    leaf,
    outcome,
    query,
    school,
    write,
    x5c,
)

world, node_for = base.world, base.node_for  # the fixtures of the first file
WALTID = Path(__file__).parent / "waltid"
WALTID_LIST = "https://status.waltid.test/lists/w1"
AT = 1796035200.0  # 2026-11-30T10:40:00Z: a minute after walt.id signed its list


def real(name: str) -> str:
    return (WALTID / name).read_text().strip()


def payload_of(token: str) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(b64u_decode(token.split(".")[1]))
    return found


def pinned(did: str) -> str:
    key = jwtvc.did_public_key(did)
    assert key is not None, did
    return jwtvc.key_fingerprint(key)


def waltid_entry(world: World, sample: str, **overrides: Any) -> dict[str, Any]:
    """walt.id's issuer as an operator records it: its DID, its key pinned, its sample its own real credential."""
    token = real(sample)
    (world.folder / sample).write_text(token)
    iss = payload_of(token)["iss"]
    made = entry(id="waltid", iss=iss, sample=sample, types=["UniversityDegree"], signer_keys=[pinned(iss)])
    del made["name"]
    made["status"] = made["status"] | {"anchors": "vc-root.pem"}
    return made | overrides


def with_waltid(*entries: dict[str, Any]) -> dict[str, Any]:
    return school(
        entry(),
        *entries,
        diploma=query(),
        degree=query(type="UniversityDegree", type_values=[["UniversityDegree"]], issuers=["waltid"]),
    )


# W2: did:key of the jwk_jcs-pub multicodec (0xeb51), walt.id's useJwkJcsPub and EBSI's form.


def test_a_waltid_issuer_known_by_a_jcs_did_key_is_recorded_from_its_real_credential(world: World) -> None:
    taken = Parties(write(world, with_waltid(waltid_entry(world, "F-issuer-didkey-jcs.jwt"))))
    held = taken.current()[PARTY].issuers["waltid"]
    assert held.iss.startswith("did:key:z2dmz") and held.signer_keys
    # One fingerprint for one key, whichever DID writes it.
    key = jwtvc.did_public_key(held.iss)
    assert isinstance(key, ec.EllipticCurvePublicKey)
    for other in (vc_jwt.did_key(key), vc_jwt.did_jwk(key), vc_jwt.did_key_jcs(key)):
        assert pinned(other) == pinned(held.iss)
    assert vc_jwt.did_key_jcs(key) == held.iss  # walt.id's bytes are the JCS form, nothing more


def test_a_waltid_holder_known_by_a_jcs_did_key_is_bound(world: World) -> None:
    token = real("J-holder-didkey-jcs.jwt")
    payload = payload_of(token)
    key, subject = jwtvc.holder_key(payload, payload["vc"])
    assert subject == payload["sub"] and jwtvc.key_fingerprint(key) == pinned(payload["sub"])


def test_jcs_did_keys_issue_and_present_end_to_end(world: World, node_for: Callable[..., Node]) -> None:
    issuer = ec.generate_private_key(ec.SECP256R1())
    did = vc_jwt.did_key_jcs(issuer.public_key())
    header = {"alg": "ES256", "typ": "JWT", "kid": f"{did}#{did[8:]}"}
    sample = vc_jwt.credential11(did, {"id": world.alice_did}, [TYPE], issued=int(time.time()))
    (world.folder / "jcs-sample.txt").write_text(world.issue(sample, key=issuer, header=header))
    jcs = entry(id="universidade-jcs", iss=did, sample="jcs-sample.txt", signer_keys=[pinned(did)])
    del jcs["name"]
    jcs["status"] = jcs["status"] | {"anchors": "vc-root.pem"}
    node = node_for(school(jcs, diploma=query(issuers=["universidade-jcs"])))
    holder = ed25519.Ed25519PrivateKey.generate()
    subject = {"id": vc_jwt.did_key_jcs(holder.public_key()), "degree": "Física", "given_name": "Rita"}
    payload = world.degree(subject=subject, iss=did)
    payload["vc"]["issuer"] = did
    card = world.issue(payload, key=issuer, header=header)
    said = node.present([card], holder)
    assert said["state"] == "accepted" and said["issuer_id"] == "universidade-jcs"


def test_a_jcs_did_key_is_read_in_its_one_spelling_only() -> None:
    p256 = ec.generate_private_key(ec.SECP256R1()).public_key()
    members = vc_jwt.jwk(p256)

    def jcs(raw: bytes, prefix: bytes = b"\xd1\xd6\x03") -> str:
        return "did:key:z" + vc_jwt.base58(prefix + raw)

    exact = json.dumps(members, sort_keys=True, separators=(",", ":")).encode()
    assert jwtvc.did_public_key(jcs(exact)) is not None
    refused = [
        json.dumps(
            members | {"kid": "1"}, sort_keys=True, separators=(",", ":")
        ).encode(),  # a member walt.id never sends
        json.dumps(members, separators=(",", ":")).encode(),  # members not in JCS order
        json.dumps(members, sort_keys=True).encode(),  # white space
        exact[:-1] + b',"x":"' + members["x"].encode() + b'"}',  # a member twice
        exact.replace(b'"P-256"', b'"P-25\\u0036"'),  # an escape JCS never writes
        json.dumps(
            vc_jwt.jwk(ec.generate_private_key(ec.SECP384R1()).public_key()), sort_keys=True, separators=(",", ":")
        ).encode(),
        json.dumps(
            {"crv": "Ed25519", "kty": "OKP", "x": vc_jwt.b64u(bytes([1]) + bytes(31))}, separators=(",", ":")
        ).encode(),
        json.dumps(members | {"d": "AAAA"}, sort_keys=True, separators=(",", ":")).encode(),
    ]
    for raw in refused:
        assert jwtvc.did_public_key(jcs(raw)) is None, raw
    assert jwtvc.did_public_key(jcs(exact, b"\xd1\xd6\x83\x00")) is None  # the multicodec's varint, not its shortest
    ed = ed25519.Ed25519PrivateKey.generate().public_key()
    assert jwtvc.did_public_key(vc_jwt.did_key_jcs(ed)) is not None


# W3: a DID issuer's lists, signed by a key pinned for lists alone (status.signer_keys).


def bare_lists(key: Any, revoked: dict[str, set[int]]) -> Callable[[str], str | None]:
    """A status host that signs each list with a bare key named by its did:key, as walt.id's /raw/jwt/sign does."""
    did = vc_jwt.did_key(key.public_key())

    def fetch(uri: str) -> str | None:
        purpose = "suspension" if uri == SUSPENDED else "revocation"
        bits = {index: 1 for index in revoked.get(uri, set())}
        if uri not in (LIST, SUSPENDED):
            return None
        made = vc_jwt.list_credential(uri, did, purpose, vc_jwt.bitstring(SIZE, bits), issued=int(time.time()))
        return vc_jwt.sign(key, {"alg": vc_jwt.alg_of(key), "typ": "vc+jwt", "kid": f"{did}#{did[8:]}"}, made)

    return fetch


def did_lists_entry(world: World, keys: list[str], **status_more: Any) -> dict[str, Any]:
    made = base.did_entry(world)
    held = dict(made["status"])
    held.pop("anchors", None)
    made["status"] = held | {"lists": [LIST, SUSPENDED], "signer_keys": keys} | status_more
    return made


def test_a_did_issuers_lists_signed_by_a_pinned_list_key_are_taken(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lister = ec.generate_private_key(ec.SECP256R1())
    revoked: dict[str, set[int]] = {}
    party = school(
        did_lists_entry(world, [vc_jwt.fingerprint(lister.public_key())]), diploma=query(issuers=["universidade-did"])
    )
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, write(world, party))
    app = create_app(settings, fetch_list=lambda uri: None, fetch_vc_list=bare_lists(lister, revoked))
    node = Node(TestClient(app), world)
    monkeypatch.setattr(module, "log", lambda line, keep=False: node.lines.append(line))
    node.refresh()
    did = vc_jwt.did_key(world.did_issuer.public_key())
    card = world.issue(
        world.degree("2.0", iss=did, issuer=did), key=world.did_issuer, header={"alg": "EdDSA", "kid": did}
    )
    assert node.present([card])["state"] == "accepted"
    revoked[LIST] = {5}
    node.refresh()
    assert outcome(node.present([card])) == ("refused", "revoked")
    # The list key signs no credential, ever: under a certificate of the issuer's name, for the https entry...
    held, _ = leaf(NAME, world.root, world.root_key, lister)
    other = school(entry(), did_lists_entry(world, [vc_jwt.fingerprint(lister.public_key())]))
    taken = Parties(write(world, other)).current()[PARTY]
    by_lister = world.issue(world.degree(), key=lister, header={"alg": "ES256", "x5c": x5c(held)})
    with pytest.raises(jwtvc.Hint, match="issuer_not_listed"):
        present_directly(world, by_lister, [taken.issuers["universidade-vc"]], list(taken.issuers.values()))


def present_directly(world: World, card: str, entries: list[IssuerEntry], everyone: list[IssuerEntry]) -> Any:
    vp = vc_jwt.presentation([card], world.alice, nonce="n", aud="c", iat=int(time.time()))
    return jwtvc.authenticate(vp, nonce="n", client_id="c", entries=entries, now=time.time(), everyone=everyone)


def test_a_list_key_is_never_a_card_key_and_never_former(world: World) -> None:
    did_card = vc_jwt.fingerprint(world.did_issuer.public_key())
    with pytest.raises(PartiesError, match="card"):
        Parties(write(world, school(entry(), did_lists_entry(world, [did_card]))))
    other_card = vc_jwt.fingerprint(world.card_key.public_key())
    https = entry(signer_keys=[other_card])
    with pytest.raises(PartiesError, match="card"):
        Parties(write(world, school(https, did_lists_entry(world, [other_card]))))
    lister = vc_jwt.fingerprint(ec.generate_private_key(ec.SECP256R1()).public_key())
    with pytest.raises(PartiesError, match="former"):
        Parties(write(world, school(entry(), did_lists_entry(world, [lister], former=[lister]))))
    # Only a DID issuer's lists come with no certificate.
    https = entry(status=entry()["status"] | {"signer_keys": [lister]})
    with pytest.raises(PartiesError, match="DID"):
        Parties(write(world, school(https)))


def test_a_did_issuer_whose_lists_could_never_be_taken_does_not_load(world: World) -> None:
    """A DID issuer with no certificate of its own: its lists are either signed by a key pinned for them
    (status.signer_keys) or under a list signer's certificate (status.anchors, its root); with neither, every query
    of the entry would sit not ready, so the file does not load."""
    made = base.did_entry(world)
    held = dict(made["status"])
    held.pop("anchors", None)
    made["status"] = held
    with pytest.raises(PartiesError, match="could never be taken"):
        Parties(write(world, school(entry(), made)))


def test_waltids_own_list_is_read_and_its_card_key_signs_no_list(world: World) -> None:
    """walt.id's real list (case M: /raw/jwt/sign, its issuer's own did:key, no x5c) reads as a list; and since it
    is signed with the issuer's card key, no file can pin it for lists."""
    with pytest.raises(PartiesError, match="card"):
        card = pinned(payload_of(real("B-issuer-didkey-ed25519.jwt"))["iss"])
        waltid = waltid_entry(world, "B-issuer-didkey-ed25519.jwt")
        waltid["status"] = {"lists": [WALTID_LIST], "signers": ["status.vc.issuer.test"], "max_issued_age": 86400}
        waltid["status"] |= {"form": "vc", "signer_keys": [card]}
        Parties(write(world, with_waltid(waltid)))
    token = real("M-list-bitstring.jwt")
    iss = payload_of(token)["iss"]
    roots = Parties(write(world)).current()[PARTY].issuers["universidade-vc"].anchors
    lists = IssuerEntry(
        "waltid",
        roots,
        "",
        iss,
        frozenset({"UniversityDegree"}),
        lists=(WALTID_LIST,),
        signers=frozenset({"x.test"}),
        max_issued_age=86400,
        format="jwt_vc_json",
        status_form="vc",
        status_keys=frozenset({pinned(iss)}),
    )
    copy = status.open_vc_list(token, WALTID_LIST, lists, AT)
    assert (copy.form, copy.purpose, copy.kind) == ("w3c", "revocation", "BitstringStatusListCredential")
    card_entry = IssuerEntry(
        "cards",
        roots,
        "",
        iss,
        frozenset({"UniversityDegree"}),
        format="jwt_vc_json",
        signer_keys=frozenset({pinned(iss)}),
    )
    with pytest.raises(status.StatusError):
        status.open_vc_list(token, WALTID_LIST, lists, AT, None, [card_entry])
    unpinned = IssuerEntry(
        "waltid",
        roots,
        "",
        iss,
        frozenset({"UniversityDegree"}),
        lists=(WALTID_LIST,),
        signers=frozenset({"x.test"}),
        max_issued_age=86400,
        format="jwt_vc_json",
        status_form="vc",
    )
    with pytest.raises(status.StatusError):
        status.open_vc_list(token, WALTID_LIST, unpinned, AT)


# The re-check's two lows: a bare list key is remembered as list keys in
# certificates are, and an entry that pins one says its lists are W3C list credentials.


def test_a_bare_list_key_is_remembered_and_never_signs_a_card_after(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator rotates the DID issuer's list key without putting the old one in status.former, and a later
    file pins the old list key as another DID issuer's card key: the node saw it sign lists, and refuses it."""
    lister = ed25519.Ed25519PrivateKey.generate()
    old = vc_jwt.fingerprint(lister.public_key())
    party = school(did_lists_entry(world, [old]), diploma=query(issuers=["universidade-did"]))
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, write(world, party))
    app = create_app(settings, fetch_list=lambda uri: None, fetch_vc_list=bare_lists(lister, {}))
    node = Node(TestClient(app), world)
    monkeypatch.setattr(module, "log", lambda line, keep=False: node.lines.append(line))
    node.refresh()
    statuses = app.state.statuses
    held_entry = app.state.parties.current()[PARTY].issuers["universidade-did"]
    assert statuses.list_keys.holds(old, time.time())
    assert old in status.ListKeys.seen_keys(app.state.statuses.store)
    # A restart keeps it (the store).
    assert status.ListKeys(app.state.statuses.store).holds(old, time.time())
    # The later file: the old list key is now a DID issuer's card key, its sample signed by it.
    did = vc_jwt.did_key(lister.public_key())
    (world.folder / "old-list-key-sample.txt").write_text(
        world.issue(
            vc_jwt.credential20(did, {"id": world.alice_did}, [TYPE], issued=int(time.time())),
            key=lister,
            header={"alg": "EdDSA", "kid": did},
        )
    )
    swapped = entry(id="swapped", iss=did, sample="old-list-key-sample.txt", signer_keys=[old])
    del swapped["name"]
    swapped["status"] = swapped["status"] | {"anchors": "vc-root.pem"}
    write(world, school(entry(), swapped, diploma=query(issuers=["swapped"])))
    # Loading it on this node is refused (the node remembers the key)...
    with pytest.raises(PartiesError, match="seen sign"):
        app.state.parties.current()
    # ...and were it held anyway, the answer refuses a card signed by it.
    payload = world.degree("2.0", iss=did, issuer=did)
    card = world.issue(payload, key=lister, header={"alg": "EdDSA", "kid": did})
    presented = jwtvc.JwtPresented(payload, [], [], held_entry, "good", payload, old)
    lookup = statuses.purposed(PARTY, 600)
    assert lookup(presented, LIST, 5, time.time(), "revocation", "BitstringStatusListCredential") == "signer_overlap"
    assert card


def test_a_list_key_pinned_needs_the_w3c_list_form(world: World) -> None:
    made = did_lists_entry(world, [vc_jwt.fingerprint(ec.generate_private_key(ec.SECP256R1()).public_key())])
    del made["status"]["form"]
    with pytest.raises(PartiesError, match='status.form "vc"'):
        Parties(write(world, school(entry(), made)))
    made["status"]["form"] = "jwt"
    with pytest.raises(PartiesError, match='status.form "vc"'):
        Parties(write(world, school(entry(), made)))


def test_apply_refuses_a_card_key_the_node_saw_sign_a_list(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from cunho.store import SqliteStore
    from cunho_verifier import cli

    key = vc_jwt.fingerprint(ed25519.Ed25519PrivateKey.generate().public_key())
    store = SqliteStore(tmp_path / "requests.db", lambda: time.time())
    status.ListKeys(store).remember_bare(key, time.time(), "escola|universidade-did")
    new = {"parties": {"escola": {"file": {"issuers": [{"id": "swapped", "signer_keys": [key]}]}}}}
    with pytest.raises(cli.CommandError, match="seen sign"):
        cli._list_keys_pinned(SimpleNamespace(data=tmp_path), new)  # type: ignore[arg-type]
    one_key = {"id": "same", "signer_keys": [key], "status": {"one_key": True}}
    cli._list_keys_pinned(SimpleNamespace(data=tmp_path), {"parties": {"p": {"file": {"issuers": [one_key]}}}})  # type: ignore[arg-type]
