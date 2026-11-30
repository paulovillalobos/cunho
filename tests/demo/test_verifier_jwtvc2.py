"""The first attack on the jwt_vc_json format, each finding as a test: a key
pinned on an https entry never signs without its certificate; the dates of either data model are read in both; an
Ed25519 key or signature of small order, or not in its one encoding, is never taken; a status entry is judged only by
a list of its own kind and size, and a 1.1 credential without its @context is not read."""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Callable
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519

from cunho_verifier import jwtvc, status
from cunho_verifier.parties import Parties
from tests.demo import test_verifier_jwtvc as base
from tests.demo import vc_jwt
from tests.demo.test_verifier_jwtvc import (
    ISS,
    LIST,
    LIST_2021,
    NAME,
    PARTY,
    SIGNING,
    SIZE,
    Node,
    World,
    entry,
    outcome,
    school,
    write,
    x5c,
)
from tests.engine.helpers import certificate

world, node_for = base.world, base.node_for  # the fixtures of the first file
P = 2**255 - 19
IDENTITY = bytes([1]) + bytes(31)
# Every Ed25519 point of small order, encoded with the sign of x clear and set.
SMALL = [y.to_bytes(32, "little") for y in sorted(jwtvc.SMALL_ORDER_Y)]
SMALL += [held[:31] + bytes([held[31] | 0x80]) for held in SMALL]


def forged(payload: dict[str, Any], header: dict[str, Any]) -> str:
    """A JWS whose signature is R = the neutral element, S = 0: made with no private key at all."""
    return f"{vc_jwt.part(header)}.{vc_jwt.part(payload)}.{vc_jwt.b64u(IDENTITY + bytes(32))}"


def okp(raw: bytes) -> dict[str, str]:
    return {"kty": "OKP", "crv": "Ed25519", "x": vc_jwt.b64u(raw)}


# 1. A pinned key on an https entry narrows which certificates sign; it never signs without one.


def test_a_key_pinned_on_an_https_entry_never_signs_without_its_certificate(
    world: World, node_for: Callable[..., Node]
) -> None:
    pinned = entry(signer_keys=[vc_jwt.fingerprint(world.card_key.public_key())])
    node = node_for(school(pinned))
    bare = {"alg": "ES256", "jwk": vc_jwt.jwk(world.card_key.public_key())}
    assert node.why([world.issue(world.degree(), header=bare)]) == "issuer_not_listed (unpinned_key)"
    did = vc_jwt.did_jwk(world.card_key.public_key())
    assert node.why([world.issue(world.degree(), header={"alg": "ES256", "kid": f"{did}#0"})]) == (
        "issuer_not_listed (unpinned_key)"
    )
    # The same key in a certificate that has ended: refused, as it always was.
    held = [(x509.SubjectAlternativeName([x509.DNSName(NAME)]), False), (SIGNING, True)]
    ended = certificate(
        "Ended",
        world.card_key,
        (world.root, world.root_key),
        extensions=held,
        not_after=dt.datetime.now(dt.UTC) - dt.timedelta(days=1),
    )
    late = world.issue(world.degree(), header={"alg": "ES256", "x5c": x5c(ended)})
    assert node.why([late]) == "issuer_not_listed (issuer_cert_dates)"
    # Under its live certificate the pinned key signs, as for the other formats.
    assert node.present([world.issue(world.degree())])["state"] == "accepted"


# 2. The dates of either data model, in both.


def test_the_dates_of_either_model_are_read_in_both(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    now = int(time.time())
    payload = world.degree("2.0")
    del payload["validUntil"]
    payload["expirationDate"] = vc_jwt.moment(now - 86400 * 30)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "credential_expired")
    payload = world.degree()
    del payload["exp"], payload["vc"]["expirationDate"]
    payload["vc"]["validUntil"] = vc_jwt.moment(now - 86400 * 30)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "credential_expired")
    payload = world.degree("2.0")
    payload["issuanceDate"] = vc_jwt.moment(now + 86400 * 30)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "not_yet_valid")
    payload = world.degree()
    payload["vc"]["validFrom"] = vc_jwt.moment(now + 86400 * 30)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "not_yet_valid")
    # Both models' names, agreeing: taken; disagreeing in the future: the issuer's to issue again.
    payload = world.degree("2.0")
    payload["expirationDate"] = payload["validUntil"]
    assert node.present([world.issue(payload)])["state"] == "accepted"
    payload["expirationDate"] = vc_jwt.moment(now + 86400 * 400)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "disclosure")


# 3. Ed25519: small order, and not the one encoding, for holders and issuers alike.


def test_an_ed25519_key_of_small_order_or_not_canonical_is_no_key() -> None:
    # The attack's order-8 point, as it wrote it, is among them.
    order8 = bytes.fromhex("c7176a703d4dd84fba3c0b76") + bytes.fromhex("0d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
    assert order8 in SMALL
    for raw in SMALL:
        assert jwtvc.ed25519_key(raw) is None, raw.hex()
        assert jwtvc.did_public_key("did:key:z" + vc_jwt.base58(b"\xed\x01" + raw)) is None
        assert jwtvc.did_public_key("did:jwk:" + vc_jwt.part(okp(raw))) is None
        assert jwtvc.jwk_public_key(okp(raw)) is None
    # y = p + 1 is the neutral element written another way; y = p + 2 has another spelling under 2^255.
    for y in (P + 1, P + 2, 2**255 - 1):
        assert jwtvc.ed25519_key(y.to_bytes(32, "little")) is None
    honest = ed25519.Ed25519PrivateKey.generate()
    assert jwtvc.ed25519_key(honest.public_key().public_bytes_raw()) is not None
    # A signature whose R is of small order verifies nothing, whatever the key.
    for raw in SMALL:
        assert not jwtvc.verify("EdDSA", honest.public_key(), b"anything", raw + bytes(32))


def test_a_holder_of_a_small_order_key_proves_nothing(world: World, node_for: Callable[..., Node]) -> None:
    """The attack's three routes: did:key, did:jwk and cnf.jwk of the neutral element, and a presentation whose
    signature is made with no key at all."""
    node = node_for()
    routes: list[tuple[dict[str, Any], dict[str, Any]]] = [
        ({"id": "did:key:z" + vc_jwt.base58(b"\xed\x01" + IDENTITY)}, {}),
        ({"id": "did:jwk:" + vc_jwt.part(okp(IDENTITY))}, {}),
        ({}, {"cnf": {"jwk": okp(IDENTITY)}}),
    ]
    for subject, more in routes:
        payload = world.degree(subject=subject | {"degree": "Engenharia", "given_name": "Ana"})
        card = world.issue(payload | more)
        made, request = node.ask()
        start = len(node.lines)
        vp = {
            "vp": {"@context": [vc_jwt.V1], "type": ["VerifiablePresentation"], "verifiableCredential": [card]},
            "nonce": request["nonce"],
            "aud": request["client_id"],
            "iat": int(time.time()),
        }
        assert node.answer(request, forged(vp, {"alg": "EdDSA", "typ": "JWT"})).status_code == 400
        assert node.verdict(made)["state"] == "fetched"
        assert [line for line in node.lines[start:] if line.startswith("hint: ")] == [
            f"hint: key_binding (holder_binding) [party {PARTY}]"
        ]


def test_an_issuer_key_of_small_order_signs_nothing(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    did = "did:key:z" + vc_jwt.base58(b"\xed\x01" + IDENTITY)
    payload = world.degree("2.0", iss=did, issuer=did)
    assert node.why([forged(payload, {"alg": "EdDSA", "kid": did})]) == "signature"
    assert node.why([forged(world.degree(), {"alg": "EdDSA", "jwk": okp(IDENTITY)})]) == "signature"


# 4. Status: an entry is read by a list of its own kind and size; a 1.1 credential names its @context.


def test_a_status_entry_is_judged_only_by_a_list_of_its_own_kind(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    by_2021 = vc_jwt.status_entry(LIST, 5, kind="StatusList2021Entry")  # a Bitstring list's URI
    said = node.present([world.issue(world.degree(status=by_2021))])
    assert outcome(said) == ("try_again", "status_unavailable")
    by_bitstring = vc_jwt.status_entry(LIST_2021, 5)  # a StatusList2021 credential's
    said = node.present([world.issue(world.degree(status=by_bitstring))])
    assert outcome(said) == ("try_again", "status_unavailable")
    for size in (True, 1.0, "1", 0, 2):
        held = vc_jwt.status_entry(LIST, 5) | {"statusSize": size}
        assert outcome(node.present([world.issue(world.degree(status=held))])) == ("refused", "no_status")
    held = vc_jwt.status_entry(LIST, 5) | {"statusSize": 1}
    assert node.present([world.issue(world.degree(status=held))])["state"] == "accepted"


def test_a_list_whose_size_is_not_one_bit_is_not_taken(world: World) -> None:
    taken = Parties(write(world)).current()[PARTY].issuers["universidade-vc"]
    now = time.time()

    def signed(**subject: Any) -> str:
        made = vc_jwt.list_credential(LIST, ISS, "revocation", vc_jwt.bitstring(SIZE), issued=int(now))
        made["credentialSubject"] |= subject
        return vc_jwt.sign(world.lister_key, {"alg": "ES256", "typ": "vc+jwt", "x5c": x5c(world.lister)}, made)

    assert status.open_vc_list(signed(), LIST, taken, now).purpose == "revocation"
    assert status.open_vc_list(signed(statusSize=1), LIST, taken, now).bits == 1
    for size in (8, 2, True, 1.0, 0, -1):
        with pytest.raises(status.StatusError):
            status.open_vc_list(signed(statusSize=size), LIST, taken, now)
    with pytest.raises(status.StatusError):
        status.open_vc_list(signed(statusMessage=[{"status": "0x0", "message": "valid"}]), LIST, taken, now)


def test_a_vcdm11_credential_without_its_context_is_not_read(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    payload = world.degree()
    del payload["vc"]["@context"]
    assert node.why([world.issue(payload)]) == "malformed (context)"
