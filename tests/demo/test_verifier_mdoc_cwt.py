"""The Token Status List in its CWT form (src/cunho_verifier/status.py, open_cwt), the form an mdoc's issuer serves
(CIR 2024/2979 Annex II EAA-6.2.10.1-07): read by the strict CBOR reader, its COSE signature checked under the
entry's configured status roots, and judged by the rules of the JWT form. The vectors are cunho's own issuer's CWT
lists and tokens built here with the test PKI's status signer."""

from __future__ import annotations

import zlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from cunho_verifier.check import IssuerEntry
from cunho_verifier.mdoc import Tag, encode
from cunho_verifier.parties import PartiesError, _status
from cunho_verifier.status import CWT_TYPE, StatusError, open_cwt
from tests.demo.test_verifier_mdoc import DOCTYPE, Held, mso_of
from tests.demo.test_verifier_mdoc_service import (  # noqa: F401 - authority, held and node_for are fixtures
    Node,
    authority,
    bank,
    held,
    mdoc_entry,
    node_for,
    post,
    presented_for,
    read_verdict,
    request_of,
    start,
)
from tests.demo.test_verifier_parties import LIST
from tests.engine.helpers import Pki
from tests.engine.test_mdoc import iaca

URI = LIST


def status_signer(pki: Pki) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = serialization.load_pem_private_key((pki.root / "status.key").read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key, x509.load_pem_x509_certificates((pki.root / "status.pem").read_bytes())[0]


def entry(pki: Pki, **overrides: Any) -> IssuerEntry:
    made: dict[str, Any] = {
        "id": "iaca",
        "anchors": (iaca(pki),),
        "name": "",
        "iss": "",
        "types": frozenset({DOCTYPE}),
        "format": "mso_mdoc",
        "lists": (URI,),
        "signers": frozenset({"status.issuer.test"}),
        "max_issued_age": 86400,
        "status_anchors": (pki.issuer_ca,),
        "status_form": "cwt",
    }
    return IssuerEntry(**(made | overrides))


def cwt(
    pki: Pki,
    now: float,
    *,
    claims: dict[int, Any] | None = None,
    protected: dict[int, Any] | None = None,
    key: ec.EllipticCurvePrivateKey | None = None,
    leaf: x509.Certificate | None = None,
    listed: bytes = b"\x02",
) -> bytes:
    """A Status List Token in CWT form (draft-ietf-oauth-status-list -14 §5.2): card 1 revoked unless listed says."""
    signing, cert = status_signer(pki)
    der = (leaf or cert).public_bytes(serialization.Encoding.DER)
    body = {2: URI, 6: int(now), 4: int(now) + 3600, 65534: 600, 65533: {"bits": 1, "lst": zlib.compress(listed)}}
    head = encode({1: -7, 16: CWT_TYPE, 33: der} if protected is None else protected)
    payload = encode(body if claims is None else claims)
    r, s = decode_dss_signature(
        (key or signing).sign(encode(["Signature1", head, b"", payload]), ec.ECDSA(hashes.SHA256()))
    )
    return encode(Tag(18, [head, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")]))


NOW = 1_793_754_000.0


def test_a_cwt_list_built_to_the_draft_is_read(pki: Pki) -> None:
    copy = open_cwt(cwt(pki, NOW), URI, entry(pki), NOW)
    assert (copy.value(0), copy.value(1), copy.bits, copy.ttl) == (0, 1, 1, 600)
    assert copy.usable(entry(pki), NOW)


def test_cunhos_own_cwt_list_is_read_and_says_what_its_jwt_says(held: Held, pki: Pki) -> None:  # noqa: F811
    """The issuer serves one list in both forms, by Accept (draft -14 §8.1): read as CWT, each index says what the
    issuer recorded, and a revocation shows in it."""
    signed = held.credential
    index = mso_of(signed)["status"]["status_list"]["idx"]

    def fetched() -> bytes:
        got = held.wallet.client.get(URI.split("issuer.test")[1], headers={"Accept": CWT_TYPE})
        assert got.status_code == 200 and got.headers["content-type"] == CWT_TYPE
        return got.content

    now = held.now()
    assert open_cwt(fetched(), URI, entry(pki), now).value(index) == 0
    assert (
        held.wallet.admin("revocations", {"subject_ref": held.subject_ref, "reason": "user_request"}).status_code == 200
    )
    held.wallet.clock.now += held.issuer.settings.status_publish_interval
    assert open_cwt(fetched(), URI, entry(pki), held.now()).value(index) == 1


def wrong(pki: Pki) -> list[tuple[str, bytes, IssuerEntry]]:
    signing, cert = status_signer(pki)
    der = cert.public_bytes(serialization.Encoding.DER)
    good = {2: URI, 6: int(NOW), 65533: {"bits": 1, "lst": zlib.compress(b"\x02")}}
    stranger = ec.generate_private_key(ec.SECP256R1())
    iaca_key = serialization.load_pem_private_key((pki.root / "mdoc-signing.key").read_bytes(), None)
    assert isinstance(iaca_key, ec.EllipticCurvePrivateKey)
    ds = x509.load_pem_x509_certificates((pki.root / "mdoc-signing.pem").read_bytes())[0]
    e = entry(pki)
    return [
        ("typ of the JWT form", cwt(pki, NOW, protected={1: -7, 16: "application/statuslist+jwt", 33: der}), e),
        ("no typ", cwt(pki, NOW, protected={1: -7, 33: der}), e),
        ("ES384 named", cwt(pki, NOW, protected={1: -35, 16: CWT_TYPE, 33: der}), e),
        ("another list", cwt(pki, NOW, claims=good | {2: f"{URI}/other"}), e),
        ("a signature by another key", cwt(pki, NOW, key=stranger), e),
        ("signed under the IACA, not the status root", cwt(pki, NOW, key=iaca_key, leaf=ds), e),
        ("the entry's roots are the IACA alone", cwt(pki, NOW), entry(pki, status_anchors=())),
        ("a signer without the entry's name", cwt(pki, NOW), entry(pki, signers=frozenset({"other.test"}))),
        ("no iat", cwt(pki, NOW, claims={k: v for k, v in good.items() if k != 6}), e),
        ("exp not a time", cwt(pki, NOW, claims=good | {4: "tomorrow"}), e),
        ("lst as base64url text", cwt(pki, NOW, claims=good | {65533: {"bits": 1, "lst": "eJxjAgAAAwAD"}}), e),
        ("bits 3", cwt(pki, NOW, claims=good | {65533: {"bits": 3, "lst": zlib.compress(b"\x02")}}), e),
        (
            "a list that inflates past the cap",
            cwt(pki, NOW, claims=good | {65533: {"bits": 1, "lst": zlib.compress(bytes(2 * 1024 * 1024))}}),
            e,
        ),
        ("bytes after the token", cwt(pki, NOW) + b"\x00", e),
        ("a JWT", b"eyJhbGciOiJFUzI1NiJ9.e30.c2ln", e),
    ]


@pytest.mark.parametrize("number", range(15))
def test_a_cwt_list_that_does_not_check_out_is_not_believed(pki: Pki, number: int) -> None:
    why, raw, held_entry = wrong(pki)[number]
    with pytest.raises(StatusError):
        open_cwt(raw, URI, held_entry, NOW)
    assert why


def test_a_cwt_lists_own_time_limits_hold_as_the_jwts_do(pki: Pki) -> None:
    old = open_cwt(cwt(pki, NOW - 90000), URI, entry(pki), NOW)
    assert not old.usable(entry(pki), NOW)  # older by its iat than max_issued_age
    ahead = open_cwt(cwt(pki, NOW + 3600), URI, entry(pki), NOW)
    assert not ahead.usable(entry(pki), NOW)  # from the future
    ran_out = open_cwt(cwt(pki, NOW - 7200), URI, entry(pki), NOW)
    assert not ran_out.usable(entry(pki), NOW)  # past its own exp


def test_an_mdoc_judged_by_its_issuers_cwt_list_end_to_end(
    held: Held,  # noqa: F811
    node_for: Callable[..., Node],  # noqa: F811
) -> None:
    """An entry whose lists are served as CWT ("status": {"form": "cwt"}): the node fetches them with that Accept
    and judges the mdoc by them; a revocation there is a refusal."""
    entry_ = mdoc_entry()
    entry_["status"] = entry_["status"] | {"form": "cwt"}
    party = bank(issuers=[bank()["issuers"][0], entry_])
    client = node_for(party).client
    made = start(client)
    request = request_of(client, made["link"])
    assert post(client, request, presented_for(held, request)).status_code == 200
    assert read_verdict(client, made)["state"] == "accepted"
    assert (
        held.wallet.admin("revocations", {"subject_ref": held.subject_ref, "reason": "user_request"}).status_code == 200
    )
    held.wallet.clock.now += held.issuer.settings.status_publish_interval
    node = client.app.state  # type: ignore[attr-defined]
    node.statuses.refresh()
    again = start(client)
    request = request_of(client, again["link"])
    assert post(client, request, presented_for(held, request)).status_code == 200
    said = read_verdict(client, again)
    assert (said["state"], said["code"]) == ("refused", "revoked")


def test_a_status_form_other_than_jwt_or_cwt_does_not_load() -> None:
    with pytest.raises(PartiesError, match="jwt or cwt"):
        _status("s", {"lists": [URI], "max_issued_age": 600, "form": "xml"}, "issuer.test")
