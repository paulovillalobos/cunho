"""The second attacker's findings, each a test, and the rule they led
to: nothing a wallet sends to the mdoc path raises anything but the module's own refusals. An exception none of the
checks expected is a malformed hint while the credential's trust is not decided (anyone's own key and self-made
signer reach the trust step), and an error of ours (503, internal, hint_internal) only once it is: a listed
issuer's signer and a device signature over the session."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cunho_verifier import mdoc
from cunho_verifier.check import Hint
from cunho_verifier.mdoc import CborError, read
from tests.demo.test_verifier_mdoc import (
    Held,
    authentic,
    forged,
    held,  # noqa: F401 - a fixture
    hint,
    verdict,
)
from tests.engine.helpers import Pki, certificate


def broken_name(key: ec.EllipticCurvePrivateKey) -> bytes:
    """A P-256 certificate of one's own whose issuer Name does not parse: the tag of its first PrintableString
    changed to 0x08 (attack-service.md, Finding 1). The library loads it, and raises only when the name is read."""
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"), x509.NameAttribute(NameOID.COMMON_NAME, "X")])
    der = bytearray(certificate("X", key, name=name).public_bytes(serialization.Encoding.DER))
    der[der.index(bytes.fromhex("13025054"))] = 0x08
    return bytes(der)


def test_a_certificate_whose_name_does_not_parse_is_the_senders_fault(held: Held, pki: Pki) -> None:  # noqa: F811
    """F1: before, is_self_signed raised ValueError out of authenticate, and the service answered 503 and counted an
    error of its own, for anyone with the code. x5chain is now read whole when it is taken: no chain, a hint."""
    key = ec.generate_private_key(ec.SECP256R1())
    made = forged(pki, held.credential, key=key, chain=[broken_name(key)])
    assert hint(authentic, held, pki, held.present(credential=made)) in ("signature", "malformed")


@settings(
    max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture]
)
@given(st.integers(0, 10_000), st.integers(0, 255))
def test_no_certificate_makes_the_mdoc_path_raise(held: Held, pki: Pki, at: int, value: int) -> None:  # noqa: F811
    """Certificates fuzzed one byte at a time, the MSO signed by the certificate's own key so the chain is read:
    authenticate raises a Hint, whatever the certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    der = bytearray(broken_name(key))
    der[at % len(der)] = value
    made = forged(pki, held.credential, key=key, chain=[bytes(der)])
    with pytest.raises(Hint):
        authentic(held, pki, held.present(credential=made))


@pytest.mark.parametrize(
    "data",
    ["f93c00", "fa3f800000", "fb3ff0000000000000", "f98000", "c24101", "d9d9f701", "c11a00000001", "d82a01"],
    ids=["half", "single", "double", "minus-zero", "bignum", "self-described", "epoch", "tag-42"],
)
def test_floats_and_tags_no_structure_holds_are_refused(data: str) -> None:
    """F2 and F4: a float has several encodings of one value (and -0.0); no structure or element read here holds
    one, so none is read. Tags other than 0, 18, 24, 61 and 1004 are refused where they are read."""
    with pytest.raises(CborError):
        read(bytes.fromhex(data))


def test_an_exception_after_the_device_signature_is_ours_and_before_it_the_senders(
    held: Held,  # noqa: F811
    pki: Pki,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise ZeroDivisionError("a check that raised")

    # Once trust is decided (a listed issuer's signer, a device signature): ours.
    with pytest.raises(Hint) as caught:
        authentic(held, pki, revocation=boom)
    assert (caught.value.code, caught.value.flag) == ("malformed", mdoc.INTERNAL)
    # In the trust step itself, with any key's device signature verified: still the sender's (the review's I1).
    monkeypatch.setattr(mdoc, "issuer_of", boom)
    with pytest.raises(Hint) as caught:
        authentic(held, pki)
    assert (caught.value.code, caught.value.flag) == ("malformed", "unexpected")
    monkeypatch.undo()
    monkeypatch.setattr(mdoc, "opened", boom)  # in the verdict
    with pytest.raises(Hint) as caught:
        verdict(held, pki)
    assert (caught.value.code, caught.value.flag) == ("malformed", mdoc.INTERNAL)
    monkeypatch.undo()
    monkeypatch.setattr(mdoc, "mso", boom)  # before it: the sender's doing
    with pytest.raises(Hint) as caught:
        authentic(held, pki)
    assert (caught.value.code, caught.value.flag) == ("malformed", "unexpected")
