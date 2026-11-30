"""Test vectors for a general verifier: the EUDI PID in both its formats (SD-JWT VC and mdoc) and the ISO mDL, each
issued by cunho's own engine with the test PKI, presented by the simulated wallet (src/cunho_verifier/wallet.py) and
judged by the verifier's own checks. A party gets the claims of either format in one shape: a JSON object of the
claims it asked for, by name."""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from cunho.jose import b64u_decode, jwk_from_public_key, thumbprint
from cunho.service import Issuer
from cunho_verifier import check, mdoc, wallet
from cunho_verifier.check import IssuerEntry, Presented
from eudi_probe.jose import EcKey
from tests.engine.helpers import ISSUER, PID_CONFIG, Pki, Wallet
from tests.engine.test_mdoc import iaca, mdoc_settings
from tests.engine.test_mdoc_pid import FULL_PID, PID_MDOC, pid_settings

PID_VCT = "urn:eudi:pid:1"
PID_DOCTYPE = PID_NS = "eu.europa.ec.eudi.pid.1"
MDL = "eu.europa.ec.eudi.mdl_mdoc"
MDL_DOCTYPE, MDL_NS = "org.iso.18013.5.1.mDL", "org.iso.18013.5.1"
JPEG = b"\xff\xd8\xff\xe0 a portrait \xff\xd9"
MDL_SUBJECT = {
    MDL_NS: {
        "family_name": "Silva",
        "given_name": "Ana",
        "birth_date": "1990-07-04",
        "issue_date": "2026-11-01",
        "expiry_date": "2036-11-01",
        "issuing_country": "PT",
        "issuing_authority": "IMT",
        "document_number": "L-1234567",
        "portrait": "data:image/jpeg;base64," + base64.b64encode(JPEG).decode(),
        "driving_privileges": [{"vehicle_category_code": "B", "issue_date": "2010-01-01", "expiry_date": "2036-11-01"}],
        "un_distinguishing_sign": "P",
        "age_over_18": True,
    }
}
NONCE, RESPONSE_URI = "nonce-of-the-vector", "https://party.verifier.test/response/vector"
CLIENT_ID = "x509_hash:dmVjdG9y"
ENCRYPTION = ec.generate_private_key(ec.SECP256R1())  # the key this session's answer is encrypted to
THUMBPRINT = b64u_decode(thumbprint(jwk_from_public_key(ENCRYPTION.public_key())))


def asked(fmt: str, kind: str, claims: tuple[str, ...], namespace: str = "") -> wallet.Asked:
    """What the simulated wallet reads from a request for one credential of that format, type and claims."""
    key = jwk_from_public_key(ENCRYPTION.public_key())
    paths = tuple((namespace, claim) if namespace else (claim,) for claim in claims)
    return wallet.Asked(
        CLIENT_ID,
        "",
        RESPONSE_URI,
        NONCE,
        None,
        "card",
        (kind,),
        claims,
        (),
        key,
        "A128GCM",
        None,
        fmt,
        namespace,
        paths,
    )


def valid(presented: Presented, uri: str, index: int, now: float) -> str:
    assert uri.startswith(f"{ISSUER}/status/") and index >= 0
    return "valid"


def sd_jwt_entry(pki: Pki) -> IssuerEntry:
    return IssuerEntry("pid", (pki.issuer_ca,), "issuer.test", ISSUER, frozenset({PID_VCT}), kind="pid")


def mdoc_entry(pki: Pki, doctype: str, kind: str = "pid") -> IssuerEntry:
    return IssuerEntry("iaca", (iaca(pki),), "", "", frozenset({doctype}), kind=kind, format="mso_mdoc")


def issued(wallet_: Wallet, configs: list[str], subject: dict[str, Any]) -> dict[str, tuple[str, EcKey]]:
    offer = wallet_.admin("offers", {"credential_configuration_ids": configs, "subject": subject})
    assert offer.status_code == 201, offer.text
    wallet_.get_token(offer.json())
    made = {}
    for config in configs:
        holder = EcKey.generate()
        answer = wallet_.issue([holder], config=config)
        assert answer.status_code == 200, answer.text
        made[config] = (answer.json()["credentials"][0]["credential"], holder)
    return made


@pytest.fixture
def pid(make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki) -> Any:
    issuer = make_issuer(**pid_settings(pki))
    return issuer, issued(wallet_for(issuer), [PID_MDOC, PID_CONFIG], FULL_PID)


def test_the_pid_as_an_sd_jwt_vc_and_as_an_mdoc_gives_a_party_the_same_shape(pid: Any, pki: Pki) -> None:
    issuer, made = pid
    now = issuer.time()
    # As an SD-JWT VC: urn:eudi:pid:1, its claims by their SD-JWT VC names.
    credential, holder = made[PID_CONFIG]
    wanted = ("family_name", "given_name", "birthdate")
    shown = wallet.present(credential, holder.private, asked("dc+sd-jwt", PID_VCT, wanted), now=now)
    presented = check.authenticate(shown, nonce=NONCE, client_id=CLIENT_ID, entries=[sd_jwt_entry(pki)], now=now)
    as_sd_jwt = check.judge(presented, vct=PID_VCT, status=valid, wanted=list(wanted), now=now)
    assert as_sd_jwt.claims == {"family_name": "Silva", "given_name": "Ana Maria", "birthdate": "1990-05-17"}
    # As an mdoc: eu.europa.ec.eudi.pid.1, its elements by their mdoc names (PID Rulebook §3.1).
    credential, holder = made[PID_MDOC]
    elements = ("family_name", "given_name", "birth_date", "nationality", "place_of_birth", "portrait")
    shown = wallet.present(credential, holder.private, asked("mso_mdoc", PID_DOCTYPE, elements, PID_NS))
    presented_mdoc = mdoc.authenticate(
        shown,
        nonce=NONCE,
        client_id=CLIENT_ID,
        response_uri=RESPONSE_URI,
        thumbprint=THUMBPRINT,
        entries=[mdoc_entry(pki, PID_DOCTYPE)],
        now=now,
    )
    as_mdoc = mdoc.judge(
        presented_mdoc, doctype=PID_DOCTYPE, namespace=PID_NS, status=valid, wanted=list(elements), now=now
    )
    assert as_mdoc.claims[PID_NS]["birth_date"] == "1990-05-17" and as_mdoc.claims[PID_NS]["nationality"] == [
        "PT",
        "ES",
    ]
    assert as_mdoc.claims[PID_NS]["place_of_birth"] == {"locality": "Porto", "country": "PT"}
    assert base64.urlsafe_b64decode(as_mdoc.claims[PID_NS]["portrait"]["bytes"] + "==")[:2] == b"\xff\xd8"
    assert {as_sd_jwt.claims["family_name"], as_sd_jwt.claims["given_name"]} == {
        as_mdoc.claims[PID_NS]["family_name"],
        as_mdoc.claims[PID_NS]["given_name"],
    }
    # Neither format's credential is the other's: the SD-JWT VC is no mdoc, the mdoc no SD-JWT VC.
    with pytest.raises(check.Hint):
        mdoc.authenticate(
            made[PID_CONFIG][0],
            nonce=NONCE,
            client_id=CLIENT_ID,
            response_uri=RESPONSE_URI,
            thumbprint=THUMBPRINT,
            entries=[mdoc_entry(pki, PID_DOCTYPE)],
            now=now,
        )
    with pytest.raises(check.Hint):
        check.authenticate(shown, nonce=NONCE, client_id=CLIENT_ID, entries=[sd_jwt_entry(pki)], now=now)


def test_an_mdl_issued_by_cunho_is_read_with_its_driving_privileges(
    make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki
) -> None:
    issuer = make_issuer(**mdoc_settings(pki, published_configurations=(MDL,)))
    [(credential, holder)] = issued(wallet_for(issuer), [MDL], MDL_SUBJECT).values()
    now = issuer.time()
    elements = ("family_name", "age_over_18", "driving_privileges", "expiry_date")
    shown = wallet.present(credential, holder.private, asked("mso_mdoc", MDL_DOCTYPE, elements, MDL_NS))
    presented = mdoc.authenticate(
        shown,
        nonce=NONCE,
        client_id=CLIENT_ID,
        response_uri=RESPONSE_URI,
        thumbprint=THUMBPRINT,
        entries=[mdoc_entry(pki, MDL_DOCTYPE, "eaa")],
        now=now,
    )
    accepted = mdoc.judge(
        presented, doctype=MDL_DOCTYPE, namespace=MDL_NS, status=valid, wanted=list(elements), now=now
    )
    assert accepted.claims[MDL_NS]["family_name"] == "Silva" and accepted.claims[MDL_NS]["age_over_18"] is True
    assert accepted.claims[MDL_NS]["driving_privileges"][0]["vehicle_category_code"] == "B"
    assert accepted.claims[MDL_NS]["expiry_date"] == "2036-11-01"
    # The PID's query is not the mDL's: asked for a PID, an mDL is the wrong type.
    assert (
        pytest.raises(
            check.Refused,
            mdoc.judge,
            presented,
            doctype=PID_DOCTYPE,
            namespace=PID_NS,
            status=valid,
            wanted=["family_name"],
            now=now,
        ).value.code
        == "type"
    )
