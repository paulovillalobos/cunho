"""A PID provider issues its own country's PID only, and in production never offers one by pre-authorized code
without a transaction code (found by attacking our own issuer on 12 December 2026: a provider configured as
Portugal issued a PID that said EE, and a second wallet that had only read an offer's link was issued the PID)."""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from cunho.service import Issuer, Signers
from cunho.settings import Settings
from cunho.signer import FileSigner

from .codewallet import CodeWallet
from .helpers import (
    PID_CONFIG,
    PID_SUBJECT,
    Clock,
    Pki,
    Wallet,
    access_signer,
    certificate,
    mdoc_signer,
    production_kwargs,
    raised_by,
    refused_by,
)
from .test_authorize import login_state_of, report

OTHER = {**{k: v for k, v in PID_SUBJECT.items() if k != "issuing_jurisdiction"}, "issuing_country": "EE"}


def _offer(wallet: Wallet, subject: dict[str, Any], **more: Any) -> Callable[[], Any]:
    body = {"credential_configuration_ids": [PID_CONFIG], "subject": subject, **more}
    return lambda: wallet.admin("offers", body)


@pytest.mark.covers("PID.VALUES.ISSUING_COUNTRY_ALPHA2")
def test_a_provider_offers_no_pid_of_another_country(wallet: Wallet) -> None:
    """The test provider's signing certificate names PT: a PID that says EE is refused, and its own is offered."""
    refused = refused_by(
        _offer(wallet, OTHER), "PID.VALUES.ISSUING_COUNTRY_ALPHA2", "this provider's signing certificate names PT"
    )
    assert refused.status_code == 400 and refused.json()["error"] == "invalid_request"
    assert _offer(wallet, PID_SUBJECT)().status_code == 201


@pytest.mark.covers("PID.VALUES.ISSUING_COUNTRY_ALPHA2")
def test_a_login_result_brings_no_pid_of_another_country(code_wallet: CodeWallet, code_issuer: Issuer) -> None:
    """The authorization code flow's subject enters at the login result: the operator's login service reports a
    person whose PID says another country, and the login is not taken; the same login then takes the provider's own."""
    login_state = login_state_of(code_wallet, code_issuer)
    refused = refused_by(
        lambda: report(code_wallet, login_state, {"subject": OTHER, "loa": "high"}),
        "PID.VALUES.ISSUING_COUNTRY_ALPHA2",
        "this provider's signing certificate names PT",
    )
    assert refused.status_code == 400
    assert report(code_wallet, login_state, {"subject": PID_SUBJECT, "loa": "high"}).status_code == 200


@pytest.mark.covers("PID.VALUES.ISSUING_COUNTRY_ALPHA2")
def test_the_country_is_the_signing_certificate_s(issuer: Issuer) -> None:
    from cunho import service

    assert service._country_of(issuer.signers.credentials) == "PT"
    raised_by(
        lambda: issuer._own_country(issuer.configs.all[PID_CONFIG], OTHER),
        "PID.VALUES.ISSUING_COUNTRY_ALPHA2",
        "issues the PID of its own country only",
    )
    issuer._own_country(issuer.configs.all[PID_CONFIG], PID_SUBJECT)


def test_a_certificate_that_names_no_country_holds_nothing_and_says_so(
    pki: Pki, make_issuer: Callable[..., Issuer], caplog: pytest.LogCaptureFixture
) -> None:
    """With no countryName in the signing certificate there is nothing to compare with: the subject is taken as it
    is given, and the log says so once."""
    key = ec.generate_private_key(ec.SECP256R1())
    nameless = FileSigner(key, [certificate("A signer with no country", key, san=["issuer.test"])])
    issuer = make_issuer()
    issuer.signers = Signers(nameless, issuer.signers.status, issuer.signers.access, issuer.signers.mdoc)
    with caplog.at_level(logging.WARNING, logger="cunho"):
        issuer._own_country(issuer.configs.all[PID_CONFIG], OTHER)
        issuer._own_country(issuer.configs.all[PID_CONFIG], OTHER)
    said = [r for r in caplog.records if "names no single country" in r.getMessage()]
    assert len(said) == 1


def test_an_attestation_that_is_no_pid_is_not_held_to_the_country(issuer: Issuer) -> None:
    other = next(c for c in issuer.configs.all.values() if not c.get("vct", "").startswith("urn:eudi:pid"))
    issuer._own_country({**other, "doctype": "org.example.other"}, {"issuing_country": "EE"})


def _production(pki: Pki, folder: Path, clock: Clock) -> Issuer:
    anchors = pki.root / "issuer-root.pem"
    signers = Signers(
        FileSigner.from_files(pki.root / "signing.key", pki.root / "signing.pem", anchors),
        FileSigner.from_files(pki.root / "status.key", pki.root / "status.pem", anchors),
        access_signer(pki),
        mdoc_signer(pki),
    )
    (folder / "m.key").write_bytes(b"k" * 32)
    (folder / "m.key").chmod(0o600)
    return Issuer(Settings(**production_kwargs(pki, folder)), signers=signers, clock=clock)


@pytest.mark.covers("ISS.SUBJECT.ENTITLEMENT")
def test_production_offers_no_pid_by_pre_authorized_code_without_a_transaction_code(
    pki: Pki, tmp_path: Path, clock: Clock
) -> None:
    """Whoever reads a pre-authorized offer first is issued the credential: for a PID production asks for the
    transaction code, and takes the same offer with one."""
    issuer = _production(pki, tmp_path, clock)
    ids = [c for c in issuer.configs.published if "pid" in c]
    body = {"credential_configuration_ids": ids, "subject": PID_SUBJECT}
    raised_by(
        lambda: issuer.create_offer(body, "admin"),
        "ISS.SUBJECT.ENTITLEMENT",
        "a pre-authorized PID offer needs a transaction code",
    )
    offered = issuer.create_offer({**body, "tx_code_length": 6}, "admin")
    assert len(offered["tx_code"]) == 6
    # A code that five tries could find once in two thousand is little better than none.
    for short in (4, 5):
        raised_by(
            functools.partial(issuer.create_offer, {**body, "tx_code_length": short}, "admin"),
            "ISS.SUBJECT.ENTITLEMENT",
            "no more than 1 chance in 100,000 of guessing it: with 5 attempts (tx_code_max_attempts), a tx_code_length "
            "of at least 6",
        )


def test_the_digits_a_pid_s_code_needs_follow_the_attempts_an_offer_gives() -> None:
    from cunho.service import pid_tx_code_length

    assert [pid_tx_code_length(n) for n in (1, 5, 10, 11, 100, 1000)] == [5, 6, 6, 7, 7, 8]
    for attempts in (1, 3, 5, 10, 50, 10_000):
        length = pid_tx_code_length(attempts)
        assert attempts * 100_000 <= 10**length and (length == 4 or attempts * 100_000 > 10 ** (length - 1))


def test_a_development_run_offers_it_and_says_once_that_production_would_not(
    wallet: Wallet, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="cunho"):
        assert _offer(wallet, PID_SUBJECT)().status_code == 201
        assert _offer(wallet, PID_SUBJECT)().status_code == 201
        assert _offer(wallet, PID_SUBJECT, tx_code_length=6)().status_code == 201
    said = [r for r in caplog.records if "without a transaction code" in r.getMessage()]
    assert len(said) == 1
