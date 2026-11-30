"""Claims by path for both formats (src/cunho_verifier/paths.py): what a party file may write, what a party may ask
by its registered list, and the shape a verdict's claims keep. A name is a one-element path, so every party file
written before paths reads as it did."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cunho.service import Issuer
from cunho_verifier import check, mdoc, paths, wallet
from cunho_verifier.check import IssuerEntry, Presented, Refused, check_rules
from cunho_verifier.parties import Parties, PartiesError
from tests.demo.test_verifier_mdoc import DOCTYPE, Held
from tests.demo.test_verifier_mdoc_service import authority, bank, conf, held, mdoc_query, with_entry  # noqa: F401
from tests.demo.test_verifier_mdoc_vectors import (
    CLIENT_ID,
    NONCE,
    PID_VCT,
    RESPONSE_URI,
    THUMBPRINT,
    asked,
    issued,
    sd_jwt_entry,
)
from tests.demo.test_verifier_mdoc_vectors import pid as pid_fixture  # noqa: F401 - a fixture
from tests.engine.helpers import PID_CONFIG, Pki, Wallet
from tests.engine.test_mdoc import IBAN_NS, PHOTO, PHOTO_NS, PHOTO_SUBJECT, iaca, mdoc_settings

EAA_NS = "org.iso.23220.1"
PHOTO_DOCTYPE = "org.iso.23220.2.photoid.1"
pid = pid_fixture


def valid(presented: Presented, uri: str, index: int, now: float) -> str:
    return "valid"


def test_a_path_is_read_as_dcql_writes_it_and_a_name_is_a_one_element_path() -> None:
    assert paths.read("student_status", "dc+sd-jwt") == ("student_status",)
    assert paths.read(["address", "locality"], "dc+sd-jwt") == ("address", "locality")
    assert paths.read(["degrees", None, "type"], "dc+sd-jwt") == ("degrees", None, "type")
    assert paths.read(["nationalities", 0], "dc+sd-jwt") == ("nationalities", 0)
    assert paths.read(["eu.europa.ec.eudi.pid.1", "age_over_18"], "mso_mdoc") == (
        "eu.europa.ec.eudi.pid.1",
        "age_over_18",
    )
    assert paths.read("age_over_18", "mso_mdoc", "eu.europa.ec.eudi.pid.1") == (
        "eu.europa.ec.eudi.pid.1",
        "age_over_18",
    )
    for value, fmt in (
        ([], "dc+sd-jwt"),
        ([0, "x"], "dc+sd-jwt"),  # a path begins with a name
        (["x", -1], "dc+sd-jwt"),
        (["x", True], "dc+sd-jwt"),
        (["x", 1.5], "dc+sd-jwt"),
        (["a b"], "dc+sd-jwt"),
        (["x"] * 9, "dc+sd-jwt"),
        (["ns"], "mso_mdoc"),  # an mdoc path is two names (OpenID4VP 1.0 §7.2.1)
        (["ns", "el", "more"], "mso_mdoc"),
        (["ns", None], "mso_mdoc"),
        ("age_over_18", "mso_mdoc"),  # a name needs the query's namespace
    ):
        with pytest.raises(paths.PathError):
            paths.read(value, fmt)


def test_a_verdict_keeps_the_structure_its_paths_select() -> None:
    claims = {
        "given_name": "Ana",
        "address": {"locality": "Porto", "country": "PT", "street": "Rua"},
        "nationalities": ["PT", "ES"],
        "degrees": [{"type": "BSc", "year": 2010}, {"type": "MSc", "year": 2012}],
    }
    assert paths.reduced(claims, [("given_name",)]) == {"given_name": "Ana"}
    assert paths.reduced(claims, [("address", "locality"), ("address", "country")]) == {
        "address": {"locality": "Porto", "country": "PT"}
    }
    assert paths.reduced(claims, [("nationalities", None)]) == {"nationalities": ["PT", "ES"]}
    assert paths.reduced(claims, [("nationalities", 1)]) == {"nationalities": ["ES"]}
    assert paths.reduced(claims, [("degrees", None, "type"), ("degrees", 1, "year")]) == {
        "degrees": [{"type": "BSc"}, {"type": "MSc", "year": 2012}]
    }
    with pytest.raises(KeyError, match="address/region"):
        paths.reduced(claims, [("address", "region")])
    with pytest.raises(KeyError):
        paths.reduced(claims, [("nationalities", 5)])


def test_a_rule_reads_a_path_and_names_it_never_its_value() -> None:
    claims = {"address": {"country": "PT"}, "valid_until": "2099-01-01"}
    check_rules(claims, [(("address", "country"), "PT")], [("valid_until",)], check.dt.date(2026, 11, 25))
    check_rules({"student_status": "Ativo"}, {"student_status": "Ativo"}, (), check.dt.date(2026, 11, 25))
    with pytest.raises(Refused) as caught:
        check_rules(claims, [(("address", "country"), "ES")], [], check.dt.date(2026, 11, 25))
    assert caught.value.claim == "address/country"


def test_registered_is_read_in_both_forms() -> None:
    legacy = paths.registered("family_name")
    typed = paths.registered(
        {"format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1", "path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}
    )
    # A name registered in the old form: the top-level claim of any SD-JWT VC, the element of any mdoc namespace.
    assert paths.allowed([legacy], "dc+sd-jwt", PID_VCT, ("family_name",))
    assert not paths.allowed([legacy], "dc+sd-jwt", PID_VCT, ("address", "family_name"))
    assert paths.allowed([legacy], "mso_mdoc", "org.iso.18013.5.1.mDL", ("org.iso.18013.5.1", "family_name"))
    # A typed entry: that format, that type, that path, and nothing else.
    assert paths.allowed([typed], "mso_mdoc", "eu.europa.ec.eudi.pid.1", ("eu.europa.ec.eudi.pid.1", "age_over_18"))
    assert not paths.allowed([typed], "mso_mdoc", "org.iso.18013.5.1.mDL", ("eu.europa.ec.eudi.pid.1", "age_over_18"))
    assert not paths.allowed([typed], "dc+sd-jwt", "eu.europa.ec.eudi.pid.1", ("age_over_18",))
    for wrong in ({"format": "jwt_vc", "type": "x", "path": ["a"]}, {"format": "dc+sd-jwt", "path": ["a"]}, 7):
        with pytest.raises(paths.PathError):
            paths.registered(wrong)


def test_the_pid_as_sd_jwt_is_asked_by_nested_paths(pid: Any, pki: Pki) -> None:
    """A PID's place_of_birth and nationalities, by path into the SD-JWT VC: the simulated wallet shows what the
    paths enter, and the verdict keeps their structure."""
    issuer, made = pid
    now = issuer.time()
    credential, holder = made[PID_CONFIG]
    want = [("place_of_birth", "locality"), ("nationalities", None), ("family_name",)]
    ask = asked("dc+sd-jwt", PID_VCT, tuple(paths.label(p) for p in want))
    ask = wallet.Asked(**{**ask.__dict__, "paths": tuple(want)})
    shown = wallet.present(credential, holder.private, ask, now=now)
    presented = check.authenticate(shown, nonce=NONCE, client_id=CLIENT_ID, entries=[sd_jwt_entry(pki)], now=now)
    accepted = check.judge(presented, vct=PID_VCT, status=valid, wanted=want, now=now)
    assert accepted.claims == {
        "place_of_birth": {"locality": "Porto"},
        "nationalities": ["PT", "ES"],
        "family_name": "Silva",
    }
    with pytest.raises(Refused) as caught:
        check.judge(presented, vct=PID_VCT, status=valid, wanted=[("place_of_birth", "region")], now=now)
    assert caught.value.code == "claims"


@pytest.fixture
def photo(make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki) -> Any:
    issuer = make_issuer(**mdoc_settings(pki, published_configurations=(PHOTO,)))
    [(credential, holder)] = issued(wallet_for(issuer), [PHOTO], PHOTO_SUBJECT).values()
    return issuer, credential, holder


def test_two_elements_of_one_name_in_two_namespaces_never_meet(photo: Any, pki: Pki) -> None:
    """The photo ID carries issuing_authority_unicode in its own namespace and in ISO/IEC 23220-1's: a query asks
    both, from one mdoc, and the verdict keeps each under its namespace."""
    issuer, credential, holder = photo
    now = issuer.time()
    want = [(PHOTO_NS, "issuing_authority_unicode"), (EAA_NS, "issuing_authority_unicode"), (PHOTO_NS, "age_over_18")]
    ask = asked("mso_mdoc", PHOTO_DOCTYPE, tuple(paths.label(p) for p in want), PHOTO_NS)
    ask = wallet.Asked(**{**ask.__dict__, "paths": tuple(want)})
    shown = wallet.present(credential, holder.private, ask)
    entry = IssuerEntry("iaca", (iaca(pki),), "", "", frozenset({PHOTO_DOCTYPE}), format="mso_mdoc")
    presented = mdoc.authenticate(
        shown,
        nonce=NONCE,
        client_id=CLIENT_ID,
        response_uri=RESPONSE_URI,
        thumbprint=THUMBPRINT,
        entries=[entry],
        now=now,
    )
    accepted = mdoc.judge(presented, doctype=PHOTO_DOCTYPE, status=valid, wanted=want, now=now)
    assert accepted.claims[PHOTO_NS] == {"issuing_authority_unicode": "Autoridade de Teste", "age_over_18": True}
    assert set(accepted.claims) == {PHOTO_NS, EAA_NS} and accepted.claims[EAA_NS]["issuing_authority_unicode"]


def test_a_party_file_asks_by_paths_and_registers_them_typed(
    held: Held,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    typed = [
        {"format": "mso_mdoc", "type": DOCTYPE, "path": [IBAN_NS, "iban"]},
        "student_status",
        "institution",
        "valid_until",
    ]
    query = mdoc_query(claims=[[IBAN_NS, "iban"], [EAA_NS, "document_number"]], namespace=IBAN_NS)
    query.pop("namespace")
    party = bank(registered=[*typed, "document_number"], queries={**bank()["queries"], "iban": query})
    loaded = Parties(conf(tmp_path / "typed", pki, held, party)).current()["banco"]
    assert loaded.queries["iban"].claims == ((IBAN_NS, "iban"), (EAA_NS, "document_number"))
    cases: list[tuple[dict[str, Any], str]] = [
        ({"registered": typed}, "did not register: org.iso.23220.1/document_number"),
        ({"queries": {**bank()["queries"], "iban": query | {"claims": ["iban"]}}}, "needs a namespace"),
        ({"queries": {**bank()["queries"], "iban": query | {"claims": [[IBAN_NS]]}}}, "two names"),
        (
            {"queries": {**bank()["queries"], "iban": query | {"dates": [[IBAN_NS, "iban"], [IBAN_NS, "iban"]]}}},
            "twice",
        ),
    ]
    for number, (changed, said) in enumerate(cases):
        with pytest.raises(PartiesError, match=said):
            Parties(conf(tmp_path / f"wrong-{number}", pki, held, party | changed))
    # An SD-JWT query by nested path, and a rule on it; a rule on a path into an array is refused.
    card = bank()["queries"]["student-card"]
    nested = card | {
        "claims": ["student_status", ["address", "locality"]],
        "equal": [{"path": ["address", "locality"], "value": "Porto"}],
        "dates": [],
    }
    registered = [
        "student_status",
        {"format": "dc+sd-jwt", "type": card["vct"], "path": ["address", "locality"]},
        "iban",
        "currency",
    ]
    loaded = Parties(
        conf(
            tmp_path / "nested",
            pki,
            held,
            bank(registered=registered, queries={**bank()["queries"], "student-card": nested}),
        )
    ).current()["banco"]
    assert loaded.queries["student-card"].equal == ((("address", "locality"), "Porto"),)
    into_array = card | {"claims": ["student_status", ["degrees", None]], "dates": [["degrees", None]], "equal": {}}
    with pytest.raises(PartiesError, match="paths into arrays"):
        registered_all = [
            "student_status",
            {"format": "dc+sd-jwt", "type": card["vct"], "path": ["degrees", None]},
            "iban",
            "currency",
        ]
        Parties(
            conf(
                tmp_path / "array",
                pki,
                held,
                bank(registered=registered_all, queries={**bank()["queries"], "student-card": into_array}),
            )
        )


def test_a_flat_party_file_reads_as_it_did(
    held: Held,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """Names everywhere (claims, equal, dates, till_display, registered): each is the one-element path, and the
    party API describes them by name, as before paths."""
    loaded = Parties(conf(tmp_path / "flat", pki, held, with_entry())).current()["banco"]
    query = loaded.queries["student-card"]
    assert query.claims == (("student_status",), ("institution",), ("valid_until",))
    assert query.equal == ((("student_status",), "Ativo"),) and query.dates == (("valid_until",),)
    assert [paths.written(claim) for claim in query.claims] == ["student_status", "institution", "valid_until"]
