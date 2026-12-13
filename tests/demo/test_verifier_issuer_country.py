"""An issuer is one country's, and one issuer's outage is its own (found by running cunho beside four national
set-ups, 11 to 12 December 2026: a listed provider's PID that said it was another Member State's was accepted, and
one country's unreadable status list closed a query to the holders of every other country's credentials)."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cunho_verifier import check, mdoc, wallet
from cunho_verifier.check import IssuerEntry, Presented, Refused, country_of, held_to_country
from cunho_verifier.parties import Parties, PartiesError
from tests.demo.test_verifier import VCT, Issued, issued  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier_mdoc_vectors import (
    CLIENT_ID,
    NONCE,
    PID_CONFIG,
    PID_DOCTYPE,
    PID_MDOC,
    PID_NS,
    PID_VCT,
    RESPONSE_URI,
    THUMBPRINT,
    asked,
    mdoc_entry,
    pid,  # noqa: F401 - a fixture
    sd_jwt_entry,
    valid,
)
from tests.demo.test_verifier_parties import (
    CLAIMS,
    KEY,
    against,
    answer,
    bearer,
    credential,
    issuer,
    party,
    serving,
    signer,
    write_parties,
)
from tests.engine.helpers import ISSUER, START, Pki, certificate


def named(country: str | None) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, "a signer")]
    if country:
        attributes.insert(0, x509.NameAttribute(NameOID.COUNTRY_NAME, country))
    return certificate("a signer", key, name=x509.Name(attributes))


def code(call: Any, *args: Any, **kwargs: Any) -> str:
    with pytest.raises(Refused) as caught:
        call(*args, **kwargs)
    return caught.value.code


def test_an_entry_takes_its_own_country_s_certificate_and_claim_only() -> None:
    entry = IssuerEntry("pid-pt", (), "issuer.test", ISSUER, country="PT")
    assert (country_of(named("PT")), country_of(named("pt")), country_of(named(None))) == ("PT", "PT", None)
    held_to_country(entry, named("PT"), [])
    held_to_country(entry, named("PT"), ["PT"])
    held_to_country(entry, named(None), ["PT"])  # a certificate that names no country: the claim is what is held
    assert code(held_to_country, entry, named("ES"), []) == "issuer_country"
    assert code(held_to_country, entry, named("PT"), ["EE"]) == "issuer_country"
    assert code(held_to_country, entry, named(None), ["EE"]) == "issuer_country"
    assert code(held_to_country, entry, named("PT"), ["PT", "EE"]) == "issuer_country"
    assert code(held_to_country, entry, named("PT"), [["PT"]]) == "issuer_country"  # only the text itself
    # Its jurisdiction, where one is shown, is a region of that country (ISO 3166-2: PT-03).
    held_to_country(entry, named("PT"), ["PT"], ["PT-03"])
    for region in ("EE-37", "PT", "pt-03", "PTX-03", "", 7, ["PT-03"]):
        assert code(held_to_country, entry, named("PT"), [], [region]) == "issuer_country"
    # An entry that records no country holds nothing to one.
    held_to_country(IssuerEntry("eaa", (), "issuer.test", ISSUER), named("ES"), ["EE"], ["EE-37"])


def test_a_pid_that_says_another_country_is_refused_whoever_signed_it(pki: Pki) -> None:
    """The attack: a provider the party lists (its certificate names PT) signs a PID whose issuing_country is EE."""
    entry = dataclasses.replace(sd_jwt_entry(pki), country="PT")
    status = {"status_list": {"uri": f"{ISSUER}/status/1", "idx": 3}}
    payload = {"iss": ISSUER, "vct": PID_VCT, "status": status, "family_name": "Silva", "issuing_country": "EE"}
    judged: dict[str, Any] = {"vct": PID_VCT, "status": valid, "now": float(START)}
    forged = Presented(payload, [], [pki.issuer_leaf], entry)
    assert code(check.judge, forged, wanted=["family_name"], **judged) == "issuer_country"
    assert code(check.judge, forged, wanted=["family_name", "issuing_country"], **judged) == "issuer_country"
    # The same lie told by the jurisdiction alone, the country left unsaid.
    elsewhere = {k: v for k, v in payload.items() if k != "issuing_country"} | {"issuing_jurisdiction": "EE-37"}
    assert code(check.judge, Presented(elsewhere, [], [pki.issuer_leaf], entry), wanted=["family_name"], **judged) == (
        "issuer_country"
    )
    own = Presented({**payload, "issuing_country": "PT"}, [], [pki.issuer_leaf], entry)
    accepted = check.judge(own, wanted=["family_name"], **judged)
    assert (accepted.claims, accepted.country) == ({"family_name": "Silva"}, "PT")
    # Without a country recorded, as an entry of another class may be, the claim is the credential's own affair.
    loose = Presented(payload, [], [pki.issuer_leaf], sd_jwt_entry(pki))
    assert check.judge(loose, wanted=["family_name"], **judged).country == ""


def test_a_real_pid_is_held_to_its_entry_s_country_in_both_formats(pid: Any, pki: Pki) -> None:  # noqa: F811
    issuer_, made = pid
    now = issuer_.time()
    sd_jwt, holder = made[PID_CONFIG]

    def as_sd_jwt(country: str, *wanted: str) -> Any:
        entry = dataclasses.replace(sd_jwt_entry(pki), country=country)
        shown = wallet.present(sd_jwt, holder.private, asked("dc+sd-jwt", PID_VCT, wanted), now=now)
        presented = check.authenticate(shown, nonce=NONCE, client_id=CLIENT_ID, entries=[entry], now=now)
        return check.judge(presented, vct=PID_VCT, status=valid, wanted=list(wanted), now=now)

    assert as_sd_jwt("PT", "family_name").country == "PT"
    assert as_sd_jwt("PT", "family_name", "issuing_country").claims["issuing_country"] == "PT"
    # The provider's certificate names PT: an entry that records it as another country's takes nothing from it.
    assert code(as_sd_jwt, "EE", "family_name") == "issuer_country"

    document, device = made[PID_MDOC]

    def as_mdoc(country: str, *elements: str) -> Any:
        entry = dataclasses.replace(mdoc_entry(pki, PID_DOCTYPE), country=country)
        shown = wallet.present(document, device.private, asked("mso_mdoc", PID_DOCTYPE, elements, PID_NS))
        presented = mdoc.authenticate(
            shown,
            nonce=NONCE,
            client_id=CLIENT_ID,
            response_uri=RESPONSE_URI,
            thumbprint=THUMBPRINT,
            entries=[entry],
            now=now,
        )
        return mdoc.judge(
            presented, doctype=PID_DOCTYPE, namespace=PID_NS, status=valid, wanted=list(elements), now=now
        )

    assert as_mdoc("PT", "family_name").country == "PT"
    assert as_mdoc("PT", "family_name", "issuing_country").claims[PID_NS]["issuing_country"] == "PT"
    assert code(as_mdoc, "EE", "family_name") == "issuer_country"


def test_an_mdoc_that_shows_another_country_is_refused(pid: Any, pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    """The element as the wallet shows it reaches the check, in whatever namespace: seen by what the check is given."""
    issuer_, made = pid
    document, device = made[PID_MDOC]
    seen: list[tuple[list[Any], list[Any]]] = []

    def watch(entry: IssuerEntry, leaf: x509.Certificate, shown: Any, regions: Any = ()) -> None:
        seen.append((list(shown), list(regions)))
        held_to_country(entry, leaf, shown, regions)

    monkeypatch.setattr(mdoc, "held_to_country", watch)
    entry = dataclasses.replace(mdoc_entry(pki, PID_DOCTYPE), country="PT")
    for elements in (("family_name",), ("family_name", "issuing_country")):  # (FULL_PID names no jurisdiction)
        shown = wallet.present(document, device.private, asked("mso_mdoc", PID_DOCTYPE, elements, PID_NS))
        presented = mdoc.authenticate(
            shown,
            nonce=NONCE,
            client_id=CLIENT_ID,
            response_uri=RESPONSE_URI,
            thumbprint=THUMBPRINT,
            entries=[entry],
            now=issuer_.time(),
        )
        mdoc.judge(
            presented, doctype=PID_DOCTYPE, namespace=PID_NS, status=valid, wanted=list(elements), now=issuer_.time()
        )
    assert seen == [([], []), (["PT"], [])]
    # And the sample an operator files is read the same way.
    assert mdoc.check_sample(entry, document, issuer_.time(), False) is None
    wrong = mdoc.check_sample(dataclasses.replace(entry, country="EE"), document, issuer_.time(), False)
    assert wrong is not None and "names the country PT, not the entry's (EE)" in wrong


def test_a_pid_entry_says_its_country_or_does_not_load(pki: Pki, tmp_path: Path) -> None:
    typed = [{"format": "dc+sd-jwt", "type": VCT, "path": [claim]} for claim in CLAIMS]  # as a PID's claims are

    def load(**entry: Any) -> Parties:
        folder = tmp_path / f"conf{len(list(tmp_path.iterdir()))}"
        made = party("cantina", KEY, issuers=[issuer(**entry)], registered=typed)
        return Parties(write_parties(folder, pki, made))

    with pytest.raises(PartiesError, match="country must say which country's PID provider this is"):
        load(**{"class": "pid"})
    for wrong in ("pt", "PRT", "P1", 7, ["PT"], ""):
        with pytest.raises(PartiesError, match="country"):
            load(**{"class": "pid", "country": wrong})
    # The sample's signing certificate names PT (the test provider's): an entry that says ES is found at the load.
    with pytest.raises(PartiesError, match=r"names the country PT, not the entry's \(ES\)"):
        load(**{"class": "pid", "country": "ES"})
    held = load(**{"class": "pid", "country": "PT"}).current()["cantina"].issuers["universidade"]
    assert (held.kind, held.country) == ("pid", "PT")
    # Any other class may record its country too, and is then held to it; without one it loads as before.
    assert load(country="PT").current()["cantina"].issuers["universidade"].country == "PT"
    assert load().current()["cantina"].issuers["universidade"].country == ""


def test_a_sample_that_shows_another_country_stops_the_load(pki: Pki) -> None:
    key = serialization.load_pem_private_key((pki.root / "signing.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    from tests.demo.test_verifier import es256
    from tests.demo.test_verifier_parties import x5c_of

    header = {"typ": "dc+sd-jwt", "alg": "ES256", "x5c": x5c_of(pki.issuer_leaf)}
    entry = IssuerEntry("pid", (pki.issuer_ca,), "issuer.test", ISSUER, frozenset({PID_VCT}), kind="pid", country="PT")
    own = es256(key, header, {"iss": ISSUER, "vct": PID_VCT, "issuing_country": "PT"}) + "~"
    other = es256(key, header, {"iss": ISSUER, "vct": PID_VCT, "issuing_country": "EE"}) + "~"
    assert check.check_sample(entry, own, float(START), False) is None
    wrong = check.check_sample(entry, other, float(START), False)
    assert wrong is not None and wrong.startswith("the sample's issuing_country is not the entry's country (PT)")
    # A test issuer recorded as writing any country: the same sample loads.
    assert check.check_sample(dataclasses.replace(entry, any_country_claim=True), other, float(START), False) is None


def test_a_verdict_says_which_country_s_issuer_signed(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_parties(tmp_path / "conf", pki, party("cantina", KEY, issuers=[issuer(country="PT")]))
    client = serving(tmp_path, path, issuer_runs=True)
    with against(issued, monkeypatch, client):
        made = client.post("/v1/parties/cantina/requests", json={"query": "student-card"}, headers=bearer(KEY)).json()
        answer(client, issued, made["link"])
        verdict = client.get(f"/v1/parties/cantina/requests/{made['id']}", headers=bearer(KEY)).json()
    assert (verdict["state"], verdict["issuer_id"], verdict["issuer_country"]) == ("accepted", "universidade", "PT")


def test_one_issuer_s_unreadable_list_closes_nothing_to_the_others(
    issued: Issued,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two issuers under one query, and the list of one cannot be read: the query stays open, the other issuer's
    card is accepted, the party is told which issuer waits, and a query that has only the unreadable one is closed."""
    folder = tmp_path / "conf"
    other, other_key = signer(pki, san=[x509.DNSName("another.test")])
    elsewhere = issuer(id="outra", anchors="other.pem", name="another.test", iss="https://another.test")
    elsewhere["sample"] = "other.txt"
    elsewhere["status"] = {"lists": ["https://another.test/status/1"], "one_key": True, "max_issued_age": 86400}
    query = party("cantina", KEY)["queries"]["student-card"]
    both = party(
        "cantina",
        KEY,
        issuers=[issuer(), elsewhere],
        queries={
            "student-card": query,
            "only-other": query | {"issuers": ["outra"]},
            "either": query | {"issuers": ["outra", "universidade"]},
        },
    )
    folder.mkdir()
    (folder / "other.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    (folder / "other.txt").write_text(credential(other, other_key, "https://another.test"))
    path = write_parties(folder, pki, both)
    # Nothing serves https://another.test/status/1: that issuer's status host is down.
    client = serving(tmp_path, path)
    told = client.get("/v1/parties/cantina", headers=bearer(KEY)).json()
    assert told["ready"] == {"student-card": True, "only-other": False, "either": True}
    assert told["issuers_waiting"] == {"student-card": [], "only-other": ["outra"], "either": ["outra"]}
    start = {"headers": bearer(KEY)}
    closed = client.post("/v1/parties/cantina/requests", json={"query": "only-other"}, **start)
    assert (closed.status_code, closed.json()) == (503, {"detail": "not_ready"})
    with against(issued, monkeypatch):
        client.app.state.statuses.refresh()  # type: ignore[attr-defined]  # (the lists again, on the issuer's clock)
        made = client.post("/v1/parties/cantina/requests", json={"query": "either"}, **start)
        assert made.status_code == 201, made.text
        answer(client, issued, made.json()["link"])
        verdict = client.get(f"/v1/parties/cantina/requests/{made.json()['id']}", headers=bearer(KEY)).json()
    assert (verdict["state"], verdict["issuer_id"]) == ("accepted", "universidade")


def test_a_test_issuer_that_writes_any_country_is_recorded_so_and_still_held_to_its_certificate(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The EU reference issuer signs as UT and writes the country its tester typed. An entry may say so
    (country_claim: any): the claim is then free, the certificate still the entry's country's, and every load warns."""
    loose = IssuerEntry("reference", (), "issuer.test", ISSUER, country="PT", any_country_claim=True)
    held_to_country(loose, named("PT"), ["GR"], ["GR-A"])
    held_to_country(loose, named(None), ["FC"])
    assert code(held_to_country, loose, named("ES"), ["PT"]) == "issuer_country", "the certificate is not free"
    typed = [{"format": "dc+sd-jwt", "type": VCT, "path": [claim]} for claim in CLAIMS]

    def load(**entry: Any) -> Parties:
        folder = tmp_path / f"conf{len(list(tmp_path.iterdir()))}"
        made = party("cantina", KEY, issuers=[issuer(**entry)], registered=typed)
        return Parties(write_parties(folder, pki, made))

    capsys.readouterr()
    held = load(**{"class": "pid", "country": "PT", "country_claim": "any"}).current()["cantina"]
    assert held.issuers["universidade"].any_country_claim and held.issuers["universidade"].country == "PT"
    assert "country_claim is any" in capsys.readouterr().err
    assert not load(country="PT").current()["cantina"].issuers["universidade"].any_country_claim
    for wrong in (
        {"country_claim": "any"},
        {"country": "PT", "country_claim": "all"},
        {"country": "PT", "country_claim": True},
    ):
        with pytest.raises(PartiesError, match="country_claim"):
            load(**wrong).current()


def test_a_pid_provider_s_document_signer_purpose_makes_a_document_signer_and_never_a_list_signer() -> None:
    """id-eudi-iso-pid-kp-DS (PID Rulebook, ARF 1.4.0 Annex 3.1 §3.2.1), which the EU reference issuer's PID
    document signers carry alone, critical: taken as id-mdl-kp-mdlDS is, with no other purpose beside it."""

    def signer(*purposes: str) -> x509.Certificate:
        key = ec.generate_private_key(ec.SECP256R1())
        usage = x509.ExtendedKeyUsage([x509.ObjectIdentifier(purpose) for purpose in purposes])
        return certificate("a document signer", key, annex_b=True, extensions=[(usage, True)])

    entry = IssuerEntry("iaca", (), "", "", frozenset({"eu.europa.ec.eudi.pid.1"}), format="mso_mdoc")
    server_auth = "1.3.6.1.5.5.7.3.1"
    assert mdoc.EUDI_PID_DS == "1.3.130.2.0.0.1.2"
    for purposes, taken in (
        ((mdoc.EUDI_PID_DS,), True),
        ((mdoc.MDOC_DS,), True),
        ((mdoc.MDOC_DS, mdoc.EUDI_PID_DS), True),
        ((mdoc.EUDI_PID_DS, mdoc.ISO_23220_DS), True),
        ((mdoc.ISO_23220_DS,), False),
        ((server_auth,), False),
        ((mdoc.EUDI_PID_DS, server_auth), False),
    ):
        assert mdoc.document_signer(signer(*purposes), entry) is taken, purposes
    listed = dataclasses.replace(entry, eku=frozenset({server_auth}))
    assert mdoc.document_signer(signer(mdoc.EUDI_PID_DS, server_auth), listed)
    assert not mdoc.document_signer(signer(server_auth), listed), "an entry's eku allows a purpose, and makes no signer"
    # Whoever signs documents signs no status list of an mdoc entry.
    assert mdoc.signer_purpose(signer(mdoc.EUDI_PID_DS)) and mdoc.signer_purpose(signer(mdoc.MDOC_DS))
    assert not mdoc.signer_purpose(signer(server_auth))
