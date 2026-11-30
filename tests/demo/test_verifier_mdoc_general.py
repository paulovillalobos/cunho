"""What makes the verifier a general one, beyond the mdoc checks: the value types a query declares, the Annex B
warnings apply prints for an mdoc issuer, the status lists' own roots in the operator's views, and the CBOR
reader fuzzed: whatever bytes arrive, it reads them or says CborError, in bounded time, and an mdoc presentation
made of them is never accepted."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cunho.jose import b64u
from cunho_verifier import applied, mdoc, paths
from cunho_verifier.check import Hint, Refused
from cunho_verifier.parties import Parties, PartiesError
from tests.demo.test_verifier_mdoc import (
    CLIENT_ID,
    DOCTYPE,
    NONCE,
    RESPONSE_URI,
    THUMBPRINT,
    Held,
    entry,
    held,  # noqa: F401 - a fixture
    valid,
    verdict,
)
from tests.demo.test_verifier_mdoc_service import authority, bank, conf, mdoc_query  # noqa: F401
from tests.demo.test_verifier_mdoc_service import held as service_held  # noqa: F401 - a fixture
from tests.engine.helpers import Pki
from tests.engine.test_mdoc import IBAN_NS


def test_a_declared_value_type_is_held_in_the_credentials_own_encoding(held: Held, pki: Pki) -> None:  # noqa: F811
    """A query may declare what a claim's value is (value_types). For an mdoc it is checked in the CBOR: a
    full-date is tag 1004 (the IBAN's date_of_birth), not text that looks like one."""
    asked = [(IBAN_NS, "date_of_birth"), (IBAN_NS, "payment_possibility")]
    shown = held.present(wanted={IBAN_NS: ["date_of_birth", "payment_possibility"]})
    fine = [((IBAN_NS, "date_of_birth"), "full-date"), ((IBAN_NS, "payment_possibility"), "bool")]
    assert verdict(held, pki, shown, wanted=asked)  # (no type declared)
    presented = mdoc.authenticate(
        shown, nonce=NONCE, client_id=CLIENT_ID, response_uri=RESPONSE_URI, thumbprint=THUMBPRINT,
        entries=[entry(pki)], now=held.now(),
    )  # fmt: skip
    judged = mdoc.judge(presented, doctype=DOCTYPE, status=valid, wanted=asked, now=held.now(), value_types=fine)
    assert judged.claims[IBAN_NS]["date_of_birth"] == "1990-07-04"
    for kind in ("string", "tdate", "bytes", "uint"):
        with pytest.raises(Refused) as caught:
            mdoc.judge(
                presented, doctype=DOCTYPE, status=valid, wanted=asked, now=held.now(),
                value_types=[((IBAN_NS, "date_of_birth"), kind)],
            )  # fmt: skip
        assert caught.value.code == "disclosure"


def test_the_value_types_read_both_encodings() -> None:
    assert paths.fits("full-date", mdoc.Tag(1004, "1990-07-04"), "mso_mdoc")
    assert not paths.fits("full-date", "1990-07-04", "mso_mdoc")
    assert paths.fits("full-date", "1990-07-04", "dc+sd-jwt")
    assert not paths.fits("full-date", "4 July 1990", "dc+sd-jwt")
    assert paths.fits("tdate", "2026-11-25T10:00:00Z", "dc+sd-jwt") and paths.fits("uint", 3, "dc+sd-jwt")
    assert not paths.fits("uint", -3, "dc+sd-jwt") and not paths.fits("int", True, "dc+sd-jwt")
    assert not paths.fits("bytes", "AAAA", "dc+sd-jwt") and paths.fits("bytes", b"\xff", "mso_mdoc")


def test_value_types_in_a_party_file(service_held: Held, pki: Pki, tmp_path: Path) -> None:  # noqa: F811
    typed = mdoc_query(value_types={"iban": "string", "currency": "string"})
    loaded = Parties(conf(tmp_path / "ok", pki, service_held, bank(queries={**bank()["queries"], "iban": typed})))
    assert loaded.current()["banco"].queries["iban"].value_types == (
        ((IBAN_NS, "iban"), "string"),
        ((IBAN_NS, "currency"), "string"),
    )
    card = bank()["queries"]["student-card"]
    for number, (query_id, query, said) in enumerate(
        [
            ("iban", mdoc_query(value_types={"iban": "text"}), "a type is one of"),
            ("iban", mdoc_query(value_types={"bic": "string"}), "does not ask for"),
            ("student-card", card | {"value_types": {"student_status": "bytes"}}, "bytes for an mdoc only"),
        ]
    ):
        with pytest.raises(PartiesError, match=said):
            Parties(
                conf(
                    tmp_path / f"wrong-{number}",
                    pki,
                    service_held,
                    bank(queries={**bank()["queries"], query_id: query}),
                )
            )


def test_apply_warns_of_what_annex_b_asks_and_still_loads(
    service_held: Held,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """The tests' own IACA has no issuerAltName and its document signer names its CRL: what Annex B asks that the
    IACA lacks is printed for the operator, and the entry loads all the same."""
    Parties(conf(tmp_path / "warned", pki, service_held, bank()))
    said = capfd.readouterr().err
    assert "verifier: warning: parties[0].issuers[1]: ISO/IEC 18013-5 Table B.1 (IACA)" in said


def test_the_status_lists_own_root_is_shown_beside_the_iaca(pki: Pki) -> None:
    pem = pki.issuer_ca.public_bytes(serialization.Encoding.PEM).decode()
    set_ = {
        "parties": {
            "banco": {
                "file": {
                    "issuers": [
                        {"id": "iaca", "format": "mso_mdoc", "anchors": "iaca.pem", "status": {"anchors": "lists.pem"}}
                    ]
                },
                "files": {"iaca.pem": pem, "lists.pem": pem},
            }
        }
    }
    lines = applied.roots_of(set_)
    assert [line.split(":")[0] for line in lines] == ["root banco/iaca (IACA)", "root banco/iaca (status lists)"]


@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.binary(max_size=512))
def test_the_reader_takes_any_bytes_and_reads_them_or_refuses_them(data: bytes) -> None:
    started = time.monotonic()
    try:
        value = mdoc.read(data)
    except mdoc.CborError:
        pass
    else:
        assert mdoc.read(mdoc.encode(value)) == value or data != mdoc.encode(value)
    assert time.monotonic() - started < 0.5


cbor_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2**64) + 1, 2**64 - 1) | st.binary(max_size=40) | st.text(max_size=20),
    lambda inner: (
        st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=8) | st.integers(-50, 50), inner, max_size=5)
    ),
    max_leaves=30,
)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(cbor_values)
def test_what_the_writer_writes_the_reader_reads_back(value: Any) -> None:
    """Every well-formed item in preferred serialisation reads back to itself: the reader refuses only what it is
    meant to refuse."""
    assert mdoc.read(mdoc.encode(value)) == value


@settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.one_of(st.binary(max_size=600).map(b64u), cbor_values.map(lambda value: b64u(mdoc.encode(value)))))
def test_no_bytes_make_an_mdoc_presentation_anything_but_a_hint(pki: Pki, presentation: str) -> None:
    with pytest.raises(Hint):
        mdoc.authenticate(
            presentation, nonce=NONCE, client_id=CLIENT_ID, response_uri=RESPONSE_URI, thumbprint=THUMBPRINT,
            entries=[entry(pki)], now=1_793_754_000.0,
        )  # fmt: skip
