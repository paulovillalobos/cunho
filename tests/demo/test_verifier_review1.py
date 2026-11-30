"""The first independent review of the mdoc and general-verifier change:
each of its lows and informational points, and the tests it found missing."""

from __future__ import annotations

import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import cunho_verifier.app as module
from cunho_verifier import check, mdoc, paths
from cunho_verifier.check import Hint
from cunho_verifier.parties import Parties, PartiesError
from cunho_verifier.status import StatusError, open_cwt
from tests.demo.test_verifier import Issued, issued, refused  # noqa: F401 - issued: a fixture
from tests.demo.test_verifier import check as sd_check
from tests.demo.test_verifier_mdoc import DOCTYPE, Held
from tests.demo.test_verifier_mdoc_cwt import URI, cwt, entry
from tests.demo.test_verifier_mdoc_service import (  # noqa: F401 - authority, held and node_for are fixtures
    MDOC_CLAIMS,
    Node,
    authority,
    bank,
    conf,
    held,
    mdoc_entry,
    node_for,
    post,
    presented_for,
    read_verdict,
    request_of,
    start,
    with_entry,
)
from tests.demo.test_verifier_parties import CLAIMS
from tests.engine.helpers import Pki
from tests.engine.test_mdoc import IBAN_NS

NOW = 1_793_754_000.0


def test_l1_an_error_of_ours_in_the_mdoc_verdict_is_told_as_ours(
    held: Held,  # noqa: F811
    node_for: Callable[..., Node],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """An honest mdoc, and a check of ours that raises in the verdict: the wallet is told to try again (503), the
    session counts it ours, and hint_internal starts, as on the SD-JWT VC path; never a malformed hint."""
    client = node_for().client

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise ZeroDivisionError("a bug of ours")

    monkeypatch.setattr(mdoc, "to_json", boom)
    capfd.readouterr()
    made = start(client)
    request = request_of(client, made["link"])
    answered = post(client, request, presented_for(held, request))
    assert (answered.status_code, answered.json()) == (503, {"error": "try_again"})
    assert read_verdict(client, made) == {"state": "fetched", "hints": 1, "ours": 1, "unlisted": 0}
    log = "".join(capfd.readouterr())
    assert "hint: internal (ZeroDivisionError at test_verifier_review1.py" in log and "hint_internal" in log


def test_l2_a_name_registered_before_paths_never_reaches_a_pid(
    held: Held,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
) -> None:
    """A query of a PID type, in either format, or on an entry of class pid: its claims are registered typed, and
    apply names the party, the query and the path when they are not. Names keep working for the rest."""
    pid_card = bank(
        issuers=[
            {**bank()["issuers"][0], "types": [bank()["queries"]["student-card"]["vct"], "urn:eudi:pid:1"]},
            mdoc_entry(),
        ]
    )
    pid_card["queries"] = {
        **bank()["queries"],
        "student-card": {**bank()["queries"]["student-card"], "vct": "urn:eudi:pid:1"},
    }
    with pytest.raises(
        PartiesError, match=r"parties\[0\]\.queries\.student-card asks for what the party did not register \(a PID's"
    ):
        Parties(conf(tmp_path / "sd", pki, held, pid_card))
    typed = [{"format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "path": [name]} for name in CLAIMS]
    Parties(conf(tmp_path / "sd-typed", pki, held, pid_card | {"registered": [*typed, *MDOC_CLAIMS]}))
    assert paths.is_pid("eu.europa.ec.eudi.pid.1") and paths.is_pid("urn:eudi:pid:de:1") and not paths.is_pid(DOCTYPE)


def test_l3_a_whole_value_and_a_path_into_it_give_the_whole_in_either_order() -> None:
    claims = {"degrees": [{"type": "BSc", "year": 2010}, {"type": "MSc", "year": 2012}], "a": {"b": [1, 2], "c": 4}}
    for asked in ([("degrees",), ("degrees", 0)], [("degrees", 0), ("degrees",)]):
        assert paths.reduced(claims, asked) == {"degrees": claims["degrees"]}
    for asked in ([("a",), ("a", "b", 1)], [("a", "b", 1), ("a",)]):
        assert paths.reduced(claims, asked) == {"a": claims["a"]}
    assert paths.reduced(claims, [("a", "b", 1), ("a", "c")]) == {"a": {"b": [2], "c": 4}}


def test_i1_an_unexpected_exception_before_trust_is_logged_with_its_place(
    held: Held,  # noqa: F811
    node_for: Callable[..., Node],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    client = node_for().client

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise KeyError("a parser bug")

    monkeypatch.setattr(mdoc, "issuer_of", boom)  # the trust step: anyone's input reaches it
    capfd.readouterr()
    made = start(client)
    request = request_of(client, made["link"])
    assert post(client, request, presented_for(held, request)).status_code == 400
    assert read_verdict(client, made)["ours"] == 0
    log = "".join(capfd.readouterr())
    assert "an mdoc check raised on a sender's input (KeyError at test_verifier_review1.py" in log
    assert "hint_internal" not in log


def test_i2_a_cwt_status_token_may_carry_the_cwt_tag(pki: Pki) -> None:
    raw = cwt(pki, NOW)
    tagged = bytes.fromhex("d83d") + raw  # #6.61(...), RFC 8392 §6
    assert open_cwt(tagged, URI, entry(pki), NOW).value(1) == 1
    with pytest.raises(StatusError):
        open_cwt(bytes.fromhex("d83dd83d") + raw, URI, entry(pki), NOW)  # once, not twice


def test_i3_bytes_after_the_end_of_a_list_are_refused_in_both_forms(pki: Pki) -> None:
    trailing = zlib.compress(b"\x02") + b"\x00"
    with pytest.raises(ValueError, match="after the end"):
        check.inflate(trailing)
    claims = {2: URI, 6: int(NOW), 65533: {"bits": 1, "lst": trailing}}
    with pytest.raises(StatusError):
        open_cwt(cwt(pki, NOW, claims=claims), URI, entry(pki), NOW)


def test_i5_sd_jwt_dates_are_held_to_the_calendar() -> None:
    assert paths.fits("full-date", "2024-02-29", "dc+sd-jwt") and not paths.fits("full-date", "2024-02-31", "dc+sd-jwt")
    assert not paths.fits("tdate", "2026-11-25T99:99:99Z", "dc+sd-jwt")
    assert paths.fits("tdate", "2026-11-25T10:00:00+01:00", "dc+sd-jwt")


def test_i7_a_typed_registered_entry_names_a_type_the_party_takes(held: Held, pki: Pki, tmp_path: Path) -> None:  # noqa: F811
    typo = {"format": "mso_mdoc", "type": "eu.europa.ec.eudi.iban.2", "path": [IBAN_NS, "iban"]}
    with pytest.raises(PartiesError, match="which no issuer entry of the party grants"):
        Parties(conf(tmp_path / "typo", pki, held, bank(registered=[*bank()["registered"], typo])))
    with pytest.raises(PartiesError, match="type"):
        malformed = {"format": "dc+sd-jwt", "type": "not a type", "path": ["x"]}
        Parties(conf(tmp_path / "form", pki, held, bank(registered=[*bank()["registered"], malformed])))


def test_i8_a_named_and_an_unnamed_mdoc_entry_may_not_share_an_iaca(pki: Pki) -> None:
    """Two mdoc entries of one IACA, one naming its signer and one not: a signer of the named one matches the
    unnamed one too, so apply refuses the pair (parties._party and applied.read_party ask same_issuer)."""
    unnamed, named = entry(pki), entry(pki, id="named", name="issuer.test")
    assert unnamed.same_issuer(named) and named.same_issuer(unnamed)
    other = entry(pki, id="other", name="other.test")
    assert not named.same_issuer(other), "two names under one IACA are two issuers"
    assert not entry(pki, anchors=(pki.issuer_ca,)).same_issuer(named)


def test_sd_jwt_a_copied_card_with_a_strangers_binding_names_no_entry(issued: Issued, pki: Pki) -> None:  # noqa: F811
    """The review's proof for the SD-JWT reordering: a copied card, a key binding by a stranger's key and a chain
    that has run out gives key_binding, and names no entry; only a holder's own binding gets the dates flag."""
    later = issued.issuer.time() + 20 * 365 * 86400
    stranger = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(Hint) as caught:
        sd_check(issued, pki, issued.present("n-1", key=stranger, at=later), now=later)
    assert (caught.value.code, caught.value.flag, caught.value.entry) == ("key_binding", "", "")


def test_the_status_root_is_on_the_expiry_board(
    held: Held,  # noqa: F811
    pki: Pki,
    node_for: Callable[..., Node],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """The root an mdoc entry's status lists are signed under (status.anchors) is on the board as the entry's own
    root is: thirty, fourteen and three days ahead of its end."""
    node = node_for()
    ends = pki.issuer_ca.not_valid_after_utc.timestamp()
    moment = ends - 10 * 86400
    monkeypatch.setattr(module.time, "time", lambda: moment)
    capfd.readouterr()
    node.app.state.look(moment)
    log = "".join(capfd.readouterr())
    assert "expires_in_14_days:status_root:iaca" in log and "expires_in_30_days:status_root:iaca" in log
    assert "expires_in_3_days:status_root:iaca" not in log
