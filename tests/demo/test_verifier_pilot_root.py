"""The offline pilot root (tools/pilot_root.py): made once, and what it certifies from a node's request."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cunho.jose import validate_path
from cunho_verifier.applied import Applied
from tests.demo.test_verifier_applied import DOMAIN, Node
from tests.engine.helpers import Pki

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import pilot_root
finally:
    sys.path.pop(0)

PASSPHRASE = "several words make a long enough passphrase"


def yes(what: str) -> bool:
    return True


def test_the_root_is_made_once_and_its_key_is_under_a_passphrase(tmp_path: Path) -> None:
    root = pilot_root.make(tmp_path / "offline", PASSPHRASE)
    assert root.subject == root.issuer and "FOAAP Pilot Root" in root.subject.rfc4514_string()
    constraints = root.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca and constraints.path_length == 0
    assert (root.not_valid_after_utc - root.not_valid_before_utc).days == 5 * 365
    key_file = tmp_path / "offline" / "pilot-root.key"
    assert key_file.stat().st_mode & 0o777 == 0o600 and b"ENCRYPTED" in key_file.read_bytes()
    with pytest.raises(pilot_root.RootError, match="made once"):
        pilot_root.make(tmp_path / "offline", PASSPHRASE)
    with pytest.raises(pilot_root.RootError, match="at least 20"):
        pilot_root.make(tmp_path / "other", "short")


def test_a_party_certificate_from_the_nodes_request_goes_into_its_slot(pki: Pki, tmp_path: Path) -> None:
    """The whole path of a party's key: made on the node, certified offline from its request, loaded on the node,
    and served by the process, with the certificate the specification describes."""
    offline = tmp_path / "offline"
    root = pilot_root.make(offline, PASSPHRASE)
    node = Node(tmp_path, pki)
    Path(node.environ["VERIFIER_PILOT_ROOT"]).write_bytes((offline / "pilot-root.pem").read_bytes())
    node.run("init")
    node.write("cantina")
    request = node.run("cert", "request", "cantina").encode()
    asked: list[str] = []

    def shown(what: str) -> bool:
        asked.append(what)
        return True

    chain = pilot_root.sign(offline, request, PASSPHRASE, shown)
    shown_first = "certify the key of this request for the party 'Cantina da Universidade (teste)' on the host"
    assert len(asked) == 1 and asked[0].startswith(f"{shown_first} 'cantina.{DOMAIN}', from ")
    assert " until " in asked[0] and ", key " in asked[0], "the dates and the key's fingerprint are shown too"
    leaf = x509.load_pem_x509_certificate(chain)
    assert len(x509.load_pem_x509_certificates(chain)) == 1, "the leaf alone: never the root"
    assert leaf.subject.rfc4514_string() == "CN=Cantina da Universidade (teste),O=FOAAP Lda"
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == [f"cantina.{DOMAIN}"]
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and not usage.key_cert_sign and not usage.crl_sign
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    authority = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    assert authority == root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    assert 90 <= (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days <= 90
    validate_path([leaf], [root], dt.datetime.now(dt.UTC))
    printed = request.decode()
    # The instant cantina's rp.until (2099-06-30) ends in its own zone (Lisbon, summer: 23:00 UTC), as the node has it.
    assert "# offline: python tools/pilot_root.py sign" in printed
    assert printed.rstrip().endswith("--not-after-utc 2099-06-30T23:00:00Z")
    (tmp_path / "signed.pem").write_bytes(chain)
    node.run("cert", "load", "cantina", str(tmp_path / "signed.pem"))
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    assert running.current()["cantina"].pilot.chain == (leaf,)
    # What is refused: a wrong passphrase, an operator who does not confirm, and requests the node would not make.
    with pytest.raises(pilot_root.RootError, match="does not open"):
        pilot_root.sign(offline, request, "another passphrase", yes)
    with pytest.raises(pilot_root.RootError, match="not confirmed"):
        pilot_root.sign(offline, request, PASSPHRASE, lambda what: False)
    with pytest.raises(pilot_root.RootError, match="holds no pilot root"):
        pilot_root.sign(tmp_path / "nowhere", request, PASSPHRASE, yes)

    def made(names: list[x509.GeneralName], common: list[str], key: ec.EllipticCurvePrivateKey | None = None) -> bytes:
        key = key or ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name) for name in common])
        builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    host = x509.DNSName(f"cantina.{DOMAIN}")
    wrong = [
        b"not a request",
        made([], ["Cantina"]),
        made([host, x509.DNSName(f"biblioteca.{DOMAIN}")], ["Cantina"]),
        made([host, x509.UniformResourceIdentifier("https://evil.example")], ["Cantina"]),
        made([x509.DNSName(f"*.{DOMAIN}")], ["Cantina"]),
        made([host], ["Cantina", "Outra"]),
        made([host], []),
        made([host], ["Cantina, Lda"]),
        made([host], ["Cantina"], ec.generate_private_key(ec.SECP384R1())),
    ]
    for request_pem in wrong:
        with pytest.raises(pilot_root.RootError):
            pilot_root.sign(offline, request_pem, PASSPHRASE, yes)
    # A name whose letters only look like others is shown as what it is; a blank one is no name.
    seen: list[str] = []

    def noted(what: str) -> bool:
        seen.append(what)
        return True

    pilot_root.sign(offline, made([host], ["C\u0430ntina"]), PASSPHRASE, noted)
    assert "C\\u0430ntina" in seen[0]
    not_hosts = (
        "localhost",
        "a b.example",
        "x.example\n",
        f"cantina.{DOMAIN}/../x",
        f"evil.io\x08\x08cantina.{DOMAIN}",
    )
    for request_pem in (made([host], ["   "]), *(made([x509.DNSName(name)], ["Cantina"]) for name in not_hosts)):
        with pytest.raises(pilot_root.RootError, match="not one a party may have"):
            pilot_root.sign(offline, request_pem, PASSPHRASE, yes)
    # A machine whose clock is before the root was made; a key and a certificate that do not belong together.
    with pytest.raises(pilot_root.RootError, match="set the clock"):
        pilot_root.sign(offline, request, PASSPHRASE, yes, root.not_valid_before_utc - dt.timedelta(days=400))
    other = tmp_path / "other-root"
    pilot_root.make(other, PASSPHRASE)
    (other / "pilot-root.pem").write_bytes((offline / "pilot-root.pem").read_bytes())
    with pytest.raises(pilot_root.RootError, match="do not belong together"):
        pilot_root.sign(other, request, PASSPHRASE, yes)
    # A root with less left than a certificate lives does not issue one.
    late = root.not_valid_after_utc - dt.timedelta(days=30)
    with pytest.raises(pilot_root.RootError, match="make the next root first"):
        pilot_root.sign(offline, request, PASSPHRASE, yes, late)


def test_a_party_certificate_lives_90_days_and_never_past_the_party_s_last_day(pki: Pki, tmp_path: Path) -> None:
    """Point 4 of the tenth task: 90 days unless --days says fewer (1 to 90, never more), and never past the end of
    the party's rp.until (--not-after, which cert request prints); a party whose last day is over gets none. The
    operator is told 30, 14 and 3 days ahead, a third of its life to renew."""
    from cunho_verifier.watch import BOARD_DAYS

    offline = tmp_path / "offline"
    pilot_root.make(offline, PASSPHRASE)
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    request = node.run("cert", "request", "cantina").encode()
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)  # (a certificate's times are whole seconds)

    def lives(**more: Any) -> dt.timedelta:
        leaf = x509.load_pem_x509_certificate(pilot_root.sign(offline, request, PASSPHRASE, yes, now, **more))
        return leaf.not_valid_after_utc - now

    assert lives() == dt.timedelta(days=90)
    assert lives(days=30) == dt.timedelta(days=30)
    soon = (now + dt.timedelta(days=10)).date()
    assert lives(not_after=soon) <= dt.timedelta(days=11) and lives(not_after=soon) > dt.timedelta(days=9)
    with pytest.raises(pilot_root.RootError, match="less than a day"):
        lives(not_after=(now - dt.timedelta(days=1)).date())
    # L6 of review 7: the day ends in Lisbon, as the project's other dates; one that ends within 24 hours is
    # refused (here 23:59:30 UTC in winter, the same instant in Lisbon, for a certificate of thirty seconds).
    lisbon = ZoneInfo("Europe/Lisbon")
    winter = dt.datetime(2027, 1, 15, 23, 59, 30, tzinfo=dt.UTC)
    with pytest.raises(pilot_root.RootError, match="less than a day"):
        pilot_root.sign(offline, request, PASSPHRASE, yes, winter, not_after=dt.date(2027, 1, 15))
    summer = dt.datetime(2027, 6, 1, 12, 0, tzinfo=dt.UTC)
    leaf = x509.load_pem_x509_certificate(
        pilot_root.sign(offline, request, PASSPHRASE, yes, summer, not_after=dt.date(2027, 6, 30))
    )
    assert leaf.not_valid_after_utc == dt.datetime(2027, 7, 1, tzinfo=lisbon).astimezone(dt.UTC)
    assert leaf.not_valid_after_utc == dt.datetime(2027, 6, 30, 23, 0, tzinfo=dt.UTC)
    # A hard limit: the contract promises a party's certificate lasts at most 90 days.
    assert lives(days=90) == dt.timedelta(days=90) and lives(days=1) == dt.timedelta(days=1)
    for more in (91, 396, 400):
        with pytest.raises(pilot_root.RootError, match="1 to 90 days"):
            lives(days=more)
    with pytest.raises(pilot_root.RootError, match="1 to 90 days"):
        lives(days=0)
    assert pilot_root._options(["--not-after", "2027-06-30", "--days", "60"]) == (60, dt.date(2027, 6, 30))
    wrongs = (
        ["--days"],
        ["--days", "x"],
        ["--not-after", "2027-13-01"],
        ["--other", "1"],
        ["--days", "90", "--days", "300"],  # (I1 of review 8: each at most once)
        ["--days", "²"],  # (I5 of review 9: a digit that is not ASCII is a refusal, not a traceback)
        ["--days", "٣٠"],
        ["--not-after", "2027-06-30", "--not-after-utc", "2027-06-30T23:00:00Z"],
        ["--not-after-utc", "2027-06-30 23:00"],
    )
    for wrong in wrongs:
        with pytest.raises(pilot_root.RootError):
            pilot_root._options(wrong)
    assert max(BOARD_DAYS) <= pilot_root.PARTY_DAYS // 3


def test_an_azores_party_s_certificate_ends_when_its_own_last_day_does(pki: Pki, tmp_path: Path) -> None:
    """L5 of review 8: a party whose opening hours are in Atlantic/Azores ends its rp.until an hour after Lisbon.
    `cert request` prints the exact instant, computed as the process computes it, and the certificate signed with
    it ends exactly then: not an hour early. The party's last day is a month from the day the test runs (a day
    written here would pass, and from then on the root of this test would be newer than the day it signs on)."""
    from cunho_verifier.applied import day_ends

    offline = tmp_path / "offline"
    pilot_root.make(offline, PASSPHRASE)
    node = Node(tmp_path, pki)
    node.run("init")
    now = dt.datetime.now(dt.UTC)
    last = (now + dt.timedelta(days=30)).date()
    hours = {"tz": "Atlantic/Azores", "days": [1, 2, 3, 4, 5], "from": "09:00", "to": "17:00"}
    node.write("cantina", opening_hours=hours, rp={"until": last.isoformat(), "chain": "cantina-access.pem",
                                                    "key": "cantina-access"})  # fmt: skip
    ends = day_ends(last, "Atlantic/Azores")
    # Midnight in the Azores is an hour after Lisbon's, summer and winter alike.
    assert ends == day_ends(last, "Europe/Lisbon") + 3600
    instant = dt.datetime.fromtimestamp(ends, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    printed = node.run("cert", "request", "cantina")
    assert printed.rstrip().endswith(f"--not-after-utc {instant}"), "midnight in the Azores"
    days, not_after = pilot_root._options(["--not-after-utc", instant])
    leaf = x509.load_pem_x509_certificate(
        pilot_root.sign(offline, printed.encode(), PASSPHRASE, yes, now, days, not_after)
    )
    assert leaf.not_valid_after_utc.timestamp() == ends
