"""The applied set and the operator's commands (src/cunho_verifier/applied.py, cli.py): party files are validated
whole and written as one authenticated set, or nothing changes; the process takes a set only if all of it holds."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import signal
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cunho_verifier import applied as sets
from cunho_verifier import cli
from cunho_verifier.applied import Applied, AppliedError
from cunho_verifier.custody import Custody
from tests.demo.test_verifier_parties import KEY, digest, issuer, pem, sample
from tests.demo.test_verifier_parties import party as demo_party
from tests.demo.test_verifier_watch import TWO
from tests.engine.helpers import Pki, certificate

DOMAIN = "verifier.example"


class Node:
    """A node as the commands see it: its directories, its environment, its offline root, and what a command said."""

    def __init__(self, tmp_path: Path, pki: Pki, env: str = "test") -> None:
        self.data, self.parties, secrets_ = tmp_path / "data", tmp_path / "parties", tmp_path / "secrets"
        for folder in (self.parties, secrets_):
            folder.mkdir(parents=True, exist_ok=True)
        self.k0 = secrets_ / "k0"
        self.k0.write_bytes(os.urandom(32))
        self.k0.chmod(0o600)
        roots = secrets_ / "test-roots.pem"
        # The test roots: the issuer's here, where the deployment is a test one; another root where it is live.
        other = pki.wallet_ca.public_bytes(serialization.Encoding.PEM)
        roots.write_bytes(pem(pki) if env == "test" else other)
        self.environ = {
            "VERIFIER_DATA": str(self.data),
            "VERIFIER_ENV": env,
            "VERIFIER_DOMAIN": DOMAIN,
            "VERIFIER_URL": f"https://api.{DOMAIN}",
            "VERIFIER_PARTIES": str(self.parties),
            "VERIFIER_WRAP_KEY_FILE": str(self.k0),
            "VERIFIER_TEST_ROOTS": str(roots),
        }
        (self.parties / "roots.pem").write_bytes(pem(pki))
        (self.parties / "sample.txt").write_text(sample(pki))
        # The pilot root, which is never on the node: it signs each party's certificate from its request.
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = certificate("FOAAP Pilot Root", self.root_key, ca=True)
        (secrets_ / "pilot-root.pem").write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        self.environ["VERIFIER_PILOT_ROOT"] = str(secrets_ / "pilot-root.pem")
        self.said = ""

    def run(self, *args: str, code: int = 0, capsys: pytest.CaptureFixture[str] | None = None) -> str:
        out = io.StringIO()
        got = cli.main(list(args), out, self.environ)
        self.said = out.getvalue()
        assert got == code, (args, self.said, capsys.readouterr().err if capsys else "")
        return self.said

    def custody(self) -> Custody:
        return Custody.open(self.data, self.k0)

    def applied(self) -> dict[str, Any]:
        return dict(json.loads((self.data / "applied.json").read_text()))

    def write(self, party_id: str, **overrides: Any) -> dict[str, Any]:
        document = party_file(party_id, **overrides)
        (self.parties / f"{party_id}.json").write_text(json.dumps(document))
        return document

    def sign_request(self, request_pem: str, host: str | None = None, **more: Any) -> str:
        """What the offline script does with a certificate request: a certificate under the pilot root."""
        request = x509.load_pem_x509_csr(request_pem.encode())
        names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        now = dt.datetime.now(dt.UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(request.subject)
            .issuer_name(self.root.subject)
            .public_key(request.public_key())
            .serial_number(x509.random_serial_number())
            # Ninety days, as the offline root issues them (cert load refuses longer), around the tests' own clock.
            .not_valid_before(more.get("not_before", now - dt.timedelta(days=45)))
            .not_valid_after(more.get("not_after", now + dt.timedelta(days=45)))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]) if host else names, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.root_key.public_key()), critical=False
            )
        )
        return builder.sign(self.root_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    def slot(self, party_id: str, tmp_path: Path, **more: Any) -> None:
        """A certificate for the party's slot: requested on the node, signed offline, loaded on the node."""
        request = self.run("cert", "request", party_id)
        chain = tmp_path / f"{party_id}-signed.pem"
        chain.write_text(self.sign_request(request, **more))
        self.run("cert", "load", party_id, str(chain))


def party_file(party_id: str, **overrides: Any) -> dict[str, Any]:
    made = demo_party(party_id, KEY)
    made["key_sha256"] = [digest(KEY)]
    made["queries"]["student-card"]["till_display"] = ["institution"]
    made |= {
        "languages": ["pt"],
        "words": {"pt": {"place": "cantina", "role": "estudante"}},
        "fallback": {"pt": "Sem carteira? Mostre o cartão físico."},
        "support": "+351 220 000 000",
        "privacy_url": "https://www.example.pt/privacidade",
        "opening_hours": {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5], "from": "11:30", "to": "15:00"},
        "rp": {"until": "2099-06-30", "chain": f"{party_id}-access.pem", "key": f"{party_id}-access"},
    }
    return made | overrides


def test_a_party_from_its_file_to_the_running_set(pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """init makes the master secret and an empty set; a party whose certificate is still being issued is left out
    with a warning; its key is made on the node and never leaves it; with the signed chain loaded, the party is in
    the set, and a process that reads the set gets the party and its key."""
    node = Node(tmp_path, pki)
    node.run("apply", code=1)
    assert "init" in capsys.readouterr().err, "there is no set before init"
    assert "no party" in node.run("init")
    assert node.applied() | {"mac": ""} == {"generation": 0, "env": "test", "parties": {}, "tills": [], "mac": ""}
    node.run("init", code=1)
    assert "runs once" in capsys.readouterr().err
    assert "no change" in node.run("apply") and node.applied()["generation"] == 1
    node.write("cantina")
    said = node.run("apply")
    assert "warning: cantina is left out" in said and node.applied()["parties"] == {}
    request = node.run("cert", "request", "cantina")
    held = sorted(path.name for path in (node.data / "keys").iterdir())
    assert held == ["master", "rp-cantina-access.next"]
    csr = x509.load_pem_x509_csr(request.encode())
    names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == [f"cantina.{DOMAIN}"] and csr.is_signature_valid
    assert "Cantina da Universidade (teste)" in csr.subject.rfc4514_string()
    assert b"PRIVATE" not in request.encode()
    chain = tmp_path / "signed.pem"
    chain.write_text(node.sign_request(request))
    said = node.run("cert", "load", "cantina", str(chain))
    assert "applied generation 3" in said and "no process is running" in said
    # The party enters the set here, so here is where the operator reads its words as a person will.
    assert 'read cantina: a wallet shows this request as coming from "Cantina da Universidade (teste)"' in said
    assert 'read cantina [pt]: "Sem carteira? Mostre o cartão físico."' in said
    assert sorted(path.name for path in (node.data / "keys").iterdir()) == ["master", "rp-cantina-access"]
    applied = node.applied()
    assert set(applied["parties"]) == {"cantina"} and set(applied["parties"]["cantina"]["files"]) == {
        "cantina-access.pem",
        "roots.pem",
    }, "the roots and the chain travel with the set; the sample does not"
    # The process: it takes the set whole, with the party's key checked against its certificate.
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    party = running.current()["cantina"]
    assert running.generation == 3 and party.pilot.host == f"cantina.{DOMAIN}"
    assert party.queries["student-card"].till_display == (("institution",),)  # a name is a one-element path
    leaf_key = party.pilot.chain[0].public_key()
    assert isinstance(leaf_key, ec.EllipticCurvePublicKey)
    assert leaf_key.public_numbers() == running.key("cantina").public_key().public_numbers()
    assert running.authenticate("cantina", KEY) is party and running.authenticate("cantina", "wrong") is None
    assert running.authenticate("nobody", KEY) is None
    assert party.pilot.ends() == dt.datetime(2099, 7, 1, tzinfo=dt.timezone(dt.timedelta(hours=1))).timestamp()
    log = (node.data / "operator.log").read_text().splitlines()
    assert [line.split()[1] for line in log] == ["init:", "apply:", "apply:", "cert", "cert"]
    assert KEY not in "".join(log) and (node.data / "applied.json").stat().st_mode & 0o777 == 0o600


def test_a_file_that_breaks_a_rule_changes_nothing(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every party file is validated before anything is written: one wrong file, or one rule broken between two
    parties, and the set, the keys and the running party stay exactly as they were."""
    node = Node(tmp_path, pki)
    node.run("init")
    good = node.write("cantina")
    node.slot("cantina", tmp_path)
    node.custody().make_signing_key("rp-another-access")  # another party's key, say
    before = (node.data / "applied.json").read_bytes()
    query = good["queries"]["student-card"]
    hours = good["opening_hours"]
    wrong: list[tuple[dict[str, Any], str]] = [
        ({"name": "Cantina, Lda"}, "no comma"),
        ({"name": "x" * 65}, "1 to 64"),
        ({"languages": ["fr"]}, "at least one of: pt, en"),
        ({"languages": []}, "at least one of"),
        ({"words": {"pt": {"place": "cantina"}}}, "lacks role"),
        ({"words": {"en": {"place": "a", "role": "b"}}}, "each of the party's languages"),
        ({"fallback": {"pt": "x" * 81}}, "1 to 80"),
        ({"privacy_url": "http://www.example.pt/"}, "https URL"),
        ({"opening_hours": hours | {"tz": "Europe/Nowhere"}}, "not a time zone"),
        ({"opening_hours": hours | {"days": [0]}}, "weekdays"),
        ({"opening_hours": hours | {"to": "25:00"}}, "HH:MM"),
        ({"opening_hours": []}, "at least one window"),
        ({"rp": good["rp"] | {"until": "next summer"}}, "must be a date"),
        ({"rp": good["rp"] | {"client_id_prefix": "x509_san_uri"}}, "x509_hash or x509_san_dns"),
        ({"rp": good["rp"] | {"x5c_root": True}}, "only with x509_san_dns"),
        ({"rp": good["rp"] | {"trusted_authorities": "no"}}, "true or false"),
        ({"rp": good["rp"] | {"chain": "roots.pem"}}, "self-signed"),
        ({"rp": good["rp"] | {"chain": "../secrets/k0"}}, "plain file names"),
        ({"rp": good["rp"] | {"key": "master"}}, "not there"),
        ({"rp": good["rp"] | {"key": "Cantina.Access"}}, "lowercase letters"),
        ({"rp": good["rp"] | {"until": "20990630"}}, "must be a date"),
        ({"rp": good["rp"] | {"chain": "cantina.json"}}, "plain file names"),
        ({"queries": {"student-card": query | {"equal": {"student_status": "Ativo\x00"}}}}, "printable"),
        ({"rp": good["rp"] | {"key": "another-access"}}, "not the key the leaf"),
        ({"rp": good["rp"] | {"key": "nobody-access"}}, "not there"),
        ({"key_sha256": [KEY]}, "digests"),
        ({"queries": {"student-card": query | {"till_display": ["given_name"]}}}, "does not ask for"),
        ({"queries": {"student-card": query | {"claims": ["given_name"]}}}, "did not register"),
        ({"issuers": [issuer(**{"class": "qualified"})]}, "class must be one of"),
        ({"website": "https://example.pt"}, "unknown fields"),
        ({"id": "biblioteca"}, "must hold the party whose id is cantina"),
    ]
    for changes, said in wrong:
        node.write("cantina", **changes)
        node.run("apply", code=1)
        told = capsys.readouterr().err
        assert told.startswith("nothing was changed:") and said in told, (changes, told)
        assert (node.data / "applied.json").read_bytes() == before
    (node.parties / "cantina.json").write_text("{")
    node.run("apply", code=1)
    assert "not JSON" in capsys.readouterr().err
    # A party whose id ends with a hyphen, or whose host would be the API's own.
    node.write("cantina")
    (node.parties / "api.json").write_text(json.dumps(party_file("api")))
    node.environ["VERIFIER_URL"] = f"https://api.{DOMAIN}"
    request = node.run("cert", "request", "api")
    (tmp_path / "api.pem").write_text(node.sign_request(request))
    node.run("cert", "load", "api", str(tmp_path / "api.pem"), code=1)
    assert "the API host" in capsys.readouterr().err
    (node.parties / "api.json").unlink()
    assert (node.data / "applied.json").read_bytes() == before
    assert "no change" in node.run("apply")
    # A certificate for another host, or one whose time has run out, is not put in the slot.
    request = node.run("cert", "request", "cantina")
    for more, said in (
        ({"host": f"biblioteca.{DOMAIN}"}, "host name"),
        (
            {
                "not_after": dt.datetime(2020, 1, 1, tzinfo=dt.UTC),
                "not_before": dt.datetime(2019, 11, 1, tzinfo=dt.UTC),
            },
            "validity",
        ),
        # L6 of review 10: longer than the contract's 90 days, or past the party's last day.
        ({"not_after": dt.datetime.now(dt.UTC) + dt.timedelta(days=60)}, "a party's is valid 90 at most"),
        (
            {
                "not_after": dt.datetime(2100, 1, 1, tzinfo=dt.UTC),
                "not_before": dt.datetime(2099, 12, 1, tzinfo=dt.UTC),
            },
            "valid past the party's last day",
        ),
    ):
        (tmp_path / "bad.pem").write_text(node.sign_request(request, **more))
        node.run("cert", "load", "cantina", str(tmp_path / "bad.pem"), code=1)
        assert said in capsys.readouterr().err
    other = ec.generate_private_key(ec.SECP256R1())
    stray = certificate("Stray", other, (node.root, node.root_key), san=[f"cantina.{DOMAIN}"])
    (tmp_path / "stray.pem").write_bytes(stray.public_bytes(serialization.Encoding.PEM))
    node.run("cert", "load", "cantina", str(tmp_path / "stray.pem"), code=1)
    assert "certifies neither the key cert request made nor the key in the party's slot" in capsys.readouterr().err
    assert sorted(path.name for path in (node.data / "keys").iterdir()) == [
        "master",
        "rp-another-access",
        "rp-api-access.next",
        "rp-cantina-access",
        "rp-cantina-access.next",
    ], "the key in use and the ones waiting are where they were"


def test_which_roots_a_deployment_may_trust(pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A test deployment trusts only the test roots, and a live one none of them: a test verdict cannot be had
    from a live card's issuer by mistake, nor the reverse. And nobody but the probe trusts the probe's roots."""
    live = Node(tmp_path / "live", pki, env="live")
    # A live party has its own customer channel, or apply refuses it (cunho_verifier.cli.customers_for_live).
    channels = [*TWO, {"url": "https://dpo.cantina.example/hook", "party": "cantina"}]
    (tmp_path / "live-alerts.json").write_text(json.dumps(channels))
    live.environ["VERIFIER_ALERTS_FILE"] = str(tmp_path / "live-alerts.json")
    live.run("init")
    live.write("cantina")
    request = live.run("cert", "request", "cantina")
    (tmp_path / "live.pem").write_text(live.sign_request(request))
    live.run("cert", "load", "cantina", str(tmp_path / "live.pem"))
    Path(live.environ["VERIFIER_TEST_ROOTS"]).write_bytes(pem(pki))  # the same root, now known as a test root
    live.run("apply", code=1)
    assert "a test root is trusted in a live deployment" in capsys.readouterr().err
    test = Node(tmp_path / "test", pki)
    Path(test.environ["VERIFIER_TEST_ROOTS"]).write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    test.run("init")
    test.write("cantina")
    request = test.run("cert", "request", "cantina")
    (tmp_path / "test.pem").write_text(test.sign_request(request))
    test.run("cert", "load", "cantina", str(tmp_path / "test.pem"), code=1)
    assert "trusts only the roots of VERIFIER_TEST_ROOTS" in capsys.readouterr().err
    # The probe's own roots.
    shared = Node(tmp_path / "shared", pki)
    shared.run("init")
    for party_id in ("cantina", "probe"):
        shared.write(party_id)
        request = shared.run("cert", "request", party_id)
        (tmp_path / f"{party_id}.pem").write_text(shared.sign_request(request))
    shared.run("cert", "load", "cantina", str(tmp_path / "cantina.pem"))
    shared.run("cert", "load", "probe", str(tmp_path / "probe.pem"), code=1)
    assert "trusts a root of the party probe" in capsys.readouterr().err
    # A set of another environment is not taken by a process, nor by a command.
    shared.environ["VERIFIER_ENV"] = "live"
    shared.run("apply", code=1)
    assert "is of a test deployment" in capsys.readouterr().err
    with pytest.raises(AppliedError, match="is of a test deployment"):
        Applied(shared.data, shared.custody(), env="live", domain=DOMAIN)


def test_a_set_nobody_here_wrote_is_not_taken_and_a_reload_keeps_what_holds(pki: Pki, tmp_path: Path) -> None:
    """The set is authenticated under a key from the master secret: edited by hand, copied from another node, or
    cut short, it is not taken. A process that is told to read a set that does not hold keeps the one it has."""
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    held = running.current()
    good = (node.data / "applied.json").read_text()
    edited = json.loads(good)
    edited["parties"]["cantina"]["file"]["registered"].append("given_name")
    for text in (json.dumps(edited), good[: len(good) // 2], "[]", json.dumps(json.loads(good) | {"mac": 7})):
        (node.data / "applied.json").write_text(text)
        with pytest.raises(AppliedError):
            running.reload()
        assert running.current() is held and running.generation == 1
    # A set whose MAC is right but whose party's key is no longer the one its certificate names.
    (node.data / "applied.json").write_text(good)
    node.custody().make_signing_key("rp-cantina-access")
    with pytest.raises(AppliedError, match="not the key the leaf"):
        running.reload()
    assert running.current() is held
    # A process that starts in that state has nothing to go on serving: it holds that party apart, without a key,
    # and would serve the others.
    started = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    assert started.unusable == {"cantina"} and started.current()["cantina"].pilot.signing is None
    # The set of another node (another master secret) is not this node's.
    elsewhere = Node(tmp_path / "elsewhere", pki)
    elsewhere.run("init")
    (node.data / "applied.json").write_text((elsewhere.data / "applied.json").read_text())
    with pytest.raises(AppliedError, match="MAC does not verify"):
        sets.read_set(node.data, node.custody())


def test_a_certificate_is_renewed_and_keys_are_rotated_without_a_gap(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    first = node.custody().signing_key("rp-cantina-access").public_key().public_numbers()
    # Renewal: the key in use is not touched until the new chain is loaded; then it is kept as .prev.
    request = node.run("cert", "request", "cantina")
    assert node.custody().signing_key("rp-cantina-access").public_key().public_numbers() == first
    (tmp_path / "renewed.pem").write_text(node.sign_request(request))
    node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
    custody = node.custody()
    assert custody.signing_key("rp-cantina-access.prev").public_key().public_numbers() == first
    assert custody.signing_key("rp-cantina-access").public_key().public_numbers() != first
    assert not custody.has("rp-cantina-access.next")
    # Run again after an interruption (the keys were moved, the set not yet written): it completes.
    generation = node.applied()["generation"]
    node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
    assert node.applied()["generation"] == generation + 1
    Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    # The master secret: a new generation, and the set authenticated under it; the one before is kept.
    assert "generation 2" in node.run("key", "rotate", "master")
    assert node.custody().master()[0] == 2 and sets.read_set(node.data, node.custody())[1] is False
    # Cut short after the new secret and before the set: the set still verifies, under the secret before, and the
    # command run again completes without making a third.
    node.custody().make_master()
    applied, previous = sets.read_set(node.data, node.custody())
    assert previous is True
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    assert running.previous_master is True
    assert "generation 3" in node.run("key", "rotate", "master")
    assert node.custody().master()[0] == 3 and sets.read_set(node.data, node.custody())[1] is False
    # The node key: every key written again under the next one; after the files are swapped, everything opens.
    node.run("key", "rotate", "k0", code=1)
    assert "next wrap key file is not named" in capsys.readouterr().err
    new = node.k0.with_name("k0.new")
    new.write_bytes(os.urandom(32))
    new.chmod(0o600)
    node.environ["VERIFIER_WRAP_KEY_NEW_FILE"] = str(new)
    assert "swap the two node key files" in node.run("key", "rotate", "k0")
    Applied(node.data, node.custody(), env="test", domain=DOMAIN)  # the running process is not disturbed
    node.k0.write_bytes(new.read_bytes())
    del node.environ["VERIFIER_WRAP_KEY_NEW_FILE"]
    after = node.custody()
    after.settle()
    assert Applied(node.data, after, env="test", domain=DOMAIN).current()["cantina"].id == "cantina"
    node.run("key", "rotate", "verdict", code=1)
    node.run("frobnicate", code=1)
    assert "the commands are" in capsys.readouterr().err


def test_one_command_at_a_time_the_process_is_told_and_counters_travel(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    node = Node(tmp_path, pki)
    node.run("init")
    with cli.locked(node.data):
        node.run("apply", code=1)
        assert "another command is running" in capsys.readouterr().err
    # A command that changed what the process reads sends it SIGHUP, by the process id it wrote at its start.
    told: list[int] = []
    before = signal.signal(signal.SIGHUP, lambda number, frame: told.append(number))
    try:
        (node.data / "pid").write_text(str(os.getpid()))
        assert "no process is running" not in node.run("apply")
        assert told == [signal.SIGHUP]
        (node.data / "pid").write_text("not a number")
        assert "no process is running" in node.run("apply")
    finally:
        signal.signal(signal.SIGHUP, before)
    # Counters: exported as JSON, and imported only into a store that has none.
    from cunho.store import SqliteStore

    store = SqliteStore(node.data / "requests.db")
    store.incr("usage", "cantina|2026-11|accepted", None)
    store.incr("usage", "cantina|2026-11|accepted", None)
    exported = node.run("counters", "--export")
    assert json.loads(exported) == {"cantina|2026-11|accepted": 2}
    (tmp_path / "counters.json").write_text(exported)
    node.run("counters", "--import", str(tmp_path / "counters.json"), code=1)
    assert "already has counters" in capsys.readouterr().err
    restored = Node(tmp_path / "restored", pki)
    restored.run("init")
    assert "imported 1 counters" in restored.run("counters", "--import", str(tmp_path / "counters.json"))
    assert SqliteStore(restored.data / "requests.db").get("usage", "cantina|2026-11|accepted") == 2
    (tmp_path / "bad.json").write_text('{"cantina": "many"}')
    restored.run("counters", "--import", str(tmp_path / "bad.json"), code=1)
    capsys.readouterr()
    # A party's counters are deleted once it has left the set (test_verifier_till has the party that has not);
    # another party's stay.
    store.incr("usage", "cantina|2026-12|0123456789abcdef|accepted", None)
    store.incr("usage", "cantina-2|2026-11|accepted", None)
    assert "deleted 2 counters of cantina" in node.run("counters", "--forget", "cantina")
    assert dict(store.items("usage")) == {"cantina-2|2026-11|accepted": 1}
    assert (
        (node.data / "operator.log")
        .read_text()
        .splitlines()[-1]
        .endswith("counters --forget: 2 counters of cantina deleted")
    )
    for none in ("cantina", "Not An Id"):
        node.run("counters", "--forget", none, code=1)
    capsys.readouterr()
    # What was done and could not be written in the log is never said as "nothing was changed": exit 2.
    real = cli.logged

    def full_disk(data: Path, line: str) -> None:
        raise OSError(28, "No space left on device")

    cli.logged = full_disk
    try:
        node.run("counters", "--forget", "cantina-2", code=2)
        said = capsys.readouterr().err
        assert "1 counters ARE deleted" in said and "nothing was changed" not in said
        assert store.items("usage") == []
        node.run("log", "note", "x", code=1)  # nothing was done before the line: that one changed nothing
        assert "nothing was changed" in capsys.readouterr().err
    finally:
        cli.logged = real
    # A line of the operator's own in the log: one line, printable, and nothing else is changed.
    as_it_was = node.applied()
    assert "noted" in node.run("log", "note", "contract in effect 2026-12-01; DPA signed 2026-12-02")
    assert (
        (node.data / "operator.log")
        .read_text()
        .splitlines()[-1]
        .endswith(" note: contract in effect 2026-12-01; DPA signed 2026-12-02")
    )
    for bad in ("", "   ", "two\nlines", "x" * 301):
        node.run("log", "note", bad, code=1)
        assert "one line" in capsys.readouterr().err
    assert node.applied() == as_it_was and (node.data / "operator.log").read_text().count("note:") == 1
    for missing in ("VERIFIER_ENV", "VERIFIER_WRAP_KEY_FILE", "VERIFIER_TEST_ROOTS"):
        environ = {name: value for name, value in node.environ.items() if name != missing}
        assert cli.main(["apply"], io.StringIO(), environ) == 1
        assert f"{missing} is not set" in capsys.readouterr().err


def keys_and_files(node: Node) -> dict[str, bytes]:
    """Everything a command may change, as it is: the wrapped keys (unwrapped, since each write wraps anew), the
    files of the parties directory, the applied set and the operator's log."""
    custody = node.custody()
    held = {f"key {name}": custody.get(name) for name in custody.names()}
    held |= {f"file {path.name}": path.read_bytes() for path in sorted(node.parties.iterdir())}
    for name in ("applied.json", "operator.log"):
        held[name] = (node.data / name).read_bytes()
    return held


def test_a_certificate_load_that_fails_changes_nothing_at_all(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Everything a certificate load needs to write is written beside where it belongs before anything is changed.
    A disk that fills at any of those writes, and stays full; an operator who interrupts: the key in use, the key
    that waits, the chain file, the set and the log are as they were, and the same load run again succeeds."""
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    request = node.run("cert", "request", "cantina")
    (tmp_path / "renewed.pem").write_text(node.sign_request(request))
    before = keys_and_files(node)
    real_write, real_stage = Custody._write, sets.stage_set

    def nothing_staged() -> bool:
        left = [path.name for folder in (node.data, node.data / "keys", node.parties) for path in folder.iterdir()]
        return not any(".staged." in name or name.startswith(".applied.json.") for name in left)

    for failing in (1, 2):  # the copy of the key in use; the new key
        calls = [0]

        def full(path: Path, blob: bytes, calls: list[int] = calls, nth: int = failing) -> None:
            calls[0] += 1
            if calls[0] >= nth:  # and the disk stays full: undoing must not need room either
                raise OSError("no space left on device")
            real_write(path, blob)

        monkeypatch.setattr(Custody, "_write", staticmethod(full))
        node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"), code=1)
        monkeypatch.setattr(Custody, "_write", staticmethod(real_write))
        assert "nothing was changed" in capsys.readouterr().err
        assert keys_and_files(node) == before and nothing_staged()
        Applied(node.data, node.custody(), env="test", domain=DOMAIN)

    for stops in (OSError("no space left on device"), KeyboardInterrupt()):

        def no_set(data: Path, applied: dict[str, Any], stops: BaseException = stops) -> Path:
            raise stops

        monkeypatch.setattr(sets, "stage_set", no_set)
        if isinstance(stops, KeyboardInterrupt):
            with pytest.raises(KeyboardInterrupt):
                node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
        else:
            node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"), code=1)
        monkeypatch.setattr(sets, "stage_set", real_stage)
        assert keys_and_files(node) == before and nothing_staged(), "the chain file too is the one that was there"
    assert "no change" in node.run("apply"), "and the party files still make a set"
    # Cut short while the files were being moved into place (the node lost power): it is said as it is, a start in
    # that state serves the other parties, and the same command run again completes the load.
    capsys.readouterr()
    before = keys_and_files(node)
    real_replace = os.replace
    moved = [0]

    def power_cut(source: Any, target: Any) -> None:
        moved[0] += 1
        if moved[0] == 5:  # (two moves were the staging of the keys) after both keys, before the chain and the set
            raise OSError("the power went")
        real_replace(source, target)

    monkeypatch.setattr(os, "replace", power_cut)
    node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"), code=2)
    monkeypatch.setattr(os, "replace", real_replace)
    told = capsys.readouterr().err
    assert told == "the certificate load was cut short: run the same command again\n", "not: nothing was changed"
    started = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    assert started.unusable == {"cantina"}
    said = node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
    assert "~ cantina: files" in said, "what the load changes is shown, as apply shows it"
    assert Applied(node.data, node.custody(), env="test", domain=DOMAIN).unusable == set()
    assert not node.custody().has("rp-cantina-access.next") and nothing_staged()
    # The set is applied, and then the log cannot be written: that is said as it is, and the process was told.
    node.write("cantina", support="+351 220 000 009")

    def no_log(data: Path, line: str) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(cli, "logged", no_log)
    generation = node.applied()["generation"]
    node.run("apply", code=2)
    told = capsys.readouterr().err
    assert told.startswith(f"generation {generation + 1} IS applied") and "nothing was changed" not in told
    assert node.applied()["generation"] == generation + 1
    monkeypatch.undo()
    # A chain that cannot be written beside its place (the disk fills at that very write) leaves nothing behind.
    request = node.run("cert", "request", "cantina")
    (tmp_path / "again.pem").write_text(node.sign_request(request))
    real_fsync, synced = os.fsync, [0]

    def full_at_the_chain(descriptor: int) -> None:
        synced[0] += 1
        if synced[0] == 5:  # two keys, each a file and its folder; then the chain
            raise OSError("no space left on device")
        real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", full_at_the_chain)
    node.run("cert", "load", "cantina", str(tmp_path / "again.pem"), code=1)
    monkeypatch.undo()
    assert "nothing was changed" in capsys.readouterr().err and nothing_staged()
    # What a load that was killed outright left beside the files is cleared by the next one.
    for folder, name in (
        (node.data / "keys", ".rp-cantina-access.staged.1.ab"),
        (node.parties, ".cantina-access.pem.staged.1"),
    ):
        (folder / name).write_bytes(b"left behind")
    node.run("cert", "load", "cantina", str(tmp_path / "again.pem"))
    assert nothing_staged()


def test_a_certificate_load_cut_short_is_completed_and_not_built_upon(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The process died after the keys were moved and before the set was written. No other certificate is asked
    for on top of that state; the same load, run again, finds the new key in place and completes."""
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    request = node.run("cert", "request", "cantina")
    (tmp_path / "renewed.pem").write_text(node.sign_request(request))
    custody = node.custody()
    custody.put("rp-cantina-access.prev", custody.get("rp-cantina-access"))
    custody.put("rp-cantina-access", custody.get("rp-cantina-access.next"))
    custody.remove("rp-cantina-access.next")
    node.run("cert", "request", "cantina", code=1)
    assert "a cert load was cut short" in capsys.readouterr().err
    assert custody.has("rp-cantina-access.prev") and not custody.has("rp-cantina-access.next")
    assert "applied generation" in node.run("cert", "load", "cantina", str(tmp_path / "renewed.pem"))
    Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    assert not node.custody().has("rp-cantina-access.next")
    # A request that waits for its chain is not written over, unless the operator says so.
    first = node.run("cert", "request", "cantina")
    node.run("cert", "request", "cantina", code=1)
    assert "already waiting for its chain" in capsys.readouterr().err
    (tmp_path / "first.pem").write_text(node.sign_request(first))
    assert node.run("cert", "request", "cantina", "--new") != first
    node.run("cert", "load", "cantina", str(tmp_path / "first.pem"), code=1)  # its key is gone, as was said
    # A request that cannot be made (a name no certificate may carry) does not touch the key that waits.
    waiting = node.custody().get("rp-cantina-access.next")
    node.write("cantina", name="x" * 65)
    node.run("cert", "request", "cantina", "--new", code=1)
    assert "1 to 64" in capsys.readouterr().err and node.custody().get("rp-cantina-access.next") == waiting


def test_what_a_party_file_cannot_do_to_the_node(pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A party's key has a name of its own kind: no party file can name the master secret, and no two parties one
    key. A file the set keeps holds certificates only. The root a party sends with its requests is the one that
    issued its certificate. And one party's certificate running out stops that party, not the reading of the set."""
    node = Node(tmp_path, pki)
    node.run("init")
    document = node.write("cantina", rp=party_file("cantina")["rp"] | {"key": "master"})
    request = node.run("cert", "request", "cantina")
    (tmp_path / "c.pem").write_text(node.sign_request(request))
    node.run("cert", "load", "cantina", str(tmp_path / "c.pem"))
    assert node.custody().master()[0] == 1, "the master secret is where it was"
    assert sorted(node.custody().names()) == ["master", "rp-master"]
    # Two parties, one key: neither a request for the second party's certificate nor a set is made of that.
    node.write("biblioteca", rp=document["rp"] | {"chain": "biblioteca-access.pem"})
    node.run("cert", "request", "biblioteca", "--new", code=1)
    assert "names the rp.key of cantina" in capsys.readouterr().err and not node.custody().has("rp-master.next")
    (node.parties / "biblioteca-access.pem").write_text(node.sign_request(request, host=f"biblioteca.{DOMAIN}"))
    node.run("apply", code=1)
    assert "name the same rp.key" in capsys.readouterr().err
    (node.parties / "biblioteca.json").unlink()
    # A private key left in a file of roots does not travel into the set, its backup and its repository.
    roots = (node.parties / "roots.pem").read_bytes()
    stray = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    (node.parties / "roots.pem").write_bytes(roots + stray)
    node.run("apply", code=1)
    assert (
        "holds a private key" in capsys.readouterr().err
        and b"PRIVATE KEY" not in (node.data / "applied.json").read_bytes()
    )
    (node.parties / "roots.pem").write_bytes(roots)
    # The root sent with a request must be the one above the party's certificate.
    with_root = document["rp"] | {"client_id_prefix": "x509_san_dns", "x5c_root": True, "root": "pilot-root.pem"}
    node.write("cantina", rp=with_root)
    (node.parties / "pilot-root.pem").write_bytes(pki.wallet_ca.public_bytes(serialization.Encoding.PEM))
    node.run("apply", code=1)
    assert "did not issue the last certificate" in capsys.readouterr().err
    (node.parties / "pilot-root.pem").write_bytes(node.root.public_bytes(serialization.Encoding.PEM))
    node.run("apply")
    # A certificate for the party's own key and host, issued by somebody who is not the pilot root.
    foreign_key = ec.generate_private_key(ec.SECP256R1())
    foreign = certificate("Somebody Else's CA", foreign_key, ca=True)
    slot_key = node.custody().signing_key("rp-master")
    good_chain = (node.parties / "cantina-access.pem").read_bytes()
    fake = certificate("Cantina", slot_key, (foreign, foreign_key), san=[f"cantina.{DOMAIN}"])
    (node.parties / "cantina-access.pem").write_bytes(fake.public_bytes(serialization.Encoding.PEM))
    node.write("cantina", rp=document["rp"])
    node.run("apply", code=1)
    assert "was not issued by a pilot root" in capsys.readouterr().err
    # The pilot root is replaced one party at a time: while both roots are named, either may have issued a chain.
    both = node.root.public_bytes(serialization.Encoding.PEM) + foreign.public_bytes(serialization.Encoding.PEM)
    Path(node.environ["VERIFIER_PILOT_ROOT"]).write_bytes(both)
    node.run("apply")
    Path(node.environ["VERIFIER_PILOT_ROOT"]).write_bytes(node.root.public_bytes(serialization.Encoding.PEM))
    (node.parties / "cantina-access.pem").write_bytes(good_chain)
    node.write("cantina", rp=with_root)
    node.run("apply")
    sent = Applied(node.data, node.custody(), env="test", domain=DOMAIN).current()["cantina"].pilot
    assert sent.x5c_root and sent.root == node.root and sent.signing is not None
    # A second party whose certificate ends in two days; three days on, the set still reads, both parties in it.
    node.write("biblioteca")
    request = node.run("cert", "request", "biblioteca")
    soon = dt.datetime.now(dt.UTC) + dt.timedelta(days=2)
    (tmp_path / "b.pem").write_text(node.sign_request(request, not_after=soon))
    node.run("cert", "load", "biblioteca", str(tmp_path / "b.pem"))
    later = dt.datetime.now(dt.UTC).timestamp() + 3 * 86400
    running = Applied(node.data, node.custody(), env="test", domain=DOMAIN)
    running.reload(later)
    assert set(running.current()) == {"cantina", "biblioteca"}
    # But a certificate that has run out is not put into a set.
    node.write("biblioteca", support="+351 220 000 001")
    (node.parties / "biblioteca-access.pem").write_text(
        node.sign_request(
            request, not_before=dt.datetime(2019, 1, 1, tzinfo=dt.UTC), not_after=dt.datetime(2020, 1, 1, tzinfo=dt.UTC)
        )
    )
    node.run("apply", code=1)
    assert "outside its validity" in capsys.readouterr().err
    # An older set, however well authenticated, is not put back over a newer one.
    generation = running.generation
    newer = (node.data / "applied.json").read_text()
    node.write("biblioteca")
    (node.parties / "biblioteca-access.pem").write_text((tmp_path / "b.pem").read_text())
    node.write("cantina", rp=with_root, support="+351 220 000 002")
    node.run("apply")
    running.reload()
    assert running.generation == generation + 1
    (node.data / "applied.json").write_text(newer)
    with pytest.raises(AppliedError, match="older than the one held"):
        running.reload()


def test_opening_hours_end_after_they_begin(pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A window that would cross midnight is written as two: the probe counts a party's minutes by these hours, and
    one it cannot read would count none."""
    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    night = {"tz": "Europe/Lisbon", "days": [5], "from": "22:00", "to": "02:00"}
    node.write("cantina", opening_hours=night)
    node.run("apply", code=1)
    assert "must end after it begins" in capsys.readouterr().err
    node.write("cantina", opening_hours=[night | {"to": "23:59"}, night | {"days": [6], "from": "00:00"}])
    assert "~ cantina: opening_hours" in node.run("apply"), "written as two windows, it reads"


def test_a_backup_is_checked_against_the_node_key_before_it_is_relied_on(
    pki: Pki, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """backup check opens every wrapped key of an unpacked backup's data folder under this node's key and verifies
    its applied set: yes for the node's own backup, and no, saying which, for one made under another key, one that
    lacks a key, one whose set was written elsewhere, and a folder that is no data folder. It changes nothing."""
    import shutil

    node = Node(tmp_path, pki)
    node.run("init")
    node.write("cantina")
    node.slot("cantina", tmp_path)
    backup = tmp_path / "unpacked" / "data"
    backup.mkdir(parents=True)
    shutil.copytree(node.data / "keys", backup / "keys")
    shutil.copy(node.data / "applied.json", backup / "applied.json")
    log = (node.data / "operator.log").read_text()
    said = node.run("backup", "check", str(backup))
    assert "2 keys open under this node's key: master, rp-cantina-access" in said
    assert "the applied set verifies: generation 1, env test, 1 parties, 0 tills" in said
    assert (node.data / "operator.log").read_text() == log, "a command that only reads writes no line"
    assert "2 keys open" in node.run("backup", "check", str(node.data)), "the node's own data folder too"
    # After key rotate k0 the backup made before it no longer opens: that is the check the rotation asks for.
    other = Node(tmp_path / "other", pki)
    other.run("init")
    other.run("backup", "check", str(backup), code=1)
    err = capsys.readouterr().err
    assert "2 of 2 keys" in err and "cannot be used with this node's key" in err
    assert "the key master is not there, or does not unwrap" in err and "the key rp-cantina-access is not" in err
    # A set that this deployment's commands did not write, under keys that do open.
    forged = json.loads((backup / "applied.json").read_text()) | {"generation": 99}
    (backup / "applied.json").write_text(json.dumps(forged))
    node.run("backup", "check", str(backup), code=1)
    assert "its applied set does not verify" in capsys.readouterr().err
    shutil.copy(node.data / "applied.json", backup / "applied.json")
    # The key of a party of the set is not in the archive.
    (backup / "keys" / "rp-cantina-access").unlink()
    node.run("backup", "check", str(backup), code=1)
    err = capsys.readouterr().err
    assert "lacks the request-signing key of a party of its own set: rp-cantina-access" in err
    for wrong in (tmp_path, tmp_path / "nowhere", backup / "keys"):
        node.run("backup", "check", str(wrong), code=1)
        assert "is not a data folder" in capsys.readouterr().err
    assert sorted(path.name for path in (node.data / "keys").iterdir()) == ["master", "rp-cantina-access"]

    # What the command is for. A backup made while the node key is being rotated holds each key twice: it opens
    # under the key in use and, once the files are swapped, under the new one, and under no other.
    new = node.k0.with_name("k0.new")
    new.write_bytes(os.urandom(32))
    new.chmod(0o600)
    old_key = node.k0.read_bytes()
    node.environ["VERIFIER_WRAP_KEY_NEW_FILE"] = str(new)
    node.run("key", "rotate", "k0")
    during = tmp_path / "during" / "data"
    shutil.copytree(node.data / "keys", during / "keys")
    shutil.copy(node.data / "applied.json", during / "applied.json")
    assert "2 keys open" in node.run("backup", "check", str(during))
    node.k0.write_bytes(new.read_bytes())
    del node.environ["VERIFIER_WRAP_KEY_NEW_FILE"]
    assert "2 keys open" in node.run("backup", "check", str(during)), "after the swap, under the new key"
    node.custody().settle()
    settled = tmp_path / "settled" / "data"
    shutil.copytree(node.data / "keys", settled / "keys")
    shutil.copy(node.data / "applied.json", settled / "applied.json")
    assert "2 keys open" in node.run("backup", "check", str(settled))
    node.k0.write_bytes(old_key)
    node.run("backup", "check", str(settled), code=1)
    assert "cannot be used with this node's key" in capsys.readouterr().err, "the old key opens nothing made since"
    node.k0.write_bytes(new.read_bytes())
    # A backup made between the two halves of a master rotation: the set verifies under the secret before, and
    # the operator is told to finish the rotation after a restore.
    node.custody().make_master()
    shutil.rmtree(settled)
    shutil.copytree(node.data / "keys", settled / "keys")
    shutil.copy(node.data / "applied.json", settled / "applied.json")
    said = node.run("backup", "check", str(settled))
    assert "3 keys open" in said and "run key rotate master again after a restore" in said
