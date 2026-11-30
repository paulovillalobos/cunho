"""A W3C Verifiable Credential as a JWT presented to a party through the verifier (format jwt_vc_json, OpenID4VP 1.0
Appendix B.1: src/cunho_verifier/jwtvc.py): VCDM 1.1 (the credential in the vc claim) and VCDM 2.0 (the credential
the payload), in a Verifiable Presentation the holder signs for this session. Another holder's
credential presented by someone who is not its subject, and a credential with no issuer of its own, never pass
here, and nor does anything that is not exactly one credential of a listed
issuer, bound to the key that signed the presentation for this very request, with a status list that says valid."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho_verifier import jwtvc
from cunho_verifier.app import Settings, create_app
from cunho_verifier.parties import Parties, PartiesError
from tests.demo import vc_jwt
from tests.demo.test_verifier import VCT
from tests.demo.test_verifier_mdoc_service import post, read_verdict, request_of, start
from tests.engine.helpers import certificate, pem

KEY = "key-of-the-school"
PARTY = "escola"
ISS = "https://vc.issuer.test"
NAME = "vc.issuer.test"
STATUS_NAME = "status.vc.issuer.test"
LIST = f"{ISS}/status/1"  # a Bitstring Status List, purpose revocation
SUSPENDED = f"{ISS}/status/2"  # one of purpose suspension
LIST_2021 = f"{ISS}/status/3"  # a StatusList2021 credential (VCDM 1.1), purpose revocation
TOKEN = f"{ISS}/status/4"  # an IETF Token Status List (statuslist+jwt), as an SD-JWT VC's
TYPE = "UniversityDegreeCredential"
CLAIMS = ["degree", "given_name"]
SIZE = 8 * 2048  # bits of each list
SIGNING = x509.KeyUsage(True, False, False, False, False, False, False, False, False)  # digitalSignature alone


def leaf(
    name: str, root: x509.Certificate, root_key: ec.EllipticCurvePrivateKey, key: Any = None
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """A signing certificate under root carrying name, as an issuer's CA makes one."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    named = x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key())
    held = [(x509.SubjectAlternativeName([x509.DNSName(name)]), False), (named, False), (SIGNING, True)]
    return certificate(f"Signer {name}", key, (root, root_key), extensions=held), key


def x5c(*certs: x509.Certificate) -> list[str]:
    return [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode() for cert in certs]


@dataclasses.dataclass
class World:
    """The issuer under test (its root, its credential signer, its status-list signer, a key it once signed lists
    with) and its status host; the holder Alice and someone else, Mallory."""

    folder: Path
    root: x509.Certificate
    root_key: ec.EllipticCurvePrivateKey
    card: x509.Certificate
    card_key: ec.EllipticCurvePrivateKey
    lister: x509.Certificate
    lister_key: ec.EllipticCurvePrivateKey
    old: x509.Certificate
    old_key: ec.EllipticCurvePrivateKey
    did_issuer: ed25519.Ed25519PrivateKey
    alice: ec.EllipticCurvePrivateKey
    mallory: ec.EllipticCurvePrivateKey
    set_bits: dict[str, set[int]] = dataclasses.field(default_factory=dict)

    @property
    def alice_did(self) -> str:
        return vc_jwt.did_jwk(self.alice.public_key())

    def issue(
        self,
        payload: dict[str, Any],
        *,
        key: Any = None,
        header: dict[str, Any] | None = None,
        raw: bytes | None = None,
    ) -> str:
        """A credential signed by the issuer's credential signer (or key, with header)."""
        return vc_jwt.sign(
            key or self.card_key, header or {"alg": "ES256", "typ": "JWT", "x5c": x5c(self.card)}, payload, raw
        )

    def degree(
        self, version: str = "1.1", subject: dict[str, Any] | None = None, status: Any = "default", **more: Any
    ) -> dict[str, Any]:
        """Alice's degree, as the issuer makes it, with a revocation and a suspension entry at index 5."""
        now = int(time.time())
        subject = subject or {
            "id": self.alice_did,
            "degree": "Engenharia Informática",
            "given_name": "Ana",
            "family_name": "Silva",
        }
        made = vc_jwt.credential11 if version == "1.1" else vc_jwt.credential20
        payload = made(ISS, subject, [TYPE], issued=now - 3600, ends=now + 86400 * 365)
        entries = (
            [vc_jwt.status_entry(LIST, 5), vc_jwt.status_entry(SUSPENDED, 5, "suspension")]
            if status == "default"
            else status
        )
        if entries is not None:
            (payload["vc"] if version == "1.1" else payload)["credentialStatus"] = entries
        return payload | more

    def token(self, uri: str) -> str | None:
        """The status host's Token Status List (draft-ietf-oauth-status-list), LSB first, by the same signer."""
        if uri != TOKEN:
            return None
        data = bytearray(SIZE // 8)
        for index in self.set_bits.get(uri, set()):
            data[index // 8] |= 1 << (index % 8)
        lst = vc_jwt.b64u(zlib.compress(bytes(data)))
        payload = {"sub": uri, "iat": int(time.time()), "status_list": {"bits": 1, "lst": lst}}
        return vc_jwt.sign(self.lister_key, {"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c(self.lister)}, payload)

    def lists(self, uri: str) -> str | None:
        """The status host: each list, signed now by the status-list signer."""
        purpose = "suspension" if uri == SUSPENDED else "revocation"
        bits = {index: 1 for index in self.set_bits.get(uri, set())}
        encoded = vc_jwt.bitstring(SIZE, bits)
        if uri == LIST_2021:
            made = vc_jwt.list_credential(
                uri, ISS, purpose, encoded[1:], issued=int(time.time()), kind="StatusList2021"
            )
            return vc_jwt.sign(self.lister_key, {"alg": "ES256", "typ": "JWT", "x5c": x5c(self.lister)}, made)
        if uri not in (LIST, SUSPENDED):
            return None
        made = vc_jwt.list_credential(uri, ISS, purpose, encoded, issued=int(time.time()))
        return vc_jwt.sign(self.lister_key, {"alg": "ES256", "typ": "vc+jwt", "x5c": x5c(self.lister)}, made)


@pytest.fixture
def world(tmp_path: Path) -> World:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = certificate("VC Test Root", root_key, ca=True)
    card, card_key = leaf(NAME, root, root_key)
    lister, lister_key = leaf(STATUS_NAME, root, root_key)
    old, old_key = leaf(NAME, root, root_key)
    folder = tmp_path / "conf"
    folder.mkdir()
    made = World(
        folder,
        root,
        root_key,
        card,
        card_key,
        lister,
        lister_key,
        old,
        old_key,
        ed25519.Ed25519PrivateKey.generate(),
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    (folder / "vc-root.pem").write_bytes(pem(root))
    sample = made.degree(subject={"id": vc_jwt.did_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())})
    (folder / "vc-sample.txt").write_text(made.issue(sample))
    did = vc_jwt.did_key(made.did_issuer.public_key())
    pinned = vc_jwt.credential20(did, {"id": made.alice_did}, [TYPE], issued=int(time.time()) - 60)
    (folder / "did-sample.txt").write_text(made.issue(pinned, key=made.did_issuer, header={"alg": "EdDSA", "kid": did}))
    return made


def entry(**overrides: Any) -> dict[str, Any]:
    made = {
        "id": "universidade-vc",
        "class": "eaa",
        "format": "jwt_vc_json",
        "anchors": "vc-root.pem",
        "name": NAME,
        "iss": ISS,
        "types": [TYPE],
        "eku": [],
        "sample": "vc-sample.txt",
        "status": {
            "lists": [LIST, SUSPENDED, LIST_2021],
            "signers": [STATUS_NAME],
            "max_issued_age": 86400,
            "form": "vc",
        },
    }
    return made | overrides


def did_entry(world: World, **overrides: Any) -> dict[str, Any]:
    """An issuer known by its did:key (as some issuers are), its key pinned by the operator."""
    did = vc_jwt.did_key(world.did_issuer.public_key())
    made = entry(id="universidade-did", iss=did, sample="did-sample.txt")
    del made["name"]
    made["signer_keys"] = [vc_jwt.fingerprint(world.did_issuer.public_key())]
    # Its lists come under the list signer's certificate: their root, said (a DID issuer has none of its own).
    made["status"] = made["status"] | {"anchors": "vc-root.pem"}
    return made | overrides


def query(**overrides: Any) -> dict[str, Any]:
    made = {
        "format": "jwt_vc_json",
        "type": TYPE,
        "type_values": [["VerifiableCredential", TYPE]],
        "claims": CLAIMS,
        "issuers": ["universidade-vc"],
        "max_status_age": 600,
    }
    return made | overrides


def school(*entries: dict[str, Any], **queries: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": PARTY,
        "name": "Escola (teste)",
        "purpose": "Verificar diplomas",
        "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
        "issuers": list(entries) or [entry()],
        "registered": CLAIMS,
        "queries": queries or {"diploma": query()},
    }


def write(world: World, *parties: dict[str, Any]) -> Path:
    path = world.folder / "parties.json"
    path.write_text(json.dumps({"parties": list(parties) or [school()]}))
    return path


@dataclasses.dataclass
class Node:
    client: TestClient
    world: World
    lines: list[str] = dataclasses.field(default_factory=list)  # what the verifier logged

    def refresh(self) -> None:
        self.client.app.state.statuses.refresh()  # type: ignore[attr-defined]

    def ask(self, name: str = "diploma") -> tuple[dict[str, Any], dict[str, Any]]:
        made = start(self.client, PARTY, KEY, name)
        return made, request_of(self.client, made["link"])

    def answer(self, request: dict[str, Any], vp: str) -> Any:
        return post(self.client, request, vp)

    def verdict(self, made: dict[str, Any]) -> Any:
        return read_verdict(self.client, made, PARTY, KEY)

    def present(
        self,
        credentials: list[str],
        holder: Any = None,
        version: str = "1.1",
        name: str = "diploma",
        **more: Any,
    ) -> Any:
        """A session, answered by the holder (Alice unless said) with credentials in a VP for its nonce and
        client_id; its verdict as the party reads it. The wallet is answered 200 for a verdict, 400 for a hint."""
        made, request = self.ask(name)
        kwargs: dict[str, Any] = {"nonce": request["nonce"], "aud": request["client_id"], "iat": int(time.time())}
        vp = vc_jwt.presentation(credentials, holder or self.world.alice, version=version, **(kwargs | more))
        answered = self.answer(request, vp)
        said = self.verdict(made)
        assert answered.status_code == (400 if said.get("state") == "fetched" else 200), answered.text
        return said

    def why(self, credentials: list[str], holder: Any = None, version: str = "1.1", **more: Any) -> str:
        """The hint an answer is, as the log names it (its code and flag): the session stays open, nothing was
        accepted or refused."""
        start = len(self.lines)
        assert hinted(self.present(credentials, holder, version, **more))
        said = [line for line in self.lines[start:] if line.startswith("hint: ")]
        return said[-1].removeprefix("hint: ").split(" [")[0]


@pytest.fixture
def node_for(world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Node]:
    def make(*parties: dict[str, Any]) -> Node:
        settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, None, write(world, *parties))
        app = create_app(settings, fetch_list=world.token, fetch_vc_list=world.lists)
        node = Node(TestClient(app), world)
        monkeypatch.setattr(module, "log", lambda line, keep=False: node.lines.append(line))
        node.refresh()
        return node

    return make


def outcome(verdict: Any) -> tuple[str, str]:
    """A verdict's state and code (its sentence for a screen aside)."""
    return verdict.get("state"), verdict.get("code")


def hinted(verdict: Any) -> bool:
    """The session is still open, with the answer counted as a hint: nothing was accepted or refused."""
    return bool(verdict.get("state") == "fetched" and verdict.get("hints", 0) >= 1)


# Accepted, with its status checked: VCDM 1.1 and 2.0.


def test_an_honest_vcdm11_credential_is_asked_and_accepted(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    made, request = node.ask()
    [card] = request["dcql_query"]["credentials"]
    assert card["format"] == "jwt_vc_json"
    assert card["meta"] == {"type_values": [["VerifiableCredential", TYPE]]}
    assert [c["path"] for c in card["claims"]] == [["credentialSubject", name] for name in CLAIMS]
    assert request["client_metadata"]["vp_formats_supported"]["jwt_vc_json"] == {
        "alg_values": ["ES256", "ES384", "EdDSA"]
    }
    vp = vc_jwt.presentation(
        [world.issue(world.degree())],
        world.alice,
        nonce=request["nonce"],
        aud=request["client_id"],
        iat=int(time.time()),
        iss=world.alice_did,
    )
    assert node.answer(request, vp).status_code == 200
    said = node.verdict(made)
    # The claims asked for and nothing else: family_name was in the credential and is not asked.
    assert said == {
        "state": "accepted",
        "claims": {"degree": "Engenharia Informática", "given_name": "Ana"},
        "issuer": ISS,
        "issuer_id": "universidade-vc",
    }
    assert "Silva" not in json.dumps(said)
    described = node.client.get(f"/v1/parties/{PARTY}", headers={"Authorization": f"Bearer {KEY}"}).json()
    assert described["queries"]["diploma"]["format"] == "jwt_vc_json"


def test_an_honest_vcdm20_credential_bound_by_did_key_is_accepted(world: World, node_for: Callable[..., Node]) -> None:
    holder = ed25519.Ed25519PrivateKey.generate()
    subject = {"id": vc_jwt.did_key(holder.public_key()), "degree": "Direito", "given_name": "Rui"}
    node = node_for()
    said = node.present([world.issue(world.degree("2.0", subject))], holder, "2.0")
    assert said["state"] == "accepted" and said["claims"] == {"degree": "Direito", "given_name": "Rui"}


def test_a_credential_bound_by_cnf_and_a_statuslist2021_is_accepted(
    world: World, node_for: Callable[..., Node]
) -> None:
    subject = {"degree": "Medicina", "given_name": "Eva"}
    status = vc_jwt.status_entry(LIST_2021, 9, kind="StatusList2021Entry")
    payload = world.degree(subject=subject, status=status, cnf={"jwk": vc_jwt.jwk(world.alice.public_key())})
    node = node_for()
    assert node.present([world.issue(payload)])["state"] == "accepted"
    world.set_bits[LIST_2021] = {9}
    node.refresh()
    assert outcome(node.present([world.issue(payload)])) == ("refused", "revoked")


def test_a_vc_type_outside_the_query_is_refused(world: World, node_for: Callable[..., Node]) -> None:
    payload = world.degree()
    payload["vc"]["type"] = ["VerifiableCredential", "SomethingElse"]
    assert outcome(node_for().present([world.issue(payload)])) == ("refused", "type")


# Holder binding and the issuer's own name.


def test_another_holders_credential_presented_by_someone_else_is_never_taken(
    world: World, node_for: Callable[..., Node]
) -> None:
    node = node_for()
    alices = world.issue(world.degree())
    # Mallory wraps Alice's credential in a presentation signed with her own key, naming herself as its issuer.
    mallory = vc_jwt.did_jwk(world.mallory.public_key())
    assert node.why([alices], world.mallory, iss=mallory) == "key_binding"
    # Or naming Alice, still signed by Mallory.
    assert node.why([alices], world.mallory, iss=world.alice_did) == "key_binding"
    # Or with a header that names Alice's key, still signed by Mallory.
    header = {"alg": "ES256", "typ": "JWT", "jwk": vc_jwt.jwk(world.alice.public_key())}
    assert node.why([alices], world.mallory, header=header) == "key_binding"
    # Alice herself is accepted.
    assert node.present([alices])["state"] == "accepted"


def test_a_credential_without_an_issuer_of_its_own_is_never_taken(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    mallory_did = vc_jwt.did_jwk(world.mallory.public_key())
    # Self-issued: iss is Mallory, no issuer inside vc, signed with her own key (no certificate).
    subject = {"id": mallory_did, "degree": "Doutoramento", "given_name": "Mallory"}
    own = vc_jwt.credential11(mallory_did, subject, [TYPE], issued=int(time.time()) - 60)
    del own["vc"]["issuer"]
    own["vc"]["credentialStatus"] = vc_jwt.status_entry(LIST, 1)
    signed = world.issue(own, key=world.mallory, header={"alg": "ES256", "kid": f"{mallory_did}#0"})
    assert node.why([signed], world.mallory) == "issuer_not_listed (unpinned_key)"
    # No iss at all, vc.issuer the listed issuer's, signed by the listed issuer.
    payload = world.degree()
    del payload["iss"]
    payload["vc"]["issuer"] = ISS
    assert node.why([world.issue(payload)]) == "malformed (issuer)"
    # iss the listed issuer's, vc.issuer another (each reader would name a different issuer).
    payload = world.degree()
    payload["vc"]["issuer"] = {"id": "https://other.test"}
    assert node.why([world.issue(payload)]) == "malformed (issuer)"
    # VCDM 2.0: no issuer member at all.
    payload = world.degree("2.0")
    del payload["issuer"]
    assert node.why([world.issue(payload)]) == "malformed (issuer)"


def test_a_credential_bound_to_no_key_is_never_taken(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    unbound = world.degree(subject={"degree": "Arquitectura", "given_name": "Ana"})
    assert node.why([world.issue(unbound)]) == "key_binding (holder_binding)"
    # A subject DID that cannot be read here (no resolution over the network) binds nothing either.
    elsewhere = world.degree(subject={"id": "did:web:alice.example", "degree": "Arquitectura", "given_name": "Ana"})
    assert node.why([world.issue(elsewhere)]) == "key_binding (holder_binding)"
    # Two bindings that name two keys bind nothing.
    both = world.degree(cnf={"jwk": vc_jwt.jwk(world.mallory.public_key())})
    assert node.why([world.issue(both)], world.mallory) == "key_binding (holder_binding)"
    assert node.why([world.issue(both)]) == "key_binding (holder_binding)"


# The presentation: this request's nonce and audience, once, recent, exactly the credential asked.


def test_nonce_and_audience_must_be_this_requests(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    card = world.issue(world.degree())
    assert node.why([card], nonce="another-nonce") == "key_binding"
    assert node.why([card], nonce=None) == "key_binding"
    assert node.why([card], aud="x509_san_dns:elsewhere.test") == "key_binding"
    assert node.why([card], aud=None) == "key_binding"
    assert node.why([card], iat=int(time.time()) - 3600) == "key_binding"
    assert node.why([card], iat=int(time.time()) + 3600) == "key_binding"
    assert node.present([card])["state"] == "accepted"


def test_a_presentation_counts_once(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    made, request = node.ask()
    vp = vc_jwt.presentation(
        [world.issue(world.degree())],
        world.alice,
        nonce=request["nonce"],
        aud=request["client_id"],
        iat=int(time.time()),
    )
    assert node.answer(request, vp).status_code == 200
    assert node.verdict(made)["state"] == "accepted"
    # The same presentation again: the session has its verdict, and another session has another nonce.
    assert node.answer(request, vp).json() == {"error": "session_over"}
    other, other_request = node.ask()
    assert node.answer(other_request, vp).status_code == 400
    assert hinted(node.verdict(other))


def test_a_presentation_holding_another_credential_than_the_one_asked_is_not_taken(
    world: World, node_for: Callable[..., Node]
) -> None:
    node = node_for()
    card = world.issue(world.degree())
    assert node.why([card, card]) == "malformed (credentials)"
    assert node.why([card, world.issue(world.degree("2.0"))]) == "malformed (credentials)"
    assert node.why([]) == "malformed (credentials)"


# Algorithms.


def test_none_and_algorithm_confusion_are_refused(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    payload = world.degree()
    head = vc_jwt.part({"alg": "none", "typ": "JWT", "x5c": x5c(world.card)})
    assert node.why([f"{head}.{vc_jwt.part(payload)}."]) == "malformed (jwt)"
    assert node.why([f"{head}.{vc_jwt.part(payload)}.AAAA"]) == "malformed (header)"
    # An ES384 header over an ES256 signature, and the reverse claim of a P-256 key.
    assert node.why([world.issue(payload, header={"alg": "ES384", "x5c": x5c(world.card)})]) == "signature"
    assert node.why([world.issue(payload, header={"alg": "EdDSA", "x5c": x5c(world.card)})]) == "signature"
    # HS256 keyed with the issuer's public key, as a verifier that takes alg from the header would check it.
    public = world.card.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    hs_head = vc_jwt.part({"alg": "HS256", "typ": "JWT", "x5c": x5c(world.card)})
    signing = f"{hs_head}.{vc_jwt.part(payload)}"
    tag = vc_jwt.b64u(hmac.new(public, signing.encode(), "sha256").digest())
    assert node.why([f"{signing}.{tag}"]) == "malformed (header)"
    # The presentation signed with alg none.
    _, request = node.ask()
    vp_head = vc_jwt.part({"alg": "none", "typ": "JWT"})
    body = {
        "vp": {"verifiableCredential": [world.issue(payload)]},
        "nonce": request["nonce"],
        "aud": request["client_id"],
    }
    assert node.answer(request, f"{vp_head}.{vc_jwt.part(body | {'iat': int(time.time())})}.").status_code == 400
    assert node.present([world.issue(payload)])["state"] == "accepted"


# The issuer: its x5c under the entry's root, its role, its keys; a DID issuer only where its key is pinned.


def test_a_certificate_not_under_the_entrys_root_signs_nothing(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    other_key = ec.generate_private_key(ec.SECP256R1())
    other_root = certificate("Some Other Root", other_key, ca=True)
    stranger, stranger_key = leaf(NAME, other_root, other_key)
    payload = world.degree()
    signed = world.issue(payload, key=stranger_key, header={"alg": "ES256", "x5c": x5c(stranger, other_root)})
    said = node.present([signed])
    assert hinted(said) and said["unlisted"] == 1
    # A self-signed certificate of the issuer's name: the same.
    selfish_key = ec.generate_private_key(ec.SECP256R1())
    selfish = certificate("vc.issuer.test", selfish_key, san=[NAME])
    assert (
        node.why([world.issue(payload, key=selfish_key, header={"alg": "ES256", "x5c": x5c(selfish)})])
        == "issuer_not_listed"
    )


def test_a_status_list_signer_and_a_former_key_sign_no_credential(world: World, node_for: Callable[..., Node]) -> None:
    former = entry(status=entry()["status"] | {"former": [vc_jwt.fingerprint(world.old_key.public_key())]})
    node = node_for(school(former))
    payload = world.degree()
    by_lister = world.issue(payload, key=world.lister_key, header={"alg": "ES256", "x5c": x5c(world.lister)})
    assert node.why([by_lister]) == "issuer_not_listed"
    by_old = world.issue(payload, key=world.old_key, header={"alg": "ES256", "x5c": x5c(world.old)})
    assert node.why([by_old]) == "issuer_not_listed"
    assert node.present([world.issue(payload)])["state"] == "accepted"


def test_a_did_key_issuer_is_taken_only_where_its_key_is_pinned(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for(school(entry(), did_entry(world), diploma=query(issuers=["universidade-did"])))
    did = vc_jwt.did_key(world.did_issuer.public_key())
    payload = world.degree("2.0", iss=did, issuer=did)
    pinned = world.issue(payload, key=world.did_issuer, header={"alg": "EdDSA", "kid": f"{did}#{did[8:]}"})
    said = node.present([pinned])
    assert said["state"] == "accepted" and said["issuer_id"] == "universidade-did"
    # Another did:key, not pinned: nobody's.
    other = ed25519.Ed25519PrivateKey.generate()
    other_did = vc_jwt.did_key(other.public_key())
    payload = world.degree("2.0", iss=other_did, issuer=other_did)
    assert (
        node.why([world.issue(payload, key=other, header={"alg": "EdDSA", "kid": other_did})])
        == "issuer_not_listed (unpinned_key)"
    )
    # The pinned DID named as iss, the credential signed by another key that its header names.
    header = {"alg": "EdDSA", "jwk": vc_jwt.jwk(other.public_key())}
    assert node.why([world.issue(world.degree("2.0", iss=did, issuer=did), key=other, header=header)]) == "signature"
    # The https issuer's own query takes no credential of a key a header names, without x5c: nothing pins it.
    node = node_for()
    header = {"alg": "ES256", "jwk": vc_jwt.jwk(world.card_key.public_key())}  # the issuer's very key, with no x5c
    assert node.why([world.issue(world.degree(), header=header)]) == "issuer_not_listed (unpinned_key)"


def test_a_did_issuer_entry_needs_its_key_pinned(world: World) -> None:
    unpinned = did_entry(world)
    del unpinned["signer_keys"]
    with pytest.raises(PartiesError, match="signer_keys"):
        Parties(write(world, school(entry(), unpinned)))
    elsewhere = did_entry(world, iss="did:web:issuer.example")
    with pytest.raises(PartiesError, match="did:key or did:jwk"):
        Parties(write(world, school(entry(), elsewhere)))
    other = ed25519.Ed25519PrivateKey.generate()
    wrong = did_entry(world, signer_keys=[vc_jwt.fingerprint(other.public_key())])
    with pytest.raises(PartiesError):
        Parties(write(world, school(entry(), wrong)))


# Status: revoked, suspended, an unknown kind, none.


def test_revoked_and_suspended_by_a_bitstring_status_list(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    card = world.issue(world.degree())
    world.set_bits[SUSPENDED] = {5}
    node.refresh()
    assert outcome(node.present([card])) == ("refused", "suspended")
    world.set_bits[LIST] = {5}
    node.refresh()
    assert outcome(node.present([card])) == ("refused", "revoked")
    world.set_bits = {LIST: {4, 6}, SUSPENDED: {4, 6}}  # its neighbours, as the bit order reads them
    node.refresh()
    assert node.present([card])["state"] == "accepted"


def test_a_token_status_list_is_read_as_for_an_sd_jwt_vc(world: World, node_for: Callable[..., Node]) -> None:
    """A VC that carries status.status_list (as an SD-JWT VC does) is judged by the entry's Token Status List; a
    W3C entry of the same credential names a list of another form, which decides nothing."""
    tokens = entry(status={"lists": [TOKEN], "signers": [STATUS_NAME], "max_issued_age": 86400})
    node = node_for(school(tokens))
    payload = world.degree(status=None)
    payload["status"] = {"status_list": {"uri": TOKEN, "idx": 7}}
    assert node.present([world.issue(payload)])["state"] == "accepted"
    world.set_bits[TOKEN] = {7}
    node.refresh()
    assert outcome(node.present([world.issue(payload)])) == ("refused", "revoked")
    both = world.degree()  # its Bitstring entries name lists this entry does not
    both["status"] = {"status_list": {"uri": TOKEN, "idx": 8}}
    assert outcome(node.present([world.issue(both)])) == ("try_again", "status_unmapped")


def test_a_status_of_another_kind_or_none_is_refused(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    unknown = vc_jwt.status_entry(LIST, 5, kind="RevocationList2020Status")
    assert outcome(node.present([world.issue(world.degree(status=unknown))])) == ("refused", "no_status")
    message = vc_jwt.status_entry(LIST, 5, purpose="message")
    assert outcome(node.present([world.issue(world.degree(status=message))])) == ("refused", "no_status")
    assert outcome(node.present([world.issue(world.degree(status=None))])) == ("refused", "no_status")
    # A list the entry does not name, and an index past the list's end: not the holder's fault.
    elsewhere = vc_jwt.status_entry(f"{ISS}/status/9", 5)
    said = node.present([world.issue(world.degree(status=elsewhere))])
    assert outcome(said) == ("try_again", "status_unmapped")
    past = vc_jwt.status_entry(LIST, SIZE + 1)
    said = node.present([world.issue(world.degree(status=past))])
    assert outcome(said) == ("try_again", "status_unavailable")
    # A revocation entry that names the suspension list: not what that list says.
    crossed = vc_jwt.status_entry(SUSPENDED, 5)
    said = node.present([world.issue(world.degree(status=crossed))])
    assert outcome(said) == ("try_again", "status_unavailable")


# Dates, and strict JSON.


def test_expired_by_one_date_and_not_the_other_is_expired(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    now = int(time.time())
    payload = world.degree()
    payload["vc"]["expirationDate"] = vc_jwt.moment(now - 86400)  # exp still says next year
    assert outcome(node.present([world.issue(payload)])) == ("refused", "credential_expired")
    payload = world.degree("2.0", exp=now + 86400)
    payload["validUntil"] = vc_jwt.moment(now - 86400)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "credential_expired")
    payload = world.degree("2.0")
    payload["validFrom"] = vc_jwt.moment(now + 86400)
    assert outcome(node.present([world.issue(payload)])) == ("refused", "not_yet_valid")
    payload = world.degree()
    payload["nbf"] = now + 86400  # issuanceDate says an hour ago
    assert outcome(node.present([world.issue(payload)])) == ("refused", "not_yet_valid")


def test_duplicate_members_and_an_ambiguous_shape_are_never_read(world: World, node_for: Callable[..., Node]) -> None:
    node = node_for()
    payload = world.degree()
    body = json.dumps(payload)
    twice = body.replace('"iss": "https://vc.issuer.test"', '"iss": "https://vc.issuer.test", "iss": "https://x.test"')
    assert twice != body
    assert node.why([world.issue(payload, raw=twice.encode())]) == "malformed (jwt)"
    # Both a vc claim and a top-level @context: which credential is it?
    assert hinted(
        node.present([world.issue(world.degree() | {"@context": [vc_jwt.V2], "type": ["VerifiableCredential"]})])
    )
    # A presentation with a member twice.
    _, request = node.ask()
    vp = {"vp": {"verifiableCredential": [world.issue(world.degree())]}, "nonce": request["nonce"]}
    raw = json.dumps(vp | {"aud": request["client_id"], "iat": int(time.time())})
    raw = raw.replace('"nonce":', '"nonce": "x", "nonce":')
    assert node.answer(request, vc_jwt.sign(world.alice, {"alg": "ES256"}, None, raw.encode())).status_code == 400


# The reader itself.


def test_did_key_and_did_jwk_read_alike_and_canonically() -> None:
    for key in (
        ec.generate_private_key(ec.SECP256R1()).public_key(),
        ed25519.Ed25519PrivateKey.generate().public_key(),
    ):
        for did in (vc_jwt.did_key(key), vc_jwt.did_jwk(key)):
            read = jwtvc.did_public_key(did)
            assert read is not None and jwtvc.key_fingerprint(read) == vc_jwt.fingerprint(key)
    p256 = vc_jwt.did_key(ec.generate_private_key(ec.SECP256R1()).public_key())
    assert jwtvc.did_public_key(p256 + "1") is None  # not the key's one spelling
    assert jwtvc.did_public_key("did:web:issuer.example") is None  # never resolved
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    assert jwtvc.did_public_key(vc_jwt.did_jwk(p384)) is not None  # did:jwk of P-384, as a holder's
    private = vc_jwt.jwk(p384) | {"d": "AAAA"}
    assert jwtvc.did_public_key("did:jwk:" + vc_jwt.part(private)) is None
    assert jwtvc.compact("a.b") is None and jwtvc.compact("a.b.c.d") is None and jwtvc.compact("a..c") is None


def test_the_fingerprint_of_a_did_issuers_key_is_printed_with_no_node() -> None:
    import io

    from cunho_verifier.cli import main

    key = ed25519.Ed25519PrivateKey.generate().public_key()
    out = io.StringIO()
    assert main(["key", "fingerprint", vc_jwt.did_key(key)], out=out) == 0
    assert out.getvalue().split()[0] == vc_jwt.fingerprint(key)
    assert main(["key", "fingerprint", "did:web:issuer.example"], out=io.StringIO()) != 0
