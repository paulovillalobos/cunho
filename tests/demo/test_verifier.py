"""The demo's canteen (src/cunho_verifier): a student card issued by cunho, presented as a wallet presents it, what
the canteen refuses, and what ends nothing because it is not a holder's authentic answer. The issuer is the engine's,
with the test PKI; the canteen trusts that PKI's root."""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import json
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from fastapi.testclient import TestClient

import cunho_verifier.app as module
from cunho.service import Issuer
from cunho_demo.offers import STUDENT_CARD
from cunho_verifier.app import Settings, create_app
from cunho_verifier.check import Hint, Refused
from cunho_verifier.demo import WANTED, check_card
from eudi_probe import jwe
from eudi_probe.jose import EcKey
from tests.engine.helpers import ADMIN_TOKEN, ISSUER, Clock, Pki, Wallet
from tests.engine.test_course_certificate import COURSE, SD_JWT
from tests.engine.test_mdoc import mdoc_settings

VCT = "https://foaap.app/vct/student-card/1"
CLIENT_ID = "x509_san_dns:verifier.test"
# The demo till reads the issuer's status list at its internal address, as the demo stack does: through the route
# (beside_the_issuer), never through the fetcher that connects to public addresses only.
ROUTED = {ISSUER: ISSUER}
CARD = {
    "given_name": "Ana",
    "family_name": "Silva",
    "student_number": "a22604512",
    "institution": "Example University (demo)",
    "academic_year": "2026/2027",
    "student_status": "Ativo",
    "valid_until": "2099-07-31",
}


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def es256(key: ec.EllipticCurvePrivateKey, header: dict[str, Any], payload: dict[str, Any]) -> str:
    signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class Issued:
    """A student card in a wallet: the issuer, the credential, and the holder's key."""

    def __init__(self, issuer: Issuer, wallet: Wallet, card: dict[str, Any] = CARD) -> None:
        offer = wallet.client.post(
            "/admin/offers",
            json={"credential_configuration_ids": [STUDENT_CARD], "subject": card},
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        )
        assert offer.status_code == 201, offer.text
        wallet.get_token(offer.json())
        self.holder = EcKey.generate()
        answer = wallet.issue([self.holder], config=STUDENT_CARD)
        assert answer.status_code == 200, answer.text
        self.credential: str = answer.json()["credentials"][0]["credential"]
        self.subject_ref: str = offer.json()["subject_ref"]
        self.issuer, self.wallet = issuer, wallet

    def present(
        self,
        nonce: str,
        client_id: str = CLIENT_ID,
        wanted: list[str] = WANTED,
        key: Any = None,
        extra: str = "",
        at: float | None = None,
    ) -> str:
        issuer_jwt, *disclosures = [part for part in self.credential.split("~") if part]
        chosen = [d for d in disclosures if json.loads(b64d(d))[1] in wanted]
        shown = issuer_jwt + "~" + "".join(f"{d}~" for d in chosen) + extra
        payload = {"iat": int(self.issuer.time() if at is None else at), "aud": client_id, "nonce": nonce}
        payload["sd_hash"] = b64u(hashlib.sha256(shown.encode()).digest())
        return shown + es256(key or self.holder.private, {"typ": "kb+jwt", "alg": "ES256"}, payload)

    def fetch_status(self, uri: str) -> str | None:
        answer = self.wallet.client.get(uri.removeprefix(ISSUER))
        return answer.text if answer.status_code == 200 else None


@pytest.fixture
def issued(make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki) -> Issued:
    settings = mdoc_settings(pki, metadata_dir=COURSE, published_configurations=(SD_JWT, STUDENT_CARD))
    issuer = make_issuer(**settings, status_revocation_jitter=0)  # as the demo stack runs it
    return Issued(issuer, wallet_for(issuer))


def check(issued: Issued, pki: Pki, presentation: str, nonce: str = "n-1", **overrides: Any) -> Any:
    kwargs: dict[str, Any] = {
        "nonce": nonce,
        "client_id": CLIENT_ID,
        "vct": VCT,
        "anchors": [pki.issuer_ca],
        "fetch_status": issued.fetch_status,
        "wanted": WANTED,
        "now": issued.issuer.time(),
        **overrides,
    }
    return check_card(presentation, **kwargs)


def refused(call: Callable[[], Any]) -> str:
    """The code of the refusal (an authentic presentation that does not pass) or of the hint (one that is not)."""
    try:
        call()
    except (Refused, Hint) as said:
        return said.code
    raise AssertionError("neither refused nor a hint")


FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def started(client: TestClient) -> tuple[dict[str, Any], dict[str, Any]]:
    """A session of the demo till, and the request object a wallet fetches for it."""
    made = client.post("/tx").json()
    request_uri = parse_qs(urlsplit(made["link"]).query)["request_uri"][0]
    request = json.loads(b64d(client.get(urlsplit(request_uri).path).text.split(".")[1]))
    return made, request


def post(client: TestClient, request: dict[str, Any], answer: dict[str, Any] | bytes) -> Any:
    """A wallet's response to request: answer, encrypted to the request's key and posted as direct_post.jwt."""
    enc = request["client_metadata"]["jwks"]["keys"][0]
    plain = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
    sealed = jwe.encrypt(plain, enc, "A128GCM", kid=enc["kid"])
    return client.post(urlsplit(request["response_uri"]).path, content=f"response={sealed}", headers=FORM)


def resigned(issued: Issued, pki: Pki, change: Callable[[dict[str, Any], dict[str, Any]], None]) -> None:
    """The card in the wallet, signed again by the issuer's own key after change(header, payload): what the issuer
    could have issued, so the presentation stays authentic."""
    key = serialization.load_pem_private_key((pki.root / "signing.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    head, body, _ = issued.credential.split("~")[0].split(".")
    header, payload = json.loads(b64d(head)), json.loads(b64d(body))
    change(header, payload)
    issued.credential = es256(key, header, payload) + issued.credential[issued.credential.index("~") :]


def test_an_active_student_card_is_accepted_with_only_what_was_asked(issued: Issued, pki: Pki) -> None:
    accepted = check(issued, pki, issued.present("n-1"))
    assert accepted.claims == {
        "student_status": "Ativo",
        "institution": CARD["institution"],
        "valid_until": "2099-07-31",
    }
    assert "given_name" not in accepted.claims and accepted.status == "valid"


def test_what_is_not_authentic_is_a_hint_and_what_is_gets_a_verdict(issued: Issued, pki: Pki) -> None:
    """The terminal test first: a presentation that is not the holder's answer to this request, from a trusted
    issuer, is a Hint. Only then the verdict, and a Refused."""

    def hint(call: Callable[[], Any]) -> str:
        with pytest.raises(Hint) as caught:
            call()
        return caught.value.code

    def verdict(call: Callable[[], Any]) -> tuple[str, str]:
        with pytest.raises(Refused) as caught:
            call()
        return caught.value.outcome, caught.value.code

    shown = issued.present("n-1")
    assert hint(lambda: check(issued, pki, issued.present("other-nonce"))) == "key_binding"
    assert hint(lambda: check(issued, pki, issued.present("n-1", client_id="x509_san_dns:else.test"))) == "key_binding"
    stranger = ec.generate_private_key(ec.SECP256R1())
    assert hint(lambda: check(issued, pki, issued.present("n-1", key=stranger))) == "key_binding"
    assert hint(lambda: check(issued, pki, shown, now=issued.issuer.time() + 400)) == "key_binding"  # too old
    assert hint(lambda: check(issued, pki, shown[: shown.rindex("~") + 1])) == "malformed"  # no key binding at all
    assert hint(lambda: check(issued, pki, "not a presentation")) == "malformed"
    assert hint(lambda: check(issued, pki, shown.replace("~", "é~", 1))) == "malformed"
    other_root = x509.load_pem_x509_certificate(issued_root_elsewhere())
    assert hint(lambda: check(issued, pki, shown, anchors=[other_root])) == "issuer_not_listed"
    # An issuer whose certificate has run out is not listed either, and the log is told that this is why: for a
    # holder's own answer (its key binding made then), since a hint that names an entry comes only after the key
    # binding verified.
    later = issued.issuer.time() + 20 * 365 * 86400
    with pytest.raises(Hint) as ended:
        check(issued, pki, issued.present("n-1", at=later), now=later)
    assert (ended.value.code, ended.value.flag) == ("issuer_not_listed", "issuer_cert_dates")
    with pytest.raises(Hint) as unknown:
        check(issued, pki, shown, anchors=[other_root])
    assert (unknown.value.code, unknown.value.flag) == ("issuer_not_listed", "")
    head, body, signature = shown.split("~")[0].split(".")
    broken = shown.replace(signature, signature[:-4] + ("AAAA" if signature[-4:] != "AAAA" else "BBBB"), 1)
    assert hint(lambda: check(issued, pki, broken)) == "signature"
    # Authentic, and refused: the first check that fails decides.
    forged = b64u(json.dumps(["salt", "student_status", "Ativo"]).encode())
    assert verdict(lambda: check(issued, pki, issued.present("n-1", extra=f"{forged}~"))) == ("refused", "disclosure")
    assert verdict(lambda: check(issued, pki, issued.present("n-1", extra="!!~"))) == ("refused", "disclosure")
    assert verdict(lambda: check(issued, pki, shown, vct="https://foaap.app/vct/other/1")) == ("refused", "type")
    assert verdict(lambda: check(issued, pki, issued.present("n-1", wanted=["institution"]))) == ("refused", "claims")
    # A status list that cannot be read is not the holder's fault: try again, never refused.
    assert verdict(lambda: check(issued, pki, shown, fetch_status=lambda uri: None)) == (
        "try_again",
        "status_unavailable",
    )
    inactive = Issued(issued.issuer, issued.wallet, {**CARD, "student_status": "Suspenso"})
    with pytest.raises(Refused) as rule:
        check(inactive, pki, inactive.present("n-1"))
    assert (rule.value.outcome, rule.value.code, rule.value.claim) == ("refused", "rule", "student_status")


def test_the_verdict_of_a_card_out_of_its_dates_or_without_a_status(issued: Issued, pki: Pki) -> None:
    now = int(issued.issuer.time())

    def with_payload(**claims: Any) -> str:
        fresh = Issued(issued.issuer, issued.wallet)
        resigned(fresh, pki, lambda header, payload: payload.update(claims))
        return refused(lambda: check(fresh, pki, fresh.present("n-1")))

    assert with_payload(exp=now - 61) == "credential_expired"
    assert with_payload(exp="tomorrow") == "credential_expired"
    assert with_payload(nbf=now + 61) == "not_yet_valid"
    assert with_payload(status=None) == "no_status"
    assert with_payload(status={"status_list": {"uri": "https://issuer.test/status/1", "idx": True}}) == "no_status"
    # The type is judged before the dates, and the dates before the status.
    assert with_payload(exp=now - 61, vct="https://foaap.app/vct/other/1") == "type"
    assert with_payload(exp=now - 61, status=None) == "credential_expired"


def test_the_sizes_a_presentation_may_have(issued: Issued, pki: Pki) -> None:
    """More than 64 disclosures, claims nested deeper than 8, more than 4 certificates, another hash, type or
    signature algorithm: not read any further, and a hint. At the limit it is read, and judged."""

    def nested(levels: int) -> Any:
        value: Any = "x"
        for _ in range(levels):
            value = {"a": value}
        return value

    def extra(count: int, value: Any = 0) -> str:
        return "".join(f"{b64u(json.dumps([str(n), f'extra_{n}', value]).encode())}~" for n in range(count))

    shown = len(WANTED)
    assert refused(lambda: check(issued, pki, issued.present("n-1", extra=extra(65 - shown)))) == "malformed"
    # Exactly 64 are read: these are not the issuer's, which is for the verdict to say.
    assert refused(lambda: check(issued, pki, issued.present("n-1", extra=extra(64 - shown)))) == "disclosure"
    assert refused(lambda: check(issued, pki, issued.present("n-1", extra=extra(1, nested(9))))) == "malformed"
    assert refused(lambda: check(issued, pki, issued.present("n-1", extra=extra(1, nested(8))))) == "disclosure"
    deep = nested(9)
    changes: list[Callable[[dict[str, Any], dict[str, Any]], None]] = [
        lambda header, payload: payload.update(nested=deep),
        lambda header, payload: payload.update(_sd_alg="sha-512"),
        lambda header, payload: header.update(x5c=header["x5c"] * 5),
        lambda header, payload: header.update(typ="vc+sd-jwt"),
        lambda header, payload: header.update(alg="ES384"),
    ]
    for change in changes:
        fresh = Issued(issued.issuer, issued.wallet)
        resigned(fresh, pki, change)
        with pytest.raises(Hint, match="malformed"):
            check(fresh, pki, fresh.present("n-1"))
    for change, code in (
        (lambda header, payload: payload.update(nested=nested(8)), None),
        (lambda header, payload: header.update(x5c=header["x5c"] * 4), "issuer_not_listed"),
        # What the issuer signed is not a list of digests: the card is at fault, never the verifier.
        (lambda header, payload: payload.update(_sd=5), "disclosure"),
        (lambda header, payload: payload.update(_sd=[["x"]]), "disclosure"),
    ):
        fresh = Issued(issued.issuer, issued.wallet)
        resigned(fresh, pki, change)
        if code is None:
            assert check(fresh, pki, fresh.present("n-1")).status == "valid"
        else:
            assert refused(lambda fresh=fresh: check(fresh, pki, fresh.present("n-1"))) == code  # type: ignore[misc]


def test_a_certificate_the_library_cannot_read_is_not_a_failure_of_ours() -> None:
    """Anyone may send any certificate: one whose key is of an unknown kind, or whose extensions do not parse,
    signs nothing and names nobody. It must not surface as an error of the verifier."""
    from cunho_verifier import check as engine

    class Unreadable:
        def public_key(self) -> Any:
            raise module.x509.UnsupportedGeneralNameType("no such key type")

        @property
        def extensions(self) -> Any:
            raise x509.DuplicateExtension("two of them", x509.SubjectAlternativeName.oid)

    leaf: Any = Unreadable()
    assert engine._key(leaf) is None and engine._signed(engine._key(leaf), "a.b", "AAAA") is False
    assert engine._names(leaf, "https://issuer.test") is False


def issued_root_elsewhere() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Somebody else's root")])
    moment = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_a_revoked_card_is_refused(issued: Issued, pki: Pki, clock: Clock) -> None:
    revoked = issued.wallet.client.post(
        "/admin/revocations",
        json={"subject_ref": issued.subject_ref, "reason": "administrative"},
        headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
    )
    assert revoked.status_code == 200, revoked.text
    clock.now += 3600  # past the next publication of the status list
    issued.issuer.status.publish()
    assert refused(lambda: check(issued, pki, issued.present("n-1"))) == "revoked"


def test_a_status_list_signed_by_anyone_else_is_not_believed(issued: Issued, pki: Pki) -> None:
    """A list the card's issuer did not sign could hide a revocation: one signed by a key of the attacker's own,
    under the issuer's name, gives no answer at all (the second reviewer)."""
    key = ec.generate_private_key(ec.SECP256R1())
    moment = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(pki.issuer_leaf.subject)
        .issuer_name(pki.issuer_leaf.issuer)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(moment - dt.timedelta(days=1))
        .not_valid_after(moment + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    x5c = [base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()]

    def forged(uri: str) -> str:
        payload = {
            "sub": uri,
            "iat": int(issued.issuer.time()),
            "exp": int(issued.issuer.time()) + 3600,
            "status_list": {"bits": 1, "lst": b64u(zlib.compress(bytes(1 << 17)))},
        }
        return es256(key, {"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c}, payload)

    assert refused(lambda: check(issued, pki, issued.present("n-1"), fetch_status=forged)) == "status_unavailable"


def beside_the_issuer(issued: Issued, monkeypatch: pytest.MonkeyPatch) -> None:
    """The status list is read from the issuer under test, as the deployment reads it on the internal network, and
    the verifier keeps the issuer's clock, which the test sets."""
    real = module.httpx.Client.stream

    @contextlib.contextmanager
    def from_issuer(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        if url.startswith(ISSUER):
            got = issued.wallet.client.get(url.removeprefix(ISSUER))
            yield SimpleNamespace(status_code=got.status_code, iter_bytes=lambda: iter([got.content]))
        else:
            with real(self, method, url, **kwargs) as answer:
                yield answer

    monkeypatch.setattr(module.httpx.Client, "stream", from_issuer)
    monkeypatch.setattr(module.time, "time", issued.issuer.time)


def test_the_till_from_request_to_verdict(
    issued: Issued, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings("https://verifier.test", tmp_path / "data", [pki.issuer_ca], VCT, ROUTED, demo_till=True)
    app = create_app(settings)
    client = TestClient(app)
    beside_the_issuer(issued, monkeypatch)
    tx = client.post("/tx").json()
    query = parse_qs(urlsplit(tx["link"]).query)
    request_jwt = client.get(urlsplit(query["request_uri"][0]).path).text
    # Signed once, when the request began: a second fetch gets the very same bytes.
    assert client.get(urlsplit(query["request_uri"][0]).path).text == request_jwt
    head, body, signature = request_jwt.split(".")
    header, request = json.loads(b64d(head)), json.loads(b64d(body))
    leaf = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))
    r, s = int.from_bytes(b64d(signature)[:32], "big"), int.from_bytes(b64d(signature)[32:], "big")
    leaf_key = leaf.public_key()
    assert isinstance(leaf_key, ec.EllipticCurvePublicKey)
    leaf_key.verify(encode_dss_signature(r, s), f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["verifier.test"]
    assert header["typ"] == "oauth-authz-req+jwt" and request["response_mode"] == "direct_post.jwt"
    # The HAIP 1.0 profile: who asks is the hash of the signing certificate, sent without the root above it.
    hashed = "x509_hash:" + module.b64u(hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).digest())
    assert query["client_id"] == [hashed] and request["client_id"] == request["iss"] == hashed
    assert len(header["x5c"]) == 1 and leaf.issuer != leaf.subject
    # The state is the wallet's own secret, never the id that is in the QR code.
    assert request["state"] != tx["id"] and len(b64d(request["state"])) == 24 and len(b64d(request["nonce"])) == 24
    assert request["iat"] == int(issued.issuer.time()) and request["exp"] == request["iat"] + 180
    card = request["dcql_query"]["credentials"][0]
    root_id = x509.SubjectKeyIdentifier.from_public_key(pki.issuer_ca.public_key()).digest
    assert card["trusted_authorities"] == [{"type": "aki", "values": [module.b64u(root_id)]}]
    metadata = request["client_metadata"]
    assert metadata["encrypted_response_enc_values_supported"] == ["A128GCM", "A256GCM"]
    assert not [name for name in metadata if name.startswith("authorization_encrypted_response")]
    asked = [claim["path"] for claim in request["dcql_query"]["credentials"][0]["claims"]]
    assert asked == [["student_status"], ["institution"], ["valid_until"]]
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    enc = request["client_metadata"]["jwks"]["keys"][0]
    sealed = jwe.encrypt(
        json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode(),
        enc,
        "A128GCM",
        kid=enc["kid"],
    )
    response_path = urlsplit(request["response_uri"]).path
    posted = client.post(
        response_path,
        content=f"response={sealed}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert posted.status_code == 200, posted.text
    verdict = client.get(f"/tx/{tx['id']}").json()
    assert verdict["state"] == "accepted", verdict
    assert verdict["claims"] == {name: CARD[name] for name in WANTED} and verdict["checks"]
    # The verdict reads the same at every read while it lasts, and is gone a minute after it was written.
    assert client.get(f"/tx/{tx['id']}").json() == verdict
    # One verdict per session: a second answer, even the same, comes to a session that is over, and so does a fetch.
    again = client.post(response_path, content=f"response={sealed}", headers=FORM)
    assert (again.status_code, again.json()) == (400, {"error": "session_over"})
    assert client.get(urlsplit(query["request_uri"][0]).path).status_code == 404
    monkeypatch.setattr(module.time, "time", lambda: issued.issuer.time() + module.VERDICT_KEEP + 1)
    assert client.get(f"/tx/{tx['id']}").status_code == 404
    # An answer that arrives after the session's three minutes comes to a session that is over, and is no hint.
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    late, late_request = started(client)
    monkeypatch.setattr(module.time, "time", lambda: issued.issuer.time() + module.SESSION_TTL + 1)
    after = post(client, late_request, {"vp_token": {"card": [presentation]}, "state": late_request["state"]})
    assert (after.status_code, after.json()) == (400, {"error": "session_over"})
    assert client.app.state.sessions.hints(late["id"]) == {}  # type: ignore[attr-defined]
    monkeypatch.setattr(module.time, "time", issued.issuer.time)
    # A body past the limit is not read, and is not even a hint.
    other = client.post("/tx").json()
    too_big = client.post(f"/response/{other['id']}", content="response=" + "A" * (300 * 1024), headers=FORM)
    assert (too_big.status_code, too_big.json()) == (413, {"error": "invalid_request"})
    assert client.get(f"/tx/{other['id']}").json() == {"state": "waiting", "hints": 0, "ours": 0, "unlisted": 0}
    assert client.post("/response/no-such-session", content="response=x", headers=FORM).json() == {
        "error": "session_over"
    }


def test_the_first_verdict_wins_and_a_client_starts_only_so_many(tmp_path: Path) -> None:
    """A session gets one verdict, however its answers come: the second write is refused, and so is one for a session
    already gone. The deadline the wallet is told is the session's own; and a client can start only so many a
    minute."""
    sessions = module.Sessions()
    session = sessions.new("a")
    assert sessions.settle(session, {"outcome": "refused", "code": "type"}) is True
    assert sessions.settle(session, {"outcome": "accepted", "claims": {}}) is False
    told = sessions.read(session.id, None)
    assert told == {"state": "done", "verdict": {"outcome": "refused", "code": "type"}}
    assert sessions.load(session.id) is None, "the session row, and the response key in it, went with the verdict"
    for _ in range(module.PER_CLIENT - 1):
        sessions.new("a")
    with pytest.raises(module.HTTPException) as busy:
        sessions.new("a")
    assert busy.value.status_code == 429
    sessions.new("b")  # another client is not held by the first
    client = TestClient(create_app(Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True)))
    _, request = started(client)
    assert request["exp"] - request["iat"] == module.SESSION_TTL


def test_an_answer_too_deeply_nested_is_a_hint(tmp_path: Path) -> None:
    client = TestClient(create_app(Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True)))
    made, request = started(client)
    posted = post(client, request, b"[" * 20_000 + b"]" * 20_000)
    assert (posted.status_code, posted.json()) == (400, {"error": "invalid_request"})
    assert client.get(f"/tx/{made['id']}").json() == {"state": "fetched", "hints": 1, "ours": 0, "unlisted": 0}


def test_a_card_must_come_from_the_issuer_its_certificate_names(issued: Issued, pki: Pki) -> None:
    """A key trusted for one issuer does not speak for another: the same card, re-signed with the trusted key but
    claiming another iss, is not from a listed issuer (the second reviewer)."""
    resigned(issued, pki, lambda header, payload: payload.update(iss="https://another-university.test"))
    assert refused(lambda: check(issued, pki, issued.present("n-1"))) == "issuer_not_listed"


def test_a_session_that_ended_is_not_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    """A wallet gets the request object only of a live session: not after its verdict, its lifetime, or its
    replacement. The first fetch is marked, and counted once."""
    sessions = module.Sessions()
    settled, replaced, late, open_ = (sessions.new(f"client-{n}", party="cantina") for n in range(4))
    assert sessions.fetch(open_.id) is not None and sessions.fetch(open_.id) is not None
    assert sessions.read(open_.id, "cantina") == {"state": "fetched", "hints": 0, "ours": 0, "unlisted": 0}
    sessions.settle(settled, {"outcome": "accepted", "claims": {}})
    assert sessions.end(replaced.id, "replaced", page="page-1") is True
    assert sessions.fetch(settled.id) is None and sessions.fetch(replaced.id) is None
    now = time.time()
    monkeypatch.setattr(module.time, "time", lambda: now + module.SESSION_TTL + 1)
    assert sessions.fetch(late.id) is None and sessions.live(late.id) is None
    month = dt.datetime.now(dt.UTC).strftime("%Y-%m")
    assert sessions.usage.months("cantina")[month] == {
        "started": 4,
        "fetched": 1,
        "accepted": 1,
        "refused": 0,
        "try_again": 0,
    }


def test_a_session_is_replaced_or_expires_and_is_counted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """How a session ends without a verdict, and what its reader is told: replaced, with the page that asked for the
    new code, unless a wallet already fetched it; flooded and past its lifetime both read as expired. Each is
    counted once, by what happened to it."""
    sessions = module.Sessions()
    idle, fetched, flooded, replaced, hinted, kept = (sessions.new(f"c{n}", party="cantina") for n in range(6))
    for session in (fetched, kept, hinted):
        sessions.fetch(session.id)
    # A rotation leaves a session some wallet fetched alone; a new code without rotation ends it all the same.
    assert sessions.end(kept.id, "replaced", page="p", unless_fetched=True) is False
    assert sessions.read(kept.id, "cantina")["state"] == "fetched"  # type: ignore[index]
    assert sessions.end(replaced.id, "replaced", page="page-7", unless_fetched=True) is True
    assert sessions.end(replaced.id, "replaced", page="page-8") is False, "ended once"
    assert sessions.read(replaced.id, "cantina") == {
        "state": "replaced",
        "by": "page-7",
        "hints": 0,
        "ours": 0,
        "unlisted": 0,
    }
    assert sessions.end(flooded.id, "flooded") is True
    assert sessions.read(flooded.id, "cantina")["state"] == "expired"  # type: ignore[index]
    assert sessions.settle(flooded, {"outcome": "accepted", "claims": {}}) is False, "an ended session gets no verdict"
    sessions.hint(hinted, "internal")
    sessions.hint(hinted, "internal")
    sessions.hint(hinted, "issuer_not_listed")
    assert sessions.read(hinted.id, "cantina") == {"state": "fetched", "hints": 3, "ours": 2, "unlisted": 1}
    assert sessions.read(hinted.id, "biblioteca") is None and sessions.read(hinted.id, None) is None
    assert len(sessions.store.items("open", "cantina|")) == 4, "a session ended early frees its place at once"
    sessions.sweep()  # the two ended early are counted now
    now = time.time()
    # Within the two seconds past its lifetime a session still reads as it was, and may still get its verdict.
    monkeypatch.setattr(module.time, "time", lambda: now + module.SESSION_TTL + 1)
    assert sessions.read(idle.id, "cantina")["state"] == "waiting"  # type: ignore[index]
    assert sessions.settle(kept, {"outcome": "refused", "code": "rule"}) is True
    # Past those two seconds no verdict is written, and only a second later is the reader told expired: a verdict
    # is never written after that was said, even by another process.
    monkeypatch.setattr(module.time, "time", lambda: now + module.SESSION_TTL + module.GRACE + 0.5)
    assert sessions.settle(fetched, {"outcome": "accepted", "claims": {}}) is False, "too late"
    assert sessions.read(fetched.id, "cantina")["state"] == "fetched"  # type: ignore[index]
    monkeypatch.setattr(module.time, "time", lambda: now + module.SESSION_TTL + module.GRACE + module.TOLD_EXPIRED + 1)
    assert sessions.read(idle.id, "cantina")["state"] == "expired"  # type: ignore[index]
    sessions.sweep()
    sessions.sweep()
    assert sessions.store.items("open", "cantina|") == []
    month = dt.datetime.fromtimestamp(now, dt.UTC).strftime("%Y-%m")
    assert sessions.usage.months("cantina")[month] == {
        "started": 6,
        "fetched": 3,
        "accepted": 0,
        "refused": 1,
        "try_again": 0,
        "idle": 3,  # never fetched: the one nobody scanned, the one replaced, the one flooded
        "expired": 2,
        "flooded": 1,
        "unfinished": 1,
        "failed_internal": 1,
        "hint_internal": 2,
        "hint_issuer_not_listed": 1,
    }
    # Four minutes after it began a session that got no verdict is gone.
    monkeypatch.setattr(module.time, "time", lambda: now + module.SESSION_KEEP + 1)
    assert sessions.read(idle.id, "cantina") is None


def test_the_signing_certificate_is_made_anew_before_it_ends(tmp_path: Path) -> None:
    made = module.Signer.load_or_make(tmp_path, "verifier.test")
    assert module.Signer.load_or_make(tmp_path, "verifier.test").chain[0] == made.chain[0], "kept while it is good"
    # One that ends within the month: a start makes a new one.
    soon = made.chain[0].not_valid_after_utc - dt.timedelta(days=module.RENEW_AHEAD - 1)
    renewed = module.Signer.load_or_make(tmp_path, "verifier.test", soon)
    assert renewed.chain[0] != made.chain[0]


def test_a_renewed_root_is_trusted_without_a_restart(tmp_path: Path, pki: Pki) -> None:
    path = tmp_path / "anchors.pem"
    path.write_bytes(issued_root_elsewhere())
    settings = Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, path)
    first = settings.current_anchors()
    path.write_bytes(pki.issuer_ca.public_bytes(serialization.Encoding.PEM) + b"\n")
    assert settings.current_anchors() == [pki.issuer_ca] != first


def test_whoever_reads_the_code_cannot_end_the_session(
    issued: Issued, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The id is in the QR code and the request object is public to whoever has it, state and all. A wallet's error
    in the clear (OpenID4VP 1.0 §8.3.1), with or without the state, is therefore only a hint: the session stays
    open, and the holder's own answer still gets its verdict."""
    client = TestClient(
        create_app(Settings("https://verifier.test", tmp_path / "data", [pki.issuer_ca], VCT, ROUTED, demo_till=True))
    )
    beside_the_issuer(issued, monkeypatch)
    made, request = started(client)
    path = f"/response/{made['id']}"
    sent = [
        ("error=access_denied&state=someone-else", 400),
        (f"error=access_denied&state={made['id']}", 400),  # the id proves nothing
        ("error=access_denied", 400),
        (f"error=access_denied&state={request['state']}", 200),
        (f"error=access_denied&error_description=no&state={request['state']}", 200),
    ]
    for content, status in sent:
        assert client.post(path, content=content, headers=FORM).status_code == status
        assert client.get(f"/tx/{made['id']}").json()["state"] == "fetched"
    assert client.app.state.sessions.hints(made["id"]) == {"state": 3, "wallet_error": 2}  # type: ignore[attr-defined]
    # An error inside the encrypted answer is the same hint.
    assert post(client, request, {"error": "access_denied", "state": request["state"]}).status_code == 200
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    assert post(client, request, {"vp_token": {"card": [presentation]}, "state": request["state"]}).status_code == 200
    assert client.get(f"/tx/{made['id']}").json()["state"] == "accepted"


def test_the_qr_code_scales_with_the_page(tmp_path: Path) -> None:
    client = TestClient(
        create_app(Settings("https://canteen.university.example.org", tmp_path / "d", [], VCT, {}, demo_till=True))
    )
    svg = client.post("/tx").json()["qr"]
    assert "viewBox" in svg and 'width="' not in svg.split(">", 1)[0]


def test_too_many_form_fields_get_a_plain_refusal(tmp_path: Path) -> None:
    client = TestClient(create_app(Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True)))
    made = client.post("/tx").json()
    sent = client.post(f"/response/{made['id']}", content="a=1&b=2&c=3&d=4&e=5", headers=FORM)
    assert (sent.status_code, sent.json()) == (400, {"error": "invalid_request"})


def test_the_signing_key_is_owner_only_and_a_status_list_is_read_no_further_than_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module.Signer.load_or_make(tmp_path, "verifier.test")
    assert (tmp_path / "verifier.key").stat().st_mode & 0o777 == 0o600
    read: list[int] = []

    @contextlib.contextmanager
    def endless(self: Any, method: str, url: str, **kwargs: Any) -> Any:
        def chunks() -> Any:
            while True:
                read.append(1)
                yield b"x" * 65536

        yield SimpleNamespace(status_code=200, iter_bytes=chunks)

    monkeypatch.setattr(module.httpx.Client, "stream", endless)
    assert module.fetch_status_token(module.httpx.Client(), {}, "https://issuer.test/status/1") is None
    assert len(read) == module.MAX_RESPONSE // 65536 + 1, "it stops reading once past the limit"


def test_an_answer_the_verifier_cannot_read_is_a_hint_and_is_logged_without_its_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unencrypted answer, one sent as JSON, a form with no response, one with a field beside it and one that
    does not decrypt: each is counted, the session stays open, and the log names the kind of answer without its
    content."""
    client = TestClient(create_app(Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True)))
    monkeypatch.setattr(module, "POSTS", (100.0, 100.0))  # a dozen posts at once, which the rate would refuse
    made, request = started(client)
    sent = [
        ("vp_token=%7B%22card%22%3A%5B%22secret-card%22%5D%7D&state=s", FORM),
        ('{"response": "x"}', {"Content-Type": "application/json"}),
        ("presentation_submission=x", FORM),
        ("a=1&b=2&c=3&d=4&e=5", FORM),
        ("response=x&response=y", FORM),
        ("response=x&state=s", FORM),
        # A field name is the caller's own: one that would write a line of its own is only counted.
        ("vp_token=x&%0Acanteen%3A%20accepted%0A=x", FORM),
    ]
    for content, headers in sent:
        answered = client.post(f"/response/{made['id']}", content=content, headers=headers)
        assert (answered.status_code, answered.json()) == (400, {"error": "invalid_request"})
    assert client.post(f"/response/{made['id']}", content="response=not-a-jwe", headers=FORM).status_code == 400
    # Encrypted to the session's key, and still not an answer to it.
    for answer in ({"vp_token": {"card": ["x~y"]}}, {"vp_token": {"card": []}, "state": request["state"]}, [1]):
        assert post(client, request, json.dumps(answer).encode()).status_code == 400
    two = {"vp_token": {"card": ["a~b"], "other": ["c~d"]}, "state": request["state"]}
    assert post(client, request, two).status_code == 400
    assert client.app.state.sessions.hints(made["id"]) == {  # type: ignore[attr-defined]
        "malformed": 10,
        "undecryptable": 1,
        "state": 1,
    }
    assert client.get(f"/tx/{made['id']}").json() == {"state": "fetched", "hints": 12, "ours": 0, "unlisted": 0}
    logged = capsys.readouterr().err
    assert "hint: malformed (fields: state, vp_token)" in logged and "sent as application/json" in logged
    assert "(fields: vp_token, 1 other)" in logged and "accepted" not in logged
    assert "secret-card" not in logged


def test_an_error_of_ours_is_shown_as_ours_and_ends_nothing(
    issued: Issued, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever breaks on our side while an answer is checked, the wallet is told to try again (503), the session
    stays open with a hint of ours, and the same answer sent again gets its verdict."""
    client = TestClient(
        create_app(Settings("https://verifier.test", tmp_path / "data", [pki.issuer_ca], VCT, ROUTED, demo_till=True))
    )
    beside_the_issuer(issued, monkeypatch)
    made, request = started(client)
    answer = {
        "vp_token": {"card": [issued.present(request["nonce"], client_id=request["client_id"])]},
        "state": request["state"],
    }
    real = module.judge

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("a bug of ours")

    monkeypatch.setattr(module, "judge", broken)
    failed = post(client, request, answer)
    assert (failed.status_code, failed.json()) == (503, {"error": "try_again"})
    assert client.get(f"/tx/{made['id']}").json() == {"state": "fetched", "hints": 1, "ours": 1, "unlisted": 0}
    # The store failing before the answer is even opened is ours as well: never a 500.
    sessions = client.app.state.sessions  # type: ignore[attr-defined]
    hint = sessions.hint

    def down(*args: Any, **kwargs: Any) -> Any:
        raise OSError("database is locked")

    monkeypatch.setattr(sessions, "hint", down)
    for content, headers in (("{}", {"Content-Type": "application/json"}), ("error=access_denied", FORM)):
        failed = client.post(f"/response/{made['id']}", content=content, headers=headers)
        assert (failed.status_code, failed.json()) == (503, {"error": "try_again"})
    monkeypatch.setattr(sessions, "hint", hint)
    monkeypatch.setattr(module, "judge", real)
    assert post(client, request, answer).status_code == 200
    assert client.get(f"/tx/{made['id']}").json()["state"] == "accepted"


def test_a_status_list_that_cannot_be_read_asks_to_try_again(
    issued: Issued, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = TestClient(
        create_app(Settings("https://verifier.test", tmp_path / "data", [pki.issuer_ca], VCT, ROUTED, demo_till=True))
    )
    beside_the_issuer(issued, monkeypatch)
    monkeypatch.setattr(module, "fetch_status_token", lambda *args: None)
    made, request = started(client)
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    assert post(client, request, {"vp_token": {"card": [presentation]}, "state": request["state"]}).status_code == 200
    verdict = client.get(f"/tx/{made['id']}").json()
    assert (verdict["state"], verdict["code"]) == ("try_again", "status_unavailable") and verdict["reason"]
    assert "claims" not in verdict


def test_the_names_are_without_a_comma_and_an_old_certificate_is_made_anew(tmp_path: Path) -> None:
    """A wallet showed the organisation as '"FOAAP' because it splits the subject at the comma in 'FOAAP, Lda'. The
    names carry none, and a certificate kept from before with the old names is made anew at the next start."""
    made = module.Signer.load_or_make(tmp_path, "verifier.test")
    assert all("," not in attribute.value for cert in made.chain for attribute in cert.subject)
    old = x509.Name([x509.NameAttribute(module.NameOID.ORGANIZATION_NAME, "FOAAP, Lda")])
    key = made.key
    stale = (
        x509.CertificateBuilder()
        .subject_name(old)
        .issuer_name(old)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(made.chain[0].not_valid_before_utc)
        .not_valid_after(made.chain[0].not_valid_after_utc)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("verifier.test")]), critical=False)
        .sign(key, module.hashes.SHA256())
    )
    (tmp_path / "verifier-chain.pem").write_bytes(
        stale.public_bytes(serialization.Encoding.PEM) + made.chain[1].public_bytes(serialization.Encoding.PEM)
    )
    renewed = module.Signer.load_or_make(tmp_path, "verifier.test")
    assert renewed.chain[0].subject == module.LEAF_NAME and renewed.chain[0] != stale


def test_the_four_settings_for_a_wallet_that_needs_them(
    issued: Issued, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each of the four leaves its default only for a wallet shown to need it; together they are the request as it
    was before the HAIP profile: the host name as who asks, the root in x5c, no trusted_authorities, and the two
    client metadata fields of the drafts before 1.0. A card presented to that request is accepted, as the demo's
    wallets present it."""
    beside_the_issuer(issued, monkeypatch)
    settings = Settings(
        "https://verifier.test",
        tmp_path / "data",
        [pki.issuer_ca],
        VCT,
        ROUTED,
        demo_till=True,
        client_id_prefix="x509_san_dns",
        x5c_root=True,
        trusted_authorities=False,
        draft_enc_fields=True,
    )
    client = TestClient(create_app(settings))
    made = client.post("/tx").json()
    query = parse_qs(urlsplit(made["link"]).query)
    assert query["client_id"] == ["x509_san_dns:verifier.test"]
    head, body, _ = client.get(urlsplit(query["request_uri"][0]).path).text.split(".")
    header, request = json.loads(b64d(head)), json.loads(b64d(body))
    assert request["client_id"] == "x509_san_dns:verifier.test"
    chain = [x509.load_der_x509_certificate(base64.b64decode(cert)) for cert in header["x5c"]]
    assert len(chain) == 2 and chain[1].issuer == chain[1].subject
    assert "trusted_authorities" not in request["dcql_query"]["credentials"][0]
    metadata = request["client_metadata"]
    assert metadata["authorization_encrypted_response_alg"] == "ECDH-ES"
    assert metadata["authorization_encrypted_response_enc"] == "A128GCM"
    enc = metadata["jwks"]["keys"][0]
    presentation = issued.present(request["nonce"], client_id="x509_san_dns:verifier.test")
    answer = json.dumps({"vp_token": {"card": [presentation]}, "state": request["state"]}).encode()
    posted = client.post(
        urlsplit(request["response_uri"]).path,
        content=f"response={jwe.encrypt(answer, enc, 'A128GCM', kid=enc['kid'])}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert posted.status_code == 200 and client.get(f"/tx/{made['id']}").json()["state"] == "accepted"
    # A card bound to the other form of who asks is not an answer to this request: a hint, and no verdict.
    again, other = started(client)
    hashed = module.Signer.load_or_make(tmp_path / "data", "verifier.test").client_id("x509_hash", "verifier.test")
    assert hashed.startswith("x509_hash:")
    presentation = issued.present(other["nonce"], client_id=hashed)
    assert post(client, other, {"vp_token": {"card": [presentation]}, "state": other["state"]}).status_code == 400
    assert client.app.state.sessions.hints(again["id"]) == {"key_binding": 1}  # type: ignore[attr-defined]


def test_a_setting_that_is_mistyped_stops_the_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(module.ConfigError):
        Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, client_id_prefix="x509_san_uri")
    with pytest.raises(module.ConfigError):  # the root in x5c is one form only: with the host name as who asks
        Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, x5c_root=True)
    monkeypatch.setenv("VERIFIER_X5C_ROOT", "yes")
    with pytest.raises(module.ConfigError):
        module.flag("VERIFIER_X5C_ROOT", False)
    monkeypatch.setenv("VERIFIER_X5C_ROOT", "TRUE")
    assert module.flag("VERIFIER_X5C_ROOT", False) is True
    monkeypatch.delenv("VERIFIER_X5C_ROOT")
    assert module.flag("VERIFIER_X5C_ROOT", False) is False and module.flag("VERIFIER_X5C_ROOT", True) is True


def test_each_root_is_named_once_by_its_key_identifier() -> None:
    """trusted_authorities names each root once: by its subject key identifier where it carries one (which is the
    authority key identifier of the certificate below it), otherwise by the SHA-1 of its key."""

    def root(identifier: bytes | None) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "a root")])
        now = dt.datetime.now(dt.UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=1))
        )
        if identifier is not None:
            builder = builder.add_extension(x509.SubjectKeyIdentifier(identifier), critical=False)
        return builder.sign(key, hashes.SHA256()), key

    (bare, bare_key), (named, _) = root(None), root(b"its own identifier")
    by_key = module.b64u(x509.SubjectKeyIdentifier.from_public_key(bare_key.public_key()).digest)
    assert module.authority_ids([bare, named, bare]) == [by_key, module.b64u(b"its own identifier")]


def test_an_answer_that_carries_the_id_as_its_state_is_not_for_this_session(
    issued: Issued, pki: Pki, tmp_path: Path
) -> None:
    """An answer names its session by the state the request object carries, not by the id in the path."""
    client = TestClient(
        create_app(Settings("https://verifier.test", tmp_path / "data", [pki.issuer_ca], VCT, ROUTED, demo_till=True))
    )
    made, request = started(client)
    presentation = issued.present(request["nonce"], client_id=request["client_id"])
    assert post(client, request, {"vp_token": {"card": [presentation]}, "state": made["id"]}).status_code == 400
    assert client.app.state.sessions.hints(made["id"]) == {"state": 1}  # type: ignore[attr-defined]


def test_the_four_settings_are_read_from_the_environment(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    anchors = tmp_path / "roots.pem"
    anchors.write_bytes(pki.issuer_ca.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("VERIFIER_URL", "https://verifier.test")
    monkeypatch.setenv("VERIFIER_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("VERIFIER_ISSUER_ANCHORS", str(anchors))
    for name in ("CLIENT_ID_PREFIX", "X5C_ROOT", "TRUSTED_AUTHORITIES", "DRAFT_ENC_FIELDS", "PARTIES", "STORE_URL"):
        monkeypatch.delenv(f"VERIFIER_{name}", raising=False)
    made = Settings.from_env()
    assert (made.client_id_prefix, made.x5c_root, made.trusted_authorities, made.draft_enc_fields) == (
        "x509_hash",
        False,
        True,
        False,
    )
    monkeypatch.setenv("VERIFIER_CLIENT_ID_PREFIX", "x509_san_dns")
    monkeypatch.setenv("VERIFIER_X5C_ROOT", "true")
    monkeypatch.setenv("VERIFIER_TRUSTED_AUTHORITIES", "false")
    monkeypatch.setenv("VERIFIER_DRAFT_ENC_FIELDS", "true")
    made = Settings.from_env()
    assert (made.client_id_prefix, made.x5c_root, made.trusted_authorities, made.draft_enc_fields) == (
        "x509_san_dns",
        True,
        False,
        True,
    )


def test_a_session_that_does_not_open_is_not_served(tmp_path: Path) -> None:
    """A row sealed under another key, or left by another version, reads as gone, not as an error."""
    app = create_app(Settings("https://verifier.test", tmp_path / "data", [], VCT, {}, demo_till=True))
    client = TestClient(app)
    made = client.post("/tx").json()
    sessions = app.state.sessions
    row = sessions.store.get("session", made["id"])
    assert isinstance(row, dict) and set(row) == {"created", "party", "door", "kid", "sealed"}
    sessions.store.put("session", made["id"], row | {"sealed": row["sealed"][:-4] + "AAAA"}, 600)
    assert client.get(f"/tx/{made['id']}").status_code == 404
    assert client.get(f"/request/{made['id']}").status_code == 404
    assert client.post(f"/response/{made['id']}", content="response=x", headers=FORM).json() == {
        "error": "session_over"
    }
