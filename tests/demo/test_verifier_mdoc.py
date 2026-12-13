"""The verifier's check of an ISO/IEC 18013-5 mdoc (src/cunho_verifier/mdoc.py), check by check: the strict CBOR
reader, the issuer's signature and its chain, the MSO, the device signature over this very session, and the
verdict. The mdoc is issued by cunho's own engine with the test PKI (an IACA and its document signer); what an
issuer could never have issued is forged here with that document signer's own key, so that each test fails on the
one check it is about and on no earlier one."""

from __future__ import annotations

import datetime as dt
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from cunho.jose import b64u, b64u_decode
from cunho.jose import thumbprint as jose_thumbprint
from cunho.service import Issuer
from cunho_verifier import mdoc
from cunho_verifier.check import Hint, IssuerEntry, Presented, Refused
from cunho_verifier.mdoc import CborError, Embedded, Tag, encode, read
from eudi_probe.jose import EcKey
from tests.engine.helpers import Pki, Wallet, certificate
from tests.engine.test_mdoc import IBAN, IBAN_NS, IBAN_SUBJECT, iaca, issue, mdoc_settings

DOCTYPE = "eu.europa.ec.eudi.iban.1"
WANTED = ["iban", "currency"]
CLIENT_ID = "x509_hash:c2Vzc2lvbi1vbmU"
NONCE = "nonce-of-session-one"
RESPONSE_URI = "https://cantina.verifier.test/response/session-one"
THUMBPRINT = hashlib.sha256(b"the key session one's response is encrypted to").digest()


class Held:
    """An mdoc in a wallet: its IssuerSigned as the issuer gave it, the holder's key, and the issuer's clock."""

    def __init__(self, issuer: Issuer, wallet: Wallet) -> None:
        self.holder = EcKey.generate()
        [self.credential] = issue(wallet, IBAN, IBAN_SUBJECT, [self.holder])
        self.issuer, self.wallet = issuer, wallet
        self.subject_ref: str = wallet.subject_ref  # type: ignore[attr-defined]

    def now(self) -> float:
        return self.issuer.time()

    def present(self, **overrides: Any) -> str:
        kwargs: dict[str, Any] = {
            "client_id": CLIENT_ID,
            "nonce": NONCE,
            "thumbprint": THUMBPRINT,
            "response_uri": RESPONSE_URI,
            "wanted": {IBAN_NS: WANTED},
            **overrides,
        }
        holder = kwargs.pop("holder", self.holder.private)
        return mdoc.present(kwargs.pop("credential", self.credential), holder, **kwargs)


@pytest.fixture
def held(make_issuer: Callable[..., Issuer], wallet_for: Callable[[Issuer], Wallet], pki: Pki) -> Held:
    issuer = make_issuer(**mdoc_settings(pki), status_revocation_jitter=0)
    return Held(issuer, wallet_for(issuer))


def entry(pki: Pki, **overrides: Any) -> IssuerEntry:
    """The test IACA's entry, as an operator records it for an mdoc issuer."""
    made: dict[str, Any] = {
        "id": "iaca",
        "anchors": (iaca(pki),),
        "name": "",
        "iss": "",
        "types": frozenset({DOCTYPE}),
        "format": "mso_mdoc",
        "lists": ("https://issuer.test/status/1",),
        "status_anchors": (pki.issuer_ca,),
    }
    return IssuerEntry(**(made | overrides))


def authentic(held: Held, pki: Pki, presentation: str | None = None, **overrides: Any) -> mdoc.MdocPresented:
    kwargs: dict[str, Any] = {
        "nonce": NONCE,
        "client_id": CLIENT_ID,
        "response_uri": RESPONSE_URI,
        "thumbprint": THUMBPRINT,
        "entries": [entry(pki)],
        "now": held.now(),
        **overrides,
    }
    return mdoc.authenticate(held.present() if presentation is None else presentation, **kwargs)


def valid(presented: Presented, uri: str, index: int, now: float) -> str:
    return "valid"


def verdict(held: Held, pki: Pki, presentation: str | None = None, **overrides: Any) -> Any:
    judged: dict[str, Any] = {
        n: overrides.pop(n) for n in ("doctype", "namespace", "status", "wanted") if n in overrides
    }
    presented = authentic(held, pki, presentation, **overrides)
    kwargs: dict[str, Any] = {
        "doctype": DOCTYPE,
        "namespace": IBAN_NS,
        "status": valid,
        "wanted": WANTED,
        "now": overrides.get("now", held.now()),
        **judged,
    }
    return mdoc.judge(presented, **kwargs)


def hint(call: Callable[..., Any], *args: Any, **kwargs: Any) -> str:
    with pytest.raises(Hint) as caught:
        call(*args, **kwargs)
    return caught.value.code


def refused(call: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[str, str]:
    with pytest.raises(Refused) as caught:
        call(*args, **kwargs)
    return caught.value.outcome, caught.value.code


def always(value: str) -> Callable[..., str]:
    return lambda *_: value


def on_document(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    return lambda r: change(r["documents"][0])


def appended(extra: Embedded) -> Callable[[dict[str, list[Embedded]]], None]:
    return lambda spaces: spaces[IBAN_NS].append(extra)


# Forging: what the wallet sends, taken apart and put together again.


def parts(issuer_signed: str) -> dict[str, Any]:
    held: dict[str, Any] = read(b64u_decode(issuer_signed))
    return held


def mso_of(issuer_signed: str) -> dict[str, Any]:
    payload = parts(issuer_signed)["issuerAuth"][2]
    found: dict[str, Any] = read(read(payload).inner)
    return found


def es256(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ds_key(pki: Pki, name: str = "mdoc-signing") -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key((pki.root / f"{name}.key").read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


def ds_chain(pki: Pki, name: str = "mdoc-signing") -> list[bytes]:
    certs = x509.load_pem_x509_certificates((pki.root / f"{name}.pem").read_bytes())
    return [certs[0].public_bytes(serialization.Encoding.DER)]


def forged(
    pki: Pki,
    issuer_signed: str,
    *,
    mso: Callable[[dict[str, Any]], None] | None = None,
    items: Callable[[dict[str, list[Embedded]]], None] | None = None,
    key: ec.EllipticCurvePrivateKey | None = None,
    chain: list[bytes] | None = None,
    protected: dict[int, Any] | None = None,
    unprotected: dict[int, Any] | None = None,
    payload: bytes | None = None,
) -> str:
    """The IssuerSigned with its MSO (and items) changed and signed again: by the test document signer unless
    another key and chain are given."""
    held = parts(issuer_signed)
    signed = mso_of(issuer_signed)
    if mso is not None:
        mso(signed)
    namespaces = held.get("nameSpaces", {})
    if items is not None:
        items(namespaces)
    head = encode({1: -7} if protected is None else protected)
    body = encode(mdoc.embed(signed)) if payload is None else payload
    sealed = es256(key or ds_key(pki), encode(["Signature1", head, b"", body]))
    header = {33: (chain or ds_chain(pki))[0] if chain is None or len(chain) == 1 else chain}
    made = {
        "nameSpaces": namespaces,
        "issuerAuth": [head, header if unprotected is None else unprotected, body, sealed],
    }
    return b64u(encode(made))


def item(namespace: str, issuer_signed: str, name: str) -> Embedded:
    for found in parts(issuer_signed)["nameSpaces"][namespace]:
        if read(found.inner)["elementIdentifier"] == name:
            assert isinstance(found, Embedded)
            return found
    raise AssertionError(name)


def remade(fields: dict[str, Any]) -> Embedded:
    return mdoc.embed(fields)


def response(presentation: str) -> dict[str, Any]:
    found: dict[str, Any] = read(b64u_decode(presentation))
    return found


def rebuilt(presentation: str, change: Callable[[dict[str, Any]], None]) -> str:
    """The DeviceResponse with change(response) made to it, and nothing signed again."""
    held = response(presentation)
    change(held)
    return b64u(encode(held))


def device_signed(held: Held, doc: dict[str, Any], transcript: list[Any], key: Any = None, doctype: str = "") -> None:
    """The document's device signature made again, over transcript (and doctype, if given), by key."""
    namespaces = doc["deviceSigned"]["nameSpaces"]
    signed = mdoc.device_authentication(transcript, doctype or doc["docType"], namespaces)
    head = encode({1: -7})
    doc["deviceSigned"]["deviceAuth"] = {
        "deviceSignature": [
            head,
            {},
            None,
            es256(key or held.holder.private, encode(["Signature1", head, b"", signed])),
        ]
    }


# Step 1: the CBOR reader.


@pytest.mark.parametrize(
    ("data", "why"),
    [
        (bytes.fromhex("9f01ff"), "an indefinite-length array"),
        (bytes.fromhex("5f41aaff"), "an indefinite-length byte string"),
        (bytes.fromhex("a201010102"), "a map key named twice"),
        (bytes.fromhex("1805"), "a head longer than its value needs (5 in two bytes)"),
        (bytes.fromhex("590003616263"), "a length in two bytes for three bytes"),
        (bytes.fromhex("9bffffffffffffffff"), "an array of 2**64-1 items in a few bytes"),
        (bytes.fromhex("bb0000000100000000"), "a map of 2**32 pairs in a few bytes"),
        (bytes.fromhex("81" * 17 + "01"), "arrays nested 17 deep"),
        (bytes.fromhex("0101"), "a byte after the item"),
        (bytes.fromhex("f7"), "undefined"),
        (bytes.fromhex("f97e00"), "NaN"),
        (bytes.fromhex("a14100" + "01"), "a byte string as a map key"),
        (bytes.fromhex("62c328"), "text that is not UTF-8"),
        (bytes.fromhex("d81801"), "tag 24 on an integer"),
        (bytes.fromhex("d818d81841a0"), "tag 24 on tag 24"),
        (bytes.fromhex("1c"), "a reserved head"),
        (b"", "nothing"),
    ],
)
def test_the_reader_refuses_what_two_readers_could_read_apart(data: bytes, why: str) -> None:
    with pytest.raises(CborError):
        read(data)


def test_the_reader_bounds_the_bytes_and_the_items_it_takes() -> None:
    with pytest.raises(CborError):
        read(encode(list(range(mdoc.MAX_ITEMS))))  # one item more than the bound, the array itself
    with pytest.raises(CborError):
        read(encode(b"x" * 100), limit=50)
    assert read(encode([1] * 100)) == [1] * 100


def test_embedded_cbor_is_kept_as_the_bytes_received() -> None:
    """A digest is over the IssuerSignedItemBytes as the wallet sent them, never over a re-encoding: here a map
    whose keys are not in the canonical order reads back with its raw bytes untouched."""
    inner = bytes.fromhex("a2") + encode("b") + encode(1) + encode("a") + encode(2)
    raw = bytes.fromhex("d818") + bytes([0x40 | len(inner)]) + inner
    held = read(raw)
    assert held == Embedded(raw, inner)
    assert read(held.inner) == {"b": 1, "a": 2}
    assert encode(held) == raw and encode(mdoc.embed({"a": 2, "b": 1})) != raw


def test_dates_and_other_tags_stay_as_they_were_signed() -> None:
    assert read(encode(Tag(1004, "1990-07-04"))) == Tag(1004, "1990-07-04")
    assert read(encode(Tag(0, "2026-11-04T00:00:00Z"))) == Tag(0, "2026-11-04T00:00:00Z")
    assert mdoc.to_json(Tag(1004, "1990-07-04")) == "1990-07-04"
    # A byte string keeps its type (an object no text equals), and a tdate is checked as a date-time.
    assert mdoc.to_json(b"\xff\xd8") == {"bytes": "_9g"} and mdoc.to_json(b"EUR") != "RVVS"
    assert mdoc.to_json(Tag(0, "2026-11-25T10:00:00Z")) == "2026-11-25T10:00:00Z"
    assert mdoc.to_json({"locality": "Porto", "list": [True, None, 2**53]}) == {
        "locality": "Porto",
        "list": [True, None, 2**53],
    }
    nested: Any = "deep"
    for _ in range(mdoc.MAX_VALUE_DEPTH + 1):
        nested = [nested]
    for value in (
        Tag(99, 1),
        Tag(1, 1700000000),  # an epoch date: no element of the credentials read here is one
        Tag(1004, "1990-02-30"),
        Tag(1004, "19900704"),
        Tag(0, "tomorrow, maybe"),  # the second attacker's (c)
        Tag(0, "2026-13-45T10:00:00Z"),
        mdoc.embed(1),  # embedded CBOR inside an element's value
        {1: "a key that is not text"},
        1.5,
        2**53 + 1,
        nested,
    ):
        with pytest.raises(ValueError):
            mdoc.to_json(value)


# The whole path, accepted.


def test_an_mdoc_issued_by_cunho_is_accepted_with_only_what_was_asked(held: Held, pki: Pki) -> None:
    seen: list[tuple[str, int]] = []

    def lookup(presented: Presented, uri: str, index: int, now: float) -> str:
        seen.append((uri, index))
        return "valid"

    accepted = verdict(held, pki, status=lookup)
    # Nested by namespace (paths.py): two elements of one name in two namespaces never meet.
    assert accepted.claims == {IBAN_NS: {"iban": "PT50000201231234567890154", "currency": "EUR"}}
    assert (accepted.status, accepted.entry) == ("valid", "iaca")
    listed = mso_of(held.credential)["status"]["status_list"]
    assert seen == [(listed["uri"], listed["idx"])]


def test_a_full_date_reaches_the_party_as_its_text(held: Held, pki: Pki) -> None:
    presentation = held.present(wanted={IBAN_NS: ["date_of_birth", "payment_possibility"]})
    accepted = verdict(held, pki, presentation, wanted=["date_of_birth", "payment_possibility"])
    assert accepted.claims == {IBAN_NS: {"date_of_birth": "1990-07-04", "payment_possibility": True}}


# Step 2: the issuer's signature, its chain, the document signer.


def test_an_algorithm_not_taken_here_is_malformed(held: Held, pki: Pki) -> None:
    for alg in (-8, -257, 0, -65537):  # EdDSA, RS256, nothing, a MAC's
        made = forged(pki, held.credential, protected={1: alg})
        assert hint(authentic, held, pki, held.present(credential=made)) == "malformed"
    made = forged(pki, held.credential, protected={}, unprotected={1: -7, 33: ds_chain(pki)[0]})  # alg unprotected
    assert hint(authentic, held, pki, held.present(credential=made)) == "malformed"
    # ES384 and ES512 are taken for an issuer, on their own curves: a P-256 key under ES384 is no signature.
    made = forged(pki, held.credential, protected={1: -35})
    assert hint(authentic, held, pki, held.present(credential=made)) == "signature"


def test_a_crit_an_unknown_protected_label_or_a_label_twice_is_malformed(held: Held, pki: Pki) -> None:
    for protected, unprotected in (
        ({1: -7, 2: [99]}, None),
        ({1: -7, 99: 1}, None),
        ({1: -7, 33: ds_chain(pki)[0]}, {33: ds_chain(pki)[0]}),  # x5chain in both headers
    ):
        made = forged(pki, held.credential, protected=protected, unprotected=unprotected)
        assert hint(authentic, held, pki, held.present(credential=made)) == "malformed"


def test_an_x5chain_in_the_protected_header_is_read_and_an_x5t_must_name_the_leaf(held: Held, pki: Pki) -> None:
    """ISO/IEC 18013-5: x5chain is unprotected, and "an mdoc reader should support" it protected. x5t, where the
    issuer names its signer that way (a PID provider must, CIR 2024/2977), is the leaf's SHA-256; x5u is never
    fetched."""
    leaf = ds_chain(pki)[0]
    made = forged(pki, held.credential, protected={1: -7, 33: leaf, 35: "http://127.0.0.1:9/never"}, unprotected={})
    assert verdict(held, pki, held.present(credential=made)).status == "valid"
    named = forged(pki, held.credential, protected={1: -7, 34: [-16, hashlib.sha256(leaf).digest()]})
    assert verdict(held, pki, held.present(credential=named)).status == "valid"
    other = forged(pki, held.credential, protected={1: -7, 34: [-16, hashlib.sha256(b"another").digest()]})
    assert hint(authentic, held, pki, held.present(credential=other)) == "signature"


def test_an_issuer_signature_that_does_not_verify_is_a_signature_hint(held: Held, pki: Pki) -> None:
    stranger = ec.generate_private_key(ec.SECP256R1())
    made = forged(pki, held.credential, key=stranger)
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "signature"
    without = forged(pki, held.credential, unprotected={})
    assert hint(lambda: authentic(held, pki, held.present(credential=without))) == "signature"
    junk = forged(pki, held.credential, unprotected={33: b"not a certificate"})
    assert hint(lambda: authentic(held, pki, held.present(credential=junk))) == "signature"


def test_a_self_signed_document_signer_is_not_listed(held: Held, pki: Pki) -> None:
    """A self-signed, device-signed mdoc is refused end to end: a signer whose certificate is its own root is no
    entry's."""
    key = ec.generate_private_key(ec.SECP256R1())
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    own = certificate("Self Signed Signer", key, extensions=[(purpose, True)])
    made = forged(pki, held.credential, key=key, chain=[own.public_bytes(serialization.Encoding.DER)])
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "issuer_not_listed"


def test_trusted_authorities_is_not_trust(held: Held, pki: Pki) -> None:
    """A query's trusted authority is met only by a path to it, never by a certificate of the credential's own
    chain that names it. A self-signed signer that carries the IACA's key identifier as its authority key
    identifier is still no path to the IACA."""
    key = ec.generate_private_key(ec.SECP256R1())
    named = x509.AuthorityKeyIdentifier.from_issuer_public_key(iaca(pki).public_key())  # type: ignore[arg-type]
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    own = certificate("Look-alike", key, extensions=[(purpose, True), (named, False)])
    made = forged(pki, held.credential, key=key, chain=[own.public_bytes(serialization.Encoding.DER)])
    assert hint(authentic, held, pki, held.present(credential=made)) == "issuer_not_listed"


def test_a_root_carried_in_x5chain_is_never_a_link(held: Held, pki: Pki) -> None:
    """A root placed in x5chain is never a link. Nor is the trusted IACA itself in x5chain, which ISO/IEC 18013-5
    B.1.1 says is never there."""
    attacker = certificate("Test IACA", ec.generate_private_key(ec.SECP256R1()), ca=True)  # the IACA's own name
    for root in (attacker, iaca(pki)):
        chain = [*ds_chain(pki), root.public_bytes(serialization.Encoding.DER)]
        made = forged(pki, held.credential, chain=chain)
        with pytest.raises(Hint) as caught:
            authentic(held, pki, held.present(credential=made))
        # Said as a root carried in the chain, naming no entry: never as a certificate that ran out.
        assert (caught.value.code, caught.value.flag, caught.value.entry) == ("issuer_not_listed", "root_in_chain", "")


def test_no_hint_names_an_entry_before_the_device_signature_verified(held: Held, pki: Pki) -> None:
    """The first attacker's L1: a genuine issuerAuth with the IACA
    appended to x5chain and 64 zero bytes as the device signature raised issuer_certificate_ended for the entry,
    with no key at all. The device signature is now checked before any entry is looked for: such a post is a
    key_binding hint, and names nothing."""
    later = held.now() + 30 * 365 * 86400  # (and a chain that ran out: still nothing named before the key binding)
    chain = [*ds_chain(pki), iaca(pki).public_bytes(serialization.Encoding.DER)]
    for credential in (forged(pki, held.credential, chain=chain), held.credential):

        def zero(doc: dict[str, Any]) -> None:
            doc["deviceSigned"]["deviceAuth"]["deviceSignature"][3] = b"\x00" * 64

        made = rebuilt(held.present(credential=credential), on_document(zero))
        for now in (held.now(), later):
            with pytest.raises(Hint) as caught:
                authentic(held, pki, made, now=now)
            assert (caught.value.code, caught.value.flag, caught.value.entry) == ("key_binding", "", "")


def test_no_anchor_at_all_fails_closed(held: Held, pki: Pki) -> None:
    """An empty set of trusted certificates fails closed: it never skips the issuer check."""
    assert hint(lambda: authentic(held, pki, entries=[entry(pki, anchors=())])) == "issuer_not_listed"
    assert hint(lambda: authentic(held, pki, entries=[])) == "issuer_not_listed"


def test_a_certificate_minted_by_the_document_signer_is_not_listed(held: Held, pki: Pki) -> None:
    """[minted, leaf] is refused: a certificate issued by a signer that is no CA is no link."""
    signer = x509.load_pem_x509_certificates((pki.root / "mdoc-signing.pem").read_bytes())[0]
    key = ec.generate_private_key(ec.SECP256R1())
    purpose = x509.ExtendedKeyUsage([x509.ObjectIdentifier(mdoc.MDOC_DS)])
    minted = certificate("Minted", key, (signer, ds_key(pki)), extensions=[(purpose, True)])
    chain = [minted.public_bytes(serialization.Encoding.DER), ds_chain(pki)[0]]
    made = forged(pki, held.credential, key=key, chain=chain)
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "issuer_not_listed"


@pytest.mark.parametrize("name", ["mdoc-plain", "mdoc-tls"])
def test_a_signer_without_the_document_signer_profile_is_not_listed(held: Held, pki: Pki, name: str) -> None:
    """A serverAuth leaf is no mdoc issuer. A certificate under the very IACA without id-mdl-kp-mdlDS, or for TLS,
    signs no mdoc."""
    made = forged(pki, held.credential, key=ds_key(pki, name), chain=ds_chain(pki, name))
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "issuer_not_listed"


def test_an_mdoc_signed_under_an_sd_jwt_entrys_root_is_not_listed(held: Held, pki: Pki) -> None:
    """Cross-format: the SD-JWT VC signer of the same test issuer signs an MSO. Under the SD-JWT entry's own root
    it is still not listed, since an entry is one format; nor is the IACA's entry taken for an SD-JWT VC."""
    leaf_key = ds_key(pki, "signing")
    leaf = pki.issuer_leaf.public_bytes(serialization.Encoding.DER)
    made = forged(pki, held.credential, key=leaf_key, chain=[leaf])
    sd_jwt_entry = entry(pki, id="universidade", anchors=(pki.issuer_ca,), format="dc+sd-jwt")
    assert hint(lambda: authentic(held, pki, held.present(credential=made), entries=[sd_jwt_entry])) == (
        "issuer_not_listed"
    )
    as_mdoc = entry(pki, anchors=(pki.issuer_ca,))
    assert hint(lambda: authentic(held, pki, held.present(credential=made), entries=[as_mdoc])) == ("issuer_not_listed")
    # And the authentic mdoc, under an SD-JWT entry of the IACA: no entry of that format takes it.
    assert hint(lambda: authentic(held, pki, entries=[entry(pki, format="dc+sd-jwt")])) == "issuer_not_listed"


def test_an_entry_that_names_its_signer_takes_no_signer_without_that_name(held: Held, pki: Pki) -> None:
    assert hint(lambda: authentic(held, pki, entries=[entry(pki, name="issuer.test")])) == "issuer_not_listed"


def test_a_document_signer_that_ran_out_is_flagged_for_the_operator(held: Held, pki: Pki) -> None:
    later = held.now() + 30 * 365 * 86400
    with pytest.raises(Hint) as caught:
        authentic(held, pki, now=later)
    assert (caught.value.code, caught.value.flag, caught.value.entry) == (
        "issuer_not_listed",
        "issuer_cert_dates",
        "iaca",
    )


def test_a_revoked_document_signer_is_a_hint_and_one_not_known_is_try_again(held: Held, pki: Pki) -> None:
    told: list[tuple[int, str]] = []

    def revoked(chain: Any, anchors: Any, now: float, owner: str) -> str:
        told.append((len(chain), owner))
        return "revoked"

    with pytest.raises(Hint) as caught:
        authentic(held, pki, revocation=revoked)
    assert (caught.value.code, caught.value.flag) == ("issuer_not_listed", "issuer_cert_revoked")
    assert told == [(1, "iaca")]
    for state, code in (("stale", "status_stale"), ("unavailable", "status_unavailable")):
        assert refused(verdict, held, pki, revocation=always(state)) == ("try_again", code)


# Step 3: the MSO.


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m.update(version="1.1"),
        lambda m: m.update(digestAlgorithm="SHA-1"),
        lambda m: m.pop("valueDigests"),
        lambda m: m["validityInfo"].update(validFrom=Tag(0, "2026-11-04T00:00:00+00:00")),
        lambda m: m["validityInfo"].update(validFrom=Tag(0, "2026-11-04T01:00:00+01:00")),
        lambda m: m["validityInfo"].update(validFrom=Tag(0, "2026-11-04T00:00:00.0000000001Z")),
        lambda m: m["validityInfo"].update(validFrom=Tag(0, "2026-11-04T00:00:00.Z")),
        lambda m: m["validityInfo"].update(validFrom=Tag(0, "2026-11-04 00:00:00Z")),
        lambda m: m["validityInfo"].update(validUntil=m["validityInfo"]["validFrom"]),
        lambda m: m.update(docType=7),
    ],
    ids=[
        "version",
        "sha-1",
        "no-digests",
        "offset-zero",
        "offset",
        "ten-digits",
        "empty-fraction",
        "no-t",
        "no-period",
        "doctype-number",
    ],  # fmt: skip
)
def test_an_mso_that_does_not_read_is_malformed(held: Held, pki: Pki, change: Callable[[dict[str, Any]], None]) -> None:
    made = forged(pki, held.credential, mso=change)
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "malformed"


def test_validity_dates_with_a_fraction_of_a_second_are_read(held: Held, pki: Pki) -> None:
    """ISO/IEC 18013-5 has none there, and the EU reference issuer writes nine digits
    (2025-12-19T08:03:22.321379844Z): read, the fraction dropped, and the dates still held to now."""
    whole = mso_of(held.credential)["validityInfo"]

    def with_fractions(m: dict[str, Any]) -> None:
        for name, digits in (("signed", "321379844"), ("validFrom", "5"), ("validUntil", "999999999")):
            m["validityInfo"][name] = Tag(0, whole[name].value.replace("Z", f".{digits}Z"))

    made = forged(pki, held.credential, mso=with_fractions)
    read = authentic(held, pki, held.present(credential=made)).mso
    assert read is not None
    assert read.signed == dt.datetime.fromisoformat(whole["signed"].value.replace("Z", "+00:00")).timestamp()
    assert verdict(held, pki, held.present(credential=made)).status == "valid"
    until = dt.datetime.fromisoformat(whole["validUntil"].value.replace("Z", "+00:00")).timestamp()
    late = held.present(credential=made)
    assert refused(verdict, held, pki, late, now=until + mdoc.LEEWAY + 1) == ("refused", "credential_expired")


def test_an_mso_wrapped_twice_in_tag_24_is_not_unwrapped_again(held: Held, pki: Pki) -> None:
    """A verifier that unwraps tag 24 until it finds a map reads an MSO the issuer's own reader would not."""
    twice = encode(mdoc.embed(mdoc.embed(mso_of(held.credential))))
    made = forged(pki, held.credential, payload=twice)
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "malformed"
    bare = encode(mso_of(held.credential))  # the MSO not wrapped at all
    made = forged(pki, held.credential, payload=bare)
    assert hint(lambda: authentic(held, pki, held.present(credential=made))) == "malformed"


def test_a_document_whose_doctype_is_not_its_msos_is_malformed(held: Held, pki: Pki) -> None:
    """Document.docType is compared with the MSO's, not only used for DeviceAuth. Here the device signs the other
    docType too, and it is still refused."""

    def other(doc: dict[str, Any]) -> None:
        doc["docType"] = "org.iso.18013.5.1.mDL"
        device_signed(held, doc, mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI))

    made = rebuilt(held.present(), lambda r: other(r["documents"][0]))
    assert hint(lambda: authentic(held, pki, made)) == "malformed"


def test_an_msos_doctype_other_than_the_query_asks_is_refused_as_type(held: Held, pki: Pki) -> None:
    """The doctype asked is compared with the one the issuer signed. The type is taken from the signed MSO."""
    assert refused(lambda: verdict(held, pki, doctype="org.iso.18013.5.1.mDL")) == ("refused", "type")


def test_validity_is_held_to_now_with_the_leeway(held: Held, pki: Pki) -> None:
    """validFrom and validUntil are both held to now, with the leeway; not validUntil alone."""
    signed = mso_of(held.credential)["validityInfo"]
    start = dt.datetime.fromisoformat(signed["validFrom"].value.replace("Z", "+00:00")).timestamp()
    until = dt.datetime.fromisoformat(signed["validUntil"].value.replace("Z", "+00:00")).timestamp()
    assert refused(lambda: verdict(held, pki, now=start - 61)) == ("refused", "not_yet_valid")
    assert verdict(held, pki, now=start - 59).status == "valid"
    assert refused(lambda: verdict(held, pki, now=until + 61)) == ("refused", "credential_expired")

    def ahead(m: dict[str, Any]) -> None:
        m["validityInfo"]["validFrom"] = Tag(0, "2099-01-01T00:00:00Z")
        m["validityInfo"]["signed"] = Tag(0, "2099-01-01T00:00:00Z")
        m["validityInfo"]["validUntil"] = Tag(0, "2099-12-31T00:00:00Z")

    made = forged(pki, held.credential, mso=ahead)
    assert refused(lambda: verdict(held, pki, held.present(credential=made))) == ("refused", "not_yet_valid")


def test_an_item_changed_after_signing_is_refused(held: Held, pki: Pki) -> None:
    """The digest is over the bytes received: an item whose value changed, or that was encoded again with the same
    content in another order, no longer matches what the issuer signed."""
    shown = item(IBAN_NS, held.credential, "iban")
    fields = read(shown.inner)

    def swap(new: Embedded) -> Callable[[dict[str, list[Embedded]]], None]:
        return lambda spaces: spaces.__setitem__(IBAN_NS, [new if i == shown else i for i in spaces[IBAN_NS]])

    for new in (
        remade(fields | {"elementValue": "PT50000000000000000000000"}),
        remade(dict(reversed(list(fields.items())))),  # the same item, its keys in another order
    ):
        made = forged(pki, held.credential, items=swap(new))
        assert refused(verdict, held, pki, held.present(credential=made)) == ("refused", "disclosure")


def test_items_the_mso_does_not_sign_are_refused(held: Held, pki: Pki) -> None:
    shown = item(IBAN_NS, held.credential, "iban")
    fields = read(shown.inner)

    def unsigned_id(m: dict[str, Any]) -> None:
        del m["valueDigests"][IBAN_NS][fields["digestID"]]

    def no_namespace(m: dict[str, Any]) -> None:
        m["valueDigests"] = {"another.namespace": m["valueDigests"][IBAN_NS]}

    for change in (unsigned_id, no_namespace):
        made = forged(pki, held.credential, mso=change)
        assert refused(verdict, held, pki, held.present(credential=made)) == ("refused", "disclosure")


def test_a_digest_id_or_an_element_shown_twice_is_refused(held: Held, pki: Pki) -> None:
    """A duplicate digestID, or an element shown twice, is refused."""
    shown = item(IBAN_NS, held.credential, "iban")
    other = item(IBAN_NS, held.credential, "currency")
    twice = read(other.inner) | {"elementIdentifier": "iban"}  # an element of the same name under another id
    again = mdoc.embed(twice)

    def sign_it(m: dict[str, Any]) -> None:
        m["valueDigests"][IBAN_NS][twice["digestID"]] = hashlib.sha256(again.raw).digest()

    for extra, change in ((shown, None), (again, sign_it)):
        made = forged(pki, held.credential, mso=change, items=appended(extra))
        assert refused(verdict, held, pki, held.present(credential=made, wanted=None)) == (
            "refused",
            "disclosure",
        )


def test_an_item_with_a_short_random_or_another_shape_is_refused(held: Held, pki: Pki) -> None:
    shown = item(IBAN_NS, held.credential, "iban")
    fields = read(shown.inner)
    for new_fields in (
        fields | {"random": b"x" * 15},
        fields | {"elementIdentifier": b"iban"},  # text and bytes confused
        fields | {"digestID": True},
        {"digestID": fields["digestID"]},
    ):
        new = mdoc.embed(new_fields)

        def sign_it(m: dict[str, Any], n: Embedded = new) -> None:
            m["valueDigests"][IBAN_NS][fields["digestID"]] = hashlib.sha256(n.raw).digest()

        def put(spaces: dict[str, list[Embedded]], n: Embedded = new) -> None:
            spaces[IBAN_NS] = [n if i == shown else i for i in spaces[IBAN_NS]]

        made = forged(pki, held.credential, mso=sign_it, items=put)
        shown_all = held.present(credential=made, wanted=None)
        assert refused(verdict, held, pki, shown_all) == ("refused", "disclosure")
    # A fifth member, even one the issuer signed: refused, the stricter reading (ISO/IEC 18013-5:2021 has four).
    later = mdoc.embed(fields | {"later": 1})

    def sign_later(m: dict[str, Any]) -> None:
        m["valueDigests"][IBAN_NS][fields["digestID"]] = hashlib.sha256(later.raw).digest()

    def put_later(spaces: dict[str, list[Embedded]]) -> None:
        spaces[IBAN_NS] = [later if i == shown else i for i in spaces[IBAN_NS]]

    made = forged(pki, held.credential, mso=sign_later, items=put_later)
    assert refused(verdict, held, pki, held.present(credential=made)) == ("refused", "disclosure")


def test_an_element_asked_for_and_not_shown_is_refused_as_claims(held: Held, pki: Pki) -> None:
    """A requested element missing, or shown in another namespace, is refused as claims."""
    presentation = held.present(wanted={IBAN_NS: ["iban"]})
    assert refused(lambda: verdict(held, pki, presentation)) == ("refused", "claims")
    assert refused(lambda: verdict(held, pki, namespace="eu.europa.ec.eudi.other.1")) == ("refused", "claims")


def test_the_status_list_decides_and_a_card_without_one_is_refused(held: Held, pki: Pki) -> None:
    """An mdoc's status is always read: a revoked mdoc is refused, and so is one without a status."""
    for state, outcome in (
        ("revoked", ("refused", "revoked")),
        ("suspended", ("refused", "suspended")),
        ("status_stale", ("try_again", "status_stale")),
        ("status_unmapped", ("try_again", "status_unmapped")),
        ("unknown", ("try_again", "status_unavailable")),
    ):
        assert refused(verdict, held, pki, status=always(state)) == outcome
    for change in (
        lambda m: m.pop("status"),
        lambda m: m.update(status={}),
        lambda m: m.update(status={"status_list": {"idx": "1", "uri": "https://issuer.test/status/1"}}),
    ):
        made = forged(pki, held.credential, mso=change)
        assert refused(verdict, held, pki, held.present(credential=made)) == ("refused", "no_status")
    # Only the identifier list, the other mechanism of ISO/IEC 18013-5, which an RP is to support as well (ARF
    # VCR_12) and this verifier does not read yet: not the holder's fault, so try again.
    made = forged(pki, held.credential, mso=lambda m: m.update(status={"identifier_list": {"id": b"1", "uri": "x"}}))
    assert refused(verdict, held, pki, held.present(credential=made)) == ("try_again", "status_unmapped")


def test_the_status_lists_own_certificate_is_no_trust_input(held: Held, pki: Pki) -> None:
    """ISO/IEC 18013-5 2nd ed. lets an MSO's status_list name a certificate; a root the holder's issuer, or an
    attacker, names there decides nothing: the lookup is the entry's, under the entry's configured roots."""
    attacker = certificate("Attacker Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    der = attacker.public_bytes(serialization.Encoding.DER)
    made = forged(pki, held.credential, mso=lambda m: m["status"]["status_list"].update(certificate=der))
    seen: list[IssuerEntry] = []

    def lookup(presented: Presented, uri: str, index: int, now: float) -> str:
        seen.append(presented.entry)
        return "revoked"

    assert refused(verdict, held, pki, held.present(credential=made), status=lookup) == ("refused", "revoked")
    assert seen[0].list_roots == (pki.issuer_ca,)


def test_an_mso_signed_outside_its_document_signers_validity_is_refused(held: Held, pki: Pki) -> None:
    """validityInfo.signed is held to the document signer's validity."""

    def before(m: dict[str, Any]) -> None:
        m["validityInfo"]["signed"] = Tag(0, "2001-01-01T00:00:00Z")

    made = forged(pki, held.credential, mso=before)
    assert refused(verdict, held, pki, held.present(credential=made)) == ("refused", "disclosure")


# Step 4: device binding. The replays first.


def test_the_transcript_is_the_one_of_openid4vp_b_2_6_1() -> None:
    """The specification's own vector (OpenID4VP 1.0 B.2.6.1): its example JWK's RFC 7638 thumbprint begins 4283ec92,
    the SHA-256 of its OpenID4VPHandoverInfo begins 048bc053, and the SessionTranscript is the hex it gives."""
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
        "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc",
    }
    thumbprint = b64u_decode(jose_thumbprint(jwk))
    assert thumbprint.hex().startswith("4283ec92") and thumbprint.hex().endswith("bd669047")
    client_id, nonce = "x509_san_dns:example.com", "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
    transcript = mdoc.session_transcript(client_id, nonce, thumbprint, "https://example.com/response")
    handover = "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
    assert transcript[2] == ["OpenID4VPHandover", bytes.fromhex(handover)]
    assert encode(transcript).hex() == "83f6f682714f70656e494434565048616e646f7665725820" + handover
    # DeviceAuthenticationBytes over it, a docType and the empty DeviceNameSpacesBytes, byte for byte.
    built = mdoc.device_authentication(transcript, "org.iso.18013.5.1.mDL", mdoc.embed({}))
    inner = encode(["DeviceAuthentication", transcript, "org.iso.18013.5.1.mDL", mdoc.embed({})])
    assert inner.endswith(bytes.fromhex("d81841a0")) and built == bytes.fromhex("d81858") + bytes([len(inner)]) + inner


def test_a_device_response_made_for_another_session_is_refused() -> None:
    """The handover is this session's: its nonce, its client_id with its prefix, its response_uri and the
    thumbprint of its encryption key, each in its own place (OpenID4VP 1.0 B.2.6.1)."""
    base = mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI)
    others = [
        mdoc.session_transcript(CLIENT_ID, "nonce-of-session-two", THUMBPRINT, RESPONSE_URI),
        mdoc.session_transcript("x509_hash:b3RoZXI", NONCE, THUMBPRINT, RESPONSE_URI),
        mdoc.session_transcript(CLIENT_ID.removeprefix("x509_hash:"), NONCE, THUMBPRINT, RESPONSE_URI),
        mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, "https://library.verifier.test/response/session-one"),
        mdoc.session_transcript(CLIENT_ID, NONCE, hashlib.sha256(b"another key").digest(), RESPONSE_URI),
        mdoc.session_transcript(CLIENT_ID, NONCE, None, RESPONSE_URI),
    ]
    assert all(other != base for other in others)
    assert len({encode(t) for t in others}) == len(others)


@pytest.mark.parametrize(
    "made_for",
    [
        {"nonce": "nonce-of-session-two"},
        {"client_id": "x509_hash:YW5vdGhlci1wYXJ0eQ"},
        {"client_id": "c2Vzc2lvbi1vbmU"},  # the same client without its prefix
        {"response_uri": "https://cantina.verifier.test/response/session-two"},
        {"response_uri": "https://library.verifier.test/response/session-one"},
        {"thumbprint": hashlib.sha256(b"another session's key").digest()},
        {"thumbprint": None},  # as if the response were not encrypted
    ],
    ids=["nonce", "party", "no-prefix", "session", "till-host", "encryption-key", "unencrypted"],
)
def test_a_device_response_replayed_into_another_session_is_a_key_binding_hint(
    held: Held, pki: Pki, made_for: dict[str, Any]
) -> None:
    """The SessionTranscript is never the wallet's, no second handover form is retried, and one is always checked:
    the transcript is built from this session alone."""
    assert hint(lambda: authentic(held, pki, held.present(**made_for))) == "key_binding"


def test_a_bare_issuer_signed_or_a_response_without_device_auth_is_refused(held: Held, pki: Pki) -> None:
    """deviceSigned is never optional, the IssuerSigned part of one session's answer is not taken in another, and
    there is always a SessionTranscript: the issuer's signature alone is never the holder's answer."""
    assert hint(lambda: authentic(held, pki, held.credential)) == "malformed"
    for change in (
        lambda d: d.pop("deviceSigned"),
        lambda d: d["deviceSigned"].pop("deviceAuth"),
        lambda d: d["deviceSigned"].update(deviceAuth={}),
        lambda d: d["deviceSigned"]["deviceAuth"].update(deviceMac=[b"", {}, None, b"x" * 32]),
        lambda d: d["deviceSigned"]["deviceAuth"].update(later=1),  # a second member beside the signature
    ):
        made = rebuilt(held.present(), on_document(change))
        assert hint(authentic, held, pki, made) == "key_binding"


def test_a_transcript_the_wallet_puts_in_its_answer_has_no_effect(held: Held, pki: Pki) -> None:
    """A sessionTranscript the wallet puts inside deviceSigned is not read. A device signature over the wallet's
    own transcript, and that transcript beside it, is still a key_binding hint: the transcript is the verifier's."""
    own = mdoc.session_transcript(CLIENT_ID, "a nonce the wallet chose", THUMBPRINT, RESPONSE_URI)

    def forged_transcript(doc: dict[str, Any]) -> None:
        device_signed(held, doc, own)
        doc["deviceSigned"]["sessionTranscript"] = own

    made = rebuilt(held.present(), on_document(forged_transcript))
    assert hint(authentic, held, pki, made) == "key_binding"


def test_a_device_mac_is_refused(held: Held, pki: Pki) -> None:
    """A deviceMac, junk or not, is refused. A MAC needs a key agreed with the reader's ephemeral key, which
    OpenID4VP's redirects do not have; HAIP 1.0 §7 has the verifier check deviceSignature."""
    mac: dict[str, Any] = {"deviceMac": [encode({1: 5}), {}, None, b"\x00" * 32]}
    made = rebuilt(held.present(), lambda r: r["documents"][0]["deviceSigned"].update(deviceAuth=mac))
    with pytest.raises(Hint) as caught:
        authentic(held, pki, made)
    assert (caught.value.code, caught.value.flag) == ("key_binding", "device_mac")


def test_a_device_signature_by_another_key_or_empty_is_a_key_binding_hint(held: Held, pki: Pki) -> None:
    transcript = mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI)
    for key in (ec.generate_private_key(ec.SECP256R1()), ds_key(pki)):  # a stranger's; the issuer's own

        def sign(r: dict[str, Any], k: Any = key) -> None:
            device_signed(held, r["documents"][0], transcript, k)

        made = rebuilt(held.present(), sign)
        assert hint(authentic, held, pki, made) == "key_binding"

    def zero(doc: dict[str, Any]) -> None:
        doc["deviceSigned"]["deviceAuth"]["deviceSignature"][3] = b"\x00" * 64

    made = rebuilt(held.present(), lambda r: zero(r["documents"][0]))
    assert hint(lambda: authentic(held, pki, made)) == "key_binding"


def test_a_device_signature_over_another_doctype_is_a_key_binding_hint(held: Held, pki: Pki) -> None:
    """DeviceAuthentication computed over another docType is a key_binding hint."""
    transcript = mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI)
    made = rebuilt(
        held.present(), lambda r: device_signed(held, r["documents"][0], transcript, doctype="org.iso.18013.5.1.mDL")
    )
    assert hint(lambda: authentic(held, pki, made)) == "key_binding"


def test_a_device_signature_with_another_header_or_an_attached_payload_is_a_key_binding_hint(
    held: Held, pki: Pki
) -> None:
    """ISO/IEC 18013-5: the device signature's protected header holds its algorithm and "other elements should
    not be present"; its payload is null, the content detached. ES384 is an issuer's algorithm, never a device's."""
    transcript = mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI)
    signed = mdoc.device_authentication(transcript, DOCTYPE, mdoc.embed({}))

    def header(value: dict[int, Any]) -> Callable[[dict[str, Any]], None]:
        return lambda doc: doc["deviceSigned"]["deviceAuth"]["deviceSignature"].__setitem__(0, encode(value))

    def attached(doc: dict[str, Any]) -> None:
        doc["deviceSigned"]["deviceAuth"]["deviceSignature"][2] = signed

    for change in (header({1: -35}), header({1: -7, 4: b"\x01"}), header({1: -8}), attached):
        made = rebuilt(held.present(), on_document(change))
        assert hint(authentic, held, pki, made) == "key_binding"


def test_device_signed_elements_are_not_taken(held: Held, pki: Pki) -> None:
    """Device namespaces are never taken on KeyAuthorizations alone. Nothing is asked of the device itself here,
    so any device-signed element is refused, signed or not."""
    transcript = mdoc.session_transcript(CLIENT_ID, NONCE, THUMBPRINT, RESPONSE_URI)

    def self_asserted(doc: dict[str, Any]) -> None:
        doc["deviceSigned"]["nameSpaces"] = mdoc.embed({IBAN_NS: {"iban": "PT00"}})
        device_signed(held, doc, transcript)

    made = rebuilt(held.present(), lambda r: self_asserted(r["documents"][0]))
    assert hint(lambda: authentic(held, pki, made)) == "key_binding"


def test_a_device_key_not_on_p256_is_a_key_binding_hint(held: Held, pki: Pki) -> None:
    point = ec.generate_private_key(ec.SECP384R1()).public_key().public_numbers()
    p384 = {1: 2, -1: 2, -2: point.x.to_bytes(48, "big"), -3: point.y.to_bytes(48, "big")}  # a real P-384 key
    for key in ({1: 2, -1: 1}, p384, p384 | {-4: b"\x01" * 48}):

        def put(m: dict[str, Any], k: dict[int, Any] = key) -> None:
            m["deviceKeyInfo"] = {"deviceKey": k}

        made = forged(pki, held.credential, mso=put)
        assert hint(authentic, held, pki, held.present(credential=made)) == "key_binding"


def test_two_documents_or_errors_beside_one_are_malformed_and_a_wallets_no_is_a_wallet_error(
    held: Held, pki: Pki
) -> None:
    """Every document is checked, never only the first. A query here asks for one, and one is taken; a status other
    than 0, or no document, is the wallet saying it cannot answer. Members a later edition adds are ignored, but
    documents of a kind not read here are refused."""
    for change in (
        lambda r: r["documents"].append(r["documents"][0]),
        lambda r: r.update(documents=[]),
        lambda r: r.update(documentErrors=[{DOCTYPE: 0}]),
        lambda r: r.update(version="2.0"),
        lambda r: r.update(zkDocuments=[{}]),
        lambda r: r.update({1: "a key that is not text"}),
    ):
        assert hint(authentic, held, pki, rebuilt(held.present(), change)) == "malformed"
    for change in (lambda r: r.update(status=10), lambda r: r.pop("documents")):
        assert hint(authentic, held, pki, rebuilt(held.present(), change)) == "wallet_error"
    assert authentic(held, pki, rebuilt(held.present(), lambda r: r.update(later=1))).entry.id == "iaca"


def test_what_is_not_a_device_response_is_malformed(held: Held, pki: Pki) -> None:
    sd_jwt_like = "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ4In0.c2ln~WyJzIiwibmFtZSIsInYiXQ~"
    for presentation in ("", "not base64url!", b64u(b"\x9f\x01\xff"), sd_jwt_like, b64u(encode([1, 2])), 42):
        assert hint(authentic, held, pki, presentation) == "malformed"
