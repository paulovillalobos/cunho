"""A simulated wallet that presents: `python -m cunho_verifier.wallet LINK --credential FILE --key FILE`.

It does what a wallet does with the code a verifier shows (OpenID4VP 1.0, as HAIP 1.0 profiles it): reads the link,
fetches the request object, checks who asks (the signature, the certificate, the client identifier that names it
and, with --root, the root that certificate chains to), picks the claims asked for from an SD-JWT VC it holds,
binds them to this request with the holder's key, encrypts the answer to the verifier's key and posts it. Then it
says what the verifier answered.

It is for tests, for a party's developers (a first green without a phone) and for the probe that asks the pilot
every minute whether it still accepts a good card and refuses a bad one. It is not a wallet to keep anyone's
credentials in: it shows no consent screen and keeps nothing.

    LINK                  the openid4vp:// link in the code, in quotes
    --credential FILE     the SD-JWT VC, as its issuer gave it (issuer JWT and disclosures, joined by ~), or the
                          mdoc, as its issuer gave it (its IssuerSigned in base64url)
    --key FILE            the holder's private key, PEM (P-256): the key the credential is bound to
    --root FILE           PEM certificates: the request's certificate must chain to one of them
    --trust-any           present without --root: to whoever signed the request, which may be anyone
    --any-type            present the credential even where the request asks for another type
    --only a,b            share only these of the claims asked for (a wallet whose holder shares less)
    --error CODE          answer with this error instead of presenting (a holder who declines: access_denied)
    --show                print who asks and what for, and send nothing
    --allow-http          take a link that is not https, on this computer only (localhost)

Exit 0 when the verifier took the answer (HTTP 200), 1 when it did not, 2 when the request itself was refused here.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from cunho.jose import JoseError, b64u, b64u_decode, load_x5c, parse_jws, public_key_from_jwk, thumbprint, verify
from cunho.jwe import ENCS, ResponseKey
from cunho_verifier import mdoc
from cunho_verifier.paths import label

MAX_REQUEST = 64 * 1024  # bytes of a request object this wallet reads
REQUEST_TYPE = "application/oauth-authz-req+jwt"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SCHEMES = ("openid4vp", "haip-vp", "eudi-openid4vp", "https")


class WalletError(Exception):
    """The wallet does not answer this request, and says why."""


@dataclass(frozen=True)
class Asked:
    """A request a wallet would show its holder: who asks, what for, and where the answer goes."""

    client_id: str
    name: str
    response_uri: str
    nonce: str
    state: str | None
    query: str  # the id of the one credential query
    vct: tuple[str, ...]
    claims: tuple[str, ...]
    authorities: tuple[str, ...]
    key: dict[str, Any] = field(repr=False)
    enc: str = "A128GCM"
    leaf: x509.Certificate | None = field(default=None, repr=False)
    # An mdoc is asked as mso_mdoc: vct then holds its doctype_value. paths are the claims asked as paths (an
    # SD-JWT VC's into its JSON, an mdoc's [namespace, element]); claims names them, one line each (paths.label).
    format: str = "dc+sd-jwt"
    namespace: str = ""  # an mdoc's first namespace asked
    paths: tuple[tuple[Any, ...], ...] = ()


def read_link(link: str, allow_http: bool = False) -> tuple[str, str]:
    """The client identifier and the request URI of the link in a code."""
    try:
        parts = urlsplit(link.strip())
        fields = parse_qs(parts.query, max_num_fields=8) if parts.scheme in SCHEMES else None
    except ValueError as exc:
        raise WalletError("this is not a presentation link") from exc
    if fields is None:
        raise WalletError("this is not a presentation link (openid4vp://?client_id=...&request_uri=...)")
    client_id, request_uri = fields.get("client_id", []), fields.get("request_uri", [])
    if len(client_id) != 1 or len(request_uri) != 1:
        raise WalletError("the link must carry one client_id and one request_uri")
    if fields.get("request_uri_method", ["get"]) != ["get"]:
        raise WalletError("this wallet fetches a request with GET only")
    _https(request_uri[0], "request_uri", allow_http)
    return client_id[0], request_uri[0]


def _https(url: str, what: str, allow_http: bool) -> None:
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname or "", parts.port
    except ValueError as exc:
        raise WalletError(f"{what} is not a URL this wallet goes to") from exc
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
    if parts.scheme != "https" and not (allow_http and parts.scheme == "http" and local):
        raise WalletError(f"{what} is not an https URL")
    if not host or parts.fragment or parts.username is not None or parts.password is not None:
        raise WalletError(f"{what} is not a URL this wallet goes to")


def _object(value: Any) -> dict[str, Any]:
    """The value where it is a JSON object, and an empty one where it is not."""
    return value if isinstance(value, dict) else {}


def _is_ca(cert: x509.Certificate) -> bool:
    """Whether the certificate may sign certificates at all: one that does not say so may not."""
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except (x509.ExtensionNotFound, ValueError):
        return False


def _chained(chain: list[x509.Certificate], roots: list[x509.Certificate], moment: dt.datetime) -> bool:
    """Whether the chain, leaf first, leads to one of the roots: each certificate in date and signed by the next,
    which must be a certificate authority (a party's own certificate signs no other)."""
    for cert in chain:
        if not cert.not_valid_before_utc <= moment <= cert.not_valid_after_utc:
            return False
    path = [cert for cert in chain if cert not in roots]
    for below, above in zip(path, path[1:], strict=False):
        try:
            below.verify_directly_issued_by(above)
        except (ValueError, TypeError, InvalidSignature):
            return False
        if not _is_ca(above):
            return False
    if not path:
        return bool(chain)
    for root in roots:
        try:
            path[-1].verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature):
            continue
        return _is_ca(root) and root.not_valid_before_utc <= moment <= root.not_valid_after_utc
    return False


def _names_client(client_id: str, leaf: x509.Certificate, response_uri: str) -> None:
    """The client identifier must be made from the certificate that signed the request (OpenID4VP 1.0 §5.9.3)."""
    prefix, _, value = client_id.partition(":")
    if prefix == "x509_hash":
        digest = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).digest()
        if value != b64u(digest):
            raise WalletError("the client identifier is not the hash of the certificate that signed the request")
        return
    if prefix == "x509_san_dns":
        try:
            names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            listed = names.get_values_for_type(x509.DNSName)
        except (x509.ExtensionNotFound, ValueError):
            listed = []
        if value not in listed:
            raise WalletError("the client identifier is not a DNS name of the certificate that signed the request")
        if urlsplit(response_uri).hostname != value:
            raise WalletError("the answer would go to another host than the one the certificate names")
        return
    raise WalletError(f"this wallet knows the client identifier prefixes x509_hash and x509_san_dns, not {prefix!r}")


def read_request(
    token: str,
    client_id: str,
    *,
    roots: list[x509.Certificate] | None = None,
    now: float | None = None,
    allow_http: bool = False,
    holds: str | None = None,
) -> Asked:
    """The request object, checked as a wallet checks it before showing anything (see _read_request). Whatever a
    request holds, it is read or refused: nothing a verifier sends makes this fail in another way. holds is the
    format of the credential the wallet has (dc+sd-jwt, mso_mdoc): of a choice among several credentials, the
    one of that format is what it answers."""
    try:
        return _read_request(token, client_id, roots=roots, now=now, allow_http=allow_http, holds=holds)
    except WalletError:
        raise
    except (TypeError, ValueError, KeyError, AttributeError, IndexError) as exc:
        raise WalletError(f"the request object does not read ({type(exc).__name__})") from exc


def _read_request(
    token: str,
    client_id: str,
    *,
    roots: list[x509.Certificate] | None = None,
    now: float | None = None,
    allow_http: bool = False,
    holds: str | None = None,
) -> Asked:
    """The request object, checked as a wallet checks it before showing anything: signed by the certificate it
    carries, which is what the client identifier names (and which chains to one of roots, where roots are given);
    in date; asking for one SD-JWT VC by a DCQL query; to be answered encrypted, by direct_post.jwt."""
    now = time.time() if now is None else now
    try:
        jws = parse_jws(token, max_size=MAX_REQUEST)
        header, payload = jws.header, jws.payload
        if header.get("typ") != "oauth-authz-req+jwt" or header.get("alg") != "ES256":
            raise WalletError("the request object is not an ES256 oauth-authz-req+jwt")
        chain = load_x5c(header.get("x5c"))
        leaf_key = chain[0].public_key()
        if not isinstance(leaf_key, ec.EllipticCurvePublicKey) or not verify(
            "ES256", leaf_key, jws.signing_input, jws.signature
        ):
            raise WalletError("the request object is not signed by the certificate it carries")
    except JoseError as exc:
        raise WalletError(f"the request object does not read: {exc}") from exc
    if payload.get("client_id") != client_id:
        raise WalletError("the request object is for another client identifier than the link's")
    response_uri = payload.get("response_uri")
    if not isinstance(response_uri, str):
        raise WalletError("the request names no response_uri")
    _https(response_uri, "response_uri", allow_http)
    _names_client(client_id, chain[0], response_uri)
    moment = dt.datetime.fromtimestamp(now, dt.UTC)
    if roots is not None and not _chained(chain, roots, moment):
        raise WalletError("the certificate that signed the request does not chain to a root this wallet was given")
    if payload.get("response_type") != "vp_token" or payload.get("response_mode") != "direct_post.jwt":
        raise WalletError("this wallet answers vp_token by direct_post.jwt only")
    exp = payload.get("exp")
    if isinstance(exp, int | float) and not isinstance(exp, bool) and now > exp:
        raise WalletError("the request has run out")
    nonce, state = payload.get("nonce"), payload.get("state")
    if not isinstance(nonce, str) or not nonce or not isinstance(state, str | None):
        raise WalletError("the request has no nonce, or a state that is not text")
    dcql = payload.get("dcql_query")
    wanted = dcql.get("credentials") if isinstance(dcql, dict) else None
    if not isinstance(wanted, list) or not wanted or not all(isinstance(one, dict) for one in wanted):
        raise WalletError("this wallet answers a query for exactly one credential")
    card = wanted[0]
    if len(wanted) > 1:
        # A choice (OpenID4VP 1.0 §6.2): one credential set whose options are each one of the credentials. The
        # wallet answers with the one of the format it holds, or the first.
        sets = dcql.get("credential_sets") if isinstance(dcql, dict) else None
        one_set = sets[0] if isinstance(sets, list) and len(sets) == 1 and isinstance(sets[0], dict) else {}
        given = one_set.get("options")
        options = given if isinstance(given, list) else []
        ids = [one.get("id") for one in wanted]
        single = bool(options) and all(isinstance(o, list) and len(o) == 1 for o in options)
        if not single or sorted(str(o[0]) for o in options) != sorted(map(str, ids)) or len(set(ids)) != len(ids):
            raise WalletError("this wallet answers one credential, or a choice of one among several")
        card = next((one for one in wanted if one.get("format") == holds), wanted[0])
    meta = _object(card.get("meta"))
    as_mdoc = card.get("format") == mdoc.FORMAT
    # An mdoc by its one doctype_value, each claim [namespace, element] (OpenID4VP 1.0 B.2.3); an SD-JWT VC's claims
    # by path pointers (§7): names, indexes and null, beginning with a name.
    vct: Any = [meta.get("doctype_value")] if as_mdoc else meta.get("vct_values", [])
    paths = card.get("claims", [])

    def pointer(path: Any) -> bool:
        if not isinstance(path, list) or not path or not isinstance(path[0], str):
            return False
        if as_mdoc:
            return len(path) == 2 and all(isinstance(step, str) for step in path)
        return all(isinstance(step, str) or step is None or (type(step) is int and step >= 0) for step in path)

    whole = (
        isinstance(card.get("id"), str)
        and card.get("format") in ("dc+sd-jwt", mdoc.FORMAT)
        and isinstance(vct, list)
        and all(isinstance(value, str) for value in vct)
        and isinstance(paths, list)
        and all(isinstance(claim, dict) and pointer(claim.get("path")) for claim in paths)
    )
    if not whole:
        raise WalletError("the query is not for one dc+sd-jwt or mso_mdoc credential, its claims by path")
    listed = card.get("trusted_authorities", [])
    authorities = [
        str(value)
        for entry in (listed if isinstance(listed, list) else [])
        if isinstance(entry, dict) and entry.get("type") == "aki" and isinstance(entry.get("values"), list)
        for value in entry["values"]
    ]
    metadata = _object(payload.get("client_metadata"))
    jwks = _object(metadata.get("jwks"))
    given = jwks.get("keys", [])
    keys = [key for key in (given if isinstance(given, list) else []) if isinstance(key, dict)]
    keys = [key for key in keys if key.get("use", "enc") == "enc"]
    if len(keys) != 1 or keys[0].get("alg", "ECDH-ES") != "ECDH-ES":
        raise WalletError("the request gives no one ECDH-ES key to encrypt the answer to")
    offered = metadata.get("encrypted_response_enc_values_supported", ["A128GCM"])
    offered = offered if isinstance(offered, list) else []
    enc = next((value for value in ("A128GCM", "A256GCM") if value in offered and value in ENCS), None)
    if enc is None:
        raise WalletError("the request offers no content encryption this wallet has")
    name = metadata.get("client_name")
    return Asked(
        client_id,
        name if isinstance(name, str) else "",
        response_uri,
        nonce,
        state,
        card["id"],
        tuple(vct),
        tuple(dict.fromkeys(label(claim["path"]) for claim in paths)),  # each claim once, in the order asked
        tuple(authorities),
        keys[0],
        enc,
        chain[0],
        str(card["format"]),
        str(paths[0]["path"][0]) if as_mdoc and paths else "",
        tuple(dict.fromkeys(tuple(claim["path"]) for claim in paths)),
    )


def _es256(key: ec.EllipticCurvePrivateKey, header: dict[str, Any], payload: dict[str, Any]) -> str:
    signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def disclosed(credential: str) -> dict[str, str]:
    """The credential's top-level disclosures, by the claim each one discloses."""
    by_name: dict[str, str] = {}
    for part in credential.split("~")[1:]:
        if not part or part.count("."):  # the end, or a key binding JWT someone left on it
            continue
        try:
            opened = json.loads(b64u_decode(part))
        except (ValueError, UnicodeDecodeError) as exc:
            raise WalletError("the credential has a disclosure that does not read") from exc
        if isinstance(opened, list) and len(opened) == 3 and isinstance(opened[1], str):
            by_name[opened[1]] = part
    return by_name


def needed(credential: str, paths: list[tuple[Any, ...]]) -> list[str]:
    """The disclosures a holder shows for paths: for each path's first claim, its own disclosure (where it is
    disclosed) and every disclosure inside its value, nested ones and array elements alike. A simulated wallet's
    choice: it shows whole what a path enters, never less than the path selects."""
    by_digest: dict[str, tuple[str, Any]] = {}
    for part in credential.split("~")[1:]:
        if not part or part.count("."):  # the end, or a key binding JWT someone left on it
            continue
        try:
            by_digest[b64u(hashlib.sha256(part.encode()).digest())] = (part, json.loads(b64u_decode(part)))
        except (ValueError, UnicodeDecodeError) as exc:
            raise WalletError("the credential has a disclosure that does not read") from exc
    try:
        payload = json.loads(b64u_decode(credential.split("~")[0].split(".")[1]))
    except (ValueError, UnicodeDecodeError, IndexError) as exc:
        raise WalletError("the credential is not an SD-JWT") from exc
    chosen: list[str] = []

    def inside(node: Any) -> list[str]:
        if isinstance(node, dict):
            found = [d for d in node.get("_sd", []) if isinstance(d, str)] if isinstance(node.get("_sd"), list) else []
            if set(node) == {"..."} and isinstance(node["..."], str):
                return [node["..."]]
            return found + [d for key, value in node.items() if key != "_sd" for d in inside(value)]
        if isinstance(node, list):
            return [d for item in node for d in inside(item)]
        return []

    def take(digest: str) -> None:
        if digest in by_digest and by_digest[digest][0] not in chosen:
            chosen.append(by_digest[digest][0])
            for inner in inside(by_digest[digest][1][-1]):
                take(inner)

    for path in paths:
        first = path[0]
        for digest in payload.get("_sd", []) if isinstance(payload, dict) else []:
            item = by_digest.get(digest, ("", None))[1]
            if isinstance(item, list) and len(item) == 3 and item[1] == first:
                take(digest)
        if isinstance(payload, dict) and first in payload:
            for inner in inside(payload[first]):
                take(inner)
    return chosen


def present(
    credential: str,
    holder: ec.EllipticCurvePrivateKey,
    asked: Asked,
    *,
    only: list[str] | None = None,
    now: float | None = None,
    any_type: bool = False,
) -> str:
    """The presentation: the issuer's JWT, the disclosures of the claims asked for (or of those among them that
    only names), and a key binding JWT over exactly that, for this verifier and this request. For an mdoc, a
    DeviceResponse of the items asked for (mdoc.present), signed by the device over this request's session."""
    if asked.format == mdoc.FORMAT:
        try:
            held_type = mdoc.doctype_of(credential)
        except mdoc.CborError as exc:
            raise WalletError("the credential is not an mdoc's IssuerSigned") from exc
        if not any_type and held_type not in asked.vct:
            raise WalletError("the request asks for another type of credential than this one (--any-type presents it)")
        wanted: dict[str, list[str]] = {}
        for space, element in asked.paths:
            if only is None or element in only or label((space, element)) in only:
                wanted.setdefault(space, []).append(element)
        return mdoc.present(
            credential,
            holder,
            client_id=asked.client_id,
            nonce=asked.nonce,
            thumbprint=b64u_decode(thumbprint(asked.key)),
            response_uri=asked.response_uri,
            wanted=wanted,
        )
    issuer_jwt = credential.split("~")[0]
    if issuer_jwt.count(".") != 2:
        raise WalletError("the credential is not an SD-JWT")
    if asked.vct and not any_type:
        try:
            held_type = json.loads(b64u_decode(issuer_jwt.split(".")[1])).get("vct")
        except (ValueError, UnicodeDecodeError, AttributeError) as exc:
            raise WalletError("the credential is not an SD-JWT") from exc
        if held_type not in asked.vct:
            raise WalletError("the request asks for another type of credential than this one (--any-type presents it)")
    asked_paths = asked.paths or tuple((name,) for name in asked.claims)
    chosen = [path for path in asked_paths if only is None or label(path) in only or path[0] in only]
    shown = issuer_jwt + "~" + "".join(f"{part}~" for part in needed(credential, chosen))
    payload = {
        "iat": int(time.time() if now is None else now),
        "aud": asked.client_id,
        "nonce": asked.nonce,
        "sd_hash": b64u(hashlib.sha256(shown.encode()).digest()),
    }
    return shown + _es256(holder, {"typ": "kb+jwt", "alg": "ES256"}, payload)


def answer(asked: Asked, *, presentation: str | None = None, error: str | None = None) -> str:
    """The body of the post: the answer, encrypted to the verifier's key (direct_post.jwt)."""
    plain: dict[str, Any] = {"error": error} if error else {"vp_token": {asked.query: [presentation]}}
    if asked.state is not None:
        plain["state"] = asked.state
    try:
        key = public_key_from_jwk(asked.key, "ES256" if asked.key.get("crv") == "P-256" else asked.key.get("alg"))
    except JoseError as exc:
        raise WalletError(f"the verifier's encryption key is not usable: {exc}") from exc
    kid = asked.key.get("kid")
    sealed = ResponseKey(key, asked.enc, kid if isinstance(kid, str) else None).encrypt(json.dumps(plain).encode())
    return urlencode({"response": sealed})


@dataclass(frozen=True)
class Outcome:
    asked: Asked
    status: int | None  # of the verifier's answer to the post; None when nothing was sent
    body: str = ""


def run(
    link: str,
    credential: str,
    holder: ec.EllipticCurvePrivateKey,
    http: Any,  # an httpx.Client, or whatever gets and posts as one does
    *,
    roots: list[x509.Certificate] | None = None,
    only: list[str] | None = None,
    error: str | None = None,
    show: bool = False,
    allow_http: bool = False,
    now: float | None = None,
    trust_any: bool = False,
    any_type: bool = False,
) -> Outcome:
    """Everything a wallet does with a link, from the fetch of the request to the verifier's answer to the post.
    Nothing is sent to a verifier whose certificate does not chain to one of roots, unless trust_any says that
    whoever signed the request may have the answer. No redirect is followed, for the fetch or for the post."""
    if roots is None and not trust_any and not show:
        raise WalletError("give the roots a request's certificate must chain to, or say that any signer will do")
    client_id, request_uri = read_link(link, allow_http)
    got = http.get(request_uri, headers={"Accept": REQUEST_TYPE}, follow_redirects=False)
    if got.status_code != 200:
        raise WalletError(f"the request could not be fetched (HTTP {got.status_code}): the code may have run out")
    if len(got.content) > MAX_REQUEST:
        raise WalletError("the request object is too large")
    # (An SD-JWT VC is its issuer's JWT and its disclosures, joined by "~"; an mdoc has none.)
    holds = None if not credential else "dc+sd-jwt" if "~" in credential else mdoc.FORMAT
    asked = read_request(got.text, client_id, roots=roots, now=now, allow_http=allow_http, holds=holds)
    if show:
        return Outcome(asked, None)
    body = (
        answer(asked, error=error)
        if error
        else answer(asked, presentation=present(credential, holder, asked, only=only, now=now, any_type=any_type))
    )
    sent = http.post(asked.response_uri, content=body, headers=FORM, follow_redirects=False)
    return Outcome(asked, sent.status_code, sent.text[:500])


def _plain(text: str) -> str:
    """Text from a verifier, as it is safe to print: what is not printable is shown as a question mark."""
    return "".join(char if char.isprintable() else "?" for char in text)[:500]


def main(argv: list[str] | None = None) -> int:
    import httpx

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("link")
    parser.add_argument("--credential", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--only")
    parser.add_argument("--error")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--allow-http", action="store_true")
    parser.add_argument("--trust-any", action="store_true")
    parser.add_argument("--any-type", action="store_true")
    args = parser.parse_args(argv)
    try:
        if not args.show and not args.error and (args.credential is None or args.key is None):
            raise WalletError("to present, give --credential and --key")
        credential = args.credential.read_text().strip() if args.credential else ""
        holder: Any = None
        if args.key:
            try:
                holder = serialization.load_pem_private_key(args.key.read_bytes(), None)
            except (ValueError, TypeError) as exc:
                raise WalletError("--key must be a P-256 private key in PEM, without a password") from exc
            if not isinstance(holder, ec.EllipticCurvePrivateKey) or holder.curve.name != "secp256r1":
                raise WalletError("--key must be a P-256 private key in PEM")
        roots = x509.load_pem_x509_certificates(args.root.read_bytes()) if args.root else None
        only = [name.strip() for name in args.only.split(",")] if args.only else None
        with httpx.Client(timeout=10, follow_redirects=False) as http:
            outcome = run(
                args.link,
                credential,
                holder,
                http,
                roots=roots,
                only=only,
                error=args.error,
                show=args.show,
                allow_http=args.allow_http,
                trust_any=args.trust_any,
                any_type=args.any_type,
            )
    except WalletError as exc:
        print(f"not answered: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - whatever else stops it, nothing was answered: never read as a refusal
        print(f"not answered: {type(exc).__name__}", file=sys.stderr)
        return 2
    asked = outcome.asked
    print(f"asked by: {_plain(asked.name) or '(no name)'}  [{_plain(asked.client_id)}]")
    print(f"asks for: {_plain(', '.join(asked.claims))} of {_plain(', '.join(asked.vct)) or 'any type'}")
    print(f"answer to: {_plain(asked.response_uri)}")
    if outcome.status is None:
        return 0
    print(f"the verifier answered HTTP {outcome.status} {_plain(outcome.body)}".rstrip())
    return 0 if outcome.status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
