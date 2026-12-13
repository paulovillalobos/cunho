# Changelog

## 0.4.0 (2026-12-13)

- **Verifier: one request, either format (`any_of`).** A party names a choice of 2 to 4 of its queries, and a
  request for it asks a wallet for a credential of any one of them in one code (DCQL `credential_sets`): the PID
  as an SD-JWT VC or as an mdoc, whichever the wallet holds, from any issuer the queries accept. The answer is held
  to the query it answers, the verdict names that query, and the choice's own claim names make the verdict read
  the same either way.

Found by attacking cunho itself, as its own issuer and verifier ran beside four national set-ups (11 to 13
December 2026).

- **Verifier: every country's issuers, written once.** The parties file may hold issuer entries of its own,
  beside its parties; a party names them by id or by class (`"class:pid"`), and a query's `issuers` may be
  `"all"`. A provider added to the file is then accepted by every party that names its class.
- **Verifier: a callback when a verdict is in.** A party's `callback` URL is told that a request has a verdict
  (its id, and nothing of the verdict), three times at most within the minute the verdict is kept.
- **Verifier: a party reads the issuers it accepts.** `GET /v1/parties/{party}` lists them, what each query
  accepts, the party's choices, and whether it has a callback.
- **Tools: the development PKI's status list certificate carries a name of its own** (`status.<host>`), so a
  verifier can tell an issuer's two roles apart by name, as it asks.
- **Verifier: reads what the EU reference issuer writes.** Validity dates of an mdoc with a fraction of a second
  (`2025-12-19T08:03:22.321379844Z`: read, the fraction dropped; an offset is still refused); a document signer
  whose extended key usage is the PID provider's own (`id-eudi-iso-pid-kp-DS`, 1.3.130.2.0.0.1.2); and, for a test
  issuer that writes any country under one certificate, an entry's `"country_claim": "any"`. Before, every mdoc
  of that issuer was refused as malformed or as not its entry's.
- **Tests: the HSM and KMS tests hold on any day** (one started production on the real clock).
- **Issuer: a PID provider issues its own country's PID only.** An offer or a login result whose `issuing_country`
  is not the country its signing certificate names is refused. Before, a provider set up as one Member State's
  issued a PID that said it was another's.
- **Issuer: in production a pre-authorized PID offer needs a transaction code.** Without `tx_code_length` the
  offer is refused; whoever read such an offer first was issued the PID on a key of their own. The code must
  also leave a guesser no more than 1 chance in 100,000 within the offer's attempts (6 digits with the default 5).
  A development run still takes an offer without one, and says so once.
- **Verifier: an issuer entry records its country (`country`), required of a `pid` entry.** A credential whose
  signing certificate names another country, or that shows another `issuing_country`, is refused
  (`issuer_country`), and a verdict says which country's issuer signed (`issuer_country`). Breaking: a parties
  file with a `pid` entry that names no country no longer loads.
- **Verifier: one issuer's unreadable status list no longer closes a query to the others.** A query is ready
  while one of its issuer entries can be judged; a credential of an entry whose lists are not fresh is answered
  `try_again`. `GET /v1/parties/{party}` says which issuers of each query are waiting (`issuers_waiting`).

## 0.3.0 (2026-11-30)

The hosted verifier (`src/cunho_verifier`, `docs/VERIFIER.md`): one service that checks, for any number of relying
parties, the credentials a person's wallet presents, so that a party runs no OpenID4VP code of its own.

- OpenID4VP 1.0 with DCQL: requests signed with the verifier's own certificate (`x509_hash` by default, or `x509_san_dns`),
  answers encrypted to a key made for each request (`direct_post.jwt`), on another device by QR code or on the same
  device.
- Three formats: SD-JWT VC (the PID and attestations), ISO/IEC 18013-5 mdoc (the PID, the mDL, any document type)
  and, where an issuer entry opts in, a W3C Verifiable Credential as a JWT (`jwt_vc_json`, VCDM 1.1 and 2.0).
- Each answer checked in full: the issuer's signature on a valid path to the roots the party trusts, type and
  validity, every disclosure or item against the digests the issuer signed, the key binding to this very request,
  the status list (Token Status List in JWT or CWT form, Bitstring Status List or StatusList2021), every claim
  asked for, and the party's own rule. A presentation counts once.
- A parties file: each party's registered attributes (Implementing Regulation (EU) 2025/848) bound what it may ask;
  each issuer it accepts is its own entry, with its roots, its name, its types and a sample credential that must
  verify before the file loads.
- A hosted till page, an API for a party's own backend, per-party budgets, a usage count that keeps no one's data,
  and verdicts erased once read or after sixty seconds.
- Health, readiness, alerts and an automatic stop when the node can no longer vouch for its answers; a probe from a
  second host that presents a valid and a revoked credential every minute.
- A pilot deployment for one rented node and a second host (`deploy/pilot/`, `docs/VERIFIER-OPERATIONS.md`):
  install, release and rollback by signed tag, sealed backups, restore, key rotation, retention and runbooks.
- The demo stack gains a canteen (`VERIFIER_HOST`) that asks a wallet for the student card; the demo's own screens
  decline a login that asks for the student card, which the institution's system issues.
- `tools/shipped_keys.py` lists every key that ships in this repository; the verifier refuses to run on one.

## 0.2.0 (2026-11-23)

- Operator scopes (`CUNHO_OPERATOR_SCOPES`): each operator token may be limited to some admin actions and some
  credential configurations, with its own rate limit.
- A token that makes offers or reports logins acts only on the subjects it made: reading, cancelling, revoking or
  erasing another system's subject, or deciding its review, is refused (403, `insufficient_scope`); the review list
  and revocation by person leave out what others made.
- Example metadata for a student card (`app.foaap.student_card_sd_jwt`, SD-JWT VC with Type Metadata) beside the
  course certificate, as the Moodle connector issues them.

Breaking changes, when upgrading from 0.1.0:

- Revoking by status list slot (`POST /admin/revocations` with `list` and `index`), which names no person and can
  revoke anyone's credential, is now a permission no token has unless its scope names it, the admin's included.
  To keep it for the admin token: `CUNHO_OPERATOR_SCOPES={"admin": {"permissions": ["offers", "offers.read",
  "offers.cancel", "logins", "revoke", "revoke.slot", "erase", "deferred", "audit"]}}`. Revocation by
  `subject_ref` or `person` is unchanged.
- A request with two `Authorization` headers is refused (401); 0.1.0 used the first.

## 0.1.0 (2026-11-15)

First public release.

- OpenID4VCI 1.0 issuer with the HAIP 1.0 profile: pre-authorized code with transaction codes, authorization code
  with PAR and PKCE, DPoP-bound tokens and server nonces, nonce endpoint, batch, deferred issuance, notifications,
  encrypted requests and responses, signed metadata.
- SD-JWT VC and ISO/IEC 18013-5 mdoc; the PID, and attestations including QEAA and PuB-EAA in the ETSI TS 119 472-1
  profile.
- Wallet and key attestations checked against the Commission's list of wallet providers, with revocation by CRL,
  OCSP and status list, and revocation chaining.
- Token Status Lists (JWT and CWT) signed by their own key, with a fresh index per credential.
- Signing keys in an HSM (PKCS#11) or a cloud KMS; tamper-evident audit log anchored outside the database; SQLite or
  PostgreSQL storage.
- The binder: 416 requirements traced to their source, component and test. `eudi-probe`, a wallet-like test client
  with 129 checks.
- Compatibility options for wallets in use (appended well-known path, Bearer tokens and a singular proof for plain
  attestation providers), each off by default and never for the PID.
- Demo service and container kit; live at demo.foaap.app.
- Licence: AGPL-3.0-only, with a commercial licence from FOAAP, Lda.
