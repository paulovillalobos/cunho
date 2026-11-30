# Changelog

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
