# The verifier for other relying parties

`src/cunho_verifier` started as the demo's canteen: one till that asks a wallet for a student card. With a parties
file it serves any relying party. Each party (a canteen, a library, a bank, a hospital's front desk) asks wallets
through the one verifier, under its own name, for the credentials it accepts, in either format of the ARF: an SD-JWT
VC (the PID as `urn:eudi:pid:1`, an attestation of cunho's) or an ISO/IEC 18013-5 mdoc (the PID as
`eu.europa.ec.eudi.pid.1`, the mDL, any other document type); or, where an issuer entry opts in, a W3C Verifiable
Credential as a JWT (see "W3C credentials as JWT"); its own backend reads the verdict. The party runs no
OpenID4VP code, holds no request signing key and parses no credential.

## What a party gets

- The request is signed with the verifier's key and certificate. The wallet is told the party's name
  (`client_name`) and asked for the party's query only, over OpenID4VP 1.0 with DCQL, the answer encrypted to a key
  made for that one request (`direct_post.jwt`).
- The answer is checked in full: the issuer's signature on a valid path to the roots the party trusts, the
  credential's type and time, every disclosure (or, for an mdoc, every item) against the digests the issuer
  signed, the key binding (the device signature) to this request, the Token Status List, every claim asked for
  shown, and then the party's own rule. An mdoc is checked as "mdoc presentations" says.
- The party reads the verdict for sixty seconds and tells the verifier when it has it. The verdict and its claims
  are erased at that call, and in any case sixty seconds after the verdict, read or not.
- The usage count keeps, per party and month, how many requests were started, fetched, and ended accepted, refused
  or with a request to try again. It never keeps who answered or what they showed.

## No more than registered

From 24 December 2026 a relying party that intends to rely on European Digital Identity Wallets must be registered
first, and its register entry lists the attributes it intends to request (Implementing Regulation (EU) 2025/848).
Each party in the file carries that list as `registered`. For a party that is not registered (a pilot limited by
contract to wallet apps that are not European Digital Identity Wallets), `registered` is the list its contract
lets it ask. A query that asks for anything outside it stops the file from loading. The verifier
cannot ask a wallet for more than that list holds, even if the file is edited by mistake.

## The parties file

`VERIFIER_PARTIES` names a JSON file. `src/cunho_verifier/parties.py` describes its fields. The verifier keeps only
the SHA-256 digest of each party's API key. Make a key and its digest with:

```bash
key="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf %s "$key" | shasum -a 256 | cut -d' ' -f1
```

Give the key to the party and put the digest in the file. `key_sha256` may list two digests while a party changes
keys: add the new one, let the party switch, then take the old one out. The file, and every file it names, is read again
when it changes, with no restart. An edit that does not load leaves the verifier serving no party until it is
fixed, so a party taken out of the file cannot keep working because of a typo elsewhere. While it does not load,
the verifier tries again at most once a second.

## Which issuers a party accepts

A party lists its issuers, one entry each, and each query names the entries it accepts. A credential is taken only
when its signing certificate chains to that entry's own roots, carries the entry's `name` in its subjectAltName
exactly, and the credential's `iss` is the entry's `iss` exactly; and only for the credential types the entry grants
(`types`). That a certificate chains to a root on some list is never enough: two issuers under one root are two
entries, and a query that names one does not take cards from the other. Who the issuer is, in a verdict
(`issuer_id`), is the id of the entry that matched, never what the credential says of itself.

```json
"issuers": [{
  "id": "universidade",
  "class": "eaa",
  "anchors": "universidade-root.pem",
  "name": "issuer.example",
  "iss": "https://issuer.example/course",
  "types": ["https://foaap.app/vct/student-card/1"],
  "eku": [],
  "sample": "universidade-sample.txt",
  "status": {
    "lists": ["https://issuer.example/course/status/1"],
    "signers": ["status.issuer.example"],
    "max_issued_age": 600
  }
}]
```

- `anchors` names a file that holds exactly one certificate in PEM, the entry's root, and nothing else: a second
  block, or any other text, stops the file from loading, with a message that names the file (a viewer such as
  `openssl x509 -in` shows the first block only, and a root hidden after it would be trusted all the same). An
  issuer with two roots is two entries. `apply` prints the subject and the SHA-256 fingerprint of every root it
  takes, at every run, to compare with what the issuer says its root is. An mdoc entry's root is printed marked
  `(IACA)`, and a root its status lists are signed under (`status.anchors`) beside it, marked `(status lists)`; that root's end is on the expiry
  board too (`expires_in_<n>_days:status_root:<entry>`). For an mdoc entry `apply` also prints, as warnings that
  never stop it, what ISO/IEC 18013-5 Annex B asks of the IACA (Table B.1) and of the sample's document signer
  (Table B.3) that they lack: a foreign issuing authority's certificates may differ in form, and what trust needs
  is checked at every answer.
- `iss` is an https URL whose host every reader reads alike: a host name in lower case whose last label begins
  with a letter, an optional port and path, and no user part, backslash, query or fragment.
- `class` is what kind of attestation the operator recorded the issuer's to be: `pid`, `eaa`, `qeaa` or `pub-eaa`
  (the ARF's four). It is a record, never read from a credential and never a trust decision: that is the entry's
  roots and names. What a party may ask of any of them is bounded by its `registered` list (above).
- `country` is the country whose issuer the entry is, as two capital letters (`"country": "PT"`): required of a
  `pid` entry, optional for the others, and not for a `jwt_vc_json` entry. A PID is one Member State's, and its
  provider's certificate names that State; a provider under an accepted root could still sign a PID that says it
  is another's, and a party that read the claim would take its holder for that State's. So a credential of an
  entry that records its country is refused (`issuer_country`) when its signing certificate names another
  country, or when it shows another as its `issuing_country`, or an `issuing_jurisdiction` outside it (an ISO
  3166-2 code begins with its country's: `PT-03`), each an SD-JWT VC's claim or an mdoc's element in any
  namespace, asked for or not. The sample is held to the same when the file loads. A verdict gives the entry's
  country as `issuer_country`: which country's issuer signed is the operator's record, never what the credential
  says of itself. A credential that does not show its `issuing_country` has none to compare, and the verdict's
  `issuer_country` is the answer to "whose PID is this". A parties file with a `pid` entry written before this
  field no longer loads: say each one's country.
- `country_claim` (optional, beside `country`) is `"any"` for a test issuer that signs as one country and writes
  whatever country its tester typed: the EU reference issuer, whose certificates name `UT` and whose credentials
  say `GR`, `FC` or anything. The claim is then not held to the entry's country; the certificate still is, and
  the verdict's `issuer_country` is still the entry's. Every load warns of it. It is for testing against such an
  issuer, never for a Member State's provider.
- `format` is `dc+sd-jwt` (an SD-JWT VC; the default), `mso_mdoc` (an mdoc: see "mdoc presentations") or
  `jwt_vc_json` (a W3C Verifiable Credential as a JWT: see "W3C credentials as JWT"). An entry is one format: a
  credential of another format is never its issuer's, whatever root it chains to, and a query names only entries of
  its own format (a query of a format none of the party's entries has does not load).
- `types` are the credential types the entry is taken for: for an SD-JWT VC its `vct`, an https URL or a URN
  (`urn:eudi:pid:1`); for an mdoc its document type (`org.iso.18013.5.1.mDL`).
- `name` is a DNS name, or a URI when it holds `://`, in lower case and with no wildcard. It is looked for among
  the certificate's names of that kind only: a URI is never taken for a DNS name of the same letters.
- The signing certificate must carry a key usage, for digital signatures and not for signing certificates or
  revocation lists; it must not be a CA; and its path to the entry's roots must be valid today. Its key is P-256 and
  its signatures ES256.
- `eku` lists the extended key usages the signing certificate may carry. With none listed, a certificate that
  carries any is not accepted, and one that carries none is. A certificate for TLS, code or e-mail signing,
  time-stamping or OCSP is never accepted, whatever is listed.
- `sample` is a file with one credential of that issuer, issued to a made-up holder: an SD-JWT VC of a type the
  entry grants. The entry loads only if the sample's own signature, chain, name, key usage and `iss` fit it, and,
  while the verifier sends `trusted_authorities`, only if a certificate of its chain names one of the entry's roots
  as its authority key identifier. A mistyped entry is found when the file is written, not at a till.
- The sample is checked at every load, against the time of that load. On the day an issuer's signing certificate
  ends, the next edit or restart therefore stops the whole file from loading, not that party alone: renew the
  sample with the certificate.
- Two entries of one party may not describe the same issuer (the same `name` and `iss`).
- Taking an entry out is how an issuer is dropped: at once, for requests already open too.
- Every part of a presentation (the issuer's header and payload, each disclosure, the key binding) is read by
  cunho's strict JSON parser: a member named twice, NaN or Infinity, and a lone surrogate (an escape that names no
  character) are refused, so another reader of the same bytes can never see another credential. In the issuer's
  part or the key binding that is a hint (`malformed`); in a disclosure, a refusal (`disclosure`).
- A card must carry a status (`no_status` otherwise); one without `exp` is accepted, and stops being accepted
  when its status says so.
- The claims a verdict rests on are read from what the issuer signed in the clear, never from a disclosure: a
  disclosure that names `iss`, `iat`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` or `status` (which an
  SD-JWT VC never discloses selectively) is refused (`disclosure`). A disclosure the holder withholds is a digest
  whose name nobody can read: a card whose issuer hid its `exp` that way reads as one without an end, held to its
  status list as above.

## mdoc presentations

A query asks for an mdoc by its document type, and for each claim by its path, `[namespace, element]` (see "Claims
by path"); a `namespace` given in the query is the one a claim written as a bare name is in:

```json
"issuers": [{
  "id": "iaca-pt",
  "class": "pid",
  "country": "PT",
  "format": "mso_mdoc",
  "anchors": "iaca-pt.pem",
  "types": ["eu.europa.ec.eudi.pid.1"],
  "eku": [],
  "sample": "pid-mdoc-sample.txt",
  "status": {
    "lists": ["https://issuer.example/status/1"],
    "anchors": "status-root.pem",
    "signers": ["status.issuer.example"],
    "max_issued_age": 600
  }
}],
"queries": {"age": {
  "format": "mso_mdoc",
  "doctype": "eu.europa.ec.eudi.pid.1",
  "namespace": "eu.europa.ec.eudi.pid.1",
  "claims": ["age_over_18"],
  "equal": {"age_over_18": true},
  "issuers": ["iaca-pt"],
  "max_status_age": 600
}}
```

- An mdoc entry's `anchors` is its issuer's IACA, one certificate, as for any entry. It has no `iss` (an entry that
  names one does not load). `name` is optional: where it is given, the document signer must carry it in its
  subjectAltName, exactly, and it is what a verdict's `issuer` says (the entry's id otherwise; `issuer_id` is the
  entry's id, as always). Two mdoc entries of one party may not have the same IACA and name, nor the same IACA
  with one of them naming no signer (a signer of the named one would match the unnamed one, and a verdict could
  name the wrong entry).
- A `pid` entry loads like any other, in a live deployment too: the class is a record, and what a party may ask of
  a PID (or of anything) is bounded by its `registered` list, what it declares it is entitled to ask.
- Its `status.anchors` (optional, for either format) names the root its status lists are signed under, where that
  is not the entry's own: an IACA signs document signers, and the issuer's status lists are commonly signed under
  another root. `status.signers` must be given, a name of the list signer's own (whether or not the entry names
  `status.anchors`). It never tells the list signer from the credential signer: their names do (see "The two
  signers of an issuer are kept apart").
- Its `status.former` (optional) lists the keys that once signed the issuer's lists, and its `signer_keys`
  (optional) the only keys that sign its credentials, each as the SHA-256 of the key's SubjectPublicKeyInfo, 64
  lower-case hex digits (anything else does not load). Compute them only with `cunho-verifier key fingerprint`: it
  hashes the key as it writes it again, so one key in any encoding gives one value, while another tool's hash of
  the bytes in a certificate may match nothing (see "Changing the list signer" and "Pinning the card signers").
  `apply` says, as a note, each `former` key this node has not seen sign a list: as it should be for a key from
  before the node, and a reason to check the value otherwise.
- Its `status.form` (optional, for either format) is the form its issuer serves its status lists in: `jwt` (the
  default, a `statuslist+jwt`) or `cwt` (a Token Status List in CWT form, which is what an mdoc issuer serves:
  CIR 2024/2979 Annex II EAA-6.2.10.1-07). A `cwt` list is fetched with `Accept: application/statuslist+cwt` and
  read by the same strict CBOR reader as an mdoc: a COSE_Sign1 whose protected header names the type
  `application/statuslist+cwt` and ES256 (-7 or -9); its `x5chain` (protected, where EAA-6.2.10.1-08 puts it, or
  unprotected) a valid path to the entry's status roots, never to a certificate a credential names, its leaf a
  signer with one of the entry's `signers`; `sub` (2) this very URI, `iat` (6), `exp` (4) and `ttl` (65534) as in
  the JWT form, and `status_list` (65533) with `bits` and `lst` as raw zlib bytes. Freshness, ages, the index rules
  and what the verdict says are the JWT form's ("Revocation"). Both forms stay readable: cunho's own issuer serves
  either by `Accept`.
- Its `sample` is the IssuerSigned of one mdoc of that issuer, in base64url, as the issuer's credential response
  gives it. The entry loads only if the sample's signature, chain and document signer fit it and its document type
  is one the entry grants (and, while the verifier sends `trusted_authorities`, a certificate of its chain names the
  IACA as its authority key identifier).
- A query names `format` and `doctype` in place of `vct`; its `claims` are `[namespace, element]` paths, of as many
  namespaces as it needs, and they are what `registered`, `equal`, `dates`, `till_display` and `value_types` name.
  Both formats may be offered for the same thing: two queries, one `dc+sd-jwt` and one `mso_mdoc` (the PID's
  `birthdate` in SD-JWT VC is `birth_date` in mdoc: each query names the claims of its own format).

The wallet is sent, for such a query, the DCQL credential query of OpenID4VP 1.0 B.2.3: `"format": "mso_mdoc"`,
`"meta": {"doctype_value": <doctype>}`, a claim `{"path": [<namespace>, <element>], "intent_to_retain": false}` for
each element (nothing is kept past the verdict's sixty seconds), and
`trusted_authorities` of type `aki` with the IACA's key identifier. The client metadata lists both formats:
`dc+sd-jwt` with ES256, and `mso_mdoc` with `issuerauth_alg_values` `[-7, -9, -35, -36]` (ES256, ESP256 as
HAIP 1.0 §7 names it, ES384, ES512) and `deviceauth_alg_values` `[-7, -9]` (signatures only: no MAC is taken).
The answer is encrypted (`direct_post.jwt`) as for an SD-JWT VC.

**What is checked, in order** (`src/cunho_verifier/mdoc.py`). The terminal test: a failure is a hint, which ends
nothing, counted by its code. Steps 6 and 7 come before step 5: the device signature is verified before any issuer
entry is looked for, so a hint that names an entry for the operator (a certificate that ended, or was revoked)
comes only from a holder's own answer to this session, never from someone who copied an issuer's signed MSO. (The
SD-JWT VC's check does the same: its key binding before its entry.)

1. The answer is one base64url `DeviceResponse` (OpenID4VP 1.0 B.2.5) that reads with the verifier's own CBOR
   reader: definite lengths only, the shortest form of every head (a second encoding of one item is refused),
   no map key twice, map keys that are integers or text, at most 256 KiB, 16 levels and 20 000 items, UTF-8 text,
   no float (no structure or element read here holds one, and a float has several encodings of one value, -0.0
   among them), no undefined, and no tag but 0 (tdate), 1004 (full-date), 18 (COSE_Sign1), 24 (embedded CBOR) and
   61 (CWT, which a status token in CWT form may carry around its COSE_Sign1, once). Embedded CBOR (tag 24) is kept as the bytes received, so a digest is over what
   the issuer signed and a signature over what the wallet sent, never over a re-encoding; a tag 24 inside a tag 24
   is never unwrapped again. Members of these structures that a later edition adds (the CDDL's `* tstr => RFU`)
   are ignored; a map key that is not text, `zkDocuments` and `encryptedDocuments` are not. Version `1.0`, exactly
   one document and no document errors (HAIP 1.0 §5.3.1: one mdoc to a DeviceResponse); otherwise `malformed`. A
   status other than 0, or no document, is the wallet saying it cannot answer: `wallet_error`.
2. The device part, before anything is verified: a `deviceSigned` with no device-signed elements (nothing is asked
   of the device itself, and any would need KeyAuthorizations); a device signature, never a MAC (flagged
   `device_mac` in the log: a MAC needs a key agreed with the reader's ephemeral key, which OpenID4VP's redirects
   do not have, and HAIP 1.0 §7 names deviceSignature); its protected header exactly `{1: -7}` or `{1: -9}` (ISO/IEC
   18013-5: "Other elements should not be present"), its payload null. Otherwise `key_binding`.
3. The issuer's COSE_Sign1 (`issuerAuth`): its algorithm in the protected header, ES256 (-7), ESP256 (-9), ES384
   (-35) or ES512 (-36), the signer's key on that algorithm's curve; no `crit`, no label in both headers, no
   protected label the verifier does not understand; `x5chain`, one to four certificates, in the unprotected header
   (ISO/IEC 18013-5 §9.1.2.4) or the protected one (which a reader "should support"), never in both; `x5t`, where
   given, the SHA-256 of the leaf; `x5u` is never fetched. A signature that does not verify under the leaf of that
   chain is `signature`.
4. The MSO is `MobileSecurityObjectBytes` (tag 24) holding a map: version `1.0`; a digest algorithm SHA-256, SHA-384
   or SHA-512 (ISO/IEC 18013-5 Table 21); `valueDigests` of at most 16 namespaces and 1024 digests each, digest
   IDs below 2^31, of the algorithm's size; a docType; and `validityInfo` of tdates in UTC (written with `Z`; an offset is
   refused) with `signed` ≤ `validFrom` < `validUntil`. ISO/IEC 18013-5 §9.1.2.4 has no fraction of a second in
   them, and issuers in use write one (the EU reference issuer's `2025-12-19T08:03:22.321379844Z`): up to nine
   digits are read and dropped, the whole second deciding. Otherwise `malformed`. (Its device key is read at 7.)
5. No certificate of x5chain is self-signed (ISO/IEC 18013-5 B.1.1: the IACA is not in it), and the chain is a valid
   path to the IACA of one of the query's mdoc entries (RFC 5280 path validation, as for an
   SD-JWT VC's issuer: validity today, CA constraints, path length, no unknown critical extension), and its leaf is
   a document signer (ISO/IEC 18013-5 Table B.3): a key usage for digital signatures and not for certificates or
   CRLs, the extended key usage `id-mdl-kp-mdlDS` (1.0.18013.5.1.2) or a PID provider's `id-eudi-iso-pid-kp-DS`
   (1.3.130.2.0.0.1.2: PID Rulebook, ARF 1.4.0 Annex 3.1 §3.2.1, which the EU reference issuer's PID document
   signers carry alone), no other extended key usage than ISO/IEC
   23220-4's mdocDS (1.0.23220.4.1.2) and the entry's `eku`, and the entry's `name` where it has one. Trust is that
   path alone: a `trusted_authorities` value a certificate of the chain names, or a certificate the MSO's status
   names, decides nothing. Otherwise `issuer_not_listed`: flagged `root_in_chain`, naming no entry, for a chain that
   carries a self-signed certificate (an honest issuer that puts its IACA in x5chain is told as such); flagged
   for the operator when it is only the certificate's dates, as for an SD-JWT VC. Where an issuer certifies one
   signing key twice (two names, or a renewal that keeps the key), the holder may choose which certificate goes into
   the unprotected x5chain, unless the issuer protects `x5t` (cunho's own issuer does).
6. The document's docType is the MSO's (`malformed`).
7. The device signature, by the MSO's device key (a public EC2 COSE_Key on P-256; any other is `key_binding`), over
   `DeviceAuthenticationBytes` built here:
   `["DeviceAuthentication", SessionTranscript, docType, DeviceNameSpacesBytes]`, the SessionTranscript `[null,
   null, ["OpenID4VPHandover", SHA-256(CBOR([client_id, nonce, jwkThumbprint, response_uri]))]]` of OpenID4VP 1.0
   B.2.6.1, each value from the request object this verifier signed for the session: its `client_id` with its
   prefix, its `nonce`, the RFC 7638 thumbprint of the session's own encryption key (the response is always
   encrypted), and its `response_uri`, which names the party's host and the session. These are read back from the
   request object stored with the session, never from the answer or the settings (the transcript builder
   reproduces the specification's own vector of B.2.6.1). A DeviceResponse made for another session, party, till,
   host or encryption key does not verify: `key_binding`.
8. The revocation of the document signer's chain, by the CRL code of "The issuers' own certificates": a revoked
   one is a card from an issuer not listed (`issuer_certificate_revoked:<entry>` for the operator), one not known
   now is `try_again`.

Then the verdict, with the codes an SD-JWT VC gets, so a party and a till read both formats alike:

9. The MSO's docType is the query's `doctype` (`type`): the type is taken from what the issuer signed, never from
   the document or the query.
10. `validFrom` and `signed` not ahead of now, `validUntil` not past (`not_yet_valid`, `credential_expired`), with
    the minute of leeway the SD-JWT VC's dates have; and `signed` within the document signer's validity (ISO/IEC
    18013-5 §9.3.1; `disclosure`: the issuer is to issue it again).
11. Every item shown: an IssuerSignedItem of exactly its four members (ISO/IEC 18013-5:2021; a fifth, even one the
    issuer signed, is refused: the stricter reading), a random of at least 16 bytes, its namespace
    and digestID in `valueDigests`, the digest over the bytes received equal to the one signed, and no digestID
    or element twice in a namespace (`disclosure`). Items shown and not asked are checked as well, and dropped:
    never stored, returned or logged.
12. Every `[namespace, element]` asked for is shown (`claims`; an element shown only under another namespace is
    not it), its value fits the type the query declares for it (`value_types`, below), and it has a JSON form
    (below; `disclosure` otherwise).
13. The status: the MSO's `status.status_list` (`uri`, `idx`) is judged by the entry's status lists exactly as an
    SD-JWT VC's `status` is (`revoked`, `suspended`, `try_again`); no status at all is `no_status`. An mdoc with
    only the identifier list of ISO/IEC 18013-5, which a relying party is to support as well (ARF VCR_12) and this
    verifier does not read yet, is `try_again` (`status_unmapped`): not the holder's fault. The list's own
    `certificate` member is not used: which root a list must chain to is the entry's to say.
14. The party's rule, over the claims as JSON.

A signature's s may be high (n - s): RFC 9053 §2.1 does not ask ECDSA signatures in COSE to be in low-S form, so a
reader that refused them would refuse what a conforming signer may make, and it changes nothing here (a session
settles once, by its first authentic answer, and nothing is kept or compared by an answer's bytes).

**The claims a party is given** are those its query asked for, nested by namespace (`{"<namespace>": {"<element>":
<value>}}`, see "Claims by path"), as JSON values: text, true, false and null as they are; an integer within ±2^53; a
full-date (tag 1004, a calendar date) and a tdate (tag 0) as their text (`"1990-07-04"`, so `dates` reads them); a
byte string (a portrait) as `{"bytes": "<base64url>"}`, an object that no text can equal in a rule (so `b'EUR'` is
never `"RVVS"`; an issuer may sign an object that looks the same, `{"bytes": "..."}`, and a backend that must tell
them apart declares the value type `bytes`); a tdate checked as an RFC 3339 date-time; arrays, and maps whose keys are text, likewise, nested at most 8 deep
(`place_of_birth`, `driving_privileges`). A value of another form (a float, another tag such as an epoch date,
embedded CBOR, a map key that is a number) is `disclosure`. No value is ever written to the log, as for an SD-JWT VC.

**Nothing a wallet sends raises.** The mdoc checks raise only their own refusals: a certificate of x5chain is read
whole when it is taken (as an SD-JWT VC's x5c is), and an exception none of the checks expected is told by where
it happened. Before the credential's trust is decided (a listed issuer's document signer, and a device signature
over this session: anyone's own key and self-made signer reach the trust step), it is the sender's doing: a
`malformed` hint, logged with its type and place and nothing of the input. Once trust is decided, it is an error of
ours and is told as the SD-JWT VC path tells one: `503 {"error": "try_again"}` to the wallet, counted `internal`
(the party's `ours`), and `hint_internal` to the operator.

**What is not supported**, and why:

- `deviceMac`: no reader key is agreed in OpenID4VP's redirect flows (above).
- Device-signed elements and `KeyAuthorizations`: nothing is asked of the device itself.
- More than one document in a DeviceResponse, or more than one credential in a query: a query asks for one.
- The ISO/IEC 18013-5 identifier list as status (`try_again`, above): a reader of its own, before a PID in a live
  deployment.
- Device keys other than P-256 (ES256, ESP256), issuer algorithms other than ECDSA (EdDSA is `malformed`).
- An `x5chain` given only by `x5u` (never fetched), and the VICAL or a Trusted List: the IACA is the entry's file.
- Several documents or credentials per query (`credential_sets`, `claim_sets`, `multiple`), registration
  certificates (`verifier_info`) and relying-party access certificates from a notified Access CA: later steps.
- Proximity (ISO/IEC 18013-5 device engagement, NFC or BLE) and the Digital Credentials API (`dc_api.jwt`): only
  OpenID4VP's redirects with `direct_post.jwt`.
- `transaction_data`: not asked for either format.

## W3C credentials as JWT

A third format, for issuers that issue W3C Verifiable Credentials signed as a JWT (OpenID4VP 1.0 Appendix B.1,
format `jwt_vc_json`), as walt.id's issuer does: VCDM 1.1 (the credential in the `vc` claim) and VCDM 2.0 (the
credential is the payload itself, vc-jose-cose). An entry opts in by its format; nothing else changes for the
others.

```json
"issuers": [{
  "id": "universidade-vc",
  "class": "eaa",
  "format": "jwt_vc_json",
  "anchors": "universidade-root.pem",
  "name": "issuer.example",
  "iss": "https://issuer.example",
  "types": ["UniversityDegreeCredential"],
  "eku": [],
  "sample": "universidade-vc-sample.txt",
  "status": {
    "lists": ["https://issuer.example/status/1", "https://issuer.example/status/2"],
    "signers": ["status.issuer.example"],
    "max_issued_age": 600,
    "form": "vc"
  }
}],
"queries": {"diploma": {
  "format": "jwt_vc_json",
  "type": "UniversityDegreeCredential",
  "type_values": [["VerifiableCredential", "UniversityDegreeCredential"]],
  "claims": ["degree", "given_name"],
  "issuers": ["universidade-vc"],
  "max_status_age": 600
}}
```

- The entry's `types` are W3C credential types; `iss` is the issuer as its credentials carry it, exactly. With an
  https `iss`, `name` is given and the credential is signed under an x5c, judged exactly as an SD-JWT VC's
  (`check.issuer_of`): a valid path to the entry's root, the entry's `name` in the leaf's subjectAltName, the profile
  of a signing certificate, the same role rules (a certificate that carries a list signer's name signs no
  credential, a key in any entry's `status.former` signs none, `signer_keys` where given), and the chain's revocation
  by CRL. Path validation takes ECDSA and RSA certificates only, so an x5c credential is ES256 or ES384.
- `status.form` is `vc` where the issuer serves W3C status list credentials (Bitstring Status List, or
  StatusList2021), `jwt` where its credentials carry an IETF Token Status List as an SD-JWT VC does
  (`status.status_list`). `one_key` is not taken for this format: its list signer carries a name of its own.
- A query names `type` in place of `vct`, the type its entries grant, and `type_values` (optional; `[[type]]`
  otherwise): the sets of DCQL `meta.type_values`, each holding `type`. A credential is of the query's type when its
  `type` holds every value of one set. The claims are paths into the credential's `credentialSubject`, written as
  for an SD-JWT VC; the wallet is sent each as `["credentialSubject", ...]`. `registered` may name them as names
  (the subject's top-level claim) or typed, `{"format": "jwt_vc_json", "type": <type>, "path": [...]}`.
- The request's client metadata lists `jwt_vc_json` with `alg_values` `["ES256", "ES384", "EdDSA"]` only for a
  session whose query asks this format. `trusted_authorities` is sent as for the others, except for a query that
  names an entry whose issuer has no certificate (below): a wallet could then match none of its credentials.

**What the wallet sends** is a Verifiable Presentation as a JWT (a `vp` claim, VCDM 1.1; or a VCDM 2.0 presentation,
its credential as text or enveloped, `data:application/vc+jwt,...`), signed by the holder, holding exactly one
credential, the one asked. **What is checked, in order** (`src/cunho_verifier/jwtvc.py`); a failure up to step 6 is
a hint, which ends nothing:

1. The presentation reads: one compact JWS, exactly three parts, none empty, canonical base64url, at most 128 KiB;
   header and payload JSON objects read by cunho's strict parser (the SD-JWT VC's: a member named twice, NaN, a lone
   surrogate are refused), nested no deeper than the SD-JWT VC's bounds; a header of `alg`, `typ`, `cty`, `kid`,
   `x5c`, `jwk`, `x5t#S256` and nothing else (`crit`, `jku`, `x5u` are refused: nothing is fetched from where a
   sender says); `alg` ES256, ES384 or EdDSA, `none` and every other value refused. Its shape decides its encoding:
   a `vp` claim (1.1) or a payload that is the presentation (2.0), the first `@context` the model's own; a payload
   that reads as both (a `vc` or `vp` claim beside a top-level `@context`, `type` or `credentialSubject`) is refused,
   and so is a 1.1 `vc` (or `vp`) without its own `@context`.
   `typ` where given is the encoding's (`JWT`; `vp+jwt` or `JWT` in 2.0), and decides nothing else. Exactly one
   credential (`malformed` otherwise: a presentation that holds one more than asked is not taken).
2. The credential reads the same way (`vc+jwt` or `JWT`), with its `type` holding `VerifiableCredential`.
3. Its issuer, once (a credential with no issuer of its own matches no allowed issuer and is refused): `iss` must
   be present, and equal to every other form the encoding carries, `vc.issuer` in 1.1
   (which 1.1 lets a JWT leave to `iss`), `issuer` in 2.0 (which must be there), as text or as an object's `id`.
   Where both `jti` and the credential's `id` are given, they are one. Otherwise `malformed`.
4. The issuer's signature (`signature`): under the leaf of its x5c (at most four certificates; `x5t#S256`, where
   given, that leaf's; no `jwk` beside it), or, with no x5c, under the key the credential names: a `jwk` header, a
   `kid` that is a did:key or did:jwk URL, an `iss` that is one; each one given names the same key. Any other DID
   (did:web, did:ebsi, ...) names no key here: **no DID is ever resolved over the network**, and nothing a
   credential names is ever fetched. The algorithm must be the key's (ES256 a P-256 key, ES384 a P-384 key, EdDSA an
   Ed25519 key): an ES384 header over a P-256 key, or HS256 keyed with a public key, verifies nothing. An Ed25519 key
   (in a did:key, a did:jwk, a `cnf.jwk` or a `jwk` header, a holder's or an issuer's) and a signature's R are taken
   only in their one encoding (y below p) and of large order: the eight points of small order, under any of their
   encodings, are no key, since with one of them R the neutral element and S = 0 "signs" any message with no secret.
5. The holder binding (`key_binding`, logged `holder_binding`): the key the credential binds, its
   `credentialSubject.id` as a did:key or did:jwk read here (its `sub` in 1.1, which must be the same), or a
   `cnf.jwk` in its payload; both given, one key. A credential that binds no key (no subject id, one that is not a
   did:key or did:jwk, a subject that is a list) or two is never taken: there is no option to turn this off.
6. The presentation (`key_binding`): its signature verifies under that very key (a credential presented by anyone
   but its holder, in a presentation signed with another key, is refused); the holder it names, where it names
   one (its `iss`, `holder`, a did `kid`, a `jwk` header), is that key or the subject; its `nonce` is the session's,
   its `aud` the verifier's `client_id` (OpenID4VP 1.0 B.1.3.1.3), its `iat` within the five minutes and the leeway
   an SD-JWT VC's key binding has, its `exp` and `nbf` where given holding. A session ends at its first verdict, and
   another session has another nonce: a presentation counts once.
7. Then, and only then, the entry (`issuer_not_listed`): an x5c credential as an SD-JWT VC's (above, flagged for the
   operator when it is only the certificate's dates, or its CA revoked it); a credential with no x5c only where an
   entry whose `iss` is that did:key or did:jwk pins its key (below), never an https entry. Then the chain's revocation (CRL), as for the others.

Then the verdict, with the codes the other formats get:

8. `type`: the credential's `type` holds every value of one of the query's sets.
9. The dates: `nbf`, `issuanceDate` and `validFrom` are its beginnings, `exp`, `expirationDate` and `validUntil` its
   ends, in either encoding (an issuer between the two models may write the other's names, and signed them), `iat`
   may not be ahead either; RFC 3339 date-times with their offset. Any end past is
   `credential_expired`, whatever another end says; any beginning ahead is `not_yet_valid`; then two of one kind
   that differ by a second or more are `disclosure` (the issuer is to issue it again). The leeway is the minute the
   others have.
10. The claims (`claims`): every path asked is in `credentialSubject`; the party is given the subject reduced to what
    its paths select, and nothing it did not ask (the holder's `id` only where a path names it). `value_types` as
    for an SD-JWT VC.
11. The revocation of the chain, where it cannot be told now, is `try_again`, as for the others.
12. The status: every entry the credential carries is judged, and one at least must be (`no_status` otherwise).
    `credentialStatus` (one entry, or a list of at most four), each a `BitstringStatusListEntry` or
    `StatusList2021Entry` of purpose `revocation` or `suspension`, one bit (no `statusMessage`, and `statusSize`,
    where given, the JSON integer 1, never `true` or `1.0`), `statusListIndex` decimal text, each judged only by a
    list credential of its own kind (a `BitstringStatusListEntry` by a BitstringStatusListCredential, a
    `StatusList2021Entry` by a StatusList2021Credential); or `status.status_list` (`uri`, `idx`), an IETF Token Status
    List, judged as an SD-JWT VC's. Any other type or purpose is `no_status`. A list the entry does not name is
    `status_unmapped`; a list of another form, purpose or kind than the entry says, an index past its end, or a list not
    held is `status_unavailable` (each `try_again`); a set bit is `revoked` or `suspended` as the list's purpose says.

**The status list credentials.** Only the URIs an entry lists are ever fetched, by the refresher, through the bounded
fetcher of the other lists (public addresses only, no redirect, 256 KiB, two seconds; `Accept: application/vc+jwt`,
and served as `application/vc+jwt`, `application/jwt` or `application/vc+ld+json+jwt`). A list is believed when it is
a BitstringStatusListCredential (its `encodedList` multibase base64url, `u`) or a StatusList2021Credential (plain
base64url), read by the same reader as a credential (one issuer, strict JSON); its id (`jti`, `id`, each where given,
one at least) is this very URI; its x5c a valid path to the entry's list roots, its leaf a signer that carries one of
`status.signers` and no credential signer's name (the role rules of "The two signers of an issuer are kept apart");
ES256 or ES384; its `iat` (or `nbf`) the age `max_issued_age` bounds; every end it carries not past; its subject one
list of purpose `revocation` or `suspension`, of one bit (`statusSize`, where given, the integer 1, and no
`statusMessage`), GZIP inflated by the same bounded inflate as the others' lists. Index 0
is the most significant bit of the first byte (a Token Status List's is the least): the two forms are never mixed.
A list signer is known by its certificate's name; a key named without a certificate signs a list only for an issuer
known by its DID that pins that key for its lists (below).

**An issuer known by its DID.** Some issuers (walt.id's among them, as configured) sign with a key named by a
`did:key` or `did:jwk` and no certificate. Such an entry's `iss` is that DID (a did:key or did:jwk of an Ed25519 or
P-256 key, no DID URL; a did:key of the multicodec `ed25519-pub`, `p256-pub`, or `jwk_jcs-pub`, the form EBSI uses and
walt.id writes with `useJwkJcsPub`, its JWK of `crv`, `kty`, `x` and `y` (no `y` for Ed25519) and nothing else, in
its JCS form exactly; one key has one fingerprint whichever DID writes it, and a holder's did:key is read alike), it has no `name`, and its `signer_keys` must pin that key, by the SHA-256 of its
SubjectPublicKeyInfo, as for any entry: `cunho-verifier key fingerprint did:key:z6Mk...` prints it, read here (the
file does not load otherwise). A credential with no x5c is taken only for an entry whose `iss` is its `iss` and
whose `signer_keys` pin the key that signed it, and never when any entry lists that key in `status.former` or the
node has seen it sign a list. The pin is the whole of the trust: there is no certificate to expire, carry a name or
be revoked, so the operator takes the key out of `signer_keys` to stop it, and gets the key from the issuer by a
channel he trusts. Only such an entry takes a key with no certificate.

Its status lists are signed in one of two ways, and the entry says which, or the file does not load (its lists could
never be taken, and every query of it would sit not ready): under a list signer's certificate, whose root is
`status.anchors` (the role rules of "The two signers of an issuer are kept apart"); or by a key pinned for its lists
alone, `status.signer_keys` (the SHA-256 of its SubjectPublicKeyInfo, as `key fingerprint` prints it), named by the
list's header or `iss` as a credential's key is, Ed25519 or P-256, with no x5c, in a W3C status list credential
(`status.form` must be `"vc"` with `status.signer_keys`, or the file does not load: a Token Status List is taken only
under a certificate). A list key is a list signer's: it is never a card key of any entry of the file (`signer_keys`;
refused at load, and refused again at each list), it signs no credential of any entry, of any format, ever (a
certificate that holds it signs none either), and a key in `status.former` signs no list. The node remembers it, by
its fingerprint, as it remembers a list certificate's key (`status.ListKeys`, in the store, through restarts): a
key with no certificate has no notAfter to keep it by, so it is kept 400 days after the last list it signed that
the node verified. While it is remembered, a credential signed by it, or by a certificate of it, is refused, and a
file that pins it in any entry's `signer_keys` does not load (the parties file, and `apply` in a pilot deployment;
an entry that says `one_key` aside): a list key rotated without `status.former` cannot come back as a card key. walt.id's issuer, as the interop run found, signs its lists with its card key
(`/raw/jwt/sign`): such a list is never taken, and the issuer must sign them with a key of their own.

walt.id's issuer adds a `credentialStatus` only when the issue request asks for one, and a credential without one is
refused (`no_status`), as an SD-JWT VC or an mdoc without a status is: a pilot issuer must ask for it.

walt.id's wallet 1.2.0 cannot answer this verifier's request: it reads the request object and stops at its client
identifier (`MissingX509TrustAnchors`), having no setting for the roots of a verifier's request certificate. This
is the wallet's limit, not the request's; the interop run presented its credentials with the wallet's own keys.

An https entry is otherwise: there `signer_keys` means what it means for the other formats:
it narrows which certificates' keys sign, and a pinned key signs only under an x5c that passes every certificate
check (path, name, dates, revocation). A credential of an https issuer with a `jwk` header or a DID `kid` and no
x5c is `issuer_not_listed`, so a stolen key whose certificate the CA revoked, or that ran out, signs nothing.

**What is not supported**, and why:

- DID resolution of any kind over the network (did:web, did:ebsi, ...): a credential would make the verifier
  connect where it says. A did:key of P-384 is not read.
- Several credentials in one presentation, or several subjects in one credential: a query asks for one, of one
  holder. A credential secured with Data Integrity proofs (`ldp_vc`), or as SD-JWT (`vc+sd-jwt` of VCDM 2.0).
- A Bitstring Status List entry with `statusSize` above 1 or purpose `message` or `refresh`.
- EdDSA under an x5c (the path validator takes ECDSA and RSA certificates).

## Claims by path

A query's claims, for both formats, are paths (OpenID4VP 1.0 §7, claims path pointers): for an SD-JWT VC a list of
components into its JSON (a name selects a member of an object, a whole number from 0 an element of an array,
`null` every element of an array: `["address", "locality"]`, `["nationalities", null]`, `["degrees", null,
"type"]`); for an mdoc `[namespace, element]`, and as many namespaces as the query needs. The wallet is sent each
claim's path as it is written. A query may also declare a claim's value type (`value_types`: `{"<name>": "<type>"}`
or `[{"path": [...], "type": "<type>"}]`, the type one of `string`, `full-date`, `tdate`, `uint`, `int`, `bool`,
`bytes` (an mdoc's only), `array`, `object`), checked in the credential's own encoding (for an mdoc a full-date is
tag 1004, never text that looks like one); a value of another type is `disclosure`.

**The verdict keeps the path.** The claims a party is given are the credential's claims reduced to what the
query's paths select, structure kept: an object keeps the members a path names, an array the elements a path
selects (in their order; the indexes themselves are not kept), and the value at the end of each path whole (a path
into a value another path asks whole adds nothing: the whole is given, whatever their order). In an SD-JWT VC an
array's index counts the elements the holder disclosed (RFC 9901: each element of an array may be disclosed on its
own), so the holder chooses which element is index 0: a party should ask `null` (every element) rather than an
index, and rules never read an index. For an
SD-JWT VC asked `["address", "locality"]` and `["nationalities", null]`, `{"address": {"locality": "Porto"},
"nationalities": ["PT", "ES"]}`; for an mdoc, an object of namespaces, each an object of elements:
`{"eu.europa.ec.eudi.pid.1": {"family_name": "Silva"}, "org.iso.23220.1": {"issuing_authority_unicode": "..."}}`,
so two elements of one name in two namespaces never meet. A claim a path does not select is `claims`. A hosted
till's verdict names each claim it shows by its path as one line, its components joined by `/` (`address/locality`,
`eu.europa.ec.eudi.pid.1/family_name`); a rule's refusal names the claim the same way.

**What a party file written before paths means now, exactly.** Nothing already configured changes, as long as no
PID is asked (below):

- A claim written as a name (`"student_status"`) is the one-element path `["student_status"]`, the top-level claim,
  in `claims`, `dates`, `till_display`, `value_types` and the keys of an `equal` object. An SD-JWT VC query's
  verdict is therefore what it always was: `{"student_status": "Ativo"}`. In an mdoc query a bare name is
  `[namespace, name]`, under the query's own `namespace` (and needs one).
- `equal` may stay an object of names (`{"student_status": "Ativo"}`) or be a list `[{"path": [...], "value":
  ...}]`. A rule and `till_display` read one value, so their paths are of names only (no index, no `null`).
- `GET /v1/parties/{party}` describes a claim asked by name by its name, as before, and any other by its path.
- `registered` entries may stay names, or be typed: `{"format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1",
  "path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}` registers that path of that credential type and format and
  nothing else (CIR 2025/848 Annex I(9): the data with the attestation type it is grouped under). A name registers
  what it always did, the top-level claim of that name of any SD-JWT VC, and also the element of that name in any
  namespace of any mdoc. A query that asks for a path no entry registers does not load. A typed entry's `type` must
  be one an issuer entry of the party grants in that format: a typo is refused, never a registration of nothing.
- **A PID is registered typed.** For a query of a PID type, in either format (`urn:eudi:pid:1` and the domestic
  `urn:eudi:pid:<country>:1`; `eu.europa.ec.eudi.pid.1` and its domestic ones), or on an issuer entry of class
  `pid`, a name written before paths does not count: each path it asks must be registered typed, and `apply`
  refuses otherwise, naming the party, the query and each path, in every deployment mode. The same rule is held
  again at every answer: a session opened before a registration was withdrawn is over. A party file that adds a
  PID query therefore also adds typed `registered` entries for it; the names keep working for everything else.

## Revocation

A credential's status is never fetched when it is presented. Each entry lists the exact URIs of its issuer's status
lists (`status.lists`), and only those are ever fetched: by a refresher that runs beside the requests, through a
fetcher that connects to public addresses only, follows no redirect, reads no more than 256 KiB and gives each
list two seconds. A credential can therefore not make the verifier connect anywhere, and no answer waits on an
issuer's host. The last verified token of each list is kept in memory and in the store, so a restart does not
depend on the issuer's host either.

A token is believed only if it is a `statuslist+jwt` for that very URI, signed with ES256 by a certificate that
chains to the same entry's roots (its `status.anchors`, where given), has the profile of a signing certificate, and
carries one of the names in `status.signers`. A certificate the same CA issued to someone else does not sign this
issuer's lists.

**The two signers of an issuer are kept apart.** The key that signs an issuer's status lists is online, to sign
them again every few minutes, and is often held by a status publisher apart from the issuer: whoever holds it must
be able to delay a revocation at most (`max_issued_age`), never to issue a credential. So a certificate plays one
role alone.

The name is the rule. A list signer carries a name of its own: `status.issuer.example` beside `issuer.example`,
say, and `status.signers` names it. An entry's own `name` is never among its `signers` (they default to it, so give
them), whatever roots the two are under: roots that look apart can still be linked below them by a
cross-certificate that no load can see. Nor may any entry's `signers` hold the `name` of any other entry's
credential signer, in any party of the file, SD-JWT VC or mdoc. Names are compared in lower case and without a
trailing dot, so a twin of a name does not pass. `apply` refuses such a file and names both entries.

An SD-JWT VC issuer that really signs its credentials and its lists with one key is configured with
`"status": {..., "one_key": true}`. Its own name may then be among its signers, and `apply` warns at every run that
the online list key can sign credentials. `one_key` covers that entry alone, and only while it says so: a key the
node saw sign lists signs a card only for an entry that says `one_key` at that answer and whose list signer it is
(its list certificate carries a name of that entry's `signers`). Every other entry refuses it, of this party or
another, even one that records the same issuer, and so does the same entry once `one_key` is out or under another
id. Where two entries record one issuer (one name, folded, and a key in common among their roots and their samples'
certificates, so a renewed root counts) and only one says `one_key`, `apply` warns that the other refuses the cards
signed with the key of the first one's lists. An mdoc entry has no `one_key`.

At every answer the roles are asked of every entry the node holds, every party and both formats:

- a certificate that carries a name of any entry's `status.signers` signs no credential of any entry
  (`issuer_not_listed`), and one that carries the `name` of any SD-JWT VC entry signs no list of any entry (the
  list is not taken), whatever it is under and whatever chain comes with it. A certificate of both names plays no
  role at all. A certificate that carries id-mdl-kp-mdlDS, id-eudi-iso-pid-kp-DS or ISO/IEC 23220-4's mdocDS signs no list. (`one_key`
  aside, for its own entry's name.);
- a key in any entry's `status.former` signs no credential of any entry, whatever certificate it is in;
- the node remembers the key of every list signer it verified, for each entry of each party apart: one key, one
  row, however many certificates it comes in (an issuer that certifies its list key again for every token fills
  one). A key is kept until the latest notAfter of the certificates the node saw it in (list chains, and
  credentials' chains that verified) and seven days beyond, across refreshes, a key rotation and a restart. A
  credential whose chain holds one of those keys, or a certificate one of them signed, is refused (`disclosure`),
  whichever list it names, `one_key` aside as above. An entry keeps at most 64 such keys. When an entry's lists
  would bring a 65th while all 64 are still valid, the list is not taken and the operator is told
  (`status_list_keys_full:<entry>:<digest>`): no key is forgotten.

What would fail at an answer fails at a load: each sample, SD-JWT VC or mdoc, is asked again with every entry of
the file, and the
running process takes an applied set only with these rules across its parties (otherwise it keeps the set it holds
and raises `applied_set_not_taken`).

**Pinning the card signers.** `signer_keys` (optional, on any entry) lists the SHA-256 of the public keys
(SubjectPublicKeyInfo, 64 lower-case hex digits) that sign the entry's credentials; when it is given, no other key
does, whatever its name and root. It is the strongest setting. Use it for an issuer whose history of certificates
you do not know, or that once had a list certificate of its own name. List every key in use, and the next one before
a rotation. `cunho-verifier key fingerprint <certificate.pem>` prints the value for each certificate of a file, with
no node needed.

**Changing the list signer.** An issuer whose list certificate carries the issuer's own name (the old default)
changes it in three steps:

1. it has a new list certificate made with a name of its own, and the entry names that name in `status.signers`;
2. the operator puts the key of the old list certificate in `status.former` (`key fingerprint` prints it). A key
   there signs no credential, on any node, ever; it signs a list only in a certificate that carries a current
   signer's name;
3. the issuer has the old certificate revoked by its CA, at a CRL distribution point the certificate names.

The node also remembers the old key by itself, if it verified a list signed with it, until the certificates it saw
it in run out, whatever `one_key` said then. A node installed later, or restored from an older backup, never saw it:
`status.former` is what every node knows. (No node runs the release before the one that remembers keys for each
entry, so none carries its memory over: what that release kept is deleted at the start, and no migration exists
because no node needs one.)

**What the verifier cannot know.** A certificate that carries the issuer's name, under the issuer's root, with a
signer's key usage, is a credential signer to this verifier and to every other. If its key was online, or lost,
nothing in the certificate says so. It stays a credential signer until its CA revokes it (where it names a CRL point
this verifier reads), its key is in `status.former`, `signer_keys` leaves it out, or it runs out. Ask each issuer
whether such a certificate exists before you take its entry. The node's memory of list keys is no substitute for
`status.former`: it covers a key for as long as the certificates it saw the key in live, no longer, and a
certificate of that key it never saw (one of the issuer's name, of longer life) outlives it.

cunho's own
issuer signs its lists with a key and certificate of their own (`CUNHO_STATUS_SIGNING_KEY` and
`CUNHO_STATUS_SIGNING_CHAIN`); its operator gives that certificate a name of its own, or names it in
`status.signers` if it has one.

Two ages decide whether a copy is used:

- `status.max_issued_age` (180 to 86400 seconds) is how old the token may be by its own `iat`. It bounds how long
  an issuer's host that keeps serving an old token can hide a revocation. Agree three times the issuer's
  publication interval.
- A query's `max_status_age` (60 to 86400 seconds) is how long ago, at most, the verifier fetched and verified the
  copy it judges by.

The verdict then is `revoked` or `suspended` when the list says so, and `try_again`, never accepted and never
revoked, when the verifier cannot tell: `status_unmapped` (the credential names a list the entry does not; an
operator must add it, and the log names its URI, once an hour for each list and for at most 64 different lists in an hour, cut at 2048 characters), `status_unavailable` (no usable copy is held), `status_stale` (the copy was checked longer
ago than the query allows).

A list is fetched again after its own `ttl`, half the strictest `max_status_age` of the queries that use it, a
third of `max_issued_age`, or five minutes, whichever is least, and never more often than every thirty seconds.
A refresh that fails is tried again after 6, 12 and 24 seconds and then every 30. A token older than the one held
is a failed refresh: nothing is replaced.

A query may set `"live_status": true`. Then, when a wallet's response arrives, every list of the entries the query
accepts whose copy was checked more than a second ago is fetched again first, and the response is judged by what
comes back. A revocation then counts from the moment its issuer publishes it, not from the refresher's next look,
which can be minutes later. Responses that arrive together wait for one fetch of a list, not one each. A fetch that
fails changes nothing: the copy held judges, by its own ages, as without the option. The price is privacy and load:
the issuer's host sees a fetch each time the party judges a credential (when, not which one), so it is off unless
the party asks for it, and fits a party that runs its issuer itself, as the demo does.

A copy is used only under the entry it was verified under. When an entry's roots or signers change, what was
verified before is dropped at once and the list is fetched again, so a signer that is no longer trusted stops
deciding the moment the file is edited.

`VERIFIER_STATUS_ROUTES` still maps a public prefix to an internal address for a list, for the demo stack and the
tests; a production deployment sets none, and reads every list at its public https URL.

### The issuers' own certificates

A card's signing certificate, every certificate between it and the entry's root, and the same for the
certificate a status list is signed with, are checked for revocation where the certificate names a CRL
distribution point (`src/cunho_verifier/crl.py`). The CRL must be signed by the certificate's own issuer with a hash
cunho agrees with, be in force (its thisUpdate passed, its nextUpdate not), have been issued (its thisUpdate) no
longer ago than `VERIFIER_CRL_AGE_MOST` (seven days unless said), and be no older than the newest one seen of that
issuer at that point: within its scope by its CRL number and then its thisUpdate, and across scopes by its
thisUpdate (below).

A point is its URL with the issuer of its CRL, known by its name and its public key, never by one certificate: a
renewal or a re-issue of the CA's certificate with the same key is the same issuer, with the same CRL held and the
same floor.

A point takes a CRL of either scope a certificate that names it allows: the CA's complete CRL (no issuing
distribution point), or the partition of this very URL (an issuing distribution point that names it). A complete CRL
is taken at a URL because RFC 5280 §6.3.3(b)(2) lets a complete CRL cover every certificate of its issuer for every
reason, and no certificate the verifier judges by a URL requires a partition: it reads only distribution points with
no reasons and no CRL issuer of their own (the others are `unavailable`). A CRL whose issuing distribution point
names no URL (a CRL of the CA's certificates only, say) is the scope of no point: it is refused there, and
`revocation_list_scope:<digest>` holds. Nothing pins a point to the scope it first took: a CA that moves a point from
complete to partitioned CRLs, or back, is followed, and so is the CA's next CRL after someone on the path served
the other scope at a first sight.

What keeps a revocation from being taken back is two floors, each kept in a row of its own that no eviction or
cache removes, for 400 days after the last refresh. Within a scope, the newest CRL seen of it (its CRL number, then
its thisUpdate): CRL numbers are monotonic per scope only (RFC 5280 §5.2.3) and are never compared across two. A
partition's floor is its point's; the complete CRL's is its issuer's (name and key), shared by every point of that
issuer, because a complete CRL is one sequence whatever URL serves it: a partition URL seen for the first time
cannot be given a complete CRL older than one taken at another point. Across scopes, the thisUpdate, which never
goes back at a point: a CRL issued before the one held there is refused whatever its scope, so an older complete
CRL with a higher number cannot be served in place of a newer partition CRL (nor the reverse); a CRL of the other
scope with the very same thisUpdate is refused too, unless it is newer by number in its own scope and lists every
certificate the one held lists. The floors are read and written in one transaction of the store with the CRL
held, so two processes that refresh one point at once never put a lower floor back: an older list replayed over
plain http cannot take a revocation back, even after the process started again. A CRL below either floor is refused,
and `revocation_list_rolled_back:<digest>` holds (not `down`: the host answers). And a revocation counts wherever it
is held: a certificate that a complete CRL of its issuer, held at any of that issuer's points, lists is revoked,
whatever its own point holds. When the CA confirms that it started its numbering again (a new CRL signer, a
migration), the operator runs `crl forget <digest>`: the point's floors and held CRL, and its issuer's complete-CRL
floor, are forgotten in one transaction (a refresh under way at that moment, in any process, keeps nothing, and
takes nothing away of what another process wrote after the forget), the parties whose issuers use it hear of it
(`change crl_forget`), and the CA's next CRL is taken as on a first sight.

A CRL is used at most `VERIFIER_CRL_AGE_MOST` after its thisUpdate (or until its nextUpdate, if sooner), whatever
else holds: past it the point is stale (`try_again`) and `revocation_list_old:<digest>` holds. That is the real bound
against someone on the path to a plain-http CRL host: they can, at any time and not only at a first sight, keep
serving the CRL the verifier already holds, and so hide a revocation the CA published since, for up to that long;
and on a first sight of a point (a new node, a restore, a floor forgotten, or a partition URL first named by a card,
which the holder of that card chooses by presenting it) they can serve any partition CRL of that point, or any
complete CRL no older than the newest one of its issuer taken here, still in force and issued within it; a
revocation that a complete CRL held at another point of the issuer lists counts all the same. Whichever they
chose, the CA's next CRL, issued after it, is taken at the next refresh. The default is seven days; the installation record should set it to about twice the issuer's publishing
period (a CA that publishes daily: two days), and a monthly publisher needs it raised to about two months, with a
replay window of that length.

A CA's key rollover is not followed. A point is its URL with the key of the CA that signs its CRL; a CA that starts
signing that CRL with a new key while certificates issued under the old key are still in use gives a CRL that is
not that issuer's, and `revocation_list_unusable:<digest>` holds: those cards are `try_again` until the CA also
publishes a CRL signed with the old key there (RFC 5280 §3.3 leaves it that choice), or the certificates are
re-issued under the new key. The operator hears of it from that alert, and asks the CA.

What a CRL may carry. An extension the verifier does not know is ignored when it is not critical, as RFC 5280 §5.2
says (a Microsoft CA's version and next-publication extensions, an authority information access), and refuses the
CRL when it is. A delta CRL is refused, and so is an entry for another issuer's certificate (an indirect CRL). An
issuing distribution point is taken when it names the very URL the CRL was fetched from (or none), covers every
reason, and is neither indirect nor one of attribute certificates; a CRL only of end-entity certificates says
nothing of a CA, and one only of CAs nothing of an end entity (that certificate's revocation is then not known:
`try_again`). A CRL refused for its form holds `revocation_list_unusable:<digest of its URL>`, which is the CA's
publishing, not its host being down.

- A certificate the CRL lists, for whatever reason, is revoked. A presentation signed under it is a hint, as from an
  issuer not listed (`unlisted` counts it), and the alert `issuer_certificate_revoked:<entry>` starts for the
  party. That alert does not stop the service (see "The automatic stop"): any holder of an old card under a
  certificate the CA superseded starts it. A status list it signed is not taken, and a copy it signed before decides
  nothing from then on (`status_unavailable`).
- What cannot be told now is decided as a status list's is, `try_again` and never accepted: `status_unavailable`
  when no CRL of the point is held, or the point cannot be read (not an http or https URL of a complete CRL), or the
  CRL's scope does not cover the certificate; `status_stale` when the CRL held is out of force, issued longer ago than
  `VERIFIER_CRL_AGE_MOST`, or not fetched again for a day because its host is down (a host that answers with the same
  CRL makes it fetched again: only the age limit above bounds that).
- No CRL is fetched while a response is checked. A distribution point is learned when a chain that is a valid
  path to an entry's roots names it (the CA wrote it into a certificate it signed: a credential cannot name one of
  its own), kept in the store with the certificate that issues its CRL, and fetched by the refresher beside the
  status lists, through the same fetcher: public addresses only, no redirect, at most 1 MiB, two seconds. The first
  card whose chain, or whose status list signer's chain, names a new point is therefore `try_again` (no alert is
  raised for that one: the point is being
  fetched), and the holder's next scan, a second or two later, is judged. A point is fetched again at its CRL's
  nextUpdate or after an hour, whichever comes first, never more often than every minute; a refresh that fails is
  tried again after 6, 12 and 24 seconds and then every 30, and a point whose retries all failed holds
  `revocation_list_down:<digest of its URL>`; a CRL refused for what it says against what was seen there holds its
  own rule instead (`revocation_list_unusable`, `_scope`, `_rolled_back`, `_old`), never `down`.
- While a point of a party's issuer entry cannot say that a certificate is not revoked (no CRL held after a refresh,
  or the one held stale), every card of that entry is `try_again`, and `revocation_try_again:<entry>` holds for the
  party; the loopback's readiness (`/ready`) names the entry (`revocation_try_again`). The readiness itself (`ready`,
  and a party's `/readyz`) stays as it was: a point is learned from a card's chain, so anyone holding any card of a
  listed CA can make the verifier look after a point whose host does not answer, and a readiness that followed it
  would let that stranger turn a party's tills off. A point not fetched yet (pending) is not counted.
- Points are looked after per issuer entry of a party, sixteen at most for each. The points an entry holds are kept
  and judged in any order; a new point past its cap is refused (the cards that name it are `try_again`), and
  `revocation_points_full:<entry>` holds for the party while such cards come. One party's issuer therefore never
  takes the room another's needs. A point no chain of an entry has named for thirty days is forgotten for it (its
  floor stays). 1024 points at most are looked after in all, and a new point past that is refused the same way.
- An entry's sample must not name a distribution point that cannot be read (its URL's form): the file does not
  load. Whether the CA's CRL itself is of a form the verifier reads is known only once it is fetched.
- A certificate that names no distribution point is accepted as before: its revocation is not known here, and
  taking the entry out is the only way to stop a key its CA revoked. OCSP is not asked: a certificate that names
  only an OCSP responder is one that names no distribution point.
- `VERIFIER_STATUS_ROUTES` routes CRLs too, in the demo's mode alone (a pilot reads every CRL at its public address,
  routes or not), and a routed URL that steps up (`..`), escapes (`%`, `\\`) or carries a query is not fetched.

A parties file written before issuer entries (with `anchors` on the party) no longer loads; move the roots into an
entry and name it in each query.

A rule compares a claim with its JSON type: `"equal": {"age_over_18": true}` matches `true`, not `"true"` or `1`; a
rule's claim may be a path of names (`"equal": [{"path": ["address", "country"], "value": "PT"}]`).
A date in `dates` may be an ISO date or date and time.

Set `VERIFIER_NAME` to the operator's name (no comma): it is the subject of the request signing certificate, which is
what a wallet shows as who asks. Each party's own name goes to the wallet as `client_name`.

## Running it

The open requests, the rate limits and the usage counts live in a store every worker shares, and they outlive a
restart: a QR code shown before a restart or a crash still works after it.

- One host: nothing to set. The store is `VERIFIER_DATA/requests.db` (SQLite), and every worker on the host shares
  it, so `uvicorn --workers N` works.
- Several hosts: set `VERIFIER_STORE_URL` to a PostgreSQL URL (install the `postgres` extra), and give every host
  the same `VERIFIER_SECRET_KEY_FILE` and the same `verifier.key` and `verifier-chain.pem` in its data directory, so
  every host signs as the same verifier.

Each request's decryption key and its verdict are sealed in the store (AES-GCM) under a key from
`VERIFIER_SECRET_KEY_FILE` (by default `VERIFIER_DATA/secret.key`, made on first start). Keep that file out of the
store's backups: the store alone holds neither a way to read an answer nor what any answer said.

Answers are checked on eight threads of their own. A party's answer never waits for a status list: lists are
fetched beside the requests (see Revocation), each within two seconds, on threads of their own.

A session is written once and never changed. Only a holder's authentic answer ends it with a verdict: the response
must decrypt under the session's key, carry its `state`, and hold one presentation whose issuer signature and key
binding verify for this request. Anything else posted to it (a wrong format, something that does not decrypt, a
wallet's error) is a hint: it is counted and leaves the session open, because anyone who can read the code can send
one. The verdict is written by one insert, so the first authentic answer wins; a process that dies during a check
wrote nothing, and the holder scans again.

The public till's anonymous clients share 3,000 requests a minute; a party has its own rate (`per_minute` in its
entry, 120 otherwise) and is never held by a flood on the till.

## Health, readiness and alerts

`GET /healthz` answers 200 while the process serves. `GET /readyz` answers 200 `{"ready": true}` while the parties
file loads and the clock is synchronised, and 503 `{"ready": false}` otherwise, and says nothing more: that the
operator's alerts are not getting through, or that the configuration has just changed, is what someone outside
would wait for. The operator reads both on the loopback port of the counters (`GET /ready` there:
`{"ready", "undelivered", "stopped", "revocation_try_again", "generation"}`, the generation in a pilot deployment),
and with `alerts`.

A query is ready while the verifier holds a fresh copy of every status list of at least one of the issuer entries
it names. An entry one of whose lists has not been fresh for a minute is waiting: a credential of that issuer is
then answered `try_again`, never accepted, and the holders of every other issuer's credentials are served as
before, so one issuer's status service that is down, or a list of it that came unsigned, closes nothing to the
others. A query none of whose entries can be judged is not ready: `POST /v1/parties/{party}/requests` then answers
503 `not_ready`, so no presentation is collected where no status check can be made at all. The CRL distribution points
of the issuers' certificates do not take part in that readiness: a point cannot be had by an outsider's doing (a
holder of any card of a listed CA makes the verifier look after the point its certificate names), so a point that
cannot say is a flag for the operator instead (`revocation_try_again:<entry>`, and the entry in `/ready`'s
`revocation_try_again`; see "The issuers' own certificates"), and its cards are `try_again`. A party reads which of its queries
are ready in `GET /v1/parties/{party}` (`"ready": {"student-card": true}`), and beside it which issuers of each
query are waiting (`"issuers_waiting": {"student-card": []}`, the ids of its entries). A process that has just started gives
the copies its store kept no such minute: an entry is taken as ready only once every list of it is fresh. The
clock is read from the kernel; in a container that may not ask it, `VERIFIER_CLOCK_FILE` names a file that a timer
on the host writes every 30 seconds with `synchronised` or anything else, and a file older than 90 seconds counts
as not synchronised. Where neither can be asked the clock is taken as synchronised, and the log says so at the
start: name the file.

A watchdog ends the process when its event loop has not run for 30 seconds, with exit code 70, leaving the file
`watchdog` in the data directory; the container's restart policy starts it again. In a pilot the host's mark of
that exit (`VERIFIER_WATCHDOG_MARK`) is what tells the next start it was the watchdog, and the file is not read. A
start that the operator's own procedure did not
announce is alerted, with whether the watchdog caused it. The procedure announces it with a mark on the host
(`VERIFIER_DEPLOY_MARK`, `/run/marks/deploy` in a pilot deployment, a folder mounted read-only that the process can
neither write nor delete): a regular file of at most 100 bytes holding one line `<32 hex digits> <UTC seconds>`.
A start counts as announced only when that value differs from the one the store kept from the last announced start
and the moment is within 120 seconds of now (the old container may take its grace period to stop; the deploy
procedure writes the mark after it has); the value is then kept, and the file is never deleted. The host's boot mark
(`VERIFIER_HOST_BOOT_MARK`, `/run/marks/host-boot` in a pilot, of the same form and written at each boot with a new
value) makes a start `host_restarted`, an alert only, when three things agree: its value is one the store has not
kept, its moment is within fifteen minutes of now, and the host's uptime (`/proc/uptime`, the kernel's, which
nothing inside the container changes) is under fifteen minutes and goes back to no later than the mark. Otherwise
the start is the process's alone. The watchdog's mark (`VERIFIER_WATCHDOG_MARK`, see "The automatic
stop") is read the same way, within 300 seconds. These settings, and `VERIFIER_DEMO_TILL` (the demo till, off unless
true) and the server's own header (uvicorn `--no-server-header`, the proxy dropping its own), are the deployment's.

`VERIFIER_ALERTS_FILE` names a JSON file with exactly two webhooks at different providers, and, for any party,
customer channels bound to it (`party`), which are not among the two:

```json
[{"url": "https://hooks.one.example/..."},
 {"url": "https://alerts.two.example/...", "bearer": "...", "content_type": "application/json",
  "body": "{\"text\": \"{line}\"}"},
 {"url": "https://dpo.party.example/...", "party": "cantina"}]
```

A customer channel hears these lines and no other, never an alert's own line: each is one line of fixed words, with
no personal data, no address, and no other party's name or entry. Each comes numbered and chained (below):
`#<n> <chain> <line>`.

```
service_stopped <reason> <UTC time>       the service stopped by itself (see "The automatic stop")
service_resumed <reason> <UTC time>       the operator started it again
change <command> <party> <UTC time>       an operator command that changed this party
change settings <UTC time>                the settings of the automatic stop changed (below)
change channel <party> <UTC time>         this party's customer channels changed (to the current ones, and to
                                          former addresses no longer among them)
change suspended|resumed <party> <UTC time>            the party's own stop switch (below)
change till_blocked|till_unblocked <party> <till> <UTC time>  the same, for one of its tills (named)
change switch_reset <party> <UTC time>    the operator ended the party's suspension and blocks (a stolen key)
signal <rule> <UTC time>                  a rule of the signal list started (below)
signal <rule> second_host <UTC time>      the same, as the second host reports it through its probe (its word)
signal <rule> more <n> <UTC time>         n more occurrences of a guarded rule that hour, past its cap (below)
present <UTC minute>                      the operator gave a sign of life
confirm <n> <UTC minute>                  the operator confirmed n occurrences (alerts confirm, resume)
absence on <UTC minute>                   the operator said he is away (no date: see below)
absence off <UTC minute>                  he is back (absence off, or the absence ended by itself)
test <party> <UTC time>                   the operator's alerts test <party>
```

e.g. `#41 3f0c9a1d22e87b10 change till_confirm cantina 2026-11-25T10:00:00Z`,
`#42 9b2e4417c0d5aa61 signal admin_login 2026-11-25T10:00:00Z`, `#43 51d0e8a3b7c2f964 present 2026-11-25T10:00Z`.

**Numbered and chained.** Every line for a party begins `#<n> <chain> `. `n` is that party's own number, from 1,
one more each time, never repeated and never going back: it is kept in the node's store, so it goes on through
restarts. `chain` is the first 16 hex digits of SHA-256 over the party's previous line as numbered (number and
chain included, UTF-8, no line end), whether or not that line was delivered; the party's first line is
`#1 0000000000000000`. A line to every party is numbered when it is given to each. Only the running process numbers:
a command's line for a party (`change …`, a `cv stop`) and a line for every party (`present`, `confirm`, `absence`)
wait in the store and are numbered by the process, in the order they were said, before any line it numbers after
them; so the record's order is the order things were said, whoever said them. A line for every party goes to the
parties of the set when it was said, never to one applied after it. Such a line never expires unnumbered:
a command run while the process is down for any time is numbered at the process's next start, before the lines of
that start. The number is in the store, which is in no backup: after a restore the numbers start again, and the
restored store's first line to each party is `#1 0000000000000000 service_stopped restored <UTC time>`, whatever the
restore's own commands (`till revoke-again`) said before its first start: their lines come after it.

**The record is pulled; the push is a notice.** The node keeps each party's lines, as numbered, in its store for
`VERIFIER_LINES_KEPT_DAYS` (35 days unless said; 8 to 400), and at most the last 50 000 of them, and serves them to
the party with its API key or its audit key (below; another party's key, or none: 404):

```
GET /v1/parties/<party>/lines?after=<n>&limit=<m>
{"party": "cantina", "record": "<32 hex>", "first_sequence": 1, "last_sequence": 43, "kept_days": 35,
 "next_after": 43, "more": false,
 "lines": [{"sequence": 42, "chain": "9b2e4417c0d5aa61", "text": "signal admin_login 2026-11-25T10:00:00Z",
            "line": "#42 9b2e4417c0d5aa61 signal admin_login 2026-11-25T10:00:00Z",
            "queued": "2026-11-25T10:00:00Z", "push": "taken",
            "channels": [{"host": "dpo.party.example", "taken": "2026-11-25T10:00:01Z", "former": false}]}, ...]}
```

`after` (0 unless given) is the last number the party holds: the page holds the lines kept above it, `limit` at
most (500 unless given, from 1 to 1000; outside that, or not a whole number, or given twice: 400). The next page is
`after=<next_after>` (the last number this page covered: a pull that follows it always advances, across any gap),
and `more` is true while `next_after` is below `last_sequence`. The record is complete: every line the party was
given is in it, in number order, whether or not any channel took it, and whether or not the party has a channel.
Each line's end is fixed when it is numbered (its numbering moment plus the period), so lines leave the record in
number order and the record has no hole but at its start; `queued` is when the line was said. A longer period is in
force from the start that reads it: `change settings` to every party, a line in the operator log, and the rows
already kept are given their new ends in the background, a thousand at a time, after the API serves (a start is
never held up by it), from a mark kept before the first row is touched, so that a start or a command cut short is
finished at the next start or look; meanwhile every row keeps at least its old end, so no line goes early and no
hole appears. A shorter period deletes nothing by itself: the start that reads it tells every party
(`change settings`) and says in the operator log how many lines of which parties it would take out, and it is in
force only once the operator confirms it with `lines shorten`, after a `log note` (so a typo in the setting cannot
erase a customer's record); the log then counts the rows set again and the rows deleted, by party, apart. `push`
says how the push of that line
ended: `taken` by every channel, `dropped` (seven days passed and a channel had not taken it), `no_channel`, or
`waiting`; `channels` says, for each channel the line was for, when it took it (null: not taken), names it by its
host while the party still has it (null for one it no longer has: the node keeps a digest of each address, never
the address or its host), and marks `former` one of its former addresses, told that the channels changed. At most
600 pages an hour for each party (429 past that). `record` is the id of this store's record, made at random when
the store began, and given on every page and by `GET /v1/parties/<party>/state`: the party keeps it with the last
line it checked. Another id is a store that began anew (a restore: the store is in no backup): the party pulls
again from `after=0`, and its numbers say nothing of the old record's (they may be above or below the number it
held). The lines pushed to its channel after its last pull from the old record and before the restore cannot be
pulled any more: they are in no record, and the party keeps what it received of them as they came.
The record holds no personal data but one: the `present`, `confirm` and `absence` lines are the operator's activity
(below), kept as long as the record is.

The push to a party's channels is a notice that something happened, sent as soon as it can be: each line is sent to
each of the party's current channels until that channel takes it or seven days pass (then it is dropped, with a
line in the operator log and `customer_line_dropped`). While a channel is up its lines come in number order, but
the order across failures, pauses and channel changes is not promised: the record is what the customer checks.
One dead channel of a party never holds up its other channel, nor any other party; each party's lines are sent on a
worker of their own (8 parties at once), so a slow channel, one that answers just inside its two seconds, delays
only its own party's lines; and an address that took a line is never sent it again.

The reference check, run by the customer over the record as pulled (pages joined in order), with the record id of
those pages, and the last line it passed before with its record id (none the first time); it returns what it
finds. `pull(get, after=<last number held>, held_id=<record id held>)` starts again from `after=0` by itself when
the record id is not the one held, so a new record is checked from its first line:

```python
import hashlib, re
LINE = re.compile(r"#([1-9][0-9]*) ([0-9a-f]{16}) (.+)", re.S)
def check(record, last=None, record_id=None, last_id=None):
    found, prev = [], last
    if last_id is not None and record_id != last_id:
        prev, first = None, LINE.fullmatch(record[0]) if record else None
        if first and first[1] == "1" and first[2] == "0" * 16:
            found.append("a new record (a restore): checked from its first line")
        else:
            found.append("a new record not pulled from its #1: pull it from after=0 (or its first lines are past "
                         "their time)")
    for line in record:
        m = LINE.fullmatch(line)
        if not m: found.append(f"not a numbered line: {line[:40]!r}"); continue
        n, chain = int(m[1]), m[2]
        if n == 1 and chain == "0" * 16 and (prev is None or m[3].startswith("service_stopped restored ")):
            if prev is not None: found.append("#1: the store began anew (a restore)")
        elif n == 1 and chain == "0" * 16: found.append("#1: a restart that is not service_stopped restored")
        elif prev is not None and n != int(LINE.fullmatch(prev)[1]) + 1:
            found.append(f"#{n}: after #{LINE.fullmatch(prev)[1]}, not the next number")
        elif prev is not None and chain != hashlib.sha256(prev.encode()).hexdigest()[:16]:
            found.append(f"#{n}: its chain is not over #{n - 1}")
        prev = line
    return found
def differences(record, received):
    held = set(record)
    return [f"received, not in the record: {line[:60]!r}" for line in received if line not in held]
def pull(get, after=0, held_id=None):  # get(after) -> one page's JSON, from GET .../lines?after=<after>
    lines = []                           # held_id: the record id you hold (None the first time)
    while True:
        page = get(after)
        if held_id is not None and page["record"] != held_id:  # a new record (a restore): from its first line
            held_id, after, lines = page["record"], 0, []; continue
        lines += [line["line"] for line in page["lines"]]
        if not page["more"]: return page["record"], lines
        after = page["next_after"]
```

The record comes from the node over TLS, with the party's key: a line someone else posted to the channel's address
cannot enter it. So the check over the record is short: the numbers follow one another from the first one kept,
each chain is over the line before it, and a `#1 0000000000000000` is either the party's first line ever (no line
passed before), the first of a new record (another record id), or `service_stopped restored`; anything else it
reports is the node's own record gone wrong, to take up with the operator. A new record id is a restore, said as
such, never a broken chain nor forged lines. Where what the channel received differs from the record
(`differences`, over every line the customer pulled from the same record, after the lines came in), the customer
trusts the record and reports the difference to the operator: a line received and not in the record was not the
node's (forged by someone who knows the channel's address, a webhook URL being often its only secret, or changed in
transit); but not a line received before a restore and never pulled (above), which no record holds. A line in the record that the channel
never received is a push that failed; the record already holds it. Neither the check nor the record can stop the
operator, who runs the node, from making a well-formed line: the chain is computed by the node, and it is his. A `change` line goes for each operator command that changed that
party (`apply` that changed its file, `cert request`, `cert load`, `till add`, `till confirm`, `till revoke`,
`till revoke-again` (its line says `till_revoke`), `key rotate`, `key forget` of its key, and `crl forget` of a
point its issuers use); `present`, `confirm`, `absence` and `change settings` go to every party. The party `probe`
is ours and has no customer channel: no line is ever left for it. In a deployment that is not live (a test
deployment), a party the alerts file gives no customer channel still has every line in its record, each marked
`push: no_channel`: none waits seven days to be dropped. (A live deployment's party always has one: see below.) A
`change channel` that leaves a party no channel is marked `no_channel` too.

**Signal lines.** A party learns of a possible security event at the same moment the operator's channels do,
whether or not the operator reads them. The signal list (`guard.SIGNALS`) is every guarded rule
(`restart_unannounced`, `admin_login`, `probe_refuse_failed`, `applied_set_not_taken`), `admin_login_second_host`
(the guarded `admin_login` of the party `second-host`: a login on the second host, see "The probe and the second
host"; its line says which host), `till_cookie_unknown`, `guard_failed`, `internal_error` and
`issuer_certificate_revoked`, and the second host's `backup_missing`, `log_copy_missing`, `node_unreachable`,
`log_retention_missing`, `second_retention_missing`, `unit_failed`, `backup_pin_old`, `backup_pin_broken`,
`backup_odd_name`, `backup_pile` and `logins_overflow`. When one starts (for a guarded rule: at each occurrence), `signal <rule> <UTC time>`
goes to the parties: a rule about one party (`till_cookie_unknown` of its host, `issuer_certificate_revoked` of one
of its issuer entries) to that party alone, and without the entry's name (the probe's own, and one of a party no
longer in the set, to nobody); a rule about the node to every party. A guarded rule (`admin_login`,
`admin_login_second_host`, `restart_unannounced`, `probe_refuse_failed`, `applied_set_not_taken`) is not grouped:
each occurrence is a line of its own, since only the operator, the hosts and the probe make them, up to
`VERIFIER_GUARDED_SIGNALS_HOUR` (20 unless the installation record says other) for each rule and party in an hour;
past that, nothing is hidden and nothing floods: one line `signal <rule> more <n> <UTC time>` at the end of the
hour says how many more there were (a crash loop of restarts, say). A wrong yes is the node's own witness, never
the probe's word alone: it is taken when, since the probe's last call, the probe's till's sessions ended accepted at
least twice and more often than refused (each round presents one valid and one revoked card of each format), at
most once a minute; the probe's bare report is an alert to the operator (`probe_says_wrong_yes`) and stops nothing,
so whoever holds that till's cookie can neither stop the service nor flood the parties' channels with it. Any other rule at
most once an hour for each rule and party, however often it starts: someone outside can start some of these
(`till_cookie_unknown`, `internal_error`, `issuer_certificate_revoked`), and a party is not to be flooded, so a
party that heard such a signal knows the rule began within that hour, and not how often. The second host's own
rules that mean evidence or backups may be affected, or that the probe saw the node down (`backup_missing`,
`log_copy_missing`, `node_unreachable`: the probe's own rules), reach the parties too: the probe passes those that
hold, with their start, on its own call to the node, and the node signals each start once to every party (an hour
apart at most). So do the second host's own lines that mean the same:

- `unit_failed`: a unit of the pilot failed on the second host;
- `log_retention_missing`, `second_retention_missing`: a log or archive retention did not run;
- `backup_pin_old`: no archive was pinned for ten days: none recent was checked against the node key;
- `backup_pin_broken`: the pinned archive is gone or changed, or the pin is not root's: nothing is deleted;
- `backup_odd_name`: a file in the backups folder that is not an archive or a seal, never deleted or counted;
- `backup_pile`: more than 1000 archives, or 16 GiB, arrived after the pinned one: all kept;
- `logins_overflow`: the login spool overflowed, and some logins on the second host never reached the node.

Each is a plain signal like its neighbours (at most once an hour for each party), not a guarded rule: none means
that a verdict may be wrong, and each also reaches the operator's channels as the host's own line. For each line it
sends,
the host leaves a root-owned mark in its marks folder (`/var/lib/cunho-marks/<rule>`, one line `<32 hex digits>
<UTC seconds>`, a new value each time); the probe reads the folder (`PROBE_MARKS_DIR`), passes each new value's rule
and moment on its call, and remembers it only once the node says it took it (the node's answer gives each item its
own result: `taken`, `known`, `too_old`, `ahead` of its clock, or `later` past its hourly bound; anything but taken
is sent again at the next call). A value the node will never take (`too_old`: its moment more than seven days
before the node's clock) is remembered with that reason, and the probe raises its own `host_mark_refused` once, to
the operator: that line did not reach the customers, and he tells them himself. If the node is
down, the customers get nothing from it, signals included: what they see then is a `present` line that does not
come when one is due (at least one every two days), which is itself the sign; and the probe's `node_unreachable`
reaches them once the node answers again, for an outage shorter than seven days only (the node takes a start of the
last seven days, so after a longer outage the operator tells them himself). Signal lines go on during an
absence. A signal line is not a finding that a breach happened, nor that data was reached: it says that the thing
the rule is about began (a login on a host, a restart nobody announced, made-up cookies, an error of ours), so
that the customer can ask, and judge with the operator whether there is anything to notify.

The `present`, `confirm` and `absence` lines let the customer's own staff audit the automatic stop: they see each
sign of life, each confirmation and each absence as it happens, and can notice a mechanical pattern (a `present`
at the same minute every day, a `confirm` right after every signal). They say no more than that audit needs: their
times are to the minute, and `absence on` carries no date (when the operator will be back goes to the customer's
named contact by the contract's written notice, not to a channel that may be a shared room). With one operator,
these lines describe one identifiable person's activity: they are personal data of the operator, and the contract
names them as such and asks that each customer channel be one of restricted membership.

**Two keys a party may hold.** Its API key (`key_sha256` in its file) starts sessions and reads verdicts, and may do
all the audit key may. Its audit key (`audit_key_sha256`, optional: the customer makes the key and gives only its
digest, as for the API key) is for its own audit and stop switch, and nothing else: a till-only customer holds it
without holding a key that starts sessions or reads verdicts with their real refusal codes. **The audit key can
suspend the party's whole service and block any of its tills: it is the customer's emergency key as well as its
reading key, to be given only to whom the customer would give that stop.**

| Endpoint | API key | Audit key |
|---|---|---|
| `POST …/requests`, `GET` and `DELETE …/requests/<id>`, `GET …/usage`, `GET /v1/parties/<party>` | yes | no: answered as no key is |
| `POST …/suspend` (stops every session of the party), `…/resume`, `…/tills/<till>/block` (any of its tills), `…/unblock` | yes | yes: it can stop the party's whole service |
| `GET …/state`, `GET …/lines` | yes | yes |

Another party's key, of either kind, or none, is answered 404 on the switch, the state and the record; no key at
all, or the digest of an empty key, is never a key (`apply` refuses that digest, e3b0c442…, in either list, and a
digest in both lists). `apply` says which parties have an audit key, and a live party must have an API key or an
audit key (so that every customer can pull its record and hold its switch): `apply` and `cert load` refuse one with
neither, naming it, and one applied before without either is named by the alert `party_without_key` from the
process's first look (and by `alerts`). Each kind of key has its own limits (12 resumptions and unblocks an hour,
600 readings of the state, 600 pages of the record; a suspension or a block is never refused), so the audit key's holder can never use up what the API key's
holder needs for its stop, nor the reverse. The operator log names the key that changed the switch by the first 8
hex digits of its digest, and `party switch-reset` names the key to replace the same way.

**A stop switch the party holds.** With its API key or its audit key (on the API's host, as its other calls), and
without the operator, a party can:

```
POST /v1/parties/<party>/suspend            no new session for the party or its tills from now (optional body
                                            {"reason": "incident" | "maintenance" | "contract" | "other"})
POST /v1/parties/<party>/resume             sessions again
POST /v1/parties/<party>/tills/<till>/block     that till (its 16-hex id, as `till list` and the till's own page
POST /v1/parties/<party>/tills/<till>/unblock   show it) is answered as a revoked one, 401 not_enrolled; or again
GET  /v1/parties/<party>/state              {"suspended", "since", "reason", "blocked_tills", "last_sequence",
                                             "record"}
```

While it is suspended, a start at the API is answered 503 `party_suspended`, a start at its tills 503
`service_stopped` (the till says it is not available, and the person uses the alternative the party offers), and its host's `/readyz` says
not ready; sessions already open finish. A block is kept in the store, not in the applied set: `till list` shows the
till as blocked by its party. From the till's side a blocked till is a revoked one (the same answer, and its page
does not set its cookie again). Each change that changes something is one line to the party's channel and to the
operator's two (`change suspended|resumed <party> <UTC time>`, `change till_blocked|till_unblocked <party> <till>
<UTC time>`) and one in the operator log (`party <party>: <change> [<till>] (by its own API key <8 hex>)`, or
`(by its audit key <8 hex>)`, the first digits of the key's digest); asking again for
what already is says nothing and counts for nothing. The protective direction is never refused by a limit: a
suspension and a block always go through, so a stolen key can never spend the owner's emergency stop. What is
limited is the giving back: at most 12 resumptions an hour, and apart 12 unblocks, for each party and kind of key
(429 past that, and the party stays suspended, or the till blocked: the safe state), counted in one transaction with
the change (never one more under a race), which bounds the suspend and resume cycles, and so the lines, that
whoever holds a key can make; past the bound, 2 more an hour, once the party's switch has not changed for 10
minutes: the owner restores its service after a thief's flapping stopped. Reading the state has a limit of its own
(600 an hour). `party switch-reset` clears those counts with the state. The switch protects against nothing that holds
the party's key: whoever holds a stolen key can also resume a party that suspended itself, or unblock a till it
blocked, up to that limit. Where a party's key is stolen, the operator's `party switch-reset <party>` ends its suspension and every block at once (logged,
`change switch_reset <party> <UTC time>` to the party and to his own channels), and he replaces the key that changed
the switch: `switch-reset` says which (the API key, the audit key, or both: the process keeps which key made each
change since the last reset). `switch-reset` and a new key together are the cure; until the key is replaced, its
holder can suspend again.
Another party's key, or none, is answered 404. The switch is kept in the store, so it holds through restarts; the
store is in no backup, so after a restore the suspension and every till block are gone, and the restored node starts
stopped (`restored`) anyway: the operator tells each customer to set them again (its blocks, by the
`change till_blocked` lines it received, each naming its till), or revokes those tills himself before `resume`, and
`GET .../state` shows where it stands.

**A change of a party's own channel.** At each start and at each signal the commands send, the process compares a
party's customer-channel entries in the alerts file with those it last used (a digest kept in the store, beside the
entries sealed under the row key, never in the clear). Where they differ (one added, changed or removed, or all of
them), `change channel <party> <UTC time>` goes to the current channels, and to each former entry whose address
is no longer among them (the line's row holds their destination, so it reaches them although they are no longer
configured), and the operator log says that the party's channels changed. An address the party kept (a channel
added beside it, or a token rotated on the same URL) gets the line once, from its current entry. A former address
sees this one line, with a number that may be far above the last it saw: the lines in between went to the current
channels, and are in the record. Delivery is kept for each party and each channel entry (its URL, bearer, type and
body together), never for a URL alone: a token rotated on the same URL is a new entry that starts clean (no pause
left from the old one), and the old entry is owed nothing more from that moment, with a line in the operator log
(the lines it had not taken go on to the current channels; an address that took a line is never sent it again).
No address is in any line or log. The first time a party's channels are seen nothing is
said. The entries are sealed under the master secret (a purpose of their own). `key rotate master` itself seals
every one of them again under the new secret, in the store, whether a process runs or not (where that fails, the
rotation is still logged and told, and the command says not to rotate again but to run `key reseal`, which may be
run any number of times), and a process opens
them under the secret in use or the one before it: a rotation made while the process was stopped, or just before
a restart, loses nothing. The one condition that remains is the store itself: a line whose former destination
cannot be opened all the same (a store from before two rotations, a damaged row) is dropped, with a line in the
operator log and `customer_line_dropped` for the party. What was last used is in `requests.db`, which no backup holds: after a
restore the first reading is "unknown before", so a channel changed at a restore is not told at its former address
(the operator tells that customer himself). A live party left with no channel still makes `apply` and `cert load`
refuse (below).

That is how a party's data protection officer sees each change without anyone having to remember to say so.
`alerts test <party>` has the running process send `test <party> <UTC time>` to the party's customer channels, and
says whether each took it: the command signals the process, which reads the alerts file again first (as it does at
every signal the commands send, so a channel added or changed is served without a restart), sends from itself, and
leaves the answer for the command (which waits up to twenty seconds). A test that passes means the process itself
delivers to that channel. In a live deployment `apply` and `cert load`, the two commands that write a set from the party
files, refuse a party file of a party that has no customer channel in the alerts file (the probe aside), naming it.
The customer channels are served on a worker of their own, two seconds a try, and one that fails waits longer
before each next try: a slow customer endpoint never holds the process's look. A line waits for its channels up to
seven days; one that a channel had not taken by then is dropped for it, never silently: one line in the operator log
(`dropped: … was not taken in 7 days` when no channel took it; `… was not taken by <hosts> in 7 days (another of
its channels took it)` when only some did), and `customer_line_dropped` for the party (or `notice_dropped` for the
operator's own channels). Either way the line stays in the party's record. A line is dropped in its time whatever happens to the others: an
error in the customer worker (a store that refuses a write, say) holds no other line back, and is logged once with
its type and place and raises `internal_error`.

Each alert is one line, `<start|stop> <rule> <party or -> <deployment> <UTC time>`, posted to both: once when a
rule starts to hold and once when it stops (and, for `area_full` and `listener_full` only, `again` while it holds:
below). A rule about an event holds for ten minutes after the last such event.
What holds is kept in the store, so a restart neither repeats nor loses an alert. Each channel is served by
itself: one that is down holds nothing back from the other, is tried again 6, 12 and 24 seconds apart and then
every minute, and when it returns is told what it missed, in order, each line with its own time. A message whose
delivery failed is sent again, so a channel may hear one twice, but never misses one. Where several
processes share one store, one of them judges the rules at a time, and another takes over within ten seconds of
its stopping. Without the file, alerts are lines in the log. The rules:

- `listener_full` (the whole public listener has refused calls, 503 busy, over 10 seconds or more of the last 30:
  at least three refusals, the first and the last 10 seconds apart or more, however far apart they came; the node
  is held full from outside), `area_full` for a party (one area of the listener, that party's API path or its host,
  has refused calls by the same rule: its share, one of its parts for calls with no verified credential, or its
  enrolments were full; `area_full` for `-` is the API host's other routes, for `probe` the probe's own places). Each
  of the two is told once an hour at most: it holds an hour from its start however often the area fills and
  empties meanwhile, and its stop counts the episodes that came after the first (`... more <n>`). Inside the hour
  an episode that begins after 10 minutes or more of quiet is told once, `again <rule> <party> <deployment> <UTC
  time> more <n>` (six an hour at most), so a second attack is not hidden by the first; and `alerts` lists beside
  it whether the area is full now, the episodes so far and the time of the last refusal,
  `probe_statement_refused` (a call of the probe's till carried statements of the second host
  with no signature that holds: none was taken), `clock_unsynchronised` (not told within `VERIFIER_BOOT_CLOCK_GRACE` seconds, 120 unless said, 0 to 600, of a
  start the host's boot mark says is the host's own: its kernel's clock is not yet synchronised then; the guard
  waits for a synchronised clock all the same, as at any time, and nothing is noted), `sweep_stalled` (no sweep
  completed for 30 seconds), `configuration_not_loading`,
  `disk_low` (less than 15% free), `restart_unannounced`, `restart_by_watchdog`, `test_alert` (the operator ran
  `alerts test`: it ends by itself after a minute, and means nothing else), `internal_error` (an error of ours
  that no route handled answered a request with 500), `guard_failed` (the automatic stop could not judge, or the
  start's own occurrence could not be noted: after three looks in a row, or at once for the start, the service
  stops; see "The automatic stop"), `revocation_list_down:<digest>` (a CRL distribution point
  whose refresh and retries failed), `revocation_list_unusable:<digest>` (its CRL is of a form the verifier does not
  read, or was signed with another key than the point's), `revocation_list_scope:<digest>` (its CRL is of a scope
  that is no point's: an issuing distribution point that names no URL), `revocation_list_rolled_back:<digest>` (its
  CRL is older than one taken there before: below the floor of its scope, or issued before the one held),
  `revocation_list_old:<digest>` (its CRL was issued longer ago than `VERIFIER_CRL_AGE_MOST`), `host_restarted`
  (the host was started again: its boot mark is new), `notice_dropped` (a line neither of
  the two channels took in seven days), `applied_set_not_taken`, and the guarded rules of "The automatic stop";
- per party: `hint_internal` (an error of ours while an answer was checked), `verdict_status_unmapped`,
  `verdict_status_unavailable`, `verdict_status_stale`, `failure_share_high` (more than 5% of at least 20 fetched
  sessions in ten minutes ended as try again or met an error of ours), `issuer_not_listed` (at most once an hour:
  anyone with the code can cause it), `issuer_certificate_ended:<entry>` (a card from a listed issuer whose
  certificate has run out), `issuer_certificate_revoked:<entry>` (a card signed under a certificate its CA
  revoked), `revocation_points_full:<entry>` (an issuer entry names more CRL distribution points than are looked
  after for it), `revocation_try_again:<entry>` (a CRL distribution point of the entry cannot say now that a
  certificate is not revoked: its cards are try_again), `customer_line_dropped` (a line one of the party's channels
  did not take in seven days: the operator log names whether any other took it), `party_without_key` (a live
  party applied without an API key or an audit key: it cannot pull its record nor hold its switch);
- per status list: `status_list_down:<entry>:<digest>` (a refresh and its three retries failed),
  `status_list_old_when_fetched:...` and `status_list_old:...` (its issuer has stopped publishing);
- thirty, fourteen and three days ahead: `expires_in_<n>_days:issuer_root:<entry>`, and the same for the
  certificates the issuer was last seen to sign a presentation and a status list with.

`VERIFIER_COUNTERS_PORT` (9100 unless said) serves every party's counters as text (`party month counter value`)
on 127.0.0.1 only, and the readiness the operator alone is told at `/ready`. Where several processes share a
host, the first to start serves them.

**The process's log** is written so that nobody outside can flood it. Every value a request names (a session's
id, a handle, a response code, a till's secret, token or enrolment code) is checked for the form the verifier
makes before it reaches the store or a log; one of another form is unknown, as an id nobody made is. A client
that hangs up before its body arrived is gone, and nothing is said of it. An error of ours that no route handles
answers 500 with the fixed body `{"error": "internal_error"}`, writes one line (its type and place, never its
message, nor anything of the request) and starts `internal_error`; the server in front is given nothing to write.
A line said again within a minute is counted and not written again, and the count is written once the minute has
passed; the lines carry fixed words, field names, exception types and places, so a flood of requests that each
make the same line writes two lines a minute, and the host's journal, which keeps the container's log (2 GiB at
most, with a rate limit per service: see docs/VERIFIER-OPERATIONS.md), cannot be rotated away from outside. A path that no route has and a method a route does not take answer the same 404 as a route that refused
(`{"detail": "not found"}`), and the application sets no `Server` header; the server and the proxy in front are
told not to either, in the deployment's configuration (uvicorn `--no-server-header`, and the proxy drops its own).

The log does not say why a card was not accepted: a refusal for the card's own state (ended, not yet valid,
revoked, suspended, without a status) and one for a party's rule are written `refused: not_accepted`. The usage
counters, per party and per till and never per session, tell accepted, refused and try again apart, and the hints
by their code; they do not tell one refusal from another.

A start is told as `restart_unannounced` unless the operator's procedure announced it with a new deploy mark (see
above). A crash within fifteen seconds of an announced start reads as part of it. Where several
processes run over one data directory, they must start within those fifteen seconds of each other, or the later
ones are told as unannounced; the pilot runs one process.

The order of the two channels in the file means nothing, and a channel added while a rule holds is told that it
holds. After a restart, what was said of a status list or of a party's failure share stands until the new process
knows better: it has fetched the list or run out of retries, or has watched ten minutes of that party's sessions.

## A pilot deployment

With `VERIFIER_ENV` set to `test` or `live` the verifier runs another way, meant for a paying party. What changes:

- **Configuration by command.** Each party is one file `<id>.json` in the directory `VERIFIER_PARTIES`, with the
  files it names beside it (`src/cunho_verifier/applied.py` describes the fields a pilot party has beyond the
  demo's). Nothing is read from those files while the verifier runs. `python -m cunho_verifier apply` validates
  every file and writes one authenticated set, `applied.json`, or changes nothing; the process reads only that set,
  at a start and when the command tells it to (SIGHUP), and takes it only if all of it holds. A typo can neither
  stop nor alter a party.
- **Keys kept wrapped.** The request-signing key of each party and the master secret lie in `keys/` of the data
  directory, wrapped under a node key that is in a file outside it (`VERIFIER_WRAP_KEY_FILE`) and outside every
  backup. The data directory, the database or a backup alone yields nothing usable.
- **A host and a certificate for each party.** A party's request and response endpoints are on
  `<party id>.<VERIFIER_DOMAIN>`, and its requests are signed with its own key under the certificate in its slot.
  The API is on the host of `VERIFIER_URL` only. The demo till is not served.
- **A verdict only its reader opens.** A start returns a `handle`, once. The request is read and acknowledged only
  with it (`Request-Handle: <handle>`); a wrong party, a wrong handle and an unknown id are all 404. The verdict is
  stored sealed to a key derived from the handle, so the verifier itself cannot open it at rest.
- **An end date.** No session is started for a party after its `rp.until`, nor while the certificate in its slot
  is outside its validity; `/readyz` on the party's host says so. The offline root (`tools/pilot_root.py sign`)
  issues a party's certificate for 90 days at most (`--days` 1 to 90, a hard limit: the contract promises it; more
  is refused) and never past the instant its `rp.until` ends
  in the party's own time zone (`--not-after-utc <YYYY-MM-DDTHH:MM:SSZ>`, which `cert request` prints in the command
  to run there, computed as the process computes it; `--not-after <YYYY-MM-DD>`, for use by hand, names a day that
  ends in Lisbon); a last day that ends in less than 24 hours is refused, with a message. `cert load` refuses on
  the node too a certificate valid for more than 90 days, or past the party's last day (each with an hour of slack). The operator is told thirty, fourteen
  and three days before a slot's certificate ends (`expires_in_<n>_days:deployment_slot_certificate`): a third of
  its life to have the next one signed and loaded.

The commands, each run on the node with the process's own environment (and `VERIFIER_PARTIES`,
`VERIFIER_TEST_ROOTS`):

```
python -m cunho_verifier init                      once: the master secret and an empty applied set
python -m cunho_verifier apply                     validate every party file; write the whole new set or nothing
python -m cunho_verifier cert request <party>      a new key for the party's slot, and its certificate request
                                                   (--new to make another while one waits for its chain; --out <file>
                                                   writes the request alone to the file, the signing hint to the
                                                   terminal)
python -m cunho_verifier cert load <party> <file>  put the signed chain and that key in the slot
python -m cunho_verifier key rotate k0             write every key again under the next node key
python -m cunho_verifier key rotate master         a new master secret; the applied set authenticated under it
python -m cunho_verifier counters --export         the usage counters as JSON (and --import <file>)
python -m cunho_verifier counters --forget <party> delete every counter of a party that has left the set
python -m cunho_verifier backup check <folder>     whether the keys and the set of an unpacked backup's data folder
                                                   open under this node's key (asked after key rotate k0, and
                                                   before a restore); changes nothing
python -m cunho_verifier alerts                    the alert rules that hold now, and each guarded occurrence that
                                                   waits (recorded as shown, with a code that confirms exactly those);
                                                   where the host's login mark holds a login the process has not read
                                                   yet (yours, a moment ago), it waits up to 15 s for it first
python -m cunho_verifier alerts test               have the process send one line (test_alert) to every channel;
                                                   its end follows a minute later
python -m cunho_verifier log note <text>           one line of the operator's own in the operator log
python -m cunho_verifier alerts test <party>        one test line to the party's customer channels
python -m cunho_verifier alerts confirm [<code>]    you have read the guarded occurrences alerts (or present, or
                                                    resume) showed you with that code (without one: the last set
                                                    shown on this node, in any terminal); those wait no more
python -m cunho_verifier present                    a sign of life
python -m cunho_verifier absence on <YYYY-MM-DD>    away until the end of that day (Lisbon), at most
                                                    VERIFIER_ABSENCE_MOST days (3 unless said)
python -m cunho_verifier absence off                back
python -m cunho_verifier resume                     start the service again after it stopped (by itself, or stop)
python -m cunho_verifier stop                       stop the service yourself (reason operator), after a log note
python -m cunho_verifier crl forget <digest>        forget a CRL point's floors and held CRL (the CA renumbered)
```

A command holds a lock on the data directory and appends a line to `operator.log` (the three that only read,
`till list`, `backup check` and `alerts`, append none; `alerts` reads, and writes one thing in the store: which
guarded occurrences it showed, which is what the next `alerts confirm` confirms). It either does all of what it
says, or changes nothing and exits 1 saying `nothing was changed` and why. A certificate load writes everything it
needs beside its place first and only then moves each file in, so a full disk or an interrupt leaves the keys, the
chain file and the set exactly as they were. Two situations exit 2 and say what is so: something was done (a set applied, a key
written, an enrolment made, counters imported or deleted) but the log or the terminal could not be written to; and a certificate load cut short while its files were being moved in
(the node lost power), which the same command, run again, completes. No other certificate can be asked for until
it is, and a start in between serves every other party. A party's private key is made on the node by `cert request` and never leaves it:
only the certificate request and the signed chain travel to and from the machine that holds the pilot root. A
`test` deployment trusts only the roots of `VERIFIER_TEST_ROOTS` and a `live` one none of them. A process does not
start without an applied set its own commands wrote, for its own environment; and never on a key that ships in
this repository (`tools/shipped_keys.py`). A party whose key is missing or is not the one its certificate names (a
certificate load was cut short) is held apart at a start: it is not ready, the alert `slot_key_unusable` names it,
and the other parties are served; the same holds for a party whose key is not a usable signing key at all. A
party's certificate goes into its slot only if a pilot root of `VERIFIER_PILOT_ROOT` issued it; to replace the
root, name the next one beside it in that file and move the parties to it one at a time.

A rotation of the node key that was begun and not finished leaves copies of the keys under the next node key
(`keys/*.newk0`), and commands that write a key then ask for `VERIFIER_WRAP_KEY_NEW_FILE`. To abandon it, run
`key rotate k0` again with a next key you hold, swap the files and restart, or delete the `*.newk0` files. A pilot process also needs
`VERIFIER_ALERTS_FILE`, `VERIFIER_PILOT_ROOT` and `VERIFIER_DOMAIN_EXPIRES`: someone to tell, and the dates to
warn of. A party whose certificate runs out is not ready, and the others are not affected. A container's health
check asks `/healthz`; `/readyz` answers only on the API host and on a party's own.

The pilot root is made and used on a machine that is kept offline (`tools/pilot_root.py make <folder>`, then
`sign <folder> <request> <chain>` for each certificate request): it shows what it is about to certify and asks
before it signs.

## The automatic stop

The service is run by one person with no deputy, and protects itself when that person does not react
(`src/cunho_verifier/guard.py`). It stops by itself:

- `unconfirmed_alert`: a start line of a guarded rule has not been confirmed (`alerts confirm`) within four hours
  (`VERIFIER_CONFIRM_WITHIN`, in seconds);
- `no_sign_of_life`: no `present` for two days (`VERIFIER_LIFE_WITHIN`, 48 hours unless said); a new node counts
  from its `init`, or from its first start. Two days are shorter than a weekend: a `present` on Friday morning
  means a stop on Sunday morning, and every customer is told. Over a weekend the operator either gives a sign of
  life once on Saturday or Sunday, or says on Friday `absence on <Sunday>` (within the three days at most; a guarded
  event then stops the service at once, and the customers see `absence on`). `present` and `alerts` print the
  moment the next stop would come, with its day and time in Lisbon, so that it is never a surprise;
- `absence`: while an absence is on (`absence on <day>`, until the end of that day in Lisbon, at most
  `VERIFIER_ABSENCE_MOST` calendar days ahead, 3 unless said), any start line of a guarded rule stops it at once.
  During an absence the sign-of-life rule is suspended: it does not stop the service, and it counts again from the
  end of the absence (`absence off`, or the end of the day, which the operator log then records), so two days
  after that without `present` it stops. `absence on` is refused while a start line waits (it would stop the service
  at the next look): run `alerts`, read it, `alerts confirm`, then `absence on`. The signal lines still go to the
  parties during an absence, and the absence itself is told to them (`absence on`, `absence off`);
- `restored`: the node was restored from a backup. The restore procedure writes the mark `VERIFIER_RESTORED_MARK`
  (`/run/marks/restored` in a pilot), one line `<32 hex digits> <UTC seconds>`, root-owned, read like the other
  marks (a regular file of at most 100 bytes); a start that finds a value it has not seen stops the service with
  this reason before it serves (`service_stopped restored <UTC time>` to every channel), and only `log note` and
  `resume` start it. A file there that does not read as a mark (too long, garbled, a directory, unreadable) stops
  it the same way: only an absent file means "not restored". The mark stays where the restore wrote it: a node
  whose `requests.db` is lost later for any other reason (a disk replaced, the file deleted) starts `restored` too,
  which fails safe; note the cause and resume as after a restore;
- `operator`: the operator stopped it himself, `stop`, after writing its cause with `log note` (a note of his own,
  of the last 24 hours, written since the service was last resumed or stopped; the notes the year's closing writes
  by itself do not count). It is the same stop: `service_stopped operator <UTC time>` to every
  channel and every party's, kept through restarts, and ended only by `resume` after a note written after its line
  (`stop#<id>: the service is stopped by the operator (operator)`). It is what the operator uses for an absence
  longer than `VERIFIER_ABSENCE_MOST`; `absence on` beyond it says so. And it is how he stops the service at once
  during an incident: `log note <one line, written then>` and `stop`, two commands, and every party is told. An
  incident stop is always the service's own stop, never the container's: a container stopped by hand tells no
  party, and its next start is a `restart_unannounced`.

The settings that decide the stop (`VERIFIER_CONFIRM_WITHIN`, `VERIFIER_LIFE_WITHIN`, `VERIFIER_ABSENCE_MOST`,
`VERIFIER_CRL_AGE_MOST`) are kept in the store and written to the operator log by the process, in a line of its
own form, `<UTC time> settings: confirm_within=… life_within=… absence_most=… crl_age_most=…` (a `log note` is
`<UTC time> note: …` and is never read as one). At each start the process compares its values with the last such
line of the operator log, or, after a year's closing, of the newest closed year's file, or else with the store's
row; where they differ, every party hears `change settings <UTC time>` at that start. The current log always has
the line (after a closing, it is the first line the process writes there). Only a node's very first start tells
nobody. `alerts` prints the values in force. The operator is root on the node, so this does not keep him from a
change: it makes every change one the customers see at the next start.

What the software cannot do: nothing in it can keep the operator from running `present` or `alerts confirm` from a
script, without reading anything. That is forbidden by the contract, not by the code; the `present` and `confirm`
lines each party hears are what lets the customer's staff notice a mechanical pattern, and ask.

The guarded rules are those that mean that someone may be inside, or that the service may be saying a wrong yes,
and that only the operator, the host or the probe can start: no request from the internet, and no holder of a
card, can. Each is proved by a test (`tests/demo/test_verifier_guard.py`). Every occurrence of a guarded rule is
noted, whether or not its alert was already on, and each is a record of its own (rule, party, moment), never merged
into one that already waits: an unannounced restart every few minutes keeps the alert on all along, and each
restart waits for the operator from its own moment; a second administrator login ten minutes after the first is a
second line, which confirming the first does not confirm:

- `restart_unannounced`: the process started, and neither a new deploy mark nor a new boot of the host announced
  it (a crash, or a hand). A start whose kind cannot be told (the store busy: three tries, each waiting two
  seconds at most for the store, a second apart, so about ten seconds) is taken as this one: it fails closed. If
  that occurrence itself cannot be noted after three tries, the service stops (`unconfirmed_alert`, with
  `guard_failed`), in the store if it can be written and in the process until it can. The host writes `VERIFIER_HOST_BOOT_MARK` (`/run/marks/host-boot` in a pilot) at each
  boot with a new value: a start that finds a value it has not seen is the host's own restart (`host_restarted`,
  an alert only), so a provider's maintenance or an automatic update does not stop the service during an absence;
- `admin_login`: an administrator logged in on the host. The host's hook tells the channels itself, and writes the
  mark `VERIFIER_ADMIN_LOGIN_MARK` (`/run/marks/admin-login` in a pilot), one line `<32 hex digits> <UTC seconds>`;
  a value the process has not seen, however old (the process may have been down), starts the rule here, with no
  second line to the channels. An administrator's login on the second host, which holds the readable backups, is
  the same rule for the party `second-host` (shown so by `alerts`): that host's hook writes the same kind of mark,
  the probe reads it (`PROBE_ADMIN_LOGIN_MARK`) and passes each new value on its own call (see "The probe and the
  second host");
- `probe_refuse_failed`: the probe's revoked card was accepted (the probe says so on its own call, as its enrolled
  till: no other till, and no request without that till's cookie, can);
- `applied_set_not_taken`: an applied set the process could not take, at a start or when a command signals it.

The node judges a round of its probe only when every presentation in it, since the probe's last signed call, ended
in a verdict, accepted or refused. A presentation that ended in an error of ours (5xx, a store that failed, a
bound's refusal, a body not in time; counted in the process's memory, whatever the store does), or a session of the
probe's that got no such verdict, leaves the round not judged, neither way. The operator is told
(`probe_round_unjudged`, an alert only), and the next whole round judges.

Kept out, as alerts only, because someone other than the operator, the host or the probe can start them, and a
stop on them would let that someone stop the service every night:

- `issuer_certificate_revoked:<entry>`: any holder of an old card under a certificate its CA revoked starts it by
  presenting the card (a CA supersedes or holds certificates as a matter of course); the card is refused, so the
  service says no wrong yes;
- `till_cookie_unknown` (six requests with made-up cookies), `internal_error` (any request that finds an error of
  ours; it never gives a yes), `hint_internal`, `sessions_flooded` and `issuer_not_listed` (anyone who reads a
  code), `restart_by_watchdog` (a process held up by load from outside), `host_restarted` (the provider), and
  `customer_line_dropped` / `notice_dropped` (a channel that did not take a line for seven days).

`internal_error` is one rule for every error of ours: while it holds, a second error at another place sends no
new alert line (its own line in the log, which names the place, is written). This is left as it is.

Stopped means: no new session is started for any party, nor at the demo till; a start at the API and at a till is
answered 503 `{"detail": "service_stopped"}`, and every till says "Indisponível: use a alternativa" ("Not available:
use the alternative"), which sends the person to the party's own procedure. Sessions already open finish. Nothing else
changes: the keys, the applied set, each party's `rp.until` and the counters stay as they are, and `/readyz` says
what it said (the process is healthy; the loopback `/ready` says `stopped`). The stop is kept in the store, and is
written in the operator log with its reason and time: a restart does not start the service again.

Nothing is judged while the clock is not known to be synchronised (`clock_unsynchronised` holds then), and no stored
moment counts as later than now: a sign of life, or a start line, written while the clock was ahead counts from the
moment the clock is right again, so a clock set back never puts the next stop further off than its own limit. The
administrator's login mark is not read meanwhile either: a login while the clock is not synchronised is noted at
the first look after it is, with that moment. That is bounded, and closed: while the clock is not synchronised
every new session is refused (`not_ready`), `clock_unsynchronised` is alerted, and once it is right the login waits
its four hours from then (a stop already due is made at once).

Only the operator starts it again, with `resume`, which is refused until the operator log holds a `log note`
after this very stop's line (its cause). Each stop has an id, written in its line (`stop#<id>: the service stopped by
itself (<reason>)`) and kept with it; the id is above the last the store gave and above every one the operator log
holds, so after a restore (`requests.db` is not in the backup, and its numbering starts again) no stop takes the id
of an older line of the restored log. `resume` goes by the order of the lines, never by their times, so a stop
written while the clock was wrong is resumed all the same, and a note written for an earlier stop never does. If
the stop's line could not be written (a full disk), `resume` says so, and needs a note read from the end of the log
back to the first line older than the stop's moment, never past the last `resume`. It clears the stop, takes a
sign of life, and sends the line below.

Nothing is confirmed that no command showed the operator, by `alerts confirm` or by `resume`. `alerts`, `present`
and `resume` each record exactly the occurrences they printed, under a code they print with them. `resume`
confirms an occurrence only if it both waited when the service stopped (kept with the stop) and was shown by a
command before (`alerts` or `present` since it was noted, or an earlier `resume`): each is printed and logged.
While one that waited at the stop had not been shown by any command (a login noted two minutes before a stop for
want of a sign of life, say), `resume` refuses: it exits 1, the service stays stopped, nothing is confirmed and no
line goes to any channel; it prints those occurrences (which shows them) and says to run `resume` again. The next
`resume`, after the same note (one note after the stop's line is enough for both), confirms them with the rest and
starts the service. So no stop and resume follow each other on the parties' channels for an occurrence the operator
had not read. Running `alerts` before `resume` saves that second `resume`, and is not needed otherwise. An
occurrence noted after the stop is printed as still waiting: it keeps waiting from its own moment, and `alerts
confirm` is needed for it. `alerts confirm <code>` confirms exactly the set the command that printed that code showed, in that
terminal, whatever another terminal was shown since (a code lasts a day); `alerts confirm` without a code confirms
the last set any command showed on this node, so with two terminals open use the code. Each confirmed occurrence
is printed and logged (rule, party, time); one not in the set is printed as not confirmed, and still waits, its four
hours counted from its own moment.

What waits is read whatever the form of its row: a row of an earlier layout is read for what it says, and one that
does not read at all is an occurrence due at once, which `alerts` shows as a row that does not read and `alerts
confirm` takes away; no row can make the guard raise. If judging raises all the same, for whatever reason,
`guard_failed` holds, and after three looks in a row the service stops (`unconfirmed_alert`, its line says the
guard could not judge); where even that stop cannot be written, the process holds it, refusing every new session,
until the store takes it. At most 1000 occurrences wait; past that, one row `occurrences_not_kept` stands for all
the others (a new one once it was shown), so confirming what was shown never confirms one that was not. `present` first prints every alert
start since the previous sign of life, guarded or not (rule, party, time), and logs how many it showed. `alerts`
says whether the service is stopped, when the last sign of life was and when the stop would come, the absence, and
each occurrence that waits with when it would stop the service. Each of these commands writes its line in the
operator log, and exits 2 when it changed something and could not.

When it stops and when it starts again, one line goes to the operator's two channels and to every party's
customer channel, with the reason in fixed words and no personal data:

```
service_stopped <unconfirmed_alert|no_sign_of_life|absence> <UTC time>
service_resumed <the reason of the stop it ends> <UTC time>
```

(`service_stopped absence` tells every party that the operator is away; that is what the contract says.)

**What it does not do.** It guards against the operator's absence, not against someone already inside the process:
its state (the stop, the start lines that wait, the sign of life, the marks it has seen) is in the store the
process writes, and someone with the process's rights can delete those rows. The watchdog's note, at least, is out
of that reach in a pilot: when the container ends with code 70 (the watchdog), a unit of the host writes
`VERIFIER_WATCHDOG_MARK` (`/run/marks/watchdog`, one line `<32 hex digits> <UTC seconds>`), and a start counts as
`restart_by_watchdog` only for a value it has not kept yet, of the last five minutes (300 seconds) before the start.
A `watchdog` file in the data folder counts for nothing there, and a boot mark counts only when the kernel's uptime
agrees with it, so deleting the store's rows of the marks does not make an old mark count again: a hand inside the
container cannot turn its restart into `restart_by_watchdog` or `host_restarted`; it stays `restart_unannounced`,
guarded. (It can delete the rows of the stop and of the start lines that wait: the limit above.) In the demo's mode
(no such setting) the process's own note in the data folder is read, as before.

A restart of the container by Docker after the kernel ended the process for want of memory, or after the Docker
daemon itself was restarted or upgraded without a reboot of the host, writes no mark: it is `restart_unannounced`,
and so stops the service at once during an absence.

**A restored node starts stopped.** The stop, the occurrences that wait, the sign of life and the marks seen are
in `requests.db`, which no backup holds. So the restore procedure writes the restored mark (above), and the restored
node starts stopped (`restored`): nothing the guard held is lost silently. The operator reads what waits
(`alerts`), writes a `log note` (why, from which backup) and runs `resume`.

## The hosted till

A party that has no software of its own to show a code uses a till the verifier hosts: a page on the party's own
host (`https://<id>.<VERIFIER_DOMAIN>/till`) that shows one code at a time and the result of whoever scans it. It
exists only in a pilot deployment.

**Enrolling a device.** A device becomes a till by three steps, and the operator holds the last one.

1. `till add <party> <query> <label>` prints a link, good for ten minutes. The one-time code is in the link's
   fragment, so it reaches no server until the page posts it.
2. The link is opened once on the device. The device gets a token in the cookie `__Host-till` (HttpOnly, Secure,
   SameSite=Strict, 400 days; the verifier keeps its SHA-256) and shows six digits. The cookie opens nothing yet.
   A second opening of the same link is told "already used" and gets nothing. `POST /till/enrol` reads the code
   first: its body (512 bytes at most) arrives whole within 1 second (408 otherwise), one unfinished enrolment at a
   time from one address; and only a code that matches a pending enrolment takes one of the 4 places of the party's
   enrolments, so strangers with no code never keep the device with the right one out. A wrong code and no
   enrolment pending are answered alike (404), after the same reading.
3. The party's contact reads the six digits to the operator, who runs `till confirm <till id> <digits>`. Three
   wrong codes void the enrolment. The till is then one line of the applied set: it is in the backup and survives a
   restore. `till revoke <till id>` ends it at once, and `till list` names every till and every enrolment that
   waits, by id, party, query and place (never a token or a code).

**What the page does.** It asks for a code when it loads, polls once a second, and asks for the next code as soon
as a result arrives or the code runs out; nobody presses anything. A till holds one session at a time: a new code
ends the one before as `replaced`, and a second window of the same till is told that another window took over. A
code nobody fetched in a minute is rotated; one a wallet has fetched is left alone until it ends, because someone
may be using it. A till may ask for 12 codes a minute; past that the code on screen stays.

**What it shows.** A result at full size for five seconds (green, red or amber, a sentence, a number that counts
results since the page loaded), then a strip of the last three for a minute. Only an accepted result shows claims,
and only those the query names in `till_display`: the verdict of a till session holds nothing else, cut to 80
characters and without control or direction-changing characters. A response that fails before a verdict is a hint:
an amber line for five seconds, and after two on one code the party's `fallback` line in large type. While the
verifier cannot judge a card (a status list not fresh, the clock, the party's certificate), or the device is not an
enrolled till, the page says "not available", shows the `support` contact, and returns to a code by itself.

**Who may call it.** The page's three calls (`POST /till/sessions`, `/till/poll`, `/till/ack`) need the cookie of
an enrolled till of that party (401 without), an `Origin` equal to the party's own origin and, where the browser
sends it, `Sec-Fetch-Site: same-origin` (403 otherwise). A session's result is read only with the secret its code
came with, by the till that made it (404 otherwise): the id in the QR code proves nothing. More than five calls in
ten minutes with a cookie that is neither a till's nor a pending enrolment's start the alert `till_cookie_unknown`
for that party: the page of a revoked device, or someone trying tokens.

**What the person is told, and how little is asked.** The party's file may carry a `notice` (up to 400 characters
in each language): who asks, what is read, what is kept, the alternative. The till shows it under the code, and
`apply` shows the notice for the operator to read whenever it changes, and warns at every run while a party with
a till has none, because that information is owed to the person by the party that asks. Ask and show as little
as the check needs. A query lists its claims itself, and should list only what its rule reads (for a student
card, the status and the validity date; the examples in this repository ask the institution too, to show it).
`till_display` is empty unless the party sets it, so that an accepted result shows a green "accepted" and nothing
of the card, and the copy kept for the till for at most 60 seconds holds an outcome and no attribute (a refusal
holds its code and, for a rule, the name of the claim, never a value). Nothing shown to the public should call the
service or the code an "EU wallet" check while the party is not a registered relying party.

**When a party leaves.** Taking a party's file away and running `apply` removes the party from the set; its
request-signing key stays, so that a file moved by mistake costs nothing, and `apply` names the command that
destroys it: `key forget <key>` (it says the same when a party changes to another key). The command takes the
key in the slot, the one kept from before a renewal, one that waited for a certificate, and what a certificate
load that was cut short left behind. It is refused while a party of the set, or a party file still in
`VERIFIER_PARTIES`, names the key. After it, nothing is left on the node that could sign in the party's name;
copies in earlier backups open only with the node key. Coming back means a new key and a new certificate.

**The sentences.** Everything a person reads comes from one catalogue (`src/cunho_verifier/texts.py`): the lines
around the code and one sentence for each outcome and each code, in Portuguese and in English. A party that names
both languages has every line said in its first language and, under it, in its second: its own lines (fallback,
notice) as well as the catalogue's. A card that is not accepted because of its own state (ended, not yet valid,
revoked, suspended, without a status) or because of the party's rule gets one and the same sentence on the till,
and the till is told one code for all of them (`not_accepted`): the screen is read by the cashier and by the queue,
and which of these it is is the holder's business. The code itself is in the answer to
the party's own software, never on the screen. No raw
code is shown: a code without a sentence gets a general one. A party's own words go in as plain text: its `name`,
which is also what a wallet shows as who asks, and its word for the place, kept in brackets after "neste local" so
that the sentence reads well whatever the word's gender. `apply` prints these lines (`read <party>: ...`) whenever
a party's name, words, fallback or support contact are new or changed, for the operator to read before telling the
party it is live. The `reason` of the API's answers is the same sentence.

The page is served with `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self';
base-uri 'none'` and `Referrer-Policy: no-referrer`; its script and style are files of their own; it sets no other
cookie and loads nothing from anywhere else. Counters are kept per till as well as per party.

## Budgets

Every limit on how often something may be asked is a token bucket: a rate with a burst, never a total. A flood is
refused while it lasts (HTTP 429) and then the door works again. The buckets are in the process's memory and are
full after a restart (`src/cunho_verifier/budget.py`).

| Whose | Rate | Burst | Why |
|---|---|---|---|
| A hosted till's new codes | 12 a minute | 12 | an idle till uses one a minute, a queue one per result |
| A party's new sessions, API and tills together | its `per_minute`, default 120 | the same number | |
| One session's fetches of its request object | 4 a second | 12 | a wallet needs one to three |
| One session's posted responses | 2 a second | 8 | a wallet needs one |
| Requests that name no live session, by network range | 60 a minute | 120 | pilot deployments only |

A party also holds at most 600 open sessions at once. A fetch or a post over its session's rate changes nothing;
a session that has answered 429 twenty times is ended early and counted `flooded`, and its till shows a new code,
which whoever floods must read from the screen again. More than three such sessions of one party in ten minutes
start the alert `sessions_flooded`. A code is public while it is on a screen, so one code after another can be
spoiled by someone standing there: that cannot be prevented, and it is reported. (The two per-session rates hold
in the demo's mode as well; the count by network range does not.)

A network range is one IPv4 address or one IPv6 /48. Only requests that carry nothing of their own are counted by
it: a fetch or a post for a session that is not live, a till call or a till page asked for without an enrolled
till's cookie, an enrolment, an API call with a wrong key. A request on a live session, an enrolled till's call and a
party's call with its key are never counted by range, because a campus puts every student behind one address. No
address is kept: the bucket's key is a keyed hash of the range, under a key made new every day and held only in
memory. The address is the one the proxy sets, so the process must be started to take the forwarded header from
the proxy's address alone (`--forwarded-allow-ips <the proxy>`, never `*`), and its port must not be published.

Sizes: a posted response at most 255 KiB in at most 4 form fields (below the proxy's 256 KiB: a body the proxy
passes on whole is never one byte short of the verifier's limit); a start call 4096 bytes; at most 64
disclosures, nested at most 8 deep; at most 4 certificates in an `x5c`; a status token at most 256 KiB, and its
list 1 MiB decompressed (the decompression stops there, whatever the token would inflate to, and nothing
may follow the end of the compressed list, in either form); a CRL 1 MiB.

## A simulated wallet

`python -m cunho_verifier.wallet "<link>" --credential card.txt --key holder.pem` does what a wallet does with the
link in a code: it fetches the request object, checks that it is signed by the certificate it carries and that the
client identifier is made from that certificate (`x509_hash` or `x509_san_dns`; with `--root`, that the certificate
chains to a root you name), picks the claims asked for from the SD-JWT VC, binds them to the request with the
holder's key, encrypts the answer to the verifier's key and posts it. Asked for an mdoc (`mso_mdoc`), it takes the
mdoc's IssuerSigned in base64url as `--credential`, sends the items asked for as the issuer made them, and signs
the session's DeviceAuthentication with the holder's key. `--show` prints who asks and what for and
sends nothing; `--only a,b` shares less than was asked; `--error access_denied` declines. Without `--root` it
presents only when told `--trust-any`, because it would then answer whoever signed the request, which may be
anyone who made a link; and it presents a card of another type than the one asked for only with `--any-type`.
`--allow-http` takes a link to this computer (localhost) that is not https. It exits 2 when it answered nothing,
1 when the verifier did not take the answer. It exits 0 when the
verifier took the answer. It is for tests, for a party's developers and for the probe: it shows no consent screen
and is not a wallet to keep anyone's credentials in.

## The probe and the second host

A second host, at another provider than the pilot node, does three things.

**The probe** (`python -m cunho_verifier.probe`, `src/cunho_verifier/probe.py`). Every minute it acts as an
enrolled till of the party `probe` and as a wallet, through the public names: it asks for a code, answers it with
a valid card and expects `accepted`; asks again, answers with a revoked card and expects `refused` with the code
`revoked`: the probe's till alone is told the real code (it is no person's screen), so it proves that revocation
works; every other till is told `not_accepted`, and the API keeps the real code. It then asks `/readyz` on every live party's host. It writes one line for each party and minute
(`minutes.log`): `available` only if both checks passed and that party's host said ready.

- `probe init` makes the probe's own root, signing certificate, holder key and two cards, and a certificate of
  its own for its status list (`list.pem`, named by the list's URL, which the entry names in `status.signers`),
  and prints the issuer entry for the party file of `probe`. A probe made before it had one signs its list with its
  cards' key, and its entry says so (`one_key`), until `probe init-list-signer` gives it one. The node lets no other party trust that root, so a probe card can never
  satisfy a customer's query. The cards carry one claim and no end date.
- It also makes two mdocs (document type and namespace `app.foaap.probe.1`, one element `probe`), signed by a
  document signer of its own under the same root, which is their IACA: card 2 valid, card 3 revoked on the same
  list. It prints their issuer entry (`probe-mdoc`, with `probe-mdoc-sample.txt`), for a query `probe-mdoc` of the
  party `probe` (`format` `mso_mdoc`, `doctype` and `namespace` `app.foaap.probe.1`, `claims` `["probe"]`). A till
  enrolled for that query with `probe enrol-mdoc <link>` makes every round present the valid mdoc (accepted) and
  the revoked one (refused as `revoked`) as well; each of the round's two checks then holds only if it holds for
  both formats, and a revoked mdoc accepted is a wrong yes like a revoked SD-JWT VC. A probe made before has
  `probe init-mdoc`; without the mdoc till, the round presents SD-JWT VCs only.
- The probe's status list is a file it signs again every ten minutes (`public/status.jwt`), which a public https
  host must serve at the address in `probe.json`.
- `probe enrol <link>` opens a till's enrolment link as a device does and prints the six digits for
  `till confirm`; the probe's till is enrolled like any other.
- `probe run` is the loop; `probe once` is one round, printed; `probe report YYYY-MM` prints each party's
  availability in its opening hours: the share of measured minutes that were available. A minute with no line (the
  second host did not run), a minute in the first seven after the probe started, and a minute in which the host
  that serves the probe's own list did not give that list are "not measured", never available. A minute in which the
  party was suspended by its own switch (the node names those parties in its answer to the probe's own call) and
  the service worked is "suspended": counted apart, in the report's own number, never against the service and not
  in the share. A stop of the service, the operator's or its own, is "unavailable", suspended party or not.

The probe sends its own alerts by the same two channels as the node, once when a rule starts and once when it
stops:

- `node_unreachable`, at the end of the very round that found it, and never held back by the probe's start;
- `probe_accept_failed`, `probe_refuse_failed` and, per party, `party_not_ready`, each when it has failed twice in
  a row, so that one lost request tells nobody;
- `clock_differs`: the node's HTTP date more than 5 seconds from the probe's clock, taken at the middle of the
  request;
- `node_alerts_undelivered`: the node holds alerts that did not reach every channel, which nobody else would hear
  of. The node tells it to its own probe alone, on the probe's call as an enrolled till of the party `probe`
  (`POST /till/probe`), never on the public readiness answer. On the same call the probe tells the node when its
  revoked card was accepted (an alert to the operator, `probe_says_wrong_yes`; the guarded rule
  `probe_refuse_failed` only where the node itself saw it, above), and is told, of the parties it names as those
  it measures (`"measuring"`), which suspended themselves (and of no other), and whether the node stopped by itself: a stopped node's minutes are unavailable, and the probe's checks are not said
  to have failed. And it passes on every administrator's login on the second host, each its own: the login hook
  there keeps one root-owned file a login in its spool (`PROBE_LOGINS_DIR`, else `<PROBE_MARKS_DIR>/logins`; each
  file named `<UTC seconds>-<32 hex digits>`, holding the one line `<32 hex digits> <UTC seconds>`, kept a week),
  and writes the single mark (`PROBE_ADMIN_LOGIN_MARK`, the same line) as before. The probe keeps each value it reads
  in its own folder until the node took it, so none is lost when the next login writes over the single mark, and
  none is replaced by a newer one; it sends every one not told yet, oldest first, six a call
  (`"second_host_logins": [<line>, …]`), and remembers one as told once the node answered that it took it (`taken`
  or `known`, in its answer's `"second_host_logins": [[<line>, <result>], …]`), or refused it for good (`refused`: a
  login older than eight days, the node out of reach that long); `later`, or no answer, and it goes again at the
  next call, before any newer one (the spool's files already told are passed over by name, so a round reads the
  oldest 500 not yet told, however many were). The node takes each value once (a replay counts for nothing,
  `known`), only from the probe's own till in a signed statement (below), only of a moment of the last eight days
  and not ahead of its clock (`refused` otherwise: the probe then
  says `second_host_login_refused` to the operator, which ends by itself), at most six from one call and thirty new
  ones a minute (`later` past that: sent again, never dropped); it keeps each value two days. A value it does not
  take never refuses the call: the answer, and whether the service is stopped, always comes (a refused call once
  lost it, and the probe judged a stopped node's minute as its own checks failing). Each login taken is its own
  occurrence of the guarded rule `admin_login` for `second-host`, labelled and ordered by the login's own moment:
  no line to the operator's channels (the hook sent one), a `signal admin_login_second_host` line to every party
  for each, a stop four hours after the node took it if unconfirmed (never sooner, however old the login's own
  moment), and, for a login made during an absence, a stop at once. A login made before an absence began and told
  after it (the node was out of reach) does not stop the service as though it happened during the absence: it waits
  its four hours from when the node took it, as outside an absence, and stops the service then (`unconfirmed_alert`)
  if no one confirmed it.

  **The second host's statements are signed.** The second host's logins, its alerts (`second_host_alerts`), a
  wrong yes and the parties it measures (`measuring`) are taken only in a call signed by the probe's statement key,
  an EC P-256 key made on the second host by `probe init-statement-key` (its private half `statement.key`, mode
  0600, in the probe's folder, never anywhere else), whose public half the node holds (`VERIFIER_PROBE_STATEMENT_KEY`,
  a PEM file). One form, one header: `Probe-Statement: t=<UTC seconds, 10 digits>; n=<32 hex digits>; d=<the
  body's SHA-256, base64url>; s=<the signature, r and s, 64 bytes, base64url>`, ES256 over
  `cunho-probe-statement/2`, the moment, the nonce, the host, the path and the body's digest, each on a line of its
  own. Each value has one spelling: base64url without padding and with its spare bits zero, `s` in the lower half
  of the curve's order (the probe signs so). A statement whose moment is more than 300 seconds from the node's
  clock, whose nonce was seen in the last 660 seconds (past the last instant the window could take it again), or
  that is of another form or spelling, by another key, for another host or path, or over other bytes, is refused;
  with no key set, every statement is. A refused statement takes nothing: each item is answered `unsigned` (the
  probe keeps its logins for the next call), `measuring` is told nothing, the node's count of its probe's verdicts
  is neither read nor reset, and the operator is told (`probe_statement_refused`). Only a signed call is told the
  backlog and whether the service is stopped. `measuring` names only parties the node itself holds. The node
  witnesses a wrong yes only between two of the probe's signed statements (one round of its own). A probe with no
  statement key says so (`probe_statement_unsigned`).

  **Every call of the probe's tills is signed**, its codes, polls and acknowledgements too: the signature holds
  over the headers alone, so the node's bounds tell the probe's own calls from any other before a body is read.
  Signed, a call has the probe's 8 places, its till's own count, its codes (12 a minute for each of its tills) and
  `/till/probe`'s rate (one a second, 60 at once); a session such a call made has the probe's places for its
  wallet's calls. What someone who holds the probe's till cookie alone (a file on the second host) can still do:
  ask codes of a budget of its own (12 a minute, which never ends the probe's code on screen), call `/till/probe`
  at a rate of its own (one each 30 seconds, 10 at once) and be told nothing there, and hold calls among the 2
  places of every other call on the probe's host; it takes none of the probe's places nor its codes, takes no
  statement, stops nothing, signals nothing to any customer, and never opens the API, another party's till, or any
  session. A probe with no statement key is counted the same way (its own calls among the 2, its codes from the
  cookie's budget): it still measures, with no place of its own, and is not told the backlog nor whether the
  service is stopped. Whoever copies the probe's folder on the second host holds the cookie and the statement key
  together (`till-token` and `statement.key` are files of one folder) and is the probe to the node: it can state
  logins and alerts, and a signed login of now stops the service during an absence. That is what the second
  host's own login alerts are for: a login there is told to the operator by the host's hook before anything is
  copied, and the cure is the operator's (`till revoke` of the probe's till, a new statement key with
  `probe init-statement-key`, and its public half on the node);
- `probe_list_not_served`: the host that serves the probe's own list does not give that list;
- `probe_broken`: the probe's own files do not read (its till token, its key, its cards); `probe_cannot_write`:
  the minute could not be written; `probe_not_measuring`: past its start, it has measured nothing for a quarter
  of an hour, whatever the reason;
- `backup_missing`, where the node's backups arrive on the probe's host (`received` in `probe.json`): the newest
  is more than 26 hours old;
- `log_copy_missing`, in the same place: for ten minutes, at two rounds in a row, neither new lines of the
  operator log nor the word that the node's copy ran have arrived (the age of `log.seen`), so the newest lines
  exist on the node alone;
- `expires_in_10_days` and `expires_in_3_days` for the TLS certificate each public name presents (the proxy
  renews them by itself, so either means renewal has failed).

A probe that has just started, or that slept for more than three minutes (a second host that was off), says
nothing about its checks or about readiness until the probe party's host has answered ready once or seven minutes
have passed. When its own list was not served and is served again, only the two checks wait in that way: what the
probe says of the node and of each party's readiness goes on. What fails in those times is the probe's own doing,
and so is a minute in which its own files do not read: none of them is written as the node's. A round that runs
into the next minutes because the node hangs repeats a bad finding for each of them, and never a good one: that
the service was available was seen in the first minute only. A round during which this host slept or
its clock was stepped (its clock moved further than the time it was running) is written once, as not measured,
says nothing, not even that the node is unreachable, and leaves the probe as one that has just started; minutes
it slept through are not written at all. If the probe's own store cannot be written (a full disk), nothing kept
there could ever be sent: it then sends one line straight to both channels, at most every ten minutes. A probe that is started again while a rule holds goes on from there. `probe run` needs the alerts
file, goes on after a round that fails, and `deploy/pilot/cunho-probe.service` starts it again if it ends. The
node, for its part, starts `no_probe_session` when the party `probe` exists and three minutes pass without a
session of it: the probe is down, or nothing from outside reaches the node, or the party `probe` is not ready.

What this measures for a party: the node, the proxy, the process, the store and the engine (through the party
`probe`), and the party's own DNS name, TLS certificate, slot certificate dates, applied configuration and status
lists. What it does not: whether a real wallet accepts the party's request, the till device and its network, the
holder's phone, and anything at all while the second host is off.

**The copy of the operator log, and the daily backup** (`deploy/pilot/`). Both are run by timers on the node's
host, not by the verifier's container, which is read-only and has no SSH client.

- `log-copy.sh`, every minute: the whole lines `operator.log` gained since the last run, appended to the copy on
  the second host. The second host appends them only if all of them arrived, and the mark moves only when it said
  so: nothing is skipped, and nothing is half written. (If the connection is lost after the second host appended
and before it said so, those lines are sent again: a line may be in the copy twice, never missing. A run with
nothing new sends the one word `seen`; when neither has come for ten minutes, the probe says `log_copy_missing`.)
- `backup.sh`, once a day, and by hand at once after `key rotate k0`, `key rotate master`, `cert load` and
  `till confirm`: one archive, named by its moment, with the applied set (which holds the tills), the wrapped keys,
  the party files, the pilot root and test roots, the usage counters (`counters --export`), the operator log, and
  the node's proxy configuration, compose file and environment file. Never the node key, the alert tokens, or the
  store of sessions and verdicts: `CUNHO_NEVER` names the files that must never leave the node, and the run stops
  if the archive would hold an exact copy of any of them under any name. The wrapped keys open only with the node key, of
  which the owner keeps one offline copy.
- `receive.sh`, on the second host, is the only command the node's key may run there (a forced command in
  `authorized_keys`, with `restrict`): it appends an announced number of bytes to the log copy, or stores an
  archive whose SHA-256 was announced, and nothing at all if what arrived is not that; or, at the one word `seen`
  (a log copy that ran and had nothing new), it marks the moment and takes nothing. It reads, lists, replaces
  and removes nothing. A node that is taken over can add to the copy and cannot change it.

## The API

All calls carry `Authorization: Bearer <the party's key>`. An unknown party and a wrong key both answer 401.

**Credentials, one form each.** A party key comes in one `Authorization` header of one form, `Bearer <key>` (the
scheme in any case, one space, the key in RFC 6750's b64token characters, 256 at most: a key made as "The parties
file" says has that form); a till's token in one cookie, `__Host-till=<the token>`, exactly as the verifier sets
it (43 characters of base64url). Anything else is refused (400) before anything is counted: two `Authorization`
headers, two till cookies (in one Cookie header or in several), two `Probe-Statement` headers, another scheme, two
spaces, a quoted or escaped cookie, a cookie whose name is in another case or followed by a space. Both are parsed
once, by the verifier's outermost layer, and every route takes the value that parse found: no route reads a cookie
or a header for a credential itself, so what is counted and what authenticates are one value.

**Requests in flight and bodies.** Every request is counted from its headers, before its body is read, and
refused at once past its bound, without its body being read. A credential earns a count of its own only once it
verifies (a digest's lookup, made in a worker thread, never on the event loop that answers every request): 16 at
once for one party key (an API key and an audit key are two keys), 4 for one till's cookie. A request with no
credential, or one that does not verify, is counted on its client's network range (an IPv4 address, an IPv6 /48):
32 at once, of those 1 unfinished enrolment (`/till/enrol`), and 4 unfinished posts on one party's host over all
its sessions. A session (named by the whole path, `/request/<id>` or `/response/<id>`, on a party's host) has 4
posts and 4 fetches, apart, on that host only, while it is a live session of that party: any other id is a
stranger's call, counted in the strangers' part; and a method its path does not take (`GET` for `/request/<id>`,
`POST` for `/response/<id>`) is answered 405 before anything is counted. The API's read of a verdict is its
key's. Every request is also
counted on its area, 48 at once at most: a party's API path on the API's host, a party's host (its till and its
wallets' calls) and the API host's other routes are areas apart, so nothing sent to a party's host takes the places
of that party's backend, and no one party, key, till or address holds the whole listener; any name that is no
party's of the set held (a made-up `/v1/parties/<name>/` or host) is the one area `?`. And on the whole public
listener, `VERIFIER_IN_FLIGHT_MOST` (256 unless said, 16 to 4096). Calls with no verified credential have three
parts of each area, apart, 12 of its 48 each: the wallets' fetches, the wallets' posts, and every other call; so
held posts never stop a wallet's fetch, others never stop a wallet, and a party's enrolled tills and its keys
always keep 12 places whatever the rest hold. Together they hold at most two thirds of the whole listener. 429
past a request's own bound, 503 past an area's or the whole listener's. On the
probe's host the probe's own signed calls, and the wallet's calls on a session one of them made (its checks), have
8 places nobody else can take; every other call there has 2. `/healthz` and `/readyz` are never counted: they
never queue behind party work. An area refusing calls over 10 seconds or more of the last 30 is the alert
`area_full` for its party, the whole listener refusing them `listener_full`; each refusal is counted, and leaves a
log line (`busy: a call to the area <area> was refused at <bound>`), one a minute for an area at most, with the
number refused since, and never an address. Every body arrives whole within `VERIFIER_BODY_SECONDS` (5 unless said,
1 to 60), or the call is answered 408 and the connection ends; an answer given before a body arrived whole ends its
connection too. A body sent with no verified credential is at most 2048 bytes (a wallet's post, 255 KiB) and
arrives whole within 2 seconds (or `VERIFIER_BODY_SECONDS`, if less), chunked or not; a wallet's post sends its
first bytes within 1 second. A body whose `Content-Length` is past its limit is answered 413 before any of it is
read, and one that sends more, the moment the byte past the limit has been read. Each part of an
answer is taken by its caller within 5 seconds, or the call is dropped and its places freed: a caller that never
reads holds nothing. In front, the proxy takes a request's whole body before it calls the verifier, and the
verifier's whole answer at once (`request_buffers`, `response_buffers`): an unfinished post never reaches the
verifier, and a slow reader holds the proxy only. The proxy's buffer (320 KiB) is larger than the body it lets
through (`max_size`, 256 KiB), never the same: a body that fills a buffer of exactly its size is passed on with
the rest still to come, and a client that then sends nothing would hold a place of the verifier after all.

**Capacity, as measured.** The process is one uvicorn worker on one core. A completed wallet's post costs at most
about 35 ms of that core (a sealed answer of 250 KiB of hostile JSON, a card under the sender's own key and chain
with 64 disclosures and 4 certificates), all of it before any issuer's signature is asked: nothing a stranger sends
reaches a status list, a CRL or the store beyond one hint row. The answers are checked on 8 threads for the whole
node, and Python runs them one at a time: about 75 such costly posts a second for the node in all. Keeping a
party's wallets' posts full that way takes some 75 posts of 240 kB a second (18 MB/s) on some 40 live sessions:
a flood by volume, met in front like any other. Small whole requests from one address at up to 1000 a second left
every honest call answered, its latency unchanged.

**What these bounds leave.** Many addresses at once are a flood, and no count here meets one: the bounds of a range
hold one address, the parts of an area hold callers apart, but enough addresses, each within its bounds, fill a
part of one party for as long as they keep it up. A flood is met in front of the node, by the provider's firewall
(or its DDoS protection) and the proxy; `area_full` says it is happening, and to which party. A wallet's answer
(`POST /response/<id>`) is a call with no credential: it is counted in its party's wallets' posts, and its
session's 4 posts are shared with whoever else read the code on the screen. Nothing in the post tells the wallet from anyone who read that code: the id is in the QR code, and
everything the wallet knows before it posts (the request object) anyone who read the code can fetch too. So the
wallet's post keeps no place of its own; what bounds the others is that a till holds one code at a time (a new
code ends the one before), so whoever stands at one screen holds one session's 4 posts, not the party's, and its
body arrives whole within 2 seconds at the verifier: behind the proxy, which takes it whole first (within its
`read_body`, 10 seconds, which a phone on a slow network needs), it arrives at once. A stolen customer key is ended by
changing the key (a new digest in the party's file, `apply`), never by the switch's budget: until then its holder
can suspend the party and, past the owner's quiet spell, take the reserve itself (`party switch-reset` names which
key to replace). Connections that send nothing at all are the proxy's to end: the process's port is reached only
through the proxy in front (Caddy), whose own timeouts end a connection that sends no request, or sends it too
slowly, before it reaches the process (`read_header`; the deployment guide says what is set); the process itself
has no timeout for the headers, and 600 silent connections straight at its port would hold it (uvicorn's own
bound, `--limit-concurrency`) until they close. The loopback listener (the counters and
`/ready`) is a server of its own, on its own thread, which none of this load reaches. A path with a trailing slash
is a path no route has: 404, never a redirect. A till's session is never read nor acknowledged through the API
(404, as an unknown one): its verdict reaches its till alone, with the neutral code.

```
GET  /v1/parties/{party}
  200 {"id", "name", "purpose", "queries": {"student-card": {"vct", "claims", "equal", "dates"}}}
      (an mdoc query: {"format": "mso_mdoc", "doctype", "namespace", "claims", "equal", "dates"}; a claim asked by
      name is described by its name, any other by its path, as "Claims by path" says; a key of "equal" is always
      a claim's path as one line, its components joined by /)

POST /v1/parties/{party}/requests        {"query": "student-card"}
  201 {"id", "link", "qr", "expires_at", "device": "cross", "handle"}   show qr (SVG) on a screen; keep handle
  (for a link on the same phone: "device": "same" and a redirect_uri; see "The same device, or another")
  (in a pilot deployment the request is read and acknowledged with that handle alone: every GET and DELETE below
   carries Request-Handle: <handle>, and is 404 without it, as for an unknown id)

GET  /v1/parties/{party}/requests/{id}          Request-Handle: <handle>
                                                (and Response-Code: <code>, for a same-device session)
  200 {"state": "waiting" | "fetched" | "expired", "hints": 0, "ours": 0, "unlisted": 0}
  200 {"state": "accepted", "claims": {...}, "issuer": "https://...", "issuer_id": "<entry>"}
      (claims: what the query asked, by name, as JSON, in one shape for both formats: see "mdoc presentations")
  200 {"state": "refused", "code": "...", "reason": "...", "claim": "..."}
  200 {"state": "try_again", "code": "...", "reason": "..."}
  404 sixty seconds after the verdict, or four minutes after a request that got none began

DELETE /v1/parties/{party}/requests/{id}       Request-Handle: <handle>
  204 the verdict is gone from the store at once

GET  /v1/parties/{party}/usage
  200 {"months": {"2026-11": {"started": 20, "fetched": 15, "accepted": 12, "refused": 1, "try_again": 0, ...}}}

GET  /v1/parties/{party}/lines?after=<n>&limit=<m>
  200 {"party", "record", "first_sequence", "last_sequence", "kept_days", "lines": [...], "next_after", "more"}
      (see "Health, readiness and alerts": the record of the party's lines, which its check runs over)
```

A verdict reads the same at every call for sixty seconds; a party that has it sends the DELETE. There are three
outcomes. `accepted`. `refused`, with a code the person can act on: `type`, `credential_expired`, `not_yet_valid`,
`disclosure`, `claims`, `no_status`, `revoked`, `suspended`, and `rule` with the name of the claim the party's rule
refused. `try_again`, when the credential's status cannot be told just now (`status_unmapped`,
`status_unavailable`, `status_stale`: see Revocation); it is never the holder's fault. `reason` is in Portuguese, for a screen.

`hints` counts the posted responses that ended nothing, `ours` those that failed through an error of the verifier,
and `unlisted` those whose card came from an issuer the party does not trust. In the log and the usage counters a
hint has one of the codes `malformed`, `undecryptable`, `state`, `signature`, `issuer_not_listed`, `key_binding`,
`wallet_error`, `internal`. Sessions that ended without a verdict are counted as `idle` (never fetched) or `expired`
(fetched), and also `unfinished` when they had a hint.

A party may start 120 requests a minute (or its own `per_minute`) and hold 600 at once; a verdict, or the end of a
request's three minutes, frees its place.

A party's request is never readable on the till's public `/tx/{id}`: its id is in the QR code, which anyone nearby
can read.

### One request, either format

A person's wallet holds the PID as an SD-JWT VC, as an mdoc, or as both, and a party does not know which before it
asks. A party's `any_of` names its choices: requests a wallet answers with a credential of any one of several of
the party's queries.

```
"queries": {
  "pid-sd-jwt": {"vct": "urn:eudi:pid:1", "claims": ["family_name", "birthdate"],
                 "issuers": ["pid-pt", "pid-ee"], "max_status_age": 600},
  "pid-mdoc":   {"format": "mso_mdoc", "doctype": "eu.europa.ec.eudi.pid.1", "namespace": "eu.europa.ec.eudi.pid.1",
                 "claims": ["family_name", "birth_date"], "issuers": ["pid-pt-mdoc", "pid-ee-mdoc"],
                 "max_status_age": 600}},
"any_of": {
  "pid": {"queries": ["pid-sd-jwt", "pid-mdoc"],
          "claims": {"family_name": {"pid-sd-jwt": "family_name", "pid-mdoc": "family_name"},
                     "birthdate":   {"pid-sd-jwt": "birthdate",   "pid-mdoc": "birth_date"}}}}
```

```
POST /v1/parties/{party}/requests        {"query": "pid"}
GET  /v1/parties/{party}/requests/{id}   {"state": "accepted", "query": "pid-mdoc",
                                          "claims": {"family_name": "Silva", "birthdate": "1990-05-17"},
                                          "issuer": "...", "issuer_id": "pid-pt-mdoc", "issuer_country": "PT"}
```

- A choice holds 2 to 4 of the party's queries, each of another credential type or format (two queries for one
  type and format are one query with both their issuers). Its id is no query's. Every issuer of every country a
  party accepts goes into the queries as before: a choice adds the formats, a query's `issuers` the countries.
- The request asks for one credential of each query (`card1`, `card2`, in the choice's order) and says in
  `credential_sets` that any one of them answers it (OpenID4VP 1.0 §6.2). The answer holds exactly one: a wallet
  that sends two has not chosen, and its answer is a hint like any other that does not read.
- The answer is held to the query it answers, whole: that query's issuers, type, claims, rule and status, and no
  other's. The verdict names it (`query`), refused or accepted.
- `claims` (optional) gives the names the verdict's claims come under whichever query was answered: each name
  maps, for every query of the choice, to a claim that query asks for (written as the query writes it). Without
  it the verdict's claims are the answered query's own, an mdoc's nested by namespace.
- A choice is ready while one of its queries is; a credential of a query whose issuers' lists are not fresh is
  answered `try_again`. `GET /v1/parties/{party}` lists the choices under `any_of`, each with its queries, its
  names and whether it is ready. A session of a choice is over as soon as the party no longer stands behind one
  of the queries it offered.
- A choice is started through the API; a hosted till asks one query.

### Every country's issuers, written once

A party that accepts the PID accepts it from every Member State's provider, and the next party does too. The
parties file holds those issuers once, beside its parties, and each party names the ones it accepts:

```
{"issuers": [
   {"id": "pid-pt",      "class": "pid", "country": "PT", ...},
   {"id": "pid-pt-mdoc", "class": "pid", "country": "PT", "format": "mso_mdoc", ...},
   {"id": "pid-ee",      "class": "pid", "country": "EE", ...}],
 "parties": [{
   "id": "bank", ...,
   "issuers": ["class:pid"],
   "queries": {
     "pid-sd-jwt": {"vct": "urn:eudi:pid:1", "claims": [...], "issuers": "all", "max_status_age": 600},
     "pid-mdoc":   {"format": "mso_mdoc", "doctype": "eu.europa.ec.eudi.pid.1", ..., "issuers": "all",
                    "max_status_age": 600}},
   "any_of": {"pid": {"queries": ["pid-sd-jwt", "pid-mdoc"], "claims": {...}}}}]}
```

- An entry of the file's `issuers` is written as a party's own is, and checked as one when the file loads (its
  sample, its country, the roles of its certificates), whether or not a party names it yet. At most 256.
- A party's `issuers` names an entry of the file's by its id (`"pid-pt"`), or every entry the operator recorded as
  of a class (`"class:pid"`), beside or in place of entries written in full. An entry is the party's once, however
  it was named; two entries that describe one issuer are refused as ever.
- A query's `issuers` may be `"all"`: every entry its party holds for the query's type and format, as the file is
  at that load. A query that names its entries by id takes those and no other.
- With both, a country's provider added to the file's `issuers` is accepted by every party that names its class
  with `"all"`, from the next load, and by no party that does not: which parties accept whom stays what the file
  says. Nothing is ever accepted because it chains to a root on some list; an entry is an operator's record of one
  issuer, with its sample.
- `GET /v1/parties/{party}` tells a party the issuers it accepts (`issuers`: for each id its class, its format
  and, where recorded, its country) and which of them each query takes a credential from (`accepts`).
- This is the parties file's. In a pilot deployment each party's file holds its own entries, applied one party at
  a time with its review; `"all"` works there too.

### A callback when a verdict is in

A party's backend reads a verdict by asking for it. A party that names a `callback` (one https URL of its own
backend, with no fragment and no user part) is also told when to ask:

```
POST <the party's callback>     {"event": "verdict", "party": "bank", "id": "<the request's id>"}
```

- It is sent once a request the party started through the API has a verdict, accepted, refused or try again,
  after the wallet was answered. A hosted till's requests send none.
- It holds nothing of the verdict: not its outcome, no claim. The verdict is read as ever,
  `GET /v1/parties/{party}/requests/{id}` with the party's key (and, where the session has one, its handle or its
  response code). So the URL needs no secret: whoever posts there in the verifier's name makes the party ask for
  a request that is not there, and nothing more. A party treats the callback as a reason to read, never as the
  answer.
- It is a convenience, never the delivery: tried three times within the minute the verdict is kept (at once, 2
  seconds later, 8 seconds after that), any 2xx counting as arrived, then dropped with a line in the operator's
  log that names the party and nothing else. A party whose backend was down reads its verdicts by asking.
- It is posted under the rules of everything this node fetches: https, to the host the URL names and only where
  that resolves to public addresses, no redirect followed, five seconds at most. At most 600 a minute go to one
  host, and at most 1000 wait at once; past that they are dropped and the log says so.
- `GET /v1/parties/{party}` says whether the party has one (`"callback": true`), never where.

### The same device, or another

A start says on which device the wallet will be (OpenID4VP 1.0 §8.2, the response code):

```
POST /v1/parties/{party}/requests        {"query": "student-card", "device": "same", "redirect_uri": "https://..."}
  201 {"id", "link", "expires_at", "device": "same"}      open link on the phone itself; no QR code is given
```

- `cross` (the default) is a code shown on another device, a screen at a desk: the answer carries `qr`, the
  wallet is sent nowhere after it answers, and the verdict is read with the party's key (and, in a pilot, the
  handle). A hosted till is cross-device only: its page offers no link, and a till call that asks for anything
  else is refused.
- `same` opens the link on the phone that holds the wallet, and names one of the party's `redirect_uris` (the
  parties file, or the party's file in a pilot: 1 to 8 https URLs, no fragment, no user part), exactly. When the
  wallet's answer gets a verdict, the wallet is told `{"redirect_uri": "<that URL>#response_code=<code>"}`: the
  person's browser comes back to the party's page with a code of that verdict's own. The party's backend reads
  the verdict, and acknowledges it, only with that code in the header `Response-Code`; without it, or with
  another, a session that has a verdict is 404, as an unknown one. Whoever started the session in another
  browser and sent the link to someone else never sees the code, and the party never gives that browser the
  person's answer. The code reads the same verdict at every read for sixty seconds, as any verdict does.

What `cross` cannot prevent, and is a stated limit: a code on a screen is public, so someone can photograph it
and pass it to a person elsewhere, whose wallet answers it; the verdict is then that person's, read at the
screen. A cashier who sees the screen and the person in front of it is the check. A party must not use a
cross-device session to log anyone into a browser session, or to give anything to a browser that did not show the
code itself; that is what `same` is for.

In the demo's mode (no `VERIFIER_ENV`) every party's requests, and the demo till's, are signed by one verifier
key under one client identifier: by design, the operator's (`VERIFIER_NAME`), each party named in `client_name`.
A key binding's audience then does not tell two parties apart; each session's own nonce does, and a presentation
for one session is no answer to another. A pilot deployment gives each party a key and a client identifier of its
own.

### The demo till

The demo till (`/`, `/tx`, `/tx/{id}` and its CA) is served only where `VERIFIER_DEMO_TILL=true`, and never in a
pilot deployment (the setting stops it from starting). It judges a card by a looser entry than a party's (any
issuer under `VERIFIER_ISSUER_ANCHORS` whose certificate names the host of the card's `iss`) and fetches the
status list a card names when the card is presented. It holds the signer and the issuer identifier as a party's
entry does all the same: a key usage for signatures, no extended key usage, an `iss` as above; the list only at an
https URL, through the fetcher that connects to public addresses only (or a route the deployment set), signed by
the card's own certificate or one that carries the same issuer's name, and inflated no further than 1 MiB.

## Not yet

- The mdoc features "mdoc presentations" lists as not supported (deviceMac, device-signed elements, the identifier
  list, proximity and the Digital Credentials API, transaction data).
- The registration certificate in the request (`verifier_info`), once registrars issue them.
- A callback to the party's backend when the verdict is in; the backend polls.
