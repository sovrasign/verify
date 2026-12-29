# SignPDF envelope format

**Status:** experimental until the first hosted release (§13.1); open items in §14.
**Envelope schema version:** 21 (the newest this specification describes).
**Oldest supported version:** 3.
**Specification revision:** 21.0 (2026-12-26).
**Licence:** this text is licensed under CC BY 4.0 (`LICENSES/CC-BY-4.0.txt`); the test vectors
it refers to are CC0 (`LICENSES/CC0-1.0.txt`).
**Copyright:** 2026 Sovrasign LLC and contributors.

This document says what a SignPDF document is and how to verify one, so that anyone can write
a verifier without reading the reference implementation. Until the open items of §14 are done,
a few low-level rules (the canonical CMS encoding, the PDF object rules and the drawing of field
values) are given by `docs/SECURITY_MODEL.md` §2 and the reference implementation. That is the
Rust crate `signpdf-core` in this repository (`core/signpdf-core`); where this text and the code
disagree, the disagreement is a bug to report (`SECURITY.md` for anything that could make a
verifier accept a forgery).

The specification is versioned with the envelope schema: its major revision number is the
newest schema version it describes, and `core/signpdf-core/tests/format_spec.rs` fails when the
engine's `SCHEMA_VERSION`, `OLDEST_SCHEMA_VERSION` or catalogue of finding codes moves without
this text.

## Contents

1. Conventions
2. Overview
3. Document structure
4. The envelope
5. Identity binding
6. Signature records and the audit log
7. Revision rules
8. Time
9. Trust lists
10. The verification algorithm
11. The verification report and its findings
12. Test vectors
13. Versioning
14. Open items

Appendix A: finding codes.

## 1. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY and OPTIONAL are to be
read as described in RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

- **Hex** is lower-case hexadecimal without a prefix. **Base64** is RFC 4648 §4 with padding;
  **base64url** is RFC 4648 §5 without padding.
- **SHA-256(x)** is the hex SHA-256 of the bytes `x`. `‖` is byte concatenation.
- **Times** are RFC 3339 strings. Times the engine writes are UTC and end in `Z`.
- A **revision** is the PDF as it was after one signature or document timestamp: the file's
  first *n* bytes, where *n* is the end of that signature's second byte range.
- **Prepared terms** are the envelope members that no revision after the preparer's may change
  (§4.2).

### 1.1 Normative references

- ISO 32000-2 (PDF 2.0), incremental updates and signature fields.
- ETSI EN 319 142-1 (PAdES baseline signatures, B-B, B-T, B-LT, B-LTA).
- RFC 5652 (CMS), RFC 5035 (ESS `signing-certificate-v2`), RFC 3161 (time-stamp protocol),
  RFC 6960 (OCSP), RFC 5280 (certificates and CRLs).
- OpenID Connect Core 1.0 (ID tokens), RFC 7515 (JWS), RFC 7517 (JWK), RFC 7638 (JWK
  thumbprints), RFC 7518 (ES256, RS256).
- FIPS 186-5 / SEC 1 (ECDSA P-256, uncompressed SEC1 public keys).
- `docs/SECURITY_MODEL.md` §2 to §5 of this repository, for the detailed PDF object-level rules
  of a revision (§7.3 here) until they are moved into this text (§14). Where this specification
  refers to it, the referenced lists are normative.

### 1.2 Conformance

A **conforming verifier** implements §10 and reaches, for every test vector of §12, the verdict
its expected file states (`valid`, `integrity_ok`, `identities_trusted`, or a refusal for
`outcome: error`). It SHOULD report the same finding codes. A **conforming writer** produces
documents that a conforming verifier reports valid under a trust list pinning the identities it
used. A verifier that cannot read a document's schema version MUST refuse it (§13.2) and MUST
NOT report it invalid.

## 2. Overview

A SignPDF document is an ordinary PDF that grows by incremental updates, one per action. Each
action is a PAdES signature by a fresh, single-use ("ephemeral") ECDSA P-256 key. Who held that
key is shown by an OpenID Connect ID token from an identity provider, whose `nonce` binds the
token to the key and to the exact bytes signed (§5). The token and the provider's public key are
archived in the document, so verification needs no network. A JSON **envelope**, attached to the
PDF and rewritten by each revision, carries the terms (signers, fields, policy), one record per
signature and a hash-chained audit log.

| Revision | Written by | Adds |
| --- | --- | --- |
| 0 | the preparer | a visible document-ID stamp, one signature field, the envelope (title, signer slots and their identity policies, fields, policy, the preparer's identity and audit entry) |
| 1 to *n* | one signer or decliner each | one signature field (visible at the signer's primary signature field, or invisible), the signer's field values drawn as read-only annotations, the envelope with one new signature record and one new audit entry |
| after any of them | a host | optionally validation data (a `/DSS`), then one document timestamp |

A verifier checks four things: every signature is sound and the last one covers the whole file;
each revision is exactly the action it claims to be (§7); each identity is anchored in the
verifier's trust list (§9); and the envelope's rules (order, expiry, identity policies, audit
chain) hold.

## 3. Document structure

### 3.1 Signatures

1. Every signature field value MUST be a PAdES baseline signature: `/Filter /Adobe.PPKLite`,
   `/SubFilter /ETSI.CAdES.detached`, a CMS `SignedData` over the field's `/ByteRange`, signed
   with ECDSA P-256 and SHA-256, carrying the ESS `signing-certificate-v2` attribute and a
   self-issued certificate for the ephemeral key.
2. The CMS MUST be byte for byte the structure the reference writer emits for the same key,
   digest, certificate and signing time (a canonical form), so that no unsigned CMS field
   (content type, algorithm identifiers, the embedded certificate) can be altered. A verifier
   MUST reject any other encoding (`signature_altered`).
3. A writer MUST NOT add an RFC 3161 `signature-time-stamp` unsigned attribute (PAdES B-T) to a
   signature unless the envelope's `policy.signature_timestamps` allows it (§8.2), and MUST NOT
   add one to the preparer's signature. A signer revision that departs from the policy is not an
   integrity failure (a timestamp is an unsigned attribute and does not change what was signed):
   a verifier reports it with a warning, `timestamp_unexpected` or `timestamp_missing` (§8.2).
4. `/ByteRange` MUST be four non-negative integers `[0 a b c]` within the file, and the gap
   between `a` and `b` MUST be exactly the field's `/Contents` hex string, delimiters included:
   lower-case hex, the DER signature followed by zero padding only (`signature_malformed`).
5. The last signature or document timestamp MUST cover the whole file (`b + c` = file length).
   Bytes after it are an unsigned update (`unsigned_changes`).
6. Signatures and document timestamps end distinct revisions, in file order. The first MUST be
   the preparer's.

### 3.2 The envelope attachment

Each revision that adds a signature (not a document timestamp) embeds a new copy of the
envelope as an embedded-file stream: `/Type /EmbeddedFile`, `/Subtype /application#2Fjson`,
with a file specification whose file name is `signpdf-envelope.json` and `/AFRelationship
/Data`. The engine does not reference it from the catalog's `/Names` or `/AF`, so that the
catalog does not change between revisions; a verifier MUST find it by its file specification.
The **envelope of a revision** is the copy that revision added. A document timestamp MUST NOT
add one.

The envelope is UTF-8 JSON (RFC 8259). Its members are listed in §4; a verifier MUST read
`schema_version` before anything else (§13.2).

### 3.3 Incremental updates

Each revision after the first is one incremental update in the form the reference writer
produces: one classic cross-reference table chained by `/Prev`, with in-use entries only, each
object number once, each entry pointing at its own object inside the increment, and nothing else
in the increment; the trailer's `/Root`, `/Info` and `/ID` unchanged. The detailed rules (which
earlier objects an increment may list, how a reader finds an object at its entry, object
streams, numbers left undefined) are those of `docs/SECURITY_MODEL.md` §2 item 4 ("what the
increment defines is read from its own bytes"). A verifier MUST read each increment's
cross-reference from its bytes, not through a PDF library's repaired view of the file.

### 3.4 Document timestamps and validation data

After any revision, a host MAY add validation data and then one document timestamp:

- the document timestamp is an invisible signature widget whose value is a `/DocTimeStamp`
  dictionary with only `/Type`, `/Filter`, `/SubFilter /ETSI.RFC3161`, `/ByteRange` and
  `/Contents`; its token's message imprint is the hash of everything outside its `/Contents`;
- the catalog may only gain or change `/DSS`; the DSS may only gain entries in `/Certs`,
  `/OCSPs` and `/CRLs` (no `/VRI`), keeps every entry it had, and each new entry is a new,
  unfiltered stream holding one certificate, one successful OCSP response or one CRL;
- nothing else may be added or changed.

The full list is `docs/SECURITY_MODEL.md` §2 item 5. A signer MAY sign after a document
timestamp; their record's `signed_prefix_len` then includes it.

## 4. The envelope

### 4.1 Members (schema version 21)

Version 21 has the members of version 20, with the signature records' `letters`; it draws text in the
scripts of the letter set (§4.13).
Version 20 has the members of version 19; it changes only when a `date` field may be empty (§4.4).
Version 19 has the members of version 18, with the slots' `action`, the status and record kind
`approved`, and the slot policy's `allowed_emails` (§4.12, §5.3). Version 18 has the members of version 17, with payment fields (§4.11) and the payment
attestations of §5.6 in the records' `attestations`. Version 17 has the members of version 16, with the slot policy's `phone_commitment` and
`phone_hint` (§5.3) and the records' `attestations` (§5.5, §6.1). Version 16 has the members of version 15,
with the fields' `name`, `condition` and `prefill` (§4.10). Version 15 has the members of version 14, with `test` (§4.9). Version 14 has the members of version 13, with the prepared `opening` terms, the slot policy's
`pin` and `confirm_at_signing` (§5.3) and the records' `binding` (§5.4, §6.1). Version 13 has the members of version 12, with attachment fields (§4.4, §7.3). Version 12 has the members of version 11, with the initials rule `signer-v1` and the signature
record's `initials` (§4.6, §6.1). Version 11 has the members of version 10; it changes only what
the engine draws (§4.8).

| Member | Type | Prepared term | Meaning |
| --- | --- | --- | --- |
| `schema_version` | integer | yes | §13 |
| `envelope_id` | string | yes | the envelope's identifier, chosen by the preparer |
| `title` | string | yes | non-empty |
| `created_by` | string | yes | the preparer's name as the host gave it (display only) |
| `created_at` | string | yes | RFC 3339 preparation time (device clock) |
| `created_by_pubkey` | string | yes | base64 uncompressed SEC1 P-256 public key of the preparer's ephemeral key |
| `created_by_id_token` | string | yes | the preparer's ID token (compact JWS) |
| `created_by_idp_jwk` | string | yes | the JWK (JSON text) that signed it |
| `created_by_issuer`, `created_by_email`, `created_by_audience` | string | yes | mirrors of the token's `iss`, verified `email` and the `aud` it was accepted for |
| `source_digest` | string | yes | SHA-256 of the source PDF |
| `source_len` | integer | yes | its length: revision 0 begins with exactly these bytes |
| `documents` | array | yes | from version 5, OPTIONAL: the documents index (§4.5); omitted when empty |
| `signers` | array of slot | yes, except `status`, `public_key` and `fingerprint` | §4.3 |
| `fields` | array of field | yes, except `value` | §4.4 |
| `policy` | object | yes | `signing_order` (`sequential` or `parallel`), `allowed_signature_types` (array of strings), OPTIONAL `expiry` (RFC 3339), OPTIONAL `signature_timestamps` (`required` or `none`; absent means `optional`, §8.2) |
| `signatures` | array of record | no (append-only) | §6.1 |
| `audit_log` | array of entry | no (append-only) | §6.2 |
| `service_link` | string | **no** | OPTIONAL `https` URL that opens the envelope in the service that sent it (§7.5) |
| `verify_at` | string | yes | from version 7, OPTIONAL: a short verifier address (no scheme, 40 characters at most) the document-ID stamp draws as "Verify at …" |
| `initials_rule` | string | yes | from version 9, REQUIRED: the rule that gives the letters stamped in a signer's further initials fields (§4.6): `name-v1` in versions 9 to 11, `signer-v1` from version 12, and no other value in either. Absent before version 9, where the email rule applies |
| `opening` | object | yes | from version 14, OPTIONAL: the terms of confirming the signer at opening (§5.4): `tenant` and `attestor` (non-empty strings), `confirm_first` (boolean) and OPTIONAL `clients` (array of `{iss, client_id}`) |
| `test` | boolean | yes | from version 15, OPTIONAL: `true` makes the document a **test document** (§4.9); absent means `false`, and a writer omits it then |
| `stamp` | object | yes | from version 10, OPTIONAL: the document-ID stamp's `word` (1 to 24 ASCII letters, digits and single spaces, starting and ending with a letter or digit) and `color` (`yellow` or `green`), chosen by the preparing host (§4.7). Absent (always, before version 10): the word `SignPDF Document` on yellow |

A writer MUST NOT add members this table does not list for its version. A reader MUST decode a
supported version **without loss**: every member it does not understand is an error, never
silently dropped, because a dropped member would escape the comparison of prepared terms.

### 4.2 Prepared terms

The prepared terms are: `schema_version`, `envelope_id`, `title`, every `created_*` member,
`source_digest`, `source_len`, `documents`, `policy` (including `signature_timestamps`),
`verify_at`, `initials_rule`, `stamp`, `opening`, `test`, each slot's members except `status`, `public_key` and `fingerprint`, and each
field's members except `value`. Revision 0 sets them; every later revision MUST carry them
unchanged (`terms_changed`).

### 4.3 Signer slots

| Member | Meaning |
| --- | --- |
| `id` | unique among slots, non-empty |
| `action` | from version 19, OPTIONAL: `approve` when the slot approves instead of signing (§4.12); absent means `sign`, and a writer omits it then |
| `name`, `handle`, `role` | display text from the preparer (`handle` is usually an email); never evidence of who signed. In versions 9 to 11, `name` is also what the initials stamps are derived from; from version 12 it only gives the letters a host offers the signer to start from (§4.6). In a slot with `allowed_emails` (§5.3), `name` is the group's |
| `order` | 1-based; with `sequential`, every pending slot sharing the lowest `order` may act |
| `status` | `pending`, `signed`, `declined` or, from version 19, `approved` (§4.12) |
| `identity_policy` | §5.3 |
| `public_key`, `fingerprint` | set when the slot is filled: the signer's ephemeral key and its fingerprint (§6.1) |

### 4.4 Fields

A field has `id`, `field_type`, `page` (0-based), `rect` (`x`, `y`, `w`, `h` in PDF points,
origin bottom-left), `assigned_signer` (a slot `id`), `required`, and OPTIONAL `value`,
`label`, `group`, `options`, `date_format`, `signing_date` (omitted when false),
`number_format` and, from version 8, `value_format`, `length`, `check_message` and `formula`,
and from version 16, `name`, `condition` and `prefill` (§4.10), and from version 18, `payment`
(§4.11).
`field_type` is one of `signature`, `initials`, `date`, `text`, `multiline`, `checkbox`, `radio`,
`dropdown`, from version 7, `number`, from version 8, `formula`, from version 13,
`attachment` and, from version 18, `payment`.

- A field's `value` is written only by the revision of its assigned signer, once, and only for
  that signer's empty fields (`field_tampered`). A decline fills none.
- `date`: `YYYY-MM-DD` whatever `date_format` (`YYYY-MM-DD`, `DD/MM/YYYY`, `MM/DD/YYYY`,
  `DD.MM.YYYY`, `DD-MM-YYYY`, which only change what is drawn). A `signing_date` field holds the
  signer's local date at signing: `signed_at` moved by the record's `utc_offset` (§6.1).
  Any other `date` field holds the date its signer gave, and a writer MUST NOT fill in one they left
  empty. In a completed slot a `date` field that is shown (§4.10) MUST hold a date
  (`field_value_invalid`), with one exception from version 20: a field that is neither `required` nor
  a `signing_date` field may have no value or an empty one. A writer uses version 20 only for an
  envelope with such a field; a writer that keeps an older version for it MUST NOT let the signer
  leave it empty.
- `checkbox` and `radio`: `true` or `false`; at most one `true` per radio `group`, all of one
  group assigned to one signer.
- `dropdown`: one of `options`.
- `number`: a canonical decimal with exactly `number_format.decimals` places, within
  `number_format.min` and `max` when given; drawn in `number_format.style`. From version 8,
  `number_format.currency` (OPTIONAL, an ISO 4217 code) makes it an amount: `decimals` MUST be
  the currency's minor unit, and the value is drawn after the code (`EUR 12 500,00`).
- `text` and `multiline`, from version 8: OPTIONAL `value_format` `{kind, currency?, country?,
  pattern?}` with `kind` one of `email`, `phone`, `amount` (with `currency`), `postal_code`
  (with `country`, ISO 3166-1 alpha-2), `iban`, `us_ssn`, `us_ein` and `pattern` (with
  `pattern`, a restricted regular expression of at most 200 characters that the whole value
  must match: no back-references or look-around, matched in linear time; the grammar is that of
  the reference `pattern.rs`). No kind takes another's parameter, and no other member is
  allowed. OPTIONAL `length` `{min?, max?}` (at least one, 0 to 2000, `max` at least 1 and not
  below `min`), counted in Unicode scalar values on the stored value. A non-empty value MUST be
  the canonical form the format gives it (`+33612345678`, `SW1A 1AA`, `123-45-6789`, an email
  with its domain in lower case), within the length; an empty value is no answer. The value is
  drawn as its format shows it: `us_ssn` as `•••-••-` and `us_ein` as `••-•••` followed by the
  last four digits (the envelope keeps the whole value), `iban` in groups of four, `amount`
  after its currency code; other kinds as stored.
- Any field with a check (a `value_format`, a `length` or a `number_format`), from version 8:
  OPTIONAL `check_message`, 1 to 200 characters without control characters, the preparer's own
  message shown to a signer whose value is refused. It is a prepared term but never decides
  whether a value or a document is valid. A `formula` field has none.
- `attachment`, from version 13: the files the signer attached, as canonical JSON (no spaces,
  members in this order): `[{"name":"PO-118.pdf","type":"application/pdf","size":1234,
  "sha256":"<64 lower-case hex>"}]`, 1 to 10 files; a field with no file has no `value`. `name`
  is 1 to 200 characters without control, bidirectional-control, `/` or `\` characters; `type`
  is a lower-case media type `type/subtype` (letters, digits, `.+-`, at most 100 characters);
  `size` is 1 to 25 165 824 bytes (24 MiB), 50 331 648 (48 MiB) for all the files of a revision.
  Each file is embedded in the signer's revision (§7.3). The field draws the names, separated by
  `, `. It takes no `label` rule other than any field's, and no format, length, options or
  number format. Versions before 13 refuse an attachment field.
- `formula`, from version 8: REQUIRED `formula` `{expr, map}` and `number_format` (`decimals`,
  `style`, OPTIONAL `currency`; no `min` or `max`). `expr` is a formula of at most 2000 bytes in
  the language of the reference `formula.rs` (numbers, `{reference}`, `+ - * /`, comparisons,
  `sum`, `min`, `max`, `round`, `if`, `and`, `or`, `not`; exact decimal arithmetic, a quotient
  kept to 18 places rounded half up). A reference names a field by `id` (a `number`, a
  `checkbox`, a `dropdown` or another `formula`) or, when no field has that id, a radio `group`
  by its name. `map` (always written, `{}` when empty) gives, for each dropdown (by id) and radio
  group (by name) the formula reads, a decimal number for every one of its options (a radio
  option by its `label`), and nothing else. Every field a formula reads MUST be filled by the
  formula's own signer or, under a sequential policy, by a signer of a lower `order`; formulas
  MUST NOT read each other in a loop. The signer gives no value: when they sign, the value is
  computed from the revision's values (an empty number, an unanswered dropdown or radio group:
  0; a checkbox: 1 when `true`, else 0; a formula: its stored value), rounded half up to
  `number_format.decimals`, stored canonically and drawn like a `number`. The verifier computes
  every formula of the signer's revision again and rejects a value that differs
  (`formula_mismatch`).
- `payment`, from version 18: a card payment the signer makes when they sign (§4.11).
- `signature` and `initials`: a signer's first signature field (their *primary* one: their
  first `signature` field, else their first `initials` field) is backed by their signature
  record and keeps no value; further ones get an engine-drawn stamp. A further `signature` field
  holds `<verified email> - Sig <first 8 hex digits of the signing key's fingerprint>` (an
  approver's: `Approved by <verified email> - <the same 8 digits>`); a
  further `initials` field holds the letters of the envelope's initials rule (§4.6). The
  verifier derives both again and rejects any other value (`stamp_mismatch`).

**Rendering is part of the format.** The verifier redraws every field value, the document-ID
stamp and each signature box from the envelope and the verified identity, and compares the
content streams byte for byte (§7.3). The drawing rules are therefore normative; today they are
defined by the reference implementation (`pades.rs`, `ink.rs`, `numbers.rs`, `dates.rs`) and the
test vectors (§14).

### 4.5 Documents index (version 5 and later)

When present, `documents` has 1 to 20 entries, in order, each with `name` (1 to 200 characters,
no control or bidirectional-control characters), `first_page` (0-based), `page_count` (at least
1) and `source_digest` (SHA-256 of that document's own file before combination, a statement the
verifier cannot recompute). The first entry starts at page 0, each next one where the previous
one ends, and together they cover every page of the source (otherwise the preparer's revision
is not valid: `preparer_revision_invalid`).

### 4.6 Initials (version 9 and later: `initials_rule`)

The envelope names the rule that gives the letters in a signer's further `initials` fields. Each
version has exactly one: `name-v1` in versions 9 to 11, `signer-v1` from version 12. A document
naming another version's rule is not of its version, and since `schema_version` and
`initials_rule` are prepared terms (§4.2), no signer can move a document from one rule to the
other (`terms_changed`).

**`signer-v1`** (version 12): **the signer chooses** their initials.

1. When a signer signs and has at least one further `initials` field (one that is not their
   primary field, §4.4), their signature record keeps the letters they chose in `initials`
   (§6.1). Their revision's signature covers the record; no other revision may write or change
   it (§7.2). A record keeps no `initials` when the revision declines or the signer has no such
   field.
2. The letters are 1 to 3 characters (Unicode scalar values), each one of: `A` to `Z`, `a` to
   `z`, U+00C0 to U+00FF except U+00D7 `×` and U+00F7 `÷`, and U+0160 `Š`, U+0161 `š`,
   U+0152 `Œ`, U+0153 `œ`, U+017D `Ž`, U+017E `ž`, U+0178 `Ÿ`. These are the letters the stamp
   font draws (WinAnsiEncoding) except `ª`, `º`, `µ`, `ƒ` and `ˆ`. Nothing else is allowed (no
   space, digit, punctuation, combining mark, format or control character), and no
   normalization is applied: a writer composes what the signer typed (NFC) before it checks it,
   and refuses letters outside this set rather than change them. Capitals and small letters
   are kept as written (`JvB`).
3. Each of the signer's further `initials` fields holds exactly the record's `initials`. A
   verifier MUST reject (`stamp_mismatch`) a stamp that differs from them, a record whose
   `initials` break rule 2, a record without `initials` where rule 1 needs them, and a record
   with `initials` where rule 1 gives none.
4. A host SHOULD offer the signer a starting value: the `name-v1` letters of the slot's `name`
   (below), keeping only the characters rule 2 allows, at most 3. When nothing is left, the
   signer types their own. The starting value is a convenience and never decides validity.

So the verifier guarantees that the letters in a signer's initials boxes are the ones that
signer's own signature covers; it does not check them against the slot's name or the verified
identity, just as a typed signature is not checked against a name. The signer's identity is the
verified account (§5), shown in their signature box.

**`name-v1`** (versions 9 to 11): the letters are derived from the slot's `name` (a prepared
term, so the preparer's signature covers it and a signer cannot change it) and the email address
the signer's identity provider verified (§5.2). The ID token's own `name` claim is a profile name
the account holder types and is never used.

1. Cut the slot's `name` into words at white space (Unicode `White_Space`). Leave out every word
   holding `@` and every word without a letter (Unicode `Alphabetic`).
2. While two words or more are left: leave out a first word that is a title (`MR`, `MRS`, `MS`,
   `MX`, `DR`, `PROF`, `MME`, `MLLE`) and a last word that is a generational suffix (`JR`,
   `SR`, `II`, `III`, `IV`), each compared after removing `.` and `,` and mapping to capitals.
3. Take the first and the last word (one word: that word); each gives its first letter
   (`Alphabetic`) mapped to capitals (Unicode's full case mapping, so `ß` gives `SS`). No
   Unicode normalization is applied: a letter followed by a combining accent gives the bare
   letter.
4. Every character of the result must be one the stamp font draws (WinAnsiEncoding, the
   Helvetica encoding of every engine-drawn text). A character outside it is replaced by its
   base letter when it is a Latin letter with a diacritic of Latin Extended-A (U+0100 to
   U+017F, for example `Ł` → `L`, `Ő` → `O`), U+0218 to U+021B (`Ș` `ș` → `S`, `Ț` `ț` → `T`),
   U+01A0, U+01A1 (`Ơ` → `O`), U+01AF, U+01B0 (`Ư` → `U`) or U+1EA0 to U+1EF9 (the Vietnamese
   letters: `A` up to U+1EB7, `E` to U+1EC7, `I` to U+1ECB, `O` to U+1EE3, `U` to U+1EF1, `Y`
   to U+1EF9); the reference table is `fold` in `core/signpdf-core/src/initials.rs`. If any
   character is still not drawable (another script), the name gives no letters.
5. When the name gives no letters (or none is left), use the verified email address: split the
   part before its first `@` at every character that is neither a letter nor a digit
   (Unicode `Alphabetic` or `Numeric`), take the first and last of the non-empty parts, each
   giving its first letter or digit mapped as in steps 3 and 4 (a part whose character cannot be
   drawn gives nothing). When that gives nothing either, the letters are `?`.

So `Felix Fairfax` gives `FF`, `Jean-Luc Picard` `JP`, `Ludwig van Beethoven` `LB`,
`Dr. Jane Smith Jr.` `JS`, `Madonna` `M`, `Łukasz Nowak` `LN`, and `Иван Петров` with
`ivan.petrov@example.com` gives `IP`. A writer MUST stamp, and a verifier MUST expect, exactly
these letters; `spec/vectors/initials-name-v1.json` holds the test vectors (§12.5).

**Before version 9** (no `initials_rule`): the letters come from the verified email address
alone: the first and last of the non-empty parts of the part before its first `@`, split at
every character that is neither a letter nor a digit, each giving its first letter or digit in
capitals (no font restriction); nothing gives `?`. These versions' documents keep that rule.

### 4.7 The document-ID stamp (`stamp`, version 10 and later)

Revision 0 draws a document-ID stamp on the first page: a `/Stamp` annotation named
`/SignPDFDocID`, flagged `/F 196`, carrying its own appearance. Its first line is the stamp word,
a space and `envelope_id`; from version 7 a second line reads `Verify at <verify_at>` when the
envelope names an address. The word and the box colour come from `stamp`; without it (and in
every version before 10) the word is `SignPDF Document` and the box yellow. The verifier redraws
the stamp from the envelope and compares text, size and appearance bytes, so a document keeps
the stamp it was prepared with for life.

| `color` | fill (`rg`) | border (`RG`) |
| --- | --- | --- |
| `yellow` | `0.96 0.96 0.86` | `0.55 0.5 0.2` |
| `green` | `0.89 0.96 0.9` | `0.18 0.49 0.31` |

The text is always grey `0.15` (contrast about 13:1 on either fill). Not checked by the verifier,
and so free for the preparing host: the annotation's `/T` (`<word> document ID`, or `SignPDF
Document ID` without a chosen word), the preparer's signature `/Reason` (`Prepared for signing
(<word>)`, or `(SignPDF)`) and the organization of every one-time signing certificate
(`<word> Self-Signed`, or `SignPDF Self-Signed`).

From version 11 the stamp's box is sized from the standard Helvetica advance widths of its lines
at 8 pt, plus 4 pt on either side, rounded up to a hundredth of a point; before, it was half an
em per character, which could be narrower than a line of wide letters. Where the stamp sits on
the first page is not part of the format (the verifier checks its text, size and appearance, not
its position): the reference writer puts it in the first spot of the bottom or top margin where
the page draws nothing and no field of the envelope lies, and in the lower-left corner, 18 pt from
the edges, when no spot is free.

### 4.8 Signature boxes (version 11 and later)

A signer's visible signature box has two layouts. Before version 11 it is framed and grey: the
drawing in its left 40 %, and three rows at the right: `Signed by:`, the verified email (large)
and `Sig <code>  <time>  via <provider>`. From version 11 it has no fill and no frame: the
drawing (or, without one, the verified email in black, up to 18 pt) takes the whole width above a
thin grey baseline, and one small grey row under it reads `Sig <code> · <time> · via <Provider>`
(`Google`, `Microsoft`, `Apple`, else the issuer's host) with the verified email at its right.
When that row would be smaller than 5 pt, the email goes on its own row above the `Sig` line,
cut in the middle with `…` when it does not fit. The exact drawing is the reference
implementation's (`pades.rs`, `hero_box`), and the verifier compares it byte for byte (§7.3).
An approver's box (§4.12) never holds a drawing, and says `Approved by <verified email>` where a
signer's has the email, and `Code <code>` where a signer's has `Sig <code>`.

### 4.9 Test documents (`test`, version 15 and later)

A signing service's test environment prepares its documents with `test: true`. Revision 0 then
also draws the **test stamp** on every page: one `/Stamp` annotation per page named
`/SignPDFTest`, flagged `/F 196`, whose one line reads `TEST - not a legal signature`, in a box
sized as the version-11 document-ID stamp (§4.7) with fill `1 0.88 0.88` and border
`0.7 0.1 0.1` (the text grey `0.15`). The verifier redraws it and compares text, size and
appearance bytes (`test_stamp_mismatch`, also when a page has none or two); its position is not
checked. The reference writer places it like the document-ID stamp, clear of the page's drawing,
its fields and its annotations, and in the top-left corner, 18 pt from the edges, when no spot is
free.

A document is a **test document** when its prepared envelope says `test`, when revision 0 draws a
test stamp, or when a signature's identity comes from a test issuer (§9.1). The report then sets
`test`, records `test_document`, and the document is never `valid`; `integrity_ok` still tells
whether it is intact. Verifiers MUST say "Test document: not a legal signature" before anything
else. A test stamp in a document not prepared as a test is also `unexpected_annotation`: the
stamp only ever makes a document a test one, never the reverse.

A writer uses version 15 **only** for a test document and writes every live document as
version 14, so that each verifier reads what it should:

| Document | Verifier of version 14 or earlier | Verifier of version 15 |
| --- | --- | --- |
| live (version 14) | verifies it as before | verifies it as before |
| test (version 15) | refuses it as made by a newer version (§13.2): never valid | test document, never valid |

A version-15 envelope without `test` is not a test document; it reads like version 14.

### 4.10 Smart fields (`name`, `condition`, `prefill`, version 16 and later)

A preparer writes version 16 only when a field uses one of these members; a document without
them keeps version 14 (15 for a test document), so verifiers of those versions still read it.
Versions before 16 refuse all three members. All three are prepared terms (§4.2).

**`name`** (OPTIONAL): how people call the field, 1 to 60 characters without leading or trailing
spaces, braces or control characters. Names are unique, compared without case, and none equals a
radio group's name. A radio option takes none (its `group` names it); `signature`, `initials` and
`date` fields may share a name. The certificate and the verifier's findings use it; it changes no
verdict.

**`condition`** (OPTIONAL): the field shows only when the condition holds; otherwise it is
**hidden**. `{"match": "all" | "any", "tests": [test, ...]}` with 1 to 10 tests, each
`{"field", "test", "value"?, "values"?}`. `field` is the `id` of the field the test reads or, when
no field has that id, a radio group's name. The tests per type read:

| Field read | `test` | Operand |
| --- | --- | --- |
| `checkbox` | `is_ticked`, `is_not_ticked` | none |
| `radio` group, `dropdown` | `is`, `is_not` | `value`: one of its options (a radio option by its `label`) |
| `radio` group, `dropdown` | `is_one_of` | `values`: 1 to 50 of its options |
| `text`, `multiline` | `is`, `is_not` | `value`: at most 500 characters, compared exactly |
| `number`, `formula` | `is`, `is_not`, `more_than`, `at_least`, `less_than`, `at_most` | `value`: a decimal, compared as a number |
| any of the above but `checkbox`, and `attachment` | `is_filled_in`, `is_empty` | none |

No other combination is allowed (`condition_test`). The field read MUST belong to the field's own
signer or, under a sequential policy, to a signer of a lower `order`
(`condition_later_recipient`); it MUST exist (`condition_unknown_field`). Conditions and formulas
together MUST NOT read one another in a loop (`condition_loop`). A `signature`, `initials` or
`signing_date` field takes no condition (`condition_not_allowed`); the options of one radio group
carry the same condition or none.

A hidden field reads as no answer: a test on it is false except `is_empty`, `is_not` and
`is_not_ticked`, and a formula reads it as 0. The hidden fields of a revision are found in the
order conditions and formulas read each other, from the values the revision seals. A hidden
field has **no value**, is not drawn and is not required; a formula field that is hidden is not
computed. When the signer signs, the engine settles their values: it computes their formulas and
hides fields until both agree, and refuses a value or file sent for a hidden field
(`condition_hidden_value`). The verifier works the hidden fields out again from each signed
revision and rejects a hidden field that has a value (`condition_hidden_filled`); the other
checks of §4.4 (required fields, formulas) then apply to the fields that show.

**`prefill`** (OPTIONAL): a value the preparer filled in, `{"value", "signer_can_change"?}`
(`signer_can_change` absent means `false`: locked). Only `text`, `multiline`, `number`,
`checkbox`, `dropdown` and `radio` fields take one (`prefill_not_allowed`). `value` MUST be what
the signer's own entry would be stored as, not empty: canonical for a format or number format,
`true` or `false` for a checkbox, one of the `options`, and `true` for a radio option, at most
one per group (`prefill_value`). The signer's revision writes it: a locked value always (a
different value is refused, `prefill_locked`), an editable one unless the signer gives another.
The verifier rejects a signed revision in which a field that shows does not hold its locked
value, or a radio group whose locked option is not the only one selected (`prefill_changed`).

### 4.11 Payments (`payment`, version 18 and later)

A `payment` field states, before anyone signs, what its signer pays and to whom, and holds, once
they have signed, the record of the card hold made for it and the words they agreed to. A writer
uses version 18 only when an envelope has such a field; versions before 18 refuse one. The
document never says that anything was *paid*: the charge, and any refund, happen after signing and
are not in the file, and a verifier MUST NOT say otherwise.

**The terms** are the field's REQUIRED member `payment`, refused on every other field type. They are
prepared terms (§4.2):

| Member | Rule |
| --- | --- |
| `processor` | `stripe`, and no other value |
| `account` | the account charged for: `acct_` and 1 to 64 ASCII letters or digits |
| `payee` | who is paid: 1 to 100 characters |
| `payee_country` | two capital letters (ISO 3166-1 alpha-2) |
| `contact` | an email address for questions about the payment, at most 254 characters |
| `currency` | an ISO 4217 code of the engine's table whose minor unit has 0 or 2 decimal places |
| `lines` | 1 to 20 lines `{label, amount?, formula?}`: a `label` of 1 to 120 characters and exactly one of `amount`, a canonical decimal with the currency's decimal places (negative for a discount), and `formula`, `{expr, map}` as a `formula` field's (§4.4) and under the same rules on the fields it may read, for the field's signer |
| `max` | the most the payment may come to, in the currency's main unit: an integer from 1 to 1 000 000 |
| `timing` | when the card is charged: `completion` (when every signer has signed) or `signature` |
| `tax_included` | OPTIONAL boolean, omitted when false |
| `balance` | OPTIONAL: one line, as in `lines`, that is stated and never collected here |
| `refund_terms` | OPTIONAL: 1 to 500 characters |
| `test` | OPTIONAL boolean, omitted when false: a test payment, in which no money moves |

Texts are not blank and hold no control or bidirectional-control characters (`refund_terms` MAY have
line breaks) and no payment card number: 13 to 19 digits, single spaces or hyphens allowed between
them, that start as a card brand's numbers do and whose Luhn check digit is right (the reference
`find_card_number`). The same goes for the field's `name` and `label`. The field
MAY have a `name`, a `label` and a `condition`; it takes no `prefill`, `group`, `options`, format,
`length` or `check_message`. No condition or formula reads a payment field. A signer has at most
one, all the payment fields of an envelope have one `currency`, and the field's slot can pay: in
version 18, its `role` is not `approver` or `cc` (in any case); from version 19 only its `action`
decides, and it is not `approve` (§4.12). In a test document (§4.9)
every payment is a `test` one. Lines that all have an `amount` MUST NOT add up to less than zero or
more than `max`. Terms that break a rule are refused when a document is prepared, and make revision
0 invalid (`payment_terms_invalid`).

**The amount due.** From the values of the signer's revision, each formula line is computed exactly
(§4.4, without rounding), the lines are added, and the sum is rounded once, half up, to the
currency's decimal places. A negative total, one above `max`, or a formula that cannot be computed
is not an amount: no such revision can be signed, and one that claims to be is invalid
(`payment_amount_mismatch`). The balance is computed the same way, and is at least zero and at most
1 000 000. The amounts shown for single lines are each rounded for display only, so they may differ
from the total by a rounding.

**The value** is canonical JSON: the members below, in this order, no spaces, strings escaped as
the reference `payment.rs` writes them (only `"`, `\` and line breaks are escaped, as `\"`, `\\`
and `\n`). Any other text for the same record is invalid, as is a member this table does not
have (`payment_value_invalid`).

| Member | Rule |
| --- | --- |
| `v` | `1` |
| `status` | `held`: the card is held for the amount; `none`: the total is zero; `skipped`: something is due, the field is not `required` and the signer did not pay |
| `amount`, `currency` | the amount due and its currency, exactly (`payment_amount_mismatch`) |
| `reference` | the processor's reference: `pi_` and 1 to 128 ASCII letters, digits or `_` |
| `brand` | `visa`, `mastercard`, `amex`, `discover`, `diners`, `jcb`, `unionpay` or `other` |
| `last4` | the card's last four digits |
| `wallet` | OPTIONAL: `apple_pay` or `google_pay` |
| `at` | when the hold was confirmed: `YYYY-MM-DDTHH:MM:SSZ` |
| `keep_card` | boolean: whether the payer ticked the box that lets the card be kept |
| `text`, `lang` | the id (1 to 64 ASCII letters, digits, `-`, `_` or `.`) and language (1 to 35 ASCII letters, digits or `-`) of the words the payer agreed to |
| `statement` | those words: 1 to 2000 characters, under the rules for texts above, line breaks allowed |

`reference` to `statement` are present exactly when `status` is `held`. A signed slot's payment field
that its condition does not hide MUST have a value (`payment_missing`), which MUST be `none` when
nothing is due and MUST NOT be when something is; `skipped` where a payment is `required` is
`payment_missing`, and any other status that does not fit the amount is `payment_unexpected`. A
hidden payment field has no value (§4.10), and a decline fills none.

**What is drawn** is two lines of text, in English whatever the languages of the signers: the
currency code and the amount, followed by ` · TEST, not a real payment` for a test payment; then
`hold recorded · Visa •••• 4242 · 2026-12-22` (brand, last four digits, date of `at`),
`no payment due` or `not paid`. Each line has half of the box, with a font size of its own. The page
never says that a hold was confirmed: the signer writes the value it is drawn from.

**What a reader is told.** Whoever fills the slot writes the value, so on its own a hold is only
*recorded at signing, not checked with the payment processor* (warning `payment_not_confirmed`). It
is confirmed by a payment attestation that counts (§5.6). A payment adds nothing to a signer's
identity or level. Every test payment is reported (warning `payment_test`).

Writers refuse, in every version, a `text` or `multiline` value that holds a payment card number
(`value_card_number`), from the signer or from the sender. It is not a rule of the format: a
verifier never applies it.

### 4.12 Approvals and groups (`action`, `allowed_emails`, version 19 and later)

A writer uses version 19 only when a slot has one of these two members; every other document keeps
the version it would have had. Versions before 19 refuse both, and the kind and status `approved`.

**Approvals.** A slot whose `action` is `approve` is an *approver's*: the person agrees to the
document and does not sign it. `action` is a prepared term (§4.2), so what a slot does is fixed
before anyone acts. From version 19 only `action` decides it; `role` is display text.

- An approver's revision has all that a signer's has: a PAdES signature by an ephemeral key, a token
  bound to it (§5), a record, an audit entry, its place in the order. Its record's `kind`, its audit
  entry's `action` and its slot's `status` are `approved`.
- A slot is completed only by its own action: the verifier rejects an approval in a signer's slot and
  a signature in an approver's (`slot_action_mismatch`). Either may be declined.
- At least one slot of an envelope MUST sign.
- An approver needs no `signature` field, and nothing is drawn without one. In one, the engine writes
  who approved (§4.4, §4.8); the record has no `drawing` and no `initials`. An approver MUST NOT have
  an `initials` or a `payment` field. The other field types follow the rules of any slot.
- The PDF signature's `/Reason` is `Approved`, or `Approved: ` and the reason the approver gave.
- A verifier, and anything that reports on the document, MUST say that the person *approved*, and
  MUST NOT say that they signed.

**Groups.** A slot whose policy has `allowed_emails` (§5.3) stands for a group: any one of the listed
people completes it, and the slot is then filled, as any other. Its `name` is the group's: 1 to 120
characters, not blank, without control or bidirectional-control characters, and without invisible
ones such as a zero-width space; the joiners, variation selectors and fillers a script needs are
allowed, beside at least one character that shows. A report says who acted
(the verified email, as for any slot) and for which group (`group`). The whole list is in the
document: everyone who has the file can read it.

One person may act in two slots, for example their own and a group's: the document stays valid,
because a slot asks for one of the listed people and not for a different one each time. The verifier
says so when at least one of the slots is a group's (warning `same_person_two_slots`). Two records are
by one person when their verified emails are equal (§5.3) or their `idp_issuer` and `idp_subject` are.
A refusal completes nothing, so a `declined` record is not counted.

### 4.13 Letters outside the standard font (version 21 and later)

Before version 21 every text the engine draws uses the standard font, Helvetica with
WinAnsiEncoding, and a character that encoding lacks is drawn as `?`. From version 21 the texts of
a signer's revision (field values, their captions and the signature box) can also use the **letter
set** `signpdf-letters-v1`: one drawing per letter, made once from named fonts and pinned by hash in
the engine. Everything else (the document-ID stamp, the test stamp, initials) keeps the standard
font. The set has Latin, Greek, Cyrillic, Han, kana and Hangul; it has no Arabic, Hebrew or emoji.

**The record says how.** `letters` (§6.1) is REQUIRED in a record that signs or approves, and
absent in a decline and before version 21. `sc`, `tc`, `jp` and `kr` draw with the set, and name the
form Han characters take (simplified Chinese, traditional Chinese, Japanese, Korean). `plain` draws
with the standard font alone, as before version 21: a writer uses it when it cannot load the
drawings.

**One face for a whole text.** A text is first composed (Unicode NFC); the envelope keeps it as it
was typed. It is drawn with Helvetica when `letters` is `plain`, or when the set has none of the
characters Helvetica lacks. Otherwise the whole text is drawn from the set, in the Japanese form
when it holds kana, else in the Korean form when it holds Hangul, else in the form of `letters`. A
character the face lacks is drawn as `?`.

Kana are U+3041 to U+30FA, U+30FC to U+30FF, U+31F0 to U+31FF and U+FF66 to U+FF9F; the middle dots
U+30FB and U+FF65 are not, because Chinese writes them too. Hangul are U+1100 to U+11FF, U+3131 to
U+318E, U+A960 to U+A97F, U+AC00 to U+D7A3, U+D7B0 to U+D7FF and U+FFA1 to U+FFDC.

**A drawing** is a PDF glyph procedure of at most 16 384 bytes. It serves one code point and one or
more regions, given as bits (1 `sc`, 2 `tc`, 4 `jp`, 8 `kr`). Drawings are grouped by code point
without its last four bits. Its leaf is SHA-256 of: the byte 0; the length of the set's name (4
bytes) and the name; the code point (4); the regions, its place in the group and the number of the
group's entries (1 each); the length of the procedure (4) and the procedure. Numbers are
big-endian. The leaves of a group form a tree as in RFC 9162 §2.1.1 (a node is SHA-256 of the byte 1
and its two children), and so do the roots of consecutive groups; the reference `letters/table.rs`
lists the roots of those second trees, and each letter's advance width.

**In the document**, the revision embeds the letters it draws and no others, as Type 3 fonts of at
most 255 codes named `/L0`, `/L1`... in the appearances that use them. Codes are given from 1 in the
order the revision first draws each letter. Each drawing is a stream whose `/SPDF_Letter` is its
**proof**: the code point, the regions, the place, the number of entries, and the hashes from the
leaf to the pinned root. A revision holds at most 2000 letters and 8 MiB of drawings. A verifier
takes from the revision only the drawings whose proof leads to the pinned root, draws the revision
again with them, and compares (§7.3): a drawing that is missing, changed, exchanged or added makes
the revision differ (`increment_not_allowed`).

**Text that does not fit.** A signer's own `text` without a `value_format`, or `multiline`, that its
field would not show whole is refused at signing, and is not valid in a signed revision, unless the
record's `letters` is `plain` (for `text`) or the value is the preparer's `prefill`. A writer MUST
check that a `prefill` shows whole when it prepares the document, drawn from the set and with the
standard font alone: the signer cannot shorten it, whatever their device loads. The verified email address is never
refused: when the signature box cuts it, the verifier says so (`identity_not_shown_whole`), as it
does for a field in any version (`value_not_shown_whole`) and for a `?` in place of a letter
(`letters_not_shown`). None of the three changes the verdict.

**Optional dates.** Version 21 keeps the rule of version 20: a `date` field that is neither
`required` nor a `signing_date` field may stay empty (§4.4). A writer whose host wants the signer to
choose such a date MUST seal the field as `required`, because the version no longer asks for it.

## 5. Identity binding

### 5.1 Keys and fingerprints

Each action uses a fresh P-256 key. Its public key is written base64 (uncompressed SEC1, 65
bytes); its **fingerprint** is SHA-256 of those 65 bytes.

### 5.2 The ID token

The preparer and every signer present an OpenID Connect ID token (compact JWS, ES256 or RS256)
whose `nonce` claim is:

```
nonce = SHA-256( SEC1 public key bytes ‖ ASCII bytes of the hex document digest )
```

where the document digest is `source_digest` for the preparer and the record's `doc_digest`
(§6.1) for a signer. A token with another `nonce` MUST be rejected: it is not bound to this key
and these bytes. The token MUST carry `email` and `email_verified: true` (Microsoft
organizational accounts: the `xms_edov` claim), its `aud` MUST be an application the verifier's
trust list allows for its issuer (§9), and it MUST have been valid (`iat` ≤ signing time ≤ `exp`,
with the reference implementation's 5-minute leeway) at the signing time of the revision. The
token and the JWK that signed it are archived in the envelope; the JWK is attacker-controlled
data until §9 anchors it.

### 5.3 Identity policies

A slot's `identity_policy` has OPTIONAL `allowed_issuers` (issuer strings, a Microsoft issuer
MAY contain `{tenantid}`, matched against `tid`), `required_email` (case-insensitive),
`required_domain`, `required_tenant`, `required_subject`, `min_level` (`L1` to `L5`, default
`L1`) and `required_methods` (`email-code`, `account`, `organization`, `phone`, …). The rules
are those of `docs/SECURITY_MODEL.md` §5: the verifier computes each identity's assurance level
from the token and its own trust list, never from the envelope; an identity below its slot is
not valid (`identity_insufficient_level`). Version 3 envelopes carry `min_assurance` instead (`consumer` reads as
L1, `enterprise` as L3) and a decoder MUST write it back as it was.

From version 14 a policy MAY also carry `pin` (`{iss, sub}`: the provider account the sender
named) and `confirm_at_signing` (boolean, default `false`). A pinned slot is filled only by a
token whose `iss` and `sub` equal the pin, in both binding modes (`recipient_pin_mismatch` in
`document` mode, `opening_recipient` in `opening-v1`); the pin then decides alone, and
`required_email` and `required_domain` are not applied, because the account's address may have
changed since. The token MUST still carry a verified email. An older version holding `pin`,
`confirm_at_signing`, `opening` or a `binding` is refused as malformed.

From version 17 a policy whose `required_methods` holds `phone` MUST also carry
`phone_commitment` (base64url without padding of 32 bytes: SHA-256 of a salt the signing
service keeps, followed by the number in E.164 form) and `phone_hint` (the number's last two
digits, `^[0-9]{2}$`), and a policy without `phone` MUST carry neither; a writer refuses any
other combination. A writer uses version 17 only when a slot requires `phone`, so that verifiers
of older versions refuse such a document (§13.2) instead of passing a slot they cannot check.
An older version holding either member, or a record's `attestations`, is refused as malformed.

From version 19 a policy MAY carry `allowed_emails`, an array of 1 to 50 addresses: the verified
email MUST equal one of them, compared as `required_email` is (ASCII letters in any case, nothing
else is folded). Each entry is `local@domain` of at most 254 bytes without spaces, control
characters or invisible ones (a joiner included), and no two are equal under that comparison. With `required_domain`, every entry MUST be
in that domain. The list replaces the rules that name one person: a policy that has it MUST NOT have
`required_email`, `required_subject`, `pin`, `phone_commitment`, `phone_hint` or the method `phone`
(one number cannot belong to a group). Every other rule still holds for the person who acts. The
preparer and the verifier check these rules, an empty array included (`preparer_revision_invalid`).

### 5.4 Confirmed at opening (`opening-v1`, version 14)

From version 14 a signer revision is bound to its signer in one of two modes, named by the
record's `binding` (§6.1). Without `binding` the mode is `document`: §5.2 applies unchanged. With
`binding.mode` `opening-v1`, the signer signed in when they opened the link, before the
document was known to the page, and the service recorded that sign-in; the token's `nonce` is
then not over the document. A verifier MUST refuse any other `mode` (`binding_unknown_mode`).

Notation: `lp(x)` is the 4-byte big-endian length of `x` followed by `x`; `u64(t)` is `t` as an
8-byte big-endian integer; texts are UTF-8; digests are SHA-256, written as lowercase hex.

**Who may use it.** The envelope's `opening` terms MUST be present with `confirm_first` true,
`policy.signature_timestamps` MUST be `required` (`opening_schema`), and the slot MUST NOT ask
for a fresh check at signing: no `confirm_at_signing`, no `min_level` above L3, no
`required_methods` `id-document` or `qualified` (`opening_not_allowed`). A slot that requires
`phone` may use it: the record's phone attestation (§5.5) carries the opening nonce, so the code
the signer entered before signing is bound to the same key K.

**The binding.** `binding` has exactly `mode`, `tenant` (equal to `opening.tenant`), `challenge`
(base64url, 32 bytes), `challenge_expires_at` (RFC 3339 to the second, `Z`), `exchange`
(base64url of the service's exchange record, kept byte for byte) and `manifest` (a compact JWS,
`typ` `signpdf-opening+jws`, ES256, signed by the attestor's evidence key). Unknown, missing or
duplicate members are refused (`opening_malformed`).

**The nonce.** The record's `id_token` MUST carry

```
nonce = hex SHA-256( lp("signpdf/identity-binding") ‖ lp("opening-v1") ‖ lp(tenant)
                     ‖ lp(envelope_id) ‖ lp(signer_id) ‖ lp(K) ‖ lp(challenge)
                     ‖ u64(challenge_expires_at) )
```

where `K` is the record's 65-byte public key, which MUST be a valid uncompressed P-256 point
(`opening_nonce`). The vectors are in `spec/vectors/opening-v1.json`, and a whole signed
document with its trust list and verdict is in `spec/vectors/opening-v1-e2e/`.

**The digests the manifest signs.** `identity_sha256` is SHA-256 of
`lp("signpdf-opening-identity-v1") ‖ lp(id_token) ‖ lp(idp_jwk) ‖ lp(exchange bytes)`.
`intent_sha256` is SHA-256 of `lp("signpdf-intent-v1") ‖ lp(tenant) ‖ lp(envelope_id) ‖
lp(signer_id) ‖ lp(action) ‖ lp(base digest, 32 bytes) ‖ u32(n) ‖ n × (lp(field id) ‖ lp(value))
‖ u32(m) ‖ m × (lp(field id) ‖ lp(displayed name) ‖ lp(file SHA-256, 32 bytes)) ‖
lp(appearance digest) ‖ lp(decline reason)`, where `action` is `decline`, `approve` or `sign`
(from version 19, the slot's `action`, §4.12; before, `approve` for a slot whose `role` is exactly
`approver`); the values are the signer's fields that hold a value,
in envelope order, except signature, initials and attachment fields; the attachments are the
files of the signer's attachment fields, in the order their values list them; and the
appearance digest is SHA-256 of `lp("signpdf-appearance-v1") ‖ lp(canonical JSON of the
record's drawing, or empty)`, or 32 zero bytes for a decline. The base digest is the record's
`doc_digest`. A verifier rebuilds every digest from the document itself.

**The checks.** A verifier applies the checks below to an `opening-v1` revision after all the
checks of §7.2, and reports a positive identity only when every one passes. The checks that need
no clock come first, so that an integrity failure is never hidden behind a trust result:

1. the terms and the slot allow the mode (above);
2. the binding and the exchange record decode strictly, and name this tenant, envelope, slot,
   key `K` and attestor (`opening_context_mismatch`);
3. the revision carries a signature timestamp over its own CMS signature, made by key `K`
   (`opening_no_signature_timestamp`, `opening_timestamp_invalid`);
4. the manifest's literals hold (`v` 1, `mode`, the version-1 limits, the attested list) and its
   digests equal those rebuilt from the record (`opening_manifest_mismatch`,
   `opening_identity_mismatch`, `opening_intent_changed`);
5. the token's `nonce` is the one above, and the exchange record's mirrors (`iss`, `sub`, `aud`,
   `azp`, `email`, `iat`, `nbf`, `exp`, `auth_time`, `amr`) equal the token's
   (`opening_nonce`, `opening_exchange_mismatch`);
6. the token verifies under the issuer's pinned key (§9.1); its `aud` is exactly one client, the
   one registered for the issuer (by the trust list's attestor entry, else by `opening.clients`;
   a registration under Microsoft's `{tenantid}` issuer matches through the token's `tid`;
   `opening_audience`; with an attestor the verifier does not list, the identity is untrusted
   instead); `nbf`, when present, is at or before the signing time; `auth_time` is
   present and no older than 30 days, and the email-code issuer's or a passkey's `amr` is the
   one its profile names (`opening_auth_time`, `opening_token_invalid`); a token whose `acr` is
   `urn:signpdf:acr:account-session` comes only with the exchange's `via` `app-session`, and
   that via only with such a token, which carries a non-empty `amr` (each value 1 to 64
   characters of `a-z`, `0-9`, `-`, `_`) and an `auth_time` at most 43,200 seconds before its
   `iat`, from an issuer the verifier's trust list knows as `email-code` (a signing service's own
   sign-in, never an `account` or `organization` provider) (`opening_token_invalid`);
7. the signer is the invited one: the pin when the slot has one, else the slot's identity policy;
   with `via` `app-session`, also the account that prepared the document: the token's issuer
   and `sub` are those of the preparer's token (`opening_recipient`);
8. the manifest's JWS verifies under a key the verifier's trust list holds for the prepared
   attestor (§9.1 `attestors`); an unknown attestor is a trust result, `identity_unknown_attestor`,
   not an integrity failure; a key that does not verify is `opening_manifest_invalid`;
9. the times hold, with S the trusted signature timestamp's time: the challenge lasted at most
   600 seconds and the exchange happened inside it; `window_start` is the token's `iat` (or
   `min(iat, auth_time)` for the email-code issuer); the service's activity times are ordered and
   at most 300 seconds apart; `grant_expires_at = min(finish_authorized_at + 300, window_start +
   1800, exp − 60)` exactly and at least 60 seconds after `finish_authorized_at`; and
   `finish_authorized_at − 60 ≤ S ≤ grant_expires_at` (`opening_window`). Without a trusted
   timestamp the identity is `no-trusted-time`;
10. the challenge is used by no other record of the document (`opening_reused`).

The revision itself is then held to the closed set of §7.3 (`opening_increment_not_allowed`).
The result reports `binding`: the mode, the confirmation time and its basis, the method, and
the timestamp's time, with `timing` `after` or `within-clock-tolerance`.

### 5.5 Phone codes (`phone`, version 17)

A slot that requires `phone` (§5.3) is filled only with evidence that the signer entered a code
sent by text message to the number the sender gave: a **phone attestation** in the record's
`attestations` (§6.1). The number is never in the document: the slot holds its commitment and
its last two digits, and the signing service keeps the salt. An attestation is a compact JWS:

| Part | Value |
| --- | --- |
| header | `alg` `ES256`, `typ` `signpdf-phone+jwt`, `kid`: the issuer's key, the key and JWKS of its ID tokens |
| `iss` | the attesting issuer |
| `aud` | a string or an array: the application (as for ID tokens, §5.2) |
| `iat`, `exp` | Unix times; `exp − iat` is at most 600 (the reference issuer uses exactly 600) |
| `nonce` | exactly the `nonce` of the record's ID token, which binds it to this document, revision and key |
| `jti` | a random identifier |
| `channel` | `sms` |
| `phone_commitment`, `phone_hint` | the slot's |

It names no `sub`: the nonce binds it, and the ID token may come from another issuer. A writer
refuses an attestation whose `nonce` is not its ID token's. A verifier counts an attestation
only when all of these hold:

1. its issuer is listed in the trust store with `attests` holding `phone` (§9.1); a test issuer
   only when the store lists it so, and the bundled development issuer only with
   `allow_insecure_dev_issuer`;
2. the JWS verifies under a key the store pins for that issuer (looked up by `kid`; the record's
   `idp_jwk` when the same issuer signed the ID token), for an `aud` the store trusts for it,
   inside the key's validity window at `iat` (with trusted time where the window or the issuer
   requires it, as for ID tokens); `typ` is `signpdf-phone+jwt` and `alg` `ES256`; the
   algorithm policy (§8.3) accepts it;
3. `channel` is `sms`, `nonce` equals the ID token's, `0 < exp − iat ≤ 600`, `iat` is at most
   600 seconds after the record's `signed_at` and within 600 seconds of the ID token's `iat`
   (for an `opening-v1` record, §5.4, whose token may be up to the opening window older than
   the signature: at most 600 seconds before `signed_at` instead), and the signing time (§8.1)
   is at most 300 seconds after `exp`;
4. `phone_commitment` and `phone_hint` equal the slot's.

A valid attestation adds the basis `{method: phone, issuer, phone_hint}` (described as "phone
ending 42 confirmed by text message, attested by {issuer}"): an L1 or L2 sign-in with it reaches
L3. An invalid one adds nothing and is reported as the warning `phone_attestation_invalid`; a slot
that requires `phone` is then not met (`identity_insufficient_level`). The trust rests on the
attesting issuer's key: a verifier cannot check the number, only that the issuer vouched for a
code sent to the number behind the commitment, which only the service that holds the salt can
reveal.

### 5.6 Payment attestations (version 18)

A **payment attestation** is the statement of a signing service's identity provider that the payment
processor reported the hold a payment field records (§4.11). It is made as a phone attestation is:
the same header (with `typ` `signpdf-payment+jwt`), `iss`, `aud`, `iat`, `exp`, `nonce` and `jti`
(§5.5), and these claims, all REQUIRED:

| Claim | Value |
| --- | --- |
| `envelope`, `field` | the `envelope_id` and the payment field's `id` |
| `processor`, `account` | as in the field's terms |
| `reference`, `status`, `amount`, `currency` | as in the field's value; `status` is `held` |
| `value` | SHA-256 (lower-case hexadecimal) of the field's whole value, so that the brand, the last four digits, the time, the answer about keeping the card and the agreed words are attested too |
| `test` | boolean, always written: whether the terms say `test` |

It counts only when points 1 to 3 of §5.5 hold, with `payment` in place of `phone` in `attests`, this
`typ`, and no `channel`; and every claim above equals what the envelope of that revision gives. A
phone attestation never counts as a payment attestation, nor the reverse: the `typ` and the
capability are checked first.

From version 18 a record's `attestations` holds at most one phone attestation and one payment
attestation, the phone one first; one that is out of place, a repeated one, and one of an unknown
`typ` do not count. Version 17 has phone attestations only. A writer refuses a payment attestation
whose `nonce` is not its ID token's or whose claims are not those of the value it writes.

When it counts, the report names its issuer with the payment (`confirmed_by`). When one is there and
does not count, the warning `payment_attestation_invalid` says why, and the hold is reported as not
confirmed (`payment_not_confirmed`). Neither changes whether the document is valid. The trust rests
on the attesting issuer's key: a verifier cannot ask the processor, and the statement is about the
moment of signing only.

## 6. Signature records and the audit log

### 6.1 Signature records

Each signer revision appends one record:

| Member | Meaning |
| --- | --- |
| `kind` | `signed`, `declined` or, from version 19, `approved` (§4.12) |
| `signer_id` | the slot it fills |
| `fingerprint`, `public_key` | the revision's ephemeral key (§5.1) |
| `algorithm` | `ECDSA_P256_SHA256` |
| `signed_at` | RFC 3339 signing time (device clock) |
| `timestamp_token` | OPTIONAL, legacy: base64 RFC 3161 token over the document before signing; reported, never used as a clock |
| `doc_digest` | SHA-256 of the file as the signer received it: the previous revision's bytes, `signed_prefix_len` long |
| `signed_prefix_len` | that length |
| `signature` | base64 DER ECDSA signature by the ephemeral key over the record payload below |
| `revision` | 0-based index of this record among the signature records (the first signer's is 0) |
| `id_token`, `idp_jwk`, `idp_issuer`, `idp_subject`, `idp_email`, `idp_audience` | the signer's token, the JWK that signed it, and mirrors of `iss`, `sub`, the verified `email` and the `aud` accepted |
| `utc_offset` | OPTIONAL `±HH:MM` between `-12:00` and `+14:00`: the signer's offset as the host reported it |
| `drawing` | from version 6, OPTIONAL: `{"kind": "drawn", "strokes": …}` or `{"kind": "typed", "paths": …}`, what the box shows beside the caption (§7.3) |
| `binding` | from version 14, OPTIONAL: how the token is bound to the revision (§5.4); absent means `document` |
| `initials` | from version 12: the initials the signer chose (`signer-v1`, §4.6), present exactly when the revision signs and the signer has a further `initials` field; absent before version 12 |
| `letters` | from version 21, in a record that signs or approves: `sc`, `tc`, `jp`, `kr` or `plain`, how the revision draws text (§4.13) |
| `attestations` | from version 17, OPTIONAL: array of compact JWS strings, the phone attestations of §5.5 and, from version 18, the payment attestations of §5.6; omitted when empty |

The record payload, signed by the ephemeral key, is the UTF-8 string:

```
signpdf-pades-rec-v2|<envelope_id>|<kind>|<signer_id>|<fingerprint>|<revision>|<doc_digest>|<signed_prefix_len>|<signed_at>
```

From version 14 it is `signpdf-pades-rec-v3|` followed by the same fields and a last field:
`document`, or `opening-v1:` and the lowercase hex SHA-256 of the binding's manifest. The audit
entry of an `opening-v1` revision ends with `; confirmed at opening`.

The record's key MUST be the key of the PAdES signature that ends its revision, and the slot's
`public_key` and `fingerprint` MUST be set to it.

### 6.2 The audit log

The log is append-only: each revision adds exactly one entry (the preparer's `prepared`, a
signer's `signed`, `approved` or `declined`) and MUST NOT change earlier ones (`audit_log_rewritten`). An
entry has `seq`, `action`, `actor_fingerprint`, `actor_name`, `at`, `details`, `prev_hash`,
`entry_hash`, `signature` and OPTIONAL `esign_consent`.

```
content    = seq "|" action "|" actor_fingerprint "|" at "|" details "|" prev_hash
             [ "|" consent ]
consent    = "esign-consent=" version ";lang=" lang ";sha256=" hex [ ";ref-sha256=" hex ] ";at=" time
entry_hash = SHA-256(UTF-8 content)
signature  = base64 DER ECDSA signature of the ASCII entry_hash by the actor's key
```

`prev_hash` is the previous entry's `entry_hash`, or the string `GENESIS` for the first entry.
Every entry MUST be signed by a key the envelope knows (the preparer's `created_by_pubkey` or a
filled slot's key); an unsigned entry or an unknown actor breaks the chain (`audit_log_broken`).
The consent record's members are limited to characters needing no escaping: `version`
`[a-z0-9][a-z0-9.-]{0,63}`, `lang` a lower-case BCP 47 tag of 35 characters at most, 64-hex
hashes and a UTC time ending in `Z`; a malformed record is reported.

## 7. Revision rules

### 7.1 The preparer's revision (revision 0)

The first signature's key MUST be `created_by_pubkey`; the file MUST begin with `source_len`
bytes whose SHA-256 is `source_digest`; the preparer's additions MUST be limited to the
document-ID stamp, one signature field and, in a test document, the test stamp on every page (§4.9); the preparer's token MUST verify at `created_at` and
be bound (§5.2) to `created_by_pubkey` and `source_digest`; every slot MUST be `pending`, the
log MUST hold one `prepared` entry and no records; a documents index MUST match the pages (§4.5).
The prepared terms MUST follow the rules a conforming preparer enforces: a non-empty `title`; at
least one slot; slot `id`s non-empty and unique, `order` 1 or more, no `public_key` or
`fingerprint`; field `id`s unique, each field assigned to a known slot, on a page of the source
and within its visible area, with no `value`; field settings that suit the field's type (§4.4);
each radio group held by one slot with one `required` setting and at least two distinctly
labelled options; formulas that read only number inputs of the same or an earlier signer,
without loops; a usable `service_link` and `verify_at`; the rules of §4.12 and of
`allowed_emails` (§5.3). A preparer also refuses an expiry
already past and an identity policy it cannot fill; a verifier does not re-check those.

### 7.2 Signer revisions

Each later signed revision MUST be exactly one participant's action, replayed against the
envelope of the revision before it:

1. the prepared terms are unchanged (§4.2);
2. exactly one pending slot became `signed`, `approved` or `declined`, bound to this revision's
   key, and the record's `kind` is the slot's own action or a decline (`slot_action_mismatch`);
3. exactly one record and one audit entry were appended; earlier ones are unchanged; the
   record's `idp_issuer`, `idp_subject` and `idp_email` are the verified token's `iss`, `sub`
   and `email`, and the entry's `actor_name` is that email and its `details` the reference
   writer's sentence (`<email> signed (revision <n>); verified as <email> via <iss>`, or
   `<email> declined to sign[ (<reason>)]; verified as <email> via <iss>`; in an approver's slot
   `approved (revision <n>)` and `declined to approve`);
4. only that signer's empty fields were filled (§4.4);
5. the record's `signed_prefix_len` is the length of the previous revision, and `doc_digest`
   its SHA-256 (`unsigned_insertion` otherwise: something was slipped in between signatures);
6. the signer was entitled to act: in order (`sequential`: a slot of the lowest pending
   `order`), not after a decline, not after `policy.expiry` (§8);
7. the signer's token satisfies §5.2 and the slot's identity policy (§5.3);
8. the PDF increment holds only what §7.3 allows.

### 7.3 What a signer's increment may add

The increment only adds objects. The catalog may only gain an AcroForm, the AcroForm may only
gain one field (the signer's signature widget, on a page), and pages may only gain annotations.
The added annotations MUST be exactly the signer's signature widget and read-only texts drawing
their field values (every field of the signer that shows something has exactly one, and a
field that shows nothing has none), carrying only the entries the reference writer writes (no action, no
transform, no filter, no font but the standard one and, from version 21, the revision's own letter
fonts of §4.13). Content streams, resources, the page tree,
and existing annotations or signatures MUST NOT change (`forbidden_change`). The verifier
redraws each annotation from the envelope and the *verified* identity (email, key code, signing
time, provider) and compares byte for byte. In the signature box's drawing area only the ink
rule holds: pen strokes, or (typed) closed filled paths in the engine's one colour, clipped to
the area; from version 6 the box MUST show exactly the record's `drawing`, or nothing. The
complete rules are `docs/SECURITY_MODEL.md` §2 item 4.

The increment embeds its envelope (§3.2) and, from version 13, one file per entry of the signer's
attachment fields (in a revision that signs), and nothing else: each as a new `/EmbeddedFile`
stream (`/Subtype` its media type, `/Params << /Size n >>`, unfiltered or `/FlateDecode`) held by
a new `/Filespec` of its own with equal `/F` and `/UF` `signpdf-attachment-<field id>-<n>` (`n`
from 1, in the order the value lists the files), `/AFRelationship /Supplement` and a `/Desc`.
The file's length, media type and SHA-256 MUST be those its entry lists
(`attachment_mismatch`); any other file specification, or an embedded-file stream outside one of
its own, is refused (`unexpected_attachment`). These rules are version 13's; a verifier applies
none of them to an older version. A host extracts the files by their `/F`.

So that PDF viewers (Edge, Acrobat, others) list the signer's files, the increment also lists
them in the catalog's attachment tree (engines from December 2026; revisions that do not list
them, as earlier engines wrote them, stay valid). It then rewrites the catalog with a direct
`/Names` dictionary equal to the previous one (read through a reference if it was one) except
for `/EmbeddedFiles`, which is a direct dictionary holding only a direct, flat `/Names` array:
every entry the previous tree held, unchanged, and one entry per signer file, keys sorted and
distinct. A file's key, and its file specification's `/UF` (a text string), is the name its
entry lists without any path, control or direction characters or surrounding spaces (at most
200 characters, `attachment` when nothing is left), numbered `name (2).ext`, `name (3).ext`...
up to `(999)` when the tree already holds that name; each file takes the first free one, in the
order the files are written. New keys are written as UTF-16BE text strings (behind `FE FF`) and
read differently from every other key. When the previous tree cannot be read whole (a node that
is not a dictionary or is reached twice, a key that is not a string, an odd `/Names`, more than
100,000 nodes or entries), or no free name is left, the files are not listed. The verifier refuses any other change to the catalog or
its `/Names` (`forbidden_change`), an entry that names anything but one of the signer's files
of this revision, the envelope included (`unexpected_attachment`), and a file not listed when
the others are, listed twice, under another name, or whose `/UF` is not its key
(`attachment_mismatch`). A revision that lists none keeps `/UF` equal to `/F`. The envelope is
never listed.

From version 14 the increment is a **closed set**, in both binding modes: the verifier rebuilds
the signer's revision from the previous revision, the record (its values, attachments, drawing,
time, token and binding), the audit entry, the signature's `/Reason` and the recorded
signatures, and the rebuilt bytes MUST equal the revision's bytes everywhere outside the
signature's `/Contents` (`increment_not_allowed`, or `opening_increment_not_allowed` for an
`opening-v1` revision). A changed `service_link` is therefore no longer allowed in a version-14
revision. Older versions keep the rules above.

### 7.4 Envelope state

An envelope is **complete** when every slot is `signed` or, for an approver, `approved`, and **declined** (void) when any slot
is `declined`; no revision may follow a decline. An envelope keeps its `schema_version` for
life (§13.1).

### 7.5 The service link

`service_link` is not a prepared term and never decides validity. A verifier reports the
preparer's link only when it is an `https` URL with a DNS or IPv4 host, no user name or password,
and 512 bytes at most; when a later revision changed it, the verifier MUST ignore the change and
warn (`service_link_changed`).

## 8. Time

### 8.1 Signing time

A revision's signing time is the `genTime` of its trusted signature timestamp (`time_source`
`tsa`), else the record's `signed_at` (`device`). A timestamp is **trusted** when its TSA's CMS
signature, certificate and chain to an anchor of the verifier's trust list verify, with the
certificate-authority constraints of `docs/SECURITY_MODEL.md` §4. Untrusted timestamps are
reported but MUST NOT be used as a clock.

Every trusted timestamp at or after a signature (its own, a later signature's, a document
timestamp) proves it existed by that time; the earliest is the revision's `existed_before`. It
is the only evidence held against a key's `not_after` and `distrusted_after` (§9.1) and against
`policy.expiry`.

### 8.2 The signature-timestamp policy

`policy.signature_timestamps`: `optional` (absent; the host decides), `required` (every signer
revision is made with room for a timestamp; one the host could not add is accepted with a
`timestamp_missing` warning) or `none` (no signer revision may carry one; one forced in is
reported). The policy is a prepared term.

### 8.3 Algorithm policy

Digest and signature algorithms, key sizes and end dates come from the trust list's
`algorithm_policy`, or the built-in policy (version 1: SHA-256, SHA-384, SHA-512, ECDSA P-256,
RSA PKCS #1 v1.5 from 2048 bits, no end dates). Evidence relying on an algorithm past its end
counts only under an earlier trusted timestamp that does not itself rely on an ended algorithm.

## 9. Trust lists

### 9.1 The trust store (`trust.json`)

A trust store is a JSON object:

| Member | Meaning |
| --- | --- |
| `issuers` | array of `{issuer, name, jwks_uri?, keys, audiences, requires_trusted_time?, kind?, attests?}`; `keys` are JWKs (RFC 7517) that MAY carry `not_before`, `not_after`, `distrusted_after` (RFC 3339) and the informational `first_seen`, `last_seen`; `audiences` are the applications (`aud`) accepted for the issuer, an empty list accepting none; `kind` is `email-code`, `account` or `organization`; `attests` lists what else the issuer is trusted to attest with those keys and audiences, `phone` (§5.5) and `payment` (§5.6), absent meaning nothing; merging two stores keeps what either lists |
| `test_issuers` | OPTIONAL array of the same shape: the **test issuers** (below); only `issuer` is read |
| `tsa_anchors` | array of base64 DER certificates: the roots of trusted time-stamp authorities |
| `tsa_distrusted` | OPTIONAL array of `{cert_sha256, distrusted_after, name?}`: a timestamp whose chain holds the certificate with that SHA-256 (hex of its DER) and whose `genTime` is at or after `distrusted_after` (RFC 3339) is **not trusted** (warning `tsa_distrusted`); earlier ones still are. A chain certificate matches when its DER, or its other valid encoding (an ECDSA signature `(r, s)` as `(r, n - s)`), has that SHA-256; a certificate whose outer `signatureAlgorithm` differs from `tbsCertificate.signature` is refused. Merging two stores keeps the earlier time |
| `allow_insecure_dev_issuer` | MUST be `false` in any list used for real documents |
| `attestors` | OPTIONAL array of `{id, name, keys, clients}`: the services trusted to record a confirmation at opening (§5.4); `id` is the `iss` of their manifests, `keys` their evidence keys (JWKs with the windows above), `clients` the `{iss, client_id}` each uses with an issuer. A manifest counts only under trusted time |
| `algorithm_policy` | OPTIONAL, §8.3 |

An identity is **trusted** when its issuer (or the Microsoft `{tenantid}` template matched
against `tid`) is listed and the RFC 7638 thumbprint of the archived JWK equals that of a key
pinned for it. When the key has a window, or the issuer `requires_trusted_time`, trusted time
(§8.1) MUST place the signature inside the window; without such time the identity is
`no-trusted-time`, which is not an integrity failure. A key's window comes from the trust store
only; window members in an archived JWK MUST be ignored. Merging two stores never widens a
window. The full rules are `docs/SECURITY_MODEL.md` §3.

A **test issuer** is the identity provider a signing service uses for its test environment, with
keys apart from its live ones. Test issuers are listed in `test_issuers`, never in `issuers`: an
entry there trusts no identity, and a verifier that does not know the member ignores it, so it
finds the issuer unknown and the document not valid. A signature whose identity token comes from
a test issuer is a test signature, whether its identity is trusted or not: the document is a
test document (§4.9), and the report also sets `test` on that signature. Merging two stores keeps
every test issuer of either.

### 9.2 The signed trust list

A trust-list publisher (the hosted service) publishes its store as a **signed trust list**: the
trust store members above plus `type` (`sovrasign-trust-list`), `schema` (2), `sequence`
(strictly increasing), `issued_at`, `expires_at` (30 days later), `publisher`, `cells` and
`next_keys` (the JWKs of the next trust-list keys, committed in advance, in order). The signature is a
JWS (RFC 7515) with ES256 and a **detached payload**: `base64url(header) ".." base64url(sig)`,
the payload being the exact bytes of `trust.json`; the header's `kid` is the RFC 7638 thumbprint
of the trust-list key. A client pins the trust-list public keys at build time and MUST check the
signature before using a list.

The pinned keys are a **key chain**, in order: the key in use, then its pre-committed
successors. A client MUST apply the key-chain rule (reference: `signpdf_core::trust_list`):

1. A list signed by a key outside the chain is refused (`unknown_key`).
2. The signing key's **position in the chain decides first**: a list signed by a key later in
   the chain than the key of the list held is taken whatever its `sequence`; once it is held, a
   list signed by an earlier key is refused (`older_key`).
3. Under the same key, a lower `sequence` than the list held is refused (`older`).
4. Only a list signed by the chain's **last** key extends the chain: its `next_keys` not yet in
   it are appended, in order. `next_keys` of a list signed by any other key add nothing, so the
   key in use can neither rewrite nor withdraw its successors. The chain only grows: a
   pre-committed key that is itself compromised is removed by new pins.
5. A client that keeps the chain between runs keeps each extension with the thumbprint of the
   key that made it, and replays them on its pins when it loads: an extension counts only when
   its key is then the chain's last, so a build with new pins drops what an older chain added.

A list of a newer `schema` than the client reads is refused (`newer_schema`). Layout 2 adds
`tsa_distrusted` and this rule. An expired list MAY still be used; the verifier then reports
that an unknown key may be due to a stale list. The history of every published list is archived
in the repository's `trust-history` branch (`trust-lists/<sequence>.json` and `.jws`, §12.3).

## 10. The verification algorithm

Given a PDF and a trust store, a conforming verifier:

1. Finds every signature and document timestamp, in file order. None: `no_signatures`.
2. Reads the envelope of the last signed revision, reads only its `schema_version`, and refuses
   a version newer than it supports (§13.2) before parsing anything else.
3. Checks every signature and document timestamp (§3.1, §3.4) and that the last covers the
   whole file.
4. Checks revision 0 (§7.1), then each later revision in order against the one before it
   (§7.2, §7.3), and each document-timestamp increment (§3.4).
5. Checks the audit log (§6.2) and every signature record (§6.1).
6. Evaluates time (§8) and each identity against the trust store (§9.1) and its slot (§5.3),
   with the evidence of its record's attestations (§5.5).
7. Reports: `integrity_ok` is true when steps 1 to 5 found nothing and the order, expiry and
   identity-policy rules hold; `identities_trusted` when every identity is trusted;
   `valid = integrity_ok && identities_trusted`.

A verifier MUST NOT stop at the first finding when it can go on safely: the report lists every
finding it can establish. It MUST treat any input it cannot parse as invalid (or refuse it),
never crash, and bound its memory and recursion.

## 11. The verification report and its findings

The reference report (`VerificationReport`, JSON) has the verdicts `valid`, `integrity_ok`,
`identities_trusted`, `trusted_time_pending`; `document_sha256`, `original_len`; `complete`,
`declined`, `audit_ok`, `order_ok`; `preparer` and `signatures` (one status per revision: kind,
slot, the slot's `group` (§4.12), key fingerprint, signing time and its source, `existed_before`, identity, `identity_trust`,
`level`, `basis`); `messages` and `warnings` (English); `findings`; `service_link`;
`document_timestamps`; `validation_data`; `pades_level` (`B-B`, `B-T`, `B-LT`, `B-LTA`);
`algorithm_policy`; and the final `envelope`.

Each **finding** is `{code, severity, signer?, revision?, text}`. `severity` is `error` (the
document is not valid or an identity not trusted) or `warning` (the verdict does not change).
Codes are stable: a code is never renamed or reused, and a new kind of finding gets a new code.
Appendix A lists every code of this version: the report's findings (severity `error` or
`warning`), then the codes the engine uses for its own errors, refused field values and formula
fields, which are not findings of a report. A conforming verifier SHOULD use these codes, so that
hosts can translate them.

## 12. Test vectors

The test vectors are released under CC0 1.0 so that anyone can copy them into their own tests.

### 12.1 Compatibility corpus

`core/signpdf-core/tests/corpus/v<N>/<date>-<commit>/`: documents written by a build of each
supported schema version, each with that build's report (`*.report.json`), the `trust.json`
pinning its test keys, and `SOURCE.txt` (commit, toolchain, commands). A conforming verifier
MUST reach the stored verdict (`valid`, `integrity_ok`, `identities_trusted`) for every document
under its set's `trust.json`; from version 7 the reports carry finding codes, which it SHOULD
reproduce. `newer/schema-v1000.pdf` is a sound document whose envelope claims version 1000: a
verifier MUST refuse it as unsupported (§13.2), not report it invalid.

### 12.2 Attack corpus

`core/signpdf-core/tests/attack/`: one document per attack class of
`docs/SECURITY_MODEL.md` §6 that a file can show, with `<name>.expected.json` (`outcome`
`report` or `error`, the three verdicts, and the sorted `errors` and `warnings` codes) and one
`trust.json` for all of them. `control-two-signers.pdf` is an honest document that MUST verify
as valid under that `trust.json`, so every other failure is the attack's.

### 12.3 Archives

Every published verifier build is archived as a release with its hashes and rebuild steps
(`.github/workflows/pages.yml`), and every signed trust list in the `trust-history` branch
(`.github/workflows/trust-archive.yml`); both are also offered to Software Heritage
(`docs/RELEASES.md`). A document can so be checked years later with the verifier and
the trust list of its time.

### 12.4 Trust-list vectors

`spec/vectors/trust-list-rotation.json` (made by `spec/vectors/make-trust-list-vectors.mjs`):
public trust-list keys, lists signed with them, and cases (pins, then steps with the expected
outcome and the sequence held at the end) for the key-chain rule of §9.2: a forged high
sequence from the old key then the new key's real list (taken), a key outside the chain
(refused), the old key's list replayed after a rotation (refused), keys pre-committed by the
last key (followed), an update with new pins. `spec/vectors/tsa-distrust/`: a completed envelope
with one document timestamp and four trust stores distrusting its authority from after, at and
before the stamp's time (or not at all), with the expected verdicts (`expected.json`): the stamp
counts before `distrusted_after` and not at or after it. A conforming client and verifier MUST
reproduce every outcome.

### 12.5 Initials vectors

`spec/vectors/initials-name-v1.json`: cases of the `name-v1` rule (§4.6), each a slot name, a
verified email address and the letters a writer stamps and a verifier expects (names with
titles and suffixes, particles, hyphens, accents inside and outside WinAnsiEncoding, other
scripts, no name). A conforming writer, verifier and any page that shows the letters before
signing MUST give the same letters for every case.

`spec/vectors/initials-signer-v1.json`: for the `signer-v1` rule (§4.6), letters a writer
accepts and a verifier expects (`valid`), letters both refuse (`invalid`: too many, spaces,
digits, punctuation, symbols WinAnsiEncoding draws, letters it lacks, look-alikes of other
scripts, a decomposed accent, invisible and control characters), and the starting value a host
offers for a slot name and a verified address (`prefill`, `null` when there is none). A
conforming writer, verifier and signing page MUST agree on every case.

## 13. Versioning

### 13.1 Rules

The rules are those of `docs/SECURITY_MODEL.md` §8. In short: an envelope keeps its version for
life; a build never signs a newer version; every **stable** version from the oldest supported
to the newest verifies forever, each under its own rules; any change to a stable version's shape
or to what a revision may contain is a new version. Versions up to and including 12 are
**experimental** until the first hosted release fixes its version as the first stable one; an
experimental version may change in place and its corpus fixtures are then replaced.

A word is a shape too: a new value of any member with a fixed list of values, in the envelope or in
a part another service signs (such as the exchange record's `via`, §5.4), is a new version. A reader
that knows the version but not the word would otherwise call a good document not valid.

| Version | Adds |
| --- | --- |
| 3 | the first supported version: `min_assurance`, `policy.signature_timestamps`, field date terms, `utc_offset`, consent records, `service_link` |
| 4 | `min_level` and `required_methods` replace `min_assurance` |
| 5 | the `documents` index |
| 6 | `drawing` in signature records |
| 7 | `number` fields with `number_format`, and `verify_at` |
| 8 | `value_format`, `length` and `check_message` on fields, `number_format.currency`, and `formula` fields |
| 9 | `initials_rule` (`name-v1`): initials stamps from the slot's name instead of the verified email address |
| 10 | `stamp`: the word and colour of the document-ID stamp, chosen by the preparing host |
| 11 | no new member: the signature box shows the drawing large with the details under it (§4.8), and the document-ID stamp's box is measured from Helvetica's widths (§4.7) |
| 12 | `initials_rule` `signer-v1` and the records' `initials`: each signer chooses the letters of their initials stamps, and their own signature covers them (§4.6) |
| 13 | attachment fields (`field_type` `attachment`): the signer's files are embedded in their revision and the field's value lists each one's name, type, size and SHA-256 (§4.4, §7.3) |
| 14 | confirmed at opening: the `opening` terms and the records' `binding` (`opening-v1`, §5.4), the slot's `pin` and `confirm_at_signing` (§5.3), the record payload `v3` (§6.1) and the closed set of a signer's increment in both modes (§7.3) |
| 15 | test documents: `test`, the test stamp on every page (§4.9) |
| 16 | smart fields: the fields' `name`, `condition` (hidden fields keep no value) and `prefill` (§4.10) |
| 17 | phone codes: the slot policy's `phone_commitment` and `phone_hint` (§5.3), the records' `attestations` and the trust store's `attests` (§5.5, §9.1); written only when a slot requires `phone` |
| 18 | payments: `payment` fields (§4.11) and payment attestations in the records' `attestations` (§5.6); written only when an envelope has a payment field |
| 19 | approvals and groups: the slot's `action`, the kind and status `approved`, and the slot policy's `allowed_emails` (§4.12, §5.3); written only when a slot has one of them |
| 20 | no new member: a `date` field that is neither `required` nor `signing_date` may stay empty (§4.4); written only when an envelope has such a field |
| 21 | the records' `letters`: a signer's text is drawn in every script of the pinned letter set, and typed text that would not show whole is refused (§4.13); written only when the host asks for it |

### 13.2 Unknown versions

A reader MUST read `schema_version` before anything else. For a version newer than it
supports it MUST refuse the document as unsupported (the reference engine's error
`unsupported_version`, code 16 on its FFI and WebAssembly interfaces), MUST NOT report it invalid, and MUST NOT sign, decline or
re-prepare it. A version older than the oldest supported one is refused likewise.

An exchange record whose `via` the reader does not know, sound in everything else and covered by a
manifest that the attestor of the prepared terms signed, is refused the same way. Without that
signature the record is malformed (`opening_malformed`).

### 13.3 This specification

Revision `N.m` describes schema version `N`; `m` counts editorial and clarifying changes that
change no verdict. A change that would change a verdict for any existing document is a new
schema version (§13.1) and a new major revision.

## 14. Open items

Before this specification is final:

1. Move the object-level rules of `docs/SECURITY_MODEL.md` §2 items 4 and 5 (cross-reference
   form, allowed changes, the ink rule) into §3.3 and §7.3.
2. Specify the drawing of field values, the document-ID stamp and signature boxes (fonts,
   positions, number formatting) precisely enough to reproduce byte for byte, with one test
   vector per field type and style.
3. Give the canonical CMS encoding (§3.1 item 2) as an annotated DER template.
4. Publish a JSON Schema for each envelope version, generated from the decoders.
5. Have an independent implementation (for example a small Python verifier on pyHanko) run
   against the test vectors in CI.

## Appendix A: finding codes

Generated from `core/signpdf-core/src/messages.rs` (`CODES`); `tests/format_spec.rs` checks that
every code there is listed here.

### Findings that make a document invalid (85 codes)

| Code | English fallback |
| --- | --- |
| `no_signatures` | The document carries no signatures: it was never prepared for signing. |
| `signature_malformed` | A signature in the document is malformed. |
| `document_changed` | The document was changed after it was signed. |
| `signature_invalid` | A signature does not match the document. |
| `signature_altered` | A signature's unsigned parts were altered. |
| `document_timestamp_malformed` | A document timestamp is malformed. |
| `document_timestamp_changed` | The document was changed after a document timestamp was added. |
| `document_timestamp_invalid` | A document timestamp is not valid. |
| `revisions_overlap` | Two signatures cover the same version of the document. |
| `timestamp_before_preparer` | A document timestamp comes before the preparer's signature. |
| `unsigned_changes` | Changes were added after the last signature. |
| `envelope_unreadable` | A version of the document has no readable signing record. |
| `audit_log_broken` | The document's audit log is broken. |
| `signature_record_inconsistent` | A signer's record does not match their signature. |
| `signature_count_mismatch` | The number of signatures does not match the signing record. |
| `identities_not_trusted` | The document is intact, but one or more identities are not trusted by this verifier. |
| `trusted_time_pending` | The document is intact; one or more identities count only once a trusted timestamp covers their signature. |
| `preparer_revision_invalid` | The preparer's version of the document is not valid. |
| `preparer_identity_failed` | The preparer's identity could not be verified. |
| `document_id_stamp_mismatch` | The document ID stamp is not the one the engine draws. |
| `terms_changed` | The prepared terms (title, documents, signers, fields or policy) were changed. |
| `signed_after_decline` | Someone signed or approved after the envelope was declined. |
| `record_mismatch` | A signer's record was rewritten or does not belong to their signature. |
| `slot_tampered` | A signer's slot was changed by someone else, or filled twice. |
| `out_of_order` | Someone signed or approved before their turn. |
| `field_tampered` | A field was filled or changed by someone who may not. |
| `field_value_invalid` | A field holds a value its rules do not allow. |
| `formula_mismatch` | A formula field does not hold what its formula computes. |
| `payment_terms_invalid` | The terms of a payment break a rule. |
| `payment_value_invalid` | The record of a payment is not in the right form. |
| `payment_amount_mismatch` | The amount of a payment is not what its terms and the answers give. |
| `payment_missing` | A payment the document requires was not made. |
| `payment_unexpected` | A payment is recorded although nothing was due, or as nothing due when something was. |
| `condition_hidden_filled` | A field has a value, but its rule hides it. |
| `prefill_changed` | A value the sender filled in and locked was changed. |
| `attachment_mismatch` | A file a signer attached is missing or was changed. |
| `unexpected_attachment` | A signer's revision holds a file that none of their fields names. |
| `record_malformed` | A signer's record holds evidence in the wrong form. |
| `audit_log_rewritten` | The audit log was rewritten, or does not record the signer's action. |
| `unsigned_insertion` | Unsigned changes were inserted before a signature. |
| `revision_digest_mismatch` | A signer's record names another version of the document. |
| `signer_not_recorded` | A signature has no record in the signing envelope. |
| `forbidden_change` | A version of the document changed something it may not change. |
| `unexpected_annotation` | A version of the document added something to a page that it may not. |
| `audit_failed` | A version of the document could not be checked. |
| `signature_box_mismatch` | A signature box does not show what the engine draws for the verified signer. |
| `drawing_mismatch` | A drawn or typed signature does not match the signer's record. |
| `stamp_mismatch` | A signature or initials stamp does not match the verified signer. |
| `identity_failed` | A signer's identity could not be verified. |
| `signing_time_unreadable` | A signing time cannot be read. |
| `signed_after_expiry` | Someone signed or approved after the envelope expired. |
| `algorithm_refused` | A signature relies on an algorithm that is no longer accepted. |
| `identity_unknown_issuer` | The identity provider that vouched for this person is not trusted by this verifier. |
| `identity_unknown_key` | The identity provider's key is not one this verifier knows. |
| `identity_untrusted_audience` | The sign-in was made for an application this verifier does not trust. |
| `identity_no_trusted_time` | This identity counts only once a trusted timestamp covers the signature. |
| `identity_outside_key_window` | The identity provider's key was not valid when the signature was made. |
| `identity_distrusted_key` | The identity provider's key is no longer trusted. |
| `identity_algorithm_not_accepted` | The sign-in relies on an algorithm that is no longer accepted. |
| `identity_insufficient_level` | The identity does not meet the level the signer's slot requires. |
| `identity_not_trusted` | An identity is not trusted by this verifier. |
| `identity_unknown_attestor` | The service that recorded the confirmation at opening is not one this verifier trusts. |
| `recipient_pin_mismatch` | The signer's account is not the one the sender named for this signer. |
| `increment_not_allowed` | A signer's revision changed more than the signer's own answers and signature. |
| `binding_unknown_mode` | A signature names a way of confirming the signer that this verifier does not know. |
| `opening_schema` | A signature confirmed at opening is in a document not prepared for it. |
| `opening_not_allowed` | This signer had to confirm again when signing, but the signature was confirmed at opening. |
| `opening_malformed` | The record of a confirmation at opening is malformed. |
| `opening_context_mismatch` | A confirmation at opening was made for another document, signer, key or service. |
| `opening_no_signature_timestamp` | A signature confirmed at opening has no signature timestamp. |
| `opening_timestamp_invalid` | The timestamp of a signature confirmed at opening is not valid. |
| `opening_manifest_invalid` | The service's authorization for a signature confirmed at opening does not verify. |
| `opening_identity_mismatch` | The sign-in recorded at opening is not the one the service authorized. |
| `opening_nonce` | The sign-in at opening was not made for this signer's key and challenge. |
| `opening_audience` | The sign-in at opening was made for another application. |
| `opening_auth_time` | The sign-in at opening does not show when the person signed in, or shows it wrongly. |
| `opening_token_invalid` | The sign-in at opening is not valid. |
| `opening_exchange_mismatch` | The service's record of the confirmation at opening does not match the sign-in. |
| `opening_recipient` | The account confirmed at opening is not the invited signer. |
| `opening_window` | A signature confirmed at opening was made outside its time limits. |
| `opening_manifest_mismatch` | The service's authorization does not match the signature. |
| `opening_intent_changed` | The signature does not match what the signer reviewed. |
| `opening_increment_not_allowed` | A signature confirmed at opening changed more than the signer's own answers and signature. |
| `opening_reused` | A confirmation at opening was used for more than one signature. |
| `test_document` | Test document: not a legal signature. It was signed in a test environment. |
| `test_stamp_mismatch` | A page has no test stamp, or one that is not the one the engine draws. |
| `slot_action_mismatch` | Someone approved instead of signing, or signed instead of approving. |

### Warnings (19 codes)

| Code | English fallback |
| --- | --- |
| `algorithm_accepted_by_timestamp` | An algorithm is accepted only because a trusted timestamp shows it was used in time. |
| `service_link_unusable` | The link back to the sending service is not usable and is not shown. |
| `service_link_changed` | A signer changed the link back to the sending service; the change is ignored. |
| `timestamp_missing` | A signature has no timestamp although the envelope requires one: its time is the signer's device clock. |
| `timestamp_unexpected` | A signature carries a timestamp although the envelope takes none. |
| `tsa_certificate_revoked_later` | A time-stamp authority's certificate was revoked after the timestamp; the timestamp still holds. |
| `slot_policy_weak` | A signer's slot accepts identities that are easy to obtain. |
| `insecure_dev_trust` | This verification trusts a test identity provider: never use this setting for real documents. |
| `consent_after_signature` | A signer's consent to electronic records is dated after their signature. |
| `timestamp_algorithm` | A timestamp relies on an algorithm the algorithm policy limits. |
| `tsa_distrusted` | A timestamp comes from a time-stamp authority the trust list distrusts from that time: it is not used as trusted time. |
| `payment_attestation_invalid` | The confirmation of a payment could not be checked, so it does not count. |
| `payment_not_confirmed` | A payment was recorded at signing, but not checked with the payment processor. |
| `payment_test` | A payment in this document is a test: no money moved. |
| `phone_attestation_invalid` | A signer's phone confirmation cannot be checked, so it does not count. |
| `value_not_shown_whole` | The page does not show the full value of a field, or the full text beside a checkbox or option. The signed record holds the full text. |
| `identity_not_shown_whole` | A signature box does not show the signer's full email address. The signed record holds the full address. |
| `letters_not_shown` | The page shows '?' in place of some characters. The signed record holds the full text. |
| `same_person_two_slots` | The same person completed two signing or approval steps for this document. At least one was on behalf of a group. |

### Engine errors (11 codes)

| Code | English fallback |
| --- | --- |
| `workflow` | The document's signing rules refuse this request. |
| `verification` | The document failed verification. |
| `identity` | The sign-in was not accepted. |
| `document` | The PDF, or the signing record in it, could not be read or written. |
| `timestamp` | A timestamp could not be obtained or checked. |
| `crypto` | A cryptographic operation failed. |
| `keystore` | The key store could not be used. |
| `too_large` | The documents are larger than an envelope may be (50 MB). |
| `unsupported_version` | This document was made by a newer version: update the app or reload the page. |
| `letters_needed` | The shapes of some characters must be loaded before signing. |
| `io` | A file could not be read or written. |

### Refused field values (18 codes)

| Code | English fallback |
| --- | --- |
| `invalid_email` | Enter an email address. |
| `invalid_phone` | Enter a phone number in international form. |
| `invalid_number` | Enter a number. |
| `too_many_decimals` | Too many decimal places. |
| `below_minimum` | The number is below the minimum. |
| `above_maximum` | The number is above the maximum. |
| `negative_amount` | The amount cannot be negative. |
| `invalid_postal_code` | Enter a postal code. |
| `unsupported_country` | This country's postal codes cannot be checked. |
| `invalid_iban` | Enter an IBAN. |
| `iban_checksum` | The IBAN's check digits are wrong: check for a typo. |
| `invalid_us_ssn` | Enter a Social Security number. |
| `invalid_us_ein` | Enter an Employer Identification Number. |
| `too_short` | Too short. |
| `too_long` | Too long. |
| `pattern_mismatch` | This value does not have the expected form. |
| `amount_over_maximum` | The amount is above the maximum for this payment. |
| `value_card_number` | Don't type a card number here. |

### Formula fields (13 codes)

Computing a formula from a signer's values (severity `value`), then the formula itself, refused
when a document is prepared (severity `refusal`).

| Code | English fallback |
| --- | --- |
| `division_by_zero` | This total cannot be computed: it divides by zero. |
| `number_too_large` | This total cannot be computed: a number is too large. |
| `formula_syntax` | The formula cannot be read. |
| `formula_too_long` | The formula is too long. |
| `formula_too_deep` | The formula is nested too deeply. |
| `formula_unknown_function` | The formula uses a function that does not exist. |
| `formula_arguments` | A function in the formula has the wrong arguments. |
| `formula_type` | The formula mixes up numbers and conditions. |
| `formula_unknown_field` | The formula reads a field that does not exist. |
| `formula_loop` | Formulas read each other in a loop. |
| `formula_input_type` | The formula reads a field that holds no number. |
| `formula_later_input` | The formula reads a field that a later signer fills. |
| `formula_map` | An option the formula reads has no number. |

### Smart fields (10 codes)

Refused when a document is prepared or signed (severity `refusal`, §4.10).

| Code | English fallback |
| --- | --- |
| `field_name` | A field name is empty, too long, contains { or }, or another field already uses it. |
| `condition_unknown_field` | A rule reads a field that does not exist. |
| `condition_later_recipient` | A rule reads a field that a later signer fills in. |
| `condition_loop` | Rules and formulas read each other in a loop. |
| `condition_not_allowed` | This field cannot be hidden by a rule. |
| `condition_test` | A rule checks a field in a way that does not fit that field. |
| `prefill_not_allowed` | This field cannot be filled in by the sender. |
| `prefill_value` | The value the sender filled in does not fit the field. |
| `condition_hidden_value` | An answer was given for a field that its rule hides. |
| `prefill_locked` | A value the sender filled in cannot be changed. |

### Approvals and groups (4 codes)

Refused when a document is prepared or signed (severity `refusal`, §4.12, §5.3).

| Code | English fallback |
| --- | --- |
| `action_mismatch` | This action does not match what the person is asked to do: to sign, or to approve. |
| `signer_required` | At least one person must sign: approvals alone are not enough. |
| `approver_field` | An approver cannot have an initials field or a payment field. |
| `allowed_emails_invalid` | Give the group a name and 1 to 50 different email addresses, and remove any rule that names one person. |
