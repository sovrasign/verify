# Changelog

The SignPDF engine: the Rust crates in `core/` (`signpdf-core`, `signpdf-cli`, `signpdf-ffi`,
`signpdf-wasm`, `signpdf-auth`), which share one version, and the browser verifier built from them.
The Flutter app in `app/` has its own version.

A change to what verifies, or how, is at least a minor version, and the compatibility corpus
(`core/signpdf-core/tests/corpus/`) must pass unchanged except where a version's entry says why.
`scripts/check-engine-version.py` (one of the release checks) fails when a file that decides
verification changed since the last `core-v<version>` tag without that bump. How a version is
released: [docs/RELEASES.md](docs/RELEASES.md) §4.

While a version is being prepared its heading says `unreleased`; tagging it gives it a date.

## [0.3.0] - unreleased

- A record that a newer service signed with a word this engine does not know (the exchange record's
  `via`) is answered as made by a newer version (`unsupported_version`, `SignPdfError::NewerWord`),
  no longer as not valid; without the service's signature it stays not valid. A new accepted word
  raises the schema version from now on (`spec/envelope-format.md` §13.1; `opening::VIAS`, held by a
  test).
- Signed text in every script the letter set has (envelope schema 21, Run 81): Latin, Greek,
  Cyrillic, Chinese, Japanese and Korean, where the page showed `?`. The engine pins one drawing per
  letter by hash; a host fetches the few a text needs, and the signer's revision embeds them as small
  fonts, each letter with its proof. The verifier rebuilds the revision with the proven letters alone
  and compares it byte for byte. The signature record's new member `letters` says which form Han
  characters take, or `plain` when the host had no drawings. `prepare` writes schema 21 only when the
  host sets `PrepareRequest.unicode_text` (off by default); every other document is written as
  before, byte for byte. Signing without a drawing it needs is refused
  (`letters_needed`, code 18 on the FFI and WebAssembly interfaces; `SignRequest.letters`,
  `SignRequest.letter_forms`; `signpdf_letters_for`, `letters::groups_for`); the message names no
  drawing, because that would tell some of the letters typed, and `signpdf_letters_needed` does. In a document of this
  version, text a signer types that the page would not show whole is refused, and says how much fits;
  a value the sender filled in is checked when the document is prepared. An email address is never
  refused: a new warning says when the signature box cuts it (`identity_not_shown_whole`, from
  schema 11). The certificate of completion draws the same letters, asks a host for those the document lacks
  (`completion_certificate_with`, `signpdf_certificate_with`), and says when it shows `?`.
  `signpdf_value_fit` takes the letter forms as a third argument. `signpdf sign` and `signpdf
  certificate` read the set from a folder (`--letters`); `core/letter-set` makes it from the fonts, as one
  file named after its hash. `scripts/wasm-size.mjs` holds the two WebAssembly modules to a size.
  Not covered: Arabic, Hebrew, emoji, and accents with no composed letter
  (`spec/envelope-format.md` §4.13; `docs/SECURITY_MODEL.md` §7). Verifies schema versions 3 to 21.
- A value the page does not show whole is a warning (`value_not_shown_whole`). A one-line text is cut
  at 120 characters, and type stops shrinking at 4 pt, from where the field's edge hides the end; the
  signed record always held the whole value, but nothing said that the page did not. The verdict and
  the bytes of every document stay as they were. `value_fit` (`signpdf_value_fit` in WebAssembly)
  tells a host whether a field shows a value whole and how much of it fits. The caption beside a
  checkbox or radio option counts too, in the warning and in `value_fit`.
- A letter the page shows as `?` is a warning too (`letters_not_shown`), in every schema version, for
  field texts, captions and the address in a signature box. The certificate of completion says when
  it shows `?` itself. The verdict and the bytes of every document stay as they were.
- Only a "date signed" field fills itself (Run 80). The engine wrote the day of signing into every
  date the signer left empty, a date of birth too. Now a required date left empty refuses the
  signature (`date_empty`), in every schema version, and a date that is not required may stay empty
  in an envelope of schema 20: it holds no value and nothing is drawn. Schema 20 has the JSON of
  schema 19. `prepare` writes it only for a document with such a date, and only when the host sets
  `PrepareRequest.empty_optional_dates` (off by default); every other document is written as before,
  byte for byte. In an envelope of an older schema the rule verifiers apply is unchanged, so signing
  asks for an optional date too. Documents signed before keep their verdict. `dates::may_stay_empty`
  tells a host which rule a field follows (`spec/envelope-format.md` §4.4; `docs/SECURITY_MODEL.md`
  §4, "Local dates"). Verifies schema versions 3 to 20.
- Approvals and groups (envelope schema 19, Run 78). A slot's `action` can be `approve`: the person
  approves the document instead of signing it, with the same identity, order, time and integrity
  checks. The record, the audit entry and the slot's status say `approved`, and the signature box,
  the certificate, the Verify page and the app say "Approved by", never "Signed by". What a slot
  does is sealed: the verifier rejects the other action (`slot_action_mismatch`), `sign` refuses it
  (`action_mismatch`; `SignRequest.approve`, `signpdf sign --approve`), and an envelope needs at
  least one signer (`signer_required`). An approver may decline, and has no initials or payment
  field (`approver_field`). A slot's policy can carry `allowed_emails`, 1 to 50 addresses of which
  any one completes it; the slot's name is then the group's, and the report says who acted and for
  which group (`group`). A list never stands beside a rule that names one person
  (`allowed_emails_invalid`), and neither its addresses nor the group's name hold invisible
  characters (a name keeps the joiners its script needs). One person who completes two slots, at
  least one of them a group's, is a warning (`same_person_two_slots`). From version 19 only
  `action` says who can pay; the free-text `role` does up to version 18. Version 19 is written only for a document with an approver or a group;
  every other document is written as before, byte for byte (`spec/envelope-format.md` §4.12, §5.3;
  `docs/SECURITY_MODEL.md` §5). In `out_of_order`, `signed_after_decline` and `signed_after_expiry`
  the English text now says "signed or approved"; the codes are the same.
- The Verify page names a signature and a refusal in its ten languages, where it showed the
  engine's own word (`signed`, `declined`).
- Payment fields (envelope schema 18, Run 76). A field of type `payment` states who is paid, the
  lines (fixed amounts or formulas over the answers), a maximum, when the card is charged and
  whether it is a test; the engine computes the amount from the signer's answers, once, and
  `sign`, the verifier and the new WebAssembly exports `signpdf_payment_due`,
  `signpdf_payment_value` and `signpdf_check_payment_terms` give the same one. The signed value
  records the card hold and the words the payer agreed to. A signature record may hold a payment
  attestation beside a phone one; the verifier confirms the hold only with one from an issuer
  listed with `attests: ["payment"]`, says so in `payments` of its report and in the certificate
  of completion, and never says that anything was paid. New codes: `payment_terms_invalid`,
  `payment_value_invalid`, `payment_amount_mismatch`, `payment_missing`, `payment_unexpected`,
  `payment_attestation_invalid`, `payment_not_confirmed`, `payment_test`, `amount_over_maximum`.
  Version 18 is written only for a document with such a field; every other document is written
  as before, byte for byte (`spec/envelope-format.md` §4.11, §5.6).
- The Verify page shows payments, and says how a signer proved their email address (a one-time code,
  a passkey, their own account, either, or not specified), in its ten languages.
- A payment card number in a text or multi-line value is refused when a document is prepared or
  signed and by `signpdf_check_value` (`value_card_number`), in every schema version. The
  verifier does not judge it, so documents that hold one stay as valid as they were.
- The certificate of completion names the method used (Run 76). A line "Method used" stands before
  "Assurance", in the hosted certificate's words: "Email code", "Passkey", "Own account",
  "Verified with Google", each with "+ phone code" when a phone code was confirmed too. The basis
  of an `email-code` method carries `shown_by` (`code`, `passkey` or `account`), read from the
  token's `acr`, and its description says the same: a passkey (`urn:signpdf:acr:passkey`) no longer
  reads "email confirmed with a one-time code". When the token names none of them the field is
  absent and the words are "Email code or passkey", for a provider the trust store lists as
  `email-code`; for one it states no `kind` for, it is `not-specified` and the words are "Not
  specified". Only words change: the method, the level (L1) and every verdict are as before, for
  existing documents too.
- The certificate of completion of a document signed on a public form (Run 77). A host that
  publishes forms many people open with the same link names the form's page, and
  `completion_certificate_for_form` (WebAssembly: `signpdf_certificate_for_form`) then says what the
  document proves about it: the form's version, that the first signer was not named in advance, by
  which address that person signed (not the slot's placeholder name), what later signers and
  approvers filled in after them, and a closing date that no trusted timestamp backs. It leaves out the warning that the
  form's open slot pins no email, which those lines replace. For every other document it is
  `completion_certificate_named`'s certificate, byte for byte. No verdict, report or format changes.
- One sign-in for "Sign it myself", and phone codes confirmed at opening (Run 72). A new
  assessment method `account-session` (L1): a token whose `acr` is
  `urn:signpdf:acr:account-session`, the signing service's word that the person who prepared the
  document is signing it in the same browser session as their account. Its `amr` and
  `auth_time` (both required) give the account's last real sign-in; the basis carries them as
  `sign_in` and reads "signed in to their own account at {issuer} with Microsoft, at {time}".
  It is L1 whoever issued it, because a verifier can check only the service's key, not the
  provider sign-in behind it. The engine takes it only in an `opening-v1` record whose exchange
  has the new `via` `app-session` (window from the token's `iat`; `auth_time` at most 12 hours
  before it), for the preparer's own account (issuer and `sub` of the preparer token,
  `opening_recipient` otherwise), and refuses it at signing. A slot that requires `phone` may
  now be confirmed at opening (no longer `opening_not_allowed`): the phone attestation carries
  the opening nonce and, in an `opening-v1` record, is held to the signature's time (issued at
  most 600 seconds before `signed_at`) instead of the ID token's. The verifier page says the new
  basis in its ten languages. Pre-release formats: no reader of an earlier build is kept
  compatible. `spec/envelope-format.md` §5.4, §5.5; `docs/SECURITY_MODEL.md` §5.
- Phone codes (Run 72). Envelope schema version 17 adds a slot policy's `phone_commitment`
  (base64url SHA-256 of a salt the signing service keeps and the E.164 number, 32 bytes) and
  `phone_hint` (the last two digits), and a signature record's `attestations`: compact ES256 JWS
  (`typ` `signpdf-phone+jwt`) from the signing service's identity provider, saying the signer
  entered a code sent by text message to that number, bound to the signature by the ID token's
  `nonce`. `Method::Phone` is now checked by this build: `prepare` accepts a slot that requires
  `phone` with both members (and refuses them on any other slot) and writes version 17 only for
  such a document; `sign` embeds `SignRequest::attestations` and refuses one with another nonce.
  The verifier counts an attestation only from an issuer its trust store lists with the new
  `attests: ["phone"]`, signed by a key pinned for it, for a trusted audience, inside the
  token's and the signature's time window, for the slot's commitment and hint; it then adds the
  basis `phone` ("phone ending 42 confirmed by text message, attested by ...", L3 with an L1 or
  L2 sign-in). An invalid one adds nothing and is the new warning `phone_attestation_invalid`.
  Documents of versions 3 to 16 verify unchanged. Spec revision 17.0,
  `docs/SECURITY_MODEL.md` §5.
- Smart fields (Run 71). Envelope schema version 16 adds three prepared members to a field:
  `name` (how people call it), `condition` (the field shows only when tests on the answers of
  its own or earlier signers hold: ticked, is, is one of, filled in, more than ...; `all` or
  `any`) and `prefill` (a value the preparer filled in, locked unless `signer_can_change`).
  `prepare` checks them (names unique, tests that fit the field read, no later signer, no loop
  through conditions and formulas, prefilled values the field takes; refusal codes `field_name`,
  `condition_*`, `prefill_*`). When a signer signs, the engine writes the prefilled values,
  settles formulas and hidden fields together, keeps no value in a hidden field (not drawn, not
  required) and refuses a value sent for one (`condition_hidden_value`) or a change to a locked
  value (`prefill_locked`). The verifier works the hidden fields out again from each signed
  revision and rejects a hidden field with a value (`condition_hidden_filled`) or a locked value
  that changed (`prefill_changed`); the report gains `form` (the hidden fields with their rule in
  words, the prefilled values), and the certificate of completion lists them ("Filled in by the
  sender before sending", "Fields not shown, because of the answers"). Only a document that uses
  smart fields is written as version 16, which verifiers of 14 and 15 refuse as made by a newer
  version; other documents keep version 14 (15 for a test document). WebAssembly:
  `signpdf_field_visibility` (which fields a signer's current answers hide, with the formulas)
  and `signpdf_check_fields` (an editor's check of the rules `prepare` applies).

- Test documents (Run 69). Envelope schema version 15 adds `test`: `prepare` with `test: true`
  draws the test stamp ("TEST - not a legal signature", `/SignPDFTest`, a fixed look the verifier
  redraws, error `test_stamp_mismatch`) on every page in the preparer revision. Trust stores and
  signed trust lists gain `test_issuers`, kept apart from `issuers`: an issuer listed there trusts
  no identity, and verifiers that do not know the member ignore it, so they find the issuer
  unknown and the document not valid. A document is a test document when its envelope says
  `test`, when it carries a test stamp, or when a signature's identity comes from a test issuer:
  the report sets `test`, records the error `test_document`, and the document is never `valid`
  (`integrity_ok` still says whether it is intact). The browser verifier says first "Test
  document: not a legal signature" in its ten languages; the CLI and the certificate of
  completion say it in their verdict. Only a test document is written as version 15, which
  verifiers of version 14 refuse as made by a newer version; live documents stay version 14
  (`LIVE_SCHEMA_VERSION`), exactly as before, so every verifier still reads them.

- Signer attachments (schema 13 and 14) show in PDF viewers: the signer's revision lists each
  file in the catalog's `/Names /EmbeddedFiles` tree under the name the signer gave it (paths,
  control and direction characters removed, numbered when taken), also its `/UF`; the `/F`
  stays `signpdf-attachment-<field>-<n>`. The verifier accepts exactly that catalog change
  (`IncrementAudit::listed_files`): the tree keeps every entry it had and gains only the
  revision's signer files under their own names; anything else is `forbidden_change`,
  `unexpected_attachment` or `attachment_mismatch`. Revisions that do not list their files, as
  earlier engines wrote them, still verify (the corpus is unchanged), and the version-14 rebuild
  follows the revision's form.
- Schema 14, which `prepare` now writes: a signer may confirm who they are when they open the
  link (binding mode `opening-v1`) instead of at signing (`document`, the only mode before). The
  envelope's prepared `opening` terms (`tenant`, `attestor`, `confirm_first`, `clients`) allow
  it; the record's `binding` keeps the challenge, the service's exchange record and its signed
  manifest; the token's `nonce` binds the revision key to the tenant, envelope, slot and
  challenge (`opening_nonce`). The verifier checks the binding in a fixed order, clock-free
  checks first, and gives a positive identity only under a trusted signature timestamp, inside
  the grant (`finish − 60 ≤ S ≤ min(finish + 300, window_start + 1800, exp − 60)`); the report
  gives `binding` (mode, the recorded confirmation time and the timestamp's time), and the
  browser verifier and the app say "Confirmed at signing." or "Confirmed with … when the
  document was opened". New in the same version, in both modes: a slot's `pin` (`{iss, sub}`)
  that decides alone, `confirm_at_signing`, the record payload `signpdf-pades-rec-v3` that names
  the binding, and the closed set: every signer revision must equal the engine's own rebuild
  outside `/Contents` (`increment_not_allowed`), so a v14 signer can no longer change the
  service link. New API: `SignRequest.opening`, `PrepareRequest.opening`,
  `intent_digest_for_request`, `intent_digest_of_revision`, `signer_increment_check`,
  `ExternalSign` (sign with a key the engine never holds), and the WebAssembly exports
  `signpdf_opening_nonce`, `signpdf_opening_pop_message`, `signpdf_intent_digest`,
  `signpdf_sign_external_*`. 23 new finding codes. Versions 3 to 13 refuse all of it and verify
  as before: the compatibility corpus (every recorded verdict) and the attack vectors pass
  unchanged, and the corpus gains a v14 set (`spec/envelope-format.md` §5.3, §5.4, §6.1, §7.3;
  vectors in `spec/vectors/opening-v1.json`).
- Schema 13, which `prepare` now writes: attachment fields (`field_type` `attachment`). A signer
  attaches files (`SignRequest.attachments`: field, name, media type, bytes); each is embedded in
  their own revision as an embedded file named `signpdf-attachment-<field>-<n>`, covered by their
  signature, and the field's value lists each file's name, type, size and SHA-256 (canonical
  JSON); the page shows the names. The verifier requires each revision to embed exactly its
  envelope and the files its signer's attachment fields list (`attachment_mismatch`,
  `unexpected_attachment`), and the report lists each signer's files (`attachments`). Versions 3
  to 12 refuse attachment fields and keep their own rules (the file rule is version 13's); the
  compatibility corpus and the attack vectors pass unchanged, and the corpus gains a v13 set (`spec/envelope-format.md` §4.4, §7.3).
- Preparer and signer tokens may name an RFC 8693 actor (`act`): the report gives it as
  `idp_actor` (`{sub, name}`), the certificate and the browser verifier say "through the app
  <name>", and a malformed `act` refuses the token (docs/SECURITY_MODEL.md §5). A hosted service
  uses it when it prepares revision 0 for its member through an app. Tokens without `act` verify
  as before: the compatibility corpus passes unchanged.
- Schema 12, which `prepare` now writes: each signer chooses their initials (rule `signer-v1`).
  A signer gives 1 to 3 letters the stamp font draws (`SignRequest.initials`, `signpdf sign
  --initials`; without them, the letters of their name as the preparer typed it). Their signature
  record keeps them, their revision's signature covers them, and the verifier checks every
  initials stamp against that record (`stamp_mismatch`). The report gives each signer's
  `initials`. Versions 3 to 11 verify and sign as before, under their own rules (`name-v1` and
  the email rule); the corpus gains a v12 set (`spec/envelope-format.md` §4.6,
  `spec/vectors/initials-signer-v1.json`).
- RSA signatures (identity-provider tokens, TSA certificates) are verified with rsa 0.10.0, the
  stable release, instead of its release candidate 0.10.0-rc.19. It fixes RUSTSEC-2023-0071 (a
  timing side channel in private-key operations, which the engine never performs outside its
  tests) and checks a signature's length and range before the public-key operation. What
  verifies is unchanged: the compatibility corpus passes as before.

## [0.2.0] - 2026-11-15

The first tagged version of the engine.

**Verifies** envelope schema versions 3 to 11 (every one in the compatibility corpus) and signs
version 11. Versions 1 and 2 (June 2026 development formats) are refused, and so is any version
newer than 11, with "unsupported version": the build cannot tell whether such a document is valid.
All of these versions are experimental until the first hosted release; see
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) §8 for what each one adds.

Since the untagged 0.1.0 development builds, which verified fewer versions under the same number:

- Schema 10: the preparing host may choose the document-ID stamp's word and colour; the verifier
  redraws the stamp from the prepared terms.
- Schema 11: the signature box shows the signer's drawing (or email) large, with the details in
  one small row under it, and the document-ID stamp's box is measured from Helvetica's glyph
  widths, so a long ID stays inside it.
- The engine reports this version (`signpdf_version` in the WebAssembly module and the FFI).

## 0.1.0

Development builds, never tagged: every engine build up to 2026-11-14 said 0.1.0, whatever schema
versions it read. A document's own `schema_version` says which rules it was made under.
