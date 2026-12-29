//! Confirmed at opening (envelope schema 14, `opening-v1`): signing with the identity part and
//! manifest the service returns, the verifiers' checks of design §13 (one negative test per
//! check, each failing with its code), the recipient pin in both binding modes, the rebuilt
//! revision (the closed set of changes), and the external-key steps.

mod common;
mod letters_sample;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use common::*;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use signpdf_core::crypto::{sha256_hex, KeyPair};
use signpdf_core::letters::{LetterForms, Region};
use signpdf_core::oidc::testing::shared_es256;
use signpdf_core::opening::*;
use signpdf_core::timestamp::testing::TestTsa;
use signpdf_core::workflow::testing::{
    resign_last_record, sign_malicious, sign_redrawn, sign_with_extra_objects,
};
use signpdf_core::workflow::{
    embed_signature_timestamp, prepare, sign, sign_for_timestamp, signature_timestamp_digest,
    verify, SignRequest, VerificationReport,
};
use signpdf_core::{
    container, FieldType, IdentityPolicy, Jwk, KeyWindow, PinnedKey, SigningOrder, SlotAction,
    SubjectPin, TimestampPolicy, TrustStore, TrustedAttestor,
};

const TENANT: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
const ATTESTOR: &str = "sovrasign-test";
const KID: &str = "evidence-1";

fn now() -> i64 {
    common::now_unix()
}

/// A fresh P-256 key (from the engine's own key generation, through a throwaway key pair's
/// randomness: a digest of a counter and the time is enough for tests).
fn fresh_key() -> SigningKey {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let seed = format!(
        "{}-{}-{}",
        N.fetch_add(1, Ordering::Relaxed),
        KeyPair::generate().public_b64(),
        now()
    );
    let d = sha256_hex(seed.as_bytes());
    SigningKey::from_slice(&hex::decode(d).unwrap()).unwrap()
}

fn rfc3339(t: i64) -> String {
    rfc3339_seconds(t)
}

struct Attestor {
    key: SigningKey,
    kid: String,
}

impl Attestor {
    fn new(kid: &str) -> Self {
        Attestor {
            key: fresh_key(),
            kid: kid.into(),
        }
    }
    fn jwk(&self) -> Jwk {
        let pt = self.key.verifying_key().to_sec1_point(false);
        Jwk {
            kty: "EC".into(),
            kid: Some(self.kid.clone()),
            alg: Some("ES256".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(pt.x().unwrap())),
            y: Some(URL_SAFE_NO_PAD.encode(pt.y().unwrap())),
        }
    }
    fn entry(&self, id: &str) -> TrustedAttestor {
        TrustedAttestor {
            id: id.into(),
            name: "Sovrasign (test)".into(),
            keys: vec![PinnedKey {
                jwk: self.jwk(),
                window: KeyWindow::default(),
                first_seen: None,
                last_seen: None,
            }],
            clients: Vec::new(),
            requires_trusted_time: true,
        }
    }
    fn sign(&self, claims: &OpeningManifestClaims) -> String {
        let input = opening_manifest_signing_input(&self.kid, claims);
        let sig: p256::ecdsa::Signature = self.key.sign(input.as_bytes());
        opening_manifest_assemble(&input, &sig.to_bytes().into())
    }
}

/// A prepared envelope with slot `s1` (a signature box and a text field) and `s2`, the
/// attestor, the TSA and a trust store that trusts all three and the test issuer.
struct World {
    prepared: Vec<u8>,
    envelope_id: String,
    trust: TrustStore,
    tsa: TestTsa,
    attestor: Attestor,
}

struct Terms {
    s1: IdentityPolicy,
    /// What completes `s1` (envelope schema 19).
    s1_action: SlotAction,
    s2: IdentityPolicy,
    timestamps: TimestampPolicy,
    opening: Option<OpeningTerms>,
    /// Text in every script of the letter set (envelope schema 21).
    unicode_text: bool,
}

impl Default for Terms {
    fn default() -> Self {
        Terms {
            s1: consumer_policy("alice@example.com"),
            s1_action: SlotAction::Sign,
            s2: consumer_policy("bob@example.com"),
            timestamps: TimestampPolicy::Required,
            opening: Some(OpeningTerms {
                tenant: TENANT.into(),
                attestor: ATTESTOR.into(),
                confirm_first: true,
                clients: vec![ClientRegistration {
                    iss: ISSUER.into(),
                    client_id: AUDIENCE.into(),
                }],
            }),
            unicode_text: false,
        }
    }
}

fn world(terms: Terms) -> World {
    let pdf = container::make_sample_pdf("Opening test");
    let mut s1 = spec("s1", "Alice", "alice@example.com", 1);
    s1.identity_policy = terms.s1;
    s1.action = terms.s1_action;
    let mut s2 = spec("s2", "Bob", "bob@example.com", 2);
    s2.identity_policy = terms.s2;
    let (pkey, mut req) = prepare_request(
        &pdf,
        vec![s1, s2],
        vec![
            sig_field("f1", "s1", 0),
            field("t1", "s1", FieldType::Text, 0, 600.0),
            sig_field("f2", "s2", 0),
        ],
        SigningOrder::Parallel,
    );
    req.policy.signature_timestamps = terms.timestamps;
    req.opening = terms.opening;
    req.unicode_text = terms.unicode_text;
    let prepared = prepare(&pdf, &req, &pkey).unwrap();
    let envelope_id = signpdf_core::read_envelope(&prepared).unwrap().envelope_id;
    let tsa = TestTsa::new();
    let attestor = Attestor::new(KID);
    let mut trust = trust();
    trust.add_tsa_anchor(&tsa.cert_der());
    trust.attestors.push(attestor.entry(ATTESTOR));
    World {
        prepared,
        envelope_id,
        trust,
        tsa,
        attestor,
    }
}

/// The parts of one confirmation, built consistently from `T` (now); a test changes one part
/// at the stage that part is built.
struct Parts {
    t: i64,
    signer_id: String,
    public_sec1: Vec<u8>,
    challenge: [u8; 32],
    issued: i64,
    expires: i64,
    token: Value,
    exchange: Option<OpeningExchange>,
    claims: Option<OpeningManifestClaims>,
    /// The signature timestamp's time.
    s: i64,
}

#[derive(Default)]
struct Tweaks<'a> {
    token: Option<&'a dyn Fn(&mut Parts)>,
    exchange: Option<&'a dyn Fn(&mut OpeningExchange)>,
    claims: Option<&'a dyn Fn(&mut OpeningManifestClaims)>,
    identity_json: Option<&'a dyn Fn(String) -> String>,
    manifest_by: Option<&'a Attestor>,
    tenant: Option<&'a str>,
}

fn parts(w: &World, signer_id: &str, email: &str, public_sec1: &[u8], tw: &Tweaks) -> Parts {
    // T a little ahead, so that every time a test picks (down to T − 91) is after the test TSA's
    // certificate starts.
    let t = now() + 120;
    let mut p = Parts {
        t,
        signer_id: signer_id.into(),
        public_sec1: public_sec1.to_vec(),
        challenge: [0xA5; 32],
        issued: t - 120,
        expires: t + 480,
        token: Value::Null,
        exchange: None,
        claims: None,
        s: t,
    };
    p.token = json!({
        "iss": ISSUER,
        "sub": format!("user|{email}"),
        "aud": AUDIENCE,
        "iat": t - 100,
        "exp": t + 3600,
        "auth_time": t - 100,
        "email": email,
        "email_verified": true,
        "name": email,
    });
    if let Some(f) = tw.token {
        f(&mut p);
    }
    let _ = w;
    p
}

/// The opening request for `request` (its values; `signer_id` names the slot) signed by the key
/// whose SEC1 public key is in `p`.
fn opening_input(
    w: &World,
    p: &mut Parts,
    request: &SignRequest,
    action: IntentAction,
    tw: &Tweaks,
) -> OpeningSigningInput {
    let tenant = tw.tenant.unwrap_or(TENANT);
    let nonce = opening_nonce(&OpeningTuple {
        tenant,
        envelope_id: &w.envelope_id,
        signer_id: &p.signer_id,
        public_key_sec1: &p.public_sec1,
        challenge: &p.challenge,
        challenge_expires_at: p.expires,
    })
    .unwrap();
    if p.token.get("nonce").is_none() {
        p.token["nonce"] = json!(nonce);
    }
    let id_token = shared_es256().mint(p.token.clone());
    let idp_jwk = serde_json::to_string(&shared_es256().jwk()).unwrap();
    let c = &p.token;
    let t = p.t;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&p.public_sec1);
    let mut exchange = OpeningExchange {
        v: 1,
        typ: OPENING_EXCHANGE_TYP.into(),
        attestor: ATTESTOR.into(),
        tenant: tenant.into(),
        envelope: w.envelope_id.clone(),
        recipient: p.signer_id.clone(),
        attempt: format!("attempt-{}", p.signer_id),
        public_key: b64.clone(),
        key_proof: "verified".into(),
        challenge: URL_SAFE_NO_PAD.encode(p.challenge),
        challenge_issued_at: p.issued,
        challenge_expires_at: p.expires,
        nonce: c["nonce"].as_str().unwrap_or_default().to_string(),
        method: "account".into(),
        via: VIA_CODE_EXCHANGE.into(),
        id_token_sha256: sha256_hex(id_token.as_bytes()),
        idp_iss: c["iss"].as_str().unwrap().into(),
        idp_sub: c["sub"].as_str().unwrap().into(),
        idp_aud: AUDIENCE.into(),
        idp_azp: c["azp"].as_str().map(str::to_string),
        email: c["email"].as_str().map(str::to_string),
        email_verified: c["email_verified"].as_bool(),
        token_iat: c["iat"].as_i64().unwrap(),
        token_nbf: c["nbf"].as_i64(),
        token_exp: c["exp"].as_i64().unwrap(),
        token_auth_time: c["auth_time"].as_i64(),
        token_amr: c["amr"]
            .as_array()
            .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
        match_rule: MATCH_EMAIL.into(),
        browser: "test".into(),
        exchanged_at: t - 90,
    };
    if let Some(f) = tw.exchange {
        f(&mut exchange);
    }
    let exchange_bytes = exchange.to_bytes();
    let identity = OpeningIdentity {
        id_token: id_token.clone(),
        idp_jwk,
        exchange: exchange_bytes.clone(),
    };
    let mut named = request.clone();
    named.signer_id = p.signer_id.clone();
    let (intent, base) = intent_digest_for_request(&w.prepared, &named, action)
        .unwrap_or_else(|_| ("0".repeat(64), "0".repeat(64)));
    let iat = exchange.token_iat;
    let window_start = match (exchange.via.as_str(), exchange.token_auth_time) {
        (VIA_CODE_EXCHANGE | VIA_APP_SESSION, _) | (_, None) => iat,
        (_, Some(at)) => iat.min(at),
    };
    let finish = t - 30;
    let grant = opening_grant_expiry(finish, window_start, exchange.token_exp);
    let mut claims = OpeningManifestClaims {
        v: 1,
        iss: ATTESTOR.into(),
        mode: BINDING_OPENING_V1.into(),
        tenant: tenant.into(),
        envelope: w.envelope_id.clone(),
        recipient: p.signer_id.clone(),
        attempt: exchange.attempt.clone(),
        public_key: b64,
        exchange_sha256: sha256_hex(&exchange_bytes),
        identity_sha256: opening_identity_digest(&identity),
        id_token_sha256: sha256_hex(id_token.as_bytes()),
        idp_iss: exchange.idp_iss.clone(),
        idp_sub: exchange.idp_sub.clone(),
        match_rule: exchange.match_rule.clone(),
        window_start,
        exchanged_at: exchange.exchanged_at,
        previous_activity_at: t - 40,
        finish_authorized_at: finish,
        grant_expires_at: grant,
        limits: OpeningLimits::V1,
        attested: OPENING_ATTESTED_V1.iter().map(|s| s.to_string()).collect(),
        action: action.as_str().into(),
        base_sha256: base,
        intent_sha256: intent,
        iat: finish,
        exp: grant,
        jti: format!("jti-{}", p.signer_id),
    };
    if let Some(f) = tw.claims {
        f(&mut claims);
    }
    let manifest = tw.manifest_by.unwrap_or(&w.attestor).sign(&claims);
    p.exchange = Some(exchange);
    p.claims = Some(claims);
    let identity = identity.to_json();
    OpeningSigningInput {
        identity: match tw.identity_json {
            Some(f) => f(identity),
            None => identity,
        },
        manifest,
    }
}

/// Alice's request: her text field, confirmed at opening.
fn alice_request(input: OpeningSigningInput) -> SignRequest {
    SignRequest {
        signer_id: "s1".into(),
        field_values: vec![("t1".into(), "Hello".into())],
        opening: Some(input),
        ..Default::default()
    }
}

fn values_only() -> SignRequest {
    SignRequest {
        signer_id: "s1".into(),
        field_values: vec![("t1".into(), "Hello".into())],
        ..Default::default()
    }
}

/// Add a signature timestamp at `s` to a document signed with room for one.
fn stamp_at(w: &World, signed: &[u8], s: i64) -> Vec<u8> {
    let digest = signature_timestamp_digest(signed).unwrap();
    let token = w.tsa.stamp(&digest, &rfc3339(s));
    embed_signature_timestamp(signed, &token).unwrap()
}

/// Sign Alice's revision confirmed at opening, with `tw`, and timestamp it at the parts' S.
fn alice_signs(w: &World, tw: &Tweaks) -> signpdf_core::Result<(Vec<u8>, Parts)> {
    let key = KeyPair::generate();
    let mut p = parts(w, "s1", "alice@example.com", &key.public_sec1(), tw);
    let input = opening_input(w, &mut p, &values_only(), IntentAction::Sign, tw);
    let signed = sign_for_timestamp(&w.prepared, &key, &alice_request(input))?;
    let s = p.s;
    Ok((stamp_at(w, &signed, s), p))
}

fn codes(r: &VerificationReport) -> Vec<String> {
    r.findings.iter().map(|f| f.code.clone()).collect()
}

fn assert_refused(result: signpdf_core::Result<(Vec<u8>, Parts)>, code: &str) {
    match result {
        Ok(_) => panic!("signing should have been refused with {code}"),
        Err(e) => assert!(e.to_string().contains(code), "expected {code}, got: {e}"),
    }
}

fn assert_invalid(r: &VerificationReport, code: &str) {
    assert!(!r.valid, "the document should not verify");
    assert!(
        codes(r).iter().any(|c| c == code),
        "expected {code} among {:?}: {:?}",
        codes(r),
        r.messages
    );
    let b = &r.signatures[0].binding;
    assert!(
        b.confirmed_at.is_none() && b.timestamped_at.is_none(),
        "{b:?}"
    );
}

// --- a word this build does not know --------------------------------------------------------------

/// Alice's revision with the exchange record's `via` changed to a word this build does not know
/// (and `also`), the manifest signed by `by`, and the record signed again.
fn signed_with_unknown_via(
    w: &World,
    by: Option<&Attestor>,
    also: &dyn Fn(&mut signpdf_core::Envelope),
) -> Vec<u8> {
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let new = OpeningExchange {
        via: "face-scan".into(),
        ..p.exchange.clone().unwrap()
    };
    let mut claims = p.claims.clone().unwrap();
    claims.exchange_sha256 = sha256_hex(&new.to_bytes());
    let signed = sign_malicious(&w.prepared, &key, &alice_request(input), false, &|env| {
        let b = env.signatures[0].binding.as_mut().unwrap();
        b.exchange = URL_SAFE_NO_PAD.encode(new.to_bytes());
        if let Some(attestor) = by {
            b.manifest = attestor.sign(&claims);
        }
        also(env);
        resign_last_record(env, &key);
    })
    .unwrap();
    stamp_at(w, &signed, p.s)
}

/// The word in a record the service signed for: made by a newer version, so no verdict. In any
/// other record, or beside another failure, the document is not valid.
#[test]
fn an_unknown_word_the_service_signed_is_a_newer_version() {
    let w = world(Terms::default());
    let nothing = |_: &mut signpdf_core::Envelope| {};
    match verify(
        &signed_with_unknown_via(&w, Some(&w.attestor), &nothing),
        &w.trust,
    ) {
        Err(e @ signpdf_core::SignPdfError::NewerWord(_)) => {
            assert_eq!(e.code(), "unsupported_version");
            assert!(e.to_string().contains("'face-scan'"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    let other = Attestor::new(&w.attestor.kid);
    for by in [None, Some(&other)] {
        let r = verify(&signed_with_unknown_via(&w, by, &nothing), &w.trust).unwrap();
        assert_invalid(&r, "opening_malformed");
    }
    let retitled = |env: &mut signpdf_core::Envelope| env.title = "Another agreement".into();
    let r = verify(
        &signed_with_unknown_via(&w, Some(&w.attestor), &retitled),
        &w.trust,
    );
    assert!(!r.unwrap().valid);
    // Nothing is signed with it either.
    let via = |e: &mut OpeningExchange| e.via = "face-scan".into();
    let tw = Tweaks {
        exchange: Some(&via),
        ..Tweaks::default()
    };
    assert_refused(alice_signs(&w, &tw), "opening_malformed");
}

/// If this fails because you added a word: raise `SCHEMA_VERSION`, give the word that version, and
/// add it here with it. Never add a word to a version that is in use: the engines people have call
/// such a document not valid.
#[test]
fn a_new_word_comes_with_a_new_version() {
    assert_eq!(
        VIAS,
        [
            ("code-exchange", 14),
            ("email-code", 14),
            ("code-pass", 14),
            ("passkey", 14),
            ("app-session", 14),
        ]
    );
    assert_eq!((MATCH_SUBJECT, MATCH_EMAIL), ("subject", "email"));
    assert_eq!(BINDING_OPENING_V1, "opening-v1");
    let actions = [
        IntentAction::Sign,
        IntentAction::Decline,
        IntentAction::Approve,
    ];
    assert_eq!(actions.map(|a| a.as_str()), ["sign", "decline", "approve"]);
}

// --- the positive paths ---------------------------------------------------------------------------

#[test]
fn opening_record_signs_and_verifies_with_its_wording() {
    let w = world(Terms::default());
    let (signed, p) = alice_signs(&w, &Tweaks::default()).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
    let b = &r.signatures[0].binding;
    assert_eq!(b.mode, BINDING_OPENING_V1);
    assert_eq!(b.confirmed_at.as_deref(), Some(rfc3339(p.t - 90).as_str()));
    assert_eq!(b.confirmed_at_basis.as_deref(), Some("attestor"));
    assert_eq!(b.confirmed_with.as_deref(), Some(ISSUER));
    assert_eq!(b.minutes_between, Some(1));
    assert_eq!(b.timing.as_deref(), Some("after"));
    assert_eq!(b.attestor_trust.as_deref(), Some("trusted"));
    assert_eq!(b.time_trust.as_deref(), Some("trusted"));
    assert!(b.timestamped_at.is_some());
    // The record keeps the provider's token and key; the audit sentence says when.
    let env = signpdf_core::read_envelope(&signed).unwrap();
    let rec = &env.signatures[0];
    assert!(rec.binding.is_some() && !rec.id_token.is_empty() && !rec.idp_jwk.is_empty());
    assert!(env
        .audit_log
        .last()
        .unwrap()
        .details
        .ends_with("; confirmed at opening"));
    // The service's upload checks: the same intent as the manifest's, and the closed set.
    let (sid, intent, base) = intent_digest_of_revision(&signed, 0).unwrap();
    let claims = p.claims.unwrap();
    assert_eq!(sid, "s1");
    assert_eq!(intent, claims.intent_sha256);
    assert_eq!(base, claims.base_sha256);
    signer_increment_check(&signed, 0).unwrap();
}

#[test]
fn a_decline_confirmed_at_opening_verifies() {
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let decline = SignRequest {
        signer_id: "s1".into(),
        decline: true,
        reason: Some("Wrong amount".into()),
        ..Default::default()
    };
    let input = opening_input(&w, &mut p, &decline, IntentAction::Decline, &tw);
    let req = SignRequest {
        opening: Some(input),
        ..decline
    };
    let signed = sign_for_timestamp(&w.prepared, &key, &req).unwrap();
    let signed = stamp_at(&w, &signed, p.s);
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
    assert_eq!(r.signatures[0].binding.mode, BINDING_OPENING_V1);
    signer_increment_check(&signed, 0).unwrap();
}

/// Envelope schema 19: an approver of a group confirms `approve` at opening.
fn approver_world() -> World {
    world(Terms {
        s1: IdentityPolicy {
            required_email: None,
            allowed_emails: Some(vec!["amy@example.com".into(), "alice@example.com".into()]),
            ..consumer_policy("")
        },
        s1_action: SlotAction::Approve,
        ..Default::default()
    })
}

/// `email` acts in slot `s1` of [`approver_world`], with a manifest that names `action`.
fn acts_at_opening(
    w: &World,
    email: &str,
    action: IntentAction,
    approve: bool,
) -> signpdf_core::Result<VerificationReport> {
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(w, "s1", email, &key.public_sec1(), &tw);
    let values = SignRequest {
        approve: action == IntentAction::Approve,
        ..values_only()
    };
    let input = opening_input(w, &mut p, &values, action, &tw);
    let req = SignRequest {
        approve,
        ..alice_request(input)
    };
    let signed = stamp_at(w, &sign_for_timestamp(&w.prepared, &key, &req)?, p.s);
    signer_increment_check(&signed, 0).unwrap();
    let (_, intent, _) = intent_digest_of_revision(&signed, 0).unwrap();
    assert_eq!(intent, p.claims.unwrap().intent_sha256);
    verify(&signed, &w.trust)
}

#[test]
fn an_approval_for_a_group_confirmed_at_opening_verifies() {
    let w = approver_world();
    for email in ["alice@example.com", "amy@example.com"] {
        let r = acts_at_opening(&w, email, IntentAction::Approve, true).unwrap();
        let s = &r.signatures[0];
        assert!(s.valid, "{:?}", r.messages);
        assert_eq!(s.kind, "approved");
        assert_eq!(s.idp_email, email);
        assert!(!s.group.is_empty());
        assert_eq!(s.binding.mode, BINDING_OPENING_V1);
    }
}

#[test]
fn a_confirmation_at_opening_never_changes_the_action_or_the_list() {
    let w = approver_world();
    let alice = "alice@example.com";
    // A confirmation to sign does not approve, nor does one to approve sign.
    for (action, approve) in [
        (IntentAction::Sign, true),
        (IntentAction::Sign, false),
        (IntentAction::Approve, false),
        (IntentAction::Decline, true),
    ] {
        assert!(
            acts_at_opening(&w, alice, action, approve).is_err(),
            "{action:?} {approve}"
        );
    }
    // Someone outside the list, confirmed by the service.
    assert!(acts_at_opening(&w, "eve@example.com", IntentAction::Approve, true).is_err());
    // A slot that signs takes no confirmation to approve.
    let w = world(Terms::default());
    for approve in [true, false] {
        assert!(acts_at_opening(&w, alice, IntentAction::Approve, approve).is_err());
    }
    assert!(acts_at_opening(&w, alice, IntentAction::Sign, false).is_ok());
}

/// What the signing page does with a key the engine never holds: the steps until the document is
/// signed, and how many times the key was asked.
fn external_steps(
    w: &World,
    k: &SigningKey,
    public: &[u8],
    request: &SignRequest,
) -> (Vec<u8>, i32) {
    let (mut session, mut step) =
        ExternalSign::begin(&w.prepared, public, request, false, true).unwrap();
    let mut rounds = 0;
    loop {
        match step {
            ExternalStep::Done(pdf) => return (pdf, rounds),
            ExternalStep::Sign(messages) => {
                rounds += 1;
                assert!(rounds <= 3, "the steps must end");
                let answers: Vec<Vec<u8>> = messages
                    .iter()
                    .map(|m| {
                        let s: p256::ecdsa::Signature = k.sign(m);
                        s.to_bytes().to_vec()
                    })
                    .collect();
                step = session.next(&answers).unwrap();
            }
        }
    }
}

#[test]
fn the_external_key_steps_sign_with_a_key_the_engine_never_holds() {
    let w = world(Terms::default());
    let k = fresh_key();
    let public = k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &public, &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let (signed, rounds) = external_steps(&w, &k, &public, &alice_request(input));
    assert_eq!(rounds, 2);
    let signed = stamp_at(&w, &signed, p.s);
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
    assert_eq!(r.signatures[0].binding.mode, BINDING_OPENING_V1);
}

/// Text of the letter set (envelope schema 21) confirmed at opening, as the signing page does it:
/// the digest first, then the steps. The intent holds the text and not how it is drawn, so a page
/// that can't load the drawings signs in `plain` with the digest it has.
#[test]
fn a_text_in_another_script_confirmed_at_opening_verifies() {
    let w = world(Terms {
        unicode_text: true,
        ..Terms::default()
    });
    let k = fresh_key();
    let public = k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let tw = Tweaks::default();
    let letters: Vec<String> = letters_sample::group_files_of(Region::Tc)
        .iter()
        .map(|f| signpdf_core::crypto::b64_encode_pub(f))
        .collect();
    let digest_with = SignRequest {
        field_values: vec![("t1".into(), "骨直令".into())],
        letter_forms: Some(LetterForms::Tc),
        letters: letters.clone(),
        ..values_only()
    };
    let mut intents = Vec::new();
    for (forms, letters) in [(LetterForms::Tc, letters), (LetterForms::Plain, Vec::new())] {
        let mut p = parts(&w, "s1", "alice@example.com", &public, &tw);
        let request = SignRequest {
            opening: Some(opening_input(
                &w,
                &mut p,
                &digest_with,
                IntentAction::Sign,
                &tw,
            )),
            letter_forms: Some(forms),
            letters,
            ..digest_with.clone()
        };
        let (signed, _) = external_steps(&w, &k, &public, &request);
        signer_increment_check(&signed, 0).unwrap();
        let (_, intent, _) = intent_digest_of_revision(&signed, 0).unwrap();
        assert_eq!(intent, p.claims.unwrap().intent_sha256, "{forms:?}");
        intents.push(intent);
        let r = verify(&stamp_at(&w, &signed, p.s), &w.trust).unwrap();
        assert!(r.signatures[0].valid, "{forms:?}: {:?}", r.messages);
        assert_eq!(r.signatures[0].binding.mode, BINDING_OPENING_V1);
        assert_eq!(r.envelope.unwrap().signatures[0].letters, Some(forms));
        let said = r.findings.iter().any(|f| f.code == "letters_not_shown");
        assert_eq!(said, forms == LetterForms::Plain);
        // Without its drawings the text is not signed, whatever was confirmed.
        let without = SignRequest {
            letters: Vec::new(),
            ..request
        };
        let begun = ExternalSign::begin(&w.prepared, &public, &without, false, true);
        assert_eq!(begun.is_err(), forms == LetterForms::Tc);
    }
    assert_eq!(intents[0], intents[1]);
}

#[test]
fn a_wrong_external_signature_is_refused_before_use() {
    let w = world(Terms::default());
    let k = fresh_key();
    let public = k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &public, &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let (mut session, step) =
        ExternalSign::begin(&w.prepared, &public, &alice_request(input), false, true).unwrap();
    let ExternalStep::Sign(messages) = step else {
        panic!("a first round")
    };
    let wrong: Vec<Vec<u8>> = messages.iter().map(|_| vec![1u8; 64]).collect();
    assert!(session.next(&wrong).is_err());
}

#[test]
fn a_document_record_of_version_14_verifies_and_is_rebuilt() {
    let w = world(Terms::default());
    let (k, mut r) = signer_request("alice@example.com", &w.prepared, "s1");
    r.field_values = vec![("t1".into(), "Hello".into())];
    let signed = sign_for_timestamp(&w.prepared, &k, &r).unwrap();
    let signed = stamp_at(&w, &signed, now());
    let rep = verify(&signed, &w.trust).unwrap();
    assert!(rep.signatures[0].valid, "{:?}", rep.messages);
    assert_eq!(rep.signatures[0].binding, BindingReport::document());
    signer_increment_check(&signed, 0).unwrap();
}

/// A revision signed with a key the engine holds (B-B, no room for a timestamp) is rebuilt with
/// the `/Contents` it reserved. The engine sizes that room from a trial signature, and the
/// rebuild's trial is signed with placeholders: sized again, it rounded one step lower and refused
/// revisions the engine wrote (the synthetic check, Run 63). The certificate is named after the
/// signer's address, so addresses of every length move the signature across the boundary.
#[test]
fn a_local_key_revision_is_rebuilt_whatever_its_signature_size() {
    for n in 1..=50 {
        let email = format!("{}@example.com", "a".repeat(n));
        let w = world(Terms {
            s1: consumer_policy(&email),
            timestamps: TimestampPolicy::Optional,
            opening: None,
            ..Terms::default()
        });
        let (k, mut r) = signer_request(&email, &w.prepared, "s1");
        r.field_values = vec![("t1".into(), "Hello".into())];
        let signed = sign(&w.prepared, &k, &r).unwrap();
        signer_increment_check(&signed, 0)
            .unwrap_or_else(|e| panic!("an address of {} characters: {e}", email.len()));
    }
}

// --- §13, one negative test per check --------------------------------------------------------------

#[test]
fn check_1_terms_without_confirm_first_or_required_timestamps_refuse_it() {
    let mut terms = Terms::default();
    terms.opening.as_mut().unwrap().confirm_first = false;
    assert_refused(
        alice_signs(&world(terms), &Tweaks::default()),
        "opening_schema",
    );
    let terms = Terms {
        timestamps: TimestampPolicy::Optional,
        ..Terms::default()
    };
    assert_refused(
        alice_signs(&world(terms), &Tweaks::default()),
        "opening_schema",
    );
}

#[test]
fn check_2_a_confirm_at_signing_or_l4_slot_refuses_it() {
    let mut terms = Terms::default();
    terms.s1.confirm_at_signing = true;
    assert_refused(
        alice_signs(&world(terms), &Tweaks::default()),
        "opening_not_allowed",
    );
    // (A slot above L3, or with an extra check, cannot be prepared by this build yet; the check
    // refuses it the same way.)
}

#[test]
fn check_3_extra_or_missing_members_are_refused() {
    let w = world(Terms::default());
    let extra = |s: String| s.replacen("{", "{\"x\":1,", 1);
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                identity_json: Some(&extra),
                ..Tweaks::default()
            },
        ),
        "opening_malformed",
    );
    // A binding with an unknown member never decodes.
    let b = r#"{"mode":"opening-v1","tenant":"t","challenge":"c","challenge_expires_at":"x","exchange":"e","manifest":"m","extra":1}"#;
    assert!(serde_json::from_str::<IdentityBinding>(b).is_err());
    // An exchange record with an extra member does not decode either.
    let mut x: Value = serde_json::from_slice(&sample_exchange().to_bytes()).unwrap();
    x["extra"] = json!(1);
    assert!(OpeningExchange::from_bytes(&serde_json::to_vec(&x).unwrap()).is_err());
}

fn sample_exchange() -> OpeningExchange {
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let mut p = parts(
        &w,
        "s1",
        "alice@example.com",
        &key.public_sec1(),
        &Tweaks::default(),
    );
    opening_input(
        &w,
        &mut p,
        &values_only(),
        IntentAction::Sign,
        &Tweaks::default(),
    );
    p.exchange.unwrap()
}

#[test]
fn check_4_a_proof_from_another_tenant_or_key_fails() {
    let w = world(Terms::default());
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                tenant: Some("11111111-2222-4333-8444-555555555555"),
                ..Tweaks::default()
            },
        ),
        "opening_context_mismatch",
    );
    // R3-01: the confirmation names another key than the one that signs.
    let other = KeyPair::generate().public_b64();
    let set_key = |c: &mut OpeningManifestClaims| c.public_key = other.clone();
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                claims: Some(&set_key),
                ..Tweaks::default()
            },
        ),
        "opening_context_mismatch",
    );
}

#[test]
fn check_5_a_missing_signature_timestamp_fails() {
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let signed = sign_for_timestamp(&w.prepared, &key, &alice_request(input)).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert_invalid(&r, "opening_no_signature_timestamp");
}

#[test]
fn check_5_an_untrusted_tsa_gives_no_positive_identity() {
    let w = world(Terms::default());
    let (signed, _) = alice_signs(&w, &Tweaks::default()).unwrap();
    let mut t = trust();
    t.attestors.push(w.attestor.entry(ATTESTOR));
    let r = verify(&signed, &t).unwrap();
    let s = &r.signatures[0];
    assert!(!s.valid);
    assert_eq!(s.identity_trust, "no-trusted-time");
    assert!(s.binding.confirmed_at.is_none() && s.binding.timestamped_at.is_none());
    assert_eq!(s.binding.time_trust.as_deref(), Some("no-trusted-time"));
}

#[test]
fn check_6_a_manifest_by_an_untrusted_key_is_not_trusted() {
    let w = world(Terms::default());
    let rogue = Attestor::new(KID);
    let (signed, _) = alice_signs(
        &w,
        &Tweaks {
            manifest_by: Some(&rogue),
            ..Tweaks::default()
        },
    )
    .unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    // A listed kid whose signature fails is an integrity failure.
    assert_invalid(&r, "opening_manifest_invalid");
    // Another trusted attestor than the prepared one signs: not trusted for this envelope.
    let other = Attestor::new("evidence-2");
    let (signed, _) = alice_signs(
        &w,
        &Tweaks {
            manifest_by: Some(&other),
            ..Tweaks::default()
        },
    )
    .unwrap();
    let mut t = w.trust.clone();
    t.attestors.push(other.entry("other-service"));
    let r = verify(&signed, &t).unwrap();
    assert!(!r.signatures[0].valid);
    assert_eq!(r.signatures[0].identity_trust, "unknown-attestor");
    assert!(r.signatures[0].binding.confirmed_at.is_none());
}

#[test]
fn check_7_another_identity_part_fails() {
    let w = world(Terms::default());
    let wrong = |c: &mut OpeningManifestClaims| c.identity_sha256 = "0".repeat(64);
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                claims: Some(&wrong),
                ..Tweaks::default()
            },
        ),
        "opening_identity_mismatch",
    );
}

#[test]
fn check_8_wrong_nonce_audience_or_auth_time_fail() {
    let w = world(Terms::default());
    let nonce = |p: &mut Parts| p.token["nonce"] = json!("ab".repeat(32));
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&nonce),
                ..Tweaks::default()
            },
        ),
        "opening_nonce",
    );
    let two = |p: &mut Parts| p.token["aud"] = json!([AUDIENCE, "other"]);
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&two),
                ..Tweaks::default()
            },
        ),
        "opening_audience",
    );
    let other = |p: &mut Parts| p.token["aud"] = json!("other-client");
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&other),
                ..Tweaks::default()
            },
        ),
        "opening_audience",
    );
    // A missing auth_time opens the document but does not sign (R3-07).
    let missing = |p: &mut Parts| {
        p.token.as_object_mut().unwrap().remove("auth_time");
    };
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&missing),
                ..Tweaks::default()
            },
        ),
        "opening_auth_time",
    );
    // A stale sign-in (older than max_age).
    let stale = |p: &mut Parts| p.token["auth_time"] = json!(p.t - 100 - OPENING_MAX_AGE_SECS);
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&stale),
                ..Tweaks::default()
            },
        ),
        "opening_auth_time",
    );
    // The passkey profile with amr ["otp"] (R3-07: a wrong amr refuses the proof).
    let otp = |p: &mut Parts| p.token["amr"] = json!(["otp"]);
    let passkey = |x: &mut OpeningExchange| x.via = VIA_PASSKEY.into();
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&otp),
                exchange: Some(&passkey),
                ..Tweaks::default()
            },
        ),
        "opening_auth_time",
    );
}

#[test]
fn check_8_a_token_not_yet_valid_at_s_fails() {
    // R3-07: nbf ≤ S. The token was valid at the exchange (nbf ≤ exchanged_at + ε) but not
    // when the signature was made.
    let w = world(Terms::default());
    let nbf = |p: &mut Parts| {
        p.token["nbf"] = json!(p.t - 40);
        p.s = p.t - 60;
    };
    let (signed, _) = alice_signs(
        &w,
        &Tweaks {
            token: Some(&nbf),
            ..Tweaks::default()
        },
    )
    .unwrap();
    assert_invalid(&verify(&signed, &w.trust).unwrap(), "opening_token_invalid");
}

#[test]
fn check_9_an_exchange_that_does_not_mirror_the_token_fails() {
    let w = world(Terms::default());
    let other = |x: &mut OpeningExchange| x.token_iat += 1;
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                exchange: Some(&other),
                ..Tweaks::default()
            },
        ),
        "opening_exchange_mismatch",
    );
}

#[test]
fn check_10_the_pin_decides_in_both_modes() {
    // Pinned to another account with the same verified email: refused in both modes.
    let pinned = IdentityPolicy {
        pin: Some(SubjectPin {
            iss: ISSUER.into(),
            sub: "user|someone-else".into(),
        }),
        ..consumer_policy("alice@example.com")
    };
    let w = world(Terms {
        s1: pinned.clone(),
        ..Terms::default()
    });
    let subject = |x: &mut OpeningExchange| x.match_rule = MATCH_SUBJECT.into();
    let tw = Tweaks {
        exchange: Some(&subject),
        ..Tweaks::default()
    };
    assert_refused(alice_signs(&w, &tw), "opening_recipient");
    let (k, r) = signer_request("alice@example.com", &w.prepared, "s1");
    assert!(sign_for_timestamp(&w.prepared, &k, &r).is_err());

    // Pinned to Alice's account while the slot's email changed: accepted in both modes (R3-17).
    let pinned = IdentityPolicy {
        pin: Some(SubjectPin {
            iss: ISSUER.into(),
            sub: "user|alice@example.com".into(),
        }),
        ..consumer_policy("alice@old.example")
    };
    let w = world(Terms {
        s1: pinned,
        ..Terms::default()
    });
    let (signed, _) = alice_signs(&w, &tw).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
    let (k, mut r) = signer_request("alice@example.com", &w.prepared, "s1");
    r.field_values = vec![("t1".into(), "Hello".into())];
    let signed = sign_for_timestamp(&w.prepared, &k, &r).unwrap();
    let signed = stamp_at(&w, &signed, now());
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
    // Without a pin, a match on the subject is not the invited recipient.
    let w = world(Terms::default());
    assert_refused(alice_signs(&w, &tw), "opening_recipient");
}

#[test]
fn check_11_the_time_boundaries() {
    let w = world(Terms::default());
    fn at<'a>(f: &'a dyn Fn(&mut Parts)) -> Tweaks<'a> {
        Tweaks {
            token: Some(f),
            ..Tweaks::default()
        }
    }
    // S = grant_expires_at passes, + 1 fails (grant = finish + 300 = T + 270).
    let ok = |p: &mut Parts| p.s = p.t + 270;
    let (signed, _) = alice_signs(&w, &at(&ok)).unwrap();
    assert!(verify(&signed, &w.trust).unwrap().signatures[0].valid);
    let late = |p: &mut Parts| p.s = p.t + 271;
    let (signed, _) = alice_signs(&w, &at(&late)).unwrap();
    assert_invalid(&verify(&signed, &w.trust).unwrap(), "opening_window");
    // S = finish − 60 passes, − 61 fails (finish = T − 30).
    let early_ok = |p: &mut Parts| p.s = p.t - 90;
    let (signed, _) = alice_signs(&w, &at(&early_ok)).unwrap();
    assert!(verify(&signed, &w.trust).unwrap().signatures[0].valid);
    let early = |p: &mut Parts| p.s = p.t - 91;
    let (signed, _) = alice_signs(&w, &at(&early)).unwrap();
    assert_invalid(&verify(&signed, &w.trust).unwrap(), "opening_window");
    // R3-18: S before A within the leeway says so, not "minutes later".
    let r = verify(&alice_signs(&w, &at(&early_ok)).unwrap().0, &w.trust).unwrap();
    assert_eq!(
        r.signatures[0].binding.timing.as_deref(),
        Some("after"),
        "S = T − 90 = A"
    );
    // A grant of 59 seconds fails (token exp − 60 = finish + 59).
    let short = |p: &mut Parts| p.token["exp"] = json!(p.t - 30 + 119);
    assert_refused(alice_signs(&w, &at(&short)), "opening_window");
    // A grant formula off by one second fails.
    let off = |c: &mut OpeningManifestClaims| {
        c.grant_expires_at += 1;
        c.exp += 1;
    };
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                claims: Some(&off),
                ..Tweaks::default()
            },
        ),
        "opening_window",
    );
    // More than the idle limit before signing was authorized (finish − previous = 301).
    let idle =
        |c: &mut OpeningManifestClaims| c.previous_activity_at = c.finish_authorized_at - 301;
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                claims: Some(&idle),
                ..Tweaks::default()
            },
        ),
        "opening_window",
    );
}

#[test]
fn check_12_a_manifest_for_another_action_fails() {
    let w = world(Terms::default());
    let decline = |c: &mut OpeningManifestClaims| c.action = "decline".into();
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                claims: Some(&decline),
                ..Tweaks::default()
            },
        ),
        "opening_manifest_mismatch",
    );
}

#[test]
fn check_13_the_record_signature_names_the_manifest() {
    // R3-01: a record whose binding is changed after it was signed fails its own signature.
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let signed = sign_malicious(&w.prepared, &key, &alice_request(input), false, &|env| {
        let b = env.signatures[0].binding.as_mut().unwrap();
        b.manifest.push('x');
    })
    .unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(!r.valid);
    assert!(r.signatures[0].binding.confirmed_at.is_none());
}

#[test]
fn check_14_a_changed_value_fails_the_intent() {
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let mut req = alice_request(input);
    req.field_values = vec![("t1".into(), "Goodbye".into())];
    let r = sign_for_timestamp(&w.prepared, &key, &req);
    assert!(r
        .unwrap_err()
        .to_string()
        .contains("opening_intent_changed"));
}

#[test]
fn check_14_an_increment_outside_the_closed_set_fails_in_both_modes() {
    let w = world(Terms::default());
    // A signature dictionary that names a place the engine never writes (`/Location`, which
    // viewers show in their signature panel): no other check reads it.
    let elsewhere = |o: &mut signpdf_core::SignOptions<'_>| {
        o.appearance.location = Some("Signed in the office".into());
    };
    // `document` mode.
    let (k, mut r) = signer_request("alice@example.com", &w.prepared, "s1");
    r.field_values = vec![("t1".into(), "Hello".into())];
    let signed = sign_redrawn(&w.prepared, &k, &r, &elsewhere).unwrap();
    let signed = stamp_at(&w, &signed, now() + 1);
    let rep = verify(&signed, &w.trust).unwrap();
    assert!(!rep.valid);
    assert_eq!(codes(&rep), ["increment_not_allowed"], "{:?}", rep.messages);
    // `opening-v1`.
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let signed = sign_redrawn(&w.prepared, &key, &alice_request(input), &elsewhere).unwrap();
    let signed = stamp_at(&w, &signed, p.s);
    let rep = verify(&signed, &w.trust).unwrap();
    assert_invalid(&rep, "opening_increment_not_allowed");
    assert_eq!(codes(&rep), ["opening_increment_not_allowed"]);
    // An object of the document written again under the signature is refused too (by the
    // revision audit, before the rebuilt revision is compared).
    let extra = vec![(
        4u32,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    )];
    let signed = sign_with_extra_objects(&w.prepared, &k, &r, &extra).unwrap();
    assert!(!verify(&signed, &w.trust).unwrap().valid);
}

#[test]
fn check_14_the_same_value_at_another_place_fails() {
    // R3-02: the field keeps its /V, the page shows it somewhere else.
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let signed = sign_redrawn(&w.prepared, &key, &alice_request(input), &|opts| {
        for t in opts.field_texts.iter_mut() {
            t.rect[0] += 20.0;
            t.rect[2] += 20.0;
        }
    })
    .unwrap();
    let signed = stamp_at(&w, &signed, p.s);
    let r = verify(&signed, &w.trust).unwrap();
    assert!(!r.valid, "{:?}", r.messages);
    assert!(r.signatures[0].binding.confirmed_at.is_none());
}

#[test]
fn check_15_a_reused_challenge_fails() {
    let w = world(Terms::default());
    let (signed, _) = alice_signs(&w, &Tweaks::default()).unwrap();
    // Bob confirms with the same challenge as Alice.
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s2", "bob@example.com", &key.public_sec1(), &tw);
    let bob = SignRequest {
        signer_id: "s2".into(),
        ..Default::default()
    };
    let w2 = World {
        prepared: signed.clone(),
        envelope_id: w.envelope_id.clone(),
        trust: w.trust.clone(),
        tsa: TestTsa::new(),
        attestor: Attestor {
            key: w.attestor.key.clone(),
            kid: KID.into(),
        },
    };
    let input = opening_input(&w2, &mut p, &bob, IntentAction::Sign, &tw);
    let req = SignRequest {
        opening: Some(input),
        ..bob
    };
    let out = sign_for_timestamp(&signed, &key, &req).unwrap();
    let out = stamp_at(&w, &out, p.s);
    let r = verify(&out, &w.trust).unwrap();
    assert!(!r.signatures[1].valid);
    assert!(
        codes(&r).iter().any(|c| c == "opening_reused"),
        "{:?}",
        r.messages
    );
}

#[test]
fn integrity_failures_come_before_trust_failures() {
    // R3-06: an untrusted TSA and a changed increment: the report names the integrity failure
    // and gives no positive identity.
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let signed = sign_redrawn(&w.prepared, &key, &alice_request(input), &|o| {
        o.appearance.location = Some("Signed in the office".into());
    })
    .unwrap();
    let signed = stamp_at(&w, &signed, p.s);
    let mut t = trust();
    t.attestors.push(w.attestor.entry(ATTESTOR));
    assert_invalid(
        &verify(&signed, &t).unwrap(),
        "opening_increment_not_allowed",
    );
}

#[test]
fn a_version_13_envelope_refuses_opening_v1() {
    let w = world(Terms {
        opening: None,
        ..Terms::default()
    });
    assert_refused(alice_signs(&w, &Tweaks::default()), "opening_schema");
}

#[test]
fn a_plain_sign_does_not_take_an_opening_request_with_a_token() {
    let w = world(Terms::default());
    let key = KeyPair::generate();
    let tw = Tweaks::default();
    let mut p = parts(&w, "s1", "alice@example.com", &key.public_sec1(), &tw);
    let input = opening_input(&w, &mut p, &values_only(), IntentAction::Sign, &tw);
    let mut req = alice_request(input);
    req.id_token = "x".into();
    assert!(sign(&w.prepared, &key, &req)
        .unwrap_err()
        .to_string()
        .contains("opening_malformed"));
}

/// `spec/vectors/opening-v1-e2e/`: a signature confirmed at opening made by the hosted service's
/// end-to-end run, frozen with the verdict it gets under its trust list.
#[test]
fn the_frozen_end_to_end_vector() {
    let pdf = include_bytes!("../../../spec/vectors/opening-v1-e2e/signed.pdf");
    let trust = TrustStore::from_json_bytes(include_bytes!(
        "../../../spec/vectors/opening-v1-e2e/trust.json"
    ))
    .unwrap();
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/vectors/opening-v1-e2e/expected.json"
    ))
    .unwrap();
    let r = verify(pdf, &trust).unwrap();
    assert_eq!(r.document_sha256, expected["sha256"].as_str().unwrap());
    assert!(
        r.valid && r.integrity_ok && r.identities_trusted,
        "{:?}",
        r.messages
    );
    let s = &r.signatures[0];
    let e = &expected["signer"];
    assert_eq!(s.identity_trust, e["identity_trust"].as_str().unwrap());
    assert_eq!(
        serde_json::to_value(&s.binding).unwrap(),
        e["binding"],
        "the binding report"
    );

    // Without the attestor in the trust list: intact, but no positive identity.
    let mut bare = trust.clone();
    bare.attestors.clear();
    let r = verify(pdf, &bare).unwrap();
    assert!(r.integrity_ok && !r.valid, "{:?}", r.messages);
    assert_eq!(r.signatures[0].identity_trust, "unknown-attestor");
    assert!(r.signatures[0].binding.confirmed_at.is_none());

    // One byte of the signer's increment changed: not valid.
    let mut bad = pdf.to_vec();
    let at = bad.len() - 2000;
    bad[at] ^= 1;
    assert!(!verify(&bad, &trust).map(|r| r.valid).unwrap_or(false));
}

/// A Microsoft sign-in: the client is registered under the templated issuer
/// (`…/{tenantid}/v2.0`) and the token names its concrete tenant, matched through `tid`.
#[test]
fn a_microsoft_client_registered_under_the_template_is_found_by_tid() {
    use signpdf_core::oidc::{MICROSOFT_CONSUMER_TENANT, MICROSOFT_ISSUER_TEMPLATE};
    let ms_issuer = MICROSOFT_ISSUER_TEMPLATE.replace("{tenantid}", MICROSOFT_CONSUMER_TENANT);
    let ms_policy = IdentityPolicy {
        allowed_issuers: vec![MICROSOFT_ISSUER_TEMPLATE.into()],
        required_email: Some("alice@example.com".into()),
        ..Default::default()
    };
    let mut w = world(Terms {
        s1: ms_policy,
        opening: Some(OpeningTerms {
            tenant: TENANT.into(),
            attestor: ATTESTOR.into(),
            confirm_first: true,
            clients: vec![ClientRegistration {
                iss: MICROSOFT_ISSUER_TEMPLATE.into(),
                client_id: AUDIENCE.into(),
            }],
        }),
        ..Terms::default()
    });
    w.trust
        .add_jwks(MICROSOFT_ISSUER_TEMPLATE, &shared_es256().jwks());
    w.trust.add_audience(MICROSOFT_ISSUER_TEMPLATE, AUDIENCE);

    let issuer = ms_issuer.clone();
    let microsoft = move |p: &mut Parts| {
        p.token["iss"] = json!(issuer);
        p.token["tid"] = json!(MICROSOFT_CONSUMER_TENANT);
    };
    let (signed, _) = alice_signs(
        &w,
        &Tweaks {
            token: Some(&microsoft),
            ..Tweaks::default()
        },
    )
    .unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.valid, "{:?}", r.messages);
    assert_eq!(
        r.signatures[0].binding.confirmed_with.as_deref(),
        Some(ms_issuer.as_str())
    );

    // A `tid` that is not the issuer's tenant: the slot refuses it at signing ...
    let issuer = ms_issuer.clone();
    let other_tenant = move |p: &mut Parts| {
        p.token["iss"] = json!(issuer);
        p.token["tid"] = json!("72f988bf-86f1-41af-91ab-2d7cd011db47");
    };
    let tw = Tweaks {
        token: Some(&other_tenant),
        ..Tweaks::default()
    };
    assert_refused(alice_signs(&w, &tw), "opening_recipient");

    // ... and where the slot and the trust list take the concrete issuer, the registration
    // under the template still does not match it: a verifier refuses the audience.
    let mut w = world(Terms {
        s1: IdentityPolicy {
            allowed_issuers: vec![ms_issuer.clone()],
            required_email: Some("alice@example.com".into()),
            ..Default::default()
        },
        opening: Some(OpeningTerms {
            tenant: TENANT.into(),
            attestor: ATTESTOR.into(),
            confirm_first: true,
            clients: vec![ClientRegistration {
                iss: MICROSOFT_ISSUER_TEMPLATE.into(),
                client_id: AUDIENCE.into(),
            }],
        }),
        ..Terms::default()
    });
    w.trust.add_jwks(&ms_issuer, &shared_es256().jwks());
    w.trust.add_audience(&ms_issuer, AUDIENCE);
    let (signed, _) = alice_signs(&w, &tw).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert_invalid(&r, "opening_audience");
}

/// A real Microsoft v2 token carries no `email_verified` (prod, 2026-12-10). For a personal
/// account the engine counts the address as verified, so the attestor records `true`: that
/// signs and verifies. Recording `true` for a token the engine does not count as verified still
/// fails the mirror check, and recording the absent claim fails the email match.
#[test]
fn a_microsoft_token_without_email_verified_signs_when_the_exchange_records_it_verified() {
    use signpdf_core::oidc::{MICROSOFT_CONSUMER_TENANT, MICROSOFT_ISSUER_TEMPLATE};
    let ms_issuer = MICROSOFT_ISSUER_TEMPLATE.replace("{tenantid}", MICROSOFT_CONSUMER_TENANT);
    let ms_policy = IdentityPolicy {
        allowed_issuers: vec![MICROSOFT_ISSUER_TEMPLATE.into()],
        required_email: Some("alice@example.com".into()),
        ..Default::default()
    };
    let mut w = world(Terms {
        s1: ms_policy,
        opening: Some(OpeningTerms {
            tenant: TENANT.into(),
            attestor: ATTESTOR.into(),
            confirm_first: true,
            clients: vec![ClientRegistration {
                iss: MICROSOFT_ISSUER_TEMPLATE.into(),
                client_id: AUDIENCE.into(),
            }],
        }),
        ..Terms::default()
    });
    w.trust
        .add_jwks(MICROSOFT_ISSUER_TEMPLATE, &shared_es256().jwks());
    w.trust.add_audience(MICROSOFT_ISSUER_TEMPLATE, AUDIENCE);

    let issuer = ms_issuer.clone();
    let personal = move |p: &mut Parts| {
        p.token["iss"] = json!(issuer);
        p.token["tid"] = json!(MICROSOFT_CONSUMER_TENANT);
        p.token.as_object_mut().unwrap().remove("email_verified");
    };
    let verified = |x: &mut OpeningExchange| x.email_verified = Some(true);
    let (signed, _) = alice_signs(
        &w,
        &Tweaks {
            token: Some(&personal),
            exchange: Some(&verified),
            ..Tweaks::default()
        },
    )
    .unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.valid, "{:?}", r.messages);

    // The absent claim recorded as absent: an email match needs a verified address.
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&personal),
                ..Tweaks::default()
            },
        ),
        "opening_malformed",
    );

    // A work tenant without `xms_edov`: not verified, so `true` in the record does not mirror it.
    let issuer =
        MICROSOFT_ISSUER_TEMPLATE.replace("{tenantid}", "72f988bf-86f1-41af-91ab-2d7cd011db47");
    let work = move |p: &mut Parts| {
        p.token["iss"] = json!(issuer);
        p.token["tid"] = json!("72f988bf-86f1-41af-91ab-2d7cd011db47");
        p.token.as_object_mut().unwrap().remove("email_verified");
    };
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&work),
                exchange: Some(&verified),
                ..Tweaks::default()
            },
        ),
        "opening_exchange_mismatch",
    );

    // Any issuer saying `false`: `true` in the record does not mirror it.
    let unverified = |p: &mut Parts| p.token["email_verified"] = json!(false);
    assert_refused(
        alice_signs(
            &w,
            &Tweaks {
                token: Some(&unverified),
                exchange: Some(&verified),
                ..Tweaks::default()
            },
        ),
        "opening_exchange_mismatch",
    );
}

// --- Run 72: "Sign it myself" with the account session, and a phone slot with the grant ----------

/// Slot `s1` is the preparer's own ("Sign it myself"), and asks for a phone code.
fn own_world(phone: bool) -> World {
    let mut s1 = consumer_policy("preparer@example.com");
    if phone {
        s1.required_methods = vec![signpdf_core::Method::Phone];
        s1.phone_commitment = Some(phone_commitment());
        s1.phone_hint = Some("42".into());
    }
    let mut w = world(Terms {
        s1,
        ..Terms::default()
    });
    w.trust.set_attests(ISSUER, vec!["phone".into()]).unwrap();
    // The issuer plays the service's own sign-in here, as the hosted trust store has it (no kind
    // stored: an email-code issuer); the bundled test issuer is otherwise an account provider.
    w.trust
        .set_issuer_kind(ISSUER, Some(signpdf_core::oidc::IssuerKind::EmailCode))
        .unwrap();
    w
}

fn phone_commitment() -> String {
    signpdf_core::phone::commitment_of(b"0123456789abcdef", "+15095550142")
}

/// The service's account-session token: the account's last real sign-in, with Microsoft an hour
/// before.
fn account_session(p: &mut Parts) {
    p.token["acr"] = json!(signpdf_core::oidc::ACR_ACCOUNT_SESSION);
    p.token["amr"] = json!(["fed-microsoft"]);
    p.token["auth_time"] = json!(p.t - 3600);
}

fn via_app_session(e: &mut OpeningExchange) {
    e.via = VIA_APP_SESSION.into();
}

/// A phone attestation for the opening nonce `nonce`, issued now.
fn phone_attestation(nonce: &str, iat: i64) -> String {
    shared_es256().mint_typed(
        signpdf_core::phone::PHONE_ATTESTATION_TYP,
        json!({
            "iss": ISSUER, "aud": AUDIENCE, "iat": iat, "exp": iat + 600, "nonce": nonce,
            "jti": "6f1c2a3b-4d5e-4f60-8172-8394a5b6c7d8", "channel": "sms",
            "phone_commitment": phone_commitment(), "phone_hint": "42",
        }),
    )
}

/// Sign `email`'s slot `s1` confirmed at opening, with `tw`, a phone attestation when `phone`
/// gives its issue time, and timestamp it at the parts' S.
fn own_signs(
    w: &World,
    email: &str,
    tw: &Tweaks,
    phone: Option<i64>,
) -> signpdf_core::Result<(Vec<u8>, Parts)> {
    let key = KeyPair::generate();
    let mut p = parts(w, "s1", email, &key.public_sec1(), tw);
    let input = opening_input(w, &mut p, &values_only(), IntentAction::Sign, tw);
    let mut request = alice_request(input);
    if let Some(iat) = phone {
        let nonce = p.token["nonce"].as_str().unwrap().to_string();
        request.attestations = vec![phone_attestation(&nonce, iat)];
    }
    let signed = sign_for_timestamp(&w.prepared, &key, &request)?;
    let s = p.s;
    Ok((stamp_at(w, &signed, s), p))
}

fn own_tweaks() -> Tweaks<'static> {
    Tweaks {
        token: Some(&account_session),
        exchange: Some(&via_app_session),
        ..Tweaks::default()
    }
}

#[test]
fn sign_it_myself_with_the_account_session_verifies_and_says_how() {
    let w = own_world(false);
    let (signed, _) = own_signs(&w, "preparer@example.com", &own_tweaks(), None).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    let s = &r.signatures[0];
    assert!(s.valid, "{:?}", r.messages);
    assert_eq!(s.binding.mode, BINDING_OPENING_V1);
    let b = &s.basis[0];
    assert_eq!(b.method, signpdf_core::Method::AccountSession);
    assert_eq!(b.method.level(), signpdf_core::Level::L1);
    let sign_in = b.sign_in.as_ref().expect("the sign-in behind the session");
    assert_eq!(sign_in.amr, vec!["fed-microsoft".to_string()]);
    let text = b.describe();
    assert!(
        text.starts_with("signed in to their own account at ") && text.contains("with Microsoft"),
        "{text}"
    );
}

#[test]
fn the_account_session_is_only_for_the_account_that_prepared_it() {
    // Alice's slot, with an account-session token for Alice: refused, whatever the email says.
    let w = world(Terms::default());
    assert_refused(alice_signs(&w, &own_tweaks()), "opening_recipient");
}

#[test]
fn the_account_session_needs_its_own_via_and_the_via_its_token() {
    let w = own_world(false);
    // An account-session token sent as a provider code exchange.
    let session_only = Tweaks {
        token: Some(&account_session),
        ..Tweaks::default()
    };
    assert!(own_signs(&w, "preparer@example.com", &session_only, None).is_err());
    // The app-session via with a plain provider token.
    let via_only = Tweaks {
        exchange: Some(&via_app_session),
        ..Tweaks::default()
    };
    assert!(own_signs(&w, "preparer@example.com", &via_only, None).is_err());
}

#[test]
fn the_account_session_needs_its_sign_in_and_a_recent_one() {
    let w = own_world(false);
    let no_amr = |p: &mut Parts| {
        account_session(p);
        p.token["amr"] = json!([]);
    };
    let stale = |p: &mut Parts| {
        account_session(p);
        p.token["auth_time"] = json!(p.t - 100 - APP_SESSION_MAX_AGE_SECS - 1);
    };
    let no_time = |p: &mut Parts| {
        account_session(p);
        p.token.as_object_mut().unwrap().remove("auth_time");
    };
    // A blank or free-text `amr` says nothing about how (second-model security review, B3).
    let blank_amr = |p: &mut Parts| {
        account_session(p);
        p.token["amr"] = json!([""]);
    };
    let prose_amr = |p: &mut Parts| {
        account_session(p);
        p.token["amr"] = json!(["Signed in with an approved method"]);
    };
    for f in [
        &no_amr as &dyn Fn(&mut Parts),
        &stale as &dyn Fn(&mut Parts),
        &no_time as &dyn Fn(&mut Parts),
        &blank_amr as &dyn Fn(&mut Parts),
        &prose_amr as &dyn Fn(&mut Parts),
    ] {
        let tw = Tweaks {
            token: Some(f),
            exchange: Some(&via_app_session),
            ..Tweaks::default()
        };
        assert!(own_signs(&w, "preparer@example.com", &tw, None).is_err());
    }
}

#[test]
fn the_account_session_comes_only_from_a_services_own_sign_in() {
    // The preparer's issuer known as an account provider (like Google or Microsoft): its token
    // cannot claim the service's app session, even for the preparer's own account (second-model
    // security review, B2).
    let mut w = own_world(false);
    w.trust
        .set_issuer_kind(ISSUER, Some(signpdf_core::oidc::IssuerKind::Account))
        .unwrap();
    let (signed, _) = own_signs(&w, "preparer@example.com", &own_tweaks(), None).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(!r.signatures[0].valid);
    assert!(
        r.messages
            .iter()
            .any(|m| m.contains("only from a signing service's own sign-in")),
        "{:?}",
        r.messages
    );
    // The same issuer as an email-code issuer (a signing service's own sign-in): it can.
    w.trust
        .set_issuer_kind(ISSUER, Some(signpdf_core::oidc::IssuerKind::EmailCode))
        .unwrap();
    let (signed, _) = own_signs(&w, "preparer@example.com", &own_tweaks(), None).unwrap();
    assert!(verify(&signed, &w.trust).unwrap().signatures[0].valid);
}

#[test]
fn an_account_session_token_does_not_sign_at_signing() {
    // The document mode (a sign-in at signing): the session is the service's word alone and the
    // engine only takes it inside an opening record.
    let pdf = container::make_sample_pdf("Own");
    let (pkey, req) = prepare_request(
        &pdf,
        vec![spec("s1", "Me", "preparer@example.com", 1)],
        vec![sig_field("f1", "s1", 0)],
        SigningOrder::Sequential,
    );
    let prepared = prepare(&pdf, &req, &pkey).unwrap();
    let key = KeyPair::generate();
    let t = now();
    let id_token = shared_es256().mint(json!({
        "iss": ISSUER, "sub": "user|preparer@example.com", "aud": AUDIENCE,
        "iat": t - 5, "exp": t + 3600, "auth_time": t - 600,
        "email": "preparer@example.com", "email_verified": true,
        "acr": signpdf_core::oidc::ACR_ACCOUNT_SESSION, "amr": ["fed-microsoft"],
        "nonce": signpdf_core::compute_nonce(&key.public_sec1(), &sha256_hex(&prepared)),
    }));
    let request = SignRequest {
        signer_id: "s1".into(),
        id_token,
        idp_jwk: serde_json::to_string(&shared_es256().jwk()).unwrap(),
        audience: AUDIENCE.into(),
        allowed_issuers: vec![ISSUER.into()],
        ..Default::default()
    };
    let err = sign(&prepared, &key, &request).unwrap_err().to_string();
    assert!(
        err.contains("only through a confirmation at opening"),
        "{err}"
    );
}

#[test]
fn a_phone_slot_signs_with_the_opening_grant_and_its_attestation() {
    let w = own_world(true);
    let now = now();
    let (signed, _) = own_signs(&w, "preparer@example.com", &Tweaks::default(), Some(now)).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    let s = &r.signatures[0];
    assert!(s.valid, "{:?}", r.messages);
    assert_eq!(s.binding.mode, BINDING_OPENING_V1);
    assert!(
        s.basis
            .iter()
            .any(|b| b.method == signpdf_core::Method::Phone),
        "{s:?}"
    );
    // The same with the account session ("Sign it myself" with a text code).
    let (signed, _) = own_signs(&w, "preparer@example.com", &own_tweaks(), Some(now)).unwrap();
    let r = verify(&signed, &w.trust).unwrap();
    assert!(r.signatures[0].valid, "{:?}", r.messages);
}

#[test]
fn a_phone_slot_with_the_grant_still_needs_its_code() {
    let w = own_world(true);
    // No attestation: the slot is not met and the engine refuses.
    assert!(own_signs(&w, "preparer@example.com", &Tweaks::default(), None).is_err());
    // An attestation issued long before the signature: it does not count.
    let old = now() - 3600;
    match own_signs(&w, "preparer@example.com", &Tweaks::default(), Some(old)) {
        Err(_) => {}
        Ok((signed, _)) => {
            let r = verify(&signed, &w.trust).unwrap();
            assert!(!r.valid, "an old phone code must not count");
            assert!(codes(&r).iter().any(|c| c == "phone_attestation_invalid"));
        }
    }
}
