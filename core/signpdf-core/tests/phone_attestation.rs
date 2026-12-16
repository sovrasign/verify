//! Phone codes (envelope schema 17, `signpdf_core::phone`): a slot that requires `phone` states
//! the commitment to the number and its last two digits; the signer's record carries a phone
//! attestation from an issuer the verifier trusts to attest phone codes, bound to the signature
//! by the ID token's nonce. A valid one adds `phone` evidence; an invalid one is reported
//! (`phone_attestation_invalid`) and adds nothing, so the slot is not met.
//!
//! See docs/SECURITY_MODEL.md §5 and spec/envelope-format.md §5.5.

mod common;

use common::*;
use signpdf_core::crypto::{sha256_hex, KeyPair};
use signpdf_core::oidc::testing::{shared_es256, TestIssuer};
use signpdf_core::phone::{commitment_of, PHONE_ATTESTATION_TYP};
use signpdf_core::workflow::testing::sign_malicious;
use signpdf_core::workflow::{SignRequest, VerificationReport};
use signpdf_core::{
    compute_nonce, container, prepare, read_envelope, sign, verify, Level, Method, SigningOrder,
    TrustStore, LIVE_SCHEMA_VERSION, SCHEMA_VERSION,
};

const EMAIL: &str = "alice@example.com";
const HINT: &str = "42";
/// A second issuer that attests phone codes, apart from the one that signs the ID tokens.
const ATTESTER: &str = "https://attest.test";

fn commitment() -> String {
    commitment_of(b"0123456789abcdef", "+15095550142")
}

/// A one-signer document whose slot requires a phone code to `+1 509 555 0142`.
fn prepared_phone() -> Vec<u8> {
    let pdf = container::make_sample_pdf("Lease");
    let mut signer = spec("s1", "Alice", EMAIL, 1);
    signer.identity_policy.required_methods = vec![Method::Phone];
    signer.identity_policy.phone_commitment = Some(commitment());
    signer.identity_policy.phone_hint = Some(HINT.into());
    let (key, req) = prepare_request(
        &pdf,
        vec![signer],
        vec![sig_field("f1", "s1", 0)],
        SigningOrder::Sequential,
    );
    prepare(&pdf, &req, &key).unwrap()
}

/// Attestation claims for a signature bound by `nonce`, with `extra` claims replaced.
fn claims(iss: &str, nonce: &str, extra: serde_json::Value) -> serde_json::Value {
    let now = now_unix();
    let mut c = serde_json::json!({
        "iss": iss, "aud": AUDIENCE, "iat": now, "exp": now + 600, "nonce": nonce,
        "jti": "0b5e8b7e-2f1e-4d5c-9a3b-8c7d6e5f4a3b", "channel": "sms",
        "phone_commitment": commitment(), "phone_hint": HINT,
    });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

/// A sign request for Alice and the nonce of its ID token.
fn alice(prepared: &[u8]) -> (KeyPair, SignRequest, String) {
    let (key, req) = signer_request(EMAIL, prepared, "");
    let nonce = compute_nonce(&key.public_sec1(), &sha256_hex(prepared));
    (key, req, nonce)
}

/// The test issuer of the ID tokens, also trusted to attest phone codes.
fn trust_attesting() -> TrustStore {
    let mut t = trust();
    t.set_attests(ISSUER, vec!["phone".into()]).unwrap();
    t
}

fn attester() -> &'static TestIssuer {
    static A: std::sync::OnceLock<TestIssuer> = std::sync::OnceLock::new();
    A.get_or_init(TestIssuer::es256)
}

/// [`trust`], plus [`ATTESTER`] pinned and trusted to attest phone codes (not ID tokens' issuer).
fn trust_with_attester() -> TrustStore {
    let mut t = trust();
    t.add_jwks(ATTESTER, &attester().jwks());
    t.add_audience(ATTESTER, AUDIENCE);
    t.set_attests(ATTESTER, vec!["phone".into()]).unwrap();
    t
}

fn codes(report: &VerificationReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.code.as_str()).collect()
}

/// The report of a phone slot whose attestation does not count: intact, not valid, the slot
/// not met, the attestation reported with `why`.
fn assert_not_counted(report: &VerificationReport, why: &str) {
    assert!(report.integrity_ok, "{:?}", report.messages);
    assert!(!report.valid);
    let s = &report.signatures[0];
    assert_eq!(s.identity_trust, "insufficient-level", "{s:?}");
    assert!(s.basis.iter().all(|b| b.method != Method::Phone), "{s:?}");
    let f = report
        .findings
        .iter()
        .find(|f| f.code == "phone_attestation_invalid")
        .unwrap_or_else(|| panic!("no phone_attestation_invalid in {:?}", codes(report)));
    assert!(f.text.contains(why), "{}", f.text);
    assert_eq!(f.signer.as_deref(), Some("s1"));
    assert!(codes(report).contains(&"identity_insufficient_level"));
}

#[test]
fn a_phone_slot_is_written_as_version_17_and_only_it() {
    let prepared = prepared_phone();
    assert_eq!(read_envelope(&prepared).unwrap().schema_version, 17);
    assert_eq!(SCHEMA_VERSION, 17);
    let pdf = container::make_sample_pdf("NDA");
    let (k, req) = two_signer_request(&pdf);
    let plain = prepare(&pdf, &req, &k).unwrap();
    assert_eq!(
        read_envelope(&plain).unwrap().schema_version,
        LIVE_SCHEMA_VERSION
    );
}

#[test]
fn a_valid_attestation_fills_a_phone_slot() {
    let prepared = prepared_phone();
    let (key, mut req, nonce) = alice(&prepared);
    // Without the attestation the engine refuses: the slot needs a phone code.
    let err = sign(&prepared, &key, &req).unwrap_err().to_string();
    assert!(
        err.contains("cannot fill its slot") && err.contains("phone"),
        "{err}"
    );
    let attestation = shared_es256().mint_typed(
        PHONE_ATTESTATION_TYP,
        claims(ISSUER, &nonce, serde_json::json!({})),
    );
    req.attestations = vec![attestation.clone()];
    let signed = sign(&prepared, &key, &req).unwrap();
    let env = read_envelope(&signed).unwrap();
    assert_eq!(env.signatures[0].attestations, vec![attestation]);

    let report = verify(&signed, &trust_attesting()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert!(!codes(&report).contains(&"phone_attestation_invalid"));
    let s = &report.signatures[0];
    assert_eq!(s.level, Some(Level::L3));
    let phone = s.basis.iter().find(|b| b.method == Method::Phone).unwrap();
    assert_eq!(phone.issuer, ISSUER);
    assert_eq!(phone.phone_hint.as_deref(), Some(HINT));
    assert_eq!(
        phone.describe(),
        format!("phone ending 42 confirmed by text message, attested by {ISSUER}")
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["signatures"][0]["basis"][1]["method"], "phone");
    assert_eq!(json["signatures"][0]["basis"][1]["phone_hint"], "42");

    // To a verifier that does not trust the issuer to attest phone codes, the slot is not met.
    let report = verify(&signed, &trust()).unwrap();
    assert_not_counted(&report, "not one the verifier trusts");
}

#[test]
fn another_issuer_may_attest_the_phone_code() {
    // The ID token comes from one provider (an account at Google, say); the attestation from the
    // signing service's own, found by `iss` and `kid` in the trust store.
    let prepared = prepared_phone();
    let (key, mut req, nonce) = alice(&prepared);
    req.attestations = vec![attester().mint_typed(
        PHONE_ATTESTATION_TYP,
        claims(ATTESTER, &nonce, serde_json::json!({})),
    )];
    let signed = sign(&prepared, &key, &req).unwrap();
    let report = verify(&signed, &trust_with_attester()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let basis = &report.signatures[0].basis;
    assert_eq!(basis[0].method, Method::Account);
    assert_eq!(basis[1].method, Method::Phone);
    assert_eq!(basis[1].issuer, ATTESTER);
    // Pinned, but its audience is not one the verifier trusts for the attester.
    let mut t = trust_with_attester();
    t.issuers
        .iter_mut()
        .find(|i| i.issuer == ATTESTER)
        .unwrap()
        .audiences
        .clear();
    assert_not_counted(&verify(&signed, &t).unwrap(), "not trusted");
}

/// Alice signs with a valid attestation that a modified signing client swaps for `bad` before
/// her revision is signed.
fn signed_with(bad: impl Fn(&str) -> String) -> Vec<u8> {
    let prepared = prepared_phone();
    let (key, mut req, nonce) = alice(&prepared);
    req.attestations = vec![shared_es256().mint_typed(
        PHONE_ATTESTATION_TYP,
        claims(ISSUER, &nonce, serde_json::json!({})),
    )];
    let swapped = bad(&nonce);
    sign_malicious(&prepared, &key, &req, false, &|env| {
        env.signatures.last_mut().unwrap().attestations = vec![swapped.clone()];
    })
    .unwrap()
}

fn minted(extra: serde_json::Value) -> impl Fn(&str) -> String {
    move |nonce| {
        shared_es256().mint_typed(PHONE_ATTESTATION_TYP, claims(ISSUER, nonce, extra.clone()))
    }
}

#[test]
fn an_attestation_moved_from_another_signature_does_not_count() {
    let signed = signed_with(minted(serde_json::json!({"nonce": "f".repeat(64)})));
    assert_not_counted(
        &verify(&signed, &trust_attesting()).unwrap(),
        "another signature",
    );
}

#[test]
fn an_attestation_for_another_number_does_not_count() {
    let other = commitment_of(b"0123456789abcdef", "+15095550199");
    let signed = signed_with(minted(serde_json::json!({ "phone_commitment": other })));
    assert_not_counted(
        &verify(&signed, &trust_attesting()).unwrap(),
        "another phone number",
    );
    let signed = signed_with(minted(serde_json::json!({ "phone_hint": "99" })));
    assert_not_counted(
        &verify(&signed, &trust_attesting()).unwrap(),
        "last two digits",
    );
}

#[test]
fn a_forged_or_mistyped_attestation_does_not_count() {
    // Signed by a key the trust store does not pin for the issuer.
    let forger = TestIssuer::es256();
    let signed = signed_with(|nonce| {
        forger.mint_typed(
            PHONE_ATTESTATION_TYP,
            claims(ISSUER, nonce, serde_json::json!({})),
        )
    });
    assert_not_counted(
        &verify(&signed, &trust_attesting()).unwrap(),
        "does not verify",
    );
    // An ID token is not an attestation.
    let signed =
        signed_with(|nonce| shared_es256().mint(claims(ISSUER, nonce, serde_json::json!({}))));
    assert_not_counted(&verify(&signed, &trust_attesting()).unwrap(), "type");
}

#[test]
fn an_expired_or_mistimed_attestation_does_not_count() {
    let now = now_unix();
    let signed = signed_with(minted(
        serde_json::json!({"iat": now - 600, "exp": now - 400}),
    ));
    assert_not_counted(&verify(&signed, &trust_attesting()).unwrap(), "expired");
    let signed = signed_with(minted(
        serde_json::json!({"iat": now - 700, "exp": now - 100}),
    ));
    assert_not_counted(
        &verify(&signed, &trust_attesting()).unwrap(),
        "from the ID token",
    );
    let signed = signed_with(minted(serde_json::json!({"exp": now + 3600})));
    assert_not_counted(&verify(&signed, &trust_attesting()).unwrap(), "life");
}

#[test]
fn sign_refuses_an_attestation_made_for_another_signature() {
    let prepared = prepared_phone();
    let (key, mut req, _) = alice(&prepared);
    req.attestations = vec![shared_es256().mint_typed(
        PHONE_ATTESTATION_TYP,
        claims(ISSUER, &"0".repeat(64), serde_json::json!({})),
    )];
    let err = sign(&prepared, &key, &req).unwrap_err().to_string();
    assert!(err.contains("not made for this signature"), "{err}");
    req.attestations = vec!["not a jws".into()];
    assert!(sign(&prepared, &key, &req).is_err());

    // An envelope older than version 17 carries no attestations.
    let pdf = container::make_sample_pdf("NDA");
    let (k, preq) = two_signer_request(&pdf);
    let plain = prepare(&pdf, &preq, &k).unwrap();
    let (key, mut req) = signer_request(EMAIL, &plain, "");
    let nonce = compute_nonce(&key.public_sec1(), &sha256_hex(&plain));
    req.attestations = vec![shared_es256().mint_typed(
        PHONE_ATTESTATION_TYP,
        claims(ISSUER, &nonce, serde_json::json!({})),
    )];
    let err = sign(&plain, &key, &req).unwrap_err().to_string();
    assert!(err.contains("cannot carry attestations"), "{err}");
}

#[test]
fn prepare_refuses_a_phone_slot_without_its_number_and_phone_terms_elsewhere() {
    let pdf = container::make_sample_pdf("Lease");
    let refused = |commitment: Option<String>, hint: Option<&str>, phone: bool| {
        let mut signer = spec("s1", "Alice", EMAIL, 1);
        if phone {
            signer.identity_policy.required_methods = vec![Method::Phone];
        }
        signer.identity_policy.phone_commitment = commitment;
        signer.identity_policy.phone_hint = hint.map(str::to_string);
        let (key, req) = prepare_request(&pdf, vec![signer], vec![], SigningOrder::Sequential);
        prepare(&pdf, &req, &key).unwrap_err().to_string()
    };
    assert!(refused(None, None, true).contains("phone_commitment and phone_hint"));
    assert!(refused(Some(commitment()), None, true).contains("phone_commitment and phone_hint"));
    assert!(refused(Some("abc".into()), Some(HINT), true).contains("phone_commitment"));
    assert!(refused(Some(commitment()), Some("4"), true).contains("phone_hint"));
    assert!(refused(Some(commitment()), Some(HINT), false).contains("does not require"));
}

#[test]
fn a_version_16_document_still_verifies_unchanged() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/v16/2026-12-15-d3749aa");
    let trust =
        TrustStore::from_json(&std::fs::read_to_string(dir.join("trust.json")).unwrap()).unwrap();
    let signed = std::fs::read(dir.join("signed-final.pdf")).unwrap();
    let report = verify(&signed, &trust).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert_eq!(report.envelope.as_ref().unwrap().schema_version, 16);
    assert!(report
        .signatures
        .iter()
        .all(|s| s.basis.iter().all(|b| b.method != Method::Phone)));
}
