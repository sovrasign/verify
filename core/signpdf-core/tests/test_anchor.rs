//! Test documents (Run 69). Two signs make a document a test one, and either alone is enough:
//!
//! * a **test issuer**: a signing service's test environment signs with its own identity
//!   provider, which trust stores list in `test_issuers`, apart from `issuers`;
//! * the **test stamp**: `prepare` with `test: true` writes an envelope of schema version 15 that
//!   says so and draws "TEST - not a legal signature" on every page.
//!
//! The report says so first (`test`, finding `test_document`) and the document is never valid,
//! however sound its cryptography; `integrity_ok` still tells whether it is intact.

mod common;

use common::*;
use signpdf_core::{
    container, pades, prepare, schema, sign, verify, TrustStore, VerificationReport,
};

fn completed_with(test: bool) -> Vec<u8> {
    let pdf = container::make_sample_pdf("Test anchor");
    let (key, mut req) = two_signer_request(&pdf);
    req.test = test;
    let prepared = prepare(&pdf, &req, &key).unwrap();
    let (k, r) = signer_request("alice@example.com", &prepared, "");
    let after_alice = sign(&prepared, &k, &r).unwrap();
    let (k, r) = signer_request("bob@example.com", &after_alice, "");
    sign(&after_alice, &k, &r).unwrap()
}

fn completed() -> Vec<u8> {
    completed_with(false)
}

/// The live store, with the issuer also listed as a test issuer.
fn test_trust() -> TrustStore {
    let mut t = trust();
    t.add_test_issuer(ISSUER, "Sandbox");
    t
}

fn assert_test(report: &VerificationReport) {
    assert!(report.test, "{:?}", report.messages);
    assert!(!report.valid);
    assert!(report.findings.iter().any(|f| f.code == "test_document"));
    assert!(report
        .messages
        .iter()
        .any(|m| m.starts_with("TEST DOCUMENT")));
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

#[test]
fn a_live_document_is_valid_and_says_nothing_about_tests() {
    let report = verify(&completed(), &trust()).unwrap();
    assert!(report.valid && !report.test, "{:?}", report.messages);
    assert!(report.signatures.iter().all(|s| !s.test));
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("test").is_none());
    assert!(json["signatures"][0].get("test").is_none());
    assert!(json["envelope"].get("test").is_none());
}

#[test]
fn a_test_issuer_makes_an_intact_document_a_test_document_never_valid() {
    let report = verify(&completed(), &test_trust()).unwrap();
    assert_test(&report);
    // The cryptography still holds and is reported as such.
    assert!(
        report.integrity_ok && report.identities_trusted,
        "{:?}",
        report.messages
    );
    assert!(report.signatures.iter().all(|s| s.test));
    assert!(report.preparer.as_ref().unwrap().test);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["test"], true);
    assert_eq!(json["signatures"][1]["test"], true);
}

/// The security property of keeping test issuers apart: a store that lists the issuer only in
/// `test_issuers` (its keys pinned nowhere in `issuers`) never makes the document valid. A
/// verifier that does not know `test_issuers` reads the same store as one that trusts nothing for
/// this issuer, so it cannot show a test document as validly signed either.
#[test]
fn an_issuer_listed_only_in_test_issuers_never_yields_valid() {
    let mut t = TrustStore::empty();
    t.add_test_issuer(ISSUER, "Sandbox");
    assert!(t.issuers.is_empty());
    let report = verify(&completed(), &t).unwrap();
    assert_test(&report);
    assert!(!report.identities_trusted);

    // What an older verifier sees: the same JSON without the list it does not know.
    let mut json = serde_json::to_value(&t).unwrap();
    assert!(json["test_issuers"].is_array());
    json.as_object_mut().unwrap().remove("test_issuers");
    let old_view: TrustStore = serde_json::from_value(json).unwrap();
    let report = verify(&completed(), &old_view).unwrap();
    assert!(!report.valid && !report.identities_trusted);
}

#[test]
fn test_issuers_survive_json_and_merging() {
    let json = serde_json::to_string(&test_trust()).unwrap();
    let back: TrustStore = serde_json::from_str(&json).unwrap();
    assert!(back.is_test_issuer(ISSUER));
    assert!(back.is_test_issuer(&format!("{ISSUER}/")));
    assert!(!back.is_test_issuer("https://other.test"));

    // A live store merged with a test one: the test listing carries over, once.
    let mut live = trust();
    assert!(!live.is_test_issuer(ISSUER));
    live.merge(&back);
    live.merge(&back);
    assert!(live.is_test_issuer(ISSUER));
    assert_eq!(live.test_issuers.len(), 1);

    // A store with no test issuers serializes without the list (older readers see what they
    // saw before), and no issuer entry carries a test mark.
    let plain = serde_json::to_value(trust()).unwrap();
    assert!(plain.get("test_issuers").is_none());
    assert!(plain["issuers"][0].get("test").is_none());
}

#[test]
fn a_test_document_carries_the_stamp_on_every_page_and_is_never_valid() {
    let pdf = completed_with(true);
    let pages = pades::page_geometry(&pdf).unwrap().len();
    let name = format!("/Name /{}", pades::TEST_STAMP_NAME);
    assert_eq!(count(&pdf, name.as_bytes()), pages);
    assert!(count(&pdf, pades::TEST_STAMP_TEXT.as_bytes()) >= pages);

    // Trusted, live issuer: the stamp alone makes it a test document.
    let report = verify(&pdf, &trust()).unwrap();
    assert_test(&report);
    assert!(
        report.integrity_ok && report.identities_trusted,
        "{:?}",
        report.messages
    );
    assert!(report.preparer.as_ref().unwrap().test);
    assert!(!report
        .findings
        .iter()
        .any(|f| f.code == "test_stamp_mismatch"));
    let env = report.envelope.as_ref().unwrap();
    assert!(env.test);
    assert_eq!(env.schema_version, 15);

    // Both signs at once: still one test document.
    let report = verify(&pdf, &test_trust()).unwrap();
    assert_test(&report);
}

#[test]
fn a_live_document_stays_version_14_and_only_a_test_document_is_15() {
    let report = verify(&completed(), &trust()).unwrap();
    let env = report.envelope.as_ref().unwrap();
    // A live document is written exactly as before test documents existed: version 14, no
    // `test`, so verifiers of version 14 still read it. A test one is 15, which they refuse.
    assert_eq!(env.schema_version, 14);
    assert_eq!(env.schema_version, signpdf_core::LIVE_SCHEMA_VERSION);
    assert!(!env.test);
    let encoded = schema::encode_envelope(env).unwrap();
    assert!(!String::from_utf8(encoded).unwrap().contains("\"test\""));
    let report = verify(&completed_with(true), &trust()).unwrap();
    assert_eq!(
        report.envelope.unwrap().schema_version,
        signpdf_core::TEST_SCHEMA_VERSION
    );
}

#[test]
fn only_version_15_and_later_can_say_test() {
    let report = verify(&completed_with(true), &trust()).unwrap();
    let mut env = report.envelope.unwrap();
    let mut json = serde_json::to_value(&env).unwrap();
    json["schema_version"] = 14.into();
    let err = schema::decode_envelope(&serde_json::to_vec(&json).unwrap()).unwrap_err();
    assert!(err.to_string().contains("'test'"), "{err}");

    env.schema_version = 14;
    assert!(schema::encode_envelope(&env).is_err());
}
