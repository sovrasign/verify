//! Test anchors (Run 69): a signing service's sandbox signs with its own identity provider, which
//! trust stores mark `"test": true`. A signature from it is a test signature: the report says so
//! first (`test`, finding `test_document`) and the document is never valid, however sound its
//! cryptography; `integrity_ok` still tells whether it is intact.

mod common;

use common::*;
use signpdf_core::{container, prepare, sign, verify, TrustStore, VerificationReport};

fn completed() -> Vec<u8> {
    let pdf = container::make_sample_pdf("Test anchor");
    let (key, req) = two_signer_request(&pdf);
    let prepared = prepare(&pdf, &req, &key).unwrap();
    let (k, r) = signer_request("alice@example.com", &prepared, "");
    let after_alice = sign(&prepared, &k, &r).unwrap();
    let (k, r) = signer_request("bob@example.com", &after_alice, "");
    sign(&after_alice, &k, &r).unwrap()
}

fn test_trust() -> TrustStore {
    let mut t = trust();
    t.set_issuer_test(ISSUER, true).unwrap();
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

#[test]
fn a_live_anchor_is_valid_and_says_nothing_about_tests() {
    let report = verify(&completed(), &trust()).unwrap();
    assert!(report.valid && !report.test, "{:?}", report.messages);
    assert!(report.signatures.iter().all(|s| !s.test));
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("test").is_none());
    assert!(json["signatures"][0].get("test").is_none());
}

#[test]
fn a_test_anchor_makes_an_intact_document_a_test_document_never_valid() {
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

#[test]
fn a_test_anchor_counts_even_when_its_keys_are_not_trusted() {
    // A store that marks the test provider but pins none of its keys: still a test document.
    let mut t = TrustStore::empty();
    t.add_audience(ISSUER, AUDIENCE);
    t.set_issuer_test(ISSUER, true).unwrap();
    let report = verify(&completed(), &t).unwrap();
    assert_test(&report);
    assert!(!report.identities_trusted);
}

#[test]
fn the_flag_survives_json_and_merging_and_only_merges_on() {
    let json = serde_json::to_string(&test_trust()).unwrap();
    let back: TrustStore = serde_json::from_str(&json).unwrap();
    assert!(back.is_test_issuer(ISSUER));
    assert!(back.is_test_issuer(&format!("{ISSUER}/")));
    assert!(!back.is_test_issuer("https://other.test"));

    // A live store merged with a test one: the test mark wins.
    let mut live = trust();
    assert!(!live.is_test_issuer(ISSUER));
    live.merge(&back);
    assert!(live.is_test_issuer(ISSUER));
    // A test store merged with a live one stays marked.
    let mut marked = test_trust();
    marked.merge(&trust());
    assert!(marked.is_test_issuer(ISSUER));

    // Unmarked stores serialize without the field (older readers see what they saw before).
    let plain = serde_json::to_value(trust()).unwrap();
    assert!(plain["issuers"][0].get("test").is_none());
    assert!(trust()
        .set_issuer_test("https://absent.test", true)
        .is_err());
}
