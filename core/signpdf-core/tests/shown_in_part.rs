//! What the page shows only in part: a letter drawn as `?` and a caption cut beside its mark. The
//! verifier and the certificate of completion say so for every schema version, and no verdict
//! changes.

mod common;

use common::*;
use signpdf_core::{
    completion_certificate, container, prepare, sign, verify, Field, FieldType, SigningOrder,
    TrustStore, VerificationReport,
};

const REPLACED: &str = "Characters that could not be drawn on this certificate";

/// A document whose only signer, who signs as `email`, answers `fields` with `values`.
fn signed(email: &str, fields: Vec<Field>, values: &[(&str, &str)]) -> Vec<u8> {
    let pdf = container::make_sample_pdf("Order");
    let mut all = vec![sig_field("sig", "s1", 0)];
    all.extend(fields);
    let (pk, req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada Lovelace", email, 1)],
        all,
        SigningOrder::Sequential,
    );
    let prepared = prepare(&pdf, &req, &pk).unwrap();
    let (key, mut req) = signer_request(email, &prepared, "s1");
    req.field_values = values
        .iter()
        .map(|(id, v)| (id.to_string(), v.to_string()))
        .collect();
    sign(&prepared, &key, &req).unwrap()
}

/// The texts of the findings with `code`, each about signer `s1`.
fn notes(report: &VerificationReport, code: &str) -> Vec<String> {
    assert!(report.valid, "{:?}", report.messages);
    let found = report.findings.iter().filter(|f| f.code == code);
    found
        .map(|f| {
            assert_eq!(f.signer.as_deref(), Some("s1"));
            assert_eq!(f.revision, Some(1));
            f.text.clone()
        })
        .collect()
}

/// Whether the certificate says that it shows `?` in place of letters.
fn certificate_says_so(pdf: &[u8], trust: &TrustStore) -> bool {
    let certificate = completion_certificate(pdf, trust).unwrap();
    String::from_utf8_lossy(&certificate).contains(REPLACED)
}

fn note() -> Field {
    let mut f = field("note", "s1", FieldType::Text, 0, 300.0);
    f.rect.w = 300.0;
    f
}

fn tick(width: f64, caption: &str) -> Field {
    let mut f = checkbox("tick", "s1", 360.0, caption);
    (f.rect.w, f.rect.h) = (width, 18.0);
    f
}

#[test]
fn a_letter_shown_as_a_question_mark_is_a_warning() {
    for (value, lacks) in [
        ("Zoë paid 5 € – “thanks”", false),
        ("Really?", false),
        ("Łukasz", true),
        ("骨", true),
    ] {
        let pdf = signed("ada@example.com", vec![note()], &[("note", value)]);
        let report = verify(&pdf, &trust()).unwrap();
        let found = notes(&report, "letters_not_shown");
        assert_eq!(found.len(), usize::from(lacks), "{value}: {found:?}");
        assert!(found.iter().all(|t| t.contains("field note")), "{found:?}");
        // The warning does not repeat the text.
        assert!(found.iter().all(|t| !t.contains(value)), "{found:?}");
        assert_eq!(certificate_says_so(&pdf, &trust()), lacks, "{value}");
    }
}

#[test]
fn a_caption_is_checked_like_any_text() {
    let long = "I have read the terms of the order and the privacy notice";
    for (width, caption, cut, lacks) in [
        (400.0, long, false, false),
        (80.0, long, true, false),
        (400.0, "Zgadzam się", false, true),
    ] {
        for answer in ["true", "false"] {
            let mut f = tick(width, caption);
            f.required = false;
            let pdf = signed("ada@example.com", vec![f], &[("tick", answer)]);
            let report = verify(&pdf, &trust()).unwrap();
            let found = notes(&report, "value_not_shown_whole");
            assert_eq!(found.len(), usize::from(cut), "{caption}: {found:?}");
            assert!(found.iter().all(|t| t.contains("full caption")));
            let letters = notes(&report, "letters_not_shown");
            assert_eq!(letters.len(), usize::from(lacks), "{caption}: {letters:?}");
        }
    }
}

#[test]
fn an_address_with_such_a_letter_is_said_of_the_signature_box() {
    let pdf = signed("łukasz@example.com", vec![], &[]);
    let found = notes(&verify(&pdf, &trust()).unwrap(), "letters_not_shown");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("signature box"), "{found:?}");
    assert!(!found[0].contains("łukasz"), "{found:?}");
    assert!(certificate_says_so(&pdf, &trust()));
}

/// Made by a build of early December 2026 (schema 14), which said nothing: `signpdf prepare` and
/// `signpdf sign --set "note=Łukasz, 骨" --set tick=true`, the checkbox 80 points wide.
#[test]
fn a_document_signed_before_keeps_its_verdict_and_gets_the_warnings() {
    let pdf = include_bytes!("fixtures/shown_in_part_v14.pdf");
    let trust = TrustStore::insecure_dev();
    let report = verify(pdf, &trust).unwrap();
    assert_eq!(report.envelope.as_ref().unwrap().schema_version, 14);
    assert!(report.complete && report.integrity_ok);
    let cut = notes(&report, "value_not_shown_whole");
    assert_eq!(cut.len(), 1, "{cut:?}");
    assert!(cut[0].contains("tick"), "{cut:?}");
    let letters = notes(&report, "letters_not_shown");
    assert_eq!(letters.len(), 1, "{letters:?}");
    assert!(letters[0].contains("note"), "{letters:?}");
    assert!(certificate_says_so(pdf, &trust));
}
