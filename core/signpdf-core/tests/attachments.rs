//! Attachment fields (envelope schema version 13): the signer's files are embedded in their own
//! revision, the field's value lists each file's name, type, size and SHA-256, and the verifier
//! requires exactly those files in the revision (`src/attachments.rs`, `spec/envelope-format.md`).

mod common;

use common::*;
use signpdf_core::attachments::{parse_value, AttachmentUpload};
use signpdf_core::pades::{self, EmbeddedFile};
use signpdf_core::workflow::testing::sign_redrawn;
use signpdf_core::{
    container, prepare, read_envelope, sign, verify, FieldType, SigningOrder, VerificationReport,
};

/// A document for one signer with a signature field, a required attachment field `docs` and an
/// optional one `extra`.
fn prepared() -> Vec<u8> {
    let pdf = container::make_sample_pdf("Send us your documents");
    let mut extra = field("extra", "s1", FieldType::Attachment, 0, 320.0);
    extra.required = false;
    let (pk, req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada Lovelace", "ada@example.com", 1)],
        vec![
            sig_field("sig", "s1", 0),
            field("docs", "s1", FieldType::Attachment, 0, 260.0),
            extra,
        ],
        SigningOrder::Sequential,
    );
    prepare(&pdf, &req, &pk).unwrap()
}

fn upload(field_id: &str, name: &str, media_type: &str, data: &[u8]) -> AttachmentUpload {
    AttachmentUpload {
        field_id: field_id.into(),
        name: name.into(),
        media_type: media_type.into(),
        data: data.to_vec(),
    }
}

fn two_files() -> Vec<AttachmentUpload> {
    vec![
        upload(
            "docs",
            "passport.pdf",
            "application/pdf",
            b"%PDF-1.7 passport",
        ),
        upload(
            "docs",
            "Relevé de compte.png",
            "image/png",
            &[0x89, b'P', b'N', b'G', 1, 2, 3],
        ),
    ]
}

fn has_code(report: &VerificationReport, code: &str) -> bool {
    report.findings.iter().any(|f| f.code.as_str() == code)
}

#[test]
fn a_prepared_envelope_is_of_the_current_version() {
    // Attachment fields came with version 13; this build prepares version 14.
    let env = read_envelope(&prepared()).unwrap();
    assert_eq!(env.schema_version, signpdf_core::LIVE_SCHEMA_VERSION);
    const { assert!(signpdf_core::SCHEMA_VERSION >= 13) };
}

#[test]
fn attached_files_are_embedded_listed_and_verified() {
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = two_files();
    let signed = sign(&prepared, &k, &r).unwrap();

    let env = read_envelope(&signed).unwrap();
    let docs = env.fields.iter().find(|f| f.id == "docs").unwrap();
    let listed = parse_value(docs.value.as_deref().unwrap()).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[1].name, "Relevé de compte.png");
    assert_eq!(listed[1].media_type, "image/png");
    assert_eq!(listed[1].size, 7);
    // An optional field without files keeps no value.
    assert_eq!(
        env.fields.iter().find(|f| f.id == "extra").unwrap().value,
        None
    );
    // The files are in the signed bytes, under the engine's names.
    assert_eq!(
        pades::read_attachment(&signed, "signpdf-attachment-docs-1").unwrap(),
        b"%PDF-1.7 passport"
    );

    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let files = &report
        .signatures
        .iter()
        .find(|s| s.signer_id == "s1")
        .unwrap()
        .attachments;
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|f| f.embedded && f.field_id == "docs"));
    assert_eq!(files[0].sha256, listed[0].sha256);
}

#[test]
fn a_required_attachment_field_needs_a_file() {
    let prepared = prepared();
    let (k, r) = signer_request("ada@example.com", &prepared, "");
    let err = sign(&prepared, &k, &r).unwrap_err().to_string();
    assert!(err.contains("required field docs"), "{err}");
}

#[test]
fn wrong_uploads_are_refused_at_signing() {
    let prepared = prepared();
    let refused = |attachments: Vec<AttachmentUpload>, values: Vec<(String, String)>| {
        let (k, mut r) = signer_request("ada@example.com", &prepared, "");
        r.attachments = attachments;
        r.field_values = values;
        sign(&prepared, &k, &r).unwrap_err().to_string()
    };
    let ok = || two_files();
    // A value typed into an attachment field.
    let e = refused(ok(), vec![("docs".into(), "a.pdf".into())]);
    assert!(e.contains("takes files"), "{e}");
    // A file for a field that is not an attachment field, or an unknown one.
    let e = refused(
        vec![upload("sig", "a.pdf", "application/pdf", b"x")],
        vec![],
    );
    assert!(e.contains("not an attachment field"), "{e}");
    let e = refused(
        vec![upload("nope", "a.pdf", "application/pdf", b"x")],
        vec![],
    );
    assert!(e.contains("unknown field"), "{e}");
    // Malformed entries.
    for (name, media_type, data) in [
        ("../a.pdf", "application/pdf", &b"x"[..]),
        ("", "application/pdf", &b"x"[..]),
        ("a.pdf", "PDF", &b"x"[..]),
        ("a.pdf", "application/pdf", &b""[..]),
    ] {
        let e = refused(vec![upload("docs", name, media_type, data)], vec![]);
        assert!(e.contains("field docs"), "{name} {media_type}: {e}");
    }
    let many = vec![upload("docs", "a.pdf", "application/pdf", b"x"); 11];
    let e = refused(many, vec![]);
    assert!(e.contains("at most 10 files"), "{e}");
}

#[test]
fn a_file_named_like_the_envelope_is_only_a_file() {
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = vec![upload(
        "docs",
        "signpdf-envelope.json",
        "application/json",
        b"{\"schema_version\": 99}",
    )];
    let signed = sign(&prepared, &k, &r).unwrap();
    assert_eq!(
        read_envelope(&signed).unwrap().schema_version,
        signpdf_core::LIVE_SCHEMA_VERSION
    );
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
}

/// `prepared` signed by Ada with `two_files`, the signing options changed by `redraw`: a
/// modified signing client.
fn signed_redrawn(
    redraw: &dyn Fn(&mut signpdf_core::pades::SignOptions<'_>),
) -> VerificationReport {
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = two_files();
    let signed = sign_redrawn(&prepared, &k, &r, redraw).unwrap();
    verify(&signed, &trust()).unwrap()
}

#[test]
fn a_changed_file_is_found() {
    let report = signed_redrawn(&|o| o.files[0].data = b"%PDF-1.7 forged".to_vec());
    assert!(!report.valid);
    assert!(
        has_code(&report, "attachment_mismatch"),
        "{:?}",
        report.findings
    );
    let files = &report
        .signatures
        .iter()
        .find(|s| s.signer_id == "s1")
        .unwrap()
        .attachments;
    assert!(!files[0].embedded && files[1].embedded);
}

#[test]
fn a_changed_type_is_found() {
    let report = signed_redrawn(&|o| o.files[1].mime = "image/jpeg".into());
    assert!(!report.valid);
    assert!(
        has_code(&report, "attachment_mismatch"),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_missing_file_is_found() {
    let report = signed_redrawn(&|o| {
        o.files.pop();
        o.file_labels.pop();
    });
    assert!(!report.valid);
    assert!(
        has_code(&report, "attachment_mismatch"),
        "{:?}",
        report.findings
    );
}

#[test]
fn an_extra_file_is_found() {
    let extra = EmbeddedFile {
        name: "invoice.pdf".into(),
        data: b"%PDF-1.7 something else".to_vec(),
        mime: "application/pdf".into(),
        relationship: "Supplement".into(),
        description: "".into(),
    };
    let report = signed_redrawn(&|o| {
        o.files.push(extra.clone());
        o.file_labels.push("invoice.pdf".into());
    });
    assert!(!report.valid);
    assert!(
        has_code(&report, "unexpected_attachment"),
        "{:?}",
        report.findings
    );
    // A second envelope is an extra file too.
    let report = signed_redrawn(&|o| {
        // The same envelope again, so that it still reads: only the copy is in question.
        let second = o.embed.clone().unwrap();
        o.files.push(second);
        o.file_labels.push("signpdf-envelope.json".into());
    });
    assert!(!report.valid);
    assert!(
        has_code(&report, "unexpected_attachment"),
        "{:?}",
        report.findings
    );
}

/// The catalog's attachment tree of `pdf`: (key, the `/F` and `/UF` of the file specification
/// it names), decoded.
fn listed(pdf: &[u8]) -> Vec<(String, String, String)> {
    use lopdf::{decode_text_string, Document, Object};
    let doc = Document::load_mem(pdf).unwrap();
    let text = |o: &Object| decode_text_string(o).unwrap();
    let Ok(names) = doc.catalog().unwrap().get(b"Names") else {
        return Vec::new();
    };
    let tree = names.as_dict().unwrap().get(b"EmbeddedFiles").unwrap();
    let pairs = tree
        .as_dict()
        .unwrap()
        .get(b"Names")
        .unwrap()
        .as_array()
        .unwrap();
    pairs
        .chunks(2)
        .map(|p| {
            let spec = doc.get_dictionary(p[1].as_reference().unwrap()).unwrap();
            (
                text(&p[0]),
                text(spec.get(b"F").unwrap()),
                text(spec.get(b"UF").unwrap()),
            )
        })
        .collect()
}

#[test]
fn viewers_list_the_files_under_their_own_names() {
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = two_files();
    // Two files of one name: the second is numbered before its extension.
    r.attachments.push(upload(
        "extra",
        "passport.pdf",
        "application/pdf",
        b"%PDF-1.7 another passport",
    ));
    let signed = sign(&prepared, &k, &r).unwrap();
    // Set SIGNPDF_DUMP_LISTED to a path to open the result in a viewer.
    if let Ok(path) = std::env::var("SIGNPDF_DUMP_LISTED") {
        std::fs::write(path, &signed).unwrap();
    }
    let mut tree = listed(&signed);
    tree.sort();
    assert_eq!(
        tree,
        vec![
            (
                "Relevé de compte.png".to_string(),
                "signpdf-attachment-docs-2".to_string(),
                "Relevé de compte.png".to_string()
            ),
            (
                "passport (2).pdf".to_string(),
                "signpdf-attachment-extra-1".to_string(),
                "passport (2).pdf".to_string()
            ),
            (
                "passport.pdf".to_string(),
                "signpdf-attachment-docs-1".to_string(),
                "passport.pdf".to_string()
            ),
        ]
    );
    // The envelope is never listed, and the verifier finds the engine's own names.
    assert!(tree.iter().all(|(_, f, _)| f != "signpdf-envelope.json"));
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.findings);
    let files = &report
        .signatures
        .iter()
        .find(|s| s.signer_id == "s1")
        .unwrap()
        .attachments;
    assert_eq!(files.len(), 3);
    assert!(files.iter().all(|f| f.embedded));
}

#[test]
fn a_revision_that_does_not_list_its_files_still_verifies() {
    // As the engine wrote them before December 2026: the catalog untouched, /UF equal to /F.
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = two_files();
    let signed = sign_redrawn(&prepared, &k, &r, &|o| o.file_labels.clear()).unwrap();
    assert!(listed(&signed).is_empty());
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.findings);
}

#[test]
fn a_file_listed_under_another_name_is_found() {
    let report = signed_redrawn(&|o| o.file_labels[0] = "invoice.pdf".into());
    assert!(!report.valid);
    assert!(
        has_code(&report, "attachment_mismatch"),
        "{:?}",
        report.findings
    );
    let files = &report
        .signatures
        .iter()
        .find(|s| s.signer_id == "s1")
        .unwrap()
        .attachments;
    assert!(!files[0].embedded && files[1].embedded);
}

#[test]
fn a_file_listed_under_a_later_number_is_found() {
    // "passport (7).pdf" has the form of a numbered name, but "passport.pdf" was free.
    let report = signed_redrawn(&|o| o.file_labels[0] = "passport (7).pdf".into());
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.text.contains("first free names")),
        "{:?}",
        report.findings
    );
}

#[test]
fn listing_the_envelope_is_found() {
    // The signer's files listed, and the envelope's file specification beside them.
    let prepared = prepared();
    let (k, mut r) = signer_request("ada@example.com", &prepared, "");
    r.attachments = two_files();
    let signed = sign_redrawn(&prepared, &k, &r, &|o| {
        let envelope = o.embed.take().unwrap();
        o.files.insert(0, envelope);
        o.file_labels.insert(0, "terms.json".into());
    })
    .unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(!report.valid);
    assert!(
        has_code(&report, "unexpected_attachment"),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_signer_without_attachment_fields_embeds_nothing_else() {
    let pdf = container::make_sample_pdf("No attachments here");
    let (pk, req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada Lovelace", "ada@example.com", 1)],
        vec![sig_field("sig", "s1", 0)],
        SigningOrder::Sequential,
    );
    let prepared = prepare(&pdf, &req, &pk).unwrap();
    let (k, r) = signer_request("ada@example.com", &prepared, "");
    let extra = EmbeddedFile {
        name: "signpdf-attachment-sig-1".into(),
        data: b"hidden".to_vec(),
        mime: "text/plain".into(),
        relationship: "Supplement".into(),
        description: "".into(),
    };
    let signed = sign_redrawn(&prepared, &k, &r, &|o| o.files.push(extra.clone())).unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(!report.valid);
    assert!(
        has_code(&report, "unexpected_attachment"),
        "{:?}",
        report.findings
    );
    // Listed in the catalog too: still refused.
    let signed = sign_redrawn(&prepared, &k, &r, &|o| {
        o.files.push(extra.clone());
        o.file_labels.push("notes.txt".into());
    })
    .unwrap();
    assert_eq!(listed(&signed).len(), 1);
    let report = verify(&signed, &trust()).unwrap();
    assert!(!report.valid);
    assert!(
        has_code(&report, "unexpected_attachment"),
        "{:?}",
        report.findings
    );
}
