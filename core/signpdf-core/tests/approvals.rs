//! Approvals and groups (envelope schema 19): a slot that approves is completed by an approval and
//! never by a signature, a slot for a group by exactly one of its listed addresses, and neither can
//! be changed after the document is prepared.

mod common;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use common::*;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey;
use signpdf_core::crypto::{sha256_hex, KeyPair};
use signpdf_core::oidc::testing::{shared_es256, TestIssuer};
use signpdf_core::oidc::{SubjectPin, MAX_ALLOWED_EMAILS};
use signpdf_core::opening::*;
use signpdf_core::schema::{decode_envelope, encode_envelope, APPROVAL_FROM};
use signpdf_core::timestamp::testing::TestTsa;
use signpdf_core::workflow::testing::{
    prepare_malicious, reseal_last_audit_entry, sign_malicious, sign_malicious_redrawn,
    sign_redrawn,
};
use signpdf_core::workflow::{
    embed_signature_timestamp, read_envelope, signature_timestamp_digest, SignRequest, SignerSpec,
    MAX_GROUP_NAME_CHARS,
};
use signpdf_core::{
    add_document_timestamp, completion_certificate, container, prepare, sign, verify, AuditAction,
    Envelope, Field, FieldType, IdentityPolicy, Jwk, KeyWindow, Level, Method, PinnedKey,
    RecordKind, Rect, Severity, SignatureDrawing, SignerStatus, SigningOrder, SlotAction,
    TimestampPolicy, TrustedAttestor, VerificationReport, LIVE_SCHEMA_VERSION,
};

const ALICE: &str = "alice@example.test";
const CAROL: &str = "carol@example.test";
const DAN: &str = "dan@example.test";
const EVE: &str = "eve@example.test";

fn approver(id: &str, name: &str, email: &str, order: u32) -> SignerSpec {
    SignerSpec {
        action: SlotAction::Approve,
        role: "Approver".into(),
        ..spec(id, name, email, order)
    }
}

fn list(emails: &[&str]) -> IdentityPolicy {
    IdentityPolicy {
        required_email: None,
        allowed_emails: Some(emails.iter().map(|e| e.to_string()).collect()),
        ..consumer_policy("")
    }
}

/// A group's slot: any one of `emails`.
fn group(id: &str, name: &str, emails: &[&str], order: u32) -> SignerSpec {
    SignerSpec {
        handle: String::new(),
        identity_policy: list(emails),
        ..spec(id, name, "", order)
    }
}

fn source() -> Vec<u8> {
    container::make_sample_pdf("Purchase order")
}

fn try_prepare(signers: Vec<SignerSpec>, fields: Vec<Field>) -> signpdf_core::Result<Vec<u8>> {
    let pdf = source();
    let (key, req) = prepare_request(&pdf, signers, fields, SigningOrder::Sequential);
    prepare(&pdf, &req, &key)
}

/// Carol approves (`a1`), then Alice signs (`s1`).
fn carol_then_alice() -> Vec<SignerSpec> {
    vec![
        approver("a1", "Carol", CAROL, 1),
        spec("s1", "Alice", ALICE, 2),
    ]
}

fn approval_first() -> Vec<u8> {
    try_prepare(carol_then_alice(), vec![sig_field("f1", "s1", 0)]).unwrap()
}

/// The finance team's slot (`g1`, Carol or Dan) with `policy`, and Alice's.
fn finance_with(policy: IdentityPolicy) -> Vec<SignerSpec> {
    vec![
        SignerSpec {
            identity_policy: policy,
            ..group("g1", "Finance team", &[], 1)
        },
        spec("s1", "Alice", ALICE, 2),
    ]
}

fn finance() -> Vec<u8> {
    try_prepare(
        finance_with(list(&[CAROL, DAN])),
        vec![sig_field("f1", "g1", 0), sig_field("f2", "s1", 0)],
    )
    .unwrap()
}

fn approve(email: &str, pdf: &[u8]) -> (KeyPair, SignRequest) {
    let (key, mut req) = signer_request(email, pdf, "");
    req.approve = true;
    (key, req)
}

fn approved(pdf: &[u8], email: &str) -> Vec<u8> {
    let (key, req) = approve(email, pdf);
    sign(pdf, &key, &req).unwrap()
}

fn signed(pdf: &[u8], email: &str) -> Vec<u8> {
    let (key, req) = signer_request(email, pdf, "");
    sign(pdf, &key, &req).unwrap()
}

fn check(pdf: &[u8]) -> VerificationReport {
    verify(pdf, &trust()).unwrap()
}

fn codes(report: &VerificationReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.code.as_str()).collect()
}

/// The document does not verify, and the report says why with `code`.
#[track_caller]
fn assert_caught(report: &VerificationReport, code: &str) {
    assert!(!report.valid, "accepted; expected {code}");
    assert!(codes(report).contains(&code), "{:?}", report.findings);
}

/// Refused, with a message that ends with its code in brackets.
#[track_caller]
fn assert_refused<T>(result: signpdf_core::Result<T>, code: &str) {
    match result {
        Ok(_) => panic!("accepted; expected {code}"),
        Err(e) => assert!(e.to_string().ends_with(&format!("({code})")), "{e}"),
    }
}

/// Whether the PDF holds a signature dictionary with this reason, in plain ASCII.
fn has_reason(pdf: &[u8], reason: &str) -> bool {
    lopdf::Document::load_mem(pdf)
        .unwrap()
        .objects
        .values()
        .filter_map(|o| o.as_dict().ok())
        .filter(|d| d.has(b"ByteRange"))
        .filter_map(|d| d.get(b"Reason").and_then(|r| r.as_str()).ok())
        .any(|r| r == reason.as_bytes())
}

/// The text a PDF draws in its content and appearance streams, one string a line.
fn drawn_text(pdf: &[u8]) -> String {
    let doc = lopdf::Document::load_mem(pdf).unwrap();
    let mut out = String::new();
    for object in doc.objects.values() {
        let Ok(s) = object.as_stream() else { continue };
        let data = s
            .decompressed_content()
            .unwrap_or_else(|_| s.content.clone());
        let Ok(content) = lopdf::content::Content::decode(&data) else {
            continue;
        };
        for op in content.operations.iter().filter(|o| o.operator == "Tj") {
            if let Some(Ok(t)) = op.operands.first().map(|t| t.as_str()) {
                out.extend(t.iter().map(|b| *b as char));
                out.push('\n');
            }
        }
    }
    out
}

/// What a modified client does to pass its action off as `kind`: the record, its slot, and its own
/// audit entry, sealed again with its key.
fn relabel(env: &mut Envelope, kind: RecordKind, key: &KeyPair) {
    let rec = env.signatures.last_mut().unwrap();
    let was = rec.kind.as_str();
    rec.kind = kind;
    let id = rec.signer_id.clone();
    let slot = env.signers.iter_mut().find(|s| s.id == id).unwrap();
    slot.status = kind.slot_status();
    let entry = env.audit_log.last_mut().unwrap();
    entry.action = kind.audit_action();
    entry.details = entry.details.replace(was, kind.as_str());
    reseal_last_audit_entry(env, key);
}

/// Move the last record from slot `from` to slot `to`, with the key and status that go with it.
fn move_record(env: &mut Envelope, from: usize, to: usize) {
    let done = env.signers[from].clone();
    env.signers[from].status = SignerStatus::Pending;
    env.signers[from].public_key = None;
    env.signers[from].fingerprint = None;
    env.signers[to].status = done.status;
    env.signers[to].public_key = done.public_key;
    env.signers[to].fingerprint = done.fingerprint;
    env.signatures.last_mut().unwrap().signer_id = env.signers[to].id.clone();
}

// ---- approvals ----------------------------------------------------------------------------------

/// Seal the last record and its audit entry again after a test changed them, with the sentence the
/// engine writes for them: nothing is left that contradicts the record but what the test is about.
fn reseal(env: &mut Envelope, key: &KeyPair) {
    let binding = |r: &signpdf_core::SignatureRecord| match &r.binding {
        None => BINDING_DOCUMENT.to_string(),
        Some(b) => format!("{}:{}", b.mode, sha256_hex(b.manifest.as_bytes())),
    };
    let id = env.envelope_id.clone();
    let r = env.signatures.last_mut().unwrap();
    let payload = format!(
        "signpdf-pades-rec-v3|{id}|{}|{}|{}|{}|{}|{}|{}|{}",
        r.kind.as_str(),
        r.signer_id,
        r.fingerprint,
        r.revision,
        r.doc_digest,
        r.signed_prefix_len,
        r.signed_at,
        binding(r)
    );
    r.signature = key.sign(payload.as_bytes());
    let entry = env.audit_log.last_mut().unwrap();
    entry.actor_name = r.idp_email.clone();
    entry.details = format!(
        "{} {} (revision {}); verified as {} via {}{}",
        r.idp_email,
        r.kind.as_str(),
        r.revision,
        r.idp_email,
        r.idp_issuer,
        match r.binding {
            Some(_) => "; confirmed at opening",
            None => "",
        }
    );
    reseal_last_audit_entry(env, key);
}

#[test]
fn an_approval_completes_its_slot_and_is_never_called_a_signature() {
    let prepared = approval_first();
    assert_eq!(APPROVAL_FROM, 19);
    assert_eq!(read_envelope(&prepared).unwrap().schema_version, 19);
    let half = approved(&prepared, CAROL);
    let report = check(&half);
    assert!(report.valid && !report.complete, "{:?}", report.messages);
    let done = signed(&half, ALICE);
    let report = check(&done);
    assert!(report.valid && report.complete, "{:?}", report.messages);

    let kinds: Vec<_> = report.signatures.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["approved", "signed"]);
    let env = report.envelope.as_ref().unwrap();
    assert_eq!(env.signers[0].status, SignerStatus::Approved);
    assert_eq!(env.signers[1].status, SignerStatus::Signed);
    assert_eq!(env.signatures[0].kind, RecordKind::Approved);
    let entry = env
        .audit_log
        .iter()
        .find(|e| e.action == AuditAction::Approved)
        .unwrap();
    assert!(
        entry
            .details
            .contains(" approved (revision 0); verified as"),
        "{}",
        entry.details
    );
    assert!(!entry.details.contains("signed"), "{}", entry.details);
    // Other PDF software calls every such revision a signature: its reason says what it is.
    assert!(has_reason(&half, "Approved"));
}

/// The preparer's sealed entry counts signers and approvers apart, and reads as before without one.
#[test]
fn the_preparers_entry_counts_approvers_apart() {
    let prepared = |pdf: &[u8]| read_envelope(pdf).unwrap().audit_log[0].details.clone();
    let mixed = prepared(&approval_first());
    assert!(
        mixed.contains("for 1 signer(s) and 1 approver(s);"),
        "{mixed}"
    );
    let group = prepared(&finance());
    assert!(
        group.contains(" signer(s);") && !group.contains("approver"),
        "{group}"
    );
}

#[test]
fn the_certificate_says_approved_by() {
    let half = approved(&approval_first(), CAROL);
    let text = drawn_text(&completion_certificate(&half, &trust()).unwrap());
    assert!(
        text.contains("signatures or approvals outstanding"),
        "{text}"
    );
    let done = signed(&half, ALICE);
    let text = drawn_text(&completion_certificate(&done, &trust()).unwrap());
    for want in [
        "Signers and approvers",
        "every signer signed and every approver approved",
        "Asked to approve, not to sign",
        "approved: VALID - carol@example.test",
        "signed: VALID - alice@example.test",
    ] {
        assert!(text.contains(want), "no '{want}' in:\n{text}");
    }
    assert!(!text.contains("signed: VALID - carol"), "{text}");
}

/// The certificate's words about time: an approval by its device clock and local time is an
/// approver's, and the summary names both kinds once the document holds an approval. A document
/// without one keeps its words.
#[test]
fn the_certificate_names_approvals_beside_the_times() {
    let at_nine = |mut req: SignRequest| {
        req.utc_offset_minutes = Some(9 * 60);
        req
    };
    let text_of = |pdf: &[u8], trust: &signpdf_core::TrustStore| {
        drawn_text(&completion_certificate(pdf, trust).unwrap())
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let prepared = approval_first();
    let waiting = text_of(&prepared, &trust());
    assert!(waiting.contains("Signing times: none."), "{waiting}");
    assert!(waiting.contains("Status: no signatures or approvals in this copy"));
    let (key, req) = approve(CAROL, &prepared);
    let half = sign(&prepared, &key, &at_nine(req)).unwrap();
    let text = text_of(&half, &trust());
    for want in [
        "Times of signatures and approvals: no trusted timestamp yet; the times below are the \
         signers' and approvers' device clocks, not independently confirmed",
        "(approver's device clock, not independently confirmed)",
        "Approver's local time:",
        "(UTC+09:00)",
    ] {
        assert!(text.contains(want), "no '{want}' in:\n{text}");
    }
    assert!(!text.contains("Signer's local time"), "{text}");
    // The preparer's own line stays; no other calls the approver a signer.
    assert_eq!(text.matches("signer's device clock").count(), 1, "{text}");

    let (key, req) = signer_request(ALICE, &half, "");
    let done = sign(&half, &key, &at_nine(req)).unwrap();
    let tsa = TestTsa::new();
    let mut with_time = trust();
    with_time.add_tsa_anchor(&tsa.cert_der());
    let sealed = add_document_timestamp(&done, &tsa).unwrap();
    let text = text_of(&sealed, &with_time);
    for want in [
        "all signatures and approvals in this document existed before",
        "Signer's local time:",
        "Approver's local time:",
        "every signature and approval has trusted time evidence",
    ] {
        assert!(text.contains(want), "no '{want}' in:\n{text}");
    }

    // The same document for a verifier that does not trust the timestamp's authority.
    let text = text_of(&sealed, &trust());
    assert!(
        text.contains("no signature or approval has trusted time evidence"),
        "{text}"
    );

    // A document without an approval: the words of every version before.
    let plain = try_prepare(vec![spec("s1", "Alice", ALICE, 1)], vec![]).unwrap();
    let (key, req) = signer_request(ALICE, &plain, "");
    let plain = sign(&plain, &key, &at_nine(req)).unwrap();
    let text = text_of(&plain, &with_time);
    for want in [
        "Signing times: no trusted timestamp yet; the times below are the signers' device clocks, \
         not independently confirmed",
        "(signer's device clock, not independently confirmed)",
        "Signer's local time:",
    ] {
        assert!(text.contains(want), "no '{want}' in:\n{text}");
    }
    let text = text_of(&add_document_timestamp(&plain, &tsa).unwrap(), &with_time);
    assert!(
        text.contains("Signing times: all signatures in this document existed before")
            && text.contains("every signature has trusted time evidence"),
        "{text}"
    );
    assert!(!text.to_lowercase().contains("approv"), "{text}");
}

#[test]
fn a_reason_follows_the_word_approved() {
    let prepared = approval_first();
    let (key, mut req) = approve(CAROL, &prepared);
    req.reason = Some("Within budget".into());
    let out = sign(&prepared, &key, &req).unwrap();
    assert!(has_reason(&out, "Approved: Within budget"));
    assert!(check(&out).valid);
    // A modified client that writes another reason is caught.
    for reason in [None, Some("I signed this document".to_string())] {
        let forged = sign_redrawn(&prepared, &key, &req, &|o| {
            o.appearance.reason = reason.clone();
        })
        .unwrap();
        assert!(!check(&forged).valid, "{reason:?}");
    }
}

#[test]
fn the_engine_refuses_the_wrong_action_for_a_slot() {
    let prepared = approval_first();
    // A signature in the approver's slot, by the approver.
    let (key, req) = signer_request(CAROL, &prepared, "a1");
    assert_refused(sign(&prepared, &key, &req), "action_mismatch");
    // An approval in the signer's slot, by the signer.
    let half = approved(&prepared, CAROL);
    let (key, req) = approve(ALICE, &half);
    assert_refused(sign(&half, &key, &req), "action_mismatch");
    // Both at once.
    let (key, mut req) = approve(CAROL, &prepared);
    req.decline = true;
    assert_refused(sign(&prepared, &key, &req), "action_mismatch");
}

#[test]
fn a_record_of_the_wrong_kind_is_caught() {
    let prepared = approval_first();
    // The approver's client records a signature.
    let (key, req) = approve(CAROL, &prepared);
    let out = sign_malicious(&prepared, &key, &req, false, &|env| {
        relabel(env, RecordKind::Signed, &key)
    })
    .unwrap();
    let report = check(&out);
    assert_caught(&report, "slot_action_mismatch");
    assert!(!report.integrity_ok && !report.complete);
    // And the signer's client an approval, which must not complete the document.
    let half = approved(&prepared, CAROL);
    let (key, req) = signer_request(ALICE, &half, "");
    let out = sign_malicious_redrawn(
        &half,
        &key,
        &req,
        &|env| relabel(env, RecordKind::Approved, &key),
        &|o| o.appearance.reason = Some("Approved".into()),
    )
    .unwrap();
    let report = check(&out);
    assert_caught(&report, "slot_action_mismatch");
    assert!(!report.integrity_ok && !report.complete);
}

#[test]
fn a_record_that_disagrees_with_its_slot_or_its_audit_entry_is_caught() {
    let prepared = approval_first();
    let (key, req) = approve(CAROL, &prepared);
    let tampered = |tamper: &dyn Fn(&mut Envelope)| {
        check(&sign_malicious(&prepared, &key, &req, false, tamper).unwrap())
    };
    assert_caught(
        &tampered(&|env| env.signers[0].status = SignerStatus::Signed),
        "slot_tampered",
    );
    // The entry's action, then its sentence alone.
    assert!(
        !tampered(&|env| {
            env.audit_log.last_mut().unwrap().action = AuditAction::Signed;
            reseal_last_audit_entry(env, &key);
        })
        .valid
    );
    assert!(
        !tampered(&|env| {
            let e = env.audit_log.last_mut().unwrap();
            e.details = e.details.replace(" approved ", " signed ");
            reseal_last_audit_entry(env, &key);
        })
        .valid
    );
}

#[test]
fn a_decline_or_an_approval_passed_off_as_something_else_is_caught() {
    use RecordKind::{Approved, Declined, Signed};
    let prepared = try_prepare(
        vec![
            approver("a1", "Carol", CAROL, 1),
            spec("s1", "Alice", ALICE, 1),
        ],
        vec![sig_field("f1", "s1", 0)],
    )
    .unwrap();
    // Who acts, what they did, what their modified client records, and the reason it leaves in
    // the PDF signature (`None`: the one of what they did).
    let cases = [
        (CAROL, Declined, Approved, None, "increment_not_allowed"),
        // A decline draws nothing in her signature box.
        (ALICE, Declined, Signed, None, "signature_box_mismatch"),
        (CAROL, Declined, Signed, Some(""), "slot_action_mismatch"),
        (
            ALICE,
            Declined,
            Approved,
            Some("Approved"),
            "slot_action_mismatch",
        ),
        (CAROL, Approved, Signed, None, "slot_action_mismatch"),
    ];
    for (who, did, says, reason, code) in cases {
        let (key, mut req) = signer_request(who, &prepared, "");
        req.approve = did == Approved;
        req.decline = did == Declined;
        let honest = check(&sign(&prepared, &key, &req).unwrap());
        assert!(honest.valid, "{:?}", honest.messages);
        assert_eq!(honest.signatures[0].kind, did.as_str());
        // The label alone: the record is no longer the one its key sealed.
        let out = sign_malicious(&prepared, &key, &req, false, &|env| {
            relabel(env, says, &key)
        })
        .unwrap();
        assert_caught(&check(&out), "signature_record_inconsistent");
        // Sealed again.
        let out = sign_malicious_redrawn(
            &prepared,
            &key,
            &req,
            &|env| {
                relabel(env, says, &key);
                reseal(env, &key);
            },
            &|o| {
                if let Some(r) = reason {
                    o.appearance.reason = Some(r.to_string()).filter(|r| !r.is_empty());
                }
            },
        )
        .unwrap();
        let report = check(&out);
        assert_caught(&report, code);
        assert!(!report.integrity_ok && !report.signatures[0].valid);
    }
}

#[test]
fn nobody_can_change_what_a_slot_does_after_preparing() {
    let prepared = approval_first();
    // The approver makes the slot a signer's, and signs it.
    let (key, req) = approve(CAROL, &prepared);
    let out = sign_malicious(&prepared, &key, &req, false, &|env| {
        relabel(env, RecordKind::Signed, &key);
        env.signers[0].action = SlotAction::Sign;
    })
    .unwrap();
    assert_caught(&check(&out), "terms_changed");
    // An approver relabels someone else's slot.
    let out = sign_malicious(&prepared, &key, &req, false, &|env| {
        env.signers[1].action = SlotAction::Approve
    })
    .unwrap();
    assert_caught(&check(&out), "terms_changed");
    // The signer makes theirs an approver's: every slot would then look complete.
    let half = approved(&prepared, CAROL);
    let (key, req) = signer_request(ALICE, &half, "");
    let out = sign_malicious(&half, &key, &req, false, &|env| {
        relabel(env, RecordKind::Approved, &key);
        env.signers[1].action = SlotAction::Approve;
    })
    .unwrap();
    let report = check(&out);
    assert_caught(&report, "terms_changed");
    assert!(!report.integrity_ok);
}

#[test]
fn every_signature_and_every_approval_is_needed() {
    let prepared = try_prepare(
        vec![
            approver("a1", "Carol", CAROL, 1),
            approver("a2", "Dan", DAN, 1),
            spec("s1", "Alice", ALICE, 1),
        ],
        vec![],
    )
    .unwrap();
    let both = approved(&approved(&prepared, CAROL), DAN);
    let report = check(&both);
    assert!(report.valid && !report.complete);
    let done = check(&signed(&both, ALICE));
    assert!(done.valid && done.complete);
    // Signed, with an approval missing.
    let one = check(&signed(&approved(&prepared, CAROL), ALICE));
    assert!(one.valid && !one.complete);
}

#[test]
fn an_approval_keeps_its_place_in_the_order() {
    // The signer cannot go before the approver.
    let prepared = approval_first();
    let (key, req) = signer_request(ALICE, &prepared, "");
    assert!(sign(&prepared, &key, &req).is_err());
    // Nor can the approver go first when the signer's turn is before: Alice holds both slots, and
    // her modified client records the approval instead of the signature.
    let twice = try_prepare(
        vec![
            spec("s1", "Alice", ALICE, 1),
            approver("a1", "Alice", ALICE, 2),
        ],
        vec![],
    )
    .unwrap();
    let (key, mut req) = approve(ALICE, &twice);
    req.signer_id = "a1".into();
    assert!(sign(&twice, &key, &req).is_err());
    let (key, req) = signer_request(ALICE, &twice, "s1");
    let out = sign_malicious(&twice, &key, &req, false, &|env| {
        move_record(env, 0, 1);
        relabel(env, RecordKind::Approved, &key);
    })
    .unwrap();
    let report = check(&out);
    assert_caught(&report, "out_of_order");
    assert!(
        report
            .messages
            .iter()
            .any(|m| m.contains("slot 'a1' approved before its turn")),
        "{:?}",
        report.messages
    );
}

#[test]
fn an_approver_can_decline() {
    let prepared = approval_first();
    let (key, mut req) = signer_request(CAROL, &prepared, "");
    req.decline = true;
    req.reason = Some("Over budget".into());
    let out = sign(&prepared, &key, &req).unwrap();
    let report = check(&out);
    assert!(report.valid && report.declined && !report.complete);
    assert_eq!(report.signatures[0].kind, "declined");
    let env = report.envelope.unwrap();
    let details = &env.audit_log.last().unwrap().details;
    assert!(
        details.contains("declined to approve (Over budget)"),
        "{details}"
    );
    let (key, req) = signer_request(ALICE, &out, "");
    assert!(sign(&out, &key, &req).is_err());
}

#[test]
fn an_approver_fills_fields_and_draws_no_signature() {
    let prepared = try_prepare(
        carol_then_alice(),
        vec![
            sig_field("box", "a1", 0),
            Field {
                rect: Rect {
                    x: 300.0,
                    y: 420.0,
                    w: 200.0,
                    h: 40.0,
                },
                ..sig_field("again", "a1", 0)
            },
            field("cc", "a1", FieldType::Text, 0, 600.0),
        ],
    )
    .unwrap();
    let (key, mut req) = approve(CAROL, &prepared);
    req.field_values = vec![("cc".into(), "CC-4120".into())];
    req.drawn_signature = Some(vec![vec![[0.0, 0.0], [10.0, 5.0], [20.0, 0.0]]]);
    let out = sign(&prepared, &key, &req).unwrap();
    let report = check(&out);
    assert!(report.valid, "{:?}", report.messages);
    let env = report.envelope.as_ref().unwrap();
    assert!(env.signatures[0].drawing.is_none());
    assert_eq!(report.signatures[0].drawing, "");
    let value = |id: &str| {
        let f = env.fields.iter().find(|f| f.id == id).unwrap();
        f.value.clone().unwrap_or_default()
    };
    assert_eq!(value("cc"), "CC-4120");
    assert!(value("again").starts_with("Approved by carol@example.test - "));
    let text = drawn_text(&out);
    assert!(text.contains("Approved by carol@example.test"), "{text}");
    // Neither the box nor the stamp mentions signing; the preparer's own text is not Carol's.
    assert!(!text.contains("Signed by"), "{text}");
    // A drawing slipped into the record is caught.
    let forged = sign_malicious(&prepared, &key, &req, false, &|env| {
        env.signatures[0].drawing = Some(SignatureDrawing::Drawn {
            strokes: vec![vec![[0.0, 0.0], [1.0, 1.0]]],
        })
    })
    .unwrap();
    assert!(!check(&forged).valid);
}

#[test]
fn a_box_that_shows_an_approval_as_a_signature_is_caught() {
    let prepared = try_prepare(carol_then_alice(), vec![sig_field("box", "a1", 0)]).unwrap();
    let (key, req) = approve(CAROL, &prepared);
    let out = sign_redrawn(&prepared, &key, &req, &|o| {
        o.appearance.caption.as_mut().unwrap().approval = false;
    })
    .unwrap();
    assert_caught(&check(&out), "signature_box_mismatch");
}

#[test]
fn an_approver_has_no_initials_field_and_someone_must_sign() {
    let initials = |signer: &str| vec![field("i", signer, FieldType::Initials, 0, 500.0)];
    assert_refused(
        try_prepare(carol_then_alice(), initials("a1")),
        "approver_field",
    );
    assert_refused(
        try_prepare(vec![approver("a1", "Carol", CAROL, 1)], vec![]),
        "signer_required",
    );
    // A modified preparer writes what prepare refuses.
    let pdf = source();
    let (key, req) = prepare_request(
        &pdf,
        carol_then_alice(),
        initials("s1"),
        SigningOrder::Sequential,
    );
    let changes: [&dyn Fn(&mut Envelope); 2] =
        [&|env| env.fields[0].assigned_signer = "a1".into(), &|env| {
            env.signers[1].action = SlotAction::Approve
        }];
    for change in changes {
        let made = prepare_malicious(&pdf, &req, &key, change).unwrap();
        assert_caught(&check(&made), "preparer_revision_invalid");
    }
}

// ---- groups -------------------------------------------------------------------------------------

#[test]
fn any_one_listed_address_fills_the_slot_once() {
    let prepared = finance();
    assert_eq!(read_envelope(&prepared).unwrap().schema_version, 19);
    for (email, other) in [(CAROL, DAN), (DAN, CAROL), ("DAN@Example.Test", CAROL)] {
        let out = signed(&prepared, email);
        let report = check(&out);
        assert!(report.valid, "{:?}", report.messages);
        let s = &report.signatures[0];
        assert_eq!(s.group, "Finance team");
        assert!(s.idp_email.eq_ignore_ascii_case(email));
        assert_eq!((s.signer_id.as_str(), s.kind.as_str()), ("g1", "signed"));
        // One is enough, and one is all: the other finds no slot left.
        for slot in ["", "g1"] {
            let (key, req) = signer_request(other, &out, slot);
            assert!(sign(&out, &key, &req).is_err());
        }
        let done = check(&signed(&out, ALICE));
        assert!(done.valid && done.complete);
        assert_eq!(done.signatures[1].group, "");
        assert!(!codes(&done).contains(&"same_person_two_slots"));
    }
}

#[test]
fn a_person_outside_the_list_never_fills_the_slot() {
    let prepared = finance();
    for outside in [
        EVE,
        ALICE,
        "xdan@example.test",
        "dan@example.test.evil.test",
        "d\u{e4}n@example.test",
    ] {
        for slot in ["", "g1"] {
            let (key, req) = signer_request(outside, &prepared, slot);
            assert!(sign(&prepared, &key, &req).is_err(), "{outside}");
        }
    }
}

#[test]
fn the_verifier_holds_the_token_to_the_list() {
    // Eve holds a slot of her own; her modified client records her signature in the group's.
    let prepared = try_prepare(
        vec![
            group("g1", "Finance team", &[CAROL, DAN], 1),
            spec("e1", "Eve", EVE, 1),
        ],
        vec![],
    )
    .unwrap();
    let (key, req) = signer_request(EVE, &prepared, "e1");
    let out = sign_malicious(&prepared, &key, &req, false, &|env| move_record(env, 1, 0)).unwrap();
    let report = check(&out);
    assert!(!report.valid);
    assert!(
        report
            .messages
            .iter()
            .any(|m| m.contains("not one of the slot's allowed addresses")),
        "{:?}",
        report.messages
    );
}

/// The last record names the account of this token instead, and is sealed again.
fn swap_token(
    env: &mut Envelope,
    key: &KeyPair,
    claims: &serde_json::Value,
    id_token: &str,
    issuer: &TestIssuer,
) {
    let text = |name: &str| claims[name].as_str().unwrap().to_string();
    let r = env.signatures.last_mut().unwrap();
    r.id_token = id_token.into();
    r.idp_jwk = serde_json::to_string(&issuer.jwk()).unwrap();
    r.idp_issuer = text("iss");
    r.idp_subject = text("sub");
    r.idp_email = text("email");
    reseal(env, key);
}

#[test]
fn which_addresses_get_into_a_group() {
    const OTHER_ISSUER: &str = "https://other-issuer.test";
    const KIM: &str = "kim@example.test";
    let other = TestIssuer::es256();
    let mut trust = trust();
    trust.add_jwks(OTHER_ISSUER, &other.jwks());
    trust.add_audience(OTHER_ISSUER, AUDIENCE);
    let prepared = try_prepare(
        finance_with(list(&[DAN, KIM, "carol+finance@example.test"])),
        vec![],
    )
    .unwrap();

    // The address the provider gives, whether it verified it, who vouches, and whether it gets in.
    let here = ISSUER;
    let table = [
        ("as listed", DAN, true, here, true),
        ("capitals", "DAN@Example.TEST", true, here, true),
        (
            "listed with a tag",
            "Carol+Finance@example.test",
            true,
            here,
            true,
        ),
        ("the tag left out", CAROL, true, here, false),
        ("another tag", "carol+hr@example.test", true, here, false),
        ("a tag added", "dan+finance@example.test", true, here, false),
        ("a dot added", "d.an@example.test", true, here, false),
        ("a dot at the end", "dan@example.test.", true, here, false),
        ("a subdomain", "dan@mail.example.test", true, here, false),
        ("a space before", " dan@example.test", true, here, false),
        ("a space after", "dan@example.test ", true, here, false),
        ("Cyrillic a", "d\u{430}n@example.test", true, here, false),
        ("full-width d", "\u{ff44}an@example.test", true, here, false),
        // Unicode lower case makes a plain k of the first, upper case a plain S of the second.
        ("Kelvin sign", "\u{212a}im@example.test", true, here, false),
        ("long s", "dan@example.te\u{17f}t", true, here, false),
        (
            "zero-width space",
            "dan\u{200b}@example.test",
            true,
            here,
            false,
        ),
        (
            "zero-width joiner",
            "da\u{200d}n@example.test",
            true,
            here,
            false,
        ),
        ("soft hyphen", "d\u{ad}an@example.test", true, here, false),
        (
            "byte order mark",
            "\u{feff}dan@example.test",
            true,
            here,
            false,
        ),
        ("not verified", DAN, false, here, false),
        ("another issuer", DAN, true, OTHER_ISSUER, false),
    ];
    for (what, email, verified, iss, gets_in) in table {
        let issuer = if iss == ISSUER {
            shared_es256()
        } else {
            &other
        };
        // Dan's own request, then the same one with this account's token.
        let (key, dan) = signer_request(DAN, &prepared, "g1");
        let now = now_unix();
        let claims = serde_json::json!({
            "iss": iss, "sub": "user|1", "aud": AUDIENCE, "iat": now - 5, "exp": now + 3600,
            "email": email, "email_verified": verified,
            "nonce": signpdf_core::oidc::compute_nonce(&key.public_sec1(), &sha256_hex(&prepared)),
        });
        let req = SignRequest {
            id_token: issuer.mint(claims.clone()),
            idp_jwk: serde_json::to_string(&issuer.jwk()).unwrap(),
            allowed_issuers: vec![ISSUER.into(), OTHER_ISSUER.into()],
            ..dan.clone()
        };
        assert_eq!(sign(&prepared, &key, &req).is_ok(), gets_in, "sign: {what}");
        // A modified client records the account all the same: the verifier decides alike.
        let out = sign_malicious_redrawn(
            &prepared,
            &key,
            &dan,
            &|env| swap_token(env, &key, &claims, &req.id_token, issuer),
            &|o| o.appearance.name = email.into(),
        )
        .unwrap();
        let report = verify(&out, &trust).unwrap();
        assert_eq!(report.valid, gets_in, "{what}: {:?}", report.messages);
        assert_eq!(report.signatures[0].valid, gets_in, "{what}");
        if !gets_in {
            assert_eq!(codes(&report), ["identity_failed"], "{what}");
        }
    }
}

#[test]
fn a_second_member_never_replaces_the_first() {
    // Dan is in the group and has a slot of his own, which lets his client write a revision after
    // Carol filled the group's.
    let prepared = try_prepare(
        vec![
            group("g1", "Finance team", &[CAROL, DAN], 1),
            spec("d1", "Dan", DAN, 1),
        ],
        vec![],
    )
    .unwrap();
    let (key, req) = signer_request(CAROL, &prepared, "g1");
    let half = sign(&prepared, &key, &req).unwrap();
    let first = read_envelope(&half).unwrap();

    let (key, req) = signer_request(DAN, &half, "g1");
    assert!(sign(&half, &key, &req).is_err());
    // He records his signature over hers.
    let (key, req) = signer_request(DAN, &half, "d1");
    let out = sign_malicious(&half, &key, &req, false, &|env| {
        move_record(env, 1, 0);
        reseal(env, &key);
    })
    .unwrap();
    let report = check(&out);
    assert_eq!(codes(&report), ["slot_tampered"]);
    assert!(!report.valid && !report.integrity_ok);
    // Hers is still there and still hers.
    let (carol, dan) = (&report.signatures[0], &report.signatures[1]);
    assert!(carol.valid && !dan.valid);
    assert_eq!(
        (carol.signer_id.as_str(), carol.idp_email.as_str()),
        ("g1", CAROL)
    );
    assert_eq!(
        read_envelope(&out).unwrap().signatures[0],
        first.signatures[0]
    );
    // Nor can he take her record out.
    let out = sign_malicious(&half, &key, &req, false, &|env| {
        move_record(env, 1, 0);
        env.signatures.remove(0);
        reseal(env, &key);
    })
    .unwrap();
    let report = check(&out);
    assert_caught(&report, "record_mismatch");
    assert!(!report.integrity_ok && !report.signatures[1].valid);
    // The document he started from is untouched, and his own slot still his to sign.
    let done = check(&sign(&half, &key, &req).unwrap());
    assert!(done.valid && done.complete, "{:?}", done.messages);
    assert_eq!(done.signatures[0].idp_email, CAROL);
}

#[test]
fn nobody_can_change_the_list_or_the_group_after_preparing() {
    let prepared = finance();
    let (key, req) = signer_request(DAN, &prepared, "");
    fn listed(env: &mut Envelope) -> &mut Vec<String> {
        let policy = &mut env.signers[0].identity_policy;
        policy.allowed_emails.as_mut().unwrap()
    }
    let changes: [&dyn Fn(&mut Envelope); 4] = [
        &|env| listed(env).push(EVE.into()),
        &|env| listed(env).truncate(1),
        &|env| {
            env.signers[0].identity_policy.allowed_emails = None;
            env.signers[0].identity_policy.required_email = Some(DAN.into());
        },
        &|env| env.signers[0].name = "Board of directors".into(),
    ];
    for change in changes {
        let out = sign_malicious(&prepared, &key, &req, false, change).unwrap();
        assert_caught(&check(&out), "terms_changed");
    }
}

#[test]
fn a_list_that_breaks_a_rule_is_refused_by_prepare_and_by_the_verifier() {
    let many: Vec<String> = (0..=MAX_ALLOWED_EMAILS)
        .map(|i| format!("p{i}@example.test"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let long = format!("{}@example.test", "a".repeat(250));
    let both = || list(&[CAROL, DAN]);
    let bad: Vec<(&str, IdentityPolicy)> = vec![
        ("empty", list(&[])),
        ("51 addresses", list(&many)),
        ("a duplicate", list(&[CAROL, CAROL])),
        (
            "a duplicate in another case",
            list(&[CAROL, "Carol@Example.TEST"]),
        ),
        ("no domain", list(&["carol"])),
        ("no name", list(&["@example.test"])),
        ("two at signs", list(&["a@b@example.test"])),
        ("a space", list(&["carol @example.test"])),
        ("a line break", list(&["carol@example.test\n"])),
        ("a direction mark", list(&["carol\u{202E}@example.test"])),
        ("a zero-width space", list(&["carol\u{200B}@example.test"])),
        ("a joiner", list(&["carol\u{200D}@example.test"])),
        ("a soft hyphen", list(&["ca\u{00AD}rol@example.test"])),
        ("a byte order mark", list(&["\u{FEFF}carol@example.test"])),
        ("too long", list(&[&long])),
        (
            "with a required address",
            IdentityPolicy {
                required_email: Some(CAROL.into()),
                ..both()
            },
        ),
        (
            "with a required subject",
            IdentityPolicy {
                required_subject: Some("user|carol@example.test".into()),
                ..both()
            },
        ),
        (
            "with a pinned account",
            IdentityPolicy {
                pin: Some(SubjectPin {
                    iss: ISSUER.into(),
                    sub: "user|eve@example.test".into(),
                }),
                ..both()
            },
        ),
        (
            "with a phone code",
            IdentityPolicy {
                required_methods: vec![Method::Phone],
                ..both()
            },
        ),
        (
            "outside its domain",
            IdentityPolicy {
                required_domain: Some("example.test".into()),
                ..list(&[CAROL, "dan@other.test"])
            },
        ),
    ];
    let pdf = source();
    let (key, fine) = prepare_request(&pdf, finance_with(both()), vec![], SigningOrder::Sequential);
    for (what, policy) in bad {
        let refused = try_prepare(finance_with(policy.clone()), vec![]);
        let e = refused.expect_err(what).to_string();
        assert!(e.ends_with("(allowed_emails_invalid)"), "{what}: {e}");
        let made = prepare_malicious(&pdf, &fine, &key, &|env| {
            env.signers[0].identity_policy = policy.clone()
        })
        .unwrap();
        let report = check(&made);
        assert!(!report.valid, "{what}");
        assert!(
            codes(&report).contains(&"preparer_revision_invalid"),
            "{what}: {:?}",
            report.findings
        );
    }
    // The limits themselves pass.
    for ok in [list(&[CAROL]), list(&many[..MAX_ALLOWED_EMAILS])] {
        assert!(check(&try_prepare(finance_with(ok), vec![]).unwrap()).valid);
    }
}

#[test]
fn a_group_needs_a_name() {
    let long = "x".repeat(MAX_GROUP_NAME_CHARS + 1);
    for name in [
        "",
        "  ",
        "Finance\nteam",
        "Finance\u{202E}",
        &long,
        // Characters that show nothing: a name made of them, or hiding one.
        "\u{200B}",
        "\u{3164}",
        "\u{200D}\u{FE0F}",
        "Finance\u{200B} team",
        "Finance\u{00AD}team",
    ] {
        let slots = vec![
            group("g1", name, &[CAROL], 1),
            spec("s1", "Alice", ALICE, 2),
        ];
        assert_refused(try_prepare(slots, vec![]), "allowed_emails_invalid");
    }
}

/// The joiners and selectors a script needs are part of a name: Persian and Malayalam joiners, a
/// Japanese variation selector, an emoji of several characters.
#[test]
fn a_groups_name_may_hold_what_its_script_needs() {
    for name in [
        "گروه می\u{200C}خواهم",
        "ന്\u{200D} സംഘം",
        "葛\u{E0100}城チーム",
        "Family \u{1F469}\u{200D}\u{1F467}",
        "Ops \u{2764}\u{FE0F}",
    ] {
        let slots = vec![
            group("g1", name, &[CAROL], 1),
            spec("s1", "Alice", ALICE, 2),
        ];
        let done = signed(&try_prepare(slots, vec![]).expect(name), CAROL);
        let report = check(&done);
        assert!(report.valid, "{name}: {:?}", report.messages);
        assert_eq!(report.signatures[0].group, name);
    }
}

#[test]
fn a_list_keeps_the_slots_other_rules() {
    // An organization slot (L3): a listed address with a consumer account does not fill it.
    let policy = IdentityPolicy {
        required_domain: Some("example.test".into()),
        min_level: Level::L3,
        ..list(&[CAROL, DAN])
    };
    let prepared = try_prepare(finance_with(policy), vec![]).unwrap();
    let (key, req) = signer_request(DAN, &prepared, "");
    assert!(sign(&prepared, &key, &req).is_err());
}

#[test]
fn one_person_acting_for_a_group_and_in_another_slot_is_said() {
    let prepared = try_prepare(
        vec![
            group("g1", "Finance team", &[CAROL, DAN], 1),
            SignerSpec {
                action: SlotAction::Approve,
                ..group("g2", "Management", &[DAN, ALICE], 2)
            },
        ],
        vec![],
    )
    .unwrap();
    // Two people: nothing to say.
    let two = check(&approved(&signed(&prepared, CAROL), ALICE));
    assert!(two.valid && two.complete);
    assert!(!codes(&two).contains(&"same_person_two_slots"));
    // One person, who names each slot: allowed, and said.
    let (key, req) = signer_request(DAN, &prepared, "g1");
    let one = check(&approved(&sign(&prepared, &key, &req).unwrap(), DAN));
    assert!(one.valid && one.complete, "{:?}", one.messages);
    let f = one
        .findings
        .iter()
        .find(|f| f.code == "same_person_two_slots")
        .expect("a warning");
    assert_eq!(f.severity, Severity::Warning);
    assert!(f.text.contains("'g1'") && f.text.contains("'g2'"), "{f:?}");
    // One who signs and then declines the other slot completed one step, not two.
    let (key, req) = signer_request(DAN, &prepared, "g1");
    let half = sign(&prepared, &key, &req).unwrap();
    let (key, mut req) = signer_request(DAN, &half, "");
    req.decline = true;
    let refused = check(&sign(&half, &key, &req).unwrap());
    assert!(refused.declined && refused.integrity_ok);
    assert!(!codes(&refused).contains(&"same_person_two_slots"));
}

#[test]
fn a_group_can_approve_and_initials_are_the_persons() {
    const ZOE: &str = "zoe.quinn@example.test";
    let prepared = try_prepare(
        vec![
            SignerSpec {
                action: SlotAction::Approve,
                ..group("g1", "Management", &[CAROL, DAN], 1)
            },
            group("g2", "Finance team", &[ZOE, ALICE], 2),
        ],
        vec![
            sig_field("f", "g2", 0),
            field("i", "g2", FieldType::Initials, 0, 500.0),
        ],
    )
    .unwrap();
    let done = signed(&approved(&prepared, DAN), ZOE);
    let report = check(&done);
    assert!(report.valid && report.complete, "{:?}", report.messages);
    assert_eq!(report.signatures[0].group, "Management");
    // Not "FT", the group's letters.
    assert_ne!(report.signatures[1].initials, "FT");
    assert!(report.signatures[1].initials.starts_with('Z'));
    let text = drawn_text(&completion_certificate(&done, &trust()).unwrap());
    assert!(text.contains("For the group: Management"), "{text}");
    assert!(text.contains("any one of 2 listed people"), "{text}");
    // The members who did not act are not named.
    assert!(!text.contains(CAROL) && !text.contains(ALICE), "{text}");
}

// ---- groups confirmed at opening ----------------------------------------------------------------

const TENANT: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
const ATTESTOR: &str = "attestor-test";

/// The service's key for what it confirms.
fn attestor_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

fn trusted_attestor() -> TrustedAttestor {
    let point = attestor_key().verifying_key().to_sec1_point(false);
    TrustedAttestor {
        id: ATTESTOR.into(),
        name: "Attestor (test)".into(),
        keys: vec![PinnedKey {
            jwk: Jwk {
                kty: "EC".into(),
                kid: Some("k1".into()),
                alg: Some("ES256".into()),
                n: None,
                e: None,
                crv: Some("P-256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(point.x().unwrap())),
                y: Some(URL_SAFE_NO_PAD.encode(point.y().unwrap())),
            },
            window: KeyWindow::default(),
            first_seen: None,
            last_seen: None,
        }],
        clients: Vec::new(),
        requires_trusted_time: true,
    }
}

/// What the service hands out when `email` confirms at opening for `slot`, all of it genuine: the
/// token, the exchange record and the manifest, about signing `pdf` with `key` at `t`.
fn evidence(
    pdf: &[u8],
    slot: &str,
    email: &str,
    key: &KeyPair,
    t: i64,
) -> (serde_json::Value, OpeningIdentity, IdentityBinding) {
    let envelope = read_envelope(pdf).unwrap().envelope_id;
    let challenge = [0xA5; 32];
    let (issued, expires, iat, exp) = (t - 120, t + 480, t - 100, t + 3600);
    let nonce = opening_nonce(&OpeningTuple {
        tenant: TENANT,
        envelope_id: &envelope,
        signer_id: slot,
        public_key_sec1: &key.public_sec1(),
        challenge: &challenge,
        challenge_expires_at: expires,
    })
    .unwrap();
    let sub = format!("user|{email}");
    let claims = serde_json::json!({
        "iss": ISSUER, "sub": sub, "aud": AUDIENCE, "iat": iat, "exp": exp, "auth_time": iat,
        "email": email, "email_verified": true, "nonce": nonce,
    });
    let id_token = shared_es256().mint(claims.clone());
    let id_token_sha256 = sha256_hex(id_token.as_bytes());
    let public_key = STANDARD.encode(key.public_sec1());
    let exchange = OpeningExchange {
        v: 1,
        typ: OPENING_EXCHANGE_TYP.into(),
        attestor: ATTESTOR.into(),
        tenant: TENANT.into(),
        envelope: envelope.clone(),
        recipient: slot.into(),
        attempt: "attempt-1".into(),
        public_key: public_key.clone(),
        key_proof: "verified".into(),
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        challenge_issued_at: issued,
        challenge_expires_at: expires,
        nonce,
        method: "account".into(),
        via: VIA_CODE_EXCHANGE.into(),
        id_token_sha256: id_token_sha256.clone(),
        idp_iss: ISSUER.into(),
        idp_sub: sub.clone(),
        idp_aud: AUDIENCE.into(),
        idp_azp: None,
        email: Some(email.into()),
        email_verified: Some(true),
        token_iat: iat,
        token_nbf: None,
        token_exp: exp,
        token_auth_time: Some(iat),
        token_amr: None,
        match_rule: MATCH_EMAIL.into(),
        browser: "test".into(),
        exchanged_at: t - 90,
    };
    let identity = OpeningIdentity {
        id_token,
        idp_jwk: serde_json::to_string(&shared_es256().jwk()).unwrap(),
        exchange: exchange.to_bytes(),
    };
    let named = SignRequest {
        signer_id: slot.into(),
        ..Default::default()
    };
    let (intent_sha256, base_sha256) =
        intent_digest_for_request(pdf, &named, IntentAction::Sign).unwrap();
    let finish = t - 30;
    let grant = opening_grant_expiry(finish, iat, exp);
    let manifest = opening_manifest_signing_input(
        "k1",
        &OpeningManifestClaims {
            v: 1,
            iss: ATTESTOR.into(),
            mode: BINDING_OPENING_V1.into(),
            tenant: TENANT.into(),
            envelope,
            recipient: slot.into(),
            attempt: exchange.attempt.clone(),
            public_key,
            exchange_sha256: sha256_hex(&identity.exchange),
            identity_sha256: opening_identity_digest(&identity),
            id_token_sha256,
            idp_iss: ISSUER.into(),
            idp_sub: sub,
            match_rule: MATCH_EMAIL.into(),
            window_start: iat,
            exchanged_at: exchange.exchanged_at,
            previous_activity_at: t - 40,
            finish_authorized_at: finish,
            grant_expires_at: grant,
            limits: OpeningLimits::V1,
            attested: OPENING_ATTESTED_V1.iter().map(|s| s.to_string()).collect(),
            action: IntentAction::Sign.as_str().into(),
            base_sha256,
            intent_sha256,
            iat: finish,
            exp: grant,
            jti: "jti-1".into(),
        },
    );
    let sig: p256::ecdsa::Signature = attestor_key().sign(manifest.as_bytes());
    let binding = IdentityBinding {
        mode: BINDING_OPENING_V1.into(),
        tenant: TENANT.into(),
        challenge: exchange.challenge,
        challenge_expires_at: rfc3339_seconds(expires),
        exchange: URL_SAFE_NO_PAD.encode(&identity.exchange),
        manifest: opening_manifest_assemble(&manifest, &sig.to_bytes().into()),
    };
    (claims, identity, binding)
}

#[test]
fn the_verifier_holds_the_evidence_from_opening_to_its_slot_and_list() {
    // Dan is in the group and has a slot of his own; Eve is not in the group.
    let pdf = source();
    let (key, mut req) = prepare_request(
        &pdf,
        vec![
            group("g1", "Finance team", &[CAROL, DAN], 1),
            spec("d1", "Dan", DAN, 1),
        ],
        vec![],
        SigningOrder::Sequential,
    );
    req.policy.signature_timestamps = TimestampPolicy::Required;
    req.opening = Some(OpeningTerms {
        tenant: TENANT.into(),
        attestor: ATTESTOR.into(),
        confirm_first: true,
        clients: vec![ClientRegistration {
            iss: ISSUER.into(),
            client_id: AUDIENCE.into(),
        }],
    });
    let prepared = prepare(&pdf, &req, &key).unwrap();
    let tsa = TestTsa::new();
    let mut trust = trust();
    trust.add_tsa_anchor(&tsa.cert_der());
    trust.attestors.push(trusted_attestor());

    // Dan signs the group's slot; his client seals the evidence of `slot` and `email` in it.
    let sealed_with = |slot: &str, email: &str| {
        let key = KeyPair::generate();
        // A little ahead: every time here is after the test authority's certificate starts.
        let t = now_unix() + 120;
        let (_, own, binding) = evidence(&prepared, "g1", DAN, &key, t);
        let req = SignRequest {
            signer_id: "g1".into(),
            opening: Some(OpeningSigningInput {
                identity: own.to_json(),
                manifest: binding.manifest,
            }),
            ..Default::default()
        };
        let (claims, identity, binding) = evidence(&prepared, slot, email, &key, t);
        let out = sign_malicious_redrawn(
            &prepared,
            &key,
            &req,
            &|env| {
                env.signatures.last_mut().unwrap().binding = Some(binding.clone());
                swap_token(env, &key, &claims, &identity.id_token, shared_es256());
            },
            &|o| o.appearance.name = email.into(),
        )
        .unwrap();
        let digest = signature_timestamp_digest(&out).unwrap();
        let stamp = tsa.stamp(&digest, &rfc3339_seconds(t));
        verify(&embed_signature_timestamp(&out, &stamp).unwrap(), &trust).unwrap()
    };
    // The evidence that belongs there verifies: nothing else in this forgery is wrong.
    let own = sealed_with("g1", DAN);
    assert!(own.valid, "{:?}", own.messages);
    assert_eq!(own.signatures[0].binding.mode, BINDING_OPENING_V1);
    // Dan's for his own slot, then the group's slot confirmed for Eve.
    for (slot, email, code) in [
        ("d1", DAN, "opening_context_mismatch"),
        ("g1", EVE, "opening_recipient"),
    ] {
        let report = sealed_with(slot, email);
        assert_eq!(codes(&report), [code], "{:?}", report.messages);
        let s = &report.signatures[0];
        assert!(!report.valid && !s.valid);
        assert!(s.binding.confirmed_at.is_none(), "{:?}", s.binding);
    }
}

// ---- versions -----------------------------------------------------------------------------------

fn json(env: &Envelope) -> serde_json::Value {
    serde_json::from_slice(&encode_envelope(env).unwrap()).unwrap()
}

fn decodes(v: &serde_json::Value) -> bool {
    decode_envelope(&serde_json::to_vec(v).unwrap()).is_ok()
}

#[test]
fn documents_that_use_neither_keep_their_version_and_members() {
    let pdf = source();
    let (key, mut req) = two_signer_request(&pdf);
    // The request's own JSON is unchanged too.
    let sent = serde_json::to_value(&req).unwrap();
    assert!(sent["signers"][0].get("action").is_none());
    // A role named approver changes nothing by itself: the slot signs.
    req.signers[0].role = "approver".into();
    let prepared = prepare(&pdf, &req, &key).unwrap();
    let env = read_envelope(&prepared).unwrap();
    assert_eq!(env.schema_version, LIVE_SCHEMA_VERSION);
    for s in json(&env)["signers"].as_array().unwrap() {
        assert!(s.get("action").is_none());
        assert!(s["identity_policy"].get("allowed_emails").is_none());
    }
    let out = signed(&prepared, "alice@example.com");
    assert_eq!(check(&out).signatures[0].kind, "signed");
    let (key, req) = approve("alice@example.com", &prepared);
    assert_refused(sign(&prepared, &key, &req), "action_mismatch");
}

#[test]
fn older_versions_have_neither() {
    for pdf in [approval_first(), finance()] {
        let env = read_envelope(&pdf).unwrap();
        let mut v = json(&env);
        assert!(decodes(&v));
        for version in 14..APPROVAL_FROM {
            let old = Envelope {
                schema_version: version,
                ..env.clone()
            };
            assert!(encode_envelope(&old).is_err(), "v{version}");
            v["schema_version"] = version.into();
            assert!(!decodes(&v), "v{version}");
        }
    }
    // Even the default, spelled out.
    let pdf = source();
    let (key, req) = two_signer_request(&pdf);
    let mut v = json(&read_envelope(&prepare(&pdf, &req, &key).unwrap()).unwrap());
    assert!(decodes(&v));
    v["signers"][0]["action"] = "sign".into();
    assert!(!decodes(&v));
}

#[test]
fn unknown_actions_and_a_null_list_are_refused() {
    let good = json(&read_envelope(&finance()).unwrap());
    for action in [serde_json::json!("witness"), serde_json::Value::Null] {
        let mut v = good.clone();
        v["signers"][0]["action"] = action;
        assert!(!decodes(&v));
    }
    let mut v = good.clone();
    v["signers"][0]["identity_policy"]["allowed_emails"] = serde_json::Value::Null;
    assert!(!decodes(&v));
}
