//! Certificate of completion: a human-readable PDF summary of a verified SignPDF document —
//! the verdict, who prepared and signed it (with verified identities, trust status, times and
//! verification codes), and the full audit trail.
//!
//! The certificate is a *derived report*, generated from [`crate::workflow::verify`]. It is not
//! itself signed: anyone relying on it should re-verify the signed PDF (whose SHA-256 the
//! certificate names). It is a separate file because appending a page to the signed PDF would
//! break the "last signature covers the whole file" rule.

use std::collections::BTreeSet;

use crate::error::{Result, SignPdfError};
use crate::letters::typeset::{self, Face, LetterBook, Typesetter};
use crate::letters::{self, GroupAddress, Letter, LetterForms, Region};
use crate::model::{Envelope, RecordKind, SignatureRecord, SlotAction};
use crate::oidc::{Basis, Method};
use crate::pades::{self, drawable, winansi_literal};
use crate::public_form::PublicForm;
use crate::trust::TrustStore;
use crate::workflow::{self, human_time, SignatureStatus, VerificationReport};

const PAGE_W: f32 = 612.0;
const PAGE_H: f32 = 792.0;
const MARGIN: f32 = 54.0;
const LINE: f32 = 13.0;
const WRAP: usize = 96;
/// The size of the certificate's texts.
const TEXT_SIZE: f32 = 9.0;

/// A styled line of the report.
enum Line {
    Title(String),
    Heading(String),
    Text(String),
    /// A text that a signer's revision drew with these forms of the letters.
    Drawn(String, Option<LetterForms>),
    Blank,
}

/// The product a certificate names when its host names none ([`completion_certificate_named`]).
pub const DEFAULT_CERTIFICATE_PRODUCT: &str = "SignPDF";

/// The longest product name a certificate accepts, in characters.
pub const MAX_CERTIFICATE_PRODUCT_LEN: usize = 40;

/// What a host says about the certificate it asks for ([`completion_certificate_with`]).
#[derive(Debug, Clone, Default)]
pub struct CertificateOptions<'a> {
    /// The product the certificate names, as in [`completion_certificate_named`]; absent:
    /// [`DEFAULT_CERTIFICATE_PRODUCT`].
    pub product: Option<&'a str>,
    /// The host's page of public forms, as in [`completion_certificate_for_form`].
    pub form_page: Option<&'a str>,
    /// Drawings of the letters outside the standard font, for names and titles: the document
    /// itself holds only those of the text its signers' revisions drew.
    pub letters: LetterBook,
    /// The form Han characters take where the document does not say.
    pub letter_forms: LetterForms,
}

/// A certificate, and the drawings it lacks.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub pdf: Vec<u8>,
    /// The groups of the letter set that would draw the letters shown as `?`: a host that can
    /// fetch them adds them to [`CertificateOptions::letters`] and asks again.
    pub missing: Vec<GroupAddress>,
}

/// Verify `pdf` against `trust` and render a certificate of completion for it, with `options`.
pub fn completion_certificate_with(
    pdf: &[u8],
    trust: &TrustStore,
    options: &CertificateOptions,
) -> Result<Certificate> {
    let product = options.product.unwrap_or(DEFAULT_CERTIFICATE_PRODUCT);
    check_product(product)?;
    let report = workflow::verify(pdf, trust)?;
    let mut book = options.letters.clone();
    if let Some(env) = &report.envelope {
        book.extend(letters_drawn(pdf, env));
    }
    let forms = options.letter_forms;
    Ok(
        match options.form_page.and_then(|p| PublicForm::of(&report, p)) {
            Some(form) => render_with(&form.named(&report), product, Some(&form), &book, forms),
            None => render_with(&report, product, None, &book, forms),
        },
    )
}

/// The proven letters that the signers' revisions of `pdf` drew, each read in its own revision: from the
/// base its record names to the end its signature covers. Nothing else in the file is read for them.
fn letters_drawn(pdf: &[u8], env: &Envelope) -> LetterBook {
    let mut book = LetterBook::default();
    let drew = |s: &&SignatureRecord| s.letters.is_some_and(|l| l != LetterForms::Plain);
    let mut records = env.signatures.iter().filter(drew).peekable();
    if records.peek().is_none() {
        return book;
    }
    let Ok(scan) = pades::pades_verify_all(pdf) else {
        return book;
    };
    for record in records {
        let start = usize::try_from(record.signed_prefix_len).unwrap_or(usize::MAX);
        // In the order of their ends.
        let end = scan.signatures.iter().map(|s| s.covered_end);
        let end = end.into_iter().find(|end| *end > start);
        if let Some(revision) = end.and_then(|end| pdf.get(..end)) {
            book.extend(typeset::letters_of_increment(revision, start));
        }
    }
    book
}

/// Verify `pdf` against `trust` and render a certificate of completion for it.
pub fn completion_certificate(pdf: &[u8], trust: &TrustStore) -> Result<Vec<u8>> {
    completion_certificate_named(pdf, trust, DEFAULT_CERTIFICATE_PRODUCT)
}

/// [`completion_certificate`] naming `product` (the host's product or verifier) in its title,
/// its footer and where it says how to check the signed PDF. A name that is empty, longer than
/// [`MAX_CERTIFICATE_PRODUCT_LEN`], not printable ASCII or padded with spaces is refused.
pub fn completion_certificate_named(
    pdf: &[u8],
    trust: &TrustStore,
    product: &str,
) -> Result<Vec<u8>> {
    let options = CertificateOptions {
        product: Some(product),
        ..Default::default()
    };
    Ok(completion_certificate_with(pdf, trust, &options)?.pdf)
}

/// [`completion_certificate_named`] for a document signed on one of the host's public forms, whose
/// preparer's link is `form_page` followed by `#<form id>.<version>` ([`PublicForm::of`]). It adds
/// what the document proves about the form, names the first signer by the address they proved
/// instead of the slot's placeholder, and lists what later signers filled in after they signed.
///
/// The host passes the page only when it recognizes it as its own and trusts who prepared the
/// document. For any document that is not a copy of such a form the certificate is exactly
/// [`completion_certificate_named`]'s.
pub fn completion_certificate_for_form(
    pdf: &[u8],
    trust: &TrustStore,
    product: &str,
    form_page: &str,
) -> Result<Vec<u8>> {
    let options = CertificateOptions {
        product: Some(product),
        form_page: Some(form_page),
        ..Default::default()
    };
    Ok(completion_certificate_with(pdf, trust, &options)?.pdf)
}

fn check_product(product: &str) -> Result<()> {
    if product.is_empty()
        || product.len() > MAX_CERTIFICATE_PRODUCT_LEN
        || !product.bytes().all(|b| (b' '..=b'~').contains(&b))
        || product.trim() != product
    {
        return Err(SignPdfError::Workflow(format!(
            "the certificate's product name must be 1 to {MAX_CERTIFICATE_PRODUCT_LEN} printable \
             ASCII characters, without spaces around it"
        )));
    }
    Ok(())
}

/// Render a certificate from an existing verification report, without the letters the document
/// itself holds ([`completion_certificate`] draws them).
pub fn render(report: &VerificationReport) -> Vec<u8> {
    render_named(report, DEFAULT_CERTIFICATE_PRODUCT)
}

/// [`render`] naming `product` ([`completion_certificate_named`]).
pub fn render_named(report: &VerificationReport, product: &str) -> Vec<u8> {
    let no_letters = LetterBook::default();
    render_with(report, product, None, &no_letters, LetterForms::default()).pdf
}

/// [`render_named`] for a public form ([`completion_certificate_for_form`]).
pub fn render_for_form(report: &VerificationReport, product: &str, form_page: &str) -> Vec<u8> {
    let Some(form) = PublicForm::of(report, form_page) else {
        return render_named(report, product);
    };
    let (report, no_letters) = (form.named(report), LetterBook::default());
    let forms = LetterForms::default();
    render_with(&report, product, Some(&form), &no_letters, forms).pdf
}

fn render_with(
    report: &VerificationReport,
    product: &str,
    public_form: Option<&PublicForm>,
    book: &LetterBook,
    forms: LetterForms,
) -> Certificate {
    let mut lines: Vec<Line> = Vec::new();
    let env = report.envelope.as_ref();
    lines.push(Line::Title(format!("{product} Certificate of Completion")));
    // Said first, not in the small print: this page carries no signature of its own.
    lines.push(Line::Text(format!(
        "A summary, not proof: anyone can produce a page like this one. What proves the \
         signatures is the signed PDF itself, checked with {product}."
    )));
    lines.push(Line::Blank);
    if let Some(env) = env {
        lines.push(Line::Text(format!("Document: {}", env.title)));
        lines.push(Line::Text(format!("Envelope id: {}", env.envelope_id)));
        // An envelope of several documents: each one, with its pages in the combined PDF and the
        // SHA-256 of the file it was made from (a prepared term, checked by the verifier).
        let count = env.documents.len();
        if count > 0 {
            lines.push(Line::Text(format!(
                "Documents: {count}, signed together as one PDF"
            )));
        }
        for (i, d) in env.documents.iter().enumerate() {
            let pages = match d.page_count {
                1 => format!("page {}", d.first_page + 1),
                n => format!("pages {}-{}", d.first_page + 1, d.first_page + n),
            };
            lines.push(Line::Text(format!(
                "  {}. {} ({pages}; original file SHA-256 {})",
                i + 1,
                d.name,
                d.source_digest
            )));
        }
    }
    if let Some(form) = public_form {
        push_public_form(&mut lines, form);
    }
    if let Some(link) = &report.service_link {
        // The preparer's link back to the service that sent the envelope (never part of the
        // verdict).
        lines.push(Line::Text(format!("Open in the sending service: {link}")));
    }
    lines.push(Line::Text(format!(
        "Signed PDF SHA-256: {}",
        report.document_sha256
    )));
    lines.push(Line::Text(format!(
        "Signed PDF size: {} bytes",
        report.original_len
    )));
    lines.push(Line::Blank);

    let verdict = if report.test {
        "TEST DOCUMENT - not a legal signature: made in a signing service's test environment"
    } else if report.valid {
        "VALID - intact, and every identity is anchored in the verifier's trust store"
    } else if report.trusted_time_pending && report.unsigned() {
        "NOT SIGNED - intact, but nobody has signed this copy"
    } else if report.trusted_time_pending {
        "NOT YET VERIFIED - intact, but some identities count only once a trusted timestamp \
         covers their signature, and none does yet"
    } else if report.integrity_ok {
        "NOT FULLY VERIFIED - intact, but some identities are not trusted by this verifier"
    } else {
        "INVALID - the document or its signing history failed verification"
    };
    // Approvers (envelope schema 19) approve; nothing here calls that signing.
    let approvals = env.is_some_and(|e| e.signers.iter().any(|s| s.action == SlotAction::Approve));
    lines.push(Line::Heading("Verdict".into()));
    lines.push(Line::Text(verdict.into()));
    let state = if report.declined {
        "declined (void)"
    } else if report.complete && approvals {
        "completed - every signer signed and every approver approved"
    } else if report.complete {
        "completed - all signers signed"
    } else if report.unsigned() && approvals {
        "no signatures or approvals in this copy"
    } else if report.unsigned() {
        "no signatures in this copy"
    } else if approvals {
        "in progress - signatures or approvals outstanding"
    } else {
        "in progress - signatures outstanding"
    };
    lines.push(Line::Text(format!("Status: {state}")));
    // From here on the words follow what people did, not what they were asked to do: an approval
    // is named beside the signatures only once the document holds one.
    let approved = report
        .signatures
        .iter()
        .any(|s| s.kind == RecordKind::Approved.as_str());
    // The trusted upper bound on every signing time: the earliest trusted timestamp covering the
    // last revision covers every earlier one too.
    if let Some(last) = report.signatures.last().or(report.preparer.as_ref()) {
        lines.push(Line::Text(match &last.existed_before {
            Some(e) if approved => format!(
                "Times of signatures and approvals: all signatures and approvals in this \
                 document existed before {} (trusted timestamp, {})",
                human_time(&e.time),
                tsa_label(&e.tsa_name)
            ),
            None if approved => "Times of signatures and approvals: no trusted timestamp yet; the \
                                 times below are the signers' and approvers' device clocks, not \
                                 independently confirmed"
                .into(),
            Some(e) => format!(
                "Signing times: all signatures in this document existed before {} (trusted \
                 timestamp, {})",
                human_time(&e.time),
                tsa_label(&e.tsa_name)
            ),
            None if report.unsigned() => {
                "Signing times: none. Any time below comes from the device of the person who acted, not independently confirmed"
                    .into()
            }
            None => "Signing times: no trusted timestamp yet; the times below are the signers' \
                     device clocks, not independently confirmed"
                .into(),
        }));
    }
    lines.push(Line::Text(format!(
        "Audit log: {}   Signing order: {}",
        if report.audit_ok { "intact" } else { "BROKEN" },
        if report.order_ok {
            "respected"
        } else {
            "VIOLATED"
        }
    )));
    lines.push(Line::Blank);

    if let Some(p) = &report.preparer {
        lines.push(Line::Heading(
            // Nobody was sent a form's copy: who prepared it published it.
            public_form
                .map_or("Prepared by", |_| "Form published by")
                .into(),
        ));
        push_status(&mut lines, p, None);
        lines.push(Line::Blank);
    }

    lines.push(Line::Heading(
        if approvals {
            "Signers and approvers"
        } else {
            "Signers"
        }
        .into(),
    ));
    if let Some(env) = env {
        for (i, s) in env.signers.iter().enumerate() {
            // A group's slot has a name and no address of its own.
            let handle = match s.group_name() {
                Some(_) if s.handle.trim().is_empty() => String::new(),
                _ => format!(" <{}>", s.handle),
            };
            lines.push(Line::Text(format!(
                "{}. {}{handle}{} - order {} - {:?}",
                i + 1,
                s.name,
                if s.role.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", s.role)
                },
                s.order,
                s.status
            )));
            if s.action == SlotAction::Approve {
                lines.push(Line::Text("   Asked to approve, not to sign".into()));
            }
            if let Some(list) = &s.identity_policy.allowed_emails {
                lines.push(Line::Text(format!(
                    "   A group: any one of {} listed {} could act",
                    list.len(),
                    if list.len() == 1 { "person" } else { "people" }
                )));
            }
            if let Some(st) = report.signatures.iter().find(|x| x.signer_id == s.id) {
                push_status(&mut lines, st, Some("   "));
            }
            if let Some(names) = public_form.and_then(|f| f.filled_by(&s.id)) {
                lines.push(Line::Text(format!(
                    "   Filled in after the first signer signed: {}",
                    names.join(", ")
                )));
            }
        }
    }
    lines.push(Line::Blank);

    let any_timestamp = report
        .preparer
        .iter()
        .chain(&report.signatures)
        .any(|s| s.timestamp.is_some());
    if any_timestamp || !report.document_timestamps.is_empty() {
        lines.push(Line::Heading("Timestamps and long-term validation".into()));
        if !report.pades_level.is_empty() {
            lines.push(Line::Text(format!(
                "PAdES level: {} - {}",
                report.pades_level,
                pades_level_meaning(&report.pades_level, approved)
            )));
        }
        for d in &report.document_timestamps {
            let t = &d.timestamp;
            lines.push(Line::Text(format!(
                "Document timestamp {}: {} by {} ({}), covering every revision up to {}{}",
                d.index,
                human_time(&t.time),
                if t.tsa_name.is_empty() {
                    "?"
                } else {
                    &t.tsa_name
                },
                if t.is_trusted() {
                    "trusted"
                } else {
                    "NOT trusted"
                },
                d.after_revision,
                if d.added_validation_data {
                    ", with validation data"
                } else {
                    ""
                }
            )));
        }
        if let Some(v) = &report.validation_data {
            lines.push(Line::Text(format!(
                "Validation data in the document: {} certificate(s), {} OCSP response(s), {} \
                 CRL(s)",
                v.certificates, v.ocsp_responses, v.crls
            )));
        }
        lines.push(Line::Blank);
    }

    if let Some(env) = env {
        // A payment's value is a record of its own, in words below.
        let filled: Vec<_> = env
            .fields
            .iter()
            .filter(|f| f.value.is_some() && f.field_type != crate::model::FieldType::Payment)
            .collect();
        if !filled.is_empty() {
            lines.push(Line::Heading("Field values".into()));
            for f in filled {
                // A field by its name when the preparer gave it one (envelope schema 16), as the
                // smart-field lines below call it; else by its id, as before.
                let by = |r: &&crate::model::SignatureRecord| r.signer_id == f.assigned_signer;
                lines.push(Line::Drawn(
                    format!(
                        "{} ({:?}, signer {}): {}",
                        f.name.as_deref().unwrap_or(&f.id),
                        f.field_type,
                        f.assigned_signer,
                        value_as_drawn(f)
                    ),
                    env.signatures.iter().find(by).and_then(|r| r.letters),
                ));
            }
            lines.push(Line::Blank);
        }

        if let Some(form) = &report.form {
            push_form(&mut lines, env, form);
        }

        // Payments (envelope schema 18). Never "paid": the charge happens after signing.
        if !report.payments.is_empty() {
            lines.push(Line::Heading("Payments".into()));
            for p in &report.payments {
                let who = env.signers.iter().find(|s| s.id == p.signer);
                let who = who.map_or(p.signer.as_str(), |s| s.name.as_str());
                lines.extend(p.describe(who).into_iter().map(Line::Text));
            }
            lines.push(Line::Blank);
        }

        lines.push(Line::Heading("Audit trail".into()));
        for e in &env.audit_log {
            lines.push(Line::Text(format!(
                "#{} {} {:?} by {} [{}]",
                e.seq,
                human_time(&e.at),
                e.action,
                e.actor_name,
                e.actor_fingerprint.get(..8).unwrap_or(&e.actor_fingerprint)
            )));
            lines.push(Line::Text(format!("    {}", e.details)));
        }
        lines.push(Line::Blank);
    }

    if !report.messages.is_empty() {
        lines.push(Line::Heading("Problems".into()));
        for m in &report.messages {
            lines.push(Line::Text(format!("- {m}")));
        }
        lines.push(Line::Blank);
    }
    if !report.warnings.is_empty() {
        lines.push(Line::Heading("Warnings".into()));
        for w in &report.warnings {
            lines.push(Line::Text(format!("- {w}")));
        }
        lines.push(Line::Blank);
    }
    finish(lines, product, book, forms)
}

/// Draw `lines`, after which come what the certificate could not show and what it is.
fn finish(
    mut lines: Vec<Line>,
    product: &str,
    book: &LetterBook,
    forms: LetterForms,
) -> Certificate {
    let mut writer = Writer::new(book, forms);
    // Every letter gets its place first, so that the note below tells what is drawn.
    for line in &lines {
        writer.reserve(line);
    }
    if lines.iter().any(|l| writer.replaces(l)) {
        lines.push(Line::Text(
            "Characters that could not be drawn on this certificate are shown as '?'. The signed \
             record in the PDF holds the full text."
                .into(),
        ));
        lines.push(Line::Blank);
    }
    lines.push(Line::Text(format!(
        "This certificate summarizes one verification of the signed PDF named above by its \
         SHA-256, with the trust settings of the computer that produced it. It is not itself \
         signed: to rely on it, verify that signed PDF with {product}. Other PDF software can \
         check that the file is intact, but not who signed it."
    )));

    layout_pdf(&lines, product, writer)
}

/// What the document proves about the public form it is a copy of, and what it does not.
fn push_public_form(lines: &mut Vec<Line>, form: &PublicForm) {
    lines.push(Line::Text(format!("Public form: version {}", form.version)));
    for text in [
        "The sender states that this document is a public form: many people can open it with the \
         same link. The first signer was not named in advance.",
        "This check proves which email address signed and that nothing changed since. It does not \
         prove that the sender received this copy.",
        "Every copy of this form has the same envelope id, which is the document ID in the PDF. \
         The SHA-256 on this certificate belongs to this signed copy only.",
    ] {
        lines.push(Line::Text(format!("  {text}")));
    }
    if let Some(closing) = &form.closing_unproven {
        lines.push(Line::Text(format!(
            "  The sender wrote a closing date into this form: {}. No trusted timestamp shows that \
             this copy was signed before then. The signing time comes from the signer's device, \
             and its clock can be wrong.",
            human_time(closing)
        )));
    }
}

/// A field's value for the certificate. A number or a formula result as the field draws it on the
/// page ("USD 1,850.00", not the stored "1850.00"), like the smart-field lines below; any other
/// value as stored.
fn value_as_drawn(f: &crate::model::Field) -> String {
    let stored = f.value.as_deref().unwrap_or("");
    match f.check() {
        Ok(check @ crate::formats::FieldCheck::Number(_)) => check.display(stored),
        _ => stored.to_string(),
    }
}

/// A time-stamp authority's name, or `?`.
/// The smart-field lines (envelope schema 16): the values the sender filled in, and the fields
/// the answers hid, grouped by the rule that hid them.
fn push_form(lines: &mut Vec<Line>, env: &crate::model::Envelope, form: &crate::form::FormSummary) {
    let signer = |id: &str| {
        env.signers
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| id.to_string())
    };
    if !form.prefilled.is_empty() {
        lines.push(Line::Heading(
            "Filled in by the sender before sending".into(),
        ));
        for p in &form.prefilled {
            let who = signer(&p.signer);
            let what = if !p.signer_can_change {
                format!("{who} could not change it")
            } else if p.changed {
                format!("{who} changed it to {}", p.value)
            } else {
                format!("{who} could change it and kept it")
            };
            lines.push(Line::Text(format!(
                "{}: {} ({what})",
                p.name, p.sender_value
            )));
        }
        lines.push(Line::Blank);
    }
    if !form.hidden.is_empty() {
        lines.push(Line::Heading(
            "Fields not shown, because of the answers".into(),
        ));
        let mut rules: Vec<(&str, Vec<&str>)> = Vec::new();
        for h in &form.hidden {
            match rules.iter_mut().find(|(rule, _)| *rule == h.rule) {
                Some((_, names)) => names.push(&h.name),
                None => rules.push((&h.rule, vec![&h.name])),
            }
        }
        for (rule, names) in rules {
            let empty = match names.len() {
                1 => "it is empty".to_string(),
                2 => "both are empty".to_string(),
                n => format!("all {n} are empty"),
            };
            lines.push(Line::Text(format!(
                "{}: shown only when {rule}. The answers did not meet this rule; {empty}.",
                names.join(", ")
            )));
        }
        lines.push(Line::Blank);
    }
}

fn tsa_label(name: &str) -> &str {
    if name.is_empty() {
        "?"
    } else {
        name
    }
}

/// What a PAdES level means for the reader; `approved` when the document holds an approval, which
/// the words then name beside the signatures.
fn pades_level_meaning(level: &str, approved: bool) -> String {
    let meaning = match level {
        "B-T" => "every signature has trusted time evidence",
        "B-LT" => {
            "every signature has trusted time evidence, and the document holds what is needed to \
             check it without the authorities"
        }
        "B-LTA" => {
            "every signature has trusted time evidence, the document holds what is needed to \
             check it without the authorities, and a document timestamp seals that"
        }
        _ => "no signature has trusted time evidence",
    };
    if approved {
        meaning
            .replacen("every signature has", "every signature and approval has", 1)
            .replacen("no signature has", "no signature or approval has", 1)
    } else {
        meaning.into()
    }
}

/// How the person confirmed who they are, in the hosted certificate's words: "Email code",
/// "Verified with Google + phone code". `None` when the verifier accepted no evidence.
fn method_used(basis: &[Basis]) -> Option<String> {
    let phone = basis.iter().any(|b| b.method == Method::Phone);
    match basis.iter().find(|b| b.method != Method::Phone) {
        Some(b) if phone => Some(format!("{} + phone code", b.method_used())),
        Some(b) => Some(b.method_used()),
        None => basis.first().map(Basis::method_used),
    }
}

fn push_status(lines: &mut Vec<Line>, s: &SignatureStatus, indent: Option<&str>) {
    let ind = indent.unwrap_or("");
    let who = if s.idp_email.is_empty() {
        "(identity not verified)".to_string()
    } else {
        format!(
            "{} via {} ({})",
            s.idp_email,
            s.idp_issuer,
            if s.identity_trust.is_empty() {
                "untrusted"
            } else {
                &s.identity_trust
            }
        )
    };
    let approval = s.kind == RecordKind::Approved.as_str();
    lines.push(Line::Text(format!(
        "{ind}{}: {} - {}",
        s.kind,
        if s.valid { "VALID" } else { "NOT VALID" },
        who
    )));
    if !s.group.is_empty() {
        lines.push(Line::Text(format!("{ind}For the group: {}", s.group)));
    }
    // Someone acted for that person (the token's RFC 8693 `act`): the app it went through, as
    // the same provider states it.
    if let Some(a) = &s.idp_actor {
        lines.push(Line::Text(format!(
            "{ind}Through: {} - app id {}",
            a.name.as_deref().unwrap_or(&a.sub),
            a.sub
        )));
    }
    if let Some(method) = method_used(&s.basis) {
        lines.push(Line::Text(format!("{ind}Method used: {method}")));
    }
    // The level the verifier computed, and the evidence it rests on in plain words.
    if let Some(level) = s.level {
        let basis: Vec<String> = s.basis.iter().map(|b| b.describe()).collect();
        lines.push(Line::Text(format!(
            "{ind}Assurance: {level} {} ({})",
            level.name(),
            basis.join("; ")
        )));
    }
    let clock = match (&s.timestamp, s.time_source.as_str()) {
        (Some(t), "tsa") => format!("trusted timestamp, {}", tsa_label(&t.tsa_name)),
        _ if approval => "approver's device clock, not independently confirmed".into(),
        _ => "signer's device clock, not independently confirmed".into(),
    };
    lines.push(Line::Text(format!(
        "{ind}Time: {} ({clock})   Verification code: {}",
        human_time(&s.signed_at),
        s.signature_code
    )));
    // A device time is bounded by the identity token's issue time and the first trusted
    // timestamp after the signature.
    if s.time_source != "tsa" {
        let after = if s.token_issued_at.is_empty() {
            String::new()
        } else {
            format!(
                "after {} (identity token issued) and ",
                human_time(&s.token_issued_at)
            )
        };
        let before = match &s.existed_before {
            Some(e) => format!(
                "before {} (trusted timestamp, {})",
                human_time(&e.time),
                tsa_label(&e.tsa_name)
            ),
            None => "before: no trusted timestamp yet".into(),
        };
        lines.push(Line::Text(format!("{ind}Made {after}{before}")));
    }
    if let (Some(date), Some(time)) = (s.local_signed_at.get(..10), s.local_signed_at.get(11..16)) {
        lines.push(Line::Text(format!(
            "{ind}{} local time: {date} {time} (UTC{})",
            if approval { "Approver's" } else { "Signer's" },
            s.utc_offset
        )));
    }
    if let Some(c) = &s.esign_consent {
        lines.push(Line::Text(format!(
            "{ind}Agreed to electronic records and signatures: disclosure {} ({}) at {}",
            c.version,
            c.lang,
            human_time(&c.at)
        )));
        lines.push(Line::Text(format!(
            "{ind}  Disclosure SHA-256: {}",
            c.sha256
        )));
        if let Some(r) = &c.ref_sha256 {
            lines.push(Line::Text(format!("{ind}  Reference text SHA-256: {r}")));
        }
    }
    if let Some(ts) = &s.timestamp {
        lines.push(Line::Text(format!(
            "{ind}RFC 3161 signature timestamp: {} by {} ({})",
            human_time(&ts.time),
            if ts.tsa_name.is_empty() {
                "?"
            } else {
                &ts.tsa_name
            },
            if ts.is_trusted() {
                "trusted"
            } else {
                "NOT trusted"
            }
        )));
    }
    if !s.valid && !s.detail.is_empty() {
        lines.push(Line::Text(format!("{ind}Detail: {}", s.detail)));
    }
}

/// What draws one character of the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Helvetica,
    Letters(Region),
    /// `?`, in Helvetica: the set has no such letter, its drawing is not at hand, or the
    /// certificate holds as many as it may.
    Nothing,
}

/// Draws the certificate's texts: in Helvetica, and the letters it lacks from the letter set.
struct Writer<'a> {
    book: &'a LetterBook,
    forms: LetterForms,
    typesetter: Typesetter<'a>,
    missing: BTreeSet<GroupAddress>,
}

impl<'a> Writer<'a> {
    fn new(book: &'a LetterBook, forms: LetterForms) -> Self {
        Writer {
            book,
            forms,
            typesetter: Typesetter::new(book),
            missing: BTreeSet::new(),
        }
    }

    /// The text of a line as it is drawn, and the region whose forms its letters take.
    fn text(&self, line: &Line) -> (String, Region) {
        let (text, forms) = match line {
            Line::Title(t) | Line::Heading(t) | Line::Text(t) => (t.as_str(), None),
            Line::Drawn(t, forms) => (t.as_str(), *forms),
            Line::Blank => ("", None),
        };
        let han = forms
            .and_then(LetterForms::region)
            .or(self.forms.region())
            .unwrap_or(Region::Sc);
        let text = typeset::compose(text);
        match Face::of(&text, Some(han)) {
            Face::Letters(region) => (text, region),
            Face::Helvetica => (text, han),
        }
    }

    /// Give the letters of a line that Helvetica lacks their places in the fonts, in the form asked
    /// for, else in any the document holds.
    fn reserve(&mut self, line: &Line) {
        let (text, region) = self.text(line);
        for c in text.chars().filter(|c| !in_helvetica(*c)) {
            let mut forms = std::iter::once(region).chain(Region::ALL);
            forms.any(|r| self.typesetter.reserve(c, r));
            if letters::covers(c) && self.book.get(c, region).is_none() {
                self.missing.insert(GroupAddress::of(c, region));
            }
        }
    }

    /// What draws `c`, once its line is reserved.
    fn source(&self, c: char, region: Region) -> Source {
        if in_helvetica(c) {
            return Source::Helvetica;
        }
        std::iter::once(region)
            .chain(Region::ALL)
            .find(|r| self.typesetter.has(c, *r))
            .map_or(Source::Nothing, Source::Letters)
    }

    /// Whether a line shows `?` in place of a letter.
    fn replaces(&self, line: &Line) -> bool {
        let (text, region) = self.text(line);
        text.chars()
            .any(|c| self.source(c, region) == Source::Nothing)
    }

    /// How much of a line's width a character takes, one of Helvetica counting as 1.
    fn units(&self, c: char, region: Region) -> f32 {
        match self.source(c, region) {
            Source::Letters(_) => {
                let points = f32::from(letters::width(c).unwrap_or(0)) * TEXT_SIZE / 1000.0;
                (points * WRAP as f32 / (PAGE_W - 2.0 * MARGIN)).max(1.0)
            }
            _ => 1.0,
        }
    }

    /// The operators that show a text from the current point, `font` being selected at
    /// [`TEXT_SIZE`].
    fn show(&mut self, text: &str, region: Region) -> String {
        let mut out = String::new();
        let mut current = None;
        let mut rest = text;
        while let Some(first) = rest.chars().next() {
            let source = self.source(first, region);
            let from_set = |s| matches!(s, Source::Letters(_));
            // One run: the same region's letters, or anything Helvetica draws.
            let end = rest
                .char_indices()
                .find(|(_, c)| {
                    let s = self.source(*c, region);
                    if from_set(source) {
                        s != source
                    } else {
                        from_set(s)
                    }
                })
                .map_or(rest.len(), |(i, _)| i);
            let (run, after) = rest.split_at(end);
            rest = after;
            match source {
                Source::Letters(r) => {
                    let size = format!("{TEXT_SIZE}");
                    out.push_str(&self.typesetter.show(run, r, &size, &mut current));
                }
                _ => {
                    if current.take().is_some() {
                        out.push_str(&format!("/F1 {TEXT_SIZE} Tf\n"));
                    }
                    out.push_str(&format!("({}) Tj\n", winansi_literal(run)));
                }
            }
        }
        out
    }
}

/// Whether the certificate draws `c` in Helvetica, whatever the letters at hand.
fn in_helvetica(c: char) -> bool {
    c.is_whitespace() || c == '?' || drawable(c) != '?'
}

/// Greedy word wrap at `width`, `units` giving how much of it a character takes.
fn wrap(s: &str, width: usize, units: impl Fn(char) -> f32) -> Vec<String> {
    let spaces = s.chars().take(width / 2).take_while(|c| *c == ' ');
    let indent: String = spaces.collect();
    let width = width as f32;
    let length = |s: &str| s.chars().map(&units).sum::<f32>();
    let room = width - length(&indent);
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        // A word wider than a line fills lines of its own; its end goes on as a word.
        let (mut from, mut taken) = (0, 0.0);
        for (i, c) in word.char_indices() {
            let wide = units(c);
            if i > from && taken + wide > room {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                out.push(format!("{indent}{}", &word[from..i]));
                (from, taken) = (i, 0.0);
            }
            taken += wide;
        }
        let word = &word[from..];
        if length(&cur) + taken + 1.0 > width && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if cur.is_empty() {
            cur = format!("{indent}{word}");
        } else {
            cur.push(' ');
            cur.push_str(word);
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

/// Lay out `lines` on US-Letter pages and serialize a complete PDF.
fn layout_pdf(lines: &[Line], product: &str, mut writer: Writer) -> Certificate {
    // (font resource, size, text) per physical line, then paginate.
    let mut phys: Vec<(&str, f32, String, Region)> = Vec::new();
    for l in lines {
        match l {
            Line::Title(t) => phys.push(("F2", 16.0, t.clone(), Region::Sc)),
            Line::Heading(t) => phys.push(("F2", 11.0, t.clone(), Region::Sc)),
            Line::Text(_) | Line::Drawn(..) => {
                let (text, region) = writer.text(l);
                for w in wrap(&text, WRAP, |c| writer.units(c, region)) {
                    phys.push(("F1", TEXT_SIZE, w, region));
                }
            }
            Line::Blank => phys.push(("F1", TEXT_SIZE, String::new(), Region::Sc)),
        }
    }
    let per_page = ((PAGE_H - 2.0 * MARGIN) / LINE) as usize;
    let pages: Vec<&[(&str, f32, String, Region)]> = phys.chunks(per_page.max(1)).collect();
    let n_pages = pages.len().max(1);

    // Object layout: 1 catalog, 2 pages, 3 F1, 4 F2, then (page, content) pairs.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids: Vec<String> = (0..n_pages).map(|i| format!("{} 0 R", 5 + 2 * i)).collect();
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            n_pages
        )
        .into_bytes(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    // Then the letter fonts, which every page may name, so the pages' texts come first.
    let mut contents = Vec::new();
    for page_lines in &pages {
        let mut cs = String::new();
        let mut y = PAGE_H - MARGIN;
        for (font, size, text, region) in page_lines.iter() {
            if !text.is_empty() {
                let shown = writer.show(text, *region);
                cs.push_str(&format!(
                    "BT /{font} {size} Tf {MARGIN} {y:.1} Td {} ET\n",
                    shown.trim_end()
                ));
            }
            y -= LINE;
        }
        contents.push(cs);
    }
    let missing = writer.missing.into_iter().collect();
    // Every letter shown has its drawing, and no more than fit were shown.
    let fonts = writer.typesetter.finish().unwrap_or_default();
    let mut font_resources = String::new();
    let mut letter_objects = Vec::new();
    for (i, letters) in fonts.iter().enumerate() {
        let id = 5 + 2 * n_pages + letter_objects.len();
        font_resources.push_str(&format!(" /L{i} {id} 0 R"));
        let drawing = |n: usize| (id + 2 + n) as u32;
        let drawings: Vec<u32> = (0..letters.len()).map(drawing).collect();
        letter_objects.push(typeset::font_object(letters, &drawings, id as u32 + 1));
        letter_objects.push(typeset::to_unicode_object(letters));
        letter_objects.extend(letters.iter().map(|l: &&Letter| typeset::letter_object(l)));
    }
    for (i, mut cs) in contents.into_iter().enumerate() {
        cs.push_str(&format!(
            "BT /F1 8 Tf {MARGIN} 30 Td ({} certificate of completion - page {} of {}) Tj ET\n",
            winansi_literal(product),
            i + 1,
            n_pages
        ));
        let content_id = 6 + 2 * i;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R{font_resources} >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", cs.len()).into_bytes();
        stream.extend_from_slice(cs.as_bytes());
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);
    }
    objects.append(&mut letter_objects);

    let mut buf: Vec<u8> = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(buf.len());
        buf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(b"\nendobj\n");
    }
    let xref = buf.len();
    let size = objects.len() + 1;
    buf.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
    for off in offsets {
        buf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    buf.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    Certificate { pdf: buf, missing }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_breaks_long_lines_and_words() {
        let w = wrap(&"word ".repeat(50), 20, |_| 1.0);
        assert!(w.iter().all(|l| l.chars().count() <= 20));
        let w = wrap(&"x".repeat(45), 20, |_| 1.0);
        assert_eq!(w.len(), 3);
        let w = wrap(&format!("  ab {} cd", "x".repeat(45)), 20, |_| 1.0);
        let x = "x".repeat(18);
        assert_eq!(
            w,
            [
                "  ab",
                &format!("  {x}"),
                &format!("  {x}"),
                "  xxxxxxxxx cd"
            ]
        );
        // The width of each character is asked for a few times at most, and an indent stays short.
        let asked = std::cell::Cell::new(0);
        let long = " ".repeat(5_000) + &"x".repeat(100_000);
        let w = wrap(&long, 20, |_| {
            asked.set(asked.get() + 1);
            1.0
        });
        assert!(asked.get() <= 200_000, "{}", asked.get());
        // At most half of a line is its indent.
        assert!(w.iter().map(String::len).sum::<usize>() <= 200_000);
    }

    /// The text of a certificate of one line, `Han` letters written as they are and the rest as
    /// its codes, and whether it has the note on letters shown as `?`.
    fn drawn(n: usize, size: usize) -> (usize, usize, bool) {
        let han: Vec<char> = ('\u{4E00}'..).take(n).collect();
        let letter = |c: &char| letters::unproven(*c, letters::ALL_REGIONS, size);
        let book = LetterBook::new(han.iter().map(letter));
        // Each letter twice: a letter has one place, and one that has none is `?` both times.
        let text: String = han.iter().chain(&han).collect();
        let c = finish(vec![Line::Text(text)], "SignPDF", &book, LetterForms::Sc);
        assert!(c.missing.is_empty());
        let doc = lopdf::Document::load_mem(&c.pdf).unwrap();
        let pages = doc.get_pages().into_values();
        let content: Vec<u8> = pages
            .flat_map(|p| doc.get_page_content(p).unwrap())
            .collect();
        let content = String::from_utf8_lossy(&content).into_owned();
        let codes = content
            .split('<')
            .skip(1)
            .map(|s| s.find('>').unwrap() / 2)
            .sum();
        let marks: usize = content
            .split("Tj")
            .filter_map(|s| s.rsplit_once('(')?.1.trim_end().strip_suffix(')'))
            .filter(|s| s.chars().all(|c| c == '?'))
            .map(str::len)
            .sum();
        (codes, marks, content.contains("could not be drawn"))
    }

    #[test]
    fn a_letter_past_the_most_a_certificate_holds_is_a_question_mark_and_said() {
        let most = letters::MAX_LETTERS;
        assert_eq!(drawn(most, 1), (2 * most, 0, false));
        assert_eq!(drawn(most + 1, 1), (2 * most, 2, true));
        // The same for the bytes of the drawings: eight of 1 MiB.
        assert_eq!(drawn(8, 1 << 20), (16, 0, false));
        assert_eq!(drawn(9, 1 << 20), (16, 2, true));
    }

    #[test]
    fn a_number_value_is_printed_as_the_field_draws_it() {
        use crate::model::{Field, FieldType, Rect};
        use crate::numbers::{NumberFormat, NumberStyle};
        let field = |t: FieldType, value: &str, number_format: Option<NumberFormat>| Field {
            id: "f1".into(),
            field_type: t,
            page: 0,
            rect: Rect {
                x: 10.0,
                y: 10.0,
                w: 100.0,
                h: 20.0,
            },
            assigned_signer: "s1".into(),
            required: false,
            value: Some(value.into()),
            label: None,
            group: None,
            options: None,
            date_format: None,
            signing_date: false,
            number_format,
            value_format: None,
            length: None,
            check_message: None,
            formula: None,
            name: None,
            condition: None,
            prefill: None,
            payment: None,
        };
        let usd = NumberFormat {
            decimals: 2,
            style: NumberStyle::CommaPoint,
            currency: Some("USD".into()),
            ..Default::default()
        };
        assert_eq!(
            value_as_drawn(&field(FieldType::Number, "1850.00", Some(usd.clone()))),
            "USD 1,850.00"
        );
        assert_eq!(
            value_as_drawn(&field(FieldType::Formula, "-1234.50", Some(usd))),
            "USD -1,234.50"
        );
        let euro = NumberFormat {
            decimals: 2,
            style: NumberStyle::PointComma,
            currency: None,
            ..Default::default()
        };
        assert_eq!(
            value_as_drawn(&field(FieldType::Number, "1850.5", Some(euro))),
            "1.850,5"
        );
        // Other kinds keep the stored value.
        assert_eq!(
            value_as_drawn(&field(FieldType::Text, "1850.00", None)),
            "1850.00"
        );
    }

    #[test]
    fn renders_a_parseable_multi_page_pdf() {
        let mut report = VerificationReport {
            document_sha256: "ab".repeat(32),
            ..Default::default()
        };
        for i in 0..200 {
            report
                .messages
                .push(format!("message {i} (with parens) and \\ backslash"));
        }
        let pdf = render(&report);
        let doc = lopdf::Document::load_mem(&pdf).expect("certificate must parse");
        assert!(doc.get_pages().len() >= 3);
    }
}
