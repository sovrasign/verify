//! What a document signed on a **public form** says about itself: a form that many people open with
//! the same link, whose first signer is nobody in particular until they sign.
//!
//! The document format knows no forms. A host that publishes them puts the form's own page in
//! [`crate::model::Envelope::service_link`], as `<page>#<form id>.<version>`, and tells the
//! certificate of completion which page is its own
//! ([`crate::certificate::completion_certificate_for_form`]). Everything else here is read from the
//! verified document: the slot left open, and the fields that later signers filled in after its
//! signer signed. A document the verifier found wrong, or one whose slots don't fit, is no form.

use crate::form;
use crate::messages;
use crate::model::{Envelope, Field, FieldType, RecordKind, Signer, SlotAction};
use crate::util::{rfc3339_from_unix, unix_from_rfc3339};
use crate::workflow::{SignatureStatus, VerificationReport};

/// What [`crate::oidc::IdentityPolicy::weaknesses`] says about a slot that anyone may fill.
const OPEN_SLOT: &str = "does not pin an email, domain, tenant or subject";

/// How the certificate calls the signer of the open slot: the slot's own name is a placeholder.
const FIRST_SIGNER: &str = "First signer";

/// A public form's facts, all from the verified document ([`PublicForm::of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicForm {
    /// The form's version, as the preparer's link states it.
    pub version: u32,
    /// The slot nobody was named for in advance: the first to sign.
    pub first_signer: String,
    /// By later signer or approver (slot id), the names of the fields they filled in after the first signer
    /// signed, in the document's order.
    pub filled_after: Vec<(String, Vec<String>)>,
    /// The closing date sealed in the document (RFC 3339, UTC), when no trusted timestamp shows that every
    /// signature was made before it.
    pub closing_unproven: Option<String>,
}

impl PublicForm {
    /// The form that `report`'s document is a copy of, when the preparer's link is `page` followed
    /// by `#<form id>.<version>`, the document is valid, and its first slot, and no other, was left
    /// open to anyone, who signs there and does not approve.
    pub fn of(report: &VerificationReport, page: &str) -> Option<PublicForm> {
        let env = report.envelope.as_ref().filter(|_| report.valid)?;
        let version = version_of(report.service_link.as_deref()?, page)?;
        let mut open = env.signers.iter().filter(|s| is_open(s));
        let first = open.next().filter(|_| open.next().is_none())?;
        if first.action != SlotAction::Sign
            || !first.handle.trim().is_empty()
            || env
                .signers
                .iter()
                .any(|s| s.id != first.id && s.order <= first.order)
        {
            return None;
        }
        Some(PublicForm {
            version,
            first_signer: first.id.clone(),
            filled_after: filled_after(report, env, &first.id),
            closing_unproven: closing_unproven(report, env),
        })
    }

    /// `report` as the certificate prints it. The first signer is called that, with the address
    /// they proved when they signed, instead of the slot's placeholder; and the warning that their
    /// slot names nobody is left out, because the form's own lines say so.
    pub(crate) fn named(&self, report: &VerificationReport) -> VerificationReport {
        let mut out = report.clone();
        let proven = signature_of(report, &self.first_signer).map(|s| s.idp_email.clone());
        if let Some(slot) = out
            .envelope
            .iter_mut()
            .flat_map(|e| &mut e.signers)
            .find(|s| s.id == self.first_signer)
        {
            slot.name = FIRST_SIGNER.into();
            slot.handle = proven
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| "not named in advance".into());
        }
        let said = |w: &String| {
            report.findings.iter().any(|f| {
                f.text == *w
                    && f.code == messages::SLOT_POLICY_WEAK.code
                    && f.signer.as_ref() == Some(&self.first_signer)
                    && f.text.contains(&format!(": {OPEN_SLOT}"))
            })
        };
        out.warnings.retain(|w| !said(w));
        out
    }

    /// The names of the fields that whoever completed slot `signer` filled in after the first signer
    /// signed.
    pub(crate) fn filled_by(&self, signer: &str) -> Option<&[String]> {
        self.filled_after
            .iter()
            .find(|(s, _)| s == signer)
            .map(|(_, names)| names.as_slice())
    }
}

/// The version in `link`, when it is `page` followed by `#<form id>.<version>`.
fn version_of(link: &str, page: &str) -> Option<u32> {
    let (id, version) = link
        .strip_prefix(page)
        .filter(|_| !page.is_empty())?
        .strip_prefix('#')?
        .split_once('.')?;
    let plain =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let digits = version.bytes().all(|b| b.is_ascii_digit()) && !version.starts_with('0');
    (plain(id) && digits)
        .then(|| version.parse().ok())
        .flatten()
}

fn is_open(s: &Signer) -> bool {
    s.identity_policy
        .weaknesses()
        .iter()
        .any(|w| w.starts_with(OPEN_SLOT))
}

fn signature_of<'a>(report: &'a VerificationReport, signer: &str) -> Option<&'a SignatureStatus> {
    report.signatures.iter().find(|s| s.signer_id == signer)
}

fn closing_unproven(report: &VerificationReport, env: &Envelope) -> Option<String> {
    let closes = unix_from_rfc3339(env.policy.expiry.as_deref()?)?;
    let in_time = |s: &SignatureStatus| {
        // The verifier holds a signature's own trusted timestamp to the date itself.
        s.time_source == "tsa"
            || s.existed_before
                .as_ref()
                .and_then(|e| unix_from_rfc3339(&e.time))
                .is_some_and(|t| t <= closes)
    };
    (!report.signatures.iter().all(in_time)).then(|| rfc3339_from_unix(closes))
}

/// By later signer or approver, what they filled in after the first signer signed.
/// `report.signatures` is in signing order.
fn filled_after(
    report: &VerificationReport,
    env: &Envelope,
    first: &str,
) -> Vec<(String, Vec<String>)> {
    let signed = RecordKind::Signed.as_str();
    report
        .signatures
        .iter()
        .skip_while(|s| s.signer_id != first || s.kind != signed)
        .skip(1)
        .filter(|s| s.kind == signed || s.kind == RecordKind::Approved.as_str())
        .filter_map(|s| {
            let slot = env.signers.iter().find(|x| x.id == s.signer_id)?;
            let mut names: Vec<String> = Vec::new();
            for f in env.fields.iter().filter(|f| f.assigned_signer == slot.id) {
                if !filled_in(f) || was_there(report, f) || says_who(f, slot, &s.idp_email) {
                    continue;
                }
                // A choice of a radio group is called by the group's name.
                let name = match &f.group {
                    Some(group) if f.field_type == FieldType::Radio => group.clone(),
                    _ => form::display_name(f),
                };
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            (!names.is_empty()).then(|| (slot.id.clone(), names))
        })
        .collect()
}

/// The signer gave this field its content. Not what the engine or the act of signing puts there: a
/// signature, initials, the date signed, a formula's result, a payment.
fn filled_in(f: &Field) -> bool {
    let value = f.value.as_deref().unwrap_or("");
    match f.field_type {
        FieldType::Text | FieldType::Multiline | FieldType::Number | FieldType::Dropdown => {
            !value.is_empty()
        }
        FieldType::Date => !f.signing_date && !value.is_empty(),
        FieldType::Checkbox | FieldType::Radio => value == "true",
        _ => false,
    }
}

/// The first signer read this value: the preparer filled it in, and its signer left it.
fn was_there(report: &VerificationReport, f: &Field) -> bool {
    report
        .form
        .iter()
        .flat_map(|form| &form.prefilled)
        .any(|p| p.field == f.id && !p.changed)
}

/// The field repeats the signer's own name (as sealed for their slot) or the address they proved:
/// who signs, not something the first signer had left to learn.
fn says_who(f: &Field, slot: &Signer, email: &str) -> bool {
    let words = |s: &str| {
        let words: Vec<&str> = s.split_whitespace().collect();
        words.join(" ").to_lowercase()
    };
    let value = words(f.value.as_deref().unwrap_or(""));
    f.field_type == FieldType::Text && (value == words(&slot.name) || value == words(email))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forms_link_is_its_page_an_id_and_a_version() {
        const PAGE: &str = "https://forms.example.com/about";
        let id = "0b2f7a52-6f0f-4c0e-9a3e-5d1f6f1f2a3b";
        assert_eq!(version_of(&format!("{PAGE}#{id}.12"), PAGE), Some(12));
        for (link, page) in [
            (format!("{PAGE}#{id}"), PAGE),
            (format!("{PAGE}#{id}.0"), PAGE),
            (format!("{PAGE}#{id}."), PAGE),
            (format!("{PAGE}#{id}.1&x"), PAGE),
            (format!("{PAGE}#.1"), PAGE),
            (format!("{PAGE}/more#{id}.1"), PAGE),
            (format!("https://other.example.com/about#{id}.1"), PAGE),
            (format!("#{id}.1"), ""),
        ] {
            assert_eq!(version_of(&link, page), None, "{link}");
        }
    }
}
