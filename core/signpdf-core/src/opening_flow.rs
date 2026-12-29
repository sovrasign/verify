//! Confirmed at opening (envelope schema 14, design `signer-confirm-first` §10, §12, §13): the
//! sign path of an `opening-v1` record, the intent digest, the closed set of changes of a signer
//! revision (checked by rebuilding the revision from its record), the external-key steps, and
//! the verifiers' checks of an `opening-v1` record.
//!
//! A child of [`crate::workflow`]: it uses the workflow's private helpers.

use std::collections::VecDeque;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::HostState;
use crate::letters::typeset::letters_of_increment;
use crate::oidc::Method;
use crate::opening::{
    self as op, BindingReport, IdentityBinding, Intent, IntentAction, IntentAttachment,
    OpeningExchange, OpeningIdentity, OpeningSigningInput, OpeningTerms, OpeningTuple,
    TokenFailure, TokenRules, VerifiedOpeningToken,
};
use crate::pades::AddedFile;

/// The end of the audit sentence of a record confirmed at opening (§12).
pub(super) const AUDIT_CONFIRMED_AT_OPENING: &str = "; confirmed at opening";

/// Who signs, as the sign path established it, and what the record keeps of the proof.
pub(super) struct SignerProof {
    pub identity: VerifiedIdentity,
    pub signer_id: String,
    pub id_token: String,
    pub idp_jwk: String,
    pub audience: String,
    pub binding: Option<IdentityBinding>,
}

/// How a record binds its identity, as the verifiers dispatch on it (§13).
pub(super) enum Mode<'a> {
    Document,
    Opening(&'a IdentityBinding),
    Unknown(&'a str),
}

pub(super) fn mode_of(r: &SignatureRecord) -> Mode<'_> {
    match &r.binding {
        None => Mode::Document,
        Some(b) if b.mode == op::BINDING_OPENING_V1 => Mode::Opening(b),
        Some(b) => Mode::Unknown(&b.mode),
    }
}

/// An `opening-v1` integrity failure: the signature is invalid, with this code.
#[derive(Debug)]
pub(super) struct OpeningFail(pub &'static MessageCode, pub String);

fn fail<T>(
    code: &'static MessageCode,
    why: impl Into<String>,
) -> std::result::Result<T, OpeningFail> {
    Err(OpeningFail(code, why.into()))
}

/// The action a record (or a sign request) stands for: `decline` when declined, else what the
/// prepared terms say completes the slot. From version 19 that is the slot's `action`; before, a
/// slot whose role is `approver` confirms `approve` (and its record is `signed`), any other
/// `sign`.
pub(super) fn record_action(env: &Envelope, signer_id: &str, declined: bool) -> IntentAction {
    if declined {
        return IntentAction::Decline;
    }
    match env.signer(signer_id) {
        Some(s) if env.schema_version >= schema::APPROVAL_FROM => match s.action {
            SlotAction::Sign => IntentAction::Sign,
            SlotAction::Approve => IntentAction::Approve,
        },
        Some(s) if s.role == "approver" => IntentAction::Approve,
        _ => IntentAction::Sign,
    }
}

/// The prepared terms allow confirming at opening (§13 check 1): version 14, `opening` with
/// `confirm_first`, required signature timestamps.
fn opening_terms(env: &Envelope) -> std::result::Result<&OpeningTerms, String> {
    if env.schema_version < schema::OPENING_FROM {
        return Err(format!(
            "the envelope is of schema version {}: confirming at opening needs version {}",
            env.schema_version,
            schema::OPENING_FROM
        ));
    }
    let terms = env
        .opening
        .as_ref()
        .filter(|t| t.confirm_first)
        .ok_or("the prepared terms do not have signers confirm at opening")?;
    if env.policy.signature_timestamps != TimestampPolicy::Required {
        return Err(
            "confirming at opening needs required signature timestamps in the prepared terms"
                .into(),
        );
    }
    Ok(terms)
}

/// The `tid` claim of a compact JWS ID token, read without checking it (to pick a client
/// registration under Microsoft's templated issuer).
fn unverified_tid(id_token: &str) -> Option<String> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = op::from_b64url(payload)?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("tid")?.as_str().map(str::to_string)
}

/// Why a slot does not take a confirmation at opening (§13 check 2), if it does not.
fn slot_problem(slot: &Signer) -> Option<String> {
    let p = &slot.identity_policy;
    if p.confirm_at_signing {
        return Some(format!(
            "slot '{}' asks its signer to confirm again at signing",
            slot.id
        ));
    }
    if p.min_level > Level::L3 {
        return Some(format!(
            "slot '{}' needs a level above L3, which needs an extra check at signing",
            slot.id
        ));
    }
    // A phone code is proven by the phone attestation the record carries, bound to the
    // opening's key through the opening nonce (Run 72): it needs no confirmation at signing.
    if p.required_methods
        .iter()
        .any(|m| matches!(m, Method::IdDocument | Method::Qualified))
    {
        return Some(format!(
            "slot '{}' requires an extra check at signing",
            slot.id
        ));
    }
    None
}

// --- the intent digest (§10.3) ----------------------------------------------------------------

/// The values the intent lists: the slot's fields that hold a value after the revision, in field
/// order, except signature and initials stamps (the verified identity's text, checked with the
/// revision itself) and attachment fields (listed as attachments).
fn intent_values(env: &Envelope, signer_id: &str) -> Vec<(String, String)> {
    env.fields
        .iter()
        .filter(|f| f.assigned_signer == signer_id)
        .filter(|f| {
            !matches!(
                f.field_type,
                FieldType::Signature | FieldType::Initials | FieldType::Attachment
            )
        })
        .filter_map(|f| f.value.clone().map(|v| (f.id.clone(), v)))
        .collect()
}

/// The attachments the intent lists: each file of the slot's attachment fields, in field order,
/// with the name shown for it and its SHA-256.
fn intent_attachments(
    env: &Envelope,
    signer_id: &str,
) -> std::result::Result<Vec<IntentAttachment>, String> {
    let mut out = Vec::new();
    for f in env
        .fields
        .iter()
        .filter(|f| f.assigned_signer == signer_id && f.field_type == FieldType::Attachment)
    {
        let Some(value) = f.value.as_deref().filter(|v| !v.is_empty()) else {
            continue;
        };
        for file in attachments::parse_value(value)? {
            let sha256: [u8; 32] = hex::decode(&file.sha256)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("an attachment's SHA-256 is not 32 bytes of hex")?;
            out.push(IntentAttachment {
                field_id: f.id.clone(),
                name: file.name,
                sha256,
            });
        }
    }
    Ok(out)
}

/// The intent digest of the slot's state in `after` (§10.3).
fn intent_of(
    after: &Envelope,
    tenant: &str,
    signer_id: &str,
    action: IntentAction,
    base: [u8; 32],
    drawing: Option<&SignatureDrawing>,
    decline_reason: &str,
) -> std::result::Result<String, String> {
    let declined = action == IntentAction::Decline;
    let (values, attachments) = if declined {
        (Vec::new(), Vec::new())
    } else {
        (
            intent_values(after, signer_id),
            intent_attachments(after, signer_id)?,
        )
    };
    Ok(op::intent_sha256(&Intent {
        tenant,
        envelope_id: &after.envelope_id,
        signer_id,
        action,
        base_sha256: base,
        values,
        attachments,
        appearance_sha256: op::appearance_sha256(action, drawing.filter(|_| !declined)),
        decline_reason: if declined { decline_reason } else { "" },
    }))
}

/// The intent and base digests (lowercase hex) of signing `pdf` with `request` (§10.3, §14.1):
/// what the signing page sends to `/review` and `/finish`. `request.signer_id` names the slot;
/// `action` must be the one the request stands for (`decline` when it declines, `approve` for a
/// slot that approves, [`Signer::action`], whose request has `approve`). The values are the ones signing would write, the date fields
/// at the current date.
pub fn intent_digest_for_request(
    pdf: &[u8],
    request: &SignRequest,
    action: IntentAction,
) -> Result<(String, String)> {
    let env = read_envelope(pdf)?;
    intent_for_request(pdf, &env, request, action)
}

fn intent_for_request(
    pdf: &[u8],
    env: &Envelope,
    request: &SignRequest,
    action: IntentAction,
) -> Result<(String, String)> {
    let wf = |m: String| SignPdfError::Workflow(m);
    let terms = opening_terms(env).map_err(wf)?;
    let signer_id = request.signer_id.as_str();
    let slot = env
        .signer(signer_id)
        .filter(|s| s.status == SignerStatus::Pending)
        .ok_or_else(|| wf(format!("there is no pending slot '{signer_id}'")))?;
    let kind = requested_kind(env, &slot.id, request)?;
    let expected = record_action(env, &slot.id, request.decline);
    if expected != action {
        return Err(wf(format!(
            "the request stands for '{}', not '{}'",
            expected.as_str(),
            action.as_str()
        )));
    }
    let base: [u8; 32] = Sha256::digest(pdf).into();
    let now = now_rfc3339();
    let drawing =
        signer_drawing(request, env.schema_version)?.filter(|_| kind != RecordKind::Approved);
    let mut after = env.clone();
    if action != IntentAction::Decline {
        if let Some(d) = &drawing {
            d.validate().map_err(wf)?;
        }
        // The stamps take the verified identity, unknown before signing: they are not in the
        // intent (the revision check holds them to the identity), so any text does here.
        let mut stamp = |env: &mut Envelope| -> Result<()> {
            for f in env.fields.iter_mut().filter(|f| {
                f.assigned_signer == signer_id
                    && matches!(f.field_type, FieldType::Signature | FieldType::Initials)
            }) {
                f.value.get_or_insert_with(|| "-".to_string());
            }
            Ok(())
        };
        fill_signer_fields(&mut after, signer_id, request, &now, &mut stamp)?;
    }
    // The record keeps the drawing only in the signer's own box (as sign does).
    let drawing = drawing
        .filter(|_| primary_signature_field(env, signer_id).is_some())
        .filter(|_| records_drawing(env.schema_version));
    let intent = intent_of(
        &after,
        &terms.tenant,
        signer_id,
        action,
        base,
        drawing.as_ref(),
        request.reason.as_deref().unwrap_or_default(),
    )
    .map_err(wf)?;
    Ok((intent, hex::encode(base)))
}

/// The signer revision of record `revision` (0-based, as records number them) in `pdf`: its
/// base (the bytes it appends to), its end, its envelope and its record.
struct SignerRevision<'a> {
    base: &'a [u8],
    actual: &'a [u8],
    env: Envelope,
    record: SignatureRecord,
    pades: PadesValidation,
}

fn signer_revision(pdf: &[u8], revision: u32) -> Result<SignerRevision<'_>> {
    let wf = |m: String| SignPdfError::Workflow(m);
    let last = read_envelope(pdf)?;
    let rec = last
        .signatures
        .get(revision as usize)
        .ok_or_else(|| wf(format!("the envelope has no record {revision}")))?;
    let start = usize::try_from(rec.signed_prefix_len)
        .ok()
        .filter(|s| *s <= pdf.len())
        .ok_or_else(|| wf("the record's base is longer than the file".into()))?;
    let scan = pades::pades_verify_all(pdf)?;
    let pades = scan
        .signatures
        .into_iter()
        .filter(|s| s.covered_end > start)
        .min_by_key(|s| s.covered_end)
        .ok_or_else(|| wf("no signature ends the revision".into()))?;
    let actual = pdf
        .get(..pades.covered_end)
        .ok_or_else(|| wf("the revision is cut short".into()))?;
    let env = read_envelope(actual)?;
    let record = env
        .signatures
        .get(revision as usize)
        .cloned()
        .filter(|r| r == rec)
        .ok_or_else(|| wf(format!("record {revision} is not the revision's own")))?;
    Ok(SignerRevision {
        base: &pdf[..start],
        actual,
        env,
        record,
        pades,
    })
}

/// The decline reason a revision's signature dictionary gives (`Declined: <reason>`).
fn decline_reason(reason: Option<&str>) -> Option<String> {
    reason
        .and_then(|r| r.strip_prefix("Declined: "))
        .map(str::to_string)
}

/// The reason an approval's signature dictionary gives (`Approved`, `Approved: <reason>`), as its
/// request gave it. Any other text stays as it is: the rebuilt revision then differs.
fn approval_reason(reason: Option<String>) -> Option<String> {
    match reason.as_deref() {
        Some("Approved") => None,
        Some(r) => Some(r.strip_prefix("Approved: ").unwrap_or(r).to_string()),
        None => None,
    }
}

/// The intent of a signed revision (§10.3), as the service checks it at upload and the
/// verifiers recompute it: `(signer_id, intent_sha256, base_sha256)`, lowercase hex.
pub fn intent_digest_of_revision(pdf: &[u8], revision: u32) -> Result<(String, String, String)> {
    let rev = signer_revision(pdf, revision)?;
    let base = read_envelope(rev.base)?;
    let reason = pades::signature_reason(rev.actual, rev.pades.byte_range)?;
    let (intent, base_hex) = revision_intent(&base, &rev.env, &rev.record, rev.base, reason)
        .map_err(SignPdfError::Workflow)?;
    Ok((rev.record.signer_id, intent, base_hex))
}

fn revision_intent(
    e0: &Envelope,
    after: &Envelope,
    rec: &SignatureRecord,
    base: &[u8],
    reason: Option<String>,
) -> std::result::Result<(String, String), String> {
    let terms = opening_terms(e0)?;
    let action = record_action(e0, &rec.signer_id, rec.kind == RecordKind::Declined);
    let base: [u8; 32] = Sha256::digest(base).into();
    let reason = decline_reason(reason.as_deref()).unwrap_or_default();
    let intent = intent_of(
        after,
        &terms.tenant,
        &rec.signer_id,
        action,
        base,
        rec.drawing.as_ref(),
        &reason,
    )?;
    Ok((intent, hex::encode(base)))
}

// --- the closed set of changes: rebuilding the revision (§10.3) --------------------------------

/// Check that signer revision `revision` of `pdf` is exactly what the engine writes for its
/// record (§10.3, both binding modes, version 14): the engine rebuilds the revision from its
/// base, the values, files and drawing it records, the recorded identity token, the audit
/// entry's consent and the record's and audit entry's own signatures, at the recorded signing
/// time, and the rebuilt bytes must equal the revision's outside the CMS (`/Contents`). Any
/// other object, a changed object, another appearance, font, action or name fails it.
pub fn signer_increment_check(pdf: &[u8], revision: u32) -> Result<()> {
    let rev = signer_revision(pdf, revision)?;
    let audit = pades::audit_increment(rev.base, rev.actual).unwrap_or_default();
    rebuild_check(
        rev.base,
        rev.actual,
        &rev.pades,
        &rev.env,
        &rev.record,
        &audit.added_files,
        !audit.listed_files.is_empty(),
    )
    .map_err(SignPdfError::Workflow)
}

/// [`signer_increment_check`] on a parsed revision. `listed`: whether the revision lists its
/// signer's files in the catalog (`pades::IncrementAudit::listed_files`); the rebuild does as it
/// did, since the engine lists them only from December 2026 (both forms are what the engine
/// writes).
pub(super) fn rebuild_check(
    base: &[u8],
    actual: &[u8],
    pades: &PadesValidation,
    env: &Envelope,
    rec: &SignatureRecord,
    files: &[AddedFile],
    listed: bool,
) -> std::result::Result<(), String> {
    let refused = "the revision is not what the engine writes for its signer's recorded values: \
                   it adds or changes something else";
    let entry = env
        .audit_log
        .last()
        .filter(|e| e.actor_fingerprint == rec.fingerprint)
        .ok_or("the revision's audit entry is not its signer's")?;
    let reason = pades::signature_reason(actual, pades.byte_range).map_err(|e| e.to_string())?;
    // The room for a signature timestamp changes only the size of `/Contents` (the policy's
    // departures are reported on their own, as warnings). The rebuild reserves the revision's own
    // size, one the engine reserves: sizing it again from a trial signature can round differently
    // (the rebuild's host key signs the trial with placeholders, shorter than real signatures).
    let hex_len = usize::try_from(pades.byte_range[2] - pades.byte_range[0] - pades.byte_range[1])
        .ok()
        .and_then(|gap| gap.checked_sub(2))
        .filter(|&n| pades::is_reserved_contents_hex_len(n))
        .ok_or(refused)?;
    // The letters the revision holds, each proven to be the set's: the rebuild draws with them.
    let book = if rec.letters.is_some() {
        letters_of_increment(actual, base.len())
    } else {
        LetterBook::default()
    };
    let room = matches!(env.policy.signature_timestamps, TimestampPolicy::Required);
    let rebuilt = pades::with_contents_hex_len(hex_len, || {
        pades::with_file_listing(listed, || {
            rebuild(base, env, rec, entry, reason.clone(), files, book, room)
        })
    })?;
    if same_outside_contents(base.len(), actual, &rebuilt, pades.byte_range) {
        return Ok(());
    }
    Err(refused.into())
}

/// `base ‖ increment` equals `actual` except inside the signature's `/Contents` (the gap of
/// `byte_range`).
fn same_outside_contents(
    start: usize,
    actual: &[u8],
    increment: &[u8],
    byte_range: [i64; 4],
) -> bool {
    let (Ok(gap_start), Ok(gap_end)) = (
        usize::try_from(byte_range[0].saturating_add(byte_range[1])),
        usize::try_from(byte_range[2]),
    ) else {
        return false;
    };
    if start + increment.len() != actual.len()
        || gap_start < start
        || gap_end < gap_start
        || gap_end > actual.len()
    {
        return false;
    }
    actual[start..gap_start] == increment[..gap_start - start]
        && actual[gap_end..] == increment[gap_end - start..]
}

/// Rebuild a signer revision from what it records (see [`signer_increment_check`]).
#[allow(clippy::too_many_arguments)]
fn rebuild(
    base: &[u8],
    env: &Envelope,
    rec: &SignatureRecord,
    entry: &AuditEntry,
    reason: Option<String>,
    files: &[AddedFile],
    book: LetterBook,
    reserve_timestamp: bool,
) -> std::result::Result<Vec<u8>, String> {
    let base_env = read_envelope(base).map_err(|e| e.to_string())?;
    let declined = rec.kind == RecordKind::Declined;
    let mut request = SignRequest {
        signer_id: rec.signer_id.clone(),
        decline: declined,
        approve: rec.kind == RecordKind::Approved,
        reason: match rec.kind {
            RecordKind::Signed => reason,
            RecordKind::Approved => approval_reason(reason),
            RecordKind::Declined => decline_reason(reason.as_deref()),
        },
        timestamp_token: rec.timestamp_token.clone(),
        utc_offset_minutes: rec.utc_offset.as_deref().and_then(dates::parse_utc_offset),
        esign_consent: entry.esign_consent.clone(),
        initials: rec.initials.clone(),
        attestations: rec.attestations.clone(),
        letter_forms: rec.letters,
        ..Default::default()
    };
    match &rec.drawing {
        Some(SignatureDrawing::Drawn { strokes }) => {
            request.drawn_signature = Some(strokes.clone())
        }
        Some(SignatureDrawing::Typed { paths }) => request.typed_signature = Some(paths.clone()),
        None => {}
    }
    if !declined {
        for f in env
            .fields
            .iter()
            .filter(|f| f.assigned_signer == rec.signer_id)
        {
            let skip = matches!(
                f.field_type,
                FieldType::Signature
                    | FieldType::Initials
                    | FieldType::Formula
                    | FieldType::Attachment
            ) || (f.field_type == FieldType::Date && f.signing_date);
            if let (false, Some(v)) = (skip, &f.value) {
                request.field_values.push((f.id.clone(), v.clone()));
            }
            if f.field_type != FieldType::Attachment {
                continue;
            }
            let Some(value) = f.value.as_deref().filter(|v| !v.is_empty()) else {
                continue;
            };
            for (i, listed) in attachments::parse_value(value)?.into_iter().enumerate() {
                let name = attachments::filespec_name(&f.id, i);
                let file = files
                    .iter()
                    .find(|a| a.name == name)
                    .ok_or_else(|| format!("the revision does not embed the file '{name}'"))?;
                request.attachments.push(AttachmentUpload {
                    field_id: f.id.clone(),
                    name: listed.name,
                    media_type: listed.media_type,
                    data: file.bytes.clone(),
                });
            }
        }
    }
    let at = unix_from_rfc3339(&rec.signed_at).ok_or("the record's signing time is unreadable")?;
    // The identity the record names; the identity checks judge it on their own.
    let jwks = jwks_from_jwk_json(&rec.idp_jwk).map_err(|e| e.to_string())?;
    let mut validation =
        Validation::new(vec![rec.idp_issuer.clone()], rec.idp_audience.clone(), at);
    validation.leeway_secs = i64::MAX / 4;
    let identity = oidc::verify_id_token(&rec.id_token, &jwks, &validation)
        .map_err(|e| format!("the record's identity token does not read: {e}"))?;
    let proof = SignerProof {
        identity,
        signer_id: rec.signer_id.clone(),
        id_token: rec.id_token.clone(),
        idp_jwk: rec.idp_jwk.clone(),
        audience: rec.idp_audience.clone(),
        binding: rec.binding.clone(),
    };
    let der = |b64: &str| -> std::result::Result<Signature, String> {
        crypto::b64_decode(b64)
            .ok()
            .and_then(|d| Signature::from_der(&d).ok())
            .ok_or_else(|| "a recorded signature is not DER".to_string())
    };
    let audit_signature = entry
        .signature
        .as_deref()
        .ok_or("the audit entry is not signed")?;
    let public = crypto::b64_decode(&rec.public_key).map_err(|e| e.to_string())?;
    let key = KeyPair::host(
        &public,
        HostState {
            replay: Some(VecDeque::from(vec![
                der(&rec.signature)?,
                der(audit_signature)?,
            ])),
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let digests = DocumentDigests::new(base);
    crate::util::frozen(at, || {
        pades::without_extra_objects(|| {
            sign_core(
                &digests,
                base_env,
                &key,
                &request,
                &proof,
                None,
                reserve_timestamp,
                book,
                &|_| {},
                &|_| {},
            )
        })
    })
    .map_err(|e| format!("the revision cannot be rebuilt: {e}"))
}

// --- the sign path of `opening-v1` --------------------------------------------------------------

/// Sign with a confirmation at opening (§10.5, §14.1): check the identity part and the manifest
/// against this document, key and request, and return who signs. Refuses: a version below 14,
/// terms without `confirm_first` or required timestamps, a slot of §9, a token not matching the
/// slot's pin, and any mismatch of the checks of §13 the engine can make without a trust store
/// (the manifest's signature and the trusted time are the service's and the verifiers').
pub(super) fn opening_signer(
    pdf: &[u8],
    env: &Envelope,
    request: &SignRequest,
    input: &OpeningSigningInput,
    signer_key: &KeyPair,
) -> Result<SignerProof> {
    let refuse = |f: OpeningFail| SignPdfError::Workflow(format!("{} ({})", f.1, f.0.code));
    if !request.id_token.is_empty() || !request.idp_jwk.is_empty() {
        return Err(refuse(OpeningFail(
            m::OPENING_MALFORMED,
            "a request confirmed at opening carries its token in the identity part only".into(),
        )));
    }
    let identity = OpeningIdentity::from_json(&input.identity)
        .map_err(|e| refuse(OpeningFail(m::OPENING_MALFORMED, e.to_string())))?;
    let exchange = OpeningExchange::from_bytes(&identity.exchange)
        .map_err(|e| refuse(OpeningFail(m::OPENING_MALFORMED, e.to_string())))?;
    let signer_id = exchange.recipient.clone();
    if !request.signer_id.is_empty() && request.signer_id != signer_id {
        return Err(refuse(OpeningFail(
            m::OPENING_CONTEXT_MISMATCH,
            format!(
                "the request names slot '{}', the confirmation slot '{signer_id}'",
                request.signer_id
            ),
        )));
    }
    if env
        .signer(&signer_id)
        .is_none_or(|s| s.status != SignerStatus::Pending)
    {
        return Err(refuse(OpeningFail(
            m::OPENING_CONTEXT_MISMATCH,
            format!("there is no pending slot '{signer_id}'"),
        )));
    }
    requested_kind(env, &signer_id, request)?;
    let action = record_action(env, &signer_id, request.decline);
    let mut named = request.clone();
    named.signer_id = signer_id.clone();
    let intent = match opening_terms(env) {
        Ok(_) => intent_for_request(pdf, env, &named, action).map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    let binding = IdentityBinding {
        mode: op::BINDING_OPENING_V1.into(),
        tenant: exchange.tenant.clone(),
        challenge: exchange.challenge.clone(),
        challenge_expires_at: op::rfc3339_seconds(exchange.challenge_expires_at),
        exchange: op::b64url(&identity.exchange),
        manifest: input.manifest.clone(),
    };
    let checked = check_opening(
        &OpeningInputs {
            env,
            envelope_id: &env.envelope_id,
            signer_id: &signer_id,
            public_key: &signer_key.public_b64(),
            action,
            binding: &binding,
            id_token: &identity.id_token,
            idp_jwk: &identity.idp_jwk,
            intent,
            record_idp: None,
        },
        None,
    )
    .map_err(refuse)?;
    // The level the slot asks for, as a verifier without a trust store computes it.
    let slot = env.signer(&signer_id).expect("checked above");
    super::signing_assessment(
        &checked.token.identity,
        &request.attestations,
        &slot.identity_policy,
    )
    .map_err(|why| refuse(OpeningFail(m::OPENING_RECIPIENT, why)))?;
    Ok(SignerProof {
        identity: checked.token.identity,
        signer_id,
        id_token: identity.id_token,
        idp_jwk: identity.idp_jwk,
        audience: checked.token.aud,
        binding: Some(binding),
    })
}

// --- the checks of `opening-v1` (§13) -------------------------------------------------------------

/// What an `opening-v1` record (or a sign request) brings to the checks.
pub(super) struct OpeningInputs<'a> {
    /// The prepared terms (the envelope as prepared).
    pub env: &'a Envelope,
    pub envelope_id: &'a str,
    pub signer_id: &'a str,
    /// The record's (the signing key's) public key, standard base64 SEC1.
    pub public_key: &'a str,
    pub action: IntentAction,
    pub binding: &'a IdentityBinding,
    pub id_token: &'a str,
    pub idp_jwk: &'a str,
    /// The recomputed `(intent_sha256, base_sha256)`, or why they cannot be.
    pub intent: std::result::Result<(String, String), String>,
    /// The record's `idp_issuer`, `idp_subject`, `idp_email`, `idp_audience` (verifiers).
    pub record_idp: Option<[&'a str; 4]>,
}

/// What the verifiers add: the trust store and the signature timestamp.
pub(super) struct VerifyContext<'a> {
    pub trust: &'a TrustStore,
    pub stamp: Option<&'a TimestampStatus>,
}

/// A record whose checks passed: the token, the exchange and the manifest, and, at
/// verification, why its identity is not trusted, if it is not (the trusted time, the
/// attestor), and S when trusted.
pub(super) struct OpeningChecked {
    pub token: VerifiedOpeningToken,
    pub exchange: OpeningExchange,
    pub untrusted: Option<(IdentityTrust, String)>,
    pub trusted_s: Option<i64>,
}

/// The checks of §13 in the order R3-06 asks: the clock-free ones first (terms, slot, decoding,
/// context, identity part, mirrors, recipient, manifest content, intent, the time arithmetic
/// that needs no clock), then the ones that read a time (the token's times, the manifest's
/// signature and key window, S against the grant). An integrity failure ends the checks; a trust
/// failure is kept and reported after every integrity check passed. Without `verify` (signing)
/// the manifest's signature and the trusted time are not checked.
pub(super) fn check_opening(
    i: &OpeningInputs<'_>,
    verify: Option<&VerifyContext<'_>>,
) -> std::result::Result<OpeningChecked, OpeningFail> {
    // 1. The terms.
    let terms = match opening_terms(i.env) {
        Ok(t) => t,
        Err(why) => return fail(m::OPENING_SCHEMA, why),
    };
    // 2. The slot.
    let Some(slot) = i.env.signer(i.signer_id) else {
        return fail(
            m::OPENING_CONTEXT_MISMATCH,
            format!("unknown slot '{}'", i.signer_id),
        );
    };
    if let Some(why) = slot_problem(slot) {
        return fail(m::OPENING_NOT_ALLOWED, why);
    }
    // 3. Strict decoding.
    let malformed = |why: String| OpeningFail(m::OPENING_MALFORMED, why);
    let b = i.binding;
    if b.mode != op::BINDING_OPENING_V1 {
        return fail(
            m::BINDING_UNKNOWN_MODE,
            format!("unknown binding mode '{}'", b.mode),
        );
    }
    let challenge: [u8; 32] = op::from_b64url(&b.challenge)
        .and_then(|c| c.try_into().ok())
        .filter(|_| op::b64url(&op::from_b64url(&b.challenge).unwrap_or_default()) == b.challenge)
        .ok_or_else(|| malformed("the binding's challenge is not 32 bytes of base64url".into()))?;
    let challenge_expires_at = op::parse_rfc3339_seconds(&b.challenge_expires_at)
        .ok_or_else(|| malformed("the binding's challenge_expires_at is not RFC 3339".into()))?;
    let exchange_bytes = op::from_b64url(&b.exchange)
        .filter(|x| op::b64url(x) == b.exchange)
        .ok_or_else(|| malformed("the binding's exchange is not base64url".into()))?;
    let (_kid, claims) = op::opening_manifest_decode(&b.manifest).map_err(malformed)?;
    let exchange = OpeningExchange::from_bytes(&exchange_bytes).map_err(|e| {
        // A word this build does not know, in a record the attestor of these terms signed for: a
        // newer service wrote it, and this build cannot judge it. Without that signature the
        // record is just not sound.
        let newer = verify.and_then(|v| {
            let word = OpeningExchange::unknown_via(&exchange_bytes)?;
            let s = v.stamp.filter(|t| t.is_trusted());
            let s = s.and_then(|t| unix_from_rfc3339(&t.time));
            let signed = op::manifest_check(&b.manifest, v.trust, &terms.attestor, s).is_ok()
                && claims.exchange_sha256 == sha256_hex(&exchange_bytes);
            signed.then_some(word)
        });
        match newer {
            Some(word) => OpeningFail(
                m::ERR_UNSUPPORTED_VERSION,
                format!("the '{word}' confirmation"),
            ),
            None => malformed(e.to_string()),
        }
    })?;
    if op::VIAS
        .iter()
        .any(|(v, from)| *v == exchange.via && *from > i.env.schema_version)
    {
        return fail(
            m::OPENING_MALFORMED,
            "the exchange record's via is not one of the document's version",
        );
    }
    let public_sec1 = STANDARD
        .decode(i.public_key)
        .map_err(|_| malformed("the record's public key is not base64".into()))?;

    // 4. Context, field by field.
    let ctx = |ok: bool, what: &str| {
        if ok {
            Ok(())
        } else {
            fail(
                m::OPENING_CONTEXT_MISMATCH,
                format!("the confirmation is for another {what}"),
            )
        }
    };
    ctx(
        b.tenant == exchange.tenant
            && exchange.tenant == claims.tenant
            && claims.tenant == terms.tenant,
        "tenant",
    )?;
    ctx(
        exchange.attestor == claims.iss && claims.iss == terms.attestor,
        "attestor",
    )?;
    ctx(
        exchange.envelope == claims.envelope && claims.envelope == i.envelope_id,
        "envelope",
    )?;
    ctx(
        exchange.recipient == claims.recipient && claims.recipient == i.signer_id,
        "recipient",
    )?;
    ctx(
        exchange.public_key == claims.public_key && claims.public_key == i.public_key,
        "key",
    )?;
    ctx(exchange.attempt == claims.attempt, "attempt")?;
    ctx(
        b.challenge == exchange.challenge && challenge_expires_at == exchange.challenge_expires_at,
        "challenge",
    )?;
    ctx(
        claims.exchange_sha256 == sha256_hex(&exchange_bytes),
        "exchange record",
    )?;

    // 5. The signature timestamp (verifiers): present, valid; trusted gives S.
    let mut untrusted: Option<(IdentityTrust, String)> = None;
    let mut trusted_s: Option<i64> = None;
    if let Some(v) = verify {
        let Some(stamp) = v.stamp else {
            return fail(
                m::OPENING_NO_SIGNATURE_TIMESTAMP,
                "the signature has no signature timestamp",
            );
        };
        if !(stamp.verified && stamp.signature_valid) {
            return fail(
                m::OPENING_TIMESTAMP_INVALID,
                "the signature timestamp is not valid over the signature",
            );
        }
        trusted_s = stamp
            .is_trusted()
            .then(|| unix_from_rfc3339(&stamp.time))
            .flatten();
    }

    // 7. The identity part.
    let identity = OpeningIdentity {
        id_token: i.id_token.to_string(),
        idp_jwk: i.idp_jwk.to_string(),
        exchange: exchange_bytes.clone(),
    };
    let token_sha = sha256_hex(i.id_token.as_bytes());
    if claims.identity_sha256 != op::opening_identity_digest(&identity)
        || exchange.id_token_sha256 != token_sha
        || claims.id_token_sha256 != token_sha
    {
        return fail(
            m::OPENING_IDENTITY_MISMATCH,
            "the identity part is not the one the manifest names",
        );
    }

    // 9 (first part). The manifest mirrors the exchange.
    if claims.idp_iss != exchange.idp_iss
        || claims.idp_sub != exchange.idp_sub
        || claims.match_rule != exchange.match_rule
        || claims.exchanged_at != exchange.exchanged_at
    {
        return fail(
            m::OPENING_EXCHANGE_MISMATCH,
            "the manifest does not mirror the exchange record",
        );
    }

    // 12. The manifest's content: the attested list (checked when decoding) and the action.
    if claims.action != i.action.as_str() {
        return fail(
            m::OPENING_MANIFEST_MISMATCH,
            format!(
                "the manifest authorizes '{}', the record is '{}'",
                claims.action,
                i.action.as_str()
            ),
        );
    }
    // 13. The record's payload names this manifest: the record signature covers
    //     `opening-v1:<SHA-256 of the manifest>`, checked with the record signature.

    // 14. The intent.
    match &i.intent {
        Ok((intent, base)) if *intent == claims.intent_sha256 && *base == claims.base_sha256 => {}
        Ok(_) => {
            return fail(
                m::OPENING_INTENT_CHANGED,
                "what was signed is not what the signer reviewed (the intent digest differs)",
            )
        }
        Err(why) => {
            return fail(
                m::OPENING_INTENT_CHANGED,
                format!("the intent cannot be recomputed: {why}"),
            )
        }
    }

    // 11 (no clock). The times among themselves, in checked arithmetic.
    let window = |ok: bool, why: &str| {
        if ok {
            Ok(())
        } else {
            fail(m::OPENING_WINDOW, why.to_string())
        }
    };
    let issued = exchange.challenge_issued_at;
    let span = challenge_expires_at.checked_sub(issued);
    window(
        span.is_some_and(|d| d > 0 && d <= op::OPENING_CHALLENGE_SECS),
        "the challenge's lifetime is not between 1 second and 10 minutes",
    )?;
    window(
        issued <= exchange.exchanged_at && exchange.exchanged_at <= challenge_expires_at,
        "the exchange is outside the challenge's lifetime",
    )?;
    let (prev, finish, grant) = (
        claims.previous_activity_at,
        claims.finish_authorized_at,
        claims.grant_expires_at,
    );
    window(
        exchange.exchanged_at <= prev && prev <= finish,
        "the activity times are out of order",
    )?;
    window(
        finish
            .checked_sub(prev)
            .is_some_and(|d| d <= op::OPENING_IDLE_SECS),
        "more than the idle limit passed before signing was authorized",
    )?;
    window(
        claims
            .window_start
            .checked_sub(op::OPENING_SKEW_SECS)
            .is_some_and(|w| w <= exchange.exchanged_at),
        "the window starts after the exchange",
    )?;
    window(
        grant == op::opening_grant_expiry(finish, claims.window_start, exchange.token_exp),
        "the grant's end is not the grant formula's",
    )?;
    window(
        grant
            .checked_sub(finish)
            .is_some_and(|d| d >= op::OPENING_MIN_GRANT_SECS),
        "the grant is shorter than the minimum",
    )?;
    window(
        claims.iat == finish && claims.exp == grant,
        "the manifest's iat and exp are not the authorization and the grant's end",
    )?;

    // 8. The token: the predicate of §6.4 with the opening nonce.
    let nonce = op::opening_nonce(&OpeningTuple {
        tenant: &terms.tenant,
        envelope_id: i.envelope_id,
        signer_id: i.signer_id,
        public_key_sec1: &public_sec1,
        challenge: &challenge,
        challenge_expires_at,
    })
    .map_err(|e| OpeningFail(m::OPENING_NONCE, e.to_string()))?;
    let attestor = verify.and_then(|v| v.trust.attestors.iter().find(|a| a.id == terms.attestor));
    let clients = attestor.map(|a| a.clients.as_slice()).unwrap_or_default();
    // A registration under Microsoft's templated issuer matches the token's concrete issuer
    // through its `tid`, as the provider rules do. The `tid` is read here only to pick the
    // registration; the token check below verifies the token it comes from.
    let tid = unverified_tid(i.id_token);
    let expected_client = clients
        .iter()
        .chain(terms.clients.iter())
        .find(|c| crate::oidc::issuer_matches(&c.iss, &exchange.idp_iss, tid.as_deref()))
        .map(|c| c.client_id.clone());
    let expected_client = match (expected_client, verify, attestor) {
        (Some(c), _, _) => c,
        // Signing: the service registered the client; the verifiers hold it to the registration.
        (None, None, _) => exchange.idp_aud.clone(),
        // An attestor this verifier does not know has no registration to hold the token to: the
        // identity is untrusted (check 6 says why) and the other checks still run.
        (None, Some(_), None) => {
            untrusted.get_or_insert((
                IdentityTrust::UnknownAttestor,
                format!(
                    "the attestor {} is not in this verifier's trust list",
                    terms.attestor
                ),
            ));
            exchange.idp_aud.clone()
        }
        (None, Some(_), Some(_)) => {
            return fail(
                m::OPENING_AUDIENCE,
                format!(
                    "neither the attestor's trust entry nor the prepared terms register a client \
                     with {}",
                    exchange.idp_iss
                ),
            )
        }
    };
    let token = match op::token_check(
        i.id_token,
        i.idp_jwk,
        &TokenRules {
            issuer: &exchange.idp_iss,
            expected_client: &expected_client,
            nonce: &nonce,
            challenge_issued_at: issued,
            exchanged_at: exchange.exchanged_at,
            profile: exchange.profile(),
            max_age: op::OPENING_MAX_AGE_SECS,
        },
        verify.map(|v| v.trust),
        trusted_s,
    ) {
        Ok(t) => t,
        Err(TokenFailure::Invalid(e)) => return fail(m::OPENING_TOKEN_INVALID, e),
        Err(TokenFailure::Nonce(e)) => return fail(m::OPENING_NONCE, e),
        Err(TokenFailure::Audience(e)) => return fail(m::OPENING_AUDIENCE, e),
        Err(TokenFailure::AuthTime(e)) => return fail(m::OPENING_AUTH_TIME, e),
        Err(TokenFailure::Untrusted(t, why)) => {
            untrusted.get_or_insert((t, why));
            // The identity is untrusted; the integrity checks still run, with the token read
            // without the trust store.
            match op::token_check(
                i.id_token,
                i.idp_jwk,
                &TokenRules {
                    issuer: &exchange.idp_iss,
                    expected_client: &expected_client,
                    nonce: &nonce,
                    challenge_issued_at: issued,
                    exchanged_at: exchange.exchanged_at,
                    profile: exchange.profile(),
                    max_age: op::OPENING_MAX_AGE_SECS,
                },
                None,
                trusted_s,
            ) {
                Ok(t) => t,
                Err(e) => return fail(m::OPENING_TOKEN_INVALID, e.message()),
            }
        }
    };
    if !token.usable_for_signing {
        return fail(
            m::OPENING_AUTH_TIME,
            "the token's auth_time or amr does not allow signing with it",
        );
    }

    // 9 (second part). The exchange and the record mirror the token.
    let mirrors = exchange.nonce == nonce
        && exchange.idp_iss == token.identity.issuer
        && exchange.idp_sub == token.identity.subject
        && exchange.idp_aud == token.aud
        && exchange.idp_azp == token.azp
        && exchange.email == token.email_claim
        // The token's `email_verified` as given, or `true` where the engine's own rule finds the
        // address verified without it: Microsoft v2 tokens never carry the claim (a personal
        // account, or `xms_edov`: `VerifiedIdentity::email_verified`), so the attestor records `true` there.
        && (exchange.email_verified == token.email_verified_claim
            || (exchange.email_verified == Some(true) && token.identity.email_verified))
        && exchange.token_iat == token.iat
        && exchange.token_nbf == token.nbf
        && exchange.token_exp == token.exp
        && exchange.token_auth_time == token.auth_time
        && exchange.token_amr == token.amr
        && i.record_idp.is_none_or(|[iss, sub, email, aud]| {
            iss == token.identity.issuer
                && sub == token.identity.subject
                && email == token.identity.email
                && aud == token.aud
        });
    if !mirrors {
        return fail(
            m::OPENING_EXCHANGE_MISMATCH,
            "the exchange record or the record does not mirror the token",
        );
    }
    if claims.window_start != token.window_start {
        return fail(
            m::OPENING_WINDOW,
            "the manifest's window start is not the token's",
        );
    }

    // 10. The recipient (§3.1): the pin, or the verified email.
    let policy = &slot.identity_policy;
    let recipient_ok = match &policy.pin {
        Some(pin) => {
            exchange.match_rule == op::MATCH_SUBJECT
                && token.identity.issuer == pin.iss
                && token.identity.subject == pin.sub
        }
        None => {
            exchange.match_rule == op::MATCH_EMAIL
                && exchange.email_verified == Some(true)
                && token.identity.email_verified
        }
    };
    if !recipient_ok {
        return fail(
            m::OPENING_RECIPIENT,
            "the confirmed account is not the invited recipient",
        );
    }
    if let Err(why) = token.identity.satisfies(policy) {
        return fail(m::OPENING_RECIPIENT, why);
    }
    // 10 (app session). "Sign it myself" only: the app-session token names the account that
    // prepared the document, at the same issuer as the preparer token.
    if exchange.via == op::VIA_APP_SESSION {
        let preparer_sub = crate::oidc::peek_subject(&i.env.created_by_id_token);
        if token.identity.issuer != i.env.created_by_issuer
            || preparer_sub.as_deref() != Some(token.identity.subject.as_str())
        {
            return fail(
                m::OPENING_RECIPIENT,
                "an app-session confirmation is only for the account that prepared the document",
            );
        }
    }

    if let Some(v) = verify {
        // 6. The manifest's signature, under the prepared attestor's key only.
        match op::manifest_check(&b.manifest, v.trust, &terms.attestor, trusted_s) {
            Ok(_) => {}
            Err(op::ManifestFailure::Malformed(e)) => return fail(m::OPENING_MALFORMED, e),
            Err(op::ManifestFailure::Invalid(e)) => return fail(m::OPENING_MANIFEST_INVALID, e),
            Err(op::ManifestFailure::Untrusted(t, why)) => {
                if t != IdentityTrust::NoTrustedTime {
                    untrusted.get_or_insert((t, why));
                }
            }
        }
        // 11 (with S). S inside the grant: `finish − ε ≤ S ≤ grant_expires_at`.
        if let Some(s) = trusted_s {
            let lower = finish.saturating_sub(op::OPENING_SKEW_SECS);
            if s < lower || s > grant {
                return fail(
                    m::OPENING_WINDOW,
                    format!(
                        "the signature timestamp ({}) is outside the grant ({} to {})",
                        op::rfc3339_seconds(s),
                        op::rfc3339_seconds(lower),
                        op::rfc3339_seconds(grant)
                    ),
                );
            }
        } else {
            untrusted.get_or_insert((
                IdentityTrust::NoTrustedTime,
                "no trusted signature timestamp: nothing independent dates the signature".into(),
            ));
        }
    }
    Ok(OpeningChecked {
        token,
        exchange,
        untrusted,
        trusted_s,
    })
}

/// The binding report of a checked record (§13): the times and wording only when every check
/// passed (`positive`), otherwise the mode and the trust verdicts.
pub(super) fn binding_report(
    terms_attestor: &str,
    checked: &OpeningChecked,
    stamp_time: Option<&str>,
    positive: bool,
) -> BindingReport {
    let attestor_trust = match &checked.untrusted {
        Some((t, _)) if *t != IdentityTrust::NoTrustedTime => t.as_str().to_string(),
        _ => "trusted".to_string(),
    };
    let time_trust = if checked.trusted_s.is_some() {
        "trusted"
    } else {
        "no-trusted-time"
    };
    let mut r = BindingReport {
        mode: op::BINDING_OPENING_V1.into(),
        attestor: Some(terms_attestor.to_string()),
        attestor_trust: Some(attestor_trust),
        time_trust: Some(time_trust.into()),
        ..Default::default()
    };
    if !positive {
        return r;
    }
    let a = checked.exchange.exchanged_at;
    r.confirmed_at = Some(op::rfc3339_seconds(a));
    r.confirmed_at_basis = Some("attestor".into());
    r.confirmed_with = Some(checked.exchange.idp_iss.clone());
    if let Some(s) = checked.trusted_s {
        r.timestamped_at = stamp_time.map(str::to_string);
        let d = s.saturating_sub(a);
        if d >= 0 {
            r.minutes_between = Some(d / 60);
            r.timing = Some("after".into());
        } else {
            // S before A within the leeway: the times do not show an order (R3-18).
            r.minutes_between = Some(0);
            r.timing = Some("within-clock-tolerance".into());
        }
    }
    r
}

/// §13 check 15: no other record of the document uses the same attempt, challenge, key or
/// manifest `jti`.
pub(super) fn reuse_problem(env: &Envelope, rec: &SignatureRecord) -> Option<String> {
    let mine = rec.binding.as_ref()?;
    let decode = |b: &IdentityBinding| {
        let exchange =
            op::from_b64url(&b.exchange).and_then(|x| OpeningExchange::from_bytes(&x).ok());
        let jti = op::opening_manifest_decode(&b.manifest)
            .ok()
            .map(|(_, c)| c.jti);
        (exchange.map(|x| x.attempt), jti)
    };
    let (attempt, jti) = decode(mine);
    for other in env.signatures.iter().filter(|r| r.revision != rec.revision) {
        if other.public_key == rec.public_key {
            return Some("another record of this document uses the same key".into());
        }
        let Some(b) = &other.binding else { continue };
        let (a2, j2) = decode(b);
        if b.challenge == mine.challenge
            || (attempt.is_some() && a2 == attempt)
            || (jti.is_some() && j2 == jti)
        {
            return Some(
                "another record of this document uses the same confirmation (attempt, challenge \
                 or manifest)"
                    .into(),
            );
        }
    }
    None
}

/// The verifier's identity check of a record, dispatched on its binding mode (§13): `document`
/// re-validates the token bound to the key and document (and, from version 14, the recipient
/// pin); `opening-v1` runs [`check_opening`]. Returns the verified identity, the binding report
/// to give when everything else passes, and a trust failure of the confirmation, if any.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_identity(
    e0: &Envelope,
    cur_env: &Envelope,
    rec: &SignatureRecord,
    when: i64,
    base: &[u8],
    actual: &[u8],
    pades: &PadesValidation,
    stamp: Option<&TimestampStatus>,
    trust: &TrustStore,
) -> std::result::Result<RecordIdentity, Finding> {
    match mode_of(rec) {
        Mode::Unknown(mode) => Err(Finding::new(
            m::BINDING_UNKNOWN_MODE,
            format!("unknown binding mode '{mode}'"),
        )),
        Mode::Document => {
            if e0.schema_version >= schema::OPENING_FROM {
                if let Some(pin) = e0
                    .signer(&rec.signer_id)
                    .and_then(|s| s.identity_policy.pin.as_ref())
                {
                    if rec.idp_issuer != pin.iss || rec.idp_subject != pin.sub {
                        return Err(Finding::new(m::RECIPIENT_PIN_MISMATCH, oidc::PIN_MISMATCH));
                    }
                }
            }
            let identity = validate_record_identity(e0, rec, when).map_err(|e| {
                Finding::new(
                    m::IDENTITY_FAILED,
                    format!("identity verification failed: {e}"),
                )
            })?;
            Ok(RecordIdentity {
                identity,
                report: BindingReport::document(),
                withheld: BindingReport::document(),
                untrusted: None,
            })
        }
        Mode::Opening(binding) => {
            let action = record_action(e0, &rec.signer_id, rec.kind == RecordKind::Declined);
            let reason =
                pades::signature_reason(actual, pades.byte_range).map_err(|e| e.to_string());
            let intent = reason.and_then(|reason| revision_intent(e0, cur_env, rec, base, reason));
            let checked = check_opening(
                &OpeningInputs {
                    env: e0,
                    envelope_id: &e0.envelope_id,
                    signer_id: &rec.signer_id,
                    public_key: &rec.public_key,
                    action,
                    binding,
                    id_token: &rec.id_token,
                    idp_jwk: &rec.idp_jwk,
                    intent,
                    record_idp: Some([
                        &rec.idp_issuer,
                        &rec.idp_subject,
                        &rec.idp_email,
                        &rec.idp_audience,
                    ]),
                },
                Some(&VerifyContext { trust, stamp }),
            )
            .map_err(|OpeningFail(code, why)| Finding::new(code, why))?;
            if let Some(why) = reuse_problem(cur_env, rec) {
                return Err(Finding::new(m::OPENING_REUSED, why));
            }
            let attestor = e0
                .opening
                .as_ref()
                .map(|t| t.attestor.as_str())
                .unwrap_or("");
            let time = stamp.map(|s| s.time.as_str());
            Ok(RecordIdentity {
                report: binding_report(attestor, &checked, time, true),
                withheld: binding_report(attestor, &checked, time, false),
                untrusted: checked.untrusted.clone(),
                identity: checked.token.identity,
            })
        }
    }
}

/// [`record_identity`]'s answer.
pub(super) struct RecordIdentity {
    pub identity: VerifiedIdentity,
    /// The report when every check passes and the identity is trusted.
    pub report: BindingReport,
    /// The report otherwise (no times, no wording).
    pub withheld: BindingReport,
    pub untrusted: Option<(IdentityTrust, String)>,
}

// --- the external-key steps (§14.3) --------------------------------------------------------------

/// One step of signing with a key the host holds: messages for it to sign (each with ECDSA P-256
/// over SHA-256, answered as `r ‖ s`), or the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalStep {
    /// Sign these messages, in this order, and pass the signatures to [`ExternalSign::next`].
    Sign(Vec<Vec<u8>>),
    /// The signed PDF (or the increment, as [`ExternalSign::begin`] asked).
    Done(Vec<u8>),
}

/// Signing with a key the engine never holds (a browser's non-extractable WebCrypto key): the
/// engine asks for the signatures it needs in rounds (the record and the audit entry and the
/// one-time certificate first, the CMS signed attributes then) and checks each answer against
/// the public key before going on. Every round signs at the same instant, taken at
/// [`ExternalSign::begin`], so the rounds build the same revision.
pub struct ExternalSign {
    pdf: Vec<u8>,
    public_sec1: Vec<u8>,
    request: SignRequest,
    increment: bool,
    for_timestamp: bool,
    at: i64,
    answers: Vec<(Vec<u8>, Signature)>,
    asked: Vec<Vec<u8>>,
    done: bool,
}

impl ExternalSign {
    /// Start signing `pdf` with the key whose uncompressed SEC1 public key is `public_key_sec1`.
    /// `increment`: return only the increment ([`sign_increment`]); `for_timestamp`: leave room
    /// for a signature timestamp the host adds afterwards ([`sign_for_timestamp`]; required for
    /// `opening-v1`).
    pub fn begin(
        pdf: &[u8],
        public_key_sec1: &[u8],
        request: &SignRequest,
        increment: bool,
        for_timestamp: bool,
    ) -> Result<(ExternalSign, ExternalStep)> {
        op::p256_sec1_check(public_key_sec1)?;
        let mut s = ExternalSign {
            pdf: pdf.to_vec(),
            public_sec1: public_key_sec1.to_vec(),
            request: request.clone(),
            increment,
            for_timestamp,
            at: now_unix(),
            answers: Vec::new(),
            asked: Vec::new(),
            done: false,
        };
        let step = s.run()?;
        Ok((s, step))
    }

    /// Give the signatures (`r ‖ s`, 64 bytes each) of the messages the last step asked for, in
    /// order. Each is checked against the public key (and normalized to low S) before use.
    pub fn next(&mut self, signatures: &[Vec<u8>]) -> Result<ExternalStep> {
        if self.done {
            return Err(SignPdfError::Workflow("this signing is finished".into()));
        }
        if signatures.len() != self.asked.len() {
            return Err(SignPdfError::Workflow(format!(
                "{} signatures were asked for, {} given",
                self.asked.len(),
                signatures.len()
            )));
        }
        let public = VerifyingKey::from_sec1_bytes(&self.public_sec1)
            .map_err(|e| SignPdfError::Crypto(e.to_string()))?;
        for (msg, sig) in self.asked.iter().zip(signatures) {
            let sig = crypto::p1363_checked(&public, msg, sig)?;
            self.answers.push((msg.clone(), sig));
        }
        self.asked.clear();
        self.run()
    }

    fn run(&mut self) -> Result<ExternalStep> {
        let key = KeyPair::host(
            &self.public_sec1,
            HostState {
                answers: self.answers.clone(),
                ..Default::default()
            },
        )?;
        let host = if self.for_timestamp {
            HostTimestamp::Later
        } else {
            HostTimestamp::Nothing
        };
        let increment = crate::util::frozen(self.at, || {
            sign_inner(&self.pdf, &key, &self.request, host, true, &|_| {}, &|_| {})
        })?;
        let state = key.host_state().unwrap_or_default();
        if state.pending.is_empty() {
            self.done = true;
            return Ok(ExternalStep::Done(if self.increment {
                increment
            } else {
                pades::appended(&self.pdf, &increment)
            }));
        }
        if state
            .pending
            .iter()
            .any(|m| self.answers.iter().any(|(a, _)| a == m))
        {
            return Err(SignPdfError::Workflow(
                "the external signing did not converge".into(),
            ));
        }
        self.asked = state.pending.clone();
        Ok(ExternalStep::Sign(state.pending))
    }
}
