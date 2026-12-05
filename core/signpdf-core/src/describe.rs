//! Certificate claims and byte integrity of PDF signatures, without trust decisions.
//!
//! Names and times are assertions from the file, not verified identities or trusted clocks.
//! This reader accepts external detached CMS signatures independently of the workflow verifier.

use std::collections::{BTreeMap, BTreeSet};

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use const_oid::{db::rfc5912::*, ObjectIdentifier};
use der::{asn1::OctetString, Decode, Encode, Tag, Tagged};
use lopdf::{Dictionary, Document, Object, ObjectId};
use serde::Serialize;
use x509_cert::{attr::Attribute, name::Name, Certificate};

use crate::error::{Result, SignPdfError};
use crate::pades::{checked_byte_range, decode_text_string, load_for_inspection, ImageBytes};
use crate::timestamp::{digest_spans, read_tlv, verify_with_spki};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const TIMESTAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const EC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// The file's source for its asserted signing time. Neither source is a trusted clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SigningTimeSource {
    SignedAttribute,
    PdfDictionary,
    None,
}

/// Cryptographic check against the embedded certificate, not certificate trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SignatureCheck {
    Verified,
    Failed,
    UnsupportedAlgorithm(String),
}

/// A signature's certificate claims and byte integrity, with no chain or trust assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureDescription {
    pub field_name: String,
    pub signer_name: Option<String>,
    pub signer_organization: Option<String>,
    pub issuer_name: Option<String>,
    pub signing_time: Option<String>,
    pub signing_time_source: SigningTimeSource,
    pub timestamp_time: Option<String>,
    pub timestamp_authority: Option<String>,
    pub sub_filter: String,
    /// Both the signed message digest and the CMS signature match.
    pub bytes_unchanged: bool,
    pub signature_check: SignatureCheck,
    pub covers_whole_file: bool,
    pub later_changes: bool,
    /// Stable snake_case code; a malformed signature proves no byte integrity.
    pub structure_error: Option<String>,
}

type Parsed<T> = std::result::Result<T, &'static str>;

/// Describe embedded PDF signatures, oldest covered revision first.
///
/// Malformed signatures are reported individually. A non-PDF or an unreadable PDF is an error.
/// This performs no networking, certificate-chain validation or workflow verification.
pub fn describe_signatures(pdf: &[u8]) -> Result<Vec<SignatureDescription>> {
    if !pdf.starts_with(b"%PDF-") {
        return Err(SignPdfError::Pades("not_pdf".into()));
    }
    let doc = load_for_inspection(pdf, ImageBytes::Drop)
        .map_err(|_| SignPdfError::Pades("pdf_parse_failed".into()))?;
    let mut fields = BTreeMap::new();
    let mut inline = Vec::new();
    for obj in doc.objects.values() {
        collect_fields(&doc, obj, &mut fields, &mut inline, 0);
    }
    let mut descriptions = Vec::new();
    for (id, obj) in &doc.objects {
        let Ok(dict) = obj.as_dict() else { continue };
        if !matches!(dict.get(b"Type"), Ok(Object::Name(n)) if n == b"DocTimeStamp")
            && (matches!(dict.get(b"Type"), Ok(Object::Name(n)) if n == b"Sig")
                || fields.contains_key(id))
        {
            descriptions.push(describe_one(
                pdf,
                dict,
                fields.get(id).cloned().unwrap_or_default(),
            ));
        }
    }
    for (dict, name) in inline {
        descriptions.push(describe_one(pdf, dict, name));
    }
    descriptions.sort_by_key(|(end, _)| *end);
    Ok(descriptions.into_iter().map(|(_, d)| d).collect())
}

fn field_name(doc: &Document, dict: &Dictionary) -> String {
    let mut parts = Vec::new();
    let mut current = dict;
    let mut visited = BTreeSet::new();
    loop {
        if let Ok(Object::String(bytes, _)) = current.get(b"T") {
            parts.push(decode_text_string(bytes));
        }
        let Ok(Object::Reference(id)) = current.get(b"Parent") else {
            break;
        };
        if !visited.insert(*id) {
            break;
        }
        let Ok(parent) = doc.get_dictionary(*id) else {
            break;
        };
        current = parent;
    }
    parts.reverse();
    parts.join(".")
}

fn is_signature_field(doc: &Document, dict: &Dictionary) -> bool {
    let mut current = dict;
    let mut visited = BTreeSet::new();
    loop {
        if let Ok(field_type) = current.get(b"FT") {
            return matches!(field_type, Object::Name(n) if n == b"Sig");
        }
        let Ok(Object::Reference(id)) = current.get(b"Parent") else {
            return false;
        };
        if !visited.insert(*id) {
            return false;
        }
        let Ok(parent) = doc.get_dictionary(*id) else {
            return false;
        };
        current = parent;
    }
}

fn collect_fields<'a>(
    doc: &'a Document,
    obj: &'a Object,
    fields: &mut BTreeMap<ObjectId, String>,
    inline: &mut Vec<(&'a Dictionary, String)>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    match obj {
        Object::Dictionary(dict) => {
            let is_sig = is_signature_field(doc, dict);
            if let Ok(value) = dict.get(b"V") {
                match value {
                    Object::Reference(id) => {
                        let signature = doc.get_dictionary(*id).ok();
                        if is_sig
                            || signature.is_some_and(
                                |s| matches!(s.get(b"Type"), Ok(Object::Name(n)) if n == b"Sig"),
                            )
                        {
                            fields.insert(*id, field_name(doc, dict));
                        }
                    }
                    Object::Dictionary(sig)
                        if (is_sig
                            || matches!(sig.get(b"Type"), Ok(Object::Name(n)) if n == b"Sig"))
                            && !matches!(sig.get(b"Type"), Ok(Object::Name(n)) if n == b"DocTimeStamp") =>
                    {
                        inline.push((sig, field_name(doc, dict)));
                    }
                    _ => {}
                }
            }
            for (key, value) in dict.iter() {
                if key != b"V" {
                    collect_fields(doc, value, fields, inline, depth + 1);
                }
            }
        }
        Object::Array(values) => {
            for value in values {
                collect_fields(doc, value, fields, inline, depth + 1);
            }
        }
        _ => {}
    }
}

fn describe_one(
    pdf: &[u8],
    dict: &Dictionary,
    field_name: String,
) -> (usize, SignatureDescription) {
    let signing_time = dict
        .get(b"M")
        .ok()
        .and_then(|o| o.as_str().ok())
        .and_then(pdf_time);
    let mut description = SignatureDescription {
        field_name,
        signer_name: None,
        signer_organization: None,
        issuer_name: None,
        signing_time_source: if signing_time.is_some() {
            SigningTimeSource::PdfDictionary
        } else {
            SigningTimeSource::None
        },
        signing_time,
        timestamp_time: None,
        timestamp_authority: None,
        sub_filter: dict
            .get(b"SubFilter")
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_default(),
        bytes_unchanged: false,
        signature_check: SignatureCheck::Failed,
        covers_whole_file: false,
        later_changes: false,
        structure_error: None,
    };
    let mut end = 0;
    let result = (|| {
        let range = dict
            .get(b"ByteRange")
            .and_then(Object::as_array)
            .map_err(|_| "invalid_byte_range")?;
        let range: Vec<i64> = range.iter().map(|o| o.as_i64().unwrap_or(-1)).collect();
        if range
            .get(1)
            .and_then(|n| usize::try_from(*n).ok())
            .is_none_or(|n| n > pdf.len())
        {
            return Err("invalid_byte_range");
        }
        let (l1, s2, l2) =
            checked_byte_range(&range, pdf.len()).map_err(|_| "invalid_byte_range")?;
        end = s2 + l2;
        description.covers_whole_file = end == pdf.len();
        description.later_changes = end < pdf.len();
        let contents = dict
            .get(b"Contents")
            .and_then(Object::as_str)
            .map_err(|_| "invalid_contents")?;
        let gap = &pdf[l1..s2];
        if gap.first() != Some(&b'<') || gap.last() != Some(&b'>') {
            return Err("contents_gap_mismatch");
        }
        // PDF hex strings may contain whitespace and a final half-byte.
        let mut hex = Vec::new();
        for b in &gap[1..gap.len() - 1] {
            if b.is_ascii_hexdigit() {
                hex.push(*b);
            } else if !matches!(b, 0 | 9 | 10 | 12 | 13 | 32) {
                return Err("invalid_contents");
            }
        }
        if hex.len() % 2 != 0 {
            hex.push(b'0');
        }
        if hex::decode(hex).map_err(|_| "invalid_contents")? != contents {
            return Err("contents_gap_mismatch");
        }
        let token = read_tlv(contents).map_err(|_| "invalid_cms")?;
        if contents[token.der.len()..].iter().any(|b| *b != 0) {
            return Err("invalid_contents_padding");
        }
        let sd = signed_data(token.der)?;
        describe_cms(&sd, &[&pdf[..l1], &pdf[s2..end]], &mut description)
    })();
    if let Err(code) = result {
        description.structure_error = Some(code.into());
        description.bytes_unchanged = false;
        description.signature_check = SignatureCheck::Failed;
    }
    (end, description)
}

fn signed_data(bytes: &[u8]) -> Parsed<SignedData> {
    let ci = ContentInfo::from_der(bytes).map_err(|_| "invalid_cms")?;
    if ci.content_type != SIGNED_DATA {
        return Err("invalid_cms_content_type");
    }
    ci.content.decode_as().map_err(|_| "invalid_cms")
}

fn signer(sd: &SignedData) -> Parsed<(&SignerInfo, &Certificate)> {
    if sd.signer_infos.0.len() != 1 {
        return Err("invalid_cms_signer_count");
    }
    let si = sd
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or("missing_cms_signer")?;
    let mut matches = sd
        .certificates
        .as_ref()
        .ok_or("missing_signer_certificate")?
        .0
        .iter()
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) if matches_sid(cert, &si.sid) => Some(cert),
            _ => None,
        });
    let cert = matches.next().ok_or("missing_signer_certificate")?;
    if matches.next().is_some() {
        return Err("ambiguous_signer_certificate");
    }
    Ok((si, cert))
}

fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> bool {
    let tbs = cert.tbs_certificate();
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            tbs.issuer() == &id.issuer && tbs.serial_number() == &id.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => {
            let mut extensions = tbs
                .extensions()
                .into_iter()
                .flatten()
                .filter(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.14"));
            let first = extensions.next();
            extensions.next().is_none()
                && first.is_some_and(|e| {
                    OctetString::from_der(e.extn_value.as_bytes())
                        .is_ok_and(|ski| ski.as_bytes() == id.0.as_bytes())
                })
        }
    }
}

fn unique_attributes<'a>(
    attrs: impl Iterator<Item = &'a Attribute>,
) -> Parsed<BTreeMap<ObjectIdentifier, &'a Attribute>> {
    let mut map = BTreeMap::new();
    for attr in attrs {
        if attr.values.is_empty() || map.insert(attr.oid, attr).is_some() {
            return Err("invalid_cms_attributes");
        }
    }
    Ok(map)
}

fn value(attr: &Attribute) -> Parsed<&der::Any> {
    if attr.values.len() != 1 {
        return Err("invalid_cms_attributes");
    }
    attr.values.iter().next().ok_or("invalid_cms_attributes")
}

fn describe_cms(
    sd: &SignedData,
    spans: &[&[u8]],
    description: &mut SignatureDescription,
) -> Parsed<()> {
    let (si, cert) = signer(sd)?;
    description.signer_name = name(cert.tbs_certificate().subject());
    description.signer_organization = name_part(cert.tbs_certificate().subject(), "2.5.4.10");
    description.issuer_name = name(cert.tbs_certificate().issuer());
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or("missing_signed_attributes")?;
    let map = unique_attributes(attrs.iter())?;
    if let Some(attr) = map.get(&SIGNING_TIME) {
        let time = value(attr)?
            .decode_as::<x509_cert::time::Time>()
            .map_err(|_| "invalid_signing_time")?;
        description.signing_time = Some(crate::util::rfc3339_from_unix(
            time.to_unix_duration().as_secs() as i64,
        ));
        description.signing_time_source = SigningTimeSource::SignedAttribute;
    }
    if sd.encap_content_info.econtent_type != DATA || sd.encap_content_info.econtent.is_some() {
        return Err("invalid_cms_content_type");
    }
    let content_type = value(map.get(&CONTENT_TYPE).ok_or("missing_content_type")?)?
        .decode_as::<ObjectIdentifier>()
        .map_err(|_| "invalid_cms_content_type")?;
    if content_type != DATA {
        return Err("invalid_cms_content_type");
    }
    let digest = value(map.get(&MESSAGE_DIGEST).ok_or("missing_message_digest")?)?
        .decode_as::<OctetString>()
        .map_err(|_| "invalid_message_digest")?;
    if let Some(attrs) = si.unsigned_attrs.as_ref() {
        let map = unique_attributes(attrs.iter())?;
        if let Some(attr) = map.get(&TIMESTAMP) {
            let token = value(attr)?.to_der().map_err(|_| "invalid_timestamp")?;
            let tsa = signed_data(&token).map_err(|_| "invalid_timestamp")?;
            if tsa.encap_content_info.econtent_type != TST_INFO
                || tsa.encap_content_info.econtent.is_none()
            {
                return Err("invalid_timestamp");
            }
            let (_, cert) = signer(&tsa).map_err(|_| "invalid_timestamp")?;
            // The token must be for this signature: its imprint is the hash of this signature
            // value (RFC 3161 over SignerInfo.signature). Otherwise a token copied from another
            // signature would lend its time here.
            let (imprint_alg, _) =
                crate::timestamp::token_imprint(&token).map_err(|_| "invalid_timestamp")?;
            let expected = digest_spans(&imprint_alg, &[si.signature.as_bytes()])
                .ok_or("invalid_timestamp")?;
            let info = crate::timestamp::verify_token(&token, &expected)
                .map_err(|_| "timestamp_not_for_this_signature")?;
            description.timestamp_time = Some(info.gen_time);
            description.timestamp_authority = name(cert.tbs_certificate().subject());
        }
    }
    let digest_oid = si.digest_alg.oid;
    if !sd
        .digest_algorithms
        .iter()
        .any(|a| a.oid == digest_oid && null_or_absent(a))
    {
        return Err("cms_digest_algorithm_mismatch");
    }
    let algorithm = supported_algorithm(si, cert)?;
    if let Some(unsupported) = algorithm {
        description.signature_check = SignatureCheck::UnsupportedAlgorithm(unsupported);
        return Ok(());
    }
    let message = attrs.to_der().map_err(|_| "invalid_cms_attributes")?;
    let verified = verify_with_spki(
        cert.tbs_certificate().subject_public_key_info(),
        &si.signature_algorithm.oid,
        Some(&digest_oid),
        &message,
        si.signature.as_bytes(),
    );
    description.signature_check = if verified {
        SignatureCheck::Verified
    } else {
        SignatureCheck::Failed
    };
    description.bytes_unchanged =
        verified && digest_spans(&digest_oid, spans).is_some_and(|d| d == digest.as_bytes());
    Ok(())
}

fn null_or_absent(algorithm: &spki::AlgorithmIdentifierOwned) -> bool {
    algorithm.parameters.as_ref().is_none_or(|p| p.is_null())
}

fn supported_algorithm(si: &SignerInfo, cert: &Certificate) -> Parsed<Option<String>> {
    let sig = &si.signature_algorithm;
    let hash = si.digest_alg.oid;
    let spki = cert.tbs_certificate().subject_public_key_info();
    if sig.oid == RSA_PSS {
        return Ok(Some("RSA-PSS".into()));
    }
    let required = match sig.oid {
        SHA_256_WITH_RSA_ENCRYPTION | ECDSA_WITH_SHA_256 => Some(ID_SHA_256),
        SHA_384_WITH_RSA_ENCRYPTION => Some(ID_SHA_384),
        SHA_512_WITH_RSA_ENCRYPTION => Some(ID_SHA_512),
        RSA_ENCRYPTION => None,
        oid => return Ok(Some(oid.to_string())),
    };
    if required.is_some_and(|required| required != hash) {
        return Err("cms_digest_algorithm_mismatch");
    }
    if ![ID_SHA_256, ID_SHA_384, ID_SHA_512].contains(&hash) {
        let name = match hash.to_string().as_str() {
            "1.3.14.3.2.26" => "SHA-1".into(),
            "1.2.840.113549.2.5" => "MD5".into(),
            _ => format!("digest {hash}"),
        };
        return Ok(Some(name));
    }
    if !null_or_absent(&si.digest_alg) {
        return Err("invalid_algorithm_parameters");
    }
    if sig.oid == ECDSA_WITH_SHA_256 {
        if sig.parameters.is_some() {
            return Err("invalid_algorithm_parameters");
        }
        if spki.algorithm.oid != EC_KEY {
            return Err("signer_key_algorithm_mismatch");
        }
        if spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            != Some(P256)
        {
            return Ok(Some("ECDSA (non-P-256 curve)".into()));
        }
    } else {
        if !null_or_absent(sig) {
            return Err("invalid_algorithm_parameters");
        }
        if spki.algorithm.oid != RSA_ENCRYPTION || !null_or_absent(&spki.algorithm) {
            return Err("signer_key_algorithm_mismatch");
        }
    }
    Ok(None)
}

fn name(name: &Name) -> Option<String> {
    name_part(name, "2.5.4.3").or_else(|| name_part(name, "2.5.4.10"))
}

fn name_part(name: &Name, oid: &str) -> Option<String> {
    for rdn in name.iter_rdn() {
        for atv in rdn.iter() {
            if atv.oid.to_string() != oid {
                continue;
            }
            let bytes = atv.value.value();
            let text = match atv.value.tag() {
                Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
                    String::from_utf8(bytes.to_vec()).ok()
                }
                Tag::TeletexString => Some(bytes.iter().map(|b| char::from(*b)).collect()),
                Tag::BmpString if bytes.len() % 2 == 0 => String::from_utf16(
                    &bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| u16::from_be_bytes([b[0], b[1]]))
                        .collect::<Vec<_>>(),
                )
                .ok(),
                _ => None,
            };
            if text.as_ref().is_some_and(|s| !s.is_empty()) {
                return text;
            }
        }
    }
    None
}

fn pdf_time(bytes: &[u8]) -> Option<String> {
    use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};
    let text = std::str::from_utf8(bytes).ok()?.strip_prefix("D:")?;
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if !(4..=14).contains(&digits) || digits % 2 != 0 {
        return None;
    }
    let component = |start: usize, default: u8| -> Option<u8> {
        if start >= digits {
            Some(default)
        } else {
            text[start..start + 2].parse().ok()
        }
    };
    let date = Date::from_calendar_date(
        text[..4].parse().ok()?,
        Month::try_from(component(4, 1)?).ok()?,
        component(6, 1)?,
    )
    .ok()?;
    let clock = Time::from_hms(component(8, 0)?, component(10, 0)?, component(12, 0)?).ok()?;
    let zone = &text[digits..];
    let offset = if zone.is_empty() || zone == "Z" {
        UtcOffset::UTC
    } else {
        let sign = match zone.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let zone = zone[1..].replace('\'', "");
        if zone.len() != 2 && zone.len() != 4 {
            return None;
        }
        if !zone.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hours: i8 = zone[..2].parse().ok()?;
        let minutes: i8 = if zone.len() == 4 {
            zone[2..].parse().ok()?
        } else {
            0
        };
        if hours > 23 || minutes > 59 {
            return None;
        }
        UtcOffset::from_hms(sign * hours, sign * minutes, 0).ok()?
    };
    Some(crate::util::rfc3339_from_unix(
        PrimitiveDateTime::new(date, clock)
            .assume_offset(offset)
            .unix_timestamp(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_dates_normalize_offsets_and_validate_components() {
        assert_eq!(
            pdf_time(b"D:20261203143000+02'30'").as_deref(),
            Some("2026-12-03T12:00:00Z")
        );
        assert_eq!(
            pdf_time(b"D:20261203093000-0230").as_deref(),
            Some("2026-12-03T12:00:00Z")
        );
        assert_eq!(pdf_time(b"D:2026").as_deref(), Some("2026-01-01T00:00:00Z"));
        for date in [
            b"D:202613".as_slice(),
            b"D:20260230",
            b"D:20261203120060Z",
            b"D:20261203120000+2500",
            b"D:20261",
            b"D:20261203120000invalid",
        ] {
            assert!(pdf_time(date).is_none(), "{date:?}");
        }
    }

    #[test]
    fn certificate_names_decode_bmp_strings() {
        let attribute = x509_cert::attr::AttributeTypeAndValue {
            oid: ObjectIdentifier::new_unwrap("2.5.4.3"),
            value: der::Any::from_der(&[0x1e, 4, 0, b'A', 0, 0xe9]).unwrap(),
        };
        let rdn = x509_cert::name::RelativeDistinguishedName::try_from(vec![attribute]).unwrap();
        let name = Name::from_der(&crate::timestamp::tlv(0x30, &rdn.to_der().unwrap())).unwrap();
        assert_eq!(super::name(&name).as_deref(), Some("Aé"));
    }
}
