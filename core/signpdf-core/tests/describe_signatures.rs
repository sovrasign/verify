//! All PDFs, certificates and CMS values here are generated locally.

use std::{sync::OnceLock, time::Duration};

use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData,
        SignerIdentifier, SignerInfo, SignerInfos,
    },
};
use const_oid::{db::rfc5912::*, ObjectIdentifier};
use der::{
    asn1::{OctetString, SetOfVec},
    Any, Decode, Encode,
};
use lopdf::{dictionary, Document, Object, StringFormat};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signpdf_core::{
    container::make_sample_pdf, crypto::KeyPair, describe_signatures, pades_sign, SignAppearance,
    SignatureCheck, SigningTimeSource,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{
    attr::{Attribute, Attributes},
    builder::{profile::BuilderProfile, Builder, CertificateBuilder},
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::{Time, Validity},
    Certificate,
};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const TIMESTAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const BR: &[u8] = b"[1111111111 2222222222 3333333333 4444444444]";

fn rsa_key() -> &'static rsa::PrivateKey {
    static KEY: OnceLock<rsa::PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
}

struct Profile(Name, Name);

impl BuilderProfile for Profile {
    fn get_issuer(&self, _: &Name) -> Name {
        self.1.clone()
    }

    fn get_subject(&self) -> Name {
        self.0.clone()
    }

    fn build_extensions(
        &self,
        spk: spki::SubjectPublicKeyInfoRef<'_>,
        _: spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        use x509_cert::ext::{pkix::SubjectKeyIdentifier, ToExtension};
        Ok(vec![
            SubjectKeyIdentifier::try_from(spk)?.to_extension(tbs.subject(), &[])?
        ])
    }
}

fn certificate(subject: &str, serial: u8) -> Certificate {
    certificate_with_issuer(subject, serial, "CN=Local issuer,O=Issuer organization")
}

fn certificate_with_issuer(subject: &str, serial: u8, issuer: &str) -> Certificate {
    let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(rsa_key().clone());
    let spki = SubjectPublicKeyInfoOwned::from_key(&rsa_key().to_public_key()).unwrap();
    let time = |seconds| {
        Time::from(
            der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    CertificateBuilder::new(
        Profile(subject.parse().unwrap(), issuer.parse().unwrap()),
        SerialNumber::from(serial),
        Validity::new(time(1_700_000_000), time(2_000_000_000)),
        spki,
    )
    .unwrap()
    .build::<_, rsa::pkcs1v15::Signature>(&key)
    .unwrap()
}

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => ID_SHA_256,
            Self::Sha384 => ID_SHA_384,
            Self::Sha512 => ID_SHA_512,
        }
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha384 => Sha384::digest(bytes).to_vec(),
            Self::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }

    fn sign(self, bytes: &[u8]) -> Vec<u8> {
        let scheme = match self {
            Self::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
            Self::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
            Self::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
        };
        rsa_key().sign(scheme, &self.digest(bytes)).unwrap()
    }
}

fn algorithm(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

fn attribute(oid: ObjectIdentifier, value: Any) -> Attribute {
    Attribute {
        oid,
        values: SetOfVec::try_from(vec![value]).unwrap(),
    }
}

fn cms(cert: &Certificate, hash: Hash, digest: &[u8], time: bool) -> SignedData {
    let mut attrs = vec![
        attribute(CONTENT_TYPE, Any::encode_from(&DATA).unwrap()),
        attribute(
            MESSAGE_DIGEST,
            Any::encode_from(&OctetString::new(digest).unwrap()).unwrap(),
        ),
    ];
    if time {
        attrs.push(attribute(
            SIGNING_TIME,
            Any::from_der(b"\x17\x0d261203120000Z").unwrap(),
        ));
    }
    let attrs = Attributes::try_from(attrs).unwrap();
    let signature = hash.sign(&attrs.to_der().unwrap());
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate().issuer().clone(),
            serial_number: cert.tbs_certificate().serial_number().clone(),
        }),
        digest_alg: algorithm(hash.oid()),
        signed_attrs: Some(attrs),
        signature_algorithm: algorithm(RSA_ENCRYPTION),
        signature: OctetString::new(signature).unwrap(),
        unsigned_attrs: None,
    };
    SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![algorithm(hash.oid())])
            .unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: DATA,
            econtent: None,
        },
        certificates: Some(CertificateSet(
            SetOfVec::try_from(vec![CertificateChoices::Certificate(cert.clone())]).unwrap(),
        )),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    }
}

fn encode(sd: &SignedData) -> Vec<u8> {
    ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(sd).unwrap(),
    }
    .to_der()
    .unwrap()
}

struct Fixture {
    pdf: Vec<u8>,
    gap_start: usize,
    gap_end: usize,
    br_start: usize,
}

impl Fixture {
    fn new(
        cert: &Certificate,
        hash: Hash,
        signing_time: bool,
        pdf_time: Option<&str>,
        inline: bool,
    ) -> Self {
        let mut doc = Document::load_mem(&make_sample_pdf("describe fixture")).unwrap();
        let mut sig = dictionary! {
            "SubFilter" => Object::Name(b"adbe.pkcs7.detached".to_vec()),
            "ByteRange" => vec![1111111111_i64.into(), 2222222222_i64.into(), 3333333333_i64.into(), 4444444444_i64.into()],
            "Contents" => Object::String(vec![0; 8192], StringFormat::Hexadecimal),
        };
        if !inline {
            sig.set("Type", Object::Name(b"Sig".to_vec()));
        }
        if let Some(date) = pdf_time {
            sig.set("M", Object::string_literal(date));
        }
        let value = if inline {
            Object::Dictionary(sig)
        } else {
            Object::Reference(doc.add_object(sig))
        };
        let field = doc.add_object(dictionary! { "FT" => "Sig", "T" => Object::String(
            vec![0xfe, 0xff, 0, b'R', 0, b'S', 0, b'A'], StringFormat::Hexadecimal),
            "V" => value
        });
        let top_field = if inline {
            let parent = doc.add_object(
                dictionary! { "FT" => "Sig", "T" => Object::string_literal("Group"),
                "Kids" => vec![Object::Reference(field)] },
            );
            let child = doc.get_object_mut(field).unwrap().as_dict_mut().unwrap();
            child.remove(b"FT");
            child.set("Parent", parent);
            parent
        } else {
            field
        };
        let form = doc.add_object(
            dictionary! { "Fields" => vec![Object::Reference(top_field)], "SigFlags" => 3 },
        );
        doc.catalog_mut().unwrap().set("AcroForm", form);
        let mut pdf = Vec::new();
        doc.save_to(&mut pdf).unwrap();
        let gap_start = pdf.windows(128).position(|w| w == [b'0'; 128]).unwrap() - 1;
        let gap_end = gap_start + 8192 * 2 + 2;
        assert_eq!(pdf[gap_start], b'<');
        assert_eq!(pdf[gap_end - 1], b'>');
        let br_start = pdf.windows(BR.len()).position(|w| w == BR).unwrap();
        let br = format!(
            "[{:010} {:010} {:010} {:010}]",
            0,
            gap_start,
            gap_end,
            pdf.len() - gap_end
        );
        assert_eq!(br.len(), BR.len());
        pdf[br_start..br_start + BR.len()].copy_from_slice(br.as_bytes());
        let mut signed = pdf[..gap_start].to_vec();
        signed.extend_from_slice(&pdf[gap_end..]);
        let sd = cms(cert, hash, &hash.digest(&signed), signing_time);
        let mut fixture = Self {
            pdf,
            gap_start,
            gap_end,
            br_start,
        };
        fixture.put(&sd);
        fixture
    }

    fn read(&self) -> SignedData {
        let bytes = hex::decode(&self.pdf[self.gap_start + 1..self.gap_end - 1]).unwrap();
        let mut reader = der::SliceReader::new(&bytes).unwrap();
        ContentInfo::decode(&mut reader)
            .unwrap()
            .content
            .decode_as()
            .unwrap()
    }

    fn put(&mut self, sd: &SignedData) {
        let hex = hex::encode(encode(sd));
        let gap = &mut self.pdf[self.gap_start + 1..self.gap_end - 1];
        gap.fill(b'0');
        gap[..hex.len()].copy_from_slice(hex.as_bytes());
    }

    fn mutate(&mut self, change: impl FnOnce(&mut SignedData)) {
        let mut sd = self.read();
        change(&mut sd);
        self.put(&sd);
    }
}

fn change_signer(sd: &mut SignedData, change: impl FnOnce(&mut SignerInfo)) {
    let mut si = sd.signer_infos.0.iter().next().unwrap().clone();
    change(&mut si);
    sd.signer_infos = SignerInfos(SetOfVec::try_from(vec![si]).unwrap());
}

#[test]
fn signpdf_and_unsigned_documents() {
    let pdf = make_sample_pdf("local SignPDF");
    assert!(describe_signatures(&pdf).unwrap().is_empty());
    assert!(describe_signatures(b"not a PDF").is_err());
    let signed = pades_sign(
        &pdf,
        &KeyPair::generate(),
        &SignAppearance {
            name: "Alice".into(),
            organization: Some("Local organization".into()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let results = describe_signatures(&signed).unwrap();
    let d = &results[0];
    assert_eq!(d.signer_name.as_deref(), Some("Alice"));
    assert_eq!(d.signer_organization.as_deref(), Some("Local organization"));
    assert_eq!(d.issuer_name.as_deref(), Some("Alice"));
    assert_eq!(d.field_name, "Signature1");
    assert!(d.signing_time.as_ref().unwrap().ends_with('Z'));
    assert_eq!(d.signing_time_source, SigningTimeSource::PdfDictionary);
    assert_eq!(d.signature_check, SignatureCheck::Verified);
    assert!(d.bytes_unchanged && d.covers_whole_file && !d.later_changes);
    assert!(d.structure_error.is_none());
    assert!(serde_json::to_value(d)
        .unwrap()
        .get("signature_check")
        .is_some());
}

#[test]
fn rsa_hashes_and_certificate_claims() {
    let cert = certificate("CN=External signer,O=Local organization", 1);
    for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        let fixture = Fixture::new(&cert, hash, true, Some("D:20200101000000Z"), false);
        let d = &describe_signatures(&fixture.pdf).unwrap()[0];
        assert_eq!(d.field_name, "RSA");
        assert_eq!(d.signer_name.as_deref(), Some("External signer"));
        assert_eq!(d.signer_organization.as_deref(), Some("Local organization"));
        assert_eq!(d.issuer_name.as_deref(), Some("Local issuer"));
        assert_eq!(d.signing_time.as_deref(), Some("2026-12-03T12:00:00Z"));
        assert_eq!(d.signing_time_source, SigningTimeSource::SignedAttribute);
        assert_eq!(d.sub_filter, "adbe.pkcs7.detached");
        assert!(d.bytes_unchanged, "{d:?}");
        assert_eq!(d.signature_check, SignatureCheck::Verified);
    }
}

#[test]
fn digest_and_crypto_are_both_required() {
    let cert = certificate("CN=External signer", 2);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    let marker = b"describe fixture";
    let pos = fixture
        .pdf
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    fixture.pdf[pos] = b'D';
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert!(!d.bytes_unchanged && d.structure_error.is_none());
    assert_eq!(d.signature_check, SignatureCheck::Verified);

    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            let mut signature = si.signature.as_bytes().to_vec();
            signature[0] ^= 1;
            si.signature = OctetString::new(signature).unwrap();
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert!(!d.bytes_unchanged && d.structure_error.is_none());
    assert_eq!(d.signature_check, SignatureCheck::Failed);
}

#[test]
fn two_signatures_and_unsigned_append() {
    let first = pades_sign(
        &make_sample_pdf("two signatures"),
        &KeyPair::generate(),
        &SignAppearance {
            name: "First".into(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut second = pades_sign(
        &first,
        &KeyPair::generate(),
        &SignAppearance {
            name: "Second".into(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let before = describe_signatures(&second).unwrap();
    assert!(before[0].later_changes && !before[0].covers_whole_file);
    assert!(before[1].covers_whole_file && !before[1].later_changes);
    // A real incremental revision, rather than trailing garbage.
    let doc = Document::load_mem(&second).unwrap();
    let xref = second.len();
    let previous_xref = std::str::from_utf8(&second)
        .unwrap()
        .rsplit("startxref\n")
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let revision = format!("\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size {} /Root {} {} R /Prev {} >>\nstartxref\n{}\n%%EOF\n",
        doc.max_id + 1, root.0, root.1, previous_xref, xref + 1);
    second.extend_from_slice(revision.as_bytes());
    let after = describe_signatures(&second).unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(after[0].signer_name.as_deref(), Some("First"));
    assert_eq!(after[1].signer_name.as_deref(), Some("Second"));
    assert!(after
        .iter()
        .all(|d| d.bytes_unchanged && d.later_changes && !d.covers_whole_file));
}

#[test]
fn organization_fallback_pdf_date_and_inline_value() {
    let cert = certificate_with_issuer("O=Organization only", 3, "O=Issuer only");
    let fixture = Fixture::new(
        &cert,
        Hash::Sha256,
        false,
        Some("D:20261203143000+02'30'"),
        true,
    );
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.field_name, "Group.RSA");
    assert_eq!(d.signer_name.as_deref(), Some("Organization only"));
    assert_eq!(d.issuer_name.as_deref(), Some("Issuer only"));
    assert_eq!(d.signing_time.as_deref(), Some("2026-12-03T12:00:00Z"));
    assert_eq!(d.signing_time_source, SigningTimeSource::PdfDictionary);
    assert!(d.bytes_unchanged, "{d:?}");
    let fixture = Fixture::new(&cert, Hash::Sha256, false, None, true);
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.signing_time, None);
    assert_eq!(d.signing_time_source, SigningTimeSource::None);
    assert!(d.bytes_unchanged);
}

#[test]
fn malformed_contents_and_byte_range_are_individual_findings() {
    let cert = certificate("CN=Malformed fixture", 4);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.pdf[fixture.gap_start + 40..fixture.gap_end - 1].fill(b'0');
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert!(d.structure_error.is_some() && !d.bytes_unchanged);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    let last = fixture.br_start + BR.len() - 11;
    fixture.pdf[last..last + 10].copy_from_slice(b"9999999999");
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.structure_error.as_deref(), Some("invalid_byte_range"));
    assert!(!d.bytes_unchanged);
}

#[test]
fn unsupported_and_mismatched_algorithms() {
    let cert = certificate("CN=Algorithm fixture", 5);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| change_signer(sd, |si| si.signature_algorithm = algorithm(RSA_PSS)));
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.signature_check,
        SignatureCheck::UnsupportedAlgorithm("RSA-PSS".into())
    );
    assert!(!d.bytes_unchanged && d.structure_error.is_none());
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            si.signature_algorithm = algorithm(SHA_384_WITH_RSA_ENCRYPTION)
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("cms_digest_algorithm_mismatch")
    );
    assert!(!d.bytes_unchanged);
}

#[test]
fn certificate_is_matched_to_sid() {
    let cert = certificate("CN=Actual signer", 6);
    let other = certificate("CN=Unrelated certificate", 7);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        sd.certificates = Some(CertificateSet(
            SetOfVec::try_from(vec![
                CertificateChoices::Certificate(other.clone()),
                CertificateChoices::Certificate(cert.clone()),
            ])
            .unwrap(),
        ))
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.signer_name.as_deref(), Some("Actual signer"));
    assert!(d.bytes_unchanged);
    fixture.mutate(|sd| {
        sd.certificates = Some(CertificateSet(
            SetOfVec::try_from(vec![CertificateChoices::Certificate(other)]).unwrap(),
        ))
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("missing_signer_certificate")
    );
    assert!(!d.bytes_unchanged);
}

#[test]
fn content_types_and_duplicate_attributes_cannot_claim_integrity() {
    let cert = certificate("CN=Attribute fixture", 8);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| sd.encap_content_info.econtent_type = SIGNED_DATA);
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("invalid_cms_content_type")
    );
    assert_eq!(d.signer_name.as_deref(), Some("Attribute fixture"));
    assert_eq!(d.signing_time.as_deref(), Some("2026-12-03T12:00:00Z"));
    assert!(!d.bytes_unchanged);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            let mut attrs: Vec<_> = si.signed_attrs.as_ref().unwrap().iter().cloned().collect();
            attrs.push(attribute(
                MESSAGE_DIGEST,
                Any::encode_from(&OctetString::new([0; 32]).unwrap()).unwrap(),
            ));
            si.signed_attrs = Some(Attributes::try_from(attrs).unwrap());
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.structure_error.as_deref(), Some("invalid_cms_attributes"));
    assert!(!d.bytes_unchanged);
}

#[test]
fn signature_timestamp_claims_are_described_without_trust() {
    use signpdf_core::timestamp::testing::TestTsa;
    let cert = certificate("CN=Timestamp fixture", 9);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    let digest = Sha256::digest(
        fixture
            .read()
            .signer_infos
            .0
            .iter()
            .next()
            .unwrap()
            .signature
            .as_bytes(),
    );
    let tsa = TestTsa::new();
    let token = tsa.stamp(&digest, "2026-12-03T12:00:00Z");
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            si.unsigned_attrs = Some(
                Attributes::try_from(vec![attribute(TIMESTAMP, Any::from_der(&token).unwrap())])
                    .unwrap(),
            );
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.timestamp_time.as_deref(), Some("2026-12-03T12:00:00Z"));
    assert_eq!(d.timestamp_authority.as_deref(), Some("SignPDF Test TSA"));
    assert!(d.bytes_unchanged, "{d:?}");
}

#[test]
fn a_timestamp_for_another_signature_lends_no_time() {
    use signpdf_core::timestamp::testing::TestTsa;
    let cert = certificate("CN=Timestamp fixture", 9);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    // A genuine token from the authority, but over some other signature value.
    let token = TestTsa::new().stamp(
        &Sha256::digest(b"another signature"),
        "2026-12-03T12:00:00Z",
    );
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            si.unsigned_attrs = Some(
                Attributes::try_from(vec![attribute(TIMESTAMP, Any::from_der(&token).unwrap())])
                    .unwrap(),
            );
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.timestamp_time, None, "{d:?}");
    assert_eq!(d.timestamp_authority, None, "{d:?}");
    assert_eq!(
        d.structure_error.as_deref(),
        Some("timestamp_not_for_this_signature")
    );
    assert!(!d.bytes_unchanged);
}

#[test]
fn whitespace_and_odd_hex_contents_are_legal() {
    let cert = certificate("CN=PDF hex fixture", 10);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.pdf[fixture.gap_end - 3..fixture.gap_end - 1].fill(b' ');
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert!(d.bytes_unchanged, "{d:?}");
    fixture.pdf[fixture.gap_end - 3] = b'0';
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert!(d.bytes_unchanged, "{d:?}");
}

#[test]
fn subject_key_identifier_and_ambiguous_certificates() {
    let cert = certificate("CN=SKI signer", 11);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            let extension = cert
                .tbs_certificate()
                .extensions()
                .unwrap()
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.14")
                .unwrap();
            let ski = x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(
                extension.extn_value.as_bytes(),
            )
            .unwrap();
            si.sid = SignerIdentifier::SubjectKeyIdentifier(ski);
            si.version = CmsVersion::V3;
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.signer_name.as_deref(), Some("SKI signer"));
    assert!(d.bytes_unchanged, "{d:?}");

    let cert = certificate("CN=Actual signer", 12);
    let ambiguous = certificate("CN=Same SID", 12);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        sd.certificates = Some(CertificateSet(
            SetOfVec::try_from(vec![
                CertificateChoices::Certificate(cert.clone()),
                CertificateChoices::Certificate(ambiguous),
            ])
            .unwrap(),
        ))
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("ambiguous_signer_certificate")
    );
    assert!(!d.bytes_unchanged);
}

#[test]
fn malformed_cms_does_not_abort_other_signatures_or_sorting() {
    let first = pades_sign(
        &make_sample_pdf("per signature errors"),
        &KeyPair::generate(),
        &SignAppearance {
            name: "First".into(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let first_doc = Document::load_mem(&first).unwrap();
    let first_range = first_doc
        .objects
        .values()
        .filter_map(|o| o.as_dict().ok())
        .find_map(|d| d.get(b"ByteRange").ok())
        .unwrap()
        .as_array()
        .unwrap();
    let gap_start = first_range[1].as_i64().unwrap() as usize;
    let mut second = pades_sign(
        &first,
        &KeyPair::generate(),
        &SignAppearance {
            name: "Second".into(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    second[gap_start + 1..gap_start + 20].fill(b'0');
    let descriptions = describe_signatures(&second).unwrap();
    assert_eq!(descriptions.len(), 2);
    assert_eq!(descriptions[0].field_name, "Signature1");
    assert!(descriptions[0].structure_error.is_some());
    assert_eq!(descriptions[1].signer_name.as_deref(), Some("Second"));
    assert!(descriptions[1].structure_error.is_none());
    assert!(!descriptions[1].bytes_unchanged);
}

#[test]
fn unknown_digest_missing_attrs_and_content_type_attrs() {
    let cert = certificate("CN=CMS negatives", 13);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        let hash = algorithm(ObjectIdentifier::new_unwrap("1.3.14.3.2.26"));
        sd.digest_algorithms = DigestAlgorithmIdentifiers::try_from(vec![hash.clone()]).unwrap();
        change_signer(sd, |si| si.digest_alg = hash);
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.signature_check,
        SignatureCheck::UnsupportedAlgorithm("SHA-1".into())
    );
    assert!(!d.bytes_unchanged);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| change_signer(sd, |si| si.signed_attrs = None));
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(d.signer_name.as_deref(), Some("CMS negatives"));
    assert_eq!(
        d.structure_error.as_deref(),
        Some("missing_signed_attributes")
    );
    assert!(!d.bytes_unchanged);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        change_signer(sd, |si| {
            let mut attrs: Vec<_> = si
                .signed_attrs
                .as_ref()
                .unwrap()
                .iter()
                .filter(|a| a.oid != CONTENT_TYPE)
                .cloned()
                .collect();
            attrs.push(attribute(
                CONTENT_TYPE,
                Any::encode_from(&SIGNED_DATA).unwrap(),
            ));
            let attrs = Attributes::try_from(attrs).unwrap();
            si.signature = OctetString::new(Hash::Sha256.sign(&attrs.to_der().unwrap())).unwrap();
            si.signed_attrs = Some(attrs);
        })
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("invalid_cms_content_type")
    );
    assert!(!d.bytes_unchanged);
}

#[test]
fn digest_algorithm_membership_and_multiple_signers() {
    let cert = certificate("CN=CMS algorithms", 14);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        sd.digest_algorithms =
            DigestAlgorithmIdentifiers::try_from(vec![AlgorithmIdentifierOwned {
                oid: ID_SHA_256,
                parameters: Some(Any::from_der(&[5, 0]).unwrap()),
            }])
            .unwrap()
    });
    assert!(describe_signatures(&fixture.pdf).unwrap()[0].bytes_unchanged);
    fixture.mutate(|sd| {
        sd.digest_algorithms =
            DigestAlgorithmIdentifiers::try_from(vec![algorithm(ID_SHA_384)]).unwrap()
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("cms_digest_algorithm_mismatch")
    );
    assert!(!d.bytes_unchanged);
    let mut fixture = Fixture::new(&cert, Hash::Sha256, true, None, false);
    fixture.mutate(|sd| {
        let first = sd.signer_infos.0.iter().next().unwrap().clone();
        let mut second = first.clone();
        second.signature = OctetString::new([0; 256]).unwrap();
        sd.signer_infos = SignerInfos(SetOfVec::try_from(vec![first, second]).unwrap());
    });
    let d = &describe_signatures(&fixture.pdf).unwrap()[0];
    assert_eq!(
        d.structure_error.as_deref(),
        Some("invalid_cms_signer_count")
    );
    assert!(!d.bytes_unchanged);
}
