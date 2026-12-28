//! The certificate of completion of a document signed on a public form: a golden text of a signed
//! copy, with a second signer who filled in fields after the first, and the same certificate as
//! ever for every document that is not such a copy.

mod common;

use std::path::Path;

use common::*;
use signpdf_core::certificate::{render_for_form, render_named};
use signpdf_core::crypto::{sha256_hex, KeyPair};
use signpdf_core::model::SlotAction;
use signpdf_core::oidc::testing::shared_es256;
use signpdf_core::oidc::{compute_nonce, ACR_ACCOUNT, ACR_EMAIL_OTP, ACR_PASSKEY};
use signpdf_core::workflow::{SignRequest, SignerSpec};
use signpdf_core::{
    completion_certificate_for_form, completion_certificate_named, container, prepare, sign,
    verify, Field, FieldType, IssuerKind, Prefill, Rect, SigningOrder, TrustStore,
    VerificationReport,
};

const PAGE: &str = "https://forms.example.com/about-public-links";
const LINK: &str =
    "https://forms.example.com/about-public-links#0b2f7a52-6f0f-4c0e-9a3e-5d1f6f1f2a3b.2";
const PRODUCT: &str = "Example Verify";
const OWNER: &str = "olive@example.com";
const VISITOR: &str = "vera@example.com";

fn token(key: &KeyPair, email: &str, bytes: &[u8], acr: &str) -> (String, String) {
    let now = now_unix();
    let claims = serde_json::json!({
        "iss": ISSUER, "sub": format!("user|{email}"), "aud": AUDIENCE,
        "iat": now - 5, "exp": now + 3600, "email": email, "email_verified": true, "acr": acr,
        "nonce": compute_nonce(&key.public_sec1(), &sha256_hex(bytes)),
    });
    (
        shared_es256().mint(claims),
        serde_json::to_string(&shared_es256().jwk()).unwrap(),
    )
}

fn trusted() -> TrustStore {
    let mut t = trust();
    t.set_issuer_kind(ISSUER, Some(IssuerKind::EmailCode))
        .unwrap();
    t
}

fn named(name: &str, f: Field) -> Field {
    Field {
        name: Some(name.into()),
        required: false,
        ..f
    }
}

/// The open slot, as a service that publishes forms seals it.
fn open_slot(id: &str, order: u32) -> SignerSpec {
    let mut s = spec(id, "Submitter", "", order);
    s.role = "Tenant".into();
    s.identity_policy.required_email = None;
    s
}

fn owner_slot(order: u32) -> SignerSpec {
    let mut s = spec("s1", "Olive Walker", OWNER, order);
    s.role = "Landlord".into();
    s
}

/// A published form: anyone signs first (slot s2), then its owner (slot s1).
fn form(signers: Vec<SignerSpec>, expiry: Option<&str>, link: &str) -> Vec<u8> {
    let pdf = container::make_sample_pdf("Pool rules");
    let text = |id: &str, signer: &str, y| field(id, signer, FieldType::Text, 0, y);
    let fields = vec![
        sig_field("sig2", "s2", 0),
        named("Full name", text("name2", "s2", 200.0)),
        named("Apartment", text("apartment", "s2", 250.0)),
        Field {
            rect: Rect {
                x: 320.0,
                ..field("", "", FieldType::Text, 0, 120.0).rect
            },
            ..sig_field("sig1", "s1", 0)
        },
        named("Title", text("title", "s1", 300.0)),
        // The owner's own name and address: who signs, not something new.
        named("Name", text("name1", "s1", 350.0)),
        named("Email", text("email1", "s1", 400.0)),
        // Read by the visitor before they signed.
        Field {
            prefill: Some(Prefill {
                value: "Building 4".into(),
                signer_can_change: true,
            }),
            ..named("Building", text("building", "s1", 450.0))
        },
        radio("term1", "s1", "How long", "One season", 500.0),
        radio("term2", "s1", "How long", "All year", 550.0),
        Field {
            required: false,
            ..checkbox("pets", "s1", 600.0, "Pets allowed")
        },
        Field {
            signing_date: true,
            ..field("date", "s1", FieldType::Date, 0, 650.0)
        },
    ];
    let (key, mut req) = prepare_request(&pdf, signers, fields, SigningOrder::Sequential);
    (req.id_token, req.idp_jwk) = token(&key, OWNER, &pdf, ACR_ACCOUNT);
    req.title = "Pool rules".into();
    req.service_link = Some(link.into());
    req.policy.expiry = expiry.map(str::to_string);
    prepare(&pdf, &req, &key).unwrap()
}

fn published() -> Vec<u8> {
    form(vec![owner_slot(2), open_slot("s2", 1)], None, LINK)
}

fn signs(pdf: &[u8], email: &str, slot: &str, acr: &str, values: &[(&str, &str)]) -> Vec<u8> {
    completes(pdf, email, slot, acr, values, false)
}

fn completes(
    pdf: &[u8],
    email: &str,
    slot: &str,
    acr: &str,
    values: &[(&str, &str)],
    approve: bool,
) -> Vec<u8> {
    let key = KeyPair::generate();
    let (id_token, idp_jwk) = token(&key, email, pdf, acr);
    let req = SignRequest {
        signer_id: slot.into(),
        approve,
        id_token,
        idp_jwk,
        audience: AUDIENCE.into(),
        allowed_issuers: vec![ISSUER.into()],
        field_values: values
            .iter()
            .map(|(f, v)| (f.to_string(), v.to_string()))
            .collect(),
        ..Default::default()
    };
    sign(pdf, &key, &req).unwrap()
}

fn visitor_signs(pdf: &[u8], acr: &str) -> Vec<u8> {
    let values = [("name2", "Vera Visitor"), ("apartment", "12B")];
    signs(pdf, VISITOR, "s2", acr, &values)
}

fn owner_signs(pdf: &[u8]) -> Vec<u8> {
    let values = [
        ("title", "Manager"),
        ("name1", "olive  walker"),
        ("email1", OWNER),
        ("building", "Building 4"),
        ("term1", "false"),
        ("term2", "true"),
        ("pets", "false"),
    ];
    signs(pdf, OWNER, "s1", ACR_ACCOUNT, &values)
}

fn checked(pdf: &[u8]) -> VerificationReport {
    let report = verify(pdf, &trusted()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    report
}

/// The certificate's lines of text, as drawn, without the page footers.
fn lines(certificate: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(certificate)
        .lines()
        .filter(|l| l.starts_with("BT /") && l.ends_with(") Tj ET"))
        .filter_map(|l| {
            Some(
                l.split_once(" Td (")?
                    .1
                    .strip_suffix(") Tj ET")?
                    .to_string(),
            )
        })
        .map(|l| l.replace(r"\(", "(").replace(r"\)", ")"))
        .filter(|l| !l.contains("certificate of completion - page"))
        .collect()
}

/// `text` with what changes from one signing to the next replaced by what it is.
fn steady(text: String, report: &VerificationReport) -> String {
    let env = report.envelope.as_ref().unwrap();
    let mut out = text
        .replace(&report.document_sha256, "{sha256}")
        .replace(&format!("{} bytes", report.original_len), "{n} bytes")
        .replace(&env.envelope_id, "{envelope id}");
    // The audit trail names a key by the same letters.
    for s in report.preparer.iter().chain(&report.signatures) {
        out = out.replace(&s.signature_code, "{code}");
    }
    let shape = |w: &str| -> String {
        w.chars()
            .map(|c| if c.is_ascii_digit() { '0' } else { c })
            .collect()
    };
    out.split('\n')
        .map(|l| {
            l.split(' ')
                .map(|w| match shape(w).as_str() {
                    "0000-00-00" => "{day}",
                    "00:00" => "{time}",
                    _ => w,
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_signed_forms_certificate_says_what_the_document_proves() {
    let signed = owner_signs(&visitor_signs(&published(), ACR_EMAIL_OTP));
    let report = checked(&signed);
    let pdf = completion_certificate_for_form(&signed, &trusted(), PRODUCT, PAGE).unwrap();
    let got = steady(lines(&pdf).join("\n"), &report);
    let want = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public_form_certificate.txt"),
    )
    .unwrap_or_default()
    .replace("\r\n", "\n");
    assert!(
        got.trim_end() == want.trim_end(),
        "the certificate is now:\n{got}\n== end"
    );
    // The slot's placeholder, and the warning the form's own lines replace, are gone from the whole
    // page; the ordinary certificate of the same document still has them.
    let joined = lines(&pdf).join(" ");
    assert!(!joined.contains("Submitter") && !joined.contains("does not pin"));
    let plain = lines(&completion_certificate_named(&signed, &trusted(), PRODUCT).unwrap());
    assert!(plain.iter().any(|l| l.contains("Submitter <>")));
    assert!(plain.iter().any(|l| l.contains("does not pin")));
}

#[test]
fn the_first_signer_is_named_only_by_the_address_they_proved() {
    let form = published();
    let of = |pdf: &[u8]| lines(&render_for_form(&checked(pdf), PRODUCT, PAGE)).join("\n");
    let unsigned = of(&form);
    assert!(unsigned.contains("2. First signer <not named in advance> (Tenant)"));
    let once = visitor_signs(&form, ACR_PASSKEY);
    let text = of(&once);
    assert!(text.contains("2. First signer <vera@example.com> (Tenant)"));
    assert!(text.contains("Method used: Passkey"));
    // Nobody signed after them yet, so nothing was filled in later.
    assert!(!text.contains("Filled in after"));
}

/// What an approver filled in after the first signer signed is news to that signer too.
#[test]
fn what_a_later_approver_filled_in_is_listed() {
    let mut owner = owner_slot(2);
    owner.action = SlotAction::Approve;
    let once = visitor_signs(
        &form(vec![owner, open_slot("s2", 1)], None, LINK),
        ACR_EMAIL_OTP,
    );
    let values = [("title", "Manager"), ("term1", "false"), ("term2", "true")];
    let done = completes(&once, OWNER, "s1", ACR_ACCOUNT, &values, true);
    let text = lines(&render_for_form(&checked(&done), PRODUCT, PAGE)).join("\n");
    assert!(
        text.contains("approved: VALID - olive@example.com"),
        "{text}"
    );
    assert!(
        text.contains("Filled in after the first signer signed: Title, How long"),
        "{text}"
    );
}

#[test]
fn a_closing_date_is_named_while_only_a_device_clock_speaks_for_the_time() {
    let slots = || vec![owner_slot(2), open_slot("s2", 1)];
    let closing = |expiry| {
        let signed = visitor_signs(&form(slots(), expiry, LINK), ACR_EMAIL_OTP);
        lines(&render_for_form(&checked(&signed), PRODUCT, PAGE)).join(" ")
    };
    // Said in UTC, whatever offset the date was sealed with.
    assert!(closing(Some("2999-01-15T17:00:00-08:00"))
        .contains("wrote a closing date into this form: 2999-01-16 01:00 UTC."));
    assert!(!closing(None).contains("closing date"));
}

#[test]
fn any_other_document_keeps_its_certificate() {
    let same = |report: &VerificationReport, page: &str, why: &str| {
        assert!(
            render_for_form(report, PRODUCT, page) == render_named(report, PRODUCT),
            "{why}"
        );
    };
    let good = checked(&visitor_signs(&published(), ACR_EMAIL_OTP));
    assert!(render_for_form(&good, PRODUCT, PAGE) != render_named(&good, PRODUCT));
    same(&good, "https://other.example.com/about", "another host's");
    same(&good, "", "no page");
    let mut bad = good.clone();
    bad.valid = false;
    same(&bad, PAGE, "a document that does not check out");

    let of = |signers, link| checked(&form(signers, None, link));
    let not_first = of(vec![owner_slot(1), open_slot("s2", 2)], LINK);
    same(&not_first, PAGE, "the open slot signs last");
    let two = of(vec![open_slot("s1", 2), open_slot("s2", 1)], LINK);
    same(&two, PAGE, "two open slots");
    let mut approves = open_slot("s2", 1);
    approves.action = SlotAction::Approve;
    let approves = of(vec![owner_slot(2), approves], LINK);
    same(&approves, PAGE, "whoever opens it approves");
    let mut given = spec("s2", "Vera", VISITOR, 1);
    given.role = "Tenant".into();
    same(
        &of(vec![owner_slot(2), given], LINK),
        PAGE,
        "a first signer named in advance",
    );
    let ordinary = of(vec![owner_slot(2), open_slot("s2", 1)], PAGE);
    same(&ordinary, PAGE, "a link that names no form");

    // Every document of the compatibility corpus, even when the host names its own link's page.
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut seen = 0;
    let mut folders = vec![corpus];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "pdf") {
                continue;
            }
            let trust = std::fs::read_to_string(folder.join("trust.json"))
                .ok()
                .and_then(|t| TrustStore::from_json(&t).ok())
                .unwrap_or_else(trusted);
            let Ok(report) = verify(&std::fs::read(&path).unwrap(), &trust) else {
                continue;
            };
            let link = report.service_link.clone().unwrap_or_default();
            let page = link.split('#').next().unwrap();
            same(&report, page, &path.display().to_string());
            seen += 1;
        }
    }
    assert!(seen > 100, "only {seen} documents of the corpus were read");
}
