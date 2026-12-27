//! Payment fields (envelope schema 18, `signpdf_core::payment`): sealed terms, an amount computed
//! from the signer's answers, a value that records the card hold and the agreed words, and the
//! payment attestation that confirms it. A document that breaks a rule is not valid; an
//! attestation that does not count changes no verdict but is reported, and the hold is then
//! "recorded at signing".
//!
//! See docs/SECURITY_MODEL.md §5 and spec/envelope-format.md.

mod common;

use std::collections::BTreeMap;

use common::*;
use signpdf_core::crypto::{sha256_hex, KeyPair};
use signpdf_core::oidc::testing::{shared_es256, TestIssuer};
use signpdf_core::payment::{self, DueStatus, PaymentStatus};
use signpdf_core::phone::{commitment_of, PHONE_ATTESTATION_TYP};
use signpdf_core::workflow::testing::{prepare_malicious, sign_malicious, sign_malicious_redrawn};
use signpdf_core::workflow::{PrepareRequest, SignRequest, SignerSpec, VerificationReport};
use signpdf_core::{
    compute_nonce, container, prepare, read_envelope, sign, verify, CardBrand, Field,
    FieldCondition, FieldType, FormulaSpec, Hold, Method, NumberFormat, PaymentLine, PaymentTerms,
    Prefill, SigningOrder, SlotAction, TrustStore, Wallet, LIVE_SCHEMA_VERSION,
    PAYMENT_ATTESTATION_TYP,
};

const EMAIL: &str = "alice@example.com";
/// The number every payment guide prints for tests.
fn card() -> String {
    ["4242"; 4].join(" ")
}

// ---- building ---------------------------------------------------------------------------------

fn fixed(label: &str, amount: &str) -> PaymentLine {
    PaymentLine {
        label: label.into(),
        amount: Some(amount.into()),
        formula: None,
    }
}

fn computed(label: &str, expr: &str) -> PaymentLine {
    PaymentLine {
        label: label.into(),
        amount: None,
        formula: Some(FormulaSpec {
            expr: expr.into(),
            map: BTreeMap::new(),
        }),
    }
}

fn terms(lines: Vec<PaymentLine>) -> PaymentTerms {
    PaymentTerms {
        processor: "stripe".into(),
        account: "acct_1AbC".into(),
        payee: "Harbor Design Co.".into(),
        payee_country: "US".into(),
        contact: "billing@harbor.example".into(),
        currency: "USD".into(),
        lines,
        max: 50_000,
        timing: "completion".into(),
        tax_included: false,
        balance: None,
        refund_terms: None,
        test: false,
    }
}

fn pay_field(signer: &str, t: PaymentTerms) -> Field {
    Field {
        payment: Some(t),
        ..field("pay", signer, FieldType::Payment, 0, 300.0)
    }
}

fn number(id: &str, signer: &str, y: f64) -> Field {
    Field {
        number_format: Some(NumberFormat {
            decimals: 2,
            ..Default::default()
        }),
        ..field(id, signer, FieldType::Number, 0, y)
    }
}

fn condition(field: &str, test: &str) -> Option<FieldCondition> {
    Some(
        serde_json::from_value(serde_json::json!({
            "match": "all", "tests": [{"field": field, "test": test}],
        }))
        .unwrap(),
    )
}

/// A one-signer request: a fee Alice types, a box she may tick, and a payment of `t`.
fn request(pdf: &[u8], t: PaymentTerms) -> (KeyPair, PrepareRequest) {
    let mut tick = checkbox("rush", "s1", 500.0, "Rush delivery");
    tick.required = false;
    prepare_request(
        pdf,
        vec![spec("s1", "Alice", EMAIL, 1)],
        vec![
            sig_field("f1", "s1", 0),
            number("fee", "s1", 440.0),
            tick,
            pay_field("s1", t),
        ],
        SigningOrder::Sequential,
    )
}

/// 30% of the fee and a set-up cost now, 70% on delivery.
fn deposit() -> PaymentTerms {
    PaymentTerms {
        balance: Some(computed("Balance on delivery", "{fee} * 0.7")),
        ..terms(vec![
            computed("Deposit, website project", "{fee} * 0.3"),
            fixed("Hosting set-up", "50.00"),
        ])
    }
}

fn prepared_with(change: impl FnOnce(&mut PrepareRequest)) -> signpdf_core::Result<Vec<u8>> {
    let pdf = container::make_sample_pdf("Website contract");
    let (key, mut req) = request(&pdf, deposit());
    change(&mut req);
    prepare(&pdf, &req, &key)
}

fn pay(req: &mut PrepareRequest) -> &mut Field {
    req.fields.iter_mut().find(|f| f.id == "pay").unwrap()
}

fn terms_of(req: &mut PrepareRequest) -> &mut PaymentTerms {
    pay(req).payment.as_mut().unwrap()
}

fn prepared() -> Vec<u8> {
    prepared_with(|_| {}).unwrap()
}

fn hold() -> Hold {
    Hold {
        reference: "pi_3QabcDEF_1".into(),
        brand: CardBrand::Visa,
        last4: "4242".into(),
        wallet: Some(Wallet::ApplePay),
        at: "2026-12-22T10:15:00Z".into(),
        keep_card: false,
        text: "pay-1".into(),
        lang: "en".into(),
        statement: "I agree that Harbor Design Co. charges USD 350.00.\nNo card is kept.".into(),
    }
}

fn answers(fee: &str) -> BTreeMap<String, String> {
    [("fee".to_string(), fee.to_string())].into()
}

/// The canonical value of Alice's payment for a fee of `fee`.
fn value(prepared: &[u8], fee: &str, h: &Hold) -> String {
    let env = read_envelope(prepared).unwrap();
    let due = payment::due(&env.fields, "s1", &answers(fee)).unwrap();
    payment::value_for(&due, Some(h)).unwrap()
}

// ---- attestations -----------------------------------------------------------------------------

/// The claims the service attests for `value`, bound by `nonce`, with `extra` members replaced
/// (null removes one).
fn claims(
    prepared: &[u8],
    value: &str,
    nonce: &str,
    extra: &serde_json::Value,
) -> serde_json::Value {
    let env = read_envelope(prepared).unwrap();
    let f = env.fields.iter().find(|f| f.id == "pay").unwrap();
    let expected = payment::claims_for(&env.envelope_id, f, value).unwrap();
    let mut c = serde_json::to_value(expected).unwrap();
    let now = now_unix();
    let common = serde_json::json!({
        "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 600, "nonce": nonce,
        "jti": "0b5e8b7e-2f1e-4d5c-9a3b-8c7d6e5f4a3b",
    });
    for members in [&common, extra] {
        for (k, v) in members.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
    }
    c
}

fn attest(prepared: &[u8], value: &str, nonce: &str, extra: serde_json::Value) -> String {
    shared_es256().mint_typed(
        PAYMENT_ATTESTATION_TYP,
        claims(prepared, value, nonce, &extra),
    )
}

fn none() -> serde_json::Value {
    serde_json::json!({})
}

/// The test issuer, trusted for `attests` besides the ID tokens it signs.
fn trust_for(attests: &[&str]) -> TrustStore {
    let mut t = trust();
    t.set_attests(ISSUER, attests.iter().map(|a| a.to_string()).collect())
        .unwrap();
    t
}

fn alice(prepared: &[u8], fee: &str) -> (KeyPair, SignRequest, String) {
    let (key, mut req) = signer_request(EMAIL, prepared, "");
    let nonce = compute_nonce(&key.public_sec1(), &sha256_hex(prepared));
    req.field_values = vec![("fee".into(), fee.into())];
    (key, req, nonce)
}

/// Alice's request with a held and attested payment for a fee of 1000.00.
fn paying(prepared: &[u8]) -> (KeyPair, SignRequest) {
    let (key, mut req, nonce) = alice(prepared, "1000.00");
    let v = value(prepared, "1000.00", &hold());
    req.attestations = vec![attest(prepared, &v, &nonce, none())];
    req.field_values.push(("pay".into(), v));
    (key, req)
}

fn codes(report: &VerificationReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.code.as_str()).collect()
}

fn has(report: &VerificationReport, code: &str, why: &str) {
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == code && f.text.contains(why)),
        "no {code} with '{why}' in {:?}",
        report.findings
    );
}

// ---- the whole flow ---------------------------------------------------------------------------

#[test]
fn a_payment_is_sealed_attested_and_reported() {
    assert_eq!(signpdf_core::schema::PAYMENT_FROM, 18);
    let prepared = prepared();
    assert_eq!(read_envelope(&prepared).unwrap().schema_version, 18);
    let (key, req) = paying(&prepared);
    let signed = sign(&prepared, &key, &req).unwrap();
    let report = verify(&signed, &trust_for(&["payment"])).unwrap();
    assert!(report.valid && report.complete, "{:?}", report.messages);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let [p] = report.payments.as_slice() else {
        panic!("{:?}", report.payments)
    };
    assert_eq!((p.signer.as_str(), p.field.as_str()), ("s1", "pay"));
    assert_eq!((p.currency.as_str(), p.total.as_str()), ("USD", "350.00"));
    let lines: Vec<_> = p
        .lines
        .iter()
        .map(|l| (l.label.as_str(), l.amount.as_str()))
        .collect();
    assert_eq!(
        lines,
        [
            ("Deposit, website project", "300.00"),
            ("Hosting set-up", "50.00")
        ]
    );
    assert_eq!(p.balance.as_ref().unwrap().amount, "700.00");
    assert_eq!(p.status, PaymentStatus::Held);
    assert_eq!(p.confirmed_by.as_deref(), Some(ISSUER));
    assert_eq!(p.statement, Some(hold().statement));
    assert_eq!(p.brand, Some(CardBrand::Visa));
    assert!(!p.test);
    let json = serde_json::to_string(&report).unwrap();
    let back: VerificationReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.payments, report.payments);
}

#[test]
fn a_payment_never_changes_who_signed_or_how_surely() {
    let prepared = prepared();
    let (key, req) = paying(&prepared);
    let signed = sign(&prepared, &key, &req).unwrap();
    let with = verify(&signed, &trust_for(&["payment"])).unwrap();
    let without = verify(&signed, &trust()).unwrap();
    let (a, b) = (&with.signatures[0], &without.signatures[0]);
    assert_eq!(with.payments[0].confirmed_by.as_deref(), Some(ISSUER));
    assert_eq!(without.payments[0].confirmed_by, None);
    assert_eq!(a.basis, b.basis);
    assert_eq!(a.level, b.level);
    assert_eq!(a.identity_trust, b.identity_trust);
    assert!(a.basis.iter().all(|x| x.method != Method::Phone));
}

#[test]
fn documents_without_a_payment_keep_their_version() {
    let pdf = container::make_sample_pdf("NDA");
    let (key, req) = two_signer_request(&pdf);
    let env = read_envelope(&prepare(&pdf, &req, &key).unwrap()).unwrap();
    assert_eq!(env.schema_version, LIVE_SCHEMA_VERSION);
    let json = serde_json::to_value(&env).unwrap();
    assert!(json["fields"][0].get("payment").is_none());
}

#[test]
fn a_required_payment_must_be_made_and_an_optional_one_may_be_skipped() {
    let prepared = prepared();
    let (key, req, _) = alice(&prepared, "1000.00");
    let err = sign(&prepared, &key, &req).unwrap_err();
    assert_eq!(err.code(), "payment_missing", "{err}");
    // `skipped` is no answer to a required payment either.
    let env = read_envelope(&prepared).unwrap();
    let due = payment::due(&env.fields, "s1", &answers("1000.00")).unwrap();
    let mut r = req.clone();
    r.field_values
        .push(("pay".into(), payment::value_for(&due, None).unwrap()));
    let err = sign(&prepared, &key, &r).unwrap_err();
    assert_eq!(err.code(), "payment_missing");

    let optional = prepared_with(|r| pay(r).required = false).unwrap();
    let (key, req, _) = alice(&optional, "1000.00");
    let signed = sign(&optional, &key, &req).unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert_eq!(report.payments[0].status, PaymentStatus::Skipped);
    assert_eq!(report.payments[0].total, "350.00");
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn nothing_due_needs_no_card() {
    // A discount down to exactly zero: no payment step, and the document says so.
    let prepared = prepared_with(|r| {
        terms_of(r).lines = vec![computed("Fee", "{fee}"), fixed("Discount", "-50.00")];
    })
    .unwrap();
    let (key, req, _) = alice(&prepared, "50.00");
    let signed = sign(&prepared, &key, &req).unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let p = &report.payments[0];
    assert_eq!((p.status, p.total.as_str()), (PaymentStatus::None, "0.00"));
    assert_eq!(p.lines[1].amount, "-50.00");
    // Below zero there is no amount to ask for, so nobody can sign.
    let (key, req, _) = alice(&prepared, "49.99");
    let err = sign(&prepared, &key, &req).unwrap_err();
    assert_eq!(err.code(), "negative_amount");
}

#[test]
fn a_hidden_payment_has_no_value() {
    let prepared = prepared_with(|r| pay(r).condition = condition("rush", "is_ticked")).unwrap();
    let env = read_envelope(&prepared).unwrap();
    let due = payment::due(&env.fields, "s1", &answers("1000.00")).unwrap();
    assert_eq!((due.status, due.amount), (DueStatus::Hidden, None));
    let (key, req, _) = alice(&prepared, "1000.00");
    let signed = sign(&prepared, &key, &req).unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert!(report.payments.is_empty());
    // Shown by the answer, it is due again.
    let mut shown = answers("1000.00");
    shown.insert("rush".into(), "true".into());
    let due = payment::due(&env.fields, "s1", &shown).unwrap();
    assert_eq!((due.status, due.minor), (DueStatus::Due, Some(35_000)));
}

// ---- amounts ----------------------------------------------------------------------------------

/// What `lines` in `currency` come to for a fee of `fee`.
fn total(currency: &str, lines: Vec<PaymentLine>, fee: &str) -> payment::Due {
    let mut t = terms(lines);
    t.currency = currency.into();
    let fields = vec![number("fee", "s1", 440.0), pay_field("s1", t)];
    payment::due(&fields, "s1", &answers(fee)).unwrap()
}

#[test]
fn the_total_is_rounded_once_half_up() {
    // Three half cents: each line shows a rounded amount, but the sum rounds once.
    let due = total("USD", vec![computed("A", "{fee} * 0.005"); 3], "1.00");
    assert_eq!(due.minor, Some(2), "0.015 is 0.02, not three times 0.01");
    assert!(due.lines.iter().all(|l| l.amount == "0.01"));
    assert_eq!(due.amount.as_deref(), Some("0.02"));
    let half = |c| total(c, vec![computed("A", "{fee} * 0.5")], "2501");
    // Yen has no minor unit; the króna and the forint follow the currency table.
    assert_eq!(half("JPY").minor, Some(1251));
    assert_eq!(half("JPY").amount.as_deref(), Some("1251"));
    for code in ["ISK", "HUF"] {
        let decimals = signpdf_core::Currency::from_code(code)
            .unwrap()
            .minor_units();
        let expected = if decimals == 0 { 1251 } else { 125_050 };
        assert_eq!(half(code).minor, Some(expected), "{code}");
    }
}

#[test]
fn twenty_lines_add_up_and_twenty_one_are_refused() {
    let lines = |n: usize| {
        (0..n)
            .map(|i| fixed(&format!("Item {i}"), "1.01"))
            .collect::<Vec<_>>()
    };
    assert_eq!(total("USD", lines(20), "0").minor, Some(2020));
    let err = prepared_with(|r| terms_of(r).lines = lines(21)).unwrap_err();
    assert_eq!(err.code(), "payment_terms_invalid");
}

#[test]
fn an_amount_over_the_maximum_cannot_be_asked_for() {
    let prepared = prepared_with(|r| terms_of(r).max = 350).unwrap();
    let env = read_envelope(&prepared).unwrap();
    // The balance (700.00) is never collected: the payment's maximum does not bind it.
    let due = payment::due(&env.fields, "s1", &answers("1000.00")).unwrap();
    assert_eq!(due.minor, Some(35_000));
    let err = payment::due(&env.fields, "s1", &answers("1000.04")).unwrap_err();
    assert_eq!(err.code, "amount_over_maximum");
    assert_eq!(err.member.as_deref(), Some("lines"));
}

#[test]
fn only_the_payers_own_answers_count() {
    // Bob pays a share of the fee Alice sealed: an "answer" for Alice's field changes nothing.
    let pdf = container::make_sample_pdf("Contract");
    let (key, mut req) = two_signer_request(&pdf);
    req.fields.push(number("fee", "s1", 440.0));
    req.fields.push(pay_field("s2", deposit()));
    let prepared = prepare(&pdf, &req, &key).unwrap();
    let (key, req, _) = alice(&prepared, "1000.00");
    let half = sign(&prepared, &key, &req).unwrap();
    let env = read_envelope(&half).unwrap();
    let due = |given| payment::due(&env.fields, "s2", &given).unwrap().minor;
    assert_eq!(due(BTreeMap::new()), Some(35_000));
    assert_eq!(due(answers("1.00")), Some(35_000));
    let alices = payment::due(&env.fields, "s1", &answers("1.00")).unwrap();
    assert_eq!(alices.status, DueStatus::NoPayment);
}

// ---- terms ------------------------------------------------------------------------------------

type Change = fn(&mut PrepareRequest);

#[test]
fn every_rule_of_the_terms_accepts_its_limits() {
    let good: &[(&str, Change)] = &[
        ("payee", |r| terms_of(r).payee = "é".repeat(100)),
        ("country", |r| terms_of(r).payee_country = "FR".into()),
        ("contact", |r| terms_of(r).contact = "a@b.example".into()),
        ("account", |r| {
            terms_of(r).account = format!("acct_{}", "a1".repeat(32))
        }),
        ("currency", |r| {
            let t = terms_of(r);
            t.currency = "JPY".into();
            t.lines[1].amount = Some("50".into());
        }),
        ("label", |r| terms_of(r).lines[0].label = "x".repeat(120)),
        ("discount", |r| {
            terms_of(r).lines[1].amount = Some("-50.00".into())
        }),
        ("max", |r| terms_of(r).max = 1_000_000),
        ("timing", |r| terms_of(r).timing = "signature".into()),
        ("tax", |r| terms_of(r).tax_included = true),
        ("balance", |r| {
            terms_of(r).balance = Some(fixed("Rest", "999999.99"))
        }),
        ("refund", |r| {
            terms_of(r).refund_terms = Some("Until work starts.\nThen not.".into())
        }),
        ("test", |r| terms_of(r).test = true),
        ("name and label", |r| {
            pay(r).name = Some("Deposit".into());
            pay(r).label = Some("Your deposit".into());
        }),
    ];
    for (what, change) in good {
        prepared_with(change).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

#[test]
fn every_rule_of_the_terms_refuses_what_breaks_it() {
    let bad: &[(&str, Change)] = &[
        ("payment", |r| pay(r).payment = None),
        ("payment", |r| r.fields[1].payment = Some(deposit())),
        ("processor", |r| terms_of(r).processor = "Stripe".into()),
        ("account", |r| terms_of(r).account = "acct_".into()),
        ("account", |r| terms_of(r).account = "acct_a-b".into()),
        ("account", |r| terms_of(r).account = "cus_1".into()),
        ("account", |r| {
            terms_of(r).account = format!("acct_{}", "a".repeat(65))
        }),
        ("payee", |r| terms_of(r).payee = " ".into()),
        ("payee", |r| terms_of(r).payee = "x".repeat(101)),
        ("payee", |r| terms_of(r).payee = "Harbor\u{7}".into()),
        ("payee", |r| terms_of(r).payee = "Harbor\u{202E}oC".into()),
        ("payee", |r| {
            terms_of(r).payee = format!("Harbor {}", card())
        }),
        ("payee_country", |r| terms_of(r).payee_country = "us".into()),
        ("payee_country", |r| {
            terms_of(r).payee_country = "USA".into()
        }),
        ("contact", |r| terms_of(r).contact = "harbor".into()),
        ("currency", |r| terms_of(r).currency = "usd".into()),
        ("currency", |r| terms_of(r).currency = "KWD".into()),
        ("lines", |r| terms_of(r).lines.clear()),
        ("lines[0]", |r| terms_of(r).lines[0].formula = None),
        ("lines[0]", |r| {
            terms_of(r).lines[0].amount = Some("1.00".into())
        }),
        ("lines[0].label", |r| terms_of(r).lines[0].label.clear()),
        ("lines[1].label", |r| {
            terms_of(r).lines[1].label = "x".repeat(121)
        }),
        ("lines[1].label", |r| terms_of(r).lines[1].label = card()),
        ("lines[1].amount", |r| {
            terms_of(r).lines[1].amount = Some("50".into())
        }),
        ("lines[1].amount", |r| {
            terms_of(r).lines[1].amount = Some("50.001".into())
        }),
        ("lines[1].amount", |r| {
            terms_of(r).lines[1].amount = Some("+50.00".into())
        }),
        ("lines[0].formula", |r| {
            terms_of(r).lines[0] = computed("A", "{fee} *")
        }),
        ("lines[0].formula", |r| {
            terms_of(r).lines[0] = computed("A", "{nothing} * 2")
        }),
        ("lines[0].formula", |r| {
            terms_of(r).lines[0] = computed("A", "{pay} * 2")
        }),
        ("lines", |r| terms_of(r).lines = vec![fixed("A", "-1.00")]),
        ("lines", |r| {
            terms_of(r).lines = vec![fixed("A", "50000.01")]
        }),
        ("max", |r| terms_of(r).max = 0),
        ("max", |r| terms_of(r).max = 1_000_001),
        ("timing", |r| terms_of(r).timing = "later".into()),
        ("balance.label", |r| {
            terms_of(r).balance = Some(fixed("", "1.00"))
        }),
        ("balance", |r| {
            terms_of(r).balance = Some(fixed("Rest", "-1.00"))
        }),
        ("refund_terms", |r| {
            terms_of(r).refund_terms = Some(String::new())
        }),
        ("refund_terms", |r| {
            terms_of(r).refund_terms = Some("x".repeat(501))
        }),
        ("refund_terms", |r| terms_of(r).refund_terms = Some(card())),
        ("test", |r| r.test = true),
        ("prefill", |r| {
            pay(r).prefill = Some(Prefill {
                value: "x".into(),
                signer_can_change: false,
            })
        }),
        ("group", |r| pay(r).group = Some("g".into())),
        ("options", |r| {
            pay(r).options = Some(vec!["a".into(), "b".into()])
        }),
        ("number_format", |r| {
            pay(r).number_format = Some(NumberFormat::default())
        }),
        ("label", |r| pay(r).label = Some(card())),
        ("assigned_signer", |r| r.signers[0].role = "approver".into()),
        ("assigned_signer", |r| r.signers[0].role = "CC".into()),
        ("assigned_signer", |r| {
            let mut second = pay_field("s1", deposit());
            second.id = "pay2".into();
            second.rect.y = 200.0;
            r.fields.push(second);
        }),
    ];
    for (member, change) in bad {
        let e = prepared_with(change).expect_err(member);
        assert_eq!(e.code(), "payment_terms_invalid", "{member}: {e}");
        let signpdf_core::SignPdfError::Payment(p) = &e else {
            panic!("{member}: {e:?}")
        };
        assert_eq!(p.member.as_deref(), Some(*member), "{e}");
        assert!(!e.to_string().contains("4242"), "{e}");
    }
}

/// From version 19 only the slot's action decides who pays: the free-text role `approver` or `cc` of
/// a slot that signs says nothing, for the preparer and for the verifier.
#[test]
fn from_version_19_the_action_decides_who_pays() {
    let with_approver = |role: &str, payer: &str| {
        prepared_with(|r| {
            r.signers[0].role = role.into();
            r.signers.push(SignerSpec {
                action: SlotAction::Approve,
                ..spec("a1", "Carol", "carol@example.com", 2)
            });
            pay(r).assigned_signer = payer.into();
        })
    };
    for role in ["approver", "CC", "Client"] {
        let pdf = with_approver(role, "s1").expect(role);
        let report = verify(&pdf, &trust()).unwrap();
        assert_eq!(
            report.envelope.unwrap().schema_version,
            signpdf_core::schema::APPROVAL_FROM
        );
        assert!(report.integrity_ok, "{role}: {:?}", report.messages);
    }
    // The approver does not pay, whatever the role.
    assert!(with_approver("Client", "a1").is_err());
    // Without an approver or a list the document is of version 18, whose rule stays.
    let e = prepared_with(|r| r.signers[0].role = "approver".into()).unwrap_err();
    assert_eq!(e.code(), "payment_terms_invalid");
}

#[test]
fn payments_of_one_document_share_a_currency() {
    let pdf = container::make_sample_pdf("Contract");
    let both = |currency: &str| {
        let (key, mut req) = two_signer_request(&pdf);
        req.fields
            .push(pay_field("s1", terms(vec![fixed("A", "5.00")])));
        let mut other = pay_field("s2", terms(vec![fixed("B", "6.00")]));
        other.id = "pay2".into();
        other.rect.y = 400.0;
        other.payment.as_mut().unwrap().currency = currency.into();
        req.fields.push(other);
        prepare(&pdf, &req, &key)
    };
    both("USD").unwrap();
    assert_eq!(both("EUR").unwrap_err().code(), "payment_terms_invalid");
}

#[test]
fn nothing_reads_a_payment_field() {
    let err = prepared_with(|r| r.fields[2].condition = condition("pay", "is_filled_in"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("holds no answer to test"), "{err}");
    let err = prepared_with(|r| {
        r.fields.push(Field {
            formula: Some(FormulaSpec {
                expr: "{pay} * 2".into(),
                map: BTreeMap::new(),
            }),
            number_format: Some(NumberFormat::default()),
            ..field("double", "s1", FieldType::Formula, 0, 560.0)
        });
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("holds no number"), "{err}");
}

#[test]
fn the_verifier_holds_a_modified_preparer_to_the_terms() {
    let pdf = container::make_sample_pdf("Website contract");
    let (key, req) = request(&pdf, deposit());
    let made = prepare_malicious(&pdf, &req, &key, &|env| {
        let f = env.fields.iter_mut().find(|f| f.id == "pay").unwrap();
        f.payment.as_mut().unwrap().max = 5_000_000;
    })
    .unwrap();
    let report = verify(&made, &trust()).unwrap();
    assert!(!report.integrity_ok);
    has(&report, "payment_terms_invalid", "maximum");
}

// ---- the value --------------------------------------------------------------------------------

#[test]
fn the_value_has_one_canonical_text() {
    let v = value(&prepared(), "1000.00", &hold());
    assert_eq!(
        v,
        concat!(
            r#"{"v":1,"status":"held","amount":"350.00","currency":"USD","#,
            r#""reference":"pi_3QabcDEF_1","brand":"visa","last4":"4242","wallet":"apple_pay","#,
            r#""at":"2026-12-22T10:15:00Z","keep_card":false,"text":"pay-1","lang":"en","#,
            r#""statement":"I agree that Harbor Design Co. charges USD 350.00.\nNo card is kept."}"#
        )
    );
    assert_eq!(payment::parse_value("pay", &v).unwrap().encode(), v);
    let refused = |text: String| {
        assert_ne!(text, v);
        let e = payment::parse_value("pay", &text).expect_err(&text);
        assert_eq!(e.code, "payment_value_invalid");
    };
    // The same members in another order, spaced, escaped another way or twice; one more.
    refused(v.replace(
        r#""brand":"visa","last4":"4242""#,
        r#""last4":"4242","brand":"visa""#,
    ));
    refused(v.replace(r#""v":1,"#, r#""v": 1,"#));
    refused(v.replace("Harbor", r"\u0048arbor"));
    refused(v.replace(r#""v":1,"#, r#""v":1,"v":1,"#));
    refused(v.replace(r#","keep_card""#, r#","expiry":"12/30","keep_card""#));
    refused(format!("{v} "));
    refused("350.00".into());
}

#[test]
fn every_member_of_the_value_has_an_accepted_and_a_refused_case() {
    let prepared = prepared();
    let good = value(&prepared, "1000.00", &hold());
    let mut other = hold();
    other.wallet = None;
    assert!(!value(&prepared, "1000.00", &other).contains("wallet"));
    other.statement = "x".repeat(2000);
    value(&prepared, "1000.00", &other);
    for brand in [
        "mastercard",
        "amex",
        "discover",
        "diners",
        "jcb",
        "unionpay",
        "other",
    ] {
        payment::parse_value("pay", &good.replace("\"visa\"", &format!("\"{brand}\""))).unwrap();
    }
    let card = card();
    for (from, to, member) in [
        ("\"v\":1", "\"v\":2", "v"),
        ("\"held\"", "\"paid\"", ""),
        ("350.00\",\"currency", "350.0\",\"currency", "amount"),
        ("350.00\",\"currency", "-350.00\",\"currency", "amount"),
        ("\"USD\"", "\"KWD\"", "currency"),
        ("pi_3QabcDEF_1", "ch_3QabcDEF", "reference"),
        ("pi_3QabcDEF_1", "pi_", "reference"),
        ("pi_3QabcDEF_1", "pi_a-b", "reference"),
        ("\"visa\"", "\"Visa\"", ""),
        ("\"4242\"", "\"424\"", "last4"),
        ("\"4242\"", "\"424x\"", "last4"),
        ("apple_pay", "link", ""),
        ("10:15:00Z", "10:15:00+00:00", "at"),
        ("10:15:00Z", "10:15:00.5Z", "at"),
        ("\"pay-1\"", "\"\"", "text"),
        ("\"pay-1\"", "\"pay 1\"", "text"),
        ("\"en\"", "\"en_US\"", "lang"),
        ("No card is kept.", "\u{202E}", "statement"),
        ("No card is kept.", &card, "statement"),
        (",\"last4\":\"4242\"", "", "last4"),
        (",\"keep_card\":false", "", "keep_card"),
        (",\"keep_card\":false", ",\"keep_card\":\"no\"", ""),
    ] {
        let text = good.replace(from, to);
        assert_ne!(text, good, "{from}");
        let e = payment::parse_value("pay", &text).expect_err(&text);
        assert_eq!(e.code, "payment_value_invalid");
        assert_eq!(e.member.as_deref().unwrap_or_default(), member, "{e}");
    }
    let env = read_envelope(&prepared).unwrap();
    let due = payment::due(&env.fields, "s1", &answers("1000.00")).unwrap();
    for bad in ["x".repeat(2001), String::new()] {
        other.statement = bad;
        assert!(payment::value_for(&due, Some(&other)).is_err());
    }
    // `skipped` and `none` keep nothing of a card.
    for status in ["none", "skipped"] {
        let text = good.replace("\"held\"", &format!("\"{status}\""));
        let e = payment::parse_value("pay", &text).unwrap_err();
        assert_eq!(e.member.as_deref(), Some("reference"));
    }
}

/// Alice signs with `req`, but her modified client writes `value` in field `id`.
fn writing(
    prepared: &[u8],
    key: &KeyPair,
    req: &SignRequest,
    id: &str,
    value: Option<&str>,
) -> VerificationReport {
    let signed = sign_malicious(prepared, key, req, false, &|env| {
        let f = env.fields.iter_mut().find(|f| f.id == id).unwrap();
        f.value = value.map(str::to_string);
    })
    .unwrap();
    verify(&signed, &trust_for(&["payment"])).unwrap()
}

#[test]
fn a_value_that_is_not_what_the_terms_give_is_refused_and_never_verifies() {
    let prepared = prepared();
    let (key, req) = paying(&prepared);
    let good = req.field_values[1].1.clone();
    let held = |amount: &str| good.replace("\"350.00\"", &format!("\"{amount}\""));
    for (value, code) in [
        (held("3.50"), "payment_amount_mismatch"),
        (held("350.01"), "payment_amount_mismatch"),
        (
            good.replace("\"USD\"", "\"EUR\""),
            "payment_amount_mismatch",
        ),
        (
            r#"{"v":1,"status":"none","amount":"0.00","currency":"USD"}"#.to_string(),
            "payment_unexpected",
        ),
        (
            r#"{"v":1,"status":"skipped","amount":"350.00","currency":"USD"}"#.to_string(),
            "payment_missing",
        ),
        (good.replace("4242", "42"), "payment_value_invalid"),
    ] {
        let mut r = req.clone();
        r.attestations.clear();
        r.field_values[1].1 = value.clone();
        let err = sign(&prepared, &key, &r).unwrap_err();
        assert_eq!(err.code(), code, "{value}");
        let report = writing(&prepared, &key, &req, "pay", Some(&value));
        assert!(!report.valid && !report.integrity_ok, "{value}");
        assert!(codes(&report).contains(&code), "{:?}", report.findings);
        assert!(report.payments.is_empty(), "a broken payment says nothing");
    }
    let report = writing(&prepared, &key, &req, "pay", None);
    has(&report, "payment_missing", "no payment");
    // The answer behind the amount changed.
    let report = writing(&prepared, &key, &req, "fee", Some("1.00"));
    has(&report, "payment_amount_mismatch", "USD 50.30");
    assert!(!report.integrity_ok);
}

#[test]
fn a_hold_where_nothing_is_due_is_unexpected() {
    let prepared = prepared_with(|r| terms_of(r).lines = vec![computed("Fee", "{fee}")]).unwrap();
    let env = read_envelope(&prepared).unwrap();
    let due = payment::due(&env.fields, "s1", &answers("0")).unwrap();
    assert_eq!(due.status, DueStatus::None);
    let e = payment::value_for(&due, Some(&hold())).unwrap_err();
    assert_eq!(e.code, "payment_unexpected");
    let (key, mut req, _) = alice(&prepared, "0");
    let v = value(&prepared, "1.00", &hold()).replace("\"1.00\"", "\"0.00\"");
    req.field_values.push(("pay".into(), v));
    let err = sign(&prepared, &key, &req).unwrap_err();
    assert_eq!(err.code(), "payment_unexpected");
}

#[test]
fn the_terms_cannot_change_after_sending() {
    let prepared = prepared();
    let (key, req) = paying(&prepared);
    let changes: &[fn(&mut PaymentTerms)] = &[
        |t| t.lines[1].amount = Some("5000.00".into()),
        |t| t.account = "acct_Other".into(),
        |t| t.test = true,
        |t| t.refund_terms = Some("None.".into()),
    ];
    for change in changes {
        let signed = sign_malicious(&prepared, &key, &req, false, &|env| {
            let f = env.fields.iter_mut().find(|f| f.id == "pay").unwrap();
            change(f.payment.as_mut().unwrap());
        })
        .unwrap();
        let report = verify(&signed, &trust_for(&["payment"])).unwrap();
        assert!(!report.integrity_ok);
        has(&report, "terms_changed", "prepared terms");
        assert!(report.payments.is_empty());
    }
}

// ---- attestations that do not count -----------------------------------------------------------

/// The report of a held payment whose attestation does not count: a valid document, the hold not
/// confirmed, and why.
fn assert_not_confirmed(report: &VerificationReport, why: &str) {
    assert!(report.valid, "{why}: {:?}", report.messages);
    has(report, "payment_attestation_invalid", why);
    has(report, "payment_not_confirmed", "recorded at signing");
    assert_eq!(report.payments[0].confirmed_by, None);
}

/// Alice's payment of `v`, signed by a modified client that carries `attestations`.
fn carrying(prepared: &[u8], v: &str, attestations: impl Fn(&str) -> Vec<String>) -> Vec<u8> {
    let (key, mut req, nonce) = alice(prepared, "1000.00");
    req.field_values.push(("pay".into(), v.into()));
    let carried = attestations(&nonce);
    // The slot's own phone attestation, if any, is what the engine asks for before it signs.
    req.attestations = carried
        .iter()
        .filter(|a| !payment::is_payment_attestation(a))
        .take(1)
        .cloned()
        .collect();
    sign_malicious(prepared, &key, &req, false, &|env| {
        env.signatures.last_mut().unwrap().attestations = carried.clone();
    })
    .unwrap()
}

#[test]
fn a_hold_without_an_attestation_is_only_recorded() {
    let prepared = prepared();
    let (key, mut req) = paying(&prepared);
    req.attestations.clear();
    let signed = sign(&prepared, &key, &req).unwrap();
    let report = verify(&signed, &trust_for(&["payment"])).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    has(
        &report,
        "payment_not_confirmed",
        "not checked with the payment processor",
    );
    assert!(!codes(&report).contains(&"payment_attestation_invalid"));
    assert_eq!(report.payments[0].confirmed_by, None);
}

/// Only a statement that counts lets anything say "confirms": the page never does, and the
/// certificate of the same document says it or not with the trust it is checked under.
#[test]
fn only_a_statement_that_counts_makes_the_certificate_say_confirmed() {
    let doc = prepared();
    let (key, req) = paying(&doc);
    let signed = sign(&doc, &key, &req).unwrap();
    assert!(!drawn(&signed).contains("confirm"), "{}", drawn(&signed));
    let certificate = |attests: &[&str]| {
        let report = verify(&signed, &trust_for(attests)).unwrap();
        let pdf = signpdf_core::certificate::render(&report);
        // Long lines are wrapped: one space between any two words.
        let text: Vec<String> = String::from_utf8_lossy(&pdf)
            .split('(')
            .skip(1)
            .map(|l| l.split(')').next().unwrap_or(l).trim().to_string())
            .collect();
        text.join(" ")
    };
    let recorded = "recorded at signing, not checked with the payment processor";
    let confirms = "confirms that Stripe reported a hold on";
    let counts = certificate(&["payment"]);
    assert!(counts.contains(confirms), "{counts}");
    assert!(!counts.contains(recorded), "{counts}");
    let without = certificate(&[]);
    assert!(!without.contains(confirms), "{without}");
    assert!(without.contains(recorded), "{without}");
}

#[test]
fn what_the_statement_covers_cannot_change_under_it() {
    let prepared = prepared();
    let attested = value(&prepared, "1000.00", &hold());
    /// A change to a hold, and the member it breaks.
    type Change = (fn(&mut Hold), &'static str);
    let changes: &[Change] = &[
        (|h| h.brand = CardBrand::Amex, "'value'"),
        (|h| h.last4 = "0005".into(), "'value'"),
        (|h| h.at = "2026-12-22T10:15:01Z".into(), "'value'"),
        (|h| h.keep_card = true, "'value'"),
        (|h| h.wallet = None, "'value'"),
        (|h| h.statement = "I agree to nothing.".into(), "'value'"),
        (|h| h.lang = "fr".into(), "'value'"),
        (|h| h.reference = "pi_other".into(), "'reference'"),
    ];
    for (change, why) in changes {
        let mut h = hold();
        change(&mut h);
        let v = value(&prepared, "1000.00", &h);
        let make = |nonce: &str| vec![attest(&prepared, &attested, nonce, none())];
        let signed = carrying(&prepared, &v, make);
        assert_not_confirmed(&verify(&signed, &trust_for(&["payment"])).unwrap(), why);
        // The engine refuses to write it at all.
        let (key, mut req, nonce) = alice(&prepared, "1000.00");
        req.field_values.push(("pay".into(), v));
        req.attestations = make(&nonce);
        let err = sign(&prepared, &key, &req).unwrap_err().to_string();
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn a_statement_with_another_claim_does_not_count() {
    let prepared = prepared();
    let v = value(&prepared, "1000.00", &hold());
    let now = now_unix();
    for (extra, why) in [
        (serde_json::json!({"envelope": "another"}), "'envelope'"),
        (serde_json::json!({"field": "pay2"}), "'field'"),
        (serde_json::json!({"processor": "other"}), "'processor'"),
        (serde_json::json!({"account": "acct_Other"}), "'account'"),
        (serde_json::json!({"amount": "3500.00"}), "'amount'"),
        (serde_json::json!({"currency": "EUR"}), "'currency'"),
        (serde_json::json!({"status": "charged"}), "'status'"),
        (serde_json::json!({"value": "0".repeat(64)}), "'value'"),
        (serde_json::json!({"test": null}), "one is missing"),
        (serde_json::json!({"jti": null}), "one is missing"),
        (serde_json::json!({"nonce": "f".repeat(64)}), "nonce"),
        (serde_json::json!({"aud": "another-app"}), "not trusted"),
        (serde_json::json!({"exp": now + 660}), "life"),
        (
            serde_json::json!({"iat": now + 700, "exp": now + 800}),
            "after the signature",
        ),
        (
            serde_json::json!({"iat": now - 4000, "exp": now - 3500}),
            "seconds from the ID token",
        ),
        (
            serde_json::json!({"iss": "https://nobody.example"}),
            "not one the verifier trusts",
        ),
    ] {
        let signed = carrying(&prepared, &v, |nonce| {
            vec![attest(&prepared, &v, nonce, extra.clone())]
        });
        assert_not_confirmed(&verify(&signed, &trust_for(&["payment"])).unwrap(), why);
    }
}

#[test]
fn a_statement_counts_only_from_an_issuer_trusted_for_payments() {
    let prepared = prepared();
    let (key, req) = paying(&prepared);
    let signed = sign(&prepared, &key, &req).unwrap();
    for attests in [&[][..], &["phone"][..]] {
        assert_not_confirmed(
            &verify(&signed, &trust_for(attests)).unwrap(),
            "trusts to attest payments",
        );
    }
    // Signed by a key that is not the issuer's.
    let v = value(&prepared, "1000.00", &hold());
    let forger = TestIssuer::es256();
    let signed = carrying(&prepared, &v, |nonce| {
        vec![forger.mint_typed(
            PAYMENT_ATTESTATION_TYP,
            claims(&prepared, &v, nonce, &none()),
        )]
    });
    assert_not_confirmed(
        &verify(&signed, &trust_for(&["payment"])).unwrap(),
        "signature does not verify",
    );
}

#[test]
fn a_statement_of_another_signature_or_document_is_not_replayed() {
    let (first, second) = (prepared(), prepared());
    let trust = trust_for(&["payment"]);
    // A true statement for an earlier signature of the same document.
    let v = value(&first, "1000.00", &hold());
    let (_, _, old_nonce) = alice(&first, "1000.00");
    let old = attest(&first, &v, &old_nonce, none());
    let signed = carrying(&first, &v, |_| vec![old.clone()]);
    assert_not_confirmed(&verify(&signed, &trust).unwrap(), "nonce");
    // One made for this signature, but about another envelope.
    let signed = carrying(&second, &v, |nonce| vec![attest(&first, &v, nonce, none())]);
    assert_not_confirmed(&verify(&signed, &trust).unwrap(), "'envelope'");
    // The engine refuses the replay when it signs.
    let (key, mut req, _) = alice(&first, "1000.00");
    req.field_values.push(("pay".into(), v));
    req.attestations = vec![old];
    let err = sign(&first, &key, &req).unwrap_err().to_string();
    assert!(err.contains("nonce"), "{err}");
}

#[test]
fn a_statement_for_one_signer_says_nothing_of_another() {
    // Alice and Bob each pay; Bob carries the statement made for Alice.
    let pdf = container::make_sample_pdf("Contract");
    let (key, mut req) = two_signer_request(&pdf);
    req.fields
        .push(pay_field("s1", terms(vec![fixed("A", "5.00")])));
    let mut other = pay_field("s2", terms(vec![fixed("A", "5.00")]));
    other.id = "pay2".into();
    other.rect.y = 400.0;
    req.fields.push(other);
    let doc = prepare(&pdf, &req, &key).unwrap();
    let env = read_envelope(&doc).unwrap();
    let due = payment::due(&env.fields, "s1", &BTreeMap::new()).unwrap();
    let v = payment::value_for(&due, Some(&hold())).unwrap();
    let (key, mut req, nonce) = alice(&doc, "0");
    req.field_values = vec![("pay".into(), v.clone())];
    let alices = attest(&doc, &v, &nonce, none());
    req.attestations = vec![alices.clone()];
    let half = sign(&doc, &key, &req).unwrap();
    let (key, mut req) = signer_request("bob@example.com", &half, "");
    req.field_values = vec![("pay2".into(), v.clone())];
    let signed = sign_malicious(&half, &key, &req, false, &|env| {
        env.signatures.last_mut().unwrap().attestations = vec![alices.clone()];
    })
    .unwrap();
    let report = verify(&signed, &trust_for(&["payment"])).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    has(&report, "payment_attestation_invalid", "signer 's2'");
    let confirmed: Vec<_> = report
        .payments
        .iter()
        .map(|p| (p.signer.as_str(), p.confirmed_by.is_some()))
        .collect();
    assert_eq!(confirmed, [("s1", true), ("s2", false)]);
}

#[test]
fn test_and_live_payments_are_never_confused() {
    let live = prepared();
    let test = prepared_with(|r| terms_of(r).test = true).unwrap();
    for (doc, claimed) in [(&live, true), (&test, false)] {
        let v = value(doc, "1000.00", &hold());
        let signed = carrying(doc, &v, |nonce| {
            let extra = serde_json::json!({"test": claimed});
            vec![attest(doc, &v, nonce, extra)]
        });
        assert_not_confirmed(
            &verify(&signed, &trust_for(&["payment"])).unwrap(),
            "'test'",
        );
    }
    // A test payment is said to be one, from the prepared document on, and drawn as one.
    has(
        &verify(&test, &trust()).unwrap(),
        "payment_test",
        "no money moved",
    );
    let (key, req) = paying(&test);
    let signed = sign(&test, &key, &req).unwrap();
    let report = verify(&signed, &trust_for(&["payment"])).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert!(report.payments[0].test);
    has(&report, "payment_test", "no money moved");
    assert!(drawn(&signed).starts_with("USD 350.00 \u{B7} TEST, not a real payment\n"));
}

/// The text of the payment field's annotation.
fn drawn(pdf: &[u8]) -> String {
    let doc = lopdf::Document::load_mem(pdf).unwrap();
    doc.objects
        .values()
        .filter_map(|o| o.as_dict().ok())
        .find(|d| {
            d.get(b"NM")
                .and_then(|n| n.as_str())
                .is_ok_and(|n| n == b"signpdf-field-pay")
        })
        .map(|d| {
            let text = d.get(b"Contents").unwrap();
            // lopdf's table of the single-byte encoding has no line break; ASCII reads as it is.
            match text.as_str().unwrap() {
                raw if raw.is_ascii() => String::from_utf8(raw.to_vec()).unwrap(),
                _ => lopdf::decode_text_string(text).unwrap(),
            }
        })
        .unwrap()
}

#[test]
fn the_box_shows_the_amount_and_what_became_of_it() {
    let doc = prepared();
    let (key, req) = paying(&doc);
    assert_eq!(
        drawn(&sign(&doc, &key, &req).unwrap()),
        "USD 350.00\nhold recorded \u{B7} Visa \u{2022}\u{2022}\u{2022}\u{2022} 4242 \u{B7} \
         2026-12-22"
    );
    let optional = prepared_with(|r| {
        pay(r).required = false;
        terms_of(r).lines = vec![computed("Fee", "{fee}")];
    })
    .unwrap();
    for (fee, text) in [
        ("12.00", "USD 12.00\nnot paid"),
        ("0", "USD 0.00\nno payment due"),
    ] {
        let (key, req, _) = alice(&optional, fee);
        assert_eq!(drawn(&sign(&optional, &key, &req).unwrap()), text);
    }
    // A client that records one amount and shows another is caught.
    let signed = sign_malicious_redrawn(&doc, &key, &req, &|_| {}, &|opts| {
        for t in &mut opts.field_texts {
            t.text = t.text.replace("USD 350.00", "USD 3.50");
        }
    })
    .unwrap();
    assert!(!verify(&signed, &trust()).unwrap().integrity_ok);
}

// ---- phone and payment together ---------------------------------------------------------------

/// A document whose signer needs a phone code and pays, and the phone commitment.
fn phone_and_payment() -> (Vec<u8>, String) {
    let commitment = commitment_of(b"0123456789abcdef", "+15095550142");
    let doc = prepared_with(|r| {
        let p = &mut r.signers[0].identity_policy;
        p.required_methods = vec![Method::Phone];
        p.phone_commitment = Some(commitment.clone());
        p.phone_hint = Some("42".into());
    })
    .unwrap();
    (doc, commitment)
}

fn phone(commitment: &str, nonce: &str) -> String {
    phone_claims_as(PHONE_ATTESTATION_TYP, commitment, nonce)
}

fn phone_claims_as(typ: &str, commitment: &str, nonce: &str) -> String {
    let now = now_unix();
    shared_es256().mint_typed(
        typ,
        serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 600, "nonce": nonce,
            "jti": "p", "channel": "sms", "phone_commitment": commitment, "phone_hint": "42",
        }),
    )
}

#[test]
fn a_record_holds_one_phone_and_one_payment_attestation_in_that_order() {
    let (doc, commitment) = phone_and_payment();
    let v = value(&doc, "1000.00", &hold());
    let trust = trust_for(&["phone", "payment"]);
    let (key, mut req, nonce) = alice(&doc, "1000.00");
    req.field_values.push(("pay".into(), v.clone()));
    let ph = phone(&commitment, &nonce);
    let pa = attest(&doc, &v, &nonce, none());
    req.attestations = vec![ph.clone(), pa.clone()];
    let report = verify(&sign(&doc, &key, &req).unwrap(), &trust).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    assert_eq!(report.payments[0].confirmed_by.as_deref(), Some(ISSUER));
    let phones = report.signatures[0]
        .basis
        .iter()
        .filter(|b| b.method == Method::Phone)
        .count();
    assert_eq!(phones, 1);
    for wrong in [
        vec![pa.clone(), ph.clone()],
        vec![ph.clone(), ph.clone()],
        vec![ph.clone(), pa.clone(), pa.clone()],
    ] {
        let mut r = req.clone();
        r.attestations = wrong;
        let err = sign(&doc, &key, &r).unwrap_err().to_string();
        assert!(err.contains("at most one"), "{err}");
    }
    // Out of order in the file: the phone code no longer counts, so the slot is not met.
    let signed = carrying(&doc, &v, |n| {
        vec![attest(&doc, &v, n, none()), phone(&commitment, n)]
    });
    let report = verify(&signed, &trust).unwrap();
    assert!(!report.valid);
    has(&report, "phone_attestation_invalid", "at most one");
}

#[test]
fn a_phone_statement_is_not_a_payment_statement() {
    let prepared = prepared();
    let v = value(&prepared, "1000.00", &hold());
    let trust = trust_for(&["phone", "payment"]);
    // As it is, it is judged as the phone attestation it is, and confirms no payment.
    let signed = carrying(&prepared, &v, |n| vec![phone("c", n)]);
    let report = verify(&signed, &trust).unwrap();
    has(&report, "payment_not_confirmed", "recorded at signing");
    has(&report, "phone_attestation_invalid", "");
    let basis = &report.signatures[0].basis;
    assert!(basis.iter().all(|b| b.method != Method::Phone));
    // Its claims under a payment attestation's type.
    let signed = carrying(&prepared, &v, |n| {
        vec![phone_claims_as(PAYMENT_ATTESTATION_TYP, "c", n)]
    });
    assert_not_confirmed(&verify(&signed, &trust).unwrap(), "one is missing");
}

#[test]
fn a_payment_statement_belongs_to_version_18_and_to_a_payment() {
    // A phone document (version 17) takes none.
    let pdf = container::make_sample_pdf("Lease");
    let commitment = commitment_of(b"0123456789abcdef", "+15095550142");
    let mut signer = spec("s1", "Alice", EMAIL, 1);
    signer.identity_policy.required_methods = vec![Method::Phone];
    signer.identity_policy.phone_commitment = Some(commitment.clone());
    signer.identity_policy.phone_hint = Some("42".into());
    let (k, req) = prepare_request(
        &pdf,
        vec![signer],
        vec![sig_field("f1", "s1", 0)],
        SigningOrder::Sequential,
    );
    let doc = prepare(&pdf, &req, &k).unwrap();
    assert_eq!(read_envelope(&doc).unwrap().schema_version, 17);
    let paid = prepared();
    let v = value(&paid, "1000.00", &hold());
    let (key, mut req) = signer_request(EMAIL, &doc, "");
    let nonce = compute_nonce(&key.public_sec1(), &sha256_hex(&doc));
    req.attestations = vec![
        phone(&commitment, &nonce),
        attest(&paid, &v, &nonce, none()),
    ];
    let err = sign(&doc, &key, &req).unwrap_err().to_string();
    assert!(err.contains("version-17"), "{err}");
    // A decline pays nothing.
    let (key, mut req) = paying(&paid);
    req.decline = true;
    let err = sign(&paid, &key, &req).unwrap_err().to_string();
    assert!(err.contains("makes no payment"), "{err}");
    req.attestations.clear();
    req.field_values.clear();
    let report = verify(&sign(&paid, &key, &req).unwrap(), &trust()).unwrap();
    assert!(report.declined && report.payments.is_empty());
}

// ---- card numbers -----------------------------------------------------------------------------

#[test]
fn a_card_number_is_refused_when_typed_and_never_by_the_verifier() {
    let pdf = container::make_sample_pdf("NDA");
    let (prep_key, mut req) = two_signer_request(&pdf);
    req.fields
        .push(field("note", "s1", FieldType::Text, 0, 300.0));
    req.fields
        .push(field("long", "s1", FieldType::Multiline, 0, 400.0));
    let doc = prepare(&pdf, &req, &prep_key).unwrap();
    let (key, mut sign_req) = signer_request(EMAIL, &doc, "");
    for (id, other) in [("note", "long"), ("long", "note")] {
        sign_req.field_values = vec![
            (other.into(), "fine".into()),
            (id.into(), format!("my card is {}", card())),
        ];
        let err = sign(&doc, &key, &sign_req).unwrap_err().to_string();
        assert!(
            err.contains("value_card_number") && !err.contains("4242"),
            "{err}"
        );
    }
    // A document that holds one already, as an older build signed it, stays valid.
    sign_req.field_values = vec![
        ("note".into(), "placeholder".into()),
        ("long".into(), "fine".into()),
    ];
    let signed = sign_malicious_redrawn(
        &doc,
        &key,
        &sign_req,
        &|env| {
            let f = env.fields.iter_mut().find(|f| f.id == "note").unwrap();
            f.value = Some(card());
        },
        &|opts| {
            for t in &mut opts.field_texts {
                if t.text == "placeholder" {
                    t.text = card();
                }
            }
        },
    )
    .unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    // Nor does a sender fill one in.
    req.fields[2].prefill = Some(Prefill {
        value: card(),
        signer_can_change: false,
    });
    let err = prepare(&pdf, &req, &prep_key).unwrap_err().to_string();
    assert!(err.contains("value_card_number"), "{err}");
}
