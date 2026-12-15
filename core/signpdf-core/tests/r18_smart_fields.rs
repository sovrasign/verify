//! Envelope schema version 16: smart fields. A field may carry a name (ESG-E13), a condition that
//! shows it only when other answers fit (ESG-E21) and a value the preparer filled in (ESG-E19).
//! Preparation checks them; signing hides the fields whose conditions do not hold (no value, not
//! drawn, not required) and writes the prefilled values; the verifier works the hidden fields out
//! again from the sealed answers and rejects a hidden field with a value
//! (`condition_hidden_filled`) or a locked value that changed (`prefill_changed`).

mod common;

use common::*;
use signpdf_core::schema::{decode_envelope, encode_envelope, SMART_FIELDS_FROM};
use signpdf_core::workflow::testing::sign_malicious;
use signpdf_core::{
    container, field_visibility, prepare, read_envelope, sign, verify, ConditionMatch,
    ConditionTest, Field, FieldCondition, FieldType, FormulaSpec, NumberFormat, Prefill,
    SigningOrder, TestKind, VerificationReport, LIVE_SCHEMA_VERSION, TEST_SCHEMA_VERSION,
};

fn test(field: &str, test: TestKind) -> ConditionTest {
    ConditionTest {
        field: field.into(),
        test,
        value: None,
        values: None,
    }
}

fn when(tests: Vec<ConditionTest>) -> Option<FieldCondition> {
    Some(FieldCondition {
        match_: ConditionMatch::All,
        tests,
    })
}

fn named(name: &str, f: Field) -> Field {
    Field {
        name: Some(name.into()),
        ..f
    }
}

fn optional(f: Field) -> Field {
    Field {
        required: false,
        ..f
    }
}

/// The lease of the boards (SF1-SF8): Jo (s1) says whether she has pets; the pet details and a
/// vaccination note show only then, and are required when shown; the parking choice shows the
/// plate number for Covered or Uncovered; the sender filled in the rent (locked) and a deposit
/// Jo may change. Alex (s2) countersigns, with a note shown only when Jo has pets.
fn lease() -> Vec<Field> {
    let pets = named(
        "I have pets",
        optional(checkbox("pets", "s1", 160.0, "The tenant has pets")),
    );
    let details = Field {
        condition: when(vec![test("pets", TestKind::IsTicked)]),
        ..named(
            "Pet details",
            field("details", "s1", FieldType::Text, 0, 200.0),
        )
    };
    let parking = named(
        "Parking space",
        optional(dropdown(
            "parking",
            "s1",
            240.0,
            &["None", "Covered", "Uncovered"],
        )),
    );
    let plate = Field {
        condition: when(vec![ConditionTest {
            values: Some(vec!["Covered".into(), "Uncovered".into()]),
            ..test("parking", TestKind::IsOneOf)
        }]),
        ..named(
            "Plate number",
            field("plate", "s1", FieldType::Text, 0, 280.0),
        )
    };
    let rent = Field {
        number_format: Some(NumberFormat {
            decimals: 2,
            currency: Some("USD".into()),
            ..Default::default()
        }),
        prefill: Some(Prefill {
            value: "1850.00".into(),
            signer_can_change: false,
        }),
        ..named(
            "Monthly rent",
            field("rent", "s1", FieldType::Number, 0, 320.0),
        )
    };
    let deposit = Field {
        number_format: Some(NumberFormat {
            decimals: 2,
            ..Default::default()
        }),
        prefill: Some(Prefill {
            value: "500.00".into(),
            signer_can_change: true,
        }),
        ..named(
            "Deposit",
            optional(field("deposit", "s1", FieldType::Number, 0, 360.0)),
        )
    };
    let note = Field {
        condition: when(vec![test("pets", TestKind::IsTicked)]),
        ..named(
            "Landlord note",
            optional(field("note", "s2", FieldType::Text, 0, 400.0)),
        )
    };
    vec![pets, details, parking, plate, rent, deposit, note]
}

fn signers() -> Vec<signpdf_core::workflow::SignerSpec> {
    vec![
        spec("s1", "Jo Park", "jo@example.com", 1),
        spec("s2", "Alex Kim", "alex@example.com", 2),
    ]
}

fn prepared_with(fields: Vec<Field>) -> signpdf_core::Result<Vec<u8>> {
    prepared_test(fields, false)
}

fn prepared_test(fields: Vec<Field>, test_doc: bool) -> signpdf_core::Result<Vec<u8>> {
    let pdf = container::make_sample_pdf("Lease");
    let mut all = vec![
        Field {
            rect: signpdf_core::Rect {
                x: 300.0,
                y: 500.0,
                w: 200.0,
                h: 40.0,
            },
            ..sig_field("sig-s1", "s1", 0)
        },
        Field {
            rect: signpdf_core::Rect {
                x: 300.0,
                y: 560.0,
                w: 200.0,
                h: 40.0,
            },
            ..sig_field("sig-s2", "s2", 0)
        },
    ];
    all.extend(fields);
    let (key, mut req) = prepare_request(&pdf, signers(), all, SigningOrder::Sequential);
    req.test = test_doc;
    prepare(&pdf, &req, &key)
}

fn signs(
    pdf: &[u8],
    email: &str,
    slot: &str,
    values: &[(&str, &str)],
) -> signpdf_core::Result<Vec<u8>> {
    let (key, mut req) = signer_request(email, pdf, slot);
    req.field_values = values
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    sign(pdf, &key, &req)
}

fn value_of(pdf: &[u8], id: &str) -> Option<String> {
    let env = read_envelope(pdf).unwrap();
    env.fields.into_iter().find(|f| f.id == id)?.value
}

fn has_code(report: &VerificationReport, code: &str) -> bool {
    report.findings.iter().any(|f| f.code == code)
}

fn refused(fields: Vec<Field>, code: &str) {
    let err = prepared_with(fields).unwrap_err().to_string();
    assert!(err.contains(code), "expected {code}: {err}");
}

#[test]
fn hidden_fields_are_empty_and_prefills_are_written_and_verified() {
    let prepared = prepared_with(lease()).unwrap();
    assert_eq!(
        read_envelope(&prepared).unwrap().schema_version,
        SMART_FIELDS_FROM
    );
    // No pets, no parking: the details and the plate are hidden, so not required.
    let jo = signs(
        &prepared,
        "jo@example.com",
        "s1",
        &[("pets", "false"), ("parking", "None")],
    )
    .unwrap();
    assert_eq!(value_of(&jo, "details"), None);
    assert_eq!(value_of(&jo, "plate"), None);
    // The sender's values: the locked rent, and the deposit Jo did not change.
    assert_eq!(value_of(&jo, "rent").as_deref(), Some("1850.00"));
    assert_eq!(value_of(&jo, "deposit").as_deref(), Some("500.00"));
    let report = verify(&jo, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let form = report.form.as_ref().expect("a form summary");
    let hidden: Vec<&str> = form.hidden.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(hidden, ["Pet details", "Plate number"]);
    assert_eq!(form.hidden[0].rule, "\"I have pets\" is ticked");
    assert_eq!(
        form.hidden[1].rule,
        "\"Parking space\" is Covered or Uncovered"
    );
    assert_eq!(form.prefilled.len(), 2);
    assert!(form.prefilled.iter().all(|p| !p.changed));
    assert_eq!(form.prefilled[0].sender_value, "USD 1850.00");

    // Alex's note reads Jo's (unticked) box: hidden for Alex too.
    let alex = signs(&jo, "alex@example.com", "s2", &[]).unwrap();
    assert_eq!(value_of(&alex, "note"), None);
    let report = verify(&alex, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let certificate = signpdf_core::certificate::render(&report);
    let text = String::from_utf8_lossy(&certificate);
    assert!(
        text.contains("Fields not shown, because of the answers"),
        "{text}"
    );
    assert!(
        text.contains("Filled in by the sender before sending"),
        "{text}"
    );
    // Field values name a field by its name, not its id (SF8), and show a number as the field
    // draws it, after its currency (Run 72 A). Parentheses are escaped in the PDF's text strings.
    assert!(
        text.contains(r"(Monthly rent \(Number, signer s1\): USD 1850.00)"),
        "{text}"
    );
    assert!(
        text.contains(r"(I have pets \(Checkbox, signer s1\): false)"),
        "{text}"
    );
    assert!(!text.contains(r"(rent \(Number"), "{text}");
}

#[test]
fn shown_fields_are_required_and_editable_prefills_take_the_signers_value() {
    let prepared = prepared_with(lease()).unwrap();
    // Pets ticked: the details show and are required.
    let err = signs(&prepared, "jo@example.com", "s1", &[("pets", "true")]).unwrap_err();
    assert!(err.to_string().contains("details"), "{err}");
    let jo = signs(
        &prepared,
        "jo@example.com",
        "s1",
        &[
            ("pets", "true"),
            ("details", "Dog, beagle, 12 kg"),
            ("parking", "Covered"),
            ("plate", "AB-123"),
            ("deposit", "650"),
        ],
    )
    .unwrap();
    assert_eq!(value_of(&jo, "deposit").as_deref(), Some("650.00"));
    let report = verify(&jo, &trust()).unwrap();
    assert!(report.valid, "{:?}", report.messages);
    let form = report.form.unwrap();
    assert!(form.hidden.is_empty());
    let deposit = form
        .prefilled
        .iter()
        .find(|p| p.field == "deposit")
        .unwrap();
    assert!(deposit.changed && deposit.signer_can_change);
    // Alex's note now shows (optional).
    let alex = signs(&jo, "alex@example.com", "s2", &[("note", "OK")]).unwrap();
    assert!(verify(&alex, &trust()).unwrap().valid);
}

#[test]
fn signing_refuses_answers_for_hidden_fields_and_changes_to_locked_values() {
    let prepared = prepared_with(lease()).unwrap();
    let err = signs(
        &prepared,
        "jo@example.com",
        "s1",
        &[("pets", "false"), ("details", "a cat")],
    )
    .unwrap_err();
    assert!(err.to_string().contains("condition_hidden_value"), "{err}");
    let err = signs(&prepared, "jo@example.com", "s1", &[("rent", "1000")]).unwrap_err();
    assert!(err.to_string().contains("prefill_locked"), "{err}");
    // Repeating the locked value is fine.
    signs(&prepared, "jo@example.com", "s1", &[("rent", "1850.00")]).unwrap();
}

#[test]
fn the_verifier_rejects_a_filled_hidden_field_and_a_changed_locked_value() {
    let prepared = prepared_with(lease()).unwrap();
    let (key, mut req) = signer_request("jo@example.com", &prepared, "s1");
    req.field_values = vec![("pets".into(), "false".into())];
    let signed = sign_malicious(&prepared, &key, &req, false, &|env| {
        let f = env.fields.iter_mut().find(|f| f.id == "details").unwrap();
        f.value = Some("a cat".into());
    })
    .unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(!report.integrity_ok);
    assert!(has_code(&report, "condition_hidden_filled"), "{report:#?}");

    let signed = sign_malicious(&prepared, &key, &req, false, &|env| {
        let f = env.fields.iter_mut().find(|f| f.id == "rent").unwrap();
        f.value = Some("999.00".into());
    })
    .unwrap();
    let report = verify(&signed, &trust()).unwrap();
    assert!(has_code(&report, "prefill_changed"), "{report:#?}");

    // Nor may a signer rewrite a condition, a name or a prefilled value.
    for tamper in [
        &(|env: &mut signpdf_core::Envelope| {
            env.fields
                .iter_mut()
                .find(|f| f.id == "details")
                .unwrap()
                .condition = None;
        }) as &dyn Fn(&mut signpdf_core::Envelope),
        &|env| env.fields.iter_mut().find(|f| f.id == "rent").unwrap().name = Some("Rent".into()),
        &|env| {
            env.fields
                .iter_mut()
                .find(|f| f.id == "rent")
                .unwrap()
                .prefill
                .as_mut()
                .unwrap()
                .signer_can_change = true;
        },
    ] {
        let signed = sign_malicious(&prepared, &key, &req, false, tamper).unwrap();
        let report = verify(&signed, &trust()).unwrap();
        assert!(has_code(&report, "terms_changed"), "{report:#?}");
    }
}

#[test]
fn the_version_follows_what_the_document_uses() {
    let plain = vec![optional(checkbox("pets", "s1", 160.0, "Pets"))];
    let live = prepared_with(plain.clone()).unwrap();
    assert_eq!(
        read_envelope(&live).unwrap().schema_version,
        LIVE_SCHEMA_VERSION
    );
    let test_doc = prepared_test(plain, true).unwrap();
    assert_eq!(
        read_envelope(&test_doc).unwrap().schema_version,
        TEST_SCHEMA_VERSION
    );
    // A name alone is enough for version 16.
    let named_only = prepared_with(vec![named(
        "Pets",
        optional(checkbox("pets", "s1", 160.0, "Pets")),
    )])
    .unwrap();
    let env = read_envelope(&named_only).unwrap();
    assert_eq!(env.schema_version, SMART_FIELDS_FROM);
    // Round trip, and an older version cannot claim smart fields.
    let raw = serde_json::to_vec(&env).unwrap();
    assert_eq!(
        encode_envelope(&decode_envelope(&raw).unwrap()).unwrap(),
        raw
    );
    let mut old = env.clone();
    old.schema_version = 14;
    assert!(encode_envelope(&old).is_err());
    let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    json["schema_version"] = 15.into();
    let err = decode_envelope(&serde_json::to_vec(&json).unwrap()).unwrap_err();
    assert!(err.to_string().contains("version 16"), "{err}");
}

#[test]
fn preparation_refuses_bad_rules() {
    let mut fields = lease();
    // Jo's details read Alex's note: a later signer.
    fields[1].condition = when(vec![test("note", TestKind::IsFilledIn)]);
    refused(fields, "condition_later_recipient");
    let mut fields = lease();
    fields[1].condition = when(vec![test("parking", TestKind::IsTicked)]);
    refused(fields, "condition_test");
    let mut fields = lease();
    fields[0].condition = when(vec![test("details", TestKind::IsEmpty)]);
    refused(fields, "condition_loop");
    let mut fields = lease();
    fields[3].name = Some("pet DETAILS".into());
    refused(fields, "field_name");
    let mut fields = lease();
    fields[4].prefill = Some(Prefill {
        value: "1850".into(),
        signer_can_change: false,
    });
    refused(fields, "prefill_value");
    let mut fields = lease();
    fields.push(Field {
        prefill: Some(Prefill {
            value: "2027-01-01".into(),
            signer_can_change: false,
        }),
        ..optional(field("start", "s1", FieldType::Date, 0, 440.0))
    });
    refused(fields, "prefill_not_allowed");
}

#[test]
fn a_formula_over_a_hidden_field_counts_it_empty() {
    let pets = optional(checkbox("pets", "s1", 160.0, "Pets"));
    let fee = Field {
        number_format: Some(NumberFormat {
            decimals: 2,
            ..Default::default()
        }),
        condition: when(vec![test("pets", TestKind::IsTicked)]),
        ..optional(field("fee", "s1", FieldType::Number, 0, 200.0))
    };
    let total = Field {
        number_format: Some(NumberFormat {
            decimals: 2,
            ..Default::default()
        }),
        formula: Some(FormulaSpec {
            expr: "{fee} + 100".into(),
            map: Default::default(),
        }),
        ..field("total", "s1", FieldType::Formula, 0, 240.0)
    };
    // A note shown when the total is more than 100: only when the fee shows and counts.
    let note = Field {
        condition: when(vec![ConditionTest {
            value: Some("100".into()),
            ..test("total", TestKind::MoreThan)
        }]),
        ..optional(field("note", "s1", FieldType::Text, 0, 280.0))
    };
    let fields = vec![pets, fee, total, note];
    let prepared = prepared_with(fields.clone()).unwrap();
    let err = signs(
        &prepared,
        "jo@example.com",
        "s1",
        &[("pets", "false"), ("fee", "20")],
    )
    .unwrap_err();
    assert!(err.to_string().contains("condition_hidden_value"), "{err}");
    let signed = signs(&prepared, "jo@example.com", "s1", &[("pets", "false")]).unwrap();
    assert_eq!(value_of(&signed, "total").as_deref(), Some("100.00"));
    assert!(verify(&signed, &trust()).unwrap().valid);
    let signed = signs(
        &prepared,
        "jo@example.com",
        "s1",
        &[("pets", "true"), ("fee", "20"), ("note", "ok")],
    )
    .unwrap();
    assert_eq!(value_of(&signed, "total").as_deref(), Some("120.00"));
    assert!(verify(&signed, &trust()).unwrap().valid);

    // The page's helper agrees.
    let env = read_envelope(&prepared).unwrap();
    let given = [("pets", "true"), ("fee", "20")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let v = field_visibility(&env.fields, &given).unwrap();
    assert!(v.hidden.is_empty());
    assert_eq!(v.formulas["total"], "120.00");
    let given = [("pets", "false"), ("fee", "20")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let v = field_visibility(&env.fields, &given).unwrap();
    assert_eq!(
        v.hidden.into_iter().collect::<Vec<_>>(),
        ["fee".to_string(), "note".to_string()]
    );
    assert_eq!(v.formulas["total"], "100.00");
}

#[test]
fn a_locked_radio_choice_stays_chosen() {
    let basic = Field {
        prefill: Some(Prefill {
            value: "true".into(),
            signer_can_change: false,
        }),
        ..radio("plan-basic", "s1", "Plan", "Basic", 160.0)
    };
    let pro = radio("plan-pro", "s1", "Plan", "Pro", 200.0);
    let seats = Field {
        condition: when(vec![ConditionTest {
            value: Some("Pro".into()),
            ..test("Plan", TestKind::Is)
        }]),
        ..field("seats", "s1", FieldType::Text, 0, 240.0)
    };
    let prepared = prepared_with(vec![basic, pro, seats]).unwrap();
    let signed = signs(&prepared, "jo@example.com", "s1", &[]).unwrap();
    assert_eq!(value_of(&signed, "plan-basic").as_deref(), Some("true"));
    assert_eq!(value_of(&signed, "seats"), None);
    assert!(verify(&signed, &trust()).unwrap().valid);
    let err = signs(&prepared, "jo@example.com", "s1", &[("plan-pro", "true")]).unwrap_err();
    assert!(err.to_string().contains("prefill_locked"), "{err}");
}
