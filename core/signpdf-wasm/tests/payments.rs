//! The payment exports (envelope schema 18): what a page shows, what a service asks the processor
//! to hold and what signing seals come from one computation, in the verify-only module as in the
//! signer's.

use serde_json::{json, Value};
use signpdf_wasm::{
    signpdf_check_payment_terms, signpdf_check_value, signpdf_payment_due, signpdf_payment_value,
    signpdf_result_len, signpdf_result_ptr, ERR_DECODE, OK,
};

fn result(status: i32) -> (i32, String) {
    // SAFETY: the export just set the result buffer, which lives until the next call.
    let result =
        unsafe { std::slice::from_raw_parts(signpdf_result_ptr(), signpdf_result_len()).to_vec() };
    (status, String::from_utf8(result).unwrap())
}

fn due(envelope: &str, signer: &str, answers: &str) -> (i32, String) {
    // SAFETY: the slices are live for the call.
    result(unsafe {
        signpdf_payment_due(
            envelope.as_ptr(),
            envelope.len(),
            signer.as_ptr(),
            signer.len(),
            answers.as_ptr(),
            answers.len(),
        )
    })
}

fn value(envelope: &str, signer: &str, answers: &str, hold: &str) -> (i32, String) {
    // SAFETY: the slices are live for the call.
    result(unsafe {
        signpdf_payment_value(
            envelope.as_ptr(),
            envelope.len(),
            signer.as_ptr(),
            signer.len(),
            answers.as_ptr(),
            answers.len(),
            hold.as_ptr(),
            hold.len(),
        )
    })
}

fn check_terms(form: &Value) -> (i32, String) {
    let form = form.to_string();
    // SAFETY: the slice is live for the call.
    result(unsafe { signpdf_check_payment_terms(form.as_ptr(), form.len()) })
}

fn ok((status, text): (i32, String)) -> Value {
    assert_eq!(status, OK, "{text}");
    serde_json::from_str(&text).unwrap()
}

/// A form: the payer states their fee and pays 30% of it, less a fixed discount.
fn form() -> Value {
    let rect = json!({"x": 72, "y": 100, "w": 220, "h": 44});
    json!({
        "fields": [
            {
                "id": "fee", "field_type": "number", "page": 0, "rect": rect,
                "assigned_signer": "s1", "required": true, "number_format": {"decimals": 2},
            },
            {
                "id": "pay", "field_type": "payment", "page": 0, "rect": rect,
                "assigned_signer": "s1", "required": true,
                "payment": {
                    "processor": "stripe", "account": "acct_1", "payee": "Oak Studio",
                    "payee_country": "US", "contact": "billing@example.com", "currency": "USD",
                    "lines": [
                        {"label": "Deposit", "formula": {"expr": "{fee} * 0.3", "map": {}}},
                        {"label": "Discount", "amount": "-50.00"},
                    ],
                    "max": 1000, "timing": "completion",
                    "balance": {"label": "Balance", "formula": {"expr": "{fee} * 0.7", "map": {}}},
                },
            },
        ],
        "signers": [
            {"id": "s1", "order": 1, "role": "Client"},
            {"id": "s2", "order": 2, "role": "Approver"},
        ],
    })
}

fn hold() -> Value {
    json!({
        "reference": "pi_1", "brand": "visa", "last4": "4242", "at": "2026-12-22T10:15:00Z",
        "keep_card": false, "text": "pay-1", "lang": "en",
        "statement": "I agree to pay USD 250.00.",
    })
}

#[test]
fn the_amount_due_comes_with_its_lines_and_its_minor_units() {
    let form = form().to_string();
    assert_eq!(
        ok(due(&form, "s1", r#"{"fee": "1000.00"}"#)),
        json!({
            "ok": true, "status": "due", "field": "pay", "amount": "250.00", "minor": 25000,
            "currency": "USD",
            "lines": [
                {"label": "Deposit", "amount": "300.00"},
                {"label": "Discount", "amount": "-50.00"},
            ],
            "balance": {"label": "Balance", "amount": "700.00"},
        })
    );
    assert_eq!(
        ok(due(&form, "s2", ""))["status"],
        "no_payment",
        "another signer pays nothing"
    );
}

#[test]
fn an_amount_that_cannot_be_asked_for_is_refused_with_its_code() {
    let form = form().to_string();
    for (fee, code) in [
        ("0.00", "negative_amount"),
        ("9000.00", "amount_over_maximum"),
    ] {
        let refused = ok(due(&form, "s1", &json!({ "fee": fee }).to_string()));
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(refused["error_code"], code);
        assert_eq!(refused["field"], "pay");
    }
}

#[test]
fn the_value_is_the_canonical_text_of_the_hold_for_that_amount() {
    let form = form().to_string();
    let answers = r#"{"fee": "1000.00"}"#;
    let made = ok(value(&form, "s1", answers, &hold().to_string()));
    let text = made["value"].as_str().expect("a value");
    assert!(
        text.starts_with(r#"{"v":1,"status":"held","amount":"250.00","currency":"USD","#),
        "{text}"
    );
    // Nothing due: no hold is needed, and one is refused.
    let zero = json!({"fields": [form_field("50.00")]}).to_string();
    assert_eq!(ok(due(&zero, "s1", ""))["status"], "none");
    assert_eq!(ok(value(&zero, "s1", "", ""))["ok"], true);
    assert_eq!(ok(value(&zero, "s1", "", &hold().to_string()))["ok"], false);
    // A hold the format has no place for.
    let mut bad = hold();
    bad["last4"] = json!("42");
    let refused = ok(value(&form, "s1", answers, &bad.to_string()));
    assert_eq!(refused["error_code"], "payment_value_invalid");
    assert_eq!(refused["member"], "last4");
}

/// The payment field with two fixed lines, `amount` and its opposite: nothing due.
fn form_field(amount: &str) -> Value {
    let mut field = form()["fields"][1].clone();
    field["payment"]["lines"] = json!([
        {"label": "Fee", "amount": amount}, {"label": "Credit", "amount": format!("-{amount}")},
    ]);
    field["payment"].as_object_mut().unwrap().remove("balance");
    field
}

#[test]
fn an_editor_checks_the_terms_as_prepare_does() {
    assert_eq!(ok(check_terms(&form())), json!({"ok": true}));
    let refuse = |change: &dyn Fn(&mut Value), member: &str| {
        let mut form = form();
        change(&mut form);
        let refused = ok(check_terms(&form));
        assert_eq!(refused["ok"], false, "{member}: {refused}");
        assert_eq!(refused["error_code"], "payment_terms_invalid", "{member}");
        assert_eq!(refused["member"], member, "{refused}");
        assert_eq!(refused["field"], "pay");
    };
    refuse(
        &|f| f["fields"][1]["payment"]["currency"] = json!("usd"),
        "currency",
    );
    refuse(&|f| f["fields"][1]["payment"]["max"] = json!(0), "max");
    refuse(&|f| f["fields"][1]["payment"]["lines"] = json!([]), "lines");
    refuse(&|f| f["test"] = json!(true), "test");
    // An approver cannot pay.
    let mut form = form();
    form["fields"][1]["assigned_signer"] = json!("s2");
    assert_eq!(ok(check_terms(&form))["ok"], false);
    // Nor can a slot that approves, whatever its role is called.
    form["signers"][1]["role"] = json!("Finance");
    assert_eq!(ok(check_terms(&form))["ok"], true);
    form["signers"][1]["action"] = json!("approve");
    assert_eq!(ok(check_terms(&form))["ok"], false);
    // With an approver or a group in the form (schema 19) only the action decides: the role
    // `approver` of a slot that signs says nothing.
    form["fields"][1]["assigned_signer"] = json!("s1");
    form["signers"][0]["role"] = json!("approver");
    assert_eq!(ok(check_terms(&form))["ok"], true);
    form["signers"][1]["action"] = json!("sign");
    assert_eq!(ok(check_terms(&form))["ok"], false);
    form["signers"][1]["allowed_emails"] = json!(["dan@example.test"]);
    assert_eq!(ok(check_terms(&form))["ok"], true);
}

#[test]
fn a_card_number_is_refused_before_it_is_typed_into_a_document() {
    let field = r#"{"field_type": "text"}"#;
    let card = ["4242"; 4].join(" ");
    // SAFETY: both slices are live for the call.
    let (status, text) = result(unsafe {
        signpdf_check_value(field.as_ptr(), field.len(), card.as_ptr(), card.len())
    });
    assert_eq!(status, OK);
    let refused: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(refused["error_code"], "value_card_number");
    assert!(
        !text.contains("4242"),
        "the answer never repeats it: {text}"
    );
}

#[test]
fn what_cannot_be_read_is_a_decode_error() {
    let form = form().to_string();
    assert_eq!(due("{", "s1", "").0, ERR_DECODE);
    assert_eq!(due("{}", "s1", "").0, ERR_DECODE);
    assert_eq!(due(&form, "s1", "[1]").0, ERR_DECODE);
    assert_eq!(value(&form, "s1", "", "{").0, ERR_DECODE);
    assert_eq!(check_terms(&json!([])).0, ERR_DECODE);
}
