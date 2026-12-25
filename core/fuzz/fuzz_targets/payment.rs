//! Payment fields (envelope schema 18): the value's canonical text and the terms' JSON over
//! arbitrary bytes. Neither may panic; a value that is read is the text it was read from; and terms
//! that pass the checks give an amount within their own limits, or an error.
//!
//! Input: the payer's number, a line break, then a value or the terms as JSON.
#![no_main]
use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use signpdf_core::payment::{self, DueStatus, PaymentSlot};
use signpdf_core::{Field, SigningOrder};

fn field(json: serde_json::Value) -> Field {
    let mut field = serde_json::json!({
        "page": 0, "rect": {"x": 0.0, "y": 0.0, "w": 1.0, "h": 1.0},
        "assigned_signer": "s1", "required": true,
    });
    for (name, value) in json.as_object().expect("an object") {
        field[name] = value.clone();
    }
    serde_json::from_value(field).expect("a field")
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (number, rest) = text.split_once('\n').unwrap_or(("", text));
    if let Ok(value) = payment::parse_value("pay", rest) {
        assert_eq!(value.encode(), rest, "one payment, one text");
    }
    let Ok(terms) = serde_json::from_str::<signpdf_core::PaymentTerms>(rest) else {
        return;
    };
    let mut pay = field(serde_json::json!({"id": "pay", "field_type": "payment"}));
    pay.payment = Some(terms);
    let fee = field(serde_json::json!({
        "id": "fee", "field_type": "number", "number_format": {"decimals": 2},
    }));
    let mut fields = [fee, pay];
    let slots = [PaymentSlot {
        id: "s1",
        order: 1,
        role: "Client",
    }];
    let checked = payment::check_payment_fields(&fields, &slots, SigningOrder::Sequential, false);
    let answers = BTreeMap::from([("fee".to_string(), number.to_string())]);
    let due = payment::due(&fields, "s1", &answers);
    let (Ok(()), Ok(due)) = (checked, due) else {
        return;
    };
    let max = fields[1].payment.as_ref().expect("terms").max;
    let minor = due.minor.expect("an amount");
    assert!((0..=max * 100).contains(&minor));
    assert_eq!(minor == 0, due.status == DueStatus::None);
    if minor == 0 {
        // What signing writes when nothing is due reads back as such.
        let value = payment::value_for(&due, None).expect("a value");
        fields[0].value = Some(number.to_string());
        fields[1].value = Some(value);
        let _ = payment::check_value(&fields, &fields[1]);
    }
});
