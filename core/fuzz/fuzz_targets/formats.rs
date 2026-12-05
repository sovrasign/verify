//! Field formats, length rules and card-number ranges/JSON pointers.
#![no_main]
use libfuzzer_sys::fuzz_target;
use signpdf_core::{
    currency::Currency,
    decimal::Decimal,
    formats::{
        check_length, find_card_number, find_card_number_in_json, Format, POSTAL_CODE_COUNTRIES,
    },
    pattern::Pattern,
};

fn check(format: Format, text: &str) {
    if let Ok(canonical) = format.check(text) {
        let _ = format.display(&canonical);
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let first = data.first().copied().unwrap_or(0);
    let second = data.get(1).copied().unwrap_or(0);
    for format in [
        Format::Email,
        Format::Phone,
        Format::Number {
            min: (first & 1 != 0).then_some(Decimal::ZERO),
            max: (first & 2 != 0).then_some(Decimal::ONE),
            decimals: second % 19,
        },
        Format::Iban,
        Format::UsSsn,
        Format::UsEin,
    ] {
        check(format, text);
    }
    // One currency and one country per input, picked by its bytes: checking all of them on
    // every input ran under 2,000 inputs a minute.
    let third = data.get(2).copied().unwrap_or(0) as usize;
    let currencies: Vec<Currency> = Currency::all().collect();
    check(Format::Amount(currencies[third % currencies.len()]), text);
    let country = POSTAL_CODE_COUNTRIES[(first as usize ^ third) % POSTAL_CODE_COUNTRIES.len()];
    check(Format::PostalCode(country.to_owned()), text);
    check(Format::PostalCode("ZZ".to_owned()), text);
    if let Ok(pattern) = Pattern::new(".*") {
        check(Format::Pattern(pattern), text);
    }
    let (source, value) = text.split_once('\n').unwrap_or((text, ""));
    if let Ok(pattern) = Pattern::new(source) {
        check(Format::Pattern(pattern), value);
    }
    let _ = check_length(
        text,
        (first & 1 != 0).then_some(first as u32),
        (first & 2 != 0).then_some(second as u32),
    );
    if let Some(range) = find_card_number(text) {
        assert!(range.start < range.end && range.end <= text.len());
        assert!(text.is_char_boundary(range.start) && text.is_char_boundary(range.end));
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(pointer) = find_card_number_in_json(&json) {
            assert!(json.pointer(&pointer).is_some());
        }
    }
});
