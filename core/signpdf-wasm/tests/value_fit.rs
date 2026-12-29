//! `signpdf_value_fit`: a page or an editor learns whether a field shows a value whole.

use signpdf_wasm::{
    signpdf_certificate_with, signpdf_letters_for, signpdf_result_len, signpdf_result_ptr,
    signpdf_value_fit, ERR_DECODE, ERR_ENGINE, OK,
};

fn fit(field: &str, value: &str) -> (i32, String) {
    fit_with(field, value, "")
}

fn fit_with(field: &str, value: &str, forms: &str) -> (i32, String) {
    // SAFETY: the slices are live for the call.
    result(unsafe {
        signpdf_value_fit(
            field.as_ptr(),
            field.len(),
            value.as_ptr(),
            value.len(),
            forms.as_ptr(),
            forms.len(),
        )
    })
}

fn result(status: i32) -> (i32, String) {
    // SAFETY: the export just set the result buffer, which lives until the next call.
    let result =
        unsafe { std::slice::from_raw_parts(signpdf_result_ptr(), signpdf_result_len()).to_vec() };
    (status, String::from_utf8(result).unwrap())
}

#[test]
fn a_page_learns_how_much_of_a_value_fits() {
    let field = r#"{"id": "note", "field_type": "text", "page": 0, "assigned_signer": "s1",
        "required": false, "rect": {"x": 72, "y": 300, "w": 450, "h": 20}}"#;
    assert_eq!(
        fit(field, "At the desk"),
        (OK, r#"{"whole":true,"characters":11,"fits":11}"#.into())
    );
    assert_eq!(
        fit(field, &"é".repeat(150)),
        (OK, r#"{"whole":false,"characters":150,"fits":120}"#.into())
    );
    assert_eq!(fit(r#"{"field_type": "text"}"#, "x").0, ERR_DECODE);
    // Version 21 draws the letters, which are wider than the question marks before it.
    let value = "王".repeat(115);
    assert!(fit(field, &value).1.contains(r#""whole":true"#));
    assert!(fit_with(field, &value, "sc").1.contains(r#""whole":false"#));
    assert!(fit_with(field, &value, "plain")
        .1
        .contains(r#""whole":true"#));
    assert_eq!(fit_with(field, &value, "xx").0, ERR_DECODE);
}

#[test]
fn a_page_learns_which_drawings_to_fetch() {
    let letters_for = |texts: &str, forms: &str| {
        // SAFETY: the slices are live for the call.
        result(unsafe {
            signpdf_letters_for(texts.as_ptr(), texts.len(), forms.as_ptr(), forms.len())
        })
    };
    assert_eq!(
        letters_for(r#"["Jürgen", "Łu", "王"]"#, "tc"),
        (OK, r#"["common:7","common:14","tc:738"]"#.into())
    );
    assert_eq!(letters_for(r#"["Jürgen"]"#, "sc"), (OK, "[]".into()));
    assert_eq!(letters_for(r#"["王"]"#, "plain"), (OK, "[]".into()));
    // An older document draws none, as in `signpdf_value_fit`.
    assert_eq!(letters_for(r#"["王"]"#, ""), (OK, "[]".into()));
    // A refusal does not repeat what it was given.
    let (code, message) = letters_for(r#""王 Łukasz""#, "sc");
    assert_eq!(code, ERR_DECODE);
    assert_eq!(message, "the texts are not a JSON array of strings");
    let (code, message) = letters_for("[]", "王");
    assert_eq!(code, ERR_DECODE);
    assert_eq!(message, "the letter forms are sc, tc, jp, kr or plain");
}

#[test]
fn a_page_brings_the_letters_a_certificate_lacks() {
    let sample = signpdf_core::container::make_sample_pdf("Order");
    let with = |options: &str| {
        // SAFETY: the slices are live for the call.
        result(unsafe {
            signpdf_certificate_with(
                sample.as_ptr(),
                sample.len(),
                std::ptr::null(),
                0,
                options.as_ptr(),
                options.len(),
            )
        })
    };
    for bad in [
        "",
        "[]",
        r#"{"product": 1}"#,
        r#"{"letters": "x"}"#,
        r#"{"letters": [1]}"#,
        r#"{"letter_forms": "xx"}"#,
    ] {
        assert_eq!(with(bad).0, ERR_DECODE, "{bad}");
    }
    // A file that is no group of the set, and a PDF with no envelope, are the engine's to refuse.
    let (status, why) = with(r#"{"letters": ["AAAA"]}"#);
    assert_eq!(status, ERR_ENGINE);
    assert!(why.contains("letter drawings"), "{why}");
    assert_eq!(with("{}").0, ERR_ENGINE);
}
