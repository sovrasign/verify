//! Whether a field shows its value whole: [`signpdf_core::value_fit`] says so before signing, and
//! the verifier warns (`value_not_shown_whole`) without changing the verdict.

mod common;

use common::*;
use signpdf_core::formats::{ValueFormat, ValueFormatKind};
use signpdf_core::pades::{shows_whole, FieldMark, FieldText};
use signpdf_core::{
    container, prepare, sign, value_fit, verify, Field, FieldType, SigningOrder, VerificationReport,
};

fn text(ty: FieldType, w: f64, h: f64) -> Field {
    let mut f = field("note", "s1", ty, 0, 300.0);
    f.name = Some("Delivery note".into());
    f.rect.w = w;
    f.rect.h = h;
    f
}

/// The report of a document whose only signer typed `value` into `f`.
fn signed(f: Field, value: &str) -> VerificationReport {
    let pdf = container::make_sample_pdf("Order");
    let (pk, req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada Lovelace", "ada@example.com", 1)],
        vec![sig_field("sig", "s1", 0), f],
        SigningOrder::Sequential,
    );
    let prepared = prepare(&pdf, &req, &pk).unwrap();
    let (key, mut req) = signer_request("ada@example.com", &prepared, "s1");
    req.field_values = vec![("note".into(), value.into())];
    let out = sign(&prepared, &key, &req).unwrap();
    verify(&out, &trust()).unwrap()
}

fn warned(r: &VerificationReport) -> bool {
    assert!(r.valid, "{:?}", r.messages);
    let found: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.code == "value_not_shown_whole")
        .collect();
    assert_eq!(found.len(), r.warnings.len(), "{:?}", r.warnings);
    if let Some(f) = found.first() {
        assert_eq!(f.signer.as_deref(), Some("s1"));
        assert_eq!(f.revision, Some(1));
        assert!(f.text.contains("Delivery note"), "{}", f.text);
    }
    !found.is_empty()
}

#[test]
fn the_verifier_warns_exactly_when_the_page_shows_part_of_a_value() {
    let wide = || text(FieldType::Text, 450.0, 20.0);
    let line = |n: usize| "Leave it at the desk, ".repeat(10)[..n].replace(" ", "_");
    for (f, value, whole) in [
        (wide(), "Leave it at the desk.".to_string(), true),
        (wide(), line(120), true),
        (wide(), line(121), false),
        // Shrunk to fit is shown whole; at the smallest type the field's edge hides the end.
        (text(FieldType::Text, 60.0, 20.0), line(21), true),
        (text(FieldType::Text, 60.0, 20.0), line(60), false),
        (text(FieldType::Multiline, 200.0, 40.0), line(200), true),
    ] {
        let fit = value_fit(&f, &value);
        assert_eq!(fit.whole, whole, "{value}: {fit:?}");
        assert_eq!(fit.characters, value.chars().count());
        assert_eq!(warned(&signed(f, &value)), !whole, "{value}");
    }
}

#[test]
fn what_fits_is_the_longest_start_that_is_shown_whole() {
    let value = "Leave it at the desk. ".repeat(100).trim().to_string();
    for f in [
        text(FieldType::Text, 450.0, 20.0),
        text(FieldType::Text, 60.0, 20.0),
        text(FieldType::Multiline, 100.0, 40.0),
    ] {
        let fit = value_fit(&f, &value);
        assert!(
            !fit.whole && fit.fits > 0 && fit.fits < fit.characters,
            "{fit:?}"
        );
        let start = |n: usize| value.chars().take(n).collect::<String>();
        // The stored value has no spaces around it: count what is left.
        let part = start(fit.fits);
        assert!(value_fit(&f, part.trim()).whole, "{fit:?}");
        let longer = start(fit.fits + 8);
        assert!(!value_fit(&f, longer.trim()).whole, "{fit:?}");
    }
    assert_eq!(
        value_fit(&text(FieldType::Text, 450.0, 20.0), &value).fits,
        120
    );
    // A low field hides the top of a short text, and shows a longer one in smaller type.
    let low = text(FieldType::Text, 200.0, 6.0);
    let fits = value_fit(&low, &"A".repeat(200)).fits;
    assert!(!value_fit(&low, "A").whole);
    assert!(value_fit(&low, &"A".repeat(fits)).whole && fits > 0);
    assert!(!value_fit(&low, &"A".repeat(fits + 1)).whole);
}

#[test]
fn the_text_measured_is_the_text_drawn() {
    // Masked: fewer letters to show than were typed is no reason to call it cut.
    let ssn = Field {
        value_format: Some(ValueFormat::of(ValueFormatKind::UsSsn)),
        ..text(FieldType::Text, 100.0, 20.0)
    };
    let fit = value_fit(&ssn, "123456789");
    assert!(fit.whole);
    assert_eq!(fit.characters, 11);
    assert!(value_fit(&text(FieldType::Text, 100.0, 20.0), "").whole);
    // Too flat for its type.
    assert!(!value_fit(&text(FieldType::Text, 100.0, 4.0), "Yes").whole);
}

/// A sender's own words beside a checkbox: checked before sending, since no signer can shorten them.
#[test]
fn a_caption_is_measured_beside_its_mark() {
    let caption = "I have read the terms and the privacy notice";
    let mut tick = checkbox("tick", "s1", 300.0, caption);
    (tick.rect.w, tick.rect.h) = (300.0, 18.0);
    let fit = value_fit(&tick, "");
    assert_eq!((fit.whole, fit.characters), (true, caption.len()));
    // The same width without room for the caption: the mark still fits, the words do not.
    tick.rect.w = 60.0;
    let fit = value_fit(&tick, "false");
    assert!(!fit.whole && fit.fits > 0 && fit.fits < caption.len());
    tick.label = Some(caption[..fit.fits].into());
    assert!(value_fit(&tick, "true").whole);
}

#[test]
fn what_is_measured_is_where_the_engine_puts_it() {
    let show = |mark, multiline, w: f32, h: f32, text: &str| {
        let ft = FieldText {
            name: "f".into(),
            page_index: 0,
            rect: [72.0, 300.0, 72.0 + w, 300.0 + h],
            text: text.into(),
            mark,
            multiline,
            letters: None,
        };
        shows_whole(&ft)
    };
    let line = |w, h, text| show(FieldMark::None, false, w, h, text);
    // One line in a flat field: small letters fit where capitals, or their accents, do not.
    assert!(line(100.0, 6.0, "sum"));
    assert!(!line(100.0, 6.0, "Sum"));
    assert!(line(100.0, 7.0, "Elan"));
    assert!(!line(100.0, 7.0, "Élan"));
    // A line break in a one-line text is drawn as one character, not as a second line.
    assert!(line(100.0, 20.0, "one\ntwo"));
    // A payment's lines each have a row: narrow enough is not enough when the rows are flat.
    let rows = |h, text| show(FieldMark::Lines, false, 200.0, h, text);
    assert!(rows(60.0, "Total: 250.00 USD\nHeld on a card"));
    assert!(!rows(8.0, "Total: 250.00 USD\nHeld on a card"));
    assert_eq!(rows(12.0, "A\nB\nC"), rows(12.0, "A\rB\rC"));
    // Wrapped text: a letter wider than the field is hidden by its edge, however high it is.
    let wrapped = |w, h, text| show(FieldMark::None, true, w, h, text);
    assert!(wrapped(40.0, 40.0, "Wide"));
    assert!(!wrapped(6.0, 200.0, "W"));
    // It is what the page shows that counts, not whether signing would have taken it.
    assert!(wrapped(8.0, 9.0, "W"));
}

#[test]
fn a_further_signature_field_is_measured_too() {
    let mut stamp = field("again", "s1", FieldType::Signature, 0, 300.0);
    stamp.rect.h = 20.0;
    for (w, whole) in [(300.0, true), (30.0, false)] {
        stamp.rect.w = w;
        let pdf = container::make_sample_pdf("Order");
        let (pk, req) = prepare_request(
            &pdf,
            vec![spec("s1", "Ada Lovelace", "ada@example.com", 1)],
            vec![sig_field("sig", "s1", 0), stamp.clone()],
            SigningOrder::Sequential,
        );
        let prepared = prepare(&pdf, &req, &pk).unwrap();
        let (key, req) = signer_request("ada@example.com", &prepared, "s1");
        let report = verify(&sign(&prepared, &key, &req).unwrap(), &trust()).unwrap();
        assert!(report.valid, "{:?}", report.messages);
        assert_eq!(report.warnings.is_empty(), whole, "{:?}", report.warnings);
    }
}
