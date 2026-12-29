//! Envelope schema version 21: a signer's text in any script the letter set has is drawn as it is
//! written, instead of as `?`, and only with the pinned drawings (`signpdf_core::letters`).

mod common;
mod letters_sample;

use common::*;
use letters_sample::{group_files, group_files_of};
use signpdf_core::crypto::KeyPair;
use signpdf_core::letters::{groups_for, GroupAddress, LetterForms, Region, ALL_REGIONS};
use signpdf_core::schema::{decode_envelope, encode_envelope, UNICODE_TEXT_FROM};
use signpdf_core::workflow::testing::{
    sign_edited, sign_malicious, sign_redrawn, sign_with_extra_objects,
};
use signpdf_core::{
    container, prepare, sign, signer_increment_check, value_fit_with, verify, Field, FieldType,
    Prefill, SignPdfError, SignRequest, SigningOrder, VerificationReport,
};

const LETTER: &str = "/SPDF_Letter";

fn note(ty: FieldType, w: f64, h: f64) -> Field {
    let mut f = field("note", "s1", ty, 0, 300.0);
    f.name = Some("Delivery note".into());
    f.rect.w = w;
    f.rect.h = h;
    f
}

const EMAIL: &str = "ada@example.com";

fn prepared(fields: Vec<Field>, unicode_text: bool) -> Result<Vec<u8>, SignPdfError> {
    prepared_for(EMAIL, fields, unicode_text)
}

fn prepared_for(
    email: &str,
    fields: Vec<Field>,
    unicode_text: bool,
) -> Result<Vec<u8>, SignPdfError> {
    let pdf = container::make_sample_pdf("Order");
    let mut all = vec![sig_field("sig", "s1", 0)];
    all.extend(fields);
    let (pk, mut req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada", email, 1)],
        all,
        SigningOrder::Sequential,
    );
    req.unicode_text = unicode_text;
    prepare(&pdf, &req, &pk)
}

/// The request of the signer `email`, who types `value` in the note.
fn request(pdf: &[u8], email: &str, value: &str, forms: LetterForms) -> (KeyPair, SignRequest) {
    let (key, mut req) = signer_request(email, pdf, "s1");
    req.field_values = vec![("note".into(), value.into())];
    req.letter_forms = Some(forms);
    req.letters = drawings(forms.region().unwrap_or_default());
    (key, req)
}

fn drawings(region: Region) -> Vec<String> {
    group_files_of(region)
        .iter()
        .map(|f| signpdf_core::crypto::b64_encode_pub(f))
        .collect()
}

fn report(pdf: &[u8]) -> VerificationReport {
    verify(pdf, &trust()).unwrap()
}

fn codes(r: &VerificationReport) -> Vec<&str> {
    r.findings.iter().map(|f| f.code.as_str()).collect()
}

fn holds(pdf: &[u8], text: &str) -> bool {
    pdf.windows(text.len()).any(|w| w == text.as_bytes())
}

fn wide() -> Field {
    note(FieldType::Text, 400.0, 24.0)
}

/// Each text with the forms its signer asks for, and the region its letters are drawn with.
const TEXTS: &[(&str, LetterForms, Region)] = &[
    ("Zoë Łukasz Ångström", LetterForms::Sc, Region::Sc),
    ("Nguyễn Ệ", LetterForms::Jp, Region::Jp),
    ("Ελλάδα Ώ €№", LetterForms::Sc, Region::Sc),
    ("Юлія Ґ Ђ", LetterForms::Kr, Region::Kr),
    ("王小明 骨直令", LetterForms::Sc, Region::Sc),
    ("王小明、骨直令。（０）", LetterForms::Tc, Region::Tc),
    ("骨直令", LetterForms::Jp, Region::Jp),
    // The text itself says which forms: kana Japanese, Hangul Korean.
    ("山田太郎 さくら サクラ", LetterForms::Sc, Region::Jp),
    ("김민수 骨", LetterForms::Tc, Region::Kr),
];

#[test]
fn every_script_of_the_set_is_drawn_and_verified() {
    let pdf = prepared(vec![wide()], true).unwrap();
    for (value, forms, region) in TEXTS {
        let (key, mut req) = request(&pdf, EMAIL, value, *forms);
        req.letters = drawings(*region);
        let out = sign(&pdf, &key, &req).unwrap_or_else(|e| panic!("{value}: {e}"));
        let r = report(&out);
        assert!(r.valid, "{value}: {:?}", r.messages);
        assert!(r.warnings.is_empty(), "{value}: {:?}", r.warnings);
        let env = r.envelope.as_ref().unwrap();
        assert_eq!(env.schema_version, UNICODE_TEXT_FROM);
        assert_eq!(env.signatures[0].letters, Some(*forms));
        assert_eq!(env.fields[1].value.as_deref(), Some(*value));
        signer_increment_check(&out, 0).unwrap();
        // One drawing for each different letter, and none left as a question mark.
        let mut letters: Vec<char> = value.chars().collect();
        letters.sort_unstable();
        letters.dedup();
        assert_eq!(out_count(&out, LETTER), letters.len(), "{value}");
        assert!(!holds(&out, "/u003F"), "{value}");
        // What copying the text gives, and what a reader without the fonts shows.
        for c in letters {
            let units: String = c
                .encode_utf16(&mut [0; 2])
                .iter()
                .map(|u| format!("{u:04X}"))
                .collect();
            assert!(holds(&out, &format!("> <{units}>\n")), "{value}: {c}");
        }
    }
}

fn out_count(pdf: &[u8], text: &str) -> usize {
    pdf.windows(text.len())
        .filter(|w| *w == text.as_bytes())
        .count()
}

#[test]
fn text_of_the_standard_font_keeps_it() {
    let pdf = prepared(vec![wide()], true).unwrap();
    // Also what neither font has: a letter of a script the set lacks is '?' and the report says so.
    for (value, warned) in [("Jürgen Müller, 12 €", false), ("Ada שלום", true)] {
        let (key, mut req) = request(&pdf, EMAIL, value, LetterForms::Sc);
        req.letters.clear();
        let out = sign(&pdf, &key, &req).unwrap();
        let r = report(&out);
        assert!(r.valid, "{:?}", r.messages);
        assert_eq!(codes(&r), vec!["letters_not_shown"; usize::from(warned)]);
        assert!(!holds(&out, LETTER) && !holds(&out, "/L0"));
    }
}

#[test]
fn an_older_version_is_drawn_as_before() {
    let pdf = prepared(vec![wide()], false).unwrap();
    let (key, req) = request(&pdf, EMAIL, "Łukasz 王小明", LetterForms::Tc);
    let out = sign(&pdf, &key, &req).unwrap();
    let r = report(&out);
    // The page is as it always was; since this version the report says what it does not show.
    assert!(r.valid, "{:?}", r.messages);
    assert_eq!(codes(&r), ["letters_not_shown"]);
    let env = r.envelope.as_ref().unwrap();
    assert!(env.schema_version < UNICODE_TEXT_FROM);
    assert_eq!(env.signatures[0].letters, None);
    assert!(holds(&out, "(?ukasz ???) Tj"));
    assert!(!holds(&out, LETTER));
}

/// The records' `letters` belongs to version 21: an envelope of an older version that has it is
/// neither read nor written.
#[test]
fn an_older_record_has_no_letters() {
    let pdf = prepared(vec![wide()], false).unwrap();
    let (key, req) = request(&pdf, EMAIL, "9 to 5", LetterForms::Sc);
    let env = report(&sign(&pdf, &key, &req).unwrap()).envelope.unwrap();
    assert!(env.schema_version < UNICODE_TEXT_FROM);
    let mut json: serde_json::Value =
        serde_json::from_slice(&encode_envelope(&env).unwrap()).unwrap();
    assert!(json["signatures"][0].get("letters").is_none());
    json["signatures"][0]["letters"] = "sc".into();
    let err = decode_envelope(&serde_json::to_vec(&json).unwrap()).unwrap_err();
    assert!(err.to_string().contains("letters"), "{err}");
    let mut with = env;
    with.signatures[0].letters = Some(LetterForms::Sc);
    assert!(encode_envelope(&with).is_err());
}

#[test]
fn an_accent_typed_apart_is_drawn_with_its_letter() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let value = "Nguye\u{302}\u{303}n Zoe\u{308}";
    let (key, req) = request(&pdf, EMAIL, value, LetterForms::Sc);
    let out = sign(&pdf, &key, &req).unwrap();
    let r = report(&out);
    assert!(r.valid && r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(holds(&out, "/u1EC5"));
    // The record keeps what was typed.
    let env = r.envelope.unwrap();
    assert_eq!(env.fields[1].value.as_deref(), Some(value));
}

#[test]
fn signing_names_every_drawing_it_lacks() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let value = "王小明 Łukasz";
    let (key, mut req) = request(&pdf, EMAIL, value, LetterForms::Tc);
    req.letters.clear();
    let needed = match sign(&pdf, &key, &req).unwrap_err() {
        SignPdfError::LettersNeeded(needed) => needed,
        e => panic!("{e}"),
    };
    // Which they are is for the host alone: neither the message nor what a log prints of the error
    // holds an address or a letter.
    let error = SignPdfError::LettersNeeded(needed.clone());
    assert_eq!(
        error.to_string(),
        "the drawings of some characters are needed to sign"
    );
    let printed = format!("{error:?} {error:#?}").to_lowercase();
    for part in ["common", "tc", "738", "1848", "14", "王", "ł"] {
        assert!(!printed.contains(part), "{part}: {printed}");
    }
    // The same list a host can ask for before.
    assert_eq!(needed, groups_for([value], LetterForms::Tc));
    assert!(needed.contains(&GroupAddress::of('王', Region::Tc)));
    assert!(needed.iter().any(|g| g.region.is_none()));
    // With exactly those groups it signs: each address names the served file and the group in it.
    let files: Vec<String> = group_files()
        .iter()
        .filter(|(pack, file)| {
            let group = u32::from_be_bytes(file[5..9].try_into().unwrap());
            let region = pack.checked_sub(1).map(|i| Region::ALL[usize::from(i)]);
            needed.contains(&GroupAddress { region, group })
        })
        .map(|(_, file)| signpdf_core::crypto::b64_encode_pub(file))
        .collect();
    assert_eq!(files.len(), needed.len());
    req.letters = files;
    let out = sign(&pdf, &key, &req).unwrap();
    assert!(report(&out).valid);
    // Drawings of another region do not stand in.
    let (key, mut req) = request(&pdf, EMAIL, "骨", LetterForms::Tc);
    req.letters = drawings(Region::Jp);
    assert!(matches!(
        sign(&pdf, &key, &req),
        Err(SignPdfError::LettersNeeded(_))
    ));
}

#[test]
fn a_changed_group_file_is_refused() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, mut req) = request(&pdf, EMAIL, "王", LetterForms::Sc);
    let mut file = group_files_of(Region::Sc).remove(0);
    *file.last_mut().unwrap() ^= 1;
    req.letters[0] = signpdf_core::crypto::b64_encode_pub(&file);
    let e = sign(&pdf, &key, &req).unwrap_err().to_string();
    assert!(e.contains("letter drawings"), "{e}");
}

#[test]
fn without_drawings_a_signer_can_still_sign_and_the_report_says_so() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, mut req) = request(&pdf, EMAIL, "王小明", LetterForms::Plain);
    req.letters.clear();
    let out = sign(&pdf, &key, &req).unwrap();
    let r = report(&out);
    assert!(r.valid, "{:?}", r.messages);
    assert_eq!(codes(&r), ["letters_not_shown"]);
    assert!(holds(&out, "(???) Tj"));
}

#[test]
fn a_typed_text_that_does_not_fit_is_refused_with_how_much_fits() {
    let long = "王小明".repeat(30);
    for ty in [FieldType::Text, FieldType::Multiline] {
        let f = note(ty, 120.0, 20.0);
        let pdf = prepared(vec![f.clone()], true).unwrap();
        let (key, mut req) = request(&pdf, EMAIL, &long, LetterForms::Sc);
        let e = sign(&pdf, &key, &req).unwrap_err().to_string();
        let fit = value_fit_with(&f, &long, Some(LetterForms::Sc));
        assert!(
            !fit.whole && fit.fits > 0 && fit.characters == 90,
            "{fit:?}"
        );
        assert!(e.contains("Delivery note"), "{e}");
        assert!(e.contains(&format!("only {} of its", fit.fits)), "{e}");
        // So much fits, and no more.
        let cut = |n: usize| long.chars().take(n).collect::<String>();
        req.field_values[0].1 = cut(fit.fits + 1);
        assert!(sign(&pdf, &key, &req).is_err());
        req.field_values[0].1 = cut(fit.fits);
        let r = report(&sign(&pdf, &key, &req).unwrap());
        assert!(r.valid && r.warnings.is_empty(), "{:?}", r.warnings);
    }
}

#[test]
fn a_prefilled_text_is_checked_before_sending_and_never_stops_the_signer() {
    let filled = |ty, value: &str, signer_can_change| {
        let mut f = note(ty, 120.0, 20.0);
        f.prefill = Some(Prefill {
            value: value.into(),
            signer_can_change,
        });
        f
    };
    let long = "王小明".repeat(30);
    // One that fits with the letter set, and not in the question marks of a device without it.
    let narrow = "ł".repeat(80);
    assert!(
        value_fit_with(
            &note(FieldType::Text, 120.0, 20.0),
            &narrow,
            Some(LetterForms::Sc)
        )
        .whole
    );
    prepared(vec![filled(FieldType::Text, &narrow, false)], true).unwrap_err();
    for ty in [FieldType::Text, FieldType::Multiline] {
        let e = prepared(vec![filled(ty, &long, false)], true).unwrap_err();
        assert!(e.to_string().contains("field note"), "{e}");
        assert!(e.to_string().contains("does not fit in"), "{e}");
        for (can_change, answered) in [(false, false), (true, false), (true, true)] {
            let pdf = prepared(vec![filled(ty, "王小明", can_change)], true).unwrap();
            for forms in [LetterForms::Sc, LetterForms::Plain] {
                let (key, mut req) = request(&pdf, EMAIL, "骨直令", forms);
                if !answered {
                    req.field_values.clear();
                }
                assert!(report(&sign(&pdf, &key, &req).unwrap()).valid);
            }
        }
    }
    // An older version takes it as it did.
    prepared(vec![filled(FieldType::Text, &long, false)], false).unwrap();
}

#[test]
fn a_long_address_never_stops_the_signer_and_the_report_says_when_it_is_cut() {
    for unicode in [false, true] {
        for (email, cut) in [
            (EMAIL.to_string(), false),
            (
                format!("{}@a-department.example.com", "ada.lovelace".repeat(5)),
                true,
            ),
        ] {
            let pdf = prepared_for(&email, vec![wide()], unicode).unwrap();
            let (key, req) = request(&pdf, &email, "Yes", LetterForms::Sc);
            let r = report(&sign(&pdf, &key, &req).unwrap());
            assert!(r.valid, "{:?}", r.messages);
            assert_eq!(
                codes(&r),
                vec!["identity_not_shown_whole"; usize::from(cut)]
            );
        }
    }
}

/// A box lower than its texts cuts the address, whatever its length.
#[test]
fn an_address_above_its_box_is_not_shown_whole() {
    let source = container::make_sample_pdf("Order");
    for (h, cut) in [(40.0, false), (9.0, true)] {
        let mut sig = sig_field("sig", "s1", 0);
        sig.rect.h = h;
        let (pk, req) = prepare_request(
            &source,
            vec![spec("s1", "Ada", EMAIL, 1)],
            vec![sig],
            SigningOrder::Sequential,
        );
        let pdf = prepare(&source, &req, &pk).unwrap();
        let (key, req) = signer_request(EMAIL, &pdf, "s1");
        let r = report(&sign(&pdf, &key, &req).unwrap());
        assert!(r.valid, "{:?}", r.messages);
        let expected = vec!["identity_not_shown_whole"; usize::from(cut)];
        assert_eq!(codes(&r), expected, "{h}");
    }
}

/// Whether an optional date may stay empty is the host's choice alone, with the letter set or
/// without it.
#[test]
fn an_optional_date_stays_asked_for_unless_the_host_lets_it_be_empty() {
    // With letters, empty dates: the version, whether the date is sealed as required, and whether
    // it may stay empty.
    for (letters, may_be_empty, version, required, signs) in [
        (false, false, None, false, false),
        (false, true, Some(20), false, true),
        (true, false, Some(21), true, false),
        (true, true, Some(21), false, true),
    ] {
        let mut date = field("d", "s1", FieldType::Date, 0, 250.0);
        date.required = false;
        let pdf = container::make_sample_pdf("Order");
        let (pk, mut req) = prepare_request(
            &pdf,
            vec![spec("s1", "Ada", EMAIL, 1)],
            vec![sig_field("sig", "s1", 0), date],
            SigningOrder::Sequential,
        );
        (req.unicode_text, req.empty_optional_dates) = (letters, may_be_empty);
        let pdf = prepare(&pdf, &req, &pk).unwrap();
        let env = report(&pdf).envelope.unwrap();
        match version {
            Some(v) => assert_eq!(env.schema_version, v),
            None => assert!(env.schema_version < 20),
        }
        assert_eq!(env.fields[1].required, required);
        let (key, mut req) = signer_request(EMAIL, &pdf, "s1");
        assert_eq!(sign(&pdf, &key, &req).is_ok(), signs);
        // With a date it signs in all four.
        req.field_values = vec![("d".into(), "2026-12-26".into())];
        assert!(report(&sign(&pdf, &key, &req).unwrap()).valid);
    }
}

// --- a modified signing client -------------------------------------------------------------------

/// Sign "王小明 Łukasz" with a client that puts `to` in place of the first `from` it writes after
/// `after`, under its own signature.
fn edited(after: &str, from: &'static str, to: &'static str) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, req) = request(&pdf, EMAIL, "王小明 Łukasz", LetterForms::Sc);
    let after = after.to_string();
    sign_edited(&pdf, &key, &req, move |bytes| {
        let find = |from: usize, text: &str| {
            let at = bytes[from..]
                .windows(text.len())
                .position(|w| w == text.as_bytes());
            from + at.unwrap_or_else(|| panic!("the revision holds no {text}"))
        };
        let at = find(find(0, &after), from);
        bytes[at..at + to.len()].copy_from_slice(to.as_bytes());
    })
    .unwrap()
}

fn assert_refused(out: &[u8], what: &str) {
    let r = report(out);
    assert!(!r.valid, "{what}: accepted");
    assert!(
        !r.signatures.last().unwrap().valid,
        "{what}: the signature counts"
    );
}

#[test]
fn a_page_that_shows_other_letters_is_refused() {
    assert!(report(&edited("/L0 ", "<01", "<01")).valid);
    for (after, from, to, what) in [
        ("/L0 ", "<0102", "<0201", "two letters swapped on the page"),
        ("/L0 ", "<0102", "<0101", "a letter shown twice"),
        ("/L0 ", " Tf", " Tr", "the letters not selected"),
        ("/Type3", "/Widths [1000", "/Widths [1001", "another width"),
        ("/Type3", "[0.001 0", "[0.002 0", "letters drawn larger"),
        ("/Type3", "/FirstChar 1", "/FirstChar 2", "the codes moved"),
        ("/Type3", "/u738B", "/u738C", "another name"),
        (
            "/CIDInit",
            "<01> <738B>",
            "<01> <5C0F>",
            "another copied text",
        ),
        (LETTER, "<", "(", "a proof that does not read"),
        (LETTER, " m\n", " l\n", "a changed drawing"),
        (
            LETTER,
            "/Length ",
            "/Lengtx ",
            "a drawing without its length",
        ),
    ] {
        assert_refused(&edited(after, from, to), what);
    }
}

#[test]
fn a_drawing_under_another_letters_code_is_refused() {
    // The font gives the code of 王 the drawing of 小, each with its own valid proof.
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, req) = request(&pdf, EMAIL, "王小", LetterForms::Sc);
    let out = sign_edited(&pdf, &key, &req, |bytes| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        assert_eq!(text.len(), String::from_utf8_lossy(text.as_bytes()).len());
        let at = bytes
            .windows(12)
            .position(|w| w == b"/CharProcs <")
            .unwrap();
        let end = at + bytes[at..].iter().position(|b| *b == b'>').unwrap();
        let procs = String::from_utf8(bytes[at..end].to_vec()).unwrap();
        let words: Vec<&str> = procs.split(' ').collect();
        let (first, second) = (words[3], words[7]);
        assert!(first != second && first.len() == second.len(), "{procs}");
        let mut swapped: Vec<&str> = words.clone();
        (swapped[3], swapped[7]) = (second, first);
        bytes[at..end].copy_from_slice(swapped.join(" ").as_bytes());
    })
    .unwrap();
    assert_refused(&out, "swapped drawings");
}

#[test]
fn a_drawing_no_text_uses_is_refused() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, req) = request(&pdf, EMAIL, "王小明", LetterForms::Sc);
    // A valid one of the set, so only its being there is wrong.
    let extra = letters_sample::letters(Region::Sc)
        .into_iter()
        .find(|l| l.char() == '骨')
        .unwrap();
    let hex: String = extra.proof().iter().map(|b| format!("{b:02x}")).collect();
    let mut body = format!(
        "<< {LETTER} <{hex}> /Length {} >>\nstream\n",
        extra.procedure().len()
    )
    .into_bytes();
    body.extend_from_slice(extra.procedure());
    body.extend_from_slice(b"\nendstream");
    let out = sign_with_extra_objects(&pdf, &key, &req, &[(9000, body)]).unwrap();
    assert_refused(&out, "an extra drawing");
}

#[test]
fn the_record_must_name_the_forms_the_page_shows() {
    let pdf = prepared(vec![wide()], true).unwrap();
    for (drawn, recorded) in [
        (LetterForms::Jp, Some(LetterForms::Sc)),
        (LetterForms::Sc, Some(LetterForms::Plain)),
        (LetterForms::Plain, Some(LetterForms::Sc)),
    ] {
        let (key, req) = request(&pdf, EMAIL, "骨直令", drawn);
        let out = sign_malicious(&pdf, &key, &req, false, &|env| {
            env.signatures.last_mut().unwrap().letters = recorded;
        })
        .unwrap();
        assert_refused(&out, &format!("{drawn:?} recorded as {recorded:?}"));
    }
}

/// A record that signs names its letters, and one that declines does not: neither is read nor
/// written otherwise.
#[test]
fn a_record_names_its_letters_when_it_signs_and_only_then() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, mut req) = request(&pdf, EMAIL, "骨直令", LetterForms::Sc);
    let signed = report(&sign(&pdf, &key, &req).unwrap()).envelope.unwrap();
    (req.decline, req.field_values) = (true, Vec::new());
    let declined = report(&sign(&pdf, &key, &req).unwrap()).envelope.unwrap();
    let null = serde_json::Value::Null;
    for env in [&signed, &declined] {
        let mut json: serde_json::Value =
            serde_json::from_slice(&encode_envelope(env).unwrap()).unwrap();
        json["signatures"][0]["letters"] = null.clone();
        assert!(decode_envelope(&serde_json::to_vec(&json).unwrap()).is_err());
    }
    for (env, letters) in [(signed, None), (declined, Some("sc"))] {
        let bytes = encode_envelope(&env).unwrap();
        decode_envelope(&bytes).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let record = json["signatures"][0].as_object_mut().unwrap();
        match letters {
            Some(l) => record.insert("letters".into(), l.into()),
            None => record.remove("letters"),
        };
        let err = decode_envelope(&serde_json::to_vec(&json).unwrap()).unwrap_err();
        assert!(err.to_string().contains("letters"), "{err}");
        let mut with = env;
        with.signatures[0].letters = letters.map(|_| LetterForms::Sc);
        assert!(encode_envelope(&with).is_err());
    }
}

#[test]
fn a_page_that_shows_another_text_is_refused() {
    let pdf = prepared(vec![wide()], true).unwrap();
    let (key, req) = request(&pdf, EMAIL, "王小明", LetterForms::Sc);
    // Other letters of the set, another region's form, or the standard font's question marks.
    let out = sign_redrawn(&pdf, &key, &req, &|o| {
        o.field_texts[0].text = "王明小".into();
    })
    .unwrap();
    assert_refused(&out, "another text");
    let out = sign_redrawn(&pdf, &key, &req, &|o| o.field_texts[0].letters = None).unwrap();
    assert_refused(&out, "question marks without saying so");
}

#[test]
fn the_sample_covers_letters_of_one_region_and_of_all() {
    let regions: std::collections::BTreeSet<u8> = letters_sample::letters(Region::Sc)
        .iter()
        .map(|l| l.regions())
        .collect();
    assert!(regions.contains(&ALL_REGIONS) && regions.len() > 1);
}
