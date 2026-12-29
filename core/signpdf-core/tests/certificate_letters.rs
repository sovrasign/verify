//! The certificate of completion in every script the letter set has: with the drawings the
//! document holds, those the host brings, and `?`, said in words, for the rest.

mod common;
mod letters_sample;

use common::*;
use letters_sample::{group_files_of, letters};
use lopdf::content::Content;
use lopdf::{Document, Object};

use signpdf_core::letters::{read_group, LetterBook, LetterForms, Region};
use signpdf_core::{
    completion_certificate, completion_certificate_with, container, prepare, sign, Certificate,
    CertificateOptions, FieldType, SigningOrder,
};

const REPLACED: &str = "Characters that could not be drawn on this certificate";

/// A document titled `title`, whose signer typed `value`.
fn signed(title: &str, value: &str, unicode_text: bool, forms: LetterForms) -> Vec<u8> {
    let pdf = container::make_sample_pdf("Order");
    let mut note = field("note", "s1", FieldType::Text, 0, 300.0);
    note.rect.w = 400.0;
    let (pk, mut req) = prepare_request(
        &pdf,
        vec![spec("s1", "Ada", "ada@example.com", 1)],
        vec![sig_field("sig", "s1", 0), note],
        SigningOrder::Sequential,
    );
    req.title = title.into();
    req.unicode_text = unicode_text;
    let pdf = prepare(&pdf, &req, &pk).unwrap();
    let (key, mut req) = signer_request("ada@example.com", &pdf, "s1");
    req.field_values = vec![("note".into(), value.into())];
    req.letter_forms = Some(forms);
    req.letters = group_files_of(forms.region().unwrap_or_default())
        .iter()
        .map(|f| signpdf_core::crypto::b64_encode_pub(f))
        .collect();
    sign(&pdf, &key, &req).unwrap()
}

fn with(pdf: &[u8], options: CertificateOptions) -> Certificate {
    completion_certificate_with(pdf, &trust(), &options).unwrap()
}

/// The lines a certificate shows, and the names of the letter glyphs it draws.
fn read(pdf: &[u8]) -> (String, Vec<String>) {
    let doc = Document::load_mem(pdf).unwrap();
    let (mut text, mut glyphs) = (String::new(), Vec::new());
    for page in doc.get_pages().into_values() {
        let fonts = doc.get_page_fonts(page).unwrap();
        let content = Content::decode(&doc.get_page_content(page).unwrap()).unwrap();
        let mut font: Vec<u8> = Vec::new();
        for op in content.operations {
            match (op.operator.as_str(), op.operands.as_slice()) {
                ("Tf", [Object::Name(name), _]) => font = name.clone(),
                ("ET", _) => text.push('\n'),
                ("Tj", [Object::String(codes, _)]) if font.starts_with(b"L") => {
                    let encoding = fonts[&font].get(b"Encoding").unwrap().as_dict().unwrap();
                    let names = encoding.get(b"Differences").unwrap().as_array().unwrap();
                    for code in codes {
                        // The names follow the number of the first code, 1.
                        let name = names[usize::from(*code)].as_name().unwrap();
                        let name = String::from_utf8(name.to_vec()).unwrap();
                        let point = name[1..].split('.').next().unwrap();
                        let point = u32::from_str_radix(point, 16).unwrap();
                        text.push(char::from_u32(point).unwrap());
                        glyphs.push(name);
                    }
                }
                ("Tj", [Object::String(codes, _)]) => {
                    text.extend(codes.iter().map(|b| char::from(*b)));
                }
                _ => {}
            }
        }
    }
    (text, glyphs)
}

#[test]
fn the_text_a_signer_typed_is_drawn_from_the_document_itself() {
    let pdf = signed("Order", "Łukasz, 骨 pour Zoë", true, LetterForms::Jp);
    let (text, glyphs) = read(&completion_certificate(&pdf, &trust()).unwrap());
    assert!(text.contains("signer s1): Łukasz, 骨 pour Zoë"), "{text}");
    assert!(!text.contains(REPLACED));
    // In the form the signer's revision has: the one that Japanese (4) and Korean (8) share.
    assert_eq!(glyphs, ["u0141", "u9AA8.12"]);
    assert!(with(&pdf, CertificateOptions::default()).missing.is_empty());
}

/// Each signer's letters are read in the revision their own signature ends.
#[test]
fn the_letters_of_every_signer_are_drawn() {
    let pdf = container::make_sample_pdf("Order");
    let note = |slot: &str, y: f64| {
        let mut note = field(&format!("note-{slot}"), slot, FieldType::Text, 0, y);
        note.rect.w = 400.0;
        note
    };
    let (pk, mut req) = prepare_request(
        &pdf,
        vec![
            spec("s1", "Ada", "ada@example.com", 1),
            spec("s2", "Bob", "bob@example.com", 2),
            spec("s3", "Cleo", "cleo@example.com", 3),
        ],
        vec![
            sig_field("sig1", "s1", 0),
            sig_field("sig2", "s2", 0),
            sig_field("sig3", "s3", 0),
            note("s1", 300.0),
            note("s2", 340.0),
            note("s3", 380.0),
        ],
        SigningOrder::Sequential,
    );
    req.unicode_text = true;
    let mut pdf = prepare(&pdf, &req, &pk).unwrap();
    for (slot, email, value) in [
        ("s1", "ada@example.com", "Łukasz"),
        ("s2", "bob@example.com", "Bob"),
        ("s3", "cleo@example.com", "骨"),
    ] {
        let (key, mut req) = signer_request(email, &pdf, slot);
        req.field_values = vec![(format!("note-{slot}"), value.into())];
        req.letter_forms = Some(LetterForms::Jp);
        req.letters = group_files_of(Region::Jp)
            .iter()
            .map(|f| signpdf_core::crypto::b64_encode_pub(f))
            .collect();
        pdf = sign(&pdf, &key, &req).unwrap();
    }
    let (text, glyphs) = read(&completion_certificate(&pdf, &trust()).unwrap());
    assert!(!text.contains(REPLACED), "{text}");
    assert_eq!(glyphs, ["u0141", "u9AA8.12"]);
}

#[test]
fn a_name_the_document_has_no_drawings_for_asks_for_them() {
    let pdf = signed("王小明 & Юлія", "ok", true, LetterForms::Sc);
    let plain = with(&pdf, CertificateOptions::default());
    let (text, glyphs) = read(&plain.pdf);
    assert!(text.contains("??? & ????"), "{text}");
    assert!(text.contains(REPLACED), "{text}");
    assert!(glyphs.is_empty());

    // The groups it names are all it needs.
    let needed = |file: &Vec<u8>| {
        let group = signpdf_core::letters::block_of(read_group(file).unwrap()[0].char());
        plain.missing.iter().any(|a| a.group == group)
    };
    let brought = group_files_of(Region::Tc).into_iter().filter(needed);
    let book = LetterBook::new(brought.flat_map(|f| read_group(&f).unwrap()));
    let whole = with(
        &pdf,
        CertificateOptions {
            letters: book,
            letter_forms: LetterForms::Tc,
            ..Default::default()
        },
    );
    let (text, _) = read(&whole.pdf);
    assert!(text.contains("王小明 & Юлія"), "{text}");
    assert!(!text.contains(REPLACED));
    assert!(whole.missing.is_empty());
}

#[test]
fn an_older_document_gets_its_letters_from_the_host() {
    let pdf = signed("Order", "김민수", false, LetterForms::Sc);
    let plain = with(&pdf, CertificateOptions::default());
    assert!(read(&plain.pdf).0.contains("signer s1): ???"));
    let options = CertificateOptions {
        letters: LetterBook::new(letters(Region::Kr)),
        ..Default::default()
    };
    let (text, _) = read(&with(&pdf, options).pdf);
    assert!(text.contains("signer s1): 김민수"), "{text}");
}

#[test]
fn wide_letters_stay_inside_the_margins() {
    let title = "王小明".repeat(60);
    let pdf = signed(&title, "ok", true, LetterForms::Sc);
    let options = CertificateOptions {
        letters: LetterBook::new(letters(Region::Sc)),
        ..Default::default()
    };
    let (text, _) = read(&with(&pdf, options).pdf);
    let han = |l: &str| l.chars().filter(|c| "王小明".contains(*c)).count();
    assert!(text.lines().map(han).sum::<usize>() >= 180);
    // 504 points between the margins, 9 for each character.
    assert!(text.lines().all(|l| han(l) <= 56), "{text}");
}
