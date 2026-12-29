//! The two readers of the letter set (envelope schema 21): a group file, which a page gets from a
//! host, and a drawing with its proof, which a verifier finds in a document. Neither may panic, and
//! nothing but the bytes the set was made with is read.
//!
//! Input: which group of the tests' sample, where to change it (2 bytes), then the bytes to write
//! there; or, after the group 255, a whole file.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use signpdf_core::letters::{read_group, Letter};

#[path = "../../signpdf-core/tests/letters_sample/mod.rs"]
mod letters_sample;

fn sample() -> &'static [Vec<u8>] {
    static SAMPLE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        let files = letters_sample::group_files().into_iter();
        files.map(|(_, file)| file).collect()
    })
}

/// `bytes` with `new` written at `at` (wrapped into it), and whether that changed anything.
fn changed(bytes: &[u8], at: usize, new: &[u8]) -> (Vec<u8>, bool) {
    let mut out = bytes.to_vec();
    let at = at % bytes.len();
    for (old, new) in out[at..].iter_mut().zip(new) {
        *old = *new;
    }
    let differs = out != bytes;
    (out, differs)
}

fuzz_target!(|data: &[u8]| {
    let [group, a, b, new @ ..] = data else {
        return;
    };
    if *group == 255 {
        let _ = read_group(new);
        let (procedure, proof) = new.split_at(usize::from(*a).min(new.len()));
        let _ = Letter::read(procedure, proof);
        return;
    }
    let at = usize::from(u16::from_be_bytes([*a, *b]));
    let file = &sample()[usize::from(*group) % sample().len()];
    let (other, differs) = changed(file, at, new);
    assert_eq!(read_group(&other).is_err(), differs, "a changed group file");
    // One letter of the group, with its proof.
    let letters = read_group(file).expect("a group of the sample");
    let letter = &letters[at % letters.len()];
    assert!(Letter::read(letter.procedure(), &letter.proof()).is_ok());
    let (proof, differs) = changed(&letter.proof(), at, new);
    let read = Letter::read(letter.procedure(), &proof);
    assert_eq!(read.is_err(), differs, "a changed proof");
    let (procedure, differs) = changed(letter.procedure(), at, new);
    let read = Letter::read(&procedure, &letter.proof());
    assert_eq!(read.is_err(), differs, "a changed drawing");
});
