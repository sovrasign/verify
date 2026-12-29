//! The letter drawings (`signpdf_core::letters`): a drawing is used only for the letter, the region
//! and the place it was pinned for. `letters/sample.bin` has a few real groups of the set.

mod letters_sample;

use letters_sample::{group_files, letters};
use signpdf_core::letters::{covers, read_group, width, Letter, Region, ALL_REGIONS};

#[test]
fn a_letter_is_read_back_from_what_a_document_keeps() {
    let mut seen = 0;
    for region in Region::ALL {
        for l in letters(region) {
            assert_eq!(Letter::read(l.procedure(), &l.proof()).as_ref(), Ok(&l));
            let w = width(l.char()).expect("a drawing is of a covered letter");
            assert!(l.procedure().starts_with(format!("{w} 0 ").as_bytes()));
            assert_ne!(l.regions() & region.bit(), 0);
            seen += 1;
        }
    }
    assert!(seen > 1000, "{seen}");
}

#[test]
fn another_drawing_or_place_is_refused() {
    let letters = letters(Region::Jp);
    let find = |c| letters.iter().find(|l| l.char() == c).unwrap();
    for c in ['A', 'ł', 'Я', 'ễ', '山', '骨', 'さ'] {
        let l = find(c);
        let (procedure, proof) = (l.procedure().to_vec(), l.proof());
        // Any other byte of the drawing or of the proof.
        for i in 0..procedure.len() {
            let mut p = procedure.clone();
            p[i] ^= 1;
            assert!(Letter::read(&p, &proof).is_err(), "{c}: drawing byte {i}");
        }
        for i in 0..proof.len() {
            for bit in 0..8 {
                let mut p = proof.clone();
                p[i] ^= 1 << bit;
                assert!(Letter::read(&procedure, &p).is_err(), "{c}: proof byte {i}");
            }
        }
        // A proof cut or made longer, down to nothing.
        for n in 0..proof.len() {
            assert!(Letter::read(&procedure, &proof[..n]).is_err());
        }
        let longer = [proof.clone(), vec![0; 32]].concat();
        assert!(Letter::read(&procedure, &longer).is_err());
        // The drawing of one letter with the proof of another.
        for other in letters.iter().filter(|o| o.procedure() != procedure) {
            assert!(Letter::read(other.procedure(), &proof).is_err());
        }
    }
}

#[test]
fn a_regional_form_is_not_another_regions() {
    // One code point, several drawings: each proof names the regions its drawing is for.
    let of = |region| {
        letters(region)
            .into_iter()
            .find(|l| l.char() == '骨')
            .unwrap()
    };
    let (sc, jp) = (of(Region::Sc), of(Region::Jp));
    assert_ne!(sc.procedure(), jp.procedure());
    assert_eq!(sc.regions() & jp.regions(), 0);
    assert!(Letter::read(jp.procedure(), &sc.proof()).is_err());
    let mut claimed = jp.proof();
    claimed[4] = sc.regions();
    assert!(Letter::read(jp.procedure(), &claimed).is_err());
    claimed[4] = ALL_REGIONS;
    assert!(Letter::read(jp.procedure(), &claimed).is_err());
}

#[test]
fn a_changed_group_file_is_refused() {
    for (_, file) in group_files().into_iter().step_by(17) {
        assert!(read_group(&file).is_ok());
        for i in (0..file.len()).step_by(file.len() / 300 + 1) {
            let mut f = file.clone();
            f[i] ^= 1;
            assert!(read_group(&f).is_err(), "byte {i} of {}", file.len());
            assert!(read_group(&file[..i]).is_err(), "cut at {i}");
        }
        assert!(read_group(&[file.clone(), vec![0]].concat()).is_err());
    }
}

#[test]
fn what_is_covered() {
    for c in "Az09 é€ŁőşấΩέЖїҐ中骨山さカ한、（０\u{3000}".chars() {
        assert!(covers(c), "{c}");
    }
    // Marks, joining scripts, right-to-left scripts, signs without ink, emoji.
    for c in
        "\u{301}\u{AD}\u{200B}\u{202E}\u{3164}\u{FFA0}\u{2800}\u{FFFD}بאकไ😀\u{E000}\n\0".chars()
    {
        assert!(!covers(c), "U+{:04X}", c as u32);
    }
}
