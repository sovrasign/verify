//! Reads `letters/sample.bin`, a few real groups of the letter set, written by `letter-set`: for
//! each, the pack it is in (0 for the one of every region, then the regions in order), the length
//! of its deflate data (2 bytes, big-endian) and the data.
#![allow(dead_code)]

use signpdf_core::letters::{read_group, Letter, Region};

const SAMPLE: &[u8] = include_bytes!("../letters/sample.bin");

/// Every group file of the sample, with its pack.
pub fn group_files() -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = SAMPLE;
    while let [pack, a, b, rest @ ..] = at {
        let (data, rest) = rest.split_at(usize::from(u16::from_be_bytes([*a, *b])));
        let file = miniz_oxide::inflate::decompress_to_vec(data).unwrap();
        out.push((*pack, file));
        at = rest;
    }
    out
}

/// The group files a signer whose Han characters have the form of `region` gets.
pub fn group_files_of(region: Region) -> Vec<Vec<u8>> {
    let own = 1 + Region::ALL.iter().position(|r| *r == region).unwrap() as u8;
    group_files()
        .into_iter()
        .filter(|(pack, _)| *pack == 0 || *pack == own)
        .map(|(_, file)| file)
        .collect()
}

/// The letters of [`group_files_of`].
pub fn letters(region: Region) -> Vec<Letter> {
    group_files_of(region)
        .iter()
        .flat_map(|f| read_group(f).unwrap())
        .collect()
}
