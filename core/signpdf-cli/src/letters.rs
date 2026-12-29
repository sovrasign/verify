//! The letter set in a folder (`index.json` and the `letters-<hash>.bin` it names, as `letter-set`
//! writes them): the drawings a signature needs in a document prepared with `unicode_text`.

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use signpdf_core::letters::{self, GroupAddress, LetterBook, LetterForms, Region};
use signpdf_core::{
    completion_certificate_with, CertificateOptions, SignPdfError, SignRequest, TrustStore,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// `index.json`: the one file, and where each part of it is.
#[derive(Deserialize)]
struct Index {
    set: String,
    /// The size of a block, in bytes.
    block: usize,
    file: String,
    parts: BTreeMap<String, Part>,
}

/// The groups every region writes alike (`common`), or those of one region.
#[derive(Deserialize)]
struct Part {
    /// The part's first block in the file.
    from: usize,
    /// The first group of each of its blocks.
    first: Vec<u32>,
}

/// Runs `sign`, and when it names drawings that it needs, reads them from the folder, adds them to
/// the request and runs it again.
pub fn sign_with_letters(
    folder: Option<&Path>,
    request: &mut SignRequest,
    sign: impl Fn(&SignRequest) -> signpdf_core::Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let needed = match sign(request) {
        Err(SignPdfError::LettersNeeded(needed)) => needed,
        done => return Ok(done?),
    };
    let folder = folder.ok_or_else(|| {
        anyhow!(
            "this signature draws letters outside the standard font: pass the letter set with \
             --letters <folder>, or --letter-forms plain to draw '?' in their place"
        )
    })?;
    for file in read_groups(folder, &needed)? {
        request
            .letters
            .push(signpdf_core::crypto::b64_encode_pub(&file));
    }
    Ok(sign(request)?)
}

/// A certificate of completion, with the drawings it lacks read from the folder.
pub fn certificate_with_letters(
    pdf: &[u8],
    trust: &TrustStore,
    folder: Option<&Path>,
    letter_forms: LetterForms,
) -> Result<Vec<u8>> {
    let mut options = CertificateOptions {
        letter_forms,
        ..Default::default()
    };
    let certificate = completion_certificate_with(pdf, trust, &options)?;
    let Some(folder) = folder.filter(|_| !certificate.missing.is_empty()) else {
        return Ok(certificate.pdf);
    };
    let files: Vec<String> = read_groups(folder, &certificate.missing)?
        .iter()
        .map(|f| signpdf_core::crypto::b64_encode_pub(f))
        .collect();
    options.letters = LetterBook::from_files(&files)?;
    Ok(completion_certificate_with(pdf, trust, &options)?.pdf)
}

/// The group files at `addresses`, from the folder. The engine checks each against the set it
/// knows, so a changed file is refused there.
fn read_groups(folder: &Path, addresses: &[GroupAddress]) -> Result<Vec<Vec<u8>>> {
    let path = folder.join("index.json");
    let index: Index = serde_json::from_slice(
        &fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("{} is not the index of a letter set", path.display()))?;
    if index.set != letters::SET {
        return Err(anyhow!(
            "{} is the letter set {}, not {}",
            folder.display(),
            index.set,
            letters::SET
        ));
    }
    if index.file.contains(['/', '\\']) {
        return Err(anyhow!("{} names a file elsewhere", path.display()));
    }
    let path = folder.join(&index.file);
    let file = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let block = |i: usize| {
        let from = i.checked_mul(index.block)?;
        file.get(from..from.checked_add(index.block)?)
    };
    addresses
        .iter()
        .map(|a| {
            let part = index.parts.get(a.region.map_or("common", Region::as_str))?;
            let i = part.first.partition_point(|first| *first <= a.group);
            find_group(block(part.from.checked_add(i.checked_sub(1)?)?)?, a.group)
        })
        .collect::<Option<Vec<_>>>()
        // Not which: a group tells some of the letters of the text.
        .ok_or_else(|| anyhow!("{} lacks a group this text needs", path.display()))
}

/// The group `wanted` in a block of the file: each is its number (4 bytes), the length of its
/// deflate data (2) and the data; a number of 0 ends the block.
fn find_group(mut block: &[u8], wanted: u32) -> Option<Vec<u8>> {
    while let [a, b, c, d, m, n, rest @ ..] = block {
        let group = u32::from_be_bytes([*a, *b, *c, *d]);
        let len = usize::from(u16::from_be_bytes([*m, *n]));
        if group == 0 || len > rest.len() {
            return None;
        }
        if group == wanted {
            return miniz_oxide::inflate::decompress_to_vec_with_limit(
                &rest[..len],
                letters::MAX_GROUP,
            )
            .ok();
        }
        block = &rest[len..];
    }
    None
}

/// `--letter-forms`, as in the sign request.
pub fn parse_forms(s: &str) -> std::result::Result<LetterForms, String> {
    serde_json::from_value(s.into()).map_err(|_| "takes sc, tc, jp, kr or plain".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_is_found_in_its_block() {
        let packed = miniz_oxide::deflate::compress_to_vec(b"some drawings", 6);
        let mut block = Vec::new();
        for group in [7u32, 9] {
            block.extend_from_slice(&group.to_be_bytes());
            block.extend_from_slice(&(packed.len() as u16).to_be_bytes());
            block.extend_from_slice(&packed);
        }
        let cut = block.len() - 1;
        assert_eq!(find_group(&block[..cut], 9), None);
        block.resize(block.len() + 40, 0);
        assert_eq!(find_group(&block, 9).unwrap(), b"some drawings");
        assert_eq!(find_group(&block, 8), None);
        assert_eq!(find_group(&block, 10), None);
    }

    #[test]
    fn the_forms_are_named_as_in_the_request() {
        assert_eq!(parse_forms("tc"), Ok(LetterForms::Tc));
        assert_eq!(parse_forms("plain"), Ok(LetterForms::Plain));
        assert!(parse_forms("cn").is_err());
    }
}
