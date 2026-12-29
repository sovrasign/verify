//! Setting text with the letter set, from envelope schema version 21: which font a text is drawn
//! with, how wide it is, and the PDF fonts (Type 3) a signer's revision embeds for it.
//!
//! A text keeps Helvetica, and the bytes it always had, unless the signer's record uses the set and
//! the set has a letter of the text that WinAnsiEncoding lacks. Such a text is drawn whole from the
//! set ([`Face::of`]). A letter's code is its place in the order the
//! revision first uses it, so the same texts and drawings give the same bytes again: that is what
//! the verifier compares.

use super::{covers, width, GroupAddress, Letter, Region, LETTER_KEY, MAX_PROOF};
use crate::pades::{drawable, helvetica_width};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use unicode_normalization::UnicodeNormalization;

/// The most different letters one revision draws from the set.
pub const MAX_LETTERS: usize = 2000;
/// The most bytes of drawings one revision holds.
pub const MAX_LETTER_BYTES: usize = 8 * 1024 * 1024;
/// How many letters one Type 3 font holds: the codes 1 to 255.
const PER_FONT: usize = 255;
/// The most base64 a host sends as group files: more than the whole set takes.
const MAX_FILES_LEN: usize = 96 * 1024 * 1024;

/// Kana, the signs that go with it and its half-width forms, without what Chinese also writes (the
/// middle dot U+30FB): a text with one of them takes the Japanese forms.
const KANA: &[(char, char)] = &[
    ('\u{3041}', '\u{30FA}'),
    ('\u{30FC}', '\u{30FF}'),
    ('\u{31F0}', '\u{31FF}'),
    ('\u{FF66}', '\u{FF9F}'),
];
/// Hangul syllables and the letters they are made of: a text with one of them takes the Korean
/// forms.
const HANGUL: &[(char, char)] = &[
    ('\u{1100}', '\u{11FF}'),
    ('\u{3131}', '\u{318E}'),
    ('\u{A960}', '\u{A97F}'),
    ('\u{AC00}', '\u{D7A3}'),
    ('\u{D7B0}', '\u{D7FF}'),
    ('\u{FFA1}', '\u{FFDC}'),
];

/// What a text is drawn with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Face {
    /// The standard font, for the characters of WinAnsiEncoding.
    Helvetica,
    /// The letter set, with Han characters in the form of a region.
    Letters(Region),
}

impl Face {
    /// What draws `text`, which is composed ([`compose`]). `letters` is the region the signer's
    /// record names; `None` where only the standard font draws: every envelope before schema
    /// version 21, and a signer whose device had no drawings.
    pub(crate) fn of(text: &str, letters: Option<Region>) -> Face {
        let Some(han) = letters else {
            return Face::Helvetica;
        };
        let line_end = |c| matches!(c, '\n' | '\r' | '\t');
        if !text
            .chars()
            .any(|c| !line_end(c) && drawable(c) != c && drawable(c) == '?' && covers(c))
        {
            return Face::Helvetica;
        }
        // Kana is written with Japanese forms, Hangul with Korean ones, whatever the signer's
        // language.
        let holds = |ranges: &[(char, char)]| {
            text.chars()
                .any(|c| ranges.iter().any(|(a, b)| (*a..=*b).contains(&c)))
        };
        Face::Letters(if holds(KANA) {
            Region::Jp
        } else if holds(HANGUL) {
            Region::Kr
        } else {
            han
        })
    }

    /// `c` as this face draws it: `?` for a character it lacks.
    pub(crate) fn drawable(self, c: char) -> char {
        match self {
            Face::Helvetica => drawable(c),
            Face::Letters(_) if covers(c) => c,
            Face::Letters(_) => '?',
        }
    }

    /// The width of `text` at `size` points.
    pub(crate) fn width(self, text: &str, size: f32) -> f32 {
        let units: u64 = text
            .chars()
            .map(|c| match self {
                Face::Helvetica => u64::from(helvetica_width(c)),
                Face::Letters(_) => u64::from(width(c).or(width('?')).unwrap_or(0)),
            })
            .sum();
        units as f32 * size / 1000.0
    }

    /// How high the ink of `c` rises above the baseline, as a multiple of the font size.
    pub(crate) fn ink_top(self, c: char) -> f32 {
        match self {
            Face::Helvetica => crate::pades::helvetica_ink_top(c),
            Face::Letters(_) => match self.drawable(c) {
                drawn if drawn.is_whitespace() => 0.0,
                drawn => super::ink_top(drawn),
            },
        }
    }
}

/// `text` in composed form (NFC), as version 21 draws it: a letter and its accent are one letter.
pub(crate) fn compose(text: &str) -> String {
    text.nfc().collect()
}

/// Whether a line may break between `a` and `b`, neither of them a space: beside a Han character,
/// kana or full-width sign (Korean breaks at spaces), but not before a closing sign or after an
/// opening one.
pub(crate) fn may_break(a: char, b: char) -> bool {
    let ideographic = |c: char| {
        matches!(u32::from(c), 0x2E80..=0x3130 | 0x318F..=0xA4CF | 0xF900..=0xFAFF
            | 0xFF01..=0xFF9F | 0x20000..=0x3FFFF)
    };
    const OPENING: &str = "（［｛〈《「『【〔〖〘〚｢([{“‘";
    const CLOSING: &str =
        "）］｝〉》」』】〕〗〙〛｣)]}”’、。，．！？：；｡､,.!?:;ー々ゝゞヽヾ・…‥％\
        ぁぃぅぇぉっゃゅょゎァィゥェォッャュョヮヵヶ";
    (ideographic(a) || ideographic(b)) && !OPENING.contains(a) && !CLOSING.contains(b)
}

/// The drawings a signature may use: each one proven ([`Letter`]).
#[derive(Debug, Clone, Default)]
pub struct LetterBook(HashMap<char, Vec<Letter>>);

impl LetterBook {
    /// The letters of `letters`, whichever of them a text needs.
    pub fn new(letters: impl IntoIterator<Item = Letter>) -> Self {
        let mut book: HashMap<char, Vec<Letter>> = HashMap::new();
        for l in letters {
            let of = book.entry(l.char()).or_default();
            if !of.contains(&l) {
                of.push(l);
            }
        }
        LetterBook(book)
    }

    /// The letters of the group files a host sends, as base64, each file checked against the
    /// engine's hashes ([`super::read_group`]).
    pub fn from_files<S: AsRef<str>>(files: &[S]) -> crate::error::Result<Self> {
        let refused = |why: &str| crate::SignPdfError::Workflow(format!("letter drawings: {why}"));
        // A signature draws one letter at least of each group it needs, and a file sent twice is
        // read once.
        let files: BTreeSet<&str> = files.iter().map(AsRef::as_ref).collect();
        if files.len() > MAX_LETTERS || files.iter().map(|f| f.len()).sum::<usize>() > MAX_FILES_LEN
        {
            return Err(refused(
                "there are more group files than one signature can use",
            ));
        }
        let mut letters = Vec::new();
        for file in files {
            // Base64 is 4 characters for 3 bytes: a longer one is no group file.
            if file.len() > super::MAX_GROUP * 4 / 3 + 4 {
                return Err(refused("a group file is too large"));
            }
            let file = crate::crypto::b64_decode(file)?;
            letters.extend(super::read_group(&file).map_err(|e| refused(&e.to_string()))?);
        }
        Ok(LetterBook::new(letters))
    }

    /// Add the letters of another book.
    pub(crate) fn extend(&mut self, other: LetterBook) {
        for l in other.0.into_values().flatten() {
            let of = self.0.entry(l.char()).or_default();
            if !of.contains(&l) {
                of.push(l);
            }
        }
    }

    pub(crate) fn get(&self, c: char, region: Region) -> Option<&Letter> {
        self.0
            .get(&c)?
            .iter()
            .find(|l| l.regions() & region.bit() != 0)
    }
}

/// Gives the letters of one revision their codes, and writes the fonts that hold them.
pub(crate) struct Typesetter<'a> {
    book: &'a LetterBook,
    codes: HashMap<(char, u8), usize>,
    used: Vec<&'a Letter>,
    bytes: usize,
    missing: BTreeSet<GroupAddress>,
    /// The fonts used since [`Typesetter::take_fonts`].
    fonts: BTreeSet<usize>,
}

impl<'a> Typesetter<'a> {
    pub(crate) fn new(book: &'a LetterBook) -> Self {
        Typesetter {
            book,
            codes: HashMap::new(),
            used: Vec::new(),
            bytes: 0,
            missing: BTreeSet::new(),
            fonts: BTreeSet::new(),
        }
    }

    fn code(&mut self, c: char, region: Region) -> Option<usize> {
        let Some(letter) = self.book.get(c, region) else {
            self.missing.insert(GroupAddress::of(c, region));
            return None;
        };
        let key = (c, letter.regions());
        if let Some(i) = self.codes.get(&key) {
            return Some(*i);
        }
        let i = self.used.len();
        if i < MAX_LETTERS {
            self.used.push(letter);
        }
        self.bytes += letter.procedure().len();
        self.codes.insert(key, i);
        Some(i)
    }

    /// The operators that show `text` at `size` points in the letter fonts, `current` being the
    /// one already selected.
    pub(crate) fn show(
        &mut self,
        text: &str,
        region: Region,
        size: &str,
        current: &mut Option<usize>,
    ) -> String {
        let mut out = String::new();
        let mut open = false;
        for c in text.chars() {
            let c = Face::Letters(region).drawable(c);
            let Some(i) = self.code(c, region) else {
                continue;
            };
            let (font, code) = (i / PER_FONT, i % PER_FONT + 1);
            if *current != Some(font) {
                if std::mem::take(&mut open) {
                    out.push_str("> Tj\n");
                }
                out.push_str(&format!("/L{font} {size} Tf\n"));
                *current = Some(font);
                self.fonts.insert(font);
            }
            if !std::mem::replace(&mut open, true) {
                out.push('<');
            }
            out.push_str(&format!("{code:02X}"));
        }
        if open {
            out.push_str("> Tj\n");
        }
        out
    }

    /// Whether [`Typesetter::show`] can draw `c` for `region` and stay within the limits: the
    /// letter gets its code here.
    pub(crate) fn reserve(&mut self, c: char, region: Region) -> bool {
        self.has(c, region)
            || self.book.get(c, region).is_some_and(|l| {
                self.used.len() < MAX_LETTERS
                    && self.bytes + l.procedure().len() <= MAX_LETTER_BYTES
                    && self.code(c, region).is_some()
            })
    }

    /// Whether `c` has a code for `region`.
    pub(crate) fn has(&self, c: char, region: Region) -> bool {
        self.book
            .get(c, region)
            .is_some_and(|l| self.codes.contains_key(&(c, l.regions())))
    }

    /// Whether nothing shown so far needed the letter set.
    pub(crate) fn is_empty(&self) -> bool {
        self.codes.is_empty() && self.missing.is_empty()
    }

    /// The fonts the texts shown since the last call use.
    pub(crate) fn take_fonts(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.fonts).into_iter().collect()
    }

    /// Everything is shown: the letters of each font. Refused when a drawing is missing, or when
    /// there are more than a revision may hold.
    pub(crate) fn finish(self) -> crate::error::Result<Vec<Vec<&'a Letter>>> {
        // Too many, whatever the host brings: each group it lacks has a letter of the text.
        if self.codes.len() + self.missing.len() > MAX_LETTERS || self.bytes > MAX_LETTER_BYTES {
            return Err(crate::SignPdfError::Workflow(format!(
                "one signature draws at most {MAX_LETTERS} different letters outside the standard \
                 font: shorten the text"
            )));
        }
        if !self.missing.is_empty() {
            return Err(crate::SignPdfError::LettersNeeded(
                self.missing.into_iter().collect(),
            ));
        }
        Ok(self.used.chunks(PER_FONT).map(<[_]>::to_vec).collect())
    }
}

/// The body of the object that holds one letter's drawing, with its proof beside it.
pub(crate) fn letter_object(l: &Letter) -> Vec<u8> {
    let mut out = format!(
        "<< /{LETTER_KEY} <{}> /Length {} >>\nstream\n",
        hex::encode(l.proof()),
        l.procedure().len()
    )
    .into_bytes();
    out.extend_from_slice(l.procedure());
    out.extend_from_slice(b"\nendstream");
    out
}

/// The body of a Type 3 font whose codes from 1 are `letters`, each drawn by the object numbered
/// in `drawings`, with the text of its codes in the object `to_unicode`.
pub(crate) fn font_object(letters: &[&Letter], drawings: &[u32], to_unicode: u32) -> Vec<u8> {
    // Named by code point, so a reader without the /ToUnicode table still finds the text; what
    // follows a point is not part of it.
    let names: Vec<String> = letters
        .iter()
        .map(|l| match l.regions() {
            super::ALL_REGIONS => format!("/u{:04X}", u32::from(l.char())),
            r => format!("/u{:04X}.{r}", u32::from(l.char())),
        })
        .collect();
    let widths: Vec<String> = letters
        .iter()
        .map(|l| width(l.char()).unwrap_or(0).to_string())
        .collect();
    let procedures: Vec<String> = names
        .iter()
        .zip(drawings)
        .map(|(name, id)| format!("{name} {id} 0 R"))
        .collect();
    format!(
        "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 0 0] /FontMatrix [0.001 0 0 0.001 0 0] \
         /FirstChar 1 /LastChar {} /Widths [{}] /Encoding << /Type /Encoding /Differences [1 {}] >> \
         /CharProcs << {} >> /Resources << >> /ToUnicode {to_unicode} 0 R >>",
        letters.len(),
        widths.join(" "),
        names.join(" "),
        procedures.join(" "),
    )
    .into_bytes()
}

/// The body of the /ToUnicode table of [`font_object`]: what copying or searching the text reads.
pub(crate) fn to_unicode_object(letters: &[&Letter]) -> Vec<u8> {
    let mut map = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << \
         /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS \
         def\n/CMapType 2 def\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n",
    );
    for (i, part) in letters.chunks(100).enumerate() {
        map.push_str(&format!("{} beginbfchar\n", part.len()));
        for (j, l) in part.iter().enumerate() {
            let mut units = [0; 2];
            let text: String = l
                .char()
                .encode_utf16(&mut units)
                .iter()
                .map(|u| format!("{u:04X}"))
                .collect();
            map.push_str(&format!("<{:02X}> <{text}>\n", i * 100 + j + 1));
        }
        map.push_str("endbfchar\n");
    }
    map.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend");
    format!("<< /Length {} >>\nstream\n{map}\nendstream", map.len()).into_bytes()
}

/// The proven letters of the increment `actual[start..]`, read from the objects its own
/// cross-reference table lists. Anything that does not read is left out: the revision is then
/// rebuilt without it, and differs.
pub(crate) fn letters_of_increment(actual: &[u8], start: usize) -> LetterBook {
    let offsets = table_start(actual)
        .filter(|at| *at >= start)
        .and_then(|at| table_offsets(actual, at, start))
        .unwrap_or_default();
    letters_at(actual, offsets)
}

/// The proven letters of the objects at `offsets`. A drawing never holds the head of an object, so an
/// object that does is none of the engine's: it hides no letter inside it, and no byte is read for two.
fn letters_at(actual: &[u8], offsets: BTreeSet<usize>) -> LetterBook {
    let head = format!(" 0 obj\n<< /{LETTER_KEY} <").into_bytes();
    let mut found: BTreeMap<Vec<u8>, Letter> = BTreeMap::new();
    let mut bytes = 0;
    for at in offsets {
        let read = || {
            // The last digits of a number are not an object's start.
            if at > 0 && actual.get(at - 1)?.is_ascii_digit() {
                return None;
            }
            let object = actual.get(at..)?;
            let digits = object.iter().take(10).take_while(|b| b.is_ascii_digit());
            let rest = object
                .get(digits.count()..)?
                .strip_prefix(head.as_slice())?;
            let hexadecimal = |b: &&u8| b.is_ascii_hexdigit();
            let proof_end = rest
                .iter()
                .take_while(hexadecimal)
                .take(2 * MAX_PROOF)
                .count();
            let proof = hex::decode(&rest[..proof_end]).ok()?;
            let rest = rest[proof_end..].strip_prefix(b"> /Length ")?;
            let digits = rest.iter().take(6).take_while(|b| b.is_ascii_digit());
            let digits = digits.count();
            let length: usize = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
            let rest = rest[digits..].strip_prefix(b" >>\nstream\n")?;
            let procedure = rest.get(..length)?;
            if places(procedure, b" obj").next().is_some() {
                return None;
            }
            Letter::read(procedure, &proof).ok()
        };
        if let Some(letter) = read() {
            bytes += letter.procedure().len();
            if found.len() >= MAX_LETTERS || bytes > MAX_LETTER_BYTES {
                break;
            }
            found.insert(letter.proof(), letter);
        }
    }
    LetterBook::new(found.into_values())
}

/// Where `needle` starts in `hay`, each place in turn.
fn places<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    hay.windows(needle.len())
        .enumerate()
        .filter(move |(_, w)| *w == needle)
        .map(|(i, _)| i)
}

/// Where the last revision of `pdf` says that its cross-reference table starts.
fn table_start(pdf: &[u8]) -> Option<usize> {
    let tail = pdf.strip_suffix(b"\n%%EOF\n")?;
    let digits = tail.iter().rev().take(20);
    let digits = digits.take_while(|b| b.is_ascii_digit()).count();
    let at = &tail[tail.len() - digits..];
    std::str::from_utf8(at).ok()?.parse().ok()
}

/// The offsets from `start` on in the cross-reference table of `pdf` at `at`, which is written as
/// the engine writes it.
fn table_offsets(pdf: &[u8], at: usize, start: usize) -> Option<BTreeSet<usize>> {
    let mut out = BTreeSet::new();
    let mut lines = pdf.get(at..)?.split(|b| *b == b'\n');
    if lines.next()? != b"xref" {
        return None;
    }
    for line in lines {
        if line == b"trailer" {
            return Some(out);
        }
        // An entry (20 bytes with its line break) of an object or of a free number, or a
        // subsection's own line, which is not read.
        if let (19, Some(b" f ")) = (line.len(), line.get(16..)) {
            continue;
        } else if let (19, Some(b" n ")) = (line.len(), line.get(16..)) {
            let offset: usize = std::str::from_utf8(&line[..10]).ok()?.parse().ok()?;
            if (start..pdf.len()).contains(&offset) {
                out.insert(offset);
            }
        } else if !line.iter().all(|b| b.is_ascii_digit() || *b == b' ') {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::unproven as letter;

    fn show(book: &LetterBook, text: &str) -> crate::error::Result<usize> {
        let mut t = Typesetter::new(book);
        t.show(text, Region::Sc, "10", &mut None);
        t.finish().map(|fonts| fonts.iter().map(Vec::len).sum())
    }

    #[test]
    fn a_revision_holds_so_many_letters_and_no_more() {
        let han: Vec<char> = ('\u{4E00}'..).take(MAX_LETTERS + 1).collect();
        assert!(han.iter().all(|c| covers(*c)));
        let book = LetterBook::new(han.iter().map(|c| letter(*c, super::super::ALL_REGIONS, 1)));
        let most: String = han[..MAX_LETTERS].iter().collect();
        assert_eq!(show(&book, &most).unwrap(), MAX_LETTERS);
        // Used again, they are the same letters.
        assert_eq!(show(&book, &most.repeat(2)).unwrap(), MAX_LETTERS);
        let over: String = han.iter().collect();
        let e = show(&book, &over).unwrap_err().to_string();
        assert!(e.contains("2000 different letters"), "{e}");
        // In more groups than a signature can use: said at once, not after the host loads them.
        let spread: String = ('\0'..=char::MAX)
            .filter(|c| covers(*c) && u32::from(*c) % 16 == 5)
            .take(MAX_LETTERS + 1)
            .collect();
        assert_eq!(spread.chars().count(), MAX_LETTERS + 1);
        let e = show(&LetterBook::default(), &spread).unwrap_err();
        assert!(e.to_string().contains("2000 different letters"), "{e}");
        // Fewer letters, too many bytes.
        let big = |n: usize| {
            let all = super::super::ALL_REGIONS;
            let book = LetterBook::new(han[..n].iter().map(|c| letter(*c, all, 1 << 20)));
            show(&book, &han[..n].iter().collect::<String>())
        };
        assert_eq!(big(8).unwrap(), 8);
        assert!(big(9).is_err());
    }

    #[test]
    fn a_line_changes_fonts_where_the_codes_run_out() {
        let han: Vec<char> = ('\u{4E00}'..).take(PER_FONT + 1).collect();
        let book = LetterBook::new(han.iter().map(|c| letter(*c, super::super::ALL_REGIONS, 1)));
        let mut t = Typesetter::new(&book);
        t.show(&han.iter().collect::<String>(), Region::Sc, "10", &mut None);
        assert_eq!(t.take_fonts(), [0, 1]);
        let mut current = None;
        let text: String = [han[254], han[255], han[0]].iter().collect();
        assert_eq!(
            t.show(&text, Region::Sc, "9", &mut current),
            "/L0 9 Tf\n<FF> Tj\n/L1 9 Tf\n<01> Tj\n/L0 9 Tf\n<01> Tj\n"
        );
        assert_eq!(current, Some(0));
        assert_eq!(t.take_fonts(), [0, 1]);
    }

    #[test]
    fn a_text_keeps_the_standard_font_unless_the_set_adds_a_letter() {
        let face = |text| Face::of(text, Some(Region::Tc));
        for text in ["", "Jürgen – €", "a\u{202F}b\u{2003}c", "שלום", "one\ntwo"] {
            assert_eq!(face(text), Face::Helvetica, "{text}");
        }
        assert_eq!(face("Łódź"), Face::Letters(Region::Tc));
        assert_eq!(face("王 ア"), Face::Letters(Region::Jp));
        assert_eq!(face("王 김"), Face::Letters(Region::Kr));
        // Half-width kana, small kana, letters of Hangul; a middle dot tells nothing.
        for jp in ["骨ｱ", "骨ー", "骨ㇰ", "骨ｱ 김"] {
            assert_eq!(face(jp), Face::Letters(Region::Jp), "{jp}");
        }
        for kr in ["骨ㄱ", "骨\u{1100}", "骨\u{A960}", "骨\u{D7B0}", "骨ﾡ"] {
            assert_eq!(face(kr), Face::Letters(Region::Kr), "{kr}");
        }
        for han in ["骨・直", "骨･直", "骨、直。"] {
            assert_eq!(face(han), Face::Letters(Region::Tc), "{han}");
        }
        assert_eq!(Face::of("王", None), Face::Helvetica);
    }

    #[test]
    fn a_long_text_is_wide_and_a_missing_space_has_the_height_of_its_mark() {
        let han = Face::Letters(Region::Sc);
        assert!(han.width(&"王".repeat(5_000_000), 1.0) > 4_999_000.0);
        assert_eq!(han.ink_top('\u{3000}'), 0.0);
        assert!(!covers('\u{2028}'));
        assert_eq!(han.ink_top('\u{2028}'), super::super::ink_top('?'));
    }

    #[test]
    fn group_files_are_bounded_before_they_are_read() {
        let many: Vec<String> = (0..=MAX_LETTERS).map(|i| format!("{i:04}")).collect();
        let e = LetterBook::from_files(&many).unwrap_err().to_string();
        assert!(e.contains("more group files"), "{e}");
        // One file sent often is one file: refused for what it is.
        let e = LetterBook::from_files(&vec!["AAAA"; 5000]).unwrap_err();
        assert!(!e.to_string().contains("more group files"), "{e}");
    }

    /// A revision as the engine ends one, with the objects `bodies`.
    fn revision(pdf: &mut Vec<u8>, bodies: &[Vec<u8>]) {
        let mut entries = String::new();
        for (i, body) in bodies.iter().enumerate() {
            entries.push_str(&format!("{:010} 00000 n \n", pdf.len()));
            pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref = pdf.len();
        let table = format!(
            "xref\n1 {}\n{entries}trailer\n<< >>\nstartxref\n{xref}\n%%EOF\n",
            bodies.len()
        );
        pdf.extend_from_slice(table.as_bytes());
    }

    #[test]
    fn the_end_of_a_file_inside_a_stream_hides_no_letter() {
        // The first group of `letter-set`'s sample: its pack, its length and its deflate data.
        let sample = include_bytes!("../../tests/letters/sample.bin");
        let length = usize::from(u16::from_be_bytes([sample[1], sample[2]]));
        let file = miniz_oxide::inflate::decompress_to_vec(&sample[3..3 + length]).unwrap();
        let letters = super::super::read_group(&file).unwrap();
        let first = letter_object(&letters[0]);
        let decoy = b"<< /Length 30 >>\nstream\nstartxref\n9\n%%EOF\n\nendstream".to_vec();
        let second = letter_object(&letters[1]);
        let mut pdf = b"%PDF-1.7\n".to_vec();
        revision(&mut pdf, &[first, decoy, second]);
        assert_eq!(letters_of_increment(&pdf, 9).0.len(), 2);
        // Nor do words that name the real table before it is there, or a table of their own.
        let objects = |decoy: &str| {
            let decoy = format!("<< /Length {} >>\nstream\n{decoy}\nendstream", decoy.len());
            [
                letter_object(&letters[0]),
                decoy.into_bytes(),
                letter_object(&letters[1]),
            ]
        };
        for table in [false, true] {
            let decoy = |at: usize| {
                let own = if table {
                    "xref\n0 1\n0000000000 65535 f \ntrailer\n"
                } else {
                    ""
                };
                format!("{own}startxref\n{at:010}\n%%EOF\n")
            };
            let mut pdf = b"%PDF-1.7\n".to_vec();
            revision(&mut pdf, &objects(&decoy(0)));
            let place = if table {
                &b"xref\n0 1\n"[..]
            } else {
                &b"xref\n1 3\n"[..]
            };
            let at = places(&pdf, place).next().unwrap();
            let mut pdf = b"%PDF-1.7\n".to_vec();
            revision(&mut pdf, &objects(&decoy(at)));
            assert_eq!(places(&pdf, place).next(), Some(at));
            assert_eq!(letters_of_increment(&pdf, 9).0.len(), 2, "{table}");
        }
        // A free number in the table is passed over.
        let mut pdf = b"%PDF-1.7\n".to_vec();
        revision(&mut pdf, &objects(""));
        let at = places(&pdf, b"xref\n1 3\n").next().unwrap() + 9;
        pdf.splice(at..at, *b"0000000000 65535 f \n");
        assert_eq!(letters_of_increment(&pdf, 9).0.len(), 2);
        // An object that claims the next one as its drawing, listed by a table of its own, hides it
        // neither there nor from the real table.
        let head =
            |length: usize| format!("1 0 obj\n<< /{LETTER_KEY} <00> /Length {length} >>\nstream\n");
        let build = |fake: usize, real: usize| {
            let own = format!(
                "xref\n1 2\n{fake:010} 00000 n \n{real:010} 00000 n \ntrailer\nstartxref\n"
            );
            let next = letter_object(&letters[0]);
            let claim = format!("<< /Length 9 >>\nstream\n{}", head(next.len() + 60));
            let mut pdf = b"%PDF-1.7\n".to_vec();
            // The table's own place is known once the rest is written.
            let mut table = format!("<< /Length 9 >>\nstream\n{own}{:010}\n%%EOF\n", 0);
            for _ in 0..2 {
                pdf.truncate(9);
                let bodies = [
                    claim.clone().into_bytes(),
                    next.clone(),
                    table.clone().into_bytes(),
                    letter_object(&letters[1]),
                ];
                revision(&mut pdf, &bodies);
                let at = places(&pdf, b"xref\n1 2\n").next().unwrap();
                table = format!("<< /Length 9 >>\nstream\n{own}{at:010}\n%%EOF\n");
            }
            pdf
        };
        let pdf = build(0, 0);
        let fake = places(&pdf, head(letter_object(&letters[0]).len() + 60).as_bytes()).next();
        let real = places(&pdf, b"\n2 0 obj\n").next().unwrap() + 1;
        let pdf = build(fake.unwrap(), real);
        assert!(pdf[real..].starts_with(b"2 0 obj\n"));
        assert_eq!(letters_of_increment(&pdf, 9).0.len(), 2);
        // A longer proof than any is not read, and the letters after it are.
        let mut long = letter_object(&letters[0]);
        let at = places(&long, b"/SPDF_Letter <").next().unwrap() + 14;
        long.splice(at..at, vec![b'0'; 2 * MAX_PROOF]);
        let mut pdf = b"%PDF-1.7\n".to_vec();
        revision(&mut pdf, &[long, letter_object(&letters[1])]);
        assert_eq!(letters_of_increment(&pdf, 9).0.len(), 1);
    }
}
