//! Makes the pinned letter drawings of the engine (`signpdf_core::letters`,
//! `docs/design/unicode-text.md`) from five Noto fonts.
//!
//! ```text
//! cargo run --release -p letter-set -- <folder with the fonts> <new folder for the files>
//! ```
//!
//! It reads the fonts named in [`FONTS`] and refuses any other bytes; it writes nothing into their
//! folder. It writes `table.rs` (what the engine pins: copy it to `signpdf-core/src/letters/`), the
//! file a host serves, its index and its `LICENSE.txt`, and `letters.txt`, the figures of the set.
//! `sample.bin` has a few groups for the engine's tests. The same fonts give
//! the same bytes on every machine: every number is rounded to an integer, and nothing depends on
//! the time, the place or the order of a hash map.
//!
//! **The file a host serves.** One file for every script, so that its address says nothing of the
//! text, named after its own SHA-256. It is in blocks of [`BLOCK`] bytes, so that a request names a
//! block and not a letter. A block holds whole group files (`letters::read_group`), each as its
//! number (4 bytes, big-endian), its compressed length (2) and raw deflate data; a number of 0 ends
//! it, and the rest is padding. The file has five parts: the groups every region writes alike, then
//! one part for each region. `index.json` gives each part's first block (`from`), and the first
//! group of each of its blocks.

use sha2::{Digest, Sha256};
use signpdf_core::letters::{self, Region, ALL_REGIONS};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use ttf_parser::{Face, OutlineBuilder};
use unicode_normalization::UnicodeNormalization;

/// The fonts, in the order they are used, with their SHA-256 (where they come from is in
/// `fonts.md` beside this crate).
const FONTS: [(&str, &str); 5] = [
    (
        "NotoSans-Regular.ttf",
        "f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8",
    ),
    (
        "NotoSansCJKsc-Regular.otf",
        "2c76254f6fc379fddfce0a7e84fb5385bb135d3e399294f6eeb6680d0365b74b",
    ),
    (
        "NotoSansCJKtc-Regular.otf",
        "dce08bd4fd91aa8aa76ed8fea4b694c2dfb8550f67871e326843212ddbeb88b4",
    ),
    (
        "NotoSansCJKjp-Regular.otf",
        "68a3fc98800b2a27b371f2fb79991daf3633bd89309d4ffaa6946fd587f375b5",
    ),
    (
        "NotoSansCJKkr-Regular.otf",
        "6bcb2a0703aa137e874fc2dffa85f6c21ba9a67fa329e81b8c801663af7e992a",
    ),
];

/// The copyright notices and the licence, which travel with every copy of the set.
const LICENSES: &str = concat!(
    include_str!("../licenses/NOTICE.txt"),
    "\n\n",
    include_str!("../licenses/OFL-noto-sans.txt"),
    "\n\n",
    include_str!("../licenses/OFL-noto-sans-cjk.txt"),
);

/// How many roots the engine pins at most.
const ROOTS: usize = 256;
/// The size of a block of a served file.
const BLOCK: usize = 32 * 1024;

/// The groups of these letters go into `sample.bin` too, for the engine's tests.
const SAMPLE: &str = "Zoë Łukasz Ångström Nguyễn Ệ Ελλάδα Ώ Юлія Ґ Ђ €№ 王小明 骨直令 山田太郎 さくら サクラ 김민수 　、。（） ０";

type Error = Box<dyn std::error::Error>;

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [fonts, out] = args.as_slice() else {
        return Err("usage: letter-set <folder with the fonts> <new folder for the files>".into());
    };
    let files = FONTS
        .iter()
        .map(|(name, want)| {
            let bytes =
                std::fs::read(Path::new(fonts).join(name)).map_err(|e| format!("{name}: {e}"))?;
            let got = hex::encode(Sha256::digest(&bytes));
            if got != *want {
                return Err(format!("{name} is not the font this set is made from ({got})").into());
            }
            Ok(bytes)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let faces = files
        .iter()
        .map(|f| Face::parse(f, 0))
        .collect::<Result<Vec<_>, _>>()?;
    let set = Set::from_fonts(&faces)?;
    let out = Path::new(out);
    std::fs::create_dir_all(out)?;
    if std::fs::read_dir(out)?.next().is_some() {
        return Err(format!("{} is not empty", out.display()).into());
    }
    std::fs::write(out.join("table.rs"), set.table())?;
    std::fs::write(out.join("LICENSE.txt"), LICENSES)?;
    let mut figures = set.figures();
    set.write_file(out, &mut figures)?;
    std::fs::write(out.join("letters.txt"), &figures)?;
    print!("{figures}");
    Ok(())
}

/// One drawing: its regions and its procedure.
struct Entry {
    c: char,
    regions: u8,
    procedure: Vec<u8>,
}

struct Letter {
    width: u16,
    /// Lowest and highest ink, and how far it leaves the advance width at the left and the right,
    /// in 1/1000 em.
    ink: [i32; 4],
}

struct Set {
    letters: BTreeMap<char, Letter>,
    /// The entries of each group, in order.
    groups: BTreeMap<u32, Vec<Entry>>,
}

/// The letters the set may hold: printable characters written left to right without joining,
/// reordering or marks of their own, so one drawing per character shows them.
fn wanted(c: char) -> bool {
    matches!(u32::from(c),
        0x20..=0x7E               // ASCII
        | 0xA0..=0xAC             // Latin-1 (0xAD is a soft hyphen)
        | 0xAE..=0x2FF            // Latin-1, Latin Extended-A and -B, IPA, modifier letters
        | 0x370..=0x482           // Greek, Cyrillic (0x483..=0x489 are marks)
        | 0x48A..=0x52F           // Cyrillic, Cyrillic Supplement
        | 0x1C80..=0x1C88         // Cyrillic Extended-C
        | 0x1E00..=0x1FFF         // Latin Extended Additional, Greek Extended
        | 0x2002..=0x200A         // spaces
        | 0x2010..=0x2027         // punctuation (not the zero-width or direction characters)
        | 0x202F..=0x205F         // a narrow space, punctuation, a space
        | 0x2070..=0x209C         // superscripts, subscripts
        | 0x20A0..=0x20C0         // currency
        | 0x2100..=0x218B         // letterlike, number forms
        | 0x2190..=0x21FF         // arrows
        | 0x2200..=0x22FF         // mathematical operators
        | 0x2460..=0x24FF         // circled and bracketed numbers and letters
        | 0x25A0..=0x25FF         // geometric shapes
        | 0x2605..=0x2606         // stars
        | 0x2C60..=0x2C7F         // Latin Extended-C
        | 0x3000..=0x3029         // CJK symbols (0x302A..=0x302F are marks)
        | 0x3030                  // (0x3031..=0x3035 are for vertical lines)
        | 0x3036..=0x303D         // (0x303E and 0x303F are for editors)
        | 0x3041..=0x3096         // Hiragana (0x3099 and 0x309A are marks)
        | 0x309B..=0x30FF         // Hiragana, Katakana
        | 0x3105..=0x312F         // Bopomofo
        | 0x3131..=0x3163         // Hangul letters, not conjoining (0x3164 is blank)
        | 0x3165..=0x318E
        | 0x31A0..=0x31BF         // Bopomofo Extended
        | 0x31F0..=0x31FF         // Katakana Phonetic Extensions
        | 0x3200..=0x33FF         // enclosed and squared CJK
        | 0x3400..=0x4DBF         // Han, Extension A
        | 0x4E00..=0x9FFF         // Han
        | 0xA720..=0xA7FF         // Latin Extended-D
        | 0xAB30..=0xAB6B         // Latin Extended-E
        | 0xAC00..=0xD7A3         // Hangul syllables
        | 0xF900..=0xFAFF         // Han compatibility
        | 0xFF01..=0xFF9F         // full- and half-width forms (0xFFA0 is blank)
        | 0xFFA1..=0xFFEE
        | 0x20000..=0x3134F       // Han, Extensions B to G
    )
}

impl Set {
    fn from_fonts(faces: &[Face]) -> Result<Set, Error> {
        let (sans, cjk) = faces.split_first().ok_or("no fonts")?;
        for f in faces {
            if f.units_per_em() != 1000 {
                return Err("a font is not drawn on 1000 units".into());
            }
        }
        let mut set = Set {
            letters: BTreeMap::new(),
            groups: BTreeMap::new(),
        };
        for c in (0x20..0x31350).filter_map(char::from_u32) {
            // Text is composed (NFC) before it is drawn: a character that changes is never asked
            // for.
            if !wanted(c) || !std::iter::once(c).nfc().eq(std::iter::once(c)) {
                continue;
            }
            let shapes: Vec<(u8, Shape)> = match shape(sans, c)? {
                Some(s) => vec![(ALL_REGIONS, s)],
                None => {
                    let found = cjk
                        .iter()
                        .zip(Region::ALL)
                        .map(|(f, r)| Ok(shape(f, c)?.map(|s| (r.bit(), s))))
                        .collect::<Result<Vec<_>, Error>>()?;
                    merge(found.into_iter().flatten().collect())
                }
            };
            let Some((_, first)) = shapes.first() else {
                continue;
            };
            let mut letter = Letter {
                width: first.width,
                ink: first.ink,
            };
            for (_, s) in &shapes[1..] {
                if s.width != letter.width {
                    return Err(format!("U+{:04X} has two widths", u32::from(c)).into());
                }
                letter.ink = join(letter.ink, s.ink);
            }
            if shapes.iter().map(|s| s.0).sum::<u8>() != ALL_REGIONS {
                return Err(format!("U+{:04X} is missing for a region", u32::from(c)).into());
            }
            if letter.ink[1] > (letters::ink_top(c) * 1000.0) as i32 || letter.ink[0] < -390 {
                return Err(format!(
                    "the ink of U+{:04X} goes from {} to {}, further than the engine leaves room for",
                    u32::from(c),
                    letter.ink[0],
                    letter.ink[1]
                )
                .into());
            }
            set.letters.insert(c, letter);
            let group = set.groups.entry(letters::block_of(c)).or_default();
            for (regions, s) in shapes {
                group.push(Entry {
                    c,
                    regions,
                    procedure: s.procedure,
                });
            }
        }
        Ok(set)
    }

    /// The leaves of group `block`.
    fn leaves(entries: &[Entry]) -> Vec<letters::Hash> {
        let count = entries.len() as u8;
        entries
            .iter()
            .enumerate()
            .map(|(i, e)| letters::leaf(e.c, e.regions, i as u8, count, &e.procedure))
            .collect()
    }

    /// The group roots, in order.
    fn group_roots(&self) -> Vec<letters::Hash> {
        self.groups
            .values()
            .map(|g| letters::root(&Self::leaves(g)))
            .collect()
    }

    /// `table.rs`: the covered letters with their widths, and the pinned roots.
    fn table(&self) -> String {
        let mut runs: Vec<(u32, u16, u16)> = Vec::new();
        for (c, l) in &self.letters {
            let c = u32::from(*c);
            match runs.last_mut() {
                Some(r) if r.0 + u32::from(r.1) == c && r.2 == l.width => r.1 += 1,
                _ => runs.push((c, 1, l.width)),
            }
        }
        let roots = self.group_roots();
        let mut t = String::from(
            "//! What the engine pins of the letter set: generated by the `letter-set` tool, never\n\
             //! edited. Made from Noto Sans and Noto Sans CJK (`letter-set/fonts.md`).\n\n\
             use super::Hash;\n\n\
             /// The covered letters below U+10000: the first code point of a run, how many follow \
             each other,\n/// and the advance width of each, in 1/1000 em.\n\
             #[rustfmt::skip]\npub static RUNS: &[(u16, u16, u16)] = &[\n",
        );
        let (low, high) = runs.split_at(runs.partition_point(|r| r.0 < 0x1_0000));
        for row in low.chunks(6) {
            t.push_str("   ");
            for (start, count, width) in row {
                let _ = write!(t, " (0x{start:X}, {count}, {width}),");
            }
            t.push('\n');
        }
        t.push_str(
            "];\n\n/// The covered letters from U+10000: the last 16 bits of the first code point of a \
             run, the bits\n/// above them, and how many follow each other. Each is [`HIGH_WIDTH`] \
             wide.\n#[rustfmt::skip]\npub static HIGH: &[(u16, u8, u8)] = &[\n",
        );
        let high_width = high.first().map_or(1000, |r| r.2);
        for row in high.chunks(8) {
            t.push_str("   ");
            for (start, count, width) in row {
                assert!(
                    *width == high_width && *count <= 255,
                    "HIGH cannot hold this run"
                );
                let _ = write!(t, " (0x{:X}, {}, {count}),", start & 0xFFFF, start >> 16);
            }
            t.push('\n');
        }
        let _ = writeln!(
            t,
            "];\n/// The advance width of every letter of [`HIGH`].\npub const HIGH_WIDTH: u16 = \
             {high_width};"
        );
        t.push_str(
            "\n/// The roots of the trees over consecutive groups (`groups_per_root` of them \
             each).\n#[rustfmt::skip]\npub static ROOTS: &[Hash] = &[\n",
        );
        for chunk in roots.chunks(letters::groups_per_root(roots.len(), ROOTS)) {
            let bytes: Vec<String> = letters::root(chunk).iter().map(|b| b.to_string()).collect();
            let _ = writeln!(t, "    [{}],", bytes.join(", "));
        }
        t.push_str(
            "];\n\n/// The groups whose letters are not written alike in every region: the first of a \
             run, and how\n/// many follow each other (by number).\n#[rustfmt::skip]\npub static \
             REGIONAL: &[(u16, u16)] = &[\n",
        );
        let mut regional: Vec<(u32, u16)> = Vec::new();
        for (block, entries) in &self.groups {
            if entries.iter().all(|e| e.regions == ALL_REGIONS) {
                continue;
            }
            match regional.last_mut() {
                Some(r) if r.0 + u32::from(r.1) == *block => r.1 += 1,
                _ => regional.push((*block, 1)),
            }
        }
        for row in regional.chunks(8) {
            t.push_str("   ");
            for (start, count) in row {
                let _ = write!(t, " (0x{start:X}, {count}),");
            }
            t.push('\n');
        }
        t.push_str("];\n");
        t
    }

    /// The figures a reader of the design note wants, and the tests of the ink boxes.
    fn figures(&self) -> String {
        let mut t = String::new();
        let entries: Vec<&Entry> = self.groups.values().flatten().collect();
        let sizes: Vec<usize> = entries.iter().map(|e| e.procedure.len()).collect();
        let _ = writeln!(
            t,
            "{}: {} letters, {} drawings, {} groups, {} bytes of drawings, the largest {}",
            letters::SET,
            self.letters.len(),
            entries.len(),
            self.groups.len(),
            sizes.iter().sum::<usize>(),
            sizes.iter().max().unwrap_or(&0),
        );
        let largest = self.groups.values().map(Vec::len).max().unwrap_or(0);
        let _ = writeln!(t, "entries in the largest group: {largest}");
        for (name, from, to) in [
            ("ASCII", 0x20, 0x7F),
            ("Latin", 0xA0, 0x300),
            ("Greek, Cyrillic", 0x370, 0x530),
            ("Latin Extended Additional", 0x1E00, 0x1F00),
            ("Greek Extended", 0x1F00, 0x2000),
            ("Symbols", 0x2000, 0x2C00),
            ("CJK symbols, kana", 0x3000, 0x3400),
            ("Han", 0x3400, 0xA000),
            ("Hangul", 0xAC00, 0xD7A4),
            ("Han compatibility", 0xF900, 0xFB00),
            ("Width forms", 0xFF00, 0xFFF0),
            ("Han extensions", 0x20000, 0x31350),
        ] {
            let of = self
                .letters
                .iter()
                .filter(|(c, _)| (from..to).contains(&u32::from(**c)));
            let (n, ink) = of.fold((0, [0; 4]), |(n, ink), (_, l)| (n + 1, join(ink, l.ink)));
            let _ = writeln!(
                t,
                "{name}: {n} letters, ink from {} to {}, {} out at the left, {} at the right",
                ink[0], ink[1], ink[2], ink[3]
            );
        }
        t
    }

    /// The group file of `block`, with the drawings of `region` only when one is named.
    fn group_file(
        &self,
        block: u32,
        entries: &[Entry],
        above: &[letters::Hash],
        region: Option<Region>,
    ) -> Vec<u8> {
        let leaves = Self::leaves(entries);
        let mut f = letters::GROUP_MAGIC.to_vec();
        f.extend_from_slice(&block.to_be_bytes());
        f.push(entries.len() as u8);
        for (e, leaf) in entries.iter().zip(&leaves) {
            if region.is_none_or(|r| e.regions & r.bit() != 0) {
                f.extend_from_slice(&[(u32::from(e.c) & 15) as u8, e.regions]);
                f.extend_from_slice(&(e.procedure.len() as u16).to_be_bytes());
                f.extend_from_slice(&e.procedure);
            } else {
                f.extend_from_slice(&[0; 4]);
                f.extend_from_slice(leaf);
            }
        }
        f.push(above.len() as u8);
        for h in above {
            f.extend_from_slice(h);
        }
        f
    }

    /// Write the served file: first the groups that are the same for every region, then one part
    /// for each region with the others.
    fn write_file(&self, out: &Path, figures: &mut String) -> Result<(), Error> {
        let roots = self.group_roots();
        let per = letters::groups_per_root(roots.len(), ROOTS);
        let parts = [
            ("common", None),
            ("sc", Some(Region::Sc)),
            ("tc", Some(Region::Tc)),
            ("jp", Some(Region::Jp)),
            ("kr", Some(Region::Kr)),
        ];
        let sample: BTreeSet<u32> = (' '..='~')
            .chain(SAMPLE.chars())
            .map(letters::block_of)
            .collect();
        let mut samples: Vec<u8> = Vec::new();
        let mut file: Vec<u8> = Vec::new();
        let (mut index, mut sizes): (Vec<String>, Vec<String>) = Default::default();
        for (p, (name, region)) in parts.iter().enumerate() {
            let from = file.len() / BLOCK;
            let mut room = 0;
            let mut starts: Vec<u32> = Vec::new();
            for (i, (block, entries)) in self.groups.iter().enumerate() {
                if entries.iter().all(|e| e.regions == ALL_REGIONS) != region.is_none() {
                    continue;
                }
                let first = i - i % per;
                let chunk = &roots[first..roots.len().min(first + per)];
                let above = letters::path(chunk, i - first);
                let raw = self.group_file(*block, entries, &above, *region);
                let packed = miniz_oxide::deflate::compress_to_vec(&raw, 10);
                if sample.contains(block) {
                    samples.push(p as u8);
                    samples.extend_from_slice(&(packed.len() as u16).to_be_bytes());
                    samples.extend_from_slice(&packed);
                }
                let need = packed.len() + 6;
                if need > BLOCK {
                    return Err(format!("group {block:X} does not fit in a block").into());
                }
                if need > room {
                    file.resize(file.len() + room, 0);
                    room = BLOCK;
                    starts.push(*block);
                }
                file.extend_from_slice(&block.to_be_bytes());
                file.extend_from_slice(&(packed.len() as u16).to_be_bytes());
                file.extend_from_slice(&packed);
                room -= need;
            }
            file.resize(file.len() + room, 0);
            sizes.push(format!("{name} {}", starts.len()));
            let list: Vec<String> = starts.iter().map(u32::to_string).collect();
            index.push(format!(
                "\"{name}\":{{\"from\":{from},\"first\":[{}]}}",
                list.join(",")
            ));
        }
        let sha256 = hex::encode(Sha256::digest(&file));
        let name = format!("letters-{}.bin", &sha256[..16]);
        let _ = writeln!(
            figures,
            "{name}: {} bytes, {} blocks ({}), sha256 {sha256}",
            file.len(),
            file.len() / BLOCK,
            sizes.join(", ")
        );
        let index = format!(
            "{{\"set\":\"{}\",\"license\":\"OFL-1.1, see LICENSE.txt\",\"block\":{BLOCK},\
             \"file\":\"{name}\",\"sha256\":\"{sha256}\",\"parts\":{{{}}}}}\n",
            letters::SET,
            index.join(",")
        );
        std::fs::write(out.join(&name), &file)?;
        std::fs::write(out.join("index.json"), index)?;
        std::fs::write(out.join("sample.bin"), &samples)?;
        Ok(())
    }
}

/// Put the same drawing of several regions together, and give the regions no font covers the
/// drawing of the first one that has it.
fn merge(found: Vec<(u8, Shape)>) -> Vec<(u8, Shape)> {
    let mut out: Vec<(u8, Shape)> = Vec::new();
    for (bit, shape) in found {
        match out.iter_mut().find(|o| o.1.procedure == shape.procedure) {
            Some(same) => same.0 |= bit,
            None => out.push((bit, shape)),
        }
    }
    let have = out.iter().fold(0, |a, o| a | o.0);
    if let Some(first) = out.first_mut() {
        first.0 |= ALL_REGIONS & !have;
    }
    out
}

fn join(a: [i32; 4], b: [i32; 4]) -> [i32; 4] {
    [
        a[0].min(b[0]),
        a[1].max(b[1]),
        a[2].max(b[2]),
        a[3].max(b[3]),
    ]
}

/// A glyph as the engine draws it.
struct Shape {
    width: u16,
    ink: [i32; 4],
    procedure: Vec<u8>,
}

/// The drawing of `c` in `face`; `None` when the font has none, or a blank one for a letter that is
/// no space.
fn shape(face: &Face, c: char) -> Result<Option<Shape>, Error> {
    let Some(id) = face.glyph_index(c).filter(|g| g.0 != 0) else {
        return Ok(None);
    };
    let width = face
        .glyph_hor_advance(id)
        .ok_or("a glyph has no advance width")?;
    let mut o = Outline::default();
    face.outline_glyph(id, &mut o);
    o.end();
    let blank = o.path.is_empty();
    if blank != c.is_whitespace() {
        return Ok(None);
    }
    if width == 0 {
        return Ok(None);
    }
    let [x1, y1, x2, y2] = if blank { [0; 4] } else { o.bounds };
    let mut p = format!("{width} 0 {x1} {y1} {x2} {y2} d1\n");
    if !blank {
        p.push_str(&o.path);
        p.push_str("f\n");
    }
    if p.len() > letters::MAX_DRAWING {
        return Err(format!("the drawing of U+{:04X} is too large", u32::from(c)).into());
    }
    Ok(Some(Shape {
        width,
        ink: [y1, y2, -x1, x2 - i32::from(width)],
        procedure: p.into_bytes(),
    }))
}

/// An outline as PDF path operators, on integers.
#[derive(Default)]
struct Outline {
    path: String,
    /// The box of every point, control points included: it holds all the ink.
    bounds: [i32; 4],
    current: (f32, f32),
    open: bool,
    any: bool,
}

impl Outline {
    fn point(&mut self, x: f32, y: f32) {
        let (x, y) = (x.round() as i32, y.round() as i32);
        let b = &mut self.bounds;
        *b = if self.any {
            [b[0].min(x), b[1].min(y), b[2].max(x), b[3].max(y)]
        } else {
            [x, y, x, y]
        };
        self.any = true;
        let _ = write!(self.path, "{x} {y} ");
    }

    fn end(&mut self) {
        if std::mem::take(&mut self.open) {
            self.path.push_str("h\n");
        }
    }
}

impl OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        self.end();
        self.open = true;
        self.point(x, y);
        self.path.push_str("m\n");
        self.current = (x, y);
    }

    fn line_to(&mut self, x: f32, y: f32) {
        self.point(x, y);
        self.path.push_str("l\n");
        self.current = (x, y);
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        // The same curve with two control points.
        let (x0, y0) = self.current;
        let toward = |from: f32, to: f32| from + (to - from) * 2.0 / 3.0;
        self.curve_to(
            toward(x0, x1),
            toward(y0, y1),
            toward(x, x1),
            toward(y, y1),
            x,
            y,
        );
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.point(x1, y1);
        self.point(x2, y2);
        self.point(x, y);
        self.path.push_str("c\n");
        self.current = (x, y);
    }

    fn close(&mut self) {
        self.end();
    }
}
