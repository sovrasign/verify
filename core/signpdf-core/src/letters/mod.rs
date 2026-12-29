//! Pinned letter drawings (envelope schema version 21, `docs/design/unicode-text.md`): how a page
//! shows a letter that Helvetica's WinAnsiEncoding does not have.
//!
//! A **drawing** is a small PDF glyph procedure, made once from a named Noto font by the
//! `letter-set` tool. The engine holds no drawing: it holds which letters are covered, how wide
//! each is, and the roots of hash trees over all drawings ([`table`], generated). A signing host
//! supplies the drawings a text needs, in **group files** of up to 16 consecutive code points; the
//! signer's revision embeds the drawings used, each with its **proof**. Signing and verifying both
//! check a drawing against the pinned root of the letter they expect, so neither a host's file nor
//! a signed document can bring another shape for it.
//!
//! Nothing here parses a font. A file's numbers and lengths are read within limits, and no drawing
//! leaves the reader before its root is checked.

pub mod table;
pub(crate) mod typeset;
pub use typeset::{LetterBook, MAX_LETTERS, MAX_LETTER_BYTES};

/// The key of the proof in the dictionary of a drawing's stream.
pub(crate) const LETTER_KEY: &str = "SPDF_Letter";

/// How a signer's revision draws text, from envelope schema version 21: kept in their signature
/// record ([`crate::SignatureRecord::letters`]), so that a verifier draws the same.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum LetterForms {
    /// With the letter set, and Han characters in their simplified Chinese form (unless the text
    /// itself says Japanese or Korean, by its kana or Hangul).
    #[default]
    Sc,
    /// The same, with the traditional Chinese forms.
    Tc,
    /// The same, with the Japanese forms.
    Jp,
    /// The same, with the Korean forms.
    Kr,
    /// With the standard font alone, and `?` for a letter it lacks: the signer's device could not
    /// load the drawings. The verifier says so.
    Plain,
}

impl LetterForms {
    /// The region whose Han forms are drawn; `None` when the set is not used.
    pub fn region(self) -> Option<Region> {
        match self {
            LetterForms::Sc => Some(Region::Sc),
            LetterForms::Tc => Some(Region::Tc),
            LetterForms::Jp => Some(Region::Jp),
            LetterForms::Kr => Some(Region::Kr),
            LetterForms::Plain => None,
        }
    }
}

/// The groups of the letter set that drawing `texts` needs, each once: for a host to fetch them
/// before signing. (Signing names any that is still missing.)
pub fn groups_for<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    forms: LetterForms,
) -> Vec<GroupAddress> {
    let mut needed = std::collections::BTreeSet::new();
    for text in texts {
        let text = typeset::compose(text);
        let face = typeset::Face::of(&text, forms.region());
        if let typeset::Face::Letters(region) = face {
            let lines = |c: &char| !matches!(c, '\n' | '\r' | '\t');
            needed.extend(
                text.chars()
                    .filter(lines)
                    .map(|c| GroupAddress::of(face.drawable(c), region)),
            );
        }
    }
    needed.into_iter().collect()
}

use sha2::{Digest, Sha256};

/// The name of the set, part of every hash. Another set has another name and needs another
/// envelope schema version.
pub const SET: &str = "signpdf-letters-v1";

/// The largest drawing, in bytes.
pub const MAX_DRAWING: usize = 16 * 1024;
/// The largest group file, in bytes: every entry of the largest group, with its path.
pub const MAX_GROUP: usize = 512 * 1024;
/// The most entries of a group: 16 code points, each with at most one drawing for each region.
pub const MAX_ENTRIES: usize = 64;
/// The most hashes on the way from a letter to its pinned root.
const MAX_PATH: usize = 16;

/// A SHA-256 hash of the trees.
pub type Hash = [u8; 32];

/// Whose form of a Han character is drawn: one code point, up to four regional shapes.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    /// Simplified Chinese.
    #[default]
    Sc,
    /// Traditional Chinese.
    Tc,
    /// Japanese.
    Jp,
    /// Korean.
    Kr,
}

impl Region {
    /// Every region, in the order the tool prefers them.
    pub const ALL: [Region; 4] = [Region::Sc, Region::Tc, Region::Jp, Region::Kr];

    /// The region's name in a signature record and in the names of the served files.
    pub fn as_str(self) -> &'static str {
        match self {
            Region::Sc => "sc",
            Region::Tc => "tc",
            Region::Jp => "jp",
            Region::Kr => "kr",
        }
    }

    /// The region's bit in an entry's `regions`.
    pub fn bit(self) -> u8 {
        match self {
            Region::Sc => 1,
            Region::Tc => 2,
            Region::Jp => 4,
            Region::Kr => 8,
        }
    }
}

/// The `regions` of a drawing that serves every region.
pub const ALL_REGIONS: u8 = 15;

/// The group a code point is in: its number is the code point's without the last four bits.
pub fn block_of(c: char) -> u32 {
    c as u32 >> 4
}

/// The leaf of one entry: what is drawn (`procedure`, metrics included), for which code point and
/// regions, and where the entry stands in its group (`index` of `count`).
pub fn leaf(c: char, regions: u8, index: u8, count: u8, procedure: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0]);
    h.update((SET.len() as u32).to_be_bytes());
    h.update(SET.as_bytes());
    h.update((c as u32).to_be_bytes());
    h.update([regions, index, count]);
    h.update((procedure.len() as u32).to_be_bytes());
    h.update(procedure);
    h.finalize().into()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Where a tree over `n` leaves splits (RFC 9162 §2.1.1): the largest power of two below `n`.
fn split(n: usize) -> usize {
    debug_assert!(n > 1);
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// The root of the tree over `leaves` (at least one).
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves {
        [one] => *one,
        [] => [0; 32],
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            node(&root(left), &root(right))
        }
    }
}

/// The hashes beside the way from leaf `i` up to the root, from the leaf.
pub fn path(leaves: &[Hash], i: usize) -> Vec<Hash> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (left, right) = leaves.split_at(k);
    let (mut p, beside) = if i < k {
        (path(left, i), root(right))
    } else {
        (path(right, i - k), root(left))
    };
    p.push(beside);
    p
}

/// How many hashes [`path`] has for leaf `i` of `n`.
fn path_len(i: usize, n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let k = split(n);
    1 + if i < k {
        path_len(i, k)
    } else {
        path_len(i - k, n - k)
    }
}

/// The root that leaf `i` of `n` leads to along `path`, which must have exactly the length it has
/// there.
fn climb(leaf: Hash, i: usize, n: usize, path: &[Hash]) -> Option<Hash> {
    if n <= 1 {
        return path.is_empty().then_some(leaf);
    }
    let (beside, below) = path.split_last()?;
    let k = split(n);
    Some(if i < k {
        node(&climb(leaf, i, k, below)?, beside)
    } else {
        node(beside, &climb(leaf, i - k, n - k, below)?)
    })
}

/// How many consecutive groups share one pinned root.
pub fn groups_per_root(groups: usize, roots: usize) -> usize {
    groups.div_ceil(roots.max(1)).max(1)
}

/// The advance width of `c` in 1/1000 em, `None` when the set does not cover it.
pub fn width(c: char) -> Option<u16> {
    let (above, low) = ((u32::from(c) >> 16) as u8, u32::from(c) as u16);
    if above == 0 {
        let i = table::RUNS.partition_point(|r| r.0 <= low).checked_sub(1)?;
        let (start, count, width) = table::RUNS[i];
        return (low - start < count).then_some(width);
    }
    let i = table::HIGH
        .partition_point(|r| (r.1, r.0) <= (above, low))
        .checked_sub(1)?;
    let (start, bits, count) = table::HIGH[i];
    (bits == above && low - start < u16::from(count)).then_some(table::HIGH_WIDTH)
}

/// Every run of covered letters, in order: its first and its last code point.
fn runs() -> impl Iterator<Item = (u32, u32)> {
    let low = table::RUNS.iter().map(|r| (u32::from(r.0), r.1));
    let high = table::HIGH
        .iter()
        .map(|r| (u32::from(r.1) << 16 | u32::from(r.0), u16::from(r.2)));
    low.chain(high)
        .map(|(start, count)| (start, start + u32::from(count) - 1))
}

/// How high the ink of `c` rises above the baseline at most, as a multiple of the font size. The
/// tool checks every drawing of the set against it.
pub fn ink_top(c: char) -> f32 {
    match u32::from(c) {
        0x20..=0x7F => 0.78,
        0xA0..=0x2FFF => 1.07,
        _ => 0.94,
    }
}

/// Whether the set has a drawing of `c`.
pub fn covers(c: char) -> bool {
    width(c).is_some()
}

/// The position of group `block` among the set's groups, and how many there are.
fn group_position(block: u32) -> Option<(usize, usize)> {
    let mut before = 0_usize;
    let mut at = None;
    let mut last = None;
    for (start, end) in runs() {
        let first = match last {
            Some(l) if l == start >> 4 => l + 1,
            _ => start >> 4,
        };
        let to = end >> 4;
        if first <= to {
            if (first..=to).contains(&block) {
                at = Some(before + (block - first) as usize);
            }
            before += (to - first + 1) as usize;
        }
        last = Some(to);
    }
    Some((at?, before))
}

/// Whether `group_root` is, along `path`, the root of group `block` under the pinned roots.
fn is_pinned(block: u32, group_root: Hash, path: &[Hash]) -> bool {
    let Some((at, groups)) = group_position(block) else {
        return false;
    };
    let per = groups_per_root(groups, table::ROOTS.len());
    let first = at - at % per;
    let size = per.min(groups - first);
    climb(group_root, at - first, size, path)
        .is_some_and(|r| table::ROOTS.get(at / per) == Some(&r))
}

/// Which part of the served file holds a group of letters, and the group's number: what a host
/// fetches when signing says that it needs drawings ([`crate::SignPdfError::LettersNeeded`]).
///
/// It tells some of the letters of a text, so it belongs in no log and no message: only
/// [`std::fmt::Display`], which a host asks for, writes it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct GroupAddress {
    /// The region whose part it is; `None` for the part of the letters every region writes alike.
    pub region: Option<Region>,
    /// The group ([`block_of`]).
    pub group: u32,
}

impl GroupAddress {
    /// Where the drawing of `c` for `region` is.
    pub fn of(c: char, region: Region) -> Self {
        let group = block_of(c);
        let i = table::REGIONAL.partition_point(|r| u32::from(r.0) <= group);
        let regional = i
            .checked_sub(1)
            .map(|i| table::REGIONAL[i])
            .is_some_and(|(start, count)| group - u32::from(start) < u32::from(count));
        GroupAddress {
            region: regional.then_some(region),
            group,
        }
    }
}

impl std::fmt::Debug for GroupAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupAddress(..)")
    }
}

impl std::fmt::Display for GroupAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let file = self.region.map_or("common", Region::as_str);
        write!(f, "{file}:{:x}", self.group)
    }
}

/// The most bytes a [`Letter::proof`] has.
pub(crate) const MAX_PROOF: usize = 7 + 32 * MAX_PATH;

/// Why a group file or a proof is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the letter drawings cannot be used: {0}")]
pub struct LetterError(pub &'static str);

/// A drawing whose place in the set is proven: [`Letter::read`] and [`read_group`] are the only
/// ways to make one, and both check it against the pinned roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Letter {
    c: char,
    regions: u8,
    index: u8,
    count: u8,
    procedure: Vec<u8>,
    path: Vec<Hash>,
}

impl Letter {
    /// The code point it draws.
    pub fn char(&self) -> char {
        self.c
    }

    /// The regions it draws it for, as [`Region::bit`]s.
    pub fn regions(&self) -> u8 {
        self.regions
    }

    /// The glyph procedure.
    pub fn procedure(&self) -> &[u8] {
        &self.procedure
    }

    /// What a signed document keeps beside the procedure: the code point, the regions, the place in
    /// the group and the hashes up to the pinned root.
    pub fn proof(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + 32 * self.path.len());
        out.extend_from_slice(&(self.c as u32).to_be_bytes());
        out.extend_from_slice(&[self.regions, self.index, self.count]);
        for h in &self.path {
            out.extend_from_slice(h);
        }
        out
    }

    /// The letter whose drawing is `procedure` and whose [`Letter::proof`] is `proof`.
    pub fn read(procedure: &[u8], proof: &[u8]) -> Result<Letter, LetterError> {
        let refuse = |why| Err(LetterError(why));
        if procedure.len() > MAX_DRAWING {
            return refuse("a drawing is too large");
        }
        let Some((head, hashes)) = proof.split_first_chunk::<7>() else {
            return refuse("a proof is cut");
        };
        let c = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let Some(c) = char::from_u32(c).filter(|&c| covers(c)) else {
            return refuse("a proof is for a letter the set does not have");
        };
        let (regions, index, count) = (head[4], head[5], head[6]);
        if regions == 0 || regions > ALL_REGIONS || index >= count || count as usize > MAX_ENTRIES {
            return refuse("a proof names no place in its group");
        }
        let (path, rest) = hashes.as_chunks::<32>();
        if !rest.is_empty() || path.len() > MAX_PATH {
            return refuse("a proof does not have the size it must have");
        }
        let inside = path_len(index as usize, count as usize);
        let Some((below, above)) = path.split_at_checked(inside) else {
            return refuse("a proof does not have the size it must have");
        };
        let group = climb(
            leaf(c, regions, index, count, procedure),
            index as usize,
            count as usize,
            below,
        );
        if !group.is_some_and(|g| is_pinned(block_of(c), g, above)) {
            return refuse("a drawing is not the one of its letter");
        }
        Ok(Letter {
            c,
            regions,
            index,
            count,
            procedure: procedure.to_vec(),
            path: path.to_vec(),
        })
    }
}

/// A letter no root is behind, for tests of what is done with letters.
#[cfg(test)]
pub(crate) fn unproven(c: char, regions: u8, size: usize) -> Letter {
    Letter {
        c,
        regions,
        index: 0,
        count: 1,
        procedure: vec![b' '; size],
        path: vec![],
    }
}

/// The first bytes of a group file.
pub const GROUP_MAGIC: &[u8; 5] = b"SPLG\x01";

/// Read a group file: the drawings of up to 16 consecutive code points, checked against the pinned
/// roots. The layout, in bytes: [`GROUP_MAGIC`]; the group's number (4, big-endian); the number of
/// entries (1); for each entry, in order, the last four bits of its code point (1), its regions
/// (1), the length of its procedure (2) and the procedure, or four zeros and the entry's leaf (32)
/// when the file leaves out a drawing made for another region; then the number of hashes up to the
/// pinned root (1) and the hashes.
pub fn read_group(file: &[u8]) -> Result<Vec<Letter>, LetterError> {
    let cut = LetterError("a group file is cut");
    let refuse = |why| Err(LetterError(why));
    if file.len() > MAX_GROUP {
        return refuse("a group file is too large");
    }
    let mut at = file;
    let mut take = |n: usize| {
        let (head, rest) = at.split_at_checked(n)?;
        at = rest;
        Some(head)
    };
    if take(GROUP_MAGIC.len()) != Some(GROUP_MAGIC) {
        return refuse("this is not a group file");
    }
    let number = take(4).ok_or(cut.clone())?;
    let block = u32::from_be_bytes([number[0], number[1], number[2], number[3]]);
    let count = take(1).ok_or(cut.clone())?[0];
    if count == 0 || count as usize > MAX_ENTRIES {
        return refuse("a group file has no entries, or too many");
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut leaves = Vec::with_capacity(count as usize);
    for index in 0..count {
        let head = take(4).ok_or(cut.clone())?;
        if head == [0; 4] {
            let hash = take(32).ok_or(cut.clone())?;
            leaves.push(<Hash>::try_from(hash).map_err(|_| cut.clone())?);
            continue;
        }
        let (low, regions) = (u32::from(head[0]), head[1]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let c = (low < 16)
            .then(|| block.checked_mul(16)?.checked_add(low))
            .flatten()
            .and_then(char::from_u32)
            .ok_or(LetterError("a group file names no code point"))?;
        if length == 0 || length > MAX_DRAWING {
            return refuse("a drawing is empty or too large");
        }
        let procedure = take(length).ok_or(cut.clone())?;
        leaves.push(leaf(c, regions, index, count, procedure));
        entries.push((c, regions, index, procedure));
    }
    let above = usize::from(take(1).ok_or(cut.clone())?[0]);
    if above > MAX_PATH {
        return refuse("a group file's path is too long");
    }
    let hashes = take(32 * above).ok_or(cut)?;
    if take(1).is_some() {
        return refuse("a group file goes on after its end");
    }
    let (above, _) = hashes.as_chunks::<32>();
    if !is_pinned(block, root(&leaves), above) {
        return refuse("a group file is not the one of its letters");
    }
    Ok(entries
        .into_iter()
        .map(|(c, regions, index, procedure)| {
            let mut path = path(&leaves, index as usize);
            path.extend_from_slice(above);
            Letter {
                c,
                regions,
                index,
                count,
                procedure: procedure.to_vec(),
                path,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| [i as u8; 32]).collect()
    }

    #[test]
    fn every_leaf_leads_to_the_root_and_no_other_place_does() {
        for n in 1..=40 {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = path(&l, i);
                assert_eq!(p.len(), path_len(i, n));
                assert_eq!(climb(l[i], i, n, &p), Some(r), "{i} of {n}");
                if n > 1 {
                    assert_ne!(climb(l[(i + 1) % n], i, n, &p), Some(r));
                    assert_eq!(climb(l[i], i, n, &p[1..]), None);
                    let mut longer = p.clone();
                    longer.push([9; 32]);
                    assert_eq!(climb(l[i], i, n, &longer), None);
                }
            }
        }
    }

    #[test]
    fn runs_are_in_order_and_every_group_has_a_place() {
        let mut before = 0;
        for (start, end) in runs() {
            assert!(start > before && end >= start);
            before = end;
        }
        let covered: Vec<u32> = ('\0'..=char::MAX)
            .filter(|c| covers(*c))
            .map(u32::from)
            .collect();
        assert!(covered.iter().copied().eq(runs().flat_map(|(a, b)| a..=b)));
        assert_eq!(covered.len(), 44_661);
        let blocks: std::collections::BTreeSet<u32> =
            runs().flat_map(|(a, b)| a >> 4..=b >> 4).collect();
        for (i, b) in blocks.iter().enumerate() {
            assert_eq!(group_position(*b), Some((i, blocks.len())));
        }
        assert_eq!(group_position(0), None);
        let per = groups_per_root(blocks.len(), table::ROOTS.len());
        assert_eq!(blocks.len().div_ceil(per), table::ROOTS.len());
    }
}
