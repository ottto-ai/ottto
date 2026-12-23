//! Estimated content counts for Claude's v4.8 framing and v4.7 vocabulary.
//! Ported from ctok 1.4.0 (MIT, Sander Land), an independent reconstruction
//! that is not made or endorsed by the model provider. The counts only weigh
//! how a measured total is shared, offline. See build/ctok_table.py for the
//! static vocabulary, its pinned source and the rule for updating it. No
//! per-message fee.

mod normalize;
#[cfg(test)]
mod tests;

use std::hash::{BuildHasher, RandomState};

const BOW: char = '\u{fdd0}';
const EOW: char = '\u{fdd1}';
const SHIFT: char = '\u{fdd3}';

// Each record is a scalar key, first child index and child count. The
// count's high bit marks the end of a piece. Siblings are sorted by key.
static TRIE: &[u8] = include_bytes!("ctok/v4_7.bin");

fn child(node: &[u8; 8], key: u32) -> Option<&'static [u8; 8]> {
    let first = u16::from_le_bytes([node[4], node[5]]) as usize;
    let len = (u16::from_le_bytes([node[6], node[7]]) & 0x7fff) as usize;
    let children = &TRIE.as_chunks::<8>().0[first..first + len];
    let pos = children
        .binary_search_by_key(&key, |r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
        .ok()?;
    Some(&children[pos])
}

fn floor(c: char) -> u64 {
    // Literal marker escapes pay for the original noncharacter.
    let c = match c {
        '\u{e000}'..='\u{e006}' => char::from_u32(c as u32 - 0xe000 + 0xfdd0).unwrap(),
        _ => c,
    };
    let mut buf = [0; 4];
    let bytes = c.encode_utf8(&mut buf).as_bytes();
    let root = &TRIE.as_chunks::<8>().0[0];
    for n in (2..bytes.len()).rev() {
        let prefix = bytes[..n]
            .iter()
            .fold(0u32, |k, &b| (k << 8) | u32::from(b));
        if child(root, 0x110000 + prefix).is_some() {
            return (bytes.len() - n + 1) as u64;
        }
    }
    bytes.len() as u64
}

// Takes the marked stream. No piece crosses a marked word's edge, so what
// lies between two edges is counted alone (`Words`) or in one run (`Tiles`).
trait Stream {
    fn push(&mut self, c: char);
    fn edge(&mut self) {}
    /// A marked word starts. True when its count was remembered, so the
    /// caller pushes nothing for it.
    fn word(&mut self, _body: &str) -> bool {
        false
    }
}

// Min-cost segmentation of the marked stream. On each new character,
// follow reverse trie edges to every possible tile start. Only the last
// 32 prefix costs matter. Equal-cost splits give the same count.
#[derive(Default)]
struct Tiles {
    chars: [u32; 32],
    before: [u64; 32],
    pos: usize,
    cost: u64,
}

impl Stream for Tiles {
    fn push(&mut self, c: char) {
        let nodes = TRIE.as_chunks::<8>().0;
        let key = c as u32;
        let mut at = self.pos % 32;
        self.before[at] = self.cost;
        self.chars[at] = key;
        self.pos += 1;

        let mut edge = if c.is_ascii() {
            Some(&nodes[key as usize + 1])
        } else {
            child(&nodes[0], key)
        };
        self.cost += if c.is_ascii() || edge.is_some_and(|r| r[7] >= 128) {
            1
        } else {
            floor(c)
        };
        for _ in 1..self.pos.min(32) {
            at = at.wrapping_sub(1) % 32;
            edge = edge.and_then(|r| child(r, self.chars[at]));
            let Some(r) = edge else { break };
            if r[7] >= 128 {
                self.cost = self.cost.min(self.before[at] + 1);
            }
        }
    }
}

const KEY_BYTES: usize = 30;
const GAP: u8 = 64;
const SLOTS: usize = 32 * 1024;
const PROBES: usize = 4;

/// Shorter sections cost about as much to look up as to count.
const SECTION_BYTES: usize = 64;
const SECTIONS: usize = 8 * 1024;

// A section's hash, its length and its count. Length zero is a free slot.
type Section = (u64, u32, u32);

// A marked word's own text or a gap's marked text, its length (with `GAP`)
// and its count. Length zero is a free slot.
type Entry = [u8; 32];

fn entry(text: &[u8], kind: u8) -> Entry {
    let mut entry = [0; 32];
    entry[..text.len()].copy_from_slice(text);
    entry[KEY_BYTES] = text.len() as u8 | kind;
    entry
}

#[cfg(test)]
thread_local! {
    /// Set: the word memory is refused, as by the allocator.
    static REFUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Counts of the words, of the texts between them (1 MiB) and of the sections
/// (128 KiB) met so far, never more. What finds no free slot is counted and
/// not kept. The page owner's slot holds it for one pass, never a cache or a
/// file.
pub(super) struct Words {
    slots: Vec<Entry>,
    sections: Vec<Section>,
    // New for each pass, so no text can be made to share another's hash.
    seed: RandomState,
    total: u64,
    gap: Entry,
    gap_len: usize,
    // Set while the current text is counted: where to keep it, if anywhere.
    tiles: Tiles,
    counting: bool,
    keep: Option<(usize, Entry)>,
}

impl Words {
    /// `None` when the allocator refuses the memory.
    pub(super) fn new() -> Option<Self> {
        #[cfg(test)]
        if REFUSE.get() {
            return None;
        }
        let mut slots = Vec::new();
        slots.try_reserve_exact(SLOTS).ok()?;
        slots.resize(SLOTS, [0; 32]);
        let mut sections = Vec::new();
        sections.try_reserve_exact(SECTIONS).ok()?;
        sections.resize(SECTIONS, (0, 0, 0));
        Some(Self {
            slots,
            sections,
            seed: RandomState::new(),
            total: 0,
            gap: [0; 32],
            gap_len: 0,
            tiles: Tiles::default(),
            counting: false,
            keep: None,
        })
    }

    /// The count of one section ([`section_end`]). A repeated one is looked up
    /// by its length and a 64-bit hash, not by its text: transcripts repeat the
    /// same instructions and output many times. Should two sections of a pass
    /// ever share both, one gets the other's count: a wrong weight, no more.
    fn section(&mut self, text: &str) -> u64 {
        let mut keep = None;
        if text.len() >= SECTION_BYTES {
            let (hash, len) = (self.seed.hash_one(text), text.len() as u32);
            for i in 0..PROBES {
                let at = (hash as usize % SECTIONS + i) % SECTIONS;
                match self.sections[at] {
                    (_, 0, _) => {
                        keep = Some((at, hash, len));
                        break;
                    }
                    (h, l, count) if (h, l) == (hash, len) => return u64::from(count),
                    _ => (),
                }
            }
        }
        self.total = 0;
        normalize::mark(text, self);
        self.edge();
        if let Some((at, hash, len)) = keep {
            // The caller's 2 MiB bound keeps length and count far below u32.
            self.sections[at] = (hash, len, self.total as u32);
        }
        self.total
    }

    /// Adds a remembered count, or starts counting and says so.
    fn recall(&mut self, entry: Entry) -> bool {
        let hash = entry.as_chunks::<8>().0.iter().fold(0u64, |hash, word| {
            (hash.rotate_left(29) ^ u64::from_le_bytes(*word)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        });
        self.keep = None;
        self.counting = true;
        for i in 0..PROBES {
            let at = ((hash >> 49) as usize + i) % SLOTS;
            let known = &self.slots[at];
            if known[KEY_BYTES] == 0 {
                self.keep = Some((at, entry));
                break;
            }
            if known[..=KEY_BYTES] == entry[..=KEY_BYTES] {
                self.total += u64::from(known[31]);
                self.counting = false;
                break;
            }
        }
        !self.counting
    }

    fn count_gap(&mut self) {
        let gap = self.gap;
        let text = std::str::from_utf8(&gap[..std::mem::take(&mut self.gap_len)]).unwrap();
        text.chars().for_each(|c| self.tiles.push(c));
    }
}

impl Stream for Words {
    fn push(&mut self, c: char) {
        if !self.counting {
            let end = self.gap_len + c.len_utf8();
            if end <= KEY_BYTES {
                c.encode_utf8(&mut self.gap[self.gap_len..]);
                self.gap_len = end;
                return;
            }
            self.keep = None;
            self.counting = true;
            self.count_gap();
        }
        self.tiles.push(c);
    }

    fn edge(&mut self) {
        if self.gap_len > 0 {
            if self.recall(entry(&self.gap[..self.gap_len], GAP)) {
                self.gap_len = 0;
            } else {
                self.count_gap();
            }
        }
        if std::mem::take(&mut self.counting) {
            let cost = self.tiles.cost;
            if let Some((at, mut entry)) = self.keep.take() {
                // At most one token per byte and marker, so it fits.
                entry[31] = cost as u8;
                self.slots[at] = entry;
            }
            self.total += cost;
            self.tiles.pos = 0;
            self.tiles.cost = 0;
        }
    }

    fn word(&mut self, body: &str) -> bool {
        self.edge();
        if body.len() <= KEY_BYTES {
            return self.recall(entry(body.as_bytes(), 0));
        }
        self.counting = true;
        false
    }
}

/// Where a cleaned text can be cut: after a line break that a letter follows.
/// The letter starts a marked word, so no piece crosses the cut, and what
/// `mark` carries over a line break is what it starts a text with.
fn section_end(text: &str) -> usize {
    let next = |i: usize| text.as_bytes().get(i + 1);
    text.match_indices('\n')
        .find(|&(i, _)| next(i).is_some_and(u8::is_ascii_alphabetic))
        .map_or(text.len(), |(i, _)| i + 1)
}

pub(super) fn count(text: &str, words: &mut Words) -> u64 {
    count_with(text, |mut body| {
        let mut total = 0;
        while !body.is_empty() {
            let (section, rest) = body.split_at(section_end(body));
            total += words.section(section);
            body = rest;
        }
        total
    })
}

/// [`count`] with no memory: the same numbers, slower.
pub(super) fn count_plain(text: &str) -> u64 {
    count_with(text, |body| {
        let mut tiles = Tiles::default();
        normalize::mark(body, &mut tiles);
        tiles.cost
    })
}

fn count_with(text: &str, body_cost: impl FnOnce(&str) -> u64) -> u64 {
    let normalized = normalize::prepare(text);
    let body = normalized.trim_end_matches('\n');
    let cost = body_cost(body);
    let n = normalized.len() - body.len();
    if n == 0 {
        return cost;
    }
    // Price final newlines with the two from the frame, then take out
    // the tile already paid by that frame.
    let mut tail = Tiles::default();
    for _ in 0..n + 2 {
        tail.push('\n');
    }
    cost + tail.cost - 1
}
