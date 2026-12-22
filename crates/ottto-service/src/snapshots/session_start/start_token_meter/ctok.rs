//! Estimated content counts for Claude's v4.8 framing and v4.7 vocabulary.
//! Ported from ctok 1.4.0 (MIT, Sander Land), an independent reconstruction
//! that is not made or endorsed by the model provider. The counts only weigh
//! how a measured total is shared, offline. See build/ctok_table.py for the
//! static vocabulary, its pinned source and the rule for updating it. No
//! per-message fee.

mod normalize;
#[cfg(test)]
mod tests;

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

impl Tiles {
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

pub(super) fn count(text: &str) -> u64 {
    let normalized = normalize::prepare(text);
    let body = normalized.trim_end_matches('\n');
    let mut tiles = Tiles::default();
    normalize::mark(body, &mut tiles);
    let n = normalized.len() - body.len();
    if n == 0 {
        return tiles.cost;
    }
    // Price final newlines with the two from the frame, then take out
    // the tile already paid by that frame.
    let mut tail = Tiles::default();
    for _ in 0..n + 2 {
        tail.push('\n');
    }
    tiles.cost + tail.cost - 1
}
