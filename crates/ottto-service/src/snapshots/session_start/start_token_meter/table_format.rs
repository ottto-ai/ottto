//! The o200k rank table's byte format, shared by `build.rs` (which writes it)
//! and the meter (which reads it in place). Both include this file, so the
//! hash and layout cannot drift apart.
//!
//! Layout, all integers little-endian:
//! - header (`HEADER_BYTES`): `MAGIC`, then u32 `FORMAT`, u32 `HASH`,
//!   u32 rank count, u32 slot count (a power of two), u32 arena length;
//! - slots (slot count x `SLOT_BYTES`): one u32 each, `EMPTY` when free,
//!   else the rank in the low `RANK_BITS` bits and the hash's top
//!   `32 - RANK_BITS` bits (the tag) above it;
//! - offsets ((rank count + 1) x 4): u32 arena offset of each rank's bytes, by
//!   rank, then the arena length (a rank's bytes end where the next begin);
//! - arena: every token's bytes, in rank order, each byte stored XORed with
//!   the key of its arena offset ([`arena_key`]).
//!
//! A rank's slot is found by linear probing from `hash & (slots - 1)` (the
//! hash is over the token's own bytes, not the stored ones).

pub(crate) const MAGIC: [u8; 4] = *b"OTK1";
pub(crate) const FORMAT: u32 = 3;
/// The hash id: 64-bit FNV-1a over the token bytes.
pub(crate) const HASH: u32 = 1;
pub(crate) const HEADER_BYTES: usize = 24;
pub(crate) const SLOT_BYTES: usize = 4;
pub(crate) const EMPTY: u32 = u32::MAX;
/// Ranks fit in the low bits of a slot (o200k has 199,998).
pub(crate) const RANK_BITS: u32 = 18;
pub(crate) const RANK_MASK: u32 = (1 << RANK_BITS) - 1;
/// Mixed into every arena offset before [`arena_key`] finalizes it.
const ARENA_SEED: u32 = 0x9E37_79B9;

/// The key an arena byte at offset `at` is stored XORed with: murmur3's
/// 32-bit finalizer of the seeded offset, low byte, with its low bit set so
/// no key is zero and no stored byte equals its raw byte. The embedded
/// vocabulary is stored transformed, so release scanning never sees raw
/// dictionary words: no token of six bytes or more appears anywhere in the
/// table (tested). A key that depends on the offset (not one constant) also
/// leaves no ordered run of single-byte tokens readable. XOR is its own
/// inverse.
pub(crate) fn arena_key(at: usize) -> u8 {
    let mut x = (at as u32) ^ ARENA_SEED;
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    x = x.wrapping_mul(0xC2B2_AE35);
    x ^= x >> 16;
    (x as u8) | 1
}

/// Whether the `stored` arena bytes starting at arena offset `at` are
/// exactly `raw` once the transform is undone. Compares in place; nothing is
/// decoded into a buffer.
pub(crate) fn stored_matches(stored: &[u8], at: usize, raw: &[u8]) -> bool {
    stored.len() == raw.len()
        && stored
            .iter()
            .zip(raw)
            .enumerate()
            .all(|(i, (s, r))| s ^ arena_key(at + i) == *r)
}

/// The 64-bit FNV-1a offset basis.
pub(crate) const FNV1A_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a: fixed, so every host builds the same table and the
/// runtime probes it the same way.
pub(crate) fn hash(bytes: &[u8]) -> u64 {
    fnv1a_extend(FNV1A_BASIS, bytes.iter().copied())
}

/// 64-bit FNV-1a over `bytes`, continuing from `h`.
pub(crate) fn fnv1a_extend(mut h: u64, bytes: impl IntoIterator<Item = u8>) -> u64 {
    for byte in bytes {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The hash's top `32 - RANK_BITS` bits, placed above the rank in a slot.
pub(crate) fn tag(h: u64) -> u32 {
    ((h >> (32 + RANK_BITS)) as u32) << RANK_BITS
}

/// One occupied slot: the rank and its hash's tag.
#[allow(dead_code, reason = "written by build.rs only")]
pub(crate) fn slot(rank: u32, h: u64) -> u32 {
    tag(h) | rank
}

/// An in-place reader for a validated rank table.
#[derive(Clone, Copy)]
pub(crate) struct Table<'a> {
    slots: &'a [u8],
    offsets: &'a [u8],
    arena: &'a [u8],
    mask: usize,
}

pub(crate) fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

impl<'a> Table<'a> {
    /// The header, the sizes and every slot are checked, so lookups after
    /// this never index out of bounds. A mismatch is `None`, never a panic.
    pub(crate) fn open(table: &'a [u8]) -> Option<Self> {
        if table.get(..4)? != MAGIC || le_u32(table, 4)? != FORMAT || le_u32(table, 8)? != HASH {
            return None;
        }
        let ranks = le_u32(table, 12)? as usize;
        let slot_count = le_u32(table, 16)? as usize;
        let arena_len = le_u32(table, 20)? as usize;
        if !slot_count.is_power_of_two() || slot_count <= ranks {
            return None;
        }
        if ranks > RANK_MASK as usize {
            return None;
        }
        let slots_end = HEADER_BYTES.checked_add(slot_count.checked_mul(SLOT_BYTES)?)?;
        let offsets_end = slots_end.checked_add(ranks.checked_add(1)?.checked_mul(4)?)?;
        if offsets_end.checked_add(arena_len)? != table.len() {
            return None;
        }
        let this = Self {
            slots: &table[HEADER_BYTES..slots_end],
            offsets: &table[slots_end..offsets_end],
            arena: &table[offsets_end..],
            mask: slot_count - 1,
        };
        // Offsets rise strictly (no empty token) and end at the arena's end.
        let mut last = le_u32(this.offsets, 0)?;
        if last != 0 {
            return None;
        }
        for rank in 1..=ranks {
            let offset = le_u32(this.offsets, rank * 4)?;
            if offset <= last {
                return None;
            }
            last = offset;
        }
        if last as usize != arena_len {
            return None;
        }
        // As many occupied slots as ranks, all in range, so free slots remain
        // and a probe always ends. (That every rank is present once is the
        // build's round trip and pinned digest, not checked here.)
        let mut occupied = 0usize;
        for at in 0..slot_count {
            let word = le_u32(this.slots, at * SLOT_BYTES)?;
            if word == EMPTY {
                continue;
            }
            if (word & RANK_MASK) as usize >= ranks {
                return None;
            }
            occupied += 1;
        }
        if occupied != ranks {
            return None;
        }
        Some(this)
    }

    /// The arena offset and stored (transformed) bytes of one rank (bounds
    /// checked at `open`).
    pub(crate) fn stored_token(&self, rank: u32) -> Option<(usize, &'a [u8])> {
        let at = rank as usize * 4;
        let start = le_u32(self.offsets, at)? as usize;
        let end = le_u32(self.offsets, at + 4)? as usize;
        Some((start, self.arena.get(start..end)?))
    }

    /// The rank of exactly these bytes, if they are one token.
    pub(crate) fn rank(&self, bytes: &[u8]) -> Option<u32> {
        let h = hash(bytes);
        let want = tag(h);
        let mut at = (h as usize) & self.mask;
        loop {
            let word = le_u32(self.slots, at * SLOT_BYTES)?;
            if word == EMPTY {
                return None;
            }
            if word & !RANK_MASK == want {
                let rank = word & RANK_MASK;
                let (start, stored) = self.stored_token(rank)?;
                if stored_matches(stored, start, bytes) {
                    return Some(rank);
                }
            }
            at = (at + 1) & self.mask;
        }
    }
}

macro_rules! o200k_pattern {
    ($lookahead:literal) => {
        concat!(
            r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|",
            r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|",
            r"\p{N}{1,3}|",
            r" ?[^\s\p{L}\p{N}]+[\r\n/]*|",
            r"\s*[\r\n]+|",
            $lookahead,
            r"\s+",
        )
    };
}

/// The o200k_base pre-tokenizer pattern (tiktoken `o200k_base`), unchanged.
/// The meter runs [`O200K_PATTERN_LINEAR`] instead; see there. `build.rs`
/// and the tests check the two against each other and tiktoken-rs.
#[allow(dead_code, reason = "read by build.rs and the tests only")]
pub(crate) const O200K_PATTERN: &str = o200k_pattern!(r"\s+(?!\S)|");

/// [`O200K_PATTERN`] without its one lookahead alternative, `\s+(?!\S)`, so
/// a linear engine runs it (a backtracking engine fails on a whitespace run
/// of about a million characters). The meter restores that alternative
/// exactly: a whitespace-only match that does not end in a line break and
/// is followed by more text gives back its last character when it has two
/// or more (the lookahead form keeps every character but the last).
pub(crate) const O200K_PATTERN_LINEAR: &str = o200k_pattern!("");
