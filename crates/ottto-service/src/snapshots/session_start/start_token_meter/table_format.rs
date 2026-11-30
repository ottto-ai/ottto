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

/// 64-bit FNV-1a: fixed, so every host builds the same table and the
/// runtime probes it the same way.
pub(crate) fn hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        h ^= u64::from(*byte);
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

/// The o200k_base pre-tokenizer pattern (tiktoken `o200k_base`), unchanged.
/// The meter runs [`O200K_PATTERN_LINEAR`] instead; see there. `build.rs`
/// and the tests check the two against each other and tiktoken-rs.
#[allow(dead_code, reason = "read by build.rs and the tests only")]
pub(crate) const O200K_PATTERN: &str = concat!(
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    "|",
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    "|",
    r"\p{N}{1,3}",
    "|",
    r" ?[^\s\p{L}\p{N}]+[\r\n/]*",
    "|",
    r"\s*[\r\n]+",
    "|",
    r"\s+(?!\S)",
    "|",
    r"\s+",
);

/// [`O200K_PATTERN`] without its one lookahead alternative, `\s+(?!\S)`, so
/// a linear engine runs it (a backtracking engine fails on a whitespace run
/// of about a million characters). The meter restores that alternative
/// exactly: a whitespace-only match that does not end in a line break and
/// is followed by more text gives back its last character when it has two
/// or more (the lookahead form keeps every character but the last).
pub(crate) const O200K_PATTERN_LINEAR: &str = concat!(
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    "|",
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    "|",
    r"\p{N}{1,3}",
    "|",
    r" ?[^\s\p{L}\p{N}]+[\r\n/]*",
    "|",
    r"\s*[\r\n]+",
    "|",
    r"\s+",
);
