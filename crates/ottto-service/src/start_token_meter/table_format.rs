// The o200k rank table's byte format, shared by `build.rs` (which writes it)
// and the meter (which reads it in place). Both include this file, so the
// hash and layout cannot drift apart.
//
// Layout, all integers little-endian:
// - header (`HEADER_BYTES`): `MAGIC`, then u32 `FORMAT`, u32 `HASH`,
//   u32 rank count, u32 slot count (a power of two), u32 arena length;
// - slots (slot count x `SLOT_BYTES`): u32 rank (`EMPTY` when free),
//   u16 tag (the hash's top 16 bits), u16 token length;
// - offsets (rank count x 4): u32 arena offset of each rank's bytes, by rank;
// - arena: every token's bytes, in rank order.
//
// A rank's slot is found by linear probing from `hash & (slots - 1)`.

pub(crate) const MAGIC: [u8; 4] = *b"OTK1";
pub(crate) const FORMAT: u32 = 1;
/// The hash id: 64-bit FNV-1a over the token bytes.
pub(crate) const HASH: u32 = 1;
pub(crate) const HEADER_BYTES: usize = 24;
pub(crate) const SLOT_BYTES: usize = 8;
pub(crate) const EMPTY: u32 = u32::MAX;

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

pub(crate) fn tag(h: u64) -> u16 {
    (h >> 48) as u16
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
