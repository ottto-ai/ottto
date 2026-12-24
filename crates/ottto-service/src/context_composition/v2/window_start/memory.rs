//! One pass's successful cuts. Keep weights and byte ranges, never names or text.

use super::{Group, Key, Kind, Parts};
use crate::start_token_meter::with_start_memory;
use ring::digest::{Context, SHA256};
use std::ops::Range;

const SLOTS: usize = 512;
const PIECES: usize = 8192;
type Entry = Option<([u8; 32], Range<u32>)>;

struct Piece {
    group: Group,
    kind: Kind,
    name: Option<Range<u32>>,
    weight: u64,
}

// On 64-bit hosts, 512 x 44 + 8192 x 24 bytes plus two Vec headers.
const _: () = assert!(SLOTS * size_of::<Entry>() + PIECES * size_of::<Piece>() <= 219_136);

/// Two fixed allocations inside the pass meter's allowance. A collision
/// in the index or a full arena just leaves the next cut to the reader.
#[derive(Default)]
pub(crate) struct StartMemory {
    entries: Vec<Entry>,
    pieces: Vec<Piece>,
}

pub(super) struct Cut<'a> {
    digest: [u8; 32],
    names: &'a str,
}

impl<'a> Cut<'a> {
    /// The adapter chooses which input contains the names. Hash both
    /// inputs, with a length to keep the boundary unambiguous.
    pub(super) fn new(tag: u8, labels: bool, compacted: bool, names: &'a str, other: &str) -> Self {
        // Unlike `sha2` as built here, `ring` uses the processor's own SHA-256.
        let mut hash = Context::new(&SHA256);
        hash.update(&[tag, labels as u8, compacted as u8]);
        hash.update(&names.len().to_le_bytes());
        hash.update(names.as_bytes());
        hash.update(other.as_bytes());
        let mut digest = [0; 32];
        digest.copy_from_slice(hash.finish().as_ref());
        Self { digest, names }
    }

    fn slot(&self) -> usize {
        usize::from(u16::from_le_bytes([self.digest[0], self.digest[1]])) % SLOTS
    }

    pub(super) fn recall(&self) -> Option<Parts> {
        with_start_memory(|memory| {
            let (digest, range) = memory.entries.get(self.slot())?.as_ref()?;
            if digest != &self.digest {
                return None;
            }
            let pieces = &memory.pieces[range.start as usize..range.end as usize];
            let mut parts = Parts(Vec::with_capacity(pieces.len()));
            for piece in pieces {
                let name = match &piece.name {
                    Some(r) => Some(self.names.get(r.start as usize..r.end as usize)?.into()),
                    None => None,
                };
                parts.push(Key::Start(piece.group, piece.kind, name), piece.weight);
            }
            Some(parts)
        })
    }

    pub(super) fn remember(&self, parts: &Parts) {
        let _ = with_start_memory(|memory| {
            let start = memory.pieces.len();
            if self.names.len() > u32::MAX as usize
                || parts.0.is_empty()
                || parts.0.len() > PIECES - start
            {
                return None;
            }
            if memory.entries.is_empty() {
                memory.entries.try_reserve_exact(SLOTS).ok()?;
                memory.pieces.try_reserve_exact(PIECES).ok()?;
                memory.entries.resize(SLOTS, None);
            }
            let entry = &mut memory.entries[self.slot()];
            if entry.is_some() {
                return None;
            }
            // Require literal names in order. Escaped or transformed names
            // that cannot be recovered from these bytes skip the cache.
            let mut from = 0;
            for (key, weight) in &parts.0 {
                let Key::Start(group, kind, name) = key else {
                    memory.pieces.truncate(start);
                    return None;
                };
                let mut range = None;
                if let Some(name) = name {
                    let Some(offset) = self.names[from..].find(name.as_ref()) else {
                        memory.pieces.truncate(start);
                        return None;
                    };
                    let at = from + offset;
                    from = at + name.len();
                    range = Some(at as u32..from as u32);
                }
                memory.pieces.push(Piece {
                    group: *group,
                    kind: *kind,
                    name: range,
                    weight: *weight,
                });
            }
            *entry = Some((self.digest, start as u32..memory.pieces.len() as u32));
            Some(())
        });
    }
}
