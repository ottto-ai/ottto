//! One dispatch table for admitted sources.
use crate::snapshots::*;

/// Sources admitted by the durable property table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DurableSource {
    ClaudeCode,
    Codex,
    Pi,
}

pub(crate) struct Properties {
    pub(crate) source: DurableSource,
    pub(crate) snapshot: SnapshotSource,
    /// Queue order during the source's first read (`first_read_order.rs`).
    pub(crate) first_read_newest_first: bool,
    /// The adapter's retained-heap observation of a state-v2 graph at pass
    /// end, for the `state_v2` row; `None` when the format keeps none.
    pub(crate) retained_heap: fn(&ScanIndex) -> Option<serde_json::Value>,
}
fn no_retained_heap(_: &ScanIndex) -> Option<serde_json::Value> {
    None
}

// Enum ordinals index this table and Stores' slots.
pub(crate) const SOURCES: &[Properties] = &[
    Properties {
        source: DurableSource::ClaudeCode,
        snapshot: SnapshotSource::ClaudeCode,
        first_read_newest_first: false,
        retained_heap: claude_request_census::retained_heap,
    },
    Properties {
        source: DurableSource::Codex,
        snapshot: SnapshotSource::Codex,
        first_read_newest_first: true,
        retained_heap: no_retained_heap,
    },
    Properties {
        source: DurableSource::Pi,
        snapshot: SnapshotSource::Pi,
        first_read_newest_first: true,
        retained_heap: no_retained_heap,
    },
];

impl scan_index_persistence::Source {
    // Lives here, not beside the enum: the integration tests compile that file alone.
    pub(crate) fn snapshot(self) -> SnapshotSource {
        match self {
            Self::Claude => SnapshotSource::ClaudeCode,
            Self::Codex => SnapshotSource::Codex,
            Self::Pi => SnapshotSource::Pi,
        }
    }
}

impl DurableSource {
    pub(crate) fn slot(self) -> usize {
        self as usize
    }

    pub(crate) fn properties(self) -> &'static Properties {
        &SOURCES[self.slot()]
    }

    pub(crate) fn from_snapshot(source: SnapshotSource) -> Option<Self> {
        SOURCES
            .iter()
            .find(|row| row.snapshot == source)
            .map(|row| row.source)
    }
}
