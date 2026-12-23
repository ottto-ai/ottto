//! Source-specific code: what only one agent's local data needs.

use std::path::PathBuf;
use std::sync::Arc;

use crate::codex_prelude_footprint::CodexPreludeFeed;
use crate::context_footprint::CwdProjection;
use crate::snapshots::{ClaudeTitleMetadata, CodexTitleMetadata, OwnedSourceScan, SnapshotSource};

pub(super) mod claude;
pub(super) mod codex;
pub(super) mod pi;

/// The one source registration: `$s` names the source's marker type inside
/// `$arm`. The marker carries its line rules on every target and, on Unix,
/// its Tail codec. Storage admission still uses the index path and stored
/// binding.
macro_rules! with_codec {
    ($source:expr_2021, $s:ident => $arm:expr_2021) => {
        match $source {
            $crate::snapshots::SnapshotSource::ClaudeCode => {
                type $s = $crate::snapshots::sources::claude::Claude;
                $arm
            }
            $crate::snapshots::SnapshotSource::Codex => {
                type $s = $crate::snapshots::sources::codex::Codex;
                $arm
            }
            $crate::snapshots::SnapshotSource::Pi => {
                type $s = $crate::snapshots::sources::pi::Pi;
                $arm
            }
        }
    };
}
pub(in crate::snapshots) use with_codec;

#[derive(Default)]
pub(super) struct SelectionMetadata {
    pub(super) codex: CodexTitleMetadata,
    pub(super) claude: ClaudeTitleMetadata,
    pub(super) sidecar_restart: bool,
}

impl SnapshotSource {
    pub(crate) fn claude_prepare(self) -> Option<claude::ClaudePrepare> {
        with_codec!(self, S => S::CLAUDE_PREPARE)
    }
}

impl OwnedSourceScan {
    pub(crate) fn attach_prepare_observer(
        self,
        cwds: &Arc<CwdProjection>,
        preludes: &Arc<CodexPreludeFeed>,
        roots: &[PathBuf],
        scope: &crate::snapshot_roots::confirmed::Scope,
    ) -> Self {
        with_codec!(self.source, S => S::attach_observer(self, cwds, preludes, roots,scope))
    }
}
