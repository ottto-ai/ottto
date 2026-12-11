//! Source-specific code: what only one agent's local data needs.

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
