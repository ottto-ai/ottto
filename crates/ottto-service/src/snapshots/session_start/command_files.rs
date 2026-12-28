//! Opening files that only a command named are left out while no file is there.

use super::{OpeningFileState, SnapshotOpeningFile, SnapshotSessionStart, CODEX_PARTS_METHOD};
use crate::snapshots::SnapshotItem;
use std::path::Path;

/// Local-only: both identities of an entry until the upload policy picks one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpeningFileCandidate {
    pub(crate) row: SnapshotOpeningFile,
    pub(crate) repo_path: Option<String>,
    pub(crate) path_hash: Option<String>,
    pub(crate) ext: Option<String>,
}

crate::heap_layout_bound::fields!(OpeningFileCandidate; row, repo_path, path_hash, ext);

/// Which of `files` are missing: paths from a command with no file or folder
/// there now. A file tool's path and a file the client loaded in one of the
/// `arrived` requests are not looked for. Every Codex path comes from a
/// command. `cwd` is the first folder the transcript names; it can come after
/// the path.
pub(super) fn missing(
    files: &[(String, usize, OpeningFileState)],
    arrived: usize,
    method: &str,
    cwd: Option<&Path>,
) -> Vec<bool> {
    let missing = |(key, _, file): &(String, usize, OpeningFileState)| {
        let from_command = method == CODEX_PARTS_METHOD || file.tool == "Bash";
        from_command && !file.client_loaded[..arrived].contains(&true) && !is_there(key, cwd)
    };
    files.iter().map(missing).collect()
}

/// Whether `key`, a full path or one under a full `cwd`, is a file or folder
/// now. Any error counts as no.
fn is_there(key: &str, cwd: Option<&Path>) -> bool {
    let path = cwd.unwrap_or(Path::new("")).join(key);
    path.is_absolute()
        && std::fs::metadata(path).is_ok_and(|found| found.is_file() || found.is_dir())
}

impl SnapshotSessionStart {
    /// The upload policy's last step for a start, when every row has the names
    /// it is sent with. The bytes it saves are kept, so the size checks after it
    /// decide as if the missing files were still listed.
    pub(crate) fn leave_out_missing_files(&mut self) {
        let missing = std::mem::take(&mut self.files_missing);
        if missing == 0 {
            return;
        }
        let wire_bytes = |start: &Self| serde_json::to_vec(start).map_or(0, |wire| wire.len());
        let (bytes, listed) = (wire_bytes(self), self.opening_files.len());
        self.opening_files.retain(|file| !file.missing);
        let unlisted = missing - (listed - self.opening_files.len()) as u64;
        self.opening_file_overflow = self.opening_file_overflow.map(|count| count - unlisted);
        self.bytes_left_out = bytes - wire_bytes(self);
    }

    /// Whether the list of opening files adds to what the size checks count.
    pub(crate) fn has_opening_files(&self) -> bool {
        !self.opening_files.is_empty() || self.bytes_left_out > 0
    }

    /// Counts every listed file as not listed, for a session too large with them.
    pub(crate) fn leave_out_opening_files(&mut self) {
        let listed = std::mem::take(&mut self.opening_files).len() as u64;
        if listed > 0 {
            *self.opening_file_overflow.get_or_insert(0) += listed;
        }
        self.bytes_left_out = 0;
    }
}

impl SnapshotItem {
    /// What every size check adds to this item's bytes.
    pub(crate) fn bytes_left_out(&self) -> usize {
        let start = self.session_start.as_ref();
        start.map_or(0, |start| start.bytes_left_out)
    }
}
