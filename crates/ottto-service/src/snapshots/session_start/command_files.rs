//! Which opening files are listed when a session's item is built.

use super::{OpeningFileState, CODEX_PARTS_METHOD};
use std::path::Path;

/// A path from a command is listed while a file or folder is there. A file
/// tool's path and a file the client loaded in one of the `arrived` requests
/// are not looked for. Every Codex path comes from a command. `cwd` is the
/// first folder the transcript names; it can come after the path.
pub(super) fn is_listed(
    key: &str,
    file: &OpeningFileState,
    arrived: usize,
    method: &str,
    cwd: Option<&Path>,
) -> bool {
    let from_command = method == CODEX_PARTS_METHOD || file.tool == "Bash";
    !from_command || file.client_loaded[..arrived].contains(&true) || is_there(key, cwd)
}

/// Whether `key`, a full path or one under a full `cwd`, is a file or folder
/// now. Any error counts as no.
fn is_there(key: &str, cwd: Option<&Path>) -> bool {
    let path = cwd.unwrap_or(Path::new("")).join(key);
    path.is_absolute()
        && std::fs::metadata(path).is_ok_and(|found| found.is_file() || found.is_dir())
}
