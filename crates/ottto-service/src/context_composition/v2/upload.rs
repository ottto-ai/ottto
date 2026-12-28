//! What a pass sends through, the receipts it keeps beside each scope, and the
//! server's text rules for file names and repository labels.

use super::super::measure::date_ymd;
use super::aggregate::{date_of, Day};
use super::checkpoint::{read_json, write_json};
use super::file::Source;
use super::scope::scope_file_stem;
use crate::context_footprint::saved_text;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) trait Uploader {
    fn post_windows(&mut self, _body: &[u8]) -> Result<super::window_upload::Reply> {
        anyhow::bail!("session days unavailable")
    }
    fn binding_current(&self, _destination: &str) -> bool {
        true
    }
    /// Read right before each upload: false once the app is paused. What was
    /// not sent stays owed.
    fn source_on(&self) -> bool {
        true
    }
    fn window_hint(&mut self) -> Result<super::window_upload::FetchedHint> {
        Ok(Default::default())
    }
}

/// Names of every day may go.
pub(super) const ALL_DAYS: Day = Day::MIN;

/// Where and how a source uploads in this run.
pub(super) struct UploadTarget<'a> {
    pub(super) uploader: &'a mut dyn Uploader,
    pub(super) machine_id: &'a str,
    /// The first day that may go, when an earlier account's history stays
    /// behind.
    pub(super) start: Option<Day>,
}

/// The session-day receipts of one scope. A build that also sends daily
/// totals needs the other fields to read the file, so they are written back
/// as they were found.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct UploadAck {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) windows: BTreeMap<String, super::window_upload::Receipt>,
    generation: u64,
    state_sha: String,
    posted_at: i64,
    destination: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct AckWrite {
    pub(super) bytes: u64,
    pub(super) frozen_uncompressed: u64,
    pub(super) receipts_uncompressed: u64,
}

impl UploadAck {
    // A lost serialization can be rebuilt under a higher sequence. If
    // reading the file itself fails, leave the whole scope for another pass.
    pub(super) fn load(path: &Path) -> std::io::Result<Option<Self>> {
        match read_json(path) {
            Ok(saved) => Ok(saved),
            Err(()) => {
                let mut file = std::fs::File::open(path)?;
                std::io::copy(&mut file, &mut std::io::sink())?;
                eprintln!("session_days ack_lost=1");
                Ok(None)
            }
        }
    }

    /// Held size, charged against the pass's hand-off bound.
    pub(super) fn accounted_bytes(&self) -> usize {
        let entry = std::mem::size_of::<(String, super::window_upload::Receipt)>();
        self.windows
            .iter()
            .map(|(key, receipt)| entry + key.len() + receipt.heap_bytes())
            .sum::<usize>()
            + self.state_sha.len()
            + self.destination.len()
    }

    pub(super) fn save(&self, path: &Path) -> std::io::Result<AckWrite> {
        if self.windows.is_empty() {
            return Ok(AckWrite {
                bytes: write_json(path, self)?,
                ..Default::default()
            });
        }
        let bytes = super::checkpoint::write_packed(path, self)?;
        Ok(AckWrite {
            bytes,
            frozen_uncompressed: 0,
            receipts_uncompressed: super::checkpoint::json_bytes(&self.windows),
        })
    }
}

/// A receipts file's identity, size and modification time as it was read or
/// written: a copy kept within a pass is used only while the file has them.
pub(super) type AckStamp = ((u64, u64), u64, super::checkpoint::Stamp);

pub(super) fn ack_stamp(path: &Path) -> Option<AckStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((
        super::checkpoint::file_identity(&metadata),
        metadata.len(),
        super::checkpoint::stamp(&metadata),
    ))
}

pub(super) fn ack_path(state_dir: &Path, source: Source, scope_id: &str) -> PathBuf {
    state_dir
        .join("scopes")
        .join(format!("{}.upload.json", scope_file_stem(source, scope_id)))
}

/// Empty for a day that is no date, as an unclear start is.
pub(super) fn ymd(day: Day) -> String {
    date_of(day).map(date_ymd).unwrap_or_default()
}

const MAX_LABEL_CHARS: usize = 255;
const MAX_FILE_NAME_CHARS: usize = 512;

/// A repository label the server accepts: display-safe text, not a git
/// remote, no path separators.
pub(super) fn safe_repository_label(raw: &str) -> Option<String> {
    let text = crate::context_footprint::safe_text(raw, MAX_LABEL_CHARS)?;
    let text = text.trim_end().to_string();
    let lowered = text.to_ascii_lowercase();
    let remote = lowered.contains("://")
        || text.split_once('@').is_some_and(|(user, rest)| {
            !user.is_empty() && !user.contains(' ') && rest.contains(':')
        });
    (!remote && !text.contains('/') && !text.contains('\\')).then_some(text)
}

/// A file name the server accepts: display-safe, relative, no `..` part. It is
/// saved as it is. When it is sent it is checked for the shape of a key and for
/// the names of the owner.
pub(super) fn safe_file_name(raw: &str) -> Option<String> {
    let text = saved_text(raw, MAX_FILE_NAME_CHARS)?;
    let text = text.trim_end().to_string();
    let absolute =
        text.starts_with(['/', '\\', '~']) || text.contains(":/") || text.contains(":\\");
    let parent = text.replace('\\', "/").split('/').any(|part| part == "..");
    (!absolute && !parent).then_some(text)
}

pub(super) fn plain_session_id(id: &str) -> bool {
    id.len() <= 255
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        && !id.contains("..")
}
