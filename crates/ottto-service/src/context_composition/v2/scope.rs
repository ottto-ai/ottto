//! Repository scopes and their state.
//!
//! A scope is a repository (its shared git folder) or, outside git, one
//! folder. Its upload key (`workspace_hash`) is the hash of the main
//! checkout folder, saved the first time the scope is seen and never
//! recomputed, so worktrees coming and going never change it. Each file is
//! pinned to the scope it was first read in, even after its folder is gone.

use super::aggregate::{stable_hash, Day};
use super::aggregate::{Aggregate, AggregateRef, StoredAggregate};
use super::checkpoint::{
    create_dir_durable, read_json, read_shard, sync_dir, write_json, write_packed,
    write_packed_sized, Checkpoint,
};
use super::file::Source;
use super::upload::{ack_stamp, AckStamp, UploadAck};
use super::STATE_SCHEMA;
use crate::context_footprint::{
    repository_main_checkout, resolve_repository_identity, sha256_hex, workspace_label,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Identity fields uploaded with the scope (labels resolved with consent
/// and sent only while it holds).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SavedIdentity {
    pub(super) repository_hash: Option<String>,
    pub(super) repository_label: Option<String>,
    pub(super) repository_label_source: Option<String>,
    pub(super) repository_identity_source: Option<String>,
    pub(super) workspace_kind: Option<String>,
    pub(super) workspace_label: Option<String>,
}

/// A scope as first seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ScopeInfo {
    pub(super) workspace_hash: String,
    /// Local only (labels and repo-relative file names); never uploaded.
    pub(super) workspace_path: String,
    pub(super) identity: SavedIdentity,
    /// The repository's shared git folder (local only): its linked
    /// worktrees are mapped to this scope while they exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) common_dir: Option<String>,
}

pub(super) trait ScopeResolver {
    /// The scope id and first-sight info of a transcript folder; `None`
    /// when the folder cannot be resolved now.
    fn resolve(&mut self, cwd: &Path) -> Option<(String, ScopeInfo)>;
}

/// Resolves scopes with git, as the footprint collector does.
pub(super) struct GitScopeResolver;

impl ScopeResolver for GitScopeResolver {
    fn resolve(&mut self, cwd: &Path) -> Option<(String, ScopeInfo)> {
        let identity = resolve_repository_identity(cwd, true);
        let Some(repository_hash) = identity.repository_hash.clone() else {
            let text = cwd.to_string_lossy();
            let scope = sha256_hex(&[text.as_ref()]);
            return Some((
                scope.clone(),
                ScopeInfo {
                    workspace_hash: scope,
                    workspace_path: text.into_owned(),
                    identity: SavedIdentity {
                        repository_hash: None,
                        repository_label: identity.repository_label,
                        repository_label_source: identity.repository_label_source,
                        repository_identity_source: None,
                        workspace_kind: identity.workspace_kind,
                        workspace_label: workspace_label(cwd),
                    },
                    common_dir: None,
                },
            ));
        };
        // The main checkout, when it still exists and is the same
        // repository; else the folder itself.
        let main = repository_main_checkout(cwd)
            .filter(|main| main.is_dir())
            .map(|main| {
                let main_identity = resolve_repository_identity(&main, true);
                (main, main_identity)
            })
            .filter(|(_, main_identity)| {
                main_identity.repository_hash.as_deref() == Some(repository_hash.as_str())
            });
        // The usual layout keeps the shared git folder in the main checkout.
        let common_dir = main
            .as_ref()
            .map(|(main, _)| main.join(".git"))
            .filter(|dir| dir.is_dir())
            .map(|dir| dir.to_string_lossy().into_owned());
        let (path, identity) = main.unwrap_or_else(|| (cwd.to_path_buf(), identity));
        let text = path.to_string_lossy().into_owned();
        Some((
            repository_hash,
            ScopeInfo {
                workspace_hash: sha256_hex(&[text.as_str()]),
                identity: SavedIdentity {
                    workspace_label: identity
                        .repository_label
                        .clone()
                        .or_else(|| workspace_label(&path)),
                    repository_hash: identity.repository_hash,
                    repository_label: identity.repository_label,
                    repository_label_source: identity.repository_label_source,
                    repository_identity_source: identity.repository_identity_source,
                    workspace_kind: identity.workspace_kind,
                },
                workspace_path: text,
                common_dir,
            },
        ))
    }
}

/// Immutable generation files keep the previous manifest valid until commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ShardRef {
    pub(super) generation: u64,
    sha: String,
}

pub(super) const SHARDS: u16 = 256;
pub(super) fn shard_id(key: &str) -> u16 {
    (stable_hash(key.as_bytes()) % u64::from(SHARDS)) as u16
}

#[derive(Debug, Serialize, Deserialize)]
struct Shard {
    schema: u32,
    generation: u64,
    files: BTreeMap<String, Checkpoint>,
}

/// A compact membership multiset. One row per transcript/name at its last
/// access day. Duplicate sessions are collapsed only when building top rows.
pub(super) type FileSession = (u32, u64, Day);

/// One scope's state on disk. A manifest without totals (the unsharded
/// layout of builds before the first public release) is bad state: set
/// aside and resumed forward-only, never migrated.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct StoredScope {
    schema: u32,
    agent: String,
    scope_id: String,
    info: ScopeInfo,
    generation: u64,
    #[serde(default)]
    shards: BTreeMap<u16, ShardRef>,
    totals: ShardRef,
    #[serde(default)]
    history_reset_at: Option<Day>,
}

/// The same layout, borrowed for writing.
#[derive(Serialize)]
struct StoredScopeRef<'a> {
    schema: u32,
    agent: &'a str,
    scope_id: &'a str,
    info: &'a ScopeInfo,
    generation: u64,
    shards: &'a BTreeMap<u16, ShardRef>,
    totals: ShardRef,
    history_reset_at: Option<Day>,
}

#[derive(Deserialize)]
struct StoredTotals {
    aggregate: StoredAggregate,
    file_sessions: Vec<FileSession>,
}

/// One scope's state in memory.
#[derive(Debug)]
pub(super) struct Scope {
    pub(super) scope_id: String,
    pub(super) info: ScopeInfo,
    /// Bumped by each commit that changed totals.
    pub(super) generation: u64,
    pub(super) files: BTreeMap<String, Checkpoint>,
    pub(super) agg: Aggregate,
    pub(super) shards: BTreeMap<u16, ShardRef>,
    pub(super) file_sessions: Vec<FileSession>,
    /// Shards whose file was checked against its reference in this run.
    verified: BTreeSet<u16>,
    /// Date from which local history resumes after a forward-only reset.
    pub(super) history_reset_at: Option<Day>,
}

/// The files one committed generation references: its totals and shards.
#[derive(Debug, Clone, Default)]
pub(super) struct Refs {
    totals: Option<u64>,
    shards: BTreeMap<u16, u64>,
}

impl Scope {
    /// Bytes held in memory, approximately: totals and checkpoints.
    pub(super) fn accounted_bytes(&self) -> usize {
        self.agg.accounted_bytes()
            + self.file_sessions.capacity() * std::mem::size_of::<FileSession>()
            + self.shards.len() * 128
            + self
                .files
                .iter()
                .map(|(key, checkpoint)| key.len() + checkpoint.accounted_bytes())
                .sum::<usize>()
    }

    pub(super) fn new(scope_id: &str, info: ScopeInfo) -> Self {
        Self {
            scope_id: scope_id.to_string(),
            info,
            generation: 0,
            files: BTreeMap::new(),
            agg: Aggregate::default(),
            shards: BTreeMap::new(),
            file_sessions: Vec::new(),
            verified: BTreeSet::new(),
            history_reset_at: None,
        }
    }

    /// The files this state references (kept by the next commit's cleanup).
    pub(super) fn refs(&self) -> Refs {
        Refs {
            totals: Some(self.generation),
            shards: self
                .shards
                .iter()
                .map(|(id, reference)| (*id, reference.generation))
                .collect(),
        }
    }
}

/// Linked worktrees are capped per repository, so a runaway folder never
/// grows the pins.
const MAX_WORKTREES: usize = 4096;

/// The linked worktrees a shared git folder knows, read from its
/// `worktrees/*/gitdir` files (no git process).
pub(super) fn linked_worktrees(common_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(common_dir.join("worktrees")) else {
        return Vec::new();
    };
    let mut worktrees = Vec::new();
    for entry in entries.flatten().take(MAX_WORKTREES) {
        let mut text = String::new();
        let read = std::fs::File::open(entry.path().join("gitdir")).and_then(|file| {
            std::io::Read::read_to_string(&mut std::io::Read::take(file, 4096), &mut text)
        });
        if read.is_err() {
            continue;
        }
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let gitdir = Path::new(text);
        let gitdir = if gitdir.is_absolute() {
            gitdir.to_path_buf()
        } else {
            lexical_join(&entry.path(), gitdir)
        };
        if let Some(worktree) = gitdir.parent() {
            worktrees.push(worktree.to_path_buf());
        }
    }
    worktrees
}

/// `base` joined with a relative `path`, with `.` and `..` resolved by name.
fn lexical_join(base: &Path, path: &Path) -> PathBuf {
    let mut out = base.to_path_buf();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// A folder that no longer exists, written with its nearest existing parent
/// resolved (symbolic links followed), the way git records worktree paths.
/// `None` when that changes nothing.
pub(super) fn resolved_missing(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut current = path;
    loop {
        if let Ok(resolved) = current.canonicalize() {
            let mut out = resolved;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return (out != path).then_some(out);
        }
        rest.push(current.file_name()?.to_os_string());
        current = current.parent()?;
    }
}

pub(super) fn scope_file_stem(source: Source, scope_id: &str) -> String {
    format!("{}-{scope_id}", source.label())
}

pub(super) fn scope_path(state_dir: &Path, source: Source, scope_id: &str) -> PathBuf {
    state_dir
        .join("scopes")
        .join(format!("{}.json", scope_file_stem(source, scope_id)))
}

/// Load only the current committed generation. Bad state is never replayed.
pub(super) fn load_scope(path: &Path, source: Source, scope_id: &str) -> Result<Option<Scope>, ()> {
    load_manifest(path, source, scope_id, true)
}

pub(super) fn load_manifest(
    path: &Path,
    source: Source,
    scope_id: &str,
    with_totals: bool,
) -> Result<Option<Scope>, ()> {
    let Some(stored) = read_json::<StoredScope>(path)? else {
        return Ok(None);
    };
    if stored.schema != STATE_SCHEMA
        || stored.agent != source.label()
        || stored.scope_id != scope_id
    {
        return Err(());
    }
    if !with_totals {
        let mut scope = Scope::new(scope_id, stored.info);
        scope.generation = stored.generation;
        scope.shards = stored.shards;
        return Ok(Some(scope));
    }
    let reference = stored.totals;
    let file = path.with_extension(format!("totals.{}.zst", reference.generation));
    if file_sha(&file).map_err(|_| ())? != reference.sha {
        return Err(());
    }
    let totals: StoredTotals = read_json(&file)?.ok_or(())?;
    Ok(Some(Scope {
        scope_id: stored.scope_id,
        info: stored.info,
        generation: stored.generation,
        files: BTreeMap::new(),
        agg: totals.aggregate.into_aggregate(),
        shards: stored.shards,
        file_sessions: totals.file_sessions,
        verified: BTreeSet::new(),
        history_reset_at: stored.history_reset_at,
    }))
}

/// Read a just-written manifest back and check the totals and the shards it
/// wrote against their hashes before removing unreferenced generation files.
pub(super) fn verify_commit(path: &Path, source: Source, scope: &Scope) -> bool {
    let Ok(Some(stored)) = read_json::<StoredScope>(path) else {
        return false;
    };
    if stored.schema != STATE_SCHEMA
        || stored.agent != source.label()
        || stored.scope_id != scope.scope_id
        || stored.generation != scope.generation
    {
        return false;
    }
    let totals = stored.totals;
    let file = path.with_extension(format!("totals.{}.zst", totals.generation));
    if totals.generation != scope.generation || file_sha(&file).ok() != Some(totals.sha) {
        return false;
    }
    stored.shards.iter().all(|(id, reference)| {
        reference.generation != scope.generation
            || file_sha(&shard_path(path, *id, reference.generation)).ok()
                == Some(reference.sha.clone())
    })
}

/// Credit each atomic save before any later verification can fail.
pub(super) fn save_scope(
    path: &Path,
    source: Source,
    scope: &Scope,
    state_bytes: &mut u64,
) -> std::io::Result<()> {
    #[derive(Serialize)]
    struct Totals<'a> {
        aggregate: AggregateRef<'a>,
        file_sessions: &'a [FileSession],
    }
    let file = path.with_extension(format!("totals.{}.zst", scope.generation));
    *state_bytes += write_packed(
        &file,
        &Totals {
            aggregate: AggregateRef {
                agg: &scope.agg,
                generations: true,
            },
            file_sessions: &scope.file_sessions,
        },
    )?;
    let sha = file_sha(&file)?;
    let manifest = StoredScopeRef {
        schema: STATE_SCHEMA,
        agent: source.label(),
        scope_id: &scope.scope_id,
        info: &scope.info,
        generation: scope.generation,
        shards: &scope.shards,
        history_reset_at: scope.history_reset_at,
        totals: ShardRef {
            generation: scope.generation,
            sha,
        },
    };
    *state_bytes += write_json(path, &manifest)?;
    Ok(())
}

fn shard_path(path: &Path, id: u16, generation: u64) -> PathBuf {
    path.with_extension(format!("s{id:03}.{generation}.zst"))
}

#[cfg(test)]
thread_local! {
    pub(super) static DAMAGE_REPLACEMENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) type HandedShard = (u16, ShardRef, BTreeMap<String, Checkpoint>);

/// Decoded shards a pass's commit saved, kept for the same pass's send so
/// it need not read them back. Dropped with the pass; past the bound the
/// send reads the file as before.
#[derive(Default)]
pub(super) struct Handed {
    shards: BTreeMap<(String, u16), (ShardRef, BTreeMap<String, Checkpoint>)>,
    /// Receipts as read or written this pass, with the file's stamp then and
    /// the bytes charged for them.
    acks: BTreeMap<String, (AckStamp, UploadAck, usize)>,
    bytes: usize,
}

const HANDED_BYTES: usize = 16 << 20;

impl Handed {
    /// Reserve room for one saved shard; false past the bound. Charged at
    /// its structure estimate plus its JSON length, which holds every string
    /// it carries.
    pub(super) fn reserve(&mut self, files: &BTreeMap<String, Checkpoint>, json: u64) -> bool {
        let bytes = files
            .iter()
            .map(|(key, cp)| key.len() + cp.accounted_bytes())
            .sum::<usize>()
            .saturating_add(usize::try_from(json).unwrap_or(usize::MAX));
        let fits = self.bytes + bytes <= HANDED_BYTES;
        if fits {
            self.bytes += bytes;
        }
        fits
    }

    /// Called once the scope is published: only committed shards are kept.
    /// Each reference is the one saved with the files; a later rewrite of
    /// that shard no longer matches it.
    pub(super) fn keep(&mut self, scope_id: &str, saved: Vec<HandedShard>) {
        for (id, reference, files) in saved {
            self.shards
                .insert((scope_id.to_owned(), id), (reference, files));
        }
    }

    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Keep a scope's receipts for the pass's next step, as its file holds
    /// them; past the bound that step reads the file as before.
    pub(super) fn keep_ack(&mut self, scope_id: &str, stamp: AckStamp, ack: UploadAck) {
        let bytes = ack.accounted_bytes();
        if self.bytes + bytes > HANDED_BYTES {
            return;
        }
        self.bytes += bytes;
        let kept = (stamp, ack, bytes);
        if let Some((_, _, old)) = self.acks.insert(scope_id.to_owned(), kept) {
            self.bytes -= old;
        }
    }

    /// The kept receipts, only while their file still has the same stamp.
    pub(super) fn take_ack(
        &mut self,
        scope_id: &str,
        file: &Path,
    ) -> Option<(UploadAck, AckStamp)> {
        let (stamp, ack, bytes) = self.acks.remove(scope_id)?;
        self.bytes -= bytes;
        (ack_stamp(file) == Some(stamp)).then_some((ack, stamp))
    }
}

impl Scope {
    /// `load_shard`, from the commit's copy while the manifest still names
    /// the same file and that file still has its hash, as a reload checks.
    pub(super) fn load_handed(
        &mut self,
        path: &Path,
        id: u16,
        handed: &mut Handed,
    ) -> Result<bool, ()> {
        if let Some((reference, files)) = handed.shards.remove(&(self.scope_id.clone(), id))
            && self.shards.get(&id) == Some(&reference)
            && file_sha(&shard_path(path, id, reference.generation)).ok() == Some(reference.sha)
        {
            self.files = files;
            return Ok(true);
        }
        self.load_shard(path, id).map(|()| false)
    }

    /// Only the shard selected by changed bytes is read.
    pub(super) fn load_shard(&mut self, path: &Path, id: u16) -> Result<(), ()> {
        if let Some(reference) = self.shards.get(&id) {
            let file = shard_path(path, id, reference.generation);
            if !self.verified.contains(&id) && file_sha(&file).map_err(|_| ())? != reference.sha {
                return Err(());
            }
            let shard: Shard = read_shard(&file)?.ok_or(())?;
            if shard.schema != STATE_SCHEMA
                || shard.generation != reference.generation
                || shard.files.keys().any(|key| shard_id(key) != id)
            {
                return Err(());
            }
            self.files = shard.files;
        }
        Ok(())
    }

    pub(super) fn save_shard(
        &mut self,
        path: &Path,
        id: u16,
        generation: u64,
        record: impl FnOnce(u64, u64),
    ) -> std::io::Result<u64> {
        let file = shard_path(path, id, generation);
        #[derive(Serialize)]
        struct ShardRef<'a> {
            schema: u32,
            generation: u64,
            files: &'a BTreeMap<String, Checkpoint>,
        }
        let (bytes, json) = write_packed_sized(
            &file,
            &ShardRef {
                schema: STATE_SCHEMA,
                generation,
                files: &self.files,
            },
        )?;
        let counts = self
            .files
            .values()
            .map(|cp| &cp.parse.counts)
            .filter(|records| !records.is_empty())
            .map(super::checkpoint::json_bytes)
            .sum();
        record(bytes, counts);
        let sha = file_sha(&file)?;
        self.verified.remove(&id);
        self.shards.insert(id, self::ShardRef { generation, sha });
        Ok(json)
    }

    /// Called under the worker lease before staging the first replacement.
    /// Only canonical shards newer than every manifest reference can be
    /// abandoned writes. Keep totals and older generations until verification.
    pub(super) fn replacement_generation(
        &self,
        path: &Path,
        replacement: &mut Option<u64>,
    ) -> Result<u64, ()> {
        if let Some(generation) = *replacement {
            return Ok(generation);
        }
        let dir = path.parent().ok_or(())?;
        let stem = path.file_stem().and_then(|s| s.to_str()).ok_or(())?;
        let published = self
            .shards
            .values()
            .map(|r| r.generation)
            .fold(self.generation, u64::max);
        let mut highest = published;
        for (file, id, generation) in generation_files(dir, stem) {
            highest = highest.max(generation);
            if generation > published
                && let Some(id) = id
                && self.shards.contains_key(&id)
                && file == shard_path(path, id, generation)
            {
                std::fs::remove_file(file).map_err(|_| ())?;
            }
        }
        let generation = highest.checked_add(1).ok_or(())?;
        *replacement = Some(generation);
        Ok(generation)
    }

    /// Only session-day state changed. Keep the composition generation,
    /// pins and totals untouched. The worker holds its exclusive scan lease.
    pub(super) fn publish_replacements(
        &mut self,
        path: &Path,
        source: Source,
        generation: u64,
        state_bytes: &mut u64,
    ) -> Result<(), ()> {
        let mut manifest = read_json::<StoredScope>(path)?.ok_or(())?;
        if manifest.schema != STATE_SCHEMA
            || manifest.agent != source.label()
            || manifest.scope_id != self.scope_id
            || manifest.generation != self.generation
        {
            return Err(());
        }
        let changed = self
            .shards
            .iter()
            .filter_map(|(&id, r)| (r.generation == generation).then_some(id))
            .collect::<Vec<_>>();
        #[cfg(test)]
        if DAMAGE_REPLACEMENT.take() {
            std::fs::write(shard_path(path, changed[0], generation), b"damaged").unwrap();
        }
        let verified = self.verify_shards(path, changed.iter().copied()).is_empty();
        manifest.shards = self.shards.clone();
        let written = verified.then(|| write_json(path, &manifest));
        let Some(Ok(bytes)) = written else {
            // The write can fail after rename. Under the worker lease, discard
            // only a generation still newer than every saved shard.
            if let Ok(Some(saved)) = load_manifest(path, source, &self.scope_id, false)
                && saved.generation < generation
                && saved.shards.values().all(|r| r.generation < generation)
            {
                for id in changed {
                    let _ = std::fs::remove_file(shard_path(path, id, generation));
                }
            }
            return Err(());
        };
        *state_bytes += bytes;
        let saved = read_json::<StoredScope>(path)?.ok_or(())?;
        if saved.shards != self.shards
            || saved.totals != manifest.totals
            || saved.schema != STATE_SCHEMA
            || saved.agent != source.label()
            || saved.scope_id != self.scope_id
            || saved.generation != self.generation
        {
            return Err(());
        }
        self.clean_shards(path);
        Ok(())
    }

    /// Check the referenced files of these shards (missing, partial or a
    /// different hash) before anything is read; returns the damaged ones.
    pub(super) fn verify_shards(
        &mut self,
        path: &Path,
        ids: impl IntoIterator<Item = u16>,
    ) -> BTreeSet<u16> {
        let mut damaged = BTreeSet::new();
        let ids: BTreeSet<u16> = ids.into_iter().collect();
        for id in ids {
            if self.verified.contains(&id) {
                continue;
            }
            let Some(reference) = self.shards.get(&id) else {
                continue;
            };
            if file_sha(&shard_path(path, id, reference.generation)).ok()
                == Some(reference.sha.clone())
            {
                self.verified.insert(id);
            } else {
                damaged.insert(id);
            }
        }
        damaged
    }

    /// Recovery and test inspection only. A normal run never hydrates all
    /// checkpoints; it holds one changed shard at a time.
    pub(super) fn load_all_shards(&mut self, path: &Path) -> Result<(), ()> {
        let mut all = std::mem::take(&mut self.files);
        for id in self.shards.keys().copied().collect::<Vec<_>>() {
            self.load_shard(path, id)?;
            all.append(&mut self.files);
        }
        self.files = all;
        Ok(())
    }

    /// Keep only files referenced by the current verified manifest.
    pub(super) fn clean_shards(&self, path: &Path) {
        let Some(dir) = path.parent() else { return };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            return;
        };
        let current = self.refs();
        let _ = std::fs::remove_file(path.with_extension("prev.json"));
        let kept = |refs: &Refs, id: Option<u16>, generation: u64| match id {
            None => refs.totals == Some(generation),
            Some(id) => refs.shards.get(&id) == Some(&generation),
        };
        for (file, id, generation) in generation_files(dir, stem) {
            if !kept(&current, id, generation) {
                let _ = std::fs::remove_file(file);
            }
        }
    }
}

/// Totals (`None`) and shard files of a scope, with their generations.
fn generation_files(dir: &Path, stem: &str) -> Vec<(PathBuf, Option<u16>, u64)> {
    let prefix = format!("{stem}.s");
    let totals = format!("{stem}.totals.");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(rest) = name.strip_prefix(&totals) {
            if let Some(generation) = rest
                .strip_suffix(".zst")
                .and_then(|n| n.parse::<u64>().ok())
            {
                out.push((entry.path(), None, generation));
            }
            continue;
        }
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let mut parts = rest.split('.');
        let (Some(id), Some(generation), Some("zst"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let (Ok(id), Ok(generation)) = (id.parse::<u16>(), generation.parse::<u64>()) {
            out.push((entry.path(), Some(id), generation));
        }
    }
    out
}

/// Avoid reusing names from a write interrupted before its manifest commit.
pub(super) fn highest_generation(path: &Path) -> u64 {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem().and_then(|s| s.to_str())) else {
        return 0;
    };
    generation_files(dir, stem)
        .into_iter()
        .map(|(_, _, generation)| generation)
        .max()
        .unwrap_or(0)
}

/// Every state file of one scope (manifests, totals, shards, upload ack).
pub(super) fn scope_files(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem().and_then(|s| s.to_str())) else {
        return Vec::new();
    };
    let prefix = format!("{stem}.");
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .map(|entry| entry.path())
        .collect()
}

/// Move state files that cannot be used out of the way, under
/// `quarantine/<label>`, for inspection. Nothing reads them again.
pub(super) fn set_aside(state_dir: &Path, label: &str, files: &[PathBuf]) -> std::io::Result<()> {
    let target = state_dir.join("quarantine").join(label);
    create_dir_durable(&target)?;
    let mut sources = BTreeSet::new();
    for file in files {
        let Some(name) = file.file_name() else {
            continue;
        };
        match std::fs::rename(file, target.join(name)) {
            Ok(()) => {
                if let Some(dir) = file.parent() {
                    sources.insert(dir.to_path_buf());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    sync_dir(&target)?;
    for dir in sources {
        sync_dir(&dir)?;
    }
    Ok(())
}

fn file_sha(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    #[cfg(test)]
    super::checkpoint::record_read(file.metadata()?.len());
    let mut digest = Sha256::new();
    let mut buf = [0; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

pub(super) fn checkpoint_members(checkpoint: &Checkpoint) -> Vec<FileSession> {
    use super::checkpoint::name_hash;
    let Some(session) = checkpoint.contribution.session() else {
        return Vec::new();
    };
    let session = session.split(" (subagent:").next().unwrap_or(session);
    let session = session.split("_agent-").next().unwrap_or(session);
    let session = stable_hash(session.as_bytes());
    let mut names = BTreeMap::new();
    for (hash, day) in checkpoint.cold.iter().flat_map(|c| c.files()).chain(
        checkpoint
            .contribution
            .file_days()
            .map(|(day, name)| (name_hash(name), day)),
    ) {
        let latest = names.entry(hash).or_insert(day);
        *latest = (*latest).max(day);
    }
    names
        .into_iter()
        .map(|(name, day)| (name, session, day))
        .collect()
}

/// Multiset subtraction/addition, once per scope, without loading unchanged shards.
pub(super) fn update_members(
    rows: &mut Vec<FileSession>,
    mut remove: Vec<FileSession>,
    add: Vec<FileSession>,
    floor: Day,
) {
    rows.sort_unstable();
    remove.sort_unstable();
    let mut remove = remove.into_iter().peekable();
    rows.retain(|row| {
        while remove.peek().is_some_and(|old| old < row) {
            remove.next();
        }
        if remove.peek() == Some(row) {
            remove.next();
            false
        } else {
            row.2 >= floor
        }
    });
    rows.extend(add.into_iter().filter(|row| row.2 >= floor));
    rows.sort_unstable();
}
