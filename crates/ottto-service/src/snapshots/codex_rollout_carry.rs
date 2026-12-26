//! Proven Codex rollout path/encoding changes, before selection or retirement.
//! Logical progress and delivery witnesses move unchanged. Physical inventory
//! is independent: compression never certifies a replacement plaintext inode.
use super::sampled_scan::codex_cursor::OpenStamp;
use super::*;
use crate::local_resource_diagnostics::CodexCompressionUnproven;
use anyhow::{ensure, Context};

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// The plaintext length a compressed rollout's zstd frame header records
/// (`Frame_Content_Size`), from its first bytes only. Codex compresses an
/// unchanged cold rollout and records its length; `None` when the header
/// records none or cannot be read.
pub(crate) fn compressed_content_length(file: &File) -> Option<u64> {
    use std::os::unix::fs::FileExt;
    // ZSTD_FRAMEHEADERSIZE_MAX: the longest frame header.
    let mut header = [0u8; 18];
    let mut filled = 0;
    while filled < header.len() {
        match file.read_at(&mut header[filled..], filled as u64) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    zstd::zstd_safe::get_frame_content_size(&header[..filled])
        .ok()
        .flatten()
}

/// Why a compressed successor may not take its predecessor's head without a
/// read, or `None` when it may. Proof needs the archive to record exactly the
/// plaintext length the head's certificate read, that read to end on a sealed
/// line, and the predecessor to retain no growth; anything else (turns
/// appended after the last read, an archive that records no length, a final
/// line read unterminated) reads the archive as a new file. A metadata-only
/// head or an unreadable certificate keeps the existing path.
fn compression_unproven(
    index: &ScanIndex,
    from: &str,
    head: &state_v2::TailHead,
    archive: &File,
) -> Option<CodexCompressionUnproven> {
    if head.metadata_only {
        return None;
    }
    if index.v2().growth_retention.contains_key(from) {
        return Some(CodexCompressionUnproven::Growth);
    }
    let Some(recorded) = compressed_content_length(archive) else {
        return Some(CodexCompressionUnproven::NoLength);
    };
    let certificate = tail_source::certified_certificate(&head.body).ok()?;
    if certificate.length != recorded {
        Some(CodexCompressionUnproven::Length)
    } else if certificate.sealed_offset != certificate.length {
        Some(CodexCompressionUnproven::Unsealed)
    } else {
        None
    }
}

pub(super) fn physical_matches(head: &state_v2::TailHead, metadata: &fs::Metadata) -> bool {
    // A header refresh must never make newly appended bytes look applied.
    // Its inventory stamp is seeded only at the logical checkpoint or carry;
    // a later ordinary checkpoint can supersede that older physical stamp.
    head.common.inventory.as_ref().is_some_and(|facts| {
        crate::transcript_acquisition::FileStamp::capture(metadata.clone())
            .is_ok_and(|stamp| facts.stamp.matches_acquisition(&stamp))
    }) || tail_source::certified_physical_matches(&head.body, metadata)
}

impl ScanIndex {
    /// One physical equality seam for listing, hints, selection and freshness.
    /// A legacy head uses its existing object certificate; no historical read.
    pub(super) fn codex_physical_matches(
        &self,
        key: &str,
        metadata: &fs::Metadata,
    ) -> Result<Option<(bool, state_v2::TailHead)>> {
        if state_v2::runtime_path(self)?.is_none() {
            return Ok(None);
        }
        let head = state_v2::load_head(
            self,
            key,
            <tail_source::codex::Codex as tail_source::TailSource>::REDUCTION_REVISION,
        )?;
        Ok(head
            .filter(|head| !head.metadata_only)
            .map(|head| (physical_matches(&head, metadata), head)))
    }

    /// Physical equality refines the ordinary decision without replacing its
    /// evidence, exact-body/context or sidecar dependency authority.
    /// `side_moved` is set when the rollout is physically unchanged but its
    /// stored reduction binding differs from the current side facts: true when
    /// the head stored no binding at all, false otherwise.
    pub(super) fn codex_unchanged_decision(
        &self,
        candidate: &mut CandidateFile,
        metadata: &CodexTitleMetadata,
        body_witness_adoption: bool,
        side_moved: &mut Option<bool>,
    ) -> Result<Option<(File, CandidateDecision, Option<CandidateParseReason>)>> {
        let key = local_index_key(&candidate.path);
        let file = open_candidate_beneath_root(candidate)?;
        let stat = file.metadata()?;
        if sources::codex::counting::version::unchanged_legacy(self, &candidate.path) {
            return Ok(Some((file, CandidateDecision::Skip, None)));
        }
        match self.codex_physical_matches(&key, &stat)? {
            Some((true, head)) => {
                let binding = Some(metadata.path_reduction_fingerprint(&candidate.path))
                    .filter(|value| !value.is_empty());
                let stored = tail_source::codex::header_facts(head.revision, &head.body)
                    .map_err(|_| anyhow::anyhow!("codex_carry_certificate"))?
                    .0;
                if stored != binding {
                    *side_moved = Some(stored.is_none());
                    return Ok(None);
                }
            }
            // A read archive keeps no reduction-bearing head: its unchanged,
            // unowed index entry is the physical proof. Anything else reads.
            None if codex_archive_path(&candidate.path)
                && self.listing_unchanged(&candidate.path, &stat) => {}
            _ => return Ok(None),
        }
        let entry = self.files.get(&key).context("codex_carry_progress")?;
        let mut logical = candidate.clone();
        logical.size_bytes = entry.size_bytes;
        logical.modified_unix_seconds = entry.modified_unix_seconds;
        logical.modified_unix_nanos = entry
            .modified_unix_nanos
            .unwrap_or(entry.modified_unix_seconds.saturating_mul(1_000_000_000));
        logical
            .source_file_fingerprint
            .clone_from(&entry.source_file_fingerprint);
        let (decision, reason) =
            self.candidate_decision_with_reason_gated(&logical, body_witness_adoption);
        // A set-aside still uses the ordinary identity/read path before its
        // existing decision-chain override; a physical proof grants no release.
        Ok(
            (decision == CandidateDecision::Skip && !tail_source::load::set_aside(self, &key))
                .then(|| {
                    *candidate = logical;
                    (file, decision, reason)
                }),
        )
    }

    /// `from` is a joined compressed file that `path` would continue: a move
    /// keeps the file's name.
    fn joined_file_of_name(&self, from: &str, path: &Path) -> bool {
        let old = Path::new(from);
        codex_archive_path(old)
            && old.file_name() == path.file_name()
            && self
                .files
                .get(from)
                .is_some_and(|entry| entry.codex_joined_member_set.is_some())
    }

    /// The same file on disk as the accepted one saved under `from`: inode,
    /// birth, size and mtime, on the volume that holds its old folder now (a
    /// saved device number does not survive a reboot). Like the ordinary
    /// unchanged check, it cannot see a rewrite that restores the mtime.
    fn same_accepted_object(
        &self,
        from: &str,
        old_root: &Path,
        head: &state_v2::TailHead,
        metadata: &fs::Metadata,
    ) -> bool {
        use std::os::unix::fs::MetadataExt;
        physical_matches(head, metadata)
            && self.files.get(from).is_some_and(|entry| {
                entry.opened_birth_nanos != 0
                    && entry.same_listing_stamp_as(metadata)
                    && !entry.codex_recovery_is_pending()
                    && codex_index_file_body_accepted(self, from, entry)
            })
            && fs::metadata(old_root).is_ok_and(|root| root.dev() == metadata.dev())
    }

    /// One pass after both discovery routes, before selection and absence.
    /// Only unindexed paths naming an existing owner need a physical probe.
    pub(super) fn prepare_codex_carries(
        &mut self,
        sampling: Option<(
            &sampled_scan::SharedCache,
            Option<&crate::transcript_acquisition::Scope>,
        )>,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let candidates = {
            let Some(walk) = self.traversal.as_ref() else {
                return Default::default();
            };
            let index = &*self;
            let mut predecessors = BTreeMap::<String, Vec<(String, PathBuf)>>::new();
            for (from, entry) in &self.files {
                if let Some(owner) = sources::codex::counting::version::proven_owner(entry) {
                    if let Some(root) = walk.owning_scan_root(Path::new(from)) {
                        predecessors
                            .entry(owner.to_owned())
                            .or_default()
                            .push((from.clone(), root.clone()));
                    }
                }
            }
            walk.codex_rollout_paths
                .iter()
                .filter_map(|key| {
                    let path = Path::new(key);
                    if self.files.contains_key(key)
                        || codex_file_join::shadowed_compressed_path(
                            path,
                            &walk.codex_rollout_paths,
                        )
                    {
                        return None;
                    }
                    let root = walk.owning_scan_root(path)?;
                    let home = &codex_file_join::member_home(root);
                    // A revert file names its rollout after the session, so
                    // only a joined predecessor is looked up by the session.
                    let revert = codex_file_join::filename_owner(path)
                        .filter(|(_, revert)| *revert)
                        .map(|(session, _)| (session, true));
                    let possible = codex_session_id_candidates_from_path(path)
                        .into_iter()
                        .map(|session| (session, false))
                        .chain(revert)
                        .flat_map(|(session, joined_only)| {
                            let owner = codex_protected_owner(&session);
                            predecessors.get(&owner).into_iter().flatten().filter_map(
                                move |(from, old_root)| {
                                    let old = Path::new(from);
                                    ((!joined_only || index.joined_file_of_name(from, path))
                                        && codex_file_join::member_home(old_root) == *home
                                        && (absent(old)
                                            || codex_file_join::shadowed_compressed_path(
                                                old,
                                                &walk.codex_rollout_paths,
                                            )))
                                    .then(|| (from.clone(), old_root.clone(), session.clone()))
                                },
                            )
                        })
                        .collect::<Vec<_>>();
                    if possible.is_empty() {
                        return None;
                    }
                    Some((
                        codex_file_join::header_candidate(
                            root.clone(),
                            path.to_path_buf(),
                            &fs::symlink_metadata(path).ok()?,
                        ),
                        possible,
                    ))
                })
                .collect::<Vec<_>>()
        };
        let Ok(Some(route)) = state_v2::runtime_path(self) else {
            return Default::default();
        };
        let mut deferred = BTreeSet::new();
        let mut held = BTreeSet::new();
        for (candidate, possible) in candidates {
            let owners = possible
                .iter()
                .map(|(_, _, owner)| owner.clone())
                .collect::<BTreeSet<_>>();
            let joined = possible
                .iter()
                .any(|(from, _, _)| self.joined_file_of_name(from, &candidate.path));
            let carried =
                self.carry_codex_rollout_with_cache(&route, &candidate, possible, sampling);
            if joined && !matches!(carried, Ok(true)) {
                tail_source::counters::bump(
                    SnapshotSource::Codex,
                    "codex_joined_session",
                    "move_not_carried",
                );
            }
            if carried.is_err() {
                deferred.insert(local_index_key(&candidate.path));
                // The predecessor's proven owner is the only publication scope
                // this failed carry can constrain. Unknown headers stay wildcard.
                held.extend(owners);
                if let Some(walk) = self.traversal.as_mut() {
                    walk.counts.causes.add(ownership::INVENTORY, 1);
                }
            }
        }
        (deferred, held)
    }

    /// Called once after discovery, before any selection or absence consumer.
    pub(super) fn carry_codex_rollout_with_cache(
        &mut self,
        index_path: &Path,
        candidate: &CandidateFile,
        possible: Vec<(String, PathBuf, String)>,
        sampling: Option<(
            &sampled_scan::SharedCache,
            Option<&crate::transcript_acquisition::Scope>,
        )>,
    ) -> Result<bool> {
        let to = local_index_key(&candidate.path);
        let home = codex_file_join::member_home(&candidate.scan_root);
        // Existing observation custody also fences either retirement path if
        // a carry precondition cannot be proved in this pass.
        if let Some(walk) = self.traversal.as_mut() {
            walk.observed_index_keys
                .extend(possible.iter().map(|(from, _, _)| from.clone()));
        }
        let route = state_v2::runtime_path(self)?.context("codex_carry_route")?;
        ensure!(
            route == index_path && fs::canonicalize(&home)? == home,
            "codex_carry_route"
        );
        let file = open_candidate_beneath_root(candidate)?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "codex_carry_nonregular");
        let stamp = OpenStamp::of(&metadata).content_stamp();
        let revision = <tail_source::codex::Codex as tail_source::TailSource>::REDUCTION_REVISION;
        let mut proven = Vec::new();
        for (from, old_root, owner) in possible {
            let old_path = Path::new(&from);
            let mut compressed_name = old_path.as_os_str().to_os_string();
            compressed_name.push(".zst");
            let compression = old_path.extension().is_some_and(|ext| ext == "jsonl")
                && candidate.path.as_os_str() == compressed_name.as_os_str()
                && old_path.parent() == candidate.path.parent();
            let head = state_v2::load_head(self, &from, revision)?;
            // A compression over an uncertified head stays refused below.
            if compression
                && head.as_ref().is_none_or(|head| {
                    head.metadata_only || tail_source::certified_certificate(&head.body).is_err()
                })
            {
                crate::local_resource_diagnostics::codex_compression_carry_unproven(
                    CodexCompressionUnproven::Uncertified,
                );
            }
            ensure!(!compression || head.is_some(), "codex_carry_certificate");
            let Some(head) = head else {
                continue;
            };
            // Not proven: the archive reads as a new file (a counted Full)
            // and the absent predecessor retires as any vanished rollout.
            if compression {
                if let Some(reason) = compression_unproven(self, &from, &head, &file) {
                    crate::local_resource_diagnostics::codex_compression_carry_unproven(reason);
                    continue;
                }
            }
            // A moved file of a settled fold has no reduction to rebind. Its
            // saved entry moves on proof of the same object, never on a name.
            let fold = head.metadata_only && self.joined_file_of_name(&from, &candidate.path);
            if fold
                && (codex_file_join::settled_fold(self, &from).is_none()
                    || !self.same_accepted_object(&from, &old_root, &head, &metadata))
            {
                continue;
            }
            let job = tail_source::job_for_carry(&head, &metadata, compression);
            // A settled metadata-only head can prove job custody by file
            // identity. Outstanding revisions keep the existing owner hold.
            let contents = match job {
                job if fold
                    || !head.metadata_only
                        && (compression || physical_matches(&head, &metadata)) =>
                {
                    let rebound = if fold {
                        Vec::new()
                    } else {
                        ensure!(
                            tail_source::certified_certificate(&head.body).is_ok(),
                            "codex_carry_certificate"
                        );
                        tail_source::carry_codex_head(
                            index_path,
                            &old_root,
                            old_path,
                            &candidate.scan_root,
                            &candidate.path,
                            &head.body,
                        )?
                    };
                    state_v2::CarryContents::File {
                        head: rebound,
                        inventory: state_v2::InventoryFacts {
                            owner,
                            created_unix_ms: head
                                .common
                                .inventory
                                .as_ref()
                                .and_then(|facts| facts.created_unix_ms),
                            read_bytes: head
                                .common
                                .inventory
                                .as_ref()
                                .map_or(0, |facts| facts.read_bytes),
                            stamp,
                        },
                        job,
                    }
                }
                Some(job)
                    if head.metadata_only
                        && !compression
                        && !head.table.contains_key(&state_v2::Collection::Revisions) =>
                {
                    state_v2::CarryContents::Job(job)
                }
                _ if compression || physical_matches(&head, &metadata) => {
                    // A partial census can revisit the predecessor before its
                    // ordinary retirement, after the job alone moved.
                    if !compression
                        && !self.decode_holds_file(&from)
                        && absent(old_path)
                        && state_v2::load_head(self, &to, revision)?
                            .as_ref()
                            .is_some_and(|head| {
                                tail_source::job_for_carry(head, &metadata, false).is_some()
                            })
                    {
                        if let Some(walk) = self.traversal.as_mut() {
                            walk.observed_index_keys.remove(&from);
                        }
                        continue;
                    }
                    anyhow::bail!("codex_carry_certificate");
                }
                _ => continue,
            };
            ensure!(!self.decode_holds_file(&from), "codex_carry_certificate");
            proven.push((from, contents));
        }
        ensure!(proven.len() <= 1, "codex_carry_ambiguous");
        let Some((from, contents)) = proven.pop() else {
            return Ok(false);
        };
        let old_path = Path::new(&from);
        let job_only = matches!(contents, state_v2::CarryContents::Job(_));
        // Bracket the metadata-only proof, including predecessor absence.
        let reopened = open_candidate_beneath_root(candidate)?;
        ensure!(
            OpenStamp::capture(&reopened)?.content_stamp() == stamp
                && (absent(old_path)
                    || !job_only
                        && codex_file_join::shadowed_compressed_path(
                            old_path,
                            &BTreeSet::from([to.clone()])
                        )),
            "codex_carry_changed"
        );
        ensure!(
            !self.file_snapshot_fingerprints.contains_key(&to)
                && !self.accepted_rebuild_incidence.contains_key(&to)
                && !self.terminal_jsonl_dispositions.contains_key(&to)
                && !self.v2().growth_retention.contains_key(&to)
                && !self.confirmed_empty_files.contains(&to),
            "codex_carry_destination_custody"
        );
        if let Some((cache, _)) = sampling {
            // A live job must finish or fail its ordinary path revalidation
            // before this pass can rehome its committed checkpoint.
            ensure!(
                !cache.cursor_job_owns(&from) && !cache.cursor_job_owns(&to),
                "codex_carry_active_job"
            );
        }
        state_v2::carry_tail(
            self,
            &to,
            state_v2::PathCarry {
                from: from.clone(),
                scan_root: candidate.scan_root.clone(),
                contents,
            },
        )?;
        if job_only {
            if let Some(walk) = self.traversal.as_mut() {
                walk.observed_index_keys.remove(&from);
            }
        }
        if let Some((cache, namespace)) = sampling {
            for key in [from.as_str(), to.as_str()] {
                cache.refresh_header(key.to_owned(), None);
                if let Some(namespace) = namespace {
                    cache.memo_forget(&sampled_scan::codex_cursor::memo_key(namespace, key));
                }
            }
        }
        Ok(true)
    }
}

/// Codex's archive of `plain`: one zstd frame that records the plaintext
/// length, as the provider writes it (`set_pledged_src_size`).
#[cfg(test)]
pub(in crate::snapshots) fn codex_archive_bytes(plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    encoder
        .set_pledged_src_size(Some(plain.len() as u64))
        .unwrap();
    encoder.write_all(plain).unwrap();
    encoder.finish().unwrap()
}
