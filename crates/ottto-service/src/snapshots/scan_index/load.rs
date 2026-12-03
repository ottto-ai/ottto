//! Load the bound native store or inspect an unbound index file.

use crate::snapshots::*;

impl ScanIndex {
    /// `load_for_snapshot_source_with_origin` without the origin.
    #[cfg(test)]
    pub(crate) fn load_for_snapshot_source(path: &Path, source: SnapshotSource) -> Result<Self> {
        Ok(Self::load_for_snapshot_source_with_origin(path, source)?.0)
    }

    /// Load before replay preparation can advance the generation.
    pub(crate) fn load_for_snapshot_source_with_origin(
        path: &Path,
        source: SnapshotSource,
    ) -> Result<(Self, ScanIndexLoadOrigin)> {
        Self::load_source_with_probe(path, source, None)
    }
    pub(crate) fn load_for_snapshot_source_with_custody(
        path: &Path,
        source: SnapshotSource,
        custody: bool,
    ) -> Result<(Self, ScanIndexLoadOrigin)> {
        Self::load_source_with_probe(path, source, Some(custody))
    }
    fn load_source_with_probe(
        path: &Path,
        source: SnapshotSource,
        custody: Option<bool>,
    ) -> Result<(Self, ScanIndexLoadOrigin)> {
        let loaded = Self::load_inner_with_probe(path, Some(source), custody);
        scan_index_health::observe(source, &loaded);
        let (mut index, origin) = loaded?;
        let load_origin = ScanIndexLoadOrigin::from(&origin);
        index.settle_loaded_index(path);
        let first_load_in_process = index.note_first_index_load(path);
        if first_load_in_process {
            if source == SnapshotSource::Codex {
                codex_file_join::rearm_unsettled(&mut index);
            }
            requeue_unindexed_observed(source, &mut index);
        }
        Ok((index, load_origin))
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::load_attributed(path, None)
    }

    /// `source` only names the source kind in containment lines and alarms.
    pub(in crate::snapshots) fn load_attributed(
        path: &Path,
        source: Option<SnapshotSource>,
    ) -> Result<Self> {
        let (mut index, _) = Self::load_inner_with_probe(path, source, None)?;
        index.settle_loaded_index(path);
        index.note_first_index_load(path);
        Ok(index)
    }

    pub(in crate::snapshots) fn clear_retired_file_size_debt(&mut self) {
        if let Some(traversal) = &mut self.traversal {
            traversal.oversized_discovery.clear();
            traversal.counts.oversized_file_count = 0;
        }
    }

    /// The one post-load step of both load entry points. Growth-claim lineage
    /// binds here for every v2-active source, so the two cannot drift apart.
    /// An older build's sampled tag is normalized in memory here; the next
    /// ordinary save writes it.
    fn settle_loaded_index(&mut self, path: &Path) {
        sampled_audit::normalize_marker_storage(self);
        if sampled_audit::growth_active(self) {
            sampled_audit::bind_growth_claims(self, path);
        }
    }

    /// A load with its original freshness classification.
    #[cfg(test)]
    pub(in crate::snapshots) fn load_inner(
        path: &Path,
        source: Option<SnapshotSource>,
    ) -> Result<(Self, LoadOrigin)> {
        Self::load_inner_with_probe(path, source, None)
    }

    fn load_inner_with_probe(
        path: &Path,
        source: Option<SnapshotSource>,
        custody: Option<bool>,
    ) -> Result<(Self, LoadOrigin)> {
        let _lock = CheckpointLock::acquire_with_custody(path, false, custody)?;
        if let Some((mut index, origin)) = state_v2::load_locked(path)? {
            index.finish_decoded_load(source);
            return Ok((index, origin));
        }

        let origin = if path.exists() {
            LoadOrigin::Loaded
        } else {
            LoadOrigin::Missing
        };
        let label = scan_index_source_label(source);
        let mut index = match origin {
            LoadOrigin::Loaded => {
                let file = File::open(path).map_err(|_| {
                    lenient_decode::Error::Refused("storage generation requires repair")
                });
                file.and_then(|file| lenient_decode::read_file(file, "load", label))
                    .map_err(|error| match error {
                        // Detached files have no authority to replace a damaged root.
                        lenient_decode::Error::Syntax(_) | lenient_decode::Error::HoldBudget => {
                            anyhow::Error::new(state_v2::Hold::ForeignBinding).context(error)
                        }
                        _ => anyhow::Error::new(error)
                            .context(format!("parse scan index {}", path.display())),
                    })?
            }
            LoadOrigin::Missing => Self::default(),
        };
        lenient_decode::controls(&index, label)
            .with_context(|| format!("parse scan index {}", path.display()))?;
        index.finish_decoded_load(source);
        index.clear_retired_file_size_debt();
        Ok((index, origin))
    }

    fn finish_decoded_load(&mut self, source: Option<SnapshotSource>) {
        let active_witness = source.map(snapshot_quarantine_witness);
        if self.persistence_available() {
            terminal_contract_retry::rearm(
                &mut self.quarantined_snapshot_fingerprints,
                active_witness.as_ref(),
            );
        }
    }
}
