//! Route binding and read-only inspection of legacy and sharded input.
use super::*;

pub(super) fn scan_index_storage_binding(path: &Path) -> Option<scan_index_persistence::Binding> {
    use scan_index_persistence::{Binding, Source};
    #[cfg(test)]
    if let Some(binding) = e2_pipeline_scan_fixture::fixture_binding(path) {
        return Some(binding);
    }
    let namespace = path.parent()?.file_name()?.to_str()?;
    if namespace.len() != 64 || !namespace.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let source = if name.starts_with("claude_code-") {
        Source::Claude
    } else if name.starts_with("codex") {
        Source::Codex
    } else if name.starts_with("pi-") {
        Source::Pi
    } else {
        return None;
    };
    Some(Binding {
        source,
        namespace_hash: namespace.into(),
    })
}
/// Administrative metadata inspection: no daemon recovery or filesystem writes.
pub(super) fn read_scan_index_representation_read_only(
    path: &Path,
    stage: &str,
    source: &'static str,
) -> Result<ScanIndex> {
    let Some(binding) = scan_index_storage_binding(path) else {
        return lenient_decode::read_file(File::open(path)?, stage, source).map_err(Into::into);
    };
    let store =
        scan_index_persistence::LockedStore::new(path, binding.clone(), lenient_decode::FIELDS)?;
    let opened =
        store.open_read_only_with_map_validator(&mut lenient_decode::validate_persistence_map)?;
    let (mut index, mut root) = match opened {
        scan_index_persistence::Opened::Missing(root) => {
            debug_assert!(root.generation().is_none());
            return Err(anyhow::anyhow!("scan_index_root_disappeared"));
        }
        scan_index_persistence::Opened::Legacy(file, root) => {
            (lenient_decode::read_file(file, stage, source)?, root)
        }
        scan_index_persistence::Opened::Partial(partial, root) => (
            lenient_decode::read_partial_persistence(partial, stage, source)?,
            root,
        ),
        scan_index_persistence::Opened::Sharded(reader, root) => {
            let index = lenient_decode::read(BufReader::new(reader), stage, source)
                .map_err(|error| storage_decode_error(error.into()))?;
            (index, root)
        }
    };
    // Cross-field held scopes can freeze a map after its isolated validation.
    // Keep the raw debt, withhold the WHOLE map, and count semantic unavailability.
    let fields = [
        scan_index_persistence::Field::AccountPending,
        scan_index_persistence::Field::UsagePending,
        scan_index_persistence::Field::RequestCensus,
    ];
    let mut semantic_stats = [[0; 6]; 3];
    for (i, field) in fields.into_iter().enumerate() {
        if !root.is_legacy()
            && index.persistence_unavailable[i].is_none()
            && index.decode_holds.contains_field(field.name())
        {
            index.persistence_unavailable[i] = Some(scan_index_persistence::MapUnavailable {
                map: field,
                cause: scan_index_persistence::UnavailableCause::Decode,
            });
            semantic_stats[i][scan_index_persistence::UnavailableCause::Decode as usize] = 1;
        }
    }
    if semantic_stats.iter().flatten().any(|n| *n != 0) {
        crate::local_resource_diagnostics::scan_index_storage(source, semantic_stats);
    }
    if !index.persistence_available() {
        root = root.unavailable();
    }
    // Root/binding, controls, claims and shared raw custody use one bounded
    // preflight BEFORE the additional baseline allocation. Never charge files.
    let mut budget = crate::source_rotation::PARKED_BUDGET;
    let fixed = root
        .retained_bytes()
        .and_then(|n| n.checked_add(binding.namespace_hash.capacity()))
        .and_then(|n| n.checked_add(std::mem::size_of_val(&index.persistence_root)))
        .and_then(|n| n.checked_add(std::mem::size_of_val(&index.persistence_unavailable)))
        .ok_or_else(|| anyhow::anyhow!("scan_index_storage_admission"))?;
    budget = budget
        .checked_sub(fixed)
        .ok_or_else(|| anyhow::anyhow!("scan_index_storage_admission"))?;
    index.persistence_controls = Some(lenient_decode::persistence_controls(&index, budget)?);
    index.persistence_root = Some((binding, root));
    Ok(index)
}

pub(super) fn storage_decode_error(error: anyhow::Error) -> anyhow::Error {
    if matches!(
        error.downcast_ref::<lenient_decode::Error>(),
        Some(lenient_decode::Error::Refused(
            "schema_version" | "accepted-ledger version" | lenient_decode::OLDER_LEDGER_REFUSAL
        ))
    ) {
        return error;
    }
    lenient_decode::Error::Refused("storage generation requires repair").into()
}
impl crate::heap_layout_bound::HeapLayoutBound for scan_index_persistence::Binding {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(self.namespace_hash.capacity())
    }
}
impl crate::heap_layout_bound::HeapLayoutBound for scan_index_persistence::LoadedRoot {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(self.retained_bytes()?)
    }
}
impl crate::heap_layout_bound::HeapLayoutBound for scan_index_persistence::MapUnavailable {
    const INLINE_ONLY: bool = true;
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, _: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        Some(())
    }
}
impl ScanIndex {
    pub(crate) fn persistence_available(&self) -> bool {
        self.persistence_unavailable.iter().all(Option::is_none)
    }
    pub(crate) fn require_persistence_available(&self) -> Result<()> {
        anyhow::ensure!(self.persistence_available(), "scan_index_map_unavailable");
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/scan_index_integration_tests.rs"]
mod tests;
