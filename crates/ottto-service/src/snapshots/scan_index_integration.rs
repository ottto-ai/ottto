//! Bind scan index paths to their native store routes.
use super::*;

/// The scan index file-name prefix that admits a path to this source's store,
/// and the stored source it binds to. Every source must declare its route, so a
/// new source does not compile until it does. Opting a source out of state v2
/// is unsupported: it would need its own design, holding the source before
/// collection and migrating an already published store.
pub(super) const fn index_storage(
    source: SnapshotSource,
) -> (&'static str, scan_index_persistence::Source) {
    use scan_index_persistence::Source;
    match source {
        SnapshotSource::ClaudeCode => ("claude_code-", Source::Claude),
        SnapshotSource::Codex => ("codex", Source::Codex),
        SnapshotSource::Pi => ("pi-", Source::Pi),
    }
}

pub(super) fn scan_index_storage_binding(path: &Path) -> Option<scan_index_persistence::Binding> {
    use scan_index_persistence::Binding;
    #[cfg(test)]
    if let Some(binding) = e2_pipeline_scan_fixture::fixture_binding(path) {
        return Some(binding);
    }
    let namespace = path.parent()?.file_name()?.to_str()?;
    if namespace.len() != 64 || !namespace.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    // The prefixes are disjoint, so the first match is the only match.
    let (_, source) = SnapshotSource::CLAUDE_FIRST
        .into_iter()
        .map(index_storage)
        .find(|&(prefix, _)| name.starts_with(prefix))?;
    Some(Binding {
        source,
        namespace_hash: namespace.into(),
    })
}
impl crate::heap_layout_bound::HeapLayoutBound for scan_index_persistence::Binding {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(self.namespace_hash.capacity())
    }
}
#[cfg(test)]
#[path = "tests/scan_index_integration_tests.rs"]
mod tests;
