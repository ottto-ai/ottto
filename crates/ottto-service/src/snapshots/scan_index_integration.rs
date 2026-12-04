//! Bind scan index paths to their native store routes.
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
impl crate::heap_layout_bound::HeapLayoutBound for scan_index_persistence::Binding {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(self.namespace_hash.capacity())
    }
}
#[cfg(test)]
#[path = "tests/scan_index_integration_tests.rs"]
mod tests;
