//! Test instrumentation for transcript acquisitions and joined group reads.

#[cfg(test)]
thread_local! {
    static SOURCE_ACQUISITIONS: std::cell::RefCell<Option<std::collections::BTreeMap<std::path::PathBuf, usize>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn record_source_acquisition(path: &std::path::Path) {
    SOURCE_ACQUISITIONS.with(|reads| {
        if let Some(reads) = reads.borrow_mut().as_mut() {
            *reads.entry(path.to_owned()).or_default() += 1;
        }
    });
}
#[cfg(test)]
pub(crate) fn source_acquisitions<T>(
    run: impl FnOnce() -> T,
) -> (T, std::collections::BTreeMap<std::path::PathBuf, usize>) {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            SOURCE_ACQUISITIONS.with(|reads| {
                reads.replace(None);
            });
        }
    }
    let _guard = Guard;
    SOURCE_ACQUISITIONS.with(|reads| {
        assert!(reads.replace(Some(Default::default())).is_none());
    });
    let result = run();
    let reads = SOURCE_ACQUISITIONS.with(|reads| reads.replace(None).unwrap());
    (result, reads)
}

// Group replay swaps physical readers inside step_group; observe before that
// swap rather than attributing a post-step delta to the canonical parser.
#[cfg(test)]
thread_local! {
    static GROUP_BODY_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
pub(crate) fn record_group_body_bytes(bytes: u64) {
    GROUP_BODY_BYTES.with(|value| {
        if let Some(current) = value.get() {
            value.set(Some(current.saturating_add(bytes)));
        }
    });
}
#[cfg(test)]
pub(crate) fn group_body_bytes<T>(run: impl FnOnce() -> T) -> (T, u64) {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            GROUP_BODY_BYTES.with(|value| value.set(None));
        }
    }
    let _guard = Guard;
    GROUP_BODY_BYTES.with(|value| assert!(value.replace(Some(0)).is_none()));
    let result = run();
    let bytes = GROUP_BODY_BYTES.with(|value| value.replace(None).unwrap());
    (result, bytes)
}
