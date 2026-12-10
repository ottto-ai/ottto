use super::super::{scan_index_integration, scan_index_persistence, SnapshotSource};
use crate::durable_tail_codec::{Corrupt, Dec, Durable, Enc};
use crate::snapshot_sync::{
    scan_index_path_for_test, snapshot_source_of_kind, source_kind_for_test,
};
use ottto_protocol::SourceKind;
use std::path::Path;

#[test]
fn existing_source_contracts() {
    use scan_index_persistence::Source as Stored;
    use SnapshotSource::{ClaudeCode, Codex, Pi};

    assert_eq!(SnapshotSource::ALL, [Codex, ClaudeCode, Pi]);
    for (source, slot, tag, slug, json, kind, stored, stored_json, index_name, state_name) in [
        (
            Codex,
            0,
            [0x00],
            "codex",
            r#""codex""#,
            SourceKind::Codex,
            Stored::Codex,
            r#""codex""#,
            "codex-scan-index.json",
            "codex-state.json",
        ),
        (
            ClaudeCode,
            1,
            [0x01],
            "claude_code",
            r#""claude_code""#,
            SourceKind::ClaudeCode,
            Stored::Claude,
            r#""claude""#,
            "claude_code-scan-index.json",
            "claude_code-state.json",
        ),
        (
            Pi,
            2,
            [0x02],
            "pi",
            r#""pi""#,
            SourceKind::Pi,
            Stored::Pi,
            r#""pi""#,
            "pi-scan-index.json",
            "pi-state.json",
        ),
    ] {
        assert_eq!(source.slot(), slot);
        assert_eq!(source.api_slug(), slug);
        assert_eq!(Enc::count_write(1, |enc| source.put(enc)).unwrap(), tag);
        let mut dec = Dec::new(&tag);
        assert_eq!(SnapshotSource::take(&mut dec), Ok(source));
        dec.finish().unwrap();

        assert_eq!(serde_json::to_string(&source).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<SnapshotSource>(json).unwrap(),
            source
        );
        assert_eq!(serde_json::to_string(&kind).unwrap(), json);
        assert_eq!(serde_json::from_str::<SourceKind>(json).unwrap(), kind);
        assert_eq!(serde_json::to_string(&stored).unwrap(), stored_json);
        assert_eq!(serde_json::from_str::<Stored>(stored_json).unwrap(), stored);

        assert_eq!(stored.snapshot(), source);
        assert_eq!(source_kind_for_test(source), kind);
        assert_eq!(snapshot_source_of_kind(&kind), source);
        assert_eq!(
            scan_index_path_for_test(source).file_name().unwrap(),
            index_name
        );
        assert_eq!(
            ottto_core::source_state_file_name(crate::source_health::source_slug(&kind)),
            state_name
        );
    }
    assert_eq!(SnapshotSource::take(&mut Dec::new(&[0x03])), Err(Corrupt));

    let namespace = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for (name, source) in [
        ("claude_code-fixture", Stored::Claude),
        ("codexFixture", Stored::Codex),
        ("pi-fixture", Stored::Pi),
    ] {
        let path = Path::new(namespace).join(name);
        let binding = scan_index_integration::scan_index_storage_binding(&path).unwrap();
        assert_eq!(binding.source, source);
        assert_eq!(binding.namespace_hash, namespace);
    }
    for name in ["other-fixture", "claude_codeFixture", "piFixture"] {
        assert!(scan_index_integration::scan_index_storage_binding(
            &Path::new(namespace).join(name)
        )
        .is_none());
    }
    assert_eq!(
        crate::context_composition::source_labels_for_test(),
        ["claude-code", "codex"]
    );
}

#[test]
fn typed_source_registration() {
    use SnapshotSource::{ClaudeCode, Codex, Pi};

    assert_eq!(SnapshotSource::COUNT, 3);
    assert_eq!(SnapshotSource::CLAUDE_FIRST, [ClaudeCode, Codex, Pi]);
    for (slug, source, newest_first, cache_observations, refusal_reprojection) in [
        ("codex", Codex, true, true, true),
        ("claude_code", ClaudeCode, false, true, true),
        ("pi", Pi, true, false, false),
    ] {
        assert_eq!(SnapshotSource::from_api_slug(slug), Some(source));
        assert_eq!(source.first_read_newest_first(), newest_first);
        assert_eq!(source.session_cache_observations(), cache_observations);
        assert_eq!(source.context_refusal_reprojection(), refusal_reprojection);
    }
    for slug in ["claude-code", " codex", "unknown", ""] {
        assert_eq!(SnapshotSource::from_api_slug(slug), None);
    }

    // Storage admission round-trips through each source's declared route: the
    // stored source maps back, and the source's own index file name binds to it.
    let namespace = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for source in SnapshotSource::ALL {
        let (_, stored) = scan_index_integration::index_storage(source);
        assert_eq!(stored.snapshot(), source);
        let path = Path::new(namespace).join(scan_index_path_for_test(source).file_name().unwrap());
        let binding = scan_index_integration::scan_index_storage_binding(&path).unwrap();
        assert_eq!(binding.source.snapshot(), source);
        assert_eq!(binding.namespace_hash, namespace);
    }

    let index = super::super::ScanIndex::default();
    for source in [Codex, Pi] {
        assert!(super::super::tail_source::retained_heap(source, &index).is_none());
    }
}
