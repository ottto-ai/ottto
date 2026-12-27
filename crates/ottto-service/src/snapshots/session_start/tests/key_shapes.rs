//! Names and paths that hold the shape of a key.
use super::*;

/// [privacy] An opening file whose path holds the shape of a key goes by its
/// private id where that is allowed, and is counted as not listed elsewhere.
#[test]
fn an_opening_path_with_a_key_shape_counts_as_missing() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("docs/{}p_{}.md", "gh", "kV7q".repeat(5));
    let start = |path: Option<&str>| SnapshotSessionStart {
        opening_request_count: Some(1),
        file_candidates: [Some("docs/guide.md"), path]
            .into_iter()
            .map(|path| OpeningFileCandidate {
                row: SnapshotOpeningFile {
                    request: 2,
                    tool: "Read".to_string(),
                    chars: 40,
                    ..Default::default()
                },
                repo_path: path.map(str::to_string),
                path_hash: Some("hash".to_string()),
                ext: Some("md".to_string()),
            })
            .collect(),
        ..Default::default()
    };
    for (labels, ids) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut held, mut missing) = (start(Some(&shaped)), start(None));
        held.apply_upload_policy(labels, ids);
        missing.apply_upload_policy(labels, ids);
        assert_eq!(held, missing, "labels {labels}, ids {ids}");
        let listed = usize::from(labels || ids) + usize::from(ids);
        assert_eq!(held.opening_files.len(), listed);
        assert_eq!(held.opening_file_overflow, Some(2 - listed as u64));
    }
}
