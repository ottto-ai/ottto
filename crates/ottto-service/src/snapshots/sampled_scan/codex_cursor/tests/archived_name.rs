//! The file name a Codex state row may give for a compressed rollout.
use super::*;

impl CreatedThreadHome {
    /// Codex's compressed archive of `body` in place of the plain rollout, under
    /// the provider's full file name.
    fn archive(&self, body: &[Vec<u8>]) -> PathBuf {
        let archive = self
            .path
            .with_file_name(format!("rollout-2026-10-07T10-00-00-{CREATED}.jsonl.zst"));
        let bytes = crate::snapshots::codex_rollout_carry::codex_archive_bytes(&body.concat());
        fs::write(&archive, bytes).unwrap();
        fs::remove_file(&self.path).unwrap();
        archive
    }

    /// A first read of the home while the state row names `rollout`: the
    /// created thread's bodies without the local file stamp, and the held files.
    fn first_read_named(&self, rollout: &Path) -> (Vec<Value>, u64) {
        rusqlite::Connection::open(self.codex().join("state_5.sqlite"))
            .unwrap()
            .execute(
                "UPDATE threads SET rollout_path=?1",
                [rollout.to_string_lossy().into_owned()],
            )
            .unwrap();
        let collected = bounded_rfc3339_millis(self.base_ms + 3_600_000).unwrap();
        let cache = Arc::new(SharedCache::default());
        let mut index = ScanIndex::default();
        for _ in 0..8 {
            let (next, scan, _) = page_at(
                &self.fixture,
                index,
                Some(Arc::clone(&cache)),
                "cursor-fixture",
                &collected,
            );
            let held = scan.ownership_incomplete_file_count;
            if scan.snapshots.is_empty() && held == 0 {
                index = next;
                continue;
            }
            let bodies = scan.snapshots.iter().map(|item| {
                let mut body = serde_json::to_value(item).unwrap();
                body.as_object_mut()
                    .unwrap()
                    .remove("source_file_fingerprint");
                body
            });
            return (bodies.collect(), u64::try_from(held).unwrap());
        }
        panic!("the archive was neither counted nor held");
    }
}

/// [regress] [money] Codex names a compressed rollout by its plain file, or by
/// the `.zst` itself once the thread was archived after compression. A created
/// thread counts the same body, but for its local file stamp, under either name.
/// Under a name that resolves to another path it stays held, however close.
#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    ignore = "needs macOS heap layout"
)]
fn archived_created_thread_counts_under_either_name_of_its_file() {
    let _lock = crate::snapshots::codex_compressed_input::tests::DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for spawn_parent in [None, Some(SPAWN_PARENT)] {
        let home = CreatedThreadHome::with_lineage(10, false, "agent_created_thread", spawn_parent);
        let archive = home.archive(&home.body);
        let (plain, held) = home.first_read_named(&archive.with_extension(""));
        assert_eq!((plain.len(), held), (1, 0), "{spawn_parent:?}");
        assert_eq!(plain[0]["input_tokens"], 120);
        assert_eq!(home.first_read_named(&archive), (plain, 0));

        let name = archive.file_name().unwrap().to_str().unwrap();
        for other in [
            archive.with_file_name("other").join(name),
            archive.with_file_name(format!("{name}.zst")),
            archive.with_file_name(name.replace("rollout-", "rollout-2-")),
            archive.with_extension("zs"),
        ] {
            assert_eq!(home.first_read_named(&other), (Vec::new(), 1), "{other:?}");
        }
    }
}

/// [money] Only a created thread needs its row to name its file. A compressed
/// subagent counts the same body, but for its local file stamp, under the plain
/// name, the `.zst` name and a name that is not its file.
#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    ignore = "needs macOS heap layout"
)]
fn archived_subagent_body_does_not_depend_on_the_name_in_its_row() {
    let _lock = crate::snapshots::codex_compressed_input::tests::DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let home = CreatedThreadHome::with_lineage(10, false, "subagent", Some(SPAWN_PARENT));
    let mut body = home.body.clone();
    let mut header: Value = serde_json::from_slice(&body[0]).unwrap();
    header["payload"]["thread_source"] = json!("subagent");
    header["payload"]["source"] =
        json!({"subagent": {"thread_spawn": {"parent_thread_id": SPAWN_PARENT, "depth": 1}}});
    body[0] = codex_line(header);
    let archive = home.archive(&body);
    let plain = home.first_read_named(&archive.with_extension(""));
    assert_eq!((plain.0.len(), plain.1), (1, 0));
    for name in [archive.clone(), archive.with_file_name("other.jsonl.zst")] {
        assert_eq!(home.first_read_named(&name), plain, "{name:?}");
    }
}
