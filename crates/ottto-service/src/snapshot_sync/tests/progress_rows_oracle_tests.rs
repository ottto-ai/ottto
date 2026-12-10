//! Upload progress on a published route as custody rows: two keyed cache maps
//! plus the ledger stream, one progress transaction per page, the first rows
//! committed by the route's first load. Each row drives the production pass
//! load, upload/ACK with the production ledger save as its persistence, page
//! save and pass end, and compares the emitted money with cold Full across
//! restarts, COMMIT errors and first-rows crash windows. A receiver credits each exact body once, so a
//! re-offer is visible as a duplicate. Storage expectations come last in each
//! row, so a failure before them is a money failure.
use super::*;
use crate::snapshots::state_v2 as v2;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SOURCES: [SnapshotSource; 3] = [SOURCE, SnapshotSource::Codex, SnapshotSource::Pi];

fn namespace() -> String {
    "a".repeat(64)
}

fn progress_path(index_path: &Path) -> PathBuf {
    snapshot_upload_progress_path(index_path)
}

fn sibling(index_path: &Path, suffix: &str) -> PathBuf {
    let mut name = index_path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn receipt(index_path: &Path) -> PathBuf {
    sibling(index_path, ".v2-ack-receipt")
}

fn failed_import(index_path: &Path) -> PathBuf {
    sibling(
        index_path,
        &format!(".v2-ack-receipt.failed-import-{}", "c".repeat(64)),
    )
}

fn write_owned(path: &Path, bytes: &[u8]) {
    ottto_core::write_owner_only_file_atomic(path, bytes).unwrap();
}

fn db_source(source: SnapshotSource) -> Source {
    match source {
        SnapshotSource::ClaudeCode => Source::Claude,
        SnapshotSource::Codex => Source::Codex,
        SnapshotSource::Pi => Source::Pi,
    }
}

/// The production pass load: the route's index, then its upload progress.
fn load(source: SnapshotSource, index_path: &Path) -> Result<(ScanIndex, SnapshotUploadProgress)> {
    let (index, _, mut progress) = load_source_checkpoints(
        index_path,
        &progress_path(index_path),
        source,
        &namespace(),
        snapshot_quarantine_witness(source),
    )?;
    progress
        .accepted_identity_buckets
        .bind_test_key(Some([0x42; 32]));
    Ok((index, progress))
}

/// Every durable progress field, as the ledger and both maps hold them.
/// Resident identity hints are a page's working set; their rows are durable.
fn durable(progress: &SnapshotUploadProgress) -> Value {
    let mut value = serde_json::to_value(progress).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("accepted_identity_buckets");
    value
}

fn without_generation(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("generation");
    value
}

/// The destination: it credits each entity's latest exact body once. A
/// re-offer of a credited body is a duplicate and moves no credit.
#[derive(Default)]
struct Receiver {
    bodies: BTreeMap<String, String>,
    credit: BTreeMap<String, u64>,
    duplicates: usize,
    /// The identity hints each ACK's production save held, by row name.
    acked_hints: BTreeMap<String, Value>,
}

impl Receiver {
    fn respond(
        &mut self,
        batch: &[&SnapshotItem],
    ) -> Result<crate::snapshot_client::SnapshotBatchResponse> {
        for item in batch {
            let witness = snapshot_upload_body_witness(item);
            if self.bodies.get(&item.snapshot_fingerprint) == Some(&witness) {
                self.duplicates += 1;
                continue;
            }
            self.bodies
                .insert(item.snapshot_fingerprint.clone(), witness);
            self.credit
                .insert(item.source_session_id.clone(), item.request_count);
        }
        ack(batch)
    }
}

/// The production upload of `page` to `receiver`, persisting each ACK with
/// the production ledger save.
fn send_to(
    source: SnapshotSource,
    page: &Page,
    progress: &mut SnapshotUploadProgress,
    index_path: &Path,
    receiver: &mut Receiver,
) -> (Result<ResumableUploadResult>, RouteResult) {
    let path = progress_path(index_path);
    let mut hints = BTreeMap::new();
    let sent = send_with(
        source,
        page,
        progress,
        |batch| receiver.respond(batch),
        |progress| {
            let resident = serde_json::to_value(&progress.accepted_identity_buckets)?;
            hints.extend(serde_json::from_value::<BTreeMap<String, Value>>(resident)?);
            progress.save(&path)
        },
    );
    receiver.acked_hints.extend(hints);
    sent
}

/// The stored identity rows of the hints `receiver` saw ACKed, as hints:
/// each row's progress generation is dropped and an absent row is omitted.
fn stored_hints(progress: &SnapshotUploadProgress, receiver: &Receiver) -> BTreeMap<String, Value> {
    let names = receiver
        .acked_hints
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    let rows = progress.rows.as_ref().expect("a routed progress");
    let points = rows
        .read_points::<crate::snapshots::ProgressPoint<Value>>(&names, |_, _| true)
        .unwrap();
    points
        .into_iter()
        .map(|(name, point)| (name, point.accepted))
        .collect()
}

/// The identity rows hold exactly the ACKed hints; a Claude route has some.
fn assert_identity_rows(
    source: SnapshotSource,
    progress: &SnapshotUploadProgress,
    receiver: &Receiver,
    context: &str,
) {
    assert_eq!(
        source == SnapshotSource::ClaudeCode,
        !receiver.acked_hints.is_empty(),
        "{source:?} {context}: Claude ACKs record identity hints"
    );
    assert_eq!(
        stored_hints(progress, receiver),
        receiver.acked_hints,
        "{source:?} {context}: the identity rows hold the ACKed hints"
    );
}

/// The production pass end after an exact ACK: the page's ledger, then the
/// graph, then the pass-end ledger save.
fn settle(page: &mut Page, progress: &mut SnapshotUploadProgress, index_path: &Path) {
    let path = progress_path(index_path);
    progress.save(&path).unwrap();
    page.index
        .record_accepted_snapshot_fingerprints(&progress.accepted_fingerprints);
    accept_upload_context_acks_for_test(
        &mut page.index,
        &page.scan.snapshots,
        &progress.fresh_context_body_acks,
    );
    page.index.save_fixture(index_path).unwrap();
    progress.finish_cycle(&path).unwrap();
}

/// The graph never settles an ACK the committed ledger does not hold.
fn assert_graph_behind_ledger(index: &ScanIndex, progress: &SnapshotUploadProgress) {
    let ahead = index
        .accepted_snapshot_fingerprints_for_test()
        .difference(&progress.accepted_fingerprints)
        .collect::<Vec<_>>();
    assert!(
        ahead.is_empty(),
        "graph settled ACKs past the ledger: {ahead:?}"
    );
}

/// A restart of a settled route reads no transcript byte and emits nothing.
fn assert_quiet(source: SnapshotSource, c: &Corpus, index: ScanIndex) -> Page {
    let ((quiet, bytes), samples) = crate::transcript_acquisition::capture_sample_reads(|| {
        fixture::observe_consumed(|| native_page(source, c, index, 100, true))
    });
    assert!(quiet.scan.snapshots.is_empty(), "{source:?}: quiet restart");
    assert_eq!(quiet.modes.0, 0, "{source:?}: quiet restart read Full");
    assert_eq!(
        bytes, 0,
        "{source:?}: settled restart consumes no transcript"
    );
    if source == SnapshotSource::ClaudeCode {
        assert!(samples.is_empty());
        let mut control = accept(source, &quiet);
        control.mode = Mode::Restart;
        control.io = fixture::IoBytes {
            consumed: bytes,
            cheap_checks: Some(0),
            anchor_reads: Some(0),
            other_reads: Some(0),
            ..Default::default()
        };
        money_oracle::assert_quiet_restart_zero_bytes(&control);
    }
    quiet
}

/// The post-ACK placement ledger of `sessions`, as `send` observes it.
/// Identity placement of `sessions`; a routed Claude progress loads their
/// hint rows first.
fn placement(
    source: SnapshotSource,
    progress: &mut SnapshotUploadProgress,
    sessions: impl Iterator<Item = String>,
) -> Value {
    let sessions = sessions.collect::<Vec<_>>();
    if source == SnapshotSource::ClaudeCode {
        progress
            .load_identity(sessions.iter().map(String::as_str))
            .unwrap();
    }
    serde_json::to_value(
        sessions
            .into_iter()
            .map(|session| {
                let buckets = progress.accepted_identity_buckets.get(&session);
                (session, serde_json::to_value(buckets).unwrap())
            })
            .collect::<BTreeMap<_, _>>(),
    )
    .unwrap()
}

/// What the custody store holds for the route's upload progress.
#[derive(Debug)]
struct Rows {
    capability: Option<u64>,
    generation: Option<u64>,
    import: Option<Value>,
    cache_state: usize,
    cache_head: usize,
    ledger: bool,
}

fn store(index_path: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(sibling(index_path, ".v2.sqlite")).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    conn
}

fn control(conn: &rusqlite::Connection, name: &str) -> Option<Value> {
    conn.query_row("SELECT value FROM control WHERE name=?1", [name], |row| {
        row.get::<_, Vec<u8>>(0)
    })
    .optional()
    .unwrap()
    .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

fn rows(index_path: &Path) -> Rows {
    let conn = store(index_path);
    let count = |sql: &str, kind: &str| -> usize {
        let n: i64 = conn.query_row(sql, [kind], |row| row.get(0)).unwrap();
        usize::try_from(n).unwrap()
    };
    let members = "SELECT count(*) FROM records WHERE kind=?1 AND position=1";
    Rows {
        capability: control(&conn, "minimum_writer_capability").and_then(|v| v.as_u64()),
        generation: control(&conn, "progress_generation").and_then(|v| v.as_u64()),
        import: control(&conn, "progress_import"),
        cache_state: count(members, "progress.cache_state"),
        cache_head: count(members, "progress.cache_head"),
        ledger: count(
            "SELECT count(*) FROM records WHERE kind=?1 AND key_bytes=x'' AND position=0",
            "progress.ledger",
        ) == 1,
    }
}

type StoredKey = (String, Vec<u8>, i64);
type RowDigests = (Option<Value>, BTreeMap<StoredKey, Vec<u8>>);

/// Every durable progress row by key with its value digest, and the CAS value.
fn row_digests(index_path: &Path) -> RowDigests {
    let conn = store(index_path);
    let mut stmt = conn
        .prepare(
            "SELECT kind,key_bytes,position,value_digest FROM records \
             WHERE kind LIKE 'progress.%' ORDER BY kind,key_bytes,position",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |row| -> rusqlite::Result<(StoredKey, Vec<u8>)> {
            Ok(((row.get(0)?, row.get(1)?, row.get(2)?), row.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (control(&conn, "progress_generation"), rows)
}

/// The route's progress lives in rows only: the capability that writes them
/// (rows need 6; this build writes 7, Tail head envelope 2), the import
/// marker, the RAM generation as the CAS value, every keyed member of RAM, and
/// no progress file beside the index.
fn assert_rows_custody(index_path: &Path, progress: &SnapshotUploadProgress) {
    let rows = rows(index_path);
    assert_eq!(
        rows.capability,
        Some(7),
        "progress rows need the writer capability that writes them"
    );
    assert!(
        rows.import.is_some(),
        "the import marker is committed: {rows:?}"
    );
    assert_eq!(
        rows.generation.unwrap_or(0),
        progress.generation,
        "RAM generation is the committed progress CAS value"
    );
    assert!(rows.ledger, "the ledger stream's manifest");
    assert_eq!(rows.cache_state, progress.accepted_cache_states.len());
    assert_eq!(rows.cache_head, progress.accepted_cache_heads.len());
    assert_no_progress_files(index_path);
}

fn assert_no_progress_files(index_path: &Path) {
    for path in [
        progress_path(index_path),
        receipt(index_path),
        failed_import(index_path),
    ] {
        assert!(!path.exists(), "{} is never written", path.display());
    }
    assert_nothing_renamed_aside(index_path);
}

/// A leftover a load read and refused would be renamed aside.
fn assert_nothing_renamed_aside(index_path: &Path) {
    let parent = index_path.parent().unwrap();
    let read = std::fs::read_dir(parent)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("corrupt"))
        .collect::<Vec<_>>();
    assert!(read.is_empty(), "a leftover was read: {read:?}");
}

/// Synthetic keyed cache evidence beside the real ACKs.
fn seed_keyed(progress: &mut SnapshotUploadProgress, n: u32) {
    let key = cache_session_key(&format!("progress-rows-{n}"));
    progress
        .accepted_cache_heads
        .insert(key.clone(), format!("{n:064x}"));
    progress
        .accepted_cache_states
        .insert(key, json!({ "observations": [] }));
}

/// A stored Claude identity body: `rows` are (bucket hour, account, evidence
/// basis or None for a gap, side-call parts).
fn identity_body(session: &str, rows: &[(u8, char, Option<&str>, bool)]) -> Value {
    let mut evidence = Vec::new();
    let mut buckets = BTreeMap::<String, Vec<Value>>::new();
    for (n, (hour, account, basis, side)) in rows.iter().enumerate() {
        evidence.push(match basis {
            Some(basis) => json!({"identity_basis": basis,
                "provider_workspace_hash": account.to_string().repeat(64)}),
            None => json!({}),
        });
        let login = account.to_string().repeat(64);
        let mut row = json!({"model": format!("claude-synthetic-{n}"), "evidence_ref": n,
            "account_identifier_hash": login});
        if *side {
            // A side call: one row's request split over two tagged parts.
            row["identity_parts"] = json!([
                {"evidence_ref": n, "account_identifier_hash": login},
                {"evidence_ref": 0, "account_identifier_hash": "b".repeat(64)},
            ]);
        }
        buckets
            .entry(format!("2026-09-01T{hour:02}:00:00Z"))
            .or_default()
            .push(row);
    }
    json!({"source_session_id": session, "snapshot_fingerprint": cache_session_key(session),
        "provenance": {"collector": crate::snapshots::claude_request_identity::COLLECTOR},
        "request_evidence": evidence,
        "usage_buckets": buckets.into_iter()
            .map(|(start, rows)| json!({"bucket_start": start, "model_usage": rows}))
            .collect::<Vec<_>>()})
}

/// Every named money map of the ledger holds an entry: refusals, quarantine,
/// body contexts and identity placement over two accounts, a switch, a side
/// call, an evidence gap and a tagged row.
fn seed_money_maps(progress: &mut SnapshotUploadProgress) {
    let accepted = progress
        .accepted_fingerprints
        .iter()
        .next()
        .expect("a real ACK")
        .clone();
    progress
        .accepted_body_contexts
        .insert(accepted, "d".repeat(64));
    let refused = "e1".repeat(32);
    progress.permanent_rejections.insert(
        refused,
        PermanentSnapshotRejection {
            body_witness: "e2".repeat(32),
            exposure: None,
            revisions: BTreeMap::new(),
            reason: crate::upload_receipts::RejectedUsageReason::Other,
            reoffer: None,
        },
    );
    let quarantined = "e3".repeat(32);
    let retry = quarantine_retry_after(&quarantined);
    progress.quarantine_retryable_body(&quarantined, &"e4".repeat(32), retry);
    let switch = identity_body(
        "progress-rows-switch",
        &[
            (10, 'a', Some("telemetry_login"), false),
            (11, 'b', Some("telemetry_login"), false),
        ],
    );
    let side = identity_body(
        "progress-rows-side-call",
        &[
            (10, 'a', Some("telemetry_login"), true),
            (10, 'c', None, false),
        ],
    );
    for body in [switch, side] {
        progress.record_cache_state(&body).unwrap();
    }
}

fn assert_money_maps(progress: &SnapshotUploadProgress) {
    assert!(!progress.accepted_fingerprints.is_empty(), "real ACKs");
    assert!(!progress.accepted_body_contexts.is_empty(), "contexts");
    assert!(!progress.permanent_rejections.is_empty(), "refusals");
    assert!(!progress.quarantined_fingerprints.is_empty(), "quarantine");
    for (session, shares) in [("progress-rows-switch", 2), ("progress-rows-side-call", 1)] {
        let buckets = progress.accepted_identity_buckets.get(session);
        assert!(
            buckets.is_some_and(|buckets| buckets.len() >= shares),
            "{session}: identity placement"
        );
    }
}

/// A published route whose progress rows an earlier pass of this build
/// committed: real ACKs page by page from a rowless first save (the route's
/// first rows under the import marker), keyed cache evidence and every money
/// map, and a graph that settled those ACKs. Returns the session and that
/// writer's progress with its identity hints loaded (the oracle).
fn published_with_rows(
    source: SnapshotSource,
    c: &Corpus,
) -> (StateV2ColdSession, SnapshotUploadProgress, Vec<String>) {
    let session = published(source, c);
    let index_path = session.path().to_owned();
    let path = progress_path(&index_path);
    let mut progress =
        SnapshotUploadProgress::new(namespace(), snapshot_quarantine_witness(source));
    progress
        .accepted_identity_buckets
        .bind_test_key(Some([0x42; 32]));
    let mut page = native_page(source, c, ScanIndex::default(), 100, false);
    let (status, _) = send_with(source, &page, &mut progress, ack, |progress| {
        progress.save_fixture(&path)
    });
    assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
    for n in 1..=3 {
        seed_keyed(&mut progress, n);
    }
    seed_money_maps(&mut progress);
    progress.save_fixture(&path).unwrap();
    assert!(progress.generation > 1, "several progress pages");
    page.index
        .record_accepted_snapshot_fingerprints(&progress.accepted_fingerprints);
    accept_upload_context_acks_for_test(
        &mut page.index,
        &page.scan.snapshots,
        &progress.fresh_context_body_acks,
    );
    page.index.save_fixture(&index_path).unwrap();
    // Every hint the pass stored, its own sessions' and the seeded ones,
    // resident through the production on-demand load.
    let mut sessions = page
        .scan
        .snapshots
        .iter()
        .map(|item| item.source_session_id.clone())
        .collect::<Vec<_>>();
    sessions.extend(["progress-rows-switch", "progress-rows-side-call"].map(String::from));
    progress
        .load_identity(sessions.iter().map(String::as_str))
        .unwrap();
    assert!(
        progress.accepted_cache_heads.len() >= 3 && progress.accepted_cache_states.len() >= 3,
        "keyed evidence"
    );
    assert_money_maps(&progress);
    (session, progress, sessions)
}

fn published(source: SnapshotSource, c: &Corpus) -> StateV2ColdSession {
    StateV2ColdSession::publish(
        db_source(source),
        &ScanIndex::default(),
        &c.base.join("state"),
    )
    .0
}

/// A published route whose first pass sent every session to `receiver` and
/// settled: its rows hold the ACKs and the graph settled them. Returns the
/// session and the pass's progress.
fn settled(
    source: SnapshotSource,
    c: &Corpus,
    receiver: &mut Receiver,
) -> (StateV2ColdSession, SnapshotUploadProgress) {
    let session = published(source, c);
    let path = session.path();
    let (index, mut progress) = load(source, path).unwrap();
    let mut page = native_page(source, c, index, 100, true);
    let (status, _) = send_to(source, &page, &mut progress, path, receiver);
    assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
    settle(&mut page, &mut progress, path);
    (session, progress)
}

/// [money] On a published route, for every source: the first page's upload
/// equals cold Full, a restart restores the exact ledger and emits nothing,
/// and an appended turn re-emits every session, never smaller than cold Full.
/// The ledger then lives in rows alone.
#[test]
#[serial]
fn progress_rows_route_equals_cold_full_across_restart_and_append() {
    with_e2(|| {
        let mut settled = Vec::new();
        for source in SOURCES {
            let (c, paths) = native_corpus_in(
                corpus(&format!("progress-rows-route-{}", source.api_slug())),
                source,
                &SESSIONS,
            );
            let session = published(source, &c);
            let path = session.path();
            // Cold Full over its own ledger: the ACK history (accepted
            // identity bucket sequence) the route's ledger must match.
            let mut reference = super::progress(source);
            let cold_page = native_page(source, &c, ScanIndex::default(), 100, false);
            let (status, cold) = send(source, &cold_page, &mut reference, ack);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            assert_eq!(cold.snapshots.len(), 3, "nonempty cold control");

            let (index, mut progress) = load(source, path).unwrap();
            let mut page = native_page(source, &c, index, 100, true);
            let mut receiver = Receiver::default();
            let (status, first) = send_to(source, &page, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            money_oracle::assert_equivalent(&cold, &first);
            settle(&mut page, &mut progress, path);
            let ram = durable(&progress);
            drop((page, progress));

            let (index, restored) = load(source, path).unwrap();
            assert_eq!(
                durable(&restored),
                ram,
                "{source:?}: restart restores the ledger"
            );
            assert_identity_rows(source, &restored, &receiver, "restart");
            let quiet = assert_quiet(source, &c, index);

            for (path, session) in paths.iter().zip(SESSIONS) {
                append(path, &response_line(source, session, 2));
            }
            let cold_page = native_page(source, &c, ScanIndex::default(), 100, false);
            let (status, cold) = send(source, &cold_page, &mut reference, ack);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let mut progress = restored;
            let mut page = native_page(source, &c, quiet.index, 100, true);
            let (status, mut again) = send_to(source, &page, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            again.mode = Mode::Restart;
            money_oracle::assert_equivalent(&cold, &again);
            for entity in &SESSIONS {
                money_oracle::assert_no_smaller_reemit(entity, &first, &again, &cold, false);
            }
            assert_eq!(receiver.duplicates, 0, "every offer was a new body");
            settle(&mut page, &mut progress, path);
            let ram = durable(&progress);
            drop(page);
            let (index, restored) = load(source, path).unwrap();
            assert_eq!(durable(&restored), ram);
            assert_identity_rows(source, &restored, &receiver, "append restart");
            assert_quiet(source, &c, index);
            settled.push((path.to_owned(), restored, session, c));
        }
        // Storage last: every source's money half has run first.
        for (path, restored, _, _) in &settled {
            assert_rows_custody(path, restored);
            // A page with no changed row commits nothing: no transaction, no P.
            v2::take_progress_pages_for_test();
            let mut idle = restored.clone();
            idle.save(&progress_path(path)).unwrap();
            let pages = v2::take_progress_pages_for_test();
            assert_eq!(
                (
                    pages.committed,
                    pages.unchanged,
                    pages.not_published,
                    pages.reload
                ),
                (0, 1, 0, 0),
                "an unchanged page"
            );
            assert_eq!(rows(path).generation, Some(restored.generation));
        }
    });
}

/// [money] For every source, a pass split over two pages with a partial
/// checkpoint between them emits the same second page whether or not the
/// daemon restarts between the pages. The pages emit disjoint entities and
/// together carry cold Full's money and placement.
#[test]
#[serial]
fn progress_rows_restart_between_pages_equals_in_ram_pages() {
    with_e2(|| {
        let mut second_pages = Vec::new();
        for source in SOURCES {
            for restart in [false, true] {
                let (c, _) = native_corpus_in(
                    corpus(&format!(
                        "progress-rows-pages-{}-{restart}",
                        source.api_slug()
                    )),
                    source,
                    &SESSIONS,
                );
                let session = published(source, &c);
                let path = session.path();
                let cold = accept(
                    source,
                    &native_page(source, &c, ScanIndex::default(), 100, false),
                );
                let (index, mut progress) = load(source, path).unwrap();
                let first = native_page(source, &c, index, 2, true);
                assert!(!first.scan.census_complete, "a retained traversal");
                let mut receiver = Receiver::default();
                let (status, page_one) =
                    send_to(source, &first, &mut progress, path, &mut receiver);
                assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
                let mut owed = checkpoint_partial_snapshot_index_with_hold_release(
                    &first.index,
                    &first.committed,
                    &progress,
                    &first.scan.snapshots,
                    Some(&first.scan),
                    &BTreeSet::new(),
                    path,
                    &progress_path(path),
                    || Ok(()),
                    None,
                    None,
                    Default::default(),
                )
                .unwrap();
                if restart {
                    drop((first, progress));
                    (owed, progress) = load(source, path).unwrap();
                }
                v2::release_collection_page_limit_for_test(&owed);
                let mut second = native_page(source, &c, owed, 100, true);
                let (status, mut page_two) =
                    send_to(source, &second, &mut progress, path, &mut receiver);
                assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
                page_two.mode = if restart { Mode::Restart } else { Mode::Ram };
                assert_eq!(receiver.duplicates, 0, "no entity is offered twice");
                let mut both = page_one.clone();
                for (entity, body) in &page_two.snapshots {
                    assert!(
                        both.snapshots
                            .insert(entity.clone(), body.clone())
                            .is_none(),
                        "{source:?}: {entity} emitted on both pages"
                    );
                }
                both.accepted_identity_buckets = Some(placement(
                    source,
                    &mut progress,
                    both.snapshots.keys().cloned(),
                ));
                let mut differences = Vec::new();
                money_oracle::entity_differences(&cold, &both, &mut differences);
                assert!(differences.is_empty(), "{}", differences.join("\n"));
                money_oracle::assert_placement_equivalent(&cold, &both);
                settle(&mut second, &mut progress, path);
                let ram = durable(&progress);
                drop(second);
                let (index, restored) = load(source, path).unwrap();
                assert_eq!(durable(&restored), ram);
                assert_identity_rows(source, &restored, &receiver, "both pages");
                assert_quiet(source, &c, index);
                second_pages.push((page_two, path.to_owned(), restored, session, c));
            }
        }
        // Page two's money after a restart equals page two in RAM: the same
        // entities, totals and placement. Codex receipt-ownership evidence is
        // per-process tier-replay bookkeeping, not money, and is not compared.
        for pair in second_pages.chunks(2) {
            let (in_ram, restarted) = (&pair[0].0, &pair[1].0);
            assert_eq!(
                in_ram.snapshots.keys().collect::<Vec<_>>(),
                restarted.snapshots.keys().collect::<Vec<_>>()
            );
            let mut differences = Vec::new();
            money_oracle::entity_differences(in_ram, restarted, &mut differences);
            assert!(differences.is_empty(), "{}", differences.join("\n"));
        }
        for (_, path, restored, _, _) in &second_pages {
            assert_rows_custody(path, restored);
        }
    });
}

/// Insert synthetic 3, update synthetic 1, delete synthetic 2 in both keyed
/// maps, and change the ledger: every progress row kind is dirty.
fn dirty(progress: &mut SnapshotUploadProgress) {
    seed_keyed(progress, 3);
    let one = cache_session_key("progress-rows-1");
    progress
        .accepted_cache_heads
        .insert(one.clone(), "d".repeat(64));
    progress
        .accepted_cache_states
        .insert(one, json!({ "observations": [{"updated": true}] }));
    let two = cache_session_key("progress-rows-2");
    progress.accepted_cache_heads.remove(&two);
    progress.accepted_cache_states.remove(&two);
    progress.historical_replay_generation = Some("progress-rows-dirty".into());
}

/// [money] For every source, a page COMMIT that fails without publishing,
/// after an exact ACK and with both keyed maps and the ledger dirty, leaves
/// every durable row as it was and RAM as it is. Retried from the same RAM it
/// writes every row. Retried after a crash, the reload holds the old rows and
/// the pass re-offers the exact request bytes, which the receiver already
/// credited: a duplicate that moves no credit.
#[test]
#[serial]
fn progress_rows_commit_error_keeps_ram_and_retry_writes_every_row() {
    with_e2(|| {
        for source in SOURCES {
            for same_ram in [true, false] {
                let (c, _) = native_corpus_in(
                    corpus(&format!(
                        "progress-rows-commit-error-{}-{same_ram}",
                        source.api_slug()
                    )),
                    source,
                    &SESSIONS,
                );
                let session = published(source, &c);
                let path = session.path();
                let cold = accept(
                    source,
                    &native_page(source, &c, ScanIndex::default(), 100, false),
                );
                let (index, mut progress) = load(source, path).unwrap();
                seed_keyed(&mut progress, 1);
                seed_keyed(&mut progress, 2);
                progress.save(&progress_path(path)).unwrap();
                let committed = durable(&progress);
                dirty(&mut progress);
                let before = row_digests(path);

                let mut page = native_page(source, &c, index, 100, true);
                let mut receiver = Receiver::default();
                v2::fail_next_progress_commit_for_test(&page.committed, None);
                let (status, first) = send_to(source, &page, &mut progress, path, &mut receiver);
                assert!(status.is_err(), "{source:?}: the page COMMIT fails");
                money_oracle::assert_equivalent(&cold, &first);
                assert!(
                    progress
                        .accepted_cache_heads
                        .contains_key(&cache_session_key("progress-rows-3")),
                    "RAM keeps the dirty rows"
                );
                assert_eq!(row_digests(path), before, "NotPublished leaves every row");
                assert!(
                    stored_hints(&progress, &receiver).is_empty(),
                    "{source:?}: NotPublished writes no identity row"
                );
                let credit = receiver.credit.clone();

                if same_ram {
                    settle(&mut page, &mut progress, path);
                    assert_ne!(row_digests(path).1, before.1, "the retry wrote the rows");
                } else {
                    drop((page, progress));
                    let (index, mut restored) = load(source, path).unwrap();
                    assert_eq!(
                        durable(&restored),
                        committed,
                        "the reload holds the old rows"
                    );
                    assert_graph_behind_ledger(&index, &restored);
                    dirty(&mut restored);
                    page = native_page(source, &c, index, 100, true);
                    let (status, again) =
                        send_to(source, &page, &mut restored, path, &mut receiver);
                    assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
                    assert_eq!(
                        again.batches, first.batches,
                        "the exact bytes are re-offered"
                    );
                    assert_eq!(receiver.duplicates, first.snapshots.len());
                    assert_eq!(receiver.credit, credit, "a duplicate moves no credit");
                    progress = restored;
                    settle(&mut page, &mut progress, path);
                }
                let ram = durable(&progress);
                drop(page);
                let (index, restored) = load(source, path).unwrap();
                assert_eq!(durable(&restored), ram, "the retry wrote every row");
                assert_identity_rows(source, &restored, &receiver, "NotPublished retry");
                assert_quiet(source, &c, index);
                assert_rows_custody(path, &restored);
            }
        }
    });
}

/// [money] A page COMMIT that becomes durable but reports an error
/// (Published) and one whose outcome is unknown (Ambiguous: another writer
/// moved the CAS) both stop the pass and reload. After Published the reload
/// holds the ACKs and nothing is offered again; after Ambiguous the pass
/// re-offers the exact request bytes, a receiver duplicate. Either way the
/// settled route equals cold Full and restarts quietly.
#[test]
#[serial]
fn progress_rows_published_or_ambiguous_commit_reloads_and_reoffers_exactly() {
    with_e2(|| {
        for published_arm in [true, false] {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-reload-{published_arm}")),
                SOURCE,
                &SESSIONS,
            );
            let session = published(SOURCE, &c);
            let path = session.path();
            let cold = accept(
                SOURCE,
                &native_page(SOURCE, &c, ScanIndex::default(), 100, false),
            );
            let (index, mut progress) = load(SOURCE, path).unwrap();
            let page = native_page(SOURCE, &c, index, 100, true);
            let before = rows(path).generation.unwrap_or(0);
            if published_arm {
                v2::lose_next_progress_commit_reply_for_test(&page.committed);
            } else {
                v2::fail_next_progress_commit_for_test(&page.committed, Some(before + 5));
            }
            let mut receiver = Receiver::default();
            let (status, first) = send_to(SOURCE, &page, &mut progress, path, &mut receiver);
            assert!(status.is_err(), "the page stops and reloads");
            money_oracle::assert_equivalent(&cold, &first);
            let acked = without_generation(durable(&progress));
            let credit = receiver.credit.clone();
            drop((page, progress));

            let (index, mut progress) = load(SOURCE, path).unwrap();
            assert_graph_behind_ledger(&index, &progress);
            if published_arm {
                assert_identity_rows(SOURCE, &progress, &receiver, "Published reload");
            } else {
                // The page did not land: its hints are absent (untracked
                // until the next ACK records them again).
                assert!(
                    stored_hints(&progress, &receiver).is_empty(),
                    "Ambiguous reload holds no identity row of the page"
                );
            }
            let reloaded = progress.generation;
            let mut page = native_page(SOURCE, &c, index, 100, true);
            let (status, again) = send_to(SOURCE, &page, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            if published_arm {
                assert_eq!(reloaded, before + 1, "the durable page");
                assert_eq!(progress.generation, before + 1, "nothing more to commit");
                assert!(
                    again.batches.is_empty(),
                    "committed ACKs are not re-offered"
                );
                assert_eq!(without_generation(durable(&progress)), acked);
            } else {
                assert_eq!(reloaded, before + 5, "the reload reads the committed CAS");
                assert_eq!(
                    progress.generation,
                    before + 6,
                    "the re-offered page commits on it"
                );
                assert_eq!(
                    again.batches, first.batches,
                    "the exact bytes are re-offered"
                );
                assert_eq!(receiver.duplicates, first.snapshots.len());
            }
            assert_eq!(
                receiver.credit, credit,
                "the receiver credited each body once"
            );
            settle(&mut page, &mut progress, path);
            let ram = durable(&progress);
            drop(page);
            let (index, restored) = load(SOURCE, path).unwrap();
            assert_eq!(durable(&restored), ram);
            assert_identity_rows(SOURCE, &restored, &receiver, "settled");
            assert_quiet(SOURCE, &c, index);
            assert_rows_custody(path, &restored);
        }
    });
}

/// [money] With the production ledger save as the upload's persistence, a
/// crash after the page COMMIT but before the graph save offers nothing again
/// and settles from the ledger; the reloaded graph never settles more than the
/// committed ledger. (A crash before the COMMIT is the commit-error row.)
#[test]
#[serial]
fn progress_rows_crash_after_commit_never_lets_the_graph_outrun_the_ledger() {
    with_e2(|| {
        let (c, _) = native_corpus_in(corpus("progress-rows-crash"), SOURCE, &SESSIONS);
        let session = published(SOURCE, &c);
        let path = session.path();
        let cold = accept(
            SOURCE,
            &native_page(SOURCE, &c, ScanIndex::default(), 100, false),
        );
        let (index, mut progress) = load(SOURCE, path).unwrap();
        let page = native_page(SOURCE, &c, index, 100, true);
        let mut receiver = Receiver::default();
        let (status, first) = send_to(SOURCE, &page, &mut progress, path, &mut receiver);
        assert!(status.is_ok(), "the ACK's page COMMIT");
        money_oracle::assert_equivalent(&cold, &first);
        let credit = receiver.credit.clone();
        // The crash: neither the graph save nor the pass end runs.
        drop((page, progress));

        let (index, mut progress) = load(SOURCE, path).unwrap();
        assert_graph_behind_ledger(&index, &progress);
        assert!(
            !progress.accepted_fingerprints.is_empty(),
            "the ledger holds the committed ACKs"
        );
        let mut page = native_page(SOURCE, &c, index, 100, true);
        let (status, again) = send_to(SOURCE, &page, &mut progress, path, &mut receiver);
        assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
        assert!(
            again.batches.is_empty(),
            "committed ACKs are not re-offered"
        );
        assert_eq!(receiver.credit, credit, "each body was credited once");
        settle(&mut page, &mut progress, path);
        assert_graph_behind_ledger(&page.index, &progress);
        let ram = durable(&progress);
        drop(page);
        let (index, restored) = load(SOURCE, path).unwrap();
        assert_eq!(durable(&restored), ram);
        assert_quiet(SOURCE, &c, index);
        assert_rows_custody(path, &restored);
    });
}

/// [money] The pass's own graph commits (a partial checkpoint, a claim-only
/// growth save, a mid-pass index save) never make its next progress page
/// reload: page two commits, and no page of the pass reloads.
#[test]
#[serial]
fn progress_rows_own_graph_saves_never_reload_the_next_page() {
    with_e2(|| {
        for arm in ["checkpoint", "growth", "save"] {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-own-save-{arm}")),
                SOURCE,
                &SESSIONS,
            );
            let session = published(SOURCE, &c);
            let path = session.path();
            let cold = accept(
                SOURCE,
                &native_page(SOURCE, &c, ScanIndex::default(), 100, false),
            );
            let (index, mut progress) = load(SOURCE, path).unwrap();
            let mut first = native_page(SOURCE, &c, index, 2, true);
            let mut receiver = Receiver::default();
            v2::take_progress_pages_for_test();
            let (status, page_one) = send_to(SOURCE, &first, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let owed = match arm {
                "checkpoint" => checkpoint_partial_snapshot_index_with_hold_release(
                    &first.index,
                    &first.committed,
                    &progress,
                    &first.scan.snapshots,
                    Some(&first.scan),
                    &BTreeSet::new(),
                    path,
                    &progress_path(path),
                    || Ok(()),
                    None,
                    None,
                    Default::default(),
                )
                .unwrap(),
                "growth" => {
                    v2::claim_growth_for_test(path, &first.index);
                    first.index
                }
                _ => {
                    first
                        .index
                        .record_accepted_snapshot_fingerprints(&progress.accepted_fingerprints);
                    first.index.save_fixture(path).unwrap();
                    first.index
                }
            };
            v2::release_collection_page_limit_for_test(&owed);
            let mut second = native_page(SOURCE, &c, owed, 100, true);
            let (status, page_two) = send_to(SOURCE, &second, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let mut both = page_one.clone();
            both.snapshots.extend(page_two.snapshots.clone());
            let mut differences = Vec::new();
            money_oracle::entity_differences(&cold, &both, &mut differences);
            assert!(differences.is_empty(), "{arm}: {}", differences.join("\n"));
            let pages = v2::take_progress_pages_for_test();
            assert_eq!(
                pages.reload, 0,
                "{arm}: an own graph commit reloaded a page"
            );
            assert!(
                pages.committed >= 2,
                "{arm}: both pages committed: {pages:?}"
            );
            settle(&mut second, &mut progress, path);
            let ram = durable(&progress);
            drop(second);
            let (index, restored) = load(SOURCE, path).unwrap();
            assert_eq!(durable(&restored), ram);
            assert_quiet(SOURCE, &c, index);
            assert_rows_custody(path, &restored);
        }
    });
}

/// Pre-publication progress cannot advance a JSON ledger or its pending ACK.
#[test]
fn unpublished_progress_holds_without_touching_legacy_ack_input() {
    for source in SOURCES {
        let c = corpus(&format!("unpublished-progress-{}", source.api_slug()));
        let index_path = c.base.join("unpublished").join("index.json");
        std::fs::create_dir_all(index_path.parent().unwrap()).unwrap();
        let path = progress_path(&index_path);
        let ack_path = receipt(&index_path);
        let mut progress =
            SnapshotUploadProgress::new(namespace(), snapshot_quarantine_witness(source));
        progress.record_body(&"b".repeat(64), &"c".repeat(64));
        let before = serde_json::to_vec(&progress).unwrap();
        write_owned(&path, &before);
        let ack = b"legacy-pending-ack-input";
        write_owned(&ack_path, ack);
        let error = SnapshotUploadProgress::load_for_index(
            &ScanIndex::default(),
            &index_path,
            &path,
            &namespace(),
            snapshot_quarantine_witness(source),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<v2::Hold>(),
            Some(&v2::Hold::ReloadRequired)
        );
        for _ in 0..2 {
            let error = progress.save(&path).unwrap_err();
            assert_eq!(
                error.downcast_ref::<v2::Hold>(),
                Some(&v2::Hold::ReloadRequired)
            );
            crate::snapshots::scan_index_health::observe_failure(source, &error);
            assert!(
                crate::snapshots::scan_index_health::observations()[2][source.slot()]
                    .0
                    .is_some()
            );
            assert_eq!(serde_json::to_vec(&progress).unwrap(), before);
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(std::fs::read(&ack_path).unwrap(), ack);
            assert!(!index_path.exists());
        }
    }
}

/// [format] A published route's first load commits the same empty first
/// rows (P = 1, the marker over empty input) whatever an older release left
/// beside its index: no progress file; a JSON ledger with ACKs and the ACK
/// receipt ahead of it; or malformed leftovers. The old files are never read:
/// each stays on disk byte for byte and none is renamed aside.
#[test]
#[serial]
fn progress_rows_first_load_starts_empty_whatever_old_files_remain() {
    with_e2(|| {
        let mut committed = Vec::new();
        for case in ["none", "ledger-and-receipt", "malformed"] {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-first-load-{case}")),
                SOURCE,
                &SESSIONS,
            );
            let session = published(SOURCE, &c);
            let path = session.path();
            let mut old = Vec::new();
            if case == "ledger-and-receipt" {
                let identity = control(&store(path), "identity").expect("a published identity");
                let mut ledger =
                    SnapshotUploadProgress::new(namespace(), snapshot_quarantine_witness(SOURCE));
                ledger.record_body(&"b".repeat(64), &"c".repeat(64));
                let previous = serde_json::to_vec(&ledger).unwrap();
                ledger.record_body(&"d".repeat(64), &"e".repeat(64));
                ledger.generation += 1;
                let next = serde_json::to_vec(&ledger).unwrap();
                write_owned(&progress_path(path), &previous);
                let receipt_bytes = receipt_ahead(path, identity, &previous, &next);
                old.push((progress_path(path), previous));
                old.push((receipt(path), receipt_bytes));
            } else if case == "malformed" {
                for (file, bytes) in [
                    (progress_path(path), &b"\xffnot a ledger"[..]),
                    (receipt(path), &b"\xffnot a receipt"[..]),
                    (failed_import(path), &b"\xffnot a seal"[..]),
                ] {
                    write_owned(&file, bytes);
                    old.push((file, bytes.to_vec()));
                }
            }
            let (_, progress) = load(SOURCE, path).unwrap();
            assert!(
                !progress.records_server_attested_upload()
                    && progress.pending_cache_heads.is_empty(),
                "{case}: empty progress"
            );
            assert_eq!(progress.generation, 1, "{case}: the first rows' P");
            assert_eq!(
                rows(path).import,
                Some(json!({"sha256": crate::hex::encode(&Sha256::digest(b"")), "generation": 0})),
                "{case}: the marker over empty input"
            );
            for (file, bytes) in &old {
                assert_eq!(
                    &std::fs::read(file).unwrap(),
                    bytes,
                    "{case}: {} stays as it was",
                    file.display()
                );
            }
            assert_nothing_renamed_aside(path);
            committed.push(row_digests(path));
        }
        assert!(
            committed.windows(2).all(|pair| pair[0] == pair[1]),
            "every case commits the same first rows"
        );
    });
}

/// [format] The first rows a route commits are pinned byte for byte: the
/// import marker over empty input at generation 0, the compact ledger of
/// empty progress, P = 1 and no keyed cache or identity rows. These are the
/// bytes a first load wrote when no progress file existed, so a previous
/// release opens them unchanged.
#[test]
#[serial]
fn progress_rows_first_rows_are_pinned_byte_for_byte() {
    with_e2(|| {
        let (c, _) = native_corpus_in(corpus("progress-rows-first-bytes"), SOURCE, &SESSIONS);
        let session = published(SOURCE, &c);
        let path = session.path();
        let (_, progress) = load(SOURCE, path).unwrap();
        assert_eq!(progress.generation, 1);
        let conn = store(path);
        let marker: Vec<u8> = conn
            .query_row(
                "SELECT value FROM control WHERE name='progress_import'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            marker,
            br#"{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","generation":0}"#
        );
        let stored = rows(path);
        assert_eq!(stored.generation, Some(1));
        assert_eq!((stored.cache_state, stored.cache_head), (0, 0));
        assert!(stored.ledger);
        let identity: i64 = conn
            .query_row(
                "SELECT count(*) FROM records WHERE kind LIKE 'progress.identity%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(identity, 0);
        drop(conn);
        let owner = SnapshotProgressLock::acquire(&progress_path(path))
            .unwrap()
            .for_v2(&progress_path(path));
        let (ledger, generation) = crate::snapshots::read_progress_ledger(path, &owner).unwrap();
        assert_eq!(generation, 1);
        assert_eq!(
            serde_json::to_string(&ledger.expect("the first rows hold a ledger")).unwrap(),
            format!(
                concat!(
                    r#"{{"accepted_body_witnesses":{{}},"accepted_fingerprints":[],"#,
                    r#""destination_namespace_hash":"{}","historical_replay_generation":null,"#,
                    r#""quarantined_fingerprints":{{}},"schema_version":3}}"#
                ),
                namespace()
            )
        );
    });
}

/// [format] The previous writer's refused bodies survive a native progress
/// load and ordinary save with the two retired keys removed from storage.
#[test]
#[serial]
fn progress_rows_drop_retired_quarantine_leaves_without_changing_custody() {
    use crate::snapshots::e2_pipeline_scan_fixture::released_quarantine_rows;

    with_e2(|| {
        let (c, _) = native_corpus_in(corpus("progress-rows-old-quarantine"), SOURCE, &SESSIONS);
        let (session, mut seeded, sessions) = published_with_rows(SOURCE, &c);
        let path = session.path();
        let identity = placement(SOURCE, &mut seeded, sessions.iter().cloned());
        let mut expected_progress = without_generation(durable(&seeded));
        drop(seeded);

        let read_ledger = || {
            crate::snapshot_sync::with_state_v2_progress_owner(path, None, |owner, _| {
                crate::snapshots::read_progress_ledger(path, owner)
            })
            .unwrap()
            .0
            .unwrap()
        };
        let (released, expected) = released_quarantine_rows();
        let mut expected_ledger = read_ledger();
        expected_ledger["quarantined_fingerprints"]
            .as_object_mut()
            .unwrap()
            .extend(expected);
        expected_progress["quarantined_fingerprints"] =
            expected_ledger["quarantined_fingerprints"].clone();

        let (index, _) = load(SOURCE, path).unwrap();
        v2::edit_progress_rows_for_test(path, &index, |_, _, ledger| {
            ledger["quarantined_fingerprints"]
                .as_object_mut()
                .unwrap()
                .extend(released);
        });
        drop(index);
        v2::cold_close_for_test(path).unwrap();

        let check = |progress: &mut SnapshotUploadProgress| {
            assert_eq!(without_generation(durable(progress)), expected_progress);
            assert_eq!(
                placement(SOURCE, progress, sessions.iter().cloned()),
                identity
            );
        };
        let (_, mut progress) = load(SOURCE, path).unwrap();
        check(&mut progress);
        progress.save(&progress_path(path)).unwrap();
        drop(progress);
        v2::cold_close_for_test(path).unwrap();

        let (_, mut reopened) = load(SOURCE, path).unwrap();
        check(&mut reopened);
        assert_eq!(read_ledger(), expected_ledger);
    });
}

/// [format] For every source, progress rows an earlier pass committed (P
/// past its first rows' import marker, accepted fingerprints and body
/// witnesses, keyed cache evidence, identity rows, refusals and quarantine)
/// load unchanged, each identity row exactly under the bound key, the marker
/// stays, and a restart of the settled route reads no transcript byte and
/// sends nothing. This build writes those rows: no previous release's rows
/// are checked in, so this proves the reload, not a cross-release read.
#[test]
#[serial]
fn progress_rows_of_an_earlier_pass_load_unchanged_and_restart_quietly() {
    with_e2(|| {
        for source in SOURCES {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-previous-{}", source.api_slug())),
                source,
                &SESSIONS,
            );
            let (session, written, sessions) = published_with_rows(source, &c);
            let path = session.path();
            let marker = rows(path).import.expect("the first rows' marker");
            let (index, mut loaded) = load(source, path).unwrap();
            let names = sessions
                .into_iter()
                .filter(|id| written.accepted_identity_buckets.get(id).is_some())
                .collect::<Vec<_>>();
            if source == SnapshotSource::ClaudeCode {
                assert!(names.len() > 2, "the pass's own sessions hold hints too");
            }
            loaded
                .load_identity(names.iter().map(String::as_str))
                .unwrap();
            for name in names.iter().map(String::as_str) {
                let hint = |progress: &SnapshotUploadProgress| {
                    let hint = progress.accepted_identity_buckets.get(name);
                    serde_json::to_value(hint.expect("a hint under the bound key")).unwrap()
                };
                assert_eq!(
                    hint(&loaded),
                    hint(&written),
                    "{source:?}: {name}: the exact identity row"
                );
            }
            assert_eq!(
                serde_json::to_value(&loaded).unwrap(),
                serde_json::to_value(&written).unwrap(),
                "{source:?}: the rows load unchanged"
            );
            assert_money_maps(&loaded);
            assert_quiet(source, &c, index);
            assert_eq!(rows(path).import, Some(marker), "{source:?}: the marker");
            assert_rows_custody(path, &loaded);
        }
    });
}

/// [money] For every source, a route whose only record of an earlier pass is
/// an older release's JSON ledger, beside a fresh graph: the first pass
/// starts from empty rows and re-offers each body the destination already
/// credited exactly once and byte for byte, so the receiver dedupes every one
/// and moves no credit. The ACKs commit, the JSON stays unread, and the next
/// restart sends nothing.
#[test]
#[serial]
fn progress_rows_reoffer_once_what_only_an_old_json_ledger_held() {
    with_e2(|| {
        for source in SOURCES {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-old-json-{}", source.api_slug())),
                source,
                &SESSIONS,
            );
            // The older release's pass: every body credited, its ACKs kept
            // only in its JSON ledger.
            let mut receiver = Receiver::default();
            let mut old =
                SnapshotUploadProgress::new(namespace(), snapshot_quarantine_witness(source));
            old.accepted_identity_buckets
                .bind_test_key(Some([0x42; 32]));
            let old_page = native_page(source, &c, ScanIndex::default(), 100, false);
            let (status, cold) = send_with(
                source,
                &old_page,
                &mut old,
                |batch| receiver.respond(batch),
                |_| Ok(()),
            );
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            assert!(
                !old.accepted_fingerprints.is_empty(),
                "the old ledger's ACKs"
            );
            let (bodies, credit) = (receiver.bodies.clone(), receiver.credit.clone());
            let session = published(source, &c);
            let path = session.path();
            let ledger = serde_json::to_vec(&old).unwrap();
            write_owned(&progress_path(path), &ledger);

            let (index, mut progress) = load(source, path).unwrap();
            assert!(
                !progress.records_server_attested_upload(),
                "{source:?}: the first rows start empty"
            );
            let mut page = native_page(source, &c, index, 100, true);
            let (status, first) = send_to(source, &page, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            money_oracle::assert_equivalent(&cold, &first);
            assert_eq!(
                first.batches, cold.batches,
                "{source:?}: the exact request bytes are re-offered"
            );
            assert_eq!(
                receiver.duplicates,
                bodies.len(),
                "{source:?}: each credited body is re-offered once"
            );
            assert_eq!(receiver.bodies, bodies, "{source:?}: byte-identical bodies");
            assert_eq!(receiver.credit, credit, "{source:?}: no credit moves");
            assert_eq!(
                progress.accepted_fingerprints, old.accepted_fingerprints,
                "{source:?}: the ACKs commit"
            );
            settle(&mut page, &mut progress, path);
            drop(page);
            let (index, restored) = load(source, path).unwrap();
            assert_eq!(restored.accepted_fingerprints, old.accepted_fingerprints);
            assert_quiet(source, &c, index);
            assert_eq!(receiver.duplicates, bodies.len(), "{source:?}: only once");
            assert_eq!(
                std::fs::read(progress_path(path)).unwrap(),
                ledger,
                "{source:?}: the old ledger stays unread"
            );
        }
    });
}

/// [money] For every source, a first-rows COMMIT that fails without
/// publishing holds this pass and leaves no progress row; the next load
/// commits the first rows. One that became durable but reported an error
/// holds this pass too; the next load finds the marker and loads those rows.
#[test]
#[serial]
fn progress_rows_first_rows_commit_error_holds_and_the_next_load_commits() {
    with_e2(|| {
        for source in SOURCES {
            for durable_commit in [false, true] {
                let (c, _) = native_corpus_in(
                    corpus(&format!(
                        "progress-rows-first-rows-error-{}-{durable_commit}",
                        source.api_slug()
                    )),
                    source,
                    &SESSIONS,
                );
                let session = published(source, &c);
                let path = session.path();
                v2::before_progress_import_for_test(move |index| {
                    if durable_commit {
                        v2::lose_next_progress_commit_reply_for_test(index);
                    } else {
                        v2::fail_next_progress_commit_for_test(index, None);
                    }
                });
                assert!(
                    load(source, path).is_err(),
                    "{source:?}: a failed first-rows COMMIT holds this pass"
                );
                let after = rows(path);
                if durable_commit {
                    assert_eq!(after.generation, Some(1), "the durable first rows");
                    assert!(after.import.is_some(), "their marker");
                } else {
                    assert!(
                        after.import.is_none()
                            && after.generation.is_none()
                            && !after.ledger
                            && after.cache_state + after.cache_head == 0,
                        "nothing committed: {after:?}"
                    );
                }
                let (_, loaded) = load(source, path).unwrap();
                assert!(!loaded.records_server_attested_upload());
                assert_eq!(loaded.generation, 1, "{source:?}: P 0 -> 1 once");
                assert_rows_custody(path, &loaded);
            }
        }
    });
}

/// [money] A competing writer whose first rows commit after this load decided
/// to commit its own is found inside the write transaction and never
/// overwritten: the load adopts the competitor's rows and marker.
#[test]
#[serial]
fn progress_rows_first_load_adopts_a_competing_writers_first_rows() {
    with_e2(|| {
        let (c, _) = native_corpus_in(
            corpus("progress-rows-competing-first-rows"),
            SOURCE,
            &SESSIONS,
        );
        let session = published(SOURCE, &c);
        let path = session.path();
        let mut competitor =
            SnapshotUploadProgress::new(namespace(), snapshot_quarantine_witness(SOURCE));
        competitor.record_body(&"b".repeat(64), &"c".repeat(64));
        seed_keyed(&mut competitor, 1);
        competitor.generation = 41;
        let theirs = serde_json::to_vec(&competitor).unwrap();
        let input = theirs.clone();
        v2::before_progress_import_for_test(move |index| {
            v2::import_progress_rows_for_test(index, &input);
        });
        let (_, loaded) = load(SOURCE, path).unwrap();
        assert_eq!(
            without_generation(durable(&loaded)),
            without_generation(durable(&competitor)),
            "the competitor's rows win"
        );
        assert_eq!(loaded.generation, 1, "its first rows' P");
        assert_eq!(
            rows(path).import,
            Some(json!({"sha256": crate::hex::encode(&Sha256::digest(&theirs)), "generation": 41})),
            "its marker, never overwritten"
        );
        assert_rows_custody(path, &loaded);
    });
}

/// The digest an ACK receipt names its progress bytes by.
fn receipt_digest(bytes: &[u8]) -> Value {
    let mut hash = Sha256::new();
    hash.update(b"ottto.state-v2.ack-progress.v1\0");
    hash.update(bytes);
    json!(hash.finalize().to_vec())
}

/// An older release's ACK receipt whose `next` progress was never renamed over
/// `previous`, as a crash between the receipt and the JSON rename left it.
fn receipt_ahead(index_path: &Path, identity: Value, previous: &[u8], next: &[u8]) -> Vec<u8> {
    let generation = |bytes: &[u8]| {
        serde_json::from_slice::<Value>(bytes).unwrap()["generation"]
            .as_u64()
            .unwrap_or(0)
    };
    let scope = json!({"generation": identity["fence_generation"], "identity": identity});
    let value = json!({"version": 1, "scope": scope,
        "previous_generation": generation(previous), "previous_digest": receipt_digest(previous),
        "generation": generation(next), "digest": receipt_digest(next),
        "progress": std::str::from_utf8(next).unwrap()});
    let bytes = serde_json::to_vec(&value).unwrap();
    write_owned(&receipt(index_path), &bytes);
    bytes
}

/// One damaged keyed row of a real accepted session.
#[derive(Clone, Copy, Debug)]
enum Damage {
    MissingObservations,
    TooManyRows,
    TooManyBytes,
    BadHead,
}

impl Damage {
    /// The damaged value, and whether it is a cache state (else a head).
    fn value(self) -> (bool, Value) {
        match self {
            Damage::MissingObservations => (true, json!({ "rows": [] })),
            Damage::TooManyRows => (
                true,
                json!({ "observations": (0..513).map(|_| json!({})).collect::<Vec<_>>() }),
            ),
            Damage::TooManyBytes => (true, json!({ "observations": ["x".repeat(700_000)] })),
            Damage::BadHead => (false, json!("not-a-head")),
        }
    }
}

/// [money] A damaged keyed row of a real accepted session (state without
/// observations, over 512 rows or 655360 bytes; a head that is no hash) is set
/// aside and counted: it stays in the store, out of RAM, every healthy sibling
/// loads, and a restart reads no transcript. The session's next upload carries
/// cold Full's money, and the receiver credits it once.
#[test]
#[serial]
fn progress_rows_damaged_cache_row_is_set_aside_and_the_next_upload_is_full() {
    with_e2(|| {
        for damage in [
            Damage::MissingObservations,
            Damage::TooManyRows,
            Damage::TooManyBytes,
            Damage::BadHead,
        ] {
            let (c, paths) = native_corpus_in(
                corpus(&format!("progress-rows-damage-{damage:?}")),
                SOURCE,
                &SESSIONS,
            );
            let mut reference = super::progress(SOURCE);
            let cold_page = native_page(SOURCE, &c, ScanIndex::default(), 100, false);
            let (status, _) = send(SOURCE, &cold_page, &mut reference, ack);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let key = cache_session_key(SESSIONS[0]);
            let (state, value) = damage.value();
            let mut receiver = Receiver::default();
            let (session, healthy) = settled(SOURCE, &c, &mut receiver);
            let path = session.path();
            let (index, _) = load(SOURCE, path).unwrap();
            v2::edit_progress_rows_for_test(path, &index, |states, heads, _| {
                (if state { states } else { heads }).insert(key.clone(), value);
            });
            drop(index);
            assert!(
                healthy.accepted_cache_states.contains_key(&key)
                    && healthy.accepted_cache_heads.contains_key(&key),
                "a real accepted session's keyed evidence"
            );
            v2::take_progress_set_aside_for_test();
            let (index, mut progress) = load(SOURCE, path).unwrap();
            assert_eq!(
                v2::take_progress_set_aside_for_test(),
                Some(1),
                "{damage:?}: one row set aside"
            );
            let mut expected = healthy.clone();
            if state {
                expected.accepted_cache_states.remove(&key);
            } else {
                expected.accepted_cache_heads.remove(&key);
            }
            assert_eq!(
                without_generation(durable(&progress)),
                without_generation(durable(&expected)),
                "{damage:?}: every healthy row loads"
            );
            let stored = rows(path);
            assert_eq!(
                stored.cache_state + stored.cache_head,
                progress.accepted_cache_states.len() + progress.accepted_cache_heads.len() + 1,
                "the set-aside row stays in the store"
            );
            let quiet = assert_quiet(SOURCE, &c, index);

            for (path, session) in paths.iter().zip(SESSIONS) {
                append(path, &response_line(SOURCE, session, 2));
            }
            let cold_page = native_page(SOURCE, &c, ScanIndex::default(), 100, false);
            let (status, cold) = send(SOURCE, &cold_page, &mut reference, ack);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let mut page = native_page(SOURCE, &c, quiet.index, 100, true);
            let (status, again) = send_to(SOURCE, &page, &mut progress, path, &mut receiver);
            assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
            let mut differences = Vec::new();
            money_oracle::entity_differences(&cold, &again, &mut differences);
            assert!(differences.is_empty(), "{}", differences.join("\n"));
            for entity in &SESSIONS {
                assert!(again.snapshots.contains_key(*entity), "{entity} re-emitted");
            }
            assert_eq!(receiver.duplicates, 0, "each new body credited once");
            assert_eq!(
                receiver.credit.values().sum::<u64>(),
                cold.snapshots
                    .values()
                    .map(|body| body["request_count"].as_u64().unwrap())
                    .sum::<u64>(),
                "receiver credit equals cold Full"
            );
            settle(&mut page, &mut progress, path);
            let ram = durable(&progress);
            drop(page);
            let (index, restored) = load(SOURCE, path).unwrap();
            assert_eq!(durable(&restored), ram);
            assert_quiet(SOURCE, &c, index);
        }
    });
}

/// [money] An invalid ledger holds the whole source with zero uploads: an
/// invalid value, or a ledger stream that lost a chunk.
#[test]
#[serial]
fn progress_rows_invalid_ledger_holds_with_zero_uploads() {
    with_e2(|| {
        for lost_chunk in [false, true] {
            let (c, _) = native_corpus_in(
                corpus(&format!("progress-rows-invalid-ledger-{lost_chunk}")),
                SOURCE,
                &SESSIONS,
            );
            let (session, _) = settled(SOURCE, &c, &mut Receiver::default());
            let path = session.path();
            let (index, _) = load(SOURCE, path).unwrap();
            if lost_chunk {
                v2::drop_progress_ledger_chunk_for_test(path);
            } else {
                v2::edit_progress_rows_for_test(path, &index, |_, _, ledger| {
                    ledger["accepted_fingerprints"] = json!(["not-a-fingerprint"]);
                });
            }
            drop(index);
            let before = row_digests(path);
            assert!(
                load(SOURCE, path).is_err(),
                "an invalid ledger holds the source"
            );
            assert_eq!(row_digests(path), before, "the hold rewrites nothing");
        }
    });
}

/// [money] Codex's continuation page loads the route's rows: a malformed
/// progress file left beside the index is never read (reading it would
/// quarantine it), and the continuation's progress equals the rows.
#[test]
#[serial]
fn progress_rows_codex_continuation_loads_the_route_rows() {
    with_e2(|| {
        let source = SnapshotSource::Codex;
        let (c, _) = native_corpus_in(corpus("progress-rows-continuation"), source, &SESSIONS);
        let (session, settled_progress) = settled(source, &c, &mut Receiver::default());
        let path = session.path();
        let (mut index, mut progress) = load(source, path).unwrap();
        assert_eq!(durable(&progress), durable(&settled_progress), "the rows");
        // The ordinary prepare's claim and saves, as the minting cycle ran them.
        let mut backfill = crate::backfill::BackfillState::default();
        crate::backfill::mark_backfill_complete_for_destination(
            &mut backfill,
            source,
            &namespace(),
        );
        crate::backfill::save_backfill_state(&c.support, &backfill).unwrap();
        let _ = index.prepare_snapshot_admission_reoffer(SNAPSHOT_QUARANTINE_RETRY_LIMIT_PER_CYCLE);
        let generation = cycle_replay_generation(source, &namespace());
        let now = reason_reoffer::now_unix_seconds();
        let _ = prepare_upload_progress_for_cycle_with_reoffer(
            &mut progress,
            &index,
            &generation,
            false,
            Some(&reason_reoffer::Scope {
                index: &index,
                now,
                window_start_unix_seconds: now.saturating_sub(30 * 86_400),
            }),
        );
        index.save_fixture(path).unwrap();
        progress.save(&progress_path(path)).unwrap();
        let rows_ledger = durable(&progress);
        drop((index, progress));
        write_owned(&progress_path(path), b"\xffnot a ledger");

        let (mut inputs, _feed) = continuation_inputs_for_test(false);
        inputs.index_path = path.to_owned();
        inputs.upload_progress_path = progress_path(path);
        inputs.upload_destination_namespace = namespace();
        let cache = std::sync::Arc::new(crate::snapshots::sampled_scan::SharedCache::default());
        let prepared = prepare_continuation_source(
            &c.base,
            &c.support,
            &cache,
            &mut inputs,
            Some(Duration::from_secs(300)),
            Instant::now() + Duration::from_secs(20),
        )
        .unwrap();
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => panic!("the continuation refused: {refusal:?}"),
        };
        assert_eq!(
            without_generation(durable(&prepared.upload_progress)),
            without_generation(rows_ledger),
            "the continuation loads the rows"
        );
        drop(prepared);
        assert_eq!(
            std::fs::read(progress_path(path)).unwrap(),
            b"\xffnot a ledger",
            "the leftover stays as it was"
        );
        assert_nothing_renamed_aside(path);
    });
}

/// Stored-format carry for the retired one-time `other` re-offer. The
/// committed refusals are ledger members in the previous release's encoding:
/// one carries the retired `legacy_other_reclassification` token, its sibling
/// an exact daily re-offer. They are committed into the route's native ledger
/// rows and read back through the native reader. Both refusals survive and
/// nothing else changes. The retired token decodes to the done marker and is
/// never selected, while the sibling is. The rewritten ledger stores the
/// retired one as `classified`, which the previous decoder also reads as done.
#[test]
#[serial]
fn progress_rows_retired_reoffer_token_hydrates_as_done_beside_its_sibling() {
    use reason_reoffer::RefusalReoffer;
    with_e2(|| {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/state_v2/progress-ledger-retired-reoffer.json"
        ))
        .unwrap();
        let fixture = fixture["permanent_rejections"].as_object().unwrap().clone();
        let (retired, sibling) = ("d0".repeat(32), "d1".repeat(32));
        let (c, _) = native_corpus_in(corpus("progress-rows-retired-reoffer"), SOURCE, &SESSIONS);
        let (session, _) = settled(SOURCE, &c, &mut Receiver::default());
        let path = session.path();
        let (index, settled_progress) = load(SOURCE, path).unwrap();
        let before = durable(&settled_progress);
        drop(settled_progress);
        v2::edit_progress_rows_for_test(path, &index, |_, _, ledger| {
            let refusals = ledger
                .as_object_mut()
                .unwrap()
                .entry("permanent_rejections")
                .or_insert_with(|| json!({}));
            for (fingerprint, record) in &fixture {
                refusals[fingerprint.as_str()] = record.clone();
            }
        });
        drop(index);

        let (_, mut progress) = load(SOURCE, path).unwrap();
        let other = crate::upload_receipts::RejectedUsageReason::Other;
        let record = &progress.permanent_rejections[&retired];
        assert_eq!(
            (record.reason, record.body_witness.as_str(), record.reoffer),
            (
                other,
                "b0".repeat(32).as_str(),
                Some(RefusalReoffer::Classified)
            ),
            "the retired token hydrates as the done marker"
        );
        let record = &progress.permanent_rejections[&sibling];
        assert_eq!(
            (record.reason, record.body_witness.as_str(), record.reoffer),
            (
                other,
                "b1".repeat(32).as_str(),
                Some(RefusalReoffer::OriginalPair {
                    retry_after_unix_seconds: 1
                })
            ),
            "the sibling keeps its schedule"
        );
        let unchanged = |value: Value| {
            let mut value = without_generation(value);
            let refusals = value
                .as_object_mut()
                .unwrap()
                .remove("permanent_rejections");
            (value, refusals.unwrap_or_else(|| json!({})))
        };
        let (rest, refusals) = unchanged(durable(&progress));
        let (rest_before, refusals_before) = unchanged(before);
        assert_eq!(rest, rest_before, "no other ledger member moves");
        for (fingerprint, record) in refusals_before.as_object().unwrap() {
            assert_eq!(&refusals[fingerprint], record, "existing refusal kept");
        }

        // Both refusals are current and bound to their exact terminal bodies.
        let mut scope_index = ScanIndex::default();
        scope_index.generation = 7;
        for (n, fingerprint) in [&retired, &sibling].into_iter().enumerate() {
            let body = progress.permanent_rejections[fingerprint]
                .body_witness
                .clone();
            scope_index.file_snapshot_fingerprints.insert(
                format!("/opaque/{n}.jsonl"),
                BTreeSet::from([fingerprint.clone()]),
            );
            scope_index.quarantined_snapshot_fingerprints.insert(
                fingerprint.clone(),
                SnapshotQuarantineRecord {
                    witness: snapshot_quarantine_witness(SOURCE),
                    retry_after_unix_seconds: 0,
                    upload_body_witness: Some(body),
                    failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
                    disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
                },
            );
        }
        let now = reason_reoffer::now_unix_seconds();
        let scope = reason_reoffer::Scope {
            index: &scope_index,
            now,
            window_start_unix_seconds: 0,
        };
        progress.prepare_quarantine_and_reason_retries(
            &scope_index.quarantined_snapshot_fingerprints,
            Some(&scope),
        );
        assert!(progress.active_reason_reoffers.contains_key(&sibling));
        assert!(
            !progress.active_reason_reoffers.contains_key(&retired),
            "the retired token is never re-offered"
        );
        assert_eq!(progress.reason_reoffer_counts.due, 1);
        progress.save(&progress_path(path)).unwrap();
        drop(progress);

        let stored = crate::snapshot_sync::with_state_v2_progress_owner(path, None, |owner, _| {
            crate::snapshots::read_progress_rows(path, owner)
        })
        .unwrap()
        .ledger
        .unwrap();
        let refusals = &stored["permanent_rejections"];
        assert_eq!(refusals[&retired]["reason"], "other");
        assert_eq!(
            refusals[&retired]["reoffer"],
            json!({"version": 1, "reason": "classified"}),
            "the previous decoder reads this as done"
        );
        assert_eq!(
            refusals[&sibling]["reoffer"]["reason"],
            "original_pair_candidate_unproved"
        );
        let (_, reloaded) = load(SOURCE, path).unwrap();
        assert_eq!(
            reloaded.permanent_rejections[&retired].reoffer,
            Some(RefusalReoffer::Classified)
        );
        assert_eq!(
            reloaded.permanent_rejections[&sibling].reoffer,
            Some(RefusalReoffer::OriginalPair {
                retry_after_unix_seconds: reason_reoffer::next_offer_after(now)
            })
        );
    });
}
