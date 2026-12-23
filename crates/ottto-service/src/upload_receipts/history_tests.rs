use super::*;
use crate::snapshots::state_v2::sqlite_sidecar as sidecar;
use crate::snapshots::state_v2::upload_history::{
    CLOUD_QUERIES_FOR_TEST, MMAP_BYTES_FOR_TEST, QUERIES_FOR_TEST, RETENTION_NS,
};
use crate::test_scratch::ScratchDir;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

const DAY_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
const T0: i64 = 1_790_000_000 * 1_000_000_000;

fn temp_dir() -> ScratchDir {
    ScratchDir::canonical("ottto-upload-history")
}

/// A direct store on `dir`; never mixed with the process writer for that dir.
fn open(dir: &Path) -> Store {
    use std::os::unix::fs::DirBuilderExt;
    let snapshots = dir.join("snapshots");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&snapshots)
        .unwrap();
    let store = Store::open(&Store::path(&snapshots)).unwrap();
    let actual: i64 = store
        .conn_for_test()
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(actual, MMAP_BYTES_FOR_TEST);
    store
}

fn row(at_ns: i64, source: SourceKind, items: usize) -> Encoded {
    let mut receipt = empty_receipt(
        source,
        items,
        UploadReceiptOutcomeV1::TransportError,
        None,
        None,
        None,
        &UploadReceiptContext::default(),
    );
    receipt.uploaded_at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ns))
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    encode(
        &PersistedReceipt {
            public: receipt,
            validated_evidence: None,
        },
        0,
    )
    .unwrap()
}

/// (seq, source, batch_item_count) of every row, newest first.
fn all(store: &Store) -> Vec<(i64, SourceKind, u64)> {
    let page = store
        .page(&Filter {
            before: None,
            source: None,
            since_ns: None,
            limit: 10_000,
        })
        .unwrap();
    page.rows
        .iter()
        .map(|(seq, json)| {
            let receipt: PersistedReceipt = serde_json::from_slice(json).unwrap();
            (*seq, receipt.public.source, receipt.public.batch_item_count)
        })
        .collect()
}

/// Drop the process writer for `dir`, as a daemon restart would.
fn restart(dir: &Path) {
    let mut history = HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    if history
        .as_ref()
        .is_some_and(|store| store.file_path() == upload_history_path(dir).as_path())
    {
        *history = None;
    }
}

pub(super) fn entity_counts(dir: &Path) -> Vec<i64> {
    with_history(dir, false, |store| {
        let mut statement = store
            .conn_for_test()
            .prepare("SELECT entity_count FROM upload_history ORDER BY seq")?;
        let counts = statement
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        Ok(counts)
    })
    .unwrap()
    .unwrap()
}

#[test]
fn expiry_at_30_days_keeps_each_sources_newest_row() {
    let dir = temp_dir();
    let mut store = open(&dir);
    store.append(&row(T0, SourceKind::Codex, 1), T0).unwrap();
    store.append(&row(T0, SourceKind::Pi, 2), T0).unwrap();
    store
        .append(&row(T0 + DAY_NS, SourceKind::Codex, 3), T0 + DAY_NS)
        .unwrap();
    // Exactly 30 days old is kept; older rows go unless newest for a source.
    let now = T0 + RETENTION_NS + DAY_NS;
    store
        .append(&row(now, SourceKind::ClaudeCode, 4), now)
        .unwrap();
    let kept = all(&store);
    assert_eq!(
        kept.iter().map(|r| r.2).collect::<Vec<_>>(),
        vec![4, 3, 2],
        "codex@T0 expired; codex's newest and idle Pi stay"
    );
    // A newer Codex row ends its older one; Pi idle past 30 days still stays.
    let later = now + 10 * DAY_NS;
    store
        .append(&row(later, SourceKind::Codex, 5), later)
        .unwrap();
    assert_eq!(
        all(&store).iter().map(|r| r.2).collect::<Vec<_>>(),
        vec![5, 4, 2]
    );
    // The boundary: a row exactly at the cutoff is kept.
    let at_cutoff = later - RETENTION_NS;
    store
        .append(&row(at_cutoff, SourceKind::ClaudeCode, 6), later)
        .unwrap();
    store
        .append(&row(later, SourceKind::ClaudeCode, 7), later)
        .unwrap();
    assert!(all(&store).iter().any(|r| r.2 == 6));
}

#[test]
fn sequences_are_never_reused_and_cursors_stay_stable_across_expiry() {
    let dir = temp_dir();
    let mut store = open(&dir);
    let mut assigned = Vec::new();
    for n in 0..6 {
        let source = if n % 2 == 0 {
            SourceKind::Codex
        } else {
            SourceKind::Pi
        };
        assigned.push(store.append(&row(T0 + n, source, n as usize), T0).unwrap());
    }
    let first = store
        .page(&Filter {
            before: None,
            source: None,
            since_ns: None,
            limit: 2,
        })
        .unwrap();
    let cursor = first.last_seq;
    // 40 days later every old row but each source's newest expires.
    let now = T0 + 40 * DAY_NS;
    assigned.push(store.append(&row(now, SourceKind::Codex, 9), now).unwrap());
    assert!(
        assigned.windows(2).all(|pair| pair[0] < pair[1]),
        "{assigned:?}"
    );
    let survivors = all(&store);
    assert_eq!(
        survivors.iter().map(|r| r.2).collect::<Vec<_>>(),
        vec![9, 5]
    );
    // The cursor taken before expiry still reads only older survivors.
    let next = store
        .page(&Filter {
            before: cursor,
            source: None,
            since_ns: None,
            limit: 10,
        })
        .unwrap();
    assert!(next.rows.iter().all(|(seq, _)| Some(*seq) < cursor));
    assert!(next.rows.is_empty());
    // Expiring every older row of a source never frees the global maximum.
    drop(store);
    let mut reopened = open(&dir);
    let after = reopened.append(&row(now, SourceKind::Pi, 10), now).unwrap();
    assert!(after > *assigned.last().unwrap());
}

#[test]
fn pages_cover_three_sources_and_an_orphan_namespace_exactly_once() {
    let dir = temp_dir();
    let mut request = super::tests::proof_request("claude_code", false);
    let sources = [SourceKind::Codex, SourceKind::ClaudeCode, SourceKind::Pi];
    for n in 0..9 {
        let source = sources[n % 3].clone();
        if n == 4 {
            // A destination this daemon no longer uploads to still pages.
            request.source = "claude_code".into();
            let ack = super::tests::proof_response(&request, false);
            append_success_with_evidence_context(
                &dir,
                source,
                n,
                200,
                None,
                &ack,
                &UploadReceiptContext::default(),
                Some((&request, &"f".repeat(64), &"b".repeat(64), false)),
            )
            .unwrap();
        } else {
            append_transport_error(&dir, source, n).unwrap();
        }
    }
    // A future build's row this build cannot decode is skipped, not fatal.
    with_history(&dir, false, |store| {
        store.append(
            &Encoded::new(T0 + 400 * DAY_NS, "future_source", 0, br#"{"future":1}"#)?,
            T0,
        )
    })
    .unwrap();
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let page = read_page(&dir, 2, None, None, before).unwrap();
        seen.extend(page.receipts.iter().map(|r| r.batch_item_count));
        assert!(!serde_json::to_string(&page)
            .unwrap()
            .contains("validated_evidence"));
        match page.next_before {
            Some(cursor) => before = Some(cursor),
            None => break,
        }
    }
    assert_eq!(seen, (0..9).rev().collect::<Vec<u64>>());
    for (source, expected) in [
        (SourceKind::Codex, vec![6, 3, 0]),
        (SourceKind::ClaudeCode, vec![7, 4, 1]),
        (SourceKind::Pi, vec![8, 5, 2]),
    ] {
        let mut got = Vec::new();
        let mut before = None;
        loop {
            let page = read_page(&dir, 1, None, Some(source.clone()), before).unwrap();
            got.extend(page.receipts.iter().map(|r| r.batch_item_count));
            match page.next_before {
                Some(cursor) => before = Some(cursor),
                None => break,
            }
        }
        assert_eq!(got, expected, "{source:?}");
    }
    let since = read(&dir, 500, Some("2000-01-01T00:00:00Z"), None).unwrap();
    assert_eq!(since.receipts.len(), 9);
    let none = read(&dir, 500, Some("2999-01-01T00:00:00Z"), None).unwrap();
    assert!(none.receipts.is_empty());
}

#[test]
fn private_evidence_never_enters_any_response() {
    let dir = temp_dir();
    let request = super::tests::proof_request("codex", false);
    let ack = super::tests::proof_response(&request, false);
    append_success_with_evidence_context(
        &dir,
        SourceKind::Codex,
        1,
        200,
        Some("safe-request"),
        &ack,
        &UploadReceiptContext::default(),
        Some((&request, &"a".repeat(64), &"b".repeat(64), false)),
    )
    .unwrap();
    assert!(private_rows_for_test(&dir)[0]["validated_evidence"].is_object());
    for page in [
        read_page(&dir, 500, None, None, None),
        read_page(&dir, 500, None, Some(SourceKind::Codex), None),
        read_page(&dir, 500, Some("2000-01-01T00:00:00Z"), None, None),
        read_page(&dir, 500, None, None, Some(u64::MAX >> 1)),
    ] {
        let json = serde_json::to_string(&page.unwrap()).unwrap();
        for private in [
            "validated_evidence",
            "attempt_identity",
            "destination_namespace_hash",
            &request.snapshots[0].snapshot_fingerprint,
        ] {
            assert!(!json.contains(private), "{private}");
        }
    }
}

#[test]
fn public_response_equals_todays_receipt_contract() {
    let dir = temp_dir();
    let mut ack = super::tests::response("raw-accepted-session");
    ack.accepted = 1;
    ack.conflict_entities = vec![SnapshotEntityRef {
        source_session_id: "raw-conflict-session".into(),
        snapshot_fingerprint: "9876543210abcdef".into(),
        ..ack.accepted_entities[0].clone()
    }];
    append_success_with_context(
        &dir,
        SourceKind::Codex,
        2,
        200,
        Some("req-server-01HX"),
        &ack,
        &UploadReceiptContext {
            device_label: Some("Test Mac".into()),
            account_binding: Some(LocalAccountState::Connected),
        },
    )
    .unwrap();
    let mut actual = serde_json::to_value(read(&dir, 50, None, None).unwrap()).unwrap();
    // The not-written count is process-wide; other tests may have raised it.
    actual
        .as_object_mut()
        .unwrap()
        .remove("history_rows_not_written");
    let uploaded_at = actual["receipts"][0]["uploaded_at"].clone();
    let expected = serde_json::json!({
        "schema": "ottto.upload_receipts.v1",
        "receipts": [{
            "uploaded_at": uploaded_at,
            "outcome": "partial",
            "http_status": 200,
            "server_request_id": "req-server-01HX",
            "retry_after_seconds": null,
            "source": "codex",
            "device_label": "Test Mac",
            "account_binding": "connected",
            "batch_item_count": 2,
            "accepted_count": 1,
            "accepted_entities": [{
                "source_session_id_hash": digest_prefix(
                    b"ottto.upload_receipt.source_session_id:v1", "raw-accepted-session"),
                "snapshot_fingerprint_prefix": "abcdef012345",
                "occurrence_count": 1
            }],
            "unchanged_entities": [],
            "conflict_entities": [{
                "source_session_id_hash": digest_prefix(
                    b"ottto.upload_receipt.source_session_id:v1", "raw-conflict-session"),
                "snapshot_fingerprint_prefix": "9876543210ab",
                "occurrence_count": 1
            }],
            "rejected_entities": []
        }],
        "ring_capacity": 500,
        "state_path_present": true
    });
    assert_eq!(actual, expected);
    // Field for field the shape of the published contract fixture.
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../fixtures/control/receipts-response.json"
    ))
    .unwrap();
    let keys = |value: &serde_json::Value| {
        value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&actual), keys(&fixture["payload"]));
    assert_eq!(
        keys(&actual["receipts"][0]),
        keys(&fixture["payload"]["receipts"][0])
    );
}

/// A valid receipt from the JSON file older daemons left beside SQLite.
pub(crate) const LEGACY_RECEIPT_JSON: &[u8] = br#"{"schema_version":1,"receipts":[{
    "uploaded_at":"2026-09-30T00:00:00Z","outcome":"transport_error","http_status":null,
    "server_request_id":null,"retry_after_seconds":null,"source":"pi","batch_item_count":7,
    "accepted_count":0,"accepted_entities":[],"unchanged_entities":[],"conflict_entities":[],
    "rejected_entities":[]
}]}"#;

#[test]
fn legacy_json_alone_does_not_create_or_populate_history() {
    let dir = temp_dir();
    let filename = "snapshot_upload_receipts.json";
    let legacy = dir.join(filename);
    let filenames = || {
        let mut names = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    std::fs::write(&legacy, LEGACY_RECEIPT_JSON).unwrap();
    let failures = ROWS_NOT_WRITTEN_HERE.with(std::cell::Cell::get);

    let empty = read(&dir, 10, None, None).unwrap();
    assert!(empty.receipts.is_empty());
    assert!(!empty.state_path_present);
    assert!(!upload_history_path(&dir).exists());
    assert_eq!(filenames(), [filename]);
    assert_eq!(std::fs::read(&legacy).unwrap(), LEGACY_RECEIPT_JSON);

    let deferred = defer();
    append_transport_error(&dir, SourceKind::Codex, 3).unwrap();
    drop(deferred);
    restart(&dir);
    let page = read(&dir, 10, None, None).unwrap();
    assert!(page.state_path_present);
    assert_eq!(page.receipts.len(), 1);
    assert_eq!(page.receipts[0].source, SourceKind::Codex);
    assert_eq!(page.receipts[0].batch_item_count, 3);
    assert_eq!(filenames(), [filename, "snapshots"]);
    assert_eq!(std::fs::read(&legacy).unwrap(), LEGACY_RECEIPT_JSON);
    assert_eq!(ROWS_NOT_WRITTEN_HERE.with(std::cell::Cell::get), failures);
}

#[test]
fn a_locked_or_unwritable_history_never_holds_or_slows_an_upload() {
    // Another holder of the history's owner lock: an append gives up within
    // the busy bound and the upload goes on.
    let dir = temp_dir();
    std::fs::create_dir_all(dir.join("snapshots")).unwrap();
    let owner = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(sidecar(&upload_history_path(&dir), ".owner"))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let started = Instant::now();
    assert!(append_transport_error(&dir, SourceKind::Codex, 1).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    // A deferred page write with the file locked returns normally.
    {
        let _scope = defer();
        append_transport_error(&dir, SourceKind::Codex, 99).unwrap();
    }
    drop(owner);
    restart(&dir);
    append_transport_error(&dir, SourceKind::Codex, 5).unwrap();
    assert_eq!(read(&dir, 500, None, None).unwrap().receipts.len(), 1);
    // An unwritable support directory: appends fail, nothing panics.
    let blocked = temp_dir();
    std::fs::write(blocked.join("snapshots"), b"not a directory").unwrap();
    assert!(append_transport_error(&blocked, SourceKind::Pi, 1).is_err());
    let scope = defer();
    append_transport_error(&blocked, SourceKind::Pi, 1).unwrap();
    drop(scope);
}

#[test]
fn a_held_history_file_counts_every_row_it_could_not_write() {
    let dir = temp_dir();
    // A second handle holds the history's owner lock.
    let held = open(&dir);
    let here = || ROWS_NOT_WRITTEN_HERE.with(std::cell::Cell::get);
    let (mine, process) = (here(), HISTORY_ROWS_NOT_WRITTEN.load(Ordering::Relaxed));
    let started = Instant::now();
    {
        let _page = defer();
        for n in 0..3 {
            // Recording never refuses the upload.
            append_transport_error(&dir, SourceKind::Codex, n).unwrap();
        }
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(here() - mine, 3, "every row not written is counted");
    assert!(HISTORY_ROWS_NOT_WRITTEN.load(Ordering::Relaxed) - process >= 3);
    drop(held);
    let response = read(&dir, 500, None, None).unwrap();
    assert!(response.receipts.is_empty());
    assert!(response.history_rows_not_written >= Some(3));
}

#[test]
fn deferred_rows_are_written_once_the_page_save_returns() {
    let dir = temp_dir();
    let page = defer();
    append_transport_error(&dir, SourceKind::Codex, 1).unwrap();
    append_transport_error(&dir, SourceKind::Codex, 2).unwrap();
    assert!(!upload_history_path(&dir).exists(), "nothing written yet");
    drop(page);
    assert_eq!(read(&dir, 500, None, None).unwrap().receipts.len(), 2);
    // An early return drops the scope too and still writes the attempt.
    let page = defer();
    append_transport_error(&dir, SourceKind::Codex, 3).unwrap();
    assert_eq!(read(&dir, 500, None, None).unwrap().receipts.len(), 2);
    drop(page);
    let kept = read(&dir, 500, None, None).unwrap();
    assert_eq!(
        kept.receipts
            .iter()
            .map(|r| r.batch_item_count)
            .collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    // Outside any scope a row is written at once.
    append_transport_error(&dir, SourceKind::Codex, 4).unwrap();
    assert_eq!(read(&dir, 500, None, None).unwrap().receipts.len(), 4);
}

#[test]
fn query_plans_use_the_rowid_and_named_indexes() {
    let dir = temp_dir();
    let store = open(&dir);
    let plan = |sql: &str| {
        let mut statement = store
            .conn_for_test()
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        // Plans do not depend on the values; bind every parameter as NULL.
        let nulls = vec![rusqlite::types::Null; statement.parameter_count()];
        statement
            .query_map(rusqlite::params_from_iter(nulls), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" | ")
    };
    for (name, sql) in QUERIES_FOR_TEST {
        let plan = plan(sql);
        eprintln!("upload_history_plan {name}: {plan}");
        assert!(
            !plan.contains("SCAN upload_history"),
            "{name} scans the table: {plan}"
        );
        match name {
            "page" => {
                assert!(plan.contains("INTEGER PRIMARY KEY"), "{plan}");
                assert!(!plan.contains("TEMP B-TREE"), "{plan}");
            }
            "page_source" => {
                assert!(plan.contains("upload_history_src"), "{plan}");
                assert!(!plan.contains("TEMP B-TREE"), "{plan}");
            }
            "page_since" => assert!(plan.contains("upload_history_at"), "{plan}"),
            "expire" => {
                assert!(plan.contains("upload_history_at"), "{plan}");
                assert!(plan.contains("upload_history_src"), "{plan}");
            }
            _ => unreachable!(),
        }
    }
}

/// The receipt schema released builds (up to 0.1.244) create, verbatim from
/// the released history.rs (lines 26-42).
const OLD_SCHEMA: &str = "
CREATE TABLE upload_history(
 seq INTEGER PRIMARY KEY,
 uploaded_at_ns INTEGER NOT NULL,
 source TEXT NOT NULL,
 entity_count INTEGER NOT NULL CHECK(entity_count >= 0),
 value_version INTEGER NOT NULL CHECK(value_version BETWEEN 1 AND 4294967295),
 value_digest BLOB NOT NULL CHECK(length(value_digest)=16),
 row_checksum BLOB NOT NULL CHECK(length(row_checksum)=16),
 value BLOB NOT NULL CHECK(length(value) BETWEEN 1 AND 67108864)
) STRICT;
CREATE INDEX upload_history_at ON upload_history(uploaded_at_ns);
CREATE INDEX upload_history_src ON upload_history(source, seq);
CREATE TABLE ring_imported(
 value_digest BLOB PRIMARY KEY CHECK(length(value_digest)=16)
) STRICT, WITHOUT ROWID;
PRAGMA user_version=1;";
/// Released builds' append statements, verbatim from the historical history.rs
/// (lines 43 and 46).
const OLD_INSERT: &str = "INSERT INTO upload_history(uploaded_at_ns,source,entity_count,value_version,value_digest,row_checksum,value) VALUES(?1,?2,?3,?4,?5,?6,?7)";
const OLD_EXPIRE: &str = "DELETE FROM upload_history INDEXED BY upload_history_at WHERE uploaded_at_ns < ?1 AND seq < (SELECT MAX(h.seq) FROM upload_history AS h INDEXED BY upload_history_src WHERE h.source = upload_history.source)";

// The receipt DDL above is also the v0.1.268/v0.1.271/v0.1.272 receipt
// DDL plus its version pragma. These tags open with the same additive Cloud DDL.
const RELEASED_CLOUD_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS cloud_task_acks(
 scope_key BLOB NOT NULL CHECK(length(scope_key)=32),
 entity_key TEXT NOT NULL CHECK(length(entity_key) BETWEEN 1 AND 128),
 semantic_digest BLOB NOT NULL CHECK(length(semantic_digest)=32),
 head_etag TEXT CHECK(head_etag IS NULL OR length(head_etag)=64),
 acked_at_unix INTEGER NOT NULL,
 expires_at_unix INTEGER NOT NULL,
 PRIMARY KEY(scope_key, entity_key)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cloud_task_acks_expiry ON cloud_task_acks(expires_at_unix);
CREATE TABLE IF NOT EXISTS cloud_collector_state(
 scope_key BLOB PRIMARY KEY CHECK(length(scope_key)=32),
 crawl_completed_date TEXT
) STRICT, WITHOUT ROWID;";
const RELEASED_PAGE: &str = "SELECT seq,uploaded_at_ns,source,entity_count,value_version,value_digest,row_checksum,value FROM upload_history WHERE seq < ?1 ORDER BY seq DESC LIMIT ?2";

const CHECKPOINT_SCOPE: [u8; 32] = [6; 32];
const CHECKPOINT_DIGEST: [u8; 32] = [9; 32];
const CHECKPOINT_DATE: &str = "2026-11-11";
const CHECKPOINT_TIME: i64 = 1_800_000_000;

fn assert_cloud_checkpoint(store: &mut Store, key: &str, head: &str) {
    assert_eq!(
        store
            .cloud_read_acks(&CHECKPOINT_SCOPE, &[key], CHECKPOINT_TIME)
            .unwrap()[key],
        CloudAck {
            digest: CHECKPOINT_DIGEST,
            head_etag: Some(head.into()),
        }
    );
    assert_eq!(
        store
            .cloud_crawl_completed_date(&CHECKPOINT_SCOPE)
            .unwrap()
            .as_deref(),
        Some(CHECKPOINT_DATE)
    );
}

// These release fixtures cover the v1 plain JSON representation. Freeze the
// sub-512-byte branch and its digest/checksum.
fn released_v1_hashes(at_ns: i64, source: &str, count: i64, json: &[u8]) -> ([u8; 16], [u8; 16]) {
    assert!(json.len() < 512);
    let mut digest = Sha256::new();
    digest.update(b"ottto.scan-index.state-v2.value.v1\0");
    digest.update(1_u32.to_be_bytes());
    digest.update(json);
    let digest: [u8; 16] = digest.finalize()[..16].try_into().unwrap();

    let mut checksum = Sha256::new();
    checksum.update(b"ottto.upload-history.row.v1\0");
    checksum.update(at_ns.to_be_bytes());
    checksum.update((source.len() as u64).to_be_bytes());
    checksum.update(source.as_bytes());
    checksum.update(count.to_be_bytes());
    checksum.update(1_u32.to_be_bytes());
    checksum.update(digest);
    (digest, checksum.finalize()[..16].try_into().unwrap())
}

fn insert_released_v1_receipt(conn: &rusqlite::Connection, at_ns: i64, items: u64) -> i64 {
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ns))
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    let json = format!(
        r#"{{"uploaded_at":"{at}","outcome":"transport_error","http_status":null,"server_request_id":null,"retry_after_seconds":null,"source":"codex","batch_item_count":{items},"accepted_count":0,"accepted_entities":[],"unchanged_entities":[],"conflict_entities":[],"rejected_entities":[]}}"#
    );
    let (digest, checksum) = released_v1_hashes(at_ns, "codex", 0, json.as_bytes());
    conn.execute(
        OLD_INSERT,
        rusqlite::params![
            at_ns,
            "codex",
            0,
            1,
            &digest[..],
            &checksum[..],
            json.as_bytes()
        ],
    )
    .unwrap();
    conn.last_insert_rowid()
}

// Decode the fixture's plain JSON using the current receipt DTO.
fn read_released_v1_receipts(conn: &rusqlite::Connection) -> Vec<(i64, SourceKind, u64)> {
    conn.prepare(RELEASED_PAGE)
        .unwrap()
        .query_map([i64::MAX, 10], |row| {
            let json: Vec<u8> = row.get(7)?;
            let source: String = row.get(2)?;
            assert_eq!(row.get::<_, u32>(4)?, 1);
            let (digest, checksum) = released_v1_hashes(row.get(1)?, &source, row.get(3)?, &json);
            assert_eq!(row.get::<_, Vec<u8>>(5)?, digest);
            assert_eq!(row.get::<_, Vec<u8>>(6)?, checksum);
            let receipt: UploadReceiptV1 = serde_json::from_slice(&json).unwrap();
            assert_eq!(crate::source_slug(&receipt.source), source);
            Ok((row.get(0)?, receipt.source, receipt.batch_item_count))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Released builds' open predicate, copied from the historical history.rs
/// (lines 192-200): `match version { 0 => create, USER_VERSION (1) => {},
/// _ => bail!("upload_history_schema_refused") }`. It never checks tables.
fn old_build_accepts(version: i64) -> bool {
    matches!(version, 0 | 1)
}

fn history_path(dir: &Path) -> PathBuf {
    Store::path(&dir.join("snapshots"))
}

fn user_version(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// (type, name, sql) of every schema object, by name.
fn objects(conn: &rusqlite::Connection) -> Vec<(String, String, String)> {
    conn.prepare(
        "SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .unwrap()
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

fn receipt_objects(conn: &rusqlite::Connection) -> Vec<(String, String, String)> {
    let mut all = objects(conn);
    all.retain(|(_, name, _)| !name.starts_with("cloud_"));
    all
}

/// Every stored receipt column, exactly, in append order.
fn raw_receipts(conn: &rusqlite::Connection) -> Vec<String> {
    conn.prepare("SELECT seq||'|'||uploaded_at_ns||'|'||source||'|'||entity_count||'|'||value_version||'|'||hex(value_digest)||'|'||hex(row_checksum)||'|'||hex(value) FROM upload_history ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// [behaviour] A new file is `user_version` 1 with the receipt and cloud tables.
#[test]
fn fresh_history_is_version_one_with_every_table() {
    let dir = temp_dir();
    let store = open(&dir);
    assert_eq!(user_version(store.conn_for_test()), 1);
    let names = objects(store.conn_for_test())
        .into_iter()
        .map(|(_, name, _)| name)
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "cloud_collector_state",
            "cloud_task_acks",
            "cloud_task_acks_expiry",
            "ring_imported",
            "upload_history",
            "upload_history_at",
            "upload_history_src",
        ]
    );
}

/// [regress] A version-1 file a released build wrote (receipt tables only)
/// gains the cloud tables at open without a version change; its receipt rows
/// and definitions stay byte-identical, and the cloud cache works on it.
#[test]
fn released_version_one_history_gains_cloud_tables_and_keeps_its_version() {
    let donor = temp_dir();
    {
        let mut store = open(&donor);
        store.append(&row(T0, SourceKind::Codex, 3), T0).unwrap();
        store
            .append(&row(T0 + DAY_NS, SourceKind::Pi, 2), T0 + DAY_NS)
            .unwrap();
    }
    let dir = temp_dir();
    let path = history_path(&dir);
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir.join("snapshots"))
            .unwrap();
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let (old_rows, old_objects) = {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=WAL;")
            .unwrap();
        conn.execute_batch(&format!("BEGIN;{OLD_SCHEMA}COMMIT;"))
            .unwrap();
        conn.execute(
            "ATTACH ?1 AS donor",
            [history_path(&donor).to_str().unwrap()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO upload_history SELECT * FROM donor.upload_history; DETACH donor;",
        )
        .unwrap();
        assert_eq!(user_version(&conn), 1);
        (raw_receipts(&conn), objects(&conn))
    };
    assert_eq!(old_rows.len(), 2);

    let mut store = open(&dir);
    let conn = store.conn_for_test();
    assert_eq!(user_version(conn), 1);
    assert_eq!(raw_receipts(conn), old_rows);
    assert_eq!(receipt_objects(conn), old_objects);
    let fresh = temp_dir();
    assert_eq!(receipt_objects(open(&fresh).conn_for_test()), old_objects);
    assert_eq!(objects(conn).len(), old_objects.len() + 3);
    assert_eq!(all(&store).len(), 2);

    let scope = [7_u8; 32];
    let other_scope = [8_u8; 32];
    let key = format!("hmac-sha256:{}", "ab".repeat(32));
    let etag = "c".repeat(64);
    let now = 1_800_000_000_i64;
    store
        .cloud_commit(
            &scope,
            &[CloudAckWrite {
                entity_key: &key,
                digest: [1; 32],
                head_etag: Some(&etag),
            }],
            Some("2026-07-21"),
            now,
        )
        .unwrap();
    assert_eq!(
        store.cloud_read_acks(&scope, &[key.as_str()], now).unwrap()[&key],
        CloudAck {
            digest: [1; 32],
            head_etag: Some(etag.clone()),
        }
    );
    assert!(store
        .cloud_read_acks(&other_scope, &[key.as_str()], now)
        .unwrap()
        .is_empty());
    // Entries expire 30 days after their ACK.
    assert!(store
        .cloud_read_acks(&scope, &[key.as_str()], now + 30 * 24 * 60 * 60)
        .unwrap()
        .is_empty());
    assert_eq!(
        store.cloud_crawl_completed_date(&scope).unwrap().as_deref(),
        Some("2026-07-21")
    );
    assert_eq!(all(&store).len(), 2);
    drop(store);

    // A second open is a no-op: same version, rows and ACKs.
    let mut store = open(&dir);
    assert_eq!(user_version(store.conn_for_test()), 1);
    assert_eq!(raw_receipts(store.conn_for_test()), old_rows);
    assert_eq!(
        store
            .cloud_read_acks(&scope, &[key.as_str()], now)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(raw_receipts(store.conn_for_test()), old_rows);
}

/// The previously released v1 history already holds both receipts and Cloud state.
#[test]
fn released_v1_history_with_cloud_state_survives_upgrade_and_append() {
    use std::os::unix::fs::DirBuilderExt;

    let dir = temp_dir();
    let path = history_path(&dir);
    let key = format!("hmac-sha256:{}", "ab".repeat(32));
    let head = "c".repeat(64);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.join("snapshots"))
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let (seq, old_rows, old_objects) = {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=WAL;")
            .unwrap();
        conn.execute_batch(&format!("BEGIN;{OLD_SCHEMA}{RELEASED_CLOUD_SCHEMA}COMMIT;"))
            .unwrap();
        let seq = insert_released_v1_receipt(&conn, T0, 3);
        conn.execute(
            "INSERT INTO cloud_task_acks(scope_key,entity_key,semantic_digest,head_etag,acked_at_unix,expires_at_unix) VALUES(?1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                &CHECKPOINT_SCOPE[..],
                key,
                &CHECKPOINT_DIGEST[..],
                head,
                CHECKPOINT_TIME,
                CHECKPOINT_TIME + 30 * 24 * 60 * 60,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cloud_collector_state(scope_key,crawl_completed_date) VALUES(?1,?2)",
            rusqlite::params![&CHECKPOINT_SCOPE[..], CHECKPOINT_DATE],
        )
        .unwrap();
        (seq, raw_receipts(&conn), objects(&conn))
    };

    let mut store = open(&dir);
    assert_eq!(raw_receipts(store.conn_for_test()), old_rows);
    assert_eq!(all(&store), [(seq, SourceKind::Codex, 3)]);
    let next = store
        .append(&row(T0 + DAY_NS, SourceKind::Pi, 2), T0 + DAY_NS)
        .unwrap();
    assert!(next > seq);
    assert_eq!(
        all(&store),
        [(next, SourceKind::Pi, 2), (seq, SourceKind::Codex, 3)]
    );
    assert_cloud_checkpoint(&mut store, &key, &head);
    assert!(store
        .cloud_read_acks(&[8; 32], &[key.as_str()], CHECKPOINT_TIME)
        .unwrap()
        .is_empty());
    let conn = store.conn_for_test();
    assert_eq!(user_version(conn), 1);
    assert_eq!(objects(conn), old_objects);
    assert_eq!(&raw_receipts(conn)[..1], old_rows.as_slice());
    assert_eq!(read_released_v1_receipts(conn), all(&store));
}

/// [regress] A version-2 file (written only by unreleased builds) opens,
/// returns to version 1 and keeps its receipt and cloud rows; any other
/// version is refused and left unchanged.
#[test]
fn version_two_history_returns_to_version_one_and_others_are_refused() {
    let dir = temp_dir();
    let scope = [5_u8; 32];
    let key = format!("hmac-sha256:{}", "cd".repeat(32));
    let now = 1_800_000_000_i64;
    let rows = {
        let mut store = open(&dir);
        store.append(&row(T0, SourceKind::Codex, 3), T0).unwrap();
        store
            .cloud_commit(
                &scope,
                &[CloudAckWrite {
                    entity_key: &key,
                    digest: [4; 32],
                    head_etag: None,
                }],
                Some("2026-11-11"),
                now,
            )
            .unwrap();
        store
            .conn_for_test()
            .execute_batch("PRAGMA user_version=2;")
            .unwrap();
        raw_receipts(store.conn_for_test())
    };
    let mut store = open(&dir);
    assert_eq!(user_version(store.conn_for_test()), 1);
    assert_eq!(raw_receipts(store.conn_for_test()), rows);
    assert_eq!(all(&store).len(), 1);
    assert_eq!(
        store.cloud_read_acks(&scope, &[key.as_str()], now).unwrap()[&key],
        CloudAck {
            digest: [4; 32],
            head_etag: None,
        }
    );
    assert_eq!(
        store.cloud_crawl_completed_date(&scope).unwrap().as_deref(),
        Some("2026-11-11")
    );
    assert!(old_build_accepts(user_version(store.conn_for_test())));

    store
        .conn_for_test()
        .execute_batch("PRAGMA user_version=3;")
        .unwrap();
    drop(store);
    assert!(Store::open(&history_path(&dir)).is_err());
    let conn = rusqlite::Connection::open(history_path(&dir)).unwrap();
    assert_eq!(user_version(&conn), 3);
}

/// [regress] The v0.1.268 reader and append SQL work on a history this build wrote.
#[test]
fn released_builds_open_and_append_to_a_history_this_build_wrote() {
    let dir = temp_dir();
    let key = format!("hmac-sha256:{}", "ef".repeat(32));
    let head = "d".repeat(64);
    let (old, seq, current) = {
        let mut store = open(&dir);
        let old = store
            .append(
                &row(T0 - RETENTION_NS, SourceKind::Codex, 1),
                T0 - RETENTION_NS,
            )
            .unwrap();
        let seq = store.append(&row(T0, SourceKind::Codex, 3), T0).unwrap();
        store
            .cloud_commit(
                &CHECKPOINT_SCOPE,
                &[CloudAckWrite {
                    entity_key: &key,
                    digest: CHECKPOINT_DIGEST,
                    head_etag: Some(&head),
                }],
                Some(CHECKPOINT_DATE),
                CHECKPOINT_TIME,
            )
            .unwrap();
        (old, seq, raw_receipts(store.conn_for_test()).pop().unwrap())
    };

    let path = history_path(&dir);
    let mut conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(user_version(&conn), 1);
    // The floor admits 0, 1 and 2. On an initialized v1 file, open only adds
    // any missing Cloud tables. Its page reader checks both v1 digests.
    conn.execute_batch(RELEASED_CLOUD_SCHEMA).unwrap();
    assert_eq!(
        read_released_v1_receipts(&conn),
        [(seq, SourceKind::Codex, 3), (old, SourceKind::Codex, 1)]
    );
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let next = insert_released_v1_receipt(&tx, T0 + DAY_NS, 2);
    assert!(next > seq);
    assert_eq!(
        tx.execute(OLD_EXPIRE, [T0 + DAY_NS - RETENTION_NS])
            .unwrap(),
        1
    );

    let digest = &[0x42_u8; 16][..];
    const SEEN: &str = "SELECT 1 FROM ring_imported WHERE value_digest=?1";
    const MARK: &str = "INSERT OR IGNORE INTO ring_imported(value_digest) VALUES(?1)";
    assert!(!tx.prepare_cached(SEEN).unwrap().exists([digest]).unwrap());
    assert_eq!(tx.execute(MARK, [digest]).unwrap(), 1);
    assert_eq!(tx.execute(MARK, [digest]).unwrap(), 0);
    tx.commit().unwrap();
    assert!(conn.prepare_cached(SEEN).unwrap().exists([digest]).unwrap());
    let expected = [(next, SourceKind::Codex, 2), (seq, SourceKind::Codex, 3)];
    assert_eq!(read_released_v1_receipts(&conn), expected);
    assert_eq!(raw_receipts(&conn)[0], current);
    assert_eq!(user_version(&conn), 1);
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    drop(conn);

    let mut store = open(&dir);
    assert_eq!(user_version(store.conn_for_test()), 1);
    assert_eq!(all(&store), expected);
    assert_cloud_checkpoint(&mut store, &key, &head);
}

/// [behaviour] Expired cloud rows are pruned a bounded page per commit.
#[test]
fn expired_cloud_acks_are_pruned_in_bounded_pages() {
    let dir = temp_dir();
    let mut store = open(&dir);
    let scope = [3_u8; 32];
    let keys = (0..450)
        .map(|index| format!("hmac-sha256:{index:064x}"))
        .collect::<Vec<_>>();
    let writes = keys
        .iter()
        .map(|key| CloudAckWrite {
            entity_key: key,
            digest: [2; 32],
            head_etag: None,
        })
        .collect::<Vec<_>>();
    store.cloud_commit(&scope, &writes, None, 0).unwrap();
    let count = |store: &Store| -> i64 {
        store
            .conn_for_test()
            .query_row("SELECT count(*) FROM cloud_task_acks", [], |r| r.get(0))
            .unwrap()
    };
    let later = 31 * 24 * 60 * 60;
    store.cloud_commit(&scope, &[], None, later).unwrap();
    assert_eq!(count(&store), 250);
    store.cloud_commit(&scope, &[], None, later).unwrap();
    store.cloud_commit(&scope, &[], None, later).unwrap();
    assert_eq!(count(&store), 0);
}

#[test]
fn cloud_query_plans_use_the_primary_key_and_expiry_index() {
    let dir = temp_dir();
    let store = open(&dir);
    for (name, sql) in CLOUD_QUERIES_FOR_TEST {
        let mut statement = store
            .conn_for_test()
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let nulls = vec![rusqlite::types::Null; statement.parameter_count()];
        let plan = statement
            .query_map(rusqlite::params_from_iter(nulls), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" | ");
        eprintln!("cloud_ack_plan {name}: {plan}");
        assert!(!plan.contains("SCAN cloud_"), "{name} scans: {plan}");
        let index = if name == "expired" {
            "USING COVERING INDEX cloud_task_acks_expiry (expires_at_unix<?)"
        } else {
            "USING PRIMARY KEY"
        };
        assert!(plan.contains(index), "{name}: {plan}");
    }
}

/// [behaviour] A fixed provider page reads and retains the same ACK working
/// set at 1x/10x/100x history. Historical cache rows never hydrate a graph.
#[test]
fn cloud_cache_history_does_not_expand_the_active_page() {
    let mut active_heap = None;
    for history_rows in [200, 2_000, 20_000] {
        let dir = temp_dir();
        let mut store = open(&dir);
        let scope = [9_u8; 32];
        let keys = (0..history_rows)
            .map(|index| format!("hmac-sha256:{index:064x}"))
            .collect::<Vec<_>>();
        let etag = "e".repeat(64);
        let writes = keys
            .iter()
            .map(|key| CloudAckWrite {
                entity_key: key,
                digest: [3; 32],
                head_etag: Some(&etag),
            })
            .collect::<Vec<_>>();
        store.cloud_commit(&scope, &writes, None, 0).unwrap();
        let active_keys = keys[..20].to_vec();
        drop(writes);
        drop(keys);
        let page = active_keys.iter().map(String::as_str).collect::<Vec<_>>();
        let probe = crate::local_resource_diagnostics::StateV2Probe::begin();
        let found = store.cloud_read_acks(&scope, &page, 0).unwrap();
        let observed = probe.finish();
        let (cpu_us, steady, peak) = (
            observed.cpu_us,
            observed.end.rss_bytes,
            observed.peak.rss_bytes,
        );
        assert_eq!(found.len(), page.len());
        let heap = found.capacity() * std::mem::size_of::<(String, CloudAck)>()
            + found
                .iter()
                .map(|(key, ack)| {
                    key.capacity() + ack.head_etag.as_ref().map_or(0, String::capacity)
                })
                .sum::<usize>();
        assert_eq!(*active_heap.get_or_insert(heap), heap);
        eprintln!(
            "{}",
            serde_json::json!({
                "cloud_cache_resource_receipt": 1,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "seed": 0,
                "history_rows": history_rows,
                "active_rows": found.len(),
                "retained_page_bytes": heap,
                "parent_cpu_us": cpu_us,
                "parent_steady_bytes": steady,
                "parent_peak_bytes": peak,
                "cli_calls": 0,
                "scope": "indexed ACK read only; provider and mixed local workload not measured"
            })
        );
    }
}
