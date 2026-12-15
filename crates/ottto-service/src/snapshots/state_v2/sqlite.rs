//! The sole module allowed to open the v2 database or issue SQLite SQL.
use super::*;
use anyhow::{bail, ensure, Context};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, OptionalExtension};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) mod history;
mod maintenance;
mod migrations;
mod references;
use crate::local_resource_diagnostics::cache_lifecycle::{add, add_logical_writes, Event};
use maintenance::{MaintenanceStats, PurgePolicy, TRUNCATE_INTERVAL, TRUNCATE_RETRY};

fn sample_pager_writes(conn: &Connection, counter: Event) {
    let (mut pages, mut high) = (0, 0);
    // SAFETY: the connection owns this live handle; page size is verified at open.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_db_status64(
            conn.handle(),
            rusqlite::ffi::SQLITE_DBSTATUS_CACHE_WRITE,
            &mut pages,
            &mut high,
            1,
        )
    };
    if rc == rusqlite::ffi::SQLITE_OK && pages >= 0 {
        add(counter, (pages as u64).saturating_mul(4096));
    }
    let mut bytes = 0;
    // Reset CACHE_WRITE first: TEMPBUF_SPILL shares the TEMP pager count.
    // SAFETY: the connection owns this live handle, as above.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_db_status64(
            conn.handle(),
            rusqlite::ffi::SQLITE_DBSTATUS_TEMPBUF_SPILL,
            &mut bytes,
            &mut high,
            1,
        )
    };
    if rc == rusqlite::ffi::SQLITE_OK && bytes > 0 {
        add(Event::SqliteTempbufSpillBytes, bytes as u64);
    }
}

// Default SQLite mmap ceiling: an optimisation ceiling, not a data limit.
const MMAP_BYTES: i64 = 2_147_418_112;
const CACHE_KIB: i64 = -8192;
const BUSY: Duration = Duration::from_millis(100);
/// How long a store open waits for a just-released owner. A unit-test binary
/// spawns processes from other tests' threads at any moment, and each spawn
/// can hold a copy of the released descriptor until its exec, so tests wait
/// longer than the daemon, which keeps `BUSY`. The upload history never
/// waits longer than `BUSY`: a held history must not slow an upload.
#[cfg(not(test))]
const OWNER_RELEASE_WAIT: Duration = BUSY;
#[cfg(test)]
const OWNER_RELEASE_WAIT: Duration = Duration::from_secs(2);
const PAGE_HEADERS: usize = 128;
const JOURNAL_LIMIT_BYTES: i64 = 16 * 1024 * 1024;
const _: () = assert!(
    (JOURNAL_LIMIT_BYTES as u64) < WAL_PASSIVE_BYTES && WAL_PASSIVE_BYTES < WAL_ALARM_BYTES
);

impl Table {
    fn name(self) -> &'static str {
        match self {
            Self::Meta => "control",
            Self::Records => "records",
            Self::RequestSets => "shared_values",
        }
    }
    fn keys(self) -> &'static [&'static str] {
        match self {
            Self::Meta => &["name"],
            Self::Records => &["kind", "key_bytes", "position"],
            Self::RequestSets => &["class", "id"],
        }
    }
}
fn schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(include_str!("sqlite/migrations/revision_1.sql"))?;
    Ok(())
}
impl RowKey {
    fn table(&self) -> Table {
        match self {
            Self::Meta(_) => Table::Meta,
            Self::Record { .. } => Table::Records,
            Self::RequestSet(_) => Table::RequestSets,
        }
    }
    fn values(&self) -> Result<Vec<SqlValue>> {
        admit_key(self)?;
        let number = |n| -> Result<SqlValue> {
            Ok(SqlValue::Integer(
                i64::try_from(n).context("state_v2_number_admission")?,
            ))
        };
        Ok(match self {
            Self::Meta(name) => vec![SqlValue::Text(name.clone())],
            Self::Record {
                kind,
                key_bytes,
                position,
            } => vec![
                SqlValue::Text(kind.name().into()),
                SqlValue::Blob(key_bytes.clone()),
                number(*position)?,
            ],
            Self::RequestSet(id) => vec![SqlValue::Text("request_hash_set".into()), number(*id)?],
        })
    }
}
fn projection(table: Table) -> &'static str {
    match table {
        Table::Meta=>"name,value_version,value,row_checksum",
        Table::Records=>"kind,key_bytes,position,value_version,header,value_digest,row_checksum,value_bytes,chunk_count",
        Table::RequestSets=>"class,id,lookup_hash,ref_count,value_version,value_digest,row_checksum,value_bytes,chunk_count",
    }
}
fn control_header(name: String, version: u32, value: &[u8], checksum: [u8; 16]) -> Result<Header> {
    ensure!(
        name.len() <= KEY_BYTES
            && value.len() as u64 <= CONTROL_BYTES
            && control_checksum(&name, version, value) == checksum,
        "state_v2_control_checksum"
    );
    ensure!(
        version == 1 && control_name(&name),
        "scan_index_representation_refused"
    );
    let mut digest = value_digest_start(version);
    digest.update(value);
    Ok(Header {
        key: RowKey::Meta(name),
        fixed: Fixed::None,
        value_version: version,
        digest: integrity(digest),
        row_checksum: checksum,
        len: value.len() as u64,
        parts: 0,
    })
}
fn header(table: Table, row: &rusqlite::Row<'_>) -> rusqlite::Result<Header> {
    fn convert(table: Table, row: &rusqlite::Row<'_>) -> Result<Header> {
        fn bounded<'a>(row: &'a rusqlite::Row<'_>, at: usize, cap: usize) -> Result<&'a [u8]> {
            let b = row.get_ref(at)?.as_blob()?;
            ensure!(b.len() <= cap, "state_v2_header_admission");
            Ok(b)
        }
        fn text(row: &rusqlite::Row<'_>, at: usize, cap: usize) -> Result<String> {
            let b = row.get_ref(at)?.as_str()?;
            ensure!(b.len() <= cap, "state_v2_key_admission");
            Ok(b.to_owned())
        }
        if table == Table::Meta {
            let name = text(row, 0, KEY_BYTES)?;
            let v = row.get(1)?;
            let bytes = bounded(row, 2, CONTROL_BYTES as usize)?;
            return control_header(name, v, bytes, row.get(3)?);
        }
        let key = if table == Table::Records {
            RowKey::record(
                &text(row, 0, 255)?,
                bounded(row, 1, KEY_BYTES)?.to_vec(),
                row.get(2)?,
            )?
        } else {
            ensure!(
                text(row, 0, 255)? == "request_hash_set",
                "scan_index_representation_refused"
            );
            RowKey::RequestSet(row.get(1)?)
        };
        let version: u32 = row.get(if table == Table::Records { 3 } else { 4 })?;
        ensure!(
            value_version_supported(&key, version),
            "scan_index_representation_refused"
        );
        let shared = if table == Table::RequestSets {
            Some((row.get(2)?, row.get(3)?))
        } else {
            None
        };
        let bytes = if table == Table::Records
            && row.get_ref(4)?.data_type() != rusqlite::types::Type::Null
        {
            Some(bounded(row, 4, HEADER_BYTES)?)
        } else {
            None
        };
        let h = Header {
            key: key.clone(),
            fixed: decode_projection(&key, bytes, shared)?,
            value_version: version,
            digest: row.get(5)?,
            row_checksum: row.get(6)?,
            len: row.get(7)?,
            parts: row.get(8)?,
        };
        // Nothing may consume the decoded projection until this succeeds.
        ensure!(row_checksum(&h)? == h.row_checksum, "state_v2_row_checksum");
        admit_header(&h.key, &h.fixed)?;
        ensure!(
            h.len <= value_cap(&h.key)
                && h.parts <= 256
                && (h.parts == 0 && h.len <= INLINE_BYTES as u64
                    || h.parts > 0
                        && h.len > INLINE_BYTES as u64
                        && u64::from(h.parts) == h.len.div_ceil(PART_BYTES as u64)),
            "state_v2_value_shape"
        );
        Ok(h)
    }
    convert(table, row)
        .inspect(|_| super::telemetry::decoded(0, 1, 0))
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                error.reallocate_into_boxed_dyn_error_without_backtrace(),
            )
        })
}
fn predicate(table: Table) -> String {
    table
        .keys()
        .iter()
        .enumerate()
        .map(|(i, key)| format!("{key}=?{}", i + 1))
        .collect::<Vec<_>>()
        .join(" AND ")
}
fn get(conn: &Connection, key: &RowKey) -> Result<Option<Header>> {
    let table = key.table();
    let sql = format!(
        "SELECT {} FROM {} WHERE {}",
        projection(table),
        table.name(),
        predicate(table)
    );
    Ok(conn
        .prepare_cached(&sql)?
        .query_row(params_from_iter(key.values()?), |r| header(table, r))
        .optional()?)
}
#[derive(Clone)]
struct ChunkOwner {
    table: &'static str,
    kind: String,
    key: Vec<u8>,
    position: u64,
}
fn chunk_owner(key: &RowKey) -> Result<ChunkOwner> {
    Ok(match key {
        RowKey::Record {
            kind,
            key_bytes,
            position,
        } => ChunkOwner {
            table: "records",
            kind: kind.name().into(),
            key: key_bytes.clone(),
            position: *position,
        },
        RowKey::RequestSet(id) => ChunkOwner {
            table: "shared_values",
            kind: "request_hash_set".into(),
            key: id.to_be_bytes().to_vec(),
            position: 0,
        },
        RowKey::Meta(_) => bail!("state_v2_control_has_no_chunks"),
    })
}
fn owner_key_bytes(key: &RowKey) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    for v in key.values()? {
        match v {
            SqlValue::Text(s) => {
                b.push(1);
                b.extend_from_slice(&(s.len() as u64).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            SqlValue::Blob(v) => {
                b.push(2);
                b.extend_from_slice(&(v.len() as u64).to_be_bytes());
                b.extend_from_slice(&v);
            }
            SqlValue::Integer(n) => {
                b.push(3);
                b.extend_from_slice(&n.to_be_bytes());
            }
            _ => bail!("state_v2_key_shape"),
        }
    }
    Ok(b)
}
fn delete_chunks(conn: &Connection, key: &RowKey) -> Result<()> {
    if !matches!(key, RowKey::Meta(_)) {
        let o = chunk_owner(key)?;
        conn.execute("DELETE FROM value_chunks WHERE owner_table=?1 AND owner_kind=?2 AND owner_key=?3 AND position=?4",params![o.table,o.kind,o.key,o.position])?;
    }
    Ok(())
}
fn read_piece(conn: &Connection, h: &Header, part: u64) -> Result<Vec<u8>> {
    if h.parts == 0 {
        let table = h.key.table();
        let col = if table == Table::Meta {
            "value"
        } else {
            "inline_value"
        };
        Ok(conn
            .prepare_cached(&format!(
                "SELECT {col} FROM {} WHERE {}",
                table.name(),
                predicate(table)
            ))?
            .query_row(params_from_iter(h.key.values()?), |r| {
                let b = r.get_ref(0)?.as_blob()?;
                if b.len()
                    > if table == Table::Meta {
                        CONTROL_BYTES as usize
                    } else {
                        INLINE_BYTES
                    }
                {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                Ok(b.to_vec())
            })?)
    } else {
        let o = chunk_owner(&h.key)?;
        Ok(conn.prepare_cached("SELECT chunk FROM value_chunks WHERE owner_table=?1 AND owner_kind=?2 AND owner_key=?3 AND position=?4 AND chunk_no=?5")?
        .query_row(params![o.table,o.kind,o.key,o.position,part],|r|{let b=r.get_ref(0)?.as_blob()?;if b.len()>PART_BYTES{return Err(rusqlite::Error::InvalidQuery);}Ok(b.to_vec())}).inspect(|_| super::telemetry::decoded(0, 0, 1))?)
    }
}

pub(super) struct Sqlite {
    conn: Option<Connection>,
    pager_counter: Option<Event>,
    path: PathBuf,
    import: bool,
    debt: bool,
    reload: bool,
    purge_policy: PurgePolicy,
    stats: MaintenanceStats,
    last_purge_attempt: Option<Instant>,
    /// When the daily between-passes TRUNCATE is next due; `None` is due
    /// now. In memory only. The daemon exits without closing its stores, so
    /// a WAL left by an earlier process makes it due at once.
    next_truncate: Option<Instant>,
    last_collection_check: Option<(SystemTime, Instant)>,
    recovery_attempts_left: u8,
    paths: PathExtractor,
    references: ReferenceExtractor,
    // Keep DB identity separate from ownership: Darwin flock conflicts with
    // SQLite's fcntl locks on the same inode. Both fds outlive the connection.
    owner: File,
    _owner_lock: File,
    clean: bool,
    save_failure: Option<Hold>,
}
pub(super) struct Txn<'a> {
    store: &'a mut Sqlite,
    write: bool,
    finished: bool,
    removed_keys: BTreeSet<RowKey>,
    original_paths: BTreeMap<RowKey, BTreeSet<String>>,
    path_bytes: usize,
    shared_erasure: bool,
    bookkeeping_erasure: bool,
    failed: bool,
    record_delta: i64,
    progress_delta: i64,
    file_delta: i64,
    dirty_bytes: u64,
    estimated_pages: u64,
    dirty_rows: u64,
    /// Charged (rows, bytes) per record kind, `meta` or `shared_set`.
    kinds: BTreeMap<String, (u64, u64)>,
}
impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if self.write && !self.store.import {
                let bytes = self.store.wal_bytes();
                self.store.stats.observe_wal(bytes);
                telemetry::save_work(self.dirty_rows, self.dirty_bytes);
            }
            // SQLite journal OFF cannot promise rollback. An aborted import
            // transaction invalidates the entire unpublished file.
            if self.write && self.store.import {
                self.store.reload = true;
            }
            if let Some(conn) = self.store.conn.as_ref() {
                // FULL/IOERR/NOMEM may already have rolled the transaction
                // back, so ROLLBACK then fails harmlessly. Only a refused
                // ROLLBACK of a still-open transaction leaves state unknown.
                if conn.execute_batch("ROLLBACK").is_err() && !conn.is_autocommit() {
                    self.store.reload = true;
                }
            }
        }
    }
}

// Import and published paths share one stable sidecar; never unlink it during
// retry cleanup or lock SQLite's DB/WAL/SHM inodes. CheckpointLock serializes
// publication/reopen and explicit erasure outside this connection's lifetime.
fn lock_owner(path: &Path, wait: Duration) -> Result<File> {
    let db = if path.extension().is_some_and(|ext| ext == "import") {
        path.with_extension("")
    } else {
        path.to_owned()
    };
    let path = sidecar(&db, ".owner");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    private_file(&path)?;
    // A flock belongs to the open file description, which a concurrent fork
    // shares until the child execs. A just-released owner can therefore look
    // busy for a moment; keep retrying for about `wait` before reporting it.
    let started = Instant::now();
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        ensure!(
            io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
                && started.elapsed() < wait,
            "state_v2_exclusive_owner_busy"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let owned = file.metadata()?;
    let named = fs::symlink_metadata(&path)?;
    ensure!(
        same_object(&owned, &named) && owned.nlink() == 1,
        "state_v2_object_changed"
    );
    private_file(&path)?;
    Ok(file)
}

/// Two metadata reads name the same filesystem object.
fn same_object(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn private_file(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0,
        "state_v2_unsafe_file"
    );
    Ok(())
}
pub(super) fn private_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("state_v2_unsafe_parent"))?;
    for ancestor in parent.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        ensure!(
            m.is_dir() && !m.file_type().is_symlink(),
            "state_v2_unsafe_parent"
        );
    }
    let m = fs::symlink_metadata(parent)?;
    ensure!(
        m.uid() == unsafe { libc::geteuid() },
        "state_v2_unsafe_parent"
    );
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
pub(crate) fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
pub(in crate::snapshots) fn sqlite_uri(path: &Path, query: &str) -> Result<String> {
    use std::os::unix::ffi::OsStrExt;
    ensure!(path.is_absolute(), "state_v2_absolute_path_required");
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~".contains(byte) {
            uri.push(*byte as char);
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}")?;
        }
    }
    uri.push('?');
    uri.push_str(query);
    Ok(uri)
}
/// The WAL sidecar's length: 0 when absent, `None` when unreadable.
fn wal_len(path: &Path) -> Option<u64> {
    match fs::symlink_metadata(sidecar(path, "-wal")) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => Some(m.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(0),
        _ => None,
    }
}
/// True when an earlier process left WAL frames, or the length is unknown.
fn inherited_wal(path: &Path) -> bool {
    wal_len(path) != Some(0)
}
/// Who checkpoints the WAL. Custody stores checkpoint explicitly between
/// cycles; the upload history file relies on SQLite's page-count
/// autocheckpoint, plus one TRUNCATE a day from its appends.
#[derive(Clone, Copy)]
enum Checkpoint {
    Manual,
    Auto(i64),
}
/// SQL exposes sqlite3_libversion/sourceid from the linked engine, not the
/// OS installation. Refuse an accidental older link before using a store.
fn linked_engine() -> Result<()> {
    ensure!(
        rusqlite::version_number() >= 3_051_003,
        "state_v2_sqlite_version"
    );
    Ok(())
}
fn settings(conn: &Connection, import: bool) -> Result<()> {
    linked_engine()?;
    let engine: (String, String) =
        conn.query_row("SELECT sqlite_version(), sqlite_source_id()", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    super::telemetry::event(
        "sqlite_engine",
        &serde_json::json!({"version":engine.0,"source_id":engine.1,"bundled":true}),
    );
    pragmas(conn, import, Checkpoint::Manual)
}
/// Set and verify every durability and resource PRAGMA of one connection.
fn pragmas(conn: &Connection, import: bool, checkpoint: Checkpoint) -> Result<()> {
    let autocheckpoint = match checkpoint {
        Checkpoint::Manual => 0,
        Checkpoint::Auto(pages) => pages,
    };
    conn.set_prepared_statement_cache_capacity(32);
    conn.busy_timeout(BUSY)?;
    conn.execute_batch(&format!("PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON; PRAGMA secure_delete=ON; PRAGMA wal_autocheckpoint={autocheckpoint}; PRAGMA journal_size_limit={JOURNAL_LIMIT_BYTES}; PRAGMA cache_size={CACHE_KIB}; PRAGMA mmap_size={MMAP_BYTES}; PRAGMA temp_store=FILE; PRAGMA soft_heap_limit=50331648;"))?;
    for (name, expected) in [
        ("synchronous", 2_i64),
        ("fullfsync", 1),
        ("checkpoint_fullfsync", 1),
        ("secure_delete", 1),
        ("wal_autocheckpoint", autocheckpoint),
        ("journal_size_limit", JOURNAL_LIMIT_BYTES),
        ("cache_size", CACHE_KIB),
        ("mmap_size", MMAP_BYTES),
        ("temp_store", 1),
    ] {
        let actual: i64 = conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))?;
        ensure!(actual == expected, "state_v2_pragma_refused");
    }
    let soft: i64 = conn.query_row("PRAGMA soft_heap_limit", [], |row| row.get(0))?;
    ensure!(
        soft > 0 && soft <= 50_331_648,
        "state_v2_soft_heap_limit_refused"
    );
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    ensure!(
        mode == if import { "off" } else { "wal" },
        "state_v2_journal_refused"
    );
    ensure!(
        conn.query_row("PRAGMA page_size", [], |r| r.get::<_, u64>(0))? == 4096,
        "state_v2_page_size_refused"
    );
    Ok(())
}

impl Sqlite {
    fn sample_pager_writes(&self) {
        if let (Some(conn), Some(counter)) = (&self.conn, self.pager_counter) {
            sample_pager_writes(conn, counter);
        }
    }
    /// A store over a just-opened connection; only `import` differs by route.
    fn fresh(conn: Connection, path: &Path, import: bool, owner: File, owner_lock: File) -> Self {
        Self {
            conn: Some(conn),
            pager_counter: None,
            path: path.into(),
            import,
            debt: false,
            reload: false,
            purge_policy: PurgePolicy::default(),
            stats: MaintenanceStats::default(),
            last_purge_attempt: None,
            next_truncate: (!inherited_wal(path)).then(|| Instant::now() + TRUNCATE_INTERVAL),
            last_collection_check: None,
            recovery_attempts_left: 0,
            paths: kinds::private_paths,
            references: kinds::references,
            owner,
            _owner_lock: owner_lock,
            clean: false,
            save_failure: None,
        }
    }
    /// Journal OFF is confined to an unpublished O_EXCL .import database. A
    /// failed/partial import is discarded, never recovered or published.
    pub(super) fn create_import(path: &Path) -> Result<Self> {
        ensure!(
            path.as_os_str()
                .to_string_lossy()
                .ends_with(".v2.sqlite.import"),
            "state_v2_import_path"
        );
        private_parent(path)?;
        let owner_lock = lock_owner(path, OWNER_RELEASE_WAIT)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        file.sync_all()?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=OFF;")?;
        settings(&conn, true)?;
        migrations::run(&conn)?;
        private_file(path)?;
        let owned = file.metadata()?;
        let named = fs::symlink_metadata(path)?;
        ensure!(same_object(&owned, &named), "state_v2_object_changed");
        let mut store = Self::fresh(conn, path, true, file, owner_lock);
        store.control("limits", &StorageLimits::current())?;
        super::telemetry::event("schema_layout", &"four_tables");
        Ok(store)
    }
    fn mark_dirty(&mut self) -> Result<()> {
        if self.clean {
            // FULL + fullfsync COMMIT precedes any subsequent graph mutation.
            self.control("phase", &1_u8)?;
            self.clean = false;
        }
        Ok(())
    }
    /// Between passes: commit the clean marker (FULL + fullfsync) unless
    /// checkpoint debt remains. The WAL is not truncated here; maintenance
    /// checkpoints it by size. Committed frames behind the marker replay at
    /// the next open, and any later write first commits `phase` 1.
    pub(super) fn clean_checkpoint(&mut self) -> Result<()> {
        if !self.clean && !self.debt {
            self.control("phase", &0_u8)?;
            self.clean = true;
        }
        Ok(())
    }
    pub(super) fn stamp(&self) -> Result<(u64, u64)> {
        migrations::check_current(self.conn()?)?;
        migrations::writer_supported(self.conn()?)?;
        let named = fs::symlink_metadata(&self.path)?;
        let owned = self.owner.metadata()?;
        ensure!(same_object(&named, &owned), "state_v2_object_changed");
        Ok((
            self.read_control::<u64>("generation")?
                .context("state_v2_generation_missing")?,
            self.conn()?
                .query_row("PRAGMA data_version", [], |r| r.get(0))?,
        ))
    }
    /// Stream the chunk-closure check and row census without retaining headers.
    /// Normal reads and writes fetch only their touched keys from SQLite.
    pub(super) fn audit_headers(&mut self) -> Result<()> {
        let mut total_parts = 0_u64;
        let mut rows = 0_u64;
        let mut progress_rows = 0_u64;
        let mut files = 0_u64;
        for table in Table::ALL {
            let mut after = None;
            loop {
                let page = scan(
                    self.conn()?,
                    RowPrefix { table },
                    after.as_ref(),
                    PAGE_HEADERS,
                )?;
                if page.is_empty() {
                    break;
                }
                after = page.last().map(|h| h.key.clone());
                for header in page {
                    total_parts = total_parts
                        .checked_add(u64::from(header.parts))
                        .context("state_v2_part_count")?;
                    let progress = table == Table::Records && progress::owned(&header.key);
                    rows += u64::from(table == Table::Records && !progress);
                    progress_rows += u64::from(progress);
                    files += u64::from(
                        matches!(&header.key,RowKey::Record{kind,..} if kind.name()=="file.progress"),
                    );
                    self.stats.max_value_bytes = self.stats.max_value_bytes.max(header.len);
                }
            }
        }
        let actual: u64 = self
            .conn()?
            .query_row("SELECT count(*) FROM value_chunks", [], |r| r.get(0))?;
        ensure!(actual == total_parts, "state_v2_orphan_parts");
        self.stats.record_rows = rows;
        self.stats.progress_rows = progress_rows;
        self.stats.file_rows = files;
        self.stats.records_alarm = rows > 200_000;
        self.stats.files_alarm = files > 50_000;
        self.stats.value_size_alarm = self.stats.max_value_bytes > 4 * 1024 * 1024;
        Ok(())
    }
    /// This connection's state is unknown (failed open-transaction ROLLBACK,
    /// published/ambiguous COMMIT, erasure commit failure): reopen it.
    pub(super) fn reload_required(&self) -> bool {
        self.reload
    }
    fn conn(&self) -> Result<&Connection> {
        ensure!(!self.reload, "current_index_requires_reload");
        self.conn
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("state_v2_connection_unavailable"))
    }
    pub(super) fn probe(path: &Path, identity: &super::Identity) -> Result<()> {
        private_file(path)?;
        let probe = Connection::open_with_flags(
            sqlite_uri(path, "mode=ro&immutable=1")?,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        probe.busy_timeout(BUSY)?;
        if migrations::revision(&probe)? > migrations::REVISION {
            super::telemetry::event("newer_schema_refused", &1);
            bail!(super::Hold::NewerSchema);
        }
        let actual: super::Identity = read_json(&probe, &RowKey::Meta("identity".into()))?
            .ok_or_else(|| anyhow::anyhow!("state_v2_identity_missing"))?;
        ensure!(actual == *identity, "state_v2_foreign_binding");
        Ok(())
    }
    /// Immutable identity probe must precede a read-write open, WAL recovery,
    /// settings changes, and SHM creation. The expected identity comes from the
    /// independently read fence, never from the candidate database.
    pub(super) fn open(path: &Path, identity: &super::Identity) -> Result<Self> {
        Self::open_gated(path, identity, |_| Ok(()))
    }
    /// `open`, with `gate` reading the validated store before its first write.
    pub(super) fn open_gated(
        path: &Path,
        identity: &super::Identity,
        gate: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        ensure!(
            identity.format == FORMAT,
            "scan_index_representation_refused"
        );
        private_file(path)?;
        for suffix in ["-wal", "-shm"] {
            let p = sidecar(path, suffix);
            if p.try_exists()? {
                private_file(&p)?;
            }
        }
        private_parent(path)?;
        let owner_lock = lock_owner(path, OWNER_RELEASE_WAIT)?;
        let (conn, file) = Self::open_locked(path, identity, None, false)?;
        super::telemetry::event("schema_layout", &"four_tables");
        let mut store = Self::fresh(conn, path, false, file, owner_lock);
        gate(&mut store)?;
        use super::super::scan_index_persistence::Source;
        store.pager_counter = Some(match identity.binding.source {
            Source::Claude => Event::ClaudePagerBytes,
            Source::Codex => Event::CodexPagerBytes,
            Source::Pi => Event::PiPagerBytes,
        });
        // Hydrate reads through read_value, which verifies each checksum once.
        // Reconstruct required maintenance from durable purge metadata/size;
        // a nonzero allocated WAL by itself is not a checkpoint debt.
        store.maintenance(false)?;
        store.control("phase", &1_u8)?;
        // Runtime loads re-emit any separate save/custody hold after hydration.
        super::telemetry::event("hold", &"none");
        Ok(store)
    }
    /// The shared database/connection validation (identity, generation,
    /// schema, writer capability, limits, WAL mode, quick_check), under an
    /// owner lock the caller holds. `open`'s outer checks (format, parent
    /// privacy, the owner lock) are not re-run here. The erasure swap also
    /// runs it on its copy, with an expected generation and a forced
    /// quick_check, before that copy can replace the store.
    pub(super) fn open_locked(
        path: &Path,
        identity: &super::Identity,
        expected: Option<u64>,
        force_quick_check: bool,
    ) -> Result<(Connection, File)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let before = file.metadata()?;
        Self::probe(path, identity)?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let after = fs::symlink_metadata(path)?;
        ensure!(same_object(&before, &after), "state_v2_object_changed");
        migrations::supported(&conn)?;
        settings(&conn, false)?;
        migrations::run(&conn)?;
        validate_schema(&conn)?;
        migrations::writer_supported(&conn)?;
        ensure!(
            read_json::<StorageLimits>(&conn, &RowKey::Meta("limits".into()))?
                == Some(StorageLimits::current()),
            "state_v2_limits"
        );
        let generation: u64 = read_json(&conn, &RowKey::Meta("generation".into()))?
            .ok_or_else(|| anyhow::anyhow!("state_v2_generation_missing"))?;
        ensure!(
            generation >= identity.fence_generation,
            "state_v2_generation_rollback"
        );
        ensure!(
            expected.is_none_or(|g| g == generation),
            "state_v2_generation_changed"
        );
        if force_quick_check || read_json::<u8>(&conn, &RowKey::Meta("phase".into()))? != Some(0) {
            let pages: u64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            quick_check(
                &conn,
                maintenance::size_budget(before.len().max(pages.saturating_mul(4096)), 10),
            )?;
        }
        Ok((conn, file))
    }
    pub(super) fn finish_import(mut self) -> Result<()> {
        ensure!(self.import, "state_v2_not_import");
        // The importer read-back proof verifies values before publication.
        self.control("phase", &0_u8)?;
        self.conn()?.execute_batch("PRAGMA journal_mode=WAL;")?;
        self.import = false;
        settings(self.conn()?, false)?;
        // No committed WAL payload exists: the complete journal-off import is
        // already in the main file, including its write-once identity rows.
        let conn = self.conn.take().expect("checked connection");
        conn.close().map_err(|(_, error)| error)?;
        File::open(&self.path)?.sync_all()?;
        Ok(())
    }
    pub(super) fn control<T: Serialize>(&mut self, name: &str, value: &T) -> Result<()> {
        if name != "phase" {
            self.mark_dirty()?;
        }
        ensure!(!pl(&RowKey::Meta(name.into())), "state_v2_control_class");
        let conn = self.conn()?;
        migrations::begin_write(conn)?;
        (|| {
            let mut tx = Txn {
                store: self,
                write: true,
                finished: false,
                removed_keys: BTreeSet::new(),
                original_paths: BTreeMap::new(),
                path_bytes: 0,
                shared_erasure: false,
                bookkeeping_erasure: false,
                failed: false,
                record_delta: 0,
                progress_delta: 0,
                file_delta: 0,
                dirty_bytes: 0,
                estimated_pages: 0,
                dirty_rows: 0,
                kinds: BTreeMap::new(),
            };
            tx.put(RowInput {
                value_version: 1,
                key: &RowKey::Meta(name.into()),
                fixed: &Fixed::None,
                value: &control_json(value)?,
            })?;
            tx.store.conn()?.execute_batch("COMMIT")?;
            tx.finished = true;
            Ok(())
        })()
    }
    pub(super) fn read_control<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<T>> {
        read_json(self.conn()?, &RowKey::Meta(name.into()))
    }
    fn wal_bytes(&self) -> Option<u64> {
        wal_len(&self.path)
    }
    #[cfg(test)]
    pub(super) fn validate_references(&self) -> Result<()> {
        references::verify_counts(self.conn()?, self.references)
    }
    #[cfg(test)]
    pub(super) fn validate_parts(&mut self) -> Result<()> {
        let conn = self.conn()?;
        // A bounded row scan verifies all owner lengths/digests. The separate
        // closure scan rejects orphan parts instead of silently adopting/GCing.
        let mut total_parts = 0_u64;
        for table in Table::ALL {
            let mut after = None;
            loop {
                let page = scan(conn, RowPrefix { table }, after.as_ref(), PAGE_HEADERS)?;
                if page.is_empty() {
                    break;
                }
                for h in &page {
                    if let Fixed::RequestSet { refs, .. } = &h.fixed {
                        ensure!(
                            *refs > 0 && *refs <= i64::MAX as u64,
                            "state_v2_reference_count"
                        );
                    }
                    read_value(conn, h, &mut io::sink())?;
                    total_parts = total_parts
                        .checked_add(h.parts as u64)
                        .ok_or_else(|| anyhow::anyhow!("state_v2_part_count"))?;
                }
                after = page.last().map(|h| h.key.clone());
            }
        }
        let actual: u64 = conn.query_row("SELECT count(*) FROM value_chunks", [], |r| r.get(0))?;
        ensure!(actual == total_parts, "state_v2_orphan_parts");
        Ok(())
    }
}

impl Sqlite {
    pub(super) fn begin(&mut self, mode: TxnMode) -> Result<Txn<'_>> {
        if mode == TxnMode::Write {
            telemetry::row_cap_reset();
            self.save_failure = None;
            self.mark_dirty()?;
            self.stats.erasure_pending_marks = 0;
            self.stats.dirty_rows_per_save = 0;
            self.stats.encoded_bytes_per_save = 0;
            self.maintenance_unprinted()?;
        }
        if mode == TxnMode::Write {
            migrations::begin_write(self.conn()?)?;
        } else {
            self.conn()?.execute_batch("BEGIN")?;
        }
        Ok(Txn {
            store: self,
            write: mode == TxnMode::Write,
            finished: false,
            removed_keys: BTreeSet::new(),
            original_paths: BTreeMap::new(),
            path_bytes: 0,
            shared_erasure: false,
            bookkeeping_erasure: false,
            failed: false,
            record_delta: 0,
            progress_delta: 0,
            file_delta: 0,
            dirty_bytes: 0,
            estimated_pages: 0,
            dirty_rows: 0,
            kinds: BTreeMap::new(),
        })
    }
    pub(super) fn checkpoint(&mut self, mode: CheckpointMode) -> CheckpointResult {
        // A purge truncates the WAL before its copy, inside `vacuum`.
        if mode == CheckpointMode::Purge {
            let vacuum =
                add_logical_writes(Event::ErasureVacuumLogicalWriteBytes, || self.vacuum());
            if let Ok(result) = vacuum {
                return result;
            }
            self.stats.checkpoint(mode, CheckpointState::Failed);
            return CheckpointResult {
                state: CheckpointState::Failed,
                log_frames: None,
                checkpointed_frames: None,
                wal_bytes: self.wal_bytes(),
            };
        }
        add_logical_writes(Event::SqliteCheckpointLogicalWriteBytes, || {
            self.wal_checkpoint(mode)
        })
    }
    /// One WAL checkpoint; TRUNCATE completes only with a zero-length WAL.
    fn wal_checkpoint(&mut self, mode: CheckpointMode) -> CheckpointResult {
        let command = match mode {
            CheckpointMode::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            CheckpointMode::Purge | CheckpointMode::IdleReclaim => {
                "PRAGMA wal_checkpoint(TRUNCATE)"
            }
        };
        let tuple = self.conn().and_then(|conn| {
            Ok(conn.query_row(command, [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?)
        });
        let bytes = self.wal_bytes();
        self.stats.observe_wal(bytes);
        let (state, log, done) = match tuple {
            Ok((busy, log, done)) => {
                let empty = log == -1 && done == -1;
                let complete = busy == 0
                    && (empty || log >= 0 && done == log)
                    && (mode == CheckpointMode::Passive && bytes.is_some()
                        || mode != CheckpointMode::Passive && bytes == Some(0));
                (
                    if complete {
                        CheckpointState::Complete
                    } else if busy != 0 {
                        CheckpointState::Busy
                    } else {
                        CheckpointState::Partial
                    },
                    u64::try_from(log).ok(),
                    u64::try_from(done).ok(),
                )
            }
            Err(_) => (CheckpointState::Failed, None, None),
        };
        if let Some(done) = done {
            add(Event::SqliteCheckpointReportedPages, done);
        }
        if mode == CheckpointMode::Purge && state != CheckpointState::Complete {
            self.erasure_failed(if state == CheckpointState::Busy {
                "busy"
            } else {
                "truncate"
            });
        }
        self.stats.checkpoint(mode, state);
        if let (Some(log), Some(done)) = (log, done) {
            telemetry::wal_checkpoint_counts(log, done);
        }
        CheckpointResult {
            state,
            log_frames: log,
            checkpointed_frames: done,
            wal_bytes: bytes,
        }
    }
}

fn scan(
    conn: &Connection,
    prefix: RowPrefix,
    after: Option<&RowKey>,
    limit: usize,
) -> Result<Vec<Header>> {
    ensure!(limit <= PAGE_HEADERS, "state_v2_header_page_admission");
    let table = prefix.table;
    ensure!(
        after.map_or(true, |key| key.table() == table),
        "state_v2_prefix_key"
    );
    let keys = table.keys().join(",");
    let mut values = after.map(RowKey::values).transpose()?.unwrap_or_default();
    let filter = if after.is_some() {
        let placeholders = (1..=values.len())
            .map(|n| format!("?{n}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(" WHERE ({keys}) > ({placeholders})")
    } else {
        String::new()
    };
    values.push(SqlValue::Integer(limit as i64));
    let sql = format!(
        "SELECT {} FROM {}{filter} ORDER BY {keys} LIMIT ?{}",
        projection(table),
        table.name(),
        values.len()
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut rows = stmt.query(params_from_iter(values))?;
    let mut page = Vec::with_capacity(limit);
    while let Some(row) = rows.next()? {
        let h = header(table, row)?;
        page.push(h);
    }
    Ok(page)
}

fn scan_record_range(
    conn: &Connection,
    kind: &RecordKind,
    after: Option<&RowKey>,
    limit: usize,
) -> Result<Vec<Header>> {
    ensure!(limit <= PAGE_HEADERS, "state_v2_header_page_admission");
    let mut values = vec![SqlValue::Text(kind.name().into())];
    let mut filter = String::from("kind=?1");
    if let Some(after) = after {
        let RowKey::Record {
            kind: k,
            key_bytes,
            position,
        } = after
        else {
            bail!("state_v2_prefix_key")
        };
        ensure!(
            k == kind && key_bytes.len() <= KEY_BYTES,
            "state_v2_prefix_key"
        );
        let n = values.len() + 1;
        values.push(SqlValue::Blob(key_bytes.clone()));
        values.push(SqlValue::Integer(i64::try_from(*position)?));
        filter.push_str(&format!(" AND (key_bytes,position)>(?{n},?{})", n + 1));
    }
    record_headers(conn, &filter, values, "key_bytes,position", limit)
}
fn scan_record_key(
    conn: &Connection,
    kind: &RecordKind,
    key_bytes: &[u8],
    after_position: Option<u64>,
    limit: usize,
) -> Result<Vec<Header>> {
    ensure!(limit <= PAGE_HEADERS, "state_v2_header_page_admission");
    let mut values = vec![
        SqlValue::Text(kind.name().into()),
        SqlValue::Blob(key_bytes.to_vec()),
    ];
    let mut filter = String::from("kind=?1 AND key_bytes=?2");
    if let Some(position) = after_position {
        values.push(SqlValue::Integer(i64::try_from(position)?));
        filter.push_str(" AND position>?3");
    }
    record_headers(conn, &filter, values, "position", limit)
}
fn record_headers(
    conn: &Connection,
    filter: &str,
    mut values: Vec<SqlValue>,
    order: &str,
    limit: usize,
) -> Result<Vec<Header>> {
    values.push(SqlValue::Integer(limit as i64));
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {} FROM records WHERE {filter} ORDER BY {order} LIMIT ?{}",
        projection(Table::Records),
        values.len()
    ))?;
    let rows = stmt.query_map(params_from_iter(values), |r| header(Table::Records, r))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn read_value(conn: &Connection, h: &Header, out: &mut dyn Write) -> Result<()> {
    let (stored, expanded) = verified_value(conn, h)?;
    drop(expanded);
    out.write_all(&stored)?;
    super::telemetry::decoded(1, 0, 0);
    Ok(())
}
/// `read_value`'s checks, moving the verified buffer out instead of copying
/// it. The bytes never exceed the row's cap: a control value is bounded by
/// `read_piece`, a record by its checked header length.
fn read_owned(conn: &Connection, h: &Header) -> Result<ValueRead> {
    let read = match verified_value(conn, h)? {
        (_, Some(expanded)) => ValueRead::Expanded(expanded),
        (stored, None) => ValueRead::Stored(stored),
    };
    super::telemetry::decoded(1, 0, 0);
    Ok(read)
}
/// The row's stored bytes after every shape, length and digest check, with
/// the expansion the digest check hashed, if it expanded one.
fn verified_value(conn: &Connection, h: &Header) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    ensure!(h.len <= value_cap(&h.key), "state_v2_value_shape");
    if let RowKey::Meta(name) = &h.key {
        let bytes = read_piece(conn, h, 0)?;
        ensure!(
            control_checksum(name, h.value_version, &bytes) == h.row_checksum,
            "state_v2_control_checksum"
        );
        super::telemetry::row_read(bytes.len(), None);
        return Ok((bytes, None));
    }
    // Every Header is verified when it is read or built; the value stays bound
    // to it by the length and digest checks below.
    debug_assert!(
        row_checksum(h).is_ok_and(|c| c == h.row_checksum),
        "state_v2_row_checksum"
    );
    let mut stored = Vec::new();
    let mut len = 0_u64;
    let mut consume = |bytes: &[u8]| -> Result<()> {
        len = len
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= h.len)
            .context("state_v2_part_length")?;
        stored.extend_from_slice(bytes);
        Ok(())
    };
    let o = chunk_owner(&h.key)?;
    // Even inline owners must have zero external pieces. Count is bounded by
    // the owner PK prefix; no whole-history integrity sweep is needed.
    let mut stmt=conn.prepare_cached("SELECT chunk_no,chunk FROM value_chunks WHERE owner_table=?1 AND owner_kind=?2 AND owner_key=?3 AND position=?4 ORDER BY chunk_no")?;
    let mut rows = stmt.query(params![o.table, o.kind, o.key, o.position])?;
    if h.parts == 0 {
        ensure!(
            h.len <= INLINE_BYTES as u64 && rows.next()?.is_none(),
            "state_v2_extra_parts"
        );
        consume(&read_piece(conn, h, 0)?)?;
    } else {
        ensure!(
            h.parts <= 256
                && h.len > INLINE_BYTES as u64
                && u64::from(h.parts) == h.len.div_ceil(PART_BYTES as u64),
            "state_v2_part_shape"
        );
        let mut part = 0_u16;
        while let Some(row) = rows.next()? {
            let ordinal: u16 = row.get(0)?;
            let bytes = row.get_ref(1)?.as_blob()?;
            ensure!(
                ordinal == part && part < h.parts && !bytes.is_empty() && bytes.len() <= PART_BYTES,
                "state_v2_part_shape"
            );
            ensure!(
                part + 1 == h.parts || bytes.len() == PART_BYTES,
                "state_v2_short_part"
            );
            consume(bytes)?;
            super::telemetry::decoded(0, 0, 1);
            part += 1;
        }
        ensure!(part == h.parts, "state_v2_missing_parts");
    }
    // The length is checked first; the digest's expansion can still err.
    let verified = if len == h.len {
        Some(codec::verified_digest(&h.key, h.value_version, &stored)?)
    } else {
        None
    };
    let Some((_, expanded)) = verified.filter(|(digest, _)| *digest == h.digest) else {
        bail!("state_v2_value_digest")
    };
    super::telemetry::row_read(stored.len(), expanded.as_ref().map(Vec::len));
    Ok((stored, expanded))
}

/// The semantic encoder owns path classification, including paths inside raw
/// holds and packed maps AND the primary key. Only actual PL strings are
/// emitted, through a bounded sink before allocation. No table field knowledge
/// belongs here. The default extractors use the semantic encoder.
pub(super) type PathExtractor =
    fn(&Header, &dyn Value, &mut dyn FnMut(&str) -> Result<()>) -> Result<()>;
pub(super) type ReferenceExtractor =
    fn(&Header, &dyn Value, &mut dyn FnMut(&RowKey) -> Result<()>) -> Result<()>;
struct StoredValue<'a> {
    conn: &'a Connection,
    header: &'a Header,
}
impl Value for StoredValue<'_> {
    fn write(&self, out: &mut dyn Write) -> Result<()> {
        read_value(self.conn, self.header, out)
    }
}
/// The committed generation, read without locks, WAL or any write.
#[cfg(test)]
pub(super) fn generation_for_test(path: &Path) -> u64 {
    let uri = format!("file:{}?immutable=1", path.display());
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(uri, flags).unwrap();
    read_json(&conn, &RowKey::Meta("generation".into()))
        .unwrap()
        .unwrap()
}
impl Sqlite {
    #[cfg(test)]
    pub(super) fn path_extractor(&mut self, paths: PathExtractor) {
        self.paths = paths;
    }
    #[cfg(test)]
    pub(super) fn reference_extractor(&mut self, refs: ReferenceExtractor) {
        self.references = refs;
    }
}
impl Sqlite {
    /// Authenticate the exact committed generation before saving.
    /// The caller retains source ownership through COMMIT.
    pub(super) fn validate_save(&mut self, identity: &Identity, generation: u64) -> Result<()> {
        self.save_failure = None;
        ensure!(self.stamp()?.0 == generation, Hold::ReloadRequired);
        let tx = self.begin(TxnMode::Read)?;
        migrations::check_current(tx.store.conn()?)?;
        migrations::writer_supported(tx.store.conn()?)?;
        ensure!(
            tx.store.read_control::<Identity>("identity")?.as_ref() == Some(identity)
                && tx.store.read_control::<u64>("generation")? == Some(generation),
            Hold::ReloadRequired
        );
        Ok(())
    }
    pub(super) fn save_row_attempts(&self) -> (u64, u64) {
        let stats = &self.stats;
        (stats.row_write_attempts, stats.row_delete_attempts)
    }
    pub(super) fn save_failure(&self) -> Option<Hold> {
        self.save_failure
    }
    pub(super) fn save_over_target(&self) -> bool {
        self.stats.dirty_rows_per_save > 5_000
            || self.stats.encoded_bytes_per_save > SAVE_TARGET_BYTES
    }
    fn record_save_error(&mut self, error: &anyhow::Error) {
        if self.save_failure.is_some() {
            return;
        }
        if disk_full(error) {
            self.save_failure = Some(Hold::SaveFull);
            telemetry::event("sqlite_full", &1);
        }
    }
}
fn engine_failure(error: &anyhow::Error, is: impl Fn(rusqlite::ErrorCode) -> bool) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<rusqlite::ffi::Error>()
            .is_some_and(|e| is(e.code))
            || cause
                .downcast_ref::<rusqlite::Error>()
                .and_then(rusqlite::Error::sqlite_error_code)
                .is_some_and(&is)
    })
}
pub(super) fn disk_full(error: &anyhow::Error) -> bool {
    engine_failure(error, |code| code == rusqlite::ErrorCode::DiskFull)
}
/// FULL/IOERR/NOMEM may already have rolled back the whole transaction.
fn systemic(error: &anyhow::Error) -> bool {
    engine_failure(error, |code| {
        matches!(
            code,
            rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::SystemIoFailure
                | rusqlite::ErrorCode::OutOfMemory
        )
    })
}
const SAVE_TARGET_BYTES: u64 = 32 * 1024 * 1024;
const PATH_DIFF_BUDGET_BYTES: usize = 32 * 1024 * 1024;
impl Txn<'_> {
    fn charge(&mut self, key: &RowKey, bytes: u64, rows: u64, pages: u64) -> Result<()> {
        if self.store.import {
            return Ok(());
        }
        let kind = match key {
            RowKey::Record { kind, .. } => kind.name(),
            RowKey::Meta(_) => "meta",
            RowKey::RequestSet(_) => "shared_set",
        };
        let tally = self.kinds.entry(kind.to_owned()).or_default();
        *tally = (tally.0.saturating_add(rows), tally.1.saturating_add(bytes));
        self.dirty_rows = self.dirty_rows.saturating_add(rows);
        self.dirty_bytes = self.dirty_bytes.saturating_add(bytes);
        self.estimated_pages = self.estimated_pages.saturating_add(pages);
        // Targets size the NEXT collection page; the complete dirty delta commits.
        Ok(())
    }
    fn admit_change(
        &mut self,
        key: &RowKey,
        bytes: u64,
        parts: u16,
        refs_only: bool,
    ) -> Result<()> {
        // Freshness bookkeeping never sizes the next collection page: neither
        // its rows nor the erasure epoch a save owes only for them.
        let epoch = matches!(key, RowKey::Meta(name) if name == "erasure_since" || name == "erasure_pending");
        if self.store.import
            || tail::bookkeeping(key)
            || (epoch && self.bookkeeping_erasure && !self.shared_erasure)
        {
            return Ok(());
        }
        let old = self.get(key)?;
        let old_bytes = if refs_only {
            0
        } else {
            old.as_ref().map_or(0, |h| h.len)
        };
        let old_parts = if refs_only {
            0
        } else {
            old.as_ref().map_or(0, |h| u64::from(h.parts))
        };
        let rows = 1 + old_parts + u64::from(parts);
        let key_bytes = owner_key_bytes(key)?.len() as u64;
        // Old/new values, chunk insertions/deletions, parent metadata,
        // tombstones and reference updates are all charged, including rewrites
        // of a key already touched in this transaction.
        let charged = bytes
            .saturating_add(old_bytes)
            .saturating_add(key_bytes.saturating_mul(2))
            .saturating_add(rows.saturating_mul(key_bytes + 512));
        let pages = charged.div_ceil(4096).saturating_mul(2).saturating_add(16);
        self.charge(key, charged, rows, pages)
    }
    fn remember_paths(&mut self, old: &Header) -> Result<()> {
        // Binary: no paths to extract. Its owner marks erasure explicitly.
        if tail::owned(&old.key) {
            return Ok(());
        }
        if matches!(old.key, RowKey::RequestSet(_)) {
            // Shared values are immutable evidence and may contain literal PL.
            // Conservatively mark every replacement/last-reference deletion;
            // this avoids buffering a 64 MiB set to discover one removed string.
            // Header-only refcount adjustments do not call remember_paths.
            self.shared_erasure = true;
            return Ok(());
        }
        // Once erasure is required, a remembered set cannot change the outcome.
        if self.shared_erasure || !pl(&old.key) || self.original_paths.contains_key(&old.key) {
            return Ok(());
        }
        let budget = self.store.purge_policy.path_diff_budget;
        let mut bytes = self
            .path_bytes
            .saturating_add(owner_key_bytes(&old.key)?.len().saturating_mul(2))
            .saturating_add(512);
        let mut over = bytes > budget;
        let mut paths = BTreeSet::new();
        if !over {
            (self.store.paths)(
                old,
                &StoredValue {
                    conn: self.store.conn()?,
                    header: old,
                },
                &mut |path| {
                    if !over && !paths.contains(path) {
                        bytes = bytes.saturating_add(path.len()).saturating_add(64);
                        over = bytes > budget;
                        if !over {
                            paths.insert(path.to_owned());
                        }
                    }
                    Ok(())
                },
            )?;
        }
        if over {
            // The diff budget bounds memory, never the save. Stop buffering and
            // require erasure as a detected removal would: over-erasing is safe.
            let rows = self.original_paths.len().saturating_add(1);
            self.shared_erasure = true;
            self.original_paths = BTreeMap::new();
            self.path_bytes = 0;
            telemetry::event(
                "path_diff_conservative",
                &serde_json::json!({ "bytes": bytes, "rows": rows }),
            );
            return Ok(());
        }
        // Remember empty sets too, so repeated changes extract at most once.
        self.path_bytes = bytes;
        self.original_paths.insert(old.key.clone(), paths);
        Ok(())
    }
    fn paths_removed(&mut self) -> Result<bool> {
        if self.shared_erasure {
            return Ok(true);
        }
        // Consume the admitted original set. New paths only remove candidates:
        // no second encoded graph/set is allocated during the final diff.
        for (key, mut old) in std::mem::take(&mut self.original_paths) {
            if old.is_empty() {
                continue;
            }
            if self.removed_keys.contains(&key) {
                return Ok(true);
            }
            let Some(header) = get(self.store.conn()?, &key)? else {
                return Ok(true);
            };
            (self.store.paths)(
                &header,
                &StoredValue {
                    conn: self.store.conn()?,
                    header: &header,
                },
                &mut |path| {
                    old.remove(path);
                    Ok(())
                },
            )?;
            if !old.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
fn read_json<T: serde::de::DeserializeOwned>(conn: &Connection, key: &RowKey) -> Result<Option<T>> {
    let Some(h) = get(conn, key)? else {
        return Ok(None);
    };
    // Controls only: identity and counters are explicitly small, independent
    // of corpus size. Large row hydration uses the streaming reader.
    ensure!(h.len <= 16 * 1024, "state_v2_control_admission");
    let mut encoded = Vec::with_capacity(h.len as usize);
    read_value(conn, &h, &mut encoded)?;
    Ok(Some(serde_json::from_slice(&encoded)?))
}

fn pl(key: &RowKey) -> bool {
    match key {
        RowKey::Meta(name) => !control_name(name),
        RowKey::RequestSet(_) => true,
        // Upload progress has no private-path extraction: deleting or
        // replacing it never owes erasure.
        RowKey::Record { .. } => !progress::owned(key),
    }
}
impl Transaction for Txn<'_> {
    fn get(&mut self, key: &RowKey) -> Result<Option<Header>> {
        admit_key(key)?;
        get(self.store.conn()?, key)
    }
    fn read_value(&mut self, h: &Header, out: &mut dyn Write) -> Result<()> {
        read_value(self.store.conn()?, h, out)
    }
    fn read_owned(&mut self, h: &Header) -> Result<ValueRead> {
        read_owned(self.store.conn()?, h)
    }
    fn put(&mut self, row: RowInput<'_>) -> Result<Header> {
        ensure!(self.write && !self.failed, "state_v2_transaction_refused");
        self.store.stats.row_write_attempts = self.store.stats.row_write_attempts.saturating_add(1);
        let result = (|| {
            let h = preflight(&row)?;
            if *row.key == RowKey::Meta("minimum_writer_capability".into()) {
                let next: u64 = serde_json::from_slice(row.value)?;
                let old = self
                    .store
                    .read_control::<u64>("minimum_writer_capability")?
                    .unwrap_or(0);
                ensure!(
                    next >= old && next <= migrations::WRITER_CAPABILITY,
                    "state_v2_writer_capability_order"
                );
            }
            let previous = self.get(row.key)?;
            if let Some(old) = &previous {
                if *old == h {
                    return Ok(h);
                }
                ensure!(
                    !matches!(row.key,RowKey::Meta(name) if matches!(name.as_str(),"identity"|"limits")),
                    "state_v2_identity_immutable"
                );
                // Integrity and privacy extraction use the original value even
                // for a header-only change. Both run before replacing chunks.
                read_value(self.store.conn()?, old, &mut io::sink())?;
                self.remember_paths(old)?;
            }
            self.admit_change(row.key, h.len, h.parts, false)?;
            delete_chunks(self.store.conn()?, row.key)?;
            self.removed_keys.remove(row.key);
            let conn = self.store.conn()?;
            // Rows are immutable encoded bytes: no replay, so no change check.
            let inline = if h.parts == 0 {
                Some(row.value.to_vec())
            } else {
                let owner = chunk_owner(row.key)?;
                let mut part = 0_u16;
                for chunk in row.value.chunks(PART_BYTES) {
                    conn.prepare_cached(
                        "INSERT INTO value_chunks(owner_table,owner_kind,owner_key,position,chunk_no,chunk) VALUES(?1,?2,?3,?4,?5,?6)",
                    )?
                    .execute(params![owner.table, owner.kind, owner.key, owner.position, part, chunk])?;
                    part += 1;
                }
                ensure!(part == h.parts, "state_v2_part_shape");
                None
            };
            let mut values = row.key.values()?;
            let table = row.key.table();
            let sql = match table {
                Table::Meta => {
                    values.extend([
                        SqlValue::Integer(h.value_version.into()),
                        SqlValue::Blob(inline.context("state_v2_control_shape")?),
                        SqlValue::Blob(h.row_checksum.to_vec()),
                    ]);
                    "INSERT INTO control(name,value_version,value,row_checksum) VALUES(?1,?2,?3,?4) ON CONFLICT(name) DO UPDATE SET value_version=excluded.value_version,value=excluded.value,row_checksum=excluded.row_checksum"
                }
                Table::Records => {
                    values.extend([
                        SqlValue::Integer(h.value_version.into()),
                        SqlValue::Null,
                        SqlValue::Blob(h.digest.to_vec()),
                        SqlValue::Blob(h.row_checksum.to_vec()),
                        SqlValue::Integer(h.len as i64),
                        SqlValue::Integer(h.parts.into()),
                        inline.map_or(SqlValue::Null, SqlValue::Blob),
                    ]);
                    "INSERT INTO records(kind,key_bytes,position,value_version,header,value_digest,row_checksum,value_bytes,chunk_count,inline_value) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(kind,key_bytes,position) DO UPDATE SET value_version=excluded.value_version,header=excluded.header,value_digest=excluded.value_digest,row_checksum=excluded.row_checksum,value_bytes=excluded.value_bytes,chunk_count=excluded.chunk_count,inline_value=excluded.inline_value"
                }
                Table::RequestSets => {
                    let Fixed::RequestSet { commitment, refs } = &h.fixed else {
                        bail!("state_v2_fixed_type")
                    };
                    values.extend([
                        SqlValue::Blob(commitment.to_vec()),
                        SqlValue::Integer(*refs as i64),
                        SqlValue::Integer(h.value_version.into()),
                        SqlValue::Blob(h.digest.to_vec()),
                        SqlValue::Blob(h.row_checksum.to_vec()),
                        SqlValue::Integer(h.len as i64),
                        SqlValue::Integer(h.parts.into()),
                        inline.map_or(SqlValue::Null, SqlValue::Blob),
                    ]);
                    "INSERT INTO shared_values(class,id,lookup_hash,ref_count,value_version,value_digest,row_checksum,value_bytes,chunk_count,inline_value) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(class,id) DO UPDATE SET lookup_hash=excluded.lookup_hash,ref_count=excluded.ref_count,value_version=excluded.value_version,value_digest=excluded.value_digest,row_checksum=excluded.row_checksum,value_bytes=excluded.value_bytes,chunk_count=excluded.chunk_count,inline_value=excluded.inline_value"
                }
            };
            conn.prepare_cached(sql)?
                .execute(params_from_iter(values))?;
            if previous.is_none() && table == Table::Records {
                if progress::owned(row.key) {
                    self.progress_delta += 1;
                } else {
                    self.record_delta += 1;
                }
                if matches!(row.key, RowKey::Record { kind, .. } if kind.name() == "file.progress")
                {
                    self.file_delta += 1;
                }
            }
            self.store.stats.max_value_bytes = self.store.stats.max_value_bytes.max(h.len);
            self.store.stats.value_size_alarm |= h.len > 4 * 1024 * 1024;
            Ok(h)
        })();
        if let Err(error) = &result {
            self.store.record_save_error(error);
        }
        self.failed |= result.is_err();
        result
    }
    fn delete(&mut self, key: &RowKey) -> Result<bool> {
        ensure!(self.write && !self.failed, "state_v2_transaction_refused");
        self.store.stats.row_delete_attempts =
            self.store.stats.row_delete_attempts.saturating_add(1);
        let result = (|| {
            ensure!(
                !matches!(key,RowKey::Meta(name) if matches!(name.as_str(),"identity"|"limits")),
                "state_v2_identity_immutable"
            );
            if let Some(old) = self.get(key)? {
                self.admit_change(key, 0, 0, false)?;
                self.remember_paths(&old)?;
            }
            let conn = self.store.conn()?;
            delete_chunks(conn, key)?;
            let table = key.table();
            let count = conn.execute(
                &format!("DELETE FROM {} WHERE {}", table.name(), predicate(table)),
                params_from_iter(key.values()?),
            )?;
            if count != 0 && self.original_paths.contains_key(key) {
                self.removed_keys.insert(key.clone());
            }
            if count != 0 && table == Table::Records && progress::owned(key) {
                self.progress_delta -= count as i64;
            } else if count != 0 && table == Table::Records {
                self.record_delta -= count as i64;
                if matches!(key, RowKey::Record { kind, .. } if kind.name() == "file.progress") {
                    self.file_delta -= count as i64;
                }
            }
            Ok(count != 0)
        })();
        if let Err(error) = &result {
            self.store.record_save_error(error);
        }
        self.failed |= result.is_err();
        result
    }
    fn request_set_candidates(
        &mut self,
        commitment: &[u8; 32],
        after: u64,
        limit: usize,
    ) -> Result<Vec<Header>> {
        references::candidates(self.store.conn()?, commitment, after, limit)
    }
    fn adjust_refs(&mut self, key: &RowKey, delta: i64) -> Result<u64> {
        references::adjust(self, key, delta)
    }
    fn scan_prefix(
        &mut self,
        prefix: RowPrefix,
        after: Option<&RowKey>,
        limit: usize,
    ) -> Result<Vec<Header>> {
        scan(self.store.conn()?, prefix, after, limit)
    }
    fn scan_kind(
        &mut self,
        kind: &RecordKind,
        after: Option<&RowKey>,
        limit: usize,
    ) -> Result<Vec<Header>> {
        scan_record_range(self.store.conn()?, kind, after, limit)
    }
    fn scan_record_key(
        &mut self,
        kind: &RecordKind,
        key_bytes: &[u8],
        after_position: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Header>> {
        scan_record_key(self.store.conn()?, kind, key_bytes, after_position, limit)
    }
    fn isolated(
        &mut self,
        body: &mut dyn FnMut(&mut dyn Transaction) -> Result<()>,
    ) -> Result<Result<()>> {
        ensure!(self.write && !self.failed, "state_v2_transaction_refused");
        self.store
            .conn()?
            .execute_batch("SAVEPOINT file_boundary")?;
        // Moved, not cloned: a boundary per file must not copy the graph's sets.
        let removed_keys = std::mem::take(&mut self.removed_keys);
        let original_paths = std::mem::take(&mut self.original_paths);
        let path_bytes = self.path_bytes;
        let shared_erasure = (self.shared_erasure, self.bookkeeping_erasure);
        let deltas = (self.record_delta, self.file_delta);
        let dirty = (self.dirty_bytes, self.estimated_pages, self.dirty_rows);
        let kinds = self.kinds.clone();
        let save_failure = self.store.save_failure;
        let result = body(&mut *self);
        if let Err(error) = &result {
            if systemic(error) {
                self.store.record_save_error(error);
                self.failed = true;
                return result.map(Ok);
            }
        }
        let sql = if result.is_ok() {
            "RELEASE file_boundary"
        } else {
            "ROLLBACK TO file_boundary; RELEASE file_boundary"
        };
        if let Err(error) = self.store.conn().and_then(|c| Ok(c.execute_batch(sql)?)) {
            self.failed = true;
            return Err(error);
        }
        if result.is_ok() {
            self.removed_keys.extend(removed_keys);
            self.original_paths.extend(original_paths);
        } else {
            self.removed_keys = removed_keys;
            self.original_paths = original_paths;
            self.path_bytes = path_bytes;
            (self.shared_erasure, self.bookkeeping_erasure) = shared_erasure;
            (self.record_delta, self.file_delta) = deltas;
            (self.dirty_bytes, self.estimated_pages, self.dirty_rows) = dirty;
            self.kinds = kinds;
            self.store.save_failure = save_failure;
            self.failed = false;
        }
        Ok(result)
    }
    fn mark_erasure(&mut self, bookkeeping: bool) -> Result<()> {
        if bookkeeping {
            self.bookkeeping_erasure = true;
        } else {
            self.shared_erasure = true;
        }
        Ok(())
    }
    fn commit(self, expected: u64, next: u64) -> DurableCommitOutcome {
        self.commit_inner(Cas::Graph { expected, next })
    }
}

/// The value one commit compares and advances. Every graph commit advances the
/// graph generation G; an owner-local upload-progress commit advances only
/// `progress_generation`, so the graph session's stamp stays valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cas {
    Graph { expected: u64, next: u64 },
    Progress { expected: u64, next: u64 },
}
impl Cas {
    fn span(self) -> (u64, u64) {
        match self {
            Self::Graph { expected, next } | Self::Progress { expected, next } => (expected, next),
        }
    }
    /// The committed value of this arm's CAS row, read after a COMMIT error.
    fn durable(self, conn: &Connection) -> Result<u64> {
        match self {
            Self::Graph { .. } => read_json(conn, &RowKey::Meta("generation".into()))?
                .ok_or_else(|| anyhow::anyhow!("state_v2_generation_missing")),
            Self::Progress { .. } => {
                Ok(read_json(conn, &RowKey::Meta(progress::GENERATION.into()))?.unwrap_or(0))
            }
        }
    }
}

impl Txn<'_> {
    /// The one commit finalizer: stage the arm's CAS rows, COMMIT, and on a
    /// COMMIT error reopen and classify from that arm's durable CAS row.
    pub(super) fn commit_inner(mut self, cas: Cas) -> DurableCommitOutcome {
        let (expected, next) = cas.span();
        let result = match cas {
            Cas::Graph { .. } => self.stage_graph(expected, next),
            // Upload progress: no erasure epoch moves and G stays. Its rows
            // have no private-path extraction, so they never owe erasure.
            Cas::Progress { .. } => self.stamp_cas(progress::GENERATION, expected, next),
        };
        if let Err(error) = &result {
            self.store.record_save_error(error);
            self.store
                .stats
                .commit(&DurableCommitOutcome::NotPublished, None);
            return DurableCommitOutcome::NotPublished;
        }
        self.finish_commit(cas, expected, next)
    }
    /// Compare `row` (absent reads as 0) with `expected`, then stamp the
    /// current writer capability and advance `row` to `next`.
    fn stamp_cas(&mut self, row: &str, expected: u64, next: u64) -> Result<()> {
        ensure!(
            self.write
                && !self.failed
                // Only an unpublished empty import may initialize G=0.
                // Every commit to a published store must advance its CAS.
                && ((self.store.import && expected == 0 && next == 0)
                    || next
                        == expected
                            .checked_add(1)
                            .ok_or_else(|| anyhow::anyhow!("state_v2_generation_overflow"))?),
            "state_v2_generation_order"
        );
        let actual = self.store.read_control::<u64>(row)?.unwrap_or(0);
        ensure!(actual == expected, "state_v2_concurrent_change");
        for (name, value) in [
            ("minimum_writer_capability", migrations::WRITER_CAPABILITY),
            (row, next),
        ] {
            self.put(RowInput {
                value_version: 1,
                key: &RowKey::Meta(name.into()),
                fixed: &Fixed::None,
                value: &control_json(&value)?,
            })?;
        }
        Ok(())
    }
    fn stage_graph(&mut self, expected: u64, next: u64) -> Result<()> {
        self.stamp_cas("generation", expected, next)?;
        // Any erasure purges; only an ordinary one charges its epoch rows.
        self.shared_erasure = self.paths_removed()?;
        let purge = self.shared_erasure || self.bookkeeping_erasure;
        if purge {
            self.store.stats.erasure_pending_marks =
                self.store.stats.erasure_pending_marks.saturating_add(1);
        }
        if purge {
            if self
                .store
                .read_control::<u64>("erasure_pending")?
                .unwrap_or(0)
                == 0
            {
                self.put(RowInput {
                    value_version: 1,
                    key: &RowKey::Meta("erasure_since".into()),
                    fixed: &Fixed::None,
                    value: &control_json(&SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?,
                })?;
            }
            // Every deleting transaction gets its own epoch. Keep the
            // oldest timestamp until all captured deletions are purged.
            self.put(RowInput {
                value_version: 1,
                key: &RowKey::Meta("erasure_pending".into()),
                fixed: &Fixed::None,
                value: &control_json(&next)?,
            })?;
        }
        Ok(())
    }
    fn finish_commit(mut self, cas: Cas, expected: u64, next: u64) -> DurableCommitOutcome {
        if !self.store.import {
            let bytes = self.store.wal_bytes();
            self.store.stats.observe_wal(bytes);
        }
        let started = Instant::now();
        let result = (|| -> Result<()> {
            self.store.conn()?.execute_batch("COMMIT")?;
            #[cfg(test)]
            fixtures::after_commit(&self.store.path, cas)?;
            Ok(())
        })();
        let latency = started.elapsed();
        if result.is_ok() {
            self.store
                .stats
                .commit(&DurableCommitOutcome::Committed(next), Some(latency));
            self.finished = true;
            self.store.stats.dirty_rows_per_save = self.dirty_rows;
            self.store.stats.encoded_bytes_per_save = self.dirty_bytes;
            if !self.store.import {
                telemetry::save_work(self.dirty_rows, self.dirty_bytes);
                telemetry::event("save_estimated_pages", &self.estimated_pages);
                telemetry::event("save_kinds", &self.kinds);
            }
            self.store.stats.record_rows = self
                .store
                .stats
                .record_rows
                .saturating_add_signed(self.record_delta);
            self.store.stats.file_rows = self
                .store
                .stats
                .file_rows
                .saturating_add_signed(self.file_delta);
            self.store.stats.progress_rows = self
                .store
                .stats
                .progress_rows
                .saturating_add_signed(self.progress_delta);
            self.store.stats.records_alarm = self.store.stats.record_rows > 200_000;
            self.store.stats.files_alarm = self.store.stats.file_rows > 50_000;
            // Required checkpoint failure records debt; the completed data
            // commit stands. No caller may infer an ACK from a failed commit.
            let _ = self.store.maintenance(false);
            return DurableCommitOutcome::Committed(next);
        }
        if let Err(error) = &result {
            self.store.record_save_error(error);
            if self.store.save_failure == Some(Hold::SaveFull) {
                // FULL is retryable only after abandoning the complete save.
                // SQLite may already have auto-rolled back the transaction.
                let _ = self
                    .store
                    .conn()
                    .and_then(|c| Ok(c.execute_batch("ROLLBACK")?));
            }
        }
        if !self.store.import {
            telemetry::save_work(self.dirty_rows, self.dirty_bytes);
        }
        self.finished = true;
        // COMMIT errors may have published. Close and reopen before inspecting
        // the durable generation, still under the caller's checkpoint lock.
        let store = &mut self.store;
        store.sample_pager_writes();
        if let Some(conn) = store.conn.take() {
            let _ = conn.close();
        }
        #[cfg(test)]
        fixtures::before_reopen(&store.path);
        let generation = (|| -> Result<u64> {
            let conn = Connection::open_with_flags(
                &store.path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            settings(&conn, store.import)?;
            let generation = cas.durable(&conn)?;
            store.conn = Some(conn);
            Ok(generation)
        })();
        let outcome = match generation {
            Ok(g) if g == expected => DurableCommitOutcome::NotPublished,
            Ok(g) if g == next => {
                store.reload = true;
                DurableCommitOutcome::Published(g)
            }
            _ => {
                store.reload = true;
                DurableCommitOutcome::Ambiguous
            }
        };
        store.stats.commit(&outcome, Some(latency));
        outcome
    }
}

impl Drop for Sqlite {
    fn drop(&mut self) {
        self.sample_pager_writes();
    }
}

fn validate_schema(conn: &Connection) -> Result<()> {
    validate_schema_revision(conn, migrations::revision(conn)?)
}
fn validate_schema_revision(conn: &Connection, revision: u32) -> Result<()> {
    ensure!(revision == 1, "scan_index_representation_refused");
    // The expected object set comes from the immutable revision fixture, never
    // the current table count/enum ordering. New revisions add their own image.
    fn objects(conn: &Connection) -> Result<BTreeSet<(String, String, String)>> {
        let mut stmt = conn.prepare_cached(
            "SELECT name,type,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    let expected = Connection::open_in_memory()?;
    schema(&expected)?;
    ensure!(
        objects(conn)? == objects(&expected)?,
        "scan_index_representation_refused"
    );
    Ok(())
}
fn quick_check(conn: &Connection, budget: Duration) -> Result<()> {
    #[cfg(test)]
    let budget = open_check_tests::budget(budget);
    super::telemetry::event("quick_check", &1);
    // An interrupted check starts over on every open. Finish the finite scan;
    // the former deadline is an alarm threshold, never an ingestion gate.
    let started = Instant::now();
    let result = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0));
    let elapsed = started.elapsed();
    super::telemetry::event("quick_check_ms", &elapsed.as_millis());
    super::telemetry::event("quick_check_slow_alarm", &(elapsed > budget));
    let checked = result?;
    ensure!(checked == "ok", INTEGRITY_REPAIR);
    Ok(())
}

#[cfg(test)]
#[path = "sqlite/open_check_tests.rs"]
mod open_check_tests;

#[cfg(test)]
#[path = "sqlite/fixtures.rs"]
mod fixtures;
#[cfg(test)]
pub(super) use fixtures::*;
#[cfg(test)]
mod checkpoint_tests;
